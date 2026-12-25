"""OSV-Scanner baseline: parsing, comparison, sandbox settings, phase and API."""

import json
from pathlib import Path

import pytest

from app.db.models import Client, Release, Scan
from app.db.session import SessionLocal
from app.pipeline import baseline

FIXTURE = (Path(__file__).parent / "fixtures" / "osv_scanner_output.json").read_text()


# --- parsing ----------------------------------------------------------------------

def test_real_output_shape_parses_to_one_entry_per_package_group():
    entries = baseline.parse_output(FIXTURE)
    assert len(entries) == 6
    first = entries[0]
    assert (first["ecosystem"], first["name"], first["version"]) == ("Packagist", "author1/mine1", "1.2.3")
    assert first["ids"] == ["OSV-1"] and first["max_severity"] is None
    assert {e["kind"] for e in entries} == {"vulnerability"}


def test_log_lines_before_the_json_are_skipped_and_garbage_refused():
    assert len(baseline.parse_output("Scanning...\n" + FIXTURE)) == 6
    with pytest.raises(baseline.BaselineError):
        baseline.parse_output("no json here")
    with pytest.raises(baseline.BaselineError):
        baseline.parse_output("{ broken")


def test_groups_keep_aliases_severity_and_rustsec_kind():
    doc = {"results": [{"packages": [{
        "package": {"name": "chrono", "version": "0.4.45", "ecosystem": "crates.io"},
        "vulnerabilities": [{"id": "RUSTSEC-1", "affected": [{"database_specific": {"informational": "unmaintained"}}]},
                            {"id": "GHSA-9"}],
        "groups": [{"ids": ["RUSTSEC-1"], "aliases": ["RUSTSEC-1"], "max_severity": ""},
                   {"ids": ["GHSA-9"], "aliases": ["CVE-9", "GHSA-9"], "max_severity": "7.5"}],
    }]}]}
    a, b = baseline.parse_output(json.dumps(doc))
    assert a["kind"] == "unmaintained" and a["max_severity"] is None
    assert b["aliases"] == ["CVE-9", "GHSA-9"] and b["max_severity"] == 7.5 and b["kind"] == "vulnerability"


# --- comparison -------------------------------------------------------------------

def _b(name, version, aliases, sev=None, kind="vulnerability"):
    return {"ecosystem": "Go", "name": name, "version": version, "ids": aliases[:1],
            "aliases": aliases, "max_severity": sev, "kind": kind}


def _d(name, version, key, ids, score=None, kind="vulnerability"):
    return {"name": name, "version": version, "advisory_key": key, "ids": set(ids),
            "kind": kind, "final_score": score}


def test_comparison_matches_by_package_and_alias():
    base = [
        _b("github.com/a/x", "1.2.0", ["GHSA-1", "CVE-1"], 9.8),   # same advisory, v-prefix differs
        _b("github.com/b/y", "0.3.0", ["GO-2"], 5.0),              # DepChain lacks it
        _b("stdlib", "1.25.0", ["GO-STD"], 7.5),                   # standard library: counted apart
        _b("github.com/c/z", "2.0.0", ["GHSA-3"], None),           # matched by name only
    ]
    dep = [
        _d("github.com/a/x", "v1.2.0", "CVE-1", ["GO-1", "CVE-1"], 8.5),
        _d("github.com/c/z", "v2.0.1", "GHSA-3", ["GHSA-3"], None),
        _d("github.com/d/w", "v1.0.0", "GHSA-4", ["GHSA-4"], 2.0),  # baseline lacks it
    ]
    r = baseline.compare(base, dep)
    assert r["overlap"] == {"both": 2, "only_osv_scanner": 1, "only_depchain": 1,
                            "matched_with_different_version": 1}
    assert r["osv_scanner"]["advisories"] == 3 and r["osv_scanner"]["stdlib_excluded"] == 1
    assert r["osv_scanner"]["severity_7_or_higher"] == 1 and r["osv_scanner"]["no_severity"] == 1
    assert r["depchain"] == {"advisories": 3, "scored": 2, "risk_7_or_higher": 1,
                             "by_kind": {"vulnerability": 3}}
    assert r["only_osv_scanner"][0]["name"] == "github.com/b/y"
    assert r["only_depchain"][0]["advisory_key"] == "GHSA-4"


# --- sandbox ----------------------------------------------------------------------

def test_sandbox_is_read_only_and_call_analysis_is_off():
    kw = baseline.container_kwargs(7, "go.mod")
    assert kw["command"][-2:] == ["-L", "/src/repo/go.mod"]
    assert "--no-call-analysis=all" in kw["command"]
    assert all(v["mode"] == "ro" for v in kw["volumes"].values())
    assert kw["read_only"] and kw["cap_drop"] == ["ALL"] and "no-new-privileges" in kw["security_opt"]
    assert "network_mode" not in kw  # needs api.osv.dev
    assert baseline.lockfile_for("cargo") == "Cargo.lock"
    with pytest.raises(baseline.BaselineError):
        baseline.lockfile_for("gradle")


class _Container:
    def __init__(self, code, out, err=""):
        self.code, self.out, self.err = code, out, err

    def wait(self, timeout=None):
        return {"StatusCode": self.code}

    def logs(self, stdout=True, stderr=True):
        return (self.out if stdout else self.err).encode()

    def remove(self, force=False):
        pass

    def kill(self):
        pass


class _Docker:
    def __init__(self, code=1, out=FIXTURE, err="", image=True):
        self.ran = []
        docker = self

        class Images:
            def get(self, name):
                if not image:
                    raise LookupError(name)

        class Containers:
            def get(self, name):
                raise LookupError(name)

            def run(self, image, **kw):
                docker.ran.append(kw)
                return _Container(code, out, err)

        self.images, self.containers = Images(), Containers()


def test_exit_codes():
    assert baseline.run_osv_scanner(1, "go.mod", _Docker(code=1)).startswith("{")
    assert baseline.run_osv_scanner(1, "go.mod", _Docker(code=0, out="{}")) == "{}"
    with pytest.raises(baseline.BaselineError, match="no packages"):
        baseline.run_osv_scanner(1, "go.mod", _Docker(code=128))
    with pytest.raises(baseline.BaselineError, match="docker build"):
        baseline.run_osv_scanner(1, "go.mod", _Docker(image=False))


# --- phase and API -----------------------------------------------------------------

@pytest.fixture()
def fetched_geth_scan():
    db = SessionLocal()
    try:
        geth = db.query(Client).filter(Client.slug == "geth").one()
        release = Release(client_id=geth.id, version_tag="v9.9.8-baseline",
                          commit_sha="f" * 40, released_at="2026-01-01T00:00:00Z")
        db.add(release)
        db.commit()
        scan = Scan(release_id=release.id, status="succeeded", config_json={})
        db.add(scan)
        db.commit()
        ids = (scan.id, release.id)
    finally:
        db.close()
    yield ids[0]
    db = SessionLocal()
    try:
        db.query(Scan).filter(Scan.id == ids[0]).delete()
        db.query(Release).filter(Release.id == ids[1]).delete()
        db.commit()
    finally:
        db.close()


def test_phase_stores_a_compact_summary(fetched_geth_scan):
    docker = _Docker()
    state = baseline.run_baseline(fetched_geth_scan, docker_client=docker)
    assert state["status"] == "succeeded" and state["lockfile"] == "go.mod"
    assert len(state["entries"]) == 6 and state["call_analysis"] is False
    assert docker.ran[0]["command"][-1] == "/src/repo/go.mod"


def test_phase_records_failures(fetched_geth_scan):
    state = baseline.run_baseline(fetched_geth_scan, docker_client=_Docker(code=127, err="boom"))
    assert state["status"] == "failed" and "boom" in state["failure_reason"]


def test_api(client, fetched_geth_scan):
    assert client.post("/scans/999999/baseline").status_code == 404
    assert client.get("/scans/999999/baseline").status_code == 404
    baseline.run_baseline(fetched_geth_scan, docker_client=_Docker())
    body = client.get(f"/scans/{fetched_geth_scan}/baseline").json()
    assert body["status"] == "succeeded" and "entries" not in body
    comp = body["comparison"]
    assert comp["osv_scanner"]["advisories"] == 6 and comp["depchain"]["advisories"] == 0
    assert comp["overlap"]["only_osv_scanner"] == 6


def test_a_group_pairs_with_its_own_advisory_not_one_that_merely_overlaps():
    """Regression (Geth scan 7): an advisory whose ids also named another
    advisory took that advisory's group, leaving the other one unmatched."""
    x = {"name": "github.com/a/x", "version": "v1.0.0", "advisory_key": "CVE-1",
         "ids": {"GO-A", "CVE-1", "GO-B"}, "primary": {"GO-A", "CVE-1"},
         "kind": "vulnerability", "final_score": 5.0}
    y = {"name": "github.com/a/x", "version": "v1.0.0", "advisory_key": "GO-B",
         "ids": {"GO-B"}, "primary": {"GO-B"}, "kind": "vulnerability", "final_score": 4.0}
    base = [_b("github.com/a/x", "1.0.0", ["GO-B", "GHSA-B"]),
            _b("github.com/a/x", "1.0.0", ["CVE-1", "GO-A"])]
    r = baseline.compare(base, [x, y])
    assert r["overlap"]["both"] == 2 and r["overlap"]["only_depchain"] == 0


def test_alias_records_without_a_cve_count_as_one_advisory():
    from app.pipeline import vuln_match
    go = vuln_match.advisory_key(None, "GO-2023-2101", {"aliases": ["GHSA-pffg-92cg-xf5c"]})
    ghsa = vuln_match.advisory_key(None, "GHSA-pffg-92cg-xf5c", {"aliases": []})
    assert go == ghsa == "GHSA-pffg-92cg-xf5c"
    assert vuln_match.advisory_key("CVE-1", "GO-1", {"aliases": ["GHSA-1"]}) == "CVE-1"
    assert vuln_match.advisory_key(None, "RUSTSEC-1", None) == "RUSTSEC-1"
    # A CVE among the aliases never becomes the key by this rule (cve_id carries it).
    assert vuln_match.advisory_key(None, "GO-9", {"aliases": ["CVE-9"]}) == "GO-9"
