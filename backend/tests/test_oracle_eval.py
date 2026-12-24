"""Ranking metrics and the reachability validation (pure parts)."""

import pytest

from app.validation import metrics, reachability_eval


def test_auc_perfect_reversed_tied_and_known():
    assert metrics.auc([9, 8], [1, 2]) == 1.0
    assert metrics.auc([1, 2], [9, 8]) == 0.0
    assert metrics.auc([5, 5], [5, 5]) == 0.5
    assert metrics.auc([3, 5], [1, 4]) == pytest.approx(0.75)
    assert metrics.auc([], [1]) is None


def test_average_ranks_share_ties():
    assert metrics.average_ranks_desc([9, 5, 5, 1]) == [1.0, 2.5, 2.5, 4.0]


def test_spearman_perfect_and_inverse():
    assert metrics.spearman([1, 2, 3], [10, 20, 30]) == pytest.approx(1.0)
    assert metrics.spearman([1, 2, 3], [30, 20, 10]) == pytest.approx(-1.0)


def test_precision_at_k_with_ties_is_expected_value():
    assert metrics.precision_at_k([5, 5, 1], [1, 0, 0], 1) == pytest.approx(0.5)
    assert metrics.precision_at_k([9, 5, 1], [1, 0, 0], 1) == 1.0
    assert metrics.precision_at_k([9, 5, 1], [1, 0, 1], 5) == pytest.approx(2 / 3)


def _f(pkg, osv, cve, final, cvss_only, aliases=()):
    return {"ecosystem": "golang", "package_name": pkg, "version": "v1", "osv_id": osv,
            "advisory_key": cve or osv, "final_score": final, "cvss_only_score": cvss_only,
            "pkg_level_score": None, "source_json": {"aliases": list(aliases)}}


RESULTS = {
    "GO-1": {"level": "symbol", "aliases": ["CVE-1"], "modules": ["github.com/a/jwt"]},
    "GO-2": {"level": "module", "aliases": ["GHSA-2"], "modules": ["github.com/b/x"]},
    "GO-3": {"level": "package", "aliases": [], "modules": ["github.com/c/y"]},
    "GO-4": {"level": "symbol", "aliases": ["CVE-4"], "modules": ["stdlib"]},
}


def test_matching_labels_and_exclusions():
    findings = [
        _f("github.com/a/jwt", "GHSA-1", "CVE-1", 8.0, 6.0),          # matched by CVE, called
        _f("github.com/b/x", "GHSA-2", None, 3.0, 7.0),              # matched by id, module level
        _f("github.com/c/y", "GHSA-3", None, 2.0, 2.0, ["GO-3"]),    # matched by alias, package level
        _f("stdlib", "GHSA-4", "CVE-4", 9.0, 9.0),                   # stdlib: excluded
        _f("github.com/z/z", "GHSA-9", None, 1.0, 1.0),              # not in govulncheck: unmatched
    ]
    r = reachability_eval.evaluate(findings, RESULTS)
    assert (r["n"], r["n_called"], r["n_not_called"]) == (3, 1, 2)
    assert (r["unmatched"], r["stdlib_excluded"]) == (1, 1)
    assert r["meaningful"] is False
    assert r["orderings"]["depchain"]["ranks_of_called"] == [1.0]
    assert r["orderings"]["cvss_only"]["ranks_of_called"] == [2.0]
    assert r["orderings"]["depchain"]["auc"] == 1.0
    assert r["orderings"]["cvss_only"]["auc"] == 0.5
    assert "pkg_level" not in r["orderings"]
    assert [row["level"] for row in r["rows"]] == ["symbol", "module", "package"]


def test_other_ecosystems_are_ignored():
    f = _f("serde", "RUSTSEC-1", None, 9.0, 9.0)
    f["ecosystem"] = "cargo"
    assert reachability_eval.evaluate([f], RESULTS)["n"] == 0


# --- API ------------------------------------------------------------------------

from app.db.models import Client, Release, Scan  # noqa: E402
from app.db.session import SessionLocal  # noqa: E402


@pytest.fixture()
def geth_scan():
    db = SessionLocal()
    try:
        geth = db.query(Client).filter(Client.slug == "geth").one()
        release = Release(client_id=geth.id, version_tag="v9.9.9-validation",
                          commit_sha="e" * 40, released_at="2026-01-01T00:00:00Z")
        db.add(release)
        db.commit()
        scan = Scan(release_id=release.id, status="succeeded", config_json={
            "govulncheck": {"status": "succeeded", "runs": {"./cmd/geth": {"results": {}}}}})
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


def test_api_needs_a_govulncheck_run_for_the_pattern(client, geth_scan):
    assert client.get("/scans/999999/validation/reachability").status_code == 404
    assert client.get(f"/scans/{geth_scan}/validation/reachability?pattern=./...").status_code == 409
    body = client.get(f"/scans/{geth_scan}/validation/reachability").json()
    assert body["n"] == 0 and body["meaningful"] is False and "too few" in body["note"]
