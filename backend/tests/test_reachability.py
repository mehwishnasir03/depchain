"""Tests for the govulncheck reachability step (no Docker, no network).

The parser is checked against real govulncheck JSON from the Go project's test
data; govulncheck's own text output for the same run reports 2 called
vulnerabilities, 1 imported-only and 1 required-only, which the parser must
reproduce.
"""

from __future__ import annotations

import io
import itertools
import json
import tarfile
import zipfile
from pathlib import Path

import httpx
import pytest

from app.db.models import Client, Release, Scan
from app.db.session import SessionLocal
from app.pipeline import reachability, vulndb
from app.pipeline.reachability import (
    ReachabilityError, container_kwargs, finding_level, parse_output, validate_pattern,
)

FIXTURE = Path(__file__).parent / "fixtures" / "govulncheck_source_call.json"


# --- parsing ----------------------------------------------------------------

def test_real_output_levels_match_govulncheck_text_summary():
    parsed = parse_output(FIXTURE.read_text())
    c = parsed["counts"]
    assert (c["symbol_level_count"], c["package_level_count"], c["module_level_count"]) == (2, 1, 1)
    assert c["osv_count"] == 4 and c["finding_count"] == 9
    assert parsed["config"]["scanner_name"] == "govulncheck"


def test_called_symbols_and_aliases_are_kept():
    r = parse_output(FIXTURE.read_text())["results"]
    assert r["GO-2021-0265"]["level"] == "symbol"
    assert r["GO-2021-0265"]["symbols"] == ["github.com/tidwall/gjson.Result.Get"]
    assert "CVE-2021-42248" in r["GO-2021-0265"]["aliases"]
    assert r["GO-2021-0265"]["fixed_version"] == "v1.9.3"
    assert r["GO-2021-0113"]["level"] == "package" and r["GO-2021-0113"]["symbols"] == []
    assert r["GO-2020-0015"]["level"] == "module"


@pytest.mark.parametrize("frame,level", [
    ({"module": "m", "package": "m/p", "function": "F"}, "symbol"),
    ({"module": "m", "package": "m/p"}, "package"),
    ({"module": "m"}, "module"),
])
def test_finding_level_comes_from_the_first_frame(frame, level):
    assert finding_level({"osv": "X", "trace": [frame]}) == level


def test_invalid_output_raises():
    with pytest.raises(ReachabilityError):
        parse_output('{"config": {}} {not json')


def test_empty_output_has_no_results():
    assert parse_output("")["counts"]["osv_count"] == 0


# --- patterns and sandbox settings -----------------------------------------

@pytest.mark.parametrize("pattern", ["./...", "./cmd/geth", "./cmd/geth/..."])
def test_allowed_patterns(pattern):
    assert validate_pattern(pattern) == pattern


@pytest.mark.parametrize("pattern", ["../x", "./a;rm -rf /", "cmd/geth", "./a/../../b", "./$(x)"])
def test_rejected_patterns(pattern):
    with pytest.raises(ValueError):
        validate_pattern(pattern)


def test_container_has_no_network_and_reads_the_local_database():
    kw = container_kwargs(7, "./cmd/geth")
    assert kw["network_mode"] == "none"
    assert kw["read_only"] is True and kw["cap_drop"] == ["ALL"]
    assert "no-new-privileges" in kw["security_opt"]
    assert kw["user"] == "65532:65532"
    assert kw["command"][:2] == ["-db", "file:///vulndb"] and kw["command"][-1] == "./cmd/geth"
    assert kw["environment"]["GOPROXY"] == "off"
    assert all(v["mode"] == "ro" for v in kw["volumes"].values())


# --- offline vulnerability database ----------------------------------------

def _zip(files):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, data in files.items():
            z.writestr(name, data)
    return buf.getvalue()


def test_database_zip_becomes_a_tar_with_metadata():
    data = _zip({"index/db.json": json.dumps({"modified": "2026-12-01T00:00:00Z"}),
                 "index/modules.json": "[]", "ID/GO-2021-0265.json": "{}"})
    tar_bytes, info = vulndb.to_tar(data)
    names = tarfile.open(fileobj=io.BytesIO(tar_bytes)).getnames()
    assert {"index/db.json", "ID/GO-2021-0265.json", vulndb.META_FILENAME} <= set(names)
    assert info.modified == "2026-12-01T00:00:00Z" and info.files == 3 and len(info.sha256) == 64


@pytest.mark.parametrize("files", [
    {"ID/x.json": "{}"},                                   # no index
    {"index/db.json": "{}", "../evil": "x"},               # path traversal
    {"index/db.json": "{}", "/etc/passwd": "x"},           # absolute path
])
def test_bad_database_zip_is_refused(files):
    with pytest.raises(vulndb.VulnDBError):
        vulndb.to_tar(_zip(files))


def test_not_a_zip_is_refused():
    with pytest.raises(vulndb.VulnDBError):
        vulndb.to_tar(b"<html>oops</html>")


def test_download_error_is_reported():
    t = httpx.MockTransport(lambda r: httpx.Response(503))
    with pytest.raises(vulndb.VulnDBError):
        vulndb.download(t)


# --- the phase, with a fake Docker client ----------------------------------

class FakeContainer:
    def __init__(self, stdout, code=0, stderr=""):
        self._stdout, self._code, self._stderr = stdout, code, stderr
        self.removed = False

    def wait(self, timeout=None):
        return {"StatusCode": self._code}

    def logs(self, stdout=True, stderr=False):
        return (self._stdout if stdout else self._stderr).encode()

    def remove(self, force=False):
        self.removed = True

    def kill(self):
        pass

    def put_archive(self, path, data):
        return True


class FakeDocker:
    def __init__(self, stdout="", code=0, stderr="", image=True):
        self.runs = []
        self.created = []
        self._stdout, self._code, self._stderr, self._image = stdout, code, stderr, image
        outer = self

        class Images:
            def get(self, name):
                if not outer._image:
                    raise RuntimeError("no such image")

        class Volumes:
            def create(self, name):
                pass

        class Containers:
            def get(self, name):
                raise RuntimeError("none")

            def run(self, image, **kw):
                outer.runs.append(kw)
                return FakeContainer(outer._stdout, outer._code, outer._stderr)

            def create(self, image, **kw):
                outer.created.append(kw)
                return FakeContainer("")

        self.images, self.volumes, self.containers = Images(), Volumes(), Containers()


_n = itertools.count(1)


@pytest.fixture()
def fetched_scan():
    db = SessionLocal()
    ids = []

    def _make(status="succeeded"):
        client = db.query(Client).filter(Client.slug == "geth").one()
        rel = Release(client_id=client.id, version_tag=f"v9.{next(_n)}.0-reach", commit_sha="d" * 40)
        db.add(rel); db.flush()
        scan = Scan(release_id=rel.id, status=status, config_json={})
        db.add(scan); db.commit()
        ids.append((scan.id, rel.id))
        return scan.id

    yield _make
    for sid, rid in ids:
        db.query(Scan).filter(Scan.id == sid).delete()
        db.query(Release).filter(Release.id == rid).delete()
    db.commit()
    db.close()


def _db_zip_transport():
    data = _zip({"index/db.json": json.dumps({"modified": "2026-12-01T00:00:00Z"})})
    return httpx.MockTransport(lambda r: httpx.Response(200, content=data))


def _state(scan_id):
    db = SessionLocal()
    try:
        return reachability.reachability_state(db.get(Scan, scan_id))
    finally:
        db.close()


def test_successful_run_stores_results_per_pattern(fetched_scan):
    sid = fetched_scan()
    docker = FakeDocker(stdout=FIXTURE.read_text())
    reachability.assign_reachability(sid, docker_client=docker, vulndb_transport=_db_zip_transport())
    reachability.assign_reachability(sid, pattern="./cmd/geth", docker_client=docker,
                                     vulndb_transport=_db_zip_transport())
    state = _state(sid)
    assert state["status"] == "succeeded"
    assert set(state["runs"]) == {"./...", "./cmd/geth"}
    assert state["counts"]["symbol_level_count"] == 2          # whole-repo run is the default view
    assert state["runs"]["./..."]["vulndb"]["modified"] == "2026-12-01T00:00:00Z"
    assert docker.runs[0]["network_mode"] == "none"
    assert len(docker.created) == 2                            # database copied before each run


def test_missing_image_is_unavailable_not_empty_success(fetched_scan):
    sid = fetched_scan()
    reachability.assign_reachability(sid, docker_client=FakeDocker(image=False))
    state = _state(sid)
    assert state["status"] == "unavailable"
    assert "docker build -t depchain-govulncheck:latest" in state["failure_reason"]
    assert "results" not in state


def test_missing_modules_give_a_clear_hint(fetched_scan):
    sid = fetched_scan()
    docker = FakeDocker(code=1, stderr="go: module lookup disabled by GOPROXY=off")
    reachability.assign_reachability(sid, docker_client=docker, vulndb_transport=_db_zip_transport())
    state = _state(sid)
    assert state["status"] == "unavailable" and "structure" in state["failure_reason"]


def test_database_download_failure_is_a_warning_and_the_run_continues(fetched_scan):
    sid = fetched_scan()
    docker = FakeDocker(stdout=FIXTURE.read_text())
    bad = httpx.MockTransport(lambda r: httpx.Response(500))
    reachability.assign_reachability(sid, docker_client=docker, vulndb_transport=bad)
    state = _state(sid)
    assert state["status"] == "succeeded"
    assert any("not refreshed" in w for w in state["runs"]["./..."]["warnings"])


def test_unfetched_scan_is_failed(fetched_scan):
    sid = fetched_scan(status="failed")
    reachability.assign_reachability(sid, docker_client=FakeDocker())
    assert _state(sid)["status"] == "failed"


# --- API --------------------------------------------------------------------

def test_api_rejects_bad_pattern(client, fetched_scan):
    sid = fetched_scan()
    assert client.post(f"/scans/{sid}/reachability?pattern=../etc").status_code == 400


def test_api_shows_a_run_by_pattern(client, fetched_scan):
    sid = fetched_scan()
    reachability.assign_reachability(sid, docker_client=FakeDocker(stdout=FIXTURE.read_text()),
                                     vulndb_transport=_db_zip_transport())
    body = client.get(f"/scans/{sid}/reachability?level=symbol").json()
    assert body["status"] == "succeeded" and body["pattern"] == "./..."
    assert body["total"] == 2 and body["symbol_level_count"] == 2
    empty = client.get(f"/scans/{sid}/reachability?pattern=./cmd/geth").json()
    assert empty["total"] == 0


# --- review fixes: stale state, concurrency, out-of-memory -----------------

def test_old_single_run_fields_are_dropped_on_a_new_run(fetched_scan):
    sid = fetched_scan()
    db = SessionLocal()
    scan = db.get(Scan, sid)
    scan.config_json = {"govulncheck": {"status": "succeeded", "results": {},
                                        "warnings": ["govulncheck unavailable: old"],
                                        "started_at": "2026-11-27T10:43:43+00:00"}}
    db.commit(); db.close()
    reachability.assign_reachability(sid, docker_client=FakeDocker(image=False))
    state = _state(sid)
    assert "started_at" not in state and "results" not in state
    assert state["status"] == "unavailable"


def test_out_of_memory_kill_gives_a_memory_hint(fetched_scan):
    sid = fetched_scan()
    reachability.assign_reachability(sid, docker_client=FakeDocker(code=137),
                                     vulndb_transport=_db_zip_transport())
    assert "out of memory" in _state(sid)["failure_reason"]


def test_each_pattern_gets_its_own_container_name():
    assert reachability.container_name(7, "./...") != reachability.container_name(7, "./cmd/geth")


def test_running_check_and_stale_runs():
    from datetime import datetime, timedelta, timezone
    now = datetime.now(timezone.utc)
    fresh = {"status": "running", "updated_at": now.isoformat()}
    stale = {"status": "running", "updated_at": (now - timedelta(hours=2)).isoformat()}
    assert reachability.is_running(fresh, now) and not reachability.is_running(stale, now)
    assert not reachability.is_running({"status": "succeeded"}, now)


def test_api_refuses_a_second_run_while_one_is_running(client, fetched_scan):
    from datetime import datetime, timezone
    sid = fetched_scan()
    db = SessionLocal()
    scan = db.get(Scan, sid)
    scan.config_json = {"govulncheck": {"status": "running",
                                        "updated_at": datetime.now(timezone.utc).isoformat()}}
    db.commit(); db.close()
    assert client.post(f"/scans/{sid}/reachability?pattern=./cmd/geth").status_code == 409


# --- library vs standard library ---------------------------------------------

_MIXED = {
    "GO-A": {"level": "symbol", "modules": ["github.com/golang-jwt/jwt/v4"], "symbols": ["x.F"]},
    "GO-B": {"level": "symbol", "modules": ["stdlib"], "symbols": ["net/url.Parse"]},
    "GO-C": {"level": "symbol", "modules": ["stdlib", "golang.org/x/net"], "symbols": []},
    "GO-D": {"level": "module", "modules": ["golang.org/x/crypto"], "symbols": []},
}


def test_standard_library_results_are_counted_apart():
    assert reachability.source_of(_MIXED["GO-C"]) == "stdlib"
    by = reachability.counts_by_source(_MIXED)
    assert by["library"] == {"module": 1, "package": 0, "symbol": 1}
    assert by["stdlib"] == {"module": 0, "package": 0, "symbol": 2}


def test_run_status_is_per_pattern():
    state = {"status": "running", "pattern": "./...", "runs": {"./cmd/geth": {}}}
    assert reachability.run_status(state, "./...") == "running"
    assert reachability.run_status(state, "./cmd/geth") == "succeeded"
    assert reachability.run_status(state, "./x/...") is None


def test_api_splits_sources_and_shows_each_patterns_own_status(client, fetched_scan):
    sid = fetched_scan()
    db = SessionLocal()
    scan = db.get(Scan, sid)
    scan.config_json = {"govulncheck": {
        "status": "running", "pattern": "./...", "updated_at": "2026-12-19T00:00:00+00:00",
        "runs": {"./cmd/geth": {"results": _MIXED, "counts": {"osv_count": 4}}}}}
    db.commit(); db.close()
    body = client.get(f"/scans/{sid}/reachability?pattern=./cmd/geth").json()
    assert body["status"] == "succeeded"
    assert body["by_source"]["library"]["symbol"] == 1
    libs = client.get(f"/scans/{sid}/reachability?pattern=./cmd/geth&source=library&level=symbol").json()
    assert [r["osv_id"] for r in libs["results"]] == ["GO-A"]
    assert libs["results"][0]["source"] == "library"
