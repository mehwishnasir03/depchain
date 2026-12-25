"""Dashboard: scan list endpoint and the static page."""

import pytest

from app.db.models import Client, Release, Scan
from app.db.session import SessionLocal


@pytest.fixture()
def scored_scan():
    db = SessionLocal()
    try:
        geth = db.query(Client).filter(Client.slug == "geth").one()
        release = Release(client_id=geth.id, version_tag="v9.9.7-dashboard",
                          commit_sha="a" * 40, released_at="2026-02-01T00:00:00Z")
        db.add(release)
        db.commit()
        scan = Scan(release_id=release.id, status="succeeded",
                    config_json={"sbom": {"status": "succeeded"}, "risk": {"status": "stale"},
                                 "govulncheck": {"status": "unavailable",
                                                 "runs": {"./cmd/geth": {"results": {}}}}})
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


def test_scan_list_has_client_release_and_step_statuses(client, scored_scan):
    rows = client.get("/scans").json()
    row = next(r for r in rows if r["id"] == scored_scan)
    assert row["client_slug"] == "geth" and row["version_tag"] == "v9.9.7-dashboard"
    assert row["released_at"].startswith("2026-02-01")
    assert row["fetch"] == "succeeded"
    assert row["steps"]["sbom"] == "succeeded" and row["steps"]["risk"] == "stale"
    assert row["steps"]["vulnerabilities"] is None
    # ./... failed for memory but ./cmd/geth finished: reachability has results.
    assert row["steps"]["reachability"] == "succeeded"


def test_root_redirects_to_the_dashboard(client):
    r = client.get("/", follow_redirects=False)
    assert r.status_code in (302, 307) and r.headers["location"] == "/dashboard/"


def test_dashboard_files_are_served(client):
    page = client.get("/dashboard/")
    assert page.status_code == 200 and "DepChain dashboard" in page.text
    js = client.get("/dashboard/app.js")
    assert js.status_code == 200 and "innerHTML" not in js.text  # API text is never inserted as HTML
    assert client.get("/dashboard/style.css").status_code == 200
