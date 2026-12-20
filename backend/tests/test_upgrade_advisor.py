"""Tests for the upgrade advisor: pure comparison and the compare API."""

from __future__ import annotations

import itertools

import pytest

from app.db.models import (
    Client, Dependency, DependencyVersion, Evidence, Finding, Release, RiskScore, Scan, Vulnerability,
)
from app.db.session import SessionLocal
from app.risk.compare import compare, verdict

# --- pure -------------------------------------------------------------------


def _e(pkg, adv, version, score, kev=False):
    return {"package_name": pkg, "advisory_key": adv, "version": version,
            "final_score": score, "is_kev": kev, "summary": None}


def test_removed_added_remaining_are_split_by_package_and_advisory():
    a = [_e("x/crypto", "CVE-1", "v1", 9.1), _e("x/net", "CVE-2", "v1", 6.0)]
    b = [_e("x/net", "CVE-2", "v2", 6.0), _e("x/text", "CVE-3", "v5", 7.5)]
    r = compare(a, b)
    assert [f.advisory_key for f in r.removed] == ["CVE-1"]
    assert [f.advisory_key for f in r.added] == ["CVE-3"]
    rem = r.remaining[0]
    assert (rem.from_version, rem.to_version) == ("v1", "v2")


def test_same_advisory_in_another_package_is_a_different_finding():
    r = compare([_e("a", "CVE-1", "v1", 5)], [_e("b", "CVE-1", "v1", 5)])
    assert len(r.removed) == 1 and len(r.added) == 1


def test_duplicate_rows_keep_the_highest_score():
    r = compare([_e("a", "CVE-1", "v1", 5), _e("a", "CVE-1", "v1", 8)], [])
    assert r.removed[0].from_score == 8


def test_counts_use_the_7_threshold_and_kev():
    r = compare([_e("a", "C1", "v1", 9.0), _e("b", "C2", "v1", 6.9)],
                [_e("c", "C3", "v1", 7.0, kev=True)])
    c = r.counts()
    assert (c["removed"], c["removed_high"], c["added_high"], c["added_kev"]) == (2, 1, 1, 1)


def test_verdict_warns_when_target_adds_known_exploited():
    c = compare([], [_e("c", "C3", "v1", 7.0, kev=True)]).counts()
    text = verdict(c, "v1.10.26", "v1.17.6")
    assert "review them before upgrading" in text and "known advisories only" in text


def test_verdict_says_lower_when_fewer_high_risks():
    c = compare([_e("a", "C1", "v1", 9.0)], []).counts()
    assert "lowers high-risk exposure" in verdict(c, "a", "b")


def test_verdict_never_says_safe():
    for a, b in [([], []), ([_e("a", "C1", "v1", 9)], []), ([], [_e("a", "C1", "v1", 9)])]:
        assert "safe" not in verdict(compare(a, b).counts(), "x", "y").lower()


# --- API --------------------------------------------------------------------

_n = itertools.count(1)


@pytest.fixture()
def make_scan():
    db = SessionLocal()
    made = []  # (scan_id, release_id, dv_ids, vuln_ids, dep_ids)

    def _make(findings, client_slug="geth", risk_status="succeeded"):
        n = next(_n)
        client = db.query(Client).filter(Client.slug == client_slug).one()
        rel = Release(client_id=client.id, version_tag=f"v9.{n}.0-cmp", commit_sha="c" * 40)
        db.add(rel); db.flush()
        scan = Scan(release_id=rel.id, status="succeeded",
                    config_json={"risk": {"status": risk_status, "unscored": [{"x": 1}]}})
        db.add(scan); db.flush()
        dvs, vulns, deps = [], [], []
        for i, (pkg, adv, version, final, kev) in enumerate(findings):
            dep = db.query(Dependency).filter_by(ecosystem="Go", package_name=pkg).one_or_none()
            if dep is None:
                dep = Dependency(ecosystem="Go", package_name=pkg); db.add(dep); db.flush(); deps.append(dep.id)
            dv = db.query(DependencyVersion).filter_by(dependency_id=dep.id, version=version).one_or_none()
            if dv is None:
                dv = DependencyVersion(dependency_id=dep.id, version=version); db.add(dv); db.flush(); dvs.append(dv.id)
            v = Vulnerability(osv_id=f"GO-CMP-{n}-{i}", cve_id=adv, cvss_score=final, is_kev=kev, source_json={})
            db.add(v); db.flush(); vulns.append(v.id)
            f = Finding(scan_id=scan.id, dependency_version_id=dv.id, vulnerability_id=v.id)
            db.add(f); db.flush()
            rs = RiskScore(finding_id=f.id, base_severity_component=0.5, exploitability_component=0.0,
                           role_multiplier=1.0, exposure_multiplier=1.0, final_score=final)
            db.add(rs); db.flush()
            db.add(Evidence(risk_score_id=rs.id, evidence_type="risk_breakdown",
                            content={"severity_basis": "cvss"}))
        db.commit()
        made.append((scan.id, rel.id, dvs, vulns, deps))
        return scan.id

    yield _make

    db.rollback()
    for scan_id, rel_id, dvs, vulns, deps in reversed(made):
        rs_ids = [r[0] for r in db.query(RiskScore.id).join(Finding, Finding.id == RiskScore.finding_id)
                  .filter(Finding.scan_id == scan_id).all()]
        db.query(Evidence).filter(Evidence.risk_score_id.in_(rs_ids)).delete(synchronize_session=False)
        db.query(RiskScore).filter(RiskScore.id.in_(rs_ids)).delete(synchronize_session=False)
        db.query(Finding).filter(Finding.scan_id == scan_id).delete(synchronize_session=False)
        db.query(Scan).filter(Scan.id == scan_id).delete(synchronize_session=False)
        db.query(Release).filter(Release.id == rel_id).delete(synchronize_session=False)
        db.query(Vulnerability).filter(Vulnerability.id.in_(vulns)).delete(synchronize_session=False)
    for scan_id, rel_id, dvs, vulns, deps in reversed(made):
        db.query(DependencyVersion).filter(DependencyVersion.id.in_(dvs)).delete(synchronize_session=False)
    for scan_id, rel_id, dvs, vulns, deps in reversed(made):
        db.query(Dependency).filter(Dependency.id.in_(deps)).delete(synchronize_session=False)
    db.commit()
    db.close()


def test_compare_two_releases(client, make_scan):
    old = make_scan([("golang.org/x/crypto", "CVE-A", "v0.1.0", 10.0, False),
                     ("golang.org/x/net", "CVE-B", "v0.2.0", 6.0, False)])
    new = make_scan([("golang.org/x/net", "CVE-B", "v0.3.0", 6.0, False),
                     ("golang.org/x/text", "CVE-C", "v0.4.0", 5.0, False)])
    r = client.get(f"/scans/{old}/compare/{new}")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["client_slug"] == "geth"
    assert body["counts"]["removed"] == 1 and body["counts"]["removed_high"] == 1
    assert body["counts"]["added"] == 1 and body["counts"]["remaining"] == 1
    assert body["removed"][0]["advisory_key"] == "CVE-A"
    assert body["remaining"][0]["from_version"] == "v0.2.0"
    assert body["remaining"][0]["to_version"] == "v0.3.0"
    assert body["from_scan"]["unscored_findings"] == 1
    assert "lowers high-risk exposure" in body["verdict"]


def test_compare_rejects_same_scan_and_unknown(client, make_scan):
    s = make_scan([])
    assert client.get(f"/scans/{s}/compare/{s}").status_code == 400
    assert client.get(f"/scans/{s}/compare/99999999").status_code == 404


def test_compare_needs_risk_phase(client, make_scan):
    a = make_scan([])
    b = make_scan([], risk_status="running")
    assert client.get(f"/scans/{a}/compare/{b}").status_code == 409


def test_compare_rejects_different_clients(client, make_scan):
    a = make_scan([], client_slug="geth")
    b = make_scan([], client_slug="besu")
    r = client.get(f"/scans/{a}/compare/{b}")
    assert r.status_code == 400 and "same client" in r.json()["detail"]


# --- polish: grammar and the target version of removed advisories -----------

def test_verdict_uses_singular_for_one_advisory():
    text = verdict({"removed": 1, "removed_high": 1, "removed_kev": 1, "added": 0,
                    "added_high": 0, "added_kev": 0, "remaining": 0}, "a", "b")
    assert "removes 1 known advisory (" in text
    assert "It removes 1 known-exploited advisory." in text


def test_removed_advisory_shows_the_package_version_in_the_target_release():
    r = compare([_e("x/crypto", "CVE-1", "v1", 9.1)], [], {"x/crypto": "v9"})
    assert (r.removed[0].from_version, r.removed[0].to_version) == ("v1", "v9")
    assert compare([_e("gone", "CVE-2", "v1", 5)], [], {}).removed[0].to_version is None
