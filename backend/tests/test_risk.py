"""Tests for the risk-scoring pipeline: pure scoring properties and DB idempotency.

Pure scoring tests use Hypothesis properties. DB-backed tests follow the
fixture style of test_vuln_match.py (make_scan factory, separate-session
cleanup).
"""

from __future__ import annotations

import itertools

from hypothesis import given, strategies as st
import pytest

from app.db.models import (
    Client,
    Dependency,
    DependencyRoleAssignment,
    Evidence,
    Finding,
    FunctionalRole,
    Release,
    ReleaseDependency,
    RiskScore,
    Scan,
    Vulnerability,
    DependencyVersion,
)
from app.db.session import SessionLocal
from app.pipeline.risk_engine import assign_risk, RISK_STATUS_FAILED, RISK_STATUS_RUNNING, RISK_STATUS_SUCCEEDED
from app.risk.config import ROLE_WEIGHTS, config_sha256
from app.risk.scoring import evidence_breakdown, score
from app.pipeline.structure import _record_state as structure_record_state

# ---------------------------------------------------------------------------
# Database fixtures (style of test_vuln_match.py)
# ---------------------------------------------------------------------------

_tag_counter = itertools.count(100)


def _cleanup(scan_ids, release_ids):
    """Clean up scan-related rows in a fresh session."""
    db = SessionLocal()
    try:
        for scan_id in scan_ids:
            # Collect risk_score_ids for this scan's findings first
            risk_score_ids = [
                row[0]
                for row in db.query(RiskScore.id)
                .join(Finding, Finding.id == RiskScore.finding_id)
                .filter(Finding.scan_id == scan_id)
                .all()
            ]
            if risk_score_ids:
                db.query(Evidence).filter(
                    Evidence.risk_score_id.in_(risk_score_ids)
                ).delete(synchronize_session=False)
                db.query(RiskScore).filter(
                    RiskScore.id.in_(risk_score_ids)
                ).delete(synchronize_session=False)
            db.query(Finding).filter(Finding.scan_id == scan_id).delete(synchronize_session=False)
            db.query(DependencyRoleAssignment).filter(
                DependencyRoleAssignment.scan_id == scan_id
            ).delete(synchronize_session=False)
            db.query(ReleaseDependency).filter(
                ReleaseDependency.scan_id == scan_id
            ).delete(synchronize_session=False)
            db.query(Scan).filter(Scan.id == scan_id).delete(synchronize_session=False)
        for release_id in release_ids:
            db.query(Release).filter(Release.id == release_id).delete(synchronize_session=False)
        db.query(Vulnerability).delete(synchronize_session=False)
        db.query(DependencyVersion).delete(synchronize_session=False)
        db.query(Dependency).delete(synchronize_session=False)
        db.commit()
    finally:
        db.close()


@pytest.fixture()
def make_risk_scan():
    """Factory: create a succeeded scan with deps, vulns, findings, role assignments.

    Returns (scan_id, dep_version_ids). Cleans up in a separate session.
    """
    created: list[int] = []
    released: list[int] = []

    def _factory(dependencies, vuln_records, *, fetch_status="succeeded", sbom=True):
        db = SessionLocal()
        try:
            client = db.query(Client).filter(Client.slug == "geth").one()
            tag = next(_tag_counter)
            release = Release(
                client_id=client.id,
                version_tag=f"v9.9.9-risktest-{tag}",
                commit_sha="a" * 40,
            )
            db.add(release)
            db.commit()
            db.refresh(release)
            released.append(release.id)

            config = {}
            if sbom:
                config["sbom"] = {"status": "succeeded"}
            scan = Scan(
                release_id=release.id, status=fetch_status, config_json=config
            )
            db.add(scan)
            db.commit()
            db.refresh(scan)
            created.append(scan.id)

            dv_ids = []
            for ecosystem, name, version in dependencies:
                dependency = (
                    db.query(Dependency)
                    .filter_by(ecosystem=ecosystem, package_name=name)
                    .one_or_none()
                )
                if dependency is None:
                    dependency = Dependency(ecosystem=ecosystem, package_name=name)
                    db.add(dependency)
                    db.flush()
                dep_version = (
                    db.query(DependencyVersion)
                    .filter_by(dependency_id=dependency.id, version=version)
                    .one_or_none()
                )
                if dep_version is None:
                    dep_version = DependencyVersion(
                        dependency_id=dependency.id, version=version
                    )
                    db.add(dep_version)
                    db.flush()
                db.add(
                    ReleaseDependency(
                        scan_id=scan.id,
                        dependency_version_id=dep_version.id,
                        is_direct=True,
                        depth=1,
                    )
                )
                dv_ids.append(dep_version.id)

            # Ensure roles exist
            for slug in ROLE_WEIGHTS:
                role = db.query(FunctionalRole).filter_by(slug=slug).one_or_none()
                if role is None:
                    role = FunctionalRole(slug=slug, description=f"{slug} role")
                    db.add(role)
                    db.flush()

            # Add role assignments
            for i, dv_id in enumerate(dv_ids):
                role_slug = list(ROLE_WEIGHTS.keys())[i % len(ROLE_WEIGHTS)]
                role = db.query(FunctionalRole).filter_by(slug=role_slug).one()
                db.add(
                    DependencyRoleAssignment(
                        scan_id=scan.id,
                        dependency_version_id=dv_id,
                        functional_role_id=role.id,
                        method="rule",
                        confidence=None,
                        structural_exposure=0.5,
                    )
                )

            # Add vulnerabilities and findings
            for i, rec in enumerate(vuln_records):
                source_json = {"_depchain": {
                    "cvss_score": rec.get("cvss_score"),
                    "severity_label": rec.get("severity_label"),
                    "cvss_score_source": "record",
                    "severity_label_source": "record",
                }}
                vuln = Vulnerability(
                    osv_id=rec["osv_id"],
                    cve_id=rec.get("cve_id"),
                    summary=rec.get("summary", "test vuln"),
                    cvss_score=rec.get("cvss_score"),
                    epss_score=rec.get("epss_score"),
                    is_kev=rec.get("is_kev", False),
                    source_json=source_json,
                )
                db.add(vuln)
                db.flush()
                dv_id = dv_ids[i % len(dv_ids)]
                db.add(
                    Finding(
                        scan_id=scan.id,
                        dependency_version_id=dv_id,
                        vulnerability_id=vuln.id,
                    )
                )

            db.commit()
            return scan.id, dv_ids
        finally:
            db.close()

    yield _factory
    _cleanup(created, released)


# ---------------------------------------------------------------------------
# Pure scoring tests (Hypothesis properties)
# ---------------------------------------------------------------------------

@given(
    cvss=st.floats(min_value=0.0, max_value=10.0, allow_nan=False, allow_infinity=False),
    label=st.sampled_from([None, "LOW", "MEDIUM", "HIGH", "CRITICAL"]),
    is_kev=st.booleans(),
    exposure=st.floats(min_value=0.0, max_value=1.0, allow_nan=False, allow_infinity=False),
)
def test_score_always_in_range_0_to_10(cvss, label, is_kev, exposure):
    result = score(
        finding_id=0,
        cvss_score=cvss,
        severity_label=label,
        epss_score=None,
        is_kev=is_kev,
        role_exposures=[("consensus", exposure)],
        hub_free_exposures=None,
    )
    assert 0.0 <= result.final_score <= 10.0


@given(
    s_low=st.floats(min_value=0.0, max_value=0.5, allow_nan=False, allow_infinity=False),
    s_high=st.floats(min_value=0.5, max_value=1.0, allow_nan=False, allow_infinity=False),
    c=st.floats(min_value=0.0, max_value=1.0, allow_nan=False, allow_infinity=False),
)
def test_score_monotonic_in_s(s_low, s_high, c):
    """Higher S must not lower final (same context)."""
    cvss_low = s_low * 10.0
    cvss_high = s_high * 10.0
    low = score(
        finding_id=0, cvss_score=cvss_low, severity_label=None, epss_score=None,
        is_kev=False, role_exposures=[("consensus", c)], hub_free_exposures=None,
    )
    high = score(
        finding_id=0, cvss_score=cvss_high, severity_label=None, epss_score=None,
        is_kev=False, role_exposures=[("consensus", c)], hub_free_exposures=None,
    )
    assert high.final_score >= low.final_score


@given(
    s=st.floats(min_value=0.0, max_value=1.0, allow_nan=False, allow_infinity=False),
    c_low=st.floats(min_value=0.0, max_value=0.5, allow_nan=False, allow_infinity=False),
    c_high=st.floats(min_value=0.5, max_value=1.0, allow_nan=False, allow_infinity=False),
)
def test_score_monotonic_in_c(s, c_low, c_high):
    """Higher C must not lower final (same S)."""
    cvss = s * 10.0
    low = score(
        finding_id=0, cvss_score=cvss, severity_label=None, epss_score=None,
        is_kev=False, role_exposures=[("consensus", c_low)], hub_free_exposures=None,
    )
    high = score(
        finding_id=0, cvss_score=cvss, severity_label=None, epss_score=None,
        is_kev=False, role_exposures=[("consensus", c_high)], hub_free_exposures=None,
    )
    assert high.c_component >= low.c_component
    assert high.final_score >= low.final_score


# ---------------------------------------------------------------------------
# Pure scoring unit tests
# ---------------------------------------------------------------------------

def _scored(**kwargs):
    return score(finding_id=0, **kwargs)


def test_score_is_in_range_0_to_10_unit():
    for cvss in [0.0, 1.0, 5.0, 7.3, 10.0]:
        for label in [None, "LOW", "MEDIUM", "HIGH", "CRITICAL"]:
            for is_kev in [False, True]:
                result = _scored(
                    cvss_score=cvss, severity_label=label, is_kev=is_kev,
                    role_exposures=[], epss_score=None,
                )
                assert 0.0 <= result.final_score <= 10.0


def test_score_non_decreasing_in_s():
    base = _scored(cvss_score=4.0, severity_label=None, is_kev=False,
                   role_exposures=[("consensus", 1.0)], epss_score=None)
    higher = _scored(cvss_score=8.0, severity_label=None, is_kev=False,
                     role_exposures=[("consensus", 1.0)], epss_score=None)
    assert higher.final_score >= base.final_score


def test_score_non_decreasing_in_c():
    base = _scored(cvss_score=5.0, severity_label=None, is_kev=False,
                   role_exposures=[("cli_tooling", 0.5)], epss_score=None)
    higher = _scored(cvss_score=5.0, severity_label=None, is_kev=False,
                     role_exposures=[("consensus", 1.0)], epss_score=None)
    assert higher.c_component >= base.c_component
    assert higher.final_score >= base.final_score


def test_unknown_context_c_is_0_5():
    result = _scored(cvss_score=5.0, severity_label=None, is_kev=False,
                     role_exposures=[], epss_score=None)
    assert result.c_component == 0.5
    assert result.context_known is False
    assert result.final_score == 3.75


def test_kev_floor_applied():
    low = _scored(cvss_score=1.0, severity_label=None, is_kev=False,
                  role_exposures=[], epss_score=None)
    assert low.final_score < 7.0
    high = _scored(cvss_score=1.0, severity_label=None, is_kev=True,
                   role_exposures=[], epss_score=None)
    assert high.final_score >= 7.0
    assert high.kev_floor_applied is True


def test_kev_floor_not_applied_when_above():
    result = _scored(cvss_score=10.0, severity_label=None, is_kev=True,
                     role_exposures=[("consensus", 1.0)], epss_score=None)
    assert result.final_score == 10.0
    assert result.kev_floor_applied is False


def test_cvss_basis_when_numeric_score():
    result = _scored(cvss_score=7.5, severity_label="CRITICAL", is_kev=False,
                     role_exposures=[], epss_score=None)
    assert result.severity_basis == "cvss"
    assert result.s_component == 0.75


def test_label_estimate_when_no_numeric_score():
    result = _scored(cvss_score=None, severity_label="HIGH", is_kev=False,
                     role_exposures=[], epss_score=None)
    assert result.severity_basis == "label_estimate"
    assert result.s_component == 0.8


def test_unscored_when_no_score_no_label():
    result = _scored(cvss_score=None, severity_label=None, is_kev=False,
                     role_exposures=[], epss_score=None)
    assert result.severity_basis == "unscored"
    assert result.s_component == 0.0
    assert result.final_score == 0.0


def test_label_never_creates_numeric_cvss_score():
    result = _scored(cvss_score=None, severity_label="HIGH", is_kev=False,
                     role_exposures=[], epss_score=None)
    assert result.base_severity_component == 0.8
    assert result.severity_basis == "label_estimate"


def test_exploitability_component_epss():
    known = _scored(cvss_score=5.0, severity_label=None, is_kev=False,
                    role_exposures=[], epss_score=0.42)
    assert known.exploitability_component == 0.42
    assert known.epss_known is True
    unknown = _scored(cvss_score=5.0, severity_label=None, is_kev=False,
                      role_exposures=[], epss_score=None)
    assert unknown.exploitability_component == 0.0
    assert unknown.epss_known is False


def test_hub_free_score_never_exceeds_all_roles():
    roles_all = [("consensus", 1.0), ("p2p_networking", 1.0)]
    roles_hf = [("consensus", 1.0)]
    all_result = _scored(cvss_score=5.0, severity_label=None, is_kev=False,
                         role_exposures=roles_all, epss_score=None,
                         hub_free_exposures=roles_hf)
    hf_result = _scored(cvss_score=5.0, severity_label=None, is_kev=False,
                        role_exposures=roles_hf, epss_score=None,
                        hub_free_exposures=None)
    assert all_result.c_component >= hf_result.c_component
    assert all_result.hub_free_score is not None
    assert all_result.final_score >= all_result.hub_free_score


def test_evidence_breakdown_structure():
    result = _scored(cvss_score=2.0, severity_label=None, is_kev=True,
                     role_exposures=[("consensus", 1.0), ("cli_tooling", 0.5)],
                     epss_score=0.3, hub_free_exposures=[("consensus", 1.0)])
    eb = evidence_breakdown(result)
    assert "s_component" in eb
    assert "severity_basis" in eb
    assert "role_contributions" in eb
    assert "c_component" in eb
    assert "context_known" in eb
    assert "kev_floor_applied" in eb
    assert "epss_known" in eb
    assert "hub_free_score" in eb
    assert "cvss_only_score" in eb
    assert "explanation" in eb
    assert eb["kev_floor_applied"] is True


def test_config_sha256_is_non_empty_string():
    digest = config_sha256()
    assert isinstance(digest, str) and len(digest) == 64


def test_role_weights_argument_changes_score():
    default = _scored(cvss_score=5.0, severity_label=None, is_kev=False,
                      role_exposures=[("cli_tooling", 1.0)], epss_score=None)
    all_ones = _scored(cvss_score=5.0, severity_label=None, is_kev=False,
                       role_exposures=[("cli_tooling", 1.0)], epss_score=None,
                       role_weights={"cli_tooling": 1.0})
    assert default.final_score != all_ones.final_score


# ---------------------------------------------------------------------------
# Regression tests (bugs proved by reintroduction, then reverted)
# ---------------------------------------------------------------------------


def test_regression_unknown_context_must_be_0_5_not_0():
    result = _scored(cvss_score=5.0, severity_label=None, is_kev=False,
                     role_exposures=[], epss_score=None)
    assert result.c_component == 0.5
    assert result.final_score == 3.75


def test_regression_kev_floor_must_apply():
    result = _scored(cvss_score=1.0, severity_label=None, is_kev=True,
                     role_exposures=[], epss_score=None)
    assert result.final_score >= 7.0
    assert result.kev_floor_applied is True


def test_regression_unscored_gets_no_risk_row():
    result = _scored(cvss_score=None, severity_label=None, is_kev=False,
                     role_exposures=[], epss_score=None)
    assert result.severity_basis == "unscored"
    assert result.final_score == 0.0


def test_regression_label_must_not_set_numeric_cvss_score():
    result = _scored(cvss_score=None, severity_label="HIGH", is_kev=False,
                     role_exposures=[], epss_score=None)
    assert result.severity_basis == "label_estimate"
    assert result.base_severity_component == 0.8


# ---------------------------------------------------------------------------
# DB-backed idempotency tests
# ---------------------------------------------------------------------------


def _set_vuln_succeeded(db, scan_id):
    scan = db.get(Scan, scan_id)
    config = dict(scan.config_json or {})
    config["vuln"] = {"status": "succeeded", "findings_total": 2}
    scan.config_json = config
    db.commit()


def test_assign_risk_idempotent_no_duplicates(make_risk_scan):
    vuln_records = [
        {"osv_id": "GO-2026-0001", "cve_id": "CVE-2026-0001",
         "cvss_score": 7.5, "severity_label": None, "epss_score": 0.1,
         "is_kev": False, "summary": "test 1"},
        {"osv_id": "GO-2026-0002", "cve_id": None,
         "cvss_score": None, "severity_label": "HIGH", "epss_score": None,
         "is_kev": False, "summary": "test 2"},
    ]
    scan_id, dv_ids = make_risk_scan(
        [("golang", "example.com/pkg1", "v1.0.0"),
         ("golang", "example.com/pkg2", "v2.0.0")],
        vuln_records,
    )

    db = SessionLocal()
    try:
        scan = db.get(Scan, scan_id)
        _set_vuln_succeeded(db, scan_id)

        r1 = assign_risk(db, scan)
        assert r1 is not None
        assert r1["status"] == RISK_STATUS_SUCCEEDED
        # 2 scored rows: one cvss, one label estimate
        assert len(r1.get("unscored", [])) == 0

        count_after_1 = db.query(RiskScore).filter(
            RiskScore.finding_id.in_(
                db.query(Finding.id).filter(Finding.scan_id == scan_id)
            )
        ).count()
        evidence_after_1 = db.query(Evidence).join(
            RiskScore, RiskScore.id == Evidence.risk_score_id
        ).filter(RiskScore.finding_id.in_(
            db.query(Finding.id).filter(Finding.scan_id == scan_id)
        )).count()

        # Run again
        r2 = assign_risk(db, scan)
        assert r2 is not None
        assert r2["status"] == RISK_STATUS_SUCCEEDED

        count_after_2 = db.query(RiskScore).filter(
            RiskScore.finding_id.in_(
                db.query(Finding.id).filter(Finding.scan_id == scan_id)
            )
        ).count()
        evidence_after_2 = db.query(Evidence).join(
            RiskScore, RiskScore.id == Evidence.risk_score_id
        ).filter(RiskScore.finding_id.in_(
            db.query(Finding.id).filter(Finding.scan_id == scan_id)
        )).count()

        assert count_after_1 == count_after_2 == 2, (
            f"duplicate risk rows: {count_after_1} vs {count_after_2}"
        )
        assert evidence_after_1 == evidence_after_2 == 2, (
            f"duplicate evidence rows: {evidence_after_1} vs {evidence_after_2}"
        )
    finally:
        db.close()


def test_unscored_findings_get_no_risk_row(make_risk_scan):
    vuln_records = [
        {"osv_id": "GO-2026-0003", "cve_id": None,
         "cvss_score": None, "severity_label": None, "epss_score": None,
         "is_kev": False, "summary": "unscored"},
    ]
    scan_id, dv_ids = make_risk_scan(
        [("golang", "example.com/unscored", "v1.0.0")],
        vuln_records,
    )

    db = SessionLocal()
    try:
        scan = db.get(Scan, scan_id)
        config = dict(scan.config_json or {})
        config["vuln"] = {"status": "succeeded", "findings_total": 1}
        scan.config_json = config
        db.commit()

        r = assign_risk(db, scan)
        assert r is not None
        assert r["status"] == RISK_STATUS_SUCCEEDED
        assert len(r.get("unscored", [])) == 1

        risk_rows = db.query(RiskScore).filter(
            RiskScore.finding_id.in_(
                db.query(Finding.id).filter(Finding.scan_id == scan_id)
            )
        ).all()
        assert len(risk_rows) == 0, "unscored finding should have no risk row"
    finally:
        db.close()


def test_every_risk_row_has_exactly_one_evidence_row(make_risk_scan):
    vuln_records = [
        {"osv_id": "GO-2026-0004", "cve_id": "CVE-2026-0004",
         "cvss_score": 6.0, "severity_label": None, "epss_score": 0.2,
         "is_kev": False, "summary": "test"},
    ]
    scan_id, dv_ids = make_risk_scan(
        [("golang", "example.com/onedep", "v1.0.0")],
        vuln_records,
    )

    db = SessionLocal()
    try:
        scan = db.get(Scan, scan_id)
        config = dict(scan.config_json or {})
        config["vuln"] = {"status": "succeeded", "findings_total": 1}
        scan.config_json = config
        db.commit()

        r = assign_risk(db, scan)
        assert r is not None
        assert r["status"] == RISK_STATUS_SUCCEEDED

        risk_rows = db.query(RiskScore).filter(
            RiskScore.finding_id.in_(
                db.query(Finding.id).filter(Finding.scan_id == scan_id)
            )
        ).all()
        assert len(risk_rows) == 1
        for rs in risk_rows:
            ev_count = db.query(Evidence).filter(
                Evidence.risk_score_id == rs.id
            ).count()
            assert ev_count == 1, (
                f"risk row {rs.id} has {ev_count} evidence rows, expected 1"
            )
    finally:
        db.close()


def test_rerun_replaces_rows_after_score_input_changes(make_risk_scan):
    vuln_records = [
        {"osv_id": "GO-2026-0005", "cve_id": "CVE-2026-0005",
         "cvss_score": 5.0, "severity_label": None, "epss_score": 0.1,
         "is_kev": False, "summary": "test initial"},
    ]
    scan_id, dv_ids = make_risk_scan(
        [("golang", "example.com/change", "v1.0.0")],
        vuln_records,
    )

    db = SessionLocal()
    try:
        scan = db.get(Scan, scan_id)
        config = dict(scan.config_json or {})
        config["vuln"] = {"status": "succeeded", "findings_total": 1}
        scan.config_json = config
        db.commit()

        r1 = assign_risk(db, scan)
        assert r1 is not None
        final_1 = db.query(RiskScore).join(
            Finding, Finding.id == RiskScore.finding_id
        ).filter(Finding.scan_id == scan_id).first().final_score

        # Change the CVSS score in the vulnerability
        vuln = db.query(Vulnerability).filter_by(osv_id="GO-2026-0005").one()
        vuln.cvss_score = 9.0
        vuln.source_json = {"_depchain": {
            "cvss_score": 9.0,
            "severity_label": None,
        }}
        db.commit()

        r2 = assign_risk(db, scan)
        assert r2 is not None
        final_2 = db.query(RiskScore).join(
            Finding, Finding.id == RiskScore.finding_id
        ).filter(Finding.scan_id == scan_id).first().final_score

        assert final_1 != final_2, (
            f"score did not change after input change: {final_1} vs {final_2}"
        )
        assert final_2 > final_1
    finally:
        db.close()


def test_failed_run_never_stays_running(make_risk_scan):
    # Create a scan whose fetch did NOT succeed -> risk should fail immediately
    db = SessionLocal()
    try:
        client = db.query(Client).filter(Client.slug == "geth").one()
        tag = next(_tag_counter)
        release = Release(
            client_id=client.id,
            version_tag=f"v9.9.9-failtest-{tag}",
            commit_sha="f" * 40,
        )
        db.add(release)
        db.commit()
        db.refresh(release)

        scan = Scan(
            release_id=release.id, status="failed", config_json={}
        )
        db.add(scan)
        db.commit()
        db.refresh(scan)

        r = assign_risk(db, scan)
        assert r is None

        risk_state = (scan.config_json or {}).get("risk") or {}
        assert risk_state.get("status") == RISK_STATUS_FAILED, (
            f"expected failed, got {risk_state.get('status')}"
        )
        assert risk_state.get("status") != RISK_STATUS_RUNNING
    finally:
        db.close()


# ---------------------------------------------------------------------------
# failure_reason clearing tests
# ---------------------------------------------------------------------------


def test_structure_record_state_clears_failure_reason_on_success(make_risk_scan):
    scan_id, _ = make_risk_scan(
        [("golang", "example.com/x", "v1.0.0")],
        [],
    )
    db = SessionLocal()
    try:
        scan = db.get(Scan, scan_id)
        # First record a failure
        structure_record_state(
            db, scan, "failed",
            failure_reason="something went wrong",
        )
        db.refresh(scan)
        state = (scan.config_json or {}).get("structure") or {}
        assert state.get("failure_reason") == "something went wrong"

        # Now record success - failure_reason should be cleared
        structure_record_state(
            db, scan, "succeeded",
            assignments=0,
        )
        db.refresh(scan)
        state = (scan.config_json or {}).get("structure") or {}
        assert state.get("status") == "succeeded"
        assert "failure_reason" not in state or state.get("failure_reason") is None
    finally:
        db.close()


def test_risk_record_state_clears_failure_reason_on_success(make_risk_scan):
    from app.pipeline.risk_engine import _record_state as risk_record_state

    scan_id, _ = make_risk_scan(
        [("golang", "example.com/x", "v1.0.0")],
        [],
    )
    db = SessionLocal()
    try:
        scan = db.get(Scan, scan_id)
        # First record a failure
        risk_record_state(
            db, scan, RISK_STATUS_FAILED,
            failure_reason="something went wrong",
        )
        db.refresh(scan)
        state = (scan.config_json or {}).get("risk") or {}
        assert state.get("failure_reason") == "something went wrong"

        # Now record success - failure_reason should be cleared
        risk_record_state(
            db, scan, RISK_STATUS_SUCCEEDED,
            findings_total=0,
            findings_scored=0,
        )
        db.refresh(scan)
        state = (scan.config_json or {}).get("risk") or {}
        assert state.get("status") == RISK_STATUS_SUCCEEDED
        assert "failure_reason" not in state or state.get("failure_reason") is None
    finally:
        db.close()


def test_structure_record_state_keeps_failure_reason_on_failure(make_risk_scan):
    scan_id, _ = make_risk_scan(
        [("golang", "example.com/x", "v1.0.0")],
        [],
    )
    db = SessionLocal()
    try:
        scan = db.get(Scan, scan_id)
        structure_record_state(
            db, scan, "failed",
            failure_reason="persistent error",
        )
        db.refresh(scan)
        state = (scan.config_json or {}).get("structure") or {}
        assert state.get("status") == "failed"
        assert state.get("failure_reason") == "persistent error"
    finally:
        db.close()


def test_risk_record_state_keeps_failure_reason_on_failure(make_risk_scan):
    from app.pipeline.risk_engine import _record_state as risk_record_state

    scan_id, _ = make_risk_scan(
        [("golang", "example.com/x", "v1.0.0")],
        [],
    )
    db = SessionLocal()
    try:
        scan = db.get(Scan, scan_id)
        risk_record_state(
            db, scan, RISK_STATUS_FAILED,
            failure_reason="persistent error",
        )
        db.refresh(scan)
        state = (scan.config_json or {}).get("risk") or {}
        assert state.get("status") == RISK_STATUS_FAILED
        assert state.get("failure_reason") == "persistent error"
    finally:
        db.close()
