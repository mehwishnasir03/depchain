"""Tests for the risk-scoring pipeline: pure scoring properties and DB idempotency.

Pure scoring tests use Hypothesis properties. DB-backed tests follow the
fixture style of test_vuln_match.py (make_scan factory, separate-session
cleanup). Package-level variant tests inject a fake go-list graph via
``go_graph.GoMetadata`` so no Docker is needed.
"""

from __future__ import annotations

import itertools
import json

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
from app.pipeline import go_graph, structure
from app.pipeline.risk_engine import (
    APPLIC_NONE_COMPILED,
    APPLIC_SOME_COMPILED,
    APPLIC_UNAVAILABLE,
    APPLIC_COMPILED_UNREACHED,
    assign_risk,
    RISK_STATUS_FAILED,
    RISK_STATUS_RUNNING,
    RISK_STATUS_SUCCEEDED,
)
from app.risk.config import NOT_COMPILED_CONTEXT, ROLE_WEIGHTS, config_sha256
from app.risk.scoring import evidence_breakdown, pkg_level_score, score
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


def _pkg(import_path, module=None, imports=(), main=False, version="v1.0.0"):
    package = {"ImportPath": import_path}
    if imports:
        package["Imports"] = list(imports)
    if module is not None:
        package["Module"] = {"Path": module, "Main": main, "Version": version}
    return package


def _stream(packages):
    return "\n".join(json.dumps(p) for p in packages)


def _fake_graph_listing(compiled_paths):
    """Build a go-list JSON stream containing exactly ``compiled_paths``."""
    packages = []
    for p in compiled_paths:
        packages.append(_pkg(p, module=p, main=False, version="v1.0.0"))
    packages.append(_pkg("example.com/node", module="example.com/node", main=True, version=""))
    return _stream(packages)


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
                # Add affected section with import paths when provided
                if rec.get("affected_paths"):
                    dep_name = None
                    for _eco, _name, _ver in dependencies:
                        dep_name = _name
                    source_json["affected"] = [
                        {
                            "package": {
                                "name": dep_name or rec["osv_id"],
                                "purl": f"pkg:golang/{dep_name or rec['osv_id']}",
                                "ecosystem": "Go",
                            },
                            "ecosystem_specific": {
                                "imports": [
                                    {"path": path, "symbols": []}
                                    for path in rec["affected_paths"]
                                ]
                            },
                        }
                    ]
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


def _set_vuln_succeeded(db, scan_id):
    scan = db.get(Scan, scan_id)
    config = dict(scan.config_json or {})
    config["vuln"] = {"status": "succeeded", "findings_total": 2}
    scan.config_json = config
    db.commit()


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
# Package-level variant unit tests (pure scoring)
# ---------------------------------------------------------------------------

def test_pkg_none_compiled_lowers_score_vs_some_compiled():
    """none_compiled (C=0.0) must yield a lower score than some_compiled
    (C>0) for the same S."""
    cvss = 5.0
    s = cvss / 10.0  # 0.5

    # none_compiled: C = 0.0 -> final = 10 * 0.5 * (0.5 + 0) = 2.5
    none_result = pkg_level_score(
        finding_id=0,
        cvss_score=cvss,
        severity_label=None,
        epss_score=None,
        is_kev=False,
        applicability=APPLIC_NONE_COMPILED,
        package_role_exposures=None,
        role_exposures=[("consensus", 1.0)],
    )
    assert none_result.c_component == NOT_COMPILED_CONTEXT
    assert none_result.pkg_level_score == 2.5

    # some_compiled: C from package_role_exposures, consensus at distance 1 -> exposure 1.0 -> C=1.0
    some_result = pkg_level_score(
        finding_id=0,
        cvss_score=cvss,
        severity_label=None,
        epss_score=None,
        is_kev=False,
        applicability=APPLIC_SOME_COMPILED,
        package_role_exposures=[("consensus", 1.0)],
        role_exposures=[("consensus", 1.0)],
    )
    assert some_result.c_component == 1.0
    assert some_result.pkg_level_score == 10.0 * 0.5 * (0.5 + 0.5 * 1.0)  # 7.5

    assert none_result.pkg_level_score < some_result.pkg_level_score


def test_pkg_unavailable_equals_module_level():
    """unavailable must produce the same final score as the module-level v1
    result (same role exposures -> same C -> same final)."""
    module_result = score(
        finding_id=0,
        cvss_score=6.0,
        severity_label=None,
        epss_score=None,
        is_kev=False,
        role_exposures=[("consensus", 1.0)],
        hub_free_exposures=None,
    )

    pkg_result = pkg_level_score(
        finding_id=0,
        cvss_score=6.0,
        severity_label=None,
        epss_score=None,
        is_kev=False,
        applicability=APPLIC_UNAVAILABLE,
        package_role_exposures=None,
        role_exposures=[("consensus", 1.0)],
    )

    assert pkg_result.pkg_level_score == module_result.final_score
    assert pkg_result.c_component == module_result.c_component
    assert pkg_result.pkg_applicability == APPLIC_UNAVAILABLE


def test_pkg_v1_final_score_unchanged():
    """The v1 final_score must be identical whether or not the package-level
    variant is computed."""
    module = score(
        finding_id=0,
        cvss_score=7.5,
        severity_label=None,
        epss_score=0.1,
        is_kev=False,
        role_exposures=[("consensus", 1.0)],
        hub_free_exposures=None,
    )

    pkg = pkg_level_score(
        finding_id=0,
        cvss_score=7.5,
        severity_label=None,
        epss_score=0.1,
        is_kev=False,
        applicability=APPLIC_SOME_COMPILED,
        package_role_exposures=[("consensus", 0.5)],
        role_exposures=[("consensus", 1.0)],
    )

    # v1 fields must be identical
    assert pkg.final_score == module.final_score
    assert pkg.s_component == module.s_component
    assert pkg.kev_floor_applied == module.kev_floor_applied
    assert pkg.severity_basis == module.severity_basis


def test_pkg_kev_not_compiled_flag():
    """kev_not_compiled must be True when is_kev and applicability is
    none_compiled."""
    result = pkg_level_score(
        finding_id=0,
        cvss_score=1.0,
        severity_label=None,
        epss_score=None,
        is_kev=True,
        applicability=APPLIC_NONE_COMPILED,
        package_role_exposures=None,
        role_exposures=[],
    )
    assert result.pkg_kev_not_compiled is True
    assert result.pkg_level_score >= 7.0  # KEV floor applies

    # not none_compiled -> flag is False
    result2 = pkg_level_score(
        finding_id=0,
        cvss_score=1.0,
        severity_label=None,
        epss_score=None,
        is_kev=True,
        applicability=APPLIC_SOME_COMPILED,
        package_role_exposures=[("consensus", 1.0)],
        role_exposures=[("consensus", 1.0)],
    )
    assert result2.pkg_kev_not_compiled is False


def test_evidence_breakdown_contains_pkg_fields():
    result = pkg_level_score(
        finding_id=0,
        cvss_score=5.0,
        severity_label=None,
        epss_score=None,
        is_kev=False,
        applicability=APPLIC_NONE_COMPILED,
        package_role_exposures=None,
        role_exposures=[("consensus", 1.0)],
    )
    eb = evidence_breakdown(result)
    assert "pkg_level_score" in eb
    assert "pkg_applicability" in eb
    assert "pkg_kev_not_compiled" in eb
    assert "pkg_role_contributions" in eb
    assert eb["pkg_applicability"] == APPLIC_NONE_COMPILED
    assert eb["pkg_kev_not_compiled"] is False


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


def test_regression_none_compiled_must_use_zero_context():
    """none_compiled must use C = NOT_COMPILED_CONTEXT (0.0), not the
    module-level context. Bug: treating none_compiled as some_compiled
    would use package exposures instead of 0.0."""
    result = pkg_level_score(
        finding_id=0,
        cvss_score=5.0,
        severity_label=None,
        epss_score=None,
        is_kev=False,
        applicability=APPLIC_NONE_COMPILED,
        package_role_exposures=[("consensus", 1.0)],  # should be IGNORED
        role_exposures=[("consensus", 1.0)],
    )
    assert result.c_component == NOT_COMPILED_CONTEXT
    assert result.pkg_level_score == 2.5  # 10 * 0.5 * 0.5 = 2.5


def test_regression_unavailable_must_use_module_level():
    """unavailable must use the module-level result (same final_score as v1).
    Bug: treating unavailable as none_compiled would drop C to 0.0."""
    module = score(
        finding_id=0,
        cvss_score=6.0,
        severity_label=None,
        epss_score=None,
        is_kev=False,
        role_exposures=[("consensus", 1.0)],
        hub_free_exposures=None,
    )
    result = pkg_level_score(
        finding_id=0,
        cvss_score=6.0,
        severity_label=None,
        epss_score=None,
        is_kev=False,
        applicability=APPLIC_UNAVAILABLE,
        package_role_exposures=None,
        role_exposures=[("consensus", 1.0)],
    )
    assert result.pkg_level_score == module.final_score
    assert result.pkg_applicability == APPLIC_UNAVAILABLE


def test_regression_v1_final_score_must_not_change():
    """The package-level variant must never change the stored v1 final_score.
    Bug: letting pkg_level_score overwrite final_score would change stored
    values."""
    module = score(
        finding_id=0,
        cvss_score=7.5,
        severity_label=None,
        epss_score=0.1,
        is_kev=False,
        role_exposures=[("consensus", 1.0)],
        hub_free_exposures=None,
    )
    result = pkg_level_score(
        finding_id=0,
        cvss_score=7.5,
        severity_label=None,
        epss_score=0.1,
        is_kev=False,
        applicability=APPLIC_SOME_COMPILED,
        package_role_exposures=[("consensus", 0.1)],  # very low exposure
        role_exposures=[("consensus", 1.0)],
    )
    assert result.final_score == module.final_score  # v1 unchanged
    assert result.pkg_level_score != module.final_score  # pkg differs


# ---------------------------------------------------------------------------
# DB-backed idempotency tests (new assign_risk signature: scan_id + injected metadata)
# ---------------------------------------------------------------------------

def test_assign_risk_idempotent_no_duplicates(make_risk_scan):
    """Running assign_risk twice leaves the same rows (no duplicates)."""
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

    # Inject a fake graph so the Docker call is skipped
    metadata = go_graph.GoMetadata(
        gomod="module example.com/node\n",
        graph="",
        listing=_fake_graph_listing(["example.com/pkg1", "example.com/pkg2"]),
    )

    result = assign_risk(scan_id=scan_id, metadata=metadata)
    assert result is not None
    assert result["status"] == RISK_STATUS_SUCCEEDED
    assert len(result.get("unscored", [])) == 0

    db = SessionLocal()
    try:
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
        result2 = assign_risk(scan_id=scan_id, metadata=metadata)
        assert result2 is not None
        assert result2["status"] == RISK_STATUS_SUCCEEDED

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
    """Unscored findings (no CVSS, no label) get no risk_scores row."""
    vuln_records = [
        {"osv_id": "GO-2026-0003", "cve_id": None,
         "cvss_score": None, "severity_label": None, "epss_score": None,
         "is_kev": False, "summary": "unscored"},
    ]
    scan_id, dv_ids = make_risk_scan(
        [("golang", "example.com/unscored", "v1.0.0")],
        vuln_records,
    )

    metadata = go_graph.GoMetadata(
        gomod="module example.com/node\n",
        graph="",
        listing=_fake_graph_listing(["example.com/unscored"]),
    )

    result = assign_risk(scan_id=scan_id, metadata=metadata)
    assert result is not None
    assert result["status"] == RISK_STATUS_SUCCEEDED
    assert len(result.get("unscored", [])) == 1

    db = SessionLocal()
    try:
        risk_rows = db.query(RiskScore).filter(
            RiskScore.finding_id.in_(
                db.query(Finding.id).filter(Finding.scan_id == scan_id)
            )
        ).all()
        assert len(risk_rows) == 0, "unscored finding should have no risk row"
    finally:
        db.close()


def test_every_risk_row_has_exactly_one_evidence_row(make_risk_scan):
    """Every risk_scores row has exactly one breakdown evidence row."""
    vuln_records = [
        {"osv_id": "GO-2026-0004", "cve_id": "CVE-2026-0004",
         "cvss_score": 6.0, "severity_label": None, "epss_score": 0.2,
         "is_kev": False, "summary": "test"},
    ]
    scan_id, dv_ids = make_risk_scan(
        [("golang", "example.com/onedep", "v1.0.0")],
        vuln_records,
    )

    metadata = go_graph.GoMetadata(
        gomod="module example.com/node\n",
        graph="",
        listing=_fake_graph_listing(["example.com/onedep"]),
    )

    result = assign_risk(scan_id=scan_id, metadata=metadata)
    assert result is not None
    assert result["status"] == RISK_STATUS_SUCCEEDED

    db = SessionLocal()
    try:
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
    """Re-running assign_risk replaces rows when the score input changes."""
    vuln_records = [
        {"osv_id": "GO-2026-0005", "cve_id": "CVE-2026-0005",
         "cvss_score": 5.0, "severity_label": None, "epss_score": 0.1,
         "is_kev": False, "summary": "test initial"},
    ]
    scan_id, dv_ids = make_risk_scan(
        [("golang", "example.com/change", "v1.0.0")],
        vuln_records,
    )

    metadata = go_graph.GoMetadata(
        gomod="module example.com/node\n",
        graph="",
        listing=_fake_graph_listing(["example.com/change"]),
    )

    db = SessionLocal()
    try:
        scan = db.get(Scan, scan_id)
        config = dict(scan.config_json or {})
        config["vuln"] = {"status": "succeeded", "findings_total": 1}
        scan.config_json = config
        db.commit()

        result1 = assign_risk(scan_id=scan_id, metadata=metadata)
        assert result1 is not None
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

        result2 = assign_risk(scan_id=scan_id, metadata=metadata)
        assert result2 is not None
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
    """A failed risk run must set status to 'failed', never leave 'running'."""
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

        result = assign_risk(scan_id=scan.id)
        assert result is None

        # Re-query from a fresh session since assign_risk committed in its own
        # session; the test's scan object is stale.
        db2 = SessionLocal()
        try:
            scan2 = db2.get(Scan, scan.id)
            risk_state = (scan2.config_json or {}).get("risk") or {}
            assert risk_state.get("status") == RISK_STATUS_FAILED, (
                f"expected failed, got {risk_state.get('status')}"
            )
            assert risk_state.get("status") != RISK_STATUS_RUNNING
        finally:
            db2.close()
    finally:
        db.close()


def test_pkg_none_compiled_in_db(make_risk_scan):
    """DB-backed: none_compiled applicability lowers pkg_level_score vs v1."""
    vuln_records = [
        {"osv_id": "GO-2026-0006", "cve_id": "CVE-2026-0006",
         "cvss_score": 6.0, "severity_label": None, "epss_score": None,
         "is_kev": False, "summary": "test",
         "affected_paths": ["golang.org/x/crypto/ssh"]},
    ]
    scan_id, dv_ids = make_risk_scan(
        [("golang", "golang.org/x/crypto", "v1.0.0")],
        vuln_records,
    )

    # Graph does NOT contain golang.org/x/crypto/ssh -> none_compiled
    metadata = go_graph.GoMetadata(
        gomod="module golang.org/x/crypto\n",
        graph="",
        listing=_fake_graph_listing(["golang.org/x/crypto"]),
    )

    result = assign_risk(scan_id=scan_id, metadata=metadata)
    assert result is not None
    assert result["status"] == RISK_STATUS_SUCCEEDED

    db = SessionLocal()
    try:
        ev = db.query(Evidence).join(
            RiskScore, RiskScore.id == Evidence.risk_score_id
        ).filter(RiskScore.finding_id.in_(
            db.query(Finding.id).filter(Finding.scan_id == scan_id)
        )).first()
        assert ev is not None
        content = ev.content or {}
        assert content.get("pkg_applicability") == APPLIC_NONE_COMPILED
        # none_compiled: C=0.0 -> pkg_level = 10 * 0.6 * 0.5 = 3.0 (vs v1 C=1.0 -> 7.5)
        assert content.get("pkg_level_score") == 3.0
        assert content.get("pkg_level_score") < result["scored"][0]["final_score"]
    finally:
        db.close()


def test_graph_unparseable_metadata_unavailable(make_risk_scan):
    """Graph listing that cannot be parsed -> all findings 'unavailable',
    v1 scores unchanged, warning stored."""
    vuln_records = [
        {"osv_id": "GO-2026-0007", "cve_id": "CVE-2026-0007",
         "cvss_score": 6.0, "severity_label": None, "epss_score": None,
         "is_kev": False, "summary": "test",
         "affected_paths": ["golang.org/x/crypto/ssh"]},
    ]
    scan_id, dv_ids = make_risk_scan(
        [("golang", "example.com/pkg", "v1.0.0")],
        vuln_records,
    )

    # Metadata with unparseable listing
    metadata = go_graph.GoMetadata(
        gomod="module example.com/node\n",
        graph="",
        listing="not valid json at all",
    )

    result = assign_risk(scan_id=scan_id, metadata=metadata)
    assert result is not None
    assert result["status"] == RISK_STATUS_SUCCEEDED
    assert "warnings" in result
    assert any("graph" in w.lower() for w in result["warnings"])

    db = SessionLocal()
    try:
        ev = db.query(Evidence).join(
            RiskScore, RiskScore.id == Evidence.risk_score_id
        ).filter(RiskScore.finding_id.in_(
            db.query(Finding.id).filter(Finding.scan_id == scan_id)
        )).first()
        assert ev is not None
        content = ev.content or {}
        assert content.get("pkg_applicability") == APPLIC_UNAVAILABLE
        # v1 final_score unchanged by unavailability
        rs = db.query(RiskScore).filter(
            RiskScore.finding_id.in_(
                db.query(Finding.id).filter(Finding.scan_id == scan_id)
            )
        ).first()
        assert rs is not None
        assert rs.final_score == result["scored"][0]["final_score"]
    finally:
        db.close()


def test_docker_client_raises_unavailable(make_risk_scan):
    """docker_client that raises -> all findings 'unavailable', step still
    succeeds."""
    vuln_records = [
        {"osv_id": "GO-2026-0008", "cve_id": "CVE-2026-0008",
         "cvss_score": 6.0, "severity_label": None, "epss_score": None,
         "is_kev": False, "summary": "test",
         "affected_paths": ["golang.org/x/crypto/ssh"]},
    ]
    scan_id, dv_ids = make_risk_scan(
        [("golang", "example.com/pkg", "v1.0.0")],
        vuln_records,
    )

    class _BadDocker:
        def _docker_client(self):
            raise RuntimeError("docker daemon gone")

    result = assign_risk(
        scan_id=scan_id, docker_client=_BadDocker()
    )
    assert result is not None
    assert result["status"] == RISK_STATUS_SUCCEEDED
    assert "warnings" in result

    db = SessionLocal()
    try:
        ev = db.query(Evidence).join(
            RiskScore, RiskScore.id == Evidence.risk_score_id
        ).filter(RiskScore.finding_id.in_(
            db.query(Finding.id).filter(Finding.scan_id == scan_id)
        )).first()
        assert ev is not None
        content = ev.content or {}
        assert content.get("pkg_applicability") == APPLIC_UNAVAILABLE
    finally:
        db.close()


def test_compiled_but_unreached(make_risk_scan):
    """Paths compiled in graph but no zone reaches them ->
    applicability 'compiled_unreached', counted separately."""
    vuln_records = [
        {"osv_id": "GO-2026-0009", "cve_id": "CVE-2026-0009",
         "cvss_score": 6.0, "severity_label": None, "epss_score": None,
         "is_kev": False, "summary": "test",
         "affected_paths": ["example.com/unreachedpkg"]},
    ]
    scan_id, dv_ids = make_risk_scan(
        [("golang", "example.com/unreachedpkg", "v1.0.0")],
        vuln_records,
    )

    # Graph contains example.com/unreachedpkg, but no zone seeds reach it
    # (no first-party package matches any zone pattern, so distances are
    # empty -> compiled_unreached).
    metadata = go_graph.GoMetadata(
        gomod="module example.com/unreachedpkg\n",
        graph="",
        listing=_fake_graph_listing(["example.com/unreachedpkg"]),
    )

    # Set release version_tag to a layout that exists so zones load
    db = SessionLocal()
    try:
        scan = db.get(Scan, scan_id)
        release = db.get(Release, scan.release_id)
        release.version_tag = "v1.17.6"
        db.commit()
    finally:
        db.close()

    result = assign_risk(scan_id=scan_id, metadata=metadata)
    assert result is not None
    assert result["status"] == RISK_STATUS_SUCCEEDED
    applic = result.get("applicability_counts", {})
    assert applic.get("compiled_unreached", 0) >= 1

    db = SessionLocal()
    try:
        ev = db.query(Evidence).join(
            RiskScore, RiskScore.id == Evidence.risk_score_id
        ).filter(RiskScore.finding_id.in_(
            db.query(Finding.id).filter(Finding.scan_id == scan_id)
        )).first()
        assert ev is not None
        content = ev.content or {}
        assert content.get("pkg_applicability") == APPLIC_COMPILED_UNREACHED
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
        structure_record_state(
            db, scan, "failed",
            failure_reason="something went wrong",
        )
        db.refresh(scan)
        state = (scan.config_json or {}).get("structure") or {}
        assert state.get("failure_reason") == "something went wrong"

        structure_record_state(
            db, scan, "succeeded",
            assignments=0,
        )
        db.refresh(scan)
        state = (scan.config_json or {}).get("structure") or {}
        assert state.get("status") == "succeeded"
        assert state.get("failure_reason") is None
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
        risk_record_state(
            db, scan, RISK_STATUS_FAILED,
            failure_reason="something went wrong",
        )
        db.refresh(scan)
        state = (scan.config_json or {}).get("risk") or {}
        assert state.get("failure_reason") == "something went wrong"

        risk_record_state(
            db, scan, RISK_STATUS_SUCCEEDED,
            findings_total=0,
            findings_scored=0,
        )
        db.refresh(scan)
        state = (scan.config_json or {}).get("risk") or {}
        assert state.get("status") == RISK_STATUS_SUCCEEDED
        assert state.get("failure_reason") is None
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


# ---------------------------------------------------------------------------
# Module ownership + alias merge tests (offline, injected fake graph)
# ---------------------------------------------------------------------------

def test_xnet_stdlib_paths_filtered_by_module(make_risk_scan):
    """An x/net advisory listing both golang.org/x/net/http2 (own) and
    net/http (stdlib) is classified by the x/net path only; stdlib paths go
    to affected_paths_other_modules but are ignored for applicability."""
    vuln_records = [
        {"osv_id": "GO-2026-5026", "cve_id": "CVE-2026-39821",
         "cvss_score": 9.6, "severity_label": None, "epss_score": None,
         "is_kev": False, "summary": "x/net idna",
         "affected_paths": ["golang.org/x/net/idna", "net/http"]},
    ]
    scan_id, dv_ids = make_risk_scan(
        [("golang", "golang.org/x/net", "v0.0.0-20220607020251-c690dde0001d")],
        vuln_records,
    )

    # Graph contains golang.org/x/net/idna (compiled) but NOT net/http (stdlib,
    # module=None). Module filtering excludes net/http.
    metadata = go_graph.GoMetadata(
        gomod="module golang.org/x/net\n",
        graph="",
        listing=_fake_graph_listing(["golang.org/x/net/idna"]),
    )

    result = assign_risk(scan_id=scan_id, metadata=metadata)
    assert result is not None
    assert result["status"] == RISK_STATUS_SUCCEEDED

    db = SessionLocal()
    try:
        ev = db.query(Evidence).join(
            RiskScore, RiskScore.id == Evidence.risk_score_id
        ).filter(RiskScore.finding_id.in_(
            db.query(Finding.id).filter(Finding.scan_id == scan_id)
        )).first()
        assert ev is not None
        content = ev.content or {}
        # Module filtering: only golang.org/x/net/idna is own; net/http is other
        assert "golang.org/x/net/idna" in content.get("affected_paths_own", [])
        assert "net/http" in content.get("affected_paths_other_modules", [])
        # Classified by x/net path only (some_compiled)
        assert content.get("pkg_applicability") == APPLIC_SOME_COMPILED
    finally:
        db.close()


def test_stdlib_only_paths_unavailable(make_risk_scan):
    """An advisory whose affected paths are all stdlib (no own-module paths)
    is classified 'unavailable'."""
    vuln_records = [
        {"osv_id": "GO-2026-9999", "cve_id": "CVE-2026-9999",
         "cvss_score": 8.0, "severity_label": None, "epss_score": None,
         "is_kev": False, "summary": "stdlib only",
         "affected_paths": ["net/http", "net/http/internal/http2"]},
    ]
    scan_id, dv_ids = make_risk_scan(
        [("golang", "golang.org/x/net", "v0.0.0-20220607020251-c690dde0001d")],
        vuln_records,
    )

    metadata = go_graph.GoMetadata(
        gomod="module golang.org/x/net\n",
        graph="",
        listing=_fake_graph_listing(["golang.org/x/net/idna"]),
    )

    result = assign_risk(scan_id=scan_id, metadata=metadata)
    assert result is not None
    assert result["status"] == RISK_STATUS_SUCCEEDED

    db = SessionLocal()
    try:
        ev = db.query(Evidence).join(
            RiskScore, RiskScore.id == Evidence.risk_score_id
        ).filter(RiskScore.finding_id.in_(
            db.query(Finding.id).filter(Finding.scan_id == scan_id)
        )).first()
        assert ev is not None
        content = ev.content or {}
        assert content.get("pkg_applicability") == APPLIC_UNAVAILABLE
        # Both stdlib paths go to other_modules
        assert "net/http" in content.get("affected_paths_other_modules", [])
        assert "net/http/internal/http2" in content.get("affected_paths_other_modules", [])
        assert content.get("affected_paths_own") == []
    finally:
        db.close()


def test_alias_merge_union_paths(make_risk_scan):
    """Two alias records for the same advisory (same advisory_key) merge their
    own-module paths; both findings use the union."""
    vuln_records = [
        {"osv_id": "GHSA-xxx-1", "cve_id": "CVE-2026-1111",
         "cvss_score": 7.0, "severity_label": None, "epss_score": None,
         "is_kev": False, "summary": "alias 1",
         "affected_paths": ["golang.org/x/net/idna"]},
        {"osv_id": "GHSA-xxx-2", "cve_id": "CVE-2026-1111",
         "cvss_score": None, "severity_label": "HIGH", "epss_score": None,
         "is_kev": False, "summary": "alias 2",
         "affected_paths": ["golang.org/x/net/ipv4"]},
    ]
    scan_id, dv_ids = make_risk_scan(
        [("golang", "golang.org/x/net", "v0.0.0-20220607020251-c690dde0001d")],
        vuln_records,
    )

    # Graph contains both paths
    metadata = go_graph.GoMetadata(
        gomod="module golang.org/x/net\n",
        graph="",
        listing=_fake_graph_listing([
            "golang.org/x/net/idna",
            "golang.org/x/net/ipv4",
        ]),
    )

    result = assign_risk(scan_id=scan_id, metadata=metadata)
    assert result is not None
    assert result["status"] == RISK_STATUS_SUCCEEDED

    db = SessionLocal()
    try:
        evs = db.query(Evidence).join(
            RiskScore, RiskScore.id == Evidence.risk_score_id
        ).filter(RiskScore.finding_id.in_(
            db.query(Finding.id).filter(Finding.scan_id == scan_id)
        )).all()
        assert len(evs) == 2  # both findings scored (alias 1 has cvss, alias 2 has label)
        for ev in evs:
            content = ev.content or {}
            # Both findings see the union of own-module paths
            assert "golang.org/x/net/idna" in content.get("affected_paths_own", [])
            assert "golang.org/x/net/ipv4" in content.get("affected_paths_own", [])
            # Both classified some_compiled (union has compiled paths)
            assert content.get("pkg_applicability") == APPLIC_SOME_COMPILED
    finally:
        db.close()


def test_v1_unchanged_with_module_filter(make_risk_scan):
    """Module filtering of affected paths never changes the stored v1
    final_score."""
    vuln_records = [
        {"osv_id": "GO-2026-8888", "cve_id": "CVE-2026-8888",
         "cvss_score": 5.0, "severity_label": None, "epss_score": None,
         "is_kev": False, "summary": "v1 unchanged",
         "affected_paths": ["golang.org/x/crypto/ssh"]},
    ]
    scan_id, dv_ids = make_risk_scan(
        [("golang", "example.com/pkg", "v1.0.0")],
        vuln_records,
    )

    metadata = go_graph.GoMetadata(
        gomod="module example.com/node\n",
        graph="",
        listing=_fake_graph_listing(["example.com/pkg"]),
    )

    result = assign_risk(scan_id=scan_id, metadata=metadata)
    assert result is not None
    assert result["status"] == RISK_STATUS_SUCCEEDED

    db = SessionLocal()
    try:
        rs = db.query(RiskScore).join(
            Finding, Finding.id == RiskScore.finding_id
        ).filter(Finding.scan_id == scan_id).first()
        assert rs is not None
        # v1 final_score is the score from score(), not pkg_level_score
        assert rs.final_score == result["scored"][0]["final_score"]
    finally:
        db.close()


def test_module_prefix_boundary(make_risk_scan):
    """Module prefix must not over-match: 'golang.org/x/netutil' must not be
    treated as own for module 'golang.org/x/net'. Bug: startswith(module_name)
    without trailing '/' over-matches."""
    vuln_records = [
        {"osv_id": "GO-2026-7777", "cve_id": "CVE-2026-7777",
         "cvss_score": 6.0, "severity_label": None, "epss_score": None,
         "is_kev": False, "summary": "prefix boundary",
         "affected_paths": ["golang.org/x/netutil/something"]},
    ]
    scan_id, dv_ids = make_risk_scan(
        [("golang", "golang.org/x/net", "v0.0.0-20220607020251-c690dde0001d")],
        vuln_records,
    )

    # Graph contains golang.org/x/netutil/something (different module)
    metadata = go_graph.GoMetadata(
        gomod="module golang.org/x/net\n",
        graph="",
        listing=_fake_graph_listing([
            "golang.org/x/netutil/something",
        ]),
    )

    result = assign_risk(scan_id=scan_id, metadata=metadata)
    assert result is not None
    assert result["status"] == RISK_STATUS_SUCCEEDED

    db = SessionLocal()
    try:
        ev = db.query(Evidence).join(
            RiskScore, RiskScore.id == Evidence.risk_score_id
        ).filter(RiskScore.finding_id.in_(
            db.query(Finding.id).filter(Finding.scan_id == scan_id)
        )).first()
        assert ev is not None
        content = ev.content or {}
        # x/netutil/something is NOT own for module golang.org/x/net
        assert content.get("affected_paths_own") == []
        assert "golang.org/x/netutil/something" in content.get("affected_paths_other_modules", [])
        # No own paths → unavailable
        assert content.get("pkg_applicability") == APPLIC_UNAVAILABLE
    finally:
        db.close()


# ---------------------------------------------------------------------------
# failure_reason clearing tests
# ---------------------------------------------------------------------------
