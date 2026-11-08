"""Risk-scoring pipeline: idempotent per-scan risk evaluation.

Reads findings, vulnerabilities, role assignments, and hub-free structural
exposure from the database; writes ``risk_scores`` and ``evidence`` rows and
records phase state in ``scans.config_json['risk']``.

Never leaves the phase in ``running``: on any error it records ``failed``.
"""

from __future__ import annotations

import logging
from collections import defaultdict
from typing import Any

from sqlalchemy.orm import Session

from app.db.models import (
    Dependency,
    DependencyRoleAssignment,
    Evidence,
    Finding,
    RiskScore,
    Vulnerability,
)
from app.db.session import SessionLocal
from app.pipeline import fetch, structure
from app.risk import config
from app.risk.scoring import evidence_breakdown, score

logger = logging.getLogger(__name__)

RISK_STATUS_PENDING = "pending"
RISK_STATUS_RUNNING = "running"
RISK_STATUS_SUCCEEDED = "succeeded"
RISK_STATUS_FAILED = "failed"


def _record_state(
    db: Session,
    scan: Any,
    status: str,
    *,
    failure_reason: str | None = None,
    **details: Any,
) -> None:
    """Record risk-phase progress in ``scans.config_json['risk']``."""
    config_json = dict(scan.config_json or {})
    risk_state = dict(config_json.get("risk") or {})
    risk_state["status"] = status
    from datetime import datetime

    risk_state["updated_at"] = datetime.utcnow().isoformat()
    if status == RISK_STATUS_SUCCEEDED:
        # A succeeded step must not leave a stale failure_reason.
        risk_state.pop("failure_reason", None)
    if failure_reason is not None:
        risk_state["failure_reason"] = failure_reason[:8000]
    risk_state.update(details)
    config_json["risk"] = risk_state
    scan.config_json = config_json
    db.commit()


def risk_state(scan: Any) -> dict[str, Any]:
    """The recorded risk-phase state, for API responses."""
    return dict((scan.config_json or {}).get("risk") or {})


def _load_findings_with_vulns(
    db: Session, scan_id: int
) -> list[dict[str, Any]]:
    """Load every finding with its vulnerability and dependency info.

    Returns one dict per finding with keys: finding_id, dependency_version_id,
    package_name, version, ecosystem, osv_id, cve_id, advisory_key, summary,
    cvss_score, severity_label, epss_score, is_kev.
    """
    from app.db.models import DependencyVersion

    rows = (
        db.query(
            Finding.id,
            Finding.dependency_version_id,
            Dependency.package_name,
            DependencyVersion.version,
            Dependency.ecosystem,
            Vulnerability.osv_id,
            Vulnerability.cve_id,
            Vulnerability.summary,
            Vulnerability.cvss_score,
            Vulnerability.epss_score,
            Vulnerability.is_kev,
            Vulnerability.source_json,
        )
        .join(
            DependencyVersion,
            DependencyVersion.id == Finding.dependency_version_id,
        )
        .join(Dependency, Dependency.id == DependencyVersion.dependency_id)
        .join(Vulnerability, Vulnerability.id == Finding.vulnerability_id)
        .filter(Finding.scan_id == scan_id)
        .order_by(Finding.id)
        .all()
    )

    results: list[dict[str, Any]] = []
    for (
        finding_id,
        dv_id,
        package_name,
        version,
        ecosystem,
        osv_id,
        cve_id,
        summary,
        cvss_score,
        epss_score,
        is_kev,
        source_json,
    ) in rows:
        # severity_label lives in _depchain metadata within source_json
        severity_label = None
        if isinstance(source_json, dict):
            depchain = source_json.get("_depchain")
            if isinstance(depchain, dict):
                severity_label = depchain.get("severity_label")
        # Prefer the _depchain cvss_score if present (it records provenance),
        # otherwise fall back to the Vulnerability column.
        depchain_cvss = None
        if isinstance(source_json, dict):
            depchain = source_json.get("_depchain")
            if isinstance(depchain, dict):
                depchain_cvss = depchain.get("cvss_score")
        if depchain_cvss is not None:
            cvss_score = depchain_cvss
        results.append(
            {
                "finding_id": finding_id,
                "dependency_version_id": dv_id,
                "package_name": package_name,
                "version": version,
                "ecosystem": ecosystem,
                "osv_id": osv_id,
                "cve_id": cve_id,
                "advisory_key": cve_id or osv_id,
                "summary": summary,
                "cvss_score": cvss_score,
                "severity_label": severity_label,
                "epss_score": epss_score,
                "is_kev": bool(is_kev),
            }
        )
    return results


def _load_role_exposures(
    db: Session, scan_id: int
) -> dict[int, list[tuple[str, float]]]:
    """dependency_version_id -> [(role, structural_exposure), ...]."""
    from app.db.models import FunctionalRole

    rows = (
        db.query(
            DependencyRoleAssignment.dependency_version_id,
            FunctionalRole.slug,
            DependencyRoleAssignment.structural_exposure,
        )
        .join(FunctionalRole, FunctionalRole.id == DependencyRoleAssignment.functional_role_id)
        .filter(DependencyRoleAssignment.scan_id == scan_id)
        .all()
    )
    exposures: dict[int, list[tuple[str, float]]] = defaultdict(list)
    for dv_id, slug, exposure in rows:
        exposures[dv_id].append((slug, exposure or 0.0))
    return dict(exposures)


def _load_hub_free_exposures(scan: Any) -> dict[int, list[tuple[str, float]]]:
    """dependency_version_id -> [(role, exposure), ...] from structure state."""
    state = structure.structure_state(scan)
    hub_free = state.get("hub_free_exposure") or []
    result: dict[int, list[tuple[str, float]]] = defaultdict(list)
    for entry in hub_free:
        if isinstance(entry, (list, tuple)) and len(entry) == 3:
            dv_id = int(entry[0])
            role = str(entry[1])
            exposure = float(entry[2])
            result[dv_id].append((role, exposure))
    return dict(result)


def assign_risk(
    db: Session,
    scan: Any,
) -> dict[str, Any] | None:
    """Compute and store risk scores for all findings of one scan.

    Idempotent: deletes this scan's existing risk_scores/evidence first.
    Records phase state in ``config_json['risk']``; never leaves ``running``.
    """
    scan_id = scan.id

    if scan.status != fetch.STATUS_SUCCEEDED:
        _record_state(
            db,
            scan,
            RISK_STATUS_FAILED,
            failure_reason=(
                f"scan {scan_id} is '{scan.status}'; risk scoring requires a "
                f"successful fetch ('{fetch.STATUS_SUCCEEDED}')"
            ),
        )
        return None

    _record_state(db, scan, RISK_STATUS_RUNNING)

    try:
        findings = _load_findings_with_vulns(db, scan_id)
        role_exposures = _load_role_exposures(db, scan_id)
        hub_free_exposures = _load_hub_free_exposures(scan)

        # Idempotent: remove this scan's old risk rows first.
        finding_ids = [f["finding_id"] for f in findings]
        if finding_ids:
            db.query(Evidence).filter(
                Evidence.risk_score_id.in_(
                    db.query(RiskScore.id).filter(
                        RiskScore.finding_id.in_(finding_ids)
                    )
                )
            ).delete(synchronize_session=False)
            db.query(RiskScore).filter(
                RiskScore.finding_id.in_(finding_ids)
            ).delete(synchronize_session=False)
        db.flush()

        scored: list[dict[str, Any]] = []
        counts_by_basis: dict[str, int] = defaultdict(int)
        unscored: list[dict[str, Any]] = []
        context_unknown_count = 0
        kev_floor_count = 0

        for finding in findings:
            dv_id = finding["dependency_version_id"]
            all_roles = role_exposures.get(dv_id, [])
            hub_free_roles = hub_free_exposures.get(dv_id, [])

            result = score(
                finding_id=finding["finding_id"],
                cvss_score=finding["cvss_score"],
                severity_label=finding["severity_label"],
                epss_score=finding["epss_score"],
                is_kev=finding["is_kev"],
                role_exposures=all_roles,
                hub_free_exposures=hub_free_roles if hub_free_roles else None,
            )

            if result.severity_basis == "unscored":
                counts_by_basis["unscored"] += 1
                unscored.append(
                    {
                        "finding_id": finding["finding_id"],
                        "package_name": finding["package_name"],
                        "version": finding["version"],
                        "ecosystem": finding["ecosystem"],
                        "osv_id": finding["osv_id"],
                        "advisory_key": finding["advisory_key"],
                    }
                )
                continue

            counts_by_basis[result.severity_basis] += 1
            if not result.context_known:
                context_unknown_count += 1
            if result.kev_floor_applied:
                kev_floor_count += 1

            risk_score = RiskScore(
                finding_id=finding["finding_id"],
                base_severity_component=result.base_severity_component,
                exploitability_component=result.exploitability_component,
                role_multiplier=result.role_multiplier,
                exposure_multiplier=result.exposure_multiplier,
                final_score=result.final_score,
            )
            db.add(risk_score)
            db.flush()

            evidence = Evidence(
                risk_score_id=risk_score.id,
                evidence_type="breakdown",
                content=evidence_breakdown(result),
            )
            db.add(evidence)

            scored.append(
                {
                    "finding_id": finding["finding_id"],
                    "package_name": finding["package_name"],
                    "version": finding["version"],
                    "ecosystem": finding["ecosystem"],
                    "osv_id": finding["osv_id"],
                    "cve_id": finding["cve_id"],
                    "advisory_key": finding["advisory_key"],
                    "summary": finding["summary"],
                    "cvss_score": finding["cvss_score"],
                    "severity_label": finding["severity_label"],
                    "severity_basis": result.severity_basis,
                    "s_component": result.s_component,
                    "c_component": result.c_component,
                    "context_known": result.context_known,
                    "roles": [
                        {
                            "role": c.role,
                            "weight": c.weight,
                            "exposure": c.exposure,
                            "product": c.product,
                        }
                        for c in result.role_contributions
                    ],
                    "role_multiplier": result.role_multiplier,
                    "exposure_multiplier": result.exposure_multiplier,
                    "base_severity_component": result.base_severity_component,
                    "exploitability_component": result.exploitability_component,
                    "epss_score": finding["epss_score"],
                    "epss_known": result.epss_known,
                    "is_kev": finding["is_kev"],
                    "final_score": result.final_score,
                    "kev_floor_applied": result.kev_floor_applied,
                    "hub_free_score": result.hub_free_score,
                    "cvss_only_score": result.cvss_only_score,
                    "explanation": result.explanation,
                }
            )

        db.commit()

        # Provenance.
        structure_state = structure.structure_state(scan)
        provenance = {
            "formula_version": config.FORMULA_VERSION,
            "config_sha256": config.config_sha256(),
            "structure_state_version": structure_state.get("provenance", {}),
            "weights": dict(config.ROLE_WEIGHTS),
            "context_unknown": config.CONTEXT_UNKNOWN,
            "kev_floor": config.KEV_FLOOR,
        }

        state_details = {
            "findings_total": len(findings),
            "findings_scored": len(scored),
            "counts_by_severity_basis": dict(counts_by_basis),
            "unscored_count": len(unscored),
            "unscored": unscored[:50],
            "context_unknown_count": context_unknown_count,
            "kev_floor_count": kev_floor_count,
            "provenance": provenance,
        }
        _record_state(db, scan, RISK_STATUS_SUCCEEDED, **state_details)

        return {
            "scan_id": scan_id,
            "status": RISK_STATUS_SUCCEEDED,
            "findings_total": len(findings),
            "findings_scored": len(scored),
            "scored": scored,
            "unscored": unscored,
            "counts_by_severity_basis": dict(counts_by_basis),
            "context_unknown_count": context_unknown_count,
            "kev_floor_count": kev_floor_count,
        }
    except Exception:  # noqa: BLE001 - never leave the phase 'running'
        db.rollback()
        logger.exception("Risk scoring failed for scan %s", scan_id)
        _record_state(
            db,
            scan,
            RISK_STATUS_FAILED,
            failure_reason=f"risk scoring failed",
        )
        return None
