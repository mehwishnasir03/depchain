"""Load a scan's scored findings as plain dicts, one per (dependency version, advisory).

Shared by the AI explanations and the upgrade advisor. Read-only.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from app.db.models import (
    Dependency,
    DependencyVersion,
    Evidence,
    Finding,
    RiskScore,
    Vulnerability,
)
from app.pipeline import vuln_match


def scored_findings(db: Session, scan_id: int, with_source: bool = False) -> list[dict[str, Any]]:
    """All scored findings of a scan, highest score first, one per (dependency version, advisory)."""
    rows = (
        db.query(
            Finding.id,
            DependencyVersion.id,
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
            RiskScore.final_score,
            Evidence.content,
        )
        .join(Vulnerability, Vulnerability.id == Finding.vulnerability_id)
        .join(DependencyVersion, DependencyVersion.id == Finding.dependency_version_id)
        .join(Dependency, Dependency.id == DependencyVersion.dependency_id)
        .join(RiskScore, RiskScore.finding_id == Finding.id)
        .outerjoin(Evidence, Evidence.risk_score_id == RiskScore.id)
        .filter(Finding.scan_id == scan_id)
        .all()
    )
    best: dict[tuple[int, str], dict[str, Any]] = {}
    for (fid, dv_id, pkg, version, eco, osv_id, cve_id, summary, cvss, epss,
         is_kev, source_json, final, content) in rows:
        content = content or {}
        if content.get("severity_basis") == "unscored":
            continue
        severity_label = None
        if isinstance(source_json, dict) and isinstance(source_json.get("_depchain"), dict):
            severity_label = source_json["_depchain"].get("severity_label")
        entry = {
            "finding_id": fid,
            "dependency_version_id": dv_id,
            "package_name": pkg,
            "version": version,
            "ecosystem": eco,
            "osv_id": osv_id,
            "advisory_key": vuln_match.advisory_key(cve_id, osv_id, source_json),
            "summary": summary,
            "cvss_score": cvss,
            "severity_label": severity_label,
            "epss_score": epss,
            "is_kev": bool(is_kev),
            "final_score": final or 0.0,
            **{k: content.get(k) for k in (
                "severity_basis", "context_known", "role_contributions",
                "kev_floor_applied", "epss_known", "cvss_only_score",
                "pkg_level_score", "pkg_applicability",
            )},
            **({"source_json": source_json} if with_source else {}),
        }
        key = (dv_id, entry["advisory_key"])
        if key not in best or entry["final_score"] > best[key]["final_score"]:
            best[key] = entry
    ordered = sorted(
        best.values(),
        key=lambda e: (-e["final_score"], e["package_name"], e["version"], e["finding_id"]),
    )
    return ordered
