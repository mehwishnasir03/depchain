"""Generate evidence-grounded AI notes for a scan's top findings.

Reads stored risk scores and evidence, builds citable facts for each of the
top findings, asks the language model for a short note, verifies the note
against the facts, and stores every attempt in ``ai_explanations``.

It never writes to ``risk_scores`` or ``evidence``: the AI explains scores, it
does not set them. Re-running replaces this scan's previous notes.
"""

from __future__ import annotations

from typing import Any

import httpx
from sqlalchemy.orm import Session

from app.ai import llm_client
from app.ai.facts import PROMPT_VERSION, build_facts
from app.ai.prompt import build_messages, input_sha256
from app.ai.verify import STATUS_REJECTED, verify
from app.db.models import (
    AiExplanation,
    Dependency,
    DependencyVersion,
    Evidence,
    Finding,
    RiskScore,
    Scan,
    Vulnerability,
)
from app.pipeline import risk_engine

STATUS_ERROR = "error"
MAX_TOP = 20


class RiskNotReady(RuntimeError):
    """The scan has no succeeded risk phase yet."""


def top_findings(db: Session, scan_id: int, top: int) -> list[dict[str, Any]]:
    """The ``top`` highest-scored findings, one per (dependency version, advisory)."""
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
            "package_name": pkg,
            "version": version,
            "ecosystem": eco,
            "osv_id": osv_id,
            "advisory_key": cve_id or osv_id,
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
        }
        key = (dv_id, entry["advisory_key"])
        if key not in best or entry["final_score"] > best[key]["final_score"]:
            best[key] = entry
    ordered = sorted(
        best.values(),
        key=lambda e: (-e["final_score"], e["package_name"], e["version"], e["finding_id"]),
    )
    return ordered[:top]


def generate(
    db: Session,
    scan_id: int,
    top: int,
    config: llm_client.LLMConfig,
    transport: httpx.BaseTransport | None = None,
) -> list[AiExplanation]:
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise LookupError(f"Scan with id {scan_id} not found")
    if risk_engine.risk_state(scan).get("status") != risk_engine.RISK_STATUS_SUCCEEDED:
        raise RiskNotReady(
            f"Scan {scan_id} has no succeeded risk phase; run POST /scans/{scan_id}/risk first"
        )
    top = max(1, min(int(top), MAX_TOP))
    entries = top_findings(db, scan_id, top)

    db.query(AiExplanation).filter(AiExplanation.scan_id == scan_id).delete(
        synchronize_session=False
    )
    stored: list[AiExplanation] = []
    for entry in entries:
        facts = build_facts(entry)
        row = AiExplanation(
            scan_id=scan_id,
            finding_id=entry["finding_id"],
            facts=[f.as_dict() for f in facts],
            model=config.model,
            prompt_version=PROMPT_VERSION,
            input_sha256=input_sha256(facts, config.model),
            cited_fact_ids=[],
        )
        try:
            text, raw = llm_client.chat(config, build_messages(facts), transport=transport)
        except llm_client.LLMError as exc:
            row.status = STATUS_ERROR
            row.rejection_reason = str(exc)
        else:
            verdict = verify(text, facts)
            row.status = verdict.status
            row.summary = verdict.summary
            row.cited_fact_ids = verdict.cites
            row.rejection_reason = verdict.reason
            row.raw_response = raw
        db.add(row)
        stored.append(row)
    db.commit()
    for row in stored:
        db.refresh(row)
    return stored
