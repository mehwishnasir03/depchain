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
from app.db.models import AiExplanation, Scan
from app.pipeline import risk_engine
from app.pipeline.scored_findings import scored_findings

STATUS_ERROR = "error"
MAX_TOP = 20


class RiskNotReady(RuntimeError):
    """The scan has no succeeded risk phase yet."""


def top_findings(db: Session, scan_id: int, top: int) -> list[dict[str, Any]]:
    """The ``top`` highest-scored findings, one per (dependency version, advisory)."""
    return scored_findings(db, scan_id)[:top]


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
