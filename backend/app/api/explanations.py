"""AI explanations of a scan's top findings.

POST generates notes (needs the LLM_* settings); GET returns the stored ones.
Scores are never changed by this API.
"""

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.ai import llm_client
from app.db.models import AiExplanation, Scan
from app.db.session import get_db
from app.pipeline import explain
from app.schemas.explanation import ExplanationEntry, ExplanationList

router = APIRouter(tags=["explanations"])


def _as_list(scan_id: int, rows: list[AiExplanation]) -> ExplanationList:
    entries = [
        ExplanationEntry(
            finding_id=r.finding_id,
            status=r.status,
            summary=r.summary if r.status == "accepted" else None,
            cited_fact_ids=r.cited_fact_ids or [],
            facts=r.facts or [],
            rejection_reason=r.rejection_reason,
            model=r.model,
            prompt_version=r.prompt_version,
            input_sha256=r.input_sha256,
            created_at=r.created_at,
        )
        for r in rows
    ]
    return ExplanationList(
        scan_id=scan_id,
        total=len(entries),
        accepted_count=sum(1 for e in entries if e.status == "accepted"),
        entries=entries,
    )


@router.post("/scans/{scan_id}/explanations", response_model=ExplanationList)
def create_explanations(
    scan_id: int,
    top: int = Query(default=5, ge=1, le=explain.MAX_TOP,
                     description="How many of the highest-scored findings to explain"),
    db: Session = Depends(get_db),
) -> ExplanationList:
    try:
        config = llm_client.config_from_settings()
    except llm_client.LLMNotConfigured as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    try:
        rows = explain.generate(db, scan_id, top, config)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except explain.RiskNotReady as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return _as_list(scan_id, rows)


@router.get("/scans/{scan_id}/explanations", response_model=ExplanationList)
def list_explanations(scan_id: int, db: Session = Depends(get_db)) -> ExplanationList:
    if db.get(Scan, scan_id) is None:
        raise HTTPException(status_code=404, detail=f"Scan with id {scan_id} not found")
    rows = (
        db.query(AiExplanation)
        .filter(AiExplanation.scan_id == scan_id)
        .order_by(AiExplanation.id)
        .all()
    )
    return _as_list(scan_id, rows)
