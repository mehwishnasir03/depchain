"""Functional taxonomy API: what each library does, crossed with where it sits."""

from __future__ import annotations

from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.ai import llm_client
from app.db.models import LibraryFunctionLabel, LibraryFunctionSuggestion, Scan
from app.db.session import get_db
from app.taxonomy import functional, functional_report, suggest

router = APIRouter(tags=["functional taxonomy"])


def _scan(db: Session, scan_id: int) -> Scan:
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail=f"Scan with id {scan_id} not found")
    return scan


@router.get("/taxonomy/functional")
def taxonomy() -> dict[str, Any]:
    """The fixed list of function categories and how a label is chosen."""
    return {
        "version": functional.TAXONOMY_VERSION,
        "categories": functional.CATEGORIES,
        "unclassified": functional.UNCLASSIFIED,
        "order": ["manual (a person's label or approved suggestion)", "ecosystem (GitHub Actions are CI steps)", "seed (curated list)",
                  "keyword (name rules, confidence 0.6)", "unclassified (never guessed)"],
        "seed_size": len(functional.SEED),
        "keyword_rules": len(functional.KEYWORD_RULES),
    }


@router.get("/scans/{scan_id}/functional")
def scan_functional(
    scan_id: int,
    rows: bool = Query(default=True, description="Include one row per dependency"),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Function x zone view of a scan's dependencies, with findings per function."""
    _scan(db, scan_id)
    return functional_report.build_report(db, scan_id, rows=rows)


class LabelIn(BaseModel):
    ecosystem: str = Field(min_length=1, max_length=40)
    package_name: str = Field(min_length=1, max_length=300)
    role: str
    note: str | None = Field(default=None, max_length=500)


def _label_dict(r: LibraryFunctionLabel) -> dict[str, Any]:
    return {"id": r.id, "ecosystem": r.ecosystem, "package_name": r.package_name,
            "role": r.role, "method": r.method, "note": r.note}


def _upsert_label(db: Session, ecosystem: str, name: str, role: str, method: str,
                  note: str | None) -> LibraryFunctionLabel:
    if role not in functional.CATEGORIES:
        raise HTTPException(status_code=422, detail=f"unknown category {role!r}; see GET /taxonomy/functional")
    row = db.query(LibraryFunctionLabel).filter(
        LibraryFunctionLabel.ecosystem == ecosystem, LibraryFunctionLabel.package_name == name
    ).one_or_none()
    if row is None:
        row = LibraryFunctionLabel(ecosystem=ecosystem, package_name=name, role=role,
                                   method=method, note=note)
        db.add(row)
    else:
        row.role, row.method, row.note = role, method, note
    db.commit()
    db.refresh(row)
    return row


@router.get("/functional/labels")
def list_labels(db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    rows = db.query(LibraryFunctionLabel).order_by(
        LibraryFunctionLabel.ecosystem, LibraryFunctionLabel.package_name)
    return [_label_dict(r) for r in rows]


@router.put("/functional/labels")
def put_label(body: LabelIn, db: Session = Depends(get_db)) -> dict[str, Any]:
    """Set a person's label for a library (overrides the curated list and rules)."""
    return _label_dict(_upsert_label(db, body.ecosystem, body.package_name, body.role,
                                     "manual", body.note))


@router.delete("/functional/labels/{label_id}", status_code=204)
def delete_label(label_id: int, db: Session = Depends(get_db)) -> None:
    row = db.get(LibraryFunctionLabel, label_id)
    if row is None:
        raise HTTPException(status_code=404, detail=f"label {label_id} not found")
    db.delete(row)
    db.commit()


@router.post("/scans/{scan_id}/functional/suggest")
def suggest_labels(
    scan_id: int,
    include: Literal["unclassified", "keyword"] = Query(
        default="unclassified",
        description="'unclassified': only libraries with no label; 'keyword': also name-rule labels",
    ),
    limit: int = Query(default=suggest.MAX_BATCH, ge=1, le=suggest.MAX_BATCH),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Ask the configured model for labels. Results are stored as pending, never used until approved."""
    _scan(db, scan_id)
    try:
        config = llm_client.config_from_settings()
    except llm_client.LLMNotConfigured as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    report = functional_report.build_report(db, scan_id, rows=True)
    methods = {"unclassified"} | ({"keyword"} if include == "keyword" else set())
    pending = {(eco, name) for eco, name in db.query(
        LibraryFunctionSuggestion.ecosystem, LibraryFunctionSuggestion.package_name
    ).filter(LibraryFunctionSuggestion.status == "pending")}
    items = sorted({(d["ecosystem"], d["package_name"]) for d in report["dependencies"]
                    if d["method"] in methods} - pending)[:limit]
    try:
        return suggest.suggest(db, scan_id, items, config)
    except llm_client.LLMError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc


@router.get("/functional/suggestions")
def list_suggestions(
    status: Literal["pending", "approved", "rejected"] = "pending",
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    rows = db.query(LibraryFunctionSuggestion).filter(
        LibraryFunctionSuggestion.status == status).order_by(LibraryFunctionSuggestion.id)
    return [suggest.suggestion_dict(r) for r in rows]


def _pending(db: Session, suggestion_id: int) -> LibraryFunctionSuggestion:
    row = db.get(LibraryFunctionSuggestion, suggestion_id)
    if row is None:
        raise HTTPException(status_code=404, detail=f"suggestion {suggestion_id} not found")
    if row.status != "pending":
        raise HTTPException(status_code=409, detail=f"suggestion {suggestion_id} is already {row.status}")
    return row


@router.post("/functional/suggestions/{suggestion_id}/approve")
def approve(suggestion_id: int, db: Session = Depends(get_db)) -> dict[str, Any]:
    """A person accepts the suggestion: it becomes a label."""
    row = _pending(db, suggestion_id)
    row.status = "approved"
    label = _upsert_label(db, row.ecosystem, row.package_name, row.role, "approved-suggestion",
                          f"suggested by {row.model}" + (f": {row.reason}" if row.reason else ""))
    return {"suggestion": suggest.suggestion_dict(row), "label": _label_dict(label)}


@router.post("/functional/suggestions/{suggestion_id}/reject")
def reject(suggestion_id: int, db: Session = Depends(get_db)) -> dict[str, Any]:
    row = _pending(db, suggestion_id)
    row.status = "rejected"
    db.commit()
    return suggest.suggestion_dict(row)
