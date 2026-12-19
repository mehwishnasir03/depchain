"""Pydantic schemas for the AI explanations API."""

from datetime import datetime

from pydantic import BaseModel


class FactEntry(BaseModel):
    id: str
    text: str


class ExplanationEntry(BaseModel):
    finding_id: int
    status: str  # "accepted", "rejected" or "error"
    summary: str | None = None
    cited_fact_ids: list[str]
    facts: list[FactEntry]
    rejection_reason: str | None = None
    model: str
    prompt_version: str
    input_sha256: str
    created_at: datetime | None = None


class ExplanationList(BaseModel):
    scan_id: int
    total: int
    accepted_count: int
    entries: list[ExplanationEntry]
