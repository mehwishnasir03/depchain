"""Pydantic schemas for the release comparison (upgrade advisor) API."""

from pydantic import BaseModel


class ComparedFindingEntry(BaseModel):
    package_name: str
    advisory_key: str
    summary: str | None = None
    from_version: str | None = None
    to_version: str | None = None
    from_score: float | None = None
    to_score: float | None = None
    is_kev: bool


class ScanSide(BaseModel):
    scan_id: int
    release_id: int
    version_tag: str
    scored_advisories: int
    unscored_findings: int


class UpgradeAdvice(BaseModel):
    client_slug: str
    from_scan: ScanSide
    to_scan: ScanSide
    high_risk_threshold: float
    counts: dict[str, int]
    verdict: str
    removed: list[ComparedFindingEntry]
    added: list[ComparedFindingEntry]
    remaining: list[ComparedFindingEntry]
