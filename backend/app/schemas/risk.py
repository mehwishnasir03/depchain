"""Pydantic schemas for the risk-scoring API."""

from typing import Any

from pydantic import BaseModel, ConfigDict


class RiskScanAccepted(BaseModel):
    """Response to POST /scans/{scan_id}/risk."""

    scan_id: int
    status: str


class RoleContributionEntry(BaseModel):
    """One role's contribution to the context component."""

    role: str
    weight: float
    exposure: float
    product: float


class RiskFindingEntry(BaseModel):
    """One scored vulnerability finding for a scan."""

    finding_id: int
    dependency_version_id: int
    package_name: str
    version: str
    ecosystem: str
    osv_id: str
    cve_id: str | None = None
    advisory_key: str
    summary: str | None = None
    cvss_score: float | None = None
    severity_label: str | None = None
    severity_basis: str  # "cvss", "label_estimate", or "unscored"
    s_component: float
    c_component: float
    context_known: bool
    roles: list[RoleContributionEntry]
    role_multiplier: float
    exposure_multiplier: float
    base_severity_component: float
    exploitability_component: float
    epss_score: float | None = None
    epss_known: bool
    is_kev: bool
    final_score: float
    kev_floor_applied: bool
    hub_free_score: float | None = None
    cvss_only_score: float | None = None
    explanation: str


class RiskList(BaseModel):
    """Response to GET /scans/{scan_id}/risk."""

    scan_id: int
    total: int
    scored_count: int
    unscored_count: int
    counts_by_severity_basis: dict[str, int]
    context_unknown_count: int
    kev_floor_count: int
    entries: list[RiskFindingEntry]
    unscored: list[dict[str, Any]]
    filters_applied: dict[str, Any] = {}
    # The recorded phase state (status, counts, provenance).
    state: dict[str, Any] | None = None


class RiskState(BaseModel):
    """Recorded risk-phase progress for a scan."""

    model_config = ConfigDict(extra="allow")

    status: str | None = None
    failure_reason: str | None = None
    findings_total: int | None = None
    findings_scored: int | None = None
    counts_by_severity_basis: dict[str, int] = {}
    unscored_count: int | None = None
    context_unknown_count: int | None = None
    kev_floor_count: int | None = None
    provenance: dict[str, Any] | None = None
