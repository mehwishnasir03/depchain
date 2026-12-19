"""Pydantic schemas for the govulncheck reachability API."""

from typing import Any

from pydantic import BaseModel, ConfigDict


class ReachabilityScanAccepted(BaseModel):
    """Response to POST /scans/{scan_id}/reachability."""

    scan_id: int
    status: str


class ReachabilityResult(BaseModel):
    """One OSV advisory's reachability result."""

    osv_id: str
    aliases: list[str]
    level: str  # "module", "package", or "symbol"
    symbols: list[str]  # up to 10 called functions, as package.Receiver.Function (symbol level only)
    modules: list[str] = []
    fixed_version: str | None = None
    source: str = "library"  # "library" (third-party module) or "stdlib" (Go standard library)


class ReachabilityList(BaseModel):
    """Response to GET /scans/{scan_id}/reachability."""

    scan_id: int
    status: str | None = None  # succeeded, unavailable, failed, running, or None if never run
    pattern: str
    total: int
    osv_count: int
    finding_count: int
    symbol_level_count: int
    package_level_count: int
    module_level_count: int
    # Counts per level split by source: {"library": {...}, "stdlib": {...}}.
    by_source: dict[str, dict[str, int]] = {}
    results: list[ReachabilityResult]
    filters_applied: dict[str, Any] = {}
    # The recorded phase state (status, counts, provenance).
    state: dict[str, Any] | None = None


class ReachabilityState(BaseModel):
    """Recorded reachability-phase progress for a scan."""

    model_config = ConfigDict(extra="allow")

    status: str | None = None
    failure_reason: str | None = None
    tool_version: str | None = None
    db_last_modified: str | None = None
    started_at: str | None = None
    completed_at: str | None = None
    osv_count: int | None = None
    finding_count: int | None = None
    symbol_level_count: int | None = None
    package_level_count: int | None = None
    module_level_count: int | None = None
    counts: dict[str, int] = {}
    warnings: list[str] = []
    provenance: dict[str, Any] | None = None
