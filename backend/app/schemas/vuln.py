from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict


class VulnScanAccepted(BaseModel):
    """Response to POST /scans/{scan_id}/vulnerabilities."""

    scan_id: int
    status: str
    osv_api_base_url: str


class FindingEntry(BaseModel):
    """One vulnerability finding for a scan's dependency.

    ``cvss_score``/``epss_score`` are ``None`` when they could not be computed
    (for example a CVSS v4-only vector, or an EPSS outage at scan time) -- this
    is "unknown", not zero. ``is_kev`` is always a boolean.
    """

    dependency_version_id: int
    ecosystem: str
    package_name: str
    version: str
    is_direct: bool
    depth: int
    osv_id: str
    cve_id: str | None = None
    # The identity an advisory is counted under: its CVE when it has one, else
    # its OSV id. A CVE reported as both GHSA-* and GO-* shares one key.
    advisory_key: str
    summary: str | None = None
    cvss_score: float | None = None
    epss_score: float | None = None
    is_kev: bool
    published_at: datetime | None = None
    # The qualitative label ("LOW".."CRITICAL") is kept strictly separate from
    # the numeric score. ``cvss_score_source`` says where a score came from:
    # "record", "alias:<osv_id>", or None when no vector could be scored.
    severity_label: str | None = None
    cvss_score_source: str | None = None
    # "vulnerability", or a RustSec informational kind ("unmaintained",
    # "unsound", "notice"): a warning about the crate, not a vulnerability.
    kind: str = "vulnerability"
    categories: list[str] = []


class FindingList(BaseModel):
    """Response to GET /scans/{scan_id}/findings."""

    scan_id: int
    total: int
    # Distinct (dependency_version, advisory_key) pairs among the filtered
    # findings: two records for one CVE count once here but twice in ``total``.
    distinct_advisories: int
    kev_count: int
    # Distinct advisories per kind ("vulnerability", "unmaintained", ...).
    advisories_by_kind: dict[str, int] = {}
    entries: list[FindingEntry]
    warnings: list[str] = []


class VulnState(BaseModel):
    """Recorded vulnerability-phase progress for a scan."""

    model_config = ConfigDict(extra="allow")

    status: str | None = None
    osv_scanner_version: str | None = None
    osv_api_base_url: str | None = None
    osv_db_snapshot_at: str | None = None
    packages_queried: int | None = None
    findings_total: int | None = None
    distinct_advisories: int | None = None
    findings_kev: int | None = None
    vulnerabilities_withdrawn: int | None = None
    failure_reason: str | None = None
    warnings: list[str] = []
    provenance: dict[str, Any] | None = None
