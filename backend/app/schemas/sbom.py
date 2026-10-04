from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict


class SbomAccepted(BaseModel):
    """Response to POST /scans/{scan_id}/sbom."""

    scan_id: int
    status: str
    source_volume: str


class SbomSummary(BaseModel):
    """The stored SBOM for a scan."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    scan_id: int
    format: str
    content_hash: str
    created_at: datetime | None = None


class DependencyEntry(BaseModel):
    """One dependency found for a scan.

    ``is_direct``/``depth`` describe the position in the dependency graph. When
    the SBOM carried no graph, ``depth`` is ``-1`` and ``is_direct`` is false,
    and ``graph_available`` on the enclosing response is false.
    """

    dependency_version_id: int
    ecosystem: str
    package_name: str
    version: str
    purl_base: str | None = None
    is_direct: bool
    depth: int


class DependencyList(BaseModel):
    """Response to GET /scans/{scan_id}/dependencies."""

    scan_id: int
    graph_available: bool
    total: int
    direct_count: int
    entries: list[DependencyEntry]
    warnings: list[str] = []


class SbomState(BaseModel):
    """Recorded SBOM phase progress for a scan."""

    model_config = ConfigDict(extra="allow")

    status: str | None = None
    sbom_id: int | None = None
    content_hash: str | None = None
    component_count: int | None = None
    syft_version: str | None = None
    graph_available: bool | None = None
    graph_source: str | None = None
    failure_reason: str | None = None
    warnings: list[str] = []
    parse: dict[str, Any] | None = None