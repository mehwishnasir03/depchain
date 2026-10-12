from typing import Any

from pydantic import BaseModel, ConfigDict


class StructureAccepted(BaseModel):
    """Response to POST /scans/{scan_id}/structure."""

    scan_id: int
    status: str
    zones_file: str


class RoleExposure(BaseModel):
    """One role a dependency can be reached through, and how strongly.

    ``exposure`` is ``1 / import-distance`` from a package in that role's zone:
    1.0 means a first-party package of the zone imports the dependency directly.
    """

    role: str
    exposure: float


class DependencyExposure(BaseModel):
    """Structural exposure of one dependency of a scan."""

    dependency_version_id: int
    ecosystem: str
    package_name: str
    version: str
    is_direct: bool
    depth: int
    roles: list[RoleExposure]
    # The largest per-role exposure: the closest any zone gets to the dependency.
    max_exposure: float


class UnreachedDependency(BaseModel):
    """A dependency no zone reaches through the import graph.

    These carry no exposure value at all -- "not reached" is unknown, not zero.
    """

    dependency_version_id: int
    ecosystem: str
    package_name: str
    version: str


class ExposureList(BaseModel):
    """Response to GET /scans/{scan_id}/exposure."""

    scan_id: int
    # Dependencies with at least one role assignment, after filtering.
    total: int
    direct_count: int
    entries: list[DependencyExposure]
    unreached_count: int
    unreached: list[UnreachedDependency]
    warnings: list[str] = []
    # The recorded phase state (status, counts, zone summary, provenance).
    state: dict[str, Any] | None = None


class StructureState(BaseModel):
    """Recorded structural-exposure phase progress for a scan."""

    model_config = ConfigDict(extra="allow")

    status: str | None = None
    failure_reason: str | None = None
    dependency_total: int | None = None
    reached_dependencies: int | None = None
    unreached_dependencies: int | None = None
    assignments: int | None = None
    roles_used: int | None = None
    zones: list[dict[str, Any]] = []
    unreached: list[str] = []
    warnings: list[str] = []
    provenance: dict[str, Any] | None = None
