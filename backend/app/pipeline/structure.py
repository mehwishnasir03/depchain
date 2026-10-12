"""Structural exposure: which architecture zone can reach which dependency.

The other pipeline steps answer "what is in this release" (SBOM) and "what is
wrong with it" (vulnerability matching). This step answers a different question:
*where does a dependency sit in the node's architecture, and how directly can the
node reach it through imports?*

It works from two inputs:

1. The go-ethereum source volume, read through the same ``go list -e -deps
   -json ./...`` stream the depth step already uses. That stream is the real
   import graph: every first-party package, its imports, and which module each
   dependency package belongs to.
2. A taxonomy file, ``app/taxonomy/geth_zones.json``, that declares the node's
   architectural *zones* (consensus engine, storage, p2p network, RPC surface,
   cryptography, CLI tooling and a catch-all auxiliary) and, for each, a set of
   glob-style patterns over first-party package paths plus the role it maps to.

For each zone we run a breadth-first search over the import graph starting from
all first-party packages that match the zone's patterns. ``distance`` is the
number of import hops to a dependency package, and ``structural_exposure`` is
``1 / distance``: a dependency imported directly by a zone package is 1.0, one
behind a single intermediate package is 0.5, and so on. Internal (first-party)
hops count, because the question is "how many import edges away from this zone
is the dependency", not "how many dependencies deep".

A dependency reachable from two zones gets two rows. When two zones share a role
the larger exposure (the shorter path) wins, because the dependency really is
reachable that directly by that role.

A dependency that no zone reaches gets *no row at all* -- never a zero exposure.
Zero would claim "reachable but with no exposure", which is false; "not reached"
is unknown, not zero, so those dependencies are counted and named in the phase
state instead.

Like the SBOM and vulnerability steps, progress is recorded in
``scans.config_json['structure']`` and no new columns are needed. Re-running the
step replaces this scan's assignments, so it is idempotent.
"""

import fnmatch
import hashlib
import json
import logging
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

from app.db.models import (
    Dependency,
    DependencyRoleAssignment,
    DependencyVersion,
    FunctionalRole,
    ReleaseDependency,
    Scan,
)
from app.pipeline import fetch, go_graph

logger = logging.getLogger(__name__)

# The zone taxonomy lives beside the app code so it is copied into the image
# with everything else; it is data, not code, so it is versioned and hashed for
# provenance rather than imported.
ZONES_FILE_NAME = "geth_zones.json"

# Only a first-party Go package can seed a zone, and only a third-party Go
# module can be the target. Other ecosystems (PyPI, GitHub Actions) have no Go
# import graph and are simply never reached.
GO_ECOSYSTEM = "golang"

# The method recorded on every assignment. One row is a single rule output, not
# a probabilistic guess, so confidence stays NULL.
METHOD_RULE = "rule"

STATUS_PENDING = "pending"
STATUS_RUNNING = "running"
STATUS_SUCCEEDED = "succeeded"
STATUS_FAILED = "failed"

# A scan has at most a few hundred dependencies, so the full unreached list fits
# comfortably in config_json. The cap only guards against a pathological SBOM.
MAX_UNREACHED_LISTED = 500

NOT_REACHED_REASON = (
    "not reached by the import graph (platform-specific, test-only, or "
    "tool-only; not determined)"
)


class StructureError(RuntimeError):
    """The structural-exposure step could not complete."""


def _now() -> datetime:
    return datetime.now(timezone.utc)


def default_zones_path() -> Path:
    """``backend/app/taxonomy/geth_zones.json``."""
    return Path(__file__).resolve().parent.parent / "taxonomy" / ZONES_FILE_NAME


# --- taxonomy --------------------------------------------------------------


@dataclass(frozen=True)
class ZoneSpec:
    """One architecture zone: a role plus the package patterns that seed it."""

    id: str
    role: str
    rationale: str
    patterns: tuple[str, ...]


@dataclass(frozen=True)
class ZonesFile:
    """A loaded zone taxonomy plus the hash that identifies its exact bytes."""

    name: str
    path: Path
    sha256: str
    roles: dict[str, str]
    zones: tuple[ZoneSpec, ...]


def load_zones(path: Path | str | None = None) -> ZonesFile:
    """Read and validate the zone taxonomy.

    The file's own bytes are hashed so the phase state can record *which*
    revision of the taxonomy produced a scan's assignments.
    """
    zones_path = Path(path) if path is not None else default_zones_path()
    try:
        raw = zones_path.read_bytes()
    except OSError as exc:
        raise StructureError(f"could not read the zones file {zones_path}: {exc}") from exc
    sha256 = hashlib.sha256(raw).hexdigest()
    try:
        document = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise StructureError(f"the zones file {zones_path} is not valid JSON: {exc}") from exc

    roles = {
        str(slug): str(description)
        for slug, description in (document.get("roles") or {}).items()
    }
    if not roles:
        raise StructureError("the zones file declares no roles")

    zones: list[ZoneSpec] = []
    for entry in document.get("zones") or []:
        zone_id = entry.get("id")
        role = entry.get("role")
        patterns = entry.get("patterns")
        if not zone_id or not role or not patterns:
            raise StructureError(f"zone entry is missing id/role/patterns: {entry!r}")
        if role not in roles:
            raise StructureError(
                f"zone {zone_id!r} uses unknown role {role!r}; known roles: "
                f"{', '.join(sorted(roles))}"
            )
        zones.append(
            ZoneSpec(
                id=str(zone_id),
                role=str(role),
                rationale=str(entry.get("rationale") or ""),
                patterns=tuple(str(p) for p in patterns),
            )
        )
    if not zones:
        raise StructureError("the zones file declares no zones")

    return ZonesFile(
        name=str(document.get("name") or zones_path.stem),
        path=zones_path,
        sha256=sha256,
        roles=roles,
        zones=tuple(zones),
    )


def matches_any(relative_path: str, patterns: tuple[str, ...]) -> bool:
    """Glob-match a first-party package path against a zone's patterns.

    ``fnmatchcase`` is used rather than ``fnmatch`` so matching cannot change
    with the platform, and ``*`` is allowed to span ``/`` so ``core/state/*``
    covers the whole subtree.
    """
    return any(fnmatch.fnmatchcase(relative_path, pattern) for pattern in patterns)


# --- import graph ----------------------------------------------------------


@dataclass
class GoPackage:
    """One package from ``go list -json`` with what the algorithm needs."""

    import_path: str
    imports: tuple[str, ...]
    module_path: str | None
    module_version: str | None
    is_main: bool


@dataclass
class GoGraph:
    """The parsed import graph of one scan's source tree."""

    main_module: str
    packages: dict[str, GoPackage]
    # import path -> path relative to the main module, for first-party packages.
    main_relative: dict[str, str]
    # module path -> version, for every third-party module a package belongs to.
    dependency_modules: dict[str, str | None] = field(default_factory=dict)
    load_errors: int = 0


def parse_go_packages(listing: str) -> GoGraph:
    """Parse ``go list -e -deps -json ./...`` into a package-level graph.

    The stream is a concatenation of JSON objects, not a JSON array, so it is
    decoded object by object. A package that failed to load is still usable for
    its imports but is skipped as a target.
    """
    decoder = json.JSONDecoder()
    text = listing or ""
    index, length = 0, len(text)
    packages: list[dict[str, Any]] = []
    while index < length:
        while index < length and text[index].isspace():
            index += 1
        if index >= length:
            break
        try:
            obj, index = decoder.raw_decode(text, index)
        except json.JSONDecodeError as exc:
            raise StructureError(f"could not parse the go list stream: {exc}") from exc
        if isinstance(obj, dict):
            packages.append(obj)

    if not packages:
        raise StructureError("go list returned no packages")

    main_module = ""
    for package in packages:
        module = package.get("Module") or {}
        if module.get("Main") and module.get("Path"):
            main_module = module["Path"]
            break
    if not main_module:
        raise StructureError("go list reported no packages belonging to the main module")

    graph = GoGraph(main_module=main_module, packages={}, main_relative={})
    for package in packages:
        import_path = package.get("ImportPath")
        if not import_path:
            continue
        module = package.get("Module") or {}
        is_main = bool(module.get("Main"))
        module_path = module.get("Path") if not is_main else None
        module_version = module.get("Version") if not is_main else None
        graph.packages[import_path] = GoPackage(
            import_path=import_path,
            imports=tuple(package.get("Imports") or ()),
            module_path=module_path,
            module_version=module_version,
            is_main=is_main,
        )
        if is_main:
            relative = (
                import_path[len(main_module):].lstrip("/")
                if import_path.startswith(main_module)
                else import_path
            )
            graph.main_relative[import_path] = relative
        elif module_path:
            graph.dependency_modules.setdefault(module_path, module_version)
            if package.get("Error"):
                graph.load_errors += 1

    return graph


def reachable_depths(graph: GoGraph, seeds: list[str]) -> dict[str, int]:
    """Breadth-first distances from a zone's seed packages to every package.

    Distances are in import hops: a seed is 0, a package a seed imports is 1,
    and so on. First-party hops count, so an indirect dependency through other
    project packages is further away than a direct one.
    """
    depths: dict[str, int] = {}
    queue: deque[str] = deque()
    for seed in seeds:
        if seed in graph.packages and seed not in depths:
            depths[seed] = 0
            queue.append(seed)
    while queue:
        current = queue.popleft()
        package = graph.packages.get(current)
        if package is None:
            # An import target the listing does not contain (for example the
            # cgo pseudo-package "C"): nothing to traverse through it.
            continue
        for child in package.imports:
            if child not in depths:
                depths[child] = depths[current] + 1
                queue.append(child)
    return depths


# --- computation -----------------------------------------------------------


@dataclass
class Assignment:
    """One (dependency module, role) pair with its exposure."""

    module_path: str
    role: str
    distance: int
    exposure: float


@dataclass
class ZoneSummary:
    """What a single zone seeded and reached during one computation."""

    id: str
    role: str
    seed_packages: int
    reached_modules: int


@dataclass
class Computation:
    """The pure result of structure analysis, before it touches the database."""

    main_module: str
    assignments: list[Assignment] = field(default_factory=list)
    versions: dict[str, str | None] = field(default_factory=dict)
    zones: list[ZoneSummary] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def compute_structure(graph: GoGraph, zones_file: ZonesFile) -> Computation:
    """Assign each reachable dependency module to the roles that can reach it.

    For every zone the seeds are the first-party packages whose relative path
    matches one of the zone's patterns. A breadth-first walk gives the distance
    to every package; the module's distance is the smallest over its packages.
    When two zones share a role the smaller distance (larger exposure) wins.
    """
    computation = Computation(main_module=graph.main_module)

    # role -> module path -> smallest distance seen across every zone with it.
    role_depths: dict[str, dict[str, int]] = {}

    for zone in zones_file.zones:
        seeds = [
            import_path
            for import_path, relative in graph.main_relative.items()
            if matches_any(relative, zone.patterns)
        ]
        depths = reachable_depths(graph, seeds)

        module_depths: dict[str, int] = {}
        for import_path, distance in depths.items():
            package = graph.packages.get(import_path)
            if package is None or package.is_main or not package.module_path:
                continue
            current = module_depths.get(package.module_path)
            if current is None or distance < current:
                module_depths[package.module_path] = distance

        seen = role_depths.setdefault(zone.role, {})
        for module_path, distance in module_depths.items():
            current = seen.get(module_path)
            if current is None or distance < current:
                seen[module_path] = distance

        computation.zones.append(
            ZoneSummary(
                id=zone.id,
                role=zone.role,
                seed_packages=len(seeds),
                reached_modules=len(module_depths),
            )
        )
        if not seeds:
            computation.warnings.append(
                f"zone '{zone.id}' matched no first-party package in this "
                "release; it contributes no assignments"
            )

    for role in sorted(role_depths):
        for module_path, distance in sorted(role_depths[role].items()):
            computation.assignments.append(
                Assignment(
                    module_path=module_path,
                    role=role,
                    distance=distance,
                    exposure=1.0 / distance,
                )
            )
            computation.versions[module_path] = graph.dependency_modules.get(
                module_path
            )

    return computation


# --- state and database ----------------------------------------------------


@dataclass
class StructureResult:
    """Outcome of the structural-exposure step for one scan."""

    dependency_total: int = 0
    reached_dependencies: int = 0
    unreached_dependencies: int = 0
    assignments: int = 0
    roles_used: int = 0
    reachable_uncatalogued: int = 0
    zones: list[dict[str, Any]] = field(default_factory=list)
    unreached: list[str] = field(default_factory=list)
    unreached_truncated: bool = False
    provenance: dict[str, Any] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "dependency_total": self.dependency_total,
            "reached_dependencies": self.reached_dependencies,
            "unreached_dependencies": self.unreached_dependencies,
            "assignments": self.assignments,
            "roles_used": self.roles_used,
            "reachable_uncatalogued": self.reachable_uncatalogued,
            "zones": list(self.zones),
            "unreached": list(self.unreached),
            "unreached_truncated": self.unreached_truncated,
            "unreached_reason": NOT_REACHED_REASON,
            "provenance": dict(self.provenance),
            "warnings": list(self.warnings),
        }


def _record_state(
    db: Session,
    scan: Scan,
    status: str,
    *,
    failure_reason: str | None = None,
    **details: Any,
) -> None:
    """Record structural-exposure progress in ``scans.config_json``.

    ``scans.status`` keeps describing the *fetch*, exactly as the SBOM and
    vulnerability phases do, so a failure here never makes the fetch look failed.
    """
    config = dict(scan.config_json or {})
    structure_state = dict(config.get("structure") or {})
    structure_state["status"] = status
    structure_state["updated_at"] = _now().isoformat()
    if failure_reason is not None:
        structure_state["failure_reason"] = failure_reason[:8000]
    structure_state.update(details)
    config["structure"] = structure_state
    scan.config_json = config
    db.commit()


def structure_state(scan: Scan) -> dict[str, Any]:
    """The recorded structural-exposure state, for API responses."""
    return dict((scan.config_json or {}).get("structure") or {})


def _sbom_succeeded(scan: Scan) -> bool:
    sbom_state = (scan.config_json or {}).get("sbom") or {}
    return sbom_state.get("status") == "succeeded"


def _load_dependencies(
    db: Session, scan_id: int
) -> list[tuple[int, str, str, str]]:
    """Every (dependency_version_id, ecosystem, package_name, version) for a scan."""
    rows = (
        db.query(
            ReleaseDependency.dependency_version_id,
            Dependency.ecosystem,
            Dependency.package_name,
            DependencyVersion.version,
        )
        .join(
            DependencyVersion,
            DependencyVersion.id == ReleaseDependency.dependency_version_id,
        )
        .join(Dependency, Dependency.id == DependencyVersion.dependency_id)
        .filter(ReleaseDependency.scan_id == scan_id)
        .order_by(
            Dependency.ecosystem,
            Dependency.package_name,
            DependencyVersion.version,
        )
        .all()
    )
    return [(r[0], r[1], r[2], r[3]) for r in rows]


def _get_or_create_roles(
    db: Session, zones_file: ZonesFile
) -> dict[str, int]:
    """Ensure every role in the taxonomy exists; return slug -> id."""
    existing = {
        slug: role_id
        for slug, role_id in db.query(FunctionalRole.slug, FunctionalRole.id).all()
    }
    for slug, description in zones_file.roles.items():
        if slug not in existing:
            role = FunctionalRole(slug=slug, description=description)
            db.add(role)
            db.flush()
            existing[slug] = role.id
    return existing


def assign_structure(
    db: Session,
    scan: Scan,
    *,
    docker_client: Any | None = None,
    volume: str | None = None,
    zones_file: ZonesFile | None = None,
    metadata: go_graph.GoMetadata | None = None,
) -> StructureResult | None:
    """Compute and store structural exposure for one scan.

    Returns the result, or ``None`` on failure. The row records its outcome in
    ``config_json['structure']`` either way and is never left in ``running``.

    ``metadata``/``docker_client``/``volume`` exist so tests can supply a fake
    ``go list`` stream and run fully offline.
    """
    scan_id = scan.id

    if scan.status != fetch.STATUS_SUCCEEDED:
        _record_state(
            db,
            scan,
            STATUS_FAILED,
            failure_reason=(
                f"scan {scan_id} is '{scan.status}'; structural exposure "
                "requires a successful fetch"
            ),
        )
        return None
    if not _sbom_succeeded(scan):
        _record_state(
            db,
            scan,
            STATUS_FAILED,
            failure_reason=(
                f"scan {scan_id} has no successful SBOM; run the SBOM step first"
            ),
        )
        return None

    _record_state(db, scan, STATUS_RUNNING)

    try:
        zones = zones_file if zones_file is not None else load_zones()
    except StructureError as exc:
        _record_state(db, scan, STATUS_FAILED, failure_reason=str(exc))
        return None

    try:
        if metadata is None:
            if docker_client is None:
                docker_client = fetch._docker_client()
            if volume is None:
                volume = fetch.output_volume_name(scan_id)
            metadata = go_graph.read_go_metadata(docker_client, volume)
        graph = parse_go_packages(metadata.listing)
    except (StructureError, go_graph.GoGraphError) as exc:
        _record_state(db, scan, STATUS_FAILED, failure_reason=str(exc))
        return None
    except Exception as exc:  # noqa: BLE001 - never leave the phase 'running'
        logger.exception("Unhandled error computing structure for scan %s", scan_id)
        _record_state(
            db, scan, STATUS_FAILED, failure_reason=f"structure analysis failed: {exc}"
        )
        return None

    computation = compute_structure(graph, zones)

    try:
        return _persist(db, scan, zones_file=zones, graph=graph, computation=computation)
    except Exception as exc:  # noqa: BLE001 - never leave the phase 'running'
        db.rollback()
        logger.exception("Could not store structural assignments for scan %s", scan_id)
        _record_state(
            db,
            scan,
            STATUS_FAILED,
            failure_reason=f"could not store structural assignments: {exc}",
        )
        return None


def _persist(
    db: Session,
    scan: Scan,
    *,
    zones_file: ZonesFile,
    graph: GoGraph,
    computation: Computation,
) -> StructureResult:
    """Replace this scan's role assignments and record the outcome.

    Idempotent by construction: every assignment row for the scan is deleted
    first, then the freshly computed rows are inserted, so re-running never
    duplicates or leaves stale assignments behind.
    """
    scan_id = scan.id
    result = StructureResult()
    result.provenance = {
        "zones_file": zones_file.path.name,
        "zones_sha256": zones_file.sha256,
        "zones_name": zones_file.name,
        "main_module": graph.main_module,
        "go_packages": len(graph.packages),
        "go_main_packages": len(graph.main_relative),
        "go_dependency_modules": len(graph.dependency_modules),
        "go_load_errors": graph.load_errors,
        "method": METHOD_RULE,
    }
    result.zones = [
        {
            "id": zone.id,
            "role": zone.role,
            "seed_packages": zone.seed_packages,
            "reached_modules": zone.reached_modules,
        }
        for zone in computation.zones
    ]

    dependencies = _load_dependencies(db, scan_id)
    result.dependency_total = len(dependencies)
    golang_id_by_name = {
        package_name: dependency_version_id
        for dependency_version_id, ecosystem, package_name, _version in dependencies
        if ecosystem == GO_ECOSYSTEM
    }

    role_ids = _get_or_create_roles(db, zones_file)

    # Replace this scan's assignments wholesale: the step owns the table for a
    # scan, so idempotency is exact rather than best-effort.
    db.query(DependencyRoleAssignment).filter(
        DependencyRoleAssignment.scan_id == scan_id
    ).delete(synchronize_session=False)

    matched_ids: set[int] = set()
    rows = 0
    roles_used: set[str] = set()
    for assignment in computation.assignments:
        dependency_version_id = golang_id_by_name.get(assignment.module_path)
        if dependency_version_id is None:
            # Reachable through imports but not catalogued in the SBOM: the SBOM
            # stays the authority on what a release contains.
            result.reachable_uncatalogued += 1
            continue
        role_id = role_ids.get(assignment.role)
        if role_id is None:
            continue
        db.add(
            DependencyRoleAssignment(
                scan_id=scan_id,
                dependency_version_id=dependency_version_id,
                functional_role_id=role_id,
                method=METHOD_RULE,
                confidence=None,
                structural_exposure=assignment.exposure,
            )
        )
        matched_ids.add(dependency_version_id)
        roles_used.add(assignment.role)
        rows += 1

    result.assignments = rows
    result.reached_dependencies = len(matched_ids)
    result.roles_used = len(roles_used)

    for dependency_version_id, ecosystem, package_name, version in dependencies:
        if dependency_version_id in matched_ids:
            continue
        result.unreached_dependencies += 1
        if len(result.unreached) < MAX_UNREACHED_LISTED:
            result.unreached.append(f"{ecosystem}:{package_name}@{version}")
    result.unreached_truncated = (
        result.unreached_dependencies > len(result.unreached)
    )

    if result.dependency_total and not computation.assignments:
        result.warnings.append(
            "no dependency could be reached from any zone; check that the go "
            "list stream belongs to the same release as the SBOM"
        )
    result.warnings.extend(computation.warnings)

    db.commit()

    _record_state(
        db,
        scan,
        STATUS_SUCCEEDED,
        **result.as_dict(),
    )

    logger.info(
        "Scan %s: structural exposure assigned %d role rows across %d of %d "
        "dependencies (%d unreached, %d reachable but uncatalogued)",
        scan_id,
        result.assignments,
        result.reached_dependencies,
        result.dependency_total,
        result.unreached_dependencies,
        result.reachable_uncatalogued,
    )
    return result
