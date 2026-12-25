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
2. A taxonomy. ``app/taxonomy/geth_zones.json`` is an *index* that shares one
   role vocabulary across several **layouts**, one per release line. Each layout
   file declares the node's architectural *zones* for that release (consensus
   engine, storage, p2p network, RPC surface, cryptography, CLI tooling and a
   catch-all auxiliary) and, for each, a set of glob-style patterns over
   first-party package paths plus the role it maps to. A layout is selected from
   the release's version tag, so a v1.10 release is not judged with a v1.17
   package list. Every layout also names its *hub packages*: the few first-party
   packages (``core``, ``cmd``, ``internal``, ``internal/ethapi``) that seed
   almost every zone, used to flag assignments that a hub alone provides.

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

Two honesty checks sit beside the mapping. A **dead pattern** is a zone pattern
that matches no first-party package in the release it is applied to; those are
named in the phase state rather than silently ignored. A **(role, dependency)
pair is flagged ``hub_only``** when it can only be reached through a layout's
hub packages: the same walk is repeated with the hub seeds removed, and any pair
that disappears was propped up by a hub, not by the zone's own surface.

Like the SBOM and vulnerability steps, progress is recorded in
``scans.config_json['structure']`` and no new columns are needed. Re-running the
step replaces this scan's assignments, so it is idempotent.
"""

import fnmatch
import hashlib
import json
import logging
import re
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
    Release,
    ReleaseDependency,
    Scan,
)
from app.pipeline import cargo_graph, fetch, go_graph, gradle_graph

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

# First-party packages that no zone matches are named in the phase state, but
# only up to this many, so a pathological release cannot bloat config_json.
MAX_UNMATCHED_LISTED = 200

# The version tag "v1.17.6" resolves to the layout key "1.17". A tag without a
# major.minor pair cannot select a layout and is a clear error, not a guess.
_VERSION_RE = re.compile(r"(\d+)\.(\d+)")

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


# Zone taxonomies of clients other than Geth, by client slug.
CLIENT_ZONES_FILES = {"agave": "agave_zones.json", "besu": "besu_zones.json"}


def zones_file_name_for(client_slug: str | None) -> str:
    """The taxonomy index a client's scans are judged with (Geth's by default)."""
    return CLIENT_ZONES_FILES.get(client_slug or "", ZONES_FILE_NAME)


def zones_path_for(client_slug: str | None) -> Path:
    return default_zones_path().parent / zones_file_name_for(client_slug)


def is_cargo_client(client: Any) -> bool:
    return getattr(client, "dependency_manager", None) == cargo_graph.CARGO_DEPENDENCY_MANAGER


def is_gradle_client(client: Any) -> bool:
    return getattr(client, "dependency_manager", None) == "gradle"


def is_go_client(client: Any) -> bool:
    return getattr(client, "dependency_manager", None) == "go_modules"


# --- taxonomy --------------------------------------------------------------


@dataclass(frozen=True)
class ZoneSpec:
    """One architecture zone: a role plus the package patterns that seed it."""

    id: str
    role: str
    rationale: str
    patterns: tuple[str, ...]
    exclude_patterns: tuple[str, ...] = ()


@dataclass(frozen=True)
class ZonesFile:
    """A loaded zone taxonomy plus the hash that identifies its exact bytes.

    ``path``/``sha256`` identify the *zones* document that was actually applied:
    for a layout that is the layout file, for a self-contained taxonomy the same
    file. When the zones came from an index, ``index_path``/``index_sha256``
    record the index and ``layout`` is its id, so provenance names both.
    """

    name: str
    path: Path
    sha256: str
    roles: dict[str, str]
    zones: tuple[ZoneSpec, ...]
    hub_packages: tuple[str, ...] = ()
    layout: str | None = None
    index_path: Path | None = None
    index_sha256: str | None = None


def _read_document(path: Path) -> tuple[bytes, str, dict[str, Any]]:
    """Read a taxonomy JSON file and return (bytes, sha256, parsed)."""
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise StructureError(f"could not read the zones file {path}: {exc}") from exc
    sha256 = hashlib.sha256(raw).hexdigest()
    try:
        document = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise StructureError(f"the zones file {path} is not valid JSON: {exc}") from exc
    if not isinstance(document, dict):
        raise StructureError(f"the zones file {path} is not a JSON object")
    return raw, sha256, document


def _parse_roles(document: dict[str, Any], path: Path) -> dict[str, str]:
    roles = {
        str(slug): str(description)
        for slug, description in (document.get("roles") or {}).items()
    }
    if not roles:
        raise StructureError(f"the zones file {path} declares no roles")
    return roles


def _parse_zones(document: dict[str, Any], roles: dict[str, str]) -> tuple[ZoneSpec, ...]:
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
        exclude_patterns = entry.get("exclude_patterns") or []
        if exclude_patterns and not isinstance(exclude_patterns, list):
            raise StructureError(
                f"zone {zone_id!r} has non-list exclude_patterns: {exclude_patterns!r}"
            )
        for ep in exclude_patterns:
            if not isinstance(ep, str):
                raise StructureError(
                    f"zone {zone_id!r} has non-string exclude_pattern: {ep!r}"
                )
        zones.append(
            ZoneSpec(
                id=str(zone_id),
                role=str(role),
                rationale=str(entry.get("rationale") or ""),
                patterns=tuple(str(p) for p in patterns),
                exclude_patterns=tuple(str(p) for p in exclude_patterns),
            )
        )
    if not zones:
        raise StructureError("the zones file declares no zones")
    return tuple(zones)


def version_key(version_tag: str | None) -> str | None:
    """The ``major.minor`` layout key for a release tag, or ``None``.

    ``v1.17.6`` -> ``1.17``. A tag that carries no major.minor pair (or no tag
    at all) selects no layout; the caller decides whether that is fatal.
    """
    if not version_tag:
        return None
    match = _VERSION_RE.search(str(version_tag))
    if match is None:
        return None
    return f"{match.group(1)}.{match.group(2)}"


def _load_layout(
    index_path: Path,
    index_sha256: str,
    document: dict[str, Any],
    roles: dict[str, str],
    version_tag: str | None,
) -> ZonesFile:
    """Resolve and load the layout an index selects for a release tag."""
    layouts = [entry for entry in (document.get("layouts") or []) if isinstance(entry, dict)]
    if not layouts:
        raise StructureError(f"the zones index {index_path} declares no layouts")

    wanted = version_key(version_tag)
    if wanted is None:
        if len(layouts) == 1:
            chosen = layouts[0]
        else:
            known = ", ".join(
                f"{entry.get('id')} ({', '.join(entry.get('applies_to_versions') or [])})"
                for entry in layouts
            )
            raise StructureError(
                "cannot choose a zone layout without a release version tag; "
                f"the index offers: {known}"
            )
    else:
        chosen_candidates = [
            entry
            for entry in layouts
            if wanted in [str(v) for v in (entry.get("applies_to_versions") or [])]
        ]
        if not chosen_candidates:
            known = ", ".join(
                f"{entry.get('id')}->{', '.join(entry.get('applies_to_versions') or [])}"
                for entry in layouts
            )
            raise StructureError(
                f"no zone layout applies to release version {version_tag!r} "
                f"(key {wanted!r}); known layouts: {known}"
            )
        if len(chosen_candidates) > 1:
            raise StructureError(
                f"release version {version_tag!r} matches more than one zone layout: "
                + ", ".join(str(entry.get("id")) for entry in chosen_candidates)
            )
        chosen = chosen_candidates[0]

    layout_id = chosen.get("id")
    layout_file = chosen.get("file")
    if not layout_id or not layout_file:
        raise StructureError(f"a layout entry in {index_path} is missing id/file: {chosen!r}")

    layout_path = (index_path.parent / str(layout_file)).resolve()
    _, layout_sha256, layout_document = _read_document(layout_path)
    zones = _parse_zones(layout_document, roles)
    hubs = tuple(str(h) for h in (layout_document.get("hub_packages") or []))

    return ZonesFile(
        name=str(document.get("name") or index_path.stem),
        path=layout_path,
        sha256=layout_sha256,
        roles=roles,
        zones=zones,
        hub_packages=hubs,
        layout=str(layout_id),
        index_path=index_path,
        index_sha256=index_sha256,
    )


def load_zones(
    path: Path | str | None = None, *, version_tag: str | None = None
) -> ZonesFile:
    """Read and validate the zone taxonomy, selecting a layout when indexed.

    The default file is an *index*: it shares one role vocabulary and points at
    per-release layout files. ``version_tag`` (a release version such as
    ``v1.17.6``) selects the layout whose ``applies_to_versions`` contains its
    ``major.minor``; without one a single-layout index is still usable and a
    multi-layout index is an explicit error rather than a guess.

    A **self-contained** document (one that declares ``zones`` directly) is
    loaded as-is; that is the shape tests use and it keeps the loader backwards
    compatible.

    The applied document's own bytes are hashed so the phase state can record
    *which* revision of the taxonomy produced a scan's assignments.
    """
    zones_path = Path(path) if path is not None else default_zones_path()
    _, sha256, document = _read_document(zones_path)

    roles = {
        str(slug): str(description)
        for slug, description in (document.get("roles") or {}).items()
    }
    if not roles:
        raise StructureError("the zones file declares no roles")

    if document.get("zones"):
        zones = _parse_zones(document, roles)
        return ZonesFile(
            name=str(document.get("name") or zones_path.stem),
            path=zones_path,
            sha256=sha256,
            roles=roles,
            zones=zones,
            hub_packages=tuple(str(h) for h in (document.get("hub_packages") or [])),
        )

    if document.get("layouts"):
        return _load_layout(zones_path, sha256, document, roles, version_tag)

    raise StructureError(
        f"the zones file {zones_path} declares neither 'zones' nor 'layouts'"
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


def graph_from_cargo_lock(lock: cargo_graph.CargoLock) -> GoGraph:
    """The same graph shape as Go's, built from ``Cargo.lock``.

    Nodes are crate versions (``name@version``). Workspace crates play the
    part of Go's first-party packages, with the crate name as the "relative
    path" that zone patterns match; every third-party crate is its own
    "module", keyed by ``name@version`` because Cargo can lock two versions
    of one crate.
    """
    graph = GoGraph(main_module=cargo_graph.ROOT_REF, packages={}, main_relative={})
    for key, package in lock.packages.items():
        graph.packages[key] = GoPackage(
            import_path=key,
            imports=package.dependencies,
            module_path=None if package.is_local else key,
            module_version=None if package.is_local else package.version,
            is_main=package.is_local,
        )
        if package.is_local:
            graph.main_relative[key] = package.name
        else:
            graph.dependency_modules[key] = package.version
    return graph


def graph_from_gradle(modules: list[gradle_graph.GradleModule]) -> GoGraph:
    """The same graph shape as Go's, built from Gradle's module declarations.

    Modules are first-party nodes (key: Gradle path, relative path for zone
    patterns); each declared library is a node keyed ``group:artifact``,
    which is the package name DepChain stores for Maven dependencies.
    """
    graph = GoGraph(main_module=gradle_graph.ROOT_PROJECT, packages={}, main_relative={})
    for module in modules:
        graph.packages[module.path] = GoPackage(
            import_path=module.path,
            imports=tuple(module.projects + module.libraries),
            module_path=None, module_version=None, is_main=True,
        )
        graph.main_relative[module.path] = module.relative
        for library in module.libraries:
            if library not in graph.packages:
                graph.packages[library] = GoPackage(
                    import_path=library, imports=(), module_path=library,
                    module_version=None, is_main=False,
                )
                graph.dependency_modules[library] = ""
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


@ dataclass
class Computation:
    """Assign each reachable dependency module to the roles that can reach it."""

    main_module: str
    assignments: list[Assignment] = field(default_factory=list)
    versions: dict[str, str | None] = field(default_factory=dict)
    zones: list[ZoneSummary] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    # (module_path, role) pairs reachable only through a layout's hub packages.
    hub_only: set[tuple[str, str]] = field(default_factory=set)
    # Same as ``assignments`` but computed from the hub-free walk: roles that
    # disappear without hub seeds are simply absent from this list.
    hub_free_assignments: list[Assignment] = field(default_factory=list)
    # zone id -> patterns that matched no first-party package in this release.
    dead_patterns: dict[str, list[str]] = field(default_factory=dict)
    dead_excludes: dict[str, list[str]] = field(default_factory=dict)
    excluded_counts: dict[str, int] = field(default_factory=dict)
    harness_excluded: int = 0
    # Coverage of the first-party package inventory by the zones.
    first_party_packages: int = 0
    first_party_seeded: int = 0
    first_party_unmatched: list[str] = field(default_factory=list)


def _is_hub_package(relative: str, hubs: tuple[str, ...]) -> bool:
    """A package is a hub seed when its path equals a hub or sits under it.

    ``core`` and ``internal/ethapi`` are real packages; ``cmd`` and ``internal``
    are directories, so prefix containment is what makes removing them
    meaningful (dropping only the exact paths would be a no-op).
    """
    return any(relative == hub or relative.startswith(hub + "/") for hub in hubs)


def _zone_seeds(graph: GoGraph, zone: ZoneSpec) -> list[str]:
    return [
        import_path
        for import_path, relative in graph.main_relative.items()
        if matches_any(relative, zone.patterns)
        and not matches_any(relative, zone.exclude_patterns)
    ]


def zone_seeds(
    graph: GoGraph, zones_file: ZonesFile, *, drop_hubs: bool = False
) -> dict[str, list[str]]:
    """zone id -> first-party import paths that seed it (public, used by report)."""
    hubs = zones_file.hub_packages
    seeds_by_zone: dict[str, list[str]] = {}
    for zone in zones_file.zones:
        seeds = [
            import_path
            for import_path, relative in graph.main_relative.items()
            if matches_any(relative, zone.patterns)
            and not matches_any(relative, zone.exclude_patterns)
            and not (drop_hubs and _is_hub_package(relative, hubs))
        ]
        seeds_by_zone[zone.id] = seeds
    return seeds_by_zone


def _role_module_depths(
    graph: GoGraph, zones: tuple[ZoneSpec, ...], seeds_by_zone: dict[str, list[str]]
) -> tuple[dict[str, dict[str, int]], dict[str, dict[str, int]]]:
    """Walk each zone once; collapse zones sharing a role by shortest distance.

    Returns ``(role_depths, zone_module_depths)``. The first maps role -> module
    path -> smallest import distance; the second keeps each zone's own module
    distances so the per-zone summary can report how many modules it reached.
    """
    role_depths: dict[str, dict[str, int]] = {}
    zone_module_depths: dict[str, dict[str, int]] = {}
    for zone in zones:
        depths = reachable_depths(graph, seeds_by_zone[zone.id])
        module_depths: dict[str, int] = {}
        for import_path, distance in depths.items():
            package = graph.packages.get(import_path)
            if package is None or package.is_main or not package.module_path:
                continue
            current = module_depths.get(package.module_path)
            if current is None or distance < current:
                module_depths[package.module_path] = distance
        zone_module_depths[zone.id] = module_depths
        seen = role_depths.setdefault(zone.role, {})
        for module_path, distance in module_depths.items():
            current = seen.get(module_path)
            if current is None or distance < current:
                seen[module_path] = distance
    return role_depths, zone_module_depths


def compute_structure(graph: GoGraph, zones_file: ZonesFile) -> Computation:
    """Assign each reachable dependency module to the roles that can reach it.

    For every zone the seeds are the first-party packages whose relative path
    matches one of the zone's patterns. A breadth-first walk gives the distance
    to every package; the module's distance is the smallest over its packages.
    When two zones share a role the smaller distance (larger exposure) wins.

    The walk is then repeated with the layout's hub seeds removed. Any
    (module, role) that the full walk reaches but the hub-free walk does not is
    recorded in ``hub_only``: it is reachable, but only through a hub package.

    Patterns that match no package in this release are recorded per zone, and
    the coverage of the first-party inventory is counted, so the phase state can
    report the taxonomy's blind spots rather than hiding them.
    """
    computation = Computation(main_module=graph.main_module)
    hubs = zones_file.hub_packages

    seeds_by_zone = zone_seeds(graph, zones_file, drop_hubs=False)
    relative_values = tuple(graph.main_relative.values())
    for zone in zones_file.zones:
        seeds = seeds_by_zone[zone.id]
        dead = [
            pattern
            for pattern in zone.patterns
            if not any(matches_any(relative, (pattern,)) for relative in relative_values)
        ]
        if dead:
            computation.dead_patterns[zone.id] = dead
        # report excludes that match nothing, and count excluded packages
        if zone.exclude_patterns:
            dead_ex = [
                ep
                for ep in zone.exclude_patterns
                if not any(matches_any(relative, (ep,)) for relative in relative_values)
            ]
            if dead_ex:
                computation.dead_excludes[zone.id] = dead_ex
            # count how many packages would be excluded by this zone
            excluded = 0
            for relative in relative_values:
                if matches_any(relative, zone.exclude_patterns):
                    excluded += 1
            computation.excluded_counts[zone.id] = excluded
        else:
            computation.excluded_counts[zone.id] = 0

    role_depths, zone_module_depths = _role_module_depths(
        graph, zones_file.zones, seeds_by_zone
    )

    # The same walk with hub seeds removed: only their zone membership is
    # dropped, they stay traversable, so a dependency still reached by another
    # seed of the same role is not falsely called hub-only.
    hub_free_seeds = zone_seeds(graph, zones_file, drop_hubs=True)
    role_depths_hub_free, _ = _role_module_depths(
        graph, zones_file.zones, hub_free_seeds
    )
    computation.hub_only = {
        (module_path, role)
        for role, modules in role_depths.items()
        for module_path in modules
        if module_path not in role_depths_hub_free.get(role, {})
    }
    # Hub-free assignments: same exposure formula (1/distance) but using only
    # the hub-free walk. Roles that disappear without hub seeds are absent.
    for role in sorted(role_depths_hub_free):
        for module_path, distance in sorted(role_depths_hub_free[role].items()):
            if distance == 0:
                continue
            computation.hub_free_assignments.append(
                Assignment(
                    module_path=module_path,
                    role=role,
                    distance=distance,
                    exposure=1.0 / distance,
                )
            )

    # Coverage of the package inventory, reported honestly including the
    # unmatched names (capped so a large release cannot bloat the state).
    matched: set[str] = set()
    for zone in zones_file.zones:
        matched.update(graph.main_relative[seed] for seed in seeds_by_zone[zone.id])
    computation.first_party_packages = len(relative_values)
    computation.first_party_seeded = len(matched)
    # harness_excluded: excluded by some zone's exclude_patterns AND not seeded by any zone
    excluded_any = set()
    for zone in zones_file.zones:
        if zone.exclude_patterns:
            for relative in relative_values:
                if matches_any(relative, zone.exclude_patterns):
                    excluded_any.add(relative)
    harness_excluded = len(excluded_any - matched)
    computation.harness_excluded = harness_excluded
    computation.first_party_unmatched = sorted(set(relative_values) - matched)[
        :MAX_UNMATCHED_LISTED
    ]

    for zone in zones_file.zones:
        seeds = seeds_by_zone[zone.id]
        computation.zones.append(
            ZoneSummary(
                id=zone.id,
                role=zone.role,
                seed_packages=len(seeds),
                reached_modules=len(zone_module_depths[zone.id]),
            )
        )
        if not seeds:
            computation.warnings.append(
                f"zone '{zone.id}' matched no first-party package in this "
                "release; it contributes no assignments"
            )
        if zone.id in computation.dead_patterns:
            computation.warnings.append(
                f"zone '{zone.id}' has pattern(s) matching no first-party "
                f"package: {', '.join(computation.dead_patterns[zone.id])}"
            )
        if zone.id in computation.dead_excludes:
            computation.warnings.append(
                f"zone '{zone.id}' has exclude_pattern(s) matching no first-party "
                f"package: {', '.join(computation.dead_excludes[zone.id])}"
            )

    for role in sorted(role_depths):
        for module_path, distance in sorted(role_depths[role].items()):
            if distance == 0:
                continue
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
    # [dependency_version_id, role] pairs reachable only through a hub package.
    hub_only: list[list[Any]] = field(default_factory=list)
    hub_only_dependencies: int = 0
    # [dependency_version_id, role, exposure] from the hub-free walk: roles
    # that disappear without hub seeds are absent.
    hub_free_exposure: list[list[Any]] = field(default_factory=list)
    dead_patterns: dict[str, list[str]] = field(default_factory=dict)
    dead_excludes: dict[str, list[str]] = field(default_factory=dict)
    excluded_counts: dict[str, int] = field(default_factory=dict)
    harness_excluded: int = 0
    first_party_packages: int = 0
    first_party_seeded: int = 0
    first_party_unmatched: list[str] = field(default_factory=list)
    coverage_percent: float | None = None
    coverage_excluding_harness_percent: float | None = None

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
            "hub_only": list(self.hub_only),
            "hub_only_dependencies": self.hub_only_dependencies,
            "hub_free_exposure": [list(x) for x in self.hub_free_exposure],
            "dead_patterns": {k: list(v) for k, v in self.dead_patterns.items()},
            "dead_excludes": {k: list(v) for k, v in self.dead_excludes.items()},
            "excluded_counts": {k: int(v) for k, v in self.excluded_counts.items()},
            "harness_excluded": self.harness_excluded,
            "first_party_packages": self.first_party_packages,
            "first_party_seeded": self.first_party_seeded,
            "first_party_unmatched": list(self.first_party_unmatched),
            "coverage_percent": self.coverage_percent,
            "coverage_excluding_harness_percent": self.coverage_excluding_harness_percent,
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
    if status == "succeeded":
        # A succeeded step must not leave a stale failure_reason.
        structure_state.pop("failure_reason", None)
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
    cargo_lock_text: str | None = None,
    gradle_files: dict[str, str] | None = None,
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

    release = db.get(Release, scan.release_id)
    client = getattr(release, "client", None)
    cargo = is_cargo_client(client)
    try:
        if zones_file is not None:
            zones = zones_file
        else:
            version_tag = getattr(release, "version_tag", None)
            zones = load_zones(
                zones_path_for(getattr(client, "slug", None)), version_tag=version_tag
            )
    except StructureError as exc:
        _record_state(db, scan, STATUS_FAILED, failure_reason=str(exc))
        return None

    if is_gradle_client(client):
        try:
            if gradle_files is None:
                if docker_client is None:
                    docker_client = fetch._docker_client()
                if volume is None:
                    volume = fetch.output_volume_name(scan_id)
                gradle_files = gradle_graph.read_project(docker_client, volume, fetch.FETCH_IMAGE)
            modules, gradle_warnings = gradle_graph.parse_project(gradle_files)
            graph = graph_from_gradle(modules)
        except gradle_graph.GradleGraphError as exc:
            _record_state(db, scan, STATUS_FAILED, failure_reason=str(exc))
            return None
        except Exception as exc:  # noqa: BLE001 - never leave the phase 'running'
            logger.exception("Unhandled error reading Gradle files for scan %s", scan_id)
            _record_state(db, scan, STATUS_FAILED,
                          failure_reason=f"structure analysis failed: {exc}")
            return None
        computation = compute_structure(graph, zones)
        computation.warnings.extend(gradle_warnings)
        computation.warnings.append(
            "Java graph comes from build.gradle declarations: only directly declared "
            "runtime libraries get a role; libraries that arrive transitively keep "
            "the unknown context"
        )
        try:
            return _persist(db, scan, zones_file=zones, graph=graph,
                            computation=computation, graph_source="gradle")
        except Exception as exc:  # noqa: BLE001
            db.rollback()
            logger.exception("Could not store structural assignments for scan %s", scan_id)
            _record_state(db, scan, STATUS_FAILED,
                          failure_reason=f"could not store structural assignments: {exc}")
            return None

    if cargo:
        try:
            if cargo_lock_text is None:
                if docker_client is None:
                    docker_client = fetch._docker_client()
                if volume is None:
                    volume = fetch.output_volume_name(scan_id)
                cargo_lock_text = cargo_graph.read_cargo_lock(
                    docker_client, volume, fetch.FETCH_IMAGE
                )
            lock = cargo_graph.parse_cargo_lock(cargo_lock_text)
            graph = graph_from_cargo_lock(lock)
        except cargo_graph.CargoLockError as exc:
            _record_state(db, scan, STATUS_FAILED, failure_reason=str(exc))
            return None
        except Exception as exc:  # noqa: BLE001 - never leave the phase 'running'
            logger.exception("Unhandled error reading Cargo.lock for scan %s", scan_id)
            _record_state(
                db, scan, STATUS_FAILED, failure_reason=f"structure analysis failed: {exc}"
            )
            return None
        computation = compute_structure(graph, zones)
        computation.warnings.extend(lock.warnings)
        computation.warnings.append(
            "Rust graph is crate-level and comes from Cargo.lock, which also "
            "includes workspace dev-dependencies and every platform's crates; "
            "distances can be shorter than in the built validator"
        )
        try:
            return _persist(db, scan, zones_file=zones, graph=graph,
                            computation=computation, graph_source="cargo-lock")
        except Exception as exc:  # noqa: BLE001 - never leave the phase 'running'
            db.rollback()
            logger.exception("Could not store structural assignments for scan %s", scan_id)
            _record_state(db, scan, STATUS_FAILED,
                          failure_reason=f"could not store structural assignments: {exc}")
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
    graph_source: str = "go-list",
) -> StructureResult:
    """Replace this scan's role assignments and record the outcome.

    Idempotent by construction: every assignment row for the scan is deleted
    first, then the freshly computed rows are inserted, so re-running never
    duplicates or leaves stale assignments behind.
    """
    scan_id = scan.id
    result = StructureResult()
    result.provenance = {
        # The file the caller names is the index; the file actually applied is
        # the layout. Both are recorded so provenance is unambiguous.
        "zones_file": (zones_file.index_path or zones_file.path).name,
        "zones_sha256": zones_file.sha256,
        "zones_name": zones_file.name,
        "layout": zones_file.layout,
        "layout_file": zones_file.path.name,
        "layout_sha256": zones_file.sha256,
        "index_sha256": zones_file.index_sha256,
        "hub_packages": list(zones_file.hub_packages),
        "main_module": graph.main_module,
        "go_packages": len(graph.packages),
        "go_main_packages": len(graph.main_relative),
        "go_dependency_modules": len(graph.dependency_modules),
        "go_load_errors": graph.load_errors,
        "method": METHOD_RULE,
        "graph_source": graph_source,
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
    # Graph node -> dependency row. Go modules are keyed by module path (one
    # version per build); Cargo crates by name@version (Cargo can lock two).
    golang_id_by_name: dict[str, int] = {}
    for dependency_version_id, ecosystem, package_name, version in dependencies:
        if graph_source == "cargo-lock":
            if ecosystem == cargo_graph.CARGO_ECOSYSTEM:
                golang_id_by_name[cargo_graph.package_key(package_name, version)] = dependency_version_id
        elif graph_source == "gradle":
            if ecosystem == "maven":
                golang_id_by_name[package_name] = dependency_version_id
        elif ecosystem == GO_ECOSYSTEM:
            golang_id_by_name[package_name] = dependency_version_id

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

    # hub_only pairs are the same (module, role) pairs the walk flagged, kept
    # only when they were actually stored as an assignment (a pair for an
    # uncatalogued or unknown-role module has no row to annotate).
    hub_only_rows: list[list[Any]] = []
    hub_only_deps: set[int] = set()
    for module_path, role in sorted(computation.hub_only):
        dependency_version_id = golang_id_by_name.get(module_path)
        if dependency_version_id is None or dependency_version_id not in matched_ids:
            continue
        if role_ids.get(role) is None:
            continue
        hub_only_rows.append([dependency_version_id, role])
        hub_only_deps.add(dependency_version_id)
    result.hub_only = hub_only_rows
    result.hub_only_dependencies = len(hub_only_deps)

    # hub_free_exposure: same mapping as assignments but from the hub-free walk.
    hub_free_rows: list[list[Any]] = []
    for module_path, role in {
        (a.module_path, a.role) for a in computation.hub_free_assignments
    }:
        dependency_version_id = golang_id_by_name.get(module_path)
        if dependency_version_id is None:
            continue
        exposure = next(
            (
                a.exposure
                for a in computation.hub_free_assignments
                if a.module_path == module_path and a.role == role
            ),
            0.0,
        )
        hub_free_rows.append([dependency_version_id, role, exposure])
    result.hub_free_exposure = hub_free_rows

    result.dead_patterns = computation.dead_patterns
    result.dead_excludes = computation.dead_excludes
    result.excluded_counts = computation.excluded_counts
    result.harness_excluded = computation.harness_excluded
    result.first_party_packages = computation.first_party_packages
    result.first_party_seeded = computation.first_party_seeded
    result.first_party_unmatched = computation.first_party_unmatched
    result.coverage_percent = (
        round(
            100.0 * computation.first_party_seeded / computation.first_party_packages,
            1,
        )
        if computation.first_party_packages
        else None
    )
    effective = computation.first_party_packages - computation.harness_excluded
    result.coverage_excluding_harness_percent = (
        round(100.0 * computation.first_party_seeded / effective, 1)
        if effective > 0
        else result.coverage_percent
    )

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
