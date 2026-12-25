"""Parse a stored CycloneDX SBOM into DepChain's dependency tables.

Only the standard library is used: CycloneDX is just JSON, and the parse has to
be reproducible and auditable.

Two things about CycloneDX matter here.

**Components carry Package URLs (purls).** A purl looks like
``pkg:<type>/<namespace>/<name>@<version>``; the version is percent-encoded (Go
modules such as ``v3.0.1+incompatible`` appear as ``v3.0.1%2Bincompatible``).
The purl type is the ecosystem (``golang``, ``npm``, ``maven``, ``cargo``,
``github`` ...) and the name is the package identity. Syft also emits
non-package components -- ``file`` entries and, occasionally, binaries matched
by a file-signature cataloger -- which are *not* dependencies and are skipped.

**The dependency graph is the top-level ``dependencies`` array.** Each entry is
``{"ref": ..., "dependsOn": [...]}``, where ``ref`` is a component's
``bom-ref``. Distance from ``metadata.component`` (the root) along ``dependsOn``
is a component's depth, and depth 1 means the root depends on it directly.

Not every producer emits that array. Syft, for a directory source, reports
package-to-*file* relationships only and omits ``dependencies`` entirely
(anchore/syft#3071). When it is absent this module records
``graph_available = False`` and leaves depth unknown rather than inventing a
graph; see ``DEPTH_UNKNOWN``.
"""

import logging
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import unquote

from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from app.db.models import (
    Dependency,
    DependencyVersion,
    ReleaseDependency,
)

logger = logging.getLogger(__name__)

SBOM_FORMAT = "cyclonedx"

# Recorded when the SBOM carries no dependency graph, so a real depth cannot be
# known. Distinct from every real depth (0+).
DEPTH_UNKNOWN = -1

# Component types that are never a dependency of the scanned project.
NON_PACKAGE_COMPONENT_TYPES = frozenset({"file"})

UNKNOWN_VERSION = "UNKNOWN"


@dataclass(frozen=True)
class ParsedComponent:
    """One usable package from a CycloneDX document."""

    bom_ref: str
    ecosystem: str
    package_name: str
    version: str
    purl_base: str


@dataclass
class ParseResult:
    """What a parse produced, including anything worth surfacing."""

    components_seen: int = 0
    components_used: int = 0
    components_skipped: int = 0
    dependencies: int = 0
    dependency_versions: int = 0
    release_dependencies: int = 0
    graph_available: bool = False
    root_ref: str | None = None
    warnings: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "components_seen": self.components_seen,
            "components_used": self.components_used,
            "components_skipped": self.components_skipped,
            "dependencies": self.dependencies,
            "dependency_versions": self.dependency_versions,
            "release_dependencies": self.release_dependencies,
            "graph_available": self.graph_available,
            "root_ref": self.root_ref,
            "warnings": list(self.warnings),
        }


class SbomParseError(ValueError):
    """The stored document is not a usable CycloneDX SBOM."""


def parse_purl(purl: str | None) -> tuple[str, str, str] | None:
    """Split a purl into ``(ecosystem, package_name, version)``.

    Returns ``None`` for anything that is not a usable purl, so callers can skip
    components rather than storing a junk dependency row.
    """
    if not purl or not purl.startswith("pkg:"):
        return None
    remainder = purl[len("pkg:") :]
    # Subpath (#...) and qualifiers (?type=jar...) are not part of the name or
    # the version; Syft adds them to Maven purls.
    remainder = remainder.split("#", 1)[0].split("?", 1)[0]
    # rfind: a purl version may contain '@' once percent-decoded, but in the
    # encoded form only the separator is literal.
    at = remainder.rfind("@")
    if at != -1:
        remainder, version = remainder[:at], remainder[at + 1 :]
    else:
        version = ""
    slash = remainder.find("/")
    if slash == -1:
        return None
    ecosystem = remainder[:slash]
    name = remainder[slash + 1 :]
    if not ecosystem or not name:
        return None
    name = unquote(name)
    if ecosystem == "maven" and "/" in name:
        # OSV names Maven packages "groupId:artifactId".
        group, _, artifact = name.rpartition("/")
        name = f"{group}:{artifact}"
    return unquote(ecosystem), name, unquote(version)


def purl_without_version(purl: str) -> str:
    """``pkg:golang/x/y@v1`` -> ``pkg:golang/x/y``, for ``dependencies.purl_base``."""
    purl = purl.split("#", 1)[0].split("?", 1)[0]
    at = purl.rfind("@")
    return purl if at == -1 else purl[:at]


def extract_components(
    document: dict[str, Any],
    *,
    exclude_purl_names: frozenset[str] | None = None,
) -> tuple[list[ParsedComponent], int, int]:
    """Collect usable package components.

    Returns ``(components, seen, skipped)``. Components are deduplicated on
    ``(ecosystem, package_name, version)`` because a single SBOM legitimately
    lists the same package more than once (Syft emits one component per
    manifest location).
    """
    raw_components = document.get("components") or []
    if not isinstance(raw_components, list):
        raise SbomParseError("CycloneDX 'components' must be a list")

    exclude = exclude_purl_names or frozenset()
    unique: dict[tuple[str, str, str], ParsedComponent] = {}
    skipped = 0

    for raw in raw_components:
        if not isinstance(raw, dict):
            skipped += 1
            continue
        if raw.get("type") in NON_PACKAGE_COMPONENT_TYPES:
            skipped += 1
            continue
        purl = raw.get("purl")
        parsed = parse_purl(purl)
        if parsed is None:
            skipped += 1
            continue
        ecosystem, name, version = parsed
        if name in exclude:
            # The scanned project itself is not one of its own dependencies.
            skipped += 1
            continue
        if not version:
            version = raw.get("version") or UNKNOWN_VERSION
            if version == "":
                version = UNKNOWN_VERSION

        key = (ecosystem, name, version)
        if key in unique:
            skipped += 1
            continue
        unique[key] = ParsedComponent(
            bom_ref=raw.get("bom-ref") or "",
            ecosystem=ecosystem,
            package_name=name,
            version=version,
            purl_base=purl_without_version(purl),
        )

    return list(unique.values()), len(raw_components), skipped


def build_dependency_graph(
    document: dict[str, Any],
) -> dict[str, list[str]]:
    """Map ``bom-ref`` -> list of ``dependsOn`` refs, per the CycloneDX spec."""
    entries = document.get("dependencies")
    if not isinstance(entries, list) or not entries:
        return {}
    graph: dict[str, list[str]] = {}
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        ref = entry.get("ref")
        if not ref:
            continue
        depends_on = entry.get("dependsOn") or []
        if not isinstance(depends_on, list):
            depends_on = []
        graph[ref] = [d for d in depends_on if isinstance(d, str)]
    return graph


def compute_depths(
    graph: dict[str, list[str]],
    root_ref: str | None,
) -> dict[str, int]:
    """Breadth-first distance from ``root_ref`` along ``dependsOn``.

    Shortest path, so the first time a ref is reached fixes its depth. Only
    nodes already visited are expanded, which makes cycles safe: a dependency
    cycle contributes no progress and cannot loop forever. Refs not reachable
    from the root are simply absent from the result.
    """
    if not graph or root_ref is None or root_ref not in graph:
        return {}
    depths: dict[str, int] = {root_ref: 0}
    queue = [root_ref]
    head = 0
    while head < len(queue):
        current = queue[head]
        head += 1
        current_depth = depths[current]
        for child in graph.get(current, ()):
            if child not in depths:
                depths[child] = current_depth + 1
                queue.append(child)
    return depths


def root_ref_of(document: dict[str, Any]) -> str | None:
    metadata = document.get("metadata") or {}
    component = metadata.get("component") or {}
    ref = component.get("bom-ref")
    return ref if isinstance(ref, str) else None


def tool_version(document: dict[str, Any]) -> str | None:
    """The generating tool's version, from CycloneDX ``metadata.tools``.

    Syft records itself here as ``{"name": "syft", "version": "1.54.0", ...}``,
    which saves launching a second container just to ask ``syft version``.
    """
    metadata = document.get("metadata") or {}
    tools = metadata.get("tools") or {}
    entries = tools.get("components") if isinstance(tools, dict) else None
    if not isinstance(entries, list):
        entries = tools if isinstance(tools, list) else []
    for entry in entries:
        if isinstance(entry, dict) and entry.get("version"):
            name = entry.get("name") or "tool"
            return f"{name} {entry['version']}"
    return None


def _upsert_dependency(db: Session, component: ParsedComponent) -> int:
    """Reuse or create the globally-unique ``dependencies`` row."""
    stmt = (
        pg_insert(Dependency)
        .values(
            ecosystem=component.ecosystem,
            package_name=component.package_name,
            purl_base=component.purl_base,
        )
        .on_conflict_do_nothing(index_elements=["ecosystem", "package_name"])
        .returning(Dependency.id)
    )
    dependency_id = db.execute(stmt).scalar()
    if dependency_id is not None:
        return dependency_id
    # Conflict: the row already exists, so adopt it rather than duplicate.
    return db.execute(
        select(Dependency.id).where(
            Dependency.ecosystem == component.ecosystem,
            Dependency.package_name == component.package_name,
        )
    ).scalar_one()


def _upsert_dependency_version(db: Session, dependency_id: int, version: str) -> int:
    stmt = (
        pg_insert(DependencyVersion)
        .values(dependency_id=dependency_id, version=version)
        .on_conflict_do_nothing(index_elements=["dependency_id", "version"])
        .returning(DependencyVersion.id)
    )
    version_id = db.execute(stmt).scalar()
    if version_id is not None:
        return version_id
    return db.execute(
        select(DependencyVersion.id).where(
            DependencyVersion.dependency_id == dependency_id,
            DependencyVersion.version == version,
        )
    ).scalar_one()


def _upsert_release_dependency(
    db: Session,
    scan_id: int,
    dependency_version_id: int,
    is_direct: bool,
    depth: int,
) -> bool:
    """Insert the scan->version link; return True if a new row was created.

    Re-running SBOM generation for the same scan must not duplicate rows, so the
    scan's existing ``is_direct``/``depth`` win over a newly computed value.
    """
    stmt = (
        pg_insert(ReleaseDependency)
        .values(
            scan_id=scan_id,
            dependency_version_id=dependency_version_id,
            is_direct=is_direct,
            depth=depth,
        )
        .on_conflict_do_nothing(
            index_elements=["scan_id", "dependency_version_id"],
        )
        .returning(ReleaseDependency.id)
    )
    return db.execute(stmt).scalar() is not None


def parse_sbom(
    db: Session,
    scan_id: int,
    document: dict[str, Any],
    *,
    exclude_purl_names: frozenset[str] | None = None,
) -> ParseResult:
    """Store a CycloneDX document's components as DepChain dependencies.

    ``dependencies`` is keyed by (ecosystem, package_name) and is deliberately
    global: the same package found in a previous scan of this or any other
    client is reused. ``dependency_versions`` is keyed by (dependency, version)
    and ``release_dependencies`` by (scan, version), so re-running is safe.
    """
    if not isinstance(document, dict):
        raise SbomParseError("SBOM must be a JSON object")
    if not document.get("components"):
        raise SbomParseError(
            "SBOM contains no components; Syft did not identify any packages"
        )

    components, seen, skipped = extract_components(
        document, exclude_purl_names=exclude_purl_names
    )
    result = ParseResult(
        components_seen=seen,
        components_skipped=skipped,
        components_used=len(components),
    )

    if not components:
        raise SbomParseError(
            f"SBOM listed {seen} components but none were usable packages "
            "(no purl, or all were non-package/file entries)"
        )

    graph = build_dependency_graph(document)
    result.root_ref = root_ref_of(document)
    depths = compute_depths(graph, result.root_ref)
    result.graph_available = bool(depths)

    if not result.graph_available:
        result.warnings.append(
            "SBOM carried no 'dependencies' graph, so is_direct/depth could not "
            "be computed; every component is stored with "
            f"depth={DEPTH_UNKNOWN} and is_direct=false"
        )

    known_refs = {c.bom_ref for c in components if c.bom_ref}
    for component in components:
        # The root is the scanned project itself, not a dependency of anything,
        # so it is never given a dependencies row either.
        if component.bom_ref and component.bom_ref == result.root_ref:
            continue

        dependency_id = _upsert_dependency(db, component)
        version_id = _upsert_dependency_version(db, dependency_id, component.version)

        if result.graph_available:
            depth = depths.get(component.bom_ref, DEPTH_UNKNOWN)
            if depth == DEPTH_UNKNOWN:
                result.warnings.append(
                    f"{component.package_name} was not reachable from the SBOM "
                    "root; stored with depth=unknown"
                )
        else:
            depth = DEPTH_UNKNOWN

        is_direct = depth == 1
        if _upsert_release_dependency(db, scan_id, version_id, is_direct, depth):
            result.release_dependencies += 1

    unknown_refs = known_refs - set(depths) if depths else set()
    for ref in sorted(unknown_refs):
        if ref == result.root_ref:
            continue
        logger.debug("No depth for SBOM ref %s", ref)

    # Count what now exists for this scan rather than what this run inserted, so
    # a repeat run reports the true totals.
    result.dependency_versions = db.execute(
        select(func.count(func.distinct(DependencyVersion.id)))
        .select_from(ReleaseDependency)
        .join(
            DependencyVersion,
            DependencyVersion.id == ReleaseDependency.dependency_version_id,
        )
        .where(ReleaseDependency.scan_id == scan_id)
    ).scalar_one()

    result.dependencies = db.execute(
        select(func.count(func.distinct(Dependency.id)))
        .select_from(ReleaseDependency)
        .join(
            DependencyVersion,
            DependencyVersion.id == ReleaseDependency.dependency_version_id,
        )
        .join(Dependency, Dependency.id == DependencyVersion.dependency_id)
        .where(ReleaseDependency.scan_id == scan_id)
    ).scalar_one()

    db.commit()
    return result