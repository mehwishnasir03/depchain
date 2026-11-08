"""Read-only quality report on the structural zone mapping (Phase 8).

This script answers one question: *does the per-zone structural signal actually
discriminate between dependencies, or does every dependency end up equally
"exposed" through a handful of hub packages?* It reads the stored
``dependency_role_assignments`` and the real import graph, then prints a report.

It is deliberately read-only:

* The database is only ever queried. There is no ``add``/``delete``/``commit``.
* ``geth_zones.json`` and ``structure.py`` are used as-is, never modified.
* The Go graph is read with the same helper the pipeline uses
  (``go_graph.read_go_metadata``), which mounts the scan's source volume
  read-only and runs ``go list``; nothing is written back.

The sensitivity experiment in section 6 recomputes assignments with the hub
first-party packages removed *from the seed sets only*. They stay in the graph,
so a dependency reached only through a hub is still reachable unless no other
zone can reach it -- that is exactly the point: it shows what the hubs were
propping up.

Run it inside the backend container::

    docker compose exec -T backend python -m scripts.zone_report

Optionally pass scan ids::

    docker compose exec -T backend python -m scripts.zone_report 5 7
"""

from __future__ import annotations

import json
import sys
from collections import defaultdict
from typing import Any

from app.db.models import (
    Dependency,
    DependencyRoleAssignment,
    DependencyVersion,
    Finding,
    FunctionalRole,
    Release,
    ReleaseDependency,
    Scan,
    Vulnerability,
)
from app.db.session import SessionLocal
from app.pipeline import fetch, go_graph, structure

DEFAULT_SCAN_IDS = (5, 7)

# Modules whose absence from a CGO_ENABLED=0 `go list` stream is worth
# explaining: they are cgo bindings, so the packages that import them are
# simply not compiled on this platform.
CGO_MODULES = ("github.com/ethereum/c-kzg-4844", "github.com/supranational/blst")

# Ordered exposure buckets. Exposure is 1/distance, so the only values that
# occur are 1, 1/2, 1/3, ...; the last bucket catches everything beyond 1/4.
EXPOSURE_BUCKETS: tuple[tuple[str, Any], ...] = (
    ("1.0   (distance 1)", lambda e: e == 1.0),
    ("0.5   (distance 2)", lambda e: e == 0.5),
    ("0.333 (distance 3)", lambda e: round(e, 3) == 0.333),
    ("0.25  (distance 4)", lambda e: e == 0.25),
    ("<=0.2 (distance 5+)", lambda e: e <= 0.2),
)

GREEN = "\033[32m"
RED = "\033[31m"
DIM = "\033[2m"
RESET = "\033[0m"


def _title(text: str) -> None:
    print()
    print("=" * 78)
    print(text)
    print("=" * 78)


def _sub(title: str) -> None:
    print(f"\n-- {title}")


# --- graph and seeds -------------------------------------------------------


def load_graph(scan_id: int) -> tuple[structure.GoGraph, dict[str, dict[str, Any]]]:
    """Read the scan's go list stream once.

    Returns the parsed import graph plus the raw per-package objects (needed for
    the CgoFiles/IgnoredGoFiles evidence, which the graph intentionally drops).
    """
    metadata = go_graph.read_go_metadata(
        fetch._docker_client(), fetch.output_volume_name(scan_id)
    )
    graph = structure.parse_go_packages(metadata.listing)
    decoder = json.JSONDecoder()
    text = metadata.listing or ""
    index, length = 0, len(text)
    raw_by_path: dict[str, dict[str, Any]] = {}
    while index < length:
        while index < length and text[index].isspace():
            index += 1
        if index >= length:
            break
        obj, index = decoder.raw_decode(text, index)
        if isinstance(obj, dict) and obj.get("ImportPath"):
            raw_by_path[obj["ImportPath"]] = obj
    return graph, raw_by_path


def _is_hub_seed(relative: str, hubs: tuple[str, ...]) -> bool:
    return any(
        relative == hub or relative.startswith(hub + "/")
        for hub in hubs
    )


def _zone_seeds(
    graph: structure.GoGraph,
    zones_file: structure.ZonesFile,
    *,
    drop_hubs: bool = False,
) -> dict[str, list[str]]:
    """zone id -> first-party import paths that seed it."""
    return structure.zone_seeds(graph, zones_file, drop_hubs=drop_hubs)


def _role_depths(
    graph: structure.GoGraph,
    zones_file: structure.ZonesFile,
    *,
    drop_hubs: bool = False,
) -> dict[str, dict[str, int]]:
    """Re-derive ``structure.compute_structure``'s role depths, seedable.

    ``compute_structure`` has no hook for dropping seeds, so the walk is
    reproduced here with the same helpers (``matches_any`` and
    ``reachable_depths``) and the same collapse rule (smaller distance wins
    when two zones share a role).
    """
    seeds_by_zone = _zone_seeds(graph, zones_file, drop_hubs=drop_hubs)
    role_depths: dict[str, dict[str, int]] = {}
    for zone in zones_file.zones:
        depths = structure.reachable_depths(graph, seeds_by_zone[zone.id])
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
    return role_depths


def _per_module(role_depths: dict[str, dict[str, int]]) -> dict[str, dict[str, float]]:
    """module path -> {role: exposure}."""
    per_module: dict[str, dict[str, float]] = defaultdict(dict)
    for role, depths in role_depths.items():
        for module_path, distance in depths.items():
            per_module[module_path][role] = 1.0 / distance
    return per_module


# --- sections 1-3: taxonomy over first-party packages ----------------------


def report_coverage(graph: structure.GoGraph, zones_file: structure.ZonesFile) -> None:
    rels = list(graph.main_relative.values())
    matched: dict[str, list[str]] = defaultdict(list)
    for zone in zones_file.zones:
        for relative in rels:
            if structure.matches_any(relative, zone.patterns):
                matched[relative].append(zone.id)
    seeded = set(matched)
    missing = [r for r in rels if r not in seeded]

    print("\n-- 1. Coverage of first-party packages --")
    print(f"   first-party packages total : {len(rels)}")
    print(f"   matched by >=1 zone        : {len(seeded)}")
    print(f"   matched by no zone         : {len(missing)}")
    if missing:
        groups: dict[str, list[str]] = defaultdict(list)
        for relative in missing:
            top = relative.split("/", 1)[0] if "/" in relative else (relative or "<root>")
            groups[top].append(relative)
        for top in sorted(groups, key=lambda k: (-len(groups[k]), k)):
            names = ", ".join(sorted(groups[top]))
            print(f"      {top}: {len(groups[top])}  [{names}]")

    print("\n-- 2. Zone patterns that match no first-party package --")
    for zone in zones_file.zones:
        dead = [
            pattern
            for pattern in zone.patterns
            if not any(structure.matches_any(r, (pattern,)) for r in rels)
        ]
        status = "none" if not dead else ", ".join(dead)
        print(f"   {zone.id:18s} ({zone.role:14s}) seed-pkgs="
              f"{sum(1 for r in rels if structure.matches_any(r, zone.patterns)):3d}"
              f"  dead patterns: {status}")

    print("\n-- 3. First-party packages matched by more than one zone --")
    overlaps = {r: zs for r, zs in matched.items() if len(zs) > 1}
    print(f"   count: {len(overlaps)} of {len(seeded)} matched packages")
    for relative in sorted(overlaps):
        print(f"      {relative}: {', '.join(overlaps[relative])}")


# --- sections 4-5: stored assignments --------------------------------------


def _stored_rows(db, scan_id: int):
    return (
        db.query(
            DependencyRoleAssignment.dependency_version_id,
            FunctionalRole.slug,
            DependencyRoleAssignment.structural_exposure,
        )
        .join(FunctionalRole, FunctionalRole.id == DependencyRoleAssignment.functional_role_id)
        .filter(DependencyRoleAssignment.scan_id == scan_id)
        .all()
    )


def report_stored(db, scan_id: int) -> dict[int, dict[str, float]]:
    rows = _stored_rows(db, scan_id)
    per_role: dict[str, list[float]] = defaultdict(list)
    per_dep: dict[int, dict[str, float]] = defaultdict(dict)
    for dep_id, slug, exposure in rows:
        per_role[slug].append(exposure or 0.0)
        per_dep[dep_id][slug] = exposure or 0.0

    print("\n-- 4. Per role: rows and exposure distribution --")
    for slug in sorted(per_role):
        values = per_role[slug]
        buckets = {label: 0 for label, _ in EXPOSURE_BUCKETS}
        for value in values:
            for label, test in EXPOSURE_BUCKETS:
                if test(value):
                    buckets[label] += 1
                    break
        dist = "  ".join(f"{label}: {buckets[label]}" for label, _ in EXPOSURE_BUCKETS)
        print(f"   {slug:14s} rows={len(values):4d}  {dist}")

    print("\n-- 5. Discrimination: how many reached dependencies are strongly exposed --")
    reached = len(per_dep)
    overall_ge_half = sum(1 for roles in per_dep.values() if max(roles.values()) >= 0.5)
    overall_direct = sum(1 for roles in per_dep.values() if max(roles.values()) == 1.0)
    consensus = {
        d: roles["consensus"] for d, roles in per_dep.items() if "consensus" in roles
    }
    consensus_ge_half = sum(1 for e in consensus.values() if e >= 0.5)

    def pct(part: int, whole: int) -> str:
        return f"{part}/{whole} ({100.0 * part / whole:.1f}%)" if whole else "n/a"

    print(f"   reached dependencies                : {reached}")
    print(f"   max exposure >= 0.5 (overall)       : {pct(overall_ge_half, reached)}")
    print(f"   max exposure == 1.0 (overall)       : {pct(overall_direct, reached)}")
    print(f"   consensus rows                      : {len(consensus)}")
    print(f"   consensus exposure >= 0.5           : {pct(consensus_ge_half, len(consensus))}")
    return per_dep


def _golang_modules_by_dep_id(db, scan_id: int) -> dict[int, str]:
    rows = (
        db.query(ReleaseDependency.dependency_version_id, Dependency.package_name)
        .join(DependencyVersion, DependencyVersion.id == ReleaseDependency.dependency_version_id)
        .join(Dependency, Dependency.id == DependencyVersion.dependency_id)
        .filter(
            ReleaseDependency.scan_id == scan_id,
            Dependency.ecosystem == structure.GO_ECOSYSTEM,
        )
        .all()
    )
    return {dep_id: package_name for dep_id, package_name in rows}


# --- section 6: hub-seed sensitivity ---------------------------------------


def report_sensitivity(
    graph: structure.GoGraph,
    zones_file: structure.ZonesFile,
    stored_by_module: dict[str, dict[str, float]],
) -> tuple[dict[str, dict[str, float]], dict[str, dict[str, float]]]:
    base_depths = _role_depths(graph, zones_file)
    hub_depths = _role_depths(graph, zones_file, drop_hubs=True)
    base = _per_module(base_depths)
    hub = _per_module(hub_depths)

    # The stored rows were produced by the real patient; re-deriving them here
    # proves the report's baseline is the same signal, not a lookalike.
    mismatches = 0
    for module, roles in stored_by_module.items():
        if module not in base or {
            k: round(v, 6) for k, v in base[module].items()
        } != {k: round(v, 6) for k, v in roles.items()}:
            mismatches += 1
    print("\n-- 6. Sensitivity: hub first-party packages removed as seeds --")
    print(f"   stored vs re-derived baseline: {len(stored_by_module)} modules, "
          f"{mismatches} mismatch(es)")
    print(f"   hub seed paths removed: {', '.join(zones_file.hub_packages) or '(none)'}")
    print("   (they remain traversable; only their zone membership is dropped)")
    print("   (a seed is dropped if its path equals or is under one of the names;"
          " exact-only would drop just 'core' and 'internal/ethapi')")

    base_seeds = _zone_seeds(graph, zones_file)
    hub_seeds = _zone_seeds(graph, zones_file, drop_hubs=True)
    print("\n   seeds per zone before -> after:")
    for zone in zones_file.zones:
        before, after = len(base_seeds[zone.id]), len(hub_seeds[zone.id])
        flag = "  <-- emptied" if before and not after else ""
        print(f"      {zone.id:18s} {before:3d} -> {after:3d}{flag}")

    base_modules = set(base)
    hub_modules = set(hub)
    lost = base_modules - hub_modules
    gained = hub_modules - base_modules
    common = base_modules & hub_modules
    role_changed = [
        m for m in common if set(base[m]) != set(hub[m])
    ]
    exposure_changed = [
        m
        for m in common
        if any(abs(base[m][role] - hub[m].get(role, -1.0)) > 1e-9 for role in base[m])
    ]
    max_changed = [
        m for m in common if max(base[m].values()) != max(hub[m].values())
    ]

    print(f"\n   dependencies (modules) reachable before : {len(base_modules)}")
    print(f"   after hub removal                       : {len(hub_modules)}")
    print(f"   became unreachable (lost)               : {len(lost)}")
    print(f"   newly reachable (unexpected)            : {len(gained)}")
    print(f"   role set changed                        : {len(role_changed)}")
    print(f"   any exposure changed                    : {len(exposure_changed)}")
    print(f"   max exposure changed                    : {len(exposure_changed)}")

    def sample(items, limit=12):
        for m in sorted(items)[:limit]:
            before = ", ".join(f"{r}={base[m][r]:.3f}" for r in sorted(base[m]))
            after = ", ".join(f"{r}:{hub[m][r]:.3f}" for r in sorted(hub[m])) or "unreached"
            print(f"      {m}\n         before: {before}\n         after : {after}")

    if role_changed:
        print("\n   role-set changes (first 10):")
        show = role_changed[:10]
        for m in show:
            b = ", ".join(sorted(base[m]))
            a = ", ".join(sorted(hub[m])) or "unreached"
            print(f"      {m}\n         before roles: {b}\n         after  roles: {a}")
    if lost:
        print("\n   became unreachable (first 10):")
        for m in sorted(lost)[:10]:
            print(f"      {m}  (was: {', '.join(sorted(base[m]))})")
    return base, hub


# --- section 7: vulnerability findings -------------------------------------


def report_findings(
    db,
    scan_id: int,
    base: dict[str, dict[str, float]],
    hub: dict[str, dict[str, float]],
) -> None:
    rows = (
        db.query(
            Finding.dependency_version_id,
            Dependency.ecosystem,
            Dependency.package_name,
            DependencyVersion.version,
            Vulnerability.osv_id,
            Vulnerability.cve_id,
        )
        .join(DependencyVersion, DependencyVersion.id == Finding.dependency_version_id)
        .join(Dependency, Dependency.id == DependencyVersion.dependency_id)
        .join(Vulnerability, Vulnerability.id == Finding.vulnerability_id)
        .filter(Finding.scan_id == scan_id)
        .all()
    )
    by_dep: dict[int, dict[str, Any]] = {}
    for dep_id, ecosystem, package_name, version, osv_id, cve_id in rows:
        entry = by_dep.setdefault(
            dep_id,
            {
                "ecosystem": ecosystem,
                "package_name": package_name,
                "version": version,
                "advisories": [],
            },
        )
        entry["advisories"].append(cve_id or osv_id)

    print("\n-- 7. Dependencies that have vulnerability findings --")
    print(f"   findings: {len(rows)} across {len(by_dep)} distinct dependencies")
    if not by_dep:
        return
    for dep_id in sorted(by_dep, key=lambda d: by_dep[d]["package_name"]):
        entry = by_dep[dep_id]
        module = entry["package_name"]
        if entry["ecosystem"] != structure.GO_ECOSYSTEM:
            mapping = f"no Go import graph ({entry['ecosystem']})"
        elif module not in base:
            mapping = "not reached by any zone"
        else:
            before = ", ".join(
                f"{role}={base[module][role]:.3f}" for role in sorted(base[module])
            )
            after = (
                ", ".join(f"{role}={hub[module][role]:.3f}" for role in sorted(hub[module]))
                if module in hub
                else "none"
            )
            mapping = f"zones: {before}  |  after hub removal: {after}"
        advisories = ", ".join(sorted(set(entry["advisories"])))
        print(f"\n   {module}@{entry['version']}  [{entry['ecosystem']}]")
        print(f"      advisories: {advisories}")
        print(f"      {mapping}")
    # count changes
    changed = 0
    for dep_id, entry in by_dep.items():
        module = entry["package_name"]
        if entry["ecosystem"] != structure.GO_ECOSYSTEM:
            continue
        if module not in base:
            continue
        if module not in hub:
            changed += 1
            continue
        if set(base[module].keys()) != set(hub[module].keys()):
            changed += 1
            continue
        if abs(max(base[module].values()) - max(hub[module].values())) > 1e-12:
            changed += 1
            continue
    print(f"\n   dependencies whose max exposure or role set changed (hub removal): {changed}")


# --- section 8: stored hub-only pairs --------------------------------------


def report_hub_only(state: dict[str, Any], module_by_id: dict[int, str]) -> None:
    pairs = [tuple(pair) for pair in (state.get("hub_only") or [])]
    print("\n-- 8. Hub-only (role, dependency) pairs (stored) --")
    print(f"   pairs: {len(pairs)} across "
          f"{state.get('hub_only_dependencies', '?')} dependencies")
    by_role: dict[str, list[str]] = defaultdict(list)
    for dep_id, role in pairs:
        by_role[str(role)].append(module_by_id.get(int(dep_id), f"<{dep_id}>"))
    for role in sorted(by_role):
        names = sorted(by_role[role])
        extra = f" (+{len(names) - 6} more)" if len(names) > 6 else ""
        print(f"   {role:14s} {len(names):3d}  {', '.join(names[:6])}{extra}")


# --- section 9: cgo-gated packages -----------------------------------------


def report_cgo(graph: structure.GoGraph, raw_by_path: dict[str, dict[str, Any]]) -> None:
    print("\n-- 9. cgo-gated modules under CGO_ENABLED=0 --")
    for module in CGO_MODULES:
        present = sorted(
            p.import_path for p in graph.packages.values() if p.module_path == module
        )
        importers = sorted(
            p.import_path
            for p in graph.packages.values()
            if any(i == module or i.startswith(module + "/") for i in p.imports)
        )
        print(f"   {module}")
        print(f"      module packages in listing : {present or 'NONE'}")
        print(f"      imported by                 : {importers or 'no package in this listing'}")

    print("   first-party packages with cgo-gated files:")
    any_found = False
    for import_path in sorted(raw_by_path):
        raw = raw_by_path[import_path]
        main_module = graph.main_module
        if not import_path.startswith(main_module):
            continue
        cgo = raw.get("CgoFiles") or []
        ignored = raw.get("IgnoredGoFiles") or []
        gated = [f for f in ignored if "cgo" in f or "ckzg" in f or "blst" in f]
        if cgo or gated:
            any_found = True
            print(f"      {import_path}")
            print(f"         GoFiles        : {raw.get('GoFiles')}")
            print(f"         CgoFiles       : {cgo or '[]'}")
            print(f"         IgnoredGoFiles : {ignored}")
    if not any_found:
        print("      (none: every first-party package compiled without cgo)")


# --- driver ----------------------------------------------------------------


def report_scan(
    db, scan: Scan, zones_file: structure.ZonesFile, version_tag: str | None
) -> None:
    release = db.get(Release, scan.release_id)
    state = structure.structure_state(scan)
    index_name = (zones_file.index_path or zones_file.path).name
    print("\n" + "=" * 78)
    print(f"SCAN {scan.id}  release={getattr(release, 'version_tag', version_tag) or '?'}")
    print(f"   zones index : {index_name}"
          + (f"  sha256={zones_file.index_sha256[:16]}" if zones_file.index_sha256 else ""))
    print(f"   layout      : {zones_file.layout or '(self-contained)'}"
          f"  file={zones_file.path.name}  sha256={zones_file.sha256[:16]}")
    print(f"   hub packages: {', '.join(zones_file.hub_packages) or '(none)'}")
    print(f"   structure phase: status={state.get('status')} "
          f"stored reached={state.get('reached_dependencies')} rows={state.get('assignments')} "
          f"unreached={state.get('unreached_dependencies')}")
    if state.get("coverage_percent") is not None:
        print(f"   coverage    : {state.get('first_party_seeded')}/"
              f"{state.get('first_party_packages')} first-party packages "
              f"({state.get('coverage_percent')}%)")
    print("=" * 78)

    graph: structure.GoGraph | None = None
    raw_by_path: dict[str, dict[str, Any]] = {}
    try:
        graph, raw_by_path = load_graph(scan.id)
    except Exception as exc:  # noqa: BLE001 - report and continue to next scan
        print(f"\n   !! could not read the go list graph for scan {scan.id}: {exc}")
        print("      sections 1-3, 6, 8 and 9 need the graph and are skipped.")
    else:
        report_coverage(graph, zones_file)
        # seeds per zone comparison
        seeds = structure.zone_seeds(graph, zones_file)
        stored_zones = {z['id']: z for z in state.get('zones', [])}
        print("\n-- Seeds per zone (computed now vs stored) --")
        for zone in zones_file.zones:
            now = len(seeds.get(zone.id, []))
            stored = stored_zones.get(zone.id, {}).get('seed_packages')
            marker = "OK" if stored == now else "DIFF"
            print(f"   {zone.id:18s} now={now:3d} stored={stored} {marker}")

    stored = report_stored(db, scan.id)
    modules_by_dep_id = _golang_modules_by_dep_id(db, scan.id)

    if graph is None:
        report_hub_only(state, modules_by_dep_id)
        return

    stored_by_module = {
        modules_by_dep_id[dep_id]: roles
        for dep_id, roles in stored.items()
        if dep_id in modules_by_dep_id
    }
    base, hub = report_sensitivity(graph, zones_file, stored_by_module)
    report_findings(db, scan.id, base, hub)
    report_hub_only(state, modules_by_dep_id)
    report_cgo(graph, raw_by_path)


def main(argv: list[str]) -> int:
    scan_ids = tuple(int(a) for a in argv[1:]) or DEFAULT_SCAN_IDS
    db = SessionLocal()
    try:
        for scan_id in scan_ids:
            scan = db.get(Scan, scan_id)
            if scan is None:
                print(f"scan {scan_id}: not found")
                continue
            release = db.get(Release, scan.release_id)
            version_tag = getattr(release, "version_tag", None)
            try:
                zones_file = structure.load_zones(version_tag=version_tag)
            except structure.StructureError as exc:
                print(f"scan {scan_id}: could not load the zone taxonomy: {exc}")
                continue
            report_scan(db, scan, zones_file, version_tag)
    finally:
        db.close()
    print("\nreport complete (read-only; nothing was written).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
