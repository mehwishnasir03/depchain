"""Read-only deep-dive risk analysis (PART A).

Read-only: no writes, no schema changes, no network.

Fixed vs previous version:
- Affected paths come ONLY from affected[].ecosystem_specific.imports[].path
  (module root package.name is NOT treated as a compiled package path).
- Classification: unavailable (no paths) / none_compiled (paths exist,
  none compiled in graph) / some_compiled (at least one path in graph).
- Per-path zone distances and package-level exposure (1/distance) are printed.
"""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from app.db.models import (  # noqa: E402
    Dependency,
    DependencyVersion,
    Evidence,
    Finding,
    Release,
    RiskScore,
    Scan,
    Vulnerability,
)
from app.db.session import SessionLocal  # noqa: E402
from app.pipeline import fetch, go_graph, structure  # noqa: E402

DOCKER_PREFIX = "github.com/docker/docker"
XCRYPTO_PREFIX = "golang.org/x/crypto"
XNET_HTTP2_CVE = "CVE-2023-44487"


def _extract_affected_paths(source_json: Any) -> list[str]:
    """Return affected Go package paths from source_json['affected'].

    Only ``affected[].ecosystem_specific.imports[].path`` is used. The module
    root (``affected[].package.name``) is deliberately NOT included: it names
    a module, not a compiled package. No module filtering is done here;
    callers filter by module ownership via ``_paths_for_module``.
    """
    paths: list[str] = []
    if not isinstance(source_json, dict):
        return paths
    affected = source_json.get("affected")
    if not isinstance(affected, list):
        return paths
    for aff in affected:
        if not isinstance(aff, dict):
            continue
        es = aff.get("ecosystem_specific")
        if isinstance(es, dict):
            imports = es.get("imports")
            if isinstance(imports, list):
                for imp in imports:
                    if isinstance(imp, dict):
                        p = imp.get("path")
                        if isinstance(p, str) and p:
                            paths.append(p)
    seen: set[str] = set()
    out: list[str] = []
    for p in paths:
        if p not in seen:
            seen.add(p)
            out.append(p)
    return out


def _paths_for_module(
    paths: list[str], module_name: str | None
) -> tuple[list[str], list[str]]:
    """Split ``paths`` into those belonging to ``module_name`` and those that don't.

    A path belongs to the module when it equals the module name or starts with
    ``module_name + "/"``. Paths with no module (stdlib, ``module=None``) or
    paths of other modules go into the ``other`` list.

    Returns ``(own_paths, other_paths)``.
    """
    own: list[str] = []
    other: list[str] = []
    if not module_name:
        return [], list(paths)
    prefix = module_name + "/"
    for p in paths:
        if p == module_name or p.startswith(prefix):
            own.append(p)
        else:
            other.append(p)
    return own, other


def _classify(paths: list[str], graph: Any) -> tuple[str, list[str]]:
    """Classify: unavailable / none_compiled / some_compiled."""
    if not paths:
        return "unavailable", []
    if graph is None:
        # Graph unreadable: cannot determine compilation, treat as unavailable.
        return "unavailable", []
    compiled = [p for p in paths if p in graph.packages]
    if not compiled:
        return "none_compiled", []
    return "some_compiled", compiled


def _load_graph_for_scan(scan: Any) -> tuple[Any, str | None]:
    """Read go-list metadata from the scan's Docker volume and parse it."""
    try:
        docker_client = fetch._docker_client()
        volume = fetch.output_volume_name(scan.id)
        metadata = go_graph.read_go_metadata(docker_client, volume)
        graph = structure.parse_go_packages(metadata.listing)
        return graph, None
    except Exception as exc:  # noqa: BLE001
        return None, str(exc)


def _load_scan_rows(db, scan_id: int) -> list[dict[str, Any]]:
    rows = (
        db.query(
            Finding.id,
            DependencyVersion.id,
            Dependency.package_name,
            DependencyVersion.version,
            Dependency.ecosystem,
            Vulnerability.osv_id,
            Vulnerability.cve_id,
            Vulnerability.cvss_score,
            Vulnerability.is_kev,
            Vulnerability.source_json,
            RiskScore.final_score,
            Evidence.content,
        )
        .join(Vulnerability, Vulnerability.id == Finding.vulnerability_id)
        .join(DependencyVersion, DependencyVersion.id == Finding.dependency_version_id)
        .join(Dependency, Dependency.id == DependencyVersion.dependency_id)
        .join(RiskScore, RiskScore.finding_id == Finding.id)
        .outerjoin(Evidence, Evidence.risk_score_id == RiskScore.id)
        .filter(Finding.scan_id == scan_id)
        .all()
    )

    results: list[dict[str, Any]] = []
    for (
        _fid,
        dv_id,
        pkg,
        ver,
        eco,
        osv_id,
        cve_id,
        cvss_score,
        is_kev,
        source_json,
        final_score,
        content,
    ) in rows:
        content = content or {}
        advisory_key = cve_id or osv_id
        results.append(
            {
                "dependency_version_id": dv_id,
                "package_name": pkg,
                "version": ver,
                "ecosystem": eco,
                "osv_id": osv_id,
                "cve_id": cve_id,
                "advisory_key": advisory_key,
                "cvss_score": cvss_score,
                "is_kev": bool(is_kev),
                "final_score": final_score or 0.0,
                "source_json": source_json,
                "content": content,
            }
        )
    return results


def _distinct_advisories(rows):
    best: dict[tuple[int, str], dict[str, Any]] = {}
    for row in rows:
        key = (row["dependency_version_id"], row["advisory_key"])
        existing = best.get(key)
        if existing is None or row["final_score"] > existing["final_score"]:
            best[key] = row
    return list(best.values())


def _analyze_scan(db, scan_id: int, scan: Any) -> dict[str, Any]:
    rows = _load_scan_rows(db, scan_id)
    distinct = _distinct_advisories(rows)

    graph, graph_error = _load_graph_for_scan(scan)

    zones_file = None
    zone_depths: dict[str, dict[str, int]] = {}
    if graph is not None:
        try:
            release = db.get(Release, scan.release_id)
            zones_file = structure.load_zones(version_tag=release.version_tag)
            for zone in zones_file.zones:
                seeds = structure.zone_seeds(graph, zones_file, drop_hubs=False).get(zone.id, [])
                zone_depths[zone.id] = structure.reachable_depths(graph, seeds)
        except Exception as exc:  # noqa: BLE001
            zones_file = None
            zone_depths = {}

    counts = {
        "unavailable": 0,
        "none_compiled": 0,
        "some_compiled": 0,
        "compiled_unreached": 0,
    }
    details: list[dict[str, Any]] = []
    xcrypto_by_subpkg: dict[str, list[dict[str, Any]]] = defaultdict(list)
    docker_rows: list[dict[str, Any]] = []
    xnet_http2_rows: list[dict[str, Any]] = []

    # --- Alias merge: union own-module paths across all findings of the same
    # (dependency_version_id, advisory_key) advisory. ---
    _advisory_paths: dict[tuple[int, str], set[str]] = defaultdict(set)
    _advisory_other: dict[tuple[int, str], set[str]] = defaultdict(set)
    for r in rows:
        key = (r["dependency_version_id"], r["advisory_key"])
        module = r["package_name"]
        all_paths = _extract_affected_paths(r.get("source_json") or {})
        own, other = _paths_for_module(all_paths, module)
        _advisory_paths[key].update(own)
        _advisory_other[key].update(other)

    for r in distinct:
        key = (r["dependency_version_id"], r["advisory_key"])
        module = r["package_name"]
        merged_own = sorted(_advisory_paths.get(key, set()))
        merged_other = sorted(_advisory_other.get(key, set()))
        sj = r.get("source_json") or {}
        applicability, compiled = _classify(merged_own, graph)

        # compiled but unreached by any zone: record it visibly.
        if (
            applicability == "some_compiled"
            and zones_file is not None
            and not any(
                any(depths.get(p) for depths in zone_depths.values())
                for p in compiled
            )
        ):
            applicability = "compiled_unreached"
        counts[applicability] += 1

        path_info: list[dict[str, Any]] = []
        for p in merged_own:
            in_graph = graph is not None and p in graph.packages
            zinfo: dict[str, dict[str, Any]] = {}
            if in_graph and zone_depths:
                for zone_id, depths in zone_depths.items():
                    dist = depths.get(p)
                    zinfo[zone_id] = {
                        "distance": dist,
                        "exposure": (1.0 / dist if dist else None),
                    }
            path_info.append(
                {"path": p, "in_graph": in_graph, "zones": zinfo}
            )

        detail = {
            "osv_id": r["osv_id"],
            "advisory_key": r["advisory_key"],
            "package_name": r["package_name"],
            "version": r["version"],
            "applicability": applicability,
            "final_score": r["final_score"],
            "cvss_score": r["cvss_score"],
            "paths": path_info,
            "affected_paths_own": merged_own,
            "affected_paths_other_modules": merged_other,
        }
        details.append(detail)

        # x/crypto grouped by sub-package
        if r["package_name"].startswith(XCRYPTO_PREFIX):
            for p in merged_own:
                subpkg = p[len(XCRYPTO_PREFIX) + 1:] if p.startswith(XCRYPTO_PREFIX + "/") else "(root)"
                xcrypto_by_subpkg[subpkg].append(
                    {
                        "osv_id": r["osv_id"],
                        "advisory_key": r["advisory_key"],
                        "path": p,
                        "final_score": r["final_score"],
                        "cvss_score": r["cvss_score"],
                        "in_graph": graph is not None and p in (graph.packages or {}),
                        "zones": {
                            z: {
                                "distance": d.get(p),
                                "exposure": (1.0 / d[p] if d.get(p) else None),
                            }
                            for z, d in zone_depths.items()
                        } if zone_depths else {},
                    }
                )

        # docker/docker daemon paths
        if r["package_name"].startswith(DOCKER_PREFIX):
            docker_rows.append(detail)

        # CVE-2023-44487 (x/net/http2)
        if r["cve_id"] == XNET_HTTP2_CVE or XNET_HTTP2_CVE in (r["osv_id"] or ""):
            xnet_http2_rows.append(detail)

    return {
        "counts": counts,
        "details": details,
        "xcrypto_by_subpkg": dict(xcrypto_by_subpkg),
        "docker_rows": docker_rows,
        "xnet_http2_rows": xnet_http2_rows,
        "graph_available": graph is not None,
        "graph_error": graph_error,
        "zones_available": zones_file is not None,
        "zone_count": len(zones_file.zones) if zones_file else 0,
    }


def _print_scan(scan_id: int, analysis: dict[str, Any]) -> None:
    print(f"\n{'=' * 70}")
    print(f"=== Scan {scan_id} deep dive (PART A) ===")
    print(f"{'=' * 70}")
    print(f"Go-list graph available: {analysis['graph_available']}")
    if analysis["graph_error"]:
        print(f"  Graph error: {analysis['graph_error']}")
    print(f"Zones available: {analysis['zones_available']} ({analysis['zone_count']} zones)")
    print()
    print("--- Classification counts ---")
    print(f"  unavailable (no affected import paths):  {analysis['counts']['unavailable']}")
    print(f"  none_compiled (paths exist, none in graph): {analysis['counts']['none_compiled']}")
    print(f"  some_compiled (at least one path in graph): {analysis['counts']['some_compiled']}")
    print()
    print("--- Per-advisory affected paths and zone distances ---")
    for d in analysis["details"]:
        print(f"  {d['osv_id']} adv={d['advisory_key']} {d['package_name']}@{d['version']}")
        print(f"    applicability={d['applicability']} v1_final={d['final_score']:.3f} cvss={d['cvss_score']}")
        if not d["paths"]:
            print("    (no affected import paths)")
        for pi in d["paths"]:
            in_g = "in graph" if pi["in_graph"] else "NOT in graph"
            print(f"    path={pi['path']} [{in_g}]")
            for zid, zi in sorted(pi["zones"].items()):
                dist = zi["distance"]
                exp = zi["exposure"]
                dist_s = f"{dist}" if dist is not None else "-"
                exp_s = f"{exp:.4f}" if exp is not None else "-"
                print(f"      zone={zid} distance={dist_s} exposure={exp_s}")
    print()
    print("--- x/crypto advisories grouped by affected sub-package ---")
    if not analysis["xcrypto_by_subpkg"]:
        print("  none")
    for subpkg in sorted(analysis["xcrypto_by_subpkg"]):
        rows = analysis["xcrypto_by_subpkg"][subpkg]
        print(f"  {subpkg}: {len(rows)} advisories")
        for r in sorted(rows, key=lambda x: -x["final_score"]):
            in_g = "in graph" if r["in_graph"] else "NOT in graph"
            zones_s = ", ".join(
                f"{z}:d={d['distance']},e={d['exposure']:.3f}" if d["distance"] is not None else f"{z}:d=-"
                for z, d in sorted(r["zones"].items())
            )
            print(
                f"    {r['osv_id']} adv={r['advisory_key']} "
                f"final={r['final_score']:.3f} cvss={r['cvss_score']} "
                f"path={r['path']} [{in_g}] zones=[{zones_s}]"
            )
    print()
    print("--- docker/docker daemon paths ---")
    if not analysis["docker_rows"]:
        print("  none")
    for d in analysis["docker_rows"]:
        print(f"  {d['osv_id']} adv={d['advisory_key']} {d['package_name']}@{d['version']}")
        print(f"    applicability={d['applicability']} final={d['final_score']:.3f}")
        for pi in d["paths"]:
            in_g = "in graph" if pi["in_graph"] else "NOT in graph"
            print(f"    path={pi['path']} [{in_g}]")
    print()
    print(f"--- CVE-2023-44487 (x/net/http2) paths ---")
    if not analysis["xnet_http2_rows"]:
        print("  not present in this scan")
    for d in analysis["xnet_http2_rows"]:
        print(f"  {d['osv_id']} adv={d['advisory_key']} applicability={d['applicability']}")
        for pi in d["paths"]:
            in_g = "in graph" if pi["in_graph"] else "NOT in graph"
            print(f"    path={pi['path']} [{in_g}]")


def main() -> None:
    db = SessionLocal()
    try:
        scans = db.query(Scan).order_by(Scan.id).all()
        if not scans:
            print("No scans found.")
            return
        for scan in scans:
            risk_state = (scan.config_json or {}).get("risk") or {}
            if risk_state.get("status") != "succeeded":
                print(
                    f"Scan {scan.id}: risk state={risk_state.get('status')}, skipping"
                )
                continue
            analysis = _analyze_scan(db, scan.id, scan)
            _print_scan(scan.id, analysis)
    finally:
        db.close()


if __name__ == "__main__":
    main()
