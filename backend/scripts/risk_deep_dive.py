"""Read-only deep-dive risk analysis: dependency aggregation, leave-one-out,
tie-aware top 10, and affected-sub-package reachability.

No network, no writes, no schema changes. Reads scored findings from the
database and (for sub-package reachability) reads the go-list import graph
from each scan's Docker volume through the same pipeline the structure step
uses.
"""

from __future__ import annotations

from collections import defaultdict
from math import sqrt
from typing import Any

from app.db.models import (  # noqa: E402
    Dependency,
    DependencyVersion,
    Evidence,
    Finding,
    RiskScore,
    Scan,
    Vulnerability,
)
from app.db.session import SessionLocal  # noqa: E402
from app.pipeline import fetch, go_graph, structure  # noqa: E402
from app.risk.scoring import score  # noqa: E402

# Dependency prefixes for leave-one-dependency-out analysis.
DOCKER_PREFIX = "github.com/docker/docker"
XCRYPTO_PREFIX = "golang.org/x/crypto"


# ---------------------------------------------------------------------------
# Pure helpers
# ---------------------------------------------------------------------------

def _spearman(xs: list[float], ys: list[float]) -> tuple[float | None, int]:
    """Pure-Python Spearman rank correlation with average ranks for ties.

    Returns (correlation, n).
    """
    n = len(xs)
    if n < 2:
        return None, n

    def _ranks(values: list[float]) -> list[float]:
        sorted_idx = sorted(range(n), key=lambda i: values[i])
        ranks: list[float] = [0.0] * n
        i = 0
        while i < n:
            j = i
            while j + 1 < n and values[sorted_idx[j + 1]] == values[sorted_idx[i]]:
                j += 1
            avg = (i + j) / 2.0
            for k in range(i, j + 1):
                ranks[sorted_idx[k]] = avg
            i = j + 1
        return ranks

    rx = _ranks(xs)
    ry = _ranks(ys)
    mean_x = sum(rx) / n
    mean_y = sum(ry) / n
    num = sum((rx[i] - mean_x) * (ry[i] - mean_y) for i in range(n))
    den_x = sqrt(sum((r - mean_x) ** 2 for r in rx))
    den_y = sqrt(sum((r - mean_y) ** 2 for r in ry))
    if den_x == 0.0 or den_y == 0.0:
        return None, n
    return num / (den_x * den_y), n


def _corr_line(label: str, result: tuple[float | None, int]) -> str:
    rho, n = result
    if rho is None:
        return f"  {label}: n={n} -> None"
    if n < 10:
        return f"  {label}: {rho:.6f} (n={n}) -> n < 10: not meaningful"
    return f"  {label}: {rho:.6f} (n={n})"


def _overlap_line(label: str, overlap: int, total: int, n: int) -> str:
    if n < 10:
        return f"  {label}: {overlap}/{total} (n={n}) -> n < 10: not meaningful"
    return f"  {label}: {overlap}/{total} ({overlap / total:.2f}) (n={n})"


def _top10_keys(rows: list[dict[str, Any]], key_fields: tuple[str, ...] = ("dependency_version_id", "advisory_key")) -> set[tuple]:
    return {tuple(r[k] for k in key_fields) for r in rows[:10]}


# ---------------------------------------------------------------------------
# Data loading
# ---------------------------------------------------------------------------

def _load_scan_rows(db, scan_id: int) -> list[dict[str, Any]]:
    """Load all scored findings for a scan with evidence content and source_json."""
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
            Vulnerability.epss_score,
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
        epss_score,
        is_kev,
        source_json,
        final_score,
        content,
    ) in rows:
        content = content or {}
        advisory_key = cve_id or osv_id
        severity_label = None
        if isinstance(source_json, dict):
            depchain = source_json.get("_depchain")
            if isinstance(depchain, dict):
                severity_label = depchain.get("severity_label")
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
                "epss_score": epss_score,
                "is_kev": bool(is_kev),
                "final_score": final_score or 0.0,
                "severity_basis": content.get("severity_basis", "cvss"),
                "severity_label": severity_label,
                "s_component": content.get("s_component", 0.0),
                "c_component": content.get("c_component", 0.0),
                "context_known": content.get("context_known", False),
                "kev_floor_applied": content.get("kev_floor_applied", False),
                "hub_free_score": content.get("hub_free_score"),
                "cvss_only_score": content.get("cvss_only_score"),
                "role_contributions": content.get("role_contributions", []),
                "explanation": content.get("explanation", ""),
                "source_json": source_json,
            }
        )
    return results


def _distinct_advisories(
    rows: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """One row per (dependency_version_id, advisory_key), highest final_score."""
    best: dict[tuple[int, str], dict[str, Any]] = {}
    for row in rows:
        key = (row["dependency_version_id"], row["advisory_key"])
        existing = best.get(key)
        if existing is None or row["final_score"] > existing["final_score"]:
            best[key] = row
    return list(best.values())


# ---------------------------------------------------------------------------
# Dependency-level aggregation
# ---------------------------------------------------------------------------

def _dependency_level(distinct: list[dict[str, Any]]) -> dict[str, Any]:
    """Aggregate to one row per (package_name, version): max final, count."""
    by_dep: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for r in distinct:
        by_dep[(r["package_name"], r["version"])].append(r)

    dep_rows: list[dict[str, Any]] = []
    for (pkg, ver), rows in by_dep.items():
        max_final = max(r["final_score"] for r in rows)
        # CVSS score: prefer a numeric score among the advisories for this dep
        cvss_vals = [r["cvss_score"] for r in rows if r["cvss_score"] is not None]
        max_cvss = max(cvss_vals) if cvss_vals else None
        dep_rows.append(
            {
                "package_name": pkg,
                "version": ver,
                "max_final": max_final,
                "max_cvss": max_cvss,
                "advisory_count": len(rows),
                "advisories": sorted(
                    rows, key=lambda r: -r["final_score"]
                ),
            }
        )
    dep_rows.sort(key=lambda r: -r["max_final"])

    # Spearman: max_final vs max_cvss (rows with cvss only)
    cvss_dep = [r for r in dep_rows if r["max_cvss"] is not None]
    spearman = _spearman(
        [r["max_final"] for r in cvss_dep],
        [r["max_cvss"] for r in cvss_dep],
    )

    # Top-10 overlap: dep-level final vs dep-level cvss
    by_final = sorted(dep_rows, key=lambda r: -r["max_final"])
    by_cvss = sorted(
        [r for r in dep_rows if r["max_cvss"] is not None],
        key=lambda r: -(r["max_cvss"] or 0.0),
    )
    overlap = len(
        _top10_keys(by_final, ("package_name", "version"))
        & _top10_keys(by_cvss, ("package_name", "version"))
    )

    return {
        "dep_rows": dep_rows,
        "dep_count": len(dep_rows),
        "spearman": spearman,
        "overlap": overlap,
        "n_cvss": len(by_cvss),
    }


# ---------------------------------------------------------------------------
# Leave-one-dependency-out
# ---------------------------------------------------------------------------

def _leave_one_out(
    distinct: list[dict[str, Any]], prefix: str
) -> tuple[float | None, int]:
    """Spearman final vs cvss-only with advisories for `prefix` removed."""
    remaining = [
        r for r in distinct if not r["package_name"].startswith(prefix)
    ]
    cvss_rows = [
        r for r in remaining if r["cvss_score"] is not None and r["cvss_only_score"] is not None
    ]
    return _spearman(
        [r["final_score"] for r in cvss_rows],
        [r["cvss_only_score"] for r in cvss_rows],
    )


# ---------------------------------------------------------------------------
# Tie-aware top 10
# ---------------------------------------------------------------------------

def _tie_aware_top10(distinct: list[dict[str, Any]]) -> tuple[int, list[dict[str, Any]], int | None]:
    """Return (cutoff_score, all rows >= cutoff, rank of first KEV)."""
    by_final = sorted(distinct, key=lambda r: -r["final_score"])
    if not by_final:
        return 0.0, [], None
    cutoff = by_final[min(9, len(by_final) - 1)]["final_score"]
    tied = [r for r in by_final if r["final_score"] >= cutoff - 1e-9]
    first_kev_rank = None
    for i, r in enumerate(by_final, 1):
        if r["is_kev"]:
            first_kev_rank = i
            break
    return cutoff, tied, first_kev_rank


# ---------------------------------------------------------------------------
# Affected sub-package reachability (requires go-list graph from Docker)
# ---------------------------------------------------------------------------

def _extract_affected_paths(source_json: Any) -> list[str]:
    """Return affected Go package paths from source_json['affected'].

    Looks at affected[].ecosystem_specific.imports[].path and also
    affected[].package.name as a fallback path.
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
        # ecosystem_specific.imports[].path
        es = aff.get("ecosystem_specific")
        if isinstance(es, dict):
            imports = es.get("imports")
            if isinstance(imports, list):
                for imp in imports:
                    if isinstance(imp, dict):
                        p = imp.get("path")
                        if isinstance(p, str) and p:
                            paths.append(p)
        # package.name as fallback
        pkg = aff.get("package")
        if isinstance(pkg, dict):
            p = pkg.get("name")
            if isinstance(p, str) and p:
                paths.append(p)
    # de-duplicate preserving order
    seen: set[str] = set()
    out: list[str] = []
    for p in paths:
        if p not in seen:
            seen.add(p)
            out.append(p)
    return out


def _load_graph_for_scan(scan: Any) -> tuple[Any, str | None]:
    """Read go-list metadata from the scan's Docker volume and parse it.

    Returns (graph, error_message). graph is None on error.
    """
    try:
        docker_client = fetch._docker_client()
        volume = fetch.output_volume_name(scan.id)
        metadata = go_graph.read_go_metadata(docker_client, volume)
        graph = structure.parse_go_packages(metadata.listing)
        return graph, None
    except Exception as exc:  # noqa: BLE001 - report, don't crash
        return None, str(exc)


def _zone_reachability(graph: Any, zones_file: Any) -> dict[str, dict[str, int]]:
    """For each zone, compute reachable_depths from its seeds.

    Returns dict[zone_id -> {import_path: distance}].
    """
    result: dict[str, dict[str, int]] = {}
    for zone in zones_file.zones:
        seeds = structure.zone_seeds(graph, zones_file, drop_hubs=False).get(zone.id, [])
        depths = structure.reachable_depths(graph, seeds)
        result[zone.id] = depths
    return result


def _affected_analysis(
    distinct: list[dict[str, Any]], scan: Any
) -> dict[str, Any]:
    """Analyze affected sub-package paths for each advisory.

    Requires the go-list graph from Docker. Returns counts and per-advisory
    details, plus x/crypto grouped by affected sub-package.
    """
    graph, graph_error = _load_graph_for_scan(scan)

    zones_file = None
    zone_depths: dict[str, dict[str, int]] = {}
    if graph is not None:
        try:
            release = None
            # Load zones matching the scan's release version
            zones_file = structure.load_zones(version_tag=scan.release.version_tag)
            zone_depths = _zone_reachability(graph, zones_file)
        except Exception as exc:  # noqa: BLE001
            zones_file = None
            zone_depths = {}

    # Print actual keys found for three sample records
    sample_keys: list[dict[str, Any]] = []
    for r in distinct[:3]:
        sj = r.get("source_json") or {}
        affs = sj.get("affected") if isinstance(sj, dict) else None
        key_info = {
            "osv_id": r["osv_id"],
            "package_name": r["package_name"],
            "source_json_keys": list(sj.keys()) if isinstance(sj, dict) else None,
            "affected_count": len(affs) if isinstance(affs, list) else 0,
            "affected_sample": [],
        }
        if isinstance(affs, list):
            for aff in affs[:2]:
                if isinstance(aff, dict):
                    entry = {
                        "package": aff.get("package"),
                        "ecosystem_specific_keys": (
                            list(aff.get("ecosystem_specific").keys())
                            if isinstance(aff.get("ecosystem_specific"), dict)
                            else None
                        ),
                    }
                    es = aff.get("ecosystem_specific")
                    if isinstance(es, dict):
                        imports = es.get("imports")
                        if isinstance(imports, list):
                            entry["import_paths"] = [
                                imp.get("path") for imp in imports if isinstance(imp, dict)
                            ]
                    key_info["affected_sample"].append(entry)
        sample_keys.append(key_info)

    # Per-advisory analysis
    no_package_info = 0
    packages_absent = 0
    packages_present = 0
    advisory_details: list[dict[str, Any]] = []
    xcrypto_by_subpkg: dict[str, list[dict[str, Any]]] = defaultdict(list)

    for r in distinct:
        sj = r.get("source_json") or {}
        paths = _extract_affected_paths(sj)

        if not paths:
            no_package_info += 1
            advisory_details.append(
                {
                    "osv_id": r["osv_id"],
                    "package_name": r["package_name"],
                    "advisory_key": r["advisory_key"],
                    "status": "no_package_info",
                    "paths": [],
                    "zone_distances": {},
                }
            )
            continue

        # Check presence of each path in the graph
        path_status: list[dict[str, Any]] = []
        any_present = False
        zone_distances: dict[str, dict[str, int | None]] = {}
        for p in paths:
            in_graph = graph is not None and p in graph.packages
            if in_graph:
                any_present = True
            # Zone distances for this path
            zd: dict[str, int | None] = {}
            for zone_id, depths in zone_depths.items():
                zd[zone_id] = depths.get(p)
            path_status.append(
                {"path": p, "in_graph": in_graph, "zone_distances": zd}
            )
            zone_distances[p] = zd

        if any_present:
            packages_present += 1
            status = "present"
        else:
            packages_absent += 1
            status = "absent"

        advisory_details.append(
            {
                "osv_id": r["osv_id"],
                "package_name": r["package_name"],
                "advisory_key": r["advisory_key"],
                "status": status,
                "paths": path_status,
                "zone_distances": zone_distances,
            }
        )

        # x/crypto grouped by affected sub-package
        if r["package_name"].startswith(XCRYPTO_PREFIX):
            for p in paths:
                # sub-package = path after golang.org/x/crypto/
                subpkg = p[len(XCRYPTO_PREFIX) + 1:] if p.startswith(XCRYPTO_PREFIX + "/") else "(root)"
                xcrypto_by_subpkg[subpkg].append(
                    {
                        "osv_id": r["osv_id"],
                        "advisory_key": r["advisory_key"],
                        "path": p,
                        "final_score": r["final_score"],
                        "cvss_score": r["cvss_score"],
                        "in_graph": graph is not None and p in (graph.packages or {}),
                    }
                )

    return {
        "sample_keys": sample_keys,
        "no_package_info": no_package_info,
        "packages_absent": packages_absent,
        "packages_present": packages_present,
        "advisory_details": advisory_details,
        "xcrypto_by_subpkg": dict(xcrypto_by_subpkg),
        "graph_available": graph is not None,
        "graph_error": graph_error,
        "zones_available": zones_file is not None,
    }


# ---------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------

def _print_dependency_level(dep_level: dict[str, Any]) -> None:
    print("\n--- Dependency-level view (one row per dependency version) ---")
    print(f"Distinct dependency versions: {dep_level['dep_count']}")
    rho, n = dep_level["spearman"]
    print(_corr_line("Spearman max_final vs max_cvss", dep_level["spearman"]))
    o = dep_level["overlap"]
    print(
        _overlap_line(
            "Top-10 overlap dep-level final vs dep-level cvss",
            o,
            10,
            dep_level["n_cvss"],
        )
    )
    print("\nTop 20 dependencies by max final score:")
    for i, r in enumerate(dep_level["dep_rows"][:20], 1):
        roles = sorted(
            {
                c["role"]
                for a in r["advisories"]
                for c in a.get("role_contributions", [])
            }
        )
        print(
            f"  {i:2d}. {r['package_name']}@{r['version']} "
            f"max_final={r['max_final']:.3f} max_cvss={r['max_cvss']} "
            f"advisories={r['advisory_count']} roles={roles}"
        )


def _print_leave_one_out(
    distinct: list[dict[str, Any]],
) -> None:
    print("\n--- Leave-one-dependency-out (advisory level) ---")
    # Baseline: all advisories with cvss
    cvss_rows_all = [r for r in distinct if r["cvss_score"] is not None]
    base = _spearman(
        [r["final_score"] for r in cvss_rows_all],
        [r["cvss_only_score"] for r in cvss_rows_all],
    )
    print(
        _corr_line("Baseline (all advisories)", base)
    )

    rho_docker, n_docker = _leave_one_out(distinct, DOCKER_PREFIX)
    print(
        _corr_line(f"Excluding {DOCKER_PREFIX}/*", (rho_docker, n_docker))
    )
    print(f"  advisories remaining: {n_docker}")

    rho_xc, n_xc = _leave_one_out(distinct, XCRYPTO_PREFIX)
    print(
        _corr_line(f"Excluding {XCRYPTO_PREFIX}/*", (rho_xc, n_xc))
    )
    print(f"  advisories remaining: {n_xc}")


def _print_tie_aware(distinct: list[dict[str, Any]]) -> None:
    cutoff, tied, first_kev_rank = _tie_aware_top10(distinct)
    print("\n--- Tie-aware top 10 ---")
    print(f"10th-highest final score cutoff: {cutoff:.3f}")
    print(f"Advisories at or above cutoff: {len(tied)}")
    for r in sorted(tied, key=lambda x: -x["final_score"]):
        print(
            f"  {r['package_name']}@{r['version']} "
            f"adv={r['advisory_key']} final={r['final_score']:.3f} "
            f"cvss={r['cvss_score']} kev={r['is_kev']}"
        )
    if first_kev_rank is not None:
        print(f"Rank of first KEV finding: {first_kev_rank}")
    else:
        print("Rank of first KEV finding: none")


def _print_affected(affected: dict[str, Any]) -> None:
    print("\n--- Affected sub-package reachability ---")
    print(f"Go-list graph available: {affected['graph_available']}")
    if affected["graph_error"]:
        print(f"  Graph error: {affected['graph_error']}")
    print(f"Zones available: {affected['zones_available']}")
    print(f"Advisories with no package info: {affected['no_package_info']}")
    print(f"Advisories with packages absent from graph: {affected['packages_absent']}")
    print(f"Advisories with packages present in graph: {affected['packages_present']}")

    print("\nSample source_json / affected keys (first 3 records):")
    for sk in affected["sample_keys"]:
        print(f"  {sk['osv_id']} ({sk['package_name']}):")
        print(f"    source_json keys: {sk['source_json_keys']}")
        print(f"    affected count: {sk['affected_count']}")
        for samp in sk["affected_sample"]:
            print(f"    package: {samp['package']}")
            print(f"    ecosystem_specific keys: {samp['ecosystem_specific_keys']}")
            print(f"    import paths: {samp.get('import_paths')}")

    print("\nx/crypto advisories grouped by affected sub-package:")
    if not affected["xcrypto_by_subpkg"]:
        print("  none")
    for subpkg in sorted(affected["xcrypto_by_subpkg"]):
        rows = affected["xcrypto_by_subpkg"][subpkg]
        print(f"  {subpkg}: {len(rows)} advisories")
        for r in sorted(rows, key=lambda x: -x["final_score"])[:10]:
            in_g = "in graph" if r["in_graph"] else "NOT in graph"
            print(
                f"    {r['osv_id']} adv={r['advisory_key']} "
                f"final={r['final_score']:.3f} cvss={r['cvss_score']} path={r['path']} [{in_g}]"
            )
        if len(rows) > 10:
            print(f"    ... and {len(rows) - 10} more")


def _print_scan_summary(scan_id: int, distinct: list[dict[str, Any]]) -> None:
    """Lightweight summary when graph is unavailable."""
    print(f"\n=== Scan {scan_id} deep dive (advisory level) ===")
    print(f"Distinct advisories: {len(distinct)}")
    cvss_rows = [r for r in distinct if r["cvss_score"] is not None]
    base = _spearman(
        [r["final_score"] for r in cvss_rows],
        [r["cvss_only_score"] for r in cvss_rows],
    )
    print(_corr_line("Spearman final vs cvss-only (all)", base))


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

            rows = _load_scan_rows(db, scan.id)
            distinct = _distinct_advisories(rows)

            print(f"\n{'=' * 70}")
            print(f"=== Scan {scan.id} deep dive ===")
            print(f"{'=' * 70}")
            print(f"Distinct advisories: {len(distinct)}")

            # 1. Dependency-level view
            dep_level = _dependency_level(distinct)
            _print_dependency_level(dep_level)

            # 2. Leave-one-dependency-out
            _print_leave_one_out(distinct)

            # 3. Tie-aware top 10
            _print_tie_aware(distinct)

            # 4. Affected sub-package reachability
            affected = _affected_analysis(distinct, scan)
            _print_affected(affected)

    finally:
        db.close()


if __name__ == "__main__":
    main()
