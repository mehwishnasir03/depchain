"""Read-only risk evaluation: compare DepChain risk scores vs plain CVSS.

Adds the package-level variant (pkg_level_score) alongside v1:
- counts per applicability class (unavailable / none_compiled / some_compiled)
- Spearman (with n) and tie-aware top 10 for v1 vs CVSS-only and
  pkg_level vs CVSS-only, at advisory and dependency-version level
- x/crypto ssh rows and docker/docker rows under v1 and pkg_level
- rank of the first KEV finding under each

No network, no writes, no schema changes.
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
    Vulnerability,
)
from app.db.session import SessionLocal  # noqa: E402
from app.risk import config  # noqa: E402

NAMED_DEPS = [
    "docker/docker",
    "golang.org/x/net",
    "google.golang.org/grpc",
    "pion/stun",
    "pion/dtls",
    "golang.org/x/crypto",
    "github.com/gorilla/websocket",
    "gnark-crypto",
    "blst",
]

DOCKER_PREFIX = "github.com/docker/docker"
XCRYPTO_PREFIX = "golang.org/x/crypto"
XCRYPTO_SSH_PREFIX = "golang.org/x/crypto/ssh"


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


def _top10_keys(rows: list[dict[str, Any]]) -> set[tuple]:
    return {(r["dependency_version_id"], r["advisory_key"]) for r in rows[:10]}


def _top10_keys_dep(rows: list[dict[str, Any]]) -> set[tuple]:
    return {(r["package_name"], r["version"]) for r in rows[:10]}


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
                # Package-level variant
                "pkg_level_score": content.get("pkg_level_score"),
                "pkg_applicability": content.get("pkg_applicability"),
                "pkg_kev_not_compiled": content.get("pkg_kev_not_compiled", False),
                "pkg_role_contributions": content.get("pkg_role_contributions", []),
                "affected_paths_compiled": content.get("affected_paths_compiled", []),
                "package_role_exposures": content.get("package_role_exposures", []),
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


def _distinct_deps(
    distinct: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """One row per (package_name, version), max pkg_level_score and max final_score."""
    by_dep: dict[tuple[str, str], dict[str, Any]] = {}
    for r in distinct:
        key = (r["package_name"], r["version"])
        existing = by_dep.get(key)
        if existing is None:
            by_dep[key] = dict(r)
        else:
            if r["final_score"] > existing["final_score"]:
                existing["final_score"] = r["final_score"]
            if r["pkg_level_score"] is not None and (
                existing["pkg_level_score"] is None
                or r["pkg_level_score"] > existing["pkg_level_score"]
            ):
                existing["pkg_level_score"] = r["pkg_level_score"]
            if r["cvss_score"] is not None and (
                existing["cvss_score"] is None
                or r["cvss_score"] > existing["cvss_score"]
            ):
                existing["cvss_score"] = r["cvss_score"]
    return list(by_dep.values())


def _named_dep_match(package_name: str) -> str | None:
    """Return the NAMED_DEPS entry that is a substring of package_name, or None."""
    lower = package_name.lower()
    for nd in NAMED_DEPS:
        if nd.lower() in lower:
            return nd
    return None


def _tie_aware_top10(
    distinct: list[dict[str, Any]], score_key: str = "final_score"
) -> tuple[float, list[dict[str, Any]], int | None]:
    """Return (cutoff_score, all rows >= cutoff, rank of first KEV)."""
    by_final = sorted(distinct, key=lambda r: -(r[score_key] or 0.0))
    if not by_final:
        return 0.0, [], None
    cutoff = by_final[min(9, len(by_final) - 1)][score_key] or 0.0
    tied = [r for r in by_final if (r[score_key] or 0.0) >= cutoff - 1e-9]
    first_kev_rank = None
    for i, r in enumerate(by_final, 1):
        if r["is_kev"]:
            first_kev_rank = i
            break
    return cutoff, tied, first_kev_rank


# ---------------------------------------------------------------------------
# Per-scan evaluation
# ---------------------------------------------------------------------------

def _evaluate_scan(db, scan_id: int) -> dict[str, Any]:
    rows = _load_scan_rows(db, scan_id)
    distinct = _distinct_advisories(rows)
    dep_rows = _distinct_deps(distinct)

    severity_counts: dict[str, int] = defaultdict(int)
    applic_counts: dict[str, int] = defaultdict(int)
    for r in distinct:
        severity_counts[r["severity_basis"]] += 1
        applic_counts[r["pkg_applicability"] or "unknown"] += 1

    # --- Advisory-level: v1 vs CVSS-only ---
    cvss_rows_adv = [
        r for r in distinct if r["cvss_score"] is not None and r["cvss_only_score"] is not None
    ]
    spearman_v1_cvss_adv = _spearman(
        [r["final_score"] for r in cvss_rows_adv],
        [r["cvss_only_score"] for r in cvss_rows_adv],
    )
    by_final_adv = sorted(distinct, key=lambda r: -r["final_score"])
    by_cvss_adv = sorted(
        [r for r in distinct if r["cvss_score"] is not None],
        key=lambda r: -(r["cvss_score"] or 0.0),
    )
    overlap_v1_cvss_adv = len(_top10_keys(by_final_adv) & _top10_keys(by_cvss_adv))

    # --- Advisory-level: pkg_level vs CVSS-only ---
    pkg_cvss_rows_adv = [
        r for r in distinct
        if r["pkg_level_score"] is not None and r["cvss_only_score"] is not None
    ]
    spearman_pkg_cvss_adv = _spearman(
        [r["pkg_level_score"] for r in pkg_cvss_rows_adv],
        [r["cvss_only_score"] for r in pkg_cvss_rows_adv],
    )
    by_pkg_adv = sorted(
        distinct, key=lambda r: -(r["pkg_level_score"] or 0.0)
    )
    overlap_pkg_cvss_adv = len(_top10_keys(by_pkg_adv) & _top10_keys(by_cvss_adv))

    # --- Dependency-version level: v1 vs CVSS-only ---
    cvss_dep = [r for r in dep_rows if r["cvss_score"] is not None]
    spearman_v1_cvss_dep = _spearman(
        [r["final_score"] for r in cvss_dep],
        [r["cvss_score"] for r in cvss_dep],
    )
    by_final_dep = sorted(dep_rows, key=lambda r: -r["final_score"])
    by_cvss_dep = sorted(
        cvss_dep, key=lambda r: -(r["cvss_score"] or 0.0)
    )
    overlap_v1_cvss_dep = len(_top10_keys_dep(by_final_dep) & _top10_keys_dep(by_cvss_dep))

    # --- Dependency-version level: pkg_level vs CVSS-only ---
    pkg_cvss_dep = [
        r for r in dep_rows
        if r["pkg_level_score"] is not None and r["cvss_score"] is not None
    ]
    spearman_pkg_cvss_dep = _spearman(
        [r["pkg_level_score"] for r in pkg_cvss_dep],
        [r["cvss_score"] for r in pkg_cvss_dep],
    )
    by_pkg_dep = sorted(
        dep_rows, key=lambda r: -(r["pkg_level_score"] or 0.0)
    )
    overlap_pkg_cvss_dep = len(_top10_keys_dep(by_pkg_dep) & _top10_keys_dep(by_cvss_dep))

    # --- Tie-aware top 10: v1 ---
    cutoff_v1, tied_v1, kev_rank_v1 = _tie_aware_top10(distinct, "final_score")

    # --- Tie-aware top 10: pkg_level ---
    cutoff_pkg, tied_pkg, kev_rank_pkg = _tie_aware_top10(distinct, "pkg_level_score")

    # --- x/crypto ssh and docker/docker rows ---
    xcrypto_ssh_rows = [
        r for r in distinct if r["package_name"].startswith(XCRYPTO_SSH_PREFIX)
    ]
    docker_rows = [
        r for r in distinct if r["package_name"].startswith(DOCKER_PREFIX)
    ]

    # --- Distribution of final scores ---
    buckets = [(0.0, 2.0), (2.0, 4.0), (4.0, 6.0), (6.0, 8.0), (8.0, 10.0)]
    bucket_counts = []
    for lo, hi in buckets:
        count = sum(1 for r in distinct if lo <= r["final_score"] < hi)
        bucket_counts.append((lo, hi, count))
    bucket_counts[-1] = (
        8.0,
        10.0,
        sum(1 for r in distinct if 8.0 <= r["final_score"] <= 10.0),
    )

    return {
        "scan_id": scan_id,
        "distinct_count": len(distinct),
        "dep_count": len(dep_rows),
        "severity_basis_counts": dict(severity_counts),
        "applicability_counts": dict(applic_counts),
        # Advisory level
        "spearman_v1_cvss_adv": spearman_v1_cvss_adv,
        "overlap_v1_cvss_adv": overlap_v1_cvss_adv,
        "n_cvss_adv": len(by_cvss_adv),
        "spearman_pkg_cvss_adv": spearman_pkg_cvss_adv,
        "overlap_pkg_cvss_adv": overlap_pkg_cvss_adv,
        "n_pkg_cvss_adv": len(pkg_cvss_rows_adv),
        # Dependency level
        "spearman_v1_cvss_dep": spearman_v1_cvss_dep,
        "overlap_v1_cvss_dep": overlap_v1_cvss_dep,
        "n_cvss_dep": len(by_cvss_dep),
        "spearman_pkg_cvss_dep": spearman_pkg_cvss_dep,
        "overlap_pkg_cvss_dep": overlap_pkg_cvss_dep,
        "n_pkg_cvss_dep": len(pkg_cvss_dep),
        # Tie-aware
        "cutoff_v1": cutoff_v1,
        "tied_v1": tied_v1,
        "kev_rank_v1": kev_rank_v1,
        "cutoff_pkg": cutoff_pkg,
        "tied_pkg": tied_pkg,
        "kev_rank_pkg": kev_rank_pkg,
        # Named deps
        "xcrypto_ssh_rows": xcrypto_ssh_rows,
        "docker_rows": docker_rows,
        # Distribution
        "bucket_counts": bucket_counts,
        # Top 10 by final (v1)
        "top10_v1": sorted(distinct, key=lambda r: -r["final_score"])[:10],
        # Top 10 by pkg_level
        "top10_pkg": sorted(
            distinct, key=lambda r: -(r["pkg_level_score"] or 0.0)
        )[:10],
    }


# ---------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------

def _print_report(result: dict[str, Any]) -> None:
    sid = result["scan_id"]
    print(f"\n=== Scan {sid} risk evaluation ===")
    print(f"Distinct advisories: {result['distinct_count']}")
    print(f"Distinct dependency versions: {result['dep_count']}")
    print(f"Severity basis counts: {dict(result['severity_basis_counts'])}")
    print(f"Applicability counts: {dict(result['applicability_counts'])}")

    print("\n--- Advisory level: Spearman vs CVSS-only ---")
    print("v1 final vs cvss-only:")
    print(_corr_line("", result["spearman_v1_cvss_adv"]))
    print(
        _overlap_line(
            "Top-10 overlap v1 vs cvss-only",
            result["overlap_v1_cvss_adv"],
            10,
            result["n_cvss_adv"],
        )
    )
    print("pkg_level vs cvss-only:")
    print(_corr_line("", result["spearman_pkg_cvss_adv"]))
    print(
        _overlap_line(
            "Top-10 overlap pkg_level vs cvss-only",
            result["overlap_pkg_cvss_adv"],
            10,
            result["n_pkg_cvss_adv"],
        )
    )

    print("\n--- Dependency-version level: Spearman vs CVSS-only ---")
    print("v1 final vs cvss-only:")
    print(_corr_line("", result["spearman_v1_cvss_dep"]))
    print(
        _overlap_line(
            "Top-10 overlap v1 vs cvss-only",
            result["overlap_v1_cvss_dep"],
            10,
            result["n_cvss_dep"],
        )
    )
    print("pkg_level vs cvss-only:")
    print(_corr_line("", result["spearman_pkg_cvss_dep"]))
    print(
        _overlap_line(
            "Top-10 overlap pkg_level vs cvss-only",
            result["overlap_pkg_cvss_dep"],
            10,
            result["n_pkg_cvss_dep"],
        )
    )

    print("\n--- Tie-aware top 10 ---")
    print(f"v1: cutoff={result['cutoff_v1']:.3f}, {len(result['tied_v1'])} at/above cutoff")
    print(f"  Rank of first KEV: {result['kev_rank_v1']}")
    print(f"pkg_level: cutoff={result['cutoff_pkg']:.3f}, {len(result['tied_pkg'])} at/above cutoff")
    print(f"  Rank of first KEV: {result['kev_rank_pkg']}")

    print("\n--- x/crypto/ssh rows ---")
    if result["xcrypto_ssh_rows"]:
        for r in sorted(result["xcrypto_ssh_rows"], key=lambda x: -x["final_score"]):
            print(
                f"  {r['package_name']}@{r['version']} adv={r['advisory_key']} "
                f"v1_final={r['final_score']:.3f} pkg_level={r['pkg_level_score']} "
                f"cvss={r['cvss_score']} applic={r['pkg_applicability']} kev={r['is_kev']}"
            )
    else:
        print("  none")

    print("\n--- docker/docker rows ---")
    if result["docker_rows"]:
        for r in sorted(result["docker_rows"], key=lambda x: -x["final_score"]):
            print(
                f"  {r['package_name']}@{r['version']} adv={r['advisory_key']} "
                f"v1_final={r['final_score']:.3f} pkg_level={r['pkg_level_score']} "
                f"cvss={r['cvss_score']} applic={r['pkg_applicability']} kev={r['is_kev']}"
            )
    else:
        print("  none")

    print("\n--- Final score distribution (all distinct advisories) ---")
    for lo, hi, count in result["bucket_counts"]:
        print(f"  [{lo:.0f}, {hi:.0f}): {count}")

    print("\n--- Top 10 by v1 final score ---")
    for i, r in enumerate(result["top10_v1"], 1):
        print(
            f"  {i:2d}. {r['package_name']}@{r['version']} "
            f"adv={r['advisory_key']} v1={r['final_score']:.3f} "
            f"pkg={r['pkg_level_score']} cvss={r['cvss_score']} "
            f"applic={r['pkg_applicability']} kev={r['is_kev']}"
        )

    print("\n--- Top 10 by pkg_level score ---")
    for i, r in enumerate(result["top10_pkg"], 1):
        print(
            f"  {i:2d}. {r['package_name']}@{r['version']} "
            f"adv={r['advisory_key']} pkg={r['pkg_level_score']} "
            f"v1={r['final_score']:.3f} cvss={r['cvss_score']} "
            f"applic={r['pkg_applicability']} kev={r['is_kev']}"
        )


def main() -> None:
    db = SessionLocal()
    try:
        from app.db.models import Scan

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
            result = _evaluate_scan(db, scan.id)
            _print_report(result)
    finally:
        db.close()


if __name__ == "__main__":
    main()
