"""Read-only risk evaluation: compare DepChain risk scores vs plain CVSS.

Queries the database for scored findings, recomputes scores with alternative
parameters, and reports Spearman rank correlations, top-10 overlap, hub-free
and sensitivity results, and named dependency rows. No network, no writes,
no schema changes.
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
from app.risk.scoring import score  # noqa: E402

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
    return f"  {label}: {overlap}/{total} ({overlap/total:.2f}) (n={n})"


def _top10_overlap(
    rows_a: list[dict[str, Any]], rows_b: list[dict[str, Any]]
) -> tuple[int, int]:
    keys_a = {(r["dependency_version_id"], r["advisory_key"]) for r in rows_a[:10]}
    keys_b = {(r["dependency_version_id"], r["advisory_key"]) for r in rows_b[:10]}
    overlap = len(keys_a & keys_b)
    return overlap, len(keys_a)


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
        # severity_label from _depchain metadata in source_json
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


def _named_dep_match(package_name: str) -> str | None:
    """Return the NAMED_DEPS entry that is a substring of package_name, or None."""
    lower = package_name.lower()
    for nd in NAMED_DEPS:
        if nd.lower() in lower:
            return nd
    return None


def _evaluate_scan(db, scan_id: int) -> dict[str, Any]:
    rows = _load_scan_rows(db, scan_id)
    distinct = _distinct_advisories(rows)

    severity_counts: dict[str, int] = defaultdict(int)
    for row in distinct:
        severity_counts[row["severity_basis"]] += 1

    # --- Spearman: final vs cvss_only (real CVSS only) ---
    cvss_rows = [
        r for r in distinct if r["cvss_score"] is not None and r["cvss_only_score"] is not None
    ]
    spearman_cvss_only = _spearman(
        [r["final_score"] for r in cvss_rows],
        [r["cvss_only_score"] for r in cvss_rows],
    )

    # --- Spearman: final vs cvss_only (including label estimates) ---
    all_cvss_rows = [r for r in distinct if r["cvss_only_score"] is not None]
    spearman_all = _spearman(
        [r["final_score"] for r in all_cvss_rows],
        [r["cvss_only_score"] for r in all_cvss_rows],
    )

    # --- Top-10 overlap: final vs cvss_only ---
    by_final = sorted(distinct, key=lambda r: -r["final_score"])
    by_cvss = sorted(
        [r for r in distinct if r["cvss_score"] is not None],
        key=lambda r: -(r["cvss_score"] or 0.0),
    )
    overlap_cvss = _top10_overlap(by_final, by_cvss)

    # --- Hub-free analysis ---
    # "vanished without hubs" = context_known is True and hub_free_score is None
    vanished_rows = [
        r for r in distinct
        if r["context_known"] is True and r["hub_free_score"] is None
    ]
    # Unknown-context findings (not reached / not Go): context_known is False
    unknown_context_rows = [
        r for r in distinct if r["context_known"] is False
    ]
    # Hub-free rows that have a score
    hub_free_rows = [r for r in distinct if r["hub_free_score"] is not None]

    # Convention 1: exclude vanished findings
    hf_excl = hub_free_rows
    spearman_hf_excl = _spearman(
        [r["final_score"] for r in hf_excl],
        [r["hub_free_score"] for r in hf_excl],
    ) if len(hf_excl) >= 2 else (None, len(hf_excl))
    by_hf_excl = sorted(hf_excl, key=lambda r: -(r["hub_free_score"] or 0.0))
    overlap_hf_excl = _top10_overlap(by_final[:10], by_hf_excl[:10])

    # Convention 2: vanished findings given C=0.5
    hf_incl_rows = []
    for r in distinct:
        if r["hub_free_score"] is None:
            # Recompute with C=0.5 (no roles)
            recomputed = score(
                finding_id=0,
                cvss_score=r["cvss_score"],
                severity_label=r["severity_label"],
                epss_score=r["epss_score"],
                is_kev=r["is_kev"],
                role_exposures=[],
                hub_free_exposures=None,
            )
            hf_incl_rows.append({**r, "hub_free_score_c05": recomputed.final_score})
        else:
            hf_incl_rows.append({**r, "hub_free_score_c05": r["hub_free_score"]})
    spearman_hf_incl = _spearman(
        [r["final_score"] for r in hf_incl_rows],
        [r["hub_free_score_c05"] for r in hf_incl_rows],
    ) if len(hf_incl_rows) >= 2 else (None, len(hf_incl_rows))
    by_hf_incl = sorted(hf_incl_rows, key=lambda r: -(r["hub_free_score_c05"] or 0.0))
    overlap_hf_incl = _top10_overlap(by_final[:10], by_hf_incl[:10])

    # --- Sensitivity: (i) all weights 1.0, (ii) default with cli_tooling=1.0 ---
    sens_all_ones = []
    sens_cli_tooling_1 = []
    for row in distinct:
        role_exposures = [
            (c["role"], c["exposure"]) for c in row["role_contributions"]
        ]
        all_ones_weights = {role: 1.0 for role in config.ROLE_WEIGHTS}
        cli_weights = dict(config.ROLE_WEIGHTS)
        cli_weights["cli_tooling"] = 1.0

        r1 = score(
            finding_id=0,
            cvss_score=row["cvss_score"],
            severity_label=row["severity_label"],
            epss_score=row["epss_score"],
            is_kev=row["is_kev"],
            role_exposures=role_exposures,
            hub_free_exposures=None,
            role_weights=all_ones_weights,
        )
        r2 = score(
            finding_id=0,
            cvss_score=row["cvss_score"],
            severity_label=row["severity_label"],
            epss_score=row["epss_score"],
            is_kev=row["is_kev"],
            role_exposures=role_exposures,
            hub_free_exposures=None,
            role_weights=cli_weights,
        )
        sens_all_ones.append({**row, "sens_final": r1.final_score})
        sens_cli_tooling_1.append({**row, "sens_final": r2.final_score})

    spearman_sens_all = _spearman(
        [r["final_score"] for r in sens_all_ones],
        [r["sens_final"] for r in sens_all_ones],
    ) if len(sens_all_ones) >= 2 else (None, len(sens_all_ones))
    spearman_sens_cli = _spearman(
        [r["final_score"] for r in sens_cli_tooling_1],
        [r["sens_final"] for r in sens_cli_tooling_1],
    ) if len(sens_cli_tooling_1) >= 2 else (None, len(sens_cli_tooling_1))

    # --- Top 10 by final ---
    top10 = sorted(distinct, key=lambda r: -r["final_score"])[:10]

    # --- Named deps (substring match) ---
    named_rows = []
    found_names: set[str] = set()
    for row in distinct:
        matched = _named_dep_match(row["package_name"])
        if matched and matched not in found_names:
            found_names.add(matched)
            named_rows.append(row)
    for row in distinct:
        matched = _named_dep_match(row["package_name"])
        if matched and matched in found_names:
            if not any(
                r["dependency_version_id"] == row["dependency_version_id"]
                and r["advisory_key"] == row["advisory_key"]
                for r in named_rows
            ):
                named_rows.append(row)

    named_present = {_named_dep_match(r["package_name"]) for r in distinct if _named_dep_match(r["package_name"])}

    # --- Distribution of final scores over ALL distinct advisories ---
    buckets = [(0.0, 2.0), (2.0, 4.0), (4.0, 6.0), (6.0, 8.0), (8.0, 10.0)]
    bucket_counts = []
    for lo, hi in buckets:
        count = sum(1 for r in distinct if lo <= r["final_score"] < hi)
        bucket_counts.append((lo, hi, count))
    # Include exact 10.0 in the last bucket
    bucket_counts[-1] = (8.0, 10.0, sum(1 for r in distinct if 8.0 <= r["final_score"] <= 10.0))

    return {
        "scan_id": scan_id,
        "distinct_count": len(distinct),
        "severity_basis_counts": dict(severity_counts),
        "spearman_cvss_only": spearman_cvss_only,
        "spearman_all": spearman_all,
        "overlap_cvss": overlap_cvss,
        "n_cvss_overlap": len(by_cvss),
        "spearman_hf_excl": spearman_hf_excl,
        "overlap_hf_excl": overlap_hf_excl,
        "spearman_hf_incl": spearman_hf_incl,
        "overlap_hf_incl": overlap_hf_incl,
        "vanished_count": len(vanished_rows),
        "vanished_rows": vanished_rows,
        "unknown_context_count": len(unknown_context_rows),
        "unknown_context_rows": unknown_context_rows,
        "spearman_sens_all": spearman_sens_all,
        "spearman_sens_cli": spearman_sens_cli,
        "top10_by_final": top10,
        "named_deps": named_rows,
        "named_present": named_present,
        "bucket_counts": bucket_counts,
    }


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


def _print_report(result: dict[str, Any]) -> None:
    sid = result["scan_id"]
    print(f"\n=== Scan {sid} risk evaluation ===")
    print(f"Distinct advisories: {result['distinct_count']}")
    print(f"Severity basis counts: {dict(result['severity_basis_counts'])}")

    print("Spearman final vs cvss-only (real CVSS only):")
    print(_corr_line("", result["spearman_cvss_only"]))
    print("Spearman final vs cvss-only (including label estimates):")
    print(_corr_line("", result["spearman_all"]))
    o = result["overlap_cvss"]
    print(
        _overlap_line("Top-10 overlap final vs cvss-only", o[0], o[1], result["n_cvss_overlap"])
    )

    print("Hub-free analysis:")
    print(f"  Findings whose roles ALL vanish without hubs: {result['vanished_count']}")
    for r in result["vanished_rows"]:
        print(
            f"    vanished: {r['package_name']}@{r['version']} adv={r['advisory_key']}"
        )
    print(f"  Unknown-context findings (not reached / not Go): {result['unknown_context_count']}")
    for r in result["unknown_context_rows"]:
        print(
            f"    unknown: {r['package_name']}@{r['version']} adv={r['advisory_key']}"
        )
    print("  Spearman final vs hub-free (vanished excluded):")
    print(_corr_line("", result["spearman_hf_excl"]))
    o = result["overlap_hf_excl"]
    n_hf_excl = result["spearman_hf_excl"][1] if result["spearman_hf_excl"][0] is not None else 0
    print(
        _overlap_line("  Top-10 overlap final vs hub-free (excl)", o[0], o[1], n_hf_excl)
    )
    print("  Spearman final vs hub-free (vanished given C=0.5):")
    print(_corr_line("", result["spearman_hf_incl"]))
    o = result["overlap_hf_incl"]
    n_hf_incl = result["spearman_hf_incl"][1] if result["spearman_hf_incl"][0] is not None else 0
    print(
        _overlap_line("  Top-10 overlap final vs hub-free (incl C=0.5)", o[0], o[1], n_hf_incl)
    )

    print("Sensitivity analysis:")
    print("  (i) all role weights = 1.0:")
    print(_corr_line("", result["spearman_sens_all"]))
    print("  (ii) default weights with cli_tooling = 1.0:")
    print(_corr_line("", result["spearman_sens_cli"]))

    print("\nFinal score distribution (all distinct advisories):")
    for lo, hi, count in result["bucket_counts"]:
        print(f"  [{lo:.0f}, {hi:.0f}): {count}")

    print("\nTop 10 by final score:")
    for i, r in enumerate(result["top10_by_final"], 1):
        print(
            f"  {i:2d}. {r['package_name']}@{r['version']} "
            f"adv={r['advisory_key']} final={r['final_score']:.3f} "
            f"cvss={r['cvss_score']} basis={r['severity_basis']} "
            f"S={r['s_component']:.3f} C={r['c_component']:.3f} "
            f"kev={r['is_kev']}"
        )

    print("\nNamed dependencies (substring match):")
    if result["named_present"]:
        for nd in sorted(result["named_present"]):
            rows_for = [r for r in result["named_deps"] if _named_dep_match(r["package_name"]) == nd]
            for r in rows_for:
                print(
                    f"  {nd}: {r['package_name']}@{r['version']} "
                    f"adv={r['advisory_key']} final={r['final_score']:.3f} "
                    f"cvss={r['cvss_score']} basis={r['severity_basis']} "
                    f"kev={r['is_kev']} hub_free={r['hub_free_score']}"
                )
    else:
        print("  none present")

    missing = [nd for nd in NAMED_DEPS if nd not in result["named_present"]]
    if missing:
        print("  not present:", ", ".join(missing))


if __name__ == "__main__":
    main()
