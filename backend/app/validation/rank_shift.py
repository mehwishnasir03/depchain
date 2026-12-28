"""RQ3: does node context change which vulnerabilities come first?

For one scan's scored advisories, DepChain's order (``depchain-risk-v1``) is
compared with orders a team gets without DepChain:

* ``severity_only``: the same severity input (CVSS, else the label estimate)
  with the node context left out (role context fixed at "unknown");
* ``cvss``: the advisory's own numeric CVSS score (advisories with only a
  label are left out of this one);
* ``epss``: the exploitation probability (advisories without EPSS left out).

Reported per baseline, on the advisories both orders can rank: Spearman and
Kendall tau-b correlation, top-5 and top-10 overlap, how many distinct values
each order uses (ties a team must break by hand), and the advisories that
moved most, with the role that moved them. A high correlation is reported as
it is: it would mean node context changes little for that release.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from app.pipeline.scored_findings import scored_findings
from app.validation import metrics

BASELINES = ("severity_only", "cvss", "epss")
TOP_K = (5, 10)
MOVERS = 5


def _baseline_value(entry: dict[str, Any], baseline: str) -> float | None:
    if baseline == "severity_only":
        value = entry.get("cvss_only_score")
    elif baseline == "cvss":
        value = entry.get("cvss_score")
    else:
        value = entry.get("epss_score")
    return None if value is None else float(value)


def _main_role(entry: dict[str, Any]) -> dict[str, Any] | None:
    roles = entry.get("role_contributions") or []
    best = max(roles, key=lambda r: r.get("product", 0), default=None)
    return {"role": best.get("role"), "product": best.get("product")} if best else None


def compare_orders(entries: list[dict[str, Any]]) -> dict[str, Any]:
    """Pure analysis over scored entries (as ``scored_findings`` returns them)."""
    report: dict[str, Any] = {"n": len(entries), "baselines": {}}
    depchain_all = [float(e["final_score"]) for e in entries]
    report["distinct_values_depchain"] = len(set(round(v, 4) for v in depchain_all))
    for baseline in BASELINES:
        usable = [(e, _baseline_value(e, baseline)) for e in entries]
        usable = [(e, v) for e, v in usable if v is not None]
        if len(usable) < 2:
            report["baselines"][baseline] = {"n": len(usable), "note": "too few advisories with this value"}
            continue
        ours = [float(e["final_score"]) for e, _ in usable]
        theirs = [v for _, v in usable]
        r_ours = metrics.average_ranks_desc(ours)
        r_theirs = metrics.average_ranks_desc(theirs)
        moves = []
        for (e, v), a, b in zip(usable, r_ours, r_theirs):
            moves.append({
                "package_name": e["package_name"], "version": e["version"],
                "advisory_key": e["advisory_key"], "depchain_score": round(float(e["final_score"]), 2),
                "baseline_value": round(v, 4), "rank_depchain": a, "rank_baseline": b,
                "shift": b - a,  # positive = DepChain puts it higher
                "main_role": _main_role(e), "context_known": e.get("context_known"),
            })
        overlap = {}
        for k in TOP_K:
            a, b = metrics.top_k(ours, k), metrics.top_k(theirs, k)
            overlap[f"top_{k}"] = {"depchain": len(a), "baseline": len(b), "shared": len(a & b)}
        report["baselines"][baseline] = {
            "n": len(usable),
            "spearman": metrics.spearman(ours, theirs),
            "kendall_tau_b": metrics.kendall_tau_b(ours, theirs),
            "overlap": overlap,
            "distinct_values_baseline": len(set(round(v, 4) for v in theirs)),
            "distinct_values_depchain": len(set(round(v, 4) for v in ours)),
            "promoted": sorted([m for m in moves if m["shift"] > 0], key=lambda m: -m["shift"])[:MOVERS],
            "demoted": sorted([m for m in moves if m["shift"] < 0], key=lambda m: m["shift"])[:MOVERS],
        }
    return report


def rank_shift(db: Session, scan_id: int) -> dict[str, Any]:
    entries = scored_findings(db, scan_id)
    report = compare_orders(entries)
    report["scan_id"] = scan_id
    if report["n"] < 10:
        report["note"] = f"only {report['n']} scored advisories: read the movers, not the correlations"
    return report
