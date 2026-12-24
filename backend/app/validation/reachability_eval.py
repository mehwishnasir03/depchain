"""Does DepChain's ranking put the advisories that are really called higher?

Ground truth: govulncheck, Go's official reachability tool. For one package
pattern (for example ``./cmd/geth``) it says, per advisory, whether the
vulnerable function is called (symbol level) or not (package or module level).

Compared orderings of the same scored advisories:

* ``cvss_only``: severity alone (DepChain's formula with role context fixed at
  "unknown"), which is how a flat scanner sorted by CVSS ranks them;
* ``depchain``: DepChain's ``depchain-risk-v1`` final score;
* ``pkg_level``: DepChain's package-level variant, where present.

Unit: one third-party advisory per dependency version (CVE, else OSV id).
Go standard-library advisories are left out: they depend on the Go version that
builds the code, not on the client's dependencies. Advisories govulncheck has
no entry for in that run are left out too (counted as unmatched).

With very few positives the numbers are descriptive only; ``meaningful`` is
false below five positives or five negatives, and the API says so.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from app.db.models import Scan
from app.pipeline import reachability
from app.pipeline.scored_findings import scored_findings
from app.validation import metrics

MIN_PER_CLASS = 5
ORDERINGS = ("depchain", "cvss_only", "pkg_level")


class ValidationError(RuntimeError):
    """The scan has no usable govulncheck run for the pattern."""


def _ids_of(finding: dict[str, Any]) -> set[str]:
    ids = {finding["osv_id"], finding["advisory_key"]}
    source = finding.get("source_json")
    if isinstance(source, dict):
        ids.update(a for a in source.get("aliases") or [] if isinstance(a, str))
    return {i for i in ids if i}


def _result_index(results: dict[str, dict[str, Any]]) -> dict[str, str]:
    """Any id or alias -> govulncheck OSV id."""
    index: dict[str, str] = {}
    for osv_id, result in results.items():
        index.setdefault(osv_id, osv_id)
        for alias in result.get("aliases") or []:
            index.setdefault(alias, osv_id)
    return index


def evaluate(findings: list[dict[str, Any]], results: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """Pure evaluation. ``findings`` as from ``scored_findings`` (with source_json)."""
    index = _result_index(results)
    rows: list[dict[str, Any]] = []
    unmatched = stdlib = 0
    for f in findings:
        if f.get("ecosystem") != "golang":
            continue
        match = next((index[i] for i in sorted(_ids_of(f)) if i in index), None)
        if match is None:
            unmatched += 1
            continue
        result = results[match]
        if reachability.source_of(result) == "stdlib":
            stdlib += 1
            continue
        rows.append({
            "package_name": f["package_name"],
            "version": f["version"],
            "advisory_key": f["advisory_key"],
            "govulncheck_id": match,
            "level": result.get("level"),
            "called": 1 if result.get("level") == "symbol" else 0,
            "depchain": float(f["final_score"]),
            "cvss_only": f.get("cvss_only_score"),
            "pkg_level": f.get("pkg_level_score"),
        })

    labels = [r["called"] for r in rows]
    n_pos = sum(labels)
    n_neg = len(rows) - n_pos
    report: dict[str, Any] = {
        "n": len(rows), "n_called": n_pos, "n_not_called": n_neg,
        "unmatched": unmatched, "stdlib_excluded": stdlib,
        "meaningful": n_pos >= MIN_PER_CLASS and n_neg >= MIN_PER_CLASS,
        "orderings": {},
    }
    for name in ORDERINGS:
        usable = [r for r in rows if r[name] is not None]
        if not usable:
            continue
        scores = [float(r[name]) for r in usable]
        lab = [r["called"] for r in usable]
        ranks = metrics.average_ranks_desc(scores)
        for r, rank in zip(usable, ranks):
            r[f"rank_{name}"] = rank
        report["orderings"][name] = {
            "n": len(usable),
            "auc": metrics.auc([s for s, l in zip(scores, lab) if l],
                               [s for s, l in zip(scores, lab) if not l]),
            "precision_at_5": metrics.precision_at_k(scores, lab, 5),
            "precision_at_10": metrics.precision_at_k(scores, lab, 10),
            "ranks_of_called": sorted(rank for rank, l in zip(ranks, lab) if l),
        }
    rows.sort(key=lambda r: (-r["depchain"], r["package_name"], r["advisory_key"]))
    report["rows"] = rows
    return report


def evaluate_scan(db: Session, scan_id: int, pattern: str) -> dict[str, Any]:
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise LookupError(f"scan {scan_id} not found")
    state = reachability.reachability_state(scan)
    run = (state.get("runs") or {}).get(pattern)
    if not run:
        raise ValidationError(
            f"scan {scan_id} has no finished govulncheck run for pattern {pattern!r}; "
            f"run POST /scans/{scan_id}/reachability?pattern={pattern} first"
        )
    findings = scored_findings(db, scan_id, with_source=True)
    report = evaluate(findings, run.get("results") or {})
    report.update({"scan_id": scan_id, "pattern": pattern,
                   "govulncheck_version": run.get("tool_version"),
                   "db_last_modified": run.get("db_last_modified")})
    return report
