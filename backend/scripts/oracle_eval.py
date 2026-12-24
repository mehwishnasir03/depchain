"""Print DepChain's reachability validation for a scan (read-only).

    python -m scripts.oracle_eval 7 ./cmd/geth

Same numbers as GET /scans/{id}/validation/reachability. The evaluation itself
lives in app/validation/reachability_eval.py.
"""

from __future__ import annotations

import sys

from app.db.session import SessionLocal
from app.validation import reachability_eval


def main(argv: list[str]) -> int:
    if not argv:
        print(__doc__)
        return 2
    scan_id, pattern = int(argv[0]), (argv[1] if len(argv) > 1 else "./cmd/geth")
    db = SessionLocal()
    try:
        r = reachability_eval.evaluate_scan(db, scan_id, pattern)
    except (LookupError, reachability_eval.ValidationError) as exc:
        print(f"error: {exc}")
        return 1
    finally:
        db.close()
    print(f"scan {scan_id}, pattern {pattern}: {r['n']} advisories "
          f"({r['n_called']} called, {r['n_not_called']} not called); "
          f"{r['unmatched']} unmatched, {r['stdlib_excluded']} stdlib excluded")
    if not r["meaningful"]:
        print("too few called/not-called advisories for a statistical claim; read the ranks")
    for name, o in r["orderings"].items():
        auc = "n/a" if o["auc"] is None else f"{o['auc']:.3f}"
        print(f"  {name:10s} AUC {auc}  P@5 {o['precision_at_5']:.2f}  "
              f"P@10 {o['precision_at_10']:.2f}  ranks of called: {o['ranks_of_called']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
