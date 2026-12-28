"""RQ3 for every scored scan: how much does node context reorder priorities? (read-only)

    python -m scripts.rank_shift            # all scans with risk scores
    python -m scripts.rank_shift 12         # one scan, with the biggest movers
"""

from __future__ import annotations

import sys

from app.db.models import Client, Release, Scan
from app.db.session import SessionLocal
from app.validation import rank_shift


def _fmt(x):
    return "n/a" if x is None else f"{x:.2f}"


def main(argv: list[str]) -> int:
    db = SessionLocal()
    try:
        q = (db.query(Scan, Release, Client).join(Release, Release.id == Scan.release_id)
             .join(Client, Client.id == Release.client_id).order_by(Scan.id))
        rows = [r for r in q.all() if ((r[0].config_json or {}).get("risk") or {}).get("status") == "succeeded"]
        if argv:
            rows = [r for r in rows if r[0].id == int(argv[0])]
        print("scan client     release     n  | severity-only: rho  tau  top10 | cvss: rho | epss: rho | distinct ours/sev")
        for scan, release, client in rows:
            r = rank_shift.rank_shift(db, scan.id)
            b = r["baselines"]
            sev, cv, ep = b.get("severity_only", {}), b.get("cvss", {}), b.get("epss", {})
            t10 = (sev.get("overlap") or {}).get("top_10", {})
            print(f"{scan.id:>4} {client.slug:10s} {release.version_tag:10s} {r['n']:>3}  | "
                  f"{_fmt(sev.get('spearman')):>5} {_fmt(sev.get('kendall_tau_b')):>5} "
                  f"{t10.get('shared', '-')}/{t10.get('depchain', '-')} | {_fmt(cv.get('spearman')):>5} | "
                  f"{_fmt(ep.get('spearman')):>5} | {sev.get('distinct_values_depchain', '-')}/{sev.get('distinct_values_baseline', '-')}")
            if argv:
                for title in ("promoted", "demoted"):
                    print(f"  {title} vs severity-only:")
                    for m in sev.get(title, []):
                        role = (m["main_role"] or {}).get("role", "unknown")
                        print(f"    {m['package_name']} {m['advisory_key']}: rank {m['rank_baseline']:g} -> "
                              f"{m['rank_depchain']:g} ({role})")
    finally:
        db.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
