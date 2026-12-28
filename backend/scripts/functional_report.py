"""Functional taxonomy for every scan: what the libraries do x where they sit (read-only).

    python -m scripts.functional_report          # one summary line per scan
    python -m scripts.functional_report 12       # one scan: functions, crossings, agreement
"""

from __future__ import annotations

import sys

from app.db.models import Client, Release, Scan
from app.db.session import SessionLocal
from app.taxonomy import functional_report


def _pct(x):
    return "n/a" if x is None else f"{100 * x:.0f}%"


def main(argv: list[str]) -> int:
    db = SessionLocal()
    try:
        q = (db.query(Scan, Release, Client).join(Release, Release.id == Scan.release_id)
             .join(Client, Client.id == Release.client_id).order_by(Scan.id))
        rows = q.all()
        if argv:
            rows = [r for r in rows if r[0].id == int(argv[0])]
        print("scan client     release      libs  seed  rule  manual  unlabelled  zoned  crossings(adv)  crypto-zone=crypto-fn")
        for scan, release, client in rows:
            r = functional_report.build_report(db, scan.id, rows=False)
            t = r["totals"]
            if not t["dependencies"]:
                continue
            m = t["by_method"]
            cx = r["sensitive_crossings"]
            agree = r["agreement"][0]
            print(f"{scan.id:>4} {client.slug:10s} {release.version_tag:11s} {t['dependencies']:>5} "
                  f"{m.get('seed', 0):>5} {m.get('keyword', 0):>5} {m.get('manual', 0):>7} {t['unclassified']:>11} "
                  f"{t['with_zone']:>6} {cx['count']:>9}({cx['with_findings']}) "
                  f"{agree['both']}/{agree['in_zone']} ({_pct(agree['share_of_zone_with_function'])})")
            if argv:
                print("\n  function            libs  zoned  with-adv  advisories  max-score")
                for k, v in sorted(r["by_function"].items(), key=lambda kv: -kv[1]["dependencies"]):
                    ms = "-" if v["max_score"] is None else f"{v['max_score']:.1f}"
                    print(f"  {k:18s} {v['dependencies']:>5} {v['with_zone']:>6} {v['with_findings']:>9} "
                          f"{v['findings']:>11} {ms:>10}")
                print("\n  sensitive crossings with advisories:")
                for d in [d for d in cx["items"] if d["findings"]][:15]:
                    ms = "-" if d["max_score"] is None else f"{d['max_score']:.1f}"
                    print(f"    {d['package_name']} {d['version']}  [{d['function']}]  zones={','.join(d['zones'])}"
                          f"  advisories={d['findings']}  max={ms}")
                print("\n  zone vs function agreement:")
                for a in r["agreement"]:
                    print(f"    {a['zone']:15s} {a['both']}/{a['in_zone']} reached libraries are {a['function']} "
                          f"({_pct(a['share_of_zone_with_function'])}); {a['of_function']} {a['function']} libraries in total")
        return 0
    finally:
        db.close()


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
