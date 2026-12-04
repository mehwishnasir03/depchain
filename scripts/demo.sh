#!/usr/bin/env bash
# DepChain demo helper (read-only: GET requests only).
# Usage: bash scripts/demo.sh <scan_id>
BASE="${BASE:-http://localhost:8000}"
SCAN="${1:-}"

get() { curl -s --max-time 30 "$BASE$1"; }
step() { printf '\n=== %s\n' "$1"; }

step "1. Health"
get /health || echo "Backend not reachable. Run: docker compose up -d"
echo

step "2. Clients"
get /clients | python3 -c '
import sys, json
for c in json.load(sys.stdin):
    print(" -", c.get("slug"), "|", c.get("language"), "|", c.get("dependency_manager"))
'

if [ -z "$SCAN" ]; then
  echo
  echo "Usage: bash scripts/demo.sh <scan_id>   (for example 5)"
  exit 0
fi

step "3. Scan $SCAN summary"
get "/scans/$SCAN" | python3 -c '
import sys, json
d = json.load(sys.stdin)
c = d.get("config_json") or {}
risk = c.get("risk") or {}
st = c.get("structure") or {}
vu = c.get("vuln") or {}
sb = c.get("sbom") or {}
print("Client / release :", c.get("client_slug"), c.get("version_tag"))
print("Scan status      :", d.get("status"))
print("Commit           :", (c.get("commit_sha") or "")[:12])
print("Dependencies     :", (sb.get("parse") or {}).get("dependency_versions"))
print("Advisories found :", vu.get("findings_total"))
print("Scored / unscored:", risk.get("findings_scored"), "/", risk.get("unscored_count"), "(unscored = no severity data)")
print("Zone coverage    :", st.get("coverage_percent"), "%")
print("Zones            :", ", ".join(z.get("role", "") for z in st.get("zones", [])))
print("Formula          :", (risk.get("provenance") or {}).get("formula_version"))
'

step "4. Dependencies sitting in the consensus zone (first 5)"
get "/scans/$SCAN/exposure?role=consensus&min_exposure=1&limit=5" | python3 -c '
import sys, json
d = json.load(sys.stdin)
print("Dependencies at distance 1 from consensus:", d.get("total"), "| direct:", d.get("direct_count"))
for e in d.get("entries", [])[:5]:
    roles = sorted(e.get("roles", []), key=lambda r: -r.get("exposure", 0))[:3]
    txt = ", ".join("%s %.2f" % (r.get("role"), r.get("exposure", 0)) for r in roles)
    print(" -", (e.get("package_name") or "")[:48], e.get("version"), "|", txt)
'

step "5. Highest risk findings (top 5)"
get "/scans/$SCAN/risk?limit=200" | python3 -c '
import sys, json
d = json.load(sys.stdin)
rows = [e for e in d.get("entries", []) if e.get("final_score") is not None]
rows.sort(key=lambda e: -e["final_score"])
print("Scored:", d.get("scored_count"), "| unscored:", d.get("unscored_count"), "| KEV floor applied:", d.get("kev_floor_count"))
print("%-28s %-16s %5s %6s %8s" % ("package", "advisory", "CVSS", "SCORE", "NO-CTX"))
for e in rows[:5]:
    cv = e.get("cvss_score")
    print("%-28s %-16s %5s %6.2f %8.2f" % (
        (e.get("package_name") or "")[:28], (e.get("advisory_key") or "")[:16],
        "-" if cv is None else cv, e["final_score"], e.get("cvss_only_score") or 0))
print("SCORE = DepChain v1 (role x exposure x severity). NO-CTX = same formula with unknown context.")
'

echo
echo "Swagger UI: $BASE/docs"
