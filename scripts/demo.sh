#!/usr/bin/env bash
# DepChain demo helper. Usage: bash scripts/demo.sh <scan_id>
# Read-only: it only sends GET requests.
BASE="${BASE:-http://localhost:8000}"
SCAN="${1:-}"

pp() { python3 -m json.tool 2>/dev/null || cat; }
step() { printf '\n=== %s\n' "$1"; }

step "1. Health"
curl -s "$BASE/health" | pp || echo "Backend not reachable. Run: docker compose up -d"

step "2. Clients"
curl -s "$BASE/clients" | pp | head -40

if [ -z "$SCAN" ]; then
  echo
  echo "Usage: bash scripts/demo.sh <scan_id>   (for example 5)"
  exit 0
fi

step "3. Scan $SCAN status"
curl -s "$BASE/scans/$SCAN" | pp

step "4. Exposure (first 5 dependencies)"
curl -s "$BASE/scans/$SCAN/exposure?limit=5" | pp | head -60

step "5. Highest risk findings (score 7 or more, first 5)"
curl -s "$BASE/scans/$SCAN/risk?min_score=7&limit=5" | pp | head -80

echo
echo "Swagger UI: $BASE/docs"
