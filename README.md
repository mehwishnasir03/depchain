# DepChain

A Software Composition Analysis (SCA) platform for **blockchain node clients**.
DepChain finds the third-party dependencies of node clients (Geth, Besu, Solana
Agave), matches them to known vulnerabilities, and scores risk using the
dependency's **functional role** inside the node and its **structural exposure**,
not severity alone.

FYP, BS Cyber Security, MUET Jamshoro (Group 15).

## Status

| Part | State |
|---|---|
| Geth pipeline (fetch, SBOM, import graph, OSV match, EPSS/KEV) | Working end to end |
| Role zones and exposure | Done for Geth (three version layouts) |
| Risk score v1 (`depchain-risk-v1`, tag `formula-v1-frozen`) | Built, with a package-level variant |
| Reachability cross-check with govulncheck | Work in progress (known issue, see below) |
| Besu and Solana Agave | Release discovery only |
| Historical CVE backtest, AUC / precision@k evaluation | Planned |
| Web dashboard | Planned (REST API + Swagger exist) |

## Quick start (Docker, WSL or Linux)

```bash
cp .env.example .env          # then edit values if needed
docker compose up -d
docker compose ps             # db and backend should be running
curl http://localhost:8000/health
```

Open the API docs at <http://localhost:8000/docs>.

## Run the tests

```bash
docker compose exec backend python -m pytest -q \
  --ignore=tests/test_reachability.py --ignore=tests/test_oracle_eval.py
```

Expected: `335 passed, 3 skipped`.

Known issue: the reachability and oracle test files are unfinished. Running the
full suite together also makes `tests/test_releases_api.py` error, although it
passes on its own. This is tracked for Semester 8.

## Demo

```bash
bash scripts/demo.sh <scan_id>
```

This prints health, clients, the scan, exposure and the highest risk findings.

## Pipeline

1. **Fetch** the release source inside a sandboxed container.
2. **SBOM** with Syft (CycloneDX) plus `go list -deps` for depth and the import graph.
3. **Match** every dependency version against OSV; enrich with CVSS, EPSS, CISA KEV.
4. **Zones and exposure**: role zones per client, exposure = 1 / distance from zone seeds.
5. **Score**: `final = 10 * S * (0.5 + 0.5 * C)` (see `docs/risk-methodology.md`).

## Repository layout

- `backend/app/adapters/` release discovery per client
- `backend/app/pipeline/` fetch, sbom, graph, vuln match, structure, risk engine
- `backend/app/risk/` pure scoring formula and constants
- `backend/app/taxonomy/` Geth zone layouts (JSON)
- `backend/app/api/` FastAPI routes (clients, releases, scans)
- `backend/scripts/` reports and evaluation helpers
- `scanner_sandbox/` Dockerfiles for the sandboxed scanner images
- `docs/` architecture, database, risk methodology, threat model, evaluation

See `docs/` for details.
