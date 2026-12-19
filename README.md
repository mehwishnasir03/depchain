# DepChain

A Software Composition Analysis (SCA) platform for **blockchain node clients**.
DepChain finds the third-party dependencies of node clients (Geth, Besu, Solana
Agave), matches them to known vulnerabilities, and scores risk using the
dependency's **functional role** inside the node and its **structural exposure**,
not severity alone.

Team: Mehwish Naz (lead), Bushra Laraib, Altaf Younis. Department of Cyber Security, Mehran University of Engineering and Technology (MUET), Jamshoro, Pakistan.

## Status

| Part | State |
|---|---|
| Geth pipeline (fetch, SBOM, import graph, OSV match, EPSS/KEV) | Working end to end |
| Role zones and exposure | Done for Geth (three version layouts) |
| Risk score v1 (`depchain-risk-v1`, tag `formula-v1-frozen`) | Built, with a package-level variant |
| Reachability cross-check with govulncheck | Experimental, on branch [`reachability-experimental`](https://github.com/mehwishnasir03/depchain/tree/reachability-experimental) |
| Besu and Solana Agave | Release discovery only |
| Upgrade advisor: compare two releases (`GET /scans/{a}/compare/{b}`) | Built |
| Historical CVE backtest, AUC / precision@k evaluation | Planned |
| Web dashboard | Planned (REST API + Swagger exist) |
| Deployment on Huawei Cloud (ECS, RDS for PostgreSQL, DCS for Redis) | Planned |
| AI risk explanations, citing stored evidence only (`docs/ai-explanations.md`) | Built and tested with a fake endpoint; needs an LLM endpoint (planned: Huawei Cloud ModelArts Studio) |

## Results so far (Geth v1.10.26)

| Measure | Result |
|---|---|
| Dependencies found | 100 (62 direct, 38 indirect) |
| Findings / distinct advisories | 135 findings, merged into 78 distinct advisories |
| Advisories in code compiled into the release | 27 confirmed; 33 in packages not compiled in; 18 without package data, kept as unknown |
| govulncheck (Go's official reachability tool) | 4 reachable advisories for `./cmd/geth` vs 22 for the whole repository |
| Example false alarm | 22 advisories in `golang.org/x/crypto/ssh` (CVSS up to 10.0), reached only by the side tool `cmd/puppeth`; none reachable from the main Geth binary |
| Geth's own packages mapped to role zones | 152 of 179 (84.9%) |
| Automated tests | 335 passing |

Role weights in the score are documented assumptions, not measured values, and
the score has not yet been validated against historical incidents.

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

Expected: `373 passed, 3 skipped`.

The two `--ignore` flags only matter on the `reachability-experimental` branch,
where the unfinished reachability and oracle test files live. Running them
together with the rest makes `tests/test_releases_api.py` error, although it
passes on its own. This is a known issue we are fixing.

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
- `backend/app/ai/` AI explanations: facts, prompt, verifier, model client
- `docs/` architecture, database, risk methodology, threat model, evaluation, AI explanations

See `docs/` for details, and `docs/ROADMAP.md` for the plan.
