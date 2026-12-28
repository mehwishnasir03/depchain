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
| Reachability cross-check with govulncheck | Built: offline database, no-network sandbox (`POST /scans/{id}/reachability?pattern=./...`) |
| Solana Agave (Rust) | Built: SBOM and crate graph from the root `Cargo.lock`, Agave role zones (`backend/app/taxonomy/agave_zones.json`), OSV matching and risk score. Live results: v4.5.0 has 943 third-party crates and 30 advisories (12 real vulnerabilities, 18 RustSec warnings); upgrading from v2.0.24 cuts real vulnerabilities from 49 to 12. Method and limits: `docs/agave.md` |
| Hyperledger Besu (Java) | Built: SBOM from the official release image's jars, roles from Gradle module declarations, Maven OSV matching, Log4j backtest script. Live: Besu 21.10.0 (175 libraries); Log4Shell is the #1 finding, log4j-core is in the top 9% by structure alone, and the 21.10.6 upgrade removes all four Log4j CVEs. Method, limits and the backtest: `docs/besu.md` |
| Upgrade advisor: compare two releases (`GET /scans/{a}/compare/{b}`) | Built |
| Historical CVE backtest, AUC / precision@k evaluation | Planned |
| Web dashboard (`/dashboard/`) | Built: top risks with the reasons, review & warnings, libraries (function × zone), evidence (RQ3, baseline, reachability), upgrade |
| Functional taxonomy: what each library does, crossed with where it sits (`docs/functional-taxonomy.md`) | Built: 18 categories, curated list + name rules, people's labels, AI suggestions kept unused until a person approves them |
| Deployment on Huawei Cloud (ECS, RDS for PostgreSQL, DCS for Redis) | Planned |
| AI risk explanations, citing stored evidence only (`docs/ai-explanations.md`) | Built; tested live with Groq (`openai/gpt-oss-120b`): 5 of 5 notes passed the fact check |

## Results so far (Geth v1.10.26)

| Measure | Result |
|---|---|
| Dependencies found | 100 (62 direct, 38 indirect) |
| Findings / distinct advisories | 135 findings, merged into 78 distinct advisories |
| Advisories in code compiled into the release | 27 confirmed; 33 in packages not compiled in; 18 without package data, kept as unknown |
| govulncheck (Go's official reachability tool), Geth v1.10.26, `./cmd/geth` | Third-party libraries: 52 advisories, of which 3 have a vulnerable function actually called (2 in `golang-jwt/jwt/v4`, 1 in `golang.org/x/text`), 1 is imported but not called, 48 are never imported. Go standard-library advisories are reported separately (`source=stdlib`): they depend on the Go version that builds the code (here the sandbox's Go 1.25.0), not on Geth's dependencies. The whole-repository run (`./...`) was not completed: it needs more memory than our 7.5 GB test laptop has. |
| Example false alarm | 22 advisories in `golang.org/x/crypto/ssh` (CVSS up to 10.0), reached only by the side tool `cmd/puppeth`; none reachable from the main Geth binary |
| Geth's own packages mapped to role zones | 152 of 179 (84.9%) |
| Automated tests | 508 passing, 3 skipped |

Role weights in the score are documented assumptions, not measured values, and
the score has not yet been validated against historical incidents.

## Quick start (Docker, WSL or Linux)

```bash
cp .env.example .env          # then edit values if needed
docker compose up -d
docker compose ps             # db and backend should be running
curl http://localhost:8000/health
```

Open the dashboard at <http://localhost:8000/dashboard/> and the API docs at <http://localhost:8000/docs>.

## Run the tests

```bash
docker compose exec backend python -m pytest -q
```

Expected: `508 passed, 3 skipped`.

## Sandbox images (build once)

```bash
docker build -t depchain-fetch:latest scanner_sandbox/fetch
docker build -t depchain-sbom:latest scanner_sandbox/sbom
docker build -t depchain-gomod:latest scanner_sandbox/gomod
docker build -t depchain-govulncheck:latest scanner_sandbox/govulncheck
docker build -t depchain-osv-scanner:latest scanner_sandbox/osv-scanner   # baseline comparison; slow first build
```

## Dashboard

<http://localhost:8000/dashboard/> is a read-only web page served by the backend
(no build step, no internet needed). For each scanned release it shows:

- **Top risks**: advisories ranked by DepChain's score, with the main node role;
  click a row to see why it scored that way.
- **Review & warnings**: real vulnerabilities that have no published severity
  (to read by hand) and RustSec maintenance warnings.
- **Evidence**: the OSV-Scanner coverage check, and for Geth the govulncheck
  "is it called?" results and the ranking check, with its limits.
- **Upgrade**: the comparison with another release of the same client.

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
