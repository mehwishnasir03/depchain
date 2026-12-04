# DepChain Architecture

DepChain analyses the dependency supply chain of blockchain node clients
(Geth, Besu, Solana Agave) and ranks vulnerable dependencies by their role and
exposure inside the node.

## Components

```
 Client (curl / Swagger / dashboard, planned)
        |
   FastAPI backend  --- PostgreSQL 16 (SQLAlchemy 2, Alembic)
        |
   Pipeline modules (backend/app/pipeline)
        |
   Docker daemon --> sandboxed scanner containers (scanner_sandbox/*)
```

## Pipeline stages

| Stage | Module | Output |
|---|---|---|
| Release discovery | `adapters/{geth,besu,solana_agave}.py` | releases per client |
| Fetch | `pipeline/fetch.py` | source checkout (sandboxed) |
| SBOM | `pipeline/sbom.py`, `parse_sbom.py` | CycloneDX components |
| Go import graph | `pipeline/go_graph.py` | depth, direct/indirect, import edges |
| Vulnerability match | `pipeline/vuln_match.py`, `osv_client.py`, `enrich.py`, `cvss.py` | findings (OSV, CVSS, EPSS, KEV) |
| Zones and exposure | `pipeline/structure.py`, `taxonomy/*.json` | role and exposure per dependency |
| Risk | `pipeline/risk_engine.py`, `risk/scoring.py` | risk score per finding |
| Reachability (WIP) | `pipeline/reachability.py` | govulncheck cross-check |

## API (FastAPI)

- `GET /clients`, `GET /clients/{slug}`
- `GET /clients/{slug}/releases`, `POST /clients/{slug}/releases/discover`
- `POST /releases/{id}/fetch`, `GET /scans/{id}`
- `POST /scans/{id}/sbom`, `GET /scans/{id}/dependencies`
- `POST /scans/{id}/vulnerabilities`, `GET /scans/{id}/findings`
- `POST /scans/{id}/structure`, `GET /scans/{id}/exposure`
- `POST /scans/{id}/risk`, `GET /scans/{id}/risk`
- `POST /scans/{id}/reachability`, `GET /scans/{id}/reachability` (work in progress)

Long operations run as background tasks. The scan row is the source of truth for
progress.

## Sandbox

Downloaded source is untrusted. The backend asks the Docker daemon to start a
separate scanner container (non-root, all capabilities dropped, read-only root
filesystem, no-new-privileges, memory and pids limits). Untrusted code never
runs inside the backend container.

## Repository layout

- `backend/` FastAPI service, pipeline, tests
- `scanner_sandbox/` sandbox images (fetch, sbom, gomod, govulncheck)
- `frontend/` placeholder for the planned dashboard
- `research/` notebooks and datasets (placeholders)
- `docs/` documentation
