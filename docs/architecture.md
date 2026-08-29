# DepChain Architecture

DepChain is a security research tool for discovering and analyzing dependency
chains across blockchain node runtimes (Geth, Besu, Solana Agave, and Bitcoin
Core) and their software supply chains.

## Component Overview

```
┌─────────────┐    ┌────────────────────────────────────────────┐
│   Frontend  │    │                    Backend                 │
│  (React/TS) │◄──►│  FastAPI + SQLAlchemy + Alembic + Postgres │
└─────────────┘    │                                            │
                   │  ┌─ clients/   node RPC / runtime clients  │
                   │  ├─ sbom/      SBOM generation/parsing     │
                   │  ├─ vuln/      vulnerability scanning       │
                   │  ├─ graph/     dependency graph extraction │
                   │  ├─ taxonomy/  vuln taxonomy classification│
                   │  ├─ risk/      risk scoring               │
                   │  ├─ sandbox/   isolated analysis execution│
                   │  └─ schemas/   pydantic request/response   │
                   └────────────────────────────────────────────┘
```

## Repo Layout

- `backend/` — Python/FastAPI service (Poetry-managed).
- `frontend/` — Vite + React + TypeScript SPA.
- `research/` — notebooks and datasets for analysis.
- `docs/` — architecture, risk methodology, threat model, database, evaluation.
- `scripts/` — operational / ad-hoc automation.

## Guiding Principles

- No new frameworks, ORMs, or major libraries without explicit approval.
- Database access via SQLAlchemy; migrations via Alembic.
- Node-client abstractions live in `backend/app/clients/`.
- Analysis logic is separated from HTTP concerns.

## Phases

1. **Phase 1 (current):** Repository scaffolding, build manifests, and dev
   environment (Postgres via Docker Compose). No application logic yet.
2. **Later phases:** database models, API endpoints, SBOM scanning,
   vulnerability scanning, graph extraction, taxonomy, risk scoring, and
   frontend pages.
