# Database

PostgreSQL 16, accessed with SQLAlchemy 2; migrations with Alembic
(`backend/alembic/versions`). 13 tables (`backend/app/db/models.py`):

| Table | Purpose |
|---|---|
| `clients` | node clients (Geth, Besu, Solana Agave) |
| `releases` | versions of each client |
| `scans` | one analysis run of a release; holds status and per-stage state |
| `sboms` | stored SBOM for a scan |
| `dependencies` | a library (by ecosystem and name) |
| `dependency_versions` | a specific version of a library |
| `release_dependencies` | which dependency versions a release uses (direct/indirect, depth) |
| `functional_roles` | role zones (consensus, cryptography, p2p_networking, rpc_surface, storage, other, cli_tooling) |
| `dependency_role_assignments` | role and exposure (1 / distance) of a dependency in a scan |
| `vulnerabilities` | advisories (OSV id, CVE, CVSS, EPSS, KEV) |
| `findings` | a vulnerability found in a dependency version for a scan |
| `risk_scores` | score components and final score per finding |
| `evidence` | supporting evidence text per finding |

Rule: a dependency that is not reached gets **no** risk score (NULL), never 0.

Migrations: `docker compose exec backend alembic upgrade head`.
