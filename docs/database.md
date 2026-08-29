# Database

> Placeholder for the DepChain database design. Models are defined in a later
> phase using SQLAlchemy, with schema migrations managed by Alembic against a
> PostgreSQL 16 database.

Planned areas:

- Connection management and session handling.
- Migration workflow (Alembic).
- Core tables (e.g., scans, packages, dependencies, vulnerabilities, taxonomy
  assignments, risk scores).
