# DepChain Backend

FastAPI backend for DepChain, a software composition analysis platform for
blockchain node clients.

## Run (Docker, recommended)

From the repository root:

```bash
cp .env.example .env
docker compose up -d
curl http://localhost:8000/health
```

API docs: <http://localhost:8000/docs>

## Tests

```bash
docker compose exec backend python -m pytest -q \
  --ignore=tests/test_reachability.py --ignore=tests/test_oracle_eval.py
```

Expected: `335 passed, 3 skipped`.

## Database migrations

```bash
docker compose exec backend alembic upgrade head
```

## Local (without Docker)

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt -r requirements-dev.txt
uvicorn app.main:app --reload
```

A PostgreSQL 16 instance and a `DATABASE_URL` are required.
