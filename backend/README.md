# DepChain Backend

FastAPI backend for DepChain — a security research tool for analyzing dependency
chains in blockchain node runtimes.

## Development

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt -r requirements-dev.txt
uvicorn app.main:app --reload
```

## Tests

```bash
pytest
```
