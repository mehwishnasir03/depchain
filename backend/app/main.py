from fastapi import FastAPI

from app.api import clients, compare, explanations, releases, scans, validation

app = FastAPI(title="DepChain")

app.include_router(clients.router)
app.include_router(releases.router)
app.include_router(scans.router)
app.include_router(explanations.router)
app.include_router(compare.router)
app.include_router(validation.router)


@app.get("/health")
def health() -> dict:
    return {"status": "ok"}
