from fastapi import FastAPI

from app.api import clients, explanations, releases, scans

app = FastAPI(title="DepChain")

app.include_router(clients.router)
app.include_router(releases.router)
app.include_router(scans.router)
app.include_router(explanations.router)


@app.get("/health")
def health() -> dict:
    return {"status": "ok"}
