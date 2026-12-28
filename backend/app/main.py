from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles

from app.api import clients, compare, dashboard, explanations, functional, releases, scans, validation

app = FastAPI(title="DepChain")

app.include_router(clients.router)
app.include_router(releases.router)
app.include_router(scans.router)
app.include_router(explanations.router)
app.include_router(compare.router)
app.include_router(validation.router)
app.include_router(functional.router)
app.include_router(dashboard.router)
app.mount("/dashboard", StaticFiles(directory=dashboard.STATIC_DIR, html=True), name="dashboard")


@app.get("/health")
def health() -> dict:
    return {"status": "ok"}
