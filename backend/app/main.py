from fastapi import FastAPI

from app.api import clients

app = FastAPI(title="DepChain")

app.include_router(clients.router)


@app.get("/health")
def health() -> dict:
    return {"status": "ok"}
