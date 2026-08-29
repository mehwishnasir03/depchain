from fastapi import FastAPI

app = FastAPI(title="DepChain")


@app.get("/health")
def health() -> dict:
    return {"status": "ok"}
