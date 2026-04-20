from __future__ import annotations

from fastapi import FastAPI, HTTPException, Query

from security_poc.jobs.run_pipeline import run as run_pipeline
from security_poc.store.repository import Repository

app = FastAPI(title="Security AI POC API", version="0.1.0")
repo = Repository(read_only=True)


@app.get("/health")
def health() -> dict:
    db_ok = repo.ping()
    return {"status": "ok" if db_ok else "degraded", "db": "ok" if db_ok else "error"}


@app.get("/assets")
def list_assets(risk_level: str | None = Query(default=None)) -> list[dict]:
    df = repo.fetch_assets()
    if risk_level:
        df = df[df["risk_level"] == risk_level]
    return df.to_dict(orient="records")


@app.get("/assets/{asset_id}")
def asset_detail(asset_id: str) -> dict:
    details = repo.fetch_asset_detail(asset_id)
    if not details["risk"]:
        raise HTTPException(status_code=404, detail="Asset not found")
    return details


@app.post("/pipeline/run")
def pipeline_run() -> dict:
    """
    Trigger ingestion + enrichment.
    Gemini is called only for new/changed assets; unchanged assets are served from DB cache.
    """
    stats = run_pipeline()
    return {"status": "ok", **stats}
