"""The web dashboard: a scan list for its home page, and the page itself.

The dashboard is a static page (``app/static/dashboard``) served by this
backend, so it calls the same API from the same origin and needs no build step
and no internet access. It only reads.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends
from fastapi.responses import RedirectResponse
from sqlalchemy.orm import Session

from app.db.models import Client, Release, Scan
from app.db.session import get_db

router = APIRouter(tags=["dashboard"])

STATIC_DIR = Path(__file__).resolve().parent.parent / "static" / "dashboard"

# config_json key -> name shown for each pipeline step
STEPS = (("sbom", "sbom"), ("vuln", "vulnerabilities"), ("structure", "structure"),
         ("risk", "risk"), ("govulncheck", "reachability"), ("baseline", "baseline"))


@router.get("/scans")
def list_scans(db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    """Every scan with its client, release and the status of each step, newest first."""
    rows = (
        db.query(Scan, Release, Client)
        .join(Release, Release.id == Scan.release_id)
        .join(Client, Client.id == Release.client_id)
        .order_by(Scan.id.desc())
        .all()
    )
    out = []
    for scan, release, client in rows:
        config = scan.config_json or {}
        out.append({
            "id": scan.id,
            "release_id": release.id,
            "client_slug": client.slug,
            "client_name": client.display_name,
            "version_tag": release.version_tag,
            "released_at": release.released_at.isoformat() if release.released_at else None,
            "fetch": scan.status,
            "steps": _steps(config),
        })
    return out


def _steps(config: dict[str, Any]) -> dict[str, Any]:
    steps = {name: (config.get(key) or {}).get("status") for key, name in STEPS}
    # Reachability keeps one run per package pattern; the top-level status is
    # only the latest attempt (a whole-repository run can fail for memory while
    # ./cmd/geth succeeded). Show succeeded when any pattern has a finished run.
    runs = (config.get("govulncheck") or {}).get("runs") or {}
    if runs and steps["reachability"] != "running":
        steps["reachability"] = "succeeded"
    return steps


@router.get("/", include_in_schema=False)
def root() -> RedirectResponse:
    return RedirectResponse(url="/dashboard/")
