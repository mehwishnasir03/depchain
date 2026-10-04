import logging

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException
from sqlalchemy.orm import Session

from app.db.models import Release, Scan
from app.db.session import SessionLocal, get_db
from app.pipeline import fetch
from app.schemas.scan import FetchAccepted, ScanRead

logger = logging.getLogger(__name__)

router = APIRouter(tags=["scans"])


def _run_fetch_in_background(scan_id: int) -> None:
    """Execute the fetch on a fresh session, outside the request's session.

    Runs after the response has been sent, so the caller gets a scan id back
    immediately instead of blocking for the length of the clone. The scan row is
    the source of truth for progress; poll GET /scans/{scan_id}.
    """
    db = SessionLocal()
    try:
        scan = db.get(Scan, scan_id)
        if scan is None:
            logger.error("Scan %s vanished before the fetch started", scan_id)
            return
        fetch.execute_fetch(db, scan)
    except Exception:  # noqa: BLE001 - never let a background task escape
        logger.exception("Unhandled error running fetch for scan %s", scan_id)
    finally:
        db.close()


@router.post("/releases/{release_id}/fetch", response_model=FetchAccepted)
def start_fetch(
    release_id: int,
    background: BackgroundTasks,
    db: Session = Depends(get_db),
) -> FetchAccepted:
    release = db.get(Release, release_id)
    if release is None:
        raise HTTPException(
            status_code=404, detail=f"Release with id {release_id} not found"
        )

    scan = fetch.create_scan(db, release)
    background.add_task(_run_fetch_in_background, scan.id)

    logger.info(
        "Queued fetch of %s %s (release %s) as scan %s",
        release.client.slug,
        release.version_tag,
        release.id,
        scan.id,
    )
    return FetchAccepted(
        scan_id=scan.id,
        release_id=release.id,
        status=scan.status,
        output_volume=fetch.output_volume_name(scan.id),
    )


@router.get("/scans/{scan_id}", response_model=ScanRead)
def get_scan(scan_id: int, db: Session = Depends(get_db)) -> Scan:
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(
            status_code=404, detail=f"Scan with id {scan_id} not found"
        )
    return scan