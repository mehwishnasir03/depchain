import logging

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.db.models import (
    Dependency,
    DependencyVersion,
    Release,
    ReleaseDependency,
    Scan,
)
from app.db.session import SessionLocal, get_db
from app.pipeline import fetch, sbom as sbom_pipeline
from app.schemas.sbom import (
    DependencyEntry,
    DependencyList,
    SbomAccepted,
)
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


def _run_sbom_in_background(scan_id: int) -> None:
    """Generate the SBOM on a fresh session, outside the request's session."""
    db = SessionLocal()
    try:
        scan = db.get(Scan, scan_id)
        if scan is None:
            logger.error("Scan %s vanished before SBOM generation", scan_id)
            return
        sbom_pipeline.generate_sbom(db, scan)
    except Exception:  # noqa: BLE001 - never let a background task escape
        logger.exception("Unhandled error generating SBOM for scan %s", scan_id)
    finally:
        db.close()


@router.post("/scans/{scan_id}/sbom", response_model=SbomAccepted)
def start_sbom(
    scan_id: int,
    background: BackgroundTasks,
    db: Session = Depends(get_db),
) -> SbomAccepted:
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(
            status_code=404, detail=f"Scan with id {scan_id} not found"
        )
    if scan.status != fetch.STATUS_SUCCEEDED:
        raise HTTPException(
            status_code=409,
            detail=(
                f"scan {scan_id} is '{scan.status}'; an SBOM can only be "
                f"generated for a scan whose fetch succeeded "
                f"('{fetch.STATUS_SUCCEEDED}')"
            ),
        )

    background.add_task(_run_sbom_in_background, scan_id)
    logger.info("Queued SBOM generation for scan %s", scan_id)
    return SbomAccepted(
        scan_id=scan_id,
        status=sbom_pipeline.SBOM_STATUS_PENDING,
        source_volume=fetch.output_volume_name(scan_id),
    )


@router.get("/scans/{scan_id}/dependencies", response_model=DependencyList)
def list_dependencies(
    scan_id: int,
    db: Session = Depends(get_db),
    is_direct: bool | None = Query(
        default=None, description="Filter to direct (or transitive) dependencies"
    ),
    limit: int = Query(default=200, ge=1, le=5000),
    offset: int = Query(default=0, ge=0),
) -> DependencyList:
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(
            status_code=404, detail=f"Scan with id {scan_id} not found"
        )

    rows = (
        db.query(ReleaseDependency, DependencyVersion, Dependency)
        .join(
            DependencyVersion,
            DependencyVersion.id == ReleaseDependency.dependency_version_id,
        )
        .join(Dependency, Dependency.id == DependencyVersion.dependency_id)
        .filter(ReleaseDependency.scan_id == scan_id)
    )
    if is_direct is not None:
        rows = rows.filter(ReleaseDependency.is_direct.is_(is_direct))

    total = rows.count()
    results = (
        rows.order_by(
            ReleaseDependency.depth,
            Dependency.ecosystem,
            Dependency.package_name,
            DependencyVersion.version,
        )
        .offset(offset)
        .limit(limit)
        .all()
    )

    direct_count = (
        db.query(ReleaseDependency)
        .filter(
            ReleaseDependency.scan_id == scan_id,
            ReleaseDependency.is_direct.is_(True),
        )
        .count()
    )

    state = sbom_pipeline.sbom_state(scan)
    return DependencyList(
        scan_id=scan_id,
        graph_available=bool(state.get("graph_available", False)),
        total=total,
        direct_count=direct_count,
        entries=[
            DependencyEntry(
                dependency_version_id=version.id,
                ecosystem=dependency.ecosystem,
                package_name=dependency.package_name,
                version=version.version,
                purl_base=dependency.purl_base,
                is_direct=link.is_direct,
                depth=link.depth,
            )
            for link, version, dependency in results
        ],
        warnings=list(state.get("warnings") or []),
    )