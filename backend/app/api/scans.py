import logging

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.db.models import (
    Dependency,
    DependencyVersion,
    Finding,
    Release,
    ReleaseDependency,
    Scan,
    Vulnerability,
)
from app.db.session import SessionLocal, get_db
from app.pipeline import fetch, sbom as sbom_pipeline
from app.pipeline import vuln_match
from app.pipeline.osv_client import OSV_API_BASE
from app.schemas.sbom import (
    DependencyEntry,
    DependencyList,
    SbomAccepted,
)
from app.schemas.scan import FetchAccepted, ScanRead
from app.schemas.vuln import (
    FindingEntry,
    FindingList,
    VulnScanAccepted,
)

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


def _run_vuln_in_background(scan_id: int) -> None:
    """Match vulnerabilities on a fresh session, outside the request's session."""
    db = SessionLocal()
    try:
        scan = db.get(Scan, scan_id)
        if scan is None:
            logger.error("Scan %s vanished before vulnerability matching", scan_id)
            return
        vuln_match.match_vulnerabilities(db, scan)
    except Exception:  # noqa: BLE001 - never let a background task escape
        logger.exception("Unhandled error matching vulnerabilities for scan %s", scan_id)
    finally:
        db.close()


@router.post("/scans/{scan_id}/vulnerabilities", response_model=VulnScanAccepted)
def start_vulnerabilities(
    scan_id: int,
    background: BackgroundTasks,
    db: Session = Depends(get_db),
) -> VulnScanAccepted:
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(
            status_code=404, detail=f"Scan with id {scan_id} not found"
        )
    if scan.status != fetch.STATUS_SUCCEEDED:
        raise HTTPException(
            status_code=409,
            detail=(
                f"scan {scan_id} is '{scan.status}'; vulnerability matching "
                f"requires a successful fetch ('{fetch.STATUS_SUCCEEDED}')"
            ),
        )
    if (scan.config_json or {}).get("sbom", {}).get("status") != "succeeded":
        raise HTTPException(
            status_code=409,
            detail=(
                f"scan {scan_id} has no successful SBOM; run the SBOM step first"
            ),
        )

    background.add_task(_run_vuln_in_background, scan_id)
    logger.info("Queued vulnerability matching for scan %s", scan_id)
    return VulnScanAccepted(
        scan_id=scan_id,
        status=vuln_match.STATUS_PENDING,
        osv_api_base_url=vuln_match.OSV_API_BASE,
    )


@router.get("/scans/{scan_id}/findings", response_model=FindingList)
def list_findings(
    scan_id: int,
    db: Session = Depends(get_db),
    min_cvss: float | None = Query(
        default=None, ge=0.0, le=10.0,
        description="Only findings whose CVSS base score is at least this value",
    ),
    kev_only: bool = Query(
        default=False, description="Only findings on the CISA KEV catalog"
    ),
    dedupe: bool = Query(
        default=False,
        description=(
            "Return one entry per (dependency version, advisory). A CVE reported "
            "as both a GHSA- and a GO- record otherwise appears twice; the entry "
            "with a numeric score is preferred."
        ),
    ),
    limit: int = Query(default=200, ge=1, le=5000),
    offset: int = Query(default=0, ge=0),
) -> FindingList:
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(
            status_code=404, detail=f"Scan with id {scan_id} not found"
        )

    rows = (
        db.query(Finding, Vulnerability, DependencyVersion, Dependency, ReleaseDependency)
        .join(Vulnerability, Vulnerability.id == Finding.vulnerability_id)
        .join(DependencyVersion, DependencyVersion.id == Finding.dependency_version_id)
        .join(Dependency, Dependency.id == DependencyVersion.dependency_id)
        .join(
            ReleaseDependency,
            ReleaseDependency.dependency_version_id == Finding.dependency_version_id,
        )
        .filter(Finding.scan_id == scan_id)
        .filter(ReleaseDependency.scan_id == scan_id)
    )
    if min_cvss is not None:
        rows = rows.filter(
            Vulnerability.cvss_score.isnot(None),
            Vulnerability.cvss_score >= min_cvss,
        )
    if kev_only:
        rows = rows.filter(Vulnerability.is_kev.is_(True))

    # A scan has at most a few hundred findings, and both the distinct-advisory
    # count and dedupe need every filtered row, so fetch them once and paginate
    # in memory. The order (KEV first, then score descending, unscored last) is
    # also the preference order dedupe relies on.
    ordered = (
        rows.order_by(
            Vulnerability.is_kev.desc(),
            Vulnerability.cvss_score.desc().nullslast(),
            Vulnerability.osv_id,
        )
        .all()
    )

    entries = [
        _finding_entry(finding, vulnerability, version, dependency, link)
        for finding, vulnerability, version, dependency, link in ordered
    ]
    distinct_advisories = len(
        {(entry.dependency_version_id, entry.advisory_key) for entry in entries}
    )
    selected = _dedupe_entries(entries) if dedupe else entries

    return FindingList(
        scan_id=scan_id,
        total=len(entries),
        distinct_advisories=distinct_advisories,
        kev_count=sum(1 for entry in selected if entry.is_kev),
        entries=selected[offset : offset + limit],
        warnings=list(vuln_match.vuln_state(scan).get("warnings") or []),
    )


def _finding_entry(
    finding: Finding,
    vulnerability: Vulnerability,
    version: DependencyVersion,
    dependency: Dependency,
    link: ReleaseDependency,
) -> FindingEntry:
    metadata = vuln_match.depchain_metadata(vulnerability.source_json)
    return FindingEntry(
        dependency_version_id=finding.dependency_version_id,
        ecosystem=dependency.ecosystem,
        package_name=dependency.package_name,
        version=version.version,
        is_direct=link.is_direct,
        depth=link.depth,
        osv_id=vulnerability.osv_id,
        cve_id=vulnerability.cve_id,
        advisory_key=vuln_match.advisory_key(
            vulnerability.cve_id, vulnerability.osv_id
        ),
        summary=vulnerability.summary,
        cvss_score=vulnerability.cvss_score,
        epss_score=vulnerability.epss_score,
        is_kev=vulnerability.is_kev,
        published_at=vulnerability.published_at,
        severity_label=metadata.get("severity_label"),
        cvss_score_source=metadata.get("cvss_score_source"),
    )


def _dedupe_entries(entries: list[FindingEntry]) -> list[FindingEntry]:
    """One entry per (dependency version, advisory), scored entry preferred."""
    positions: dict[tuple[int, str], int] = {}
    chosen: list[FindingEntry] = []
    for entry in entries:
        key = (entry.dependency_version_id, entry.advisory_key)
        index = positions.get(key)
        if index is None:
            positions[key] = len(chosen)
            chosen.append(entry)
        elif chosen[index].cvss_score is None and entry.cvss_score is not None:
            chosen[index] = entry
    return chosen