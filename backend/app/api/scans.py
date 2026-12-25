import logging
from typing import Any

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.db.models import (
    Dependency,
    DependencyRoleAssignment,
    DependencyVersion,
    Evidence,
    Finding,
    FunctionalRole,
    Release,
    ReleaseDependency,
    RiskScore,
    Scan,
    Vulnerability,
)
from app.db.session import SessionLocal, get_db
from app.pipeline import fetch, sbom as sbom_pipeline, structure
from app.pipeline import reachability, risk_engine, vuln_match
from app.pipeline.osv_client import OSV_API_BASE
from app.schemas.sbom import (
    DependencyEntry,
    DependencyList,
    SbomAccepted,
)
from app.schemas.scan import FetchAccepted, ScanRead
from app.schemas.structure import (
    DependencyExposure,
    ExposureList,
    RoleExposure,
    StructureAccepted,
    UnreachedDependency,
)
from app.schemas.vuln import (
    FindingEntry,
    FindingList,
    VulnScanAccepted,
)
from app.schemas.risk import (
    RiskList,
    RiskScanAccepted,
)
from app.schemas.reachability import (
    ReachabilityList,
    ReachabilityScanAccepted,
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
    kind: str | None = Query(
        default=None,
        description=(
            "Only this kind: 'vulnerability', or a RustSec informational kind "
            "('unmaintained', 'unsound', 'notice')"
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

    kinds = vuln_match.effective_kinds([
        (finding.dependency_version_id, vulnerability.osv_id, vulnerability.source_json)
        for finding, vulnerability, _v, _d, _l in ordered
    ])
    entries = [
        _finding_entry(finding, vulnerability, version, dependency, link,
                       kinds[(finding.dependency_version_id, vulnerability.osv_id)])
        for finding, vulnerability, version, dependency, link in ordered
    ]
    by_kind: dict[str, set] = {}
    for entry in entries:
        by_kind.setdefault(entry.kind, set()).add((entry.dependency_version_id, entry.advisory_key))
    advisories_by_kind = {k: len(v) for k, v in sorted(by_kind.items())}
    if kind is not None:
        entries = [entry for entry in entries if entry.kind == kind]
    distinct_advisories = len(
        {(entry.dependency_version_id, entry.advisory_key) for entry in entries}
    )
    selected = _dedupe_entries(entries) if dedupe else entries

    return FindingList(
        scan_id=scan_id,
        total=len(entries),
        distinct_advisories=distinct_advisories,
        kev_count=sum(1 for entry in selected if entry.is_kev),
        advisories_by_kind=advisories_by_kind,
        entries=selected[offset : offset + limit],
        warnings=list(vuln_match.vuln_state(scan).get("warnings") or []),
    )


def _finding_entry(
    finding: Finding,
    vulnerability: Vulnerability,
    version: DependencyVersion,
    dependency: Dependency,
    link: ReleaseDependency,
    kind: str | None = None,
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
            vulnerability.cve_id, vulnerability.osv_id, vulnerability.source_json
        ),
        summary=vulnerability.summary,
        cvss_score=vulnerability.cvss_score,
        epss_score=vulnerability.epss_score,
        is_kev=vulnerability.is_kev,
        published_at=vulnerability.published_at,
        severity_label=metadata.get("severity_label"),
        cvss_score_source=metadata.get("cvss_score_source"),
        kind=kind or vuln_match.advisory_kind(vulnerability.source_json),
        categories=vuln_match.advisory_categories(vulnerability.source_json),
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


def _run_structure_in_background(scan_id: int) -> None:
    """Compute structural exposure on a fresh session, outside the request's."""
    db = SessionLocal()
    try:
        scan = db.get(Scan, scan_id)
        if scan is None:
            logger.error("Scan %s vanished before structural analysis", scan_id)
            return
        structure.assign_structure(db, scan)
    except Exception:  # noqa: BLE001 - never let a background task escape
        logger.exception("Unhandled error computing structure for scan %s", scan_id)
    finally:
        db.close()


@router.post("/scans/{scan_id}/structure", response_model=StructureAccepted)
def start_structure(
    scan_id: int,
    background: BackgroundTasks,
    db: Session = Depends(get_db),
) -> StructureAccepted:
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(
            status_code=404, detail=f"Scan with id {scan_id} not found"
        )
    if scan.status != fetch.STATUS_SUCCEEDED:
        raise HTTPException(
            status_code=409,
            detail=(
                f"scan {scan_id} is '{scan.status}'; structural exposure "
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

    background.add_task(_run_structure_in_background, scan_id)
    logger.info("Queued structural exposure analysis for scan %s", scan_id)
    return StructureAccepted(
        scan_id=scan_id,
        status=structure.STATUS_PENDING,
        zones_file=structure.zones_file_name_for(scan.release.client.slug),
    )


@router.get("/scans/{scan_id}/exposure", response_model=ExposureList)
def list_exposure(
    scan_id: int,
    db: Session = Depends(get_db),
    role: str | None = Query(
        default=None, description="Only dependencies reachable through this role"
    ),
    min_exposure: float | None = Query(
        default=None, ge=0.0, le=1.0,
        description="Only dependencies whose maximum exposure is at least this",
    ),
    limit: int = Query(default=200, ge=1, le=5000),
    offset: int = Query(default=0, ge=0),
) -> ExposureList:
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(
            status_code=404, detail=f"Scan with id {scan_id} not found"
        )

    state = structure.structure_state(scan)
    hub_only_pairs = {
        (int(pair[0]), str(pair[1]))
        for pair in (state.get("hub_only") or [])
        if isinstance(pair, (list, tuple)) and len(pair) == 2
    }

    rows = (
        db.query(
            DependencyRoleAssignment.dependency_version_id,
            FunctionalRole.slug,
            DependencyRoleAssignment.structural_exposure,
            Dependency.ecosystem,
            Dependency.package_name,
            DependencyVersion.version,
            ReleaseDependency.is_direct,
            ReleaseDependency.depth,
        )
        .join(
            FunctionalRole,
            FunctionalRole.id == DependencyRoleAssignment.functional_role_id,
        )
        .join(
            DependencyVersion,
            DependencyVersion.id == DependencyRoleAssignment.dependency_version_id,
        )
        .join(Dependency, Dependency.id == DependencyVersion.dependency_id)
        .join(
            ReleaseDependency,
            ReleaseDependency.dependency_version_id
            == DependencyRoleAssignment.dependency_version_id,
        )
        .filter(
            DependencyRoleAssignment.scan_id == scan_id,
            ReleaseDependency.scan_id == scan_id,
        )
    )
    if role is not None:
        rows = rows.filter(FunctionalRole.slug == role)

    # A scan has a few hundred assignments at most; group in memory so the
    # per-dependency role list and max exposure are computed in one pass.
    grouped: dict[int, dict[str, object]] = {}
    for (
        dependency_version_id,
        slug,
        exposure,
        ecosystem,
        package_name,
        version,
        is_direct,
        depth,
    ) in rows.all():
        entry = grouped.setdefault(
            dependency_version_id,
            {
                "dependency_version_id": dependency_version_id,
                "ecosystem": ecosystem,
                "package_name": package_name,
                "version": version,
                "is_direct": bool(is_direct),
                "depth": depth,
                "roles": {},
            },
        )
        role_exposures: dict[str, float] = entry["roles"]  # type: ignore[assignment]
        role_exposures[slug] = max(role_exposures.get(slug, 0.0), exposure or 0.0)

    entries: list[DependencyExposure] = []
    for entry in grouped.values():
        role_exposures = entry["roles"]  # type: ignore[assignment]
        dependency_version_id = entry["dependency_version_id"]  # type: ignore[assignment]
        roles = [
            RoleExposure(
                role=slug,
                exposure=exposure,
                hub_only=(dependency_version_id, slug) in hub_only_pairs,
            )
            for slug, exposure in sorted(role_exposures.items())
        ]
        max_exposure = max((item.exposure for item in roles), default=0.0)
        entries.append(
            DependencyExposure(
                dependency_version_id=entry["dependency_version_id"],  # type: ignore[arg-type]
                ecosystem=entry["ecosystem"],  # type: ignore[arg-type]
                package_name=entry["package_name"],  # type: ignore[arg-type]
                version=entry["version"],  # type: ignore[arg-type]
                is_direct=entry["is_direct"],  # type: ignore[arg-type]
                depth=entry["depth"],  # type: ignore[arg-type]
                roles=roles,
                max_exposure=max_exposure,
                hub_only=bool(roles) and all(item.hub_only for item in roles),
            )
        )

    if min_exposure is not None:
        entries = [item for item in entries if item.max_exposure >= min_exposure]

    entries.sort(key=lambda item: (-item.max_exposure, item.package_name, item.version))
    total = len(entries)
    direct_count = sum(1 for item in entries if item.is_direct)

    unreached = _unreached_dependencies(db, scan_id)
    return ExposureList(
        scan_id=scan_id,
        total=total,
        direct_count=direct_count,
        entries=entries[offset : offset + limit],
        unreached_count=len(unreached),
        unreached=unreached,
        warnings=list(state.get("warnings") or []),
        state=state or None,
    )


def _run_risk_in_background(scan_id: int) -> None:
    """Score risks on a fresh session, outside the request's session.

    assign_risk opens its own DB session and reads the go graph first, so no
    session is held across the Docker call.
    """
    try:
        risk_engine.assign_risk(scan_id=scan_id)
    except Exception:  # noqa: BLE001 - never let a background task escape
        logger.exception("Unhandled error running risk scoring for scan %s", scan_id)


@router.post("/scans/{scan_id}/risk", response_model=RiskScanAccepted)
def start_risk(
    scan_id: int,
    background: BackgroundTasks,
    db: Session = Depends(get_db),
) -> RiskScanAccepted:
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(
            status_code=404, detail=f"Scan with id {scan_id} not found"
        )
    if scan.status != fetch.STATUS_SUCCEEDED:
        raise HTTPException(
            status_code=409,
            detail=(
                f"scan {scan_id} is '{scan.status}'; risk scoring requires a "
                f"successful fetch ('{fetch.STATUS_SUCCEEDED}')"
            ),
        )
    vuln_state = (scan.config_json or {}).get("vuln") or {}
    if vuln_state.get("status") != "succeeded":
        raise HTTPException(
            status_code=409,
            detail=(
                f"scan {scan_id} has no successful vulnerability matching; "
                f"run the vulnerability step first"
            ),
        )

    background.add_task(_run_risk_in_background, scan_id)
    logger.info("Queued risk scoring for scan %s", scan_id)
    return RiskScanAccepted(
        scan_id=scan_id,
        status=risk_engine.RISK_STATUS_PENDING,
    )


@router.get("/scans/{scan_id}/risk", response_model=RiskList)
def list_risk(
    scan_id: int,
    db: Session = Depends(get_db),
    min_score: float | None = Query(
        default=None, ge=0.0, le=10.0,
        description="Only findings whose final risk score is at least this value",
    ),
    kev_only: bool = Query(
        default=False, description="Only findings on the CISA KEV catalog"
    ),
    dedupe: bool = Query(
        default=True,
        description=(
            "Return one entry per (dependency version, advisory_key). "
            "Default true: a CVE reported as both GHSA- and GO- appears once."
        ),
    ),
    limit: int = Query(default=200, ge=1, le=5000),
    offset: int = Query(default=0, ge=0),
) -> RiskList:
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(
            status_code=404, detail=f"Scan with id {scan_id} not found"
        )

    state = risk_engine.risk_state(scan)

    # Load scored findings with risk scores.
    from app.db.models import DependencyVersion, RiskScore

    rows = (
        db.query(
            Finding.id,
            DependencyVersion.id,
            Dependency.package_name,
            DependencyVersion.version,
            Dependency.ecosystem,
            Vulnerability.osv_id,
            Vulnerability.cve_id,
            Vulnerability.summary,
            Vulnerability.cvss_score,
            Vulnerability.epss_score,
            Vulnerability.is_kev,
            Vulnerability.source_json,
            RiskScore.base_severity_component,
            RiskScore.exploitability_component,
            RiskScore.role_multiplier,
            RiskScore.exposure_multiplier,
            RiskScore.final_score,
            Evidence.content,
        )
        .join(Vulnerability, Vulnerability.id == Finding.vulnerability_id)
        .join(DependencyVersion, DependencyVersion.id == Finding.dependency_version_id)
        .join(Dependency, Dependency.id == DependencyVersion.dependency_id)
        .join(RiskScore, RiskScore.finding_id == Finding.id)
        .outerjoin(Evidence, Evidence.risk_score_id == RiskScore.id)
        .filter(Finding.scan_id == scan_id)
    )

    all_rows = rows.all()
    entries: list[dict[str, Any]] = []
    for (
        finding_id,
        dv_id,
        package_name,
        version,
        ecosystem,
        osv_id,
        cve_id,
        summary,
        cvss_score,
        epss_score,
        is_kev,
        source_json,
        base_severity_component,
        exploitability_component,
        role_multiplier,
        exposure_multiplier,
        final_score,
        evidence_content,
    ) in all_rows:
        if min_score is not None and (final_score or 0.0) < min_score:
            continue
        if kev_only and not is_kev:
            continue

        # Extract severity_label from _depchain metadata in source_json.
        severity_label = None
        if isinstance(source_json, dict):
            depchain = source_json.get("_depchain")
            if isinstance(depchain, dict):
                severity_label = depchain.get("severity_label")

        content = evidence_content or {}
        roles = content.get("role_contributions", [])
        entries.append(
            {
                "finding_id": finding_id,
                "dependency_version_id": dv_id,
                "package_name": package_name,
                "version": version,
                "ecosystem": ecosystem,
                "osv_id": osv_id,
                "cve_id": cve_id,
                "advisory_key": vuln_match.advisory_key(cve_id, osv_id, source_json),
                "summary": summary,
                "cvss_score": cvss_score,
                "severity_label": severity_label,
                "severity_basis": content.get("severity_basis", "cvss"),
                "s_component": content.get("s_component", 0.0),
                "c_component": content.get("c_component", 0.0),
                "context_known": content.get("context_known", False),
                "roles": roles,
                "role_multiplier": role_multiplier or 0.0,
                "exposure_multiplier": exposure_multiplier or 0.0,
                "base_severity_component": base_severity_component or 0.0,
                "exploitability_component": exploitability_component or 0.0,
                "epss_score": epss_score,
                "epss_known": content.get("epss_known", False),
                "is_kev": bool(is_kev),
                "final_score": final_score or 0.0,
                "kev_floor_applied": content.get("kev_floor_applied", False),
                "hub_free_score": content.get("hub_free_score"),
                "cvss_only_score": content.get("cvss_only_score"),
                "explanation": content.get("explanation", ""),
            }
        )

    # Dedupe: one entry per (dependency_version_id, advisory_key), preferring
    # scored entries and higher final scores.
    if dedupe:
        best: dict[tuple[int, str], dict[str, Any]] = {}
        for entry in entries:
            key = (entry["dependency_version_id"], entry["advisory_key"])
            existing = best.get(key)
            if existing is None or entry["final_score"] > existing["final_score"]:
                best[key] = entry
        entries = list(best.values())

    entries.sort(key=lambda e: (-e["final_score"], e["package_name"], e["version"]))
    total = len(entries)
    scored_count = sum(1 for e in entries if e["severity_basis"] != "unscored")
    unscored_count = total - scored_count

    return RiskList(
        scan_id=scan_id,
        total=total,
        scored_count=scored_count,
        unscored_count=unscored_count,
        counts_by_severity_basis=(state.get("counts_by_severity_basis") or {}),
        context_unknown_count=state.get("context_unknown_count") or 0,
        kev_floor_count=state.get("kev_floor_count") or 0,
        entries=entries[offset : offset + limit],
        unscored=state.get("unscored") or [],
        filters_applied={
            "min_score": min_score,
            "kev_only": kev_only,
            "dedupe": dedupe,
        },
        state=state or None,
    )


def _run_reachability_in_background(scan_id: int, pattern: str = reachability.DEFAULT_PATTERN) -> None:
    """Run govulncheck reachability on a fresh session, outside the request's
    session.

    assign_reachability opens its own DB session and runs the govulncheck
    container first, so no session is held across the Docker call.
    """
    try:
        reachability.assign_reachability(scan_id=scan_id, pattern=pattern)
    except Exception:  # noqa: BLE001 - never let a background task escape
        logger.exception("Unhandled error running reachability for scan %s", scan_id)


@router.post("/scans/{scan_id}/reachability", response_model=ReachabilityScanAccepted)
def start_reachability(
    scan_id: int,
    background: BackgroundTasks,
    db: Session = Depends(get_db),
    pattern: str = Query(
        default=reachability.DEFAULT_PATTERN,
        description="Go package pattern to check, e.g. ./... (whole repository) or ./cmd/geth (main program)",
    ),
) -> ReachabilityScanAccepted:
    try:
        pattern = reachability.validate_pattern(pattern)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(
            status_code=404, detail=f"Scan with id {scan_id} not found"
        )
    if scan.status != fetch.STATUS_SUCCEEDED:
        raise HTTPException(
            status_code=409,
            detail=(
                f"scan {scan_id} is '{scan.status}'; reachability analysis "
                f"requires a successful fetch ('{fetch.STATUS_SUCCEEDED}')"
            ),
        )

    if reachability.is_running(reachability.reachability_state(scan)):
        raise HTTPException(
            status_code=409,
            detail=f"govulncheck is already running for scan {scan_id}; wait for it to finish",
        )
    background.add_task(_run_reachability_in_background, scan_id, pattern)
    logger.info("Queued reachability analysis for scan %s", scan_id)
    return ReachabilityScanAccepted(
        scan_id=scan_id,
        status=reachability.REACHABILITY_STATUS_PENDING,
    )


@router.get("/scans/{scan_id}/reachability", response_model=ReachabilityList)
def list_reachability(
    scan_id: int,
    db: Session = Depends(get_db),
    level: str | None = Query(
        default=None,
        description="Only results at this reachability level (module, package, symbol)",
    ),
    pattern: str = Query(
        default=reachability.DEFAULT_PATTERN,
        description="Which run to show: the Go package pattern it was run with",
    ),
    source: str | None = Query(
        default=None,
        description="Only 'library' (third-party modules) or 'stdlib' (Go standard library) results",
    ),
    limit: int = Query(default=200, ge=1, le=5000),
    offset: int = Query(default=0, ge=0),
) -> ReachabilityList:
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(
            status_code=404, detail=f"Scan with id {scan_id} not found"
        )

    state = reachability.reachability_state(scan)
    run = (state.get("runs") or {}).get(pattern) or {}
    results = run.get("results", {}) or {}
    counts = run.get("counts", {}) or {}

    entries: list[dict[str, Any]] = []
    for osv_id, result in results.items():
        if level is not None and result.get("level") != level:
            continue
        result_source = reachability.source_of(result)
        if source is not None and result_source != source:
            continue
        entries.append(
            {
                "osv_id": osv_id,
                "aliases": result.get("aliases", []),
                "level": result.get("level"),
                "symbols": result.get("symbols", []),
                "modules": result.get("modules", []),
                "fixed_version": result.get("fixed_version"),
                "source": result_source,
            }
        )

    entries.sort(key=lambda e: e["osv_id"])
    total = len(entries)
    entries = entries[offset : offset + limit]

    return ReachabilityList(
        scan_id=scan_id,
        total=total,
        status=reachability.run_status(state, pattern),
        pattern=pattern,
        osv_count=counts.get("osv_count", 0),
        finding_count=counts.get("finding_count", 0),
        symbol_level_count=counts.get("symbol_level_count", 0),
        package_level_count=counts.get("package_level_count", 0),
        module_level_count=counts.get("module_level_count", 0),
        by_source=reachability.counts_by_source(results) if results else {},
        results=entries,
        filters_applied={
            "level": level,
            "source": source,
            "pattern": pattern,
        },
        state=state or None,
    )


def _unreached_dependencies(db: Session, scan_id: int) -> list[UnreachedDependency]:
    """Dependencies of a scan that no role assignment reaches."""
    assigned = {
        row[0]
        for row in db.query(DependencyRoleAssignment.dependency_version_id)
        .filter(DependencyRoleAssignment.scan_id == scan_id)
        .all()
    }
    rows = (
        db.query(
            ReleaseDependency.dependency_version_id,
            Dependency.ecosystem,
            Dependency.package_name,
            DependencyVersion.version,
        )
        .join(
            DependencyVersion,
            DependencyVersion.id == ReleaseDependency.dependency_version_id,
        )
        .join(Dependency, Dependency.id == DependencyVersion.dependency_id)
        .filter(ReleaseDependency.scan_id == scan_id)
        .order_by(
            Dependency.ecosystem,
            Dependency.package_name,
            DependencyVersion.version,
        )
        .all()
    )
    return [
        UnreachedDependency(
            dependency_version_id=dependency_version_id,
            ecosystem=ecosystem,
            package_name=package_name,
            version=version,
        )
        for dependency_version_id, ecosystem, package_name, version in rows
        if dependency_version_id not in assigned
    ]