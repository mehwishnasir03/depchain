"""Upgrade advisor: compare the scored findings of two scans of the same client."""

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.db.models import (
    Client,
    Dependency,
    DependencyVersion,
    Release,
    ReleaseDependency,
    Scan,
)
from app.db.session import get_db
from app.pipeline import risk_engine
from app.pipeline.scored_findings import scored_findings
from app.risk.compare import HIGH_RISK_THRESHOLD, compare, verdict
from app.schemas.compare import ScanSide, UpgradeAdvice

router = APIRouter(tags=["upgrade advisor"])


def _scan_and_release(db: Session, scan_id: int) -> tuple[Scan, Release]:
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail=f"Scan with id {scan_id} not found")
    if risk_engine.risk_state(scan).get("status") != risk_engine.RISK_STATUS_SUCCEEDED:
        raise HTTPException(
            status_code=409,
            detail=f"Scan {scan_id} has no succeeded risk phase; run POST /scans/{scan_id}/risk first",
        )
    return scan, db.get(Release, scan.release_id)


def _package_versions(db: Session, scan_id: int) -> dict[str, str]:
    """package name -> version(s) in a scan (comma-joined when several are locked)."""
    rows = (
        db.query(Dependency.package_name, DependencyVersion.version)
        .join(DependencyVersion, DependencyVersion.dependency_id == Dependency.id)
        .join(ReleaseDependency, ReleaseDependency.dependency_version_id == DependencyVersion.id)
        .filter(ReleaseDependency.scan_id == scan_id)
        .all()
    )
    versions: dict[str, list[str]] = {}
    for name, version in rows:
        versions.setdefault(name, [])
        if version not in versions[name]:
            versions[name].append(version)
    return {name: ", ".join(sorted(v)) for name, v in versions.items()}


@router.get("/scans/{from_scan_id}/compare/{to_scan_id}", response_model=UpgradeAdvice)
def compare_scans(from_scan_id: int, to_scan_id: int, db: Session = Depends(get_db)) -> UpgradeAdvice:
    """What changes in known, scored risk when moving from one release to another."""
    if from_scan_id == to_scan_id:
        raise HTTPException(status_code=400, detail="Choose two different scans")
    scan_a, rel_a = _scan_and_release(db, from_scan_id)
    scan_b, rel_b = _scan_and_release(db, to_scan_id)
    if rel_a.client_id != rel_b.client_id:
        raise HTTPException(
            status_code=400, detail="Both scans must be releases of the same client"
        )
    client = db.get(Client, rel_a.client_id)

    entries_a = scored_findings(db, from_scan_id)
    entries_b = scored_findings(db, to_scan_id)
    result = compare(entries_a, entries_b, _package_versions(db, to_scan_id))
    counts = result.counts()

    def side(scan: Scan, rel: Release, entries: list) -> ScanSide:
        unscored = risk_engine.risk_state(scan).get("unscored") or []
        return ScanSide(
            scan_id=scan.id,
            release_id=rel.id,
            version_tag=rel.version_tag,
            scored_advisories=len({(e["package_name"], e["advisory_key"]) for e in entries}),
            unscored_findings=len(unscored) if isinstance(unscored, list) else 0,
        )

    return UpgradeAdvice(
        client_slug=client.slug,
        from_scan=side(scan_a, rel_a, entries_a),
        to_scan=side(scan_b, rel_b, entries_b),
        high_risk_threshold=HIGH_RISK_THRESHOLD,
        counts=counts,
        verdict=verdict(counts, rel_a.version_tag, rel_b.version_tag),
        removed=[f.as_dict() for f in result.removed],
        added=[f.as_dict() for f in result.added],
        remaining=[f.as_dict() for f in result.remaining],
    )
