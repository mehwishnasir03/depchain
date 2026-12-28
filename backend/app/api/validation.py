"""Validation: how DepChain's ranking compares with ground truth and baselines."""

from __future__ import annotations

import logging
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.validation import reachability_eval

router = APIRouter(tags=["validation"])


@router.get("/scans/{scan_id}/validation/reachability")
def reachability_validation(
    scan_id: int,
    pattern: str = Query(default="./cmd/geth", description="govulncheck run to use as ground truth"),
    rows: bool = Query(default=True, description="Include one row per advisory"),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Rank DepChain's scored advisories against govulncheck's 'called' labels.

    Compares DepChain's score with a severity-only ordering (what a flat
    scanner sorted by CVSS gives). Read-only.
    """
    try:
        report = reachability_eval.evaluate_scan(db, scan_id, pattern)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except reachability_eval.ValidationError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    if not rows:
        report.pop("rows", None)
    if not report["meaningful"]:
        report["note"] = (
            f"only {report['n_called']} called and {report['n_not_called']} not-called "
            f"advisories: too few for a statistical claim (needs at least "
            f"{reachability_eval.MIN_PER_CLASS} of each); read the ranks, not the AUC"
        )
    return report


@router.get("/scans/{scan_id}/validation/rank-shift")
def rank_shift_view(scan_id: int, db: Session = Depends(get_db)) -> dict[str, Any]:
    """RQ3: how DepChain's order differs from severity-only, CVSS and EPSS orders."""
    from app.db.models import Scan as _Scan
    from app.validation import rank_shift
    if db.get(_Scan, scan_id) is None:
        raise HTTPException(status_code=404, detail=f"scan {scan_id} not found")
    return rank_shift.rank_shift(db, scan_id)


# --- OSV-Scanner baseline --------------------------------------------------------

from fastapi import BackgroundTasks  # noqa: E402

from app.db.models import Scan  # noqa: E402
from app.pipeline import baseline, fetch  # noqa: E402

logger = logging.getLogger(__name__)


def _run_baseline_in_background(scan_id: int) -> None:
    try:
        baseline.run_baseline(scan_id)
    except Exception:  # noqa: BLE001 - never let a background task escape
        logger.exception("Unhandled error running the OSV-Scanner baseline for scan %s", scan_id)


@router.post("/scans/{scan_id}/baseline", status_code=202)
def start_baseline(scan_id: int, background: BackgroundTasks,
                   db: Session = Depends(get_db)) -> dict[str, Any]:
    """Run OSV-Scanner on the scan's lock file in a sandbox (needs network)."""
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail=f"scan {scan_id} not found")
    if scan.status != fetch.STATUS_SUCCEEDED:
        raise HTTPException(status_code=409,
                            detail=f"scan {scan_id} is '{scan.status}'; run the fetch step first")
    if baseline.is_running(baseline.baseline_state(scan)):
        raise HTTPException(status_code=409, detail=f"the baseline is already running for scan {scan_id}")
    background.add_task(_run_baseline_in_background, scan_id)
    return {"scan_id": scan_id, "status": "pending", "tool": "osv-scanner",
            "tool_version": baseline.OSV_SCANNER_VERSION}


@router.get("/scans/{scan_id}/baseline")
def get_baseline(scan_id: int, db: Session = Depends(get_db)) -> dict[str, Any]:
    """OSV-Scanner's result for the scan, compared with DepChain's findings."""
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail=f"scan {scan_id} not found")
    state = baseline.baseline_state(scan)
    body: dict[str, Any] = {"scan_id": scan_id, **{k: v for k, v in state.items() if k != "entries"}}
    if state.get("status") == baseline.STATUS_SUCCEEDED:
        body["comparison"] = baseline.compare(state.get("entries") or [],
                                              baseline.depchain_advisories(db, scan_id))
    return body
