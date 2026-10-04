import logging

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from sqlalchemy.orm import Session

from app.adapters import besu, bitcoin_core, geth, solana_agave
from app.db.models import Client, Release
from app.db.session import get_db
from app.schemas.release import (
    DiscoveryResult,
    ManualReleaseCreate,
    ReleaseRead,
)

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/clients", tags=["releases"])

# Clients with an automated GitHub discovery path, keyed by client slug.
# Note Agave's slug is "agave" while its module is "solana_agave".
ADAPTORS = {
    "geth": geth,
    "besu": besu,
    "agave": solana_agave,
}

# Clients with no automated path; their releases are entered by hand.
MANUAL_ADAPTORS = {"bitcoin_core": bitcoin_core}

# Every automated adaptor uses the same bounds (see each adaptor's constants).
DISCOVERY_DEFAULT_LIMIT = geth.DEFAULT_LIMIT
DISCOVERY_MAX_LIMIT = geth.MAX_LIMIT


def _get_client_or_404(db: Session, slug: str) -> Client:
    client = db.query(Client).filter(Client.slug == slug).first()
    if client is None:
        raise HTTPException(
            status_code=404, detail=f"Client with slug '{slug}' not found"
        )
    return client


def _list_releases(db: Session, client: Client) -> list[Release]:
    return (
        db.query(Release)
        .filter(Release.client_id == client.id)
        .order_by(Release.released_at.desc().nullslast(), Release.id.desc())
        .all()
    )


def _upsert_releases(
    db: Session, client: Client, discovered
) -> tuple[int, int, int]:
    """Insert or refresh releases for a client. Returns (created, updated, unchanged).

    Idempotent: a version_tag already stored for this client is updated in place
    rather than inserted again, so the unique constraint on
    (client_id, version_tag) is never violated.
    """
    existing = {
        row.version_tag: row
        for row in db.query(Release).filter(Release.client_id == client.id).all()
    }

    created = 0
    updated = 0
    unchanged = 0

    for release in discovered:
        row = existing.get(release.version_tag)
        if row is None:
            row = Release(
                client_id=client.id,
                version_tag=release.version_tag,
                commit_sha=release.commit_sha,
                released_at=release.released_at,
                is_latest_known=False,
            )
            db.add(row)
            existing[release.version_tag] = row
            created += 1
            continue

        changed = False
        if row.commit_sha != release.commit_sha:
            logger.info(
                "Updating commit SHA for %s %s: %s -> %s",
                client.slug,
                release.version_tag,
                row.commit_sha,
                release.commit_sha,
            )
            row.commit_sha = release.commit_sha
            changed = True
        if row.released_at != release.released_at:
            row.released_at = release.released_at
            changed = True
        updated += int(changed)
        unchanged += int(not changed)

    # The session runs with autoflush disabled, so pending inserts must be
    # flushed before they can be seen by the queries below.
    db.flush()
    return created, updated, unchanged


def _mark_latest_known(rows: list[Release]) -> Release | None:
    """Flag exactly one row, the most recent, clearing any previous flag."""
    dated = [row for row in rows if row.released_at is not None]
    latest = max(dated, key=lambda row: row.released_at) if dated else None
    for row in rows:
        row.is_latest_known = row is latest
    return latest


def _finalize_releases(
    db: Session, client: Client
) -> tuple[str | None, list[Release]]:
    """Re-flag the latest release, commit, and return (latest tag, all rows)."""
    latest = _mark_latest_known(_list_releases(db, client))
    latest_version_tag = latest.version_tag if latest else None
    db.commit()
    return latest_version_tag, _list_releases(db, client)


@router.get("/{slug}/releases", response_model=list[ReleaseRead])
def list_releases(slug: str, db: Session = Depends(get_db)) -> list[Release]:
    client = _get_client_or_404(db, slug)
    return _list_releases(db, client)


@router.post("/{slug}/releases/discover", response_model=DiscoveryResult)
def discover_releases(
    slug: str,
    limit: int = Query(
        DISCOVERY_DEFAULT_LIMIT,
        ge=1,
        le=DISCOVERY_MAX_LIMIT,
        description=(
            "Maximum number of releases to pull. Each release costs an extra "
            "GitHub request to resolve its commit SHA."
        ),
    ),
    db: Session = Depends(get_db),
) -> DiscoveryResult:
    client = _get_client_or_404(db, slug)

    adaptor = ADAPTORS.get(slug)
    if adaptor is None:
        raise HTTPException(
            status_code=501,
            detail=(
                f"Release discovery is not implemented for client '{slug}'. "
                f"Supported clients: {', '.join(sorted(ADAPTORS))}"
            ),
        )

    try:
        discovered = adaptor.discover_releases(slug, limit=limit)
    except adaptor.DiscoveryError as exc:
        logger.error("Release discovery failed for %s: %s", slug, exc)
        raise HTTPException(status_code=502, detail=str(exc)) from exc

    created, updated, unchanged = _upsert_releases(db, client, discovered)
    latest_version_tag, rows = _finalize_releases(db, client)

    logger.info(
        "Discovery for %s: fetched=%d created=%d updated=%d unchanged=%d "
        "latest=%s",
        slug,
        len(discovered),
        created,
        updated,
        unchanged,
        latest_version_tag,
    )

    return DiscoveryResult(
        client_slug=slug,
        fetched_from_github=len(discovered),
        created=created,
        updated=updated,
        unchanged=unchanged,
        total_stored=len(rows),
        latest_version_tag=latest_version_tag,
        releases=[ReleaseRead.model_validate(row) for row in rows],
    )


@router.post(
    "/{slug}/releases/manual",
    response_model=ReleaseRead,
    status_code=201,
    summary="Record a release by hand (clients without automated discovery)",
)
def create_manual_release(
    slug: str,
    payload: ManualReleaseCreate,
    response: Response,
    db: Session = Depends(get_db),
) -> Release:
    client = _get_client_or_404(db, slug)

    adaptor = MANUAL_ADAPTORS.get(slug)
    if adaptor is None:
        if slug in ADAPTORS:
            raise HTTPException(
                status_code=400,
                detail=(
                    f"Client '{slug}' has automated discovery; use "
                    f"POST /clients/{slug}/releases/discover instead."
                ),
            )
        raise HTTPException(
            status_code=400,
            detail=(
                f"Manual release entry is not available for client '{slug}'. "
                f"Supported clients: {', '.join(sorted(MANUAL_ADAPTORS))}"
            ),
        )

    try:
        release = adaptor.add_manual_release(
            payload.version_tag, payload.commit_sha, payload.released_at
        )
    except adaptor.InvalidManualRelease as exc:
        logger.warning("Rejected manual release for %s: %s", slug, exc)
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    created, _, _ = _upsert_releases(db, client, [release])
    latest_version_tag, rows = _finalize_releases(db, client)

    row = next(r for r in rows if r.version_tag == release.version_tag)
    if not created:
        # The release was already stored, so this refreshed it rather than
        # creating something new.
        response.status_code = 200

    logger.info(
        "Manual release for %s: version_tag=%s created=%s latest=%s",
        slug,
        release.version_tag,
        bool(created),
        latest_version_tag,
    )
    return row