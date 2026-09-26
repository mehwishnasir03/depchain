import logging

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.adapters import geth
from app.db.models import Client, Release
from app.db.session import get_db
from app.schemas.release import DiscoveryResult, ReleaseRead

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/clients", tags=["releases"])

# Discovery is implemented one client at a time; geth is the reference pattern.
ADAPTORS = {"geth": geth}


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


def _mark_latest_known(rows: list[Release]) -> Release | None:
    """Flag exactly one row, the most recent, clearing any previous flag."""
    dated = [row for row in rows if row.released_at is not None]
    latest = max(dated, key=lambda row: row.released_at) if dated else None
    for row in rows:
        row.is_latest_known = row is latest
    return latest


@router.get("/{slug}/releases", response_model=list[ReleaseRead])
def list_releases(slug: str, db: Session = Depends(get_db)) -> list[Release]:
    client = _get_client_or_404(db, slug)
    return _list_releases(db, client)


@router.post("/{slug}/releases/discover", response_model=DiscoveryResult)
def discover_releases(
    slug: str,
    limit: int = Query(
        geth.DEFAULT_LIMIT,
        ge=1,
        le=geth.MAX_LIMIT,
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
                slug,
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
    # flushed before the query below can see them.
    db.flush()
    latest = _mark_latest_known(_list_releases(db, client))
    latest_version_tag = latest.version_tag if latest else None
    db.commit()

    rows = _list_releases(db, client)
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
