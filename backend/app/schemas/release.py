from datetime import datetime

from pydantic import BaseModel, ConfigDict


class ReleaseRead(BaseModel):
    """A stored release, as returned by the API."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    client_id: int
    version_tag: str
    commit_sha: str
    released_at: datetime | None
    discovered_at: datetime
    is_latest_known: bool


class DiscoveryResult(BaseModel):
    """Outcome of a discovery run, including the client's stored releases."""

    client_slug: str
    fetched_from_github: int
    created: int
    updated: int
    unchanged: int
    total_stored: int
    latest_version_tag: str | None
    releases: list[ReleaseRead]


class ManualReleaseCreate(BaseModel):
    """Request body for a hand-entered release (Bitcoin Core).

    Deliberately declares types only. Format validation lives in
    ``adapters/bitcoin_core.py`` so it applies to every caller and can produce
    specific error messages instead of a generic schema error.
    """

    version_tag: str
    commit_sha: str
    released_at: datetime
