from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict


class ScanRead(BaseModel):
    """A source-fetch scan, as returned by the API."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    release_id: int
    status: str
    started_at: datetime
    completed_at: datetime | None
    failure_reason: str | None
    # Holds the fetch provenance: repo_url, commit_sha, sandbox image and the
    # named volume the source tree was written to.
    config_json: dict[str, Any] | None


class FetchAccepted(BaseModel):
    """Response to POST /releases/{release_id}/fetch."""

    scan_id: int
    release_id: int
    status: str
    output_volume: str