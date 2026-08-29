"""Adaptor interface for discovering blockchain client releases.

These adaptors do NOT connect to a running node. Instead, they discover the
GitHub releases published by a client project and, in later phases, fetch that
client's source code at a pinned commit for dependency analysis.
"""

from dataclasses import dataclass
from datetime import datetime


@dataclass
class ReleaseData:
    """A single published release of a blockchain client."""

    version_tag: str
    commit_sha: str
    released_at: datetime


def discover_releases(client: str) -> list[ReleaseData]:
    """Return the releases published by the given client.

    ``client`` is the logical client name (e.g. "geth", "besu",
    "solana_agave"). Concrete adaptors fill this in; base is a stub only.
    """
    raise NotImplementedError
