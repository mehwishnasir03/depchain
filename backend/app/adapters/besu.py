"""Besu release discovery adaptor.

Stub: will discover GitHub releases for the Besu client and, later, fetch
source code at a pinned commit for dependency analysis.
"""

from .base import discover_releases, ReleaseData

__all__ = ["discover_releases", "ReleaseData"]
