"""Bitcoin Core release discovery adaptor.

NOTE: Bitcoin Core will NOT be automated in this project. It is kept as a
separate module (and separate from the automated adaptors) per project design.
"""

from .base import discover_releases, ReleaseData

__all__ = ["discover_releases", "ReleaseData"]
