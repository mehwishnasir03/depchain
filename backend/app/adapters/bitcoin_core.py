"""Bitcoin Core release entry adaptor.

NOTE: Bitcoin Core will NOT be automated in this project. It is kept as a
separate module (and separate from the automated adaptors) per project design.

There is therefore no ``discover_releases()`` here and no GitHub call of any
kind: Bitcoin Core tags are created by a Bitcoin Core developer and signed
separately, so an operator records the release by hand through
:func:`add_manual_release`.

That function is the authoritative validator for manually entered data. It
rejects anything malformed with an explicit message rather than storing a bad
commit SHA, because a wrong SHA would silently poison every later dependency
scan pinned to that release.
"""

import re
from datetime import datetime, timezone
from typing import Any

from .base import ReleaseData

__all__ = ["add_manual_release", "ReleaseData", "InvalidManualRelease"]

BITCOIN_CORE_CLIENT = "bitcoin_core"

# Git commit SHAs are 40 lowercase hexadecimal characters.
_FULL_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
_HEX_RE = re.compile(r"^[0-9a-f]+$")

_MAX_TAG_LENGTH = 255


class InvalidManualRelease(ValueError):
    """Raised when manually entered release data fails validation."""


def _validate_version_tag(value: Any) -> str:
    if not isinstance(value, str):
        raise InvalidManualRelease(
            f"version_tag must be a string, got {type(value).__name__}"
        )
    tag = value.strip()
    if not tag:
        raise InvalidManualRelease("version_tag is required and cannot be blank")
    if len(tag) > _MAX_TAG_LENGTH:
        raise InvalidManualRelease(
            f"version_tag must be at most {_MAX_TAG_LENGTH} characters, "
            f"got {len(tag)}"
        )
    return tag


def _validate_commit_sha(value: Any) -> str:
    if not isinstance(value, str):
        raise InvalidManualRelease(
            f"commit_sha must be a string, got {type(value).__name__}"
        )
    sha = value.strip().lower()
    if not sha:
        raise InvalidManualRelease("commit_sha is required and cannot be blank")
    if not _FULL_SHA_RE.match(sha):
        if _HEX_RE.match(sha):
            raise InvalidManualRelease(
                f"commit_sha must be a full 40-character commit SHA, but "
                f"'{sha}' is only {len(sha)} characters. Use the unabbreviated "
                "SHA (git rev-parse <ref>), not a short/abbr SHA."
            )
        raise InvalidManualRelease(
            f"commit_sha must be 40 hexadecimal characters (0-9, a-f); got "
            f"'{sha}'"
        )
    return sha


def _validate_released_at(value: Any) -> datetime:
    if isinstance(value, str):
        text = value.strip()
        if text.endswith(("Z", "z")):
            text = text[:-1] + "+00:00"
        try:
            value = datetime.fromisoformat(text)
        except ValueError as exc:
            raise InvalidManualRelease(
                f"released_at must be an ISO 8601 timestamp, got '{value}'"
            ) from exc
    if not isinstance(value, datetime):
        raise InvalidManualRelease(
            f"released_at must be a datetime, got {type(value).__name__}"
        )
    # The releases table stores timezone-aware timestamps; treat a naive value
    # as UTC rather than rejecting it.
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value


def add_manual_release(
    version_tag: Any,
    commit_sha: Any,
    released_at: Any,
) -> ReleaseData:
    """Validate a hand-entered Bitcoin Core release and return it.

    Makes no network call. Raises :class:`InvalidManualRelease` with a specific
    message if any field is malformed.
    """
    return ReleaseData(
        version_tag=_validate_version_tag(version_tag),
        commit_sha=_validate_commit_sha(commit_sha),
        released_at=_validate_released_at(released_at),
    )