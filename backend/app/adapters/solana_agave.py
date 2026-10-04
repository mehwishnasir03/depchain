"""Solana Agave release discovery adaptor.

Discovers the releases Solana Agave publishes on GitHub (``anza-xyz/agave``)
and resolves each release tag to the commit SHA it points at, so later phases
can pin an exact source tree. No node connection is involved.

This mirrors the reference implementation in ``geth.py``: same helpers, same
error handling, same idempotent behaviour.

Two differences from Geth's release data, verified against the live API:

* Agave tags **do** carry a ``v`` prefix (``v4.3.0``), like Geth.
* ``target_commitish`` is a branch name (``master``, ``v3.1``) and is never a
  commit SHA, so the SHA is always resolved through the git refs API.

The important difference is in how pre-releases are marked. Of Agave's 139
releases that GitHub reports as ``prerelease: false``, **16 are actually release
candidates or betas** (``v4.3.0-rc.1``, ``v4.0.0-beta.7`` and so on) that were
published without the flag set. Relying on GitHub's flag alone would therefore
store pre-release builds alongside real ones, and a candidate published after
the final release would be picked up as ``is_latest_known``. Tags matching a
pre-release marker are filtered out on top of GitHub's own flags.

Note the client slug is ``agave``, not ``solana_agave``; ``AGAVE_CLIENT`` must
match the seeded slug in ``scripts/seed_clients.py``.
"""

import logging
import re
from datetime import datetime, timezone
from typing import Any
from urllib.parse import quote

import httpx

from app.core.config import settings

from .base import ReleaseData

logger = logging.getLogger(__name__)

__all__ = ["discover_releases", "ReleaseData", "DiscoveryError"]

AGAVE_CLIENT = "agave"
OWNER = "anza-xyz"
REPO = "agave"
API_ROOT = "https://api.github.com"
RELEASES_URL = f"{API_ROOT}/repos/{OWNER}/{REPO}/releases"

# GitHub caps a single page at 100 items.
PAGE_SIZE = 100

# Every release costs an extra request to resolve its SHA, so an anonymous run
# (60 requests/hour) can only cover part of Agave's history. Callers raise this
# explicitly once a GITHUB_TOKEN is configured.
DEFAULT_LIMIT = 50
MAX_LIMIT = 300

REQUEST_TIMEOUT = 20.0
USER_AGENT = "depchain-release-discovery"

# Abort tag resolution after this many consecutive failures so a rate-limited
# or unreachable API is not hammered once per remaining release.
MAX_CONSECUTIVE_FAILURES = 3

_FULL_SHA_RE = re.compile(r"^[0-9a-f]{40}$")

# Version markers that mean "not a final release". Applied to the tag suffix
# only, so a plain semver tag such as "v4.3.0" is unaffected.
UNSTABLE_TAG_MARKERS = ("rc", "alpha", "beta")
_UNSTABLE_TAG_RE = re.compile(
    r"[-.](" + "|".join(UNSTABLE_TAG_MARKERS) + r")[.\-_]?\d*$",
    re.IGNORECASE,
)


class DiscoveryError(RuntimeError):
    """Raised when GitHub release discovery cannot be completed.

    ``status_code`` carries the HTTP status when the failure came from a
    response, so callers can tell a missing tag ref (404, recoverable) apart
    from a rate limit or transport failure (not recoverable).
    """

    def __init__(self, message: str, *, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


def _is_unstable_tag(tag: str) -> bool:
    return bool(_UNSTABLE_TAG_RE.search(tag))


def _headers() -> dict[str, str]:
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": USER_AGENT,
    }
    token = (settings.GITHUB_TOKEN or "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def build_client(
    transport: httpx.BaseTransport | None = None,
) -> httpx.Client:
    """Create the HTTP client used to talk to GitHub.

    ``transport`` exists so tests can inject a mock transport and exercise the
    real request/parsing code without touching the network.
    """
    return httpx.Client(
        headers=_headers(),
        timeout=REQUEST_TIMEOUT,
        transport=transport,
        follow_redirects=True,
    )


def _parse_datetime(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _describe_http_error(response: httpx.Response) -> str:
    detail = ""
    try:
        body = response.json()
    except ValueError:
        body = None
    if isinstance(body, dict) and isinstance(body.get("message"), str):
        detail = body["message"]
    if not detail:
        detail = (response.text or "").strip()[:200]

    remaining = response.headers.get("x-ratelimit-remaining")
    rate_limited = (
        response.status_code in (403, 429)
        and (remaining == "0" or "rate limit" in detail.lower())
    )
    if rate_limited:
        return (
            f"GitHub API rate limit exceeded (HTTP {response.status_code}). "
            "Set GITHUB_TOKEN in the environment to raise the limit from 60 to "
            f"5000 requests/hour. GitHub said: {detail or 'no message'}"
        )
    return (
        f"GitHub API returned HTTP {response.status_code} for "
        f"{response.request.url.path}: {detail or 'no message'}"
    )


def _fetch_json(
    http: httpx.Client,
    url: str,
    params: dict[str, Any] | None = None,
) -> Any:
    try:
        response = http.get(url, params=params)
    except httpx.HTTPError as exc:
        raise DiscoveryError(f"Could not reach the GitHub API: {exc}") from exc

    if response.status_code != 200:
        raise DiscoveryError(
            _describe_http_error(response), status_code=response.status_code
        )

    try:
        return response.json()
    except ValueError as exc:
        raise DiscoveryError(
            f"GitHub returned a non-JSON response for {url}"
        ) from exc


def _parse_release(entry: Any) -> dict[str, Any] | None:
    """Normalise one GitHub release object, or return None to skip it."""
    if not isinstance(entry, dict):
        logger.warning("Skipping unexpected non-object entry in releases payload")
        return None

    if entry.get("draft") or entry.get("prerelease"):
        return None

    tag = entry.get("tag_name")
    if not isinstance(tag, str) or not tag.strip():
        logger.warning("Skipping release entry with a missing tag_name")
        return None
    tag = tag.strip()

    if _is_unstable_tag(tag):
        logger.info("Skipping %s: tag marks a pre-release build", tag)
        return None

    released_at = _parse_datetime(entry.get("published_at")) or _parse_datetime(
        entry.get("created_at")
    )
    if released_at is None:
        logger.warning(
            "Skipping release %s: no usable published_at/created_at timestamp", tag
        )
        return None

    target_commitish = entry.get("target_commitish")
    if not isinstance(target_commitish, str):
        target_commitish = None

    return {
        "tag_name": tag,
        "released_at": released_at,
        "target_commitish": target_commitish,
    }


def _list_stable_releases(
    http: httpx.Client, limit: int
) -> list[dict[str, Any]]:
    """Collect up to ``limit`` non-draft, non-prerelease releases."""
    collected: list[dict[str, Any]] = []
    page = 1

    while len(collected) < limit:
        payload = _fetch_json(
            http, RELEASES_URL, params={"per_page": PAGE_SIZE, "page": page}
        )
        if not isinstance(payload, list):
            raise DiscoveryError(
                "Unexpected response from the GitHub releases API: "
                "expected a list of releases"
            )
        if not payload:
            break

        for entry in payload:
            parsed = _parse_release(entry)
            if parsed is not None:
                collected.append(parsed)
                if len(collected) >= limit:
                    break

        if len(payload) < PAGE_SIZE:
            break
        page += 1

    return collected


def _commit_sha_from_payload(payload: Any) -> tuple[str | None, str | None]:
    """Extract (sha, object_type) from a git ref or annotated tag object."""
    if not isinstance(payload, dict):
        return None, None
    obj = payload.get("object")
    if not isinstance(obj, dict):
        return None, None
    sha = obj.get("sha")
    obj_type = obj.get("type")
    if not isinstance(sha, str) or not sha:
        return None, obj_type if isinstance(obj_type, str) else None
    return sha, obj_type if isinstance(obj_type, str) else None


def _fallback_sha(tag: str, target_commitish: str | None) -> str | None:
    """Use target_commitish, but only when it is unambiguously a full SHA."""
    if target_commitish and _FULL_SHA_RE.match(target_commitish):
        logger.info(
            "Tag %s has no usable git ref; using target_commitish %s as its SHA",
            tag,
            target_commitish,
        )
        return target_commitish.lower()
    return None


def _resolve_tag_sha(
    http: httpx.Client, tag: str, target_commitish: str | None
) -> str | None:
    """Resolve a release tag to the commit SHA it points at.

    A lightweight tag resolves straight to a commit. An annotated tag points at
    a tag object, which is dereferenced once more to reach the commit. A missing
    ref falls back to target_commitish only if that is a full 40-character SHA.
    """
    ref_url = f"{API_ROOT}/repos/{OWNER}/{REPO}/git/refs/tags/{quote(tag, safe='')}"
    try:
        ref_payload = _fetch_json(http, ref_url)
    except DiscoveryError as exc:
        if exc.status_code == 404:
            logger.warning("GitHub has no git ref for tag %s", tag)
            return _fallback_sha(tag, target_commitish)
        raise

    sha, obj_type = _commit_sha_from_payload(ref_payload)

    if sha and obj_type == "tag":
        tag_url = f"{API_ROOT}/repos/{OWNER}/{REPO}/git/tags/{sha}"
        tag_payload = _fetch_json(http, tag_url)
        commit_sha, _ = _commit_sha_from_payload(tag_payload)
        if commit_sha:
            return commit_sha
        logger.warning(
            "Annotated tag %s resolved to tag object %s but no commit was found",
            tag,
            sha,
        )
    elif sha and obj_type in (None, "commit"):
        return sha
    elif sha:
        logger.warning(
            "Tag %s points at an object of unexpected type %r",
            tag,
            obj_type,
        )

    return _fallback_sha(tag, target_commitish)


def _resolve_shas(
    http: httpx.Client, entries: list[dict[str, Any]]
) -> list[ReleaseData]:
    resolved: list[ReleaseData] = []
    consecutive_failures = 0

    for entry in entries:
        tag = entry["tag_name"]
        try:
            sha = _resolve_tag_sha(http, tag, entry["target_commitish"])
        except DiscoveryError as exc:
            consecutive_failures += 1
            logger.warning("Could not resolve tag %s: %s", tag, exc)
            if consecutive_failures >= MAX_CONSECUTIVE_FAILURES:
                logger.error(
                    "Aborting tag resolution after %d consecutive failures "
                    "(%d of %d releases already resolved). %s",
                    consecutive_failures,
                    len(resolved),
                    len(entries),
                    exc,
                )
                break
            continue

        consecutive_failures = 0
        if sha is None:
            logger.warning(
                "Skipping release %s: tag did not resolve to a commit SHA",
                tag,
            )
            continue

        resolved.append(
            ReleaseData(
                version_tag=tag,
                commit_sha=sha,
                released_at=entry["released_at"],
            )
        )

    return resolved


def discover_releases(
    client: str = AGAVE_CLIENT,
    *,
    limit: int = DEFAULT_LIMIT,
    transport: httpx.BaseTransport | None = None,
) -> list[ReleaseData]:
    """Return the published Agave releases, newest first, with resolved SHAs.

    ``limit`` caps how many releases are pulled, because each one costs an
    extra GitHub request to resolve its SHA.
    """
    if client != AGAVE_CLIENT:
        raise DiscoveryError(
            f"This adaptor only handles '{AGAVE_CLIENT}', not '{client}'"
        )
    if limit < 1:
        raise DiscoveryError("limit must be at least 1")

    logger.info(
        "Discovering Agave releases from %s (limit=%d, authenticated=%s)",
        RELEASES_URL,
        limit,
        bool((settings.GITHUB_TOKEN or "").strip()),
    )

    with build_client(transport) as http:
        entries = _list_stable_releases(http, limit)
        if not entries:
            logger.warning("GitHub reported no stable Agave releases")
            return []
        releases = _resolve_shas(http, entries)

    logger.info(
        "Resolved %d of %d stable Agave releases to commit SHAs",
        len(releases),
        len(entries),
    )
    return releases