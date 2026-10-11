"""Enrich vulnerabilities with EPSS likelihood and CISA KEV membership.

Two independent public sources:

* **EPSS** (FIRST Exploit Prediction Scoring System) at
  ``https://api.first.org/data/v1/epss`` -- a probability (0..1) that a CVE will
  be exploited in the wild. Verified live 2026-10-09: the CVE list is passed as
  a comma-separated ``cve`` query parameter, ``data`` is a list of objects whose
  ``epss`` field is a *string* ("0.935470000"), unknown CVEs simply come back
  absent, and an over-long URL (tested at 2100 CVEs) returns HTTP 414.
* **CISA KEV** (Known Exploited Vulnerabilities) at
  ``https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json``
  -- verified live 2026-10-09. Top-level keys are ``catalogVersion``,
  ``count``, ``dateReleased``, ``title`` and ``vulnerabilities``; each entry has
  a ``cveID`` field among others.

Only CVE ids can be enriched. A GHSA-only record is skipped without error
because neither source indexes GHSA ids.

Both lookups degrade gracefully: a failure is reported as a warning and the
caller keeps its findings with ``epss_score`` left NULL and ``is_kev`` false.
"""

import logging
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable

import httpx

logger = logging.getLogger(__name__)

EPSS_URL = "https://api.first.org/data/v1/epss"
KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json"
)

REQUEST_TIMEOUT_SECONDS = 30.0
# The EPSS endpoint returns at most 100 rows per response by default; keeping
# batches at that size also avoids the 414 the API returns for very long URLs.
EPSS_BATCH_SIZE = 100
# A CVE id is "CVE-YYYY-NNNN", so cap the list we will ever request.
MAX_EPSS_CVES = 10_000

USER_AGENT = "depchain/1.0 (+https://github.com/)"


class EnrichmentError(RuntimeError):
    """A source could not be queried or parsed."""


@dataclass
class EnrichmentResult:
    """The outcome of an enrichment pass over a set of CVE ids."""

    epss: dict[str, float] = field(default_factory=dict)
    kev: frozenset[str] = frozenset()
    warnings: list[str] = field(default_factory=list)
    provenance: dict = field(default_factory=dict)


def build_client(
    transport: httpx.BaseTransport | None = None,
    *,
    timeout: float = REQUEST_TIMEOUT_SECONDS,
) -> httpx.Client:
    """Create the HTTP client used for EPSS/KEV.

    ``transport`` exists so tests can inject a mock transport.
    """
    return httpx.Client(
        headers={"Accept": "application/json", "User-Agent": USER_AGENT},
        timeout=timeout,
        transport=transport,
        follow_redirects=True,
    )


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _get_json(
    http: httpx.Client,
    url: str,
    *,
    params: dict | None = None,
    retries: int = 2,
    sleep: Callable[[float], None] = time.sleep,
) -> dict:
    last_error = "no attempt made"
    for attempt in range(retries + 1):
        try:
            response = http.get(url, params=params)
        except httpx.HTTPError as exc:
            last_error = f"{url} is unreachable: {exc}"
            if attempt >= retries:
                raise EnrichmentError(last_error) from exc
            sleep(0.5 * (2**attempt))
            continue

        if response.status_code == 200:
            try:
                payload = response.json()
            except ValueError as exc:
                raise EnrichmentError(
                    f"{url} returned a non-JSON response"
                ) from exc
            if not isinstance(payload, dict):
                raise EnrichmentError(f"{url} returned an unexpected payload")
            return payload

        last_error = f"{url} returned HTTP {response.status_code}"
        if response.status_code < 500 and response.status_code != 429:
            raise EnrichmentError(last_error)
        if attempt >= retries:
            raise EnrichmentError(last_error)
        sleep(0.5 * (2**attempt))

    raise EnrichmentError(last_error)


def _normalise_cves(cve_ids) -> list[str]:
    """Uppercase, de-duplicate and bound the CVE list, preserving order."""
    seen: dict[str, None] = {}
    for cve in cve_ids or []:
        if not isinstance(cve, str):
            continue
        text = cve.strip().upper()
        if text:
            seen.setdefault(text, None)
    return list(seen)[:MAX_EPSS_CVES]


def load_epss(
    cve_ids,
    *,
    http: httpx.Client | None = None,
    transport: httpx.BaseTransport | None = None,
    sleep: Callable[[float], None] = time.sleep,
) -> dict[str, float]:
    """Return ``{cve: epss_probability}`` for the CVEs EPSS knows about.

    Raises :class:`EnrichmentError` if the service cannot be queried. Callers
    that want graceful degradation should use :func:`enrich_all`.
    """
    cves = _normalise_cves(cve_ids)
    if not cves:
        return {}

    owns = http is None
    client = http or build_client(transport)
    try:
        scores: dict[str, float] = {}
        for start in range(0, len(cves), EPSS_BATCH_SIZE):
            batch = cves[start : start + EPSS_BATCH_SIZE]
            payload = _get_json(
                client,
                EPSS_URL,
                params={"cve": ",".join(batch), "limit": len(batch)},
                sleep=sleep,
            )
            rows = payload.get("data")
            if rows is None:
                raise EnrichmentError("EPSS response had no 'data' list")
            if not isinstance(rows, list):
                raise EnrichmentError("EPSS 'data' was not a list")
            for row in rows:
                if not isinstance(row, dict):
                    continue
                cve = row.get("cve")
                raw = row.get("epss")
                if not isinstance(cve, str) or raw is None:
                    continue
                try:
                    scores[cve.upper()] = float(raw)
                except (TypeError, ValueError):
                    logger.warning("EPSS returned an unparseable score for %s", cve)
        return scores
    finally:
        if owns:
            client.close()


def load_kev(
    *,
    http: httpx.Client | None = None,
    transport: httpx.BaseTransport | None = None,
    sleep: Callable[[float], None] = time.sleep,
) -> tuple[frozenset[str], dict]:
    """Return ``(cve_ids, provenance)`` from the CISA KEV catalog.

    Raises :class:`EnrichmentError` if the feed cannot be fetched.
    """
    owns = http is None
    client = http or build_client(transport)
    try:
        payload = _get_json(client, KEV_URL, sleep=sleep)
        entries = payload.get("vulnerabilities")
        if not isinstance(entries, list):
            raise EnrichmentError("KEV feed had no 'vulnerabilities' list")
        cves = {
            str(entry["cveID"]).strip().upper()
            for entry in entries
            if isinstance(entry, dict) and entry.get("cveID")
        }
        provenance = {
            "kev_source_url": KEV_URL,
            "kev_catalog_version": payload.get("catalogVersion"),
            "kev_released_at": payload.get("dateReleased"),
            "kev_count": payload.get("count"),
        }
        return frozenset(cves), provenance
    finally:
        if owns:
            client.close()


def enrich_all(
    cve_ids,
    *,
    http: httpx.Client | None = None,
    transport: httpx.BaseTransport | None = None,
    sleep: Callable[[float], None] = time.sleep,
    now: Callable[[], datetime] = _utcnow,
) -> EnrichmentResult:
    """Fetch EPSS and KEV, degrading to warnings if either source fails.

    Only CVE ids are looked up; GHSA-only records produce an empty request and
    therefore no warning. Never raises: a broken source is reported in
    ``warnings`` and the corresponding scores are simply absent.
    """
    result = EnrichmentResult()
    cves = _normalise_cves(cve_ids)
    result.provenance = {
        "queried_at": now().isoformat(),
        "epss_source_url": EPSS_URL,
        "kev_source_url": KEV_URL,
    }

    # GHSA-only findings have no CVE to enrich. Skip both downloads entirely
    # rather than fetching a 1.7 MB KEV catalog for nothing.
    if not cves:
        result.provenance["enrichment_skipped"] = "no CVE ids to enrich"
        return result

    try:
        result.epss = load_epss(cves, http=http, transport=transport, sleep=sleep)
        result.provenance["epss_available"] = True
    except EnrichmentError as exc:
        result.provenance["epss_available"] = False
        result.warnings.append(f"EPSS enrichment unavailable: {exc}")
        logger.warning("EPSS enrichment unavailable: %s", exc)

    try:
        kev, kev_provenance = load_kev(
            http=http, transport=transport, sleep=sleep
        )
        result.kev = kev
        result.provenance.update(kev_provenance)
        result.provenance["kev_available"] = True
    except EnrichmentError as exc:
        result.provenance["kev_available"] = False
        result.warnings.append(f"CISA KEV enrichment unavailable: {exc}")
        logger.warning("CISA KEV enrichment unavailable: %s", exc)

    return result
