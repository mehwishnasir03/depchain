"""A small httpx client for the public OSV vulnerability API.

OSV (https://osv.dev) is a trusted public service run by Google. This client
only ever speaks to it over HTTPS in the backend process -- it launches no
container and executes no untrusted code, so it is deliberately *not* a sandbox
step. Unlike the fetch/SBOM phases there is also nothing to sandbox: the code
doing the work is ours, and the only input is JSON.

The ``transport`` argument mirrors the GitHub adapters' ``build_client`` pattern
so tests can inject :class:`httpx.MockTransport` and never touch the network.

Endpoint facts verified live against https://api.osv.dev on 2026-10-09:

* ``POST /v1/querybatch`` accepts ``{"queries": [...]}`` and returns
  ``{"results": [...]}`` with exactly one entry per query, in order. A package
  OSV does not know yields ``{}`` (an empty result object), not an error.
  More than 1000 queries in one request returns HTTP 400 "too many queries".
  ``page_size``/``page_token`` are accepted but currently ignored -- the
  response carries no ``next_page_token`` -- so the paging loop below is
  defensive and normally executes exactly once.
* Each batch entry's ``vulns`` only contains ``{"id", "modified"}`` summaries.
  The full record (aliases, severity, affected, ...) comes from
  ``GET /v1/vulns/{id}``.
"""

import logging
import time
from typing import Callable

import httpx

logger = logging.getLogger(__name__)

OSV_API_BASE = "https://api.osv.dev"
QUERYBATCH_PATH = "/v1/querybatch"
VULN_PATH_TEMPLATE = "/v1/vulns/{osv_id}"

# Verified: 1010 queries in one request returns HTTP 400 "too many queries".
MAX_QUERIES_PER_BATCH = 1000

OSV_TIMEOUT_SECONDS = 30.0
MAX_RETRIES = 4
BACKOFF_BASE_SECONDS = 0.5
# A paginated querybatch is not currently emitted by OSV, but if it ever is,
# this stops a malformed token from looping forever.
MAX_PAGES_PER_BATCH = 100

USER_AGENT = "depchain/1.0 (+https://github.com/)"


class OsvError(RuntimeError):
    """The OSV API could not be queried successfully."""

    def __init__(self, message: str, *, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


class OsvUnavailable(OsvError):
    """OSV could not be reached, or kept failing after retries."""


def build_client(
    transport: httpx.BaseTransport | None = None,
    *,
    timeout: float = OSV_TIMEOUT_SECONDS,
) -> httpx.Client:
    """Create the HTTP client used to talk to OSV.

    ``transport`` exists so tests can inject a mock transport and exercise the
    real request/retry/parsing code without touching the network.
    """
    return httpx.Client(
        headers={"Accept": "application/json", "User-Agent": USER_AGENT},
        timeout=timeout,
        transport=transport,
        follow_redirects=True,
    )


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
    return (
        f"OSV API returned HTTP {response.status_code} for "
        f"{response.request.url.path}: {detail or 'no message'}"
    )


class OsvClient:
    """Synchronous OSV client with injectable transport and retry policy.

    ``sleep`` is injectable so tests can assert the retry/backoff behaviour
    without actually waiting.
    """

    def __init__(
        self,
        http: httpx.Client | None = None,
        *,
        base_url: str = "https://api.osv.dev",
        max_retries: int = MAX_RETRIES,
        backoff_base: float = BACKOFF_BASE_SECONDS,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self._owns_client = http is None
        self.http = http or build_client()
        self.max_retries = max_retries
        self.backoff_base = backoff_base
        self._sleep = sleep

    def close(self) -> None:
        if self._owns_client:
            self.http.close()

    def __enter__(self) -> "OsvClient":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # -- HTTP with retries -------------------------------------------------

    def _request(self, method: str, path: str, **kwargs) -> dict:
        last_error: str = "no attempt made"
        for attempt in range(self.max_retries + 1):
            try:
                response = self.http.request(method, self.base_url + path, **kwargs)
            except httpx.HTTPError as exc:
                last_error = f"OSV request failed: {exc}"
                if attempt >= self.max_retries:
                    break
                self._backoff(attempt, None)
                continue

            if response.status_code in (429,) or response.status_code >= 500:
                last_error = _describe_http_error(response)
                if attempt >= self.max_retries:
                    raise OsvUnavailable(last_error, status_code=response.status_code)
                self._backoff(attempt, response)
                continue

            if response.status_code != 200:
                # 4xx other than 429 will not improve on retry.
                raise OsvError(
                    _describe_http_error(response),
                    status_code=response.status_code,
                )

            try:
                payload = response.json()
            except ValueError as exc:
                raise OsvError(
                    f"OSV returned a non-JSON response for {path}"
                ) from exc
            if not isinstance(payload, dict):
                raise OsvError(f"OSV returned an unexpected payload for {path}")
            return payload

        raise OsvUnavailable(last_error)

    def _backoff(self, attempt: int, response: httpx.Response | None) -> None:
        delay = self.backoff_base * (2**attempt)
        if response is not None:
            retry_after = response.headers.get("retry-after")
            if retry_after:
                try:
                    delay = max(delay, float(retry_after))
                except ValueError:
                    pass
        self._sleep(delay)

    # -- API operations ----------------------------------------------------

    def query_batch(self, queries: list[dict]) -> list[dict]:
        """Look up many (package, version) pairs.

        Returns one result object per query, in the same order. A query whose
        package OSV does not know yields ``{}`` rather than an error.
        """
        if not queries:
            return []

        results: list[dict] = []
        for start in range(0, len(queries), MAX_QUERIES_PER_BATCH):
            chunk = queries[start : start + MAX_QUERIES_PER_BATCH]
            results.extend(self._query_batch_chunk(chunk))
        return results

    def _query_batch_chunk(self, chunk: list[dict]) -> list[dict]:
        collected: list[dict] = []
        token: str | None = None
        for _ in range(MAX_PAGES_PER_BATCH):
            body: dict = {"queries": chunk}
            if token:
                body["page_token"] = token
            payload = self._request("POST", "/v1/querybatch", json=body)
            page = payload.get("results")
            if not isinstance(page, list):
                raise OsvError("OSV querybatch response had no 'results' list")
            collected.extend(page)
            token = payload.get("next_page_token")
            if not token:
                break
        return collected

    def get_vulnerability(self, osv_id: str) -> dict:
        """Fetch the full OSV record for one id."""
        if not isinstance(osv_id, str) or not osv_id.strip():
            raise OsvError("cannot fetch an OSV record with an empty id")
        return self._request("GET", f"/v1/vulns/{osv_id.strip()}")
