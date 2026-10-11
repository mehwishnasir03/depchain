"""Tests for EPSS/CISA-KEV enrichment.

Fully offline: every HTTP call goes through an ``httpx.MockTransport``. The
response shapes mirror real payloads captured from the live services on
2026-10-09 (EPSS ``data[].epss`` is a string; KEV entries key the CVE as
``cveID`` and the catalog carries ``catalogVersion``/``dateReleased``).
"""

import json

import httpx
import pytest

from app.pipeline import enrich
from app.pipeline.enrich import (
    EnrichmentError,
    enrich_all,
    load_epss,
    load_kev,
)


class FakeServices:
    """A tiny stand-in for api.first.org and the CISA KEV feed."""

    def __init__(
        self,
        *,
        epss=None,
        kev_cves=(),
        kev_version="2026.10.08",
        epss_status=200,
        kev_status=200,
    ):
        self.epss = epss or {}  # cve -> score string
        self.kev_cves = list(kev_cves)
        self.kev_version = kev_version
        self.epss_status = epss_status
        self.kev_status = kev_status
        self.calls = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.calls.append(request)
        url = str(request.url)
        if url.startswith(enrich.EPSS_URL):
            if self.epss_status != 200:
                return httpx.Response(self.epss_status, text="boom")
            requested = request.url.params.get("cve", "").split(",")
            data = [
                {
                    "cve": cve,
                    "epss": self.epss[cve],
                    "percentile": "0.99",
                    "date": "2026-10-09",
                }
                for cve in requested
                if cve in self.epss
            ]
            return httpx.Response(200, json={"status": "OK", "data": data})
        if url.startswith(enrich.KEV_URL):
            if self.kev_status != 200:
                return httpx.Response(self.kev_status, text="boom")
            return httpx.Response(
                200,
                json={
                    "title": "CISA Catalog",
                    "catalogVersion": self.kev_version,
                    "dateReleased": "2026-10-08T20:09:18.9833Z",
                    "count": len(self.kev_cves),
                    "vulnerabilities": [{"cveID": c} for c in self.kev_cves],
                },
            )
        raise AssertionError(f"unexpected URL {url}")

    def transport(self):
        return httpx.MockTransport(self.handler)


# --- EPSS -----------------------------------------------------------------


def test_load_epss_parses_string_scores():
    fake = FakeServices(epss={"CVE-2021-44228": "0.999990000"})
    scores = load_epss(["CVE-2021-44228"], transport=fake.transport())
    assert scores == {"CVE-2021-44228": pytest.approx(0.99999)}


def test_load_epss_omits_unknown_cves():
    fake = FakeServices(epss={})
    scores = load_epss(["CVE-2021-44228"], transport=fake.transport())
    assert scores == {}


def test_load_epss_batches_at_100():
    cves = [f"CVE-2021-{i:04d}" for i in range(250)]
    fake = FakeServices(epss={c: "0.5" for c in cves})
    scores = load_epss(cves, transport=fake.transport())
    assert len(scores) == 250
    epss_calls = [c for c in fake.calls if str(c.url).startswith(enrich.EPSS_URL)]
    assert len(epss_calls) == 3  # 100 + 100 + 50


def test_load_epss_raises_on_http_error():
    fake = FakeServices(epss_status=400)
    with pytest.raises(EnrichmentError):
        load_epss(["CVE-2021-44228"], transport=fake.transport())


def test_load_epss_retries_then_succeeds(monkeypatch):
    calls = {"n": 0}

    def handler(request):
        calls["n"] += 1
        if calls["n"] == 1:
            return httpx.Response(500, text="transient")
        return httpx.Response(
            200,
            json={"data": [{"cve": "CVE-2021-44228", "epss": "0.1"}]},
        )

    scores = load_epss(
        ["CVE-2021-44228"],
        transport=httpx.MockTransport(handler),
        sleep=lambda _: None,
    )
    assert scores == {"CVE-2021-44228": pytest.approx(0.1)}
    assert calls["n"] == 2


# --- KEV ------------------------------------------------------------------


def test_load_kev_returns_cve_set_and_provenance():
    fake = FakeServices(kev_cves=["CVE-2015-5477", "CVE-2021-44228"])
    cves, provenance = load_kev(transport=fake.transport())
    assert cves == frozenset({"CVE-2015-5477", "CVE-2021-44228"})
    assert provenance["kev_catalog_version"] == "2026.10.08"
    assert provenance["kev_count"] == 2
    assert provenance["kev_source_url"].endswith("known_exploited_vulnerabilities.json")


def test_load_kev_rejects_a_missing_vulnerabilities_list():
    transport = httpx.MockTransport(
        lambda request: httpx.Response(200, json={"count": 0})
    )
    with pytest.raises(EnrichmentError):
        load_kev(transport=transport)


# --- enrich_all graceful degradation --------------------------------------


def test_enrich_all_populates_both_sources():
    fake = FakeServices(
        epss={"CVE-2021-44228": "0.97"}, kev_cves=["CVE-2021-44228"]
    )
    result = enrich_all(["CVE-2021-44228"], transport=fake.transport())
    assert result.epss["CVE-2021-44228"] == pytest.approx(0.97)
    assert "CVE-2021-44228" in result.kev
    assert result.provenance["epss_available"] is True
    assert result.provenance["kev_available"] is True
    assert result.warnings == []


def test_enrich_all_survives_epss_outage():
    fake = FakeServices(epss_status=503, kev_cves=["CVE-2021-44228"])
    result = enrich_all(["CVE-2021-44228"], transport=fake.transport())
    assert result.epss == {}
    assert result.provenance["epss_available"] is False
    assert result.provenance["kev_available"] is True
    assert any("EPSS" in w for w in result.warnings)


def test_enrich_all_survives_kev_outage():
    fake = FakeServices(epss={"CVE-2021-44228": "0.5"}, kev_status=500)
    result = enrich_all(["CVE-2021-44228"], transport=fake.transport())
    assert result.provenance["kev_available"] is False
    assert result.provenance["epss_available"] is True
    assert any("KEV" in w for w in result.warnings)


def test_enrich_all_with_no_cves_makes_no_requests():
    fake = FakeServices()
    result = enrich_all([], transport=fake.transport())
    assert fake.calls == []
    assert result.epss == {}
    assert result.kev == frozenset()
    assert result.warnings == []
