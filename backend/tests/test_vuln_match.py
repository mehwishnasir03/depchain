"""Tests for the OSV vulnerability-matching pipeline.

Fully offline: OSV, EPSS and the CISA KEV feed are all served by one
``httpx.MockTransport``. Response shapes mirror the real services (captured
2026-10-09): querybatch returns ``{"results": [...]}`` with one entry per query
and an unknown package comes back as ``{}``; OSV records carry ``aliases``,
``severity`` vectors and possibly ``withdrawn``; EPSS returns string scores; KEV
keys CVEs as ``cveID``.
"""

import itertools
import json

import httpx
import pytest

from app.db.models import (
    Client,
    Dependency,
    DependencyVersion,
    Finding,
    Release,
    ReleaseDependency,
    Scan,
    Vulnerability,
)
from app.db.session import SessionLocal
from app.pipeline import enrich, osv_client, vuln_match
from app.pipeline.vuln_match import VulnMatchResult

# --- database fixtures ----------------------------------------------------

_tag_counter = itertools.count(1)


@pytest.fixture()
def make_scan():
    """Factory: create a succeeded scan with the given dependencies."""
    created: list[int] = []
    releases: list[int] = []
    db = SessionLocal()
    try:
        def _factory(dependencies, *, sbom=True, fetch_status="succeeded"):
            client = db.query(Client).filter(Client.slug == "geth").one()
            release = Release(
                client_id=client.id,
                version_tag=f"v9.9.9-vulntest-{next(_tag_counter)}",
                commit_sha="b" * 40,
            )
            db.add(release)
            db.commit()
            db.refresh(release)
            releases.append(release.id)

            config = {"fetch": {"output_volume": "depchain-scan-test"}}
            if sbom:
                config["sbom"] = {"status": "succeeded"}
            scan = Scan(
                release_id=release.id, status=fetch_status, config_json=config
            )
            db.add(scan)
            db.commit()
            db.refresh(scan)

            for ecosystem, name, version in dependencies:
                _add_dependency(db, scan.id, ecosystem, name, version)
            created.append(scan.id)
            return scan.id

        yield _factory
    finally:
        db.close()
        _cleanup(created, releases)


def _add_dependency(db, scan_id, ecosystem, name, version, *, is_direct=True, depth=1):
    dependency = (
        db.query(Dependency)
        .filter_by(ecosystem=ecosystem, package_name=name)
        .one_or_none()
    )
    if dependency is None:
        dependency = Dependency(ecosystem=ecosystem, package_name=name)
        db.add(dependency)
        db.flush()
    dep_version = (
        db.query(DependencyVersion)
        .filter_by(dependency_id=dependency.id, version=version)
        .one_or_none()
    )
    if dep_version is None:
        dep_version = DependencyVersion(dependency_id=dependency.id, version=version)
        db.add(dep_version)
        db.flush()
    db.add(
        ReleaseDependency(
            scan_id=scan_id,
            dependency_version_id=dep_version.id,
            is_direct=is_direct,
            depth=depth,
        )
    )
    db.commit()
    return dep_version.id


def _cleanup(scan_ids, release_ids=()):
    db = SessionLocal()
    try:
        for scan_id in scan_ids:
            db.query(Finding).filter(Finding.scan_id == scan_id).delete()
            db.query(ReleaseDependency).filter(
                ReleaseDependency.scan_id == scan_id
            ).delete()
            db.query(Scan).filter(Scan.id == scan_id).delete()
        for release_id in release_ids:
            db.query(Release).filter(Release.id == release_id).delete()
        # Shared tables are emptied wholesale; each suite owns its own rows.
        db.query(Vulnerability).delete()
        db.query(DependencyVersion).delete()
        db.query(Dependency).delete()
        db.commit()
    finally:
        db.close()


# --- fake services --------------------------------------------------------


def _record(
    osv_id,
    *,
    aliases=(),
    summary="a vulnerability",
    severity=None,
    published="2023-06-01T00:00:00Z",
    withdrawn=None,
    database_specific=None,
):
    record = {
        "id": osv_id,
        "aliases": list(aliases),
        "summary": summary,
        "published": published,
        "severity": severity
        if severity is not None
        else [
            {
                "type": "CVSS_V3",
                "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            }
        ],
    }
    if withdrawn is not None:
        record["withdrawn"] = withdrawn
    if database_specific is not None:
        record["database_specific"] = database_specific
    return record


_DEFAULT_SEVERITY = [
    {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}
]


class FakeServices:
    """Serves OSV, EPSS and KEV from one httpx.MockTransport."""

    def __init__(
        self,
        *,
        vulns_by_package=None,
        records=None,
        epss=None,
        kev_cves=(),
        query_responses=None,
        epss_status=200,
        kev_status=200,
        record_status=200,
    ):
        # (ecosystem, name, version) -> [osv_id]
        self.vulns_by_package = vulns_by_package or {}
        self.records = records or {}
        self.epss = epss or {}
        self.kev_cves = list(kev_cves)
        self.epss_status = epss_status
        self.kev_status = kev_status
        self.record_status = record_status
        self.calls = []
        self.query_calls = 0
        self._scripted = list(query_responses) if query_responses else None

    def _next_scripted(self):
        item = self._scripted[min(self.query_calls, len(self._scripted) - 1)]
        self.query_calls += 1
        if isinstance(item, httpx.Response):
            return item
        return httpx.Response(200, json=item)

    def _results(self, queries):
        results = []
        for query in queries:
            key = (
                query["package"]["ecosystem"],
                query["package"]["name"],
                query["version"],
            )
            ids = self.vulns_by_package.get(key, [])
            if ids:
                results.append(
                    {"vulns": [{"id": i, "modified": "2026-01-01"} for i in ids]}
                )
            else:
                results.append({})
        return results

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.calls.append(request)
        url = str(request.url)

        if url.startswith(osv_client.OSV_API_BASE + "/v1/querybatch"):
            if self._scripted is not None:
                return self._next_scripted()
            body = json.loads(request.content) if request.content else {}
            return httpx.Response(
                200, json={"results": self._results(body.get("queries", []))}
            )

        if url.startswith(osv_client.OSV_API_BASE + "/v1/vulns/"):
            osv_id = url.rsplit("/", 1)[-1]
            record = self.records.get(osv_id)
            if record is None:
                return httpx.Response(self.record_status, text="not found")
            return httpx.Response(200, json=record)

        if url.startswith(enrich.EPSS_URL):
            if self.epss_status != 200:
                return httpx.Response(self.epss_status, text="boom")
            requested = request.url.params.get("cve", "").split(",")
            data = [
                {"cve": cve, "epss": self.epss[cve], "percentile": "0.99",
                 "date": "2026-10-09"}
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
                    "catalogVersion": "2026.10.08",
                    "dateReleased": "2026-10-08T20:09:18.9833Z",
                    "count": len(self.kev_cves),
                    "vulnerabilities": [{"cveID": c} for c in self.kev_cves],
                },
            )

        raise AssertionError(f"unexpected URL {url}")

    def transport(self):
        return httpx.MockTransport(self.handler)


# --- run helpers ----------------------------------------------------------


def _run(scan_id, fake, **kwargs):
    db = SessionLocal()
    try:
        scan = db.get(Scan, scan_id)
        return vuln_match.match_vulnerabilities(
            db, scan, transport=fake.transport(), sleep=lambda _: None, **kwargs
        )
    finally:
        db.close()


def _state(scan_id):
    db = SessionLocal()
    try:
        return vuln_match.vuln_state(db.get(Scan, scan_id))
    finally:
        db.close()


def _findings(scan_id):
    db = SessionLocal()
    try:
        rows = (
            db.query(Vulnerability.osv_id, Dependency.package_name)
            .join(Finding, Finding.vulnerability_id == Vulnerability.id)
            .join(
                DependencyVersion,
                DependencyVersion.id == Finding.dependency_version_id,
            )
            .join(Dependency, Dependency.id == DependencyVersion.dependency_id)
            .filter(Finding.scan_id == scan_id)
            .all()
        )
        return sorted(rows)
    finally:
        db.close()


def _vuln_row(osv_id):
    db = SessionLocal()
    try:
        return (
            db.query(Vulnerability)
            .filter(Vulnerability.osv_id == osv_id)
            .one_or_none()
        )
    finally:
        db.close()


# --- basic matching -------------------------------------------------------


def test_no_vulnerabilities_is_a_valid_zero_result(make_scan):
    scan_id = make_scan([("golang", "example.com/clean", "v1.0.0")])
    fake = FakeServices(vulns_by_package={})

    result = _run(scan_id, fake)

    assert isinstance(result, VulnMatchResult)
    assert result.findings_total == 0
    assert result.vulnerabilities_stored == 0
    assert _findings(scan_id) == []
    assert _state(scan_id)["status"] == "succeeded"
    assert _state(scan_id)["warnings"] == []


def test_multiple_vulnerabilities_on_one_package(make_scan):
    scan_id = make_scan([("golang", "golang.org/x/crypto", "v0.0.0-2022")])
    fake = FakeServices(
        vulns_by_package={("Go", "golang.org/x/crypto", "v0.0.0-2022"):
                          ["GHSA-aaaa-bbbb-cccc", "GO-2022-0001"]},
        records={
            "GHSA-aaaa-bbbb-cccc": _record("GHSA-aaaa-bbbb-cccc"),
            "GO-2022-0001": _record("GO-2022-0001", aliases=["CVE-2022-9999"]),
        },
    )

    result = _run(scan_id, fake)

    assert result.findings_total == 2
    assert result.vulnerabilities_stored == 2
    assert _findings(scan_id) == [
        ("GHSA-aaaa-bbbb-cccc", "golang.org/x/crypto"),
        ("GO-2022-0001", "golang.org/x/crypto"),
    ]


def test_unknown_package_is_skipped_without_error(make_scan):
    scan_id = make_scan([("golang", "example.com/unknown", "v1.0.0")])
    fake = FakeServices(vulns_by_package={})

    result = _run(scan_id, fake)

    assert result.findings_total == 0
    assert result.vulnerabilities_matched == 0
    assert _state(scan_id)["status"] == "succeeded"


def test_withdrawn_record_is_skipped_and_counted(make_scan):
    scan_id = make_scan([("golang", "example.com/old", "v1.0.0")])
    fake = FakeServices(
        vulns_by_package={("Go", "example.com/old", "v1.0.0"): ["GO-2099-9999"]},
        records={"GO-2099-9999": _record("GO-2099-9999", withdrawn="2026-02-02T00:00:00Z")},
    )

    result = _run(scan_id, fake)

    assert result.vulnerabilities_matched == 1
    assert result.vulnerabilities_withdrawn == 1
    assert result.vulnerabilities_stored == 0
    assert result.findings_total == 0
    assert _findings(scan_id) == []
    assert _vuln_row("GO-2099-9999") is None


def test_findings_are_attached_to_the_correct_dependency(make_scan):
    """Regression: results must stay aligned with the query that produced them.

    Two packages, each with a different vulnerability. If the result list were
    ever zipped against the wrong query (an off-by-one or reordering bug), the
    findings would be attached to the wrong dependency and this fails.
    """
    scan_id = make_scan(
        [
            ("golang", "example.com/alpha", "v1.0.0"),
            ("golang", "example.com/beta", "v2.0.0"),
        ]
    )
    fake = FakeServices(
        vulns_by_package={
            ("Go", "example.com/alpha", "v1.0.0"): ["GO-2020-0001"],
            ("Go", "example.com/beta", "v2.0.0"): ["GO-2020-0002"],
        },
        records={
            "GO-2020-0001": _record("GO-2020-0001"),
            "GO-2020-0002": _record("GO-2020-0002"),
        },
    )

    _run(scan_id, fake)

    assert _findings(scan_id) == [
        ("GO-2020-0001", "example.com/alpha"),
        ("GO-2020-0002", "example.com/beta"),
    ]


def test_same_vulnerability_on_two_packages_is_one_row_two_findings(make_scan):
    scan_id = make_scan(
        [
            ("golang", "example.com/one", "v1.0.0"),
            ("golang", "example.com/two", "v1.0.0"),
        ]
    )
    fake = FakeServices(
        vulns_by_package={
            ("Go", "example.com/one", "v1.0.0"): ["GO-2021-0001"],
            ("Go", "example.com/two", "v1.0.0"): ["GO-2021-0001"],
        },
        records={"GO-2021-0001": _record("GO-2021-0001")},
    )

    result = _run(scan_id, fake)

    assert result.vulnerabilities_stored == 1
    assert result.findings_total == 2
    db = SessionLocal()
    try:
        assert db.query(Vulnerability).filter_by(osv_id="GO-2021-0001").count() == 1
    finally:
        db.close()


def test_unmapped_ecosystem_is_skipped(make_scan):
    scan_id = make_scan(
        [
            ("golang", "example.com/known", "v1.0.0"),
            ("unknown-ecosystem", "example.com/mystery", "9.9.9"),
        ]
    )
    fake = FakeServices(vulns_by_package={})

    result = _run(scan_id, fake)

    assert result.packages_total == 2
    assert result.packages_unmapped == 1
    assert result.packages_queried == 1
    assert _state(scan_id)["status"] == "succeeded"


def test_missing_full_record_is_a_warning_not_a_failure(make_scan):
    scan_id = make_scan([("golang", "example.com/racy", "v1.0.0")])
    fake = FakeServices(
        vulns_by_package={("Go", "example.com/racy", "v1.0.0"): ["GO-2026-4040"]},
        records={},  # querybatch listed it, but the full record 404s
    )

    result = _run(scan_id, fake)

    assert result.findings_total == 0
    assert any("GO-2026-4040" in w for w in result.warnings)
    assert _state(scan_id)["status"] == "succeeded"


# --- CVE extraction and scoring ------------------------------------------


def test_cve_id_extracted_from_aliases(make_scan):
    scan_id = make_scan([("golang", "example.com/cve", "v1.0.0")])
    fake = FakeServices(
        vulns_by_package={("Go", "example.com/cve", "v1.0.0"): ["GHSA-xxxx-yyyy-zzzz"]},
        records={
            "GHSA-xxxx-yyyy-zzzz": _record(
                "GHSA-xxxx-yyyy-zzzz",
                aliases=["GO-2024-0001", "CVE-2024-12345"],
            )
        },
    )

    _run(scan_id, fake)

    vuln = _vuln_row("GHSA-xxxx-yyyy-zzzz")
    assert vuln.cve_id == "CVE-2024-12345"
    assert vuln.cvss_score == pytest.approx(9.8)


def test_cve_id_is_null_when_only_ghsa(make_scan):
    scan_id = make_scan([("golang", "example.com/nocve", "v1.0.0")])
    fake = FakeServices(
        vulns_by_package={("Go", "example.com/nocve", "v1.0.0"): ["GHSA-only"]},
        records={"GHSA-only": _record("GHSA-only", aliases=["GO-2024-0001"])},
    )

    _run(scan_id, fake)

    assert _vuln_row("GHSA-only").cve_id is None


def test_cve_id_uses_the_osv_id_when_it_is_a_cve(make_scan):
    scan_id = make_scan([("golang", "example.com/direct", "v1.0.0")])
    fake = FakeServices(
        vulns_by_package={("Go", "example.com/direct", "v1.0.0"): ["CVE-2020-0001"]},
        records={"CVE-2020-0001": _record("CVE-2020-0001", aliases=[])},
    )

    _run(scan_id, fake)

    assert _vuln_row("CVE-2020-0001").cve_id == "CVE-2020-0001"


# --- enrichment -----------------------------------------------------------


def test_epss_and_kev_are_persisted(make_scan):
    scan_id = make_scan([("golang", "example.com/enrich", "v1.0.0")])
    fake = FakeServices(
        vulns_by_package={("Go", "example.com/enrich", "v1.0.0"): ["GO-2021-0001"]},
        records={"GO-2021-0001": _record("GO-2021-0001", aliases=["CVE-2021-44228"])},
        epss={"CVE-2021-44228": "0.970000000"},
        kev_cves=["CVE-2021-44228"],
    )

    _run(scan_id, fake)

    vuln = _vuln_row("GO-2021-0001")
    assert vuln.epss_score == pytest.approx(0.97)
    assert vuln.is_kev is True
    state = _state(scan_id)
    assert state["findings_kev"] == 1
    assert state["provenance"]["kev_catalog_version"] == "2026.10.08"


def test_epss_outage_keeps_findings_and_warns(make_scan):
    scan_id = make_scan([("golang", "example.com/epssdown", "v1.0.0")])
    fake = FakeServices(
        vulns_by_package={("Go", "example.com/epssdown", "v1.0.0"): ["GO-2021-0001"]},
        records={"GO-2021-0001": _record("GO-2021-0001", aliases=["CVE-2021-44228"])},
        epss_status=503,
        kev_cves=["CVE-2021-44228"],
    )

    result = _run(scan_id, fake)

    assert result.findings_total == 1
    vuln = _vuln_row("GO-2021-0001")
    assert vuln.epss_score is None
    assert vuln.is_kev is True
    assert any("EPSS" in w for w in result.warnings)


def test_kev_outage_keeps_findings_and_warns(make_scan):
    scan_id = make_scan([("golang", "example.com/kevdown", "v1.0.0")])
    fake = FakeServices(
        vulns_by_package={("Go", "example.com/kevdown", "v1.0.0"): ["GO-2021-0001"]},
        records={"GO-2021-0001": _record("GO-2021-0001", aliases=["CVE-2021-44228"])},
        epss={"CVE-2021-44228": "0.5"},
        kev_status=500,
    )

    result = _run(scan_id, fake)

    assert result.findings_total == 1
    vuln = _vuln_row("GO-2021-0001")
    assert vuln.epss_score == pytest.approx(0.5)
    assert vuln.is_kev is False
    assert any("KEV" in w for w in result.warnings)


# --- idempotency and change over time -------------------------------------


def test_re_run_is_idempotent(make_scan):
    scan_id = make_scan([("golang", "example.com/stable", "v1.0.0")])
    fake = FakeServices(
        vulns_by_package={("Go", "example.com/stable", "v1.0.0"): ["GO-2021-0001"]},
        records={"GO-2021-0001": _record("GO-2021-0001")},
    )

    first = _run(scan_id, fake)
    second = _run(scan_id, fake)

    assert first.findings_total == 1
    assert second.findings_total == 1
    assert second.findings_added == 0
    assert second.findings_removed == 0
    assert _findings(scan_id) == [("GO-2021-0001", "example.com/stable")]


def test_new_vulnerability_appears_on_re_run(make_scan):
    """A CVE published after the first pass must show up when re-run."""
    scan_id = make_scan([("golang", "example.com/changing", "v1.0.0")])
    empty = FakeServices(vulns_by_package={})
    populated = FakeServices(
        vulns_by_package={("Go", "example.com/changing", "v1.0.0"): ["GO-2026-5000"]},
        records={"GO-2026-5000": _record("GO-2026-5000")},
    )

    first = _run(scan_id, empty)
    second = _run(scan_id, populated)

    assert first.findings_total == 0
    assert second.findings_added == 1
    assert second.findings_total == 1
    assert _findings(scan_id) == [("GO-2026-5000", "example.com/changing")]


def test_no_longer_reported_vulnerability_is_removed_on_re_run(make_scan):
    scan_id = make_scan([("golang", "example.com/withdrawn", "v1.0.0")])
    populated = FakeServices(
        vulns_by_package={("Go", "example.com/withdrawn", "v1.0.0"): ["GO-2021-0001"]},
        records={"GO-2021-0001": _record("GO-2021-0001")},
    )
    empty = FakeServices(vulns_by_package={})

    _run(scan_id, populated)
    second = _run(scan_id, empty)

    assert second.findings_removed == 1
    assert second.findings_total == 0
    assert _findings(scan_id) == []


def test_re_run_removes_scored_findings_and_marks_risk_stale(make_scan):
    """Regression: a re-run after the risk step used to fail on the risk_scores FK."""
    from app.db.models import Evidence, Finding, RiskScore

    scan_id = make_scan([("golang", "example.com/scored", "v1.0.0")])
    populated = FakeServices(
        vulns_by_package={("Go", "example.com/scored", "v1.0.0"): ["GO-2021-0001"]},
        records={"GO-2021-0001": _record("GO-2021-0001")},
    )
    _run(scan_id, populated)
    db = SessionLocal()
    try:
        scan = db.get(Scan, scan_id)
        scan.config_json = {**scan.config_json,
                            "vuln": {**scan.config_json["vuln"], "failure_reason": "old failure"}}
        db.commit()
        finding = db.query(Finding).filter(Finding.scan_id == scan_id).one()
        score = RiskScore(finding_id=finding.id, base_severity_component=0.5,
                          exploitability_component=0.0, role_multiplier=1.0,
                          exposure_multiplier=1.0, final_score=5.0)
        db.add(score)
        db.flush()
        db.add(Evidence(risk_score_id=score.id, evidence_type="breakdown", content={}))
        scan = db.get(Scan, scan_id)
        scan.config_json = {**scan.config_json, "risk": {"status": "succeeded"}}
        db.commit()
        finding_id = finding.id
    finally:
        db.close()

    second = _run(scan_id, FakeServices(vulns_by_package={}))

    assert _state(scan_id)["status"] == "succeeded"
    assert "failure_reason" not in _state(scan_id)
    assert second.findings_removed == 1
    db = SessionLocal()
    try:
        assert db.query(RiskScore).filter(RiskScore.finding_id == finding_id).count() == 0
        risk = db.get(Scan, scan_id).config_json["risk"]
        assert risk["status"] == "stale" and "run the risk step again" in risk["stale_reason"]
    finally:
        db.close()


# --- failure handling -----------------------------------------------------


def test_osv_failure_marks_the_scan_failed_not_running(make_scan):
    scan_id = make_scan([("golang", "example.com/broken", "v1.0.0")])
    fake = FakeServices(
        query_responses=[httpx.Response(500, text="server error")],
    )

    result = _run(scan_id, fake)

    assert result is None
    state = _state(scan_id)
    assert state["status"] == "failed"
    assert "OSV query failed" in state["failure_reason"]
    assert _findings(scan_id) == []


def test_scan_without_a_successful_sbom_is_rejected(make_scan):
    scan_id = make_scan(
        [("golang", "example.com/nosbom", "v1.0.0")], sbom=False
    )
    fake = FakeServices(vulns_by_package={})

    result = _run(scan_id, fake)

    assert result is None
    assert _state(scan_id)["status"] == "failed"
    assert "SBOM" in _state(scan_id)["failure_reason"]


def test_scan_columns_are_recorded(make_scan):
    scan_id = make_scan([("golang", "example.com/cols", "v1.0.0")])
    fake = FakeServices(vulns_by_package={})

    _run(scan_id, fake)

    db = SessionLocal()
    try:
        scan = db.get(Scan, scan_id)
        assert scan.osv_scanner_version == "osv-api"
        assert scan.osv_db_snapshot_at is not None
    finally:
        db.close()


# --- transport behaviour --------------------------------------------------


def test_querybatch_pagination_token_is_followed(make_scan):
    scan_id = make_scan(
        [
            ("golang", "example.com/p1", "v1.0.0"),
            ("golang", "example.com/p2", "v1.0.0"),
        ]
    )
    first_page = {
        "results": [{"vulns": [{"id": "GO-2020-0001"}]}],
        "next_page_token": "page-2",
    }
    second_page = {"results": [{"vulns": [{"id": "GO-2020-0002"}]}]}
    fake = FakeServices(
        query_responses=[first_page, second_page],
        records={
            "GO-2020-0001": _record("GO-2020-0001"),
            "GO-2020-0002": _record("GO-2020-0002"),
        },
    )

    result = _run(scan_id, fake)

    assert result.findings_total == 2
    assert fake.query_calls == 2
    assert _findings(scan_id) == [
        ("GO-2020-0001", "example.com/p1"),
        ("GO-2020-0002", "example.com/p2"),
    ]


def test_osv_retries_on_rate_limit_then_succeeds(make_scan):
    scan_id = make_scan([("golang", "example.com/retry", "v1.0.0")])
    fake = FakeServices(
        query_responses=[
            httpx.Response(429, headers={"Retry-After": "0"}),
            {"results": [{"vulns": [{"id": "GO-2021-0001"}]}]},
        ],
        records={"GO-2021-0001": _record("GO-2021-0001")},
    )

    result = _run(scan_id, fake)

    assert result.findings_total == 1
    assert fake.query_calls == 2


# --- severity: label vs score, and alias fallback -------------------------


def _depchain(osv_id):
    row = _vuln_row(osv_id)
    assert row is not None, f"{osv_id} was not stored"
    return vuln_match.depchain_metadata(row.source_json)


def test_severity_label_is_normalized_but_never_turned_into_a_score(make_scan):
    """Live, a majority of findings had no score at all. The plain-text label
    ("MODERATE" on GHSA) is a separate signal: it must be recorded canonically
    and must never be fabricated into a number."""
    scan_id = make_scan([("golang", "example.com/labelled", "v1.0.0")])
    fake = FakeServices(
        vulns_by_package={("Go", "example.com/labelled", "v1.0.0"): ["GHSA-labelled"]},
        records={
            "GHSA-labelled": _record(
                "GHSA-labelled",
                severity=[],
                aliases=[],
                database_specific={"severity": "MODERATE"},
            )
        },
    )

    result = _run(scan_id, fake)

    info = _depchain("GHSA-labelled")
    assert info["severity_label"] == "MEDIUM"
    assert info["severity_label_source"] == "record"
    assert info["cvss_score"] is None
    assert info["cvss_score_source"] is None
    assert result.findings_scored == 0
    assert result.findings_label_only == 1
    assert result.findings_no_severity == 0


def test_score_and_label_are_taken_from_an_alias_when_the_record_has_none(make_scan):
    """A GO record often has no vector of its own; its CVE sibling does. Both
    the score and the label are resolved from the alias, and the source of each
    is recorded so the value can be audited."""
    scan_id = make_scan([("golang", "example.com/aliased", "v1.0.0")])
    fake = FakeServices(
        vulns_by_package={("Go", "example.com/aliased", "v1.0.0"): ["GO-2026-6163"]},
        records={
            "GO-2026-6163": _record(
                "GO-2026-6163", severity=[], aliases=["CVE-2026-54909"]
            ),
            "CVE-2026-54909": _record(
                "CVE-2026-54909",
                aliases=["GO-2026-6163"],
                database_specific={"severity": "HIGH"},
            ),
        },
    )

    result = _run(scan_id, fake)

    info = _depchain("GO-2026-6163")
    assert info["cvss_score"] == pytest.approx(9.8)
    assert info["cvss_score_source"] == "alias:CVE-2026-54909"
    assert info["severity_label"] == "HIGH"
    assert info["severity_label_source"] == "alias:CVE-2026-54909"
    assert info["cvss_v3_vector"].startswith("CVSS:3.1/")
    assert result.alias_fetches == 1
    assert result.findings_scored == 1


def test_a_v4_vector_is_kept_but_deliberately_not_scored(make_scan):
    """v4 uses a different scoring model. Its vector is preserved, but no number
    is invented for it."""
    v4 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
    scan_id = make_scan([("golang", "example.com/v4", "v1.0.0")])
    fake = FakeServices(
        vulns_by_package={("Go", "example.com/v4", "v1.0.0"): ["GHSA-v4"]},
        records={
            "GHSA-v4": _record(
                "GHSA-v4",
                severity=[{"type": "CVSS_V4", "score": v4}],
                aliases=[],
            )
        },
    )

    _run(scan_id, fake)

    info = _depchain("GHSA-v4")
    assert info["cvss_score"] is None
    assert info["cvss_v3_vector"] is None
    assert info["cvss_v4_vector"] == v4


def test_alias_lookups_are_capped_and_the_cap_is_reported(make_scan, monkeypatch):
    """A pathological advisory must not turn one scan into thousands of OSV
    requests, and hitting the cap has to be visible rather than silent."""
    monkeypatch.setattr(vuln_match, "MAX_ALIAS_FETCHES_PER_RUN", 1)
    scan_id = make_scan([("golang", "example.com/capped", "v1.0.0")])
    fake = FakeServices(
        vulns_by_package={
            ("Go", "example.com/capped", "v1.0.0"): ["GHSA-a", "GHSA-b"]
        },
        records={
            "GHSA-a": _record("GHSA-a", severity=[], aliases=["CVE-2020-000a"]),
            "GHSA-b": _record("GHSA-b", severity=[], aliases=["CVE-2020-000b"]),
            "CVE-2020-000a": _record("CVE-2020-000a"),
            "CVE-2020-000b": _record("CVE-2020-000b"),
        },
    )

    result = _run(scan_id, fake)

    assert result.alias_fetches == 1
    assert result.alias_fetch_cap_hit is True
    assert any("alias resolution stopped" in w for w in result.warnings)
    # The one alias served was still used.
    assert _depchain("GHSA-a")["cvss_score"] is not None


# --- advisory identity and deduplication ----------------------------------


def test_advisory_key_prefers_the_cve():
    assert vuln_match.advisory_key("CVE-2026-54909", "GHSA-34rh-wp3j-6cxc") == (
        "CVE-2026-54909"
    )
    # Without a CVE the OSV id is the identity, so GO-only records still count.
    assert vuln_match.advisory_key(None, "GO-2026-6163") == "GO-2026-6163"


def test_one_cve_reported_twice_is_two_findings_one_advisory(make_scan):
    """The exact shape that inflated the live count: one CVE published as both a
    GHSA- and a GO- record on the same dependency version."""
    scan_id = make_scan([("golang", "example.com/dup", "v1.0.0")])
    fake = FakeServices(
        vulns_by_package={
            ("Go", "example.com/dup", "v1.0.0"): ["GHSA-34rh-wp3j-6cxc", "GO-2026-6163"]
        },
        records={
            "GHSA-34rh-wp3j-6cxc": _record(
                "GHSA-34rh-wp3j-6cxc", aliases=["CVE-2026-54909"]
            ),
            "GO-2026-6163": _record(
                "GO-2026-6163", severity=[], aliases=["CVE-2026-54909"]
            ),
        },
    )

    result = _run(scan_id, fake)

    assert result.findings_total == 2
    assert result.findings_with_cve == 2
    assert result.distinct_advisories == 1
    assert _state(scan_id)["distinct_advisories"] == 1


def test_depchain_metadata_is_rebuilt_not_nested_on_re_run(make_scan):
    """``_depchain`` is overwritten each run, so re-runs never accumulate a
    nested copy or stale provenance, and the raw OSV fields stay at top level."""
    scan_id = make_scan([("golang", "example.com/rebuild", "v1.0.0")])
    fake = FakeServices(
        vulns_by_package={("Go", "example.com/rerun", "v1.0.0"): ["GO-2021-0001"]},
        records={"GO-2021-0001": _record("GO-2021-0001")},
    )
    scan_id = make_scan([("golang", "example.com/rerun", "v1.0.0")])

    _run(scan_id, fake)
    _run(scan_id, fake)

    row = _vuln_row("GO-2021-0001")
    assert row.source_json["id"] == "GO-2021-0001"  # raw OSV fields untouched
    info = row.source_json["_depchain"]
    assert "_depchain" not in info  # never nested
    assert info["cvss_score"] == pytest.approx(9.8)


# --- findings API: new fields and dedupe ----------------------------------


def test_findings_api_reports_advisory_identity_and_dedupes(make_scan, client):
    scan_id = make_scan([("golang", "example.com/api", "v1.0.0")])
    fake = FakeServices(
        vulns_by_package={
            ("Go", "example.com/api", "v1.0.0"): ["GHSA-34rh-wp3j-6cxc", "GO-2026-6163"]
        },
        records={
            "GHSA-34rh-wp3j-6cxc": _record(
                "GHSA-34rh-wp3j-6cxc", aliases=["CVE-2026-54909"]
            ),
            # The GO record has no score, so dedupe must keep the GHSA entry.
            "GO-2026-6163": _record(
                "GO-2026-6163", severity=[], aliases=["CVE-2026-54909"]
            ),
        },
    )
    _run(scan_id, fake)

    raw = client.get(f"/scans/{scan_id}/findings").json()
    assert raw["total"] == 2
    assert raw["distinct_advisories"] == 1
    assert raw["kev_count"] == 0
    keys = {entry["advisory_key"] for entry in raw["entries"]}
    assert keys == {"CVE-2026-54909"}
    scored = [e for e in raw["entries"] if e["osv_id"] == "GHSA-34rh-wp3j-6cxc"][0]
    assert scored["cvss_score_source"] == "record"

    deduped = client.get(
        f"/scans/{scan_id}/findings", params={"dedupe": True}
    ).json()
    assert deduped["total"] == 2  # total still counts the real findings
    assert deduped["distinct_advisories"] == 1
    assert len(deduped["entries"]) == 1
    # The scored sibling was preferred over the unscored GO record.
    assert deduped["entries"][0]["osv_id"] == "GHSA-34rh-wp3j-6cxc"
