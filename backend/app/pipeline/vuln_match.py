"""Vulnerability matching: look up a scan's dependencies in the OSV database.

Given a scan whose SBOM step succeeded, this selects every stored
(ecosystem, package_name, version) triple, asks OSV's ``querybatch`` endpoint
which advisories affect them, fetches the full record for each distinct
advisory, and records the result in ``vulnerabilities`` (deduplicated by
``osv_id``) and ``findings`` (one row per scan + dependency version + advisory).

Unlike the fetch and SBOM phases this runs entirely in the backend process: it
only talks to trusted public HTTPS APIs and executes no untrusted code, so there
is no sandbox and the API design decision is deliberate.

Phase state lives in ``scans.config_json['vuln']`` exactly like the SBOM phase,
so no schema change is needed. ``scans.osv_scanner_version`` is set to the
marker ``"osv-api"`` and ``scans.osv_db_snapshot_at`` to the time of the query,
which is what those columns were created for.
"""

import logging
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable

from sqlalchemy.orm import Session

from app.db.models import (
    AiExplanation,
    Dependency,
    DependencyVersion,
    Evidence,
    Finding,
    ReleaseDependency,
    RiskScore,
    Scan,
    Vulnerability,
)
from app.pipeline import cvss, enrich
from app.pipeline.osv_client import OSV_API_BASE, OsvClient, OsvError, build_client

logger = logging.getLogger(__name__)

OSV_SCANNER_MARKER = "osv-api"

# Many advisories carry no scoreable CVSS v3 vector of their own. When one
# record is an alias (GHSA/CVE/GO) of another, the sibling often does. Looking
# those up costs extra OSV requests, so each run is capped and hitting the cap
# is reported rather than silently dropping coverage.
MAX_ALIAS_FETCHES_PER_RUN = 500

# purl ecosystem -> OSV ecosystem. Every string here was verified live against
# OSV's querybatch endpoint on 2026-10-09: an unknown value makes OSV return
# HTTP 400 "invalid ecosystem", which fails the whole batch, so none is guessed.
# (Notably OSV's Go ecosystem is "Go", not "Go modules".)
OSV_ECOSYSTEMS = {
    "golang": "Go",
    "github": "GitHub Actions",
    "npm": "npm",
    "pypi": "PyPI",
    "cargo": "crates.io",
    "maven": "Maven",
    "nuget": "NuGet",
    "gem": "RubyGems",
    "composer": "Packagist",
    "pub": "Pub",
    "deb": "Debian",
    "apk": "Alpine",
}

STATUS_PENDING = "pending"
STATUS_RUNNING = "running"
STATUS_SUCCEEDED = "succeeded"
STATUS_FAILED = "failed"

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)


class VulnMatchError(RuntimeError):
    """The vulnerability-matching step could not complete."""


def _now() -> datetime:
    return datetime.now(timezone.utc)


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


def _extract_cve_id(osv_id: str, aliases: Any) -> str | None:
    """The first CVE id in ``aliases``, or the OSV id itself if it is a CVE."""
    if isinstance(aliases, list):
        for alias in aliases:
            if isinstance(alias, str) and _CVE_RE.match(alias.strip()):
                return alias.strip().upper()
    if isinstance(osv_id, str) and _CVE_RE.match(osv_id.strip()):
        return osv_id.strip().upper()
    return None


def _aliases(record: dict) -> list[str]:
    raw = record.get("aliases")
    if not isinstance(raw, list):
        return []
    return [a.strip() for a in raw if isinstance(a, str) and a.strip()]


def _text_label(record: dict) -> str | None:
    """The advisory's own qualitative severity word, if it carries one."""
    database_specific = record.get("database_specific")
    if isinstance(database_specific, dict):
        return cvss.normalize_label(database_specific.get("severity"))
    return None


def advisory_key(cve_id: str | None, osv_id: str, source_json: Any = None) -> str:
    """The identity an advisory is counted under.

    Its CVE when it has one. Otherwise the smallest of its own id and its
    aliases, so that a GO-, RUSTSEC- or GHSA- record and its alias without a
    CVE (for example GO-2023-2101 and GHSA-pffg-92cg-xf5c) count as ONE
    advisory, as OSV-Scanner groups them. One record naming the other is
    enough: GHSA ids sort before GO- and RUSTSEC- ids.
    """
    if cve_id:
        return cve_id
    ids = {osv_id}
    if isinstance(source_json, dict):
        ids.update(a for a in source_json.get("aliases") or []
                   if isinstance(a, str) and a and not a.upper().startswith("CVE-"))
    return min(ids)


# RustSec marks advisories that are not vulnerabilities as "informational":
# "unmaintained" (nobody fixes the crate any more), "unsound" (safe code can
# misbehave; usually no known exploit) or "notice". OSV carries this in
# affected[].database_specific.informational. Such records have no CVSS by
# design, so they are reported apart from real vulnerabilities.
KIND_VULNERABILITY = "vulnerability"
INFORMATIONAL_KINDS = ("unmaintained", "unsound", "notice")


def advisory_kind(source_json: Any) -> str:
    """"vulnerability", or RustSec's informational kind for this record."""
    if isinstance(source_json, dict):
        for affected in source_json.get("affected") or []:
            info = ((affected or {}).get("database_specific") or {}).get("informational")
            if isinstance(info, str) and info.strip():
                kind = info.strip().lower()
                return kind if kind in INFORMATIONAL_KINDS else "notice"
    return KIND_VULNERABILITY


def advisory_categories(source_json: Any) -> list[str]:
    """RustSec categories such as "memory-corruption" or "denial-of-service"."""
    found: list[str] = []
    if isinstance(source_json, dict):
        for affected in source_json.get("affected") or []:
            for cat in ((affected or {}).get("database_specific") or {}).get("categories") or []:
                if isinstance(cat, str) and cat not in found:
                    found.append(cat)
    return found


def linked_ids(source_json: Any) -> set[str]:
    """Other ids the record names as the same or a related advisory."""
    ids: set[str] = set()
    if isinstance(source_json, dict):
        for field_name in ("aliases", "related"):
            ids.update(x for x in source_json.get(field_name) or [] if isinstance(x, str))
    return ids


def effective_kinds(records: list[tuple[Any, str, Any]]) -> dict[tuple[Any, str], str]:
    """Kind per (dependency_version_id, osv_id), shared across linked records.

    ``records`` holds (dependency_version_id, osv_id, source_json). A GHSA copy
    of a RustSec "unsound" advisory carries no informational flag itself; when
    it and the RustSec record name each other (aliases/related) for the same
    dependency version, both get the informational kind.
    """
    own = {(dv, oid): advisory_kind(src) for dv, oid, src in records}
    links = {(dv, oid): linked_ids(src) for dv, oid, src in records}
    result = dict(own)
    for (dv, oid), kind in own.items():
        if kind != KIND_VULNERABILITY:
            continue
        for (dv2, oid2), kind2 in own.items():
            if dv2 != dv or kind2 == KIND_VULNERABILITY:
                continue
            if oid2 in links[(dv, oid)] or oid in links[(dv2, oid2)]:
                result[(dv, oid)] = kind2
                break
    return result


def depchain_metadata(source_json: Any) -> dict[str, Any]:
    """Our derived severity/provenance block, or ``{}`` when absent.

    Deliberately tolerant: older rows written before ``_depchain`` existed, or a
    raw OSV document, must not break a read path.
    """
    if isinstance(source_json, dict):
        info = source_json.get("_depchain")
        if isinstance(info, dict):
            return info
    return {}


def _resolve_severity(
    osv_id: str,
    record: dict,
    lookup: "Callable[[str], dict | None]",
) -> dict[str, Any]:
    """Score and label for one record, falling back to its aliases.

    The numeric score and the qualitative label are resolved independently and
    never conflated: an alias can supply a score, a label, or both. ``_depchain``
    records where each came from, so the value can be audited.
    """
    own = cvss.severity_from(record.get("severity"))
    score = own.score
    v3_vector = own.v3_vector
    v4_vector = own.v4_vector
    score_source = "record" if score is not None else None
    label = _text_label(record)
    label_source = "record" if label is not None else None

    if score is None or label is None:
        for alias in _aliases(record):
            if alias == osv_id:
                continue
            other = lookup(alias)
            if other is None:
                continue
            if score is None:
                alias_sev = cvss.severity_from(other.get("severity"))
                if v3_vector is None:
                    v3_vector = alias_sev.v3_vector
                if v4_vector is None:
                    v4_vector = alias_sev.v4_vector
                if alias_sev.score is not None:
                    score = alias_sev.score
                    score_source = f"alias:{alias}"
            if label is None:
                alias_label = _text_label(other)
                if alias_label is not None:
                    label = alias_label
                    label_source = f"alias:{alias}"
            if score is not None and label is not None:
                break

    return {
        "cvss_score": score,
        "cvss_score_source": score_source,
        "cvss_v3_vector": v3_vector,
        "cvss_v4_vector": v4_vector,
        "severity_label": label,
        "severity_label_source": label_source,
    }



@dataclass
class VulnMatchResult:
    """Counts and provenance recorded in ``config_json['vuln']``."""

    packages_total: int = 0
    packages_queried: int = 0
    packages_unmapped: int = 0
    packages_skipped_no_version: int = 0
    queries_with_results: int = 0
    vulnerabilities_matched: int = 0
    vulnerabilities_stored: int = 0
    vulnerabilities_withdrawn: int = 0
    records_fetched: int = 0
    findings_total: int = 0
    findings_added: int = 0
    findings_removed: int = 0
    findings_with_cve: int = 0
    findings_kev: int = 0
    # Distinct (dependency_version, advisory) pairs: a CVE reported under both a
    # GHSA- and a GO- record is one advisory but two findings.
    distinct_advisories: int = 0
    # Severity coverage, kept explicit so the numbers can be reported honestly.
    findings_scored: int = 0
    findings_label_only: int = 0
    findings_no_severity: int = 0
    alias_fetches: int = 0
    alias_fetch_cap_hit: bool = False
    warnings: list[str] = field(default_factory=list)
    provenance: dict = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {
            "packages_total": self.packages_total,
            "packages_queried": self.packages_queried,
            "packages_unmapped": self.packages_unmapped,
            "packages_skipped_no_version": self.packages_skipped_no_version,
            "queries_with_results": self.queries_with_results,
            "vulnerabilities_matched": self.vulnerabilities_matched,
            "vulnerabilities_stored": self.vulnerabilities_stored,
            "vulnerabilities_withdrawn": self.vulnerabilities_withdrawn,
            "records_fetched": self.records_fetched,
            "findings_total": self.findings_total,
            "findings_added": self.findings_added,
            "findings_removed": self.findings_removed,
            "findings_with_cve": self.findings_with_cve,
            "findings_kev": self.findings_kev,
            "distinct_advisories": self.distinct_advisories,
            "findings_scored": self.findings_scored,
            "findings_label_only": self.findings_label_only,
            "findings_no_severity": self.findings_no_severity,
            "alias_fetches": self.alias_fetches,
            "alias_fetch_cap_hit": self.alias_fetch_cap_hit,
            "warnings": list(self.warnings),
            "provenance": dict(self.provenance),
        }


def _delete_findings(db: Session, finding_ids: list[int]) -> None:
    """Delete findings and what was derived from them (scores, evidence, AI notes).

    A re-run can drop findings that an earlier risk step already scored; the
    scores are derived data and are rebuilt by the next risk step.
    """
    if not finding_ids:
        return
    score_ids = [
        r[0] for r in db.query(RiskScore.id).filter(RiskScore.finding_id.in_(finding_ids)).all()
    ]
    if score_ids:
        db.query(Evidence).filter(Evidence.risk_score_id.in_(score_ids)).delete(
            synchronize_session=False
        )
        db.query(RiskScore).filter(RiskScore.id.in_(score_ids)).delete(synchronize_session=False)
    db.query(AiExplanation).filter(AiExplanation.finding_id.in_(finding_ids)).delete(
        synchronize_session=False
    )
    db.query(Finding).filter(Finding.id.in_(finding_ids)).delete(synchronize_session=False)


def _mark_risk_stale(scan: Scan, added: int, removed: int) -> None:
    """Findings changed after a risk step: say so until the risk step runs again."""
    config = dict(scan.config_json or {})
    risk = dict(config.get("risk") or {})
    if not risk:
        return
    risk["status"] = "stale"
    risk["stale_reason"] = (
        f"the vulnerability step changed the findings ({added} added, {removed} removed); "
        "run the risk step again"
    )
    config["risk"] = risk
    scan.config_json = config


def _record_state(
    db: Session,
    scan: Scan,
    status: str,
    *,
    failure_reason: str | None = None,
    **details: Any,
) -> None:
    """Record vulnerability-phase progress in ``scans.config_json``.

    ``scans.status`` deliberately keeps describing the *fetch*, matching the
    SBOM phase, so a failure here never makes the fetch look failed.
    """
    config = dict(scan.config_json or {})
    vuln_state = dict(config.get("vuln") or {})
    vuln_state["status"] = status
    vuln_state["updated_at"] = _now().isoformat()
    if failure_reason is not None:
        vuln_state["failure_reason"] = failure_reason[:8000]
    else:
        # A new run must not show the failure of an earlier one.
        vuln_state.pop("failure_reason", None)
    vuln_state.update(details)
    config["vuln"] = vuln_state
    scan.config_json = config
    db.commit()


def vuln_state(scan: Scan) -> dict[str, Any]:
    """The recorded vulnerability-phase state, for API responses."""
    return dict((scan.config_json or {}).get("vuln") or {})


def _sbom_succeeded(scan: Scan) -> bool:
    sbom_state = (scan.config_json or {}).get("sbom") or {}
    return sbom_state.get("status") == STATUS_SUCCEEDED


def _load_targets(db: Session, scan_id: int) -> list[tuple[int, str, str, str]]:
    """Every (dependency_version_id, ecosystem, package_name, version) for a scan."""
    rows = (
        db.query(
            ReleaseDependency.dependency_version_id,
            Dependency.ecosystem,
            Dependency.package_name,
            DependencyVersion.version,
        )
        .join(
            DependencyVersion,
            DependencyVersion.id == ReleaseDependency.dependency_version_id,
        )
        .join(Dependency, Dependency.id == DependencyVersion.dependency_id)
        .filter(ReleaseDependency.scan_id == scan_id)
        .order_by(
            Dependency.ecosystem,
            Dependency.package_name,
            DependencyVersion.version,
        )
        .all()
    )
    return [(r[0], r[1], r[2], r[3]) for r in rows]


def _build_queries(
    targets: list[tuple[int, str, str, str]], result: VulnMatchResult
) -> tuple[list[dict], list[tuple[int, str, str, str]]]:
    """Filter to mappable (ecosystem, version) pairs and build OSV queries."""
    queries: list[dict] = []
    queried: list[tuple[int, str, str, str]] = []
    for dependency_version_id, ecosystem, name, version in targets:
        result.packages_total += 1
        osv_ecosystem = OSV_ECOSYSTEMS.get(ecosystem)
        if osv_ecosystem is None:
            result.packages_unmapped += 1
            continue
        if not version:
            result.packages_skipped_no_version += 1
            continue
        queries.append(
            {
                "package": {"ecosystem": osv_ecosystem, "name": name},
                "version": version,
            }
        )
        queried.append((dependency_version_id, ecosystem, name, version))
    return queries, queried


def match_vulnerabilities(
    db: Session,
    scan: Scan,
    *,
    client: OsvClient | None = None,
    transport: Any | None = None,
    sleep: Callable[[float], None] | None = None,
    now: Callable[[], datetime] = _now,
) -> VulnMatchResult | None:
    """Look up this scan's dependencies in OSV and store the findings.

    Returns the result, or ``None`` on failure. The row records its outcome in
    ``config_json['vuln']`` either way and is never left in ``running``.

    ``client``/``transport``/``sleep``/``now`` exist so tests can run fully
    offline and without real waiting.
    """
    if sleep is None:
        sleep = time.sleep

    scan_id = scan.id

    if scan.status != STATUS_SUCCEEDED:
        _record_state(
            db,
            scan,
            STATUS_FAILED,
            failure_reason=(
                f"scan {scan_id} is '{scan.status}'; vulnerability matching "
                "requires a successful fetch"
            ),
        )
        return None
    if not _sbom_succeeded(scan):
        _record_state(
            db,
            scan,
            STATUS_FAILED,
            failure_reason=(
                f"scan {scan_id} has no successful SBOM; run the SBOM step first"
            ),
        )
        return None

    result = VulnMatchResult()
    queried_at = now()
    result.provenance = {
        "osv_api_base_url": OSV_API_BASE,
        "queried_at": queried_at.isoformat(),
    }

    _record_state(
        db,
        scan,
        STATUS_RUNNING,
        started_at=queried_at.isoformat(),
        osv_scanner_version=OSV_SCANNER_MARKER,
        osv_api_base_url=result.provenance["osv_api_base_url"],
    )

    try:
        targets = _load_targets(db, scan_id)
    except Exception as exc:  # noqa: BLE001 - row must never stay 'running'
        _record_state(
            db, scan, STATUS_FAILED,
            failure_reason=f"could not load dependencies: {type(exc).__name__}: {exc}",
        )
        return None

    queries, queried = _build_queries(targets, result)
    result.packages_queried = len(queried)

    owns_client = client is None
    if client is None:
        client = OsvClient(build_client(transport), sleep=sleep)

    try:
        try:
            batch_results = client.query_batch(queries)
            if len(batch_results) != len(queries):
                raise VulnMatchError(
                    f"OSV returned {len(batch_results)} results for "
                    f"{len(queries)} queries; refusing to misalign findings"
                )

            osv_ids_per_target: list[list[str]] = []
            distinct_ids: dict[str, None] = {}
            for entry in batch_results:
                ids: list[str] = []
                vulns = entry.get("vulns") if isinstance(entry, dict) else None
                if isinstance(vulns, list):
                    for vuln in vulns:
                        vuln_id = vuln.get("id") if isinstance(vuln, dict) else None
                        if isinstance(vuln_id, str) and vuln_id:
                            ids.append(vuln_id)
                            distinct_ids.setdefault(vuln_id, None)
                if ids:
                    result.queries_with_results += 1
                osv_ids_per_target.append(ids)

            result.vulnerabilities_matched = len(distinct_ids)
        except (OsvError, VulnMatchError) as exc:
            if owns_client:
                client.close()
            _record_state(
                db, scan, STATUS_FAILED,
                failure_reason=f"OSV query failed: {exc}",
                **result.as_dict(),
            )
            return None

        # Fetch full records one by one. A single record failing (for example a
        # 404 race while OSV rotates advisories) is a warning, not a reason to
        # throw away every other finding.
        records: dict[str, dict] = {}
        for osv_id in distinct_ids:
            try:
                record = client.get_vulnerability(osv_id)
            except OsvError as exc:
                result.warnings.append(f"could not fetch OSV record {osv_id}: {exc}")
                continue
            result.records_fetched += 1
            if record.get("withdrawn"):
                result.vulnerabilities_withdrawn += 1
                continue
            records[osv_id] = record

        # A record with no scoreable CVSS v3 vector of its own may still have a
        # sibling advisory (GHSA/CVE/GO) that carries one. Those siblings are
        # fetched here, cached within the run, and capped so a pathological
        # advisory cannot turn one scan into thousands of requests.
        alias_cache: dict[str, dict | None] = {}

        def _lookup_alias(alias_id: str) -> dict | None:
            if alias_id in records:
                return records[alias_id]
            if alias_id in alias_cache:
                return alias_cache[alias_id]
            if result.alias_fetches >= MAX_ALIAS_FETCHES_PER_RUN:
                if not result.alias_fetch_cap_hit:
                    result.alias_fetch_cap_hit = True
                    result.warnings.append(
                        "alias resolution stopped after "
                        f"{MAX_ALIAS_FETCHES_PER_RUN} extra OSV fetches; some "
                        "records are left with no score"
                    )
                alias_cache[alias_id] = None
                return None
            result.alias_fetches += 1
            try:
                alias_record = client.get_vulnerability(alias_id)
            except OsvError as exc:
                result.warnings.append(
                    f"could not fetch OSV alias {alias_id}: {exc}"
                )
                alias_cache[alias_id] = None
                return None
            if alias_record.get("withdrawn"):
                alias_cache[alias_id] = None
                return None
            alias_cache[alias_id] = alias_record
            return alias_record

        severity_info = {
            osv_id: _resolve_severity(osv_id, record, _lookup_alias)
            for osv_id, record in records.items()
        }

        # Enrich before touching the database, so the network work happens
        # outside any open write transaction. enrich_all never raises.
        cve_ids = {
            cve
            for record in records.values()
            for cve in [_extract_cve_id(record.get("id", ""), record.get("aliases"))]
            if cve
        }
        enrichment = enrich.enrich_all(
            cve_ids,
            transport=transport,
            sleep=sleep,
            now=now,
        )
        result.warnings.extend(enrichment.warnings)
        result.provenance.update(enrichment.provenance)

        try:
            _persist(
                db,
                scan,
                result,
                queried,
                osv_ids_per_target,
                records,
                enrichment,
                severity_info,
            )
        except Exception as exc:  # noqa: BLE001
            db.rollback()
            _record_state(
                db, scan, STATUS_FAILED,
                failure_reason=f"could not store findings: {type(exc).__name__}: {exc}",
                **result.as_dict(),
            )
            return None
    finally:
        if owns_client:
            client.close()

    scan.osv_scanner_version = OSV_SCANNER_MARKER
    scan.osv_db_snapshot_at = queried_at
    db.commit()

    _record_state(
        db,
        scan,
        STATUS_SUCCEEDED,
        completed_at=_now().isoformat(),
        osv_scanner_version=OSV_SCANNER_MARKER,
        osv_api_base_url=result.provenance.get("osv_api_base_url"),
        osv_db_snapshot_at=queried_at.isoformat(),
        **result.as_dict(),
    )
    logger.info(
        "Scan %s: %d findings across %d dependencies (%d queried, %d withdrawn, "
        "%d KEV)",
        scan_id,
        result.findings_total,
        result.packages_queried,
        result.packages_queried,
        result.vulnerabilities_withdrawn,
        result.findings_kev,
    )
    for warning in result.warnings:
        logger.warning("Scan %s: %s", scan_id, warning)
    return result


def _persist(
    db: Session,
    scan: Scan,
    result: VulnMatchResult,
    queried: list[tuple[int, str, str, str]],
    osv_ids_per_target: list[list[str]],
    records: dict[str, dict],
    enrichment: enrich.EnrichmentResult,
    severity_info: dict[str, dict[str, Any]],
) -> None:
    """Upsert vulnerabilities and reconcile this scan's findings."""
    osv_id_to_vuln: dict[str, Vulnerability] = {
        row.osv_id: row
        for row in db.query(Vulnerability)
        .filter(Vulnerability.osv_id.in_(list(records)))
        .all()
    } if records else {}

    for osv_id, record in records.items():
        info = severity_info.get(osv_id) or {}
        cve_id = _extract_cve_id(osv_id, record.get("aliases"))
        score = info.get("cvss_score")
        summary = record.get("summary")
        published_at = _parse_datetime(record.get("published"))

        vuln = osv_id_to_vuln.get(osv_id)
        # ``_depchain`` is rebuilt from scratch on every run, so it can never
        # nest or accumulate stale provenance; the raw OSV fields are copied
        # verbatim around it.
        source_json = {**record, "_depchain": dict(info)}
        if vuln is None:
            vuln = Vulnerability(
                osv_id=osv_id,
                cve_id=cve_id,
                summary=summary,
                cvss_score=score,
                published_at=published_at,
                source_json=source_json,
                is_kev=False,
            )
            db.add(vuln)
            osv_id_to_vuln[osv_id] = vuln
        else:
            # Refresh every derived field, so a re-run picks up an edited
            # advisory even though the osv_id is unchanged.
            vuln.cve_id = cve_id
            vuln.summary = summary
            vuln.cvss_score = score
            vuln.published_at = published_at
            vuln.source_json = source_json

    db.flush()  # assign ids to newly added vulnerabilities

    result.vulnerabilities_stored = len(records)

    # Apply enrichment only when the source actually answered, so a temporary
    # outage never wipes a previously stored score.
    epss_available = bool(enrichment.provenance.get("epss_available"))
    kev_available = bool(enrichment.provenance.get("kev_available"))
    if epss_available or kev_available:
        for vuln in osv_id_to_vuln.values():
            cve = (vuln.cve_id or "").upper()
            if epss_available:
                vuln.epss_score = enrichment.epss.get(cve) if cve else None
            if kev_available:
                vuln.is_kev = bool(cve and cve in enrichment.kev)
    db.flush()

    # Desired findings for this scan: only non-withdrawn registrations.
    vuln_by_pk = {vuln.id: vuln for vuln in osv_id_to_vuln.values()}
    wanted: set[tuple[int, int]] = set()
    for (dv_id, _eco, _name, _version), ids in zip(queried, osv_ids_per_target):
        for osv_id in ids:
            vuln = osv_id_to_vuln.get(osv_id)
            if vuln is not None:
                wanted.add((dv_id, vuln.id))

    current = {
        (row.dependency_version_id, row.vulnerability_id): row.id
        for row in db.query(Finding).filter(Finding.scan_id == scan.id).all()
    }

    to_remove = current.keys() - wanted
    _delete_findings(db, [current[pair] for pair in to_remove])

    to_add = wanted - current.keys()
    if to_remove or to_add:
        _mark_risk_stale(scan, len(to_add), len(to_remove))
    for dv_id, vuln_id in to_add:
        db.add(
            Finding(
                scan_id=scan.id,
                dependency_version_id=dv_id,
                vulnerability_id=vuln_id,
            )
        )

    result.findings_removed = len(to_remove)
    result.findings_added = len(to_add)
    result.findings_total = len(wanted)
    result.findings_with_cve = sum(
        1
        for _dv_id, vuln_id in wanted
        if vuln_by_pk[vuln_id].cve_id is not None
    )
    result.findings_kev = sum(
        1 for _dv_id, vuln_id in wanted if vuln_by_pk[vuln_id].is_kev
    )
    result.distinct_advisories = len(
        {
            (
                dv_id,
                advisory_key(vuln_by_pk[vuln_id].cve_id, vuln_by_pk[vuln_id].osv_id,
                             vuln_by_pk[vuln_id].source_json),
            )
            for dv_id, vuln_id in wanted
        }
    )
    result.findings_scored = sum(
        1 for _dv_id, vuln_id in wanted if vuln_by_pk[vuln_id].cvss_score is not None
    )
    result.findings_label_only = sum(
        1
        for _dv_id, vuln_id in wanted
        if vuln_by_pk[vuln_id].cvss_score is None
        and depchain_metadata(vuln_by_pk[vuln_id].source_json).get("severity_label")
    )
    result.findings_no_severity = (
        result.findings_total - result.findings_scored - result.findings_label_only
    )
