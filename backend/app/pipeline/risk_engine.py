"""Risk-scoring pipeline: idempotent per-scan risk evaluation.

Reads findings, vulnerabilities, role assignments, and hub-free structural
exposure from the database; writes ``risk_scores`` and ``evidence`` rows and
records phase state in ``scans.config_json['risk']``.

The go-list import graph is read **first** (a Docker call via
``go_graph.read_go_metadata``); only afterwards is a fresh DB session opened,
so no DB session is held across the Docker call. ``metadata`` may be injected
for tests.

If Docker or the graph is unavailable, every finding is marked ``unavailable``
(with a warning) and the step still succeeds -- it never fails because of the
graph.

Never leaves the phase in ``running``: on any error it records ``failed``.
"""

from __future__ import annotations

import logging
from collections import defaultdict
from typing import Any

from sqlalchemy.orm import Session

from app.db.models import (
    Dependency,
    DependencyRoleAssignment,
    Evidence,
    Finding,
    FunctionalRole,
    Release,
    ReleaseDependency,
    RiskScore,
    Scan,
    Vulnerability,
)
from app.db.session import SessionLocal
from app.pipeline import fetch, go_graph, structure, vuln_match
from app.risk import config
from app.risk.scoring import evidence_breakdown, pkg_level_score, score

logger = logging.getLogger(__name__)

RISK_STATUS_PENDING = "pending"
RISK_STATUS_RUNNING = "running"
RISK_STATUS_SUCCEEDED = "succeeded"
RISK_STATUS_FAILED = "failed"

# Applicability classes for the package-level variant.
APPLIC_UNAVAILABLE = "unavailable"  # no affected import paths at all, or graph unreadable
APPLIC_NONE_COMPILED = "none_compiled"  # paths exist, none compiled in graph
APPLIC_SOME_COMPILED = "some_compiled"  # at least one path compiled in graph
APPLIC_COMPILED_UNREACHED = "compiled_unreached"  # paths compiled, but no zone reaches them


def _record_state(
    db: Session,
    scan: Any,
    status: str,
    *,
    failure_reason: str | None = None,
    **details: Any,
) -> None:
    """Record risk-phase progress in ``scans.config_json['risk']``."""
    config_json = dict(scan.config_json or {})
    risk_state = dict(config_json.get("risk") or {})
    risk_state["status"] = status
    from datetime import datetime

    risk_state["updated_at"] = datetime.utcnow().isoformat()
    if status == RISK_STATUS_SUCCEEDED:
        # A succeeded step must not leave a stale failure_reason.
        risk_state.pop("failure_reason", None)
    if failure_reason is not None:
        risk_state["failure_reason"] = failure_reason[:8000]
    risk_state.update(details)
    config_json["risk"] = risk_state
    scan.config_json = config_json
    db.commit()


def risk_state(scan: Any) -> dict[str, Any]:
    """The recorded risk-phase state, for API responses."""
    return dict((scan.config_json or {}).get("risk") or {})


def _extract_affected_paths(source_json: Any) -> list[str]:
    """Return all affected Go package paths from source_json['affected'].

    Only ``affected[].ecosystem_specific.imports[].path`` is used; the module
    root (``affected[].package.name``) is deliberately not treated as a
    compiled package path. No module filtering is done here; callers filter
    by module ownership via ``_paths_for_module``.
    """
    paths: list[str] = []
    if not isinstance(source_json, dict):
        return paths
    affected = source_json.get("affected")
    if not isinstance(affected, list):
        return paths
    for aff in affected:
        if not isinstance(aff, dict):
            continue
        es = aff.get("ecosystem_specific")
        if isinstance(es, dict):
            imports = es.get("imports")
            if isinstance(imports, list):
                for imp in imports:
                    if isinstance(imp, dict):
                        p = imp.get("path")
                        if isinstance(p, str) and p:
                            paths.append(p)
    seen: set[str] = set()
    out: list[str] = []
    for p in paths:
        if p not in seen:
            seen.add(p)
            out.append(p)
    return out


def _paths_for_module(
    paths: list[str], module_name: str | None
) -> tuple[list[str], list[str]]:
    """Split ``paths`` into those belonging to ``module_name`` and those that don't.

    A path belongs to the module when it equals the module name or starts with
    ``module_name + "/"``. Paths with no module (stdlib, ``module=None``) or
    paths of other modules go into the ``other`` list.

    Returns ``(own_paths, other_paths)``.
    """
    own: list[str] = []
    other: list[str] = []
    if not module_name:
        return [], list(paths)
    prefix = module_name + "/"
    for p in paths:
        if p == module_name or p.startswith(prefix):
            own.append(p)
        else:
            other.append(p)
    return own, other


def _classify_applicability(
    paths: list[str], graph: Any
) -> tuple[str, list[str]]:
    """Classify an advisory's applicability for the package-level variant.

    Returns (applicability, compiled_paths).
    """
    if not paths:
        return APPLIC_UNAVAILABLE, []
    if graph is None:
        # Graph unreadable: cannot determine compilation, treat as unavailable.
        return APPLIC_UNAVAILABLE, []
    compiled = [p for p in paths if p in graph.packages]
    if not compiled:
        return APPLIC_NONE_COMPILED, []
    return APPLIC_SOME_COMPILED, compiled


def _compute_package_role_exposures(
    compiled_paths: list[str],
    graph: Any,
    zones_file: Any,
) -> list[tuple[str, float]]:
    """For each role, min import distance from any zone seed to any compiled
    affected path; exposure = 1 / distance."""
    role_min_distance: dict[str, int] = {}
    for zone in zones_file.zones:
        seeds = structure.zone_seeds(graph, zones_file, drop_hubs=False).get(
            zone.id, []
        )
        depths = structure.reachable_depths(graph, seeds)
        for path in compiled_paths:
            distance = depths.get(path)
            if distance is None or distance == 0:
                continue
            current = role_min_distance.get(zone.role)
            if current is None or distance < current:
                role_min_distance[zone.role] = distance

    exposures: list[tuple[str, float]] = []
    for role, distance in sorted(role_min_distance.items()):
        exposures.append((role, 1.0 / distance))
    return exposures


def _load_findings_with_vulns(
    db: Session, scan_id: int
) -> list[dict[str, Any]]:
    """Load every finding with its vulnerability and dependency info."""
    from app.db.models import DependencyVersion

    rows = (
        db.query(
            Finding.id,
            Finding.dependency_version_id,
            Dependency.package_name,
            DependencyVersion.version,
            Dependency.ecosystem,
            Vulnerability.osv_id,
            Vulnerability.cve_id,
            Vulnerability.summary,
            Vulnerability.cvss_score,
            Vulnerability.epss_score,
            Vulnerability.is_kev,
            Vulnerability.source_json,
        )
        .join(
            DependencyVersion,
            DependencyVersion.id == Finding.dependency_version_id,
        )
        .join(Dependency, Dependency.id == DependencyVersion.dependency_id)
        .join(Vulnerability, Vulnerability.id == Finding.vulnerability_id)
        .filter(Finding.scan_id == scan_id)
        .order_by(Finding.id)
        .all()
    )

    results: list[dict[str, Any]] = []
    for (
        finding_id,
        dv_id,
        package_name,
        version,
        ecosystem,
        osv_id,
        cve_id,
        summary,
        cvss_score,
        epss_score,
        is_kev,
        source_json,
    ) in rows:
        severity_label = None
        if isinstance(source_json, dict):
            depchain = source_json.get("_depchain")
            if isinstance(depchain, dict):
                severity_label = depchain.get("severity_label")
        depchain_cvss = None
        if isinstance(source_json, dict):
            depchain = source_json.get("_depchain")
            if isinstance(depchain, dict):
                depchain_cvss = depchain.get("cvss_score")
        if depchain_cvss is not None:
            cvss_score = depchain_cvss
        results.append(
            {
                "finding_id": finding_id,
                "dependency_version_id": dv_id,
                "package_name": package_name,
                "version": version,
                "ecosystem": ecosystem,
                "osv_id": osv_id,
                "cve_id": cve_id,
                "advisory_key": vuln_match.advisory_key(cve_id, osv_id, source_json),
                "summary": summary,
                "cvss_score": cvss_score,
                "severity_label": severity_label,
                "epss_score": epss_score,
                "is_kev": bool(is_kev),
                "source_json": source_json,
            }
        )
    return results


def _load_role_exposures(
    db: Session, scan_id: int
) -> dict[int, list[tuple[str, float]]]:
    """dependency_version_id -> [(role, structural_exposure), ...]."""
    rows = (
        db.query(
            DependencyRoleAssignment.dependency_version_id,
            FunctionalRole.slug,
            DependencyRoleAssignment.structural_exposure,
        )
        .join(FunctionalRole, FunctionalRole.id == DependencyRoleAssignment.functional_role_id)
        .filter(DependencyRoleAssignment.scan_id == scan_id)
        .all()
    )
    exposures: dict[int, list[tuple[str, float]]] = defaultdict(list)
    for dv_id, slug, exposure in rows:
        exposures[dv_id].append((slug, exposure or 0.0))
    return dict(exposures)


def _load_hub_free_exposures(scan: Any) -> dict[int, list[tuple[str, float]]]:
    """dependency_version_id -> [(role, exposure), ...] from structure state."""
    state = structure.structure_state(scan)
    hub_free = state.get("hub_free_exposure") or []
    result: dict[int, list[tuple[str, float]]] = defaultdict(list)
    for entry in hub_free:
        if isinstance(entry, (list, tuple)) and len(entry) == 3:
            dv_id = int(entry[0])
            role = str(entry[1])
            exposure = float(entry[2])
            result[dv_id].append((role, exposure))
    return dict(result)


def _client_of(scan_id: int) -> Any:
    db = SessionLocal()
    try:
        scan = db.get(Scan, scan_id)
        release = db.get(Release, scan.release_id) if scan is not None else None
        client = getattr(release, "client", None)
        return {"dependency_manager": getattr(client, "dependency_manager", None)}
    finally:
        db.close()


def _is_go_scan(scan_id: int) -> bool:
    """True when the scan's client is a Go client (package-level variant applies)."""
    return _client_of(scan_id)["dependency_manager"] == "go_modules"


def _is_cargo_scan(scan_id: int) -> bool:
    """True when the scan's client is a Rust (Cargo) client."""
    return _client_of(scan_id)["dependency_manager"] == "cargo"


def assign_risk(
    scan_id: int,
    *,
    docker_client: Any | None = None,
    metadata: go_graph.GoMetadata | None = None,
) -> dict[str, Any] | None:
    """Compute and store risk scores for all findings of one scan.

    The go-list import graph is read **first** (a Docker call via
    ``go_graph.read_go_metadata``); only afterwards is a fresh DB session
    opened, so no DB session is held across the Docker call. ``metadata`` may
    be injected for tests.

    If Docker or the graph is unavailable, every finding is marked
    ``unavailable`` (with a warning) and the step still succeeds -- it never
    fails because of the graph.

    Idempotent: deletes this scan's existing risk_scores/evidence first.
    Records phase state in ``scans.config_json['risk']``; never leaves ``running``.
    """
    # --- Step 1: read the go graph FIRST (Docker call, no DB session held) ---
    graph: Any = None
    graph_error: str | None = None
    if metadata is not None:
        try:
            graph = structure.parse_go_packages(metadata.listing)
        except Exception as exc:  # noqa: BLE001 - graph failure is not fatal
            graph_error = str(exc)
            logger.warning(
                "Scan %s: could not parse injected go-list graph (%s); all "
                "findings marked unavailable", scan_id, graph_error
            )
    elif not _is_go_scan(scan_id):
        # The package-level variant needs Go's package graph; Rust and Java
        # clients have none, so their findings use the main formula only.
        graph_error = (
            "package-level applicability is only available for Go clients; "
            "this client's findings are scored with the main formula only"
        )
    else:
        try:
            if docker_client is None:
                docker_client = fetch._docker_client()
            volume = fetch.output_volume_name(scan_id)
            metadata = go_graph.read_go_metadata(docker_client, volume)
            graph = structure.parse_go_packages(metadata.listing)
        except Exception as exc:  # noqa: BLE001 - graph failure is not fatal
            graph_error = str(exc)
            logger.warning(
                "Scan %s: could not read go-list graph (%s); all findings "
                "marked unavailable", scan_id, graph_error
            )

    # --- Step 2: open a fresh DB session (graph already read) ---
    db = SessionLocal()
    try:
        scan = db.get(Scan, scan_id)
        if scan is None:
            _record_state(
                db,
                scan,  # type: ignore[arg-type]
                RISK_STATUS_FAILED,
                failure_reason=f"scan {scan_id} not found",
            )
            return None

        if scan.status != fetch.STATUS_SUCCEEDED:
            _record_state(
                db,
                scan,
                RISK_STATUS_FAILED,
                failure_reason=(
                    f"scan {scan_id} is '{scan.status}'; risk scoring requires a "
                    f"successful fetch ('{fetch.STATUS_SUCCEEDED}')"
                ),
            )
            return None

        _record_state(db, scan, RISK_STATUS_RUNNING)

        findings = _load_findings_with_vulns(db, scan_id)
        kinds = vuln_match.effective_kinds([
            (f["dependency_version_id"], f["osv_id"], f.get("source_json")) for f in findings
        ])
        role_exposures = _load_role_exposures(db, scan_id)
        hub_free_exposures = _load_hub_free_exposures(scan)

        # Load zones for package-level distance computation.
        zones_file = None
        release = db.get(Release, scan.release_id)
        if graph is not None and release is not None:
            try:
                zones_file = structure.load_zones(
                    version_tag=release.version_tag
                )
            except Exception as exc:  # noqa: BLE001
                logger.warning(
                    "Scan %s: could not load zones (%s)", scan_id, exc
                )

        # Idempotent: remove this scan's old risk rows first.
        finding_ids = [f["finding_id"] for f in findings]
        if finding_ids:
            db.query(Evidence).filter(
                Evidence.risk_score_id.in_(
                    db.query(RiskScore.id).filter(
                        RiskScore.finding_id.in_(finding_ids)
                    )
                )
            ).delete(synchronize_session=False)
            db.query(RiskScore).filter(
                RiskScore.finding_id.in_(finding_ids)
            ).delete(synchronize_session=False)
        db.flush()

        scored: list[dict[str, Any]] = []
        counts_by_basis: dict[str, int] = defaultdict(int)
        unscored: list[dict[str, Any]] = []
        context_unknown_count = 0
        kev_floor_count = 0
        applic_counts: dict[str, int] = defaultdict(int)
        warnings: list[str] = []

        if graph_error:
            warnings.append(f"go-list graph unavailable: {graph_error}")

        # --- Alias merge: union own-module paths across all findings of the
        # same (dependency_version_id, advisory_key) advisory. ---
        _advisory_paths: dict[tuple[int, str], set[str]] = defaultdict(set)
        _advisory_other: dict[tuple[int, str], set[str]] = defaultdict(set)
        for f in findings:
            key = (f["dependency_version_id"], f["advisory_key"])
            module = f["package_name"]
            all_paths = _extract_affected_paths(f.get("source_json") or {})
            own, other = _paths_for_module(all_paths, module)
            _advisory_paths[key].update(own)
            _advisory_other[key].update(other)

        for finding in findings:
            dv_id = finding["dependency_version_id"]
            all_roles = role_exposures.get(dv_id, [])
            hub_free_roles = hub_free_exposures.get(dv_id, [])

            # --- Package-level variant ---
            key = (finding["dependency_version_id"], finding["advisory_key"])
            merged_own = sorted(_advisory_paths.get(key, set()))
            merged_other = sorted(_advisory_other.get(key, set()))
            affected_paths_all = merged_own + merged_other
            applicability, compiled_paths = _classify_applicability(
                merged_own, graph
            )
            applic_counts[applicability] += 1

            pkg_role_exposures: list[tuple[str, float]] = []
            if (
                applicability == APPLIC_SOME_COMPILED
                and zones_file is not None
            ):
                pkg_role_exposures = _compute_package_role_exposures(
                    compiled_paths, graph, zones_file
                )
                # compiled but unreached by any zone: record it visibly
                # instead of silently downgrading to none_compiled context.
                if applicability == APPLIC_SOME_COMPILED and not pkg_role_exposures:
                    applicability = APPLIC_COMPILED_UNREACHED
                    applic_counts[APPLIC_COMPILED_UNREACHED] += 1
                    applic_counts[APPLIC_SOME_COMPILED] -= 1

            # v1 score (unchanged)
            result = score(
                finding_id=finding["finding_id"],
                cvss_score=finding["cvss_score"],
                severity_label=finding["severity_label"],
                epss_score=finding["epss_score"],
                is_kev=finding["is_kev"],
                role_exposures=all_roles,
                hub_free_exposures=hub_free_roles if hub_free_roles else None,
            )

            # Package-level score (additive variant)
            pkg_result = pkg_level_score(
                finding_id=finding["finding_id"],
                cvss_score=finding["cvss_score"],
                severity_label=finding["severity_label"],
                epss_score=finding["epss_score"],
                is_kev=finding["is_kev"],
                applicability=applicability,
                package_role_exposures=pkg_role_exposures,
                role_exposures=all_roles,
            )

            if result.severity_basis == "unscored":
                counts_by_basis["unscored"] += 1
                unscored.append(
                    {
                        "finding_id": finding["finding_id"],
                        "package_name": finding["package_name"],
                        "version": finding["version"],
                        "ecosystem": finding["ecosystem"],
                        "osv_id": finding["osv_id"],
                        "advisory_key": finding["advisory_key"],
                        "summary": finding.get("summary"),
                        "kind": kinds.get(
                            (finding["dependency_version_id"], finding["osv_id"]),
                            vuln_match.KIND_VULNERABILITY,
                        ),
                    }
                )
                continue

            counts_by_basis[result.severity_basis] += 1
            if not result.context_known:
                context_unknown_count += 1
            if result.kev_floor_applied:
                kev_floor_count += 1

            risk_score = RiskScore(
                finding_id=finding["finding_id"],
                base_severity_component=result.base_severity_component,
                exploitability_component=result.exploitability_component,
                role_multiplier=result.role_multiplier,
                exposure_multiplier=result.exposure_multiplier,
                final_score=result.final_score,
            )
            db.add(risk_score)
            db.flush()

            # Evidence: v1 breakdown + package-level variant fields only.
            evidence_content = evidence_breakdown(result)
            evidence_content.update(
                {
                    "pkg_level_score": pkg_result.pkg_level_score,
                    "pkg_applicability": pkg_result.pkg_applicability,
                    "pkg_kev_not_compiled": pkg_result.pkg_kev_not_compiled,
                    "pkg_role_contributions": [
                        {
                            "role": c.role,
                            "weight": c.weight,
                            "exposure": c.exposure,
                            "product": c.product,
                        }
                        for c in pkg_result.pkg_role_contributions
                    ],
                    "affected_paths_compiled": compiled_paths,
                    "affected_paths_own": merged_own,
                    "affected_paths_other_modules": merged_other,
                    "package_role_exposures": pkg_role_exposures,
                }
            )
            evidence = Evidence(
                risk_score_id=risk_score.id,
                evidence_type="breakdown",
                content=evidence_content,
            )
            db.add(evidence)

            scored.append(
                {
                    "finding_id": finding["finding_id"],
                    "package_name": finding["package_name"],
                    "version": finding["version"],
                    "ecosystem": finding["ecosystem"],
                    "osv_id": finding["osv_id"],
                    "cve_id": finding["cve_id"],
                    "advisory_key": finding["advisory_key"],
                    "summary": finding["summary"],
                    "cvss_score": finding["cvss_score"],
                    "severity_label": finding["severity_label"],
                    "severity_basis": result.severity_basis,
                    "s_component": result.s_component,
                    "c_component": result.c_component,
                    "context_known": result.context_known,
                    "roles": [
                        {
                            "role": c.role,
                            "weight": c.weight,
                            "exposure": c.exposure,
                            "product": c.product,
                        }
                        for c in result.role_contributions
                    ],
                    "role_multiplier": result.role_multiplier,
                    "exposure_multiplier": result.exposure_multiplier,
                    "base_severity_component": result.base_severity_component,
                    "exploitability_component": result.exploitability_component,
                    "epss_score": finding["epss_score"],
                    "epss_known": result.epss_known,
                    "is_kev": finding["is_kev"],
                    "final_score": result.final_score,
                    "kev_floor_applied": result.kev_floor_applied,
                    "hub_free_score": result.hub_free_score,
                    "cvss_only_score": result.cvss_only_score,
                    "explanation": result.explanation,
                    # Package-level variant
                    "pkg_level_score": pkg_result.pkg_level_score,
                    "pkg_applicability": pkg_result.pkg_applicability,
                    "pkg_kev_not_compiled": pkg_result.pkg_kev_not_compiled,
                    "affected_paths_compiled": compiled_paths,
                    "affected_paths_own": merged_own,
                    "affected_paths_other_modules": merged_other,
                    "package_role_exposures": pkg_role_exposures,
                }
            )

        db.commit()

        # Provenance.
        structure_state = structure.structure_state(scan)
        provenance = {
            "formula_version": config.FORMULA_VERSION,
            "config_sha256": config.config_sha256(),
            "structure_state_version": structure_state.get("provenance", {}),
            "weights": dict(config.ROLE_WEIGHTS),
            "context_unknown": config.CONTEXT_UNKNOWN,
            "kev_floor": config.KEV_FLOOR,
            "not_compiled_context": config.NOT_COMPILED_CONTEXT,
        }

        state_details = {
            "findings_total": len(findings),
            "findings_scored": len(scored),
            "counts_by_severity_basis": dict(counts_by_basis),
            "unscored_count": len(unscored),
            # Unscored findings split into real vulnerabilities with no
            # published severity (review by hand) and RustSec warnings.
            "unscored_by_kind": {
                k: sum(1 for u in unscored if u["kind"] == k)
                for k in sorted({u["kind"] for u in unscored})
            },
            "unscored": unscored[:50],
            "context_unknown_count": context_unknown_count,
            "kev_floor_count": kev_floor_count,
            "applicability_counts": dict(applic_counts),
            "warnings": warnings,
            "provenance": provenance,
        }
        _record_state(db, scan, RISK_STATUS_SUCCEEDED, **state_details)

        return {
            "scan_id": scan_id,
            "status": RISK_STATUS_SUCCEEDED,
            "findings_total": len(findings),
            "findings_scored": len(scored),
            "scored": scored,
            "unscored": unscored,
            "counts_by_severity_basis": dict(counts_by_basis),
            "context_unknown_count": context_unknown_count,
            "kev_floor_count": kev_floor_count,
            "applicability_counts": dict(applic_counts),
            "warnings": warnings,
        }
    except Exception:  # noqa: BLE001 - never leave the phase 'running'
        db.rollback()
        logger.exception("Risk scoring failed for scan %s", scan_id)
        _record_state(
            db,
            scan,
            RISK_STATUS_FAILED,
            failure_reason=f"risk scoring failed",
        )
        return None
    finally:
        db.close()
