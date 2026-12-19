"""Reachability pipeline: idempotent per-scan govulncheck evaluation.

Runs the govulncheck container over a scan's source volume to determine which
OSV-listed vulnerabilities are actually reachable (module / package / symbol
level). Writes results to ``scans.config_json['govulncheck']``.

The container is launched FIRST (Docker call, no DB session held); only
afterwards is a fresh DB session opened, so no DB session is held across the
Docker call. ``metadata`` exists for API-compatibility with other pipeline
steps but is unused by govulncheck (it reads its own go.mod).

If Docker or the govulncheck run is unavailable, the step still succeeds with
an empty result set and a warning -- it never fails because of the sandbox.

Never leaves the phase in ``running``: on any error it records ``failed``.
"""

from __future__ import annotations

import io
import json
import logging
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from app.db.models import (
    Dependency,
    DependencyVersion,
    Finding,
    Release,
    Scan,
    Vulnerability,
)
from app.db.session import SessionLocal
from app.pipeline import fetch
from app.pipeline.go_graph import GoMetadata

logger = logging.getLogger(__name__)

REACHABILITY_STATUS_PENDING = "pending"
REACHABILITY_STATUS_RUNNING = "running"
REACHABILITY_STATUS_SUCCEEDED = "succeeded"
REACHABILITY_STATUS_FAILED = "failed"

GOVULNCHECK_IMAGE = "depchain-govulncheck:latest"
GOVULNCHECK_TIMEOUT_SECONDS = 900
GOVULNCHECK_MEMORY_LIMIT = "4g"
GOVULNCHECK_PIDS_LIMIT = 256
GOVULNCHECK_MODCACHE = "depchain-go-modcache"

# Level ordering: module < package < symbol
_LEVEL_RANK = {"module": 0, "package": 1, "symbol": 2}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _record_state(
    db: Session,
    scan: Any,
    status: str,
    *,
    failure_reason: str | None = None,
    **details: Any,
) -> None:
    """Record reachability-phase progress in ``scans.config_json['govulncheck']``."""
    config_json = dict(scan.config_json or {})
    state = dict(config_json.get("govulncheck") or {})
    state["status"] = status
    state["updated_at"] = _now()
    if status == REACHABILITY_STATUS_SUCCEEDED:
        state.pop("failure_reason", None)
    if failure_reason is not None:
        state["failure_reason"] = failure_reason[:8000]
    state.update(details)
    config_json["govulncheck"] = state
    scan.config_json = config_json
    db.commit()


def reachability_state(scan: Any) -> dict[str, Any]:
    """The recorded reachability-phase state, for API responses."""
    return dict((scan.config_json or {}).get("govulncheck") or {})


def _parse_govulncheck_output(text: str) -> dict[str, Any]:
    """Parse govulncheck's newline-delimited pretty-printed JSON stream.

    Each top-level JSON object is pretty-printed across multiple lines. The
    stream contains config, SBOM, progress, osv, and finding objects.

    Returns a dict with keys:
        config: the config object
        results: dict keyed by osv id -> {level, symbols, aliases}
        osv_count: number of distinct OSVs
        finding_count: number of finding objects
    """
    objects: list[dict[str, Any]] = []
    buf = ""
    depth = 0
    in_string = False
    escape = False

    for line in io.StringIO(text):
        for ch in line:
            if in_string:
                buf += ch
                if escape:
                    escape = False
                elif ch == "\\":
                    escape = True
                elif ch == '"':
                    in_string = False
            else:
                if ch == '"':
                    in_string = True
                    buf += ch
                elif ch in "{[":
                    depth += 1
                    buf += ch
                elif ch in "}]":
                    depth -= 1
                    buf += ch
                    if depth == 0:
                        try:
                            objects.append(json.loads(buf))
                        except json.JSONDecodeError:
                            pass
                        buf = ""
                else:
                    buf += ch

    config: dict[str, Any] = {}
    osvs: dict[str, dict[str, Any]] = {}
    findings: list[dict[str, Any]] = []

    for obj in objects:
        if not isinstance(obj, dict):
            continue
        if "scanner_name" in obj.get("config", {}):
            config = obj.get("config", {})
        elif "osv" in obj and "finding" not in obj:
            osv_info = obj.get("osv", {})
            osv_id = osv_info.get("id")
            if osv_id:
                osvs[osv_id] = {
                    "id": osv_id,
                    "aliases": list(osv_info.get("aliases") or []),
                }
        elif "finding" in obj:
            findings.append(obj.get("finding", {}))

    # Group findings by osv id.
    findings_by_osv: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for finding in findings:
        osv_id = finding.get("osv")
        if osv_id:
            findings_by_osv[osv_id].append(finding)

    # Build results: highest level, up to 10 symbols, aliases.
    results: dict[str, Any] = {}
    for osv_id, osv_info in osvs.items():
        f_list = findings_by_osv.get(osv_id, [])
        best_level = "module"
        symbols: list[str] = []
        for finding in f_list:
            for frame in finding.get("trace", []):
                level = frame.get("level", "module")
                if _LEVEL_RANK.get(level, 0) > _LEVEL_RANK.get(best_level, 0):
                    best_level = level
                if level == "symbol":
                    func = frame.get("function")
                    if func and func not in symbols:
                        symbols.append(func)
                        if len(symbols) >= 10:
                            break
        results[osv_id] = {
            "level": best_level,
            "symbols": symbols,
            "aliases": list(osv_info.get("aliases", [])),
        }

    return {
        "config": config,
        "results": results,
        "osv_count": len(osvs),
        "finding_count": len(findings),
    }


def _run_govulncheck(
    scan_id: int,
    *,
    docker_client: Any | None = None,
) -> tuple[dict[str, Any] | None, str | None]:
    """Run the govulncheck container over a scan's source volume.

    Returns ``(parsed_result, error_message)``. On success, ``error_message``
    is None and ``parsed_result`` contains the parsed output. On failure,
    ``parsed_result`` is None and ``error_message`` describes what went wrong.
    """
    if docker_client is None:
        docker_client = fetch._docker_client()

    volume = fetch.output_volume_name(scan_id)
    name = f"depchain-govulncheck-{scan_id}"

    # Ensure the image exists locally.
    try:
        docker_client.images.get(GOVULNCHECK_IMAGE)
    except Exception:
        logger.info("govulncheck image not present locally, building")
        try:
            docker_client.images.build(
                path="/home/mehwish/projects/depchain/scanner_sandbox/govulncheck",
                tag=GOVULNCHECK_IMAGE,
                rm=True,
            )
        except Exception as exc:  # noqa: BLE001
            return None, f"could not build govulncheck image: {exc}"

    # Ensure the modcache volume exists and is owned by the non-root uid.
    try:
        docker_client.volumes.get(GOVULNCHECK_MODCACHE)
    except Exception:
        try:
            docker_client.volumes.create(GOVULNCHECK_MODCACHE)
        except Exception:
            pass  # may already exist

    # Fix ownership of the modcache so the non-root container can write to it.
    init_name = f"depchain-govulncheck-cache-init-{scan_id}"
    try:
        stale = docker_client.containers.get(init_name)
        stale.remove(force=True)
    except Exception:
        pass
    try:
        docker_client.containers.run(
            GOVULNCHECK_IMAGE,
            entrypoint=["sh"],
            command=["-c", "chown 65532:65532 /modcache"],
            volumes={GOVULNCHECK_MODCACHE: {"bind": "/modcache", "mode": "rw"}},
            detach=True,
            user="0:0",
            cap_drop=["ALL"],
            cap_add=["CHOWN"],
            security_opt=["no-new-privileges"],
            read_only=True,
            mem_limit="64m",
            pids_limit=32,
            network_mode="none",
            labels={"depchain.step": "govulncheck-cache-init"},
        )
    except Exception as exc:  # noqa: BLE001
        return None, f"could not initialise modcache: {exc}"

    # Remove any stale container from a previous interrupted run.
    try:
        stale = docker_client.containers.get(name)
        stale.remove(force=True)
    except Exception:
        pass

    container = None
    exit_code: int | None = None
    timed_out = False
    try:
        container = docker_client.containers.run(
            GOVULNCHECK_IMAGE,
            entrypoint=["govulncheck"],
            command=[
                "-format=json",
                "-mode=source",
                "-scan=symbol",
                "./...",
            ],
            volumes={
                volume: {"bind": "/src", "mode": "ro"},
                GOVULNCHECK_MODCACHE: {"bind": "/modcache", "mode": "rw"},
            },
            detach=True,
            user="65532:65532",
            environment={
                "HOME": "/tmp",
                "GOMODCACHE": "/modcache",
                "GOCACHE": "/tmp/.cache/go-build",
                "GOFLAGS": "-mod=readonly",
                "GOTOOLCHAIN": "local",
                "CGO_ENABLED": "0",
            },
            cap_drop=["ALL"],
            security_opt=["no-new-privileges"],
            read_only=True,
            tmpfs={"/tmp": "rw,size=512m,uid=65532,gid=65532"},
            mem_limit=GOVULNCHECK_MEMORY_LIMIT,
            pids_limit=GOVULNCHECK_PIDS_LIMIT,
            working_dir="/src/repo",
            labels={"depchain.step": "govulncheck"},
        )
        try:
            result = container.wait(timeout=GOVULNCHECK_TIMEOUT_SECONDS)
            if isinstance(result, dict):
                exit_code = result.get("StatusCode")
            else:
                exit_code = getattr(result, "StatusCode", None)
        except Exception as exc:  # noqa: BLE001
            timed_out = True
            detail = f"{type(exc).__name__}: {exc}"
    except Exception as exc:  # noqa: BLE001
        return None, f"could not run govulncheck container: {exc}"

    if timed_out:
        try:
            container.kill()
        except Exception:  # noqa: BLE001
            pass
        try:
            container.remove(force=True)
        except Exception:  # noqa: BLE001
            pass
        return None, (
            f"govulncheck exceeded the {GOVULNCHECK_TIMEOUT_SECONDS}s timeout"
        )

    if exit_code != 0:
        try:
            logs = container.logs(stdout=False, stderr=True).decode(
                "utf-8", errors="replace"
            )
        except Exception:  # noqa: BLE001
            logs = ""
        try:
            container.remove(force=True)
        except Exception:  # noqa: BLE001
            pass
        return None, f"govulncheck exited with code {exit_code}: {logs[:500]}"

    try:
        stdout_logs = container.logs(stdout=True, stderr=False).decode(
            "utf-8", errors="replace"
        )
    except Exception as exc:  # noqa: BLE001
        return None, f"could not read govulncheck stdout: {exc}"
    try:
        container.remove(force=True)
    except Exception:  # noqa: BLE001
        pass

    try:
        return _parse_govulncheck_output(stdout_logs), None
    except Exception as exc:  # noqa: BLE001
        return None, f"could not parse govulncheck output: {exc}"


def assign_reachability(
    scan_id: int,
    *,
    docker_client: Any | None = None,
    metadata: GoMetadata | None = None,
) -> dict[str, Any] | None:
    """Run govulncheck reachability analysis for one scan.

    The govulncheck container is launched FIRST (Docker call); only afterwards
    is a fresh DB session opened, so no DB session is held across the Docker
    call. ``metadata`` exists for API-compatibility with other pipeline steps
    but is unused by govulncheck (it reads its own go.mod).

    If Docker or govulncheck is unavailable, the step still succeeds with an
    empty result set and a warning -- it never fails because of the sandbox.

    Idempotent: replaces this scan's govulncheck state entirely.
    Records phase state in ``config_json['govulncheck']``; never leaves
    ``running``.
    """
    # --- Step 1: run govulncheck FIRST (Docker call, no DB session held) ---
    parsed: dict[str, Any] | None = None
    gv_error: str | None = None
    try:
        parsed, gv_error = _run_govulncheck(scan_id, docker_client=docker_client)
    except Exception as exc:  # noqa: BLE001
        gv_error = f"govulncheck run failed: {exc}"
        logger.warning("Scan %s: govulncheck run failed (%s)", scan_id, gv_error)

    # --- Step 2: open a fresh DB session (govulncheck already ran) ---
    db = SessionLocal()
    try:
        scan = db.get(Scan, scan_id)
        if scan is None:
            _record_state(
                db,
                scan,  # type: ignore[arg-type]
                REACHABILITY_STATUS_FAILED,
                failure_reason=f"scan {scan_id} not found",
            )
            return None

        if scan.status != fetch.STATUS_SUCCEEDED:
            _record_state(
                db,
                scan,
                REACHABILITY_STATUS_FAILED,
                failure_reason=(
                    f"scan {scan_id} is '{scan.status}'; reachability "
                    f"requires a successful fetch ('{fetch.STATUS_SUCCEEDED}')"
                ),
            )
            return None

        _record_state(db, scan, REACHABILITY_STATUS_RUNNING)

        # Load all Go findings for this scan.
        rows = (
            db.query(
                Finding.id,
                Finding.dependency_version_id,
                Dependency.package_name,
                DependencyVersion.version,
                Dependency.ecosystem,
                Vulnerability.osv_id,
                Vulnerability.cve_id,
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

        findings: list[dict[str, Any]] = []
        for (
            _fid,
            dv_id,
            package_name,
            version,
            ecosystem,
            osv_id,
            cve_id,
            source_json,
        ) in rows:
            findings.append(
                {
                    "finding_id": _fid,
                    "dependency_version_id": dv_id,
                    "package_name": package_name,
                    "version": version,
                    "ecosystem": ecosystem,
                    "osv_id": osv_id,
                    "cve_id": cve_id,
                    "source_json": source_json,
                }
            )

        results: dict[str, Any] = {}
        osv_count = 0
        finding_count = len(findings)
        symbol_level_count = 0
        package_level_count = 0
        module_level_count = 0
        warnings: list[str] = []

        if gv_error:
            warnings.append(f"govulncheck unavailable: {gv_error}")
        else:
            results = parsed.get("results", {}) if parsed else {}
            osv_count = parsed.get("osv_count", 0) if parsed else 0
            finding_count = (
                parsed.get("finding_count", finding_count)
                if parsed
                else finding_count
            )

            level_counts: dict[str, int] = {"module": 0, "package": 0, "symbol": 0}
            for _osv_id, result in results.items():
                level = result.get("level", "module")
                level_counts[level] = level_counts.get(level, 0) + 1
            symbol_level_count = level_counts.get("symbol", 0)
            package_level_count = level_counts.get("package", 0)
            module_level_count = level_counts.get("module", 0)

        # Idempotent: replace this scan's govulncheck state entirely.
        config_json = dict(scan.config_json or {})
        config_json["govulncheck"] = {
            "status": REACHABILITY_STATUS_SUCCEEDED,
            "updated_at": _now(),
            "tool_version": (parsed or {}).get("config", {}).get(
                "scanner_version"
            ),
            "db_last_modified": (parsed or {}).get("config", {}).get(
                "db_last_modified"
            ),
            "started_at": _now(),
            "completed_at": _now(),
            "counts": {
                "osv_count": osv_count,
                "finding_count": finding_count,
                "symbol_level_count": symbol_level_count,
                "package_level_count": package_level_count,
                "module_level_count": module_level_count,
            },
            "warnings": warnings,
            "results": results,
        }
        scan.config_json = config_json
        db.commit()

        logger.info(
            "Scan %s: govulncheck reachability %d OSVs, %d findings "
            "(symbol=%d, package=%d, module=%d)",
            scan_id,
            osv_count,
            finding_count,
            symbol_level_count,
            package_level_count,
            module_level_count,
        )

        return {
            "scan_id": scan_id,
            "status": REACHABILITY_STATUS_SUCCEEDED,
            "osv_count": osv_count,
            "finding_count": finding_count,
            "counts": {
                "osv_count": osv_count,
                "finding_count": finding_count,
                "symbol_level_count": symbol_level_count,
                "package_level_count": package_level_count,
                "module_level_count": module_level_count,
            },
            "results": results,
            "warnings": warnings,
        }
    except Exception:  # noqa: BLE001 - never leave the phase 'running'
        db.rollback()
        logger.exception("Reachability failed for scan %s", scan_id)
        _record_state(
            db,
            scan,
            REACHABILITY_STATUS_FAILED,
            failure_reason="reachability evaluation failed",
        )
        return None
    finally:
        db.close()
