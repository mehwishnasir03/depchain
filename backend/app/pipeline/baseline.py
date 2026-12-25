"""Baseline: run OSV-Scanner on the same lock file and compare with DepChain.

OSV-Scanner (Google, open source) is what many teams run today: it reads a lock
file, asks OSV for known vulnerabilities, and prints a flat list. DepChain uses
the same OSV data, so the two should find nearly the same advisories. The
comparison therefore answers two questions honestly:

1. Coverage: does DepChain miss anything the baseline finds (and why)?
2. Added value: for the same advisories, what does DepChain add (ranking by
   node role, called-or-not evidence for Go, real vulnerabilities separated
   from RustSec warnings, upgrade comparison)?

The scan runs in a sandbox with network access (api.osv.dev), the source
volume mounted read-only, no capabilities and a read-only root filesystem.
Call analysis is off, so the baseline is the plain lock-file scan.

Only a compact summary of OSV-Scanner's output is stored (package, version,
advisory group ids and aliases, max severity, informational kind), never the
raw multi-megabyte JSON.
"""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from app.db.models import (
    Dependency,
    DependencyVersion,
    Finding,
    Release,
    RiskScore,
    Scan,
    Vulnerability,
)
from app.db.session import SessionLocal
from app.pipeline import fetch, vuln_match

logger = logging.getLogger(__name__)

STATUS_RUNNING = "running"
STATUS_SUCCEEDED = "succeeded"
STATUS_FAILED = "failed"

OSV_SCANNER_IMAGE = "depchain-osv-scanner:latest"
OSV_SCANNER_VERSION = "v2.8.1"
TIMEOUT_SECONDS = 600
MEMORY_LIMIT = "1g"
UID = 65532
LOG_TAIL_CHARS = 2000
HIGH = 7.0

LOCKFILES = {"go_modules": "go.mod", "cargo": "Cargo.lock"}


class BaselineError(RuntimeError):
    """OSV-Scanner could not run or its output could not be read."""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def lockfile_for(dependency_manager: str | None) -> str:
    try:
        return LOCKFILES[dependency_manager or ""]
    except KeyError:
        raise BaselineError(
            f"no baseline for dependency manager {dependency_manager!r} "
            f"(supported: {', '.join(sorted(LOCKFILES))})"
        ) from None


def container_kwargs(scan_id: int, lockfile: str) -> dict[str, Any]:
    return dict(
        command=["scan", "source", "--format", "json", "--no-call-analysis=all",
                 "-L", f"/src/repo/{lockfile}"],
        volumes={fetch.output_volume_name(scan_id): {"bind": "/src", "mode": "ro"}},
        detach=True,
        user=f"{UID}:{UID}",
        environment={"HOME": "/tmp"},
        cap_drop=["ALL"],
        security_opt=["no-new-privileges"],
        read_only=True,
        tmpfs={"/tmp": f"rw,size=256m,uid={UID},gid={UID}"},
        mem_limit=MEMORY_LIMIT,
        pids_limit=256,
        working_dir="/src/repo",
        labels={"depchain.step": "osv-scanner"},
    )


def run_osv_scanner(scan_id: int, lockfile: str, docker_client: Any) -> str:
    """Run the sandbox; return OSV-Scanner's JSON stdout."""
    try:
        docker_client.images.get(OSV_SCANNER_IMAGE)
    except Exception as exc:  # noqa: BLE001
        raise BaselineError(
            f"sandbox image {OSV_SCANNER_IMAGE} is missing. Build it once with: "
            f"docker build -t {OSV_SCANNER_IMAGE} scanner_sandbox/osv-scanner"
        ) from exc
    name = f"depchain-osv-scanner-{scan_id}"
    try:
        docker_client.containers.get(name).remove(force=True)
    except Exception:  # noqa: BLE001 - no stale container
        pass
    container = docker_client.containers.run(OSV_SCANNER_IMAGE, name=name,
                                             **container_kwargs(scan_id, lockfile))
    try:
        try:
            result = container.wait(timeout=TIMEOUT_SECONDS)
        except Exception as exc:  # noqa: BLE001
            try:
                container.kill()
            except Exception:  # noqa: BLE001
                pass
            raise BaselineError(f"OSV-Scanner exceeded the {TIMEOUT_SECONDS}s timeout") from exc
        code = result.get("StatusCode") if isinstance(result, dict) else getattr(result, "StatusCode", None)
        stdout = container.logs(stdout=True, stderr=False).decode("utf-8", errors="replace")
        # 0 = nothing found, 1 = vulnerabilities found; anything else is an error
        # (128 = no packages found, 127 = general error).
        if code not in (0, 1):
            stderr = container.logs(stdout=False, stderr=True).decode("utf-8", errors="replace")
            hint = " (no packages found in the lock file)" if code == 128 else ""
            raise BaselineError(f"OSV-Scanner exited with code {code}{hint}: {stderr[-LOG_TAIL_CHARS:]}")
        return stdout
    finally:
        try:
            container.remove(force=True)
        except Exception:  # noqa: BLE001
            pass


def _severity(value: Any) -> float | None:
    try:
        return float(value) if value not in (None, "") else None
    except (TypeError, ValueError):
        return None


def parse_output(text: str) -> list[dict[str, Any]]:
    """One entry per (package, advisory group) in OSV-Scanner's JSON output.

    OSV-Scanner groups aliases of one advisory (CVE, GHSA, RUSTSEC, GO ids) into
    a "group"; that group is its unit of counting, so it is ours for the
    baseline too.
    """
    start = text.find("{")
    if start < 0:
        raise BaselineError("OSV-Scanner printed no JSON")
    try:
        document, _ = json.JSONDecoder().raw_decode(text[start:])
    except json.JSONDecodeError as exc:
        raise BaselineError(f"OSV-Scanner output is not valid JSON: {exc}") from exc
    entries: list[dict[str, Any]] = []
    for source in document.get("results") or []:
        for package in source.get("packages") or []:
            info = package.get("package") or {}
            records = {v.get("id"): v for v in package.get("vulnerabilities") or [] if isinstance(v, dict)}
            for group in package.get("groups") or []:
                ids = [i for i in group.get("ids") or [] if isinstance(i, str)]
                aliases = sorted({*ids, *(a for a in group.get("aliases") or [] if isinstance(a, str))})
                kinds = {vuln_match.advisory_kind(records.get(i)) for i in ids if i in records}
                informational = sorted(k for k in kinds if k != vuln_match.KIND_VULNERABILITY)
                entries.append({
                    "ecosystem": info.get("ecosystem"),
                    "name": info.get("name"),
                    "version": info.get("version"),
                    "ids": ids,
                    "aliases": aliases,
                    "max_severity": _severity(group.get("max_severity")),
                    "kind": informational[0] if informational else vuln_match.KIND_VULNERABILITY,
                })
    return entries


# ---------------------------------------------------------------------------
# Comparison (pure)
# ---------------------------------------------------------------------------

def _version(v: str | None) -> str:
    return (v or "").removeprefix("v")


def _is_stdlib(name: str | None) -> bool:
    return name in ("stdlib", "toolchain")


def _best_match(ids: set[str], group_ids: set[str], pool: list[dict[str, Any]],
                taken: set[int]) -> dict[str, Any] | None:
    """The DepChain advisory a group stands for.

    Preference: a direct id match (the group's own ids against the advisory's
    OSV id or CVE), then any alias overlap; within each, advisories not yet
    matched by another group come first.
    """
    def direct(d):
        return bool((group_ids | ids) & set(d.get("primary") or d["ids"]))
    for test in (direct, lambda d: bool(ids & set(d["ids"]))):
        free = [d for d in pool if test(d) and id(d) not in taken]
        if free:
            return free[0]
        used = [d for d in pool if test(d)]
        if used:
            return used[0]
    return None


def compare(baseline: list[dict[str, Any]], depchain: list[dict[str, Any]]) -> dict[str, Any]:
    """Match OSV-Scanner groups with DepChain advisories by package and alias.

    ``depchain`` holds one entry per (dependency version, advisory) with keys
    name, version, advisory_key, ids (osv id, CVE and aliases), kind,
    final_score (None when unscored). Standard-library groups are counted
    apart: DepChain reports Go standard-library advisories through govulncheck,
    not through the SBOM.
    """
    by_pkg: dict[tuple[str, str], list[dict[str, Any]]] = {}
    by_name: dict[str, list[dict[str, Any]]] = {}
    for d in depchain:
        by_pkg.setdefault((d["name"], _version(d["version"])), []).append(d)
        by_name.setdefault(d["name"], []).append(d)

    matched_depchain: set[int] = set()
    both: list[dict[str, Any]] = []
    only_baseline: list[dict[str, Any]] = []
    stdlib = version_mismatch = 0
    for b in baseline:
        if _is_stdlib(b["name"]):
            stdlib += 1
            continue
        ids = set(b["aliases"])
        hit = None
        for pool, mismatch in ((by_pkg.get((b["name"], _version(b["version"])), []), False),
                               (by_name.get(b["name"], []), True)):
            hit = _best_match(ids, set(b["ids"]), pool, matched_depchain)
            if hit is not None:
                version_mismatch += mismatch
                break
        if hit is None:
            only_baseline.append(b)
            continue
        matched_depchain.add(id(hit))
        both.append({**b, "advisory_key": hit["advisory_key"], "depchain_kind": hit["kind"],
                     "depchain_score": hit["final_score"]})
    only_depchain = [d for d in depchain if id(d) not in matched_depchain]

    non_stdlib = [b for b in baseline if not _is_stdlib(b["name"])]
    def kinds(items, key="kind"):
        out: dict[str, int] = {}
        for i in items:
            out[i[key]] = out.get(i[key], 0) + 1
        return dict(sorted(out.items()))
    return {
        "osv_scanner": {
            "advisories": len(non_stdlib),
            "stdlib_excluded": stdlib,
            "severity_7_or_higher": sum(1 for b in non_stdlib if (b["max_severity"] or 0) >= HIGH),
            "no_severity": sum(1 for b in non_stdlib if b["max_severity"] is None),
            "by_kind": kinds(non_stdlib),
        },
        "depchain": {
            "advisories": len(depchain),
            "scored": sum(1 for d in depchain if d["final_score"] is not None),
            "risk_7_or_higher": sum(1 for d in depchain if (d["final_score"] or 0) >= HIGH),
            "by_kind": kinds(depchain),
        },
        "overlap": {
            "both": len(both),
            "only_osv_scanner": len(only_baseline),
            "only_depchain": len(only_depchain),
            "matched_with_different_version": version_mismatch,
        },
        "only_osv_scanner": [
            {k: b[k] for k in ("name", "version", "ids", "max_severity", "kind")} for b in only_baseline
        ],
        "only_depchain": [
            {k: d[k] for k in ("name", "version", "advisory_key", "kind", "final_score")} for d in only_depchain
        ],
    }


def depchain_advisories(db: Session, scan_id: int) -> list[dict[str, Any]]:
    """Every finding of the scan, one per (dependency version, advisory), with its best score."""
    rows = (
        db.query(Finding.dependency_version_id, Dependency.package_name, DependencyVersion.version,
                 Vulnerability.osv_id, Vulnerability.cve_id, Vulnerability.source_json,
                 RiskScore.final_score)
        .join(Vulnerability, Vulnerability.id == Finding.vulnerability_id)
        .join(DependencyVersion, DependencyVersion.id == Finding.dependency_version_id)
        .join(Dependency, Dependency.id == DependencyVersion.dependency_id)
        .outerjoin(RiskScore, RiskScore.finding_id == Finding.id)
        .filter(Finding.scan_id == scan_id)
        .all()
    )
    kinds = vuln_match.effective_kinds([(dv, osv, src) for dv, _n, _v, osv, _c, src, _s in rows])
    merged: dict[tuple[int, str], dict[str, Any]] = {}
    for dv, name, version, osv_id, cve_id, source, score in rows:
        key = (dv, vuln_match.advisory_key(cve_id, osv_id, source))
        entry = merged.setdefault(key, {
            "name": name, "version": version, "advisory_key": key[1],
            "ids": set(), "kind": vuln_match.KIND_VULNERABILITY, "final_score": None,
        })
        # Aliases only: "related" names a *different* advisory, and matching on it
        # pairs an OSV-Scanner group with the wrong DepChain advisory.
        aliases = {a for a in (source or {}).get("aliases") or [] if isinstance(a, str)} \
            if isinstance(source, dict) else set()
        entry["ids"].update({osv_id, cve_id} | aliases)
        entry["primary"] = entry.get("primary", set()) | {osv_id, cve_id}
        entry["ids"].discard(None)
        if kinds[(dv, osv_id)] != vuln_match.KIND_VULNERABILITY:
            entry["kind"] = kinds[(dv, osv_id)]
        if score is not None and (entry["final_score"] is None or score > entry["final_score"]):
            entry["final_score"] = float(score)
    return sorted(merged.values(), key=lambda e: (e["name"], e["version"], e["advisory_key"]))


# ---------------------------------------------------------------------------
# Phase
# ---------------------------------------------------------------------------

def baseline_state(scan: Scan) -> dict[str, Any]:
    return dict((scan.config_json or {}).get("baseline") or {})


def _save(db: Session, scan: Scan, state: dict[str, Any]) -> None:
    config_json = dict(scan.config_json or {})
    config_json["baseline"] = state
    scan.config_json = config_json
    db.commit()


def is_running(state: dict[str, Any], now: datetime | None = None) -> bool:
    if state.get("status") != STATUS_RUNNING:
        return False
    try:
        updated = datetime.fromisoformat(state.get("updated_at"))
    except (TypeError, ValueError):
        return False
    now = now or datetime.now(timezone.utc)
    return (now - updated).total_seconds() < TIMEOUT_SECONDS + 300


def run_baseline(scan_id: int, docker_client: Any = None) -> dict[str, Any]:
    """Run OSV-Scanner for a fetched scan and store a compact summary."""
    db = SessionLocal()
    try:
        scan = db.get(Scan, scan_id)
        if scan is None:
            raise LookupError(f"scan {scan_id} not found")
        release = db.get(Release, scan.release_id)
        try:
            if scan.status != fetch.STATUS_SUCCEEDED:
                raise BaselineError(f"scan {scan_id} is '{scan.status}'; a succeeded fetch is required")
            lockfile = lockfile_for(getattr(release.client, "dependency_manager", None))
        except BaselineError as exc:
            state = {"status": STATUS_FAILED, "failure_reason": str(exc), "updated_at": _now()}
            _save(db, scan, state)
            return state
        _save(db, scan, {"status": STATUS_RUNNING, "lockfile": lockfile, "updated_at": _now()})
    finally:
        db.close()

    entries: list[dict[str, Any]] | None = None
    error: str | None = None
    try:
        if docker_client is None:
            docker_client = fetch._docker_client()
        entries = parse_output(run_osv_scanner(scan_id, lockfile, docker_client))
    except BaselineError as exc:
        error = str(exc)
    except Exception as exc:  # noqa: BLE001 - never leave the phase 'running'
        logger.exception("OSV-Scanner baseline failed for scan %s", scan_id)
        error = f"OSV-Scanner baseline failed: {type(exc).__name__}: {exc}"

    db = SessionLocal()
    try:
        scan = db.get(Scan, scan_id)
        if error is not None:
            state = {"status": STATUS_FAILED, "lockfile": lockfile, "failure_reason": error,
                     "updated_at": _now()}
        else:
            state = {"status": STATUS_SUCCEEDED, "lockfile": lockfile, "tool": "osv-scanner",
                     "tool_version": OSV_SCANNER_VERSION, "call_analysis": False,
                     "entries": entries, "updated_at": _now()}
        _save(db, scan, state)
        return state
    finally:
        db.close()
