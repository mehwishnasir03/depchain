"""Reachability: which known Go vulnerabilities does the node's code actually call?

Runs Go's official ``govulncheck`` (source mode, symbol level) over a scan's
fetched source tree, as independent evidence beside DepChain's own score.

How it runs (offline and sandboxed):

1. ``vulndb.sync`` downloads the Go vulnerability database zip and copies it
   into a Docker volume. If the download fails but an earlier copy exists, that
   copy is used and a warning is recorded.
2. The govulncheck container runs with **no network**, a read-only root file
   system, no capabilities, ``no-new-privileges``, memory/PID/time limits, and
   ``-db file:///vulndb``. Go modules come from the shared module cache that the
   import-graph step already filled (``GOPROXY=off``): run the structure step
   first.

govulncheck's JSON has no "level" field. Following its documentation, the
level of a finding is read from the first frame of its trace: a function means
"symbol" (the vulnerable code is called), a package without a function means
"package" (imported, not called), and a module alone means "module" (required,
not imported). Each advisory keeps its highest level.

If govulncheck cannot run, the phase is recorded as ``unavailable`` with the
reason, and no results are stored: "could not check" is never shown as
"nothing reachable". Results go to ``scans.config_json['govulncheck']``;
re-running replaces them.
"""

from __future__ import annotations

import hashlib
import json
import logging
from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from app.core.config import settings

from app.db.models import Scan
from app.db.session import SessionLocal
from app.pipeline import fetch, vulndb
from app.pipeline.go_graph import CACHE_MOUNT_PATH, GO_CACHE_VOLUME, GoMetadata

logger = logging.getLogger(__name__)

REACHABILITY_STATUS_PENDING = "pending"
REACHABILITY_STATUS_RUNNING = "running"
REACHABILITY_STATUS_SUCCEEDED = "succeeded"
REACHABILITY_STATUS_UNAVAILABLE = "unavailable"
REACHABILITY_STATUS_FAILED = "failed"

GOVULNCHECK_IMAGE = "depchain-govulncheck:latest"
GOVULNCHECK_TIMEOUT_SECONDS = 900
GOVULNCHECK_PIDS_LIMIT = 256
GOVULNCHECK_UID = 65532
DEFAULT_PATTERN = "./..."
ALLOWED_PATTERN_CHARS = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789./_-")
MAX_SYMBOLS = 10
LOG_TAIL_CHARS = 2000

LEVEL_RANK = {"module": 0, "package": 1, "symbol": 2}


class ReachabilityError(RuntimeError):
    """govulncheck could not be run or its output could not be read."""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def validate_pattern(pattern: str) -> str:
    """Only plain Go package patterns such as ./... or ./cmd/geth are allowed."""
    body = pattern[:-4] if pattern.endswith("/...") else pattern
    if (not (body == "." or body.startswith("./")) or ".." in body or "//" in body
            or not set(pattern) <= ALLOWED_PATTERN_CHARS or len(pattern) > 200):
        raise ValueError(f"not an allowed Go package pattern: {pattern!r}")
    return pattern


def reachability_state(scan: Any) -> dict[str, Any]:
    """The recorded reachability-phase state, for API responses."""
    return dict((scan.config_json or {}).get("govulncheck") or {})


# ---------------------------------------------------------------------------
# Pure parsing
# ---------------------------------------------------------------------------

def _objects(text: str) -> list[Any]:
    """Split govulncheck's stream of concatenated (pretty-printed) JSON objects."""
    decoder = json.JSONDecoder()
    out: list[Any] = []
    i, n = 0, len(text)
    while i < n:
        while i < n and text[i].isspace():
            i += 1
        if i >= n:
            break
        try:
            obj, end = decoder.raw_decode(text, i)
        except json.JSONDecodeError as exc:
            raise ReachabilityError(f"govulncheck output is not valid JSON near offset {i}") from exc
        out.append(obj)
        i = end
    return out


def finding_level(finding: dict[str, Any]) -> str:
    """Level of one govulncheck finding, from the first frame of its trace."""
    trace = finding.get("trace") or []
    first = trace[0] if trace and isinstance(trace[0], dict) else {}
    if first.get("function"):
        return "symbol"
    if first.get("package"):
        return "package"
    return "module"


def _symbol(frame: dict[str, Any]) -> str | None:
    func = frame.get("function")
    if not func:
        return None
    receiver = (frame.get("receiver") or "").lstrip("*")
    package = frame.get("package") or ""
    name = f"{receiver}.{func}" if receiver else func
    return f"{package}.{name}" if package else name


STDLIB_MODULES = ("stdlib", "toolchain")


def source_of(result: dict[str, Any]) -> str:
    """'stdlib' for Go standard-library advisories, else 'library'.

    Standard-library results depend on the Go version that builds the code
    (in DepChain: the sandbox image's Go), not on the client's dependencies,
    so they are reported apart from third-party library results.
    """
    return "stdlib" if any(m in STDLIB_MODULES for m in result.get("modules") or []) else "library"


def counts_by_source(results: dict[str, dict[str, Any]]) -> dict[str, dict[str, int]]:
    """Advisory counts per level, split into 'library' and 'stdlib'."""
    out = {src: {lvl: 0 for lvl in LEVEL_RANK} for src in ("library", "stdlib")}
    for r in results.values():
        out[source_of(r)][r.get("level", "module")] += 1
    return out


def run_status(state: dict[str, Any], pattern: str) -> str | None:
    """Status of one pattern's run (the top-level status belongs to the latest run)."""
    if state.get("pattern") == pattern:
        return state.get("status")
    if pattern in (state.get("runs") or {}):
        return REACHABILITY_STATUS_SUCCEEDED
    return None


def parse_output(text: str) -> dict[str, Any]:
    """Parse govulncheck ``-format=json`` output into per-advisory results."""
    config: dict[str, Any] = {}
    aliases: dict[str, list[str]] = {}
    results: dict[str, dict[str, Any]] = {}
    finding_count = 0

    for obj in _objects(text):
        if not isinstance(obj, dict):
            continue
        if isinstance(obj.get("config"), dict):
            config = obj["config"]
        elif isinstance(obj.get("osv"), dict):
            osv = obj["osv"]
            if osv.get("id"):
                aliases[osv["id"]] = list(osv.get("aliases") or [])
        elif isinstance(obj.get("finding"), dict):
            finding = obj["finding"]
            osv_id = finding.get("osv")
            if not osv_id:
                continue
            finding_count += 1
            level = finding_level(finding)
            entry = results.setdefault(osv_id, {"level": "module", "symbols": [],
                                                "modules": [], "fixed_version": None})
            if LEVEL_RANK[level] > LEVEL_RANK[entry["level"]]:
                entry["level"] = level
            first = (finding.get("trace") or [{}])[0] or {}
            module = first.get("module")
            if module and module not in entry["modules"]:
                entry["modules"].append(module)
            if finding.get("fixed_version"):
                entry["fixed_version"] = finding["fixed_version"]
            if level == "symbol":
                sym = _symbol(first)
                if sym and sym not in entry["symbols"] and len(entry["symbols"]) < MAX_SYMBOLS:
                    entry["symbols"].append(sym)

    for osv_id, entry in results.items():
        entry["aliases"] = aliases.get(osv_id, [])
    counts = {lvl: sum(1 for r in results.values() if r["level"] == lvl) for lvl in LEVEL_RANK}
    return {
        "config": config,
        "results": results,
        "counts": {
            "osv_count": len(results),
            "finding_count": finding_count,
            "symbol_level_count": counts["symbol"],
            "package_level_count": counts["package"],
            "module_level_count": counts["module"],
        },
    }


# ---------------------------------------------------------------------------
# Container run
# ---------------------------------------------------------------------------

def container_kwargs(scan_id: int, pattern: str) -> dict[str, Any]:
    """Docker settings for the analysis container (exposed for tests)."""
    return dict(
        entrypoint=["govulncheck"],
        command=["-db", f"file://{vulndb.VULNDB_MOUNT_PATH}", "-format=json",
                 "-mode=source", "-scan=symbol", pattern],
        volumes={
            fetch.output_volume_name(scan_id): {"bind": "/src", "mode": "ro"},
            GO_CACHE_VOLUME: {"bind": CACHE_MOUNT_PATH, "mode": "ro"},
            vulndb.VULNDB_VOLUME: {"bind": vulndb.VULNDB_MOUNT_PATH, "mode": "ro"},
        },
        detach=True,
        user=f"{GOVULNCHECK_UID}:{GOVULNCHECK_UID}",
        environment={
            "HOME": "/tmp",
            "GOMODCACHE": CACHE_MOUNT_PATH,
            "GOCACHE": "/tmp/.cache/go-build",
            "GOFLAGS": "-mod=readonly",
            "GOPROXY": "off",
            "GOSUMDB": "off",
            "GOTOOLCHAIN": "local",
            "CGO_ENABLED": "0",
        },
        cap_drop=["ALL"],
        security_opt=["no-new-privileges"],
        read_only=True,
        tmpfs={"/tmp": f"rw,size=512m,uid={GOVULNCHECK_UID},gid={GOVULNCHECK_UID}"},
        mem_limit=settings.GOVULNCHECK_MEMORY_LIMIT,
        pids_limit=GOVULNCHECK_PIDS_LIMIT,
        network_mode="none",
        working_dir="/src/repo",
        labels={"depchain.step": "govulncheck"},
    )


def container_name(scan_id: int, pattern: str) -> str:
    """One container per (scan, pattern), so two patterns never replace each other."""
    return f"depchain-govulncheck-{scan_id}-{hashlib.sha1(pattern.encode()).hexdigest()[:8]}"


def is_running(state: dict[str, Any], now: datetime | None = None) -> bool:
    """True while a run is in progress (a run older than its timeout counts as dead)."""
    if state.get("status") != REACHABILITY_STATUS_RUNNING:
        return False
    try:
        updated = datetime.fromisoformat(state.get("updated_at"))
    except (TypeError, ValueError):
        return False
    now = now or datetime.now(timezone.utc)
    return (now - updated).total_seconds() < GOVULNCHECK_TIMEOUT_SECONDS + 300


def _ensure_image(docker_client: Any) -> None:
    try:
        docker_client.images.get(GOVULNCHECK_IMAGE)
    except Exception as exc:  # noqa: BLE001
        raise ReachabilityError(
            f"sandbox image {GOVULNCHECK_IMAGE} is missing. Build it once with: "
            f"docker build -t {GOVULNCHECK_IMAGE} scanner_sandbox/govulncheck"
        ) from exc


def run_govulncheck(scan_id: int, pattern: str, docker_client: Any) -> str:
    """Run the analysis container; return its JSON stdout."""
    name = container_name(scan_id, pattern)
    try:
        docker_client.containers.get(name).remove(force=True)
    except Exception:  # noqa: BLE001 - no stale container
        pass
    container = docker_client.containers.run(GOVULNCHECK_IMAGE, name=name,
                                             **container_kwargs(scan_id, pattern))
    try:
        try:
            result = container.wait(timeout=GOVULNCHECK_TIMEOUT_SECONDS)
        except Exception as exc:  # noqa: BLE001
            try:
                container.kill()
            except Exception:  # noqa: BLE001
                pass
            raise ReachabilityError(
                f"govulncheck exceeded the {GOVULNCHECK_TIMEOUT_SECONDS}s timeout"
            ) from exc
        code = result.get("StatusCode") if isinstance(result, dict) else getattr(result, "StatusCode", None)
        stdout = container.logs(stdout=True, stderr=False).decode("utf-8", errors="replace")
        if code not in (0, 3):  # 3 = vulnerabilities found (text mode); JSON mode exits 0
            stderr = container.logs(stdout=False, stderr=True).decode("utf-8", errors="replace")
            hint = ""
            if code == 137:
                hint = (f" (the container was killed, usually for running out of memory: "
                        f"limit is {settings.GOVULNCHECK_MEMORY_LIMIT}; raise "
                        f"GOVULNCHECK_MEMORY_LIMIT or the memory given to Docker/WSL)")
            elif "GOPROXY=off" in stderr or "module lookup disabled" in stderr:
                hint = " (modules missing from the cache: run POST /scans/{id}/structure first)"
            raise ReachabilityError(
                f"govulncheck exited with code {code}{hint}: {stderr[-LOG_TAIL_CHARS:]}"
            )
        return stdout
    finally:
        try:
            container.remove(force=True)
        except Exception:  # noqa: BLE001
            pass


# ---------------------------------------------------------------------------
# Phase
# ---------------------------------------------------------------------------

_SUMMARY_KEYS = ("results", "counts", "tool_version", "db_last_modified", "warnings")


def _kept(previous: dict[str, Any]) -> dict[str, Any]:
    """What survives a new run: earlier successful runs and their summary.

    Anything else (old warnings, an old failure reason, fields from the older
    single-run format) is dropped so it cannot be mistaken for the new run.
    """
    runs = previous.get("runs") or {}
    kept: dict[str, Any] = {"runs": runs} if runs else {}
    if DEFAULT_PATTERN in runs:
        kept.update({k: runs[DEFAULT_PATTERN].get(k) for k in _SUMMARY_KEYS})
    return kept


def _save(db: Session, scan: Scan, state: dict[str, Any]) -> None:
    config_json = dict(scan.config_json or {})
    config_json["govulncheck"] = state
    scan.config_json = config_json
    db.commit()


def assign_reachability(
    scan_id: int,
    *,
    pattern: str = DEFAULT_PATTERN,
    docker_client: Any | None = None,
    vulndb_transport: Any | None = None,
    metadata: GoMetadata | None = None,  # kept for call compatibility; unused
) -> dict[str, Any] | None:
    pattern = validate_pattern(pattern)
    db = SessionLocal()
    try:
        scan = db.get(Scan, scan_id)
        if scan is None:
            return None
        kept = _kept(reachability_state(scan))
        if scan.status != fetch.STATUS_SUCCEEDED:
            state = {**kept, "status": REACHABILITY_STATUS_FAILED, "updated_at": _now(),
                     "failure_reason": f"scan {scan_id} is '{scan.status}'; a succeeded fetch is required"}
            _save(db, scan, state)
            return state
        _save(db, scan, {**kept, "status": REACHABILITY_STATUS_RUNNING,
                         "pattern": pattern, "updated_at": _now()})
    finally:
        db.close()

    # Docker work happens with no database session open.
    warnings: list[str] = []
    db_info: dict[str, Any] | None = None
    parsed: dict[str, Any] | None = None
    error: str | None = None
    started = _now()
    try:
        client = docker_client if docker_client is not None else fetch._docker_client()
        _ensure_image(client)
        try:
            db_info = vulndb.sync(client, GOVULNCHECK_IMAGE, transport=vulndb_transport).as_dict()
        except Exception as exc:  # noqa: BLE001
            warnings.append(f"vulnerability database not refreshed ({exc}); "
                            "using the copy from an earlier run if there is one")
        parsed = parse_output(run_govulncheck(scan_id, pattern, client))
    except Exception as exc:  # noqa: BLE001
        error = str(exc)
        logger.warning("Scan %s: govulncheck unavailable (%s)", scan_id, error)

    db = SessionLocal()
    try:
        scan = db.get(Scan, scan_id)
        kept = _kept(reachability_state(scan))
        runs = dict(kept.get("runs") or {})
        if error is not None:
            state = {**kept, "status": REACHABILITY_STATUS_UNAVAILABLE,
                     "pattern": pattern, "updated_at": _now(),
                     "failure_reason": error[:8000], "warnings": warnings}
            _save(db, scan, state)
            return state
        cfg = parsed["config"]
        run = {
            "pattern": pattern,
            "started_at": started,
            "completed_at": _now(),
            "tool_version": cfg.get("scanner_version"),
            "go_version": cfg.get("go_version"),
            "scan_level": cfg.get("scan_level"),
            "db_last_modified": cfg.get("db_last_modified"),
            "vulndb": db_info,
            "counts": parsed["counts"],
            "results": parsed["results"],
            "warnings": warnings,
        }
        runs[pattern] = run
        state = {
            "status": REACHABILITY_STATUS_SUCCEEDED,
            "updated_at": _now(),
            "pattern": pattern,
            "runs": runs,
            # The whole-repository run is the one other tools read.
            **({k: runs[DEFAULT_PATTERN].get(k) for k in _SUMMARY_KEYS}
               if DEFAULT_PATTERN in runs else {}),
        }
        _save(db, scan, state)
        return state
    except Exception:  # noqa: BLE001 - never leave the phase 'running'
        db.rollback()
        logger.exception("Reachability failed for scan %s", scan_id)
        scan = db.get(Scan, scan_id)
        if scan is not None:
            _save(db, scan, {**reachability_state(scan), "status": REACHABILITY_STATUS_FAILED,
                             "updated_at": _now(), "failure_reason": "reachability evaluation failed"})
        return None
    finally:
        db.close()
