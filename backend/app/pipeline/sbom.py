"""SBOM pipeline: run Syft over a fetched source volume, store the result.

This runs alongside the fetch pipeline, which must not change. Given a scan
whose fetch already succeeded, this launches a throwaway Syft container that
mounts that scan's source volume **read-only**, captures CycloneDX JSON from its
stdout, hashes it, stores it in ``sboms``, and parses it into the dependency
tables.

Syft is a trusted tool, but it parses files from a repository we do not control,
so the container gets the same defence-in-depth treatment as the fetch sandbox
plus one stronger property: it needs no network at all to analyse a directory,
so networking is disabled outright.

Syft's JSON is collected from stdout rather than an output volume on purpose:
the backend reaches the Docker daemon only through its socket, so it cannot read
a named volume's files directly. stdout is the only channel available to it.
"""

import hashlib
import json
import logging
import time
from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from app.db.models import Dependency, DependencyVersion, ReleaseDependency, Sbom, Scan
from app.pipeline import cargo_graph, go_graph, gradle_graph, java_dist, parse_sbom
from app.pipeline.fetch import (
    FETCH_IMAGE,
    STATUS_FAILED,
    STATUS_SUCCEEDED,
    _docker_client,
    _ensure_image,
    _remove_stale_container,
    _stop_container,
    _tail_logs,
    _wait_for_exit,
    output_volume_name,
)
from app.pipeline.parse_sbom import SBOM_FORMAT, ParseResult

try:  # Keep the API importable without the SDK installed.
    import docker
    from docker.errors import DockerException
except ImportError:  # pragma: no cover - exercised only in a broken image
    docker = None

    class DockerException(Exception):
        pass


logger = logging.getLogger(__name__)

# Sandbox image built from scanner_sandbox/sbom, pinned to the Syft release that
# this pipeline was verified against (v1.54.0).
SBOM_IMAGE = "depchain-sbom:latest"
SYFT_VERSION = "1.54.0"

# Analysing a large tree takes minutes at worst; bound it so a stuck container
# cannot hold a background task open forever, matching the fetch step.
SBOM_TIMEOUT_SECONDS = 300

SBOM_MEMORY_LIMIT = "512m"
SBOM_PIDS_LIMIT = 128

# Where the fetched source is mounted read-only inside the Syft container.
SOURCE_MOUNT_PATH = "/src"
REPO_SUBDIR = "repo"

# uid/gid of the "nonroot" user baked into anchore/syft. The /tmp tmpfs is
# created with the same ids so Syft's cache directory is writable.
SBOM_UID = 65532
SBOM_GID = 65532

# Syft emits 200+ components for a large project; the document is a few hundred
# KB, so this only guards against a runaway or wrong output format.
MAX_SBOM_BYTES = 32 * 1024 * 1024

# A real project like Geth yields ~200 components. Treat anything below this as a
# genuine failure rather than a legitimately empty SBOM.
MIN_EXPECTED_COMPONENTS = 1

SBOM_STATUS_PENDING = "pending"
SBOM_STATUS_RUNNING = "running"
SBOM_STATUS_SUCCEEDED = "succeeded"
SBOM_STATUS_FAILED = "failed"


class SbomError(RuntimeError):
    """Raised when an SBOM cannot be generated at all."""


def container_name(scan_id: int) -> str:
    return f"{output_volume_name(scan_id)}-syft"


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _record_state(
    db: Session,
    scan: Scan,
    status: str,
    *,
    failure_reason: str | None = None,
    **details: Any,
) -> None:
    """Record SBOM phase progress in ``scans.config_json``.

    ``scans.status`` deliberately keeps describing the *fetch*: it is the
    invariant the SBOM endpoint gates on, so overwriting it here would make a
    failed SBOM look like a failed fetch and block a legitimate retry.
    """
    config = dict(scan.config_json or {})
    sbom_state = dict(config.get("sbom") or {})
    sbom_state["status"] = status
    sbom_state["updated_at"] = _now().isoformat()
    if failure_reason is not None:
        sbom_state["failure_reason"] = failure_reason[:8000]
    sbom_state.update(details)
    config["sbom"] = sbom_state
    scan.config_json = config
    db.commit()


def _repo_module_name(repo_url: str) -> str:
    """``https://github.com/ethereum/go-ethereum`` -> ``github.com/ethereum/go-ethereum``.

    Returns the Go module path form (host included), because that is what
    ecosystem parsers put in the purl: Syft catalogues the scanned project
    itself as ``pkg:golang/github.com/ethereum/go-ethereum``, so a host-less
    ``ethereum/go-ethereum`` would never match and the project would be
    recorded as its own dependency.
    """
    trimmed = (repo_url or "").strip().rstrip("/")
    if trimmed.endswith(".git"):
        trimmed = trimmed[: -len(".git")]
    if "://" in trimmed:
        trimmed = trimmed.split("://", 1)[1]
    if trimmed.startswith("git@"):
        trimmed = trimmed[4:].replace(":", "/", 1)
    trimmed = trimmed.split("@")[-1]
    parts = [part for part in trimmed.split("/") if part]
    if len(parts) < 2:
        return ""
    host = parts[0].split(":", 1)[0]
    if not host or host == "localhost":
        return "/".join(parts[-2:])
    return "/".join([host, *parts[1:]])


def _self_module_names(repo_url: str) -> frozenset[str]:
    """Purl names that identify the scanned project itself.

    Both the host-qualified Go module path and the ``owner/repo`` short form
    are listed, because different producers emit one or the other. Matching
    is exact on purpose: a loose suffix match could swallow a legitimate
    dependency on a fork living under a longer path.
    """
    module = _repo_module_name(repo_url)
    if not module:
        return frozenset()
    names = {module}
    parts = module.split("/")
    if len(parts) > 2:
        names.add("/".join(parts[1:]))
    return frozenset(names)


def _validate_syft_document(
    raw_bytes: bytes,
) -> tuple[dict[str, Any], int, str | None]:
    """Decode Syft's stdout and sanity-check it is a real SBOM.

    Returns ``(document, component_count, syft_version)``.
    """
    if not raw_bytes.strip():
        raise SbomError("Syft produced no output at all")
    if len(raw_bytes) > MAX_SBOM_BYTES:
        raise SbomError(
            f"Syft output was {len(raw_bytes)} bytes, above the "
            f"{MAX_SBOM_BYTES} byte sanity limit"
        )
    try:
        document = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise SbomError(f"Syft output was not valid JSON: {exc}") from exc
    if not isinstance(document, dict):
        raise SbomError("Syft output was not a JSON object")

    bom_format = document.get("bomFormat")
    if bom_format != "CycloneDX":
        raise SbomError(
            f"expected a CycloneDX document, got bomFormat={bom_format!r}"
        )

    components = document.get("components") or []
    if not isinstance(components, list):
        raise SbomError("CycloneDX 'components' must be a list")
    if len(components) < MIN_EXPECTED_COMPONENTS:
        raise SbomError(
            f"Syft found {len(components)} components, which is not a plausible "
            "result for a real source tree. Treating this as a failure rather "
            "than an empty SBOM; check that the source volume is populated and "
            "that the release's manifest (go.mod/Cargo.toml/pom.xml) was fetched."
        )
    return document, len(components), parse_sbom.tool_version(document)


def generate_sbom(
    db: Session,
    scan: Scan,
    docker_client: Any = None,
) -> tuple[Sbom | None, ParseResult | None]:
    """Run Syft, store the SBOM, and parse it into the dependency tables.

    Returns ``(sbom_row, parse_result)``; ``(None, None)`` when the step failed,
    in which case the reason is on ``scans.config_json['sbom']``. Never raises
    for a generation failure: the outcome is always recorded.

    ``docker_client`` exists so tests can inject a fake instead of talking to
    the daemon.
    """
    scan_id = scan.id
    volume = output_volume_name(scan_id)
    name = container_name(scan_id)

    release = scan.release
    repo_url = release.client.repo_url
    version_tag = release.version_tag

    if scan.status != STATUS_SUCCEEDED:
        _record_state(
            db,
            scan,
            SBOM_STATUS_FAILED,
            failure_reason=(
                f"scan {scan_id} is '{scan.status}', not '{STATUS_SUCCEEDED}'; "
                "run the fetch step before generating an SBOM"
            ),
        )
        return None, None

    if release.client.dependency_manager == cargo_graph.CARGO_DEPENDENCY_MANAGER:
        return _generate_cargo_sbom(db, scan, docker_client, volume, repo_url, version_tag)

    # Java (Gradle) clients: Syft catalogues the runtime jars of the official
    # release image, copied to /src/lib, instead of the source tree.
    java = release.client.dependency_manager == java_dist.GRADLE_DEPENDENCY_MANAGER
    is_go = release.client.dependency_manager == "go_modules"
    client_slug = release.client.slug
    scan_target = (f"{SOURCE_MOUNT_PATH}/{java_dist.LIB_DIR_IN_VOLUME}" if java
                   else f"{SOURCE_MOUNT_PATH}/{REPO_SUBDIR}")
    java_state: dict[str, Any] | None = None

    _record_state(
        db,
        scan,
        SBOM_STATUS_RUNNING,
        started_at=_now().isoformat(),
        image=SBOM_IMAGE,
        syft_version=SYFT_VERSION,
        source_volume=volume,
        timeout_seconds=SBOM_TIMEOUT_SECONDS,
    )
    logger.info(
        "Scan %s: generating SBOM from volume %s with Syft %s",
        scan_id,
        volume,
        SYFT_VERSION,
    )

    if docker_client is None:
        try:
            docker_client = _docker_client()
        except Exception as exc:  # noqa: BLE001 - includes fetch.FetchError
            _record_state(db, scan, SBOM_STATUS_FAILED, failure_reason=str(exc))
            return None, None

    try:
        _ensure_image(docker_client, SBOM_IMAGE)
    except Exception as exc:  # noqa: BLE001
        _record_state(db, scan, SBOM_STATUS_FAILED, failure_reason=str(exc))
        return None, None

    # The source volume must already exist; creating it here would silently
    # produce an empty SBOM from an empty directory.
    try:
        docker_client.volumes.get(volume)
    except Exception as exc:  # noqa: BLE001
        _record_state(
            db,
            scan,
            SBOM_STATUS_FAILED,
            failure_reason=(
                f"source volume {volume} is not present ({type(exc).__name__}: "
                f"{exc}). Run the fetch step for this scan first."
            ),
        )
        return None, None

    if java:
        try:
            java_state = java_dist.copy_runtime_jars(
                docker_client, client_slug, version_tag, volume, FETCH_IMAGE
            )
        except Exception as exc:  # noqa: BLE001 - JavaDistError and docker errors
            _record_state(db, scan, SBOM_STATUS_FAILED,
                          failure_reason=f"could not get the release's runtime jars: {exc}")
            return None, None

    _remove_stale_container(docker_client, name)

    source_module = _repo_module_name(repo_url)
    container = None
    try:
        container = docker_client.containers.run(
            SBOM_IMAGE,
            command=[
                scan_target,
                "--source-name",
                source_module or version_tag,
                "--source-version",
                version_tag,
                "-o",
                "cyclonedx-json",
            ],
            # Read-only: Syft analyses the tree and never writes to it.
            volumes={volume: {"bind": SOURCE_MOUNT_PATH, "mode": "ro"}},
            detach=True,
            user=f"{SBOM_UID}:{SBOM_GID}",
            # Same hardening as the fetch sandbox. Syft analyses a local
            # directory, so unlike git fetch it needs no network at all.
            cap_drop=["ALL"],
            security_opt=["no-new-privileges"],
            read_only=True,
            # Syft copies each jar to a temporary file before reading it; with
            # a 32 MB /tmp, jars processed in parallel ran out of space and
            # were silently skipped (log4j-core among them). Java scans get a
            # larger /tmp and process one archive at a time.
            tmpfs={f"/tmp": (f"rw,size={java_dist.SYFT_TMPFS if java else '32m'},"
                             f"uid={SBOM_UID},gid={SBOM_GID}")},
            mem_limit=java_dist.SYFT_MEMORY_LIMIT if java else SBOM_MEMORY_LIMIT,
            memswap_limit=java_dist.SYFT_MEMORY_LIMIT if java else SBOM_MEMORY_LIMIT,
            pids_limit=SBOM_PIDS_LIMIT,
            network_mode="none",
            environment={
                "SYFT_CACHE_DIR": "/tmp/.cache",
                "SYFT_CHECK_FOR_APP_UPDATE": "false",
                "HOME": "/tmp",
                **({"SYFT_PARALLELISM": "1"} if java else {}),
            },
            labels={
                "depchain.scan_id": str(scan_id),
                "depchain.phase": "sbom",
            },
            name=name,
        )
    except Exception as exc:  # noqa: BLE001 - surface any SDK failure on the row
        _record_state(
            db,
            scan,
            SBOM_STATUS_FAILED,
            failure_reason=(
                f"could not start Syft container {name}: "
                f"{type(exc).__name__}: {exc}"
            ),
        )
        return None, None

    document: dict[str, Any] | None = None
    component_count = 0
    syft_reported_version: str | None = None
    try:
        exit_code, timed_out, wait_detail = _wait_for_exit(
            container, SBOM_TIMEOUT_SECONDS
        )

        if timed_out:
            _stop_container(container)
            _record_state(
                db,
                scan,
                SBOM_STATUS_FAILED,
                failure_reason=(
                    f"Syft container {name} exceeded the {SBOM_TIMEOUT_SECONDS}s "
                    f"timeout and was stopped. Last output:\n"
                    f"{_tail_logs(container)}"
                ),
            )
            return None, None

        if exit_code is None:
            _record_state(
                db,
                scan,
                SBOM_STATUS_FAILED,
                failure_reason=(
                    f"could not determine the exit code of {name} "
                    f"({wait_detail}). Last output:\n{_tail_logs(container)}"
                ),
            )
            return None, None

        if exit_code != 0:
            _record_state(
                db,
                scan,
                SBOM_STATUS_FAILED,
                failure_reason=(
                    f"Syft container {name} exited with code {exit_code} "
                    f"({wait_detail}). Last output:\n{_tail_logs(container)}"
                ),
            )
            return None, None

        raw = container.logs(stdout=True, stderr=False)
        if isinstance(raw, str):
            raw = raw.encode("utf-8")

        document, component_count, syft_reported_version = _validate_syft_document(
            raw
        )
    except SbomError as exc:
        _record_state(db, scan, SBOM_STATUS_FAILED, failure_reason=str(exc))
        return None, None
    except Exception as exc:  # noqa: BLE001 - row must never stay 'running'
        if container is not None:
            _stop_container(container)
        _record_state(
            db,
            scan,
            SBOM_STATUS_FAILED,
            failure_reason=(
                f"unexpected error while collecting Syft output: "
                f"{type(exc).__name__}: {exc}"
            ),
        )
        return None, None
    finally:
        if container is not None:
            try:
                container.remove(force=True)
            except Exception as exc:  # noqa: BLE001 - best effort cleanup
                logger.warning("Could not remove Syft container: %s", exc)

    assert document is not None  # narrowed by the control flow above

    # Hash the exact bytes Syft produced, before any re-serialisation.
    content_hash = hashlib.sha256(raw).hexdigest()

    existing = (
        db.query(Sbom)
        .filter(Sbom.scan_id == scan_id, Sbom.content_hash == content_hash)
        .first()
    )
    if existing is not None:
        _record_state(
            db,
            scan,
            SBOM_STATUS_SUCCEEDED,
            sbom_id=existing.id,
            content_hash=content_hash,
            component_count=component_count,
            syft_version=syft_reported_version,
            note="an identical SBOM was already stored for this scan",
        )
        logger.info(
            "Scan %s: SBOM already stored as %s (hash %s)",
            scan_id,
            existing.id,
            content_hash[:12],
        )
        return existing, None

    sbom = Sbom(
        scan_id=scan_id,
        format=SBOM_FORMAT,
        content_hash=content_hash,
        raw_sbom=document,
    )
    db.add(sbom)
    db.commit()
    db.refresh(sbom)

    scan.syft_version = syft_reported_version
    db.commit()

    exclude = _self_module_names(repo_url)
    parse_document = document
    first_party_jars = 0
    if java:
        kept = [c for c in document.get("components") or []
                if not java_dist.is_first_party(str(c.get("name") or ""), str(c.get("version") or ""),
                                                version_tag)]
        first_party_jars = len(document.get("components") or []) - len(kept)
        # Jars without Maven metadata get a guessed group ("core:core");
        # fill the real one from the build's own declarations where that is
        # unambiguous, so OSV is asked about the right package.
        declared: set[str] = set()
        try:
            declared = java_dist.declared_coordinates(
                gradle_graph.read_project(docker_client, volume, FETCH_IMAGE)
            )
        except Exception as exc:  # noqa: BLE001 - repair is best effort
            logger.warning("Scan %s: could not read Gradle declarations: %s", scan_id, exc)
        kept, repaired = java_dist.repair_groups(kept, declared)
        parse_document = {**document, "components": kept}
        java_state = {**(java_state or {}), "groups_repaired": repaired}
        try:
            jar_names = java_dist.list_jars(docker_client, volume, FETCH_IMAGE)
            java_state.update(java_dist.coverage(jar_names, document))
        except Exception as exc:  # noqa: BLE001 - coverage check is best effort
            logger.warning("Scan %s: could not list the copied jars: %s", scan_id, exc)
    try:
        result = parse_sbom.parse_sbom(
            db, scan_id, parse_document, exclude_purl_names=exclude
        )
    except parse_sbom.SbomParseError as exc:
        _record_state(
            db,
            scan,
            SBOM_STATUS_FAILED,
            sbom_id=sbom.id,
            content_hash=content_hash,
            failure_reason=f"stored SBOM could not be parsed: {exc}",
        )
        return None, None

    # Syft cannot supply a dependency graph, so the rows parsed above all carry
    # depth=-1. Go projects can be resolved properly from their module graph;
    # if that fails the SBOM is still valid and stays succeeded, it just keeps
    # the unknown-depth annotation.
    if is_go:
        go_state, go_warnings = _resolve_go_graph(
            db, scan, volume, repo_url, version_tag
        )
    else:
        go_state, go_warnings = None, []

    warnings = list(result.warnings)
    graph_available = result.graph_available
    if go_state is not None:
        warnings = list(go_warnings)
        graph_available = True
    else:
        # Keep the Go-graph failure reason. It is what explains a scan full of
        # depth=-1 rows, and it was previously dropped here whenever the graph
        # could not be resolved.
        warnings.extend(go_warnings)

    _record_state(
        db,
        scan,
        SBOM_STATUS_SUCCEEDED,
        sbom_id=sbom.id,
        content_hash=content_hash,
        component_count=component_count,
        syft_version=syft_reported_version,
        graph_available=graph_available,
        graph_source=(
            "cyclonedx" if result.graph_available else ("go-mod-graph" if go_state else None)
        ),
        parse=result.as_dict(),
        go_graph=go_state,
        warnings=warnings,
        **({"java_dist": {**java_state, "first_party_jars_excluded": first_party_jars}}
           if java_state else {}),
        **({"coverage_warning": (
            f"Syft catalogued {java_state['jars_catalogued']} of {java_state['jars_total']} jars; "
            f"not catalogued: {', '.join(java_state['jars_not_catalogued'][:10])}")}
           if java_state and java_state.get("jars_not_catalogued") else {}),
    )
    logger.info(
        "Scan %s: SBOM %s stored (%s, %d components); %d dependencies, "
        "%d versions, graph_available=%s",
        scan_id,
        sbom.id,
        content_hash[:12],
        component_count,
        result.dependencies,
        result.dependency_versions,
        result.graph_available,
    )
    for warning in result.warnings:
        logger.warning("Scan %s: %s", scan_id, warning)

    return sbom, result


def _generate_cargo_sbom(
    db: Session,
    scan: Scan,
    docker_client: Any,
    volume: str,
    repo_url: str,
    version_tag: str,
) -> tuple[Sbom | None, ParseResult | None]:
    """Rust clients: build the SBOM from the workspace's root ``Cargo.lock``.

    See ``cargo_graph`` for why Syft is not used here. The document is a
    normal CycloneDX SBOM, stored and parsed exactly like Syft's, and it
    carries the dependency graph, so depth and directness are known.
    """
    scan_id = scan.id
    generator = f"{cargo_graph.GENERATOR_NAME} {cargo_graph.GENERATOR_VERSION}"
    _record_state(
        db, scan, SBOM_STATUS_RUNNING,
        started_at=_now().isoformat(), generator=generator, source_volume=volume,
    )
    try:
        if docker_client is None:
            docker_client = _docker_client()
        try:
            docker_client.volumes.get(volume)
        except Exception as exc:  # noqa: BLE001
            raise SbomError(
                f"source volume {volume} is not present ({type(exc).__name__}: "
                f"{exc}). Run the fetch step for this scan first."
            ) from exc
        _ensure_image(docker_client, FETCH_IMAGE)
        text = cargo_graph.read_cargo_lock(docker_client, volume, FETCH_IMAGE)
        lock = cargo_graph.parse_cargo_lock(text)
        document = cargo_graph.to_cyclonedx(
            lock, source_name=_repo_module_name(repo_url) or version_tag,
            version_tag=version_tag,
        )
        if not document["components"]:
            raise SbomError("Cargo.lock lists no third-party crates")
    except (SbomError, cargo_graph.CargoLockError) as exc:
        _record_state(db, scan, SBOM_STATUS_FAILED, failure_reason=str(exc))
        return None, None
    except Exception as exc:  # noqa: BLE001 - row must never stay 'running'
        _record_state(
            db, scan, SBOM_STATUS_FAILED,
            failure_reason=f"could not read Cargo.lock: {type(exc).__name__}: {exc}",
        )
        return None, None

    raw = json.dumps(document, sort_keys=True, separators=(",", ":")).encode("utf-8")
    content_hash = hashlib.sha256(raw).hexdigest()
    component_count = len(document["components"])

    existing = (
        db.query(Sbom)
        .filter(Sbom.scan_id == scan_id, Sbom.content_hash == content_hash)
        .first()
    )
    if existing is not None:
        _record_state(
            db, scan, SBOM_STATUS_SUCCEEDED,
            sbom_id=existing.id, content_hash=content_hash,
            component_count=component_count, generator=generator,
            note="an identical SBOM was already stored for this scan",
        )
        return existing, None

    sbom = Sbom(scan_id=scan_id, format=SBOM_FORMAT, content_hash=content_hash,
                raw_sbom=document)
    db.add(sbom)
    db.commit()
    db.refresh(sbom)

    try:
        result = parse_sbom.parse_sbom(db, scan_id, document)
    except parse_sbom.SbomParseError as exc:
        _record_state(
            db, scan, SBOM_STATUS_FAILED, sbom_id=sbom.id, content_hash=content_hash,
            failure_reason=f"stored SBOM could not be parsed: {exc}",
        )
        return None, None

    _record_state(
        db, scan, SBOM_STATUS_SUCCEEDED,
        sbom_id=sbom.id,
        content_hash=content_hash,
        component_count=component_count,
        generator=generator,
        graph_available=result.graph_available,
        graph_source="cargo-lock",
        parse=result.as_dict(),
        cargo={
            "lock_version": lock.lock_version,
            "workspace_crates": len(lock.local),
            "third_party_crates": len(lock.external),
            "direct": len(cargo_graph.direct_dependencies(lock)),
        },
        warnings=list(result.warnings) + list(lock.warnings),
    )
    logger.info(
        "Scan %s: SBOM %s built from Cargo.lock (%d crates, %d workspace crates)",
        scan_id, sbom.id, component_count, len(lock.local),
    )
    return sbom, result


def _resolve_go_graph(
    db: Session,
    scan: Scan,
    volume: str,
    repo_url: str,
    version_tag: str,
) -> tuple[dict[str, Any] | None, list[str]]:
    """Annotate this scan's Go dependencies with directness and depth.

    Returns ``(state_or_None, warnings)``. A Go project that cannot be resolved
    is not an SBOM failure: the SBOM already succeeded and its component data
    is still worth keeping, so the problem is downgraded to a warning and the
    rows keep ``depth=-1``.
    """
    go_rows = (
        db.query(Dependency.id)
        .join(DependencyVersion, DependencyVersion.dependency_id == Dependency.id)
        .join(
            ReleaseDependency,
            ReleaseDependency.dependency_version_id == DependencyVersion.id,
        )
        .filter(
            ReleaseDependency.scan_id == scan.id,
            Dependency.ecosystem == go_graph.GO_ECOSYSTEM,
        )
        .first()
    )
    if go_rows is None:
        return None, []

    try:
        result = go_graph.resolve_go_graph(
            db,
            scan.id,
            volume=volume,
            repo_url=repo_url,
        )
    except go_graph.GoGraphError as exc:
        reason = f"Go module graph unavailable: {exc}"
        logger.warning("Scan %s: %s", scan.id, reason)
        return None, [reason]

    logger.info(
        "Scan %s: module graph resolved %d of %d modules, %d direct, max depth %d",
        scan.id,
        result.matched,
        result.modules,
        result.direct,
        result.max_depth,
    )
    return result.as_dict(), list(result.warnings)


def sbom_state(scan: Scan) -> dict[str, Any]:
    """The recorded SBOM phase state, for API responses."""
    return dict((scan.config_json or {}).get("sbom") or {})