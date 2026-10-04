"""Fetch pipeline: clone a pinned release into an isolated sandbox.

This is a *fetch* phase only. The release's source tree is downloaded by a
throwaway container whose single capability is ``git fetch``; nothing from the
downloaded repository is built, compiled, installed, or executed, and that code
never runs on the host or inside the backend container.
"""

import logging
import time
from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from app.db.models import Release, Scan

try:  # The SDK is an ordinary dependency, but keep the API importable without it.
    import docker
    from docker.errors import DockerException, ImageNotFound, NotFound
except ImportError:  # pragma: no cover - exercised only in a broken image
    docker = None

    class DockerException(Exception):
        pass

    class ImageNotFound(DockerException):
        pass

    class NotFound(DockerException):
        pass


logger = logging.getLogger(__name__)

# Sandbox image built from scanner_sandbox/fetch.
FETCH_IMAGE = "depchain-fetch:latest"

# Hard wall-clock bound. A clone of these repositories at depth 1 takes well
# under this; anything longer is a hang or an unreachable remote.
FETCH_TIMEOUT_SECONDS = 300

FETCH_MEMORY_LIMIT = "512m"
FETCH_PIDS_LIMIT = 128

# Named volumes are resolved by the daemon, not by path inside the backend
# container, so no host-path translation is involved. The name is derived from
# the scan id, which is the only handle the caller has on the output.
FETCH_VOLUME_PREFIX = "depchain-scan-"
FETCH_OUTPUT_SUBDIR = "repo"

STATUS_PENDING = "pending"
STATUS_RUNNING = "running"
STATUS_SUCCEEDED = "succeeded"
STATUS_FAILED = "failed"

MAX_LOG_CHARS = 4000


class FetchError(RuntimeError):
    """Raised when a fetch cannot be started at all."""


def output_volume_name(scan_id: int) -> str:
    return f"{FETCH_VOLUME_PREFIX}{scan_id}"


def container_name(scan_id: int) -> str:
    return f"{FETCH_VOLUME_PREFIX}{scan_id}-fetch"


def _docker_client() -> Any:
    if docker is None:
        raise FetchError(
            "the 'docker' package is not installed in the backend image; "
            "rebuild it (docker compose up -d --build backend)"
        )
    try:
        return docker.from_env()
    except DockerException as exc:
        raise FetchError(
            f"could not connect to the Docker daemon: {exc}. Is "
            "/var/run/docker.sock mounted into the backend service?"
        ) from exc


def _ensure_image(client: Any, image: str) -> None:
    """Use the local sandbox image, pulling it only if it is missing."""
    try:
        client.images.get(image)
        return
    except ImageNotFound:
        logger.info("Sandbox image %s not present locally, pulling", image)
    try:
        client.images.pull(image)
    except DockerException as exc:
        raise FetchError(
            f"could not obtain sandbox image {image}: {exc}. Build it with "
            f"`docker build -t {image} scanner_sandbox/fetch`"
        ) from exc


def _ensure_volume(client: Any, name: str) -> None:
    try:
        client.volumes.create(name=name)
    except DockerException:
        # Already exists, or the daemon refuses a duplicate: mounting it below
        # still works, so this is not fatal.
        logger.debug("Volume %s already present or not created", name)


def _remove_stale_container(client: Any, name: str) -> None:
    """Clear a container left behind by an interrupted earlier run."""
    try:
        stale = client.containers.get(name)
    except NotFound:
        return
    except DockerException as exc:
        logger.warning("Could not inspect container %s: %s", name, exc)
        return
    logger.warning("Removing stale fetch container %s from a previous run", name)
    try:
        stale.remove(force=True)
    except DockerException as exc:
        logger.warning("Could not remove stale container %s: %s", name, exc)


def _tail_logs(container: Any, limit: int = MAX_LOG_CHARS) -> str:
    """Container output, newest last, truncated to keep the DB row bounded."""
    try:
        raw = container.logs(tail=200)
    except Exception as exc:  # noqa: BLE001 - logs must never mask the outcome
        return f"<could not read container logs: {exc}>"
    if isinstance(raw, bytes):
        text = raw.decode("utf-8", errors="replace")
    else:
        text = str(raw)
    text = text.strip()
    if len(text) > limit:
        text = "...[truncated]...\n" + text[-limit:]
    return text


def _stop_container(container: Any) -> None:
    for action in ("kill", "remove"):
        try:
            if action == "kill":
                container.kill()
            else:
                container.remove(force=True)
        except Exception as exc:  # noqa: BLE001 - best effort cleanup
            logger.warning("Could not %s fetch container: %s", action, exc)


def _wait_for_exit(container: Any, timeout: int) -> tuple[int | None, bool, str]:
    """Wait for the container to exit.

    Returns ``(exit_code, timed_out, detail)``. A timeout is recognised by the
    wait blocking for the whole window rather than by exception type, so this
    does not depend on which exception the SDK raises for a read timeout.
    """
    started = time.monotonic()
    try:
        result = container.wait(timeout=timeout)
    except Exception as exc:  # noqa: BLE001 - classified by elapsed time
        elapsed = time.monotonic() - started
        timed_out = elapsed >= timeout * 0.9
        return None, timed_out, f"{type(exc).__name__}: {exc}"
    elapsed = time.monotonic() - started
    if isinstance(result, dict):
        exit_code = result.get("StatusCode")
    else:  # pragma: no cover - defensive
        exit_code = getattr(result, "StatusCode", None)
    detail = f"waited {elapsed:.1f}s"
    try:
        return int(exit_code), False, detail
    except (TypeError, ValueError):
        return None, False, f"{detail} (no exit code in wait result: {result!r})"


def _fail(db: Session, scan: Scan, reason: str) -> Scan:
    reason = reason.strip() or "fetch failed with no detail available"
    scan.status = STATUS_FAILED
    scan.failure_reason = reason[:MAX_LOG_CHARS * 2]
    scan.completed_at = _now()
    db.commit()
    db.refresh(scan)
    logger.error("Scan %s failed: %s", scan.id, reason)
    return scan


def _now() -> datetime:
    return datetime.now(timezone.utc)


def create_scan(db: Session, release: Release) -> Scan:
    """Record a pending scan for a release and return it."""
    scan = Scan(release_id=release.id, status=STATUS_PENDING)
    db.add(scan)
    db.commit()
    db.refresh(scan)
    return scan


def execute_fetch(db: Session, scan: Scan, docker_client: Any = None) -> Scan:
    """Clone the release's pinned commit in the sandbox and record the outcome.

    Never raises for a fetch failure: the outcome is written to the scan row so
    it always ends in ``succeeded`` or ``failed``. ``docker_client`` exists so
    tests can inject a fake instead of talking to the daemon.
    """
    release = db.get(Release, scan.release_id)
    if release is None:
        return _fail(db, scan, f"release {scan.release_id} no longer exists")
    client_record = release.client
    repo_url = client_record.repo_url
    volume = output_volume_name(scan.id)
    name = container_name(scan.id)

    scan.status = STATUS_RUNNING
    scan.completed_at = None
    scan.failure_reason = None
    # config_json is the only place the provenance of this fetch is recorded.
    scan.config_json = {
        "phase": "fetch",
        "client_slug": client_record.slug,
        "repo_url": repo_url,
        "version_tag": release.version_tag,
        "commit_sha": release.commit_sha,
        "image": FETCH_IMAGE,
        "output_volume": volume,
        "output_path": f"/out/{FETCH_OUTPUT_SUBDIR}",
        "timeout_seconds": FETCH_TIMEOUT_SECONDS,
    }
    db.commit()
    db.refresh(scan)
    logger.info(
        "Scan %s: fetching %s at %s into volume %s",
        scan.id,
        repo_url,
        release.commit_sha,
        volume,
    )

    owns_client = docker_client is None
    if owns_client:
        try:
            docker_client = _docker_client()
        except FetchError as exc:
            return _fail(db, scan, str(exc))

    container = None
    try:
        _ensure_image(docker_client, FETCH_IMAGE)
        _ensure_volume(docker_client, volume)
        _remove_stale_container(docker_client, name)

        container = docker_client.containers.run(
            FETCH_IMAGE,
            environment={
                "REPO_URL": repo_url,
                "COMMIT_SHA": release.commit_sha,
                "OUTPUT_DIR": f"/out/{FETCH_OUTPUT_SUBDIR}",
            },
            volumes={volume: {"bind": "/out", "mode": "rw"}},
            detach=True,
            # Minimal privileges: no capabilities, no privilege escalation,
            # non-root user baked into the image, read-only root filesystem,
            # a memory ceiling and no swap so it cannot exhaust the host.
            cap_drop=["ALL"],
            security_opt=["no-new-privileges"],
            read_only=True,
            tmpfs={"/tmp": "rw,size=16m"},
            mem_limit=FETCH_MEMORY_LIMIT,
            memswap_limit=FETCH_MEMORY_LIMIT,
            pids_limit=FETCH_PIDS_LIMIT,
            # git must reach the remote, so networking stays on the default
            # bridge. The fetched code has no network access of its own: it is
            # only ever written to the volume.
            network_mode="bridge",
            labels={
                "depchain.scan_id": str(scan.id),
                "depchain.release_id": str(release.id),
            },
            name=name,
        )
    except FetchError as exc:
        return _fail(db, scan, str(exc))
    except Exception as exc:  # noqa: BLE001 - surface any SDK failure on the row
        return _fail(
            db,
            scan,
            f"could not start fetch container {name}: "
            f"{type(exc).__name__}: {exc}",
        )

    try:
        exit_code, timed_out, wait_detail = _wait_for_exit(
            container, FETCH_TIMEOUT_SECONDS
        )

        if timed_out:
            _stop_container(container)
            return _fail(
                db,
                scan,
                f"fetch container {name} exceeded the "
                f"{FETCH_TIMEOUT_SECONDS}s timeout and was stopped. "
                f"Last output:\n{_tail_logs(container)}",
            )

        if exit_code is None:
            return _fail(
                db,
                scan,
                f"could not determine the exit code of {name} "
                f"({wait_detail}). Last output:\n{_tail_logs(container)}",
            )

        if exit_code != 0:
            return _fail(
                db,
                scan,
                f"fetch container {name} exited with code {exit_code} "
                f"({wait_detail}). Last output:\n{_tail_logs(container)}",
            )

        scan.status = STATUS_SUCCEEDED
        scan.failure_reason = None
        scan.completed_at = _now()
        db.commit()
        db.refresh(scan)
        logger.info("Scan %s: fetched %s into %s", scan.id, volume, repo_url)
        return scan
    except Exception as exc:  # noqa: BLE001 - the row must never stay 'running'
        if container is not None:
            _stop_container(container)
        return _fail(
            db, scan, f"unexpected error during fetch: {type(exc).__name__}: {exc}"
        )
    finally:
        if container is not None:
            try:
                container.remove(force=True)
            except Exception as exc:  # noqa: BLE001 - best effort cleanup
                logger.warning("Could not remove fetch container: %s", exc)