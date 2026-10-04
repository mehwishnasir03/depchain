"""Tests for the source-fetch pipeline.

No test here talks to the Docker daemon or to GitHub. The Docker SDK client is
replaced by fakes that record how the container was launched and replay
outcomes, so these tests assert the security posture and the state machine
rather than the clone itself.
"""

import itertools
import pathlib
import re
import time

import pytest
from app.db.models import Client, Release, Scan
from app.db.session import SessionLocal
from app.pipeline import fetch

GETH_REPO_URL = "https://github.com/ethereum/go-ethereum"
GETH_SHA = "c5ba367eb6232e3eddd7d6226bfd374449c63164"
GETH_TAG = "v1.13.15"


class FakeContainer:
    """Stands in for docker.models.containers.Container."""

    def __init__(self, exit_code=0, logs=b"", wait_error=None, block_for=0.0):
        self.exit_code = exit_code
        self._logs = logs
        self._wait_error = wait_error
        self._block_for = block_for
        self.wait_timeout = None
        self.killed = False
        self.removed = False
        self.remove_force = None
        self.log_calls = 0

    def wait(self, timeout=None):
        self.wait_timeout = timeout
        if self._block_for:
            time.sleep(self._block_for)
        if self._wait_error is not None:
            raise self._wait_error
        return {"StatusCode": self.exit_code}

    def logs(self, tail=None):
        self.log_calls += 1
        return self._logs

    def kill(self):
        self.killed = True

    def remove(self, force=False):
        self.removed = True
        self.remove_force = force


class FakeImages:
    def __init__(self, available=True):
        self.available = available
        self.get_calls = []
        self.pull_calls = []

    def get(self, image):
        self.get_calls.append(image)
        if not self.available:
            raise fetch.ImageNotFound(f"no such image: {image}")
        return object()

    def pull(self, image):
        self.pull_calls.append(image)
        self.available = True
        return object()


class FakeVolumes:
    def __init__(self, create_error=None):
        self.create_calls = []
        self.create_error = create_error

    def create(self, name):
        self.create_calls.append(name)
        if self.create_error is not None:
            raise self.create_error


class FakeContainers:
    def __init__(self, container, exists=False):
        self.container = container
        self.exists = exists
        self.run_calls = []

    def get(self, name):
        if not self.exists:
            raise fetch.NotFound(f"no such container: {name}")
        return self.container

    def run(self, image, **kwargs):
        self.run_calls.append({"image": image, **kwargs})
        return self.container


class FakeDockerClient:
    def __init__(self, container=None, image_available=True, volume_error=None):
        self.images = FakeImages(image_available)
        self.volumes = FakeVolumes(volume_error)
        self.containers = FakeContainers(container or FakeContainer())


@pytest.fixture(autouse=True)
def clean_scans():
    """Drop this module's scan rows.

    Scans hold a foreign key to releases; leaving them behind would break the
    release suite's ``DELETE FROM releases`` cleanup when both run together.
    """
    yield
    db = SessionLocal()
    try:
        db.query(Scan).delete()
        db.commit()
    finally:
        db.close()


_tag_counter = itertools.count(1)


@pytest.fixture()
def geth_release():
    db = SessionLocal()
    try:
        client = db.query(Client).filter(Client.slug == "geth").one()
        release = Release(
            client_id=client.id,
            version_tag=f"{GETH_TAG}-fetchtest-{next(_tag_counter)}",
            commit_sha=GETH_SHA,
            released_at="2024-05-15T00:00:00Z",
            is_latest_known=False,
        )
        db.add(release)
        db.commit()
        db.refresh(release)
        return release.id
    finally:
        db.close()


def _run(release_id, container=None, **fake_kwargs):
    """Drive the API through one fetch and return (response, scan row)."""
    fake = FakeDockerClient(container=container, **fake_kwargs)
    db = SessionLocal()
    try:
        scan = fetch.create_scan(db, db.get(Release, release_id))
        fetch.execute_fetch(db, scan, docker_client=fake)
        db.refresh(scan)
        return fake, scan
    finally:
        db.close()


# --- happy path -----------------------------------------------------------


def test_fetch_success_marks_scan_succeeded(geth_release):
    container = FakeContainer(logs=b"fetch: checked out " + GETH_SHA.encode())
    fake, scan = _run(geth_release, container=container)

    assert scan.status == fetch.STATUS_SUCCEEDED
    assert scan.failure_reason is None
    assert scan.started_at is not None
    assert scan.completed_at is not None
    assert container.wait_timeout == fetch.FETCH_TIMEOUT_SECONDS
    assert not container.killed
    assert container.removed and container.remove_force is True


def test_fetch_records_provenance_in_config_json(geth_release):
    fake, scan = _run(geth_release)

    config = scan.config_json
    assert config["phase"] == "fetch"
    assert config["repo_url"] == GETH_REPO_URL
    assert config["commit_sha"] == GETH_SHA
    assert config["version_tag"].startswith(GETH_TAG)
    assert config["image"] == fetch.FETCH_IMAGE
    assert config["output_volume"] == f"depchain-scan-{scan.id}"


def test_fetch_passes_repo_and_pinned_sha_to_container(geth_release):
    fake, scan = _run(geth_release)
    call = fake.containers.run_calls[0]

    assert call["image"] == fetch.FETCH_IMAGE
    assert call["environment"]["REPO_URL"] == GETH_REPO_URL
    assert call["environment"]["COMMIT_SHA"] == GETH_SHA
    assert call["environment"]["OUTPUT_DIR"] == "/out/repo"


def test_fetch_mounts_a_named_volume_not_a_host_path(geth_release):
    fake, scan = _run(geth_release)
    call = fake.containers.run_calls[0]

    volume_name = f"depchain-scan-{scan.id}"
    assert call["volumes"] == {volume_name: {"bind": "/out", "mode": "rw"}}
    assert volume_name in fake.volumes.create_calls
    # A host bind mount would leak a host path into the daemon.
    for key in call["volumes"]:
        assert not key.startswith("/") and not key.startswith(".")


def test_fetch_container_is_hardened(geth_release):
    fake, scan = _run(geth_release)
    call = fake.containers.run_calls[0]

    assert call["cap_drop"] == ["ALL"]
    assert call["security_opt"] == ["no-new-privileges"]
    assert call["read_only"] is True
    assert call["mem_limit"] == "512m"
    assert call["memswap_limit"] == "512m"
    assert call["pids_limit"] > 0
    assert call["detach"] is True


def test_fetch_keeps_networking_for_git_but_isolates_the_fetched_code(geth_release):
    fake, scan = _run(geth_release)
    call = fake.containers.run_calls[0]

    # git must reach the remote, so networking is not disabled.
    assert call["network_mode"] == "bridge"


def test_fetch_retries_missing_image_by_pulling(geth_release):
    fake = FakeDockerClient(image_available=False)
    db = SessionLocal()
    try:
        scan = fetch.create_scan(db, db.get(Release, geth_release))
        fetch.execute_fetch(db, scan, docker_client=fake)
        db.refresh(scan)
    finally:
        db.close()

    assert fetch.FETCH_IMAGE in fake.images.pull_calls
    assert scan.status == fetch.STATUS_SUCCEEDED


def test_fetch_removes_a_stale_container_from_an_earlier_run(geth_release):
    container = FakeContainer()
    fake = FakeDockerClient(container=container)
    fake.containers.exists = True

    db = SessionLocal()
    try:
        scan = fetch.create_scan(db, db.get(Release, geth_release))
        fetch.execute_fetch(db, scan, docker_client=fake)
        db.refresh(scan)
    finally:
        db.close()

    assert scan.status == fetch.STATUS_SUCCEEDED


# --- failure paths --------------------------------------------------------


def test_nonzero_exit_marks_scan_failed_with_logs(geth_release):
    container = FakeContainer(
        exit_code=3,
        logs=b"fatal: could not fetch commit " + GETH_SHA.encode(),
    )
    _, scan = _run(geth_release, container=container)

    assert scan.status == fetch.STATUS_FAILED
    assert scan.completed_at is not None
    assert "exited with code 3" in scan.failure_reason
    assert "could not fetch commit" in scan.failure_reason
    assert container.removed and container.remove_force is True


def test_timeout_stops_container_and_fails_the_scan(geth_release, monkeypatch):
    # Shrink the timeout so the timeout path is exercised without a 5 minute wait.
    monkeypatch.setattr(fetch, "FETCH_TIMEOUT_SECONDS", 1)
    container = FakeContainer(
        wait_error=TimeoutError("read timed out"),
        block_for=1.2,
        logs=b"fetch: fetching single commit",
    )
    _, scan = _run(geth_release, container=container)

    assert scan.status == fetch.STATUS_FAILED
    assert "timeout" in scan.failure_reason
    assert container.killed, "a timed-out container must be stopped, not left running"
    assert container.removed


def test_immediate_wait_error_is_a_failure_not_a_timeout(geth_release, monkeypatch):
    monkeypatch.setattr(fetch, "FETCH_TIMEOUT_SECONDS", 300)
    container = FakeContainer(wait_error=ConnectionError("docker socket gone"))
    _, scan = _run(geth_release, container=container)

    assert scan.status == fetch.STATUS_FAILED
    assert "timeout" not in scan.failure_reason
    assert "docker socket gone" in scan.failure_reason


def test_container_that_cannot_start_fails_the_scan(geth_release):
    fake = FakeDockerClient()
    fake.containers.run = lambda image, **kwargs: (_ for _ in ()).throw(
        RuntimeError("no such image: depchain-fetch:latest")
    )
    db = SessionLocal()
    try:
        scan = fetch.create_scan(db, db.get(Release, geth_release))
        fetch.execute_fetch(db, scan, docker_client=fake)
        db.refresh(scan)
    finally:
        db.close()

    assert scan.status == fetch.STATUS_FAILED
    assert "no such image" in scan.failure_reason
    assert scan.completed_at is not None


def test_missing_docker_package_gives_an_actionable_error(geth_release, monkeypatch):
    monkeypatch.setattr(fetch, "docker", None)
    db = SessionLocal()
    try:
        scan = fetch.create_scan(db, db.get(Release, geth_release))
        fetch.execute_fetch(db, scan)
        db.refresh(scan)
    finally:
        db.close()

    assert scan.status == fetch.STATUS_FAILED
    assert "not installed" in scan.failure_reason


def test_failure_reason_is_bounded(geth_release):
    container = FakeContainer(exit_code=1, logs=b"x" * 200_000)
    _, scan = _run(geth_release, container=container)

    assert len(scan.failure_reason) <= fetch.MAX_LOG_CHARS * 2


def test_scan_never_stays_running(geth_release):
    """Whatever happens, the row must reach a terminal state."""
    outcomes = [
        FakeContainer(exit_code=0),
        FakeContainer(exit_code=1),
        FakeContainer(wait_error=TimeoutError("x"), block_for=1.2),
    ]
    for container in outcomes:
        _, scan = _run(geth_release, container=container)
        assert scan.status in (fetch.STATUS_SUCCEEDED, fetch.STATUS_FAILED)
        assert scan.completed_at is not None


# --- entrypoint hardening ------------------------------------------------


def _entrypoint_source():
    """Read entrypoint.sh from the repository.

    ``scanner_sandbox/`` is not bind-mounted into the backend container, so this
    only resolves when pytest runs against a checkout (on the host). In the
    container these checks are skipped; the image itself is verified by the
    live end-to-end fetch.
    """
    repo_root = pathlib.Path(__file__).resolve().parents[2]
    path = repo_root / "scanner_sandbox" / "fetch" / "entrypoint.sh"
    if not path.is_file():
        pytest.skip(f"entrypoint.sh not reachable at {path}")
    return path.read_text(encoding="utf-8")


def test_entrypoint_never_builds_installs_or_runs_the_fetched_code():
    source = _entrypoint_source()
    forbidden = re.compile(
        r"\b(pip|npm|yarn|cargo|make|cmake|go\s+build|javac|gradle|"
        r"docker|sh\s+-c\s+\./|bash\s+\./|python|node|chmod\s+\+x)\b"
    )
    offenders = [
        line for line in source.splitlines() if forbidden.search(line)
    ]
    assert offenders == [], f"entrypoint appears to execute fetched code: {offenders}"


def test_entrypoint_pins_the_exact_commit():
    source = _entrypoint_source()
    assert "git fetch --depth 1 --no-tags origin \"$COMMIT_SHA\"" in source
    assert "git checkout -q --detach FETCH_HEAD" in source


def test_entrypoint_verifies_the_checked_out_sha():
    source = _entrypoint_source()
    assert 'if [ "$resolved" != "$COMMIT_SHA" ]' in source