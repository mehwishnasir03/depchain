"""Tests for the SBOM pipeline.

No test here runs Syft, Docker, or the network. ``parse_sbom`` is exercised
against a hand-built CycloneDX document -- one that matches the structure Syft
actually emits (verified against Syft 1.54.0 on Geth v1.17.6) -- and the
orchestration is exercised with the same fake Docker SDK pattern used by
``test_fetch.py``.
"""

import itertools
import json

import pytest

from app.db.models import (
    Client,
    Dependency,
    DependencyVersion,
    Release,
    ReleaseDependency,
    Sbom,
    Scan,
)
from app.db.session import SessionLocal
from app.pipeline import fetch, go_graph, parse_sbom, sbom as sbom_pipeline


# --- CycloneDX fixture helpers -------------------------------------------


def _component(ref, purl, ctype="library"):
    """A CycloneDX component with the fields Syft emits."""
    return {"bom-ref": ref, "type": ctype, "purl": purl}


def _cdx(components, dependencies=None, root_ref="pkg:golang/app@1.0.0"):
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "serialNumber": "urn:uuid:0f9c2b1e-0000-4000-8000-000000000000",
        "version": 1,
        "metadata": {
            "timestamp": "2026-10-04T00:00:00Z",
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "author": "anchore",
                        "name": "syft",
                        "version": "1.54.0",
                    }
                ]
            },
            "component": {"bom-ref": root_ref, "type": "library", "name": "app"},
        },
        "components": components,
    }
    if dependencies is not None:
        document["dependencies"] = dependencies
    return document


# A -> B -> C, plus an unrelated D hanging off C.
CHAIN_DOC = _cdx(
    components=[
        _component("pkg:golang/app@1.0.0", "pkg:golang/app@1.0.0"),
        _component("pkg:golang/libb@2.0.0", "pkg:golang/libb@2.0.0"),
        _component("pkg:golang/libc@3.0.0", "pkg:golang/libc@3.0.0"),
        _component("pkg:golang/libd@4.0.0", "pkg:golang/libd@4.0.0"),
    ],
    dependencies=[
        {
            "ref": "pkg:golang/app@1.0.0",
            "dependsOn": ["pkg:golang/libb@2.0.0"],
        },
        {"ref": "pkg:golang/libb@2.0.0", "dependsOn": ["pkg:golang/libc@3.0.0"]},
        {
            "ref": "pkg:golang/libc@3.0.0",
            "dependsOn": ["pkg:golang/libd@4.0.0"],
        },
        {"ref": "pkg:golang/libd@4.0.0"},
    ],
)

# No 'dependencies' array at all: what Syft emits for a directory source.
NO_GRAPH_DOC = _cdx(
    components=[
        _component("pkg:golang/app@1.0.0", "pkg:golang/app@1.0.0"),
        _component("pkg:golang/libb@2.0.0", "pkg:golang/libb@2.0.0"),
        _component("pkg:golang/libc@3.0.0", "pkg:golang/libc@3.0.0"),
    ]
)

# Shaped after what Syft really emits for a Go repository: the scanned project
# appears as a component of its own, with a host-qualified purl and NO version.
SELF_MODULE_DOC = _cdx(
    components=[
        _component("pkg:golang/github.com/ethereum/go-ethereum",
                   "pkg:golang/github.com/ethereum/go-ethereum"),
        _component(
            "pkg:golang/github.com/stretchr/testify@v1.9.0",
            "pkg:golang/github.com/stretchr/testify@v1.9.0",
        ),
        _component(
            "pkg:golang/golang.org/x/crypto@v0.31.0",
            "pkg:golang/golang.org/x/crypto@v0.31.0",
        ),
    ],
)
SELF_MODULE_DOC["metadata"]["component"] = {
    "bom-ref": "a0c51e40ac8d4ee1",
    "type": "library",
    "name": "go-ethereum",
    "purl": "pkg:golang/github.com/ethereum/go-ethereum",
}


_tag_counter = itertools.count(1)


def _release(db, version_tag, sha="a" * 40):
    """A geth release with a tag unique to this test run."""
    client = db.query(Client).filter(Client.slug == "geth").one()
    release = Release(
        client_id=client.id,
        version_tag=f"{version_tag}-{next(_tag_counter)}",
        commit_sha=sha,
        released_at="2026-01-01T00:00:00Z",
    )
    db.add(release)
    db.commit()
    db.refresh(release)
    return release


@pytest.fixture()
def scan_row():
    """A succeeded geth scan whose source volume exists."""
    db = SessionLocal()
    try:
        release = _release(db, "v9.9.9-sbomtest")
        scan = Scan(
            release_id=release.id,
            status="succeeded",
            config_json={"fetch": {"output_volume": "depchain-scan-test"}},
        )
        db.add(scan)
        db.commit()
        db.refresh(scan)
        return scan.id
    finally:
        db.close()


@pytest.fixture(autouse=True)
def clean_tables():
    """Keep the shared test database tidy and leave the existing suites alone."""
    yield
    db = SessionLocal()
    try:
        db.query(ReleaseDependency).delete()
        db.query(DependencyVersion).delete()
        db.query(Sbom).delete()
        db.query(Dependency).delete()
        db.query(Scan).delete()
        db.query(Release).delete()
        db.commit()
    finally:
        db.close()


def _depths_for(scan_id):
    db = SessionLocal()
    try:
        return {
            (row[0], row[1]): (row[2], row[3])
            for row in db.query(
                Dependency.package_name,
                DependencyVersion.version,
                ReleaseDependency.is_direct,
                ReleaseDependency.depth,
            )
            .join(
                DependencyVersion,
                DependencyVersion.id == ReleaseDependency.dependency_version_id,
            )
            .join(Dependency, Dependency.id == DependencyVersion.dependency_id)
            .filter(ReleaseDependency.scan_id == scan_id)
            .all()
        }
    finally:
        db.close()


# --- purl parsing ---------------------------------------------------------


def test_parse_purl_splits_ecosystem_name_and_version():
    assert parse_sbom.parse_purl("pkg:golang/github.com/ethereum/go-ethereum@v1.17.6") == (
        "golang",
        "github.com/ethereum/go-ethereum",
        "v1.17.6",
    )


def test_parse_purl_percent_decodes_version():
    # Syft emits this for modules like .../sourcemap v2.1.3+incompatible.
    eco, name, version = parse_sbom.parse_purl(
        "pkg:golang/github.com/go-sourcemap/sourcemap@v2.1.3%2Bincompatible"
    )
    assert (eco, name, version) == (
        "golang",
        "github.com/go-sourcemap/sourcemap",
        "v2.1.3+incompatible",
    )


def test_parse_purl_handles_missing_version():
    assert parse_sbom.parse_purl("pkg:golang/github.com/ethereum/go-ethereum") == (
        "golang",
        "github.com/ethereum/go-ethereum",
        "",
    )


@pytest.mark.parametrize(
    "bad",
    [None, "", "not-a-purl", "pkg:", "pkg:golang", "pkg:/nope"],
)
def test_parse_purl_rejects_unusable_input(bad):
    assert parse_sbom.parse_purl(bad) is None


def test_purl_without_version_strips_the_version():
    assert (
        parse_sbom.purl_without_version("pkg:golang/github.com/x/y@v1.2.3")
        == "pkg:golang/github.com/x/y"
    )


# --- the dependency graph: is_direct and depth ---------------------------


def test_chain_computes_is_direct_and_depth(scan_row):
    db = SessionLocal()
    try:
        result = parse_sbom.parse_sbom(db, scan_row, CHAIN_DOC)
    finally:
        db.close()

    assert result.graph_available is True
    depths = _depths_for(scan_row)
    # A is the scanned root: depth 0, direct, and stored like any other node
    # would be, so it is excluded from release_dependencies by parse_sbom.
    assert ("libb", "2.0.0") in depths
    assert depths[("libb", "2.0.0")] == (True, 1)   # direct, depth 1
    assert depths[("libc", "3.0.0")] == (False, 2)  # transitive, depth 2
    assert depths[("libd", "4.0.0")] == (False, 3)  # transitive, depth 3


def test_root_component_is_not_stored_as_its_own_dependency(scan_row):
    db = SessionLocal()
    try:
        parse_sbom.parse_sbom(db, scan_row, CHAIN_DOC)
    finally:
        db.close()

    assert ("app", "1.0.0") not in _depths_for(scan_row)


def test_depth_is_shortest_path_not_first_found(scan_row):
    """A diamond: A->B->D and A->C->D. D must be depth 2, not 3."""
    document = _cdx(
        components=[
            _component("pkg:golang/app@1.0.0", "pkg:golang/app@1.0.0"),
            _component("pkg:golang/libb@2.0.0", "pkg:golang/libb@2.0.0"),
            _component("pkg:golang/libc@3.0.0", "pkg:golang/libc@3.0.0"),
            _component("pkg:golang/libd@4.0.0", "pkg:golang/libd@4.0.0"),
        ],
        dependencies=[
            {
                "ref": "pkg:golang/app@1.0.0",
                # B is listed first but reaches D only via C.
                "dependsOn": ["pkg:golang/libb@2.0.0", "pkg:golang/libc@3.0.0"],
            },
            {
                "ref": "pkg:golang/libb@2.0.0",
                "dependsOn": ["pkg:golang/libd@4.0.0"],
            },
            {"ref": "pkg:golang/libc@3.0.0"},
            {"ref": "pkg:golang/libd@4.0.0"},
        ],
    )
    db = SessionLocal()
    try:
        parse_sbom.parse_sbom(db, scan_row, document)
    finally:
        db.close()

    depths = _depths_for(scan_row)
    assert depths[("libd", "4.0.0")] == (False, 2)


def test_cyclic_graph_terminates(scan_row):
    """A dependency cycle must not hang the BFS."""
    document = _cdx(
        components=[
            _component("pkg:golang/app@1.0.0", "pkg:golang/app@1.0.0"),
            _component("pkg:golang/libb@2.0.0", "pkg:golang/libb@2.0.0"),
            _component("pkg:golang/libc@3.0.0", "pkg:golang/libc@3.0.0"),
        ],
        dependencies=[
            {
                "ref": "pkg:golang/app@1.0.0",
                "dependsOn": ["pkg:golang/libb@2.0.0"],
            },
            {
                "ref": "pkg:golang/libb@2.0.0",
                "dependsOn": ["pkg:golang/libc@3.0.0"],
            },
            # C depends back on B, closing the cycle.
            {
                "ref": "pkg:golang/libc@3.0.0",
                "dependsOn": ["pkg:golang/libb@2.0.0"],
            },
        ],
    )
    db = SessionLocal()
    try:
        result = parse_sbom.parse_sbom(db, scan_row, document)
    finally:
        db.close()

    depths = _depths_for(scan_row)
    assert depths[("libb", "2.0.0")] == (True, 1)
    assert depths[("libc", "3.0.0")] == (False, 2)


def test_self_referencing_node_does_not_loop(scan_row):
    document = _cdx(
        components=[
            _component("pkg:golang/app@1.0.0", "pkg:golang/app@1.0.0"),
            _component("pkg:golang/libb@2.0.0", "pkg:golang/libb@2.0.0"),
        ],
        dependencies=[
            {
                "ref": "pkg:golang/app@1.0.0",
                "dependsOn": ["pkg:golang/libb@2.0.0", "pkg:golang/app@1.0.0"],
            },
            {"ref": "pkg:golang/libb@2.0.0", "dependsOn": ["pkg:golang/libb@2.0.0"]},
        ],
    )
    db = SessionLocal()
    try:
        parse_sbom.parse_sbom(db, scan_row, document)
    finally:
        db.close()

    assert _depths_for(scan_row)[("libb", "2.0.0")] == (True, 1)


def test_multiple_direct_dependencies_are_all_depth_one(scan_row):
    document = _cdx(
        components=[
            _component("pkg:golang/app@1.0.0", "pkg:golang/app@1.0.0"),
            _component("pkg:golang/libb@2.0.0", "pkg:golang/libb@2.0.0"),
            _component("pkg:golang/libc@3.0.0", "pkg:golang/libc@3.0.0"),
        ],
        dependencies=[
            {
                "ref": "pkg:golang/app@1.0.0",
                "dependsOn": ["pkg:golang/libb@2.0.0", "pkg:golang/libc@3.0.0"],
            },
            {"ref": "pkg:golang/libb@2.0.0"},
            {"ref": "pkg:golang/libc@3.0.0"},
        ],
    )
    db = SessionLocal()
    try:
        result = parse_sbom.parse_sbom(db, scan_row, document)
    finally:
        db.close()

    depths = _depths_for(scan_row)
    assert depths[("libb", "2.0.0")] == (True, 1)
    assert depths[("libc", "3.0.0")] == (True, 1)
    assert result.release_dependencies == 2


# --- no graph (the real Syft case) ---------------------------------------


def test_missing_graph_is_reported_not_invented(scan_row):
    db = SessionLocal()
    try:
        result = parse_sbom.parse_sbom(db, scan_row, NO_GRAPH_DOC)
    finally:
        db.close()

    assert result.graph_available is False
    assert result.warnings, "an absent graph must be surfaced, not hidden"
    assert any("no 'dependencies' graph" in w for w in result.warnings)
    # Everything is still stored, but with unknown graph position.
    for (_, _), (is_direct, depth) in _depths_for(scan_row).items():
        assert is_direct is False
        assert depth == parse_sbom.DEPTH_UNKNOWN


def test_empty_dependencies_array_counts_as_no_graph(scan_row):
    document = _cdx(
        components=[_component("pkg:golang/libb@2.0.0", "pkg:golang/libb@2.0.0")],
        dependencies=[],
    )
    db = SessionLocal()
    try:
        result = parse_sbom.parse_sbom(db, scan_row, document)
    finally:
        db.close()

    assert result.graph_available is False


def test_zero_components_is_an_error(scan_row):
    document = _cdx(components=[])
    db = SessionLocal()
    try:
        with pytest.raises(parse_sbom.SbomParseError, match="no components"):
            parse_sbom.parse_sbom(db, scan_row, document)
    finally:
        db.close()


def test_components_without_purl_are_skipped(scan_row):
    document = _cdx(
        components=[
            _component("pkg:golang/libb@2.0.0", "pkg:golang/libb@2.0.0"),
            {"bom-ref": "file-1", "type": "file"},
            {"bom-ref": "x", "type": "library"},
        ]
    )
    db = SessionLocal()
    try:
        result = parse_sbom.parse_sbom(db, scan_row, document)
    finally:
        db.close()

    assert result.components_seen == 3
    assert result.components_used == 1
    assert result.components_skipped == 2


def test_duplicate_components_collapse_to_one_row(scan_row):
    """Syft lists the same package once per manifest location."""
    document = _cdx(
        components=[
            _component("ref-a", "pkg:github/actions/cache@v4"),
            _component("ref-b", "pkg:github/actions/cache@v4"),
        ]
    )
    db = SessionLocal()
    try:
        result = parse_sbom.parse_sbom(db, scan_row, document)
    finally:
        db.close()

    assert result.components_used == 1
    assert result.release_dependencies == 1


def test_excluded_module_is_not_stored(scan_row):
    db = SessionLocal()
    try:
        result = parse_sbom.parse_sbom(
            db,
            scan_row,
            SELF_MODULE_DOC,
            exclude_purl_names=frozenset({"github.com/ethereum/go-ethereum"}),
        )
        names = {
            name
            for (name,) in db.query(Dependency.package_name).filter(
                Dependency.ecosystem == "golang"
            )
        }
    finally:
        db.close()

    # 3 components in the document, 1 of them the excluded self-reference.
    assert result.components_used == 2
    assert "github.com/ethereum/go-ethereum" not in names


# --- upsert / dedup behaviour (requirement 4) ----------------------------


def test_same_dependency_in_two_scans_reuses_one_row():
    db = SessionLocal()
    scan_ids = []
    try:
        for i in range(2):
            release = _release(db, f"v9.9.{i}-upsert", sha="b" * 40)
            scan = Scan(release_id=release.id, status="succeeded")
            db.add(scan)
            db.commit()
            db.refresh(scan)
            scan_ids.append(scan.id)

        r1 = parse_sbom.parse_sbom(db, scan_ids[0], CHAIN_DOC)
        r2 = parse_sbom.parse_sbom(db, scan_ids[1], CHAIN_DOC)
        db.commit()
    finally:
        db.close()

    # Three shared packages; the dependencies table is global, so exactly three
    # rows exist no matter how many scans saw them.
    assert r1.dependencies == 3
    assert r2.dependencies == 3
    assert r1.dependency_versions == 3

    db = SessionLocal()
    try:
        assert db.query(Dependency).count() == 3
        assert db.query(DependencyVersion).count() == 3
        assert db.query(ReleaseDependency).count() == 6  # 3 per scan
    finally:
        db.close()


def test_two_versions_of_one_package_share_one_dependency_row():
    document = _cdx(
        components=[
            _component("ref-1", "pkg:golang/libb@v1.0.0"),
            _component("ref-2", "pkg:golang/libb@v2.0.0"),
        ]
    )
    scan_ids = []
    db = SessionLocal()
    try:
        release = _release(db, "v9.9.8-multi", sha="c" * 40)
        scan = Scan(release_id=release.id, status="succeeded")
        db.add(scan)
        db.commit()
        db.refresh(scan)
        scan_ids.append(scan.id)

        result = parse_sbom.parse_sbom(db, scan.id, document)
    finally:
        db.close()

    assert result.dependencies == 1       # one package
    assert result.dependency_versions == 2  # two versions
    assert result.release_dependencies == 2

    db = SessionLocal()
    try:
        assert db.query(Dependency).count() == 1
        assert db.query(DependencyVersion).count() == 2
    finally:
        db.close()


def test_reparsing_the_same_scan_does_not_duplicate_rows(scan_row):
    db = SessionLocal()
    try:
        parse_sbom.parse_sbom(db, scan_row, CHAIN_DOC)
        result = parse_sbom.parse_sbom(db, scan_row, CHAIN_DOC)
    finally:
        db.close()

    assert result.release_dependencies == 0, "second run must insert nothing new"

    db = SessionLocal()
    try:
        assert db.query(ReleaseDependency).count() == 3
    finally:
        db.close()


# --- orchestration, with a fake Docker SDK -------------------------------


class FakeContainer:
    def __init__(self, exit_code=0, stdout=b"", wait_error=None, block_for=0.0):
        self.exit_code = exit_code
        self.stdout = stdout
        self._wait_error = wait_error
        self._block_for = block_for
        self.wait_timeout = None
        self.killed = False
        self.removed = False
        self.log_calls = []

    def wait(self, timeout=None):
        self.wait_timeout = timeout
        if self._block_for:
            import time

            time.sleep(self._block_for)
        if self._wait_error is not None:
            raise self._wait_error
        return {"StatusCode": self.exit_code}

    def logs(self, stdout=True, stderr=False, tail=None):
        self.log_calls.append({"stdout": stdout, "stderr": stderr, "tail": tail})
        return self.stdout

    def kill(self):
        self.killed = True

    def remove(self, force=False):
        self.removed = True


class FakeImages:
    def __init__(self):
        self.get_calls = []

    def get(self, image):
        self.get_calls.append(image)
        return object()

    def pull(self, image):
        raise AssertionError("the sbom image should already exist locally")


class FakeVolumes:
    def __init__(self, source_volume="depchain-scan-1", exists=True):
        self.source_volume = source_volume
        self.exists = exists
        self.get_calls = []

    def get(self, name):
        self.get_calls.append(name)
        if not self.exists:
            raise fetch.NotFound(f"no such volume: {name}")
        return object()

    def create(self, name):
        raise AssertionError("the source volume must never be created here")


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
    def __init__(self, container=None, volume_exists=True):
        self.images = FakeImages()
        self.volumes = FakeVolumes(exists=volume_exists)
        self.containers = FakeContainers(container or FakeContainer())


def _generate(scan_id, container=None, volume_exists=True):
    fake = FakeDockerClient(container=container, volume_exists=volume_exists)
    db = SessionLocal()
    try:
        scan = db.get(Scan, scan_id)
        sbom_row, result = sbom_pipeline.generate_sbom(db, scan, docker_client=fake)
        db.refresh(scan)
        return fake, sbom_row, result, scan
    finally:
        db.close()


def _state(scan):
    return (scan.config_json or {}).get("sbom") or {}


def test_go_graph_failure_is_stored_as_a_warning(scan_row, monkeypatch):
    """Regression: when a Go project's module graph cannot be resolved, the
    reason used to be dropped here, leaving a scan full of depth=-1 rows with
    no explanation anywhere in ``config_json['sbom']['warnings']``."""
    payload = json.dumps(CHAIN_DOC).encode()
    container = FakeContainer(exit_code=0, stdout=payload)

    def explode(*args, **kwargs):
        raise go_graph.GoGraphError("go.mod declares no module path")

    monkeypatch.setattr(go_graph, "resolve_go_graph", explode)
    _, _, _, scan = _generate(scan_row, container=container)

    warnings = _state(scan)["warnings"]
    assert any("Go module graph unavailable" in w for w in warnings)
    assert any("go.mod declares no module path" in w for w in warnings)


def test_successful_run_stores_sbom_with_hash_and_parses(scan_row):
    payload = json.dumps(CHAIN_DOC).encode()
    container = FakeContainer(exit_code=0, stdout=payload)
    fake, sbom_row, result, scan = _generate(scan_row, container=container)

    assert sbom_row is not None
    assert sbom_row.scan_id == scan_row
    assert sbom_row.format == "cyclonedx"
    import hashlib

    assert sbom_row.content_hash == hashlib.sha256(payload).hexdigest()
    assert sbom_row.raw_sbom["bomFormat"] == "CycloneDX"
    assert _state(scan)["status"] == "succeeded"
    assert _state(scan)["component_count"] == 4
    assert _state(scan)["syft_version"] == "syft 1.54.0"
    assert scan.syft_version == "syft 1.54.0"
    assert result is not None and result.release_dependencies == 3
    assert container.removed


def test_source_volume_is_mounted_read_only(scan_row):
    payload = json.dumps(CHAIN_DOC).encode()
    fake, *_ = _generate(scan_row, container=FakeContainer(stdout=payload))
    call = fake.containers.run_calls[0]

    assert call["volumes"] == {
        f"depchain-scan-{scan_row}": {"bind": "/src", "mode": "ro"}
    }
    assert call["command"][0] == "/src/repo"
    assert call["command"][-2:] == ["-o", "cyclonedx-json"]


def test_syft_container_gets_the_same_hardening_as_fetch(scan_row):
    payload = json.dumps(CHAIN_DOC).encode()
    fake, *_ = _generate(scan_row, container=FakeContainer(stdout=payload))
    call = fake.containers.run_calls[0]

    assert call["cap_drop"] == ["ALL"]
    assert call["security_opt"] == ["no-new-privileges"]
    assert call["read_only"] is True
    assert call["mem_limit"] == "512m"
    assert call["pids_limit"] > 0
    assert call["user"] == f"{sbom_pipeline.SBOM_UID}:{sbom_pipeline.SBOM_GID}"
    # Analysing a local directory needs no network at all.
    assert call["network_mode"] == "none"


def test_source_name_and_version_are_passed_to_syft(scan_row):
    payload = json.dumps(CHAIN_DOC).encode()
    fake, *_ = _generate(scan_row, container=FakeContainer(stdout=payload))
    command = fake.containers.run_calls[0]["command"]

    assert "--source-name" in command
    assert (
        command[command.index("--source-name") + 1]
        == "github.com/ethereum/go-ethereum"
    )
    assert "--source-version" in command


def test_scanned_project_is_never_stored_as_its_own_dependency(scan_row):
    """Regression: the project's own purl must not become a dependency row.

    Syft catalogues the scanned project itself as
    ``pkg:golang/github.com/ethereum/go-ethereum`` with no version. Deriving a
    host-less module name here silently failed to match, and geth was stored as
    a dependency of itself with version ``UNKNOWN``.
    """
    payload = json.dumps(SELF_MODULE_DOC).encode()
    fake, sbom_row, result, scan = _generate(
        scan_row, container=FakeContainer(stdout=payload)
    )

    assert result.dependencies == 2

    db = SessionLocal()
    try:
        names = {
            name
            for (name,) in db.query(Dependency.package_name).filter(
                Dependency.ecosystem == "golang"
            )
        }
    finally:
        db.close()

    assert "github.com/ethereum/go-ethereum" not in names
    # The real dependencies around it must still be stored.
    assert "github.com/stretchr/testify" in names
    assert "golang.org/x/crypto" in names


def test_syft_exit_code_is_bounded_by_a_timeout(scan_row):
    fake, sbom_row, result, scan = _generate(
        scan_row, container=FakeContainer(exit_code=0, stdout=b"{}")
    )
    # container.wait receives the configured timeout.
    assert fake.containers.container.wait_timeout == sbom_pipeline.SBOM_TIMEOUT_SECONDS


def test_nonzero_exit_records_failure(scan_row):
    container = FakeContainer(exit_code=2, stdout=b"")
    fake, sbom_row, result, scan = _generate(scan_row, container=container)

    assert sbom_row is None and result is None
    state = _state(scan)
    assert state["status"] == "failed"
    assert "exited with code 2" in state["failure_reason"]
    assert container.removed


def test_timeout_stops_the_container(scan_row, monkeypatch):
    monkeypatch.setattr(sbom_pipeline, "SBOM_TIMEOUT_SECONDS", 1)
    container = FakeContainer(
        wait_error=TimeoutError("read timed out"), block_for=1.2, stdout=b""
    )
    fake, sbom_row, result, scan = _generate(scan_row, container=container)

    assert sbom_row is None
    assert _state(scan)["status"] == "failed"
    assert "timeout" in _state(scan)["failure_reason"]
    assert container.killed, "a timed-out Syft container must be stopped"
    assert container.removed


def test_zero_components_is_treated_as_a_failure(scan_row):
    empty = _cdx(components=[])
    container = FakeContainer(exit_code=0, stdout=json.dumps(empty).encode())
    fake, sbom_row, result, scan = _generate(scan_row, container=container)

    assert sbom_row is None, "an empty SBOM must not be stored as success"
    state = _state(scan)
    assert state["status"] == "failed"
    assert "0 components" in state["failure_reason"]


def test_non_json_output_is_a_failure(scan_row):
    container = FakeContainer(exit_code=0, stdout=b"not json at all")
    fake, sbom_row, result, scan = _generate(scan_row, container=container)

    assert sbom_row is None
    assert _state(scan)["status"] == "failed"
    assert "not valid JSON" in _state(scan)["failure_reason"]


def test_empty_output_is_a_failure(scan_row):
    container = FakeContainer(exit_code=0, stdout=b"   ")
    fake, sbom_row, result, scan = _generate(scan_row, container=container)

    assert sbom_row is None
    assert "no output" in _state(scan)["failure_reason"]


def test_wrong_bom_format_is_rejected(scan_row):
    container = FakeContainer(exit_code=0, stdout=b'{"bomFormat": "SPDX"}')
    fake, sbom_row, result, scan = _generate(scan_row, container=container)

    assert sbom_row is None
    assert "CycloneDX" in _state(scan)["failure_reason"]


def test_missing_source_volume_is_a_clear_failure(scan_row):
    fake, sbom_row, result, scan = _generate(
        scan_row, container=FakeContainer(stdout=b"{}"), volume_exists=False
    )

    assert sbom_row is None
    state = _state(scan)
    assert state["status"] == "failed"
    assert "not present" in state["failure_reason"]
    assert f"depchain-scan-{scan_row}" in state["failure_reason"]
    # It must not try to create the volume and SBOM an empty directory.
    assert fake.containers.run_calls == []


def test_failed_fetch_scan_cannot_generate_an_sbom():
    db = SessionLocal()
    try:
        release = _release(db, "v9.9.7-failed", sha="d" * 40)
        scan = Scan(release_id=release.id, status="failed")
        db.add(scan)
        db.commit()
        db.refresh(scan)
        scan_id = scan.id
    finally:
        db.close()

    fake, sbom_row, result, scan = _generate(scan_id)

    assert sbom_row is None
    assert _state(scan)["status"] == "failed"
    assert "not 'succeeded'" in _state(scan)["failure_reason"]
    assert fake.containers.run_calls == []


def test_sbom_generation_does_not_overwrite_the_fetch_status(scan_row):
    """scan.status keeps describing the fetch, so a retry is still allowed."""
    payload = json.dumps(CHAIN_DOC).encode()
    _generate(scan_row, container=FakeContainer(stdout=payload))

    db = SessionLocal()
    try:
        assert db.get(Scan, scan_row).status == "succeeded"
    finally:
        db.close()


def test_identical_sbom_is_not_stored_twice(scan_row):
    payload = json.dumps(CHAIN_DOC).encode()
    _generate(scan_row, container=FakeContainer(stdout=payload))
    _generate(scan_row, container=FakeContainer(stdout=payload))

    db = SessionLocal()
    try:
        assert db.query(Sbom).filter(Sbom.scan_id == scan_row).count() == 1
    finally:
        db.close()


def test_tool_version_reads_cyclonedx_metadata():
    assert parse_sbom.tool_version(CHAIN_DOC) == "syft 1.54.0"


def test_tool_version_absent_is_none():
    document = _cdx(components=[_component("a", "pkg:golang/a@1")])
    document["metadata"].pop("tools")
    assert parse_sbom.tool_version(document) is None


def test_repo_module_name_extraction():
    # Host-qualified Go module path form: this is what lands in the purl.
    assert (
        sbom_pipeline._repo_module_name("https://github.com/ethereum/go-ethereum")
        == "github.com/ethereum/go-ethereum"
    )
    assert (
        sbom_pipeline._repo_module_name("https://github.com/ethereum/go-ethereum.git")
        == "github.com/ethereum/go-ethereum"
    )
    assert (
        sbom_pipeline._repo_module_name("https://github.com/ethereum/go-ethereum/")
        == "github.com/ethereum/go-ethereum"
    )
    # SSH clone form.
    assert (
        sbom_pipeline._repo_module_name("git@github.com:ethereum/go-ethereum.git")
        == "github.com/ethereum/go-ethereum"
    )
    # Embedded credentials and port must not leak into the module path.
    assert (
        sbom_pipeline._repo_module_name("https://user:pw@github.com:443/o/repo.git")
        == "github.com/o/repo"
    )
    assert sbom_pipeline._repo_module_name("not-a-url") == ""
    assert sbom_pipeline._repo_module_name("") == ""


def test_self_module_names_covers_both_purl_spellings():
    names = sbom_pipeline._self_module_names("https://github.com/ethereum/go-ethereum")
    # Syft emits the host-qualified form; other producers emit the short form.
    assert names == frozenset(
        {"github.com/ethereum/go-ethereum", "ethereum/go-ethereum"}
    )
    # A fork living under a longer path must NOT be swallowed by a suffix match.
    assert (
        "github.com/fork/ethereum/go-ethereum"
        not in sbom_pipeline._self_module_names("https://github.com/ethereum/go-ethereum")
    )
    assert sbom_pipeline._self_module_names("not-a-url") == frozenset()