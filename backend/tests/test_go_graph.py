"""Tests for Go directness/depth resolution from the Go toolchain.

These cover the pure parsers directly, then drive the whole step through a
faked Docker daemon. Two of them exist because the live run caught real bugs
that no earlier test would have: the section splitter returned an empty go.mod,
and depth was being used as a proxy for directness.
"""

import json

import pytest

from app.db.models import (
    Dependency,
    DependencyVersion,
    Release,
    ReleaseDependency,
    Scan,
)
from app.db.session import SessionLocal
from app.pipeline import fetch, go_graph
from app.pipeline.go_graph import GoGraphError

# --- go.mod parsing -------------------------------------------------------

GOMOD = """module github.com/ethereum/go-ethereum

go 1.25.0

require (
\tgithub.com/holiman/uint256 v1.3.2
\tgithub.com/gorilla/websocket v1.5.0
\tgithub.com/urfave/cli/v2 v2.27.5 // indirect
\tgolang.org/x/crypto v0.55.0 // indirect
)

require github.com/stretchr/testify v1.9.0

require (
\tcloud.google.com/go/storage v1.43.0 // indirect
)
"""

REPLACED_GOMOD = """module example.com/m

go 1.21

require (
\tgithub.com/old/name v1.0.0 => github.com/new/name v2.0.0
\tgithub.com/same/ver v1.0.0
)

replace github.com/other/dep => ./local/dir
"""


def test_parse_go_mod_separates_direct_from_indirect():
    direct, indirect = go_graph.parse_go_mod(GOMOD)

    assert direct == {
        "github.com/holiman/uint256",
        "github.com/gorilla/websocket",
        "github.com/stretchr/testify",
    }
    assert indirect == {
        "github.com/urfave/cli/v2",
        "golang.org/x/crypto",
        "cloud.google.com/go/storage",
    }
    # A module must never be both: that would make is_direct depend on parsing
    # order.
    assert not direct & indirect


def test_parse_go_mod_resolves_replacements_to_the_replacement():
    direct, indirect = go_graph.parse_go_mod(REPLACED_GOMOD)

    # The build uses the right-hand side of "=>", so that is what must be
    # matched against the SBOM's purl.
    assert "github.com/new/name" in direct
    assert "github.com/old/name" not in direct
    assert "github.com/same/ver" in direct
    # A filesystem replacement is not a module and must not be invented.
    assert not any("local/dir" in path for path in direct | indirect)


def test_parse_go_mod_ignores_non_require_directives():
    text = """module example.com/m

go 1.21

toolchain go1.25.0

exclude (
\tgithub.com/bad/mod v1.0.0
)

retract v1.0.1

require github.com/good/mod v1.2.3
"""
    direct, indirect = go_graph.parse_go_mod(text)
    assert direct == {"github.com/good/mod"}
    assert indirect == set()


def test_main_module_name():
    assert (
        go_graph.main_module_name(GOMOD) == "github.com/ethereum/go-ethereum"
    )
    assert go_graph.main_module_name("go 1.21\n") == ""
    assert go_graph.main_module_name('module "example.com/quoted"\n') == (
        "example.com/quoted"
    )


# --- module graph ---------------------------------------------------------


def test_module_graph_depths_uses_shortest_path():
    edges = go_graph.parse_mod_graph(
        "\n".join(
            [
                "github.com/root github.com/a@v1.0.0",
                "github.com/root github.com/b@v1.0.0",
                "github.com/a@v1.0.0 github.com/shared@v1.0.0",
                "github.com/b@v1.0.0 github.com/shared@v1.0.0",
                "github.com/shared@v1.0.0 github.com/deep@v1.0.0",
            ]
        )
    )
    depths = go_graph.module_graph_depths(edges, "github.com/root")

    assert depths[("github.com/a", "v1.0.0")] == 1
    assert depths[("github.com/b", "v1.0.0")] == 1
    # Reachable by two routes of the same length: still one depth, not two.
    assert depths[("github.com/shared", "v1.0.0")] == 2
    assert depths[("github.com/deep", "v1.0.0")] == 3


def test_module_graph_depths_survives_a_cycle():
    edges = go_graph.parse_mod_graph(
        "\n".join(
            [
                "github.com/root github.com/a@v1.0.0",
                "github.com/a@v1.0.0 github.com/b@v1.0.0",
                "github.com/b@v1.0.0 github.com/a@v1.0.0",
            ]
        )
    )
    depths = go_graph.module_graph_depths(edges, "github.com/root")
    assert depths[("github.com/a", "v1.0.0")] == 1
    assert depths[("github.com/b", "v1.0.0")] == 2


def test_module_graph_ignores_the_main_module_coming_back():
    edges = go_graph.parse_mod_graph(
        "\n".join(
            [
                "github.com/root github.com/a@v1.0.0",
                "github.com/a@v1.0.0 github.com/root@v1.0.0",
            ]
        )
    )
    depths = go_graph.module_graph_depths(edges, "github.com/root")
    assert ("github.com/root", "v1.0.0") not in depths


# --- go list stream -------------------------------------------------------


def _package(import_path, module=None, imports=(), main=False, version="v1.0.0", error=None):
    entry = {"ImportPath": import_path, "Name": import_path.rsplit("/", 1)[-1]}
    if imports:
        entry["Imports"] = list(imports)
    if module is not None:
        entry["Module"] = {
            "Path": module,
            "Version": version,
            "Main": main,
        }
    if error is not None:
        entry["Error"] = error
    return entry


def _stream(packages):
    """`go list -json` emits concatenated objects, not one array."""
    return "\n".join(json.dumps(p) for p in packages)


LIST_OUTPUT = _stream(
    [
        _package("github.com/root", "github.com/root", main=True,
                 imports=["github.com/root/sub", "github.com/direct"],
                 version=""),
        _package("github.com/root/sub", "github.com/root", main=True, version=""),
        # Import depth 1.
        _package("github.com/direct", "github.com/direct", version="v2.0.0",
                 imports=["github.com/indirect"]),
        # Import depth 2, and the same module also owns a deeper package, so
        # the module must take the shallower of the two.
        _package("github.com/indirect", "github.com/indirect", version="v1.0.0",
                 imports=["github.com/indirect/deep"]),
        _package("github.com/indirect/deep", "github.com/indirect",
                 version="v1.0.0"),
        # A package that fails to load on this platform.
        _package("github.com/broken", "github.com/broken", version="v1.0.0",
                 error={"Err": "build constraints exclude all Go files"}),
        # Standard library: no Module at all.
        _package("fmt"),
    ]
)


def test_parse_go_list_handles_the_concatenated_stream():
    depths, errors = go_graph.parse_go_list(LIST_OUTPUT)

    assert depths[("github.com/direct", "v2.0.0")] == 1
    assert depths[("github.com/indirect", "v1.0.0")] == 2
    # One module spans depth 2 and 3; the shallowest wins.
    assert depths[("github.com/indirect", "v1.0.0")] == 2
    # The main module is never a dependency of itself.
    assert ("github.com/root", None) not in depths
    assert all(path != "github.com/root" for path, _ in depths)
    assert errors == 1


def test_parse_go_list_rejects_empty_output():
    with pytest.raises(GoGraphError):
        go_graph.parse_go_list("")


def test_parse_go_list_rejects_a_stream_without_the_main_module():
    with pytest.raises(GoGraphError):
        go_graph.parse_go_list(_stream([_package("fmt")]))


# --- container output splitting ------------------------------------------


def _container_output(gomod=GOMOD, graph="", listing=""):
    return (
        f"{go_graph.GOMOD_MARKER}\n{gomod}\n"
        f"{go_graph.GRAPH_MARKER}\n{graph}\n"
        f"{go_graph.LIST_MARKER}\n{listing}\n"
    ).encode()


def test_split_container_output_sections():
    """Regression: the first marker sits at offset 0, so a chained-partition
    implementation silently produced an empty go.mod and every live run failed
    with "go.mod declares no module path"."""
    metadata = go_graph._split_container_output(
        _container_output(graph="github.com/root github.com/a@v1.0.0", listing="{}")
    )

    assert "module github.com/ethereum/go-ethereum" in metadata.gomod
    assert "github.com/ethereum/go-ethereum go 1.25.0" not in metadata.gomod
    assert metadata.graph == "github.com/root github.com/a@v1.0.0"
    assert metadata.listing == "{}"


def test_split_container_output_handles_an_empty_section():
    metadata = go_graph._split_container_output(
        _container_output(gomod="module x/y\n", graph="", listing="")
    )
    assert metadata.gomod == "module x/y"
    assert metadata.graph == ""
    assert metadata.listing == ""


def test_split_container_output_rejects_missing_markers():
    with pytest.raises(GoGraphError):
        go_graph._split_container_output(b"just some output")


def test_split_container_output_rejects_out_of_order_sections():
    scrambled = (
        f"{go_graph.GRAPH_MARKER}\nedge\n"
        f"{go_graph.GOMOD_MARKER}\nmodule x/y\n"
        f"{go_graph.LIST_MARKER}\n"
    ).encode()
    with pytest.raises(GoGraphError):
        go_graph._split_container_output(scrambled)


# --- end to end through the pipeline -------------------------------------

GO_SBOM = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.7",
    "metadata": {"component": {"bom-ref": "root", "type": "library", "name": "root"}},
    "components": [
        {"bom-ref": "a", "type": "library", "purl": "pkg:golang/github.com/direct@v2.0.0"},
        {"bom-ref": "b", "type": "library", "purl": "pkg:golang/github.com/indirect@v1.0.0"},
        {"bom-ref": "c", "type": "library", "purl": "pkg:golang/github.com/unbuilt@v1.0.0"},
        {"bom-ref": "d", "type": "application", "purl": "pkg:github/actions/checkout@v4"},
    ],
}

GO_MOD_FOR_SBOM = """module github.com/root

go 1.21

require (
\tgithub.com/direct v2.0.0
\tgithub.com/shallow-indirect v1.0.0 // indirect
\tgithub.com/indirect v1.0.0 // indirect
\tgithub.com/deep-direct v1.0.0
\tgithub.com/unbuilt v1.0.0
)
"""

GO_GRAPH_FOR_SBOM = (
    "github.com/root github.com/direct@v2.0.0\n"
    "github.com/root github.com/shallow-indirect@v1.0.0\n"
    "github.com/root github.com/indirect@v1.0.0\n"
    "github.com/root github.com/deep-direct@v1.0.0\n"
    "github.com/root github.com/unbuilt@v1.0.0\n"
)

# The import graph deliberately disagrees with the go.mod markers in both
# directions, which is what makes the two signals distinguishable:
#   shallow-indirect sits at import depth 1 but is marked "// indirect"
#   deep-direct sits at import depth 2 but carries no marker
GO_LIST_FOR_SBOM = _stream(
    [
        _package("github.com/root", "github.com/root", main=True,
                 imports=["github.com/direct", "github.com/shallow-indirect"],
                 version=""),
        _package("github.com/direct", "github.com/direct", version="v2.0.0",
                 imports=["github.com/indirect", "github.com/deep-direct"]),
        _package("github.com/shallow-indirect", "github.com/shallow-indirect",
                 version="v1.0.0"),
        _package("github.com/indirect", "github.com/indirect", version="v1.0.0"),
        _package("github.com/deep-direct", "github.com/deep-direct", version="v1.0.0"),
    ]
)


class FakeContainer:
    def __init__(self, exit_code=0, stdout=b"", stderr=b"", block_for=0.0):
        self.exit_code = exit_code
        self.stdout = stdout
        self.stderr = stderr
        self._block_for = block_for
        self.wait_timeout = None
        self.killed = False
        self.log_calls = []

    def wait(self, timeout=None):
        self.wait_timeout = timeout
        if self._block_for:
            import time

            time.sleep(self._block_for)
        return {"StatusCode": self.exit_code}

    def logs(self, stdout=True, stderr=False, tail=None):
        self.log_calls.append({"stdout": stdout, "stderr": stderr})
        if stdout and stderr:
            # The Docker SDK can interleave the two streams; putting stderr's
            # "go: downloading ..." ahead of stdout is exactly what corrupted
            # the JSON stream live.
            return self.stderr + self.stdout
        if stdout:
            return self.stdout
        if stderr:
            return self.stderr
        return b""

    def kill(self):
        self.killed = True

    def remove(self, force=False):
        pass


class FakeImages:
    def get(self, image):
        return object()

    def pull(self, image):
        raise AssertionError("the go image should already exist locally")


class FakeVolumes:
    def __init__(self, cache_exists=True):
        self.cache_exists = cache_exists
        self.created = []

    def get(self, name):
        if not self.cache_exists:
            raise fetch.NotFound(f"no such volume: {name}")
        return object()

    def create(self, name):
        self.created.append(name)
        self.cache_exists = True
        return object()


class FakeContainers:
    def __init__(self, containers):
        self._containers = containers
        self.run_calls = []
        self._next = 0

    def get(self, name):
        raise fetch.NotFound(f"no such container: {name}")

    def run(self, image, **kwargs):
        self.run_calls.append({"image": image, **kwargs})
        container = self._containers[min(self._next, len(self._containers) - 1)]
        self._next += 1
        return container


class FakeDocker:
    """Stands in for the Docker client, including the cache-volume init step."""

    def __init__(self, work_container, cache_exists=True):
        self.images = FakeImages()
        self.volumes = FakeVolumes(cache_exists=cache_exists)
        self.containers = FakeContainers([FakeContainer(), work_container])


_tag_counter = __import__("itertools").count(1)


@pytest.fixture(autouse=True)
def clean_tables():
    yield
    db = SessionLocal()
    try:
        db.query(ReleaseDependency).delete()
        db.query(DependencyVersion).delete()
        db.query(Dependency).delete()
        db.query(Scan).delete()
        db.query(Release).delete()
        db.commit()
    finally:
        db.close()


@pytest.fixture()
def scan_with_rows():
    """A scan whose SBOM rows already exist, as if parse_sbom had run."""
    db = SessionLocal()
    try:
        client = db.query(Dependency).first()
        release = Release(
            client_id=1,
            version_tag=f"v0.0.0-gograph-{next(_tag_counter)}",
            commit_sha="b" * 40,
            released_at="2026-01-01T00:00:00Z",
        )
        db.add(release)
        db.commit()
        scan = Scan(release_id=release.id, status="succeeded")
        db.add(scan)
        db.commit()
        db.refresh(scan)

        for ecosystem, name, version in [
            ("golang", "github.com/direct", "v2.0.0"),
            ("golang", "github.com/shallow-indirect", "v1.0.0"),
            ("golang", "github.com/indirect", "v1.0.0"),
            ("golang", "github.com/deep-direct", "v1.0.0"),
            ("golang", "github.com/unbuilt", "v1.0.0"),
            ("github", "actions/checkout", "v4"),
        ]:
            dependency = Dependency(ecosystem=ecosystem, package_name=name)
            db.add(dependency)
            db.flush()
            dep_version = DependencyVersion(dependency_id=dependency.id, version=version)
            db.add(dep_version)
            db.flush()
            db.add(
                ReleaseDependency(
                    scan_id=scan.id,
                    dependency_version_id=dep_version.id,
                    is_direct=False,
                    depth=go_graph.DEPTH_UNKNOWN,
                )
            )
        db.commit()
        return scan.id
    finally:
        db.close()


def _rows(scan_id):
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


def test_directness_comes_from_go_mod_not_from_depth_one(scan_with_rows):
    """Regression: `github.com/indirect` is a neighbour of the root in the
    module graph and sits at import depth 2, but it is tagged "// indirect", so
    it must not be recorded as a direct requirement."""
    db = SessionLocal()
    fake = FakeDocker(
        FakeContainer(
            stdout=_container_output(
                gomod=GO_MOD_FOR_SBOM,
                graph=GO_GRAPH_FOR_SBOM,
                listing=GO_LIST_FOR_SBOM,
            )
        )
    )
    try:
        result = go_graph.resolve_go_graph(
            db, scan_with_rows, docker_client=fake, volume="depchain-scan-1"
        )
    finally:
        db.close()

    rows = _rows(scan_with_rows)
    # Direct and shallow: built at depth 1 and required without the marker.
    assert rows[("github.com/direct", "v2.0.0")] == (True, 1)
    # Indirect, yet only one hop from the root in the import graph. Reading
    # directness off depth would wrongly call this a direct dependency.
    assert rows[("github.com/shallow-indirect", "v1.0.0")] == (False, 1)
    # Indirect: sits one hop further down the import graph.
    assert rows[("github.com/indirect", "v1.0.0")] == (False, 2)
    # Direct, yet two hops down. Reading directness off depth would wrongly
    # call this a transitive dependency.
    assert rows[("github.com/deep-direct", "v1.0.0")] == (True, 2)
    # Required by go.mod but not built on this platform, so it falls back to
    # the module graph, which also calls it a neighbour of the root.
    assert rows[("github.com/unbuilt", "v1.0.0")] == (True, 1)
    # A non-Go ecosystem has no Go graph and must be left untouched.
    assert rows[("actions/checkout", "v4")] == (False, go_graph.DEPTH_UNKNOWN)

    assert result.direct == 3
    assert result.matched == 5
    assert result.fallback_depth == 1
    assert result.max_depth == 2
    assert "github" in result.unmatched_ecosystems


def test_depth_one_alone_never_implies_direct(scan_with_rows):
    """A module listed without "// indirect" but never imported on this
    platform is still direct, and one that IS imported but marked indirect is
    not: the marker is the only signal consulted."""
    db = SessionLocal()
    fake = FakeDocker(
        FakeContainer(
            stdout=_container_output(
                gomod=GO_MOD_FOR_SBOM,
                graph=GO_GRAPH_FOR_SBOM,
                listing=GO_LIST_FOR_SBOM,
            )
        )
    )
    try:
        go_graph.resolve_go_graph(
            db, scan_with_rows, docker_client=fake, volume="depchain-scan-1"
        )
    finally:
        db.close()

    rows = _rows(scan_with_rows)
    # Depth 1 holds both a direct and an indirect requirement, and depth 2
    # holds both too, so neither depth nor its inverse identifies directness.
    depth_one = {
        name for (name, _), (_, depth) in rows.items() if depth == 1
    }
    assert depth_one == {
        "github.com/direct",
        "github.com/shallow-indirect",
        "github.com/unbuilt",
    }
    assert rows[("github.com/shallow-indirect", "v1.0.0")][0] is False
    assert rows[("github.com/deep-direct", "v1.0.0")][0] is True


def test_resolution_creates_no_new_dependency_rows(scan_with_rows):
    """The module graph reaches far more modules than are built; the SBOM stays
    the authority on what a release contains."""
    db = SessionLocal()
    try:
        before = db.query(Dependency).count()
    finally:
        db.close()

    fake = FakeDocker(
        FakeContainer(
            stdout=_container_output(
                gomod=GO_MOD_FOR_SBOM,
                graph=GO_GRAPH_FOR_SBOM
                + "github.com/direct@v2.0.0 github.com/not-in-sbom@v9.9.9\n",
                listing=GO_LIST_FOR_SBOM,
            )
        )
    )
    db = SessionLocal()
    try:
        go_graph.resolve_go_graph(
            db, scan_with_rows, docker_client=fake, volume="depchain-scan-1"
        )
        after = db.query(Dependency).count()
    finally:
        db.close()

    assert after == before
    names = {
        row[0] for row in _rows(scan_with_rows)
    }
    assert "github.com/not-in-sbom" not in names


def test_nonzero_exit_reports_go_stderr(scan_with_rows):
    db = SessionLocal()
    fake = FakeDocker(
        FakeContainer(exit_code=2, stderr=b"go: cannot find main module")
    )
    try:
        with pytest.raises(GoGraphError) as excinfo:
            go_graph.resolve_go_graph(
                db, scan_with_rows, docker_client=fake, volume="depchain-scan-1"
            )
    finally:
        db.close()

    message = str(excinfo.value)
    assert "exited with code 2" in message
    # go's own explanation now reaches the operator, read from stderr alone.
    assert "go: cannot find main module" in message
    # Whatever was already stored is left as it was, not half-written.
    rows = _rows(scan_with_rows)
    assert rows[("github.com/direct", "v2.0.0")] == (False, go_graph.DEPTH_UNKNOWN)


def test_cold_cache_download_lines_are_read_from_stderr_not_the_json(scan_with_rows):
    """Regression for the live scan-7 failure. With a cold module cache
    ``go list`` writes "go: downloading ..." to stderr before its first JSON
    object. Reading stdout and stderr together put that line right after the
    list marker, so the stream no longer started with '{' and parsing died with
    "Expecting value: line 1 column 1 (char 0)". The three sections must come
    from stdout alone; stderr is read separately."""
    stderr = b"go: downloading github.com/urfave/cli/v2 v2.10.2\ngo: downloading golang.org/x/crypto v0.55.0\n"
    container = FakeContainer(
        stdout=_container_output(
            gomod=GO_MOD_FOR_SBOM,
            graph=GO_GRAPH_FOR_SBOM,
            listing=GO_LIST_FOR_SBOM,
        ),
        stderr=stderr,
    )
    fake = FakeDocker(container)
    db = SessionLocal()
    try:
        result = go_graph.resolve_go_graph(
            db, scan_with_rows, docker_client=fake, volume="depchain-scan-1"
        )
    finally:
        db.close()

    rows = _rows(scan_with_rows)
    assert rows[("github.com/direct", "v2.0.0")] == (True, 1)
    assert result.matched == 5
    assert result.max_depth == 2
    # Every log read asked for exactly one stream, never stdout+stderr merged.
    assert container.log_calls, "the container was never read"
    assert all(
        not (call["stdout"] and call["stderr"]) for call in container.log_calls
    )


def test_merged_download_line_would_break_the_json_stream():
    """The other half of the regression: prove the bytes a merged read produced
    actually cannot be parsed, so the fix above is not incidental."""
    merged_listing = (
        "go: downloading github.com/urfave/cli/v2 v2.10.2\n" + GO_LIST_FOR_SBOM
    )
    metadata = go_graph._split_container_output(
        _container_output(
            gomod=GO_MOD_FOR_SBOM,
            graph=GO_GRAPH_FOR_SBOM,
            listing=merged_listing,
        )
    )
    assert metadata.listing.startswith("go: downloading")
    with pytest.raises(GoGraphError, match="Expecting value: line 1 column 1"):
        go_graph.parse_go_list(metadata.listing)


def test_missing_markers_are_reported_clearly(scan_with_rows):
    db = SessionLocal()
    fake = FakeDocker(FakeContainer(stdout=b"unexpected output"))
    try:
        with pytest.raises(GoGraphError, match="section markers"):
            go_graph.resolve_go_graph(
                db, scan_with_rows, docker_client=fake, volume="depchain-scan-1"
            )
    finally:
        db.close()


def test_module_cache_uses_the_shared_volume_and_stays_non_root(scan_with_rows):
    """The cache must not silently land on the ephemeral tmpfs: that re-downloads
    every module on every scan. This caught a live 4-minute regression."""
    db = SessionLocal()
    fake = FakeDocker(
        FakeContainer(
            stdout=_container_output(
                gomod=GO_MOD_FOR_SBOM,
                graph=GO_GRAPH_FOR_SBOM,
                listing=GO_LIST_FOR_SBOM,
            )
        )
    )
    try:
        go_graph.resolve_go_graph(
            db, scan_with_rows, docker_client=fake, volume="depchain-scan-1"
        )
    finally:
        db.close()

    work = [
        call
        for call in fake.containers.run_calls
        if call.get("environment", {}).get("GOMODCACHE")
    ]
    assert len(work) == 1
    call = work[0]
    assert call["environment"]["GOMODCACHE"] == go_graph.CACHE_MOUNT_PATH
    assert go_graph.GO_CACHE_VOLUME in call["volumes"]
    assert call["volumes"][go_graph.GO_CACHE_VOLUME]["mode"] == "rw"
    # The source tree stays read-only and the workload stays unprivileged.
    assert call["volumes"]["depchain-scan-1"]["mode"] == "ro"
    assert call["user"] == f"{go_graph.GO_GRAPH_UID}:{go_graph.GO_GRAPH_GID}"
    assert call["cap_drop"] == ["ALL"]
    assert call["security_opt"] == ["no-new-privileges"]
    assert call["read_only"] is True
    assert call["mem_limit"] == go_graph.GO_GRAPH_MEMORY_LIMIT


def test_cache_volume_is_created_with_a_scoped_privilege():
    """A named volume is root-owned, so the unprivileged workload cannot write
    to it. Ownership is fixed once by a step that gets exactly CHOWN and no
    network."""
    fake = FakeDocker(
        FakeContainer(stdout=_container_output(gomod=GO_MOD_FOR_SBOM)), cache_exists=False
    )
    go_graph._ensure_cache_volume(fake)

    assert fake.volumes.created == [go_graph.GO_CACHE_VOLUME]
    init = fake.containers.run_calls[0]
    assert init["user"] == "0:0"
    assert init["cap_add"] == ["CHOWN"]
    assert init["cap_drop"] == ["ALL"]
    assert init["network_mode"] == "none"
    assert init["read_only"] is True