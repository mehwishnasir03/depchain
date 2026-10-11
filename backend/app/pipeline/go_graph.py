"""Resolve Go dependency directness and depth from the Go toolchain.

Syft catalogues a Go project's dependencies accurately but emits no dependency
graph, so it cannot say which packages the release requires directly or how
deep they sit. The Go toolchain can, and this module combines two views of it
because neither is sufficient alone:

``go list -e -deps -json ./...``
    The real import graph of everything the project actually builds on the
    scan platform. This yields genuine depths -- for Geth the modules spread
    across depths 1 to 5 -- and it is the preferred source.

``go mod graph`` plus the main ``go.mod``
    The full requirement set, including packages that are *not* built on this
    platform (Windows-only helpers, cgo-only bindings). ``go mod graph`` puts
    every one of these at module depth 1, because since Go 1.17 module graph
    pruning lists all of them as neighbours of the root module. That makes it a
    useful fallback for depth but a *bad* source for directness.

So ``is_direct`` never comes from a graph distance. It comes from the main
``go.mod``'s own ``// indirect`` marker, which is Go's authoritative statement
of whether a requirement is direct. Treating depth 1 as "direct" would have
mislabelled 84 of Geth's 163 Go dependencies.

Depth is therefore: the import-graph depth when the module is built on this
platform, otherwise its ``go mod graph`` depth, and ``-1`` if neither knows it.
Non-Go ecosystems (Syft also catalogues GitHub Actions, say) have no Go graph at
all and stay at ``-1``.

Like the Syft sandbox, output is read from stdout because the backend reaches
Docker only through its socket. Unlike Syft, this container needs the network
to fetch modules from the Go proxy, so it cannot use ``network_mode="none"``.
It caches modules in a shared volume: a cold run downloads several hundred MB
and takes minutes, while a warm run resolves the same graph in seconds.
"""

import json
import logging
import re
from collections import deque
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy.orm import Session

from app.db.models import Dependency, DependencyVersion, ReleaseDependency
from app.pipeline.fetch import (
    _docker_client,
    _ensure_image,
    _remove_stale_container,
    _stop_container,
    _wait_for_exit,
)

try:  # Keep the API importable without the SDK installed.
    import docker
    from docker.errors import DockerException, NotFound
except ImportError:  # pragma: no cover - exercised only in a broken image
    docker = None

    class DockerException(Exception):
        pass


logger = logging.getLogger(__name__)

GO_GRAPH_IMAGE = "depchain-gomod:latest"

# A cold run downloads every module the project needs, which takes minutes; a
# warm run is seconds. The budget covers the cold path.
GO_GRAPH_TIMEOUT_SECONDS = 900

# Resolving the import graph needs real memory, though nothing is compiled.
GO_GRAPH_MEMORY_LIMIT = "2g"
GO_GRAPH_PIDS_LIMIT = 256

GO_GRAPH_UID = 65532
GO_GRAPH_GID = 65532

SOURCE_MOUNT_PATH = "/src"
REPO_SUBDIR = "repo"
CACHE_MOUNT_PATH = "/modcache"

# Shared across every scan: re-downloading several hundred MB of modules for
# each release of each project would be indefensible.
GO_CACHE_VOLUME = "depchain-go-modcache"

# Sentinels separating the three documents the container prints. go.mod is
# echoed raw and `go list -json` is a stream of concatenated objects, so
# neither can be parsed as a single JSON value.
GOMOD_MARKER = "===GOMOD==="
GRAPH_MARKER = "===GOMODGRAPH==="
LIST_MARKER = "===GOLIST==="

# `go list -json ./...` on a very large project can be tens of MB. This only
# guards against a runaway.
MAX_GO_OUTPUT_BYTES = 128 * 1024 * 1024

# How much of a container stream to keep in an error message.
LOG_TAIL_CHARS = 2000

# Only Go module dependencies carry depth.
GO_ECOSYSTEM = "golang"

DEPTH_UNKNOWN = -1

# A module line: path, a v-prefixed version, then anything else (the
# "// indirect" comment, or a "=>" replacement clause).
_MODULE_LINE = re.compile(r"^(\S+)\s+(v\S+)(.*)$")


class GoGraphError(Exception):
    """The Go dependency graph could not be produced or understood."""


@dataclass
class GoMetadata:
    """The three documents ``read_go_metadata`` prints, plus go's stderr tail.

    The three sections come from **stdout only**. On a cold module cache
    ``go list`` emits "go: downloading ..." on stderr before its first JSON
    object; reading stdout and stderr together mixes those lines into the JSON
    stream, which is exactly the live "could not parse go list output: Expecting
    value: line 1 column 1 (char 0)" failure. stderr is kept separately and only
    ever surfaces inside an error message.
    """

    gomod: str
    graph: str
    listing: str
    stderr_tail: str = ""

    def stderr_suffix(self) -> str:
        if not self.stderr_tail:
            return ""
        return f"\n--- go stderr (tail) ---\n{self.stderr_tail}"


@dataclass
class GoMetadata:
    """The three go.mod/graph/list documents plus go's stderr tail.

    stdout and stderr are kept apart on purpose. The three sections must be read
    from stdout alone: with a cold module cache ``go list`` writes
    ``go: downloading ...`` progress to stderr, and reading both streams
    concatenates that text into the JSON stream, so the first object after the
    list marker is a download line and parsing fails at character 0. The stderr
    tail is retained only for error messages.
    """

    gomod: str = ""
    graph: str = ""
    listing: str = ""
    stderr_tail: str = ""

    def stderr_suffix(self) -> str:
        if not self.stderr_tail:
            return ""
        return f"\n--- go stderr (tail) ---\n{self.stderr_tail}"


@dataclass
class GoGraphResult:
    """Outcome of resolving Go directness and depth for one scan."""

    modules: int = 0
    matched: int = 0
    direct: int = 0
    max_depth: int = 0
    import_graph_depth: int = 0
    fallback_depth: int = 0
    unmatched_ecosystems: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "modules": self.modules,
            "matched": self.matched,
            "direct": self.direct,
            "max_depth": self.max_depth,
            "import_graph_depth": self.import_graph_depth,
            "fallback_depth": self.fallback_depth,
            "unmatched_ecosystems": list(self.unmatched_ecosystems),
            "warnings": list(self.warnings),
        }


# --- parsing -------------------------------------------------------------


def parse_go_mod(text: str) -> tuple[set[str], set[str]]:
    """Split a go.mod's ``require`` directives into direct and indirect sets.

    Returns ``(direct, indirect)`` module paths. Replacement clauses
    (``a v1 => b v2``) resolve to the replacement, which is the module the build
    actually uses.
    """
    direct: set[str] = set()
    indirect: set[str] = set()
    in_require = False

    for raw in text.splitlines():
        stripped = raw.strip()
        if not stripped or stripped.startswith("//"):
            continue
        if stripped == ")":
            in_require = False
            continue
        if stripped.startswith("require ("):
            in_require = True
            continue
        if stripped.startswith("require "):
            _record_module(stripped[len("require ") :].strip(), direct, indirect)
            continue
        if in_require:
            _record_module(stripped, direct, indirect)

    return direct, indirect


def _record_module(text: str, direct: set[str], indirect: set[str]) -> None:
    match = _MODULE_LINE.match(text)
    if match is None:
        return
    path, version, tail = match.groups()
    if not path or "/" not in path and "." not in path:
        # go.mod requirement paths are always path-like.
        return
    if "=>" in tail:
        # ``a v1.0.0 => b v2.0.0``: the build uses the right-hand side.
        replacement = _MODULE_LINE.match(tail.split("=>", 1)[1].strip())
        if replacement is None:
            return
        path, version, tail = replacement.groups()
    if "indirect" in tail:
        indirect.add(path)
    else:
        direct.add(path)


def main_module_name(gomod_text: str) -> str:
    """Read the ``module`` line, the most trustworthy statement of identity."""
    for raw in gomod_text.splitlines():
        stripped = raw.strip()
        if stripped.startswith("module "):
            return stripped[len("module ") :].strip().strip('"')
    return ""


def parse_mod_graph(text: str) -> dict[tuple[str, str | None], set[tuple[str, str | None]]]:
    """Parse ``go mod graph`` output into ``node -> successors``.

    Nodes are ``(module_path, version)``; the main module carries no version.
    """
    edges: dict[tuple[str, str | None], set[tuple[str, str | None]]] = {}
    for raw in text.splitlines():
        parts = raw.strip().split()
        if len(parts) != 2:
            continue
        parent, child = _node(parts[0]), _node(parts[1])
        if parent is None or child is None:
            continue
        edges.setdefault(parent, set()).add(child)
    return edges


def module_graph_depths(
    edges: dict[tuple[str, str | None], set[tuple[str, str | None]]],
    main_module: str,
) -> dict[tuple[str, str], int]:
    """Module-level distance from the main module, for every requirement."""
    depths: dict[tuple[str, str | None], int] = {(main_module, None): 0}
    queue: deque[tuple[str, str | None]] = deque([(main_module, None)])
    while queue:
        current = queue.popleft()
        for child in edges.get(current, ()):
            if child[0] == main_module or child in depths:
                continue
            depths[child] = depths[current] + 1
            queue.append(child)
    return {
        (path, version): depth
        for (path, version), depth in depths.items()
        if path != main_module and version is not None
    }


def parse_go_list(text: str) -> tuple[dict[tuple[str, str | None], int], int]:
    """Parse a ``go list -json`` stream into import depths.

    Returns ``(module_key -> shallowest depth, packages_with_errors)``. The
    command emits a stream of concatenated JSON objects rather than one array,
    and a package may legitimately fail to load on this platform, which is why
    the error count is reported rather than raised.
    """
    decoder = json.JSONDecoder()
    packages: list[dict[str, Any]] = []
    index = 0
    length = len(text)
    while index < length:
        while index < length and text[index].isspace():
            index += 1
        if index >= length:
            break
        try:
            obj, index = decoder.raw_decode(text, index)
        except json.JSONDecodeError as exc:
            raise GoGraphError(f"could not parse go list output: {exc}") from exc
        if isinstance(obj, dict):
            packages.append(obj)

    if not packages:
        raise GoGraphError("go list returned no packages")

    imports = {p.get("ImportPath"): p.get("Imports") or [] for p in packages}
    main_packages = [p for p in packages if (p.get("Module") or {}).get("Main")]
    if not main_packages:
        raise GoGraphError("go list reported no packages belonging to the main module")

    # Breadth-first from every main-module package at once: depth 0 is the
    # project itself, so a package it imports directly is depth 1.
    depths: dict[str, int] = {p["ImportPath"]: 0 for p in main_packages}
    queue: deque[str] = deque(depths)
    while queue:
        current = queue.popleft()
        for child in imports.get(current, ()):
            if child not in depths:
                depths[child] = depths[current] + 1
                queue.append(child)

    module_depths: dict[tuple[str, str | None], int] = {}
    for package in packages:
        module = package.get("Module")
        if not module or module.get("Main") or not module.get("Path"):
            continue
        import_path = package.get("ImportPath")
        if import_path not in depths:
            continue
        key = (module["Path"], module.get("Version"))
        depth = depths[import_path]
        if key not in module_depths or depth < module_depths[key]:
            module_depths[key] = depth

    errors = sum(1 for p in packages if p.get("Error"))
    return module_depths, errors


def _node(ref: str) -> tuple[str, str | None] | None:
    ref = ref.strip()
    if not ref:
        return None
    if "@" in ref:
        path, _, version = ref.rpartition("@")
        return (path, version or None) if path else None
    return (ref, None)


def _split_container_output(stdout: bytes) -> GoMetadata:
    """Split container stdout into the go.mod, module graph and import graph.

    Located by index rather than by chained ``partition`` calls: the three
    markers have to be ordered, and an earlier version of this silently
    returned an empty go.mod because the first marker sits at offset 0.

    Input must be **stdout only**. If stderr was merged in, a "go: downloading
    ..." line can sit between the list marker and the first JSON object, which
    is what raised "Expecting value: line 1 column 1" when the caller read both
    streams together.
    """
    text = stdout.decode("utf-8", errors="replace")
    try:
        gomod_at = text.index(GOMOD_MARKER)
        graph_at = text.index(GRAPH_MARKER)
        list_at = text.index(LIST_MARKER)
    except ValueError as exc:
        raise GoGraphError(
            "container output did not contain the expected section markers"
        ) from exc
    if not gomod_at < graph_at < list_at:
        raise GoGraphError("container output sections arrived out of order")

    gomod = text[gomod_at + len(GOMOD_MARKER) : graph_at]
    graph = text[graph_at + len(GRAPH_MARKER) : list_at]
    listing = text[list_at + len(LIST_MARKER) :]
    return GoMetadata(gomod.strip(), graph.strip(), listing.strip())


def _stream_tail(
    container: Any, *, stdout: bool, stderr: bool, limit: int = LOG_TAIL_CHARS
) -> str:
    """One container stream, decoded and truncated for an error message."""
    try:
        raw = container.logs(stdout=stdout, stderr=stderr)
    except Exception as exc:  # noqa: BLE001 - diagnostics must never mask the cause
        return f"<could not read container logs: {exc}>"
    if isinstance(raw, bytes):
        text = raw.decode("utf-8", errors="replace")
    else:
        text = str(raw)
    text = text.strip()
    if len(text) > limit:
        text = "...[truncated]...\n" + text[-limit:]
    return text


def _stderr_suffix(container: Any) -> str:
    """Format go's stderr tail for appending to an error message."""
    tail = _stream_tail(container, stdout=False, stderr=True)
    if not tail:
        return ""
    return f"\n--- go stderr (tail) ---\n{tail}"


# --- container ------------------------------------------------------------


def _ensure_cache_volume(docker_client: Any) -> None:
    """Create the shared module cache and hand it to the non-root uid.

    A named volume starts out owned by root, and the work container runs as
    65532 so it cannot create anything inside it. Fixing ownership once at
    creation keeps the untrusted workload itself unprivileged. The step is
    idempotent and only ever touches an otherwise empty cache directory.
    """
    try:
        docker_client.volumes.get(GO_CACHE_VOLUME)
        exists = True
    except NotFound:
        exists = False
    except DockerException:
        exists = True  # Assume present; the work container will report the truth.

    if not exists:
        try:
            docker_client.volumes.create(GO_CACHE_VOLUME)
        except DockerException as exc:
            raise GoGraphError(f"could not create the module cache volume: {exc}") from exc

    init_name = f"depchain-gomod-cache-init"
    _remove_stale_container(docker_client, init_name)
    container = None
    try:
        container = docker_client.containers.run(
            GO_GRAPH_IMAGE,
            entrypoint=["sh"],
            command=["-c", f"chown {GO_GRAPH_UID}:{GO_GRAPH_GID} {CACHE_MOUNT_PATH}"],
            volumes={GO_CACHE_VOLUME: {"bind": CACHE_MOUNT_PATH, "mode": "rw"}},
            detach=True,
            user="0:0",
            # The one capability this step needs, and nothing else.
            cap_drop=["ALL"],
            cap_add=["CHOWN"],
            security_opt=["no-new-privileges"],
            read_only=True,
            mem_limit="64m",
            pids_limit=32,
            network_mode="none",
            labels={"depchain.step": "go-cache-init"},
        )
        exit_code, timed_out, detail = _wait_for_exit(container, 60)
        if timed_out or exit_code != 0:
            raise GoGraphError(
                f"could not initialise the module cache volume "
                f"(exit={exit_code}, timed_out={timed_out}, {detail})"
            )
    except GoGraphError:
        _remove_stale_container(docker_client, init_name)
        raise
    except DockerException as exc:
        _remove_stale_container(docker_client, init_name)
        raise GoGraphError(f"module cache init failed: {exc}") from exc
    finally:
        _remove_stale_container(docker_client, init_name)


def read_go_metadata(
    docker_client: Any,
    volume: str,
    workdir: str = f"{SOURCE_MOUNT_PATH}/{REPO_SUBDIR}",
) -> GoMetadata:
    """Run the Go toolchain over the source volume and return its three outputs.

    ``go list`` runs first so the modules are downloaded before the module graph
    is read from the same warm cache. All three documents share one container so
    the expensive download is paid exactly once.

    Only stdout is parsed. ``go list`` writes "go: downloading ..." progress to
    stderr while it warms the module cache, and reading both streams mixes those
    lines into the JSON, the exact "could not parse go list output: Expecting
    value: line 1 column 1" failure seen live on a cold cache. stderr is read
    separately and only ever surfaces inside an error message.
    """
    _ensure_image(docker_client, GO_GRAPH_IMAGE)
    _ensure_cache_volume(docker_client)

    name = f"depchain-gomod-{volume.rsplit('-', 1)[-1]}"
    _remove_stale_container(docker_client, name)

    script = (
        f'printf "{GOMOD_MARKER}\\n"; cat go.mod; '
        f'printf "{GRAPH_MARKER}\\n"; go mod graph; '
        f'printf "{LIST_MARKER}\\n"; go list -e -deps -json ./...'
    )

    container = None
    exit_code = None
    timed_out = False
    detail = ""
    try:
        container = docker_client.containers.run(
            GO_GRAPH_IMAGE,
            entrypoint=["sh"],
            command=["-c", script],
            volumes={
                volume: {"bind": SOURCE_MOUNT_PATH, "mode": "ro"},
                GO_CACHE_VOLUME: {"bind": CACHE_MOUNT_PATH, "mode": "rw"},
            },
            detach=True,
            user=f"{GO_GRAPH_UID}:{GO_GRAPH_GID}",
            # Passed explicitly rather than inherited from the image so the
            # cache cannot silently end up on the ephemeral tmpfs, which would
            # re-download every module on every scan.
            environment={
                "HOME": "/tmp",
                "GOMODCACHE": CACHE_MOUNT_PATH,
                "GOCACHE": "/tmp/.cache/go-build",
                "GOFLAGS": "-mod=readonly",
                "GOTOOLCHAIN": "local",
                "CGO_ENABLED": "0",
            },
            cap_drop=["ALL"],
            security_opt=["no-new-privileges"],
            read_only=True,
            tmpfs={"/tmp": f"rw,size=512m,uid={GO_GRAPH_UID},gid={GO_GRAPH_GID}"},
            mem_limit=GO_GRAPH_MEMORY_LIMIT,
            memswap_limit=GO_GRAPH_MEMORY_LIMIT,
            pids_limit=GO_GRAPH_PIDS_LIMIT,
            working_dir=workdir,
            labels={"depchain.step": "go-mod-graph"},
        )
        exit_code, timed_out, detail = _wait_for_exit(
            container, GO_GRAPH_TIMEOUT_SECONDS
        )
        if timed_out:
            _stop_container(container)
            _remove_stale_container(docker_client, name)
            raise GoGraphError(
                f"the Go toolchain exceeded the {GO_GRAPH_TIMEOUT_SECONDS}s timeout "
                f"and was stopped ({detail})"
            )
    except GoGraphError:
        raise
    except DockerException as exc:
        _remove_stale_container(docker_client, name)
        raise GoGraphError(f"could not run the Go toolchain container: {exc}") from exc
    except Exception as exc:  # noqa: BLE001 - surfaced as a pipeline warning
        if container is not None:
            _stop_container(container)
        _remove_stale_container(docker_client, name)
        raise GoGraphError(f"Go toolchain container failed: {exc}") from exc

    try:
        if exit_code != 0:
            raise GoGraphError(
                f"the Go toolchain exited with code {exit_code} ({detail})"
                f"{_stderr_suffix(container)}"
            )
        # stdout and stderr are read as separate streams so stderr never lands
        # in the middle of the JSON we parse.
        stdout_logs = container.logs(stdout=True, stderr=False)
        stderr_tail = _stream_tail(container, stdout=False, stderr=True)
        if len(stdout_logs) > MAX_GO_OUTPUT_BYTES:
            raise GoGraphError(
                f"go list produced {len(stdout_logs)} bytes, above the "
                f"{MAX_GO_OUTPUT_BYTES} byte sanity limit"
            )
        try:
            metadata = _split_container_output(stdout_logs)
        except GoGraphError as exc:
            raise GoGraphError(f"{exc}{_stderr_suffix(container)}") from exc
        metadata.stderr_tail = stderr_tail
        return metadata
    finally:
        _remove_stale_container(docker_client, name)


# --- database -------------------------------------------------------------


def resolve_go_graph(
    db: Session,
    scan_id: int,
    *,
    docker_client: Any | None = None,
    volume: str,
    repo_url: str = "",
) -> GoGraphResult:
    """Annotate a scan's Go dependencies with directness and depth.

    Only rows that already exist are touched: the SBOM stays the authority on
    what a release contains, and the Go toolchain only supplies the annotation
    Syft cannot. The module graph reaches far more modules than are built (636
    against 147 for Geth), so inserting from it would invent dependencies.
    """
    result = GoGraphResult()
    if docker_client is None:
        docker_client = _docker_client()

    metadata = read_go_metadata(docker_client, volume)
    gomod_text, graph_text, list_text = (
        metadata.gomod,
        metadata.graph,
        metadata.listing,
    )

    main_module = main_module_name(gomod_text)
    if not main_module:
        raise GoGraphError("go.mod declares no module path")

    direct_requires, indirect_requires = parse_go_mod(gomod_text)
    import_depths, load_errors = parse_go_list(list_text)
    module_depths = module_graph_depths(parse_mod_graph(graph_text), main_module)

    result.modules = len(module_depths)
    result.import_graph_depth = len(import_depths)

    rows = (
        db.query(Dependency, DependencyVersion, ReleaseDependency)
        .join(
            DependencyVersion,
            DependencyVersion.id == ReleaseDependency.dependency_version_id,
        )
        .join(Dependency, Dependency.id == DependencyVersion.dependency_id)
        .filter(
            ReleaseDependency.scan_id == scan_id,
            Dependency.ecosystem == GO_ECOSYSTEM,
        )
        .all()
    )

    for dependency, version, link in rows:
        key = (dependency.package_name, version.version)
        # Prefer the real import depth; fall back to module-graph depth for
        # requirements that are not built on this platform.
        depth = import_depths.get(key)
        source = "import"
        if depth is None:
            depth = module_depths.get(key)
            source = "module"
        if depth is None:
            link.depth = DEPTH_UNKNOWN
            link.is_direct = dependency.package_name in direct_requires
            continue

        link.depth = depth
        # Go's own "// indirect" marker decides directness. A depth of 1 does
        # not: since Go 1.17 every transitive dependency is listed in the main
        # go.mod, so all of them are graph neighbours of the root.
        link.is_direct = dependency.package_name in direct_requires
        result.matched += 1
        result.direct += 1 if link.is_direct else 0
        result.max_depth = max(result.max_depth, depth)
        if source == "module":
            result.fallback_depth += 1

    db.commit()

    unmatched = _unmatched_ecosystems(db, scan_id)
    if unmatched:
        result.unmatched_ecosystems = sorted(unmatched)
        result.warnings.append(
            "no Go graph covers the "
            + ", ".join(sorted(unmatched))
            + " dependencies; they keep depth=-1"
        )
    if result.fallback_depth:
        result.warnings.append(
            f"{result.fallback_depth} requirement(s) are not built on this platform "
            f"(platform-specific or cgo-only); their depth is the module-graph depth"
        )
    if load_errors:
        result.warnings.append(
            f"{load_errors} package(s) failed to load for this platform and were "
            f"left out of the import graph"
        )

    logger.info(
        "Scan %s: %d/%d Go requirements annotated (%d direct, max depth %d, "
        "%d via module-graph fallback)",
        scan_id,
        result.matched,
        len(rows),
        result.direct,
        result.max_depth,
        result.fallback_depth,
    )
    logger.debug(
        "Scan %s: go.mod lists %d direct and %d // indirect requirements",
        scan_id,
        len(direct_requires),
        len(indirect_requires),
    )
    return result


def _unmatched_ecosystems(db: Session, scan_id: int) -> set[str]:
    rows = (
        db.query(Dependency.ecosystem)
        .join(DependencyVersion, DependencyVersion.dependency_id == Dependency.id)
        .join(
            ReleaseDependency,
            ReleaseDependency.dependency_version_id == DependencyVersion.id,
        )
        .filter(
            ReleaseDependency.scan_id == scan_id,
            Dependency.ecosystem != GO_ECOSYSTEM,
            ReleaseDependency.depth == DEPTH_UNKNOWN,
        )
        .distinct()
        .all()
    )
    return {ecosystem for (ecosystem,) in rows}