"""Java (Gradle) clients: the module graph from ``settings.gradle`` and ``build.gradle``.

Besu is a multi-project Gradle build. ``settings.gradle`` names its modules
(``include 'ethereum:core'``) and each module's ``build.gradle`` declares what
it depends on: other modules (``implementation project(':ethereum:rlp')``) and
third-party libraries (``implementation 'io.netty:netty-handler'``). That is
enough for DepChain's zone algorithm: modules are the first-party nodes, zone
patterns match their paths (``ethereum/core``), and a library a module declares
is one hop from it.

Read as text only; Gradle never runs. Known limits, recorded with each scan:

* Only configurations that end up in the shipped program count
  (``implementation``, ``api``, ``runtimeOnly`` and the old ``compile`` and
  ``runtime``); test, annotation-processor and compile-only ones do not.
* Libraries that come in *transitively* (through another library) are not in
  ``build.gradle``; they get no role, so the score uses the "unknown context"
  value for them, as for any dependency the graph does not reach.
* Dependencies declared through Gradle version catalogs (``libs.x.y``) or code
  are not read.
"""

from __future__ import annotations

import io
import logging
import re
import tarfile
from dataclasses import dataclass, field
from typing import Any

logger = logging.getLogger(__name__)

MAX_FILE_BYTES = 2 * 1024 * 1024
RUNTIME_CONFIGS = ("implementation", "api", "runtimeOnly", "compile", "runtime")
ROOT_PROJECT = ":"

_CONFIG = "|".join(RUNTIME_CONFIGS)
_EXTERNAL = re.compile(
    rf"^\s*({_CONFIG})\s*\(?\s*(?:platform\s*\(\s*|enforcedPlatform\s*\(\s*)?"
    r"['\"]([A-Za-z0-9_.\-]+):([A-Za-z0-9_.\-]+)(?::[^'\"]*)?['\"]",
    re.MULTILINE,
)
_PROJECT = re.compile(
    rf"^\s*({_CONFIG})\s*\(?\s*project\s*\(\s*(?:path\s*:\s*)?['\"](:?[A-Za-z0-9_.\-:]+)['\"]",
    re.MULTILINE,
)
_INCLUDE_LINE = re.compile(r"^\s*include\b(.*)$", re.MULTILINE)
_QUOTED = re.compile(r"['\"]([A-Za-z0-9_.\-:]+)['\"]")


class GradleGraphError(RuntimeError):
    """The Gradle files could not be read or understood."""


@dataclass
class GradleModule:
    path: str  # ":ethereum:core"
    projects: list[str] = field(default_factory=list)  # module paths it depends on
    libraries: list[str] = field(default_factory=list)  # "group:artifact"

    @property
    def relative(self) -> str:
        """``:ethereum:core`` -> ``ethereum/core`` (what zone patterns match)."""
        return self.path.strip(":").replace(":", "/")


def project_path(name: str) -> str:
    return ":" + name.strip(":")


def parse_settings(text: str) -> list[str]:
    """Module paths named by ``include`` lines (``include 'a:b', ':c'`` or ``include(':x')``)."""
    paths: list[str] = []
    for line in _INCLUDE_LINE.findall(text):
        for name in _QUOTED.findall(line.split("//", 1)[0]):
            path = project_path(name)
            if path not in paths:
                paths.append(path)
    return paths


def _strip_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.DOTALL)
    return re.sub(r"(?m)//.*$", "", text)


def parse_build(path: str, text: str) -> GradleModule:
    """Runtime dependencies declared in one ``build.gradle``."""
    body = _strip_comments(text)
    module = GradleModule(path=path)
    for _config, group, artifact in _EXTERNAL.findall(body):
        coordinate = f"{group}:{artifact}"
        if coordinate not in module.libraries:
            module.libraries.append(coordinate)
    for _config, target in _PROJECT.findall(body):
        target = project_path(target)
        if target != path and target not in module.projects:
            module.projects.append(target)
    return module


def build_file_path(module_path: str) -> str:
    """``:ethereum:core`` -> ``ethereum/core/build.gradle``; root -> ``build.gradle``."""
    relative = module_path.strip(":").replace(":", "/")
    return f"{relative}/build.gradle" if relative else "build.gradle"


def parse_project(files: dict[str, str]) -> tuple[list[GradleModule], list[str]]:
    """Modules from ``settings.gradle`` plus each module's ``build.gradle``.

    ``files`` maps repository-relative paths to text. Returns (modules,
    warnings); a module whose build file is missing is kept with no
    dependencies and noted.
    """
    settings = files.get("settings.gradle")
    if settings is None:
        raise GradleGraphError("settings.gradle not found at the repository root")
    paths = parse_settings(settings)
    if not paths:
        raise GradleGraphError("settings.gradle includes no modules")
    warnings: list[str] = []
    modules = []
    for path in [ROOT_PROJECT, *paths]:
        text = files.get(build_file_path(path))
        if text is None:
            if path != ROOT_PROJECT:
                warnings.append(f"no build.gradle for {path}")
            modules.append(GradleModule(path=path))
            continue
        modules.append(parse_build(path, text))
    missing = sorted({p for m in modules for p in m.projects} - {m.path for m in modules})
    if missing:
        warnings.append(f"{len(missing)} referenced modules are not in settings.gradle: "
                        + ", ".join(missing[:5]))
    return modules, warnings


def read_files(docker_client: Any, volume: str, image: str, paths: list[str]) -> dict[str, str]:
    """Copy text files out of the fetched source volume (container created, never started)."""
    container = docker_client.containers.create(
        image, command=["true"], network_mode="none",
        volumes={volume: {"bind": "/src", "mode": "ro"}},
        labels={"depchain.phase": "gradle-graph"},
    )
    out: dict[str, str] = {}
    try:
        for rel in paths:
            if ".." in rel.split("/") or rel.startswith("/"):
                continue
            try:
                stream, _stat = container.get_archive(f"/src/repo/{rel}")
            except Exception:  # noqa: BLE001 - missing file
                continue
            buffer = io.BytesIO()
            for chunk in stream:
                buffer.write(chunk)
                if buffer.tell() > MAX_FILE_BYTES:
                    break
            buffer.seek(0)
            try:
                with tarfile.open(fileobj=buffer) as archive:
                    members = [m for m in archive.getmembers() if m.isfile()]
                    if len(members) != 1:
                        continue
                    handle = archive.extractfile(members[0])
                    data = handle.read(MAX_FILE_BYTES) if handle else b""
            except tarfile.TarError:
                continue
            out[rel] = data.decode("utf-8", errors="replace")
    finally:
        try:
            container.remove(force=True)
        except Exception as exc:  # noqa: BLE001
            logger.warning("Could not remove the Gradle reader container: %s", exc)
    return out


def read_project(docker_client: Any, volume: str, image: str) -> dict[str, str]:
    """settings.gradle, then the build.gradle of every module it includes."""
    files = read_files(docker_client, volume, image, ["settings.gradle"])
    if "settings.gradle" not in files:
        raise GradleGraphError("settings.gradle not found at the repository root")
    paths = parse_settings(files["settings.gradle"])
    files.update(read_files(docker_client, volume, image,
                            [build_file_path(p) for p in [ROOT_PROJECT, *paths]]))
    return files
