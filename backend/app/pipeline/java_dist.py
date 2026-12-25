"""Java clients: take the runtime jars from the official release image.

A Gradle build has no lock file in Besu's repository, and resolving the real
runtime classpath would mean running Gradle (a JVM, network access and code
from the repository). The release already contains the answer: the official
Docker image ships the distribution, and its ``lib`` folder holds exactly the
jars that run. DepChain copies that folder into the scan's volume and lets
Syft catalogue the jars, so the SBOM is what operators actually run.

Nothing from the image is executed: a container is *created* from it (never
started) only to copy the folder out with ``get_archive``, and the copy goes
into the scan volume through a second created-only container.
"""

from __future__ import annotations

import logging
import re
from typing import Any

logger = logging.getLogger(__name__)

GRADLE_DEPENDENCY_MANAGER = "gradle"
# Official images and where each keeps its runtime jars.
CLIENT_IMAGES = {"besu": ("hyperledger/besu", "/opt/besu/lib")}
LIB_DIR_IN_VOLUME = "lib"  # the jars land at /src/lib in the scan volume
SOURCE_MOUNT = "/src"
# Syft copies each jar to /tmp before reading it: give Java scans room, and
# process one archive at a time (SYFT_PARALLELISM=1).
SYFT_TMPFS = "512m"
SYFT_MEMORY_LIMIT = "1g"


class JavaDistError(RuntimeError):
    """The release image or its jar folder could not be obtained."""


def image_for(client_slug: str, version_tag: str) -> tuple[str, str, str]:
    """(repository, tag, lib path) of the client's official image for a release."""
    try:
        repository, lib_path = CLIENT_IMAGES[client_slug]
    except KeyError:
        raise JavaDistError(f"no official image is known for client {client_slug!r}") from None
    return repository, version_tag.removeprefix("v"), lib_path


def _remove(container: Any) -> None:
    try:
        container.remove(force=True)
    except Exception as exc:  # noqa: BLE001 - best effort cleanup
        logger.warning("Could not remove a helper container: %s", exc)


def copy_runtime_jars(docker_client: Any, client_slug: str, version_tag: str,
                      volume: str, helper_image: str) -> dict[str, Any]:
    """Pull the release image and copy its jar folder to ``/src/lib`` in the volume."""
    repository, tag, lib_path = image_for(client_slug, version_tag)
    reference = f"{repository}:{tag}"
    try:
        image = docker_client.images.pull(repository, tag=tag)
    except Exception as exc:  # noqa: BLE001 - docker NotFound, network errors
        raise JavaDistError(f"could not pull the release image {reference}: {exc}") from exc
    digests = list(getattr(image, "attrs", {}).get("RepoDigests") or [])

    source = docker_client.containers.create(
        reference, command=["true"], entrypoint=["true"], network_mode="none",
        labels={"depchain.phase": "java-dist"},
    )
    try:
        try:
            stream, stat = source.get_archive(lib_path)
        except Exception as exc:  # noqa: BLE001
            raise JavaDistError(f"{reference} has no {lib_path} folder: {exc}") from exc
        if not (int((stat or {}).get("mode") or 0) & 0x80000000):  # os.ModeDir in Docker's stat
            raise JavaDistError(f"{lib_path} in {reference} is not a folder")
        target = docker_client.containers.create(
            helper_image, command=["true"], network_mode="none",
            volumes={volume: {"bind": SOURCE_MOUNT, "mode": "rw"}},
            labels={"depchain.phase": "java-dist"},
        )
        try:
            # The archive's top entry is the folder itself ("lib/..."), so
            # putting it at /src gives /src/lib.
            if not target.put_archive(SOURCE_MOUNT, stream):
                raise JavaDistError("could not write the jars into the scan volume")
        finally:
            _remove(target)
    finally:
        _remove(source)
    return {"image": reference, "image_digests": digests, "lib_path": lib_path,
            "copied_to": f"{SOURCE_MOUNT}/{LIB_DIR_IN_VOLUME}"}


def is_first_party(component_name: str, version: str, version_tag: str) -> bool:
    """A client's own jars: they carry the release's own version.

    Besu's modules are built by Gradle without Maven metadata and named after
    the module (``core-21.10.0.jar``, ``crypto-21.10.0.jar``, also
    ``core-support-test-21.10.0-test-support.jar``), so the name alone does not
    tell them apart from libraries such as web3j's ``core-4.8.6.jar``; the
    version does. No third-party jar in a Besu release has the release's
    version.
    """
    v = version.removeprefix("v")
    tag = version_tag.removeprefix("v")
    return v == tag or v.startswith(tag + "-")


_COORD = re.compile(r"['\"]([A-Za-z0-9_.\-]+):([A-Za-z0-9_.\-]+)(?::[^'\"\s]*)?['\"]")
_DEPSET = re.compile(r"dependencySet\s*\(\s*group\s*:\s*['\"]([^'\"]+)['\"][^)]*\)\s*\{([^}]*)\}", re.DOTALL)
_ENTRY = re.compile(r"entry\s*\(?\s*['\"]([A-Za-z0-9_.\-]+)['\"]")


def declared_coordinates(files: dict[str, str]) -> set[str]:
    """Every ``group:artifact`` a Gradle build names (build files and version pins)."""
    out: set[str] = set()
    for text in files.values():
        for group, artifact in _COORD.findall(text):
            if "." in group or group.islower():
                out.add(f"{group}:{artifact}")
        for group, body in _DEPSET.findall(text):
            out.update(f"{group}:{a}" for a in _ENTRY.findall(body))
    return out


def _guessed(name: str, purl: str) -> bool:
    """Syft's guess when a jar has no Maven metadata: group == artifact."""
    body = purl.split("?", 1)[0].removeprefix("pkg:maven/").rsplit("@", 1)[0]
    group, _, artifact = body.rpartition("/")
    return bool(artifact) and group == artifact


def repair_groups(components: list[dict[str, Any]], declared: set[str]) -> tuple[list[dict[str, Any]], list[str]]:
    """Give jars with a guessed group the group the build declares, when only one fits."""
    by_artifact: dict[str, list[str]] = {}
    for coord in declared:
        group, _, artifact = coord.partition(":")
        by_artifact.setdefault(artifact, []).append(group)
    out, repaired = [], []
    for c in components:
        purl = str(c.get("purl") or "")
        name = str(c.get("name") or "")
        if purl.startswith("pkg:maven/") and _guessed(name, purl) and len(by_artifact.get(name, [])) == 1:
            group = by_artifact[name][0]
            rest = purl.split("@", 1)
            new = f"pkg:maven/{group}/{name}" + (f"@{rest[1]}" if len(rest) == 2 else "")
            c = {**c, "purl": new, "group": group}
            repaired.append(f"{name}:{name} -> {group}:{name}")
        out.append(c)
    return out, repaired


def list_jars(docker_client: Any, volume: str, image: str) -> list[str]:
    """Names of the jar files copied to /src/lib (a short, network-less listing)."""
    output = docker_client.containers.run(
        image, entrypoint=["sh", "-c", f"ls -1 {SOURCE_MOUNT}/{LIB_DIR_IN_VOLUME}"],
        volumes={volume: {"bind": SOURCE_MOUNT, "mode": "ro"}}, network_mode="none",
        remove=True, user="65534:65534", cap_drop=["ALL"], read_only=True,
        labels={"depchain.phase": "java-dist"},
    )
    text = output.decode("utf-8", errors="replace") if isinstance(output, bytes) else str(output)
    return sorted(n.strip() for n in text.splitlines() if n.strip().endswith(".jar"))


def coverage(jar_names: list[str], document: dict[str, Any]) -> dict[str, Any]:
    """Which copied jars Syft catalogued (it lists each read archive as a file component)."""
    seen = set()
    for c in document.get("components") or []:
        if c.get("type") == "file":
            seen.add(str(c.get("name") or "").rsplit("/", 1)[-1])
    missing = [j for j in jar_names if j not in seen]
    return {"jars_total": len(jar_names), "jars_catalogued": len(jar_names) - len(missing),
            "jars_not_catalogued": missing}
