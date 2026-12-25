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
from typing import Any

logger = logging.getLogger(__name__)

GRADLE_DEPENDENCY_MANAGER = "gradle"
# Official images and where each keeps its runtime jars.
CLIENT_IMAGES = {"besu": ("hyperledger/besu", "/opt/besu/lib")}
LIB_DIR_IN_VOLUME = "lib"  # the jars land at /src/lib in the scan volume
SOURCE_MOUNT = "/src"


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
    """A client's own jars: same version as the release and a client name in them.

    Besu's modules are built by Gradle without Maven metadata, so Syft names
    them from the jar file (for example ``besu-ethereum-core``) and gives them
    the release version. Third-party jars never carry the release version and
    a Besu name together.
    """
    if version.removeprefix("v") != version_tag.removeprefix("v"):
        return False
    lowered = component_name.lower()
    return any(word in lowered for word in ("besu", "hyperledger", "plugin-api"))
