"""Keep an offline copy of the Go vulnerability database for govulncheck.

govulncheck normally downloads advisories from vuln.go.dev while it runs. That
needs network access inside the analysis sandbox, which failed in practice
(DNS timeouts) and is weaker isolation. Instead, the backend downloads the
whole database once per run from https://vuln.go.dev/vulndb.zip (published by
the Go team for offline use), and copies it into a Docker volume. The analysis
container then runs with no network at all and ``-db file:///vulndb``.

The copy is made with the Docker API's ``put_archive`` on a container that is
created but never started, so no code runs while the files are written.
"""

from __future__ import annotations

import hashlib
import io
import json
import logging
import tarfile
import zipfile
from dataclasses import dataclass
from typing import Any

import httpx

logger = logging.getLogger(__name__)

VULNDB_URL = "https://vuln.go.dev/vulndb.zip"
VULNDB_VOLUME = "depchain-go-vulndb"
VULNDB_MOUNT_PATH = "/vulndb"
META_FILENAME = "DEPCHAIN_VULNDB.json"
DOWNLOAD_TIMEOUT_SECONDS = 120.0
MAX_ZIP_BYTES = 64 * 1024 * 1024
MAX_FILES = 200_000


class VulnDBError(RuntimeError):
    """The database could not be downloaded or installed."""


@dataclass(frozen=True)
class VulnDBInfo:
    modified: str | None
    sha256: str
    files: int
    source: str = VULNDB_URL

    def as_dict(self) -> dict[str, Any]:
        return {"modified": self.modified, "sha256": self.sha256,
                "files": self.files, "source": self.source}


def download(transport: httpx.BaseTransport | None = None) -> bytes:
    try:
        with httpx.Client(timeout=DOWNLOAD_TIMEOUT_SECONDS, transport=transport,
                          follow_redirects=True) as client:
            response = client.get(VULNDB_URL)
    except httpx.HTTPError as exc:
        raise VulnDBError(f"could not download {VULNDB_URL}: {exc}") from exc
    if response.status_code != 200:
        raise VulnDBError(f"{VULNDB_URL} answered HTTP {response.status_code}")
    if len(response.content) > MAX_ZIP_BYTES:
        raise VulnDBError("vulnerability database download is unexpectedly large")
    return response.content


def to_tar(zip_bytes: bytes) -> tuple[bytes, VulnDBInfo]:
    """Validate the zip and repack it as a tar rooted at the database directory."""
    try:
        archive = zipfile.ZipFile(io.BytesIO(zip_bytes))
    except zipfile.BadZipFile as exc:
        raise VulnDBError("vulnerability database is not a valid zip file") from exc
    names = [n for n in archive.namelist() if not n.endswith("/")]
    if len(names) > MAX_FILES:
        raise VulnDBError("vulnerability database has too many files")
    for name in names:
        if name.startswith("/") or ".." in name.split("/"):
            raise VulnDBError(f"unsafe path in vulnerability database: {name}")
    if "index/db.json" not in names:
        raise VulnDBError("vulnerability database has no index/db.json")
    try:
        modified = json.loads(archive.read("index/db.json")).get("modified")
    except (ValueError, AttributeError):
        modified = None
    info = VulnDBInfo(modified=modified, sha256=hashlib.sha256(zip_bytes).hexdigest(),
                      files=len(names))

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        for name in names:
            data = archive.read(name)
            member = tarfile.TarInfo(name)
            member.size = len(data)
            member.mode = 0o444
            tar.addfile(member, io.BytesIO(data))
        meta = json.dumps(info.as_dict()).encode()
        member = tarfile.TarInfo(META_FILENAME)
        member.size = len(meta)
        member.mode = 0o444
        tar.addfile(member, io.BytesIO(meta))
    return buf.getvalue(), info


def install(docker_client: Any, image: str, tar_bytes: bytes) -> None:
    """Copy the database into the volume through a created-but-never-started container."""
    try:
        docker_client.volumes.create(name=VULNDB_VOLUME)
    except Exception:  # noqa: BLE001 - already exists is fine
        logger.debug("Volume %s already present", VULNDB_VOLUME)
    holder = docker_client.containers.create(
        image,
        entrypoint=["true"],
        volumes={VULNDB_VOLUME: {"bind": VULNDB_MOUNT_PATH, "mode": "rw"}},
        network_mode="none",
        labels={"depchain.step": "vulndb-install"},
    )
    try:
        if not holder.put_archive(VULNDB_MOUNT_PATH, tar_bytes):
            raise VulnDBError("Docker refused to copy the vulnerability database")
    finally:
        try:
            holder.remove(force=True)
        except Exception:  # noqa: BLE001
            pass


def sync(docker_client: Any, image: str,
         transport: httpx.BaseTransport | None = None) -> VulnDBInfo:
    tar_bytes, info = to_tar(download(transport))
    install(docker_client, image, tar_bytes)
    return info
