"""Rust (Cargo) clients: read ``Cargo.lock`` and turn it into DepChain's inputs.

For a Go client the SBOM comes from Syft and the import graph from ``go list``.
For a Rust client such as Solana Agave both come from one file: the
workspace's root ``Cargo.lock``. It is the exact, resolved list of crates that
``cargo build`` uses for the validator, and it records, for every crate, which
other crates it depends on.

Why not Syft for Rust? Syft scans the whole source tree, and Agave's tree holds
four ``Cargo.lock`` files (the validator workspace, on-chain test programs,
developer binaries and CI tooling). Syft merges all four, and it also lists the
workspace's own crates (``solana-core``, ``solana-gossip`` ...) as if they were
third-party dependencies. Reading the root ``Cargo.lock`` directly gives the
validator's build set only, with the workspace's crates recognised as first
party (in ``Cargo.lock`` they are the packages with no ``source``).

Known limits, recorded rather than hidden:

* ``Cargo.lock`` resolves every platform and every optional feature that the
  workspace enables, and it includes the dev-dependencies (test-only crates)
  of workspace members. The dependency list and the distances can therefore
  over-estimate what a particular validator binary contains.
* The graph is crate-level. A crate that depends on another counts as one hop,
  even if only one small module of it uses the dependency. Go's graph in
  DepChain is package-level, which is finer.

Reading the file never starts a container: a container is *created* with the
fetched source volume mounted read-only, the file is copied out with
``get_archive``, and the container is removed. No code from the repository runs.
"""

from __future__ import annotations

import io
import logging
import tarfile
import tomllib
from dataclasses import dataclass, field
from typing import Any

logger = logging.getLogger(__name__)

CARGO_ECOSYSTEM = "cargo"
CARGO_DEPENDENCY_MANAGER = "cargo"
GENERATOR_NAME = "depchain-cargo-lock"
GENERATOR_VERSION = "1"

# Agave's lock file is about 330 KB; anything far larger is not a lock file.
MAX_LOCK_BYTES = 16 * 1024 * 1024
LOCK_PATH_IN_CONTAINER = "/src/repo/Cargo.lock"
ROOT_REF = "workspace"


class CargoLockError(RuntimeError):
    """``Cargo.lock`` is missing, too large or cannot be understood."""


@dataclass(frozen=True)
class CargoPackage:
    name: str
    version: str
    source: str | None  # None = a crate of this workspace (first party)
    dependencies: tuple[str, ...]  # keys of the packages it depends on

    @property
    def key(self) -> str:
        return package_key(self.name, self.version)

    @property
    def is_local(self) -> bool:
        return self.source is None


@dataclass
class CargoLock:
    packages: dict[str, CargoPackage]
    lock_version: int | None = None
    warnings: list[str] = field(default_factory=list)

    @property
    def local(self) -> list[CargoPackage]:
        return [p for p in self.packages.values() if p.is_local]

    @property
    def external(self) -> list[CargoPackage]:
        return [p for p in self.packages.values() if not p.is_local]


def package_key(name: str, version: str) -> str:
    """``serde`` + ``1.0.200`` -> ``serde@1.0.200`` (one node per crate version)."""
    return f"{name}@{version}"


def _resolve(spec: str, by_name: dict[str, list[dict[str, Any]]]) -> str | None:
    """Turn a ``dependencies`` entry into a package key.

    Cargo writes ``"name"`` when only one version of the crate is locked,
    ``"name version"`` when several are, and ``"name version (source)"`` when
    the same name and version come from more than one source.
    """
    parts = spec.split(" ", 2)
    name = parts[0]
    candidates = by_name.get(name) or []
    if len(parts) == 1:
        return package_key(name, candidates[0]["version"]) if len(candidates) == 1 else None
    version = parts[1]
    if any(c["version"] == version for c in candidates):
        return package_key(name, version)
    return None


def parse_cargo_lock(text: str) -> CargoLock:
    """Parse a ``Cargo.lock`` (format v1 to v4) into packages and edges."""
    try:
        document = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise CargoLockError(f"Cargo.lock is not valid TOML: {exc}") from exc
    raw_packages = document.get("package")
    if not isinstance(raw_packages, list) or not raw_packages:
        raise CargoLockError("Cargo.lock lists no packages")

    entries = [
        p for p in raw_packages
        if isinstance(p, dict) and isinstance(p.get("name"), str) and isinstance(p.get("version"), str)
    ]
    by_name: dict[str, list[dict[str, Any]]] = {}
    for entry in entries:
        by_name.setdefault(entry["name"], []).append(entry)

    lock = CargoLock(packages={}, lock_version=document.get("version"))
    unresolved = 0
    duplicates = 0
    for entry in entries:
        deps: list[str] = []
        for spec in entry.get("dependencies") or []:
            key = _resolve(str(spec), by_name)
            if key is None:
                unresolved += 1
            elif key not in deps:
                deps.append(key)
        package = CargoPackage(
            name=entry["name"],
            version=entry["version"],
            source=entry.get("source"),
            dependencies=tuple(deps),
        )
        if package.key in lock.packages:
            # Same name and version from two sources (for example crates.io and
            # a git fork). Keep the first; one OSV query covers both anyway.
            duplicates += 1
            continue
        lock.packages[package.key] = package

    if not lock.local:
        raise CargoLockError(
            "Cargo.lock has no workspace crates (packages without a source); "
            "is this the workspace's root lock file?"
        )
    if unresolved:
        lock.warnings.append(f"{unresolved} dependency entries in Cargo.lock could not be resolved")
    if duplicates:
        lock.warnings.append(
            f"{duplicates} crates appear twice with the same version from different sources; "
            "the first was kept"
        )
    return lock


def direct_dependencies(lock: CargoLock) -> list[str]:
    """Third-party crates that some workspace crate depends on directly."""
    direct: list[str] = []
    for package in lock.local:
        for key in package.dependencies:
            dep = lock.packages.get(key)
            if dep is not None and not dep.is_local and key not in direct:
                direct.append(key)
    return sorted(direct)


def _purl(package: CargoPackage) -> str:
    return f"pkg:cargo/{package.name}@{package.version}"


def to_cyclonedx(lock: CargoLock, *, source_name: str, version_tag: str) -> dict[str, Any]:
    """A CycloneDX 1.5 document for the workspace's third-party crates.

    The workspace is the root component; its crates are collapsed into it, so
    a crate any workspace member depends on is a direct dependency (depth 1).
    """
    components = [
        {
            "type": "library",
            "bom-ref": package.key,
            "name": package.name,
            "version": package.version,
            "purl": _purl(package),
            **({"properties": [{"name": "depchain:cargo:source", "value": package.source}]}
               if package.source else {}),
        }
        for package in sorted(lock.external, key=lambda p: p.key)
    ]
    dependencies = [{"ref": ROOT_REF, "dependsOn": direct_dependencies(lock)}]
    for package in sorted(lock.external, key=lambda p: p.key):
        dependencies.append({
            "ref": package.key,
            "dependsOn": [k for k in package.dependencies
                          if k in lock.packages and not lock.packages[k].is_local],
        })
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "tools": {"components": [
                {"type": "application", "name": GENERATOR_NAME, "version": GENERATOR_VERSION},
            ]},
            "component": {
                "type": "application",
                "bom-ref": ROOT_REF,
                "name": source_name,
                "version": version_tag,
            },
            "properties": [
                {"name": "depchain:cargo:lock_version", "value": str(lock.lock_version)},
                {"name": "depchain:cargo:workspace_crates", "value": str(len(lock.local))},
            ],
        },
        "components": components,
        "dependencies": dependencies,
    }


def read_cargo_lock(docker_client: Any, volume: str, image: str) -> str:
    """Copy the root ``Cargo.lock`` out of a fetched source volume.

    The container is created but never started; the volume is read-only.
    """
    container = docker_client.containers.create(
        image,
        command=["true"],
        volumes={volume: {"bind": "/src", "mode": "ro"}},
        network_mode="none",
        labels={"depchain.phase": "cargo-lock"},
    )
    try:
        try:
            stream, stat = container.get_archive(LOCK_PATH_IN_CONTAINER)
        except Exception as exc:  # noqa: BLE001 - docker NotFound and friends
            raise CargoLockError(
                f"no Cargo.lock at the repository root ({type(exc).__name__}: {exc})"
            ) from exc
        if int((stat or {}).get("size") or 0) > MAX_LOCK_BYTES:
            raise CargoLockError("Cargo.lock is larger than the 16 MB sanity limit")
        buffer = io.BytesIO()
        for chunk in stream:
            buffer.write(chunk)
            if buffer.tell() > MAX_LOCK_BYTES + 1024 * 1024:
                raise CargoLockError("Cargo.lock is larger than the 16 MB sanity limit")
        buffer.seek(0)
        with tarfile.open(fileobj=buffer) as archive:
            members = [m for m in archive.getmembers() if m.isfile()]
            if len(members) != 1:
                raise CargoLockError("Cargo.lock at the repository root is not a regular file")
            handle = archive.extractfile(members[0])
            data = handle.read(MAX_LOCK_BYTES + 1) if handle else b""
        if len(data) > MAX_LOCK_BYTES:
            raise CargoLockError("Cargo.lock is larger than the 16 MB sanity limit")
        try:
            return data.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise CargoLockError("Cargo.lock is not UTF-8 text") from exc
    finally:
        try:
            container.remove(force=True)
        except Exception as exc:  # noqa: BLE001 - best effort cleanup
            logger.warning("Could not remove the Cargo.lock reader container: %s", exc)
