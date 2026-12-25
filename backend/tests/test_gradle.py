"""Java (Gradle) clients: purls, Gradle parsing, release jars, structure, risk gate."""

import io
import itertools
import tarfile
from pathlib import Path

import pytest

from app.db.models import (
    Client,
    Dependency,
    DependencyRoleAssignment,
    DependencyVersion,
    FunctionalRole,
    Release,
    ReleaseDependency,
    Sbom,
    Scan,
)
from app.db.session import SessionLocal
from app.pipeline import gradle_graph, java_dist, parse_sbom, risk_engine, structure

FIX = Path(__file__).parent / "fixtures" / "gradle"
FILES = {
    "settings.gradle": (FIX / "settings.gradle").read_text(),
    "besu/build.gradle": (FIX / "besu.build.gradle").read_text(),
    "ethereum/core/build.gradle": (FIX / "core.build.gradle").read_text(),
    "ethereum/p2p/build.gradle": (FIX / "p2p.build.gradle").read_text(),
    "ethereum/api/build.gradle": (FIX / "api.build.gradle").read_text(),
    "services/kvstore/build.gradle": (FIX / "kvstore.build.gradle").read_text(),
    "acceptance-tests/dsl/build.gradle": (FIX / "dsl.build.gradle").read_text(),
}


# --- purls ------------------------------------------------------------------------

def test_maven_purls_become_osv_names_without_qualifiers():
    assert parse_sbom.parse_purl("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1?type=jar") == \
        ("maven", "org.apache.logging.log4j:log4j-core", "2.14.1")
    assert parse_sbom.parse_purl("pkg:golang/github.com/a/b@v1.2.3#sub") == ("golang", "github.com/a/b", "v1.2.3")
    assert parse_sbom.purl_without_version("pkg:maven/a/b@1?type=jar") == "pkg:maven/a/b"


# --- Gradle parsing -------------------------------------------------------------------

def test_settings_includes_every_form():
    assert gradle_graph.parse_settings(FILES["settings.gradle"]) == [
        ":besu", ":ethereum:core", ":ethereum:p2p", ":ethereum:api", ":services:kvstore", ":acceptance-tests:dsl"]


def test_build_files_keep_runtime_dependencies_only():
    core = gradle_graph.parse_build(":ethereum:core", FILES["ethereum/core/build.gradle"])
    assert core.projects == [":services:kvstore"]
    assert core.libraries == ["com.google.guava:guava", "org.apache.logging.log4j:log4j-core"]
    p2p = gradle_graph.parse_build(":ethereum:p2p", FILES["ethereum/p2p/build.gradle"])
    assert "commented:out" not in p2p.libraries
    assert p2p.libraries == ["io.netty:netty-handler", "org.apache.logging.log4j:log4j-core"]
    api = gradle_graph.parse_build(":ethereum:api", FILES["ethereum/api/build.gradle"])
    assert api.projects == [":ethereum:core"]
    besu = gradle_graph.parse_build(":besu", FILES["besu/build.gradle"])
    assert "junit:junit" not in besu.libraries


def test_missing_files_are_reported():
    with pytest.raises(gradle_graph.GradleGraphError):
        gradle_graph.parse_project({})
    files = dict(FILES)
    del files["ethereum/api/build.gradle"]
    _mods, warnings = gradle_graph.parse_project(files)
    assert warnings == ["no build.gradle for :ethereum:api"]


def test_besu_taxonomy_loads_and_shares_the_role_vocabulary():
    zones = structure.load_zones(structure.zones_path_for("besu"), version_tag="21.10.0")
    assert zones.layout == "besu-21-26" and zones.hub_packages == ("besu", "app")
    assert zones.roles == structure.load_zones(version_tag="v1.17.6").roles
    structure.load_zones(structure.zones_path_for("besu"), version_tag="26.12.1")
    with pytest.raises(structure.StructureError):
        structure.load_zones(structure.zones_path_for("besu"), version_tag="20.10.0")


def test_gradle_graph_feeds_the_zone_algorithm():
    modules, _ = gradle_graph.parse_project(FILES)
    graph = structure.graph_from_gradle(modules)
    zones = structure.load_zones(structure.zones_path_for("besu"), version_tag="21.10.0")
    comp = structure.compute_structure(graph, zones)
    got = {(a.module_path, a.role): a.distance for a in comp.assignments}
    assert got[("org.apache.logging.log4j:log4j-core", "consensus")] == 1     # ethereum/core runtimeOnly
    assert got[("org.apache.logging.log4j:log4j-core", "p2p_networking")] == 1
    assert got[("org.rocksdb:rocksdbjni", "storage")] == 1
    assert got[("org.rocksdb:rocksdbjni", "consensus")] == 2                  # core -> kvstore -> rocksdb
    assert got[("io.vertx:vertx-web", "rpc_surface")] == 1
    assert got[("org.web3j:core", "cli_tooling")] == 1                        # test module, not runtime role


# --- release image jars -----------------------------------------------------------------

def test_first_party_jars_are_recognised_by_the_release_version():
    assert java_dist.is_first_party("besu-ethereum-core", "21.10.0", "21.10.0")
    assert java_dist.is_first_party("crypto", "21.10.0", "v21.10.0")            # Besu's own crypto module
    assert java_dist.is_first_party("core-support-test", "21.10.0-test-support", "21.10.0")
    assert not java_dist.is_first_party("core", "4.8.6", "21.10.0")             # web3j's core, not Besu's
    assert not java_dist.is_first_party("besu-native-secp256k1", "0.4.3", "21.10.0")


def test_guessed_groups_are_repaired_only_when_unambiguous():
    declared = java_dist.declared_coordinates({
        "a/build.gradle": "implementation 'org.web3j:core'\nimplementation 'org.web3j:abi'",
        "gradle/versions.gradle": "dependency 'io.netty:netty-handler:4.1.65.Final'\n"
                                  "dependencySet(group: 'com.google.errorprone', version: '2.8.0') {\n entry 'error_prone_core'\n}",
        "b/build.gradle": "implementation 'org.example:crypto'\nimplementation 'org.other:crypto'"})
    assert {"org.web3j:core", "io.netty:netty-handler", "com.google.errorprone:error_prone_core"} <= declared
    comps = [{"name": "core", "purl": "pkg:maven/core/core@4.8.6?type=jar"},
             {"name": "crypto", "purl": "pkg:maven/crypto/crypto@1.3.0"},              # two candidates: left alone
             {"name": "log4j-core", "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"}]
    out, repaired = java_dist.repair_groups(comps, declared)
    assert out[0]["purl"] == "pkg:maven/org.web3j/core@4.8.6?type=jar"
    assert out[1]["purl"] == "pkg:maven/crypto/crypto@1.3.0" and out[2] == comps[2]
    assert repaired == ["core:core -> org.web3j:core"]


def test_coverage_lists_jars_syft_did_not_read():
    doc = {"components": [{"type": "file", "name": "/src/lib/log4j-jul-2.14.1.jar"},
                          {"type": "library", "name": "log4j-jul"}]}
    c = java_dist.coverage(["log4j-core-2.14.1.jar", "log4j-jul-2.14.1.jar"], doc)
    assert c == {"jars_total": 2, "jars_catalogued": 1, "jars_not_catalogued": ["log4j-core-2.14.1.jar"]}


def _dir_stat():
    return {"name": "lib", "mode": 0x80000000 | 0o755}


class _Container:
    def __init__(self, docker, role):
        self.docker, self.role, self.removed = docker, role, False

    def get_archive(self, path):
        if self.docker.missing:
            raise FileNotFoundError(path)
        return iter([b"tar-bytes"]), self.docker.stat

    def put_archive(self, path, data):
        self.docker.put = (path, b"".join(data))
        return True

    def remove(self, force=False):
        self.removed = True
        self.docker.removed.append(self.role)


class _Docker:
    def __init__(self, missing=False, pull_error=None, stat=None):
        self.missing, self.pull_error = missing, pull_error
        self.stat = stat or _dir_stat()
        self.put, self.created, self.removed, self.pulled = None, [], [], []
        docker = self

        class Images:
            def pull(self, repository, tag=None):
                if docker.pull_error:
                    raise docker.pull_error
                docker.pulled.append(f"{repository}:{tag}")

                class Img:
                    attrs = {"RepoDigests": [f"{repository}@sha256:abc"]}
                return Img()

        class Containers:
            def create(self, image, **kw):
                docker.created.append({"image": image, **kw})
                return _Container(docker, "source" if len(docker.created) == 1 else "target")

        self.images, self.containers = Images(), Containers()


def test_jars_are_copied_from_the_image_without_running_it():
    d = _Docker()
    state = java_dist.copy_runtime_jars(d, "besu", "21.10.0", "depchain-scan-3", "depchain-fetch:latest")
    assert d.pulled == ["hyperledger/besu:21.10.0"]
    assert state["image_digests"] == ["hyperledger/besu@sha256:abc"] and state["copied_to"] == "/src/lib"
    assert d.put == ("/src", b"tar-bytes")
    assert d.created[0]["network_mode"] == "none"
    assert d.created[1]["volumes"] == {"depchain-scan-3": {"bind": "/src", "mode": "rw"}}
    assert sorted(d.removed) == ["source", "target"]


@pytest.mark.parametrize("docker, message", [
    (_Docker(pull_error=RuntimeError("manifest unknown")), "could not pull"),
    (_Docker(missing=True), "has no /opt/besu/lib"),
    (_Docker(stat={"mode": 0o644}), "is not a folder"),
])
def test_image_problems_are_clear(docker, message):
    with pytest.raises(java_dist.JavaDistError, match=message):
        java_dist.copy_runtime_jars(docker, "besu", "21.10.0", "v", "img")
    with pytest.raises(java_dist.JavaDistError, match="no official image"):
        java_dist.image_for("teku", "1.0")


# --- database: structure and the risk gate --------------------------------------------------

_tags = itertools.count(1)


@pytest.fixture()
def besu_scan():
    db = SessionLocal()
    try:
        besu = db.query(Client).filter(Client.slug == "besu").one()
        release = Release(client_id=besu.id, version_tag=f"21.10.0-t{next(_tags)}",
                          commit_sha="c" * 40, released_at="2021-11-01T00:00:00Z")
        db.add(release)
        db.commit()
        scan = Scan(release_id=release.id, status="succeeded", config_json={"sbom": {"status": "succeeded"}})
        db.add(scan)
        db.commit()
        doc = {"bomFormat": "CycloneDX", "specVersion": "1.5", "metadata": {}, "components": [
            {"type": "library", "bom-ref": p, "purl": p} for p in (
                "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1?type=jar",
                "pkg:maven/org.rocksdb/rocksdbjni@6.22.1?type=jar",
                "pkg:maven/io.netty/netty-buffer@4.1.68.Final?type=jar")]}
        parse_sbom.parse_sbom(db, scan.id, doc)
        return scan.id
    finally:
        db.close()
    

@pytest.fixture(autouse=True)
def clean_tables():
    yield
    db = SessionLocal()
    try:
        db.query(DependencyRoleAssignment).delete()
        db.query(FunctionalRole).delete()
        db.query(ReleaseDependency).delete()
        db.query(DependencyVersion).delete()
        db.query(Sbom).delete()
        db.query(Dependency).delete()
        db.query(Scan).delete()
        db.query(Release).delete()
        db.commit()
    finally:
        db.close()


def test_structure_assigns_roles_to_declared_libraries(besu_scan):
    db = SessionLocal()
    try:
        assert structure.assign_structure(db, db.get(Scan, besu_scan), gradle_files=FILES) is not None
        rows = {(n, r): e for n, r, e in
                db.query(Dependency.package_name, FunctionalRole.slug, DependencyRoleAssignment.structural_exposure)
                .join(DependencyVersion, DependencyVersion.dependency_id == Dependency.id)
                .join(DependencyRoleAssignment, DependencyRoleAssignment.dependency_version_id == DependencyVersion.id)
                .join(FunctionalRole, FunctionalRole.id == DependencyRoleAssignment.functional_role_id)
                .filter(DependencyRoleAssignment.scan_id == besu_scan).all()}
        state = (db.get(Scan, besu_scan).config_json or {})["structure"]
    finally:
        db.close()
    assert rows[("org.apache.logging.log4j:log4j-core", "consensus")] == 1.0
    assert rows[("org.rocksdb:rocksdbjni", "storage")] == 1.0
    # netty-buffer arrives transitively (not declared): no role, unknown context.
    assert not any(n == "io.netty:netty-buffer" for n, _ in rows)
    assert state["provenance"]["graph_source"] == "gradle"
    assert any("transitively" in w for w in state["warnings"])


def test_risk_step_skips_the_go_only_variant_for_java(besu_scan):
    assert not risk_engine._is_go_scan(besu_scan)


# --- SBOM step for a Java client -------------------------------------------------------

import json  # noqa: E402

from app.pipeline import go_graph, sbom as sbom_pipeline  # noqa: E402


class _SyftContainer:
    def __init__(self, out):
        self.out = out

    def wait(self, timeout=None):
        return {"StatusCode": 0}

    def logs(self, stdout=True, stderr=False, tail=None):
        return self.out if stdout else b""

    def kill(self):
        pass

    def remove(self, force=False):
        pass


class _SyftDocker:
    def __init__(self, document):
        self.runs = []
        out = json.dumps(document).encode()
        docker = self

        class Images:
            def get(self, name):
                return object()

        class Volumes:
            def get(self, name):
                return object()

        class Containers:
            def get(self, name):
                from app.pipeline import fetch
                raise fetch.NotFound(name)

            def run(self, image, **kw):
                if kw.get("remove"):            # the jar listing
                    return b"log4j-core-2.14.1.jar\nbesu-ethereum-core-21.10.0.jar\n"
                docker.runs.append(kw)
                return _SyftContainer(out)

            def create(self, image, **kw):      # Gradle files: none in this fake
                raise RuntimeError("no source volume in this test")

        self.images, self.volumes, self.containers = Images(), Volumes(), Containers()


def test_java_sbom_scans_the_release_jars_and_drops_besu_modules(besu_scan, monkeypatch):
    db = SessionLocal()
    try:
        release = db.get(Release, db.get(Scan, besu_scan).release_id)
        tag = release.version_tag
    finally:
        db.close()
    copied = []
    monkeypatch.setattr(java_dist, "copy_runtime_jars",
                        lambda d, slug, t, vol, img: copied.append((slug, t)) or {"image": f"hyperledger/besu:{t}",
                                                                                  "copied_to": "/src/lib"})
    monkeypatch.setattr(go_graph, "resolve_go_graph",
                        lambda *a, **k: (_ for _ in ()).throw(AssertionError("no Go graph for Java")))
    doc = {"bomFormat": "CycloneDX", "specVersion": "1.5",
           "metadata": {"tools": {"components": [{"name": "syft", "version": "1.54.0"}]}},
           "components": [
               {"type": "library", "bom-ref": "a", "name": "log4j-core", "version": "2.14.1",
                "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1?type=jar"},
               {"type": "library", "bom-ref": "b", "name": "besu-ethereum-core", "version": tag,
                "purl": f"pkg:maven/besu-ethereum-core/besu-ethereum-core@{tag}?type=jar"},
               {"type": "file", "bom-ref": "f", "name": "/src/lib/besu-ethereum-core-21.10.0.jar"}]}
    docker = _SyftDocker(doc)
    db = SessionLocal()
    try:
        sbom, result = sbom_pipeline.generate_sbom(db, db.get(Scan, besu_scan), docker_client=docker)
        state = (db.get(Scan, besu_scan).config_json or {})["sbom"]
        names = {n for (n,) in db.query(Dependency.package_name)
                 .join(DependencyVersion, DependencyVersion.dependency_id == Dependency.id)
                 .join(ReleaseDependency, ReleaseDependency.dependency_version_id == DependencyVersion.id)
                 .filter(ReleaseDependency.scan_id == besu_scan).all()}
    finally:
        db.close()
    assert sbom is not None and copied == [("besu", tag)]
    assert docker.runs[0]["command"][0] == "/src/lib"
    assert "org.apache.logging.log4j:log4j-core" in names
    assert not any("besu-ethereum-core" in n for n in names)
    assert state["status"] == "succeeded" and state["java_dist"]["first_party_jars_excluded"] == 1
    assert docker.runs[0]["environment"]["SYFT_PARALLELISM"] == "1"
    assert "size=512m" in docker.runs[0]["tmpfs"]["/tmp"]
    assert state["java_dist"]["jars_not_catalogued"] == ["log4j-core-2.14.1.jar"]
    assert "not catalogued: log4j-core-2.14.1.jar" in state["coverage_warning"]


def test_backtest_ranks_by_structure_alone():
    from scripts.backtest_structure import report
    r = report({"a": 1.0, "log4j": 1.0, "b": 0.5, "c": 0.3}, 2, "log4j")
    assert (r["rank_best"], r["sharing_this_value"], r["dependencies_without_a_role"]) == (1, 2, 2)
    assert r["top_share"] == 0.5
    assert report({"a": 1.0}, 0, "zzz")["target_context"] is None
