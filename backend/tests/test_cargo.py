"""Rust (Cargo) clients: Cargo.lock parsing, SBOM, structure and risk gating."""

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
from app.pipeline import cargo_graph, parse_sbom, risk_engine, structure
from app.pipeline import sbom as sbom_pipeline

LOCK = (Path(__file__).parent / "fixtures" / "agave_like_cargo.lock").read_text()


# --- parsing ------------------------------------------------------------------

def test_workspace_crates_are_first_party_and_the_rest_third_party():
    lock = cargo_graph.parse_cargo_lock(LOCK)
    assert lock.lock_version == 4
    assert sorted(p.name for p in lock.local) == [
        "agave-validator", "solana-core", "solana-gossip", "solana-ledger", "solana-rpc"]
    assert len(lock.external) == 8 and lock.warnings == []


def test_all_three_dependency_spellings_resolve():
    lock = cargo_graph.parse_cargo_lock(LOCK)
    assert lock.packages["solana-gossip@4.5.1"].dependencies == ("quinn@0.11.6", "rand@0.8.5")
    assert lock.packages["solana-rpc@4.5.1"].dependencies == ("jsonrpc-core@18.0.0", "rand@0.9.1")
    assert lock.packages["rocksdb@0.23.0"].dependencies == ("librocksdb-sys@0.17.1+9.9.3",)


def test_ambiguous_or_missing_references_are_counted():
    text = LOCK.replace('"quinn",', '"rand",').replace('"rustls",', '"nothere",')
    lock = cargo_graph.parse_cargo_lock(text)
    assert "2 dependency entries" in lock.warnings[0]


@pytest.mark.parametrize("text, message", [
    ("not = [valid", "not valid TOML"),
    ("version = 4\n", "no packages"),
    ('[[package]]\nname = "x"\nversion = "1"\nsource = "registry+r"\n', "no workspace crates"),
])
def test_unusable_lock_files_are_refused(text, message):
    with pytest.raises(cargo_graph.CargoLockError, match=message):
        cargo_graph.parse_cargo_lock(text)


def test_cyclonedx_lists_only_third_party_crates_with_the_workspace_as_root():
    lock = cargo_graph.parse_cargo_lock(LOCK)
    doc = cargo_graph.to_cyclonedx(lock, source_name="github.com/anza-xyz/agave", version_tag="v4.5.1")
    names = {c["name"] for c in doc["components"]}
    assert "solana-core" not in names and {"quinn", "rocksdb", "clap"} <= names
    root = doc["dependencies"][0]
    assert root["ref"] == "workspace"
    assert root["dependsOn"] == ["clap@4.5.20", "jsonrpc-core@18.0.0", "quinn@0.11.6",
                                 "rand@0.8.5", "rand@0.9.1", "rocksdb@0.23.0"]
    assert parse_sbom.parse_purl(doc["components"][0]["purl"])[0] == "cargo"
    depths = parse_sbom.compute_depths(parse_sbom.build_dependency_graph(doc), "workspace")
    assert depths["quinn@0.11.6"] == 1 and depths["rustls@0.23.20"] == 2


# --- reading the file out of the source volume ----------------------------------

def _tar(name, data, symlink=False):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        info = tarfile.TarInfo(name)
        if symlink:
            info.type, info.linkname = tarfile.SYMTYPE, "elsewhere"
            archive.addfile(info)
        else:
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


class _Container:
    def __init__(self, archive, missing=False):
        self.archive, self.missing, self.removed, self.started = archive, missing, False, False

    def get_archive(self, path):
        if self.missing:
            raise FileNotFoundError(path)
        return iter([self.archive]), {"size": len(self.archive)}

    def remove(self, force=False):
        self.removed = True


class _Docker:
    def __init__(self, archive=None, missing=False):
        self.container = _Container(archive or _tar("Cargo.lock", LOCK.encode()), missing)
        self.created = []
        docker = self

        class Containers:
            def create(self, image, **kwargs):
                docker.created.append({"image": image, **kwargs})
                return docker.container

        class Volumes:
            def get(self, name):
                return object()

        class Images:
            def get(self, name):
                return object()

        self.containers, self.volumes, self.images = Containers(), Volumes(), Images()


def test_lock_file_is_copied_out_without_running_anything():
    docker = _Docker()
    assert cargo_graph.read_cargo_lock(docker, "vol", "img") == LOCK
    created = docker.created[0]
    assert created["volumes"] == {"vol": {"bind": "/src", "mode": "ro"}}
    assert created["network_mode"] == "none"
    assert docker.container.removed and not docker.container.started


@pytest.mark.parametrize("docker, message", [
    (_Docker(missing=True), "no Cargo.lock"),
    (_Docker(archive=_tar("Cargo.lock", b"", symlink=True)), "not a regular file"),
])
def test_missing_or_linked_lock_file_is_refused(docker, message):
    with pytest.raises(cargo_graph.CargoLockError, match=message):
        cargo_graph.read_cargo_lock(docker, "vol", "img")
    assert docker.container.removed


# --- taxonomy -------------------------------------------------------------------

@pytest.mark.parametrize("tag", ["v2.0.25", "v3.0.14", "v4.5.1"])
def test_agave_taxonomy_loads_for_the_releases_it_was_built_from(tag):
    zones = structure.load_zones(structure.zones_path_for("agave"), version_tag=tag)
    assert zones.layout == "agave-v2-v4"
    assert zones.hub_packages == ("agave-validator", "solana-core")
    geth = structure.load_zones(version_tag="v1.17.6")
    assert zones.roles == geth.roles  # same vocabulary, so scores compare


def test_agave_taxonomy_refuses_an_unknown_release_line():
    with pytest.raises(structure.StructureError, match="no zone layout"):
        structure.load_zones(structure.zones_path_for("agave"), version_tag="v1.18.26")


def test_other_clients_keep_the_geth_taxonomy():
    assert structure.zones_file_name_for("geth") == "geth_zones.json"
    assert structure.zones_file_name_for("agave") == "agave_zones.json"


# --- database: SBOM, structure, risk gate ------------------------------------------

_tags = itertools.count(1)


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


@pytest.fixture()
def agave_scan():
    db = SessionLocal()
    try:
        agave = db.query(Client).filter(Client.slug == "agave").one()
        release = Release(client_id=agave.id, version_tag=f"v4.5.1-t{next(_tags)}",
                          commit_sha="d" * 40, released_at="2026-01-01T00:00:00Z")
        db.add(release)
        db.commit()
        scan = Scan(release_id=release.id, status="succeeded", config_json={})
        db.add(scan)
        db.commit()
        return scan.id
    finally:
        db.close()


def _rows(scan_id):
    db = SessionLocal()
    try:
        return {
            (r[0], r[1], r[2]): (r[3], r[4])
            for r in db.query(Dependency.ecosystem, Dependency.package_name, DependencyVersion.version,
                              ReleaseDependency.is_direct, ReleaseDependency.depth)
            .join(DependencyVersion, DependencyVersion.dependency_id == Dependency.id)
            .join(ReleaseDependency, ReleaseDependency.dependency_version_id == DependencyVersion.id)
            .filter(ReleaseDependency.scan_id == scan_id).all()
        }
    finally:
        db.close()


def _generate(scan_id, docker):
    db = SessionLocal()
    try:
        scan = db.get(Scan, scan_id)
        return sbom_pipeline.generate_sbom(db, scan, docker_client=docker)
    finally:
        db.close()


def _state(scan_id, phase):
    db = SessionLocal()
    try:
        return dict((db.get(Scan, scan_id).config_json or {}).get(phase) or {})
    finally:
        db.close()


def test_rust_sbom_comes_from_cargo_lock_with_depths(agave_scan):
    sbom, result = _generate(agave_scan, _Docker())
    assert sbom is not None and result.graph_available
    rows = _rows(agave_scan)
    assert ("cargo", "solana-core", "4.5.1") not in rows        # workspace crate, not a dependency
    assert rows[("cargo", "quinn", "0.11.6")] == (True, 1)
    assert rows[("cargo", "rustls", "0.23.20")] == (False, 2)
    assert ("cargo", "rand", "0.8.5") in rows and ("cargo", "rand", "0.9.1") in rows
    state = _state(agave_scan, "sbom")
    assert state["status"] == "succeeded" and state["graph_source"] == "cargo-lock"
    assert state["cargo"]["workspace_crates"] == 5


def test_rust_sbom_without_a_lock_file_fails_clearly(agave_scan):
    assert _generate(agave_scan, _Docker(missing=True)) == (None, None)
    state = _state(agave_scan, "sbom")
    assert state["status"] == "failed" and "no Cargo.lock" in state["failure_reason"]


def test_same_lock_file_is_not_stored_twice(agave_scan):
    _generate(agave_scan, _Docker())
    _generate(agave_scan, _Docker())
    db = SessionLocal()
    try:
        assert db.query(Sbom).filter(Sbom.scan_id == agave_scan).count() == 1
    finally:
        db.close()
    assert "already stored" in _state(agave_scan, "sbom")["note"]


def _roles(scan_id):
    db = SessionLocal()
    try:
        return {
            (r[0], r[1], r[2]): r[3]
            for r in db.query(Dependency.package_name, DependencyVersion.version,
                              FunctionalRole.slug, DependencyRoleAssignment.structural_exposure)
            .join(DependencyVersion, DependencyVersion.dependency_id == Dependency.id)
            .join(DependencyRoleAssignment,
                  DependencyRoleAssignment.dependency_version_id == DependencyVersion.id)
            .join(FunctionalRole, FunctionalRole.id == DependencyRoleAssignment.functional_role_id)
            .filter(DependencyRoleAssignment.scan_id == scan_id).all()
        }
    finally:
        db.close()


def test_structure_assigns_roles_from_the_cargo_graph(agave_scan):
    _generate(agave_scan, _Docker())
    db = SessionLocal()
    try:
        result = structure.assign_structure(db, db.get(Scan, agave_scan), cargo_lock_text=LOCK)
    finally:
        db.close()
    assert result is not None
    roles = _roles(agave_scan)
    assert roles[("quinn", "0.11.6", "p2p_networking")] == 1.0
    assert roles[("rustls", "0.23.20", "p2p_networking")] == 0.5
    assert roles[("rocksdb", "0.23.0", "storage")] == 1.0
    assert roles[("clap", "4.5.20", "cli_tooling")] == 1.0
    # Two versions of one crate are two dependencies with their own roles.
    assert ("rand", "0.8.5", "p2p_networking") in roles and ("rand", "0.8.5", "rpc_surface") not in roles
    assert ("rand", "0.9.1", "rpc_surface") in roles and ("rand", "0.9.1", "p2p_networking") not in roles
    state = _state(agave_scan, "structure")
    assert state["provenance"]["graph_source"] == "cargo-lock"
    assert state["provenance"]["layout"] == "agave-v2-v4"
    assert state["first_party_seeded"] == 5
    # Consensus reaches quinn only through solana-core, a hub.
    assert any(role == "consensus" for _, role in state["hub_only"])
    assert any("crate-level" in w for w in state["warnings"])


def test_structure_records_a_bad_lock_file_as_failed(agave_scan):
    _generate(agave_scan, _Docker())
    db = SessionLocal()
    try:
        assert structure.assign_structure(db, db.get(Scan, agave_scan),
                                          cargo_lock_text="version = 4\n") is None
    finally:
        db.close()
    assert _state(agave_scan, "structure")["status"] == "failed"


def test_risk_step_skips_the_go_graph_for_rust_clients(agave_scan):
    assert risk_engine._is_cargo_scan(agave_scan)
    risk_engine.assign_risk(agave_scan)          # would need Docker if it tried go list
    state = _state(agave_scan, "risk")
    assert state["status"] == "succeeded"
    assert any("only available for Go clients" in w for w in state.get("warnings", []))


# --- RustSec informational advisories ------------------------------------------

from app.db.models import Evidence, Finding, RiskScore, Vulnerability  # noqa: E402
from app.pipeline import vuln_match  # noqa: E402


def _rustsec(informational=None, categories=()):
    return {"affected": [{"database_specific": {"informational": informational,
                                                "categories": list(categories), "cvss": None}}]}


def test_advisory_kind_reads_rustsec_informational():
    assert vuln_match.advisory_kind(_rustsec("unmaintained")) == "unmaintained"
    assert vuln_match.advisory_kind(_rustsec("unsound")) == "unsound"
    assert vuln_match.advisory_kind(_rustsec("something-new")) == "notice"
    assert vuln_match.advisory_kind(_rustsec(None, ["memory-corruption"])) == "vulnerability"
    assert vuln_match.advisory_kind({"affected": [{}]}) == "vulnerability"
    assert vuln_match.advisory_kind(None) == "vulnerability"
    assert vuln_match.advisory_categories(_rustsec(None, ["denial-of-service"])) == ["denial-of-service"]


def test_ghsa_copy_of_an_unsound_advisory_shares_its_kind():
    rustsec = {**_rustsec("unsound"), "id": "RUSTSEC-1"}
    ghsa = {"id": "GHSA-1", "aliases": ["RUSTSEC-1"]}
    other_version = {"id": "GHSA-2", "aliases": ["RUSTSEC-1"]}
    kinds = vuln_match.effective_kinds([(1, "RUSTSEC-1", rustsec), (1, "GHSA-1", ghsa),
                                        (2, "GHSA-2", other_version)])
    assert kinds[(1, "GHSA-1")] == "unsound"
    assert kinds[(2, "GHSA-2")] == "vulnerability"   # different dependency version: not linked


@pytest.fixture()
def agave_findings(agave_scan):
    _generate(agave_scan, _Docker())
    db = SessionLocal()
    made = []
    try:
        def dv_id(name, version):
            return (db.query(DependencyVersion.id)
                    .join(Dependency, Dependency.id == DependencyVersion.dependency_id)
                    .filter(Dependency.package_name == name, DependencyVersion.version == version)
                    .scalar())
        for osv_id, name, version, source in [
            ("RUSTSEC-T-1", "rand", "0.8.5", {**_rustsec("unsound")}),
            ("GHSA-T-1", "rand", "0.8.5", {"aliases": ["RUSTSEC-T-1"]}),
            ("RUSTSEC-T-2", "clap", "4.5.20", _rustsec("unmaintained")),
            ("RUSTSEC-T-3", "rocksdb", "0.23.0", _rustsec(None, ["memory-corruption"])),
        ]:
            v = Vulnerability(osv_id=osv_id, summary=f"summary {osv_id}", is_kev=False, source_json=source)
            db.add(v)
            db.flush()
            made.append(v.id)
            db.add(Finding(scan_id=agave_scan, dependency_version_id=dv_id(name, version), vulnerability_id=v.id))
        db.commit()
        yield agave_scan
    finally:
        ids = [r[0] for r in db.query(RiskScore.id).join(Finding, Finding.id == RiskScore.finding_id)
               .filter(Finding.scan_id == agave_scan).all()]
        db.query(Evidence).filter(Evidence.risk_score_id.in_(ids)).delete(synchronize_session=False)
        db.query(RiskScore).filter(RiskScore.id.in_(ids)).delete(synchronize_session=False)
        db.query(Finding).filter(Finding.scan_id == agave_scan).delete(synchronize_session=False)
        db.query(Vulnerability).filter(Vulnerability.id.in_(made)).delete(synchronize_session=False)
        db.commit()
        db.close()


def test_findings_api_labels_and_counts_kinds(client, agave_findings):
    body = client.get(f"/scans/{agave_findings}/findings").json()
    kinds = {e["osv_id"]: e["kind"] for e in body["entries"]}
    assert kinds == {"RUSTSEC-T-1": "unsound", "GHSA-T-1": "unsound",
                     "RUSTSEC-T-2": "unmaintained", "RUSTSEC-T-3": "vulnerability"}
    assert body["advisories_by_kind"] == {"unmaintained": 1, "unsound": 2, "vulnerability": 1}
    real = client.get(f"/scans/{agave_findings}/findings?kind=vulnerability").json()
    assert [e["osv_id"] for e in real["entries"]] == ["RUSTSEC-T-3"]
    assert real["entries"][0]["categories"] == ["memory-corruption"]


def test_risk_step_splits_unscored_findings_by_kind(agave_findings):
    risk_engine.assign_risk(agave_findings)
    state = _state(agave_findings, "risk")
    assert state["unscored_by_kind"] == {"unmaintained": 1, "unsound": 2, "vulnerability": 1}
    assert {u["osv_id"]: u["kind"] for u in state["unscored"]}["RUSTSEC-T-3"] == "vulnerability"
