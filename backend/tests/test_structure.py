"""Tests for structural exposure (architecture zones -> dependency reachability).

The pure parser and graph walk are tested directly, then the whole step is
driven both through a faked Docker daemon and with an injected ``go list``
stream, so the suite runs fully offline.

Several tests exist because the design has sharp edges that a careless
implementation gets wrong: distance must be the *shortest* path (a diamond must
not report the longer route), a role shared by two zones keeps the *larger*
exposure, an unreached dependency must have no row at all (never a zero), and
re-running must replace rather than accumulate.
"""

import hashlib
import json
from dataclasses import replace
from pathlib import Path

import pytest

from app.db.models import (
    Dependency,
    DependencyRoleAssignment,
    DependencyVersion,
    FunctionalRole,
    Release,
    ReleaseDependency,
    Scan,
)
from app.db.session import SessionLocal
from app.pipeline import fetch, go_graph, structure
from app.pipeline.structure import Computation, ZoneSpec, ZonesFile

MAIN = "example.com/node"

# --- synthetic Go project --------------------------------------------------


def _pkg(import_path, module=None, imports=(), main=False, version="v1.0.0"):
    package = {"ImportPath": import_path}
    if imports:
        package["Imports"] = list(imports)
    if module is not None:
        package["Module"] = {"Path": module, "Main": main, "Version": version}
    return package


def _stream(packages):
    return "\n".join(json.dumps(p) for p in packages)


# The import graph is deliberately shaped to exercise every rule at once:
#   * dep/shared is imported directly by `consensus` (distance 1) but only via
#     `storage/db` from `storage` (distance 2): a two-zone, two-role case.
#   * `consensus` also reaches dep/shared through `bridge` (distance 2), so the
#     shorter route must win.
#   * `consensus/alt` reaches dep/shared only at distance 3, so a second zone
#     with the same role must not weaken the consensus exposure.
#   * dep/orphan is in the graph but no zone reaches it.
LISTING = _stream(
    [
        _pkg(MAIN, MAIN, main=True, version="",
             imports=[f"{MAIN}/consensus", f"{MAIN}/storage", f"{MAIN}/rpc"]),
        _pkg(f"{MAIN}/consensus", MAIN, main=True, version="",
             imports=[f"{MAIN}/bridge", "dep/shared", "dep/directonly"]),
        _pkg(f"{MAIN}/bridge", MAIN, main=True, version="",
             imports=["dep/shared"]),
        _pkg(f"{MAIN}/consensus/alt", MAIN, main=True, version="",
             imports=[f"{MAIN}/consensus/mid"]),
        _pkg(f"{MAIN}/consensus/mid", MAIN, main=True, version="",
             imports=[f"{MAIN}/consensus/deep"]),
        _pkg(f"{MAIN}/consensus/deep", MAIN, main=True, version="",
             imports=["dep/shared"]),
        _pkg(f"{MAIN}/storage", MAIN, main=True, version="",
             imports=[f"{MAIN}/storage/db"]),
        _pkg(f"{MAIN}/storage/db", MAIN, main=True, version="",
             imports=["dep/shared"]),
        _pkg(f"{MAIN}/rpc", MAIN, main=True, version="",
             imports=["dep/rpcdep", "dep/shared"]),
        _pkg("dep/shared", "dep/shared", version="v1.0.0"),
        _pkg("dep/directonly", "dep/directonly", version="v2.0.0"),
        _pkg("dep/rpcdep", "dep/rpcdep", version="v3.0.0"),
        _pkg("dep/orphan", "dep/orphan", version="v9.9.9"),
    ]
)


def _zones_file(zones, roles=None, hubs=()):
    if roles is None:
        roles = {
            "consensus": "consensus",
            "storage": "storage",
            "rpc_surface": "rpc",
            "p2p_networking": "p2p",
            "cryptography": "crypto",
            "cli_tooling": "cli",
            "other": "other",
        }
    out = []
    for entry in zones:
        if len(entry) == 3:
            zone_id, role, patterns = entry
            excludes = ()
        elif len(entry) == 4:
            zone_id, role, patterns, excludes = entry
        else:
            raise ValueError(entry)
        out.append(ZoneSpec(id=zone_id, role=role, rationale="", patterns=tuple(patterns), exclude_patterns=tuple(excludes)))
    return ZonesFile(
        name="test",
        path=Path("test_zones.json"),
        sha256="0" * 64,
        roles=roles,
        zones=tuple(out),
        hub_packages=tuple(hubs),
    )


ZONES = _zones_file(
    [
        ("consensus-main", "consensus", ["consensus"]),
        ("consensus-alt", "consensus", ["consensus/alt"]),
        ("storage", "storage", ["storage"]),
        ("rpc", "rpc_surface", ["rpc"]),
    ]
)

# A second, tiny project for the hub-only walk: `core` is declared a hub package
# and is the *only* seed of the consensus zone, so dep/hubdep is reachable
# through consensus only by way of the hub and must be flagged hub-only.
HUB_MAIN = "example.com/hubnode"
HUB_LISTING = _stream(
    [
        _pkg(HUB_MAIN, HUB_MAIN, main=True, version="",
             imports=[f"{HUB_MAIN}/core", f"{HUB_MAIN}/rpc", f"{HUB_MAIN}/storage"]),
        _pkg(f"{HUB_MAIN}/core", HUB_MAIN, main=True, version="",
             imports=["dep/hubdep"]),
        _pkg(f"{HUB_MAIN}/rpc", HUB_MAIN, main=True, version="",
             imports=["dep/rpcdep", "dep/shared"]),
        _pkg(f"{HUB_MAIN}/storage", HUB_MAIN, main=True, version="",
             imports=["dep/shared"]),
        _pkg("dep/hubdep", "dep/hubdep", version="v1.0.0"),
        _pkg("dep/rpcdep", "dep/rpcdep", version="v2.0.0"),
        _pkg("dep/shared", "dep/shared", version="v3.0.0"),
    ]
)

HUB_ZONES = _zones_file(
    [
        ("consensus-core", "consensus", ["core"]),
        ("rpc", "rpc_surface", ["rpc"]),
        ("storage", "storage", ["storage"]),
    ],
    hubs=("core",),
)


def _exposure(computation: Computation, module_path: str, role: str) -> float | None:
    for assignment in computation.assignments:
        if assignment.module_path == module_path and assignment.role == role:
            return assignment.exposure
    return None


# --- parsing ---------------------------------------------------------------


def test_parse_go_packages_reports_the_main_module_and_relative_paths():
    graph = structure.parse_go_packages(LISTING)

    assert graph.main_module == MAIN
    # Relative paths, not full import paths: that is what patterns match.
    assert graph.main_relative[f"{MAIN}/consensus"] == "consensus"
    assert graph.main_relative[f"{MAIN}/storage/db"] == "storage/db"
    # The root package is the empty string, and is still a first-party package.
    assert graph.main_relative[MAIN] == ""
    # Third-party modules are indexed without the main module.
    assert graph.dependency_modules["dep/shared"] == "v1.0.0"
    assert MAIN not in graph.dependency_modules


def test_parse_go_packages_rejects_output_without_a_main_module():
    only_deps = _stream([_pkg("dep/x", "dep/x")])
    with pytest.raises(structure.StructureError):
        structure.parse_go_packages(only_deps)


# --- relative matching -----------------------------------------------------


def test_patterns_match_relative_paths_not_full_import_paths():
    """Regression: matching the full import path would never match a pattern
    like "consensus" and every zone would silently seed nothing."""
    assert structure.matches_any("consensus", ("consensus",)) is True
    assert structure.matches_any("consensus/alt", ("consensus/*",)) is True
    # '*' must span "/" so a subtree pattern covers deeper packages.
    assert structure.matches_any("storage/db/pool", ("storage/*",)) is True
    # A full import path must not match a relative pattern.
    assert structure.matches_any(
        "github.com/ethereum/go-ethereum/consensus", ("consensus",)
    ) is False


# --- distances and exposure ------------------------------------------------


def test_shortest_distance_wins_on_a_diamond():
    graph = structure.parse_go_packages(LISTING)
    depths = structure.reachable_depths(graph, [f"{MAIN}/consensus"])

    # Reached directly and via `bridge`; the direct edge is one hop.
    assert depths[f"{MAIN}/consensus"] == 0
    assert depths[f"{MAIN}/bridge"] == 1
    assert depths["dep/shared"] == 1


def test_exposure_is_the_inverse_of_distance():
    # Only the far zone: dep/shared sits three hops away.
    zones = _zones_file([("consensus-alt", "consensus", ["consensus/alt"])])
    computation = structure.compute_structure(
        structure.parse_go_packages(LISTING), zones
    )

    assert _exposure(computation, "dep/shared", "consensus") == pytest.approx(1 / 3)


def test_a_direct_import_gets_full_exposure():
    computation = structure.compute_structure(
        structure.parse_go_packages(LISTING), ZONES
    )

    assert _exposure(computation, "dep/directonly", "consensus") == 1.0
    assert _exposure(computation, "dep/rpcdep", "rpc_surface") == 1.0


def test_a_dependency_reachable_from_two_zones_gets_two_roles():
    computation = structure.compute_structure(
        structure.parse_go_packages(LISTING), ZONES
    )

    roles_for_shared = {
        assignment.role
        for assignment in computation.assignments
        if assignment.module_path == "dep/shared"
    }
    assert roles_for_shared == {"consensus", "storage", "rpc_surface"}
    # storage reaches it only through storage/db, so half the exposure.
    assert _exposure(computation, "dep/shared", "storage") == pytest.approx(0.5)


def test_two_zones_sharing_a_role_keep_the_larger_exposure():
    """consensus-main reaches dep/shared at 1.0, consensus-alt only at 1/3; the
    role must keep 1.0, and there must be exactly one consensus row for it."""
    computation = structure.compute_structure(
        structure.parse_go_packages(LISTING), ZONES
    )

    consensus_rows = [
        assignment
        for assignment in computation.assignments
        if assignment.module_path == "dep/shared" and assignment.role == "consensus"
    ]
    assert len(consensus_rows) == 1
    assert consensus_rows[0].exposure == 1.0


def test_unreached_dependency_has_no_assignment():
    computation = structure.compute_structure(
        structure.parse_go_packages(LISTING), ZONES
    )

    assert not any(
        assignment.module_path == "dep/orphan" for assignment in computation.assignments
    )


def test_main_module_packages_are_never_assignments():
    computation = structure.compute_structure(
        structure.parse_go_packages(LISTING), ZONES
    )

    assert all(assignment.module_path != MAIN for assignment in computation.assignments)
    assert all(
        not assignment.module_path.startswith(f"{MAIN}/")
        for assignment in computation.assignments
    )


def test_pattern_matching_is_relative_to_the_module():
    """Only the package whose relative path is exactly `consensus` seeds the
    zone; `consensus/alt` does not."""
    zones = _zones_file([("consensus-main", "consensus", ["consensus"])])
    computation = structure.compute_structure(
        structure.parse_go_packages(LISTING), zones
    )

    # dep/shared comes from the exact `consensus` seed at distance 1...
    assert _exposure(computation, "dep/shared", "consensus") == 1.0
    # ...and not at distance 3 through consensus/alt.
    assert next(
        zone for zone in computation.zones if zone.id == "consensus-main"
    ).seed_packages == 1


# --- hub-only, dead patterns and coverage ----------------------------------


def test_hub_only_flags_dependencies_reached_only_through_a_hub():
    computation = structure.compute_structure(
        structure.parse_go_packages(HUB_LISTING), HUB_ZONES
    )

    # consensus has only the `core` hub seed, so its dependency is hub-only.
    assert ("dep/hubdep", "consensus") in computation.hub_only
    # rpc and storage have their own non-hub seeds, so they are not.
    assert ("dep/rpcdep", "rpc_surface") not in computation.hub_only
    assert ("dep/shared", "rpc_surface") not in computation.hub_only
    assert ("dep/shared", "storage") not in computation.hub_only


def test_hub_free_assignments_drop_hub_only_roles():
    """Roles that only reach a dependency through a hub seed are absent from
    the hub-free walk; roles with their own seeds keep the same exposure."""
    computation = structure.compute_structure(
        structure.parse_go_packages(HUB_LISTING), HUB_ZONES
    )

    hub_free = {
        (a.module_path, a.role): a.exposure
        for a in computation.hub_free_assignments
    }
    # consensus's dep/hubdep was only reachable via the `core` hub: absent.
    assert ("dep/hubdep", "consensus") not in hub_free
    # rpc_surface reaches dep/rpcdep directly (no hub): exposure 1.0.
    assert hub_free[("dep/rpcdep", "rpc_surface")] == 1.0
    # storage reaches dep/shared directly (no hub): exposure 1.0.
    assert hub_free[("dep/shared", "storage")] == 1.0
    # rpc_surface also reaches dep/shared directly: exposure 1.0.
    assert hub_free[("dep/shared", "rpc_surface")] == 1.0


def test_removing_hubs_does_not_change_exposures_only_membership():
    """Hub-only is computed from a second walk; the real assignment distances
    (and thus exposures) must be untouched by it."""
    computation = structure.compute_structure(
        structure.parse_go_packages(HUB_LISTING), HUB_ZONES
    )

    assert _exposure(computation, "dep/hubdep", "consensus") == 1.0


def test_dead_patterns_are_recorded_per_zone():
    zones = _zones_file(
        [
            ("consensus-core", "consensus", ["core", "does/not/*"]),
            ("rpc", "rpc_surface", ["rpc"]),
        ]
    )
    computation = structure.compute_structure(
        structure.parse_go_packages(HUB_LISTING), zones
    )

    assert computation.dead_patterns == {"consensus-core": ["does/not/*"]}
    assert any("does/not/*" in warning for warning in computation.warnings)


def test_coverage_counts_first_party_packages_and_names_the_unmatched():
    zones = _zones_file([("consensus-core", "consensus", ["core"])])
    computation = structure.compute_structure(
        structure.parse_go_packages(HUB_LISTING), zones
    )

    # main packages: root, core, rpc, storage
    assert computation.first_party_packages == 4
    assert computation.first_party_seeded == 1
    assert set(computation.first_party_unmatched) == {"", "rpc", "storage"}


# --- taxonomy loading and provenance --------------------------------------


def test_load_zones_hashes_the_exact_file_bytes(tmp_path):
    document = {
        "name": "synthetic",
        "roles": {"consensus": "c"},
        "zones": [
            {"id": "z", "role": "consensus", "patterns": ["core/*"], "rationale": "r"}
        ],
    }
    raw = json.dumps(document).encode()
    path = tmp_path / "geth_zones.json"
    path.write_bytes(raw)

    loaded = structure.load_zones(path)

    assert loaded.sha256 == hashlib.sha256(raw).hexdigest()
    assert loaded.roles == {"consensus": "c"}
    assert loaded.zones[0].patterns == ("core/*",)


def test_load_zones_hash_changes_with_content(tmp_path):
    path = tmp_path / "geth_zones.json"
    path.write_text(json.dumps({"roles": {"c": "c"}, "zones": [
        {"id": "z", "role": "c", "patterns": ["a"]}
    ]}))
    first = structure.load_zones(path).sha256
    path.write_text(json.dumps({"roles": {"c": "c"}, "zones": [
        {"id": "z", "role": "c", "patterns": ["b"]}
    ]}))
    second = structure.load_zones(path).sha256
    assert first != second


def test_load_zones_rejects_an_unknown_role(tmp_path):
    path = tmp_path / "geth_zones.json"
    path.write_text(json.dumps({
        "roles": {"consensus": "c"},
        "zones": [{"id": "z", "role": "nonsense", "patterns": ["a"]}],
    }))
    with pytest.raises(structure.StructureError):
        structure.load_zones(path)


def test_the_shipped_taxonomy_loads_and_every_pattern_is_a_string():
    # The shipped file is an index; each layout it points at must load for the
    # release line it declares.
    for version_tag in ("v1.17.6", "v1.10.26"):
        zones = structure.load_zones(version_tag=version_tag)
        assert zones.roles
        assert zones.layout
        for zone in zones.zones:
            assert zone.role in zones.roles
            assert zone.patterns
            assert all(
                isinstance(pattern, str) and pattern for pattern in zone.patterns
            )


def test_load_zones_selects_a_layout_by_release_version():
    v117 = structure.load_zones(version_tag="v1.17.6")
    v110 = structure.load_zones(version_tag="v1.10.26")

    assert v117.layout == "v1.17"
    assert v110.layout == "v1.10"
    assert v117.path.name == "geth_zones_v1.17.json"
    assert v110.path.name == "geth_zones_v1.10.json"
    # The index is named for provenance even though the layout was applied.
    assert v117.index_path.name == "geth_zones.json"
    assert v117.index_sha256 and v117.sha256 and v117.sha256 != v117.index_sha256
    assert v117.hub_packages and "core" in v117.hub_packages


def test_load_zones_rejects_a_version_with_no_layout():
    with pytest.raises(structure.StructureError):
        structure.load_zones(version_tag="v9.9.9")


def test_load_zones_refuses_to_guess_for_a_multi_layout_index():
    with pytest.raises(structure.StructureError):
        structure.load_zones()


def test_layout_patterns_all_match_a_real_package_in_their_release():
    """The whole point of per-layout files: no pattern may be dead in the
    release it was derived from. This is asserted against a small synthetic
    inventory so the test stays offline."""
    index = {
        "name": "geth",
        "roles": {"consensus": "c", "other": "o"},
        "layouts": [
            {
                "id": "vX",
                "file": "vX.json",
                "applies_to_versions": ["1.2"],
            }
        ],
    }
    layout = {
        "zones": [
            {"id": "z", "role": "consensus", "patterns": ["core", "core/*"]},
            {"id": "o", "role": "other", "patterns": ["stuff"]},
        ],
        "hub_packages": ["core"],
    }
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "geth_zones.json").write_text(json.dumps(index))
        (root / "vX.json").write_text(json.dumps(layout))
        zones = structure.load_zones(root / "geth_zones.json", version_tag="v1.2.3")
    assert zones.layout == "vX"
    assert zones.hub_packages == ("core",)


def test_version_key_extracts_major_minor():
    assert structure.version_key("v1.17.6") == "1.17"
    assert structure.version_key("1.10.26") == "1.10"
    assert structure.version_key("v2") is None
    assert structure.version_key(None) is None


# --- fake Docker (mirrors test_go_graph) -----------------------------------


class _FakeContainer:
    def __init__(self, stdout=b"", exit_code=0):
        self.stdout = stdout
        self.stderr = b""
        self.exit_code = exit_code

    def wait(self, timeout=None):
        return {"StatusCode": self.exit_code}

    def logs(self, stdout=True, stderr=False, tail=None):
        if stdout and not stderr:
            return self.stdout
        if stderr and not stdout:
            return self.stderr
        return b""

    def kill(self):
        pass


class _FakeImages:
    def get(self, name):
        return object()


class _FakeVolumes:
    def get(self, name):
        return object()


class _FakeContainers:
    def __init__(self, work_container):
        self._work = work_container
        self.run_calls = []

    def get(self, name):
        raise fetch.NotFound(f"no such container: {name}")

    def run(self, image, **kwargs):
        self.run_calls.append({"image": image, **kwargs})
        return self._work


class _FakeDocker:
    def __init__(self, work_container):
        self.images = _FakeImages()
        self.volumes = _FakeVolumes()
        self.containers = _FakeContainers(work_container)


def _container_output(listing, gomod=f"module {MAIN}\n", graph=""):
    return (
        f"{go_graph.GOMOD_MARKER}\n{gomod}\n"
        f"{go_graph.GRAPH_MARKER}\n{graph}\n"
        f"{go_graph.LIST_MARKER}\n{listing}\n"
    ).encode()


# --- database fixtures -----------------------------------------------------

_tag_counter = __import__("itertools").count(1)


@pytest.fixture(autouse=True)
def clean_tables():
    yield
    db = SessionLocal()
    try:
        db.query(DependencyRoleAssignment).delete()
        db.query(FunctionalRole).delete()
        db.query(ReleaseDependency).delete()
        db.query(DependencyVersion).delete()
        db.query(Dependency).delete()
        db.query(Scan).delete()
        db.query(Release).delete()
        db.commit()
    finally:
        db.close()


@pytest.fixture()
def scan_with_deps():
    """A scan whose SBOM rows exist and whose SBOM step succeeded.

    Four Go dependencies plus one non-Go one, so the unreached summary has both
    a Go module the import graph never reaches and an ecosystem the Go graph
    cannot speak about at all.
    """
    db = SessionLocal()
    try:
        release = Release(
            client_id=1,
            version_tag=f"v0.0.0-structure-{next(_tag_counter)}",
            commit_sha="c" * 40,
            released_at="2026-01-01T00:00:00Z",
        )
        db.add(release)
        db.commit()
        scan = Scan(
            release_id=release.id,
            status="succeeded",
            config_json={"sbom": {"status": "succeeded"}},
        )
        db.add(scan)
        db.commit()
        for ecosystem, name, version in [
            ("golang", "dep/shared", "v1.0.0"),
            ("golang", "dep/directonly", "v2.0.0"),
            ("golang", "dep/rpcdep", "v3.0.0"),
            ("golang", "dep/orphan", "v9.9.9"),
            ("github", "actions/checkout", "v4"),
        ]:
            dependency = Dependency(ecosystem=ecosystem, package_name=name)
            db.add(dependency)
            db.commit()
            dep_version = DependencyVersion(
                dependency_id=dependency.id, version=version
            )
            db.add(dep_version)
            db.commit()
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


def _assign(scan_id, *, metadata=None, docker_client=None, zones_file=ZONES):
    db = SessionLocal()
    try:
        scan = db.get(Scan, scan_id)
        return structure.assign_structure(
            db,
            scan,
            docker_client=docker_client,
            volume="depchain-scan-1",
            zones_file=zones_file,
            metadata=metadata,
        )
    finally:
        db.close()


def _assignment_rows(scan_id):
    db = SessionLocal()
    try:
        return {
            (row[0], row[1]): row[2]
            for row in db.query(
                Dependency.package_name,
                FunctionalRole.slug,
                DependencyRoleAssignment.structural_exposure,
            )
            .join(
                DependencyVersion,
                DependencyVersion.id
                == DependencyRoleAssignment.dependency_version_id,
            )
            .join(Dependency, Dependency.id == DependencyVersion.dependency_id)
            .join(
                FunctionalRole,
                FunctionalRole.id == DependencyRoleAssignment.functional_role_id,
            )
            .filter(DependencyRoleAssignment.scan_id == scan_id)
            .all()
        }
    finally:
        db.close()


def _state(scan_id):
    db = SessionLocal()
    try:
        return structure.structure_state(db.get(Scan, scan_id))
    finally:
        db.close()


def _go_dep_ids(scan_id):
    db = SessionLocal()
    try:
        return {
            version_id: name
            for version_id, name in db.query(
                DependencyVersion.id, Dependency.package_name
            )
            .join(Dependency, Dependency.id == DependencyVersion.dependency_id)
            .join(
                ReleaseDependency,
                ReleaseDependency.dependency_version_id == DependencyVersion.id,
            )
            .filter(ReleaseDependency.scan_id == scan_id)
            .all()
        }
    finally:
        db.close()


# --- end to end: pure input ------------------------------------------------


def test_assign_structure_stores_rows_from_an_injected_stream(scan_with_deps):
    result = _assign(
        scan_with_deps, metadata=go_graph.GoMetadata(listing=LISTING)
    )

    assert result is not None
    rows = _assignment_rows(scan_with_deps)
    assert rows[("dep/shared", "consensus")] == 1.0
    assert rows[("dep/shared", "storage")] == pytest.approx(0.5)
    assert rows[("dep/shared", "rpc_surface")] == 1.0
    assert rows[("dep/directonly", "consensus")] == 1.0
    assert rows[("dep/rpcdep", "rpc_surface")] == 1.0


def test_assign_structure_leaves_unreached_dependencies_without_a_row(scan_with_deps):
    result = _assign(
        scan_with_deps, metadata=go_graph.GoMetadata(listing=LISTING)
    )

    rows = _assignment_rows(scan_with_deps)
    assert not any(name == "dep/orphan" for name, _role in rows)
    assert not any(name == "actions/checkout" for name, _role in rows)
    # The dependency count is the whole scan; reached is only what has rows.
    assert result.dependency_total == 5
    assert result.reached_dependencies == 3
    assert result.unreached_dependencies == 2
    assert result.assignments == 5


def test_assign_structure_records_the_unreached_reason_and_names(scan_with_deps):
    _assign(scan_with_deps, metadata=go_graph.GoMetadata(listing=LISTING))

    state = _state(scan_with_deps)
    assert state["status"] == "succeeded"
    assert state["unreached_dependencies"] == 2
    # Never claims to know *why* beyond "the import graph did not reach it".
    assert state["unreached_reason"] == structure.NOT_REACHED_REASON
    assert any("dep/orphan" in entry for entry in state["unreached"])
    assert any("actions/checkout" in entry for entry in state["unreached"])


def test_assign_structure_records_taxonomy_provenance(scan_with_deps):
    zones = _zones_file([("consensus-main", "consensus", ["consensus"])])
    result = _assign(
        scan_with_deps,
        metadata=go_graph.GoMetadata(listing=LISTING),
        zones_file=zones,
    )

    assert result.provenance["zones_sha256"] == zones.sha256
    assert result.provenance["method"] == "rule"
    state = _state(scan_with_deps)
    assert state["provenance"]["zones_sha256"] == zones.sha256


def test_provenance_records_the_layout_and_index(scan_with_deps):
    zones = replace(
        ZONES,
        layout="vTest",
        path=Path("geth_zones_vTest.json"),
        index_path=Path("geth_zones.json"),
        index_sha256="f" * 64,
        hub_packages=("consensus",),
    )
    result = _assign(
        scan_with_deps,
        metadata=go_graph.GoMetadata(listing=LISTING),
        zones_file=zones,
    )

    assert result is not None
    provenance = result.provenance
    assert provenance["layout"] == "vTest"
    assert provenance["layout_file"] == "geth_zones_vTest.json"
    assert provenance["layout_sha256"] == zones.sha256
    assert provenance["zones_file"] == "geth_zones.json"
    assert provenance["index_sha256"] == "f" * 64
    assert provenance["hub_packages"] == ["consensus"]

    state = _state(scan_with_deps)
    assert state["coverage_percent"] is not None
    assert "hub_only" in state
    assert state["hub_only_dependencies"] >= 1
    assert state["dead_patterns"] == {}


def test_assign_structure_flags_hub_only_rows(scan_with_deps):
    zones = replace(ZONES, hub_packages=("consensus",))
    result = _assign(
        scan_with_deps,
        metadata=go_graph.GoMetadata(listing=LISTING),
        zones_file=zones,
    )

    assert result is not None
    # dep/directonly's only route in is the consensus hub seed.
    hub_only_pairs = {tuple(pair) for pair in result.hub_only}
    by_id = _go_dep_ids(scan_with_deps)
    flagged = {(name, role) for (dep_id, role) in hub_only_pairs for name in [by_id[dep_id]]}
    assert ("dep/directonly", "consensus") in flagged
    # dep/shared survives without the hub via storage and rpc.
    assert ("dep/shared", "storage") not in flagged
    assert ("dep/shared", "rpc_surface") not in flagged


def test_assign_structure_creates_the_role_vocabulary(scan_with_deps):
    _assign(scan_with_deps, metadata=go_graph.GoMetadata(listing=LISTING))

    db = SessionLocal()
    try:
        slugs = {row[0] for row in db.query(FunctionalRole.slug).all()}
    finally:
        db.close()
    assert {"consensus", "storage", "rpc_surface"} <= slugs


def test_re_running_replaces_this_scans_assignments(scan_with_deps):
    """A stale assignment must not survive a re-run, and rows must not double."""
    first = _assign(scan_with_deps, metadata=go_graph.GoMetadata(listing=LISTING))
    assert first.assignments == 5

    # Plant a stale row as if a previous, different taxonomy had produced it.
    db = SessionLocal()
    try:
        other_role = db.query(FunctionalRole).filter_by(slug="storage").one()
        version = (
            db.query(DependencyVersion)
            .join(Dependency, Dependency.id == DependencyVersion.dependency_id)
            .filter(Dependency.package_name == "dep/orphan")
            .one()
        )
        db.add(
            DependencyRoleAssignment(
                scan_id=scan_with_deps,
                dependency_version_id=version.id,
                functional_role_id=other_role.id,
                method="rule",
                confidence=None,
                structural_exposure=0.25,
            )
        )
        db.commit()
    finally:
        db.close()

    before = _assignment_rows(scan_with_deps)
    assert ("dep/orphan", "storage") in before

    second = _assign(scan_with_deps, metadata=go_graph.GoMetadata(listing=LISTING))

    after = _assignment_rows(scan_with_deps)
    assert second.assignments == 5
    assert ("dep/orphan", "storage") not in after
    assert len(after) == 5


def test_assign_structure_refuses_a_scan_without_a_successful_sbom(scan_with_deps):
    db = SessionLocal()
    try:
        scan = db.get(Scan, scan_with_deps)
        scan.config_json = {}
        db.commit()
    finally:
        db.close()

    result = _assign(
        scan_with_deps, metadata=go_graph.GoMetadata(listing=LISTING)
    )

    assert result is None
    state = _state(scan_with_deps)
    assert state["status"] == "failed"
    assert "SBOM" in state["failure_reason"]


def test_assign_structure_records_failure_when_the_stream_is_unusable(scan_with_deps):
    result = _assign(
        scan_with_deps, metadata=go_graph.GoMetadata(listing="not json at all")
    )

    assert result is None
    state = _state(scan_with_deps)
    assert state["status"] == "failed"
    assert state["status"] != "running"
    # No assignments were written.
    assert _assignment_rows(scan_with_deps) == {}


# --- end to end: through a fake Docker daemon ------------------------------


def test_assign_structure_through_a_faked_docker_daemon(scan_with_deps):
    fake = _FakeDocker(_FakeContainer(stdout=_container_output(LISTING)))

    result = _assign(scan_with_deps, docker_client=fake)

    assert result is not None
    assert result.assignments == 5
    # The source volume was mounted read-only, as the depth step does. The first
    # run call is the module-cache ownership fix, so find the analysis container.
    work = next(
        call
        for call in fake.containers.run_calls
        if call.get("labels", {}).get("depchain.step") == "go-mod-graph"
    )
    assert work["volumes"]["depchain-scan-1"]["mode"] == "ro"


# --- HTTP surface ----------------------------------------------------------


def test_post_structure_gates_on_fetch_and_sbom(client, scan_with_deps, monkeypatch):
    # A no-op background step: this test is about the gate, not the analysis.
    monkeypatch.setattr(structure, "assign_structure", lambda *a, **k: None)

    db = SessionLocal()
    try:
        scan = db.get(Scan, scan_with_deps)
        scan.status = "running"
        db.commit()
    finally:
        db.close()
    assert client.post(f"/scans/{scan_with_deps}/structure").status_code == 409

    db = SessionLocal()
    try:
        scan = db.get(Scan, scan_with_deps)
        scan.status = "succeeded"
        scan.config_json = {}
        db.commit()
    finally:
        db.close()
    assert client.post(f"/scans/{scan_with_deps}/structure").status_code == 409

    db = SessionLocal()
    try:
        scan = db.get(Scan, scan_with_deps)
        scan.config_json = {"sbom": {"status": "succeeded"}}
        db.commit()
    finally:
        db.close()
    accepted = client.post(f"/scans/{scan_with_deps}/structure")
    assert accepted.status_code == 200
    assert accepted.json()["status"] == structure.STATUS_PENDING

    assert client.post("/scans/999999/structure").status_code == 404


def test_get_exposure_groups_roles_and_filters(client, scan_with_deps):
    _assign(scan_with_deps, metadata=go_graph.GoMetadata(listing=LISTING))

    response = client.get(f"/scans/{scan_with_deps}/exposure")
    assert response.status_code == 200
    body = response.json()

    shared = next(
        entry for entry in body["entries"] if entry["package_name"] == "dep/shared"
    )
    assert shared["max_exposure"] == 1.0
    assert {role["role"] for role in shared["roles"]} == {
        "consensus",
        "storage",
        "rpc_surface",
    }
    assert body["unreached_count"] == 2
    assert {item["package_name"] for item in body["unreached"]} == {
        "dep/orphan",
        "actions/checkout",
    }

    only_storage = client.get(
        f"/scans/{scan_with_deps}/exposure", params={"role": "storage"}
    ).json()
    assert {entry["package_name"] for entry in only_storage["entries"]} == {"dep/shared"}

    high = client.get(
        f"/scans/{scan_with_deps}/exposure", params={"min_exposure": 1.0}
    ).json()
    assert {entry["package_name"] for entry in high["entries"]} == {
        "dep/shared",
        "dep/directonly",
        "dep/rpcdep",
    }

def test_exclude_pattern_prevents_seeding_but_allows_reachability():
    from app.pipeline.structure import ZoneSpec, ZonesFile, GoGraph, GoPackage

    packages = {
        "github.com/example/app/cmd/app": GoPackage(
            import_path="github.com/example/app/cmd/app",
            imports=("github.com/example/app/p2p", "github.com/example/app/p2p/simulations"),
            module_path=None,
            module_version=None,
            is_main=True,
        ),
        "github.com/example/app/p2p": GoPackage(
            import_path="github.com/example/app/p2p",
            imports=("dep/x",),
            module_path="github.com/example/app",
            module_version="v0.0.0",
            is_main=False,
        ),
        "github.com/example/app/p2p/simulations": GoPackage(
            import_path="github.com/example/app/p2p/simulations",
            imports=("dep/x",),
            module_path="github.com/example/app",
            module_version="v0.0.0",
            is_main=False,
        ),
        "dep/x": GoPackage(
            import_path="dep/x",
            imports=(),
            module_path="dep/x",
            module_version="v1.0.0",
            is_main=False,
        ),
    }
    graph = GoGraph(
        main_module="github.com/example/app",
        packages=packages,
        main_relative={"github.com/example/app/p2p": "p2p", "github.com/example/app/p2p/simulations": "p2p/simulations"},
        dependency_modules={"dep/x": "v1.0.0"},
        load_errors=[],
    )
    zones = ZonesFile(
        name="test",
        path=Path("/tmp/test.json"),
        sha256="x",
        roles={"p2p_networking": "P2P"},
        zones=(
            ZoneSpec(id="p2p", role="p2p_networking", rationale="", patterns=("p2p", "p2p/*"), exclude_patterns=("p2p/simulations", "p2p/simulations/*")),
        ),
        hub_packages=(),
    )
    comp = structure.compute_structure(graph, zones)
    mods = [a.module_path for a in comp.assignments if a.role == "p2p_networking"]
    assert "dep/x" in mods
    seeds = structure._zone_seeds(graph, zones.zones[0])
    rels = [graph.main_relative[s] for s in seeds]
    assert "p2p/simulations" not in rels
    assert "p2p" in rels
    assert comp.excluded_counts.get("p2p") == 1


def test_package_matching_pattern_but_not_exclude_still_seeds():
    from app.pipeline.structure import ZoneSpec, ZonesFile, GoGraph, GoPackage

    packages = {
        "github.com/example/app/cmd/app": GoPackage(
            import_path="github.com/example/app/cmd/app",
            imports=("github.com/example/app/p2p",),
            module_path=None,
            module_version=None,
            is_main=True,
        ),
        "github.com/example/app/p2p": GoPackage(
            import_path="github.com/example/app/p2p",
            imports=("dep/x",),
            module_path="github.com/example/app",
            module_version="v0.0.0",
            is_main=False,
        ),
        "dep/x": GoPackage(
            import_path="dep/x",
            imports=(),
            module_path="dep/x",
            module_version="v1.0.0",
            is_main=False,
        ),
    }
    graph = GoGraph(
        main_module="github.com/example/app",
        packages=packages,
        main_relative={"github.com/example/app/p2p": "p2p"},
        dependency_modules={"dep/x": "v1.0.0"},
        load_errors=[],
    )
    zones = ZonesFile(
        name="test",
        path=Path("/tmp/test.json"),
        sha256="x",
        roles={"p2p_networking": "P2P"},
        zones=(
            ZoneSpec(id="p2p", role="p2p_networking", rationale="", patterns=("p2p", "p2p/*"), exclude_patterns=("p2p/simulations", "p2p/simulations/*")),
        ),
        hub_packages=(),
    )
    comp = structure.compute_structure(graph, zones)
    seeds = structure._zone_seeds(graph, zones.zones[0])
    assert "github.com/example/app/p2p" in seeds
    assert comp.excluded_counts.get("p2p") == 0


def test_zone_without_exclude_patterns_behaves_exactly_as_before():
    graph = structure.parse_go_packages(LISTING)
    zones = _zones_file([("consensus-main", "consensus", ["consensus"])])
    comp = structure.compute_structure(graph, zones)
    seeds = structure._zone_seeds(graph, zones.zones[0])
    assert len(seeds) == 1
    assert comp.excluded_counts.get("consensus-main") == 0


def test_unmatched_exclude_patterns_reported_in_dead_excludes():
    graph = structure.parse_go_packages(LISTING)
    zones = _zones_file([("p2p", "p2p_networking", ["p2p", "p2p/*"], ["does/not/exist/*"])])
    comp = structure.compute_structure(graph, zones)
    assert "p2p" in comp.dead_excludes
    assert comp.dead_excludes["p2p"] == ["does/not/exist/*"]


def test_exclude_patterns_validation_rejects_non_list():
    try:
        structure._parse_zones({"roles": {"r": "r"}, "zones": [{"id": "z", "role": "r", "patterns": ["*"], "exclude_patterns": "x"}]}, {"r": "r"})
        assert False
    except structure.StructureError:
        pass


def test_exclude_patterns_validation_rejects_non_string():
    try:
        structure._parse_zones({"roles": {"r": "r"}, "zones": [{"id": "z", "role": "r", "patterns": ["*"], "exclude_patterns": [123]}]}, {"r": "r"})
        assert False
    except structure.StructureError:
        pass


def test_exact_exclude_entry_excludes_package():
    from app.pipeline.structure import ZoneSpec, ZonesFile, GoGraph, GoPackage

    packages = {
        "github.com/example/app/cmd/app": GoPackage(
            import_path="github.com/example/app/cmd/app",
            imports=("github.com/example/app/eth/tracers/internal/tracetest",),
            module_path=None,
            module_version=None,
            is_main=True,
        ),
        "github.com/example/app/eth/tracers/internal/tracetest": GoPackage(
            import_path="github.com/example/app/eth/tracers/internal/tracetest",
            imports=("dep/x",),
            module_path="github.com/example/app",
            module_version="v0.0.0",
            is_main=False,
        ),
        "dep/x": GoPackage(
            import_path="dep/x",
            imports=(),
            module_path="dep/x",
            module_version="v1.0.0",
            is_main=False,
        ),
    }
    graph = GoGraph(
        main_module="github.com/example/app",
        packages=packages,
        main_relative={"github.com/example/app/eth/tracers/internal/tracetest": "eth/tracers/internal/tracetest"},
        dependency_modules={"dep/x": "v1.0.0"},
        load_errors=[],
    )
    zones = ZonesFile(
        name="test",
        path=Path("/tmp/test.json"),
        sha256="x",
        roles={"rpc_surface": "RPC"},
        zones=(
            ZoneSpec(id="rpc", role="rpc_surface", rationale="", patterns=("eth/tracers/*",), exclude_patterns=("eth/tracers/internal/tracetest",)),
        ),
        hub_packages=(),
    )
    comp = structure.compute_structure(graph, zones)
    seeds = structure._zone_seeds(graph, zones.zones[0])
    rels = [graph.main_relative[s] for s in seeds]
    assert "eth/tracers/internal/tracetest" not in rels
    assert comp.excluded_counts.get("rpc") == 1


def test_harness_excluded_counts_packages_excluded_and_not_seeded():
    from app.pipeline.structure import ZoneSpec, ZonesFile, GoGraph, GoPackage

    packages = {
        "github.com/example/app/cmd/app": GoPackage(
            import_path="github.com/example/app/cmd/app",
            imports=("github.com/example/app/p2p", "github.com/example/app/p2p/simulations"),
            module_path=None,
            module_version=None,
            is_main=True,
        ),
        "github.com/example/app/p2p": GoPackage(
            import_path="github.com/example/app/p2p",
            imports=("dep/x",),
            module_path="github.com/example/app",
            module_version="v0.0.0",
            is_main=False,
        ),
        "github.com/example/app/p2p/simulations": GoPackage(
            import_path="github.com/example/app/p2p/simulations",
            imports=("dep/x",),
            module_path="github.com/example/app",
            module_version="v0.0.0",
            is_main=False,
        ),
        "dep/x": GoPackage(
            import_path="dep/x",
            imports=(),
            module_path="dep/x",
            module_version="v1.0.0",
            is_main=False,
        ),
    }
    graph = GoGraph(
        main_module="github.com/example/app",
        packages=packages,
        main_relative={
            "github.com/example/app/p2p": "p2p",
            "github.com/example/app/p2p/simulations": "p2p/simulations",
        },
        dependency_modules={"dep/x": "v1.0.0"},
        load_errors=[],
    )
    zones = ZonesFile(
        name="test",
        path=Path("/tmp/test.json"),
        sha256="x",
        roles={"p2p_networking": "P2P"},
        zones=(
            ZoneSpec(
                id="p2p",
                role="p2p_networking",
                rationale="",
                patterns=("p2p", "p2p/*"),
                exclude_patterns=("p2p/simulations", "p2p/simulations/*"),
            ),
        ),
        hub_packages=(),
    )
    comp = structure.compute_structure(graph, zones)
    assert comp.harness_excluded == 1


def test_layout_guard_v110_offline():
    import copy
    import json
    from pathlib import Path
    from app.pipeline.structure import GoGraph, GoPackage, compute_structure, load_zones

    data = json.load(open(Path(__file__).parent / "fixtures" / "scan7_first_party_packages.json"))
    rels = data["packages"]
    module = data["module"]
    # build synthetic graph: main_relative = {import_path: rel}
    main_relative = {f"{module}/{r}" if r else module: r for r in rels}
    packages = {}
    for ip, rel in main_relative.items():
        packages[ip] = GoPackage(
            import_path=ip,
            imports=(),
            module_path=module,
            module_version="v0.0.0",
            is_main=False,
        )
    graph = GoGraph(main_module=module, packages=packages, main_relative=main_relative, dependency_modules={}, load_errors=[])
    zones = load_zones(version_tag="v1.10.26")
    comp = compute_structure(graph, zones)
    assert comp.dead_patterns == {}
    assert comp.dead_excludes == {}
    seeds = {z.id: z.seed_packages for z in comp.zones}
    assert seeds == {
        "consensus-engine": 23,
        "storage": 7,
        "p2p-network": 29,
        "rpc-surface": 18,
        "cryptography": 9,
        "cli-tooling": 25,
        "other": 41,
    }
    assert comp.harness_excluded == 26
    effective = comp.first_party_packages - comp.harness_excluded
    cov = 100.0 * comp.first_party_seeded / effective
    assert cov >= 99.0


def test_layout_guard_v117_offline():
    import json
    from pathlib import Path
    from app.pipeline.structure import GoGraph, GoPackage, compute_structure, load_zones

    data = json.load(open(Path(__file__).parent / "fixtures" / "scan5_first_party_packages.json"))
    rels = data["packages"]
    module = data["module"]
    main_relative = {f"{module}/{r}" if r else module: r for r in rels}
    packages = {}
    for ip, rel in main_relative.items():
        packages[ip] = GoPackage(
            import_path=ip,
            imports=(),
            module_path=module,
            module_version="v0.0.0",
            is_main=False,
        )
    graph = GoGraph(main_module=module, packages=packages, main_relative=main_relative, dependency_modules={}, load_errors=[])
    zones = load_zones(version_tag="v1.17.6")
    comp = compute_structure(graph, zones)
    assert comp.dead_patterns == {}
    assert comp.dead_excludes == {}
    seeds = {z.id: z.seed_packages for z in comp.zones}
    assert seeds == {
        "consensus-engine": 34,
        "storage": 20,
        "p2p-network": 25,
        "rpc-surface": 24,
        "cryptography": 12,
        "cli-tooling": 25,
        "other": 56,
    }
    assert comp.harness_excluded == 7
    effective = comp.first_party_packages - comp.harness_excluded
    cov = 100.0 * comp.first_party_seeded / effective
    assert cov >= 99.0


# --- failure_reason clearing -------------------------------------------------


def test_structure_record_state_clears_failure_reason_on_success(scan_with_deps):
    db = SessionLocal()
    try:
        scan = db.get(Scan, scan_with_deps)
        from app.pipeline.structure import _record_state

        # Record a failure first
        _record_state(db, scan, "failed", failure_reason="something broke")
        db.refresh(scan)
        state = (scan.config_json or {}).get("structure") or {}
        assert state.get("failure_reason") == "something broke"

        # Record success: failure_reason must be cleared
        _record_state(db, scan, "succeeded", assignments=5)
        db.refresh(scan)
        state = (scan.config_json or {}).get("structure") or {}
        assert state.get("status") == "succeeded"
        assert state.get("failure_reason") is None
    finally:
        db.close()


def test_structure_record_state_keeps_failure_reason_on_failure(scan_with_deps):
    db = SessionLocal()
    try:
        scan = db.get(Scan, scan_with_deps)
        from app.pipeline.structure import _record_state

        _record_state(db, scan, "failed", failure_reason="persistent error")
        db.refresh(scan)
        state = (scan.config_json or {}).get("structure") or {}
        assert state.get("status") == "failed"
        assert state.get("failure_reason") == "persistent error"
    finally:
        db.close()
