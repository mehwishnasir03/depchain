"""Functional taxonomy: classifier, AI-suggestion parsing, per-scan report and API."""

import itertools

import pytest

from app.ai import llm_client
from app.db.models import (
    Client, Dependency, DependencyRoleAssignment, DependencyVersion, Finding, FunctionalRole,
    LibraryFunctionLabel, LibraryFunctionSuggestion, Release, ReleaseDependency, Scan, Vulnerability,
)
from app.db.session import SessionLocal
from app.taxonomy import functional, suggest
from app.taxonomy.functional import classify


# --- classifier ----------------------------------------------------------------

@pytest.mark.parametrize("name,role,method", [
    ("golang.org/x/crypto", "cryptography", "seed"),
    ("golang.org/x/crypto/sha3", "cryptography", "seed"),          # sub-package inherits
    ("github.com/urfave/cli/v2", "cli_config", "seed"),            # /vN dropped
    ("org.apache.logging.log4j:log4j-core", "observability", "seed"),
    ("org.rocksdb:rocksdbjni", "storage", "seed"),
    ("rustls", "cryptography", "seed"),
    ("io.netty:netty-codec-http", "networking", "keyword"),
    ("windows-sys", "platform", "keyword"),
    ("serde_urlencoded", "serialization", "keyword"),
    ("solana-message", "chain_protocol", "keyword"),
    ("tokio-util", "concurrency", "keyword"),
])
def test_known_names(name, role, method):
    label = classify(name)
    assert (label.role, label.method) == (role, method)
    assert label.confidence == (1.0 if method == "seed" else 0.6)


def test_never_guesses():
    label = classify("qwzx")
    assert label.role == functional.UNCLASSIFIED and label.confidence == 0.0


def test_go_owner_and_host_do_not_count():
    # "consensys" (owner) and "github.com" must not make a library 'networking' or anything else
    assert classify("github.com/someowner/qwzx").role == functional.UNCLASSIFIED
    assert classify("github.com/network-owner/qwzx").role == functional.UNCLASSIFIED


def test_short_tokens_need_word_boundaries():
    assert classify("internals").role != "networking"   # 'net' inside a word is not networking
    assert classify("console").role == "cli_config"


def test_github_actions_are_ci_not_libraries():
    label = classify("actions/checkout", ecosystem="github")
    assert (label.role, label.method) == ("ci_workflow", "ecosystem")


def test_guessed_maven_groups_left_unlabelled_when_ambiguous():
    # Syft guessed "core:core"; it could be any 'core' jar, so DepChain does not guess
    assert classify("core:core").role == functional.UNCLASSIFIED


def test_manual_label_wins():
    label = classify("golang.org/x/crypto", manual={"golang.org/x/crypto": "utility"})
    assert (label.role, label.method) == ("utility", "manual")


def test_every_seed_and_rule_uses_a_known_category():
    assert set(functional.SEED.values()) <= set(functional.CATEGORIES)
    assert {r for r, _ in functional.KEYWORD_RULES} <= set(functional.CATEGORIES)


# --- AI suggestions --------------------------------------------------------------

ITEMS = [("crates.io", "qwzx"), ("crates.io", "foo-db")]


def test_parse_reply_keeps_only_asked_names_and_known_categories():
    reply = ('{"labels": [{"name": "qwzx", "category": "storage", "reason": "a store"},'
             '{"name": "foo-db", "category": "magic"},'
             '{"name": "other", "category": "storage"}]}')
    kept, dropped = suggest.parse_reply(reply, ITEMS)
    assert kept == [{"ecosystem": "crates.io", "package_name": "qwzx", "role": "storage", "reason": "a store"}]
    assert len(dropped) == 2


def test_parse_reply_not_json():
    assert suggest.parse_reply("sorry", ITEMS) == ([], ["the reply was not JSON"])


def test_unclassified_answers_are_not_stored():
    kept, dropped = suggest.parse_reply('{"labels": [{"name": "qwzx", "category": "unclassified"}]}', ITEMS)
    assert kept == [] and dropped == []


# --- per-scan report and API --------------------------------------------------------

_n = itertools.count(1)


@pytest.fixture()
def scan_with_deps():
    db = SessionLocal()
    n = next(_n)
    client = db.query(Client).filter(Client.slug == "geth").one()
    rel = Release(client_id=client.id, version_tag=f"v9.{n}.0-fn", commit_sha="f" * 40)
    db.add(rel); db.flush()
    scan = Scan(release_id=rel.id, status="succeeded", config_json={})
    db.add(scan); db.flush()
    role = db.query(FunctionalRole).filter_by(slug="cryptography").one_or_none()
    made_role = role is None
    if made_role:
        role = FunctionalRole(slug="cryptography", description="test"); db.add(role); db.flush()
    deps, dvs = [], []
    for name in (f"golang.org/x/crypto-fn{n}", f"github.com/x/qwzx-fn{n}", f"github.com/x/testify-fn{n}"):
        d = Dependency(ecosystem="Go", package_name=name); db.add(d); db.flush(); deps.append(d)
        dv = DependencyVersion(dependency_id=d.id, version="v1.0.0"); db.add(dv); db.flush(); dvs.append(dv)
        db.add(ReleaseDependency(scan_id=scan.id, dependency_version_id=dv.id, is_direct=True, depth=1))
    db.add(DependencyRoleAssignment(scan_id=scan.id, dependency_version_id=dvs[0].id,
                                    functional_role_id=role.id, method="structure", structural_exposure=1.0))
    db.add(DependencyRoleAssignment(scan_id=scan.id, dependency_version_id=dvs[2].id,
                                    functional_role_id=role.id, method="structure", structural_exposure=0.5))
    v = Vulnerability(osv_id=f"GO-FN-{n}", cve_id=None, cvss_score=7.5, is_kev=False, source_json={})
    db.add(v); db.flush()
    db.add(Finding(scan_id=scan.id, dependency_version_id=dvs[0].id, vulnerability_id=v.id))
    db.commit()
    yield {"scan_id": scan.id, "names": [d.package_name for d in deps]}
    db.rollback()
    db.query(LibraryFunctionSuggestion).filter_by(scan_id=scan.id).delete()
    db.query(LibraryFunctionLabel).filter(LibraryFunctionLabel.package_name.in_([d.package_name for d in deps])).delete(synchronize_session=False)
    db.query(Finding).filter_by(scan_id=scan.id).delete()
    db.query(Vulnerability).filter_by(id=v.id).delete()
    db.query(DependencyRoleAssignment).filter_by(scan_id=scan.id).delete()
    db.query(ReleaseDependency).filter_by(scan_id=scan.id).delete()
    db.query(DependencyVersion).filter(DependencyVersion.id.in_([x.id for x in dvs])).delete(synchronize_session=False)
    db.query(Dependency).filter(Dependency.id.in_([x.id for x in deps])).delete(synchronize_session=False)
    db.query(Scan).filter_by(id=scan.id).delete()
    db.query(Release).filter_by(id=rel.id).delete()
    if made_role:
        db.query(FunctionalRole).filter_by(id=role.id).delete()
    db.commit()
    db.close()


def test_report_crosses_function_and_zone(client, scan_with_deps):
    r = client.get(f"/scans/{scan_with_deps['scan_id']}/functional").json()
    assert r["totals"]["dependencies"] == 3
    assert r["totals"]["by_method"] == {"keyword": 2, "unclassified": 1}
    fn = {d["package_name"]: d for d in r["dependencies"]}
    crypto, unknown, testlib = scan_with_deps["names"]
    assert fn[crypto]["function"] == "cryptography" and fn[crypto]["zones"] == {"cryptography": 1.0}
    assert fn[crypto]["findings"] == 1
    assert fn[unknown]["function"] == "unclassified"
    assert r["matrix"]["cryptography"]["cryptography"] == 1
    assert r["matrix"]["unclassified"]["(no zone)"] == 1
    assert r["sensitive_crossings"]["count"] == 1 and r["sensitive_crossings"]["with_findings"] == 1
    assert r["build_or_test_on_runtime_path"]["count"] == 1
    agree = {a["zone"]: a for a in r["agreement"]}["cryptography"]
    assert agree["in_zone"] == 2 and agree["both"] == 1 and agree["share_of_zone_with_function"] == 0.5


def test_manual_label_changes_report(client, scan_with_deps):
    unknown = scan_with_deps["names"][1]
    put = client.put("/functional/labels", json={"ecosystem": "Go", "package_name": unknown, "role": "storage"})
    assert put.status_code == 200 and put.json()["method"] == "manual"
    r = client.get(f"/scans/{scan_with_deps['scan_id']}/functional").json()
    row = next(d for d in r["dependencies"] if d["package_name"] == unknown)
    assert (row["function"], row["method"]) == ("storage", "manual")
    assert client.put("/functional/labels", json={"ecosystem": "Go", "package_name": unknown,
                                                  "role": "magic"}).status_code == 422
    assert client.delete(f"/functional/labels/{put.json()['id']}").status_code == 204


def test_suggestions_stay_pending_until_approved(client, scan_with_deps, monkeypatch):
    unknown = scan_with_deps["names"][1]
    cfg = llm_client.LLMConfig(base_url="http://x", api_key="k", model="fake-model")
    monkeypatch.setattr(llm_client, "config_from_settings", lambda: cfg)
    monkeypatch.setattr(llm_client, "chat", lambda config, messages, transport=None: (
        '{"labels": [{"name": "%s", "category": "storage", "reason": "guess"}]}' % unknown, {}))
    sid = scan_with_deps["scan_id"]
    r = client.post(f"/scans/{sid}/functional/suggest").json()
    assert r["stored"] == 1 and r["suggestions"][0]["label"] == "llm-suggested-unverified"
    # not used yet
    rep = client.get(f"/scans/{sid}/functional").json()
    assert next(d for d in rep["dependencies"] if d["package_name"] == unknown)["function"] == "unclassified"
    # asking again does not duplicate a pending suggestion
    assert client.post(f"/scans/{sid}/functional/suggest").json()["asked"] == 0
    s_id = r["suggestions"][0]["id"]
    ok = client.post(f"/functional/suggestions/{s_id}/approve").json()
    assert ok["label"]["method"] == "approved-suggestion"
    assert client.post(f"/functional/suggestions/{s_id}/approve").status_code == 409
    rep = client.get(f"/scans/{sid}/functional").json()
    assert next(d for d in rep["dependencies"] if d["package_name"] == unknown)["function"] == "storage"


def test_suggest_without_model_is_503(client, scan_with_deps, monkeypatch):
    def _off():
        raise llm_client.LLMNotConfigured("off")
    monkeypatch.setattr(llm_client, "config_from_settings", _off)
    assert client.post(f"/scans/{scan_with_deps['scan_id']}/functional/suggest").status_code == 503


def test_taxonomy_and_404(client):
    t = client.get("/taxonomy/functional").json()
    assert t["version"] == functional.TAXONOMY_VERSION and "cryptography" in t["categories"]
    assert client.get("/scans/999999/functional").status_code == 404
