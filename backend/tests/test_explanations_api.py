"""DB + API tests for AI explanations. The model endpoint is an httpx.MockTransport."""

from __future__ import annotations

import itertools
import json

import httpx
import pytest

from app.ai import llm_client
from app.core.config import settings
from app.db.models import (
    AiExplanation,
    Client,
    Dependency,
    DependencyVersion,
    Evidence,
    Finding,
    Release,
    RiskScore,
    Scan,
    Vulnerability,
)
from app.db.session import SessionLocal

_tag = itertools.count(1)

FINDINGS = [
    # (package, advisory, cvss, final, role, weight)
    ("golang.org/x/crypto", "CVE-2026-46595", 10.0, 10.0, "cryptography", 1.0),
    ("golang.org/x/net", "CVE-2026-11111", 7.5, 6.0, "p2p_networking", 0.8),
    ("github.com/docker/docker", "CVE-2026-22222", 9.8, 5.39, "cli_tooling", 0.1),
]


@pytest.fixture()
def scan_with_risk():
    db = SessionLocal()
    made: dict = {"scan": None, "release": None, "deps": [], "dvs": [], "vulns": []}

    def _make(risk_status="succeeded"):
        client = db.query(Client).filter(Client.slug == "geth").one()
        n = next(_tag)
        release = Release(client_id=client.id, version_tag=f"v9.9.9-explain-{n}", commit_sha="b" * 40)
        db.add(release); db.commit(); db.refresh(release)
        scan = Scan(release_id=release.id, status="succeeded",
                    config_json={"risk": {"status": risk_status}})
        db.add(scan); db.commit(); db.refresh(scan)
        made["scan"], made["release"] = scan.id, release.id
        for i, (pkg, adv, cvss, final, role, weight) in enumerate(FINDINGS):
            dep = Dependency(ecosystem="Go", package_name=f"{pkg}#{n}")
            db.add(dep); db.flush()
            dv = DependencyVersion(dependency_id=dep.id, version="v1.0.0")
            vuln = Vulnerability(osv_id=f"GO-EXPLAIN-{n}-{i}", cve_id=adv, summary="Test advisory",
                                 cvss_score=cvss, source_json={})
            db.add_all([dv, vuln]); db.flush()
            f = Finding(scan_id=scan.id, dependency_version_id=dv.id, vulnerability_id=vuln.id)
            db.add(f); db.flush()
            rs = RiskScore(finding_id=f.id, base_severity_component=cvss / 10,
                           exploitability_component=0.0, role_multiplier=weight,
                           exposure_multiplier=1.0, final_score=final)
            db.add(rs); db.flush()
            db.add(Evidence(risk_score_id=rs.id, evidence_type="risk_breakdown", content={
                "severity_basis": "cvss", "context_known": True,
                "role_contributions": [{"role": role, "weight": weight, "exposure": 1.0,
                                        "product": weight}],
                "kev_floor_applied": False, "epss_known": False,
                "cvss_only_score": round(10 * cvss / 10 * 0.75, 2),
            }))
            made["deps"].append(dep.id); made["dvs"].append(dv.id); made["vulns"].append(vuln.id)
        db.commit()
        return scan.id

    yield _make

    sid = made["scan"]
    if sid is not None:
        db.rollback()
        db.query(AiExplanation).filter(AiExplanation.scan_id == sid).delete(synchronize_session=False)
        rs_ids = [r[0] for r in db.query(RiskScore.id).join(Finding, Finding.id == RiskScore.finding_id)
                  .filter(Finding.scan_id == sid).all()]
        db.query(Evidence).filter(Evidence.risk_score_id.in_(rs_ids)).delete(synchronize_session=False)
        db.query(RiskScore).filter(RiskScore.id.in_(rs_ids)).delete(synchronize_session=False)
        db.query(Finding).filter(Finding.scan_id == sid).delete(synchronize_session=False)
        db.query(Scan).filter(Scan.id == sid).delete(synchronize_session=False)
        db.query(Release).filter(Release.id == made["release"]).delete(synchronize_session=False)
        db.query(Vulnerability).filter(Vulnerability.id.in_(made["vulns"])).delete(synchronize_session=False)
        db.query(DependencyVersion).filter(DependencyVersion.id.in_(made["dvs"])).delete(synchronize_session=False)
        db.query(Dependency).filter(Dependency.id.in_(made["deps"])).delete(synchronize_session=False)
        db.commit()
    db.close()


@pytest.fixture()
def llm(monkeypatch):
    """Configure the LLM settings and route calls to a scripted fake endpoint."""
    monkeypatch.setattr(settings, "LLM_BASE_URL", "https://maas.example/v1")
    monkeypatch.setattr(settings, "LLM_API_KEY", "test-key")
    monkeypatch.setattr(settings, "LLM_MODEL", "test-model")

    state = {"requests": [], "script": None}

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        state["requests"].append({"url": str(request.url), "headers": dict(request.headers), "body": body})
        facts = json.loads(body["messages"][1]["content"])["facts"]
        return state["script"](facts)

    fake_endpoint = httpx.MockTransport(handler)
    real_chat = llm_client.chat

    def chat_via_fake(config, messages, transport=None):
        return real_chat(config, messages, transport=fake_endpoint)

    monkeypatch.setattr(llm_client, "chat", chat_via_fake)
    return state


def _ok(summary_for):
    def script(facts):
        ids = [f["id"] for f in facts]
        score_fact = next(f for f in facts if f["id"].endswith(".score"))
        summary, cites = summary_for(ids, score_fact)
        content = json.dumps({"summary": summary, "cites": cites})
        return httpx.Response(200, json={"choices": [{"message": {"content": content}}]})
    return script


def _grounded(ids, score_fact):
    return f"DepChain gives this {score_fact['text'].split(': ')[1].split(' ')[0]}.", [score_fact["id"]]


def _scores(scan_id):
    db = SessionLocal()
    try:
        return sorted(r[0] for r in db.query(RiskScore.final_score)
                      .join(Finding, Finding.id == RiskScore.finding_id)
                      .filter(Finding.scan_id == scan_id).all())
    finally:
        db.close()


def test_off_when_not_configured(client, scan_with_risk, monkeypatch):
    monkeypatch.setattr(settings, "LLM_BASE_URL", None)
    sid = scan_with_risk()
    r = client.post(f"/scans/{sid}/explanations")
    assert r.status_code == 503 and "LLM_BASE_URL" in r.json()["detail"]


def test_unknown_scan_is_404(client, llm):
    assert client.post("/scans/99999999/explanations").status_code == 404
    assert client.get("/scans/99999999/explanations").status_code == 404


def test_needs_a_succeeded_risk_phase(client, scan_with_risk, llm):
    sid = scan_with_risk(risk_status="failed")
    assert client.post(f"/scans/{sid}/explanations").status_code == 409


def test_grounded_notes_are_accepted_and_scores_unchanged(client, scan_with_risk, llm):
    sid = scan_with_risk()
    before = _scores(sid)
    llm["script"] = _ok(_grounded)
    r = client.post(f"/scans/{sid}/explanations?top=3")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["total"] == 3 and body["accepted_count"] == 3
    assert all(e["summary"] and e["cited_fact_ids"] for e in body["entries"])
    assert _scores(sid) == before


def test_highest_score_is_explained_first_and_top_limits(client, scan_with_risk, llm):
    sid = scan_with_risk()
    llm["script"] = _ok(_grounded)
    body = client.post(f"/scans/{sid}/explanations?top=2").json()
    assert body["total"] == 2
    first_facts = {f["id"].split(".")[1]: f["text"] for f in body["entries"][0]["facts"]}
    assert "10.00" in first_facts["score"]


def test_hallucinated_number_is_rejected_and_hidden(client, scan_with_risk, llm):
    sid = scan_with_risk()
    llm["script"] = _ok(lambda ids, s: ("DepChain scores this 8.7.", [s["id"]]))
    body = client.post(f"/scans/{sid}/explanations?top=1").json()
    entry = body["entries"][0]
    assert entry["status"] == "rejected" and entry["summary"] is None
    assert "8.7" in entry["rejection_reason"] and body["accepted_count"] == 0


def test_endpoint_failure_is_retried_once_then_recorded(client, scan_with_risk, llm):
    sid = scan_with_risk()
    llm["script"] = lambda facts: httpx.Response(503, text="busy")
    body = client.post(f"/scans/{sid}/explanations?top=1").json()
    assert body["entries"][0]["status"] == "error"
    assert len(llm["requests"]) == 2


def test_request_shape_sent_to_the_model(client, scan_with_risk, llm):
    sid = scan_with_risk()
    llm["script"] = _ok(_grounded)
    client.post(f"/scans/{sid}/explanations?top=1")
    req = llm["requests"][0]
    assert req["url"] == "https://maas.example/v1/chat/completions"
    assert req["headers"]["authorization"] == "Bearer test-key"
    assert req["body"]["model"] == "test-model" and req["body"]["temperature"] == 0
    assert req["body"]["response_format"] == {"type": "json_object"}


def test_rerun_replaces_and_get_returns_stored(client, scan_with_risk, llm):
    sid = scan_with_risk()
    llm["script"] = _ok(_grounded)
    client.post(f"/scans/{sid}/explanations?top=3")
    client.post(f"/scans/{sid}/explanations?top=3")
    got = client.get(f"/scans/{sid}/explanations").json()
    assert got["total"] == 3 and got["accepted_count"] == 3
    assert all(len(e["input_sha256"]) == 64 for e in got["entries"])
