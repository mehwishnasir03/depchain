"""Pure tests for AI explanation facts and the note verifier (no DB, no network)."""

import json

from app.ai.facts import build_facts, numbers_in
from app.ai.prompt import build_messages, input_sha256
from app.ai.verify import STATUS_ACCEPTED, STATUS_REJECTED, verify


def _entry(**over):
    entry = {
        "finding_id": 7,
        "package_name": "golang.org/x/crypto",
        "version": "v0.0.0-20210921155107-089bfa567519",
        "ecosystem": "Go",
        "osv_id": "GO-2026-0001",
        "advisory_key": "CVE-2026-46595",
        "summary": "Panic in ssh server",
        "cvss_score": 10.0,
        "severity_basis": "cvss",
        "final_score": 10.0,
        "cvss_only_score": 7.5,
        "context_known": True,
        "role_contributions": [
            {"role": "cryptography", "weight": 1.0, "exposure": 1.0, "product": 1.0},
            {"role": "cli_tooling", "weight": 0.1, "exposure": 1.0, "product": 0.1},
        ],
        "is_kev": False,
        "kev_floor_applied": False,
        "epss_known": True,
        "epss_score": 0.0123,
        "pkg_applicability": "some_compiled",
        "pkg_level_score": 10.0,
    }
    entry.update(over)
    return entry


def _ids(facts):
    return {f.id for f in facts}


def _reply(summary, cites):
    return json.dumps({"summary": summary, "cites": cites})


# --- facts -----------------------------------------------------------------

def test_facts_have_stable_ids_for_the_finding():
    facts = build_facts(_entry())
    assert {"F7.advisory", "F7.package", "F7.cvss", "F7.score", "F7.no_context",
            "F7.role", "F7.kev", "F7.epss", "F7.package_check"} == _ids(facts)


def test_role_fact_uses_the_strongest_role():
    role = next(f for f in build_facts(_entry()) if f.id == "F7.role")
    assert "cryptography" in role.text and "1" in role.text


def test_unknown_context_is_stated_as_unknown_with_neutral_half():
    role = next(f for f in build_facts(_entry(context_known=False, role_contributions=[]))
                if f.id == "F7.role")
    assert "unknown" in role.text and "0.5" in role.text and 0.5 in role.numbers


def test_missing_package_data_is_stated_as_unknown_without_score():
    fact = next(f for f in build_facts(_entry(pkg_applicability="unavailable"))
                if f.id == "F7.package_check")
    assert "unknown" in fact.text and "score" not in fact.text.lower()


def test_label_only_finding_has_no_invented_cvss_number():
    cvss = next(f for f in build_facts(_entry(cvss_score=None, severity_basis="label_estimate",
                                                severity_label="HIGH"))
                if f.id == "F7.cvss")
    assert cvss.numbers == () and "HIGH" in cvss.text


def test_kev_floor_fact_mentions_seven():
    kev = next(f for f in build_facts(_entry(is_kev=True, kev_floor_applied=True))
               if f.id == "F7.kev")
    assert 7.0 in kev.numbers


def test_numbers_in_ignores_ids_versions_and_paths():
    text = "CVE-2021-44228 in golang.org/x/crypto v1.10.26 scores 9.1 of 10."
    assert numbers_in(text) == (9.1, 10.0)


# --- prompt ----------------------------------------------------------------

def test_prompt_contains_only_the_facts_and_rules():
    facts = build_facts(_entry())
    messages = build_messages(facts)
    assert messages[0]["role"] == "system" and "Use only the facts given" in messages[0]["content"]
    payload = json.loads(messages[1]["content"])
    assert [f["id"] for f in payload["facts"]] == [f.id for f in facts]


def test_input_fingerprint_changes_with_model_and_facts():
    facts = build_facts(_entry())
    assert input_sha256(facts, "m1") != input_sha256(facts, "m2")
    assert input_sha256(facts, "m1") != input_sha256(build_facts(_entry(final_score=9.1)), "m1")


# --- verifier --------------------------------------------------------------

def test_grounded_note_is_accepted():
    facts = build_facts(_entry())
    verdict = verify(_reply(
        "This 10 out of 10 flaw sits next to the node's cryptography code, so DepChain "
        "keeps it at 10.00 instead of 7.50.",
        ["F7.cvss", "F7.role", "F7.score", "F7.no_context"],
    ), facts)
    assert verdict.status == STATUS_ACCEPTED and verdict.reason is None


def test_number_not_in_cited_facts_is_rejected():
    facts = build_facts(_entry())
    verdict = verify(_reply("DepChain scores this 8.4.", ["F7.score"]), facts)
    assert verdict.status == STATUS_REJECTED and "8.4" in verdict.reason
    assert verdict.summary is None


def test_number_from_an_uncited_fact_is_rejected():
    facts = build_facts(_entry())
    verdict = verify(_reply("Without context the score would be 7.50.", ["F7.score"]), facts)
    assert verdict.status == STATUS_REJECTED


def test_unknown_fact_id_is_rejected():
    facts = build_facts(_entry())
    verdict = verify(_reply("Serious.", ["F99.score"]), facts)
    assert verdict.status == STATUS_REJECTED and "F99.score" in verdict.reason


def test_note_without_citations_is_rejected():
    facts = build_facts(_entry())
    assert verify(_reply("Serious.", []), facts).status == STATUS_REJECTED


def test_invalid_json_is_rejected():
    assert verify("I think it is fine", build_facts(_entry())).status == STATUS_REJECTED


def test_too_long_note_is_rejected():
    facts = build_facts(_entry())
    assert verify(_reply("x" * 800, ["F7.score"]), facts).status == STATUS_REJECTED


def test_fenced_json_and_rounding_are_accepted():
    facts = build_facts(_entry(final_score=9.1, cvss_score=9.1))
    reply = "```json\n" + _reply("Scored 9.1 by DepChain.", ["F7.score"]) + "\n```"
    assert verify(reply, facts).status == STATUS_ACCEPTED


def test_ids_and_versions_in_a_note_are_not_treated_as_numbers():
    facts = build_facts(_entry())
    note = "CVE-2026-46595 affects golang.org/x/crypto in Geth v1.10.26 and scores 10.00."
    assert verify(_reply(note, ["F7.advisory", "F7.score"]), facts).status == STATUS_ACCEPTED


# --- typographic hyphens and advisory names (live gpt-oss replies) -------------

def _v(summary, cites, facts):
    import json as _json
    from app.ai.verify import verify
    return verify(_json.dumps({"summary": summary, "cites": cites}), facts)


def test_typographic_hyphens_in_ids_are_not_read_as_numbers():
    from app.ai.facts import Fact
    facts = [Fact("F1.advisory", "Advisory CVE-2021-44228: Log4Shell."), Fact("F1.cvss", "CVSS 10.0.", (10.0,))]
    v = _v("CVE\u20112021\u201144228 has a CVSS score of 10.0.", ["F1.advisory", "F1.cvss"], facts)
    assert v.status == "accepted"
    assert "CVE-2021-44228" in v.summary   # stored with plain hyphens


def test_a_note_cannot_name_an_advisory_it_does_not_cite():
    from app.ai.facts import Fact
    facts = [Fact("F1.advisory", "Advisory CVE-2021-44228."), Fact("F1.kev", "On the KEV list.")]
    assert _v("CVE-2021-44228 is exploited in the wild.", ["F1.kev"], facts).status == "accepted"
    v = _v("CVE-2021-45046 is exploited in the wild.", ["F1.kev"], facts)
    assert v.status == "rejected" and "CVE-2021-45046" in v.reason
