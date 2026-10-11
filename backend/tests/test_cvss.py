"""Tests for CVSS v3.x base-score computation.

Pure functions, no database or network. The expected numbers are the published
base scores for these vectors (checked against the FIRST CVSS v3.1 calculator).
"""

import pytest

from app.pipeline import cvss


@pytest.mark.parametrize(
    "vector,expected",
    [
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
        ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:N", 5.9),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
        ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8),
        ("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
        ("CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 6.8),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
    ],
)
def test_known_vectors_match_published_scores(vector, expected):
    assert cvss.base_score(vector) == pytest.approx(expected)


def test_scope_changed_uses_the_changed_privileges_table():
    # Same metrics, scope C vs U: PR:L is worth more under a changed scope.
    unchanged = cvss.base_score("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:L")
    changed = cvss.base_score("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:L")
    assert changed > unchanged


def test_zero_impact_is_a_real_zero_not_none():
    assert cvss.base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N") == 0.0


@pytest.mark.parametrize(
    "bad",
    [
        None,
        "",
        "not a vector",
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H",  # missing A
        "CVSS:3.1/AV:Z/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",  # bad AV value
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:Z/C:H/I:H/A:H",  # invalid scope
    ],
)
def test_unscoreable_vectors_return_none(bad):
    # None means "not computed"; it must never be confused with 0.0.
    assert cvss.base_score(bad) is None


def test_parse_vector_requires_all_base_metrics():
    assert cvss.parse_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")["AV"] == "N"
    with pytest.raises(cvss.CvssParseError):
        cvss.parse_vector("CVSS:3.1/AV:N")


def test_score_from_severity_reads_the_v3_vector():
    severity = [
        {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:N"}
    ]
    score, vector = cvss.score_from_severity(severity)
    assert score == pytest.approx(5.9)
    assert vector == "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:N"


def test_score_from_severity_ignores_v4_but_keeps_nothing_scored():
    severity = [
        {
            "type": "CVSS_V4",
            "score": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
        }
    ]
    score, vector = cvss.score_from_severity(severity)
    assert score is None
    # The v4 vector is not a v3 vector, so we do not pretend it is one.
    assert vector is None


def test_score_from_severity_prefers_the_first_scoreable_vector():
    severity = [
        {
            "type": "CVSS_V4",
            "score": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
        },
        {"type": "CVSS_V3", "score": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"},
    ]
    score, vector = cvss.score_from_severity(severity)
    assert score == pytest.approx(7.8)
    assert vector.startswith("CVSS:3.1/")


@pytest.mark.parametrize("bad", [None, {}, "CVSS:3.1/AV:N", [], [None, 5]])
def test_score_from_severity_tolerates_junk(bad):
    score, vector = cvss.score_from_severity(bad)
    assert score is None
    assert vector is None


# --- the qualitative label: a separate signal -----------------------------


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (None, None),
        ("", None),
        (5, None),
        ("nonsense", None),
        ("none", "NONE"),
        ("LOW", "LOW"),
        ("moderate", "MEDIUM"),  # GitHub's spelling maps to the CVSS word
        ("  High  ", "HIGH"),
        ("critical", "CRITICAL"),
    ],
)
def test_normalize_label_canonicalises_spellings(value, expected):
    assert cvss.normalize_label(value) == expected


def test_severity_from_keeps_both_vectors_independently():
    """A record can carry a v4 vector and a v3 vector at once. The v3 is scored,
    the v4 is preserved, and neither is derived from the other."""
    v4 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
    severity = [
        {"type": "CVSS_V4", "score": v4},
        {"type": "CVSS_V3", "score": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"},
    ]
    info = cvss.severity_from(severity)
    assert info.score == pytest.approx(7.8)
    assert info.v3_vector.startswith("CVSS:3.1/")
    assert info.v4_vector == v4


def test_severity_from_a_v4_only_record_has_no_score():
    v4 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
    info = cvss.severity_from([{"type": "CVSS_V4", "score": v4}])
    assert info.score is None
    assert info.v3_vector is None
    assert info.v4_vector == v4
