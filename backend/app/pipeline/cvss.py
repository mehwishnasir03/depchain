"""CVSS base-score computation for OSV severity vectors.

OSV records carry severity as a vector string, not a number::

    "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:N"}]

We implement the CVSS v3.0/v3.1 base-score formula ourselves from the FIRST
specification rather than adding a dependency. The formula for base metrics is
identical in v3.0 and v3.1, so one parser covers both.

CVSS v4 vectors exist too. v4 uses a completely different (and much larger)
scoring model; rather than guess a number we return ``None`` for v4 and keep the
raw vector in ``source_json``. Callers must treat a ``None`` score as "not
computed", never as "zero".

Reference: FIRST CVSS v3.1 specification, section 7.1 (base metrics) and
section 7.4 (roundup).
"""

import math

# Metric weights, verbatim from the CVSS v3.1 specification.
_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}
# Privileges Required depends on Scope.
_PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.50}

_REQUIRED_METRICS = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")


class CvssParseError(ValueError):
    """A vector string is not a CVSS v3.x base vector we can score."""


def _roundup(value: float) -> float:
    """The CVSS v3.1 ``roundup``: round up to one decimal, spec section 7.4."""
    integer = int(round(value * 100_000))
    if integer % 10_000 == 0:
        return integer / 100_000.0
    return (math.floor(integer / 10_000) + 1) / 10.0


def parse_vector(vector: str) -> dict[str, str]:
    """Split ``CVSS:3.1/AV:N/...`` into its metric map.

    Raises :class:`CvssParseError` for anything that is not a CVSS v3.x vector.
    """
    if not isinstance(vector, str) or not vector.strip():
        raise CvssParseError("empty CVSS vector")

    text = vector.strip()
    head, _, rest = text.partition("/")
    if not head.upper().startswith("CVSS:3"):
        raise CvssParseError(f"not a CVSS v3 vector: {vector!r}")
    if not rest:
        raise CvssParseError(f"CVSS vector has no metrics: {vector!r}")

    metrics: dict[str, str] = {}
    for part in rest.split("/"):
        key, sep, value = part.partition(":")
        if not sep or not key or not value:
            raise CvssParseError(f"malformed metric {part!r} in {vector!r}")
        metrics[key] = value

    for required in _REQUIRED_METRICS:
        if required not in metrics:
            raise CvssParseError(f"CVSS vector missing {required}: {vector!r}")
    return metrics


def base_score(vector: str) -> float | None:
    """Numeric CVSS v3.x base score for ``vector``, or ``None`` if unusable.

    ``None`` means "we did not compute a score" (for example a v4 vector); it
    must not be confused with ``0.0``, which is a real score meaning no impact.
    """
    try:
        metrics = parse_vector(vector)
        return _score_metrics(metrics)
    except CvssParseError:
        return None
    except (KeyError, ZeroDivisionError):
        return None


def _score_metrics(metrics: dict[str, str]) -> float:
    scope_changed = metrics["S"] == "C"
    if metrics["S"] not in ("U", "C"):
        raise CvssParseError(f"invalid Scope {metrics['S']!r}")

    pr_table = _PR_CHANGED if scope_changed else _PR_UNCHANGED
    try:
        av = _AV[metrics["AV"]]
        ac = _AC[metrics["AC"]]
        ui = _UI[metrics["UI"]]
        pr = pr_table[metrics["PR"]]
        confidentiality = _CIA[metrics["C"]]
        integrity = _CIA[metrics["I"]]
        availability = _CIA[metrics["A"]]
    except KeyError as exc:
        raise CvssParseError(f"unknown CVSS metric value {exc}") from exc

    iss = 1 - ((1 - confidentiality) * (1 - integrity) * (1 - availability))
    if scope_changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
    else:
        impact = 6.42 * iss

    if impact <= 0:
        return 0.0

    exploitability = 8.22 * av * ac * pr * ui
    if scope_changed:
        return _roundup(min(1.08 * (impact + exploitability), 10.0))
    return _roundup(min(impact + exploitability, 10.0))


def score_from_severity(severity: object) -> tuple[float | None, str | None]:
    """Pick the best CVSS v3 score from an OSV ``severity`` field.

    Returns ``(score, vector)``. ``score`` is ``None`` when no vector could be
    scored; ``vector`` is the first CVSS v3 vector seen, kept so the raw input
    survives even when it is a v4 vector we do not score.
    """
    if not isinstance(severity, list):
        return None, None

    vector: str | None = None
    for entry in severity:
        if not isinstance(entry, dict):
            continue
        raw = entry.get("score")
        if not isinstance(raw, str) or not raw.strip():
            continue
        if vector is None and raw.strip().upper().startswith("CVSS:3"):
            vector = raw.strip()
        score = base_score(raw)
        if score is not None:
            return score, vector or raw.strip()
    return None, vector
