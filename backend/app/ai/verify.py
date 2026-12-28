"""Check a model's note against the facts it was given. Pure.

A note is accepted only if:
* the reply is JSON with a non-empty ``summary`` and a non-empty ``cites`` list;
* every cited id is one of the facts for this finding;
* every number in the note appears in a fact the note cites (or is 10, the
  top of the score scale);
* the note is not too long.

Anything else is rejected with a reason. A rejected note is stored but never
shown as an explanation.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field

from app.ai.facts import Fact, advisory_ids_in, fact_numbers, normalize_text, numbers_in

MAX_SUMMARY_CHARS = 700
# Numbers a note may always use: the top of the 0..10 score scale.
ALWAYS_ALLOWED_NUMBERS = frozenset({10.0})
NUMBER_TOLERANCE = 0.051

STATUS_ACCEPTED = "accepted"
STATUS_REJECTED = "rejected"


@dataclass(frozen=True)
class Verdict:
    status: str
    summary: str | None
    cites: list[str] = field(default_factory=list)
    reason: str | None = None


def _strip_fences(text: str) -> str:
    text = text.strip()
    match = re.match(r"^```(?:json)?\s*(.*?)\s*```$", text, re.DOTALL)
    return match.group(1) if match else text


def _number_allowed(value: float, allowed: set[float]) -> bool:
    return any(abs(value - a) <= NUMBER_TOLERANCE for a in allowed)


def verify(reply_text: str, facts: list[Fact]) -> Verdict:
    try:
        data = json.loads(_strip_fences(reply_text))
    except (json.JSONDecodeError, TypeError):
        return Verdict(STATUS_REJECTED, None, reason="reply is not valid JSON")
    if not isinstance(data, dict):
        return Verdict(STATUS_REJECTED, None, reason="reply is not a JSON object")

    summary = data.get("summary")
    cites = data.get("cites")
    if not isinstance(summary, str) or not summary.strip():
        return Verdict(STATUS_REJECTED, None, reason="summary is missing or empty")
    summary = normalize_text(summary).strip()
    if len(summary) > MAX_SUMMARY_CHARS:
        return Verdict(STATUS_REJECTED, None, reason="summary is too long")
    if not isinstance(cites, list) or not cites or not all(isinstance(c, str) for c in cites):
        return Verdict(STATUS_REJECTED, None, reason="note cites no facts")

    known = {f.id for f in facts}
    unknown = sorted({c for c in cites if c not in known})
    if unknown:
        return Verdict(
            STATUS_REJECTED, None, cites=list(cites),
            reason=f"note cites unknown fact ids: {', '.join(unknown)}",
        )

    # Advisory ids are not checked as numbers, so check them as names: every
    # id the note mentions must be one of this finding's facts (its own
    # advisory and aliases), never an id the model brought in.
    known_text = " ".join(f.text for f in facts)
    stray = sorted(advisory_ids_in(summary) - advisory_ids_in(known_text))
    if stray:
        return Verdict(
            STATUS_REJECTED, None, cites=list(cites),
            reason=f"note names advisories that are not in the finding's facts: {', '.join(stray)}",
        )

    allowed = fact_numbers(facts, set(cites)) | set(ALWAYS_ALLOWED_NUMBERS)
    bad = [n for n in numbers_in(summary) if not _number_allowed(n, allowed)]
    if bad:
        shown = ", ".join(f"{n:g}" for n in bad)
        return Verdict(
            STATUS_REJECTED, None, cites=list(cites),
            reason=f"note uses numbers not found in its cited facts: {shown}",
        )

    return Verdict(STATUS_ACCEPTED, summary, cites=list(dict.fromkeys(cites)))
