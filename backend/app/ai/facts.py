"""Turn one stored risk finding into a list of citable facts.

Pure: no database, no network. The facts are the *only* thing the language
model is allowed to talk about. Each fact has a stable id (``F<finding>.<key>``)
that a generated note must cite, and the numbers it contains, which the
verifier uses to reject a note that mentions any number not in the facts it
cites.

Nothing here reads or changes a score. The facts restate what the scoring
engine already stored.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

PROMPT_VERSION = "depchain-explain-v1"

# Plain-language meaning of each role zone, for the operator note.
ROLE_MEANING: dict[str, str] = {
    "consensus": "consensus (how the node agrees on blocks)",
    "cryptography": "cryptography (keys, signatures, hashing)",
    "p2p_networking": "peer-to-peer networking (talking to other nodes)",
    "rpc_surface": "RPC surface (requests from outside the node)",
    "storage": "storage (the node's database)",
    "cli_tooling": "command-line tooling (side tools, not the running node)",
    "other": "other node code",
}

# What the package-level check found, in plain words.
PKG_MEANING: dict[str, str] = {
    "some_compiled": "The affected package is compiled into this release.",
    "none_compiled": "The affected package is not compiled into this release.",
    "compiled_unreached": (
        "The affected package is compiled into this release, but no role zone reaches it."
    ),
    "unavailable": (
        "The advisory does not name the affected package, so the package-level "
        "check could not be made; this stays unknown."
    ),
}

_ID_TOKENS = re.compile(
    r"CVE-\d{4}-\d+|GHSA(?:-[0-9a-z]{4}){3}|GO-\d{4}-\d+|PYSEC-\d{4}-\d+|RUSTSEC-\d{4}-\d+",
    re.IGNORECASE,
)
# Versions such as v1.10.26 or 0.0.0-2021...-abcdef, and import paths.
_VERSION_TOKENS = re.compile(r"\bv?\d+\.\d+\.\d+[\w.+-]*")
_PATH_TOKENS = re.compile(r"\S*/\S*")
_NUMBER = re.compile(r"(?<![\w.])\d+(?:\.\d+)?(?![\w])")


# Models often write identifiers with typographic hyphens (U+2011 "CVE‑2021‑44228")
# or narrow spaces; read them as plain ASCII so ids are still recognised.
_DASHES = re.compile("[\u2010-\u2015\u2212\ufe58\ufe63\uff0d]")
_SPACES = re.compile("[\u00a0\u2007\u202f]")


def normalize_text(text: str) -> str:
    return _SPACES.sub(" ", _DASHES.sub("-", text))


def advisory_ids_in(text: str) -> set[str]:
    """Advisory identifiers (CVE, GHSA, GO, PYSEC, RUSTSEC) named in ``text``."""
    return {m.group(0).upper() for m in _ID_TOKENS.finditer(normalize_text(text))}


def numbers_in(text: str) -> tuple[float, ...]:
    """Numbers a reader would see in ``text``, ignoring ids, versions and paths."""
    cleaned = _ID_TOKENS.sub(" ", normalize_text(text))
    cleaned = _PATH_TOKENS.sub(" ", cleaned)
    cleaned = _VERSION_TOKENS.sub(" ", cleaned)
    out = []
    for match in _NUMBER.finditer(cleaned):
        token = match.group(0).rstrip(".")
        try:
            out.append(float(token))
        except ValueError:
            continue
    return tuple(out)


@dataclass(frozen=True)
class Fact:
    """One citable statement about a finding."""

    id: str
    text: str
    numbers: tuple[float, ...] = field(default=())

    def as_dict(self) -> dict[str, Any]:
        return {"id": self.id, "text": self.text}


def _fmt(value: float, digits: int = 2) -> str:
    return f"{value:.{digits}f}"


def build_facts(entry: dict[str, Any]) -> list[Fact]:
    """Build the citable facts for one scored finding.

    ``entry`` holds the stored values for one finding: package, advisory,
    scores and the evidence content written by the risk engine.
    """
    fid = entry["finding_id"]
    facts: list[Fact] = []

    def add(key: str, text: str, numbers: tuple[float, ...] | None = None) -> None:
        facts.append(
            Fact(id=f"F{fid}.{key}", text=text, numbers=numbers if numbers is not None else numbers_in(text))
        )

    advisory = entry.get("advisory_key") or entry.get("osv_id") or "unknown advisory"
    summary = (entry.get("summary") or "").strip()
    add(
        "advisory",
        f"Advisory {advisory}" + (f": {summary}" if summary else "."),
    )
    add(
        "package",
        f"Affected library: {entry['package_name']} version {entry['version']} "
        f"({entry.get('ecosystem', 'unknown ecosystem')}).",
        (),
    )

    cvss = entry.get("cvss_score")
    basis = entry.get("severity_basis")
    if cvss is not None:
        add("cvss", f"Generic severity (CVSS base score): {cvss:g} out of 10.", (float(cvss), 10.0))
    elif basis == "label_estimate":
        label = entry.get("severity_label") or "unknown"
        add(
            "cvss",
            f"No numeric CVSS score; the advisory only gives the label {label}.",
            (),
        )

    final = float(entry.get("final_score") or 0.0)
    add(
        "score",
        f"DepChain risk score: {_fmt(final)} out of 10 (formula depchain-risk-v1).",
        (round(final, 2), 10.0),
    )
    no_ctx = entry.get("cvss_only_score")
    if no_ctx is not None:
        add(
            "no_context",
            f"Score from the same formula with unknown node context: {_fmt(float(no_ctx))}.",
            (round(float(no_ctx), 2),),
        )

    roles = entry.get("role_contributions") or []
    if entry.get("context_known") and roles:
        best = max(roles, key=lambda r: r.get("product", 0.0))
        meaning = ROLE_MEANING.get(best["role"], best["role"])
        distance_note = ""
        exposure = float(best.get("exposure", 0.0))
        if exposure > 0:
            steps = round(1.0 / exposure)
            distance_note = f", about {steps} import step(s) from that code"
        add(
            "role",
            f"Closest node role: {meaning}, role weight {best['weight']:g}{distance_note}.",
            (float(best["weight"]), float(steps)) if exposure > 0 else (float(best["weight"]),),
        )
    else:
        add(
            "role",
            "No role zone of the node reaches this library, so its node context is "
            "unknown; the score uses a neutral context of 0.5, not 0.",
            (0.5, 0.0),
        )

    if entry.get("is_kev"):
        text = "Listed on the CISA Known Exploited Vulnerabilities catalog (exploited in the wild)."
        if entry.get("kev_floor_applied"):
            text += " The score was raised to the minimum of 7.0 for known-exploited flaws."
        add("kev", text, (7.0,) if entry.get("kev_floor_applied") else ())
    else:
        add("kev", "Not listed on the CISA Known Exploited Vulnerabilities catalog.", ())

    if entry.get("epss_known") and entry.get("epss_score") is not None:
        epss = float(entry["epss_score"])
        add(
            "epss",
            f"EPSS: estimated probability of exploitation in the next 30 days is "
            f"{_fmt(epss, 4)} ({_fmt(epss * 100, 1)}%).",
            (round(epss, 4), round(epss * 100, 1), 30.0),
        )

    applicability = entry.get("pkg_applicability")
    if applicability in PKG_MEANING:
        text = PKG_MEANING[applicability]
        numbers: tuple[float, ...] = ()
        pkg_score = entry.get("pkg_level_score")
        if pkg_score is not None and applicability != "unavailable":
            text += f" Package-level score: {_fmt(float(pkg_score))}."
            numbers = (round(float(pkg_score), 2),)
        add("package_check", text, numbers)

    return facts


def fact_numbers(facts: list[Fact], ids: set[str] | None = None) -> set[float]:
    """All numbers carried by ``facts`` (only those whose id is in ``ids``, if given)."""
    out: set[float] = set()
    for fact in facts:
        if ids is None or fact.id in ids:
            out.update(fact.numbers)
    return out
