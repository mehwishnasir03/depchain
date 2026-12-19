"""The prompt sent to the language model. Pure."""

from __future__ import annotations

import hashlib
import json

from app.ai.facts import PROMPT_VERSION, Fact

SYSTEM_PROMPT = """You write short notes for people who run blockchain nodes.
You explain ONE vulnerability finding in plain English, in 2 to 4 sentences.

Rules you must follow:
- Use only the facts given. Do not add any other fact, number, date or name.
- Every number you write must appear in a fact you cite.
- Never change, recompute or round a score differently from the facts.
- If a fact says something is unknown, say it is unknown. Do not guess.
- Say why the finding matters, or matters less, for the running node.
- Cite the ids of the facts you used.

Reply with JSON only, in this shape:
{"summary": "<your note>", "cites": ["<fact id>", "..."]}"""


def build_messages(facts: list[Fact]) -> list[dict[str, str]]:
    payload = {"facts": [f.as_dict() for f in facts]}
    return [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": json.dumps(payload, ensure_ascii=False)},
    ]


def input_sha256(facts: list[Fact], model: str) -> str:
    """Fingerprint of exactly what was sent, for provenance."""
    blob = json.dumps(
        {
            "prompt_version": PROMPT_VERSION,
            "model": model,
            "system": SYSTEM_PROMPT,
            "facts": [f.as_dict() for f in facts],
        },
        sort_keys=True,
        ensure_ascii=False,
    )
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()
