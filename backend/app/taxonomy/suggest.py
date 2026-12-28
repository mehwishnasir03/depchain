"""AI suggestions for libraries the rules could not label (or labelled by name only).

The model is a labelling aid, not a source of truth:

* it may only answer with a category from ``functional.CATEGORIES``;
* every answer is stored as ``pending`` in ``library_function_suggestions``;
* nothing pending is ever used: a person approves a suggestion, which then
  becomes a ``library_function_labels`` row (method ``approved-suggestion``).
"""

from __future__ import annotations

import json
from typing import Any

from sqlalchemy.orm import Session

from app.ai import llm_client
from app.ai.facts import normalize_text
from app.db.models import LibraryFunctionSuggestion
from app.taxonomy import functional

PROMPT_VERSION = "depchain-functional-suggest-v1"
MAX_BATCH = 40

SYSTEM_PROMPT = (
    "You label software libraries by what they do. For each package name, choose exactly one "
    "category from the list, or 'unclassified' if you do not know the library. Do not guess from "
    "a vague name: 'unclassified' is a good answer. Reply with JSON only: "
    '{"labels": [{"name": "<package name as given>", "category": "<category>", '
    '"reason": "<at most 15 words>"}]}'
)


def build_messages(items: list[tuple[str, str]]) -> list[dict[str, str]]:
    cats = "\n".join(f"- {k}: {v}" for k, v in functional.CATEGORIES.items())
    names = "\n".join(f"- [{eco}] {name}" for eco, name in items)
    return [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": f"Categories:\n{cats}\n- unclassified: not known\n\nPackages:\n{names}"},
    ]


def parse_reply(text: str, items: list[tuple[str, str]]) -> tuple[list[dict[str, Any]], list[str]]:
    """Keep only answers for names we asked about, with a known category."""
    text = normalize_text(text).strip()
    if text.startswith("```"):
        text = text.strip("`")
        text = text[text.find("{"):]
    try:
        data = json.loads(text)
    except ValueError:
        return [], ["the reply was not JSON"]
    asked = {name: eco for eco, name in items}
    kept, dropped = [], []
    seen: set[str] = set()
    for entry in (data.get("labels") if isinstance(data, dict) else None) or []:
        if not isinstance(entry, dict):
            continue
        name, cat = str(entry.get("name", "")).strip(), str(entry.get("category", "")).strip()
        if name not in asked or name in seen:
            dropped.append(f"{name or '?'}: not a name we asked about")
            continue
        seen.add(name)
        if cat == functional.UNCLASSIFIED:
            continue
        if cat not in functional.CATEGORIES:
            dropped.append(f"{name}: unknown category {cat[:40]!r}")
            continue
        kept.append({"ecosystem": asked[name], "package_name": name, "role": cat,
                     "reason": str(entry.get("reason") or "")[:200]})
    return kept, dropped


def suggest(db: Session, scan_id: int, items: list[tuple[str, str]],
            config: llm_client.LLMConfig, transport=None) -> dict[str, Any]:
    items = items[:MAX_BATCH]
    if not items:
        return {"asked": 0, "stored": 0, "dropped": [], "suggestions": []}
    text, _raw = llm_client.chat(config, build_messages(items), transport=transport)
    kept, dropped = parse_reply(text, items)
    stored = []
    for k in kept:
        row = LibraryFunctionSuggestion(status="pending", model=config.model, scan_id=scan_id, **k)
        db.add(row)
        stored.append(row)
    db.commit()
    return {
        "asked": len(items), "stored": len(stored), "dropped": dropped,
        "prompt_version": PROMPT_VERSION, "model": config.model,
        "suggestions": [suggestion_dict(r) for r in stored],
    }


def suggestion_dict(r: LibraryFunctionSuggestion) -> dict[str, Any]:
    return {"id": r.id, "ecosystem": r.ecosystem, "package_name": r.package_name, "role": r.role,
            "reason": r.reason, "status": r.status, "model": r.model, "scan_id": r.scan_id,
            "label": "llm-suggested-unverified" if r.status == "pending" else r.status}
