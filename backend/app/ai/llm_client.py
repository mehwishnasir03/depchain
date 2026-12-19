"""Minimal client for an OpenAI-compatible chat-completions API.

Huawei Cloud ModelArts Studio (MaaS) offers this interface, so DepChain talks
to it through plain HTTPS with no vendor SDK. Any other OpenAI-compatible
endpoint works the same way, which keeps the feature testable offline with
``httpx.MockTransport``.

The feature is off unless LLM_BASE_URL, LLM_API_KEY and LLM_MODEL are all set.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import httpx

from app.core.config import settings

MAX_ATTEMPTS = 2  # one retry, only for timeouts and 5xx answers


class LLMNotConfigured(RuntimeError):
    """LLM_BASE_URL, LLM_API_KEY or LLM_MODEL is not set."""


class LLMError(RuntimeError):
    """The model endpoint failed or answered in an unexpected shape."""


@dataclass(frozen=True)
class LLMConfig:
    base_url: str
    api_key: str
    model: str
    timeout_seconds: float = 60.0
    json_mode: bool = True


def config_from_settings() -> LLMConfig:
    if not (settings.LLM_BASE_URL and settings.LLM_API_KEY and settings.LLM_MODEL):
        raise LLMNotConfigured(
            "AI explanations are off: set LLM_BASE_URL, LLM_API_KEY and LLM_MODEL "
            "(for example from Huawei Cloud ModelArts Studio)."
        )
    return LLMConfig(
        base_url=settings.LLM_BASE_URL,
        api_key=settings.LLM_API_KEY,
        model=settings.LLM_MODEL,
        timeout_seconds=settings.LLM_TIMEOUT_SECONDS,
        json_mode=settings.LLM_JSON_MODE,
    )


def chat(
    config: LLMConfig,
    messages: list[dict[str, str]],
    transport: httpx.BaseTransport | None = None,
) -> tuple[str, dict[str, Any]]:
    """Send ``messages``; return (assistant text, raw JSON response)."""
    url = config.base_url.rstrip("/") + "/chat/completions"
    body: dict[str, Any] = {
        "model": config.model,
        "messages": messages,
        "temperature": 0,
    }
    if config.json_mode:
        body["response_format"] = {"type": "json_object"}
    headers = {"Authorization": f"Bearer {config.api_key}"}

    last_error = "no attempt made"
    with httpx.Client(timeout=config.timeout_seconds, transport=transport) as client:
        for _ in range(MAX_ATTEMPTS):
            try:
                response = client.post(url, json=body, headers=headers)
            except httpx.TimeoutException:
                last_error = "the model endpoint timed out"
                continue
            except httpx.HTTPError as exc:
                raise LLMError(f"could not reach the model endpoint: {exc}") from exc
            if response.status_code >= 500:
                last_error = f"the model endpoint answered HTTP {response.status_code}"
                continue
            if response.status_code != 200:
                raise LLMError(
                    f"the model endpoint answered HTTP {response.status_code}: "
                    f"{response.text[:300]}"
                )
            try:
                raw = response.json()
                content = raw["choices"][0]["message"]["content"]
            except (ValueError, KeyError, IndexError, TypeError) as exc:
                raise LLMError("the model endpoint answered in an unexpected shape") from exc
            if not isinstance(content, str):
                raise LLMError("the model endpoint returned no text")
            return content, raw
    raise LLMError(last_error)
