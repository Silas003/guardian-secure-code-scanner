from __future__ import annotations

import os

from spa.triage.types import LLMReviewClient

_ANTHROPIC_KEY_PREFIX = "sk-ant-"
_DEEPSEEK_KEY_PREFIX = "sk-"

ANTHROPIC = "anthropic"
DEEPSEEK = "deepseek"


def infer_provider(api_key: str) -> str:
    """Which backend a key belongs to, from its published key format.

    Anthropic API keys start with `sk-ant-`; DeepSeek keys are `sk-` + a
    random string. Anything else can't be dispatched and is rejected rather
    than guessed at and failed against the wrong endpoint.
    """
    key = api_key.strip()
    if key.startswith(_ANTHROPIC_KEY_PREFIX):
        return ANTHROPIC
    if key.startswith(_DEEPSEEK_KEY_PREFIX):
        return DEEPSEEK
    raise RuntimeError(
        "Can't tell which LLM provider LLM_API_KEY belongs to: Anthropic keys start "
        f"with {_ANTHROPIC_KEY_PREFIX!r}, DeepSeek keys with {_DEEPSEEK_KEY_PREFIX!r}."
    )


def build_client() -> LLMReviewClient:
    """Build the LLM reviewer client selected by LLM_API_KEY itself.

    `LLM_API_KEY` holds the credential; which backend it uses is inferred
    from the key's format (see `infer_provider`). Nothing else to set.
    """
    api_key = os.environ.get("LLM_API_KEY", "").strip()
    if not api_key:
        raise RuntimeError(
            "LLM_API_KEY is not set. Set it to your provider API key (Anthropic or DeepSeek)."
        )

    provider = infer_provider(api_key)

    if provider == DEEPSEEK:
        from spa.triage.deepseek_client import DeepSeekClient

        return DeepSeekClient(api_key=api_key)

    from spa.triage.client import AnthropicClient

    return AnthropicClient(api_key=api_key)
