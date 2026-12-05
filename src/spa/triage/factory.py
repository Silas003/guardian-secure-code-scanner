from __future__ import annotations

import os

from spa.triage.types import LLMReviewClient


def build_client() -> LLMReviewClient:
    """Picks a provider based on configured credentials — SPA_LLM_PROVIDER
    forces a choice; otherwise prefers whichever key is actually set."""
    forced = os.environ.get("SPA_LLM_PROVIDER", "").lower()

    if forced == "deepseek" or (not forced and os.environ.get("DEEPSEEK_API_KEY")):
        from spa.triage.deepseek_client import DeepSeekClient

        return DeepSeekClient()

    if forced == "anthropic" or (not forced and os.environ.get("ANTHROPIC_API_KEY")):
        from spa.triage.client import AnthropicClient

        return AnthropicClient()

    raise RuntimeError(
        "No LLM provider configured. Set DEEPSEEK_API_KEY or ANTHROPIC_API_KEY "
        "(or ANTHROPIC_PROFILE via `ant auth login`), or set SPA_LLM_PROVIDER explicitly."
    )
