from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol


@dataclass(frozen=True)
class SkillReviewResult:
    findings: list[dict]
    input_tokens: int
    output_tokens: int


class LLMReviewClient(Protocol):
    """Provider-agnostic interface the skill reviewer depends on
    (DESIGN.md §9: "LLM client ... kept swappable"). Implementations:
    AnthropicClient (client.py) and DeepSeekClient (deepseek_client.py).
    skill_names constrains the "skill" field on returned findings to the
    skills actually in scope for this call (DESIGN.md: one call may now
    bundle several skills that match the same files — see llm_skill_reviewer.py)."""

    def run_skill_review(
        self, system_prompt: str, user_prompt: str, skill_names: list[str]
    ) -> SkillReviewResult: ...

    def generate_regression_test(self, system_prompt: str, user_prompt: str) -> str:
        """Free-text completion, used only by evidence.py to generate a
        reproducible regression test demonstrating a confirmed finding
        (DESIGN.md §2.6) -- the findings-array schema doesn't fit this
        output shape, so it gets its own minimal method rather than being
        forced through run_skill_review."""
        ...
