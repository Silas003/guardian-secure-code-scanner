from __future__ import annotations

import json
import os

import anthropic

from spa.triage.types import SkillReviewResult

DEFAULT_MODEL = os.environ.get("SPA_LLM_MODEL", "claude-opus-4-8")


def build_findings_schema(skill_names: list[str]) -> dict:
    """The "skill" enum is constrained to the skills actually in scope for a
    given call, so a multi-skill-per-call request (DESIGN.md efficiency note)
    can't have the model attribute a finding to a skill that wasn't reviewed."""
    return {
        "type": "object",
        "properties": {
            "findings": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "file": {"type": "string"},
                        "line_start": {"type": "integer"},
                        "line_end": {"type": "integer"},
                        "severity": {
                            "type": "string",
                            "enum": ["critical", "high", "medium", "low"],
                        },
                        "skill": {"type": "string", "enum": skill_names},
                        "rule_id": {"type": "string"},
                        "cwe": {"type": "string"},
                        "message": {"type": "string"},
                        "rationale": {"type": "string"},
                        "code_snippet": {"type": "string"},
                        "suggested_fix": {
                            "type": "string",
                            "description": (
                                "A valid unified diff (git apply format), not prose advice -- "
                                "real 'diff --git a/<path> b/<path>', '---'/'+++', and "
                                "'@@ -start,count +start,count @@' headers using the exact file "
                                "path, with 2-3 lines of unchanged context around each change "
                                "exactly as shown in the content, lines prefixed ' '/'+'/'-'. "
                                "Only derive it from content actually shown; if you can't "
                                "produce a diff that would cleanly apply, use an empty string."
                            ),
                        },
                        "confidence": {"type": "number"},
                    },
                    "required": [
                        "file",
                        "line_start",
                        "line_end",
                        "severity",
                        "skill",
                        "rule_id",
                        "cwe",
                        "message",
                        "rationale",
                        "code_snippet",
                        "suggested_fix",
                        "confidence",
                    ],
                    "additionalProperties": False,
                },
            }
        },
        "required": ["findings"],
        "additionalProperties": False,
    }


class AnthropicClient:
    """Thin wrapper around the Anthropic Messages API for skill-based review
    (DESIGN.md §2.4/§2.3). Treats all repo content as untrusted data (§8)."""

    def __init__(self, model: str = DEFAULT_MODEL):
        self.model = model
        self._client = anthropic.Anthropic()

    def run_skill_review(
        self, system_prompt: str, user_prompt: str, skill_names: list[str]
    ) -> SkillReviewResult:
        try:
            response = self._client.messages.create(
                model=self.model,
                max_tokens=8000,
                thinking={"type": "adaptive"},
                output_config={
                    "effort": "high",
                    "format": {
                        "type": "json_schema",
                        "schema": build_findings_schema(skill_names),
                    },
                },
                system=system_prompt,
                messages=[{"role": "user", "content": user_prompt}],
            )
        except anthropic.AuthenticationError as exc:
            raise RuntimeError(
                "Anthropic authentication failed. Set ANTHROPIC_API_KEY, or run `ant auth login`."
            ) from exc
        except TypeError as exc:
            if "resolve authentication method" in str(exc):
                raise RuntimeError(
                    "No Anthropic credentials found. Set ANTHROPIC_API_KEY, or `ant auth login`."
                ) from exc
            raise
        if response.stop_reason == "refusal":
            return SkillReviewResult(findings=[], input_tokens=0, output_tokens=0)
        text = next(b.text for b in response.content if b.type == "text")
        data = json.loads(text)
        return SkillReviewResult(
            findings=data.get("findings", []),
            input_tokens=response.usage.input_tokens,
            output_tokens=response.usage.output_tokens,
        )

    def generate_regression_test(self, system_prompt: str, user_prompt: str) -> str:
        try:
            response = self._client.messages.create(
                model=self.model,
                max_tokens=4000,
                system=system_prompt,
                messages=[{"role": "user", "content": user_prompt}],
            )
        except anthropic.AuthenticationError as exc:
            raise RuntimeError(
                "Anthropic authentication failed. Set ANTHROPIC_API_KEY, or run `ant auth login`."
            ) from exc
        if response.stop_reason == "refusal":
            return ""
        return next((b.text for b in response.content if b.type == "text"), "")
