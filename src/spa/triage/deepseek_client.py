from __future__ import annotations

import json
import os

import openai

from spa.triage.types import SkillReviewResult

DEEPSEEK_BASE_URL = "https://api.deepseek.com"
DEFAULT_DEEPSEEK_MODEL = os.environ.get("SPA_DEEPSEEK_MODEL", "deepseek-v4-pro")

# DeepSeek's JSON mode has no schema enforcement (unlike Anthropic's
# output_config.format) — it only guarantees syntactically valid JSON, and
# requires an example of the desired shape in the prompt (api-docs.deepseek.com
# /guides/json_mode). This is appended to every user prompt.
JSON_FORMAT_TEMPLATE = """
Respond with a single JSON object and nothing else — no markdown fences, no
commentary before or after it. It must match exactly this shape:

{{
  "findings": [
    {{
      "file": "path/to/file.py",
      "line_start": 10,
      "line_end": 12,
      "severity": "critical",
      "skill": "one of: {skill_names}",
      "rule_id": "short-rule-id",
      "cwe": "CWE-XXX",
      "message": "one-line summary",
      "rationale": "why this is a vulnerability",
      "code_snippet": "the vulnerable code",
      "suggested_fix": "--- a/f.py\\n+++ b/f.py\\n@@ -9,3 +9,3 @@\\n ctx\\n-old\\n+new\\n ctx",
      "confidence": 0.8
    }}
  ]
}}

"severity" must be exactly one of: critical, high, medium, low.
"skill" must be exactly one of: {skill_names}.
"cwe" must be the matching CWE ID (e.g. "CWE-89"); never leave it blank.
"suggested_fix" must be a valid unified diff that `git apply` can apply directly from the
repository root against the file as currently shown -- not prose advice. Use real
"diff --git a/<path> b/<path>", "---"/"+++", and "@@ -start,count +start,count @@" headers with
the exact file path, include 2-3 lines of unchanged context around each change exactly as they
appear in the content shown, and prefix unchanged/added/removed lines with " "/"+"/"-"
respectively. Only derive it from content actually shown; if you cannot produce a diff that
would cleanly apply, use an empty string.
If there are no findings, respond with {{"findings": []}}.
"""


def _strip_markdown_fence(text: str) -> str:
    stripped = text.strip()
    if stripped.startswith("```"):
        stripped = stripped.split("\n", 1)[-1]
        if stripped.endswith("```"):
            stripped = stripped.rsplit("```", 1)[0]
    return stripped.strip()


class DeepSeekClient:
    """DeepSeek implementation of the LLMReviewClient interface (types.py),
    using DeepSeek's OpenAI-compatible chat completions endpoint."""

    def __init__(self, model: str = DEFAULT_DEEPSEEK_MODEL, api_key: str | None = None):
        key = api_key or os.environ.get("LLM_API_KEY")
        if not key:
            raise RuntimeError("LLM_API_KEY is not set.")
        self.model = model
        self._client = openai.OpenAI(api_key=key, base_url=DEEPSEEK_BASE_URL)

    def run_skill_review(
        self, system_prompt: str, user_prompt: str, skill_names: list[str]
    ) -> SkillReviewResult:
        full_system_prompt = f"{system_prompt}\n\nAlways respond with a single valid JSON object."
        json_instructions = JSON_FORMAT_TEMPLATE.format(skill_names=", ".join(skill_names))
        full_user_prompt = f"{user_prompt}\n{json_instructions}"
        try:
            response = self._client.chat.completions.create(
                model=self.model,
                max_tokens=8000,
                response_format={"type": "json_object"},
                messages=[
                    {"role": "system", "content": full_system_prompt},
                    {"role": "user", "content": full_user_prompt},
                ],
            )
        except openai.AuthenticationError as exc:
            raise RuntimeError("DeepSeek authentication failed. Check LLM_API_KEY.") from exc
        except openai.APIError as exc:
            raise RuntimeError(f"DeepSeek API call failed: {exc}") from exc

        text = response.choices[0].message.content or ""
        text = _strip_markdown_fence(text)
        if not text.strip():
            # DeepSeek replaces unrecognizable JSON with whitespace rather than
            # erroring (documented caveat) — treat as "no findings", not a crash.
            return SkillReviewResult(findings=[], input_tokens=0, output_tokens=0)
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            return SkillReviewResult(findings=[], input_tokens=0, output_tokens=0)

        usage = response.usage
        return SkillReviewResult(
            findings=data.get("findings", []) if isinstance(data, dict) else [],
            input_tokens=getattr(usage, "prompt_tokens", 0) or 0,
            output_tokens=getattr(usage, "completion_tokens", 0) or 0,
        )

    def generate_regression_test(self, system_prompt: str, user_prompt: str) -> str:
        try:
            response = self._client.chat.completions.create(
                model=self.model,
                max_tokens=4000,
                messages=[
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
            )
        except openai.AuthenticationError as exc:
            raise RuntimeError("DeepSeek authentication failed. Check LLM_API_KEY.") from exc
        except openai.APIError as exc:
            raise RuntimeError(f"DeepSeek API call failed: {exc}") from exc
        return _strip_markdown_fence(response.choices[0].message.content or "")
