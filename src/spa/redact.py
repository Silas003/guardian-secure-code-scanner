from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from spa.finding import Finding


def redact_value(raw: str) -> str:
    """Masks a secret value down to a short, non-reversible placeholder.
    Used anywhere a detected secret's raw text would otherwise flow into a
    `Finding`, an LLM prompt, or a posted comment (PRD.md §13: "any secret
    Trivy finds must be redacted before ever appearing in an LLM prompt or a
    posted comment"). Applied at collection time, before a `Finding` object
    ever exists, so nothing downstream can accidentally see the raw value."""
    if not raw:
        return raw
    if len(raw) <= 8:
        return "***redacted***"
    return f"{raw[:4]}***redacted***{raw[-2:]}"


def safe_content_for(finding: Finding, content_by_file: dict[str, str]) -> str:
    """Returns the file content to use when building any further LLM prompt
    for this finding (evidence generation, refute-pass triage). For a
    Trivy-detected secret, the raw file on disk still contains the real
    secret value -- re-reading it here would defeat the redaction already
    done at collection time (TrivySource), so this returns the finding's own
    already-redacted code_snippet instead of looking the file up again."""
    if finding.rule_id.startswith("trivy-secret:"):
        return finding.code_snippet
    return content_by_file.get(finding.file, "")
