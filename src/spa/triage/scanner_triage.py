from __future__ import annotations

from spa.finding import Finding
from spa.redact import safe_content_for
from spa.triage.prompts import build_refute_prompt, label_for
from spa.triage.types import LLMReviewClient


def triage_scanner_finding(client: LLMReviewClient, finding: Finding, content: str) -> Finding:
    """Re-evaluates one SonarQube/Trivy finding for applicability in context
    (DESIGN.md §2.6 / PRD.md FR5) -- e.g. a hit inside a test file using an
    obvious mock credential. A confirmed false positive is suppressed from
    reporting but retained (not dropped) for the audit log."""
    if not content.strip():
        return finding

    system, user = build_refute_prompt(finding, content, label_for(finding))
    try:
        result = client.run_skill_review(system, user, [label_for(finding)])
    except Exception:
        return finding

    if result.findings:
        return finding.model_copy(
            update={"triage": finding.triage.model_copy(update={"verdict": "confirmed"})}
        )
    return finding.model_copy(
        update={
            "triage": finding.triage.model_copy(
                update={
                    "verdict": "false_positive",
                    "rationale": "Not applicable in this context (second-pass triage).",
                }
            ),
            "suppressed": True,
            "suppressed_reason": "triage: not applicable in this context",
        }
    )


def triage_scanner_findings(
    client: LLMReviewClient, findings: list[Finding], content_by_file: dict[str, str]
) -> list[Finding]:
    """Only SonarQube/Trivy findings go through this -- LLM skill findings
    already apply their skill's own false-positive conditions during the
    initial review pass (triage/prompts.py)."""
    result = []
    for f in findings:
        if f.scanner == "llm_skill_review":
            result.append(f)
        else:
            result.append(triage_scanner_finding(client, f, safe_content_for(f, content_by_file)))
    return result
