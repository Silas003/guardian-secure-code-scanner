from __future__ import annotations

from spa.finding import Finding
from spa.redact import safe_content_for
from spa.triage.prompts import (
    NO_EVIDENCE_MARKER,
    build_evidence_test_prompt,
    build_refute_prompt,
    label_for,
)
from spa.triage.types import LLMReviewClient


def _try_generate_test(client: LLMReviewClient, finding: Finding, content: str) -> str | None:
    system, user = build_evidence_test_prompt(finding, content)
    try:
        text = client.generate_regression_test(system, user)
    except Exception:
        return None
    text = text.strip()
    if not text or text == NO_EVIDENCE_MARKER:
        return None
    return text


def _try_refute(client: LLMReviewClient, finding: Finding, content: str) -> bool | None:
    """True = confirmed (not refuted); False = refuted as a false positive;
    None = the pass itself couldn't be run, which is NOT a verdict -- it's
    treated the same as "no evidence produced"."""
    system, user = build_refute_prompt(finding, content, label_for(finding))
    try:
        result = client.run_skill_review(system, user, [label_for(finding)])
    except Exception:
        return None
    return bool(result.findings)


def ensure_evidence(
    client: LLMReviewClient,
    finding: Finding,
    content_by_file: dict[str, str],
    require_evidence: bool,
) -> Finding:
    """DESIGN.md §2.6: when require_evidence is on, a confirmed finding
    either gets reproducible evidence (a generated regression test) or
    survives a second, independent refute-pass; failing to produce either
    downgrades it to non-blocking without dropping it from the report."""
    if not require_evidence or finding.triage.verdict != "confirmed":
        return finding

    content = safe_content_for(finding, content_by_file)
    if not content.strip():
        return finding.model_copy(update={"blocking_eligible": False})

    test_code = _try_generate_test(client, finding, content)
    if test_code is not None:
        return finding.model_copy(
            update={"triage": finding.triage.model_copy(update={"evidence": test_code})}
        )

    confirmed = _try_refute(client, finding, content)
    if confirmed is True:
        return finding.model_copy(
            update={
                "triage": finding.triage.model_copy(
                    update={"evidence": "Confirmed by an independent second-pass review."}
                )
            }
        )
    if confirmed is False:
        return finding.model_copy(
            update={
                "triage": finding.triage.model_copy(
                    update={
                        "verdict": "false_positive",
                        "rationale": "Refuted by an independent second-pass review.",
                    }
                ),
                "suppressed": True,
                "suppressed_reason": "require_evidence: refuted by second-pass review",
            }
        )
    return finding.model_copy(update={"blocking_eligible": False})


def ensure_evidence_for_findings(
    client: LLMReviewClient,
    findings: list[Finding],
    content_by_file: dict[str, str],
    require_evidence: bool,
) -> list[Finding]:
    return [ensure_evidence(client, f, content_by_file, require_evidence) for f in findings]
