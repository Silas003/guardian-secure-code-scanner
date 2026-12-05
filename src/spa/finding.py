from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from datetime import date
from typing import Literal

from pydantic import BaseModel, ConfigDict

Scanner = Literal["sonarqube", "trivy", "llm_skill_review"]
Severity = Literal["critical", "high", "medium", "low"]
RunMode = Literal["diff", "full"]
Verdict = Literal["confirmed", "likely", "unlikely", "false_positive", "not_run"]


def normalize_snippet(snippet: str) -> str:
    """Collapse whitespace so unrelated reformatting doesn't change the fingerprint."""
    lines = [line.strip() for line in snippet.strip().splitlines()]
    return "\n".join(re.sub(r"\s+", " ", line) for line in lines if line)


def compute_fingerprint(rule_or_skill_id: str, file: str, code_snippet: str) -> str:
    """Stable fingerprint, deliberately excluding line number (DESIGN.md §2.5)."""
    normalized = normalize_snippet(code_snippet)
    payload = f"{rule_or_skill_id}:{file}:{normalized}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class TriageResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    verdict: Verdict = "not_run"
    confidence: float = 0.0
    rationale: str = ""
    evidence: str | None = None
    suggested_fix: str | None = None
    severity_override: Severity | None = None


class ExceptionInfo(BaseModel):
    model_config = ConfigDict(extra="forbid")

    approved_by: str
    justification: str
    expires: date


class Finding(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    scanner: Scanner
    skill: str | None = None
    rule_id: str
    cwe: str | None = None
    severity: Severity
    file: str
    line_start: int
    line_end: int
    message: str
    code_snippet: str
    run_mode: RunMode
    triage: TriageResult = TriageResult()
    suppressed: bool = False
    suppressed_reason: str | None = None
    exception: ExceptionInfo | None = None
    blocking_eligible: bool = True

    @classmethod
    def create(cls, **data: object) -> Finding:
        """Build a Finding, computing its fingerprint id from rule/skill + file + snippet."""
        rule_or_skill = data.get("skill") or data["rule_id"]
        fingerprint = compute_fingerprint(
            rule_or_skill_id=str(rule_or_skill),
            file=str(data["file"]),
            code_snippet=str(data["code_snippet"]),
        )
        return cls(id=fingerprint, **data)  # type: ignore[arg-type]


@dataclass(frozen=True)
class PolicyDecision:
    passed: bool
    blocking_findings: list[str] = field(default_factory=list)
