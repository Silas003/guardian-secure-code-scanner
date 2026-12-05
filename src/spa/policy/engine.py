from __future__ import annotations

from datetime import date

from spa.config import SpaConfig
from spa.finding import ExceptionInfo, Finding, PolicyDecision
from spa.policy.exceptions import is_active

SEVERITY_ORDER = {"critical": 3, "high": 2, "medium": 1, "low": 0}


def evaluate(
    findings: list[Finding],
    config: SpaConfig,
    exceptions: dict[str, ExceptionInfo],
    today: date,
) -> PolicyDecision:
    """Pure, deterministic function (DESIGN.md §2.7): identical findings +
    identical config + identical exceptions + identical date always produce
    an identical PolicyDecision. This is the component with actual merge
    authority -- the LLM only ever produces findings for it to evaluate, it
    never decides pass/fail itself.

    `blocking_findings` always reflects the real blocking set regardless of
    rollout mode (so shadow-mode audit artifacts record the would-be
    decision, DESIGN.md §6); only `passed` (the CI exit code) is forced true
    outside `mode: blocking` (PRD.md §11)."""
    floor = SEVERITY_ORDER.get(config.fail_on, SEVERITY_ORDER["high"])
    blocking_ids = []
    for f in findings:
        if f.suppressed or not f.blocking_eligible:
            continue
        if SEVERITY_ORDER.get(f.severity, 0) < floor:
            continue
        if is_active(exceptions.get(f.id), today):
            continue
        blocking_ids.append(f.id)

    passed = not blocking_ids or config.rollout_mode != "blocking"
    return PolicyDecision(passed=passed, blocking_findings=blocking_ids)
