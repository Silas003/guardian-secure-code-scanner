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
    outside `mode: blocking` (PRD.md §11).

    `config.block_thresholds` (opt-in) switches the gate from "any single
    finding clears a severity floor" to "any severity's eligible-finding
    count meets/exceeds a configured threshold" -- e.g. 3 mediums should
    block even though no individual medium would clear a `high` floor."""
    eligible = [
        f
        for f in findings
        if not f.suppressed and f.blocking_eligible and not is_active(exceptions.get(f.id), today)
    ]

    if config.block_thresholds:
        counts: dict[str, int] = {}
        for f in eligible:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        breached = any(
            counts.get(severity, 0) >= threshold
            for severity, threshold in config.block_thresholds.items()
        )
        blocking_ids = [f.id for f in eligible] if breached else []
    else:
        floor = SEVERITY_ORDER.get(config.fail_on, SEVERITY_ORDER["high"])
        blocking_ids = [f.id for f in eligible if SEVERITY_ORDER.get(f.severity, 0) >= floor]

    passed = not blocking_ids or config.rollout_mode != "blocking"
    return PolicyDecision(passed=passed, blocking_findings=blocking_ids)
