from datetime import date

from spa.config import SpaConfig
from spa.finding import ExceptionInfo, Finding
from spa.policy.engine import evaluate


def _finding(**overrides):
    kwargs = dict(
        scanner="llm_skill_review",
        skill="injection",
        rule_id="injection.sqli",
        severity="critical",
        file="api/db.py",
        line_start=5,
        line_end=5,
        message="SQL injection",
        code_snippet="query = '%s' % username",
        run_mode="diff",
    )
    kwargs.update(overrides)
    return Finding.create(**kwargs)


TODAY = date(2026, 1, 1)


def test_identical_inputs_always_produce_an_identical_decision():
    findings = [_finding(), _finding(severity="low", rule_id="other")]
    config = SpaConfig(rollout_mode="blocking", fail_on="high")

    decision_a = evaluate(findings, config, {}, TODAY)
    decision_b = evaluate(findings, config, {}, TODAY)

    assert decision_a == decision_b


def test_shadow_mode_never_fails_regardless_of_findings():
    findings = [_finding(severity="critical")]
    config = SpaConfig(rollout_mode="shadow", fail_on="low")

    decision = evaluate(findings, config, {}, TODAY)

    assert decision.passed is True
    # the would-be blocking set is still recorded, for the shadow-mode audit artifact
    assert decision.blocking_findings == [findings[0].id]


def test_advisory_mode_never_fails_regardless_of_findings():
    findings = [_finding(severity="critical")]
    config = SpaConfig(rollout_mode="advisory", fail_on="low")

    decision = evaluate(findings, config, {}, TODAY)

    assert decision.passed is True
    assert decision.blocking_findings == [findings[0].id]


def test_blocking_mode_fails_on_unresolved_critical_finding():
    findings = [_finding(severity="critical")]
    config = SpaConfig(rollout_mode="blocking", fail_on="high")

    decision = evaluate(findings, config, {}, TODAY)

    assert decision.passed is False
    assert decision.blocking_findings == [findings[0].id]


def test_blocking_mode_passes_when_nothing_clears_the_floor():
    findings = [_finding(severity="low")]
    config = SpaConfig(rollout_mode="blocking", fail_on="high")

    decision = evaluate(findings, config, {}, TODAY)

    assert decision.passed is True
    assert decision.blocking_findings == []


def test_approved_unexpired_exception_suppresses_blocking_for_that_fingerprint_only():
    # Fingerprint is skill + file + snippet (finding.py), not rule_id -- vary
    # the file so the two findings actually get distinct fingerprints.
    blocked = _finding(severity="critical", file="api/db.py")
    still_blocking = _finding(severity="critical", file="api/other.py")
    config = SpaConfig(rollout_mode="blocking", fail_on="high")
    exceptions = {
        blocked.id: ExceptionInfo(
            approved_by="security-team", justification="tracked", expires=date(2026, 12, 31)
        )
    }

    decision = evaluate([blocked, still_blocking], config, exceptions, TODAY)

    assert decision.passed is False
    assert decision.blocking_findings == [still_blocking.id]


def test_expired_exception_does_not_suppress_blocking():
    finding = _finding(severity="critical")
    config = SpaConfig(rollout_mode="blocking", fail_on="high")
    exceptions = {
        finding.id: ExceptionInfo(
            approved_by="security-team", justification="tracked", expires=date(2025, 1, 1)
        )
    }

    decision = evaluate([finding], config, exceptions, TODAY)

    assert decision.passed is False
    assert decision.blocking_findings == [finding.id]


def test_suppressed_finding_never_blocks():
    finding = _finding(severity="critical").model_copy(update={"suppressed": True})
    config = SpaConfig(rollout_mode="blocking", fail_on="high")

    decision = evaluate([finding], config, {}, TODAY)

    assert decision.passed is True


def test_non_blocking_eligible_finding_never_blocks():
    finding = _finding(severity="critical").model_copy(update={"blocking_eligible": False})
    config = SpaConfig(rollout_mode="blocking", fail_on="high")

    decision = evaluate([finding], config, {}, TODAY)

    assert decision.passed is True


# -- block_thresholds (count-based gate; opt-in alternative to fail_on) --

THRESHOLDS = {"critical": 1, "high": 1, "medium": 3, "low": 8}


def test_block_thresholds_blocks_on_a_single_critical():
    findings = [_finding(severity="critical", file="api/a.py")]
    config = SpaConfig(rollout_mode="blocking", block_thresholds=THRESHOLDS)

    decision = evaluate(findings, config, {}, TODAY)

    assert decision.passed is False
    assert decision.blocking_findings == [findings[0].id]


def test_block_thresholds_blocks_on_a_single_high():
    findings = [_finding(severity="high", file="api/a.py")]
    config = SpaConfig(rollout_mode="blocking", block_thresholds=THRESHOLDS)

    decision = evaluate(findings, config, {}, TODAY)

    assert decision.passed is False


def test_block_thresholds_does_not_block_below_the_medium_count():
    findings = [
        _finding(severity="medium", file=f"api/{i}.py", rule_id=f"r{i}") for i in range(2)
    ]
    config = SpaConfig(rollout_mode="blocking", block_thresholds=THRESHOLDS)

    decision = evaluate(findings, config, {}, TODAY)

    assert decision.passed is True
    assert decision.blocking_findings == []


def test_block_thresholds_blocks_once_medium_count_reaches_three():
    findings = [
        _finding(severity="medium", file=f"api/{i}.py", rule_id=f"r{i}") for i in range(3)
    ]
    config = SpaConfig(rollout_mode="blocking", block_thresholds=THRESHOLDS)

    decision = evaluate(findings, config, {}, TODAY)

    assert decision.passed is False
    assert sorted(decision.blocking_findings) == sorted(f.id for f in findings)


def test_block_thresholds_does_not_block_below_the_low_count():
    findings = [
        _finding(severity="low", file=f"api/{i}.py", rule_id=f"r{i}") for i in range(7)
    ]
    config = SpaConfig(rollout_mode="blocking", block_thresholds=THRESHOLDS)

    decision = evaluate(findings, config, {}, TODAY)

    assert decision.passed is True


def test_block_thresholds_blocks_once_low_count_reaches_eight():
    findings = [
        _finding(severity="low", file=f"api/{i}.py", rule_id=f"r{i}") for i in range(8)
    ]
    config = SpaConfig(rollout_mode="blocking", block_thresholds=THRESHOLDS)

    decision = evaluate(findings, config, {}, TODAY)

    assert decision.passed is False


def test_block_thresholds_ignores_suppressed_and_excepted_findings_in_the_count():
    findings = [
        _finding(severity="medium", file=f"api/{i}.py", rule_id=f"r{i}") for i in range(3)
    ]
    findings[0] = findings[0].model_copy(update={"suppressed": True})
    config = SpaConfig(rollout_mode="blocking", block_thresholds=THRESHOLDS)

    decision = evaluate(findings, config, {}, TODAY)

    assert decision.passed is True


def test_block_thresholds_takes_priority_over_fail_on_when_both_are_set():
    # A high finding would clear a `fail_on: high` floor, but block_thresholds
    # is what actually governs the gate once it's configured.
    findings = [_finding(severity="high", file="api/a.py")]
    config = SpaConfig(rollout_mode="blocking", fail_on="critical", block_thresholds=THRESHOLDS)

    decision = evaluate(findings, config, {}, TODAY)

    assert decision.passed is False


def test_unset_block_thresholds_falls_back_to_fail_on_floor():
    findings = [
        _finding(severity="medium", file=f"api/{i}.py", rule_id=f"r{i}") for i in range(3)
    ]
    config = SpaConfig(rollout_mode="blocking", fail_on="high", block_thresholds=None)

    decision = evaluate(findings, config, {}, TODAY)

    assert decision.passed is True
    assert decision.blocking_findings == []
