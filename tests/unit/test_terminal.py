from pathlib import Path

from spa.finding import Finding, PolicyDecision
from spa.orchestrator import ReviewRun
from spa.report.terminal import format_report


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


def test_format_report_colors_pass_and_fail_by_default():
    passing = ReviewRun(decision=PolicyDecision(passed=True))
    failing = ReviewRun(decision=PolicyDecision(passed=False, blocking_findings=["x"]))

    assert "\033[" in format_report(passing, Path("."))
    assert "PASS" in format_report(passing, Path("."))
    assert "\033[" in format_report(failing, Path("."))
    assert "FAIL" in format_report(failing, Path("."))


def test_format_report_color_false_strips_every_ansi_escape():
    run = ReviewRun(
        findings=[_finding()],
        decision=PolicyDecision(passed=False, blocking_findings=["x"]),
    )

    report = format_report(run, Path("."), color=False)

    assert "\033[" not in report
    assert "FAIL" in report
    assert "CRITICAL" in report


def test_format_report_shows_a_severity_count_breakdown():
    run = ReviewRun(
        findings=[
            _finding(severity="critical", rule_id="a"),
            _finding(severity="high", rule_id="b", file="b.py"),
            _finding(severity="high", rule_id="c", file="c.py"),
        ],
        decision=PolicyDecision(passed=False, blocking_findings=["x"]),
    )

    report = format_report(run, Path("."), color=False)

    assert "Findings: 1 critical, 2 high (3 total)" in report


def test_format_report_explains_pass_despite_blocking_findings_outside_blocking_mode():
    run = ReviewRun(
        findings=[_finding()],
        decision=PolicyDecision(passed=True, blocking_findings=["x"] * 9),
    )

    report = format_report(run, Path("."), color=False, rollout_mode="shadow")

    assert "Policy decision: PASS" in report
    assert "would block in `blocking` mode" in report
    assert "currently `shadow`" in report


def test_format_report_keeps_plain_phrasing_in_blocking_mode():
    run = ReviewRun(
        findings=[_finding()],
        decision=PolicyDecision(passed=False, blocking_findings=["x"]),
    )

    report = format_report(run, Path("."), color=False, rollout_mode="blocking")

    assert "Policy decision: FAIL (1 blocking finding(s))" in report
