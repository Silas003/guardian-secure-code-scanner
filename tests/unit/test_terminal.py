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


def _with_triage(finding, **overrides):
    return finding.model_copy(update={"triage": finding.triage.model_copy(update=overrides)})


def test_format_report_groups_findings_under_severity_headings():
    run = ReviewRun(
        findings=[
            _finding(severity="critical", rule_id="a"),
            _finding(severity="high", rule_id="b", skill="auth", file="b.py"),
        ],
        decision=PolicyDecision(passed=False, blocking_findings=["x"]),
    )

    report = format_report(run, Path("."), color=False)

    assert "### 🔴 CRITICAL · 1" in report
    assert "### 🟠 HIGH · 1" in report
    assert report.index("🔴 CRITICAL") < report.index("🟠 HIGH")


def test_format_report_fences_the_suggested_fix_as_a_diff_block():
    fix = "--- a/api/db.py\n+++ b/api/db.py\n@@ -5,1 +5,1 @@\n-old\n+new\n"
    finding = _with_triage(_finding(), suggested_fix=fix)
    run = ReviewRun(
        findings=[finding],
        decision=PolicyDecision(passed=False, blocking_findings=[finding.id]),
    )

    report = format_report(run, Path("."), color=False)

    assert f"```diff\n{fix}```" in report


def test_format_report_fences_the_code_snippet_with_a_language_hint():
    run = ReviewRun(
        findings=[_finding()],
        decision=PolicyDecision(passed=False, blocking_findings=["x"]),
    )

    report = format_report(run, Path("."), color=False)

    assert "```python" in report
    assert "query = '%s' % username" in report


def test_format_report_links_the_cwe_definition_in_markdown():
    run = ReviewRun(
        findings=[_finding(cwe="CWE-89")],
        decision=PolicyDecision(passed=False, blocking_findings=["x"]),
    )

    report = format_report(run, Path("."), color=False)

    assert "[CWE-89](https://cwe.mitre.org/data/definitions/89.html)" in report


def test_format_report_collapses_a_long_suggested_fix():
    fix = "\n".join(f"+line {i}" for i in range(40))
    finding = _with_triage(_finding(), suggested_fix=fix)

    report = format_report(ReviewRun(findings=[finding]), Path("."), color=False)

    assert "<details><summary>🔧 Suggested fix (40 lines)</summary>" in report
    assert "line 39" in report


def test_format_report_indents_code_and_fix_in_a_real_terminal():
    fix = "--- a\n+++ b\n@@\n-old\n+new\n"
    finding = _with_triage(_finding(), suggested_fix=fix)

    report = format_report(ReviewRun(findings=[finding]), Path("."), color=True)

    assert "```" not in report
    assert "    --- a" in report
    assert "    query = '%s' % username" in report


def test_format_report_marks_blocking_findings():
    finding = _finding()
    run = ReviewRun(
        findings=[finding],
        decision=PolicyDecision(passed=False, blocking_findings=[finding.id]),
    )

    report = format_report(run, Path("."), color=False)

    assert "🚫" in report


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


def test_format_report_shows_severity_counts_once_in_the_section_headings():
    run = ReviewRun(
        findings=[
            _finding(severity="critical", rule_id="a"),
            _finding(severity="high", rule_id="b", file="b.py"),
            _finding(severity="high", rule_id="c", file="c.py"),
        ],
        decision=PolicyDecision(passed=False, blocking_findings=["x"]),
    )

    report = format_report(run, Path("."), color=False)

    assert "### 🔴 CRITICAL · 1" in report
    assert "### 🟠 HIGH · 2" in report
    # One counts surface only -- the old duplicate "Findings: ..." line is gone.
    assert "Findings: 1 critical" not in report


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


def test_format_report_puts_the_verdict_before_the_findings():
    run = ReviewRun(
        findings=[_finding()],
        decision=PolicyDecision(passed=False, blocking_findings=["x"]),
    )

    report = format_report(run, Path("."), color=False)

    assert report.index("❌ Blocked") < report.index("### 🔴 CRITICAL")


def test_format_report_links_file_and_line_to_the_blob_when_known():
    run = ReviewRun(findings=[_finding()])

    report = format_report(
        run,
        Path("."),
        color=False,
        platform="github",
        repo_url="https://github.com/org/repo",
        commit_sha="abc123",
    )

    assert "[`api/db.py:5-5`](https://github.com/org/repo/blob/abc123/api/db.py#L5)" in report


def test_format_report_uses_gitlab_blob_paths():
    run = ReviewRun(findings=[_finding()])

    report = format_report(
        run,
        Path("."),
        color=False,
        platform="gitlab",
        repo_url="https://gitlab.com/org/repo",
        commit_sha="abc123",
    )

    assert "https://gitlab.com/org/repo/-/blob/abc123/api/db.py#L5" in report


def test_format_report_omits_links_without_a_repo_url_and_commit():
    run = ReviewRun(findings=[_finding()])

    report = format_report(run, Path("."), color=False)

    assert "[`api/db.py:5-5`](" not in report
    assert "`api/db.py:5-5`" in report


def test_format_report_collapses_a_long_rationale():
    rationale = "\n".join(f"reason {i}" for i in range(12))
    finding = _with_triage(_finding(), rationale=rationale)

    report = format_report(ReviewRun(findings=[finding]), Path("."), color=False)

    assert "<details><summary>Why</summary>" in report
    assert "reason 11" in report


def test_format_report_keeps_a_short_rationale_inline():
    finding = _with_triage(_finding(), rationale="user input reaches the query")

    report = format_report(ReviewRun(findings=[finding]), Path("."), color=False)

    assert "**Why:** user input reaches the query" in report
    assert "<details><summary>Why</summary>" not in report


def test_format_report_caps_the_skipped_list_unless_verbose():
    run = ReviewRun(skipped=[(f"f{i}.py", "too big") for i in range(30)])

    default = format_report(run, Path("."), color=False)
    verbose = format_report(run, Path("."), color=False, verbose=True)

    assert "Skipped (30):" in default
    assert "... and 10 more (use --verbose to show all)" in default
    assert "f29.py" not in default
    assert "f29.py" in verbose
    assert "(use --verbose to show all)" not in verbose


def test_format_report_adds_next_steps_in_markdown():
    blocking = format_report(
        ReviewRun(decision=PolicyDecision(passed=False, blocking_findings=["x"])),
        Path("."),
        color=False,
        rollout_mode="blocking",
    )
    passing = format_report(ReviewRun(), Path("."), color=False)

    assert "**Next steps**" in blocking
    assert "push a commit" in blocking
    assert "**Next steps**" in passing
    assert "No action needed" in passing


def test_format_report_marks_would_block_findings_in_advisory_mode():
    finding = _finding()
    run = ReviewRun(
        findings=[finding],
        decision=PolicyDecision(passed=True, blocking_findings=[finding.id]),
    )

    report = format_report(run, Path("."), color=False, rollout_mode="advisory")

    assert "would block" in report
