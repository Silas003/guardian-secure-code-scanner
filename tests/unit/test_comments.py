from spa.finding import Finding, PolicyDecision
from spa.report.comments import (
    build_inline_comment,
    build_summary_comment,
    cwe_link,
    finding_marker,
)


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


def test_inline_comment_embeds_a_hidden_finding_marker():
    finding = _finding()

    body = build_inline_comment(finding)

    assert finding_marker(finding.id) in body


def test_inline_comment_invites_apply_fix_reply_when_a_suggested_fix_exists():
    finding = _finding().model_copy(
        update={"triage": _finding().triage.model_copy(update={"suggested_fix": "use params"})}
    )

    body = build_inline_comment(finding)

    assert "apply fix" in body.lower()


def test_inline_comment_does_not_invite_apply_fix_without_a_suggested_fix():
    finding = _finding()  # default triage has no suggested_fix

    body = build_inline_comment(finding)

    assert "apply fix" not in body.lower()


def test_summary_table_includes_a_cwe_column():
    finding = _finding(cwe="CWE-89")

    body = build_summary_comment([finding], PolicyDecision(passed=True))

    assert "| CWE |" in body
    assert "CWE-89" in body


def test_cwe_link_wraps_a_well_formed_cwe_in_a_mitre_link():
    assert cwe_link("CWE-89") == "[CWE-89](https://cwe.mitre.org/data/definitions/89.html)"


def test_cwe_link_degrades_to_plain_text_without_a_parseable_number():
    assert cwe_link("not a real cwe") == "not a real cwe"
    assert cwe_link(None) == ""
    assert cwe_link("") == ""


def test_inline_comment_links_the_cwe_in_its_footer():
    finding = _finding(cwe="CWE-89")

    body = build_inline_comment(finding)

    assert "[CWE-89](https://cwe.mitre.org/data/definitions/89.html)" in body


def test_summary_comment_says_passed_without_contradiction_in_shadow_mode():
    finding = _finding()
    decision = PolicyDecision(passed=True, blocking_findings=[finding.id])

    body = build_summary_comment([finding], decision, rollout_mode="shadow")

    assert "✅ Passed" in body
    assert "would block this merge" in body
    assert "currently `shadow`" in body
    assert "are blocking this merge" not in body


def test_summary_comment_keeps_plain_blocking_phrasing_in_blocking_mode():
    finding = _finding()
    decision = PolicyDecision(passed=False, blocking_findings=[finding.id])

    body = build_summary_comment([finding], decision, rollout_mode="blocking")

    assert "❌ Blocked" in body
    assert "1 finding(s) are blocking this merge." in body
    assert "would block" not in body


def test_summary_comment_defaults_to_plain_phrasing_without_rollout_mode():
    finding = _finding()
    decision = PolicyDecision(passed=True, blocking_findings=[finding.id])

    body = build_summary_comment([finding], decision)

    assert "1 finding(s) are blocking this merge." in body
