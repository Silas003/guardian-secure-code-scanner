from spa.finding import Finding
from spa.report.comments import build_inline_comment, finding_marker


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
