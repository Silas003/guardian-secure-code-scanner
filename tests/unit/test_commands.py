import json

from spa.finding import Finding
from spa.remediation.commands import (
    command_from_github_event,
    command_from_github_review_comment_event,
    command_from_gitlab_event,
    is_apply_fix_reply,
    parse_command,
)
from spa.report.comments import decode_patch_marker, finding_marker


def _finding_with_fix(finding_id="abc123", diff_text="--- a\n+++ b\n"):
    finding = Finding.create(
        scanner="llm_skill_review",
        skill="injection",
        rule_id="r",
        severity="critical",
        file="api/db.py",
        line_start=5,
        line_end=5,
        message="m",
        code_snippet="c",
        run_mode="diff",
    ).model_copy(update={"id": finding_id})
    return finding.model_copy(
        update={"triage": finding.triage.model_copy(update={"suggested_fix": diff_text})}
    )


def test_parse_accept_command():
    cmd = parse_command("/spa accept abc123")
    assert cmd.action == "accept"
    assert cmd.finding_id == "abc123"
    assert cmd.justification is None


def test_parse_is_case_insensitive():
    cmd = parse_command("/SPA Accept abc123")
    assert cmd.action == "accept"


def test_parse_reject_and_ignore():
    assert parse_command("/spa reject abc123").action == "reject"
    assert parse_command("/spa ignore abc123").action == "ignore"


def test_parse_exception_requires_justification():
    assert parse_command("/spa exception abc123") is None
    cmd = parse_command("/spa exception abc123 tracked in JIRA-42, approved by security")
    assert cmd.action == "exception"
    assert cmd.finding_id == "abc123"
    assert cmd.justification == "tracked in JIRA-42, approved by security"


def test_parse_ignores_surrounding_prose():
    cmd = parse_command("Thanks for flagging this!\n/spa accept abc123\nI'll take a look.")
    assert cmd.action == "accept"
    assert cmd.finding_id == "abc123"


def test_parse_returns_none_for_no_command():
    assert parse_command("just a normal comment, no command here") is None
    assert parse_command("") is None
    assert parse_command(None) is None


def test_parse_does_not_treat_embedded_command_like_text_as_a_command():
    # Only a line that actually starts with /spa counts -- not the word
    # "/spa" appearing mid-sentence as quoted/discussed text.
    assert parse_command("someone wrote '/spa accept X' in the docs") is None


def test_command_from_github_event_parses_the_real_webhook(tmp_path, monkeypatch):
    event = tmp_path / "event.json"
    event.write_text(
        json.dumps(
            {
                "action": "created",
                "issue": {"number": 42},
                "comment": {"body": "/spa accept abc123", "user": {"login": "alice"}},
            }
        )
    )
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(event))

    result = command_from_github_event()

    assert result.command.action == "accept"
    assert result.command.finding_id == "abc123"
    assert result.user == "alice"
    assert result.pr_number == 42


def test_command_from_github_event_empty_without_event_path(monkeypatch):
    monkeypatch.delenv("GITHUB_EVENT_PATH", raising=False)
    result = command_from_github_event()
    assert result.command is None
    assert result.user is None
    assert result.pr_number is None


def test_command_from_gitlab_event_is_always_empty():
    result = command_from_gitlab_event()
    assert result.command is None
    assert result.user is None
    assert result.pr_number is None


# -- "apply fix" inline-comment-reply trigger --


def test_is_apply_fix_reply_matches_flexible_phrasing():
    assert is_apply_fix_reply("apply fix")
    assert is_apply_fix_reply("Apply Fix please")
    assert is_apply_fix_reply("sure, go ahead and apply   fix")
    assert not is_apply_fix_reply("I will fix this myself")
    assert not is_apply_fix_reply("")
    assert not is_apply_fix_reply(None)


def test_decode_patch_marker_reads_the_hidden_marker():
    body = f"🔴 **CRITICAL** — SQL injection\n\n{finding_marker(_finding_with_fix(), 'sha1')}"
    assert decode_patch_marker(body)["id"] == "abc123"
    assert decode_patch_marker("no marker here") is None


def test_review_comment_event_resolves_finding_id_embedded_directly(tmp_path, monkeypatch):
    # Not realistic for GitHub's actual payload shape (the reply is a
    # separate comment from the parent it marks), but exercises the
    # marker-in-this-comment branch independent of the API-fetch fallback.
    marker = finding_marker(_finding_with_fix(), "sha1")
    event = tmp_path / "event.json"
    event.write_text(
        json.dumps(
            {
                "pull_request": {"number": 9},
                "comment": {
                    "body": f"apply fix\n{marker}",
                    "user": {"login": "bob"},
                    "in_reply_to_id": None,
                },
            }
        )
    )
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(event))

    result = command_from_github_review_comment_event()

    assert result.command.action == "accept"
    assert result.command.finding_id == "abc123"
    assert result.user == "bob"
    assert result.pr_number == 9
    assert result.patch.target_sha == "sha1"
    assert result.patch.diff_text == "--- a\n+++ b\n"


def test_review_comment_event_fetches_the_parent_comment_for_the_finding_id(tmp_path, monkeypatch):
    event = tmp_path / "event.json"
    event.write_text(
        json.dumps(
            {
                "pull_request": {"number": 9},
                "comment": {
                    "body": "apply fix",
                    "user": {"login": "bob"},
                    "in_reply_to_id": 555,
                },
            }
        )
    )
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(event))

    def fetch(comment_id):
        assert comment_id == 555
        marker = finding_marker(_finding_with_fix(), "sha1")
        return f"🔴 **CRITICAL** — SQL injection\n\n{marker}"

    result = command_from_github_review_comment_event(fetch_parent_body=fetch)

    assert result.command.action == "accept"
    assert result.command.finding_id == "abc123"
    assert result.patch.target_sha == "sha1"


def test_review_comment_event_ignores_a_reply_that_is_not_apply_fix(tmp_path, monkeypatch):
    event = tmp_path / "event.json"
    event.write_text(
        json.dumps(
            {
                "pull_request": {"number": 9},
                "comment": {
                    "body": "thanks, will look into it",
                    "user": {"login": "bob"},
                    "in_reply_to_id": 555,
                },
            }
        )
    )
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(event))

    result = command_from_github_review_comment_event(fetch_parent_body=lambda cid: "unreachable")

    assert result.command is None


def test_review_comment_event_no_command_without_a_resolvable_finding_id(tmp_path, monkeypatch):
    event = tmp_path / "event.json"
    event.write_text(
        json.dumps(
            {
                "pull_request": {"number": 9},
                "comment": {
                    "body": "apply fix",
                    "user": {"login": "bob"},
                    "in_reply_to_id": 555,
                },
            }
        )
    )
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(event))

    result = command_from_github_review_comment_event(fetch_parent_body=lambda cid: "no marker")

    assert result.command is None
    assert result.user == "bob"
