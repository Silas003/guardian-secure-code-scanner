import json

from spa.remediation.commands import (
    command_from_github_event,
    command_from_gitlab_event,
    parse_command,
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
