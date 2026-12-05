import json
from datetime import date

from spa.remediation.lifecycle import record_decision, request_exception


def test_record_decision_appends_an_entry(tmp_path):
    log_path = tmp_path / "log.json"

    record_decision(log_path, "abc123", "reject", "alice", None, date(2026, 1, 1))

    entries = json.loads(log_path.read_text())
    assert len(entries) == 1
    assert entries[0] == {
        "finding_id": "abc123",
        "action": "reject",
        "user": "alice",
        "justification": None,
        "date": "2026-01-01",
    }


def test_record_decision_appends_to_existing_log(tmp_path):
    log_path = tmp_path / "log.json"
    record_decision(log_path, "abc123", "reject", "alice", None, date(2026, 1, 1))

    record_decision(log_path, "def456", "ignore", "bob", None, date(2026, 1, 2))

    entries = json.loads(log_path.read_text())
    assert len(entries) == 2
    assert entries[1]["finding_id"] == "def456"


def test_record_decision_recovers_from_corrupt_log(tmp_path):
    log_path = tmp_path / "log.json"
    log_path.write_text("not json")

    record_decision(log_path, "abc123", "reject", "alice", None, date(2026, 1, 1))

    entries = json.loads(log_path.read_text())
    assert len(entries) == 1


def test_request_exception_adds_a_pending_entry(tmp_path):
    pending_path = tmp_path / "pending.json"

    request_exception(pending_path, "abc123", "alice", "tracked in JIRA-1", date(2026, 1, 1))

    pending = json.loads(pending_path.read_text())
    assert pending["abc123"] == {
        "requested_by": "alice",
        "justification": "tracked in JIRA-1",
        "requested_date": "2026-01-01",
    }


def test_request_exception_preserves_other_pending_entries(tmp_path):
    pending_path = tmp_path / "pending.json"
    request_exception(pending_path, "abc123", "alice", "j1", date(2026, 1, 1))

    request_exception(pending_path, "def456", "bob", "j2", date(2026, 1, 2))

    pending = json.loads(pending_path.read_text())
    assert set(pending) == {"abc123", "def456"}
