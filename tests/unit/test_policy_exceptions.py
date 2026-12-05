import json
from datetime import date

from spa.finding import ExceptionInfo
from spa.policy.exceptions import is_active, load_exceptions


def test_missing_file_returns_empty_dict(tmp_path):
    assert load_exceptions(tmp_path / "missing.json") == {}


def test_corrupt_file_returns_empty_dict(tmp_path):
    path = tmp_path / "exceptions.json"
    path.write_text("not json {")
    assert load_exceptions(path) == {}


def test_non_mapping_top_level_returns_empty_dict(tmp_path):
    path = tmp_path / "exceptions.json"
    path.write_text(json.dumps(["a", "b"]))
    assert load_exceptions(path) == {}


def test_loads_valid_exceptions_keyed_by_fingerprint(tmp_path):
    path = tmp_path / "exceptions.json"
    path.write_text(
        json.dumps(
            {
                "abc123": {
                    "approved_by": "security-team",
                    "justification": "tracked in JIRA-1",
                    "expires": "2026-12-31",
                }
            }
        )
    )

    exceptions = load_exceptions(path)

    assert set(exceptions) == {"abc123"}
    assert exceptions["abc123"].approved_by == "security-team"
    assert exceptions["abc123"].expires == date(2026, 12, 31)


def test_malformed_entry_is_skipped_not_fatal(tmp_path):
    path = tmp_path / "exceptions.json"
    path.write_text(
        json.dumps(
            {
                "bad": {"approved_by": "x"},  # missing required fields
                "good": {
                    "approved_by": "security-team",
                    "justification": "ok",
                    "expires": "2026-12-31",
                },
            }
        )
    )

    exceptions = load_exceptions(path)

    assert set(exceptions) == {"good"}


def test_is_active_true_when_not_expired():
    exc = ExceptionInfo(approved_by="a", justification="j", expires=date(2026, 6, 1))
    assert is_active(exc, today=date(2026, 1, 1)) is True


def test_is_active_false_when_expired():
    exc = ExceptionInfo(approved_by="a", justification="j", expires=date(2026, 1, 1))
    assert is_active(exc, today=date(2026, 6, 1)) is False


def test_is_active_false_on_expiry_boundary_day_after():
    exc = ExceptionInfo(approved_by="a", justification="j", expires=date(2026, 1, 1))
    assert is_active(exc, today=date(2026, 1, 2)) is False


def test_is_active_true_on_expiry_day_itself():
    exc = ExceptionInfo(approved_by="a", justification="j", expires=date(2026, 1, 1))
    assert is_active(exc, today=date(2026, 1, 1)) is True


def test_is_active_false_for_none():
    assert is_active(None, today=date(2026, 1, 1)) is False
