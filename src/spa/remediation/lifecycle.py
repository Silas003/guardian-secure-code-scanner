from __future__ import annotations

import json
from datetime import date
from pathlib import Path

DEFAULT_LIFECYCLE_LOG_FILENAME = ".spa-lifecycle.json"
DEFAULT_PENDING_EXCEPTIONS_FILENAME = ".spa-pending-exceptions.json"


def record_decision(
    log_path: Path,
    finding_id: str,
    action: str,
    user: str,
    justification: str | None,
    today: date,
) -> None:
    """Appends a Reject/Ignore/Request-exception decision to the audit log
    (PRD.md FR11/FR4 auditability). Unlike Accept, these don't need write
    credentials -- there's nothing to commit, only a record to keep."""
    entries: list = []
    if log_path.exists():
        try:
            loaded = json.loads(log_path.read_text())
            entries = loaded if isinstance(loaded, list) else []
        except json.JSONDecodeError:
            entries = []
    entries.append(
        {
            "finding_id": finding_id,
            "action": action,
            "user": user,
            "justification": justification,
            "date": today.isoformat(),
        }
    )
    log_path.write_text(json.dumps(entries, indent=2))


def request_exception(
    pending_path: Path, finding_id: str, user: str, justification: str, today: date
) -> None:
    """Appends a *pending* exception request for a designated security
    approver to review and promote into the real exceptions file (PRD.md
    §5 user story 3) -- this never grants the exception itself."""
    pending: dict = {}
    if pending_path.exists():
        try:
            loaded = json.loads(pending_path.read_text())
            pending = loaded if isinstance(loaded, dict) else {}
        except json.JSONDecodeError:
            pending = {}
    pending[finding_id] = {
        "requested_by": user,
        "justification": justification,
        "requested_date": today.isoformat(),
    }
    pending_path.write_text(json.dumps(pending, indent=2))
