from __future__ import annotations

import json
from datetime import date
from pathlib import Path

from spa.finding import ExceptionInfo


def load_exceptions(path: Path) -> dict[str, ExceptionInfo]:
    """Loads the exception list: {fingerprint: {approved_by, justification,
    expires}} (DESIGN.md §2.7). A missing or corrupt file means no
    exceptions, not an error -- the exception list is an opt-in allowlist,
    never required for the engine to run."""
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text())
    except json.JSONDecodeError:
        return {}
    if not isinstance(data, dict):
        return {}
    exceptions: dict[str, ExceptionInfo] = {}
    for fingerprint, entry in data.items():
        if not isinstance(entry, dict):
            continue
        try:
            exceptions[fingerprint] = ExceptionInfo(**entry)
        except Exception:
            continue
    return exceptions


def is_active(exception: ExceptionInfo | None, today: date) -> bool:
    """An exception only suppresses blocking while it hasn't expired -- an
    expired entry is treated the same as no exception at all, not an error,
    so a lapsed exception fails safe back to blocking."""
    return exception is not None and exception.expires >= today
