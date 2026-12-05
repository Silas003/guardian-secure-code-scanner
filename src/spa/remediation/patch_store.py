from __future__ import annotations

import json
from pathlib import Path

from spa.adapters.base import Patch
from spa.finding import Finding

DEFAULT_PATCH_STORE_FILENAME = ".spa-patches.json"


def save_pending_patches(findings: list[Finding], head_sha: str, path: Path) -> None:
    """Persists each confirmed, unsuppressed finding's `suggested_fix` as a
    SHA-bound pending patch so the separate Remediation job can look it up
    by finding id when a developer later clicks Accept (DESIGN.md §2.9) --
    the Review job never commits anything itself, it only leaves this
    record behind."""
    pending = {}
    for f in findings:
        if f.suppressed or not f.triage.suggested_fix:
            continue
        pending[f.id] = {
            "file": f.file,
            "target_sha": head_sha,
            "diff_text": f.triage.suggested_fix,
        }
    path.write_text(json.dumps(pending, indent=2))


def load_patch(finding_id: str, path: Path) -> Patch | None:
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text())
    except json.JSONDecodeError:
        return None
    if not isinstance(data, dict):
        return None
    entry = data.get(finding_id)
    if not isinstance(entry, dict):
        return None
    try:
        return Patch(
            finding_id=finding_id,
            target_sha=entry["target_sha"],
            diff_text=entry["diff_text"],
        )
    except KeyError:
        return None
