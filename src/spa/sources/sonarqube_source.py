from __future__ import annotations

import json
from pathlib import Path

from spa.context import ReviewContext
from spa.repo_scan import read_line
from spa.sources.base import RawFinding


class SonarQubeSource:
    """Consumes a recorded SonarQube issues-search response -- this phase
    reads an export produced by a scan that already ran earlier in the
    pipeline; it does not call a live SonarQube instance
    (IMPLEMENTATION_PLAN.md Phase 1)."""

    name = "sonarqube"

    def __init__(self, report_path: Path):
        self.report_path = Path(report_path)

    def collect(self, context: ReviewContext) -> list[RawFinding]:
        data = json.loads(self.report_path.read_text())
        changed = set(context.changed_files) if context.run_mode == "diff" else None
        repo_root = Path(context.repo_root)

        selected: list[RawFinding] = []
        for issue in data.get("issues", []):
            component = str(issue.get("component", ""))
            file_path = component.split(":", 1)[1] if ":" in component else component
            if changed is not None and file_path not in changed:
                continue
            text_range = issue.get("textRange") or {}
            line = int(issue.get("line") or text_range.get("startLine") or 1)
            snippet = read_line(repo_root / file_path, line)
            selected.append({**issue, "_snippet": snippet})
        return selected
