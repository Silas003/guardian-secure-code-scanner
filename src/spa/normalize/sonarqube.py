from __future__ import annotations

from spa.finding import Finding

SEVERITY_MAP = {
    "BLOCKER": "critical",
    "CRITICAL": "critical",
    "MAJOR": "high",
    "MINOR": "medium",
    "INFO": "low",
}


def normalize_issue(issue: dict, run_mode: str) -> Finding:
    """Maps one SonarQube issues-search API issue onto the common Finding
    schema. `component` is "<projectKey>:<path>" -- only the path survives.
    `_snippet` is injected by SonarQubeSource, not part of Sonar's own output."""
    component = str(issue.get("component", ""))
    file_path = component.split(":", 1)[1] if ":" in component else component
    severity = SEVERITY_MAP.get(str(issue.get("severity", "")).upper(), "medium")
    text_range = issue.get("textRange") or {}
    line = int(issue.get("line") or text_range.get("startLine") or 1)
    cwe = issue.get("cwe")
    return Finding.create(
        scanner="sonarqube",
        rule_id=str(issue.get("rule", "unknown")),
        cwe=str(cwe) if cwe else None,
        severity=severity,
        file=file_path,
        line_start=line,
        line_end=line,
        message=str(issue.get("message", "")),
        code_snippet=str(issue.get("_snippet", "")),
        run_mode=run_mode,
    )


def normalize_issues(issues: list[dict], run_mode: str) -> list[Finding]:
    return [normalize_issue(issue, run_mode) for issue in issues]
