from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path

from spa.finding import Finding, PolicyDecision
from spa.orchestrator import ReviewRun
from spa.report.comments import SEVERITY_EMOJI, cwe_link

SEVERITY_COLOR = {
    "critical": "\033[1;31m",
    "high": "\033[31m",
    "medium": "\033[33m",
    "low": "\033[36m",
}
RESET = "\033[0m"
PASS_COLOR = "\033[1;32m"
FAIL_COLOR = "\033[1;31m"
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}

_LANGUAGE_BY_SUFFIX = {
    ".py": "python",
    ".ts": "ts",
    ".tsx": "tsx",
    ".js": "js",
    ".jsx": "jsx",
    ".go": "go",
    ".rb": "ruby",
    ".java": "java",
    ".kt": "kotlin",
    ".rs": "rust",
    ".php": "php",
    ".cs": "csharp",
    ".sh": "bash",
    ".yml": "yaml",
    ".yaml": "yaml",
    ".json": "json",
    ".md": "markdown",
    ".sql": "sql",
    ".tf": "hcl",
    ".html": "html",
    ".css": "css",
}
_SUGGESTED_FIX_COLLAPSE_LINES = 30


def _looks_like_unified_diff(text: str) -> bool:
    diff_lines = text.splitlines()
    has_hunk = any(line.startswith("@@") for line in diff_lines)
    has_file_headers = any(line.startswith("--- ") for line in diff_lines) and any(
        line.startswith("+++ ") for line in diff_lines
    )
    return has_hunk or has_file_headers


def _language_for(path: str) -> str:
    return _LANGUAGE_BY_SUFFIX.get(Path(path).suffix.lower(), "")


def _markdown_code_block(text: str, language: str = "") -> list[str]:
    text = text.strip("\n")
    longest_run = max((len(match) for match in re.findall(r"`+", text)), default=0)
    fence = "`" * max(3, longest_run + 1)
    return [f"{fence}{language}", *text.splitlines(), fence]


def _render_finding_markdown(finding: Finding, decision: PolicyDecision) -> list[str]:
    blocking = " 🚫" if finding.id in decision.blocking_findings else ""
    location = f"`{finding.file}:{finding.line_start}-{finding.line_end}`"
    lines = [f"**{location}**{blocking} — {finding.message}", ""]
    meta = f"`{finding.skill or finding.scanner}/{finding.rule_id}`"
    cwe = cwe_link(finding.cwe)
    if cwe:
        meta += f" · {cwe}"
    lines.extend([meta, ""])
    if finding.triage.rationale:
        lines.extend([f"**Why:** {finding.triage.rationale}", ""])
    if finding.code_snippet:
        snippet = finding.code_snippet.strip().splitlines()[0][:160]
        lines.extend(["**Code**", ""])
        lines.extend(_markdown_code_block(snippet, _language_for(finding.file)))
        lines.append("")
    if finding.triage.suggested_fix:
        fix = finding.triage.suggested_fix.strip("\n")
        language = "diff" if _looks_like_unified_diff(fix) else "text"
        block = _markdown_code_block(fix, language)
        line_count = len(fix.splitlines())
        if line_count <= _SUGGESTED_FIX_COLLAPSE_LINES:
            lines.extend(["**🔧 Suggested fix**", ""])
            lines.extend(block)
        else:
            lines.extend([f"<details><summary>🔧 Suggested fix ({line_count} lines)</summary>", ""])
            lines.extend(block)
            lines.extend(["", "</details>"])
        lines.append("")
    return lines


def _render_finding_terminal(finding: Finding, decision: PolicyDecision) -> list[str]:
    location = f"{finding.file}:{finding.line_start}-{finding.line_end}"
    blocking = " 🚫" if finding.id in decision.blocking_findings else ""
    cwe_suffix = f" [{finding.cwe}]" if finding.cwe else ""
    lines = [
        f"{location}{blocking} ({finding.skill or finding.scanner}/{finding.rule_id}){cwe_suffix}"
    ]
    lines.append(f"  {finding.message}")
    if finding.triage.rationale:
        lines.append(f"  Why: {finding.triage.rationale}")
    if finding.code_snippet:
        snippet = finding.code_snippet.strip().splitlines()[0][:160]
        lines.extend(["  Code:", f"    {snippet}"])
    if finding.triage.suggested_fix:
        lines.append("  Suggested fix:")
        for line in finding.triage.suggested_fix.strip("\n").splitlines():
            lines.append(f"    {line}" if line else "")
    lines.append("")
    return lines


def format_report(
    run: ReviewRun, repo_root: Path, color: bool = True, rollout_mode: str | None = None
) -> str:
    """`color=False` strips every ANSI escape (severity + PASS/FAIL) --
    needed for any surface that renders this as Markdown/HTML rather than a
    real terminal (e.g. GitHub's GITHUB_STEP_SUMMARY), where raw escape
    codes show up as either invisible noise or literal garbage characters
    instead of color.

    `rollout_mode` is only used to make the final status line legible: in
    shadow/advisory mode `passed` is always true regardless of findings
    (DESIGN.md §2.7), so "PASS (9 blocking finding(s))" on its own reads
    like a contradiction rather than "nothing's enforced yet.\" """
    reset = RESET if color else ""
    lines: list[str] = []
    lines.append(f"Security Pipeline Agent — reviewed {run.file_count} file(s) in {repo_root}")
    lines.append(
        f"Skills run: {run.stats.get('skills_run', 0)} | API calls: {run.stats.get('calls', 0)} | "
        f"tokens in/out: {run.stats.get('input_tokens', 0)}/{run.stats.get('output_tokens', 0)}"
    )
    if "sonarqube_findings" in run.stats or "trivy_findings" in run.stats:
        lines.append(
            f"SonarQube findings: {run.stats.get('sonarqube_findings', 0)} | "
            f"Trivy findings: {run.stats.get('trivy_findings', 0)}"
        )
    if "new_findings" in run.stats:
        lines.append(
            f"Baseline: {run.stats['new_findings']} new | "
            f"{run.stats.get('known_findings', 0)} already known"
        )
    if run.stats.get("parse_failures"):
        lines.append(
            f"Warning: {run.stats['parse_failures']} finding(s) returned by the model "
            "could not be parsed and were dropped."
        )

    visible = [f for f in run.findings if not f.suppressed]
    if visible:
        counts = Counter(f.severity for f in visible)
        lines.append(
            "Findings: "
            + ", ".join(
                f"{counts[s]} {s}" for s in ("critical", "high", "medium", "low") if counts[s]
            )
            + f" ({len(visible)} total)"
        )
    lines.append("")

    if not run.findings:
        lines.append("No findings.")
    else:
        groups: dict[str, list[Finding]] = {}
        for finding in run.findings:
            groups.setdefault(finding.severity, []).append(finding)
        for severity in sorted(groups, key=lambda s: SEVERITY_ORDER.get(s, 9)):
            group = groups[severity]
            if color:
                severity_color = SEVERITY_COLOR.get(severity, "")
                lines.append(f"{severity_color}{severity.upper()}{reset} · {len(group)}")
            else:
                emoji = SEVERITY_EMOJI.get(severity, "")
                lines.append(f"### {emoji} {severity.upper()} · {len(group)}")
            lines.append("")
            for finding in sorted(group, key=lambda f: (f.file, f.line_start)):
                if color:
                    lines.extend(_render_finding_terminal(finding, run.decision))
                else:
                    lines.extend(_render_finding_markdown(finding, run.decision))

    if run.skipped:
        lines.append(f"Skipped ({len(run.skipped)}):")
        for path, reason in run.skipped[:20]:
            lines.append(f"  - {path}: {reason}")
        if len(run.skipped) > 20:
            lines.append(f"  ... and {len(run.skipped) - 20} more")
        lines.append("")

    status = "PASS" if run.decision.passed else "FAIL"
    status_color = (PASS_COLOR if run.decision.passed else FAIL_COLOR) if color else ""
    blocking_count = len(run.decision.blocking_findings)
    if blocking_count and rollout_mode is not None and rollout_mode != "blocking":
        detail = (
            f"{blocking_count} finding(s) would block in `blocking` mode -- currently "
            f"`{rollout_mode}`, nothing is enforced yet"
        )
    else:
        detail = f"{blocking_count} blocking finding(s)"
    lines.append(f"Policy decision: {status_color}{status}{reset} ({detail})")
    return "\n".join(lines)


def write_json_artifact(run: ReviewRun, path: Path) -> None:
    payload = {
        "file_count": run.file_count,
        "stats": run.stats,
        "skipped": run.skipped,
        "decision": {
            "passed": run.decision.passed,
            "blocking_findings": run.decision.blocking_findings,
        },
        "findings": [json.loads(f.model_dump_json()) for f in run.findings],
    }
    path.write_text(json.dumps(payload, indent=2))
