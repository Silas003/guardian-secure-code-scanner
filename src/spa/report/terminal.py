from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

from spa.orchestrator import ReviewRun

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
        ordered = sorted(run.findings, key=lambda f: SEVERITY_ORDER.get(f.severity, 9))
        for finding in ordered:
            severity_color = SEVERITY_COLOR.get(finding.severity, "") if color else ""
            location = f"{finding.file}:{finding.line_start}-{finding.line_end}"
            cwe_suffix = f" [{finding.cwe}]" if finding.cwe else ""
            lines.append(
                f"{severity_color}[{finding.severity.upper()}]{reset} {location} "
                f"({finding.skill or finding.scanner}/{finding.rule_id}){cwe_suffix}"
            )
            lines.append(f"  {finding.message}")
            if finding.triage.rationale:
                lines.append(f"  Why: {finding.triage.rationale}")
            if finding.code_snippet:
                snippet = finding.code_snippet.strip().splitlines()[0][:160]
                lines.append(f"  Code: {snippet}")
            if finding.triage.suggested_fix:
                lines.append(f"  Suggested fix: {finding.triage.suggested_fix}")
            lines.append("")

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
