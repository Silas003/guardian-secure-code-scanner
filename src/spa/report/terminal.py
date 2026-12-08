from __future__ import annotations

import json
from pathlib import Path

from spa.finding import Finding, PolicyDecision
from spa.orchestrator import ReviewRun
from spa.report.comments import (
    SEVERITY_EMOJI,
    STATUS_BLOCKED,
    STATUS_PASSED,
    cwe_link,
    finding_marker_label,
    language_for,
    looks_like_unified_diff,
    markdown_code_block,
)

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

_SUGGESTED_FIX_COLLAPSE_LINES = 30
_RATIONALE_COLLAPSE_CHARS = 600
_SKIPPED_LIMIT = 20


def _plural(count: int, word: str) -> str:
    return f"{count} {word}{'' if count == 1 else 's'}"


def _blob_url(
    repo_url: str | None, commit_sha: str | None, platform: str | None, path: str, line: int
) -> str | None:
    """A clickable `file:line` link for Markdown surfaces, when the adapter
    knows both the repository URL and the commit under review. Local runs
    deliberately get no link rather than a broken one."""
    if not repo_url or not commit_sha:
        return None
    base = repo_url.rstrip("/")
    if platform == "gitlab":
        return f"{base}/-/blob/{commit_sha}/{path}#L{line}"
    return f"{base}/blob/{commit_sha}/{path}#L{line}"


def _location(
    finding: Finding,
    *,
    markdown: bool,
    platform: str | None,
    repo_url: str | None,
    commit_sha: str | None,
) -> str:
    location = f"{finding.file}:{finding.line_start}-{finding.line_end}"
    if not markdown:
        return location
    url = _blob_url(repo_url, commit_sha, platform, finding.file, finding.line_start)
    return f"[`{location}`]({url})" if url else f"`{location}`"


def _should_collapse(text: str) -> bool:
    return len(text) > _RATIONALE_COLLAPSE_CHARS or len(text.splitlines()) > 6


def _render_finding_markdown(
    finding: Finding,
    decision: PolicyDecision,
    *,
    rollout_mode: str | None,
    platform: str | None,
    repo_url: str | None,
    commit_sha: str | None,
) -> list[str]:
    gate = finding_marker_label(finding.id in decision.blocking_findings, rollout_mode)
    gate_suffix = f" · {gate}" if gate else ""
    location = _location(
        finding,
        markdown=True,
        platform=platform,
        repo_url=repo_url,
        commit_sha=commit_sha,
    )
    lines = [f"**{location}**{gate_suffix} — {finding.message}", ""]
    meta = f"`{finding.skill or finding.scanner}/{finding.rule_id}`"
    cwe = cwe_link(finding.cwe)
    if cwe:
        meta += f" · {cwe}"
    lines.extend([meta, ""])
    if finding.triage.rationale:
        rationale = finding.triage.rationale.strip()
        if _should_collapse(rationale):
            lines.extend(["<details><summary>Why</summary>", "", rationale, "", "</details>", ""])
        else:
            lines.extend([f"**Why:** {rationale}", ""])
    if finding.code_snippet:
        snippet = finding.code_snippet.strip().splitlines()[0][:160]
        lines.extend(
            [
                "**Flagged code**",
                "",
                markdown_code_block(snippet, language_for(finding.file)),
                "",
            ]
        )
    if finding.triage.suggested_fix:
        fix = finding.triage.suggested_fix.strip("\n")
        language = "diff" if looks_like_unified_diff(fix) else "text"
        block = markdown_code_block(fix, language)
        line_count = len(fix.splitlines())
        if line_count <= _SUGGESTED_FIX_COLLAPSE_LINES:
            lines.extend(["**🔧 Suggested fix**", "", block, ""])
        else:
            lines.extend(
                [
                    f"<details><summary>🔧 Suggested fix ({line_count} lines)</summary>",
                    "",
                    block,
                    "",
                    "</details>",
                    "",
                ]
            )
    if finding.triage.evidence:
        lines.extend(
            [
                "<details><summary>Evidence</summary>",
                "",
                markdown_code_block(finding.triage.evidence, "text"),
                "",
                "</details>",
                "",
            ]
        )
    return lines


def _render_finding_terminal(
    finding: Finding, decision: PolicyDecision, *, rollout_mode: str | None
) -> list[str]:
    location = f"{finding.file}:{finding.line_start}-{finding.line_end}"
    gate = finding_marker_label(finding.id in decision.blocking_findings, rollout_mode)
    gate_suffix = f" {gate}" if gate else ""
    cwe_suffix = f" [{finding.cwe}]" if finding.cwe else ""
    source = finding.skill or finding.scanner
    lines = [f"{location}{gate_suffix} ({source}/{finding.rule_id}){cwe_suffix}"]
    lines.append(f"  {finding.message}")
    if finding.triage.rationale:
        lines.append(f"  Why: {finding.triage.rationale}")
    if finding.code_snippet:
        snippet = finding.code_snippet.strip().splitlines()[0][:160]
        lines.extend(["  Flagged code:", f"    {snippet}"])
    if finding.triage.suggested_fix:
        lines.append("  Suggested fix:")
        for line in finding.triage.suggested_fix.strip("\n").splitlines():
            lines.append(f"    {line}" if line else "")
    if finding.triage.evidence:
        lines.append("  Evidence:")
        for line in finding.triage.evidence.strip("\n").splitlines():
            lines.append(f"    {line}" if line else "")
    lines.append("")
    return lines


def _metrics_line(stats: dict) -> str:
    parts = [
        _plural(stats.get("calls", 0), "API call"),
        _plural(stats.get("skills_run", 0), "skill"),
    ]
    input_tokens = stats.get("input_tokens", 0)
    output_tokens = stats.get("output_tokens", 0)
    if input_tokens or output_tokens:
        parts.append(f"{input_tokens:,} in / {output_tokens:,} out tokens")
    return " · ".join(parts)


def _scanners_line(stats: dict) -> str | None:
    parts = []
    if "sonarqube_findings" in stats:
        parts.append(f"SonarQube {stats['sonarqube_findings']}")
    if "trivy_findings" in stats:
        parts.append(f"Trivy {stats['trivy_findings']}")
    return "Scanners: " + " · ".join(parts) if parts else None


def _status_detail(decision: PolicyDecision, rollout_mode: str | None) -> str:
    blocking_count = len(decision.blocking_findings)
    if blocking_count and rollout_mode is not None and rollout_mode != "blocking":
        return (
            f"{blocking_count} finding(s) would block in `blocking` mode -- currently "
            f"`{rollout_mode}`, nothing is enforced yet"
        )
    return f"{blocking_count} blocking finding(s)"


def _next_steps(decision: PolicyDecision, rollout_mode: str | None) -> list[str]:
    if decision.passed:
        return ["- No action needed. Findings, if any, are recorded for the audit trail."]
    if rollout_mode is not None and rollout_mode != "blocking":
        return [
            f"- This run is `{rollout_mode}`, so nothing is enforced yet. Review the findings and",
            "  promote the repo to `blocking` once the signal is trusted.",
        ]
    return [
        "- Fix the blocking findings above, push a commit, and this review re-runs.",
        "- To apply a suggested fix, reply **apply fix** on its inline comment.",
    ]


def format_report(
    run: ReviewRun,
    repo_root: Path,
    color: bool = True,
    rollout_mode: str | None = None,
    *,
    verbose: bool = False,
    platform: str | None = None,
    repo_url: str | None = None,
    commit_sha: str | None = None,
) -> str:
    """`color=False` renders Markdown without any ANSI escapes -- needed for
    any surface that renders this as Markdown/HTML rather than a real
    terminal (e.g. GitHub's GITHUB_STEP_SUMMARY), where raw escape codes
    show up as invisible noise or literal garbage instead of color.

    The verdict is emitted first (top banner) and repeated with detail at
    the bottom, so a developer sees pass/fail before scrolling through
    findings.

    `rollout_mode` is only used to make the status line legible: in
    shadow/advisory mode `passed` is always true regardless of findings
    (DESIGN.md §2.7), so "PASS (9 blocking finding(s))" on its own reads
    like a contradiction rather than "nothing's enforced yet." """
    reset = RESET if color else ""
    markdown = not color
    passed = run.decision.passed
    lines: list[str] = []

    if markdown:
        lines.append(f"## {STATUS_PASSED if passed else STATUS_BLOCKED} — Security Pipeline Agent")
    else:
        status_color = PASS_COLOR if passed else FAIL_COLOR
        status = "PASS" if passed else "FAIL"
        lines.append(f"Security Pipeline Agent — {status_color}{status}{reset}")
    lines.append("")
    lines.append(f"Reviewed {run.file_count} file(s) in {repo_root}")
    lines.append(_metrics_line(run.stats))
    scanners = _scanners_line(run.stats)
    if scanners:
        lines.append(scanners)
    if "new_findings" in run.stats:
        lines.append(
            f"Baseline: {run.stats['new_findings']} new · "
            f"{run.stats.get('known_findings', 0)} already known"
        )
    if run.stats.get("parse_failures"):
        lines.append(
            f"Warning: {run.stats['parse_failures']} finding(s) returned by the model "
            "could not be parsed and were dropped."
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
                    lines.extend(
                        _render_finding_terminal(finding, run.decision, rollout_mode=rollout_mode)
                    )
                else:
                    lines.extend(
                        _render_finding_markdown(
                            finding,
                            run.decision,
                            rollout_mode=rollout_mode,
                            platform=platform,
                            repo_url=repo_url,
                            commit_sha=commit_sha,
                        )
                    )

    if run.skipped:
        shown = run.skipped if verbose else run.skipped[:_SKIPPED_LIMIT]
        lines.append(f"Skipped ({len(run.skipped)}):")
        for path, reason in shown:
            lines.append(f"  - {path}: {reason}")
        remaining = len(run.skipped) - len(shown)
        if remaining:
            lines.append(f"  ... and {remaining} more (use --verbose to show all)")
        lines.append("")

    status_color = (PASS_COLOR if passed else FAIL_COLOR) if color else ""
    status = "PASS" if passed else "FAIL"
    detail = _status_detail(run.decision, rollout_mode)
    lines.append(f"Policy decision: {status_color}{status}{reset} ({detail})")

    if markdown:
        lines.append("")
        lines.append("**Next steps**")
        lines.extend(_next_steps(run.decision, rollout_mode))
    return "\n".join(lines)


def json_payload(run: ReviewRun) -> dict:
    return {
        "file_count": run.file_count,
        "stats": run.stats,
        "skipped": run.skipped,
        "decision": {
            "passed": run.decision.passed,
            "blocking_findings": run.decision.blocking_findings,
        },
        "findings": [json.loads(f.model_dump_json()) for f in run.findings],
    }


def write_json_artifact(run: ReviewRun, path: Path) -> None:
    path.write_text(json.dumps(json_payload(run), indent=2))
