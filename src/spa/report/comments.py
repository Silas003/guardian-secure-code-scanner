from __future__ import annotations

from spa.finding import Finding, PolicyDecision

SUMMARY_MARKER = "<!-- spa-agent:summary -->"
SEVERITY_EMOJI = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵"}


def build_summary_comment(findings: list[Finding], decision: PolicyDecision) -> str:
    """One updatable summary comment per PR/MR (DESIGN.md §2.8). The marker
    comment lets a platform adapter find and PATCH its own prior comment on
    re-runs, instead of posting a new one every time (PRD.md FR10/FR15)."""
    visible = [f for f in findings if not f.suppressed]
    status = "✅ Passed" if decision.passed else "❌ Blocked"
    lines = [SUMMARY_MARKER, "## Security Pipeline Agent Review", "", f"**{status}**", ""]

    if not visible:
        lines.append("No findings.")
    else:
        lines.append("| Severity | Scanner/Skill | File | Rule | Message |")
        lines.append("|---|---|---|---|---|")
        for f in sorted(visible, key=lambda x: -_SEVERITY_RANK.get(x.severity, 0)):
            emoji = SEVERITY_EMOJI.get(f.severity, "")
            source = f.skill or f.scanner
            location = f"`{f.file}:{f.line_start}`"
            blocking = " 🚫" if f.id in decision.blocking_findings else ""
            lines.append(
                f"| {emoji} {f.severity}{blocking} | {source} | {location} | `{f.rule_id}` | "
                f"{f.message} |"
            )

    if decision.blocking_findings:
        lines.append("")
        lines.append(f"{len(decision.blocking_findings)} finding(s) are blocking this merge.")

    suppressed = [f for f in findings if f.suppressed]
    if suppressed:
        lines.append("")
        lines.append(
            f"<details><summary>{len(suppressed)} suppressed finding(s) (audit log)</summary>\n"
        )
        for f in suppressed:
            lines.append(f"- `{f.file}:{f.line_start}` ({f.rule_id}): {f.suppressed_reason}")
        lines.append("\n</details>")

    return "\n".join(lines)


_SEVERITY_RANK = {"critical": 3, "high": 2, "medium": 1, "low": 0}


def build_inline_comment(finding: Finding) -> str:
    """Body for a single deduplicated inline comment on the exact flagged
    line (DESIGN.md §2.8)."""
    emoji = SEVERITY_EMOJI.get(finding.severity, "")
    lines = [f"{emoji} **{finding.severity.upper()}** — {finding.message}", ""]
    if finding.triage.rationale:
        lines.append(f"**Why:** {finding.triage.rationale}")
    if finding.triage.suggested_fix:
        lines.append(f"**Suggested fix:** {finding.triage.suggested_fix}")
    if finding.triage.evidence:
        lines.append(
            f"\n<details><summary>Evidence</summary>\n\n```\n{finding.triage.evidence}\n```\n\n</details>"
        )
    lines.append(
        f"\n_{finding.scanner}/{finding.rule_id}{f' ({finding.cwe})' if finding.cwe else ''}_"
    )
    return "\n".join(lines)
