from __future__ import annotations

import re

from spa.finding import Finding, PolicyDecision

SUMMARY_MARKER = "<!-- spa-agent:summary -->"
SEVERITY_EMOJI = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵"}

_CWE_NUMBER_RE = re.compile(r"(\d+)")


def cwe_link(cwe: str | None) -> str:
    """Links a `CWE-NNN`-shaped value to its MITRE definition page; a model-
    generated `cwe` string isn't guaranteed to follow that exact shape, so
    this degrades to the plain text rather than ever emitting a broken
    link."""
    if not cwe:
        return ""
    match = _CWE_NUMBER_RE.search(cwe)
    if not match:
        return cwe
    return f"[{cwe}](https://cwe.mitre.org/data/definitions/{match.group(1)}.html)"


def build_summary_comment(
    findings: list[Finding], decision: PolicyDecision, rollout_mode: str | None = None
) -> str:
    """One updatable summary comment per PR/MR (DESIGN.md §2.8). The marker
    comment lets a platform adapter find and PATCH its own prior comment on
    re-runs, instead of posting a new one every time (PRD.md FR10/FR15).

    `rollout_mode` only affects phrasing: in shadow/advisory mode `passed`
    is always true regardless of findings (DESIGN.md §2.7), so "✅ Passed"
    directly above "N finding(s) are blocking this merge" reads as a flat
    contradiction without it."""
    visible = [f for f in findings if not f.suppressed]
    status = "✅ Passed" if decision.passed else "❌ Blocked"
    lines = [SUMMARY_MARKER, "## Security Pipeline Agent Review", "", f"**{status}**", ""]

    if not visible:
        lines.append("No findings.")
    else:
        lines.append("| Severity | Scanner/Skill | File | Rule | CWE | Message |")
        lines.append("|---|---|---|---|---|---|")
        for f in sorted(visible, key=lambda x: -_SEVERITY_RANK.get(x.severity, 0)):
            emoji = SEVERITY_EMOJI.get(f.severity, "")
            source = f.skill or f.scanner
            location = f"`{f.file}:{f.line_start}`"
            blocking = " 🚫" if f.id in decision.blocking_findings else ""
            cwe = cwe_link(f.cwe)
            lines.append(
                f"| {emoji} {f.severity}{blocking} | {source} | {location} | `{f.rule_id}` | "
                f"{cwe} | {f.message} |"
            )

    if decision.blocking_findings:
        lines.append("")
        count = len(decision.blocking_findings)
        if rollout_mode is not None and rollout_mode != "blocking":
            lines.append(
                f"{count} finding(s) would block this merge in `blocking` mode -- currently "
                f"`{rollout_mode}`, nothing is enforced yet."
            )
        else:
            lines.append(f"{count} finding(s) are blocking this merge.")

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


def finding_marker(finding_id: str) -> str:
    """A hidden marker embedded in every inline comment so a later reply
    (e.g. "apply fix") can be traced back to the exact finding it replied
    to -- GitHub/GitLab only give a reply's `in_reply_to_id`, not the parent
    comment's text, so that lookup always starts from this marker."""
    return f"<!-- spa-agent:finding:{finding_id} -->"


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
    lines.append("\n---")
    cwe_suffix = f" ({cwe_link(finding.cwe)})" if finding.cwe else ""
    lines.append(f"_{finding.scanner}/{finding.rule_id}{cwe_suffix}_")
    if finding.triage.suggested_fix:
        lines.append(
            "\n_Reply **apply fix** to this comment to have the suggested fix applied to this "
            "PR automatically (the merge gate stays blocked until a new commit re-verifies it)._"
        )
    lines.append(finding_marker(finding.id))
    return "\n".join(lines)
