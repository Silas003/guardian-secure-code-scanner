from __future__ import annotations

import base64
import json
import re

from spa.finding import Finding, PolicyDecision

SUMMARY_MARKER = "<!-- spa-agent:summary -->"
SEVERITY_EMOJI = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵"}

_CWE_NUMBER_RE = re.compile(r"(\d+)")
_PATCH_MARKER_RE = re.compile(r"<!--\s*spa-agent:patch:(\S+?)\s*-->")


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


def finding_marker(finding: Finding, head_sha: str) -> str:
    """A hidden marker embedded in every inline comment carrying the full
    patch record (id, file, target sha, diff) -- not just a pointer to the
    finding. GitHub/GitLab comments already persist indefinitely and
    natively, so a later "apply fix" reply (which only gets `in_reply_to_id`,
    not the parent's text, until fetched) can decode everything it needs to
    apply the fix straight from the comment thread itself, with no separate
    CI-artifact-based patch store a later, independently-triggered
    remediate run would otherwise have to go find and download -- the
    previous design, and the source of most of its fragility."""
    payload = {
        "id": finding.id,
        "file": finding.file,
        "target_sha": head_sha,
        "diff_text": finding.triage.suggested_fix,
        # Carried through only so the eventual remediation commit's message
        # can describe what it fixed instead of just an opaque finding id.
        "message": finding.message,
    }
    encoded = base64.b64encode(json.dumps(payload).encode("utf-8")).decode("ascii")
    return f"<!-- spa-agent:patch:{encoded} -->"


def decode_patch_marker(comment_body: str) -> dict | None:
    """The inverse of `finding_marker`: pulls the embedded patch payload
    back out of a comment body, or None if there's no marker or it doesn't
    decode cleanly (e.g. a human-authored comment that happens to contain
    an HTML comment of their own)."""
    match = _PATCH_MARKER_RE.search(comment_body or "")
    if not match:
        return None
    try:
        data = json.loads(base64.b64decode(match.group(1)).decode("utf-8"))
    except (ValueError, UnicodeDecodeError, json.JSONDecodeError):
        return None
    return data if isinstance(data, dict) else None


_SUGGESTED_FIX_COLLAPSE_LINES = 30


def _looks_like_unified_diff(text: str) -> bool:
    """`suggested_fix` is *supposed* to be a `git apply`-able unified diff
    (triage/prompts.py), but a model occasionally returns prose instead.
    Only highlight as `diff` when it actually has diff structure, so the
    fallback prose doesn't render with misleading additions/removals."""
    diff_lines = text.splitlines()
    has_hunk = any(line.startswith("@@") for line in diff_lines)
    has_file_headers = any(line.startswith("--- ") for line in diff_lines) and any(
        line.startswith("+++ ") for line in diff_lines
    )
    return has_hunk or has_file_headers


def _suggested_fix_section(suggested_fix: str) -> list[str]:
    """A fenced code block for the fix instead of loose Markdown: emitted
    raw, a unified diff's `---`/`+++`/`@@`/`+`/`-` lines get reflowed as
    prose (and `-` bullets / `---` rules mangle the layout). Long patches
    are collapsed so one finding can't take over the whole PR thread."""
    fix = suggested_fix.strip("\n")
    longest_run = max((len(match) for match in re.findall(r"`+", fix)), default=0)
    fence = "`" * max(3, longest_run + 1)
    language = "diff" if _looks_like_unified_diff(fix) else "text"
    block = f"{fence}{language}\n{fix}\n{fence}"

    line_count = len(fix.splitlines())
    if line_count <= _SUGGESTED_FIX_COLLAPSE_LINES:
        return ["**🔧 Suggested fix**", "", block]

    return [
        f"<details><summary>🔧 Suggested fix ({line_count} lines)</summary>",
        "",
        block,
        "",
        "</details>",
    ]


def build_inline_comment(finding: Finding, head_sha: str) -> str:
    """Body for a single deduplicated inline comment on the exact flagged
    line (DESIGN.md §2.8)."""
    emoji = SEVERITY_EMOJI.get(finding.severity, "")
    lines = [f"{emoji} **{finding.severity.upper()}** — {finding.message}", ""]
    if finding.triage.rationale:
        lines.extend([f"**Why:** {finding.triage.rationale}", ""])
    if finding.triage.suggested_fix:
        lines.extend(_suggested_fix_section(finding.triage.suggested_fix))
        lines.append("")
    if finding.triage.evidence:
        lines.append(
            f"<details><summary>Evidence</summary>\n\n```\n{finding.triage.evidence}\n```\n\n</details>"
        )
        lines.append("")
    while lines[-1] == "":
        lines.pop()
    lines.append("\n---")
    cwe_suffix = f" ({cwe_link(finding.cwe)})" if finding.cwe else ""
    lines.append(f"_{finding.scanner}/{finding.rule_id}{cwe_suffix}_")
    if finding.triage.suggested_fix:
        lines.append(
            "\n_Reply **apply fix** to this comment to have the suggested fix applied to this "
            "PR automatically (the merge gate stays blocked until a new commit re-verifies it)._"
        )
    lines.append(finding_marker(finding, head_sha))
    return "\n".join(lines)
