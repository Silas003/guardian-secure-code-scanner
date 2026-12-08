from __future__ import annotations

import re
import subprocess
from pathlib import Path

from spa.adapters.base import AcceptEvent, CommitResult, Patch

TRAILER_PREFIX = "Spa-Finding"

_HUNK_HEADER_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(.*)$")


def _fix_hunk_headers(diff_text: str) -> str:
    """Recomputes each `@@ -a,b +c,d @@` hunk header's line COUNTS (b, d)
    from what the hunk body actually contains, keeping the model's declared
    start lines (a, c) as-is. LLM-generated diffs reliably get the starting
    line right but are error-prone at the count arithmetic -- confirmed via
    a real remediation run failing with "corrupt patch" because a hunk
    claimed 11 old-side lines when the body only had 9. Trusting the body
    over the model's own header is strictly more robust than hoping it
    counted correctly."""
    lines = diff_text.split("\n")
    out: list[str] = []
    i = 0
    while i < len(lines):
        match = _HUNK_HEADER_RE.match(lines[i])
        if match is None:
            out.append(lines[i])
            i += 1
            continue
        old_start, _, new_start, _, trailer = match.groups()
        body: list[str] = []
        i += 1
        while i < len(lines) and not lines[i].startswith(("@@ ", "diff --git ")):
            body.append(lines[i])
            i += 1
        old_count = sum(1 for line in body if line.startswith((" ", "-")))
        new_count = sum(1 for line in body if line.startswith((" ", "+")))
        out.append(f"@@ -{old_start},{old_count} +{new_start},{new_count} @@{trailer}")
        out.extend(body)
    return "\n".join(out)


def is_remediation_commit(commit_message: str) -> bool:
    """True if `commit_message` carries this tool's own Spa-Finding-Id
    trailer -- i.e. HEAD is a fix this agent just applied and pushed. The
    review CLI uses this to skip the automatic re-review that platform's
    own push-triggered pipeline would otherwise run, per the "don't
    auto-rerun, let the human do that" requirement."""
    return f"{TRAILER_PREFIX}-Id:" in commit_message


def build_commit_trailer(finding_id: str, version: str, accepting_user: str) -> str:
    """The audit record for a remediation action (DESIGN.md §2.9 step 4,
    PRD.md FR14): finding fingerprint, skill/model version, accepting user."""
    return (
        f"{TRAILER_PREFIX}-Id: {finding_id}\n"
        f"{TRAILER_PREFIX}-Version: {version}\n"
        f"{TRAILER_PREFIX}-Accepted-By: {accepting_user}"
    )


def apply_and_commit(
    repo_root: Path,
    patch: Patch,
    accept_event: AcceptEvent,
    version: str = "unknown",
) -> CommitResult:
    """Applies `patch.diff_text` to the working tree and commits it with an
    audit trailer. The caller is responsible for having already validated
    `sha_binding.is_patch_current` -- this function doesn't re-check it, to
    keep the two concerns independently testable. Does not push; pushing is
    the adapter's job (DESIGN.md §2.9: the commit mechanism is shared, but
    where it gets pushed is platform-specific)."""
    patch_file = repo_root / ".spa-pending.patch"
    diff_text = _fix_hunk_headers(patch.diff_text)
    # `git apply` can reject an otherwise-valid patch with "corrupt patch at
    # line N" (N = the last line) when the text doesn't end in a newline --
    # confirmed via a real LLM-generated diff missing its trailing "\n".
    if not diff_text.endswith("\n"):
        diff_text += "\n"
    patch_file.write_text(diff_text)
    try:
        # --numstat (a dry-run info query, doesn't touch the working tree)
        # asks git's own patch parser which paths the diff touches, so the
        # add below stages exactly those -- not `git add -A`, which swept up
        # this CI job's own downloaded patch-store artifact files
        # (.spa-patches.json, the zip it came in) into a real fix commit on
        # a real repo the first time this ran end-to-end.
        numstat = subprocess.run(
            ["git", "apply", "--numstat", str(patch_file)],
            cwd=repo_root,
            capture_output=True,
            text=True,
        )
        touched_files = [line.split("\t")[-1] for line in numstat.stdout.splitlines() if line]

        result = subprocess.run(
            ["git", "apply", "--whitespace=nowarn", str(patch_file)],
            cwd=repo_root,
            capture_output=True,
            text=True,
        )
        if result.returncode != 0:
            raise RuntimeError(f"patch failed to apply: {result.stderr.strip()}")
    finally:
        patch_file.unlink(missing_ok=True)

    subprocess.run(["git", "add", "--", *touched_files], cwd=repo_root, check=True)
    trailer = build_commit_trailer(accept_event.finding_id, version, accept_event.accepting_user)
    subject = (
        f"spa-agent: fix {patch.message}"
        if patch.message
        else f"spa-agent: apply accepted fix for finding {accept_event.finding_id}"
    )
    message = f"{subject}\n\n{trailer}"
    subprocess.run(["git", "commit", "-q", "-m", message], cwd=repo_root, check=True)
    sha = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=repo_root, check=True, capture_output=True, text=True
    ).stdout.strip()
    return CommitResult(sha=sha, url="")
