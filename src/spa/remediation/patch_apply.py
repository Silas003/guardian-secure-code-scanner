from __future__ import annotations

import subprocess
from pathlib import Path

from spa.adapters.base import AcceptEvent, CommitResult, Patch

TRAILER_PREFIX = "Spa-Finding"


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
    # `git apply` can reject an otherwise-valid patch with "corrupt patch at
    # line N" (N = the last line) when the text doesn't end in a newline --
    # confirmed via a real LLM-generated diff missing its trailing "\n".
    diff_text = patch.diff_text if patch.diff_text.endswith("\n") else patch.diff_text + "\n"
    patch_file.write_text(diff_text)
    try:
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

    subprocess.run(["git", "add", "-A"], cwd=repo_root, check=True)
    trailer = build_commit_trailer(accept_event.finding_id, version, accept_event.accepting_user)
    message = f"spa-agent: apply accepted fix for finding {accept_event.finding_id}\n\n{trailer}"
    subprocess.run(["git", "commit", "-q", "-m", message], cwd=repo_root, check=True)
    sha = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=repo_root, check=True, capture_output=True, text=True
    ).stdout.strip()
    return CommitResult(sha=sha, url="")
