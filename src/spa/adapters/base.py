from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Protocol, runtime_checkable

from spa.context import FileDiff, RunMode
from spa.finding import Finding, PolicyDecision


def require_env(name: str) -> str:
    """A clean, actionable error instead of a bare KeyError traceback when a
    platform adapter's assumed-set-by-CI env var is missing (e.g. running
    `--platform github` outside GitHub Actions). Raises RuntimeError so it
    flows through the same fail-open/fail-closed handling as any other
    internal error (DESIGN.md's §7 NFR)."""
    value = os.environ.get(name)
    if not value:
        raise RuntimeError(
            f"{name} is not set -- this adapter expects to run inside its platform's CI "
            f"job (which sets {name} automatically); set it yourself to run this locally"
        )
    return value


@runtime_checkable
class PlatformAdapter(Protocol):
    """Read-only side: diff retrieval and reporting. Implemented by the Review job only
    (DESIGN.md §2.2) — never holds repo-write credentials."""

    def get_run_mode(self) -> RunMode: ...

    def get_diff(self) -> list[FileDiff]: ...

    def post_review_comments(
        self, findings: list[Finding], decision: PolicyDecision, rollout_mode: str | None = None
    ) -> None: ...

    def upload_sarif(self, sarif_doc: dict) -> None: ...

    def post_job_summary(self, summary: str) -> None: ...

    def post_comment(self, body: str) -> None:
        """A single PR/MR comment -- used to acknowledge a Reject/Ignore/
        Request-exception decision (PRD.md FR11). This needs only the same
        `pull-requests: write` scope the Review job already has for
        `post_review_comments`, never repo-write credentials."""
        ...


@dataclass(frozen=True)
class AcceptEvent:
    finding_id: str
    accepting_user: str
    head_sha: str


@dataclass(frozen=True)
class Patch:
    finding_id: str
    target_sha: str
    diff_text: str
    # What the finding actually was, so the remediation commit message can
    # say what it fixed instead of just an opaque finding id. Empty for any
    # patch resolved from an older marker that predates this field.
    message: str = ""


@dataclass(frozen=True)
class CommitResult:
    sha: str
    url: str


@runtime_checkable
class RemediationAdapter(Protocol):
    """Write-scoped side: only ever invoked from the separate Remediation job
    (DESIGN.md §2.9), triggered solely by an explicit developer Accept event."""

    def get_accept_event(self) -> AcceptEvent: ...

    def commit_patch(self, patch: Patch, branch: str) -> CommitResult: ...

    def trigger_rerun(self) -> None: ...

    def post_comment(self, body: str) -> None:
        """Narrow write-adjacent notification capability (e.g. "branch
        moved, regenerating fix" — DESIGN.md §5) — deliberately not the full
        PlatformAdapter.post_review_comments; the Remediation job has no
        other reporting surface."""
        ...
