from __future__ import annotations

import base64
import gzip
import json
import os

import httpx

from spa.adapters.base import require_env
from spa.context import FileDiff, RunMode
from spa.finding import Finding, PolicyDecision
from spa.report.comments import SUMMARY_MARKER, build_inline_comment, build_summary_comment

GITHUB_API_BASE = "https://api.github.com"


class GitHubAdapter:
    """Read-only Review-job adapter (DESIGN.md §2.2/§7.1). Never holds
    repo-write credentials -- only `pull-requests: write` (comments) and
    `security-events: write` (SARIF upload), scoped by the workflow's own
    `permissions:` block; never `contents: write` (that's the separate,
    write-scoped Remediation job)."""

    name = "github"

    def __init__(
        self,
        token: str | None = None,
        repository: str | None = None,
        pr_number: int | None = None,
        sha: str | None = None,
        event_name: str | None = None,
        is_fork: bool | None = None,
        base_sha: str | None = None,
        client: httpx.Client | None = None,
    ):
        self.repository = repository or require_env("GITHUB_REPOSITORY")
        self.sha = sha or os.environ.get("GITHUB_SHA", "")
        self.event_name = event_name or os.environ.get("GITHUB_EVENT_NAME", "")
        env_pr_number, env_is_fork, env_base_sha, env_head_sha = _pr_info_from_env()
        self.pr_number = pr_number if pr_number is not None else env_pr_number
        self.is_fork = is_fork if is_fork is not None else env_is_fork
        self.base_sha = base_sha if base_sha is not None else env_base_sha
        # Deliberately NOT self.sha: for a pull_request event, GITHUB_SHA is
        # the synthetic refs/pull/N/merge commit, not the PR branch's actual
        # head -- fine for commit_id/SARIF below (GitHub accepts either),
        # but wrong for the patch marker's SHA-binding, which remediate
        # later compares against the real branch tip resolved via the API
        # (GitHubRemediationAdapter.resolve_and_checkout_pr_head). Embedding
        # the merge-commit sha there would make every patch look stale the
        # instant remediate does a real lookup instead of also trusting the
        # (silently-unoverridable -- GitHub ignores env: overrides of its
        # own default GITHUB_* vars) ambient GITHUB_SHA.
        self.pr_head_sha = env_head_sha or self.sha
        token = token or os.environ.get("GITHUB_TOKEN", "")
        self._client = client or httpx.Client(
            base_url=GITHUB_API_BASE,
            headers={
                "Authorization": f"Bearer {token}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
            },
            timeout=30.0,
        )

    def get_run_mode(self) -> RunMode:
        return "diff" if self.event_name == "pull_request" else "full"

    def get_diff(self) -> list[FileDiff]:
        if self.pr_number is None:
            return []
        diffs: list[FileDiff] = []
        page = 1
        while True:
            resp = self._client.get(
                f"/repos/{self.repository}/pulls/{self.pr_number}/files",
                params={"per_page": 100, "page": page},
            )
            resp.raise_for_status()
            batch = resp.json()
            if not batch:
                break
            diffs.extend(
                FileDiff(
                    path=item["filename"],
                    hunks=item.get("patch", ""),
                    is_new=item.get("status") == "added",
                    is_deleted=item.get("status") == "removed",
                )
                for item in batch
            )
            if len(batch) < 100:
                break
            page += 1
        return diffs

    def post_review_comments(
        self, findings: list[Finding], decision: PolicyDecision, rollout_mode: str | None = None
    ) -> None:
        if self.pr_number is None:
            return
        summary = build_summary_comment(findings, decision, rollout_mode)
        existing = self._find_summary_comment_id()
        if existing is not None:
            self._client.patch(
                f"/repos/{self.repository}/issues/comments/{existing}",
                json={"body": summary},
            ).raise_for_status()
        else:
            self._client.post(
                f"/repos/{self.repository}/issues/{self.pr_number}/comments",
                json={"body": summary},
            ).raise_for_status()

        inline = [f for f in findings if not f.suppressed]
        if not inline:
            return
        comments = [
            {
                "path": f.file,
                "line": f.line_end,
                "body": build_inline_comment(
                    f,
                    self.pr_head_sha,
                    blocking=f.id in decision.blocking_findings,
                    rollout_mode=rollout_mode,
                ),
            }
            for f in inline
        ]
        self._client.post(
            f"/repos/{self.repository}/pulls/{self.pr_number}/reviews",
            json={"commit_id": self.sha, "event": "COMMENT", "comments": comments},
        ).raise_for_status()

    def _find_summary_comment_id(self) -> int | None:
        resp = self._client.get(f"/repos/{self.repository}/issues/{self.pr_number}/comments")
        resp.raise_for_status()
        for comment in resp.json():
            if SUMMARY_MARKER in comment.get("body", ""):
                return comment["id"]
        return None

    def upload_sarif(self, sarif_doc: dict) -> None:
        payload = gzip.compress(json.dumps(sarif_doc).encode("utf-8"))
        encoded = base64.b64encode(payload).decode("ascii")
        ref = os.environ.get("GITHUB_REF", f"refs/heads/{self.sha}")
        self._client.post(
            f"/repos/{self.repository}/code-scanning/sarifs",
            json={"commit_sha": self.sha, "ref": ref, "sarif": encoded},
        ).raise_for_status()

    def post_job_summary(self, summary: str) -> None:
        path = os.environ.get("GITHUB_STEP_SUMMARY")
        if path:
            try:
                with open(path, "a") as fh:
                    fh.write(summary + "\n")
                return
            except OSError:
                # e.g. a non-root container can't write this host-mounted
                # file -- fall through to stdout rather than crash. This
                # reporting step must never take down the run.
                pass
        print(summary)

    def post_comment(self, body: str) -> None:
        if self.pr_number is None:
            return
        self._client.post(
            f"/repos/{self.repository}/issues/{self.pr_number}/comments",
            json={"body": body},
        ).raise_for_status()


def _pr_info_from_env() -> tuple[int | None, bool, str | None, str | None]:
    """Returns (pr_number, is_fork, base_sha, head_sha). GitHub Actions still
    exposes GITHUB_TOKEN and any configured secrets to a `pull_request`-
    triggered job even for a fork PR -- this is the signal needed to detect
    "about to send untrusted fork content to an LLM with our credentials"
    (DESIGN.md §8's fork-PR threat). `base_sha` (pull_request.base.sha) is
    what diff mode must diff against -- without it, there is no CLI flag
    supplying the base ref in CI, and `git diff HEAD` against a clean
    checkout is always empty (silently "no findings", not an error).
    `head_sha` (pull_request.head.sha) is the PR branch's real tip commit --
    distinct from the ambient GITHUB_SHA, which for this event is GitHub's
    synthetic refs/pull/N/merge commit."""
    event_path = os.environ.get("GITHUB_EVENT_PATH")
    if not event_path or not os.path.exists(event_path):
        return None, False, None, None
    with open(event_path) as fh:
        event = json.load(fh)
    pr = event.get("pull_request")
    if not isinstance(pr, dict):
        number = event.get("number")
        return (number if isinstance(number, int) else None), False, None, None

    number = pr.get("number")
    head = pr.get("head") or {}
    head_repo = head.get("repo") or {}
    base = pr.get("base") or {}
    base_repo = base.get("repo") or {}
    head_full_name = head_repo.get("full_name")
    is_fork = bool(head_full_name) and head_full_name != base_repo.get("full_name")
    base_sha = base.get("sha")
    head_sha = head.get("sha")
    return (number if isinstance(number, int) else None), is_fork, base_sha, head_sha
