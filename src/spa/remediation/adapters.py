from __future__ import annotations

import base64
import json
import os
import subprocess
from pathlib import Path

import httpx

from spa.adapters.base import AcceptEvent, CommitResult, Patch, require_env
from spa.remediation.commands import (
    command_from_github_event,
    command_from_github_review_comment_event,
)
from spa.remediation.patch_apply import apply_and_commit
from spa.report.comments import decode_patch_marker

GITHUB_API_BASE = "https://api.github.com"
DEFAULT_GITLAB_API_BASE = "https://gitlab.com/api/v4"


class GitHubRemediationAdapter:
    """Write-scoped (DESIGN.md §2.9): only ever invoked from the separate
    Remediation job, under a distinct token from the read-only Review job
    (DESIGN.md §8 credential split). Deliberately does NOT implement
    PlatformAdapter -- it has no `post_review_comments`/`upload_sarif`/
    `get_diff` methods, so even if this object were handed a write-scoped
    token by mistake inside the Review job's process, it structurally cannot
    perform the Review job's reporting actions."""

    name = "github"

    def __init__(
        self,
        repo_root: Path,
        token: str | None = None,
        repository: str | None = None,
        finding_id: str | None = None,
        accepting_user: str | None = None,
        head_sha: str | None = None,
        pr_number: str | None = None,
        client: httpx.Client | None = None,
    ):
        self.repo_root = Path(repo_root)
        self.repository = repository or require_env("GITHUB_REPOSITORY")
        self.head_sha = head_sha or os.environ.get("GITHUB_SHA", "")
        token = token or os.environ.get("GITHUB_REMEDIATION_TOKEN", "")
        self._client = client or httpx.Client(
            base_url=GITHUB_API_BASE,
            headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json"},
            timeout=30.0,
        )

        # Prefer the real triggering comment (GITHUB_EVENT_PATH) over env
        # vars assumed to be pre-populated by something else -- this is what
        # makes Accept an actual PR-comment trigger (DESIGN.md §2.9). Two
        # distinct trigger shapes feed the same Accept flow: a `/spa accept
        # <id>` typed anywhere in the PR conversation, or a bare "apply fix"
        # reply on a finding's own inline comment (the id then comes from
        # that parent comment's hidden marker, not the reply's text).
        event = command_from_github_event()
        command = event.command
        if command is None or command.action != "accept":
            review_event = command_from_github_review_comment_event(self._fetch_comment_body)
            if review_event.command is not None:
                event, command = review_event, review_event.command

        event_finding_id = command.finding_id if command and command.action == "accept" else None
        self.accepting_user = (
            accepting_user or event.user or os.environ.get("SPA_ACCEPTING_USER", "")
        )
        self.finding_id = (
            finding_id or event_finding_id or os.environ.get("SPA_ACCEPT_FINDING_ID", "")
        )
        self.pr_number = pr_number or event.pr_number or os.environ.get("SPA_ACCEPT_PR_NUMBER")
        # Set only for an "apply fix" reply, which decodes the patch
        # straight from its parent comment's marker (commands.py). A typed
        # `/spa accept <id>` has no patch of its own -- get_patch() falls
        # back to searching the PR's comments by id in that case.
        self._patch = event.patch

    def _fetch_comment_body(self, comment_id: int) -> str | None:
        """Looks up an inline review comment's body by id -- needed to
        resolve an "apply fix" reply's target finding, since the webhook
        payload only gives `in_reply_to_id`, not the parent comment's text."""
        response = self._client.get(f"/repos/{self.repository}/pulls/comments/{comment_id}")
        if response.status_code != 200:
            return None
        return response.json().get("body")

    def get_accept_event(self) -> AcceptEvent:
        return AcceptEvent(
            finding_id=self.finding_id, accepting_user=self.accepting_user, head_sha=self.head_sha
        )

    def get_patch(self) -> Patch | None:
        """The patch to apply, decoded entirely from the PR's own comment
        thread -- never a separate CI artifact a different, independently-
        triggered job would have to go find and download. An "apply fix"
        reply already resolved this at __init__ time (it decodes the
        parent comment's marker to get the finding id in the first place);
        a typed `/spa accept <id>` only has the id, so this searches the
        PR's review comments for the one whose marker matches it."""
        if self._patch is not None:
            return self._patch
        if not self.finding_id or self.pr_number is None:
            return None
        response = self._client.get(f"/repos/{self.repository}/pulls/{self.pr_number}/comments")
        if response.status_code != 200:
            return None
        for comment in response.json():
            data = decode_patch_marker(comment.get("body", ""))
            if data and data.get("id") == self.finding_id:
                try:
                    return Patch(
                        finding_id=self.finding_id,
                        target_sha=data["target_sha"],
                        diff_text=data["diff_text"],
                        message=data.get("message", ""),
                    )
                except KeyError:
                    return None
        return None

    def resolve_and_checkout_pr_head(self) -> str:
        """Resolves the triggering comment's PR to its *current* head
        branch/sha and checks that branch out in repo_root -- an
        issue_comment/pull_request_review_comment event's ambient
        GITHUB_SHA/GITHUB_REF context reflects the default branch, not the
        PR, unlike a pull_request event. Doing this here (rather than a
        consumer-workflow step shelling out to the same GitHub API) is what
        lets the workflow collapse to a generic checkout + one `uses:`
        line: it no longer needs to pre-resolve and hand in a ref before
        this action can even run."""
        response = self._client.get(f"/repos/{self.repository}/pulls/{self.pr_number}")
        response.raise_for_status()
        pr = response.json()
        ref = pr["head"]["ref"]
        self.head_sha = pr["head"]["sha"]
        # A plain actions/checkout only has the *default* branch locally, so
        # `git checkout <ref>` alone would fail ("pathspec ... did not match")
        # even after fetching it by name -- a fetch only writes FETCH_HEAD,
        # it doesn't create a local branch. Build/reset the local branch from
        # that fetched tip instead, which also discards any stale checkout
        # the job inherited.
        subprocess.run(["git", "fetch", "origin", ref], cwd=self.repo_root, check=True)
        subprocess.run(
            ["git", "checkout", "--force", "-B", ref, "FETCH_HEAD"], cwd=self.repo_root, check=True
        )
        return ref

    def commit_patch(self, patch: Patch, branch: str) -> CommitResult:
        result = apply_and_commit(self.repo_root, patch, self.get_accept_event())
        subprocess.run(["git", "push", "origin", f"HEAD:{branch}"], cwd=self.repo_root, check=True)
        return CommitResult(
            sha=result.sha, url=f"https://github.com/{self.repository}/commit/{result.sha}"
        )

    def trigger_rerun(self) -> None:
        """A no-op by design: GitHub Actions already re-triggers the PR's
        workflows on the new push from commit_patch -- an explicit re-run
        call here would be redundant, not an extra safety net."""

    def post_comment(self, body: str) -> None:
        if not self.pr_number:
            return
        self._client.post(
            f"/repos/{self.repository}/issues/{self.pr_number}/comments", json={"body": body}
        ).raise_for_status()


class GitLabRemediationAdapter:
    """Write-scoped (DESIGN.md §2.9) -- see GitHubRemediationAdapter's
    docstring for the credential-separation rationale; the same applies
    here relative to GitLabAdapter (the read-only review adapter).

    Unlike GitHub Actions, a GitLab CI pipeline triggered by a note (comment)
    doesn't automatically get that note's body/author as predefined CI
    variables -- closing that gap for real needs a small webhook-receiver
    outside this codebase that reads GitLab's Note Hook payload and sets
    SPA_ACCEPT_FINDING_ID/SPA_ACCEPTING_USER/SPA_ACCEPT_MR_IID before
    triggering the pipeline. This adapter reads those env vars; it does not
    (and structurally cannot, without that receiver) parse the comment
    itself."""

    name = "gitlab"

    def __init__(
        self,
        repo_root: Path,
        token: str | None = None,
        project_id: str | None = None,
        finding_id: str | None = None,
        accepting_user: str | None = None,
        head_sha: str | None = None,
        mr_iid: str | None = None,
        api_base: str | None = None,
        client: httpx.Client | None = None,
    ):
        self.repo_root = Path(repo_root)
        self.project_id = project_id or require_env("CI_PROJECT_ID")
        self.head_sha = head_sha or os.environ.get("CI_COMMIT_SHA", "")
        self.accepting_user = accepting_user or os.environ.get("SPA_ACCEPTING_USER", "")
        self.finding_id = finding_id or os.environ.get("SPA_ACCEPT_FINDING_ID", "")
        self.mr_iid = mr_iid or os.environ.get("SPA_ACCEPT_MR_IID")
        token = token or os.environ.get("GITLAB_REMEDIATION_TOKEN", "")
        base = api_base or os.environ.get("CI_API_V4_URL", DEFAULT_GITLAB_API_BASE)
        self._client = client or httpx.Client(
            base_url=base, headers={"PRIVATE-TOKEN": token}, timeout=30.0
        )

    def get_accept_event(self) -> AcceptEvent:
        return AcceptEvent(
            finding_id=self.finding_id, accepting_user=self.accepting_user, head_sha=self.head_sha
        )

    def get_patch(self) -> Patch | None:
        """Same encoding as the GitHub marker (`report/comments.finding_marker`)
        -- the webhook-receiver this adapter depends on (see class docstring)
        can set this directly from whatever it decodes out of the note body,
        rather than this codebase needing its own GitLab-specific CI-artifact
        patch store."""
        raw = os.environ.get("SPA_ACCEPT_PATCH")
        if not raw:
            return None
        try:
            data = json.loads(base64.b64decode(raw).decode("utf-8"))
            return Patch(
                finding_id=self.finding_id,
                target_sha=data["target_sha"],
                diff_text=data["diff_text"],
                message=data.get("message", ""),
            )
        except (ValueError, UnicodeDecodeError, json.JSONDecodeError, KeyError):
            return None

    def commit_patch(self, patch: Patch, branch: str) -> CommitResult:
        result = apply_and_commit(self.repo_root, patch, self.get_accept_event())
        subprocess.run(["git", "push", "origin", f"HEAD:{branch}"], cwd=self.repo_root, check=True)
        return CommitResult(sha=result.sha, url="")

    def trigger_rerun(self) -> None:
        """A no-op by design: GitLab CI already re-runs the pipeline on the
        new push to the MR's source branch from commit_patch."""

    def post_comment(self, body: str) -> None:
        if not self.mr_iid:
            return
        self._client.post(
            f"/projects/{self.project_id}/merge_requests/{self.mr_iid}/notes",
            json={"body": body},
        ).raise_for_status()
