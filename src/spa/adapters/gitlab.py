from __future__ import annotations

import json
import os
from pathlib import Path

import httpx

from spa.adapters.base import require_env
from spa.context import FileDiff, RunMode
from spa.finding import Finding, PolicyDecision
from spa.report.comments import SUMMARY_MARKER, build_inline_comment, build_summary_comment

DEFAULT_GITLAB_API_BASE = "https://gitlab.com/api/v4"


class GitLabAdapter:
    """Read-only Review-job adapter (DESIGN.md §2.2/§7.2). GitLab has no
    SARIF-upload API or native job-summary feature equivalent to GitHub's:
    `upload_sarif` writes the SARIF document to a configured artifact path
    for the CI job's own `artifacts:` block to pick up (full translation
    into GitLab's own, differently-shaped native Vulnerability Report JSON
    schema is not implemented here), and `post_job_summary` writes to stdout
    (visible in the job trace) plus an artifact file."""

    name = "gitlab"

    def __init__(
        self,
        token: str | None = None,
        project_id: str | None = None,
        mr_iid: int | None = None,
        sha: str | None = None,
        pipeline_source: str | None = None,
        api_base: str | None = None,
        sast_report_path: str | None = None,
        job_summary_path: str | None = None,
        is_fork: bool | None = None,
        base_sha: str | None = None,
        client: httpx.Client | None = None,
    ):
        self.project_id = project_id or require_env("CI_PROJECT_ID")
        self.mr_iid = mr_iid if mr_iid is not None else _mr_iid_from_env()
        self.is_fork = is_fork if is_fork is not None else _is_fork_from_env(self.project_id)
        # The predefined variable for exactly what diff mode needs to diff
        # against -- without it, there's no base ref supplied in CI and
        # `git diff HEAD` against a clean checkout is always empty.
        self.base_sha = base_sha or os.environ.get("CI_MERGE_REQUEST_DIFF_BASE_SHA")
        self.sha = sha or os.environ.get("CI_COMMIT_SHA", "")
        self.pipeline_source = pipeline_source or os.environ.get("CI_PIPELINE_SOURCE", "")
        self.sast_report_path = Path(
            sast_report_path or os.environ.get("GL_SAST_REPORT_PATH", "gl-sast-report.json")
        )
        self.job_summary_path = Path(
            job_summary_path or os.environ.get("SPA_JOB_SUMMARY_PATH", "spa-job-summary.md")
        )
        token = token or os.environ.get("GITLAB_TOKEN") or os.environ.get("CI_JOB_TOKEN", "")
        base = api_base or os.environ.get("CI_API_V4_URL", DEFAULT_GITLAB_API_BASE)
        self._client = client or httpx.Client(
            base_url=base, headers={"PRIVATE-TOKEN": token}, timeout=30.0
        )

    def get_run_mode(self) -> RunMode:
        return "diff" if self.pipeline_source == "merge_request_event" else "full"

    def get_diff(self) -> list[FileDiff]:
        if self.mr_iid is None:
            return []
        resp = self._client.get(f"/projects/{self.project_id}/merge_requests/{self.mr_iid}/diffs")
        resp.raise_for_status()
        return [
            FileDiff(
                path=item["new_path"],
                hunks=item.get("diff", ""),
                is_new=item.get("new_file", False),
                is_deleted=item.get("deleted_file", False),
            )
            for item in resp.json()
        ]

    def post_review_comments(
        self, findings: list[Finding], decision: PolicyDecision, rollout_mode: str | None = None
    ) -> None:
        if self.mr_iid is None:
            return
        notes_url = f"/projects/{self.project_id}/merge_requests/{self.mr_iid}/notes"
        summary = build_summary_comment(findings, decision, rollout_mode)
        existing = self._find_summary_note_id()
        if existing is not None:
            self._client.put(f"{notes_url}/{existing}", json={"body": summary}).raise_for_status()
        else:
            self._client.post(notes_url, json={"body": summary}).raise_for_status()

        inline = [f for f in findings if not f.suppressed]
        if not inline:
            return
        diff_refs = self._get_diff_refs()
        discussions_url = f"/projects/{self.project_id}/merge_requests/{self.mr_iid}/discussions"
        for f in inline:
            payload: dict = {
                "body": build_inline_comment(
                    f,
                    self.sha,
                    blocking=f.id in decision.blocking_findings,
                    rollout_mode=rollout_mode,
                )
            }
            if diff_refs is not None:
                payload["position"] = {
                    "position_type": "text",
                    "base_sha": diff_refs.get("base_sha"),
                    "start_sha": diff_refs.get("start_sha"),
                    "head_sha": diff_refs.get("head_sha"),
                    "new_path": f.file,
                    "new_line": f.line_end,
                }
                self._client.post(discussions_url, json=payload).raise_for_status()
            else:
                self._client.post(notes_url, json=payload).raise_for_status()

    def _find_summary_note_id(self) -> int | None:
        resp = self._client.get(f"/projects/{self.project_id}/merge_requests/{self.mr_iid}/notes")
        resp.raise_for_status()
        for note in resp.json():
            if SUMMARY_MARKER in note.get("body", ""):
                return note["id"]
        return None

    def _get_diff_refs(self) -> dict | None:
        resp = self._client.get(f"/projects/{self.project_id}/merge_requests/{self.mr_iid}")
        if resp.status_code != 200:
            return None
        return resp.json().get("diff_refs")

    def upload_sarif(self, sarif_doc: dict) -> None:
        try:
            self.sast_report_path.write_text(json.dumps(sarif_doc, indent=2))
        except OSError as exc:
            print(f"spa-agent: warning: could not write SARIF artifact: {exc}")

    def post_job_summary(self, summary: str) -> None:
        print(summary)
        try:
            self.job_summary_path.write_text(summary)
        except OSError as exc:
            print(f"spa-agent: warning: could not write job summary artifact: {exc}")

    def post_comment(self, body: str) -> None:
        if self.mr_iid is None:
            return
        self._client.post(
            f"/projects/{self.project_id}/merge_requests/{self.mr_iid}/notes",
            json={"body": body},
        ).raise_for_status()


def _mr_iid_from_env() -> int | None:
    raw = os.environ.get("CI_MERGE_REQUEST_IID")
    return int(raw) if raw else None


def _is_fork_from_env(project_id: str) -> bool:
    """GitLab sets CI_MERGE_REQUEST_SOURCE_PROJECT_ID on every MR pipeline;
    it differs from CI_PROJECT_ID exactly when the MR comes from a fork
    (DESIGN.md §8's fork-PR threat, GitLab side)."""
    source_project_id = os.environ.get("CI_MERGE_REQUEST_SOURCE_PROJECT_ID")
    return bool(source_project_id) and source_project_id != project_id
