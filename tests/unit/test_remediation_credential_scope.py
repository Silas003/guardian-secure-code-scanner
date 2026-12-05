"""The single property the whole write-path security model depends on
(IMPLEMENTATION_PLAN.md Phase 6): the Review job's adapter must be
structurally incapable of performing a Remediation action, and vice versa --
not just "wired with a read-only token by convention", but literally missing
the methods, so a mistake in which token gets injected can't turn into a
write action the read-only adapter has no way to even issue."""

import httpx

from spa.adapters.base import PlatformAdapter, RemediationAdapter
from spa.adapters.github import GitHubAdapter
from spa.adapters.gitlab import GitLabAdapter
from spa.remediation.adapters import GitHubRemediationAdapter, GitLabRemediationAdapter


def _dummy_client():
    return httpx.Client(transport=httpx.MockTransport(lambda req: httpx.Response(200, json=[])))


def test_review_adapters_cannot_perform_remediation_write_actions():
    github_review = GitHubAdapter(
        token="t",
        repository="org/repo",
        pr_number=1,
        sha="x",
        event_name="pull_request",
        client=_dummy_client(),
    )
    gitlab_review = GitLabAdapter(
        token="t",
        project_id="1",
        mr_iid=1,
        sha="x",
        pipeline_source="merge_request_event",
        client=_dummy_client(),
    )

    for adapter in (github_review, gitlab_review):
        assert not hasattr(adapter, "commit_patch")
        assert not hasattr(adapter, "get_accept_event")
        assert not hasattr(adapter, "trigger_rerun")
        assert isinstance(adapter, PlatformAdapter)
        assert not isinstance(adapter, RemediationAdapter)


def test_remediation_adapters_cannot_perform_review_reporting_actions(tmp_path):
    github_remediation = GitHubRemediationAdapter(
        repo_root=tmp_path, token="t", repository="org/repo", client=_dummy_client()
    )
    gitlab_remediation = GitLabRemediationAdapter(
        repo_root=tmp_path, token="t", project_id="1", client=_dummy_client()
    )

    for adapter in (github_remediation, gitlab_remediation):
        assert not hasattr(adapter, "post_review_comments")
        assert not hasattr(adapter, "upload_sarif")
        assert not hasattr(adapter, "get_diff")
        assert not hasattr(adapter, "get_run_mode")
        assert isinstance(adapter, RemediationAdapter)
        assert not isinstance(adapter, PlatformAdapter)
