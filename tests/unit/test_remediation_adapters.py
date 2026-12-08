import json
import subprocess

import httpx

from spa.adapters.base import Patch
from spa.remediation.adapters import (
    GITHUB_API_BASE,
    GitHubRemediationAdapter,
    GitLabRemediationAdapter,
)


def _init_repo_with_remote(tmp_path):
    remote = tmp_path / "remote.git"
    subprocess.run(["git", "init", "-q", "--bare", str(remote)], check=True)
    subprocess.run(["git", "symbolic-ref", "HEAD", "refs/heads/main"], cwd=remote, check=True)

    work = tmp_path / "work"
    work.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=work, check=True)
    subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=work, check=True)
    subprocess.run(["git", "config", "user.name", "T"], cwd=work, check=True)
    (work / "app.py").write_text("x = 1\n")
    subprocess.run(["git", "add", "app.py"], cwd=work, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=work, check=True)
    subprocess.run(["git", "branch", "-M", "main"], cwd=work, check=True)
    subprocess.run(["git", "remote", "add", "origin", str(remote)], cwd=work, check=True)
    subprocess.run(["git", "push", "-q", "origin", "main"], cwd=work, check=True)
    return work, remote


def _patch_for(work):
    (work / "app.py").write_text("x = 2\n")
    diff_text = subprocess.run(
        ["git", "diff"], cwd=work, check=True, capture_output=True, text=True
    ).stdout
    subprocess.run(["git", "checkout", "--", "app.py"], cwd=work, check=True)
    return diff_text


def _no_call_client():
    def handler(request):
        raise AssertionError(f"unexpected HTTP call: {request.method} {request.url}")

    return httpx.Client(transport=httpx.MockTransport(handler))


def test_github_remediation_adapter_commits_and_pushes_to_the_remote(tmp_path):
    work, remote = _init_repo_with_remote(tmp_path)
    diff_text = _patch_for(work)

    adapter = GitHubRemediationAdapter(
        repo_root=work,
        token="t",
        repository="org/repo",
        finding_id="abc",
        accepting_user="alice",
        head_sha="irrelevant",
        client=_no_call_client(),
    )
    patch = Patch(finding_id="abc", target_sha="irrelevant", diff_text=diff_text)

    result = adapter.commit_patch(patch, branch="main")

    assert result.sha
    assert result.url == f"https://github.com/org/repo/commit/{result.sha}"
    log = subprocess.run(
        ["git", "log", "-1", "--format=%s"],
        cwd=remote,
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    assert "spa-agent" in log


def test_github_remediation_adapter_resolves_and_checks_out_pr_head(tmp_path):
    work, remote = _init_repo_with_remote(tmp_path)
    subprocess.run(["git", "checkout", "-q", "-b", "pr-branch"], cwd=work, check=True)
    (work / "app.py").write_text("x = 2\n")
    subprocess.run(["git", "commit", "-q", "-am", "pr change"], cwd=work, check=True)
    subprocess.run(["git", "push", "-q", "origin", "pr-branch"], cwd=work, check=True)
    pr_sha = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=work, check=True, capture_output=True, text=True
    ).stdout.strip()
    subprocess.run(["git", "checkout", "-q", "main"], cwd=work, check=True)
    # A plain actions/checkout leaves only the default branch locally -- the
    # resolver must create the PR branch from the fetch, not assume it exists.
    subprocess.run(["git", "branch", "-D", "pr-branch"], cwd=work, check=True)

    def handler(request):
        assert request.url.path == "/repos/org/repo/pulls/9"
        return httpx.Response(200, json={"head": {"ref": "pr-branch", "sha": pr_sha}})

    adapter = GitHubRemediationAdapter(
        repo_root=work,
        token="t",
        repository="org/repo",
        pr_number="9",
        client=httpx.Client(transport=httpx.MockTransport(handler), base_url=GITHUB_API_BASE),
    )

    ref = adapter.resolve_and_checkout_pr_head()

    assert ref == "pr-branch"
    assert adapter.head_sha == pr_sha
    current_branch = subprocess.run(
        ["git", "branch", "--show-current"], cwd=work, check=True, capture_output=True, text=True
    ).stdout.strip()
    assert current_branch == "pr-branch"
    assert (work / "app.py").read_text() == "x = 2\n"


def test_github_remediation_adapter_reads_finding_id_from_the_real_webhook_comment(
    tmp_path, monkeypatch
):
    event = tmp_path / "event.json"
    event.write_text(
        json.dumps(
            {
                "issue": {"number": 7},
                "comment": {"body": "/spa accept abc123", "user": {"login": "alice"}},
            }
        )
    )
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(event))

    adapter = GitHubRemediationAdapter(
        repo_root=tmp_path, token="t", repository="org/repo", client=_no_call_client()
    )
    event_data = adapter.get_accept_event()

    assert event_data.finding_id == "abc123"
    assert event_data.accepting_user == "alice"
    assert adapter.pr_number == 7


def test_github_remediation_adapter_ignores_a_non_accept_command_from_the_webhook(
    tmp_path, monkeypatch
):
    event = tmp_path / "event.json"
    event.write_text(
        json.dumps(
            {
                "issue": {"number": 7},
                "comment": {"body": "/spa reject abc123", "user": {"login": "alice"}},
            }
        )
    )
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(event))

    adapter = GitHubRemediationAdapter(
        repo_root=tmp_path, token="t", repository="org/repo", client=_no_call_client()
    )

    assert adapter.get_accept_event().finding_id == ""


def _finding_with_fix(finding_id="abc123", diff_text="--- a\n+++ b\n"):
    from spa.finding import Finding

    finding = Finding.create(
        scanner="llm_skill_review",
        skill="injection",
        rule_id="r",
        severity="critical",
        file="api/db.py",
        line_start=5,
        line_end=5,
        message="m",
        code_snippet="c",
        run_mode="diff",
    ).model_copy(update={"id": finding_id})
    return finding.model_copy(
        update={"triage": finding.triage.model_copy(update={"suggested_fix": diff_text})}
    )


def test_github_remediation_adapter_resolves_finding_id_from_an_apply_fix_reply(
    tmp_path, monkeypatch
):
    from spa.report.comments import finding_marker

    event = tmp_path / "event.json"
    event.write_text(
        json.dumps(
            {
                "pull_request": {"number": 9},
                "comment": {
                    "body": "apply fix",
                    "user": {"login": "bob"},
                    "in_reply_to_id": 555,
                },
            }
        )
    )
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(event))

    def handler(request):
        assert request.url.path == "/repos/org/repo/pulls/comments/555"
        marker = finding_marker(_finding_with_fix(), "sha1")
        return httpx.Response(200, json={"body": f"some finding\n\n{marker}"})

    adapter = GitHubRemediationAdapter(
        repo_root=tmp_path,
        token="t",
        repository="org/repo",
        client=httpx.Client(transport=httpx.MockTransport(handler), base_url=GITHUB_API_BASE),
    )

    event_data = adapter.get_accept_event()

    assert event_data.finding_id == "abc123"
    assert event_data.accepting_user == "bob"
    assert adapter.pr_number == 9

    patch = adapter.get_patch()
    assert patch.target_sha == "sha1"
    assert patch.diff_text == "--- a\n+++ b\n"


def test_github_remediation_adapter_get_patch_searches_comments_for_a_slash_command_accept(
    tmp_path, monkeypatch
):
    from spa.report.comments import finding_marker

    # A typed `/spa accept <id>` only carries the id, not a patch -- unlike
    # an "apply fix" reply, which already resolved one from its parent
    # comment at __init__ time. get_patch() has to go find the comment
    # whose marker matches the given id itself.
    event = tmp_path / "event.json"
    event.write_text(
        json.dumps(
            {
                "issue": {"number": 9},
                "comment": {"body": "/spa accept abc123", "user": {"login": "alice"}},
            }
        )
    )
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(event))

    def handler(request):
        assert request.url.path == "/repos/org/repo/pulls/9/comments"
        other = finding_marker(_finding_with_fix("other-id", "--- x\n+++ y\n"), "sha0")
        mine = finding_marker(_finding_with_fix("abc123", "--- a\n+++ b\n"), "sha1")
        return httpx.Response(
            200, json=[{"body": f"finding one\n{other}"}, {"body": f"finding two\n{mine}"}]
        )

    adapter = GitHubRemediationAdapter(
        repo_root=tmp_path,
        token="t",
        repository="org/repo",
        client=httpx.Client(transport=httpx.MockTransport(handler), base_url=GITHUB_API_BASE),
    )

    patch = adapter.get_patch()

    assert patch.finding_id == "abc123"
    assert patch.target_sha == "sha1"
    assert patch.diff_text == "--- a\n+++ b\n"


def test_github_remediation_adapter_get_patch_returns_none_without_a_finding_id(tmp_path):
    adapter = GitHubRemediationAdapter(
        repo_root=tmp_path, token="t", repository="org/repo", client=_no_call_client()
    )
    assert adapter.get_patch() is None


def test_github_remediation_adapter_prefers_slash_command_over_apply_fix_reply(
    tmp_path, monkeypatch
):
    # issue_comment and pull_request_review_comment are mutually exclusive
    # webhook events in practice -- this only asserts the resolution order
    # when a slash-command accept is already found via the primary path.
    event = tmp_path / "event.json"
    event.write_text(
        json.dumps(
            {
                "issue": {"number": 7},
                "comment": {"body": "/spa accept direct-id", "user": {"login": "alice"}},
            }
        )
    )
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(event))

    adapter = GitHubRemediationAdapter(
        repo_root=tmp_path, token="t", repository="org/repo", client=_no_call_client()
    )

    assert adapter.get_accept_event().finding_id == "direct-id"


def test_explicit_finding_id_overrides_the_webhook_comment(tmp_path, monkeypatch):
    event = tmp_path / "event.json"
    event.write_text(
        json.dumps({"issue": {"number": 7}, "comment": {"body": "/spa accept abc123"}})
    )
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(event))

    adapter = GitHubRemediationAdapter(
        repo_root=tmp_path,
        token="t",
        repository="org/repo",
        finding_id="explicit-id",
        client=_no_call_client(),
    )

    assert adapter.get_accept_event().finding_id == "explicit-id"


def test_github_remediation_adapter_trigger_rerun_is_a_noop(tmp_path):
    adapter = GitHubRemediationAdapter(
        repo_root=tmp_path, token="t", repository="org/repo", client=_no_call_client()
    )
    assert adapter.trigger_rerun() is None


def test_github_remediation_adapter_posts_comment_on_stale_patch(tmp_path):
    captured = {}

    def handler(request):
        captured["body"] = request.content
        return httpx.Response(201, json={})

    adapter = GitHubRemediationAdapter(
        repo_root=tmp_path,
        token="t",
        repository="org/repo",
        pr_number="5",
        client=httpx.Client(
            transport=httpx.MockTransport(handler), base_url="https://api.github.com"
        ),
    )

    adapter.post_comment("branch moved")

    assert b"branch moved" in captured["body"]


def test_github_remediation_adapter_post_comment_is_noop_without_pr_number(tmp_path):
    adapter = GitHubRemediationAdapter(
        repo_root=tmp_path, token="t", repository="org/repo", client=_no_call_client()
    )
    adapter.post_comment("branch moved")  # must not raise / must not call the API


def test_gitlab_remediation_adapter_commits_and_pushes_to_the_remote(tmp_path):
    work, remote = _init_repo_with_remote(tmp_path)
    diff_text = _patch_for(work)

    adapter = GitLabRemediationAdapter(
        repo_root=work,
        token="t",
        project_id="123",
        finding_id="abc",
        accepting_user="alice",
        head_sha="irrelevant",
        client=_no_call_client(),
    )
    patch = Patch(finding_id="abc", target_sha="irrelevant", diff_text=diff_text)

    result = adapter.commit_patch(patch, branch="main")

    assert result.sha
    log = subprocess.run(
        ["git", "log", "-1", "--format=%s"],
        cwd=remote,
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    assert "spa-agent" in log


def test_gitlab_remediation_adapter_trigger_rerun_is_a_noop(tmp_path):
    adapter = GitLabRemediationAdapter(
        repo_root=tmp_path, token="t", project_id="123", client=_no_call_client()
    )
    assert adapter.trigger_rerun() is None
