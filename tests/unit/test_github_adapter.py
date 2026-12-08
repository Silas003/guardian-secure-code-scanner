import json

import httpx

from spa.adapters.github import GITHUB_API_BASE, GitHubAdapter
from spa.finding import Finding, PolicyDecision


def _finding(**overrides):
    kwargs = dict(
        scanner="llm_skill_review",
        skill="injection",
        rule_id="injection.sqli",
        severity="critical",
        file="api/db.py",
        line_start=5,
        line_end=5,
        message="SQL injection",
        code_snippet="query = '%s' % username",
        run_mode="diff",
    )
    kwargs.update(overrides)
    return Finding.create(**kwargs)


def _adapter(handler, **overrides):
    client = httpx.Client(transport=httpx.MockTransport(handler), base_url=GITHUB_API_BASE)
    defaults = dict(
        token="t",
        repository="org/repo",
        pr_number=42,
        sha="abc123",
        event_name="pull_request",
        client=client,
    )
    defaults.update(overrides)
    return GitHubAdapter(**defaults)


def test_is_fork_true_when_head_repo_differs_from_base_repo(tmp_path, monkeypatch):
    event = tmp_path / "event.json"
    event.write_text(
        json.dumps(
            {
                "pull_request": {
                    "number": 1,
                    "head": {"repo": {"full_name": "attacker/repo"}},
                    "base": {"repo": {"full_name": "org/repo"}},
                }
            }
        )
    )
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(event))

    adapter = _adapter(lambda req: httpx.Response(200, json=[]), is_fork=None, pr_number=None)

    assert adapter.is_fork is True
    assert adapter.pr_number == 1


def test_is_fork_false_when_head_and_base_repo_match(tmp_path, monkeypatch):
    event = tmp_path / "event.json"
    event.write_text(
        json.dumps(
            {
                "pull_request": {
                    "number": 1,
                    "head": {"repo": {"full_name": "org/repo"}},
                    "base": {"repo": {"full_name": "org/repo"}},
                }
            }
        )
    )
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(event))

    adapter = _adapter(lambda req: httpx.Response(200, json=[]), is_fork=None, pr_number=None)

    assert adapter.is_fork is False


def test_base_sha_read_from_the_real_webhook_event(tmp_path, monkeypatch):
    event = tmp_path / "event.json"
    event.write_text(
        json.dumps(
            {
                "pull_request": {
                    "number": 1,
                    "head": {"repo": {"full_name": "org/repo"}},
                    "base": {"repo": {"full_name": "org/repo"}, "sha": "base-sha-123"},
                }
            }
        )
    )
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(event))

    adapter = _adapter(lambda req: httpx.Response(200, json=[]), pr_number=None)

    assert adapter.base_sha == "base-sha-123"


def test_base_sha_defaults_none_without_an_event_path(monkeypatch):
    monkeypatch.delenv("GITHUB_EVENT_PATH", raising=False)
    adapter = _adapter(lambda req: httpx.Response(200, json=[]))
    assert adapter.base_sha is None


def test_explicit_base_sha_overrides_the_webhook_event(tmp_path, monkeypatch):
    event = tmp_path / "event.json"
    event.write_text(json.dumps({"pull_request": {"number": 1, "base": {"sha": "from-webhook"}}}))
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(event))

    adapter = _adapter(lambda req: httpx.Response(200, json=[]), base_sha="explicit-sha")

    assert adapter.base_sha == "explicit-sha"


def test_pr_head_sha_read_from_the_real_webhook_event_not_ambient_github_sha(tmp_path, monkeypatch):
    # GITHUB_SHA for a pull_request event is GitHub's synthetic
    # refs/pull/N/merge commit, not the PR branch's real tip -- pr_head_sha
    # must come from the webhook payload instead, or every patch embedding
    # it looks stale the moment remediate resolves the real head via the API.
    event = tmp_path / "event.json"
    event.write_text(
        json.dumps({"pull_request": {"number": 1, "head": {"sha": "real-branch-tip"}}})
    )
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(event))

    adapter = _adapter(lambda req: httpx.Response(200, json=[]), sha="merge-preview-sha")

    assert adapter.pr_head_sha == "real-branch-tip"
    assert adapter.sha == "merge-preview-sha"  # unchanged -- still used for commit_id/SARIF


def test_pr_head_sha_falls_back_to_sha_without_an_event_path(monkeypatch):
    monkeypatch.delenv("GITHUB_EVENT_PATH", raising=False)
    adapter = _adapter(lambda req: httpx.Response(200, json=[]), sha="abc123")
    assert adapter.pr_head_sha == "abc123"


def test_post_review_comments_embeds_pr_head_sha_in_the_marker_not_ambient_sha(
    tmp_path, monkeypatch
):
    from spa.report.comments import decode_patch_marker

    event = tmp_path / "event.json"
    event.write_text(
        json.dumps({"pull_request": {"number": 42, "head": {"sha": "real-branch-tip"}}})
    )
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(event))

    posted = {}

    def handler(request):
        if request.method == "GET" and request.url.path.endswith("/comments"):
            return httpx.Response(200, json=[])
        if request.method == "POST" and request.url.path.endswith("/comments"):
            return httpx.Response(201, json={"id": 1})
        if request.method == "POST" and request.url.path.endswith("/reviews"):
            posted["review"] = json.loads(request.content)
            return httpx.Response(200, json={})
        raise AssertionError(f"unexpected request: {request.method} {request.url}")

    adapter = _adapter(handler, sha="merge-preview-sha")
    finding = _finding()
    adapter.post_review_comments([finding], PolicyDecision(passed=False))

    marker = decode_patch_marker(posted["review"]["comments"][0]["body"])
    assert marker["target_sha"] == "real-branch-tip"
    assert posted["review"]["commit_id"] == "merge-preview-sha"  # unaffected by the fix


def test_is_fork_defaults_false_without_an_event_path(monkeypatch):
    monkeypatch.delenv("GITHUB_EVENT_PATH", raising=False)
    adapter = _adapter(lambda req: httpx.Response(200, json=[]))
    assert adapter.is_fork is False


def test_get_run_mode_diff_on_pull_request_event():
    adapter = _adapter(lambda req: httpx.Response(200, json=[]), event_name="pull_request")
    assert adapter.get_run_mode() == "diff"


def test_get_run_mode_full_on_other_events():
    adapter = _adapter(lambda req: httpx.Response(200, json=[]), event_name="schedule")
    assert adapter.get_run_mode() == "full"


def test_get_diff_paginates_until_a_short_page():
    calls = []

    def handler(request):
        calls.append(str(request.url))
        page = int(dict(request.url.params)["page"])
        if page == 1:
            items = [
                {"filename": f"f{i}.py", "patch": "@@", "status": "modified"} for i in range(100)
            ]
            return httpx.Response(200, json=items)
        return httpx.Response(200, json=[{"filename": "new.py", "patch": "@@", "status": "added"}])

    adapter = _adapter(handler)
    diffs = adapter.get_diff()

    assert len(diffs) == 101
    assert diffs[-1].is_new is True
    assert len(calls) == 2


def test_get_diff_returns_empty_without_a_pr_number():
    adapter = _adapter(lambda req: httpx.Response(200, json=[]), pr_number=None)
    assert adapter.get_diff() == []


def test_post_review_comments_posts_new_summary_when_none_exists():
    posted = {}

    def handler(request):
        if request.method == "GET" and request.url.path.endswith("/comments"):
            return httpx.Response(200, json=[])
        if request.method == "POST" and request.url.path.endswith("/comments"):
            posted["summary_body"] = json.loads(request.content)["body"]
            return httpx.Response(201, json={"id": 1})
        if request.method == "POST" and request.url.path.endswith("/reviews"):
            posted["review"] = json.loads(request.content)
            return httpx.Response(200, json={})
        raise AssertionError(f"unexpected request: {request.method} {request.url}")

    adapter = _adapter(handler)
    finding = _finding()
    adapter.post_review_comments(
        [finding], PolicyDecision(passed=False, blocking_findings=[finding.id])
    )

    assert "spa-agent:summary" in posted["summary_body"]
    assert posted["review"]["comments"][0]["path"] == "api/db.py"


def test_post_review_comments_passes_rollout_mode_into_the_summary():
    posted = {}

    def handler(request):
        if request.method == "GET" and request.url.path.endswith("/comments"):
            return httpx.Response(200, json=[])
        if request.method == "POST" and request.url.path.endswith("/comments"):
            posted["summary_body"] = json.loads(request.content)["body"]
            return httpx.Response(201, json={"id": 1})
        if request.method == "POST" and request.url.path.endswith("/reviews"):
            return httpx.Response(200, json={})
        raise AssertionError(f"unexpected request: {request.method} {request.url}")

    adapter = _adapter(handler)
    finding = _finding()
    adapter.post_review_comments(
        [finding],
        PolicyDecision(passed=True, blocking_findings=[finding.id]),
        rollout_mode="shadow",
    )

    assert "would block this merge" in posted["summary_body"]


def test_post_review_comments_patches_existing_summary():
    patched = {}

    def handler(request):
        if request.method == "GET" and request.url.path.endswith("/comments"):
            return httpx.Response(200, json=[{"id": 99, "body": "<!-- spa-agent:summary -->\nold"}])
        if request.method == "PATCH":
            patched["id"] = request.url.path.rsplit("/", 1)[-1]
            return httpx.Response(200, json={})
        if request.method == "POST" and request.url.path.endswith("/reviews"):
            return httpx.Response(200, json={})
        raise AssertionError(f"unexpected request: {request.method} {request.url}")

    adapter = _adapter(handler)
    adapter.post_review_comments([], PolicyDecision(passed=True))

    assert patched["id"] == "99"


def test_upload_sarif_posts_gzip_base64_payload():
    captured = {}

    def handler(request):
        captured["body"] = json.loads(request.content)
        return httpx.Response(201, json={})

    adapter = _adapter(handler)
    adapter.upload_sarif({"version": "2.1.0", "runs": []})

    assert captured["body"]["commit_sha"] == "abc123"
    assert "sarif" in captured["body"]


def test_post_job_summary_writes_to_github_step_summary_file(tmp_path, monkeypatch):
    path = tmp_path / "summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(path))
    adapter = _adapter(lambda req: httpx.Response(200, json=[]))

    adapter.post_job_summary("hello world")

    assert "hello world" in path.read_text()


def test_post_job_summary_falls_back_to_stdout_on_permission_error(monkeypatch, capsys):
    # e.g. a non-root container can't write the host-mounted
    # GITHUB_STEP_SUMMARY file -- must not raise.
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", "/no/such/permission/summary.md")
    adapter = _adapter(lambda req: httpx.Response(200, json=[]))

    adapter.post_job_summary("hello world")

    assert "hello world" in capsys.readouterr().out
