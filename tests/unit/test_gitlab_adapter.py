import json

import httpx

from spa.adapters.gitlab import DEFAULT_GITLAB_API_BASE, GitLabAdapter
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


def _adapter(handler, tmp_path, **overrides):
    client = httpx.Client(transport=httpx.MockTransport(handler), base_url=DEFAULT_GITLAB_API_BASE)
    defaults = dict(
        token="t",
        project_id="123",
        mr_iid=7,
        sha="abc123",
        pipeline_source="merge_request_event",
        sast_report_path=str(tmp_path / "gl-sast-report.json"),
        job_summary_path=str(tmp_path / "summary.md"),
        client=client,
    )
    defaults.update(overrides)
    return GitLabAdapter(**defaults)


def test_base_sha_read_from_predefined_ci_variable(tmp_path, monkeypatch):
    monkeypatch.setenv("CI_MERGE_REQUEST_DIFF_BASE_SHA", "base-sha-123")
    adapter = _adapter(lambda req: httpx.Response(200, json=[]), tmp_path)
    assert adapter.base_sha == "base-sha-123"


def test_base_sha_defaults_none_without_the_env_var(tmp_path, monkeypatch):
    monkeypatch.delenv("CI_MERGE_REQUEST_DIFF_BASE_SHA", raising=False)
    adapter = _adapter(lambda req: httpx.Response(200, json=[]), tmp_path)
    assert adapter.base_sha is None


def test_is_fork_true_when_source_project_differs(tmp_path, monkeypatch):
    monkeypatch.setenv("CI_MERGE_REQUEST_SOURCE_PROJECT_ID", "999")
    adapter = _adapter(lambda req: httpx.Response(200, json=[]), tmp_path, is_fork=None)
    assert adapter.is_fork is True


def test_is_fork_false_when_source_project_matches(tmp_path, monkeypatch):
    monkeypatch.setenv("CI_MERGE_REQUEST_SOURCE_PROJECT_ID", "123")
    adapter = _adapter(lambda req: httpx.Response(200, json=[]), tmp_path, is_fork=None)
    assert adapter.is_fork is False


def test_is_fork_defaults_false_without_the_env_var(tmp_path, monkeypatch):
    monkeypatch.delenv("CI_MERGE_REQUEST_SOURCE_PROJECT_ID", raising=False)
    adapter = _adapter(lambda req: httpx.Response(200, json=[]), tmp_path, is_fork=None)
    assert adapter.is_fork is False


def test_get_run_mode_diff_on_merge_request_event(tmp_path):
    adapter = _adapter(lambda req: httpx.Response(200, json=[]), tmp_path)
    assert adapter.get_run_mode() == "diff"


def test_get_run_mode_full_on_other_pipeline_sources(tmp_path):
    adapter = _adapter(lambda req: httpx.Response(200, json=[]), tmp_path, pipeline_source="push")
    assert adapter.get_run_mode() == "full"


def test_get_diff_maps_fields(tmp_path):
    def handler(request):
        return httpx.Response(
            200,
            json=[
                {"new_path": "a.py", "diff": "@@", "new_file": True, "deleted_file": False},
            ],
        )

    adapter = _adapter(handler, tmp_path)
    diffs = adapter.get_diff()

    assert diffs[0].path == "a.py"
    assert diffs[0].is_new is True


def test_get_diff_returns_empty_without_mr_iid(tmp_path):
    adapter = _adapter(lambda req: httpx.Response(200, json=[]), tmp_path, mr_iid=None)
    assert adapter.get_diff() == []


def test_post_review_comments_posts_new_note_when_none_exists(tmp_path):
    posted = {}

    def handler(request):
        if request.method == "GET" and request.url.path.endswith("/notes"):
            return httpx.Response(200, json=[])
        if request.method == "GET" and request.url.path.endswith("/merge_requests/7"):
            return httpx.Response(200, json={"diff_refs": None})
        if request.method == "POST" and request.url.path.endswith("/notes"):
            posted.setdefault("notes", []).append(json.loads(request.content)["body"])
            return httpx.Response(201, json={"id": 1})
        raise AssertionError(f"unexpected request: {request.method} {request.url}")

    adapter = _adapter(handler, tmp_path)
    finding = _finding()
    adapter.post_review_comments(
        [finding], PolicyDecision(passed=False, blocking_findings=[finding.id])
    )

    assert any("spa-agent:summary" in body for body in posted["notes"])
    assert len(posted["notes"]) == 2  # summary + one inline note (no diff_refs -> plain note)


def test_post_review_comments_uses_discussions_when_diff_refs_available(tmp_path):
    discussion_payload = {}

    def handler(request):
        if request.method == "GET" and request.url.path.endswith("/notes"):
            return httpx.Response(200, json=[])
        if request.method == "GET" and request.url.path.endswith("/merge_requests/7"):
            return httpx.Response(
                200,
                json={
                    "diff_refs": {
                        "base_sha": "base",
                        "start_sha": "start",
                        "head_sha": "head",
                    }
                },
            )
        if request.method == "POST" and request.url.path.endswith("/notes"):
            return httpx.Response(201, json={"id": 1})
        if request.method == "POST" and request.url.path.endswith("/discussions"):
            discussion_payload.update(json.loads(request.content))
            return httpx.Response(201, json={})
        raise AssertionError(f"unexpected request: {request.method} {request.url}")

    adapter = _adapter(handler, tmp_path)
    finding = _finding()
    adapter.post_review_comments([finding], PolicyDecision(passed=True))

    assert discussion_payload["position"]["new_path"] == "api/db.py"
    assert discussion_payload["position"]["base_sha"] == "base"


def test_upload_sarif_writes_to_configured_path(tmp_path):
    adapter = _adapter(lambda req: httpx.Response(200, json=[]), tmp_path)

    adapter.upload_sarif({"version": "2.1.0", "runs": []})

    written = json.loads(adapter.sast_report_path.read_text())
    assert written["version"] == "2.1.0"


def test_post_job_summary_writes_to_artifact_file(tmp_path):
    adapter = _adapter(lambda req: httpx.Response(200, json=[]), tmp_path)

    adapter.post_job_summary("hello world")

    assert adapter.job_summary_path.read_text() == "hello world"


def test_post_job_summary_does_not_raise_on_unwritable_path(tmp_path, capsys):
    adapter = _adapter(
        lambda req: httpx.Response(200, json=[]),
        tmp_path,
        job_summary_path=str(tmp_path / "no" / "such" / "dir" / "summary.md"),
    )

    adapter.post_job_summary("hello world")  # must not raise

    assert "hello world" in capsys.readouterr().out


def test_upload_sarif_does_not_raise_on_unwritable_path(tmp_path):
    adapter = _adapter(
        lambda req: httpx.Response(200, json=[]),
        tmp_path,
        sast_report_path=str(tmp_path / "no" / "such" / "dir" / "report.json"),
    )

    adapter.upload_sarif({"version": "2.1.0", "runs": []})  # must not raise
