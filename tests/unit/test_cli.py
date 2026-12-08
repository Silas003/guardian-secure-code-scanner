import json
import sys

import pytest

import spa.cli as cli_module
import spa.orchestrator as orchestrator_module
from spa.triage.types import SkillReviewResult


class _StubClient:
    """Confirms anything run through the refute-pass (scanner triage), finds
    nothing on a fresh skill-review pass -- mirrors test_orchestrator.py's
    stub so Sonar/Trivy findings here aren't accidentally suppressed."""

    def run_skill_review(self, system_prompt, user_prompt, skill_names):
        if 'mode="refute"' in user_prompt:
            return SkillReviewResult(findings=[{"x": 1}], input_tokens=0, output_tokens=0)
        return SkillReviewResult(findings=[], input_tokens=0, output_tokens=0)

    def generate_regression_test(self, system_prompt, user_prompt):
        return ""


@pytest.fixture(autouse=True)
def _stub_llm_client(monkeypatch):
    monkeypatch.setattr(orchestrator_module, "build_client", lambda: _StubClient())


def _write_trivy_report(path, target="requirements.txt"):
    path.write_text(
        json.dumps(
            {
                "Results": [
                    {
                        "Target": target,
                        "Vulnerabilities": [
                            {
                                "VulnerabilityID": "CVE-2018-18074",
                                "PkgName": "requests",
                                "Severity": "HIGH",
                            }
                        ],
                    }
                ]
            }
        )
    )


def _run_cli(monkeypatch, argv):
    monkeypatch.setattr(sys, "argv", ["spa-agent", *argv])
    with pytest.raises(SystemExit) as exc_info:
        cli_module.main()
    return exc_info.value.code


def test_unconfigured_repo_defaults_to_shadow_mode_and_never_fails(tmp_path, monkeypatch):
    (tmp_path / "requirements.txt").write_text("requests==2.6.0\n")
    _write_trivy_report(tmp_path / "trivy.json")

    exit_code = _run_cli(
        monkeypatch,
        [
            "review",
            "--repo",
            str(tmp_path),
            "--mode",
            "full",
            "--trivy-report",
            str(tmp_path / "trivy.json"),
        ],
    )

    assert exit_code == 0


def test_explicit_rollout_mode_flag_overrides_shadow_default(tmp_path, monkeypatch):
    (tmp_path / "requirements.txt").write_text("requests==2.6.0\n")
    _write_trivy_report(tmp_path / "trivy.json")

    exit_code = _run_cli(
        monkeypatch,
        [
            "review",
            "--repo",
            str(tmp_path),
            "--mode",
            "full",
            "--trivy-report",
            str(tmp_path / "trivy.json"),
            "--rollout-mode",
            "blocking",
        ],
    )

    assert exit_code == 1


def test_spa_yml_blocking_mode_is_honored_without_a_cli_flag(tmp_path, monkeypatch):
    (tmp_path / "requirements.txt").write_text("requests==2.6.0\n")
    (tmp_path / ".spa.yml").write_text("rollout_mode: blocking\nfail_on: high\n")
    _write_trivy_report(tmp_path / "trivy.json")

    exit_code = _run_cli(
        monkeypatch,
        [
            "review",
            "--repo",
            str(tmp_path),
            "--mode",
            "full",
            "--trivy-report",
            str(tmp_path / "trivy.json"),
        ],
    )

    assert exit_code == 1


class _RecordingAdapter:
    calls: list[str] = []

    def __init__(self):
        type(self).calls = []

    def get_run_mode(self):
        return "full"

    def post_review_comments(self, findings, decision, rollout_mode=None):
        type(self).calls.append("post_review_comments")

    def upload_sarif(self, sarif_doc):
        type(self).calls.append("upload_sarif")

    def post_job_summary(self, summary):
        type(self).calls.append("post_job_summary")

    def post_comment(self, body):
        type(self).calls.append("post_comment")


class _ForkAdapter(_RecordingAdapter):
    is_fork = True


def test_fork_pr_is_refused_and_fails_open_in_shadow_mode(tmp_path, monkeypatch):
    (tmp_path / "requirements.txt").write_text("requests==2.6.0\n")
    monkeypatch.setattr("spa.adapters.github.GitHubAdapter", _ForkAdapter)

    exit_code = _run_cli(
        monkeypatch,
        [
            "review",
            "--repo",
            str(tmp_path),
            "--platform",
            "github",
            "--mode",
            "full",
            "--rollout-mode",
            "shadow",
        ],
    )

    assert exit_code == 0
    # A warning job summary is posted (so the skip is visible), but the
    # reviewer itself never ran -- no review comments or SARIF upload.
    assert _ForkAdapter.calls == ["post_job_summary"]


def test_fork_pr_fails_closed_in_blocking_mode(tmp_path, monkeypatch):
    (tmp_path / "requirements.txt").write_text("requests==2.6.0\n")
    monkeypatch.setattr("spa.adapters.github.GitHubAdapter", _ForkAdapter)

    exit_code = _run_cli(
        monkeypatch,
        [
            "review",
            "--repo",
            str(tmp_path),
            "--platform",
            "github",
            "--mode",
            "full",
            "--rollout-mode",
            "blocking",
        ],
    )

    assert exit_code == 2


def test_fork_pr_runs_normally_when_opted_in_via_spa_yml(tmp_path, monkeypatch):
    (tmp_path / "requirements.txt").write_text("requests==2.6.0\n")
    (tmp_path / ".spa.yml").write_text("rollout_mode: shadow\nreview_fork_prs: true\n")
    _write_trivy_report(tmp_path / "trivy.json")
    monkeypatch.setattr("spa.adapters.github.GitHubAdapter", _ForkAdapter)

    exit_code = _run_cli(
        monkeypatch,
        [
            "review",
            "--repo",
            str(tmp_path),
            "--platform",
            "github",
            "--mode",
            "full",
            "--trivy-report",
            str(tmp_path / "trivy.json"),
        ],
    )

    assert exit_code == 0
    assert (tmp_path / "spa-audit.json").exists()


def test_diff_mode_in_ci_uses_adapter_base_sha_to_find_changed_files(tmp_path, monkeypatch):
    # Reproduces the real bug: without wiring adapter.base_sha through,
    # diff mode in a GitHub Action had no base ref, so `git diff HEAD`
    # against a clean checkout was always empty -- every PR silently
    # produced zero findings, not an error.
    import subprocess

    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=tmp_path, check=True)
    subprocess.run(["git", "config", "user.name", "T"], cwd=tmp_path, check=True)
    (tmp_path / "app.py").write_text("x = 1\n")
    subprocess.run(["git", "add", "app.py"], cwd=tmp_path, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=tmp_path, check=True)
    base_sha = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=tmp_path, check=True, capture_output=True, text=True
    ).stdout.strip()

    (tmp_path / "config").mkdir()
    (tmp_path / "config" / "settings.py").write_text("x = 1\n")
    subprocess.run(["git", "add", "config/settings.py"], cwd=tmp_path, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "add file"], cwd=tmp_path, check=True)

    class _DiffAdapter(_RecordingAdapter):
        def get_run_mode(self):
            return "diff"

    adapter_instance = _DiffAdapter()
    adapter_instance.base_sha = base_sha
    monkeypatch.setattr("spa.adapters.github.GitHubAdapter", lambda: adapter_instance)

    exit_code = _run_cli(
        monkeypatch,
        ["review", "--repo", str(tmp_path), "--platform", "github", "--rollout-mode", "shadow"],
    )

    assert exit_code == 0
    audit = json.loads((tmp_path / "spa-audit.json").read_text())
    assert audit["file_count"] == 1  # only the newly-added file, not the whole repo


def _init_git_repo_with_head_message(tmp_path, message):
    import subprocess

    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=tmp_path, check=True)
    subprocess.run(["git", "config", "user.name", "T"], cwd=tmp_path, check=True)
    (tmp_path / "app.py").write_text("x = 1\n")
    subprocess.run(["git", "add", "app.py"], cwd=tmp_path, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=tmp_path, check=True)
    base_sha = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=tmp_path, check=True, capture_output=True, text=True
    ).stdout.strip()
    (tmp_path / "fixed.py").write_text("x = 2\n")
    subprocess.run(["git", "add", "fixed.py"], cwd=tmp_path, check=True)
    subprocess.run(["git", "commit", "-q", "-m", message], cwd=tmp_path, check=True)
    return base_sha


class _DiffAdapter(_RecordingAdapter):
    def __init__(self, base_sha):
        super().__init__()
        self.base_sha = base_sha

    def get_run_mode(self):
        return "diff"


def test_remediation_commit_skips_review_and_stays_blocked_in_blocking_mode(tmp_path, monkeypatch):
    message = (
        "spa-agent: apply accepted fix for finding abc123\n\n"
        "Spa-Finding-Id: abc123\nSpa-Finding-Version: unknown\nSpa-Finding-Accepted-By: alice"
    )
    base_sha = _init_git_repo_with_head_message(tmp_path, message)
    adapter_instance = _DiffAdapter(base_sha)
    monkeypatch.setattr("spa.adapters.github.GitHubAdapter", lambda: adapter_instance)

    exit_code = _run_cli(
        monkeypatch,
        ["review", "--repo", str(tmp_path), "--platform", "github", "--rollout-mode", "blocking"],
    )

    assert exit_code == 1
    assert _DiffAdapter.calls == ["post_job_summary"]


def test_remediation_commit_skips_review_and_passes_open_in_shadow_mode(tmp_path, monkeypatch):
    message = "spa-agent: apply accepted fix for finding abc123\n\nSpa-Finding-Id: abc123"
    base_sha = _init_git_repo_with_head_message(tmp_path, message)
    adapter_instance = _DiffAdapter(base_sha)
    monkeypatch.setattr("spa.adapters.github.GitHubAdapter", lambda: adapter_instance)

    exit_code = _run_cli(
        monkeypatch,
        ["review", "--repo", str(tmp_path), "--platform", "github", "--rollout-mode", "shadow"],
    )

    assert exit_code == 0
    assert _DiffAdapter.calls == ["post_job_summary"]


def test_ordinary_commit_message_runs_review_normally(tmp_path, monkeypatch):
    base_sha = _init_git_repo_with_head_message(tmp_path, "a normal human commit")
    adapter_instance = _DiffAdapter(base_sha)
    monkeypatch.setattr("spa.adapters.github.GitHubAdapter", lambda: adapter_instance)

    exit_code = _run_cli(
        monkeypatch,
        ["review", "--repo", str(tmp_path), "--platform", "github", "--rollout-mode", "blocking"],
    )

    assert exit_code == 0
    assert "post_review_comments" in _DiffAdapter.calls


def test_shadow_mode_posts_nothing_via_platform_adapter(tmp_path, monkeypatch):
    (tmp_path / "requirements.txt").write_text("requests==2.6.0\n")
    _write_trivy_report(tmp_path / "trivy.json")
    monkeypatch.setattr("spa.adapters.github.GitHubAdapter", _RecordingAdapter)

    exit_code = _run_cli(
        monkeypatch,
        [
            "review",
            "--repo",
            str(tmp_path),
            "--platform",
            "github",
            "--mode",
            "full",
            "--trivy-report",
            str(tmp_path / "trivy.json"),
            "--rollout-mode",
            "shadow",
        ],
    )

    assert exit_code == 0
    assert _RecordingAdapter.calls == []
    assert (tmp_path / "spa-audit.json").exists()


def test_advisory_mode_posts_via_platform_adapter_but_never_fails(tmp_path, monkeypatch):
    (tmp_path / "requirements.txt").write_text("requests==2.6.0\n")
    _write_trivy_report(tmp_path / "trivy.json")
    monkeypatch.setattr("spa.adapters.github.GitHubAdapter", _RecordingAdapter)

    exit_code = _run_cli(
        monkeypatch,
        [
            "review",
            "--repo",
            str(tmp_path),
            "--platform",
            "github",
            "--mode",
            "full",
            "--trivy-report",
            str(tmp_path / "trivy.json"),
            "--rollout-mode",
            "advisory",
        ],
    )

    assert exit_code == 0
    assert set(_RecordingAdapter.calls) == {
        "post_review_comments",
        "upload_sarif",
        "post_job_summary",
    }


def test_sarif_upload_failure_does_not_crash_the_run(tmp_path, monkeypatch, capsys):
    # e.g. a private repo without GitHub Advanced Security 403s on SARIF
    # upload -- that must not take down comment-posting or crash the process.
    class _SarifFailsAdapter(_RecordingAdapter):
        def upload_sarif(self, sarif_doc):
            type(self).calls.append("upload_sarif")
            raise RuntimeError("403 Advanced Security is not enabled for this repository")

    (tmp_path / "requirements.txt").write_text("requests==2.6.0\n")
    _write_trivy_report(tmp_path / "trivy.json")
    monkeypatch.setattr("spa.adapters.github.GitHubAdapter", _SarifFailsAdapter)

    exit_code = _run_cli(
        monkeypatch,
        [
            "review",
            "--repo",
            str(tmp_path),
            "--platform",
            "github",
            "--mode",
            "full",
            "--trivy-report",
            str(tmp_path / "trivy.json"),
            "--rollout-mode",
            "advisory",
        ],
    )

    assert exit_code == 0
    assert set(_SarifFailsAdapter.calls) == {
        "post_review_comments",
        "upload_sarif",
        "post_job_summary",
    }
    assert "upload_sarif failed" in capsys.readouterr().err


def test_blocking_mode_posts_and_gates(tmp_path, monkeypatch):
    (tmp_path / "requirements.txt").write_text("requests==2.6.0\n")
    _write_trivy_report(tmp_path / "trivy.json")
    monkeypatch.setattr("spa.adapters.github.GitHubAdapter", _RecordingAdapter)

    exit_code = _run_cli(
        monkeypatch,
        [
            "review",
            "--repo",
            str(tmp_path),
            "--platform",
            "github",
            "--mode",
            "full",
            "--trivy-report",
            str(tmp_path / "trivy.json"),
            "--rollout-mode",
            "blocking",
        ],
    )

    assert exit_code == 1
    assert "post_review_comments" in _RecordingAdapter.calls


def test_commit_baseline_flag_pushes_the_baseline_to_the_remote(tmp_path, monkeypatch):
    import subprocess

    remote = tmp_path / "remote.git"
    subprocess.run(["git", "init", "-q", "--bare", str(remote)], check=True)
    subprocess.run(["git", "symbolic-ref", "HEAD", "refs/heads/main"], cwd=remote, check=True)
    work = tmp_path / "work"
    work.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=work, check=True)
    subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=work, check=True)
    subprocess.run(["git", "config", "user.name", "T"], cwd=work, check=True)
    (work / "requirements.txt").write_text("requests==2.6.0\n")
    subprocess.run(["git", "add", "requirements.txt"], cwd=work, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=work, check=True)
    subprocess.run(["git", "branch", "-M", "main"], cwd=work, check=True)
    subprocess.run(["git", "remote", "add", "origin", str(remote)], cwd=work, check=True)
    subprocess.run(["git", "push", "-q", "origin", "main"], cwd=work, check=True)
    _write_trivy_report(work / "trivy.json")

    exit_code = _run_cli(
        monkeypatch,
        [
            "review",
            "--repo",
            str(work),
            "--mode",
            "full",
            "--trivy-report",
            str(work / "trivy.json"),
            "--rollout-mode",
            "shadow",
            "--commit-baseline",
            "--baseline-branch",
            "main",
        ],
    )

    assert exit_code == 0
    log = subprocess.run(
        ["git", "log", "-1", "--format=%s"],
        cwd=remote,
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    assert "spa-agent: update findings baseline" in log


def test_unwritable_json_out_does_not_crash_the_run(tmp_path, monkeypatch):
    (tmp_path / "requirements.txt").write_text("requests==2.6.0\n")
    _write_trivy_report(tmp_path / "trivy.json")
    unwritable = tmp_path / "no" / "such" / "dir" / "result.json"

    exit_code = _run_cli(
        monkeypatch,
        [
            "review",
            "--repo",
            str(tmp_path),
            "--mode",
            "full",
            "--trivy-report",
            str(tmp_path / "trivy.json"),
            "--rollout-mode",
            "blocking",
            "--json-out",
            str(unwritable),
        ],
    )

    assert exit_code == 1  # the real policy decision (blocking finding) still stands


def test_eval_subcommand_reports_client_error_cleanly(monkeypatch, capsys):
    import spa.triage.factory as factory_module

    class _FailingClient:
        def run_skill_review(self, system_prompt, user_prompt, skill_names):
            raise RuntimeError("Anthropic authentication failed.")

    monkeypatch.setattr(factory_module, "build_client", lambda: _FailingClient())

    exit_code = _run_cli(monkeypatch, ["eval"])

    assert exit_code == 2
    err = capsys.readouterr().err
    assert "spa-agent: error:" in err


def test_eval_subcommand_runs_harness_and_prints_report(monkeypatch, capsys):
    import spa.triage.factory as factory_module

    class _StubEvalClient:
        def run_skill_review(self, system_prompt, user_prompt, skill_names):
            return SkillReviewResult(findings=[], input_tokens=1, output_tokens=1)

    monkeypatch.setattr(factory_module, "build_client", lambda: _StubEvalClient())

    exit_code = _run_cli(monkeypatch, ["eval"])

    assert exit_code == 0
    out = capsys.readouterr().out
    assert '"precision"' in out


def test_require_evidence_flag_overrides_in_either_direction():
    import argparse

    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers(dest="command")
    cli_module._add_review_parser(subparsers)

    assert parser.parse_args(["review"]).require_evidence is None
    assert parser.parse_args(["review", "--require-evidence"]).require_evidence is True
    assert parser.parse_args(["review", "--no-require-evidence"]).require_evidence is False


def test_cli_flag_overrides_spa_yml(tmp_path, monkeypatch):
    (tmp_path / "requirements.txt").write_text("requests==2.6.0\n")
    (tmp_path / ".spa.yml").write_text("rollout_mode: blocking\nfail_on: high\n")
    _write_trivy_report(tmp_path / "trivy.json")

    exit_code = _run_cli(
        monkeypatch,
        [
            "review",
            "--repo",
            str(tmp_path),
            "--mode",
            "full",
            "--trivy-report",
            str(tmp_path / "trivy.json"),
            "--rollout-mode",
            "shadow",
        ],
    )

    assert exit_code == 0


def test_internal_error_fails_open_in_shadow_mode(tmp_path, monkeypatch):
    (tmp_path / "requirements.txt").write_text("requests==2.6.0\n")

    exit_code = _run_cli(
        monkeypatch,
        [
            "review",
            "--repo",
            str(tmp_path),
            "--mode",
            "full",
            "--sonar-report",
            str(tmp_path / "missing-sonar.json"),  # triggers a RuntimeError
            "--rollout-mode",
            "shadow",
        ],
    )

    assert exit_code == 0


def test_internal_error_fails_open_in_advisory_mode(tmp_path, monkeypatch):
    (tmp_path / "requirements.txt").write_text("requests==2.6.0\n")

    exit_code = _run_cli(
        monkeypatch,
        [
            "review",
            "--repo",
            str(tmp_path),
            "--mode",
            "full",
            "--sonar-report",
            str(tmp_path / "missing-sonar.json"),
            "--rollout-mode",
            "advisory",
        ],
    )

    assert exit_code == 0


def test_internal_error_fails_closed_in_blocking_mode(tmp_path, monkeypatch):
    (tmp_path / "requirements.txt").write_text("requests==2.6.0\n")

    exit_code = _run_cli(
        monkeypatch,
        [
            "review",
            "--repo",
            str(tmp_path),
            "--mode",
            "full",
            "--sonar-report",
            str(tmp_path / "missing-sonar.json"),
            "--rollout-mode",
            "blocking",
        ],
    )

    assert exit_code == 2


def test_internal_error_posts_a_warning_job_summary_via_adapter(tmp_path, monkeypatch):
    class _WarningRecordingAdapter(_RecordingAdapter):
        summaries: list[str] = []

        def __init__(self):
            super().__init__()
            type(self).summaries = []

        def post_job_summary(self, summary):
            type(self).summaries.append(summary)

    monkeypatch.setattr("spa.adapters.github.GitHubAdapter", _WarningRecordingAdapter)
    (tmp_path / "requirements.txt").write_text("requests==2.6.0\n")

    exit_code = _run_cli(
        monkeypatch,
        [
            "review",
            "--repo",
            str(tmp_path),
            "--platform",
            "github",
            "--mode",
            "full",
            "--sonar-report",
            str(tmp_path / "missing-sonar.json"),
            "--rollout-mode",
            "shadow",
        ],
    )

    assert exit_code == 0
    assert any("could not complete" in s for s in _WarningRecordingAdapter.summaries)


def test_internal_error_handler_survives_post_job_summary_itself_failing(tmp_path, monkeypatch):
    # Reproduces the real failure: run_review raises RuntimeError, and the
    # fail-open/fail-closed handler's own attempt to post a warning summary
    # also fails (e.g. a permission error) -- must not crash the process.
    class _SummaryFailsAdapter(_RecordingAdapter):
        def post_job_summary(self, summary):
            raise PermissionError("Permission denied")

    monkeypatch.setattr("spa.adapters.github.GitHubAdapter", _SummaryFailsAdapter)
    (tmp_path / "requirements.txt").write_text("requests==2.6.0\n")

    exit_code = _run_cli(
        monkeypatch,
        [
            "review",
            "--repo",
            str(tmp_path),
            "--platform",
            "github",
            "--mode",
            "full",
            "--sonar-report",
            str(tmp_path / "missing-sonar.json"),
            "--rollout-mode",
            "shadow",
        ],
    )

    assert exit_code == 0  # still fails open despite the secondary failure


def test_broken_spa_yml_fails_open_by_default_instead_of_crashing(tmp_path, monkeypatch):
    # Before this was wired through fail-open/fail-closed, a typo'd .spa.yml
    # was an uncaught ValidationError regardless of rollout_mode -- now it
    # degrades like any other internal error, falling back to the same
    # "shadow" default an unconfigured repo gets.
    (tmp_path / "requirements.txt").write_text("requests==2.6.0\n")
    (tmp_path / ".spa.yml").write_text("fail_on: extreme\n")

    exit_code = _run_cli(monkeypatch, ["review", "--repo", str(tmp_path), "--mode", "full"])

    assert exit_code == 0


def test_broken_spa_yml_fails_closed_when_blocking_is_explicit(tmp_path, monkeypatch):
    # Config failed to load, so its own rollout_mode can't be read -- an
    # explicit --rollout-mode flag is still honored for the fail-closed
    # decision.
    (tmp_path / "requirements.txt").write_text("requests==2.6.0\n")
    (tmp_path / ".spa.yml").write_text("fail_on: extreme\n")

    exit_code = _run_cli(
        monkeypatch,
        ["review", "--repo", str(tmp_path), "--mode", "full", "--rollout-mode", "blocking"],
    )

    assert exit_code == 2


def test_missing_platform_env_var_fails_open_instead_of_a_bare_traceback(tmp_path, monkeypatch):
    monkeypatch.delenv("GITHUB_REPOSITORY", raising=False)
    (tmp_path / "requirements.txt").write_text("requests==2.6.0\n")

    exit_code = _run_cli(
        monkeypatch,
        [
            "review",
            "--repo",
            str(tmp_path),
            "--platform",
            "github",
            "--mode",
            "full",
            "--rollout-mode",
            "shadow",
        ],
    )

    assert exit_code == 0


def test_lifecycle_subcommand_records_reject_and_acknowledges(tmp_path, monkeypatch):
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
    monkeypatch.setattr("spa.adapters.github.GitHubAdapter", _RecordingAdapter)

    exit_code = _run_cli(
        monkeypatch, ["lifecycle", "--repo", str(tmp_path), "--platform", "github"]
    )

    assert exit_code == 0
    log = json.loads((tmp_path / ".spa-lifecycle.json").read_text())
    assert log[0]["finding_id"] == "abc123"
    assert log[0]["action"] == "reject"
    assert log[0]["user"] == "alice"
    assert "post_comment" in _RecordingAdapter.calls  # acknowledgment posted


def test_lifecycle_subcommand_records_exception_request(tmp_path, monkeypatch):
    event = tmp_path / "event.json"
    event.write_text(
        json.dumps(
            {
                "issue": {"number": 7},
                "comment": {
                    "body": "/spa exception abc123 tracked in JIRA-1",
                    "user": {"login": "alice"},
                },
            }
        )
    )
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(event))
    monkeypatch.setattr("spa.adapters.github.GitHubAdapter", _RecordingAdapter)

    exit_code = _run_cli(
        monkeypatch, ["lifecycle", "--repo", str(tmp_path), "--platform", "github"]
    )

    assert exit_code == 0
    pending = json.loads((tmp_path / ".spa-pending-exceptions.json").read_text())
    assert pending["abc123"]["requested_by"] == "alice"
    assert pending["abc123"]["justification"] == "tracked in JIRA-1"


def test_lifecycle_subcommand_errors_without_a_recognized_command(tmp_path, monkeypatch):
    monkeypatch.delenv("GITHUB_EVENT_PATH", raising=False)
    monkeypatch.setattr("spa.adapters.github.GitHubAdapter", _RecordingAdapter)

    exit_code = _run_cli(
        monkeypatch, ["lifecycle", "--repo", str(tmp_path), "--platform", "github"]
    )

    assert exit_code == 2


def test_version_flag_prints_the_version(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["spa-agent", "--version"])

    with pytest.raises(SystemExit) as exc_info:
        cli_module.main()

    assert exc_info.value.code == 0
    assert "spa-agent 0.1.0" in capsys.readouterr().out


class _FakeStdout:
    def __init__(self, tty: bool):
        self._tty = tty

    def isatty(self) -> bool:
        return self._tty


def test_resolve_color_detects_a_tty(monkeypatch):
    monkeypatch.delenv("NO_COLOR", raising=False)
    monkeypatch.setattr(cli_module.sys, "stdout", _FakeStdout(True))

    assert cli_module._resolve_color(None) is True


def test_resolve_color_is_off_when_stdout_is_not_a_tty(monkeypatch):
    monkeypatch.delenv("NO_COLOR", raising=False)
    monkeypatch.setattr(cli_module.sys, "stdout", _FakeStdout(False))

    assert cli_module._resolve_color(None) is False


def test_resolve_color_honors_no_color(monkeypatch):
    monkeypatch.setenv("NO_COLOR", "1")
    monkeypatch.setattr(cli_module.sys, "stdout", _FakeStdout(True))

    assert cli_module._resolve_color(None) is False


def test_resolve_color_prefers_an_explicit_flag(monkeypatch):
    monkeypatch.delenv("NO_COLOR", raising=False)
    monkeypatch.setattr(cli_module.sys, "stdout", _FakeStdout(True))

    assert cli_module._resolve_color(True) is True
    assert cli_module._resolve_color(False) is False


def test_no_color_flag_strips_ansi_from_piped_output(tmp_path, monkeypatch, capsys):
    (tmp_path / "requirements.txt").write_text("requests==2.6.0\n")
    _write_trivy_report(tmp_path / "trivy.json")

    _run_cli(
        monkeypatch,
        [
            "review",
            "--repo",
            str(tmp_path),
            "--mode",
            "full",
            "--trivy-report",
            str(tmp_path / "trivy.json"),
            "--no-color",
        ],
    )

    assert "\033[" not in capsys.readouterr().out


def test_format_json_prints_the_machine_readable_report(tmp_path, monkeypatch, capsys):
    (tmp_path / "requirements.txt").write_text("requests==2.6.0\n")
    _write_trivy_report(tmp_path / "trivy.json")

    _run_cli(
        monkeypatch,
        [
            "review",
            "--repo",
            str(tmp_path),
            "--mode",
            "full",
            "--trivy-report",
            str(tmp_path / "trivy.json"),
            "--format",
            "json",
        ],
    )

    out = capsys.readouterr().out
    assert '"decision"' in out
    assert '"findings"' in out
    assert "Security Pipeline Agent" not in out


def test_format_text_with_no_color_prints_plain_text(tmp_path, monkeypatch, capsys):
    (tmp_path / "requirements.txt").write_text("requests==2.6.0\n")
    _write_trivy_report(tmp_path / "trivy.json")

    _run_cli(
        monkeypatch,
        [
            "review",
            "--repo",
            str(tmp_path),
            "--mode",
            "full",
            "--trivy-report",
            str(tmp_path / "trivy.json"),
            "--format",
            "text",
            "--no-color",
        ],
    )

    out = capsys.readouterr().out
    assert "\033[" not in out
    assert "Security Pipeline Agent" in out


def test_quiet_suppresses_progress_lines(tmp_path, monkeypatch, capsys):
    (tmp_path / "requirements.txt").write_text("requests==2.6.0\n")
    _write_trivy_report(tmp_path / "trivy.json")

    _run_cli(
        monkeypatch,
        [
            "review",
            "--repo",
            str(tmp_path),
            "--mode",
            "full",
            "--trivy-report",
            str(tmp_path / "trivy.json"),
            "--quiet",
        ],
    )

    out = capsys.readouterr().out
    assert "Scanning: Trivy" not in out
    assert "Security Pipeline Agent" in out


def test_review_writes_findings_and_blocking_counts_to_github_output(tmp_path, monkeypatch):
    output_path = tmp_path / "github-output"
    monkeypatch.setenv("GITHUB_OUTPUT", str(output_path))
    (tmp_path / "requirements.txt").write_text("requests==2.6.0\n")
    _write_trivy_report(tmp_path / "trivy.json")

    exit_code = _run_cli(
        monkeypatch,
        [
            "review",
            "--repo",
            str(tmp_path),
            "--mode",
            "full",
            "--trivy-report",
            str(tmp_path / "trivy.json"),
            "--rollout-mode",
            "blocking",
        ],
    )

    assert exit_code == 1
    output = output_path.read_text()
    assert "passed=false" in output
    assert "findings-count=1" in output
    assert "blocking-count=1" in output
