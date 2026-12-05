import pytest

from spa.adapters.base import require_env


def test_require_env_returns_the_value_when_set(monkeypatch):
    monkeypatch.setenv("SOME_VAR", "value")
    assert require_env("SOME_VAR") == "value"


def test_require_env_raises_a_clean_runtime_error_when_missing(monkeypatch):
    monkeypatch.delenv("SOME_VAR", raising=False)
    with pytest.raises(RuntimeError, match="SOME_VAR is not set"):
        require_env("SOME_VAR")


def test_github_adapter_raises_a_clean_error_without_github_repository(monkeypatch):
    from spa.adapters.github import GitHubAdapter

    monkeypatch.delenv("GITHUB_REPOSITORY", raising=False)
    with pytest.raises(RuntimeError, match="GITHUB_REPOSITORY is not set"):
        GitHubAdapter()


def test_gitlab_adapter_raises_a_clean_error_without_ci_project_id(monkeypatch):
    from spa.adapters.gitlab import GitLabAdapter

    monkeypatch.delenv("CI_PROJECT_ID", raising=False)
    with pytest.raises(RuntimeError, match="CI_PROJECT_ID is not set"):
        GitLabAdapter()
