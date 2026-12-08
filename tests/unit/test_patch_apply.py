import subprocess

import pytest

from spa.adapters.base import AcceptEvent, Patch
from spa.remediation.patch_apply import apply_and_commit, build_commit_trailer


def _init_repo(repo_root):
    subprocess.run(["git", "init", "-q"], cwd=repo_root, check=True)
    subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=repo_root, check=True)
    subprocess.run(["git", "config", "user.name", "T"], cwd=repo_root, check=True)


def test_apply_and_commit_applies_patch_and_writes_trailer(tmp_path):
    _init_repo(tmp_path)
    (tmp_path / "app.py").write_text("x = 1\n")
    subprocess.run(["git", "add", "app.py"], cwd=tmp_path, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=tmp_path, check=True)

    (tmp_path / "app.py").write_text("x = 2\n")
    diff_text = subprocess.run(
        ["git", "diff"], cwd=tmp_path, check=True, capture_output=True, text=True
    ).stdout
    subprocess.run(["git", "checkout", "--", "app.py"], cwd=tmp_path, check=True)
    assert (tmp_path / "app.py").read_text() == "x = 1\n"

    patch = Patch(finding_id="abc", target_sha="irrelevant", diff_text=diff_text)
    accept_event = AcceptEvent(finding_id="abc", accepting_user="alice", head_sha="irrelevant")

    result = apply_and_commit(tmp_path, patch, accept_event, version="skill-v1")

    assert (tmp_path / "app.py").read_text() == "x = 2\n"
    log = subprocess.run(
        ["git", "log", "-1", "--format=%B"],
        cwd=tmp_path,
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    assert "Spa-Finding-Id: abc" in log
    assert "Spa-Finding-Accepted-By: alice" in log
    assert "Spa-Finding-Version: skill-v1" in log
    assert log.startswith("spa-agent: apply accepted fix for finding abc")
    assert result.sha


def test_apply_and_commit_uses_the_finding_message_as_the_subject_when_present(tmp_path):
    _init_repo(tmp_path)
    (tmp_path / "app.py").write_text("x = 1\n")
    subprocess.run(["git", "add", "app.py"], cwd=tmp_path, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=tmp_path, check=True)

    (tmp_path / "app.py").write_text("x = 2\n")
    diff_text = subprocess.run(
        ["git", "diff"], cwd=tmp_path, check=True, capture_output=True, text=True
    ).stdout
    subprocess.run(["git", "checkout", "--", "app.py"], cwd=tmp_path, check=True)

    patch = Patch(
        finding_id="abc",
        target_sha="irrelevant",
        diff_text=diff_text,
        message="SQL injection in the login handler",
    )
    accept_event = AcceptEvent(finding_id="abc", accepting_user="alice", head_sha="irrelevant")

    apply_and_commit(tmp_path, patch, accept_event)

    log = subprocess.run(
        ["git", "log", "-1", "--format=%B"],
        cwd=tmp_path,
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    assert log.startswith("spa-agent: fix SQL injection in the login handler")
    assert "Spa-Finding-Id: abc" in log


def test_invalid_patch_raises_runtime_error(tmp_path):
    _init_repo(tmp_path)
    (tmp_path / "app.py").write_text("x = 1\n")
    subprocess.run(["git", "add", "app.py"], cwd=tmp_path, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=tmp_path, check=True)

    patch = Patch(finding_id="abc", target_sha="x", diff_text="not a real diff")
    accept_event = AcceptEvent(finding_id="abc", accepting_user="alice", head_sha="x")

    with pytest.raises(RuntimeError, match="patch failed to apply"):
        apply_and_commit(tmp_path, patch, accept_event)

    # the working tree must be left clean -- no stray .spa-pending.patch file
    assert not (tmp_path / ".spa-pending.patch").exists()


def test_build_commit_trailer_contains_required_fields():
    trailer = build_commit_trailer("abc", "v1", "alice")
    assert "Spa-Finding-Id: abc" in trailer
    assert "Spa-Finding-Version: v1" in trailer
    assert "Spa-Finding-Accepted-By: alice" in trailer
