import subprocess

from spa.baseline import commit_and_push_baseline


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


def test_commits_and_pushes_a_new_baseline_file(tmp_path):
    work, remote = _init_repo_with_remote(tmp_path)
    baseline_path = work / ".spa-baseline.json"
    baseline_path.write_text('{"findings": {"abc": "2026-01-01"}}')

    committed, message = commit_and_push_baseline(work, baseline_path, branch="main")

    assert committed is True
    assert "updated and pushed" in message
    log = subprocess.run(
        ["git", "log", "-1", "--format=%s"],
        cwd=remote,
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    assert "spa-agent" in log


def test_no_op_when_baseline_is_unchanged_from_what_is_already_committed(tmp_path):
    work, _ = _init_repo_with_remote(tmp_path)
    baseline_path = work / ".spa-baseline.json"
    baseline_path.write_text('{"findings": {}}')
    subprocess.run(["git", "add", ".spa-baseline.json"], cwd=work, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "seed baseline"], cwd=work, check=True)
    subprocess.run(["git", "push", "-q", "origin", "main"], cwd=work, check=True)

    committed, message = commit_and_push_baseline(work, baseline_path, branch="main")

    assert committed is False
    assert "unchanged" in message


def test_baseline_path_outside_repo_root_is_not_committed(tmp_path):
    work, _ = _init_repo_with_remote(tmp_path)
    outside_path = tmp_path / "elsewhere" / ".spa-baseline.json"
    outside_path.parent.mkdir()
    outside_path.write_text("{}")

    committed, message = commit_and_push_baseline(work, outside_path)

    assert committed is False
    assert "outside the repo root" in message


def test_push_failure_is_reported_not_raised(tmp_path):
    work = tmp_path / "work"
    work.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=work, check=True)
    subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=work, check=True)
    subprocess.run(["git", "config", "user.name", "T"], cwd=work, check=True)
    (work / "app.py").write_text("x = 1\n")
    subprocess.run(["git", "add", "app.py"], cwd=work, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=work, check=True)
    # Deliberately no remote configured -- push must fail.
    baseline_path = work / ".spa-baseline.json"
    baseline_path.write_text('{"findings": {"abc": "2026-01-01"}}')

    committed, message = commit_and_push_baseline(work, baseline_path)

    assert committed is False
    assert "failed" in message
