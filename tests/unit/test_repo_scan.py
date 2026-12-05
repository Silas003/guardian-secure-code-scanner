import subprocess

from spa.repo_scan import collect_full_tree, collect_git_tracked_files


def test_excludes_vendor_and_binary_files(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "app.py").write_text("print('hi')")
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "lib.js").write_text("module.exports = {}")
    (tmp_path / "logo.png").write_bytes(b"\x89PNG\r\n")

    result = collect_full_tree(tmp_path, max_files=10)

    assert result.included == ["src/app.py"]
    assert not any("node_modules" in p for p in result.included)


def test_max_files_cap_reports_skipped(tmp_path):
    for i in range(5):
        (tmp_path / f"file_{i}.py").write_text("x = 1")

    result = collect_full_tree(tmp_path, max_files=2)

    assert len(result.included) == 2
    assert len(result.skipped) == 3
    assert all("max_files cap" in reason for _, reason in result.skipped)


def test_oversized_file_is_skipped(tmp_path):
    (tmp_path / "big.py").write_text("x" * 100)

    result = collect_full_tree(tmp_path, max_files=10, max_file_bytes=50)

    assert result.included == []
    assert result.skipped[0][0] == "big.py"
    assert "byte cap" in result.skipped[0][1]


def _init_git_repo(repo_root) -> None:
    subprocess.run(["git", "init", "-q"], cwd=repo_root, check=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=repo_root, check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=repo_root, check=True)


def test_git_tracked_files_excludes_gitignored_secrets(tmp_path):
    _init_git_repo(tmp_path)
    (tmp_path / "app.py").write_text("print('hi')")
    (tmp_path / ".gitignore").write_text("secret.key\n")
    (tmp_path / "secret.key").write_text("super-secret-local-only-value")
    subprocess.run(["git", "add", "app.py", ".gitignore"], cwd=tmp_path, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=tmp_path, check=True)

    result, used_git = collect_git_tracked_files(tmp_path, max_files=10)

    assert used_git is True
    assert "app.py" in result.included
    assert "secret.key" not in result.included


def test_git_tracked_files_still_includes_committed_secret(tmp_path):
    _init_git_repo(tmp_path)
    (tmp_path / "config.py").write_text("API_KEY = 'oops-committed'")
    subprocess.run(["git", "add", "config.py"], cwd=tmp_path, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=tmp_path, check=True)

    result, used_git = collect_git_tracked_files(tmp_path, max_files=10)

    assert used_git is True
    assert "config.py" in result.included


def test_falls_back_to_full_tree_for_non_git_dir(tmp_path):
    (tmp_path / "app.py").write_text("print('hi')")

    result, used_git = collect_git_tracked_files(tmp_path, max_files=10)

    assert used_git is False
    assert "app.py" in result.included
