from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

EXCLUDED_DIR_NAMES = {
    ".git",
    "node_modules",
    "vendor",
    "dist",
    "build",
    ".venv",
    "venv",
    "__pycache__",
    ".idea",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    "egg-info",
}
MAX_FILE_BYTES_DEFAULT = 60_000
# When a scan is capped below the full tree size, these make sure manifests,
# IaC, and auth/crypto-looking paths are reviewed before an arbitrary
# alphabetical prefix of the tree (e.g. go.mod/Dockerfile over some unrelated
# "aaa_helpers.go" that just happens to sort first).
SENSITIVE_PATH_HINTS = (
    "auth",
    "login",
    "session",
    "crypto",
    "secret",
    "credential",
    "token",
    "jwt",
    "security",
    "guard",
    "config",
    "settings",
    "admin",
    "payment",
)
BINARY_LIKE_EXTENSIONS = {
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".ico",
    ".pdf",
    ".zip",
    ".tar",
    ".gz",
    ".woff",
    ".woff2",
    ".ttf",
    ".eot",
    ".mp4",
    ".mp3",
    ".wasm",
    ".so",
    ".dylib",
    ".dll",
    ".class",
    ".jar",
    ".pyc",
    ".lock",
}


@dataclass(frozen=True)
class ScanResult:
    included: list[str] = field(default_factory=list)
    skipped: list[tuple[str, str]] = field(default_factory=list)  # (path, reason)


def _is_excluded_dir(path: Path) -> bool:
    return any(part in EXCLUDED_DIR_NAMES for part in path.parts)


def _priority_sort_key(rel_path: str) -> tuple[int, str]:
    """Lower tier sorts first. Tier 0: root-level files (manifests, Dockerfiles,
    go.mod, etc. commonly live here). Tier 1: paths that look security-relevant
    by name. Tier 2: everything else, alphabetical within each tier."""
    is_root = "/" not in rel_path
    looks_sensitive = any(hint in rel_path.lower() for hint in SENSITIVE_PATH_HINTS)
    if is_root:
        tier = 0
    elif looks_sensitive:
        tier = 1
    else:
        tier = 2
    return (tier, rel_path)


def _run_git(repo_root: Path, args: list[str]) -> str:
    result = subprocess.run(
        ["git", *args],
        cwd=repo_root,
        capture_output=True,
        text=True,
        check=True,
    )
    return result.stdout


def collect_full_tree(
    repo_root: Path, max_files: int, max_file_bytes: int = MAX_FILE_BYTES_DEFAULT
) -> ScanResult:
    """Raw filesystem walk — includes untracked and gitignored files. Only use
    this directly when the target isn't a git repo; prefer
    collect_reviewable_files otherwise (DESIGN.md §8: don't send local-only
    secrets/credentials to an LLM provider just because they're on disk)."""
    candidates: list[Path] = []
    for path in repo_root.rglob("*"):
        if not path.is_file():
            continue
        rel = path.relative_to(repo_root)
        if _is_excluded_dir(rel):
            continue
        if path.suffix.lower() in BINARY_LIKE_EXTENSIONS:
            continue
        candidates.append(path)
    candidates.sort(key=lambda p: _priority_sort_key(str(p.relative_to(repo_root))))

    included: list[str] = []
    skipped: list[tuple[str, str]] = []
    for path in candidates:
        rel = str(path.relative_to(repo_root))
        if len(included) >= max_files:
            skipped.append((rel, f"max_files cap ({max_files}) reached"))
            continue
        try:
            if path.stat().st_size > max_file_bytes:
                skipped.append((rel, f"file exceeds {max_file_bytes} byte cap"))
                continue
        except OSError:
            continue
        included.append(rel)
    return ScanResult(included=included, skipped=skipped)


def collect_git_tracked_files(
    repo_root: Path, max_files: int, max_file_bytes: int = MAX_FILE_BYTES_DEFAULT
) -> tuple[ScanResult, bool]:
    """Enumerates via `git ls-files` so full-mode only ever reads content a
    human already chose to commit — gitignored local secrets (.env, *.key,
    credentials, etc.) are never read or sent to the LLM provider, while an
    *actually committed* secret is still visible to the `secrets` skill, which
    is exactly the mistake it exists to catch. Falls back to a raw filesystem
    walk if the target isn't a git repo (second return value: True if git
    enumeration was used, False if it fell back to the raw walk)."""
    try:
        output = _run_git(repo_root, ["ls-files"])
    except (subprocess.CalledProcessError, FileNotFoundError):
        return collect_full_tree(repo_root, max_files, max_file_bytes), False

    candidates = sorted(
        (line.strip() for line in output.splitlines() if line.strip()),
        key=_priority_sort_key,
    )

    included: list[str] = []
    skipped: list[tuple[str, str]] = []
    for rel in candidates:
        rel_path = Path(rel)
        if _is_excluded_dir(rel_path):
            continue
        path = repo_root / rel_path
        if not path.is_file():
            continue
        if rel_path.suffix.lower() in BINARY_LIKE_EXTENSIONS:
            continue
        if len(included) >= max_files:
            skipped.append((rel, f"max_files cap ({max_files}) reached"))
            continue
        try:
            if path.stat().st_size > max_file_bytes:
                skipped.append((rel, f"file exceeds {max_file_bytes} byte cap"))
                continue
        except OSError:
            continue
        included.append(rel)
    return ScanResult(included=included, skipped=skipped), True


def get_changed_files(repo_root: Path, base: str | None) -> list[str]:
    diff_range = [f"{base}...HEAD"] if base else ["HEAD"]
    output = _run_git(repo_root, ["diff", "--name-only", *diff_range])
    return [line.strip() for line in output.splitlines() if line.strip()]


def get_diff_by_file(repo_root: Path, base: str | None) -> dict[str, str]:
    diff_range = [f"{base}...HEAD"] if base else ["HEAD"]
    output = _run_git(repo_root, ["diff", "--unified=10", *diff_range])
    chunks: dict[str, str] = {}
    current_path: str | None = None
    current_lines: list[str] = []
    header_re = re.compile(r"^diff --git a/(.+) b/(.+)$")
    for line in output.splitlines():
        match = header_re.match(line)
        if match:
            if current_path is not None:
                chunks[current_path] = "\n".join(current_lines)
            current_path = match.group(2)
            current_lines = [line]
        elif current_path is not None:
            current_lines.append(line)
    if current_path is not None:
        chunks[current_path] = "\n".join(current_lines)
    return chunks


def read_file_capped(path: Path, max_bytes: int = MAX_FILE_BYTES_DEFAULT) -> tuple[str, bool]:
    try:
        data = path.read_bytes()
    except OSError:
        return "", False
    truncated = len(data) > max_bytes
    data = data[:max_bytes]
    try:
        return data.decode("utf-8", errors="replace"), truncated
    except Exception:
        return "", False


def read_line(path: Path, line: int) -> str:
    """Best-effort single-line read, for attaching a code snippet to a
    line-numbered finding reported by an external scanner (Sonar/Trivy) that
    doesn't include one itself."""
    text, _ = read_file_capped(path)
    lines = text.splitlines()
    if 1 <= line <= len(lines):
        return lines[line - 1].strip()
    return ""


def get_head_sha(repo_root: Path) -> str:
    try:
        return _run_git(repo_root, ["rev-parse", "HEAD"]).strip()
    except (subprocess.CalledProcessError, FileNotFoundError):
        return ""


def get_head_commit_message(repo_root: Path) -> str:
    try:
        return _run_git(repo_root, ["log", "-1", "--format=%B", "HEAD"])
    except (subprocess.CalledProcessError, FileNotFoundError):
        return ""
