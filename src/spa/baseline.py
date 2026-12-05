from __future__ import annotations

import json
import subprocess
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

from spa.finding import Finding

DEFAULT_BASELINE_FILENAME = ".spa-baseline.json"


@dataclass(frozen=True)
class BaselineDiff:
    new: list[Finding] = field(default_factory=list)
    known: list[Finding] = field(default_factory=list)


class Baseline:
    """Tracks previously-seen finding fingerprints across full-scan runs
    (DESIGN.md §6), so a full scan doesn't re-surface the same already-triaged
    issue on pre-existing code every run. Diff mode never consults this --
    it's scoped to full-scan only (IMPLEMENTATION_PLAN.md Phase 2)."""

    def __init__(self, path: Path):
        self.path = Path(path)

    def load(self) -> dict[str, str]:
        """Returns {fingerprint: first_seen_date_iso}. Corrupt or missing
        baseline is treated as empty rather than raised -- a baseline is an
        optimization (don't re-report known issues), not a correctness
        dependency, so losing it should degrade to "everything is new",
        never fail the run."""
        if not self.path.exists():
            return {}
        try:
            data = json.loads(self.path.read_text())
        except json.JSONDecodeError:
            return {}
        findings = data.get("findings") if isinstance(data, dict) else None
        return findings if isinstance(findings, dict) else {}

    def diff(self, findings: list[Finding]) -> BaselineDiff:
        known_ids = self.load()
        new = [f for f in findings if f.id not in known_ids]
        known = [f for f in findings if f.id in known_ids]
        return BaselineDiff(new=new, known=known)

    def save(self, findings: list[Finding], today: date) -> None:
        existing = self.load()
        for f in findings:
            existing.setdefault(f.id, today.isoformat())
        self.path.write_text(json.dumps({"findings": existing}, indent=2, sort_keys=True))


def commit_and_push_baseline(
    repo_root: Path, baseline_path: Path, branch: str | None = None
) -> tuple[bool, str]:
    """Commits and pushes the baseline file if it changed (DESIGN.md §6: "a
    committed .spa-baseline.json"). A full-scan CI job runs on a fresh
    checkout every time -- a baseline that's never committed back is lost
    between runs, silently defeating the entire point of having one (every
    run would see "everything is new" forever). This is a narrow,
    deterministic write (one tool-generated JSON fingerprint file, never an
    LLM-produced patch) -- a fundamentally different risk profile from the
    Remediation job's write path, not a substitute for it.

    Never raises: a baseline-commit failure is reported, not fatal to the
    review run itself. Returns (committed, message)."""
    try:
        rel_path = baseline_path.resolve().relative_to(repo_root.resolve())
    except ValueError:
        return False, f"baseline path {baseline_path} is outside the repo root; not committing"

    try:
        subprocess.run(
            ["git", "add", str(rel_path)],
            cwd=repo_root,
            check=True,
            capture_output=True,
            text=True,
        )
        staged_diff = subprocess.run(
            ["git", "diff", "--cached", "--quiet", "--", str(rel_path)],
            cwd=repo_root,
        )
        if staged_diff.returncode == 0:
            return False, "baseline unchanged; nothing to commit"

        subprocess.run(
            ["git", "commit", "-q", "-m", "spa-agent: update findings baseline"],
            cwd=repo_root,
            check=True,
            capture_output=True,
            text=True,
        )
        push_args = ["git", "push", "-q", "origin"]
        push_args.append(f"HEAD:{branch}" if branch else "HEAD")
        subprocess.run(push_args, cwd=repo_root, check=True, capture_output=True, text=True)
        return True, "baseline updated and pushed"
    except subprocess.CalledProcessError as exc:
        detail = exc.stderr.strip() if exc.stderr else str(exc)
        return False, f"baseline commit/push failed: {detail}"
