from __future__ import annotations

import fnmatch
from pathlib import Path

from spa.skills.loader import Skill, parse_skill_file


def file_matches_skill(file_path: str, skill: Skill) -> bool:
    """Match a repo-relative path against a skill's applies_to globs.

    fnmatch's '*' is a plain wildcard, not a gitignore-style recursive glob —
    a pattern like "**/Dockerfile*" requires a literal '/' immediately before
    "Dockerfile", which a root-level file (e.g. "Dockerfile") doesn't have.
    Normalizing every candidate to start with '/' makes "**/..." patterns
    match root-level files too, without changing behavior for nested paths.
    """
    candidate = file_path if file_path.startswith("/") else f"/{file_path}"
    return any(fnmatch.fnmatch(candidate, pattern) for pattern in skill.applies_to)


class SkillRegistry:
    """Loads the versioned skill library shipped inside the pinned container image
    (DESIGN.md §2.4) and selects which skills apply to a given set of changed files."""

    def __init__(self, skills_dir: Path | str):
        self.skills_dir = Path(skills_dir)
        self._skills: list[Skill] | None = None

    def load(self) -> list[Skill]:
        if self._skills is None:
            self._skills = [parse_skill_file(p) for p in sorted(self.skills_dir.glob("*/SKILL.md"))]
        return self._skills

    def select(self, changed_files: list[str]) -> list[Skill]:
        return [
            skill
            for skill in self.load()
            if any(file_matches_skill(changed_file, skill) for changed_file in changed_files)
        ]
