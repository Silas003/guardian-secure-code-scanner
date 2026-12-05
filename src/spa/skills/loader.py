from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import yaml


@dataclass(frozen=True)
class Skill:
    name: str
    applies_to: list[str]
    body: str
    path: Path


def parse_skill_file(path: Path) -> Skill:
    """Parse a SKILL.md: YAML frontmatter (name, applies_to) + markdown body
    (what to inspect, what constitutes a vulnerability, evidence required,
    acceptable remediation patterns, false-positive conditions — DESIGN.md §2.4)."""
    text = path.read_text()
    if not text.startswith("---"):
        raise ValueError(f"{path}: missing YAML frontmatter")
    _, frontmatter, body = text.split("---", 2)
    meta = yaml.safe_load(frontmatter) or {}
    if "name" not in meta:
        raise ValueError(f"{path}: frontmatter missing required 'name' field")
    return Skill(
        name=meta["name"],
        applies_to=meta.get("applies_to", []),
        body=body.strip(),
        path=path,
    )
