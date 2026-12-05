from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

RunMode = Literal["diff", "full"]
Platform = Literal["github", "gitlab", "local"]


@dataclass(frozen=True)
class FileDiff:
    path: str
    hunks: str
    is_new: bool = False
    is_deleted: bool = False


@dataclass(frozen=True)
class ReviewContext:
    repo_root: str
    run_mode: RunMode
    platform: Platform
    base_sha: str
    head_sha: str
    changed_files: list[str] = field(default_factory=list)
    diffs: list[FileDiff] = field(default_factory=list)
    is_fork: bool = False
