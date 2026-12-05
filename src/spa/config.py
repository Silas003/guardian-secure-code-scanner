from __future__ import annotations

from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict

from spa.finding import Severity

RolloutMode = Literal["shadow", "advisory", "blocking"]

DEFAULT_CONFIG_FILENAME = ".spa.yml"
DEFAULT_EXCEPTIONS_FILENAME = ".spa-exceptions.json"


class SpaConfig(BaseModel):
    """`.spa.yml` schema (DESIGN.md §2.1, PRD.md FR18) -- only the fields the
    Policy Engine needs so far (severity floor, require_evidence, rollout
    mode, exceptions path). Ignore-paths/remediation-toggle/notification
    targets are deferred to the phases that actually consume them."""

    model_config = ConfigDict(extra="forbid")

    rollout_mode: RolloutMode = "shadow"
    fail_on: Severity = "high"
    # Opt-in alternative to `fail_on`: block when ANY severity's count of
    # eligible findings meets/exceeds its threshold (e.g. {"critical": 1,
    # "high": 1, "medium": 3, "low": 8}), instead of any single finding
    # clearing a floor. None (the default) keeps the `fail_on`-floor
    # behavior unchanged for repos that haven't opted in.
    block_thresholds: dict[Severity, int] | None = None
    require_evidence: bool = False
    max_findings: int | None = None
    exceptions_path: str = DEFAULT_EXCEPTIONS_FILENAME
    # PRD.md §10 leaves "should fork PRs be reviewed at all" as an explicit
    # open question -- default to no (DESIGN.md §8: a fork PR trigger still
    # exposes GITHUB_TOKEN/API keys to a job that's about to send that PR's
    # content to an LLM) until a repo opts in deliberately.
    review_fork_prs: bool = False


def load_config(repo_root: Path, path: Path | None = None) -> SpaConfig:
    """Loads `.spa.yml` from the repo root. A repo with no file gets safe
    defaults -- `rollout_mode: shadow`, i.e. "logs only, never blocks"
    (PRD.md G7: retrofitting onto an already-shipping repo must be zero
    disruption by default) -- rather than an error or a blocking default."""
    config_path = path or (repo_root / DEFAULT_CONFIG_FILENAME)
    if not config_path.exists():
        return SpaConfig()
    data = yaml.safe_load(config_path.read_text()) or {}
    if not isinstance(data, dict):
        raise RuntimeError(f"{config_path}: expected a YAML mapping at the top level")
    return SpaConfig(**data)
