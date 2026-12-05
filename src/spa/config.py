from __future__ import annotations

from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, ValidationError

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

    try:
        data = yaml.safe_load(config_path.read_text()) or {}
    except yaml.YAMLError as exc:
        raise RuntimeError(f"{config_path}: invalid YAML ({exc})") from exc

    if not isinstance(data, dict):
        raise RuntimeError(f"{config_path}: expected a YAML mapping at the top level")

    try:
        return SpaConfig(**data)
    except ValidationError as exc:
        # Re-raised as a plain RuntimeError (not pydantic's raw multi-line
        # dump) for two reasons: it's readable by a repo owner hand-editing
        # YAML, not just someone who knows pydantic's error format, and it
        # flows through the same fail-open/fail-closed handling as any
        # other config/adapter error (DESIGN.md's §7 NFR) instead of being
        # an uncaught crash regardless of rollout_mode.
        problems = "; ".join(
            f"{'.'.join(str(p) for p in e['loc']) or '(top level)'}: {e['msg']}"
            for e in exc.errors()
        )
        raise RuntimeError(f"{config_path}: invalid config ({problems})") from exc
