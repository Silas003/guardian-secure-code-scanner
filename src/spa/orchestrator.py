from __future__ import annotations

import json
import subprocess
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from typing import Literal

from spa.baseline import DEFAULT_BASELINE_FILENAME, Baseline
from spa.config import SpaConfig
from spa.context import ReviewContext
from spa.finding import ExceptionInfo, Finding, PolicyDecision
from spa.normalize.sonarqube import normalize_issues
from spa.normalize.trivy import normalize_trivy_findings
from spa.policy.engine import SEVERITY_ORDER
from spa.policy.engine import evaluate as evaluate_policy
from spa.policy.exceptions import load_exceptions
from spa.remediation.patch_store import save_pending_patches
from spa.repo_scan import (
    collect_git_tracked_files,
    get_changed_files,
    get_diff_by_file,
    get_head_sha,
    read_file_capped,
)
from spa.report.sarif import write_sarif
from spa.sources.llm_skill_reviewer import (
    DEFAULT_CONCURRENCY,
    ProgressCallback,
    run_skill_based_review,
)
from spa.sources.sonarqube_source import SonarQubeSource
from spa.sources.trivy_source import TrivySource
from spa.triage.evidence import ensure_evidence_for_findings
from spa.triage.factory import build_client
from spa.triage.scanner_triage import triage_scanner_findings


def _warn_artifact_write_failed(
    on_progress: ProgressCallback | None, label: str, exc: OSError
) -> None:
    """Writing a side-effect artifact (baseline/SARIF/patch-store) must
    never take down the review itself -- the findings and Policy Decision
    are what matter; these are reporting outputs, best-effort only."""
    if on_progress is not None:
        on_progress(f"warning: could not write {label} artifact: {exc}")


def _apply_max_findings_cap(
    findings: list[Finding], max_findings: int | None
) -> tuple[list[Finding], int]:
    """Caps the total findings count with an explicit skip count rather than
    silently truncating (IMPLEMENTATION_PLAN.md Phase 3). Keeps the
    highest-severity findings when something has to be dropped."""
    if max_findings is None or len(findings) <= max_findings:
        return findings, 0
    ranked = sorted(findings, key=lambda f: SEVERITY_ORDER.get(f.severity, 0), reverse=True)
    return ranked[:max_findings], len(findings) - max_findings


def _collect_source(source: SonarQubeSource | TrivySource, context: ReviewContext) -> list:
    try:
        return source.collect(context)
    except FileNotFoundError:
        raise RuntimeError(f"{source.name} report not found: {source.report_path}") from None
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"{source.name} report is not valid JSON ({exc})") from None


@dataclass
class ReviewRun:
    findings: list[Finding] = field(default_factory=list)
    decision: PolicyDecision = field(default_factory=lambda: PolicyDecision(passed=True))
    stats: dict = field(default_factory=dict)
    skipped: list[tuple[str, str]] = field(default_factory=list)
    file_count: int = 0


def run_review(
    repo_root: Path,
    mode: Literal["diff", "full"],
    base: str | None,
    max_files: int,
    fail_on: str,
    skills_dir: Path,
    concurrency: int = DEFAULT_CONCURRENCY,
    on_progress: ProgressCallback | None = None,
    sonar_report: Path | None = None,
    trivy_report: Path | None = None,
    baseline_path: Path | None = None,
    sarif_path: Path | None = None,
    today: date | None = None,
    require_evidence: bool = False,
    max_findings: int | None = None,
    rollout_mode: str = "blocking",
    exceptions_path: Path | None = None,
    patch_store_path: Path | None = None,
    timeout_seconds: float | None = None,
    max_total_tokens: int | None = None,
) -> ReviewRun:
    """Diff/full-mode local review. Runs the skill-based LLM reviewer, plus
    SonarQube/Trivy as consumers of recorded output when a report path is
    given (Phase 1 — these never run a live scan themselves). Full-scan mode
    only: findings are diffed against `baseline_path` (default
    `<repo_root>/.spa-baseline.json`) so pre-existing, already-seen findings
    don't re-block every run (DESIGN.md §6); the baseline is then updated to
    include everything seen in this run. The final pass/fail decision comes
    from the deterministic Policy Engine (DESIGN.md §2.7): severity floor,
    `require_evidence`, an exception list (if `exceptions_path` is given),
    and `rollout_mode` (`shadow | advisory | blocking` — only `blocking`
    actually fails the job). Note: `run_review`'s own `rollout_mode` default
    is `blocking` for direct callers/tests; the CLI's config-loading default
    for an unconfigured repo is `shadow` (see `config.SpaConfig`, PRD.md G7)."""
    effective_today = today or date.today()
    skipped: list[tuple[str, str]] = []
    content_by_file: dict[str, str] = {}

    if mode == "diff":
        try:
            changed = get_changed_files(repo_root, base)
            diff_by_file = get_diff_by_file(repo_root, base)
        except FileNotFoundError:
            raise RuntimeError("git is not installed or not on PATH") from None
        except subprocess.CalledProcessError as exc:
            raise RuntimeError(
                f"git diff failed ({exc.stderr.strip() if exc.stderr else exc}); "
                "is this a git repository with at least one commit?"
            ) from None
        file_paths = changed
        for f in changed:
            content_by_file[f] = diff_by_file.get(f, "")
        if not file_paths:
            skipped.append(("*", "no changed files found for the requested diff range"))
    else:
        scan, used_git = collect_git_tracked_files(repo_root, max_files=max_files)
        if not used_git:
            skipped.append(("*", "not a git repo; walked raw filesystem including untracked files"))
        file_paths = scan.included
        skipped.extend(scan.skipped)
        for f in file_paths:
            text, truncated = read_file_capped(repo_root / f)
            content_by_file[f] = text
            if truncated:
                skipped.append((f, "content truncated to byte cap"))

    client = build_client()
    findings, stats = run_skill_based_review(
        skills_dir=skills_dir,
        run_mode=mode,
        file_paths=file_paths,
        content_by_file=content_by_file,
        client=client,
        concurrency=concurrency,
        on_progress=on_progress,
        timeout_seconds=timeout_seconds,
        max_total_tokens=max_total_tokens,
    )

    head_sha = get_head_sha(repo_root)
    context = ReviewContext(
        repo_root=str(repo_root),
        run_mode=mode,
        platform="local",
        base_sha=base or head_sha,
        head_sha=head_sha,
        changed_files=file_paths,
    )

    if sonar_report is not None:
        raw_sonar = _collect_source(SonarQubeSource(sonar_report), context)
        sonar_findings = normalize_issues(raw_sonar, mode)
        findings.extend(sonar_findings)
        stats["sonarqube_findings"] = len(sonar_findings)
        if on_progress is not None:
            on_progress(f"SonarQube: {len(sonar_findings)} finding(s) from {sonar_report}")

    if trivy_report is not None:
        raw_trivy = _collect_source(TrivySource(trivy_report), context)
        trivy_findings = normalize_trivy_findings(raw_trivy, mode)
        findings.extend(trivy_findings)
        stats["trivy_findings"] = len(trivy_findings)
        if on_progress is not None:
            on_progress(f"Trivy: {len(trivy_findings)} finding(s) from {trivy_report}")

    if sonar_report is not None or trivy_report is not None:
        findings = triage_scanner_findings(client, findings, content_by_file)

    findings, capped = _apply_max_findings_cap(findings, max_findings)
    if capped:
        stats["findings_capped"] = capped
        if on_progress is not None:
            on_progress(f"max_findings cap reached: skipped {capped} lowest-severity finding(s)")

    findings = ensure_evidence_for_findings(client, findings, content_by_file, require_evidence)

    blocking_candidates = findings
    if mode == "full":
        baseline = Baseline(baseline_path or (repo_root / DEFAULT_BASELINE_FILENAME))
        diff = baseline.diff(findings)
        stats["new_findings"] = len(diff.new)
        stats["known_findings"] = len(diff.known)
        try:
            baseline.save(findings, effective_today)
        except OSError as exc:
            _warn_artifact_write_failed(on_progress, "baseline", exc)
        blocking_candidates = diff.new

    if sarif_path is not None:
        scanners = ["llm_skill_review"]
        if sonar_report is not None:
            scanners.append("sonarqube")
        if trivy_report is not None:
            scanners.append("trivy")
        try:
            write_sarif(findings, sarif_path, scanners=scanners)
        except OSError as exc:
            _warn_artifact_write_failed(on_progress, "SARIF", exc)

    if patch_store_path is not None:
        try:
            save_pending_patches(findings, head_sha, patch_store_path)
        except OSError as exc:
            _warn_artifact_write_failed(on_progress, "patch store", exc)

    config = SpaConfig(
        rollout_mode=rollout_mode,
        fail_on=fail_on,
        require_evidence=require_evidence,
        max_findings=max_findings,
    )
    exceptions: dict[str, ExceptionInfo] = (
        load_exceptions(exceptions_path) if exceptions_path is not None else {}
    )
    decision = evaluate_policy(blocking_candidates, config, exceptions, effective_today)

    return ReviewRun(
        findings=findings,
        decision=decision,
        stats=stats,
        skipped=skipped,
        file_count=len(file_paths),
    )
