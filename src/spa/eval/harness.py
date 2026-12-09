from __future__ import annotations

import json
import time
from dataclasses import asdict
from pathlib import Path

from spa.eval.cases import EvalCase, load_cases
from spa.eval.metrics import CaseResult, EvalReport, aggregate, score_case
from spa.sources.llm_skill_reviewer import run_skill_based_review
from spa.triage.types import LLMReviewClient


def run_case(client: LLMReviewClient, skills_dir: Path, case: EvalCase) -> CaseResult:
    start = time.monotonic()
    findings, stats = run_skill_based_review(
        skills_dir=skills_dir,
        run_mode=case.run_mode,
        file_paths=list(case.files),
        content_by_file=case.files,
        client=client,
    )
    duration = time.monotonic() - start
    return score_case(
        case, findings, duration, stats.get("input_tokens", 0), stats.get("output_tokens", 0)
    )


def run_harness(client: LLMReviewClient, skills_dir: Path, cases_dir: Path) -> EvalReport:
    """Runs every case in `cases_dir` through the real skill-based reviewer
    (a real LLM call per case -- this is the "small, explicitly-marked slow
    suite" the testing strategy keeps off the default pytest run) and
    aggregates precision/recall/noise, token totals, p95 latency, injection
    resistance, and case count (IMPLEMENTATION_PLAN.md Phase 7)."""
    cases = load_cases(cases_dir)
    results = [run_case(client, skills_dir, case) for case in cases]
    return aggregate(results)


def load_report(path: Path) -> EvalReport | None:
    if not path.exists():
        return None
    return EvalReport(**json.loads(path.read_text()))


def save_report(report: EvalReport, path: Path) -> None:
    path.write_text(json.dumps(asdict(report), indent=2))
