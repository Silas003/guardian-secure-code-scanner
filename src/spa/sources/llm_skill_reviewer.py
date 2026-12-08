from __future__ import annotations

import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from spa.finding import Finding, TriageResult
from spa.skills.loader import Skill
from spa.skills.registry import SkillRegistry, file_matches_skill
from spa.triage.prompts import build_system_prompt, build_user_prompt
from spa.triage.types import LLMReviewClient

MAX_CHARS_PER_CALL = 40_000
DEFAULT_CONCURRENCY = 6
VALID_SEVERITIES = {"critical", "high", "medium", "low"}

ProgressCallback = Callable[[str], None]


@dataclass(frozen=True)
class _WorkItem:
    skills: list[Skill]
    chunk_files: list[str]


def _coerce_int(value: object, default: int) -> int:
    try:
        return int(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return default


def _clean_suggested_fix(value: object) -> str | None:
    """suggested_fix is meant to be a raw unified diff (prompts.py), applied
    directly via `git apply` -- strips a markdown code fence if the model
    wrapped it in one anyway, so a cosmetic formatting slip doesn't turn an
    otherwise-valid diff into a parse failure."""
    if not isinstance(value, str):
        return None
    text = value.strip()
    if text.startswith("```"):
        lines = text.splitlines()
        if lines and lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        text = "\n".join(lines).strip()
    return text or None


def _chunk_files(
    files: list[str], content_by_file: dict[str, str], max_chars: int
) -> list[list[str]]:
    """Groups files into content-size-bounded chunks, one API call per chunk,
    so a group matching more files than fit in one call still reviews all of
    them instead of silently dropping the remainder past the first batch."""
    chunks: list[list[str]] = []
    current: list[str] = []
    current_chars = 0
    for f in files:
        content = content_by_file.get(f, "")
        if not content.strip():
            continue
        block_len = len(content) + len(f) + 16  # + "--- file: ... ---\n" overhead
        if current and current_chars + block_len > max_chars:
            chunks.append(current)
            current = []
            current_chars = 0
        current.append(f)
        current_chars += block_len
    if current:
        chunks.append(current)
    return chunks


def _build_work_items(
    skills_dir: Path, file_paths: list[str], content_by_file: dict[str, str]
) -> list[_WorkItem]:
    """Groups files by the exact set of skills that apply to them, so a file
    matched by several broad skills (e.g. injection + business-logic +
    cryptography on the same .go file) is sent once per chunk, reviewed
    against all of its applicable skills in a single call, instead of once per
    skill. This is the fix for the 3x-redundant-calls problem observed in
    practice (business-logic/cryptography/injection all matching ~the same
    Go files in a real run)."""
    registry = SkillRegistry(skills_dir)
    all_skills = registry.load()

    groups: dict[tuple[str, ...], list[str]] = {}
    for f in file_paths:
        content = content_by_file.get(f, "")
        if not content.strip():
            continue
        matched = [s for s in all_skills if file_matches_skill(f, s)]
        if not matched:
            continue
        key = tuple(sorted(s.name for s in matched))
        groups.setdefault(key, []).append(f)

    skills_by_name = {s.name: s for s in all_skills}
    work_items: list[_WorkItem] = []
    for skill_names, files in groups.items():
        group_skills = [skills_by_name[name] for name in skill_names]
        for chunk in _chunk_files(files, content_by_file, MAX_CHARS_PER_CALL):
            work_items.append(_WorkItem(skills=group_skills, chunk_files=chunk))
    return work_items


def _run_one_call(
    client: LLMReviewClient, run_mode: str, item: _WorkItem, content_by_file: dict[str, str]
):
    system_prompt = build_system_prompt(item.skills)
    parts = [f"--- file: {f} ---\n{content_by_file[f]}\n" for f in item.chunk_files]
    user_prompt = build_user_prompt(run_mode, "\n".join(parts))
    skill_names = [s.name for s in item.skills]
    return client.run_skill_review(system_prompt, user_prompt, skill_names)


def run_skill_based_review(
    skills_dir: Path,
    run_mode: Literal["diff", "full"],
    file_paths: list[str],
    content_by_file: dict[str, str],
    client: LLMReviewClient,
    concurrency: int = DEFAULT_CONCURRENCY,
    on_progress: ProgressCallback | None = None,
    timeout_seconds: float | None = None,
    max_total_tokens: int | None = None,
) -> tuple[list[Finding], dict]:
    """Runs the LLM skill review, fanning calls out across a thread pool since
    each is a blocking HTTP request. This is the primary new detection
    capability (DESIGN.md §2.3/§2.4) — not triage of another scanner's output.

    `timeout_seconds`/`max_total_tokens` are cost/latency guardrails (PRD.md
    §7 NFR "hard per-run caps on LLM turns/tokens/wall-clock time"): once
    either is hit, no further completed calls are processed and anything not
    yet started is cancelled, with an explicit skip count logged -- same
    "cap with a logged skip count, never a silent truncation" pattern as
    `max_findings` in orchestrator.py."""
    work_items = _build_work_items(skills_dir, file_paths, content_by_file)

    findings: list[Finding] = []
    stats = {
        "skills_run": 0,
        "calls": 0,
        "input_tokens": 0,
        "output_tokens": 0,
        "files_reviewed": {},
        "parse_failures": 0,
        "skill_attribution_fallbacks": 0,
    }
    if not work_items:
        return findings, stats

    if on_progress is not None:
        on_progress(
            f"Reviewing: planned {len(work_items)} API call(s) across {concurrency} worker(s)"
        )

    files_reviewed_by_skill: dict[str, set[str]] = {}
    total = len(work_items)
    completed = 0
    start_time = time.monotonic()
    stopped_reason: str | None = None

    executor = ThreadPoolExecutor(max_workers=max(1, concurrency))
    try:
        futures = {
            executor.submit(_run_one_call, client, run_mode, item, content_by_file): item
            for item in work_items
        }
        for future in as_completed(futures):
            if timeout_seconds is not None and time.monotonic() - start_time > timeout_seconds:
                stopped_reason = f"wall-clock timeout ({timeout_seconds}s)"
                break

            item = futures[future]
            result = future.result()  # re-raises any error from this call
            completed += 1
            stats["calls"] += 1
            stats["input_tokens"] += result.input_tokens
            stats["output_tokens"] += result.output_tokens
            skill_names_in_scope = {s.name for s in item.skills}
            total_tokens_so_far = stats["input_tokens"] + stats["output_tokens"]
            for name in skill_names_in_scope:
                files_reviewed_by_skill.setdefault(name, set()).update(item.chunk_files)

            if on_progress is not None:
                label = "+".join(sorted(skill_names_in_scope))
                on_progress(
                    f"Reviewing [{completed}/{total}] {label}: "
                    f"{len(item.chunk_files)} file(s) -> {len(result.findings)} finding(s)"
                )

            for raw in result.findings:
                if not isinstance(raw, dict):
                    stats["parse_failures"] += 1
                    continue
                severity = str(raw.get("severity", "medium")).lower()
                if severity not in VALID_SEVERITIES:
                    severity = "medium"
                line_start = _coerce_int(raw.get("line_start"), 1)
                line_end = _coerce_int(raw.get("line_end"), line_start)
                try:
                    confidence = float(raw.get("confidence", 0.5))
                except (TypeError, ValueError):
                    confidence = 0.5

                skill_name = raw.get("skill")
                if skill_name not in skill_names_in_scope:
                    stats["skill_attribution_fallbacks"] += 1
                    skill_name = item.skills[0].name

                cwe = raw.get("cwe")
                cwe = str(cwe) if cwe else None

                try:
                    finding = Finding.create(
                        scanner="llm_skill_review",
                        skill=skill_name,
                        rule_id=str(raw.get("rule_id", "unknown")),
                        cwe=cwe,
                        severity=severity,
                        file=raw.get("file")
                        or (item.chunk_files[0] if item.chunk_files else "unknown"),
                        line_start=line_start,
                        line_end=line_end,
                        message=str(raw.get("message", "")),
                        code_snippet=str(raw.get("code_snippet", "")),
                        run_mode=run_mode,
                    )
                except Exception:
                    stats["parse_failures"] += 1
                    continue

                finding = finding.model_copy(
                    update={
                        "triage": TriageResult(
                            verdict="confirmed",
                            confidence=confidence,
                            rationale=str(raw.get("rationale", "")),
                            suggested_fix=_clean_suggested_fix(raw.get("suggested_fix")),
                        )
                    }
                )
                findings.append(finding)

            if max_total_tokens is not None and total_tokens_so_far >= max_total_tokens:
                stopped_reason = f"token budget ({max_total_tokens})"
                break
    finally:
        if stopped_reason is not None:
            skipped = sum(1 for f in futures if not f.done())
            stats["calls_skipped"] = skipped
            stats["stopped_reason"] = stopped_reason
            if on_progress is not None:
                on_progress(
                    f"Reviewing stopped early ({stopped_reason}): {skipped} call(s) skipped"
                )
        # cancel_futures stops queued-but-not-started calls immediately on error
        # (e.g. a credential failure on the first call) instead of burning
        # through the rest of a many-call run with a client we know is broken.
        executor.shutdown(wait=False, cancel_futures=True)

    if on_progress is not None and stopped_reason is None:
        elapsed = time.monotonic() - start_time
        on_progress(f"Reviewing complete in {elapsed:.1f}s ({stats['calls']} call(s))")

    for skill_name, files in files_reviewed_by_skill.items():
        stats["skills_run"] += 1
        stats["files_reviewed"][skill_name] = sorted(files)

    return findings, stats
