import threading
import time
from pathlib import Path

from spa.sources.llm_skill_reviewer import _build_work_items, run_skill_based_review
from spa.triage.types import SkillReviewResult

SKILLS_DIR = Path(__file__).resolve().parents[2] / "skills"


def test_files_sharing_a_skill_set_are_grouped_into_one_work_item():
    content_by_file = {
        "api/db.py": "query = 'SELECT * FROM users WHERE name = %s' % name",
        "api/queries.py": "return connection.execute(query)",
        "requirements.txt": "requests==2.6.0",
    }
    file_paths = list(content_by_file)

    work_items = _build_work_items(SKILLS_DIR, file_paths, content_by_file)

    # db.py and queries.py match the identical skill set (both under api/,
    # both .py, neither under views/) -- they must land in the SAME work item
    # (one API call), not two separate per-skill calls.
    matching_items = [
        item for item in work_items if set(item.chunk_files) >= {"api/db.py", "api/queries.py"}
    ]
    assert len(matching_items) == 1
    assert len(matching_items[0].skills) > 1  # genuinely multiple skills bundled into one call

    # requirements.txt only matches dependency-security -- a distinct group.
    dep_items = [item for item in work_items if "requirements.txt" in item.chunk_files]
    assert len(dep_items) == 1
    assert {s.name for s in dep_items[0].skills} == {"dependency-security"}


def test_no_api_call_per_matching_skill_redundancy():
    """The old design issued one call per (skill, file-chunk) pair -- for two
    files sharing all applicable skills that would be N separate calls just
    for those two files. The new grouping must issue exactly one."""
    content_by_file = {
        "api/db.py": "x = 1",
        "api/queries.py": "y = 2",
    }
    work_items = _build_work_items(SKILLS_DIR, list(content_by_file), content_by_file)
    assert len(work_items) == 1
    assert len(work_items[0].skills) >= 4  # both files match a large overlapping skill set


def test_file_in_views_dir_gets_its_own_group_when_xss_also_applies():
    """A .py file under views/ additionally matches xss (templates/views are
    common render points), so it should NOT be grouped with a plain api/ file
    that doesn't match xss -- the grouping must be exact-skill-set, not just
    "mostly overlapping"."""
    content_by_file = {
        "api/views/accounts.py": "return Account.objects.get(id=account_id)",
        "api/db.py": "query = 'SELECT * FROM users WHERE name = %s' % name",
    }
    work_items = _build_work_items(SKILLS_DIR, list(content_by_file), content_by_file)
    groups_by_file = {
        f: frozenset(s.name for s in item.skills) for item in work_items for f in item.chunk_files
    }
    assert groups_by_file["api/views/accounts.py"] != groups_by_file["api/db.py"]
    assert "xss" in groups_by_file["api/views/accounts.py"]
    assert "xss" not in groups_by_file["api/db.py"]


def test_concurrency_cap_is_actually_enforced_under_load():
    """IMPLEMENTATION_PLAN.md Phase 8: cost/latency guardrails verified under
    load, not just trusted from the parameter. Forces enough work items that
    they'd all run at once with no cap, and asserts the measured peak
    concurrent calls never exceeds the configured limit."""
    # One shared skill group (dependency-security) with enough content to
    # force several chunks -- each chunk is one independent work item/call.
    content_by_file = {f"requirements_{i}.txt": f"package-{i}==1.0.0\n" * 2000 for i in range(8)}

    lock = threading.Lock()
    active = 0
    peak = 0

    class _TrackingClient:
        def run_skill_review(self, system_prompt, user_prompt, skill_names):
            nonlocal active, peak
            with lock:
                active += 1
                peak = max(peak, active)
            time.sleep(0.05)
            with lock:
                active -= 1
            return SkillReviewResult(findings=[], input_tokens=0, output_tokens=0)

    findings, stats = run_skill_based_review(
        skills_dir=SKILLS_DIR,
        run_mode="full",
        file_paths=list(content_by_file),
        content_by_file=content_by_file,
        client=_TrackingClient(),
        concurrency=2,
    )

    assert stats["calls"] >= 3  # confirms this genuinely forced multiple chunks/calls
    assert peak <= 2


def test_wall_clock_timeout_stops_processing_further_calls():
    # Large content per file forces 8 distinct chunks/calls (one call per
    # file), same as test_concurrency_cap_is_actually_enforced_under_load.
    content_by_file = {f"requirements_{i}.txt": f"package-{i}==1.0.0\n" * 2000 for i in range(8)}

    class _SlowClient:
        def run_skill_review(self, system_prompt, user_prompt, skill_names):
            time.sleep(0.05)
            return SkillReviewResult(findings=[], input_tokens=0, output_tokens=0)

    findings, stats = run_skill_based_review(
        skills_dir=SKILLS_DIR,
        run_mode="full",
        file_paths=list(content_by_file),
        content_by_file=content_by_file,
        client=_SlowClient(),
        concurrency=1,  # strictly serial, so elapsed time is predictable
        timeout_seconds=0.12,
    )

    assert stats["calls"] < 8
    assert stats["calls_skipped"] > 0
    assert "timeout" in stats["stopped_reason"]


def test_max_total_tokens_stops_processing_further_calls():
    content_by_file = {f"requirements_{i}.txt": f"package-{i}==1.0.0\n" * 2000 for i in range(8)}

    class _FixedTokenClient:
        def run_skill_review(self, system_prompt, user_prompt, skill_names):
            # A small delay so, under concurrency=1, calls genuinely queued
            # behind the budget-triggering one haven't started yet by the
            # time we stop -- without it, a no-op client races through all
            # 8 calls before the main thread ever checks the budget.
            time.sleep(0.02)
            return SkillReviewResult(findings=[], input_tokens=100, output_tokens=0)

    findings, stats = run_skill_based_review(
        skills_dir=SKILLS_DIR,
        run_mode="full",
        file_paths=list(content_by_file),
        content_by_file=content_by_file,
        client=_FixedTokenClient(),
        concurrency=1,  # strictly serial, so token accumulation order is deterministic
        max_total_tokens=250,
    )

    assert stats["calls"] == 3  # stops once cumulative tokens (300) crosses 250
    assert stats["input_tokens"] == 300
    assert stats["calls_skipped"] == 5
    assert "token budget" in stats["stopped_reason"]


def test_no_guardrails_runs_to_completion_as_before():
    content_by_file = {f"requirements_{i}.txt": f"package-{i}==1.0.0\n" for i in range(3)}

    class _FastClient:
        def run_skill_review(self, system_prompt, user_prompt, skill_names):
            return SkillReviewResult(findings=[], input_tokens=10, output_tokens=5)

    findings, stats = run_skill_based_review(
        skills_dir=SKILLS_DIR,
        run_mode="full",
        file_paths=list(content_by_file),
        content_by_file=content_by_file,
        client=_FastClient(),
    )

    assert "calls_skipped" not in stats
    assert "stopped_reason" not in stats
