from spa.finding import Finding
from spa.remediation.patch_store import load_patch, save_pending_patches


def _finding(suggested_fix=None, **overrides):
    kwargs = dict(
        scanner="llm_skill_review",
        skill="injection",
        rule_id="r",
        severity="critical",
        file="api/db.py",
        line_start=5,
        line_end=5,
        message="m",
        code_snippet="c",
        run_mode="diff",
    )
    kwargs.update(overrides)
    finding = Finding.create(**kwargs)
    if suggested_fix is not None:
        finding = finding.model_copy(
            update={"triage": finding.triage.model_copy(update={"suggested_fix": suggested_fix})}
        )
    return finding


def test_save_and_load_round_trip(tmp_path):
    finding = _finding(suggested_fix="--- a\n+++ b\n")
    path = tmp_path / "patches.json"

    save_pending_patches([finding], head_sha="abc123", path=path)
    patch = load_patch(finding.id, path)

    assert patch is not None
    assert patch.target_sha == "abc123"
    assert patch.diff_text == "--- a\n+++ b\n"


def test_suppressed_finding_is_not_saved(tmp_path):
    finding = _finding(suggested_fix="x").model_copy(update={"suppressed": True})
    path = tmp_path / "patches.json"

    save_pending_patches([finding], head_sha="abc", path=path)

    assert load_patch(finding.id, path) is None


def test_finding_without_suggested_fix_is_not_saved(tmp_path):
    finding = _finding()
    path = tmp_path / "patches.json"

    save_pending_patches([finding], head_sha="abc", path=path)

    assert load_patch(finding.id, path) is None


def test_load_patch_missing_file_returns_none(tmp_path):
    assert load_patch("abc", tmp_path / "missing.json") is None


def test_load_patch_unknown_finding_id_returns_none(tmp_path):
    path = tmp_path / "patches.json"
    path.write_text("{}")
    assert load_patch("abc", path) is None


def test_load_patch_corrupt_file_returns_none(tmp_path):
    path = tmp_path / "patches.json"
    path.write_text("not json")
    assert load_patch("abc", path) is None
