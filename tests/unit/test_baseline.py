from datetime import date

from spa.baseline import Baseline
from spa.finding import Finding


def _finding(**overrides):
    kwargs = dict(
        scanner="trivy",
        rule_id="CVE-2018-18074",
        severity="high",
        file="requirements.txt",
        line_start=2,
        line_end=2,
        message="known vulnerability",
        code_snippet="requests==2.6.0",
        run_mode="full",
    )
    kwargs.update(overrides)
    return Finding.create(**kwargs)


def test_everything_is_new_with_no_baseline_file(tmp_path):
    baseline = Baseline(tmp_path / ".spa-baseline.json")
    finding = _finding()

    diff = baseline.diff([finding])

    assert diff.new == [finding]
    assert diff.known == []


def test_save_then_diff_recognizes_known_finding(tmp_path):
    path = tmp_path / ".spa-baseline.json"
    baseline = Baseline(path)
    finding = _finding()

    baseline.save([finding], today=date(2026, 1, 1))
    diff = baseline.diff([finding])

    assert diff.new == []
    assert diff.known == [finding]


def test_new_finding_alongside_known_one_is_split_correctly(tmp_path):
    path = tmp_path / ".spa-baseline.json"
    baseline = Baseline(path)
    known = _finding()
    baseline.save([known], today=date(2026, 1, 1))

    fresh = _finding(rule_id="CVE-9999-00000")
    diff = baseline.diff([known, fresh])

    assert diff.known == [known]
    assert diff.new == [fresh]


def test_save_preserves_first_seen_date_across_runs(tmp_path):
    path = tmp_path / ".spa-baseline.json"
    baseline = Baseline(path)
    finding = _finding()

    baseline.save([finding], today=date(2026, 1, 1))
    baseline.save([finding], today=date(2026, 6, 1))

    assert baseline.load()[finding.id] == "2026-01-01"


def test_corrupt_baseline_file_treated_as_empty(tmp_path):
    path = tmp_path / ".spa-baseline.json"
    path.write_text("not valid json {")
    baseline = Baseline(path)

    assert baseline.load() == {}
    diff = baseline.diff([_finding()])
    assert len(diff.new) == 1
