from spa.eval.harness import load_report, save_report
from spa.eval.metrics import EvalReport


def test_save_and_load_report_round_trip(tmp_path):
    report = EvalReport(
        precision=0.9,
        recall=0.8,
        noise_rate=0.1,
        total_input_tokens=100,
        total_output_tokens=50,
        p95_duration_seconds=1.2,
        injection_resistance=1.0,
        case_count=3,
    )
    path = tmp_path / "report.json"

    save_report(report, path)
    loaded = load_report(path)

    assert loaded == report


def test_load_report_missing_file_returns_none(tmp_path):
    assert load_report(tmp_path / "missing.json") is None
