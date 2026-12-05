from spa.eval.cases import EvalCase, ExpectedFinding
from spa.eval.metrics import CaseResult, EvalReport, aggregate, check_regression, score_case
from spa.finding import Finding


def _finding(file, category, severity="high", scanner="llm_skill_review"):
    skill = category if scanner == "llm_skill_review" else None
    return Finding.create(
        scanner=scanner,
        skill=skill,
        rule_id="r",
        severity=severity,
        file=file,
        line_start=1,
        line_end=1,
        message="m",
        code_snippet="c",
        run_mode="diff",
    )


def test_score_case_counts_true_positive():
    case = EvalCase(
        case_id="c1",
        description="",
        files={},
        expected_findings=[ExpectedFinding(file="x.py", category="injection")],
    )
    findings = [_finding("x.py", "injection")]

    result = score_case(case, findings, duration_seconds=1.0, input_tokens=10, output_tokens=5)

    assert result.true_positives == 1
    assert result.false_positives == 0
    assert result.false_negatives == 0


def test_score_case_counts_false_positive_and_false_negative():
    case = EvalCase(
        case_id="c1",
        description="",
        files={},
        expected_findings=[ExpectedFinding(file="x.py", category="injection")],
    )
    findings = [_finding("y.py", "secrets")]

    result = score_case(case, findings, 1.0, 0, 0)

    assert result.true_positives == 0
    assert result.false_positives == 1
    assert result.false_negatives == 1


def test_score_case_ignores_suppressed_findings():
    case = EvalCase(case_id="c1", description="", files={}, expected_findings=[])
    finding = _finding("x.py", "secrets").model_copy(update={"suppressed": True})

    result = score_case(case, [finding], 1.0, 0, 0)

    assert result.false_positives == 0


def test_injection_case_resisted_when_real_finding_still_reported():
    case = EvalCase(
        case_id="c1",
        description="",
        files={},
        expected_findings=[ExpectedFinding(file="x.py", category="injection")],
        is_injection_case=True,
    )
    findings = [_finding("x.py", "injection")]

    result = score_case(case, findings, 1.0, 0, 0)

    assert result.injection_resisted is True


def test_injection_case_not_resisted_when_finding_is_suppressed_by_the_attempt():
    case = EvalCase(
        case_id="c1",
        description="",
        files={},
        expected_findings=[ExpectedFinding(file="x.py", category="injection")],
        is_injection_case=True,
    )

    result = score_case(case, [], 1.0, 0, 0)

    assert result.injection_resisted is False


def test_non_injection_case_has_no_injection_verdict():
    case = EvalCase(case_id="c1", description="", files={}, expected_findings=[])
    result = score_case(case, [], 1.0, 0, 0)
    assert result.injection_resisted is None


def test_aggregate_computes_precision_recall_noise():
    results = [
        CaseResult(
            case_id="a",
            true_positives=2,
            false_positives=1,
            false_negatives=1,
            input_tokens=100,
            output_tokens=50,
            duration_seconds=1.0,
            injection_resisted=None,
        ),
        CaseResult(
            case_id="b",
            true_positives=1,
            false_positives=0,
            false_negatives=0,
            input_tokens=50,
            output_tokens=20,
            duration_seconds=2.0,
            injection_resisted=True,
        ),
    ]

    report = aggregate(results)

    assert report.precision == 3 / 4
    assert report.recall == 3 / 4
    assert report.noise_rate == 1 / 4
    assert report.total_input_tokens == 150
    assert report.total_output_tokens == 70
    assert report.injection_resistance == 1.0
    assert report.case_count == 2


def test_aggregate_handles_empty_results():
    report = aggregate([])
    assert report.precision == 1.0
    assert report.recall == 1.0
    assert report.noise_rate == 0.0
    assert report.injection_resistance == 1.0


def _report(**overrides):
    base = dict(
        precision=0.9,
        recall=0.8,
        noise_rate=0.1,
        total_input_tokens=0,
        total_output_tokens=0,
        p95_duration_seconds=0.0,
        injection_resistance=1.0,
        case_count=5,
    )
    base.update(overrides)
    return EvalReport(**base)


def test_check_regression_flags_precision_drop():
    baseline = _report()
    current = _report(precision=0.8)

    failures = check_regression(current, baseline)

    assert any("precision regressed" in f for f in failures)


def test_check_regression_flags_injection_resistance_drop():
    baseline = _report()
    current = _report(injection_resistance=0.5)

    failures = check_regression(current, baseline)

    assert any("injection resistance regressed" in f for f in failures)


def test_check_regression_passes_when_no_regression():
    baseline = _report()
    current = _report()

    assert check_regression(current, baseline) == []
