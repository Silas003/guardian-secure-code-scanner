from spa.finding import Finding
from spa.triage.scanner_triage import triage_scanner_finding, triage_scanner_findings
from spa.triage.types import SkillReviewResult


def _sonar_finding(**overrides):
    kwargs = dict(
        scanner="sonarqube",
        rule_id="python:S2077",
        severity="critical",
        file="api/db.py",
        line_start=5,
        line_end=5,
        message="SQL injection",
        code_snippet="query = '%s' % username",
        run_mode="full",
    )
    kwargs.update(overrides)
    return Finding.create(**kwargs)


class _ConfirmClient:
    def run_skill_review(self, system_prompt, user_prompt, skill_names):
        return SkillReviewResult(findings=[{"confirmed": True}], input_tokens=0, output_tokens=0)


class _RefuteClient:
    def run_skill_review(self, system_prompt, user_prompt, skill_names):
        return SkillReviewResult(findings=[], input_tokens=0, output_tokens=0)


class _ErroringClient:
    def run_skill_review(self, system_prompt, user_prompt, skill_names):
        raise RuntimeError("boom")


def test_confirmed_finding_keeps_reporting_unsuppressed():
    finding = _sonar_finding()
    result = triage_scanner_finding(_ConfirmClient(), finding, "query = '%s' % username")
    assert result.suppressed is False
    assert result.triage.verdict == "confirmed"


def test_refuted_finding_is_suppressed_but_retained():
    finding = _sonar_finding()
    result = triage_scanner_finding(_RefuteClient(), finding, "username = 'mock-test-user'")
    assert result.suppressed is True
    assert result.suppressed_reason is not None
    assert result.triage.verdict == "false_positive"
    assert result.id == finding.id


def test_no_content_skips_triage_and_returns_finding_unchanged():
    finding = _sonar_finding()
    result = triage_scanner_finding(_RefuteClient(), finding, "")
    assert result is finding


def test_client_error_leaves_finding_unchanged_not_suppressed():
    finding = _sonar_finding()
    result = triage_scanner_finding(_ErroringClient(), finding, "some context")
    assert result is finding
    assert result.suppressed is False


def test_llm_skill_review_findings_are_not_retriaged():
    llm_finding = Finding.create(
        scanner="llm_skill_review",
        skill="injection",
        rule_id="r",
        severity="high",
        file="x.py",
        line_start=1,
        line_end=1,
        message="m",
        code_snippet="c",
        run_mode="full",
    )
    result = triage_scanner_findings(_RefuteClient(), [llm_finding], {"x.py": "c"})
    assert result == [llm_finding]


def test_triage_scanner_findings_mixes_scanner_and_llm_findings():
    sonar_finding = _sonar_finding()
    llm_finding = Finding.create(
        scanner="llm_skill_review",
        skill="injection",
        rule_id="r",
        severity="high",
        file="x.py",
        line_start=1,
        line_end=1,
        message="m",
        code_snippet="c",
        run_mode="full",
    )
    content_by_file = {"api/db.py": "query = '%s' % username", "x.py": "c"}

    result = triage_scanner_findings(
        _ConfirmClient(), [sonar_finding, llm_finding], content_by_file
    )

    assert len(result) == 2
    sonar_result = next(f for f in result if f.scanner == "sonarqube")
    assert sonar_result.triage.verdict == "confirmed"
    llm_result = next(f for f in result if f.scanner == "llm_skill_review")
    assert llm_result is llm_finding
