from spa.finding import Finding
from spa.triage.evidence import ensure_evidence, ensure_evidence_for_findings
from spa.triage.types import SkillReviewResult


def _confirmed_finding(**overrides):
    kwargs = dict(
        scanner="llm_skill_review",
        skill="injection",
        rule_id="injection.sqli",
        severity="critical",
        file="api/db.py",
        line_start=5,
        line_end=5,
        message="SQL injection",
        code_snippet="query = '%s' % username",
        run_mode="diff",
    )
    kwargs.update(overrides)
    finding = Finding.create(**kwargs)
    return finding.model_copy(
        update={"triage": finding.triage.model_copy(update={"verdict": "confirmed"})}
    )


class _TestGenClient:
    def __init__(self, test_code="def test_sqli(): assert True"):
        self.test_code = test_code

    def generate_regression_test(self, system_prompt, user_prompt):
        return self.test_code

    def run_skill_review(self, system_prompt, user_prompt, skill_names):
        raise AssertionError("refute pass should not run when test generation already succeeded")


class _RefuteConfirmClient:
    def generate_regression_test(self, system_prompt, user_prompt):
        return "NO_EVIDENCE"

    def run_skill_review(self, system_prompt, user_prompt, skill_names):
        return SkillReviewResult(findings=[{"confirmed": True}], input_tokens=0, output_tokens=0)


class _RefuteRejectClient:
    def generate_regression_test(self, system_prompt, user_prompt):
        return "NO_EVIDENCE"

    def run_skill_review(self, system_prompt, user_prompt, skill_names):
        return SkillReviewResult(findings=[], input_tokens=0, output_tokens=0)


class _AllFailClient:
    def generate_regression_test(self, system_prompt, user_prompt):
        raise RuntimeError("boom")

    def run_skill_review(self, system_prompt, user_prompt, skill_names):
        raise RuntimeError("boom")


def test_require_evidence_off_is_a_no_op():
    finding = _confirmed_finding()
    result = ensure_evidence(
        _TestGenClient(), finding, {"api/db.py": "code"}, require_evidence=False
    )
    assert result is finding


def test_non_confirmed_finding_is_untouched():
    finding = _confirmed_finding().model_copy(
        update={"triage": _confirmed_finding().triage.model_copy(update={"verdict": "likely"})}
    )
    result = ensure_evidence(
        _AllFailClient(), finding, {"api/db.py": "code"}, require_evidence=True
    )
    assert result is finding


def test_regression_test_generated_keeps_blocking_eligible():
    finding = _confirmed_finding()
    result = ensure_evidence(
        _TestGenClient("def test_sqli(): assert True"),
        finding,
        {"api/db.py": "code"},
        require_evidence=True,
    )
    assert result.blocking_eligible is True
    assert result.triage.evidence == "def test_sqli(): assert True"
    assert result.suppressed is False


def test_refute_pass_confirms_keeps_blocking_eligible():
    finding = _confirmed_finding()
    result = ensure_evidence(
        _RefuteConfirmClient(), finding, {"api/db.py": "code"}, require_evidence=True
    )
    assert result.blocking_eligible is True
    assert result.triage.evidence is not None


def test_refuted_finding_is_suppressed_not_dropped():
    finding = _confirmed_finding()
    result = ensure_evidence(
        _RefuteRejectClient(), finding, {"api/db.py": "code"}, require_evidence=True
    )
    assert result.suppressed is True
    assert result.suppressed_reason is not None
    assert result.triage.verdict == "false_positive"
    assert result.id == finding.id  # retained, not dropped from the list


def test_both_mechanisms_failing_downgrades_to_non_blocking_without_dropping():
    finding = _confirmed_finding()
    result = ensure_evidence(
        _AllFailClient(), finding, {"api/db.py": "code"}, require_evidence=True
    )
    assert result.blocking_eligible is False
    assert result.suppressed is False
    assert result.id == finding.id


def test_missing_file_content_downgrades_to_non_blocking():
    finding = _confirmed_finding()
    result = ensure_evidence(_AllFailClient(), finding, {}, require_evidence=True)
    assert result.blocking_eligible is False


def test_ensure_evidence_for_findings_maps_each_entry():
    findings = [_confirmed_finding(), _confirmed_finding(rule_id="other")]
    results = ensure_evidence_for_findings(
        _TestGenClient(), findings, {"api/db.py": "code"}, require_evidence=True
    )
    assert len(results) == 2
    assert all(r.blocking_eligible for r in results)
