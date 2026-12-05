import json

from spa.context import ReviewContext
from spa.normalize.trivy import normalize_trivy_findings
from spa.redact import safe_content_for
from spa.sources.trivy_source import TrivySource
from spa.triage.prompts import build_evidence_test_prompt, build_refute_prompt

RAW_SECRET = "sk_live_51Hc8xyz0000000000000000000000000000000000"


def _write_trivy_secret_report(path, secret_value):
    path.write_text(
        json.dumps(
            {
                "Results": [
                    {
                        "Target": "config/settings.py",
                        "Secrets": [
                            {
                                "RuleID": "stripe-access-token",
                                "Category": "Stripe",
                                "Severity": "CRITICAL",
                                "Title": "Stripe Access Token",
                                "StartLine": 1,
                                "EndLine": 1,
                                "Match": f'STRIPE_API_KEY = "{secret_value}"',
                            }
                        ],
                    }
                ]
            }
        )
    )


def _context(tmp_path):
    return ReviewContext(
        repo_root=str(tmp_path),
        run_mode="full",
        platform="local",
        base_sha="base",
        head_sha="head",
        changed_files=[],
    )


def _setup(tmp_path):
    (tmp_path / "config").mkdir()
    (tmp_path / "config" / "settings.py").write_text(f'STRIPE_API_KEY = "{RAW_SECRET}"\n')
    report = tmp_path / "trivy.json"
    _write_trivy_secret_report(report, RAW_SECRET)
    return report


def test_raw_secret_never_appears_in_collected_raw_finding(tmp_path):
    report = _setup(tmp_path)

    raw = TrivySource(report).collect(_context(tmp_path))

    assert RAW_SECRET not in json.dumps(raw)


def test_raw_secret_never_appears_in_normalized_finding(tmp_path):
    report = _setup(tmp_path)

    raw = TrivySource(report).collect(_context(tmp_path))
    findings = normalize_trivy_findings(raw, "full")

    assert len(findings) == 1
    assert RAW_SECRET not in findings[0].model_dump_json()


def test_safe_content_for_never_returns_the_raw_file_for_a_secret_finding(tmp_path):
    report = _setup(tmp_path)
    raw = TrivySource(report).collect(_context(tmp_path))
    finding = normalize_trivy_findings(raw, "full")[0]

    # Simulates what orchestrator.py's content_by_file actually holds in
    # full-scan mode: the real file content, secret and all.
    content_by_file = {"config/settings.py": f'STRIPE_API_KEY = "{RAW_SECRET}"\n'}

    content = safe_content_for(finding, content_by_file)

    assert RAW_SECRET not in content


def test_raw_secret_never_appears_in_any_llm_prompt_built_from_the_finding(tmp_path):
    report = _setup(tmp_path)
    raw = TrivySource(report).collect(_context(tmp_path))
    finding = normalize_trivy_findings(raw, "full")[0]
    finding = finding.model_copy(
        update={"triage": finding.triage.model_copy(update={"verdict": "confirmed"})}
    )
    # The raw file on disk still contains the real secret; a correct caller
    # resolves prompt content via safe_content_for, not a raw file lookup.
    content_by_file = {"config/settings.py": f'STRIPE_API_KEY = "{RAW_SECRET}"\n'}
    content = safe_content_for(finding, content_by_file)

    evidence_system, evidence_user = build_evidence_test_prompt(finding, content)
    refute_system, refute_user = build_refute_prompt(finding, content, "trivy")

    for prompt_text in (evidence_system, evidence_user, refute_system, refute_user):
        assert RAW_SECRET not in prompt_text
