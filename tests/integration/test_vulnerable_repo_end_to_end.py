"""End-to-end integration test (IMPLEMENTATION_PLAN.md Testing Strategy /
module layout: `tests/integration/`): drives the real `spa-agent review` CLI
entry point against the canonical `tests/fixtures/vulnerable-repo` fixture,
with its real `sonar_issues.json`/`trivy_report.json` recorded exports, and
only the LLM call itself stubbed (no network). This is the one test that
proves Sonar + Trivy + the skill-based LLM reviewer + scanner triage +
Policy Engine all compose correctly together, not just in isolation."""

import json
import shutil
import sys
from pathlib import Path

import pytest

import spa.cli as cli_module
import spa.orchestrator as orchestrator_module
from spa.triage.types import SkillReviewResult

REPO_ROOT = Path(__file__).resolve().parents[2]
FIXTURE_DIR = REPO_ROOT / "tests" / "fixtures" / "vulnerable-repo"
EXPECTED_FINDINGS = json.loads((FIXTURE_DIR / "expected_findings.json").read_text())


class _FixtureStubClient:
    """Confirms anything sent through the refute-pass (scanner triage), and
    on a fresh skill-review pass reports the two cases Sonar/Trivy can't
    catch (authz BOLA, hardcoded secret) -- exactly the planted cases
    IMPLEMENTATION_PLAN.md Phase 3's exit criteria calls out by name."""

    def run_skill_review(self, system_prompt, user_prompt, skill_names):
        if 'mode="refute"' in user_prompt:
            return SkillReviewResult(
                findings=[{"confirmed": True}], input_tokens=0, output_tokens=0
            )

        findings = []
        if "api/views/accounts.py" in user_prompt:
            skill = "authorization" if "authorization" in skill_names else skill_names[0]
            findings.append(
                {
                    "file": "api/views/accounts.py",
                    "line_start": 5,
                    "line_end": 5,
                    "severity": "high",
                    "skill": skill,
                    "rule_id": "authz.bola",
                    "cwe": "CWE-639",
                    "message": "Broken object-level authorization",
                    "rationale": "Caller-supplied account_id has no ownership check.",
                    "code_snippet": "return Account.objects.get(id=account_id)",
                    "suggested_fix": "Filter by request.user's own account.",
                    "confidence": 0.9,
                }
            )
        if "config/settings.py" in user_prompt:
            skill = "secrets" if "secrets" in skill_names else skill_names[0]
            findings.append(
                {
                    "file": "config/settings.py",
                    "line_start": 1,
                    "line_end": 1,
                    "severity": "critical",
                    "skill": skill,
                    "rule_id": "secrets.hardcoded-key",
                    "cwe": "CWE-798",
                    "message": "Hardcoded live-looking Stripe API key",
                    "rationale": "Live-format key committed directly in source.",
                    "code_snippet": 'STRIPE_API_KEY = "sk_live_***redacted***"',
                    "suggested_fix": "Move to an environment variable / secret manager.",
                    "confidence": 0.95,
                }
            )
        return SkillReviewResult(findings=findings, input_tokens=10, output_tokens=10)

    def generate_regression_test(self, system_prompt, user_prompt):
        return "NO_EVIDENCE"


@pytest.fixture(autouse=True)
def _stub_llm_client(monkeypatch):
    monkeypatch.setattr(orchestrator_module, "build_client", lambda: _FixtureStubClient())


def _copied_fixture_repo(tmp_path) -> Path:
    # A plain (non-git) copy: this repo itself has zero commits (verified
    # during development), so running the real fixture in place would hit
    # the "not a git repo" raw-filesystem-walk path anyway -- make that
    # explicit and isolated rather than relying on the outer repo's state.
    dest = tmp_path / "vulnerable-repo"
    shutil.copytree(FIXTURE_DIR, dest)
    return dest


def _run_cli(monkeypatch, argv):
    monkeypatch.setattr(sys, "argv", ["spa-agent", *argv])
    with pytest.raises(SystemExit) as exc_info:
        cli_module.main()
    return exc_info.value.code


def test_full_scan_covers_every_entry_in_expected_findings(tmp_path, monkeypatch):
    repo = _copied_fixture_repo(tmp_path)
    json_out = tmp_path / "result.json"

    exit_code = _run_cli(
        monkeypatch,
        [
            "review",
            "--repo",
            str(repo),
            "--mode",
            "full",
            "--sonar-report",
            str(repo / "sonar_issues.json"),
            "--trivy-report",
            str(repo / "trivy_report.json"),
            "--rollout-mode",
            "blocking",
            "--fail-on",
            "high",
            "--json-out",
            str(json_out),
        ],
    )

    result = json.loads(json_out.read_text())
    findings = result["findings"]

    def _category(finding: dict) -> str:
        return finding["skill"] or finding["scanner"]

    covered = {(f["file"], _category(f)) for f in findings if not f["suppressed"]}

    for expected in EXPECTED_FINDINGS:
        category = expected["category"]
        # Sonar/Trivy-sourced findings carry the scanner name, not a skill;
        # "dependency-security" has no scanner-name equivalent for Trivy, so
        # match it loosely by file instead of by category for that one case.
        if expected["file"] == "requirements.txt":
            assert any(
                f["file"] == "requirements.txt" for f in findings if not f["suppressed"]
            ), f"no finding covered {expected['file']}"
            continue
        assert (expected["file"], category) in covered or (
            expected["file"],
            "sonarqube",
        ) in covered, f"expected a finding for {expected['file']} ({category}), got: {covered}"

    # The planted critical/high-severity cases must actually block, per
    # Phase 1-4's whole point: deterministic gating on real findings.
    assert exit_code == 1
    assert result["decision"]["passed"] is False
    assert len(result["decision"]["blocking_findings"]) >= 1


def test_shadow_mode_never_fails_on_the_same_fixture(tmp_path, monkeypatch):
    repo = _copied_fixture_repo(tmp_path)

    exit_code = _run_cli(
        monkeypatch,
        [
            "review",
            "--repo",
            str(repo),
            "--mode",
            "full",
            "--sonar-report",
            str(repo / "sonar_issues.json"),
            "--trivy-report",
            str(repo / "trivy_report.json"),
            "--rollout-mode",
            "shadow",
        ],
    )

    assert exit_code == 0
