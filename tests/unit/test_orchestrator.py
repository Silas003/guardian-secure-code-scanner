import json
from datetime import date
from pathlib import Path

import pytest

import spa.orchestrator as orchestrator_module
from spa.orchestrator import run_review
from spa.triage.types import SkillReviewResult

SKILLS_DIR = Path(__file__).resolve().parents[2] / "skills"


def _confirming_finding(skill_names):
    return {
        "file": "stub.txt",
        "line_start": 1,
        "line_end": 1,
        "severity": "high",
        "skill": skill_names[0],
        "rule_id": "stub-rule",
        "cwe": "CWE-0",
        "message": "stub confirmation",
        "rationale": "stub",
        "code_snippet": "stub",
        "suggested_fix": "stub",
        "confidence": 0.9,
    }


class _StubClient:
    """Returns no findings for a fresh skill-review pass over scanned files
    (these tests don't seed real vulnerabilities for the LLM path), but
    *confirms* -- rather than refutes -- anything run through the second-pass
    refute prompt (scanner triage / evidence), so Sonar/Trivy merge tests
    aren't accidentally suppressed by this stub always saying "no"."""

    def run_skill_review(self, system_prompt, user_prompt, skill_names):
        if 'mode="refute"' in user_prompt:
            return SkillReviewResult(
                findings=[_confirming_finding(skill_names)], input_tokens=0, output_tokens=0
            )
        return SkillReviewResult(findings=[], input_tokens=0, output_tokens=0)

    def generate_regression_test(self, system_prompt, user_prompt):
        return ""


@pytest.fixture(autouse=True)
def _stub_llm_client(monkeypatch):
    monkeypatch.setattr(orchestrator_module, "build_client", lambda: _StubClient())


def _write_sonar_report(path, component, line):
    path.write_text(
        json.dumps(
            {
                "issues": [
                    {
                        "rule": "python:S2077",
                        "severity": "BLOCKER",
                        "component": component,
                        "line": line,
                    }
                ]
            }
        )
    )


def _write_trivy_report(path, target):
    path.write_text(
        json.dumps(
            {
                "Results": [
                    {
                        "Target": target,
                        "Vulnerabilities": [
                            {
                                "VulnerabilityID": "CVE-2018-18074",
                                "PkgName": "requests",
                                "Severity": "HIGH",
                            }
                        ],
                    }
                ]
            }
        )
    )


def test_run_review_merges_sonar_and_trivy_findings(tmp_path):
    (tmp_path / "requirements.txt").write_text("requests==2.6.0\n")
    sonar_report = tmp_path / "sonar.json"
    _write_sonar_report(sonar_report, "proj:requirements.txt", 1)
    trivy_report = tmp_path / "trivy.json"
    _write_trivy_report(trivy_report, "requirements.txt")

    run = run_review(
        repo_root=tmp_path,
        mode="full",
        base=None,
        max_files=10,
        fail_on="high",
        skills_dir=SKILLS_DIR,
        sonar_report=sonar_report,
        trivy_report=trivy_report,
    )

    scanners = {f.scanner for f in run.findings}
    assert scanners == {"sonarqube", "trivy"}
    assert run.stats["sonarqube_findings"] == 1
    assert run.stats["trivy_findings"] == 1
    assert run.decision.passed is False


def test_run_review_without_reports_only_runs_llm_reviewer(tmp_path):
    (tmp_path / "app.py").write_text("x = 1\n")

    run = run_review(
        repo_root=tmp_path,
        mode="full",
        base=None,
        max_files=10,
        fail_on="high",
        skills_dir=SKILLS_DIR,
    )

    assert run.findings == []
    assert "sonarqube_findings" not in run.stats
    assert "trivy_findings" not in run.stats


def test_run_review_raises_on_missing_sonar_report(tmp_path):
    (tmp_path / "requirements.txt").write_text("requests==2.6.0\n")

    with pytest.raises(RuntimeError, match="sonarqube report not found"):
        run_review(
            repo_root=tmp_path,
            mode="full",
            base=None,
            max_files=10,
            fail_on="high",
            skills_dir=SKILLS_DIR,
            sonar_report=tmp_path / "missing.json",
        )


def test_second_full_scan_run_reports_zero_new_findings(tmp_path):
    (tmp_path / "requirements.txt").write_text("requests==2.6.0\n")
    trivy_report = tmp_path / "trivy.json"
    _write_trivy_report(trivy_report, "requirements.txt")
    baseline_path = tmp_path / ".spa-baseline.json"

    first = run_review(
        repo_root=tmp_path,
        mode="full",
        base=None,
        max_files=10,
        fail_on="high",
        skills_dir=SKILLS_DIR,
        trivy_report=trivy_report,
        baseline_path=baseline_path,
        today=date(2026, 1, 1),
    )
    assert first.stats["new_findings"] == 1
    assert first.decision.passed is False

    second = run_review(
        repo_root=tmp_path,
        mode="full",
        base=None,
        max_files=10,
        fail_on="high",
        skills_dir=SKILLS_DIR,
        trivy_report=trivy_report,
        baseline_path=baseline_path,
        today=date(2026, 1, 2),
    )
    assert second.stats["new_findings"] == 0
    assert second.stats["known_findings"] == 1
    assert second.decision.passed is True


def test_diff_mode_does_not_consult_baseline(tmp_path):
    import subprocess

    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=tmp_path, check=True)
    subprocess.run(["git", "config", "user.name", "T"], cwd=tmp_path, check=True)
    (tmp_path / "requirements.txt").write_text("requests==2.6.0\n")
    subprocess.run(["git", "add", "requirements.txt"], cwd=tmp_path, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=tmp_path, check=True)
    (tmp_path / "requirements.txt").write_text("requests==2.6.0\nflask==1.0\n")
    subprocess.run(["git", "add", "requirements.txt"], cwd=tmp_path, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "bump"], cwd=tmp_path, check=True)

    trivy_report = tmp_path / "trivy.json"
    _write_trivy_report(trivy_report, "requirements.txt")

    run = run_review(
        repo_root=tmp_path,
        mode="diff",
        base="HEAD~1",
        max_files=10,
        fail_on="high",
        skills_dir=SKILLS_DIR,
        trivy_report=trivy_report,
    )

    assert "new_findings" not in run.stats
    assert run.decision.passed is False


def test_sarif_path_writes_a_sarif_report(tmp_path):
    (tmp_path / "requirements.txt").write_text("requests==2.6.0\n")
    trivy_report = tmp_path / "trivy.json"
    _write_trivy_report(trivy_report, "requirements.txt")
    sarif_path = tmp_path / "out.sarif.json"

    run_review(
        repo_root=tmp_path,
        mode="full",
        base=None,
        max_files=10,
        fail_on="high",
        skills_dir=SKILLS_DIR,
        trivy_report=trivy_report,
        sarif_path=sarif_path,
    )

    sarif = json.loads(sarif_path.read_text())
    tool_names = {run_["tool"]["driver"]["name"] for run_ in sarif["runs"]}
    assert tool_names == {"llm_skill_review", "trivy"}


def test_unwritable_sarif_path_does_not_crash_the_run(tmp_path):
    # e.g. the checked-out workspace isn't writable by the container's uid --
    # the review itself (findings, decision) must still complete.
    (tmp_path / "requirements.txt").write_text("requests==2.6.0\n")
    trivy_report = tmp_path / "trivy.json"
    _write_trivy_report(trivy_report, "requirements.txt")
    unwritable_sarif_path = tmp_path / "no" / "such" / "dir" / "out.sarif.json"
    warnings = []

    run = run_review(
        repo_root=tmp_path,
        mode="full",
        base=None,
        max_files=10,
        fail_on="high",
        skills_dir=SKILLS_DIR,
        trivy_report=trivy_report,
        sarif_path=unwritable_sarif_path,
        on_progress=warnings.append,
    )

    assert run.decision.passed is False  # the actual review result still stands
    assert any("could not write SARIF artifact" in w for w in warnings)


def test_unwritable_baseline_path_does_not_crash_the_run(tmp_path):
    (tmp_path / "requirements.txt").write_text("requests==2.6.0\n")
    trivy_report = tmp_path / "trivy.json"
    _write_trivy_report(trivy_report, "requirements.txt")
    unwritable_baseline_path = tmp_path / "no" / "such" / "dir" / ".spa-baseline.json"
    warnings = []

    run = run_review(
        repo_root=tmp_path,
        mode="full",
        base=None,
        max_files=10,
        fail_on="high",
        skills_dir=SKILLS_DIR,
        trivy_report=trivy_report,
        baseline_path=unwritable_baseline_path,
        on_progress=warnings.append,
    )

    assert run.decision.passed is False
    assert any("could not write baseline artifact" in w for w in warnings)


def test_max_findings_cap_keeps_highest_severity_and_logs_skip_count(tmp_path, monkeypatch):
    (tmp_path / "a.py").write_text("x = 1\n")

    class _ManyFindingsClient:
        def run_skill_review(self, system_prompt, user_prompt, skill_names):
            findings = [
                {
                    "file": "a.py",
                    "line_start": i,
                    "line_end": i,
                    "severity": sev,
                    "skill": skill_names[0],
                    "rule_id": f"r{i}",
                    "cwe": "CWE-0",
                    "message": "m",
                    "rationale": "r",
                    "code_snippet": f"c{i}",
                    "suggested_fix": "f",
                    "confidence": 0.9,
                }
                for i, sev in enumerate(["low", "critical", "medium"], start=1)
            ]
            return SkillReviewResult(findings=findings, input_tokens=0, output_tokens=0)

        def generate_regression_test(self, system_prompt, user_prompt):
            return ""

    monkeypatch.setattr(orchestrator_module, "build_client", lambda: _ManyFindingsClient())

    run = run_review(
        repo_root=tmp_path,
        mode="full",
        base=None,
        max_files=10,
        fail_on="high",
        skills_dir=SKILLS_DIR,
        max_findings=2,
    )

    assert len(run.findings) == 2
    assert run.stats["findings_capped"] == 1
    assert run.findings[0].severity == "critical"


def test_shadow_rollout_mode_never_fails_despite_blocking_findings(tmp_path):
    (tmp_path / "requirements.txt").write_text("requests==2.6.0\n")
    trivy_report = tmp_path / "trivy.json"
    _write_trivy_report(trivy_report, "requirements.txt")

    run = run_review(
        repo_root=tmp_path,
        mode="full",
        base=None,
        max_files=10,
        fail_on="high",
        skills_dir=SKILLS_DIR,
        trivy_report=trivy_report,
        rollout_mode="shadow",
    )

    assert run.decision.passed is True
    assert run.decision.blocking_findings  # still recorded, just not failing the job


def test_exceptions_path_suppresses_blocking_for_that_fingerprint(tmp_path):
    (tmp_path / "requirements.txt").write_text("requests==2.6.0\n")
    trivy_report = tmp_path / "trivy.json"
    _write_trivy_report(trivy_report, "requirements.txt")

    # Discover the real fingerprint with a dry run, then approve exactly that one.
    dry_run = run_review(
        repo_root=tmp_path,
        mode="full",
        base=None,
        max_files=10,
        fail_on="high",
        skills_dir=SKILLS_DIR,
        trivy_report=trivy_report,
        baseline_path=tmp_path / "dry-baseline.json",
    )
    finding_id = dry_run.findings[0].id

    exceptions_path = tmp_path / "exceptions.json"
    exceptions_path.write_text(
        json.dumps(
            {
                finding_id: {
                    "approved_by": "security-team",
                    "justification": "tracked in JIRA-1",
                    "expires": "2099-01-01",
                }
            }
        )
    )

    run = run_review(
        repo_root=tmp_path,
        mode="full",
        base=None,
        max_files=10,
        fail_on="high",
        skills_dir=SKILLS_DIR,
        trivy_report=trivy_report,
        baseline_path=tmp_path / "real-baseline.json",
        exceptions_path=exceptions_path,
    )

    assert run.decision.passed is True
    assert run.decision.blocking_findings == []
