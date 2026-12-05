import json

from spa.context import ReviewContext
from spa.sources.trivy_source import TrivySource


def _write_report(tmp_path, results):
    report = tmp_path / "trivy_report.json"
    report.write_text(json.dumps({"Results": results}))
    return report


def _context(tmp_path, changed_files, run_mode="diff"):
    return ReviewContext(
        repo_root=str(tmp_path),
        run_mode=run_mode,
        platform="local",
        base_sha="base",
        head_sha="head",
        changed_files=changed_files,
    )


def test_collect_locates_package_pin_line(tmp_path):
    (tmp_path / "requirements.txt").write_text("django==2.0.0\nrequests==2.6.0\n")
    report = _write_report(
        tmp_path,
        [
            {
                "Target": "requirements.txt",
                "Vulnerabilities": [
                    {"VulnerabilityID": "CVE-2018-18074", "PkgName": "requests", "Severity": "HIGH"}
                ],
            }
        ],
    )

    result = TrivySource(report).collect(_context(tmp_path, changed_files=["requirements.txt"]))

    assert result[0]["_line"] == 2
    assert result[0]["_snippet"] == "requests==2.6.0"


def test_collect_filters_to_changed_files_in_diff_mode(tmp_path):
    (tmp_path / "requirements.txt").write_text("requests==2.6.0\n")
    report = _write_report(
        tmp_path,
        [
            {
                "Target": "requirements.txt",
                "Vulnerabilities": [{"PkgName": "requests", "Severity": "HIGH"}],
            },
            {
                "Target": "go.sum",
                "Vulnerabilities": [{"PkgName": "golang.org/x/net", "Severity": "HIGH"}],
            },
        ],
    )

    result = TrivySource(report).collect(_context(tmp_path, changed_files=["requirements.txt"]))

    assert len(result) == 1
    assert result[0]["_file"] == "requirements.txt"


def test_collect_defaults_to_line_one_when_package_not_found(tmp_path):
    (tmp_path / "requirements.txt").write_text("django==2.0.0\n")
    report = _write_report(
        tmp_path,
        [
            {
                "Target": "requirements.txt",
                "Vulnerabilities": [{"PkgName": "requests", "Severity": "HIGH"}],
            }
        ],
    )

    result = TrivySource(report).collect(_context(tmp_path, changed_files=["requirements.txt"]))

    assert result[0]["_line"] == 1
    assert result[0]["_snippet"] == ""


def test_vulnerability_entries_are_tagged_vulnerability_kind(tmp_path):
    (tmp_path / "requirements.txt").write_text("requests==2.6.0\n")
    report = _write_report(
        tmp_path,
        [
            {
                "Target": "requirements.txt",
                "Vulnerabilities": [{"PkgName": "requests", "Severity": "HIGH"}],
            }
        ],
    )

    result = TrivySource(report).collect(_context(tmp_path, changed_files=["requirements.txt"]))

    assert result[0]["_kind"] == "vulnerability"


def test_secret_entries_are_redacted_and_tagged_secret_kind(tmp_path):
    (tmp_path / "config.py").write_text('API_KEY = "sk_live_51Hc8xyz0000000000000000000000"\n')
    report = _write_report(
        tmp_path,
        [
            {
                "Target": "config.py",
                "Secrets": [
                    {
                        "RuleID": "stripe-access-token",
                        "Category": "Stripe",
                        "Severity": "CRITICAL",
                        "Title": "Stripe Access Token",
                        "StartLine": 1,
                        "EndLine": 1,
                        "Match": 'API_KEY = "sk_live_51Hc8xyz0000000000000000000000"',
                    }
                ],
            }
        ],
    )

    result = TrivySource(report).collect(_context(tmp_path, changed_files=["config.py"]))

    assert len(result) == 1
    assert result[0]["_kind"] == "secret"
    assert "Match" not in result[0]
    assert "sk_live_51Hc8xyz0000000000000000000000" not in result[0]["_snippet"]
    assert "***redacted***" in result[0]["_snippet"]
