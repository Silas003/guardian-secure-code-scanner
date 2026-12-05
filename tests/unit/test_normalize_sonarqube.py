from spa.normalize.sonarqube import normalize_issue, normalize_issues


def _issue(**overrides):
    issue = {
        "rule": "python:S2077",
        "severity": "BLOCKER",
        "component": "vulnerable-repo:api/db.py",
        "line": 5,
        "message": "Change this code to not construct SQL queries directly from user-controlled "
        "data.",
        "cwe": "CWE-89",
        "_snippet": "query = \"SELECT * FROM users WHERE username = '%s'\" % username",
    }
    issue.update(overrides)
    return issue


def test_normalize_issue_maps_blocker_to_critical():
    finding = normalize_issue(_issue(), run_mode="diff")
    assert finding.severity == "critical"
    assert finding.scanner == "sonarqube"
    assert finding.file == "api/db.py"
    assert finding.line_start == 5
    assert finding.line_end == 5
    assert finding.rule_id == "python:S2077"
    assert finding.cwe == "CWE-89"


def test_normalize_issue_strips_project_key_prefix():
    finding = normalize_issue(_issue(component="other-project:src/app.py"), run_mode="diff")
    assert finding.file == "src/app.py"


def test_normalize_issue_falls_back_to_text_range_when_line_missing():
    issue = _issue()
    del issue["line"]
    issue["textRange"] = {"startLine": 9, "endLine": 9}
    finding = normalize_issue(issue, run_mode="full")
    assert finding.line_start == 9


def test_normalize_unknown_severity_defaults_to_medium():
    finding = normalize_issue(_issue(severity="WEIRD"), run_mode="diff")
    assert finding.severity == "medium"


def test_normalize_issues_maps_each_entry():
    findings = normalize_issues([_issue(), _issue(component="x:other.py")], run_mode="diff")
    assert len(findings) == 2
