from spa.normalize.trivy import (
    normalize_secret,
    normalize_trivy_findings,
    normalize_vulnerabilities,
    normalize_vulnerability,
)


def _vuln(**overrides):
    vuln = {
        "VulnerabilityID": "CVE-2018-18074",
        "PkgName": "requests",
        "InstalledVersion": "2.6.0",
        "FixedVersion": "2.20.0",
        "Severity": "HIGH",
        "Title": "python-requests: Information disclosure from malicious URL",
        "CweIDs": ["CWE-200"],
        "_file": "requirements.txt",
        "_line": 2,
        "_snippet": "requests==2.6.0",
    }
    vuln.update(overrides)
    return vuln


def test_normalize_vulnerability_maps_severity_and_location():
    finding = normalize_vulnerability(_vuln(), run_mode="full")
    assert finding.severity == "high"
    assert finding.scanner == "trivy"
    assert finding.file == "requirements.txt"
    assert finding.line_start == 2
    assert finding.rule_id == "CVE-2018-18074"
    assert finding.cwe == "CWE-200"


def test_normalize_vulnerability_defaults_line_to_one_when_unlocated():
    vuln = _vuln()
    del vuln["_line"]
    finding = normalize_vulnerability(vuln, run_mode="full")
    assert finding.line_start == 1


def test_normalize_unknown_severity_defaults_to_low():
    finding = normalize_vulnerability(_vuln(Severity="UNKNOWN"), run_mode="full")
    assert finding.severity == "low"


def test_normalize_vulnerabilities_maps_each_entry():
    findings = normalize_vulnerabilities([_vuln(), _vuln(PkgName="django")], run_mode="full")
    assert len(findings) == 2


def _secret(**overrides):
    secret = {
        "RuleID": "stripe-access-token",
        "Category": "Stripe",
        "Severity": "CRITICAL",
        "Title": "Stripe Access Token",
        "_file": "config/settings.py",
        "_line": 1,
        "_snippet": "API_KEY = STRIPE***redacted***00",
    }
    secret.update(overrides)
    return secret


def test_normalize_secret_maps_fields_and_uses_cwe_798():
    finding = normalize_secret(_secret(), run_mode="full")
    assert finding.scanner == "trivy"
    assert finding.rule_id == "trivy-secret:stripe-access-token"
    assert finding.cwe == "CWE-798"
    assert finding.severity == "critical"
    assert finding.file == "config/settings.py"
    assert finding.code_snippet == "API_KEY = STRIPE***redacted***00"


def test_normalize_trivy_findings_dispatches_by_kind():
    raw = [
        {**_vuln(), "_kind": "vulnerability"},
        {**_secret(), "_kind": "secret"},
    ]

    findings = normalize_trivy_findings(raw, run_mode="full")

    rule_ids = {f.rule_id for f in findings}
    assert rule_ids == {"CVE-2018-18074", "trivy-secret:stripe-access-token"}
