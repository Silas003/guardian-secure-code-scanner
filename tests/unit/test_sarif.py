import json
from pathlib import Path

import jsonschema

from spa.finding import Finding
from spa.report.sarif import build_sarif, write_sarif

SCHEMA_PATH = (
    Path(__file__).resolve().parents[1] / "fixtures" / "schemas" / "sarif-schema-2.1.0.json"
)
SARIF_SCHEMA = json.loads(SCHEMA_PATH.read_text())


def _finding(**overrides):
    kwargs = dict(
        scanner="sonarqube",
        rule_id="python:S2077",
        cwe="CWE-89",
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


def test_sarif_output_validates_against_sarif_2_1_0_schema():
    findings = [
        _finding(),
        _finding(scanner="trivy", rule_id="CVE-2018-18074", severity="high", cwe=None),
        _finding(scanner="llm_skill_review", skill="authorization", rule_id="authz.bola"),
    ]

    sarif = build_sarif(findings)

    jsonschema.validate(instance=sarif, schema=SARIF_SCHEMA)


def test_each_scanner_gets_its_own_run():
    findings = [_finding(scanner="sonarqube"), _finding(scanner="trivy", rule_id="CVE-1")]

    sarif = build_sarif(findings)

    tool_names = {run["tool"]["driver"]["name"] for run in sarif["runs"]}
    assert tool_names == {"sonarqube", "trivy"}


def test_configured_scanner_with_no_findings_still_gets_an_empty_run():
    sarif = build_sarif([], scanners=["sonarqube", "trivy"])

    tool_names = {run["tool"]["driver"]["name"] for run in sarif["runs"]}
    assert tool_names == {"sonarqube", "trivy"}
    assert all(run["results"] == [] for run in sarif["runs"])


def test_severity_maps_to_sarif_level():
    sarif = build_sarif(
        [
            _finding(severity="critical"),
            _finding(severity="medium", rule_id="r2"),
            _finding(severity="low", rule_id="r3"),
        ]
    )
    levels = {r["ruleId"]: r["level"] for run in sarif["runs"] for r in run["results"]}
    assert levels["python:S2077"] == "error"
    assert levels["r2"] == "warning"
    assert levels["r3"] == "note"


def test_suppressed_finding_carries_a_suppression():
    finding = _finding().model_copy(update={"suppressed": True, "suppressed_reason": "mock cred"})

    sarif = build_sarif([finding])

    result = sarif["runs"][0]["results"][0]
    assert result["suppressions"][0]["justification"] == "mock cred"


def test_write_sarif_writes_valid_json(tmp_path):
    path = tmp_path / "out.sarif.json"
    write_sarif([_finding()], path)

    data = json.loads(path.read_text())
    jsonschema.validate(instance=data, schema=SARIF_SCHEMA)
