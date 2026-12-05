from __future__ import annotations

import json
from pathlib import Path

from spa.finding import Finding

SARIF_SCHEMA_URI = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/"
    "sarif-schema-2.1.0.json"
)
LEVEL_MAP = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}


def build_sarif(findings: list[Finding], scanners: list[str] | None = None) -> dict:
    """Builds a SARIF 2.1.0 log, one "run" per scanner (DESIGN.md §2.8:
    "one logical run per source") so each tool gets distinct attribution in
    a dashboard that consumes this. `scanners` lets a caller force an empty
    run to appear for a configured-but-silent source (e.g. Trivy ran and
    found nothing) rather than omitting it entirely."""
    runs_by_scanner: dict[str, list[Finding]] = {name: [] for name in (scanners or [])}
    for f in findings:
        runs_by_scanner.setdefault(f.scanner, []).append(f)

    runs = []
    for scanner in sorted(runs_by_scanner):
        rules: dict[str, dict] = {}
        results = []
        for f in runs_by_scanner[scanner]:
            if f.rule_id not in rules:
                rule: dict = {"id": f.rule_id, "name": f.rule_id}
                if f.cwe:
                    rule["properties"] = {"tags": [f.cwe]}
                rules[f.rule_id] = rule
            result = {
                "ruleId": f.rule_id,
                "level": LEVEL_MAP.get(f.severity, "warning"),
                "message": {"text": f.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.file},
                            "region": {"startLine": f.line_start, "endLine": f.line_end},
                        }
                    }
                ],
            }
            if f.suppressed:
                result["suppressions"] = [
                    {"kind": "external", "justification": f.suppressed_reason or ""}
                ]
            results.append(result)
        runs.append(
            {
                "tool": {"driver": {"name": scanner, "rules": list(rules.values())}},
                "results": results,
            }
        )

    return {
        "$schema": SARIF_SCHEMA_URI,
        "version": "2.1.0",
        "runs": runs,
    }


def write_sarif(findings: list[Finding], path: Path, scanners: list[str] | None = None) -> None:
    path.write_text(json.dumps(build_sarif(findings, scanners), indent=2))
