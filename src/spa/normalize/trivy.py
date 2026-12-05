from __future__ import annotations

from spa.finding import Finding

SEVERITY_MAP = {
    "CRITICAL": "critical",
    "HIGH": "high",
    "MEDIUM": "medium",
    "LOW": "low",
    "UNKNOWN": "low",
}


def normalize_vulnerability(vuln: dict, run_mode: str) -> Finding:
    """Maps one Trivy Results[].Vulnerabilities[] entry onto the common
    Finding schema. Trivy's own findings are package-level, not line-level --
    `_file`, `_line`, and `_snippet` are injected by TrivySource, not part of
    Trivy's own output."""
    severity = SEVERITY_MAP.get(str(vuln.get("Severity", "")).upper(), "medium")
    cwe_ids = vuln.get("CweIDs") or []
    cwe = str(cwe_ids[0]) if cwe_ids else None
    pkg = vuln.get("PkgName", "unknown")
    installed = vuln.get("InstalledVersion", "")
    message = str(vuln.get("Title") or f"{pkg} {installed}: known vulnerability")
    line = int(vuln.get("_line", 1))
    return Finding.create(
        scanner="trivy",
        rule_id=str(vuln.get("VulnerabilityID", "unknown")),
        cwe=cwe,
        severity=severity,
        file=str(vuln.get("_file", "unknown")),
        line_start=line,
        line_end=line,
        message=message,
        code_snippet=str(vuln.get("_snippet") or f"{pkg}=={installed}"),
        run_mode=run_mode,
    )


def normalize_vulnerabilities(results: list[dict], run_mode: str) -> list[Finding]:
    return [normalize_vulnerability(v, run_mode) for v in results]


def normalize_secret(secret: dict, run_mode: str) -> Finding:
    """Maps one Trivy Results[].Secrets[] entry onto the common Finding
    schema. `_snippet` here is already redacted by TrivySource -- the raw
    secret value never reaches this function (PRD.md §13)."""
    severity = SEVERITY_MAP.get(str(secret.get("Severity", "")).upper(), "medium")
    category = secret.get("Category") or "secret"
    message = str(secret.get("Title") or f"Hardcoded {category} detected")
    return Finding.create(
        scanner="trivy",
        rule_id=f"trivy-secret:{secret.get('RuleID', 'unknown')}",
        cwe="CWE-798",
        severity=severity,
        file=str(secret.get("_file", "unknown")),
        line_start=int(secret.get("_line", 1)),
        line_end=int(secret.get("_line", 1)),
        message=message,
        code_snippet=str(secret.get("_snippet", "")),
        run_mode=run_mode,
    )


def normalize_trivy_findings(raw_findings: list[dict], run_mode: str) -> list[Finding]:
    """Dispatches each raw TrivySource entry to the right normalizer based on
    the `_kind` tag TrivySource attaches (vulnerability vs secret)."""
    findings = []
    for raw in raw_findings:
        if raw.get("_kind") == "secret":
            findings.append(normalize_secret(raw, run_mode))
        else:
            findings.append(normalize_vulnerability(raw, run_mode))
    return findings
