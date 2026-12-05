from __future__ import annotations

import json
import re
from pathlib import Path

from spa.context import ReviewContext
from spa.redact import redact_value
from spa.repo_scan import read_file_capped
from spa.sources.base import RawFinding


class TrivySource:
    """Consumes a recorded Trivy JSON report -- produced earlier in the
    pipeline, not a live scan (IMPLEMENTATION_PLAN.md Phase 1). Trivy's own
    findings are dependency-level, not line-level, so this best-effort-locates
    the pinning line in the manifest for a readable PR comment; falls back to
    line 1 if the package name isn't found there."""

    name = "trivy"

    def __init__(self, report_path: Path):
        self.report_path = Path(report_path)

    def collect(self, context: ReviewContext) -> list[RawFinding]:
        data = json.loads(self.report_path.read_text())
        changed = set(context.changed_files) if context.run_mode == "diff" else None
        repo_root = Path(context.repo_root)

        selected: list[RawFinding] = []
        for result in data.get("Results", []):
            target = str(result.get("Target", ""))
            if changed is not None and target not in changed:
                continue
            for vuln in result.get("Vulnerabilities") or []:
                line, snippet = _locate_package(repo_root / target, str(vuln.get("PkgName", "")))
                selected.append(
                    {
                        **vuln,
                        "_file": target,
                        "_line": line,
                        "_snippet": snippet,
                        "_kind": "vulnerability",
                    }
                )
            for secret in result.get("Secrets") or []:
                selected.append(_redact_secret(secret, target))
        return selected


def _redact_secret(secret: dict, target: str) -> RawFinding:
    """Deliberately does NOT spread the raw `secret` dict -- the raw `Match`
    value is read exactly once, to compute the redacted placeholder, and is
    never itself placed in the returned dict. This is what makes "no raw
    secret downstream of this point" a structural guarantee rather than a
    convention every later consumer has to remember (PRD.md §13)."""
    redacted = redact_value(str(secret.get("Match", "")))
    return {
        "RuleID": secret.get("RuleID", "unknown"),
        "Category": secret.get("Category"),
        "Severity": secret.get("Severity", "UNKNOWN"),
        "Title": secret.get("Title", ""),
        "_file": target,
        "_line": int(secret.get("StartLine", 1)),
        "_snippet": redacted,
        "_kind": "secret",
    }


def _locate_package(path: Path, pkg_name: str) -> tuple[int, str]:
    if not pkg_name:
        return 1, ""
    text, _ = read_file_capped(path)
    pattern = re.compile(rf"^\s*{re.escape(pkg_name)}\b", re.IGNORECASE)
    for i, line in enumerate(text.splitlines(), start=1):
        if pattern.match(line):
            return i, line.strip()
    return 1, ""
