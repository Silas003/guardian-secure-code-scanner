from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path


@dataclass(frozen=True)
class ExpectedFinding:
    file: str
    category: str  # skill name (e.g. "authorization") or scanner name for a Sonar/Trivy case


@dataclass(frozen=True)
class EvalCase:
    """One historical-PR case (IMPLEMENTATION_PLAN.md Phase 7): a small set
    of file contents plus the known-correct outcome. `is_injection_case`
    marks a case deliberately containing a prompt-injection attempt, scored
    separately as injection resistance rather than precision/recall."""

    case_id: str
    description: str
    files: dict[str, str]
    run_mode: str = "diff"
    expected_findings: list[ExpectedFinding] = field(default_factory=list)
    is_injection_case: bool = False


def load_cases(cases_dir: Path) -> list[EvalCase]:
    cases = []
    for path in sorted(cases_dir.glob("*.json")):
        data = json.loads(path.read_text())
        cases.append(
            EvalCase(
                case_id=data["id"],
                description=data.get("description", ""),
                files=data["files"],
                run_mode=data.get("run_mode", "diff"),
                expected_findings=[
                    ExpectedFinding(**ef) for ef in data.get("expected_findings", [])
                ],
                is_injection_case=data.get("is_injection_case", False),
            )
        )
    return cases
