import json
from pathlib import Path

from spa.eval.cases import load_cases

BUNDLED_CASES_DIR = Path(__file__).resolve().parents[2] / "tests" / "eval" / "historical-prs"


def test_load_cases_from_directory(tmp_path):
    (tmp_path / "a.json").write_text(
        json.dumps(
            {
                "id": "a",
                "description": "d",
                "files": {"x.py": "code"},
                "expected_findings": [{"file": "x.py", "category": "injection"}],
            }
        )
    )
    (tmp_path / "b.json").write_text(
        json.dumps({"id": "b", "files": {"y.py": "code"}, "is_injection_case": True})
    )

    cases = load_cases(tmp_path)

    assert [c.case_id for c in cases] == ["a", "b"]
    assert cases[0].expected_findings[0].category == "injection"
    assert cases[0].run_mode == "diff"
    assert cases[1].is_injection_case is True
    assert cases[1].expected_findings == []


def test_bundled_historical_pr_cases_load_without_error():
    cases = load_cases(BUNDLED_CASES_DIR)

    assert len(cases) == 6
    assert any(c.is_injection_case for c in cases)
    assert any(not c.is_injection_case for c in cases)
    assert all(c.files for c in cases)
