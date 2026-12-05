import json

from spa.context import ReviewContext
from spa.sources.sonarqube_source import SonarQubeSource


def _write_report(tmp_path, issues):
    report = tmp_path / "sonar_issues.json"
    report.write_text(json.dumps({"issues": issues}))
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


def test_collect_filters_to_changed_files_in_diff_mode(tmp_path):
    (tmp_path / "api").mkdir()
    (tmp_path / "api" / "db.py").write_text("x = 1\ny = 2\nquery = 'SELECT 1'\n")
    report = _write_report(
        tmp_path,
        [
            {"rule": "r1", "severity": "BLOCKER", "component": "proj:api/db.py", "line": 3},
            {"rule": "r2", "severity": "MAJOR", "component": "proj:unrelated.py", "line": 1},
        ],
    )

    result = SonarQubeSource(report).collect(_context(tmp_path, changed_files=["api/db.py"]))

    assert len(result) == 1
    assert result[0]["component"] == "proj:api/db.py"


def test_collect_attaches_source_line_as_snippet(tmp_path):
    (tmp_path / "api").mkdir()
    (tmp_path / "api" / "db.py").write_text("x = 1\ny = 2\nquery = 'SELECT 1'\n")
    report = _write_report(
        tmp_path,
        [{"rule": "r1", "severity": "BLOCKER", "component": "proj:api/db.py", "line": 3}],
    )

    result = SonarQubeSource(report).collect(_context(tmp_path, changed_files=["api/db.py"]))

    assert result[0]["_snippet"] == "query = 'SELECT 1'"


def test_collect_includes_all_issues_in_full_mode(tmp_path):
    report = _write_report(
        tmp_path,
        [
            {"rule": "r1", "severity": "BLOCKER", "component": "proj:a.py", "line": 1},
            {"rule": "r2", "severity": "MAJOR", "component": "proj:b.py", "line": 1},
        ],
    )

    result = SonarQubeSource(report).collect(_context(tmp_path, changed_files=[], run_mode="full"))

    assert len(result) == 2
