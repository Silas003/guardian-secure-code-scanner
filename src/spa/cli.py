from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from spa import __version__
from spa.baseline import DEFAULT_BASELINE_FILENAME, commit_and_push_baseline
from spa.config import load_config
from spa.orchestrator import ReviewRun, run_review
from spa.repo_scan import get_head_commit_message
from spa.report.sarif import build_sarif
from spa.report.terminal import format_report, json_payload, write_json_artifact
from spa.sources.llm_skill_reviewer import DEFAULT_CONCURRENCY

DEFAULT_SKILLS_DIR = Path(__file__).resolve().parents[2] / "skills"
DEFAULT_AUDIT_ARTIFACT_FILENAME = "spa-audit.json"

EXIT_SUCCESS = 0
EXIT_POLICY_FAILURE = 1
EXIT_USAGE = 2
EXIT_STALE_PATCH = 3

ERROR_PREFIX = "spa-agent: error:"
WARNING_PREFIX = "spa-agent: warning:"
INTERNAL_ERROR_PREFIX = "spa-agent: internal error:"


def _resolve_color(flag: bool | None) -> bool:
    """Color only when the user asked for it, or stdout is a real terminal
    and the standard NO_COLOR opt-out isn't set -- piping the report to a
    file/log must not leave ANSI escapes behind."""
    if flag is not None:
        return flag
    return sys.stdout.isatty() and not os.environ.get("NO_COLOR")


def _report_format(args: argparse.Namespace) -> str:
    if args.format is not None:
        return args.format
    return "text" if _resolve_color(args.color) else "markdown"


def _report_color(args: argparse.Namespace, report_format: str) -> bool:
    """`--format text --no-color` is a legal combination (plain text without
    escapes), so the explicit color flag wins over the format's default."""
    return report_format == "text" and _resolve_color(args.color)


def _report_link_context(adapter: object | None) -> tuple[str | None, str | None, str | None]:
    """(platform, repo_url, commit_sha) for turning `file:line` text into a
    clickable link on Markdown surfaces. Local runs get no link rather than
    a broken one."""
    if adapter is None:
        return None, None, None
    platform = getattr(adapter, "name", None)
    if platform == "github":
        repository = getattr(adapter, "repository", None)
        sha = getattr(adapter, "pr_head_sha", None) or getattr(adapter, "sha", None)
        url = f"https://github.com/{repository}" if repository else None
        return platform, url, sha
    if platform == "gitlab":
        return platform, os.environ.get("CI_PROJECT_URL"), getattr(adapter, "sha", None)
    return platform, None, None


def _write_github_outputs(run: ReviewRun) -> None:
    """Expose counts to downstream workflow steps (`steps.review.outputs.*`).
    `GITHUB_OUTPUT` is absent outside Actions, so this is a no-op locally."""
    path = os.environ.get("GITHUB_OUTPUT")
    if not path:
        return
    visible = [f for f in run.findings if not f.suppressed]
    values = {
        "passed": "true" if run.decision.passed else "false",
        "findings-count": str(len(visible)),
        "blocking-count": str(len(run.decision.blocking_findings)),
    }
    try:
        with open(path, "a") as fh:
            for key, value in values.items():
                fh.write(f"{key}={value}\n")
    except OSError as exc:
        print(f"{WARNING_PREFIX} could not write GITHUB_OUTPUT: {exc}", file=sys.stderr)


def _env(name: str) -> str | None:
    """A Docker-action's `args:` list is static -- it can't conditionally
    omit a flag per-input -- so action.yml passes optional inputs as SPA_*
    env vars instead; this is the single place that reads them back as CLI
    defaults. An explicit flag always wins over the env var."""
    return os.environ.get(name) or None


def _add_review_parser(subparsers: argparse._SubParsersAction) -> None:
    parser = subparsers.add_parser(
        "review", help="Run the skill-based LLM review against a local repo"
    )
    parser.add_argument(
        "--repo", default=".", help="Path to the repository to review (default: cwd)"
    )
    parser.add_argument("--mode", choices=["diff", "full"], default=_env("SPA_MODE"))
    parser.add_argument(
        "--platform",
        choices=["local", "github", "gitlab"],
        default="local",
        help="'local' prints to the terminal only; 'github'/'gitlab' also post PR/MR comments, "
        "upload SARIF, and write a job summary via that platform's adapter",
    )
    parser.add_argument(
        "--base", default=None, help="Base ref for diff mode (default: working tree vs HEAD)"
    )
    parser.add_argument(
        "--max-files", type=int, default=40, help="Max files to review in full mode"
    )
    parser.add_argument(
        "--fail-on",
        choices=["critical", "high", "medium", "low"],
        default=_env("SPA_FAIL_ON"),
        help="Severity floor; overrides .spa.yml if set (default: .spa.yml, else 'high')",
    )
    parser.add_argument(
        "--rollout-mode",
        choices=["shadow", "advisory", "blocking"],
        default=_env("SPA_ROLLOUT_MODE"),
        help="Overrides .spa.yml if set (default: .spa.yml, else 'shadow' -- logs only)",
    )
    parser.add_argument(
        "--skills-dir",
        default=_env("SPA_SKILLS_DIR") or str(DEFAULT_SKILLS_DIR),
        help="Defaults to SPA_SKILLS_DIR (set by the packaged image to the pinned skill "
        "library -- DESIGN.md §2.4) or, in a source checkout, the repo's own skills/",
    )
    parser.add_argument("--json-out", default=None, help="Optional path to write a JSON artifact")
    parser.add_argument(
        "--concurrency",
        type=int,
        default=DEFAULT_CONCURRENCY,
        help="Max concurrent LLM API calls",
    )
    parser.add_argument(
        "--sonar-report",
        default=_env("SPA_SONAR_REPORT"),
        help="Path to a recorded SonarQube issues-search JSON export",
    )
    parser.add_argument(
        "--trivy-report",
        default=_env("SPA_TRIVY_REPORT"),
        help="Path to a recorded Trivy JSON report",
    )
    parser.add_argument(
        "--baseline-path",
        default=None,
        help="Full-scan mode only: path to the baseline file (default: <repo>/.spa-baseline.json)",
    )
    parser.add_argument(
        "--commit-baseline",
        action="store_true",
        help="Full-scan mode only: commit and push the baseline file if it changed. A full-scan "
        "CI job runs on a fresh checkout every time, so without this the baseline is lost between "
        "runs (DESIGN.md §6 expects it committed). Needs a checkout with push access.",
    )
    parser.add_argument(
        "--baseline-branch",
        default=None,
        help="Branch to push the baseline commit to with --commit-baseline (default: current HEAD)",
    )
    parser.add_argument(
        "--sarif-out",
        default=_env("SPA_SARIF_OUT"),
        help="Optional path to write a SARIF 2.1.0 report (default: $SPA_SARIF_OUT)",
    )
    parser.add_argument(
        "--require-evidence",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Require reproducible evidence (regression test or second-pass refute) before a "
        "confirmed finding can block; overrides .spa.yml in either direction if set "
        "(--no-require-evidence forces it off even when .spa.yml sets it true)",
    )
    parser.add_argument(
        "--max-findings",
        type=int,
        default=None,
        help="Cap the total number of reported findings, keeping the highest-severity ones; "
        "overrides .spa.yml if set",
    )
    parser.add_argument(
        "--exceptions-path",
        default=None,
        help="Path to the exception list (default: <repo>/.spa-exceptions.json per .spa.yml)",
    )
    parser.add_argument(
        "--timeout-seconds",
        type=float,
        default=None,
        help="Hard wall-clock cap on the LLM review pass; anything not yet started when it's "
        "hit is cancelled with an explicit skip count logged (PRD.md cost/latency NFR)",
    )
    parser.add_argument(
        "--max-total-tokens",
        type=int,
        default=None,
        help="Hard cap on total input+output tokens across the LLM review pass; same "
        "logged-skip behavior as --timeout-seconds",
    )
    parser.add_argument(
        "--format",
        choices=["text", "markdown", "json"],
        default=None,
        help="stdout report format (default: text on a TTY, markdown when piped)",
    )
    parser.add_argument(
        "--color",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Force ANSI color on/off (default: on for a TTY unless NO_COLOR is set)",
    )
    parser.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        help="Suppress progress lines; the final report is still printed",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Show every skipped file instead of the first 20",
    )


def _add_remediate_parser(subparsers: argparse._SubParsersAction) -> None:
    parser = subparsers.add_parser(
        "remediate",
        help="Write-scoped: apply an already-accepted, SHA-bound patch (separate job only; "
        "DESIGN.md §2.9)",
    )
    parser.add_argument("--repo", default=".", help="Path to the checked-out repo/branch")
    parser.add_argument("--platform", choices=["github", "gitlab"], required=True)
    parser.add_argument(
        "--branch",
        default=_env("SPA_BRANCH"),
        help="Branch to push the committed fix to (default: $SPA_BRANCH). On GitHub this is "
        "optional -- when omitted, the triggering comment's PR head is resolved and checked "
        "out automatically (GitHubRemediationAdapter.resolve_and_checkout_pr_head). Required "
        "for GitLab, which has no equivalent PR-lookup wired in yet.",
    )


def _run_remediate(args: argparse.Namespace) -> None:
    from spa.remediation.sha_binding import is_patch_current

    repo_root = Path(args.repo).resolve()
    if args.platform == "github":
        from spa.remediation.adapters import GitHubRemediationAdapter

        adapter = GitHubRemediationAdapter(repo_root=repo_root)
        # An explicit --branch/$SPA_BRANCH (set by an older consumer
        # workflow, or GitLab-style manual pre-checkout) is honored as-is;
        # otherwise resolve the PR's current head ourselves -- this is what
        # lets a GitHub consumer workflow skip pre-resolving a ref at all.
        branch = args.branch or adapter.resolve_and_checkout_pr_head()
    else:
        from spa.remediation.adapters import GitLabRemediationAdapter

        adapter = GitLabRemediationAdapter(repo_root=repo_root)
        if not args.branch:
            print(
                f"{ERROR_PREFIX} --branch (or $SPA_BRANCH) is required for "
                "remediate --platform gitlab",
                file=sys.stderr,
            )
            sys.exit(EXIT_USAGE)
        branch = args.branch

    accept_event = adapter.get_accept_event()
    if not accept_event.finding_id:
        print(f"{ERROR_PREFIX} no finding id for this Accept event", file=sys.stderr)
        sys.exit(EXIT_USAGE)

    # Decoded straight from the PR/MR comment thread itself -- never a
    # separate CI artifact a different, independently-triggered job would
    # have to go find and download (report/comments.finding_marker).
    patch = adapter.get_patch()
    if patch is None:
        print(
            f"{ERROR_PREFIX} no pending patch found for finding {accept_event.finding_id}",
            file=sys.stderr,
        )
        sys.exit(EXIT_USAGE)

    if not is_patch_current(patch, accept_event.head_sha):
        adapter.post_comment(
            "The branch moved since this fix was generated (patch targets "
            f"`{patch.target_sha[:8]}`, HEAD is now `{accept_event.head_sha[:8]}`), so it "
            "was not applied. Reply **apply fix** again on the finding to regenerate it "
            "against the current head, or push the fix manually."
        )
        print(
            f"{ERROR_PREFIX} patch is stale; nothing was applied. Reply **apply fix** again "
            "on the finding to regenerate it, or push the fix manually.",
            file=sys.stderr,
        )
        sys.exit(EXIT_STALE_PATCH)

    result = adapter.commit_patch(patch, branch)
    adapter.trigger_rerun()
    print(f"spa-agent: committed accepted fix as {result.sha} ({result.url})")
    sys.exit(EXIT_SUCCESS)


def _add_lifecycle_parser(subparsers: argparse._SubParsersAction) -> None:
    parser = subparsers.add_parser(
        "lifecycle",
        help="Record a Reject/Ignore/Request-exception decision from a PR/MR comment "
        "(read-only; Accept goes through `spa-agent remediate` since it needs write "
        "credentials -- DESIGN.md §2.9, PRD.md FR11)",
    )
    parser.add_argument("--repo", default=".", help="Path to the checked-out repo")
    parser.add_argument("--platform", choices=["github", "gitlab"], required=True)
    parser.add_argument(
        "--lifecycle-log",
        default=None,
        help="Path to the decisions log (default: <repo>/.spa-lifecycle.json)",
    )
    parser.add_argument(
        "--pending-exceptions",
        default=None,
        help="Path to the pending-exceptions file a security approver reviews "
        "(default: <repo>/.spa-pending-exceptions.json)",
    )


def _run_lifecycle(args: argparse.Namespace) -> None:
    from datetime import date

    from spa.remediation.commands import command_from_github_event, command_from_gitlab_event
    from spa.remediation.lifecycle import (
        DEFAULT_LIFECYCLE_LOG_FILENAME,
        DEFAULT_PENDING_EXCEPTIONS_FILENAME,
        record_decision,
        request_exception,
    )

    repo_root = Path(args.repo).resolve()
    event = (
        command_from_github_event() if args.platform == "github" else command_from_gitlab_event()
    )
    command = event.command

    if command is None or command.action not in ("reject", "ignore", "exception"):
        print(
            f"{ERROR_PREFIX} no reject/ignore/exception command found in the triggering " "comment",
            file=sys.stderr,
        )
        sys.exit(EXIT_USAGE)

    user = event.user or "unknown"
    today = date.today()
    log_path = (
        Path(args.lifecycle_log)
        if args.lifecycle_log
        else repo_root / DEFAULT_LIFECYCLE_LOG_FILENAME
    )
    record_decision(
        log_path, command.finding_id, command.action, user, command.justification, today
    )

    if command.action == "exception":
        acknowledgment = (
            f"Recorded **exception request** for finding `{command.finding_id}` (by @{user}). "
            "A security approver still has to approve it; the merge gate stays blocked until "
            "they do."
        )
    elif command.action == "ignore":
        acknowledgment = (
            f"Recorded **ignore** for finding `{command.finding_id}` (by @{user}). It stays in "
            "the audit log. Push a commit that fixes it to clear the gate."
        )
    else:
        acknowledgment = (
            f"Recorded **reject** for finding `{command.finding_id}` (by @{user}). No code was "
            "changed. Push a commit that fixes it to clear the gate, or reply **apply fix** on "
            "its inline comment to use the suggested fix."
        )

    if command.action == "exception":
        pending_path = (
            Path(args.pending_exceptions)
            if args.pending_exceptions
            else repo_root / DEFAULT_PENDING_EXCEPTIONS_FILENAME
        )
        request_exception(
            pending_path, command.finding_id, user, command.justification or "", today
        )

    if args.platform == "github":
        from spa.adapters.github import GitHubAdapter

        adapter = GitHubAdapter()
    else:
        from spa.adapters.gitlab import GitLabAdapter

        adapter = GitLabAdapter()
    adapter.post_comment(acknowledgment)

    print(f"spa-agent: {acknowledgment}")
    sys.exit(EXIT_SUCCESS)


DEFAULT_EVAL_CASES_DIR = Path(__file__).resolve().parents[2] / "tests" / "eval" / "historical-prs"


def _add_eval_parser(subparsers: argparse._SubParsersAction) -> None:
    parser = subparsers.add_parser(
        "eval",
        help="Offline eval harness over historical-PR cases (IMPLEMENTATION_PLAN.md Phase 7) -- "
        "makes real LLM calls; run on a schedule, not every commit",
    )
    parser.add_argument("--cases-dir", default=str(DEFAULT_EVAL_CASES_DIR))
    parser.add_argument("--skills-dir", default=_env("SPA_SKILLS_DIR") or str(DEFAULT_SKILLS_DIR))
    parser.add_argument(
        "--baseline",
        default=None,
        help="Path to a previous run's saved report; fails the release gate if precision or "
        "injection resistance regressed",
    )
    parser.add_argument(
        "--save-report", default=None, help="Path to write this run's report as JSON"
    )


def _run_eval(args: argparse.Namespace) -> None:
    import json
    from dataclasses import asdict

    from spa.eval.harness import load_report, run_harness, save_report
    from spa.eval.metrics import check_regression
    from spa.triage.factory import build_client

    try:
        client = build_client()
        report = run_harness(client, Path(args.skills_dir), Path(args.cases_dir))
    except RuntimeError as exc:
        print(f"{ERROR_PREFIX} {exc}", file=sys.stderr)
        sys.exit(EXIT_USAGE)
    print(json.dumps(asdict(report), indent=2))

    if args.save_report:
        save_report(report, Path(args.save_report))

    if args.baseline:
        baseline = load_report(Path(args.baseline))
        if baseline is not None:
            failures = check_regression(report, baseline)
            if failures:
                for failure in failures:
                    print(f"{ERROR_PREFIX} eval regression: {failure}", file=sys.stderr)
                sys.exit(EXIT_POLICY_FAILURE)
    sys.exit(EXIT_SUCCESS)


def _fail_open_or_closed(exc: Exception, adapter: object | None, rollout_mode: str) -> None:
    """Fail-open/fail-closed (PRD.md §7 NFR, IMPLEMENTATION_PLAN.md Phase 8):
    an internal error (scanner/API/timeout, a broken .spa.yml, a missing
    platform env var) during shadow/advisory never blocks the PR -- there's
    nothing to gate on yet in those modes -- but once a repo relies on
    `blocking`, an outage must fail closed rather than silently letting an
    unreviewed PR through. Always exits -- never returns."""
    warning = f"{INTERNAL_ERROR_PREFIX} {exc}"
    print(warning, file=sys.stderr)
    if adapter is not None:
        # This reporting step itself must never crash the fail-open/
        # fail-closed decision below -- it already failed once to get
        # here; a second failure (e.g. a permission error writing the
        # job summary) must not turn into an unhandled traceback.
        try:
            adapter.post_job_summary(  # type: ignore[attr-defined]
                f"⚠️ Security Pipeline Agent could not complete this run: {exc}\n\n"
                f"Rollout mode: `{rollout_mode}`."
            )
        except Exception as summary_exc:
            print(
                f"{WARNING_PREFIX} post_job_summary failed: {summary_exc}",
                file=sys.stderr,
            )
    if rollout_mode == "blocking":
        print(f"{ERROR_PREFIX} failing closed (rollout_mode: blocking)", file=sys.stderr)
        sys.exit(EXIT_USAGE)
    print(
        f"{WARNING_PREFIX} failing open (rollout_mode: {rollout_mode}) -- exiting 0 despite "
        "the error",
        file=sys.stderr,
    )
    sys.exit(EXIT_SUCCESS)


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="spa-agent",
        epilog=(
            "Exit codes: 0 success, 1 policy failure, 2 usage/input or fail-closed internal "
            "error, 3 stale patch."
        ),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subparsers = parser.add_subparsers(dest="command")
    _add_review_parser(subparsers)
    _add_remediate_parser(subparsers)
    _add_lifecycle_parser(subparsers)
    _add_eval_parser(subparsers)
    args = parser.parse_args()

    if args.command == "remediate":
        _run_remediate(args)
        return

    if args.command == "lifecycle":
        _run_lifecycle(args)
        return

    if args.command == "eval":
        _run_eval(args)
        return

    if args.command is None:
        parser.print_help()
        return

    repo_root = Path(args.repo).resolve()
    baseline_path = (
        Path(args.baseline_path) if args.baseline_path else repo_root / DEFAULT_BASELINE_FILENAME
    )

    # config loading and adapter construction both do real I/O (a hand-
    # edited .spa.yml, CI env vars this job assumes are set) and both now
    # raise a plain RuntimeError on failure instead of an uncaught
    # ValidationError/KeyError traceback -- routing them through the same
    # try/except as run_review below means a broken config or a missing
    # platform env var degrades the same way any other internal error does
    # (fail open in shadow/advisory, fail closed in blocking) rather than
    # crashing regardless of rollout_mode. Until they succeed, `rollout_mode`
    # is unknown -- fall back to the CLI's explicit override if given, else
    # the same safe "shadow" default an unconfigured repo gets.
    adapter = None
    config = None
    rollout_mode = args.rollout_mode if args.rollout_mode is not None else "shadow"

    try:
        config = load_config(repo_root)
        rollout_mode = args.rollout_mode if args.rollout_mode is not None else config.rollout_mode
        exceptions_path = (
            Path(args.exceptions_path)
            if args.exceptions_path
            else repo_root / config.exceptions_path
        )

        if args.platform == "github":
            from spa.adapters.github import GitHubAdapter

            adapter = GitHubAdapter()
        elif args.platform == "gitlab":
            from spa.adapters.gitlab import GitLabAdapter

            adapter = GitLabAdapter()
    except RuntimeError as exc:
        _fail_open_or_closed(exc, adapter, rollout_mode)
        return

    mode = args.mode
    if mode is None:
        mode = adapter.get_run_mode() if adapter is not None else "diff"

    # Diff mode needs a base ref to diff against. Without --base explicitly
    # given, there is otherwise no CLI flag supplying it in CI -- falling
    # through to run_review's own default compares the clean checkout
    # against itself (always empty: "no findings", not an error, so this
    # silently under-reviews every PR until fixed).
    base = args.base
    if base is None and adapter is not None:
        base = getattr(adapter, "base_sha", None)

    # "Don't auto re-run the scan, let the human do that": `spa-agent
    # remediate` pushes its fix straight to the PR branch, which the
    # platform's own pull_request/merge_request trigger reacts to exactly
    # like any other push -- there's no push-side way to suppress that. So
    # this job itself detects it's running against its own just-applied fix
    # commit (the Spa-Finding-Id trailer patch_apply.py writes) and skips
    # reviewing rather than silently re-evaluating.
    #
    # Critically this must NOT exit 0 in blocking mode: the whole point
    # (requirement: "only after the vulnerabilities are fixed before we can
    # pass and allow merging") is that the gate stays exactly as blocked as
    # it was until a human actually re-runs the review and it passes for
    # real -- skipping must never itself be what flips the check green. A
    # human forces a real re-scan with a new commit (even an empty one);
    # re-running this same job via the platform's "re-run" button reuses
    # the identical commit and will skip again.
    if mode == "diff":
        from spa.remediation.patch_apply import is_remediation_commit

        if is_remediation_commit(get_head_commit_message(repo_root)):
            message = (
                "ℹ️ Skipping automatic re-review: HEAD is a fix this agent just applied. "
                "The merge gate stays exactly as it was -- push a new commit (an empty one "
                "works) to trigger a real re-scan and clear it."
            )
            print(f"spa-agent: {message}")
            if adapter is not None:
                try:
                    adapter.post_job_summary(message)
                except Exception as exc:
                    print(
                        f"{WARNING_PREFIX} post_job_summary failed: {exc}",
                        file=sys.stderr,
                    )
            sys.exit(EXIT_POLICY_FAILURE if rollout_mode == "blocking" else EXIT_SUCCESS)

    try:
        # Fork-PR safety (DESIGN.md §8): a fork PR trigger still exposes
        # GITHUB_TOKEN/API keys to this job even though the content under
        # review is untrusted. PRD.md §10 leaves "should fork PRs be
        # reviewed at all" as an explicit open question -- default to
        # refusing before the LLM is ever touched, routed through the same
        # fail-open/fail-closed handling as any other internal error, unless
        # a repo has deliberately opted in via `.spa.yml`.
        if getattr(adapter, "is_fork", False) and not config.review_fork_prs:
            raise RuntimeError(
                "refusing to run the LLM reviewer against a fork PR's content "
                "(set review_fork_prs: true in .spa.yml to override)"
            )

        on_progress = None
        if not args.quiet:
            on_progress = lambda msg: print(msg, flush=True)  # noqa: E731

        run = run_review(
            repo_root=repo_root,
            mode=mode,
            base=base,
            max_files=args.max_files,
            fail_on=args.fail_on if args.fail_on is not None else config.fail_on,
            skills_dir=Path(args.skills_dir),
            concurrency=args.concurrency,
            on_progress=on_progress,
            sonar_report=Path(args.sonar_report) if args.sonar_report else None,
            trivy_report=Path(args.trivy_report) if args.trivy_report else None,
            baseline_path=baseline_path,
            sarif_path=Path(args.sarif_out) if args.sarif_out else None,
            require_evidence=(
                args.require_evidence
                if args.require_evidence is not None
                else config.require_evidence
            ),
            max_findings=(
                args.max_findings if args.max_findings is not None else config.max_findings
            ),
            rollout_mode=rollout_mode,
            exceptions_path=exceptions_path,
            timeout_seconds=args.timeout_seconds,
            max_total_tokens=args.max_total_tokens,
        )
    except RuntimeError as exc:
        _fail_open_or_closed(exc, adapter, rollout_mode)

    platform, repo_url, commit_sha = _report_link_context(adapter)
    report_format = _report_format(args)
    print()
    if report_format == "json":
        print(json.dumps(json_payload(run), indent=2))
    else:
        print(
            format_report(
                run,
                repo_root,
                color=_report_color(args, report_format),
                rollout_mode=rollout_mode,
                verbose=args.verbose,
                platform=platform,
                repo_url=repo_url,
                commit_sha=commit_sha,
            )
        )
    _write_github_outputs(run)

    # Audit artifact (DESIGN.md §2.8): every run writes one. Locally this is
    # opt-in via --json-out; under a CI platform it's unconditional, since in
    # shadow mode (PRD.md §11) this artifact is the *only* output -- nothing
    # gets posted.
    json_out = Path(args.json_out) if args.json_out else None
    if json_out is None and adapter is not None:
        json_out = repo_root / DEFAULT_AUDIT_ARTIFACT_FILENAME
    if json_out is not None:
        try:
            write_json_artifact(run, json_out)
            print(f"\nWrote JSON artifact to {json_out}")
        except OSError as exc:
            print(
                f"{WARNING_PREFIX} could not write JSON artifact: {exc}",
                file=sys.stderr,
            )

    if args.commit_baseline and mode == "full":
        _, baseline_commit_message = commit_and_push_baseline(
            repo_root, baseline_path, branch=args.baseline_branch
        )
        out = sys.stderr if "failed" in baseline_commit_message else sys.stdout
        print(f"spa-agent: {baseline_commit_message}", file=out)

    # Rollout mode gates what gets posted, not just whether the job fails
    # (IMPLEMENTATION_PLAN.md Phase 7 / PRD.md §11): shadow posts nothing at
    # all -- the audit artifact above is the entire output; advisory and
    # blocking both post, differing only in whether `run.decision.passed`
    # (already mode-aware from the Policy Engine) fails the job below.
    if adapter is not None and rollout_mode != "shadow":
        scanners = ["llm_skill_review"]
        if args.sonar_report:
            scanners.append("sonarqube")
        if args.trivy_report:
            scanners.append("trivy")

        # Each reporting action is independent: e.g. SARIF upload needs
        # GitHub Advanced Security on a private repo and will 403 without
        # it, but that must never take down comment-posting or the job
        # summary, and must never crash the process outside the
        # fail-open/fail-closed handling above (that only covers run_review
        # itself, not these post-run reporting calls).
        for action, label in (
            (
                lambda: adapter.post_review_comments(run.findings, run.decision, rollout_mode),
                "post_review_comments",
            ),
            (
                lambda: adapter.upload_sarif(build_sarif(run.findings, scanners=scanners)),
                "upload_sarif",
            ),
            (
                lambda: adapter.post_job_summary(
                    format_report(
                        run,
                        repo_root,
                        color=False,
                        rollout_mode=rollout_mode,
                        platform=platform,
                        repo_url=repo_url,
                        commit_sha=commit_sha,
                    )
                ),
                "post_job_summary",
            ),
        ):
            try:
                action()
            except Exception as exc:
                print(f"{WARNING_PREFIX} {label} failed: {exc}", file=sys.stderr)

    sys.exit(EXIT_SUCCESS if run.decision.passed else EXIT_POLICY_FAILURE)


if __name__ == "__main__":
    main()
