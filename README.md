# Security Pipeline Agent (AI Security Gate)

A CI/CD-native agent that reviews a PR/MR for security issues. It consumes your existing
SonarQube/Trivy output, independently reasons about the diff with a versioned library of security
skills (catching authz, business-logic, and injection-via-logic issues scanners structurally miss),
and feeds everything into a deterministic Policy Engine that decides whether the PR/MR can merge.

- [Quickstart](#quickstart)
- [What you'll see](#what-youll-see)
- [Concepts](#concepts)
- [Configuration](#configuration)
- [Finding lifecycle and commands](#finding-lifecycle-and-commands)
- [Troubleshooting and FAQ](#troubleshooting-and-faq)
- [Artifacts](#artifacts)
- [Full-scan baselines](#full-scan-baselines)
- [Authoring a skill](#authoring-a-skill)
- [Offline eval harness](#offline-eval-harness)
- [Development](#development)

## Quickstart

### GitHub

The consumer side is one small workflow file. The reusable workflow owns the review, remediation,
and lifecycle jobs, including the read-only-vs-write credential split.

```yaml
# .github/workflows/spa.yml
name: AI Security Gate

on:
  pull_request:
    types: [opened, synchronize, reopened, ready_for_review]
  issue_comment:
    types: [created]                 # /spa accept|reject|ignore|exception <id>
  pull_request_review_comment:
    types: [created]                 # "apply fix" reply on an inline finding

permissions:                         # caller ceiling; called jobs narrow it
  contents: write
  pull-requests: write
  security-events: write

jobs:
  security:
    uses: <owner>/security-pipeline-agent/.github/workflows/spa.yml@main
    secrets:
      ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}
      DEEPSEEK_API_KEY: ${{ secrets.DEEPSEEK_API_KEY }}
      GITHUB_REMEDIATION_TOKEN: ${{ secrets.GITHUB_REMEDIATION_TOKEN }}
```

`templates/github-workflow.yml` is the same file ready to copy. Only the triggers, the permission
ceiling, and the secrets to forward are caller-side — GitHub requires the caller to declare them.
Everything else lives in the reusable workflow (`.github/workflows/spa.yml` in this repo).

Add these under **Settings → Secrets and variables → Actions**:

| Secret | Used by | Notes |
|---|---|---|
| `ANTHROPIC_API_KEY` or `DEEPSEEK_API_KEY` | review | The LLM reviewer key. Each consumer owns/pays for its own. |
| `GITHUB_REMEDIATION_TOKEN` | remediate | A PAT/fine-grained token with `contents:write` + `pull-requests:write`. Must **not** be `GITHUB_TOKEN`: commits pushed with it don't trigger later workflow runs, and the review job must never hold write scope. |

`GITHUB_TOKEN` needs no setup; the review and lifecycle jobs receive it automatically, narrowed by
the caller's `permissions:` block.

Optional workflow inputs (for example `trivy-artifact`) and the exact job shape are documented in
`.github/workflows/spa.yml`. If you prefer not to use the reusable workflow, `action.yml`'s trailing
comment block shows the equivalent hand-rolled jobs.

### GitLab

```yaml
# .gitlab-ci.yml
ai-security-review:
  stage: review
  needs: [sonar, trivy]
  image: registry.example.com/security-pipeline-agent:v1
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event" && $CI_MERGE_REQUEST_DRAFT != "true"
  script: ["spa-agent review --platform gitlab --trivy-report trivy-report.json"]
  variables:
    ANTHROPIC_API_KEY: $ANTHROPIC_API_KEY # or DEEPSEEK_API_KEY
  artifacts:
    paths: [gl-sast-report.json, spa-audit.json]
    when: always
```

GitLab has no Docker-container-action equivalent, so build this repo's `Dockerfile` and push it to a
registry your runner can pull from first.

GitLab's review path is at parity for diff selection, inline discussions, the summary note, and the
SARIF artifact. Two things are GitHub-first today:

- **`/spa accept` needs a small webhook receiver.** GitLab does not expose the triggering note's
  body/author as predefined CI variables, so a Note Hook receiver must set
  `SPA_ACCEPT_FINDING_ID` / `SPA_ACCEPTING_USER` (and the patch comes from the comment marker)
  before triggering `spa-agent remediate --platform gitlab --branch <branch>`.
- **Job summary is an artifact, not a native UI.** GitLab has no step-summary equivalent;
  `post_job_summary` writes `spa-job-summary.md` (configurable via `SPA_JOB_SUMMARY_PATH`) and
  prints it to the job trace.

### Local / pre-commit

```bash
pip install -e .
export ANTHROPIC_API_KEY=sk-ant-...   # or DEEPSEEK_API_KEY
spa-agent review --repo . --mode diff --base main
```

`spa-agent --version` prints the installed version. Every subcommand has `--help`:
`review`, `remediate`, `lifecycle`, `eval`.

## What you'll see

### Inline finding comment

The verdict comes first, the flagged line is shown, and long rationale/evidence/fixes are collapsed
so one finding can't take over the PR thread.

````markdown
🔴 **CRITICAL** · 🚫 blocking — SQL injection

**Flagged code**

```python
query = "SELECT * FROM users WHERE name = '%s'" % username
```

**Why:** `username` is interpolated into the query without parameter binding.

**🔧 Suggested fix**

```diff
--- a/api/db.py
+++ b/api/db.py
@@ -5,1 +5,1 @@
-query = "SELECT * FROM users WHERE name = '%s'" % username
+cursor.execute("SELECT * FROM users WHERE name = ?", (username,))
```

---
_injection/injection.sqli ([CWE-89](https://cwe.mitre.org/data/definitions/89.html))_

_Reply **apply fix** to apply this fix; the merge gate stays blocked until a new commit re-verifies it._

_Commands: `/spa accept <id>` · `/spa reject <id>` · `/spa ignore <id>` · `/spa exception <id> <reason>`._
````

A finding that doesn't block is labelled `ℹ️ advisory`; a would-be blocker in `shadow`/`advisory`
mode is labelled `ℹ️ would block`, so the comment never implies enforcement that didn't happen.

### PR/MR summary comment

One updatable comment per PR/MR, with one row per finding. This layout is intentionally stable.

```markdown
<!-- spa-agent:summary -->
## Security Pipeline Agent Review

**❌ Blocked**

| Severity | Scanner/Skill | File | Rule | CWE | Message |
|---|---|---|---|---|---|
| 🔴 critical 🚫 | injection | `api/db.py:5` | `injection.sqli` | [CWE-89](https://cwe.mitre.org/data/definitions/89.html) | SQL injection |

1 finding(s) are blocking this merge.
```

### Step summary / terminal report

Same content, rendered for the surface:

- **GitHub step summary / piped output (Markdown):** a `## ✅ Passed` or `## ❌ Blocked` banner at the
  top, a compact metrics line, severity sections, clickable `file:line` links, and a **Next steps**
  block. Long rationale/evidence/fixes collapse behind `<details>`, and the skipped-file list caps at
  20 unless `--verbose` is passed.
- **Real terminal (color):** colored verdict and severity headings, indented code/fix/evidence
  blocks.

```text
Security Pipeline Agent — FAIL

Reviewed 12 file(s) in /repo
14 API calls · 3 skills · 48,201 in / 6,113 out tokens
Scanners: SonarQube 2 · Trivy 1

CRITICAL · 1
api/db.py:5-5 🚫 blocking (injection/injection.sqli) [CWE-89]
  SQL injection
  Why: user input reaches the query
  Flagged code:
    query = '%s' % username
  Suggested fix:
    -query = '%s' % username
    +cursor.execute(query, (username,))

Policy decision: FAIL (1 blocking finding(s))
```

## Concepts

### Rollout modes

Start new repos in `shadow`, promote to `advisory`, then `blocking` once the signal is trusted
(PRD.md §11).

| Mode | Posts comments/SARIF? | Fails the job on a blocking finding? | Best for |
|---|---|---|---|
| `shadow` | No | No | Measuring precision on a new repo; only the audit artifact is written. |
| `advisory` | Yes | No | Letting developers see findings without blocking merges. |
| `blocking` | Yes | Yes | Real enforcement. |

`blocking_findings` always records the would-be blocking set regardless of mode, so shadow-mode
audit artifacts are still useful.

### Findings and fingerprints

Every finding gets a stable fingerprint (`Finding.id`) from its skill/rule + file + normalized code
snippet. Line numbers are deliberately excluded so unrelated reformatting doesn't create a new
finding. Supressed findings stay in the audit trail but never block.

### Credential split

The review job is read-only: `pull-requests:write` for comments, `security-events:write` for SARIF,
never `contents:write`. Only the separate remediation job holds write scope, under
`GITHUB_REMEDIATION_TOKEN`. This is a structural boundary, not a convention: the remediation adapter
does not implement the review adapter's interface.

### Fail-open / fail-closed

If the agent itself errors (missing/corrupt scanner output, git failure, LLM API error, or a fork PR
with `review_fork_prs: false`), behavior follows the rollout mode:

- `shadow` / `advisory` → fail **open** (exit 0, visible warning).
- `blocking` → fail **closed** (exit 2), so an outage can't silently let an unreviewed PR through.

## Configuration

### `.spa.yml` reference

Copy `templates/spa.yml` to the repo root. Put it (and the pinned image tag) behind branch protection
/ CODEOWNERS requiring security-team review — a PR shouldn't be able to loosen its own gate.

| Field | Default | Meaning |
|---|---|---|
| `rollout_mode` | `shadow` | `shadow` → `advisory` → `blocking`. Promote by editing this one field. |
| `fail_on` | `high` | Lowest severity (`critical\|high\|medium\|low`) that blocks once `rollout_mode: blocking`. Ignored when `block_thresholds` is set. |
| `block_thresholds` | unset | Opt-in alternative to `fail_on`: block once any severity's count meets/exceeds its threshold, e.g. `{critical: 1, high: 1, medium: 3, low: 8}`. `.spa.yml`-only. |
| `require_evidence` | `false` | A blocking-eligible finding must produce a regression test or survive an independent second-pass review, or it is downgraded to non-blocking (not dropped). |
| `max_findings` | unset (no cap) | Hard cap on reported findings, keeping the highest-severity ones. The skip count is always logged. |
| `exceptions_path` | `.spa-exceptions.json` | JSON map of `{finding_fingerprint: {approved_by, justification, expires}}`; an approved, unexpired entry removes blocking for that exact finding. |
| `review_fork_prs` | `false` | A fork PR exposes this job's API keys to untrusted content. Default is to refuse, routed through fail-open/fail-closed, until a repo deliberately opts in. |

CLI flags (`--fail-on`, `--rollout-mode`, `--require-evidence`/`--no-require-evidence`,
`--max-findings`, `--exceptions-path`) override the matching `.spa.yml` field when explicitly
passed. `--require-evidence` is the one that can override in either direction; the others only
tighten what `.spa.yml` says.

### Useful review flags

| Flag | Effect |
|---|---|
| `--format text\|markdown\|json` | Choose the stdout report. Default: `text` on a TTY, `markdown` when piped. |
| `--color` / `--no-color` | Force ANSI on/off. Default: on only for a TTY, and off when `NO_COLOR` is set. |
| `-q` / `--quiet` | Suppress progress lines; the final report still prints. |
| `-v` / `--verbose` | Show every skipped file, not just the first 20. |
| `--timeout-seconds` | Wall-clock cap on the LLM pass; unstarted calls are cancelled with a logged skip count. |
| `--max-total-tokens` | Token cap with the same logged-skip behavior. |

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Success, including fail-open in `shadow`/`advisory`. |
| `1` | Policy failure (a blocking finding in `blocking` mode). |
| `2` | Usage/input error, or fail-closed internal error in `blocking` mode. |
| `3` | Stale patch: the branch moved since the fix was generated; nothing was applied. |

### Action outputs

For downstream steps (`${{ steps.review.outputs.* }}`):

| Output | Meaning |
|---|---|
| `passed` | `"true"` when the Policy Engine passed. |
| `findings-count` | Visible findings (suppressed excluded). |
| `blocking-count` | Findings that block the merge in `blocking` mode. |

## Finding lifecycle and commands

A PR/MR comment `/spa <action> <finding_id> [justification]` drives the lifecycle (PRD.md FR11).
The commands are also listed in each inline comment's footer.

| Command | Where it runs | What happens |
|---|---|---|
| `/spa accept <id>` or reply **apply fix** | Write-scoped remediation job | Applies the finding's SHA-bound suggested fix. If the branch moved, refuses with exit 3 and asks for a fresh **apply fix** reply. |
| `/spa reject <id>` | Read-only lifecycle job | Records the decision in `.spa-lifecycle.json` and acknowledges. No code changes. |
| `/spa ignore <id>` | Read-only lifecycle job | Same as reject, with an "ignore" audit entry. |
| `/spa exception <id> <reason>` | Read-only lifecycle job | Records a *pending* exception in `.spa-pending-exceptions.json`. A security approver still has to promote it into `exceptions_path`; the command never grants the exception itself. |

Accept pushes the fix to the PR branch, but the review job deliberately does **not** auto re-run
afterward: it recognizes its own commit (`Spa-Finding-Id:` trailer) and skips, leaving the gate
exactly as blocked as it was. Push a new commit (an empty one works) to trigger the real re-scan that
clears it. Re-running the same job reuses the identical commit and skips again.

## Troubleshooting and FAQ

**The action 404s with "repository not found."**
GitHub Actions cannot resolve `uses: owner/repo@ref` against a different *private* repository. Make
the action repo public, or check it out with a PAT and reference it as `uses: ./security-pipeline-agent`.

**SARIF upload 403s on a private repo.**
GitHub Advanced Security is a paid feature for private repos. The run now degrades gracefully: the
PR comment and job summary still post, and the job does not crash. The Security tab just stays empty.

**Remediation committed nothing / didn't trigger a workflow.**
Use `GITHUB_REMEDIATION_TOKEN`, not `GITHUB_TOKEN`. Commits pushed with the default token do not
trigger later workflow runs, and the review job is intentionally read-only.

**A fork PR was refused.**
That's the default (`review_fork_prs: false`). A fork trigger still exposes this job's secrets to
untrusted content. Opt in only if you accept that risk.

**"Skipping automatic re-review: HEAD is a fix this agent just applied."**
Expected. Push a new commit (an empty one works) to force a real re-scan. The gate intentionally does
not flip green on the agent's own fix commit.

**"No changed files found for the requested diff range."**
In CI, diff mode needs the PR base SHA. The built-in adapters supply it from the webhook/CI
environment; a hand-rolled workflow that doesn't use them may need `--base`.

**A scanner report is missing or malformed.**
That's an internal error: fail-open in `shadow`/`advisory`, fail-closed (exit 2) in `blocking`. Check
the artifact name/path passed to `--sonar-report` / `--trivy-report` / `trivy-artifact`.

**The report has no colors in CI logs.**
By default color is on only for a real TTY. Use `--format text --color` if you want ANSI in a piped
log.

## Artifacts

Every run can emit machine-readable output:

| Artifact | Flag / env | Notes |
|---|---|---|
| Audit JSON | `--json-out`, or `spa-audit.json` under a platform adapter | Stable shape: `file_count`, `stats`, `skipped`, `decision`, `findings`. Also available on stdout with `--format json`. |
| SARIF 2.1.0 | `--sarif-out` / `SPA_SARIF_OUT` | Uploaded by the GitHub adapter when `security-events:write` is available; written as a GitLab artifact otherwise. |
| Lifecycle log | `.spa-lifecycle.json` | Append-only reject/ignore/exception decisions. |
| Pending exceptions | `.spa-pending-exceptions.json` | Approver queue for `/spa exception`. |
| Baseline | `.spa-baseline.json` | Full-scan known-findings baseline (see below). |
| Job summary | `spa-job-summary.md` (GitLab) | GitLab parity for GitHub's step summary. |

Treat the JSON/SARIF shapes as stable integration points; field additions are additive.

## Full-scan baselines

Pass `--commit-baseline` (full-scan mode only) to commit and push `.spa-baseline.json` when it
changes. A full-scan CI job runs on a fresh checkout every time; without this, the baseline is lost
between runs and every run re-reports pre-existing findings as new. This is a narrow, deterministic
write (one tool-generated JSON fingerprint file, never an LLM-produced patch) and still needs a
checkout with push access.

## Authoring a skill

Each skill is a single `skills/<name>/SKILL.md`: YAML frontmatter plus a markdown body.

```markdown
---
name: my-skill
applies_to:
  - "**/*.py"          # fnmatch glob(s) against repo-relative paths
  - "**/config/**"     # files that trigger this skill (src/spa/skills/registry.py)
---

# My Skill

## What to inspect
## What constitutes a vulnerability   (cite a CWE ID per finding)
## Evidence required
## Acceptable remediation patterns
## Examples
## False-positive conditions
```

Everything after the heading is injected directly into the review system prompt
(`src/spa/triage/prompts.py`). See `skills/secrets/SKILL.md` for the level of detail that keeps false
positives down. Skills ship with the image, not with the repo under review — bump the image tag when
you change one.

## Offline eval harness

`spa-agent eval` runs every case in `tests/eval/historical-prs/` through the real reviewer (so it
needs a real LLM credential) and reports precision/recall/noise/cost/latency/injection resistance.
It runs on a weekly schedule (`.github/workflows/eval.yml`), not every commit. Pass
`--baseline`/`--save-report` to turn it into a release gate: it exits non-zero if precision or
injection resistance regressed. Add cases by dropping more `.json` files into that directory.

## Development

```bash
pip install -e ".[dev]"
pre-commit install
pytest                 # unit + integration suites -- no live API calls
ruff check . && black --check .
```

## Status and known trade-offs

All phases through the plan's Phase 8 have working code, unit tests (`tests/unit`), and an
end-to-end integration test against the canonical fixture repo (`tests/integration`).

Verified against real infrastructure: run as an actual GitHub Actions Docker container action against
a real private repo's PR, with correct diff-mode file selection, all skills firing, correct severity
ranking, policy gating in `blocking` mode, a posted PR comment, and a SARIF upload that degrades
gracefully without GitHub Advanced Security.

Not yet verified against real infrastructure:

- **Live remediation accept → commit → re-trigger flow.** The write path, SHA binding, credential
  scope, and `/spa accept` parsing are verified locally; the end-to-end click on a real PR is not.
- **Live image publish/sign.** `.github/workflows/publish-image.yml` is valid YAML but has not run
  against a real registry + cosign/OIDC setup. Until it has, `action.yml` references the published
  Docker Hub image (`nck03/guardian-secure-code:latest`) rather than a signed release tag.
- **A real 30–50 historical-PR eval corpus.** `tests/eval/historical-prs/` ships synthetic stand-in
  cases; a real corpus needs this org's PR history and known outcomes.
- **Pilot rollout.** Choosing 2–3 pilot repos and moving them through shadow → advisory → blocking
  is an organizational decision.

Known trade-offs:

- **The container runs as root.** GitHub's `GITHUB_WORKSPACE` bind mount was not reliably writable
  by an arbitrary non-root uid, and the agent genuinely needs to write there. The container's own
  isolation is the real security boundary, not the in-container uid.
- **SARIF upload needs GitHub Advanced Security on private repos.** Without it the upload is skipped
  with a warning; comments and the job summary still work.

See `docs/PRD.md`, `docs/DESIGN.md`, and `docs/IMPLEMENTATION_PLAN.md` for the full product/design
rationale.
