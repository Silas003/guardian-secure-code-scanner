# Security Pipeline Agent (AI Security Gate)

A CI/CD-native agent that reviews a PR/MR's diff for security issues: it consumes your existing
SonarQube/Trivy output, independently reasons about the diff using a versioned library of security
skills (catching authz/business-logic/injection-via-logic issues those scanners structurally miss),
and feeds everything into a deterministic Policy Engine that decides whether the PR/MR can merge.

See `docs/PRD.md` and `docs/DESIGN.md` for the full product/design rationale, and
`docs/IMPLEMENTATION_PLAN.md` for how the codebase maps onto the phased build-out.

## Status

All phases through the plan's Phase 8 have working code, unit tests (`tests/unit`), and an
end-to-end integration test against the canonical fixture repo (`tests/integration`).

**Verified against real infrastructure**, not just mocked: run as an actual GitHub Actions Docker
container action against a real private repo's real PR. Confirmed working end-to-end — correct
diff-mode file selection against the PR's real base ref, all 12 skills firing and catching a planted
vulnerability apiece (SQL injection, hardcoded secret, BOLA, SSRF, XSS, CORS misconfig, business-logic
price-trust, vulnerable dependency, missing rate-limiting, TLS-disabled-by-default, root/floating-tag
Dockerfile issues), correct severity ranking, correct policy gating in `blocking` mode, a posted PR
comment, and a SARIF upload that degrades gracefully (rather than crashing the job) on a private repo
without GitHub Advanced Security.

A few things have **not** been verified against real infrastructure, and shouldn't be treated as done
until they are:

- **Live remediation accept → commit → re-trigger flow** (Phase 6): the write path, SHA-binding, the
  negative credential-scope test, and the real `/spa accept` comment parsing are all verified
  locally; the end-to-end Accept click on a real PR is not.
- **Live image build/push/sign** (`.github/workflows/publish-image.yml`): valid YAML, never run
  against a real AWS ECR registry + cosign/OIDC. Until it has, `action.yml` builds the image
  directly from this repo's `Dockerfile` at whatever ref you reference (see Install, below) rather
  than pulling a published tag.
- **A real 30–50 historical-PR eval corpus** (Phase 7): `tests/eval/historical-prs/` currently ships
  6 clearly-synthetic cases (see each file's `description`) standing in for the real corpus this
  needs — that requires this org's actual PR history and known outcomes.
- **Pilot repo selection and rollout** (Phase 8): picking 2–3 real pilot repos and running them
  through shadow → advisory → blocking is an organizational decision, not something a tool can do for
  you.

### Known trade-offs from real-world testing

- **The container runs as root**, not a dedicated non-root user. GitHub's `GITHUB_WORKSPACE` bind
  mount was not reliably writable by an arbitrary non-root uid in practice (observed directly:
  permission errors writing the SARIF/audit artifacts), and this agent genuinely needs to write
  there, not just read. The container's own isolation (no shell/network beyond the LLM/platform APIs
  it calls — `docs/DESIGN.md` §8) is the real security boundary, not the in-container uid.
- **SARIF upload needs GitHub Advanced Security** to actually land on a private repo (a paid feature
  for private repos). Without it, the upload 403s — this is now handled gracefully (a logged warning,
  not a crashed job), but the Security tab won't populate; the PR comment and job summary still do.

## Install

### GitHub

```yaml
# .github/workflows/spa.yml -- this is the whole consumer file.
name: AI Security Gate

on:
  pull_request:
    types: [opened, synchronize, reopened, ready_for_review]
  issue_comment:
    types: [created]                    # /spa accept <id> on the PR conversation
  pull_request_review_comment:
    types: [created]                    # "apply fix" reply on an inline finding

permissions:                            # the caller's ceiling; called jobs narrow it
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

Everything else -- which event runs review vs remediate vs lifecycle, the read-only-vs-write
credential split, the generic remediation checkout, and the action steps -- lives in the reusable
workflow (`.github/workflows/spa.yml` in this repo). Consumers never copy or maintain those `if:`
conditions. `templates/github-workflow.yml` is the same caller file ready to copy.

Only these three things are unavoidably caller-side, because GitHub requires the caller to declare
them: the trigger events, the maximum token permissions the called jobs may use, and the secrets to
forward.

`secrets: inherit` (or the explicit `secrets:` map above) only forwards secrets that already exist in
the consumer's repo — neither creates them. Each consumer must add these under **Settings → Secrets
and variables → Actions**:

- **`ANTHROPIC_API_KEY`** (or `DEEPSEEK_API_KEY`) — the LLM reviewer key used by `review`.
- **`GITHUB_REMEDIATION_TOKEN`** — a separate PAT/fine-grained token with `contents:write` +
  `pull-requests:write`, used only by `remediate`. It must **not** be the default `GITHUB_TOKEN`:
  commits pushed with `GITHUB_TOKEN` don't trigger other workflow runs, and the review job must
  never hold write scope (`docs/DESIGN.md` §8).

`GITHUB_TOKEN` itself needs no setup — it's supplied to the review/lifecycle jobs automatically,
scoped by the caller's `permissions:` block.

Two things that aren't obvious until you hit them:

- **The action's repo must be public**, or referenced via a checked-out local path. GitHub Actions
  cannot resolve `uses: owner/repo@ref` against a *different* private repository — it 404s with
  "repository not found," not a permissions error. If you need the source private, check it out
  explicitly with a PAT and reference it as `uses: ./security-pipeline-agent` instead.
- **`@main` (not `@v1`) until a real release exists.** `action.yml`'s `image: "Dockerfile"` means
  GitHub builds the image fresh from source at whatever ref you reference — no registry needed, just
  slower per-run. Once `.github/workflows/publish-image.yml` has actually pushed a signed tag to
  ECR, switch `image:` to that tag and both your caller and the reusable workflow's internal refs to
  `@v1` together for a faster, pinned, reproducible run (see `docs/DESIGN.md` §9 on why a floating
  tag isn't the end state). Note that ECR repositories are private by default, so consumers pulling
  `docker://...` will need their own AWS pull credentials configured in the workflow — unlike a
  public `ghcr.io` package.

If you're not using the reusable workflow, `action.yml`'s trailing comment block shows the
equivalent hand-rolled review + remediation + lifecycle jobs (the remediation job needs its own,
narrower `GITHUB_REMEDIATION_TOKEN` — never the review job's token; see `docs/DESIGN.md` §8).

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

GitLab has no Docker-container-action equivalent, so there's no build-from-source shortcut here —
you need a real image reference (built from this repo's `Dockerfile` and pushed to a registry your
runner can pull from) before this works.

### Local / pre-commit

```bash
pip install -e .
export ANTHROPIC_API_KEY=sk-ant-...   # or DEEPSEEK_API_KEY
spa-agent review --repo . --mode diff --base main
```

Run `spa-agent review --help`, `spa-agent remediate --help`, `spa-agent lifecycle --help`, and
`spa-agent eval --help` for the full flag reference — every flag's help text names its `.spa.yml`
equivalent and default.

## `.spa.yml` reference

Copy `templates/spa.yml` to your repo root as `.spa.yml`. Put it (and the pinned image tag you
reference in CI) behind branch protection / CODEOWNERS requiring security-team review to change —
a PR shouldn't be able to loosen its own gate (`docs/DESIGN.md` §8).

| Field              | Default                   | Meaning                                                                                                     |
| ------------------- | ------------------------- | ------------------------------------------------------------------------------------------------------------ |
| `rollout_mode`      | `shadow`                  | `shadow` (runs, posts nothing, writes an audit artifact only) → `advisory` (posts, never fails the job) → `blocking` (posts and gates). Promote a repo purely by editing this field — no code changes. |
| `fail_on`           | `high`                    | Minimum severity (`critical\|high\|medium\|low`) that can block, once `rollout_mode: blocking`. Ignored when `block_thresholds` is set.             |
| `block_thresholds`  | unset                     | Opt-in alternative to `fail_on`: block once ANY severity's count of eligible findings meets/exceeds its threshold, e.g. `{critical: 1, high: 1, medium: 3, low: 8}` — 3 mediums block even though none individually clears a `high` floor. `.spa.yml`-only, no CLI flag. |
| `require_evidence`  | `false`                   | A confirmed, blocking-eligible finding must also produce a regression test or survive an independent second-pass review, or it's downgraded to non-blocking (not dropped). |
| `max_findings`      | unset (no cap)            | Hard cap on findings reported per run, keeping the highest-severity ones; the skip count is always logged. |
| `exceptions_path`   | `.spa-exceptions.json`    | A JSON map of `{finding_fingerprint: {approved_by, justification, expires}}`; an approved, unexpired entry suppresses blocking for that exact finding only. |
| `review_fork_prs`   | `false`                   | A fork PR trigger still exposes this job's API keys to a job about to send that fork's content to an LLM (`docs/DESIGN.md` §8). Left unresolved by design in `docs/PRD.md` §10 — default is to refuse (routed through the same fail-open/fail-closed handling as any other internal error) until a repo opts in. |

Every CLI flag (`--fail-on`, `--rollout-mode`, `--require-evidence`/`--no-require-evidence`,
`--max-findings`, `--exceptions-path`) overrides the matching `.spa.yml` field when explicitly
passed — `--require-evidence` is the one that can override in either direction (`--no-require-evidence`
forces it off even when `.spa.yml` sets `require_evidence: true`); the others only ever tighten what
`.spa.yml` says, since there's no "unset a severity floor" equivalent. Omit a flag to use whatever
`.spa.yml` says (or the defaults above, for a repo with no `.spa.yml` at all).

### Fail-open / fail-closed

If the agent itself errors (a missing/corrupt Sonar or Trivy report, a git failure, an LLM API
error, or a detected fork PR with `review_fork_prs: false`), behavior depends on `rollout_mode`:
`shadow`/`advisory` fail **open** (exit 0, with a visible warning posted via the platform adapter if
one's configured) since there's nothing being gated on yet; `blocking` fails **closed** (exit
non-zero) since an outage shouldn't silently let an unreviewed PR through once a repo actually
relies on the gate.

### Cost/latency guardrails

`--max-findings`, `--timeout-seconds`, and `--max-total-tokens` each cap a different dimension of a
run (count, wall-clock, token spend); whichever is hit first stops the LLM review pass, cancels
whatever hadn't started yet, and logs an explicit skip count in the run's stats — never a silent
truncation.

## Finding lifecycle (Accept / Reject / Ignore / Request-exception)

A PR/MR comment `/spa <action> <finding_id> [justification]` drives the developer-facing lifecycle
(`docs/PRD.md` FR11):

- **`/spa accept <finding_id>`**, or replying **`apply fix`** directly on a finding's inline PR
  comment — both are picked up by the separate, write-scoped Remediation job (`spa-agent
  remediate`): applies the finding's SHA-bound suggested fix, or refuses and requests regeneration
  if the branch moved since the fix was generated. On GitHub this reads the real triggering comment
  from the Actions event payload; on GitLab it needs a small webhook-receiver of your own to set
  `SPA_ACCEPT_FINDING_ID`/`SPA_ACCEPTING_USER` first (GitLab doesn't expose a note-triggered
  pipeline's comment body as a predefined CI variable the way GitHub does).

  The fix is pushed straight to the PR branch but the review job deliberately does **not**
  auto-re-run afterward: it recognizes its own commit (the `Spa-Finding-Id:` trailer) and skips,
  leaving the merge gate exactly as blocked as it was. Push a new commit (an empty one works) to
  trigger the real re-scan that actually clears it — re-running the *same* job via the platform's
  "re-run" button reuses the identical commit and will skip again.
- **`/spa reject <finding_id>`** / **`/spa ignore <finding_id>`** — picked up by `spa-agent
  lifecycle` (read-only; shares the Review job's `pull-requests: write` comment scope, never needs
  write credentials): records the decision to `.spa-lifecycle.json` and posts an acknowledgment.
- **`/spa exception <finding_id> <justification>`** — same as above, plus appends a *pending* entry
  to `.spa-pending-exceptions.json` for a designated security approver to review and promote into
  the real `exceptions_path` file; this command never grants the exception itself.

## Full-scan baselines

Pass `--commit-baseline` (full-scan mode only) to commit and push `.spa-baseline.json` when it
changes. A full-scan CI job runs on a fresh checkout every time — without this, the baseline is lost
between runs and every run re-reports pre-existing findings as new (`docs/DESIGN.md` §6 expects this
file committed). This is a narrow, deterministic write (one tool-generated JSON fingerprint file,
never an LLM-produced patch) — a different risk profile from the Remediation job's write path, not a
substitute for it; it still needs a checkout with push access.

## Authoring a skill

Each skill is a single `skills/<name>/SKILL.md`: YAML frontmatter plus a markdown body.

```markdown
---
name: my-skill
applies_to:
  - "**/*.py" # fnmatch glob(s) against the repo-relative path; selects which changed
  - "**/config/**" # files trigger this skill (src/spa/skills/registry.py)
---

# My Skill

## What to inspect
## What constitutes a vulnerability
(cite a CWE ID per finding)
## Evidence required
## Acceptable remediation patterns
## Examples
## False-positive conditions
```

All sections after the heading are free text injected directly into the review system prompt
(`src/spa/triage/prompts.py`) — look at an existing skill (e.g. `skills/secrets/SKILL.md`) for the
level of detail that keeps false positives down. No code changes are needed to add a skill; bump the
image tag once it ships, since skills are versioned with the image, not read from the repo under
review (`docs/DESIGN.md` §2.4).

## Offline eval harness

`spa-agent eval` runs every case in `tests/eval/historical-prs/` through the real reviewer (so it
needs a real LLM credential) and reports precision/recall/noise/cost/latency/injection-resistance.
It's wired into `.github/workflows/eval.yml` on a weekly schedule (and manual dispatch), not every
commit, to control cost. Pass `--baseline`/`--save-report` to turn it into a release gate: it exits
non-zero if precision or injection resistance regressed versus the saved baseline. Add more cases by
dropping additional `.json` files (same shape as the existing ones) into that directory — no code
changes needed.

## Development

```bash
pip install -e ".[dev]"
pre-commit install
pytest                 # unit + integration suites -- no live API calls
ruff check . && black --check .
```

Release images are built, Trivy-scanned, and cosign-signed (keyless, via GitHub's OIDC) on every
`v*` tag push — see `.github/workflows/publish-image.yml`.

enough that rewriting it is low-cost, scrub the value out of every commit that ever held it (e.g.
`git filter-repo --replace-text`) and force-push — don't rely on a cosmetic follow-up commit alone.
