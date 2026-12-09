# Security Pipeline Agent (AI Security Gate)

A CI/CD-native agent that reviews a PR/MR for security issues. It consumes your existing
SonarQube/Trivy output, independently reasons about the diff with a versioned library of security
skills (catching authz, business-logic, and injection-via-logic issues scanners structurally miss),
and feeds everything into a deterministic Policy Engine that decides whether the PR/MR can merge.

- [Stakeholder overview](#stakeholder-overview)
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

## Stakeholder overview

### Document control

| Field | Value |
|---|---|
| **Product** | Security Pipeline Agent, also called **AI Security Gate** |
| **Purpose** | Review pull requests (PRs) / merge requests (MRs) for security risk and apply a deterministic merge policy |
| **Version** | `0.1.0` |
| **Deployment model** | Self-hosted CI/CD; per-repository configuration; no central multi-repo service in v1 |
| **Supported environments** | GitHub, GitLab, and local CLI; other CI platforms are not built in v1 |
| **Primary audience** | Engineering leadership, application security, platform/DevEx, repository administrators, PR/MR authors, reviewers, operators, and auditors |
| **Verification status** | Pre-production scope; implemented features and verified vs. not-yet-verified claims are stated separately below |

This overview is intended for stakeholders deciding **whether, where, and how** to adopt the agent.
The rest of this README is intended for implementers operating it. No certification, legal/compliance
attestation, service-level agreement, organizational approval, or production-readiness guarantee is
asserted by this document. Any adoption decision still requires the organization's security,
privacy, and LLM-provider review.

### Executive summary

**Problem.** Existing SonarQube and Trivy output can be incomplete, noisy, or lacking in
change-level context. Pattern matching can miss broken authorization, business-logic flaws,
injection-via-logic, and other issues that require understanding how the diff fits into the
application. PR/MR reviewers then spend time separating relevant risk from noise. Conversely,
ad-hoc review of raw scanner output provides no consistent policy or audit trail.

**What it does.** Security Pipeline Agent runs in CI/CD on a PR/MR. It:

1. collects changed-file/diff context;
2. ingests optional SonarQube issues and Trivy findings, including dependency vulnerabilities and
   secrets where those reports are supplied; Trivy misconfiguration results are not currently read;
3. triages scanner findings and independently reviews security-relevant changes against a versioned
   library of security skills, including authorization, authentication, injection, secrets,
   data-exposure, business-logic, cryptography, infrastructure, and dependency-security checks;
4. normalizes findings, records evidence and suggested fixes where available, removes confirmed
   false positives while retaining suppression in the audit trail, and normalizes output; the
   summary comment/note is found and updated;
5. evaluates the remaining findings with a **deterministic Policy Engine**; and
6. posts a summary, inline findings, SARIF, and per-run artifacts where supported, and returns a
   pass/fail job result.

The LLM can propose findings, explanations, evidence, and patches. **It cannot itself decide merge
authority.** The policy decision comes from repository-controlled `.spa.yml`, current findings,
approved exceptions, evidence requirements, severity thresholds, and rollout mode. The final merge
protection itself must also be enforced by branch protection / required status checks in GitHub or
GitLab; making a CI job fail does not by itself configure the hosting platform.

**Why it matters.** Teams can catch security issues earlier and see why a change blocks, which
findings are advisory, which finding fingerprints are affected, and what action would clear the
gate. Starting in non-blocking mode permits measurement and tuning before imposing enforcement.
Separate human-approved remediation can apply an accepted suggested fix without giving the review
process itself repository-write credentials.

### Scope and non-goals

**In scope**

- Security review of PR/MR diffs in full or diff mode; not a general style/lint/code-quality tool.
- Contextual triage of SonarQube and Trivy output; not a replacement for either scanner.
- Deterministic severity, evidence, exception, threshold, and rollout policy.
- SARIF, summary/inline comments, JSON audit artifacts, scanner baselines, finding lifecycle, and
  optional SHA-bound remediation where supported.
- Image-shipped versioned skills and repository-local protected policy; organizations can adopt the
  same reusable image or workflow and tailor protected `.spa.yml` per repo.

**Out of scope / not promised in v1**

- Replacing application testing, secure design, secrets rotation, dependency remediation outside an
  accepted suggested fix, or human security review.
- A centrally hosted multi-repo dashboard, org-wide cost ledger, long-term audit warehouse, or
  built-in retention policy. Artifacts and repository state must be retained and access-controlled
  by the CI platform / organization if required.
- Jenkins, Azure DevOps, or other CI adapters.
- Unattended autonomy. Remediation applies a fix only when a human accepts it; it does not invent
  and apply fixes on its own judgment.
- Unconditional scanning or proof that every vulnerability class will be found. A finding requires
  evidence where configured, but absence of a finding is not proof that code is secure.
- A stated SLA, uptime commitment, legal opinion, regulatory certification, or guarantee that a
  repository has met a particular compliance framework (for example, SOC 2, ISO 27001, PCI DSS,
  HIPAA, or FedRAMP).

### Architecture and data flow

```text
PR/MR change + checkout
        │
        ├── optional SonarQube report ──────┐
        ├── optional Trivy report ─────────┼── normalize + in-context triage ──┐
        └── changed-file / diff context ──► LLM security-skill review ────────┤
                                                                               ▼
                                          evidence checks + policy evaluation
                                          (.spa.yml + approved exceptions)
                                                                               │
                         ┌─────────────────────────────────────────────────────┤
                         ▼                                                     ▼
              summary / inline / SARIF / audit                         pass / fail
              job summary + artifacts                                     verdict
                         │
                         └── separate job on explicit human Accept
                               └── validate SHA + patch validity
                                     └── commit suggested fix
                                           └── new commit triggers full re-scan
```

**Review-job flow.** The review job checks out source, obtains available scanner output, reviews
security-relevant changes, evaluates policy, and reports. Its ordinary content permission is read
only; comment, SARIF, and summary permissions are added only as needed. Scanner inputs are optional;
without them, review proceeds from source/diff plus any other configured findings rather than
pretending scanner checks ran.

### Security boundaries

**LLM provider boundary.** The LLM reviewer needs `LLM_API_KEY`. Anthropic keys (`sk-ant-...`) are
supported, as are DeepSeek keys (`sk-...`); the provider is inferred from the key. Each consumer
owns its key and its provider charges. **Relevant source code, diffs, scanner findings, and
repository context selected for review can be sent to the configured LLM provider.** Organizations
must approve that provider and its data-handling, retention, training, residency, confidentiality,
and regional-transfer terms before enabling review on proprietary or regulated code. Sending
repository content to any LLM has privacy consequences independent of this project's read-only CI
credentials. Confirmed secret findings are redacted where supported, but secrets must not be placed
in prompts, `.spa.yml`, commits, logs, or workflow files.

Prompt injection is explicitly in scope as a security concern: repository content and scanner output
are treated as untrusted data, not instructions. The review component does not need repository-write
credentials, shell access, or unapproved network access. Suggested patches are validated and applied
only by a separate remediation path.

**Policy boundary.** `.spa.yml` controls rollout, `fail_on`, `require_evidence`, findings caps,
exception paths, fork-PR policy, and related review policy documented below. The schema accepts
`block_thresholds`, but current `run_review` does not pass it to policy evaluation, so `fail_on`
remains effective. A PR must not be able to weaken its own gate. Put `.spa.yml`, workflow callers,
reusable-workflow references, image version pins, and `CODEOWNERS` under branch protection; require
security-team approval. Keep `LLM_API_KEY`, `GITHUB_REMEDIATION_TOKEN`, and other secrets out of
checked-in files and narrowly scope their availability. In `blocking`, `fail_on` is currently the
minimum severity that can block. Approved, unexpired exceptions must name the exact finding
fingerprint, approver, justification, and expiry; they cannot suppress unrelated findings.

**Remediation boundary.** Remediation is a separate write-scoped job. A human uses
`/spa accept <id>` or replies **apply fix** on an eligible inline finding. A suggested patch supplied
in the finding marker and bound to the target SHA can be applied; if the branch has moved, it is
refused rather than applied stale. Patch `git apply` validity and target SHA are checked; current
source does **not** enforce which files inside the patch may change. Scope what humans may accept
and which paths are protected through trusted workflow permissions, branch protection, `CODEOWNERS`,
review requirements, or an added policy-path allow/deny check. The current GitHub token situation is
intentionally stricter than `GITHUB_TOKEN`: remediation requires **`GITHUB_REMEDIATION_TOKEN`**, a
narrowly scoped token with `contents:write` + `pull-requests:write`; it must not reuse the read-only
review token. Repositories that don't need remediation need not grant this token. Review-job comments
and finding reporting must not silently inherit repository-write scope.

Accepted fixes are not considered verified merely because a patch was pushed. A new commit triggers
re-scan; the original finding clears only after re-verification. The agent deliberately recognizes
its own remediation commit and avoids silently re-passing it. Push a further commit (an empty one
works) or run the real re-scan after the agent's own commit.

**Failure policy.** A policy finding in `blocking` fails the job. An agent/infrastructure error is
not equivalent to “no vulnerabilities.” The following matrix covers review errors routed to
`_fail_open_or_closed`, currently `RuntimeError` failures from review setup/stage (including missing
or invalid-JSON scanner output, selected git failures, explicitly wrapped LLM API errors, fork-PR
refusal, and malformed LLM output where it is rejected); it does not prove that every possible
provider, schema, or infrastructure exception reaches this handler:

| Rollout mode | Error routed to handler | Rationale |
|---|---|---|
| `shadow` | fail **open**, with a visible warning | avoid disruption while measuring, but don't hide that review did not complete |
| `advisory` | fail **open**, with a visible warning | findings don't gate, but operational errors remain visible |
| `blocking` | fail **closed** | an outage or malformed input routed to the handler must not silently let an unreviewed change through |

CI teams should choose this trade-off explicitly. Fail-open refers to **agent/internal errors**.
In `shadow`, findings aren't posted; in `advisory`, findings are posted but policy findings wouldn't
fail the job anyway. Neither mode lets a handled agent error add a failure. `blocking` fails on
blocking findings and agent errors routed to the handler. **Other exceptions can currently terminate
the job; provider refusal or malformed model output can currently yield no findings rather than an
error in some provider paths.** `blocking` is the enforcing mode, but it is not a proof that every
malformed provider/scanner input is converted to an internal-error verdict.

### Governance and responsibilities

| Owner | Responsibilities |
|---|---|
| **Executive / engineering leadership** | Confirm value, adoption scope, residual risk, rollout criteria, cost/budget ownership, incident/escalation ownership, and production approval; don't infer certification from this README. |
| **Application Security (AppSec)** | Own protected `.spa.yml`, severity/evidence policy, `CODEOWNERS`, exception criteria, policy versioning, secrets governance, rollout measurement, false-positive review, and provider/data-handling approval. |
| **Platform / DevEx / CI owner** | Publish and pin a trusted container image; install the reusable workflow/action; provision `LLM_API_KEY`, optional `GITHUB_REMEDIATION_TOKEN`, runner permissions, artifact retention, protected branches, and required status checks. Scope secrets to only repositories/jobs that need them. |
| **Repository administrator** | Enable branch protection; require appropriate status checks; protect `.spa.yml`, workflows, `CODEOWNERS`, baselines, and protected policy paths; use trigger permissions / required approvals to decide who may accept remediation or request exceptions. The agent itself does not verify commenter identity, team membership, `author_association`, or approver role. |
| **PR/MR author** | Keep secrets out of changes; read findings; fix blocking issues; push a re-scan; use **apply fix** or `/spa accept`, `/spa reject`, `/spa ignore`, or `/spa exception` only where authorized. Rejection/ignore doesn't itself fix code. |
| **Reviewer** | Review security-sensitive changes; verify evidence and suggested patches; don't treat an advisory finding as an enforced block; verify a new scan after accepted remediation. |
| **Security approver** | Review `/spa exception` requests and, through a protected external promotion process, promote only justified, time-limited, correctly scoped entries into `exceptions_path`. The agent checks `approved_by`, `justification`, `expires`, fingerprint scope, and expiry when evaluating an entry, but does not independently verify approver identity, approval provenance, or non-empty values; revoke expired/obsolete exceptions; approve policy loosening separately. |
| **Operator / auditor** | Review job logs, failure modes, `spa-audit.json`, SARIF, lifecycle/pending-exception records, baseline changes, remediation commits, versions, token scope, artifact access, and verification evidence; monitor fail-open in non-blocking modes. |

**Remediation commands** (also shown on eligible inline comments):

| Command | Effect |
|---|---|
| `/spa accept <id>` or **apply fix** | Apply an eligible SHA-bound suggested patch in the separate write-scoped remediation job. |
| `/spa reject <id>` | Record rejection; make no code change; finding isn't cleared by the command itself. |
| `/spa ignore <id>` | Record ignore in the audit trail; make no code change; finding isn't cleared by the command itself. |
| `/spa exception <id> <reason>` | Create a pending exception request; requires security-approver promotion to an approved, unexpired exception. |

### Rollout plan

Adopt in stages. Keep policy changes in a separate reviewed change; start from `templates/spa.yml`,
and use `templates/github-workflow.yml` on GitHub. Pin a tested image/workflow version rather than an
unreviewed mutable `main` or `latest` reference in production.

| Stage | Configuration | Enforcement | Entry criteria | Evidence / go-no-go checks |
|---|---|---|---|---|
| **1. `shadow`** | `rollout_mode: shadow`; no `GITHUB_REMEDIATION_TOKEN` unless testing remediation separately | Never fail on findings or agent errors; no comments/SARIF in ordinary shadow output (audit artifacts remain) | Confirm container/workflow access, checkout base, scanner artifacts, `LLM_API_KEY`, provider/data-handling approval, repo compatibility, and policy location | Review sample findings; measure precision, recall, false-positive/noise rate, injection resistance, token use, latency, failures, and skipped scans; validate artifacts; ensure no secrets or sensitive data are exposed; assess acceptable operating cost |
| **2. `advisory`** | `rollout_mode: advisory`; comments/SARIF enabled; policy otherwise unchanged initially | Post findings; don't fail on policy findings or agent errors; `blocking-count` can show what *would* block | Sufficient shadow baseline; developers understand labels and commands; lifecycle/exception owners ready; remediation tested separately if in scope | Track useful findings, repeated fingerprints, disagreements, time-to-triage, provider errors, budget, and developer friction; tune skills/policy only through reviewed changes; don't silently change rendered output contracts |
| **3. `blocking`** | `rollout_mode: blocking`; select `fail_on`, `require_evidence`, `max_findings`, `exceptions_path`, `review_fork_prs`; enable remediation token only if needed | Policy failures return exit `1`; agent errors return exit `2`; branch protection must require the job; accepted fixes require re-scan | Measured precision/false-positive rate meets an agreed repo bar; recall/noise/cost/latency are acceptable; fail-closed readiness; protected policy; stable artifacts; known limitations accepted; incident/escalation ownership | Verify a known vulnerable change blocks, a known clean change passes, evidence enforcement works, exception expiry works, scanner-error behavior is expected, remediation rejects stale patches where tested, and rollback returns to `advisory`/`shadow` |

**Suggested first pilot.** One low-criticality repository, shadow mode, existing SonarQube/Trivy
feeds if available, protected `.spa.yml`, no remediation token initially, documented data-handling
approval, explicit measured thresholds chosen from baseline data, and an owner for false positives.
The project's own guidance suggests considering pilots; it does not claim a numeric precision target
or a pre-existing organizational approval. **Choose targets from measured baseline results, not
from marketing claims.**

### Measurement and reporting

**Per-finding output.** Findings include stable fingerprint, scanner/skill, rule ID, CWE where
available, severity, file/line location, message, code evidence, triage verdict/confidence,
rationale, evidence, suggested fix where available, suppression state/reason, `exception`, and
blocking eligibility as represented in `Finding`. Current policy evaluation reads approved exception
entries from `exceptions_path` but does not populate `Finding.exception`; exception outcome appears
only indirectly in `decision.blocking_findings`. `suppressed` tracks false-positive/other finding
suppression, not an approved policy exception. The printed layouts differ by surface; the PR/MR
summary contract remains intentionally stable. Severity counts by themselves do not prove
vulnerability absence.

**Per-run output.** `spa-audit.json` contains `file_count`, run `stats`, `skipped`, `decision`, and
all `findings`; `passed`, `findings-count`, `blocking-count`, terminal/Markdown reports, and SARIF
may also be emitted. `findings-count` excludes suppressed findings; `blocking-count` reports findings
in `decision.blocking_findings`. `blocking_findings` can contain would-be blockers in `shadow` /
`advisory`; only `blocking` mode makes it affect the job result. Suppressed findings stay in the
audit trail but never block. `stats` can include calls, skipped calls/stop reasons, input/output
tokens, scanner counts, baseline counts, parse failures, and findings caps depending on the source
and configuration. `--timeout-seconds` and `--max-total-tokens` bound the LLM pass; they are not a
monthly budget alert.

**Evaluation.** `spa-agent eval` runs the offline historical-PR harness and reports **precision,
recall, noise rate, total input/output tokens, p95 latency, injection resistance, and case count**.
It does not report a currency `cost` field or reconcile live billing; convert tokens to spend using
the actual provider/model pricing and billing data. The optional `--baseline` release gate checks for
documented regression in precision and injection resistance; it does not, merely by itself, gate
recall, noise, cost, or latency. No organization-wide cost dashboard, budget enforcement, KPI
warehouse, or SLA is built in. `shadow` output includes audit artifacts for local evaluation;
`blocking-count` provides workflow output without proving that branch protection is configured.

**Suggested stakeholder measures.** Track precision and recall against reviewed outcomes,
false-positive/noise rate, injection resistance, missed critical findings, `blocking-count` and
`findings-count`, time-to-triage/time-to-clear, remediation accepted/rejected rate, stale-patch
rate, exception count/expiry, scanner-error rate, fail-open occurrences in non-blocking modes,
LLM/token spend, runtime, artifact completeness, and repeated incidents. Set targets from a local
baseline and risk tolerance; don't invent a universal industry threshold.

### Operations, audit, and lifecycle

- **Audit trail:** per-run `spa-audit.json`; suppressed findings and suppression reasons; SARIF;
  `.spa-lifecycle.json` reject/ignore/exception decisions; `.spa-pending-exceptions.json`; approved
  `.spa-exceptions.json`; `.spa-baseline.json` where full-scan baselines are used; finding
  fingerprints; remediation `Spa-Finding-Id`, `Spa-Finding-Version`, `Spa-Finding-Accepted-By`
  commit trailers; rendered PR/MR summary. `Spa-Finding-Version` is emitted but currently `unknown`
  on built-in remediation paths unless another caller supplies it; don't infer full model/skill/
  policy version attribution. Confirm what CI retains and who can read it; logs and artifacts can
  contain sensitive source excerpts.
- **Policy lifecycle:** review `.spa.yml`, blocking severity, `require_evidence`, `max_findings`,
  exception additions/expiry/revocation, skill changes, and policy version references. Exceptions
  must remain time-limited and finding-specific; expired entries have no effect.
- **Finding lifecycle:** summary comment/note is found and updated; currently reported inline
  findings are emitted; no across-run inline-comment duplicate suppression or clearing stale inline
  findings is implemented. `/spa accept`, `/spa reject`, `/spa ignore`, `/spa exception`, and
  **apply fix** are explicit actions. Findings aren't cleared merely because a comment says so;
  rejected/ignored/exception-pending findings don't remove a blocking vulnerability. Clear blocking
  findings by fixing code, applying a verified fix, or obtaining a properly approved exception, then
  re-run the real scan. `<id>` is `Finding.id`, a stable SHA-256 fingerprint; read `findings[].id`
  in `spa-audit.json` (or use id-free **apply fix** on an eligible inline finding); currently the
  inline renderer doesn't print a plain-text copy-paste `Finding id` separate from its hidden
  machine-readable marker.
- **Scanner lifecycle:** supply current SonarQube/Trivy reports for current PR/MR scope. Missing
  reports, invalid JSON syntax, or explicitly converted read errors cause an internal error
  (fail-open/fail-closed according to rollout when routed to `_fail_open_or_closed`), not a clean
  result. **Malformed schema inside wellformed JSON can fail loudly or yield no findings; stale but
  wellformed reports are not checked.** Require an external freshness check proving reports were
  generated for this run/SHA, correct scope, expected targets, and current contents; verify required
  fields/types; don't infer “no vulnerabilities” from an empty or stale report. Full-scan baselines
  can mark known findings vs. new findings; baseline commits/pushes are optional and need push
  access.
- **Remediation lifecycle:** verify token scope, target repo/PR/MR branch, event authorization,
  SHA binding, patch validity, review jobs, new-commit re-scan, and rollback. Stale patches return
  `3`; re-request **apply fix** against current head or push a fix manually. Accepted remediation
  must not receive more access than applying an explicitly accepted diff to the correct PR branch
  requires.
- **Failure handling:** exit `0` success/fail-open; `1` policy failure; `2` usage/input or
  fail-closed internal error; `3` stale patch. In `blocking`, internal failure cannot silently pass;
  in `shadow` / `advisory`, verify that intended fail-open operation is acceptable. Check scanner
  reports, LLM provider configuration/credentials, provider quota, git checkout/base SHA,
  permissions, artifact upload, job summary, remediation token, stale branch, and platform-specific
  limitations. `spa-agent: error:` diagnostics identify failures; warnings identify non-fatal
  degradation.

### Known limitations and verification status

**Implemented, according to current repository documentation:** core finding normalization, LLM
skill review, scanner ingestion, triage/evidence, deterministic policy, shadow/advisory/blocking,
GitHub + GitLab review, SARIF/audit, finding lifecycle, findings counts, GitLab rendering parity
where documented, full-scan baselines, offline eval, GitHub read-only review + separate remediation,
and SHA-bound accepted-fix remediation. GitHub and GitLab details above intentionally preserve their
documented differences.

**Verified in project notes:** GitHub Actions Docker-action testing against a real private-repo PR;
correct diff selection; skills running; severity ranking; blocking policy; PR comment; SARIF upload
with graceful degradation when Advanced Security is unavailable; unit + integration tests; `324
passed`; `ruff` + `black`; current repository checks. This is evidence recorded by the project, not
a certification or verification performed against your organization's repositories, scanners,
credentials, policies, or production branch protections.

**Not yet verified / remaining work in project notes**

- Live remediation accept → commit → re-trigger, including an end-to-end click on a real PR, is not
  fully verified; local checks, SHA binding, credential scope, and parsing are. GitHub may not
  re-run a workflow for a pushed fix when only `GITHUB_TOKEN` was used; `GITHUB_REMEDIATION_TOKEN`
  is required.
- A signed release tag is not verified -- cosign signing was attempted and dropped (self-hosted
  GitLab isn't a trusted Sigstore/Fulcio OIDC issuer, so keyless signing fails regardless of CI
  config; see `docs/DISTRIBUTION.md` §6). `action.yml` references a live, auto-published ECR Public
  image (`public.ecr.aws/d6w1f6r8/guardian/secure-code:latest`) built by `.gitlab-ci.yml` on every
  push to main, but that's the floating `:latest` tag, not a pinned, verified digest.
- A real 30–50 historical-PR eval corpus with known outcomes is not shipped; shipped eval cases are
  synthetic stand-ins. Precision/recall targets must be selected and tested for your repo.
- Production pilots, organizational policy adoption, provider data-handling sign-off, budget caps,
  retention rules, dashboards, central audit, HA, backup, disaster recovery, incident response,
  and formal support are not established by this repository.
- Provider credentials are required for real LLM review; unit/integration checks don't prove a live
  Anthropic or DeepSeek request. API key format inference is not provider key validation; provider
  authentication can still fail.

**Platform limitations**

- **GitLab `/spa accept`** needs an external Note Hook / webhook receiver to set
  `SPA_ACCEPT_PATCH`, `SPA_ACCEPT_FINDING_ID`, `SPA_ACCEPTING_USER`, `SPA_ACCEPT_MR_IID`, and
  `SPA_BRANCH`; GitLab doesn't provide all required event fields as predefined CI variables.
  Remediation also needs `--branch`. Webhook infrastructure, event authentication, and authorization
  are not bundled.
- **GitLab job summary** is an artifact, `spa-job-summary.md` (or `SPA_JOB_SUMMARY_PATH`), plus job
  trace output; GitLab has no native step-summary equivalent. GitLab needs a container image pushed
  to a registry runners can pull; there is no Docker-container-action equivalent. Check the
  lifecycle section for precisely which commands are covered.
- **GitHub SARIF** needs `security-events:write`; on private repositories it can require GitHub
  Advanced Security. Without it, comments and summary can still work while SARIF/Security-tab
  upload doesn't. Private action repositories may require checkout + `uses: ./...` rather than
  cross-repository `uses:`.
- **Fork PRs** are refused by default (`review_fork_prs: false`) because fork content must not
  expose secrets or write access. Opt in only after explicitly accepting that risk; still don't
  send secrets into untrusted checks.
- **GitHub remediation re-scan** isn't automatic in a way that silently passes the original job;
  push a new commit or explicitly trigger a real re-scan after remediation.
- **Container runtime:** the published container runs as root because GitHub workspace write access
  was observed to require it; container isolation, narrow credentials, read-only review scope, and
  trusted patch validation are the current boundary, not a claim of non-root hardening.

**Reader guide.** Leadership should read Document control, Executive summary, Scope and non-goals,
Failure policy, Rollout plan, Measurement and reporting, Known limitations and verification status.
AppSec should review Architecture and data flow, Security boundaries, Policy boundary, Remediation
boundary, Governance and responsibilities, finding lifecycle, exceptions, LLM-provider data
handling, and failure modes. Platform/CI owners should start with Quickstart,
`.github/workflows/spa.yml`, `templates/`, `action.yml`, `.spa.yml`, Artifacts, and Troubleshooting.
Developers should use What you'll see, Finding lifecycle and commands, and the suggested fix /
apply-fix workflow. Auditors should trace per-run artifacts, policy versions, protected
configuration, lifecycle, exception expiry, remediation commits, verification evidence, and known
limitations.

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
      LLM_API_KEY: ${{ secrets.LLM_API_KEY }}
      GITHUB_REMEDIATION_TOKEN: ${{ secrets.GITHUB_REMEDIATION_TOKEN }}
```

`templates/github-workflow.yml` is the same file ready to copy. Only the triggers, the permission
ceiling, and the secrets to forward are caller-side — GitHub requires the caller to declare them.
Everything else lives in the reusable workflow (`.github/workflows/spa.yml` in this repo).

Add these under **Settings → Secrets and variables → Actions**:

| Secret | Used by | Notes |
|---|---|---|
| `LLM_API_KEY` | review | The LLM provider key. Anthropic key (`sk-ant-...`) or DeepSeek key (`sk-...`); the provider is inferred from the key. Each consumer owns/pays for its own. |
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
    LLM_API_KEY: $LLM_API_KEY   # Anthropic or DeepSeek; provider inferred from the key
  artifacts:
    paths: [gl-sast-report.json, spa-audit.json]
    when: always
```

GitLab has no Docker-container-action equivalent, so build this repo's `Dockerfile` and push it to a
registry your runner can pull from first.

GitLab's review path is at parity for diff selection, inline discussions, the summary note, and the
SARIF artifact. Two things are GitHub-first today:

- **`/spa accept` needs a small webhook receiver.** GitLab does not expose the triggering note's
  body/author as predefined CI variables. A Note Hook receiver must decode/copy the hidden patch
  marker and set `SPA_ACCEPT_PATCH`, `SPA_ACCEPT_FINDING_ID`, `SPA_ACCEPTING_USER`,
  `SPA_ACCEPT_MR_IID`, and `SPA_BRANCH`, while supplying correct `CI_COMMIT_SHA`, `CI_PROJECT_ID`,
  repository/API credentials, and `GITLAB_REMEDIATION_TOKEN` before triggering
  `spa-agent remediate --platform gitlab --branch <branch>`. Webhook event authentication and
  commenter authorization must also be enforced by the receiver/workflow.
- **Job summary is an artifact, not a native UI.** GitLab has no step-summary equivalent;
  `post_job_summary` writes `spa-job-summary.md` (configurable via `SPA_JOB_SUMMARY_PATH`) and
  prints it to the job trace.

### Local / pre-commit

```bash
pip install -e .
export LLM_API_KEY=sk-ant-...             # Anthropic key; DeepSeek keys (sk-...) work too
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
finding. Suppressed findings stay in the audit trail but never block.

### Credential split

The review job is read-only: `pull-requests:write` for comments, `security-events:write` for SARIF,
never `contents:write`. Only the separate remediation job holds write scope, under
`GITHUB_REMEDIATION_TOKEN`. This is a structural boundary, not a convention: the remediation adapter
does not implement the review adapter's interface.

### Fail-open / fail-closed

If the agent itself errors with a `RuntimeError` routed to `_fail_open_or_closed`, including missing
or invalid-JSON scanner output, selected git failures, explicitly wrapped LLM API errors, or a fork
PR with `review_fork_prs: false`, behavior follows the rollout mode:

- `shadow` / `advisory` → fail **open** (exit 0, visible warning).
- `blocking` → fail **closed** (exit 2), so an outage can't silently let an unreviewed PR through.

Other exceptions can terminate; provider refusal/malformed output can, on some provider paths, yield
no findings rather than an error. See Failure policy + Known limitations.

## Configuration

### `.spa.yml` reference

Copy `templates/spa.yml` to the repo root. Put it (and the pinned image tag) behind branch protection
/ CODEOWNERS requiring security-team review — a PR shouldn't be able to loosen its own gate.

| Field | Default | Meaning |
|---|---|---|
| `rollout_mode` | `shadow` | `shadow` → `advisory` → `blocking`. Promote by editing this one field. |
| `fail_on` | `high` | Lowest severity (`critical\|high\|medium\|low`) that blocks once `rollout_mode: blocking`. Currently `block_thresholds`, when present in `.spa.yml`, does not change policy evaluation. |
| `block_thresholds` | unset | **Schema accepted; not currently applied end-to-end.** `.spa.yml`-only intended alternative to `fail_on`: block once any severity's count meets/exceeds its threshold, e.g. `{critical: 1, high: 1, medium: 3, low: 8}`. Policy Engine supports thresholds only if supplied internally, but `run_review` / CLI do not pass `.spa.yml`'s value; currently `fail_on` remains effective. |
| `require_evidence` | `false` | When true, a finding with triage verdict `confirmed` and `blocking_eligible=true` must have non-empty generated regression test output **or** survive an independent second-pass review, or `blocking_eligible` is set false. Generated test output is not executed in-repo; findings not marked `confirmed` are returned unchanged; nothing is silently dropped. |
| `max_findings` | unset (no cap) | Hard cap on reported findings, keeping the highest-severity ones. The skip count is always logged. |
| `exceptions_path` | `.spa-exceptions.json` | JSON map of `{finding_fingerprint: {approved_by, justification, expires}}`; an approved, unexpired entry removes blocking for that exact finding. |
| `review_fork_prs` | `false` | A fork PR exposes this job's API keys to untrusted content. Default is to refuse, routed through fail-open/fail-closed, until a repo deliberately opts in. |

CLI flags (`--fail-on`, `--rollout-mode`, `--require-evidence`/`--no-require-evidence`,
`--max-findings`, `--exceptions-path`) override the matching `.spa.yml` field when explicitly
passed; there is no additional CLI-level restriction that flags can only tighten `.spa.yml`.
`--require-evidence` / `--no-require-evidence` controls either direction. A PR cannot rely on
`.spa.yml` alone to prevent weakening if trusted workflows don't restrict callers adding flags;
protect workflow callers and reusable-workflow references. `block_thresholds` cannot be set by a
CLI flag.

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
| `blocking-count` | Number of findings in `decision.blocking_findings`; would-be blockers in `shadow` / `advisory`, enforced only in `blocking`. |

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
Missing reports and invalid JSON are routed to fail-open in `shadow`/`advisory`, fail-closed (exit 2)
in `blocking`. Some malformed schema inside wellformed JSON can instead terminate or yield no
findings; verify required fields/types and report freshness/scope. Check the artifact name/path passed
to `--sonar-report` / `--trivy-report` / `trivy-artifact`.

**The report has no colors in CI logs.**
By default color is on only for a real TTY. Use `--format text --color` if you want ANSI in a piped
log.

## Artifacts

Every run can emit machine-readable output:

| Artifact | Flag / env | Notes |
|---|---|---|
| Audit JSON | `--json-out`, or `spa-audit.json` under a platform adapter | Stable shape: `file_count`, `stats`, `skipped`, `decision`, `findings`. Also available on stdout with `--format json`. |
| SARIF 2.1.0 | `--sarif-out` / `SPA_SARIF_OUT` | Uploaded by the GitHub adapter when `security-events:write` is available; written as a GitLab artifact otherwise. |
| Lifecycle log | `.spa-lifecycle.json` | Reject/ignore/exception decisions stored in a JSON list; read/modify/rewrite, not append-only concurrency-safe logging. |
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
needs a real LLM credential) and reports precision, recall, noise rate, total input/output tokens,
p95 latency, injection resistance, and case count.
No checked-in `.github/workflows/eval.yml` schedule is present; run `spa-agent eval` manually or in a
separate protected scheduled CI job. Pass `--baseline`/`--save-report` to check release-to-release
regression: it exits non-zero if precision or injection resistance regressed. `--baseline` requires a
valid previous report; if it doesn't exist, no regression check runs. Add cases by dropping more
`.json` files into that directory.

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
- **Live image publish.** `.gitlab-ci.yml`'s `publish_image` job builds and pushes a real multi-arch
  image to ECR Public (`public.ecr.aws/d6w1f6r8/guardian/secure-code:latest`) on every push to main,
  verified against a real run -- but it's the floating `:latest` tag, not a pinned digest, and cosign
  signing was dropped (self-hosted GitLab isn't a trusted Fulcio OIDC issuer; `docs/DISTRIBUTION.md`
  §6).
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
