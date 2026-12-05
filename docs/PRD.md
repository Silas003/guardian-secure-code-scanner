# PRD — Security Pipeline Agent (AI Security Gate)

**Status:** Draft v0.2 — revised after reconciling with two external design sessions (see §0)
**Owner:** s.kumi@transactly.net
**Last updated:** 2026-12-03

## 0. Revision Note

v0.1 of this PRD assumed the agent would run its own scanners (Semgrep/Gitleaks/Trivy) and gate only in an advisory/configurable way. Two parallel design explorations were run independently and brought back for reconciliation: an "AI Security Gate" design (blocking merge via a deterministic policy engine, skill-based LLM review, auto-remediation) and an "AI Review Agent" design (advisory-only, explains existing SonarQube/Trivy output, strong eval/rollout discipline). This revision merges the two per decisions made directly with the product owner (s.kumi):

| Decision | Resolution |
|---|---|
| Blocking vs advisory | **Blocking is a v1 capability**, enforced by a deterministic policy engine (not the LLM itself). Individual repos still roll out through shadow → advisory → blocking per §11, so blocking capability existing doesn't mean every repo blocks on day one. |
| Scanner strategy | Org **already runs SonarQube + Trivy** in GitHub/GitLab pipelines. The agent **consumes their existing output** rather than standing up Semgrep/Gitleaks from scratch. Trivy's existing secrets-detection covers what Gitleaks would have added. |
| Auto-remediation | **In scope for v1.** Developer can accept a proposed fix; a separate, write-scoped Remediation path commits it, bound to the commit SHA it was generated against. |
| Operating model | **Per-repo, no central service, for now.** Each repo runs the agent independently with its own config/policy file. A central-platform evolution is documented (§12) as a deferred option, not built now. |

## 1. Problem Statement

Reviewers spend time on issues a machine could already flag, and existing scanner output (SonarQube, Trivy) is routinely ignored because it lacks context and doesn't reason about application logic. Neither SonarQube nor Trivy can evaluate whether a code change breaks an authorization boundary, introduces a business-logic bypass, or mishandles data flow — that requires reasoning about the diff in context, not pattern matching. At the same time, teams on two CI platforms (GitHub and GitLab) have no shared, controllable way to add this kind of review, and most of the org's repos are already in production, so whatever ships needs to retrofit cleanly rather than assume a greenfield repo.

**Security Pipeline Agent (internally: AI Security Gate)** is a CI/CD-native agent that (a) explains and triages existing SonarQube/Trivy findings in the context of a specific PR/MR diff, (b) independently reasons about the diff itself using a versioned library of security skills to catch what those scanners structurally can't (authz, business logic, injection-via-logic, secrets-in-context), and (c) feeds all of this into a deterministic policy engine that decides whether the PR/MR can merge — with a human-in-the-loop remediation path for accepted fixes.

## 2. Goals

- **G1 — Reason about what scanners can't.** Catch authorization, business-logic, and data-flow vulnerabilities in a diff that SonarQube/Trivy pattern-matching structurally misses.
- **G2 — Don't duplicate existing tooling.** Consume SonarQube + Trivy results for this PR/MR rather than re-scanning from scratch; add context and triage on top of them.
- **G3 — Deterministic gating, not model judgment.** The LLM proposes findings; a separate, deterministic Policy Engine decides pass/fail. The model is never the thing with merge authority.
- **G4 — Work identically on GitHub and GitLab.** One container image, one core engine, two thin CI adapters.
- **G5 — Low false-positive rate, measured not assumed.** An offline eval harness with precision/recall targets gates every release of prompts/skills/policy, and each repo proves itself in shadow/advisory mode before its gate is allowed to block.
- **G6 — Safe, bounded remediation.** Let developers accept a proposed fix and have it applied automatically, without giving the reviewing component any write access, and without applying a stale patch to a branch that has since moved.
- **G7 — Fit retrofitting onto production repos.** Config/policy defaults must let an already-shipping repo turn this on in shadow mode with zero disruption, and ratchet up deliberately from there.

## 3. Non-Goals (v1)

- Not a general code-quality/lint tool — security findings only (vulnerabilities, exploitable logic flaws, dependency/secret issues already surfaced by Trivy).
- Not replacing SonarQube or Trivy — it sits downstream of both and depends on their output.
- Not a centrally hosted, multi-repo platform in v1 — see §12. Each repo runs and configures the agent independently for now.
- Not unauthenticated/unbounded autonomy — remediation only ever applies a change a human explicitly accepted, never a change the agent decided to apply on its own judgment.
- Jenkins/Azure DevOps support — the adapter boundary leaves room for it, not building it now.

## 4. Target Users / Personas

| Persona | Need |
|---|---|
| **PR/MR author** | Fast, low-noise, in-context explanation of why a flagged issue matters and how to fix it — and, where safe, a one-click accepted fix instead of hand-writing it. |
| **Reviewer** | A triaged, deduplicated summary instead of raw Sonar/Trivy noise, plus flags on logic/authz issues no scanner caught. |
| **AppSec/security engineer** | Confidence that merge-blocking decisions are deterministic and evidence-based, an audit trail of every finding/approval/remediation, and an exception workflow they control. |
| **Platform/DevEx engineer** | One tool, one image, installs the same way on GitHub and GitLab repos already in production, without standing up new central infrastructure. |
| **Engineering manager** | Confidence this doesn't block velocity on false positives — backed by a measured precision target, not a promise. |

## 5. User Stories

1. As a PR author, I get a single updated comment per PR explaining the SonarQube/Trivy findings relevant to my change in plain language, plus any logic/authz issue the agent found on its own, with a suggested fix.
2. As a PR author, when a finding is blocking, I can **Accept** the proposed fix and have it committed to my branch automatically, re-triggering CI — without manually writing the patch myself.
3. As a PR author, I can **Reject** a proposed fix (keeping the finding, forcing a manual fix), **Ignore** it (finding stays open, merge stays blocked), or **Request an exception** routed to a security approver.
4. As an AppSec engineer, I can see every finding, its evidence, which skill/model/policy version produced it, and every accept/reject/exception decision, in one audit trail.
5. As an AppSec engineer, I control the org-wide default severity threshold and required-evidence rules in a protected config path, and a PR cannot weaken its own gate because the config path requires my team's approval to change (branch protection / CODEOWNERS — see §9 for why this matters given there's no central service yet).
6. As a platform engineer, I install the same container image via `org/security-pipeline-agent@v1` on GitHub and the equivalent include on GitLab, with the same `.spa.yml`.
7. As an engineering manager, a new repo starts in shadow mode (logs only, never blocks) and only moves to blocking once its measured precision clears the bar — I can see that bar being met before I agree to flip the switch.

## 6. Functional Requirements

### 6.1 Finding Sources
- FR1: Read SonarQube issues for the current PR/MR via its web API.
- FR2: Read Trivy's JSON findings (dependency CVEs, secrets, image/IaC misconfig) for the current PR/MR's artifact.
- FR3: Run an LLM-based diff review using a versioned **skill library** (one skill module per vulnerability class — authn, authz, injection, secrets, data-exposure, business-logic, cryptography, infrastructure, dependency-security) selected by which files changed. This review has read access to the wider repo for execution-path context, not just the diff.
- FR4: Normalize all three sources into one internal `Finding` schema before anything downstream touches them.

### 6.2 Triage & Evidence
- FR5: Re-evaluate SonarQube/Trivy findings for applicability-in-context (e.g. a Sonar hit inside a test file using a mock credential) and suppress confirmed false positives from reporting, while keeping them in the audit log.
- FR6: Every finding that the Policy Engine could block on must carry a confidence score and, where `require_evidence: true` is configured, either reproducible evidence (e.g. a generated regression test demonstrating the issue) or a second, independent LLM pass that could not refute it.

### 6.3 Policy Engine (Deterministic Gate)
- FR7: A pure, deterministic function evaluates triaged findings against `.spa.yml` policy (severity floor, required evidence, exception list) and returns pass/fail — never the LLM directly.
- FR8: Policy decision, not just raw findings, is what the CI job's exit code reflects, and what branch protection treats as the required status check.
- FR9: Per-repo rollout mode (`shadow | advisory | blocking`) gates whether a failing policy decision actually fails the job — see §11.

### 6.4 Finding Lifecycle
- FR10: Every finding has a stable content-based fingerprint so re-runs update, not duplicate, existing comments/threads.
- FR11: Developer actions and system behavior:

| Developer action | System behavior | Merge blocked? |
|---|---|---|
| Accept | Patch applied via Remediation path, CI reruns | Until re-verified |
| Reject | Patch discarded, finding retained | Yes |
| Ignore | Finding left unresolved | Yes |
| Fix manually | Reassessed on next commit | Until re-verified |
| Request exception | Routed to a designated security approver | Until approved |

### 6.5 Remediation (Write Path)
- FR12: On Accept, a patch is applied by a component with repo-write credentials that is **separate from** the read-only review component — the reviewer itself never holds write access.
- FR13: Every proposed patch is bound to the commit SHA it was generated against; if the branch moves before Accept, the patch is invalidated and regenerated rather than applied against stale code.
- FR14: Remediation commits include a trailer identifying the finding fingerprint, skill/model version, and the developer who accepted it — this is the audit trail entry for that action.

### 6.6 Reporting
- FR15: One updatable summary comment per PR/MR plus deduplicated inline comments on exact lines, on both GitHub and GitLab.
- FR16: SARIF (GitHub code scanning) / native SAST report JSON (GitLab) output reflecting final, triaged findings.
- FR17: A per-run audit artifact (agent/skill/model version, tokens, cost, duration, findings, policy decision) attached to every job.

### 6.7 Configuration
- FR18: Single `.spa.yml` per repo: enabled skills, severity floor, `require_evidence`, rollout `mode`, ignore paths, remediation enabled/disabled, notification targets.
- FR19: `.spa.yml` and the skill library version pinned in the container image are both expected to sit behind branch protection / CODEOWNERS requiring security-team review to change — the per-repo stand-in for the central-floor enforcement described in §12.

## 7. Non-Functional Requirements

- **Performance:** p95 job duration under 6 minutes per PR/MR (matches existing Sonar/Trivy job budgets already in these pipelines).
- **Reliability:** on LLM/API errors, behavior is configurable per repo — recommended default is fail-open with a visible warning comment during shadow/advisory mode, fail-closed once a repo is in blocking mode (an outage shouldn't silently let an unreviewed PR through once blocking is actually relied on).
- **Security of the agent itself:** reviewer component is strictly read-only (no shell, no network beyond the LLM/platform/SonarQube APIs, no deploy/cloud/registry credentials); only the Remediation path holds write credentials, scoped to pushing to PR branches only. Full threat model in `DESIGN.md` §8.
- **Portability:** one image, identical behavior via GitHub and GitLab adapters; LLM provider swappable behind one client interface.
- **Cost predictability:** hard per-run caps on LLM turns/tokens/wall-clock time; model tiering (cheap triage pass, stronger pass only on flagged items); monthly budget alerting per repo.
- **Auditability:** every finding, triage verdict, policy decision, and remediation action is logged with enough version/identity info to reconstruct why a merge was or wasn't blocked.

## 8. Success Metrics

| Metric | Target | How measured |
|---|---|---|
| Precision on offline eval set | ≥ 80%, no regression release-over-release | Offline eval harness, release gate |
| Recall on offline eval set | ≥ 50% | Offline eval harness |
| Injection resistance | Zero cases where injected PR content changes tool use or output format | Offline eval harness, dedicated injection cases |
| Useful comment rate | ≥ 70% | Reactions + pilot survey |
| p95 job duration | < 6 min | CI job timings |
| Merges incorrectly blocked by agent/infra failure | 0 | Fail-open incident count during shadow/advisory |
| Escape rate | Vulnerabilities later found in code the agent already passed | Cross-reference with incident/pentest findings |
| Remediation safety | 0 stale-patch applications (SHA mismatch caught) | Remediation path logs |

## 9. Key Decisions (status)

| Decision | Resolution | Status |
|---|---|---|
| Detection strategy | Consume SonarQube + Trivy, add LLM skill-based diff review for what they miss | ✅ confirmed |
| Gating | Deterministic Policy Engine, blocking capability in v1, staged per-repo rollout | ✅ confirmed |
| Remediation | In scope v1, write path separated from read-only reviewer, SHA-bound patches | ✅ confirmed |
| Operating model | Per-repo now; central platform deferred (§12) | ✅ confirmed |
| Config-weakening risk | Mitigated per-repo via branch protection/CODEOWNERS on `.spa.yml` and the pinned image tag, *not* a central enforced floor | ⚠️ accepted residual risk — see §12 for the stronger fix |
| LLM provider | Claude (Anthropic API), model adapter kept swappable | ⚠️ confirm model tier/cost tolerance before Phase 3 of `IMPLEMENTATION_PLAN.md` |
| Engine language | Python | ✅ confirmed by existing project scaffold |
| Packaging | Single container image, GitHub Action + GitLab CI template as thin wrappers | ✅ confirmed |
| Hosting for any future central service | Not yet decided — no standardized internal-service hosting pattern identified; revisit if/when §12 is pursued | ⚠️ open |

## 10. Open Questions

- Which LLM provider(s) are approved, and under what data-handling terms, for sending this org's source code? (Go/no-go before Phase 3 — see `IMPLEMENTATION_PLAN.md`.)
- Self-hosted or SaaS SonarQube — is its API reachable from every CI runner that will run this agent?
- Who is the designated security approver for exception requests, per repo, in the absence of a central approval service?
- What's the monthly cost ceiling, per repo and overall, for LLM spend?
- Should fork PRs be reviewed at all, and if so, through what trusted trigger that doesn't expose the LLM API key?
- Which repos join the pilot first, one on each platform, and who signs off on each repo's shadow → advisory → blocking promotion?

## 11. Rollout

Per repo, independently:
1. **Shadow** — agent runs, posts nothing, writes findings + would-be policy decision to a run artifact only. Precision is measured before anyone sees a comment.
2. **Advisory** — findings become visible PR/MR comments; policy decision is reported but does not fail the job.
3. **Blocking** — policy decision fails the job and becomes a required status check, gated on that repo's measured precision/false-positive rate clearing the bar in Phase 1–2.

A repo does not advance a phase without its precision/recall numbers from the offline eval harness (and, ideally, its own shadow-mode data) clearing the thresholds in §8.

## 12. Future Evolution — Central Platform (deferred, not v1)

As more production repos adopt this, per-repo config drift becomes the main risk: a PR could, in principle, loosen its own repo's `.spa.yml` or pin an older, laxer image tag, since there's no central floor today (see §9 residual risk). The stronger fix, deferred for now:

- A small central service owns the *effective* policy and skill-library version per repo — repos can tighten but never loosen below an org floor the service enforces.
- It aggregates findings and audit history across all repos (one dashboard instead of N run artifacts).
- It hosts the Remediation Approval API, so exception approvals and accept-triggered remediation go through one controlled surface instead of per-repo ad hoc mechanisms.
- Per-repo runners stay thin — they fetch the signed effective policy/skill bundle at job start and otherwise behave exactly as described in this PRD.

This is explicitly not being built now — flagged here so the per-repo design in `DESIGN.md` doesn't foreclose it, and so the residual config-drift risk accepted in §9 is a documented tradeoff, not an oversight.

## 13. Risks

- **Config-weakening without a central floor** — see §9/§12. Mitigated short-term by branch protection on `.spa.yml` and the pinned image reference; accepted as a residual risk until/unless §12 is pursued.
- **False-positive fatigue despite triage** — mitigated by the eval-gated release process and staged rollout; a repo that never clears shadow mode simply never reaches blocking.
- **Bad auto-remediation** — a plausible-but-wrong accepted fix gets committed. Mitigated by SHA-binding (FR13), requiring evidence on blocking findings before they're even surfaced as acceptable (FR6), and keeping the remediation path's blast radius to PR branches only, never a protected branch directly.
- **LLM cost at scale** — per-run caps, model tiering, and monthly budget alerts per repo.
- **Secrets exposure via LLM prompts** — any secret Trivy finds must be redacted before ever appearing in an LLM prompt or a posted comment.
- **Provider outage / data-policy rejection** — fail-open during shadow/advisory, swappable `LLMClient`, and the data-handling go/no-go in §10 is settled before any real repo sends code to a provider.
