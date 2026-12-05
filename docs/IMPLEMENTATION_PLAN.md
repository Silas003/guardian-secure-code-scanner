# Implementation Plan — Security Pipeline Agent (AI Security Gate)

**Companion to:** `PRD.md`, `DESIGN.md`
**Last updated:** 2026-12-03 — revised per `PRD.md` §0
**Effort estimates assume:** one engineer, full-time; relative sizes (S/M/L), not calendar commitments.

## Module Layout (target end-state)

```
security-pipeline-agent/
├── docs/
│   ├── PRD.md
│   ├── DESIGN.md
│   └── IMPLEMENTATION_PLAN.md
├── skills/
│   ├── authentication/SKILL.md
│   ├── authorization/SKILL.md
│   ├── injection/SKILL.md
│   ├── secrets/SKILL.md
│   ├── data-exposure/SKILL.md
│   ├── business-logic/SKILL.md
│   ├── cryptography/SKILL.md
│   ├── infrastructure/SKILL.md
│   ├── dependency-security/SKILL.md
│   ├── ssrf/SKILL.md
│   ├── xss/SKILL.md
│   └── web-security-config/SKILL.md
├── src/
│   └── spa/
│       ├── __init__.py
│       ├── cli.py                     # spa-agent review | remediate --platform ...
│       ├── config.py                   # .spa.yml loading + pydantic schema
│       ├── orchestrator.py
│       ├── finding.py                  # Finding schema + fingerprinting
│       ├── baseline.py
│       ├── adapters/
│       │   ├── base.py                 # PlatformAdapter / RemediationAdapter Protocols
│       │   ├── github.py
│       │   └── gitlab.py
│       ├── sources/
│       │   ├── base.py                 # FindingSource Protocol
│       │   ├── sonarqube_source.py
│       │   ├── trivy_source.py
│       │   └── llm_skill_reviewer.py
│       ├── normalize/
│       │   ├── sonarqube.py
│       │   └── trivy.py
│       ├── skills/
│       │   ├── registry.py             # loads skills/, selects by changed files
│       │   └── loader.py
│       ├── triage/
│       │   ├── client.py               # Anthropic SDK wrapper (LLMClient)
│       │   ├── prompts.py
│       │   ├── evidence.py             # require_evidence: regression-test gen + second-pass refute
│       │   └── batcher.py
│       ├── policy/
│       │   ├── engine.py               # deterministic PolicyDecision
│       │   └── exceptions.py           # exception list handling
│       ├── remediation/
│       │   ├── sha_binding.py
│       │   ├── patch_apply.py
│       │   └── adapters.py             # write-scoped SCM calls, separate from adapters/
│       └── report/
│           ├── sarif.py
│           ├── comments.py
│           └── audit.py                # per-run audit artifact
├── tests/
│   ├── fixtures/
│   │   └── vulnerable-repo/            # small sample repo: planted authz/injection/secret/CVE cases
│   ├── eval/
│   │   └── historical-prs/             # 30-50 past PRs with known outcomes, for the offline eval harness
│   ├── unit/
│   └── integration/
├── action.yml
├── templates/
│   └── spa.yml
├── Dockerfile
├── pyproject.toml
└── .spa.yml
```

## Phase 0 — Bootstrap (S, ~2–3 days)

- `pyproject.toml`, package skeleton, linting/formatting, pre-commit, CI for this repo's own pipeline.
- `Finding` schema (`finding.py`, pydantic) and the `FindingSource` / `PlatformAdapter` / `RemediationAdapter` Protocols — the contracts everything else builds against.
- Scaffold the Skill Registry format and write the first 2 skills as references (`authorization`, `secrets`) so later phases have a concrete format to build the loader against.
- Build `tests/fixtures/vulnerable-repo/`: small multi-language sample repo with planted cases — a broken-object-level-authorization endpoint, a SQL injection, a hardcoded secret, a vulnerable dependency pin — with a checked-in "expected findings" list.
- **Exit criteria:** `pip install -e .` works; `Finding` schema has unit tests; fixture repo + expected findings exist; Skill Registry loader can load and print the two reference skills.

## Phase 1 — Diff-Mode MVP Consuming Existing Sonar/Trivy (M, ~1 week)

- Implement `SonarQubeAdapter`/`TrivyAdapter` as **consumers** of existing results (web API call / artifact read) — not scanner runners. Use recorded fixture responses for both in tests, since this phase shouldn't depend on a live SonarQube instance.
- Implement `Orchestrator` for diff mode: load config → pull Sonar/Trivy findings for changed files → normalize → Policy Engine (severity floor only, no triage/evidence yet) → SARIF writer.
- Implement a minimal **local/CLI platform adapter** (reads a local git diff, prints findings to stdout) so this phase is fully testable without live GitHub/GitLab integration.
- **Exit criteria:** running `spa-agent review --platform local` against the fixture repo's branch with recorded Sonar/Trivy fixture output correctly reports and gates per `.spa.yml`; a clean branch exits per the configured `mode` (shadow/advisory/blocking).

## Phase 2 — Full-Scan Mode + Baseline + SARIF (S, ~4–5 days)

- Extend `Orchestrator` to support `full` run mode.
- Implement `Baseline` (fingerprinting + `.spa-baseline.json` read/write), wired into full-scan mode only.
- Flesh out SARIF writer to multiplex `sonarqube` / `trivy` / `llm_skill_review` as distinct "runs."
- **Exit criteria:** full-scan mode against the fixture repo reports all planted cases once; a second consecutive full-scan run reports zero *new* findings (baseline working); SARIF output validates against the SARIF 2.1.0 schema.

## Phase 3 — Skill-Based LLM Review + Triage + Evidence (L, ~2–2.5 weeks)

This is the core new capability and the largest phase — budget accordingly.

- Build out 5 initial skills in full (`authorization`, `injection`, `secrets`, `business-logic`, `authentication`); leave `cryptography`/`infrastructure`/`dependency-security` as backlog stubs.
- Implement `llm_skill_reviewer.py`: selects applicable skills by changed-file paths/languages, runs one review pass per skill with diff + repo-context read access, returns structured findings via the `Finding` schema.
- Implement Triage (`triage/client.py`, `prompts.py`, `batcher.py`): per-file batching, token budget enforcement, `max_findings` cap with explicit skip-count logging (no silent caps).
- Implement `evidence.py`: when `require_evidence: true`, either generate a reproducible regression test demonstrating the issue, or run a second independent LLM pass explicitly tasked with refuting the finding; downgrade to non-blocking (not dropped) on failure to produce evidence.
- Redaction: confirm any Trivy-detected secret is masked before it ever enters an LLM prompt — this needs its own explicit test, it's a correctness-critical security property, not a nice-to-have.
- **Exit criteria:** the fixture repo's planted authz/business-logic case (which Sonar/Trivy can't catch) is found by the skill reviewer; a known false-positive case (e.g. a mock credential in a test file) is correctly suppressed by Triage; a blocking-eligible finding without evidence is correctly downgraded to non-blocking when `require_evidence: true`; redaction test confirms no raw secret value appears in any logged LLM request.
- **Go/no-go checkpoint:** confirm LLM provider + data-handling terms (`PRD.md` §10) before this phase touches any real/private repo.

## Phase 4 — Policy Engine + Finding Lifecycle (M, ~1 week)

- Implement `policy/engine.py`: pure function over triaged findings + `.spa.yml` (severity floor, `require_evidence`, exceptions, rollout `mode`) → `PolicyDecision`.
- Implement `policy/exceptions.py`: exception list schema (fingerprint, approver, justification, expiry).
- Wire the finding-lifecycle developer actions (Accept/Reject/Ignore/Request-exception) into the Comment reporter as PR/MR reactions or slash-commands, recorded against the finding's fingerprint.
- **Exit criteria:** identical findings + identical `.spa.yml` always produce an identical `PolicyDecision` (pure-function property test); a repo in `mode: shadow` never fails the job regardless of findings; a repo in `mode: blocking` fails correctly on an unresolved critical finding; an approved, unexpired exception suppresses blocking for that fingerprint only.

## Phase 5 — CI Integrations: Review Job (M, ~1 week)

- Implement `GitHubAdapter`/`GitLabAdapter` (review side only — read-only): diff retrieval, inline comments, SARIF upload, audit artifact.
- Write `action.yml` and `templates/spa.yml` for the review job; build and publish the Dockerfile.
- **Exit criteria:** running the review job as an actual GitHub Action on a test PR in a scratch repo (with recorded/mock Sonar+Trivy jobs ahead of it) produces real inline comments and a Security tab entry; same test on a scratch GitLab project produces MR discussion comments and a populated Vulnerability Report. Verify manually against live GitHub/GitLab — this isn't done until it's been exercised for real, not just unit-tested.

## Phase 6 — Remediation (Write Path) (L, ~1.5–2 weeks)

This is the highest-risk phase — it's the only part of the system with repo-write credentials — and should get its own hardening pass, not be folded into Phase 5.

- Implement `remediation/sha_binding.py`, `patch_apply.py`, and the write-scoped `RemediationAdapter` implementations for GitHub/GitLab.
- Wire the Accept action (from Phase 4's comment affordances) to trigger the separate, write-scoped CI job (per `DESIGN.md` §7 — distinct token, distinct workflow definition).
- Implement stale-SHA detection and regeneration-on-mismatch.
- Implement the commit trailer (finding fingerprint, skill/model version, accepting user) as the audit record for the remediation action.
- **Exit criteria:** accepting a fix on an unchanged branch correctly commits and re-triggers CI; accepting a fix after pushing an unrelated new commit to the same branch is correctly rejected and triggers regeneration instead of applying a stale patch; the review job's token is confirmed (via a negative test) to be unable to perform the remediation job's write action, and vice versa — the credential split from `DESIGN.md` §8 must be verified, not assumed.

## Phase 7 — Offline Eval Harness + Staged Rollout (M, ~1–1.5 weeks)

- Build `tests/eval/historical-prs/`: 30–50 past PRs/MRs with known outcomes (real bugs found later, accepted review comments, Sonar/Trivy findings, and a handful of deliberately-injected-instruction cases for injection-resistance testing).
- Compute precision/recall/noise/cost/latency/injection-resistance per `PRD.md` §8 on every change to prompts, skills, policy defaults, or model config; block a release if precision or injection resistance regresses versus the last release.
- Implement the `shadow | advisory | blocking` rollout modes end-to-end (shadow: findings + would-be decision to audit artifact only, nothing posted; advisory: posted but job never fails; blocking: posted and gates).
- **Exit criteria:** eval harness runs in this repo's own CI on every relevant change and produces a pass/fail release gate; a pilot repo can be moved from shadow → advisory → blocking purely via `.spa.yml` config, with no code changes.

## Phase 8 — Hardening, Docs, Pilot Rollout (M, ~1 week)

- Fail-open/fail-closed behavior per repo mode (shadow/advisory fail-open with a warning; blocking fails closed on internal error) — explicit failure-injection tests for scanner/API/timeout errors.
- Cost/latency guardrails verified under load (caps actually enforced, skip-counts actually logged).
- User-facing README: install instructions for both platforms, `.spa.yml` reference, skill-authoring guide.
- Pick 2–3 pilot repos (one per platform minimum), run them through the rollout in `PRD.md` §11, and capture precision/false-positive data before recommending wider adoption.
- **Exit criteria:** a pilot repo owner can install this from the README alone, with no help from the implementing engineer; at least one repo has real shadow-mode data justifying (or not) a move to advisory.

## Phase 9 (Optional, Deferred) — Central Platform

Not scheduled. Tracked here only so it isn't lost: per `DESIGN.md` §12, this would add a small central service (policy/skill distribution with an enforced per-repo floor, cross-repo findings aggregation, a Remediation Approval API) sitting in front of otherwise-unchanged per-repo runners. Revisit if/when config drift across production repos (the residual risk accepted in `PRD.md` §9) becomes a real operational problem rather than a theoretical one.

## Testing Strategy (applies across all phases)

- **Unit tests** per `FindingSource` and normalizer, using recorded/fixture tool output — don't require a live SonarQube instance for every test run.
- **Golden-file tests** for the Normalizer: fixed raw input → exact expected `Finding` list.
- **Integration tests** against `tests/fixtures/vulnerable-repo/`.
- **Triage/skill-review tests** mock the Anthropic API by default (deterministic, fast, free); a small, explicitly-marked slow suite hits the real API on a schedule, not every commit, to control cost.
- **Policy Engine tests** are pure-function property tests — no mocking needed, which is exactly the point of keeping it deterministic (`DESIGN.md` §2.7).
- **Remediation tests** must include the negative credential-scope test described in Phase 6 — this is the single property the whole write-path security model depends on.
- **Platform adapter tests** are necessarily semi-manual (Phase 5/6 exit criteria) since they depend on live GitHub/GitLab API behavior — budget real calendar time, not just engineering time.

## Open Decisions Carried Forward

Do not start Phase 3 until these are resolved:
1. Claude model tier for skill review/triage (cost vs. accuracy) — confirm before Phase 3.
2. Anthropic API data-handling sign-off for sending source code — required before Phase 3 touches any real repo.
3. SonarQube reachability (self-hosted vs SaaS) from every CI runner that will run this agent — confirm before Phase 1 against a real (not fixture) Sonar instance.
4. Designated security approver(s) for exception requests, per pilot repo — needed before Phase 4's exception handling is exercised for real.
5. Fork PR handling policy — needed before Phase 5 enables this on any repo that accepts external contributions.
