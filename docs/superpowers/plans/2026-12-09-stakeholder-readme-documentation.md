# Stakeholder README Documentation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a professional stakeholder preface to `README.md` while preserving every existing technical section.

**Architecture:** Insert a single `Stakeholder overview` section before `Quickstart`, update the README contents list, and correct one typo. No code or report-rendering changes.

**Tech Stack:** Markdown; repository checks `ruff check .`, `black --check .`, `pytest -q`.

**Spec:** `docs/superpowers/specs/2026-12-09-stakeholder-readme-documentation-design.md`

## Global Constraints

- Documentation-only; no product-code changes.
- Ground claims in existing repo docs, `action.yml`, templates, source, or current verification status; do not invent certifications, SLAs, ROI, production readiness, numeric quality thresholds, or unimplemented features.
- Keep existing Quickstart, Configuration, Finding lifecycle, Artifacts, Development, troubleshooting, verification, and rendered-output contracts unchanged.
- Distinguish implemented capability from known limitations and verification still pending.
- Correct `Supressed` to `Suppressed`.

## Review Focus

- Unsupported claims stronger than current verification, especially production readiness, LLM data handling, security/compliance guarantees, cost/ROI, and audit completeness.
- Preservation of existing technical sections and examples.
- Accuracy of shadow/advisory/blocking semantics, fail-open/fail-closed, read-only review vs write-scoped remediation, and remediation re-scan requirements.
- Balanced Markdown fences and valid local links in the inserted content.
- Stakeholder audience coverage without duplicating every detailed technical table.

---

### Task 1: Add stakeholder-facing README preface

**Files:**
- Modify: `README.md`
- Create reference spec: `docs/superpowers/specs/2026-12-09-stakeholder-readme-documentation-design.md` (already created)
- Create plan: `docs/superpowers/plans/2026-12-09-stakeholder-readme-documentation.md` (this file)

**Interfaces:**
- Consumes: current README; `docs/PRD.md`; `docs/DESIGN.md`; `docs/DISTRIBUTION.md`; `action.yml`; `templates/github-workflow.yml`; `templates/spa.yml`; `src/spa/finding.py`; `src/spa/cli.py`; `src/spa/report/terminal.py`.
- Produces: expanded README only; no runtime interfaces.

- [ ] **Step 1: Verify source claims**

Check current README sections; confirm project name/version; rollout defaults; policy fields; credential names/inputs; LLM provider inference; artifact names; outputs; known verification status; security/remediation boundaries. Record contradictions rather than copying aspirational `docs/PRD.md` claims over implemented README claims.

- [ ] **Step 2: Insert `Stakeholder overview` before `Quickstart`**

Cover concise versions of:

1. **Document scope & audience** — readers (executive/AppSec/platform/PR author/reviewer/operator), project purpose, version `0.1.0`, current status.
2. **Executive summary** — problem, value, findings sources, deterministic policy, supported GitHub/GitLab/local operation.
3. **Outcomes** — earlier detection, context/triage, lower noise, enforcement in `blocking`, safe human-approved remediation, auditability.
4. **Scope and non-goals** — security-only review; not replace SonarQube/Trivy; no unauthenticated autonomy; no central multi-repo v1; no Jenkins/Azure DevOps; no stronger verified claims.
5. **Architecture & data flow** — checkout → optional scanner artifacts + LLM review → normalization/triage/evidence → `.spa.yml` policy → comments/SARIF/summary/audit → separate human-approved remediation → new commit re-scan.
6. **Security boundaries** — read-only review; separate write remediation; human acceptance; SHA binding; `GITHUB_REMEDIATION_TOKEN`; protected policy; pinned image; secrets; fork PRs; fail-open/fail-closed; LLM provider selection + repo content exposure; prompt injection handling.
7. **Governance & responsibilities** — AppSec policy/exception owners; platform/CI team; developers/reviewers; security approvers; repo admins.
8. **Rollout** — `shadow` → `advisory` → `blocking`; measured precision/false-positive rate; eval harness; operational readiness; `require_evidence`, severity thresholds, exceptions, protected `.spa.yml`, required status check.
9. **Measurement** — `passed`, `findings-count`, `blocking-count`, artifacts; eval precision/recall/noise/cost/latency/injection-resistance; token caps `--timeout-seconds`, `--max-total-tokens`; current optional release gate checks only documented regressions; no org dashboard/ROI claims.
10. **Operations & audit** — `.spa-lifecycle.json`, `.spa-pending-exceptions.json`, `.spa-exceptions.json`, `spa-audit.json`, SARIF, baseline, suppression/false-positive handling; retention/access must be set in CI; lifecycle commands.
11. **Known limitations / verification status** — reproduce current honest status accurately; GitLab `/spa accept`, job summary, SARIF Advanced Security, fork refusal, private repo, remediation verification, image release, eval corpus, root container, known trade-offs; note verified vs not verified.
12. **Reader's next step** — route stakeholders to relevant existing sections; Quickstart for implementation.

- [ ] **Step 3: Update README contents list**

Add `Stakeholder overview`; retain all existing entries; point nested contents only at existing/new headings that exist; keep Quickstart first after stakeholder material.

- [ ] **Step 4: Correct `Supressed` typo**

Replace `Supressed findings stay in the audit trail but never block.` with `Suppressed findings stay in the audit trail but never block.`

- [ ] **Step 5: Validate documentation**

Run: `ruff check . && black --check . && pytest -q`
Expected: all checks passed; test suite green; no formatting changes needed.

Also run a read-only structural check for balanced fenced code blocks and valid local Markdown links. Re-scan inserted claims against source. Confirm `git diff` contains only `README.md` plus this documentation-only plan/spec created for the task; no unrelated files changed.

- [ ] **Step 6: Commit**

Only if the human requests it. Commit `README.md` and any approved docs process files with message `docs: add stakeholder-facing README overview`. Do not commit unrelated untracked files.
