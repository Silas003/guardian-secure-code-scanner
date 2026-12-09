# Stakeholder README Documentation Design

## Intent

Make `README.md` professional, stakeholder-facing documentation while preserving its current
technical quickstart, configuration reference, lifecycle details, artifacts, development notes,
and honest verification status.

## Goals

- Explain the problem, intended outcomes, scope, value, delivery model, architecture, security
  boundaries, governance, rollout, operations, ownership, success measures, and known limitations
  for non-implementer readers.
- Keep implemented behavior distinct from verification that remains pending.
- Keep every claim grounded in `docs/PRD.md`, `docs/DESIGN.md`, `docs/DISTRIBUTION.md`,
  `action.yml`, `templates/`, source code, or current README; do not invent certifications,
  compliance coverage, SLAs, production readiness, or cost/ROI figures.
- Preserve existing sections and examples rather than replacing the technical README.

## Non-goals

- No product-code changes.
- No changes to printed report contracts or PR/MR summary rendering.
- No claims about unimplemented features.
- No new external document as the destination.

## Constraints

- Documentation-only change.
- Correct the existing `Supressed` typo.
- Preserve the current contents list with additions, no restructuring of existing Quickstart,
  Configuration, Finding lifecycle, Artifacts, Development, or verification sections.
- Verify repository checks remain green; run `ruff`, `black`, `pytest`.

## Approaches considered

1. **Stakeholder preface + preserve technical README** *(selected).* Add a professional preface
   before Quickstart and retain all current material. Best fit for stakeholders plus implementers
   without losing operational detail.
2. **Full stakeholder-first rewrite.** Reorder and shorten the technical material. Broader change;
   risks burying CI/CD instructions.
3. **Separate `docs/STAKEHOLDERS.md`.** Better audience separation, but not requested, risks drift,
   and content was requested in the README.

## Stakeholder preface content

Cover, in compact tables/prose suitable for industry documentation:

- document control / at-a-glance metadata only when accurate (project name, repo location if known,
  version from `spa/__init__.py`, status from existing verification notes, current name);
- intended audience and reading guide;
- problem statement and what remains uncovered;
- outcomes / value;
- in-scope / out-of-scope;
- deployment and operating model;
- architecture and data flow;
- security, privacy, credential, remediation, policy, and audit boundaries;
- LLM provider / data exposure constraints stated in repo docs, with caveats where docs leave them
  unresolved;
- roles and responsibilities;
- rollout stages and go/no-go criteria grounded in existing rollout-mode docs and verification
  status;
- metrics for evaluation, distinguishing artifact fields from measures not shipped;
- known limitations and verification status;
- FAQ pointers to existing detailed sections.

## What's left to the builder

Choose concise wording, tables, and section headings; source exact values from repo docs; do not add
new policy decisions. Insert before Quickstart, update README contents list, fix `Supressed`.
Save verification output before reporting completion.
