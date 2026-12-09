# Distribution & Adoption Strategy

**Status:** Exploration, partially implemented. Informed by a real end-to-end
validation against an external consumer repo (`tees-hair-website`) on
2026-12-07 — not a thought experiment; every claim below about what broke or
what worked was observed in a live GitHub Actions run.
**Companion to:** `DESIGN.md` §7 (CI Integration Shape), §9 (Tech Stack).

## 1. What the validation revealed

The end-to-end test proved the architecture itself works: GitLab CI builds a
multi-arch image, scans and signs it, publishes it to AWS ECR; a real external
repo pulls it, runs a review, finds real vulnerabilities across every
severity, and a human's "apply fix" reply produces a real, clean commit that
clears the gate.

It also proved the *consumption model* is far too heavy for real adoption.
What a consumer had to set up to use this tool bears no resemblance to how
tools like Trivy, CodeQL, or Semgrep actually get adopted — those are a
one-line `uses:` away from working, with no registry credentials of any kind.
Ours required:

- An AWS account with IAM permissions, because the image lived in a private
  ECR repository.
- Manual `docker pull`/`docker run` plumbing in the consumer's own workflow,
  because a private registry can't be referenced through `action.yml`'s
  `uses:` shorthand (secrets can't be interpolated into a container-action
  image reference).
- A hand-written `actions/github-script` step to locate and download a CI
  artifact from a *different, earlier, independently-triggered* workflow run
  — which broke in five distinct ways before it worked:
  1. `actions/upload-artifact@v4` silently excludes dotfiles by default,
     dropping `.spa-patches.json` even on an exact path match.
  2. The community action used to fetch it (`dawidd6/action-download-artifact`)
     defaults its `workflow_conclusion` filter to `success` and ignores an
     explicit override — but the review run legitimately *fails* in blocking
     mode on real findings while still uploading the artifact.
  3. Looking the run up by head SHA without filtering by event type found
     the *remediate* job's own run (same workflow file, same SHA) instead of
     the review run that actually had the artifact.
  4. `GITHUB_SHA` was never forwarded into the remediate container, so the
     SHA-staleness check always compared against an empty string.
  5. The image had no git identity configured, so `git commit` refused to
     run at all; and the eventual fix commit's `git add -A` swept up the
     job's own downloaded artifact files into the diff.

None of this is a one-off mistake — it's the predictable cost of making a
CI-artifact-based cross-run lookup consumer-visible at all. §5 covers how
this was actually fixed (not just patched around).

## 2. Distribution options considered

### 2.1 Public container registry + `action.yml` ("Trivy-style")

Publish the image somewhere a `docker pull` needs zero credentials —
**Amazon ECR Public** (`public.ecr.aws`, same AWS account already in use for
the private ECR pipeline, nearly identical IAM/CLI surface) or **ghcr.io**
(GitHub Container Registry, free for public packages). Either way,
`action.yml`'s `image:` points at a real public tag and the consumer's entire
workflow step becomes:

```yaml
- uses: Silas003/security-pipeline-agent@v1
  with:
    llm-api-key: ${{ secrets.LLM_API_KEY }}
```

No AWS credentials, no registry login, no manual `docker run`. This fixes the
*review*-side friction specifically. It does not, by itself, touch the
artifact-passing problem on the remediate side (§5 fixes that separately).

### 2.2 Pip-installable CLI

**Status: under discussion, not yet decided or implemented — revisit in a
follow-up conversation.**

`pyproject.toml` already has a `hatchling` build backend and a proper
`spa-agent` console-script entry point; `DESIGN.md` §9 already named this as
an intended packaging target ("also published as an installable Python
package for local/pre-commit use"), it was just never built. The pitch:
`pip install security-pipeline-agent && spa-agent review` works in *any* CI
system, not just GitHub, with no Docker and no registry at all. Tradeoffs
(dependency isolation, needing Python on the runner, losing the bundled-git
guarantee — though every CI runner already ships git) were discussed but not
resolved. Revisit before building.

### 2.3 Reusable GitHub Actions workflow

Different from a composite/Docker *action* (one `uses:` = one step). A
**reusable workflow** (`on: workflow_call`) lets a consumer call an entire
*workflow file* — multiple jobs, triggers, permissions, all of it — that
lives in and is maintained from a single repo, instead of being copy-pasted
into every consumer's own `.github/workflows/`. The consumer's file shrinks
to:

```yaml
name: AI Security Gate
on:
  pull_request:
  issue_comment: { types: [created] }
  pull_request_review_comment: { types: [created] }
permissions:
  contents: write
  pull-requests: write
  security-events: write
jobs:
  security:
    uses: Silas003/security-pipeline-agent/.github/workflows/spa.yml@v1
    secrets: inherit
```

That's the whole file — versus the ~120-line hand-rolled workflow
`tees-hair-website` ended up with. The two-job credential split (review
read-only, remediate write-scoped) doesn't change; it just lives in one
place instead of N copies. Every bug fix reaches every consumer on their next
run instead of requiring them to re-paste anything.

Two things this does **not** eliminate: the consumer still has to create the
actual secret values themselves (`secrets: inherit` forwards them, it doesn't
create them), and the calling file still needs its own top-level
`permissions:` block — GitHub requires the caller to explicitly grant at
least as much access as the called jobs use.

**This is the recommended next step** — it's a repackaging of existing YAML,
not a rewrite of any review/remediation logic, and it has the best
ease-gained-per-effort-spent ratio of everything considered here.

### 2.4 GitHub App

The actual ceiling for "easiest possible": install from the Marketplace, no
workflow file at all, no secrets pasted into the consumer's repo — review and
remediation run on infrastructure *we* operate, triggered by GitHub webhooks
directly. The cost is categorical, not incremental: this converts the project
from a tool people adopt into a service we operate indefinitely (uptime,
billing, holding every customer's write-scoped credentials on our side). A
product/business decision, not an engineering one — not worth building before
there's a reason to run a hosted service at all.

## 3. GitHub's repo-visibility constraints

These apply identically whether distributing via a composite action, a
Docker action, or a reusable workflow — the access-control rule lives at the
repo level, not per-feature:

- **Public hosting repo** → callable by any repository, no configuration.
- **Private hosting repo** → by default, callable only from within the same
  repo. Settings → Actions → General → "Access" can extend this to *other
  repos owned by the same user/org* — sufficient for calling it from your
  own other repos without making anything public.
- **Cross-account/cross-org private sharing is not supported at all**, with
  no workaround. Adding the other account as a collaborator doesn't help —
  the `GITHUB_TOKEN` a workflow run uses is scoped only to that run's own
  repo, it does not inherit a human's broader access elsewhere. There is also
  no way to pass a custom token to authenticate a `uses:` reference, because
  resolving *which* file to run happens before any job secrets exist.

**Conclusion:** for genuine third-party adoption (not just your own repos),
the hosting repo has to be public — regardless of which of the options in §2
is chosen. There is no private-but-selectively-shared middle ground.

## 4. Recommended sequencing

1. **Reusable workflow** (§2.3) — do this first. No new infrastructure, no
   change to review/remediation logic, largest ease-per-effort gain.
2. **Public registry switch** (§2.1, ECR Public or ghcr.io) — needed
   regardless of §2.3, since it's what removes the AWS-credentials-to-pull
   friction specifically.
3. **Pip package** (§2.2) — tabled pending a follow-up discussion.
4. **GitHub App** (§2.4) — only if/when this becomes an operated product.

## 5. Remediation-stage patch storage: what changed and why

**Problem:** `review` generates a finding's fix once; `remediate` (a
separately-triggered run, possibly minutes or days later) has to retrieve
it. The original design (`DESIGN.md` §2.9, §5) specified SHA-binding
validation but left *how the patch gets from one job to the other*
unspecified — the implementation filled that gap with a CI-artifact-based
patch store (`.spa-patches.json`, uploaded by `review`, downloaded by
`remediate`). Section 1 above lists the five distinct ways that broke in a
real run.

**What shipped instead:** the full patch record — file, target SHA, diff
text — is now base64-encoded directly into the finding's hidden comment
marker when `review` posts it:

```python
# report/comments.py
def finding_marker(finding: Finding, head_sha: str) -> str:
    payload = {"id": finding.id, "file": finding.file,
               "target_sha": head_sha, "diff_text": finding.triage.suggested_fix}
    encoded = base64.b64encode(json.dumps(payload).encode()).decode("ascii")
    return f"<!-- spa-agent:patch:{encoded} -->"
```

`remediate` decodes it straight from the triggering comment (an "apply fix"
reply already has the parent comment's body in hand; a typed
`/spa accept <id>` searches the PR's comments for the matching marker). No
CI artifact, no cross-run workflow lookup, no retention window.

**What stayed exactly the same:** the SHA-binding staleness check
(`is_patch_current`), `apply_and_commit`, and every `git apply` reliability
fix found along the way (hunk-header line-count recomputation, guaranteed
trailing newline, default git identity, scoped `git add` instead of
`git add -A`) — none of that depended on *where* the patch came from.

**What this removed from a consumer's workflow file:** the
`actions/upload-artifact` step on `review`, and the entire
`actions/github-script` lookup-and-download block plus the unzip step on
`remediate` — about 58 lines, and every bug listed in §1 along with them.

### Considered but deferred: regenerate-at-accept instead of storing at all

A further redesign was discussed and deliberately **not** built yet: instead
of persisting any patch (in a comment or otherwise), `remediate` could
re-read the file at its *current* state when "apply fix" fires and ask the
LLM for a fresh diff on the spot — one more cheap LLM call per Accept click,
structurally identical to the existing `refute`/`evidence-test` prompts.

This would eliminate the SHA-staleness check entirely (nothing to go stale —
it's always generated against current HEAD) and handle edge cases the stored-
patch model gets wrong: someone already fixed it manually in between (model
says "already resolved"), unrelated commits landed on the branch (doesn't
matter, never compared against a stored SHA), or the file moved (clean
error instead of a corrupt-patch failure). It's a real behavioral change,
not just a storage-location swap like §5's actual fix — revisit it as its
own decision, separate from the distribution questions above.

## 6. 2026-12-08 follow-up: registry pivot, a real SHA-binding bug, and finishing the one-liner

**Public registry: ECR Public, now working.** Initially blocked on two
separate IAM permissions needed just to log in
(`ecr-public:GetAuthorizationToken` plus the unrelated-namespace
`sts:GetServiceBearerToken`, the latter requiring an `sts:AWSServiceName`
condition) on top of the push/read actions themselves. Docker Hub
(`docker.io/nck03/guardian-secure-code`) was used as a stopgap public
target while that was unresolved. Once the IAM policy was corrected,
ECR Public was confirmed working end to end against a real pipeline run
(login, multi-arch build, push, pull-back all verified) — it's now the
canonical public image: `.gitlab-ci.yml`'s `publish_image` job builds and
pushes it automatically on every push to main, and `action.yml`/the
reusable workflow both point at `public.ecr.aws/d6w1f6r8/guardian/secure-code`.
Docker Hub is no longer referenced anywhere in this repo.

**§2.3 (reusable workflow) is now built**, not just recommended:
`.github/workflows/spa.yml` + `templates/github-workflow.yml`. `action.yml`
gained a `command` input (`review` | `remediate` | `lifecycle`) so one
Docker action can run any of the three, instead of being hardcoded to
`review` — the blocker that previously made a one-line `uses:` impossible
for the Accept/remediate step.

**The remediate job's checkout fully collapsed, closing a gap left in §5.**
§5 eliminated the CI-artifact patch handoff but the consumer workflow still
needed a hand-rolled `actions/github-script` step to resolve the triggering
comment's PR (head branch + sha) before an explicit, parameterized checkout
could run — `remediate` couldn't be a `uses:` one-liner the way `review`
could. `GitHubRemediationAdapter.resolve_and_checkout_pr_head()` now does
that resolution itself (same API call the github-script step made) and
checks the branch out in-container (`git fetch` + `git checkout -B ref
FETCH_HEAD` — a plain `git checkout <ref>` fails because a fetch alone
doesn't create a local branch). The consumer workflow's `remediate` job is
now: a generic `actions/checkout@v4` (still needs the write-scoped token,
for the credential it wires into `.git/config`) + one `uses:` line. No
`ref:`, no `branch:` input, no `GITHUB_SHA` override.

**That last point surfaced a real, previously-silent SHA-binding bug.**
`GITHUB_SHA` for a `pull_request` event is GitHub's synthetic
`refs/pull/N/merge` commit, not the PR branch's actual tip — and GitHub
silently ignores any attempt to override its own default env vars, so the
old workflow's `env: GITHUB_SHA: ${{ steps.pr.outputs.sha }}` override
(intended to fix exactly this for remediate) never actually took effect.
This went unnoticed because `review` *also* embedded that same wrong
merge-commit sha into the patch marker, and the old remediate path's
(non-functional) override still read back that same ambient value — both
sides were wrong in the same way, so the comparison coincidentally lined
up. `resolve_and_checkout_pr_head`'s real API lookup broke that symmetry:
every patch started looking stale the instant one side (remediate) started
comparing against the real branch head while the other (review) still
embedded the merge commit. Fixed in `GitHubAdapter` — a separate
`pr_head_sha` (read from `pull_request.head.sha` in the webhook payload)
is now what gets embedded in the marker, while `self.sha` (used for
`commit_id`/SARIF, already working) is untouched. Confirmed live:
found → applied → pushed → auto-re-reviewed → PASS, with no stale-patch
false positive.

**Remediation commits now say what they fixed.** `Patch` gained a
`message` field (the finding's own one-line description, carried through
the same comment-marker payload §5 already built), used as the commit
subject (`spa-agent: fix <message>`) instead of the previous opaque
`spa-agent: apply accepted fix for finding <id>`. The `Spa-Finding-Id`
trailer — the actual audit key `is_remediation_commit` checks — is
unchanged.

**`publish_image` and the whole pipeline trimmed to what's actually used.**
Private ECR and the in-CI Trivy scan were dropped once ECR Public (working)
covered the registry need with no AWS credentials required on the consumer
side — neither was blocking anything downstream that wasn't already
covered elsewhere. Cosign signing was attempted and dropped too: confirmed
via a real run that login and push both succeed, but every sign attempt
fails with `getting key from Fulcio: ... "error processing the identity
token"` — Sigstore's public-good Fulcio only trusts a pre-vetted OIDC
issuer list (GitHub Actions, Google, gitlab.com itself), and a self-managed
GitLab instance's own issuer was never going to be on it. No CI config
fixes that; re-add only via a key-based cosign setup (trading the
no-secret-to-leak property for one that works anywhere) or if this ever
moves to gitlab.com. Separately, `.gitlab-ci.yml`'s GitLab Auto-DevOps
template include and its SAST/Secret Detection/Dependency/Container
Scanning stubs were dropped — none of it was ever actually used, it just
sat alongside the two jobs this repo's CI actually runs
(`lint_test`, `publish_image`). The pipeline is now exactly those two jobs,
confirmed via a real run: `lint_test` gates `publish_image` (no more
`needs: []` bypassing it), and `publish_image` pushes ECR Public cleanly.

**`tees-hair-website` fully migrated to the reusable workflow and to ECR
Public.** Its entire workflow file is now the single-job caller shown in
§2.3; `action.yml`'s `image:` points at ECR Public, not Docker Hub — Docker
Hub is no longer referenced anywhere in this repo.

## 7. Open items

- [ ] Decide on the pip-installable CLI (§2.2).
- [ ] Decide whether to pursue regenerate-at-accept remediation (§5).
- [x] Build the reusable workflow (§2.3) and migrate `tees-hair-website` to
      it — done, §6.
- [x] ECR Public — working, canonical, wired into `.gitlab-ci.yml` and
      `action.yml` — done, §6.
- [ ] GitHub App: revisit only if/when operating a hosted service is on the table.
