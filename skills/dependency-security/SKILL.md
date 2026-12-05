---
name: dependency-security
applies_to:
  - "**/requirements*.txt"
  - "**/package.json"
  - "**/package-lock.json"
  - "**/Pipfile*"
  - "**/poetry.lock"
  - "**/go.mod"
  - "**/go.sum"
  - "**/Gemfile*"
  - "**/pom.xml"
  - "**/build.gradle*"
  - "**/composer.json"
---

# Dependency Security

## What to inspect

Dependency manifest and lock files introduced or modified in the change
(`requirements.txt`, `package.json`/`package-lock.json`, `Pipfile`/
`poetry.lock`, `go.mod`/`go.sum`, `Gemfile`/`Gemfile.lock`, `pom.xml`,
`build.gradle`, `composer.json`).

Note: Trivy already runs a dedicated SCA scan over the full dependency tree
(PRD.md FR2); this skill's role is to add in-context judgment on *this
specific change* — is this a newly introduced dependency, is the version
constraint deliberately loosened, does the diff swap a maintained package for
an unfamiliar one — not to be the primary CVE detector, which requires a live
vulnerability database Trivy already provides.

## What constitutes a vulnerability

- A newly added dependency pinned to a version with publicly known CVEs —
  cite the specific CVE ID if you can identify it; otherwise use CWE-1104
  (Use of Unmaintained Third-Party Components) as the general tag, and
  re-flag it here with the added context of why this specific change
  introduces it.
- A dependency version constraint loosened in a way that could silently pull
  in a vulnerable future version (CWE-1104, e.g. `==1.2.3` changed to
  `>=1.0.0`).
- A dependency replaced with a similarly-named but unfamiliar or seemingly
  unmaintained package (CWE-1357-style typosquatting risk), especially when
  the diff shows no clear reason for the swap.
- A lockfile whose *content you can see* is stale relative to the manifest
  (e.g. the manifest lists a version the lockfile doesn't resolve to). This is
  different from a lockfile simply not being in your context — see the
  false-positive condition below; this has produced a real false positive in
  practice and needs to be applied carefully.

## Evidence required

Quote the manifest diff line, name the specific package and version
involved, and state why this specific change — not the dependency tree in
general — is the issue.

Critical: only claim a lockfile is missing, stale, or out of sync if you were
shown its actual content (or were explicitly told it doesn't exist) and that
content demonstrates the problem. If a lockfile simply wasn't included in the
content you were given — e.g. because it was too large to include — that is
not evidence it's missing or wrong. Do not report a missing-lockfile finding
in that situation.

## Acceptable remediation patterns

- Pin to a specific patched version rather than a loose range.
- Verify an unfamiliar replacement package's provenance (maintainer,
  download count, repository activity) before adopting it.
- Keep lockfiles committed and in sync with manifest changes.

## Examples

Vulnerable (loosened constraint that could pull in an unvetted future version):
```diff
- "lodash": "4.17.21"
+ "lodash": "^4.17.21"
```

Not a finding — lockfile not shown, so its state is unknown, not "missing":
If `package.json` is in your content but `package-lock.json` is not (for any
reason — too large, not matched by this call, etc.), do not report "no
lockfile is committed" or "lockfile out of sync." You have no evidence either
way. This exact mistake has happened before: a real review flagged "no
lockfile committed" for a repo where `package-lock.json` was committed and
tracked in git, simply because its content was too large to include in that
call. The correct response in that situation is silence on the lockfile, not
a finding.

## False-positive conditions

- The version change is part of a deliberate, documented upgrade already
  covered by the team's own dependency-review process.
- The "unfamiliar" package is an internal/private package from the org's own
  registry.
- The lockfile (or manifest) in question was not part of the content you were
  shown — absence from your context is never evidence of absence from the
  repository.
