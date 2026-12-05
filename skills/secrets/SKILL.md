---
name: secrets
applies_to:
  - "**/*.py"
  - "**/*.js"
  - "**/*.ts"
  - "**/*.yml"
  - "**/*.yaml"
  - "**/*.env*"
  - "**/config/**"
  - "**/settings/**"
---

# Secrets

## What to inspect

Any string literal assigned to a variable, config key, or constant whose name
suggests a credential (key, token, secret, password, auth, connection string),
and any string literal matching a known provider key format (e.g. `sk_live_`,
`AKIA`, a JWT-shaped three-part base64 string).

Note: Trivy already runs a dedicated secrets scan over the full repo (PRD.md FR2);
this skill's role is to add in-context judgment on top of Trivy's hits — e.g. is
this really production, or an obvious test fixture — not to be the primary detector.

## What constitutes a vulnerability

- A live-looking credential committed directly in source (CWE-798, Use of
  Hard-coded Credentials), not loaded from an environment variable, secret
  manager, or injected config.
- A credential that is clearly intended to be real (matches a live-key format,
  sits in non-test code, is not surrounded by obvious placeholder context).

## Evidence required

Quote the literal (redact the actual secret value in any finding/comment — never
reproduce it verbatim), its file/line, and why it reads as live rather than a
placeholder (format match, surrounding code treats it as functional, absence of
"test"/"example"/"dummy" markers).

## Acceptable remediation patterns

- Move the value to an environment variable or the org's secret manager, and load
  it at runtime; leave only a reference/name in source.
- If the value was ever committed to a real credential, remediation must also
  note it needs rotation — suggested fixes should say so explicitly, since removing
  it from source alone does not invalidate an already-exposed credential.

## Examples

Vulnerable:
```python
STRIPE_API_KEY = "sk_live_51Hc8xyz0000000000000000000000000000000000"
```
Fixed:
```python
STRIPE_API_KEY = os.environ["STRIPE_API_KEY"]
```

Not a finding (test-mode key, explicit placeholder marker):
```python
STRIPE_API_KEY = "sk_test_51Hc8xyz0000000000000000000000000000000000"  # test mode
```

## False-positive conditions

- Value sits in a test fixture, matches a provider's documented test-mode key
  format (e.g. Stripe's `sk_test_` prefix), or is clearly a placeholder
  (`"changeme"`, `"your-api-key-here"`).
- Value is already sourced from an environment variable or secret manager at this
  exact line (e.g. `os.environ["API_KEY"]`) — not a hardcoded literal.
- Do not conclude a secret is absent, or that secret handling is correct, for any
  file you were not shown the content of — "this file wasn't in my context" is
  never evidence that it lacks (or contains) a hardcoded secret.
