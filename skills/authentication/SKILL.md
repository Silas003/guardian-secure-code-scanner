---
name: authentication
applies_to:
  - "**/auth/**"
  - "**/authentication/**"
  - "**/login/**"
  - "**/session/**"
  - "**/middleware/**"
  - "**/*auth*.py"
  - "**/*login*.py"
---

# Authentication

## What to inspect

Login and authentication flows, password handling, session/token issuance and
validation, multi-factor auth logic, and password-reset/account-recovery
flows.

## What constitutes a vulnerability

- Secrets (passwords, tokens) compared with a non-constant-time comparison
  (CWE-208, timing attack), or stored/compared in plaintext (CWE-256/CWE-522).
- A flow that should require authentication where the check is missing or can
  be bypassed (CWE-306, e.g. reachable via an alternate route, or
  short-circuited by a malformed input).
- Session tokens that never expire or aren't invalidated on logout or
  password change (CWE-613), or are predictable (CWE-330, sequential IDs,
  weak randomness source).
- Password-reset/account-recovery flows that reveal whether an account exists
  (CWE-203, user enumeration), or that accept a new password without properly
  validating the reset token first (CWE-640).
- No rate limiting/lockout on authentication endpoints, enabling brute force
  (CWE-307).
- JWTs or similar tokens accepted without verifying the signature, accepting
  `alg: none`, or without checking expiry (CWE-347).

## Evidence required

Quote the authentication check (or show its absence) on the specific
flow/endpoint, and describe the exact request or sequence that would bypass
it or exploit the weakness.

## Acceptable remediation patterns

- Constant-time comparison for secrets (e.g. `hmac.compare_digest`).
- Hashed credential storage via a dedicated password-hashing function.
- Tokens that expire, are invalidated on logout/password change, and are
  generated from a cryptographically secure source.
- Centralized authentication middleware/decorator reused across endpoints
  rather than inlined per-route checks.
- Session/auth-state caching (where used) keyed to a bounded, short TTL that
  is explicitly invalidated on logout, password change, and role change —
  never an unbounded or indefinite cache of an auth decision.

## Examples

Vulnerable (TypeScript/Next.js — indefinitely cached session):
```ts
export async function getSession() {
  "use cache: private";
  cacheLife({ stale: Infinity }); // a revoked/expired session can still be served
  return auth();
}
```
Fixed:
```ts
export async function getSession() {
  "use cache: private";
  cacheLife({ stale: 30 }); // short TTL; re-validates against current auth state
  return auth();
}
```

Vulnerable (no rate limiting on credential login):
```python
def login_action(email, password):
    user = authenticate(email, password)  # unlimited guesses, no lockout
    return redirect("/dashboard") if user else redirect("/login?error=1")
```
Fixed:
```python
def login_action(email, password):
    if rate_limiter.too_many_attempts(email):
        return redirect("/login?error=rate_limited")
    user = authenticate(email, password)
    rate_limiter.record_attempt(email, success=user is not None)
    return redirect("/dashboard") if user else redirect("/login?error=1")
```

## False-positive conditions

- The route is intentionally public (e.g. the login page itself, a health
  check).
- Authentication is already enforced upstream by centralized
  middleware/decorators — trace the full call path **within the content you
  were given**; don't assume an unseen upstream check exists just because the
  framework commonly has one.
- The code is test/mock authentication explicitly scoped to a test
  environment.
- For rate-limiting findings specifically: if the content shows this app sits
  behind infrastructure you can't see (e.g. a comment or config referencing an
  API gateway, WAF, or reverse proxy that would plausibly rate-limit), note
  that uncertainty in the rationale rather than omitting the finding — the
  finding is still worth surfacing for a human to confirm either way.
