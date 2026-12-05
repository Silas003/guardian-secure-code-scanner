---
name: web-security-config
applies_to:
  - "**/middleware/**"
  - "**/middleware.ts"
  - "**/middleware.js"
  - "**/cors*/**"
  - "**/*.config.ts"
  - "**/*.config.js"
  - "**/next.config.*"
  - "**/server/**"
  - "**/app/api/**"
  - "**/api/**"
---

# Web Security Configuration (CORS, Cookies, CSRF, Headers)

## What to inspect

Framework/middleware configuration for Cross-Origin Resource Sharing (CORS),
session/auth cookie attributes, CSRF protection on state-changing endpoints,
and security response headers.

## What constitutes a vulnerability

- **CORS (CWE-942):** `Access-Control-Allow-Origin: *` combined with
  `Access-Control-Allow-Credentials: true` (invalid per spec in most
  browsers, but some stacks allow it — still a bug). More commonly: the
  server reflects the request's `Origin` header back as the allowed origin
  without checking it against an allowlist, which has the same effect as a
  wildcard for any origin, defeating the same-origin policy for credentialed
  requests.
- **Cookies (CWE-614 / CWE-1004):** a session, auth, or CSRF-token cookie set
  without the `Secure` flag (sent over plain HTTP), without `HttpOnly`
  (readable by JavaScript, defeating XSS mitigation), or with
  `SameSite=None` when `SameSite=Lax`/`Strict` would suffice for the app's
  actual cross-site needs.
- **CSRF (CWE-352):** a state-changing endpoint (anything that creates,
  modifies, or deletes data — not a pure `GET`) that authenticates solely via
  a cookie sent automatically by the browser, with no CSRF token, no
  double-submit cookie check, and no reliance on `SameSite=Strict`/`Lax`
  cookies to prevent cross-site submission.
- **Security headers (CWE-1021 / CWE-693):** no `Content-Security-Policy` on
  pages that render user-influenced content, missing `X-Frame-Options` /
  `frame-ancestors` (clickjacking), or missing `Strict-Transport-Security` on
  an HTTPS-only service. These are lower-severity, defense-in-depth gaps —
  calibrate severity accordingly (see the shared severity rubric), not as
  "critical" on their own absent a demonstrated exploitation path.

## Evidence required

Quote the exact CORS/cookie/header configuration line (or the handler that
builds it), and state the concrete cross-origin or cross-site attack the gap
enables (e.g. "a malicious site can read this credentialed response because
Origin is reflected without an allowlist check").

## Acceptable remediation patterns

- CORS: allowlist specific origins explicitly; never reflect `Origin`
  unchecked, and never combine a wildcard origin with credentialed requests.
- Cookies: set `Secure`, `HttpOnly`, and an explicit `SameSite` value
  (`Strict` or `Lax` unless the application genuinely requires cross-site
  cookie sending, in which case `SameSite=None; Secure` with a documented
  reason).
- CSRF: use the framework's built-in CSRF token mechanism on all
  state-changing routes, or rely on `SameSite=Strict`/`Lax` cookies plus
  verifying a custom request header (which simple cross-site forms cannot
  set) for APIs that can't use a token.
- Headers: set a `Content-Security-Policy` scoped to the app's actual script/
  style/connect sources, `X-Frame-Options: DENY` or `frame-ancestors 'none'`
  (or an explicit allowlist), and `Strict-Transport-Security` with a
  reasonable max-age on HTTPS-only services.

## Examples

Vulnerable (CORS reflects Origin unchecked):
```js
app.use((req, res, next) => {
  res.header("Access-Control-Allow-Origin", req.headers.origin); // any origin allowed
  res.header("Access-Control-Allow-Credentials", "true");
  next();
});
```
Fixed:
```js
const ALLOWED_ORIGINS = new Set(["https://app.example.com"]);
app.use((req, res, next) => {
  if (ALLOWED_ORIGINS.has(req.headers.origin)) {
    res.header("Access-Control-Allow-Origin", req.headers.origin);
    res.header("Access-Control-Allow-Credentials", "true");
  }
  next();
});
```

Vulnerable (session cookie missing security flags):
```js
res.cookie("session", token); // no Secure, no HttpOnly, no SameSite
```
Fixed:
```js
res.cookie("session", token, { secure: true, httpOnly: true, sameSite: "lax" });
```

## False-positive conditions

- The CORS/cookie/header configuration is only reachable in a local/dev-only
  code path explicitly gated to never run in production.
- A cookie without `Secure` is set on a service that is genuinely never
  served over HTTPS at all (rare — verify this rather than assuming), e.g. a
  purely internal plaintext-HTTP service on a trusted network with no browser
  client, where the flag would have no effect either way.
- CSRF protection is handled at a layer you can see elsewhere in the same
  content (e.g. the framework's CSRF middleware is visibly registered and
  applied to this route) — not assumed to exist because the framework
  "usually" has it.
- You were only shown one route/config file, not the global middleware setup
  — if a header/CORS policy might be set centrally elsewhere that you can't
  see, note that uncertainty in the rationale rather than suppressing the
  finding outright.
