---
name: ssrf
applies_to:
  - "**/*.py"
  - "**/*.js"
  - "**/*.ts"
  - "**/*.go"
  - "**/*.java"
  - "**/*.rb"
  - "**/*.php"
  - "**/webhook*/**"
  - "**/proxy*/**"
  - "**/fetch*/**"
---

# Server-Side Request Forgery (SSRF)

## What to inspect

Any server-side code that makes an outbound HTTP(S) or other network request
to a URL, hostname, or IP address that is wholly or partially derived from
caller-supplied input: webhook registration/delivery, "fetch this URL" /
"import from URL" features, image/thumbnail/PDF generation from a URL, URL
preview/unfurling, proxy or redirect endpoints, and any integration that calls
out to a third-party API whose base URL a caller can influence.

## What constitutes a vulnerability (CWE-918)

- A caller-supplied URL/hostname is used directly in an outbound request with
  no allowlist of permitted destination hosts or schemes.
- No blocking of requests to private/link-local/loopback address ranges
  (`127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`,
  `169.254.0.0/16` — including cloud metadata endpoints like
  `169.254.169.254`) or to non-HTTP(S) schemes (`file://`, `gopher://`).
- The destination is validated once (e.g. DNS resolved and checked) but the
  actual request is made separately, allowing a DNS-rebinding race between
  the check and the connection.
- Redirects followed automatically without re-validating the redirect target
  against the same allowlist/blocklist — an allowed URL can redirect to an
  internal one.
- A URL-shaped parameter is accepted for a destination that should instead be
  a fixed, server-chosen identifier (e.g. accepting a full callback URL
  instead of looking up a pre-registered one by ID).

## Evidence required

Quote the exact line issuing the outbound request, trace the destination
value back to the caller-controlled input, and state what internal target
(cloud metadata endpoint, internal admin panel, localhost service) would be
reachable as a result.

## Acceptable remediation patterns

- Allowlist permitted destination hosts/schemes explicitly; reject anything
  not on the list rather than trying to blocklist bad destinations.
- Resolve the hostname, verify the resolved IP is not in a private/link-local/
  loopback range, and make the connection to that verified IP (not a second,
  independent DNS lookup) to close the DNS-rebinding gap.
- Disable automatic redirect-following, or re-validate every redirect target
  against the same allowlist/IP-range check before following it.
- Prefer a pre-registered, server-chosen destination (e.g. a webhook URL
  saved and validated at registration time) over accepting a fresh URL on
  every call.
- Route outbound calls that must accept caller-influenced destinations
  through an egress proxy that enforces the allowlist independently of the
  application code.

## Examples

Vulnerable (Python — unrestricted URL fetch):
```python
def fetch_preview(url):
    return requests.get(url, timeout=5)  # url is fully caller-controlled
```
Fixed:
```python
ALLOWED_HOSTS = {"images.example.com", "cdn.example.com"}

def fetch_preview(url):
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or parsed.hostname not in ALLOWED_HOSTS:
        raise ValueError("destination not allowed")
    return requests.get(url, timeout=5, allow_redirects=False)
```

## False-positive conditions

- The destination is validated against an allowlist **visible in the same
  code path**, not assumed to be validated elsewhere without evidence.
- The URL is a fixed, developer-controlled constant, never influenced by
  caller input at any point in its construction.
- The request target is resolved from a pre-registered, previously-validated
  record (e.g. a webhook config saved and checked at creation time) rather
  than accepted fresh on this call — but only if that validation step is
  actually visible somewhere in what you were shown, not inferred.
