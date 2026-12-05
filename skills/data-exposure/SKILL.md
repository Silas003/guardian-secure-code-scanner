---
name: data-exposure
applies_to:
  - "**/views/**"
  - "**/serializers/**"
  - "**/api/**"
  - "**/controllers/**"
  - "**/dto/**"
  - "**/responses/**"
---

# Data Exposure

## What to inspect

API response serialization, logging statements, error messages/stack traces
returned to clients, data exports, and any place a server decides which
fields of an object reach an external caller.

## What constitutes a vulnerability

- Sensitive fields (passwords, tokens, internal IDs used for authorization
  elsewhere, SSNs, full card numbers, internal-only fields) included in an
  API response or serializer output without explicit exclusion (CWE-200).
- Verbose error messages or stack traces returned to the client in
  production, revealing internal paths, queries, or implementation details
  (CWE-209).
- Sensitive data (credentials, tokens, full request/response bodies
  containing PII) written to logs in plaintext (CWE-532).
- Mass-assignment-style serialization that returns an entire ORM
  object/row rather than an explicit allowlist of fields (CWE-200 / CWE-915).

## Evidence required

Quote the serialization/response-building code, identify the specific
sensitive field, and state which endpoint/response would expose it and to
whom.

## Acceptable remediation patterns

- Explicit field allowlists in serializers/DTOs rather than returning a full
  model.
- Environment-gated error detail — verbose only in dev/staging, generic
  messages in production with detail logged server-side instead.
- Redaction of sensitive fields before any logging call.

## Examples

Vulnerable (mass-assignment, full model returned):
```python
def get_user(request, user_id):
    user = User.objects.get(id=user_id)
    return JsonResponse(model_to_dict(user))  # includes password_hash, is_staff, etc.
```
Fixed:
```python
def get_user(request, user_id):
    user = User.objects.get(id=user_id)
    return JsonResponse({"id": user.id, "name": user.name, "email": user.email})
```

## False-positive conditions

- The field is intentionally public per the data model — verify against the
  schema/model definition **as shown in your context**, not just the absence
  of an exclusion; if you can't see the model definition, say so in the
  rationale rather than guessing either way.
- The response is only ever reachable by an already-privileged internal
  caller with a documented trust boundary that is actually visible in the
  code you reviewed.
- The logging call is in a code path explicitly scoped to local/dev-only
  tooling that never runs in production.
