---
name: authorization
applies_to:
  - "**/views/**"
  - "**/routes/**"
  - "**/controllers/**"
  - "**/handlers/**"
  - "**/api/**"
---

# Authorization

## What to inspect

Any code path that reads or mutates a record identified by an ID, slug, or other
reference supplied by the caller (path parameter, query parameter, request body
field). Trace whether the record's ownership or tenancy is checked against the
authenticated principal before the record is returned or modified.

## What constitutes a vulnerability

- Broken object-level authorization (BOLA/IDOR, CWE-639): a lookup by
  caller-supplied ID with no ownership/tenancy filter, allowing one
  authenticated user to read or modify another's data.
- Missing or incorrect role/permission check before a privileged action
  (CWE-862 missing / CWE-863 incorrect authorization).
- Authorization check present but applied to the wrong object (CWE-863, e.g.
  checks the parent resource's ownership but not the child resource actually
  being accessed).

## Evidence required

Quote the exact lookup/query line, show the absence (or incorrectness) of an
ownership/tenancy/role filter, and identify the caller-supplied identifier that
makes the path reachable by an unauthorized principal.

## Acceptable remediation patterns

- Add an ownership/tenancy filter to the query itself (e.g. `filter(owner=request.user)`),
  not a separate `if` check after the fact that's easy to forget on the next code path.
- Centralize the check in a decorator/middleware/policy function reused across handlers
  rather than inlined per-endpoint, where the codebase already has such a pattern.
- Replace path-substring or prefix-string permission checks with exact route matching —
  a permission decision should never be a `strings.Contains`/`.includes()` test against a
  caller-controlled URL.

## Examples

Vulnerable (Python/Django — BOLA):
```python
def get_account(request, account_id):
    return Account.objects.get(id=account_id)
```
Fixed:
```python
def get_account(request, account_id):
    return Account.objects.get(id=account_id, owner=request.user)
```

Vulnerable (Go — substring-based permission bypass):
```go
func permissionFor(path string) Permission {
    lower := strings.ToLower(path)
    if strings.Contains(lower, "approve") {
        return permTasksApprove // any path containing "approve" gets this, even /api/settings/approve-all
    }
    return permSystemConfig
}
```
Fixed:
```go
func permissionFor(path string) Permission {
    switch path {
    case "/api/tasks/approve":
        return permTasksApprove
    default:
        return permSystemConfig
    }
}
```

## False-positive conditions

- The record is intentionally public (no ownership concept applies) — confirm via
  the model/schema definition, not just the absence of a filter.
- An equivalent check already happens upstream (e.g. in middleware or a decorator)
  before this code is reached — trace the full call path **within the content you were
  given**. If the upstream middleware/decorator isn't visible in your context, do not
  assume it exists just because the code "looks like" a framework that usually has one —
  report the finding and let it be dismissed with that context rather than silently
  suppressing it on an unverified assumption.
- Internal/admin-only code paths already gated by a separate, verified admin-role check.
