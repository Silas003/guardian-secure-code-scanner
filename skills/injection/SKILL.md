---
name: injection
applies_to:
  - "**/*.py"
  - "**/*.js"
  - "**/*.ts"
  - "**/*.go"
  - "**/*.java"
  - "**/*.rb"
  - "**/*.php"
  - "**/db/**"
  - "**/models/**"
  - "**/queries/**"
---

# Injection

## What to inspect

Any point where external input (request parameters, headers, uploaded files,
environment variables, third-party API responses) is incorporated into a
command interpreted by another system: SQL/NoSQL queries, shell commands,
template rendering, LDAP queries, XML parsing, deserialization of untrusted
data, regular expressions built from user input, and filesystem paths built
from user input.

## What constitutes a vulnerability

- SQL/NoSQL queries built via string concatenation/interpolation of untrusted
  input rather than parameterized queries or prepared statements (CWE-89).
- Shell commands constructed from untrusted input passed to `os.system`,
  `subprocess` with `shell=True`, backticks, `exec`/`eval`, or the equivalent
  in other languages (CWE-78).
- Server-side template injection: untrusted input rendered as a template
  string rather than passed in as template data (CWE-1336).
- Unsafe deserialization of untrusted data (e.g. `pickle.loads`, `yaml.load`
  without `SafeLoader`, `ObjectInputStream` on untrusted bytes) (CWE-502).
- XML parsing without disabling external entity resolution (XXE) (CWE-611).
- Regular expressions built from untrusted input without escaping, vulnerable
  to catastrophic backtracking (ReDoS) (CWE-1333).
- Path traversal (CWE-22): a filesystem path for read, write, or delete is
  built by concatenating untrusted input (a filename, an ID used as a
  filename, a URL path segment) without resolving the result and verifying it
  stays within an intended base directory — allowing `../../` sequences (or
  an absolute path, or a symlink) to escape the intended directory.

## Evidence required

Quote the exact line building the command/query/path, trace the untrusted
input back to its source, and state the payload that would achieve the
injection or escape (e.g. the exact `../` sequence or path for a traversal
finding).

## Acceptable remediation patterns

- Parameterized queries / prepared statements / ORM query builders for
  database access.
- `subprocess` called with an argument list and `shell=False`, never a
  shell-interpreted string built from input.
- Template APIs with autoescaping, passing untrusted data as template
  variables rather than template source.
- Safe deserialization (JSON instead of pickle, `yaml.safe_load`).
- XML parsers configured with external entity resolution disabled.
- `re.escape()` (or equivalent) on any untrusted fragment interpolated into a
  regular expression.
- For paths: resolve the final path to its canonical absolute form and verify
  it is still inside the intended base directory before any file operation;
  reject the request otherwise. Don't rely on string checks like `.startswith`
  or blocking the literal substring `"../"` alone — both are bypassable (e.g.
  via symlinks, URL-encoding, or absolute paths).

## Examples

Vulnerable (Python — SQL injection via string formatting):
```python
query = "SELECT * FROM users WHERE username = '%s'" % username
return connection.execute(query).fetchone()
```
Fixed:
```python
return connection.execute(
    "SELECT * FROM users WHERE username = ?", (username,)
).fetchone()
```

Vulnerable (Go — server-side template injection via DB-stored content):
```go
if PromptOverride != nil {
    tmpl, _ := template.New("prompt").Parse(*PromptOverride) // DB content parsed as template source
    tmpl.Execute(&buf, data)
}
```
Fixed:
```go
if PromptOverride != nil {
    // treat the DB value as data, substitute into a fixed, developer-controlled
    // template rather than parsing it as a template itself
    buf.WriteString(allowlistSubstitute(fixedPromptTemplate, *PromptOverride))
}
```

Vulnerable (Node.js — path traversal in a file-download endpoint):
```js
app.get("/files/:name", (req, res) => {
  res.sendFile(path.join(UPLOAD_DIR, req.params.name)); // "../../etc/passwd" escapes UPLOAD_DIR
});
```
Fixed:
```js
app.get("/files/:name", (req, res) => {
  const resolved = path.resolve(UPLOAD_DIR, req.params.name);
  if (!resolved.startsWith(path.resolve(UPLOAD_DIR) + path.sep)) {
    return res.status(400).send("invalid path");
  }
  res.sendFile(resolved);
});
```

## False-positive conditions

- The input is validated against a strict allowlist pattern **visible in this
  same code path** before use — not just sanitized by blocklist, and not
  assumed to happen upstream because you can't see evidence either way. If
  you can't see the validation, report the finding rather than silently
  assuming it exists elsewhere.
- The apparently-untrusted value is actually a fixed, developer-controlled
  constant.
- The call site is already parameterized under the hood by a framework/ORM
  (e.g. `Model.objects.filter(...)`, not raw SQL).
- For path traversal: the path is already resolved to its canonical form and
  checked against the base directory in the same code path (not merely
  prefixed with a base directory string, which does not prevent `../` escape).
