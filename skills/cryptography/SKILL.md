---
name: cryptography
applies_to:
  - "**/crypto/**"
  - "**/security/**"
  - "**/*crypt*"
  - "**/*.py"
  - "**/*.js"
  - "**/*.ts"
  - "**/*.go"
  - "**/*.java"
---

# Cryptography

## What to inspect

Any use of hashing, encryption, random number generation, key/IV/nonce
handling, and TLS/certificate configuration.

## What constitutes a vulnerability

- Use of broken/deprecated algorithms (MD5, SHA1 for integrity/signatures,
  DES, RC4) for a security-sensitive purpose (CWE-327).
- Passwords hashed with a fast general-purpose hash (bare MD5/SHA256)
  instead of a dedicated password-hashing function (CWE-916: bcrypt, argon2,
  scrypt, or PBKDF2 with adequate iterations).
- Non-cryptographic PRNGs (`random`, `Math.random()`) used to generate
  tokens, keys, or nonces that need to be unpredictable (CWE-338).
- Hardcoded (CWE-321) or reused encryption keys/IVs/nonces (CWE-329),
  especially a static IV with a mode that requires uniqueness (e.g. AES-GCM,
  CBC).
- TLS certificate validation disabled or weakened (`verify=False`,
  trust-all validators) in a production code path (CWE-295).

## Evidence required

Quote the exact algorithm/API call, name the specific weakness (broken
algorithm, insufficient randomness source, static IV, disabled
verification), and state the concrete risk it creates.

## Acceptable remediation patterns

- Vetted, modern primitives via a well-maintained crypto library, not
  hand-rolled cryptography.
- Dedicated password-hashing functions with an adequate work factor.
- CSPRNGs (`secrets`, `crypto.randomBytes`) for anything security-sensitive.
- A unique IV/nonce generated per encryption operation.
- TLS verification left enabled with a legitimate CA bundle.

## Examples

Vulnerable (TLS silently disabled by a config default):
```go
func buildDSN(cfg Config) string {
    ssl := cfg.SSLMode
    if ssl == "" {
        ssl = "disable" // plaintext DB traffic when the field is simply unset
    }
    return fmt.Sprintf("postgres://%s/%s?sslmode=%s", cfg.Host, cfg.DB, ssl)
}
```
Fixed:
```go
func buildDSN(cfg Config) string {
    ssl := cfg.SSLMode
    if ssl == "" {
        ssl = "require" // fail toward encrypted, not plaintext
    }
    return fmt.Sprintf("postgres://%s/%s?sslmode=%s", cfg.Host, cfg.DB, ssl)
}
```

Vulnerable (fast hash for passwords):
```python
def hash_password(password):
    return hashlib.sha256(password.encode()).hexdigest()
```
Fixed:
```python
def hash_password(password):
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt())
```

## False-positive conditions

- The weak primitive is used for a genuinely non-security purpose (e.g. MD5
  as a cache key or deduplication hash, not for integrity or authentication).
- The code path is test/local-dev-only and explicitly gated to never run in
  production.
