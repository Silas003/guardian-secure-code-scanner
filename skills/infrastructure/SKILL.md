---
name: infrastructure
applies_to:
  - "**/Dockerfile*"
  - "**/docker-compose*.yml"
  - "**/docker-compose*.yaml"
  - "**/k8s/**"
  - "**/kubernetes/**"
  - "**/terraform/**"
  - "**/helm/**"
  - "**/*.tf"
  - "**/*.tfvars"
  - "**/.github/workflows/**"
  - "**/.gitlab-ci.yml"
---

# Infrastructure

## What to inspect

Dockerfiles, docker-compose files, Kubernetes manifests, Terraform/
CloudFormation, CI/CD pipeline definitions, and other infrastructure-as-code.

## What constitutes a vulnerability

- Containers run as root with no `USER` directive, or configured with
  unnecessary elevated capabilities / `privileged: true` (CWE-250).
- Secrets (API keys, passwords, tokens) hardcoded directly into IaC files,
  Dockerfiles (`ENV`/`ARG` with a literal secret), or CI pipeline YAML
  instead of referenced from a secret store or masked CI variable (CWE-798).
- Publicly exposed storage/database resources (CWE-284, e.g. a cloud storage
  bucket, or a security group open to `0.0.0.0/0`) with no stated
  justification.
- Base images pinned to `latest` or otherwise unpinned/unverified, or pulled
  from an untrusted registry (CWE-1104, supply-chain risk).
- CI/CD pipeline steps that interpolate untrusted input (CWE-78, e.g. a PR
  title or branch name) directly into a shell command, or that grant
  write/deploy credentials to jobs triggered by untrusted fork PRs.

## Evidence required

Quote the specific IaC block/line, identify the exact misconfiguration
(missing `USER`, open ingress rule, hardcoded secret), and state the
exposure it creates.

## Acceptable remediation patterns

- Non-root `USER` in Dockerfiles with minimal capabilities.
- Secrets sourced from a secret manager or masked/protected CI variables,
  never a literal value in IaC.
- Ingress rules scoped to specific IPs/security groups rather than
  `0.0.0.0/0`.
- Pinned, digest-referenced, scanned base images.
- Untrusted PR triggers given read-only credentials with no access to
  secrets.

## Examples

Vulnerable (runs as root, floating tag):
```dockerfile
FROM python:3.12-slim-bookworm
COPY . /app
RUN pip install -r /app/requirements.txt
CMD ["python", "/app/main.py"]
```
Fixed:
```dockerfile
FROM python:3.12-slim-bookworm@sha256:<digest>
COPY . /app
RUN pip install -r /app/requirements.txt \
 && useradd --create-home --uid 10001 appuser \
 && chown -R appuser /app
USER appuser
CMD ["python", "/app/main.py"]
```

## False-positive conditions

- The exposed resource is intentionally public (e.g. a public static-asset
  bucket) and that is documented/expected for its purpose.
- The "secret" is a placeholder/example value in a template file clearly
  marked as such, not used in a real deployment.
- You were only shown this one IaC file, not the whole infra tree — report
  what this specific file does or doesn't do; don't claim something is
  missing "from the deployment" or "from the infrastructure" more broadly
  than what this file alone demonstrates (e.g. a missing `USER` directive in
  *this* Dockerfile is a fact about this file; "this project has no
  non-root containers anywhere" is a claim you cannot support from one file).
