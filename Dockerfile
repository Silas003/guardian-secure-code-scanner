# Security Pipeline Agent -- AI Security Gate
# One image for both the Review job and the Remediation job (DESIGN.md §9) --
# only the CI job's own credentials differ (DESIGN.md §2.9/§8); never bake a
# write-scoped secret into the image itself.

FROM python:3.12-slim AS builder

WORKDIR /build
COPY pyproject.toml ./
COPY src ./src
RUN pip install --no-cache-dir --prefix=/install .

FROM python:3.12-slim

LABEL org.opencontainers.image.source="https://github.com/org/security-pipeline-agent"
LABEL org.opencontainers.image.description="AI Security Gate: CI/CD agent for PR/MR security review and policy-gated merging"

COPY --from=builder /install /usr/local

# spa-agent shells out to `git` for diffing/baseline/remediation -- the
# slim base image doesn't ship it. safe.directory is needed because the
# checked-out workspace this operates on is bind-mounted in from the host
# runner, potentially owned by a different uid than whatever runs inside the
# container -- without it, git >=2.35 refuses every operation with
# "detected dubious ownership in repository".
# upgrade picks up whatever OS package security patches Debian has
# actually shipped since this base image was built (e.g. the openssl/
# libzstd1 CVEs Trivy flags here) -- install alone would leave the
# image pinned to the base's original (potentially vulnerable) versions.
RUN apt-get update \
    && apt-get upgrade -y \
    && apt-get install -y --no-install-recommends git \
    && rm -rf /var/lib/apt/lists/* \
    && git config --system --add safe.directory '*' \
    # Remediation commits as itself, not as whichever human last clicked
    # Accept (that's recorded separately, in the Spa-Finding-Accepted-By
    # trailer) -- confirmed via a real CI run that git refuses to commit
    # at all without *some* configured identity, and this image has no
    # user-level git config of its own to fall back on.
    && git config --system user.email "spa-agent@noreply" \
    && git config --system user.name "spa-agent"

# Skills are versioned together with the image tag (DESIGN.md §2.4): shipped
# here, not read from the application repo under review, so a PR can't alter
# which skills run or how. SPA_SKILLS_DIR tells the CLI to use this copy
# instead of the (packaging-fragile) source-relative dev default.
COPY skills /opt/spa/skills
ENV SPA_SKILLS_DIR=/opt/spa/skills

# Deliberately runs as root (not a dedicated non-root user): GitHub Actions
# bind-mounts GITHUB_WORKSPACE into the container, and in practice it is not
# reliably writable by an arbitrary non-root uid (observed: PermissionError
# writing the SARIF artifact into the workspace) -- and this agent genuinely
# needs to write there (SARIF/audit artifact/baseline/patch-store), not just
# read. The container's own isolation (no shell/network beyond the
# LLM/platform APIs it calls -- DESIGN.md §8) is the actual security
# boundary, not the in-container uid.
WORKDIR /workspace
ENTRYPOINT ["spa-agent"]
CMD ["review", "--help"]
