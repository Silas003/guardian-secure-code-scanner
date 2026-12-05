from __future__ import annotations

from typing import Any, Protocol, runtime_checkable

from spa.context import ReviewContext

# Tool-native output, before the Normalizer maps it onto the common Finding schema
# (DESIGN.md §2.3 / §2.5). Shape is source-specific by design.
RawFinding = dict[str, Any]


@runtime_checkable
class FindingSource(Protocol):
    """One of the three Review-job finding sources: SonarQube, Trivy, or the
    skill-based LLM reviewer (DESIGN.md §2.3). Implementations land in Phase 1/3."""

    name: str

    def collect(self, context: ReviewContext) -> list[RawFinding]: ...
