from __future__ import annotations

from spa.adapters.base import Patch


def is_patch_current(patch: Patch, current_head_sha: str) -> bool:
    """SHA-binding validation (DESIGN.md §2.9/§5, PRD.md FR13): a patch
    generated against an old HEAD must never be applied blind to a branch
    that has since moved -- the caller must request regeneration instead."""
    return patch.target_sha == current_head_sha
