from spa.adapters.base import Patch
from spa.remediation.sha_binding import is_patch_current


def test_matching_sha_is_current():
    patch = Patch(finding_id="abc", target_sha="sha1", diff_text="")
    assert is_patch_current(patch, "sha1") is True


def test_mismatched_sha_is_stale():
    patch = Patch(finding_id="abc", target_sha="sha1", diff_text="")
    assert is_patch_current(patch, "sha2") is False
