"""Source-bound validation for schema reader recovery.

Validation only. This module does not authorize or execute migrations.
"""

import hmac
from release_controller import git_blob_sha256

EXPECTED_REPOSITORY = "scafeomar-del/ClasFlo"
EXPECTED_REPOSITORY_ID = 1222379658
EXPECTED_PR = 690
EXPECTED_SOURCE = "be8d5342a7c2ea44ed1933a436b585c3529370c1"
EXPECTED_PATH = (
    "supabase/migrations/"
    "20261218214055_restrict_public_trigger_function_execute.sql"
)
EXPECTED_SHA256 = (
    "f8119d195dda7f7c7216742db37f985874"
    "f511ad2727340c20e2075a2212c766"
)


def validate_recovery_source(pr, repo_root):
    """Validate reviewed PR metadata and immutable committed SQL.

    The caller must obtain PR metadata from authenticated GitHub.
    Successful validation is not production authorization.
    """
    if not isinstance(pr, dict):
        raise ValueError("Invalid recovery PR metadata")

    if pr.get("number") != EXPECTED_PR:
        raise ValueError("Unexpected recovery PR number")

    for side in ("head", "base"):
        repository = (pr.get(side) or {}).get("repo") or {}
        if (
            repository.get("full_name") != EXPECTED_REPOSITORY
            or repository.get("id") != EXPECTED_REPOSITORY_ID
        ):
            raise ValueError("Unexpected recovery repository")

    if pr["base"].get("ref") != "main":
        raise ValueError("Unexpected recovery base branch")

    if pr["head"].get("sha") != EXPECTED_SOURCE:
        raise ValueError("Unexpected recovery source commit")

    actual_hash = git_blob_sha256(
        EXPECTED_SOURCE, EXPECTED_PATH, repo_root
    )

    if not hmac.compare_digest(actual_hash, EXPECTED_SHA256):
        raise ValueError("Recovery migration checksum mismatch")

    return {
        "repository": EXPECTED_REPOSITORY,
        "repository_id": EXPECTED_REPOSITORY_ID,
        "pull_request": EXPECTED_PR,
        "source_commit": EXPECTED_SOURCE,
        "migration_path": EXPECTED_PATH,
        "migration_sha256": actual_hash,
    }
