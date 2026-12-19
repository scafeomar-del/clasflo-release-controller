"""Validate recovery rehearsal manifest contents.

This module does not authenticate artifact provenance,
authorize production execution, or connect to a database.
"""

import re
from datetime import datetime, timezone

from schema_reader_recovery import (
    EXPECTED_SOURCE,
    EXPECTED_SHA256,
)

from schema_reader_historical_evidence import (
    EXPECTED_DIGEST,
)

PROJECT = "fthjzzfajbcaisxfufju"
MAX_AGE_SECONDS = 86400

EXPECTED_REMOVALS = {
    "public.preserve_google_form_paper_answer_overrides()",
    "public.validate_durable_assignment_block_media()",
    "public.validate_durable_live_poll_media()",
}

REQUIRED_CHECKS = {
    "full_schema_restored": True,
    "independent_restore": True,
    "network_disabled": True,
    "persistent_storage": False,
    "student_rows_read": False,
    "production_mutations": False,
    "application_grants_preserved": True,
    "metadata_reader_guard_passed": True,
    "rollback_verified": True,
    "unexpected_inventory_changes": False,
    "function_fingerprints_verified": True,
    "trigger_definitions_verified": True,
}

HASH_FIELDS = {
    "schema_fingerprint_sha256",
    "migration_ledger_sha256",
    "schema_archive_sha256",
}

REQUIRED_FIELDS = {
    "format",
    "project_ref",
    "application_commit",
    "controller_commit",
    "migration_sha256",
    "historical_sql_sha256",
    "captured_at",
    "completed_at",
    "public_execute_removed",
    "checks",
} | HASH_FIELDS


def timestamp(value):
    if not isinstance(value, str):
        raise ValueError("Invalid evidence timestamp")

    parsed = datetime.fromisoformat(
        value.replace("Z", "+00:00")
    )

    if parsed.tzinfo is None:
        raise ValueError("Timestamp requires timezone")

    return parsed


def validate_rehearsal_manifest(
    manifest, *, controller_commit, now=None
):
    if not isinstance(manifest, dict):
        raise ValueError("Invalid rehearsal manifest")

    if set(manifest) != REQUIRED_FIELDS:
        raise ValueError("Incomplete or unexpected evidence fields")

    if not isinstance(controller_commit, str) or not re.fullmatch(
        r"[0-9a-f]{40}", controller_commit
    ):
        raise ValueError("Invalid controller commit")

    expected = {
        "format": "clasflo-schema-reader-rehearsal/v1",
        "project_ref": PROJECT,
        "application_commit": EXPECTED_SOURCE,
        "controller_commit": controller_commit,
        "migration_sha256": EXPECTED_SHA256,
        "historical_sql_sha256": EXPECTED_DIGEST,
    }

    for key, value in expected.items():
        if manifest[key] != value:
            raise ValueError(f"Evidence mismatch: {key}")

    for key in HASH_FIELDS:
        value = manifest[key]
        if not isinstance(value, str) or not re.fullmatch(
            r"[0-9a-f]{64}", value
        ):
            raise ValueError(f"Invalid digest: {key}")

    checks = manifest["checks"]

    if not isinstance(checks, dict) or set(checks) != set(
        REQUIRED_CHECKS
    ):
        raise ValueError("Incomplete rehearsal checks")

    for key, value in REQUIRED_CHECKS.items():
        if checks[key] is not value:
            raise ValueError(f"Rehearsal check failed: {key}")

    removed = manifest["public_execute_removed"]

    if (
        not isinstance(removed, list)
        or len(removed) != len(EXPECTED_REMOVALS)
        or not all(isinstance(item, str) for item in removed)
        or set(removed) != EXPECTED_REMOVALS
    ):
        raise ValueError("Unexpected PUBLIC permission changes")

    now = now or datetime.now(timezone.utc)
    captured = timestamp(manifest["captured_at"])
    completed = timestamp(manifest["completed_at"])

    if not captured <= completed <= now:
        raise ValueError("Invalid rehearsal chronology")

    if (now - captured).total_seconds() > MAX_AGE_SECONDS:
        raise ValueError("Rehearsal evidence is stale")

    return {
        "manifest_valid": True,
        "artifact_authenticated": False,
        "historical_reconciliation_approved": False,
        "production_execution_authorized": False,
    }
