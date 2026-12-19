"""Validate historical recovery evidence without authorizing execution."""

import hashlib
import hmac

EXPECTED_VERSION = "20261008154602"
EXPECTED_NAME = (
    "preserve_teacher_transcribed_paper_answers"
    "_in_google_form_review"
)
EXPECTED_DIGEST = (
    "526acad162c34c2655e40fb67c536856f"
    "5939100e27d4f667271a169070cadab"
)
EXPECTED_SIZE = 3026


def validate_historical_evidence(record, sql_bytes):
    if not isinstance(record, dict):
        raise ValueError("Invalid historical evidence")

    expected = {
        "format": "clasflo-historical-reconciliation-proposal/v1",
        "migration_version": EXPECTED_VERSION,
        "migration_name": EXPECTED_NAME,
        "stored_migration_source":
            "supabase_migrations.schema_migrations.statements",
        "stored_migration_sql_sha256": EXPECTED_DIGEST,
        "stored_migration_sql_bytes": EXPECTED_SIZE,
        "stored_migration_statement_count": 1,
        "stored_migration_sql_recovered": True,
        "original_source_recovered": False,
        "original_source_sha256": None,
        "production_execution_authorized": False,
        "baseline_refresh_authorized": False,
        "status": "unapproved",
        "reconciliation_status":
            "ledger_sql_recovered_pending_controller_review",
    }

    for key, value in expected.items():
        actual = record.get(key)
        if (
            key not in record
            or type(actual) is not type(value)
            or actual != value
        ):
            raise ValueError(f"Historical evidence mismatch: {key}")

    if not isinstance(sql_bytes, bytes):
        raise ValueError("Recovered SQL must be supplied as bytes")

    if len(sql_bytes) != EXPECTED_SIZE:
        raise ValueError("Recovered SQL size mismatch")

    digest = hashlib.sha256(sql_bytes).hexdigest()

    if not hmac.compare_digest(digest, EXPECTED_DIGEST):
        raise ValueError("Recovered SQL checksum mismatch")

    return {
        "migration_version": EXPECTED_VERSION,
        "stored_sql_sha256": digest,
        "integrity_verified": True,
        "original_git_source_verified": False,
        "reconciliation_approved": False,
        "production_execution_authorized": False,
    }
