"""Validate and authenticate recovery rehearsal evidence.

This module does not authorize production execution or
connect to a database.
"""

import hashlib
import hmac
import io
import json
import re
import zipfile
from datetime import datetime, timezone
from release_controller import _github_get_bytes, _github_get_json

from schema_reader_recovery import (
    EXPECTED_SOURCE,
    EXPECTED_SHA256,
)

from schema_reader_historical_evidence import (
    EXPECTED_DIGEST,
)

PROJECT = "fthjzzfajbcaisxfufju"
APPLICATION_REPOSITORY = "scafeomar-del/ClasFlo"
APPLICATION_REPOSITORY_ID = 1222379658
AUTHORIZED_OWNER_ID = 279347726
APPLICATION_PR_NUMBER = 690
REHEARSAL_WORKFLOW_PATH = (
    ".github/workflows/schema-reader-security-rehearsal.yml"
)
REHEARSAL_ARTIFACT_PATH = "schema-reader-rehearsal.json"
MAX_AGE_SECONDS = 86400
SHA40 = re.compile(r"^[0-9a-f]{40}$")
SHA256 = re.compile(r"^[0-9a-f]{64}$")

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


def _unique_json(raw):
    def unique_pairs(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("Rehearsal artifact JSON contains duplicate fields")
            result[key] = value
        return result

    return json.loads(raw, object_pairs_hook=unique_pairs)


def authenticate_rehearsal_artifact(
    provenance,
    *,
    github_token,
    controller_commit,
    workflow_sha,
    now=None,
    get_json=_github_get_json,
    get_bytes=_github_get_bytes,
):
    """Authenticate one successful, owner-dispatched PR #690 artifact.

    GitHub's run and artifact APIs are the provenance authority. The content
    validator remains separate, and this function never authorizes production.
    """
    fields = {
        "run_id", "run_attempt", "workflow_id", "workflow_path",
        "workflow_sha", "application_pr", "application_sha",
        "repository_id", "actor_id", "artifact_id", "artifact_name",
        "artifact_digest",
    }
    if not isinstance(provenance, dict) or set(provenance) != fields:
        raise ValueError("Rehearsal artifact provenance is incomplete or unexpected")
    for key in ("run_id", "workflow_id", "application_pr", "repository_id",
                "actor_id", "artifact_id"):
        if type(provenance[key]) is not int or provenance[key] < 1:
            raise ValueError(f"Rehearsal artifact provenance {key} is invalid")
    if provenance["run_attempt"] != 1:
        raise ValueError("Rehearsal workflow reruns are not accepted")
    if (not SHA40.fullmatch(provenance["workflow_sha"] or "")
            or not SHA40.fullmatch(provenance["application_sha"] or "")
            or not SHA40.fullmatch(workflow_sha or "")
            or provenance["workflow_sha"] != workflow_sha
            or provenance["application_sha"] != EXPECTED_SOURCE):
        raise ValueError("Rehearsal artifact commit binding is invalid")
    if (provenance["application_pr"] != APPLICATION_PR_NUMBER
            or provenance["repository_id"] != APPLICATION_REPOSITORY_ID
            or provenance["actor_id"] != AUTHORIZED_OWNER_ID
            or provenance["workflow_path"] != REHEARSAL_WORKFLOW_PATH
            or provenance["artifact_name"] != (
                f"clasflo-schema-reader-security-{provenance['run_id']}-1"
            )
            or not re.fullmatch(
                r"sha256:[0-9a-f]{64}",
                provenance["artifact_digest"] or "",
            )):
        raise ValueError("Rehearsal artifact identity binding is invalid")
    if not isinstance(github_token, str) or not github_token:
        raise ValueError("Authenticated GitHub access is required")
    if not SHA40.fullmatch(controller_commit or ""):
        raise ValueError("Controller commit binding is invalid")

    api = "https://api.github.com"
    run = get_json(
        f"{api}/repos/{APPLICATION_REPOSITORY}/actions/runs/"
        f"{provenance['run_id']}",
        github_token,
    )
    expected_run = {
        "id": provenance["run_id"],
        "run_attempt": 1,
        "workflow_id": provenance["workflow_id"],
        "path": REHEARSAL_WORKFLOW_PATH,
        "head_sha": workflow_sha,
        "event": "workflow_dispatch",
        "status": "completed",
        "conclusion": "success",
        "head_branch": "main",
    }
    for key, expected in expected_run.items():
        if run.get(key) != expected:
            raise ValueError(f"Authenticated rehearsal run mismatch: {key}")
    if (str(run.get("repository", {}).get("id", "")) !=
            str(APPLICATION_REPOSITORY_ID)
            or str(run.get("actor", {}).get("id", "")) !=
            str(AUTHORIZED_OWNER_ID)):
        raise ValueError("Authenticated rehearsal actor or repository mismatch")

    workflow = get_json(
        f"{api}/repos/{APPLICATION_REPOSITORY}/actions/workflows/"
        f"{provenance['workflow_id']}",
        github_token,
    )
    if (workflow.get("id") != provenance["workflow_id"]
            or workflow.get("path") != REHEARSAL_WORKFLOW_PATH):
        raise ValueError("Authenticated workflow identity mismatch")

    pull = get_json(
        f"{api}/repos/{APPLICATION_REPOSITORY}/pulls/{APPLICATION_PR_NUMBER}",
        github_token,
    )
    head_repo = (pull.get("head") or {}).get("repo") or {}
    base_repo = (pull.get("base") or {}).get("repo") or {}
    if (pull.get("number") != APPLICATION_PR_NUMBER
            or pull.get("state") != "open"
            or pull.get("draft") is not True
            or (pull.get("base") or {}).get("ref") != "main"
            or base_repo.get("id") != APPLICATION_REPOSITORY_ID
            or head_repo.get("id") != APPLICATION_REPOSITORY_ID
            or head_repo.get("full_name") != APPLICATION_REPOSITORY
            or (pull.get("head") or {}).get("sha") != EXPECTED_SOURCE):
        raise ValueError("Authenticated rehearsal PR head or repository mismatch")

    artifacts = get_json(
        f"{api}/repos/{APPLICATION_REPOSITORY}/actions/runs/"
        f"{provenance['run_id']}/artifacts?per_page=100",
        github_token,
    ).get("artifacts", [])
    artifact = next(
        (item for item in artifacts
         if item.get("id") == provenance["artifact_id"]),
        None,
    )
    if (not artifact or artifact.get("expired") is not False
            or artifact.get("name") != provenance["artifact_name"]
            or artifact.get("digest") != provenance["artifact_digest"]):
        raise ValueError("Authenticated rehearsal artifact is missing or substituted")
    archive_bytes = get_bytes(
        f"{api}/repos/{APPLICATION_REPOSITORY}/actions/artifacts/"
        f"{provenance['artifact_id']}/zip",
        github_token,
    )
    if "sha256:" + hashlib.sha256(archive_bytes).hexdigest() != (
        provenance["artifact_digest"]
    ):
        raise ValueError("Rehearsal artifact bytes differ from GitHub's digest")

    try:
        with zipfile.ZipFile(io.BytesIO(archive_bytes)) as archive:
            entries = [
                item for item in archive.infolist()
                if not item.is_dir()
            ]
            if (len(entries) != 1
                    or entries[0].filename != REHEARSAL_ARTIFACT_PATH
                    or entries[0].file_size > 2 * 1024 * 1024):
                raise ValueError("Rehearsal artifact archive contents are unexpected")
            manifest = _unique_json(archive.read(entries[0]))
    except (zipfile.BadZipFile, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("Rehearsal artifact archive is invalid") from exc

    manifest_result = validate_rehearsal_manifest(
        manifest, controller_commit=controller_commit, now=now
    )
    return {
        "manifest_valid": manifest_result["manifest_valid"],
        "artifact_authenticated": True,
        "authenticated_run_id": provenance["run_id"],
        "authenticated_run_attempt": provenance["run_attempt"],
        "authenticated_artifact_id": provenance["artifact_id"],
        "authenticated_artifact_digest": provenance["artifact_digest"],
        "historical_reconciliation_approved": False,
        "production_execution_authorized": False,
    }


# Strict PR #688 evidence and raw-byte functions remain separate from the
# PR #690 authenticated security-rehearsal manifest contract.
APPLICATION_HASH_FIELDS = {
    "schema_fingerprint_sha256",
    "migration_ledger_sha256",
    "migration_ledger_bytes_sha256",
    "schema_archive_sha256",
}

APPLICATION_REQUIRED_FIELDS = {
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
} | APPLICATION_HASH_FIELDS

VERIFIER_ID = "clasflo-schema-reader-raw-byte-verifier/v1"

VERIFIER_FIELDS = {
    "verifier_id",
    "verifier_source_sha256",
    "controller_repository",
    "controller_commit",
    "application_commit",
    "project_ref",
    "schema_fingerprint_sha256",
    "migration_ledger_sha256",
    "migration_ledger_bytes_sha256",
    "schema_archive_sha256",
    "exit_code",
    "executed_at",
    "transport_bundle_sha256",
}


def _canonical_ledger_bytes(rows):
    if not isinstance(rows, list):
        raise ValueError("Migration ledger rows are malformed")
    if any(
        not isinstance(version, str) or not version
        or not isinstance(name, str) or not name
        for version, name in rows
    ):
        raise ValueError("Migration ledger rows are malformed")
    if len({version for version, _name in rows}) != len(rows):
        raise ValueError("Migration ledger contains duplicate versions")
    return "\n".join(
        f"{version}\t{name}"
        for version, name in sorted(rows, key=lambda row: row[0])
    ).encode("utf-8")


def validate_application_rehearsal_manifest(
    manifest,
    *,
    schema_fingerprint_bytes,
    migration_ledger_bytes,
    migration_ledger_bytes_sha256,
    schema_archive_bytes,
    controller_commit,
    now=None,
):
    """Validate claims against pinned commits and caller-supplied artifact bytes.

    Fingerprint, ledger, and archive bytes must match the exact bytes whose
    digests are recorded in the manifest. The caller must supply the
    controller commit from authenticated source metadata. These checks do not
    authenticate artifact provenance or authorize production execution.
    """
    if not isinstance(manifest, dict):
        raise ValueError("Invalid rehearsal manifest")

    if set(manifest) != APPLICATION_REQUIRED_FIELDS:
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

    for key in APPLICATION_HASH_FIELDS:
        value = manifest[key]
        if not isinstance(value, str) or not re.fullmatch(
            r"[0-9a-f]{64}", value
        ):
            raise ValueError(f"Invalid digest: {key}")

    artifacts = {
        "schema_fingerprint_sha256": schema_fingerprint_bytes,
        "schema_archive_sha256": schema_archive_bytes,
    }
    if not isinstance(migration_ledger_bytes, bytes) or not migration_ledger_bytes:
        raise ValueError("Artifact bytes required for migration_ledger_bytes_sha256")
    actual_ledger_bytes_sha256 = hashlib.sha256(migration_ledger_bytes).hexdigest()
    if not hmac.compare_digest(actual_ledger_bytes_sha256, migration_ledger_bytes_sha256):
        raise ValueError("Artifact digest mismatch: migration_ledger_bytes_sha256")
    if not hmac.compare_digest(manifest["migration_ledger_bytes_sha256"], migration_ledger_bytes_sha256):
        raise ValueError("Evidence mismatch: migration_ledger_bytes_sha256")

    try:
        ledger = json.loads(migration_ledger_bytes)
        rows = [(item["version"], item["name"]) for item in ledger["migrations"]]
        canonical_ledger_bytes = _canonical_ledger_bytes(rows)
    except (UnicodeDecodeError, json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
        raise ValueError("Migration ledger raw bytes are malformed") from exc
    actual_canonical_ledger_sha256 = hashlib.sha256(canonical_ledger_bytes).hexdigest()
    if not hmac.compare_digest(
        actual_canonical_ledger_sha256, manifest["migration_ledger_sha256"]
    ):
        raise ValueError("Artifact digest mismatch: migration_ledger_sha256")

    for digest_field, artifact_bytes in artifacts.items():
        if not isinstance(artifact_bytes, bytes) or not artifact_bytes:
            raise ValueError(
                f"Artifact bytes required for {digest_field}"
            )

        actual_digest = hashlib.sha256(artifact_bytes).hexdigest()
        if not hmac.compare_digest(actual_digest, manifest[digest_field]):
            raise ValueError(f"Artifact digest mismatch: {digest_field}")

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
        "schema_fingerprint_digest_verified": True,
        "migration_ledger_digest_verified": True,
        "schema_archive_digest_verified": True,
        "artifact_authenticated": False,
        "historical_reconciliation_approved": False,
        "production_execution_authorized": False,
    }


def verify_rehearsal_artifact_bytes(
    *,
    schema_fingerprint_bytes,
    migration_ledger_bytes,
    schema_archive_bytes,
    expected_fingerprint_sha256,
    expected_ledger_sha256,
    expected_ledger_bytes_sha256,
    expected_archive_sha256,
    expected_migration_count=None,
):
    """Recompute a rehearsal's three raw artifact hashes and return outputs."""
    supplied = {
        "schema_fingerprint_sha256": (schema_fingerprint_bytes, expected_fingerprint_sha256),
        "schema_archive_sha256": (schema_archive_bytes, expected_archive_sha256),
    }
    for field, (value, expected) in supplied.items():
        if not isinstance(value, bytes) or not value:
            raise ValueError(f"Artifact bytes required for {field}")
        if not isinstance(expected, str) or not re.fullmatch(r"[0-9a-f]{64}", expected):
            raise ValueError(f"Invalid expected digest for {field}")
        actual = hashlib.sha256(value).hexdigest()
        if not hmac.compare_digest(actual, expected):
            raise ValueError(f"Artifact digest mismatch: {field}")
    raw_ledger_digest = hashlib.sha256(migration_ledger_bytes).hexdigest()
    if not hmac.compare_digest(raw_ledger_digest, expected_ledger_bytes_sha256):
        raise ValueError("Artifact digest mismatch: migration_ledger_bytes_sha256")
    try:
        ledger = json.loads(migration_ledger_bytes)
        if not isinstance(ledger, dict) or "migrations" not in ledger:
            raise ValueError("ledger envelope fields are incomplete or unexpected")
        migrations = ledger["migrations"]
        if not isinstance(migrations, list):
            raise ValueError("migration ledger rows are missing")
        rows = []
        for item in migrations:
            if not isinstance(item, dict) or set(item) != {"version", "name"}:
                raise ValueError("migration ledger row fields are incomplete or unexpected")
            version = item["version"]
            name = item["name"]
            if not isinstance(version, str) or not version or not isinstance(name, str) or not name:
                raise ValueError("migration ledger row is malformed")
            rows.append((version, name))
        if len({version for version, _name in rows}) != len(rows):
            raise ValueError("migration ledger contains duplicate versions")
    except (UnicodeDecodeError, json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
        raise ValueError("Migration ledger raw bytes are malformed") from exc
    if expected_migration_count is not None:
        if type(expected_migration_count) is not int or expected_migration_count < 1:
            raise ValueError("Expected migration ledger count is invalid")
        if len(rows) != expected_migration_count:
            raise ValueError("Migration ledger count differs from the approved baseline")
    canonical = hashlib.sha256(_canonical_ledger_bytes(rows)).hexdigest()
    if not hmac.compare_digest(canonical, expected_ledger_sha256):
        raise ValueError("Canonical migration ledger digest mismatch")
    return {
        **{field: expected for field, (_value, expected) in supplied.items()},
        "migration_ledger_sha256": canonical,
        "migration_ledger_bytes_sha256": raw_ledger_digest,
    }


def validate_authenticated_rehearsal_attestation(
    attestation,
    *,
    application_commit,
    controller_commit,
    project_ref,
    fingerprint_sha256,
    ledger_sha256,
    ledger_bytes_sha256,
    migration_sha256,
    now=None,
):
    """Validate the hash-only attestation carried by an authenticated ZIP.

    This validates claims only. The caller must first authenticate the GitHub
    run, workflow source, ZIP digest, and exact JSON member. It does not
    recompute the three source-byte hashes because the contract intentionally
    does not retain raw schema material.
    """
    required = APPLICATION_REQUIRED_FIELDS
    if not isinstance(attestation, dict) or set(attestation) != required:
        raise ValueError("Incomplete or unexpected schema-reader attestation fields")

    expected = {
        "format": "clasflo-schema-reader-rehearsal/v1",
        "project_ref": project_ref,
        "application_commit": application_commit,
        "controller_commit": controller_commit,
        "migration_sha256": migration_sha256,
        "historical_sql_sha256": EXPECTED_DIGEST,
        "schema_fingerprint_sha256": fingerprint_sha256,
        "migration_ledger_sha256": ledger_sha256,
        "migration_ledger_bytes_sha256": ledger_bytes_sha256,
    }
    if not isinstance(controller_commit, str) or not re.fullmatch(
        r"[0-9a-f]{40}", controller_commit
    ):
        raise ValueError("Invalid authenticated controller commit")
    for key, value in expected.items():
        if attestation.get(key) != value:
            raise ValueError(f"Authenticated attestation mismatch: {key}")

    if not isinstance(attestation["schema_archive_sha256"], str) or not re.fullmatch(
        r"[0-9a-f]{64}", attestation["schema_archive_sha256"]
    ):
        raise ValueError("Invalid attested schema archive digest")

    checks = attestation["checks"]
    if not isinstance(checks, dict) or set(checks) != set(REQUIRED_CHECKS):
        raise ValueError("Incomplete schema-reader attestation checks")
    for key, value in REQUIRED_CHECKS.items():
        if checks[key] is not value:
            raise ValueError(f"Schema-reader attestation check failed: {key}")

    removed = attestation["public_execute_removed"]
    if (
        not isinstance(removed, list)
        or len(removed) != len(EXPECTED_REMOVALS)
        or not all(isinstance(item, str) for item in removed)
        or set(removed) != EXPECTED_REMOVALS
    ):
        raise ValueError("Unexpected attested PUBLIC permission changes")

    for key in APPLICATION_HASH_FIELDS:
        if not isinstance(attestation[key], str) or not re.fullmatch(
            r"[0-9a-f]{64}", attestation[key]
        ):
            raise ValueError(f"Invalid attested digest: {key}")

    now = now or datetime.now(timezone.utc)
    captured = timestamp(attestation["captured_at"])
    completed = timestamp(attestation["completed_at"])
    if not captured <= completed <= now:
        raise ValueError("Invalid schema-reader attestation chronology")
    if (now - captured).total_seconds() > MAX_AGE_SECONDS:
        raise ValueError("Schema-reader attestation is stale")

    return {
        "attestation_valid": True,
        "digests_attested_by_authenticated_workflow": True,
        "raw_schema_bytes_retained": False,
        "artifact_authenticated": False,
        "historical_reconciliation_approved": False,
        "production_execution_authorized": False,
    }


def validate_raw_byte_verifier_record(
    record,
    *,
    controller_repository,
    controller_commit,
    verifier_source_sha256,
    application_commit,
    project_ref,
    fingerprint_sha256,
    ledger_sha256,
    ledger_bytes_sha256,
    archive_sha256,
    transport_bundle_sha256,
    now=None,
):
    """Validate the producer's success-gated record for raw-byte verification.

    The authenticated producer creates this record only after invoking the
    pinned verifier with the actual bytes. It records execution evidence from
    the workflow, not independent proof against a malicious producer.
    """
    if not isinstance(record, dict) or set(record) != VERIFIER_FIELDS:
        raise ValueError("Incomplete or unexpected raw-byte verifier record")
    expected = {
        "verifier_id": VERIFIER_ID,
        "controller_repository": controller_repository,
        "controller_commit": controller_commit,
        "application_commit": application_commit,
        "project_ref": project_ref,
        "schema_fingerprint_sha256": fingerprint_sha256,
        "migration_ledger_sha256": ledger_sha256,
        "migration_ledger_bytes_sha256": ledger_bytes_sha256,
        "schema_archive_sha256": archive_sha256,
        "exit_code": 0,
    }
    for key, value in expected.items():
        if record.get(key) != value:
            raise ValueError(f"Raw-byte verifier record mismatch: {key}")
    if controller_repository != "scafeomar-del/clasflo-release-controller":
        raise ValueError("Unexpected raw-byte verifier repository")
    if not isinstance(controller_commit, str) or not re.fullmatch(r"[0-9a-f]{40}", controller_commit):
        raise ValueError("Invalid raw-byte verifier controller commit")
    for key in ("verifier_source_sha256", "schema_fingerprint_sha256", "migration_ledger_sha256", "migration_ledger_bytes_sha256", "schema_archive_sha256"):
        if not isinstance(record.get(key), str) or not re.fullmatch(r"[0-9a-f]{64}", record[key]):
            raise ValueError(f"Invalid raw-byte verifier digest: {key}")
    if not isinstance(record["transport_bundle_sha256"], str) or not re.fullmatch(
        r"[0-9a-f]{64}", record["transport_bundle_sha256"]
    ):
        raise ValueError("Invalid raw-byte verifier transport bundle digest")
    if record["transport_bundle_sha256"] != transport_bundle_sha256:
        raise ValueError("Raw-byte verifier transport bundle digest differs from the rehearsal manifest")
    if record["verifier_source_sha256"] != verifier_source_sha256:
        raise ValueError("Raw-byte verifier source digest differs from the pinned controller source")
    executed = timestamp(record["executed_at"])
    now = now or datetime.now(timezone.utc)
    if not executed <= now or (now - executed).total_seconds() > MAX_AGE_SECONDS:
        raise ValueError("Raw-byte verifier execution time is stale or in the future")
    return {
        "raw_byte_verifier_executed": True,
        "raw_byte_digests_recomputed_by_trusted_producer": True,
        "consumer_recomputed_raw_bytes": False,
        "production_execution_authorized": False,
    }
