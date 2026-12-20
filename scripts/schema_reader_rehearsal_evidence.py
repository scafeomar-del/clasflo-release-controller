"""Validate and authenticate recovery rehearsal evidence.

This module does not authorize production execution or
connect to a database.
"""

import hashlib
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
