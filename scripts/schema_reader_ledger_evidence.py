"""Authenticate one metadata-ledger capture artifact through GitHub APIs."""

import hashlib
import io
import json
import re
import zipfile
from datetime import datetime, timezone

from release_controller import _github_get_bytes, _github_get_json
from schema_reader_access import (
    OWNER_ACTOR_ID,
    REPOSITORY,
    REPOSITORY_ID,
    SUPABASE_PROJECT_REF,
    validate_access_policy,
)
from schema_reader_metadata_capture import QUERY_DESCRIPTION


WORKFLOW_PATH = ".github/workflows/schema-metadata-capture.yml"
ARTIFACT_PATH = "schema-metadata-ledger.json"
SHA40 = re.compile(r"^[0-9a-f]{40}$")
SHA256 = re.compile(r"^[0-9a-f]{64}$")
MAX_AGE_SECONDS = 86400
FIELDS = {
    "format", "repository", "repository_id", "project_ref", "workflow_path",
    "workflow_sha", "controller_commit", "workflow_run_id", "workflow_run_attempt", "actor_id",
    "environment", "gcp_project", "gcp_service_account", "secret_reference",
    "database_role", "database_host", "database_name", "query_description",
    "metadata_only_capture", "student_rows_read", "application_rows_read",
    "database_mutations", "migration_history_changed", "deployment_authorized",
    "workflow_file_sha256", "guard_sql_sha256", "capture_script_sha256",
    "access_module_sha256", "policy_sha256",
    "captured_at_utc", "migration_count", "ledger_sha256",
    "raw_psql_output_sha256", "raw_psql_output", "migrations",
}


def _unique_json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError("Ledger evidence contains duplicate JSON fields")
            result[key] = value
        return result

    return json.loads(raw, object_pairs_hook=pairs)


def validate_ledger_manifest(manifest, *, policy, workflow_sha, run_id,
                             run_attempt=1, now=None):
    role, reference, service_account = validate_access_policy(policy)
    if not isinstance(manifest, dict) or set(manifest) != FIELDS:
        raise ValueError("Metadata ledger evidence fields are incomplete or unexpected")
    expected = {
        "format": "clasflo-metadata-ledger-capture/v1",
        "repository": REPOSITORY,
        "repository_id": REPOSITORY_ID,
        "project_ref": SUPABASE_PROJECT_REF,
        "workflow_path": WORKFLOW_PATH,
        "workflow_sha": workflow_sha,
        "controller_commit": policy["approved_controller_sha"],
        "workflow_run_id": str(run_id),
        "workflow_run_attempt": str(run_attempt),
        "actor_id": OWNER_ACTOR_ID,
        "environment": "clasflo-production-metadata",
        "gcp_project": "clasflo-production-20261128",
        "query_description": QUERY_DESCRIPTION,
        "metadata_only_capture": True,
        "student_rows_read": False,
        "application_rows_read": False,
        "database_mutations": False,
        "migration_history_changed": False,
        "deployment_authorized": False,
        "gcp_service_account": service_account,
        "secret_reference": reference,
        "database_role": role,
        "database_host": policy["expected_database_host"],
        "database_name": policy["expected_database_name"],
    }
    for key, value in expected.items():
        if manifest.get(key) != value:
            raise ValueError(f"Metadata ledger evidence mismatch: {key}")
    for key in ("metadata_only_capture", "student_rows_read", "application_rows_read",
                "database_mutations", "migration_history_changed", "deployment_authorized"):
        if type(manifest.get(key)) is not bool:
            raise ValueError(f"Metadata ledger safety marker is invalid: {key}")
    if not SHA40.fullmatch(workflow_sha or ""):
        raise ValueError("Metadata ledger workflow SHA is invalid")
    for key in ("ledger_sha256", "raw_psql_output_sha256", "workflow_file_sha256",
                "guard_sql_sha256", "capture_script_sha256", "access_module_sha256",
                "policy_sha256"):
        if not isinstance(manifest.get(key), str) or not SHA256.fullmatch(manifest[key]):
            raise ValueError(f"Metadata ledger digest is invalid: {key}")
    raw_output = manifest.get("raw_psql_output")
    if (not isinstance(raw_output, str)
            or hashlib.sha256(raw_output.encode()).hexdigest() != manifest["raw_psql_output_sha256"]
            or "metadata_role_guard=PASS" not in raw_output):
        raise ValueError("Metadata ledger raw output digest or guard marker is invalid")
    migrations = manifest.get("migrations")
    count = manifest.get("migration_count")
    if not isinstance(migrations, list) or type(count) is not int or count != len(migrations):
        raise ValueError("Metadata ledger count does not match its rows")
    previous = None
    for row in migrations:
        if (not isinstance(row, dict) or set(row) != {"version", "name"}
                or not isinstance(row["version"], str)
                or (row["name"] is not None and not isinstance(row["name"], str))):
            raise ValueError("Metadata ledger row is invalid")
        key = (row["version"], row["name"] or "")
        if previous is not None and key < previous:
            raise ValueError("Metadata ledger rows are not ordered")
        previous = key
    canonical = json.dumps(
        {"migration_count": count, "migrations": migrations},
        sort_keys=True, separators=(",", ":"),
    ).encode()
    if hashlib.sha256(canonical).hexdigest() != manifest["ledger_sha256"]:
        raise ValueError("Metadata ledger digest does not match rows")
    raw_ledgers = []
    for line in raw_output.splitlines():
        try:
            parsed = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(parsed, dict) and set(parsed) == {"migration_count", "migrations"}:
            raw_ledgers.append(parsed)
    if raw_ledgers != [{"migration_count": count, "migrations": migrations}]:
        raise ValueError("Raw PostgreSQL output does not match the ledger fields")
    try:
        captured = datetime.fromisoformat(manifest["captured_at_utc"].replace("Z", "+00:00"))
    except (AttributeError, TypeError, ValueError) as exc:
        raise ValueError("Metadata ledger timestamp is invalid") from exc
    if captured.tzinfo is None:
        raise ValueError("Metadata ledger timestamp requires timezone")
    now = now or datetime.now(timezone.utc)
    if captured > now or (now - captured).total_seconds() > MAX_AGE_SECONDS:
        raise ValueError("Metadata ledger evidence is stale or future-dated")
    return {"manifest_valid": True, "artifact_authenticated": False}


def authenticate_ledger_artifact(provenance, *, github_token, policy,
                                 now=None, get_json=_github_get_json,
                                 get_bytes=_github_get_bytes):
    """Verify workflow run, owner, immutable artifact, and capture manifest."""
    fields = {
        "run_id", "run_attempt", "workflow_id", "workflow_path", "workflow_sha",
        "repository_id", "actor_id", "artifact_id", "artifact_name",
        "artifact_digest",
    }
    if not isinstance(provenance, dict) or set(provenance) != fields:
        raise ValueError("Metadata ledger provenance is incomplete or unexpected")
    for key in ("run_id", "workflow_id", "repository_id", "actor_id", "artifact_id"):
        if type(provenance[key]) is not int or provenance[key] < 1:
            raise ValueError(f"Metadata ledger provenance is invalid: {key}")
    _, _, _ = validate_access_policy(policy)
    approved_workflow_sha = policy["approved_workflow_sha"]
    if (provenance["run_attempt"] != 1
            or provenance["repository_id"] != int(REPOSITORY_ID)
            or provenance["actor_id"] != int(OWNER_ACTOR_ID)
            or provenance["workflow_path"] != WORKFLOW_PATH
            or provenance["workflow_sha"] != approved_workflow_sha
            or not SHA40.fullmatch(approved_workflow_sha or "")
            or provenance["artifact_name"] != f"clasflo-metadata-ledger-{provenance['run_id']}-1"
            or not re.fullmatch(r"sha256:[0-9a-f]{64}", provenance["artifact_digest"] or "")):
        raise ValueError("Metadata ledger provenance binding is invalid")
    if not isinstance(github_token, str) or not github_token:
        raise ValueError("Authenticated GitHub access is required")

    api = "https://api.github.com"
    run = get_json(
        f"{api}/repos/{REPOSITORY}/actions/runs/{provenance['run_id']}", github_token
    )
    expected_run = {
        "id": provenance["run_id"],
        "run_attempt": 1,
        "workflow_id": provenance["workflow_id"],
        "path": WORKFLOW_PATH,
        "head_sha": approved_workflow_sha,
        "event": "workflow_dispatch",
        "status": "completed",
        "conclusion": "success",
        "head_branch": "main",
    }
    for key, value in expected_run.items():
        if run.get(key) != value:
            raise ValueError(f"Authenticated metadata capture run mismatch: {key}")
    if (str(run.get("repository", {}).get("id", "")) != REPOSITORY_ID
            or str(run.get("actor", {}).get("id", "")) != OWNER_ACTOR_ID):
        raise ValueError("Authenticated metadata capture actor or repository mismatch")

    artifacts = get_json(
        f"{api}/repos/{REPOSITORY}/actions/runs/{provenance['run_id']}/artifacts",
        github_token,
    ).get("artifacts", [])
    matching = [item for item in artifacts if item.get("id") == provenance["artifact_id"]]
    if len(matching) != 1:
        raise ValueError("Metadata ledger artifact is missing or ambiguous")
    artifact = matching[0]
    if (artifact.get("name") != provenance["artifact_name"]
            or artifact.get("expired") is not False
            or artifact.get("digest") != provenance["artifact_digest"]
            or artifact.get("workflow_run", {}).get("id") != provenance["run_id"]):
        raise ValueError("Metadata ledger artifact provenance mismatch")
    archive = get_bytes(artifact["archive_download_url"], github_token)
    if hashlib.sha256(archive).hexdigest() != provenance["artifact_digest"].removeprefix("sha256:"):
        raise ValueError("Metadata ledger archive digest mismatch")
    try:
        with zipfile.ZipFile(io.BytesIO(archive)) as bundle:
            if bundle.namelist() != [ARTIFACT_PATH]:
                raise ValueError("Metadata ledger artifact file set is unexpected")
            manifest = _unique_json(bundle.read(ARTIFACT_PATH))
    except (OSError, zipfile.BadZipFile, KeyError) as exc:
        raise ValueError("Metadata ledger artifact archive is invalid") from exc
    result = validate_ledger_manifest(
        manifest, policy=policy, workflow_sha=approved_workflow_sha,
        run_id=provenance["run_id"], run_attempt=1, now=now,
    )
    source_root = (
        "https://raw.githubusercontent.com/scafeomar-del/"
        f"clasflo-release-controller/{policy['approved_controller_sha']}/scripts/"
    )
    for path, field in (
        ("schema_reader_metadata_capture.py", "capture_script_sha256"),
        ("schema_reader_access.py", "access_module_sha256"),
        ("schema_reader_metadata_access_guard.sql", "guard_sql_sha256"),
        ("schema_reader_access_policy.json", "policy_sha256"),
    ):
        source = get_bytes(source_root + path, github_token)
        if hashlib.sha256(source).hexdigest() != manifest[field]:
            raise ValueError(f"Metadata ledger source checksum mismatch: {path}")
    workflow_source = get_bytes(
        "https://raw.githubusercontent.com/scafeomar-del/ClasFlo/"
        f"{approved_workflow_sha}/{WORKFLOW_PATH}", github_token,
    )
    if hashlib.sha256(workflow_source).hexdigest() != manifest["workflow_file_sha256"]:
        raise ValueError("Metadata capture workflow checksum mismatch")
    return {**result, "artifact_authenticated": True,
            "run_id": provenance["run_id"],
            "artifact_id": provenance["artifact_id"]}
