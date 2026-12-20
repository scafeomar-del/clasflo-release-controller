"""Execution gate and artifact writer for a future metadata-only capture.

The checked-in policy is pending qualified review. Running this script with
that policy exits before any Google Cloud or PostgreSQL subprocess is called.
"""

import hashlib
import json
import os
import subprocess
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

from schema_reader_access import (
    GCP_PROJECT_NUMBER,
    REPOSITORY,
    SUPABASE_PROJECT_REF,
    URL_VARIABLE,
    AccessPolicyError,
    validate_access_policy,
    validate_oidc_claims,
    validate_runtime_context,
    validate_runtime_binding,
    verify_external_account_credential_config,
)


WORKFLOW_PATH = ".github/workflows/schema-metadata-capture.yml"
ARTIFACT_FILE = "schema-metadata-ledger.json"
POLICY_PATH = Path(__file__).with_name("schema_reader_access_policy.json")
QUERY_DESCRIPTION = (
    "SELECT json_build_object('migration_count', count(version), 'migrations', "
    "COALESCE(json_agg(json_build_object('version', version, 'name', name) "
    "ORDER BY version, name), '[]'::json))::text FROM "
    "supabase_migrations.schema_migrations"
)


def request_oidc_claims(environment, opener=urllib.request.urlopen):
    """Request and decode the current GitHub OIDC claims without logging JWT."""
    url = environment.get("ACTIONS_ID_TOKEN_REQUEST_URL")
    bearer = environment.get("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
    if not url or not bearer:
        raise AccessPolicyError("GitHub OIDC token request context is unavailable")
    parts = urllib.parse.urlsplit(url)
    query = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
    query = [(key, value) for key, value in query if key != "audience"]
    query.append(("audience", f"https://github.com/{REPOSITORY}"))
    request = urllib.request.Request(
        urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path,
                                urllib.parse.urlencode(query), parts.fragment)),
        headers={"Authorization": f"bearer {bearer}"},
    )
    try:
        with opener(request, timeout=10) as response:
            token_response = json.load(response)
    except Exception as exc:  # Avoid exposing request/credential details.
        raise AccessPolicyError("GitHub OIDC token request failed") from exc
    token = token_response.get("value") if isinstance(token_response, dict) else None
    if not isinstance(token, str) or token.count(".") != 2:
        raise AccessPolicyError("GitHub OIDC provider returned an invalid token")
    try:
        import base64

        payload = token.split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(
            payload + "=" * (-len(payload) % 4)
        ))
    except Exception as exc:
        raise AccessPolicyError("GitHub OIDC token claims could not be decoded") from exc
    if not isinstance(claims, dict):
        raise AccessPolicyError("GitHub OIDC token claims have an invalid shape")
    return token, claims


def _run(command, *, environment, runner=subprocess.run, timeout=30):
    try:
        return runner(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=environment,
            check=False,
        )
    except Exception as exc:
        raise AccessPolicyError("A required local capture command failed") from exc


def _gcloud_environment(environment):
    """Exclude the GitHub OIDC request bearer token from child processes."""
    allowed = (
        "PATH", "HOME", "CLOUDSDK_CONFIG", "CLOUDSDK_ACTIVE_CONFIG_NAME",
        "CLOUDSDK_AUTH_CREDENTIAL_FILE_OVERRIDE", "GOOGLE_APPLICATION_CREDENTIALS",
        "CLOUDSDK_CORE_PROJECT",
    )
    return {key: environment[key] for key in allowed if environment.get(key)}


def _verify_checkout_sha(path, expected, label, *, environment, runner):
    result = _run(
        ["git", "-C", str(path), "rev-parse", "HEAD"],
        environment={key: environment[key] for key in ("PATH", "HOME") if environment.get(key)},
        runner=runner,
    )
    if result.returncode != 0 or result.stdout.strip() != expected:
        raise AccessPolicyError(f"Checked-out {label} revision differs from reviewed SHA")


def _approved_secret(policy, *, runner=subprocess.run, environment=None):
    reference = policy["credential_reference"]
    _, project_number, _, secret_name, _, version = reference.split("/")
    if project_number != GCP_PROJECT_NUMBER:
        raise AccessPolicyError("Secret Manager project number is unexpected")
    command = [
        "gcloud", "secrets", "versions", "access", version,
        "--secret", secret_name,
        "--project", "clasflo-production-20261128",
        "--quiet",
    ]
    result = _run(command, environment=_gcloud_environment(environment or os.environ), runner=runner)
    if result.returncode != 0 or not isinstance(result.stdout, str) or not result.stdout:
        raise AccessPolicyError("Approved Secret Manager version could not be read")
    return result.stdout.rstrip("\n")


def _approved_role(policy, *, runner=subprocess.run, environment=None):
    result = _run(
        ["gcloud", "auth", "list", "--filter=status:ACTIVE", "--format=value(account)"],
        environment=_gcloud_environment(environment or os.environ),
        runner=runner,
    )
    if result.returncode != 0:
        raise AccessPolicyError("Authenticated Google service account could not be verified")
    accounts = [line.strip() for line in result.stdout.splitlines() if line.strip()]
    if accounts != [policy["expected_service_account"]]:
        raise AccessPolicyError("Active Google service account differs from reviewed identity")
    return accounts[0]


def _parse_guard_output(stdout):
    if "metadata_role_guard=PASS" not in stdout:
        raise AccessPolicyError("PostgreSQL metadata privilege guard did not pass")
    payloads = []
    for line in stdout.splitlines():
        line = line.strip()
        if line.startswith("{") and line.endswith("}"):
            try:
                value = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(value, dict) and set(value) == {"migration_count", "migrations"}:
                payloads.append(value)
    if len(payloads) != 1:
        raise AccessPolicyError("PostgreSQL capture output is incomplete or ambiguous")
    ledger = payloads[0]
    rows = ledger["migrations"]
    if (type(ledger["migration_count"]) is not int or ledger["migration_count"] < 0
            or not isinstance(rows, list) or len(rows) != ledger["migration_count"]):
        raise AccessPolicyError("PostgreSQL ledger count does not match captured rows")
    for row in rows:
        if (not isinstance(row, dict) or set(row) != {"version", "name"}
                or not isinstance(row["version"], str)
                or (row["name"] is not None and not isinstance(row["name"], str))):
            raise AccessPolicyError("PostgreSQL ledger row has an invalid shape")
    return ledger


def capture_metadata(output_dir, environment=None, *, runner=subprocess.run):
    """Capture only approved version/name metadata after all bindings pass."""
    environment = dict(environment or os.environ)
    policy_file = Path(POLICY_PATH)
    try:
        policy_bytes = policy_file.read_bytes()
        policy = json.loads(policy_bytes)
    except Exception as exc:
        raise AccessPolicyError("Metadata access policy cannot be read") from exc
    validate_access_policy(policy)
    token, claims = request_oidc_claims(environment)
    if not token:
        raise AccessPolicyError("GitHub OIDC token is unavailable")
    validate_oidc_claims(policy, claims)
    validate_runtime_context(policy, environment, claims)
    workspace = environment.get("GITHUB_WORKSPACE")
    if not workspace:
        raise AccessPolicyError("GitHub workspace path is unavailable")
    _verify_checkout_sha(
        workspace, policy["approved_workflow_sha"], "application",
        environment=environment, runner=runner,
    )
    controller_root = Path(__file__).parents[1]
    _verify_checkout_sha(
        controller_root, policy["approved_controller_sha"], "controller",
        environment=environment, runner=runner,
    )
    workflow_file = Path(workspace) / WORKFLOW_PATH
    try:
        workflow_bytes = workflow_file.read_bytes()
    except OSError as exc:
        raise AccessPolicyError("Exact metadata capture workflow file is unavailable") from exc
    credential_config = environment.get("GOOGLE_APPLICATION_CREDENTIALS")
    if (not credential_config
            or environment.get("CLOUDSDK_AUTH_CREDENTIAL_FILE_OVERRIDE") != credential_config):
        raise AccessPolicyError("Google WIF credential file binding is missing")
    verify_external_account_credential_config(
        credential_config,
        environment.get("ACTIONS_ID_TOKEN_REQUEST_URL", ""),
        environment.get("ACTIONS_ID_TOKEN_REQUEST_TOKEN", ""),
        policy["expected_service_account"],
    )
    account = _approved_role(policy, runner=runner, environment=environment)
    validate_runtime_context(policy, environment, claims, account)
    credential = _approved_secret(policy, runner=runner, environment=environment)
    runtime = dict(environment)
    runtime[URL_VARIABLE] = credential
    binding = validate_runtime_binding(policy, runtime, claims, account)

    psql_environment = {
        "PATH": environment.get("PATH", "/usr/bin:/bin"),
        "HOME": environment.get("HOME", "/tmp"),
        "PGDATABASE": credential,
    }
    sql_path = Path(__file__).with_name("schema_reader_metadata_access_guard.sql")
    result = _run(
        ["psql", "-X", "--no-password", "--set", "ON_ERROR_STOP=1",
         "--set", f"approved_role={binding['approved_role']}",
         "--file", str(sql_path)],
        environment=psql_environment,
        runner=runner,
        timeout=90,
    )
    if result.returncode != 0:
        raise AccessPolicyError("PostgreSQL metadata guard or read failed")
    ledger = _parse_guard_output(result.stdout)
    canonical = json.dumps(ledger, sort_keys=True, separators=(",", ":")).encode()
    manifest = {
        "format": "clasflo-metadata-ledger-capture/v1",
        "repository": REPOSITORY,
        "repository_id": claims["repository_id"],
        "project_ref": SUPABASE_PROJECT_REF,
        "workflow_path": WORKFLOW_PATH,
        "workflow_sha": claims["sha"],
        "workflow_file_sha256": hashlib.sha256(workflow_bytes).hexdigest(),
        "controller_commit": policy["approved_controller_sha"],
        "workflow_run_id": environment.get("GITHUB_RUN_ID"),
        "workflow_run_attempt": environment.get("GITHUB_RUN_ATTEMPT"),
        "actor_id": claims["actor_id"],
        "environment": claims["environment"],
        "gcp_project": "clasflo-production-20261128",
        "gcp_service_account": account,
        "secret_reference": policy["credential_reference"],
        "database_role": binding["approved_role"],
        "database_host": policy["expected_database_host"],
        "database_name": policy["expected_database_name"],
        "metadata_only_capture": True,
        "student_rows_read": False,
        "application_rows_read": False,
        "database_mutations": False,
        "migration_history_changed": False,
        "deployment_authorized": False,
        "query_description": QUERY_DESCRIPTION,
        "guard_sql_sha256": hashlib.sha256(sql_path.read_bytes()).hexdigest(),
        "capture_script_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "access_module_sha256": hashlib.sha256(
            Path(__file__).with_name("schema_reader_access.py").read_bytes()
        ).hexdigest(),
        "policy_sha256": hashlib.sha256(policy_bytes).hexdigest(),
        "captured_at_utc": datetime.now(timezone.utc).isoformat(),
        "migration_count": ledger["migration_count"],
        "ledger_sha256": hashlib.sha256(canonical).hexdigest(),
        "raw_psql_output_sha256": hashlib.sha256(result.stdout.encode()).hexdigest(),
        "raw_psql_output": result.stdout,
        "migrations": ledger["migrations"],
    }
    if not manifest["workflow_run_id"] or manifest["workflow_run_attempt"] != "1":
        raise AccessPolicyError("Capture must be one non-rerun GitHub Actions attempt")
    destination = Path(output_dir)
    destination.mkdir(parents=True, exist_ok=True)
    target = destination / ARTIFACT_FILE
    temporary = target.with_suffix(".json.tmp")
    temporary.write_text(json.dumps(manifest, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    temporary.replace(target)
    return target


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser()
    parser.add_argument("--output-dir", required=True)
    args = parser.parse_args()
    try:
        created = capture_metadata(args.output_dir)
    except AccessPolicyError as exc:
        raise SystemExit(str(exc)) from exc
    print(f"Metadata ledger artifact created: {created.name}")
