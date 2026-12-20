"""Fail-closed access policy checks for a migration-metadata capture.

This module never connects to a database and never authorizes production use.
The policy remains pending until an independent qualified reviewer records the
exact login, protected credential reference, and approval identity.
"""

import re
from urllib.parse import parse_qs, unquote, urlsplit


REPOSITORY = "scafeomar-del/clasflo-release-controller"
OWNER_ACTOR_ID = "279347726"
ENVIRONMENT = "clasflo-production-metadata"
GCP_PROJECT_ID = "clasflo-production-20261128"
GCP_SERVICE_ACCOUNT = (
    "clasflo-github-preflight@clasflo-production-20261128.iam.gserviceaccount.com"
)
URL_VARIABLE = "CLASFLO_METADATA_DATABASE_URL"
CREDENTIAL_REFERENCE_VARIABLE = "CLASFLO_METADATA_CREDENTIAL_REF"
ROLE_RE = re.compile(r"^[a-z_][a-z0-9_$]{0,62}$")
SECRET_REFERENCE_RE = re.compile(
    r"^gcp_secret_manager:projects/290006154440/secrets/"
    r"[a-z][a-z0-9_-]{0,62}/versions/[1-9][0-9]*$"
)


class AccessPolicyError(ValueError):
    """Raised when reviewed access policy or runtime binding is incomplete."""


def validate_access_policy(policy):
    """Return the approved role and credential reference, or fail closed."""
    required = {
        "format", "review_status", "expected_database_role",
        "expected_database_host", "expected_database_name",
        "credential_reference", "environment", "reviewer_identity",
        "reviewed_at_utc", "approved_workflow_sha",
    }
    if not isinstance(policy, dict) or set(policy) != required:
        raise AccessPolicyError("metadata access policy fields are incomplete")
    if policy.get("format") != "clasflo-metadata-capture-access/v1":
        raise AccessPolicyError("metadata access policy format is unexpected")
    if policy.get("review_status") != "qualified_review_approved":
        raise AccessPolicyError("qualified metadata access review is not recorded")
    role = policy.get("expected_database_role")
    if not isinstance(role, str) or not ROLE_RE.fullmatch(role):
        raise AccessPolicyError("approved metadata login is missing or invalid")
    if (not isinstance(policy.get("expected_database_host"), str)
            or not policy["expected_database_host"]
            or not isinstance(policy.get("expected_database_name"), str)
            or not policy["expected_database_name"]):
        raise AccessPolicyError("approved database endpoint is missing")
    reference = policy.get("credential_reference")
    if not isinstance(reference, str) or not SECRET_REFERENCE_RE.fullmatch(reference):
        raise AccessPolicyError("approved immutable GCP Secret Manager path is missing or invalid")
    if policy.get("environment") != ENVIRONMENT:
        raise AccessPolicyError("metadata credential environment is unexpected")
    for key in ("reviewer_identity", "reviewed_at_utc"):
        if not isinstance(policy.get(key), str) or not policy[key].strip():
            raise AccessPolicyError(f"qualified review field is missing: {key}")
    if not isinstance(policy.get("approved_workflow_sha"), str) or not re.fullmatch(
        r"[0-9a-f]{40}", policy["approved_workflow_sha"]
    ):
        raise AccessPolicyError("approved metadata workflow SHA is missing")
    return role, reference


def validate_runtime_binding(policy, environment):
    """Bind a protected main-branch run to the approved role and credential."""
    role, reference = validate_access_policy(policy)
    if not isinstance(environment, dict):
        raise AccessPolicyError("capture runtime environment is missing")
    required = {
        "GITHUB_ACTIONS", "GITHUB_REPOSITORY", "GITHUB_REF",
        "GITHUB_ACTOR_ID", "GITHUB_ENVIRONMENT", "GITHUB_WORKFLOW_SHA",
        "GOOGLE_CLOUD_PROJECT", "GOOGLE_SERVICE_ACCOUNT_EMAIL",
        CREDENTIAL_REFERENCE_VARIABLE, URL_VARIABLE,
    }
    if not required.issubset(environment):
        raise AccessPolicyError("capture runtime binding is incomplete")
    expected = {
        "GITHUB_ACTIONS": "true",
        "GITHUB_REPOSITORY": REPOSITORY,
        "GITHUB_REF": "refs/heads/main",
        "GITHUB_ACTOR_ID": OWNER_ACTOR_ID,
        "GITHUB_ENVIRONMENT": ENVIRONMENT,
        "GITHUB_WORKFLOW_SHA": policy["approved_workflow_sha"],
        "GOOGLE_CLOUD_PROJECT": GCP_PROJECT_ID,
        "GOOGLE_SERVICE_ACCOUNT_EMAIL": GCP_SERVICE_ACCOUNT,
        CREDENTIAL_REFERENCE_VARIABLE: reference,
    }
    for key, value in expected.items():
        if environment.get(key) != value:
            raise AccessPolicyError(f"capture runtime binding mismatch: {key}")
    database_url = environment.get(URL_VARIABLE)
    if not isinstance(database_url, str) or not database_url:
        raise AccessPolicyError("approved database credential is unavailable")
    parsed = urlsplit(database_url)
    if parsed.scheme not in {"postgres", "postgresql"}:
        raise AccessPolicyError("approved credential is not a PostgreSQL URL")
    if unquote(parsed.username or "") != role:
        raise AccessPolicyError("database URL login differs from the approved role")
    if (parsed.hostname != policy["expected_database_host"]
            or unquote(parsed.path.lstrip("/")) != policy["expected_database_name"]):
        raise AccessPolicyError("database URL endpoint differs from the approved target")
    query = parse_qs(parsed.query, keep_blank_values=True)
    sslmode = query.get("sslmode", [""])[0]
    if sslmode not in {"verify-ca", "verify-full"}:
        raise AccessPolicyError("database URL must require verified TLS")
    if not parsed.hostname or not parsed.path or parsed.path == "/":
        raise AccessPolicyError("database URL host or database name is missing")
    return {
        "approved_role": role,
        "credential_reference": reference,
        "workflow_sha": policy["approved_workflow_sha"],
    }
