"""Fail-closed bindings for a future metadata-only capture.

This module never calls Google Cloud or PostgreSQL. The pending checked-in
policy prevents production use until a reviewer-approved workflow, identity,
credential reference, database role, and endpoint are recorded.
"""

import re
import json
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit


REPOSITORY = "scafeomar-del/ClasFlo"
REPOSITORY_ID = "1222379658"
OWNER_ACTOR_ID = "279347726"
GCP_PROJECT_ID = "clasflo-production-20261128"
GCP_PROJECT_NUMBER = "290006154440"
SUPABASE_PROJECT_REF = "fthjzzfajbcaisxfufju"
WIF_PROVIDER = (
    "projects/290006154440/locations/global/workloadIdentityPools/"
    "clasflo-github-preflight/providers/clasflo-preflight"
)
WORKFLOW_REF = (
    "scafeomar-del/ClasFlo/.github/workflows/"
    "schema-metadata-capture.yml@refs/heads/main"
)
ENVIRONMENT = "clasflo-production-metadata"
URL_VARIABLE = "CLASFLO_METADATA_DATABASE_URL"
CREDENTIAL_REFERENCE_VARIABLE = "CLASFLO_METADATA_CREDENTIAL_REF"
ROLE_RE = re.compile(r"^[a-z_][a-z0-9_$]{0,62}$")
SA_RE = re.compile(
    r"^[a-z][a-z0-9-]{4,28}[a-z0-9]@clasflo-production-20261128\.iam\.gserviceaccount\.com$"
)
SECRET_REFERENCE_RE = re.compile(
    r"^projects/290006154440/secrets/[a-z][a-z0-9_-]{0,62}/versions/[1-9][0-9]*$"
)
SHA40 = re.compile(r"^[0-9a-f]{40}$")


class AccessPolicyError(ValueError):
    """Raised when reviewed access policy or runtime binding is incomplete."""


def validate_access_policy(policy):
    """Return approved role, endpoint and immutable secret reference."""
    required = {
        "format", "review_status", "expected_database_role",
        "expected_database_host", "expected_database_name",
        "credential_reference", "expected_service_account",
        "expected_oidc_subject", "environment", "reviewer_identity",
        "reviewed_at_utc", "approved_workflow_sha", "approved_controller_sha",
    }
    if not isinstance(policy, dict) or set(policy) != required:
        raise AccessPolicyError("metadata access policy fields are incomplete")
    if policy.get("format") != "clasflo-metadata-capture-access/v2":
        raise AccessPolicyError("metadata access policy format is unexpected")
    if policy.get("review_status") != "qualified_review_approved":
        raise AccessPolicyError("qualified metadata access review is not recorded")
    role = policy.get("expected_database_role")
    if not isinstance(role, str) or not ROLE_RE.fullmatch(role):
        raise AccessPolicyError("approved metadata login is missing or invalid")
    for field in ("expected_database_host", "expected_database_name"):
        if not isinstance(policy.get(field), str) or not policy[field].strip():
            raise AccessPolicyError(f"approved database field is missing: {field}")
    reference = policy.get("credential_reference")
    if not isinstance(reference, str) or not SECRET_REFERENCE_RE.fullmatch(reference):
        raise AccessPolicyError("approved immutable Secret Manager version is missing or invalid")
    service_account = policy.get("expected_service_account")
    if not isinstance(service_account, str) or not SA_RE.fullmatch(service_account):
        raise AccessPolicyError("approved least-privilege service account is missing or invalid")
    if not isinstance(policy.get("expected_oidc_subject"), str) or not policy["expected_oidc_subject"].strip():
        raise AccessPolicyError("approved OIDC subject condition is missing")
    if policy.get("environment") != ENVIRONMENT:
        raise AccessPolicyError("metadata credential environment is unexpected")
    for key in ("reviewer_identity", "reviewed_at_utc"):
        if not isinstance(policy.get(key), str) or not policy[key].strip():
            raise AccessPolicyError(f"qualified review field is missing: {key}")
    if not isinstance(policy.get("approved_workflow_sha"), str) or not SHA40.fullmatch(
        policy["approved_workflow_sha"]
    ):
        raise AccessPolicyError("approved metadata workflow SHA is missing")
    if not isinstance(policy.get("approved_controller_sha"), str) or not SHA40.fullmatch(
        policy["approved_controller_sha"]
    ):
        raise AccessPolicyError("approved controller SHA is missing")
    return role, reference, service_account


def validate_oidc_claims(policy, claims):
    """Bind the job to its authenticated GitHub OIDC claims.

    Signature validation is performed by the Google WIF token exchange. The
    workflow must exchange this same token before reading the approved secret.
    """
    _, _, service_account = validate_access_policy(policy)
    if not isinstance(claims, dict):
        raise AccessPolicyError("GitHub OIDC claims are missing")
    expected = {
        "iss": "https://token.actions.githubusercontent.com",
        "aud": f"https://github.com/{REPOSITORY}",
        "repository": REPOSITORY,
        "repository_id": REPOSITORY_ID,
        "repository_owner_id": OWNER_ACTOR_ID,
        "actor_id": OWNER_ACTOR_ID,
        "ref": "refs/heads/main",
        "event_name": "workflow_dispatch",
        "workflow_ref": WORKFLOW_REF,
        "environment": ENVIRONMENT,
        "sha": policy["approved_workflow_sha"],
        "sub": policy["expected_oidc_subject"],
    }
    for key, value in expected.items():
        if str(claims.get(key, "")) != value:
            raise AccessPolicyError(f"authenticated OIDC claim mismatch: {key}")
    return {
        "repository_id": REPOSITORY_ID,
        "workflow_ref": WORKFLOW_REF,
        "workflow_sha": policy["approved_workflow_sha"],
        "service_account": service_account,
        "environment": ENVIRONMENT,
    }


def verify_external_account_credential_config(path, request_url, request_token,
                                              service_account):
    """Require the Google auth action's WIF config, never a service-account key."""
    try:
        config = json.loads(Path(path).read_text(encoding="utf-8"))
    except Exception as exc:
        raise AccessPolicyError("Google WIF credential configuration is unavailable") from exc
    expected_audience = f"//iam.googleapis.com/{WIF_PROVIDER}"
    expected_impersonation = (
        "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/"
        f"{service_account}:generateAccessToken"
    )
    if (config.get("type") != "external_account"
            or config.get("audience") != expected_audience
            or config.get("subject_token_type") != "urn:ietf:params:oauth:token-type:jwt"
            or config.get("token_url") != "https://sts.googleapis.com/v1/token"
            or config.get("service_account_impersonation_url") != expected_impersonation):
        raise AccessPolicyError("Google credential file is not the reviewed WIF configuration")
    source = config.get("credential_source")
    if not isinstance(source, dict) or "file" in source:
        raise AccessPolicyError("Google WIF credential source is not GitHub OIDC")
    source_url = source.get("url")
    request_parts = urlsplit(request_url or "")
    source_parts = urlsplit(source_url or "")
    if (request_parts.scheme != "https" or not request_parts.hostname
            or source_parts.scheme != "https"
            or source_parts.hostname != request_parts.hostname
            or source_parts.path != request_parts.path
            or "idtoken" not in source_parts.path.lower()):
        raise AccessPolicyError("Google WIF credential source is not the GitHub OIDC endpoint")
    headers = source.get("headers")
    authorization = headers.get("Authorization") if isinstance(headers, dict) else None
    if not isinstance(authorization, str) or authorization != f"Bearer {request_token}":
        raise AccessPolicyError("Google WIF credential source bearer does not match GitHub context")
    fmt = source.get("format")
    if (not isinstance(fmt, dict) or fmt.get("type") != "json"
            or fmt.get("subject_token_field_name") != "value"):
        raise AccessPolicyError("Google WIF credential source token format is unexpected")
    return True


def validate_runtime_context(policy, environment, claims, active_service_account=None):
    """Validate all pre-secret workflow and GCP identity bindings."""
    role, reference, service_account = validate_access_policy(policy)
    validate_oidc_claims(policy, claims)
    if not isinstance(environment, dict):
        raise AccessPolicyError("capture runtime environment is missing")
    required = {
        "GITHUB_REPOSITORY", "GITHUB_REF", "GITHUB_SHA",
        "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT",
        "CLASFLO_CONTROLLER_SHA",
        "GITHUB_ENVIRONMENT", "GOOGLE_CLOUD_PROJECT",
        "GOOGLE_WORKLOAD_IDENTITY_PROVIDER",
    }
    if not required.issubset(environment):
        raise AccessPolicyError("capture runtime binding is incomplete")
    expected = {
        "GITHUB_REPOSITORY": REPOSITORY,
        "GITHUB_REF": "refs/heads/main",
        "GITHUB_SHA": policy["approved_workflow_sha"],
        "CLASFLO_CONTROLLER_SHA": policy["approved_controller_sha"],
        "GITHUB_ENVIRONMENT": ENVIRONMENT,
        "GOOGLE_CLOUD_PROJECT": GCP_PROJECT_ID,
        "GOOGLE_WORKLOAD_IDENTITY_PROVIDER": WIF_PROVIDER,
    }
    for key, value in expected.items():
        if environment.get(key) != value:
            raise AccessPolicyError(f"capture runtime binding mismatch: {key}")
    if not environment.get("GITHUB_RUN_ID") or environment.get("GITHUB_RUN_ATTEMPT") != "1":
        raise AccessPolicyError("metadata capture must be one non-rerun workflow attempt")
    if active_service_account is not None and active_service_account != service_account:
        raise AccessPolicyError("active Google service account differs from reviewed identity")
    return {
        "approved_role": role,
        "credential_reference": reference,
        "service_account": service_account,
        "wif_provider": WIF_PROVIDER,
        "workflow_sha": policy["approved_workflow_sha"],
    }


def validate_runtime_binding(policy, environment, claims, active_service_account):
    """Bind claims, WIF identity, immutable secret version, and DB URL."""
    binding = validate_runtime_context(
        policy, environment, claims, active_service_account
    )
    role = binding["approved_role"]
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
    if query.get("sslmode", [""])[0] != "verify-full":
        raise AccessPolicyError("database URL must require hostname-verified TLS")
    if not parsed.hostname or not parsed.path or parsed.path == "/":
        raise AccessPolicyError("database URL host or database name is missing")
    return {
        **binding,
    }
