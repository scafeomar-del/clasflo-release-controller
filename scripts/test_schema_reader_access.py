import json
import unittest
from pathlib import Path

from schema_reader_access import (
    AccessPolicyError,
    CREDENTIAL_REFERENCE_VARIABLE,
    ENVIRONMENT,
    GCP_PROJECT_ID,
    REPOSITORY,
    URL_VARIABLE,
    WIF_PROVIDER,
    WORKFLOW_REF,
    validate_access_policy,
    validate_oidc_claims,
    validate_runtime_binding,
)


def approved_policy():
    return {
        "format": "clasflo-metadata-capture-access/v2",
        "review_status": "qualified_review_approved",
        "expected_database_role": "clasflo_metadata_reader",
        "expected_database_host": "db.synthetic.example.test",
        "expected_database_name": "postgres",
        "credential_reference": "projects/290006154440/secrets/clasflo-metadata-db-url/versions/1",
        "expected_service_account": "clasflo-github-metadata@clasflo-production-20261128.iam.gserviceaccount.com",
        "expected_oidc_subject": "repo:scafeomar-del/ClasFlo:environment:clasflo-production-metadata",
        "environment": ENVIRONMENT,
        "reviewer_identity": "independent-reviewer-id",
        "reviewed_at_utc": "2026-12-20T12:00:00Z",
        "approved_workflow_sha": "a" * 40,
        "approved_controller_sha": "b" * 40,
    }


def claims(policy=None):
    policy = policy or approved_policy()
    return {
        "iss": "https://token.actions.githubusercontent.com",
        "aud": f"https://github.com/{REPOSITORY}",
        "repository": REPOSITORY,
        "repository_id": "1222379658",
        "repository_owner_id": "279347726",
        "actor_id": "279347726",
        "ref": "refs/heads/main",
        "event_name": "workflow_dispatch",
        "workflow_ref": WORKFLOW_REF,
        "environment": ENVIRONMENT,
        "sha": policy["approved_workflow_sha"],
        "sub": policy["expected_oidc_subject"],
    }


def runtime(policy=None, url=None):
    policy = policy or approved_policy()
    return {
        "GITHUB_REPOSITORY": REPOSITORY,
        "GITHUB_REF": "refs/heads/main",
        "GITHUB_SHA": policy["approved_workflow_sha"],
        "CLASFLO_CONTROLLER_SHA": policy["approved_controller_sha"],
        "GITHUB_RUN_ID": "12345",
        "GITHUB_RUN_ATTEMPT": "1",
        "GITHUB_ENVIRONMENT": ENVIRONMENT,
        "GOOGLE_CLOUD_PROJECT": GCP_PROJECT_ID,
        "GOOGLE_WORKLOAD_IDENTITY_PROVIDER": WIF_PROVIDER,
        CREDENTIAL_REFERENCE_VARIABLE: policy["credential_reference"],
        URL_VARIABLE: url or "postgresql://clasflo_metadata_reader:synthetic@db.synthetic.example.test:5432/postgres?sslmode=verify-full",
    }


class MetadataAccessPolicyTests(unittest.TestCase):
    def test_pending_repository_policy_fails_closed(self):
        policy = json.loads((Path(__file__).parent / "schema_reader_access_policy.json").read_text())
        with self.assertRaisesRegex(AccessPolicyError, "not recorded"):
            validate_access_policy(policy)

    def test_approved_synthetic_oidc_identity_and_secret_path_bind(self):
        policy = approved_policy()
        result = validate_runtime_binding(
            policy,
            runtime(policy),
            claims(policy),
            policy["expected_service_account"],
        )
        self.assertEqual(result["approved_role"], "clasflo_metadata_reader")
        self.assertEqual(result["workflow_sha"], "a" * 40)
        self.assertIn("/versions/1", result["credential_reference"])

    def test_rejects_wrong_or_unverified_credential_path(self):
        policy = approved_policy()
        policy["credential_reference"] = "projects/290006154440/secrets/db/versions/latest"
        with self.assertRaisesRegex(AccessPolicyError, "immutable Secret Manager version"):
            validate_runtime_binding(policy, runtime(policy), claims(policy), policy["expected_service_account"])

    def test_rejects_elevated_or_wrong_database_login(self):
        policy = approved_policy()
        env = runtime(policy, "postgresql://postgres:synthetic@db.synthetic.example.test:5432/postgres?sslmode=verify-full")
        with self.assertRaisesRegex(AccessPolicyError, "login differs"):
            validate_runtime_binding(policy, env, claims(policy), policy["expected_service_account"])

    def test_requires_hostname_verified_tls(self):
        policy = approved_policy()
        env = runtime(policy, "postgresql://clasflo_metadata_reader:synthetic@db.synthetic.example.test:5432/postgres?sslmode=verify-ca")
        with self.assertRaisesRegex(AccessPolicyError, "hostname-verified TLS"):
            validate_runtime_binding(policy, env, claims(policy), policy["expected_service_account"])

    def test_rejects_oidc_repository_workflow_actor_sha_and_env_drift(self):
        policy = approved_policy()
        bad_claims = {
            "repository_id": "0",
            "repository_owner_id": "0",
            "actor_id": "0",
            "ref": "refs/heads/fix",
            "event_name": "pull_request",
            "workflow_ref": "scafeomar-del/ClasFlo/.github/workflows/other.yml@refs/heads/main",
            "environment": "other",
            "sha": "b" * 40,
            "iss": "https://attacker.invalid",
            "aud": "wrong-audience",
            "sub": "wrong-subject",
        }
        for key, value in bad_claims.items():
            token_claims = claims(policy)
            token_claims[key] = value
            with self.subTest(key=key), self.assertRaisesRegex(AccessPolicyError, f"claim mismatch: {key}"):
                validate_oidc_claims(policy, token_claims)

    def test_rejects_wrong_gcp_service_account(self):
        policy = approved_policy()
        with self.assertRaisesRegex(AccessPolicyError, "active Google service account"):
            validate_runtime_binding(policy, runtime(policy), claims(policy), "owner@project.invalid")

    def test_rejects_database_endpoint_drift(self):
        policy = approved_policy()
        env = runtime(policy, "postgresql://clasflo_metadata_reader:synthetic@other.example.test/postgres?sslmode=verify-full")
        with self.assertRaisesRegex(AccessPolicyError, "endpoint"):
            validate_runtime_binding(policy, env, claims(policy), policy["expected_service_account"])


if __name__ == "__main__":
    unittest.main()
