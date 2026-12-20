import unittest
from schema_reader_access import (
    AccessPolicyError,
    CREDENTIAL_REFERENCE_VARIABLE,
    ENVIRONMENT,
    URL_VARIABLE,
    validate_access_policy,
    validate_runtime_binding,
)


def approved_policy():
    return {
        "format": "clasflo-metadata-capture-access/v1",
        "review_status": "qualified_review_approved",
        "expected_database_role": "clasflo_metadata_reader",
        "expected_database_host": "db.synthetic.example.test",
        "expected_database_name": "postgres",
        "credential_reference": "gcp_secret_manager:projects/290006154440/secrets/clasflo-metadata-db-url/versions/1",
        "environment": ENVIRONMENT,
        "reviewer_identity": "independent-reviewer-id",
        "reviewed_at_utc": "2026-12-20T12:00:00Z",
        "approved_workflow_sha": "a" * 40,
    }


def runtime(policy=None, url=None):
    policy = policy or approved_policy()
    return {
        "GITHUB_ACTIONS": "true",
        "GITHUB_REPOSITORY": "scafeomar-del/clasflo-release-controller",
        "GITHUB_REF": "refs/heads/main",
        "GITHUB_ACTOR_ID": "279347726",
        "GITHUB_ENVIRONMENT": ENVIRONMENT,
        "GITHUB_WORKFLOW_SHA": policy["approved_workflow_sha"],
        "GOOGLE_CLOUD_PROJECT": "clasflo-production-20261128",
        "GOOGLE_SERVICE_ACCOUNT_EMAIL": "clasflo-github-preflight@clasflo-production-20261128.iam.gserviceaccount.com",
        CREDENTIAL_REFERENCE_VARIABLE: policy["credential_reference"],
        URL_VARIABLE: url or "postgresql://clasflo_metadata_reader:synthetic@db.synthetic.example.test:5432/postgres?sslmode=verify-full",
    }


class MetadataAccessPolicyTests(unittest.TestCase):
    def test_pending_repository_policy_fails_closed(self):
        import json
        from pathlib import Path
        policy = json.loads((Path(__file__).parent / "schema_reader_access_policy.json").read_text())
        with self.assertRaisesRegex(AccessPolicyError, "not recorded"):
            validate_access_policy(policy)

    def test_approved_synthetic_policy_and_path_bind(self):
        result = validate_runtime_binding(approved_policy(), runtime())
        self.assertEqual(result["approved_role"], "clasflo_metadata_reader")
        self.assertEqual(result["workflow_sha"], "a" * 40)

    def test_rejects_wrong_or_unverified_credential_path(self):
        env = runtime()
        env[CREDENTIAL_REFERENCE_VARIABLE] = "github_secret:other-environment/DB_URL"
        with self.assertRaisesRegex(AccessPolicyError, "CREDENTIAL_REF"):
            validate_runtime_binding(approved_policy(), env)

    def test_rejects_elevated_or_wrong_database_login(self):
        env = runtime(url="postgresql://postgres:synthetic@db.synthetic.example.test:5432/postgres?sslmode=verify-full")
        with self.assertRaisesRegex(AccessPolicyError, "login differs"):
            validate_runtime_binding(approved_policy(), env)

    def test_requires_verified_tls(self):
        env = runtime(url="postgresql://clasflo_metadata_reader:synthetic@db.synthetic.example.test:5432/postgres?sslmode=require")
        with self.assertRaisesRegex(AccessPolicyError, "verified TLS"):
            validate_runtime_binding(approved_policy(), env)

    def test_rejects_actor_and_workflow_drift(self):
        for key, value in (
            ("GITHUB_ACTOR_ID", "0"),
            ("GITHUB_WORKFLOW_SHA", "b" * 40),
            ("GOOGLE_SERVICE_ACCOUNT_EMAIL", "owner@project.iam.gserviceaccount.com"),
        ):
            env = runtime()
            env[key] = value
            with self.subTest(key=key):
                with self.assertRaisesRegex(AccessPolicyError, "binding mismatch"):
                    validate_runtime_binding(approved_policy(), env)

    def test_rejects_database_endpoint_drift(self):
        env = runtime(url="postgresql://clasflo_metadata_reader:synthetic@other.example.test/postgres?sslmode=verify-full")
        with self.assertRaisesRegex(AccessPolicyError, "endpoint"):
            validate_runtime_binding(approved_policy(), env)


if __name__ == "__main__":
    unittest.main()
