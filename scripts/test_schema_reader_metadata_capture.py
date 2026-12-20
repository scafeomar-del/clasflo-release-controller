import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import schema_reader_metadata_capture as capture
from schema_reader_access import (
    GCP_PROJECT_ID,
    WIF_PROVIDER,
    ENVIRONMENT,
    REPOSITORY,
    WORKFLOW_REF,
    verify_external_account_credential_config,
)
from test_schema_reader_access import approved_policy, claims


def environment(policy=None):
    policy = policy or approved_policy()
    return {
        "PATH": "/usr/bin:/bin",
        "HOME": "/tmp",
        "ACTIONS_ID_TOKEN_REQUEST_URL": "https://pipelines.actions.githubusercontent.com/plan/idtoken?api-version=2.0",
        "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "synthetic-request-token",
        "GITHUB_REPOSITORY": REPOSITORY,
        "GITHUB_REF": "refs/heads/main",
        "GITHUB_SHA": policy["approved_workflow_sha"],
        "CLASFLO_CONTROLLER_SHA": policy["approved_controller_sha"],
        "GITHUB_ENVIRONMENT": ENVIRONMENT,
        "GITHUB_RUN_ID": "12345",
        "GITHUB_RUN_ATTEMPT": "1",
        "GOOGLE_CLOUD_PROJECT": GCP_PROJECT_ID,
        "GOOGLE_WORKLOAD_IDENTITY_PROVIDER": WIF_PROVIDER,
    }


def save_approved_policy(directory, policy):
    path = Path(directory) / "schema_reader_access_policy.json"
    path.write_text(json.dumps(policy))
    return path


class MetadataCaptureTests(unittest.TestCase):
    def test_pending_policy_stops_before_oidc_or_gcp_calls(self):
        pending = Path(__file__).with_name("schema_reader_access_policy.json")
        with patch.object(capture, "POLICY_PATH", pending):
            with patch.object(capture, "request_oidc_claims", side_effect=AssertionError("called")):
                with self.assertRaisesRegex(capture.AccessPolicyError, "not recorded"):
                    capture.capture_metadata("/tmp/no-write")

    def test_synthetic_capture_writes_only_metadata_and_hashes(self):
        policy = approved_policy()
        claims_value = claims(policy)

        with tempfile.TemporaryDirectory() as directory:
            workspace = Path(directory) / "application"
            workspace.mkdir()
            workflow_path = workspace / capture.WORKFLOW_PATH
            workflow_path.parent.mkdir(parents=True)
            workflow_path.write_text("name: synthetic capture workflow\n")
            policy_path = save_approved_policy(directory, policy)
            credentials_path = Path(directory) / "gha-creds.json"
            credentials_path.write_text(json.dumps({
                "type": "external_account",
                "audience": f"//iam.googleapis.com/{WIF_PROVIDER}",
                "subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
                "token_url": "https://sts.googleapis.com/v1/token",
                "service_account_impersonation_url": (
                    "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/"
                    f"{policy['expected_service_account']}:generateAccessToken"
                ),
                "credential_source": {
                    "url": environment(policy)["ACTIONS_ID_TOKEN_REQUEST_URL"],
                    "headers": {"Authorization": "Bearer synthetic-request-token"},
                    "format": {"type": "json", "subject_token_field_name": "value"},
                },
            }))
            env = environment(policy)
            env["GITHUB_WORKSPACE"] = str(workspace)
            env["GOOGLE_APPLICATION_CREDENTIALS"] = str(credentials_path)
            env["CLOUDSDK_AUTH_CREDENTIAL_FILE_OVERRIDE"] = str(credentials_path)

            def runner(command, **kwargs):
                if command[0] == "git":
                    checkout = command[2]
                    revision = policy["approved_workflow_sha"] if checkout == str(workspace) else policy["approved_controller_sha"]
                    return SimpleNamespace(returncode=0, stdout=revision + "\n", stderr="")
                if command[:3] == ["gcloud", "auth", "list"]:
                    self.assertNotIn("ACTIONS_ID_TOKEN_REQUEST_TOKEN", kwargs["env"])
                    return SimpleNamespace(returncode=0, stdout=policy["expected_service_account"] + "\n", stderr="")
                if command[:4] == ["gcloud", "secrets", "versions", "access"]:
                    self.assertNotIn("ACTIONS_ID_TOKEN_REQUEST_TOKEN", kwargs["env"])
                    self.assertIn("1", command)
                    self.assertIn("clasflo-metadata-db-url", command)
                    return SimpleNamespace(returncode=0, stdout="postgresql://clasflo_metadata_reader:synthetic@db.synthetic.example.test:5432/postgres?sslmode=verify-full\n", stderr="")
                if command[0] == "psql":
                    self.assertEqual(kwargs["env"]["PGDATABASE"].split("@")[1].split(":")[0], "db.synthetic.example.test")
                    return SimpleNamespace(
                        returncode=0,
                        stdout='metadata_role_guard=PASS\n{"migration_count":1,"migrations":[{"version":"synthetic-v1","name":"synthetic_only"}]}\n',
                        stderr="",
                    )
                self.fail(f"unexpected command {command[0]}")

            with patch.object(capture, "POLICY_PATH", policy_path):
                with patch.object(capture, "request_oidc_claims", return_value=("synthetic.jwt.token", claims_value)):
                    target = capture.capture_metadata(directory, env, runner=runner)
            manifest = json.loads(target.read_text())
            self.assertEqual(target.name, "schema-metadata-ledger.json")
            self.assertEqual(manifest["migration_count"], 1)
            self.assertEqual(manifest["migrations"][0]["version"], "synthetic-v1")
            self.assertEqual(manifest["workflow_path"], capture.WORKFLOW_PATH)
            self.assertNotIn("synthetic@", target.read_text())
            self.assertEqual(manifest["workflow_sha"], policy["approved_workflow_sha"])

    def test_oidc_mismatch_stops_before_secret_retrieval(self):
        policy = approved_policy()
        wrong = claims(policy)
        wrong["workflow_ref"] = WORKFLOW_REF.replace("schema-metadata-capture", "other")
        calls = []

        def runner(command, **kwargs):
            calls.append(command)
            return SimpleNamespace(returncode=0, stdout=policy["expected_service_account"], stderr="")

        with tempfile.TemporaryDirectory() as directory:
            policy_path = save_approved_policy(directory, policy)
            with patch.object(capture, "POLICY_PATH", policy_path):
                with patch.object(capture, "request_oidc_claims", return_value=("synthetic.jwt.token", wrong)):
                    with self.assertRaisesRegex(capture.AccessPolicyError, "claim mismatch: workflow_ref"):
                        capture.capture_metadata(directory, environment(policy), runner=runner)
        self.assertEqual(calls, [])

    def test_rejects_service_account_key_credential_file(self):
        policy = approved_policy()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "key.json"
            path.write_text(json.dumps({"type": "service_account"}))
            with self.assertRaisesRegex(capture.AccessPolicyError, "not the reviewed WIF"):
                verify_external_account_credential_config(
                    path,
                    environment(policy)["ACTIONS_ID_TOKEN_REQUEST_URL"],
                    "synthetic-request-token",
                    policy["expected_service_account"],
                )

    def test_rerun_is_rejected_before_gcp_access(self):
        policy = approved_policy()
        env = environment(policy)
        env["GITHUB_RUN_ATTEMPT"] = "2"
        calls = []

        def runner(command, **kwargs):
            calls.append(command)
            return SimpleNamespace(returncode=0, stdout=policy["expected_service_account"], stderr="")

        with tempfile.TemporaryDirectory() as directory:
            policy_path = save_approved_policy(directory, policy)
            with patch.object(capture, "POLICY_PATH", policy_path):
                with patch.object(capture, "request_oidc_claims", return_value=("synthetic.jwt.token", claims(policy))):
                    with self.assertRaisesRegex(capture.AccessPolicyError, "one non-rerun"):
                        capture.capture_metadata(directory, env, runner=runner)
        self.assertEqual(calls, [])


if __name__ == "__main__":
    unittest.main()
