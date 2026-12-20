import copy
import hashlib
import io
import json
import unittest
import zipfile
from datetime import datetime, timedelta, timezone

from schema_reader_rehearsal_evidence import (
    validate_rehearsal_manifest,
    PROJECT,
    EXPECTED_SOURCE,
    EXPECTED_SHA256,
    EXPECTED_DIGEST,
    EXPECTED_REMOVALS,
    REQUIRED_CHECKS,
    APPLICATION_REPOSITORY,
    APPLICATION_REPOSITORY_ID,
    AUTHORIZED_OWNER_ID,
    APPLICATION_PR_NUMBER,
    REHEARSAL_WORKFLOW_PATH,
    authenticate_rehearsal_artifact,
)


class RehearsalEvidenceTests(unittest.TestCase):

    def setUp(self):
        self.now = datetime.now(timezone.utc)
        self.commit = "a" * 40

        self.manifest = {
            "format": "clasflo-schema-reader-rehearsal/v1",
            "project_ref": PROJECT,
            "application_commit": EXPECTED_SOURCE,
            "controller_commit": self.commit,
            "migration_sha256": EXPECTED_SHA256,
            "historical_sql_sha256": EXPECTED_DIGEST,
            "schema_fingerprint_sha256": "b" * 64,
            "migration_ledger_sha256": "c" * 64,
            "schema_archive_sha256": "d" * 64,
            "captured_at": (
                self.now - timedelta(minutes=10)
            ).isoformat(),
            "completed_at": (
                self.now - timedelta(minutes=1)
            ).isoformat(),
            "public_execute_removed": sorted(EXPECTED_REMOVALS),
            "checks": dict(REQUIRED_CHECKS),
        }

    def validate(self, manifest):
        return validate_rehearsal_manifest(
            manifest,
            controller_commit=self.commit,
            now=self.now,
        )

    def test_valid_manifest_is_not_authorization(self):
        result = self.validate(self.manifest)
        self.assertIs(result["manifest_valid"], True)
        self.assertIs(result["artifact_authenticated"], False)
        self.assertIs(
            result["production_execution_authorized"], False
        )

    def test_rejects_every_missing_field(self):
        for key in self.manifest:
            with self.subTest(key=key):
                manifest = copy.deepcopy(self.manifest)
                del manifest[key]
                with self.assertRaises(ValueError):
                    self.validate(manifest)

    def test_rejects_every_failed_safety_check(self):
        for key, value in REQUIRED_CHECKS.items():
            with self.subTest(key=key):
                manifest = copy.deepcopy(self.manifest)
                manifest["checks"][key] = not value
                with self.assertRaises(ValueError):
                    self.validate(manifest)

    def test_rejects_identity_drift(self):
        for key in (
            "project_ref",
            "application_commit",
            "controller_commit",
            "migration_sha256",
            "historical_sql_sha256",
        ):
            with self.subTest(key=key):
                manifest = copy.deepcopy(self.manifest)
                manifest[key] = "incorrect"
                with self.assertRaises(ValueError):
                    self.validate(manifest)

    def test_rejects_unexpected_acl_changes(self):
        self.manifest["public_execute_removed"].append(
            "public.unapproved_function()"
        )
        with self.assertRaises(ValueError):
            self.validate(self.manifest)

    def test_rejects_stale_evidence(self):
        self.manifest["captured_at"] = (
            self.now - timedelta(days=2)
        ).isoformat()
        with self.assertRaises(ValueError):
            self.validate(self.manifest)

    def test_rejects_future_completion(self):
        self.manifest["completed_at"] = (
            self.now + timedelta(hours=1)
        ).isoformat()
        with self.assertRaises(ValueError):
            self.validate(self.manifest)

    def test_rejects_unexpected_fields(self):
        self.manifest["production_execution_authorized"] = True
        with self.assertRaises(ValueError):
            self.validate(self.manifest)


class AuthenticatedArtifactTests(unittest.TestCase):

    def setUp(self):
        self.now = datetime.now(timezone.utc)
        self.controller = "a" * 40
        self.workflow = "b" * 40
        self.run_id = 12345
        self.artifact_id = 54321
        self.manifest = {
            "format": "clasflo-schema-reader-rehearsal/v1",
            "project_ref": PROJECT,
            "application_commit": EXPECTED_SOURCE,
            "controller_commit": self.controller,
            "migration_sha256": EXPECTED_SHA256,
            "historical_sql_sha256": EXPECTED_DIGEST,
            "schema_fingerprint_sha256": "b" * 64,
            "migration_ledger_sha256": "c" * 64,
            "schema_archive_sha256": "d" * 64,
            "captured_at": (self.now - timedelta(minutes=10)).isoformat(),
            "completed_at": (self.now - timedelta(minutes=1)).isoformat(),
            "public_execute_removed": sorted(EXPECTED_REMOVALS),
            "checks": dict(REQUIRED_CHECKS),
        }
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
            archive.writestr(
                "schema-reader-rehearsal.json",
                json.dumps(self.manifest, separators=(",", ":")),
            )
        self.archive = buffer.getvalue()
        self.provenance = {
            "run_id": self.run_id,
            "run_attempt": 1,
            "workflow_id": 777,
            "workflow_path": REHEARSAL_WORKFLOW_PATH,
            "workflow_sha": self.workflow,
            "application_pr": APPLICATION_PR_NUMBER,
            "application_sha": EXPECTED_SOURCE,
            "repository_id": APPLICATION_REPOSITORY_ID,
            "actor_id": AUTHORIZED_OWNER_ID,
            "artifact_id": self.artifact_id,
            "artifact_name": (
                f"clasflo-schema-reader-security-{self.run_id}-1"
            ),
            "artifact_digest": (
                "sha256:" + hashlib.sha256(self.archive).hexdigest()
            ),
        }
        self.responses = {
            f"https://api.github.com/repos/{APPLICATION_REPOSITORY}/actions/runs/{self.run_id}": {
                "id": self.run_id,
                "run_attempt": 1,
                "workflow_id": 777,
                "path": REHEARSAL_WORKFLOW_PATH,
                "head_sha": self.workflow,
                "event": "workflow_dispatch",
                "status": "completed",
                "conclusion": "success",
                "head_branch": "main",
                "repository": {"id": APPLICATION_REPOSITORY_ID},
                "actor": {"id": AUTHORIZED_OWNER_ID},
            },
            f"https://api.github.com/repos/{APPLICATION_REPOSITORY}/actions/workflows/777": {
                "id": 777,
                "path": REHEARSAL_WORKFLOW_PATH,
            },
            f"https://api.github.com/repos/{APPLICATION_REPOSITORY}/pulls/690": {
                "number": APPLICATION_PR_NUMBER,
                "state": "open",
                "draft": True,
                "base": {
                    "ref": "main",
                    "repo": {"id": APPLICATION_REPOSITORY_ID},
                },
                "head": {
                    "sha": EXPECTED_SOURCE,
                    "repo": {
                        "id": APPLICATION_REPOSITORY_ID,
                        "full_name": APPLICATION_REPOSITORY,
                    },
                },
            },
            f"https://api.github.com/repos/{APPLICATION_REPOSITORY}/actions/runs/{self.run_id}/artifacts?per_page=100": {
                "artifacts": [{
                    "id": self.artifact_id,
                    "expired": False,
                    "name": self.provenance["artifact_name"],
                    "digest": self.provenance["artifact_digest"],
                }],
            },
        }

    def authenticate(self, provenance=None, responses=None, archive=None):
        return authenticate_rehearsal_artifact(
            provenance or self.provenance,
            github_token="synthetic-token",
            controller_commit=self.controller,
            workflow_sha=self.workflow,
            now=self.now,
            get_json=lambda url, _token: (responses or self.responses)[url],
            get_bytes=lambda _url, _token: (
                self.archive if archive is None else archive
            ),
        )

    def test_authenticates_exact_run_artifact_and_current_pr_head(self):
        result = self.authenticate()
        self.assertIs(result["artifact_authenticated"], True)
        self.assertEqual(result["authenticated_artifact_id"], self.artifact_id)
        self.assertIs(result["production_execution_authorized"], False)

    def test_rejects_failed_or_wrong_actor_run(self):
        for path, value in (
            ("conclusion", "failure"),
            ("actor", {"id": 1}),
        ):
            responses = copy.deepcopy(self.responses)
            run_url = (
                f"https://api.github.com/repos/{APPLICATION_REPOSITORY}"
                f"/actions/runs/{self.run_id}"
            )
            responses[run_url][path] = value
            with self.subTest(path=path):
                with self.assertRaises(ValueError):
                    self.authenticate(responses=responses)

    def test_rejects_changed_pr_head_and_workflow_source(self):
        for path, value in (
            (("pull", "head"), None),
            (("run", "head_sha"), "c" * 40),
        ):
            responses = copy.deepcopy(self.responses)
            if path[0] == "pull":
                url = f"https://api.github.com/repos/{APPLICATION_REPOSITORY}/pulls/690"
                responses[url]["head"]["sha"] = "c" * 40
            else:
                url = (
                    f"https://api.github.com/repos/{APPLICATION_REPOSITORY}"
                    f"/actions/runs/{self.run_id}"
                )
                responses[url]["head_sha"] = value
            with self.subTest(path=path):
                with self.assertRaises(ValueError):
                    self.authenticate(responses=responses)

    def test_rejects_replay_or_modified_archive_digest(self):
        provenance = dict(self.provenance)
        provenance["run_attempt"] = 2
        with self.assertRaisesRegex(ValueError, "reruns"):
            self.authenticate(provenance=provenance)
        with self.assertRaisesRegex(ValueError, "bytes differ"):
            self.authenticate(archive=self.archive + b"tampered")

    def test_rejects_unexpected_archive_contents(self):
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr(
                "schema-reader-rehearsal.json",
                json.dumps(self.manifest),
            )
            archive.writestr("extra.txt", "unexpected")
        archive_bytes = buffer.getvalue()
        provenance = dict(self.provenance)
        digest = "sha256:" + hashlib.sha256(archive_bytes).hexdigest()
        provenance["artifact_digest"] = digest
        responses = copy.deepcopy(self.responses)
        artifact_url = (
            f"https://api.github.com/repos/{APPLICATION_REPOSITORY}"
            f"/actions/runs/{self.run_id}/artifacts?per_page=100"
        )
        responses[artifact_url]["artifacts"][0]["digest"] = digest
        with self.assertRaisesRegex(ValueError, "contents are unexpected"):
            self.authenticate(
                provenance=provenance,
                responses=responses,
                archive=archive_bytes,
            )


if __name__ == "__main__":
    unittest.main()
