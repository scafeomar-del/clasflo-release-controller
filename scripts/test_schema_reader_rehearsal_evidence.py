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
    validate_application_rehearsal_manifest,
    validate_authenticated_rehearsal_attestation,
    validate_raw_byte_verifier_record,
    verify_rehearsal_artifact_bytes,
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


class ApplicationRehearsalEvidenceTests(unittest.TestCase):

    def setUp(self):
        self.now = datetime.now(timezone.utc)
        self.commit = "a" * 40
        self.schema_fingerprint_bytes = b"synthetic schema fingerprint bytes"
        self.migration_ledger_bytes = b'{"migrations":[{"version":"20260101000000","name":"fixture"}]}'
        self.ledger_bytes_sha256 = hashlib.sha256(self.migration_ledger_bytes).hexdigest()
        self.ledger_canonical_sha256 = hashlib.sha256(b"20260101000000\tfixture").hexdigest()
        self.schema_archive_bytes = b"synthetic schema archive bytes"

        self.manifest = {
            "format": "clasflo-schema-reader-rehearsal/v1",
            "project_ref": PROJECT,
            "application_commit": EXPECTED_SOURCE,
            "controller_commit": self.commit,
            "migration_sha256": EXPECTED_SHA256,
            "historical_sql_sha256": EXPECTED_DIGEST,
            "schema_fingerprint_sha256": hashlib.sha256(
                self.schema_fingerprint_bytes
            ).hexdigest(),
            "migration_ledger_sha256": self.ledger_canonical_sha256,
            "migration_ledger_bytes_sha256": self.ledger_bytes_sha256,
            "schema_archive_sha256": hashlib.sha256(
                self.schema_archive_bytes
            ).hexdigest(),
            "captured_at": (
                self.now - timedelta(minutes=10)
            ).isoformat(),
            "completed_at": (
                self.now - timedelta(minutes=1)
            ).isoformat(),
            "public_execute_removed": sorted(EXPECTED_REMOVALS),
            "checks": dict(REQUIRED_CHECKS),
        }

    def validate(
        self,
        manifest,
        *,
        schema_fingerprint_bytes=None,
        migration_ledger_bytes=None,
        schema_archive_bytes=None,
        controller_commit=None,
        migration_ledger_bytes_sha256=None,
    ):
        return validate_application_rehearsal_manifest(
            manifest,
            schema_fingerprint_bytes=(
                self.schema_fingerprint_bytes
                if schema_fingerprint_bytes is None
                else schema_fingerprint_bytes
            ),
            migration_ledger_bytes=(
                self.migration_ledger_bytes
                if migration_ledger_bytes is None
                else migration_ledger_bytes
            ),
            schema_archive_bytes=(
                self.schema_archive_bytes
                if schema_archive_bytes is None
                else schema_archive_bytes
            ),
            migration_ledger_bytes_sha256=(
                self.ledger_bytes_sha256 if migration_ledger_bytes_sha256 is None
                else migration_ledger_bytes_sha256
            ),
            controller_commit=(
                self.commit if controller_commit is None else controller_commit
            ),
            now=self.now,
        )

    def test_valid_manifest_is_not_authorization(self):
        result = self.validate(self.manifest)
        self.assertIs(result["manifest_valid"], True)
        self.assertIs(result["schema_fingerprint_digest_verified"], True)
        self.assertIs(result["migration_ledger_digest_verified"], True)
        self.assertIs(result["schema_archive_digest_verified"], True)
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

    def test_binds_evidence_to_fixed_application_and_controller_commits(self):
        manifest = copy.deepcopy(self.manifest)
        manifest["application_commit"] = "0" * 40
        with self.assertRaisesRegex(
            ValueError, "Evidence mismatch: application_commit"
        ):
            self.validate(manifest)

        manifest = copy.deepcopy(self.manifest)
        manifest["controller_commit"] = "b" * 40
        with self.assertRaisesRegex(
            ValueError, "Evidence mismatch: controller_commit"
        ):
            self.validate(manifest)

        with self.assertRaisesRegex(ValueError, "Invalid controller commit"):
            self.validate(self.manifest, controller_commit="not-a-commit")

    def test_recomputes_all_artifact_digests_from_supplied_bytes(self):
        mismatches = (
            (
                "schema_fingerprint_bytes",
                b"altered schema fingerprint bytes",
                "schema_fingerprint_sha256",
            ),
            (
                "migration_ledger_bytes",
                b"altered migration ledger bytes",
                "migration_ledger_bytes_sha256",
            ),
            (
                "schema_archive_bytes",
                b"altered schema archive bytes",
                "schema_archive_sha256",
            ),
        )

        for argument, artifact_bytes, digest_field in mismatches:
            with self.subTest(digest_field=digest_field):
                with self.assertRaisesRegex(
                    ValueError, f"Artifact digest mismatch: {digest_field}"
                ):
                    self.validate(
                        self.manifest, **{argument: artifact_bytes}
                    )

        manifest = copy.deepcopy(self.manifest)
        manifest["migration_ledger_sha256"] = "0" * 64
        with self.assertRaisesRegex(
            ValueError, "Artifact digest mismatch: migration_ledger_sha256"
        ):
            self.validate(manifest)

    def test_rejects_missing_or_non_byte_artifacts(self):
        invalid_artifacts = (
            ("schema_fingerprint_bytes", "not bytes"),
            ("migration_ledger_bytes", b""),
            ("schema_archive_bytes", None),
        )

        for argument, artifact_bytes in invalid_artifacts:
            with self.subTest(argument=argument):
                supplied = {
                    "schema_fingerprint_bytes": self.schema_fingerprint_bytes,
                    "migration_ledger_bytes": self.migration_ledger_bytes,
                    "migration_ledger_bytes_sha256": self.ledger_bytes_sha256,
                    "schema_archive_bytes": self.schema_archive_bytes,
                }
                supplied[argument] = artifact_bytes
                with self.assertRaisesRegex(
                    ValueError, "Artifact bytes required"
                ):
                    validate_application_rehearsal_manifest(
                        self.manifest,
                        controller_commit=self.commit,
                        now=self.now,
                        **supplied,
                    )

    def test_rejects_invalid_archive_digest_evidence(self):
        manifest = copy.deepcopy(self.manifest)
        manifest["schema_archive_sha256"] = "not-a-digest"
        with self.assertRaisesRegex(
            ValueError, "Invalid digest: schema_archive_sha256"
        ):
            self.validate(manifest)

        manifest = copy.deepcopy(self.manifest)
        manifest["schema_archive_sha256"] = "0" * 64
        with self.assertRaisesRegex(
            ValueError, "Artifact digest mismatch: schema_archive_sha256"
        ):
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

    def test_authenticated_artifact_attestation_binds_sources_and_stays_non_authorizing(self):
        attestation = {
            "format": "clasflo-schema-reader-rehearsal/v1",
            "project_ref": PROJECT,
            "application_commit": EXPECTED_SOURCE,
            "controller_commit": self.commit,
            "migration_sha256": EXPECTED_SHA256,
            "historical_sql_sha256": EXPECTED_DIGEST,
            "schema_fingerprint_sha256": "1" * 64,
            "migration_ledger_sha256": "2" * 64,
            "migration_ledger_bytes_sha256": self.ledger_bytes_sha256,
            "schema_archive_sha256": "3" * 64,
            "captured_at": (self.now - timedelta(minutes=30)).isoformat(),
            "completed_at": (self.now - timedelta(minutes=10)).isoformat(),
            "public_execute_removed": sorted(EXPECTED_REMOVALS),
            "checks": dict(REQUIRED_CHECKS),
        }
        result = validate_authenticated_rehearsal_attestation(
            attestation,
            application_commit=EXPECTED_SOURCE,
            controller_commit=self.commit,
            project_ref=PROJECT,
            fingerprint_sha256="1" * 64,
            ledger_sha256="2" * 64,
            ledger_bytes_sha256=self.ledger_bytes_sha256,
            migration_sha256=EXPECTED_SHA256,
            now=self.now,
        )
        self.assertIs(result["attestation_valid"], True)
        self.assertIs(result["digests_attested_by_authenticated_workflow"], True)
        self.assertIs(result["raw_schema_bytes_retained"], False)
        self.assertIs(result["artifact_authenticated"], False)
        self.assertIs(result["production_execution_authorized"], False)

    def test_authenticated_attestation_rejects_commit_digest_and_check_drift(self):
        attestation = {
            "format": "clasflo-schema-reader-rehearsal/v1",
            "project_ref": PROJECT,
            "application_commit": EXPECTED_SOURCE,
            "controller_commit": self.commit,
            "migration_sha256": EXPECTED_SHA256,
            "historical_sql_sha256": EXPECTED_DIGEST,
            "schema_fingerprint_sha256": "1" * 64,
            "migration_ledger_sha256": "2" * 64,
            "migration_ledger_bytes_sha256": self.ledger_bytes_sha256,
            "schema_archive_sha256": "3" * 64,
            "captured_at": (self.now - timedelta(minutes=30)).isoformat(),
            "completed_at": (self.now - timedelta(minutes=10)).isoformat(),
            "public_execute_removed": sorted(EXPECTED_REMOVALS),
            "checks": dict(REQUIRED_CHECKS),
        }
        variants = (
            ("controller_commit", "b" * 40, "controller_commit"),
            ("migration_ledger_sha256", "4" * 64, "migration_ledger_sha256"),
            ("migration_ledger_bytes_sha256", "6" * 64, "migration_ledger_bytes_sha256"),
            ("schema_archive_sha256", "not-a-digest", "schema archive digest"),
        )
        for field, value, error in variants:
            candidate = copy.deepcopy(attestation)
            candidate[field] = value
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, error):
                validate_authenticated_rehearsal_attestation(
                    candidate,
                    application_commit=EXPECTED_SOURCE,
                    controller_commit=self.commit,
                    project_ref=PROJECT,
                    fingerprint_sha256="1" * 64,
                    ledger_sha256="2" * 64,
                    ledger_bytes_sha256=self.ledger_bytes_sha256,
                    migration_sha256=EXPECTED_SHA256,
                    now=self.now,
                )

        candidate = copy.deepcopy(attestation)
        candidate["checks"]["rollback_verified"] = False
        with self.assertRaisesRegex(ValueError, "attestation check failed"):
            validate_authenticated_rehearsal_attestation(
                candidate,
                application_commit=EXPECTED_SOURCE,
                controller_commit=self.commit,
                project_ref=PROJECT,
                fingerprint_sha256="1" * 64,
                ledger_sha256="2" * 64,
                ledger_bytes_sha256=self.ledger_bytes_sha256,
                migration_sha256=EXPECTED_SHA256,
                now=self.now,
            )

    def test_raw_verifier_supports_explicit_169_entry_baseline_count(self):
        rows = [
            {"version": f"{index:014d}", "name": f"migration_{index}"}
            for index in range(169)
        ]
        ledger_bytes = json.dumps({"migrations": rows}, separators=(",", ":")).encode()
        fingerprint_bytes = b"authenticated fingerprint"
        archive_bytes = b"authenticated schema archive"
        canonical = hashlib.sha256(
            "\n".join(f"{row['version']}\t{row['name']}" for row in sorted(rows, key=lambda row: row["version"])).encode()
        ).hexdigest()
        result = verify_rehearsal_artifact_bytes(
            schema_fingerprint_bytes=fingerprint_bytes,
            migration_ledger_bytes=ledger_bytes,
            schema_archive_bytes=archive_bytes,
            expected_fingerprint_sha256=hashlib.sha256(fingerprint_bytes).hexdigest(),
            expected_ledger_sha256=canonical,
            expected_ledger_bytes_sha256=hashlib.sha256(ledger_bytes).hexdigest(),
            expected_archive_sha256=hashlib.sha256(archive_bytes).hexdigest(),
            expected_migration_count=169,
        )
        self.assertEqual(result["migration_ledger_sha256"], canonical)

    def test_raw_verifier_rejects_terminal_newline_canonical_digest(self):
        ledger_bytes = b'{"migrations":[{"version":"20260101000000","name":"fixture"}]}'
        fingerprint_bytes = b"authenticated fingerprint"
        archive_bytes = b"authenticated schema archive"
        with self.assertRaisesRegex(ValueError, "Canonical migration ledger digest mismatch"):
            verify_rehearsal_artifact_bytes(
                schema_fingerprint_bytes=fingerprint_bytes,
                migration_ledger_bytes=ledger_bytes,
                schema_archive_bytes=archive_bytes,
                expected_fingerprint_sha256=hashlib.sha256(fingerprint_bytes).hexdigest(),
                expected_ledger_sha256=hashlib.sha256(b"20260101000000\tfixture\n").hexdigest(),
                expected_ledger_bytes_sha256=hashlib.sha256(ledger_bytes).hexdigest(),
                expected_archive_sha256=hashlib.sha256(archive_bytes).hexdigest(),
            )

    def test_raw_verifier_rejects_169_count_mismatch(self):
        ledger_bytes = b'{"migrations":[{"version":"20260101000000","name":"fixture"}]}'
        fingerprint_bytes = b"authenticated fingerprint"
        archive_bytes = b"authenticated schema archive"
        with self.assertRaisesRegex(ValueError, "Migration ledger count"):
            verify_rehearsal_artifact_bytes(
                schema_fingerprint_bytes=fingerprint_bytes,
                migration_ledger_bytes=ledger_bytes,
                schema_archive_bytes=archive_bytes,
                expected_fingerprint_sha256=hashlib.sha256(fingerprint_bytes).hexdigest(),
                expected_ledger_sha256=hashlib.sha256(b"20260101000000\tfixture").hexdigest(),
                expected_ledger_bytes_sha256=hashlib.sha256(ledger_bytes).hexdigest(),
                expected_archive_sha256=hashlib.sha256(archive_bytes).hexdigest(),
                expected_migration_count=169,
            )

    def test_synthetic_producer_verifier_to_consumer_acceptance_and_drift_rejection(self):
        ledger_bytes = b'{"migrations":[{"version":"20260101000000","name":"fixture"}]}'
        canonical_sha = hashlib.sha256(b"20260101000000\tfixture").hexdigest()
        raw_ledger_sha = hashlib.sha256(ledger_bytes).hexdigest()
        fingerprint_bytes = b"synthetic schema fingerprint bytes"
        archive_bytes = b"synthetic schema archive bytes"

        outputs = verify_rehearsal_artifact_bytes(
            schema_fingerprint_bytes=fingerprint_bytes,
            migration_ledger_bytes=ledger_bytes,
            schema_archive_bytes=archive_bytes,
            expected_fingerprint_sha256=hashlib.sha256(fingerprint_bytes).hexdigest(),
            expected_ledger_sha256=canonical_sha,
            expected_ledger_bytes_sha256=raw_ledger_sha,
            expected_archive_sha256=hashlib.sha256(archive_bytes).hexdigest(),
        )
        self.assertNotEqual(outputs["migration_ledger_sha256"], outputs["migration_ledger_bytes_sha256"])
        self.assertEqual(outputs["migration_ledger_sha256"], canonical_sha)
        self.assertEqual(outputs["migration_ledger_bytes_sha256"], raw_ledger_sha)

        transport_sha = "7" * 64
        record = {
            "verifier_id": "clasflo-schema-reader-raw-byte-verifier/v1",
            "verifier_source_sha256": "5" * 64,
            "controller_repository": "scafeomar-del/clasflo-release-controller",
            "controller_commit": self.commit,
            "application_commit": "b" * 40,
            "project_ref": PROJECT,
            **outputs,
            "exit_code": 0,
            "executed_at": (self.now - timedelta(minutes=2)).isoformat(),
            "transport_bundle_sha256": transport_sha,
        }
        args = dict(
            controller_repository="scafeomar-del/clasflo-release-controller",
            controller_commit=self.commit,
            application_commit="b" * 40,
            project_ref=PROJECT,
            verifier_source_sha256="5" * 64,
            fingerprint_sha256=outputs["schema_fingerprint_sha256"],
            ledger_sha256=outputs["migration_ledger_sha256"],
            ledger_bytes_sha256=outputs["migration_ledger_bytes_sha256"],
            archive_sha256=outputs["schema_archive_sha256"],
            transport_bundle_sha256=transport_sha,
            now=self.now,
        )
        accepted = validate_raw_byte_verifier_record(record, **args)
        self.assertTrue(accepted["raw_byte_verifier_executed"])
        self.assertFalse(accepted["production_execution_authorized"])

        drifted = copy.deepcopy(record)
        drifted["migration_ledger_sha256"] = "6" * 64
        with self.assertRaisesRegex(ValueError, "migration_ledger_sha256"):
            validate_raw_byte_verifier_record(drifted, **args)

        raw_drift = copy.deepcopy(record)
        raw_drift["migration_ledger_bytes_sha256"] = "8" * 64
        with self.assertRaisesRegex(ValueError, "migration_ledger_bytes_sha256"):
            validate_raw_byte_verifier_record(raw_drift, **args)

        with self.assertRaisesRegex(ValueError, "Canonical migration ledger digest mismatch"):
            verify_rehearsal_artifact_bytes(
                schema_fingerprint_bytes=fingerprint_bytes,
                migration_ledger_bytes=ledger_bytes,
                schema_archive_bytes=archive_bytes,
                expected_fingerprint_sha256=hashlib.sha256(fingerprint_bytes).hexdigest(),
                expected_ledger_sha256="9" * 64,
                expected_ledger_bytes_sha256=raw_ledger_sha,
                expected_archive_sha256=hashlib.sha256(archive_bytes).hexdigest(),
            )

    def test_raw_byte_verifier_record_requires_pinned_successful_execution(self):
        record = {
            "verifier_id": "clasflo-schema-reader-raw-byte-verifier/v1",
            "verifier_source_sha256": "4" * 64,
            "controller_repository": "scafeomar-del/clasflo-release-controller",
            "controller_commit": self.commit,
            "application_commit": EXPECTED_SOURCE,
            "project_ref": PROJECT,
            "schema_fingerprint_sha256": "1" * 64,
            "migration_ledger_sha256": "2" * 64,
            "migration_ledger_bytes_sha256": self.ledger_bytes_sha256,
            "schema_archive_sha256": "3" * 64,
            "exit_code": 0,
            "executed_at": (self.now - timedelta(minutes=2)).isoformat(),
            "transport_bundle_sha256": "7" * 64,
        }
        args = dict(
            controller_repository="scafeomar-del/clasflo-release-controller",
            controller_commit=self.commit,
            verifier_source_sha256="4" * 64,
            application_commit=EXPECTED_SOURCE,
            project_ref=PROJECT,
            fingerprint_sha256="1" * 64,
            ledger_sha256="2" * 64,
            ledger_bytes_sha256=self.ledger_bytes_sha256,
            archive_sha256="3" * 64,
            transport_bundle_sha256="7" * 64,
            now=self.now,
        )
        result = validate_raw_byte_verifier_record(record, **args)
        self.assertIs(result["raw_byte_verifier_executed"], True)
        self.assertIs(result["production_execution_authorized"], False)
        for key, value, message in (
            ("exit_code", 2, "exit_code"),
            ("verifier_source_sha256", "5" * 64, "verifier source digest differs"),
            ("migration_ledger_sha256", "6" * 64, "migration_ledger_sha256"),
            ("migration_ledger_bytes_sha256", "6" * 64, "migration_ledger_bytes_sha256"),
        ):
            changed = copy.deepcopy(record)
            changed[key] = value
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, message):
                validate_raw_byte_verifier_record(changed, **args)
        changed = copy.deepcopy(record)
        changed["unexpected"] = True
        with self.assertRaisesRegex(ValueError, "Incomplete or unexpected"):
            validate_raw_byte_verifier_record(changed, **args)
