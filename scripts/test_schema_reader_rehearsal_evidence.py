import copy
import unittest
from datetime import datetime, timedelta, timezone

from schema_reader_rehearsal_evidence import (
    validate_rehearsal_manifest,
    PROJECT,
    EXPECTED_SOURCE,
    EXPECTED_SHA256,
    EXPECTED_DIGEST,
    EXPECTED_REMOVALS,
    REQUIRED_CHECKS,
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


if __name__ == "__main__":
    unittest.main()
