import copy
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import unittest
import zipfile
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import production_evidence
from schema_reader_rehearsal_evidence import verify_rehearsal_artifact_bytes
from production_evidence import (
    SCHEMA_READER_MIGRATION,
    _json_without_duplicate_keys,
    _read_rehearsal_artifact,
    validate_production_evidence,
)
from schema_reader_recovery import EXPECTED_SHA256, EXPECTED_SOURCE
from schema_reader_historical_evidence import EXPECTED_DIGEST
from schema_reader_rehearsal_evidence import EXPECTED_REMOVALS, REQUIRED_CHECKS
from release_controller import configured_production_baseline

TRUSTED_RELEASE_BASELINE = "5386d46c38d881dbb116a0e9029b89a4b4d92ccc"
ARCHIVE_SOURCE_BASELINE = "cc10d3c4ed9f5c100e7ffca714ed5d4b3698d0e2"
BASELINE = TRUSTED_RELEASE_BASELINE
CANDIDATE = "b" * 40
PROJECT = "production-project-ref"
FINGERPRINT = "c" * 64
CONTROLLER_SHA = "e" * 40
LEDGER_FIXTURE_BYTES = b'{"migrations":[{"version":"20260101000000","name":"fixture"}]}'
LEDGER_BYTES_SHA = hashlib.sha256(LEDGER_FIXTURE_BYTES).hexdigest()
LEDGER_CANONICAL_SHA = hashlib.sha256(b"20260101000000\tfixture").hexdigest()
LEDGER = LEDGER_CANONICAL_SHA
MIGRATION = "supabase/migrations/20990101000000_example.sql"
SQL_BYTES = b"select 1;\n"
SQL_HASH = hashlib.sha256(SQL_BYTES).hexdigest()
RELEASE_MANIFEST_PATH = "supabase/release-manifests/test-release.json"
RELEASE_ID = "test-release"
INVENTORY_ALLOWLIST = {
    "added_object_keys": ["public.example_new_object()"],
    "modified_object_keys": [],
    "removed_object_keys": [],
}
OBSERVED_DELTAS = copy.deepcopy(INVENTORY_ALLOWLIST)
RELEASE_MANIFEST = {
    "format_version": 1,
    "release_id": RELEASE_ID,
    "baseline": {
        "commit_sha": BASELINE,
        "project_ref": PROJECT,
        "schema_fingerprint_sha256": FINGERPRINT,
        "migration_ledger_sha256": LEDGER,
    },
    "migrations": [{"order": 1, "path": MIGRATION, "sha256": SQL_HASH}],
    "inventory_allowlist": INVENTORY_ALLOWLIST,
}
RELEASE_MANIFEST_BYTES = json.dumps(RELEASE_MANIFEST, sort_keys=True, separators=(",", ":")).encode()
RELEASE_MANIFEST_SHA = hashlib.sha256(RELEASE_MANIFEST_BYTES).hexdigest()
NOW = datetime(2026, 12, 13, 12, 0, tzinfo=timezone.utc)
CHANGES = [{"status": "A", "path": MIGRATION, "sha256": SQL_HASH}]
RUN_ID, ARTIFACT_ID, WORKFLOW_ID = 5001, 7001, 9001
REPO_ID, ACTOR_ID = 1222379658, 279347726
RUN_SHA = "9" * 40
SCHEMA_SQL_SHA = "d" * 64
BASELINE_ARCHIVE_SHA = "5" * 64
IMAGE_REFERENCE = "supabase/postgres:17.6.1.171"
IMAGE_MANIFEST_SHA = "6" * 64
IMAGE_INDEX_SHA = "7" * 64
IMAGE_ID = "sha256:" + "8" * 64
NETWORK_ID = "a" * 64
PRODUCER_CONSTANTS = {
    "BASELINE_ASSET_NAME": "fixture-schema.zip",
    "BASELINE_ASSET_SHA256": BASELINE_ARCHIVE_SHA,
    "BASELINE_ASSET_SIZE": 1000,
    "EXPECTED_ACTOR_ID": str(ACTOR_ID),
    "EXPECTED_AMD64_IMAGES": {IMAGE_REFERENCE: IMAGE_MANIFEST_SHA},
    "EXPECTED_IMAGE_INDEX_DIGESTS": {IMAGE_REFERENCE: IMAGE_INDEX_SHA},
    "EXPECTED_REPOSITORY": "org/repo",
    "EXPECTED_REPOSITORY_ID": str(REPO_ID),
    "PROJECT_REF": PROJECT,
    "RECONSTRUCTED_LEDGER_SHA256": LEDGER,
    "RECONSTRUCTED_SCHEMA_SHA256": FINGERPRINT,
    "SNAPSHOT_LEDGER_COUNT": 169,
    "RECONSTRUCTED_INVENTORY_COUNT": 2883,
    "RECONSTRUCTED_EFFECTIVE_PRIVILEGES_COUNT": 21162,
    "SNAPSHOT_LEDGER_FILE_SHA256": LEDGER_BYTES_SHA,
    "SNAPSHOT_LEDGER_SHA256": LEDGER,
    "SNAPSHOT_SCHEMA_SHA256": SCHEMA_SQL_SHA,
    "TRUSTED_RELEASE_BASELINE_SHA": TRUSTED_RELEASE_BASELINE,
    "TRUSTED_SCHEMA_SOURCE_BASELINE_SHA": ARCHIVE_SOURCE_BASELINE,
}


def _encoded(document):
    return (json.dumps(document, sort_keys=True, separators=(",", ":")) + "\n").encode()


def rehearsal_manifest():
    return {
        "passed": True, "restored_production_schema": True,
        "source_commit_sha": CANDIDATE, "completed_at_utc": "2026-12-13T11:30:00Z",
        "baseline_captured_at_utc": "2026-12-13T09:59:34Z",
        "github_repository": "org/repo", "github_repository_id": str(REPO_ID),
        "github_actor_id": str(ACTOR_ID), "github_event_name": "workflow_dispatch",
        "github_run_id": str(RUN_ID), "github_run_attempt": "1",
        "workflow_sha": RUN_SHA,
        "workflow_path": ".github/workflows/production-compatible-schema-rehearsal.yml",
        "pull_request_number": "44",
        "network_assessment": {
            "network_id": NETWORK_ID,
            "network_name": f"clasflo-schema-{RUN_ID}-1",
            "containers": 1, "container_platform": "linux/amd64",
            "internal": True, "host_binding_ipv4": "127.0.0.1",
            "images": [{
                "reference": IMAGE_REFERENCE, "index_digest": IMAGE_INDEX_SHA,
                "manifest_digest": IMAGE_MANIFEST_SHA, "local_image_id": IMAGE_ID,
            }],
        },
        "supabase_cli_version": "2.118.0",
        "bundle_sha256": "f" * 64, "production_mutations": False,
        "student_rows_read": False, "existing_objects_modified": 0,
        "existing_objects_removed": 0, "new_objects_outside_feature": 1,
        "production_project_ref": PROJECT, "baseline_commit_sha": BASELINE,
        "schema_fingerprint_sha256": FINGERPRINT, "migration_ledger_sha256": LEDGER,
        "candidate_sha": CANDIDATE, "migrations": [{"path": MIGRATION, "sha256": SQL_HASH}],
        "release_manifest_path": RELEASE_MANIFEST_PATH,
        "approved_release_manifest_sha256": RELEASE_MANIFEST_SHA,
        "release_id": RELEASE_ID,
        "inventory_allowlist": copy.deepcopy(INVENTORY_ALLOWLIST),
        "observed_inventory_deltas": copy.deepcopy(OBSERVED_DELTAS),
        "raw_byte_verifier": {
            "verifier_id": "clasflo-schema-reader-raw-byte-verifier/v1",
            "verifier_source_sha256": production_evidence.SCHEMA_READER_VERIFIER_SOURCE_SHA256,
            "controller_repository": "scafeomar-del/clasflo-release-controller",
            "controller_commit": CONTROLLER_SHA,
            "application_commit": CANDIDATE,
            "project_ref": PROJECT,
            "schema_fingerprint_sha256": FINGERPRINT,
            "migration_ledger_sha256": LEDGER,
            "migration_ledger_bytes_sha256": LEDGER_BYTES_SHA,
            "schema_archive_sha256": SCHEMA_SQL_SHA,
            "exit_code": 0,
            "executed_at": "2026-12-13T10:30:00Z",
            "transport_bundle_sha256": BASELINE_ARCHIVE_SHA,
        },
    }


def detail_manifest():
    return {
        "passed": True, "restored_production_schema": True,
        "source_commit_sha": CANDIDATE,
        "github_repository": "org/repo", "github_repository_id": str(REPO_ID),
        "github_actor_id": str(ACTOR_ID), "github_event_name": "workflow_dispatch",
        "github_run_id": str(RUN_ID), "github_run_attempt": "1",
        "workflow_sha": RUN_SHA, "approved_workflow_sha": RUN_SHA,
        "workflow_path": ".github/workflows/production-compatible-schema-rehearsal.yml",
        "pull_request_number": "44",
        "network_assessment": copy.deepcopy(rehearsal_manifest()["network_assessment"]),
        "supabase_cli_version": "2.118.0",
        "completed_at_utc": "2026-12-13T11:30:00Z",
        "baseline_captured_at_utc": "2026-12-13T09:59:34Z",
        "schema_snapshot_sha256": SCHEMA_SQL_SHA,
        "schema_snapshot_release_asset_sha256": BASELINE_ARCHIVE_SHA,
        "schema_snapshot_release_asset_size": 1000,
        "migration_ledger_bytes_sha256": LEDGER_BYTES_SHA,
        "migration_ledger_count": 169,
        "production_mutations": False, "student_rows_read": False,
        "existing_objects_modified": 0, "existing_objects_removed": 0,
        "new_objects_outside_feature": 1,
        "production_project_ref": PROJECT, "baseline_commit_sha": BASELINE,
        "schema_fingerprint_sha256": FINGERPRINT,
        "schema_object_inventory_sha256": "1" * 64,
        "schema_object_inventory_entry_count": 2883,
        "default_privilege_inventory_sha256": "2" * 64,
        "effective_privilege_inventory_sha256": "3" * 64,
        "effective_privilege_inventory_entry_count": 21162,
        "migration_ledger_sha256": LEDGER, "candidate_sha": CANDIDATE,
        "baseline_asset_provenance": {
            "asset_name": "fixture-schema.zip",
            "asset_digest": "sha256:" + BASELINE_ARCHIVE_SHA,
            "source_commit_sha": ARCHIVE_SOURCE_BASELINE, "source_project_ref": PROJECT,
            "transport": "owner-supplied-ephemeral-encrypted-actions-secrets",
        },
        "platform_notes": ["fixture"],
        "approved_release_manifest_sha256": RELEASE_MANIFEST_SHA,
        "release_manifest_path": RELEASE_MANIFEST_PATH, "release_id": RELEASE_ID,
        "inventory_allowlist": copy.deepcopy(INVENTORY_ALLOWLIST),
        "observed_inventory_deltas": copy.deepcopy(OBSERVED_DELTAS),
        "migration_replay_order": [MIGRATION],
        "migrations": [{"path": MIGRATION, "sha256": SQL_HASH}],
    }


def sec_regression_summary():
    # Synthetic protocol fixture only; these measurements are not a rehearsal result.
    passes = """native_retake assignment_lock_database_regression role_permissions
        student_first_hide_wait teacher_first_student_rejected_42501 unhide_progress_and_preservation
        sec05_identity_mutation_concurrency sec05_verified_identity_conflict sec05_teacher_match
        sec05_unrelated_identity_operations sec05_preservation primary_mutation_first
        primary_acceptance_first district_mutation_first district_acceptance_first alias_mutation_first
        alias_acceptance_first""".split()
    summary = dict.fromkeys(passes, "pass")
    summary.update(
        sec05_sqlstate_40001="observed", performance_scope="synthetic_local_database_only",
        cloud_run_performance="not_measured",
        matched_baseline_comparison="not_available_without_an_independently_restored_baseline_schema",
        matched_workload_manifest_sha256="ee5f65d733706ad82f6608374f9c0e44a7ff685fd695f4f498b0b95965455eca",
        latency_thresholds="none; measurements are reported without performance pass/fail cutoffs",
        deadlock_delta=0, unexpected_transaction_failures=0, expected_sqlstate_40001_conflicts=1,
        unexpected_deadlocks=0, worker_session_limit=4, transaction_chunk_limit=10,
        preservation_fingerprint_sha256="a" * 64,
        safety_timeouts_seconds=dict(session_connect=8, statement=20, transaction_lock=8,
                                    visibility_holder_lock=12, psql_worker=30),
    )
    latency = dict(latency_p50_ms=1.0, latency_p95_ms=2.0, throughput_operations_per_second=5.0)
    stages = ("student_progress", "profile_primary_email_mutations",
              "confirmed_alias_mutations", "verified_retake_acceptance")
    summary["student_cohorts"] = {
        str(size): {stage: dict(students=size, transactions=(size + 9) // 10,
                               transaction_failures=0, **latency) for stage in stages}
        for size in (25, 50, 100)
    }
    summary["independent_assignment_visibility_changes"] = dict(
        assignments=3, operations=6, transactions=3, transaction_failures=0,
        independent_assignment_transactions=True, **latency)
    summary["visibility_lock_contention"] = dict(
        transactions=2, transaction_failures=0, observed_lock_wait_ms=1., wall_wait_ms=2.)
    summary["identity_lock_contention"] = dict(
        expected_sqlstate_40001_conflicts=1, unexpected_transaction_failures=0,
        conflict_response_ms=1., unrelated_identity_operation_ms=2.)
    return summary


def image_manifest():
    return {
        "format": "clasflo-supabase-image-preflight/v1",
        "repository": "org/repo", "repository_id": str(REPO_ID),
        "actor_id": str(ACTOR_ID), "event_name": "workflow_dispatch",
        "run_id": str(RUN_ID), "run_attempt": "1",
        "workflow_sha": RUN_SHA,
        "workflow_path": ".github/workflows/production-compatible-schema-rehearsal.yml",
        "candidate_sha": CANDIDATE, "captured_at_utc": "2026-12-13T10:00:00Z",
        "supabase_cli_version": "2.118.0",
        "images": [{
            "reference": IMAGE_REFERENCE, "oci_index_digest": IMAGE_INDEX_SHA,
            "amd64_manifest_digest": IMAGE_MANIFEST_SHA, "local_image_id": IMAGE_ID,
        }],
    }


def artifact_zip(manifest=None, details=None, image=None, cleanup_override=None):
    rehearsal = copy.deepcopy(manifest or rehearsal_manifest())
    details = copy.deepcopy(details or detail_manifest())
    image = copy.deepcopy(image or image_manifest())
    detail_bytes = _encoded(details)
    rehearsal["bundle_sha256"] = hashlib.sha256(detail_bytes).hexdigest()
    rehearsal_bytes = _encoded(rehearsal)
    image_bytes = _encoded(image)
    completed = datetime.fromisoformat(details["completed_at_utc"].replace("Z", "+00:00"))
    cleanup_started = completed + timedelta(minutes=1)
    cleanup_verified = completed + timedelta(minutes=2)
    cleanup = {
        "format": "clasflo-production-rehearsal-cleanup/v1",
        "status": "passed", "reason": "all_owned_resources_absent",
        "repository": "org/repo", "repository_id": str(REPO_ID),
        "actor_id": str(ACTOR_ID), "event_name": "workflow_dispatch",
        "run_id": str(RUN_ID), "run_attempt": "1", "workflow_sha": RUN_SHA,
        "workflow_path": ".github/workflows/production-compatible-schema-rehearsal.yml",
        "candidate_sha": CANDIDATE, "pull_request_number": "44",
        "network_name": f"clasflo-schema-{RUN_ID}-1", "network_id": NETWORK_ID,
        "cleanup_started_at_utc": cleanup_started.isoformat().replace("+00:00", "Z"),
        "verified_at_utc": cleanup_verified.isoformat().replace("+00:00", "Z"),
        "ownership_checks_passed": True,
        "resource_absence": {"containers": True, "network": True, "volumes": True},
        "manifest_sha256": {
            "image-evidence.json": hashlib.sha256(image_bytes).hexdigest(),
            "production-rehearsal.json": hashlib.sha256(rehearsal_bytes).hexdigest(),
            "production-rehearsal-details.json": hashlib.sha256(detail_bytes).hexdigest(),
        },
    }
    if cleanup_override:
        cleanup.update(copy.deepcopy(cleanup_override))
    cleanup["evidence_sha256"] = hashlib.sha256(_encoded(cleanup)).hexdigest()
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("production-rehearsal.json", rehearsal_bytes)
        archive.writestr("production-rehearsal-details.json", detail_bytes)
        archive.writestr("image-evidence.json", image_bytes)
        archive.writestr("cleanup-evidence.json", _encoded(cleanup))
    return output.getvalue()


def valid_evidence():
    return {
        "format": "clasflo-production-schema-evidence/v1",
        "production_project_ref": PROJECT, "baseline_commit_sha": BASELINE,
        "schema_fingerprint_sha256": FINGERPRINT, "migration_ledger_sha256": LEDGER,
        "baseline_captured_at_utc": "2026-12-13T09:59:34Z", "candidate_sha": CANDIDATE,
        "rehearsal_provenance": {
            "run_id": RUN_ID, "run_attempt": 1, "workflow_id": WORKFLOW_ID,
            "workflow_path": ".github/workflows/production-compatible-schema-rehearsal.yml",
            "head_sha": RUN_SHA, "event": "workflow_dispatch", "repository_id": REPO_ID,
            "actor_id": ACTOR_ID, "artifact_id": ARTIFACT_ID,
            "artifact_name": f"production-schema-rehearsal-{RUN_ID}-1",
            "artifact_digest": "sha256:" + hashlib.sha256(artifact_zip()).hexdigest(),
        },
    }


def github_json(url, _token, payload=None):
    if url.endswith(f"/actions/runs/{RUN_ID}"):
        return {"id": RUN_ID, "run_attempt": 1, "workflow_id": WORKFLOW_ID,
                "path": ".github/workflows/production-compatible-schema-rehearsal.yml",
                "head_sha": RUN_SHA, "event": "workflow_dispatch", "status": "completed",
                "conclusion": "success", "head_branch": "main",
                "repository": {"id": REPO_ID, "full_name": "org/repo"},
                "actor": {"id": ACTOR_ID},
                "run_started_at": "2026-12-13T09:00:00Z",
                "updated_at": "2026-12-13T11:45:00Z"}
    if url.endswith(f"/actions/runs/{RUN_ID}/artifacts?per_page=100"):
        payload = payload or artifact_zip()
        return {"artifacts": [{
            "id": ARTIFACT_ID, "name": f"production-schema-rehearsal-{RUN_ID}-1",
            "expired": False, "size_in_bytes": len(payload),
            "digest": "sha256:" + hashlib.sha256(payload).hexdigest(),
        }]}
    raise AssertionError("unexpected GitHub evidence API request")


class ProductionEvidenceTests(unittest.TestCase):
    def test_schema_reader_verifier_pin_matches_checkout_bytes(self):
        path = Path(__file__).with_name("schema_reader_rehearsal_evidence.py")
        self.assertEqual(
            production_evidence.SCHEMA_READER_VERIFIER_SOURCE_SHA256,
            hashlib.sha256(path.read_bytes()).hexdigest(),
        )

    @staticmethod
    def fake_git(_root, *args):
        if args[0] == "merge-base":
            return b""
        if args[-1].endswith(RELEASE_MANIFEST_PATH):
            return RELEASE_MANIFEST_BYTES
        if args[-1].endswith("scripts/production_compatible_schema_artifact_rehearsal.py"):
            return "\n".join(
                f"{key} = {value!r}" for key, value in PRODUCER_CONSTANTS.items()
            ).encode()
        return SQL_BYTES if args[-1].endswith(".sql") else b"trusted rehearsal workflow\n"

    def validate(self, evidence, payload=None, *, changes=CHANGES,
                 trusted_controller_sha=None, run_transform=None):
        payload = artifact_zip() if payload is None else payload
        def fake_api(url, token):
            result = github_json(url, token, payload)
            if run_transform and url.endswith(f"/actions/runs/{RUN_ID}"):
                return run_transform(result)
            return result
        with patch("production_evidence._literal_source_constants", return_value=PRODUCER_CONSTANTS), \
             patch("production_evidence._github_get_json", side_effect=fake_api), \
             patch("production_evidence._github_get_bytes", return_value=payload), \
             patch("production_evidence._git", side_effect=self.fake_git):
            return validate_production_evidence(
                evidence, baseline_sha=BASELINE, candidate_sha=CANDIDATE,
                expected_project_ref=PROJECT, expected_fingerprint_sha256=FINGERPRINT,
                expected_ledger_sha256=LEDGER, changes=changes, now=NOW, repo_root="synthetic",
                github_token="read-only-test-token", repo_full_name="org/repo",
                expected_repository_id=REPO_ID, expected_actor_id=ACTOR_ID,
                trusted_controller_sha=(
                    CONTROLLER_SHA if trusted_controller_sha is None else trusted_controller_sha
                ))

    def test_sec_summary_authenticates_as_part_of_bound_artifact(self):
        details = detail_manifest()
        details["security_regression_summary"] = sec_regression_summary()
        payload = artifact_zip(details=details)
        evidence = valid_evidence()
        evidence["rehearsal_provenance"]["artifact_digest"] = "sha256:" + hashlib.sha256(payload).hexdigest()
        self.assertEqual(self.validate(evidence, payload)["inventory_allowlist"], INVENTORY_ALLOWLIST)

    def test_sec_migration_requires_summary_even_with_renamed_release_and_pr(self):
        # The fixture PR and release ID are deliberately not #688 / its old ID.
        path = "supabase/migrations/20261217110448_class_assignment_visibility.sql"
        changed_manifest = copy.deepcopy(RELEASE_MANIFEST)
        changed_manifest["migrations"][0]["path"] = path
        manifest_bytes = json.dumps(changed_manifest, sort_keys=True, separators=(",", ":")).encode()
        digest = hashlib.sha256(manifest_bytes).hexdigest()
        rehearsal = rehearsal_manifest()
        details = detail_manifest()
        for doc in (rehearsal, details):
            doc["approved_release_manifest_sha256"] = digest
            doc["migrations"][0]["path"] = path
        details["migration_replay_order"] = [path]
        changes = [{"status": "A", "path": path, "sha256": SQL_HASH}]
        original_fake_git = self.fake_git
        def candidate_git(root, *args):
            return manifest_bytes if args[-1].endswith(RELEASE_MANIFEST_PATH) else original_fake_git(root, *args)
        for summary_present in (False, True):
            if summary_present:
                details["security_regression_summary"] = sec_regression_summary()
            payload = artifact_zip(rehearsal, details)
            evidence = valid_evidence()
            evidence["rehearsal_provenance"]["artifact_digest"] = "sha256:" + hashlib.sha256(payload).hexdigest()
            with patch.object(self, "fake_git", side_effect=candidate_git):
                if summary_present:
                    self.assertEqual(self.validate(evidence, payload, changes=changes)["inventory_allowlist"], INVENTORY_ALLOWLIST)
                else:
                    with self.assertRaisesRegex(ValueError, "production rehearsal details"):
                        self.validate(evidence, payload, changes=changes)

    def test_sec_summary_rejects_malformed_or_missing_assertions(self):
        details = dict(detail_manifest(), security_regression_summary=sec_regression_summary())
        detail_fields = set(detail_manifest())
        production_evidence._validate_sec_detail_fields(details, detail_fields)
        for mutate in (
            lambda s: s.pop("primary_mutation_first"),
            lambda s: s.update(role_permissions="fail"),
            lambda s: s.update(deadlock_delta=False),
            lambda s: s.update(cloud_run_performance="pass"),
            lambda s: s.update(unexpected_deadlocks=1),
            lambda s: s.update(extra="x"),
            lambda s: s["student_cohorts"]["50"]["student_progress"].update(transactions=4),
            lambda s: s["student_cohorts"]["50"]["student_progress"].update(latency_p95_ms=float("nan")),
            lambda s: s["student_cohorts"]["50"]["student_progress"].update(latency_p50_ms=3),
            lambda s: s["identity_lock_contention"].update(expected_sqlstate_40001_conflicts=0),
            lambda s: s["safety_timeouts_seconds"].update(statement=0),
        ):
            mutated = copy.deepcopy(details)
            mutate(mutated["security_regression_summary"])
            with self.assertRaises(ValueError):
                production_evidence._validate_sec_detail_fields(mutated, detail_fields)
        overrides = [{"pull_request_number": "688"},
                     {"release_id": "pr688-retake-assignment-visibility-2026-12-21"}]
        overrides += [{"migrations": [{"path": path}]} for path in
                      production_evidence.SEC_REHEARSAL_MIGRATION_PATHS]
        for override in overrides:
            with self.subTest(override=override), self.assertRaises(ValueError):
                production_evidence._validate_sec_detail_fields(dict(detail_manifest(), **override), detail_fields)

    def test_production_baseline_configuration_fails_closed_when_missing(self):
        with self.assertRaisesRegex(ValueError, "trusted production schema baseline"):
            configured_production_baseline({"CANDIDATE_ENVIRONMENT": "production"})
        self.assertIsNone(configured_production_baseline({"CANDIDATE_ENVIRONMENT": "isolated"}))

    def test_accepts_fresh_exact_authenticated_rehearsal_artifact(self):
        result = self.validate(valid_evidence())
        self.assertEqual(result["baseline_commit_sha"], BASELINE)
        self.assertEqual(result["migrations"], [{"path": MIGRATION, "sha256": SQL_HASH}])
        self.assertEqual(result["release_manifest_path"], RELEASE_MANIFEST_PATH)
        self.assertEqual(result["inventory_allowlist"], INVENTORY_ALLOWLIST)
        self.assertEqual(result["observed_inventory_deltas"], OBSERVED_DELTAS)
        documents, _raw_files = _read_rehearsal_artifact(artifact_zip())
        raw_verifier = documents["production-rehearsal.json"]["raw_byte_verifier"]
        details = documents["production-rehearsal-details.json"]
        self.assertNotEqual(raw_verifier["migration_ledger_bytes_sha256"],
                            raw_verifier["migration_ledger_sha256"])
        self.assertEqual(raw_verifier["migration_ledger_bytes_sha256"],
                         details["migration_ledger_bytes_sha256"])
        self.assertEqual(raw_verifier["schema_archive_sha256"], details["schema_snapshot_sha256"])
        self.assertEqual(raw_verifier["transport_bundle_sha256"],
                         details["schema_snapshot_release_asset_sha256"])

    def test_accepts_authenticated_refreshed_count_pins(self):
        refreshed = {
            "SNAPSHOT_LEDGER_COUNT": 174,
            "RECONSTRUCTED_INVENTORY_COUNT": 2895,
            "RECONSTRUCTED_EFFECTIVE_PRIVILEGES_COUNT": 21198,
        }
        details = detail_manifest()
        details.update(migration_ledger_count=174,
                       schema_object_inventory_entry_count=2895,
                       effective_privilege_inventory_entry_count=21198)
        payload = artifact_zip(details=details)
        evidence = valid_evidence()
        evidence["rehearsal_provenance"]["artifact_digest"] = (
            "sha256:" + hashlib.sha256(payload).hexdigest()
        )
        with patch.dict(PRODUCER_CONSTANTS, refreshed):
            literal = production_evidence._literal_source_constants(
                self.fake_git(None, "show", "scripts/production_compatible_schema_artifact_rehearsal.py")
            )
            for key, value in refreshed.items():
                self.assertEqual(literal[key], value)
            self.assertEqual(self.validate(evidence, payload)["baseline_commit_sha"], BASELINE)

    def test_rejects_count_pin_mismatch_and_invalid_types(self):
        expected = {
            "SNAPSHOT_LEDGER_COUNT": (174, "migration_ledger_count"),
            "RECONSTRUCTED_INVENTORY_COUNT": (2895, "schema_object_inventory_entry_count"),
            "RECONSTRUCTED_EFFECTIVE_PRIVILEGES_COUNT": (21198, "effective_privilege_inventory_entry_count"),
        }
        refreshed = {pin: pair[0] for pin, pair in expected.items()}
        details = detail_manifest()
        details.update({field: count for count, field in expected.values()})
        def payload_for(doc):
            payload = artifact_zip(details=doc)
            evidence = valid_evidence()
            evidence["rehearsal_provenance"]["artifact_digest"] = (
                "sha256:" + hashlib.sha256(payload).hexdigest()
            )
            return evidence, payload
        with patch.dict(PRODUCER_CONSTANTS, refreshed):
            for pin, (count, field) in expected.items():
                with self.subTest(pin=pin, case="mismatch"):
                    wrong = dict(details, **{field: count - 1})
                    with self.assertRaises(ValueError):
                        self.validate(*payload_for(wrong))
                for invalid in (True, 0, -1, float(count), str(count)):
                    with self.subTest(pin=pin, invalid=invalid):
                        with patch.dict(PRODUCER_CONSTANTS, {pin: invalid}):
                            wrong = dict(details, **{field: invalid})
                            with self.assertRaisesRegex(ValueError, f"invalid {pin}"):
                                self.validate(*payload_for(wrong))

    def test_requires_literal_inventory_count_pins(self):
        for pin in ("RECONSTRUCTED_INVENTORY_COUNT", "RECONSTRUCTED_EFFECTIVE_PRIVILEGES_COUNT"):
            with self.subTest(pin=pin):
                missing = {k: v for k, v in PRODUCER_CONSTANTS.items() if k != pin}
                source = "\n".join(f"{key} = {value!r}" for key, value in missing.items()).encode()
                with self.assertRaisesRegex(ValueError, "source pins are incomplete"):
                    production_evidence._literal_source_constants(source)

    def test_distinct_release_and_archive_baselines_are_authenticated(self):
        calls = []
        def recording_git(root, *args):
            calls.append(args)
            return self.fake_git(root, *args)
        with patch("production_evidence._literal_source_constants", return_value=PRODUCER_CONSTANTS), \
             patch("production_evidence._github_get_json", side_effect=lambda url, token: github_json(url, token, artifact_zip())), \
             patch("production_evidence._github_get_bytes", return_value=artifact_zip()), \
             patch("production_evidence._git", side_effect=recording_git):
            result = validate_production_evidence(
                valid_evidence(), baseline_sha=TRUSTED_RELEASE_BASELINE, candidate_sha=CANDIDATE,
                expected_project_ref=PROJECT, expected_fingerprint_sha256=FINGERPRINT,
                expected_ledger_sha256=LEDGER, changes=CHANGES, now=NOW, repo_root="synthetic",
                github_token="read-only-test-token", repo_full_name="org/repo",
                expected_repository_id=REPO_ID, expected_actor_id=ACTOR_ID,
                trusted_controller_sha=CONTROLLER_SHA,
            )
        self.assertEqual(result["baseline_commit_sha"], TRUSTED_RELEASE_BASELINE)
        self.assertNotEqual(TRUSTED_RELEASE_BASELINE, ARCHIVE_SOURCE_BASELINE)
        self.assertIn(("merge-base", "--is-ancestor", TRUSTED_RELEASE_BASELINE, ARCHIVE_SOURCE_BASELINE), calls)
        self.assertIn(("diff", "--exit-code", TRUSTED_RELEASE_BASELINE, ARCHIVE_SOURCE_BASELINE,
                       "--", "supabase/migrations/"), calls)
        self.assertEqual(detail_manifest()["baseline_asset_provenance"]["source_commit_sha"], ARCHIVE_SOURCE_BASELINE)

    def test_rejects_non_descendant_archive_source_baseline(self):
        def wrong_ancestry(root, *args):
            if args == ("merge-base", "--is-ancestor", TRUSTED_RELEASE_BASELINE, ARCHIVE_SOURCE_BASELINE):
                raise subprocess.CalledProcessError(1, ["git", *args])
            return self.fake_git(root, *args)
        with patch("production_evidence._literal_source_constants", return_value=PRODUCER_CONSTANTS), \
             patch("production_evidence._github_get_json", side_effect=lambda url, token: github_json(url, token, artifact_zip())), \
             patch("production_evidence._github_get_bytes", return_value=artifact_zip()), \
             patch("production_evidence._git", side_effect=wrong_ancestry):
            with self.assertRaisesRegex(ValueError, "not a migration-equivalent descendant"):
                validate_production_evidence(
                    valid_evidence(), baseline_sha=TRUSTED_RELEASE_BASELINE, candidate_sha=CANDIDATE,
                    expected_project_ref=PROJECT, expected_fingerprint_sha256=FINGERPRINT,
                    expected_ledger_sha256=LEDGER, changes=CHANGES, now=NOW, repo_root="synthetic",
                    github_token="read-only-test-token", repo_full_name="org/repo",
                    expected_repository_id=REPO_ID, expected_actor_id=ACTOR_ID,
                    trusted_controller_sha=CONTROLLER_SHA,
                )

    @unittest.skipUnless(os.environ.get("CLASFLO_TEST_APPLICATION_REPO"),
                         "cross-repository Git history is supplied by the offline integration harness")
    def test_distinct_baselines_against_actual_application_git_history(self):
        app_root = Path(os.environ["CLASFLO_TEST_APPLICATION_REPO"])
        payload = artifact_zip()
        def actual_lineage_or_fixture(root, *args):
            if args in (
                ("cat-file", "-e", f"{ARCHIVE_SOURCE_BASELINE}^{{commit}}"),
                ("merge-base", "--is-ancestor", TRUSTED_RELEASE_BASELINE, ARCHIVE_SOURCE_BASELINE),
                ("diff", "--exit-code", TRUSTED_RELEASE_BASELINE, ARCHIVE_SOURCE_BASELINE,
                 "--", "supabase/migrations/"),
                ("merge-base", "--is-ancestor", TRUSTED_RELEASE_BASELINE, "9753e186619a5709a9d8183a3e2fce27047bb432"),
            ):
                completed = subprocess.run(
                    ["git", "-C", str(app_root), *args], check=True,
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                )
                return completed.stdout
            return self.fake_git(root, *args)
        with patch("production_evidence._literal_source_constants", return_value=PRODUCER_CONSTANTS), \
             patch("production_evidence._github_get_json", side_effect=lambda url, token: github_json(url, token, payload)), \
             patch("production_evidence._github_get_bytes", return_value=payload), \
             patch("production_evidence._git", side_effect=actual_lineage_or_fixture):
            result = validate_production_evidence(
                valid_evidence(), baseline_sha=TRUSTED_RELEASE_BASELINE, candidate_sha=CANDIDATE,
                expected_project_ref=PROJECT, expected_fingerprint_sha256=FINGERPRINT,
                expected_ledger_sha256=LEDGER, changes=CHANGES, now=NOW, repo_root=app_root,
                github_token="read-only-test-token", repo_full_name="org/repo",
                expected_repository_id=REPO_ID, expected_actor_id=ACTOR_ID,
                trusted_controller_sha=CONTROLLER_SHA,
            )
        self.assertEqual(result["baseline_commit_sha"], TRUSTED_RELEASE_BASELINE)
        bad_constants = dict(PRODUCER_CONSTANTS)
        bad_constants["TRUSTED_SCHEMA_SOURCE_BASELINE_SHA"] = "9753e186619a5709a9d8183a3e2fce27047bb432"
        with patch("production_evidence._literal_source_constants", return_value=bad_constants), \
             patch("production_evidence._github_get_json", side_effect=lambda url, token: github_json(url, token, payload)), \
             patch("production_evidence._github_get_bytes", return_value=payload), \
             patch("production_evidence._git", side_effect=actual_lineage_or_fixture):
            with self.assertRaisesRegex(ValueError, "not a migration-equivalent descendant"):
                validate_production_evidence(
                    valid_evidence(), baseline_sha=TRUSTED_RELEASE_BASELINE, candidate_sha=CANDIDATE,
                    expected_project_ref=PROJECT, expected_fingerprint_sha256=FINGERPRINT,
                    expected_ledger_sha256=LEDGER, changes=CHANGES, now=NOW, repo_root=app_root,
                    github_token="read-only-test-token", repo_full_name="org/repo",
                    expected_repository_id=REPO_ID, expected_actor_id=ACTOR_ID,
                    trusted_controller_sha=CONTROLLER_SHA,
                )

    def test_prepare_workflow_binds_approved_controller_environment_name(self):
        root = Path(__file__).resolve().parents[1]
        workflow = (root / ".github/workflows/prepare.yml").read_text()
        step = workflow.split("- name: Authenticate and prepare the exact artifact", 1)[1].split("- name:", 1)[0]
        self.assertIn("CONTROLLER_SHA: ${{ inputs.controller_sha }}", step)
        self.assertIn("APPROVED_CONTROLLER_SHA: ${{ inputs.controller_sha }}", step)
        self.assertIn('trusted_controller_sha=os.environ.get("APPROVED_CONTROLLER_SHA")',
                      (root / "scripts/prepare_release.py").read_text())
        for workflow_path in (".github/workflows/promote.yml", ".github/workflows/promote-production.yml"):
            promotion = (root / workflow_path).read_text()
            self.assertIn("CONTROLLER_SHA: ${{ inputs.controller_sha }}", promotion)
        self.assertIn('controller_sha = os.environ.get("CONTROLLER_SHA", "")',
                      (root / "scripts/promote_release.py").read_text())

    def test_accepts_manifest_authorized_nonzero_inventory_counter(self):
        manifest = rehearsal_manifest()
        self.assertEqual(manifest["new_objects_outside_feature"], 1)
        self.assertEqual(self.validate(valid_evidence())["inventory_allowlist"], INVENTORY_ALLOWLIST)

    def test_rejects_unauthorized_inventory_deltas_and_counter_drift(self):
        variants = []
        unauthorized = rehearsal_manifest()
        unauthorized["observed_inventory_deltas"]["added_object_keys"] = ["public.unapproved()"]
        variants.append(unauthorized)
        understated = rehearsal_manifest()
        understated["new_objects_outside_feature"] = 0
        variants.append(understated)
        for manifest in variants:
            evidence = valid_evidence()
            evidence["rehearsal_provenance"]["artifact_digest"] = "sha256:" + hashlib.sha256(artifact_zip(manifest)).hexdigest()
            with self.subTest(manifest=manifest), self.assertRaises(ValueError):
                self.validate(evidence, artifact_zip(manifest))

    def test_rejects_release_manifest_or_artifact_binding_drift(self):
        variants = []
        mismatch = rehearsal_manifest()
        mismatch["inventory_allowlist"]["added_object_keys"] = ["public.different()"]
        variants.append(mismatch)
        unknown = rehearsal_manifest()
        unknown["observed_inventory_deltas"]["unexpected"] = []
        variants.append(unknown)
        unsorted = rehearsal_manifest()
        unsorted["observed_inventory_deltas"]["added_object_keys"] = ["public.z()", "public.a()"]
        variants.append(unsorted)
        for manifest in variants:
            evidence = valid_evidence()
            evidence["rehearsal_provenance"]["artifact_digest"] = "sha256:" + hashlib.sha256(artifact_zip(manifest)).hexdigest()
            with self.subTest(manifest=manifest), self.assertRaises(ValueError):
                self.validate(evidence, artifact_zip(manifest))

    def test_rejects_manifest_hash_identity_baseline_and_migration_drift(self):
        variants = []
        changed = copy.deepcopy(RELEASE_MANIFEST)
        changed["release_id"] = "other-release"
        variants.append((changed, {}, "mismatched identity"))
        changed = copy.deepcopy(RELEASE_MANIFEST)
        changed["format_version"] = 2
        variants.append((changed, {}, "mismatched identity"))
        changed = copy.deepcopy(RELEASE_MANIFEST)
        changed["unexpected"] = True
        variants.append((changed, {}, "mismatched identity"))
        changed = copy.deepcopy(RELEASE_MANIFEST)
        changed["baseline"]["commit_sha"] = "0" * 40
        variants.append((changed, {}, "different trusted baseline"))
        changed = copy.deepcopy(RELEASE_MANIFEST)
        changed["migrations"][0]["sha256"] = "0" * 64
        variants.append((changed, {}, "migration order, paths, or hashes"))
        for changed_manifest, artifact_overrides, expected_error in variants:
            encoded = json.dumps(changed_manifest, sort_keys=True, separators=(",", ":")).encode()
            rehearsal = rehearsal_manifest()
            rehearsal.update(artifact_overrides)
            rehearsal["approved_release_manifest_sha256"] = hashlib.sha256(encoded).hexdigest()
            payload = artifact_zip(rehearsal)
            evidence = valid_evidence()
            evidence["rehearsal_provenance"]["artifact_digest"] = "sha256:" + hashlib.sha256(payload).hexdigest()
            with patch("production_evidence._github_get_json", side_effect=lambda url, token: github_json(url, token, payload)), \
                 patch("production_evidence._github_get_bytes", return_value=payload), \
                 patch("production_evidence._git", side_effect=lambda _root, *args: encoded if args[-1].endswith(RELEASE_MANIFEST_PATH) else self.fake_git(_root, *args)), \
                 self.subTest(manifest=changed_manifest), self.assertRaisesRegex(ValueError, expected_error):
                validate_production_evidence(evidence, baseline_sha=BASELINE, candidate_sha=CANDIDATE,
                    expected_project_ref=PROJECT, expected_fingerprint_sha256=FINGERPRINT,
                    expected_ledger_sha256=LEDGER, changes=CHANGES, now=NOW, repo_root="synthetic",
                    github_token="token", repo_full_name="org/repo",
                    expected_repository_id=REPO_ID, expected_actor_id=ACTOR_ID,
                    trusted_controller_sha=CONTROLLER_SHA)
        bad_binding = valid_evidence()
        manifest = rehearsal_manifest()
        manifest["approved_release_manifest_sha256"] = "0" * 64
        bad_binding["rehearsal_provenance"]["artifact_digest"] = "sha256:" + hashlib.sha256(artifact_zip(manifest)).hexdigest()
        with self.assertRaisesRegex(ValueError, "digest differs"):
            self.validate(bad_binding, artifact_zip(manifest))

    def test_authenticated_schema_reader_attestation_is_bound_to_pinned_sources(self):
        controller_sha = "e" * 40
        changes = [{"status": "A", "path": SCHEMA_READER_MIGRATION,
                    "sha256": SQL_HASH}]
        manifest = rehearsal_manifest()
        manifest["migrations"] = [{"path": SCHEMA_READER_MIGRATION,
                                    "sha256": SQL_HASH}]
        manifest["schema_reader_attestation"] = {
            "format": "clasflo-schema-reader-rehearsal/v1",
            "project_ref": PROJECT,
            "application_commit": CANDIDATE,
            "controller_commit": controller_sha,
            "migration_sha256": SQL_HASH,
            "historical_sql_sha256": EXPECTED_DIGEST,
            "schema_fingerprint_sha256": FINGERPRINT,
            "migration_ledger_sha256": LEDGER,
            "migration_ledger_bytes_sha256": LEDGER_BYTES_SHA,
            "schema_archive_sha256": SCHEMA_SQL_SHA,
            "captured_at": "2026-12-13T10:00:00Z",
            "completed_at": "2026-12-13T11:30:00Z",
            "public_execute_removed": sorted(EXPECTED_REMOVALS),
            "checks": dict(REQUIRED_CHECKS),
        }
        manifest["raw_byte_verifier"]["executed_at"] = "2026-12-13T10:20:00Z"
        payload = artifact_zip(manifest)
        evidence = valid_evidence()
        evidence["rehearsal_provenance"]["artifact_digest"] = (
            "sha256:" + hashlib.sha256(payload).hexdigest()
        )
        release_binding = {
            "release_manifest_path": RELEASE_MANIFEST_PATH,
            "approved_release_manifest_sha256": RELEASE_MANIFEST_SHA,
            "release_id": RELEASE_ID,
            "inventory_allowlist": INVENTORY_ALLOWLIST,
            "observed_inventory_deltas": OBSERVED_DELTAS,
        }
        with patch("production_evidence.SCHEMA_READER_MIGRATION_SHA256", SQL_HASH), \
             patch("production_evidence.SCHEMA_READER_APPLICATION_COMMIT", CANDIDATE), \
             patch("production_evidence._approved_release_manifest", return_value=release_binding):
            result = self.validate(
                evidence, payload, changes=changes,
                trusted_controller_sha=controller_sha,
            )
            self.assertEqual(result["candidate_sha"], CANDIDATE)
            missing_verifier = copy.deepcopy(manifest)
            missing_verifier.pop("raw_byte_verifier")
            missing_verifier_payload = artifact_zip(missing_verifier)
            missing_verifier_evidence = valid_evidence()
            missing_verifier_evidence["rehearsal_provenance"]["artifact_digest"] = (
                "sha256:" + hashlib.sha256(missing_verifier_payload).hexdigest()
            )
            with self.assertRaisesRegex(ValueError, "incomplete or contains unexpected fields"):
                self.validate(missing_verifier_evidence, missing_verifier_payload,
                              changes=changes, trusted_controller_sha=controller_sha)

            failed_verifier = copy.deepcopy(manifest)
            failed_verifier["raw_byte_verifier"]["exit_code"] = 1
            failed_payload = artifact_zip(failed_verifier)
            failed_evidence = valid_evidence()
            failed_evidence["rehearsal_provenance"]["artifact_digest"] = (
                "sha256:" + hashlib.sha256(failed_payload).hexdigest()
            )
            with self.assertRaisesRegex(ValueError, "record mismatch: exit_code"):
                self.validate(failed_evidence, failed_payload, changes=changes,
                              trusted_controller_sha=controller_sha)

            raw_digest_drift = copy.deepcopy(manifest)
            raw_digest_drift["raw_byte_verifier"]["migration_ledger_bytes_sha256"] = "0" * 64
            raw_digest_payload = artifact_zip(raw_digest_drift)
            raw_digest_evidence = valid_evidence()
            raw_digest_evidence["rehearsal_provenance"]["artifact_digest"] = (
                "sha256:" + hashlib.sha256(raw_digest_payload).hexdigest()
            )
            with self.assertRaisesRegex(ValueError, "record mismatch: migration_ledger_bytes_sha256"):
                self.validate(raw_digest_evidence, raw_digest_payload, changes=changes,
                              trusted_controller_sha=controller_sha)

            wrong_bundle = copy.deepcopy(manifest)
            wrong_bundle["raw_byte_verifier"]["transport_bundle_sha256"] = "0" * 64
            wrong_bundle_payload = artifact_zip(wrong_bundle)
            wrong_bundle_evidence = valid_evidence()
            wrong_bundle_evidence["rehearsal_provenance"]["artifact_digest"] = (
                "sha256:" + hashlib.sha256(wrong_bundle_payload).hexdigest()
            )
            with self.assertRaisesRegex(ValueError, "transport bundle digest"):
                self.validate(wrong_bundle_evidence, wrong_bundle_payload,
                              changes=changes, trusted_controller_sha=controller_sha)

            outside_interval = copy.deepcopy(manifest)
            outside_interval["raw_byte_verifier"]["executed_at"] = "2026-12-13T12:00:00Z"
            outside_payload = artifact_zip(outside_interval)
            outside_evidence = valid_evidence()
            outside_evidence["rehearsal_provenance"]["artifact_digest"] = (
                "sha256:" + hashlib.sha256(outside_payload).hexdigest()
            )
            with self.assertRaisesRegex(ValueError, "outside the authenticated rehearsal interval"):
                self.validate(outside_evidence, outside_payload,
                              changes=changes, trusted_controller_sha=controller_sha)
            with self.assertRaisesRegex(ValueError, "authenticated pinned controller commit"):
                self.validate(evidence, payload, changes=changes, trusted_controller_sha="")

            missing = copy.deepcopy(manifest)
            missing.pop("schema_reader_attestation")
            missing_payload = artifact_zip(missing)
            missing_evidence = valid_evidence()
            missing_evidence["rehearsal_provenance"]["artifact_digest"] = (
                "sha256:" + hashlib.sha256(missing_payload).hexdigest()
            )
            with self.assertRaisesRegex(ValueError, "production rehearsal summary is incomplete"):
                self.validate(
                    missing_evidence, missing_payload, changes=changes,
                    trusted_controller_sha=controller_sha,
                )

    def test_rejects_duplicate_json_fields(self):
        with self.assertRaisesRegex(ValueError, "duplicate field"):
            _json_without_duplicate_keys('{"release_id":"one","release_id":"two"}')

    def test_revalidates_normalized_evidence_and_rejects_modified_migrations(self):
        result = self.validate(valid_evidence())
        self.assertEqual(self.validate(result), result)
        changed = copy.deepcopy(result)
        changed["migrations"][0]["sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "normalized production evidence"):
            self.validate(changed)

    def test_rejects_source_replay_only_or_untrusted_workflow(self):
        evidence = valid_evidence()
        evidence["rehearsal_provenance"]["workflow_path"] = ".github/workflows/fortune-frenzy-migration-verification.yml"
        with self.assertRaisesRegex(ValueError, "source-replay-only"):
            self.validate(evidence)

    def test_keeps_trusted_workflow_sha_separate_from_candidate_sha(self):
        git_calls = []

        def candidate_has_different_workflow(root, *args):
            git_calls.append(args)
            if args[0] == "show" and args[-1] == f"{CANDIDATE}:{production_evidence.REHEARSAL_WORKFLOW}":
                return b"candidate workflow intentionally differs"
            return self.fake_git(root, *args)

        with patch("production_evidence._literal_source_constants", return_value=PRODUCER_CONSTANTS), \
             patch("production_evidence._github_get_json", side_effect=lambda url, token: github_json(url, token, artifact_zip())), \
             patch("production_evidence._github_get_bytes", return_value=artifact_zip()), \
             patch("production_evidence._git", side_effect=candidate_has_different_workflow):
            validated = validate_production_evidence(
                valid_evidence(), baseline_sha=BASELINE, candidate_sha=CANDIDATE,
                expected_project_ref=PROJECT, expected_fingerprint_sha256=FINGERPRINT,
                expected_ledger_sha256=LEDGER, changes=CHANGES, now=NOW,
                repo_root="synthetic", github_token="token", repo_full_name="org/repo",
                expected_repository_id=REPO_ID, expected_actor_id=ACTOR_ID,
                trusted_controller_sha=CONTROLLER_SHA,
            )
        self.assertEqual(validated["candidate_sha"], CANDIDATE)
        self.assertEqual(validated["rehearsal_provenance"]["head_sha"], RUN_SHA)
        self.assertNotIn(
            ("show", f"{CANDIDATE}:{production_evidence.REHEARSAL_WORKFLOW}"),
            git_calls,
        )

    def test_rejects_mismatched_baseline_fingerprint_ledger_project_and_candidate(self):
        variants = [
            ("schema_fingerprint_sha256", "0" * 64, "fingerprint or migration ledger"),
            ("migration_ledger_sha256", "0" * 64, "fingerprint or migration ledger"),
            ("production_project_ref", "other-project", "different project or baseline"),
            ("baseline_commit_sha", "0" * 40, "different project or baseline"),
            ("candidate_sha", "0" * 40, "different candidate"),
        ]
        for key, value, message in variants:
            evidence = valid_evidence()
            evidence[key] = value
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, message):
                self.validate(evidence)

    def test_rejects_stale_baseline_and_artifact_timestamps(self):
        stale = valid_evidence()
        stale["baseline_captured_at_utc"] = "2026-12-01T00:00:00Z"
        with self.assertRaisesRegex(ValueError, "baseline evidence is stale"):
            self.validate(stale)
        manifest = rehearsal_manifest()
        manifest["completed_at_utc"] = "2026-12-01T02:00:00Z"
        details = detail_manifest()
        details["completed_at_utc"] = "2026-12-01T02:00:00Z"
        details["baseline_captured_at_utc"] = "2026-12-01T01:00:00Z"
        image = image_manifest()
        image["captured_at_utc"] = "2026-12-01T01:05:00Z"
        payload = artifact_zip(manifest, details, image)
        evidence = valid_evidence()
        evidence["baseline_captured_at_utc"] = details["baseline_captured_at_utc"]
        evidence["rehearsal_provenance"]["artifact_digest"] = "sha256:" + hashlib.sha256(payload).hexdigest()
        def stale_run(url, token):
            result = github_json(url, token, payload)
            if url.endswith(f"/actions/runs/{RUN_ID}"):
                result["run_started_at"] = "2026-12-01T00:30:00Z"
                result["updated_at"] = "2026-12-01T02:03:00Z"
            return result
        with patch("production_evidence._literal_source_constants", return_value=PRODUCER_CONSTANTS), \
             patch("production_evidence._github_get_json", side_effect=stale_run), \
             patch("production_evidence._github_get_bytes", return_value=payload), \
             patch("production_evidence._git", side_effect=self.fake_git):
            with self.assertRaisesRegex(ValueError, "baseline evidence is stale"):
                validate_production_evidence(evidence, baseline_sha=BASELINE, candidate_sha=CANDIDATE,
                    expected_project_ref=PROJECT, expected_fingerprint_sha256=FINGERPRINT,
                    expected_ledger_sha256=LEDGER, changes=CHANGES, now=NOW, repo_root="synthetic",
                    github_token="token", repo_full_name="org/repo",
                    expected_repository_id=REPO_ID, expected_actor_id=ACTOR_ID,
                    trusted_controller_sha=CONTROLLER_SHA)

    def test_rejects_incomplete_tampered_or_sensitive_evidence(self):
        missing = valid_evidence(); del missing["migration_ledger_sha256"]
        extra = valid_evidence(); extra["schema_dump"] = "must not be ingested"
        bad_provenance = valid_evidence(); bad_provenance["rehearsal_provenance"]["artifact_digest"] = "sha256:" + "0" * 64
        for evidence in (missing, extra, bad_provenance):
            with self.subTest(evidence=evidence), self.assertRaises(ValueError):
                self.validate(evidence)
        tampered = rehearsal_manifest(); tampered["student_rows_read"] = True
        evidence = valid_evidence()
        evidence["rehearsal_provenance"]["artifact_digest"] = "sha256:" + hashlib.sha256(artifact_zip(tampered)).hexdigest()
        with self.assertRaisesRegex(ValueError, "does not prove a successful non-mutating rehearsal"):
            self.validate(evidence, artifact_zip(tampered))

    def test_rejects_github_run_actor_artifact_and_content_tampering(self):
        for key, value in (("head_branch", "feature"), ("conclusion", "failure")):
            def bad_json(url, token, key=key, value=value):
                result = github_json(url, token)
                if url.endswith(f"/actions/runs/{RUN_ID}"):
                    result[key] = value
                return result
            with patch("production_evidence._github_get_json", side_effect=bad_json), \
                 patch("production_evidence._github_get_bytes", return_value=artifact_zip()), \
                 patch("production_evidence._git", side_effect=self.fake_git), \
                 self.subTest(key=key), self.assertRaises(ValueError):
                validate_production_evidence(valid_evidence(), baseline_sha=BASELINE,
                    candidate_sha=CANDIDATE, expected_project_ref=PROJECT,
                    expected_fingerprint_sha256=FINGERPRINT, expected_ledger_sha256=LEDGER,
                    changes=CHANGES, now=NOW, repo_root="synthetic", github_token="token", repo_full_name="org/repo",
                    expected_repository_id=REPO_ID, expected_actor_id=ACTOR_ID,
                    trusted_controller_sha=CONTROLLER_SHA)

    def test_rejects_wrong_attempt_and_unauthorized_actor(self):
        wrong_attempt = valid_evidence()
        wrong_attempt["rehearsal_provenance"]["run_attempt"] = 2
        wrong_attempt["rehearsal_provenance"]["artifact_name"] = (
            f"production-schema-rehearsal-{RUN_ID}-2"
        )
        with self.assertRaisesRegex(ValueError, "run identity, attempt, or status"):
            self.validate(wrong_attempt)

        def unauthorized(run):
            run["actor"]["id"] = ACTOR_ID + 1
            return run

        with self.assertRaisesRegex(ValueError, "repository, actor, or workflow source"):
            self.validate(valid_evidence(), run_transform=unauthorized)

    def test_rejects_missing_duplicate_unexpected_and_oversized_archive_members(self):
        valid = artifact_zip()
        documents, _ = _read_rehearsal_artifact(valid)
        self.assertEqual(set(documents), set(production_evidence.REHEARSAL_ARTIFACT_FILES))

        def archive(entries):
            result = io.BytesIO()
            with zipfile.ZipFile(result, "w", zipfile.ZIP_DEFLATED) as output:
                for name, body in entries:
                    output.writestr(name, body)
            return result.getvalue()

        empty_document = b"{}\n"
        expected_names = sorted(production_evidence.REHEARSAL_ARTIFACT_FILES)
        three = [(name, empty_document) for name in expected_names[:-1]]
        four = [(name, empty_document) for name in expected_names]
        for malformed in (
            archive(three),
            archive(four + [("unexpected.json", empty_document)]),
            archive(four + [(expected_names[0], empty_document)]),
            archive([
                (name, b"x" * (production_evidence.REHEARSAL_ARTIFACT_FILES[name] + 1)
                 if name == "image-evidence.json" else empty_document)
                for name in expected_names
            ]),
        ):
            with self.subTest(length=len(malformed)), self.assertRaises(ValueError):
                _read_rehearsal_artifact(malformed)

    def test_rejects_failed_cleanup_evidence(self):
        payload = artifact_zip(cleanup_override={
            "status": "failed",
            "reason": "network_inspection_or_cleanup_failed",
        })
        evidence = valid_evidence()
        evidence["rehearsal_provenance"]["artifact_digest"] = (
            "sha256:" + hashlib.sha256(payload).hexdigest()
        )
        with self.assertRaisesRegex(ValueError, "cleanup evidence is failed"):
            self.validate(evidence, payload)

    def test_rejects_unexpected_producer_fields(self):
        manifest = rehearsal_manifest()
        manifest["unexpected"] = True
        payload = artifact_zip(manifest)
        evidence = valid_evidence()
        evidence["rehearsal_provenance"]["artifact_digest"] = (
            "sha256:" + hashlib.sha256(payload).hexdigest()
        )
        with self.assertRaisesRegex(ValueError, "summary is incomplete or contains unexpected fields"):
            self.validate(evidence, payload)
        with patch("production_evidence._github_get_json", side_effect=github_json), \
             patch("production_evidence._github_get_bytes", return_value=b"tampered"), \
             patch("production_evidence._git", side_effect=self.fake_git), \
             self.assertRaisesRegex(ValueError, "bytes differ from authenticated GitHub metadata"):
            validate_production_evidence(valid_evidence(), baseline_sha=BASELINE,
                candidate_sha=CANDIDATE, expected_project_ref=PROJECT,
                expected_fingerprint_sha256=FINGERPRINT, expected_ledger_sha256=LEDGER,
                changes=CHANGES, now=NOW, repo_root="synthetic", github_token="token", repo_full_name="org/repo",
                expected_repository_id=REPO_ID, expected_actor_id=ACTOR_ID,
                trusted_controller_sha=CONTROLLER_SHA)

    def test_rejects_migration_path_or_hash_drift_and_no_credentials(self):
        manifest = rehearsal_manifest(); manifest["migrations"] = []
        evidence = valid_evidence()
        evidence["rehearsal_provenance"]["artifact_digest"] = "sha256:" + hashlib.sha256(artifact_zip(manifest)).hexdigest()
        with patch("production_evidence._git", side_effect=self.fake_git), \
             self.assertRaisesRegex(ValueError, "migration list differs"):
            self.validate(evidence, artifact_zip(manifest))
        with self.assertRaisesRegex(ValueError, "authenticated GitHub access"):
            validate_production_evidence(valid_evidence(), baseline_sha=BASELINE,
                candidate_sha=CANDIDATE, expected_project_ref=PROJECT,
                expected_fingerprint_sha256=FINGERPRINT, expected_ledger_sha256=LEDGER,
                changes=CHANGES, now=NOW)


class PromotionEvidenceEnvironmentTests(unittest.TestCase):
    def test_promotion_verification_receives_protected_baseline(self):
        from pathlib import Path
        workflow = (Path(__file__).resolve().parents[1] / ".github/workflows/promote-production.yml").read_text()
        verify = workflow.split("      - id: verify\n", 1)[1].split("      - name: Deploy", 1)[0]
        self.assertIn("CANDIDATE_ENVIRONMENT: production", verify)
        for variable in ("PROJECT_REF", "SCHEMA_FINGERPRINT_SHA256", "MIGRATION_LEDGER_SHA256"):
            self.assertIn("TRUSTED_PRODUCTION_" + variable + ":", verify)


if __name__ == "__main__":
    unittest.main()
