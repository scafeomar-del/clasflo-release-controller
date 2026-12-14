import copy
import hashlib
import io
import json
import unittest
import zipfile
from datetime import datetime, timezone
from unittest.mock import patch

from production_evidence import _json_without_duplicate_keys, validate_production_evidence
from release_controller import configured_production_baseline

BASELINE = "a" * 40
CANDIDATE = "b" * 40
PROJECT = "production-project-ref"
FINGERPRINT = "c" * 64
LEDGER = "d" * 64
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


def rehearsal_manifest():
    return {
        "passed": True, "restored_production_schema": True,
        "source_commit_sha": CANDIDATE, "completed_at_utc": "2026-12-10T22:26:01Z",
        "baseline_captured_at_utc": "2026-12-10T20:59:34Z",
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
    }


def artifact_zip(manifest=None):
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("production-rehearsal.json", json.dumps(manifest or rehearsal_manifest()))
    return output.getvalue()


def valid_evidence():
    return {
        "format": "clasflo-production-schema-evidence/v1",
        "production_project_ref": PROJECT, "baseline_commit_sha": BASELINE,
        "schema_fingerprint_sha256": FINGERPRINT, "migration_ledger_sha256": LEDGER,
        "baseline_captured_at_utc": "2026-12-10T20:59:34Z", "candidate_sha": CANDIDATE,
        "rehearsal_provenance": {
            "run_id": RUN_ID, "run_attempt": 1, "workflow_id": WORKFLOW_ID,
            "workflow_path": ".github/workflows/production-compatible-schema-rehearsal.yml",
            "head_sha": RUN_SHA, "event": "workflow_dispatch", "repository_id": REPO_ID,
            "actor_id": ACTOR_ID, "artifact_id": ARTIFACT_ID,
            "artifact_name": f"production-schema-rehearsal-{RUN_ID}",
            "artifact_digest": "sha256:" + hashlib.sha256(artifact_zip()).hexdigest(),
        },
    }


def github_json(url, _token, payload=None):
    if url.endswith(f"/actions/runs/{RUN_ID}"):
        return {"id": RUN_ID, "run_attempt": 1, "workflow_id": WORKFLOW_ID,
                "path": ".github/workflows/production-compatible-schema-rehearsal.yml",
                "head_sha": RUN_SHA, "event": "workflow_dispatch", "status": "completed",
                "conclusion": "success", "head_branch": "main",
                "repository": {"id": REPO_ID}, "actor": {"id": ACTOR_ID}}
    if url.endswith(f"/actions/runs/{RUN_ID}/artifacts?per_page=100"):
        return {"artifacts": [{"id": ARTIFACT_ID, "name": f"production-schema-rehearsal-{RUN_ID}",
                               "expired": False,
                               "digest": "sha256:" + hashlib.sha256(payload or artifact_zip()).hexdigest()}]}
    raise AssertionError("unexpected GitHub evidence API request")


class ProductionEvidenceTests(unittest.TestCase):
    @staticmethod
    def fake_git(_root, *args):
        if args[0] == "merge-base":
            return b""
        if args[-1].endswith(RELEASE_MANIFEST_PATH):
            return RELEASE_MANIFEST_BYTES
        return SQL_BYTES if args[-1].endswith(".sql") else b"trusted rehearsal workflow\n"

    def validate(self, evidence, payload=None):
        payload = artifact_zip() if payload is None else payload
        with patch("production_evidence._github_get_json", side_effect=lambda url, token: github_json(url, token, payload)), \
             patch("production_evidence._github_get_bytes", return_value=payload), \
             patch("production_evidence._git", side_effect=self.fake_git):
            return validate_production_evidence(
                evidence, baseline_sha=BASELINE, candidate_sha=CANDIDATE,
                expected_project_ref=PROJECT, expected_fingerprint_sha256=FINGERPRINT,
                expected_ledger_sha256=LEDGER, changes=CHANGES, now=NOW, repo_root="synthetic",
                github_token="read-only-test-token", repo_full_name="org/repo",
                expected_repository_id=REPO_ID, expected_actor_id=ACTOR_ID)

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
                    expected_repository_id=REPO_ID, expected_actor_id=ACTOR_ID)
        bad_binding = valid_evidence()
        manifest = rehearsal_manifest()
        manifest["approved_release_manifest_sha256"] = "0" * 64
        bad_binding["rehearsal_provenance"]["artifact_digest"] = "sha256:" + hashlib.sha256(artifact_zip(manifest)).hexdigest()
        with self.assertRaisesRegex(ValueError, "digest differs"):
            self.validate(bad_binding, artifact_zip(manifest))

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

    def test_rejects_provider_workflow_code_drift_after_authenticated_run(self):
        def changed_provider(root, *args):
            if args[0] == "merge-base":
                return b""
            target = args[-1]
            if target.endswith(".sql"):
                return SQL_BYTES
            return b"run-time workflow source" if target.startswith(f"{RUN_SHA}:") else b"candidate workflow source"
        with patch("production_evidence._github_get_json", side_effect=github_json), \
             patch("production_evidence._github_get_bytes", return_value=artifact_zip()), \
             patch("production_evidence._git", side_effect=changed_provider), \
             self.assertRaisesRegex(ValueError, "workflow changed"):
            validate_production_evidence(valid_evidence(), baseline_sha=BASELINE,
                candidate_sha=CANDIDATE, expected_project_ref=PROJECT,
                expected_fingerprint_sha256=FINGERPRINT, expected_ledger_sha256=LEDGER,
                changes=CHANGES, now=NOW, repo_root="synthetic", github_token="token",
                repo_full_name="org/repo", expected_repository_id=REPO_ID,
                expected_actor_id=ACTOR_ID)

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
        manifest["completed_at_utc"] = "2026-12-01T00:00:00Z"
        evidence = valid_evidence()
        evidence["rehearsal_provenance"]["artifact_digest"] = "sha256:" + hashlib.sha256(artifact_zip(manifest)).hexdigest()
        with patch("production_evidence._github_get_json", side_effect=lambda url, token: github_json(url, token, artifact_zip(manifest))), \
             patch("production_evidence._github_get_bytes", return_value=artifact_zip(manifest)), \
             patch("production_evidence._git", side_effect=self.fake_git):
            with self.assertRaisesRegex(ValueError, "rehearsal evidence is stale"):
                validate_production_evidence(evidence, baseline_sha=BASELINE, candidate_sha=CANDIDATE,
                    expected_project_ref=PROJECT, expected_fingerprint_sha256=FINGERPRINT,
                    expected_ledger_sha256=LEDGER, changes=CHANGES, now=NOW, repo_root="synthetic",
                    github_token="token", repo_full_name="org/repo",
                    expected_repository_id=REPO_ID, expected_actor_id=ACTOR_ID)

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
        with self.assertRaisesRegex(ValueError, "safety assertions"):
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
                    expected_repository_id=REPO_ID, expected_actor_id=ACTOR_ID)
        with patch("production_evidence._github_get_json", side_effect=github_json), \
             patch("production_evidence._github_get_bytes", return_value=b"tampered"), \
             patch("production_evidence._git", side_effect=self.fake_git), \
             self.assertRaisesRegex(ValueError, "digest does not match"):
            validate_production_evidence(valid_evidence(), baseline_sha=BASELINE,
                candidate_sha=CANDIDATE, expected_project_ref=PROJECT,
                expected_fingerprint_sha256=FINGERPRINT, expected_ledger_sha256=LEDGER,
                changes=CHANGES, now=NOW, repo_root="synthetic", github_token="token", repo_full_name="org/repo",
                expected_repository_id=REPO_ID, expected_actor_id=ACTOR_ID)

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
