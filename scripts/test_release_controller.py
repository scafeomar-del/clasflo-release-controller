import base64
import hashlib
import io
import json
import os
import stat
import subprocess
import zipfile
import tempfile
import unittest
from contextlib import redirect_stderr
from io import StringIO
from unittest.mock import patch
from pathlib import Path

from release_controller import (
    classify_paths,
    path_risk,
    schema_check,
    verify_artifact_provenance,
    verify_build_record,
    select_build_record,
    verify_human_authorization,
    fetch_merged_pr_for_commit,
    verify_manifest_controller_pins,
    has_preconfigured_service_invoker,
    validate_candidate_workflow_pins,
    verify_freshness,
    check_emergency_stop,
    restore_traffic,
    reject_duplicate_candidate,
    validate_candidate_manifest,
    validate_candidate_pr_paths,
)
from prepare_release import cloud_build_options
from create_candidate_pr import run as candidate_run


MIGRATION = "supabase/migrations/20990101000000_trial.sql"
SQL = b"create table public.trial (id uuid primary key);\n"
SOURCE_SHA = "a" * 40
BUILD_ID = "build-1"
IMAGE_URI = "us-east1-docker.pkg.dev/demo/candidates/clasflo"
DIGEST = "sha256:" + "b" * 64
ARCHIVE_SHA = "c" * 64
SOURCE_URI = f"gs://demo-source/release-candidates/{SOURCE_SHA}/candidate-1.tar.gz"
BUILD_STEPS = [
    {"name": "gcr.io/cloud-builders/gsutil",
     "args": ["cp", SOURCE_URI, "/workspace/source.tar.gz"]},
    {"name": "gcr.io/cloud-builders/gcloud",
     "args": [f"echo '{ARCHIVE_SHA}  /workspace/source.tar.gz' | sha256sum -c - && tar -xzf /workspace/source.tar.gz && echo '{SOURCE_SHA}'"]},
]


class ReleaseControllerTests(unittest.TestCase):
    def test_human_authorization_fetches_merger_from_full_pr_record(self):
        commit = "f" * 40
        associated = {"number": 580, "merged_at": "2026-12-10T00:01:48Z",
                      "merge_commit_sha": commit, "base": {"ref": "main"}}
        full = {**associated, "merged_by": {"type": "User", "id": 279347726},
                "head": {"repo": {"full_name": "owner/app"}},
                "base": {"ref": "main", "repo": {"full_name": "owner/app"}}}
        calls = []
        def gh_api(path):
            calls.append(path)
            return [associated] if path.endswith("/pulls") else full
        pr = fetch_merged_pr_for_commit("owner/app", commit, gh_api)
        verify_human_authorization(pr, allowed_actor_id="279347726",
                                   commit_sha=commit, source_sha="a" * 40)
        self.assertEqual(pr["merged_by"]["id"], 279347726)
        self.assertEqual(calls, [
            f"repos/owner/app/commits/{commit}/pulls",
            "repos/owner/app/pulls/580",
        ])

    def test_human_authorization_rejects_mismatched_full_pr_record(self):
        commit = "f" * 40
        associated = {"number": 580, "merged_at": "now",
                      "merge_commit_sha": commit, "base": {"ref": "main"}}
        calls = iter([[associated], {**associated, "merge_commit_sha": "e" * 40}])
        with self.assertRaisesRegex(ValueError, "full candidate PR record"):
            fetch_merged_pr_for_commit("owner/app", commit, lambda _: next(calls))

    def test_manifest_separates_preparation_and_promotion_controller_pins(self):
        manifest = {"controller_sha": "a" * 40, "promotion_controller_sha": "b" * 40}
        verify_manifest_controller_pins(
            manifest, preparation_shas=["a" * 40, "c" * 40], promotion_sha="b" * 40)
        with self.assertRaisesRegex(ValueError, "preparation controller"):
            verify_manifest_controller_pins(
                manifest, preparation_shas=["c" * 40], promotion_sha="b" * 40)
        with self.assertRaisesRegex(ValueError, "pinned promoter"):
            verify_manifest_controller_pins(
                manifest, preparation_shas=["a" * 40], promotion_sha="d" * 40)

    def test_candidate_workflow_pins_keep_preparer_and_promoter_distinct(self):
        manifest = {"controller_sha": "a" * 40, "promotion_controller_sha": "b" * 40}
        nl = os.linesep
        prepare = ("uses: scafeomar-del/clasflo-release-controller/.github/workflows/prepare.yml@"
                   + "a" * 40 + nl + "      controller_sha: " + "a" * 40
                   + nl + "      promotion_controller_sha: " + "b" * 40 + nl)
        promote = ("uses: scafeomar-del/clasflo-release-controller/.github/workflows/promote.yml@"
                   + "b" * 40 + nl + "      controller_sha: " + "b" * 40
                   + nl + "      cloud_project_number: configured" + nl)
        validate_candidate_workflow_pins(manifest, prepare, promote)
        with self.assertRaisesRegex(ValueError, "preparation workflow"):
            validate_candidate_workflow_pins(
                manifest, prepare.replace("b" * 40, "c" * 40), promote)

    def test_freshness_allows_only_release_candidate_metadata_after_source(self):
        (self.root / ".release/candidates").mkdir(parents=True)
        (self.root / ".release/candidates/example.json").write_text("{}")
        self.git("add", ".")
        self.git("commit", "-m", "release metadata only")
        metadata_commit = self.git("rev-parse", "HEAD").stdout.decode().strip()
        verify_freshness(self.candidate, metadata_commit, self.root)
        (self.root / "README.md").write_text("application changed\\n")
        self.git("add", "README.md")
        self.git("commit", "-m", "application change")
        changed_commit = self.git("rev-parse", "HEAD").stdout.decode().strip()
        with self.assertRaisesRegex(ValueError, "application or release-control"):
            verify_freshness(self.candidate, changed_commit, self.root)

    def test_stale_candidate_and_emergency_stop_reject(self):
        verify_freshness("a" * 40, "a" * 40)
        with self.assertRaisesRegex(ValueError, "stale"):
            verify_freshness("a" * 40, "b" * 40)
        check_emergency_stop("false")
        for value in ("true", "1", "yes"):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "emergency stop"):
                check_emergency_stop(value)

    def test_rollback_restores_prior_traffic_or_leaves_new_service_dark(self):
        calls = []
        restore_traffic(lambda args, **kwargs: calls.append((args, kwargs)),
                        [{"revisionName": "stable-001", "percent": 100}],
                        "trial", "isolated", "us-east1")
        self.assertIn("--to-revisions=stable-001=100", calls[-1][0])
        restore_traffic(lambda args, **kwargs: calls.append((args, kwargs)), [],
                        "trial", "isolated", "us-east1")
        self.assertIn("--to-latest=0", calls[-1][0])

    def test_duplicate_candidate_branch_or_image_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "candidate already exists"):
            reject_duplicate_candidate(existing_branch=True,
                                       existing_image_revisions=(), image="unused")
        with self.assertRaisesRegex(ValueError, "exact image digest"):
            reject_duplicate_candidate(existing_branch=False,
                                       existing_image_revisions={IMAGE_URI + "@" + DIGEST},
                                       image=IMAGE_URI + "@" + DIGEST)
        reject_duplicate_candidate(existing_branch=False,
                                   existing_image_revisions=(), image=IMAGE_URI + "@" + DIGEST)

    def test_no_migration_diff_passes_without_historical_reconciliation(self):
        result = schema_check(self.baseline, self.candidate, self.root)
        self.assertTrue(result["compatible"])
        self.assertEqual(result["migration_changes"], [])

    def test_non_ancestor_baseline_fails_closed(self):
        self.git("checkout", "--orphan", "unrelated")
        self.git("rm", "-rf", ".")
        (self.root / "other.txt").write_text("other\n", encoding="utf-8")
        self.git("add", "other.txt")
        self.git("commit", "-m", "unrelated")
        unrelated = self.git("rev-parse", "HEAD").stdout.decode().strip()
        with self.assertRaisesRegex(ValueError, "not an ancestor"):
            schema_check(unrelated, self.candidate, self.root)

    def test_migration_source_hash_comes_from_candidate_commit_and_verified_run(self):
        path = self.root / MIGRATION
        path.parent.mkdir(parents=True)
        path.write_bytes(SQL)
        self.git("add", MIGRATION)
        self.git("commit", "-m", "add migration")
        candidate = self.git("rev-parse", "HEAD").stdout.decode().strip()
        path.write_bytes(b"uncommitted bytes")
        with self.assertRaisesRegex(ValueError, "independently verified"):
            schema_check(self.baseline, candidate, self.root)

        verification_sha = "d" * 40
        sql_hash = hashlib.sha256(SQL).hexdigest()
        artifact_buffer = io.BytesIO()
        with zipfile.ZipFile(artifact_buffer, "w") as archive:
            archive.writestr("migration-verification.txt",
                             f"Applied candidate SQL: {sql_hash}\n")
        artifact_bytes = artifact_buffer.getvalue()
        artifact_digest = "sha256:" + hashlib.sha256(artifact_bytes).hexdigest()
        evidence = {
            "independent_verification": True,
            "candidate_sha": candidate,
            "verified_migrations": [{
                "version": "20990101000000", "name": "trial", "path": MIGRATION,
                "source_commit": candidate, "sha256": sql_hash,
            }],
            "verification": {
                "run_id": 77, "head_sha": verification_sha, "run_attempt": 1,
                "event": "push", "workflow_id": 88,
                "workflow_path": ".github/workflows/focused-migration.yml",
                "repository_id": 100, "actor_id": 200,
                "artifact_id": 99, "artifact_name": "focused-migrations-77",
                "artifact_digest": artifact_digest,
            },
        }
        run = {
            "id": 77, "head_sha": verification_sha, "status": "completed",
            "conclusion": "success", "run_attempt": 1, "event": "push",
            "workflow_id": 88,
            "path": ".github/workflows/focused-migration.yml",
            "repository": {"id": 100}, "actor": {"id": 200},
        }
        artifacts = {"artifacts": [{
            "id": 99, "expired": False, "digest": artifact_digest,
            "name": "focused-migrations-77",
        }]}
        with patch("release_controller._github_get_json",
                   side_effect=[run, artifacts]), \
             patch("release_controller.urllib.request.build_opener") as build_opener:
            build_opener.return_value.open.return_value.__enter__.return_value.read.return_value = artifact_bytes
            result = schema_check(self.baseline, candidate, self.root, evidence,
                                  "read-token", "owner/repo")
        self.assertEqual(result["verified_migrations"][0]["sha256"], sql_hash)
        self.assertEqual(result["candidate_sha"], candidate)

    def test_schema_evidence_rejects_failed_or_substituted_run_and_artifact(self):
        path = self.root / MIGRATION
        path.parent.mkdir(parents=True)
        path.write_bytes(SQL)
        self.git("add", MIGRATION)
        self.git("commit", "-m", "add migration")
        candidate = self.git("rev-parse", "HEAD").stdout.decode().strip()
        with self.assertRaisesRegex(ValueError, "exact selected commit"):
            schema_check(self.baseline, candidate, self.root, {
                "independent_verification": True,
                "candidate_sha": "e" * 40,
            })
        evidence = {
            "independent_verification": True, "candidate_sha": candidate,
            "verified_migrations": [{
                "version": "20990101000000", "name": "trial", "path": MIGRATION,
                "source_commit": candidate, "sha256": hashlib.sha256(SQL).hexdigest(),
            }],
            "verification": {
                "run_id": 77, "head_sha": "d" * 40, "run_attempt": 1,
                "event": "push", "workflow_id": 88, "workflow_path": ".github/workflows/focused-migration.yml",
                "repository_id": 100, "actor_id": 200, "artifact_id": 99,
                "artifact_name": "focused-migrations-77",
                "artifact_digest": "sha256:" + "f" * 64,
            },
        }
        failed_run = {
            "id": 77, "head_sha": "d" * 40, "status": "completed",
            "conclusion": "failure", "run_attempt": 1, "event": "push",
            "workflow_id": 88, "path": ".github/workflows/focused-migration.yml",
            "repository": {"id": 100}, "actor": {"id": 200},
        }
        with patch("release_controller._github_get_json", return_value=failed_run):
            with self.assertRaisesRegex(ValueError, "conclusion"):
                schema_check(self.baseline, candidate, self.root, evidence,
                             "read-token", "owner/repo")

    def test_cloud_build_record_must_match_exact_commit_archive_and_digest(self):
        build = {
            "id": BUILD_ID,
            "status": "SUCCESS",
            "sourceProvenance": {"fileHashes": {SOURCE_URI + "#1": {
                "fileHash": [{"type": "SHA256",
                              "value": base64.b64encode(bytes.fromhex(ARCHIVE_SHA)).decode("ascii")}],
            }}},
            "steps": BUILD_STEPS,
            "substitutions": {
                "_SOURCE_SHA": SOURCE_SHA,
                "_SOURCE_ARCHIVE_SHA256": ARCHIVE_SHA,
                "_IMAGE_TAG": "candidate-1",
            },
            "source": {"storageSource": {
                "bucket": "demo-source",
                "object": f"release-candidates/{SOURCE_SHA}/candidate-1.tar.gz",
            }},
            "results": {"images": [{"name": f"{IMAGE_URI}:candidate-1", "digest": DIGEST}]},
        }
        verify_build_record(build, build_id=BUILD_ID, image_uri=IMAGE_URI, digest=DIGEST,
                            source_sha=SOURCE_SHA, source_archive_sha256=ARCHIVE_SHA,
                            source_uri=SOURCE_URI)
        build["substitutions"]["_SOURCE_SHA"] = "d" * 40
        with self.assertRaisesRegex(ValueError, "exact application commit"):
            verify_build_record(build, build_id=BUILD_ID, image_uri=IMAGE_URI, digest=DIGEST,
                                source_sha=SOURCE_SHA, source_archive_sha256=ARCHIVE_SHA,
                                source_uri=SOURCE_URI)

    def test_build_record_rejects_missing_or_substituted_archive_hash(self):
        build = {
            "id": BUILD_ID, "status": "SUCCESS",
            "source": {"storageSource": {
                "bucket": "demo-source",
                "object": f"release-candidates/{SOURCE_SHA}/candidate-1.tar.gz",
            }},
            "sourceProvenance": {"fileHashes": {SOURCE_URI + "#1": {
                "fileHash": [{"type": "SHA256",
                              "value": base64.b64encode(bytes.fromhex(ARCHIVE_SHA)).decode("ascii")}],
            }}},
            "steps": BUILD_STEPS,
            "substitutions": {
                "_SOURCE_SHA": SOURCE_SHA, "_SOURCE_ARCHIVE_SHA256": ARCHIVE_SHA,
                "_IMAGE_TAG": "candidate-1",
            },
            "results": {"images": [{"name": f"{IMAGE_URI}:candidate-1", "digest": DIGEST}]},
        }
        verify_build_record(build, build_id=BUILD_ID, image_uri=IMAGE_URI, digest=DIGEST,
                            source_sha=SOURCE_SHA, source_archive_sha256=ARCHIVE_SHA,
                            source_uri=SOURCE_URI)
        build["sourceProvenance"]["fileHashes"][SOURCE_URI + "#1"]["fileHash"][0]["value"] = "wrong"
        with self.assertRaisesRegex(ValueError, "exact archive SHA-256"):
            verify_build_record(build, build_id=BUILD_ID, image_uri=IMAGE_URI, digest=DIGEST,
                                source_sha=SOURCE_SHA, source_archive_sha256=ARCHIVE_SHA,
                                source_uri=SOURCE_URI)

    def test_cloud_build_staging_copy_is_verified_against_exact_source_hash(self):
        staged_uri = f"gs://demo-source/cloud-build-staging/{SOURCE_SHA}/candidate-1/build.tar.gz"
        build = {
            "id": BUILD_ID,
            "status": "SUCCESS",
            "source": {"storageSource": {
                "bucket": "demo-source", "object": f"cloud-build-staging/{SOURCE_SHA}/candidate-1/build.tar.gz",
                "generation": "7",
            }},
            "sourceProvenance": {
                "resolvedStorageSource": {
                    "bucket": "demo-source", "object": f"cloud-build-staging/{SOURCE_SHA}/candidate-1/build.tar.gz",
                },
                "fileHashes": {staged_uri + "#7": {
                    "fileHash": [{"type": "SHA256",
                                  "value": base64.urlsafe_b64encode(bytes.fromhex(ARCHIVE_SHA)).decode("ascii")}],
                }},
            },
            "steps": BUILD_STEPS,
            "substitutions": {
                "_SOURCE_SHA": SOURCE_SHA,
                "_SOURCE_ARCHIVE_SHA256": ARCHIVE_SHA,
                "_IMAGE_TAG": "candidate-1",
            },
            "results": {"images": [{"name": f"{IMAGE_URI}:candidate-1", "digest": DIGEST}]},
        }
        resolved = verify_build_record(build, build_id=BUILD_ID, image_uri=IMAGE_URI,
                                       digest=DIGEST, source_sha=SOURCE_SHA,
                                       source_archive_sha256=ARCHIVE_SHA,
                                       source_uri=SOURCE_URI)
        self.assertEqual(resolved, staged_uri + "#7")
        build["source"]["storageSource"]["object"] = "cloud-build-staging/other-commit/candidate-1/build.tar.gz"
        with self.assertRaisesRegex(ValueError, "different source archive"):
            verify_build_record(build, build_id=BUILD_ID, image_uri=IMAGE_URI,
                                digest=DIGEST, source_sha=SOURCE_SHA,
                                source_archive_sha256=ARCHIVE_SHA,
                                source_uri=SOURCE_URI)

    def test_build_selection_requires_exactly_one_source_hash_match(self):
        rows = [{"id": BUILD_ID, "substitutions": {
            "_SOURCE_SHA": SOURCE_SHA,
            "_SOURCE_ARCHIVE_SHA256": ARCHIVE_SHA,
            "_IMAGE_TAG": "candidate-1",
        }}]
        self.assertEqual(select_build_record(rows, source_sha=SOURCE_SHA,
                                             source_archive_sha256=ARCHIVE_SHA,
                                             image_tag="candidate-1"), rows[0])
        with self.assertRaisesRegex(ValueError, "exactly one"):
            select_build_record(rows + rows, source_sha=SOURCE_SHA,
                                source_archive_sha256=ARCHIVE_SHA,
                                image_tag="candidate-1")

    def test_artifact_provenance_must_bind_cloud_build_id_and_digest(self):
        payload = {
            "image_summary": {
                "digest": DIGEST,
                "fully_qualified_digest": f"{IMAGE_URI}@{DIGEST}",
            },
            "provenance_summary": {"provenance": [{
                "build": {"inTotoSlsaProvenanceV1": {
                    "predicate": {
                        "buildDefinition": {
                            "buildInvocationID": f"https://cloudbuild.googleapis.com/v1/projects/123456789/locations/us-east1/builds/{BUILD_ID}",
                            "externalParameters": {"substitutions": {
                                "_SOURCE_SHA": SOURCE_SHA,
                                "_SOURCE_ARCHIVE_SHA256": ARCHIVE_SHA,
                            }},
                            "resolvedDependencies": [{
                                "uri": SOURCE_URI + "#1",
                                "digest": {"sha256": ARCHIVE_SHA},
                            }],
                        },
                        "runDetails": {"builder": {
                            "id": "https://cloudbuild.googleapis.com/GoogleHostedWorker"
                        }},
                    },
                    "subject": [{"digest": {"sha256": "b" * 64}}],
                }},
                "envelope": {"payload": "signed", "signatures": [{"sig": "signed"}]},
            }]},
        }
        verify_artifact_provenance(payload, image_uri=IMAGE_URI, digest=DIGEST,
                                   build_id=BUILD_ID, project_id="demo", project_number="123456789", region="us-east1",
                                   source_sha=SOURCE_SHA, source_archive_sha256=ARCHIVE_SHA,
                                   source_uri=SOURCE_URI)
        payload["provenance_summary"]["provenance"][0]["build"]["inTotoSlsaProvenanceV1"]["predicate"]["buildDefinition"]["buildInvocationID"] = "projects/other/locations/us-east1/builds/build-1"
        with self.assertRaisesRegex(ValueError, "No signed Cloud Build provenance"):
            verify_artifact_provenance(payload, image_uri=IMAGE_URI, digest=DIGEST,
                                       build_id=BUILD_ID, project_id="demo", project_number="123456789", region="us-east1",
                                       source_sha=SOURCE_SHA, source_archive_sha256=ARCHIVE_SHA,
                                       source_uri=SOURCE_URI)
        payload["image_summary"]["digest"] = "sha256:" + "d" * 64
        with self.assertRaisesRegex(ValueError, "different image digest"):
            verify_artifact_provenance(payload, image_uri=IMAGE_URI, digest=DIGEST,
                                       build_id=BUILD_ID, project_id="demo", project_number="123456789", region="us-east1",
                                       source_sha=SOURCE_SHA, source_archive_sha256=ARCHIVE_SHA,
                                       source_uri=SOURCE_URI)

    def test_legacy_cloud_build_provenance_accepts_verified_staging_material(self):
        staged_uri = f"gs://demo-source/cloud-build-staging/{SOURCE_SHA}/candidate-1/build.tar.gz#7"
        payload = {
            "image_summary": {
                "digest": DIGEST,
                "fully_qualified_digest": f"{IMAGE_URI}@{DIGEST}",
            },
            "provenance_summary": {"provenance": [{
                "build": {"intotoStatement": {
                    "predicateType": "https://slsa.dev/provenance/v0.1",
                    "subject": [{"digest": {"sha256": "b" * 64}}],
                    "slsaProvenance": {
                        "metadata": {"buildInvocationId": BUILD_ID},
                        "materials": [{"uri": staged_uri,
                                       "digest": {"sha256": ARCHIVE_SHA}}],
                        "recipe": {"arguments": {
                            "name": "projects/123456789/locations/us-east1/builds/build-1",
                            "substitutions": {
                                "_SOURCE_SHA": SOURCE_SHA,
                                "_SOURCE_ARCHIVE_SHA256": ARCHIVE_SHA,
                            },
                        }},
                    },
                }},
                "envelope": {"payload": "signed", "signatures": [{"sig": "signed"}]},
            }]},
        }
        verify_artifact_provenance(payload, image_uri=IMAGE_URI, digest=DIGEST,
                                   build_id=BUILD_ID, project_id="demo", project_number="123456789", region="us-east1",
                                   source_sha=SOURCE_SHA, source_archive_sha256=ARCHIVE_SHA,
                                   source_uri=SOURCE_URI, resolved_source_uri=staged_uri)
        payload["provenance_summary"]["provenance"][0]["build"]["intotoStatement"]["slsaProvenance"]["materials"][0]["digest"]["sha256"] = "d" * 64
        with self.assertRaisesRegex(ValueError, "No signed Cloud Build provenance"):
            verify_artifact_provenance(payload, image_uri=IMAGE_URI, digest=DIGEST,
                                       build_id=BUILD_ID, project_id="demo", project_number="123456789", region="us-east1",
                                       source_sha=SOURCE_SHA, source_archive_sha256=ARCHIVE_SHA,
                                       source_uri=SOURCE_URI)


if __name__ == "__main__":
    unittest.main()
