import base64
import hashlib
import io
import subprocess
import zipfile
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path

from release_controller import (
    classify_paths,
    path_risk,
    schema_check,
    verify_artifact_provenance,
    verify_build_record,
    verify_human_authorization,
    verify_freshness,
    check_emergency_stop,
    restore_traffic,
    reject_duplicate_candidate,
)


MIGRATION = "supabase/migrations/20990101000000_trial.sql"
SQL = b"create table public.trial (id uuid primary key);\n"
SOURCE_SHA = "a" * 40
BUILD_ID = "build-1"
IMAGE_URI = "us-east1-docker.pkg.dev/demo/candidates/clasflo"
DIGEST = "sha256:" + "b" * 64
ARCHIVE_SHA = "c" * 64
SOURCE_URI = "gs://demo-source/source.tar.gz"
STAGED_SOURCE_URI = f"gs://demo-source/cloud-build-staging/{SOURCE_SHA}/candidate-1/build-source.gz"
STAGED_SOURCE_SHA = "d" * 64
BUILD_STEPS = [
    {"name": "gcr.io/cloud-builders/gsutil",
     "args": ["cp", SOURCE_URI, "/workspace/source.tar.gz"]},
    {"name": "gcr.io/cloud-builders/gcloud",
     "args": [f"echo '{ARCHIVE_SHA}  /workspace/source.tar.gz' | sha256sum -c - && tar -xzf /workspace/source.tar.gz && echo '{SOURCE_SHA}'"]},
]


class ReleaseControllerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.git("init", "-q")
        self.git("config", "user.email", "controller-test@example.invalid")
        self.git("config", "user.name", "Controller Test")
        (self.root / "README.md").write_text("baseline\n", encoding="utf-8")
        self.git("add", ".")
        self.git("commit", "-m", "baseline")
        self.baseline = self.git("rev-parse", "HEAD").stdout.decode().strip()
        (self.root / "README.md").write_text("candidate\n", encoding="utf-8")
        self.git("add", "README.md")
        self.git("commit", "-m", "candidate")
        self.candidate = self.git("rev-parse", "HEAD").stdout.decode().strip()

    def tearDown(self):
        self.temp.cleanup()

    def git(self, *args):
        return subprocess.run(["git", *args], cwd=self.root, check=True,
                              capture_output=True, timeout=10)

    def test_high_risk_precedes_font_and_style_rules(self):
        for path in (
            "components/teacher/submissions/print/authentication.css",
            "components/security/theme.scss",
            ".github/workflows/fonts.woff2",
            "app/api/identity/theme.css",
            "public/fonts/Dockerfile",
        ):
            with self.subTest(path=path):
                self.assertEqual(path_risk(path), "high")
        result = classify_paths([
            "public/fonts/classroom.woff2",
            "components/teacher/submissions/print/PrintableView.tsx",
            "app/styles/globals.css",
            "app/api/security/theme.css",
        ])
        self.assertEqual(result["risk"], "high")
        self.assertEqual(path_risk("components/teacher/submissions/print/PrintableView.tsx"), "medium")
        self.assertEqual(path_risk("app/styles/globals.css"), "medium")

    def test_unknown_changes_default_to_medium(self):
        self.assertEqual(path_risk("components/unclassified/Widget.tsx"), "medium")

    def test_human_authorization_accepts_only_exact_authorized_user_merge(self):
        pr = {
            "merged_at": "2026-12-06T12:00:00Z",
            "merged_by": {"type": "User", "id": 279347726},
            "base": {"ref": "main", "repo": {"full_name": "owner/app"}},
            "head": {"repo": {"full_name": "owner/app"}},
            "merge_commit_sha": "f" * 40,
        }
        verify_human_authorization(pr, allowed_actor_id="279347726",
                                   commit_sha="f" * 40, source_sha="a" * 40)
        for changed, message in (
            ({"merged_by": {"type": "Bot", "id": 41898282}}, "authorized human"),
            ({"merged_by": {"type": "User", "id": 1}}, "authorized human"),
            ({"merge_commit_sha": "e" * 40}, "does not match"),
            ({"merged_at": None}, "not been merged"),
            ({"head": {"repo": {"full_name": "attacker/fork"}}}, "head repository"),
        ):
            candidate = {**pr, **changed}
            with self.subTest(changed=changed), self.assertRaisesRegex(ValueError, message):
                verify_human_authorization(candidate, allowed_actor_id="279347726",
                                           commit_sha="f" * 40, source_sha="a" * 40)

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
            "sourceProvenance": {"fileHashes": {STAGED_SOURCE_URI + "#1": {
                "fileHash": [{"type": "SHA256",
                              "value": base64.b64encode(bytes.fromhex(STAGED_SOURCE_SHA)).decode("ascii")}],
            }}},
            "steps": BUILD_STEPS,
            "substitutions": {
                "_SOURCE_SHA": SOURCE_SHA,
                "_SOURCE_ARCHIVE_SHA256": ARCHIVE_SHA,
                "_IMAGE_TAG": "candidate-1",
            },
            "source": {"storageSource": {"bucket": "demo-source", "object": STAGED_SOURCE_URI.removeprefix("gs://demo-source/")}},
            "results": {"images": [{"name": f"{IMAGE_URI}:candidate-1", "digest": DIGEST}]},
        }
        self.assertEqual(verify_build_record(build, build_id=BUILD_ID, image_uri=IMAGE_URI, digest=DIGEST,
                            source_sha=SOURCE_SHA, source_archive_sha256=ARCHIVE_SHA,
                            source_uri=SOURCE_URI), (STAGED_SOURCE_URI, STAGED_SOURCE_SHA))
        build["substitutions"]["_SOURCE_SHA"] = "d" * 40
        with self.assertRaisesRegex(ValueError, "exact application commit"):
            verify_build_record(build, build_id=BUILD_ID, image_uri=IMAGE_URI, digest=DIGEST,
                                source_sha=SOURCE_SHA, source_archive_sha256=ARCHIVE_SHA,
                                source_uri=SOURCE_URI)

    def test_cloud_build_record_accepts_only_the_exact_staged_archive_copy(self):
        staged_uri = (
            f"gs://demo-source/cloud-build-staging/{SOURCE_SHA}/candidate-1/"
            "1796624021.120472-build-copy.gz"
        )
        archive_hash = base64.b64encode(bytes.fromhex(ARCHIVE_SHA)).decode("ascii")
        build = {
            "id": BUILD_ID, "status": "SUCCESS",
            "source": {"storageSource": {
                "bucket": "demo-source",
                "object": staged_uri.removeprefix("gs://demo-source/"),
            }},
            "sourceProvenance": {"fileHashes": {staged_uri + "#7": {
                "fileHash": [{"type": "SHA256", "value": base64.b64encode(bytes.fromhex(STAGED_SOURCE_SHA)).decode("ascii")}],
            }}},
            "steps": BUILD_STEPS,
            "substitutions": {
                "_SOURCE_SHA": SOURCE_SHA,
                "_SOURCE_ARCHIVE_SHA256": ARCHIVE_SHA,
                "_IMAGE_TAG": "candidate-1",
            },
            "results": {"images": [{
                "name": f"{IMAGE_URI}:candidate-1", "digest": DIGEST,
            }]},
        }
        self.assertEqual(verify_build_record(
            build, build_id=BUILD_ID, image_uri=IMAGE_URI, digest=DIGEST,
            source_sha=SOURCE_SHA, source_archive_sha256=ARCHIVE_SHA,
            source_uri=SOURCE_URI,
        ), (staged_uri, STAGED_SOURCE_SHA))
        build["source"]["storageSource"]["object"] = (
            f"cloud-build-staging/{'d' * 40}/candidate-1/substituted.gz"
        )
        with self.assertRaisesRegex(ValueError, "different source archive"):
            verify_build_record(
                build, build_id=BUILD_ID, image_uri=IMAGE_URI, digest=DIGEST,
                source_sha=SOURCE_SHA, source_archive_sha256=ARCHIVE_SHA,
                source_uri=SOURCE_URI,
            )

    def test_run_40_record_binds_exact_archive_check_to_staged_build_hash(self):
        source_sha = "e27f93e18c5de23130d760fc0280622b011f662c"
        archive_sha = "ff6f7b082251b788186172c06b1f4dce356547afccfa8fe256619ea056080d7c"
        tag = "candidate-e27f93e18c5d-47765146764-2"
        source_uri = (
            "gs://clasflo-release-source-673426675328/release-candidates/"
            f"{source_sha}/{tag}.tar.gz"
        )
        staged_uri = (
            "gs://clasflo-release-source-673426675328/cloud-build-staging/"
            f"{source_sha}/{tag}/1796630123.642788-affd9a5baac84117970000404a6bb035.gz"
        )
        staged_sha = "1" * 64
        image_uri = "us-east1-docker.pkg.dev/clasflo-live-load-testing/clasflo-candidate/clasflo"
        digest = "sha256:" + "2" * 64
        build_id = "9000d365-f951-474d-84cc-651ff834cc93"
        build = {
            "id": build_id,
            "status": "SUCCESS",
            "source": {"storageSource": {
                "bucket": "clasflo-release-source-673426675328",
                "object": staged_uri.removeprefix("gs://clasflo-release-source-673426675328/"),
            }},
            "sourceProvenance": {"fileHashes": {staged_uri + "#1": {
                "fileHash": [{"type": "SHA256", "value": base64.b64encode(bytes.fromhex(staged_sha)).decode("ascii")}],
            }}},
            "steps": [
                {"name": "gcr.io/cloud-builders/gsutil",
                 "args": ["cp", source_uri, "/workspace/source.tar.gz"]},
                {"name": "gcr.io/cloud-builders/gcloud", "args": [
                    "bash -ceu echo '" + archive_sha + " /workspace/source.tar.gz' | sha256sum -c - && "
                    "mkdir -p /workspace/source && tar -xzf /workspace/source.tar.gz -C /workspace/source && "
                    "echo 'Building exact source " + source_sha + "'",
                ]},
            ],
            "substitutions": {
                "_SOURCE_SHA": source_sha,
                "_SOURCE_ARCHIVE_SHA256": archive_sha,
                "_IMAGE_TAG": tag,
            },
            "results": {"images": [{"name": f"{image_uri}:{tag}", "digest": digest}]},
        }
        self.assertEqual(
            verify_build_record(build, build_id=build_id, image_uri=image_uri, digest=digest,
                                source_sha=source_sha, source_archive_sha256=archive_sha,
                                source_uri=source_uri),
            (staged_uri, staged_sha),
        )

    def test_build_record_rejects_missing_or_substituted_archive_hash(self):
        build = {
            "id": BUILD_ID, "status": "SUCCESS",
            "source": {"storageSource": {"bucket": "demo-source", "object": "source.tar.gz"}},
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
        # This fixture also requires the source hash to match the Build record.
        build["source"]["storageSource"]["object"] = "cloud-build-staging/" + SOURCE_SHA + "/candidate-1/build-source.gz"
        staged_uri = "gs://demo-source/" + build["source"]["storageSource"]["object"]
        build["sourceProvenance"]["fileHashes"] = {staged_uri + "#1": {
            "fileHash": [{"type": "SHA256", "value": base64.b64encode(bytes.fromhex(STAGED_SOURCE_SHA)).decode("ascii")}],
        }}
        verify_build_record(build, build_id=BUILD_ID, image_uri=IMAGE_URI, digest=DIGEST,
                            source_sha=SOURCE_SHA, source_archive_sha256=ARCHIVE_SHA,
                            source_uri=SOURCE_URI)
        build["sourceProvenance"]["fileHashes"][staged_uri + "#1"]["fileHash"][0]["value"] = "wrong"
        with self.assertRaisesRegex(ValueError, "staged source SHA-256"):
            verify_build_record(build, build_id=BUILD_ID, image_uri=IMAGE_URI, digest=DIGEST,
                                source_sha=SOURCE_SHA, source_archive_sha256=ARCHIVE_SHA,
                                source_uri=SOURCE_URI)

    def test_artifact_provenance_must_bind_cloud_build_id_and_digest(self):
        build_uri = BUILD_ID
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
                                "uri": STAGED_SOURCE_URI + "#1",
                                "digest": {"sha256": STAGED_SOURCE_SHA},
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
                                   source_uri=SOURCE_URI, staged_source_uri=STAGED_SOURCE_URI,
                                   staged_source_sha256=STAGED_SOURCE_SHA)
        payload["provenance_summary"]["provenance"][0]["build"]["inTotoSlsaProvenanceV1"]["predicate"]["buildDefinition"]["buildInvocationID"] = "projects/other/locations/us-east1/builds/build-1"
        with self.assertRaisesRegex(ValueError, "No signed Cloud Build provenance"):
            verify_artifact_provenance(payload, image_uri=IMAGE_URI, digest=DIGEST,
                                       build_id=BUILD_ID, project_id="demo", project_number="123456789", region="us-east1",
                                       source_sha=SOURCE_SHA, source_archive_sha256=ARCHIVE_SHA,
                                       source_uri=SOURCE_URI, staged_source_uri=STAGED_SOURCE_URI,
                                       staged_source_sha256=STAGED_SOURCE_SHA)
        payload["image_summary"]["digest"] = "sha256:" + "d" * 64
        with self.assertRaisesRegex(ValueError, "different image digest"):
            verify_artifact_provenance(payload, image_uri=IMAGE_URI, digest=DIGEST,
                                       build_id=BUILD_ID, project_id="demo", project_number="123456789", region="us-east1",
                                       source_sha=SOURCE_SHA, source_archive_sha256=ARCHIVE_SHA,
                                       source_uri=SOURCE_URI, staged_source_uri=STAGED_SOURCE_URI,
                                       staged_source_sha256=STAGED_SOURCE_SHA)


if __name__ == "__main__":
    unittest.main()

