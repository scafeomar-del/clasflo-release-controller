import base64
import hashlib
import subprocess
import tempfile
import unittest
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

    def test_migration_source_hash_comes_from_candidate_commit(self):
        path = self.root / MIGRATION
        path.parent.mkdir(parents=True)
        path.write_bytes(SQL)
        self.git("add", MIGRATION)
        self.git("commit", "-m", "add migration")
        candidate = self.git("rev-parse", "HEAD").stdout.decode().strip()
        path.write_bytes(b"uncommitted bytes")
        with self.assertRaisesRegex(ValueError, "independently authenticated"):
            schema_check(self.baseline, candidate, self.root)
        evidence = {
            "independent_verification": True,
            "production_history": [{"version": "20990101", "name": "trial"}],
            "verified_migrations": [{
                "version": "20990101", "name": "trial", "path": MIGRATION,
                "source_commit": candidate, "sha256": hashlib.sha256(SQL).hexdigest(),
            }],
        }
        with self.assertRaisesRegex(ValueError, "independently authenticated"):
            schema_check(self.baseline, candidate, self.root, evidence)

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
            "source": {"storageSource": {"bucket": "demo-source", "object": "source.tar.gz"}},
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
        verify_build_record(build, build_id=BUILD_ID, image_uri=IMAGE_URI, digest=DIGEST,
                            source_sha=SOURCE_SHA, source_archive_sha256=ARCHIVE_SHA,
                            source_uri=SOURCE_URI)
        build["sourceProvenance"]["fileHashes"][SOURCE_URI + "#1"]["fileHash"][0]["value"] = "wrong"
        with self.assertRaisesRegex(ValueError, "exact archive SHA-256"):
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


if __name__ == "__main__":
    unittest.main()
