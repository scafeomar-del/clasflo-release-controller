import base64
import contextlib
import hashlib
import io
import json
import os
import pathlib
import stat
import subprocess
import zipfile
import tempfile
import unittest
from contextlib import redirect_stderr
from datetime import datetime, timezone
from io import StringIO
from types import SimpleNamespace
from unittest.mock import MagicMock, patch
from pathlib import Path

from release_controller import (
    classify_paths,
    path_risk,
    schema_check,
    validate_schema_result,
    reverify_manifest_schema,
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
    validate_production_rehearsal_manifest,
)
from prepare_release import cloud_build_options
import promote_release
from create_candidate_pr import run as candidate_run


MIGRATION = "supabase/migrations/20990101000000_trial.sql"
SQL = b"create table public.trial (id uuid primary key);\n"
SOURCE_SHA = "a" * 40
BUILD_ID = "build-1"
IMAGE_URI = "us-east1-docker.pkg.dev/demo/candidates/clasflo"
DIGEST = "sha256:" + "b" * 64
ARCHIVE_SHA = "c" * 64
SOURCE_URI = f"gs://demo-source/release-candidates/{SOURCE_SHA}/candidate-1.tar.gz"
PRODUCTION_PROJECT_REF = "project-ref-test"
EXPECTED_ACTOR_ID = 279347726
EXPECTED_REPOSITORY_ID = 100
CONTROLLER_SHA = "e" * 40
BUILD_STEPS = [
    {"name": "gcr.io/cloud-builders/gsutil",
     "args": ["cp", SOURCE_URI, "/workspace/source.tar.gz"]},
    {"name": "gcr.io/cloud-builders/gcloud",
     "args": [f"echo '{ARCHIVE_SHA}  /workspace/source.tar.gz' | sha256sum -c - && tar -xzf /workspace/source.tar.gz && echo '{SOURCE_SHA}'"]},
]


def rehearsal_manifest(candidate, baseline, sql_hash):
    return {
        "format": "clasflo-production-rehearsal/v1",
        "candidate_sha": candidate,
        "schema_baseline_sha": baseline,
        "rehearsed_source_sha": "9" * 40,
        "production_project_ref": PRODUCTION_PROJECT_REF,
        "captured_at_utc": datetime.now(timezone.utc).isoformat(),
        "schema_fingerprint_sha256": "a" * 64,
        "migration_ledger_sha256": "b" * 64,
        "migration_count": 156,
        "latest_migration": {"version": "20261209235409", "name": "student_passage_highlighting"},
        "bundle_sha256": "c" * 64,
        "migrations": [{"path": MIGRATION, "sha256": sql_hash}],
        "rehearsal": {
            "passed": True, "restored_production_schema": True,
            "existing_objects_modified": 0, "existing_objects_removed": 0,
            "new_objects_outside_scope": 0, "security_checks_passed": True,
            "synthetic_authorization_check_passed": True,
        },
    }


class ReleaseControllerTests(unittest.TestCase):
    def test_candidate_manifest_is_strict_release_metadata(self):
        manifest = {
            "format": "clasflo-release-candidate/v2",
            "source_sha": SOURCE_SHA,
            "schema_baseline_sha": "d" * 40,
            "schema": {"baseline_sha": "d" * 40, "candidate_sha": SOURCE_SHA,
                       "compatible": True, "migration_changes": [],
                       "verified_migrations": []},
            "schema_evidence": None,
            "source_uri": SOURCE_URI,
            "source_archive_sha256": ARCHIVE_SHA,
            "image_uri": IMAGE_URI,
            "image_digest": DIGEST,
            "build_id": BUILD_ID,
            "controller_sha": "e" * 40,
            "promotion_controller_sha": "f" * 40,
            "provenance_verified": True,
            "prepared_at_utc": "2026-12-09T20:43:20Z",
            "prepared_seconds": 1.25,
        }
        self.assertIs(validate_candidate_manifest(manifest), manifest)
        with self.assertRaisesRegex(ValueError, "metadata schema"):
            validate_candidate_manifest({**manifest, "workflow": "unexpected"})
        with self.assertRaisesRegex(ValueError, "schema record"):
            validate_candidate_manifest({**manifest, "schema": {**manifest["schema"], "candidate_sha": "f" * 40}})

    def test_candidate_pr_must_contain_only_exact_manifest(self):
        source = "a" * 40
        path = f".release/candidates/{source}.json"
        self.assertEqual(validate_candidate_pr_paths([path], source), path)
        for paths in ([path, ".github/workflows/promote-release-candidate.yml"],
                      [path, "README.md"],
                      [f".release/candidates/{'b' * 40}.json"]):
            with self.subTest(paths=paths), self.assertRaisesRegex(ValueError, "only the exact"):
                validate_candidate_pr_paths(paths, source)

    def test_candidate_script_reports_sanitized_git_push_error(self):
        error = subprocess.CalledProcessError(
            1, ["git", "push"], stderr=("remote: permission denied; "
                "https://x-access-token:secret-value@github.com/repo "
                "ghp_abcdefghijklmnopqrstuvwxyz1234567890\n"))
        output = StringIO()
        with patch("create_candidate_pr.subprocess.run", side_effect=error):
            with redirect_stderr(output), self.assertRaisesRegex(SystemExit, "candidate branch push failed"):
                candidate_run(["git", "push", "--set-upstream", "origin", "branch"], cwd=".")
        diagnostic = output.getvalue()
        self.assertIn("permission denied", diagnostic)
        self.assertIn("[REDACTED]", diagnostic)
        self.assertNotIn("secret-value", diagnostic)
        self.assertNotIn("ghp_abcdefghijklmnopqrstuvwxyz", diagnostic)

    def test_candidate_creation_pushes_manifest_only(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "repo"
            bare = Path(td) / "origin.git"
            fake_bin = Path(td) / "bin"
            fake_bin.mkdir()
            root.mkdir()
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            subprocess.run(["git", "init", "--bare", "-q", str(bare)], check=True)
            def git(*args):
                return subprocess.run(["git", *args], cwd=root, check=True,
                                      capture_output=True, text=True, timeout=10)
            git("config", "user.name", "Candidate Test")
            git("config", "user.email", "candidate-test@example.invalid")
            workflow = root / ".github/workflows/promote-release-candidate.yml"
            workflow.parent.mkdir(parents=True)
            prepare_path = root / ".github/workflows/prepare-release-candidate.yml"
            prepare_sha = "d" * 40
            controller_sha = "e" * 40
            prepare_path.write_text(
                f"uses: scafeomar-del/clasflo-release-controller/.github/workflows/prepare.yml@{prepare_sha}\n"
                f"      controller_sha: {prepare_sha}\n"
                f"      promotion_controller_sha: {controller_sha}\n",
                encoding="utf-8")
            workflow.write_text(
                f"uses: scafeomar-del/clasflo-release-controller/.github/workflows/promote.yml@{controller_sha}\n"
                f"      controller_sha: {controller_sha}\n"
                "      cloud_project_number: configured\n",
                encoding="utf-8")
            git("add", ".")
            git("commit", "-m", "fixed promotion workflow")
            source_sha = git("rev-parse", "HEAD").stdout.strip()
            git("remote", "add", "origin", str(bare))
            git("push", "-u", "origin", "HEAD:main")
            manifest = {
                "format": "clasflo-release-candidate/v2",
                "source_sha": source_sha,
                "schema_baseline_sha": "d" * 40,
                "schema": {"baseline_sha": "d" * 40, "candidate_sha": source_sha,
                           "compatible": True, "migration_changes": [],
                           "verified_migrations": []},
                "schema_evidence": None,
                "source_uri": SOURCE_URI,
                "source_archive_sha256": ARCHIVE_SHA,
                "image_uri": IMAGE_URI,
                "image_digest": DIGEST,
                "build_id": BUILD_ID,
                "controller_sha": "d" * 40,
                "promotion_controller_sha": controller_sha,
                "provenance_verified": True,
                "prepared_at_utc": "2026-12-09T20:43:20Z",
                "prepared_seconds": 1.25,
            }
            manifest_path = Path(td) / "manifest.json"
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
            fake_gh = fake_bin / "gh"
            fake_gh.write_text("#!/bin/sh\nprintf '%s\\n' 'https://github.com/example/repo/pull/1'\n", encoding="utf-8")
            fake_gh.chmod(fake_gh.stat().st_mode | stat.S_IXUSR)
            env = {
                **os.environ,
                "PATH": f"{fake_bin}:{os.environ['PATH']}",
                "PYTHONPATH": str(Path(__file__).parent),
                "SOURCE_SHA": source_sha,
                "MANIFEST_PATH": str(manifest_path),
                "GITHUB_TOKEN_CONTEXT_REPOSITORY": "example/repo",
                "GH_TOKEN": "placeholder-test-token",
            }
            result = subprocess.run(["python3", str(Path(__file__).with_name("create_candidate_pr.py"))],
                                    cwd=root, env=env, capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("/pull/1", result.stdout)
            branch = f"release-candidate/{source_sha[:12]}"
            changed = subprocess.run(["git", f"--git-dir={bare}", "diff-tree", "--no-commit-id",
                                      "--name-only", "-r", f"refs/heads/{branch}"],
                                     check=True, capture_output=True, text=True).stdout.splitlines()
            self.assertEqual(changed, [f".release/candidates/{source_sha}.json"])
            stored_manifest = subprocess.run(["git", f"--git-dir={bare}", "show",
                                              f"refs/heads/{branch}:.release/candidates/{source_sha}.json"],
                                             check=True, capture_output=True, text=True).stdout
            self.assertEqual(json.loads(stored_manifest), manifest)

    def test_cloud_build_requests_sha256_source_provenance(self):
        options = cloud_build_options()
        self.assertEqual(options["sourceProvenanceHash"], ["SHA256"])
        self.assertEqual(options["requestedVerifyOption"], "VERIFIED")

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
        self.assertEqual(result["verified_migrations"], [])

    def test_production_rehearsal_manifest_rejects_stale_mismatched_and_out_of_scope_evidence(self):
        candidate = "a" * 40
        baseline = "d" * 40
        sql_hash = hashlib.sha256(SQL).hexdigest()
        migration = {"path": MIGRATION, "version": "20990101000000",
                     "name": "trial", "sha256": sql_hash}
        valid = rehearsal_manifest(candidate, baseline, sql_hash)
        validate_production_rehearsal_manifest(
            valid, candidate_sha=candidate, baseline_sha=baseline,
            expected_project_ref=PRODUCTION_PROJECT_REF, expected_migrations=[migration])

        cases = [
            ({**valid, "production_project_ref": "different-project"}, "different project"),
            ({**valid, "schema_baseline_sha": "e" * 40}, "different project, baseline"),
            ({**valid, "captured_at_utc": "2020-01-01T00:00:00Z"}, "expired"),
            ({**valid, "migrations": [{"path": MIGRATION, "sha256": "f" * 64}]}, "exact candidate paths and hashes"),
            ({**valid, "extra": "schema dump"}, "unexpected fields"),
            ({**valid, "rehearsal": {**valid["rehearsal"], "existing_objects_removed": 1}}, "out-of-scope objects"),
            ({**valid, "rehearsal": {k: v for k, v in valid["rehearsal"].items() if k != "security_checks_passed"}}, "incomplete"),
        ]
        for evidence, error in cases:
            with self.subTest(error=error), self.assertRaisesRegex(ValueError, error):
                validate_production_rehearsal_manifest(
                    evidence, candidate_sha=candidate, baseline_sha=baseline,
                    expected_project_ref=PRODUCTION_PROJECT_REF, expected_migrations=[migration])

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

        verification_sha = candidate
        sql_hash = hashlib.sha256(SQL).hexdigest()
        rehearsal = rehearsal_manifest(candidate, self.baseline, sql_hash)
        artifact_buffer = io.BytesIO()
        with zipfile.ZipFile(artifact_buffer, "w") as archive:
            archive.writestr("migration-verification.txt",
                             f"Applied candidate SQL: {sql_hash}\n")
            archive.writestr("production-rehearsal-manifest.json",
                             json.dumps(rehearsal))
        artifact_bytes = artifact_buffer.getvalue()
        artifact_digest = "sha256:" + hashlib.sha256(artifact_bytes).hexdigest()
        evidence = {
            "independent_verification": True,
            "candidate_sha": candidate,
            "controller_sha": CONTROLLER_SHA,
            "baseline_replay_migrations": [],
            "verified_migrations": [{
                "version": "20990101000000", "name": "trial", "path": MIGRATION,
                "source_commit": candidate, "sha256": sql_hash,
            }],
            "production_rehearsal": rehearsal,
            "verification": {
                "run_id": 77, "head_sha": verification_sha, "run_attempt": 1,
                "event": "workflow_dispatch", "workflow_id": 88,
                "workflow_path": ".github/workflows/fortune-frenzy-migration-verification.yml",
                "controller_sha": CONTROLLER_SHA,
                "repository_id": 100, "actor_id": EXPECTED_ACTOR_ID,
                "artifact_id": 99, "artifact_name": "focused-migrations-77",
                "artifact_digest": artifact_digest,
            },
        }
        run = {
            "id": 77, "head_sha": verification_sha, "status": "completed",
            "conclusion": "success", "run_attempt": 1, "event": "workflow_dispatch",
            "workflow_id": 88,
            "path": ".github/workflows/fortune-frenzy-migration-verification.yml",
            "repository": {"id": 100}, "actor": {"id": EXPECTED_ACTOR_ID},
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
                                  "read-token", "owner/repo", PRODUCTION_PROJECT_REF,
                                  EXPECTED_ACTOR_ID, EXPECTED_REPOSITORY_ID, CONTROLLER_SHA)
        self.assertEqual(result["verified_migrations"][0]["sha256"], sql_hash)
        self.assertEqual(result["candidate_sha"], candidate)
        validate_schema_result(result, self.baseline, candidate, evidence)
        manifest = {
            "format": "clasflo-release-candidate/v2", "source_sha": candidate,
            "schema_baseline_sha": self.baseline, "schema": result,
            "schema_evidence": evidence, "source_uri": SOURCE_URI,
            "source_archive_sha256": ARCHIVE_SHA, "image_uri": IMAGE_URI,
            "image_digest": DIGEST, "build_id": BUILD_ID,
            "controller_sha": "e" * 40, "promotion_controller_sha": "f" * 40,
            "provenance_verified": True, "prepared_at_utc": "2026-12-10T00:00:00Z",
            "prepared_seconds": 1.0,
        }
        validate_candidate_manifest(manifest)
        with patch("release_controller._github_get_json",
                   side_effect=[run, artifacts]), \
             patch("release_controller.urllib.request.build_opener") as build_opener:
            build_opener.return_value.open.return_value.__enter__.return_value.read.return_value = artifact_bytes
            self.assertEqual(
                reverify_manifest_schema(manifest, repo_root=self.root,
                                          github_token="read-token", repo_full_name="owner/repo",
                                          expected_production_project_ref=PRODUCTION_PROJECT_REF,
                                          expected_actor_id=EXPECTED_ACTOR_ID,
                                          expected_repository_id=EXPECTED_REPOSITORY_ID),
                result,
            )

    def test_schema_evidence_allows_only_unchanged_baseline_replay_context(self):
        context_path = "supabase/migrations/20990101000100_context.sql"
        context_sql = b"create table public.context (id uuid primary key);\n"
        context_file = self.root / context_path
        context_file.parent.mkdir(parents=True)
        context_file.write_bytes(context_sql)
        self.git("add", context_path)
        self.git("commit", "-m", "add baseline context migration")
        baseline = self.git("rev-parse", "HEAD").stdout.decode().strip()

        candidate_path = "supabase/migrations/20990101000200_trial.sql"
        candidate_sql = b"create table public.trial (id uuid primary key);\n"
        candidate_file = self.root / candidate_path
        candidate_file.write_bytes(candidate_sql)
        self.git("add", candidate_path)
        self.git("commit", "-m", "add candidate migration")
        candidate = self.git("rev-parse", "HEAD").stdout.decode().strip()
        candidate_hash = hashlib.sha256(candidate_sql).hexdigest()
        context_hash = hashlib.sha256(context_sql).hexdigest()
        rehearsal = rehearsal_manifest(candidate, baseline, candidate_hash)
        rehearsal["migrations"] = [{"path": candidate_path, "sha256": candidate_hash}]
        artifact_buffer = io.BytesIO()
        with zipfile.ZipFile(artifact_buffer, "w") as archive:
            archive.writestr("migration-verification.txt",
                             f"Applied candidate SQL: {context_hash}\nApplied candidate SQL: {candidate_hash}\n")
            archive.writestr("production-rehearsal-manifest.json", json.dumps(rehearsal))
        artifact_bytes = artifact_buffer.getvalue()
        artifact_digest = "sha256:" + hashlib.sha256(artifact_bytes).hexdigest()
        evidence = {
            "independent_verification": True, "candidate_sha": candidate,
            "controller_sha": CONTROLLER_SHA,
            "verified_migrations": [{
                "version": "20990101000200", "name": "trial", "path": candidate_path,
                "source_commit": candidate, "sha256": candidate_hash,
            }],
            "baseline_replay_migrations": [{
                "version": "20990101000100", "name": "context", "path": context_path,
                "source_commit": candidate, "sha256": context_hash,
            }],
            "production_rehearsal": rehearsal,
            "verification": {
                "run_id": 77, "head_sha": candidate, "run_attempt": 1,
                "event": "workflow_dispatch", "workflow_id": 88,
                "workflow_path": ".github/workflows/fortune-frenzy-migration-verification.yml",
                "controller_sha": CONTROLLER_SHA,
                "repository_id": EXPECTED_REPOSITORY_ID,
                "actor_id": EXPECTED_ACTOR_ID,
                "artifact_id": 99, "artifact_name": "release-migrations-77",
                "artifact_digest": artifact_digest,
            },
        }
        run = {
            "id": 77, "head_sha": candidate, "status": "completed",
            "conclusion": "success", "run_attempt": 1, "event": "workflow_dispatch",
            "workflow_id": 88,
            "path": ".github/workflows/fortune-frenzy-migration-verification.yml",
            "repository": {"id": EXPECTED_REPOSITORY_ID},
            "actor": {"id": EXPECTED_ACTOR_ID},
        }
        artifacts = {"artifacts": [{
            "id": 99, "expired": False, "digest": artifact_digest,
            "name": "release-migrations-77",
        }]}
        with patch("release_controller._github_get_json", side_effect=[run, artifacts]), \
             patch("release_controller.urllib.request.build_opener") as build_opener:
            build_opener.return_value.open.return_value.__enter__.return_value.read.return_value = artifact_bytes
            result = schema_check(
                baseline, candidate, self.root, evidence, "read-token", "owner/repo",
                PRODUCTION_PROJECT_REF, EXPECTED_ACTOR_ID, EXPECTED_REPOSITORY_ID, CONTROLLER_SHA)
        self.assertEqual([row["path"] for row in result["verified_migrations"]], [candidate_path])

        changed_context = {**evidence, "baseline_replay_migrations": [{
            **evidence["baseline_replay_migrations"][0], "sha256": "f" * 64,
        }]}
        with self.assertRaisesRegex(ValueError, "byte-identical to the trusted baseline"):
            schema_check(baseline, candidate, self.root, changed_context,
                         "read-token", "owner/repo", PRODUCTION_PROJECT_REF,
                         EXPECTED_ACTOR_ID, EXPECTED_REPOSITORY_ID, CONTROLLER_SHA)

    def test_promotion_simulation_revalidates_verified_migrations_without_cloud_mutation(self):
        path = self.root / MIGRATION
        path.parent.mkdir(parents=True)
        path.write_bytes(SQL)
        self.git("add", MIGRATION)
        self.git("commit", "-m", "add migration")
        candidate = self.git("rev-parse", "HEAD").stdout.decode().strip()
        sql_hash = hashlib.sha256(SQL).hexdigest()
        rehearsal = rehearsal_manifest(candidate, self.baseline, sql_hash)
        artifact_buffer = io.BytesIO()
        with zipfile.ZipFile(artifact_buffer, "w") as archive:
            archive.writestr("migration-verification.txt",
                             f"Applied candidate SQL: {sql_hash}\n")
            archive.writestr("production-rehearsal-manifest.json",
                             json.dumps(rehearsal))
        artifact_bytes = artifact_buffer.getvalue()
        artifact_digest = "sha256:" + hashlib.sha256(artifact_bytes).hexdigest()
        evidence = {
            "independent_verification": True,
            "candidate_sha": candidate,
            "controller_sha": "1" * 40,
            "baseline_replay_migrations": [],
            "verified_migrations": [{
                "version": "20990101000000", "name": "trial", "path": MIGRATION,
                "source_commit": candidate, "sha256": sql_hash,
            }],
            "production_rehearsal": rehearsal,
            "verification": {
                "run_id": 77, "head_sha": candidate, "run_attempt": 1,
                "event": "workflow_dispatch", "workflow_id": 88,
                "workflow_path": ".github/workflows/fortune-frenzy-migration-verification.yml",
                "controller_sha": "1" * 40,
                "repository_id": 100, "actor_id": EXPECTED_ACTOR_ID,
                "artifact_id": 99, "artifact_name": "focused-migrations-77",
                "artifact_digest": artifact_digest,
            },
        }
        run_payload = {
            "id": 77, "head_sha": candidate, "status": "completed",
            "conclusion": "success", "run_attempt": 1, "event": "workflow_dispatch",
            "workflow_id": 88, "path": ".github/workflows/fortune-frenzy-migration-verification.yml",
            "repository": {"id": 100}, "actor": {"id": EXPECTED_ACTOR_ID},
        }
        artifacts_payload = {"artifacts": [{
            "id": 99, "expired": False, "digest": artifact_digest,
            "name": "focused-migrations-77",
        }]}
        with patch("release_controller._github_get_json",
                   side_effect=[run_payload, artifacts_payload]), \
             patch("release_controller.urllib.request.build_opener") as schema_opener:
            schema_opener.return_value.open.return_value.__enter__.return_value.read.return_value = artifact_bytes
            schema = schema_check(self.baseline, candidate, self.root, evidence,
                                  "read-token", "owner/repo", PRODUCTION_PROJECT_REF,
                                  EXPECTED_ACTOR_ID, EXPECTED_REPOSITORY_ID, "1" * 40)
        controller_sha = "1" * 40
        promotion_sha = "2" * 40
        manifest = {
            "format": "clasflo-release-candidate/v2", "source_sha": candidate,
            "schema_baseline_sha": self.baseline, "schema": schema,
            "schema_evidence": evidence, "source_archive_sha256": hashlib.sha256(b"archive").hexdigest(),
            "source_uri": SOURCE_URI, "build_id": BUILD_ID,
            "image_uri": "us-east1-docker.pkg.dev/isolated/candidates/clasflo",
            "image_digest": DIGEST,
            "provenance_verified": True, "controller_sha": controller_sha,
            "promotion_controller_sha": promotion_sha,
            "prepared_at_utc": "2026-12-10T12:00:00Z", "prepared_seconds": 1.0,
        }
        manifest_path = f".release/candidates/{candidate}.json"
        merge_commit = "f" * 40
        pr = {
            "number": 580, "merged_at": "2026-12-10T12:00:00Z",
            "merged_by": {"type": "User", "id": 279347726},
            "base": {"ref": "main", "repo": {"full_name": "owner/repo"}},
            "head": {"repo": {"full_name": "owner/repo"}},
            "merge_commit_sha": merge_commit,
        }
        promoter = (f"uses: scafeomar-del/clasflo-release-controller/.github/workflows/promote.yml@{promotion_sha}\n"
                    f"      controller_sha: {promotion_sha}\n      cloud_project_number: '123'")
        archive = b"archive"
        calls = []
        cloud_mutations = []

        def fake_run(args, *, capture=True, timeout=900, env=None):
            calls.append(list(args))
            if args[:3] == ["git", "diff", "--name-only"]:
                return manifest_path
            if args[:2] == ["git", "show"]:
                if args[2].endswith(manifest_path):
                    return json.dumps(manifest)
                return promoter
            if args[:2] == ["git", "rev-parse"]:
                return candidate
            if args[:2] in (["git", "cat-file"], ["git", "merge-base"]):
                return ""
            if args[:3] == ["gcloud", "storage", "cp"]:
                pathlib.Path(args[-1]).write_bytes(archive)
                return ""
            if args[:3] == ["gcloud", "builds", "list"]:
                return json.dumps([{"id": BUILD_ID, "status": "SUCCESS",
                                    "substitutions": {
                                        "_SOURCE_SHA": candidate,
                                        "_SOURCE_ARCHIVE_SHA256": manifest["source_archive_sha256"],
                                    }}])
            if args[:4] == ["gcloud", "artifacts", "docker", "images"]:
                return "{}"
            if args[:4] == ["gcloud", "run", "services", "get-iam-policy"]:
                return json.dumps({"bindings": [{
                    "role": "roles/run.invoker", "condition": None,
                    "members": ["serviceAccount:promoter@example.iam.gserviceaccount.com"],
                }]})
            if args[:4] == ["gcloud", "run", "revisions", "list"]:
                return "[]"
            if args[:4] == ["gcloud", "run", "services", "describe"]:
                return json.dumps({"status": {
                    "url": "https://service.example",
                    "traffic": [{"tag": "approved-candidate", "url": "https://candidate.example"}],
                }})
            if args[:3] == ["gcloud", "auth", "print-identity-token"]:
                return "fake-identity-token"
            if args[:3] == ["gcloud", "run", "deploy"]:
                cloud_mutations.append("deploy")
                return ""
            if args[:3] == ["gcloud", "run", "services"] and "update-traffic" in args:
                cloud_mutations.append("update-traffic")
                return ""
            if args[:2] == ["go", "install"] or args[0].endswith("/slsa-verifier"):
                return ""
            raise AssertionError(f"unexpected command in mocked promotion: {args[:4]}")

        env = {
            "EMERGENCY_STOP": "false", "GITHUB_TOKEN_CONTEXT_REPOSITORY": "owner/repo",
            "GITHUB_SHA": merge_commit, "GITHUB_RUN_ID": "1",
            "GITHUB_STEP_SUMMARY": "", "GH_TOKEN": "read-token",
            "ALLOWED_ACTOR_ID": "279347726", "CONTROLLER_SHA": promotion_sha,
            "ALLOWED_REPOSITORY_ID": str(EXPECTED_REPOSITORY_ID),
            "EXPECTED_SUPABASE_PROJECT_ID": PRODUCTION_PROJECT_REF,
            "PREPARATION_CONTROLLER_SHAS_JSON": json.dumps([controller_sha]),
            "SCHEMA_BASELINE_SHA": self.baseline, "CONTROLLER_DIR": ".",
            "CLOUD_PROJECT": "isolated", "CLOUD_PROJECT_NUMBER": "123",
            "CLOUD_REGION": "us-east1", "ARTIFACT_REPOSITORY": "candidates",
            "TRIAL_SERVICE": "clasflo-release-prototype",
            "PROMOTE_SERVICE_ACCOUNT": "promoter@example.iam.gserviceaccount.com",
            "RUNTIME_SERVICE_ACCOUNT": "runtime@example.iam.gserviceaccount.com",
        }
        response = MagicMock()
        response.__enter__.return_value.status = 200
        real_subprocess_run = subprocess.run

        def fake_subprocess_run(args, **kwargs):
            if args[:4] == ["gcloud", "run", "services", "describe"]:
                return SimpleNamespace(returncode=0, stdout=json.dumps({"status": {
                    "traffic": [{"revisionName": "stable-001", "percent": 100}],
                }}))
            return real_subprocess_run(args, **kwargs)

        previous_cwd = pathlib.Path.cwd()
        with patch.dict(os.environ, env, clear=False), \
             patch.object(promote_release, "run", side_effect=fake_run), \
             patch.object(promote_release, "fetch_merged_pr_for_commit", return_value=pr), \
             patch.object(promote_release, "verify_build_record") as verify_build, \
             patch.object(promote_release, "verify_artifact_provenance") as verify_provenance, \
             patch.object(promote_release.subprocess, "run", side_effect=fake_subprocess_run), \
             patch("release_controller._github_get_json",
                   side_effect=[run_payload, artifacts_payload]), \
             patch("release_controller.urllib.request.build_opener") as build_opener, \
             patch.object(promote_release.urllib.request, "urlopen", return_value=response), \
             contextlib.redirect_stdout(io.StringIO()):
            build_opener.return_value.open.return_value.__enter__.return_value.read.return_value = artifact_bytes
            os.chdir(self.root)
            try:
                promote_release.main()
            finally:
                os.chdir(previous_cwd)

        verify_build.assert_called_once()
        verify_provenance.assert_called_once()
        self.assertEqual(cloud_mutations, ["deploy", "update-traffic"])
        deploy = next(args for args in calls if args[:3] == ["gcloud", "run", "deploy"])
        self.assertIn("--no-traffic", deploy)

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
        rehearsal = rehearsal_manifest(candidate, self.baseline, hashlib.sha256(SQL).hexdigest())
        evidence = {
            "independent_verification": True, "candidate_sha": candidate,
            "controller_sha": CONTROLLER_SHA,
            "baseline_replay_migrations": [],
            "verified_migrations": [{
                "version": "20990101000000", "name": "trial", "path": MIGRATION,
                "source_commit": candidate, "sha256": hashlib.sha256(SQL).hexdigest(),
            }],
            "production_rehearsal": rehearsal,
            "verification": {
                "run_id": 77, "head_sha": candidate, "run_attempt": 1,
                "event": "workflow_dispatch", "workflow_id": 88,
                "workflow_path": ".github/workflows/fortune-frenzy-migration-verification.yml",
                "controller_sha": CONTROLLER_SHA,
                "repository_id": 100, "actor_id": EXPECTED_ACTOR_ID, "artifact_id": 99,
                "artifact_name": "focused-migrations-77",
                "artifact_digest": "sha256:" + "f" * 64,
            },
        }
        failed_run = {
            "id": 77, "head_sha": candidate, "status": "completed",
            "conclusion": "failure", "run_attempt": 1, "event": "workflow_dispatch",
            "workflow_id": 88, "path": ".github/workflows/fortune-frenzy-migration-verification.yml",
            "repository": {"id": 100}, "actor": {"id": EXPECTED_ACTOR_ID},
        }
        with patch("release_controller._github_get_json", return_value=failed_run):
            with self.assertRaisesRegex(ValueError, "conclusion"):
                schema_check(self.baseline, candidate, self.root, evidence,
                             "read-token", "owner/repo", PRODUCTION_PROJECT_REF,
                             EXPECTED_ACTOR_ID, EXPECTED_REPOSITORY_ID, CONTROLLER_SHA)

    def test_schema_evidence_rejects_missing_expired_altered_incomplete_and_mismatched_records(self):
        path = self.root / MIGRATION
        path.parent.mkdir(parents=True)
        path.write_bytes(SQL)
        self.git("add", MIGRATION)
        self.git("commit", "-m", "add migration")
        candidate = self.git("rev-parse", "HEAD").stdout.decode().strip()
        sql_hash = hashlib.sha256(SQL).hexdigest()
        rehearsal = rehearsal_manifest(candidate, self.baseline, sql_hash)
        artifact_buffer = io.BytesIO()
        with zipfile.ZipFile(artifact_buffer, "w") as archive:
            archive.writestr("migration-verification.txt", f"Applied candidate SQL: {sql_hash}\n")
            archive.writestr("production-rehearsal-manifest.json", json.dumps(rehearsal))
        artifact_bytes = artifact_buffer.getvalue()
        artifact_digest = "sha256:" + hashlib.sha256(artifact_bytes).hexdigest()
        evidence = {
            "independent_verification": True, "candidate_sha": candidate,
            "controller_sha": CONTROLLER_SHA,
            "baseline_replay_migrations": [],
            "verified_migrations": [{
                "version": "20990101000000", "name": "trial", "path": MIGRATION,
                "source_commit": candidate, "sha256": sql_hash,
            }],
            "production_rehearsal": rehearsal,
            "verification": {
                "run_id": 77, "head_sha": candidate, "run_attempt": 1,
                "event": "workflow_dispatch", "workflow_id": 88,
                "workflow_path": ".github/workflows/fortune-frenzy-migration-verification.yml",
                "controller_sha": CONTROLLER_SHA,
                "repository_id": 100, "actor_id": EXPECTED_ACTOR_ID,
                "artifact_id": 99, "artifact_name": "focused-migrations-77",
                "artifact_digest": artifact_digest,
            },
        }
        run = {
            "id": 77, "head_sha": candidate, "status": "completed",
            "conclusion": "success", "run_attempt": 1, "event": "workflow_dispatch",
            "workflow_id": 88, "path": ".github/workflows/fortune-frenzy-migration-verification.yml",
            "repository": {"id": 100}, "actor": {"id": EXPECTED_ACTOR_ID},
        }
        artifact = {"id": 99, "expired": False, "digest": artifact_digest,
                    "name": "focused-migrations-77"}

        with self.assertRaisesRegex(ValueError, "independently verified"):
            schema_check(self.baseline, candidate, self.root, None, "read-token", "owner/repo", PRODUCTION_PROJECT_REF,
                             EXPECTED_ACTOR_ID, EXPECTED_REPOSITORY_ID, CONTROLLER_SHA)

        with patch("release_controller._github_get_json",
                   side_effect=[run, {"artifacts": [{**artifact, "expired": True}]}]):
            with self.assertRaisesRegex(ValueError, "missing, expired, or substituted"):
                schema_check(self.baseline, candidate, self.root, evidence,
                             "read-token", "owner/repo", PRODUCTION_PROJECT_REF,
                             EXPECTED_ACTOR_ID, EXPECTED_REPOSITORY_ID, CONTROLLER_SHA)

        with patch("release_controller._github_get_json",
                   side_effect=[run, {"artifacts": [artifact]}]), \
             patch("release_controller.urllib.request.build_opener") as build_opener:
            build_opener.return_value.open.return_value.__enter__.return_value.read.return_value = artifact_bytes + b"altered"
            with self.assertRaisesRegex(ValueError, "digest does not match"):
                schema_check(self.baseline, candidate, self.root, evidence,
                             "read-token", "owner/repo", PRODUCTION_PROJECT_REF,
                             EXPECTED_ACTOR_ID, EXPECTED_REPOSITORY_ID, CONTROLLER_SHA)

        incomplete = {**evidence, "verified_migrations": []}
        with self.assertRaisesRegex(ValueError, "lacks independently verified mapping"):
            schema_check(self.baseline, candidate, self.root, incomplete,
                         "read-token", "owner/repo", PRODUCTION_PROJECT_REF,
                             EXPECTED_ACTOR_ID, EXPECTED_REPOSITORY_ID, CONTROLLER_SHA)

        mismatched_source = {**evidence, "candidate_sha": "e" * 40}
        with self.assertRaisesRegex(ValueError, "differs from the exact selected commit"):
            schema_check(self.baseline, candidate, self.root, mismatched_source,
                         "read-token", "owner/repo", PRODUCTION_PROJECT_REF,
                             EXPECTED_ACTOR_ID, EXPECTED_REPOSITORY_ID, CONTROLLER_SHA)

        altered_hash = {**evidence, "verified_migrations": [{
            **evidence["verified_migrations"][0], "sha256": "f" * 64,
        }]}
        with self.assertRaisesRegex(ValueError, "hash differs"):
            schema_check(self.baseline, candidate, self.root, altered_hash,
                         "read-token", "owner/repo", PRODUCTION_PROJECT_REF,
                             EXPECTED_ACTOR_ID, EXPECTED_REPOSITORY_ID, CONTROLLER_SHA)

        stale_run = {**evidence, "verification": {
            **evidence["verification"], "head_sha": "e" * 40,
        }}
        with self.assertRaisesRegex(ValueError, "verification run is not tied"):
            schema_check(self.baseline, candidate, self.root, stale_run,
                         "read-token", "owner/repo", PRODUCTION_PROJECT_REF,
                             EXPECTED_ACTOR_ID, EXPECTED_REPOSITORY_ID, CONTROLLER_SHA)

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
        manifest = {"controller_sha": "a" * 40,
                    "promotion_controller_sha": "b" * 40}
        verify_manifest_controller_pins(
            manifest, preparation_shas=["a" * 40, "c" * 40], promotion_sha="b" * 40)
        with self.assertRaisesRegex(ValueError, "preparation controller"):
            verify_manifest_controller_pins(
                manifest, preparation_shas=["c" * 40], promotion_sha="b" * 40)
        with self.assertRaisesRegex(ValueError, "pinned promoter"):
            verify_manifest_controller_pins(
                manifest, preparation_shas=["a" * 40], promotion_sha="d" * 40)

    def test_candidate_workflow_pins_keep_preparer_and_promoter_distinct(self):
        manifest = {"controller_sha": "a" * 40,
                    "promotion_controller_sha": "b" * 40}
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

    def test_service_invoker_must_be_preconfigured_unconditionally(self):
        policy = {"bindings": [{"role": "roles/run.invoker",
                               "members": ["serviceAccount:promoter@example.iam.gserviceaccount.com"]}]}
        self.assertTrue(has_preconfigured_service_invoker(
            policy, "promoter@example.iam.gserviceaccount.com"))
        self.assertFalse(has_preconfigured_service_invoker(
            policy, "another@example.iam.gserviceaccount.com"))
        conditional = {"bindings": [{"role": "roles/run.invoker",
                                     "members": ["serviceAccount:promoter@example.iam.gserviceaccount.com"],
                                     "condition": {"expression": "true"}}]}
        self.assertFalse(has_preconfigured_service_invoker(
            conditional, "promoter@example.iam.gserviceaccount.com"))

    def test_freshness_allows_only_release_candidate_metadata_after_source(self):
        (self.root / ".release/candidates").mkdir(parents=True)
        (self.root / ".release/candidates/example.json").write_text("{}\n")
        self.git("add", ".")
        self.git("commit", "-m", "release metadata only")
        metadata_commit = self.git("rev-parse", "HEAD").stdout.decode().strip()
        verify_freshness(self.candidate, metadata_commit, self.root)

        (self.root / "README.md").write_text("application changed\n", encoding="utf-8")
        self.git("add", "README.md")
        self.git("commit", "-m", "application change")
        changed_commit = self.git("rev-parse", "HEAD").stdout.decode().strip()
        with self.assertRaisesRegex(ValueError, "application or release-control"):
            verify_freshness(self.candidate, changed_commit, self.root)


if __name__ == "__main__":
    unittest.main()

