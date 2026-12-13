Warning: truncated output (original token count: 32376)
Total output lines: 2179

import base64
import contextlib
import hashlib
import io
import json
import os
import pathlib
import re
import stat
import subprocess
import zipfile
import tempfile
import unittest
from contextlib import redirect_stderr
from io import StringIO
from types import SimpleNamespace
from unittest.mock import MagicMock, patch
from pathlib import Path

from release_controller import (
    classify_paths,
    path_risk,
    schema_check,
    discover_schema_evidence,
    validate_schema_result,
    reverify_manifest_schema,
    verify_artifact_provenance,
    slsa_verifier_compatible_payload,
    verify_build_record,
    select_build_record,
    select_reusable_build,
    verify_human_authorization,
    fetch_merged_pr_for_commit,
    verify_manifest_controller_pins,
    has_preconfigured_service_invoker,
    validate_candidate_workflow_pins,
    validate_production_candidate_workflow_pins,
    validate_github_only_production_workflow_pins,
    verify_freshness,
    check_emergency_stop,
    restore_traffic,
    reject_duplicate_candidate,
    validate_candidate_manifest,
    validate_candidate_pr_paths,
    validate_recovery_pr_paths,
    validate_recovery_manifest,
    validate_production_recovery_pr_paths,
    validate_production_recovery_manifest,
    verify_production_recovery_freshness,
    verify_recovery_freshness,
    validate_current_promotion_workflow,
    find_resumable_candidate_url,
    validate_health_probe_token,
)
from prepare_release import cloud_build_options, discover_candidate_schema_evidence
import promote_release
from create_candidate_pr import run as candidate_run


class PrepareWorkflowPermissionTests(unittest.TestCase):
    def test_evidence_discovery_jobs_can_read_actions_and_pull_requests(self):
        workflow = (Path(__file__).resolve().parent.parent /
                    ".github/workflows/prepare.yml").read_text(encoding="utf-8")
        for job_name in ("validate", "build"):
            match = re.search(
                rf"(?ms)^  {job_name}:\n(.*?)(?=^  [a-z_]+:\n|\Z)", workflow)
            self.assertIsNotNone(match, f"missing {job_name} job")
            job = match.group(1)
            permissions = job.split("    permissions:\n", 1)[1].split("    steps:\n", 1)[0]
            self.assertIn("      actions: read", permissions)
            self.assertIn("      pull-requests: read", permissions)

    def test_prepare_evidence_discovery_passes_repository_root_and_trusted_identity(self):
        repo = Path("/isolated/source")
        env = {
            "GH_TOKEN": "read-token",
            "GITHUB_REPOSITORY": "owner/repo",
            "EXPECTED_REPOSITORY_ID": "1222379658",
            "EXPECTED_ACTOR_ID": "279347726",
        }
        with patch("prepare_release.discover_schema_evidence", return_value={"ok": True}) as discover:
            result = discover_candidate_schema_evidence("a" * 40, repo, env=env)

        self.assertEqual(result, {"ok": True})
        discover.assert_called_once_with(
            "a" * 40, repo, "read-token", "owner/repo",
            expected_repository_id="1222379658", expected_actor_id="279347726",
        )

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
    @patch.object(promote_release, "run")
    @patch.object(promote_release, "verify_production_candidate_only")
    @patch.object(promote_release, "check_emergency_stop")
    def test_production_verify_only_returns_before_isolated_promotion(self, stop, verify, run):
        with patch.dict(os.environ, {"CANDIDATE_ENVIRONMENT": "production", "VERIFY_ONLY": "true"}):
            promote_release.main()
        stop.assert_called_once()
        verify.assert_called_once()
        run.assert_not_called()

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

    def test_candidate_manifest_namespaces_are_disjoint(self):
        source = "a" * 40
        production = f".release/production-candidates/{source}.json"
        isolated = f".release/candidates/{source}.json"
        self.assertEqual(validate_candidate_pr_paths([production], source, environment="production"), production)
        with self.assertRaisesRegex(ValueError, "only the exact"):
            validate_candidate_pr_paths([isolated], source, environment="production")
        with self.assertRaisesRegex(ValueError, "only the exact"):
            validate_candidate_pr_paths([production], source, environment="isolated")
        with self.assertRaisesRegex(ValueError, "not authorized"):
            validate_candidate_pr_paths([production], source, environment="staging")

    def test_production_candidate_pins_bind_both_workflows_to_controller(self):
        preparation_controller = "1" * 40
        promotion_controller = "2" * 40
        manifest = {"controller_sha": preparation_controller,
                    "promotion_controller_sha": promotion_controller}
        prepare = f"""
uses: scafeomar-del/clasflo-release-controller/.github/workflows/prepare.yml@{preparation_controller}
  controller_sha: {preparation_controller}
  promotion_controller_sha: {promotion_controller}
  candidate_environment: production
"""
        release = f"""
on:
  workflow_dispatch:
    inputs:
      mode:
      confirm_cutover:
  CONTROLLER_SHA: {promotion_controller}
  PREPARATION_CONTROLLER_SHAS_JSON: '["{preparation_controller}"]'
  repository: scafeomar-del/clasflo-release-controller
  ref: {promotion_controller}
  candidate_source_sha: source
  candidate_manifest_commit_sha: merge
  environment: clasflo-production
  CLASFLO_RELEASE_ENABLED: true
  VERIFY_ONLY: 'true'
  promote_release.py
"""
        validate_production_candidate_workflow_pins(manifest, prepare, release)
        with self.assertRaisesRegex(ValueError, "production preparation workflow"):
            validate_production_candidate_workflow_pins(
                {**manifest, "controller_sha": "2" * 40}, prepare, release)
        with self.assertRaisesRegex(ValueError, "promotion controller"):
            validate_production_candidate_workflow_pins(
                {**manifest, "promotion_controller_sha": "3" * 40}, prepare, release)
        with self.assertRaisesRegex(ValueError, "controller pins"):
            validate_production_candidate_workflow_pins(
                manifest, prepare, release.replace(preparation_controller, "3" * 40, 1))
        with self.assertRaisesRegex(ValueError, "controller pins"):
            validate_production_candidate_workflow_pins(
                manifest, prepare, release.replace(promotion_controller, "4" * 40, 1))
        with self.assertRaisesRegex(ValueError, "manifest commit input"):
            validate_production_candidate_workflow_pins(
                manifest, prepare, f"  CONTROLLER_SHA: {promotion_controller}\n"
                f"  PREPARATION_CONTROLLER_SHAS_JSON: '[\"{preparation_controller}\"]'\n"
                "  candidate_source_sha: x\n  workflow_dispatch:\n  mode:\n"
                "  confirm_cutover:\n  environment: clasflo-production\n"
                "  CLASFLO_RELEASE_ENABLED: true\n  VERIFY_ONLY: 'true'\n"
                f"  repository: scafeomar-del/clasflo-release-controller\n  ref: {promotion_controller}\n"
                "  promote_release.py")
        with self.assertRaisesRegex(ValueError, "production candidate namespace"):
            validate_production_candidate_workflow_pins(
                manifest, prepare.replace("candidate_environment: production", "candidate_environment: isolated"),
                release)
        with self.assertRaisesRegex(ValueError, "isolated candidate path"):
            validate_production_candidate_workflow_pins(
                manifest, prepare, release + "\npath: .release/candidates/abc.json")

    def test_github_only_promotion_pins_require_exact_controller_and_personal_main_merge(self):
        preparation_sha = "a" * 40
        promotion_sha = "b" * 40
        manifest = {"controller_sha": preparation_sha,
                    "promotion_controller_sha": promotion_sha}
        prepare = (
            f"uses: scafeomar-del/clasflo-release-controller/.github/workflows/prepare.yml@{preparation_sha}\n"
            f"  controller_sha: {preparation_sha}\n  promotion_controller_sha: {promotion_sha}\n"
            "  candidate_environment: production\n")
        caller = (
            "on:\n  push:\n    branches: [main]\n    paths:\n"
            "      - '.release/production-candidates/*.json'\n"
            "      - '.release/production-recoveries/*.json'\n"
            "permissions:\n  contents: read\n"
            "concurrency:\n  group: clasflo-production-single-approval-caller\n"
            "jobs:\n  promote:\n"
            "    if: vars.CLASFLO_PRODUCTION_SINGLE_APPROVAL_ACTIVE == 'true' && github.repository_id == '1222379658' && github.repository_owner_id == '279347726' && github.actor_id == '279347726'\n"
            "    permissions:\n      actions: read\n      contents: read\n      pull-requests: read\n      id-token: write\n"
            f"    uses: scafeomar-del/clasflo-release-controller/.github/workflows/promote-production.yml@{promotion_sha}\n"
            "      allowed_repository_id: '1222379658'\n"
            "      allowed_owner_id: '279347726'\n"
            "      allowed_actor_id: '279347726'\n"
            "      emergency_stop: ${{ vars.CLASFLO_PRODUCTION_EMERGENCY_STOP }}\n")
        self.assertTrue(validate_github_only_production_workflow_pins(
            manifest, prepare, caller, promotion_sha=promotion_sha,
            repository_id="1222379658", owner_id="279347726", actor_id="279347726"))
        invalid_callers = (
            caller.replace(promotion_sha, "c" * 40),
            caller.replace("production-candidates", "candidates"),
            caller.replace("production-recoveries", "recoveries"),
            caller.replace("actor_id == '279347726'", "actor_id == '999999999'"),
            caller.replace("CLASFLO_PRODUCTION_SINGLE_APPROVAL_ACTIVE == 'true' && ", ""),
            caller.replace("clasflo-production-single-approval-caller", "clasflo-production-single-approval"),
            caller + "\n  pull_request:\n",
        )
        for invalid in invalid_callers:
            with self.assertRaises(ValueError):
                validate_github_only_production_workflow_pins(
                    manifest, prepare, invalid, promotion_sha=promotion_sha,
                    repository_id="1222379658", owner_id="279347726", actor_id="279347726")

    def test_pinned_production_controller_verifies_merge_and_never_builds(self):
        workflow = (Path(__file__).resolve().parents[1] /
                    ".github/workflows/promote-production.yml").read_text(encoding="utf-8")
        for required in ("github.repository_id == '1222379658'",
                         "github.repository_owner_id == '279347726'",
                         "github.actor_id == '279347726'",
                         "github.event_name == 'push'", "job_workflow_sha", "job_workflow_ref",
                         "promote_release.py", "candidate_verified",
                         "CANDIDATE_IMAGE", "EMERGENCY_STOP", "environment: clasflo-production"):
            self.assertIn(required, workflow)
        self.assertNotIn("gcloud builds submit", workflow)
        self.assertNotIn("workflow_dispatch:", workflow)
        self.assertIn(
            "CANDIDATE_MANIFEST_COMMIT_SHA: ${{ steps.verify.outputs.promotion_commit_sha }}",
            workflow,
        )

    def test_production_caller_and_reusable_concurrency_are_distinct_and_acceptance_is_credential_free(self):
        workflows = Path(__file__).resolve().parents[1] / ".github/workflows"
        reusable = (workflows / "promote-production.yml").read_text(encoding="utf-8")
        caller = (workflows / "accept-concurrency-caller.yml").read_text(encoding="utf-8")
        acceptance = (workflows / "accept-concurrency.yml").read_text(encoding="utf-8")
        reusable_group = re.search(r"(?m)^  group: (.+)$", reusable).group(1)
        caller_group = re.search(r"(?m)^  group: (.+)$", caller).group(1)
        self.assertNotEqual(caller_group, reusable_group)
        self.assertIn("uses: ./.github/workflows/accept-concurrency.yml", caller)
        self.assertIn("workflow_call:", acceptance)
        self.assertIn("permissions:\n  contents: read", caller)
        self.assertIn("permissions:\n  contents: read", acceptance)
        self.assertNotIn("id-token: write", caller + acceptance)
        self.assertNotIn("gcloud", caller.lower() + acceptance.lower())

    def test_production_candidate_helper_uses_github_only_workflow_contract(self):
        source = (Path(__file__).resolve().parents[1] /
                  "scripts/create_candidate_pr.py").read_text(encoding="utf-8")
        self.assertIn("validate_github_only_production_workflow_pins", source)
        self.assertIn('promoter_path = ".github/workflows/promote-production-release.yml"', source)
        self.assertNotIn('promoter_path = ".github/workflows/clasflo-cloud-run-release.yml"', source)
        self.assertIn("Your personal merge ", source)
        self.assertIn("is the production deployment approval", source)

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
            source_pin = "c" * 40
            controller_sha = "d" * 40
            prepare_path.write_text(
                "name: Prepare\non:\n  workflow_dispatch:\n    inputs:\n"
                "      source_sha:\n        description: Exact main commit to prepare\n"
                "        required: true\n        type: string\n"
                "jobs:\n  prepare:\n    with:\n      source_sha: ${{ inputs.source_sha }}\n"
                f"uses: scafeomar-del/clasflo-release-controller/.github/workflows/prepare.yml@{source_pin}\n"
                f"      controller_sha: {source_pin}\n"
                f"      promotion_controller_sha: {source_pin}\n",
                encoding="utf-8")
            workflow.write_text(
                f"uses: scafeomar-del/clasflo-release-controller/.github/workflows/promote.yml@{source_pin}\n"
                f"      controller_sha: {source_pin}\n"
                f"      preparation_controller_shas_json: '[\"{source_pin}\"]'\n"
                "      cloud_project_number: configured\n",
                encoding="utf-8")
            git("add", ".")
            git("commit", "-m", "fixed promotion workflow")
            source_sha = git("rev-parse", "HEAD").stdout.strip()
            git("remote", "add", "origin", str(bare))
            git("push", "-u", "origin", "HEAD:main")
            # Only the reviewed controller pins and exact build-resume input may
            # advance main after an immutable application artifact was prepared.
            prepare_path.write_text(
                prepare_path.read_text(encoding="utf-8").replace(source_pin, controller_sha)
                .replace("        type: string\n", "        type: string\n"
                         "      reuse_build_id:\n"
                         "        description: Reuse a previously successful verified Cloud Build\n"
                         "        required: false\n        type: string\n")
                .replace("      source_sha: ${{ inputs.source_sha }}\n",
                         "      source_sha: ${{ inputs.source_sha }}\n"
                         "      reuse_build_id: ${{ inputs.reuse_build_id }}\n"),
                encoding="utf-8")
            workflow.write_text(workflow.read_text(encoding="utf-8").replace(
                source_pin, controller_sha), encoding="utf-8")
            git("add", ".github/workflows/prepare-release-candidate.yml",
                ".github/workflows/promote-release-candidate.yml")
            git("commit", "-m", "pin release workflows and allow exact build resume")
            git("push", "origin", "HEAD:main")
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
                "controller_sha": controller_sha,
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
        workflow_path = self.root / ".github/workflows/fortune-frenzy-migration-verification.yml"
        workflow_path.parent.mkdir(parents=True)
        workflow_path.write_text("name: trusted migration verifier\n", encoding="utf-8")
        old_pin = "b" * 40
        prepare_path = self.root / ".github/workflows/prepare-release-candidate.yml"
        promote_path = self.root / ".github/workflows/promote-release-candidate.yml"
        prepare_path.write_text(
            "name: Prepare\non:\n  workflow_dispatch:\n    inputs:\n      source_sha:\n"
            "        description: Exact main commit to prepare\n        required: true\n        type: string\n"
            "jobs:\n  prepare:\n    uses: scafeomar-del/clasflo-release-controller/.github/workflows/prepare.yml@" + old_pin + "\n"
            "    with:\n      controller_sha: " + old_pin + "\n      promotion_controller_sha: " + old_pin + "\n",
            encoding="utf-8")
        promote_path.write_text(
            "name: Promote\njobs:\n  promote:\n    uses: scafeomar-del/clasflo-release-controller/.github/workflows/promote.yml@" + old_pin + "\n"
            "    with:\n      controller_sha: " + old_pin + "\n      preparation_controller_shas_json: '[\"" + old_pin + "\"]'\n",
            encoding="utf-8")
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
                check_em…18376 tokens truncated…ource,
                candidate_manifest_commit_sha=manifest_commit,
                executing_controller_sha=current)
            with self.assertRaisesRegex(ValueError, "production release workflow"):
                validate_production_candidate_workflow_pins(
                    manifest, prepare, release.replace(current, "e" * 40),
                    candidate_source_sha=source, candidate_manifest_commit_sha=manifest_commit,
                    executing_controller_sha=current)
            with self.assertRaisesRegex(ValueError, "production release workflow"):
                validate_production_candidate_workflow_pins(
                    manifest, prepare, release, candidate_source_sha="f" * 40,
                    candidate_manifest_commit_sha=manifest_commit,
                    executing_controller_sha=current)

    def test_freshness_allows_only_exact_production_build_resume_configuration(self):
        path = ".github/workflows/prepare-production-release-candidate.yml"
        approved_sha = "a" * 40
        old_sha = "b" * 40
        prepare_path = self.root / path
        prepare_path.write_text(
            "name: Prepare production candidate\non:\n  workflow_dispatch:\n    inputs:\n"
            "      source_sha:\n        description: Exact current main SHA\n        required: true\n        type: string\n"
            "jobs:\n  prepare:\n    with:\n      source_sha: ${{ inputs.source_sha }}\n"
            f"      controller_sha: {old_sha}\n      promotion_controller_sha: {old_sha}\n"
            f"    uses: scafeomar-del/clasflo-release-controller/.github/workflows/prepare.yml@{old_sha}\n",
            encoding="utf-8")
        self.git("add", path)
        self.git("commit", "-m", "production preparation caller baseline")
        source = self.git("rev-parse", "HEAD").stdout.decode().strip()

        original = prepare_path.read_text(encoding="utf-8")
        current = original.replace(old_sha, approved_sha).replace(
            "        type: string\n",
            "        type: string\n"
            "      reuse_build_id:\n"
            "        description: Reuse a previously successful verified Cloud Build\n"
            "        required: false\n"
            "        type: string\n").replace(
                "      source_sha: ${{ inputs.source_sha }}\n",
                "      source_sha: ${{ inputs.source_sha }}\n"
                "      reuse_build_id: ${{ inputs.reuse_build_id }}\n")
        prepare_path.write_text(current, encoding="utf-8")
        self.git("add", path)
        self.git("commit", "-m", "pin production controller and add exact build resume input")
        approved = self.git("rev-parse", "HEAD").stdout.decode().strip()
        verify_freshness(source, approved, self.root, approved_controller_sha=approved_sha)

        prepare_path.write_text(current.replace(
            "description: Exact current main SHA", "description: changed unrelated workflow text"),
            encoding="utf-8")
        self.git("add", path)
        self.git("commit", "-m", "change unrelated production workflow content")
        with self.assertRaisesRegex(ValueError, "workflow changes exceed"):
            verify_freshness(source, self.git("rev-parse", "HEAD").stdout.decode().strip(),
                             self.root, approved_controller_sha=approved_sha)

        self.git("reset", "--hard", approved)
        prepare_path.write_text(current.replace(
            "${{ inputs.reuse_build_id }}", "${{ inputs.source_sha }}"), encoding="utf-8")
        self.git("add", path)
        self.git("commit", "-m", "forward an incorrect production resume value")
        with self.assertRaisesRegex(ValueError, "resume configuration"):
            verify_freshness(source, self.git("rev-parse", "HEAD").stdout.decode().strip(),
                             self.root, approved_controller_sha=approved_sha)

        with self.assertRaisesRegex(ValueError, "controller pin does not match approved SHA"):
            verify_freshness(source, approved, self.root, approved_controller_sha="c" * 40)

    def test_freshness_allows_only_exact_production_promotion_controller_pin_update(self):
        prep_path = ".github/workflows/prepare-production-release-candidate.yml"
        release_path = ".github/workflows/clasflo-cloud-run-release.yml"
        approved_sha = "a" * 40
        old_sha = "b" * 40
        approved_promotion_sha = "f" * 40
        prep_file = self.root / prep_path
        prep_file.write_text(
            "name: Prepare production candidate\non:\n  workflow_dispatch:\n    inputs:\n"
            "      source_sha:\n        description: Exact current main SHA\n        required: true\n        type: string\n"
            "jobs:\n  prepare:\n    with:\n      source_sha: ${{ inputs.source_sha }}\n"
            f"      controller_sha: {old_sha}\n      promotion_controller_sha: {old_sha}\n"
            f"    uses: scafeomar-del/clasflo-release-controller/.github/workflows/prepare.yml@{old_sha}\n",
            encoding="utf-8")
        release_file = self.root / release_path
        release_file.write_text(
            "name: Production release\njobs:\n  deploy:\n    steps:\n"
            "      - name: Check out pinned production release controller\n"
            "        uses: actions/checkout@" + "c" * 40 + "\n"
            "        with:\n          repository: scafeomar-del/clasflo-release-controller\n"
            f"          ref: {old_sha}\n"
            f"          PREPARATION_CONTROLLER_SHAS_JSON: '[\"{old_sha}\"]'\n"
            f"          CONTROLLER_SHA: {old_sha}\n",
            encoding="utf-8")
        self.git("add", prep_path, release_path)
        self.git("commit", "-m", "production caller baseline")
        source = self.git("rev-parse", "HEAD").stdout.decode().strip()

        prep_file.write_text(
            prep_file.read_text(encoding="utf-8").replace(old_sha, approved_sha).replace(
                f"promotion_controller_sha: {approved_sha}",
                f"promotion_controller_sha: {approved_promotion_sha}").replace(
                "        type: string\n",
                "        type: string\n"
                "      reuse_build_id:\n"
                "        description: Reuse a previously successful verified Cloud Build\n"
                "        required: false\n        type: string\n").replace(
                    "      source_sha: ${{ inputs.source_sha }}\n",
                    "      source_sha: ${{ inputs.source_sha }}\n"
                    "      reuse_build_id: ${{ inputs.reuse_build_id }}\n"),
            encoding="utf-8")
        release_file.write_text(
            release_file.read_text(encoding="utf-8").replace(old_sha, approved_promotion_sha).replace(
                f"'[\"{approved_promotion_sha}\"]'",
                f"'[\"{approved_sha}\"]'"),
            encoding="utf-8")
        self.git("add", prep_path, release_path)
        self.git("commit", "-m", "pin production preparation and promotion controller")
        approved = self.git("rev-parse", "HEAD").stdout.decode().strip()
        verify_freshness(source, approved, self.root,
                         approved_controller_sha=approved_promotion_sha,
                         approved_preparation_controller_sha=approved_sha)

        release_file.write_text(
            release_file.read_text(encoding="utf-8").replace(
                "name: Production release", "name: Production release with unrelated change"),
            encoding="utf-8")
        self.git("add", release_path)
        self.git("commit", "-m", "change unrelated production release workflow content")
        with self.assertRaisesRegex(ValueError, "workflow changes exceed"):
            verify_freshness(source, self.git("rev-parse", "HEAD").stdout.decode().strip(),
                             self.root, approved_controller_sha=approved_promotion_sha,
                             approved_preparation_controller_sha=approved_sha)

        self.git("reset", "--hard", approved)
        release_file.write_text(
            release_file.read_text(encoding="utf-8").replace(
                f"CONTROLLER_SHA: {approved_promotion_sha}",
                "CONTROLLER_SHA: " + "d" * 40),
            encoding="utf-8")
        self.git("add", release_path)
        self.git("commit", "-m", "pin an unapproved production controller")
        with self.assertRaisesRegex(ValueError, "controller pin does not match approved SHA"):
            verify_freshness(source, self.git("rev-parse", "HEAD").stdout.decode().strip(),
                             self.root, approved_controller_sha=approved_promotion_sha,
                             approved_preparation_controller_sha=approved_sha)

    def test_production_recovery_freshness_allows_only_candidate_and_reviewed_pin_delta(self):
        old = "b" * 40
        new = "c" * 40
        prep = "d" * 40
        prep_path = ".github/workflows/prepare-production-release-candidate.yml"
        caller_path = ".github/workflows/promote-production-release.yml"
        runtime_path = "scripts/cloud_run_release.py"
        prep_file = self.root / prep_path
        caller_file = self.root / caller_path
        runtime_file = self.root / runtime_path
        prep_file.write_text(
            f"    uses: scafeomar-del/clasflo-release-controller/.github/workflows/prepare.yml@{prep}\n"
            f"  controller_sha: {prep}\n  promotion_controller_sha: {old}\n",
            encoding="utf-8")
        caller_file.write_text(
            "on:\n  push:\n    branches: [main]\n    paths:\n"
            "      - '.release/production-candidates/*.json'\n"
            "concurrency:\n  group: clasflo-production-single-approval\n"
            f"    uses: scafeomar-del/clasflo-release-controller/.github/workflows/promote-production.yml@{old}\n"
            f"    controller_sha: {old}\n"
            f"      preparation_controller_shas_json: '[\"{prep}\"]'\n",
            encoding="utf-8")
        runtime_file.parent.mkdir(parents=True, exist_ok=True)
        runtime_file.write_text("release runtime\n", encoding="utf-8")
        self.git("add", prep_path, caller_path, runtime_path)
        self.git("commit", "-m", "original production release pins")
        source_base = self.git("rev-parse", "HEAD").stdout.decode().strip()
        source = source_base
        support_files = {
            ".github/workflows/production-release-concurrency-acceptance.yml": "read-only acceptance\n",
            "scripts/cloud_run_release_test.py": "release guard regression tests\n",
            "scripts/release_workflow_compatibility_test.py": "workflow contract tests\n",
            "scripts/validate-github-actions-workflows.rb": "workflow yaml validator\n",
        }
        for path, content in support_files.items():
            target = self.root / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")
        candidate_dir = self.root / ".release/production-candidates"
        candidate_dir.mkdir(parents=True)
        (candidate_dir / f"{source}.json").write_text("{}\n", encoding="utf-8")
        prep_file.write_text(
            prep_file.read_text(encoding="utf-8").replace(f"prepare.yml@{prep}", f"prepare.yml@{new}")
            .replace(f"controller_sha: {prep}", f"controller_sha: {new}")
            .replace(f"promotion_controller_sha: {old}", f"promotion_controller_sha: {new}"),
            encoding="utf-8")
        caller_file.write_text(
            caller_file.read_text(encoding="utf-8").replace(old, new)
            .replace("      - '.release/production-candidates/*.json'\n",
                     "      - '.release/production-candidates/*.json'\n"
                     "      - '.release/production-recoveries/*.json'\n")
            .replace("clasflo-production-single-approval\n",
                     "clasflo-production-single-approval-caller\n")
            .replace(f"preparation_controller_shas_json: '[\"{prep}\"]'",
                     f"preparation_controller_shas_json: '[\"{prep}\",\"{new}\"]'"),
            encoding="utf-8")
        self.git("add", ".")
        self.git("commit", "-m", "approved controller pins and production recovery trigger")
        recovery_base = self.git("rev-parse", "HEAD").stdout.decode().strip()
        verify_production_recovery_freshness(
            source, source_base, recovery_base, self.root,
            original_controller_sha=old, current_controller_sha=new,
            original_preparation_controller_sha=prep)

        self.git("reset", "--hard", recovery_base)
        prep_file.write_text(
            prep_file.read_text(encoding="utf-8").replace(
                f"prepare.yml@{new}", f"prepare.yml@{'e' * 40}"),
            encoding="utf-8")
        self.git("add", prep_path)
        self.git("commit", "-m", "mismatched preparation controller pin")
        with self.assertRaisesRegex(ValueError, "preparation pin differs"):
            verify_production_recovery_freshness(
                source, source_base, self.git("rev-parse", "HEAD").stdout.decode().strip(),
                self.root, original_controller_sha=old, current_controller_sha=new,
                original_preparation_controller_sha=prep)

        self.git("reset", "--hard", recovery_base)
        caller_file.write_text(
            caller_file.read_text(encoding="utf-8").replace(
                f'preparation_controller_shas_json: \'["{prep}","{new}"]\'',
                f'preparation_controller_shas_json: \'["{prep}","{new}","{"f" * 40}"]\''),
            encoding="utf-8")
        self.git("add", caller_path)
        self.git("commit", "-m", "unreviewed preparation controller allowlist entry")
        with self.assertRaisesRegex(ValueError, "allowlist changed unexpectedly"):
            verify_production_recovery_freshness(
                source, source_base, self.git("rev-parse", "HEAD").stdout.decode().strip(),
                self.root, original_controller_sha=old, current_controller_sha=new,
                original_preparation_controller_sha=prep)

        self.git("reset", "--hard", recovery_base)
        caller_file.write_text(caller_file.read_text(encoding="utf-8") + "# unrelated workflow change\n",
                               encoding="utf-8")
        self.git("add", caller_path)
        self.git("commit", "-m", "unrelated production workflow change")
        with self.assertRaisesRegex(ValueError, "changed beyond reviewed"):
            verify_production_recovery_freshness(
                source, source_base, self.git("rev-parse", "HEAD").stdout.decode().strip(),
                self.root, original_controller_sha=old, current_controller_sha=new,
                original_preparation_controller_sha=prep)

        self.git("reset", "--hard", recovery_base)
        runtime_file.write_text("release runtime modified after candidate approval\n", encoding="utf-8")
        self.git("add", runtime_path)
        self.git("commit", "-m", "unrelated production runtime change")
        with self.assertRaisesRegex(ValueError, "unrelated main changes"):
            verify_production_recovery_freshness(
                source, source_base, self.git("rev-parse", "HEAD").stdout.decode().strip(),
                self.root, original_controller_sha=old, current_controller_sha=new,
                original_preparation_controller_sha=prep)

    def test_recovery_manifest_binds_exact_original_candidate_and_pr(self):
        candidate_sha = "a" * 40
        manifest_commit = "b" * 40
        manifest_digest = "c" * 64
        merged_at = "2026-12-11T06:00:00Z"
        manifest = {
            "source_sha": candidate_sha, "build_id": BUILD_ID, "image_digest": DIGEST,
            "schema_baseline_sha": "d" * 40, "controller_sha": "e" * 40,
            "promotion_controller_sha": "f" * 40,
        }
        candidate_pr = {"number": 602, "merged_at": merged_at}
        recovery = {
            "format": "clasflo-release-recovery/v1",
            "candidate_manifest_commit": manifest_commit,
            "candidate_manifest_path": f".release/candidates/{candidate_sha}.json",
            "candidate_manifest_sha256": manifest_digest,
            "candidate_pr_number": 602, "candidate_pr_merged_at": merged_at,
            "source_sha": candidate_sha, "build_id": BUILD_ID, "image_digest": DIGEST,
            "schema_baseline_sha": manifest["schema_baseline_sha"],
            "controller_sha": manifest["controller_sha"],
            "promotion_controller_sha": manifest["promotion_controller_sha"],
        }
        validate_recovery_manifest(recovery, manifest, candidate_commit=manifest_commit,
                                   candidate_manifest_sha256=manifest_digest, candidate_pr=candidate_pr)
        for key, value in (("candidate_manifest_sha256", "0" * 64), ("image_digest", "sha256:" + "0" * 64),
                           ("candidate_manifest_commit", "9" * 40), ("candidate_pr_number", 603)):
            invalid = dict(recovery, **{key: value})
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "does not match"):
                validate_recovery_manifest(invalid, manifest, candidate_commit=manifest_commit,
                                           candidate_manifest_sha256=manifest_digest, candidate_pr=candidate_pr)
        with self.assertRaisesRegex(ValueError, "missing or unexpected"):
            validate_recovery_manifest(dict(recovery, unexpected=True), manifest,
                                       candidate_commit=manifest_commit,
                                       candidate_manifest_sha256=manifest_digest, candidate_pr=candidate_pr)

    def test_recovery_pr_must_change_only_source_bound_metadata(self):
        source_sha = "a" * 40
        expected = f".release/recoveries/{source_sha}.json"
        self.assertEqual(validate_recovery_pr_paths([expected], source_sha), expected)
        with self.assertRaisesRegex(ValueError, "only the exact"):
            validate_recovery_pr_paths([expected, "README.md"], source_sha)
        with self.assertRaisesRegex(ValueError, "only the exact"):
            validate_recovery_pr_paths([f".release/recoveries/{'b' * 40}.json"], source_sha)

    def test_production_recovery_binds_exact_pr639_manifest_and_digest(self):
        source = "a" * 40
        candidate_commit = "b" * 40
        manifest_hash = "c" * 64
        merged_at = "2026-12-13T12:51:01Z"
        manifest = {
            "source_sha": source, "build_id": "build-639", "image_digest": DIGEST,
            "schema_baseline_sha": "d" * 40, "controller_sha": "e" * 40,
            "promotion_controller_sha": "f" * 40,
        }
        candidate_pr = {"number": 639, "merged_at": merged_at}
        recovery = {
            "format": "clasflo-production-recovery/v1",
            "candidate_manifest_commit": candidate_commit,
            "candidate_manifest_path": f".release/production-candidates/{source}.json",
            "candidate_manifest_sha256": manifest_hash,
            "candidate_pr_number": 639, "candidate_pr_merged_at": merged_at,
            "source_sha": source, "build_id": "build-639", "image_digest": DIGEST,
            "schema_baseline_sha": "d" * 40, "controller_sha": "e" * 40,
            "promotion_controller_sha": "f" * 40,
        }
        expected_path = f".release/production-recoveries/{source}.json"
        self.assertEqual(validate_production_recovery_pr_paths([expected_path], source), expected_path)
        validate_production_recovery_manifest(
            recovery, manifest, candidate_commit=candidate_commit,
            candidate_manifest_sha256=manifest_hash, candidate_pr=candidate_pr)
        for key, value in (("image_digest", "sha256:" + "0" * 64),
                           ("candidate_manifest_commit", "9" * 40),
                           ("candidate_pr_number", 638),
                           ("candidate_manifest_sha256", "0" * 64)):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "differs from"):
                validate_production_recovery_manifest(
                    {**recovery, key: value}, manifest,
                    candidate_commit=candidate_commit,
                    candidate_manifest_sha256=manifest_hash, candidate_pr=candidate_pr)
        with self.assertRaisesRegex(ValueError, "only the exact"):
            validate_production_recovery_pr_paths([expected_path, "README.md"], source)

    def test_recovery_freshness_allows_only_metadata_and_exact_reviewed_caller_delta(self):
        original_controller = "b" * 40
        current_controller = "a" * 40
        original = ("name: Promote\non:\n  push:\n    branches: [main]\n    paths:\n"
                    "      - '.release/candidates/*.json'\npermissions:\n  contents: read\njobs:\n  promote:\n"
                    "    permissions:\n      contents: read\n      pull-requests: read\n      id-token: write\n"
                    f"    uses: scafeomar-del/clasflo-release-controller/.github/workflows/promote.yml@{original_controller}\n"
                    f"    with:\n      controller_sha: {original_controller}\n")
        path = ".github/workflows/promote-release-candidate.yml"
        (self.root / path).write_text(original, encoding="utf-8")
        self.git("add", path)
        self.git("commit", "-m", "candidate with reviewed original caller")
        source_sha = self.git("rev-parse", "HEAD").stdout.decode().strip()
        original_base = source_sha
        current = original.replace(original_controller, current_controller)
        current = current.replace("      - '.release/candidates/*.json'\n",
                                  "      - '.release/candidates/*.json'\n      - '.release/recoveries/*.json'\n")
        current = current.replace("    permissions:\n", "    permissions:\n      actions: read\n")
        current += "      candidate_promotion_controller_shas_json: '[\"" + original_controller + "\"]'\n"
        prepare_path = ".github/workflows/prepare-release-candidate.yml"
        prepare_current = (self.root / prepare_path).read_text(encoding="utf-8").replace(
            f"promotion_controller_sha: {original_controller}",
            f"promotion_controller_sha: {current_controller}")
        (self.root / prepare_path).write_text(prepare_current, encoding="utf-8")
        (self.root / ".release/candidates").mkdir(parents=True, exist_ok=True)
        (self.root / f".release/candidates/{source_sha}.json").write_text("{}\n")
        (self.root / path).write_text(current, encoding="utf-8")
        self.git("add", ".")
        self.git("commit", "-m", "recovery workflow and metadata")
        recovery_base = self.git("rev-parse", "HEAD").stdout.decode().strip()
        changed = verify_recovery_freshness(source_sha, original_base, recovery_base, self.root,
                                            original_controller_sha=original_controller,
                                            current_controller_sha=current_controller)
        self.assertIn(path, changed)
        (self.root / "README.md").write_text("unrelated application change\n", encoding="utf-8")
        self.git("add", "README.md")
        self.git("commit", "-m", "unrelated application change")
        with self.assertRaisesRegex(ValueError, "non-release source"):
            verify_recovery_freshness(source_sha, original_base,
                                      self.git("rev-parse", "HEAD").stdout.decode().strip(), self.root,
                                      original_controller_sha=original_controller,
                                      current_controller_sha=current_controller)

    def test_pinned_promoter_retains_main_push_and_exact_oidc_identity_guards(self):
        workflow = (Path(__file__).resolve().parent.parent / ".github/workflows/promote.yml").read_text(encoding="utf-8")
        for required in (
            "github.repository_id == inputs.allowed_repository_id",
            "github.repository_owner_id == inputs.allowed_owner_id",
            "github.actor_id == inputs.allowed_actor_id",
            "github.ref == 'refs/heads/main'", "github.event_name == 'push'",
            "job_workflow_sha", "job_workflow_ref", "actions: read", "id-token: write",
        ):
            self.assertIn(required, workflow)

    def test_cloud_run_health_token_is_federated_for_the_described_audience(self):
        workflow = (Path(__file__).resolve().parent.parent / ".github/workflows/promote.yml").read_text(encoding="utf-8")
        self.assertIn("id_token_audience: ${{ steps.candidate-service.outputs.url }}", workflow)
        self.assertIn("token_format: id_token", workflow)
        self.assertIn("id_token_include_email: true", workflow)
        self.assertIn("CANDIDATE_HEALTH_ID_TOKEN: ${{ steps.probe-token.outputs.id_token }}", workflow)
        self.assertIn("CANDIDATE_HEALTH_TOKEN_AUDIENCE: ${{ steps.candidate-service.outputs.url }}", workflow)
        self.assertNotIn("gcloud auth print-identity-token", workflow)

    def test_promotion_verification_step_receives_expected_owner_id(self):
        workflow = (Path(__file__).resolve().parent.parent / ".github/workflows/promote.yml").read_text(encoding="utf-8")
        step_name = "      - name: Verify approval and promote the exact digest\n"
        self.assertEqual(workflow.count(step_name), 1)
        step = workflow.split(step_name, 1)[1].split("\n      - name:", 1)[0]
        self.assertIn("EXPECTED_OWNER_ID: ${{ inputs.allowed_owner_id }}", step)

    def test_current_promotion_caller_contract_rejects_permission_and_dispatch_drift(self):
        current = "a" * 40
        candidate = "b" * 40
        workflow = ("name: Promote\non:\n  push:\n    branches: [main]\n    paths:\n"
                    "      - '.release/candidates/*.json'\n      - '.release/recoveries/*.json'\n"
                    "permissions:\n  contents: read\njobs:\n  promote:\n"
                    "    permissions:\n      actions: read\n      contents: read\n"
                    "      pull-requests: read\n      id-token: write\n"
                    f"    uses: scafeomar-del/clasflo-release-controller/.github/workflows/promote.yml@{current}\n"
                    "    with:\n"
                    f"      controller_sha: {current}\n      preparation_controller_shas_json: '[\"{candidate}\"]'\n"
                    f"      candidate_promotion_controller_shas_json: '[\"{candidate}\"]'\n"
                    "      allowed_repository_id: '100'\n      allowed_owner_id: '101'\n"
                    "      allowed_actor_id: '102'\n      cloud_project: configured\n"
                    "      cloud_project_number: '123'\n      cloud_region: configured\n"
                    "      workload_identity_provider: configured\n      promote_service_account: configured\n"
                    "      runtime_service_account: configured\n      trial_service: configured\n"
                    "      schema_baseline_sha: configured\n      artifact_repository: configured\n"
                    "      emergency_stop: false\n")
        self.assertTrue(validate_current_promotion_workflow(
            workflow, controller_sha=current, preparation_shas=[candidate], candidate_promotion_shas=[candidate],
            repository_id="100", owner_id="101", actor_id="102"))
        with self.assertRaisesRegex(ValueError, "permissions"):
            validate_current_promotion_workflow(
                workflow.replace("      actions: read\n", ""), controller_sha=current, preparation_shas=[candidate],
                candidate_promotion_shas=[candidate], repository_id="100", owner_id="101", actor_id="102")
        with self.assertRaisesRegex(ValueError, "dispatch"):
            validate_current_promotion_workflow(
                workflow.replace("on:\n", "on:\n  workflow_dispatch:\n"), controller_sha=current, preparation_shas=[candidate],
                candidate_promotion_shas=[candidate], repository_id="100", owner_id="101", actor_id="102")



if __name__ == "__main__":
    unittest.main()
