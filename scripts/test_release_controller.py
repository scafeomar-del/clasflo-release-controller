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
    verify_schema_evidence,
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
from prepare_release import (cloud_build_options, discover_candidate_schema_evidence,
                             ensure_archive_read_access)
import promote_release
from create_candidate_pr import run as candidate_run


class PrepareWorkflowPermissionTests(unittest.TestCase):
    def test_prepare_workflow_passes_promotion_identity_to_archive_acl_step(self):
        workflow = (Path(__file__).resolve().parent.parent /
                    ".github/workflows/prepare.yml").read_text(encoding="utf-8")
        self.assertIn("promotion_service_account: { type: string, required: false, default: '' }", workflow)
        self.assertIn("PROMOTION_SERVICE_ACCOUNT: ${{ inputs.promotion_service_account }}", workflow)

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


class SourceArchiveAclTests(unittest.TestCase):
    SOURCE_URI = "gs://clasflo-source/release-candidates/" + "a" * 40 + "/candidate.tar.gz"
    PROMOTER = "clasflo-github-release@clasflo-production-20261128.iam.gserviceaccount.com"
    EXISTING_ACL = [
        {"entity": "project-owners-123", "role": "OWNER"},
        {"entity": "user-clasflo-candidate-prep@clasflo-production-20261128.iam.gserviceaccount.com",
         "role": "OWNER"},
    ]

    def _runner(self, metadata_sequence):
        calls = []
        sequence = iter(metadata_sequence)

        def fake_run(args, **kwargs):
            calls.append((args, kwargs))
            if args[:4] == ["gcloud", "storage", "objects", "describe"]:
                return json.dumps(next(sequence))
            return ""

        return fake_run, calls

    def test_grants_only_exact_object_reader_and_verifies_generation_and_acl(self):
        original = {"generation": "1797163741202242", "metageneration": "1",
                    "acl": self.EXISTING_ACL}
        after = {"generation": "1797163741202242", "metageneration": "2",
                 "acl": self.EXISTING_ACL + [
                     {"entity": "user-" + self.PROMOTER, "role": "READER"}]}
        fake_run, calls = self._runner([original, after])

        result = ensure_archive_read_access(self.SOURCE_URI, self.PROMOTER, run=fake_run)

        self.assertEqual(result, {"generation": "1797163741202242", "access": "granted-and-verified"})
        self.assertEqual(len(calls), 3)
        update_args = calls[1][0]
        self.assertEqual(update_args[:5], [
            "gcloud", "storage", "objects", "update", self.SOURCE_URI,
        ])
        self.assertIn("--add-acl-grant=entity=user-" + self.PROMOTER + ",role=READER", update_args)
        self.assertIn("--if-generation-match=1797163741202242", update_args)
        self.assertIn("--if-metageneration-match=1", update_args)
        self.assertEqual(update_args[-1], "--quiet")
        self.assertNotIn("gs://clasflo-source/**", update_args)
        self.assertNotIn("gcloud storage buckets", " ".join(update_args))

    def test_existing_exact_reader_grant_is_idempotent(self):
        metadata = {"generation": "9", "metageneration": "2",
                    "acl": self.EXISTING_ACL + [
                        {"entity": "user-" + self.PROMOTER, "role": "READER"}]}
        fake_run, calls = self._runner([metadata])

        result = ensure_archive_read_access(self.SOURCE_URI, self.PROMOTER, run=fake_run)

        self.assertEqual(result, {"generation": "9", "access": "already-present"})
        self.assertEqual(len(calls), 1)

    def test_rejects_wildcards_invalid_identity_and_broader_existing_grant(self):
        with self.assertRaisesRegex(ValueError, "exact Cloud Storage object"):
            ensure_archive_read_access("gs://bucket/**", self.PROMOTER, run=lambda *a, **k: "")
        with self.assertRaisesRegex(ValueError, "exact service account email"):
            ensure_archive_read_access(self.SOURCE_URI, "allUsers", run=lambda *a, **k: "")
        metadata = {"generation": "9", "metageneration": "2",
                    "acl": [{"entity": "user-" + self.PROMOTER, "role": "OWNER"}]}
        fake_run, calls = self._runner([metadata])
        with self.assertRaisesRegex(ValueError, "broader than the required"):
            ensure_archive_read_access(self.SOURCE_URI, self.PROMOTER, run=fake_run)
        self.assertEqual(len(calls), 1, "broader existing access must fail without mutation")

        public_acl = {"generation": "9", "metageneration": "2",
                      "acl": self.EXISTING_ACL + [
                          {"entity": "allUsers", "role": "READER"}]}
        fake_run, calls = self._runner([public_acl])
        with self.assertRaisesRegex(ValueError, "public ACL"):
            ensure_archive_read_access(self.SOURCE_URI, self.PROMOTER, run=fake_run)
        self.assertEqual(len(calls), 1, "public source archives must fail without mutation")

    def test_fails_if_generation_changes_or_reader_grant_is_not_visible(self):
        original = {"generation": "9", "metageneration": "2", "acl": self.EXISTING_ACL}
        changed = {"generation": "10", "metageneration": "3", "acl": self.EXISTING_ACL}
        fake_run, _ = self._runner([original, changed])
        with self.assertRaisesRegex(ValueError, "changed while"):
            ensure_archive_read_access(self.SOURCE_URI, self.PROMOTER, run=fake_run)

        missing_grant = {"generation": "9", "metageneration": "3", "acl": self.EXISTING_ACL}
        fake_run, _ = self._runner([original, missing_grant])
        with self.assertRaisesRegex(ValueError, "did not become active"):
            ensure_archive_read_access(self.SOURCE_URI, self.PROMOTER, run=fake_run)

    def test_does_not_drop_existing_acl_entries(self):
        original = {"generation": "9", "metageneration": "2", "acl": self.EXISTING_ACL}
        after = {"generation": "9", "metageneration": "3",
                 "acl": [{"entity": "user-" + self.PROMOTER, "role": "READER"}]}
        fake_run, _ = self._runner([original, after])
        with self.assertRaisesRegex(ValueError, "changed beyond the exact reader grant"):
            ensure_archive_read_access(self.SOURCE_URI, self.PROMOTER, run=fake_run)

    def test_rejects_unrelated_acl_added_during_update(self):
        original = {"generation": "9", "metageneration": "2", "acl": self.EXISTING_ACL}
        after = {"generation": "9", "metageneration": "3", "acl": self.EXISTING_ACL + [
            {"entity": "user-" + self.PROMOTER, "role": "READER"},
            {"entity": "allAuthenticatedUsers", "role": "READER"},
        ]}
        fake_run, _ = self._runner([original, after])
        with self.assertRaisesRegex(ValueError, "changed beyond the exact reader grant"):
            ensure_archive_read_access(self.SOURCE_URI, self.PROMOTER, run=fake_run)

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
            preparation_shas=[preparation_sha],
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
                    preparation_shas=[preparation_sha],
                    repository_id="1222379658", owner_id="279347726", actor_id="279347726")

    def test_github_only_recovery_accepts_manifest_pin_in_reviewed_allowlist(self):
        original_preparation_sha = "a" * 40
        current_preparation_sha = "c" * 40
        promotion_sha = "b" * 40
        manifest = {"controller_sha": original_preparation_sha,
                    "promotion_controller_sha": promotion_sha}
        prepare = (
            f"uses: scafeomar-del/clasflo-release-controller/.github/workflows/prepare.yml@{current_preparation_sha}\n"
            f"  controller_sha: {current_preparation_sha}\n  promotion_controller_sha: {promotion_sha}\n"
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
        allowed = [original_preparation_sha, current_preparation_sha]
        self.assertTrue(validate_github_only_production_workflow_pins(
            manifest, prepare, caller, promotion_sha=promotion_sha,
            preparation_shas=allowed, repository_id="1222379658",
            owner_id="279347726", actor_id="279347726"))
        for invalid_manifest, invalid_prepare, invalid_allowlist in (
                (manifest, prepare, [current_preparation_sha]),
                (manifest, prepare.replace(current_preparation_sha, original_preparation_sha), allowed),
                (manifest, prepare, [original_preparation_sha, current_preparation_sha,
                                     current_preparation_sha]),
                ({**manifest, "controller_sha": "d" * 40}, prepare, allowed)):
            with self.subTest(invalid_allowlist=invalid_allowlist), self.assertRaises(ValueError):
                validate_github_only_production_workflow_pins(
                    invalid_manifest, invalid_prepare, caller, promotion_sha=promotion_sha,
                    preparation_shas=invalid_allowlist, repository_id="1222379658",
                    owner_id="279347726", actor_id="279347726")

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
                check_emergency_stop(value)

    def test_rollback_restores_prior_traffic_or_leaves_new_service_dark(self):
        calls = []
        restore_traffic(lambda args, **kwargs: calls.append((args, kwargs)),
                        [{"revisionName": "stable-001", "percent": 100}],
                        "trial", "isolated", "us-east1")
        self.assertIn("--to-revisions=stable-001=100", calls[-1][0])
        restore_traffic(lambda args, **kwargs: calls.append((args, kwargs)), [],
                        "trial", "isolated", "us-east1")
        self.assertEqual(len(calls), 1)  # A no-traffic new service is already safely dark.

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

    def test_resumable_candidate_requires_unique_exact_tag_and_zero_traffic(self):
        image = IMAGE_URI + "@" + DIGEST
        revision = {
            "metadata": {"name": "clasflo-release-prototype-00002-qix"},
            "spec": {"containers": [{"image": image}]},
            "status": {"conditions": [{"type": "Ready", "status": "True"}]},
        }
        service = {"status": {"traffic": [{
            "tag": "approved-candidate", "revisionName": "clasflo-release-prototype-00002-qix",
            "url": "https://tag.example", "percent": 0,
        }]}}
        self.assertEqual(find_resumable_candidate_url([revision], service, image), "https://tag.example")
        self.assertIsNone(find_resumable_candidate_url([], service, image))
        for revisions, status, message in (
            ([revision], {"traffic": []}, "uniquely tagged"),
            ([revision], {"traffic": [{**service["status"]["traffic"][0], "revisionName": "other"}]}, "uniquely tagged"),
            ([revision], {"traffic": [{**service["status"]["traffic"][0], "percent": 100}]}, "uniquely tagged"),
            ([revision, dict(revision, metadata={"name": "duplicate"})], service["status"], "multiple Cloud Run revisions"),
        ):
            bad_service = {"status": status}
            with self.subTest(message=message), self.assertRaisesRegex(ValueError, message):
                find_resumable_candidate_url(revisions, bad_service, image)
        bad_url = {"status": {"traffic": [{**service["status"]["traffic"][0], "url": "http://unsafe.example"}]}}
        with self.assertRaisesRegex(ValueError, "uniquely tagged"):
            find_resumable_candidate_url([revision], bad_url, image)

    def test_health_probe_token_requires_the_exact_cloud_run_audience(self):
        audience = "https://clasflo-release-prototype.example"
        self.assertEqual(validate_health_probe_token("jwt", audience, audience), "jwt")
        for token, token_audience, service_url in (
            ("", audience, audience),
            ("jwt", "https://other.example", audience),
            ("jwt", audience, "http://unsafe.example"),
        ):
            with self.subTest(token_audience=token_audience, service_url=service_url), \
                    self.assertRaisesRegex(ValueError, "candidate health token"):
                validate_health_probe_token(token, token_audience, service_url)

    def test_no_migration_diff_passes_without_historical_reconciliation(self):
        result = schema_check(self.baseline, self.candidate, self.root)
        self.assertTrue(result["compatible"])
        self.assertEqual(result["migration_changes"], [])
        self.assertEqual(result["verified_migrations"], [])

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
                "event": "workflow_dispatch", "workflow_id": 88,
                "workflow_path": ".github/workflows/fortune-frenzy-migration-verification.yml",
                "repository_id": 100, "actor_id": 200,
                "artifact_id": 99, "artifact_name": "fortune-frenzy-migration-verification-77",
                "artifact_digest": artifact_digest,
            },
        }
        run = {
            "id": 77, "head_sha": verification_sha, "status": "completed",
            "conclusion": "success", "run_attempt": 1, "event": "workflow_dispatch",
            "workflow_id": 88,
            "path": ".github/workflows/fortune-frenzy-migration-verification.yml", "head_branch": "main",
            "repository": {"id": 100}, "actor": {"id": 200},
        }
        artifacts = {"artifacts": [{
            "id": 99, "expired": False, "digest": artifact_digest,
            "name": "fortune-frenzy-migration-verification-77",
        }]}
        with patch("release_controller._github_get_json",
                   side_effect=[run, artifacts]), \
             patch("release_controller.urllib.request.build_opener") as build_opener:
            build_opener.return_value.open.return_value.__enter__.return_value.read.return_value = artifact_bytes
            result = schema_check(self.baseline, candidate, self.root, evidence,
                                  "read-token", "owner/repo")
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
                                          expected_repository_id=100, expected_actor_id=200),
                result,
            )

    def test_schema_reader_attestation_receives_pinned_controller_commit(self):
        from schema_reader_recovery import EXPECTED_PATH, EXPECTED_SHA256, EXPECTED_SOURCE

        evidence = {
            "independent_verification": True,
            "candidate_sha": EXPECTED_SOURCE,
            "verification": {"head_sha": EXPECTED_SOURCE},
            "verified_migrations": [{
                "path": EXPECTED_PATH,
                "version": EXPECTED_PATH.split("/")[-1][:14],
                "name": EXPECTED_PATH.split("/")[-1][15:-4],
                "source_commit": EXPECTED_SOURCE,
                "sha256": EXPECTED_SHA256,
            }],
            "production_compatible_rehearsal": {"synthetic": True},
        }
        changes = [{"status": "A", "path": EXPECTED_PATH,
                    "sha256": EXPECTED_SHA256}]
        trusted_controller_sha = "e" * 40
        trusted_baseline = {
            "project_ref": "synthetic-project",
            "schema_fingerprint_sha256": "a" * 64,
            "migration_ledger_sha256": "b" * 64,
        }
        with patch("release_controller.verified_source_file_sha256", return_value="c" * 64), \
             patch("release_controller.git_blob_sha256", return_value="c" * 64), \
             patch("release_controller.candidate_file_sha256", return_value=EXPECTED_SHA256), \
             patch("release_controller._verify_migration_test_run"), \
             patch("production_evidence.validate_production_evidence") as validate_production:
            verify_schema_evidence(
                changes, EXPECTED_SOURCE, self.root, evidence,
                expected_repository_id=1, expected_actor_id=2,
                baseline_sha="d" * 40,
                trusted_production_baseline=trusted_baseline,
                trusted_controller_sha=trusted_controller_sha,
            )
        self.assertEqual(
            validate_production.call_args.kwargs["trusted_controller_sha"],
            trusted_controller_sha,
        )

    def test_promotion_simulation_revalidates_verified_migrations_without_cloud_mutation(self):
        path = self.root / MIGRATION
        path.parent.mkdir(parents=True)
        path.write_bytes(SQL)
        self.git("add", MIGRATION)
        self.git("commit", "-m", "add migration")
        candidate = self.git("rev-parse", "HEAD").stdout.decode().strip()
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
                "run_id": 77, "head_sha": candidate, "run_attempt": 1,
                "event": "workflow_dispatch", "workflow_id": 88,
                "workflow_path": ".github/workflows/fortune-frenzy-migration-verification.yml",
                "repository_id": 100, "actor_id": 200,
                "artifact_id": 99, "artifact_name": "fortune-frenzy-migration-verification-77",
                "artifact_digest": artifact_digest,
            },
        }
        run_payload = {
            "id": 77, "head_sha": candidate, "status": "completed",
            "conclusion": "success", "run_attempt": 1, "event": "workflow_dispatch",
            "workflow_id": 88, "path": ".github/workflows/fortune-frenzy-migration-verification.yml", "head_branch": "main",
            "repository": {"id": 100}, "actor": {"id": 200},
        }
        artifacts_payload = {"artifacts": [{
            "id": 99, "expired": False, "digest": artifact_digest,
            "name": "fortune-frenzy-migration-verification-77",
        }]}
        with patch("release_controller._github_get_json",
                   side_effect=[run_payload, artifacts_payload]), \
             patch("release_controller.urllib.request.build_opener") as schema_opener:
            schema_opener.return_value.open.return_value.__enter__.return_value.read.return_value = artifact_bytes
            schema = schema_check(self.baseline, candidate, self.root, evidence,
                                  "read-token", "owner/repo")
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
        promoter = ("name: Promote\non:\n  push:\n    branches: [main]\n    paths:\n"
                    "      - '.release/candidates/*.json'\n      - '.release/recoveries/*.json'\n"
                    "permissions:\n  contents: read\njobs:\n  promote:\n"
                    "    permissions:\n      actions: read\n      contents: read\n"
                    "      pull-requests: read\n      id-token: write\n"
                    f"    uses: scafeomar-del/clasflo-release-controller/.github/workflows/promote.yml@{promotion_sha}\n"
                    "    with:\n"
                    f"      controller_sha: {promotion_sha}\n"
                    "      candidate_promotion_controller_shas_json: '[\"" + promotion_sha + "\"]'\n"
                    "      allowed_repository_id: '100'\n      allowed_owner_id: '101'\n"
                    "      allowed_actor_id: '279347726'\n      cloud_project_number: '123'\n"
                    "      preparation_controller_shas_json: '[\"" + controller_sha + "\"]'\n"
                    "      cloud_project: configured\n      cloud_region: configured\n"
                    "      workload_identity_provider: configured\n      promote_service_account: configured\n"
                    "      runtime_service_account: configured\n      trial_service: configured\n"
                    "      schema_baseline_sha: configured\n      artifact_repository: configured\n"
                    "      emergency_stop: false\n")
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
                if args[2].endswith("prepare-release-candidate.yml"):
                    return (f"uses: scafeomar-del/clasflo-release-controller/.github/workflows/prepare.yml@{controller_sha}\n"
                            f"      controller_sha: {controller_sha}\n      promotion_controller_sha: {promotion_sha}\n")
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
                    "traffic": [{"tag": "approved-candidate", "revisionName": "candidate-002",
                                 "url": "https://candidate.example"}],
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
            "PREPARATION_CONTROLLER_SHAS_JSON": json.dumps([controller_sha]),
            "CANDIDATE_PROMOTION_CONTROLLER_SHAS_JSON": json.dumps([promotion_sha]),
            "SCHEMA_BASELINE_SHA": self.baseline, "CONTROLLER_DIR": ".",
            "EXPECTED_REPOSITORY_ID": "100", "EXPECTED_OWNER_ID": "101", "EXPECTED_ACTOR_ID": "200",
            "CLOUD_PROJECT": "isolated", "CLOUD_PROJECT_NUMBER": "123",
            "CLOUD_REGION": "us-east1", "ARTIFACT_REPOSITORY": "candidates",
            "TRIAL_SERVICE": "clasflo-release-prototype",
            "PROMOTE_SERVICE_ACCOUNT": "promoter@example.iam.gserviceaccount.com",
            "RUNTIME_SERVICE_ACCOUNT": "runtime@example.iam.gserviceaccount.com",
            "CANDIDATE_HEALTH_ID_TOKEN": "fake-identity-token",
            "CANDIDATE_HEALTH_TOKEN_AUDIENCE": "https://service.example",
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
             patch.object(promote_release, "slsa_verifier_compatible_payload", return_value={}) as verify_provenance, \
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
        traffic = next(args for args in calls if args[:4] == ["gcloud", "run", "services", "update-traffic"])
        self.assertIn("--to-revisions=candidate-002=100", traffic)
        self.assertNotIn("--to-latest=100", traffic)

    def test_schema_evidence_rejects_failed_or_substituted_run_and_artifact(self):
        path = self.root / MIGRATION
        path.parent.mkdir(parents=True)
        path.write_bytes(SQL)
        self.git("add", MIGRATION)
        self.git("commit", "-m", "add migration")
        candidate = self.git("rev-parse", "HEAD").stdout.decode().strip()
        with self.assertRaisesRegex(ValueError, "tied to its exact evidence source"):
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
                "run_id": 77, "head_sha": candidate, "run_attempt": 1,
                "event": "workflow_dispatch", "workflow_id": 88, "workflow_path": ".github/workflows/fortune-frenzy-migration-verification.yml",
                "repository_id": 100, "actor_id": 200, "artifact_id": 99,
                "artifact_name": "fortune-frenzy-migration-verification-77",
                "artifact_digest": "sha256:" + "f" * 64,
            },
        }
        failed_run = {
            "id": 77, "head_sha": candidate, "status": "completed",
            "conclusion": "failure", "run_attempt": 1, "event": "workflow_dispatch",
            "workflow_id": 88, "path": ".github/workflows/fortune-frenzy-migration-verification.yml", "head_branch": "main",
            "repository": {"id": 100}, "actor": {"id": 200},
        }
        with patch("release_controller._github_get_json", return_value=failed_run):
            with self.assertRaisesRegex(ValueError, "conclusion"):
                schema_check(self.baseline, candidate, self.root, evidence,
                             "read-token", "owner/repo")

    def test_schema_evidence_rejects_missing_expired_altered_incomplete_and_mismatched_records(self):
        path = self.root / MIGRATION
        path.parent.mkdir(parents=True)
        path.write_bytes(SQL)
        self.git("add", MIGRATION)
        self.git("commit", "-m", "add migration")
        candidate = self.git("rev-parse", "HEAD").stdout.decode().strip()
        sql_hash = hashlib.sha256(SQL).hexdigest()
        artifact_buffer = io.BytesIO()
        with zipfile.ZipFile(artifact_buffer, "w") as archive:
            archive.writestr("migration-verification.txt", f"Applied candidate SQL: {sql_hash}\n")
        artifact_bytes = artifact_buffer.getvalue()
        artifact_digest = "sha256:" + hashlib.sha256(artifact_bytes).hexdigest()
        evidence = {
            "independent_verification": True, "candidate_sha": candidate,
            "verified_migrations": [{
                "version": "20990101000000", "name": "trial", "path": MIGRATION,
                "source_commit": candidate, "sha256": sql_hash,
            }],
            "verification": {
                "run_id": 77, "head_sha": candidate, "run_attempt": 1,
                "event": "workflow_dispatch", "workflow_id": 88,
                "workflow_path": ".github/workflows/fortune-frenzy-migration-verification.yml",
                "repository_id": 100, "actor_id": 200,
                "artifact_id": 99, "artifact_name": "fortune-frenzy-migration-verification-77",
                "artifact_digest": artifact_digest,
            },
        }
        run = {
            "id": 77, "head_sha": candidate, "status": "completed",
            "conclusion": "success", "run_attempt": 1, "event": "workflow_dispatch",
            "workflow_id": 88, "path": ".github/workflows/fortune-frenzy-migration-verification.yml", "head_branch": "main",
            "repository": {"id": 100}, "actor": {"id": 200},
        }
        artifact = {"id": 99, "expired": False, "digest": artifact_digest,
                    "name": "fortune-frenzy-migration-verification-77"}

        with self.assertRaisesRegex(ValueError, "independently verified"):
            schema_check(self.baseline, candidate, self.root, None, "read-token", "owner/repo")

        with patch("release_controller._github_get_json",
                   side_effect=[run, {"artifacts": [{**artifact, "expired": True}]}]):
            with self.assertRaisesRegex(ValueError, "missing, expired, or substituted"):
                schema_check(self.baseline, candidate, self.root, evidence,
                             "read-token", "owner/repo")

        with patch("release_controller._github_get_json",
                   side_effect=[run, {"artifacts": [artifact]}]), \
             patch("release_controller.urllib.request.build_opener") as build_opener:
            build_opener.return_value.open.return_value.__enter__.return_value.read.return_value = artifact_bytes + b"altered"
            with self.assertRaisesRegex(ValueError, "digest does not match"):
                schema_check(self.baseline, candidate, self.root, evidence,
                             "read-token", "owner/repo")

        incomplete = {**evidence, "verified_migrations": []}
        with self.assertRaisesRegex(ValueError, "lacks independently verified mapping"):
            schema_check(self.baseline, candidate, self.root, incomplete,
                         "read-token", "owner/repo")

        mismatched_source = {**evidence, "candidate_sha": "e" * 40}
        with self.assertRaisesRegex(ValueError, "tied to its exact evidence source"):
            schema_check(self.baseline, candidate, self.root, mismatched_source,
                         "read-token", "owner/repo")

        altered_hash = {**evidence, "verified_migrations": [{
            **evidence["verified_migrations"][0], "sha256": "f" * 64,
        }]}
        with self.assertRaisesRegex(ValueError, "hash differs"):
            schema_check(self.baseline, candidate, self.root, altered_hash,
                         "read-token", "owner/repo")

        stale_run = {**evidence, "verification": {
            **evidence["verification"], "head_sha": "e" * 40,
        }}
        with self.assertRaisesRegex(ValueError, "verification run is not tied"):
            schema_check(self.baseline, candidate, self.root, stale_run,
                         "read-token", "owner/repo")

    def test_automatic_schema_evidence_ingestion_binds_exact_trusted_run_and_artifacts(self):
        path = self.root / MIGRATION
        path.parent.mkdir(parents=True)
        path.write_bytes(SQL)
        self.git("add", MIGRATION)
        self.git("commit", "-m", "PR verified migration source")
        evidence_source = self.git("rev-parse", "HEAD").stdout.decode().strip()
        # Model GitHub's squash merge: main contains the exact verified bytes,
        # but the resulting commit is not a descendant of the PR head.
        self.git("checkout", self.baseline, "-b", "squash-merged-main")
        (self.root / MIGRATION).parent.mkdir(parents=True, exist_ok=True)
        (self.root / MIGRATION).write_bytes(SQL)
        self.git("add", MIGRATION)
        self.git("commit", "-m", "squash merge verified migration")
        candidate = self.git("rev-parse", "HEAD").stdout.decode().strip()
        sql_hash = hashlib.sha256(SQL).hexdigest()

        def zip_bytes(name, content):
            buffer = io.BytesIO()
            with zipfile.ZipFile(buffer, "w") as archive:
                archive.writestr(name, content)
            return buffer.getvalue()

        migration_archive = zip_bytes("migration-verification.txt",
                                      f"Applied candidate SQL: {sql_hash}\n")
        migration_digest = "sha256:" + hashlib.sha256(migration_archive).hexdigest()
        evidence = {
            "independent_verification": True,
            "candidate_sha": evidence_source,
            "verified_migrations": [{
                "version": "20990101000000", "name": "trial", "path": MIGRATION,
                "source_commit": evidence_source, "sha256": sql_hash,
            }],
            "verification": {
                "run_id": 77, "head_sha": evidence_source, "run_attempt": 1,
                "event": "pull_request", "workflow_id": 88,
                "workflow_path": ".github/workflows/fortune-frenzy-migration-verification.yml",
                "repository_id": 100, "actor_id": 200, "artifact_id": 99,
                "artifact_name": "fortune-frenzy-migration-verification-77",
                "artifact_digest": migration_digest.removeprefix("sha256:"),
            },
        }
        manifest_archive = zip_bytes("fortune-frenzy-evidence.json", json.dumps(evidence))
        manifest_digest = "sha256:" + hashlib.sha256(manifest_archive).hexdigest()
        workflow = {"id": 88, "path": ".github/workflows/fortune-frenzy-migration-verification.yml",
                    "state": "active"}
        trusted_run = {
            "id": 77, "run_number": 4, "head_sha": evidence_source, "status": "completed",
            "conclusion": "success", "run_attempt": 1, "event": "pull_request",
            "workflow_id": 88,
            "path": ".github/workflows/fortune-frenzy-migration-verification.yml",
            "head_branch": "feature", "repository": {"id": 100}, "actor": {"id": 200},
            "pull_requests": [{
                "base": {"ref": "main", "repo": {"id": 100}},
                "head": {"sha": evidence_source, "repo": {"id": 100}},
            }],
        }
        manifest_artifact = {
            "id": 101, "name": "fortune-frenzy-schema-evidence-77",
            "expired": False, "digest": manifest_digest,
        }
        merged_pr = [{
            "merged_at": "2026-12-11T00:50:47Z",
            "head": {"sha": evidence_source, "repo": {"id": 100}},
            "base": {"ref": "main", "repo": {"id": 100}},
        }]
        migration_artifact = {
            "id": 99, "name": "fortune-frenzy-migration-verification-77",
            "expired": False, "digest": migration_digest,
        }
        with patch("release_controller._github_get_json", side_effect=[
                workflow, {"workflow_runs": [trusted_run]}, merged_pr,
                {"artifacts": [manifest_artifact]}, trusted_run, merged_pr,
                {"artifacts": [migration_artifact]}]) as get_json, \
             patch("release_controller._github_get_bytes",
                   side_effect=[manifest_archive, migration_archive]):
            result = schema_check(
                self.baseline, candidate, self.root, github_token="read-token",
                repo_full_name="owner/repo", expected_repository_id="100",
                expected_actor_id="200")
        runs_request = get_json.call_args_list[1].args[0]
        self.assertIn("/actions/workflows/88/runs?per_page=100", runs_request)
        self.assertNotIn("status=completed", runs_request)
        self.assertEqual(result["verified_migrations"][0]["sha256"], sql_hash)

    def test_automatic_schema_evidence_rejects_untrusted_actor_and_wrong_artifact_name(self):
        candidate = self.baseline
        workflow = {"id": 88, "path": ".github/workflows/fortune-frenzy-migration-verification.yml",
                    "state": "active"}
        untrusted_run = {
            "id": 77, "head_sha": candidate, "status": "completed", "conclusion": "success",
            "run_attempt": 1, "event": "workflow_dispatch", "workflow_id": 88,
            "path": ".github/workflows/fortune-frenzy-migration-verification.yml",
            "head_branch": "main", "repository": {"id": 100}, "actor": {"id": 201},
        }
        with patch("release_controller._github_get_json", side_effect=[
                workflow, {"workflow_runs": [untrusted_run]}]):
            with self.assertRaisesRegex(ValueError, "no successful trusted migration verification"):
                discover_schema_evidence(candidate, self.root, "read-token", "owner/repo",
                                         expected_repository_id="100", expected_actor_id="200")

        trusted_run = {**untrusted_run, "actor": {"id": 200}}
        with patch("release_controller._github_get_json", side_effect=[
                workflow, {"workflow_runs": [trusted_run]},
                {"artifacts": [{"id": 101, "name": "substituted-artifact",
                                "expired": False, "digest": "sha256:" + "a" * 64}]}]):
            with self.assertRaisesRegex(ValueError, "no unique, retained schema evidence artifact"):
                discover_schema_evidence(candidate, self.root, "read-token", "owner/repo",
                                         expected_repository_id="100", expected_actor_id="200")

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

    def test_production_build_lookup_describes_only_manifest_build_id(self):
        record = {"id": BUILD_ID, "status": "SUCCESS", "substitutions": {
            "_SOURCE_SHA": SOURCE_SHA,
            "_SOURCE_ARCHIVE_SHA256": ARCHIVE_SHA,
            "_IMAGE_TAG": "candidate-1",
        }}
        with patch.object(promote_release, "run", return_value=json.dumps(record)) as mocked:
            selected = promote_release.read_exact_build_record(
                BUILD_ID, project="clasflo-production-20261128", region="us-east1",
                source_sha=SOURCE_SHA, archive_sha256=ARCHIVE_SHA)
        self.assertEqual(selected, record)
        self.assertEqual(mocked.call_args.args[0], [
            "gcloud", "builds", "describe", BUILD_ID,
            "--project", "clasflo-production-20261128", "--region", "us-east1", "--format=json"])
        with patch.object(promote_release, "run", return_value=json.dumps(
                {**record, "substitutions": {**record["substitutions"], "_SOURCE_SHA": "0" * 40}})):
            with self.assertRaisesRegex(ValueError, "exactly one matching submitted build"):
                promote_release.read_exact_build_record(
                    BUILD_ID, project="clasflo-production-20261128", region="us-east1",
                    source_sha=SOURCE_SHA, archive_sha256=ARCHIVE_SHA)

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

    def _reusable_build_fixture(self):
        tag = f"candidate-{SOURCE_SHA[:12]}-10-1"
        source_uri = f"gs://demo-source/release-candidates/{SOURCE_SHA}/{tag}.tar.gz"
        staged_object = f"cloud-build-staging/{SOURCE_SHA}/{tag}/staged.tar.gz"
        resolved_uri = f"gs://demo-source/{staged_object}#7"
        return {
            "id": BUILD_ID, "status": "SUCCESS",
            "substitutions": {"_SOURCE_SHA": SOURCE_SHA,
                               "_SOURCE_ARCHIVE_SHA256": ARCHIVE_SHA,
                               "_IMAGE_TAG": tag},
            "source": {"storageSource": {"bucket": "demo-source",
                                            "object": staged_object,
                                            "generation": "7"}},
            "sourceProvenance": {
                "resolvedStorageSource": {"bucket": "demo-source",
                                           "object": staged_object},
                "fileHashes": {resolved_uri: {"fileHash": [{
                    "type": "SHA256",
                    "value": base64.b64encode(bytes.fromhex(ARCHIVE_SHA)).decode(),
                }]}},
            },
            "steps": [
                {"name": "gcr.io/cloud-builders/gsutil",
                 "args": ["cp", source_uri, "/workspace/source.tar.gz"]},
                {"name": "gcr.io/cloud-builders/gcloud",
                 "args": [f"echo '{ARCHIVE_SHA}  /workspace/source.tar.gz' | sha256sum -c - && tar -xzf /workspace/source.tar.gz && echo '{SOURCE_SHA}'"]},
            ],
            "results": {"images": [{"name": f"{IMAGE_URI}:{tag}", "digest": DIGEST}]},
        }

    def test_reuse_existing_build_requires_exact_immutable_source_and_digest(self):
        build = self._reusable_build_fixture()
        selected = select_reusable_build(
            build, build_id=BUILD_ID, image_uri=IMAGE_URI,
            source_sha=SOURCE_SHA, source_bucket="demo-source")
        self.assertEqual(selected["image_digest"], DIGEST)
        self.assertEqual(selected["source_archive_sha256"], ARCHIVE_SHA)
        self.assertTrue(selected["resolved_source_uri"].startswith("gs://demo-source/cloud-build-staging/"))

        for mutate, message in (
            (lambda row: row.update(status="FAILURE"), "missing, unsuccessful"),
            (lambda row: row["substitutions"].update(_SOURCE_SHA="d" * 40), "exact source commit"),
            (lambda row: row["results"]["images"][0].update(digest="latest"), "immutable image digest"),
            (lambda row: row["steps"][0]["args"].__setitem__(1, "gs://other/source.tar.gz"), "exact candidate path"),
        ):
            invalid = self._reusable_build_fixture()
            mutate(invalid)
            with self.subTest(message=message), self.assertRaisesRegex(ValueError, message):
                select_reusable_build(invalid, build_id=BUILD_ID, image_uri=IMAGE_URI,
                                      source_sha=SOURCE_SHA, source_bucket="demo-source")

    def _cloud_build_provenance_fixture(self, config_form="inline", *, legacy=True):
        build_uri = (f"https://cloudbuild.googleapis.com/v1/projects/123456789/"
                     f"locations/us-east1/builds/{BUILD_ID}")
        staged_uri = SOURCE_URI + "#1"
        substitutions = {"_SOURCE_SHA": SOURCE_SHA,
                         "_SOURCE_ARCHIVE_SHA256": ARCHIVE_SHA}
        if config_form == "inline":
            config = {"steps": [{"name": "gcr.io/cloud-builders/docker"}],
                      "options": {"requestedVerifyOption": "VERIFIED"},
                      "substitutions": substitutions}
            external = {"buildConfig": base64.b64encode(
                json.dumps(config, separators=(",", ":")).encode()).decode(),
                "gcsPath": {"bucket": "demo-source",
                            "object": SOURCE_URI.removeprefix("gs://demo-source/"),
                            "generation": 1},
                "substitutions": {}}
        else:
            external = {"buildConfigSource": {
                "repository": "https://github.com/example/repo",
                "ref": "a" * 40, "path": "cloudbuild.yaml"},
                "substitutions": substitutions}
        v1 = {"build": {"inTotoSlsaProvenanceV1": {
            "predicateType": "https://slsa.dev/provenance/v1",
            "predicate": {
                "buildDefinition": {
                    "buildType": "https://cloud.google.com/build/gcb-buildtypes/google-worker/v1",
                    "externalParameters": external,
                    "internalParameters": {},
                    "resolvedDependencies": [{"uri": staged_uri,
                                               "digest": {"sha256": ARCHIVE_SHA}}]},
                "runDetails": {
                    "builder": {"id": "https://cloudbuild.googleapis.com/GoogleHostedWorker"},
                    "metadata": {"invocationId": build_uri}, "byproducts": []}},
            "subject": [{"digest": {"sha256": "b" * 64}}]}},
            "envelope": {"payload": "signed-v1", "signatures": [{"sig": "signed-v1"}]}}
        records = [v1]
        if legacy:
            records.append({"build": {"intotoStatement": {
                "predicateType": "https://slsa.dev/provenance/v0.1",
                "subject": [{"digest": {"sha256": "b" * 64}}],
                "slsaProvenance": {
                    "builder": {"id": "https://cloudbuild.googleapis.com/GoogleHostedWorker@v0.3"},
                    "metadata": {"buildInvocationId": build_uri},
                    "materials": [{"uri": staged_uri, "digest": {"sha256": ARCHIVE_SHA}}],
                    "recipe": {"arguments": {
                        "name": "projects/123456789/locations/us-east1/builds/build-1",
                        "substitutions": substitutions}}}}},
                "envelope": {"payload": "signed-v0.1", "signatures": [{"sig": "signed-v0.1"}]}})
        return {"image_summary": {"digest": DIGEST,
                                  "fully_qualified_digest": f"{IMAGE_URI}@{DIGEST}"},
                "provenance_summary": {"provenance": records}}

    def _verify_cloud_build_fixture(self, payload):
        return verify_artifact_provenance(
            payload, image_uri=IMAGE_URI, digest=DIGEST, build_id=BUILD_ID,
            project_id="demo", project_number="123456789", region="us-east1",
            source_sha=SOURCE_SHA, source_archive_sha256=ARCHIVE_SHA,
            source_uri=SOURCE_URI, resolved_source_uri=SOURCE_URI + "#1")

    def test_slsa_v1_inline_build_config_and_build_config_source_are_supported(self):
        for form in ("inline", "source"):
            with self.subTest(form=form):
                payload = self._cloud_build_provenance_fixture(form, legacy=False)
                self.assertIs(self._verify_cloud_build_fixture(payload),
                              payload["provenance_summary"]["provenance"][0])

    def test_slsa_v1_accepts_reported_safe_integral_float_generation_exactly(self):
        generation = 1797122740690180
        payload = self._cloud_build_provenance_fixture("inline", legacy=False)
        statement = payload["provenance_summary"]["provenance"][0]["build"]["inTotoSlsaProvenanceV1"]
        external = statement["predicate"]["buildDefinition"]["externalParameters"]
        external["gcsPath"]["generation"] = float(generation)
        source_uri = SOURCE_URI + f"#{generation}"
        statement["predicate"]["buildDefinition"]["resolvedDependencies"][-1]["uri"] = source_uri

        result = verify_artifact_provenance(
            payload, image_uri=IMAGE_URI, digest=DIGEST, build_id=BUILD_ID,
            project_id="demo", project_number="123456789", region="us-east1",
            source_sha=SOURCE_SHA, source_archive_sha256=ARCHIVE_SHA,
            source_uri=SOURCE_URI, resolved_source_uri=source_uri)
        self.assertIs(result, payload["provenance_summary"]["provenance"][0])

    def test_slsa_v1_gcs_path_generation_rejects_invalid_numbers_and_mismatches(self):
        invalid_generations = (
            True, False, 0, -1, 1.5, float("nan"), float("inf"), -float("inf"),
            (1 << 53), float(1 << 53), "1", None,
        )
        for generation in invalid_generations:
            with self.subTest(generation=repr(generation)):
                payload = self._cloud_build_provenance_fixture("inline", legacy=False)
                statement = payload["provenance_summary"]["provenance"][0]["build"]["inTotoSlsaProvenanceV1"]
                statement["predicate"]["buildDefinition"]["externalParameters"]["gcsPath"]["generation"] = generation
                with self.assertRaisesRegex(ValueError, "SLSA v1 gcsPath is malformed"):
                    self._verify_cloud_build_fixture(payload)

        payload = self._cloud_build_provenance_fixture("inline", legacy=False)
        statement = payload["provenance_summary"]["provenance"][0]["build"]["inTotoSlsaProvenanceV1"]
        statement["predicate"]["buildDefinition"]["externalParameters"]["gcsPath"]["generation"] = 2
        with self.assertRaisesRegex(ValueError, "does not match the exact resolved source generation"):
            self._verify_cloud_build_fixture(payload)

        payload = self._cloud_build_provenance_fixture("inline", legacy=False)
        statement = payload["provenance_summary"]["provenance"][0]["build"]["inTotoSlsaProvenanceV1"]
        statement["predicate"]["buildDefinition"]["resolvedDependencies"][-1]["uri"] = SOURCE_URI + "#2"
        with self.assertRaisesRegex(ValueError, "No signed Cloud Build provenance"):
            self._verify_cloud_build_fixture(payload)

        payload = self._cloud_build_provenance_fixture("inline", legacy=False)
        statement = payload["provenance_summary"]["provenance"][0]["build"]["inTotoSlsaProvenanceV1"]
        statement["predicate"]["buildDefinition"]["resolvedDependencies"][-1]["uri"] = SOURCE_URI + "#1#extra"
        with self.assertRaisesRegex(ValueError, "No signed Cloud Build provenance"):
            self._verify_cloud_build_fixture(payload)

    def test_pinned_slsa_cli_receives_validated_legacy_statement_only(self):
        payload = self._cloud_build_provenance_fixture("inline")
        compatible = slsa_verifier_compatible_payload(
            payload, image_uri=IMAGE_URI, digest=DIGEST, build_id=BUILD_ID,
            project_id="demo", project_number="123456789", region="us-east1",
            source_sha=SOURCE_SHA, source_archive_sha256=ARCHIVE_SHA,
            source_uri=SOURCE_URI, resolved_source_uri=SOURCE_URI + "#1")
        self.assertEqual(len(compatible["provenance_summary"]["provenance"]), 1)
        self.assertIn("intotoStatement", compatible["provenance_summary"]["provenance"][0]["build"])

    def test_slsa_v1_accepts_exact_project_id_invocation_and_rejects_another_project(self):
        payload = self._cloud_build_provenance_fixture("inline")
        statement = payload["provenance_summary"]["provenance"][0]["build"]["inTotoSlsaProvenanceV1"]
        statement["predicate"]["runDetails"]["metadata"]["invocationId"] = (
            f"https://cloudbuild.googleapis.com/v1/projects/demo/locations/us-east1/builds/{BUILD_ID}")
        compatible = slsa_verifier_compatible_payload(
            payload, image_uri=IMAGE_URI, digest=DIGEST, build_id=BUILD_ID,
            project_id="demo", project_number="123456789", region="us-east1",
            source_sha=SOURCE_SHA, source_archive_sha256=ARCHIVE_SHA,
            source_uri=SOURCE_URI, resolved_source_uri=SOURCE_URI + "#1")
        self.assertEqual(len(compatible["provenance_summary"]["provenance"]), 1)

        statement["predicate"]["runDetails"]["metadata"]["invocationId"] = (
            f"https://cloudbuild.googleapis.com/v1/projects/another-project/locations/us-east1/builds/{BUILD_ID}")
        with self.assertRaisesRegex(ValueError, "did not independently match"):
            slsa_verifier_compatible_payload(
                payload, image_uri=IMAGE_URI, digest=DIGEST, build_id=BUILD_ID,
                project_id="demo", project_number="123456789", region="us-east1",
                source_sha=SOURCE_SHA, source_archive_sha256=ARCHIVE_SHA,
                source_uri=SOURCE_URI, resolved_source_uri=SOURCE_URI + "#1")

    def test_slsa_compatibility_rejects_either_record_when_its_identity_or_digest_differs(self):
        mutations = (
            (0, lambda statement: statement["predicate"]["runDetails"].__setitem__(
                "metadata", {"invocationId": "https://cloudbuild.googleapis.com/v1/projects/123456789/locations/us-east1/builds/other"})),
            (0, lambda statement: statement["predicate"]["buildDefinition"]["resolvedDependencies"][0]["digest"].__setitem__(
                "sha256", "d" * 64)),
            (0, lambda statement: statement["subject"][0]["digest"].__setitem__("sha256", "d" * 64)),
            (1, lambda statement: statement["slsaProvenance"]["metadata"].__setitem__(
                "buildInvocationId", "https://cloudbuild.googleapis.com/v1/projects/123456789/locations/us-east1/builds/other")),
            (1, lambda statement: statement["slsaProvenance"]["materials"][0]["digest"].__setitem__(
                "sha256", "d" * 64)),
            (1, lambda statement: statement["subject"][0]["digest"].__setitem__("sha256", "d" * 64)),
        )
        for index, mutate in mutations:
            payload = self._cloud_build_provenance_fixture("inline")
            record = payload["provenance_summary"]["provenance"][index]
            statement = record["build"].get("inTotoSlsaProvenanceV1", record["build"].get("intotoStatement"))
            mutate(statement)
            with self.subTest(record=index, statement=statement), self.assertRaises(ValueError):
                slsa_verifier_compatible_payload(
                    payload, image_uri=IMAGE_URI, digest=DIGEST, build_id=BUILD_ID,
                    project_id="demo", project_number="123456789", region="us-east1",
                    source_sha=SOURCE_SHA, source_archive_sha256=ARCHIVE_SHA,
                    source_uri=SOURCE_URI, resolved_source_uri=SOURCE_URI + "#1")

    def test_cloud_build_provenance_rejects_malformed_missing_unexpected_and_mismatched_data(self):
        cases = []
        missing = self._cloud_build_provenance_fixture("inline", legacy=False)
        del missing["provenance_summary"]["provenance"][0]["build"]["inTotoSlsaProvenanceV1"]["predicate"]["buildDefinition"]["externalParameters"]["buildConfig"]
        cases.append((missing, "exactly one of buildConfig"))
        both = self._cloud_build_provenance_fixture("inline", legacy=False)
        both["provenance_summary"]["provenance"][0]["build"]["inTotoSlsaProvenanceV1"]["predicate"]["buildDefinition"]["externalParameters"]["buildConfigSource"] = {"repository": "https://github.com/example/repo", "ref": "a" * 40, "path": "cloudbuild.yaml"}
        cases.append((both, "exactly one of buildConfig"))
        malformed = self._cloud_build_provenance_fixture("inline", legacy=False)
        malformed["provenance_summary"]["provenance"][0]["build"]["inTotoSlsaProvenanceV1"]["predicate"]["buildDefinition"]["externalParameters"]["buildConfig"] = "%%%"
        cases.append((malformed, "inline buildConfig is malformed"))
        unexpected = self._cloud_build_provenance_fixture("inline", legacy=False)
        encoded = unexpected["provenance_summary"]["provenance"][0]["build"]["inTotoSlsaProvenanceV1"]["predicate"]["buildDefinition"]["externalParameters"]["buildConfig"]
        config = json.loads(base64.b64decode(encoded))
        config["unexpectedField"] = True
        unexpected["provenance_summary"]["provenance"][0]["build"]["inTotoSlsaProvenanceV1"]["predicate"]["buildDefinition"]["externalParameters"]["buildConfig"] = base64.b64encode(json.dumps(config).encode()).decode()
        cases.append((unexpected, "unexpected structure"))
        mismatch = self._cloud_build_provenance_fixture("inline", legacy=False)
        mismatch["provenance_summary"]["provenance"][0]["build"]["inTotoSlsaProvenanceV1"]["predicate"]["buildDefinition"]["resolvedDependencies"][0]["digest"]["sha256"] = "d" * 64
        cases.append((mismatch, "No signed Cloud Build provenance"))
        wrong_builder = self._cloud_build_provenance_fixture("source", legacy=False)
        wrong_builder["provenance_summary"]["provenance"][0]["build"]["inTotoSlsaProvenanceV1"]["predicate"]["runDetails"]["builder"]["id"] = "https://untrusted.example/builder"
        cases.append((wrong_builder, "untrusted builder identity"))
        for payload, message in cases:
            with self.subTest(message=message), self.assertRaisesRegex(ValueError, message):
                self._verify_cloud_build_fixture(payload)

        wrong_digest = self._cloud_build_provenance_fixture("inline", legacy=False)
        wrong_digest["image_summary"]["digest"] = "sha256:" + "d" * 64
        with self.assertRaisesRegex(ValueError, "different image digest"):
            self._verify_cloud_build_fixture(wrong_digest)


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
        (self.root / ".release/production-candidates").mkdir(parents=True)
        (self.root / ".release/production-candidates/example.json").write_text("{}\n")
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

    def test_freshness_allows_only_pinned_release_caller_updates_after_source(self):
        files = [".github/workflows/prepare-release-candidate.yml",
                 ".github/workflows/promote-release-candidate.yml"]
        approved_sha = "a" * 40
        old_sha = "b" * 40
        for path in files:
            file_path = self.root / path
            file_path.write_text(file_path.read_text().replace(old_sha, approved_sha), encoding="utf-8")
        prepare_path = self.root / files[0]
        with prepare_path.open("a", encoding="utf-8") as stream:
            stream.write("      reuse_build_id:\n        description: Reuse a previously successful verified Cloud Build\n"
                         "        required: false\n        type: string\n      reuse_build_id: ${{ inputs.reuse_build_id }}\n")
        self.git("add", *files)
        self.git("commit", "-m", "pin controller and add exact build resume input")
        workflow_commit = self.git("rev-parse", "HEAD").stdout.decode().strip()
        verify_freshness(self.candidate, workflow_commit, self.root, approved_controller_sha=approved_sha)

        prepare_path.write_text(prepare_path.read_text().replace("description: Exact main commit to prepare", "description: changed unrelated text"), encoding="utf-8")
        self.git("add", files[0])
        self.git("commit", "-m", "change unrelated workflow content")
        changed_commit = self.git("rev-parse", "HEAD").stdout.decode().strip()
        with self.assertRaisesRegex(ValueError, "workflow changes exceed"):
            verify_freshness(self.candidate, changed_commit, self.root, approved_controller_sha=approved_sha)

        # Even a resume-only edit is rejected unless it matches the reviewed input exactly.
        original = self.git("show", f"{workflow_commit}:{files[0]}").stdout.decode()
        prepare_path.write_text(original.replace("${{ inputs.reuse_build_id }}", "${{ inputs.source_sha }}"), encoding="utf-8")
        self.git("add", files[0])
        self.git("commit", "-m", "change resume forwarding target")
        resume_commit = self.git("rev-parse", "HEAD").stdout.decode().strip()
        with self.assertRaisesRegex(ValueError, "resume configuration"):
            verify_freshness(self.candidate, resume_commit, self.root, approved_controller_sha=approved_sha)

        with self.assertRaisesRegex(ValueError, "controller pin does not match approved SHA"):
            verify_freshness(self.candidate, workflow_commit, self.root, approved_controller_sha="c" * 40)

        (self.root / ".github/workflows/unrelated.yml").write_text("name: unrelated\n")
        self.git("add", ".github/workflows/unrelated.yml")
        self.git("commit", "-m", "change unrelated workflow")
        with self.assertRaisesRegex(ValueError, "application or release-control"):
            verify_freshness(self.candidate, self.git("rev-parse", "HEAD").stdout.decode().strip(), self.root,
                             approved_controller_sha=approved_sha)

    def test_production_freshness_allows_only_exact_reviewed_checkout_handoff(self):
        source = "a" * 40
        previous_controller = "b" * 40
        current_controller = "c" * 40
        workflow_path = self.root / ".github/workflows/clasflo-cloud-run-release.yml"
        workflow_path.parent.mkdir(parents=True, exist_ok=True)

        def workflow(controller_sha, *, fetch_depth=False, secret_picker=False):
            depth = "          fetch-depth: 0\n" if fetch_depth else ""
            picker_namespace = "secrets" if secret_picker else "vars"
            return (
                "name: Production release\njobs:\n  deploy:\n    steps:\n"
                "      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n"
                "        with:\n          persist-credentials: false\n"
                + depth +
                "        env:\n"
                f"          CLASFLO_GOOGLE_PICKER_API_KEY: ${{{{ {picker_namespace}.CLASFLO_GOOGLE_PICKER_API_KEY }}}}\n"
                f"          PICKER_API_KEY: ${{{{ {picker_namespace}.CLASFLO_GOOGLE_PICKER_API_KEY }}}}\n"
                "      - name: Check out pinned production release controller\n"
                "        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n"
                "        with:\n          repository: scafeomar-del/clasflo-release-controller\n"
                f"          ref: {controller_sha}\n          path: release-controller\n"
                "        env:\n"
                f"          CONTROLLER_SHA: {controller_sha}\n"
                f"          PREPARATION_CONTROLLER_SHAS_JSON: '[\"{previous_controller}\"]'\n"
            )

        workflow_path.write_text(workflow(previous_controller), encoding="utf-8")
        self.git("add", str(workflow_path.relative_to(self.root)))
        self.git("commit", "-m", "production release workflow source")
        source = self.git("rev-parse", "HEAD").stdout.decode().strip()

        metadata_path = self.root / ".release/production-candidates" / f"{source}.json"
        metadata_path.parent.mkdir(parents=True)
        metadata_path.write_text("{}\n", encoding="utf-8")
        self.git("add", str(metadata_path.relative_to(self.root)))
        self.git("commit", "-m", "approved candidate manifest")
        manifest_commit = self.git("rev-parse", "HEAD").stdout.decode().strip()

        workflow_path.write_text(workflow(current_controller, fetch_depth=True, secret_picker=True), encoding="utf-8")
        self.git("add", str(workflow_path.relative_to(self.root)))
        self.git("commit", "-m", "reviewed production checkout history correction")
        approved = self.git("rev-parse", "HEAD").stdout.decode().strip()
        policy = {"source_sha": source, "manifest_commit_sha": manifest_commit,
                  "previous_controller_sha": previous_controller}
        with patch("release_controller.PRODUCTION_CHECKOUT_HANDOFF", policy):
            verify_freshness(
                source, approved, self.root,
                approved_controller_sha=previous_controller,
                candidate_manifest_commit_sha=manifest_commit,
                current_controller_sha=current_controller)

            self.git("reset", "--hard", approved)
            mixed_secret_refs = workflow(current_controller, fetch_depth=True, secret_picker=True).replace(
                "${{ secrets.CLASFLO_GOOGLE_PICKER_API_KEY }}",
                "${{ vars.CLASFLO_GOOGLE_PICKER_API_KEY }}", 1)
            workflow_path.write_text(mixed_secret_refs, encoding="utf-8")
            self.git("add", str(workflow_path.relative_to(self.root)))
            self.git("commit", "-m", "leave one Picker key reference in a variable")
            with self.assertRaisesRegex(ValueError, "Picker key secret migration"):
                verify_freshness(
                    source, self.git("rev-parse", "HEAD").stdout.decode().strip(), self.root,
                    approved_controller_sha=previous_controller,
                    candidate_manifest_commit_sha=manifest_commit,
                    current_controller_sha=current_controller)

            self.git("reset", "--hard", approved)
            workflow_path.write_text(
                workflow(current_controller, fetch_depth=True, secret_picker=True).replace(
                    "          fetch-depth: 0", "          fetch-depth: 1"), encoding="utf-8")
            self.git("add", str(workflow_path.relative_to(self.root)))
            self.git("commit", "-m", "wrong checkout depth")
            with self.assertRaisesRegex(ValueError, "fetch-depth: 0"):
                verify_freshness(
                    source, self.git("rev-parse", "HEAD").stdout.decode().strip(), self.root,
                    approved_controller_sha=previous_controller,
                    candidate_manifest_commit_sha=manifest_commit,
                    current_controller_sha=current_controller)

            self.git("reset", "--hard", approved)
            workflow_path.write_text(
                workflow(current_controller, fetch_depth=True, secret_picker=True).replace(
                    "name: Production release", "name: Production release with unrelated behavior"),
                encoding="utf-8")
            self.git("add", str(workflow_path.relative_to(self.root)))
            self.git("commit", "-m", "unrelated workflow change")
            with self.assertRaisesRegex(ValueError, "workflow changes exceed"):
                verify_freshness(
                    source, self.git("rev-parse", "HEAD").stdout.decode().strip(), self.root,
                    approved_controller_sha=previous_controller,
                    candidate_manifest_commit_sha=manifest_commit,
                    current_controller_sha=current_controller)

            self.git("reset", "--hard", approved)
            (self.root / "README.md").write_text("application change\n", encoding="utf-8")
            self.git("add", "README.md")
            self.git("commit", "-m", "unrelated application change")
            with self.assertRaisesRegex(ValueError, "application or release-control"):
                verify_freshness(
                    source, self.git("rev-parse", "HEAD").stdout.decode().strip(), self.root,
                    approved_controller_sha=previous_controller,
                    candidate_manifest_commit_sha=manifest_commit,
                    current_controller_sha=current_controller)

            with self.assertRaisesRegex(ValueError, "executing SHA"):
                verify_freshness(
                    source, approved, self.root,
                    approved_controller_sha=previous_controller,
                    candidate_manifest_commit_sha=manifest_commit,
                    current_controller_sha="d" * 40)

    def test_production_workflow_pin_handoff_is_candidate_and_controller_bound(self):
        previous = "b" * 40
        current = "c" * 40
        source = "a" * 40
        manifest_commit = "d" * 40
        manifest = {"controller_sha": previous, "promotion_controller_sha": previous}
        prepare = (
            f"uses: scafeomar-del/clasflo-release-controller/.github/workflows/prepare.yml@{previous}\n"
            f"  controller_sha: {previous}\n  promotion_controller_sha: {previous}\n"
            "  candidate_environment: production\n")
        release = (
            "on:\n  workflow_dispatch:\n    inputs:\n      mode:\n      confirm_cutover:\n"
            f"  CONTROLLER_SHA: {current}\n"
            f"  PREPARATION_CONTROLLER_SHAS_JSON: '[\"{previous}\"]'\n"
            f"  repository: scafeomar-del/clasflo-release-controller\n  ref: {current}\n"
            "  candidate_source_sha: source\n  candidate_manifest_commit_sha: merge\n"
            "  environment: clasflo-production\n  CLASFLO_RELEASE_ENABLED: true\n"
            "  VERIFY_ONLY: 'true'\n  promote_release.py\n  fetch-depth: 0\n")
        policy = {"source_sha": source, "manifest_commit_sha": manifest_commit,
                  "previous_controller_sha": previous}
        with patch("release_controller.PRODUCTION_CHECKOUT_HANDOFF", policy):
            validate_production_candidate_workflow_pins(
                manifest, prepare, release, candidate_source_sha=source,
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
        recovery_record = {"format": "clasflo-production-recovery/v1", "source_sha": source}
        recovery_dir = self.root / ".release/production-recoveries"
        recovery_dir.mkdir(parents=True)
        (recovery_dir / f"{source}.json").write_text(
            json.dumps(recovery_record) + "\n", encoding="utf-8")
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
            original_preparation_controller_sha=prep,
            recovery_record=recovery_record)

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
                original_preparation_controller_sha=prep,
                recovery_record=recovery_record)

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
                original_preparation_controller_sha=prep,
                recovery_record=recovery_record)

        self.git("reset", "--hard", recovery_base)
        caller_file.write_text(caller_file.read_text(encoding="utf-8") + "# unrelated workflow change\n",
                               encoding="utf-8")
        self.git("add", caller_path)
        self.git("commit", "-m", "unrelated production workflow change")
        with self.assertRaisesRegex(ValueError, "changed beyond reviewed"):
            verify_production_recovery_freshness(
                source, source_base, self.git("rev-parse", "HEAD").stdout.decode().strip(),
                self.root, original_controller_sha=old, current_controller_sha=new,
                original_preparation_controller_sha=prep,
                recovery_record=recovery_record)

        self.git("reset", "--hard", recovery_base)
        runtime_file.write_text("release runtime modified after candidate approval\n", encoding="utf-8")
        self.git("add", runtime_path)
        self.git("commit", "-m", "unrelated production runtime change")
        with self.assertRaisesRegex(ValueError, "unrelated main changes"):
            verify_production_recovery_freshness(
                source, source_base, self.git("rev-parse", "HEAD").stdout.decode().strip(),
                self.root, original_controller_sha=old, current_controller_sha=new,
                original_preparation_controller_sha=prep,
                recovery_record=recovery_record)

        self.git("reset", "--hard", recovery_base)
        (recovery_dir / f"{source}.json").write_text(
            json.dumps({**recovery_record, "image_digest": "sha256:" + "0" * 64}) + "\n",
            encoding="utf-8")
        self.git("add", recovery_dir / f"{source}.json")
        self.git("commit", "-m", "alter previously approved recovery metadata")
        with self.assertRaisesRegex(ValueError, "metadata changed after its approved candidate"):
            verify_production_recovery_freshness(
                source, source_base, self.git("rev-parse", "HEAD").stdout.decode().strip(),
                self.root, original_controller_sha=old, current_controller_sha=new,
                original_preparation_controller_sha=prep,
                recovery_record=recovery_record)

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
