import hashlib
import io
import json
import unittest
import zipfile
from datetime import datetime, timezone

from schema_reader_access import SUPABASE_PROJECT_REF
from schema_reader_ledger_evidence import (
    ARTIFACT_PATH,
    WORKFLOW_PATH,
    authenticate_ledger_artifact,
    validate_ledger_manifest,
)
from test_schema_reader_access import approved_policy


def make_manifest(policy, run_id=77):
    source_files = {
        "schema_reader_metadata_capture.py": b"synthetic capture script",
        "schema_reader_access.py": b"synthetic access module",
        "schema_reader_metadata_access_guard.sql": b"synthetic sql guard",
        "schema_reader_access_policy.json": b"synthetic access policy",
        ".github/workflows/schema-metadata-capture.yml": b"synthetic metadata workflow",
    }
    rows = [{"version": "synthetic-v1", "name": "fixture_only"}]
    ledger = {"migration_count": 1, "migrations": rows}
    canonical = json.dumps(ledger, sort_keys=True, separators=(",", ":")).encode()
    raw = 'metadata_role_guard=PASS\n{"migration_count":1,"migrations":' + json.dumps(rows, separators=(",", ":")) + "}\n"
    return {
        "format": "clasflo-metadata-ledger-capture/v1",
        "repository": "scafeomar-del/ClasFlo",
        "repository_id": "1222379658",
        "project_ref": SUPABASE_PROJECT_REF,
        "workflow_path": WORKFLOW_PATH,
        "workflow_sha": policy["approved_workflow_sha"],
        "workflow_file_sha256": hashlib.sha256(source_files[".github/workflows/schema-metadata-capture.yml"]).hexdigest(),
        "controller_commit": policy["approved_controller_sha"],
        "workflow_run_id": str(run_id),
        "workflow_run_attempt": "1",
        "actor_id": "279347726",
        "environment": "clasflo-production-metadata",
        "gcp_project": "clasflo-production-20261128",
        "gcp_service_account": policy["expected_service_account"],
        "secret_reference": policy["credential_reference"],
        "database_role": policy["expected_database_role"],
        "database_host": policy["expected_database_host"],
        "database_name": policy["expected_database_name"],
        "metadata_only_capture": True,
        "student_rows_read": False,
        "application_rows_read": False,
        "database_mutations": False,
        "migration_history_changed": False,
        "deployment_authorized": False,
        "query_description": "SELECT json_build_object('migration_count', count(version), 'migrations', COALESCE(json_agg(json_build_object('version', version, 'name', name) ORDER BY version, name), '[]'::json))::text FROM supabase_migrations.schema_migrations",
        "guard_sql_sha256": hashlib.sha256(source_files["schema_reader_metadata_access_guard.sql"]).hexdigest(),
        "capture_script_sha256": hashlib.sha256(source_files["schema_reader_metadata_capture.py"]).hexdigest(),
        "access_module_sha256": hashlib.sha256(source_files["schema_reader_access.py"]).hexdigest(),
        "policy_sha256": hashlib.sha256(source_files["schema_reader_access_policy.json"]).hexdigest(),
        "captured_at_utc": datetime.now(timezone.utc).isoformat(),
        "migration_count": 1,
        "ledger_sha256": hashlib.sha256(canonical).hexdigest(),
        "raw_psql_output_sha256": hashlib.sha256(raw.encode()).hexdigest(),
        "raw_psql_output": raw,
        "migrations": rows,
    }


def make_archive(manifest):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as bundle:
        bundle.writestr(ARTIFACT_PATH, json.dumps(manifest))
    return buffer.getvalue()


class LedgerEvidenceTests(unittest.TestCase):
    def test_valid_synthetic_manifest(self):
        policy = approved_policy()
        manifest = make_manifest(policy)
        result = validate_ledger_manifest(
            manifest, policy=policy, workflow_sha=policy["approved_workflow_sha"], run_id=77
        )
        self.assertTrue(result["manifest_valid"])
        self.assertFalse(result["artifact_authenticated"])

    def test_rejects_row_digest_and_raw_output_tampering(self):
        policy = approved_policy()
        for field in ("migrations", "raw_psql_output"):
            manifest = make_manifest(policy)
            if field == "migrations":
                manifest[field][0]["version"] = "changed"
            else:
                manifest[field] += "unauthenticated\n"
            with self.subTest(field=field), self.assertRaises(ValueError):
                validate_ledger_manifest(
                    manifest, policy=policy,
                    workflow_sha=policy["approved_workflow_sha"], run_id=77
                )

    def test_authenticates_exact_successful_owner_run_and_artifact(self):
        policy = approved_policy()
        manifest = make_manifest(policy)
        archive = make_archive(manifest)
        provenance = {
            "run_id": 77,
            "run_attempt": 1,
            "workflow_id": 10,
            "workflow_path": WORKFLOW_PATH,
            "workflow_sha": policy["approved_workflow_sha"],
            "repository_id": 1222379658,
            "actor_id": 279347726,
            "artifact_id": 88,
            "artifact_name": "clasflo-metadata-ledger-77-1",
            "artifact_digest": "sha256:" + hashlib.sha256(archive).hexdigest(),
        }
        run = {
            "id": 77, "run_attempt": 1, "workflow_id": 10,
            "path": WORKFLOW_PATH, "head_sha": policy["approved_workflow_sha"],
            "event": "workflow_dispatch", "status": "completed",
            "conclusion": "success", "head_branch": "main",
            "repository": {"id": 1222379658}, "actor": {"id": 279347726},
        }
        artifact = {
            "id": 88, "name": provenance["artifact_name"], "expired": False,
            "digest": provenance["artifact_digest"], "workflow_run": {"id": 77},
            "archive_download_url": "https://github.example/artifact.zip",
        }

        def get_json(url, token):
            if url.endswith("/actions/runs/77"):
                return run
            if url.endswith("/actions/runs/77/artifacts"):
                return {"artifacts": [artifact]}
            raise AssertionError("unexpected GitHub endpoint")

        sources = {
            "schema_reader_metadata_capture.py": b"synthetic capture script",
            "schema_reader_access.py": b"synthetic access module",
            "schema_reader_metadata_access_guard.sql": b"synthetic sql guard",
            "schema_reader_access_policy.json": b"synthetic access policy",
            "schema-metadata-capture.yml": b"synthetic metadata workflow",
        }

        def get_bytes(url, token):
            if url.endswith("/artifact.zip"):
                return archive
            return sources[url.rsplit("/", 1)[-1]]

        result = authenticate_ledger_artifact(
            provenance, github_token="synthetic-gh-token", policy=policy,
            get_json=get_json, get_bytes=get_bytes,
        )
        self.assertTrue(result["artifact_authenticated"])

    def test_rejects_workflow_rerun(self):
        policy = approved_policy()
        provenance = {
            "run_id": 77, "run_attempt": 2, "workflow_id": 10,
            "workflow_path": WORKFLOW_PATH, "workflow_sha": policy["approved_workflow_sha"],
            "repository_id": 1222379658, "actor_id": 279347726,
            "artifact_id": 88, "artifact_name": "clasflo-metadata-ledger-77-1",
            "artifact_digest": "sha256:" + "d" * 64,
        }
        with self.assertRaisesRegex(ValueError, "binding is invalid"):
            authenticate_ledger_artifact(
                provenance, github_token="synthetic-gh-token", policy=policy
            )


if __name__ == "__main__":
    unittest.main()
