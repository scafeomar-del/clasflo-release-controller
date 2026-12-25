"""Strict validation for hash-only production-compatible rehearsal evidence."""

import argparse
import ast
import io
import hashlib
import json
import os
import re
import stat
import subprocess
import zipfile
from datetime import datetime, timezone
from release_controller import _github_get_bytes, _github_get_json
from pathlib import Path
from baseline_projection import verify_projection
from r1l_production_acceptance import reject_disabled_r1l_evidence
from schema_reader_recovery import EXPECTED_SHA256 as SCHEMA_READER_MIGRATION_SHA256
from schema_reader_recovery import EXPECTED_SOURCE as SCHEMA_READER_APPLICATION_COMMIT

SHA_RE = re.compile(r"^[0-9a-f]{40}$")
HEX_RE = re.compile(r"^[0-9a-f]{64}$")
PATH_RE = re.compile(r"^supabase/migrations/(\d{14})_([A-Za-z0-9_]+)\.sql$")
RELEASE_MANIFEST_PATH_RE = re.compile(r"^supabase/release-manifests/[a-z0-9][a-z0-9-]{0,79}\.json$")
RELEASE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,79}$")
INVENTORY_DELTA_KEYS = {
    "added_object_keys", "modified_object_keys", "removed_object_keys",
}
FORMAT = "clasflo-production-schema-evidence/v1"
PROJECTED_FORMAT = "clasflo-production-schema-evidence/projected-v1"
REHEARSAL_WORKFLOW = ".github/workflows/production-compatible-schema-rehearsal.yml"
REHEARSAL_PRODUCER_SOURCE = "scripts/production_compatible_schema_artifact_rehearsal.py"
REHEARSAL_ARTIFACT_FILES = {
    "cleanup-evidence.json": 512 * 1024,
    "image-evidence.json": 512 * 1024,
    "production-rehearsal-details.json": 2 * 1024 * 1024,
    "production-rehearsal.json": 2 * 1024 * 1024,
}
MAX_REHEARSAL_ARTIFACT_BYTES = 8 * 1024 * 1024
MAX_AGE_SECONDS = 7 * 24 * 60 * 60
SCHEMA_READER_MIGRATION = (
    "supabase/migrations/"
    "20261218214055_restrict_public_trigger_function_execute.sql"
)
SCHEMA_READER_VERIFIER_SOURCE_SHA256 = "17c24ebf962804dfbfed6ad68350e3a010c6e47723e418eccc39b88124a88830"


def _literal_source_constants(source_bytes):
    names = {
        "BASELINE_ASSET_NAME", "BASELINE_ASSET_SHA256", "BASELINE_ASSET_SIZE",
        "EXPECTED_ACTOR_ID", "EXPECTED_AMD64_IMAGES", "EXPECTED_IMAGE_INDEX_DIGESTS",
        "EXPECTED_REPOSITORY", "EXPECTED_REPOSITORY_ID", "PROJECT_REF",
        "RECONSTRUCTED_LEDGER_SHA256", "RECONSTRUCTED_SCHEMA_SHA256",
        "RECONSTRUCTED_INVENTORY_COUNT", "RECONSTRUCTED_EFFECTIVE_PRIVILEGES_COUNT",
        "SNAPSHOT_LEDGER_COUNT", "SNAPSHOT_LEDGER_FILE_SHA256",
        "SNAPSHOT_LEDGER_SHA256", "SNAPSHOT_SCHEMA_SHA256",
        "TRUSTED_RELEASE_BASELINE_SHA", "TRUSTED_SCHEMA_SOURCE_BASELINE_SHA",
    }
    optional_names = {"NETWORK_TRANSPORT_MODE", "BASELINE_PROJECTION_MODE",
                      "BASELINE_PROJECTION_PINS", "PROJECTED_RELEASE_BASELINE_SHA",
                      "RECONSTRUCTED_INVENTORY_SHA256", "RECONSTRUCTED_DEFAULT_PRIVILEGES_SHA256",
                      "DEFAULT_PRIVILEGE_COUNT", "RECONSTRUCTED_EFFECTIVE_PRIVILEGES_SHA256",
                      "BASELINE_CAPTURED_AT", "SNAPSHOT_LEDGER_CAPTURED_AT"}
    try:
        tree = ast.parse(source_bytes.decode("utf-8"))
    except (SyntaxError, UnicodeDecodeError) as exc:
        raise ValueError("trusted rehearsal producer source is invalid") from exc
    constants = {}
    for node in tree.body:
        if isinstance(node, ast.Assign):
            targets = node.targets
            value = node.value
        elif isinstance(node, ast.AnnAssign):
            targets = [node.target]
            value = node.value
        else:
            continue
        for target in targets:
            if not isinstance(target, ast.Name) or target.id not in names | optional_names:
                continue
            if target.id in constants:
                raise ValueError(f"trusted rehearsal producer repeats {target.id}")
            try:
                constants[target.id] = ast.literal_eval(value)
            except (ValueError, TypeError, SyntaxError) as exc:
                raise ValueError(f"trusted rehearsal producer does not pin {target.id} literally") from exc
    if not names <= set(constants) or set(constants) - names - optional_names:
        raise ValueError("trusted rehearsal producer source pins are incomplete")
    if "NETWORK_TRANSPORT_MODE" in constants and constants["NETWORK_TRANSPORT_MODE"] != "clasflo-internal-bridge-loopback-relay/v1":
        raise ValueError("trusted producer transport mode is not supported")
    return constants


def _validate_network_transport(network, pins):
    mode = pins.get("NETWORK_TRANSPORT_MODE")
    fields = {"network_id","network_name","containers","container_platform","internal","host_binding_ipv4","images"}
    if mode is None:
        _require_exact_fields(network,fields,"legacy rehearsal network assessment")
        return
    if mode != "clasflo-internal-bridge-loopback-relay/v1":
        raise ValueError("unapproved producer transport mode")
    _require_exact_fields(network,fields | {"transport"},"relay rehearsal network assessment")
    transport = network["transport"]
    _require_exact_fields(transport,{"mode","checkpoints","listener_host","fixed_service_ports",
        "effective_docker_publications_absent","exact_internal_membership_verified","listeners_closed",
        "policy_refusals","connection_counts"},"protected relay transport proof")
    if (transport["mode"] != mode or transport["checkpoints"] != ["startup","post_reset","final"]
            or transport["listener_host"] != "127.0.0.1"
            or transport["fixed_service_ports"] != {"db":[55322,5432],"kong":[55321,8000]}
            or transport["effective_docker_publications_absent"] is not True
            or transport["exact_internal_membership_verified"] is not True
            or transport["listeners_closed"] is not True or transport["policy_refusals"] is not False
            or type(network["containers"]) is not int or network["containers"] != 6):
        raise ValueError("protected relay transport proof is unsafe or incomplete")
    counts = transport["connection_counts"]
    if not isinstance(counts,dict) or set(counts) != {"db","kong"} or any(type(n) is not int or n<=0 for n in counts.values()):
        raise ValueError("protected relay live connection proof is incomplete")


def _read_rehearsal_artifact(artifact_bytes):
    if not isinstance(artifact_bytes, bytes) or not artifact_bytes:
        raise ValueError("production rehearsal artifact is empty")
    if len(artifact_bytes) > MAX_REHEARSAL_ARTIFACT_BYTES:
        raise ValueError("production rehearsal artifact exceeds the compressed size limit")
    try:
        with zipfile.ZipFile(io.BytesIO(artifact_bytes)) as archive:
            entries = archive.infolist()
            names = [entry.filename for entry in entries]
            if (len(entries) != len(REHEARSAL_ARTIFACT_FILES)
                    or len(set(names)) != len(names)
                    or set(names) != set(REHEARSAL_ARTIFACT_FILES)):
                raise ValueError("production rehearsal artifact members are missing, duplicated, or unexpected")
            if sum(entry.file_size for entry in entries) > MAX_REHEARSAL_ARTIFACT_BYTES:
                raise ValueError("production rehearsal artifact exceeds the uncompressed size limit")
            documents = {}
            raw_files = {}
            for entry in entries:
                mode = entry.external_attr >> 16
                if (entry.is_dir() or entry.flag_bits & 1
                        or stat.S_ISLNK(mode)
                        or entry.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
                        or entry.file_size <= 0
                        or entry.file_size > REHEARSAL_ARTIFACT_FILES[entry.filename]):
                    raise ValueError("production rehearsal artifact contains an unsafe or oversized member")
                raw = archive.read(entry)
                if len(raw) != entry.file_size:
                    raise ValueError("production rehearsal artifact member size is inconsistent")
                try:
                    document = _json_without_duplicate_keys(raw)
                except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
                    raise ValueError(f"production rehearsal artifact member is invalid JSON: {entry.filename}") from exc
                if not isinstance(document, dict):
                    raise ValueError(f"production rehearsal artifact member is not an object: {entry.filename}")
                raw_files[entry.filename] = raw
                documents[entry.filename] = document
            return documents, raw_files
    except zipfile.BadZipFile as exc:
        raise ValueError("production rehearsal artifact is not a valid ZIP archive") from exc


def _require_exact_fields(document, fields, label):
    if not isinstance(document, dict) or set(document) != fields:
        raise ValueError(f"{label} is incomplete or contains unexpected fields")


def _require_context_fields(document, context, label):
    for key, expected in context.items():
        if document.get(key) != expected:
            raise ValueError(f"{label} binding mismatch: {key}")


def _validate_security_regression_summary(summary):
    """Require exact SEC-01/SEC-05 synthetic evidence, never infer production performance."""
    pass_keys = {
        "native_retake", "assignment_lock_database_regression", "role_permissions",
        "student_first_hide_wait", "teacher_first_student_rejected_42501",
        "unhide_progress_and_preservation", "sec05_identity_mutation_concurrency",
        "sec05_verified_identity_conflict", "sec05_teacher_match",
        "sec05_unrelated_identity_operations", "sec05_preservation",
        "primary_mutation_first", "primary_acceptance_first", "district_mutation_first",
        "district_acceptance_first", "alias_mutation_first", "alias_acceptance_first",
    }
    constants = {**dict.fromkeys(pass_keys, "pass"),
        "sec05_sqlstate_40001": "observed",
        "performance_scope": "synthetic_local_database_only",
        "cloud_run_performance": "not_measured",
        "matched_baseline_comparison": "not_available_without_an_independently_restored_baseline_schema",
        "matched_workload_manifest_sha256": "ee5f65d733706ad82f6608374f9c0e44a7ff685fd695f4f498b0b95965455eca",
        "latency_thresholds": "none; measurements are reported without performance pass/fail cutoffs",
        "deadlock_delta": 0, "unexpected_transaction_failures": 0,
        "expected_sqlstate_40001_conflicts": 1, "unexpected_deadlocks": 0,
        "worker_session_limit": 4, "transaction_chunk_limit": 10,
    }
    extra = {"safety_timeouts_seconds", "student_cohorts",
        "independent_assignment_visibility_changes", "visibility_lock_contention",
        "identity_lock_contention", "preservation_fingerprint_sha256"}
    _require_exact_fields(summary, set(constants) | extra, "SEC regression summary")

    def fixed(document, expected):
        for key, value in expected.items():
            if type(document.get(key)) is not type(value) or document[key] != value:
                raise ValueError(f"SEC regression evidence mismatch: {key}")

    def measure(document, expected, meters):
        _require_exact_fields(document, set(expected) | set(meters), "SEC synthetic workload")
        fixed(document, expected)
        for key in meters:
            value = document[key]
            if type(value) not in (int, float) or value < 0 or not (-float("inf") < value < float("inf")):
                raise ValueError(f"SEC synthetic measurement is invalid: {key}")
        if "latency_p50_ms" in document and document["latency_p50_ms"] > document["latency_p95_ms"]:
            raise ValueError("SEC synthetic latency percentiles are inconsistent")

    fixed(summary, constants)
    if not isinstance(summary["preservation_fingerprint_sha256"], str) or not HEX_RE.fullmatch(summary["preservation_fingerprint_sha256"]):
        raise ValueError("SEC synthetic preservation fingerprint malformed")
    timeouts = {"session_connect": 8, "statement": 20, "transaction_lock": 8, "visibility_holder_lock": 12, "psql_worker": 30}
    _require_exact_fields(summary["safety_timeouts_seconds"], set(timeouts), "SEC safety timeouts")
    fixed(summary["safety_timeouts_seconds"], timeouts)
    cohorts = summary["student_cohorts"]
    _require_exact_fields(cohorts, {"25", "50", "100"}, "SEC student cohorts")
    stages = {"student_progress", "profile_primary_email_mutations", "confirmed_alias_mutations", "verified_retake_acceptance"}
    latency = {"latency_p50_ms", "latency_p95_ms", "throughput_operations_per_second"}
    for size in (25, 50, 100):
        cohort = cohorts[str(size)]
        _require_exact_fields(cohort, stages, "SEC cohort stages")
        for stage in stages:
            measure(cohort[stage], {"students": size, "transactions": (size + 9) // 10, "transaction_failures": 0}, latency)
    measure(summary["independent_assignment_visibility_changes"],
            {"assignments": 3, "operations": 6, "transactions": 3, "transaction_failures": 0, "independent_assignment_transactions": True}, latency)
    measure(summary["visibility_lock_contention"], {"transactions": 2, "transaction_failures": 0}, {"observed_lock_wait_ms", "wall_wait_ms"})
    measure(summary["identity_lock_contention"], {"expected_sqlstate_40001_conflicts": 1, "unexpected_transaction_failures": 0}, {"conflict_response_ms", "unrelated_identity_operation_ms"})


SEC_REHEARSAL_MIGRATION_PATHS = {
    "supabase/migrations/20261217090000_google_form_retake_identity_synchronization.sql",
    "supabase/migrations/20261217103901_verified_authorized_google_form_retake_recovery.sql",
    "supabase/migrations/20261217110448_class_assignment_visibility.sql",
    "supabase/migrations/20261219120000_google_form_retake_primary_email_conflict_guard.sql",
}


def _requires_sec_regressions(migrations):
    return isinstance(migrations, list) and any(
        isinstance(row, dict) and isinstance(row.get("path"), str)
        and row["path"] in SEC_REHEARSAL_MIGRATION_PATHS for row in migrations
    )


def _validate_sec_detail_fields(details, detail_fields):
    """Preserve old non-SEC routes; fail closed for reviewed SEC migrations."""
    if not isinstance(details, dict):
        raise ValueError("production rehearsal details must be an object")
    needs_sec = (details.get("pull_request_number") == "688"
                 or details.get("release_id") == "pr688-retake-assignment-visibility-2026-12-21"
                 or _requires_sec_regressions(details.get("migrations"))
                 or "security_regression_summary" in details)
    if needs_sec:
        _require_exact_fields(details, detail_fields | {"security_regression_summary"}, "production rehearsal details")
        _validate_security_regression_summary(details["security_regression_summary"])
    else:
        _require_exact_fields(details, detail_fields, "production rehearsal details")


def _validate_rehearsal_documents(
    documents,
    raw_files,
    *,
    run,
    candidate_sha,
    baseline_sha,
    expected_project_ref,
    expected_fingerprint_sha256,
    expected_ledger_sha256,
    producer_constants,
    trusted_controller_sha,
    repo_root,
    require_schema_reader_attestation,
    now,
    trusted_projection_policy_sha256=None,
):
    rehearsal = documents["production-rehearsal.json"]
    details = documents["production-rehearsal-details.json"]
    image = documents["image-evidence.json"]
    cleanup = documents["cleanup-evidence.json"]

    required_rehearsal_fields = {
        "passed", "restored_production_schema", "source_commit_sha",
        "github_repository", "github_repository_id", "github_actor_id",
        "github_event_name", "github_run_id", "github_run_attempt",
        "workflow_sha", "workflow_path", "pull_request_number",
        "network_assessment", "supabase_cli_version", "completed_at_utc",
        "baseline_captured_at_utc", "bundle_sha256", "production_mutations",
        "student_rows_read", "existing_objects_modified", "existing_objects_removed",
        "new_objects_outside_feature", "production_project_ref", "baseline_commit_sha",
        "schema_fingerprint_sha256", "migration_ledger_sha256", "candidate_sha",
        "release_manifest_path", "approved_release_manifest_sha256", "release_id",
        "inventory_allowlist", "observed_inventory_deltas", "migrations",
        "raw_byte_verifier",
    }
    detail_fields = {
        "passed", "restored_production_schema", "source_commit_sha",
        "github_repository", "github_repository_id", "github_actor_id",
        "github_event_name", "github_run_id", "github_run_attempt",
        "workflow_sha", "approved_workflow_sha", "workflow_path",
        "pull_request_number", "network_assessment", "supabase_cli_version",
        "completed_at_utc", "baseline_captured_at_utc", "schema_snapshot_sha256",
        "schema_snapshot_release_asset_sha256", "schema_snapshot_release_asset_size",
        "migration_ledger_bytes_sha256", "migration_ledger_count",
        "production_mutations", "student_rows_read", "existing_objects_modified",
        "existing_objects_removed", "new_objects_outside_feature",
        "production_project_ref", "baseline_commit_sha", "schema_fingerprint_sha256",
        "schema_object_inventory_sha256", "schema_object_inventory_entry_count",
        "default_privilege_inventory_sha256", "effective_privilege_inventory_sha256",
        "effective_privilege_inventory_entry_count", "migration_ledger_sha256", "candidate_sha",
        "baseline_asset_provenance", "platform_notes",
        "approved_release_manifest_sha256", "release_manifest_path", "release_id",
        "inventory_allowlist", "observed_inventory_deltas", "migration_replay_order",
        "migrations",
    }
    image_fields = {
        "format", "repository", "repository_id", "actor_id", "event_name",
        "run_id", "run_attempt", "workflow_sha", "workflow_path", "candidate_sha",
        "captured_at_utc", "supabase_cli_version", "images",
    }
    cleanup_fields = {
        "format", "status", "reason", "repository", "repository_id", "actor_id",
        "event_name", "run_id", "run_attempt", "workflow_sha", "workflow_path",
        "candidate_sha", "pull_request_number", "network_name", "network_id",
        "cleanup_started_at_utc", "verified_at_utc", "ownership_checks_passed",
        "resource_absence", "manifest_sha256", "evidence_sha256",
    }
    projected = bool(trusted_projection_policy_sha256)
    if projected:
        if require_schema_reader_attestation:
            raise ValueError("projected mode does not authorize schema-reader recovery attestation")
        detail_fields.add("baseline_projection")
    if require_schema_reader_attestation:
        required_rehearsal_fields.add("schema_reader_attestation")
    _require_exact_fields(rehearsal, required_rehearsal_fields, "production rehearsal summary")
    _validate_sec_detail_fields(details, detail_fields)
    _require_exact_fields(image, image_fields, "production image evidence")
    _require_exact_fields(cleanup, cleanup_fields, "production cleanup evidence")

    context = {
        "github_repository": run["repository"]["full_name"],
        "github_repository_id": str(run["repository"]["id"]),
        "github_actor_id": str(run["actor"]["id"]),
        "github_event_name": "workflow_dispatch",
        "github_run_id": str(run["id"]),
        "github_run_attempt": str(run["run_attempt"]),
        "workflow_sha": run["head_sha"],
        "workflow_path": REHEARSAL_WORKFLOW,
        "source_commit_sha": candidate_sha,
        "candidate_sha": candidate_sha,
        "production_project_ref": expected_project_ref,
        "baseline_commit_sha": baseline_sha,
        "schema_fingerprint_sha256": expected_fingerprint_sha256,
        "migration_ledger_sha256": expected_ledger_sha256,
    }
    _require_context_fields(rehearsal, context, "production rehearsal summary")
    _require_context_fields(details, context, "production rehearsal details")
    if details["approved_workflow_sha"] != run["head_sha"]:
        raise ValueError("approved workflow SHA differs from the authenticated workflow run")
    _require_context_fields(image, {
        "repository": context["github_repository"],
        "repository_id": context["github_repository_id"],
        "actor_id": context["github_actor_id"],
        "event_name": context["github_event_name"],
        "run_id": context["github_run_id"],
        "run_attempt": context["github_run_attempt"],
        "workflow_sha": context["workflow_sha"],
        "workflow_path": context["workflow_path"],
        "candidate_sha": candidate_sha,
    }, "production image evidence")
    _require_context_fields(cleanup, {
        "repository": context["github_repository"],
        "repository_id": context["github_repository_id"],
        "actor_id": context["github_actor_id"],
        "event_name": context["github_event_name"],
        "run_id": context["github_run_id"],
        "run_attempt": context["github_run_attempt"],
        "workflow_sha": context["workflow_sha"],
        "workflow_path": context["workflow_path"],
        "candidate_sha": candidate_sha,
        "pull_request_number": details["pull_request_number"],
    }, "production cleanup evidence")
    if (rehearsal["pull_request_number"] != details["pull_request_number"]
            or image["supabase_cli_version"] != details["supabase_cli_version"]
            or rehearsal["supabase_cli_version"] != details["supabase_cli_version"]
            or rehearsal["network_assessment"] != details["network_assessment"]):
        raise ValueError("production rehearsal summary and detail bindings differ")

    for manifest, label in ((rehearsal, "production rehearsal summary"),
                            (details, "production rehearsal details")):
        if (manifest["passed"] is not True
                or manifest["restored_production_schema"] is not (not projected)
                or manifest["production_mutations"] is not False
                or manifest["student_rows_read"] is not False):
            raise ValueError(f"{label} does not prove a successful non-mutating rehearsal")
    completed = _timestamp(details["completed_at_utc"], "detail rehearsal")
    summary_completed = _timestamp(rehearsal["completed_at_utc"], "summary rehearsal")
    captured = _timestamp(details["baseline_captured_at_utc"], "detail baseline")
    image_captured = _timestamp(image["captured_at_utc"], "image inspection")
    cleanup_started = _timestamp(cleanup["cleanup_started_at_utc"], "cleanup start")
    cleanup_verified = _timestamp(cleanup["verified_at_utc"], "cleanup verification")
    run_started = _timestamp(run["run_started_at"], "workflow start")
    run_updated = _timestamp(run["updated_at"], "workflow completion")
    if (completed != summary_completed or captured > completed
            or image_captured < run_started or image_captured > completed
            or cleanup_started < completed or cleanup_verified < cleanup_started
            or run_started > run_updated or cleanup_verified > run_updated
            or cleanup_verified > now):
        raise ValueError("rehearsal image, detail, cleanup, or workflow chronology is inconsistent")
    if (completed > now or (now - completed).total_seconds() > MAX_AGE_SECONDS
            or captured > now or (now - captured).total_seconds() > MAX_AGE_SECONDS):
        raise ValueError("production rehearsal or baseline evidence is stale")

    if hashlib.sha256(raw_files["production-rehearsal-details.json"]).hexdigest() != rehearsal["bundle_sha256"]:
        raise ValueError("production rehearsal detail manifest digest mismatch")
    if not HEX_RE.fullmatch(rehearsal["bundle_sha256"] or ""):
        raise ValueError("production rehearsal detail manifest digest is malformed")

    pins = producer_constants
    raw_projection = None
    if projected:
        raw_projection = verify_projection(
            pins=pins, details=details, trusted_projection_policy_sha256=trusted_projection_policy_sha256,
            baseline_sha=baseline_sha, expected_fingerprint_sha256=expected_fingerprint_sha256,
            expected_ledger_sha256=expected_ledger_sha256, git=lambda *args: _git(repo_root, *args), now=now,
        )
    expected_pins = {
        "baseline_asset_name": pins["BASELINE_ASSET_NAME"],
        "baseline_asset_sha256": pins["BASELINE_ASSET_SHA256"],
        "schema_snapshot_sha256": pins["SNAPSHOT_SCHEMA_SHA256"],
        "migration_ledger_sha256": pins["SNAPSHOT_LEDGER_SHA256"],
        "migration_ledger_bytes_sha256": pins["SNAPSHOT_LEDGER_FILE_SHA256"],
        "baseline_commit_sha": pins["TRUSTED_RELEASE_BASELINE_SHA"],
        "project_ref": pins["PROJECT_REF"],
        "schema_fingerprint_sha256": pins["RECONSTRUCTED_SCHEMA_SHA256"],
        "migration_count": pins["SNAPSHOT_LEDGER_COUNT"],
    }
    archive_source_sha = pins["TRUSTED_SCHEMA_SOURCE_BASELINE_SHA"]
    if projected:
        if expected_pins["project_ref"] != expected_project_ref:
            raise ValueError("authenticated projection is pinned to a different project")
    else:
        if (not SHA_RE.fullmatch(expected_pins["baseline_commit_sha"] or "")
                or not SHA_RE.fullmatch(archive_source_sha or "")
                or expected_pins["baseline_commit_sha"] != baseline_sha
                or expected_pins["project_ref"] != expected_project_ref
                or expected_pins["schema_fingerprint_sha256"] != expected_fingerprint_sha256
                or expected_pins["migration_ledger_sha256"] != expected_ledger_sha256
                or pins["RECONSTRUCTED_LEDGER_SHA256"] != expected_ledger_sha256):
            raise ValueError("authenticated rehearsal producer source is pinned to a different baseline")
        try:
            _git(repo_root, "cat-file", "-e", f"{archive_source_sha}^{{commit}}")
            _git(repo_root, "merge-base", "--is-ancestor", baseline_sha, archive_source_sha)
            _git(repo_root, "diff", "--exit-code", baseline_sha, archive_source_sha,
                 "--", "supabase/migrations/")
        except subprocess.CalledProcessError as exc:
            raise ValueError("authenticated schema archive source is not a migration-equivalent descendant of the trusted release baseline") from exc
    for field in ("BASELINE_ASSET_SHA256", "SNAPSHOT_SCHEMA_SHA256",
                  "SNAPSHOT_LEDGER_SHA256", "SNAPSHOT_LEDGER_FILE_SHA256",
                  "RECONSTRUCTED_SCHEMA_SHA256", "RECONSTRUCTED_LEDGER_SHA256"):
        if not isinstance(pins[field], str) or not HEX_RE.fullmatch(pins[field]):
            raise ValueError(f"authenticated rehearsal producer source has an invalid {field}")
    if (details["schema_snapshot_sha256"] != expected_pins["schema_snapshot_sha256"]
            or details["schema_snapshot_release_asset_sha256"] != expected_pins["baseline_asset_sha256"]
            or details["schema_snapshot_release_asset_size"] != pins["BASELINE_ASSET_SIZE"]
            or details["migration_ledger_bytes_sha256"] != expected_pins["migration_ledger_bytes_sha256"]
            or (not projected and details["migration_ledger_count"] != expected_pins["migration_count"])):
        raise ValueError("rehearsal archive, schema, or raw ledger digest differs from trusted producer source")
    baseline_asset = details["baseline_asset_provenance"]
    expected_baseline_asset = {
        "asset_name": expected_pins["baseline_asset_name"],
        "asset_digest": "sha256:" + expected_pins["baseline_asset_sha256"],
        "source_commit_sha": archive_source_sha,
        "source_project_ref": expected_project_ref,
        "transport": "owner-supplied-ephemeral-encrypted-actions-secrets",
    }
    if baseline_asset != expected_baseline_asset:
        raise ValueError("private baseline archive provenance differs from trusted producer source")
    if not HEX_RE.fullmatch(details["migration_ledger_bytes_sha256"] or ""):
        raise ValueError("raw migration ledger digest is malformed")
    if not HEX_RE.fullmatch(details["schema_snapshot_sha256"] or ""):
        raise ValueError("schema SQL digest is malformed")
    if not projected:
        inventory_count_pins = {
            "migration_ledger_count": "SNAPSHOT_LEDGER_COUNT",
            "schema_object_inventory_entry_count": "RECONSTRUCTED_INVENTORY_COUNT",
            "effective_privilege_inventory_entry_count": "RECONSTRUCTED_EFFECTIVE_PRIVILEGES_COUNT",
        }
        for pin in inventory_count_pins.values():
            if type(pins[pin]) is not int or pins[pin] < 1:
                raise ValueError(f"authenticated rehearsal producer source has an invalid {pin}")
        if any(details[field] != pins[pin] for field, pin in inventory_count_pins.items()):
            raise ValueError("rehearsal inventory counts differ from the accepted baseline contract")
    for field in (
        "schema_object_inventory_sha256", "default_privilege_inventory_sha256",
        "effective_privilege_inventory_sha256", "approved_release_manifest_sha256",
    ):
        if not isinstance(details[field], str) or not HEX_RE.fullmatch(details[field]):
            raise ValueError(f"production rehearsal detail digest is invalid: {field}")
    if not isinstance(details["pull_request_number"], str) or not details["pull_request_number"].isdigit():
        raise ValueError("production rehearsal pull request binding is malformed")
    if (type(details["schema_snapshot_release_asset_size"]) is not int
            or type(details["migration_ledger_count"]) is not int
            or type(details["schema_object_inventory_entry_count"]) is not int
            or type(details["effective_privilege_inventory_entry_count"]) is not int):
        raise ValueError("production rehearsal detail counts or sizes have invalid types")

    network_name = f"clasflo-schema-{run['id']}-{run['run_attempt']}"
    network = details["network_assessment"]
    _validate_network_transport(network, pins)
    if (network["network_name"] != network_name
            or not isinstance(network["network_id"], str)
            or not re.fullmatch(r"[0-9a-f]{64}", network["network_id"])
            or type(network["containers"]) is not int or network["containers"] < 1
            or network["container_platform"] != "linux/amd64"
            or network["internal"] is not True
            or network["host_binding_ipv4"] != "127.0.0.1"):
        raise ValueError("rehearsal network assessment is incomplete or unsafe")

    expected_images = pins["EXPECTED_AMD64_IMAGES"]
    expected_indexes = pins["EXPECTED_IMAGE_INDEX_DIGESTS"]
    if (not isinstance(expected_images, dict) or not expected_images
            or set(expected_images) != set(expected_indexes)):
        raise ValueError("trusted producer image pins are incomplete")
    expected_image_refs = set(expected_images)
    if not isinstance(image["images"], list) or not isinstance(network["images"], list):
        raise ValueError("rehearsal image lists are malformed")
    image_by_ref = {}
    network_by_ref = {}
    for item in image["images"]:
        if not isinstance(item, dict) or set(item) != {
            "reference", "oci_index_digest", "amd64_manifest_digest", "local_image_id",
        }:
            raise ValueError("image preflight record is incomplete or unexpected")
        reference = item["reference"]
        if not isinstance(reference, str) or reference in image_by_ref:
            raise ValueError("image preflight contains a duplicate or invalid reference")
        image_by_ref[reference] = item
    for item in network["images"]:
        if not isinstance(item, dict) or set(item) != {
            "reference", "index_digest", "manifest_digest", "local_image_id",
        }:
            raise ValueError("rehearsal network image record is incomplete or unexpected")
        reference = item["reference"]
        if not isinstance(reference, str) or reference in network_by_ref:
            raise ValueError("rehearsal network contains a duplicate or invalid image reference")
        network_by_ref[reference] = item
    if set(image_by_ref) != expected_image_refs or set(network_by_ref) != expected_image_refs:
        raise ValueError("rehearsal image evidence does not contain the exact trusted image set")
    for reference in expected_images:
        preflight = image_by_ref[reference]
        observed = network_by_ref[reference]
        expected_local_id = preflight["local_image_id"]
        if (preflight["amd64_manifest_digest"] != expected_images[reference]
                or preflight["oci_index_digest"] != expected_indexes[reference]
                or not isinstance(expected_local_id, str)
                or not re.fullmatch(r"sha256:[0-9a-f]{64}", expected_local_id)
                or observed != {
                    "reference": reference,
                    "index_digest": expected_indexes[reference],
                    "manifest_digest": expected_images[reference],
                    "local_image_id": expected_local_id,
                }):
            raise ValueError(f"rehearsal image evidence differs from the trusted pin: {reference}")

    if (cleanup["format"] != "clasflo-production-rehearsal-cleanup/v1"
            or cleanup["status"] != "passed"
            or cleanup["reason"] != "all_owned_resources_absent"
            or cleanup["ownership_checks_passed"] is not True
            or cleanup["resource_absence"] != {
                "containers": True, "network": True, "volumes": True,
            }
            or cleanup["network_name"] != network_name
            or cleanup["network_id"] != network["network_id"]):
        raise ValueError("rehearsal cleanup evidence is failed or not invocation-owned")
    expected_hashes = {
        "image-evidence.json": hashlib.sha256(raw_files["image-evidence.json"]).hexdigest(),
        "production-rehearsal.json": hashlib.sha256(raw_files["production-rehearsal.json"]).hexdigest(),
        "production-rehearsal-details.json": hashlib.sha256(
            raw_files["production-rehearsal-details.json"]
        ).hexdigest(),
    }
    if cleanup["manifest_sha256"] != expected_hashes:
        raise ValueError("rehearsal cleanup evidence file digests do not match the combined artifact")
    if not isinstance(cleanup["evidence_sha256"], str) or not HEX_RE.fullmatch(cleanup["evidence_sha256"]):
        raise ValueError("rehearsal cleanup evidence digest is malformed")
    cleanup_unsigned = dict(cleanup)
    cleanup_unsigned.pop("evidence_sha256")
    expected_cleanup_digest = hashlib.sha256(
        (json.dumps(cleanup_unsigned, sort_keys=True, separators=(",", ":")) + "\n").encode()
    ).hexdigest()
    if cleanup["evidence_sha256"] != expected_cleanup_digest:
        raise ValueError("rehearsal cleanup evidence self-check digest mismatch")
    if (cleanup_started < completed or cleanup["network_id"] != network["network_id"]
            or cleanup["manifest_sha256"] is None):
        raise ValueError("rehearsal cleanup evidence is not bound to the completed run")

    from schema_reader_rehearsal_evidence import (
        validate_authenticated_rehearsal_attestation,
        validate_raw_byte_verifier_record,
    )
    raw_verifier = rehearsal["raw_byte_verifier"]
    validate_raw_byte_verifier_record(
        raw_verifier,
        controller_repository="scafeomar-del/clasflo-release-controller",
        controller_commit=trusted_controller_sha,
        verifier_source_sha256=SCHEMA_READER_VERIFIER_SOURCE_SHA256,
        application_commit=candidate_sha,
        project_ref=expected_project_ref,
        fingerprint_sha256=(raw_projection["fingerprint_sha256"] if projected else expected_fingerprint_sha256),
        ledger_sha256=(raw_projection["ledger_sha256"] if projected else expected_ledger_sha256),
        ledger_bytes_sha256=details["migration_ledger_bytes_sha256"],
        archive_sha256=details["schema_snapshot_sha256"],
        transport_bundle_sha256=details["schema_snapshot_release_asset_sha256"],
        now=now,
    )
    raw_executed = _timestamp(raw_verifier["executed_at"], "raw-byte verifier execution")
    if not captured <= raw_executed <= completed:
        raise ValueError("raw-byte verifier execution falls outside the authenticated rehearsal interval")
    if require_schema_reader_attestation:
        attestation = rehearsal["schema_reader_attestation"]
        validate_authenticated_rehearsal_attestation(
            attestation,
            application_commit=SCHEMA_READER_APPLICATION_COMMIT,
            controller_commit=trusted_controller_sha,
            project_ref=expected_project_ref,
            fingerprint_sha256=expected_fingerprint_sha256,
            ledger_sha256=expected_ledger_sha256,
            ledger_bytes_sha256=details["migration_ledger_bytes_sha256"],
            migration_sha256=SCHEMA_READER_MIGRATION_SHA256,
            now=now,
        )
        if attestation["schema_archive_sha256"] != details["schema_snapshot_sha256"]:
            raise ValueError("schema-reader attestation archive digest differs from the authenticated baseline")
        attestation_captured = _timestamp(attestation["captured_at"], "schema-reader capture")
        attestation_completed = _timestamp(attestation["completed_at"], "schema-reader completion")
        if (attestation_captured < captured
                or attestation_completed != completed
                or not attestation_captured <= raw_executed <= attestation_completed):
            raise ValueError("schema-reader attestation chronology differs from the authenticated rehearsal")

    return {
        "rehearsal_manifest": rehearsal,
        "detail_manifest": details,
        "image_evidence": image,
        "cleanup_evidence": cleanup,
        "detail_sha256": rehearsal["bundle_sha256"],
        **({"projection_policy_sha256": trusted_projection_policy_sha256} if projected else {}),
    }


def fetch_authenticated_rehearsal_artifact(
    run_id,
    *,
    expected_run_attempt,
    candidate_sha,
    baseline_sha,
    expected_project_ref,
    expected_fingerprint_sha256,
    expected_ledger_sha256,
    repo_root,
    github_token,
    repo_full_name,
    expected_repository_id,
    expected_actor_id,
    trusted_controller_sha,
    require_schema_reader_attestation=False,
    now=None,
    trusted_projection_policy_sha256=None,
):
    if (type(run_id) is not int or run_id < 1
            or type(expected_run_attempt) is not int or expected_run_attempt < 1):
        raise ValueError("production rehearsal run ID or attempt is invalid")
    if not github_token or not repo_full_name or "/" not in repo_full_name:
        raise ValueError("production rehearsal provenance requires authenticated GitHub access")
    if repo_root is None:
        raise ValueError("production rehearsal provenance cannot be checked without the candidate repository")
    api = "https://api.github.com"
    run = _github_get_json(
        f"{api}/repos/{repo_full_name}/actions/runs/{run_id}", github_token
    )
    run_fields = {
        "id": run_id,
        "run_attempt": expected_run_attempt,
        "path": REHEARSAL_WORKFLOW,
        "event": "workflow_dispatch",
        "status": "completed",
        "conclusion": "success",
        "head_branch": "main",
    }
    if any(run.get(key) != expected for key, expected in run_fields.items()):
        raise ValueError("production rehearsal run identity, attempt, or status is not trusted")
    if (type(run.get("workflow_id")) is not int
            or not SHA_RE.fullmatch(run.get("head_sha") or "")
            or str(run.get("repository", {}).get("id", "")) != str(expected_repository_id)
            or str(run.get("actor", {}).get("id", "")) != str(expected_actor_id)
            or run.get("repository", {}).get("full_name") != repo_full_name):
        raise ValueError("production rehearsal run repository, actor, or workflow source is not trusted")
    run_started = _timestamp(run.get("run_started_at"), "workflow start")
    run_updated = _timestamp(run.get("updated_at"), "workflow completion")
    now = now or datetime.now(timezone.utc)
    if run_started > run_updated or run_updated > now:
        raise ValueError("production rehearsal GitHub run chronology is invalid")

    try:
        workflow_source = _git(repo_root, "show", f"{run['head_sha']}:{REHEARSAL_WORKFLOW}")
        _git(repo_root, "merge-base", "--is-ancestor", baseline_sha, run["head_sha"])
        producer_source = _git(repo_root, "show", f"{run['head_sha']}:{REHEARSAL_PRODUCER_SOURCE}")
    except subprocess.CalledProcessError as exc:
        raise ValueError("trusted rehearsal workflow or producer source is unavailable") from exc
    if not workflow_source:
        raise ValueError("authenticated rehearsal workflow source is empty")
    producer_constants = _literal_source_constants(producer_source)
    if (producer_constants["EXPECTED_REPOSITORY"] != repo_full_name
            or str(producer_constants["EXPECTED_REPOSITORY_ID"]) != str(expected_repository_id)
            or str(producer_constants["EXPECTED_ACTOR_ID"]) != str(expected_actor_id)):
        raise ValueError("trusted rehearsal producer is pinned to a different repository or actor")
    if not isinstance(trusted_controller_sha, str) or not SHA_RE.fullmatch(trusted_controller_sha):
        raise ValueError("raw-byte verifier requires the authenticated pinned controller commit")

    artifact_name = f"production-schema-rehearsal-{run_id}-{expected_run_attempt}"
    artifacts_response = _github_get_json(
        f"{api}/repos/{repo_full_name}/actions/runs/{run_id}/artifacts?per_page=100",
        github_token,
    )
    artifacts = artifacts_response.get("artifacts")
    if not isinstance(artifacts, list):
        raise ValueError("production rehearsal artifact listing is malformed")
    matching = [item for item in artifacts if isinstance(item, dict) and item.get("name") == artifact_name]
    if len(matching) != 1:
        raise ValueError("unique artifact for the authenticated run attempt is missing")
    artifact = matching[0]
    artifact_id = artifact.get("id")
    artifact_digest = artifact.get("digest")
    if (type(artifact_id) is not int or artifact.get("expired") is not False
            or not isinstance(artifact_digest, str)
            or not re.fullmatch(r"sha256:[0-9a-f]{64}", artifact_digest)
            or type(artifact.get("size_in_bytes")) is not int
            or artifact["size_in_bytes"] < 1
            or artifact["size_in_bytes"] > MAX_REHEARSAL_ARTIFACT_BYTES):
        raise ValueError("production rehearsal artifact metadata is invalid or oversized")
    artifact_run = artifact.get("workflow_run")
    if artifact_run is not None and (
        not isinstance(artifact_run, dict)
        or artifact_run.get("id") != run_id
        or artifact_run.get("head_sha") != run["head_sha"]
        or artifact_run.get("head_branch") != "main"
        or str(artifact_run.get("repository_id", "")) != str(expected_repository_id)
    ):
        raise ValueError("production rehearsal artifact is associated with a different workflow run")
    artifact_bytes = _github_get_bytes(
        f"{api}/repos/{repo_full_name}/actions/artifacts/{artifact_id}/zip", github_token
    )
    if (len(artifact_bytes) != artifact["size_in_bytes"]
            or "sha256:" + hashlib.sha256(artifact_bytes).hexdigest() != artifact_digest):
        raise ValueError("production rehearsal artifact bytes differ from authenticated GitHub metadata")
    documents, raw_files = _read_rehearsal_artifact(artifact_bytes)
    from retake716_evidence_pin import rehearsal_controller
    evidence_controller_sha = rehearsal_controller(
        release_controller=trusted_controller_sha, run=run,
        artifact_id=artifact_id, artifact_digest=artifact_digest,
        candidate=candidate_sha, baseline=baseline_sha,
        repo=repo_full_name, repo_id=expected_repository_id,
        actor_id=expected_actor_id, project=expected_project_ref,
        fingerprint=expected_fingerprint_sha256, ledger=expected_ledger_sha256,
        policy=trusted_projection_policy_sha256,
        storage_attestation=require_schema_reader_attestation,
    )
    parsed = _validate_rehearsal_documents(
        documents,
        raw_files,
        run=run,
        candidate_sha=candidate_sha,
        baseline_sha=baseline_sha,
        expected_project_ref=expected_project_ref,
        expected_fingerprint_sha256=expected_fingerprint_sha256,
        expected_ledger_sha256=expected_ledger_sha256,
        producer_constants=producer_constants,
        trusted_controller_sha=evidence_controller_sha,
        repo_root=repo_root,
        require_schema_reader_attestation=require_schema_reader_attestation,
        now=now,
        trusted_projection_policy_sha256=trusted_projection_policy_sha256,
    )
    provenance = {
        "run_id": run_id,
        "run_attempt": expected_run_attempt,
        "workflow_id": run["workflow_id"],
        "workflow_path": run["path"],
        "head_sha": run["head_sha"],
        "event": run["event"],
        "repository_id": int(expected_repository_id),
        "actor_id": int(expected_actor_id),
        "artifact_id": artifact_id,
        "artifact_name": artifact_name,
        "artifact_digest": artifact_digest,
    }
    return {
        **parsed,
        "run": run,
        "artifact": artifact,
        "provenance": provenance,
        "artifact_bytes": artifact_bytes,
    }


def _timestamp(value, label):
    if not isinstance(value, str):
        raise ValueError(f"production evidence {label} timestamp is missing")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"production evidence {label} timestamp is invalid") from exc
    if parsed.tzinfo is None:
        raise ValueError(f"production evidence {label} timestamp has no timezone")
    return parsed.astimezone(timezone.utc)


def _json_without_duplicate_keys(value):
    def unique_object(pairs):
        result = {}
        for key, item in pairs:
            if key in result:
                raise ValueError("production evidence JSON contains a duplicate field")
            result[key] = item
        return result
    return json.loads(value, object_pairs_hook=unique_object)


def _inventory_delta_sets(value, label):
    if not isinstance(value, dict) or set(value) != INVENTORY_DELTA_KEYS:
        raise ValueError(f"production rehearsal {label} inventory delta fields are incomplete or unexpected")
    normalized = {}
    for key in sorted(INVENTORY_DELTA_KEYS):
        items = value[key]
        if (not isinstance(items, list) or any(not isinstance(item, str) or not item for item in items)
                or items != sorted(set(items))):
            raise ValueError(f"production rehearsal {label} inventory object keys are malformed, duplicated, or unsorted")
        normalized[key] = items
    return normalized


def _approved_release_manifest(rehearsal_manifest, *, baseline_sha, expected_project_ref,
                               expected_fingerprint_sha256, expected_ledger_sha256,
                               candidate_sha, changes, repo_root):
    manifest_path = rehearsal_manifest.get("release_manifest_path")
    manifest_sha256 = rehearsal_manifest.get("approved_release_manifest_sha256")
    release_id = rehearsal_manifest.get("release_id")
    if (not isinstance(manifest_path, str) or not RELEASE_MANIFEST_PATH_RE.fullmatch(manifest_path)
            or not isinstance(manifest_sha256, str) or not HEX_RE.fullmatch(manifest_sha256)
            or not isinstance(release_id, str) or not RELEASE_ID_RE.fullmatch(release_id)):
        raise ValueError("production rehearsal release manifest binding is malformed")
    if repo_root is None:
        raise ValueError("release manifest cannot be authenticated without the candidate repository")
    try:
        manifest_bytes = _git(repo_root, "show", f"{candidate_sha}:{manifest_path}")
        manifest = _json_without_duplicate_keys(manifest_bytes)
    except (subprocess.CalledProcessError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("approved release manifest is unavailable in the candidate commit") from exc
    if hashlib.sha256(manifest_bytes).hexdigest() != manifest_sha256:
        raise ValueError("approved release manifest digest differs from the candidate commit")
    manifest_fields = {"format_version", "release_id", "baseline", "migrations", "inventory_allowlist"}
    if (not isinstance(manifest, dict) or set(manifest) != manifest_fields
            or type(manifest.get("format_version")) is not int or manifest["format_version"] != 1
            or manifest.get("release_id") != release_id):
        raise ValueError("approved release manifest has unknown fields or a mismatched identity")
    expected_baseline = {
        "commit_sha": baseline_sha,
        "project_ref": expected_project_ref,
        "schema_fingerprint_sha256": expected_fingerprint_sha256,
        "migration_ledger_sha256": expected_ledger_sha256,
    }
    if manifest.get("baseline") != expected_baseline:
        raise ValueError("approved release manifest is bound to a different trusted baseline")

    manifest_migrations = manifest.get("migrations")
    if not isinstance(manifest_migrations, list) or not manifest_migrations:
        raise ValueError("approved release manifest has no migration list")
    normalized_manifest_migrations = []
    prior_version = ""
    for order, item in enumerate(manifest_migrations, 1):
        if not isinstance(item, dict) or set(item) != {"order", "path", "sha256"}:
            raise ValueError("approved release manifest migration entry is malformed")
        if type(item["order"]) is not int or item["order"] != order:
            raise ValueError("approved release manifest migration order is not contiguous")
        path = item["path"]
        match = PATH_RE.fullmatch(path) if isinstance(path, str) else None
        digest = item["sha256"]
        if not match or not isinstance(digest, str) or not HEX_RE.fullmatch(digest):
            raise ValueError("approved release manifest contains an invalid migration path or hash")
        if match.group(1) <= prior_version:
            raise ValueError("approved release manifest order differs from Supabase migration execution order")
        prior_version = match.group(1)
        normalized_manifest_migrations.append({"path": path, "sha256": digest})

    expected_migrations = []
    for change in changes:
        if change.get("status") != "A":
            raise ValueError("release manifest contract only supports newly added migration files")
        path, digest = change.get("path"), change.get("sha256")
        if not isinstance(path, str) or not PATH_RE.fullmatch(path) or not isinstance(digest, str) or not HEX_RE.fullmatch(digest):
            raise ValueError("candidate migration change has an invalid path or hash")
        expected_migrations.append({"path": path, "sha256": digest})
    if normalized_manifest_migrations != expected_migrations:
        raise ValueError("release manifest migration order, paths, or hashes differ from the exact candidate change set")
    artifact_migrations = rehearsal_manifest.get("migrations")
    if artifact_migrations != normalized_manifest_migrations:
        raise ValueError("authenticated rehearsal artifact migration list differs from the approved manifest")

    allowlist = _inventory_delta_sets(manifest.get("inventory_allowlist"), "approved")
    artifact_allowlist = _inventory_delta_sets(rehearsal_manifest.get("inventory_allowlist"), "artifact allowlist")
    observed = _inventory_delta_sets(rehearsal_manifest.get("observed_inventory_deltas"), "observed")
    if allowlist != artifact_allowlist:
        raise ValueError("authenticated rehearsal artifact allowlist differs from the approved manifest")
    if observed != allowlist:
        raise ValueError("observed schema inventory deltas contain missing or unauthorized object keys")

    derived_counts = {
        "existing_objects_modified": len(observed["modified_object_keys"]),
        "existing_objects_removed": len(observed["removed_object_keys"]),
        "new_objects_outside_feature": len(observed["added_object_keys"]),
    }
    for key, count in derived_counts.items():
        actual = rehearsal_manifest.get(key)
        if type(actual) is not int or actual != count:
            raise ValueError(f"production rehearsal {key} counter does not match its observed inventory set")
    return {
        "release_manifest_path": manifest_path,
        "approved_release_manifest_sha256": manifest_sha256,
        "release_id": release_id,
        "inventory_allowlist": allowlist,
        "observed_inventory_deltas": observed,
    }


def validate_production_evidence(evidence, *, baseline_sha, candidate_sha,
                                 expected_project_ref, expected_fingerprint_sha256,
                                 expected_ledger_sha256, changes, now=None,
                                 repo_root=None, github_token=None,
                                 repo_full_name=None, expected_repository_id=None,
                                 expected_actor_id=None,
                                 trusted_controller_sha=None,
                                 authenticated_bundle=None,
                                 trusted_projection_policy_sha256=None):
    """Require fresh trusted baseline data and exact candidate SQL coverage.

    This accepts only a compact manifest. It deliberately rejects unknown keys so
    schema dumps, credentials, and student data cannot be embedded accidentally.
    """
    reject_disabled_r1l_evidence(evidence)
    required = {
        "format", "production_project_ref", "baseline_commit_sha",
        "schema_fingerprint_sha256", "migration_ledger_sha256",
        "baseline_captured_at_utc", "candidate_sha", "rehearsal_provenance",
    }
    projected = bool(trusted_projection_policy_sha256)
    if projected:
        if not isinstance(trusted_projection_policy_sha256, str) or not HEX_RE.fullmatch(trusted_projection_policy_sha256):
            raise ValueError("trusted projection policy hash is invalid")
        required.add("baseline_projection_policy_sha256")
    normalized_fields = {
        "migrations", "release_manifest_path", "approved_release_manifest_sha256",
        "release_id", "inventory_allowlist", "observed_inventory_deltas",
    }
    # The first verifier receives raw provenance; subsequent checks receive its
    # normalized, migration-bound result. Accept only those two exact shapes.
    if (not isinstance(evidence, dict)
            or set(evidence) not in (required, required | normalized_fields)):
        raise ValueError("production-compatible evidence is incomplete or has unexpected fields")
    if evidence["format"] != (PROJECTED_FORMAT if projected else FORMAT):
        raise ValueError("production-compatible evidence format is unsupported")
    if projected and evidence["baseline_projection_policy_sha256"] != trusted_projection_policy_sha256:
        raise ValueError("production evidence projection policy differs from protected configuration")
    if (not expected_project_ref or evidence["production_project_ref"] != expected_project_ref
            or not SHA_RE.fullmatch(baseline_sha or "")
            or evidence["baseline_commit_sha"] != baseline_sha):
        raise ValueError("production evidence is bound to a different project or baseline commit")
    if (not HEX_RE.fullmatch(expected_fingerprint_sha256 or "")
            or evidence["schema_fingerprint_sha256"] != expected_fingerprint_sha256
            or not HEX_RE.fullmatch(expected_ledger_sha256 or "")
            or evidence["migration_ledger_sha256"] != expected_ledger_sha256):
        raise ValueError("production evidence fingerprint or migration ledger is stale or mismatched")
    if evidence["candidate_sha"] != candidate_sha or not SHA_RE.fullmatch(candidate_sha or ""):
        raise ValueError("production evidence is bound to a different candidate commit")

    now = now or datetime.now(timezone.utc)
    captured = _timestamp(evidence["baseline_captured_at_utc"], "baseline")
    if captured > now or (now - captured).total_seconds() > MAX_AGE_SECONDS:
        raise ValueError("production baseline evidence is stale")

    provenance = evidence["rehearsal_provenance"]
    provenance_keys = {
        "run_id", "run_attempt", "workflow_id", "workflow_path", "head_sha",
        "event", "repository_id", "actor_id", "artifact_id", "artifact_name",
        "artifact_digest",
    }
    if not isinstance(provenance, dict) or set(provenance) != provenance_keys:
        raise ValueError("production rehearsal artifact provenance is incomplete")
    if (type(provenance["run_id"]) is not int or type(provenance["artifact_id"]) is not int
            or type(provenance["workflow_id"]) is not int
            or type(provenance["run_attempt"]) is not int
            or provenance["run_id"] < 1 or provenance["run_attempt"] < 1
            or provenance["workflow_path"] != REHEARSAL_WORKFLOW
            or not SHA_RE.fullmatch(provenance["head_sha"] or "")
            or not re.fullmatch(r"sha256:[0-9a-f]{64}", provenance["artifact_digest"] or "")
            or provenance["artifact_name"] != (
                f"production-schema-rehearsal-{provenance['run_id']}-{provenance['run_attempt']}"
            )
            or provenance["event"] != "workflow_dispatch"):
        raise ValueError("production rehearsal artifact provenance is invalid or source-replay-only")
    candidate_has_schema_reader_migration = any(
        change.get("path") == SCHEMA_READER_MIGRATION for change in changes
        if isinstance(change, dict)
    )
    bundle = authenticated_bundle or fetch_authenticated_rehearsal_artifact(
            provenance["run_id"],
            expected_run_attempt=provenance["run_attempt"],
            candidate_sha=candidate_sha,
            baseline_sha=baseline_sha,
            expected_project_ref=expected_project_ref,
            expected_fingerprint_sha256=expected_fingerprint_sha256,
            expected_ledger_sha256=expected_ledger_sha256,
            repo_root=repo_root,
            github_token=github_token,
            repo_full_name=repo_full_name,
            expected_repository_id=expected_repository_id,
            expected_actor_id=expected_actor_id,
            trusted_controller_sha=trusted_controller_sha,
            require_schema_reader_attestation=candidate_has_schema_reader_migration,
            now=now,
            trusted_projection_policy_sha256=trusted_projection_policy_sha256,
        )
    if bundle["provenance"] != provenance:
        raise ValueError("production rehearsal provenance differs from the authenticated GitHub run")
    rehearsal_manifest = bundle["rehearsal_manifest"]
    details_manifest = bundle["detail_manifest"]
    if projected:
        if (candidate_has_schema_reader_migration or bundle.get("projection_policy_sha256") != trusted_projection_policy_sha256
                or hashlib.sha256(json.dumps(details_manifest.get("baseline_projection"), sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")).hexdigest() != trusted_projection_policy_sha256):
            raise ValueError("authenticated projected artifact policy differs or recovery attestation unsupported")
    elif "projection_policy_sha256" in bundle or "baseline_projection" in details_manifest:
        raise ValueError("direct archive evidence cannot contain a projected baseline")
    if candidate_has_schema_reader_migration:
        migration_digest = next(
            change["sha256"] for change in changes
            if change.get("path") == SCHEMA_READER_MIGRATION
        )
        if migration_digest != SCHEMA_READER_MIGRATION_SHA256:
            raise ValueError("schema-reader migration digest differs from the pinned recovery source")
    artifact_captured = _timestamp(details_manifest["baseline_captured_at_utc"], "detail baseline")
    if artifact_captured != captured:
        raise ValueError("production baseline timestamp differs from authenticated rehearsal artifact")
    release_binding = _approved_release_manifest(
        rehearsal_manifest, baseline_sha=baseline_sha,
        expected_project_ref=expected_project_ref,
        expected_fingerprint_sha256=expected_fingerprint_sha256,
        expected_ledger_sha256=expected_ledger_sha256,
        candidate_sha=candidate_sha, changes=changes, repo_root=repo_root,
    )
    if _requires_sec_regressions(changes):
        _validate_security_regression_summary(details_manifest.get("security_regression_summary"))
    if "migrations" in evidence:
        for key, value in release_binding.items():
            if evidence.get(key) != value:
                raise ValueError(f"normalized production evidence differs from authenticated artifact: {key}")
    rehearsal = {key: rehearsal_manifest[key] for key in (
        "passed", "restored_production_schema", "source_commit_sha", "completed_at_utc",
        "bundle_sha256", "production_mutations", "student_rows_read",
        "existing_objects_modified", "existing_objects_removed", "new_objects_outside_feature",
        "release_manifest_path", "approved_release_manifest_sha256", "release_id",
        "inventory_allowlist", "observed_inventory_deltas")}
    rehearsal_keys = {
        "passed", "restored_production_schema", "source_commit_sha",
        "completed_at_utc", "bundle_sha256", "production_mutations",
        "student_rows_read", "existing_objects_modified", "existing_objects_removed",
        "new_objects_outside_feature", "release_manifest_path",
        "approved_release_manifest_sha256", "release_id", "inventory_allowlist",
        "observed_inventory_deltas",
    }
    if not isinstance(rehearsal, dict) or set(rehearsal) != rehearsal_keys:
        raise ValueError("production rehearsal evidence is incomplete or contains disallowed data")
    if (rehearsal["passed"] is not True or rehearsal["restored_production_schema"] is not (not projected)
            or rehearsal["production_mutations"] is not False
            or rehearsal["student_rows_read"] is not False
            or not SHA_RE.fullmatch(rehearsal["source_commit_sha"] or "")
            or not HEX_RE.fullmatch(rehearsal["bundle_sha256"] or "")):
        raise ValueError("production-compatible rehearsal did not satisfy its safety assertions")
    completed = _timestamp(rehearsal["completed_at_utc"], "rehearsal")
    if completed < captured or completed > now or (now - completed).total_seconds() > MAX_AGE_SECONDS:
        raise ValueError("production rehearsal evidence is stale or predates its baseline")

    migrations = rehearsal_manifest["migrations"]
    if not isinstance(migrations, list):
        raise ValueError("production evidence migration list is missing")
    by_path = {}
    for row in migrations:
        if not isinstance(row, dict) or set(row) != {"path", "sha256"}:
            raise ValueError("production evidence migration entry is malformed")
        path, digest = row["path"], row["sha256"]
        match = PATH_RE.fullmatch(path) if isinstance(path, str) else None
        if not match or ".." in path.split("/") or not HEX_RE.fullmatch(digest or ""):
            raise ValueError("production evidence contains an invalid migration path or hash")
        if path in by_path:
            raise ValueError("production evidence contains a duplicate migration path")
        by_path[path] = digest
    expected = {}
    for change in changes:
        if change.get("status") != "A":
            raise ValueError("production evidence only supports newly added migration files")
        path = change.get("path")
        match = PATH_RE.fullmatch(path or "")
        if not match:
            raise ValueError("candidate migration path is invalid")
        expected[path] = change.get("sha256")
    if not expected or by_path != expected:
        raise ValueError("production evidence migration paths or hashes differ from the exact candidate")
    normalized_migrations = [{"path": p, "sha256": expected[p]} for p in sorted(expected)]
    if "migrations" in evidence and evidence["migrations"] != normalized_migrations:
        raise ValueError("normalized production evidence migration paths or hashes differ from the authenticated artifact")
    if repo_root is not None:
        for path, expected_digest in expected.items():
            source_blob = _git(repo_root, "show", f"{rehearsal['source_commit_sha']}:{path}")
            if hashlib.sha256(source_blob).hexdigest() != expected_digest:
                raise ValueError("production rehearsal source does not contain the exact candidate migration bytes")
    return {
        "format": PROJECTED_FORMAT if projected else FORMAT,
        **({"baseline_projection_policy_sha256": trusted_projection_policy_sha256} if projected else {}),
        "production_project_ref": expected_project_ref,
        "baseline_commit_sha": baseline_sha,
        "schema_fingerprint_sha256": expected_fingerprint_sha256,
        "migration_ledger_sha256": expected_ledger_sha256,
        "baseline_captured_at_utc": evidence["baseline_captured_at_utc"],
        "candidate_sha": candidate_sha,
        "rehearsal_provenance": dict(provenance),
        **release_binding,
        "migrations": normalized_migrations,
    }


def _git(root, *args):
    return subprocess.run(["git", *args], cwd=root, check=True,
                          capture_output=True, timeout=30).stdout


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    evidence_source = parser.add_mutually_exclusive_group(required=True)
    evidence_source.add_argument("--evidence", help="Hash-only JSON file")
    evidence_source.add_argument("--run-id", type=int, help="Authenticated rehearsal workflow run ID")
    parser.add_argument("--run-attempt", type=int)
    parser.add_argument("--baseline-sha", required=True)
    parser.add_argument("--candidate-sha", required=True)
    parser.add_argument("--project-ref", required=True)
    parser.add_argument("--fingerprint-sha256", required=True)
    parser.add_argument("--ledger-sha256", required=True)
    parser.add_argument("--trusted-projection-policy-sha256")
    parser.add_argument("--repository-id", required=True)
    parser.add_argument("--actor-id", required=True)
    parser.add_argument("--controller-sha")
    parser.add_argument("--release-manifest-path")
    parser.add_argument("--approved-manifest-sha256")
    parser.add_argument("--detail-output")
    parser.add_argument("--detail-provenance-output")
    parser.add_argument("--repo-root", default=".")
    args = parser.parse_args()
    root = Path(args.repo_root)
    _git(root, "cat-file", "-e", f"{args.baseline_sha}^{{commit}}")
    _git(root, "cat-file", "-e", f"{args.candidate_sha}^{{commit}}")
    _git(root, "merge-base", "--is-ancestor", args.baseline_sha, args.candidate_sha)
    output = _git(root, "diff", "--name-status", "--no-renames", args.baseline_sha,
                   args.candidate_sha, "--", "supabase/migrations/").decode().splitlines()
    changes = []
    for line in output:
        status, path = line.split("\t", 1)
        if status != "A" or not path.endswith(".sql"):
            raise ValueError("candidate production migration set contains a non-new SQL change")
        digest = hashlib.sha256(_git(root, "show", f"{args.candidate_sha}:{path}")).hexdigest()
        changes.append({"status": status, "path": path, "sha256": digest})
    bundle = None
    if args.run_id is not None:
        if args.run_attempt is None or args.run_attempt < 1:
            raise ValueError("authenticated rehearsal run attempt is required")
        controller_sha = args.controller_sha or os.environ.get("APPROVED_CONTROLLER_SHA")
        bundle = fetch_authenticated_rehearsal_artifact(
            args.run_id,
            expected_run_attempt=args.run_attempt,
            candidate_sha=args.candidate_sha,
            baseline_sha=args.baseline_sha,
            expected_project_ref=args.project_ref,
            expected_fingerprint_sha256=args.fingerprint_sha256,
            expected_ledger_sha256=args.ledger_sha256,
            repo_root=root,
            github_token=os.environ.get("GH_TOKEN"),
            repo_full_name=os.environ.get("GITHUB_REPOSITORY"),
            expected_repository_id=args.repository_id,
            expected_actor_id=args.actor_id,
            trusted_controller_sha=controller_sha,
            require_schema_reader_attestation=any(
                change["path"] == SCHEMA_READER_MIGRATION for change in changes
            ),
            trusted_projection_policy_sha256=args.trusted_projection_policy_sha256,
        )
        details = bundle["detail_manifest"]
        evidence = {
            "format": PROJECTED_FORMAT if args.trusted_projection_policy_sha256 else FORMAT,
            **({"baseline_projection_policy_sha256": args.trusted_projection_policy_sha256} if args.trusted_projection_policy_sha256 else {}),
            "production_project_ref": args.project_ref,
            "baseline_commit_sha": args.baseline_sha,
            "schema_fingerprint_sha256": args.fingerprint_sha256,
            "migration_ledger_sha256": args.ledger_sha256,
            "baseline_captured_at_utc": details["baseline_captured_at_utc"],
            "candidate_sha": args.candidate_sha,
            "rehearsal_provenance": bundle["provenance"],
        }
    else:
        if args.run_attempt is not None:
            raise ValueError("run attempt cannot be supplied without an authenticated run ID")
        evidence = _json_without_duplicate_keys(Path(args.evidence).read_text(encoding="utf-8"))
        controller_sha = args.controller_sha or os.environ.get("APPROVED_CONTROLLER_SHA")
    validated = validate_production_evidence(
        evidence, baseline_sha=args.baseline_sha, candidate_sha=args.candidate_sha,
        expected_project_ref=args.project_ref,
        expected_fingerprint_sha256=args.fingerprint_sha256,
        expected_ledger_sha256=args.ledger_sha256, changes=changes,
        repo_root=root, github_token=os.environ.get("GH_TOKEN"),
        repo_full_name=os.environ.get("GITHUB_REPOSITORY"),
        expected_repository_id=args.repository_id,
        expected_actor_id=args.actor_id,
        trusted_controller_sha=controller_sha,
        authenticated_bundle=bundle,
        trusted_projection_policy_sha256=args.trusted_projection_policy_sha256,
    )
    if bool(args.release_manifest_path) != bool(args.approved_manifest_sha256):
        raise ValueError("release manifest path and approved digest must be supplied together")
    if args.release_manifest_path and (
        validated["release_manifest_path"] != args.release_manifest_path
        or validated["approved_release_manifest_sha256"] != args.approved_manifest_sha256
    ):
        raise ValueError("authenticated rehearsal differs from the selected release manifest")
    if bool(args.detail_output) != bool(args.detail_provenance_output):
        raise ValueError("detail output and provenance output must be supplied together")
    if bundle and args.detail_output:
        Path(args.detail_output).write_text(
            json.dumps(bundle["detail_manifest"], sort_keys=True, separators=(",", ":")) + "\n",
            encoding="utf-8",
        )
        Path(args.detail_provenance_output).write_text(
            json.dumps(bundle["provenance"], sort_keys=True, separators=(",", ":")) + "\n",
            encoding="utf-8",
        )
    print(json.dumps(validated, sort_keys=True, separators=(",", ":")))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, json.JSONDecodeError, subprocess.SubprocessError) as error:
        raise SystemExit(f"Production migration evidence rejected safely: {error}") from error
