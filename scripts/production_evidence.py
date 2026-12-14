"""Strict validation for hash-only production-compatible rehearsal evidence."""

import argparse
import io
import hashlib
import json
import os
import re
import subprocess
import zipfile
from datetime import datetime, timezone
from release_controller import _github_get_bytes, _github_get_json
from pathlib import Path

SHA_RE = re.compile(r"^[0-9a-f]{40}$")
HEX_RE = re.compile(r"^[0-9a-f]{64}$")
PATH_RE = re.compile(r"^supabase/migrations/(\d{14})_([A-Za-z0-9_]+)\.sql$")
RELEASE_MANIFEST_PATH_RE = re.compile(r"^supabase/release-manifests/[a-z0-9][a-z0-9-]{0,79}\.json$")
RELEASE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,79}$")
INVENTORY_DELTA_KEYS = {
    "added_object_keys", "modified_object_keys", "removed_object_keys",
}
FORMAT = "clasflo-production-schema-evidence/v1"
REHEARSAL_WORKFLOW = ".github/workflows/production-compatible-schema-rehearsal.yml"
REHEARSAL_ARTIFACT_FILE = "production-rehearsal.json"
MAX_AGE_SECONDS = 7 * 24 * 60 * 60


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
                                 expected_actor_id=None):
    """Require fresh trusted baseline data and exact candidate SQL coverage.

    This accepts only a compact manifest. It deliberately rejects unknown keys so
    schema dumps, credentials, and student data cannot be embedded accidentally.
    """
    required = {
        "format", "production_project_ref", "baseline_commit_sha",
        "schema_fingerprint_sha256", "migration_ledger_sha256",
        "baseline_captured_at_utc", "candidate_sha", "rehearsal_provenance",
    }
    normalized_fields = {
        "migrations", "release_manifest_path", "approved_release_manifest_sha256",
        "release_id", "inventory_allowlist", "observed_inventory_deltas",
    }
    # The first verifier receives raw provenance; subsequent checks receive its
    # normalized, migration-bound result. Accept only those two exact shapes.
    if (not isinstance(evidence, dict)
            or set(evidence) not in (required, required | normalized_fields)):
        raise ValueError("production-compatible evidence is incomplete or has unexpected fields")
    if evidence["format"] != FORMAT:
        raise ValueError("production-compatible evidence format is unsupported")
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

    if not github_token or not repo_full_name or "/" not in repo_full_name:
        raise ValueError("production rehearsal provenance requires authenticated GitHub access")
    provenance = evidence["rehearsal_provenance"]
    provenance_keys = {
        "run_id", "run_attempt", "workflow_id", "workflow_path", "head_sha",
        "event", "repository_id", "actor_id", "artifact_id", "artifact_name",
        "artifact_digest",
    }
    if not isinstance(provenance, dict) or set(provenance) != provenance_keys:
        raise ValueError("production rehearsal artifact provenance is incomplete")
    if (not isinstance(provenance["run_id"], int) or not isinstance(provenance["artifact_id"], int)
            or not isinstance(provenance["workflow_id"], int)
            or not isinstance(provenance["run_attempt"], int)
            or provenance["workflow_path"] != REHEARSAL_WORKFLOW
            or not SHA_RE.fullmatch(provenance["head_sha"] or "")
            or not re.fullmatch(r"sha256:[0-9a-f]{64}", provenance["artifact_digest"] or "")
            or provenance["artifact_name"] != f"production-schema-rehearsal-{provenance['run_id']}"
            or provenance["event"] != "workflow_dispatch"):
        raise ValueError("production rehearsal artifact provenance is invalid or source-replay-only")
    api = "https://api.github.com"
    run = _github_get_json(
        f"{api}/repos/{repo_full_name}/actions/runs/{provenance['run_id']}", github_token)
    for key, expected in {
        "id": provenance["run_id"], "run_attempt": provenance["run_attempt"],
        "workflow_id": provenance["workflow_id"], "path": REHEARSAL_WORKFLOW,
        "head_sha": provenance["head_sha"], "event": "workflow_dispatch",
        "status": "completed", "conclusion": "success",
    }.items():
        if run.get(key) != expected:
            raise ValueError(f"production rehearsal run provenance mismatch: {key}")
    if run.get("head_branch") != "main":
        raise ValueError("production rehearsal was not dispatched from trusted main")
    repository_id = str(run.get("repository", {}).get("id", ""))
    actor_id = str(run.get("actor", {}).get("id", ""))
    if (repository_id != str(expected_repository_id) or repository_id != str(provenance["repository_id"])
            or actor_id != str(expected_actor_id) or actor_id != str(provenance["actor_id"])):
        raise ValueError("production rehearsal run repository or actor is not trusted")
    if repo_root is None:
        raise ValueError("production rehearsal provenance cannot be checked without the candidate repository")
    try:
        provider_source = _git(repo_root, "show", f"{provenance['head_sha']}:{REHEARSAL_WORKFLOW}")
        candidate_provider = _git(repo_root, "show", f"{candidate_sha}:{REHEARSAL_WORKFLOW}")
        _git(repo_root, "merge-base", "--is-ancestor", provenance["head_sha"], candidate_sha)
    except subprocess.CalledProcessError as exc:
        raise ValueError("trusted production rehearsal workflow source is unavailable") from exc
    if hashlib.sha256(provider_source).digest() != hashlib.sha256(candidate_provider).digest():
        raise ValueError("production rehearsal workflow changed after its authenticated run")
    artifacts = _github_get_json(
        f"{api}/repos/{repo_full_name}/actions/runs/{provenance['run_id']}/artifacts?per_page=100",
        github_token).get("artifacts", [])
    artifact = next((item for item in artifacts if item.get("id") == provenance["artifact_id"]), None)
    if (not artifact or artifact.get("expired") is not False
            or artifact.get("name") != provenance["artifact_name"]
            or artifact.get("digest") != provenance["artifact_digest"]):
        raise ValueError("production rehearsal artifact is missing, expired, or substituted")
    artifact_bytes = _github_get_bytes(
        f"{api}/repos/{repo_full_name}/actions/artifacts/{provenance['artifact_id']}/zip", github_token)
    if "sha256:" + hashlib.sha256(artifact_bytes).hexdigest() != provenance["artifact_digest"]:
        raise ValueError("production rehearsal artifact digest does not match GitHub")
    try:
        with zipfile.ZipFile(io.BytesIO(artifact_bytes)) as archive:
            files = [entry for entry in archive.infolist()
                     if not entry.is_dir() and entry.filename == REHEARSAL_ARTIFACT_FILE]
            if len(files) != 1 or len(archive.infolist()) != 1 or files[0].file_size > 2 * 1024 * 1024:
                raise ValueError("production rehearsal artifact contents are incomplete or unexpected")
            rehearsal_manifest = _json_without_duplicate_keys(archive.read(files[0]))
    except (zipfile.BadZipFile, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("production rehearsal artifact is invalid") from exc
    rehearsal_fields = {
        "passed", "restored_production_schema", "source_commit_sha", "completed_at_utc",
        "baseline_captured_at_utc",
        "bundle_sha256", "production_mutations", "student_rows_read",
        "existing_objects_modified", "existing_objects_removed", "new_objects_outside_feature",
        "production_project_ref", "baseline_commit_sha", "schema_fingerprint_sha256",
        "migration_ledger_sha256", "candidate_sha", "migrations",
        "release_manifest_path", "approved_release_manifest_sha256", "release_id",
        "inventory_allowlist", "observed_inventory_deltas",
    }
    if not isinstance(rehearsal_manifest, dict) or set(rehearsal_manifest) != rehearsal_fields:
        raise ValueError("production rehearsal artifact manifest is incomplete or contains disallowed data")
    if (rehearsal_manifest["production_project_ref"] != expected_project_ref
            or rehearsal_manifest["baseline_commit_sha"] != baseline_sha
            or rehearsal_manifest["schema_fingerprint_sha256"] != expected_fingerprint_sha256
            or rehearsal_manifest["migration_ledger_sha256"] != expected_ledger_sha256
            or rehearsal_manifest["candidate_sha"] != candidate_sha):
        raise ValueError("production rehearsal artifact is bound to a different baseline or candidate")
    artifact_captured = _timestamp(rehearsal_manifest["baseline_captured_at_utc"], "baseline")
    if artifact_captured != captured:
        raise ValueError("production baseline timestamp differs from authenticated rehearsal artifact")
    release_binding = _approved_release_manifest(
        rehearsal_manifest, baseline_sha=baseline_sha,
        expected_project_ref=expected_project_ref,
        expected_fingerprint_sha256=expected_fingerprint_sha256,
        expected_ledger_sha256=expected_ledger_sha256,
        candidate_sha=candidate_sha, changes=changes, repo_root=repo_root,
    )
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
    if (rehearsal["passed"] is not True or rehearsal["restored_production_schema"] is not True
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
        "format": FORMAT,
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
    parser.add_argument("--evidence", required=True, help="Hash-only JSON file")
    parser.add_argument("--baseline-sha", required=True)
    parser.add_argument("--candidate-sha", required=True)
    parser.add_argument("--project-ref", required=True)
    parser.add_argument("--fingerprint-sha256", required=True)
    parser.add_argument("--ledger-sha256", required=True)
    parser.add_argument("--repository-id", required=True)
    parser.add_argument("--actor-id", required=True)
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
    evidence = _json_without_duplicate_keys(Path(args.evidence).read_text(encoding="utf-8"))
    validated = validate_production_evidence(
        evidence, baseline_sha=args.baseline_sha, candidate_sha=args.candidate_sha,
        expected_project_ref=args.project_ref,
        expected_fingerprint_sha256=args.fingerprint_sha256,
        expected_ledger_sha256=args.ledger_sha256, changes=changes,
        repo_root=root, github_token=os.environ.get("GH_TOKEN"),
        repo_full_name=os.environ.get("GITHUB_REPOSITORY"),
        expected_repository_id=args.repository_id,
        expected_actor_id=args.actor_id)
    print(json.dumps(validated, sort_keys=True, separators=(",", ":")))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, json.JSONDecodeError, subprocess.SubprocessError) as error:
        raise SystemExit(f"Production migration evidence rejected safely: {error}") from error
