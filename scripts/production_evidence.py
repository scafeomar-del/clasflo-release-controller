"""Strict validation for hash-only production-compatible rehearsal evidence."""

import argparse
import io
import hashlib
import json
import re
import subprocess
import zipfile
from datetime import datetime, timezone
from release_controller import _github_get_bytes, _github_get_json
from pathlib import Path

SHA_RE = re.compile(r"^[0-9a-f]{40}$")
HEX_RE = re.compile(r"^[0-9a-f]{64}$")
PATH_RE = re.compile(r"^supabase/migrations/(\d{14})_([A-Za-z0-9_]+)\.sql$")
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
    # The first verifier receives raw provenance; subsequent checks receive its
    # normalized, migration-bound result. Accept only those two exact shapes.
    if (not isinstance(evidence, dict)
            or set(evidence) not in (required, required | {"migrations"})):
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
            rehearsal_manifest = json.loads(archive.read(files[0]))
    except (zipfile.BadZipFile, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("production rehearsal artifact is invalid") from exc
    rehearsal_fields = {
        "passed", "restored_production_schema", "source_commit_sha", "completed_at_utc",
        "baseline_captured_at_utc",
        "bundle_sha256", "production_mutations", "student_rows_read",
        "existing_objects_modified", "existing_objects_removed", "new_objects_outside_feature",
        "production_project_ref", "baseline_commit_sha", "schema_fingerprint_sha256",
        "migration_ledger_sha256", "candidate_sha", "migrations",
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
    rehearsal = {key: rehearsal_manifest[key] for key in (
        "passed", "restored_production_schema", "source_commit_sha", "completed_at_utc",
        "bundle_sha256", "production_mutations", "student_rows_read",
        "existing_objects_modified", "existing_objects_removed", "new_objects_outside_feature")}
    rehearsal_keys = {
        "passed", "restored_production_schema", "source_commit_sha",
        "completed_at_utc", "bundle_sha256", "production_mutations",
        "student_rows_read", "existing_objects_modified", "existing_objects_removed",
        "new_objects_outside_feature",
    }
    if not isinstance(rehearsal, dict) or set(rehearsal) != rehearsal_keys:
        raise ValueError("production rehearsal evidence is incomplete or contains disallowed data")
    if (rehearsal["passed"] is not True or rehearsal["restored_production_schema"] is not True
            or rehearsal["production_mutations"] is not False
            or rehearsal["student_rows_read"] is not False
            or any(type(rehearsal[k]) is not int or rehearsal[k] != 0
                   for k in ("existing_objects_modified", "existing_objects_removed",
                             "new_objects_outside_feature"))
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
    evidence = json.loads(Path(args.evidence).read_text(encoding="utf-8"))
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
