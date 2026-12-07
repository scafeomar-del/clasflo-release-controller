#!/usr/bin/env python3
"""Small, fail-closed helpers shared by the reusable release workflows."""

import base64
import hashlib
import json
import pathlib
import re
import subprocess
from datetime import datetime

SHA_RE = re.compile(r"^[0-9a-f]{40}$")
DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
HEX_RE = re.compile(r"^[0-9a-f]{64}$")
MIGRATIONS_DIR = "supabase/migrations/"

HIGH_PREFIXES = ("supabase/", ".github/workflows/", "infra/", "terraform/")
HIGH_NAMES = {
    "Dockerfile", "cloudbuild.clasflo-production.yaml", "next.config.js",
    "next.config.mjs", "next.config.ts", "middleware.ts", "middleware.js",
    "clasflo_production_release.py", "cloud_run_release.py", "production_schema_gate.py",
}
HIGH_TOKENS = (
    "auth", "authorization", "rls", "security", "permission", "student-data",
    "student_data", "privacy", "session", "csrf", "xss", "secrets", "identity",
    "cloud-run", "migration",
)
MEDIUM_TOKENS = (
    "assignment", "grading", "google-form", "google_form", "forms", "media",
    "playback", "smart-pass", "smart_pass", "classroom", "submission",
)
LOW_PREFIXES = ("public/fonts/",)
RANK = {"low": 1, "medium": 2, "high": 3}


def run_git(repo_root, *args):
    return subprocess.run(["git", *args], cwd=repo_root, check=True,
                          capture_output=True, timeout=30)


def path_risk(path):
    value = path.lower()
    name = pathlib.PurePosixPath(path).name.lower()
    if path.startswith(HIGH_PREFIXES) or name in {value.lower() for value in HIGH_NAMES}:
        return "high"
    if any(token in value for token in HIGH_TOKENS):
        return "high"
    if path.startswith(LOW_PREFIXES):
        return "low"
    if any(token in value for token in MEDIUM_TOKENS):
        return "medium"
    return "medium"


def classify_paths(paths):
    files = [{"path": path, "risk": path_risk(path)} for path in sorted(set(paths))]
    overall = max((item["risk"] for item in files), key=lambda risk: RANK[risk], default="low")
    return {"risk": overall, "files": files}


def verify_commit_range(baseline_sha, candidate_sha, repo_root):
    if not SHA_RE.fullmatch(baseline_sha or ""):
        raise ValueError("schema baseline must be a full 40-character commit SHA")
    if not SHA_RE.fullmatch(candidate_sha or ""):
        raise ValueError("candidate must be a full 40-character commit SHA")
    for commit in (baseline_sha, candidate_sha):
        run_git(repo_root, "cat-file", "-e", f"{commit}^{{commit}}")
    result = subprocess.run(["git", "merge-base", "--is-ancestor", baseline_sha, candidate_sha],
                            cwd=repo_root, capture_output=True, timeout=30)
    if result.returncode:
        raise ValueError("schema baseline is not an ancestor of the exact candidate commit")


def migration_changes(baseline_sha, candidate_sha, repo_root):
    verify_commit_range(baseline_sha, candidate_sha, repo_root)
    result = run_git(repo_root, "diff", "--name-status", "--no-renames", baseline_sha,
                     candidate_sha, "--", MIGRATIONS_DIR)
    changes = []
    for line in result.stdout.decode().splitlines():
        status, path = line.split("\t", 1)
        if not path.startswith(MIGRATIONS_DIR) or not path.endswith(".sql"):
            raise ValueError("schema diff returned an unexpected path")
        changes.append({"status": status, "path": path})
    return changes


def candidate_file_sha256(candidate_sha, path, repo_root):
    if not path.startswith(MIGRATIONS_DIR) or not path.endswith(".sql"):
        raise ValueError("candidate migration source path is invalid")
    blob = run_git(repo_root, "show", f"{candidate_sha}:{path}").stdout
    return hashlib.sha256(blob).hexdigest()


def schema_check(baseline_sha, candidate_sha, repo_root, evidence=None):
    changes = migration_changes(baseline_sha, candidate_sha, repo_root)
    if not changes:
        return {"compatible": True, "baseline_sha": baseline_sha,
                "candidate_sha": candidate_sha, "migration_changes": []}
    raise ValueError(
        "schema changes require an independently authenticated migration evidence provider; "
        "this prototype supports no-schema candidates only"
    )


def verify_schema_evidence(changes, candidate_sha, repo_root, evidence):
    if not isinstance(evidence, dict) or evidence.get("independent_verification") is not True:
        raise ValueError("schema changes need independently verified migration evidence")
    records = evidence.get("verified_migrations")
    history = evidence.get("production_history")
    if not isinstance(records, list) or not isinstance(history, list):
        raise ValueError("schema evidence is missing exact migration history or source records")
    history_keys = {(row.get("version"), row.get("name")) for row in history
                    if isinstance(row, dict)}
    by_path = {}
    for row in records:
        if not isinstance(row, dict):
            raise ValueError("schema evidence has a malformed source record")
        path = row.get("path")
        identity = (row.get("version"), row.get("name"))
        digest = row.get("sha256")
        if path in by_path or not isinstance(path, str):
            raise ValueError("schema evidence has a duplicate or invalid source path")
        if not SHA_RE.fullmatch(row.get("source_commit", "")):
            raise ValueError("schema evidence does not pin an exact source commit")
        if row["source_commit"] != candidate_sha:
            raise ValueError("schema evidence source commit differs from the approved candidate")
        if not isinstance(digest, str) or not HEX_RE.fullmatch(digest):
            raise ValueError("schema evidence has an invalid source hash")
        if identity not in history_keys:
            raise ValueError("schema source mapping is not present in verified production history")
        by_path[path] = (identity, digest)
    verified = []
    for change in changes:
        if change["status"] not in {"A", "M"}:
            raise ValueError("deleted or renamed migrations cannot be reconciled automatically")
        row = by_path.get(change["path"])
        if row is None:
            raise ValueError(f"migration lacks independently verified mapping: {change['path']}")
        identity, expected_digest = row
        actual_digest = candidate_file_sha256(candidate_sha, change["path"], repo_root)
        if actual_digest != expected_digest:
            raise ValueError(f"candidate migration hash differs from verified source: {change['path']}")
        verified.append({"path": change["path"], "version": identity[0],
                         "name": identity[1], "sha256": actual_digest})
    return verified


def verify_build_record(build, *, build_id, image_uri, digest, source_sha,
                        source_archive_sha256, source_uri):
    if build.get("id") != build_id or build.get("status") != "SUCCESS":
        raise ValueError("Cloud Build ID or success status does not match the candidate")
    if build.get("substitutions", {}).get("_SOURCE_SHA") != source_sha:
        raise ValueError("Cloud Build provenance is not tied to the exact application commit")
    if build.get("substitutions", {}).get("_SOURCE_ARCHIVE_SHA256") != source_archive_sha256:
        raise ValueError("Cloud Build source archive digest differs from the approved source")
    storage = (build.get("source", {}).get("storageSource") or
               build.get("sourceProvenance", {}).get("resolvedStorageSource") or {})
    actual_uri = (f"gs://{storage.get('bucket')}/{storage.get('object')}"
                   if storage.get("bucket") and storage.get("object") else "")
    if actual_uri != source_uri:
        raise ValueError("Cloud Build ran from a different source archive")
    provenance_hashes = build.get("sourceProvenance", {}).get("fileHashes", {})
    expected_archive_hash = base64.b64encode(bytes.fromhex(source_archive_sha256)).decode("ascii")
    matching_hashes = [
        item for key, hashes in provenance_hashes.items()
        if key == source_uri or key.startswith(source_uri + "#")
        for item in hashes.get("fileHash", [])
    ]
    if not any(item.get("type") == "SHA256" and item.get("value") == expected_archive_hash
               for item in matching_hashes):
        raise ValueError("Cloud Build source provenance does not match the exact archive SHA-256")
    steps = build.get("steps", [])
    download = any(step.get("name") == "gcr.io/cloud-builders/gsutil" and
                   step.get("args") == ["cp", source_uri, "/workspace/source.tar.gz"]
                   for step in steps)
    checked = any(step.get("name") == "gcr.io/cloud-builders/gcloud" and
                  any((source_archive_sha256 in arg or "${_SOURCE_ARCHIVE_SHA256}" in arg) and
                      (source_sha in arg or "${_SOURCE_SHA}" in arg) and
                      "sha256sum -c -" in arg and "tar -xzf /workspace/source.tar.gz" in arg
                      for arg in step.get("args", []))
                  for step in steps)
    if not download or not checked:
        raise ValueError("Cloud Build did not verify the exact source archive before building")
    expected_name = f"{image_uri}:{build.get('substitutions', {}).get('_IMAGE_TAG')}"
    match = next((item for item in build.get("results", {}).get("images", [])
                  if item.get("name") == expected_name and item.get("digest") == digest), None)
    if match is None:
        raise ValueError("Cloud Build result does not contain the exact Artifact Registry digest")


def verify_artifact_provenance(payload, *, image_uri, digest, build_id, project_id, project_number, region,
                               source_sha, source_archive_sha256, source_uri):
    summary = payload.get("image_summary", {})
    if summary.get("digest") != digest:
        raise ValueError("Artifact Registry returned a different image digest")
    if summary.get("fully_qualified_digest") != f"{image_uri}@{digest}":
        raise ValueError("Artifact Registry digest reference does not match the candidate")
    build_uri = (f"https://cloudbuild.googleapis.com/v1/projects/{project_number}/"
                 f"locations/{region}/builds/{build_id}")
    provenance = payload.get("provenance_summary", {}).get("provenance", [])
    for record in provenance:
        statement = (record.get("build", {}).get("inTotoSlsaProvenanceV1") or
                     record.get("build", {}).get("intotoStatement") or {})
        predicate = statement.get("predicate", {})
        invocation = predicate.get("buildDefinition", {}).get("buildInvocationID")
        invocation = invocation or predicate.get("runDetails", {}).get("metadata", {}).get("invocationId")
        invocation = invocation or predicate.get("buildDefinition", {}).get("externalParameters", {}).get("buildInvocationID")
        invocation = invocation or statement.get("slsaProvenance", {}).get("metadata", {}).get("buildInvocationId")
        subject = statement.get("subject", [])
        subject_matches = any(row.get("digest", {}).get("sha256") == digest.removeprefix("sha256:")
                              for row in subject)
        envelope = record.get("envelope", {})
        signed_build = (statement.get("slsaProvenance", {}).get("recipe", {}).get("arguments") or
                        predicate.get("buildDefinition", {}).get("externalParameters") or {})
        substitutions = signed_build.get("substitutions", {})
        dependencies = predicate.get("buildDefinition", {}).get("resolvedDependencies", [])
        source_material_matches = any(
            (item.get("uri") == source_uri or item.get("uri", "").startswith(source_uri + "#"))
            and item.get("digest", {}).get("sha256") == source_archive_sha256
            for item in dependencies
        )
        source_matches = (substitutions.get("_SOURCE_SHA") == source_sha and
                          substitutions.get("_SOURCE_ARCHIVE_SHA256") == source_archive_sha256 and
                          source_material_matches)
        resource_name = signed_build.get("name", "")
        invocation_matches = (invocation == build_uri or
                              (invocation == build_id and resource_name ==
                               f"projects/{project_number}/locations/{region}/builds/{build_id}"))
        if (invocation_matches and subject_matches and source_matches and
                envelope.get("payload") and envelope.get("signatures")):
            return record
    raise ValueError("No signed Cloud Build provenance matched the exact digest and build ID")


def validate_candidate_manifest(manifest):
    if not isinstance(manifest, dict):
        raise ValueError("release candidate manifest is not an object")
    if not SHA_RE.fullmatch(manifest.get("source_sha", "")):
        raise ValueError("candidate manifest has no full application source SHA")
    if not SHA_RE.fullmatch(manifest.get("schema_baseline_sha", "")):
        raise ValueError("candidate manifest has no full schema baseline SHA")
    if not HEX_RE.fullmatch(manifest.get("source_archive_sha256", "")):
        raise ValueError("candidate manifest has no source archive hash")
    if not DIGEST_RE.fullmatch(manifest.get("image_digest", "")):
        raise ValueError("candidate manifest has no immutable image digest")
    if not manifest.get("build_id") or not manifest.get("image_uri"):
        raise ValueError("candidate manifest has no Cloud Build or image identity")
    if manifest.get("provenance_verified") is not True:
        raise ValueError("candidate manifest provenance was not verified")
    return manifest


def verify_human_authorization(pr, *, allowed_actor_id, commit_sha, source_sha):
    """Accept only the named human's merge of the exact, fresh candidate commit."""
    if not isinstance(pr, dict) or not pr.get("merged_at"):
        raise ValueError("candidate has not been merged by a human")
    merger = pr.get("merged_by") or {}
    if merger.get("type") != "User" or str(merger.get("id", "")) != str(allowed_actor_id):
        raise ValueError("candidate merge was not performed by the authorized human")
    if pr.get("base", {}).get("ref") != "main":
        raise ValueError("candidate was not merged to main")
    if pr.get("merge_commit_sha") != commit_sha:
        raise ValueError("candidate merge commit does not match the promotion event")
    if pr.get("head", {}).get("repo", {}).get("full_name") != pr.get("base", {}).get("repo", {}).get("full_name"):
        raise ValueError("candidate PR head repository does not match the private application repository")
    parents = pr.get("merge_commit_parents")
    if parents is not None and (len(parents) != 1 or parents[0] != source_sha):
        raise ValueError("candidate is stale or the merge commit has unexpected parents")
    merged_at = pr.get("merged_at")
    try:
        datetime.fromisoformat(merged_at.replace("Z", "+00:00"))
    except (AttributeError, ValueError):
        raise ValueError("candidate has an invalid merge timestamp")
    return pr


def check_emergency_stop(value):
    if str(value).strip().lower() in {"1", "true", "yes", "on"}:
        raise ValueError("emergency stop is active; promotion is disabled")


def verify_freshness(source_sha, main_first_parent_sha):
    if source_sha != main_first_parent_sha:
        raise ValueError("candidate is stale: main advanced after the exact source commit was selected")


def reject_duplicate_candidate(*, existing_branch, existing_image_revisions, image):
    if existing_branch:
        raise ValueError("a release candidate already exists for this application commit")
    if image in existing_image_revisions:
        raise ValueError("this exact image digest already has a Cloud Run revision")


def load_json(path):
    return json.loads(pathlib.Path(path).read_text(encoding="utf-8"))


def restore_traffic(run, prior_traffic, service, project, region):
    routes = ",".join(f"{row['revisionName']}={row.get('percent', 0)}" for row in prior_traffic
                      if row.get("revisionName"))
    if routes:
        run(["gcloud", "run", "services", "update-traffic", service, "--project", project,
             "--region", region, f"--to-revisions={routes}", "--quiet"], capture=False, timeout=600)
    else:
        run(["gcloud", "run", "services", "update-traffic", service, "--project", project,
             "--region", region, "--to-latest=0", "--quiet"], capture=False, timeout=600)
