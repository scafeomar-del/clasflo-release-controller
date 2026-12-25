#!/usr/bin/env python3
"""Small, fail-closed helpers shared by the reusable release workflows."""

import base64
import binascii
import hashlib
import io
import json
import math
import os
import pathlib
import re
import subprocess
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from datetime import datetime

SHA_RE = re.compile(r"^[0-9a-f]{40}$")
DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
HEX_RE = re.compile(r"^[0-9a-f]{64}$")
MIGRATIONS_DIR = "supabase/migrations/"
MIGRATION_EVIDENCE_WORKFLOW = ".github/workflows/fortune-frenzy-migration-verification.yml"
MIGRATION_EVIDENCE_ARTIFACT_PREFIX = "fortune-frenzy-schema-evidence-"
MIGRATION_REPORT_ARTIFACT_PREFIX = "fortune-frenzy-migration-verification-"
MAX_EVIDENCE_ARCHIVE_BYTES = 20 * 1024 * 1024
MAX_SAFE_INTEGER = (1 << 53) - 1
RELEASE_WORKFLOW_PIN_FILES = {
    ".github/workflows/prepare-release-candidate.yml",
    ".github/workflows/promote-release-candidate.yml",
    ".github/workflows/prepare-production-release-candidate.yml",
    ".github/workflows/promote-production-release.yml",
    ".github/workflows/clasflo-cloud-run-release.yml",
}
PRODUCTION_RECOVERY_SUPPORT_PATHS = {
    ".github/workflows/production-release-concurrency-acceptance.yml",
    "scripts/cloud_run_release_test.py",
    "scripts/release_workflow_compatibility_test.py",
    "scripts/validate-github-actions-workflows.rb",
}

# One reviewed production handoff: the existing candidate and its original
# manifest approval remain authoritative while the deployment checkout gains
# complete Git history and the verifier pin advances to this reviewed code.
PRODUCTION_CHECKOUT_HANDOFF = {
    "source_sha": "c0ebda9c79bad7b038ca34bca6b30bd05db8ab73",
    "manifest_commit_sha": "af33d042daf5d5a1745495f4f7063f7adf8941c4",
    "previous_controller_sha": "1f3bb4c8333f495e5bed33c3893e5737c70b5a10",
}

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


def fetch_merged_pr_for_commit(repo_full_name, commit_sha, gh_api):
    """Fetch the full merged PR after resolving its commit association.

    GitHub's commit-to-pulls endpoint omits merged_by. The full pull request
    endpoint provides the merger identity required for human authorization.
    """
    if not isinstance(repo_full_name, str) or repo_full_name.count("/") != 1:
        raise ValueError("promotion repository identity is invalid")
    if not SHA_RE.fullmatch(commit_sha or ""):
        raise ValueError("promotion commit must be a full SHA")
    associated = gh_api(f"repos/{repo_full_name}/commits/{commit_sha}/pulls")
    if not isinstance(associated, list):
        raise ValueError("commit-to-PR lookup returned an invalid response")
    matches = [pr for pr in associated
               if isinstance(pr, dict) and pr.get("merged_at")
               and pr.get("merge_commit_sha") == commit_sha
               and pr.get("base", {}).get("ref") == "main"]
    if len(matches) != 1:
        raise ValueError("promotion commit is not associated with exactly one merged candidate PR")
    number = matches[0].get("number")
    if not isinstance(number, int) or number < 1:
        raise ValueError("associated candidate PR number is invalid")
    pr = gh_api(f"repos/{repo_full_name}/pulls/{number}")
    if (not isinstance(pr, dict) or pr.get("number") != number
            or pr.get("merge_commit_sha") != commit_sha or not pr.get("merged_at")
            or pr.get("base", {}).get("ref") != "main"):
        raise ValueError("full candidate PR record does not match the promotion commit")
    return pr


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


def normalize_artifact_digest(value):
    if isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value):
        return "sha256:" + value
    if isinstance(value, str) and re.fullmatch(r"sha256:[0-9a-f]{64}", value):
        return value
    return None


def git_blob_sha256(commit_sha, path, repo_root):
    if not SHA_RE.fullmatch(commit_sha or "") or not isinstance(path, str) or path.startswith("/"):
        raise ValueError("candidate source identity is invalid")
    blob = run_git(repo_root, "show", f"{commit_sha}:{path}").stdout
    return hashlib.sha256(blob).hexdigest()


def verified_source_file_sha256(commit_sha, path, repo_root, token, repo_full_name):
    """Hash a prior PR source file via GitHub when squash merging omitted its Git object."""
    try:
        return git_blob_sha256(commit_sha, path, repo_root)
    except subprocess.CalledProcessError:
        if not token or not repo_full_name:
            raise ValueError("prior migration source is unavailable for workflow identity verification")
    encoded_path = urllib.parse.quote(path, safe="/")
    encoded_ref = urllib.parse.quote(commit_sha, safe="")
    payload = _github_get_json(
        f"https://api.github.com/repos/{repo_full_name}/contents/{encoded_path}?ref={encoded_ref}",
        token)
    if payload.get("encoding") != "base64" or not isinstance(payload.get("content"), str):
        raise ValueError("GitHub did not return the exact prior migration workflow source")
    try:
        source = base64.b64decode(payload["content"], validate=False)
    except (ValueError, base64.binascii.Error) as exc:
        raise ValueError("GitHub returned an invalid prior migration workflow source") from exc
    if len(source) > 2 * 1024 * 1024:
        raise ValueError("prior migration workflow source exceeds the configured size limit")
    return hashlib.sha256(source).hexdigest()


def schema_check(baseline_sha, candidate_sha, repo_root, evidence=None,
                 github_token=None, repo_full_name=None, *,
                 expected_repository_id=None, expected_actor_id=None,
                 trusted_production_baseline=None,
                 trusted_controller_sha=None):
    try:
        changes = migration_changes(baseline_sha, candidate_sha, repo_root)
        from ui_only_evidence import is_candidate, is_wrapper, build_wrapper, verify_reuse
        if is_wrapper(evidence) or (evidence is None and is_candidate(
                baseline_sha, candidate_sha, repo_root, trusted_production_baseline,
                trusted_controller_sha)):
            if evidence is None:
                evidence = build_wrapper(baseline_sha, candidate_sha, repo_root,
                                         trusted_production_baseline, trusted_controller_sha)
            verified = verify_reuse(
                evidence, changes, baseline_sha, candidate_sha, repo_root,
                github_token, repo_full_name, expected_repository_id,
                expected_actor_id, trusted_production_baseline, trusted_controller_sha)
            return {"compatible": True, "baseline_sha": baseline_sha,
                    "candidate_sha": candidate_sha, "migration_changes": changes,
                    "verified_migrations": verified}
        if not changes:
            return {"compatible": True, "baseline_sha": baseline_sha,
                    "candidate_sha": candidate_sha, "migration_changes": [],
                    "verified_migrations": []}
        if (evidence is None and expected_repository_id is not None
                and expected_actor_id is not None):
            evidence = discover_schema_evidence(
                candidate_sha, repo_root, github_token, repo_full_name,
                expected_repository_id=expected_repository_id,
                expected_actor_id=expected_actor_id,
            )
        verified = verify_schema_evidence(
            changes, candidate_sha, repo_root, evidence,
            github_token=github_token, repo_full_name=repo_full_name,
            expected_repository_id=expected_repository_id,
            expected_actor_id=expected_actor_id,
            baseline_sha=baseline_sha,
            trusted_production_baseline=trusted_production_baseline,
            trusted_controller_sha=trusted_controller_sha,
        )
        return {"compatible": True, "baseline_sha": baseline_sha,
                "candidate_sha": candidate_sha, "migration_changes": changes,
                "verified_migrations": verified}
    except Exception as exc:
        import sys
        print(f"Schema evidence verification failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        raise


def configured_production_baseline(env=None):
    """Load the protected project and baseline hashes for production checks."""
    env = os.environ if env is None else env
    if env.get("CANDIDATE_ENVIRONMENT", "isolated") != "production":
        return None
    values = {
        "project_ref": env.get("TRUSTED_PRODUCTION_PROJECT_REF", ""),
        "schema_fingerprint_sha256": env.get("TRUSTED_PRODUCTION_SCHEMA_FINGERPRINT_SHA256", ""),
        "migration_ledger_sha256": env.get("TRUSTED_PRODUCTION_MIGRATION_LEDGER_SHA256", ""),
    }
    if (not values["project_ref"]
            or not HEX_RE.fullmatch(values["schema_fingerprint_sha256"])
            or not HEX_RE.fullmatch(values["migration_ledger_sha256"])):
        raise ValueError("trusted production schema baseline variables are missing or invalid")
    projection_pin = env.get("TRUSTED_PRODUCTION_PROJECTION_POLICY_SHA256", "")
    if projection_pin:
        if not HEX_RE.fullmatch(projection_pin):
            raise ValueError("trusted production projection policy hash is invalid")
        values["projection_policy_sha256"] = projection_pin
    return values


def validate_schema_result(schema, baseline_sha, candidate_sha, evidence):
    """Bind manifest migration changes to evidence verified against GitHub."""
    expected_keys = {
        "compatible", "baseline_sha", "candidate_sha", "migration_changes",
        "verified_migrations",
    }
    if not isinstance(schema, dict) or set(schema) != expected_keys:
        raise ValueError("candidate schema record has an unexpected structure")
    if (schema.get("compatible") is not True
            or schema.get("baseline_sha") != baseline_sha
            or schema.get("candidate_sha") != candidate_sha
            or not SHA_RE.fullmatch(baseline_sha or "")
            or not SHA_RE.fullmatch(candidate_sha or "")):
        raise ValueError("candidate schema record is not bound to the exact baseline and source")
    changes = schema.get("migration_changes")
    verified = schema.get("verified_migrations")
    if not isinstance(changes, list) or not isinstance(verified, list):
        raise ValueError("candidate schema migration records are invalid")
    if not changes:
        if verified or evidence is not None:
            raise ValueError("schema evidence was supplied without migration changes")
        return schema

    from ui_only_evidence import is_wrapper, unwrap_shape
    if is_wrapper(evidence):
        # The prior evidence retains its genuine source identity. Structural
        # validation unwraps only the reviewed format; schema_check above
        # independently reauthenticates it and the exact UI-only candidate.
        evidence = unwrap_shape(evidence, baseline_sha, candidate_sha)
    evidence_keys = {
        "independent_verification", "candidate_sha", "verified_migrations", "verification",
    }
    if not isinstance(evidence, dict) or not evidence_keys.issubset(evidence):
        raise ValueError("candidate schema changes have no complete independent evidence")
    evidence_source_sha = evidence.get("candidate_sha")
    if (evidence.get("independent_verification") is not True
            or not SHA_RE.fullmatch(evidence_source_sha or "")):
        raise ValueError("candidate schema evidence is not bound to an exact verified source")
    evidence_rows = evidence.get("verified_migrations")
    if (not isinstance(evidence_rows, list) or len(changes) != len(verified)
            or len(evidence_rows) < len(changes)):
        raise ValueError("candidate schema evidence is incomplete")
    evidence_by_path = {}
    for evidence_row in evidence_rows:
        if (not isinstance(evidence_row, dict)
                or set(evidence_row) != {"version", "name", "path", "source_commit", "sha256"}
                or not isinstance(evidence_row.get("path"), str)
                or evidence_row["path"] in evidence_by_path
                or evidence_row.get("source_commit") != evidence_source_sha
                or not SHA_RE.fullmatch(evidence_row.get("source_commit", ""))
                or not HEX_RE.fullmatch(evidence_row.get("sha256", ""))):
            raise ValueError("independent migration evidence contains an invalid source record")
        evidence_by_path[evidence_row["path"]] = evidence_row
    for change, result_row in zip(changes, verified):
        if (not isinstance(change, dict) or set(change) != {"status", "path"}
                or change.get("status") != "A"):
            raise ValueError("only new migration files can be represented as verified schema changes")
        match = re.fullmatch(r"supabase/migrations/(\d{14})_(.+)\.sql", change.get("path", ""))
        if not match:
            raise ValueError("candidate schema migration path is invalid")
        if (not isinstance(result_row, dict)
                or set(result_row) != {"path", "version", "name", "sha256"}
                or result_row.get("path") != change["path"]
                or result_row.get("version") != match.group(1)
                or result_row.get("name") != match.group(2)
                or not HEX_RE.fullmatch(result_row.get("sha256", ""))):
            raise ValueError("verified schema migration does not match its exact path and hash")
        evidence_row = evidence_by_path.get(change["path"])
        if (not isinstance(evidence_row, dict)
                or evidence_row.get("version") != result_row["version"]
                or evidence_row.get("name") != result_row["name"]
                or evidence_row.get("path") != result_row["path"]
                or evidence_row.get("source_commit") != evidence_source_sha
                or evidence_row.get("sha256") != result_row["sha256"]):
            raise ValueError("independent migration evidence does not match the verified candidate source")
    verification = evidence.get("verification")
    verification_keys = {
        "run_id", "head_sha", "run_attempt", "event", "workflow_id", "workflow_path",
        "repository_id", "actor_id", "artifact_id", "artifact_name", "artifact_digest",
    }
    if (not isinstance(verification, dict)
            or not verification_keys.issubset(verification)
            or verification.get("head_sha") != evidence_source_sha):
        raise ValueError("candidate schema evidence verification metadata is incomplete")
    if (type(verification.get("run_id")) is not int
            or type(verification.get("artifact_id")) is not int
            or type(verification.get("run_attempt")) is not int
            or type(verification.get("workflow_id")) is not int
            or not SHA_RE.fullmatch(verification.get("head_sha", ""))
            or normalize_artifact_digest(verification.get("artifact_digest")) is None
            or not all(isinstance(verification.get(key), str) and verification[key]
                       for key in ("event", "workflow_path", "artifact_name"))
            or not all(str(verification.get(key, "")).isdigit()
                       for key in ("repository_id", "actor_id"))):
        raise ValueError("candidate schema evidence verification metadata is invalid")
    return schema


def reverify_manifest_schema(manifest, *, repo_root, github_token, repo_full_name,
                             expected_repository_id, expected_actor_id,
                             trusted_production_baseline=None,
                             trusted_controller_sha=None):
    """Reauthenticate the migration test artifact and hashes immediately before promotion."""
    validate_candidate_manifest(manifest)
    baseline = manifest["schema_baseline_sha"]
    candidate = manifest["source_sha"]
    evidence = manifest["schema_evidence"]
    actual = schema_check(baseline, candidate, repo_root, evidence,
                          github_token=github_token, repo_full_name=repo_full_name,
                          expected_repository_id=expected_repository_id,
                          expected_actor_id=expected_actor_id,
                          trusted_production_baseline=trusted_production_baseline,
                          trusted_controller_sha=trusted_controller_sha)
    validate_schema_result(actual, baseline, candidate, evidence)
    if actual != manifest["schema"]:
        raise ValueError("candidate schema evidence does not match the exact approved source")
    return actual


def _github_get_json(url, token):
    request = urllib.request.Request(
        url, headers={"Authorization": f"Bearer {token}",
                      "Accept": "application/vnd.github+json",
                      "X-GitHub-Api-Version": "2022-11-28"})
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return json.loads(response.read())
    except urllib.error.HTTPError as exc:
        host = urllib.parse.urlsplit(exc.geturl()).hostname or "unknown host"
        path = urllib.parse.urlsplit(exc.geturl()).path
        raise ValueError(f"GitHub migration evidence request failed: HTTP {exc.code} from {host}{path}") from exc


def _github_get_bytes(url, token, *, max_bytes=MAX_EVIDENCE_ARCHIVE_BYTES):
    request = urllib.request.Request(
        url, headers={"Authorization": f"Bearer {token}",
                      "Accept": "application/vnd.github+json",
                      "X-GitHub-Api-Version": "2022-11-28"})
    opener = urllib.request.build_opener(_StripAuthorizationRedirect)
    try:
        with opener.open(request, timeout=60) as response:
            payload = response.read(max_bytes + 1)
    except urllib.error.HTTPError as exc:
        host = urllib.parse.urlsplit(exc.geturl()).hostname or "unknown host"
        path = urllib.parse.urlsplit(exc.geturl()).path
        raise ValueError(f"GitHub evidence artifact download failed: HTTP {exc.code} from {host}{path}") from exc
    if len(payload) > max_bytes:
        raise ValueError("GitHub evidence artifact exceeds the configured size limit")
    return payload


def _read_single_artifact_file(archive_bytes, expected_name):
    try:
        with zipfile.ZipFile(io.BytesIO(archive_bytes)) as archive:
            files = [entry for entry in archive.infolist()
                     if not entry.is_dir() and entry.filename == expected_name]
            if len(files) != 1 or len(archive.infolist()) > 20:
                raise ValueError("schema evidence archive does not contain one unique manifest")
            entry = files[0]
            if entry.file_size > 2 * 1024 * 1024:
                raise ValueError("schema evidence manifest exceeds the configured size limit")
            return archive.read(entry).decode("utf-8")
    except (zipfile.BadZipFile, UnicodeDecodeError) as exc:
        raise ValueError("schema evidence artifact is invalid") from exc


def _merged_main_pr(run, token, repo_full_name, expected_repository_id):
    branch = run.get("head_branch", "")
    if not re.fullmatch(r"[A-Za-z0-9._/-]{1,200}", branch) or ".." in branch.split("/"):
        return False
    owner = repo_full_name.split("/", 1)[0]
    head = urllib.parse.quote(f"{owner}:{branch}", safe="")
    prs = _github_get_json(
        f"https://api.github.com/repos/{repo_full_name}/pulls?head={head}&state=all&per_page=100",
        token)
    return any(
        pr.get("merged_at")
        and pr.get("head", {}).get("sha") == run.get("head_sha")
        and pr.get("base", {}).get("ref") == "main"
        and str(pr.get("base", {}).get("repo", {}).get("id", "")) == str(expected_repository_id)
        and str(pr.get("head", {}).get("repo", {}).get("id", "")) == str(expected_repository_id)
        for pr in prs if isinstance(pr, dict)
    )


def discover_schema_evidence(candidate_sha, repo_root, token, repo_full_name, *,
                             expected_repository_id, expected_actor_id):
    """Fetch evidence from a trusted run whose migration SQL is unchanged in the candidate."""
    if (not token or not repo_full_name or "/" not in repo_full_name
            or not str(expected_repository_id).isdigit()
            or not str(expected_actor_id).isdigit()
            or not SHA_RE.fullmatch(candidate_sha or "")):
        raise ValueError("automatic schema evidence discovery is missing its trusted GitHub policy")
    api = "https://api.github.com"
    workflow = _github_get_json(
        f"{api}/repos/{repo_full_name}/actions/workflows/{MIGRATION_EVIDENCE_WORKFLOW.rsplit('/', 1)[-1]}", token)
    workflow_id = workflow.get("id")
    if (type(workflow_id) is not int or workflow.get("path") != MIGRATION_EVIDENCE_WORKFLOW
            or workflow.get("state") != "active"):
        raise ValueError("the configured migration evidence workflow is missing or inactive")
    # GitHub's workflow-run `status=completed` filter can omit a run that the
    # direct run endpoint reports as completed/success. Fetch the bounded recent
    # set and keep completion, conclusion, actor, repository, branch, event,
    # workflow identity, source hash, and artifact checks below authoritative.
    runs = _github_get_json(
        f"{api}/repos/{repo_full_name}/actions/workflows/{workflow_id}/runs"
        "?per_page=100", token).get("workflow_runs", [])

    def exact_or_reviewed_main_run(run):
        event = run.get("event")
        if event == "workflow_dispatch":
            return run.get("head_sha") == candidate_sha and run.get("head_branch") == "main"
        return event == "pull_request" and _merged_main_pr(
            run, token, repo_full_name, expected_repository_id)

    def has_same_workflow_source(run):
        source_sha = run.get("head_sha", "")
        if not SHA_RE.fullmatch(source_sha):
            return False
        try:
            return (verified_source_file_sha256(
                        source_sha, MIGRATION_EVIDENCE_WORKFLOW, repo_root, token, repo_full_name)
                    == git_blob_sha256(candidate_sha, MIGRATION_EVIDENCE_WORKFLOW, repo_root))
        except (subprocess.CalledProcessError, ValueError):
            return False

    matching = [run for run in runs if
                run.get("status") == "completed"
                and run.get("conclusion") == "success"
                and run.get("workflow_id") == workflow_id
                and run.get("path") == MIGRATION_EVIDENCE_WORKFLOW
                and str((run.get("repository") or {}).get("id", "")) == str(expected_repository_id)
                and str((run.get("actor") or {}).get("id", "")) == str(expected_actor_id)
                and exact_or_reviewed_main_run(run)
                and has_same_workflow_source(run)]
    if not matching:
        raise ValueError("no successful trusted migration verification run exists for this exact source SHA")
    matching.sort(key=lambda row: (row.get("run_number", 0), row.get("run_attempt", 0)), reverse=True)
    run = matching[0]
    artifacts = _github_get_json(
        f"{api}/repos/{repo_full_name}/actions/runs/{run['id']}/artifacts?per_page=100", token
    ).get("artifacts", [])
    expected_name = f"{MIGRATION_EVIDENCE_ARTIFACT_PREFIX}{run['id']}"
    candidates = [row for row in artifacts if row.get("name") == expected_name]
    if (len(candidates) != 1 or candidates[0].get("expired") is not False
            or not re.fullmatch(r"sha256:[0-9a-f]{64}", candidates[0].get("digest") or "")):
        raise ValueError("the trusted run has no unique, retained schema evidence artifact")
    artifact = candidates[0]
    payload = _github_get_bytes(
        f"{api}/repos/{repo_full_name}/actions/artifacts/{artifact['id']}/zip", token)
    if "sha256:" + hashlib.sha256(payload).hexdigest() != artifact["digest"]:
        raise ValueError("schema evidence artifact digest does not match GitHub")
    manifest = json.loads(_read_single_artifact_file(payload, "fortune-frenzy-evidence.json"))
    verification = manifest.get("verification") if isinstance(manifest, dict) else None
    if not isinstance(verification, dict):
        raise ValueError("schema evidence artifact has no authenticated run metadata")
    expected = {
        "run_id": run["id"], "run_attempt": run.get("run_attempt"),
        "head_sha": run["head_sha"], "workflow_id": workflow_id,
        "workflow_path": MIGRATION_EVIDENCE_WORKFLOW,
        "event": run["event"], "repository_id": str(expected_repository_id),
        "actor_id": str(expected_actor_id),
    }
    for key, value in expected.items():
        actual = verification.get(key)
        if (str(actual) != str(value) if key in {"repository_id", "actor_id"}
                else actual != value):
            raise ValueError(f"schema evidence manifest does not match its trusted run: {key}")
    return manifest


class _StripAuthorizationRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, message, headers, new_url):
        redirected = super().redirect_request(request, fp, code, message, headers, new_url)
        old_host = urllib.parse.urlsplit(request.full_url).hostname
        new_host = urllib.parse.urlsplit(new_url).hostname
        if redirected is not None and old_host != new_host:
            for key in list(redirected.headers):
                if key.lower() == "authorization":
                    redirected.remove_header(key)
            for key in list(redirected.unredirected_hdrs):
                if key.lower() == "authorization":
                    redirected.remove_header(key)
        return redirected


def _verify_migration_test_run(evidence, token, repo_full_name, expected_hashes, *,
                              expected_repository_id, expected_actor_id):
    if not token or not repo_full_name or "/" not in repo_full_name:
        raise ValueError("schema evidence cannot be authenticated without read-only GitHub access")
    verification = evidence.get("verification")
    if not isinstance(verification, dict):
        raise ValueError("schema evidence is missing its focused GitHub verification run")
    run_id = verification.get("run_id")
    artifact_id = verification.get("artifact_id")
    run_head_sha = verification.get("head_sha")
    artifact_digest = normalize_artifact_digest(verification.get("artifact_digest"))
    if (not isinstance(run_id, int) or not isinstance(artifact_id, int)
            or not SHA_RE.fullmatch(run_head_sha or "")
            or artifact_digest is None):
        raise ValueError("schema evidence has invalid run or artifact identifiers")
    api = "https://api.github.com"
    run = _github_get_json(
        f"{api}/repos/{repo_full_name}/actions/runs/{run_id}", token)
    expected = {
        "id": run_id, "head_sha": run_head_sha, "status": "completed",
        "conclusion": "success", "run_attempt": verification.get("run_attempt"),
        "event": verification.get("event"),
        "workflow_id": verification.get("workflow_id"),
        "path": MIGRATION_EVIDENCE_WORKFLOW,
    }
    for key, value in expected.items():
        if value is None or run.get(key) != value:
            raise ValueError(f"migration verification run does not match: {key}")
    if (run.get("event") == "workflow_dispatch" and run.get("head_branch") != "main"):
        raise ValueError("migration verification dispatch did not run on main")
    if run.get("event") == "pull_request":
        if not _merged_main_pr(run, token, repo_full_name, expected_repository_id):
            raise ValueError("migration verification pull request is not from the trusted repository into main")
    elif run.get("event") != "workflow_dispatch":
        raise ValueError("migration verification used an unsupported event")
    repository_id = str(run.get("repository", {}).get("id", ""))
    actor_id = str(run.get("actor", {}).get("id", ""))
    if (repository_id != str(expected_repository_id if expected_repository_id is not None
                             else verification.get("repository_id"))
            or repository_id != str(verification.get("repository_id"))):
        raise ValueError("migration verification run came from a different repository")
    if (actor_id != str(expected_actor_id if expected_actor_id is not None
                        else verification.get("actor_id"))
            or actor_id != str(verification.get("actor_id"))):
        raise ValueError("migration verification run came from an unexpected actor")
    artifacts = _github_get_json(
        f"{api}/repos/{repo_full_name}/actions/runs/{run_id}/artifacts?per_page=100",
        token).get("artifacts", [])
    artifact = next((row for row in artifacts if row.get("id") == artifact_id), None)
    if (not artifact or artifact.get("expired") is not False
            or artifact.get("digest") != artifact_digest
            or artifact.get("name") != verification.get("artifact_name")
            or artifact.get("name") != f"{MIGRATION_REPORT_ARTIFACT_PREFIX}{run_id}"):
        raise ValueError("migration verification artifact is missing, expired, or substituted")
    archive_bytes = _github_get_bytes(
        f"{api}/repos/{repo_full_name}/actions/artifacts/{artifact_id}/zip", token)
    if "sha256:" + hashlib.sha256(archive_bytes).hexdigest() != artifact_digest:
        raise ValueError("migration verification artifact digest does not match GitHub")
    try:
        with zipfile.ZipFile(io.BytesIO(archive_bytes)) as archive:
            reports = [entry for entry in archive.infolist()
                       if not entry.is_dir() and
                       (entry.filename.endswith("/migration-verification.txt")
                        or entry.filename == "migration-verification.txt")]
            if len(reports) != 1:
                raise ValueError("focused verification artifact has no unique migration report")
            if len(archive.infolist()) > 20 or reports[0].file_size > 2 * 1024 * 1024:
                raise ValueError("focused verification artifact exceeds the configured size limits")
            report = archive.read(reports[0]).decode("utf-8")
    except (zipfile.BadZipFile, UnicodeDecodeError) as exc:
        raise ValueError("focused verification artifact is invalid") from exc
    reported_hashes = re.findall(
        r"^Applied candidate SQL: ([0-9a-f]{64})$", report, flags=re.MULTILINE)
    if sorted(reported_hashes) != sorted(expected_hashes):
        raise ValueError("focused migration report hashes differ from the exact candidate commit")


def verify_schema_evidence(changes, candidate_sha, repo_root, evidence,
                           github_token=None, repo_full_name=None, *,
                           expected_repository_id=None, expected_actor_id=None,
                           baseline_sha=None, trusted_production_baseline=None,
                           trusted_controller_sha=None):
    if not isinstance(evidence, dict) or evidence.get("independent_verification") is not True:
        raise ValueError("schema changes need independently verified migration evidence")
    evidence_source_sha = evidence.get("candidate_sha")
    if not SHA_RE.fullmatch(evidence_source_sha or ""):
        raise ValueError("schema evidence is not bound to an exact source commit")
    verification = evidence.get("verification")
    if not isinstance(verification, dict) or verification.get("head_sha") != evidence_source_sha:
        raise ValueError("migration verification run is not tied to its exact evidence source")
    if (verified_source_file_sha256(evidence_source_sha, MIGRATION_EVIDENCE_WORKFLOW,
                                    repo_root, github_token, repo_full_name)
            != git_blob_sha256(candidate_sha, MIGRATION_EVIDENCE_WORKFLOW, repo_root)):
        raise ValueError("migration evidence workflow changed after its verification run")
    records = evidence.get("verified_migrations")
    if not isinstance(records, list):
        raise ValueError("schema evidence is missing exact candidate migration records")
    by_path = {}
    for row in records:
        if not isinstance(row, dict):
            raise ValueError("schema evidence has a malformed source record")
        path = row.get("path")
        digest = row.get("sha256")
        if not isinstance(path, str) or path in by_path:
            raise ValueError("schema evidence has a duplicate or invalid source path")
        if row.get("source_commit") != evidence_source_sha:
            raise ValueError("schema evidence source commit differs from the approved candidate")
        if not SHA_RE.fullmatch(row.get("source_commit", "")):
            raise ValueError("schema evidence does not pin an exact source commit")
        if not isinstance(digest, str) or not HEX_RE.fullmatch(digest):
            raise ValueError("schema evidence has an invalid source hash")
        match = re.fullmatch(r"supabase/migrations/(\d{14})_(.+)\.sql", path)
        if not match or row.get("version") != match.group(1) or row.get("name") != match.group(2):
            raise ValueError("schema evidence migration identity does not match its exact path")
        actual_digest = candidate_file_sha256(candidate_sha, path, repo_root)
        if actual_digest != digest:
            raise ValueError(f"candidate migration hash differs from verified source: {path}")
        by_path[path] = (row.get("version"), row.get("name"), digest)
    verified = []
    expected_hashes = [row[2] for row in by_path.values()]
    for change in changes:
        if change["status"] != "A":
            raise ValueError("only new migration files may use focused schema evidence")
        row = by_path.get(change["path"])
        if row is None:
            raise ValueError(f"migration lacks independently verified mapping: {change['path']}")
        version, name, expected_digest = row
        match = re.fullmatch(r"supabase/migrations/(\d{14})_(.+)\.sql",
                             change["path"])
        if not match or version != match.group(1) or name != match.group(2):
            raise ValueError("schema evidence migration identity does not match its exact path")
        verified.append({"path": change["path"], "version": version,
                         "name": name, "sha256": expected_digest})
    _verify_migration_test_run(
        evidence, github_token, repo_full_name, expected_hashes,
        expected_repository_id=expected_repository_id,
        expected_actor_id=expected_actor_id)
    if trusted_production_baseline is not None:
        from production_evidence import validate_production_evidence
        production = evidence.get("production_compatible_rehearsal")
        expected_changes = [
            {"status": change["status"], "path": change["path"],
             "sha256": candidate_file_sha256(candidate_sha, change["path"], repo_root)}
            for change in changes
        ]
        validate_production_evidence(
            production, baseline_sha=baseline_sha, candidate_sha=candidate_sha,
            expected_project_ref=trusted_production_baseline.get("project_ref"),
            expected_fingerprint_sha256=trusted_production_baseline.get("schema_fingerprint_sha256"),
            expected_ledger_sha256=trusted_production_baseline.get("migration_ledger_sha256"),
            changes=expected_changes, repo_root=repo_root,
            github_token=github_token, repo_full_name=repo_full_name,
            expected_repository_id=expected_repository_id,
            expected_actor_id=expected_actor_id,
            trusted_controller_sha=trusted_controller_sha,
            trusted_projection_policy_sha256=trusted_production_baseline.get("projection_policy_sha256"),
        )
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
    source = urllib.parse.urlsplit(source_uri)
    tag = build.get("substitutions", {}).get("_IMAGE_TAG", "")
    expected_source_path = f"release-candidates/{source_sha}/{tag}.tar.gz"
    if source.scheme != "gs" or not source.netloc or source.path.lstrip("/") != expected_source_path:
        raise ValueError("candidate source URI is not the exact archive for this commit and build tag")
    staged_prefix = f"cloud-build-staging/{source_sha}/{tag}/"
    is_cloud_build_staging_copy = (
        source.scheme == "gs" and storage.get("bucket") == source.netloc and
        storage.get("object", "").startswith(staged_prefix)
    )
    if actual_uri != source_uri and not is_cloud_build_staging_copy:
        raise ValueError("Cloud Build ran from a different source archive")
    resolved = build.get("sourceProvenance", {}).get("resolvedStorageSource") or {}
    if resolved and (resolved.get("bucket") != storage.get("bucket") or
                     resolved.get("object") != storage.get("object")):
        raise ValueError("Cloud Build source provenance references a different staged archive")
    provenance_hashes = build.get("sourceProvenance", {}).get("fileHashes", {})
    expected_archive_hashes = {
        base64.b64encode(bytes.fromhex(source_archive_sha256)).decode("ascii"),
        base64.urlsafe_b64encode(bytes.fromhex(source_archive_sha256)).decode("ascii"),
    }
    matching_hashes = [
        item for key, hashes in provenance_hashes.items()
        if key == actual_uri or key.startswith(actual_uri + "#")
        for item in hashes.get("fileHash", [])
    ]
    if not any(item.get("type") == "SHA256" and item.get("value") in expected_archive_hashes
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
    generation = storage.get("generation")
    return f"{actual_uri}#{generation}" if generation else actual_uri


def verify_artifact_provenance(payload, *, image_uri, digest, build_id, project_id, project_number, region,
                               source_sha, source_archive_sha256, source_uri,
                               resolved_source_uri=None, required_versions=None):
    summary = payload.get("image_summary", {})
    if summary.get("digest") != digest:
        raise ValueError("Artifact Registry returned a different image digest")
    if summary.get("fully_qualified_digest") != f"{image_uri}@{digest}":
        raise ValueError("Artifact Registry digest reference does not match the candidate")
    build_uris = {
        f"https://cloudbuild.googleapis.com/v1/projects/{project_number}/locations/{region}/builds/{build_id}",
        f"https://cloudbuild.googleapis.com/v1/projects/{project_id}/locations/{region}/builds/{build_id}",
    }
    build_resource_names = {
        f"projects/{project_number}/locations/{region}/builds/{build_id}",
        f"projects/{project_id}/locations/{region}/builds/{build_id}",
    }
    provenance = payload.get("provenance_summary", {}).get("provenance", [])
    if not isinstance(provenance, list) or not provenance:
        raise ValueError("Artifact Registry returned no signed Cloud Build provenance")
    valid_records = []
    for record in provenance:
        if not isinstance(record, dict):
            raise ValueError("Cloud Build provenance record has an unexpected structure")
        build = record.get("build")
        if not isinstance(build, dict):
            raise ValueError("Cloud Build provenance record is missing its build statement")
        v1 = build.get("inTotoSlsaProvenanceV1")
        legacy = build.get("intotoStatement")
        if (v1 is None) == (legacy is None):
            raise ValueError("Cloud Build provenance must contain exactly one supported statement")
        statement = v1 if v1 is not None else legacy
        if not isinstance(statement, dict):
            raise ValueError("Cloud Build provenance statement is malformed")
        if v1 is not None:
            predicate = statement.get("predicate")
            if (statement.get("predicateType") != "https://slsa.dev/provenance/v1"
                    or not isinstance(predicate, dict)
                    or set(predicate) != {"buildDefinition", "runDetails"}):
                raise ValueError("SLSA v1 provenance has an unexpected predicate structure")
            definition = predicate.get("buildDefinition")
            run_details = predicate.get("runDetails")
            if (not isinstance(definition, dict)
                    or set(definition) - {"buildType", "externalParameters", "internalParameters", "resolvedDependencies"}
                    or not isinstance(run_details, dict)
                    or set(run_details) - {"builder", "metadata", "byproducts"}):
                raise ValueError("SLSA v1 build definition or run details are malformed")
            if definition.get("buildType") != "https://cloud.google.com/build/gcb-buildtypes/google-worker/v1":
                raise ValueError("SLSA v1 provenance has an unexpected Cloud Build type")
            builder = run_details.get("builder")
            metadata = run_details.get("metadata")
            if (not isinstance(builder, dict)
                    or builder.get("id") != "https://cloudbuild.googleapis.com/GoogleHostedWorker"
                    or not isinstance(metadata, dict)):
                raise ValueError("SLSA v1 provenance has an untrusted builder identity")
            invocation = metadata.get("invocationId")
            substitutions = _cloud_build_v1_substitutions(
                definition.get("externalParameters"), resolved_source_uri=resolved_source_uri)
            dependencies = definition.get("resolvedDependencies", [])
            if not isinstance(dependencies, list):
                raise ValueError("SLSA v1 resolved dependencies are malformed")
        else:
            if statement.get("predicateType") != "https://slsa.dev/provenance/v0.1":
                raise ValueError("legacy Cloud Build provenance has an unexpected predicate type")
            slsa = statement.get("slsaProvenance")
            if not isinstance(slsa, dict):
                raise ValueError("legacy Cloud Build provenance is malformed")
            builder = slsa.get("builder")
            if not isinstance(builder, dict) or builder.get("id") != "https://cloudbuild.googleapis.com/GoogleHostedWorker@v0.3":
                raise ValueError("legacy Cloud Build provenance has an untrusted builder identity")
            invocation = slsa.get("metadata", {}).get("buildInvocationId")
            recipe = slsa.get("recipe", {})
            arguments = recipe.get("arguments", {})
            substitutions = arguments.get("substitutions", {}) if isinstance(arguments, dict) else None
            if not isinstance(substitutions, dict):
                raise ValueError("legacy Cloud Build provenance arguments are malformed")
            dependencies = slsa.get("materials", [])
            if not isinstance(dependencies, list):
                raise ValueError("legacy Cloud Build provenance materials are malformed")
        subject = statement.get("subject", [])
        if not isinstance(subject, list):
            raise ValueError("Cloud Build provenance subject is malformed")
        subject_matches = any(row.get("digest", {}).get("sha256") == digest.removeprefix("sha256:")
                              for row in subject if isinstance(row, dict))
        envelope = record.get("envelope", {})
        if (not isinstance(envelope, dict) or not envelope.get("payload")
                or not isinstance(envelope.get("signatures"), list) or not envelope["signatures"]):
            raise ValueError("Cloud Build provenance has no signed envelope")
        source_material_matches = any(
            isinstance(item, dict)
            and (item.get("uri") == resolved_source_uri if resolved_source_uri else
                 (item.get("uri") == source_uri
                  or (isinstance(item.get("uri"), str)
                      and item["uri"].startswith(source_uri + "#"))))
            and item.get("digest", {}).get("sha256") == source_archive_sha256
            for item in dependencies
        )
        source_matches = (substitutions.get("_SOURCE_SHA") == source_sha and
                          substitutions.get("_SOURCE_ARCHIVE_SHA256") == source_archive_sha256 and
                          source_material_matches)
        resource_name = (arguments.get("name", "") if v1 is None else substitutions.get("name", ""))
        invocation_matches = (invocation in build_uris or
                              (invocation == build_id and resource_name in build_resource_names))
        if invocation_matches and subject_matches and source_matches:
            valid_records.append(("v1" if v1 is not None else "v0.1", record))
    versions = [version for version, _ in valid_records]
    if not valid_records:
        raise ValueError("No signed Cloud Build provenance matched the exact digest and build ID")
    if len(versions) != len(set(versions)):
        raise ValueError("Cloud Build provenance has no unique matching signed statement")
    if required_versions is not None and set(versions) != set(required_versions):
        raise ValueError("Cloud Build provenance records did not independently match the expected build")
    return next((record for version, record in valid_records if version == "v1"),
                valid_records[0][1])


def _cloud_build_v1_substitutions(external_parameters, *, resolved_source_uri=None):
    """Read Cloud Build v1 substitutions from either documented config form."""
    if not isinstance(external_parameters, dict):
        raise ValueError("SLSA v1 external parameters are missing")
    allowed = {"buildConfig", "buildConfigSource", "substitutions", "gcsPath", "sourceToBuild",
               "requestedVerifyOption", "serviceAccount", "projectId"}
    if set(external_parameters) - allowed:
        raise ValueError("SLSA v1 external parameters contain unexpected fields")
    inline_present = "buildConfig" in external_parameters
    source_present = "buildConfigSource" in external_parameters
    if inline_present == source_present:
        raise ValueError("SLSA v1 must contain exactly one of buildConfig or buildConfigSource")
    external_substitutions = external_parameters.get("substitutions", {})
    if (not isinstance(external_substitutions, dict)
            or any(not isinstance(key, str) or not isinstance(value, str)
                   for key, value in external_substitutions.items())):
        raise ValueError("SLSA v1 external substitutions are malformed")
    if "gcsPath" in external_parameters:
        gcs_path = external_parameters["gcsPath"]
        generation = gcs_path.get("generation") if isinstance(gcs_path, dict) else None
        generation_is_safe_integer = (
            type(generation) is int and 1 <= generation <= MAX_SAFE_INTEGER
        )
        if type(generation) is float:
            generation_is_safe_integer = (
                math.isfinite(generation)
                and generation.is_integer()
                and 1 <= generation <= MAX_SAFE_INTEGER
                and int(generation) <= MAX_SAFE_INTEGER
                and float(int(generation)) == generation
            )
        if (not isinstance(gcs_path, dict)
                or set(gcs_path) - {"bucket", "object", "generation"}
                or not isinstance(gcs_path.get("bucket"), str) or not gcs_path["bucket"]
                or not isinstance(gcs_path.get("object"), str) or not gcs_path["object"]
                or not generation_is_safe_integer):
            raise ValueError("SLSA v1 gcsPath is malformed")
        if resolved_source_uri is not None:
            parsed_source = urllib.parse.urlsplit(resolved_source_uri)
            expected_object = parsed_source.path.lstrip("/")
            if (parsed_source.scheme != "gs" or parsed_source.query
                    or parsed_source.netloc != gcs_path["bucket"]
                    or expected_object != gcs_path["object"]
                    or parsed_source.fragment != str(int(generation))):
                raise ValueError("SLSA v1 gcsPath does not match the exact resolved source generation")
    if "sourceToBuild" in external_parameters:
        source_to_build = external_parameters["sourceToBuild"]
        if (not isinstance(source_to_build, dict)
                or set(source_to_build) - {"repository", "ref", "dir"}
                or not isinstance(source_to_build.get("repository"), str)
                or urllib.parse.urlsplit(source_to_build["repository"]).scheme != "https"
                or not urllib.parse.urlsplit(source_to_build["repository"]).hostname
                or not isinstance(source_to_build.get("ref"), str) or not source_to_build["ref"]
                or ("dir" in source_to_build and not isinstance(source_to_build["dir"], str))):
            raise ValueError("SLSA v1 sourceToBuild is malformed")
    config_substitutions = {}
    if inline_present:
        encoded = external_parameters.get("buildConfig")
        if not isinstance(encoded, str) or not encoded:
            raise ValueError("SLSA v1 inline buildConfig is missing")
        try:
            raw = base64.b64decode(encoded, validate=True)
            config = json.loads(raw.decode("utf-8"), object_pairs_hook=_reject_duplicate_json_keys)
        except (binascii.Error, UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            raise ValueError("SLSA v1 inline buildConfig is malformed") from exc
        allowed_config = {"steps", "options", "substitutions", "sourceProvenance", "images", "artifacts",
                          "availableSecrets", "logsBucket", "serviceAccount", "timeout", "queueTtl",
                          "tags", "secrets", "approvals", "results", "description"}
        if (not isinstance(config, dict) or set(config) - allowed_config
                or not isinstance(config.get("steps"), list) or not config["steps"]):
            raise ValueError("SLSA v1 inline buildConfig has an unexpected structure")
        config_substitutions = config.get("substitutions")
        if (not isinstance(config_substitutions, dict)
                or any(not isinstance(key, str) or not isinstance(value, str)
                       for key, value in config_substitutions.items())):
            raise ValueError("SLSA v1 inline buildConfig substitutions are malformed")
    else:
        source = external_parameters.get("buildConfigSource")
        if not isinstance(source, dict) or set(source) - {"repository", "ref", "path", "pathAutoDetect"}:
            raise ValueError("SLSA v1 buildConfigSource is malformed")
        repository = source.get("repository")
        parsed_repository = urllib.parse.urlsplit(repository) if isinstance(repository, str) else None
        ref = source.get("ref")
        path = source.get("path")
        path_auto = source.get("pathAutoDetect", False)
        if (parsed_repository is None or parsed_repository.scheme != "https"
                or not parsed_repository.hostname or parsed_repository.username or parsed_repository.password
                or not isinstance(ref, str) or not ref
                or (bool(path) == bool(path_auto))
                or (path and not isinstance(path, str)) or type(path_auto) is not bool):
            raise ValueError("SLSA v1 buildConfigSource is missing its repository, ref, or path")
        if path and (path.startswith("/") or ".." in path.split("/")):
            raise ValueError("SLSA v1 buildConfigSource path is unsafe")
    merged = dict(config_substitutions)
    for key, value in external_substitutions.items():
        if key in merged and merged[key] != value:
            raise ValueError("SLSA v1 external and build config substitutions do not match")
        merged[key] = value
    return merged


def _reject_duplicate_json_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def slsa_verifier_compatible_payload(payload, *, image_uri, digest, build_id, project_id, project_number,
                                     region, source_sha, source_archive_sha256, source_uri,
                                     resolved_source_uri=None):
    """Return the legacy signed statement accepted by the pinned CLI after full provenance validation.

    The pinned SLSA CLI rejects Cloud Build's documented SLSA v1 inline buildConfig form.
    This validates the complete v1+v0.1 pair first, then lets the CLI verify the same build's
    signed v0.1 envelope. The v1 record remains bound to the exact source and digest above.
    """
    verify_artifact_provenance(
        payload, image_uri=image_uri, digest=digest, build_id=build_id, project_id=project_id,
        project_number=project_number, region=region, source_sha=source_sha,
        source_archive_sha256=source_archive_sha256, source_uri=source_uri,
        resolved_source_uri=resolved_source_uri, required_versions={"v1", "v0.1"},
    )
    records = payload["provenance_summary"]["provenance"]
    v1 = [row for row in records if "inTotoSlsaProvenanceV1" in row.get("build", {})]
    legacy = [row for row in records if "intotoStatement" in row.get("build", {})]
    if len(v1) != 1 or len(legacy) != 1 or len(records) != 2:
        raise ValueError("pinned SLSA verifier requires one matching v1 and one legacy Cloud Build statement")
    compatible = dict(payload)
    compatible["provenance_summary"] = dict(payload["provenance_summary"])
    compatible["provenance_summary"]["provenance"] = legacy
    verify_artifact_provenance(
        compatible, image_uri=image_uri, digest=digest, build_id=build_id, project_id=project_id,
        project_number=project_number, region=region, source_sha=source_sha,
        source_archive_sha256=source_archive_sha256, source_uri=source_uri,
        resolved_source_uri=resolved_source_uri, required_versions={"v0.1"},
    )
    return compatible
    raise ValueError("No signed Cloud Build provenance matched the exact digest and build ID")


def select_build_record(builds, *, source_sha, source_archive_sha256,
                        image_tag=None, build_id=None):
    matches = [build for build in builds
               if (not build_id or build.get("id") == build_id) and
               build.get("substitutions", {}).get("_SOURCE_SHA") == source_sha and
               build.get("substitutions", {}).get("_SOURCE_ARCHIVE_SHA256") == source_archive_sha256 and
               (not image_tag or build.get("substitutions", {}).get("_IMAGE_TAG") == image_tag)]
    if len(matches) != 1:
        raise ValueError("Cloud Build list did not return exactly one matching submitted build")
    return matches[0]


def select_reusable_build(build, *, build_id, image_uri, source_sha, source_bucket):
    """Validate an already successful immutable build for metadata-only preparation."""
    if (not isinstance(build, dict) or build.get("id") != build_id
            or build.get("status") != "SUCCESS"
            or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", build_id or "")):
        raise ValueError("requested reusable Cloud Build is missing, unsuccessful, or mismatched")
    substitutions = build.get("substitutions")
    if not isinstance(substitutions, dict) or substitutions.get("_SOURCE_SHA") != source_sha:
        raise ValueError("reusable Cloud Build is not tied to the exact source commit")
    archive_hash = substitutions.get("_SOURCE_ARCHIVE_SHA256", "")
    tag = substitutions.get("_IMAGE_TAG", "")
    if (not re.fullmatch(r"[0-9a-f]{64}", archive_hash)
            or not re.fullmatch(rf"candidate-{source_sha[:12]}-[0-9]+-[0-9]+", tag)):
        raise ValueError("reusable Cloud Build has an invalid source archive or image tag")
    download_steps = [step for step in build.get("steps", [])
                      if isinstance(step, dict)
                      and step.get("name") == "gcr.io/cloud-builders/gsutil"
                      and step.get("args", [None, None])[-1:] == ["/workspace/source.tar.gz"]]
    if (len(download_steps) != 1 or len(download_steps[0].get("args", [])) != 3
            or download_steps[0]["args"][0] != "cp"):
        raise ValueError("reusable Cloud Build has no unique verified source archive input")
    source_uri = download_steps[0]["args"][1]
    expected_uri = f"gs://{source_bucket}/release-candidates/{source_sha}/{tag}.tar.gz"
    if source_uri != expected_uri:
        raise ValueError("reusable Cloud Build source archive is outside the exact candidate path")
    image_row = next((row for row in build.get("results", {}).get("images", [])
                      if isinstance(row, dict) and row.get("name") == f"{image_uri}:{tag}"), None)
    digest = image_row.get("digest") if isinstance(image_row, dict) else None
    if not isinstance(digest, str) or not DIGEST_RE.fullmatch(digest):
        raise ValueError("reusable Cloud Build has no immutable image digest")
    resolved_source_uri = verify_build_record(
        build, build_id=build_id, image_uri=image_uri, digest=digest,
        source_sha=source_sha, source_archive_sha256=archive_hash,
        source_uri=source_uri)
    return {"build_id": build_id, "source_uri": source_uri,
            "source_archive_sha256": archive_hash, "image_tag": tag,
            "image_digest": digest, "resolved_source_uri": resolved_source_uri}


def validate_candidate_manifest(manifest):
    if not isinstance(manifest, dict):
        raise ValueError("release candidate manifest is not an object")
    allowed_fields = {
        "format", "source_sha", "schema_baseline_sha", "schema", "schema_evidence", "source_uri",
        "source_archive_sha256", "image_uri", "image_digest", "build_id",
        "controller_sha", "promotion_controller_sha", "provenance_verified", "prepared_at_utc", "prepared_seconds",
    }
    if set(manifest) != allowed_fields:
        raise ValueError("candidate manifest fields do not match the immutable release metadata schema")
    if manifest.get("format") != "clasflo-release-candidate/v2":
        raise ValueError("candidate manifest format is unsupported")
    if not SHA_RE.fullmatch(manifest.get("source_sha", "")):
        raise ValueError("candidate manifest has no full application source SHA")
    if not SHA_RE.fullmatch(manifest.get("schema_baseline_sha", "")):
        raise ValueError("candidate manifest has no full schema baseline SHA")
    if not SHA_RE.fullmatch(manifest.get("controller_sha", "")):
        raise ValueError("candidate manifest has no full controller SHA")
    if not HEX_RE.fullmatch(manifest.get("source_archive_sha256", "")):
        raise ValueError("candidate manifest has no source archive hash")
    if not DIGEST_RE.fullmatch(manifest.get("image_digest", "")):
        raise ValueError("candidate manifest has no immutable image digest")
    if not SHA_RE.fullmatch(manifest.get("promotion_controller_sha", "")):
        raise ValueError("candidate manifest has no exact promotion controller SHA")
    if not manifest.get("build_id") or not manifest.get("image_uri"):
        raise ValueError("candidate manifest has no Cloud Build or image identity")
    if not isinstance(manifest.get("source_uri"), str) or not manifest["source_uri"].startswith("gs://"):
        raise ValueError("candidate manifest has no source archive URI")
    if manifest.get("provenance_verified") is not True:
        raise ValueError("candidate manifest provenance was not verified")
    schema = manifest.get("schema")
    validate_schema_result(schema, manifest["schema_baseline_sha"], manifest["source_sha"],
                           manifest["schema_evidence"])
    return manifest


def validate_candidate_pr_paths(paths, source_sha, *, environment="isolated"):
    """Require one manifest in the environment-specific candidate namespace."""
    directories = {
        "isolated": ".release/candidates",
        "production": ".release/production-candidates",
    }
    if environment not in directories:
        raise ValueError("candidate environment is not authorized")
    expected = f"{directories[environment]}/{source_sha}.json"
    if paths != [expected]:
        raise ValueError("candidate PR must contain only the exact immutable release manifest")
    return expected


def validate_recovery_pr_paths(paths, source_sha):
    """Require a recovery approval PR to change only its source-bound metadata file."""
    if not SHA_RE.fullmatch(source_sha or ""):
        raise ValueError("recovery source SHA is invalid")
    expected = f".release/recoveries/{source_sha}.json"
    if paths != [expected]:
        raise ValueError("recovery PR must contain only the exact candidate recovery record")
    return expected


def validate_production_recovery_pr_paths(paths, source_sha):
    """Require production recovery approval to contain only its exact metadata record."""
    if not SHA_RE.fullmatch(source_sha or ""):
        raise ValueError("production recovery source SHA is invalid")
    expected = f".release/production-recoveries/{source_sha}.json"
    if paths != [expected]:
        raise ValueError("production recovery PR must contain only the exact recovery metadata record")
    return expected


def validate_production_recovery_manifest(recovery, manifest, *, candidate_commit,
                                          candidate_manifest_sha256, candidate_pr):
    """Bind a fresh personal recovery merge to the exact previously approved production candidate."""
    required = {
        "format", "candidate_manifest_commit", "candidate_manifest_path",
        "candidate_manifest_sha256", "candidate_pr_number", "candidate_pr_merged_at",
        "source_sha", "build_id", "image_digest", "schema_baseline_sha",
        "controller_sha", "promotion_controller_sha",
    }
    if not isinstance(recovery, dict) or set(recovery) != required:
        raise ValueError("production recovery record has missing or unexpected fields")
    source_sha = manifest.get("source_sha")
    expected = {
        "format": "clasflo-production-recovery/v1",
        "candidate_manifest_commit": candidate_commit,
        "candidate_manifest_path": f".release/production-candidates/{source_sha}.json",
        "candidate_manifest_sha256": candidate_manifest_sha256,
        "candidate_pr_number": candidate_pr.get("number"),
        "candidate_pr_merged_at": candidate_pr.get("merged_at"),
        "source_sha": source_sha,
        "build_id": manifest.get("build_id"),
        "image_digest": manifest.get("image_digest"),
        "schema_baseline_sha": manifest.get("schema_baseline_sha"),
        "controller_sha": manifest.get("controller_sha"),
        "promotion_controller_sha": manifest.get("promotion_controller_sha"),
    }
    if not SHA_RE.fullmatch(candidate_commit or ""):
        raise ValueError("original production candidate merge SHA is invalid")
    if not HEX_RE.fullmatch(candidate_manifest_sha256 or ""):
        raise ValueError("original production candidate manifest hash is invalid")
    if any(recovery.get(key) != value for key, value in expected.items()):
        raise ValueError("production recovery record differs from the original human-approved candidate")
    if not isinstance(candidate_pr.get("number"), int) or not candidate_pr.get("merged_at"):
        raise ValueError("original production candidate approval record is invalid")
    return recovery


def verify_production_recovery_freshness(source_sha, original_base_sha, recovery_base_sha,
                                         repo_root, *, original_controller_sha,
                                         current_controller_sha,
                                         original_preparation_controller_sha,
                                         recovery_record):
    """Permit only the original candidate record and narrowly reviewed workflow pin/trigger updates."""
    verify_commit_range(original_base_sha, recovery_base_sha, repo_root)
    verify_freshness(source_sha, original_base_sha, repo_root,
                     approved_controller_sha=original_controller_sha)
    changed = run_git(repo_root, "diff", "--name-only", original_base_sha,
                      recovery_base_sha).stdout.decode().splitlines()
    for path in changed:
        candidate_metadata_path = f".release/production-candidates/{source_sha}.json"
        if path == candidate_metadata_path:
            continue
        recovery_metadata_path = f".release/production-recoveries/{source_sha}.json"
        if path == recovery_metadata_path:
            try:
                prior_record = json.loads(run_git(
                    repo_root, "show", f"{recovery_base_sha}:{path}").stdout.decode())
            except (json.JSONDecodeError, UnicodeDecodeError) as exc:
                raise ValueError("production recovery metadata in main is invalid") from exc
            if prior_record != recovery_record:
                raise ValueError("production recovery metadata changed after its approved candidate")
            continue
        if path in PRODUCTION_RECOVERY_SUPPORT_PATHS:
            # These test/validation files are outside the application image and
            # production execution path. Keep the runtime release script and all
            # application source under exact source freshness enforcement.
            continue
        if path == ".github/workflows/prepare-production-release-candidate.yml":
            original = run_git(repo_root, "show", f"{original_base_sha}:{path}").stdout.decode()
            current = run_git(repo_root, "show", f"{recovery_base_sha}:{path}").stdout.decode()
            pin_patterns = (
                (r"(?m)^(\s+uses: scafeomar-del/clasflo-release-controller/\.github/workflows/prepare\.yml@)[0-9a-f]{40}$",
                 original_preparation_controller_sha, current_controller_sha),
                (r"(?m)^(\s+controller_sha: )[0-9a-f]{40}$",
                 original_preparation_controller_sha, current_controller_sha),
                (r"(?m)^(\s+promotion_controller_sha: )[0-9a-f]{40}$",
                 original_controller_sha, current_controller_sha),
            )

            def normalize_preparation(value, expected_pins):
                result = value
                for pattern, expected in zip((item[0] for item in pin_patterns), expected_pins):
                    matches = list(re.finditer(pattern, result))
                    if len(matches) != 1:
                        raise ValueError("production recovery preparation workflow pin set is incomplete")
                    match = matches[0]
                    pin = re.search(r"[0-9a-f]{40}$", match.group(0)).group(0)
                    if pin != expected:
                        raise ValueError("production recovery preparation pin differs from the approved immutable controller")
                    result = result[:match.start()] + match.group(0).replace(pin, "PIN") + result[match.end():]
                return result

            original_pins = normalize_preparation(
                original, (original_preparation_controller_sha,
                           original_preparation_controller_sha, original_controller_sha))
            current_pins = normalize_preparation(
                current, (current_controller_sha, current_controller_sha, current_controller_sha))
            if original_pins != current_pins:
                raise ValueError("production recovery changes exceeded exact preparation controller pin updates")
            continue
        if path == ".github/workflows/promote-production-release.yml":
            original = run_git(repo_root, "show", f"{original_base_sha}:{path}").stdout.decode()
            current = run_git(repo_root, "show", f"{recovery_base_sha}:{path}").stdout.decode()
            patterns = (
                r"(?m)^(\s*uses: scafeomar-del/clasflo-release-controller/\.github/workflows/promote-production\.yml@)[0-9a-f]{40}$",
                r"(?m)^(\s*controller_sha: )[0-9a-f]{40}$",
            )
            def normalize(value, expected, allow_recovery_trigger=False):
                result = value
                for pattern in patterns:
                    matches = list(re.finditer(pattern, result))
                    if len(matches) != 1:
                        raise ValueError("production recovery workflow pin set is incomplete")
                    match = matches[0]
                    pin = re.search(r"[0-9a-f]{40}$", match.group(0)).group(0)
                    if pin != expected:
                        raise ValueError("production recovery workflow pin differs from the approved controller SHA")
                    result = result[:match.start()] + match.group(0).replace(pin, "PIN") + result[match.end():]
                prep_list_pattern = r"(?m)^(\s*preparation_controller_shas_json: ')([^']+)(')$"
                prep_matches = list(re.finditer(prep_list_pattern, result))
                if len(prep_matches) != 1:
                    raise ValueError("production recovery preparation-controller allowlist is incomplete")
                prep_match = prep_matches[0]
                try:
                    prep_shas = json.loads(prep_match.group(2))
                except (json.JSONDecodeError, TypeError):
                    prep_shas = None
                expected_prep_shas = ([original_preparation_controller_sha] if not allow_recovery_trigger else
                                      [original_preparation_controller_sha, current_controller_sha])
                if prep_shas != expected_prep_shas:
                    raise ValueError("production recovery preparation-controller allowlist changed unexpectedly")
                result = (result[:prep_match.start()] + prep_match.group(1) + "PREPARATION_PINS" +
                          prep_match.group(3) + result[prep_match.end():])
                if allow_recovery_trigger:
                    old_group = "  group: clasflo-production-single-approval\n"
                    new_group = "  group: clasflo-production-single-approval-caller\n"
                    if result.count(new_group) != 1:
                        raise ValueError("production recovery caller is missing its distinct, non-deploying concurrency group")
                    result = result.replace(new_group, old_group)
                    recovery_path = "      - '.release/production-recoveries/*.json'\n"
                    if result.count(recovery_path) != 1:
                        raise ValueError("production recovery caller is missing its single recovery metadata trigger")
                    result = result.replace(recovery_path, "")
                return result
            if normalize(original, original_controller_sha) != normalize(
                    current, current_controller_sha, allow_recovery_trigger=True):
                raise ValueError("production recovery caller changed beyond reviewed pins and recovery trigger")
            continue
        raise ValueError("production candidate is stale: unrelated main changes followed its approval")
    run_git(repo_root, "merge-base", "--is-ancestor", source_sha, recovery_base_sha)
    return changed


def validate_recovery_manifest(recovery, manifest, *, candidate_commit,
                               candidate_manifest_sha256, candidate_pr):
    """Bind the second human approval to the exact previously approved candidate."""
    required = {
        "format", "candidate_manifest_commit", "candidate_manifest_path",
        "candidate_manifest_sha256", "candidate_pr_number", "candidate_pr_merged_at",
        "source_sha", "build_id", "image_digest", "schema_baseline_sha",
        "controller_sha", "promotion_controller_sha",
    }
    if not isinstance(recovery, dict) or set(recovery) != required:
        raise ValueError("recovery record has missing or unexpected fields")
    source_sha = manifest.get("source_sha")
    if not SHA_RE.fullmatch(source_sha or ""):
        raise ValueError("recovery candidate source SHA is invalid")
    expected = {
        "format": "clasflo-release-recovery/v1",
        "candidate_manifest_commit": candidate_commit,
        "candidate_manifest_path": f".release/candidates/{source_sha}.json",
        "candidate_manifest_sha256": candidate_manifest_sha256,
        "candidate_pr_number": candidate_pr.get("number"),
        "candidate_pr_merged_at": candidate_pr.get("merged_at"),
        "source_sha": source_sha,
        "build_id": manifest.get("build_id"),
        "image_digest": manifest.get("image_digest"),
        "schema_baseline_sha": manifest.get("schema_baseline_sha"),
        "controller_sha": manifest.get("controller_sha"),
        "promotion_controller_sha": manifest.get("promotion_controller_sha"),
    }
    if not SHA_RE.fullmatch(candidate_commit or ""):
        raise ValueError("recovery candidate manifest commit is invalid")
    if not HEX_RE.fullmatch(candidate_manifest_sha256 or ""):
        raise ValueError("recovery candidate manifest digest is invalid")
    if any(recovery.get(key) != value for key, value in expected.items()):
        raise ValueError("recovery record does not match the original approved candidate")
    if not isinstance(candidate_pr.get("number"), int) or not candidate_pr.get("merged_at"):
        raise ValueError("original candidate PR approval record is invalid")
    return recovery


def verify_recovery_freshness(source_sha, original_base_sha, recovery_base_sha, repo_root, *,
                              original_controller_sha, current_controller_sha):
    """Recheck initial freshness and allow only the reviewed recovery metadata/control delta."""
    verify_commit_range(original_base_sha, recovery_base_sha, repo_root)
    verify_freshness(source_sha, original_base_sha, repo_root,
                     approved_controller_sha=original_controller_sha)
    changed = run_git(repo_root, "diff", "--name-only", original_base_sha,
                      recovery_base_sha).stdout.decode().splitlines()
    for path in changed:
        if ((path.startswith(".release/candidates/") and path.endswith(".json"))
                or (path.startswith(".release/recoveries/") and path.endswith(".json"))):
            continue
        if path not in RELEASE_WORKFLOW_PIN_FILES:
            raise ValueError("candidate is stale: non-release source changed after original approval")
        original = run_git(repo_root, "show", f"{original_base_sha}:{path}").stdout.decode()
        current = run_git(repo_root, "show", f"{recovery_base_sha}:{path}").stdout.decode()
        is_prepare = path.endswith("prepare-release-candidate.yml")

        def normalize(content, *, expected_pin, recovery):
            controller_workflow = "prepare" if is_prepare else "promote"
            pin_patterns = (
                rf"^(\s*uses: scafeomar-del/clasflo-release-controller/\.github/workflows/{controller_workflow}\.yml@)([0-9a-f]{{40}})(\s*)$",
                r"^(\s*controller_sha: )([0-9a-f]{40})(\s*)$",
                r"^(\s*promotion_controller_sha: )([0-9a-f]{40})(\s*)$",
            )
            pin_count = 0
            lines = []
            for line in content.splitlines(keepends=True):
                body = line.rstrip("\n")
                matched = False
                for pattern in pin_patterns:
                    found = re.match(pattern, body)
                    if found:
                        if found.group(2) != expected_pin:
                            raise ValueError("candidate is stale: recovery controller pin differs")
                        newline = "\n" if line.endswith("\n") else ""
                        line = found.group(1) + "PIN" + found.group(3) + newline
                        pin_count += 1
                        matched = True
                        break
                if matched:
                    lines.append(line)
                    continue
                if recovery and body.strip() == "actions: read":
                    continue
                if recovery and body.strip() == "- '.release/recoveries/*.json'":
                    continue
                if recovery and "candidate_promotion_controller_shas_json:" in body:
                    continue
                lines.append(line)
            expected_count = 3 if is_prepare else 2
            if pin_count != expected_count:
                raise ValueError("candidate is stale: expected exact preparation or promotion controller pin set")
            return "".join(lines)

        if is_prepare:
            original_normalized = normalize(original, expected_pin=original_controller_sha, recovery=False)
            # The prepare action remains pinned to its previously authorized SHA; only its promoter handoff changes.
            original_promotion = re.search(r"^\s*promotion_controller_sha: ([0-9a-f]{40})$", original, re.MULTILINE)
            current_promotion = re.search(r"^\s*promotion_controller_sha: ([0-9a-f]{40})$", current, re.MULTILINE)
            current_for_normalization = current.replace(
                f"promotion_controller_sha: {current_controller_sha}",
                f"promotion_controller_sha: {original_controller_sha}")
            current_normalized = normalize(current_for_normalization,
                                           expected_pin=original_controller_sha, recovery=False)
            if (not original_promotion or original_promotion.group(1) != original_controller_sha
                    or not current_promotion or current_promotion.group(1) != current_controller_sha
                    or original_normalized != current_normalized):
                raise ValueError("candidate is stale: preparation workflow changes exceed the reviewed promoter pin update")
        elif normalize(original, expected_pin=original_controller_sha, recovery=False) != normalize(
                current, expected_pin=current_controller_sha, recovery=True):
            raise ValueError("candidate is stale: promotion workflow changes exceed the reviewed recovery correction")
    run_git(repo_root, "merge-base", "--is-ancestor", source_sha, recovery_base_sha)
    return changed


def validate_current_promotion_workflow(workflow, *, controller_sha,
                                        preparation_shas, candidate_promotion_shas,
                                        repository_id, owner_id, actor_id):
    """Fail closed on trigger, permissions, pins, identity inputs, or dispatch drift."""
    if workflow.count(f"promote.yml@{controller_sha}") != 1:
        raise ValueError("current promotion caller does not pin the exact recovery controller")
    if len(re.findall(r"^\s+controller_sha: " + re.escape(controller_sha) + r"$",
                      workflow, re.MULTILINE)) != 1:
        raise ValueError("current promotion caller does not pass the exact controller SHA")
    if "workflow_dispatch:" in workflow or "repository_dispatch:" in workflow:
        raise ValueError("current promotion caller must not add a manual or dispatch trigger")
    expected_trigger = ("on:\n  push:\n    branches: [main]\n    paths:\n"
                        "      - '.release/candidates/*.json'\n      - '.release/recoveries/*.json'")
    if expected_trigger not in workflow:
        raise ValueError("current promotion caller must use only the restricted main-branch push trigger")
    if any(value not in workflow for value in (
            "contents: read", "pull-requests: read", "id-token: write",
            f"allowed_repository_id: '{repository_id}'",
            f"allowed_owner_id: '{owner_id}'", f"allowed_actor_id: '{actor_id}'")):
        raise ValueError("current promotion caller is missing required identity or permission restrictions")
    top_permissions = re.search(r"(?ms)^permissions:\n(.*?)(?=^concurrency:|^jobs:)", workflow)
    if not top_permissions or re.findall(r"^  ([a-z-]+): ([a-z]+)$", top_permissions.group(1), re.MULTILINE) != [("contents", "read")]:
        raise ValueError("current promotion caller top-level permissions differ from the approved minimum")
    jobs = re.search(r"(?ms)^jobs:\n(.*)$", workflow)
    if not jobs or re.findall(r"^  ([a-z_]+):$", jobs.group(1), re.MULTILINE) != ["promote"]:
        raise ValueError("current promotion caller must have only the pinned promotion job")
    job = re.search(r"(?ms)^  promote:\n(.*?)(?=^  [a-z_]+:\n|\Z)", workflow)
    if not job or "      steps:" in job.group(1):
        raise ValueError("current promotion caller must invoke only the pinned reusable job")
    permission_block = re.search(r"(?ms)^    permissions:\n(.*?)(?=^    uses:)", job.group(1))
    if not permission_block:
        raise ValueError("current promotion caller is missing job permissions")
    permissions = re.findall(r"^      ([a-z-]+): ([a-z]+)$", permission_block.group(1), re.MULTILINE)
    if sorted(permissions) != sorted([
        ("actions", "read"), ("contents", "read"),
        ("pull-requests", "read"), ("id-token", "write"),
    ]):
        raise ValueError("current promotion caller permissions differ from the approved minimum")
    input_match = re.search(r"(?ms)^    with:\n(.*)$", job.group(1))
    if not input_match:
        raise ValueError("current promotion caller is missing reusable workflow inputs")
    input_block = input_match.group(1)
    input_keys = re.findall(r"^      ([a-z_]+):", input_block, re.MULTILINE)
    required_inputs = {
        "controller_sha", "preparation_controller_shas_json", "candidate_promotion_controller_shas_json",
        "allowed_repository_id", "allowed_owner_id", "allowed_actor_id", "cloud_project",
        "cloud_project_number", "cloud_region", "workload_identity_provider",
        "promote_service_account", "runtime_service_account", "trial_service",
        "schema_baseline_sha", "artifact_repository", "emergency_stop",
    }
    if set(input_keys) != required_inputs or len(input_keys) != len(required_inputs):
        raise ValueError("current promotion caller reusable workflow inputs are incomplete or unexpected")
    json_inputs = (
        ("preparation_controller_shas_json", preparation_shas),
        ("candidate_promotion_controller_shas_json", candidate_promotion_shas),
    )
    for key, expected_shas in json_inputs:
        matched = re.findall(r"^      " + key + r": '([^']+)'$", input_block, re.MULTILINE)
        try:
            actual_shas = json.loads(matched[0]) if len(matched) == 1 else None
        except json.JSONDecodeError:
            actual_shas = None
        if actual_shas != expected_shas:
            raise ValueError("current promotion caller controller SHA allowlist differs from approved exact SHAs")
    return True

def verify_manifest_controller_pins(manifest, *, preparation_shas, promotion_sha=None,
                                    approved_promotion_shas=None):
    """Bind candidate pins to separately configured, exact controller SHA sets."""
    if not isinstance(preparation_shas, list) or not preparation_shas:
        raise ValueError("no exact preparation controller revisions are authorized")
    if any(not SHA_RE.fullmatch(value or "") for value in preparation_shas):
        raise ValueError("an authorized preparation controller revision is invalid")
    if manifest.get("controller_sha") not in preparation_shas:
        raise ValueError("candidate manifest preparation controller revision is not authorized")
    if approved_promotion_shas is None:
        approved_promotion_shas = [promotion_sha] if SHA_RE.fullmatch(promotion_sha or "") else []
    if (not isinstance(approved_promotion_shas, list) or not approved_promotion_shas
            or any(not SHA_RE.fullmatch(value or "") for value in approved_promotion_shas)):
        raise ValueError("no exact candidate promotion controller revisions are authorized")
    if manifest.get("promotion_controller_sha") not in approved_promotion_shas:
        raise ValueError("candidate manifest promotion controller revision differs from the pinned promoter or approved allowlist")


def has_preconfigured_service_invoker(policy, service_account):
    """Require an existing unconditional service-scoped invoker binding."""
    if not isinstance(policy, dict) or not isinstance(service_account, str):
        return False
    principal = f"serviceAccount:{service_account}"
    return any(binding.get("role") == "roles/run.invoker"
               and binding.get("condition") is None
               and principal in binding.get("members", [])
               for binding in policy.get("bindings", [])
               if isinstance(binding, dict))


def validate_candidate_workflow_pins(manifest, prepare_workflow, promote_workflow):
    """Bind manifest pins to the fixed preparation and promotion callers."""
    prepare_refs = re.findall(
        r"clasflo-release-controller/\.github/workflows/prepare\.yml@([0-9a-f]{40})",
        prepare_workflow)
    prepare_inputs = re.findall(
        r"^\s+controller_sha: ([0-9a-f]{40})$", prepare_workflow, re.MULTILINE)
    promote_refs = re.findall(
        r"clasflo-release-controller/\.github/workflows/promote\.yml@([0-9a-f]{40})",
        promote_workflow)
    promote_inputs = re.findall(
        r"^\s+controller_sha: ([0-9a-f]{40})$", promote_workflow, re.MULTILINE)
    promoter_inputs = re.findall(
        r"^\s+promotion_controller_sha: ([0-9a-f]{40})$",
        prepare_workflow, re.MULTILINE)
    if (len(prepare_refs) != 1 or len(prepare_inputs) != 1
            or prepare_refs[0] != prepare_inputs[0]
            or manifest.get("controller_sha") != prepare_refs[0]):
        raise ValueError("fixed preparation workflow does not match the manifest preparation controller")
    if (len(promote_refs) != 1 or len(promote_inputs) != 1
            or promote_refs[0] != promote_inputs[0]
            or manifest.get("promotion_controller_sha") != promote_refs[0]):
        raise ValueError("fixed promotion workflow does not match the manifest promotion controller")
    if promoter_inputs != [promote_refs[0]]:
        raise ValueError("preparation workflow does not pin the fixed promotion controller")
    if "cloud_project_number:" not in promote_workflow:
        raise ValueError("fixed promotion workflow is missing the Cloud project number input")


def validate_production_candidate_workflow_pins(
        manifest, prepare_workflow, release_workflow, *,
        candidate_source_sha=None, candidate_manifest_commit_sha=None,
        executing_controller_sha=None):
    """Bind the production preparation and promotion callers to their own immutable controllers."""
    prepare_refs = re.findall(
        r"clasflo-release-controller/\.github/workflows/prepare\.yml@([0-9a-f]{40})",
        prepare_workflow)
    prepare_inputs = re.findall(
        r"^\s+controller_sha: ([0-9a-f]{40})$", prepare_workflow, re.MULTILINE)
    promotion_inputs = re.findall(
        r"^\s+promotion_controller_sha: ([0-9a-f]{40})$", prepare_workflow, re.MULTILINE)
    release_pins = re.findall(
        r"^\s+CONTROLLER_SHA: ([0-9a-f]{40})$", release_workflow, re.MULTILINE)
    release_preparation_pins = re.findall(
        r"""^\s+PREPARATION_CONTROLLER_SHAS_JSON: '\["([0-9a-f]{40})"\]'$""",
        release_workflow, re.MULTILINE)
    release_checkout_pins = re.findall(
        r"(?m)^[ \t]*repository: scafeomar-del/clasflo-release-controller[ \t]*\n"
        r"[ \t]*ref: ([0-9a-f]{40})[ \t]*$", release_workflow)
    if (len(prepare_refs) != 1 or len(prepare_inputs) != 1
            or prepare_refs[0] != prepare_inputs[0]
            or manifest.get("controller_sha") != prepare_refs[0]):
        raise ValueError("production preparation workflow does not match the manifest controller")
    if (len(promotion_inputs) != 1
            or manifest.get("promotion_controller_sha") != promotion_inputs[0]):
        raise ValueError("production preparation workflow does not match the manifest promotion controller")
    handoff = (
        candidate_source_sha == PRODUCTION_CHECKOUT_HANDOFF["source_sha"]
        and candidate_manifest_commit_sha == PRODUCTION_CHECKOUT_HANDOFF["manifest_commit_sha"]
        and manifest.get("promotion_controller_sha") == PRODUCTION_CHECKOUT_HANDOFF["previous_controller_sha"]
        and promotion_inputs == [PRODUCTION_CHECKOUT_HANDOFF["previous_controller_sha"]]
        and prepare_refs[0] == PRODUCTION_CHECKOUT_HANDOFF["previous_controller_sha"]
        and isinstance(executing_controller_sha, str)
        and SHA_RE.fullmatch(executing_controller_sha)
        and release_pins == [executing_controller_sha]
    )
    expected_release_pin = executing_controller_sha if handoff else promotion_inputs[0]
    if (release_preparation_pins != [prepare_refs[0]]
            or release_pins != [expected_release_pin]
            or release_checkout_pins != [expected_release_pin]):
        raise ValueError("production release workflow does not match the manifest controller pins")
    if not re.search(r"^\s+candidate_environment: production\s*$", prepare_workflow, re.MULTILINE):
        raise ValueError("production preparation workflow is not using the production candidate namespace")
    if "candidate_manifest_commit_sha:" not in release_workflow:
        raise ValueError("production release workflow is missing its exact manifest commit input")
    if "candidate_source_sha:" not in release_workflow:
        raise ValueError("production release workflow is missing its exact source SHA input")
    required_release_contract = (
        "workflow_dispatch:", "mode:", "confirm_cutover:",
        "environment: clasflo-production", "VERIFY_ONLY: 'true'",
        "promote_release.py", "CLASFLO_RELEASE_ENABLED",
    )
    if any(value not in release_workflow for value in required_release_contract):
        raise ValueError("production promotion workflow is missing an explicit guarded release requirement")
    if (".release/candidates/" in release_workflow
            or "promote-release-candidate.yml" in release_workflow):
        raise ValueError("production promotion workflow references the isolated candidate path")
    if handoff and "fetch-depth: 0" not in release_workflow:
        raise ValueError("production deployment checkout does not fetch complete Git history")

def validate_github_only_production_workflow_pins(
        manifest, prepare_workflow, promotion_caller, *, promotion_sha,
        preparation_shas, repository_id, owner_id, actor_id):
    """Bind a production candidate to a separate push-only merge-approval caller."""
    if not SHA_RE.fullmatch(promotion_sha or ""):
        raise ValueError("production promotion controller SHA is invalid")
    if (not isinstance(preparation_shas, list) or not preparation_shas
            or any(not isinstance(value, str) or not SHA_RE.fullmatch(value)
                   for value in preparation_shas)
            or len(set(preparation_shas)) != len(preparation_shas)):
        raise ValueError("production preparation controller allowlist is invalid")
    prepare_refs = re.findall(
        r"clasflo-release-controller/\.github/workflows/prepare\.yml@([0-9a-f]{40})",
        prepare_workflow)
    prepare_inputs = re.findall(
        r"^\s+controller_sha: ([0-9a-f]{40})$", prepare_workflow, re.MULTILINE)
    promotion_inputs = re.findall(
        r"^\s+promotion_controller_sha: ([0-9a-f]{40})$", prepare_workflow, re.MULTILINE)
    caller_refs = re.findall(
        r"clasflo-release-controller/\.github/workflows/promote-production\.yml@([0-9a-f]{40})",
        promotion_caller)
    if len(prepare_refs) != 1 or prepare_inputs != prepare_refs:
        raise ValueError("production preparation workflow pins are missing, duplicated, or inconsistent")
    # The allowlist contains historical candidate pins followed by the active
    # preparation pin. The candidate keeps its original immutable pin; both
    # must be explicitly authorized rather than forced to be identical.
    if manifest.get("controller_sha") not in preparation_shas:
        raise ValueError("production manifest preparation controller is not in the approved allowlist")
    if prepare_refs[0] != preparation_shas[-1]:
        raise ValueError("active production preparation workflow pin does not match the approved allowlist")
    if (promotion_inputs != [promotion_sha] or caller_refs != [promotion_sha]
            or manifest.get("promotion_controller_sha") != promotion_sha):
        raise ValueError("production promotion workflow does not match the manifest promotion controller")
    if not re.search(r"^\s+candidate_environment: production\s*$", prepare_workflow, re.MULTILINE):
        raise ValueError("production preparation workflow is not using the production candidate namespace")
    if not re.search(r"(?ms)^on:\s*\n\s+push:\s*\n\s+branches:\s*\[main\]", promotion_caller):
        raise ValueError("GitHub-only production approval caller must be main-push-only")
    if (".release/production-candidates/*.json" not in promotion_caller
            or ".release/production-recoveries/*.json" not in promotion_caller):
        raise ValueError("production approval caller is not restricted to candidate and recovery metadata")
    if any(path in promotion_caller for path in (".release/candidates/", ".release/recoveries/")):
        raise ValueError("production approval caller references isolated candidate paths")
    if (f"allowed_repository_id: '{repository_id}'" not in promotion_caller
            or f"allowed_owner_id: '{owner_id}'" not in promotion_caller
            or f"allowed_actor_id: '{actor_id}'" not in promotion_caller):
        raise ValueError("production approval caller identity inputs do not match the reviewed policy")
    if (f"repository_id == '{repository_id}'" not in promotion_caller
            or f"repository_owner_id == '{owner_id}'" not in promotion_caller
            or f"actor_id == '{actor_id}'" not in promotion_caller):
        raise ValueError("production approval caller is missing its repository, owner, or actor guard")
    if re.search(r"(?m)^\s+(pull_request|workflow_dispatch|repository_dispatch):", promotion_caller):
        raise ValueError("production approval caller must be triggered only by a main push")
    if not re.search(r"(?m)^\s+contents: read\s*$", promotion_caller):
        raise ValueError("production approval caller contents permission must be read-only")
    if re.search(r"(?m)^\s+(contents|pull-requests|actions): write\s*$", promotion_caller):
        raise ValueError("production approval caller requests unnecessary write permission")
    if ("emergency_stop:" not in promotion_caller
            or "vars.CLASFLO_PRODUCTION_EMERGENCY_STOP" not in promotion_caller):
        raise ValueError("production approval caller is missing the separate fail-closed emergency stop")
    if "vars.CLASFLO_PRODUCTION_SINGLE_APPROVAL_ACTIVE == 'true'" not in promotion_caller:
        raise ValueError("production approval caller is missing the default-off activation gate")
    caller_group = re.search(r"(?m)^  group: ([^\s]+)$", promotion_caller)
    if not caller_group or caller_group.group(1) != "clasflo-production-single-approval-caller":
        raise ValueError("production caller must use its distinct serialization group")
    if ("on:\n  push:\n    branches: [main]\n    paths:\n"
            "      - '.release/production-candidates/*.json'\n"
            "      - '.release/production-recoveries/*.json'" not in promotion_caller):
        raise ValueError("production caller must trigger only on approved candidate or recovery metadata")
    if "pull-requests: read" not in promotion_caller or "id-token: write" not in promotion_caller:
        raise ValueError("production approval caller permissions are incomplete")
    return True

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


def normalize_production_deploy_checkout_depth(content, *, require_correction):
    """Normalize only the reviewed deploy checkout depth addition."""
    matches = list(re.finditer(
        r"(?ms)^  deploy:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)", content))
    if len(matches) != 1:
        raise ValueError("candidate is stale: production deploy job is missing or ambiguous")
    match = matches[0]
    job = match.group(0)
    checkout = (
        "      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n"
        "        with:\n"
        "          persist-credentials: false\n"
    )
    if job.count(checkout) != 1:
        raise ValueError("candidate is stale: production application checkout is missing or ambiguous")
    suffix = job.split(checkout, 1)[1]
    correction = "          fetch-depth: 0\n"
    depth_lines = re.findall(r"^\s*fetch-depth:\s*[^\n]*$", job, re.MULTILINE)
    if require_correction:
        if len(depth_lines) != 1 or not suffix.startswith(correction):
            raise ValueError("candidate is stale: deploy checkout must add only fetch-depth: 0")
        normalized_job = job.replace(checkout + correction, checkout, 1)
    else:
        if depth_lines:
            raise ValueError("candidate is stale: source already contains an unexpected deploy fetch depth")
        normalized_job = job
    return content[:match.start()] + normalized_job + content[match.end():]


def verify_retake716_pin_handoff(source_sha, target_sha, repo_root, *,
                                   approved_controller_sha, preparation_controller_sha=None,
                                   allow_manifest=False):
    """Prove the pin-only transition without accepting a different app source."""
    from retake716_evidence_pin import SOURCE, PIN_PATHS, CANDIDATE_METADATA, expected_pin_files
    if (source_sha != SOURCE or not SHA_RE.fullmatch(target_sha or "")
            or not SHA_RE.fullmatch(approved_controller_sha or "")
            or (preparation_controller_sha is not None
                and preparation_controller_sha != approved_controller_sha)):
        raise ValueError("not the exact #716 pinned workflow handoff")
    run_git(repo_root, "merge-base", "--is-ancestor", source_sha, target_sha)
    raw = run_git(repo_root, "diff", "--raw", "--no-renames",
                  source_sha, target_sha).stdout.decode().splitlines()
    changes = {}
    for line in raw:
        header, path = line.split("\t", 1)
        before, after, _, _, status = header.split()
        changes[path] = (before, after, status)
    allowed = {CANDIDATE_METADATA} if allow_manifest else set()
    if not PIN_PATHS <= set(changes) or set(changes) - PIN_PATHS - allowed:
        raise ValueError("#716 handoff contains changes beyond the exact controller pins")
    if (any(changes[path] != (":100644", "100644", "M") for path in PIN_PATHS)
            or (CANDIDATE_METADATA in changes
                and changes[CANDIDATE_METADATA] != (":000000", "100644", "A"))):
        raise ValueError("#716 handoff changes an unexpected file type or status")
    originals = {path: run_git(repo_root, "show", f"{source_sha}:{path}").stdout.decode()
                 for path in PIN_PATHS}
    expected = expected_pin_files(originals, approved_controller_sha)
    for path, contents in expected.items():
        actual = run_git(repo_root, "show", f"{target_sha}:{path}").stdout.decode()
        if actual != contents:
            raise ValueError("#716 handoff differs from the exact workflow pin correction")
    return True


def verify_freshness(source_sha, main_first_parent_sha, repo_root=None, *, approved_controller_sha=None,
                     approved_preparation_controller_sha=None,
                     candidate_manifest_commit_sha=None, current_controller_sha=None):
    if source_sha == main_first_parent_sha:
        return
    if repo_root is None or not SHA_RE.fullmatch(source_sha or "") or not SHA_RE.fullmatch(main_first_parent_sha or ""):
        raise ValueError("candidate is stale: main advanced after the exact source commit was selected")
    run_git(repo_root, "merge-base", "--is-ancestor", source_sha, main_first_parent_sha)
    changed = run_git(repo_root, "diff", "--name-only", source_sha, main_first_parent_sha).stdout.decode().splitlines()
    metadata_paths = [path for path in changed
                      if path.startswith((".release/candidates/", ".release/production-candidates/"))
                      and path.endswith(".json")]
    workflow_paths = [path for path in changed if path in RELEASE_WORKFLOW_PIN_FILES]
    from retake716_evidence_pin import SOURCE as RETAKE716_SOURCE, PIN_PATHS as RETAKE716_PIN_PATHS
    if source_sha == RETAKE716_SOURCE and set(changed) & RETAKE716_PIN_PATHS:
        if current_controller_sha is not None and current_controller_sha != approved_controller_sha:
            raise ValueError("#716 handoff does not use the exact executing controller")
        verify_retake716_pin_handoff(
            source_sha, main_first_parent_sha, repo_root,
            approved_controller_sha=approved_controller_sha,
            preparation_controller_sha=approved_preparation_controller_sha,
            allow_manifest=True)
        return
    if len(metadata_paths) == len(changed):
        return
    if (not changed or approved_controller_sha is None
            or not SHA_RE.fullmatch(approved_controller_sha)
            or len(metadata_paths) + len(workflow_paths) != len(changed)):
        raise ValueError("candidate is stale: application or release-control files changed after source selection")
    if not workflow_paths:
        return

    handoff = (
        source_sha == PRODUCTION_CHECKOUT_HANDOFF["source_sha"]
        and candidate_manifest_commit_sha == PRODUCTION_CHECKOUT_HANDOFF["manifest_commit_sha"]
        and approved_controller_sha == PRODUCTION_CHECKOUT_HANDOFF["previous_controller_sha"]
        and isinstance(current_controller_sha, str)
        and SHA_RE.fullmatch(current_controller_sha)
        and current_controller_sha != approved_controller_sha
    )
    # Normalize only approved controller pins, exact resume inputs, and for
    # this one production candidate the deploy checkout's full-history line.
    # Every other byte in changed workflow files must still match the source.
    for path in workflow_paths:
        original = run_git(repo_root, "show", f"{source_sha}:{path}").stdout.decode()
        current = run_git(repo_root, "show", f"{main_first_parent_sha}:{path}").stdout.decode()
        if path == ".github/workflows/clasflo-cloud-run-release.yml":
            checkout_pattern = re.compile(
                r"(^[ \t]*repository: scafeomar-del/clasflo-release-controller[ \t]*\n"
                r"[ \t]*ref: )([0-9a-f]{40})([ \t]*$)", re.MULTILINE)

            def normalize_controller_checkout(content, *, enforce_approved):
                matches = list(checkout_pattern.finditer(content))
                normalized = content
                for match in reversed(matches):
                    if enforce_approved and match.group(2) != approved_controller_sha:
                        raise ValueError("candidate is stale: controller pin does not match approved SHA")
                    normalized = (normalized[:match.start(2)] + "PIN" + normalized[match.end(2):])
                return normalized, len(matches)

            if handoff:
                current_ref = re.findall(
                    r"(?m)^[ \t]*repository: scafeomar-del/clasflo-release-controller[ \t]*\n"
                    r"[ \t]*ref: ([0-9a-f]{40})[ \t]*$", current)
                if current_ref != [current_controller_sha]:
                    raise ValueError("candidate is stale: deployment controller ref is not the executing SHA")
                original, original_checkout_count = normalize_controller_checkout(
                    original, enforce_approved=False)
                current, current_checkout_count = normalize_controller_checkout(
                    current, enforce_approved=False)
                original = normalize_production_deploy_checkout_depth(
                    original, require_correction=False)
                current = normalize_production_deploy_checkout_depth(
                    current, require_correction=True)
                variable_ref = "${{ vars.CLASFLO_GOOGLE_PICKER_API_KEY }}"
                secret_ref = "${{ secrets.CLASFLO_GOOGLE_PICKER_API_KEY }}"
                if (original.count(variable_ref) != 2 or original.count(secret_ref) != 0
                        or current.count(secret_ref) != 2 or current.count(variable_ref) != 0):
                    raise ValueError("candidate is stale: Picker key secret migration differs from the exact reviewed configuration")
                current = current.replace(secret_ref, variable_ref)
            else:
                original, original_checkout_count = normalize_controller_checkout(
                    original, enforce_approved=False)
                current, current_checkout_count = normalize_controller_checkout(
                    current, enforce_approved=True)
            if original_checkout_count != 1 or current_checkout_count != original_checkout_count:
                raise ValueError("candidate is stale: production controller checkout pin changed unexpectedly")
        if path in {
            ".github/workflows/prepare-release-candidate.yml",
            ".github/workflows/prepare-production-release-candidate.yml",
        }:
            resume_block = (
                "      reuse_build_id:\n"
                "        description: Reuse a previously successful verified Cloud Build\n"
                "        required: false\n"
                "        type: string\n")
            resume_forward = "      reuse_build_id: ${{ inputs.reuse_build_id }}\n"
            if original.count("reuse_build_id:") or current.count(resume_block) != 1 or current.count(resume_forward) != 1:
                raise ValueError("candidate is stale: resume configuration differs from the reviewed input")
            current = current.replace(resume_block, "").replace(resume_forward, "")
        approved_preparation_controller_sha = (
            approved_preparation_controller_sha or approved_controller_sha
        )

        def normalize_pins(content, *, enforce_approved):
            normalized = []
            pin_count = 0
            for line in content.splitlines(keepends=True):
                patterns = (
                    r"^(\s*uses: scafeomar-del/clasflo-release-controller/\.github/workflows/prepare\.yml@)([0-9a-f]{40})(\s*)$",
                    r"^(\s*uses: scafeomar-del/clasflo-release-controller/\.github/workflows/promote\.yml@)([0-9a-f]{40})(\s*)$",
                    r"^(\s*controller_sha: )([0-9a-f]{40})(\s*)$",
                    r"^(\s*promotion_controller_sha: )([0-9a-f]{40})(\s*)$",
                    r"^(\s*preparation_controller_shas_json: '\[\")([0-9a-f]{40})(\"\]')(\s*)$",
                )
                if path == ".github/workflows/clasflo-cloud-run-release.yml":
                    patterns += (
                        r"^(\s*CONTROLLER_SHA: )([0-9a-f]{40})(\s*)$",
                        r"^(\s*PREPARATION_CONTROLLER_SHAS_JSON: '\[\")([0-9a-f]{40})(\"\]')(\s*)$",
                    )
                for pattern in patterns:
                    match = re.match(pattern, line.rstrip("\n"))
                    if match:
                        prefix = match.group(1).strip()
                        if prefix.startswith("promotion_controller_sha:") or prefix.startswith("CONTROLLER_SHA:"):
                            expected_sha = current_controller_sha if handoff and prefix.startswith("CONTROLLER_SHA:") else approved_controller_sha
                        else:
                            expected_sha = approved_preparation_controller_sha
                        sha = match.group(2)
                        if enforce_approved and sha != expected_sha:
                            raise ValueError("candidate is stale: controller pin does not match approved SHA")
                        newline = "\n" if line.endswith("\n") else ""
                        line = match.group(1) + "PIN" + "".join(match.groups()[2:]) + newline
                        pin_count += 1
                        break
                normalized.append(line)
            return "".join(normalized), pin_count

        normalized_original, original_pin_count = normalize_pins(original, enforce_approved=False)
        normalized_current, current_pin_count = normalize_pins(current, enforce_approved=True)
        if not original_pin_count or current_pin_count != original_pin_count:
            raise ValueError("candidate is stale: controller pin set changed unexpectedly")
        if normalized_current != normalized_original:
            raise ValueError("candidate is stale: workflow changes exceed the approved pin and resume configuration")

def reject_duplicate_candidate(*, existing_branch, existing_image_revisions, image):
    if existing_branch:
        raise ValueError("a release candidate already exists for this application commit")
    if image in existing_image_revisions:
        raise ValueError("this exact image digest already has a Cloud Run revision")


def validate_health_probe_token(token, token_audience, service_url):
    """Require the workflow-minted token to target the exact Cloud Run service audience."""
    if (not isinstance(token, str) or not token
            or not isinstance(service_url, str) or not service_url.startswith("https://")
            or token_audience != service_url):
        raise ValueError("candidate health token is missing or bound to a different service audience")
    return token


def find_resumable_candidate_url(revisions, service_data, image, tag="approved-candidate"):
    """Resume only the unique exact-digest revision already tagged with zero traffic."""
    if not isinstance(revisions, list) or not isinstance(service_data, dict):
        raise ValueError("Cloud Run candidate state is invalid")
    matches = []
    for revision in revisions:
        if not isinstance(revision, dict):
            raise ValueError("Cloud Run revision record is invalid")
        containers = revision.get("spec", {}).get("containers", [])
        if not isinstance(containers, list):
            raise ValueError("Cloud Run revision containers are invalid")
        if any(isinstance(container, dict) and container.get("image") == image
               for container in containers):
            matches.append(revision)
    if not matches:
        return None
    if len(matches) != 1:
        raise ValueError("exact candidate image appears in multiple Cloud Run revisions")
    metadata = matches[0].get("metadata", {})
    revision_name = metadata.get("name") if isinstance(metadata, dict) else None
    status = matches[0].get("status", {})
    conditions = status.get("conditions", []) if isinstance(status, dict) else []
    ready = [condition for condition in conditions
             if isinstance(condition, dict) and condition.get("type") == "Ready"]
    if not isinstance(revision_name, str) or not revision_name:
        raise ValueError("existing candidate revision has no exact revision identity")
    if len(ready) != 1 or ready[0].get("status") != "True":
        raise ValueError("existing candidate revision is not ready")
    traffic = service_data.get("status", {}).get("traffic", [])
    if not isinstance(traffic, list):
        raise ValueError("Cloud Run candidate traffic state is invalid")
    tagged = [row for row in traffic if isinstance(row, dict) and row.get("tag") == tag]
    candidate_url = tagged[0].get("url") if len(tagged) == 1 else None
    if (len(tagged) != 1 or tagged[0].get("revisionName") != revision_name
            or tagged[0].get("percent") not in (None, 0, "0")
            or not isinstance(candidate_url, str) or not candidate_url.startswith("https://")):
        raise ValueError("existing candidate revision is not uniquely tagged with zero traffic")
    return candidate_url


def load_json(path):
    return json.loads(pathlib.Path(path).read_text(encoding="utf-8"))


def restore_traffic(run, prior_traffic, service, project, region):
    routes = ",".join(f"{row['revisionName']}={row.get('percent', 0)}" for row in prior_traffic
                      if row.get("revisionName"))
    if routes:
        run(["gcloud", "run", "services", "update-traffic", service, "--project", project,
             "--region", region, f"--to-revisions={routes}", "--quiet"], capture=False, timeout=600)
    # A newly created service has no prior traffic. The candidate was deployed
    # with --no-traffic, so a failed promotion already leaves it dark.
    else:
        return
