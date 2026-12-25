#!/usr/bin/env python3
"""Build one immutable image from an exact private application commit."""

import hashlib
import json
import os
import pathlib
import re
import subprocess
import tarfile
import tempfile
import time

from release_controller import (schema_check, discover_schema_evidence,
                                migration_changes, validate_schema_result,
                                validate_candidate_manifest,
                                slsa_verifier_compatible_payload, verify_build_record,
                                reject_duplicate_candidate, select_build_record,
                                select_reusable_build,
                                configured_production_baseline)


def cloud_build_options():
    return {
        "requestedVerifyOption": "VERIFIED",
        "logging": "CLOUD_LOGGING_ONLY",
        "sourceProvenanceHash": ["SHA256"],
    }


def run(args, *, cwd=None, capture=True, timeout=3600, env=None):
    try:
        result = subprocess.run(args, cwd=cwd, check=True, timeout=timeout, env=env,
                                capture_output=capture, text=capture)
    except subprocess.CalledProcessError as exc:
        if exc.stderr:
            print(exc.stderr, file=__import__("sys").stderr, flush=True)
        raise
    return result.stdout if capture else ""


def discover_candidate_schema_evidence(source_sha, repo, *, env=None):
    """Retrieve trusted migration evidence for the selected source commit."""
    env = os.environ if env is None else env
    from ui_only_evidence import is_candidate, build_wrapper
    baseline = env.get("SCHEMA_BASELINE_SHA")
    trusted = configured_production_baseline(env)
    controller = env.get("APPROVED_CONTROLLER_SHA")
    if is_candidate(baseline, source_sha, repo, trusted, controller):
        return build_wrapper(baseline, source_sha, repo, trusted, controller)
    return discover_schema_evidence(
        source_sha, repo, env.get("GH_TOKEN"), env.get("GITHUB_REPOSITORY"),
        expected_repository_id=env["EXPECTED_REPOSITORY_ID"],
        expected_actor_id=env["EXPECTED_ACTOR_ID"],
    )


def ensure_archive_read_access(source_uri, promotion_service_account, *, run=run):
    """Grant and verify READER on one immutable source object only."""
    if (not isinstance(source_uri, str) or not source_uri.startswith("gs://")
            or "*" in source_uri or "?" in source_uri):
        raise ValueError("source archive URI must identify one exact Cloud Storage object")
    if (not isinstance(promotion_service_account, str)
            or not re.fullmatch(r"[a-z][a-z0-9-]{4,28}[a-z0-9]@[a-z][a-z0-9-]*\.iam\.gserviceaccount\.com",
                                promotion_service_account)):
        raise ValueError("promotion service account must be an exact service account email")
    entity = f"user-{promotion_service_account}"

    def describe():
        raw = run(["gcloud", "storage", "objects", "describe", source_uri, "--format=json"])
        try:
            result = json.loads(raw)
        except (TypeError, json.JSONDecodeError) as exc:
            raise ValueError("source archive metadata is not valid JSON") from exc
        if not isinstance(result, dict):
            raise ValueError("source archive metadata is invalid")
        return result

    before = describe()
    generation = str(before.get("generation", ""))
    metageneration = str(before.get("metageneration", ""))
    acl = before.get("acl")
    if not generation.isdigit() or not metageneration.isdigit() or not isinstance(acl, list):
        raise ValueError("source archive generation and object ACL are required")
    if any(isinstance(entry, dict) and entry.get("entity") in {
            "allUsers", "allAuthenticatedUsers"} for entry in acl):
        raise ValueError("source archive has a public ACL and cannot be used for a release")
    target = [entry for entry in acl if isinstance(entry, dict) and entry.get("entity") == entity]
    if len(target) > 1:
        raise ValueError("promotion service account has duplicate source archive ACL entries")
    if target:
        if target[0].get("role") != "READER":
            raise ValueError("existing promotion ACL is broader than the required source archive reader grant")
        return {"generation": generation, "access": "already-present"}

    run(["gcloud", "storage", "objects", "update", source_uri,
         f"--add-acl-grant=entity={entity},role=READER",
         f"--if-generation-match={generation}",
         f"--if-metageneration-match={metageneration}", "--quiet"], capture=False)
    after = describe()
    after_generation = str(after.get("generation", ""))
    after_acl = after.get("acl")
    if after_generation != generation or not isinstance(after_acl, list):
        raise ValueError("source archive changed while its reader ACL was being verified")
    after_target = [entry for entry in after_acl
                    if isinstance(entry, dict) and entry.get("entity") == entity]
    if len(after_target) != 1 or after_target[0].get("role") != "READER":
        raise ValueError("source archive reader ACL did not become active")
    original_acl = {(entry.get("entity"), entry.get("role")) for entry in acl
                    if isinstance(entry, dict)}
    verified_acl = {(entry.get("entity"), entry.get("role")) for entry in after_acl
                    if isinstance(entry, dict)}
    if verified_acl != original_acl | {(entity, "READER")}:
        raise ValueError("source archive ACL changed beyond the exact reader grant")
    return {"generation": generation, "access": "granted-and-verified"}


def main():
    started = time.monotonic()
    repo = pathlib.Path.cwd()
    source_sha = os.environ["SOURCE_SHA"]
    baseline = os.environ["SCHEMA_BASELINE_SHA"]
    project = os.environ["CLOUD_PROJECT"]
    project_number = os.environ["CLOUD_PROJECT_NUMBER"]
    if not project_number.isdigit():
        raise SystemExit("Cloud project number is invalid")
    region = os.environ["CLOUD_REGION"]
    repository = os.environ["ARTIFACT_REPOSITORY"]
    image_name = os.environ["IMAGE_NAME"]
    bucket = os.environ["SOURCE_BUCKET"]
    candidate_environment = os.environ.get("CANDIDATE_ENVIRONMENT", "isolated")
    if candidate_environment not in {"isolated", "production"}:
        raise SystemExit("candidate environment is not authorized")
    try:
        trusted_production_baseline = configured_production_baseline()
    except ValueError as exc:
        raise SystemExit(str(exc)) from exc
    promotion_service_account = os.environ.get("PROMOTION_SERVICE_ACCOUNT", "").strip()
    if candidate_environment == "production" and not promotion_service_account:
        raise SystemExit("production candidate preparation requires the promotion service account")
    image_uri = f"{region}-docker.pkg.dev/{project}/{repository}/{image_name}"
    candidate_branch = f"release-candidate/{source_sha[:12]}"
    remote_branch = run(["git", "ls-remote", "--heads", "origin", f"refs/heads/{candidate_branch}"], cwd=repo).strip()
    try:
        reject_duplicate_candidate(existing_branch=bool(remote_branch),
                                   existing_image_revisions=(), image="")
    except ValueError as exc:
        raise SystemExit(str(exc))
    with tempfile.TemporaryDirectory(prefix="clasflo-release-") as td:
        tmp = pathlib.Path(td)
        actual = run(["git", "rev-parse", "HEAD"], cwd=repo).strip()
        if actual != source_sha:
            raise SystemExit("checkout does not match the exact selected source SHA")
        changes = migration_changes(baseline, source_sha, repo)
        evidence = None
        if changes:
            evidence = discover_candidate_schema_evidence(source_sha, repo)
        source_result = schema_check(
            baseline, source_sha, repo, evidence,
            os.environ.get("GH_TOKEN"), os.environ.get("GITHUB_REPOSITORY"),
            expected_repository_id=os.environ.get("EXPECTED_REPOSITORY_ID"),
            expected_actor_id=os.environ.get("EXPECTED_ACTOR_ID"),
            trusted_production_baseline=trusted_production_baseline,
            trusted_controller_sha=os.environ.get("APPROVED_CONTROLLER_SHA"),
        )
        manifest_evidence = evidence if source_result["migration_changes"] else None
        validate_schema_result(source_result, baseline, source_sha, manifest_evidence)
        archive_path = tmp / "source.tar.gz"
        reuse_build_id = os.environ.get("REUSE_BUILD_ID", "").strip()
        if reuse_build_id:
            build = json.loads(run(["gcloud", "builds", "describe", reuse_build_id,
                                    "--project", project, "--region", region, "--format=json"]))
            try:
                reused = select_reusable_build(
                    build, build_id=reuse_build_id, image_uri=image_uri,
                    source_sha=source_sha, source_bucket=bucket,
                )
            except ValueError as exc:
                raise SystemExit(str(exc)) from exc
            build_id = reused["build_id"]
            source_uri = reused["source_uri"]
            archive_hash = reused["source_archive_sha256"]
            tag = reused["image_tag"]
            digest = reused["image_digest"]
            resolved_source_uri = reused["resolved_source_uri"]
            run(["gcloud", "storage", "cp", source_uri, str(archive_path)], capture=False)
            if hashlib.sha256(archive_path.read_bytes()).hexdigest() != archive_hash:
                raise SystemExit("reusable source archive does not match the successful build record")
            if promotion_service_account:
                ensure_archive_read_access(source_uri, promotion_service_account)
        else:
            archive_bytes = subprocess.run(["git", "archive", "--format=tar", source_sha], cwd=repo,
                                           check=True, capture_output=True, timeout=120).stdout
            with tarfile.open(fileobj=__import__("io").BytesIO(archive_bytes), mode="r:") as tar:
                with tarfile.open(archive_path, mode="w:gz", compresslevel=6) as gz:
                    for member in tar.getmembers():
                        data = tar.extractfile(member) if member.isfile() else None
                        gz.addfile(member, data)
            archive_hash = hashlib.sha256(archive_path.read_bytes()).hexdigest()
            tag = f"candidate-{source_sha[:12]}-{os.environ['GITHUB_RUN_ID']}-{os.environ['GITHUB_RUN_ATTEMPT']}"
            object_name = f"release-candidates/{source_sha}/{tag}.tar.gz"
            source_uri = f"gs://{bucket}/{object_name}"
            run(["gcloud", "storage", "cp", "--if-generation-match=0",
                 str(archive_path), source_uri], capture=False)
            if promotion_service_account:
                ensure_archive_read_access(source_uri, promotion_service_account)
            substitutions = {
                "_IMAGE_TAG": tag,
                "_SOURCE_SHA": source_sha,
                "_SOURCE_ARCHIVE_SHA256": archive_hash,
                "_SUPABASE_URL": os.environ["SUPABASE_URL"],
                "_SUPABASE_KEY": os.environ["SUPABASE_PUBLISHABLE_KEY"],
                "_EXPECTED_PROJECT_ID": os.environ["EXPECTED_SUPABASE_PROJECT_ID"],
            }
            config = {
                "steps": [
                    {"name": "gcr.io/cloud-builders/gsutil",
                     "args": ["cp", source_uri, "/workspace/source.tar.gz"]},
                    {"name": "gcr.io/cloud-builders/gcloud", "entrypoint": "bash",
                     "args": ["-ceu", "echo '${_SOURCE_ARCHIVE_SHA256}  /workspace/source.tar.gz' | sha256sum -c - && mkdir -p /workspace/source && tar -xzf /workspace/source.tar.gz -C /workspace/source && echo 'Building exact source ${_SOURCE_SHA}'"]},
                    {"name": "gcr.io/cloud-builders/docker", "dir": "source",
                     "args": ["build", "--build-arg", "NEXT_PUBLIC_SUPABASE_URL=${_SUPABASE_URL}",
                              "--build-arg", "NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY=${_SUPABASE_KEY}",
                              "--build-arg", "CLASFLO_EXPECTED_SUPABASE_PROJECT_ID=${_EXPECTED_PROJECT_ID}",
                              "--build-arg", "NEXT_PUBLIC_CLASFLO_CLOUD_RUN_TEST_ORIGIN=",
                              "--tag", f"{image_uri}:${{_IMAGE_TAG}}", "."]},
                ],
                "images": [f"{image_uri}:${{_IMAGE_TAG}}"],
                "options": cloud_build_options(),
                "substitutions": substitutions,
            }
            config_path = tmp / "cloudbuild.json"
            config_path.write_text(json.dumps(config), encoding="utf-8")
            build_service_account = os.environ["BUILD_SERVICE_ACCOUNT"]
            if not build_service_account.startswith("projects/"):
                build_service_account = f"projects/{project}/serviceAccounts/{build_service_account}"
            run(["gcloud", "beta", "builds", "submit", source_uri, "--project", project,
                 "--region", region, "--config", str(config_path),
                 "--service-account", build_service_account,
                 "--gcs-source-staging-dir",
                 f"gs://{bucket}/cloud-build-staging/{source_sha}/{tag}",
                 "--format=json", "--quiet"], timeout=7200)
            builds = json.loads(run(["gcloud", "builds", "list", "--project", project,
                                     "--region", region, "--limit", "100", "--format=json"]))
            try:
                build = select_build_record(builds, source_sha=source_sha,
                                            source_archive_sha256=archive_hash, image_tag=tag)
            except ValueError as exc:
                raise SystemExit(str(exc))
            build_id = build.get("id")
            if not build_id:
                raise SystemExit("Cloud Build list returned a matching record without an ID")
            result_rows = build.get("results", {}).get("images", [])
            row = next((x for x in result_rows if x.get("name") == f"{image_uri}:{tag}"), None)
            if not row or not row.get("digest"):
                raise SystemExit("successful build did not report an immutable image digest")
            digest = row["digest"]
            resolved_source_uri = verify_build_record(
                build, build_id=build_id, image_uri=image_uri, digest=digest,
                source_sha=source_sha, source_archive_sha256=archive_hash,
                source_uri=source_uri)
        describe = json.loads(run(["gcloud", "artifacts", "docker", "images", "describe",
                                  f"{image_uri}@{digest}", "--project", project,
                                  "--show-provenance", "--format=json"]))
        cli_provenance = slsa_verifier_compatible_payload(
            describe, image_uri=image_uri, digest=digest, build_id=build_id,
            project_id=project, project_number=project_number, region=region,
            source_sha=source_sha, source_archive_sha256=archive_hash,
            source_uri=source_uri, resolved_source_uri=resolved_source_uri,
        )
        provenance_path = tmp / "provenance.json"
        provenance_path.write_text(json.dumps(cli_provenance), encoding="utf-8")
        bin_dir = tmp / "bin"
        bin_dir.mkdir()
        env = dict(os.environ, GOBIN=str(bin_dir))
        run(["go", "install", "github.com/slsa-framework/slsa-verifier/v2/cli/slsa-verifier@v2.7.1"],
            env=env, timeout=600)
        run([str(bin_dir / "slsa-verifier"), "verify-image", f"{image_uri}@{digest}",
             "--provenance-path", str(provenance_path),
             "--builder-id=https://cloudbuild.googleapis.com/GoogleHostedWorker",
             "--source-uri", resolved_source_uri], timeout=600)
        manifest = {
            "format": "clasflo-release-candidate/v2", "source_sha": source_sha,
            "schema_baseline_sha": baseline, "schema": source_result,
            "schema_evidence": manifest_evidence,
            "source_archive_sha256": archive_hash, "source_uri": source_uri,
            "build_id": build_id, "image_uri": image_uri, "image_digest": digest,
            "provenance_verified": True, "controller_sha": os.environ["CONTROLLER_SHA"],
            "promotion_controller_sha": os.environ["PROMOTION_CONTROLLER_SHA"],
            "prepared_seconds": round(time.monotonic() - started, 3),
            "prepared_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
        validate_candidate_manifest(manifest)
        candidate_directory = "candidates" if candidate_environment == "isolated" else "production-candidates"
        candidate_dir = repo / ".release" / candidate_directory
        candidate_dir.mkdir(parents=True, exist_ok=True)
        manifest_path = candidate_dir / f"{source_sha}.json"
        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(manifest, indent=2))


if __name__ == "__main__":
    main()
