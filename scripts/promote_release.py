#!/usr/bin/env python3
"""Promote only the private candidate manifest merged by a browser approval."""

import hashlib
import json
import os
import pathlib
import subprocess
import tempfile
import time
import urllib.request
from datetime import datetime, timezone

from release_controller import (schema_check, validate_candidate_manifest,
                               verify_artifact_provenance, verify_build_record,
                               verify_human_authorization, verify_freshness,
                               check_emergency_stop, restore_traffic,
                               reject_duplicate_candidate, select_build_record,
                               validate_candidate_pr_paths, fetch_merged_pr_for_commit,
                               verify_manifest_controller_pins, has_preconfigured_service_invoker)


def run(args, *, capture=True, timeout=900, env=None):
    result = subprocess.run(args, check=True, timeout=timeout, env=env,
                            capture_output=capture, text=capture)
    return result.stdout if capture else ""


def main():
    started = time.monotonic()
    check_emergency_stop(os.environ.get("EMERGENCY_STOP", "false"))
    repo_name = os.environ["GITHUB_TOKEN_CONTEXT_REPOSITORY"]
    commit = os.environ["GITHUB_SHA"]
    try:
        pr = fetch_merged_pr_for_commit(
            repo_name, commit,
            lambda api_path: json.loads(run(["gh", "api", api_path])),
        )
    except ValueError as exc:
        raise SystemExit(str(exc)) from exc
    changed = run(["git", "diff", "--name-only", f"{commit}^1", commit]).splitlines()
    paths = [p for p in changed if p.startswith(".release/candidates/") and p.endswith(".json")]
    promoter_path = ".github/workflows/promote-release-candidate.yml"
    if len(paths) != 1:
        raise SystemExit("promotion commit must contain exactly one release candidate manifest")
    manifest = json.loads(run(["git", "show", f"{commit}:{paths[0]}"]))
    validate_candidate_manifest(manifest)
    try:
        validate_candidate_pr_paths(changed, manifest["source_sha"])
    except ValueError as exc:
        raise SystemExit(str(exc))
    controller_sha = os.environ["CONTROLLER_SHA"]
    try:
        preparation_shas = json.loads(os.environ["PREPARATION_CONTROLLER_SHAS_JSON"])
        verify_manifest_controller_pins(manifest, preparation_shas=preparation_shas,
                                        promotion_sha=controller_sha)
    except (KeyError, json.JSONDecodeError, ValueError) as exc:
        raise SystemExit(str(exc)) from exc
    promoter = run(["git", "show", f"{commit}:{promoter_path}"])
    if f"promote.yml@{controller_sha}" not in promoter or f"controller_sha: {controller_sha}" not in promoter:
        raise SystemExit("candidate promotion workflow does not pin the approved controller")
    if "cloud_project_number:" not in promoter:
        raise SystemExit("candidate promotion workflow does not pass the project number")
    source_sha = manifest["source_sha"]
    first_parent = run(["git", "rev-parse", f"{commit}^1"]).strip()
    try:
        verify_human_authorization(pr, allowed_actor_id=os.environ["ALLOWED_ACTOR_ID"],
                                   commit_sha=commit, source_sha=first_parent)
        verify_freshness(source_sha, first_parent, repo_root=".")
    except ValueError as exc:
        raise SystemExit(str(exc))
    baseline = os.environ["SCHEMA_BASELINE_SHA"]
    if manifest["schema_baseline_sha"] != baseline:
        raise SystemExit("candidate schema baseline differs from the approved isolated baseline")
    run(["git", "cat-file", "-e", f"{source_sha}^{{commit}}"])
    run(["git", "merge-base", "--is-ancestor", source_sha, commit])
    source_result = json.loads(run(["python3", "-c",
         "import json,sys; from release_controller import schema_check; "
         "print(json.dumps(schema_check(sys.argv[1],sys.argv[2],'.')))" , baseline, source_sha],
         env=dict(os.environ, PYTHONPATH=os.environ["CONTROLLER_DIR"] + "/scripts")))
    if source_result.get("migration_changes"):
        raise SystemExit("schema-changing candidates are unsupported by this isolated prototype")
    if source_result != manifest.get("schema"):
        raise SystemExit("candidate schema evidence does not match the exact approved source commits")
    source_uri = manifest["source_uri"]
    image_uri = manifest["image_uri"]
    digest = manifest["image_digest"]
    build_id = manifest["build_id"]
    project = os.environ["CLOUD_PROJECT"]
    project_number = os.environ["CLOUD_PROJECT_NUMBER"]
    if not project_number.isdigit():
        raise SystemExit("Cloud project number is invalid")
    region = os.environ["CLOUD_REGION"]
    if not image_uri.startswith(f"{region}-docker.pkg.dev/{project}/{os.environ['ARTIFACT_REPOSITORY']}/"):
        raise SystemExit("candidate image is outside the isolated Artifact Registry")
    if not source_uri.startswith("gs://"):
        raise SystemExit("candidate source archive URI is invalid")
    with tempfile.TemporaryDirectory(prefix="clasflo-promote-") as td:
        tmp = pathlib.Path(td)
        archive_path = tmp / "source.tar.gz"
        run(["gcloud", "storage", "cp", source_uri, str(archive_path)])
        archive_hash = hashlib.sha256(archive_path.read_bytes()).hexdigest()
        if archive_hash != manifest["source_archive_sha256"]:
            raise SystemExit("source archive no longer matches the candidate manifest")
        builds = json.loads(run(["gcloud", "builds", "list", "--project", project,
                                 "--region", region, "--limit", "100", "--format=json"]))
        try:
            build = select_build_record(builds, build_id=build_id, source_sha=source_sha,
                                        source_archive_sha256=archive_hash)
        except ValueError as exc:
            raise SystemExit(str(exc))
        resolved_source_uri = verify_build_record(
            build, build_id=build_id, image_uri=image_uri,
            digest=digest, source_sha=source_sha,
            source_archive_sha256=archive_hash, source_uri=source_uri)
        image = f"{image_uri}@{digest}"
        provenance = json.loads(run(["gcloud", "artifacts", "docker", "images", "describe",
                                     image, "--project", project, "--show-provenance", "--format=json"]))
        verify_artifact_provenance(provenance, image_uri=image_uri, digest=digest,
                                   build_id=build_id, project_id=project,
                                   project_number=project_number, region=region,
                                   source_sha=source_sha, source_archive_sha256=archive_hash,
                                   source_uri=source_uri,
                                   resolved_source_uri=resolved_source_uri)
        provenance_path = tmp / "provenance.json"
        provenance_path.write_text(json.dumps(provenance), encoding="utf-8")
        bin_dir = tmp / "bin"
        bin_dir.mkdir()
        run(["go", "install", "github.com/slsa-framework/slsa-verifier/v2/cli/slsa-verifier@v2.7.1"],
            env=dict(os.environ, GOBIN=str(bin_dir)), timeout=600)
        run([str(bin_dir / "slsa-verifier"), "verify-image", image,
             "--provenance-path", str(provenance_path), "--source-uri", resolved_source_uri,
             "--builder-id=https://cloudbuild.googleapis.com/GoogleHostedWorker"], timeout=600)
        service = os.environ["TRIAL_SERVICE"]
        iam_policy = json.loads(run(["gcloud", "run", "services", "get-iam-policy", service,
                                     "--project", project, "--region", region, "--format=json"]))
        if not has_preconfigured_service_invoker(
                iam_policy, os.environ["PROMOTE_SERVICE_ACCOUNT"]):
            raise SystemExit("promotion identity lacks a preconfigured service-level Cloud Run invoker binding")
        prior_traffic = []
        existing = subprocess.run(["gcloud", "run", "services", "describe", service,
                                   "--project", project, "--region", region, "--format=json"],
                                  capture_output=True, text=True, timeout=60)
        if existing.returncode == 0:
            previous_service = json.loads(existing.stdout)
            prior_traffic = previous_service.get("status", {}).get("traffic", [])
            revisions = json.loads(run(["gcloud", "run", "revisions", "list", "--service", service,
                                        "--project", project, "--region", region, "--format=json"]))
            existing_images = {container.get("image") for revision in revisions
                               for container in revision.get("spec", {}).get("containers", [])}
            try:
                reject_duplicate_candidate(existing_branch=False,
                                           existing_image_revisions=existing_images,
                                           image=image)
            except ValueError as exc:
                raise SystemExit(str(exc))
        deploy = ["gcloud", "run", "deploy", service, "--project", project, "--region", region,
                  "--image", image, "--service-account", os.environ["RUNTIME_SERVICE_ACCOUNT"],
                  "--no-allow-unauthenticated", "--no-traffic", "--tag", "approved-candidate",
                  "--quiet"]
        run(deploy, capture=False, timeout=1800)
        service_data = json.loads(run(["gcloud", "run", "services", "describe", service,
                                       "--project", project, "--region", region, "--format=json"]))
        tagged = service_data.get("status", {}).get("traffic", [])
        candidate_url = next((row.get("url") for row in tagged if row.get("tag") == "approved-candidate"), None)
        if not candidate_url:
            raise SystemExit("Cloud Run did not return the tagged candidate URL")
        service_url = service_data.get("status", {}).get("url")
        if not service_url:
            raise SystemExit("Cloud Run did not return the service URL")
        token = run(["gcloud", "auth", "print-identity-token", "--audiences", service_url]).strip()
        request = urllib.request.Request(candidate_url.rstrip("/") + "/login",
                                         headers={"Authorization": f"Bearer {token}"})
        with urllib.request.urlopen(request, timeout=30) as response:
            if response.status != 200:
                raise SystemExit(f"candidate health probe returned HTTP {response.status}")
        try:
            run(["gcloud", "run", "services", "update-traffic", service, "--project", project,
                 "--region", region, "--to-latest=100", "--quiet"], capture=False, timeout=600)
        except Exception:
            restore_traffic(run, prior_traffic, service, project, region)
            raise
        merge_time = datetime.fromisoformat(pr["merged_at"].replace("Z", "+00:00"))
        approval_to_promotion = round((datetime.now(timezone.utc) - merge_time).total_seconds(), 3)
        result = {
            "format": "clasflo-release-result/v1", "candidate_source_sha": source_sha,
            "candidate_manifest_commit": commit, "candidate_pr": pr["number"],
            "image": image, "build_id": build_id, "cloud_run_service": service,
            "health": "GET /login returned HTTP 200 with authenticated request",
            "approval_to_promotion_seconds": approval_to_promotion,
            "promotion_job_seconds": round(time.monotonic() - started, 3),
            "promoted_at_utc": datetime.now(timezone.utc).isoformat(),
        }
        summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
        if summary_path:
            pathlib.Path(summary_path).write_text("## Isolated release promotion result\n\n```json\n" +
                json.dumps(result, indent=2) + "\n```\n", encoding="utf-8")
        print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
