#!/usr/bin/env python3
"""Promote only the private candidate manifest merged by a browser approval."""

import hashlib
import json
import os
import pathlib
import re
import subprocess
import tempfile
import time
import urllib.request
from datetime import datetime, timezone

from release_controller import (reverify_manifest_schema, validate_candidate_manifest,
                               configured_production_baseline,
                               slsa_verifier_compatible_payload, verify_build_record,
                               verify_human_authorization, verify_freshness,
                               check_emergency_stop, restore_traffic,
                               reject_duplicate_candidate, select_build_record,
                               validate_candidate_pr_paths, validate_recovery_pr_paths,
                               validate_recovery_manifest, validate_current_promotion_workflow,
                               validate_production_recovery_pr_paths,
                               validate_production_recovery_manifest,
                               verify_recovery_freshness, validate_candidate_workflow_pins,
                               fetch_merged_pr_for_commit, verify_manifest_controller_pins,
                               verify_production_recovery_freshness,
                               has_preconfigured_service_invoker, find_resumable_candidate_url,
                               validate_health_probe_token,
                               validate_production_candidate_workflow_pins,
                               validate_github_only_production_workflow_pins)


def run(args, *, capture=True, timeout=900, env=None):
    result = subprocess.run(args, check=True, timeout=timeout, env=env,
                            capture_output=capture, text=capture)
    return result.stdout if capture else ""


def read_exact_build_record(build_id, *, project, region, source_sha, archive_sha256):
    """Read only the manifest-named build using the existing builds.get permission."""
    record = json.loads(run(["gcloud", "builds", "describe", build_id,
                             "--project", project, "--region", region, "--format=json"]))
    return select_build_record([record], build_id=build_id, source_sha=source_sha,
                               source_archive_sha256=archive_sha256)


def verify_production_candidate_only():
    """Revalidate a production manifest and image without deploying or routing."""
    repo_name = os.environ["GITHUB_TOKEN_CONTEXT_REPOSITORY"]
    current_main_sha = os.environ["GITHUB_SHA"]
    commit = os.environ.get("EXPECTED_CANDIDATE_MANIFEST_COMMIT_SHA", "")
    source_sha = ""
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise SystemExit("exact production promotion commit SHA is required")
    controller_sha = os.environ.get("CONTROLLER_SHA", "")
    controller_root = pathlib.Path(__file__).resolve().parent.parent
    actual_controller_sha = subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=controller_root, text=True, timeout=30).strip()
    if not re.fullmatch(r"[0-9a-f]{40}", controller_sha) or controller_sha != actual_controller_sha:
        raise SystemExit("production workflow controller pin does not match the executing controller revision")
    try:
        parent = run(["git", "rev-parse", f"{commit}^1"]).strip()
        changed = run(["git", "diff", "--name-only", f"{parent}", commit]).splitlines()
        candidate_paths = [path for path in changed
                           if path.startswith(".release/production-candidates/") and path.endswith(".json")]
        recovery_paths = [path for path in changed
                          if path.startswith(".release/production-recoveries/") and path.endswith(".json")]
        gh_api = lambda api_path: json.loads(run(["gh", "api", api_path]))
        recovery_pr = None
        if len(candidate_paths) == 1 and not recovery_paths:
            manifest_path = candidate_paths[0]
            candidate_commit = commit
            candidate_pr = fetch_merged_pr_for_commit(repo_name, candidate_commit, gh_api)
            candidate_parent = parent
            manifest_raw = run(["git", "show", f"{candidate_commit}:{manifest_path}"])
            manifest = json.loads(manifest_raw)
            validate_candidate_manifest(manifest)
            source_sha = manifest["source_sha"]
            validate_candidate_pr_paths(changed, source_sha, environment="production")
            if manifest["source_sha"] != source_sha:
                raise ValueError("production candidate source mismatch")
            if candidate_parent != source_sha:
                from release_controller import verify_retake716_pin_handoff
                if (manifest["controller_sha"] != controller_sha
                        or manifest["promotion_controller_sha"] != controller_sha):
                    raise ValueError("production candidate pin handoff requires exact executing controller")
                verify_retake716_pin_handoff(
                    source_sha, candidate_parent, ".",
                    approved_controller_sha=controller_sha,
                    preparation_controller_sha=manifest["controller_sha"])
            verify_human_authorization(
                candidate_pr, allowed_actor_id=os.environ["ALLOWED_ACTOR_ID"],
                commit_sha=candidate_commit, source_sha=candidate_parent)
            verify_freshness(manifest["source_sha"], current_main_sha, repo_root=".",
                             approved_controller_sha=manifest["promotion_controller_sha"],
                             approved_preparation_controller_sha=manifest["controller_sha"],
                             candidate_manifest_commit_sha=candidate_commit,
                             current_controller_sha=controller_sha)
            recovery = False
        elif len(recovery_paths) == 1 and not candidate_paths:
            recovery_path = recovery_paths[0]
            recovery = json.loads(run(["git", "show", f"{commit}:{recovery_path}"]))
            source_sha = recovery.get("source_sha", "")
            validate_production_recovery_pr_paths(changed, source_sha)
            candidate_commit = recovery.get("candidate_manifest_commit", "")
            candidate_pr = fetch_merged_pr_for_commit(repo_name, candidate_commit, gh_api)
            recovery_pr = fetch_merged_pr_for_commit(repo_name, commit, gh_api)
            candidate_parent = run(["git", "rev-parse", f"{candidate_commit}^1"]).strip()
            candidate_changed = run(["git", "diff", "--name-only",
                                     f"{candidate_parent}", candidate_commit]).splitlines()
            manifest_path = validate_candidate_pr_paths(
                candidate_changed, source_sha, environment="production")
            manifest_raw = run(["git", "show", f"{candidate_commit}:{manifest_path}"])
            manifest = json.loads(manifest_raw)
            validate_candidate_manifest(manifest)
            if candidate_parent != source_sha:
                raise ValueError("original production candidate is not bound to its exact source parent")
            verify_human_authorization(
                candidate_pr, allowed_actor_id=os.environ["ALLOWED_ACTOR_ID"],
                commit_sha=candidate_commit, source_sha=candidate_parent)
            verify_human_authorization(
                recovery_pr, allowed_actor_id=os.environ["ALLOWED_ACTOR_ID"],
                commit_sha=commit, source_sha=parent)
            manifest_hash = hashlib.sha256(manifest_raw.encode("utf-8")).hexdigest()
            validate_production_recovery_manifest(
                recovery, manifest, candidate_commit=candidate_commit,
                candidate_manifest_sha256=manifest_hash, candidate_pr=candidate_pr)
            current_manifest = run(["git", "show", f"{parent}:{manifest_path}"])
            if hashlib.sha256(current_manifest.encode("utf-8")).hexdigest() != manifest_hash:
                raise ValueError("original production candidate manifest changed after its approval")
            verify_freshness(source_sha, candidate_parent, repo_root=".",
                             approved_controller_sha=manifest["promotion_controller_sha"])
            verify_production_recovery_freshness(
                source_sha, candidate_parent, parent, ".",
                original_controller_sha=manifest["promotion_controller_sha"],
                current_controller_sha=controller_sha,
                original_preparation_controller_sha=manifest["controller_sha"],
                recovery_record=recovery)
        else:
            raise ValueError("production promotion commit must contain exactly one candidate or recovery record")
    except ValueError as exc:
        raise SystemExit(str(exc)) from exc

    if manifest["source_sha"] != source_sha:
        raise SystemExit("production candidate manifest source SHA does not match the human approval")
    try:
        prep_shas = json.loads(os.environ["PREPARATION_CONTROLLER_SHAS_JSON"])
        current_pin_manifest = dict(manifest)
        current_pin_manifest["promotion_controller_sha"] = controller_sha
        verify_manifest_controller_pins(
            manifest, preparation_shas=prep_shas,
            approved_promotion_shas=[manifest["promotion_controller_sha"], controller_sha])
        prepare_workflow = run(["git", "show", f"{current_main_sha}:.github/workflows/prepare-production-release-candidate.yml"])
        if os.environ.get("GITHUB_ONLY_PRODUCTION", "false").lower() == "true":
            promotion_workflow = run([
                "git", "show", f"{current_main_sha}:.github/workflows/promote-production-release.yml"])
            validate_github_only_production_workflow_pins(
                current_pin_manifest, prepare_workflow, promotion_workflow,
                promotion_sha=controller_sha,
                preparation_shas=prep_shas,
                repository_id=os.environ["EXPECTED_REPOSITORY_ID"],
                owner_id=os.environ["EXPECTED_OWNER_ID"],
                actor_id=os.environ["ALLOWED_ACTOR_ID"])
        else:
            release_workflow = run(["git", "show", f"{current_main_sha}:.github/workflows/clasflo-cloud-run-release.yml"])
            validate_production_candidate_workflow_pins(
                manifest, prepare_workflow, release_workflow,
                candidate_source_sha=source_sha,
                candidate_manifest_commit_sha=commit,
                executing_controller_sha=controller_sha)
        reverify_manifest_schema(
            manifest, repo_root=".", github_token=os.environ.get("GH_TOKEN"),
            repo_full_name=repo_name,
            expected_repository_id=os.environ["EXPECTED_REPOSITORY_ID"],
            expected_actor_id=os.environ["ALLOWED_ACTOR_ID"],
            trusted_production_baseline=configured_production_baseline(),
            trusted_controller_sha=controller_sha,
        )
    except (KeyError, json.JSONDecodeError, ValueError) as exc:
        raise SystemExit(str(exc)) from exc

    project = os.environ["CLOUD_PROJECT"]
    project_number = os.environ["CLOUD_PROJECT_NUMBER"]
    region = os.environ["CLOUD_REGION"]
    image_uri = manifest["image_uri"]
    if not project_number.isdigit():
        raise SystemExit("Cloud project number is invalid")
    expected_prefix = f"{region}-docker.pkg.dev/{project}/{os.environ['ARTIFACT_REPOSITORY']}/"
    if not image_uri.startswith(expected_prefix):
        raise SystemExit("candidate image is outside the production Artifact Registry")
    if not manifest["source_uri"].startswith("gs://"):
        raise SystemExit("candidate source archive URI is invalid")

    with tempfile.TemporaryDirectory(prefix="clasflo-prod-candidate-verify-") as td:
        archive_path = pathlib.Path(td) / "source.tar.gz"
        run(["gcloud", "storage", "cp", manifest["source_uri"], str(archive_path)])
        archive_hash = hashlib.sha256(archive_path.read_bytes()).hexdigest()
        if archive_hash != manifest["source_archive_sha256"]:
            raise SystemExit("source archive no longer matches the production candidate manifest")
        try:
            build = read_exact_build_record(
                manifest["build_id"], project=project, region=region,
                source_sha=source_sha, archive_sha256=archive_hash)
        except ValueError as exc:
            raise SystemExit(str(exc)) from exc
        resolved_source_uri = verify_build_record(
            build, build_id=manifest["build_id"], image_uri=image_uri,
            digest=manifest["image_digest"], source_sha=source_sha,
            source_archive_sha256=archive_hash, source_uri=manifest["source_uri"])
        image = f"{image_uri}@{manifest['image_digest']}"
        provenance = json.loads(run(["gcloud", "artifacts", "docker", "images", "describe",
                                     image, "--project", project, "--show-provenance", "--format=json"]))
        payload = slsa_verifier_compatible_payload(
            provenance, image_uri=image_uri, digest=manifest["image_digest"],
            build_id=manifest["build_id"], project_id=project, project_number=project_number,
            region=region, source_sha=source_sha,
            source_archive_sha256=archive_hash, source_uri=manifest["source_uri"],
            resolved_source_uri=resolved_source_uri)
        provenance_path = pathlib.Path(td) / "provenance.json"
        provenance_path.write_text(json.dumps(payload), encoding="utf-8")
        bin_dir = pathlib.Path(td) / "bin"
        bin_dir.mkdir()
        run(["go", "install", "github.com/slsa-framework/slsa-verifier/v2/cli/slsa-verifier@v2.7.1"],
            env=dict(os.environ, GOBIN=str(bin_dir)), timeout=600)
        run([str(bin_dir / "slsa-verifier"), "verify-image", image,
             "--provenance-path", str(provenance_path), "--source-uri", resolved_source_uri,
             "--builder-id=https://cloudbuild.googleapis.com/GoogleHostedWorker"], timeout=600)
    output = os.environ.get("GITHUB_OUTPUT")
    if output:
        with open(output, "a", encoding="utf-8") as stream:
            stream.write(f"image={image}\n")
            stream.write(f"source_sha={source_sha}\n")
            stream.write(f"manifest_commit_sha={candidate_commit}\n")
            stream.write(f"promotion_commit_sha={commit}\n")
            stream.write(f"recovery_commit_sha={commit if recovery else ''}\n")
            stream.write(f"recovery_approval_verified={'true' if recovery else 'false'}\n")
            stream.write("candidate_verified=true\n")
    print(f"PRODUCTION CANDIDATE VERIFIED: source={source_sha}; immutable digest and SLSA provenance passed")


def main():
    started = time.monotonic()
    check_emergency_stop(os.environ.get("EMERGENCY_STOP", "false"))
    if (os.environ.get("CANDIDATE_ENVIRONMENT", "isolated") == "production"
            and os.environ.get("VERIFY_ONLY", "false").lower() == "true"):
        verify_production_candidate_only()
        return
    repo_name = os.environ["GITHUB_TOKEN_CONTEXT_REPOSITORY"]
    commit = os.environ["GITHUB_SHA"]
    gh_api = lambda api_path: json.loads(run(["gh", "api", api_path]))
    changed = run(["git", "diff", "--name-only", f"{commit}^1", commit]).splitlines()
    candidate_paths = [p for p in changed if p.startswith(".release/candidates/") and p.endswith(".json")]
    recovery_paths = [p for p in changed if p.startswith(".release/recoveries/") and p.endswith(".json")]
    controller_sha = os.environ["CONTROLLER_SHA"]
    try:
        preparation_shas = json.loads(os.environ["PREPARATION_CONTROLLER_SHAS_JSON"])
        candidate_promotion_shas = json.loads(os.environ["CANDIDATE_PROMOTION_CONTROLLER_SHAS_JSON"])
    except (KeyError, json.JSONDecodeError) as exc:
        raise SystemExit("controller SHA allowlist inputs are invalid") from exc

    promoter_path = ".github/workflows/promote-release-candidate.yml"
    parent = run(["git", "rev-parse", f"{commit}^1"]).strip()
    approval_pr = None
    recovery_pr = None
    candidate_pr = None
    candidate_commit = commit
    if len(candidate_paths) == 1 and not recovery_paths:
        manifest_path = candidate_paths[0]
        manifest_raw = run(["git", "show", f"{commit}:{manifest_path}"])
        manifest = json.loads(manifest_raw)
        validate_candidate_manifest(manifest)
        validate_candidate_pr_paths(changed, manifest["source_sha"])
        candidate_pr = fetch_merged_pr_for_commit(repo_name, commit, gh_api)
        verify_human_authorization(candidate_pr, allowed_actor_id=os.environ["ALLOWED_ACTOR_ID"],
                                   commit_sha=commit, source_sha=parent)
        verify_manifest_controller_pins(
            manifest, preparation_shas=preparation_shas,
            approved_promotion_shas=candidate_promotion_shas)
        candidate_prepare_workflow = run(["git", "show", f"{commit}:.github/workflows/prepare-release-candidate.yml"])
        candidate_promote_workflow = run(["git", "show", f"{commit}:{promoter_path}"])
        validate_candidate_workflow_pins(manifest, candidate_prepare_workflow, candidate_promote_workflow)
        source_sha = manifest["source_sha"]
        verify_freshness(source_sha, parent, repo_root=".",
                         approved_controller_sha=manifest["promotion_controller_sha"])
        approval_pr = candidate_pr
    elif len(recovery_paths) == 1 and not candidate_paths:
        recovery_path = recovery_paths[0]
        recovery_raw = run(["git", "show", f"{commit}:{recovery_path}"])
        recovery = json.loads(recovery_raw)
        candidate_commit = recovery.get("candidate_manifest_commit")
        if not isinstance(candidate_commit, str) or not re.fullmatch(r"[0-9a-f]{40}", candidate_commit):
            raise SystemExit("recovery record does not identify a full candidate manifest commit")
        try:
            candidate_pr = fetch_merged_pr_for_commit(repo_name, candidate_commit, gh_api)
            recovery_pr = fetch_merged_pr_for_commit(repo_name, commit, gh_api)
        except ValueError as exc:
            raise SystemExit(str(exc)) from exc
        candidate_parent = run(["git", "rev-parse", f"{candidate_commit}^1"]).strip()
        candidate_changed = run(["git", "diff", "--name-only",
                                 f"{candidate_commit}^1", candidate_commit]).splitlines()
        candidate_manifest_paths = [p for p in candidate_changed
                                    if p.startswith(".release/candidates/") and p.endswith(".json")]
        if len(candidate_manifest_paths) != 1:
            raise SystemExit("original approval commit does not contain exactly one candidate manifest")
        manifest_path = candidate_manifest_paths[0]
        manifest_raw = run(["git", "show", f"{candidate_commit}:{manifest_path}"])
        manifest = json.loads(manifest_raw)
        validate_candidate_manifest(manifest)
        validate_candidate_pr_paths(candidate_changed, manifest["source_sha"])
        validate_recovery_pr_paths(changed, manifest["source_sha"])
        verify_human_authorization(candidate_pr, allowed_actor_id=os.environ["ALLOWED_ACTOR_ID"],
                                   commit_sha=candidate_commit, source_sha=candidate_parent)
        verify_human_authorization(recovery_pr, allowed_actor_id=os.environ["ALLOWED_ACTOR_ID"],
                                   commit_sha=commit, source_sha=parent)
        manifest_hash = hashlib.sha256(manifest_raw.encode("utf-8")).hexdigest()
        validate_recovery_manifest(
            recovery, manifest, candidate_commit=candidate_commit,
            candidate_manifest_sha256=manifest_hash, candidate_pr=candidate_pr)
        current_manifest_raw = run(["git", "show", f"{parent}:{manifest_path}"])
        if hashlib.sha256(current_manifest_raw.encode("utf-8")).hexdigest() != manifest_hash:
            raise SystemExit("original candidate manifest changed after its approval")
        try:
            verify_manifest_controller_pins(
                manifest, preparation_shas=preparation_shas,
                approved_promotion_shas=candidate_promotion_shas)
            candidate_prepare_workflow = run(["git", "show", f"{candidate_commit}:.github/workflows/prepare-release-candidate.yml"])
            candidate_promote_workflow = run(["git", "show", f"{candidate_commit}:{promoter_path}"])
            validate_candidate_workflow_pins(manifest, candidate_prepare_workflow, candidate_promote_workflow)
            verify_freshness(manifest["source_sha"], candidate_parent, repo_root=".",
                             approved_controller_sha=manifest["promotion_controller_sha"])
            verify_recovery_freshness(
                manifest["source_sha"], candidate_parent, parent, ".",
                original_controller_sha=manifest["promotion_controller_sha"],
                current_controller_sha=controller_sha)
        except ValueError as exc:
            raise SystemExit(str(exc)) from exc
        approval_pr = recovery_pr
        source_sha = manifest["source_sha"]
    else:
        raise SystemExit("promotion commit must contain exactly one candidate or recovery metadata record")

    current_promoter = run(["git", "show", f"{commit}:{promoter_path}"])
    try:
        validate_current_promotion_workflow(
            current_promoter, controller_sha=controller_sha,
            preparation_shas=preparation_shas,
            candidate_promotion_shas=candidate_promotion_shas,
            repository_id=os.environ["EXPECTED_REPOSITORY_ID"],
            owner_id=os.environ["EXPECTED_OWNER_ID"], actor_id=os.environ["ALLOWED_ACTOR_ID"])
    except ValueError as exc:
        raise SystemExit(str(exc)) from exc
    if f"promote.yml@{controller_sha}" not in current_promoter:
        raise SystemExit("promotion caller does not pin the currently executing controller")
    if "cloud_project_number:" not in current_promoter:
        raise SystemExit("promotion workflow does not pass the Cloud project number")
    baseline = os.environ["SCHEMA_BASELINE_SHA"]
    if manifest["schema_baseline_sha"] != baseline:
        raise SystemExit("candidate schema baseline differs from the approved isolated baseline")
    run(["git", "cat-file", "-e", f"{source_sha}^{{commit}}"])
    run(["git", "merge-base", "--is-ancestor", source_sha, commit])
    try:
        reverify_manifest_schema(
            manifest, repo_root=".", github_token=os.environ.get("GH_TOKEN"),
            repo_full_name=repo_name,
            expected_repository_id=os.environ["EXPECTED_REPOSITORY_ID"],
            expected_actor_id=os.environ["EXPECTED_ACTOR_ID"],
            trusted_production_baseline=configured_production_baseline(),
            trusted_controller_sha=controller_sha,
        )
    except ValueError as exc:
        raise SystemExit(str(exc)) from exc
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
        cli_provenance = slsa_verifier_compatible_payload(
            provenance, image_uri=image_uri, digest=digest, build_id=build_id,
            project_id=project, project_number=project_number, region=region,
            source_sha=source_sha, source_archive_sha256=archive_hash,
            source_uri=source_uri, resolved_source_uri=resolved_source_uri,
        )
        provenance_path = tmp / "provenance.json"
        provenance_path.write_text(json.dumps(cli_provenance), encoding="utf-8")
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
        candidate_url = None
        existing = subprocess.run(["gcloud", "run", "services", "describe", service,
                                   "--project", project, "--region", region, "--format=json"],
                                  capture_output=True, text=True, timeout=60)
        if existing.returncode == 0:
            previous_service = json.loads(existing.stdout)
            prior_traffic = previous_service.get("status", {}).get("traffic", [])
            revisions = json.loads(run(["gcloud", "run", "revisions", "list", "--service", service,
                                        "--project", project, "--region", region, "--format=json"]))
            try:
                candidate_url = find_resumable_candidate_url(revisions, previous_service, image)
                if not candidate_url:
                    existing_images = {container.get("image") for revision in revisions
                                       for container in revision.get("spec", {}).get("containers", [])}
                    reject_duplicate_candidate(existing_branch=False,
                                               existing_image_revisions=existing_images,
                                               image=image)
            except ValueError as exc:
                raise SystemExit(str(exc))
        if not candidate_url:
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
        else:
            service_data = previous_service
        service_url = service_data.get("status", {}).get("url")
        if not service_url:
            raise SystemExit("Cloud Run did not return the service URL")
        candidate_rows = [row for row in service_data.get("status", {}).get("traffic", [])
                          if isinstance(row, dict) and row.get("tag") == "approved-candidate"]
        if (len(candidate_rows) != 1 or not isinstance(candidate_rows[0].get("revisionName"), str)
                or not candidate_rows[0].get("revisionName")):
            raise SystemExit("Cloud Run did not identify the unique approved candidate revision")
        candidate_revision_name = candidate_rows[0]["revisionName"]
        try:
            token = validate_health_probe_token(
                os.environ.get("CANDIDATE_HEALTH_ID_TOKEN", ""),
                os.environ.get("CANDIDATE_HEALTH_TOKEN_AUDIENCE", ""), service_url)
        except ValueError as exc:
            raise SystemExit(str(exc)) from exc
        request = urllib.request.Request(candidate_url.rstrip("/") + "/login",
                                         headers={"Authorization": f"Bearer {token}"})
        with urllib.request.urlopen(request, timeout=30) as response:
            if response.status != 200:
                raise SystemExit(f"candidate health probe returned HTTP {response.status}")
        try:
            run(["gcloud", "run", "services", "update-traffic", service, "--project", project,
                 "--region", region, f"--to-revisions={candidate_revision_name}=100",
                 "--quiet"], capture=False, timeout=600)
        except Exception:
            restore_traffic(run, prior_traffic, service, project, region)
            raise
        merge_time = datetime.fromisoformat(approval_pr["merged_at"].replace("Z", "+00:00"))
        approval_to_promotion = round((datetime.now(timezone.utc) - merge_time).total_seconds(), 3)
        result = {
            "format": "clasflo-release-result/v1", "candidate_source_sha": source_sha,
            "candidate_manifest_commit": candidate_commit,
            "candidate_pr": candidate_pr["number"],
            "recovery_commit": commit if recovery_pr else None,
            "recovery_pr": recovery_pr["number"] if recovery_pr else None,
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
