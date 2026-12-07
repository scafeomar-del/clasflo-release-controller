#!/usr/bin/env python3
"""Build one immutable image from an exact private application commit."""

import hashlib
import json
import os
import pathlib
import subprocess
import tarfile
import tempfile
import time
import urllib.parse

from release_controller import schema_check, validate_candidate_manifest, verify_artifact_provenance, verify_build_record


def run(args, *, cwd=None, capture=True, timeout=3600, env=None):
    result = subprocess.run(args, cwd=cwd, check=True, timeout=timeout, env=env,
                            capture_output=capture, text=capture)
    return result.stdout if capture else ""


def main():
    started = time.monotonic()
    repo = pathlib.Path.cwd()
    source_sha = os.environ["SOURCE_SHA"]
    baseline = os.environ["SCHEMA_BASELINE_SHA"]
    project = os.environ["CLOUD_PROJECT"]
    region = os.environ["CLOUD_REGION"]
    repository = os.environ["ARTIFACT_REPOSITORY"]
    image_name = os.environ["IMAGE_NAME"]
    bucket = os.environ["SOURCE_BUCKET"]
    image_uri = f"{region}-docker.pkg.dev/{project}/{repository}/{image_name}"
    with tempfile.TemporaryDirectory(prefix="clasflo-release-") as td:
        tmp = pathlib.Path(td)
        actual = run(["git", "rev-parse", "HEAD"], cwd=repo).strip()
        if actual != source_sha:
            raise SystemExit("checkout does not match the exact selected source SHA")
        source_result = schema_check(baseline, source_sha, repo)
        archive_path = tmp / "source.tar.gz"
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
        run(["gcloud", "storage", "cp", str(archive_path), source_uri])
        substitutions = {
            "_IMAGE_TAG": tag,
            "_SOURCE_SHA": source_sha,
            "_SOURCE_ARCHIVE_SHA256": archive_hash,
            "_SUPABASE_URL": os.environ["SUPABASE_URL"],
            "_SUPABASE_KEY": os.environ["SUPABASE_PUBLISHABLE_KEY"],
            "_EXPECTED_PROJECT_ID": os.environ["EXPECTED_SUPABASE_PROJECT_ID"],
        }
        config = {
            "steps": [{
                "name": "gcr.io/cloud-builders/docker",
                "args": ["build", "--build-arg", "NEXT_PUBLIC_SUPABASE_URL=${_SUPABASE_URL}",
                         "--build-arg", "NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY=${_SUPABASE_KEY}",
                         "--build-arg", "CLASFLO_EXPECTED_SUPABASE_PROJECT_ID=${_EXPECTED_PROJECT_ID}",
                         "--build-arg", "NEXT_PUBLIC_CLASFLO_CLOUD_RUN_TEST_ORIGIN=",
                         "--tag", f"{image_uri}:${{_IMAGE_TAG}}", "."],
            }],
            "images": [f"{image_uri}:${{_IMAGE_TAG}}"],
            "options": {"requestedVerifyOption": "VERIFIED", "logging": "CLOUD_LOGGING_ONLY"},
            "substitutions": substitutions,
        }
        config_path = tmp / "cloudbuild.json"
        config_path.write_text(json.dumps(config), encoding="utf-8")
        output = run(["gcloud", "builds", "submit", source_uri, "--project", project,
                      "--region", region, "--config", str(config_path),
                      "--service-account", os.environ["BUILD_SERVICE_ACCOUNT"],
                      "--format=json", "--quiet"], timeout=7200)
        submit = json.loads(output)
        build_id = submit.get("id")
        if not build_id:
            raise SystemExit("Cloud Build submission returned no build ID")
        build = json.loads(run(["gcloud", "builds", "describe", build_id, "--project", project,
                                "--region", region, "--format=json"]))
        result_rows = build.get("results", {}).get("images", [])
        row = next((x for x in result_rows if x.get("name") == f"{image_uri}:{tag}"), None)
        if not row or not row.get("digest"):
            raise SystemExit("successful build did not report an immutable image digest")
        digest = row["digest"]
        verify_build_record(build, build_id=build_id, image_uri=image_uri, digest=digest,
                            source_sha=source_sha, source_archive_sha256=archive_hash,
                            source_uri=source_uri)
        describe = json.loads(run(["gcloud", "artifacts", "docker", "images", "describe",
                                  f"{image_uri}@{digest}", "--project", project,
                                  "--show-provenance", "--format=json"]))
        provenance_path = tmp / "provenance.json"
        provenance_path.write_text(json.dumps(describe), encoding="utf-8")
        verify_artifact_provenance(describe, image_uri=image_uri, digest=digest,
                                   build_id=build_id, project_id=project, region=region)
        bin_dir = tmp / "bin"
        bin_dir.mkdir()
        env = dict(os.environ, GOBIN=str(bin_dir))
        run(["go", "install", "github.com/slsa-framework/slsa-verifier/v2/cli/slsa-verifier@v2.7.1"],
            env=env, timeout=600)
        run([str(bin_dir / "slsa-verifier"), "verify-image", f"{image_uri}@{digest}",
             "--provenance-path", str(provenance_path), "--source-uri", source_uri,
             "--builder-id=https://cloudbuild.googleapis.com/GoogleHostedWorker"], timeout=600)
        manifest = {
            "format": "clasflo-release-candidate/v1", "source_sha": source_sha,
            "schema_baseline_sha": baseline, "schema": source_result,
            "source_archive_sha256": archive_hash, "source_uri": source_uri,
            "build_id": build_id, "image_uri": image_uri, "image_digest": digest,
            "provenance_verified": True, "controller_sha": os.environ["CONTROLLER_SHA"],
            "prepared_seconds": round(time.monotonic() - started, 3),
            "prepared_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
        validate_candidate_manifest(manifest)
        candidate_dir = repo / ".release" / "candidates"
        candidate_dir.mkdir(parents=True, exist_ok=True)
        manifest_path = candidate_dir / f"{source_sha}.json"
        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        run(["git", "config", "user.name", "github-actions[bot]"], cwd=repo)
        run(["git", "config", "user.email", "41898282+github-actions[bot]@users.noreply.github.com"], cwd=repo)
        run(["git", "switch", "-c", f"release-candidate/{source_sha[:12]}"], cwd=repo)
        run(["git", "add", str(manifest_path.relative_to(repo))], cwd=repo)
        run(["git", "commit", "-m", f"Prepare release candidate {source_sha[:12]}"], cwd=repo)
        run(["git", "push", "--set-upstream", "origin", f"release-candidate/{source_sha[:12]}"], cwd=repo)
        title = f"Release candidate {source_sha[:12]}"
        body = ("Approval of this private candidate authorizes promotion of the exact image digest below. "
                "The deployment workflow re-verifies the manifest and provenance; it does not rebuild.\n\n"
                f"Source: `{source_sha}`\nImage: `{image_uri}@{digest}`\nBuild: `{build_id}`")
        run(["gh", "pr", "create", "--repo", os.environ["GITHUB_TOKEN_CONTEXT_REPOSITORY"],
             "--base", "main", "--head", f"release-candidate/{source_sha[:12]}",
             "--title", title, "--body", body], cwd=repo, env=dict(os.environ, GH_TOKEN=os.environ["GH_TOKEN"]), timeout=60)
        print(json.dumps(manifest, indent=2))


if __name__ == "__main__":
    main()
