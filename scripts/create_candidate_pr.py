#!/usr/bin/env python3
"""Create a private PR containing one verified release manifest."""

import json
import os
import pathlib
import re
import subprocess
import sys

from release_controller import (validate_candidate_manifest, reject_duplicate_candidate,
                               validate_candidate_workflow_pins,
                               validate_github_only_production_workflow_pins,
                               verify_freshness)


SECRET_PATTERNS = (
    (re.compile(r"(?i)(https?://)[^/@\s]+@"), r"\1[REDACTED]@"),
    (re.compile(r"(?i)(x-access-token:)[^@\s]+@"), r"\1[REDACTED]@"),
    (re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"), "[REDACTED]"),
)


def sanitize_diagnostic(value):
    text = str(value or "")
    for pattern, replacement in SECRET_PATTERNS:
        text = pattern.sub(replacement, text)
    text = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", " ", text)
    text = re.sub(r"\s+", " ", text)
    return text.strip()[:1000]


def run(args, *, cwd, env=None):
    try:
        return subprocess.run(args, cwd=cwd, check=True, capture_output=True,
                              text=True, timeout=90, env=env).stdout.strip()
    except subprocess.CalledProcessError as exc:
        if args[:2] == ["git", "push"]:
            diagnostic = sanitize_diagnostic(exc.stderr)
            print(f"Git push failed (exit {exc.returncode}): {diagnostic or 'no stderr returned'}",
                  file=sys.stderr)
            raise SystemExit("candidate branch push failed") from None
        raise


def main():
    repo = pathlib.Path.cwd()
    source_sha = os.environ["SOURCE_SHA"]
    manifest_path = pathlib.Path(os.environ.get("MANIFEST_PATH", "manifest.json"))
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    candidate_environment = os.environ.get("CANDIDATE_ENVIRONMENT", "isolated")
    if candidate_environment not in {"isolated", "production"}:
        raise SystemExit("candidate environment is not authorized")
    validate_candidate_manifest(manifest)
    if manifest["source_sha"] != source_sha:
        raise SystemExit("prepared manifest does not match the selected application commit")
    run(["git", "fetch", "--no-tags", "origin",
         "refs/heads/main:refs/remotes/origin/main"], cwd=repo)
    main_sha = run(["git", "rev-parse", "refs/remotes/origin/main"], cwd=repo)
    try:
        verify_freshness(source_sha, main_sha, repo,
                         approved_controller_sha=manifest["promotion_controller_sha"],
                         approved_preparation_controller_sha=manifest["controller_sha"])
    except ValueError as exc:
        raise SystemExit(str(exc)) from exc
    branch_prefix = "release-candidate" if candidate_environment == "isolated" else "production-release-candidate"
    branch = f"{branch_prefix}/{source_sha[:12]}"
    existing = run(["git", "ls-remote", "--heads", "origin", f"refs/heads/{branch}"], cwd=repo)
    try:
        reject_duplicate_candidate(existing_branch=bool(existing),
                                   existing_image_revisions=(), image="")
    except ValueError as exc:
        raise SystemExit(str(exc))
    candidate_directory = "candidates" if candidate_environment == "isolated" else "production-candidates"
    target = repo / ".release" / candidate_directory / f"{source_sha}.json"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

    if candidate_environment == "isolated":
        prepare_path = ".github/workflows/prepare-release-candidate.yml"
        promoter_path = ".github/workflows/promote-release-candidate.yml"
    else:
        prepare_path = ".github/workflows/prepare-production-release-candidate.yml"
        promoter_path = ".github/workflows/promote-production-release.yml"
    prepare = run(["git", "show", f"{main_sha}:{prepare_path}"], cwd=repo)
    promoter = run(["git", "show", f"{main_sha}:{promoter_path}"], cwd=repo)
    try:
        if candidate_environment == "isolated":
            validate_candidate_workflow_pins(manifest, prepare, promoter)
        else:
            validate_github_only_production_workflow_pins(
                manifest, prepare, promoter,
                promotion_sha=manifest["promotion_controller_sha"],
                preparation_shas=[manifest["controller_sha"]],
                repository_id=os.environ["ALLOWED_REPOSITORY_ID"],
                owner_id=os.environ["ALLOWED_OWNER_ID"],
                actor_id=os.environ["ALLOWED_ACTOR_ID"],
            )
    except ValueError as exc:
        raise SystemExit(str(exc)) from exc

    run(["git", "config", "user.name", "github-actions[bot]"], cwd=repo)
    run(["git", "config", "user.email", "41898282+github-actions[bot]@users.noreply.github.com"], cwd=repo)
    run(["git", "switch", "-c", branch], cwd=repo)
    run(["git", "add", str(target.relative_to(repo))], cwd=repo)
    label = "release" if candidate_environment == "isolated" else "production release"
    run(["git", "commit", "-m", f"Prepare {label} candidate {source_sha[:12]}"], cwd=repo)
    run(["git", "push", "--set-upstream", "origin", branch], cwd=repo)
    approval_text = (
        "This candidate requires an explicit human merge to authorize isolated promotion. "
        "Automation cannot authorize this candidate; the controller verifies the human merger ID."
        if candidate_environment == "isolated" else
        "This manifest contains only the verified production release metadata. Your personal merge "
        "is the production deployment approval and starts the pinned GitHub-only promotion workflow. "
        "Do not merge unless you intend to release."
    )
    body = (approval_text + "\n\n"
            f"Source: `{source_sha}`\nImage: `{manifest['image_uri']}@{manifest['image_digest']}`\n"
            f"Build: `{manifest['build_id']}`\nPrepared: `{manifest['prepared_at_utc']}`")
    result = run(["gh", "pr", "create", "--repo", os.environ["GITHUB_TOKEN_CONTEXT_REPOSITORY"],
                  "--base", "main", "--head", branch,
                  "--title", f"{label.title()} candidate {source_sha[:12]}", "--body", body],
                 cwd=repo, env=dict(os.environ, GH_TOKEN=os.environ["GH_TOKEN"]))
    print(result)


if __name__ == "__main__":
    main()
