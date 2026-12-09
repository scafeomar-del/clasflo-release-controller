#!/usr/bin/env python3
"""Create a private PR containing one verified release manifest."""

import json
import os
import pathlib
import re
import subprocess
import sys

from release_controller import validate_candidate_manifest, reject_duplicate_candidate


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
    validate_candidate_manifest(manifest)
    if manifest["source_sha"] != source_sha:
        raise SystemExit("prepared manifest does not match the selected application commit")
    remote_main = run(["git", "ls-remote", "--heads", "origin", "refs/heads/main"], cwd=repo)
    main_sha = remote_main.split()[0] if remote_main else ""
    if main_sha != source_sha:
        raise SystemExit("candidate source is stale because main advanced after preparation")
    branch = f"release-candidate/{source_sha[:12]}"
    existing = run(["git", "ls-remote", "--heads", "origin", f"refs/heads/{branch}"], cwd=repo)
    try:
        reject_duplicate_candidate(existing_branch=bool(existing),
                                   existing_image_revisions=(), image="")
    except ValueError as exc:
        raise SystemExit(str(exc))
    target = repo / ".release" / "candidates" / f"{source_sha}.json"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

    # Promotion authority is fixed on main. A candidate may carry release metadata only.
    promoter_path = repo / ".github" / "workflows" / "promote-release-candidate.yml"
    promoter = promoter_path.read_text(encoding="utf-8")
    use_pins = re.findall(
        r"clasflo-release-controller/\.github/workflows/promote\.yml@([0-9a-f]{40})",
        promoter,
    )
    input_pins = re.findall(r"^\s+controller_sha: ([0-9a-f]{40})$", promoter, re.MULTILINE)
    if len(use_pins) != 1 or len(input_pins) != 1 or use_pins[0] != input_pins[0]:
        raise SystemExit("existing promote workflow has an unexpected controller pin")
    controller_sha = manifest["controller_sha"]
    project_number_line = "      cloud_project_number: ${{ fromJSON(vars.CLASFLO_TRIAL_RELEASE_CONFIG).cloud_project_number }}\n"
    if use_pins[0] != controller_sha:
        raise SystemExit("fixed promote workflow does not pin the manifest controller revision")
    if project_number_line not in promoter:
        raise SystemExit("fixed promote workflow is missing its configured project number input")

    run(["git", "config", "user.name", "github-actions[bot]"], cwd=repo)
    run(["git", "config", "user.email", "41898282+github-actions[bot]@users.noreply.github.com"], cwd=repo)
    run(["git", "switch", "-c", branch], cwd=repo)
    run(["git", "add", str(target.relative_to(repo))], cwd=repo)
    run(["git", "commit", "-m", f"Prepare release candidate {source_sha[:12]}"], cwd=repo)
    run(["git", "push", "--set-upstream", "origin", branch], cwd=repo)
    body = ("This candidate requires an explicit human merge to authorize promotion. "
            "Automation cannot authorize this candidate; the controller verifies the human merger ID.\n\n"
            f"Source: `{source_sha}`\nImage: `{manifest['image_uri']}@{manifest['image_digest']}`\n"
            f"Build: `{manifest['build_id']}`\nPrepared: `{manifest['prepared_at_utc']}`")
    result = run(["gh", "pr", "create", "--repo", os.environ["GITHUB_TOKEN_CONTEXT_REPOSITORY"],
                  "--base", "main", "--head", branch,
                  "--title", f"Release candidate {source_sha[:12]}", "--body", body],
                 cwd=repo, env=dict(os.environ, GH_TOKEN=os.environ["GH_TOKEN"]))
    print(result)


if __name__ == "__main__":
    main()
