#!/usr/bin/env python3
"""One-time, same-image manual-grade activation under the existing personal-merge promotion.
No application image build, database writes, IAM changes, secret reads or generic env updates.
"""
import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys

from release_controller import fetch_merged_pr_for_commit, verify_human_authorization, validate_candidate_pr_paths, validate_candidate_manifest, validate_github_only_production_workflow_pins

REPO = "scafeomar-del/ClasFlo"
OWNER = "279347726"
REPO_ID = "1222379658"
OLD_CONTROLLER = "257fb6a78607012ef07e5506d5201e5c1cb5d2af"
SOURCE = "978d967b8d2b24e777989f44033bf3a12f03f364"
PRIOR_MERGE = "4718a5c718733c4b0e7ce24c4f9cdf1b1f6e4c85"
PRIOR_RUN = 51710538845
PRIOR_JOB = 159853392452
PRIOR_REVISION = "clasflo-production-private-ci-978d967b-1710538845-1"
IMAGE = "us-east1-docker.pkg.dev/clasflo-production-20261128/clasflo-production/clasflo@sha256:7c01cf721f43b498ea03c6a382c4a088a8725c87c6f11f07c4c36e84eb61821f"
MANIFEST_SHA = "43ef5c3f505e3fc6c6799877f710203ecf25da31f3cc7e02da2511af29b79ffd"
HELPER_SHA = "d7df66f5eb0276fc60a555ed9f1d4ef82f6d4a4bc0b8e3bbabc7419de4bae967"
RECEIPT_SHA = "ee8ff8900cf11e90f43f996b3d4e1e74188bd018a75ff3e1719df81b8d2b02cc"
MANIFEST_PATH = ".release/production-candidates/" + SOURCE + ".json"
ACTIVATION_PATH = ".release/production-configurations/manual-grade-978d967b8d2b.json"
PREP = ".github/workflows/prepare-production-release-candidate.yml"
PROMOTE = ".github/workflows/promote-production-release.yml"
COMPAT = "scripts/release_workflow_compatibility_test.py"
FLAG = "CLASFLO_GOOGLE_FORM_MANUAL_GRADE_ENABLED"
SUFFIX = "manualgrade-978d967b"
NAME = "clasflo-production-private-" + SUFFIX
FIXED = {
    "format": "clasflo-manual-grade-activation/v1",
    "prior_release_commit": PRIOR_MERGE,
    "candidate_source": SOURCE,
    "candidate_manifest_sha256": MANIFEST_SHA,
    "prior_promotion_run": PRIOR_RUN,
    "expected_live_revision": PRIOR_REVISION,
    "expected_image": IMAGE,
    "owner_migration_receipt_sha256": RECEIPT_SHA,
    "migration_ledger_count": 177,
    "flag": FLAG,
    "value": "true",
}

def require(value, message):
    if not value:
        raise ValueError(message)

def sha(data):
    return hashlib.sha256(data).hexdigest()

def exact_replace(text, old, new):
    require(text.count(old) == 1, "unexpected pinned workflow layout")
    return text.replace(old, new)

def expected_callers(old_prepare, old_promote, controller_sha):
    require(re.fullmatch(r"[0-9a-f]{40}", controller_sha) and controller_sha != OLD_CONTROLLER, "new pinned controller required")
    prepare = exact_replace(old_prepare, "promotion_controller_sha: " + OLD_CONTROLLER,
                            "promotion_controller_sha: " + controller_sha)
    promote = exact_replace(old_promote, "promote-production.yml@" + OLD_CONTROLLER,
                            "promote-production.yml@" + controller_sha)
    promote = exact_replace(promote, "controller_sha: " + OLD_CONTROLLER,
                            "controller_sha: " + controller_sha)
    promote = exact_replace(promote, "      - '.release/production-recoveries/*.json'\n",
                            "      - '.release/production-recoveries/*.json'\n      - '" + ACTIVATION_PATH + "'\n")
    return prepare, promote

def no_duplicate_keys(pairs):
    out = {}
    for key, value in pairs:
        require(key not in out, "duplicate activation record key")
        out[key] = value
    return out

def validate_record(raw, parent, controller_sha):
    record = json.loads(raw, object_pairs_hook=no_duplicate_keys)
    expected = dict(FIXED, approval_parent=parent, controller_sha=controller_sha)
    require(type(record) is dict and record == expected, "activation record differs from exact reviewed one-time configuration")
    require(type(record["prior_promotion_run"]) is int and type(record["migration_ledger_count"]) is int, "wrong activation metadata types")
    return record

def git(*args):
    return subprocess.check_output(["git", *args], timeout=30)

def gh(path):
    return json.loads(subprocess.check_output(["gh", "api", path], timeout=30))

def verify_run(run, jobs):
    require(run.get("id") == PRIOR_RUN and run.get("head_sha") == PRIOR_MERGE
            and run.get("event") == "push" and run.get("head_branch") == "main"
            and run.get("status") == "completed" and run.get("conclusion") == "success"
            and run.get("run_attempt") == 1 and run.get("path") == PROMOTE
            and str(run.get("actor", {}).get("id")) == OWNER
            and str(run.get("triggering_actor", {}).get("id")) == OWNER,
            "original owner-approved promotion was not authenticated as successful")
    require(jobs.get("total_count") == 1 and len(jobs.get("jobs", [])) == 1, "unexpected original promotion job list")
    job = jobs["jobs"][0]
    require(job.get("id") == PRIOR_JOB and job.get("name") == "promote / promote"
            and job.get("conclusion") == "success", "original promotion job did not pass")
    steps = {s["name"]: s.get("conclusion") for s in job.get("steps", [])}
    require(steps.get("Verify personal merge, exact candidate, schema, digest, provenance, and freshness") == "success"
            and steps.get("Deploy the verified immutable digest with the existing health and rollback checks") == "success",
            "original release evidence or health verification is missing")

def validate_context(env, actual_controller):
    controller_sha = env.get("CONTROLLER_SHA", "")
    merge = env.get("GITHUB_SHA", "")
    require(re.fullmatch(r"[0-9a-f]{40}", controller_sha) and controller_sha == actual_controller
            and re.fullmatch(r"[0-9a-f]{40}", merge), "controller or approval SHA mismatch")
    require(env.get("GITHUB_REPOSITORY") == REPO and env.get("GITHUB_REF") == "refs/heads/main"
            and env.get("GITHUB_EVENT_NAME") == "push" and env.get("GITHUB_ACTOR_ID") == OWNER
            and env.get("GITHUB_WORKFLOW_REF") == REPO + "/" + PROMOTE + "@refs/heads/main"
            and env.get("GITHUB_RUN_ATTEMPT") == "1" and env.get("EMERGENCY_STOP") == "false",
            "activation requires the fixed owner-approved first-attempt production workflow")
    return merge, controller_sha

def verify_approval():
    controller_root = pathlib.Path(__file__).resolve().parent.parent
    actual = subprocess.check_output(["git", "-C", str(controller_root), "rev-parse", "HEAD"], text=True, timeout=30).strip()
    merge, controller_sha = validate_context(os.environ, actual)
    require(git("rev-parse", "HEAD").decode().strip() == merge, "not the exact current approval checkout")
    parents = git("rev-list", "--parents", "-n", "1", merge).decode().split()
    require(len(parents) == 2 and parents[0] == merge, "activation must be a single-parent personal squash merge")
    parent = parents[1]
    require(git("diff", "--name-status", parent, merge).decode().splitlines() == ["A\t" + ACTIVATION_PATH],
            "only a new exact activation record can be approved")
    validate_record(git("show", merge + ":" + ACTIVATION_PATH), parent, controller_sha)
    pr = fetch_merged_pr_for_commit(REPO, merge, gh)
    verify_human_authorization(pr, allowed_actor_id=OWNER, commit_sha=merge, source_sha=parent)
    prefix = git("rev-list", "--parents", "-n", "1", PRIOR_MERGE).decode().split()
    require(prefix == [PRIOR_MERGE, SOURCE], "original candidate parent mismatch")
    original = fetch_merged_pr_for_commit(REPO, PRIOR_MERGE, gh)
    require(original.get("number") == 705, "original release PR mismatch")
    verify_human_authorization(original, allowed_actor_id=OWNER, commit_sha=PRIOR_MERGE, source_sha=SOURCE)
    validate_candidate_pr_paths(git("diff", "--name-only", SOURCE, PRIOR_MERGE).decode().splitlines(), SOURCE, environment="production")
    raw = git("show", PRIOR_MERGE + ":" + MANIFEST_PATH)
    require(sha(raw) == MANIFEST_SHA and git("show", merge + ":" + MANIFEST_PATH) == raw, "original candidate metadata changed")
    manifest = json.loads(raw)
    validate_candidate_manifest(manifest)
    require(manifest["source_sha"] == SOURCE and manifest["image_uri"] + "@" + manifest["image_digest"] == IMAGE
            and manifest["controller_sha"] == manifest["promotion_controller_sha"] == OLD_CONTROLLER
            and manifest["provenance_verified"] is True, "original image evidence does not match")
    subprocess.run(["git", "merge-base", "--is-ancestor", PRIOR_MERGE, parent], check=True, timeout=30)
    require(set(git("diff", "--name-only", PRIOR_MERGE, parent).decode().splitlines()) == {PREP, PROMOTE, COMPAT},
            "application source or schema changed since the verified live image")
    old_prepare = git("show", PRIOR_MERGE + ":" + PREP).decode()
    old_promote = git("show", PRIOR_MERGE + ":" + PROMOTE).decode()
    expected_prepare, expected_promote = expected_callers(old_prepare, old_promote, controller_sha)
    require(git("show", merge + ":" + PREP).decode() == expected_prepare
            and git("show", merge + ":" + PROMOTE).decode() == expected_promote,
            "caller workflows contain changes beyond the exact activation path and pins")
    old_compat = git("show", PRIOR_MERGE + ":" + COMPAT).decode()
    expected_compat = exact_replace(old_compat, 'PRODUCTION_PROMOTION_SHA = "' + OLD_CONTROLLER + '"', 'PRODUCTION_PROMOTION_SHA = "' + controller_sha + '"')
    require(git("show", merge + ":" + COMPAT).decode() == expected_compat, "compatibility test changes beyond the exact promotion pin")
    validate_github_only_production_workflow_pins(dict(manifest, promotion_controller_sha=controller_sha),
        expected_prepare, expected_promote, promotion_sha=controller_sha,
        preparation_shas=json.loads(os.environ["PREPARATION_CONTROLLER_SHAS_JSON"]),
        repository_id=REPO_ID, owner_id=OWNER, actor_id=OWNER)
    require(sha(pathlib.Path("scripts/cloud_run_release.py").read_bytes()) == HELPER_SHA,
            "reviewed Cloud Run helper changed")
    verify_run(gh(f"repos/{REPO}/actions/runs/{PRIOR_RUN}"),
               gh(f"repos/{REPO}/actions/runs/{PRIOR_RUN}/attempts/1/jobs?per_page=100"))
    return merge

def image(revision):
    return revision.get("status", {}).get("imageDigest") or revision["spec"]["containers"][0]["image"]

def flag(revision):
    containers = revision.get("spec", {}).get("containers", [])
    require(len(containers) == 1, "unexpected runtime containers")
    entries = [item for item in containers[0].get("env", []) if item.get("name") == FLAG]
    if not entries:
        return "unset"
    require(len(entries) == 1 and set(entries[0]) == {"name", "value"}
            and entries[0]["value"] in ("true", "false"), "manual-grade flag is ambiguous or secret-backed")
    return entries[0]["value"]

def verify_prior(prior_name, prior):
    require(prior_name == PRIOR_REVISION and image(prior) == IMAGE and flag(prior) in ("unset", "false"),
            "the exact healthy marker-aware flag-off revision is no longer live")

def verify_candidate_runtime(r, prior, candidate):
    require(image(candidate) == IMAGE and flag(candidate) == "true", "same image and exact literal activation required")
    require(r.runtime_spec(prior, {FLAG}) == r.runtime_spec(candidate, {FLAG}),
            "candidate would change another runtime setting")

def rollback_tag_is(data, revision):
    return [i.get("revisionName") for i in data.get("status", {}).get("traffic", [])
            if i.get("tag") == "ci-rollback"] == [revision]

def activate(r, merge):
    r.current_main(merge)
    previous, prior, security, _ = r.preflight()
    verify_prior(previous, prior)
    r.require(r.service()["status"].get("latestReadyRevisionName") == previous,
              "unexpected no-traffic revision or operator activity")
    existing = r.cloud("run", "revisions", "list", "--service=" + r.SERVICE, "--limit=1000")
    require(not any(x.get("metadata", {}).get("name") == NAME for x in existing), "one-time activation revision already exists")
    r.current_main(merge)
    require(r.traffic_state(r.service()) == (previous, previous), "traffic changed before configuration staging")
    # The existing restricted release identity stages precisely one new same-image revision.
    r.cloud("run", "services", "update", r.SERVICE, "--image=" + IMAGE,
            "--update-env-vars=" + FLAG + "=true", "--no-traffic",
            "--tag=" + r.CANDIDATE_TAG, "--revision-suffix=" + SUFFIX, json_output=False)
    candidate = r.revision(NAME)
    verify_candidate_runtime(r, prior, candidate)
    require(r.service_security(r.service()) == security, "service security configuration drifted")
    r.verify_neg()
    require(r.traffic_state(r.service()) == (previous, previous), "traffic changed before activation")
    r.current_main(merge)
    try:
        r.set_routes(NAME, previous)
        r.verify_neg()
        observed = r.service()
        require(r.traffic_state(observed) == (NAME, NAME) and rollback_tag_is(observed, previous),
                "both traffic routes and the marker-aware rollback tag must be verified")
        r.smoke(NAME)
    except Exception as error:
        observed = r.traffic_state(r.service())
        require(all(x in {previous, NAME} for x in observed), "concurrent operator change: manual rollback required")
        r.set_routes(previous)
        r.verify_neg()
        require(r.traffic_state(r.service()) == (previous, previous), "rollback routing requires operator attention")
        r.smoke(previous)
        raise RuntimeError("Activation failed; restored verified flag-off marker-aware revision") from error
    print("MANUAL GRADE ACTIVATION VERIFIED: same image; single flag; 100% traffic; rollback:", previous, flush=True)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as f:
            f.write(f"### Manual grade configuration activation\n\nRevision: {NAME}\n\nRollback: {previous}\n\nSame image, single server-only flag, both routes and public revision-log smoke verified.\n")

def main():
    merge = verify_approval()
    # Import only after validating the exact previously reviewed helper bytes.
    sys.path.insert(0, str(pathlib.Path("scripts").resolve()))
    import cloud_run_release
    activate(cloud_run_release, merge)

if __name__ == "__main__":
    main()
