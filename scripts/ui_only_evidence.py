"""Narrowly typed schema-evidence carry-forward for reviewed ClasFlo UI PRs #708 and #713.

Never relabel the prior rehearsal as an execution against the new candidate.
The only reusable facts are authenticated previous schema evidence and the
owner-approved, already executed migration receipt. Full immutable image build,
source freshness, personal candidate merge and health/rollback remain mandatory.
"""
from __future__ import annotations
import hashlib
import json
import re
import subprocess

import release_controller as r

REPO = "scafeomar-del/ClasFlo"
REPO_ID = "1222379658"
OWNER = "279347726"
BASELINE = "2aa95b930ad862c4c3773167edfcf5d88b40816b"
TRUST = {
    "project_ref": "fthjzzfajbcaisxfufju",
    "schema_fingerprint_sha256": "e174276b057257b3f672b47d999e2a102c1a6d9661c302681a17fa5970df1356",
    "migration_ledger_sha256": "5c290a72af9776fe13f5d37c0fb0689009a3a335e1048d2119aa1f83dea7a46c",
    "projection_policy_sha256": "20177968a3480d99a829e4e17421f19f8bd8c1b522f488620a9e12a6ae653f8b",
}
PRIOR_SOURCE = "978d967b8d2b24e777989f44033bf3a12f03f364"
PRIOR_MERGE = "4718a5c718733c4b0e7ce24c4f9cdf1b1f6e4c85"
PRIOR_CONTROLLER = "257fb6a78607012ef07e5506d5201e5c1cb5d2af"
ACTIVATION_CONTROLLER = "dc861f86b98bef4f2fba3b01a3d17a0d6586e0c7"
ACTIVATION_MERGE = "98a97459ea2800972ffe40d39ae0d1d13c103c78"
ACTIVATION_PARENT = "c2b8985caaaa7d1416de29d6eb4d8b37176a443f"
ACTIVATION_HEAD = "c224b73c7946a0e4adf947f662e2fc6a959bc161"
ACTIVATION_RUN = 51717157865
ACTIVATION_JOB = 159874866913
ACTIVATION_PATH = ".release/production-configurations/manual-grade-978d967b8d2b.json"
ACTIVATION_HASH = "097adaf6c897719f43a8f8933b2913edca6c77b53d192518520e041d991d268c"
ORIGINAL_MANIFEST_PATH = ".release/production-candidates/" + PRIOR_SOURCE + ".json"
ORIGINAL_MANIFEST_HASH = "43ef5c3f505e3fc6c6799877f710203ecf25da31f3cc7e02da2511af29b79ffd"
RECEIPT_HASH = "ee8ff8900cf11e90f43f996b3d4e1e74188bd018a75ff3e1719df81b8d2b02cc"
UI_MERGE = "bc64c87e1b169a2d0dd0781a87795fb0249a60e6"
UI_HEAD = "9a66305cb52e5cde1e75bd95fa3de54d3e74842f"
UI_PATCH = "88e9681739135ab7a270986e6289af816538a431805c054da07fae88eb1d4cc8"
UI_PATHS = {
    "components/teacher/submissions/TeacherAssignmentSubmissionsDetail.tsx",
    "components/teacher/submissions/google-forms/GoogleFormManualGradeEditor.tsx",
    "scripts/googleFormManualGrade.browser.mjs",
}
UI_RUNS = {
    51714558682: ("Google Forms and retake safety", {"regression-and-build", "db-concurrency"}),
    51714558693: ("Bulk Return Grades retake protection", {"return-grade-safety"}),
    51714558757: ("Google Forms isolated retake browser", {"synthetic-browser"}),
    51714558748: ("Graded print validation", {"Print lint and TypeScript"}),
}
PREP = ".github/workflows/prepare-production-release-candidate.yml"
PROMOTE = ".github/workflows/promote-production-release.yml"
COMPAT = "scripts/release_workflow_compatibility_test.py"
SUPPORT = {PREP, PROMOTE, COMPAT}
FORMAT = "clasflo-ui-only-deployed-schema-reuse/v1"
PENCIL_FORMAT = "clasflo-ui-only-deployed-schema-reuse/v2"
PENCIL_HEAD = "198d1b531066fc93da8d595e41101d187ca777b2"
PENCIL_MERGE = "63bae80ef45f6d4874ac13e2a52e16527d01484d"
PENCIL_PATCH = "00a1da3e59f47927b6e0add98a8dc22ee737833102a6a339d1b0a6ab8a7f658b"
PENCIL_RUNS = {
    51732406617: ("Google Forms and retake safety", {"regression-and-build", "db-concurrency"}),
    51732406596: ("Bulk Return Grades retake protection", {"return-grade-safety"}),
    51732406778: ("Google Forms isolated retake browser", {"synthetic-browser"}),
    51732406674: ("Graded print validation", {"Print lint and TypeScript"}),
}
COMPACT_SOURCE = "4c54a9853d01fb03baa297e33784484880fe9af3"
COMPACT_MERGE = "c3f8988a93d325c2820a090e4df43105f9464aef"
COMPACT_CONTROLLER = "c554b196b83b61b9efd560bd21c3ab0af07a2036"
COMPACT_MANIFEST_PATH = ".release/production-candidates/" + COMPACT_SOURCE + ".json"
COMPACT_MANIFEST_HASH = "8ff834f7e63e9806d30ac0868c8c3f68ccfba906bcc1c4779628279b3a4461bf"
COMPACT_PROMOTION_RUN = 51724894189
COMPACT_PROMOTION_JOB = 159900079749



def require(ok, error):
    if not ok:
        raise ValueError(error)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def git(root, *args):
    return r.run_git(root, *args).stdout


def names(root, old, new):
    return set(git(root, "diff", "--name-only", "--no-renames", old, new).decode().splitlines())


def replace_once(text, old, new):
    require(text.count(old) == 1, "UI-only pin update does not match the reviewed workflow")
    return text.replace(old, new)


def expected_support_files(root, new_controller):
    require(r.SHA_RE.fullmatch(new_controller or "") and new_controller not in {PRIOR_CONTROLLER, ACTIVATION_CONTROLLER}, "new controller identity required")
    prep = git(root, "show", UI_MERGE + ":" + PREP).decode()
    promote = git(root, "show", UI_MERGE + ":" + PROMOTE).decode()
    compat = git(root, "show", UI_MERGE + ":" + COMPAT).decode()
    prep = replace_once(prep, "prepare.yml@" + PRIOR_CONTROLLER, "prepare.yml@" + new_controller)
    prep = replace_once(prep, "controller_sha: " + PRIOR_CONTROLLER, "controller_sha: " + new_controller)
    prep = replace_once(prep, "promotion_controller_sha: " + ACTIVATION_CONTROLLER, "promotion_controller_sha: " + new_controller)
    promote = replace_once(promote, "promote-production.yml@" + ACTIVATION_CONTROLLER, "promote-production.yml@" + new_controller)
    promote = replace_once(promote, "controller_sha: " + ACTIVATION_CONTROLLER, "controller_sha: " + new_controller)
    promote = replace_once(promote, '"' + PRIOR_CONTROLLER + '"]', '"' + PRIOR_CONTROLLER + '","' + new_controller + '"]')
    compat = replace_once(compat, 'PRODUCTION_PREPARATION_SHA = "' + PRIOR_CONTROLLER + '"', 'PRODUCTION_PREPARATION_SHA = "' + new_controller + '"')
    compat = replace_once(compat, 'PRODUCTION_PROMOTION_SHA = "' + ACTIVATION_CONTROLLER + '"', 'PRODUCTION_PROMOTION_SHA = "' + new_controller + '"')
    # The immutable prior schema verification workflow stays pinned to its
    # original controller; changing it would invalidate the evidence.
    compat = replace_once(compat, 'migration_workflow, "migration evidence controller"), preparation)', 'migration_workflow, "migration evidence controller"), "' + PRIOR_CONTROLLER + '")')
    compat = replace_once(compat, '"317dd9edc5effcbdb79736bb57d160fa2e49584b", preparation]', '"317dd9edc5effcbdb79736bb57d160fa2e49584b", "' + PRIOR_CONTROLLER + '", preparation]')
    return {PREP: prep.encode(), PROMOTE: promote.encode(), COMPAT: compat.encode()}


def is_original_candidate(baseline, candidate, root, trusted_baseline, controller):
    """Opt in only to the exact current reviewed UI/caller tree. Other sources
    continue to require the original evidence mechanism; no generic fallback."""
    if baseline != BASELINE or trusted_baseline != TRUST or not r.SHA_RE.fullmatch(controller or ""):
        return False
    try:
        r.verify_commit_range(UI_MERGE, candidate, root)
        expected = expected_support_files(root, controller)
        return names(root, UI_MERGE, candidate) == SUPPORT and all(
            git(root, "show", candidate + ":" + path) == raw for path, raw in expected.items())
    except (subprocess.CalledProcessError, ValueError):
        return False


def expected_pencil_support_files(root, new_controller):
    require(r.SHA_RE.fullmatch(new_controller or "") and new_controller not in {
        PRIOR_CONTROLLER, ACTIVATION_CONTROLLER, COMPACT_CONTROLLER
    }, "new controller identity required")
    prep = git(root, "show", PENCIL_MERGE + ":" + PREP).decode()
    promote = git(root, "show", PENCIL_MERGE + ":" + PROMOTE).decode()
    compat = git(root, "show", PENCIL_MERGE + ":" + COMPAT).decode()
    prep = replace_once(prep, "prepare.yml@" + COMPACT_CONTROLLER, "prepare.yml@" + new_controller)
    prep = replace_once(prep, "      controller_sha: " + COMPACT_CONTROLLER, "      controller_sha: " + new_controller)
    prep = replace_once(prep, "promotion_controller_sha: " + COMPACT_CONTROLLER, "promotion_controller_sha: " + new_controller)
    promote = replace_once(promote, "promote-production.yml@" + COMPACT_CONTROLLER, "promote-production.yml@" + new_controller)
    promote = replace_once(promote, "      controller_sha: " + COMPACT_CONTROLLER, "      controller_sha: " + new_controller)
    promote = replace_once(promote, '"' + COMPACT_CONTROLLER + '"]', '"' + COMPACT_CONTROLLER + '","' + new_controller + '"]')
    compat = replace_once(compat, 'PRODUCTION_PREPARATION_SHA = "' + COMPACT_CONTROLLER + '"', 'PRODUCTION_PREPARATION_SHA = "' + new_controller + '"')
    compat = replace_once(compat, 'PRODUCTION_PROMOTION_SHA = "' + COMPACT_CONTROLLER + '"', 'PRODUCTION_PROMOTION_SHA = "' + new_controller + '"')
    compat = replace_once(compat, '"' + PRIOR_CONTROLLER + '", preparation]', '"' + PRIOR_CONTROLLER + '", "' + COMPACT_CONTROLLER + '", preparation]')
    return {PREP: prep.encode(), PROMOTE: promote.encode(), COMPAT: compat.encode()}


def is_pencil_candidate(baseline, candidate, root, trusted_baseline, controller):
    if baseline != BASELINE or trusted_baseline != TRUST or not r.SHA_RE.fullmatch(controller or ""):
        return False
    try:
        r.verify_commit_range(PENCIL_MERGE, candidate, root)
        expected = expected_pencil_support_files(root, controller)
        return names(root, PENCIL_MERGE, candidate) == SUPPORT and all(
            git(root, "show", candidate + ":" + path) == raw for path, raw in expected.items())
    except (subprocess.CalledProcessError, ValueError):
        return False


def is_candidate(baseline, candidate, root, trusted_baseline, controller):
    return (is_original_candidate(baseline, candidate, root, trusted_baseline, controller)
            or is_pencil_candidate(baseline, candidate, root, trusted_baseline, controller))


def wrapper_fields(candidate, old_evidence):
    return {
        "format": FORMAT,
        "candidate_sha": candidate,
        "prior_candidate_sha": PRIOR_SOURCE,
        "prior_manifest_sha256": ORIGINAL_MANIFEST_HASH,
        "activation_record_sha256": ACTIVATION_HASH,
        "owner_migration_receipt_sha256": RECEIPT_HASH,
        "already_deployed_ledger_count": 177,
        "reviewed_ui_merge": UI_MERGE,
        "reviewed_ui_patch_sha256": UI_PATCH,
        "new_migrations": [],
        "prior_evidence": old_evidence,
    }


def pencil_wrapper_fields(candidate, old_evidence):
    return dict(wrapper_fields(candidate, old_evidence),
                format=PENCIL_FORMAT, reviewed_ui_merge=PENCIL_MERGE,
                reviewed_ui_patch_sha256=PENCIL_PATCH,
                prior_ui_candidate_sha=COMPACT_SOURCE,
                prior_ui_manifest_sha256=COMPACT_MANIFEST_HASH,
                prior_ui_promotion_commit=COMPACT_MERGE)


def is_wrapper(evidence):
    return isinstance(evidence, dict) and evidence.get("format") in (FORMAT, PENCIL_FORMAT)


def unwrap_shape(evidence, baseline, candidate):
    require(is_wrapper(evidence) and baseline == BASELINE and r.SHA_RE.fullmatch(candidate or ""), "invalid UI-only schema evidence type or source")
    old = evidence.get("prior_evidence")
    require(isinstance(old, dict) and not is_wrapper(old) and old.get("candidate_sha") == PRIOR_SOURCE, "only the exact prior source evidence may be carried forward")
    expected = pencil_wrapper_fields(candidate, old) if evidence["format"] == PENCIL_FORMAT else wrapper_fields(candidate, old)
    require(evidence == expected and type(evidence["already_deployed_ledger_count"]) is int,
            "UI-only evidence metadata differs from the one reviewed route")
    return old


def original_manifest(root, candidate):
    raw = git(root, "show", PRIOR_MERGE + ":" + ORIGINAL_MANIFEST_PATH)
    require(sha(raw) == ORIGINAL_MANIFEST_HASH and git(root, "show", candidate + ":" + ORIGINAL_MANIFEST_PATH) == raw, "original approved manifest identity changed")
    manifest = r.validate_candidate_manifest(json.loads(raw))
    require(manifest["source_sha"] == PRIOR_SOURCE and manifest["schema_baseline_sha"] == BASELINE
            and manifest["controller_sha"] == manifest["promotion_controller_sha"] == PRIOR_CONTROLLER,
            "original release candidate binding differs")
    return manifest


def build_wrapper(baseline, candidate, root, trusted_baseline, controller):
    require(is_candidate(baseline, candidate, root, trusted_baseline, controller), "candidate is outside the exact UI-only carry-forward scope")
    if is_pencil_candidate(baseline, candidate, root, trusted_baseline, controller):
        return pencil_wrapper_fields(candidate, original_manifest(root, candidate)["schema_evidence"])
    return wrapper_fields(candidate, original_manifest(root, candidate)["schema_evidence"])


def verified_run(api, run_id, head, event, name):
    run = api(f"repos/{REPO}/actions/runs/{run_id}")
    require(run.get("id") == run_id and run.get("head_sha") == head
            and run.get("event") == event and run.get("status") == "completed"
            and run.get("conclusion") == "success" and run.get("run_attempt") == 1
            and run.get("name") == name and str(run.get("actor", {}).get("id")) == OWNER
            and str(run.get("repository", {}).get("id")) == REPO_ID,
            "reviewed workflow run identity or result differs")
    if event == "push":
        require(run.get("head_branch") == "main", "prior promotion was not on main")
    jobs = api(f"repos/{REPO}/actions/runs/{run_id}/attempts/1/jobs?per_page=100")
    require(jobs.get("total_count") == len(jobs.get("jobs", [])) and all(j.get("conclusion") == "success" for j in jobs["jobs"]),
            "reviewed workflow job list incomplete or unsuccessful")
    return run, jobs["jobs"]


def verify_reuse(evidence, changes, baseline, candidate, root, token, repo,
                 repository_id, actor_id, trusted_baseline, controller, *, api=None):
    require(repo == REPO and str(repository_id) == REPO_ID and str(actor_id) == OWNER and bool(token), "UI-only reuse requires verified owner/repository and GitHub authentication")
    if isinstance(evidence, dict) and evidence.get("format") == PENCIL_FORMAT:
        return verify_pencil_reuse(evidence, changes, baseline, candidate, root, token, repo,
                                  repository_id, actor_id, trusted_baseline, controller, api=api)
    require(is_original_candidate(baseline, candidate, root, trusted_baseline, controller), "UI-only candidate tree differs from the exact reviewed source and caller pin changes")
    old = unwrap_shape(evidence, baseline, candidate)
    manifest = original_manifest(root, candidate)
    require(old == manifest["schema_evidence"], "carried-forward evidence differs from authenticated prior manifest")
    require(r.migration_changes(PRIOR_SOURCE, candidate, root) == [], "new or altered migrations are forbidden in UI-only reuse")
    require(changes == r.migration_changes(BASELINE, PRIOR_SOURCE, root), "prior migration source list differs")
    require(names(root, ACTIVATION_MERGE, UI_MERGE) == UI_PATHS and sha(git(root, "diff", "--binary", ACTIVATION_MERGE, UI_MERGE)) == UI_PATCH,
            "reviewed UI merge is not the exact tested patch")
    require(names(root, PRIOR_MERGE, ACTIVATION_MERGE) == SUPPORT | {ACTIVATION_PATH},
            "unexpected commit delta between prior release and activation")
    require(sha(git(root, "show", ACTIVATION_MERGE + ":" + ACTIVATION_PATH)) == ACTIVATION_HASH
            and git(root, "show", candidate + ":" + ACTIVATION_PATH) == git(root, "show", ACTIVATION_MERGE + ":" + ACTIVATION_PATH),
            "prior activation evidence record changed")
    activation = json.loads(git(root, "show", ACTIVATION_MERGE + ":" + ACTIVATION_PATH))
    require(activation.get("owner_migration_receipt_sha256") == RECEIPT_HASH and activation.get("migration_ledger_count") == 177
            and activation.get("prior_release_commit") == PRIOR_MERGE and activation.get("value") == "true", "owner receipt or activated configuration binding differs")
    require(git(root, "rev-list", "--parents", "-n", "1", ACTIVATION_MERGE).decode().split() == [ACTIVATION_MERGE, ACTIVATION_PARENT],
            "previous activation lacked the single-parent personal approval")
    require(git(root, "rev-list", "--parents", "-n", "1", UI_MERGE).decode().split() == [UI_MERGE, ACTIVATION_MERGE, UI_HEAD],
            "UI merge parent identity differs")
    api = api or (lambda path: r._github_get_json("https://api.github.com/" + path, token))
    for merge, parent, number in ((PRIOR_MERGE, PRIOR_SOURCE, 705), (ACTIVATION_MERGE, ACTIVATION_PARENT, 710)):
        pr = r.fetch_merged_pr_for_commit(REPO, merge, api)
        require(pr.get("number") == number, "previous personal approval PR identity differs")
        r.verify_human_authorization(pr, allowed_actor_id=OWNER, commit_sha=merge, source_sha=parent)
    from manual_grade_activation import PRIOR_RUN, verify_run
    run = api(f"repos/{REPO}/actions/runs/{PRIOR_RUN}")
    jobs = api(f"repos/{REPO}/actions/runs/{PRIOR_RUN}/attempts/1/jobs?per_page=100")
    verify_run(run, jobs)
    activation_run, activation_jobs = verified_run(api, ACTIVATION_RUN, ACTIVATION_MERGE, "push", "Promote personally approved production candidate")
    require(activation_run.get("path") == PROMOTE and len(activation_jobs) == 1 and activation_jobs[0].get("id") == ACTIVATION_JOB,
            "prior activation workflow identity differs")
    require(any(s.get("name") == "Verify and activate the exact same-image manual grade configuration" and s.get("conclusion") == "success" for s in activation_jobs[0].get("steps", [])),
            "prior marker-aware configuration activation was not verified")
    ui_pr = r.fetch_merged_pr_for_commit(REPO, UI_MERGE, api)
    require(ui_pr.get("number") == 708 and ui_pr.get("merged") is True
            and ui_pr.get("head", {}).get("sha") == UI_HEAD and str(ui_pr.get("merged_by", {}).get("id")) == OWNER
            and str((ui_pr.get("head", {}).get("repo") or {}).get("id")) == REPO_ID, "UI integration provenance differs")
    for run_id, (name, expected_jobs) in UI_RUNS.items():
        _, jobs = verified_run(api, run_id, UI_HEAD, "pull_request", name)
        require({j.get("name") for j in jobs} == expected_jobs, "UI CI jobs differ from exact reviewed checks")
    # Reauthenticate the prior artifact against its ACTUAL source, not the
    # new UI commit; the complete current migration tree was checked above.
    verified = r.verify_schema_evidence(changes, PRIOR_SOURCE, root, old,
        github_token=token, repo_full_name=repo, expected_repository_id=repository_id,
        expected_actor_id=actor_id, baseline_sha=baseline,
        trusted_production_baseline=trusted_baseline, trusted_controller_sha=PRIOR_CONTROLLER)
    require(verified == manifest["schema"]["verified_migrations"], "prior migration evidence result differs from the approved manifest")
    return verified

def verify_pencil_reuse(evidence, changes, baseline, candidate, root, token, repo,
                        repository_id, actor_id, trusted_baseline, controller, *, api=None):
    """Extend only the authenticated compact release by the reviewed #713 patch.

    Reauthenticate v1 at its real candidate and controller, then verify the
    previous personal promotion, exact new UI merge, and all #713 hosted jobs.
    """
    require(repo == REPO and str(repository_id) == REPO_ID and str(actor_id) == OWNER and bool(token),
            "pencil reuse requires verified owner/repository and GitHub authentication")
    require(is_pencil_candidate(baseline, candidate, root, trusted_baseline, controller),
            "pencil candidate is outside the exact reviewed tree")
    old = unwrap_shape(evidence, baseline, candidate)
    raw = git(root, "show", COMPACT_MERGE + ":" + COMPACT_MANIFEST_PATH)
    require(sha(raw) == COMPACT_MANIFEST_HASH and git(root, "show", candidate + ":" + COMPACT_MANIFEST_PATH) == raw,
            "prior UI release manifest identity changed")
    manifest = r.validate_candidate_manifest(json.loads(raw))
    require(manifest["source_sha"] == COMPACT_SOURCE and manifest["schema_baseline_sha"] == BASELINE
            and manifest["controller_sha"] == manifest["promotion_controller_sha"] == COMPACT_CONTROLLER,
            "prior UI release binding differs")
    require(manifest["schema_evidence"] == wrapper_fields(COMPACT_SOURCE, old),
            "prior UI schema evidence differs from exact v1 wrapper")
    require(r.migration_changes(COMPACT_SOURCE, candidate, root) == [],
            "new or changed migrations are forbidden")
    require(names(root, COMPACT_SOURCE, COMPACT_MERGE) == {COMPACT_MANIFEST_PATH}
            and git(root, "rev-list", "--parents", "-n", "1", COMPACT_MERGE).decode().split() == [COMPACT_MERGE, COMPACT_SOURCE],
            "previous release is not the exact personal manifest-only commit")
    require(names(root, COMPACT_MERGE, PENCIL_MERGE) == UI_PATHS
            and sha(git(root, "diff", "--binary", COMPACT_MERGE, PENCIL_MERGE)) == PENCIL_PATCH
            and git(root, "rev-list", "--parents", "-n", "1", PENCIL_MERGE).decode().split() == [PENCIL_MERGE, COMPACT_MERGE, PENCIL_HEAD],
            "pencil merge is not the exact reviewed and tested patch")
    api = api or (lambda path: r._github_get_json("https://api.github.com/" + path, token))
    pr = r.fetch_merged_pr_for_commit(REPO, COMPACT_MERGE, api)
    require(pr.get("number") == 712, "previous compact release PR differs")
    r.verify_human_authorization(pr, allowed_actor_id=OWNER, commit_sha=COMPACT_MERGE, source_sha=COMPACT_SOURCE)
    run, jobs = verified_run(api, COMPACT_PROMOTION_RUN, COMPACT_MERGE, "push",
                             "Promote personally approved production candidate")
    require(run.get("path") == PROMOTE and len(jobs) == 1 and jobs[0].get("id") == COMPACT_PROMOTION_JOB,
            "previous compact promotion workflow identity differs")
    required_steps = {
        "Verify personal merge, exact candidate, schema, digest, provenance, and freshness",
        "Deploy the verified immutable digest with the existing health and rollback checks",
    }
    require(required_steps <= {step.get("name") for step in jobs[0].get("steps", []) if step.get("conclusion") == "success"},
            "previous compact promotion verification or deployment did not succeed")
    pr = r.fetch_merged_pr_for_commit(REPO, PENCIL_MERGE, api)
    require(pr.get("number") == 713 and pr.get("merged") is True and pr.get("head", {}).get("sha") == PENCIL_HEAD
            and str(pr.get("merged_by", {}).get("id")) == OWNER
            and str((pr.get("head", {}).get("repo") or {}).get("id")) == REPO_ID,
            "pencil UI integration provenance differs")
    for run_id, (name, expected_jobs) in PENCIL_RUNS.items():
        _, jobs = verified_run(api, run_id, PENCIL_HEAD, "pull_request", name)
        require({j.get("name") for j in jobs} == expected_jobs, "pencil CI jobs differ from exact reviewed checks")
    verified = verify_reuse(manifest["schema_evidence"], changes, baseline, COMPACT_SOURCE, root,
                            token, repo, repository_id, actor_id, trusted_baseline, COMPACT_CONTROLLER, api=api)
    require(verified == manifest["schema"]["verified_migrations"], "previous UI migration evidence differs from the approved manifest")
    return verified
