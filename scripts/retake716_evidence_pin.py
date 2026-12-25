"""Exact #716 evidence-producer binding and workflow-pin-only handoff.

The producer and release controller are different immutable commits, but the
raw-byte verifier and production_evidence.py were byte-identical at review.
Only the authenticated, already completed #716 rehearsal is reusable here.
No record-provided controller identity is accepted as a trust input.
"""
import re

SOURCE = "db628f476213380e5d686d9564af2c6f22f1990e"
BASELINE = "faa40c1aa8a7454b79fb37d6363c1ce081b8b1c5"
OLD_RELEASE_CONTROLLER = "1cc7c3d7620e9dab146c718f6cd61c07de4d64a2"
PRODUCER = "257fb6a78607012ef07e5506d5201e5c1cb5d2af"
RUN_SHA = "a8bb4e550958396ab815884920bfd661a685ee0e"
RUN_ID = 51803830850
ARTIFACT_ID = 17855822775
ARTIFACT_DIGEST = "sha256:d9ca65aa17476c49ff032b551ed08949c3a2ee368c3f441f11dee7291476c495"
FINGERPRINT = "04ddf42fb1dd5130c86c89c7de178a1b4ef6c11a4b13851a898f644e6a8f9db3"
LEDGER = "a7eb26aa6fecef3d3f32b6367f45705254cb194e5cd7cc26b12e8341d1564ea0"
POLICY = "0960fafc26db8830a3c7635076e32b3c83afdb76c5cde6d2ffe61ae6dc4af1bf"
REPO = "scafeomar-del/ClasFlo"
REPO_ID = "1222379658"
ACTOR_ID = "279347726"
PROJECT = "fthjzzfajbcaisxfufju"

PREP = ".github/workflows/prepare-production-release-candidate.yml"
PROMOTE = ".github/workflows/promote-production-release.yml"
COMPAT = "scripts/release_workflow_compatibility_test.py"
PIN_PATHS = {PREP, PROMOTE, COMPAT}
CANDIDATE_METADATA = ".release/production-candidates/" + SOURCE + ".json"


def rehearsal_controller(*, release_controller, run, artifact_id, artifact_digest,
                         candidate, baseline, repo, repo_id, actor_id, project,
                         fingerprint, ledger, policy, storage_attestation):
    """After existing GitHub authentication and digest verification, pin only
    the old controller identity of this exact artifact; retain all other
    original evidence verification including raw-byte verifier source hash.
    """
    if not isinstance(release_controller, str) or not re.fullmatch(
            r"[0-9a-f]{40}", release_controller):
        raise ValueError("invalid trusted release controller")
    if (candidate == SOURCE and baseline == BASELINE
            and repo == REPO and str(repo_id) == REPO_ID
            and str(actor_id) == ACTOR_ID and project == PROJECT
            and fingerprint == FINGERPRINT and ledger == LEDGER
            and policy == POLICY and storage_attestation is False
            and run.get("id") == RUN_ID and run.get("run_attempt") == 1
            and run.get("head_sha") == RUN_SHA
            and artifact_id == ARTIFACT_ID and artifact_digest == ARTIFACT_DIGEST):
        return PRODUCER
    return release_controller


def replace_exact(original, old, new, count=1):
    if original.count(old) != count:
        raise ValueError("#716 workflow pin support does not match reviewed source")
    return original.replace(old, new)


def expected_pin_files(originals, new_controller):
    """Only the exact caller pins and their fixed compatibility assertion may
    change from the rehearsed source. Retain every historical allowlist entry.
    """
    if (not isinstance(new_controller, str)
            or not re.fullmatch(r"[0-9a-f]{40}", new_controller)
            or new_controller in {OLD_RELEASE_CONTROLLER, PRODUCER}
            or set(originals) != PIN_PATHS):
        raise ValueError("#716 correction requires one new immutable release controller")
    old = OLD_RELEASE_CONTROLLER
    prep = replace_exact(originals[PREP], old, new_controller, 3)
    promote = originals[PROMOTE]
    promote = replace_exact(promote, "promote-production.yml@" + old,
                            "promote-production.yml@" + new_controller)
    promote = replace_exact(promote, "controller_sha: " + old,
                            "controller_sha: " + new_controller)
    promote = replace_exact(promote, '"' + old + '"]\'',
                            '"' + old + '","' + new_controller + '"]\'')
    compat = replace_exact(originals[COMPAT], old, new_controller, 2)
    compat = replace_exact(compat, '"c554b196b83b61b9efd560bd21c3ab0af07a2036", preparation]',
                            '"c554b196b83b61b9efd560bd21c3ab0af07a2036", "' + old + '", preparation]')
    return {PREP: prep, PROMOTE: promote, COMPAT: compat}
