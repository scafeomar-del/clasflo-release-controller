import unittest
from types import SimpleNamespace
from unittest.mock import patch

import retake716_evidence_pin as p
import release_controller as r

NEW = "a" * 40
TARGET = "b" * 40


def request():
    return dict(release_controller=NEW,
                run={"id": p.RUN_ID, "run_attempt": 1, "head_sha": p.RUN_SHA},
                artifact_id=p.ARTIFACT_ID, artifact_digest=p.ARTIFACT_DIGEST,
                candidate=p.SOURCE, baseline=p.BASELINE, repo=p.REPO,
                repo_id=p.REPO_ID, actor_id=p.ACTOR_ID, project=p.PROJECT,
                fingerprint=p.FINGERPRINT, ledger=p.LEDGER, policy=p.POLICY,
                storage_attestation=False)


def originals():
    old = p.OLD_RELEASE_CONTROLLER
    return {
        p.PREP: (f"uses: prepare.yml@{old}\ncontroller_sha: {old}\n"
                 f"promotion_controller_sha: {old}\nreuse_build_id: existing\n"),
        p.PROMOTE: (f"uses: promote-production.yml@{old}\ncontroller_sha: {old}\n"
                    f"""preparation_controller_shas_json: '["previous","{old}"]'\n"""),
        p.COMPAT: (f'PRODUCTION_PREPARATION_SHA = "{old}"\n'
                   f'PRODUCTION_PROMOTION_SHA = "{old}"\n'
                   '["c554b196b83b61b9efd560bd21c3ab0af07a2036", preparation]\n'),
    }


class RehearsalPinTest(unittest.TestCase):
    def test_exact_authenticated_producer_only(self):
        self.assertEqual(p.rehearsal_controller(**request()), p.PRODUCER)

    def test_every_nonmatching_pin_keeps_original_strict_controller(self):
        for key, value in request().items():
            if key == "release_controller":
                continue
            if key == "run":
                for run_key in value:
                    with self.subTest(run_key=run_key):
                        run = dict(value, **{run_key: "wrong"})
                        self.assertEqual(p.rehearsal_controller(**dict(request(), run=run)), NEW)
            else:
                with self.subTest(key=key):
                    self.assertEqual(p.rehearsal_controller(**dict(request(), **{key: "wrong"})), NEW)
        with self.assertRaises(ValueError):
            p.rehearsal_controller(**dict(request(), release_controller="untrusted"))

    def test_exact_pin_preserves_prior_allowlist_and_resume_input(self):
        result = p.expected_pin_files(originals(), NEW)
        self.assertIn(f'"{p.OLD_RELEASE_CONTROLLER}","{NEW}"]', result[p.PROMOTE])
        self.assertIn("reuse_build_id: existing", result[p.PREP])
        self.assertEqual(result[p.COMPAT].count(NEW), 2)
        self.assertIn(f'"{p.OLD_RELEASE_CONTROLLER}", preparation]', result[p.COMPAT])
        for invalid in [p.OLD_RELEASE_CONTROLLER, p.PRODUCER, "bad"]:
            with self.assertRaises(ValueError):
                p.expected_pin_files(originals(), invalid)


class FreshnessTest(unittest.TestCase):
    def git_mock(self, *, altered=None, extra=None, missing=None, metadata=False, mode_change=False):
        old = originals()
        new = p.expected_pin_files(old, NEW)
        if altered:
            new[altered] += "# not an approved pin change\n"
        paths = set(old)
        if missing:
            paths.remove(missing)
        if extra:
            paths.add(extra)
        if metadata:
            paths.add(p.CANDIDATE_METADATA)
        def git(_, *args):
            if args[0] == "merge-base":
                return SimpleNamespace(stdout=b"")
            if args[0] == "diff" and "--name-only" in args:
                return SimpleNamespace(stdout="\n".join(sorted(paths)).encode())
            if args[0] == "diff" and "--raw" in args:
                lines = []
                for path in sorted(paths):
                    if path == p.CANDIDATE_METADATA:
                        header = ":000000 100644 0000000 deadbee A"
                    else:
                        header = ":100644 " + ("100755" if mode_change and path == p.PREP else "100644") + " 1111111 2222222 M"
                    lines.append(header+"\t"+path)
                return SimpleNamespace(stdout="\n".join(lines).encode())
            if args[0] == "show":
                sha, path = args[1].split(":", 1)
                return SimpleNamespace(stdout=(old if sha == p.SOURCE else new)[path].encode())
            raise AssertionError(args)
        return git

    def test_exact_pin_handoff_and_manifest_accepted(self):
        with patch.object(r, "run_git", self.git_mock()):
            self.assertTrue(r.verify_retake716_pin_handoff(
                p.SOURCE, TARGET, ".", approved_controller_sha=NEW))
        with patch.object(r, "run_git", self.git_mock(metadata=True)):
            r.verify_freshness(p.SOURCE, TARGET, ".", approved_controller_sha=NEW,
                               approved_preparation_controller_sha=NEW, current_controller_sha=NEW)

    def test_precise_workflow_only_guard_rejects_alterations(self):
        for mutation in [dict(altered=p.PREP), dict(altered=p.PROMOTE),
                         dict(altered=p.COMPAT), dict(extra="app/page.tsx"),
                         dict(missing=p.COMPAT), dict(mode_change=True),
                         dict(extra=".release/production-candidates/other.json")]:
            with self.subTest(mutation=mutation), patch.object(r, "run_git", self.git_mock(**mutation)):
                with self.assertRaises(ValueError):
                    r.verify_freshness(p.SOURCE, TARGET, ".", approved_controller_sha=NEW)
        with patch.object(r, "run_git", self.git_mock(metadata=True)):
            with self.assertRaises(ValueError):
                r.verify_retake716_pin_handoff(p.SOURCE, TARGET, ".", approved_controller_sha=NEW)
        with patch.object(r, "run_git", self.git_mock()):
            for source, prep, current in [("c"*40, NEW, NEW), (p.SOURCE, "c"*40, NEW),
                                          (p.SOURCE, NEW, "c"*40)]:
                with self.subTest(source=source, prep=prep, current=current), self.assertRaises(ValueError):
                    r.verify_freshness(source, TARGET, ".", approved_controller_sha=NEW,
                                       approved_preparation_controller_sha=prep, current_controller_sha=current)


if __name__ == "__main__":
    unittest.main()
