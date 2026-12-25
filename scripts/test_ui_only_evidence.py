import hashlib
import unittest
from unittest.mock import patch
import release_controller as r
import ui_only_evidence as u

NEW = "a" * 40
CANDIDATE = "b" * 40
OLD = {"candidate_sha": u.PRIOR_SOURCE, "verified_migrations": [], "independent_verification": True}
WRAPPER = u.wrapper_fields(CANDIDATE, OLD)

class UiEvidenceReuseTest(unittest.TestCase):
    def test_typed_evidence_retains_prior_source_and_177_receipt(self):
        self.assertEqual(u.unwrap_shape(WRAPPER, u.BASELINE, CANDIDATE), OLD)
        self.assertNotEqual(WRAPPER["candidate_sha"], WRAPPER["prior_evidence"]["candidate_sha"])
        self.assertEqual(WRAPPER["already_deployed_ledger_count"], 177)
        self.assertEqual(WRAPPER["new_migrations"], [])
        for key, value in [
            ("candidate_sha", "c" * 40), ("prior_candidate_sha", CANDIDATE),
            ("prior_manifest_sha256", "0" * 64), ("activation_record_sha256", "0" * 64),
            ("owner_migration_receipt_sha256", "0" * 64), ("already_deployed_ledger_count", True),
            ("reviewed_ui_patch_sha256", "0" * 64), ("new_migrations", ["new.sql"]),
            ("extra", True),
        ]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                u.unwrap_shape(dict(WRAPPER, **{key: value}), u.BASELINE, CANDIDATE)
        with self.assertRaises(ValueError):
            u.unwrap_shape(WRAPPER, "f" * 40, CANDIDATE)

    def test_only_exact_three_pin_files_and_protected_values(self):
        expected = {p: p.encode() for p in u.SUPPORT}
        def fake_git(root, *args):
            return expected[args[-1].split(":", 1)[1]]
        with patch.object(r, "verify_commit_range"), patch.object(u, "names", return_value=u.SUPPORT), patch.object(u, "expected_support_files", return_value=expected), patch.object(u, "git", side_effect=fake_git):
            self.assertTrue(u.is_candidate(u.BASELINE, CANDIDATE, ".", u.TRUST, NEW))
            self.assertFalse(u.is_candidate(u.BASELINE, CANDIDATE, ".", dict(u.TRUST, project_ref="other"), NEW))
            self.assertFalse(u.is_candidate("0"*40, CANDIDATE, ".", u.TRUST, NEW))
            self.assertFalse(u.is_candidate(u.BASELINE, CANDIDATE, ".", None, NEW))
            with patch.object(u, "names", return_value=u.SUPPORT | {"app/api/new/route.ts"}):
                self.assertFalse(u.is_candidate(u.BASELINE, CANDIDATE, ".", u.TRUST, NEW))
            with patch.object(u, "git", return_value=b"unexpected"):
                self.assertFalse(u.is_candidate(u.BASELINE, CANDIDATE, ".", u.TRUST, NEW))

    def test_unauthorized_repository_actor_or_tree_rejected_before_evidence(self):
        for repo, rid, actor, token in [("other/repo",u.REPO_ID,u.OWNER,"x"),(u.REPO,"1",u.OWNER,"x"),(u.REPO,u.REPO_ID,"1","x"),(u.REPO,u.REPO_ID,u.OWNER,"")]:
            with self.subTest(repo=repo, rid=rid, actor=actor), self.assertRaises(ValueError):
                u.verify_reuse(WRAPPER, [], u.BASELINE, CANDIDATE, ".", token, repo, rid, actor, u.TRUST, NEW)
        with patch.object(u,"is_original_candidate",return_value=False), self.assertRaises(ValueError):
            u.verify_reuse(WRAPPER, [], u.BASELINE, CANDIDATE, ".", "x", u.REPO,u.REPO_ID,u.OWNER,u.TRUST,NEW)

    def test_prior_artifact_substitution_or_new_migration_rejected(self):
        with patch.object(u,"is_original_candidate",return_value=True), patch.object(u,"original_manifest",return_value={"schema_evidence":dict(OLD, fake=True)}), self.assertRaisesRegex(ValueError,"carried-forward evidence"):
            u.verify_reuse(WRAPPER, [], u.BASELINE,CANDIDATE,".","x",u.REPO,u.REPO_ID,u.OWNER,u.TRUST,NEW)
        with patch.object(u,"is_original_candidate",return_value=True), patch.object(u,"original_manifest",return_value={"schema_evidence":OLD}), patch.object(r,"migration_changes",return_value=[{"status":"A","path":"supabase/migrations/new.sql"}]), self.assertRaisesRegex(ValueError,"new or altered migrations"):
            u.verify_reuse(WRAPPER, [], u.BASELINE,CANDIDATE,".","x",u.REPO,u.REPO_ID,u.OWNER,u.TRUST,NEW)

    def test_workflow_actor_attempt_job_and_source_required(self):
        good={"id":12,"head_sha":u.UI_HEAD,"event":"pull_request","status":"completed","conclusion":"success","run_attempt":1,"name":"test","actor":{"id":u.OWNER},"repository":{"id":u.REPO_ID}}
        jobs={"total_count":1,"jobs":[{"name":"test","conclusion":"success"}]}
        def check(run, items):
            return u.verified_run(lambda path: items if "jobs?" in path else run,12,u.UI_HEAD,"pull_request","test")
        self.assertEqual(check(good,jobs),(good,jobs["jobs"]))
        for key,value in [("head_sha","f"*40),("run_attempt",2),("actor",{"id":1}),("repository",{"id":1}),("conclusion","failure"),("event","push")]:
            with self.subTest(key=key),self.assertRaises(ValueError):
                check(dict(good,**{key:value}),jobs)
        with self.assertRaises(ValueError):
            check(good,{"total_count":2,"jobs":jobs["jobs"]})
        with self.assertRaises(ValueError):
            check(good,{"total_count":1,"jobs":[{"name":"test","conclusion":"skipped"}]})

    def test_schema_check_dispatches_distinct_type_and_does_not_relabel(self):
        changes=[{"status":"A","path":"supabase/migrations/20261224000000_test.sql"}]
        verified=[{"path":changes[0]["path"],"version":"20261224000000","name":"test","sha256":"f"*64}]
        with patch.object(r,"migration_changes",return_value=changes), patch.object(u,"is_candidate",return_value=True), patch.object(u,"build_wrapper",return_value=WRAPPER) as build, patch.object(u,"verify_reuse",return_value=verified) as reuse, patch.object(r,"verify_schema_evidence") as normal:
            result=r.schema_check(u.BASELINE,CANDIDATE,".",github_token="x",repo_full_name=u.REPO,expected_repository_id=u.REPO_ID,expected_actor_id=u.OWNER,trusted_production_baseline=u.TRUST,trusted_controller_sha=NEW)
            self.assertEqual(result["verified_migrations"],verified)
            build.assert_called_once()
            reuse.assert_called_once()
            normal.assert_not_called()
        with patch.object(r,"migration_changes",return_value=changes), patch.object(u,"is_candidate",return_value=False), patch.object(r,"verify_schema_evidence",return_value=verified) as normal:
            r.schema_check(u.BASELINE,CANDIDATE,".",evidence=OLD)
            normal.assert_called_once()

class PencilEvidenceReuseTest(unittest.TestCase):
    def test_new_wrapper_has_original_evidence_and_exact_predecessor(self):
        wrapper = u.pencil_wrapper_fields(CANDIDATE, OLD)
        self.assertEqual(u.unwrap_shape(wrapper, u.BASELINE, CANDIDATE), OLD)
        self.assertEqual(wrapper["format"], u.PENCIL_FORMAT)
        self.assertEqual(wrapper["prior_ui_candidate_sha"], u.COMPACT_SOURCE)
        self.assertEqual(wrapper["reviewed_ui_merge"], u.PENCIL_MERGE)
        for key, value in [
            ("prior_ui_manifest_sha256", "0"*64), ("prior_ui_candidate_sha", "c"*40),
            ("prior_ui_promotion_commit", "c"*40), ("reviewed_ui_patch_sha256", "0"*64),
            ("reviewed_ui_merge", u.UI_MERGE), ("new_migrations", ["unexpected"]),
            ("prior_evidence", WRAPPER), ("format", u.FORMAT),
        ]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                u.unwrap_shape(dict(wrapper, **{key:value}), u.BASELINE, CANDIDATE)

    def test_new_route_is_not_a_generic_ui_bypass(self):
        expected = {p: p.encode() for p in u.SUPPORT}
        with patch.object(r,"verify_commit_range"), patch.object(u,"names",return_value=u.SUPPORT), patch.object(u,"expected_pencil_support_files",return_value=expected), patch.object(u,"git",side_effect=lambda root,*args: expected[args[-1].split(":",1)[1]]):
            self.assertTrue(u.is_pencil_candidate(u.BASELINE,CANDIDATE,".",u.TRUST,NEW))
            self.assertFalse(u.is_pencil_candidate(u.BASELINE,CANDIDATE,".",None,NEW))
            self.assertFalse(u.is_pencil_candidate("0"*40,CANDIDATE,".",u.TRUST,NEW))
            with patch.object(u,"names",return_value=u.SUPPORT | {"app/api/grade/route.ts"}):
                self.assertFalse(u.is_pencil_candidate(u.BASELINE,CANDIDATE,".",u.TRUST,NEW))
            with patch.object(u,"git",return_value=b"modified"):
                self.assertFalse(u.is_pencil_candidate(u.BASELINE,CANDIDATE,".",u.TRUST,NEW))
        # A v1 wrapper must not authorize a v2 candidate.
        with patch.object(u,"is_original_candidate",return_value=False), patch.object(u,"is_pencil_candidate",return_value=True), self.assertRaises(ValueError):
            u.verify_reuse(WRAPPER, [],u.BASELINE,CANDIDATE,".","token",u.REPO,u.REPO_ID,u.OWNER,u.TRUST,NEW)

    def test_prior_promotion_and_new_exact_workflow_chain(self):
        evidence = u.pencil_wrapper_fields(CANDIDATE, OLD)
        prior = {"source_sha":u.COMPACT_SOURCE, "schema_baseline_sha":u.BASELINE,
                 "controller_sha":u.COMPACT_CONTROLLER, "promotion_controller_sha":u.COMPACT_CONTROLLER,
                 "schema_evidence":u.wrapper_fields(u.COMPACT_SOURCE,OLD), "schema":{"verified_migrations":["exact-prior"]}}
        raw = __import__("json").dumps(prior).encode()
        patch_bytes = b"reviewed-patch"
        def fake_git(root,*args):
            if args[0]=="show": return raw
            if args[0]=="diff": return patch_bytes
            if args[-1]==u.COMPACT_MERGE: return f"{u.COMPACT_MERGE} {u.COMPACT_SOURCE}".encode()
            return f"{u.PENCIL_MERGE} {u.COMPACT_MERGE} {u.PENCIL_HEAD}".encode()
        def fake_names(root,old,new):
            return {u.COMPACT_MANIFEST_PATH} if old==u.COMPACT_SOURCE else u.UI_PATHS
        def fake_sha(raw_bytes):
            return u.COMPACT_MANIFEST_HASH if raw_bytes==raw else u.PENCIL_PATCH
        promotion = {"path":u.PROMOTE}
        promotion_job = {"id":u.COMPACT_PROMOTION_JOB,"steps":[
          {"name":"Verify personal merge, exact candidate, schema, digest, provenance, and freshness","conclusion":"success"},
          {"name":"Deploy the verified immutable digest with the existing health and rollback checks","conclusion":"success"}]}
        pencil_pr = {"number":713,"merged":True,"head":{"sha":u.PENCIL_HEAD,"repo":{"id":u.REPO_ID}},"merged_by":{"id":u.OWNER}}
        def fake_run(api,run_id,head,event,name):
            if run_id==u.COMPACT_PROMOTION_RUN:
                self.assertEqual(head,u.COMPACT_MERGE)
                return promotion,[promotion_job]
            self.assertEqual(head,u.PENCIL_HEAD)
            return {},[{"name":n} for n in u.PENCIL_RUNS[run_id][1]]
        from contextlib import ExitStack
        with ExitStack() as stack:
            for obj,attr,kwargs in [
                (u,"is_pencil_candidate",{"return_value":True}), (u,"git",{"side_effect":fake_git}),
                (u,"names",{"side_effect":fake_names}), (u,"sha",{"side_effect":fake_sha}),
                (r,"validate_candidate_manifest",{"side_effect":lambda m:m}),
                (r,"migration_changes",{"return_value":[]}),
                (r,"fetch_merged_pr_for_commit",{"side_effect":lambda repo,merge,api:{"number":712} if merge==u.COMPACT_MERGE else pencil_pr}),
                (r,"verify_human_authorization",{}), (u,"verified_run",{"side_effect":fake_run}),
                (u,"verify_reuse",{"return_value":["exact-prior"]}),
            ]:
                stack.enter_context(patch.object(obj,attr,**kwargs))
            def check():
                return u.verify_pencil_reuse(evidence,[],u.BASELINE,CANDIDATE,".","token",u.REPO,u.REPO_ID,u.OWNER,u.TRUST,NEW,api=lambda _:None)
            self.assertEqual(check(),["exact-prior"])
            u.verify_reuse.assert_called_with(prior["schema_evidence"],[],u.BASELINE,u.COMPACT_SOURCE,".","token",u.REPO,u.REPO_ID,u.OWNER,u.TRUST,u.COMPACT_CONTROLLER,api=unittest.mock.ANY)
            with patch.object(r,"migration_changes",return_value=[{"path":"supabase/migrations/new.sql"}]), self.assertRaisesRegex(ValueError,"new or changed migrations"):
                check()
            with patch.dict(promotion_job,steps=[]), self.assertRaisesRegex(ValueError,"promotion verification"):
                check()
            with patch.dict(pencil_pr,merged=False), self.assertRaisesRegex(ValueError,"integration provenance"):
                check()
            with patch.object(u,"verified_run",side_effect=lambda api,run_id,head,event,name: (promotion,[promotion_job]) if run_id==u.COMPACT_PROMOTION_RUN else ({},[{"name":"unexpected"}])), self.assertRaisesRegex(ValueError,"CI jobs"):
                check()


if __name__ == "__main__":
    unittest.main()
