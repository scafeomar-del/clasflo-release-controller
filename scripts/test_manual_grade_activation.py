import copy
import json
import pathlib
import sys
import unittest
from unittest.mock import Mock

import manual_grade_activation as a

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2] / "application/scripts"))
# Only local review fixture; hosted test runs from controller alone. A minimal
# fake implementation models a full runtime comparison without live calls.

C = "a"*40
P = "b"*40

def record():
    return dict(a.FIXED, approval_parent=P, controller_sha=C)

def revision(value=None, image=a.IMAGE, extra=None):
    env = [{"name":"OTHER_FLAG","value":"unchanged"}]
    if value is not None: env.append({"name":a.FLAG,"value":value})
    if extra: env.append(extra)
    return {"status":{"imageDigest":image},"spec":{"containers":[{"image":image,"env":env}],"serviceAccountName":"synthetic"}}

def runtime_spec(d, ignored):
    spec=copy.deepcopy(d["spec"])
    spec["containers"][0].pop("image")
    spec["containers"][0]["env"]=[v for v in spec["containers"][0]["env"] if v["name"] not in ignored]
    return spec

def service(rev, rollback=None):
    traffic=[{"revisionName":rev,"percent":100},{"revisionName":rev,"tag":"controlled-launch"}]
    if rollback:traffic.append({"revisionName":rollback,"tag":"ci-rollback"})
    return {"status":{"traffic":traffic,"latestReadyRevisionName":rev},"spec":{}}

def fake(candidate=None, fail_smoke=False, drift=False, duplicate=False):
    r=Mock(); r.SERVICE="clasflo-production-private";r.CANDIDATE_TAG="ci-candidate"
    prior=revision();candidate=candidate or revision("true")
    previous=a.PRIOR_REVISION;state={"live":previous,"rollback":None}
    r.preflight.return_value=(previous,prior,{}, {})
    r.runtime_spec.side_effect=runtime_spec
    r.service.side_effect=lambda:service(state["live"],state["rollback"])
    r.traffic_state.side_effect=lambda svc:(svc["status"]["traffic"][0]["revisionName"],)*2
    r.service_security.return_value={"unexpected":True} if drift else {}
    r.revision.return_value=candidate
    r.cloud.side_effect=lambda *args,**kwargs: ([{"metadata":{"name":a.NAME}}] if duplicate else []) if args[:3]==("run","revisions","list") else None
    def set_routes(name, old=None):
        state["live"]=name
        if old:state["rollback"]=old
    r.set_routes.side_effect=set_routes
    def smoke(name):
        if fail_smoke and name==a.NAME:raise RuntimeError("synthetic smoke failure")
    r.smoke.side_effect=smoke
    return r,state

class ActivationTests(unittest.TestCase):
    def test_exact_record(self):
        self.assertEqual(a.validate_record(json.dumps(record()),P,C),record())
    def test_record_rejects_arbitrary_flag_or_target(self):
        for k,v in [("flag","SOME_OTHER_FLAG"),("value","false"),("expected_image","other"),("expected_live_revision","other"),("prior_promotion_run",1),("approval_parent","c"*40),("controller_sha","d"*40),("migration_ledger_count",176),("extra","bad")]:
            with self.subTest(k=k),self.assertRaises(ValueError):a.validate_record(json.dumps(dict(record(),**{k:v})),P,C)
    def test_duplicate_keys_rejected(self):
        with self.assertRaises(ValueError):a.validate_record(json.dumps(record())[:-1]+',"flag":"'+a.FLAG+'"}',P,C)
    def test_exact_context(self):
        env={"CONTROLLER_SHA":C,"GITHUB_SHA":P,"GITHUB_REPOSITORY":a.REPO,"GITHUB_REF":"refs/heads/main","GITHUB_EVENT_NAME":"push","GITHUB_ACTOR_ID":a.OWNER,"GITHUB_WORKFLOW_REF":a.REPO+"/"+a.PROMOTE+"@refs/heads/main","GITHUB_RUN_ATTEMPT":"1","EMERGENCY_STOP":"false"}
        self.assertEqual(a.validate_context(env,C),(P,C))
        for k,v in [("GITHUB_EVENT_NAME","workflow_dispatch"),("GITHUB_REF","refs/heads/dev"),("GITHUB_RUN_ATTEMPT","2"),("GITHUB_ACTOR_ID","1"),("EMERGENCY_STOP",""),("EMERGENCY_STOP","true"),("GITHUB_WORKFLOW_REF","bad"),("CONTROLLER_SHA","f"*40)]:
            with self.subTest(k=k),self.assertRaises(ValueError):a.validate_context(dict(env,**{k:v}),C)
    def test_prior_wrong_image_revision_or_enabled_flag(self):
        for name,d in [("other",revision()),(a.PRIOR_REVISION,revision(image="different")),(a.PRIOR_REVISION,revision("true"))]:
            with self.assertRaises(ValueError):a.verify_prior(name,d)
    def test_ambiguous_flags(self):
        for d in [revision("unexpected"),revision("false",extra={"name":a.FLAG,"value":"true"}),revision(extra={"name":a.FLAG,"valueFrom":{"secretKeyRef":{}}})]:
            with self.assertRaises(ValueError):a.flag(d)
    def test_candidate_only_flag_and_same_image(self):
        r=Mock(runtime_spec=runtime_spec)
        a.verify_candidate_runtime(r,revision(),revision("true"))
        for d in [revision(),revision("false"),revision("true",image="different"),revision("true",extra={"name":"UNAPPROVED","value":"x"})]:
            with self.assertRaises(ValueError):a.verify_candidate_runtime(r,revision(),d)
    def test_run_must_be_exact_success_with_owner_and_both_steps(self):
        run={"id":a.PRIOR_RUN,"head_sha":a.PRIOR_MERGE,"event":"push","head_branch":"main","status":"completed","conclusion":"success","run_attempt":1,"path":a.PROMOTE,"actor":{"id":int(a.OWNER)},"triggering_actor":{"id":int(a.OWNER)}}
        j={"total_count":1,"jobs":[{"id":a.PRIOR_JOB,"name":"promote / promote","conclusion":"success","steps":[{"name":"Verify personal merge, exact candidate, schema, digest, provenance, and freshness","conclusion":"success"},{"name":"Deploy the verified immutable digest with the existing health and rollback checks","conclusion":"success"}]}]}
        a.verify_run(run,j)
        for k,v in [("id",1),("head_sha",P),("conclusion","failure"),("actor",{"id":1}),("triggering_actor",{"id":1}),("path","wrong"),("run_attempt",2)]:
            with self.assertRaises(ValueError):a.verify_run(dict(run,**{k:v}),j)
        altered=copy.deepcopy(j);altered["jobs"][0]["steps"][1]["conclusion"]="failure"
        with self.assertRaises(ValueError):a.verify_run(run,altered)
    def test_workflow_only_exact_path_and_pin(self):
        prepare="promotion_controller_sha: "+a.OLD_CONTROLLER+"\n"
        promote="uses: promote-production.yml@"+a.OLD_CONTROLLER+"\ncontroller_sha: "+a.OLD_CONTROLLER+"\n      - '.release/production-recoveries/*.json'\n"
        newp,newr=a.expected_callers(prepare,promote,C)
        self.assertEqual(newp,prepare.replace(a.OLD_CONTROLLER,C))
        self.assertEqual(newr,promote.replace(a.OLD_CONTROLLER,C)+"      - '"+a.ACTIVATION_PATH+"'\n")
        with self.assertRaises(ValueError):a.expected_callers(prepare, promote+promote,C)
    def test_activation_success_same_image_single_env_no_traffic_then_promote(self):
        r,state=fake();a.activate(r,P)
        self.assertEqual(state,{"live":a.NAME,"rollback":a.PRIOR_REVISION})
        r.cloud.assert_any_call("run","services","update",r.SERVICE,"--image="+a.IMAGE,"--update-env-vars="+a.FLAG+"=true","--no-traffic","--tag=ci-candidate","--revision-suffix="+a.SUFFIX,json_output=False)
        r.set_routes.assert_called_once_with(a.NAME,a.PRIOR_REVISION)
        r.smoke.assert_called_once_with(a.NAME)
    def test_unapproved_candidate_never_gets_traffic(self):
        for r,state in [fake(candidate=revision("true",extra={"name":"BAD","value":"x"})),fake(drift=True),fake(duplicate=True)]:
            with self.assertRaises(ValueError):a.activate(r,P)
            r.set_routes.assert_not_called()
            self.assertEqual(state["live"],a.PRIOR_REVISION)
    def test_failed_smoke_returns_marker_aware_flag_off(self):
        r,state=fake(fail_smoke=True)
        with self.assertRaisesRegex(RuntimeError,"restored verified flag-off"):a.activate(r,P)
        self.assertEqual(state["live"],a.PRIOR_REVISION)
        r.smoke.assert_called_with(a.PRIOR_REVISION)
    def test_operator_change_does_not_get_overwritten(self):
        r,state=fake(fail_smoke=True)
        def smoke(name):
            state["live"]="unrelated"; raise RuntimeError("failure")
        r.smoke.side_effect=smoke
        with self.assertRaisesRegex(ValueError,"concurrent operator change"):a.activate(r,P)
        self.assertEqual(state["live"],"unrelated")
        r.set_routes.assert_called_once()
    def test_duplicate_revision_no_cloud_write(self):
        r,_=fake(duplicate=True)
        with self.assertRaisesRegex(ValueError,"already exists"):a.activate(r,P)
        self.assertEqual(r.cloud.call_count,1)

if __name__=="__main__": unittest.main()
