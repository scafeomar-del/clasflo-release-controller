import tempfile,sqlite3,io,zipfile,unittest
from pathlib import Path
from datetime import datetime,timezone
from . import local_evidence as e
from . import issuer_binding as issuer
from . import receipt_adapter as a
from . import diagnostic_fixture as fixture
from . import policy_fixture
class TestAdapter(unittest.TestCase):
    def setUp(self):
        self.f=fixture.DiagnosticFixture();self.f.setUp()
        f=self.f
        self.tmp=tempfile.TemporaryDirectory();self.path=Path(self.tmp.name)/'verifier.sqlite3'
        self.report=e.canonical(f.r);self.signature=f.sign(self.report)
        result=e.validate_diagnostic(f.craw,self.report,self.signature,pinned_challenge_sha256=f.pin,trusted_key=f.pub,trusted_bindings=f.bind,expected_baseline=f.baseline,expected_post=f.post,expected_delta_counts=dict(added_count=4,modified_count=2,removed_count=0),now=f.now)
        self.result=e.canonical(result)
        db=sqlite3.connect(self.path)
        with db:
            db.execute('CREATE TABLE consumed (nonce TEXT PRIMARY KEY, challenge TEXT NOT NULL UNIQUE)')
            db.execute('INSERT INTO consumed VALUES (?,?)',(f.c['nonce'],f.pin))
        db.close()
        self.workflow=b'test-only workflow';self.head='a'*40;self.repo='owner/synthetic'
        run={'id':123,'run_attempt':1,'path':issuer.WORKFLOW,'event':'workflow_dispatch','status':'completed','conclusion':'success','head_branch':'main','head_sha':self.head,'workflow_id':321,'repository':{'id':222,'full_name':self.repo},'head_repository':{'id':222,'full_name':self.repo},'actor':{'id':333},'triggering_actor':{'id':333},'run_started_at':'2026-01-02T00:59:00Z','updated_at':'2026-01-02T01:01:00Z'}
        buf=io.BytesIO()
        with zipfile.ZipFile(buf,'w') as z:z.writestr('challenge.json',f.craw)
        ar=buf.getvalue()
        listing={'total_count':1,'artifacts':[{'id':456,'name':'r1-l-challenge-123-1','expired':False,'created_at':'2026-01-02T01:00:30Z','size_in_bytes':len(ar),'digest':'sha256:'+e.sha(ar),'workflow_run':{'id':123,'head_sha':self.head,'head_branch':'main','repository_id':222,'head_repository_id':222}}]}
        self.issuer_args=dict(expected_repo=self.repo,expected_repo_id=222,expected_actor_id=333,expected_workflow_id=321,expected_head=self.head,expected_workflow_hash=e.sha(self.workflow))
        _,receipt=issuer.verify_issuer_artifact(run=run,listing=listing,artifact_bytes=ar,workflow_bytes=self.workflow,run_id=123,now=f.now,**self.issuer_args)
        receipt={k:v for k,v in receipt.items() if k not in
            {'authenticated_api_origin_checked_by_this_function','production_gate_satisfied'}}
        receipt['format']='clasflo-r1-l-authenticated-issuer-receipt/v1'
        self.inputs=dict(challenge_raw=f.craw,report_raw=self.report,signature=self.signature,diagnostic_result_raw=self.result,issuer_receipt_raw=e.canonical(receipt),issuer_run_raw=e.canonical(run),issuer_listing_raw=e.canonical(listing),issuer_artifact_bytes=ar,issuer_workflow_bytes=self.workflow)
        self.record=dict(format='clasflo-r1-l-retained-verification-record/v1',verified_at='2026-01-02T02:00:00Z',diagnostic_verifier_sha256=f.bind['verifier_sha256'],consumed_row_sha256=e.sha(e.canonical({'nonce':f.c['nonce'],'challenge_sha256':f.pin})))
        for k,n in [('challenge_sha256','challenge_raw'),('report_sha256','report_raw'),('signature_sha256','signature'),('issuer_receipt_sha256','issuer_receipt_raw'),('issuer_run_metadata_sha256','issuer_run_raw'),('issuer_artifact_metadata_sha256','issuer_listing_raw'),('issuer_artifact_bytes_sha256','issuer_artifact_bytes'),('issuer_workflow_sha256','issuer_workflow_bytes'),('diagnostic_result_sha256','diagnostic_result_raw')]:self.record[k]=e.sha(self.inputs[n])
        self.now=datetime(2026,1,3,tzinfo=timezone.utc)
    def tearDown(self):
        self.tmp.cleanup();self.f.tearDown()
    def build(self,record_override=None):
        f=self.f;raw=e.canonical(record_override or self.record)
        return a.build_commitment(record_raw=raw,record_pin=e.sha(raw),trusted_key=f.pub,trusted_bindings=f.bind,expected_baseline=f.baseline,expected_post=f.post,expected_delta_counts=dict(added_count=4,modified_count=2,removed_count=0),trusted_diagnostic_verifier_sha256=f.bind['verifier_sha256'],replay_db_path=self.path,expected_project_ref='p'*20,trusted_project_ref='p'*20,now=self.now,**self.inputs,**self.issuer_args)
    def test_revalidate_does_not_consume(self):
        before=self.path.read_bytes()
        commitment=self.build()
        self.assertEqual(self.build(),commitment)
        self.assertEqual(before,self.path.read_bytes())
        self.assertFalse(commitment['promotable']);self.assertFalse(commitment['upload_authorized'])
    def test_wrong_consumed_row(self):
        db=sqlite3.connect(self.path)
        with db:db.execute('UPDATE consumed SET challenge=?',('a'*64,))
        db.close()
        with self.assertRaises(e.Stop):self.build()
    def test_forged_pass_digest_repin_not_enough(self):
        self.inputs['signature']=b'fake'
        self.record['signature_sha256']=e.sha(b'fake')
        with self.assertRaises(e.Stop):self.build()
    def test_changed_issuer_source(self):
        self.inputs['issuer_workflow_bytes']=b'other'
        self.record['issuer_workflow_sha256']=e.sha(b'other')
        with self.assertRaises(e.Stop):self.build()
    def test_original_expiry_not_renewed(self):
        self.now=datetime(2026,1,9,tzinfo=timezone.utc)
        with self.assertRaises(e.Stop):self.build()
    def test_signed_receipt_binds_existing_commitment(self):
        from .local_acceptance_proposal import DOMAIN
        from .conditional_owner_policy import verify_conditional_proposal
        pf=policy_fixture.ConditionalPolicyFixture();pf.setUp()
        com=self.build();raw=e.canonical(com);pin=e.sha(raw)
        for k in ('issuer_receipt_sha256','challenge_sha256','diagnostic_report_sha256','diagnostic_signature_sha256'):
            pf.b[k]=com[k];pf.pol[k]=com[k];pf.r[k]=com[k]
        for k,v in com['acceptance_bindings'].items():
            pf.b[k]=pf.pol[k]=pf.r[k]=v
        k='diagnostic_consumption_receipt_sha256';pf.b[k]=pf.pol[k]=pf.r[k]=pin
        pf.pol.update(capture_at='2026-01-01T00:00:00Z',capture_expires_at='2026-01-08T00:00:00Z',approved_at='2026-01-03T00:00:00Z',expires_at='2026-01-07T00:00:00Z')
        pf.r.update(verified_at=com['verified_at'],issued_at='2026-01-03T00:00:00Z')
        pr=e.canonical(pf.pol);pp=e.sha(pr);pf.r['policy_sha256']=pp;rr=e.canonical(pf.r)
        args=dict(commitment_raw=raw,commitment_pin=pin,receipt_raw=rr,policy_raw=pr,policy_pin=pp,trusted_bindings=pf.b,
            owner_public_key=pf.op,owner_policy_signature=pf.owner.sign(DOMAIN+b'owner_policy\0'+pr),
            machine_public_key=pf.mp,machine_receipt_signature=pf.machine.sign(DOMAIN+b'machine_receipt\0'+rr),
            trusted_acceptance_controller_sha='b'*40,trusted_acceptance_workflow_sha='c'*40,trusted_project_ref='p'*20,now=self.now)
        self.assertFalse(a.verify_signed_compact_receipt(**args)['promotable'])
        with self.assertRaises(e.Stop):a.verify_signed_compact_receipt(**dict(args,commitment_pin='0'*64))
        # Even a correctly signed new owner policy/receipt with a different
        # candidate is not equivalent to the historical signed rehearsal.
        bad=dict(pf.b);bad['candidate_sha']='9'*40
        badpol=dict(pf.pol,candidate_sha=bad['candidate_sha'])
        bp=e.canonical(badpol);bh=e.sha(bp)
        br=e.canonical(dict(pf.r,candidate_sha=bad['candidate_sha'],policy_sha256=bh))
        with self.assertRaises(e.Stop):
            a.verify_signed_compact_receipt(**dict(args, trusted_bindings=bad,policy_raw=bp,policy_pin=bh,receipt_raw=br,
              owner_policy_signature=pf.owner.sign(DOMAIN+b'owner_policy\0'+bp),
              machine_receipt_signature=pf.machine.sign(DOMAIN+b'machine_receipt\0'+br)))
    def test_independent_delta_count_pin_cannot_be_substituted(self):
        f=self.f;raw=e.canonical(self.record)
        with self.assertRaises(e.Stop):
            a.build_commitment(record_raw=raw,record_pin=e.sha(raw),trusted_key=f.pub,
                trusted_bindings=f.bind,expected_baseline=f.baseline,expected_post=f.post,
                expected_delta_counts=dict(added_count=5,modified_count=2,removed_count=0),
                trusted_diagnostic_verifier_sha256=f.bind['verifier_sha256'],
                replay_db_path=self.path,expected_project_ref='p'*20,trusted_project_ref='p'*20,
                now=self.now,**self.inputs,**self.issuer_args)
    def test_wrong_protected_project_fails(self):
        f=self.f;raw=e.canonical(self.record)
        with self.assertRaises(e.Stop):a.build_commitment(record_raw=raw,record_pin=e.sha(raw),
            trusted_key=f.pub,trusted_bindings=f.bind,expected_baseline=f.baseline,
            expected_post=f.post,expected_delta_counts=dict(added_count=4,modified_count=2,removed_count=0),trusted_diagnostic_verifier_sha256=f.bind['verifier_sha256'],
            replay_db_path=self.path,expected_project_ref='a'*20,trusted_project_ref='p'*20,now=self.now,**self.inputs,**self.issuer_args)
if __name__=='__main__':unittest.main()
