import base64
import struct
from . import sshsig_evidence as ssh
import copy
import hashlib
import json
import sqlite3
import unittest
from datetime import datetime,timezone
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from . import local_evidence as v

def h(s): return hashlib.sha256(s.encode()).hexdigest()
class DiagnosticFixture:
    def setUp(self):
        self.key=Ed25519PrivateKey.generate()
        self.pub=self.key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
        self.bind={k:h(k)[:40] if k.endswith("_sha") else h(k) for k in v.BINDINGS}
        self.baseline=dict(ledger_count=7,fingerprint_count=2,inventory_count=100,
                           default_acl_count=3,privileges_count=200)
        for k in v.PIN_FIELDS:
            if k.endswith("sha256"): self.baseline[k]=h(k)
        self.post=copy.deepcopy(self.baseline)
        self.post.update(ledger_count=7,inventory_count=104,privileges_count=210,
                         fingerprint_sha256=h("post fp"),inventory_sha256=h("post inv"),
                         privileges_sha256=h("post priv"))
        self.c=dict(format="clasflo-r1-l-challenge/diagnostic-v1",purpose="review_only",nonce=h("fresh"),
                    issued_at="2026-01-02T01:00:00Z",expires_at="2026-01-02T10:00:00Z",
                    capture_at="2026-01-01T00:00:00Z",capture_expires_at="2026-01-08T00:00:00Z",
                    issuer_run_id=123,issuer_attempt=1,bindings=self.bind,
                    owner_key_sha256=v.sha(self.pub),baseline=self.baseline,post=self.post)
        csha=v.sha(v.canonical(self.c))
        def stage(n):
            return dict(students=n,transactions=(n+9)//10,transaction_failures=0,latency_p50_ms=10,
                        latency_p95_ms=20,throughput_operations_per_second=5)
        m=dict(cohorts={str(n):{k:stage(n) for k in v.STAGES} for n in (25,50,100)},
               visibility_independent=dict(assignments=3,operations=6,transactions=3,transaction_failures=0,
                latency_p50_ms=1,latency_p95_ms=2,throughput_operations_per_second=3,independent_assignment_transactions=True),
               visibility_contention=dict(transactions=2,transaction_failures=0,observed_lock_wait_ms=10,wall_wait_ms=20),
               identity_contention=dict(expected_sqlstate_40001_conflicts=1,unexpected_transaction_failures=0,
                                       conflict_response_ms=20,unrelated_identity_operation_ms=10),
               unexpected_deadlocks=0,unexpected_transaction_failures=0,expected_sqlstate_40001_conflicts=1,
               worker_limit=4,chunk_limit=10,matched_workload_manifest_sha256=self.bind["workload_manifest_sha256"],
               preservation_fingerprint_sha256=h("synthetic preservation"))
        self.r=dict(format="clasflo-r1-l-local-result/diagnostic-v1",challenge_sha256=csha,
                    nonce=self.c["nonce"],bindings=copy.deepcopy(self.bind),baseline=copy.deepcopy(self.baseline),
                    post=copy.deepcopy(self.post),observed_delta_sha256=self.bind["delta_sha256"],
                    added_count=4,modified_count=2,removed_count=0,started_at="2026-01-02T01:01:00Z",
                    completed_at="2026-01-02T01:50:00Z",cleanup_at="2026-01-02T01:55:00Z",
                    checks={k:True for k in v.CHECKS},metrics=m,transport="local-private-restore/no-archive-transfer/v1",
                    execution_assurance="owner_controlled_local",review_mode="owner_authorized_ai_assisted_technical_review",
                    platform="linux/amd64",promotable=False,independent_execution_verified=False,
                    independent_human_approval=False,upload_authorized=False)
        self.craw=v.canonical(self.c); self.pin=v.sha(self.craw)
        self.db=sqlite3.connect(":memory:")
        self.now=datetime(2026,1,2,2,tzinfo=timezone.utc)
    def tearDown(self): self.db.close()
    def sign(self,raw):
        st=ssh.string
        namespace=ssh.RESULT_NAMESPACE
        pub=st(b"ssh-ed25519")+st(self.pub)
        inner=st(b"ssh-ed25519")+st(self.key.sign(ssh.signed_data(v.DOMAIN+raw,namespace)))
        blob=ssh.MAGIC+struct.pack(">I",1)+st(pub)+st(namespace)+st(b"")+st(b"sha512")+st(inner)
        return ssh.BEGIN+b"\n"+base64.b64encode(blob)+b"\n"+ssh.END+b"\n"
