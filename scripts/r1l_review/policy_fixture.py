import unittest
from datetime import datetime,timezone
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
from . import local_acceptance_proposal as base
from . import conditional_owner_policy as p
class ConditionalPolicyFixture:
    def setUp(self):
        self.owner=Ed25519PrivateKey.generate();self.machine=Ed25519PrivateKey.generate()
        self.op=self.owner.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)
        self.mp=self.machine.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)
        self.b={k:('a'*20 if k=='project_ref' else 'a'*40 if k.endswith('_sha') else 'a'*64) for k in base.BINDINGS}
        self.pol=dict(self.b,format='clasflo-r1-l-owner-governance-policy/PROPOSAL-v1',approved_at='2026-01-03T02:00:00Z',expires_at='2026-01-07T00:00:00Z',capture_at='2026-01-01T00:00:00Z',capture_expires_at='2026-01-08T00:00:00Z',acceptance_controller_sha='b'*40,acceptance_workflow_sha='c'*40,owner_key_sha256=base.sha(self.op),machine_verifier_key_sha256=base.sha(self.mp),external_authority_established=True,no_external_independent_review_mandate=True,review_mode='owner_authorized_ai_assisted_technical_review',capture_role_classification='elevated_role_private_reuse_only_not_metadata_only')
        for k in p.POLICY_FIELDS-set(self.pol):self.pol[k]='d'*64
        self.r=dict(self.b,format='clasflo-r1-l-machine-verifier-receipt/PROPOSAL-v1',policy_sha256='',acceptance_controller_sha='b'*40,acceptance_workflow_sha='c'*40,verified_at='2026-01-03T01:30:00Z',issued_at='2026-01-03T02:30:00Z',execution_assurance='owner_controlled_local',review_mode=self.pol['review_mode'],issuer_authenticated=True,diagnostic_signature_verified=True,catalog_and_checks_verified=True,challenge_already_consumed=True,original_report_promotable=False,original_report_upload_authorized=False,independent_execution_verified=False,independent_human_approval=False,fresh_production_authorization=False)
