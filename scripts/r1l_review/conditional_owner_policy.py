"""Detached conditional owner-governance proposal. Never production evidence.

Separate roles authenticate owner approval and machine-verifier receipt origin,
not independent people or independent control of the original execution.
External-fact records, key enrollment and actual policy acceptance must be
established outside this prototype. Existing diagnostic report stays immutable.
"""
from datetime import timedelta
from .local_acceptance_proposal import canon,sha,parse,exact,digest,time,req,keyverify,BINDINGS,SHA,HEX
POLICY_FIELDS=BINDINGS|{
    'format','approved_at','expires_at','capture_at','capture_expires_at',
    'acceptance_controller_sha','acceptance_workflow_sha','owner_authority_fact_record_sha256',
    'no_external_review_mandate_fact_record_sha256','owner_policy_decision_sha256',
    'capture_limited_reuse_decision_sha256','historical_no_replay_decision_sha256',
    'compact_receipt_publication_authorization_sha256','verifier_enrollment_record_sha256',
    'owner_key_sha256','machine_verifier_key_sha256','external_authority_established',
    'no_external_independent_review_mandate','review_mode','capture_role_classification'}
RECEIPT_FIELDS=BINDINGS|{
    'format','policy_sha256','acceptance_controller_sha','acceptance_workflow_sha',
    'verified_at','issued_at','execution_assurance','review_mode',
    'issuer_authenticated','diagnostic_signature_verified','catalog_and_checks_verified',
    'challenge_already_consumed','original_report_promotable','original_report_upload_authorized',
    'independent_execution_verified','independent_human_approval','fresh_production_authorization'}
def verify_conditional_proposal(*,policy_raw,receipt_raw,policy_pin,trusted_bindings,
                                owner_public_key,owner_policy_signature,
                                machine_public_key,machine_receipt_signature,
                                trusted_acceptance_controller_sha,trusted_acceptance_workflow_sha,now):
    """Caller must authenticate policy pin/keys, supporting fact and review
    records, origin of existing verifier result, and persisted replay state.
    Signatures prove role authenticity within policy, not factual truth.
    No production authorization, trust installation, or report upload here."""
    digest(policy_pin);req(sha(policy_raw)==policy_pin,'unapproved policy pin')
    p=parse(policy_raw);r=parse(receipt_raw)
    exact(p,POLICY_FIELDS);exact(r,RECEIPT_FIELDS);exact(trusted_bindings,BINDINGS)
    req(p['format']=='clasflo-r1-l-owner-governance-policy/PROPOSAL-v1' and r['format']=='clasflo-r1-l-machine-verifier-receipt/PROPOSAL-v1','wrong proposal mode')
    for k in BINDINGS:
        if k=='project_ref':req(type(p[k]) is str and len(p[k])==20 and p[k].isalnum() and p[k].islower(),'project')
        else:digest(p[k],SHA if k.endswith('_sha') else HEX)
        req(type(p[k]) is type(r[k]) and p[k]==r[k]==trusted_bindings[k],'diagnostic binding mismatch')
    for k in POLICY_FIELDS-BINDINGS-{'format','approved_at','expires_at','capture_at','capture_expires_at','acceptance_controller_sha','acceptance_workflow_sha','external_authority_established','no_external_independent_review_mandate','review_mode','capture_role_classification'}:
        digest(p[k])
    for k,expected in [('acceptance_controller_sha',trusted_acceptance_controller_sha),('acceptance_workflow_sha',trusted_acceptance_workflow_sha)]:
        digest(expected,SHA);req(p[k]==r[k]==expected,'acceptance code trust mismatch')
    req(p['external_authority_established'] is True and p['no_external_independent_review_mandate'] is True,'actual authority facts required')
    req(p['review_mode']=='owner_authorized_ai_assisted_technical_review' and r['review_mode']==p['review_mode'],'review attribution mismatch')
    req(p['capture_role_classification']=='elevated_role_private_reuse_only_not_metadata_only','capture role must not be relabelled')
    req(r['policy_sha256']==policy_pin,'receipt policy mismatch')
    captured,cap_end,expires,approved=(time(p[k]) for k in ('capture_at','capture_expires_at','expires_at','approved_at'))
    verified,issued=(time(r[k]) for k in ('verified_at','issued_at'))
    req(captured<=verified<=approved<=issued<=now<=expires<=cap_end<=captured+timedelta(days=7),'invalid or stale acceptance chronology')
    req(r['execution_assurance']=='owner_controlled_local','execution assurance must remain owner-controlled')
    for k,x in {'issuer_authenticated':True,'diagnostic_signature_verified':True,'catalog_and_checks_verified':True,
        'challenge_already_consumed':True,'original_report_promotable':False,'original_report_upload_authorized':False,
        'independent_execution_verified':False,'independent_human_approval':False,'fresh_production_authorization':False}.items():
        req(r[k] is x,'forbidden or missing claim')
    # Two authenticated roles, not two human reviewers. Private verifier key
    # must belong to the enrolled verifier service, not be owner-supplied.
    req(owner_public_key!=machine_public_key,'owner signature alone is not verifier receipt')
    keyverify(owner_public_key,owner_policy_signature,b'owner_policy',policy_raw,p['owner_key_sha256'])
    keyverify(machine_public_key,machine_receipt_signature,b'machine_receipt',receipt_raw,p['machine_verifier_key_sha256'])
    return {'format':'clasflo-r1-l-owner-governance-proposal-check/v1','policy_sha256':policy_pin,
        'receipt_sha256':sha(receipt_raw),'proposal_contract_valid':True,
        'promotable':False,'production_gate_satisfied':False,'production_execution_authorized':False,
        'independent_execution_verified':False,'independent_human_approval':False}
