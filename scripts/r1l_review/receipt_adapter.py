"""Review-only builder for unsigned compact receipts from retained verifier state.

No network client, private key, signing, invocation, policy activation or release.
Only trusted verifier-side storage may supply pinned historical records and DB.
Never use a report or DB supplied by the local execution host as proof of prior
consumption. The caller must authenticate the external pins and original
GitHub API response origin; the adapter validates exact retained data.
"""
import sqlite3
import re
from pathlib import Path
from datetime import timezone
from . import local_evidence as e
from . import issuer_binding as issuer
from . import conditional_owner_policy as conditional
from . import local_acceptance_proposal as proposal

RECORD_FIELDS={'format','verified_at','challenge_sha256','report_sha256','signature_sha256',
               'issuer_receipt_sha256','issuer_run_metadata_sha256','issuer_artifact_metadata_sha256',
               'issuer_artifact_bytes_sha256','issuer_workflow_sha256','diagnostic_verifier_sha256',
               'diagnostic_result_sha256','consumed_row_sha256'}
RESULT_FIELDS={'status','promotable','independent_execution_verified','independent_human_approval',
               'issuer_authentication_performed_by_prototype','upload_authorized','production_gate_satisfied'}

def consumed_row(db_path,nonce,challenge):
    e.digest(nonce);e.digest(challenge)
    p=Path(db_path);e.require(p.is_file() and not p.is_symlink(),'trusted replay database required')
    with sqlite3.connect(p.resolve().as_uri()+'?mode=ro',uri=True) as db:
        db.execute('PRAGMA query_only=ON')
        # Exactly one row for either unique key; both must match same entry.
        rows=db.execute('SELECT nonce, challenge FROM consumed WHERE nonce=? OR challenge=?',(nonce,challenge)).fetchall()
        e.require(rows==[(nonce,challenge)],'prior exact consumption missing or mismatched')
        return {'nonce':nonce,'challenge_sha256':challenge}

def build_commitment(*,record_raw,record_pin,challenge_raw,report_raw,signature,
                     diagnostic_result_raw,issuer_receipt_raw,issuer_run_raw,
                     issuer_listing_raw,issuer_artifact_bytes,issuer_workflow_bytes,
                     trusted_key,trusted_bindings,expected_baseline,expected_post,expected_delta_counts,
                     expected_repo,expected_repo_id,expected_actor_id,expected_workflow_id,
                     expected_head,expected_workflow_hash,trusted_diagnostic_verifier_sha256,
                     replay_db_path,expected_project_ref,trusted_project_ref,now):
    e.digest(record_pin);e.require(e.sha(record_raw)==record_pin,'untrusted retained verification record')
    rec=e.parse(record_raw);e.fields(rec,RECORD_FIELDS)
    e.exact(rec['format'],'clasflo-r1-l-retained-verification-record/v1')
    verified=e.timestamp(rec['verified_at']);e.require(verified<=now,'verification time in future')
    artifacts={'challenge_sha256':challenge_raw,'report_sha256':report_raw,'signature_sha256':signature,
        'issuer_receipt_sha256':issuer_receipt_raw,'issuer_run_metadata_sha256':issuer_run_raw,
        'issuer_artifact_metadata_sha256':issuer_listing_raw,'issuer_artifact_bytes_sha256':issuer_artifact_bytes,
        'issuer_workflow_sha256':issuer_workflow_bytes,'diagnostic_result_sha256':diagnostic_result_raw}
    for k,raw in artifacts.items():e.digest(rec[k]);e.require(e.sha(raw)==rec[k],'retained record digest mismatch')
    e.digest(trusted_diagnostic_verifier_sha256);e.exact(rec['diagnostic_verifier_sha256'],trusted_diagnostic_verifier_sha256)
    c=e.parse(challenge_raw);r=e.parse(report_raw)
    e.exact(c['bindings']['verifier_sha256'],trusted_diagnostic_verifier_sha256)
    # Old issuer receipt and exact source artifact validated against trusted
    # GitHub run/identity/context at original verification time. No API call.
    raw,receipt=issuer.verify_issuer_artifact(run=e.parse(issuer_run_raw),listing=e.parse(issuer_listing_raw),
        artifact_bytes=issuer_artifact_bytes,workflow_bytes=issuer_workflow_bytes,run_id=c['issuer_run_id'],
        expected_repo=expected_repo,expected_repo_id=expected_repo_id,expected_actor_id=expected_actor_id,
        expected_workflow_id=expected_workflow_id,expected_head=expected_head,
        expected_workflow_hash=expected_workflow_hash,now=verified)
    e.require(raw==challenge_raw,'issuer challenge bytes mismatch')
    # Normalize verifier-internal disclaimers to the exact original wire receipt.
    wire={k:v for k,v in receipt.items() if k not in
          {'authenticated_api_origin_checked_by_this_function','production_gate_satisfied'}}
    wire['format']='clasflo-r1-l-authenticated-issuer-receipt/v1'
    e.exact(e.parse(issuer_receipt_raw),wire)
    # Identical original strict validation predicates, historical trusted time.
    # No persistent or in-memory re-consumption; the pure function is separate.
    result=e.validate_diagnostic(challenge_raw,report_raw,signature,
        pinned_challenge_sha256=rec['challenge_sha256'],trusted_key=trusted_key,
        trusted_bindings=trusted_bindings,expected_baseline=expected_baseline,expected_post=expected_post,expected_delta_counts=expected_delta_counts,now=verified)
    diagnostic=e.parse(diagnostic_result_raw);e.fields(diagnostic,RESULT_FIELDS);e.exact(diagnostic,result)
    row=consumed_row(replay_db_path,c['nonce'],rec['challenge_sha256'])
    e.exact(e.sha(e.canonical(row)),rec['consumed_row_sha256'])
    e.require(now<=e.timestamp(c['capture_expires_at']),'original capture expired')
    # Scope the acceptance to the independently pinned protected project,
    # not an arbitrary project selected by the candidate or incoming receipt.
    e.require(type(trusted_project_ref) is str and re.fullmatch('[a-z0-9]{20}',trusted_project_ref) is not None,'configured protected project')
    e.exact(expected_project_ref,trusted_project_ref)
    bound={k:c['bindings'][k] for k in ('candidate_sha','app_main_sha','controller_sha',
            'baseline_sha','manifest_sha256','delta_sha256')}
    bound.update(project_ref=expected_project_ref,capture_sha256=c['bindings']['archive_sha256'])
    # Safe review-only compact commitments; don't publish automatically.
    # Hash entire exact canonical check/metric/baseline/post/binding sets.
    return {'format':'clasflo-r1-l-retained-consumption-commitment/PROPOSAL-v1',
        'acceptance_bindings':bound,'retained_record_sha256':record_pin,'consumed_row_sha256':rec['consumed_row_sha256'],
        'issuer_receipt_sha256':rec['issuer_receipt_sha256'],'challenge_sha256':rec['challenge_sha256'],
        'diagnostic_report_sha256':rec['report_sha256'],'diagnostic_signature_sha256':rec['signature_sha256'],
        'diagnostic_result_sha256':rec['diagnostic_result_sha256'],'verified_at':rec['verified_at'],
        'bindings_sha256':e.sha(e.canonical(c['bindings'])),'baseline_sha256':e.sha(e.canonical(c['baseline'])),
        'post_sha256':e.sha(e.canonical(c['post'])),'checks_sha256':e.sha(e.canonical(r['checks'])),
        'metrics_sha256':e.sha(e.canonical(r['metrics'])),'execution_assurance':'owner_controlled_local',
        'promotable':False,'upload_authorized':False,'production_gate_satisfied':False}

def verify_signed_compact_receipt(*,commitment_raw,commitment_pin,receipt_raw,policy_raw,policy_pin,
                                   trusted_bindings,owner_public_key,owner_policy_signature,
                                   machine_public_key,machine_receipt_signature,
                                   trusted_acceptance_controller_sha,trusted_acceptance_workflow_sha,trusted_project_ref,now):
    # This consumes no diagnostic challenge. The commitment pin must have
    # arrived from an authenticated enrolled verifier-side record, not caller
    # selection. Actual policy approval, authority and publication are distinct.
    e.digest(commitment_pin);e.require(e.sha(commitment_raw)==commitment_pin,'untrusted commitment pin')
    commitment=e.parse(commitment_raw)
    exact_fields={'format','acceptance_bindings','retained_record_sha256','consumed_row_sha256','issuer_receipt_sha256','challenge_sha256',
        'diagnostic_report_sha256','diagnostic_signature_sha256','diagnostic_result_sha256','verified_at',
        'bindings_sha256','baseline_sha256','post_sha256','checks_sha256','metrics_sha256','execution_assurance',
        'promotable','upload_authorized','production_gate_satisfied'}
    e.fields(commitment,exact_fields)
    e.exact(commitment['format'],'clasflo-r1-l-retained-consumption-commitment/PROPOSAL-v1')
    for k in exact_fields:
        if k.endswith('_sha256'):e.digest(commitment[k])
    for k in ('promotable','upload_authorized','production_gate_satisfied'):e.require(commitment[k] is False,'forbidden commitment claim')
    e.exact(commitment['execution_assurance'],'owner_controlled_local')
    bound=commitment['acceptance_bindings']
    e.fields(bound,('candidate_sha','app_main_sha','controller_sha','baseline_sha',
        'manifest_sha256','delta_sha256','project_ref','capture_sha256'))
    e.require(type(trusted_project_ref) is str and re.fullmatch('[a-z0-9]{20}',trusted_project_ref) is not None,'configured protected project')
    e.exact(bound['project_ref'],trusted_project_ref)
    for k,v in bound.items():
        if k!='project_ref':e.digest(v,e.SHA if k.endswith('_sha') else e.HEX)
        e.exact(trusted_bindings[k],v)
    for k in ('issuer_receipt_sha256','challenge_sha256','diagnostic_report_sha256','diagnostic_signature_sha256'):
        e.exact(trusted_bindings[k],commitment[k])
    e.exact(trusted_bindings['diagnostic_consumption_receipt_sha256'],commitment_pin)
    r=e.parse(receipt_raw);e.exact(r['verified_at'],commitment['verified_at'])
    return conditional.verify_conditional_proposal(policy_raw=policy_raw,receipt_raw=receipt_raw,policy_pin=policy_pin,
        trusted_bindings=trusted_bindings,owner_public_key=owner_public_key,owner_policy_signature=owner_policy_signature,
        machine_public_key=machine_public_key,machine_receipt_signature=machine_receipt_signature,
        trusted_acceptance_controller_sha=trusted_acceptance_controller_sha,
        trusted_acceptance_workflow_sha=trusted_acceptance_workflow_sha,now=now)
