"""Review-only alternate R1-L receipt gate. Not a production consumer.

This checks a future policy-scoped acceptance record, without reopening or
relabelling a consumed diagnostic challenge. The caller MUST authenticate
the policy pin, verifier/owner/governance public keys and supporting records
through an approved trust path. None is installed or approved by this module.
"""
import hashlib,json,re
from datetime import datetime,timezone,timedelta
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature
DOMAIN=b"clasflo-r1-l-acceptance-proposal/v1\0"
HEX=re.compile(r"[0-9a-f]{64}\Z")
SHA=re.compile(r"[0-9a-f]{40}\Z")
class Reject(ValueError):pass
def req(ok,why):
    if not ok:raise Reject(why)
def canon(x):return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode('ascii')
def sha(b):return hashlib.sha256(b).hexdigest()
def pairs(items):
    out={}
    for k,v in items:
        req(k not in out,'duplicate field');out[k]=v
    return out
def parse(raw):
    req(type(raw) is bytes and 0<len(raw)<=65536,'bounded record')
    obj=json.loads(raw.decode('ascii'),object_pairs_hook=pairs)
    req(canon(obj)==raw,'canonical record')
    return obj
def exact(x,keys):req(type(x) is dict and set(x)==set(keys),'wrong record fields')
def digest(s,pattern=HEX):req(type(s) is str and pattern.fullmatch(s),'malformed binding')
def time(s):
    req(type(s) is str and re.fullmatch(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z',s),'invalid time')
    return datetime.strptime(s,'%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=timezone.utc)
BINDINGS={'candidate_sha','app_main_sha','controller_sha','baseline_sha','project_ref','manifest_sha256',
          'delta_sha256','capture_sha256','diagnostic_report_sha256','diagnostic_signature_sha256',
          'challenge_sha256','issuer_receipt_sha256','diagnostic_consumption_receipt_sha256'}
POLICY_FIELDS=BINDINGS|{'format','capture_at','capture_expires_at','expires_at','governance_authority_record_sha256',
    'external_obligations_review_sha256','capture_limited_reuse_decision_sha256','historical_no_replay_decision_sha256',
    'publication_authorization_sha256','owner_key_sha256','governance_key_sha256','verifier_key_sha256'}
RECEIPT_FIELDS=BINDINGS|{'format','policy_sha256','issued_at','owner_controlled_local','independent_execution_verified',
    'independent_human_approval','original_report_promotable','original_report_upload_authorized',
    'challenge_already_consumed','verified_catalogs_and_all_checks','fresh_production_authorization'}
def keyverify(public,signature,role,raw,expected):
    req(type(public) is bytes and len(public)==32 and sha(public)==expected,'untrusted role key')
    req(type(signature) is bytes and len(signature)==64,'bad signature')
    try:Ed25519PublicKey.from_public_bytes(public).verify(signature,DOMAIN+role+b'\0'+raw)
    except InvalidSignature:raise Reject('invalid role signature') from None
def verify_proposal(*,policy_raw,receipt_raw,independently_pinned_policy_sha256,
                    trusted_bindings,public_keys,signatures,now):
    """Validate separate signed policy receipt only; never establishes real
    approval, independently verifies report execution, or authorizes release.
    Supporting records and trusted pin/key registry require external approval."""
    digest(independently_pinned_policy_sha256)
    req(sha(policy_raw)==independently_pinned_policy_sha256,'unapproved policy pin')
    p=parse(policy_raw);r=parse(receipt_raw)
    exact(p,POLICY_FIELDS);exact(r,RECEIPT_FIELDS);exact(trusted_bindings,BINDINGS)
    req(p['format']=='clasflo-r1-l-acceptance-policy/PROPOSAL-v1' and r['format']=='clasflo-r1-l-acceptance-receipt/PROPOSAL-v1','wrong mode')
    for k in BINDINGS:
        if k=='project_ref':req(re.fullmatch('[a-z0-9]{20}',p[k]),'project')
        else:digest(p[k],SHA if k.endswith('_sha') else HEX)
        req(type(p[k]) is type(r[k]) and p[k]==r[k]==trusted_bindings[k],'binding mismatch')
    for k in POLICY_FIELDS-BINDINGS-{'format','capture_at','capture_expires_at','expires_at'}:digest(p[k])
    req(r['policy_sha256']==independently_pinned_policy_sha256,'receipt policy mismatch')
    captured=time(p['capture_at']);cap_end=time(p['capture_expires_at']);end=time(p['expires_at']);issued=time(r['issued_at'])
    req(captured<=issued<=now<=end<=cap_end<=captured+timedelta(days=7),'expired or invalid capture')
    for k,x in {'owner_controlled_local':True,'independent_execution_verified':False,'independent_human_approval':False,
        'original_report_promotable':False,'original_report_upload_authorized':False,'challenge_already_consumed':True,
        'verified_catalogs_and_all_checks':True,'fresh_production_authorization':False}.items():
        req(r[k] is x,'forbidden or missing claim')
    roles={'owner','governance','verifier'};exact(public_keys,roles);exact(signatures,roles)
    req(len(set(public_keys.values()))==3,'distinct approved role keys required')
    for role in roles:keyverify(public_keys[role],signatures[role],role.encode(),receipt_raw,p[role+'_key_sha256'])
    return {'format':'clasflo-r1-l-acceptance-proposal-check/v1',
        'receipt_sha256':sha(receipt_raw),'policy_sha256':independently_pinned_policy_sha256,
        'proposal_contract_valid':True,'promotable':False,'production_gate_satisfied':False,
        'production_execution_authorized':False,'independent_human_approval':False,
        'independent_execution_verified':False}
