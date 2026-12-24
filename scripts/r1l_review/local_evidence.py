"""R1-L review prototype. No production or network entry point.
Never supplies production_evidence.py with a replacement/accepted artifact.
Caller must authenticate issuer externally; digest pin is not issuer authentication.
"""
import hashlib
import json
import math
import re
from datetime import datetime, timezone, timedelta

DOMAIN = b"clasflo-r1-l-diagnostic/v1\x00"
HEX = re.compile(r"[0-9a-f]{64}\Z")
SHA = re.compile(r"[0-9a-f]{40}\Z")
STAMP = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z\Z")
MAX_BYTES = 65536
BINDINGS = ("controller_sha", "app_main_sha", "candidate_sha", "baseline_sha",
            "manifest_sha256", "delta_sha256", "archive_sha256", "restore_set_sha256",
            "runner_sha256", "verifier_sha256", "regressions_sha256", "workload_manifest_sha256", "image_sha256",
            "policy_sha256", "historical_no_replay_sha256", "owner_authority_sha256",
            "capture_review_sha256")
STAGES = ("student_progress", "profile_primary_email_mutations",
          "confirmed_alias_mutations", "verified_retake_acceptance")
CHECKS = ("raw_bytes_verified", "six_restore_inputs_verified", "baseline_exact",
          "all_five_migrations_exact_order", "historical_no_replay",
          "full_inventory_delta_exact", "default_acl_exact", "effective_privileges_exact",
          "no_unexpected_privilege_expansion", "rls_and_role_permissions",
          "network_disabled", "no_production_credentials", "no_student_rows",
          "no_production_access", "no_archive_transfer", "synthetic_only",
          "native_retake", "assignment_lock_database_regression",
          "student_first_hide_wait", "teacher_first_student_rejected_42501",
          "unhide_progress_and_preservation", "primary_mutation_first",
          "primary_acceptance_first", "district_mutation_first", "district_acceptance_first",
          "alias_mutation_first", "alias_acceptance_first", "sec05_verified_identity_conflict",
          "sec05_teacher_match", "sec05_unrelated_identity_operations",
          "sec05_preservation", "primary_email_trigger_races", "fixture_rollback",
          "post_fixture_catalog_unchanged", "owned_cleanup_verified")
PIN_FIELDS = ("ledger_sha256", "fingerprint_sha256", "inventory_sha256", "default_acl_sha256",
              "privileges_sha256", "ledger_count", "fingerprint_count", "inventory_count",
              "default_acl_count", "privileges_count")

class Stop(ValueError): pass

def require(ok, stage):
    if not ok: raise Stop(stage)

def sha(raw): return hashlib.sha256(raw).hexdigest()
def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("ascii")

def pairs(items):
    d = {}
    for k,v in items:
        require(k not in d, "duplicate_field")
        d[k] = v
    return d

def parse(raw):
    require(isinstance(raw, bytes) and 0 < len(raw) <= MAX_BYTES, "bounded_document")
    try:
        d = json.loads(raw.decode("ascii"), object_pairs_hook=pairs,
                       parse_constant=lambda _: (_ for _ in ()).throw(Stop("nonfinite")))
        require(canonical(d) == raw, "noncanonical_document")
        return d
    except (UnicodeError, ValueError, TypeError, OverflowError, RecursionError) as e:
        if isinstance(e, Stop): raise
        raise Stop("invalid_document") from None

def fields(d, keys):
    require(type(d) is dict and set(d) == set(keys), "unexpected_fields")

def digest(s, regex=HEX):
    require(type(s) is str and regex.fullmatch(s) is not None, "invalid_digest")

def integer(value, expected):
    require(type(value) is int and value == expected, "integer_mismatch")

def timestamp(s):
    require(type(s) is str and STAMP.fullmatch(s) is not None, "timestamp")
    try: return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError: raise Stop("timestamp") from None

def exact(value, expected):
    require(canonical(value) == canonical(expected), "pinned_value_mismatch")

def catalog(d):
    fields(d, PIN_FIELDS)
    for k in PIN_FIELDS:
        if k.endswith("sha256"): digest(d[k])
        else: require(type(d[k]) is int and d[k] > 0, "catalog_count")

def finite(value, *, positive=False):
    require(type(value) in (int,float) and 0 <= value <= 1e9 and math.isfinite(value)
            and (not positive or value > 0), "measurement")

def cohort_metrics(m, size):
    fields(m, ("students","transactions","transaction_failures","latency_p50_ms",
               "latency_p95_ms","throughput_operations_per_second"))
    integer(m["students"], size)
    integer(m["transactions"], (size+9)//10)
    integer(m["transaction_failures"], 0)
    for k in ("latency_p50_ms","latency_p95_ms","throughput_operations_per_second"):
        finite(m[k],positive=(k=="throughput_operations_per_second"))
    require(m["latency_p95_ms"] >= m["latency_p50_ms"], "percentile_order")

def metrics(m):
    fields(m, ("cohorts","visibility_independent","visibility_contention","identity_contention",
               "unexpected_deadlocks","unexpected_transaction_failures",
               "expected_sqlstate_40001_conflicts","worker_limit","chunk_limit",
               "matched_workload_manifest_sha256","preservation_fingerprint_sha256"))
    digest(m["matched_workload_manifest_sha256"]); digest(m["preservation_fingerprint_sha256"])
    fields(m["cohorts"], ("25","50","100"))
    for size in (25,50,100):
        stages=m["cohorts"][str(size)]
        fields(stages,STAGES)
        for stage in STAGES: cohort_metrics(stages[stage], size)
    vi=m["visibility_independent"]
    fields(vi,("assignments","operations","transactions","transaction_failures",
               "latency_p50_ms","latency_p95_ms","throughput_operations_per_second",
               "independent_assignment_transactions"))
    for k,v in (("assignments",3),("operations",6),("transactions",3),("transaction_failures",0)):
        integer(vi[k],v)
    require(vi["independent_assignment_transactions"] is True, "independent_visibility")
    for k in ("latency_p50_ms","latency_p95_ms","throughput_operations_per_second"):
        finite(vi[k],positive=k=="throughput_operations_per_second")
    require(vi["latency_p95_ms"] >= vi["latency_p50_ms"], "percentile_order")
    vc=m["visibility_contention"]
    fields(vc,("transactions","transaction_failures","observed_lock_wait_ms","wall_wait_ms"))
    integer(vc["transactions"],2); integer(vc["transaction_failures"],0)
    finite(vc["observed_lock_wait_ms"],positive=True); finite(vc["wall_wait_ms"],positive=True)
    ic=m["identity_contention"]
    fields(ic,("expected_sqlstate_40001_conflicts","unexpected_transaction_failures",
               "conflict_response_ms","unrelated_identity_operation_ms"))
    integer(ic["expected_sqlstate_40001_conflicts"],1)
    integer(ic["unexpected_transaction_failures"],0)
    finite(ic["conflict_response_ms"]); finite(ic["unrelated_identity_operation_ms"])
    for k,v in (("unexpected_deadlocks",0),("unexpected_transaction_failures",0),
                ("expected_sqlstate_40001_conflicts",1),("worker_limit",4),("chunk_limit",10)):
        integer(m[k],v)

def validate_diagnostic(challenge_raw, report_raw, signature, *, pinned_challenge_sha256, trusted_key,
           trusted_bindings, expected_baseline, expected_post, expected_delta_counts, now):
    """Explicit trust inputs are NOT inferred from the report.
    Offline review only; even a passing signature yields non-promotable output.
    No replay database access; caller separately checks previously consumed state.
    """
    digest(pinned_challenge_sha256)
    require(sha(challenge_raw)==pinned_challenge_sha256,"challenge_pin")
    c=parse(challenge_raw); r=parse(report_raw)
    fields(c,("format","nonce","issued_at","expires_at","capture_at","capture_expires_at",
              "issuer_run_id","issuer_attempt","bindings","owner_key_sha256",
              "baseline","post","purpose"))
    exact(c["format"],"clasflo-r1-l-challenge/diagnostic-v1")
    exact(c["purpose"],"review_only")
    digest(c["nonce"]); digest(c["owner_key_sha256"])
    require(type(trusted_key) is bytes and len(trusted_key)==32 and sha(trusted_key)==c["owner_key_sha256"],"owner_key")
    for k in ("issuer_run_id",):
        require(type(c[k]) is int and 0 < c[k] < 2**63,"issuer_identity")
    integer(c["issuer_attempt"],1)
    fields(c["bindings"],BINDINGS)
    for k in BINDINGS: digest(c["bindings"][k],SHA if k.endswith("_sha") else HEX)
    exact(c["bindings"],trusted_bindings)
    catalog(c["baseline"]); catalog(c["post"])
    exact(c["baseline"],expected_baseline); exact(c["post"],expected_post)
    # Candidate-specific production counts are independently pinned in the
    # private trusted catalog, not embedded in public source.
    catalog(expected_baseline);catalog(expected_post)
    for k in ("ledger_sha256","default_acl_sha256","ledger_count","default_acl_count"):
        exact(c["post"][k],c["baseline"][k])
    issued,expires,captured,capexpires=(timestamp(c[k]) for k in
            ("issued_at","expires_at","capture_at","capture_expires_at"))
    require(captured <= issued < expires <= capexpires <= captured+timedelta(days=7)
            and expires-issued <= timedelta(hours=24) and issued <= now <= expires,
            "challenge_or_capture_stale")
    fields(r,("format","challenge_sha256","nonce","bindings","baseline","post",
              "observed_delta_sha256","added_count","modified_count","removed_count",
              "started_at","completed_at","cleanup_at","checks","metrics",
              "transport","execution_assurance","review_mode","platform","promotable",
              "independent_execution_verified","independent_human_approval","upload_authorized"))
    exact(r["format"],"clasflo-r1-l-local-result/diagnostic-v1")
    exact(r["challenge_sha256"],pinned_challenge_sha256)
    exact(r["nonce"],c["nonce"]); exact(r["bindings"],c["bindings"])
    catalog(r["baseline"]); catalog(r["post"])
    exact(r["baseline"],c["baseline"]); exact(r["post"],c["post"])
    exact(r["observed_delta_sha256"],c["bindings"]["delta_sha256"])
    fields(expected_delta_counts,("added_count","modified_count","removed_count"))
    for k,v in expected_delta_counts.items():
        require(type(v) is int and v>=0,"trusted_delta_count")
        integer(r[k],v)
    integer(r["removed_count"],0)
    require(r["post"]["inventory_count"]==r["baseline"]["inventory_count"]+
        expected_delta_counts["added_count"]-expected_delta_counts["removed_count"],"inventory_cardinality")
    start,end,cleanup=(timestamp(r[k]) for k in ("started_at","completed_at","cleanup_at"))
    require(issued <= start <= end <= cleanup <= now <= expires,"report_chronology")
    fields(r["checks"],CHECKS)
    require(all(r["checks"][k] is True for k in CHECKS),"required_check")
    metrics(r["metrics"])
    exact(r["metrics"]["matched_workload_manifest_sha256"],c["bindings"]["workload_manifest_sha256"])
    exact(r["transport"],"local-private-restore/no-archive-transfer/v1")
    exact(r["execution_assurance"],"owner_controlled_local")
    exact(r["review_mode"],"owner_authorized_ai_assisted_technical_review")
    exact(r["platform"],"linux/amd64")
    for k in ("promotable","independent_execution_verified","independent_human_approval","upload_authorized"):
        require(r[k] is False,"prohibited_claim")
    from . import sshsig_evidence as ssh
    try:
        ssh.verify(signature,DOMAIN+report_raw,trusted_key,ssh.RESULT_NAMESPACE)
    except ssh.BadSignature:
        raise Stop("signature_invalid") from None
    return {"status":"PASS_DIAGNOSTIC_SIGNATURE_AND_CONTRACT_ONLY","promotable":False,
            "independent_execution_verified":False,"independent_human_approval":False,
            "issuer_authentication_performed_by_prototype":False,"upload_authorized":False,
            "production_gate_satisfied":False}
