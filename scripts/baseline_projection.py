"""Review-only projection contract for restoring an older authenticated archive.

Independent protected policy pin is mandatory. No raw archive retrieval or
production access. Controller-owned git reader verifies exact source prefix.
"""
import hashlib,json,re,subprocess
from datetime import datetime,timezone,timedelta
MODE="archive_deployed_prefix_v1"
FORMAT="clasflo-archive-deployed-prefix-projection/v1"
SHA=re.compile(r"[0-9a-f]{40}\Z")
HEX=re.compile(r"[0-9a-f]{64}\Z")
PATH=re.compile(r"supabase/migrations/(\d{14})_([A-Za-z0-9_]+)\.sql\Z")
FIELDS={
"format","prior_release_baseline_sha","prior_archive_source_sha","prior_capture_at_utc","prior_ledger_capture_at_utc",
"prior_baseline_asset_name","prior_baseline_asset_sha256","prior_baseline_asset_size","prior_schema_snapshot_sha256",
"prior_schema_fingerprint_sha256","prior_migration_ledger_sha256","prior_migration_ledger_bytes_sha256","prior_migration_ledger_count",
"prior_schema_object_inventory_sha256","prior_schema_object_inventory_entry_count",
"prior_default_privilege_inventory_sha256","prior_default_privilege_inventory_entry_count",
"prior_effective_privilege_inventory_sha256","prior_effective_privilege_inventory_entry_count",
"applied_prefix","projected_release_baseline_sha","projected_schema_fingerprint_sha256","projected_fingerprint_count",
"projected_migration_ledger_sha256","projected_migration_ledger_count","projected_ledger_bytes_sha256",
"projected_schema_object_inventory_sha256","projected_schema_object_inventory_entry_count",
"projected_default_privilege_inventory_sha256","projected_default_privilege_inventory_entry_count",
"projected_effective_privilege_inventory_sha256","projected_effective_privilege_inventory_entry_count",
"projected_owner_confirmation_sha256","projected_owner_confirmation_query_sha256","projected_owner_confirmation_assurance",
"projected_confirmed_at_utc","restored_prior_production_schema","projected_baseline_verified","applied_in_disposable_database_only"}
PRIOR_PINS={
"prior_release_baseline_sha":"TRUSTED_RELEASE_BASELINE_SHA",
"prior_capture_at_utc":"BASELINE_CAPTURED_AT",
"prior_ledger_capture_at_utc":"SNAPSHOT_LEDGER_CAPTURED_AT",
"prior_archive_source_sha":"TRUSTED_SCHEMA_SOURCE_BASELINE_SHA",
"prior_baseline_asset_name":"BASELINE_ASSET_NAME",
"prior_baseline_asset_sha256":"BASELINE_ASSET_SHA256",
"prior_baseline_asset_size":"BASELINE_ASSET_SIZE",
"prior_schema_snapshot_sha256":"SNAPSHOT_SCHEMA_SHA256",
"prior_schema_fingerprint_sha256":"RECONSTRUCTED_SCHEMA_SHA256",
"prior_migration_ledger_sha256":"SNAPSHOT_LEDGER_SHA256",
"prior_migration_ledger_bytes_sha256":"SNAPSHOT_LEDGER_FILE_SHA256",
"prior_migration_ledger_count":"SNAPSHOT_LEDGER_COUNT",
"prior_schema_object_inventory_sha256":"RECONSTRUCTED_INVENTORY_SHA256",
"prior_schema_object_inventory_entry_count":"RECONSTRUCTED_INVENTORY_COUNT",
"prior_default_privilege_inventory_sha256":"RECONSTRUCTED_DEFAULT_PRIVILEGES_SHA256",
"prior_default_privilege_inventory_entry_count":"DEFAULT_PRIVILEGE_COUNT",
"prior_effective_privilege_inventory_sha256":"RECONSTRUCTED_EFFECTIVE_PRIVILEGES_SHA256",
"prior_effective_privilege_inventory_entry_count":"RECONSTRUCTED_EFFECTIVE_PRIVILEGES_COUNT"}
PROJECTED_DETAILS={
"projected_schema_fingerprint_sha256":"schema_fingerprint_sha256",
"projected_migration_ledger_sha256":"migration_ledger_sha256",
"projected_migration_ledger_count":"migration_ledger_count",
"projected_schema_object_inventory_sha256":"schema_object_inventory_sha256",
"projected_schema_object_inventory_entry_count":"schema_object_inventory_entry_count",
"projected_default_privilege_inventory_sha256":"default_privilege_inventory_sha256",
"projected_effective_privilege_inventory_sha256":"effective_privilege_inventory_sha256",
"projected_effective_privilege_inventory_entry_count":"effective_privilege_inventory_entry_count"}
def need(ok,msg):
    if not ok:raise ValueError(msg)
def exact(a,b,msg):need(type(a)is type(b) and a==b,msg)
def canonical(x):return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")
def sha(raw):return hashlib.sha256(raw).hexdigest()
def stamp(s):
    need(type(s)is str and re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?Z",s),"invalid projection timestamp")
    return datetime.fromisoformat(s.replace("Z","+00:00"))
def verify_projection(*,pins,details,trusted_projection_policy_sha256,baseline_sha,
        expected_fingerprint_sha256,expected_ledger_sha256,git,now):
    need(pins.get("BASELINE_PROJECTION_MODE")==MODE,"projection mode not pinned")
    need(type(trusted_projection_policy_sha256)is str and HEX.fullmatch(trusted_projection_policy_sha256),"independent projection policy missing")
    p=pins.get("BASELINE_PROJECTION_PINS")
    need(type(p)is dict and set(p)==FIELDS,"projection pins incomplete")
    need(sha(canonical(p))==trusted_projection_policy_sha256,"projection policy pin mismatch")
    need(canonical(details.get("baseline_projection"))==canonical(p),"projection evidence differs from pinned policy")
    exact(p["format"],FORMAT,"projection format mismatch")
    for k in FIELDS:
        if k.endswith("_sha256"):need(type(p[k])is str and HEX.fullmatch(p[k]),"invalid projection digest")
        elif k.endswith("_sha"):need(type(p[k])is str and SHA.fullmatch(p[k]),"invalid projection commit")
        elif k.endswith("_count") or k.endswith("_size"):need(type(p[k])is int and p[k]>0,"invalid projection count")
    for field,pin in PRIOR_PINS.items():
        need(pin in pins,"missing prior archive pin")
        exact(p[field],pins[pin],"prior archive pin mismatch")
    exact(p["prior_migration_ledger_sha256"],pins["RECONSTRUCTED_LEDGER_SHA256"],"prior reconstructed ledger mismatch")
    exact(p["projected_release_baseline_sha"],pins["PROJECTED_RELEASE_BASELINE_SHA"],"projected source pin mismatch")
    exact(p["projected_release_baseline_sha"],baseline_sha,"projected baseline mismatch")
    exact(p["projected_schema_fingerprint_sha256"],expected_fingerprint_sha256,"protected projected fingerprint mismatch")
    exact(p["projected_migration_ledger_sha256"],expected_ledger_sha256,"protected projected ledger mismatch")
    exact(p["projected_ledger_bytes_sha256"],expected_ledger_sha256,"derived ledger canonical bytes mismatch")
    for field,detail in PROJECTED_DETAILS.items():exact(p[field],details[detail],"projected observed metric mismatch")
    exact(p["projected_owner_confirmation_assurance"],"owner_reported_read_only_compare","false confirmation assurance")
    for key in ("restored_prior_production_schema","projected_baseline_verified","applied_in_disposable_database_only"):
        need(p[key] is True,"projection not verified")
    need(details.get("restored_production_schema") is False,"projection falsely labeled direct restore")
    exact(p["prior_capture_at_utc"],details["baseline_captured_at_utc"],"original archive time mismatch")
    captured,ledger_captured,confirmed,completed=map(stamp,(p["prior_capture_at_utc"],p["prior_ledger_capture_at_utc"],p["projected_confirmed_at_utc"],details["completed_at_utc"]))
    need(max(captured,ledger_captured)<=confirmed<=completed<=now and now-min(captured,ledger_captured)<=timedelta(days=7) and now-confirmed<=timedelta(days=7),"projection baseline expired or chronology invalid")
    prefix=p["applied_prefix"]
    need(type(prefix)is list and 0<len(prefix)<=32,"missing/excessive prefix")
    need(p["prior_migration_ledger_count"]+len(prefix)==p["projected_migration_ledger_count"],"projected ledger cardinality")
    paths=[]
    for row in prefix:
        need(type(row)is dict and set(row)=={"path","sha256","version","name"},"malformed prefix")
        path=row["path"];m=PATH.fullmatch(path) if isinstance(path,str) else None
        need(m and row["version"]==m.group(1) and row["name"]==m.group(2) and type(row["sha256"])is str and HEX.fullmatch(row["sha256"]),"prefix identity mismatch")
        paths.append(path)
    need(paths==sorted(set(paths)) and len({r["version"] for r in prefix})==len(prefix),"prefix reordered/duplicate")
    before=p["prior_release_baseline_sha"];archive=p["prior_archive_source_sha"]
    try:
        git("cat-file","-e",f"{archive}^{{commit}}")
        git("merge-base","--is-ancestor",before,archive)
        git("diff","--exit-code",before,archive,"--","supabase/migrations/")
        git("merge-base","--is-ancestor",archive,baseline_sha)
        diff=git("diff","--name-status","--no-renames",archive,baseline_sha,"--","supabase/migrations/").decode("utf-8")
        need(diff.splitlines()==["A\t"+path for path in paths],"applied prefix git coverage mismatch")
        for row in prefix:
            need(sha(git("show",f"{baseline_sha}:{row['path']}"))==row["sha256"],"prefix source bytes mismatch")
    except subprocess.CalledProcessError as exc:
        raise ValueError("projection git ancestry mismatch") from exc
    return {"fingerprint_sha256":p["prior_schema_fingerprint_sha256"],"ledger_sha256":p["prior_migration_ledger_sha256"],
            "ledger_bytes_sha256":p["prior_migration_ledger_bytes_sha256"],"archive_sha256":p["prior_schema_snapshot_sha256"],
            "transport_bundle_sha256":p["prior_baseline_asset_sha256"]}
