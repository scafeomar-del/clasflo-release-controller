"""Review-only GitHub provenance validation.
An authenticated API client must obtain these inputs directly, not from the Mac.
No network client, token, dispatch, upload, workflow or production acceptance here.
Artifact ID/digest lives in the authenticated API receipt because assigned AFTER
upload; it must never be supplied by or required inside the challenge JSON.
"""
import hashlib
import io
import re
import stat
import zipfile
from datetime import datetime,timezone
from . import local_evidence as e

MAX_ZIP=128*1024
WORKFLOW=".github/workflows/r1-l-challenge.yml"
NAME="r1-l-challenge"

def stamp(value):
    # GitHub timestamps must be exact UTC seconds.
    return e.timestamp(value)

def verify_issuer_artifact(*,run,listing,artifact_bytes,workflow_bytes,run_id,
                           expected_repo,expected_repo_id,expected_actor_id,
                           expected_workflow_id,expected_head,expected_workflow_hash,now):
    # The caller's authenticated API and Git source access are a separate trust
    # boundary; this function never claims to authenticate their origin.
    e.require(type(run_id) is int and run_id>0,"issuer_run_id")
    e.digest(expected_head,e.SHA); e.digest(expected_workflow_hash)
    e.require(hashlib.sha256(workflow_bytes).hexdigest()==expected_workflow_hash,"workflow_pin")
    expected={"id":run_id,"run_attempt":1,"path":WORKFLOW,"event":"workflow_dispatch",
              "status":"completed","conclusion":"success","head_branch":"main",
              "head_sha":expected_head,"workflow_id":expected_workflow_id}
    for k,v in expected.items(): e.exact(run.get(k),v)
    for field in ("repository","head_repository"):
        e.exact(run.get(field,{}).get("id"),expected_repo_id)
        e.exact(run.get(field,{}).get("full_name"),expected_repo)
    for field in ("actor","triggering_actor"):
        e.exact(run.get(field,{}).get("id"),expected_actor_id)
    start,end=stamp(run["run_started_at"]),stamp(run["updated_at"])
    e.require(start<=end<=now,"issuer_chronology")
    # Exact expected artifact list: no raw private materials or extra artifact.
    e.require(type(listing) is dict and type(listing.get("total_count")) is int and
              listing["total_count"]==1 and type(listing.get("artifacts")) is list and
              len(listing["artifacts"])==1,"issuer_artifact_count")
    art=listing["artifacts"][0]
    e.require(type(art.get("id")) is int and art["id"]>0 and art.get("expired") is False,"artifact_identity")
    e.exact(art.get("name"),f"{NAME}-{run_id}-1")
    e.require(type(art.get("size_in_bytes")) is int and type(artifact_bytes) is bytes and
              0<len(artifact_bytes)<=MAX_ZIP and len(artifact_bytes)==art["size_in_bytes"],"artifact_bound")
    e.exact(art.get("digest"),"sha256:"+e.sha(artifact_bytes))
    wr=art.get("workflow_run")
    e.require(type(wr) is dict,"artifact_run_binding")
    for k,v in {"id":run_id,"head_sha":expected_head,"head_branch":"main",
                "repository_id":expected_repo_id,"head_repository_id":expected_repo_id}.items(): e.exact(wr.get(k),v)
    created=stamp(art["created_at"])
    e.require(start<=created<=end,"artifact_chronology")
    try:
        with zipfile.ZipFile(io.BytesIO(artifact_bytes)) as z:
            entries=z.infolist()
            e.require(len(entries)==1 and entries[0].filename=="challenge.json","artifact_contents")
            f=entries[0]
            e.require(not f.is_dir() and not (f.flag_bits&1) and
                      stat.S_IFMT(f.external_attr>>16) in (0,stat.S_IFREG) and
                      0<f.file_size<=e.MAX_BYTES,"artifact_member")
            with z.open(f) as stream: raw=stream.read(e.MAX_BYTES+1)
            e.require(len(raw)==f.file_size,"artifact_member_size")
    except (OSError,ValueError,RuntimeError,zipfile.BadZipFile,NotImplementedError) as exc:
        if isinstance(exc,e.Stop):raise
        raise e.Stop("invalid_artifact_zip") from None
    c=e.parse(raw)
    # Only the exact issuer envelope fields. The full evidence validator checks
    # policy pins and signature; don't accept artifact ID inside this document.
    e.fields(c,("format","nonce","issued_at","expires_at","capture_at","capture_expires_at",
              "issuer_run_id","issuer_attempt","bindings","owner_key_sha256","baseline","post","purpose"))
    e.exact(c["format"],"clasflo-r1-l-challenge/diagnostic-v1");e.exact(c["purpose"],"review_only")
    e.exact(c["issuer_run_id"],run_id);e.integer(c["issuer_attempt"],1);e.digest(c["nonce"])
    issued=stamp(c["issued_at"]);expires=stamp(c["expires_at"])
    e.require(start<=issued<=created<=end<=now<=expires,"challenge_issuer_chronology")
    return raw, {"challenge_sha256":e.sha(raw),"artifact_id":art["id"],
                 "artifact_digest":art["digest"],"run_id":run_id,"run_attempt":1,
                 "workflow_sha":expected_head,"authenticated_api_origin_checked_by_this_function":False,
                 "production_gate_satisfied":False}
