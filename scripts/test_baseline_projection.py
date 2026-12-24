import copy,hashlib,unittest
from unittest.mock import patch
import production_evidence as v
from baseline_projection import PRIOR_PINS,PROJECTED_DETAILS,FORMAT,MODE,canonical,verify_projection
import test_production_evidence as f

class ProjectionTests(unittest.TestCase):
    def projection_fixture(self):
        pins=dict(f.PRODUCER_CONSTANTS)
        pins.update(TRUSTED_RELEASE_BASELINE_SHA="1"*40,
                    RECONSTRUCTED_SCHEMA_SHA256="4"*64,
                    SNAPSHOT_LEDGER_SHA256="6"*64,RECONSTRUCTED_LEDGER_SHA256="6"*64,
                    SNAPSHOT_LEDGER_COUNT=7,RECONSTRUCTED_INVENTORY_COUNT=100,
                    RECONSTRUCTED_EFFECTIVE_PRIVILEGES_COUNT=200,
                    RECONSTRUCTED_INVENTORY_SHA256="7"*64,
                    RECONSTRUCTED_DEFAULT_PRIVILEGES_SHA256="2"*64,
                    DEFAULT_PRIVILEGE_COUNT=3,RECONSTRUCTED_EFFECTIVE_PRIVILEGES_SHA256="8"*64,
                    BASELINE_CAPTURED_AT="2026-12-13T09:59:34Z",SNAPSHOT_LEDGER_CAPTURED_AT="2026-12-13T09:59:00Z")
        prior={field:pins[pin] for field,pin in PRIOR_PINS.items()}
        files={}
        prefix=[]
        for i in (1,2):
            version=f"2026010{i}000000";name=f"fixture_{i}";path=f"supabase/migrations/{version}_{name}.sql"
            files[path]=f"select {i};".encode()
            prefix.append(dict(path=path,version=version,name=name,sha256=hashlib.sha256(files[path]).hexdigest()))
        projection=dict(prior,format=FORMAT,
            projected_release_baseline_sha=f.BASELINE,projected_schema_fingerprint_sha256=f.FINGERPRINT,
            projected_migration_ledger_sha256=f.LEDGER,projected_ledger_bytes_sha256=f.LEDGER,
            projected_migration_ledger_count=9,projected_fingerprint_count=2,
            projected_schema_object_inventory_sha256="1"*64,projected_schema_object_inventory_entry_count=104,
            projected_default_privilege_inventory_sha256="2"*64,projected_default_privilege_inventory_entry_count=3,
            projected_effective_privilege_inventory_sha256="3"*64,projected_effective_privilege_inventory_entry_count=210,
            projected_owner_confirmation_sha256="b"*64,projected_owner_confirmation_query_sha256="c"*64,
            projected_owner_confirmation_assurance="owner_reported_read_only_compare",
            projected_confirmed_at_utc="2026-12-13T10:00:00Z",
            restored_prior_production_schema=True,projected_baseline_verified=True,
            applied_in_disposable_database_only=True,applied_prefix=prefix)
        pins.update(BASELINE_PROJECTION_MODE=MODE,PROJECTED_RELEASE_BASELINE_SHA=f.BASELINE,BASELINE_PROJECTION_PINS=projection)
        details=f.detail_manifest();details.update({detail:projection[key] for key,detail in PROJECTED_DETAILS.items()})
        details.update(restored_production_schema=False,baseline_projection=copy.deepcopy(projection))
        manifest=f.rehearsal_manifest();manifest["restored_production_schema"]=False
        manifest["raw_byte_verifier"].update(schema_fingerprint_sha256=projection["prior_schema_fingerprint_sha256"],migration_ledger_sha256=projection["prior_migration_ledger_sha256"])
        return pins,projection,details,manifest,files

    def validate_projected(self,*,mutation=None,pin_override=None,format_override=None,now=None):
        pins,p,details,manifest,files=self.projection_fixture()
        if mutation:mutation(p,details,manifest,files)
        policy=hashlib.sha256(canonical(p)).hexdigest()
        details["baseline_projection"]=copy.deepcopy(p)
        payload=f.artifact_zip(manifest=manifest,details=details)
        evidence=f.valid_evidence();evidence["format"]=format_override or v.PROJECTED_FORMAT
        evidence["baseline_projection_policy_sha256"]=policy
        evidence["rehearsal_provenance"]["artifact_digest"]="sha256:"+hashlib.sha256(payload).hexdigest()
        def git(root,*args):
            if args[:3]==("diff","--name-status","--no-renames"):
                return ("\n".join("A\t"+path for path in sorted(files))+"\n").encode()
            if args[0]=="show" and args[-1].split(":",1)[-1] in files:
                return files[args[-1].split(":",1)[-1]]
            return f.ProductionEvidenceTests.fake_git(root,*args)
        with patch.dict(f.PRODUCER_CONSTANTS,pins,clear=True),patch("production_evidence._github_get_json",side_effect=lambda url,token:f.github_json(url,token,payload)),patch("production_evidence._github_get_bytes",return_value=payload),patch("production_evidence._git",side_effect=git):
            return v.validate_production_evidence(evidence,baseline_sha=f.BASELINE,candidate_sha=f.CANDIDATE,expected_project_ref=f.PROJECT,expected_fingerprint_sha256=f.FINGERPRINT,expected_ledger_sha256=f.LEDGER,changes=f.CHANGES,now=f.NOW if now is None else now,repo_root="synthetic",github_token="synthetic",repo_full_name="org/repo",expected_repository_id=f.REPO_ID,expected_actor_id=f.ACTOR_ID,trusted_controller_sha=f.CONTROLLER_SHA,trusted_projection_policy_sha256=policy if pin_override is None else pin_override)

    def test_projection_valid_exact(self):
        self.assertEqual(self.validate_projected()["format"],v.PROJECTED_FORMAT)

    def test_projection_requires_independent_pin(self):
        for pin in ("","0"*64):
            with self.subTest(pin=pin),self.assertRaises(ValueError):self.validate_projected(pin_override=pin)

    def test_projection_rejects_direct_format(self):
        with self.assertRaises(ValueError):self.validate_projected(format_override=v.FORMAT)

    def test_projection_prefix_failures(self):
        def reorder(p,d,m,files):p["applied_prefix"].reverse()
        def partial(p,d,m,files):
            p["applied_prefix"].pop();p["projected_migration_ledger_count"]-=1;d["migration_ledger_count"]-=1
        def tamper(p,d,m,files):files[next(iter(files))]=b"wrong"
        for fn in (reorder,partial,tamper):
            with self.subTest(fn=fn.__name__),self.assertRaises(ValueError):self.validate_projected(mutation=fn)

    def test_projection_original_raw_binding(self):
        def raw(p,d,m,files):m["raw_byte_verifier"]["schema_fingerprint_sha256"]=f.FINGERPRINT
        with self.assertRaises(ValueError):self.validate_projected(mutation=raw)

    def test_projection_owner_report_not_independent(self):
        def owner(p,d,m,files):p["projected_owner_confirmation_assurance"]="independent"
        with self.assertRaises(ValueError):self.validate_projected(mutation=owner)

    def test_projection_earliest_ledger_capture_expiry(self):
        from datetime import datetime,timezone
        # Schema capture still <7 days, earlier ledger capture already expired.
        now=datetime(2026,12,20,9,59,15,tzinfo=timezone.utc)
        with self.assertRaisesRegex(ValueError,"projection baseline expired"):
            self.validate_projected(now=now)

    def test_projection_extra_field_and_wrong_observed_count(self):
        def extra(p,d,m,files):p["unexpected"]="not allowed"
        def count(p,d,m,files):d["schema_object_inventory_entry_count"]+=1
        for fn in (extra,count):
            with self.subTest(fn=fn.__name__),self.assertRaises(ValueError):
                self.validate_projected(mutation=fn)

    def test_protected_projection_config_optional_exact(self):
        from release_controller import configured_production_baseline
        env={"CANDIDATE_ENVIRONMENT":"production","TRUSTED_PRODUCTION_PROJECT_REF":"fixture",
             "TRUSTED_PRODUCTION_SCHEMA_FINGERPRINT_SHA256":"a"*64,
             "TRUSTED_PRODUCTION_MIGRATION_LEDGER_SHA256":"b"*64}
        self.assertNotIn("projection_policy_sha256", configured_production_baseline(env))
        env["TRUSTED_PRODUCTION_PROJECTION_POLICY_SHA256"]="c"*64
        self.assertEqual(configured_production_baseline(env)["projection_policy_sha256"],"c"*64)
        env["TRUSTED_PRODUCTION_PROJECTION_POLICY_SHA256"]="invalid"
        with self.assertRaises(ValueError):configured_production_baseline(env)

    def test_projection_stale_old_capture(self):
        def stale(p,d,m,files):
            p["prior_capture_at_utc"]="2026-11-01T00:00:00Z";d["baseline_captured_at_utc"]=p["prior_capture_at_utc"];m["baseline_captured_at_utc"]=p["prior_capture_at_utc"]
        with self.assertRaises(ValueError):self.validate_projected(mutation=stale)
