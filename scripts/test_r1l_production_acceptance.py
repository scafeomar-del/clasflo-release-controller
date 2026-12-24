"""Focused tests for the disabled R1-L dispatch; no network or release."""
import os
import unittest
from unittest.mock import patch
from r1l_production_acceptance import (
    R1L_FORBIDDEN_FORMATS, R1L_DISABLED_MESSAGE, R1L_PRODUCTION_FORMAT,
    reject_disabled_r1l_evidence,
)
from production_evidence import validate_production_evidence

class DisabledR1LTests(unittest.TestCase):
    def _validate(self, evidence, **overrides):
        params = dict(baseline_sha="a"*40, candidate_sha="b"*40,
                      expected_project_ref="p"*20,
                      expected_fingerprint_sha256="c"*64,
                      expected_ledger_sha256="d"*64,
                      changes=[])
        params.update(overrides)
        return validate_production_evidence(evidence, **params)

    def test_all_reserved_modes_rejected_before_io(self):
        with patch("production_evidence.fetch_authenticated_rehearsal_artifact") as fetch:
            for kind in R1L_FORBIDDEN_FORMATS:
                with self.subTest(kind=kind),self.assertRaisesRegex(ValueError, R1L_DISABLED_MESSAGE):
                    self._validate({"format": kind})
            fetch.assert_not_called()

    def test_review_receipt_and_enrollment_rejected(self):
        for kind in ("clasflo-r1-l-retained-verification-record/v1",
                     "clasflo-r1-l-retained-consumption-commitment/PROPOSAL-v1",
                     "clasflo-r1-l-verifier-enrollment/PROPOSAL-v1"):
            with self.subTest(kind=kind),self.assertRaisesRegex(ValueError,R1L_DISABLED_MESSAGE):
                self._validate({"format":kind})

    def test_no_environment_or_payload_activation(self):
        with patch.dict(os.environ, {"R1L_ACCEPTANCE_ENABLED":"true","CLASFLO_R1L_POLICY_APPROVED":"true"}), \
             patch("production_evidence.fetch_authenticated_rehearsal_artifact") as fetch:
            with self.assertRaisesRegex(ValueError,R1L_DISABLED_MESSAGE):
                self._validate({"format":R1L_PRODUCTION_FORMAT,"promotable":True,
                                "policy_approved":True,"external_authority_established":True},
                               authenticated_bundle={"provenance":{"source":"claimed"}})
            fetch.assert_not_called()

    def test_old_hosted_format_not_intercepted(self):
        self.assertIsNone(reject_disabled_r1l_evidence(
            {"format":"clasflo-production-schema-evidence/v1"}))
        with self.assertRaisesRegex(ValueError,"incomplete or has unexpected fields"):
            self._validate({"format":"clasflo-production-schema-evidence/v1"})

    def test_other_malformed_formats_still_fail_existing_validator(self):
        for kind in (None, [], {"format":"unknown"}, "unknown"):
            with self.subTest(kind=kind),self.assertRaisesRegex(ValueError,"incomplete or has unexpected fields"):
                self._validate({"format":kind})

if __name__=="__main__":unittest.main()
