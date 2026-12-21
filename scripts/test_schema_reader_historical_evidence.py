import copy
import json
import unittest
from pathlib import Path

from schema_reader_historical_evidence import (
    validate_historical_evidence,
    EXPECTED_DIGEST,
    EXPECTED_SIZE,
)


class HistoricalEvidenceTests(unittest.TestCase):

    def setUp(self):
        root = Path(__file__).resolve().parent.parent
        self.record = json.loads(
            (root / "docs/historical-migration-reconciliation-proposal.json")
            .read_text()
        )
        self.sql = b"x" * EXPECTED_SIZE

    def test_unverified_placeholder_sql_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "checksum mismatch"):
            validate_historical_evidence(self.record, self.sql)

    def test_wrong_checksum(self):
        with self.assertRaisesRegex(ValueError, "checksum mismatch"):
            validate_historical_evidence(self.record, self.sql)

    def test_wrong_size(self):
        with self.assertRaisesRegex(ValueError, "size mismatch"):
            validate_historical_evidence(self.record, b"")

    def test_rejects_metadata_drift(self):
        changes = {
            "migration_version": "20261008154603",
            "original_source_recovered": True,
            "original_source_sha256": EXPECTED_DIGEST,
            "production_execution_authorized": True,
            "baseline_refresh_authorized": True,
            "stored_migration_statement_count": 2,
            "stored_migration_sql_sha256": "0" * 64,
            "status": "approved",
        }
        for key, value in changes.items():
            with self.subTest(key=key):
                record = copy.deepcopy(self.record)
                record[key] = value
                with self.assertRaisesRegex(ValueError, key):
                    validate_historical_evidence(record, self.sql)

    def test_missing_required_field(self):
        record = copy.deepcopy(self.record)
        del record["original_source_sha256"]
        with self.assertRaisesRegex(ValueError, "original_source_sha256"):
            validate_historical_evidence(record, self.sql)


if __name__ == "__main__":
    unittest.main()
