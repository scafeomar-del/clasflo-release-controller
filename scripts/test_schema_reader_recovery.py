import copy
import unittest
from unittest.mock import patch

from schema_reader_recovery import (
    EXPECTED_REPOSITORY,
    EXPECTED_REPOSITORY_ID,
    EXPECTED_PR,
    EXPECTED_SOURCE,
    EXPECTED_PATH,
    EXPECTED_SHA256,
    validate_recovery_source,
)


class RecoverySourceTests(unittest.TestCase):

    def setUp(self):
        repository = {
            "full_name": EXPECTED_REPOSITORY,
            "id": EXPECTED_REPOSITORY_ID,
        }

        self.pr = {
            "number": EXPECTED_PR,
            "head": {
                "repo": dict(repository),
                "sha": EXPECTED_SOURCE,
            },
            "base": {
                "repo": dict(repository),
                "ref": "main",
            },
        }

    @patch("schema_reader_recovery.git_blob_sha256")
    def test_exact_source(self, digest):
        digest.return_value = EXPECTED_SHA256
        result = validate_recovery_source(self.pr, "/synthetic")
        self.assertEqual(result["migration_sha256"], EXPECTED_SHA256)
        digest.assert_called_once_with(
            EXPECTED_SOURCE, EXPECTED_PATH, "/synthetic"
        )

    @patch("schema_reader_recovery.git_blob_sha256")
    def test_rejects_altered_sql(self, digest):
        digest.return_value = "0" * 64
        with self.assertRaisesRegex(ValueError, "checksum mismatch"):
            validate_recovery_source(self.pr, "/synthetic")

    @patch("schema_reader_recovery.git_blob_sha256")
    def test_rejects_identity_drift(self, digest):
        changes = [
            ("number", None, None, 691),
            ("head", "sha", None, "0" * 40),
            ("base", "ref", None, "other"),
            ("head", "repo", "id", 1),
            ("base", "repo", "id", 1),
            ("head", "repo", "full_name", "other/fork"),
            ("base", "repo", "full_name", "other/fork"),
        ]

        for first, second, third, value in changes:
            candidate = copy.deepcopy(self.pr)

            if third:
                candidate[first][second][third] = value
            elif second:
                candidate[first][second] = value
            else:
                candidate[first] = value

            with self.subTest(change=(first, second, third)):
                with self.assertRaises(ValueError):
                    validate_recovery_source(candidate, "/synthetic")

        digest.assert_not_called()


if __name__ == "__main__":
    unittest.main()
