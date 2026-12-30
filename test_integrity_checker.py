import csv
import tempfile
import unittest
from pathlib import Path

from integrity_checker import create_baseline, sha256_file, verify_files


class IntegrityCheckerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        (self.root / "records.txt").write_text("original\n", encoding="utf-8")

    def tearDown(self):
        self.temp.cleanup()

    def test_hash_is_sha256_of_file_bytes(self):
        import hashlib
        self.assertEqual(sha256_file(self.root / "records.txt"), hashlib.sha256(b"original\n").hexdigest().upper())

    def test_unchanged_file_matches_baseline(self):
        create_baseline(self.root, ["records.txt"])
        self.assertEqual(verify_files(self.root)[0]["Status"], "UNCHANGED")

    def test_modified_file_is_detected(self):
        create_baseline(self.root, ["records.txt"])
        (self.root / "records.txt").write_text("changed\n", encoding="utf-8")
        self.assertEqual(verify_files(self.root)[0]["Status"], "MODIFIED")

    def test_missing_file_is_reported(self):
        create_baseline(self.root, ["records.txt"])
        (self.root / "records.txt").unlink()
        self.assertEqual(verify_files(self.root)[0]["Status"], "MISSING")

    def test_results_are_written_as_csv(self):
        create_baseline(self.root, ["records.txt"])
        verify_files(self.root)
        with (self.root / "integrity_results.csv").open(newline="", encoding="utf-8") as source:
            rows = list(csv.DictReader(source))
        self.assertEqual(rows, [{"File": "records.txt", "Status": "UNCHANGED"}])


if __name__ == "__main__":
    unittest.main()
