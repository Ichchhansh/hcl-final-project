import csv
import json
import tempfile
import unittest
import io
from contextlib import redirect_stdout, redirect_stderr
from unittest.mock import patch
from pathlib import Path

from integrity_checker import (
    create_baseline,
    main,
    read_baseline,
    sha256_file,
    verify_files,
)


class IntegrityCheckerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        (self.root / "records.txt").write_text("original\n", encoding="utf-8")

    def tearDown(self):
        self.temp.cleanup()

    def test_hash_is_sha256_of_file_bytes(self):
        import hashlib
        self.assertEqual(
            sha256_file(self.root / "records.txt"),
            hashlib.sha256(b"original\n").hexdigest().upper(),
        )

    def test_baseline_output_is_sorted_with_uppercase_hashes(self):
        (self.root / "zeta.txt").write_text("zeta", encoding="utf-8")
        (self.root / "alpha.txt").write_text("alpha", encoding="utf-8")
        baseline = create_baseline(self.root, ["zeta.txt", "alpha.txt"])
        self.assertEqual(list(baseline), ["zeta.txt", "alpha.txt"])
        with (self.root / "baseline_hashes.csv").open(newline="", encoding="utf-8") as source:
            rows = list(csv.DictReader(source))
        self.assertEqual([row["File"] for row in rows], ["alpha.txt", "zeta.txt"])
        self.assertTrue(all(row["Hash"] == row["Hash"].upper() for row in rows))

    def test_baseline_creation_rejects_duplicate_filenames(self):
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            create_baseline(self.root, ["records.txt", "records.txt"])

    def test_empty_file_selection_cannot_create_baseline(self):
        with self.assertRaisesRegex(ValueError, "At least one file"):
            create_baseline(self.root, [])

    def test_hash_streams_large_files_without_changing_digest(self):
        import hashlib
        payload = b"integrity-check-" * 20000
        target = self.root / "large.bin"
        target.write_bytes(payload)
        self.assertEqual(
            sha256_file(target),
            hashlib.sha256(payload).hexdigest().upper(),
        )

    def test_baseline_normalizes_lowercase_hashes(self):
        baseline = self.root / "lowercase.csv"
        digest = sha256_file(self.root / "records.txt").lower()
        with baseline.open("w", newline="", encoding="utf-8") as output:
            writer = csv.writer(output)
            writer.writerow(["File", "Hash"])
            writer.writerow(["records.txt", digest])
        self.assertEqual(read_baseline(baseline)["records.txt"], digest.upper())

    def test_baseline_accepts_utf8_bom(self):
        baseline = self.root / "bom.csv"
        with baseline.open("w", newline="", encoding="utf-8-sig") as output:
            writer = csv.writer(output)
            writer.writerow(["File", "Hash"])
            writer.writerow(["records.txt", sha256_file(self.root / "records.txt")])
        self.assertEqual(read_baseline(baseline)["records.txt"], sha256_file(self.root / "records.txt"))

    def test_baseline_rejects_unexpected_columns(self):
        baseline = self.root / "wrong-columns.csv"
        with baseline.open("w", newline="", encoding="utf-8") as output:
            writer = csv.writer(output)
            writer.writerow(["Name", "Digest"])
            writer.writerow(["records.txt", "A" * 64])
        with self.assertRaisesRegex(ValueError, "File and Hash"):
            read_baseline(baseline)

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

    def test_baseline_rejects_unix_and_windows_paths(self):
        baseline = self.root / "bad.csv"
        baseline.write_text("File,Hash\n../secret.txt," + "A" * 64 + "\n", encoding="utf-8")
        with self.assertRaises(ValueError):
            read_baseline(baseline)
        baseline.write_text("File,Hash\n..\\secret.txt," + "A" * 64 + "\n", encoding="utf-8")
        with self.assertRaises(ValueError):
            read_baseline(baseline)

    def test_baseline_rejects_incomplete_and_empty_rows(self):
        baseline = self.root / "empty.csv"
        baseline.write_text("File,Hash\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "no file entries"):
            read_baseline(baseline)
        baseline.write_text("File,Hash\nrecords.txt,\n", encoding="utf-8")
        with self.assertRaises(ValueError):
            read_baseline(baseline)

    def test_baseline_rejects_invalid_sha256_digests(self):
        baseline = self.root / "invalid-hash.csv"
        with baseline.open("w", newline="", encoding="utf-8") as output:
            writer = csv.writer(output)
            writer.writerow(["File", "Hash"])
            writer.writerow(["records.txt", "G" * 64])
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            read_baseline(baseline)
        with baseline.open("w", newline="", encoding="utf-8") as output:
            writer = csv.writer(output)
            writer.writerow(["File", "Hash"])
            writer.writerow(["records.txt", "A" * 63])
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            read_baseline(baseline)

    def test_baseline_rejects_duplicate_entries(self):
        baseline = self.root / "duplicate.csv"
        digest = "A" * 64
        baseline.write_text(
            f"File,Hash\nrecords.txt,{digest}\nrecords.txt,{digest}\n",
            encoding="utf-8",
        )
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            read_baseline(baseline)

    def test_cli_supports_custom_root_and_json_output(self):
        for name in ("employee_records.txt", "security_policy.txt", "system_config.txt"):
            (self.root / name).write_text("sample\\n", encoding="utf-8")
        create_baseline(self.root, ["employee_records.txt", "security_policy.txt", "system_config.txt"])
        output = io.StringIO()
        with patch("sys.argv", ["integrity_checker.py", "--root", str(self.root), "--json"]):
            with redirect_stdout(output):
                self.assertEqual(main(), 0)
        self.assertEqual(json.loads(output.getvalue())[0]["Status"], "UNCHANGED")

    def test_symlink_cannot_escape_scan_directory(self):
        outside = self.root.parent / (self.root.name + "-outside.txt")
        outside.write_text("outside\\n", encoding="utf-8")
        create_baseline(self.root, ["records.txt"])
        link = self.root / "records.txt"
        link.unlink()
        try:
            link.symlink_to(outside)
        except (OSError, NotImplementedError):
            self.skipTest("Symlinks are unavailable on this platform")
        with self.assertRaisesRegex(ValueError, "outside scan directory"):
            verify_files(self.root)
        outside.unlink()

    def test_baseline_symlink_cannot_read_outside_scan_directory(self):
        create_baseline(self.root, ["records.txt"])
        outside = self.root.parent / (self.root.name + "-baseline.csv")
        outside.write_text("File,Hash\\nrecords.txt," + "A" * 64 + "\\n", encoding="utf-8")
        self.addCleanup(lambda: outside.unlink(missing_ok=True))
        baseline = self.root / "baseline_hashes.csv"
        baseline.unlink()
        try:
            baseline.symlink_to(outside)
        except (OSError, NotImplementedError):
            self.skipTest("Symlinks are unavailable on this platform")
        with self.assertRaisesRegex(ValueError, "outside scan directory"):
            verify_files(self.root)

    def test_results_symlink_cannot_write_outside_scan_directory(self):
        create_baseline(self.root, ["records.txt"])
        outside = self.root.parent / (self.root.name + "-results.csv")
        outside.write_text("keep this file\\n", encoding="utf-8")
        self.addCleanup(lambda: outside.unlink(missing_ok=True))
        (self.root / "integrity_results.csv").symlink_to(outside)
        with self.assertRaisesRegex(ValueError, "outside scan directory"):
            verify_files(self.root)
        self.assertEqual(outside.read_text(encoding="utf-8"), "keep this file\\n")

    def test_baseline_destination_cannot_overwrite_monitored_file(self):
        original = (self.root / "records.txt").read_text(encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "cannot overwrite"):
            create_baseline(self.root, ["records.txt"], self.root / "records.txt")
        self.assertEqual((self.root / "records.txt").read_text(encoding="utf-8"), original)

    def test_report_destination_cannot_overwrite_baseline_or_monitored_file(self):
        create_baseline(self.root, ["records.txt"])
        with self.assertRaisesRegex(ValueError, "cannot overwrite"):
            verify_files(self.root, results_path=self.root / "records.txt")
        with self.assertRaisesRegex(ValueError, "cannot overwrite"):
            verify_files(self.root, results_path=self.root / "baseline_hashes.csv")

    def test_baseline_creation_makes_missing_destination_directories(self):
        destination_dir = self.root.parent / (self.root.name + "-new-trusted") / "nested"
        self.addCleanup(lambda: __import__("shutil").rmtree(destination_dir.parent, ignore_errors=True))
        baseline = destination_dir / "baseline.csv"
        create_baseline(self.root, ["records.txt"], baseline)
        self.assertTrue(baseline.is_file())

    def test_baseline_and_report_can_live_outside_scan_directory(self):
        for name in ("employee_records.txt", "security_policy.txt", "system_config.txt"):
            (self.root / name).write_text("sample\\n", encoding="utf-8")
        trusted_dir = self.root.parent / (self.root.name + "-trusted")
        trusted_dir.mkdir()
        self.addCleanup(lambda: __import__("shutil").rmtree(trusted_dir, ignore_errors=True))
        baseline = trusted_dir / "baseline.csv"
        report = trusted_dir / "reports" / "verification.csv"
        create_baseline(self.root, ["employee_records.txt", "security_policy.txt", "system_config.txt"], baseline)
        results = verify_files(self.root, baseline, report)
        self.assertTrue(all(row["Status"] == "UNCHANGED" for row in results))
        self.assertTrue(report.is_file())

    def test_custom_report_cannot_overwrite_custom_baseline(self):
        baseline = self.root.parent / (self.root.name + "-separate-baseline.csv")
        self.addCleanup(lambda: baseline.unlink(missing_ok=True))
        create_baseline(self.root, ["records.txt"], baseline)
        with self.assertRaisesRegex(ValueError, "cannot overwrite"):
            verify_files(self.root, baseline_path=baseline, results_path=baseline)

    def test_cli_accepts_external_baseline_and_report_options(self):
        for name in ("employee_records.txt", "security_policy.txt", "system_config.txt"):
            (self.root / name).write_text("sample\\n", encoding="utf-8")
        trusted = self.root.parent / (self.root.name + "-cli-trusted")
        trusted.mkdir()
        self.addCleanup(lambda: __import__("shutil").rmtree(trusted, ignore_errors=True))
        baseline = trusted / "baseline.csv"
        report = trusted / "reports" / "results.csv"
        with patch("sys.argv", ["integrity_checker.py", "--init", "--root", str(self.root), "--baseline", str(baseline)]):
            self.assertEqual(main(), 0)
        with patch("sys.argv", ["integrity_checker.py", "--root", str(self.root), "--baseline", str(baseline), "--report", str(report), "--json"]):
            with redirect_stdout(io.StringIO()):
                self.assertEqual(main(), 0)
        self.assertTrue(report.is_file())

    def test_cli_can_create_baseline_for_selected_files(self):
        with patch("sys.argv", ["integrity_checker.py", "--init", "--root", str(self.root), "--files", "records.txt"]):
            self.assertEqual(main(), 0)
        self.assertEqual(read_baseline(self.root / "baseline_hashes.csv").keys(), {"records.txt"})

    def test_cli_reports_invalid_baseline_without_traceback(self):
        baseline = self.root / "baseline_hashes.csv"
        baseline.write_text("invalid header\\n", encoding="utf-8")
        errors = io.StringIO()
        with patch("sys.argv", ["integrity_checker.py", "--root", str(self.root)]):
            with redirect_stderr(errors):
                self.assertEqual(main(), 2)
        self.assertIn("Integrity check failed:", errors.getvalue())
        self.assertNotIn("Traceback", errors.getvalue())

    def test_cli_returns_nonzero_when_a_monitored_file_is_missing(self):
        create_baseline(self.root, ["records.txt"])
        (self.root / "records.txt").unlink()
        output = io.StringIO()
        with patch("sys.argv", ["integrity_checker.py", "--root", str(self.root)]):
            with redirect_stdout(output):
                self.assertEqual(main(), 1)
        self.assertIn("MISSING", output.getvalue())

    def test_cli_reports_missing_scan_directory_cleanly(self):
        missing = self.root / "not-created"
        errors = io.StringIO()
        with patch("sys.argv", ["integrity_checker.py", "--root", str(missing)]):
            with redirect_stderr(errors):
                self.assertEqual(main(), 2)
        self.assertIn("Integrity check failed:", errors.getvalue())

    def test_cli_returns_nonzero_when_a_file_is_modified(self):
        for name in ("employee_records.txt", "security_policy.txt", "system_config.txt"):
            (self.root / name).write_text("sample\\n", encoding="utf-8")
        create_baseline(self.root, ["employee_records.txt", "security_policy.txt", "system_config.txt"])
        (self.root / "security_policy.txt").write_text("tampered\\n", encoding="utf-8")
        with patch("sys.argv", ["integrity_checker.py", "--root", str(self.root)]):
            self.assertEqual(main(), 1)

    def test_verification_results_are_sorted_by_filename(self):
        (self.root / "zeta.txt").write_text("zeta", encoding="utf-8")
        (self.root / "alpha.txt").write_text("alpha", encoding="utf-8")
        create_baseline(self.root, ["zeta.txt", "alpha.txt"])
        results = verify_files(self.root)
        self.assertEqual([row["File"] for row in results], ["alpha.txt", "records.txt", "zeta.txt"])

    def test_results_are_written_as_csv(self):
        create_baseline(self.root, ["records.txt"])
        verify_files(self.root)
        with (self.root / "integrity_results.csv").open(newline="", encoding="utf-8") as source:
            rows = list(csv.DictReader(source))
        self.assertEqual(rows, [{"File": "records.txt", "Status": "UNCHANGED"}])


if __name__ == "__main__":
    unittest.main()
