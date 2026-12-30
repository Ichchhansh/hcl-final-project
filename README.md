# File Integrity Verification Using SHA-256

## Project overview
A small, cross-platform demonstration of file integrity monitoring. The checker calculates SHA-256 digests for sample files, stores a baseline in CSV, and reports whether each file is unchanged, modified, or missing.

## Files
- `employee_records.txt`, `security_policy.txt`, `system_config.txt`: sample files being monitored.
- `baseline_hashes.csv`: trusted reference hashes.
- `integrity_results.csv`: latest verification report.
- `integrity_checker.py`: Python CLI for creating baselines and verifying files.
- `test_integrity_checker.py`: automated unit tests.

## Requirements
Python 3.9 or later. The checker and its tests use only the Python standard library.

## Run the checker
From this directory:

```bash
python integrity_checker.py --init
python integrity_checker.py
python integrity_checker.py --init --files employee_records.txt security_policy.txt
python integrity_checker.py --json
python integrity_checker.py --root ./sample-data
python integrity_checker.py --root ./sample-data --baseline ../trusted/baseline.csv --report ../reports/latest.csv
python -m unittest -v
```

The verification command writes `integrity_results.csv`. Exit codes are: `0` when all files match, `1` when any monitored file is modified or missing, and `2` when the baseline or file access is invalid. The command prints a concise error to stderr for invalid inputs rather than a Python traceback. Use `--root /path/to/scan` to check another directory, `--files` to select files when creating a baseline, or `--json` for machine-readable output. The checker accepts UTF-8 CSV baselines with or without a byte-order mark and normalizes lowercase SHA-256 digests. It rejects path traversal and symlinks that resolve outside the scan directory for its default baseline and report files. Use explicit --baseline and --report paths to keep trusted reference data and output reports in separately controlled locations.

## Demonstrate detection
1. Run `python integrity_checker.py --init` once to save a clean baseline.
2. Edit `employee_records.txt` and save the change.
3. Run `python integrity_checker.py` again.
4. Confirm the report marks the edited file as `MODIFIED`.

Re-create the baseline only when intentionally establishing a new trusted state.

## Security note
A baseline stored beside the files is suitable for a classroom demonstration, not a hostile environment: an attacker who can alter both the files and the baseline can hide changes. For real monitoring, protect or sign the baseline and store a trusted copy separately. SHA-256 detects content changes; it does not identify who made them or provide access control.

## Technology
- Python 3 standard library
- SHA-256
- CSV
- Git and GitHub
