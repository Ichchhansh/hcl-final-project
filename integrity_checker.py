"""Cross-platform SHA-256 file integrity checker for the sample project."""
import argparse
import csv
import hashlib
import json
import sys
from pathlib import Path, PureWindowsPath

BASELINE_NAME = "baseline_hashes.csv"
RESULTS_NAME = "integrity_results.csv"


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(64 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest().upper()


def validate_filename(name: str) -> str:
    """Accept a single filename, never a path supplied by the baseline."""
    if not name or name in {".", ".."} or Path(name).name != name or PureWindowsPath(name).name != name:
        raise ValueError(f"Invalid file name in baseline: {name!r}")
    return name


def safe_target(root: Path, name: str) -> Path:
    """Resolve a monitored filename and prevent symlinks escaping the scan root."""
    base = root.resolve()
    target = (base / validate_filename(name)).resolve()
    if not target.is_relative_to(base):
        raise ValueError(f"Monitored file resolves outside scan directory: {name!r}")
    return target


def read_baseline(path: Path) -> dict[str, str]:
    with path.open("r", newline="", encoding="utf-8-sig") as source:
        reader = csv.DictReader(source)
        if reader.fieldnames != ["File", "Hash"]:
            raise ValueError("Baseline CSV must contain File and Hash columns.")
        baseline = {}
        for row in reader:
            if not row or row.get("File") is None or row.get("Hash") is None:
                raise ValueError("Baseline contains an incomplete row.")
            name = validate_filename(row["File"].strip())
            expected = row["Hash"].strip().upper()
            if len(expected) != 64 or any(c not in "0123456789ABCDEF" for c in expected):
                raise ValueError(f"Invalid SHA-256 digest for {name}.")
            if name in baseline:
                raise ValueError(f"Duplicate baseline entry: {name}")
            baseline[name] = expected
        if not baseline:
            raise ValueError("Baseline contains no file entries.")
        return baseline


def create_baseline(root: Path, filenames: list[str], baseline_path: Path | None = None) -> dict[str, str]:
    if not filenames:
        raise ValueError("At least one file is required to create a baseline.")
    baseline = {}
    for raw_name in filenames:
        name = validate_filename(raw_name)
        if name in baseline:
            raise ValueError(f"Duplicate file requested for baseline: {name}")
        target = safe_target(root, name)
        if not target.is_file():
            raise FileNotFoundError(f"Cannot baseline missing file: {name}")
        baseline[name] = sha256_file(target)
    output_path = baseline_path or safe_target(root, BASELINE_NAME)
    monitored_paths = {safe_target(root, name).resolve() for name in baseline}
    if output_path.resolve() in monitored_paths:
        raise ValueError("Baseline destination cannot overwrite a monitored file.")
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", newline="", encoding="utf-8") as output:
        writer = csv.writer(output)
        writer.writerow(["File", "Hash"])
        writer.writerows(sorted(baseline.items()))
    return baseline


def verify_files(root: Path, baseline_path: Path | None = None, results_path: Path | None = None) -> list[dict[str, str]]:
    baseline_source = baseline_path or safe_target(root, BASELINE_NAME)
    baseline = read_baseline(baseline_source)
    results = []
    for name, expected in sorted(baseline.items()):
        target = safe_target(root, name)
        if not target.is_file():
            status = "MISSING"
        else:
            status = "UNCHANGED" if sha256_file(target) == expected else "MODIFIED"
        results.append({"File": name, "Status": status})
    output_path = results_path or safe_target(root, RESULTS_NAME)
    monitored_paths = {safe_target(root, name).resolve() for name in baseline}
    if output_path.resolve() in monitored_paths or output_path.resolve() == baseline_source.resolve():
        raise ValueError("Report destination cannot overwrite the baseline or a monitored file.")
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", newline="", encoding="utf-8") as output:
        writer = csv.DictWriter(output, fieldnames=["File", "Status"])
        writer.writeheader()
        writer.writerows(results)
    return results


def main() -> int:
    parser = argparse.ArgumentParser(description="Compare project files with saved SHA-256 hashes.")
    parser.add_argument("--init", action="store_true", help="Create or replace the baseline from current files.")
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent,
                        help="Directory containing the monitored files.")
    parser.add_argument("--baseline", type=Path, help="Optional trusted baseline CSV path.")
    parser.add_argument("--report", type=Path, help="Optional verification report CSV path.")
    parser.add_argument("--files", nargs="+", default=["employee_records.txt", "security_policy.txt", "system_config.txt"],
                        help="Filenames to include when creating a baseline.")
    parser.add_argument("--json", action="store_true", help="Print verification results as JSON.")
    args = parser.parse_args()
    root = args.root.expanduser().resolve()
    baseline_path = args.baseline.expanduser().resolve() if args.baseline else None
    report_path = args.report.expanduser().resolve() if args.report else None
    files = args.files
    try:
        if args.init:
            create_baseline(root, files, baseline_path)
            print("Baseline created. Keep the reference in a trusted location.")
            return 0
        results = verify_files(root, baseline_path, report_path)
    except (OSError, ValueError) as error:
        print(f"Integrity check failed: {error}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(results, indent=2))
    else:
        for item in results:
            print(f'{item["File"]}: {item["Status"]}')
    return 1 if any(item["Status"] != "UNCHANGED" for item in results) else 0


if __name__ == "__main__":
    raise SystemExit(main())
