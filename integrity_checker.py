"""Cross-platform SHA-256 file integrity checker for the sample project."""
import argparse
import csv
import hashlib
from pathlib import Path

BASELINE_NAME = "baseline_hashes.csv"
RESULTS_NAME = "integrity_results.csv"


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(64 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest().upper()


def read_baseline(path: Path) -> dict[str, str]:
    with path.open("r", newline="", encoding="utf-8") as source:
        reader = csv.DictReader(source)
        if reader.fieldnames != ["File", "Hash"]:
            raise ValueError("Baseline CSV must contain File and Hash columns.")
        baseline = {}
        for row in reader:
            name, expected = row["File"].strip(), row["Hash"].strip().upper()
            if not name or Path(name).name != name:
                raise ValueError(f"Invalid file name in baseline: {name!r}")
            if len(expected) != 64 or any(c not in "0123456789ABCDEF" for c in expected):
                raise ValueError(f"Invalid SHA-256 digest for {name}.")
            if name in baseline:
                raise ValueError(f"Duplicate baseline entry: {name}")
            baseline[name] = expected
        return baseline


def create_baseline(root: Path, filenames: list[str]) -> dict[str, str]:
    baseline = {}
    for name in filenames:
        target = root / name
        if not target.is_file():
            raise FileNotFoundError(f"Cannot baseline missing file: {name}")
        baseline[name] = sha256_file(target)
    with (root / BASELINE_NAME).open("w", newline="", encoding="utf-8") as output:
        writer = csv.writer(output)
        writer.writerow(["File", "Hash"])
        writer.writerows(sorted(baseline.items()))
    return baseline


def verify_files(root: Path) -> list[dict[str, str]]:
    baseline = read_baseline(root / BASELINE_NAME)
    results = []
    for name, expected in sorted(baseline.items()):
        target = root / name
        if not target.is_file():
            status = "MISSING"
        else:
            status = "UNCHANGED" if sha256_file(target) == expected else "MODIFIED"
        results.append({"File": name, "Status": status})
    with (root / RESULTS_NAME).open("w", newline="", encoding="utf-8") as output:
        writer = csv.DictWriter(output, fieldnames=["File", "Status"])
        writer.writeheader()
        writer.writerows(results)
    return results


def main() -> int:
    parser = argparse.ArgumentParser(description="Compare project files with saved SHA-256 hashes.")
    parser.add_argument("--init", action="store_true", help="Create or replace the baseline from current files.")
    args = parser.parse_args()
    root = Path(__file__).resolve().parent
    files = ["employee_records.txt", "security_policy.txt", "system_config.txt"]
    if args.init:
        create_baseline(root, files)
        print("Baseline created. Keep baseline_hashes.csv in a trusted, separate location for real monitoring.")
        return 0
    results = verify_files(root)
    for item in results:
        print(f'{item["File"]}: {item["Status"]}')
    return 1 if any(item["Status"] != "UNCHANGED" for item in results) else 0


if __name__ == "__main__":
    raise SystemExit(main())
