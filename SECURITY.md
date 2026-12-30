# Integrity checker security model

## What the checker protects against

The checker compares file contents with SHA-256 digests recorded in a CSV baseline. It detects ordinary changes to monitored files and reports missing or modified files. It rejects path traversal and symlinks that resolve outside the selected scan directory.

## What it does not protect against

The baseline and report are local files. An attacker who can change both the monitored files and the baseline can replace the reference hashes. SHA-256 alone does not authenticate the baseline, identify the person who changed a file, or prevent changes.

The symlink checks also do not provide a complete defence against a hostile process that can race file replacement between path validation and file access.

## Recommended controls for a real deployment

- Store a trusted baseline outside the monitored directory, ideally in write-protected or append-only storage. The CLI supports an explicit destination, for example: `python integrity_checker.py --init --baseline ../trusted/baseline.csv`.
- Verify against that reference and write reports separately: `python integrity_checker.py --baseline ../trusted/baseline.csv --report ../reports/latest.csv`.
- Digitally sign the baseline or authenticate it with a key held outside the monitored host.
- Run the checker with read-only access to monitored content and narrowly scoped write access to its report destination.
- Send results to a separate monitoring system and alert on modified, missing, or unreadable files.
- Protect the host, operating system, backups, signing keys, and audit logs.
- Test restore procedures and rotate signing keys under a documented process.

This repository is an educational example, not a replacement for a managed file-integrity monitoring platform.
