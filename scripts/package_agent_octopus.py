#!/usr/bin/env python3
"""
Agent Octopus Enterprise Platform Packaging Script:
Creates a clean, verified, and complete source distribution archive
containing the Rust core, 14 specialized Arms, Cedar/Dogwood policy engine,
formal verification suites (formal/), closed-loop STRIDE pipeline (stride_pipeline/),
provisioning scripts (scripts/), Docker verifier image (docker/), AI workers, and test suites.
"""

import argparse
import hashlib
import json
import os
import sys
import time
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUTPUT_ZIP = REPO_ROOT / "deploy" / "agent_octopus_source_code.zip"

EXCLUDE_DIRS = {
    ".git",
    ".agents",
    "deploy",
    "target",
    "build",
    ".lake",
    "formal/.lake",
    "formal/mathlib_ext/.lake",
    "formal/rust_kernel/target",
    "logs",
    "strix_runs",
    "__pycache__",
    ".pytest_cache",
    ".venv",
    ".idea",
    ".vscode",
}

EXCLUDE_EXTENSIONS = {
    ".pyc",
    ".pyo",
    ".db",
    ".msi",
}

EXCLUDE_FILES = {
    "agent_octopus_source_code.zip",
    "http_terminator.zip",
    "http_terminator_with_db.zip",
}

REQUIRED_ARCHIVE_ENTRIES = (
    "formal/proof_manifest.json",
    "formal/rust_kernel/src/lib.rs",
    "stride_pipeline/architecture_graph.json",
    "stride_pipeline/stride_threats.json",
    "stride_pipeline/threat_model_status.json",
    "stride_pipeline/pipeline.py",
    "stride_pipeline/schemas.py",
    "scripts/provision_formal_verifiers.ps1",
    "scripts/provision_formal_verifiers.sh",
    "scripts/run_aeneas_extract.ps1",
    "docker/Dockerfile.formal-verifiers",
)

FORBIDDEN_ARCHIVE_PREFIXES = (
    "deploy/",
    "target/",
    "logs/",
    "formal/.lake/",
    "formal/mathlib_ext/.lake/",
    "formal/rust_kernel/target/",
)


def compute_sha256(filepath: Path) -> str:
    h = hashlib.sha256()
    with open(filepath, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def should_exclude_dir(root_path: Path, dirname: str) -> bool:
    if dirname in EXCLUDE_DIRS:
        return True
    rel_posix = (root_path / dirname).relative_to(REPO_ROOT).as_posix()
    return rel_posix in EXCLUDE_DIRS


def should_exclude_file(filename: str) -> bool:
    if filename in EXCLUDE_FILES or filename.startswith(".env"):
        return True
    return any(filename.endswith(ext) for ext in EXCLUDE_EXTENSIONS)


def verify_source_archive(output_zip: Path) -> None:
    with zipfile.ZipFile(output_zip, "r") as zf:
        names = set(zf.namelist())
    missing = [entry for entry in REQUIRED_ARCHIVE_ENTRIES if entry not in names]
    if missing:
        raise RuntimeError(f"Source archive missing required assets: {missing}")
    forbidden = [
        name
        for name in names
        if any(name.startswith(prefix) or f"/{prefix}" in name for prefix in FORBIDDEN_ARCHIVE_PREFIXES)
    ]
    if forbidden:
        raise RuntimeError(f"Source archive contains forbidden artifacts: {forbidden[:10]}")


def package_agent_octopus(output_zip: Path = DEFAULT_OUTPUT_ZIP) -> bool:
    output_zip = output_zip.resolve()
    output_zip.parent.mkdir(parents=True, exist_ok=True)

    print("=" * 70)
    print("  AGENT OCTOPUS: ENTERPRISE SOURCE PACKAGING")
    print(f"  Source Root : {REPO_ROOT}")
    print(f"  Output Path : {output_zip}")
    print("=" * 70)

    if output_zip.exists():
        output_zip.unlink()

    file_count = 0
    total_bytes = 0

    with zipfile.ZipFile(output_zip, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for root, dirs, files in os.walk(REPO_ROOT):
            root_path = Path(root)
            dirs[:] = sorted(d for d in dirs if not should_exclude_dir(root_path, d))
            for f in sorted(files):
                if should_exclude_file(f):
                    continue
                full_path = root_path / f
                if full_path.resolve() == output_zip:
                    continue
                arcname = full_path.relative_to(REPO_ROOT).as_posix()
                zf.write(full_path, arcname)
                file_count += 1
                total_bytes += full_path.stat().st_size

    verify_source_archive(output_zip)

    zip_size_mb = output_zip.stat().st_size / (1024 * 1024)
    sha256_hash = compute_sha256(output_zip)

    print(f"[+] Files archived   : {file_count:,}")
    print(f"[+] Uncompressed size: {total_bytes / (1024 * 1024):.2f} MB")
    print(f"[+] Compressed size  : {zip_size_mb:.2f} MB")
    print(f"[+] SHA-256 Digest   : {sha256_hash}")
    print("[+] Verified formal/, stride_pipeline/, scripts/, docker/ present and deploy/ excluded.")

    # Generate Manifest file inside logs/
    logs_dir = REPO_ROOT / "logs"
    logs_dir.mkdir(parents=True, exist_ok=True)
    manifest_path = logs_dir / "dist_manifest.json"
    manifest = {
        "package": "AgentOctopus",
        "archive": output_zip.name,
        "output_path": str(output_zip),
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "file_count": file_count,
        "uncompressed_bytes": total_bytes,
        "compressed_bytes": output_zip.stat().st_size,
        "sha256": sha256_hash,
    }
    with open(manifest_path, "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)

    print(f"[+] Release Manifest saved: {manifest_path}")
    print("=" * 70)
    return True


def main() -> int:
    parser = argparse.ArgumentParser(description="Package AgentOctopus source distribution ZIP.")
    parser.add_argument(
        "--out",
        type=Path,
        default=DEFAULT_OUTPUT_ZIP,
        help=f"Output ZIP path (default: {DEFAULT_OUTPUT_ZIP})",
    )
    args = parser.parse_args()
    return 0 if package_agent_octopus(args.out) else 1


if __name__ == "__main__":
    sys.exit(main())
