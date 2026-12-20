"""
Python-to-Rust Bridge for the Zero-Dependency `#![forbid(unsafe_code)]` Rust Multi-Prover
Verification Engine (`rust/arxiv-verifier-engine`).
"""

from __future__ import annotations

import json
import os
import platform
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

_CREATE_NO_WINDOW: int = 0x08000000 if platform.system() == "Windows" else 0


def locate_rust_verifier_engine_crate() -> Optional[Path]:
    """Finds `rust/arxiv-verifier-engine/Cargo.toml` in the repository or parent workspace."""
    repo_root = Path(__file__).resolve().parents[3]
    for cand in (
        repo_root / "rust" / "arxiv-verifier-engine" / "Cargo.toml",
        repo_root.parent / "rust" / "arxiv-verifier-engine" / "Cargo.toml",
    ):
        if cand.is_file():
            return cand
    return None


def detect_rust_verifier_engine() -> Dict[str, Any]:
    """Detects a compiled `arxiv-verifier-engine` binary without mutating host state."""
    ext = ".exe" if platform.system() == "Windows" else ""
    crate_toml = locate_rust_verifier_engine_crate()
    candidates: List[Tuple[str, Path]] = []

    env_override = os.environ.get("ARXIV_TO_CODE_RUST_VERIFIER_BIN", "").strip()
    if env_override:
        candidates.append(("env", Path(env_override)))

    if crate_toml is not None:
        crate_dir = crate_toml.parent
        candidates.append(("release", crate_dir / "target" / "release" / f"arxiv-verifier-engine{ext}"))
        candidates.append(("debug", crate_dir / "target" / "debug" / f"arxiv-verifier-engine{ext}"))

    # Also check co-located sibling `arxiv-to-code` workspace (e.g., when invoked from `AgentOctopus/python`)
    repo_root = Path(__file__).resolve().parents[3]
    for base in (repo_root.parent, repo_root.parent.parent):
        sib_crate = base / "arxiv-to-code" / "rust" / "arxiv-verifier-engine"
        candidates.append(("sibling_release", sib_crate / "target" / "release" / f"arxiv-verifier-engine{ext}"))
        candidates.append(("sibling_debug", sib_crate / "target" / "debug" / f"arxiv-verifier-engine{ext}"))

    on_path = shutil.which("arxiv-verifier-engine")
    if on_path:
        candidates.append(("path", Path(on_path)))

    for venue, cand in candidates:
        if cand.is_file():
            return {
                "available": True,
                "venue": venue,
                "executable": str(cand.resolve(strict=False)),
                "crate_manifest": str(crate_toml) if crate_toml else None,
            }
    return {
        "available": False,
        "venue": "missing",
        "executable": None,
        "crate_manifest": str(crate_toml) if crate_toml else None,
    }


def run_rust_verifier_engine_status(timeout_sec: float = 45.0) -> Dict[str, Any]:
    """Invokes `arxiv-verifier-engine status` and returns its parsed JSON readiness report."""
    info = detect_rust_verifier_engine()
    if not info["available"]:
        return {"available": False, "error": "arxiv-verifier-engine binary not compiled yet."}
    proc = subprocess.run(
        [str(info["executable"]), "status"],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout_sec,
        creationflags=_CREATE_NO_WINDOW,
    )
    if proc.returncode != 0:
        return {"available": False, "exit_code": proc.returncode, "stderr": (proc.stderr or "")[-400:]}
    return dict(json.loads(proc.stdout))


def run_rust_verifier_engine_verify(
    source_code: str,
    arxiv_id: str,
    *,
    profile: str = "fast",
    backends: Optional[Sequence[str]] = None,
    output_dir: Optional[Path] = None,
    require_all: bool = False,
    jobs: int = 4,
    rust_source_path: Optional[Path | str] = None,
    timeout_sec: float = 600.0,
) -> Dict[str, Any]:
    """Invokes the native Rust verification engine on a Python or Rust source string."""
    info = detect_rust_verifier_engine()
    if not info["available"]:
        return {
            "engine": "arxiv-verifier-engine-rust",
            "status": "skipped_unavailable",
            "passed": False,
            "error": "arxiv-verifier-engine binary not compiled yet.",
        }

    with tempfile.TemporaryDirectory(prefix="a2c_rs_bridge_") as tmp_s:
        src_path = Path(tmp_s) / "candidate_module.py"
        src_path.write_text(source_code, encoding="utf-8")
        cmd = [
            str(info["executable"]),
            "verify",
            "--source",
            str(src_path),
            "--arxiv-id",
            arxiv_id,
            "--jobs",
            str(max(1, int(jobs))),
        ]
        if backends:
            cmd.extend(["--backends", ",".join(backends)])
        else:
            cmd.extend(["--profile", profile])
        if output_dir is not None:
            cmd.extend(["--output-dir", str(output_dir)])
        if rust_source_path is not None and Path(rust_source_path).is_file():
            cmd.extend(["--rust-source", str(rust_source_path)])
        if require_all:
            cmd.append("--require-all")

        proc = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_sec,
            creationflags=_CREATE_NO_WINDOW,
        )
        stdout = (proc.stdout or "").strip()
        if stdout.startswith("{"):
            return dict(json.loads(stdout))
        return {
            "engine": "arxiv-verifier-engine-rust",
            "status": "error",
            "passed": False,
            "exit_code": proc.returncode,
            "stderr": (proc.stderr or "")[-500:],
        }
