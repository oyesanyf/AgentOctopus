#!/usr/bin/env python3
"""
Strict Lean 4 Axiom Allowlist & `leanchecker` Verification Script.

Usage:
    python scripts/check_lean_axioms.py --project-dir formal/lean4 --lib NextGenRLInvariants --modules NextGenRLInvariants
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from arxiv_to_code.formal_papers_verifier import _audit_spec_axioms_with_lean  # noqa: E402
from arxiv_to_code.lean_provisioner import build_lean_process_env, get_lean_versions  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify Lean 4 modules against exact standard axiom allowlist + leanchecker.")
    parser.add_argument("--project-dir", type=str, default="formal/lean4")
    parser.add_argument("--lib", type=str, default="NextGenRLInvariants")
    parser.add_argument("--modules", type=str, default="ArxivToCode,NextGenRLInvariants")
    parser.add_argument(
        "--allow-wdac-skip",
        action="store_true",
        help="Exit 0 with status='skipped_unverified' when Lean/lake is blocked by Windows WDAC policy (0xC0E90002 / WinError 4551).",
    )
    args = parser.parse_args()

    project_dir = Path(args.project_dir).resolve()
    info = get_lean_versions(cwd=project_dir if project_dir.is_dir() else None)
    if info.get("wdac_blocked"):
        payload = {
            "status": "skipped_unverified",
            "wdac_blocked": True,
            "wdac_blocked_tools": info.get("wdac_blocked_tools", []),
            "passed": False,
            "project_dir": str(project_dir),
            "elan_home": info.get("elan_home"),
            "binaries": info.get("binaries"),
            "exit_codes": info.get("exit_codes"),
            "versions": info.get("versions"),
            "detail": "Lean/lake blocked by Windows Application Control (WDAC) policy (0xC0E90002 / WinError 4551).",
        }
        print(json.dumps(payload, indent=2))
        return 0 if args.allow_wdac_skip else 2
    if not info["installed"]:
        print(
            json.dumps(
                {
                    "error": "Lean toolchain not installed",
                    "wdac_blocked": False,
                    "project_dir": str(project_dir),
                    "elan_home": info.get("elan_home"),
                    "binaries": info.get("binaries"),
                    "exit_codes": info.get("exit_codes"),
                    "versions": info.get("versions"),
                },
                indent=2,
            ),
            file=sys.stderr,
        )
        return 2
    env = build_lean_process_env()
    mods = [m.strip() for m in args.modules.split(",") if m.strip()]
    res = _audit_spec_axioms_with_lean(
        spec_root=project_dir,
        lib_name=args.lib,
        lean_bin=info["binaries"]["lean"] or "lean",
        lake_bin=info["binaries"]["lake"] or "lake",
        env=env,
        target_modules=mods,
    )
    if res.get("wdac_blocked"):
        res.setdefault("status", "skipped_unverified")
        print(json.dumps(res, indent=2))
        return 0 if args.allow_wdac_skip else 2
    print(json.dumps(res, indent=2))
    return 0 if res.get("passed") else 1


if __name__ == "__main__":
    sys.exit(main())
