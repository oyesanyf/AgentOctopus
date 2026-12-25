#!/usr/bin/env python3
r"""Fail-Closed Python-to-Rust JSON Bridge for AgentOctopus `octopus scope-check`.

Routes structured action intents over stdin/stdout JSON directly into the Kani-verified Rust
`ScopePolicy` / `ScopePolicyV6` gatekeeper (`src/security/scope_gatekeeper.rs`).

Fail-Closed Invariants:
- Never falls back to `authorized=True` if the Rust binary is missing, times out, crashes,
  returns malformed JSON, or exits non-zero.
- Enforces explicit UTF-8 encoding and bounded execution timeout.
- Never mutates OS PATH or registry.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import List, Optional, Sequence


@dataclass(frozen=True)
class ScopeBridgeRequest:
    allowed_cidr: str
    allowed_port: int
    target_ip: str
    target_port: int
    is_destructive: bool = False
    command_preview: str = ""
    block_restricted_ssrf: bool = True


@dataclass(frozen=True)
class ScopeBridgeDecision:
    authorized: bool
    denial_reason: Optional[str]
    binary_used: Optional[str] = None
    exit_code: Optional[int] = None


def discover_octopus_binary(explicit_binary: Optional[Path] = None) -> Optional[Path]:
    """Locates the compiled Rust `octopus` binary without mutating PATH."""
    candidates: List[Path] = []
    if explicit_binary is not None:
        candidates.append(explicit_binary)

    env_bin = os.environ.get("OCTOPUS_BIN")
    if env_bin:
        candidates.append(Path(env_bin))

    exe_suffix = ".exe" if os.name == "nt" else ""
    repo_root = Path(__file__).resolve().parent.parent
    candidates.extend(
        [
            repo_root / "target" / "release" / f"octopus{exe_suffix}",
            repo_root / "target" / "debug" / f"octopus{exe_suffix}",
        ]
    )

    on_path = shutil.which("octopus")
    if on_path:
        candidates.append(Path(on_path))

    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return None


class ScopeGatekeeperBridge:
    """Deterministic fail-closed Python bridge to `octopus scope-check`."""

    def __init__(
        self,
        binary_path: Optional[Path] = None,
        command_prefix: Optional[Sequence[str]] = None,
        timeout_sec: float = 5.0,
    ) -> None:
        self.binary_path = binary_path
        self.command_prefix = list(command_prefix) if command_prefix is not None else None
        self.timeout_sec = timeout_sec

    def _resolve_command(self) -> Optional[List[str]]:
        if self.command_prefix is not None:
            return list(self.command_prefix)
        binary = discover_octopus_binary(self.binary_path)
        if binary is None:
            return None
        return [str(binary), "scope-check"]

    def evaluate(self, request: ScopeBridgeRequest) -> ScopeBridgeDecision:
        cmd = self._resolve_command()
        if cmd is None:
            return ScopeBridgeDecision(
                authorized=False,
                denial_reason="GatekeeperBinaryUnavailable",
                binary_used=None,
                exit_code=None,
            )

        payload = json.dumps(asdict(request))
        try:
            proc = subprocess.run(
                cmd,
                input=payload,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=self.timeout_sec,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return ScopeBridgeDecision(
                authorized=False,
                denial_reason="GatekeeperTimeout",
                binary_used=cmd[0],
                exit_code=124,
            )
        except OSError as exc:
            return ScopeBridgeDecision(
                authorized=False,
                denial_reason=f"GatekeeperExecutionError:{exc.__class__.__name__}",
                binary_used=cmd[0],
                exit_code=None,
            )

        stdout = proc.stdout.strip()
        if not stdout:
            return ScopeBridgeDecision(
                authorized=False,
                denial_reason="GatekeeperEmptyOutput",
                binary_used=cmd[0],
                exit_code=proc.returncode,
            )

        try:
            parsed = json.loads(stdout)
        except json.JSONDecodeError:
            return ScopeBridgeDecision(
                authorized=False,
                denial_reason="GatekeeperMalformedJson",
                binary_used=cmd[0],
                exit_code=proc.returncode,
            )

        if not isinstance(parsed, dict) or not isinstance(parsed.get("authorized"), bool):
            return ScopeBridgeDecision(
                authorized=False,
                denial_reason="GatekeeperInvalidSchema",
                binary_used=cmd[0],
                exit_code=proc.returncode,
            )

        authorized = parsed["authorized"] and proc.returncode == 0
        denial_reason = parsed.get("denial_reason")
        if not authorized and not denial_reason:
            denial_reason = f"GatekeeperDeniedExit{proc.returncode}"

        return ScopeBridgeDecision(
            authorized=authorized,
            denial_reason=None if authorized else str(denial_reason),
            binary_used=cmd[0],
            exit_code=proc.returncode,
        )


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Fail-closed Python bridge for Kani-verified Rust `octopus scope-check`."
    )
    parser.add_argument("--binary", type=Path, default=None, help="Path to compiled `octopus` binary.")
    parser.add_argument("--allowed-cidr", required=True, help="Allowed IPv4 or IPv6 CIDR (e.g. 203.0.113.0/24).")
    parser.add_argument("--allowed-port", type=int, required=True, help="Permitted destination port.")
    parser.add_argument("--target-ip", required=True, help="Target IPv4 or IPv6 address.")
    parser.add_argument("--target-port", type=int, required=True, help="Target destination port.")
    parser.add_argument("--destructive", action="store_true", help="Mark action as state-mutating/destructive.")
    parser.add_argument("--command-preview", default="", help="Command preview checked for kernel breakout flags.")
    parser.add_argument("--timeout", type=float, default=5.0, help="Subprocess timeout in seconds.")
    args = parser.parse_args(argv)

    bridge = ScopeGatekeeperBridge(binary_path=args.binary, timeout_sec=args.timeout)
    decision = bridge.evaluate(
        ScopeBridgeRequest(
            allowed_cidr=args.allowed_cidr,
            allowed_port=args.allowed_port,
            target_ip=args.target_ip,
            target_port=args.target_port,
            is_destructive=args.destructive,
            command_preview=args.command_preview,
            block_restricted_ssrf=True,
        )
    )
    print(json.dumps(asdict(decision), indent=2))
    return 0 if decision.authorized else 2


if __name__ == "__main__":
    sys.exit(main())
