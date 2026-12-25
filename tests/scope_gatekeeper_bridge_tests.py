"""Fail-closed unit & subprocess protocol tests for scripts/scope_gatekeeper_bridge.py."""

from __future__ import annotations

import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path


def _locate_bridge_path() -> Path:
    here = Path(__file__).resolve()
    candidates = [
        here.parent.parent / "scripts" / "scope_gatekeeper_bridge.py",
        Path("scripts/scope_gatekeeper_bridge.py").resolve(),
    ]
    for path in candidates:
        if path.is_file():
            return path
    raise FileNotFoundError(f"Could not locate scripts/scope_gatekeeper_bridge.py from {here}")


BRIDGE_PATH = _locate_bridge_path()
_SPEC = importlib.util.spec_from_file_location("scope_gatekeeper_bridge", BRIDGE_PATH)
assert _SPEC is not None and _SPEC.loader is not None
bridge_mod = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = bridge_mod
_SPEC.loader.exec_module(bridge_mod)


class TestScopeGatekeeperBridge(unittest.TestCase):
    def test_fails_closed_when_binary_is_missing(self) -> None:
        bridge = bridge_mod.ScopeGatekeeperBridge(
            binary_path=Path("Z:/nonexistent/definitely_missing_octopus.exe")
        )
        # Override discovery by pointing command_prefix to nonexistent executable via OS error check
        bridge_missing = bridge_mod.ScopeGatekeeperBridge(
            command_prefix=[str(Path("Z:/nonexistent/definitely_missing_octopus.exe")), "scope-check"]
        )
        decision = bridge_missing.evaluate(
            bridge_mod.ScopeBridgeRequest(
                allowed_cidr="203.0.113.0/24",
                allowed_port=443,
                target_ip="203.0.113.10",
                target_port=443,
            )
        )
        self.assertFalse(decision.authorized)
        self.assertIsNotNone(decision.denial_reason)
        self.assertTrue(decision.denial_reason.startswith("GatekeeperExecutionError"))
        self.assertIsNotNone(bridge)

    def test_fails_closed_on_malformed_json_and_nonzero_exit(self) -> None:
        bad_json_bridge = bridge_mod.ScopeGatekeeperBridge(
            command_prefix=[sys.executable, "-c", "print('not-json')"]
        )
        dec = bad_json_bridge.evaluate(
            bridge_mod.ScopeBridgeRequest(
                allowed_cidr="203.0.113.0/24",
                allowed_port=443,
                target_ip="203.0.113.10",
                target_port=443,
            )
        )
        self.assertFalse(dec.authorized)
        self.assertEqual(dec.denial_reason, "GatekeeperMalformedJson")

        # Even if stdout claims authorized=True, non-zero exit code MUST fail closed
        nonzero_bridge = bridge_mod.ScopeGatekeeperBridge(
            command_prefix=[
                sys.executable,
                "-c",
                "import sys; print('{\"authorized\": true, \"denial_reason\": null}'); sys.exit(2)",
            ]
        )
        dec2 = nonzero_bridge.evaluate(
            bridge_mod.ScopeBridgeRequest(
                allowed_cidr="203.0.113.0/24",
                allowed_port=443,
                target_ip="203.0.113.10",
                target_port=443,
            )
        )
        self.assertFalse(dec2.authorized)
        self.assertEqual(dec2.denial_reason, "GatekeeperDeniedExit2")

    def test_fails_closed_on_timeout(self) -> None:
        slow_bridge = bridge_mod.ScopeGatekeeperBridge(
            command_prefix=[sys.executable, "-c", "import time; time.sleep(2.0)"],
            timeout_sec=0.2,
        )
        dec = slow_bridge.evaluate(
            bridge_mod.ScopeBridgeRequest(
                allowed_cidr="203.0.113.0/24",
                allowed_port=443,
                target_ip="203.0.113.10",
                target_port=443,
            )
        )
        self.assertFalse(dec.authorized)
        self.assertEqual(dec.denial_reason, "GatekeeperTimeout")
        self.assertEqual(dec.exit_code, 124)

    def test_roundtrip_json_protocol_contract(self) -> None:
        helper_code = """
import ipaddress, json, sys
req = json.loads(sys.stdin.read())
if req.get("is_destructive"):
    print(json.dumps({"authorized": False, "denial_reason": "DestructiveActionForbidden"}))
    sys.exit(2)
if "--privileged" in req.get("command_preview", "").lower():
    print(json.dumps({"authorized": False, "denial_reason": "KernelPrivilegeBreakoutForbidden"}))
    sys.exit(2)
net = ipaddress.ip_network(req["allowed_cidr"], strict=False)
ip = ipaddress.ip_address(req["target_ip"])
ok = (ip in net) and (not ip.is_private) and (not ip.is_loopback) and (req["target_port"] == req["allowed_port"])
print(json.dumps({"authorized": ok, "denial_reason": None if ok else "OutsideAllowedSubnet"}))
sys.exit(0 if ok else 2)
"""
        with tempfile.TemporaryDirectory() as tmp:
            helper = Path(tmp) / "proto_helper.py"
            helper.write_text(helper_code, encoding="utf-8")
            bridge = bridge_mod.ScopeGatekeeperBridge(command_prefix=[sys.executable, str(helper)])

            ok_dec = bridge.evaluate(
                bridge_mod.ScopeBridgeRequest(
                    allowed_cidr="8.8.8.0/24",
                    allowed_port=443,
                    target_ip="8.8.8.8",
                    target_port=443,
                    is_destructive=False,
                    command_preview="cargo test --lib",
                )
            )
            self.assertTrue(ok_dec.authorized)
            self.assertIsNone(ok_dec.denial_reason)
            self.assertEqual(ok_dec.exit_code, 0)

            kernel_dec = bridge.evaluate(
                bridge_mod.ScopeBridgeRequest(
                    allowed_cidr="8.8.8.0/24",
                    allowed_port=443,
                    target_ip="8.8.8.8",
                    target_port=443,
                    is_destructive=False,
                    command_preview="docker run --privileged alpine",
                )
            )
            self.assertFalse(kernel_dec.authorized)
            self.assertEqual(kernel_dec.denial_reason, "KernelPrivilegeBreakoutForbidden")
            self.assertEqual(kernel_dec.exit_code, 2)


if __name__ == "__main__":
    unittest.main()
