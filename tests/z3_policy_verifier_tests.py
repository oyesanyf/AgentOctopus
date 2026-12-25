"""Unit, negative-control, OpenAPI, SARIF, and defensive static-guard tests for z3_policy_verifier.py."""

from __future__ import annotations

import ast
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path


def _locate_verifier_path() -> Path:
    here = Path(__file__).resolve()
    candidates = [
        here.parent.parent / "scripts" / "z3_policy_verifier.py",
        Path("scripts/z3_policy_verifier.py").resolve(),
    ]
    for path in candidates:
        if path.is_file():
            return path
    raise FileNotFoundError(f"Could not locate scripts/z3_policy_verifier.py from {here}")


VERIFIER_PATH = _locate_verifier_path()
_SPEC = importlib.util.spec_from_file_location("z3_policy_verifier", VERIFIER_PATH)
assert _SPEC is not None and _SPEC.loader is not None
verifier = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = verifier
_SPEC.loader.exec_module(verifier)


class TestDefensiveZ3PolicyVerifier(unittest.TestCase):
    def test_positive_controls_all_default_audits_proven_unsat(self) -> None:
        report = verifier.run_audits(
            ["cedar-default", "tenant-isolation", "openapi-spec", "fsm-invariants", "shirudo-upatch"]
        )
        self.assertEqual(report["overall_status"], "PROVEN")
        self.assertEqual(len(report["audits"]), 5)
        for audit in report["audits"]:
            self.assertEqual(audit["overall_status"], "PROVEN", f"Audit failed: {audit}")
            for chk in audit["checks"]:
                self.assertEqual(chk["status"], "PROVEN")
                self.assertEqual(chk["smt_result"], "unsat")
                self.assertIsNone(chk["witness"])

    def test_negative_control_detects_shirudo_foreign_unload_misconfiguration(self) -> None:
        flawed = {"allow_foreign_unload": True, "allow_tree_rollback": True}
        res = verifier.audit_shirudo_upatch(flawed)
        self.assertEqual(res["overall_status"], "POLICY_MISCONFIGURATION")
        by_name = {c["invariant"]: c for c in res["checks"]}
        self.assertEqual(by_name["shirudo_foreign_unload_denied"]["status"], "POLICY_MISCONFIGURATION")
        self.assertEqual(by_name["shirudo_tree_rollback_rejected"]["status"], "POLICY_MISCONFIGURATION")

    def test_negative_control_detects_override_header_policy_misconfiguration(self) -> None:
        misconfigured = {
            "policy_name": "negative_control_override_bypass",
            "allow_override_header": True,
            "allow_admin_cross_tenant": True,
            "require_mfa_for_admin": True,
            "require_supervisor_approval": True,
            "max_spend_cents": 10_000_000,
        }
        res = verifier.audit_tenant_isolation(misconfigured)
        self.assertEqual(res["overall_status"], "POLICY_MISCONFIGURATION")
        by_name = {c["invariant"]: c for c in res["checks"]}
        cross_chk = by_name["cross_tenant_non_admin_denied"]
        self.assertEqual(cross_chk["status"], "POLICY_MISCONFIGURATION")
        self.assertEqual(cross_chk["smt_result"], "sat")
        self.assertEqual(cross_chk["witness"].get("override_header"), "True")

    def test_negative_control_detects_unauthenticated_openapi_admin_route(self) -> None:
        flawed_openapi = {
            "openapi": "3.1.0",
            "info": {"title": "Flawed Spec", "version": "1.0.0"},
            "paths": {
                "/api/admin/reset": {
                    "post": {
                        "x-octopus-sensitivity": "admin_mutation",
                        "security": [],
                    }
                }
            },
        }
        res = verifier.audit_openapi_spec(flawed_openapi)
        self.assertEqual(res["overall_status"], "POLICY_MISCONFIGURATION")
        by_name = {c["invariant"]: c for c in res["checks"]}
        self.assertEqual(
            by_name["openapi_no_unauthenticated_sensitive_endpoint"]["status"],
            "POLICY_MISCONFIGURATION",
        )
        self.assertEqual(
            by_name["openapi_no_unauthenticated_sensitive_endpoint"]["witness"].get("endpoint"),
            "POST /api/admin/reset",
        )
        self.assertEqual(
            by_name["openapi_admin_routes_require_admin_role"]["status"],
            "POLICY_MISCONFIGURATION",
        )

    def test_cli_strict_and_sarif_export(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            bad_policy = root / "bad_policy.json"
            bad_policy.write_text(
                json.dumps({"policy_name": "bad", "allow_override_header": True}),
                encoding="utf-8",
            )
            sarif_out = root / "z3_findings.sarif"
            exit_code = verifier.main(
                [
                    "--audit",
                    "tenant-isolation",
                    "--policy-file",
                    str(bad_policy),
                    "--sarif",
                    str(sarif_out),
                    "--strict",
                ]
            )
            self.assertEqual(exit_code, 2)
            sarif_doc = json.loads(sarif_out.read_text(encoding="utf-8"))
            self.assertEqual(sarif_doc["version"], "2.1.0")
            self.assertGreaterEqual(len(sarif_doc["runs"][0]["results"]), 1)

    def test_static_guard_verifier_is_strictly_offline_and_defensive(self) -> None:
        source = VERIFIER_PATH.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(VERIFIER_PATH))
        forbidden_modules = {
            "socket",
            "urllib",
            "http",
            "requests",
            "httpx",
            "aiohttp",
            "subprocess",
            "os",
            "shutil",
            "scapy",
            "paramiko",
        }
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        self.assertEqual(imported & forbidden_modules, set())


if __name__ == "__main__":
    unittest.main()
