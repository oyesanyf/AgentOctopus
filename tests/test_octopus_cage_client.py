"""End-to-end HTTP tests for the optional zero-dependency Python CAGE SDK."""

from __future__ import annotations

import hashlib
import json
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any, Dict, List

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "python"))

from octopus_cage_client import (  # noqa: E402
    CageClient,
    CageDeniedError,
    CageHoldRequiredError,
    cage_guard,
    wrap_langchain_tool,
    wrap_mcp_handler,
    wrap_openai_tool,
)


class _MockCageState:
    def __init__(self) -> None:
        self.operator_token = "test-operator-token-256bit"
        self.consumed_seals: set[str] = set()
        self.pending_holds: Dict[str, Dict[str, Any]] = {}
        self.approved_holds: Dict[str, Dict[str, Any]] = {}
        self.seal_counter = 0

    def issue_seal(self, action_digest: str) -> Dict[str, Any]:
        self.seal_counter += 1
        return {
            "seal_id": f"seal-{self.seal_counter}",
            "alg": "EdDSA",
            "kid": "ao-cage-ed25519-test",
            "action_digest": action_digest,
            "policy_version_id": "0123456789abcdef",
            "record_hash": "a" * 64,
            "issued_at": 1_760_000_000,
            "expires_at": 1_760_000_030,
            "signature": "sig_b64url",
        }


def _make_handler(state: _MockCageState):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send_json(self, code: int, payload: Dict[str, Any]) -> None:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _read_json(self) -> Dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length > 0 else b"{}"
            return json.loads(raw.decode("utf-8"))

        def _require_operator(self) -> bool:
            if self.headers.get("X-Octopus-Token") != state.operator_token:
                self._send_json(401, {"error": "UNAUTHORIZED"})
                return False
            return True

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/.well-known/jwks.json":
                self._send_json(200, {"keys": [{"kty": "OKP", "crv": "Ed25519", "kid": "ao-cage-ed25519-test", "x": "AAAA"}]})
            elif self.path == "/api/cage/proof-status":
                self._send_json(200, {"no_direct_bind_proven": True, "reachable_states": 34})
            elif self.path == "/api/cage/policy-version":
                self._send_json(200, {"policy_version_id": "0123456789abcdef"})
            elif self.path == "/api/cage/approvals/pending":
                if not self._require_operator():
                    return
                self._send_json(200, {"pending_count": len(state.pending_holds), "approvals": list(state.pending_holds.values())})
            else:
                self._send_json(404, {"error": "NOT_FOUND"})

        def do_POST(self) -> None:  # noqa: N802
            body = self._read_json()
            if self.path == "/api/cage/validate-action":
                action = body["action_name"]
                digest = hashlib.sha256(f"{action}:{json.dumps(body.get('parameters', {}), sort_keys=True)}".encode()).hexdigest()
                if action == "forbidden_drop":
                    self._send_json(200, {
                        "verdict": {"Deny": {"reason": "CEDAR_FORBID_VIOLATION", "proof_hash": "f" * 64}},
                        "seal": None,
                        "policy_version_id": "0123456789abcdef",
                        "action_digest": digest,
                        "audit_record_hash": "d" * 64,
                    })
                    return
                conf = float(body.get("confidence_score", 0.99))
                if conf < 0.95:
                    approved_ids: List[str] = (
                        body.get("execution_profile", {})
                        .get("PostHitl", {})
                        .get("approved_holds", [])
                    )
                    redeemed = None
                    for aid in approved_ids:
                        rec = state.approved_holds.get(aid)
                        if rec and rec["action_digest"] == digest and rec["status"] == "APPROVED":
                            rec["status"] = "REDEEMED"
                            redeemed = rec
                            break
                    if not redeemed:
                        aid = f"hitl_{len(state.pending_holds) + 1:032x}"
                        state.pending_holds[aid] = {
                            "approval_id": aid,
                            "action_name": action,
                            "action_digest": digest,
                            "status": "PENDING",
                        }
                        self._send_json(200, {
                            "verdict": {"RequireApproval": {"reason": "SR 26-2 hold", "approval_token": aid}},
                            "seal": None,
                            "policy_version_id": "0123456789abcdef",
                            "action_digest": digest,
                            "audit_record_hash": "h" * 64,
                        })
                        return
                seal = state.issue_seal(digest)
                self._send_json(200, {
                    "verdict": "Allow",
                    "seal": seal,
                    "policy_version_id": "0123456789abcdef",
                    "action_digest": digest,
                    "audit_record_hash": "a" * 64,
                })
            elif self.path == "/api/cage/consume-seal":
                seal = body.get("seal", {})
                exp = body.get("expected_action_digest")
                sid = seal.get("seal_id", "")
                if exp and seal.get("action_digest") != exp:
                    self._send_json(403, {"error": "ACTION_DIGEST_MISMATCH"})
                    return
                if sid in state.consumed_seals:
                    self._send_json(409, {"error": "SEAL_ALREADY_CONSUMED"})
                    return
                state.consumed_seals.add(sid)
                self._send_json(200, {"status": "CONSUMED", "seal_id": sid})
            elif self.path.startswith("/api/cage/approvals/") and self.path.endswith("/approve"):
                if not self._require_operator():
                    return
                aid = self.path[len("/api/cage/approvals/") : -len("/approve")]
                rec = state.pending_holds.pop(aid, None)
                if not rec:
                    self._send_json(404, {"error": "UNKNOWN_HOLD"})
                    return
                rec["status"] = "APPROVED"
                state.approved_holds[aid] = rec
                self._send_json(200, {"status": "APPROVED", "approval": rec})
            elif self.path.startswith("/api/cage/approvals/") and self.path.endswith("/reject"):
                if not self._require_operator():
                    return
                aid = self.path[len("/api/cage/approvals/") : -len("/reject")]
                rec = state.pending_holds.pop(aid, None)
                if not rec:
                    self._send_json(404, {"error": "UNKNOWN_HOLD"})
                    return
                rec["status"] = "REJECTED"
                self._send_json(200, {"status": "REJECTED", "approval": rec})
            else:
                self._send_json(404, {"error": "NOT_FOUND"})

    return Handler


class OctopusCageClientTests(unittest.TestCase):
    def setUp(self) -> None:
        self.state = _MockCageState()
        self.server = HTTPServer(("127.0.0.1", 0), _make_handler(self.state))
        self.port = self.server.server_port
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base_url = f"http://127.0.0.1:{self.port}"

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    def test_allow_deny_hitl_and_wrappers_end_to_end(self) -> None:
        client = CageClient(self.base_url, operator_token=self.state.operator_token)
        unauth_client = CageClient(self.base_url)

        self.assertIn("keys", client.fetch_jwks())
        self.assertTrue(client.proof_status()["no_direct_bind_proven"])
        self.assertEqual(client.policy_version()["policy_version_id"], "0123456789abcdef")

        # 1. @cage_guard allows benign tool (including non-JSON-serializable Path kwarg)
        calls: List[str] = []

        @cage_guard(client, action_name="read_file")
        def read_file(path: Path) -> str:
            calls.append(str(path))
            return f"ok:{path.name}"

        self.assertEqual(read_file(path=Path("src/lib.rs")), "ok:lib.rs")
        self.assertEqual(len(calls), 1)
        self.assertEqual(len(self.state.consumed_seals), 1)

        # 2. @cage_guard fails closed on Deny and never invokes underlying tool
        @cage_guard(client, action_name="forbidden_drop")
        def forbidden_drop() -> str:
            calls.append("SHOULD_NOT_RUN")
            return "bad"

        with self.assertRaises(CageDeniedError) as ctx:
            forbidden_drop()
        self.assertEqual(ctx.exception.audit_record_hash, "d" * 64)
        self.assertNotIn("SHOULD_NOT_RUN", calls)

        # 3. HITL RequireApproval -> unauth blocked -> operator approve -> PostHitl redeem -> replay rejected
        with self.assertRaises(PermissionError):
            unauth_client.list_pending_approvals()

        hold_dec = client.validate_action(
            "wire_funds", "agent-1", "acct/1", {"amount": 500}, confidence_score=0.80
        )
        self.assertEqual(hold_dec.verdict, "RequireApproval")
        aid = hold_dec.raw["verdict"]["RequireApproval"]["approval_token"]
        self.assertEqual(client.list_pending_approvals()["pending_count"], 1)
        client.approve_hold(aid, operator_id="sec-op")

        redeemed = client.validate_action(
            "wire_funds",
            "agent-1",
            "acct/1",
            {"amount": 500},
            confidence_score=0.80,
            approved_holds=[aid],
        )
        self.assertEqual(redeemed.verdict, "Allow")
        assert redeemed.seal is not None
        client.consume_seal(redeemed.seal, expected_action_digest=redeemed.action_digest)
        with self.assertRaises(RuntimeError):
            client.consume_seal(redeemed.seal, expected_action_digest=redeemed.action_digest)

        # 4. LangChain, OpenAI, MCP wrappers
        class DummyLcTool:
            name = "lc_search"

            def _run(self, query: str) -> str:
                return f"lc:{query}"

        lc = wrap_langchain_tool(DummyLcTool(), client)
        self.assertEqual(lc._run("rust"), "lc:rust")

        oa = wrap_openai_tool(lambda x: f"oa:{x}", client, name="oa_fn")
        self.assertEqual(oa("hi"), "oa:hi")

        mcp = wrap_mcp_handler(lambda args: {"echo": args["k"]}, client, tool_name="mcp_echo")
        self.assertEqual(mcp({"k": 1}), {"echo": 1})

        # 5. Wrapper raises CageHoldRequiredError on RequireApproval
        class HoldTool:
            name = "hold_tool"

            def _run(self) -> str:
                return "never"

        with self.assertRaises(CageHoldRequiredError):
            from octopus_cage_client.wrappers import _enforce_and_consume

            _enforce_and_consume(client, "hold_tool", "p", "r", {}, confidence_score=0.80)


if __name__ == "__main__":
    unittest.main()
