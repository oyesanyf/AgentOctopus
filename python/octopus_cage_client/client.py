"""Pure-stdlib HTTP client for AgentOctopus CAGE Governance Substrate endpoints."""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any, Dict, List, Optional


class CageDeniedError(RuntimeError):
    """Raised when CAGE denies or defers an action (fail-closed)."""

    def __init__(self, verdict: str, reason: str, audit_record_hash: str = "") -> None:
        super().__init__(f"CAGE {verdict}: {reason}")
        self.verdict = verdict
        self.reason = reason
        self.audit_record_hash = audit_record_hash


class CageHoldRequiredError(CageDeniedError):
    """Raised when CAGE requires operator HITL approval before execution."""

    def __init__(self, reason: str, approval_token: str, audit_record_hash: str = "") -> None:
        super().__init__("REQUIRE_APPROVAL", reason, audit_record_hash)
        self.approval_token = approval_token


@dataclass(frozen=True)
class CageDecision:
    verdict: str
    seal: Optional[Dict[str, Any]]
    policy_version_id: str
    action_digest: str
    audit_record_hash: str
    raw: Dict[str, Any]


class CageClient:
    """Zero-dependency client for AgentOctopus loopback CAGE governance APIs."""

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:8080",
        operator_token: Optional[str] = None,
        timeout_secs: float = 10.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.operator_token = operator_token
        self.timeout_secs = timeout_secs

    def _request_json(
        self,
        method: str,
        path: str,
        payload: Optional[Dict[str, Any]] = None,
        require_auth: bool = False,
    ) -> Dict[str, Any]:
        url = f"{self.base_url}{path}"
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if self.operator_token:
            headers["X-Octopus-Token"] = self.operator_token
        elif require_auth:
            raise PermissionError(f"Endpoint {path} requires operator_token")
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_secs) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            try:
                body = exc.read().decode("utf-8", errors="replace")
            finally:
                exc.close()
            raise RuntimeError(f"HTTP {exc.code} on {method} {path}: {body}") from exc

    def fetch_jwks(self) -> Dict[str, Any]:
        return self._request_json("GET", "/.well-known/jwks.json")

    def proof_status(self) -> Dict[str, Any]:
        return self._request_json("GET", "/api/cage/proof-status")

    def policy_version(self) -> Dict[str, Any]:
        return self._request_json("GET", "/api/cage/policy-version")

    def validate_action(
        self,
        action_name: str,
        principal: str,
        resource: str,
        parameters: Optional[Dict[str, Any]] = None,
        caller_authority: int = 1,
        confidence_score: float = 0.99,
        consensus_score: float = 0.95,
        fuel_cost: float = 1.0,
        approved_holds: Optional[List[str]] = None,
    ) -> CageDecision:
        body: Dict[str, Any] = {
            "action_name": action_name,
            "principal": principal,
            "resource": resource,
            "parameters": parameters or {},
            "caller_authority": caller_authority,
            "confidence_score": confidence_score,
            "consensus_score": consensus_score,
            "fuel_cost": fuel_cost,
        }
        if approved_holds:
            body["execution_profile"] = {"PostHitl": {"approved_holds": approved_holds}}
        raw = self._request_json("POST", "/api/cage/validate-action", body)
        verdict_obj = raw.get("verdict")
        if isinstance(verdict_obj, str):
            verdict_name = verdict_obj
        elif isinstance(verdict_obj, dict) and verdict_obj:
            verdict_name = next(iter(verdict_obj.keys()))
        else:
            verdict_name = "Deny"
        return CageDecision(
            verdict=verdict_name,
            seal=raw.get("seal"),
            policy_version_id=raw.get("policy_version_id", ""),
            action_digest=raw.get("action_digest", ""),
            audit_record_hash=raw.get("audit_record_hash", ""),
            raw=raw,
        )

    def consume_seal(
        self,
        seal: Dict[str, Any],
        expected_action_digest: Optional[str] = None,
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {"seal": seal}
        if expected_action_digest:
            payload["expected_action_digest"] = expected_action_digest
        return self._request_json("POST", "/api/cage/consume-seal", payload)

    def list_pending_approvals(self) -> Dict[str, Any]:
        return self._request_json("GET", "/api/cage/approvals/pending", require_auth=True)

    def approve_hold(
        self, approval_id: str, operator_id: str = "operator", note: Optional[str] = None
    ) -> Dict[str, Any]:
        return self._request_json(
            "POST",
            f"/api/cage/approvals/{approval_id}/approve",
            {"operator_id": operator_id, "note": note},
            require_auth=True,
        )

    def reject_hold(
        self, approval_id: str, operator_id: str = "operator", note: Optional[str] = None
    ) -> Dict[str, Any]:
        return self._request_json(
            "POST",
            f"/api/cage/approvals/{approval_id}/reject",
            {"operator_id": operator_id, "note": note},
            require_auth=True,
        )
