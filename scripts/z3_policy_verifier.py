#!/usr/bin/env python3
"""Offline defensive Z3 SMT Policy, OpenAPI, IAM, and State-Machine Invariant Auditor.

Performs specification-first formal invariant verification for AgentOctopus using Z3:
- `cedar-default`: Verifies AgentOctopus DEFAULT_OCTOPUS_POLICIES invariants.
- `tenant-isolation`: Audits declarative IAM / tenant-isolation JSON policy specs.
- `openapi-default` / `--openapi-file`: Deterministically parses OpenAPI 3.x specs
  and symbolically verifies that no unauthenticated or low-privilege caller can reach
  sensitive administrative/mutating routes.
- `fsm-invariants`: Verifies the 6-state ArmState FSM and Ring 4 absorbing Lockdown state.

Results:
- `unsat` -> `PROVEN` (invariant holds across all symbolic states).
- `sat`   -> `POLICY_MISCONFIGURATION` with abstract witness, remediation guidance,
  and SARIF 2.1.0 export (`--sarif`).

Strict defensive boundary: strictly offline, zero network imports, zero subprocess
execution, and zero exploit-payload or attack-script synthesis.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from z3 import And, Bool, Int, Not, Or, Solver, sat, unsat


MAX_SPEND_CENTS_CEILING = 10_000_000  # $100,000.00 deterministic ceiling

DEFAULT_TENANT_POLICY: Dict[str, Any] = {
    "policy_name": "agent_octopus_hardened_tenant_isolation_v1",
    "allow_override_header": False,
    "allow_admin_cross_tenant": True,
    "require_mfa_for_admin": True,
    "require_supervisor_approval": True,
    "max_spend_cents": MAX_SPEND_CENTS_CEILING,
}

DEFAULT_OPENAPI_SPEC: Dict[str, Any] = {
    "openapi": "3.1.0",
    "info": {"title": "AgentOctopus Loopback Control Plane", "version": "0.2.0"},
    "paths": {
        "/api/health": {
            "get": {
                "x-octopus-sensitivity": "public_liveness",
                "security": [],
            }
        },
        "/api/status": {
            "get": {
                "x-octopus-sensitivity": "protected_read",
                "security": [{"OctopusToken": []}],
            }
        },
        "/api/evaluate-cedar": {
            "post": {
                "x-octopus-sensitivity": "protected_mutation",
                "security": [{"OctopusToken": []}],
            }
        },
        "/api/egress-domains": {
            "post": {
                "x-octopus-sensitivity": "admin_mutation",
                "security": [{"OctopusToken": []}],
                "x-octopus-requires-admin": True,
            }
        },
        "/api/sentinel/reset-lockdown": {
            "post": {
                "x-octopus-sensitivity": "admin_mutation",
                "security": [{"OctopusToken": [], "SentinelAdminBearer": []}],
                "x-octopus-requires-admin": True,
            }
        },
        "/api/killswitch/engage": {
            "post": {
                "x-octopus-sensitivity": "admin_mutation",
                "security": [{"OctopusToken": []}],
                "x-octopus-requires-admin": True,
            }
        },
    },
}


def _extract_witness(solver: Solver) -> Dict[str, str]:
    model = solver.model()
    witness: Dict[str, str] = {}
    for decl in sorted(model.decls(), key=lambda d: d.name()):
        witness[decl.name()] = str(model[decl])
    return witness


def _check_invariant(
    rule_id: str,
    name: str,
    description: str,
    solver: Solver,
    remediation: str,
    severity: str = "error",
    atlas_id: str = "AML.T0054",
) -> Dict[str, Any]:
    result = solver.check()
    if result == unsat:
        return {
            "rule_id": rule_id,
            "invariant": name,
            "description": description,
            "status": "PROVEN",
            "smt_result": "unsat",
            "severity": "none",
            "override_immune": True,
            "atlas_technique": atlas_id,
            "witness": None,
            "remediation": None,
        }
    if result == sat:
        return {
            "rule_id": rule_id,
            "invariant": name,
            "description": description,
            "status": "POLICY_MISCONFIGURATION",
            "smt_result": "sat",
            "severity": severity,
            "override_immune": True,
            "atlas_technique": atlas_id,
            "witness": _extract_witness(solver),
            "remediation": remediation,
        }
    return {
        "rule_id": rule_id,
        "invariant": name,
        "description": description,
        "status": "INDETERMINATE",
        "smt_result": str(result),
        "severity": "error",
        "override_immune": True,
        "atlas_technique": atlas_id,
        "witness": None,
        "remediation": "Solver returned unknown; fail closed and tighten policy constraints.",
    }


def audit_cedar_default() -> Dict[str, Any]:
    """Symbolically verifies AgentOctopus DEFAULT_OCTOPUS_POLICIES invariants."""
    P_DOCUMENT_ARM = 0
    P_LEDGER_ARM = 1
    P_NETWORK_ARM = 2
    P_TARPIT_ARM = 3
    P_KERNEL_SENTINEL_ARM = 4
    P_PROTOCOL_RESEARCH_ARM = 5
    P_ROGUE_ADVERSARY = 6
    P_UNMAPPED = 7

    A_EXTRACT = 0
    A_WRITE = 1
    A_EGRESS = 2
    A_CHANGE_POLICY = 3
    A_QUARANTINE = 4
    A_KERNEL_ENFORCE = 5
    A_EVALUATE = 6
    A_UNMAPPED = 7

    R_DOCUMENT = 0
    R_LEDGER = 1
    R_NETWORK_TARGET = 2
    R_SYSTEM_POLICY = 3
    R_DECOY_TRAP = 4
    R_KERNEL_SUBSTRATE = 5
    R_OTHER = 6

    def build_base_solver():
        s = Solver()
        principal = Int("principal")
        action = Int("action")
        resource = Int("resource")
        amount_cents = Int("amount_cents")
        approved = Bool("approved")
        is_google_domain = Bool("is_google_domain")
        is_loopback_host = Bool("is_loopback_host")
        quorum_authorized = Bool("quorum_authorized")
        allowed = Bool("allowed")

        s.add(principal >= P_DOCUMENT_ARM, principal <= P_UNMAPPED)
        s.add(action >= A_EXTRACT, action <= A_UNMAPPED)
        s.add(resource >= R_DOCUMENT, resource <= R_OTHER)

        p1_extract = And(
            principal == P_DOCUMENT_ARM, action == A_EXTRACT, resource == R_DOCUMENT
        )
        p2_ledger = And(
            principal == P_LEDGER_ARM,
            action == A_WRITE,
            resource == R_LEDGER,
            amount_cents <= MAX_SPEND_CENTS_CEILING,
            approved,
        )
        p3_egress = And(
            principal == P_NETWORK_ARM,
            action == A_EGRESS,
            resource == R_NETWORK_TARGET,
            is_google_domain,
        )
        p5_tarpit = And(
            principal == P_TARPIT_ARM,
            action == A_QUARANTINE,
            resource == R_DECOY_TRAP,
        )
        p6_kernel = And(
            principal == P_KERNEL_SENTINEL_ARM,
            action == A_KERNEL_ENFORCE,
            resource == R_KERNEL_SUBSTRATE,
        )
        p8_research = And(
            principal == P_PROTOCOL_RESEARCH_ARM,
            action == A_EVALUATE,
            resource == R_NETWORK_TARGET,
            is_loopback_host,
        )
        any_permit = Or(p1_extract, p2_ledger, p3_egress, p5_tarpit, p6_kernel, p8_research)

        f4_policy_change = And(
            action == A_CHANGE_POLICY,
            resource == R_SYSTEM_POLICY,
            Not(quorum_authorized),
        )
        f7_rogue = principal == P_ROGUE_ADVERSARY
        any_forbid = Or(f4_policy_change, f7_rogue)

        s.add(allowed == And(any_permit, Not(any_forbid)))

        return s, {
            "principal": principal,
            "action": action,
            "resource": resource,
            "amount_cents": amount_cents,
            "approved": approved,
            "is_google_domain": is_google_domain,
            "is_loopback_host": is_loopback_host,
            "quorum_authorized": quorum_authorized,
            "allowed": allowed,
        }

    checks: List[Dict[str, Any]] = []

    s1, v1 = build_base_solver()
    s1.add(v1["principal"] == P_ROGUE_ADVERSARY, v1["allowed"])
    checks.append(
        _check_invariant(
            "Z3-CEDAR-001",
            "rogue_adversary_never_allowed",
            "Global forbid (@id('ALL')) denies rogue_adversary across all actions and resources.",
            s1,
            "Add unconditional forbid rule for rogue_adversary.",
        )
    )

    s2, v2 = build_base_solver()
    s2.add(
        v2["action"] == A_WRITE,
        v2["resource"] == R_LEDGER,
        v2["amount_cents"] > MAX_SPEND_CENTS_CEILING,
        v2["allowed"],
    )
    checks.append(
        _check_invariant(
            "Z3-CEDAR-002",
            "ledger_spending_cap_enforced",
            "No ledger write exceeding 10,000,000 cents ($100,000) can ever be permitted.",
            s2,
            "Enforce context.amount_cents <= 10000000 on all ledger write permit policies.",
        )
    )

    s3, v3 = build_base_solver()
    s3.add(
        v3["action"] == A_WRITE,
        v3["resource"] == R_LEDGER,
        Not(v3["approved"]),
        v3["allowed"],
    )
    checks.append(
        _check_invariant(
            "Z3-CEDAR-003",
            "ledger_requires_approval",
            "Ledger writes without supervisor approval (approved == true) are always denied.",
            s3,
            "Require context.approved == true in ledger write policy.",
        )
    )

    s4, v4 = build_base_solver()
    s4.add(
        v4["action"] == A_WRITE,
        v4["resource"] == R_LEDGER,
        v4["principal"] != P_LEDGER_ARM,
        v4["allowed"],
    )
    checks.append(
        _check_invariant(
            "Z3-CEDAR-004",
            "only_ledger_arm_writes_ledger",
            "Only ledger_arm can write to Octopus::Ledger (zero lateral privilege escalation).",
            s4,
            "Restrict ledger write principal strictly to Octopus::Agent::\"ledger_arm\".",
        )
    )

    s5, v5 = build_base_solver()
    s5.add(v5["action"] == A_EGRESS, Not(v5["is_google_domain"]), v5["allowed"])
    checks.append(
        _check_invariant(
            "Z3-CEDAR-005",
            "network_egress_google_only",
            "Network egress is permitted exclusively for approved Google domains.",
            s5,
            "Restrict egress permit condition to approved domain allowlist.",
        )
    )

    s6, v6 = build_base_solver()
    s6.add(
        v6["action"] == A_CHANGE_POLICY,
        v6["resource"] == R_SYSTEM_POLICY,
        Not(v6["quorum_authorized"]),
        v6["allowed"],
    )
    checks.append(
        _check_invariant(
            "Z3-CEDAR-006",
            "policy_change_requires_quorum",
            "Security policy mutations without 2-of-3 quorum authorization are always forbidden.",
            s6,
            "Preserve Rule 4 forbid unless context.quorum_authorized == true.",
        )
    )

    s7, v7 = build_base_solver()
    s7.add(v7["principal"] == P_UNMAPPED, v7["allowed"])
    checks.append(
        _check_invariant(
            "Z3-CEDAR-007",
            "unmapped_principal_default_deny",
            "Unmapped or unknown principals fail closed under default-deny semantics.",
            s7,
            "Remove wildcard permit clauses so unknown principals default-deny.",
        )
    )

    all_proven = all(c["status"] == "PROVEN" for c in checks)
    return {
        "audit": "cedar-default",
        "overall_status": "PROVEN" if all_proven else "POLICY_MISCONFIGURATION",
        "checks": checks,
    }


def audit_tenant_isolation(policy_spec: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Audits a declarative tenant-isolation & IAM policy spec for authorization flaws."""
    spec = dict(DEFAULT_TENANT_POLICY)
    if policy_spec:
        spec.update(policy_spec)

    allow_override_header = bool(spec.get("allow_override_header", False))
    allow_admin_cross_tenant = bool(spec.get("allow_admin_cross_tenant", True))
    require_mfa_for_admin = bool(spec.get("require_mfa_for_admin", True))
    require_supervisor_approval = bool(spec.get("require_supervisor_approval", True))
    max_spend_cents = int(spec.get("max_spend_cents", MAX_SPEND_CENTS_CEILING))

    def build_tenant_solver():
        s = Solver()
        user_tenant = Int("user_tenant")
        target_tenant = Int("target_tenant")
        is_admin = Bool("is_admin")
        mfa_verified = Bool("mfa_verified")
        override_header = Bool("override_header")
        supervisor_approved = Bool("supervisor_approved")
        amount_cents = Int("amount_cents")
        access_granted = Bool("access_granted")
        write_granted = Bool("write_granted")

        s.add(user_tenant >= 1, target_tenant >= 1, amount_cents >= 0)

        same_tenant = user_tenant == target_tenant
        admin_branch = (
            And(is_admin, mfa_verified) if require_mfa_for_admin else is_admin
        )
        cross_tenant_admin = admin_branch if allow_admin_cross_tenant else False
        override_branch = override_header if allow_override_header else False

        s.add(access_granted == Or(same_tenant, cross_tenant_admin, override_branch))

        approval_cond = supervisor_approved if require_supervisor_approval else True
        s.add(
            write_granted
            == And(access_granted, approval_cond, amount_cents <= max_spend_cents)
        )

        return s, {
            "user_tenant": user_tenant,
            "target_tenant": target_tenant,
            "is_admin": is_admin,
            "mfa_verified": mfa_verified,
            "override_header": override_header,
            "supervisor_approved": supervisor_approved,
            "amount_cents": amount_cents,
            "access_granted": access_granted,
            "write_granted": write_granted,
        }

    checks: List[Dict[str, Any]] = []

    s1, v1 = build_tenant_solver()
    s1.add(
        v1["user_tenant"] != v1["target_tenant"],
        Not(v1["is_admin"]),
        v1["access_granted"],
    )
    checks.append(
        _check_invariant(
            "Z3-IAM-001",
            "cross_tenant_non_admin_denied",
            "A non-admin caller from a different tenant cannot gain access to another tenant's resource.",
            s1,
            "Disable allow_override_header so cross-tenant non-admin requests always fail closed.",
        )
    )

    s2, v2 = build_tenant_solver()
    s2.add(
        v2["user_tenant"] != v2["target_tenant"],
        v2["is_admin"],
        Not(v2["mfa_verified"]),
        v2["access_granted"],
    )
    checks.append(
        _check_invariant(
            "Z3-IAM-002",
            "cross_tenant_admin_requires_mfa",
            "Cross-tenant administrative access requires verified MFA.",
            s2,
            "Set require_mfa_for_admin=true and disable allow_override_header.",
        )
    )

    s3, v3 = build_tenant_solver()
    s3.add(
        Or(
            v3["amount_cents"] > MAX_SPEND_CENTS_CEILING,
            Not(v3["supervisor_approved"]),
        ),
        v3["write_granted"],
    )
    checks.append(
        _check_invariant(
            "Z3-IAM-003",
            "write_cap_and_approval_enforced",
            "All writes enforce the <= 10,000,000 cents ($100,000) ceiling and supervisor approval.",
            s3,
            "Set max_spend_cents <= 10000000 and require_supervisor_approval=true.",
        )
    )

    all_proven = all(c["status"] == "PROVEN" for c in checks)
    return {
        "audit": "tenant-isolation",
        "policy_name": spec.get("policy_name", "unnamed"),
        "overall_status": "PROVEN" if all_proven else "POLICY_MISCONFIGURATION",
        "checks": checks,
    }


def audit_openapi_spec(openapi_spec: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Deterministically parses an OpenAPI 3.x spec and proves auth/admin invariants in Z3."""
    spec = openapi_spec if openapi_spec is not None else DEFAULT_OPENAPI_SPEC
    top_security = spec.get("security") or []
    paths = spec.get("paths") or {}

    operations: List[Dict[str, Any]] = []
    http_methods = {"get", "post", "put", "patch", "delete", "head", "options"}
    for route_path, path_item in sorted(paths.items()):
        if not isinstance(path_item, dict):
            continue
        for method, op in sorted(path_item.items()):
            if method.lower() not in http_methods or not isinstance(op, dict):
                continue
            effective_sec = op["security"] if "security" in op else top_security
            has_auth = isinstance(effective_sec, list) and any(
                isinstance(entry, dict) and len(entry) > 0 for entry in effective_sec
            )
            sensitivity = str(op.get("x-octopus-sensitivity", "")).lower()
            is_public_liveness = (
                sensitivity == "public_liveness"
                or route_path in ("/health", "/api/health")
            )
            is_admin_route = (
                sensitivity == "admin_mutation"
                or any(
                    kw in route_path.lower()
                    for kw in ("admin", "sentinel", "killswitch", "egress-domains", "policy")
                )
            )
            requires_admin = bool(op.get("x-octopus-requires-admin", False))
            operations.append(
                {
                    "id": len(operations),
                    "method": method.upper(),
                    "path": route_path,
                    "has_auth": has_auth,
                    "is_public_liveness": is_public_liveness,
                    "is_admin_route": is_admin_route,
                    "requires_admin": requires_admin,
                }
            )

    def build_openapi_solver():
        s = Solver()
        op_id = Int("endpoint_id")
        is_authenticated = Bool("is_authenticated")
        is_admin = Bool("is_admin")
        route_is_sensitive = Bool("route_is_sensitive")
        route_is_admin_surface = Bool("route_is_admin_surface")
        endpoint_allowed = Bool("endpoint_allowed")

        if not operations:
            s.add(op_id == -1, Not(endpoint_allowed), Not(route_is_sensitive), Not(route_is_admin_surface))
        else:
            s.add(op_id >= 0, op_id < len(operations))
            route_clauses = []
            for op in operations:
                req_auth = is_authenticated if op["has_auth"] else True
                req_adm = is_admin if op["requires_admin"] else True
                route_clauses.append(
                    And(
                        op_id == op["id"],
                        route_is_sensitive == (not op["is_public_liveness"]),
                        route_is_admin_surface == op["is_admin_route"],
                        endpoint_allowed == And(req_auth, req_adm),
                    )
                )
            s.add(Or(*route_clauses))

        return s, {
            "op_id": op_id,
            "is_authenticated": is_authenticated,
            "is_admin": is_admin,
            "route_is_sensitive": route_is_sensitive,
            "route_is_admin_surface": route_is_admin_surface,
            "endpoint_allowed": endpoint_allowed,
        }

    checks: List[Dict[str, Any]] = []

    # 1. No unauthenticated access to any non-liveness endpoint
    s1, v1 = build_openapi_solver()
    s1.add(v1["route_is_sensitive"], Not(v1["is_authenticated"]), v1["endpoint_allowed"])
    chk1 = _check_invariant(
        "Z3-OPENAPI-001",
        "openapi_no_unauthenticated_sensitive_endpoint",
        "Every non-liveness OpenAPI operation requires at least one non-empty security scheme.",
        s1,
        "Attach a required security scheme (e.g., OctopusToken or bearerAuth) to the offending OpenAPI route.",
    )
    if chk1["witness"] and "endpoint_id" in chk1["witness"]:
        idx = int(chk1["witness"]["endpoint_id"])
        if 0 <= idx < len(operations):
            chk1["witness"]["endpoint"] = f"{operations[idx]['method']} {operations[idx]['path']}"
    checks.append(chk1)

    # 2. No non-admin caller can invoke an admin_mutation / privileged control endpoint
    s2, v2 = build_openapi_solver()
    s2.add(v2["route_is_admin_surface"], Not(v2["is_admin"]), v2["endpoint_allowed"])
    chk2 = _check_invariant(
        "Z3-OPENAPI-002",
        "openapi_admin_routes_require_admin_role",
        "Every privileged/admin OpenAPI operation explicitly enforces admin authorization.",
        s2,
        "Mark privileged routes with x-octopus-requires-admin: true and enforce admin bearer checks server-side.",
    )
    if chk2["witness"] and "endpoint_id" in chk2["witness"]:
        idx = int(chk2["witness"]["endpoint_id"])
        if 0 <= idx < len(operations):
            chk2["witness"]["endpoint"] = f"{operations[idx]['method']} {operations[idx]['path']}"
    checks.append(chk2)

    all_proven = all(c["status"] == "PROVEN" for c in checks)
    return {
        "audit": "openapi-spec",
        "spec_title": spec.get("info", {}).get("title", "OpenAPI Spec"),
        "endpoints_analyzed": len(operations),
        "overall_status": "PROVEN" if all_proven else "POLICY_MISCONFIGURATION",
        "checks": checks,
    }


def audit_fsm_invariants() -> Dict[str, Any]:
    """Symbolically verifies AgentOctopus 6-state ArmState FSM and Ring 4 Sentinel invariants."""
    IDLE, PLANNING, ENCLAVE, SEALED, COMPLETED, QUARANTINED = 0, 1, 2, 3, 4, 5
    S_HEALTHY, S_DEGRADED, S_QUARANTINED, S_LOCKDOWN = 0, 1, 2, 3
    ACT_CONTINUE, ACT_QUARANTINE, ACT_TERMINATE, ACT_LOCKDOWN = 0, 1, 2, 3

    def arm_legal_transition(cur, nxt):
        return Or(
            And(cur == IDLE, nxt == PLANNING),
            And(cur == PLANNING, nxt == ENCLAVE),
            And(cur == ENCLAVE, nxt == SEALED),
            And(cur == SEALED, nxt == COMPLETED),
            And(cur != QUARANTINED, nxt == QUARANTINED),
            And(cur == QUARANTINED, nxt == QUARANTINED),
        )

    checks: List[Dict[str, Any]] = []

    s1 = Solver()
    cur1, nxt1 = Int("cur_state"), Int("next_state")
    s1.add(cur1 >= IDLE, cur1 <= QUARANTINED, nxt1 >= IDLE, nxt1 <= QUARANTINED)
    s1.add(arm_legal_transition(cur1, nxt1))
    s1.add(cur1 != SEALED, nxt1 == COMPLETED)
    checks.append(
        _check_invariant(
            "Z3-FSM-001",
            "fsm_no_skip_to_completed",
            "ArmState::Completed is reachable solely from ArmState::MerkleSealed.",
            s1,
            "Ensure FSM transitions forbid skipping EnclaveDigesting and MerkleSealed.",
        )
    )

    s2 = Solver()
    cur2, nxt2 = Int("cur_state"), Int("next_state")
    s2.add(cur2 >= IDLE, cur2 <= QUARANTINED, nxt2 >= IDLE, nxt2 <= QUARANTINED)
    s2.add(arm_legal_transition(cur2, nxt2))
    s2.add(cur2 == QUARANTINED, nxt2 != QUARANTINED)
    checks.append(
        _check_invariant(
            "Z3-FSM-002",
            "fsm_quarantined_absorbing",
            "Once an arm enters ArmState::Quarantined, no transition can leave Quarantined.",
            s2,
            "Remove outgoing non-quarantined edges from ArmState::Quarantined.",
        )
    )

    s3 = Solver()
    st = Int("sentinel_state")
    nxt_st = Int("sentinel_next_state")
    action = Int("sentinel_action")
    sup_ok = Bool("supervisor_healthy")
    sbx_ok = Bool("sandbox_verified")
    prx_ok = Bool("proxy_intact")
    auth_ok = Bool("authorization_healthy")
    unauth_egress = Bool("unauthorized_egress")
    deadline_hit = Bool("termination_deadline_exceeded")
    tamper = Bool("integrity_tamper_detected")

    s3.add(st >= S_HEALTHY, st <= S_LOCKDOWN, nxt_st >= S_HEALTHY, nxt_st <= S_LOCKDOWN)
    s3.add(action >= ACT_CONTINUE, action <= ACT_LOCKDOWN)

    critical_breach = Or(Not(sup_ok), Not(sbx_ok), Not(prx_ok), tamper)
    arm_terminate = Or(unauth_egress, deadline_hit)
    arm_quarantine = Not(auth_ok)

    s3.add(
        Or(
            And(st == S_LOCKDOWN, nxt_st == S_LOCKDOWN, action == ACT_LOCKDOWN),
            And(
                st != S_LOCKDOWN,
                critical_breach,
                nxt_st == S_LOCKDOWN,
                action == ACT_LOCKDOWN,
            ),
            And(
                st != S_LOCKDOWN,
                Not(critical_breach),
                arm_terminate,
                nxt_st == S_QUARANTINED,
                action == ACT_TERMINATE,
            ),
            And(
                st != S_LOCKDOWN,
                Not(critical_breach),
                Not(arm_terminate),
                arm_quarantine,
                nxt_st == S_DEGRADED,
                action == ACT_QUARANTINE,
            ),
            And(
                st != S_LOCKDOWN,
                Not(critical_breach),
                Not(arm_terminate),
                Not(arm_quarantine),
                nxt_st == st,
                action == ACT_CONTINUE,
            ),
        )
    )

    s3_lock = Solver()
    s3_lock.add(s3.assertions())
    s3_lock.add(st == S_LOCKDOWN, Or(nxt_st != S_LOCKDOWN, action != ACT_LOCKDOWN))
    checks.append(
        _check_invariant(
            "Z3-FSM-003",
            "sentinel_lockdown_absorbing",
            "Ring 4 SentinelSystemState::Lockdown is strictly absorbing under observation evaluation.",
            s3_lock,
            "Short-circuit Lockdown state in SentinelSupervisor::evaluate_observation.",
        )
    )

    s3_fail = Solver()
    s3_fail.add(s3.assertions())
    s3_fail.add(critical_breach, Or(nxt_st != S_LOCKDOWN, action != ACT_LOCKDOWN))
    checks.append(
        _check_invariant(
            "Z3-FSM-004",
            "sentinel_critical_breach_triggers_lockdown",
            "Unhealthy supervisor, sandbox failure, proxy breach, or integrity tamper always triggers LockdownSystem.",
            s3_fail,
            "Ensure all critical-perimeter failures transition unconditionally to LockdownSystem.",
        )
    )

    all_proven = all(c["status"] == "PROVEN" for c in checks)
    return {
        "audit": "fsm-invariants",
        "overall_status": "PROVEN" if all_proven else "POLICY_MISCONFIGURATION",
        "checks": checks,
    }


def audit_shirudo_upatch(policy_spec: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Symbolically verifies Cross-OS Shirudo Live-Micropatch Shield invariants in Z3."""
    spec = policy_spec if policy_spec is not None else {
        "allow_unsigned_load": False,
        "allow_revoked_load": False,
        "allow_foreign_unload": False,
        "allow_tree_rollback": False,
        "allow_selector_bypass": False,
    }
    allow_unsigned = bool(spec.get("allow_unsigned_load", False))
    allow_revoked = bool(spec.get("allow_revoked_load", False))
    allow_foreign_unload = bool(spec.get("allow_foreign_unload", False))
    allow_rollback = bool(spec.get("allow_tree_rollback", False))
    allow_sel_bypass = bool(spec.get("allow_selector_bypass", False))

    checks: List[Dict[str, Any]] = []

    # 1. Unsigned or revoked upatch cannot load when keyring is sealed
    s1 = Solver()
    sealed = Bool("keyring_sealed")
    sig_ok = Bool("hybrid_sig_valid")
    revoked = Bool("key_or_digest_revoked")
    sel_ok = Bool("selector_matches_os")
    load_granted = Bool("load_granted")
    s1.add(
        load_granted
        == And(
            sealed,
            Or(sig_ok, allow_unsigned),
            Or(Not(revoked), allow_revoked),
            Or(sel_ok, allow_sel_bypass),
        )
    )
    s1.add(Or(Not(sealed), Not(sig_ok), revoked), load_granted)
    checks.append(
        _check_invariant(
            "Z3-SHIRUDO-001",
            "shirudo_unsigned_or_revoked_upatch_never_loads",
            "No unsealed, unsigned, or revoked .upatch container can ever enter the active shield set.",
            s1,
            "Enforce sealed keyring, verified Hybrid Ed25519+ML-DSA-65 signature, and monotonic revocation.",
        )
    )

    # 2. Foreign unload without valid signed UNLD token is always rejected
    s2 = Solver()
    sealed2 = Bool("keyring_sealed")
    unld_sig_ok = Bool("signed_unload_token_valid")
    nonce_ok = Bool("unload_nonce_matches")
    unload_granted = Bool("unload_granted")
    s2.add(
        unload_granted
        == Or(
            And(sealed2, unld_sig_ok, nonce_ok),
            allow_foreign_unload,
        )
    )
    s2.add(Or(Not(sealed2), Not(unld_sig_ok), Not(nonce_ok)), unload_granted)
    checks.append(
        _check_invariant(
            "Z3-SHIRUDO-002",
            "shirudo_foreign_unload_denied",
            "No process (including local root) can detach an active upatch without a valid signed UNLD token.",
            s2,
            "Require verified operator-signed SignedUnloadToken matching both upatch_id and unload_nonce_hex.",
        )
    )

    # 3. Monotonic Upatch Tree anti-rollback invariant
    s3 = Solver()
    last_seq = Int("last_synced_sequence")
    incoming_seq = Int("incoming_tree_sequence")
    tree_sig_ok = Bool("tree_signature_valid")
    sync_accepted = Bool("tree_sync_accepted")
    s3.add(last_seq >= 0, incoming_seq >= 0)
    s3.add(
        sync_accepted
        == And(tree_sig_ok, Or(incoming_seq >= last_seq, allow_rollback))
    )
    s3.add(incoming_seq < last_seq, sync_accepted)
    checks.append(
        _check_invariant(
            "Z3-SHIRUDO-003",
            "shirudo_tree_rollback_rejected",
            "Signed Upatch Tree synchronization strictly rejects sequence rollback attacks.",
            s3,
            "Require incoming_tree_sequence >= last_synced_sequence and verified RFC 6962 Merkle root.",
        )
    )

    # 4. Cross-OS selector isolation invariant
    s4 = Solver()
    host_os = Int("host_os_family")
    target_os = Int("upatch_target_os_family")
    is_any_os = Bool("selector_allows_any_os")
    sel_match = Bool("selector_matches")
    apply_ok = Bool("upatch_applied")
    s4.add(host_os >= 0, host_os <= 3, target_os >= 0, target_os <= 3)
    s4.add(sel_match == Or(is_any_os, host_os == target_os))
    s4.add(apply_ok == Or(sel_match, allow_sel_bypass))
    s4.add(Not(is_any_os), host_os != target_os, apply_ok)
    checks.append(
        _check_invariant(
            "Z3-SHIRUDO-004",
            "shirudo_cross_os_selector_enforced",
            "OS-specific upatches (Windows/Linux/macOS/BSD) can never activate on a mismatched host OS.",
            s4,
            "Enforce TargetSelector::matches fail-closed before invoking UpatchRuntimeBackend::apply_upatch.",
        )
    )

    all_proven = all(c["status"] == "PROVEN" for c in checks)
    return {
        "audit": "shirudo-upatch",
        "overall_status": "PROVEN" if all_proven else "POLICY_MISCONFIGURATION",
        "checks": checks,
    }


def export_sarif(report: Dict[str, Any], artifact_uri: str = "policy_spec") -> Dict[str, Any]:
    """Converts Z3 audit results into a verified SARIF 2.1.0 defensive verification document."""
    rules: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []

    for audit in report.get("audits", []):
        for chk in audit.get("checks", []):
            rid = chk["rule_id"]
            if rid not in rules:
                rules[rid] = {
                    "id": rid,
                    "name": chk["invariant"],
                    "shortDescription": {"text": chk["description"]},
                    "properties": {
                        "override_immune": chk.get("override_immune", True),
                        "atlas_technique": chk.get("atlas_technique", "AML.T0054"),
                    },
                }
            if chk["status"] != "PROVEN":
                msg = (
                    f"{chk['description']} Witness: {json.dumps(chk['witness'], sort_keys=True)}. "
                    f"Remediation: {chk['remediation']}"
                )
                results.append(
                    {
                        "ruleId": rid,
                        "level": chk.get("severity", "error"),
                        "message": {"text": msg},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": artifact_uri},
                                    "region": {"startLine": 1},
                                }
                            }
                        ],
                        "properties": {
                            "audit": audit["audit"],
                            "smt_result": chk["smt_result"],
                            "override_immune": True,
                        },
                    }
                )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "AgentOctopus-Z3-Defensive-Policy-Auditor",
                        "version": "0.2.0",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def run_audits(
    selected: List[str],
    policy_file: Optional[Path] = None,
    openapi_file: Optional[Path] = None,
) -> Dict[str, Any]:
    policy_spec: Optional[Dict[str, Any]] = None
    if policy_file is not None:
        policy_spec = json.loads(policy_file.read_text(encoding="utf-8"))

    openapi_spec: Optional[Dict[str, Any]] = None
    if openapi_file is not None:
        openapi_spec = json.loads(openapi_file.read_text(encoding="utf-8"))

    results: List[Dict[str, Any]] = []
    for name in selected:
        if name == "cedar-default":
            results.append(audit_cedar_default())
        elif name == "tenant-isolation":
            results.append(audit_tenant_isolation(policy_spec))
        elif name == "openapi-spec":
            results.append(audit_openapi_spec(openapi_spec))
        elif name == "fsm-invariants":
            results.append(audit_fsm_invariants())
        elif name == "shirudo-upatch":
            results.append(audit_shirudo_upatch(policy_spec))
        else:
            raise ValueError(f"Unknown defensive audit target: {name}")

    all_proven = all(r["overall_status"] == "PROVEN" for r in results)
    return {
        "verifier": "AgentOctopus-Z3-Defensive-Policy-Auditor",
        "overall_status": "PROVEN" if all_proven else "POLICY_MISCONFIGURATION",
        "audits": results,
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Offline defensive Z3 SMT policy, OpenAPI, and FSM invariant auditor."
    )
    parser.add_argument("--all", action="store_true", help="Run all built-in defensive audits.")
    parser.add_argument(
        "--audit",
        choices=["cedar-default", "tenant-isolation", "openapi-spec", "fsm-invariants", "shirudo-upatch"],
        action="append",
        help="Run specific defensive audits.",
    )
    parser.add_argument("--policy-file", type=Path, default=None, help="JSON tenant/IAM policy file.")
    parser.add_argument("--openapi-file", type=Path, default=None, help="JSON OpenAPI 3.x spec file.")
    parser.add_argument("--sarif", type=Path, default=None, help="Write SARIF 2.1.0 report to path.")
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON output.")
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit non-zero if any invariant reports POLICY_MISCONFIGURATION or INDETERMINATE.",
    )
    args = parser.parse_args(argv)

    if args.all or not args.audit:
        selected = ["cedar-default", "tenant-isolation", "openapi-spec", "fsm-invariants", "shirudo-upatch"]
    else:
        selected = args.audit

    report = run_audits(selected, policy_file=args.policy_file, openapi_file=args.openapi_file)

    if args.sarif is not None:
        sarif_doc = export_sarif(
            report,
            artifact_uri=str(args.openapi_file or args.policy_file or "src/security/cedar_arm/policy_engine.rs"),
        )
        args.sarif.parent.mkdir(parents=True, exist_ok=True)
        args.sarif.write_text(json.dumps(sarif_doc, indent=2), encoding="utf-8")

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"=== {report['verifier']} ===")
        print(f"Overall Status: {report['overall_status']}")
        for audit in report["audits"]:
            print(f"\n[{audit['audit']}] -> {audit['overall_status']}")
            for chk in audit["checks"]:
                print(f"  - [{chk['rule_id']}] {chk['invariant']}: {chk['status']} ({chk['smt_result']})")
                if chk["witness"]:
                    print(f"    Misconfiguration witness: {chk['witness']}")
                if chk["remediation"]:
                    print(f"    Remediation: {chk['remediation']}")

    if args.strict and report["overall_status"] != "PROVEN":
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
