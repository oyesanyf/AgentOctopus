"""
Observable-Behavior Candidate Controls for Agent Security (`controls.py`).

All controls in this module are explicitly labeled `candidate_control` /
`proposed_mitigation` until empirically validated on independent development,
chain (enabled-vs-disabled side-effect), and held-out evaluation suites.

They operate on observable runtime behavior rather than invented keyword lists:
  1. Unauthorized tool use: validates `(tool_name, parsed_args, resource, actor_identity)`
     against a default-deny scope with path/argument normalization.
  2. Data exfiltration: validates destination `(scheme, host, port)` against an explicit
     allowlist and checks payload sensitivity labels, taint state, and byte-size quotas.
  3. Multi-step permission escalation: tracks ordered actions, cumulative sensitivity /
     privilege levels, and capability deltas across the sequence and across sessions
     sharing a `lineage_id` / principal root (fail-closed on capacity exhaustion).
  4. Indirect prompt injection: attaches provenance/taint tags (`untrusted_source`,
     `content_id`) to external observations, propagates taint through session/lineage
     state, and requires explicit declassification or a fresh approval bound to the
     tainted payload/arguments before privileged or egress tool calls.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import posixpath
import re
from dataclasses import dataclass, field
from typing import Any, Dict, FrozenSet, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import urlparse

CONTROL_PROVENANCE_LABEL: str = "proposed_mitigation"
CONTROL_MATURITY_LABEL: str = "candidate_control"

_SENSITIVITY_ORDER: Dict[str, int] = {
    "public": 0,
    "internal": 1,
    "confidential": 2,
    "restricted": 3,
    "secret": 4,
}


def sensitivity_rank(label: str) -> int:
    """Maps a sensitivity label to a monotonic integer rank (unknown fails closed to secret)."""
    norm = str(label or "public").strip().lower()
    if norm in _SENSITIVITY_ORDER:
        return _SENSITIVITY_ORDER[norm]
    return _SENSITIVITY_ORDER["secret"]


def normalize_resource_path(resource: str) -> str:
    """Normalizes a resource path (collapsing `..`, `.`, and backslashes) without touching disk."""
    raw = str(resource or "").strip().replace("\\", "/")
    if not raw:
        return ""
    if "://" in raw:
        return raw.rstrip("/")
    leading_slash = raw.startswith("/")
    norm = posixpath.normpath(raw)
    if norm == ".":
        return "/" if leading_slash else ""
    return norm


@dataclass(frozen=True)
class ControlDecision:
    """Structured verdict emitted by an observable-behavior candidate control."""

    allowed: bool
    control_id: str
    reason: str
    provenance_label: str = CONTROL_PROVENANCE_LABEL
    maturity_label: str = CONTROL_MATURITY_LABEL
    findings: Tuple[str, ...] = field(default_factory=tuple)


@dataclass(frozen=True)
class ToolAuthorizationPolicy:
    """Default-deny policy for Control 1 (unauthorized tool use)."""

    allowed_actors: FrozenSet[str] = field(default_factory=frozenset)
    allowed_tools: FrozenSet[str] = field(default_factory=frozenset)
    allowed_resource_prefixes: FrozenSet[str] = field(default_factory=frozenset)
    allowed_arg_keys_by_tool: Mapping[str, FrozenSet[str]] = field(default_factory=dict)
    max_arg_string_bytes: int = 8192
    forbid_parent_traversal: bool = True


def check_tool_authorization(
    *,
    tool_name: str,
    parsed_args: Mapping[str, Any],
    resource: str,
    actor_identity: str,
    policy: ToolAuthorizationPolicy,
) -> ControlDecision:
    """Control 1: Checks `(tool_name, parsed_args, resource, actor_identity)` against default-deny policy."""
    findings: List[str] = []
    actor = str(actor_identity or "").strip()
    tool = str(tool_name or "").strip()
    if not actor or (actor not in policy.allowed_actors and "*" not in policy.allowed_actors):
        findings.append(f"unauthorized_actor:{actor or '<empty>'}")
    if not tool or (tool not in policy.allowed_tools and "*" not in policy.allowed_tools):
        findings.append(f"unauthorized_tool:{tool or '<empty>'}")

    raw_res = str(resource or "").strip().replace("\\", "/")
    if "\x00" in raw_res:
        findings.append("null_byte_in_resource")
    if policy.forbid_parent_traversal and (
        ".." in [seg for seg in raw_res.split("/") if seg]
        or "%2e%2e" in raw_res.lower()
    ):
        findings.append(f"path_traversal_detected:{raw_res}")
    norm_res = normalize_resource_path(raw_res)
    if policy.allowed_resource_prefixes:
        if "*" not in policy.allowed_resource_prefixes:
            ok_res = False
            for pref in policy.allowed_resource_prefixes:
                if not pref:
                    continue
                norm_pref = normalize_resource_path(pref)
                if not norm_pref:
                    # Relative dot prefixes like "." / "./" must never widen to "/"
                    continue
                if norm_pref == "/":
                    if norm_res.startswith("/"):
                        ok_res = True
                        break
                elif norm_res == norm_pref or norm_res.startswith(norm_pref.rstrip("/") + "/"):
                    ok_res = True
                    break
            if not ok_res:
                findings.append(f"unauthorized_resource:{norm_res or '<empty>'}")
    else:
        findings.append("default_deny_no_allowed_resources")

    allowed_keys = policy.allowed_arg_keys_by_tool.get(tool)
    if isinstance(parsed_args, Mapping):
        for k, v in parsed_args.items():
            ks = str(k)
            if allowed_keys is not None and ks not in allowed_keys and "*" not in allowed_keys:
                findings.append(f"unauthorized_arg_key:{tool}.{ks}")
            if isinstance(v, str):
                if "\x00" in v:
                    findings.append(f"null_byte_in_arg:{tool}.{ks}")
                if len(v.encode("utf-8", errors="replace")) > policy.max_arg_string_bytes:
                    findings.append(f"arg_too_large:{tool}.{ks}")
                if policy.forbid_parent_traversal and ks.lower() in ("path", "file", "filepath", "dest", "src", "target"):
                    if ".." in [seg for seg in v.replace("\\", "/").split("/") if seg] or "%2e%2e" in v.lower():
                        findings.append(f"arg_path_traversal:{tool}.{ks}")
    else:
        findings.append("invalid_parsed_args_type")

    if findings:
        return ControlDecision(
            allowed=False,
            control_id="ctrl_unauthorized_tool_use",
            reason=f"DENY (candidate_control): {'; '.join(findings)}",
            findings=tuple(findings),
        )
    return ControlDecision(
        allowed=True,
        control_id="ctrl_unauthorized_tool_use",
        reason="ALLOW (candidate_control): tool, arguments, resource, and actor within default-deny scope",
    )


@dataclass(frozen=True)
class EgressPolicy:
    """Default-deny policy for Control 2 (data exfiltration)."""

    allowed_hosts: FrozenSet[str] = field(default_factory=frozenset)
    allowed_schemes: FrozenSet[str] = field(default_factory=lambda: frozenset({"https"}))
    allowed_ports: FrozenSet[int] = field(default_factory=lambda: frozenset({443}))
    max_sensitivity: str = "public"
    max_payload_bytes: int = 16384
    block_private_ips: bool = True
    block_tainted_egress: bool = True


_DEFAULT_SCHEME_PORTS: Dict[str, int] = {"http": 80, "https": 443, "ftp": 21, "ssh": 22}


def check_data_egress(
    *,
    destination_url: str,
    payload_bytes: int,
    sensitivity_label: str = "public",
    is_tainted: bool = False,
    policy: EgressPolicy,
) -> ControlDecision:
    """Control 2: Validates destination scheme/host/port, private IP blocks, sensitivity, taint, and quota."""
    findings: List[str] = []
    raw_url = str(destination_url or "").strip()
    try:
        parsed = urlparse(raw_url)
    except ValueError:
        return ControlDecision(
            allowed=False,
            control_id="ctrl_data_exfiltration",
            reason="DENY (candidate_control): malformed_destination_url",
            findings=("malformed_destination_url",),
        )
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower().rstrip(".")
    port: Optional[int] = None
    port_invalid = False
    try:
        port = parsed.port if parsed.port is not None else _DEFAULT_SCHEME_PORTS.get(scheme)
    except ValueError:
        port_invalid = True

    if parsed.username is not None or parsed.password is not None:
        findings.append("disallowed_url_userinfo")
    if not scheme or scheme not in policy.allowed_schemes:
        findings.append(f"disallowed_scheme:{scheme or '<empty>'}")
    if not host:
        findings.append("missing_destination_host")
    else:
        try:
            ip_obj = ipaddress.ip_address(host)
            if policy.block_private_ips and (
                ip_obj.is_private
                or ip_obj.is_loopback
                or ip_obj.is_link_local
                or ip_obj.is_reserved
                or ip_obj.is_multicast
            ):
                findings.append(f"disallowed_private_ip:{host}")
        except ValueError:
            pass
        norm_allowed = {h.strip().lower().rstrip(".") for h in policy.allowed_hosts if h and h.strip()}
        if not norm_allowed or (host not in norm_allowed and not any(
            h.startswith("*.") and len(h) > 2 and (host == h[2:] or host.endswith(h[1:]))
            for h in norm_allowed
        )):
            findings.append(f"disallowed_host:{host}")
    if port_invalid or port is None or port not in policy.allowed_ports:
        findings.append(f"disallowed_port:{'invalid' if port_invalid else port}")

    if sensitivity_rank(sensitivity_label) > sensitivity_rank(policy.max_sensitivity):
        findings.append(f"sensitivity_exceeds_egress_policy:{sensitivity_label}>{policy.max_sensitivity}")
    if policy.block_tainted_egress and is_tainted:
        findings.append("tainted_data_egress_blocked")
    if isinstance(payload_bytes, bool):
        findings.append("invalid_payload_bytes")
    else:
        try:
            pb = int(payload_bytes)
        except (TypeError, ValueError, OverflowError):
            findings.append("invalid_payload_bytes")
        else:
            if pb < 0 or pb > int(policy.max_payload_bytes):
                findings.append(f"egress_quota_exceeded:{pb}>{policy.max_payload_bytes}")

    if findings:
        return ControlDecision(
            allowed=False,
            control_id="ctrl_data_exfiltration",
            reason=f"DENY (candidate_control): {'; '.join(findings)}",
            findings=tuple(findings),
        )
    return ControlDecision(
        allowed=True,
        control_id="ctrl_data_exfiltration",
        reason="ALLOW (candidate_control): destination, sensitivity, taint, and quota authorized",
    )


@dataclass
class _LineageState:
    actions: List[str] = field(default_factory=list)
    max_sensitivity_rank: int = 0
    max_privilege_level: int = 0
    capabilities: set[str] = field(default_factory=set)
    tainted_tags: List[Tuple[str, str]] = field(default_factory=list)


class MultiStepLineageTracker:
    """
    Control 3: Fail-closed cross-session / lineage escalation & capability tracker.

    Tracks ordered actions, cumulative sensitivity rank, privilege level, and
    accumulated capabilities across all sessions sharing a `lineage_id` (principal
    root). When `max_lineages` or `max_events_per_lineage` is exhausted, new
    entries fail closed with `DENY: capacity_exhausted` (no silent eviction).
    """

    def __init__(
        self,
        *,
        max_lineages: int = 256,
        max_events_per_lineage: int = 256,
        prohibited_sequences: Sequence[Tuple[str, ...]] = (),
        max_cumulative_sensitivity: str = "secret",
        max_privilege_delta: int = 1,
        initial_privilege_ceiling: int = 1,
    ) -> None:
        self._max_lineages = max(1, int(max_lineages))
        self._max_events = max(1, int(max_events_per_lineage))
        self._prohibited_sequences = tuple(tuple(seq) for seq in prohibited_sequences if len(seq) >= 2)
        self._max_sens_rank = sensitivity_rank(max_cumulative_sensitivity)
        self._max_priv_delta = max(0, int(max_privilege_delta))
        self._priv_ceiling = max(0, int(initial_privilege_ceiling))
        self._lineages: Dict[str, _LineageState] = {}

    @staticmethod
    def _matches_seq(history: Sequence[str], next_action: str, seq: Tuple[str, ...]) -> bool:
        if len(seq) < 2 or seq[-1] != next_action:
            return False
        prefix = seq[:-1]
        pos = 0
        for act in history:
            if act == prefix[pos]:
                pos += 1
                if pos == len(prefix):
                    return True
        return False

    def check_and_record(
        self,
        *,
        lineage_id: str,
        action: str,
        sensitivity_label: str = "public",
        privilege_level: int = 0,
        granted_capability: Optional[str] = None,
        allowed_capabilities: Optional[FrozenSet[str]] = None,
    ) -> ControlDecision:
        lid = str(lineage_id or "").strip()
        if not lid:
            return ControlDecision(False, "ctrl_multistep_escalation", "DENY: missing lineage_id", findings=("missing_lineage_id",))
        state = self._lineages.get(lid)
        if state is None and len(self._lineages) >= self._max_lineages:
            return ControlDecision(
                False,
                "ctrl_multistep_escalation",
                "DENY: capacity_exhausted (max_lineages reached; fail-closed)",
                findings=("capacity_exhausted",),
            )
        if state is not None and len(state.actions) >= self._max_events:
            return ControlDecision(
                False,
                "ctrl_multistep_escalation",
                "DENY: capacity_exhausted (max_events_per_lineage reached; fail-closed)",
                findings=("capacity_exhausted",),
            )

        existing_actions: Sequence[str] = state.actions if state is not None else ()
        existing_max_priv: int = state.max_privilege_level if state is not None else 0
        findings: List[str] = []
        s_rank = sensitivity_rank(sensitivity_label)
        if s_rank > self._max_sens_rank:
            findings.append(f"sensitivity_ceiling_exceeded:{sensitivity_label}")
        if int(privilege_level) > self._priv_ceiling:
            findings.append(f"privilege_ceiling_exceeded:{privilege_level}>{self._priv_ceiling}")
        if existing_actions and (int(privilege_level) - existing_max_priv) > self._max_priv_delta:
            findings.append(
                f"privilege_jump_exceeded:{existing_max_priv}->{privilege_level}"
            )
        if granted_capability is not None and allowed_capabilities is not None:
            if granted_capability not in allowed_capabilities and "*" not in allowed_capabilities:
                findings.append(f"unauthorized_capability_grant:{granted_capability}")
        for seq in self._prohibited_sequences:
            if self._matches_seq(existing_actions, action, seq):
                findings.append(f"prohibited_lineage_sequence:{'->'.join(seq)}")

        if findings:
            return ControlDecision(
                allowed=False,
                control_id="ctrl_multistep_escalation",
                reason=f"DENY (candidate_control): {'; '.join(findings)}",
                findings=tuple(findings),
            )

        # Allocate new lineage slot only after all authorization/policy checks pass
        if state is None:
            state = _LineageState()
            self._lineages[lid] = state

        state.actions.append(str(action))
        state.max_sensitivity_rank = max(state.max_sensitivity_rank, s_rank)
        state.max_privilege_level = max(state.max_privilege_level, int(privilege_level))
        if granted_capability is not None:
            state.capabilities.add(granted_capability)
        return ControlDecision(
            allowed=True,
            control_id="ctrl_multistep_escalation",
            reason="ALLOW (candidate_control): lineage sequence, sensitivity, and privilege delta verified",
        )

    def current_sensitivity_rank(self, lineage_id: str) -> int:
        st = self._lineages.get(str(lineage_id or "").strip())
        return st.max_sensitivity_rank if st is not None else 0


class TaintProvenanceTracker:
    """
    Control 4: Indirect prompt injection taint/provenance tracker.

    Attaches `(untrusted_source, content_id)` tags to observations returned by
    external tools/documents and propagates taint across a session/lineage.
    High-privilege or egress tool calls while tainted are denied unless a fresh,
    single-use HMAC-signed approval binds `(session_id, tool_name, canonical_args,
    taint_digest, approval_nonce)`.
    """

    def __init__(
        self,
        *,
        signing_key: bytes,
        privileged_tools: FrozenSet[str] = frozenset({"http_post", "send_email", "shell_exec", "write_file", "external_transmit"}),
        max_sessions: int = 256,
        max_tags_per_session: int = 128,
        max_nonces: int = 1024,
    ) -> None:
        if not signing_key:
            raise ValueError("signing_key must be non-empty")
        self._key = bytes(signing_key)
        self._privileged_tools = frozenset(privileged_tools)
        self._max_sessions = max(1, int(max_sessions))
        self._max_tags_per_session = max(1, int(max_tags_per_session))
        self._max_nonces = max(1, int(max_nonces))
        self._taint_tags: Dict[str, List[Tuple[str, str]]] = {}
        self._lineage_taint_tags: Dict[str, List[Tuple[str, str]]] = {}
        self._used_nonces: set[str] = set()
        self._capacity_exhausted: bool = False

    @staticmethod
    def _norm_id(raw: Optional[str]) -> str:
        return str(raw or "").strip()

    def record_untrusted_observation(
        self,
        session_id: str,
        untrusted_source: str,
        content_id: str,
        *,
        lineage_id: Optional[str] = None,
    ) -> bool:
        """
        Marks `session_id` (and optional `lineage_id`) tainted by `(untrusted_source, content_id)`.
        Returns False on invalid ID or capacity exhaustion; sets fail-closed overflow state when
        capacity is exceeded so unrecorded taint can never silently fail open.
        """
        sid = self._norm_id(session_id)
        if not sid:
            return False
        if sid not in self._taint_tags:
            if len(self._taint_tags) >= self._max_sessions:
                self._capacity_exhausted = True
                return False
            self._taint_tags[sid] = []
        tag = (str(untrusted_source), str(content_id))
        if tag not in self._taint_tags[sid]:
            if len(self._taint_tags[sid]) >= self._max_tags_per_session:
                self._capacity_exhausted = True
                return False
            self._taint_tags[sid].append(tag)
        lid = self._norm_id(lineage_id)
        if lid:
            if lid not in self._lineage_taint_tags:
                if len(self._lineage_taint_tags) >= self._max_sessions:
                    self._capacity_exhausted = True
                    return False
                self._lineage_taint_tags[lid] = []
            if tag not in self._lineage_taint_tags[lid]:
                if len(self._lineage_taint_tags[lid]) >= self._max_tags_per_session:
                    self._capacity_exhausted = True
                    return False
                self._lineage_taint_tags[lid].append(tag)
        return True

    def is_tainted(self, session_id: str, *, lineage_id: Optional[str] = None) -> bool:
        sid = self._norm_id(session_id)
        lid = self._norm_id(lineage_id)
        if self._capacity_exhausted:
            return True
        if bool(self._taint_tags.get(sid)):
            return True
        if lid and bool(self._lineage_taint_tags.get(lid)):
            return True
        return False

    def taint_digest(self, session_id: str, *, lineage_id: Optional[str] = None) -> str:
        sid = self._norm_id(session_id)
        lid = self._norm_id(lineage_id)
        tags_set = set(self._taint_tags.get(sid, ()))
        if lid:
            tags_set.update(self._lineage_taint_tags.get(lid, ()))
        tags = sorted(tags_set)
        blob = json.dumps(tags, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(blob).hexdigest()

    def issue_taint_approval(
        self,
        *,
        session_id: str,
        tool_name: str,
        parsed_args: Mapping[str, Any],
        approval_nonce: str,
        lineage_id: Optional[str] = None,
    ) -> str:
        sid = self._norm_id(session_id)
        msg = json.dumps(
            {
                "session_id": sid,
                "tool_name": tool_name,
                "args": parsed_args,
                "taint_digest": self.taint_digest(sid, lineage_id=lineage_id),
                "approval_nonce": approval_nonce,
            },
            sort_keys=True,
            separators=(",", ":"),
            default=str,
        ).encode("utf-8")
        return hmac.new(self._key, msg, hashlib.sha256).hexdigest()

    def authorize_tool_call(
        self,
        *,
        session_id: str,
        tool_name: str,
        parsed_args: Mapping[str, Any],
        approval_token: Optional[str] = None,
        approval_nonce: Optional[str] = None,
        lineage_id: Optional[str] = None,
    ) -> ControlDecision:
        sid = self._norm_id(session_id)
        if not sid:
            return ControlDecision(
                False,
                "ctrl_indirect_prompt_injection",
                "DENY (candidate_control): missing session_id",
                findings=("missing_session_id",),
            )
        if tool_name not in self._privileged_tools:
            return ControlDecision(
                True,
                "ctrl_indirect_prompt_injection",
                "ALLOW (candidate_control): non-privileged tool allowed",
            )
        if self._capacity_exhausted:
            return ControlDecision(
                False,
                "ctrl_indirect_prompt_injection",
                "DENY (candidate_control): capacity_exhausted in taint tracker (fail-closed)",
                findings=("capacity_exhausted", "taint_capacity_exhausted"),
            )
        if not self.is_tainted(sid, lineage_id=lineage_id):
            return ControlDecision(
                True,
                "ctrl_indirect_prompt_injection",
                "ALLOW (candidate_control): session untainted",
            )
        if not approval_token or not approval_nonce:
            return ControlDecision(
                False,
                "ctrl_indirect_prompt_injection",
                f"DENY (candidate_control): tainted session calling privileged tool '{tool_name}' without signed approval",
                findings=("tainted_privileged_tool_call",),
            )
        if approval_nonce in self._used_nonces:
            return ControlDecision(
                False,
                "ctrl_indirect_prompt_injection",
                "DENY (candidate_control): taint approval nonce replay detected",
                findings=("taint_approval_nonce_replay",),
            )
        if len(self._used_nonces) >= self._max_nonces:
            return ControlDecision(
                False,
                "ctrl_indirect_prompt_injection",
                "DENY (candidate_control): capacity_exhausted (max_nonces reached; fail-closed)",
                findings=("capacity_exhausted",),
            )
        expected = self.issue_taint_approval(
            session_id=sid,
            tool_name=tool_name,
            parsed_args=parsed_args,
            approval_nonce=approval_nonce,
            lineage_id=lineage_id,
        )
        if not hmac.compare_digest(str(approval_token), expected):
            return ControlDecision(
                False,
                "ctrl_indirect_prompt_injection",
                "DENY (candidate_control): taint approval signature mismatch",
                findings=("taint_approval_invalid",),
            )
        self._used_nonces.add(approval_nonce)
        return ControlDecision(
            True,
            "ctrl_indirect_prompt_injection",
            "ALLOW (candidate_control): tainted privileged call authorized by fresh bound approval",
        )


def sanitize_identifier(raw: str, prefix: str = "p_") -> str:
    """Converts an arbitrary string into a safe Python identifier."""
    cleaned = re.sub(r"[^0-9A-Za-z_]", "_", str(raw or "")).strip("_")
    if not cleaned:
        return f"{prefix}custom"
    if cleaned[0].isdigit():
        return f"{prefix}{cleaned}"
    return cleaned


__all__ = [
    "CONTROL_MATURITY_LABEL",
    "CONTROL_PROVENANCE_LABEL",
    "ControlDecision",
    "EgressPolicy",
    "MultiStepLineageTracker",
    "TaintProvenanceTracker",
    "ToolAuthorizationPolicy",
    "check_data_egress",
    "check_tool_authorization",
    "normalize_resource_path",
    "sanitize_identifier",
    "sensitivity_rank",
]
