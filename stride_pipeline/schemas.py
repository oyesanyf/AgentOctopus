"""Strict pure-stdlib schema validation for AgentOctopus STRIDE pipeline."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

STRIDE_CATEGORIES: tuple[str, ...] = (
    "Spoofing",
    "Tampering",
    "Repudiation",
    "InformationDisclosure",
    "DenialOfService",
    "ElevationOfPrivilege",
)

SUPPORTED_PROVERS: tuple[str, ...] = (
    "lean4",
    "dafny",
    "verus",
    "fstar",
    "kani",
    "aeneas",
    "rocq",
    "isabelle",
)

TIER1_PROVERS: tuple[str, ...] = ("lean4", "dafny", "verus", "fstar")
TIER2_PROVERS: tuple[str, ...] = ("kani", "aeneas", "rocq", "isabelle")

REQUIRED_GRAPH_NODES: tuple[str, ...] = (
    "untrusted_input",
    "rt_asp_sanitizer",
    "cedar_temporal_gate",
    "wasmtime_tier1_sandbox",
    "tier2_os_sandbox",
    "tool_execution_gatekeeper",
    "merkle_audit_log",
    "loopback_egress_proxy",
    "external_network",
    "host_filesystem",
    "formal_verifier_gate",
)

VALID_PROVER_STATUSES: tuple[str, ...] = (
    "PROVED_LIVE",
    "STATIC_CHECK_ONLY",
    "PROVER_NOT_PROVISIONED",
    "UNVERIFIED_SECURITY_GAP",
    "FAILED_ESCAPE_HATCH",
)

VALID_THREAT_OVERALL_STATUSES: tuple[str, ...] = (
    "VERIFIED_LIVE",
    "PARTIAL_VERIFIED",
    "STATIC_ONLY",
    "UNVERIFIED_SECURITY_GAP",
    "FAILED_ESCAPE_HATCH",
)

VALID_SEVERITIES: tuple[str, ...] = ("Critical", "High", "Medium", "Low")

MAX_JSON_BYTES: int = 2 * 1024 * 1024
_ID_SLUG_RE = re.compile(r"^[a-z][a-z0-9_]{1,63}$")
_THREAT_ID_RE = re.compile(r"^[A-Z][A-Z0-9_-]{3,63}$")
_SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")


class SchemaValidationError(ValueError):
    """Raised whenever STRIDE graph, threat catalog, or receipt fails strict validation."""


def _require_non_empty_str(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise SchemaValidationError(f"Field '{field}' must be a non-empty string")
    return value.strip()


def _require_str_list(value: Any, field: str, min_items: int = 1) -> list[str]:
    if not isinstance(value, list) or len(value) < min_items:
        raise SchemaValidationError(
            f"Field '{field}' must be a list with at least {min_items} item(s)"
        )
    out: list[str] = []
    for idx, item in enumerate(value):
        out.append(_require_non_empty_str(item, f"{field}[{idx}]"))
    return out


def _check_no_symlink_components(path: Path, stop_at: Path | None = None) -> None:
    cur = path
    visited: set[Path] = set()
    while cur not in visited:
        visited.add(cur)
        if cur.exists() and cur.is_symlink():
            raise SchemaValidationError(f"Symlink path is forbidden (fail-closed): {cur}")
        if stop_at is not None and cur == stop_at:
            break
        parent = cur.parent
        if parent == cur:
            break
        cur = parent


def _reject_non_finite_json_constant(value: str) -> Any:
    raise SchemaValidationError(f"Non-finite JSON constant '{value}' is forbidden (fail-closed)")


def read_json_safe(
    path: Path,
    max_bytes: int = MAX_JSON_BYTES,
    stop_symlink_check_at: Path | None = None,
) -> Any:
    """Read and parse JSON safely, rejecting symlinks, non-files, oversized blobs, bad UTF-8, and NaN/Inf."""
    _check_no_symlink_components(path, stop_at=stop_symlink_check_at)
    if not path.exists():
        raise SchemaValidationError(f"Missing required JSON file: {path}")
    if path.is_symlink() or not path.is_file():
        raise SchemaValidationError(f"Path must be a regular non-symlink file: {path}")
    size = path.stat().st_size
    if size > max_bytes:
        raise SchemaValidationError(
            f"JSON file '{path}' exceeds max size ({size} > {max_bytes} bytes)"
        )
    try:
        raw = path.read_bytes().decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SchemaValidationError(f"JSON file '{path}' is not valid UTF-8: {exc}") from exc
    try:
        return json.loads(raw, parse_constant=_reject_non_finite_json_constant)
    except json.JSONDecodeError as exc:
        raise SchemaValidationError(f"Malformed JSON in '{path}': {exc}") from exc


def validate_architecture_graph(graph: Any) -> dict[str, Any]:
    """Validate AgentOctopus architecture_graph.json schema and boundary integrity."""
    if not isinstance(graph, dict):
        raise SchemaValidationError("Architecture graph root must be a JSON object")

    _require_non_empty_str(graph.get("schema_version"), "schema_version")
    nodes = graph.get("nodes")
    edges = graph.get("edges")
    if not isinstance(nodes, list) or not nodes:
        raise SchemaValidationError("Architecture graph 'nodes' must be a non-empty list")
    if not isinstance(edges, list) or not edges:
        raise SchemaValidationError("Architecture graph 'edges' must be a non-empty list")

    seen_nodes: set[str] = set()
    for idx, node in enumerate(nodes):
        if not isinstance(node, dict):
            raise SchemaValidationError(f"nodes[{idx}] must be an object")
        nid = _require_non_empty_str(node.get("id"), f"nodes[{idx}].id")
        if not _ID_SLUG_RE.match(nid):
            raise SchemaValidationError(f"nodes[{idx}].id '{nid}' is not a valid snake_case slug")
        if nid in seen_nodes:
            raise SchemaValidationError(f"Duplicate node id '{nid}' in architecture graph")
        seen_nodes.add(nid)

        _require_non_empty_str(node.get("kind"), f"nodes[{idx}].kind")
        _require_non_empty_str(node.get("trust_zone"), f"nodes[{idx}].trust_zone")
        tier = node.get("containment_tier")
        if isinstance(tier, bool) or not isinstance(tier, int) or tier < 0 or tier > 10:
            raise SchemaValidationError(
                f"nodes[{idx}].containment_tier must be an integer in 0..10"
            )
        _require_str_list(node.get("invariants"), f"nodes[{idx}].invariants", min_items=1)

    missing_required = [n for n in REQUIRED_GRAPH_NODES if n not in seen_nodes]
    if missing_required:
        raise SchemaValidationError(
            f"Architecture graph missing required AgentOctopus nodes: {missing_required}"
        )

    seen_edges: set[str] = set()
    for idx, edge in enumerate(edges):
        if not isinstance(edge, dict):
            raise SchemaValidationError(f"edges[{idx}] must be an object")
        eid = _require_non_empty_str(edge.get("id"), f"edges[{idx}].id")
        if not _ID_SLUG_RE.match(eid):
            raise SchemaValidationError(f"edges[{idx}].id '{eid}' is not a valid snake_case slug")
        if eid in seen_edges:
            raise SchemaValidationError(f"Duplicate edge id '{eid}' in architecture graph")
        seen_edges.add(eid)

        src = _require_non_empty_str(edge.get("source"), f"edges[{idx}].source")
        dst = _require_non_empty_str(edge.get("target"), f"edges[{idx}].target")
        if src not in seen_nodes:
            raise SchemaValidationError(
                f"edges[{idx}].source '{src}' does not exist in architecture graph nodes"
            )
        if dst not in seen_nodes:
            raise SchemaValidationError(
                f"edges[{idx}].target '{dst}' does not exist in architecture graph nodes"
            )
        _require_non_empty_str(edge.get("channel"), f"edges[{idx}].channel")
        _require_non_empty_str(edge.get("boundary_crossing"), f"edges[{idx}].boundary_crossing")
        _require_str_list(
            edge.get("required_controls"), f"edges[{idx}].required_controls", min_items=1
        )

    return graph


def validate_threat_entry(
    entry: Any,
    node_ids: set[str],
    edge_ids: set[str] | None = None,
) -> dict[str, Any]:
    """Validate a single STRIDE threat entry against graph referential integrity and STRIDE enum."""
    if not isinstance(entry, dict):
        raise SchemaValidationError("Threat entry must be an object")

    threat_id = _require_non_empty_str(entry.get("threat_id"), "threat_id")
    if not _THREAT_ID_RE.match(threat_id):
        raise SchemaValidationError(
            f"threat_id '{threat_id}' must match ^[A-Z][A-Z0-9_-]{{3,63}}$"
        )

    category = _require_non_empty_str(entry.get("category"), f"{threat_id}.category")
    if category not in STRIDE_CATEGORIES:
        raise SchemaValidationError(
            f"{threat_id}.category '{category}' is not a valid STRIDE category: {STRIDE_CATEGORIES}"
        )

    _require_non_empty_str(entry.get("title"), f"{threat_id}.title")
    component = _require_non_empty_str(entry.get("component"), f"{threat_id}.component")
    if component not in node_ids:
        raise SchemaValidationError(
            f"{threat_id}.component '{component}' does not exist in architecture_graph.json nodes"
        )

    boundary_edge = entry.get("boundary_edge")
    if boundary_edge is not None:
        edge_name = _require_non_empty_str(boundary_edge, f"{threat_id}.boundary_edge")
        if edge_ids is not None and edge_name not in edge_ids:
            raise SchemaValidationError(
                f"{threat_id}.boundary_edge '{edge_name}' does not exist in architecture_graph.json edges"
            )

    _require_non_empty_str(entry.get("precondition"), f"{threat_id}.precondition")
    _require_non_empty_str(entry.get("security_invariant"), f"{threat_id}.security_invariant")

    severity = entry.get("severity", "High")
    if severity not in VALID_SEVERITIES:
        raise SchemaValidationError(
            f"{threat_id}.severity '{severity}' must be one of {VALID_SEVERITIES}"
        )

    _require_str_list(
        entry.get("mitigation_controls"), f"{threat_id}.mitigation_controls", min_items=1
    )

    provers = _require_str_list(
        entry.get("target_provers"), f"{threat_id}.target_provers", min_items=1
    )
    seen_provers: set[str] = set()
    for p in provers:
        if p not in SUPPORTED_PROVERS:
            raise SchemaValidationError(
                f"{threat_id}.target_provers contains unsupported prover '{p}'"
            )
        if p in seen_provers:
            raise SchemaValidationError(
                f"{threat_id}.target_provers contains duplicate prover '{p}'"
            )
        seen_provers.add(p)

    return entry


def validate_threat_catalog(catalog: Any, graph: dict[str, Any]) -> dict[str, Any]:
    """Validate the full STRIDE threat catalog against the validated architecture graph."""
    validated_graph = validate_architecture_graph(graph)
    node_ids = {n["id"] for n in validated_graph["nodes"]}
    edge_ids = {e["id"] for e in validated_graph["edges"]}

    if not isinstance(catalog, dict):
        raise SchemaValidationError("Threat catalog root must be a JSON object")
    _require_non_empty_str(catalog.get("schema_version"), "schema_version")

    threats = catalog.get("threats")
    if not isinstance(threats, list) or len(threats) < len(STRIDE_CATEGORIES):
        raise SchemaValidationError(
            f"Threat catalog 'threats' must contain at least {len(STRIDE_CATEGORIES)} threats"
        )

    seen_ids: set[str] = set()
    seen_categories: set[str] = set()
    for idx, entry in enumerate(threats):
        validated = validate_threat_entry(entry, node_ids, edge_ids)
        tid = validated["threat_id"]
        if tid in seen_ids:
            raise SchemaValidationError(f"Duplicate threat_id '{tid}' at threats[{idx}]")
        seen_ids.add(tid)
        seen_categories.add(validated["category"])

    missing_cats = [c for c in STRIDE_CATEGORIES if c not in seen_categories]
    if missing_cats:
        raise SchemaValidationError(
            f"Threat catalog must cover all 6 STRIDE categories; missing: {missing_cats}"
        )

    return catalog


def validate_receipt(receipt: Any) -> dict[str, Any]:
    """Validate per-threat archived verification receipt.json."""
    if not isinstance(receipt, dict):
        raise SchemaValidationError("Receipt root must be a JSON object")

    _require_non_empty_str(receipt.get("schema_version"), "schema_version")
    tid = _require_non_empty_str(receipt.get("threat_id"), "threat_id")
    if not _THREAT_ID_RE.match(tid):
        raise SchemaValidationError(f"Receipt threat_id '{tid}' is invalid")

    category = _require_non_empty_str(receipt.get("category"), "category")
    if category not in STRIDE_CATEGORIES:
        raise SchemaValidationError(f"Receipt category '{category}' is invalid")

    _require_non_empty_str(receipt.get("component"), "component")
    _require_non_empty_str(receipt.get("generated_at_utc"), "generated_at_utc")

    overall_status = _require_non_empty_str(receipt.get("overall_status"), "overall_status")
    if overall_status not in VALID_THREAT_OVERALL_STATUSES:
        raise SchemaValidationError(
            f"Receipt overall_status '{overall_status}' invalid: {VALID_THREAT_OVERALL_STATUSES}"
        )

    max_retries = receipt.get("max_retries")
    if isinstance(max_retries, bool) or not isinstance(max_retries, int) or not (1 <= max_retries <= 5):
        raise SchemaValidationError("Receipt 'max_retries' must be an integer in 1..5")

    provers = receipt.get("provers")
    if not isinstance(provers, dict) or not provers:
        raise SchemaValidationError("Receipt 'provers' must be a non-empty object")

    for prover_id, outcome in provers.items():
        if prover_id not in SUPPORTED_PROVERS:
            raise SchemaValidationError(f"Receipt contains unknown prover '{prover_id}'")
        if not isinstance(outcome, dict):
            raise SchemaValidationError(f"Receipt provers['{prover_id}'] must be an object")

        status = _require_non_empty_str(outcome.get("status"), f"provers.{prover_id}.status")
        if status not in VALID_PROVER_STATUSES:
            raise SchemaValidationError(
                f"provers.{prover_id}.status '{status}' invalid: {VALID_PROVER_STATUSES}"
            )

        _require_non_empty_str(outcome.get("artifact_path"), f"provers.{prover_id}.artifact_path")
        sha = _require_non_empty_str(
            outcome.get("artifact_sha256"), f"provers.{prover_id}.artifact_sha256"
        )
        if not _SHA256_HEX_RE.match(sha):
            raise SchemaValidationError(
                f"provers.{prover_id}.artifact_sha256 must be 64-char hex"
            )

        attempts = outcome.get("attempts")
        if isinstance(attempts, bool) or not isinstance(attempts, int) or attempts < 0:
            raise SchemaValidationError(f"provers.{prover_id}.attempts must be a non-negative int")

        if not isinstance(outcome.get("escape_scan_clean"), bool):
            raise SchemaValidationError(
                f"provers.{prover_id}.escape_scan_clean must be a boolean"
            )

        for digest_field in ("stdout_sha256", "stderr_sha256"):
            digest_val = outcome.get(digest_field)
            if digest_val is not None:
                if not isinstance(digest_val, str) or not _SHA256_HEX_RE.match(digest_val):
                    raise SchemaValidationError(
                        f"provers.{prover_id}.{digest_field} must be null or 64-char hex"
                    )

        _require_non_empty_str(outcome.get("detail"), f"provers.{prover_id}.detail")

    return receipt
