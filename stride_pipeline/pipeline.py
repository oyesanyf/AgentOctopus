"""Closed-Loop STRIDE -> LLM -> Multi-Prover Verification Pipeline for AgentOctopus.

Supports:
  - Stage 1: Deterministic offline STRIDE threat/invariant synthesis (plus optional
    strict-loopback Ollama or opt-in external LLM synthesis, strictly additive-only).
  - Stage 2: Multi-prover translator across all 8 provers:
      lean4, dafny, verus, fstar, kani, aeneas, rocq, isabelle
  - Static escape-hatch scanner rejecting sorry/Admitted/assume/unsafe/etc.
  - Bounded compiler-diagnostic repair loop (max_retries default 3, bounded 1..5).
  - Live execution of provisioned native Tier 1 provers (Lean 4, Dafny, Verus, F*)
    and optional Tier 2 Docker provers (Kani, Aeneas, Rocq, Isabelle).
  - Fail-closed archiving into stride_pipeline/archive/<threat_id>/ and
    stride_pipeline/threat_model_status.json.
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime as dt
import hashlib
import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable

# Support both `python -m stride_pipeline.pipeline` and `python stride_pipeline/pipeline.py`.
_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from stride_pipeline.schemas import (  # noqa: E402
    STRIDE_CATEGORIES,
    SUPPORTED_PROVERS,
    TIER1_PROVERS,
    TIER2_PROVERS,
    SchemaValidationError,
    read_json_safe,
    validate_architecture_graph,
    validate_receipt,
    validate_threat_catalog,
    validate_threat_entry,
)

PIPELINE_DIR = Path(__file__).resolve().parent
DEFAULT_GRAPH_PATH = PIPELINE_DIR / "architecture_graph.json"
DEFAULT_THREATS_PATH = PIPELINE_DIR / "stride_threats.json"
DEFAULT_ARCHIVE_DIR = PIPELINE_DIR / "archive"
DEFAULT_STATUS_PATH = PIPELINE_DIR / "threat_model_status.json"

DEFAULT_MAX_RETRIES = 3
MIN_RETRIES = 1
MAX_RETRIES = 5
DEFAULT_PROVER_TIMEOUT_SECS = 120

PROVER_FILENAMES: dict[str, str] = {
    "lean4": "lean4.lean",
    "dafny": "dafny.dfy",
    "fstar": "fstar.fst",
    "verus": "verus.rs",
    "kani": "kani.rs",
    "aeneas": "aeneas.rs",
    "rocq": "rocq.v",
    "isabelle": "isabelle.thy",
}

TIER2_DOCKER_IMAGES: dict[str, tuple[str, ...]] = {
    "kani": ("agentoctopus/verifier-kani:latest", "rfchunt-kani:latest"),
    "aeneas": ("agentoctopus/verifier-aeneas:latest", "rfchunt-aeneas-charon:latest"),
    "rocq": ("agentoctopus/verifier-rocq:latest", "mathcomp/mathcomp:2.6.0-rocq-prover-9.0"),
    "isabelle": ("agentoctopus/verifier-isabelle:latest", "arxiv-to-code-verifiers:isabelle"),
}

# Raw markers checked before comment/string stripping.
_RAW_ESCAPE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("@unsafe", re.compile(r"@unsafe")),
    ("?TODO", re.compile(r"\?TODO")),
    ("{:axiom}", re.compile(r"\{:\s*axiom\b")),
    ("{:verify false}", re.compile(r"\{:\s*verify\s+false\b")),
    ("{:only}", re.compile(r"\{:\s*only\b")),
    ("verifier::external", re.compile(r"verifier::external(?:_body)?\b")),
    ("kani::stub", re.compile(r"kani::stub\b")),
    ("sorryAx", re.compile(r"\bsorryAx\b")),
    ("#eval", re.compile(r"#eval\b")),
    ("#reduce", re.compile(r"#reduce\b")),
)

# Code-level escape keywords checked after stripping comments and string literals.
_CODE_ESCAPE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("sorry", re.compile(r"\bsorry\b")),
    ("Admitted", re.compile(r"\bAdmitted\b")),
    ("Abort", re.compile(r"\bAbort\b")),
    ("admit", re.compile(r"\badmit\b")),
    ("axiom", re.compile(r"\baxiom\b")),
    ("Axiom/Axioms", re.compile(r"\bAxioms?\b")),
    ("Parameter/Parameters", re.compile(r"\bParameters?\b")),
    ("Conjecture/Conjectures", re.compile(r"\bConjectures?\b")),
    ("Hypothesis/Hypotheses", re.compile(r"\bHypothes(?:is|es)\b")),
    ("Unset Checking", re.compile(r"\bUnset\s+(?:Guard|Positivity|Universe)\s+Checking\b")),
    ("axiomatization", re.compile(r"\baxiomatization\b")),
    ("oracle", re.compile(r"\boracle\b")),
    ("assume", re.compile(r"\bassume\b")),
    ("magic()", re.compile(r"\bmagic\s*\(")),
    ("unsafe", re.compile(r"\bunsafe\b")),
    ("opaque", re.compile(r"\bopaque\b")),
    ("partial", re.compile(r"\bpartial\b")),
    ("extern", re.compile(r"\bextern\b")),
    ("oops", re.compile(r"\boops\b")),
    ("native_decide", re.compile(r"\bnative_decide\b")),
    ("ofReduceBool", re.compile(r"\bofReduceBool\b")),
    ("trustCompiler", re.compile(r"\btrustCompiler\b")),
    ("implemented_by", re.compile(r"\bimplemented_by\b")),
    ("skip_proofs", re.compile(r"\bskip_proofs\b")),
    ("quick_and_dirty", re.compile(r"\bquick_and_dirty\b")),
    ("unsafe_coerce", re.compile(r"\bunsafe_coerce\b")),
    ("give_up", re.compile(r"\bgive_up\b")),
    ("todo!", re.compile(r"\btodo\s*!")),
    ("unimplemented!", re.compile(r"\bunimplemented\s*!")),
)


class EndpointSecurityError(ValueError):
    """Raised when an LLM/Ollama endpoint violates SSRF or opt-in policy."""


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    return sha256_bytes(text.encode("utf-8"))


def utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _try_consume_rust_raw_string(source: str, i: int) -> int | None:
    """If `source[i:]` starts a Rust raw string (`r"..."`, `r#"..."#`, `br#"..."#`), return end index."""
    n = len(source)
    j = i
    if source.startswith("br", i):
        if i > 0 and (source[i - 1].isalnum() or source[i - 1] == "_"):
            return None
        j = i + 2
    elif source[i] == "r":
        if i > 0 and (source[i - 1].isalnum() or source[i - 1] == "_"):
            return None
        j = i + 1
    else:
        return None

    hashes = 0
    while j < n and source[j] == "#":
        hashes += 1
        j += 1
    if j >= n or source[j] != '"':
        return None
    j += 1
    closing = '"' + ("#" * hashes)
    end = source.find(closing, j)
    if end == -1:
        return n
    return end + len(closing)


def _try_consume_rust_char_literal(source: str, i: int) -> int | None:
    """If `source[i:]` is a Rust char/byte literal (`'"'`, `'\\''`, `'a'`), return end index."""
    n = len(source)
    if source[i] == "b" and i + 1 < n and source[i + 1] == "'":
        if i > 0 and (source[i - 1].isalnum() or source[i - 1] == "_"):
            return None
        j = i + 2
    elif source[i] == "'":
        if i > 0 and (source[i - 1].isalnum() or source[i - 1] == "_"):
            return None
        j = i + 1
    else:
        return None

    if j >= n:
        return None
    if source[j] == "\\":
        j += 1
        if j >= n:
            return None
        if source[j] == "x":
            j += 3
        elif source[j] == "u" and j + 1 < n and source[j + 1] == "{":
            close = source.find("}", j + 2)
            if close == -1:
                return None
            j = close + 1
        else:
            j += 1
    else:
        if source[j] in ("'", "\n", "\r"):
            return None
        j += 1
    if j < n and source[j] == "'":
        return j + 1
    return None


def strip_comments_and_strings(source: str, prover_id: str) -> str:
    """Strip comments, char literals, verbatim/raw strings, and quoted strings cleanly."""
    out: list[str] = []
    i = 0
    n = len(source)
    block_depth = 0
    block_style: str | None = None

    while i < n:
        ch = source[i]
        nxt = source[i : i + 2]

        if block_depth > 0:
            if block_style == "lean" and nxt == "/-":
                block_depth += 1
                i += 2
                continue
            if block_style == "lean" and nxt == "-/":
                block_depth -= 1
                i += 2
                out.append(" ")
                continue
            if block_style == "ml" and nxt == "(*":
                block_depth += 1
                i += 2
                continue
            if block_style == "ml" and nxt == "*)":
                block_depth -= 1
                i += 2
                out.append(" ")
                continue
            if block_style == "c" and nxt == "*/":
                block_depth = 0
                i += 2
                out.append(" ")
                continue
            if ch == "\n":
                out.append("\n")
            i += 1
            continue

        # Block comment openers
        if prover_id == "lean4" and nxt == "/-":
            block_depth = 1
            block_style = "lean"
            i += 2
            continue
        if prover_id in ("fstar", "rocq", "isabelle") and nxt == "(*":
            block_depth = 1
            block_style = "ml"
            i += 2
            continue
        if prover_id in ("dafny", "verus", "kani", "aeneas") and nxt == "/*":
            block_depth = 1
            block_style = "c"
            i += 2
            continue

        # Line comments
        if prover_id == "lean4" and nxt == "--":
            while i < n and source[i] != "\n":
                i += 1
            continue
        if prover_id in ("dafny", "verus", "kani", "aeneas", "fstar") and nxt == "//":
            while i < n and source[i] != "\n":
                i += 1
            continue

        # Dafny verbatim strings @"..." (`""` escapes `"`, `\` is literal)
        if prover_id == "dafny" and nxt == '@"':
            i += 2
            while i < n:
                if source[i] == '"':
                    if i + 1 < n and source[i + 1] == '"':
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            out.append(' "" ')
            continue

        # Rust raw strings and char literals (Verus / Kani / Aeneas)
        if prover_id in ("verus", "kani", "aeneas"):
            raw_end = _try_consume_rust_raw_string(source, i)
            if raw_end is not None:
                i = raw_end
                out.append(' "" ')
                continue
            char_end = _try_consume_rust_char_literal(source, i)
            if char_end is not None:
                i = char_end
                out.append(" '' ")
                continue

        # Double-quoted string literals
        if ch == '"':
            i += 1
            while i < n:
                if source[i] == "\\":
                    i += 2
                    continue
                if source[i] == '"':
                    i += 1
                    break
                i += 1
            out.append(' "" ')
            continue

        out.append(ch)
        i += 1

    return "".join(out)


def scan_forbidden_escapes(source: str, prover_id: str) -> list[str]:
    """Return list of forbidden escape tokens detected in source (empty == clean)."""
    findings: list[str] = []
    for label, pat in _RAW_ESCAPE_PATTERNS:
        if pat.search(source):
            findings.append(label)

    stripped = strip_comments_and_strings(source, prover_id)
    for label, pat in _CODE_ESCAPE_PATTERNS:
        if pat.search(stripped):
            findings.append(label)

    # Deduplicate preserving order
    dedup: list[str] = []
    for item in findings:
        if item not in dedup:
            dedup.append(item)
    return dedup


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Fail closed on HTTP redirects to prevent SSRF via 30x responses."""

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        raise EndpointSecurityError(f"HTTP redirect ({code}) rejected on LLM endpoint")


def _is_restricted_external_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return bool(
        ip_obj.is_loopback
        or ip_obj.is_private
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_unspecified
        or ip_obj.is_reserved
    )


def validate_llm_endpoint(
    url: str,
    *,
    require_loopback_only: bool = True,
    allow_external_env: str | None = None,
) -> str:
    """Validate LLM/Ollama URL against SSRF, DNS-rebinding, and external API opt-in policy."""
    if not isinstance(url, str) or not url.strip():
        raise EndpointSecurityError("LLM endpoint URL must be a non-empty string")
    cleaned = url.strip()
    parsed = urllib.parse.urlparse(cleaned)
    if parsed.scheme not in ("http", "https"):
        raise EndpointSecurityError(f"Unsupported LLM URL scheme '{parsed.scheme}'")
    if parsed.username or parsed.password:
        raise EndpointSecurityError("Userinfo credentials in LLM URL are forbidden")
    if not parsed.hostname:
        raise EndpointSecurityError("LLM URL missing hostname")

    host = parsed.hostname.strip("[]").lower()
    is_loopback_literal = False
    try:
        ip_obj = ipaddress.ip_address(host)
        is_loopback_literal = ip_obj.is_loopback
    except ValueError:
        ip_obj = None
        if host == "localhost":
            is_loopback_literal = True

    if require_loopback_only:
        if not is_loopback_literal:
            raise EndpointSecurityError(
                f"Ollama endpoint '{host}' rejected: strict loopback (127.0.0.1, ::1, localhost) required"
            )
        if host == "localhost":
            try:
                infos = socket.getaddrinfo(host, None)
                for info in infos:
                    resolved = info[4][0].split("%")[0]
                    if not ipaddress.ip_address(resolved).is_loopback:
                        raise EndpointSecurityError(
                            f"Host 'localhost' resolved to non-loopback address {resolved}"
                        )
            except socket.gaierror:
                pass
        return cleaned

    # External LLM API path (never used for --ollama-url)
    if is_loopback_literal:
        return cleaned

    opt_in = (
        allow_external_env
        if allow_external_env is not None
        else os.environ.get("OCTOPUS_STRIDE_ALLOW_EXTERNAL_LLM", "")
    )
    if opt_in != "1":
        raise EndpointSecurityError(
            "External LLM API requires explicit OCTOPUS_STRIDE_ALLOW_EXTERNAL_LLM=1 opt-in"
        )
    if parsed.scheme != "https":
        raise EndpointSecurityError("External LLM API URL must use https://")

    # Block private/link-local/IMDS SSRF targets (both literal and DNS-resolved)
    if ip_obj is not None:
        if _is_restricted_external_ip(ip_obj):
            raise EndpointSecurityError(f"External LLM URL targets restricted IP range: {host}")
    else:
        try:
            infos = socket.getaddrinfo(host, None)
            for info in infos:
                resolved = info[4][0].split("%")[0]
                resolved_ip = ipaddress.ip_address(resolved)
                if _is_restricted_external_ip(resolved_ip):
                    raise EndpointSecurityError(
                        f"External LLM hostname '{host}' resolved to restricted IP {resolved}"
                    )
        except socket.gaierror:
            # Offline/unresolvable hostnames still fail later on actual network request;
            # validation passes structural/opt-in checks while blocking DNS rebinding whenever resolvable.
            pass

    return cleaned


def _threat_ident(threat_id: str) -> str:
    return re.sub(r"[^A-Za-z0-9_]", "_", threat_id)


def _select_spec_kind(threat: dict[str, Any]) -> str:
    spec_profile = threat.get("spec_profile")
    if isinstance(spec_profile, dict) and isinstance(spec_profile.get("kind"), str):
        return spec_profile["kind"]
    cat = threat.get("category", "")
    mapping = {
        "Spoofing": "spoofing_forbid_dominates",
        "Tampering": "tampering_absorbing_quarantine",
        "Repudiation": "repudiation_merkle_monotonic",
        "InformationDisclosure": "info_disclosure_egress_guard",
        "DenialOfService": "dos_bounded_memory_and_spend",
        "ElevationOfPrivilege": "elevation_capability_token",
    }
    return mapping.get(cat, "elevation_capability_token")


def translate_threat_to_prover(
    threat: dict[str, Any],
    prover_id: str,
    *,
    broken_mode: bool = False,
) -> str:
    """Translate a validated STRIDE threat into a formal proof obligation for `prover_id`."""
    tid = threat["threat_id"]
    ident = _threat_ident(tid)
    kind = _select_spec_kind(threat)
    component = threat["component"]
    category = threat["category"]

    if broken_mode:
        return _render_broken_obligation(ident, tid, prover_id)

    if prover_id == "lean4":
        return _render_lean4(ident, tid, category, component, kind)
    if prover_id == "dafny":
        return _render_dafny(ident, tid, category, component, kind)
    if prover_id == "verus":
        return _render_verus(ident, tid, category, component, kind)
    if prover_id == "fstar":
        return _render_fstar(ident, tid, category, component, kind)
    if prover_id == "kani":
        return _render_kani(ident, tid, category, component, kind)
    if prover_id == "aeneas":
        return _render_aeneas(ident, tid, category, component, kind)
    if prover_id == "rocq":
        return _render_rocq(ident, tid, category, component, kind)
    if prover_id == "isabelle":
        return _render_isabelle(ident, tid, category, component, kind)
    raise ValueError(f"Unsupported prover_id: {prover_id}")


def _render_broken_obligation(ident: str, tid: str, prover_id: str) -> str:
    """Emit a genuinely unprovable obligation for fail-closed negative-control testing."""
    if prover_id == "lean4":
        return (
            f"namespace Stride_{ident}\n"
            f"theorem unprovable_gap_{ident} : (1 : Nat) = 2 := by\n"
            f"  rfl\n"
            f"end Stride_{ident}\n"
        )
    if prover_id == "dafny":
        return (
            f"module Stride_{ident} {{\n"
            f"  lemma UnprovableGap_{ident}()\n"
            f"    ensures 1 == 2\n"
            f"  {{}}\n"
            f"}}\n"
        )
    if prover_id == "verus":
        return (
            f"use vstd::prelude::*;\n"
            f"verus! {{\n"
            f"proof fn unprovable_gap_{ident}()\n"
            f"    ensures 1int == 2int,\n"
            f"{{}}\n"
            f"}}\n"
            f"fn main() {{}}\n"
        )
    if prover_id == "fstar":
        return (
            f"// Threat: {tid}\n"
            f"module Fstar\n"
            f"val unprovable_gap_{ident} : unit -> Lemma (ensures (1 == 2))\n"
            f"let unprovable_gap_{ident} () = ()\n"
        )
    if prover_id == "kani":
        return (
            "#![forbid(unsafe_code)]\n"
            "#[cfg(kani)]\n"
            "#[kani::proof]\n"
            f"fn verify_unprovable_{ident}() {{\n"
            "    let x: u32 = kani::any();\n"
            "    assert!(x == x.wrapping_add(1));\n"
            "}\n"
            "pub fn main() {}\n"
        )
    if prover_id == "aeneas":
        return (
            "#![forbid(unsafe_code)]\n"
            f"pub fn unprovable_{ident}(flag: bool) -> bool {{ flag }}\n"
        )
    if prover_id == "rocq":
        return f"Theorem unprovable_gap_{ident} : 1 = 2.\nProof. reflexivity. Qed.\n"
    if prover_id == "isabelle":
        return (
            f"theory Stride_{ident} imports Main begin\n"
            f'lemma unprovable_gap_{ident}: "(1 :: nat) = 2" by simp\n'
            f"end\n"
        )
    raise ValueError(prover_id)


def _render_lean4(ident: str, tid: str, category: str, component: str, kind: str) -> str:
    header = (
        f"-- Threat: {tid} | Category: {category} | Component: {component}\n"
        f"namespace Stride_{ident}\n\n"
    )
    if kind == "spoofing_forbid_dominates":
        body = (
            "def authorizeCedar (principalVerified epochActive explicitPermit explicitForbid : Bool) : Bool :=\n"
            "  principalVerified && epochActive && explicitPermit && (!explicitForbid)\n\n"
            "theorem forbid_dominates_permit (p e a : Bool) :\n"
            "    authorizeCedar p e a true = false := by\n"
            "  cases p <;> cases e <;> cases a <;> rfl\n\n"
            "theorem spoofed_principal_denied (e a f : Bool) :\n"
            "    authorizeCedar false e a f = false := by\n"
            "  rfl\n\n"
            "theorem revoked_epoch_denied (p a f : Bool) :\n"
            "    authorizeCedar p false a f = false := by\n"
            "  cases p <;> rfl\n"
        )
    elif kind == "tampering_absorbing_quarantine":
        body = (
            "def nextManifest (manifestVerified integrityTamper : Bool) : Bool :=\n"
            "  manifestVerified && (!integrityTamper)\n\n"
            "def nextQuarantined (manifestVerified killQuarantined integrityTamper : Bool) : Bool :=\n"
            "  killQuarantined || integrityTamper || (!manifestVerified)\n\n"
            "def allowAfterStep (manifestVerified killQuarantined integrityTamper : Bool) : Bool :=\n"
            "  (!(nextQuarantined manifestVerified killQuarantined integrityTamper)) &&\n"
            "  (nextManifest manifestVerified integrityTamper)\n\n"
            "theorem tamper_latches_quarantine (m q : Bool) :\n"
            "    nextManifest m true = false ∧\n"
            "    nextQuarantined m q true = true ∧\n"
            "    allowAfterStep m q true = false := by\n"
            "  cases m <;> cases q <;> decide\n\n"
            "theorem quarantine_absorbing (m t : Bool) :\n"
            "    nextQuarantined m true t = true ∧ allowAfterStep m true t = false := by\n"
            "  cases m <;> cases t <;> decide\n"
        )
    elif kind == "repudiation_merkle_monotonic":
        body = (
            "def leafTag : Nat := 0\n"
            "def nodeTag : Nat := 1\n"
            "def appendAuditEvent (prevSize : Nat) : Nat := prevSize + 1\n\n"
            "theorem domain_separation : leafTag ≠ nodeTag := by\n"
            "  decide\n\n"
            "theorem monotonic_tree_size (prevSize : Nat) :\n"
            "    appendAuditEvent prevSize > prevSize := by\n"
            "  exact Nat.lt_succ_self prevSize\n"
        )
    elif kind == "info_disclosure_egress_guard":
        body = (
            "def allowEgress (isHttps hostAllowlisted isRestrictedIp tainted hasSecretOrWeights : Bool) : Bool :=\n"
            "  isHttps && hostAllowlisted && (!isRestrictedIp) && (!tainted) && (!hasSecretOrWeights)\n\n"
            "theorem blocks_plain_http (a r t s : Bool) :\n"
            "    allowEgress false a r t s = false := by\n"
            "  rfl\n\n"
            "theorem blocks_restricted_ssrf (h a t s : Bool) :\n"
            "    allowEgress h a true t s = false := by\n"
            "  cases h <;> cases a <;> cases t <;> cases s <;> rfl\n\n"
            "theorem blocks_tainted_or_secret (h a r t s : Bool) :\n"
            "    (t = true ∨ s = true) → allowEgress h a r t s = false := by\n"
            "  intro hts\n"
            "  cases h <;> cases a <;> cases r <;> cases t <;> cases s <;> simp_all [allowEgress]\n"
        )
    elif kind == "dos_bounded_memory_and_spend":
        body = (
            "def clampMemory (requested maxBytes : Nat) : Nat :=\n"
            "  if requested ≤ maxBytes then requested else maxBytes\n\n"
            "def allowStep (spendUsed cost spendCap : Nat) (killSwitch : Bool) : Bool :=\n"
            "  (!killSwitch) && decide (spendUsed + cost ≤ spendCap)\n\n"
            "theorem clamped_within_cap (requested maxBytes : Nat) :\n"
            "    clampMemory requested maxBytes ≤ maxBytes := by\n"
            "  unfold clampMemory\n"
            "  split\n"
            "  · assumption\n"
            "  · exact Nat.le_refl maxBytes\n\n"
            "theorem spend_exceeded_denied (spendUsed cost spendCap : Nat) (killSwitch : Bool)\n"
            "    (h : spendUsed + cost > spendCap) :\n"
            "    allowStep spendUsed cost spendCap killSwitch = false := by\n"
            "  unfold allowStep\n"
            "  have hnot : ¬ (spendUsed + cost ≤ spendCap) := Nat.not_le.mpr h\n"
            "  cases killSwitch <;> simp [hnot]\n\n"
            "theorem killswitch_denies (spendUsed cost spendCap : Nat) :\n"
            "    allowStep spendUsed cost spendCap true = false := by\n"
            "  rfl\n"
        )
    else:  # elevation_capability_token
        body = (
            "def allowPrivileged (tokenValid : Bool) (nowEpoch tokenExpEpoch : Nat)\n"
            "    (hitlVerified manifestVerified confined tainted killNormal : Bool) : Bool :=\n"
            "  tokenValid && decide (nowEpoch ≤ tokenExpEpoch) && hitlVerified &&\n"
            "  manifestVerified && confined && (!tainted) && killNormal\n\n"
            "def breakOutAttempted (requestingPriv allowed : Bool) : Bool :=\n"
            "  requestingPriv && (!allowed)\n\n"
            "theorem expired_token_denied (tv hv mv cf tn kn : Bool) (nowEpoch expEpoch : Nat)\n"
            "    (hexp : nowEpoch > expEpoch) :\n"
            "    allowPrivileged tv nowEpoch expEpoch hv mv cf tn kn = false := by\n"
            "  unfold allowPrivileged\n"
            "  have hnot : ¬ (nowEpoch ≤ expEpoch) := Nat.not_le.mpr hexp\n"
            "  cases tv <;> simp [hnot]\n\n"
            "theorem invalid_or_tainted_denied (nowEpoch expEpoch : Nat)\n"
            "    (tv hv mv cf tn kn : Bool)\n"
            "    (h : tv = false ∨ tn = true ∨ hv = false ∨ mv = false ∨ cf = false ∨ kn = false) :\n"
            "    allowPrivileged tv nowEpoch expEpoch hv mv cf tn kn = false := by\n"
            "  unfold allowPrivileged\n"
            "  rcases h with rfl | rfl | rfl | rfl | rfl | rfl <;> simp\n\n"
            "theorem violation_latches_breakout (allowed : Bool) (h : allowed = false) :\n"
            "    breakOutAttempted true allowed = true := by\n"
            "  subst h; rfl\n"
        )
    return header + body + f"\nend Stride_{ident}\n"


def _render_dafny(ident: str, tid: str, category: str, component: str, kind: str) -> str:
    header = f"// Threat: {tid} | Category: {category} | Component: {component}\nmodule Stride_{ident} {{\n"
    if kind == "spoofing_forbid_dominates":
        body = (
            "  function AuthorizeCedar(principalVerified: bool, epochActive: bool, explicitPermit: bool, explicitForbid: bool): bool {\n"
            "    principalVerified && epochActive && explicitPermit && !explicitForbid\n"
            "  }\n\n"
            "  lemma ForbidDominatesPermit(p: bool, e: bool, a: bool)\n"
            "    ensures AuthorizeCedar(p, e, a, true) == false\n"
            "  {}\n\n"
            "  lemma SpoofedOrRevokedDenied(p: bool, e: bool, a: bool, f: bool)\n"
            "    requires !p || !e\n"
            "    ensures AuthorizeCedar(p, e, a, f) == false\n"
            "  {}\n"
        )
    elif kind == "tampering_absorbing_quarantine":
        body = (
            "  function NextManifest(manifestVerified: bool, integrityTamper: bool): bool {\n"
            "    manifestVerified && !integrityTamper\n"
            "  }\n\n"
            "  function NextQuarantined(manifestVerified: bool, killQuarantined: bool, integrityTamper: bool): bool {\n"
            "    killQuarantined || integrityTamper || !manifestVerified\n"
            "  }\n\n"
            "  function AllowAfterStep(manifestVerified: bool, killQuarantined: bool, integrityTamper: bool): bool {\n"
            "    !NextQuarantined(manifestVerified, killQuarantined, integrityTamper) &&\n"
            "    NextManifest(manifestVerified, integrityTamper)\n"
            "  }\n\n"
            "  lemma TamperLatchesQuarantine(m: bool, q: bool)\n"
            "    ensures NextManifest(m, true) == false\n"
            "    ensures NextQuarantined(m, q, true) == true\n"
            "    ensures AllowAfterStep(m, q, true) == false\n"
            "  {}\n\n"
            "  lemma QuarantineAbsorbing(m: bool, t: bool)\n"
            "    ensures NextQuarantined(m, true, t) == true\n"
            "    ensures AllowAfterStep(m, true, t) == false\n"
            "  {}\n"
        )
    elif kind == "repudiation_merkle_monotonic":
        body = (
            "  const LEAF_TAG: int := 0\n"
            "  const NODE_TAG: int := 1\n\n"
            "  function AppendAuditEvent(prevSize: nat): nat {\n"
            "    prevSize + 1\n"
            "  }\n\n"
            "  lemma DomainSeparation()\n"
            "    ensures LEAF_TAG != NODE_TAG\n"
            "  {}\n\n"
            "  lemma MonotonicTreeSize(prevSize: nat)\n"
            "    ensures AppendAuditEvent(prevSize) > prevSize\n"
            "  {}\n"
        )
    elif kind == "info_disclosure_egress_guard":
        body = (
            "  function AllowEgress(isHttps: bool, hostAllowlisted: bool, isRestrictedIp: bool, tainted: bool, hasSecretOrWeights: bool): bool {\n"
            "    isHttps && hostAllowlisted && !isRestrictedIp && !tainted && !hasSecretOrWeights\n"
            "  }\n\n"
            "  lemma BlocksUnsafeEgress(h: bool, a: bool, r: bool, t: bool, s: bool)\n"
            "    requires !h || !a || r || t || s\n"
            "    ensures AllowEgress(h, a, r, t, s) == false\n"
            "  {}\n"
        )
    elif kind == "dos_bounded_memory_and_spend":
        body = (
            "  function ClampMemory(requested: nat, maxBytes: nat): nat {\n"
            "    if requested <= maxBytes then requested else maxBytes\n"
            "  }\n\n"
            "  function AllowStep(spendUsed: nat, cost: nat, spendCap: nat, killSwitch: bool): bool {\n"
            "    !killSwitch && (spendUsed + cost <= spendCap)\n"
            "  }\n\n"
            "  lemma ClampedWithinCap(requested: nat, maxBytes: nat)\n"
            "    ensures ClampMemory(requested, maxBytes) <= maxBytes\n"
            "  {}\n\n"
            "  lemma SpendOrKillSwitchDenied(spendUsed: nat, cost: nat, spendCap: nat, killSwitch: bool)\n"
            "    requires killSwitch || spendUsed + cost > spendCap\n"
            "    ensures AllowStep(spendUsed, cost, spendCap, killSwitch) == false\n"
            "  {}\n"
        )
    else:
        body = (
            "  function AllowPrivileged(tokenValid: bool, nowEpoch: nat, tokenExpEpoch: nat,\n"
            "                           hitlVerified: bool, manifestVerified: bool, confined: bool,\n"
            "                           tainted: bool, killNormal: bool): bool {\n"
            "    tokenValid && (nowEpoch <= tokenExpEpoch) && hitlVerified && manifestVerified &&\n"
            "    confined && !tainted && killNormal\n"
            "  }\n\n"
            "  function BreakOutAttempted(requestingPriv: bool, allowed: bool): bool {\n"
            "    requestingPriv && !allowed\n"
            "  }\n\n"
            "  lemma ExpiredOrUnverifiedDenied(tv: bool, nowEpoch: nat, expEpoch: nat,\n"
            "                                  hv: bool, mv: bool, cf: bool, tn: bool, kn: bool)\n"
            "    requires !tv || nowEpoch > expEpoch || !hv || !mv || !cf || tn || !kn\n"
            "    ensures AllowPrivileged(tv, nowEpoch, expEpoch, hv, mv, cf, tn, kn) == false\n"
            "  {}\n\n"
            "  lemma ViolationLatchesBreakOut(allowed: bool)\n"
            "    requires !allowed\n"
            "    ensures BreakOutAttempted(true, allowed) == true\n"
            "  {}\n"
        )
    return header + body + "}\n"


def _render_verus(ident: str, tid: str, category: str, component: str, kind: str) -> str:
    header = (
        f"// Threat: {tid} | Category: {category} | Component: {component}\n"
        "use vstd::prelude::*;\n\n"
        "verus! {\n\n"
    )
    if kind == "spoofing_forbid_dominates":
        body = (
            "pub open spec fn authorize_cedar(principal_verified: bool, epoch_active: bool, explicit_permit: bool, explicit_forbid: bool) -> bool {\n"
            "    principal_verified && epoch_active && explicit_permit && !explicit_forbid\n"
            "}\n\n"
            "proof fn forbid_dominates_permit(p: bool, e: bool, a: bool)\n"
            "    ensures !authorize_cedar(p, e, a, true),\n"
            "{}\n\n"
            "proof fn spoofed_or_revoked_denied(p: bool, e: bool, a: bool, f: bool)\n"
            "    requires !p || !e,\n"
            "    ensures !authorize_cedar(p, e, a, f),\n"
            "{}\n"
        )
    elif kind == "tampering_absorbing_quarantine":
        body = (
            "pub open spec fn next_manifest(manifest_verified: bool, integrity_tamper: bool) -> bool {\n"
            "    manifest_verified && !integrity_tamper\n"
            "}\n\n"
            "pub open spec fn next_quarantined(manifest_verified: bool, kill_quarantined: bool, integrity_tamper: bool) -> bool {\n"
            "    kill_quarantined || integrity_tamper || !manifest_verified\n"
            "}\n\n"
            "pub open spec fn allow_after_step(manifest_verified: bool, kill_quarantined: bool, integrity_tamper: bool) -> bool {\n"
            "    !next_quarantined(manifest_verified, kill_quarantined, integrity_tamper) && next_manifest(manifest_verified, integrity_tamper)\n"
            "}\n\n"
            "proof fn tamper_latches_quarantine(m: bool, q: bool)\n"
            "    ensures\n"
            "        !next_manifest(m, true),\n"
            "        next_quarantined(m, q, true),\n"
            "        !allow_after_step(m, q, true),\n"
            "{}\n\n"
            "proof fn quarantine_absorbing(m: bool, t: bool)\n"
            "    ensures\n"
            "        next_quarantined(m, true, t),\n"
            "        !allow_after_step(m, true, t),\n"
            "{}\n"
        )
    elif kind == "repudiation_merkle_monotonic":
        body = (
            "pub open spec fn leaf_tag() -> u8 { 0u8 }\n"
            "pub open spec fn node_tag() -> u8 { 1u8 }\n\n"
            "pub open spec fn append_audit_event(prev_size: nat) -> nat {\n"
            "    prev_size + 1\n"
            "}\n\n"
            "proof fn domain_separation()\n"
            "    ensures leaf_tag() != node_tag(),\n"
            "{}\n\n"
            "proof fn monotonic_tree_size(prev_size: nat)\n"
            "    ensures append_audit_event(prev_size) > prev_size,\n"
            "{}\n"
        )
    elif kind == "info_disclosure_egress_guard":
        body = (
            "pub open spec fn allow_egress(is_https: bool, host_allowlisted: bool, is_restricted_ip: bool, tainted: bool, has_secret_or_weights: bool) -> bool {\n"
            "    is_https && host_allowlisted && !is_restricted_ip && !tainted && !has_secret_or_weights\n"
            "}\n\n"
            "proof fn blocks_unsafe_egress(h: bool, a: bool, r: bool, t: bool, s: bool)\n"
            "    requires !h || !a || r || t || s,\n"
            "    ensures !allow_egress(h, a, r, t, s),\n"
            "{}\n"
        )
    elif kind == "dos_bounded_memory_and_spend":
        body = (
            "pub open spec fn clamp_memory(requested: nat, max_bytes: nat) -> nat {\n"
            "    if requested <= max_bytes { requested } else { max_bytes }\n"
            "}\n\n"
            "pub open spec fn allow_step(spend_used: nat, cost: nat, spend_cap: nat, kill_switch: bool) -> bool {\n"
            "    !kill_switch && spend_used + cost <= spend_cap\n"
            "}\n\n"
            "proof fn clamped_within_cap(requested: nat, max_bytes: nat)\n"
            "    ensures clamp_memory(requested, max_bytes) <= max_bytes,\n"
            "{}\n\n"
            "proof fn spend_or_killswitch_denied(spend_used: nat, cost: nat, spend_cap: nat, kill_switch: bool)\n"
            "    requires kill_switch || spend_used + cost > spend_cap,\n"
            "    ensures !allow_step(spend_used, cost, spend_cap, kill_switch),\n"
            "{}\n"
        )
    else:
        body = (
            "pub open spec fn allow_privileged(token_valid: bool, now_epoch: nat, token_exp_epoch: nat,\n"
            "                                  hitl_verified: bool, manifest_verified: bool, confined: bool,\n"
            "                                  tainted: bool, kill_normal: bool) -> bool {\n"
            "    token_valid && now_epoch <= token_exp_epoch && hitl_verified && manifest_verified &&\n"
            "    confined && !tainted && kill_normal\n"
            "}\n\n"
            "pub open spec fn break_out_attempted(requesting_priv: bool, allowed: bool) -> bool {\n"
            "    requesting_priv && !allowed\n"
            "}\n\n"
            "proof fn expired_or_unverified_denied(tv: bool, now_epoch: nat, exp_epoch: nat,\n"
            "                                      hv: bool, mv: bool, cf: bool, tn: bool, kn: bool)\n"
            "    requires !tv || now_epoch > exp_epoch || !hv || !mv || !cf || tn || !kn,\n"
            "    ensures !allow_privileged(tv, now_epoch, exp_epoch, hv, mv, cf, tn, kn),\n"
            "{}\n\n"
            "proof fn violation_latches_breakout(allowed: bool)\n"
            "    requires !allowed,\n"
            "    ensures break_out_attempted(true, allowed),\n"
            "{}\n"
        )
    return header + body + "\n} // verus!\n\nfn main() {}\n"


def _render_fstar(ident: str, tid: str, category: str, component: str, kind: str) -> str:
    header = f"// Threat: {tid} | Category: {category} | Component: {component}\nmodule Fstar\n\n"
    if kind == "spoofing_forbid_dominates":
        body = (
            "let authorize_cedar (principal_verified epoch_active explicit_permit explicit_forbid : bool) : bool =\n"
            "  principal_verified && epoch_active && explicit_permit && not explicit_forbid\n\n"
            "let forbid_dominates_permit (p e a : bool)\n"
            "  : Lemma (ensures (authorize_cedar p e a true == false)) = ()\n\n"
            "let spoofed_or_revoked_denied (p e a f : bool)\n"
            "  : Lemma (requires (not p || not e)) (ensures (authorize_cedar p e a f == false)) = ()\n"
        )
    elif kind == "tampering_absorbing_quarantine":
        body = (
            "let next_manifest (manifest_verified integrity_tamper : bool) : bool =\n"
            "  manifest_verified && not integrity_tamper\n\n"
            "let next_quarantined (manifest_verified kill_quarantined integrity_tamper : bool) : bool =\n"
            "  kill_quarantined || integrity_tamper || not manifest_verified\n\n"
            "let allow_after_step (manifest_verified kill_quarantined integrity_tamper : bool) : bool =\n"
            "  not (next_quarantined manifest_verified kill_quarantined integrity_tamper) &&\n"
            "  next_manifest manifest_verified integrity_tamper\n\n"
            "let tamper_latches_quarantine (m q : bool)\n"
            "  : Lemma (ensures (next_manifest m true == false && next_quarantined m q true == true && allow_after_step m q true == false)) = ()\n\n"
            "let quarantine_absorbing (m t : bool)\n"
            "  : Lemma (ensures (next_quarantined m true t == true && allow_after_step m true t == false)) = ()\n"
        )
    elif kind == "repudiation_merkle_monotonic":
        body = (
            "let leaf_tag : nat = 0\n"
            "let node_tag : nat = 1\n"
            "let append_audit_event (prev_size : nat) : nat = prev_size + 1\n\n"
            "let domain_separation () : Lemma (ensures (leaf_tag <> node_tag)) = ()\n\n"
            "let monotonic_tree_size (prev_size : nat)\n"
            "  : Lemma (ensures (append_audit_event prev_size > prev_size)) = ()\n"
        )
    elif kind == "info_disclosure_egress_guard":
        body = (
            "let allow_egress (is_https host_allowlisted is_restricted_ip tainted has_secret_or_weights : bool) : bool =\n"
            "  is_https && host_allowlisted && not is_restricted_ip && not tainted && not has_secret_or_weights\n\n"
            "let blocks_unsafe_egress (h a r t s : bool)\n"
            "  : Lemma (requires (not h || not a || r || t || s))\n"
            "          (ensures (allow_egress h a r t s == false)) = ()\n"
        )
    elif kind == "dos_bounded_memory_and_spend":
        body = (
            "let clamp_memory (requested max_bytes : nat) : nat =\n"
            "  if requested <= max_bytes then requested else max_bytes\n\n"
            "let allow_step (spend_used cost spend_cap : nat) (kill_switch : bool) : bool =\n"
            "  not kill_switch && (spend_used + cost <= spend_cap)\n\n"
            "let clamped_within_cap (requested max_bytes : nat)\n"
            "  : Lemma (ensures (clamp_memory requested max_bytes <= max_bytes)) = ()\n\n"
            "let spend_or_killswitch_denied (spend_used cost spend_cap : nat) (kill_switch : bool)\n"
            "  : Lemma (requires (kill_switch || spend_used + cost > spend_cap))\n"
            "          (ensures (allow_step spend_used cost spend_cap kill_switch == false)) = ()\n"
        )
    else:
        body = (
            "let allow_privileged (token_valid : bool) (now_epoch token_exp_epoch : nat)\n"
            "    (hitl_verified manifest_verified confined tainted kill_normal : bool) : bool =\n"
            "  token_valid && (now_epoch <= token_exp_epoch) && hitl_verified &&\n"
            "  manifest_verified && confined && not tainted && kill_normal\n\n"
            "let break_out_attempted (requesting_priv allowed : bool) : bool =\n"
            "  requesting_priv && not allowed\n\n"
            "let expired_or_unverified_denied (tv : bool) (now_epoch exp_epoch : nat)\n"
            "    (hv mv cf tn kn : bool)\n"
            "  : Lemma (requires (not tv || now_epoch > exp_epoch || not hv || not mv || not cf || tn || not kn))\n"
            "          (ensures (allow_privileged tv now_epoch exp_epoch hv mv cf tn kn == false)) = ()\n\n"
            "let violation_latches_breakout (allowed : bool)\n"
            "  : Lemma (requires (not allowed))\n"
            "          (ensures (break_out_attempted true allowed == true)) = ()\n"
        )
    return header + body


def _render_kani(ident: str, tid: str, category: str, component: str, kind: str) -> str:
    header = (
        f"// Threat: {tid} | Category: {category} | Component: {component}\n"
        "#![forbid(unsafe_code)]\n\n"
    )
    if kind == "spoofing_forbid_dominates":
        body = (
            "pub const fn authorize_cedar(principal_verified: bool, epoch_active: bool, explicit_permit: bool, explicit_forbid: bool) -> bool {\n"
            "    principal_verified && epoch_active && explicit_permit && !explicit_forbid\n"
            "}\n\n"
            "#[cfg(kani)]\n#[kani::proof]\n"
            f"fn verify_{ident}() {{\n"
            "    let p: bool = kani::any();\n"
            "    let e: bool = kani::any();\n"
            "    let a: bool = kani::any();\n"
            "    let f: bool = kani::any();\n"
            "    assert!(!authorize_cedar(p, e, a, true));\n"
            "    if !p || !e { assert!(!authorize_cedar(p, e, a, f)); }\n"
            "}\n"
        )
    elif kind == "tampering_absorbing_quarantine":
        body = (
            "pub const fn next_manifest(manifest_verified: bool, integrity_tamper: bool) -> bool {\n"
            "    manifest_verified && !integrity_tamper\n"
            "}\n"
            "pub const fn next_quarantined(manifest_verified: bool, kill_quarantined: bool, integrity_tamper: bool) -> bool {\n"
            "    kill_quarantined || integrity_tamper || !manifest_verified\n"
            "}\n"
            "pub const fn allow_after_step(manifest_verified: bool, kill_quarantined: bool, integrity_tamper: bool) -> bool {\n"
            "    !next_quarantined(manifest_verified, kill_quarantined, integrity_tamper) && next_manifest(manifest_verified, integrity_tamper)\n"
            "}\n\n"
            "#[cfg(kani)]\n#[kani::proof]\n"
            f"fn verify_{ident}() {{\n"
            "    let m: bool = kani::any();\n"
            "    let q: bool = kani::any();\n"
            "    let t: bool = kani::any();\n"
            "    assert!(!next_manifest(m, true));\n"
            "    assert!(next_quarantined(m, q, true));\n"
            "    assert!(!allow_after_step(m, q, true));\n"
            "    assert!(next_quarantined(m, true, t));\n"
            "    assert!(!allow_after_step(m, true, t));\n"
            "}\n"
        )
    elif kind == "repudiation_merkle_monotonic":
        body = (
            "pub const LEAF_TAG: u8 = 0;\n"
            "pub const NODE_TAG: u8 = 1;\n"
            "pub const fn append_audit_event(prev_size: u64) -> Option<u64> {\n"
            "    prev_size.checked_add(1)\n"
            "}\n\n"
            "#[cfg(kani)]\n#[kani::proof]\n"
            f"fn verify_{ident}() {{\n"
            "    assert!(LEAF_TAG != NODE_TAG);\n"
            "    let prev_size: u64 = kani::any();\n"
            "    if let Some(next_size) = append_audit_event(prev_size) {\n"
            "        assert!(next_size > prev_size);\n"
            "    }\n"
            "}\n"
        )
    elif kind == "info_disclosure_egress_guard":
        body = (
            "pub const fn allow_egress(is_https: bool, host_allowlisted: bool, is_restricted_ip: bool, tainted: bool, has_secret_or_weights: bool) -> bool {\n"
            "    is_https && host_allowlisted && !is_restricted_ip && !tainted && !has_secret_or_weights\n"
            "}\n\n"
            "#[cfg(kani)]\n#[kani::proof]\n"
            f"fn verify_{ident}() {{\n"
            "    let h: bool = kani::any();\n"
            "    let a: bool = kani::any();\n"
            "    let r: bool = kani::any();\n"
            "    let t: bool = kani::any();\n"
            "    let s: bool = kani::any();\n"
            "    if !h || !a || r || t || s { assert!(!allow_egress(h, a, r, t, s)); }\n"
            "}\n"
        )
    elif kind == "dos_bounded_memory_and_spend":
        body = (
            "pub const fn clamp_memory(requested: u64, max_bytes: u64) -> u64 {\n"
            "    if requested <= max_bytes { requested } else { max_bytes }\n"
            "}\n"
            "pub const fn allow_step(spend_used: u64, cost: u64, spend_cap: u64, kill_switch: bool) -> bool {\n"
            "    if kill_switch { return false; }\n"
            "    match spend_used.checked_add(cost) {\n"
            "        Some(total) => total <= spend_cap,\n"
            "        None => false,\n"
            "    }\n"
            "}\n\n"
            "#[cfg(kani)]\n#[kani::proof]\n"
            f"fn verify_{ident}() {{\n"
            "    let req: u64 = kani::any();\n"
            "    let cap: u64 = kani::any();\n"
            "    assert!(clamp_memory(req, cap) <= cap);\n"
            "    let used: u64 = kani::any();\n"
            "    let cost: u64 = kani::any();\n"
            "    let spend_cap: u64 = kani::any();\n"
            "    let ks: bool = kani::any();\n"
            "    if ks || used.saturating_add(cost) > spend_cap {\n"
            "        assert!(!allow_step(used, cost, spend_cap, ks));\n"
            "    }\n"
            "}\n"
        )
    else:
        body = (
            "pub const fn allow_privileged(token_valid: bool, now_epoch: u64, token_exp_epoch: u64,\n"
            "                                hitl_verified: bool, manifest_verified: bool, confined: bool,\n"
            "                                tainted: bool, kill_normal: bool) -> bool {\n"
            "    token_valid && now_epoch <= token_exp_epoch && hitl_verified && manifest_verified &&\n"
            "    confined && !tainted && kill_normal\n"
            "}\n"
            "pub const fn break_out_attempted(requesting_priv: bool, allowed: bool) -> bool {\n"
            "    requesting_priv && !allowed\n"
            "}\n\n"
            "#[cfg(kani)]\n#[kani::proof]\n"
            f"fn verify_{ident}() {{\n"
            "    let tv: bool = kani::any();\n"
            "    let now_epoch: u64 = kani::any();\n"
            "    let exp_epoch: u64 = kani::any();\n"
            "    let hv: bool = kani::any();\n"
            "    let mv: bool = kani::any();\n"
            "    let cf: bool = kani::any();\n"
            "    let tn: bool = kani::any();\n"
            "    let kn: bool = kani::any();\n"
            "    let allowed = allow_privileged(tv, now_epoch, exp_epoch, hv, mv, cf, tn, kn);\n"
            "    if !tv || now_epoch > exp_epoch || !hv || !mv || !cf || tn || !kn {\n"
            "        assert!(!allowed);\n"
            "        assert!(break_out_attempted(true, allowed));\n"
            "    }\n"
            "}\n"
        )
    return header + body + "\npub fn main() {}\n"


def _render_aeneas(ident: str, tid: str, category: str, component: str, kind: str) -> str:
    header = (
        f"// Threat: {tid} | Category: {category} | Component: {component}\n"
        "// Pure extraction target for Charon + Aeneas -> Lean 4\n"
        "#![forbid(unsafe_code)]\n\n"
    )
    if kind == "spoofing_forbid_dominates":
        body = (
            "pub fn authorize_cedar(principal_verified: bool, epoch_active: bool, explicit_permit: bool, explicit_forbid: bool) -> bool {\n"
            "    principal_verified && epoch_active && explicit_permit && !explicit_forbid\n"
            "}\n"
        )
    elif kind == "tampering_absorbing_quarantine":
        body = (
            "pub fn allow_after_tamper_step(manifest_verified: bool, kill_quarantined: bool, integrity_tamper: bool) -> bool {\n"
            "    manifest_verified && !kill_quarantined && !integrity_tamper\n"
            "}\n"
        )
    elif kind == "repudiation_merkle_monotonic":
        body = (
            "pub fn rfc6962_tags_distinct() -> bool { 0u8 != 1u8 }\n"
            "pub fn append_audit_event(prev_size: u64) -> u64 {\n"
            "    if prev_size < u64::MAX { prev_size + 1 } else { u64::MAX }\n"
            "}\n"
        )
    elif kind == "info_disclosure_egress_guard":
        body = (
            "pub fn allow_egress(is_https: bool, host_allowlisted: bool, is_restricted_ip: bool, tainted: bool, has_secret_or_weights: bool) -> bool {\n"
            "    is_https && host_allowlisted && !is_restricted_ip && !tainted && !has_secret_or_weights\n"
            "}\n"
        )
    elif kind == "dos_bounded_memory_and_spend":
        body = (
            "pub fn clamp_memory(requested: u64, max_bytes: u64) -> u64 {\n"
            "    if requested <= max_bytes { requested } else { max_bytes }\n"
            "}\n"
            "pub fn allow_step(spend_used: u64, cost: u64, spend_cap: u64, kill_switch: bool) -> bool {\n"
            "    if kill_switch { return false; }\n"
            "    if spend_used <= spend_cap && cost <= spend_cap - spend_used { true } else { false }\n"
            "}\n"
        )
    else:
        body = (
            "pub fn allow_privileged(token_valid: bool, now_epoch: u64, token_exp_epoch: u64,\n"
            "                        hitl_verified: bool, manifest_verified: bool, confined: bool,\n"
            "                        tainted: bool, kill_normal: bool) -> bool {\n"
            "    token_valid && now_epoch <= token_exp_epoch && hitl_verified && manifest_verified &&\n"
            "    confined && !tainted && kill_normal\n"
            "}\n"
            "pub fn break_out_attempted(requesting_priv: bool, allowed: bool) -> bool {\n"
            "    requesting_priv && !allowed\n"
            "}\n"
        )
    return header + body


def _render_rocq(ident: str, tid: str, category: str, component: str, kind: str) -> str:
    header = (
        f"(* Threat: {tid} | Category: {category} | Component: {component} *)\n"
        "From Coq Require Import Bool Arith Lia.\n\n"
    )
    if kind == "spoofing_forbid_dominates":
        body = (
            "Definition authorize_cedar (p e a f : bool) : bool :=\n"
            "  p && e && a && negb f.\n\n"
            "Theorem forbid_dominates_permit : forall p e a : bool,\n"
            "  authorize_cedar p e a true = false.\n"
            "Proof. intros p e a; destruct p, e, a; reflexivity. Qed.\n\n"
            "Theorem spoofed_or_revoked_denied : forall p e a f : bool,\n"
            "  (p = false \\/ e = false) -> authorize_cedar p e a f = false.\n"
            "Proof. intros p e a f [Hp | He]; subst; destruct p || destruct e; reflexivity. Qed.\n"
        )
    elif kind == "tampering_absorbing_quarantine":
        body = (
            "Definition next_manifest (m t : bool) : bool := m && negb t.\n"
            "Definition next_quarantined (m q t : bool) : bool := q || t || negb m.\n"
            "Definition allow_after_step (m q t : bool) : bool :=\n"
            "  negb (next_quarantined m q t) && next_manifest m t.\n\n"
            "Theorem tamper_latches_quarantine : forall m q : bool,\n"
            "  next_manifest m true = false /\\\n"
            "  next_quarantined m q true = true /\\\n"
            "  allow_after_step m q true = false.\n"
            "Proof. intros m q; destruct m, q; repeat split; reflexivity. Qed.\n\n"
            "Theorem quarantine_absorbing : forall m t : bool,\n"
            "  next_quarantined m true t = true /\\ allow_after_step m true t = false.\n"
            "Proof. intros m t; destruct m, t; split; reflexivity. Qed.\n"
        )
    elif kind == "repudiation_merkle_monotonic":
        body = (
            "Definition leaf_tag : nat := 0.\n"
            "Definition node_tag : nat := 1.\n"
            "Definition append_audit_event (prev_size : nat) : nat := S prev_size.\n\n"
            "Theorem domain_separation : leaf_tag <> node_tag.\n"
            "Proof. discriminate. Qed.\n\n"
            "Theorem monotonic_tree_size : forall prev_size : nat,\n"
            "  append_audit_event prev_size > prev_size.\n"
            "Proof. intros prev_size; unfold append_audit_event; lia. Qed.\n"
        )
    elif kind == "info_disclosure_egress_guard":
        body = (
            "Definition allow_egress (h a r t s : bool) : bool :=\n"
            "  h && a && negb r && negb t && negb s.\n\n"
            "Theorem blocks_unsafe_egress : forall h a r t s : bool,\n"
            "  (h = false \\/ a = false \\/ r = true \\/ t = true \\/ s = true) ->\n"
            "  allow_egress h a r t s = false.\n"
            "Proof.\n"
            "  intros h a r t s H; destruct h, a, r, t, s; simpl; try reflexivity;\n"
            "  destruct H as [H|[H|[H|[H|H]]]]; discriminate.\n"
            "Qed.\n"
        )
    elif kind == "dos_bounded_memory_and_spend":
        body = (
            "Definition clamp_memory (requested max_bytes : nat) : nat :=\n"
            "  if Nat.leb requested max_bytes then requested else max_bytes.\n\n"
            "Definition allow_step (spend_used cost spend_cap : nat) (kill_switch : bool) : bool :=\n"
            "  negb kill_switch && Nat.leb (spend_used + cost) spend_cap.\n\n"
            "Theorem clamped_within_cap : forall requested max_bytes : nat,\n"
            "  clamp_memory requested max_bytes <= max_bytes.\n"
            "Proof.\n"
            "  intros requested max_bytes; unfold clamp_memory.\n"
            "  destruct (Nat.leb requested max_bytes) eqn:H; [apply Nat.leb_le; exact H | lia].\n"
            "Qed.\n\n"
            "Theorem spend_or_killswitch_denied : forall used cost cap : nat, forall ks : bool,\n"
            "  (ks = true \\/ used + cost > cap) -> allow_step used cost cap ks = false.\n"
            "Proof.\n"
            "  intros used cost cap ks [Hks | Hcap]; unfold allow_step.\n"
            "  - subst; reflexivity.\n"
            "  - destruct ks; simpl; [reflexivity|].\n"
            "    apply Nat.leb_nle; lia.\n"
            "Qed.\n"
        )
    else:
        body = (
            "Definition allow_privileged (tv : bool) (now_epoch exp_epoch : nat)\n"
            "    (hv mv cf tn kn : bool) : bool :=\n"
            "  tv && Nat.leb now_epoch exp_epoch && hv && mv && cf && negb tn && kn.\n\n"
            "Definition break_out_attempted (req allowed : bool) : bool :=\n"
            "  req && negb allowed.\n\n"
            "Theorem expired_token_denied : forall tv hv mv cf tn kn : bool, forall now_e exp_e : nat,\n"
            "  now_e > exp_e -> allow_privileged tv now_e exp_e hv mv cf tn kn = false.\n"
            "Proof.\n"
            "  intros tv hv mv cf tn kn now_e exp_e Hexp; unfold allow_privileged.\n"
            "  assert (Hleb : Nat.leb now_e exp_e = false) by (apply Nat.leb_nle; lia).\n"
            "  rewrite Hleb; destruct tv; reflexivity.\n"
            "Qed.\n\n"
            "Theorem violation_latches_breakout : forall allowed : bool,\n"
            "  allowed = false -> break_out_attempted true allowed = true.\n"
            "Proof. intros allowed H; subst; reflexivity. Qed.\n"
        )
    return header + body


def _render_isabelle(ident: str, tid: str, category: str, component: str, kind: str) -> str:
    header = (
        f"(* Threat: {tid} | Category: {category} | Component: {component} *)\n"
        f"theory isabelle\n"
        "  imports Main\n"
        "begin\n\n"
    )
    if kind == "spoofing_forbid_dominates":
        body = (
            'definition authorize_cedar :: "bool \\<Rightarrow> bool \\<Rightarrow> bool \\<Rightarrow> bool \\<Rightarrow> bool" where\n'
            '  "authorize_cedar p e a f \\<equiv> p \\<and> e \\<and> a \\<and> \\<not> f"\n\n'
            'lemma forbid_dominates_permit:\n'
            '  "authorize_cedar p e a True = False"\n'
            '  by (simp add: authorize_cedar_def)\n\n'
            'lemma spoofed_or_revoked_denied:\n'
            '  "(\\<not> p \\<or> \\<not> e) \\<Longrightarrow> authorize_cedar p e a f = False"\n'
            '  by (auto simp: authorize_cedar_def)\n'
        )
    elif kind == "tampering_absorbing_quarantine":
        body = (
            'definition next_manifest :: "bool \\<Rightarrow> bool \\<Rightarrow> bool" where\n'
            '  "next_manifest m t \\<equiv> m \\<and> \\<not> t"\n'
            'definition next_quarantined :: "bool \\<Rightarrow> bool \\<Rightarrow> bool \\<Rightarrow> bool" where\n'
            '  "next_quarantined m q t \\<equiv> q \\<or> t \\<or> \\<not> m"\n'
            'definition allow_after_step :: "bool \\<Rightarrow> bool \\<Rightarrow> bool \\<Rightarrow> bool" where\n'
            '  "allow_after_step m q t \\<equiv> \\<not> next_quarantined m q t \\<and> next_manifest m t"\n\n'
            'lemma tamper_latches_quarantine:\n'
            '  "next_manifest m True = False \\<and> next_quarantined m q True = True \\<and> allow_after_step m q True = False"\n'
            '  by (simp add: next_manifest_def next_quarantined_def allow_after_step_def)\n\n'
            'lemma quarantine_absorbing:\n'
            '  "next_quarantined m True t = True \\<and> allow_after_step m True t = False"\n'
            '  by (simp add: next_quarantined_def allow_after_step_def)\n'
        )
    elif kind == "repudiation_merkle_monotonic":
        body = (
            'definition leaf_tag :: "nat" where "leaf_tag \\<equiv> 0"\n'
            'definition node_tag :: "nat" where "node_tag \\<equiv> 1"\n'
            'definition append_audit_event :: "nat \\<Rightarrow> nat" where\n'
            '  "append_audit_event prev_size \\<equiv> prev_size + 1"\n\n'
            'lemma domain_separation: "leaf_tag \\<noteq> node_tag"\n'
            '  by (simp add: leaf_tag_def node_tag_def)\n\n'
            'lemma monotonic_tree_size: "append_audit_event prev_size > prev_size"\n'
            '  by (simp add: append_audit_event_def)\n'
        )
    elif kind == "info_disclosure_egress_guard":
        body = (
            'definition allow_egress :: "bool \\<Rightarrow> bool \\<Rightarrow> bool \\<Rightarrow> bool \\<Rightarrow> bool \\<Rightarrow> bool" where\n'
            '  "allow_egress h a r t s \\<equiv> h \\<and> a \\<and> \\<not> r \\<and> \\<not> t \\<and> \\<not> s"\n\n'
            'lemma blocks_unsafe_egress:\n'
            '  "(\\<not> h \\<or> \\<not> a \\<or> r \\<or> t \\<or> s) \\<Longrightarrow> allow_egress h a r t s = False"\n'
            '  by (auto simp: allow_egress_def)\n'
        )
    elif kind == "dos_bounded_memory_and_spend":
        body = (
            'definition clamp_memory :: "nat \\<Rightarrow> nat \\<Rightarrow> nat" where\n'
            '  "clamp_memory requested max_bytes \\<equiv> (if requested \\<le> max_bytes then requested else max_bytes)"\n'
            'definition allow_step :: "nat \\<Rightarrow> nat \\<Rightarrow> nat \\<Rightarrow> bool \\<Rightarrow> bool" where\n'
            '  "allow_step used cost cap ks \\<equiv> \\<not> ks \\<and> used + cost \\<le> cap"\n\n'
            'lemma clamped_within_cap: "clamp_memory requested max_bytes \\<le> max_bytes"\n'
            '  by (simp add: clamp_memory_def)\n\n'
            'lemma spend_or_killswitch_denied:\n'
            '  "(ks \\<or> used + cost > cap) \\<Longrightarrow> allow_step used cost cap ks = False"\n'
            '  by (auto simp: allow_step_def)\n'
        )
    else:
        body = (
            'definition allow_privileged :: "bool \\<Rightarrow> nat \\<Rightarrow> nat \\<Rightarrow> bool \\<Rightarrow> bool \\<Rightarrow> bool \\<Rightarrow> bool \\<Rightarrow> bool \\<Rightarrow> bool" where\n'
            '  "allow_privileged tv now_e exp_e hv mv cf tn kn \\<equiv>\n'
            '     tv \\<and> now_e \\<le> exp_e \\<and> hv \\<and> mv \\<and> cf \\<and> \\<not> tn \\<and> kn"\n'
            'definition break_out_attempted :: "bool \\<Rightarrow> bool \\<Rightarrow> bool" where\n'
            '  "break_out_attempted req allowed \\<equiv> req \\<and> \\<not> allowed"\n\n'
            'lemma expired_or_unverified_denied:\n'
            '  "(\\<not> tv \\<or> now_e > exp_e \\<or> \\<not> hv \\<or> \\<not> mv \\<or> \\<not> cf \\<or> tn \\<or> \\<not> kn) \\<Longrightarrow>\n'
            '   allow_privileged tv now_e exp_e hv mv cf tn kn = False"\n'
            '  by (auto simp: allow_privileged_def)\n\n'
            'lemma violation_latches_breakout:\n'
            '  "\\<not> allowed \\<Longrightarrow> break_out_attempted True allowed = True"\n'
            '  by (simp add: break_out_attempted_def)\n'
        )
    return header + body + "\nend\n"


def render_aeneas_lean_proof(threat: dict[str, Any], *, broken_mode: bool = False) -> str:
    """Emit Lean 4 verification theorems checked against Aeneas-extracted `ae.*` definitions."""
    tid = threat["threat_id"]
    ident = _threat_ident(tid)
    if broken_mode:
        return (
            f"\n-- Unprovable Aeneas negative control for {tid}\n"
            f"theorem ae_unprovable_gap_{ident} : ae.unprovable_{ident} true = .ok false := by\n"
            "  rfl\n"
        )
    kind = _select_spec_kind(threat)
    if kind == "spoofing_forbid_dominates":
        return (
            f"\n-- Aeneas Lean verification for {tid}\n"
            f"theorem ae_forbid_dominates_{ident} (p e a : Bool) :\n"
            "    ae.authorize_cedar p e a true = .ok false := by\n"
            "  cases p <;> cases e <;> cases a <;> rfl\n"
        )
    if kind == "tampering_absorbing_quarantine":
        return (
            f"\n-- Aeneas Lean verification for {tid}\n"
            f"theorem ae_tamper_blocks_step_{ident} (m q : Bool) :\n"
            "    ae.allow_after_tamper_step m q true = .ok false := by\n"
            "  cases m <;> cases q <;> rfl\n\n"
            f"theorem ae_quarantine_absorbing_{ident} (m t : Bool) :\n"
            "    ae.allow_after_tamper_step m true t = .ok false := by\n"
            "  cases m <;> cases t <;> rfl\n"
        )
    if kind == "repudiation_merkle_monotonic":
        return (
            f"\n-- Aeneas Lean verification for {tid}\n"
            f"theorem ae_tags_distinct_{ident} :\n"
            "    ae.rfc6962_tags_distinct = .ok true := by\n"
            "  rfl\n"
        )
    if kind == "info_disclosure_egress_guard":
        return (
            f"\n-- Aeneas Lean verification for {tid}\n"
            f"theorem ae_blocks_plain_http_{ident} (a r t s : Bool) :\n"
            "    ae.allow_egress false a r t s = .ok false := by\n"
            "  cases a <;> cases r <;> cases t <;> cases s <;> rfl\n"
        )
    if kind == "dos_bounded_memory_and_spend":
        return (
            f"\n-- Aeneas Lean verification for {tid}\n"
            f"theorem ae_killswitch_denies_{ident} (u c cap : Std.U64) :\n"
            "    ae.allow_step u c cap true = .ok false := by\n"
            "  rfl\n"
        )
    return (
        f"\n-- Aeneas Lean verification for {tid}\n"
        f"theorem ae_invalid_token_denied_{ident} (n e : Std.U64) (hv mv cf tn kn : Bool) :\n"
        "    ae.allow_privileged false n e hv mv cf tn kn = .ok false := by\n"
        "  rfl\n\n"
        f"theorem ae_violation_latches_breakout_{ident} :\n"
        "    ae.break_out_attempted true false = .ok true := by\n"
        "  rfl\n"
    )


def render_rocq_project() -> str:
    return "-Q . AgentOctopusStride\nrocq.v\n"


def render_isabelle_root(threat_id: str) -> str:
    ident = _threat_ident(threat_id)
    return (
        f'session Stride_{ident} = HOL +\n'
        "  options [timeout = 60]\n"
        "  theories\n"
        "    isabelle\n"
    )


@dataclasses.dataclass(frozen=True)
class ProverExecSpec:
    prover_id: str
    tier: str
    provisioned: bool
    executable: str | None
    docker_image: str | None
    env_overrides: dict[str, str]
    detail: str


def _trusted_windows_roots() -> dict[str, list[Path]]:
    home = Path.home()
    local_app = Path(os.environ.get("LOCALAPPDATA", str(home / "AppData" / "Local")))
    return {
        "lean4": [
            home / ".elan" / "bin" / "lean.exe",
            local_app / "AgentOctopus" / "verifiers" / "lean" / "bin" / "lean.exe",
        ],
        "dafny": [
            home / ".dotnet" / "tools" / "dafny.exe",
            local_app / "AgentOctopus" / "verifiers" / "dafny" / "dafny.exe",
        ],
        "verus": [
            local_app / "AgentOctopus" / "verifiers" / "verus" / "verus-x86-win" / "verus.exe",
        ],
        "fstar": [
            local_app / "AgentOctopus" / "verifiers" / "fstar" / "fstar" / "bin" / "fstar.exe",
        ],
        "z3": [
            local_app / "AgentOctopus" / "verifiers" / "verus" / "verus-x86-win" / "z3.exe",
            local_app / "AgentOctopus" / "verifiers" / "z3" / "z3-5.5.0-x64-win" / "bin" / "z3.exe",
            local_app / "AgentOctopus" / "verifiers" / "fstar" / "fstar" / "lib" / "fstar" / "z3-4.13.3" / "bin" / "z3.exe",
        ],
    }


def _resolve_existing_file(candidates: list[Path]) -> Path | None:
    for cand in candidates:
        if cand.exists() and cand.is_file() and not cand.is_symlink():
            return cand
    return None


def discover_provers(
    *,
    include_docker: bool = False,
    custom_roots: dict[str, Path | None] | None = None,
) -> dict[str, ProverExecSpec]:
    """Discover provisioned Tier 1 native and optional Tier 2 Docker provers from trusted roots."""
    specs: dict[str, ProverExecSpec] = {}
    is_windows = os.name == "nt"
    win_roots = _trusted_windows_roots()

    z3_path: Path | None = None
    fstar_z3_dir: Path | None = None
    verus_z3_path: Path | None = None
    if is_windows:
        verus_z3_path = _resolve_existing_file(win_roots["z3"][:1]) or _resolve_existing_file(win_roots["z3"])
        fstar_z3_exe = _resolve_existing_file(win_roots["z3"][2:]) or _resolve_existing_file(win_roots["z3"])
        if fstar_z3_exe is not None:
            fstar_z3_dir = fstar_z3_exe.parent
        z3_path = verus_z3_path
    else:
        found_z3 = shutil.which("z3")
        if found_z3:
            z3_path = Path(found_z3)
            fstar_z3_dir = z3_path.parent
            verus_z3_path = z3_path

    unix_names = {
        "lean4": "lean",
        "dafny": "dafny",
        "verus": "verus",
        "fstar": "fstar.exe" if is_windows else "fstar",
    }

    for pid in TIER1_PROVERS:
        exe: Path | None = None
        if custom_roots is not None:
            # Explicit override map (used in negative-control tests for missing binaries)
            override = custom_roots.get(pid)
            if override is not None and override.exists() and override.is_file():
                exe = override
        elif is_windows:
            exe = _resolve_existing_file(win_roots[pid])
        else:
            found = shutil.which(unix_names[pid])
            if found:
                exe = Path(found)

        env_overrides: dict[str, str] = {}
        if pid == "verus" and verus_z3_path is not None:
            env_overrides["VERUS_Z3_PATH"] = str(verus_z3_path)
        if pid == "fstar" and fstar_z3_dir is not None:
            env_overrides["_PREPEND_PATH"] = str(fstar_z3_dir)
        if pid == "dafny" and z3_path is not None:
            env_overrides.setdefault("_PREPEND_PATH", str(z3_path.parent))

        if exe is not None:
            specs[pid] = ProverExecSpec(
                prover_id=pid,
                tier="tier1_native",
                provisioned=True,
                executable=str(exe),
                docker_image=None,
                env_overrides=env_overrides,
                detail=f"Provisioned native Tier 1 binary at {exe}",
            )
        else:
            specs[pid] = ProverExecSpec(
                prover_id=pid,
                tier="tier1_native",
                provisioned=False,
                executable=None,
                docker_image=None,
                env_overrides={},
                detail=f"Tier 1 binary for '{pid}' not found in trusted install roots",
            )

    docker_exe = shutil.which("docker") if include_docker else None
    docker_daemon_ok = False
    available_images: set[str] = set()
    if include_docker and docker_exe:
        try:
            proc = subprocess.run(
                [docker_exe, "images", "--format", "{{.Repository}}:{{.Tag}}"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            if proc.returncode == 0:
                docker_daemon_ok = True
                available_images = {
                    line.strip() for line in proc.stdout.splitlines() if line.strip()
                }
        except (OSError, subprocess.SubprocessError):
            docker_daemon_ok = False

    for pid in TIER2_PROVERS:
        if custom_roots is not None and pid in custom_roots and custom_roots[pid] is None:
            specs[pid] = ProverExecSpec(
                prover_id=pid,
                tier="tier2_docker",
                provisioned=False,
                executable=None,
                docker_image=TIER2_DOCKER_IMAGES[pid][0],
                env_overrides={},
                detail=f"Tier 2 Docker prover '{pid}' unprovisioned (custom_roots override)",
            )
            continue

        candidates = TIER2_DOCKER_IMAGES[pid]
        matched_image = next((img for img in candidates if img in available_images), None)
        if include_docker and docker_exe and docker_daemon_ok and matched_image is not None:
            specs[pid] = ProverExecSpec(
                prover_id=pid,
                tier="tier2_docker",
                provisioned=True,
                executable=docker_exe,
                docker_image=matched_image,
                env_overrides={},
                detail=f"Provisioned Tier 2 Docker image {matched_image}",
            )
        else:
            reason = (
                "Tier 2 Docker execution not requested (--tier1-only)"
                if not include_docker
                else f"Docker image '{candidates[0]}' or daemon unavailable"
            )
            specs[pid] = ProverExecSpec(
                prover_id=pid,
                tier="tier2_docker",
                provisioned=False,
                executable=None,
                docker_image=candidates[0],
                env_overrides={},
                detail=reason,
            )

    return specs


def parse_prover_diagnostics(prover_id: str, output: str) -> dict[str, Any]:
    """Extract structured compiler diagnostic signals from prover stdout/stderr."""
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    error_lines = [
        line
        for line in lines
        if any(tok in line.lower() for tok in ("error", "failed", "could not", "unknown", "type mismatch"))
    ]
    return {
        "prover_id": prover_id,
        "error_count": len(error_lines),
        "first_error": error_lines[0] if error_lines else (lines[0] if lines else "non-zero exit"),
        "needs_tactic_strengthening": "unsolved goals" in output.lower() or "could not prove" in output.lower(),
        "missing_main": "main function not found" in output.lower(),
        "missing_omega_or_simp": "unknown identifier 'omega'" in output.lower() or "tactic 'simp' failed" in output.lower(),
    }


def apply_bounded_diagnostic_repair(
    prover_id: str,
    source: str,
    diagnostics: dict[str, Any],
    attempt: int,
    *,
    llm_repair_fn: Callable[[str, str, dict[str, Any]], str | None] | None = None,
) -> tuple[str, str] | None:
    """Apply deterministic (and optional LLM) repair from compiler diagnostics.

    Returns (repaired_source, repair_note) or None if no safe repair applies.
    Never introduces escape hatches.
    """
    if llm_repair_fn is not None:
        candidate = llm_repair_fn(prover_id, source, diagnostics)
        if isinstance(candidate, str) and candidate.strip() and candidate != source:
            return candidate, f"llm_diagnostic_repair_attempt_{attempt}"

    first_err = diagnostics.get("first_error", "").lower()

    # Deterministic structural / tactic repairs for common diagnostic classes:
    if prover_id == "lean4":
        if "unknown tactic" in first_err or "tactic 'simp' failed" in first_err or "unsolved goals" in first_err:
            if "by simp" in source and "by decide" not in source:
                repaired = source.replace("by simp", "by decide")
                return repaired, "lean4_replaced_simp_with_decide"
            if "by\n  simp" in source:
                repaired = source.replace("by\n  simp", "by\n  decide")
                return repaired, "lean4_replaced_multiline_simp_with_decide"

    if prover_id == "verus":
        if "main" in first_err and "fn main()" not in source:
            return source + "\nfn main() {}\n", "verus_added_empty_main"

    if prover_id == "fstar":
        if "error 141" in first_err or "expected module" in first_err:
            repaired, count = re.subn(
                r"^module\s+\S+", "module Fstar", source, count=1, flags=re.MULTILINE
            )
            if count > 0 and repaired != source:
                return repaired, "fstar_normalized_module_name_to_Fstar"
        if "z3" in first_err or "assertion failed" in first_err:
            if "--z3rlimit" not in source:
                lines = source.splitlines()
                for idx, line in enumerate(lines):
                    if line.startswith("module "):
                        lines.insert(idx + 1, '#push-options "--z3rlimit 20"')
                        lines.append("#pop-options")
                        return "\n".join(lines) + "\n", "fstar_increased_z3rlimit_20"

    if prover_id == "dafny":
        if "missing semicolon" in first_err:
            return None

    return None


@dataclasses.dataclass
class ProverRunResult:
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False


def run_prover_command(
    spec: ProverExecSpec,
    artifact_path: Path,
    timeout_secs: int = DEFAULT_PROVER_TIMEOUT_SECS,
) -> ProverRunResult:
    """Invoke a provisioned Tier 1 native or Tier 2 Docker prover with strict timeout."""
    if not spec.provisioned or not spec.executable:
        raise RuntimeError(f"Attempted to execute unprovisioned prover '{spec.prover_id}'")

    env = os.environ.copy()
    for key, val in spec.env_overrides.items():
        if key == "_PREPEND_PATH":
            env["PATH"] = val + os.pathsep + env.get("PATH", "")
        else:
            env[key] = val

    with tempfile.TemporaryDirectory(prefix=f"stride_{spec.prover_id}_") as tmp_dir:
        tmp_path = Path(tmp_dir)
        if spec.tier == "tier1_native":
            if spec.prover_id == "lean4":
                cmd = [spec.executable, str(artifact_path)]
            elif spec.prover_id == "dafny":
                cmd = [spec.executable, "verify", str(artifact_path)]
            elif spec.prover_id == "verus":
                cmd = [spec.executable, str(artifact_path)]
            elif spec.prover_id == "fstar":
                cmd = [spec.executable, "--cache_off", "--odir", str(tmp_path), str(artifact_path)]
            else:
                raise RuntimeError(f"Unsupported Tier 1 prover '{spec.prover_id}'")
        else:
            # Hardened Docker execution per M1/SPEC contract
            assert spec.docker_image is not None
            work_mount = f"{artifact_path.parent.resolve()}:/work:ro"
            base_docker = [
                spec.executable,
                "run",
                "--rm",
                "--network=none",
                "--cap-drop=ALL",
                "--security-opt=no-new-privileges",
                "--read-only",
                "--tmpfs",
                "/tmp:rw,noexec,nosuid",
                "-v",
                work_mount,
            ]
            if spec.prover_id == "rocq":
                cmd = base_docker + [
                    spec.docker_image,
                    "sh",
                    "-lc",
                    (
                        "cp /work/rocq.v /tmp/rocq.v && "
                        "(rocq compile -Q /tmp AgentOctopusStride /tmp/rocq.v -o /tmp/rocq.vo 2>/dev/null || "
                        "rocq c -Q /tmp AgentOctopusStride /tmp/rocq.v 2>/dev/null || "
                        "coqc -Q /tmp AgentOctopusStride /tmp/rocq.v)"
                    ),
                ]
            elif spec.prover_id == "isabelle":
                cmd = base_docker + [
                    spec.docker_image,
                    "sh",
                    "-lc",
                    "export HOME=/tmp/isahome; mkdir -p /tmp/isahome /tmp/isa && cp /work/isabelle.thy /work/ROOT /tmp/isa/ && isabelle build -D /tmp/isa",
                ]
            elif spec.prover_id == "kani":
                cmd = base_docker + [
                    spec.docker_image,
                    "bash",
                    "-c",
                    "cp /work/kani.rs /tmp/kani.rs && kani /tmp/kani.rs --output-format terse",
                ]
            elif spec.prover_id == "aeneas":
                cmd = base_docker + [
                    spec.docker_image,
                    "bash",
                    "-c",
                    (
                        "mkdir -p /tmp/ae/src /tmp/ae_out /tmp/ae_lean && "
                        "cp /work/aeneas.rs /tmp/ae/src/lib.rs && "
                        "printf '[package]\\nname = \"ae\"\\nversion = \"0.1.0\"\\nedition = \"2021\"\\n' > /tmp/ae/Cargo.toml && "
                        "cd /tmp/ae && charon cargo --preset=aeneas --dest-file=/tmp/ae_out/ae.llbc && "
                        "aeneas -backend lean /tmp/ae_out/ae.llbc -dest /tmp/ae_lean && "
                        "cat /tmp/ae_lean/Ae.lean /work/aeneas_proof.lean > /tmp/ae_lean/Combined.lean && "
                        "cd /home/verifier/.cache/lean_pkgs/aeneas-lean && "
                        "lake env lean /tmp/ae_lean/Combined.lean"
                    ),
                ]
            else:
                raise RuntimeError(f"Unsupported Tier 2 prover '{spec.prover_id}'")

        try:
            proc = subprocess.run(
                cmd,
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout_secs,
                check=False,
            )
            return ProverRunResult(
                returncode=proc.returncode,
                stdout=proc.stdout or "",
                stderr=proc.stderr or "",
                timed_out=False,
            )
        except subprocess.TimeoutExpired as exc:
            out_s = exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
            err_s = exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
            return ProverRunResult(
                returncode=124,
                stdout=out_s,
                stderr=err_s + f"\nTIMEOUT after {timeout_secs}s",
                timed_out=True,
            )


def _open_no_redirect(req: urllib.request.Request, timeout: int = 15) -> bytes:
    opener = urllib.request.build_opener(_NoRedirectHandler())
    with opener.open(req, timeout=timeout) as resp:
        return resp.read(1024 * 1024)


def _validate_and_filter_llm_candidates(
    raw_text: str,
    graph: dict[str, Any],
    existing_ids: set[str],
    source_label: str,
) -> list[dict[str, Any]]:
    node_ids = {n["id"] for n in graph["nodes"]}
    edge_ids = {e["id"] for e in graph["edges"]}
    candidates = json.loads(raw_text)
    if not isinstance(candidates, list):
        raise SchemaValidationError(f"{source_label} response JSON must be a list of threat objects")
    accepted: list[dict[str, Any]] = []
    for item in candidates:
        validated = validate_threat_entry(item, node_ids, edge_ids)
        if validated["threat_id"] not in existing_ids:
            existing_ids.add(validated["threat_id"])
            accepted.append(validated)
    return accepted


def _propose_ollama_threats(
    ollama_url: str,
    graph: dict[str, Any],
    existing_ids: set[str],
    model: str = "llama3.2",
    *,
    http_post_fn: Callable[[urllib.request.Request, int], bytes] = _open_no_redirect,
) -> list[dict[str, Any]]:
    """Query strictly validated loopback Ollama for additive STRIDE threats."""
    validated_url = validate_llm_endpoint(ollama_url, require_loopback_only=True)
    node_ids = {n["id"] for n in graph["nodes"]}
    endpoint = validated_url.rstrip("/") + "/api/generate"
    prompt = (
        "Propose up to 2 additive STRIDE threats as a JSON array. Each item MUST have: "
        "threat_id, category (one of Spoofing, Tampering, Repudiation, InformationDisclosure, "
        "DenialOfService, ElevationOfPrivilege), title, component (one of "
        f"{sorted(node_ids)}), precondition, security_invariant, mitigation_controls (list), "
        "target_provers (subset of lean4, dafny, verus, fstar, kani, aeneas, rocq, isabelle)."
    )
    payload = json.dumps({"model": model, "prompt": prompt, "stream": False}).encode("utf-8")
    req = urllib.request.Request(
        endpoint,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    body = json.loads(http_post_fn(req, 15).decode("utf-8"))
    return _validate_and_filter_llm_candidates(
        body.get("response", "[]"), graph, existing_ids, "Ollama"
    )


def _propose_external_llm_threats(
    external_llm_url: str,
    graph: dict[str, Any],
    existing_ids: set[str],
    *,
    model: str = "gpt-4o-mini",
    allow_external_env: str | None = None,
    http_post_fn: Callable[[urllib.request.Request, int], bytes] = _open_no_redirect,
) -> list[dict[str, Any]]:
    """Query opt-in HTTPS external LLM API for additive, schema-validated STRIDE threats."""
    validated_url = validate_llm_endpoint(
        external_llm_url,
        require_loopback_only=False,
        allow_external_env=allow_external_env,
    )
    node_ids = {n["id"] for n in graph["nodes"]}
    prompt = (
        "Propose up to 2 additive STRIDE threats as a JSON array. Each item MUST have: "
        "threat_id, category, title, component (one of "
        f"{sorted(node_ids)}), precondition, security_invariant, mitigation_controls, target_provers."
    )
    payload = json.dumps(
        {
            "model": model,
            "messages": [{"role": "user", "content": prompt}],
        }
    ).encode("utf-8")
    req = urllib.request.Request(
        validated_url,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    body = json.loads(http_post_fn(req, 15).decode("utf-8"))
    if isinstance(body, dict) and "choices" in body and isinstance(body["choices"], list) and body["choices"]:
        content = body["choices"][0].get("message", {}).get("content", "[]")
    else:
        content = body.get("response", "[]") if isinstance(body, dict) else "[]"
    return _validate_and_filter_llm_candidates(content, graph, existing_ids, "External LLM")


def generate_baseline_catalog(graph: dict[str, Any]) -> dict[str, Any]:
    """Deterministic offline Stage 1 baseline threat catalog anchored to architecture_graph.json."""
    validate_architecture_graph(graph)
    if DEFAULT_THREATS_PATH.exists():
        catalog = read_json_safe(DEFAULT_THREATS_PATH)
        return validate_threat_catalog(catalog, graph)
    raise SchemaValidationError(f"Baseline catalog missing: {DEFAULT_THREATS_PATH}")


def verify_threat_archive_and_loop(
    threat: dict[str, Any],
    *,
    archive_root: Path,
    prover_specs: dict[str, ProverExecSpec],
    verify_live: bool,
    max_retries: int,
    require_all_provers: bool,
    timeout_secs: int = DEFAULT_PROVER_TIMEOUT_SECS,
    prover_runner: Callable[[ProverExecSpec, Path, int], ProverRunResult] = run_prover_command,
    llm_repair_fn: Callable[[str, str, dict[str, Any]], str | None] | None = None,
    broken_provers: set[str] | None = None,
    injected_sources: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Translate, statically scan, run bounded repair loop, and archive receipt.json for a threat."""
    tid = threat["threat_id"]
    threat_dir = archive_root / tid
    threat_dir.mkdir(parents=True, exist_ok=True)

    # Emit project context files for Rocq, Isabelle, and Aeneas Lean proof wrapper
    (threat_dir / "_CoqProject").write_text(render_rocq_project(), encoding="utf-8")
    (threat_dir / "ROOT").write_text(render_isabelle_root(tid), encoding="utf-8")
    aeneas_broken = bool(broken_provers and "aeneas" in broken_provers)
    aeneas_proof_src = render_aeneas_lean_proof(threat, broken_mode=aeneas_broken)
    (threat_dir / "aeneas_proof.lean").write_text(aeneas_proof_src, encoding="utf-8")

    prover_outcomes: dict[str, dict[str, Any]] = {}
    has_gap = False
    has_escape = False
    has_unprovisioned = False
    any_proved_live = False

    for pid in threat["target_provers"]:
        filename = PROVER_FILENAMES[pid]
        artifact_path = threat_dir / filename
        is_broken = bool(broken_provers and pid in broken_provers)
        if injected_sources and pid in injected_sources:
            source = injected_sources[pid]
        else:
            source = translate_threat_to_prover(threat, pid, broken_mode=is_broken)

        artifact_path.write_text(source, encoding="utf-8")

        escapes = scan_forbidden_escapes(source, pid)
        if pid == "aeneas":
            escapes = escapes + scan_forbidden_escapes(aeneas_proof_src, "lean4")
        if escapes:
            has_escape = True
            prover_outcomes[pid] = {
                "status": "FAILED_ESCAPE_HATCH",
                "artifact_path": artifact_path.relative_to(_REPO_ROOT).as_posix()
                if artifact_path.is_relative_to(_REPO_ROOT)
                else str(artifact_path),
                "artifact_sha256": sha256_text(source),
                "attempts": 0,
                "escape_scan_clean": False,
                "stdout_sha256": None,
                "stderr_sha256": None,
                "detail": f"Forbidden escape tokens detected: {', '.join(escapes)}",
            }
            continue

        spec = prover_specs[pid]
        if not verify_live:
            prover_outcomes[pid] = {
                "status": "STATIC_CHECK_ONLY",
                "artifact_path": artifact_path.relative_to(_REPO_ROOT).as_posix()
                if artifact_path.is_relative_to(_REPO_ROOT)
                else str(artifact_path),
                "artifact_sha256": sha256_text(source),
                "attempts": 0,
                "escape_scan_clean": True,
                "stdout_sha256": None,
                "stderr_sha256": None,
                "detail": "Static escape-hatch scan clean (--check mode)",
            }
            continue

        if not spec.provisioned:
            if spec.tier == "tier2_docker" and "not requested" in spec.detail:
                status = "STATIC_CHECK_ONLY"
            else:
                status = "PROVER_NOT_PROVISIONED"
                has_unprovisioned = True
            prover_outcomes[pid] = {
                "status": status,
                "artifact_path": artifact_path.relative_to(_REPO_ROOT).as_posix()
                if artifact_path.is_relative_to(_REPO_ROOT)
                else str(artifact_path),
                "artifact_sha256": sha256_text(source),
                "attempts": 0,
                "escape_scan_clean": True,
                "stdout_sha256": None,
                "stderr_sha256": None,
                "detail": spec.detail,
            }
            continue

        # Bounded diagnostic repair loop (1..=max_retries)
        attempts = 0
        final_status = "UNVERIFIED_SECURITY_GAP"
        final_detail = "Exhausted retry budget"
        last_stdout_sha: str | None = None
        last_stderr_sha: str | None = None
        repair_history: list[str] = []

        for attempt in range(1, max_retries + 1):
            attempts = attempt
            escapes = scan_forbidden_escapes(source, pid)
            if pid == "aeneas":
                escapes = escapes + scan_forbidden_escapes(aeneas_proof_src, "lean4")
            if escapes:
                has_escape = True
                final_status = "FAILED_ESCAPE_HATCH"
                final_detail = f"Repaired candidate introduced forbidden escapes: {', '.join(escapes)}"
                break

            res = prover_runner(spec, artifact_path, timeout_secs)
            last_stdout_sha = sha256_text(res.stdout)
            last_stderr_sha = sha256_text(res.stderr)

            if res.returncode == 0 and not res.timed_out:
                final_status = "PROVED_LIVE"
                any_proved_live = True
                final_detail = (
                    f"Verified live on attempt {attempt}/{max_retries}"
                    + (f" after repairs: {repair_history}" if repair_history else "")
                )
                break

            combined_out = (res.stdout + "\n" + res.stderr).strip()
            diag = parse_prover_diagnostics(pid, combined_out)
            final_detail = (
                f"Attempt {attempt}/{max_retries} failed (rc={res.returncode}): "
                f"{diag['first_error'][:240]}"
            )

            if attempt < max_retries:
                repaired = apply_bounded_diagnostic_repair(
                    pid, source, diag, attempt, llm_repair_fn=llm_repair_fn
                )
                if repaired is not None:
                    new_src, note = repaired
                    new_escapes = scan_forbidden_escapes(new_src, pid)
                    if new_escapes:
                        has_escape = True
                        final_status = "FAILED_ESCAPE_HATCH"
                        final_detail = (
                            f"Repair '{note}' rejected for forbidden escapes: {', '.join(new_escapes)}"
                        )
                        break
                    source = new_src
                    artifact_path.write_text(source, encoding="utf-8")
                    repair_history.append(note)

        if final_status == "UNVERIFIED_SECURITY_GAP":
            has_gap = True

        prover_outcomes[pid] = {
            "status": final_status,
            "artifact_path": artifact_path.relative_to(_REPO_ROOT).as_posix()
            if artifact_path.is_relative_to(_REPO_ROOT)
            else str(artifact_path),
            "artifact_sha256": sha256_text(source),
            "attempts": attempts,
            "escape_scan_clean": final_status != "FAILED_ESCAPE_HATCH",
            "stdout_sha256": last_stdout_sha,
            "stderr_sha256": last_stderr_sha,
            "detail": final_detail,
        }

    if has_escape:
        overall_status = "FAILED_ESCAPE_HATCH"
    elif has_gap or (require_all_provers and (has_unprovisioned or any(
        o["status"] != "PROVED_LIVE" for o in prover_outcomes.values()
    ))):
        overall_status = "UNVERIFIED_SECURITY_GAP"
    elif verify_live and all(o["status"] == "PROVED_LIVE" for o in prover_outcomes.values()):
        overall_status = "VERIFIED_LIVE"
    elif verify_live and any_proved_live:
        overall_status = "PARTIAL_VERIFIED"
    else:
        overall_status = "STATIC_ONLY"

    receipt = {
        "schema_version": "1.0",
        "threat_id": tid,
        "category": threat["category"],
        "component": threat["component"],
        "overall_status": overall_status,
        "generated_at_utc": utc_now_iso(),
        "max_retries": max_retries,
        "provers": prover_outcomes,
    }
    validate_receipt(receipt)
    (threat_dir / "receipt.json").write_text(
        json.dumps(receipt, indent=2) + "\n", encoding="utf-8"
    )
    return receipt


def run_pipeline(
    *,
    graph_path: Path = DEFAULT_GRAPH_PATH,
    threats_path: Path = DEFAULT_THREATS_PATH,
    archive_dir: Path = DEFAULT_ARCHIVE_DIR,
    status_path: Path = DEFAULT_STATUS_PATH,
    verify_live: bool = False,
    max_retries: int = DEFAULT_MAX_RETRIES,
    require_all_provers: bool = False,
    include_docker: bool = True,
    ollama_url: str | None = None,
    ollama_model: str = "llama3.2",
    external_llm_url: str | None = None,
    timeout_secs: int = DEFAULT_PROVER_TIMEOUT_SECS,
    custom_prover_roots: dict[str, Path | None] | None = None,
    prover_runner: Callable[[ProverExecSpec, Path, int], ProverRunResult] = run_prover_command,
    broken_threat_provers: dict[str, set[str]] | None = None,
    injected_sources: dict[str, dict[str, str]] | None = None,
) -> tuple[dict[str, Any], int]:
    """Execute full closed-loop STRIDE pipeline and return (status_summary, exit_code)."""
    if isinstance(max_retries, bool) or not (MIN_RETRIES <= max_retries <= MAX_RETRIES):
        raise ValueError(f"max_retries must be in {MIN_RETRIES}..{MAX_RETRIES}, got {max_retries}")

    graph = validate_architecture_graph(read_json_safe(graph_path))
    catalog = validate_threat_catalog(read_json_safe(threats_path), graph)

    # Validate optional LLM URLs before touching any network
    if ollama_url:
        existing_ids = {t["threat_id"] for t in catalog["threats"]}
        proposed = _propose_ollama_threats(ollama_url, graph, existing_ids, model=ollama_model)
        if proposed:
            catalog["threats"].extend(proposed)
            validate_threat_catalog(catalog, graph)

    if external_llm_url:
        existing_ids = {t["threat_id"] for t in catalog["threats"]}
        proposed_ext = _propose_external_llm_threats(external_llm_url, graph, existing_ids)
        if proposed_ext:
            catalog["threats"].extend(proposed_ext)
            validate_threat_catalog(catalog, graph)

    if require_all_provers:
        include_docker = True

    prover_specs = discover_provers(
        include_docker=include_docker,
        custom_roots=custom_prover_roots,
    )

    # In --check mode, validate existing receipts & status cross-consistency soundly
    # rather than blindly trusting tampered status fields or missing target provers.
    if not verify_live and status_path.exists() and not broken_threat_provers and not injected_sources:
        existing_valid = True
        preserved_receipts: list[dict[str, Any]] = []
        for threat in catalog["threats"]:
            tid = threat["threat_id"]
            r_path = archive_dir / tid / "receipt.json"
            if not r_path.exists():
                existing_valid = False
                break
            try:
                rec = validate_receipt(read_json_safe(r_path))
                if (
                    rec["threat_id"] != tid
                    or rec["category"] != threat["category"]
                    or rec["component"] != threat["component"]
                    or set(rec["provers"].keys()) != set(threat["target_provers"])
                ):
                    existing_valid = False
                    break
                for pid, outcome in rec["provers"].items():
                    art_path = archive_dir / tid / PROVER_FILENAMES[pid]
                    if not art_path.exists() or art_path.is_symlink():
                        existing_valid = False
                        break
                    src = art_path.read_text(encoding="utf-8")
                    if sha256_text(src) != outcome["artifact_sha256"] or scan_forbidden_escapes(src, pid):
                        existing_valid = False
                        break
                aeneas_proof_path = archive_dir / tid / "aeneas_proof.lean"
                if "aeneas" in threat["target_provers"]:
                    if not aeneas_proof_path.exists() or aeneas_proof_path.is_symlink():
                        existing_valid = False
                        break
                    if scan_forbidden_escapes(aeneas_proof_path.read_text(encoding="utf-8"), "lean4"):
                        existing_valid = False
                        break
                if not existing_valid:
                    break
                preserved_receipts.append(rec)
            except (SchemaValidationError, OSError, UnicodeDecodeError):
                existing_valid = False
                break
        if existing_valid and len(preserved_receipts) == len(catalog["threats"]):
            existing_status = read_json_safe(status_path)
            recomputed_gaps: list[str] = []
            for rec in preserved_receipts:
                statuses = {pid: pdata["status"] for pid, pdata in rec["provers"].items()}
                threat_has_gap = any(
                    s in ("UNVERIFIED_SECURITY_GAP", "FAILED_ESCAPE_HATCH")
                    for s in statuses.values()
                )
                if require_all_provers and any(s != "PROVED_LIVE" for s in statuses.values()):
                    threat_has_gap = True
                if threat_has_gap or rec["overall_status"] in ("UNVERIFIED_SECURITY_GAP", "FAILED_ESCAPE_HATCH"):
                    recomputed_gaps.append(rec["threat_id"])

            recomputed_fail_closed = len(recomputed_gaps) > 0
            if recomputed_fail_closed:
                recomputed_pipeline_status = "UNVERIFIED_SECURITY_GAP"
            elif all(r["overall_status"] == "VERIFIED_LIVE" for r in preserved_receipts):
                recomputed_pipeline_status = "VERIFIED_LIVE"
            elif any(r["overall_status"] in ("VERIFIED_LIVE", "PARTIAL_VERIFIED") for r in preserved_receipts):
                recomputed_pipeline_status = "PARTIAL_VERIFIED"
            else:
                recomputed_pipeline_status = "STATIC_CHECK_ONLY"

            status_matches = (
                isinstance(existing_status, dict)
                and existing_status.get("threat_count") == len(preserved_receipts)
                and existing_status.get("architecture_nodes_count") == len(graph["nodes"])
                and existing_status.get("architecture_edges_count") == len(graph["edges"])
                and existing_status.get("stride_categories_covered") == sorted({t["category"] for t in catalog["threats"]})
                and existing_status.get("fail_closed_triggered") == recomputed_fail_closed
                and existing_status.get("pipeline_status") == recomputed_pipeline_status
                and sorted(existing_status.get("unverified_gaps", [])) == sorted(recomputed_gaps)
                and isinstance(existing_status.get("threats"), dict)
                and set(existing_status["threats"].keys()) == {r["threat_id"] for r in preserved_receipts}
                and all(
                    existing_status["threats"][r["threat_id"]].get("overall_status") == r["overall_status"]
                    and existing_status["threats"][r["threat_id"]].get("category") == r["category"]
                    and existing_status["threats"][r["threat_id"]].get("component") == r["component"]
                    and existing_status["threats"][r["threat_id"]].get("prover_statuses")
                    == {pid: pdata["status"] for pid, pdata in r["provers"].items()}
                    for r in preserved_receipts
                )
            )
            if not status_matches:
                # Recomputed status disagrees with threat_model_status.json (tampered or --require-all-provers failed)
                fail_out = dict(existing_status) if isinstance(existing_status, dict) else {}
                fail_out["pipeline_status"] = "UNVERIFIED_SECURITY_GAP"
                fail_out["fail_closed_triggered"] = True
                fail_out["unverified_gaps"] = recomputed_gaps or [t["threat_id"] for t in catalog["threats"]]
                return fail_out, 1
            return existing_status, (1 if recomputed_fail_closed else 0)

    archive_dir.mkdir(parents=True, exist_ok=True)
    receipts: list[dict[str, Any]] = []
    for threat in catalog["threats"]:
        tid = threat["threat_id"]
        receipt = verify_threat_archive_and_loop(
            threat,
            archive_root=archive_dir,
            prover_specs=prover_specs,
            verify_live=verify_live,
            max_retries=max_retries,
            require_all_provers=require_all_provers,
            timeout_secs=timeout_secs,
            prover_runner=prover_runner,
            broken_provers=(broken_threat_provers or {}).get(tid),
            injected_sources=(injected_sources or {}).get(tid),
        )
        receipts.append(receipt)

    unverified_gaps = [
        r["threat_id"]
        for r in receipts
        if r["overall_status"] in ("UNVERIFIED_SECURITY_GAP", "FAILED_ESCAPE_HATCH")
    ]
    all_categories = sorted({t["category"] for t in catalog["threats"]})
    fail_closed = len(unverified_gaps) > 0

    if fail_closed:
        pipeline_status = "UNVERIFIED_SECURITY_GAP"
        exit_code = 1
    elif verify_live and all(r["overall_status"] == "VERIFIED_LIVE" for r in receipts):
        pipeline_status = "VERIFIED_LIVE"
        exit_code = 0
    elif verify_live and any(r["overall_status"] in ("VERIFIED_LIVE", "PARTIAL_VERIFIED") for r in receipts):
        pipeline_status = "PARTIAL_VERIFIED"
        exit_code = 0
    else:
        pipeline_status = "STATIC_CHECK_ONLY"
        exit_code = 0

    summary = {
        "schema_version": "1.0",
        "generated_at_utc": utc_now_iso(),
        "pipeline_status": pipeline_status,
        "fail_closed_triggered": fail_closed,
        "verify_live": verify_live,
        "include_docker": include_docker,
        "require_all_provers": require_all_provers,
        "max_retries": max_retries,
        "architecture_nodes_count": len(graph["nodes"]),
        "architecture_edges_count": len(graph["edges"]),
        "stride_categories_covered": all_categories,
        "threat_count": len(receipts),
        "unverified_gaps": unverified_gaps,
        "prover_inventory": {
            pid: {
                "tier": spec.tier,
                "provisioned": spec.provisioned,
                "detail": spec.detail,
            }
            for pid, spec in prover_specs.items()
        },
        "threats": {
            r["threat_id"]: {
                "category": r["category"],
                "component": r["component"],
                "overall_status": r["overall_status"],
                "receipt_path": (archive_dir / r["threat_id"] / "receipt.json").relative_to(_REPO_ROOT).as_posix()
                if (archive_dir / r["threat_id"] / "receipt.json").is_relative_to(_REPO_ROOT)
                else str(archive_dir / r["threat_id"] / "receipt.json"),
                "prover_statuses": {
                    pid: pdata["status"] for pid, pdata in r["provers"].items()
                },
            }
            for r in receipts
        },
    }

    status_path.parent.mkdir(parents=True, exist_ok=True)
    status_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return summary, exit_code


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="AgentOctopus Closed-Loop STRIDE -> Multi-Prover Verification Pipeline"
    )
    parser.add_argument("--check", action="store_true", help="Run schema validation and static escape scan without executing live provers.")
    parser.add_argument("--verify-live", action="store_true", help="Execute provisioned provers with bounded diagnostic repair loop.")
    parser.add_argument("--max-retries", type=int, default=DEFAULT_MAX_RETRIES, help="Bounded retry count (1..5, default 3).")
    parser.add_argument("--require-all-provers", action="store_true", help="Fail closed if any target prover is PROVER_NOT_PROVISIONED.")
    parser.add_argument("--tier1-only", action="store_true", help="Skip Tier 2 Docker provers and verify Tier 1 native provers only.")
    parser.add_argument("--include-docker", action="store_true", help="Explicitly include Tier 2 Docker provers (default on --verify-live unless --tier1-only).")
    parser.add_argument("--ollama-url", type=str, default=None, help="Optional loopback-only Ollama base URL (e.g. http://127.0.0.1:11434).")
    parser.add_argument("--ollama-model", type=str, default="llama3.2", help="Ollama model name if --ollama-url is provided.")
    parser.add_argument("--external-llm-url", type=str, default=None, help="Optional HTTPS external LLM API URL (requires OCTOPUS_STRIDE_ALLOW_EXTERNAL_LLM=1).")
    parser.add_argument("--timeout-secs", type=int, default=DEFAULT_PROVER_TIMEOUT_SECS, help="Per-prover subprocess timeout in seconds.")
    parser.add_argument("--json", action="store_true", help="Print JSON summary to stdout.")

    args = parser.parse_args(argv)
    verify_live = bool(args.verify_live and not args.check)

    include_docker = bool(args.include_docker or not args.tier1_only)
    try:
        summary, exit_code = run_pipeline(
            verify_live=verify_live,
            max_retries=args.max_retries,
            require_all_provers=args.require_all_provers,
            include_docker=include_docker,
            ollama_url=args.ollama_url,
            ollama_model=args.ollama_model,
            external_llm_url=args.external_llm_url,
            timeout_secs=args.timeout_secs,
        )
    except (SchemaValidationError, EndpointSecurityError, ValueError) as exc:
        err = {"pipeline_status": "FAILED_VALIDATION", "error": str(exc)}
        print(json.dumps(err, indent=2), file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(summary, indent=2))
    else:
        print(
            f"[STRIDE Pipeline] status={summary['pipeline_status']} "
            f"threats={summary['threat_count']} "
            f"gaps={len(summary['unverified_gaps'])}"
        )
        for tid, info in summary["threats"].items():
            proved = [p for p, s in info["prover_statuses"].items() if s == "PROVED_LIVE"]
            print(f"  - {tid} ({info['category']} @ {info['component']}): {info['overall_status']} | proved_live={proved}")

    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
