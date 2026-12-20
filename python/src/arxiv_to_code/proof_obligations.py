"""
Canonical Proof Obligation Extractor & Nested-Comment Soundness Scanners (`proof_obligations.py`).

Bridges `PaperSpecification` + AST-extracted Python/Rust parameters to all 8 formal
verification ecosystems (`lean4`, `rocq`, `isabelle`, `fstar`, `dafny`, `verus`, `kani`, `aeneas`),
enforcing:
  1. 1-to-1 unclamped AST coupling (`alpha_micro`, `threshold_tau_micro`, `indicator_count`,
     `nonce_capacity`, `DelegationScope.meet`, `hmac.compare_digest`, paper-specific bounds).
  2. Fail-closed `ProverVerificationResult` contracts (`skipped_*` NEVER yields `passed=True`).
  3. Per-language nested-comment & string-literal stripping soundness scanners that reject
     every proof/solver escape hatch (`sorry`, `Admitted`, `Axiom`, `oops`, `axiomatization`,
     `admit`, `magic`, `assume`, `{:axiom}`, `{:verify false}`, `external_body`, `kani::assume(false)`).
"""

from __future__ import annotations

import ast
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .formal_papers_verifier import (
    PythonSpecParameters,
    extract_python_spec_parameters,
    scan_lean_source_for_escape_hatches,
)
from .langextract_engine import normalize_arxiv_id
from .models import PaperSpecification

VALID_PROVER_STATUSES = frozenset(
    {"verified", "failed", "skipped_unavailable", "skipped_low_resources"}
)


@dataclass
class ProverVerificationResult:
    """Normalized fail-closed verdict emitted by each of the 8 formal verification backends."""

    backend: str
    status: str  # verified | failed | skipped_unavailable | skipped_low_resources
    passed: bool
    kernel_or_solver_verified: bool
    venue: str  # native | user_cache | docker | missing
    ast_coupling_passed: bool = False
    ast_coupling_errors: List[str] = field(default_factory=list)
    soundness_audit_passed: bool = False
    escape_hatches_found: List[str] = field(default_factory=list)
    axioms_or_assumptions: List[str] = field(default_factory=list)
    obligations_checked: List[str] = field(default_factory=list)
    libraries_used: List[str] = field(default_factory=list)
    differential_conformance: Optional[Dict[str, Any]] = None
    counterexamples: List[str] = field(default_factory=list)
    artifact_paths: Dict[str, str] = field(default_factory=dict)
    duration_ms: float = 0.0
    output_excerpt: str = ""

    def __post_init__(self) -> None:
        if self.status not in VALID_PROVER_STATUSES:
            raise ValueError(f"Invalid prover status: {self.status!r}")
        # Fail-closed invariant: `passed` can ONLY be True when `status == "verified"`
        # AND kernel/solver, AST coupling, and soundness audit all passed.
        if self.status != "verified" or not (
            self.kernel_or_solver_verified and self.ast_coupling_passed and self.soundness_audit_passed
        ):
            self.passed = False

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ParameterBoundObligation:
    """A numeric parameter bound extracted from `PaperSpecification.parameters`."""

    name: str
    value_micro: int
    min_micro: int
    max_micro: int
    citation: str


@dataclass
class ProofObligationSet:
    """
    Canonical set of formal obligations extracted from persisted Python/Rust code
    and its `PaperSpecification`. Never silently clamps out-of-range parameters.
    """

    arxiv_id: str
    ident_slug: str
    rule_id: str
    detector_status: str
    paper_role: str
    provenance_label: str
    ast_valid: bool
    parse_error: Optional[str]
    has_delegation_scope: bool
    has_meet_method: bool
    has_hmac_compare_digest: bool
    has_taint_tracking: bool
    indicator_count: int
    allows_zero_indicators: bool
    alpha_micro_signed: int
    tau_micro_signed: int
    nonce_capacity: int
    candidate_controls: Tuple[str, ...] = field(default_factory=tuple)
    spec_parameter_bounds: Tuple[ParameterBoundObligation, ...] = field(default_factory=tuple)
    obligation_ids: Tuple[str, ...] = field(default_factory=tuple)

    @property
    def alpha_nat(self) -> int:
        return self.alpha_micro_signed if self.alpha_micro_signed >= 0 else 0

    @property
    def tau_nat(self) -> int:
        return self.tau_micro_signed if self.tau_micro_signed >= 0 else 0

    def validate_coupling(self) -> Tuple[bool, List[str]]:
        """Fail-closed check that extracted code AST satisfies baseline structural & range contracts."""
        errors: List[str] = []
        if not self.ast_valid:
            errors.append(self.parse_error or "Invalid Python AST")
        if not self.has_delegation_scope or not self.has_meet_method:
            errors.append("Missing DelegationScope.meet() semilattice in generated module")
        if not self.has_hmac_compare_digest:
            errors.append("Missing constant-time hmac.compare_digest() cryptographic check")
        if self.indicator_count <= 0 and not self.allows_zero_indicators:
            errors.append("MULTI_TOKEN_TECHNICAL_INDICATORS empty without behavioral/LLM-spec detector status")
        if self.alpha_micro_signed <= 0 or self.alpha_micro_signed > 1_000_000:
            errors.append(
                f"alpha out of valid range (0, 1]: {self.alpha_micro_signed} micro"
            )
        if self.tau_micro_signed < 0 or self.tau_micro_signed > 1_000_000:
            errors.append(
                f"threshold_tau out of valid range [0, 1]: {self.tau_micro_signed} micro"
            )
        if self.nonce_capacity <= 0 or self.nonce_capacity > 1_000_000:
            errors.append(
                f"nonce_capacity out of bounded range (0, 1_000_000]: {self.nonce_capacity}"
            )
        for pb in self.spec_parameter_bounds:
            if pb.value_micro < pb.min_micro or pb.value_micro > pb.max_micro:
                errors.append(
                    f"Spec parameter {pb.name} ({pb.value_micro}) violates [{pb.min_micro}, {pb.max_micro}] ({pb.citation})"
                )
        return len(errors) == 0, errors

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def clean_ident_slug(arxiv_id: str) -> str:
    clean = re.sub(r"[^A-Za-z0-9_]", "_", (normalize_arxiv_id(arxiv_id) or arxiv_id or "custom").strip())
    clean = re.sub(r"_+", "_", clean).strip("_") or "custom"
    return f"p_{clean}" if clean[0].isdigit() else clean


def _extract_nonce_capacity_and_taint_from_ast(source_code: str) -> Tuple[int, bool]:
    """Extracts bounded nonce capacity (`max_nonce_cache_size` / `_MAX_NONCE_CACHE`) and taint presence from AST."""
    nonce_cap = 4096
    has_taint = False
    try:
        tree = ast.parse(source_code)
    except SyntaxError:
        return nonce_cap, False

    cap_names = {
        "MAX_NONCE_CACHE",
        "_MAX_NONCE_CACHE",
        "MAX_SEEN_NONCES",
        "NONCE_CAPACITY",
        "max_nonce_cache_size",
        "max_nonces",
    }
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and "taint" in node.id.lower():
            has_taint = True
        elif isinstance(node, ast.Attribute) and "taint" in node.attr.lower():
            has_taint = True
        elif isinstance(node, ast.FunctionDef) and "taint" in node.name.lower():
            has_taint = True

        target_name: Optional[str] = None
        val_node: Optional[ast.AST] = None
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            target_name, val_node = node.targets[0].id, node.value
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            target_name, val_node = node.target.id, node.value
        elif (
            isinstance(node, ast.Assign)
            and len(node.targets) == 1
            and isinstance(node.targets[0], ast.Attribute)
            and node.targets[0].attr in cap_names
        ):
            target_name, val_node = node.targets[0].attr, node.value

        if target_name in cap_names and val_node is not None:
            try:
                lit = ast.literal_eval(val_node)
                if isinstance(lit, int) and not isinstance(lit, bool):
                    nonce_cap = lit
            except (ValueError, SyntaxError):
                pass
    return nonce_cap, has_taint


def extract_proof_obligations(
    source_code: str,
    arxiv_id: str,
    spec: Optional[PaperSpecification] = None,
) -> ProofObligationSet:
    """Builds a `ProofObligationSet` from persisted Python source code and optional `PaperSpecification`."""
    clean_id = normalize_arxiv_id(arxiv_id) or arxiv_id or "custom"
    params: PythonSpecParameters = extract_python_spec_parameters(source_code, fallback_arxiv_id=clean_id)
    nonce_cap, has_taint = _extract_nonce_capacity_and_taint_from_ast(source_code)

    alpha_micro = int(round(params.alpha * 1_000_000)) if params.alpha == params.alpha else -1
    tau_micro = int(round(params.threshold_tau * 1_000_000)) if params.threshold_tau == params.threshold_tau else -1
    allows_zero = params.detector_status in (
        "no_detector_implemented",
        "behavioral_candidate_control",
        "llm_spec_synthesized",
    )

    spec_bounds: List[ParameterBoundObligation] = []
    controls: List[str] = []
    paper_role = "defense"
    provenance = "paper_supplied"
    if spec is not None:
        paper_role = spec.paper_role
        provenance = spec.provenance_label
        controls = list(spec.candidate_controls)
        for p in spec.parameters:
            if p.default_value is not None:
                try:
                    fval = float(p.default_value)
                    if 0.0 <= fval <= 1.0 and p.name.lower() in ("alpha", "delta", "tau", "threshold_tau"):
                        spec_bounds.append(
                            ParameterBoundObligation(
                                name=re.sub(r"[^A-Za-z0-9_]", "_", p.name),
                                value_micro=int(round(fval * 1_000_000)),
                                min_micro=0,
                                max_micro=1_000_000,
                                citation=p.citation.section_id if p.citation is not None else "",
                            )
                        )
                except (TypeError, ValueError):
                    pass

    ob_ids = [
        "delegation_meet_monotone",
        "delegation_meet_comm_assoc_idem",
        "delegation_prohibitions_accumulate",
        "bounded_nonce_rejects_replay",
        "bounded_nonce_rejects_overflow",
        "bounded_nonce_preserves_history",
        "taint_non_declassification",
        "taint_requires_explicit_authorization",
        "coupled_alpha_unit_interval",
        "coupled_tau_unit_interval",
        "conformal_martingale_barrier_ge_one",
        "indicator_or_control_non_vacuous",
    ]
    for c in controls:
        ob_ids.append(f"control_{c}")

    return ProofObligationSet(
        arxiv_id=clean_id,
        ident_slug=clean_ident_slug(clean_id),
        rule_id=params.arxiv_rule_id,
        detector_status=params.detector_status,
        paper_role=paper_role,
        provenance_label=provenance,
        ast_valid=params.ast_valid,
        parse_error=params.parse_error,
        has_delegation_scope=params.has_delegation_scope,
        has_meet_method=params.has_meet_method,
        has_hmac_compare_digest=params.has_hmac_compare_digest,
        has_taint_tracking=has_taint,
        indicator_count=len(params.indicators),
        allows_zero_indicators=allows_zero,
        alpha_micro_signed=alpha_micro,
        tau_micro_signed=tau_micro,
        nonce_capacity=nonce_cap,
        candidate_controls=tuple(controls),
        spec_parameter_bounds=tuple(spec_bounds),
        obligation_ids=tuple(ob_ids),
    )


# =============================================================================
# Multi-Language Comment/String Strippers & Soundness Escape-Hatch Scanners
# =============================================================================


def strip_paren_star_comments_and_strings(
    raw: str,
    *,
    allow_slash_line_comments: bool = False,
    allow_isabelle_cartouches: bool = False,
) -> str:
    """
    Strips nested `(* ... *)` comments and `"..."` string literals while preserving newlines.
    Optionally strips `// ...` line comments (F*) and Isabelle `\\<comment> \\<open>...\\<close>`.
    """
    out: List[str] = []
    i = 0
    n = len(raw)
    depth = 0
    cartouche_depth = 0
    pending_isa_comment = False
    in_str = False

    while i < n:
        ch = raw[i]
        nxt = raw[i + 1] if i + 1 < n else ""

        if cartouche_depth > 0:
            if raw.startswith("\\<open>", i):
                cartouche_depth += 1
                i += 7
                continue
            if raw.startswith("\\<close>", i):
                cartouche_depth -= 1
                i += 8
                continue
            if ch == "\n":
                out.append("\n")
            i += 1
            continue

        if depth == 0 and in_str:
            if ch == "\\" and i + 1 < n:
                if raw[i + 1] == "\n":
                    out.append("\n")
                i += 2
                continue
            if ch == '"':
                in_str = False
            elif ch == "\n":
                out.append("\n")
            i += 1
            continue

        if depth == 0 and allow_slash_line_comments and ch == "/" and nxt == "/":
            while i < n and raw[i] != "\n":
                i += 1
            continue

        if depth == 0 and allow_isabelle_cartouches and raw.startswith("\\<comment>", i):
            pending_isa_comment = True
            i += 10
            continue

        if depth == 0 and pending_isa_comment:
            if ch in (" ", "\t"):
                i += 1
                continue
            pending_isa_comment = False
            if raw.startswith("\\<open>", i):
                cartouche_depth = 1
                i += 7
                continue

        if ch == "(" and nxt == "*":
            depth += 1
            i += 2
            continue

        if depth > 0:
            if ch == "*" and nxt == ")":
                depth -= 1
                i += 2
            else:
                if ch == "\n":
                    out.append("\n")
                i += 1
            continue

        if ch == '"':
            in_str = True
            out.append(" ")
            i += 1
            continue

        out.append(ch)
        i += 1
    return "".join(out)


def strip_c_style_comments_and_strings(raw: str, *, nested_block_comments: bool = True) -> str:
    """
    Strips `//` line comments, `/* ... */` block comments (nested when `nested_block_comments=True`,
    matching Rust/Verus/Kani), `"..."` strings, and Rust raw strings `r#"..."#`.
    """
    out: List[str] = []
    i = 0
    n = len(raw)
    depth = 0
    in_str = False

    while i < n:
        ch = raw[i]
        nxt = raw[i + 1] if i + 1 < n else ""

        if depth == 0 and in_str:
            if ch == "\\" and i + 1 < n:
                if raw[i + 1] == "\n":
                    out.append("\n")
                i += 2
                continue
            if ch == '"':
                in_str = False
            elif ch == "\n":
                out.append("\n")
            i += 1
            continue

        if depth == 0 and ch == "/" and nxt == "/":
            while i < n and raw[i] != "\n":
                i += 1
            continue

        if ch == "/" and nxt == "*" and (depth == 0 or nested_block_comments):
            depth += 1
            i += 2
            continue

        if depth > 0:
            if ch == "*" and nxt == "/":
                depth -= 1
                i += 2
            else:
                if ch == "\n":
                    out.append("\n")
                i += 1
            continue

        # Rust raw string literal `r#"..."#`
        if ch == "r" and (i == 0 or not (raw[i - 1].isalnum() or raw[i - 1] == "_")):
            j = i + 1
            while j < n and raw[j] == "#":
                j += 1
            hashes = j - (i + 1)
            if hashes > 0 and j < n and raw[j] == '"':
                closing = '"' + ("#" * hashes)
                k = j + 1
                while k < n and not raw.startswith(closing, k):
                    if raw[k] == "\n":
                        out.append("\n")
                    k += 1
                i = min(n, k + len(closing))
                out.append(" ")
                continue

        if ch == '"':
            in_str = True
            out.append(" ")
            i += 1
            continue

        out.append(ch)
        i += 1
    return "".join(out)


_BACKEND_PATTERNS: Dict[str, Tuple[Tuple[str, str], ...]] = {
    "rocq": (
        (r"\bAdmitted\s*\.", "Admitted"),
        (r"\bAbort\s*\.", "Abort"),
        (r"\badmit\b", "admit"),
        (r"\bgive_up\b", "give_up"),
        (r"(?m)^\s*(?:Local\s+|Global\s+)?Axioms?\b", "Axiom"),
        (r"(?m)^\s*(?:Local\s+|Global\s+)?Parameters?\b", "Parameter"),
        (r"(?m)^\s*(?:Local\s+|Global\s+)?Conjectures?\b", "Conjecture"),
        (r"(?m)^\s*(?:Local\s+|Global\s+)?Hypothes[ei]s\b", "Hypothesis"),
        (r"\bUnset\s+(?:Guard|Positivity|Universe)\s+Checking\b", "Unset_Checking"),
    ),
    "isabelle": (
        (r"\bsorry\b", "sorry"),
        (r"\\<sorry>", "unicode_sorry"),
        (r"\boops\b", "oops"),
        (r"\baxiomatization\b", "axiomatization"),
        (r"(?m)^\s*oracle\b", "oracle"),
        (r"\bquick_and_dirty\b(?!\s*=\s*false\b)", "quick_and_dirty"),
        (r"\bskip_proofs\b", "skip_proofs"),
    ),
    "fstar": (
        (r"\badmit\s*\(\s*\)", "admit()"),
        (r"\bmagic\s*\(\s*\)", "magic()"),
        (r"(?m)^\s*assume\s+(?:val|type)\b", "assume_val"),
        (r"\bassume\s*\(", "assume()"),
        (r"\bunsafe_coerce\b", "unsafe_coerce"),
    ),
    "dafny": (
        (r"\bassume\b", "assume"),
        (r"\{\s*:axiom\b", "{:axiom}"),
        (r"\{\s*:verify\s+false\b", "{:verify false}"),
        (r"\{\s*:only\b", "{:only}"),
    ),
    "verus": (
        (r"\badmit\s*\(\s*\)", "admit()"),
        (r"\bassume\s*\(", "assume()"),
        (r"#\s*\[\s*verifier\s*::\s*external_body\b", "verifier::external_body"),
        (r"#\s*\[\s*verifier\s*::\s*external\b", "verifier::external"),
        (r"\bunsafe\s*\{", "unsafe_block"),
        (r"\b(?:todo|unimplemented)\s*!", "unimplemented_macro"),
    ),
    "kani": (
        (r"#\s*\[\s*kani\s*::\s*stub\b", "kani::stub"),
        (r"\bkani\s*::\s*assume\s*\(\s*false\s*\)", "kani::assume(false)"),
        (r"\bunsafe\s*\{", "unsafe_block"),
        (r"\b(?:todo|unimplemented)\s*!", "unimplemented_macro"),
    ),
}


def scan_prover_escape_hatches(backend: str, files: Sequence[Path]) -> List[str]:
    """
    Scans formal specification/proof files (with nested comments and string literals stripped)
    for unsound escape hatches across all 8 ecosystems.
    """
    norm = backend.strip().lower()
    if norm == "lean4":
        return scan_lean_source_for_escape_hatches(files)

    if norm == "aeneas":
        findings: List[str] = []
        lean_files = [p for p in files if p.suffix == ".lean"]
        rs_files = [p for p in files if p.suffix == ".rs"]
        findings.extend(scan_lean_source_for_escape_hatches(lean_files))
        findings.extend(scan_prover_escape_hatches("kani", rs_files))
        return findings

    patterns = _BACKEND_PATTERNS.get(norm, ())
    hits: List[str] = []
    for fp in files:
        if not fp.is_file():
            continue
        raw = fp.read_text(encoding="utf-8", errors="replace")
        if norm == "rocq":
            cleaned = strip_paren_star_comments_and_strings(raw)
        elif norm == "isabelle":
            cleaned = strip_paren_star_comments_and_strings(raw, allow_isabelle_cartouches=True)
        elif norm == "fstar":
            cleaned = strip_paren_star_comments_and_strings(raw, allow_slash_line_comments=True)
        else:
            cleaned = strip_c_style_comments_and_strings(
                raw, nested_block_comments=(norm in ("verus", "kani"))
            )
        for pat, label in patterns:
            if re.search(pat, cleaned):
                hits.append(f"{fp.name}:{label}")
    return hits
