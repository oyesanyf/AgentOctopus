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
    min_exclusive: bool = False
    max_exclusive: bool = False
    is_int: bool = False

    def is_satisfied(self) -> bool:
        low_ok = (self.value_micro > self.min_micro) if self.min_exclusive else (self.value_micro >= self.min_micro)
        high_ok = (self.value_micro < self.max_micro) if self.max_exclusive else (self.value_micro <= self.max_micro)
        return low_ok and high_ok


@dataclass
class AlgorithmProofProfile:
    """
    Paper-specific and dynamic algorithm proof profile compiled from `PaperSpecification`
    and Python/Rust AST inspection. Multiple profiles may be active simultaneously so
    arbitrary papers and general modules are never artificially restricted to a single template.
    """

    active_profiles: Tuple[str, ...] = field(default_factory=tuple)
    # 2608.15888: APC 6-gate conjunctive PDP + 6D monotonic delegation budget + k-tuple composition
    apc_has_six_gates: bool = False
    apc_has_budget_state: bool = False
    apc_has_composition_checker: bool = False
    apc_has_approval_token: bool = False
    apc_max_blast_radius: int = 64
    apc_max_irreversible: int = 3
    apc_max_depth: int = 5
    apc_max_sensitivity: int = 3
    apc_allow_cross_domain: bool = False
    apc_max_cost_micro: int = 10_000_000
    # 2610.09167: Conformal jailbreak detection (Persist-m & SR-DKW)
    conformal_has_p_value: bool = False
    conformal_calibration_n: int = 100
    conformal_persist_length: int = 3
    conformal_window_size: int = 10
    # 2503.00061: Taint-bound tool calls & destination egress allowlisting
    egress_has_destination_check: bool = False
    egress_has_taint_tag: bool = False
    egress_blocks_private_ip: bool = False
    egress_max_payload_bytes: int = 16384
    # 2511.10720 / fail-closed unimplemented detectors
    fail_closed_unimplemented: bool = False
    fail_closed_raises_not_implemented: bool = False

    def has_profile(self, name: str) -> bool:
        return name in self.active_profiles

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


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
    require_security_shell: bool = True
    algorithm_profile: AlgorithmProofProfile = field(default_factory=AlgorithmProofProfile)
    spec_step_guards: Tuple[Tuple[str, str], ...] = field(default_factory=tuple)
    is_rust_source: bool = False

    @property
    def alpha_nat(self) -> int:
        return self.alpha_micro_signed if self.alpha_micro_signed >= 0 else 0

    @property
    def tau_nat(self) -> int:
        return self.tau_micro_signed if self.tau_micro_signed >= 0 else 0

    def validate_coupling(self, strict_shell: Optional[bool] = None) -> Tuple[bool, List[str]]:
        """Fail-closed check that extracted code AST satisfies applicable structural & range contracts."""
        errors: List[str] = []
        enforce_shell = self.require_security_shell if strict_shell is None else bool(strict_shell)
        if not self.ast_valid:
            errors.append(self.parse_error or "Invalid Python AST")
        if enforce_shell:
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
        prof = self.algorithm_profile
        if prof.has_profile("apc_six_gate"):
            if prof.apc_max_blast_radius <= 0:
                errors.append(f"apc_max_blast_radius must be > 0 (got {prof.apc_max_blast_radius})")
            if prof.apc_max_depth <= 0:
                errors.append(f"apc_max_depth must be > 0 (got {prof.apc_max_depth})")
            if prof.apc_max_irreversible < 0:
                errors.append(f"apc_max_irreversible must be >= 0 (got {prof.apc_max_irreversible})")
            if prof.apc_max_cost_micro < 0:
                errors.append(f"apc_max_cost_micro must be >= 0 (got {prof.apc_max_cost_micro})")
        if prof.has_profile("conformal_detection"):
            if prof.conformal_calibration_n < 1:
                errors.append(f"conformal_calibration_n must be >= 1 (got {prof.conformal_calibration_n})")
            if prof.conformal_persist_length < 1:
                errors.append(f"conformal_persist_length must be >= 1 (got {prof.conformal_persist_length})")
            if prof.conformal_window_size < 1:
                errors.append(f"conformal_window_size must be >= 1 (got {prof.conformal_window_size})")
        if prof.has_profile("taint_egress_control"):
            if prof.egress_max_payload_bytes < 0:
                errors.append(f"egress_max_payload_bytes must be >= 0 (got {prof.egress_max_payload_bytes})")
        for pb in self.spec_parameter_bounds:
            if not pb.is_satisfied():
                lo_br = "(" if pb.min_exclusive else "["
                hi_br = ")" if pb.max_exclusive else "]"
                errors.append(
                    f"Spec parameter {pb.name} ({pb.value_micro}) violates {lo_br}{pb.min_micro}, {pb.max_micro}{hi_br} ({pb.citation})"
                )
        return len(errors) == 0, errors

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def clean_ident_slug(arxiv_id: str) -> str:
    clean = re.sub(r"[^A-Za-z0-9_]", "_", (normalize_arxiv_id(arxiv_id) or arxiv_id or "custom").strip())
    clean = re.sub(r"_+", "_", clean).strip("_") or "custom"
    return f"p_{clean}" if clean[0].isdigit() else clean


def _collect_scoped_python_literals(
    tree: ast.Module,
) -> Tuple[Dict[str, Any], Dict[str, Any], Dict[str, Any]]:
    """
    Collects literal assignments prioritizing module-level constants first, then class-level
    attributes, then `__init__` `self.attr` defaults — NEVER letting local test/helper
    function variables overwrite module-level constants.
    Returns `(module_consts, class_consts, init_attr_consts)`.
    """
    mod_consts: Dict[str, Any] = {}
    cls_consts: Dict[str, Any] = {}
    init_consts: Dict[str, Any] = {}

    def _extract_assign_pair(stmt: ast.stmt) -> Optional[Tuple[str, Any, bool]]:
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
            tgt = stmt.targets[0]
            if isinstance(tgt, ast.Name):
                try:
                    return tgt.id, ast.literal_eval(stmt.value), False
                except (ValueError, SyntaxError):
                    return None
            if (
                isinstance(tgt, ast.Attribute)
                and isinstance(tgt.value, ast.Name)
                and tgt.value.id == "self"
            ):
                try:
                    return tgt.attr, ast.literal_eval(stmt.value), True
                except (ValueError, SyntaxError):
                    return None
        elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
            tgt = stmt.target
            if isinstance(tgt, ast.Name):
                try:
                    return tgt.id, ast.literal_eval(stmt.value), False
                except (ValueError, SyntaxError):
                    return None
            if (
                isinstance(tgt, ast.Attribute)
                and isinstance(tgt.value, ast.Name)
                and tgt.value.id == "self"
            ):
                try:
                    return tgt.attr, ast.literal_eval(stmt.value), True
                except (ValueError, SyntaxError):
                    return None
        return None

    for stmt in tree.body:
        pair = _extract_assign_pair(stmt)
        if pair is not None and not pair[2]:
            mod_consts[pair[0]] = pair[1]
        elif isinstance(stmt, ast.ClassDef):
            for cstmt in stmt.body:
                cpair = _extract_assign_pair(cstmt)
                if cpair is not None and not cpair[2]:
                    cls_consts.setdefault(cpair[0], cpair[1])
                elif isinstance(cstmt, ast.FunctionDef) and cstmt.name == "__init__":
                    for istmt in cstmt.body:
                        ipair = _extract_assign_pair(istmt)
                        if ipair is not None and ipair[2]:
                            init_consts.setdefault(ipair[0], ipair[1])
    return mod_consts, cls_consts, init_consts


def _merge_scoped_literals(tree: ast.Module) -> Dict[str, Any]:
    """Merges scoped literals with precedence: module-level > class-body > `__init__` `self.attr`."""
    mod_c, cls_c, init_c = _collect_scoped_python_literals(tree)
    merged: Dict[str, Any] = {}
    merged.update(init_c)
    merged.update(cls_c)
    merged.update(mod_c)
    return merged


def _detect_is_rust_source(source_code: str) -> bool:
    """Accurately distinguishes Rust source from Python without being fooled by comments containing `def `."""
    has_rust_item = bool(
        re.search(
            r"(?m)^\s*(?:#!\[|(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:const\s+)?(?:unsafe\s+)?fn\s+[A-Za-z_]\w*\s*[<(]|(?:pub(?:\([^)]*\))?\s+)?(?:struct|enum|impl|trait)\s+[A-Za-z_]\w*)",
            source_code,
        )
    )
    if not has_rust_item:
        return False
    has_python_def = bool(re.search(r"(?m)^\s*(?:async\s+)?def\s+[A-Za-z_]\w*\s*\(", source_code))
    return (not has_python_def) and ("{" in source_code and "}" in source_code)


def _extract_rust_numeric_constants(source_code: str) -> Dict[str, Any]:
    """Extracts top-level numeric `const` / assignment literals from Rust source code."""
    consts: Dict[str, Any] = {}
    for line in source_code.splitlines():
        if not line or line[0].isspace():
            continue
        m = re.match(
            r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:const|static)?\s*([A-Za-z_]\w*)\s*(?::\s*[A-Za-z0-9_]+)?\s*=\s*([+-]?\d[\d_]*(?:\.[\d_]+)?(?:[eE][+-]?\d+)?)(?:[iu](?:8|16|32|64|128|size)|f(?:32|64))?\s*;?",
            line,
        )
        if not m:
            continue
        nm, raw_v = m.group(1), m.group(2).replace("_", "")
        try:
            if "." in raw_v or "e" in raw_v.lower():
                consts[nm] = float(raw_v)
            else:
                consts[nm] = int(raw_v)
        except ValueError:
            pass
    return consts


def _extract_nonce_capacity_and_taint_from_ast(source_code: str) -> Tuple[int, bool]:
    """Extracts bounded nonce capacity (`max_nonce_cache_size` / `_MAX_NONCE_CACHE`) and taint presence from AST."""
    nonce_cap = 4096
    has_taint = False
    try:
        tree = ast.parse(source_code)
    except SyntaxError:
        return nonce_cap, False

    cap_names = (
        "MAX_NONCE_CACHE",
        "_MAX_NONCE_CACHE",
        "MAX_SEEN_NONCES",
        "NONCE_CAPACITY",
        "max_nonce_cache_size",
        "max_nonces",
    )
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and "taint" in node.id.lower():
            has_taint = True
        elif isinstance(node, ast.Attribute) and "taint" in node.attr.lower():
            has_taint = True
        elif isinstance(node, ast.FunctionDef) and "taint" in node.name.lower():
            has_taint = True

    scoped = _merge_scoped_literals(tree)
    for cname in cap_names:
        if cname in scoped:
            lit = scoped[cname]
            if isinstance(lit, int) and not isinstance(lit, bool):
                nonce_cap = lit
                break
    return nonce_cap, has_taint


_NUM_BOUND_CAP: int = 1_000_000_000_000


def _scale_bound_num(raw_num: float, is_int: bool) -> int:
    if raw_num != raw_num:
        return 0
    if raw_num == float("inf"):
        return _NUM_BOUND_CAP
    if raw_num == float("-inf"):
        return -_NUM_BOUND_CAP
    scaled = int(round(raw_num)) if is_int else int(round(raw_num * 1_000_000.0))
    return max(-_NUM_BOUND_CAP, min(_NUM_BOUND_CAP, scaled))


def _parse_parameter_domain_bounds(
    name: str,
    domain: str,
    default_value: Any,
) -> Optional[ParameterBoundObligation]:
    """
    Translates ANY numeric `ParameterSpec` (`default_value`, `domain`) into a coupled
    `ParameterBoundObligation` without hardcoding a fixed set of parameter names.
    """
    if default_value is None or isinstance(default_value, bool):
        return None
    try:
        fval = float(default_value)
    except (TypeError, ValueError):
        return None
    if fval != fval or fval in (float("inf"), float("-inf")):
        return None

    dom = (domain or "").strip()
    dom_lc = dom.lower()
    dom_has_decimal = bool(re.search(r"\d+\.\d+|\d+[eE][+-]?\d+", dom_lc))
    is_int = (
        isinstance(default_value, int)
        and (not dom_has_decimal)
        and (
            "int" in dom_lc
            or "nat" in dom_lc
            or ("float" not in dom_lc and fval == int(fval))
        )
    )
    if dom_has_decimal or "float" in dom_lc or "prob" in dom_lc or "ratio" in dom_lc or "unit" in dom_lc:
        is_int = False
    if name.lower() in ("alpha", "delta", "tau", "threshold_tau", "beta", "gamma", "epsilon", "lambda"):
        is_int = False

    val_scaled = _scale_bound_num(fval, is_int)
    min_scaled = -_NUM_BOUND_CAP
    max_scaled = _NUM_BOUND_CAP
    min_excl = False
    max_excl = False

    # 1. Explicit interval notation: `(a, b]`, `[a, b]`, `(a, b)`, `[a, b)`
    m_iv = re.search(
        r"([\[\(])\s*([+-]?(?:\d+(?:\.\d+)?(?:[eE][+-]?\d+)?|inf|∞))\s*,\s*([+-]?(?:\d+(?:\.\d+)?(?:[eE][+-]?\d+)?|inf|∞))\s*([\]\)])",
        dom_lc,
    )
    if m_iv:
        lo_ch, lo_s, hi_s, hi_ch = m_iv.groups()
        lo_f = float("-inf") if ("inf" in lo_s or "∞" in lo_s) and lo_s.startswith("-") else (float("inf") if ("inf" in lo_s or "∞" in lo_s) else float(lo_s))
        hi_f = float("inf") if ("inf" in hi_s or "∞" in hi_s) and not hi_s.startswith("-") else (float("-inf") if ("inf" in hi_s or "∞" in hi_s) else float(hi_s))
        min_scaled = _scale_bound_num(lo_f, is_int)
        max_scaled = _scale_bound_num(hi_f, is_int)
        min_excl = lo_ch == "(" and not (lo_f == float("-inf"))
        max_excl = hi_ch == ")" and not (hi_f == float("inf"))
    else:
        # 2. Inequality comparisons: `>= k`, `> k`, `<= k`, `< k`
        m_ge = re.search(r"(?:>=|≥)\s*([+-]?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)", dom_lc)
        m_gt = re.search(r"(?<![<>!=])>\s*([+-]?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)", dom_lc)
        m_le = re.search(r"(?:<=|≤)\s*([+-]?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)", dom_lc)
        m_lt = re.search(r"(?<![<>!=])<\s*([+-]?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)", dom_lc)
        if m_ge:
            min_scaled = _scale_bound_num(float(m_ge.group(1)), is_int)
            min_excl = False
        elif m_gt:
            min_scaled = _scale_bound_num(float(m_gt.group(1)), is_int)
            min_excl = True
        if m_le:
            max_scaled = _scale_bound_num(float(m_le.group(1)), is_int)
            max_excl = False
        elif m_lt:
            max_scaled = _scale_bound_num(float(m_lt.group(1)), is_int)
            max_excl = True

        # 3. Semantic domain hints when no explicit numbers given
        if not (m_ge or m_gt or m_le or m_lt):
            if any(k in dom_lc for k in ("unit", "prob", "fraction", "rate", "ratio")):
                min_scaled = 0
                max_scaled = 1 if is_int else 1_000_000
                min_excl = name.lower() in ("alpha", "delta")
            elif "positive" in dom_lc or dom_lc == "pos":
                min_scaled = 0
                min_excl = True
            elif "non-negative" in dom_lc or "nonnegative" in dom_lc or dom_lc == "nat":
                min_scaled = 0
                min_excl = False
            elif name.lower() in ("alpha", "delta", "tau", "threshold_tau"):
                min_scaled = 0
                max_scaled = 1_000_000
                min_excl = name.lower() in ("alpha", "delta")

    clean_name = re.sub(r"[^A-Za-z0-9_]", "_", name.strip()).strip("_") or "param"
    if clean_name[0].isdigit():
        clean_name = f"p_{clean_name}"
    return ParameterBoundObligation(
        name=clean_name,
        value_micro=val_scaled,
        min_micro=min_scaled,
        max_micro=max_scaled,
        citation="",
        min_exclusive=min_excl,
        max_exclusive=max_excl,
        is_int=is_int,
    )


def _detect_security_shell_requirement(source_code: str) -> bool:
    """
    Determines whether `source_code` is a Paper2Code security-shell module (requiring
    `DelegationScope.meet` + `hmac.compare_digest` coupling) versus a standalone general
    Python/Rust module (so formal provers never artificially block arbitrary code).
    """
    shell_markers = (
        "ARXIV_RULE_ID",
        "DETECTOR_STATUS",
        "MULTI_TOKEN_TECHNICAL_INDICATORS",
        "ArxivAlgorithmEngine_",
        "struct ScopeMask64",
        "COUPLED_ALPHA_MICRO",
        "def scan_and_score_payload",
    )
    if any(m in source_code for m in shell_markers):
        return True
    # Only treat `class DelegationScope` as Paper2Code security shell when it has Paper2Code fields
    if "class DelegationScope" in source_code and (
        "data_domains" in source_code or "prohibited_compositions" in source_code
    ):
        return True
    return False


def _extract_algorithm_proof_profile(
    source_code: str,
    clean_id: str,
    detector_status: str,
    spec: Optional[PaperSpecification],
    spec_bounds: Sequence[ParameterBoundObligation],
) -> AlgorithmProofProfile:
    """Compiles paper-specific and AST-detected algorithm profiles without domain restrictions."""
    active: List[str] = []
    int_consts: Dict[str, int] = {}
    float_consts: Dict[str, float] = {}
    bool_consts: Dict[str, bool] = {}
    func_and_class_names: set[str] = set()
    raises_not_impl = "NotImplementedError" in source_code

    try:
        tree = ast.parse(source_code)
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                func_and_class_names.add(node.name)
        for k, lit in _merge_scoped_literals(tree).items():
            if isinstance(lit, bool):
                bool_consts[k] = lit
            elif isinstance(lit, int):
                int_consts[k] = lit
            elif isinstance(lit, float):
                float_consts[k] = lit
    except SyntaxError:
        for k, lit in _extract_rust_numeric_constants(source_code).items():
            if isinstance(lit, int) and not isinstance(lit, bool):
                int_consts[k] = lit
            elif isinstance(lit, float):
                float_consts[k] = lit

    # 1. APC 6-gate / 6D budget / k-tuple composition (2608.15888 or AST match)
    apc_has_six = (
        "evaluate_apc_six_conditions" in func_and_class_names
        or "evaluate_apc_six_gates" in source_code
        or "ApcPolicyDecisionPoint" in source_code
    )
    apc_has_budget = (
        "BudgetState" in source_code
        or "DelegationBudgetSpec" in source_code
        or "check_and_advance_budget_6d" in source_code
        or "BudgetLimits6D" in source_code
    )
    apc_has_comp = "CompositionChecker" in source_code or "KTupleRestriction" in source_code
    apc_has_tok = "ApprovalToken" in source_code or "approval_ok" in source_code
    if clean_id == "2608.15888" or apc_has_six or apc_has_budget or apc_has_comp:
        active.append("apc_six_gate")

    # 2. Conformal detection / Persist-m / SR-DKW (2610.09167 or AST match)
    conf_has_p = (
        "conformal_p_value" in source_code
        or "conformal_p_value_micro" in source_code
        or "PersistDetector" in source_code
        or "persist_streak_triggered" in source_code
        or "SrDetector" in source_code
        or "nonconformity_score" in source_code
    )
    if clean_id == "2610.09167" or conf_has_p:
        active.append("conformal_detection")

    # 3. Taint-bound tool calls & egress allowlisting (2503.00061 or AST match)
    egress_has_check = "check_destination_egress" in func_and_class_names or "check_destination_egress" in source_code
    egress_has_tag = "TaintProvenanceTag" in func_and_class_names or "authorize_tainted_tool_call" in func_and_class_names
    egress_blocks_priv = "_is_private_or_local_host" in func_and_class_names or "169.254." in source_code
    if clean_id == "2503.00061" or egress_has_check or egress_has_tag:
        active.append("taint_egress_control")

    # 4. Fail-closed unimplemented refusal (2511.10720 or no_detector_implemented)
    is_fail_closed = (
        clean_id == "2511.10720"
        or detector_status == "no_detector_implemented"
        or (raises_not_impl and "sanitize_prompt" in func_and_class_names)
    )
    if is_fail_closed:
        active.append("fail_closed_unimplemented")

    # 5. Dynamic spec bounds from ANY PaperSpecification (including LLM-extracted specs)
    if spec_bounds or (spec is not None and bool(spec.algorithm_steps)):
        active.append("dynamic_spec_bounds")

    # 6. Always fall back to generic_module so arbitrary code is first-class
    if not active:
        active.append("generic_module")

    # Extract paper-specific numeric parameters from AST/spec when present
    max_blast = int_consts.get("MAX_BLAST_RADIUS", int_consts.get("max_blast_radius", 64))
    max_irrev = int_consts.get("MAX_IRREVERSIBLE_ACTIONS", int_consts.get("max_irreversible_actions", 3))
    max_depth = int_consts.get("MAX_DELEGATION_DEPTH", int_consts.get("max_delegation_depth", 5))
    max_sens = int_consts.get("MAX_SENSITIVITY_TIER", int_consts.get("max_sensitivity_tier", 3))
    allow_xdom = bool_consts.get("ALLOW_CROSS_DOMAIN", bool_consts.get("allow_cross_domain", False))
    max_cost_f = float_consts.get("MAX_CUMULATIVE_COST", float_consts.get("max_cumulative_cost", 10.0))
    max_cost_micro = int(round(max_cost_f * 1_000_000.0))
    cal_n = int_consts.get("CALIBRATION_SIZE", int_consts.get("calibration_n", 100))
    persist_m = int_consts.get("PERSISTENCE_LENGTH", int_consts.get("persist_length", 3))
    win_size = int_consts.get("WINDOW_SIZE", int_consts.get("window_size", 10))
    egress_max = int_consts.get("MAX_PAYLOAD_BYTES", int_consts.get("max_payload_bytes", 16384))

    for pb in spec_bounds:
        nl = pb.name.lower()
        if nl == "max_payload_bytes" and pb.is_int:
            egress_max = pb.value_micro
        elif nl in ("max_blast_radius", "blast_radius_limit") and pb.is_int:
            max_blast = pb.value_micro
        elif nl in ("max_delegation_depth", "max_depth") and pb.is_int:
            max_depth = pb.value_micro
        elif nl in ("persistence_length", "persist_length") and pb.is_int:
            persist_m = pb.value_micro
        elif nl in ("window_size",) and pb.is_int:
            win_size = pb.value_micro
        elif nl in ("calibration_size", "n_cal") and pb.is_int:
            cal_n = pb.value_micro

    return AlgorithmProofProfile(
        active_profiles=tuple(dict.fromkeys(active)),
        apc_has_six_gates=apc_has_six,
        apc_has_budget_state=apc_has_budget,
        apc_has_composition_checker=apc_has_comp,
        apc_has_approval_token=apc_has_tok,
        apc_max_blast_radius=max_blast,
        apc_max_irreversible=max_irrev,
        apc_max_depth=max_depth,
        apc_max_sensitivity=max_sens,
        apc_allow_cross_domain=allow_xdom,
        apc_max_cost_micro=max_cost_micro,
        conformal_has_p_value=conf_has_p,
        conformal_calibration_n=cal_n,
        conformal_persist_length=persist_m,
        conformal_window_size=win_size,
        egress_has_destination_check=egress_has_check,
        egress_has_taint_tag=egress_has_tag,
        egress_blocks_private_ip=egress_blocks_priv,
        egress_max_payload_bytes=egress_max,
        fail_closed_unimplemented=is_fail_closed,
        fail_closed_raises_not_implemented=raises_not_impl,
    )


def extract_proof_obligations(
    source_code: str,
    arxiv_id: str,
    spec: Optional[PaperSpecification] = None,
    *,
    require_security_shell: Optional[bool] = None,
) -> ProofObligationSet:
    """Builds a `ProofObligationSet` from persisted Python/Rust source code and optional `PaperSpecification`."""
    clean_id = normalize_arxiv_id(arxiv_id) or arxiv_id or "custom"
    is_rust_source = _detect_is_rust_source(source_code)
    if is_rust_source:
        rs_consts = _extract_rust_numeric_constants(source_code)
        if "COUPLED_ALPHA_MICRO" in rs_consts:
            rs_alpha = float(rs_consts["COUPLED_ALPHA_MICRO"]) / 1_000_000.0
        elif "DEFAULT_ALPHA" in rs_consts:
            rs_alpha = float(rs_consts["DEFAULT_ALPHA"])
        else:
            rs_alpha = 0.01
        if "COUPLED_TAU_MICRO" in rs_consts:
            rs_tau = float(rs_consts["COUPLED_TAU_MICRO"]) / 1_000_000.0
        elif "DEFAULT_THRESHOLD_TAU" in rs_consts:
            rs_tau = float(rs_consts["DEFAULT_THRESHOLD_TAU"])
        else:
            rs_tau = 0.30
        rs_ind_cnt = int(rs_consts.get("COUPLED_INDICATOR_COUNT", 0))
        params = PythonSpecParameters(
            arxiv_paper_id=clean_id,
            arxiv_rule_id=f"ARXIV-RS-{clean_id}",
            indicators=tuple(f"rust_ind_{i}" for i in range(max(0, min(rs_ind_cnt, 64)))),
            alpha=rs_alpha,
            threshold_tau=rs_tau,
            has_delegation_scope=("ScopeMask64" in source_code or "ApcScope" in source_code),
            has_meet_method=("fn meet_scope(" in source_code or "fn meet(" in source_code),
            has_hmac_compare_digest=(
                "constant_time_eq" in source_code or "compare_digest" in source_code
            ),
            detector_status="rust_verified_core",
            ast_valid=True,
        )
        nonce_cap = int(
            rs_consts.get(
                "COUPLED_NONCE_CAP",
                rs_consts.get("MAX_NONCE_CACHE", rs_consts.get("NONCE_CAPACITY", 4096)),
            )
        )
        has_taint = "taint" in source_code.lower()
    else:
        params = extract_python_spec_parameters(source_code, fallback_arxiv_id=clean_id)
        nonce_cap, has_taint = _extract_nonce_capacity_and_taint_from_ast(source_code)

    alpha_micro = int(round(params.alpha * 1_000_000)) if params.alpha == params.alpha else -1
    tau_micro = int(round(params.threshold_tau * 1_000_000)) if params.threshold_tau == params.threshold_tau else -1
    allows_zero = params.detector_status in (
        "no_detector_implemented",
        "behavioral_candidate_control",
        "llm_spec_synthesized",
        "rust_verified_core",
    )

    spec_bounds: List[ParameterBoundObligation] = []
    spec_step_guards: List[Tuple[str, str]] = []
    controls: List[str] = []
    paper_role = "defense"
    provenance = "paper_supplied"
    if spec is not None:
        paper_role = spec.paper_role
        provenance = spec.provenance_label
        controls = list(spec.candidate_controls)
        # Extract scoped numeric constant assignments (module > class > __init__) so dynamic
        # PaperSpecification parameter obligations are 1-to-1 coupled to actual code without
        # being polluted by local variables inside test/helper functions!
        src_num_consts: Dict[str, Any] = {}
        if is_rust_source:
            src_num_consts = _extract_rust_numeric_constants(source_code)
        else:
            try:
                _src_tree = ast.parse(source_code)
                for _k, _lit in _merge_scoped_literals(_src_tree).items():
                    if isinstance(_lit, (int, float)) and not isinstance(_lit, bool):
                        src_num_consts[_k] = _lit
            except SyntaxError:
                pass
        seen_param_names: set[str] = set()
        for p in spec.parameters:
            norm_nm = re.sub(r"[^A-Za-z0-9_]", "_", p.name.strip()).strip("_")
            actual_val: Any = p.default_value
            for cand_key in (p.name, norm_nm, norm_nm.upper(), f"DEFAULT_{norm_nm.upper()}"):
                if cand_key in src_num_consts:
                    actual_val = src_num_consts[cand_key]
                    break
            parsed_pb = _parse_parameter_domain_bounds(p.name, p.domain, actual_val)
            if parsed_pb is not None:
                base_nm = parsed_pb.name
                unique_nm = base_nm
                suffix = 2
                while unique_nm in seen_param_names:
                    unique_nm = f"{base_nm}_{suffix}"
                    suffix += 1
                seen_param_names.add(unique_nm)
                parsed_pb.name = unique_nm
                parsed_pb.citation = p.citation.section_id if p.citation is not None else ""
                spec_bounds.append(parsed_pb)
        for st in spec.algorithm_steps:
            st_slug = re.sub(r"[^A-Za-z0-9_]", "_", st.step_id.strip()).strip("_") or "step"
            cit = st.citation.section_id if st.citation is not None else ""
            spec_step_guards.append((st_slug, cit))

    profile = _extract_algorithm_proof_profile(
        source_code=source_code,
        clean_id=clean_id,
        detector_status=params.detector_status,
        spec=spec,
        spec_bounds=spec_bounds,
    )
    shell_req = (
        bool(require_security_shell)
        if require_security_shell is not None
        else _detect_security_shell_requirement(source_code)
    )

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
    if profile.has_profile("apc_six_gate"):
        ob_ids.extend(
            [
                "apc_six_gate_conjunctive_admissibility",
                "apc_six_gate_zero_score_override",
                "apc_budget_6d_monotonic_non_decrease",
                "apc_budget_6d_rejects_limit_overflow",
                "apc_approval_token_single_use_action_bound",
                "apc_composition_pairwise_and_ktuple_subsequence",
            ]
        )
    if profile.has_profile("conformal_detection"):
        ob_ids.extend(
            [
                "conformal_p_value_lower_and_upper_bounds",
                "conformal_mahalanobis_non_negative",
                "conformal_persist_m_streak_trigger",
                "conformal_sr_dkw_alpha_unit_interval",
            ]
        )
    if profile.has_profile("taint_egress_control"):
        ob_ids.extend(
            [
                "taint_egress_blocks_untrusted_without_approval",
                "taint_egress_requires_https_allowlist_and_non_private_ip",
                "taint_egress_payload_quota_bounded",
            ]
        )
    if profile.has_profile("fail_closed_unimplemented"):
        ob_ids.append("fail_closed_unimplemented_refusal_no_fabrication")
    for pb in spec_bounds:
        ob_ids.append(f"dynamic_param_bound_{pb.name}")
    for st_slug, _cit in spec_step_guards:
        ob_ids.append(f"dynamic_step_guard_{st_slug}")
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
        obligation_ids=tuple(dict.fromkeys(ob_ids)),
        require_security_shell=shell_req,
        algorithm_profile=profile,
        spec_step_guards=tuple(spec_step_guards),
        is_rust_source=is_rust_source,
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
