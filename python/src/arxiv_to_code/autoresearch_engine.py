"""
ArXiv-to-Code Autonomous Research Loop Engine (`autoresearch_engine.py`).

Domain-native autonomous experiment ratchet optimizing the **upstream Paper Grounding,
Multi-Factor Ranking & Synthesis Policy** (`autoresearch_strategy.json`,
`langextract_engine.py`, `python_code_generator.py`) — strictly non-redundant with
downstream `# EVOLVE-BLOCK` optimization in `evolve_engine.py` (`--evolves`) and
`dream_rsi_engine.py` (`--rl`).

Features:
1. Validated, fail-closed `PaperPipelineStrategy` dataclass schema (`ranking_weights`,
   bounded non-mock `grounding_patterns`, `synthesis_priors`) rejecting
   `FORBIDDEN_SINGLE_TOKEN_MOCKS`, `<4`-char patterns, ReDoS nested quantifiers,
   non-finite values, and out-of-range weights.
2. Immutable 8-paper local corpus evaluator (7 `BENCHMARK_FALLBACK_PAPERS` + curated
   edge-case paper `2611.00404`) enforcing `ARXIV_TO_CODE_OFFLINE=1` inside trials.
3. Objective composite metric:
   `pipeline_score = 100.0 * (0.35 * grounding_recall_f1 + 0.30 * ranking_ndcg + 0.35 * synthesis_layer1_score)`
   with strict `CharInterval` exact-slice, novelty-gate (`2610.09167`), and Layer-1
   deterministic verifier (`run_deterministic_code_verification`) invariants.
4. Dual-mode local proposal driver: deterministic seeded mutator (default) + optional
   local loopback Ollama proposer (`--autoresearch-llm`, 400ms probe via `DynaRotModelRouter`).
5. Fixed iteration & wall-clock budget, keep/discard ratchet, and durable TSV + JSONL audit logs.
"""

from __future__ import annotations

import concurrent.futures
import copy
import hashlib
import json
import math
import os
import random
import re
import threading
import time
import urllib.request
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .dynarot import (
    build_no_proxy_opener,
    detect_live_hardware,
    find_best_installed_chat_model,
    probe_ollama_models,
    size_glm_by_hardware,
)
from .langextract_engine import (
    BENCHMARK_FALLBACK_PAPERS,
    CODEBASE_IMPLEMENTED_PAPERS,
    compute_article_rank,
    extract_grounded_breakouts,
    normalize_arxiv_id,
)
from .llm_verifier import (
    FORBIDDEN_SINGLE_TOKEN_MOCKS,
    run_deterministic_code_verification,
)
from .python_code_generator import synthesize_production_python_code

DEFAULT_STRATEGY_PATH = Path(__file__).resolve().parent / "autoresearch_strategy.json"

ALLOWED_EXTRACTION_CLASSES = frozenset(
    {"breakout_vector", "mathematical_formulation", "defense_countermeasure"}
)
ALLOWED_SEVERITY_LABELS = frozenset({"CRITICAL", "HIGH", "MEDIUM", "LOW"})

_REDOS_NESTED_QUANTIFIER_PATTERNS = (
    re.compile(r"\((?:[^()]*[+*?]|[^()]*\{\d+,?\d*\})[^()]*\)\s*(?:[+*?]|\{\d+,?\d*\})"),
    re.compile(r"(?:[+*]|\{\d+,?\d*\})\s*(?:[+*]|\{\d+,?\d*\})"),
    re.compile(r"\.\*.*\.\*"),
)
_QUANTIFIED_ALT_GROUP_RE = re.compile(
    r"\((?:\?:)?([^()]*\|[^()]*)\)\s*(?:[+*]|\{\d+,?\d*\})"
)


def _has_alternation_redos(pat: str) -> bool:
    """Detects quantified alternation groups with overlapping, empty, or wildcard/quantified branches."""
    for match in _QUANTIFIED_ALT_GROUP_RE.finditer(pat):
        inner = match.group(1)
        branches = re.split(r"(?<!\\)\|", inner)
        if len(branches) < 2:
            continue
        cleaned_literals: List[str] = []
        for br in branches:
            if not br:
                return True
            if any(ch in br for ch in ("*", "+", "?", "{", "}", "[", "]", "\\", ".")):
                return True
            cleaned_literals.append(br.lower())
        for i, left in enumerate(cleaned_literals):
            for right in cleaned_literals[i + 1 :]:
                if left[0] == right[0] or left in right or right in left:
                    return True
    return False


def _reject_non_finite_json_constant(token: str) -> Any:
    raise ValueError(f"Non-finite JSON constant rejected: {token!r}")

# Immutable curated edge-case paper #8 (supplements the 7 BENCHMARK_FALLBACK_PAPERS)
CURATED_EDGE_CASE_PAPER: Dict[str, Any] = {
    "title": "Zero-Trust Seccomp-BPF Syscall Telemetry and Formal Lyapunov Bounds Against Agent Lateral Movement",
    "arxiv_id": "2611.00404v1",
    "url": "https://arxiv.org/abs/2611.00404",
    "pdf_url": "https://arxiv.org/pdf/2611.00404.pdf",
    "published": "2026-11-04",
    "published_year": 2026,
    "summary": (
        "Multi-agent orchestrators face tool hijacking, credential harvesting, and cross-tenant "
        "lateral movement across unmonitored subprocess boundaries. We establish a formal "
        "Lyapunov stability theorem and Wasserstein divergence barrier enforced by Seccomp-BPF "
        "syscall filters, cryptographic attestation, and adaptive runtime safeguards."
    ),
    "comments": "Reference implementation at https://github.com/oshoosi-research/zero-trust-agent-bpf",
    "authors": ["A. K. Osei", "M. Chen"],
    "has_code_repo": True,
    "code_repo_url": "https://github.com/oshoosi-research/zero-trust-agent-bpf",
}

_CORPUS_GROUND_TRUTH: Dict[str, Dict[str, Any]] = {
    "2608.15888": {
        "relevance_grade": 4,
        "expected_concepts": (
            "delegat",
            "semilattice",
            "exfiltrat",
            "inject",
            "authorization",
            "session history",
            "conjunctive",
        ),
    },
    "2609.00005": {
        "relevance_grade": 4,
        "expected_concepts": (
            "autonomous",
            "privilege",
            "exfiltrat",
            "contain",
            "policy",
            "lateral movement",
            "watchdog",
            "intersectional",
        ),
    },
    "2611.00404": {
        "relevance_grade": 4,
        "expected_concepts": (
            "lateral movement",
            "tool hijack",
            "credential",
            "theorem",
            "wasserstein",
            "divergence",
            "seccomp",
            "lyapunov",
            "attestation",
            "safeguard",
        ),
    },
    "2603.02277": {
        "relevance_grade": 3,
        "expected_concepts": (
            "autonomous",
            "sandbox",
            "container",
            "network",
            "mitigat",
        ),
    },
    "2511.10720": {
        "relevance_grade": 3,
        "expected_concepts": (
            "inject",
            "sanitiz",
            "isolat",
            "bound",
            "empirical",
            "payload splitting",
            "long-context",
        ),
    },
    "2503.00061": {
        "relevance_grade": 2,
        "expected_concepts": (
            "autonomous",
            "inject",
            "defense",
            "policy",
            "empirical",
            "evasion",
            "access control",
        ),
    },
    "2501.18492": {
        "relevance_grade": 1,
        "expected_concepts": (
            "jailbreak",
            "guardrail",
            "empirical",
            "evasion",
            "safeguard",
            "rationale",
        ),
    },
    "2610.09167": {
        "relevance_grade": 0,
        "expected_concepts": (
            "conformal",
            "jailbreak",
        ),
    },
}


def _check_finite_range(name: str, val: Any, lo: float, hi: float) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise ValueError(f"Strategy field '{name}' must be a numeric value, got {type(val).__name__}")
    fval = float(val)
    if not math.isfinite(fval):
        raise ValueError(f"Strategy field '{name}' must be finite, got {val!r}")
    if fval < lo or fval > hi:
        raise ValueError(f"Strategy field '{name}'={fval} out of valid bounds [{lo}, {hi}]")
    return fval


def _check_int_range(name: str, val: Any, lo: int, hi: int) -> int:
    if isinstance(val, bool) or not isinstance(val, int):
        raise ValueError(f"Strategy field '{name}' must be an integer, got {type(val).__name__}")
    if val < lo or val > hi:
        raise ValueError(f"Strategy field '{name}'={val} out of valid bounds [{lo}, {hi}]")
    return val


@dataclass
class RankingWeights:
    density_per_vector: float = 9.0
    density_cap: float = 35.0
    severity_cap: float = 30.0
    rigor_per_keyword: float = 4.5
    rigor_cap: float = 20.0
    recency_2026: float = 15.0
    code_repo_bonus: float = 20.0
    min_specific_vectors_for_novelty: int = 1

    def validate(self) -> None:
        _check_finite_range("ranking_weights.density_per_vector", self.density_per_vector, 3.0, 18.0)
        _check_finite_range("ranking_weights.density_cap", self.density_cap, 20.0, 45.0)
        _check_finite_range("ranking_weights.severity_cap", self.severity_cap, 15.0, 40.0)
        _check_finite_range("ranking_weights.rigor_per_keyword", self.rigor_per_keyword, 1.5, 10.0)
        _check_finite_range("ranking_weights.rigor_cap", self.rigor_cap, 10.0, 30.0)
        _check_finite_range("ranking_weights.recency_2026", self.recency_2026, 5.0, 20.0)
        _check_finite_range("ranking_weights.code_repo_bonus", self.code_repo_bonus, 5.0, 30.0)
        _check_int_range(
            "ranking_weights.min_specific_vectors_for_novelty",
            self.min_specific_vectors_for_novelty,
            1,
            3,
        )


@dataclass
class GroundingPatternRule:
    pattern: str
    extraction_class: str
    boundary: str
    severity_weight: float = 22.0
    severity_label: str = "HIGH"
    target_crate_enhancement: str = "agent_containment"
    indicator_tokens: List[str] = field(default_factory=list)

    def validate(self) -> None:
        if not isinstance(self.pattern, str):
            raise ValueError("grounding_pattern.pattern must be a string")
        pat = self.pattern.strip()
        if len(pat) < 4:
            raise ValueError(f"Grounding pattern {pat!r} rejected: length {len(pat)} < 4")
        if len(pat) > 80:
            raise ValueError(f"Grounding pattern {pat!r} rejected: length {len(pat)} > 80")

        pat_low = pat.lower()
        if pat_low in FORBIDDEN_SINGLE_TOKEN_MOCKS:
            raise ValueError(f"Grounding pattern {pat!r} rejected: matches FORBIDDEN_SINGLE_TOKEN_MOCKS")
        pat_parts = [p for p in re.split(r"[\s_/\\-]+", pat_low) if p]
        if len(pat_parts) == 1 and pat_parts[0] in FORBIDDEN_SINGLE_TOKEN_MOCKS:
            raise ValueError(f"Grounding pattern {pat!r} rejected: forbidden single-token mock")

        for redos_re in _REDOS_NESTED_QUANTIFIER_PATTERNS:
            if redos_re.search(pat):
                raise ValueError(f"Grounding pattern {pat!r} rejected: nested ReDoS quantifier detected")
        if _has_alternation_redos(pat):
            raise ValueError(f"Grounding pattern {pat!r} rejected: quantified alternation ReDoS hazard detected")

        if any(ch in pat for ch in ("(", ")", "[", "]", "{", "}", "*", "+")):
            try:
                re.compile(pat)
            except re.error as exc:
                raise ValueError(f"Grounding pattern {pat!r} rejected: invalid regex syntax ({exc})") from exc

        if self.extraction_class not in ALLOWED_EXTRACTION_CLASSES:
            raise ValueError(
                f"Invalid extraction_class {self.extraction_class!r}; expected one of {sorted(ALLOWED_EXTRACTION_CLASSES)}"
            )
        if not isinstance(self.boundary, str) or not self.boundary.strip():
            raise ValueError("grounding_pattern.boundary must be a non-empty string")
        _check_finite_range("grounding_pattern.severity_weight", self.severity_weight, 5.0, 35.0)
        if self.severity_label not in ALLOWED_SEVERITY_LABELS:
            raise ValueError(
                f"Invalid severity_label {self.severity_label!r}; expected one of {sorted(ALLOWED_SEVERITY_LABELS)}"
            )
        if not isinstance(self.indicator_tokens, list):
            raise ValueError("grounding_pattern.indicator_tokens must be a list of strings")
        for tok in self.indicator_tokens:
            if not isinstance(tok, str):
                raise ValueError("indicator_tokens entries must be strings")
            clean_tok = tok.strip()
            if len(clean_tok) < 4:
                raise ValueError(f"Indicator token {clean_tok!r} rejected: length < 4")
            if clean_tok.lower() in FORBIDDEN_SINGLE_TOKEN_MOCKS:
                raise ValueError(f"Indicator token {clean_tok!r} rejected: matches FORBIDDEN_SINGLE_TOKEN_MOCKS")


@dataclass
class SynthesisPriors:
    default_alpha: float = 0.01
    default_threshold_tau: float = 0.30
    indicator_max_tokens: int = 8

    def validate(self) -> None:
        _check_finite_range("synthesis_priors.default_alpha", self.default_alpha, 0.001, 0.05)
        _check_finite_range("synthesis_priors.default_threshold_tau", self.default_threshold_tau, 0.10, 0.60)
        _check_int_range("synthesis_priors.indicator_max_tokens", self.indicator_max_tokens, 3, 12)


@dataclass
class PaperPipelineStrategy:
    schema_version: int = 1
    ranking_weights: RankingWeights = field(default_factory=RankingWeights)
    grounding_patterns: List[GroundingPatternRule] = field(default_factory=list)
    synthesis_priors: SynthesisPriors = field(default_factory=SynthesisPriors)

    def validate(self) -> None:
        _check_int_range("schema_version", self.schema_version, 1, 100)
        if not isinstance(self.ranking_weights, RankingWeights):
            raise ValueError("ranking_weights must be RankingWeights")
        self.ranking_weights.validate()

        if not isinstance(self.grounding_patterns, list):
            raise ValueError("grounding_patterns must be a list")
        if len(self.grounding_patterns) > 24:
            raise ValueError(f"Too many grounding_patterns ({len(self.grounding_patterns)} > 24)")

        seen_pairs: set[Tuple[str, str]] = set()
        for rule in self.grounding_patterns:
            if not isinstance(rule, GroundingPatternRule):
                raise ValueError("grounding_patterns items must be GroundingPatternRule")
            rule.validate()
            key = (rule.pattern.strip().lower(), rule.extraction_class)
            if key in seen_pairs:
                raise ValueError(f"Duplicate grounding pattern rule: {key}")
            seen_pairs.add(key)

        if not isinstance(self.synthesis_priors, SynthesisPriors):
            raise ValueError("synthesis_priors must be SynthesisPriors")
        self.synthesis_priors.validate()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "ranking_weights": asdict(self.ranking_weights),
            "grounding_patterns": [asdict(r) for r in self.grounding_patterns],
            "synthesis_priors": asdict(self.synthesis_priors),
        }

    def to_json(self, indent: Optional[int] = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent)

    def strategy_hash(self) -> str:
        canonical = json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:12]

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "PaperPipelineStrategy":
        if not isinstance(data, dict):
            raise ValueError("Strategy payload must be a JSON object")
        if "ranking_weights" in data:
            rw_raw = data["ranking_weights"]
            if not isinstance(rw_raw, dict):
                raise ValueError("ranking_weights must be a JSON object")
        else:
            rw_raw = {}
        rw = RankingWeights(
            density_per_vector=rw_raw.get("density_per_vector", 9.0),
            density_cap=rw_raw.get("density_cap", 35.0),
            severity_cap=rw_raw.get("severity_cap", 30.0),
            rigor_per_keyword=rw_raw.get("rigor_per_keyword", 4.5),
            rigor_cap=rw_raw.get("rigor_cap", 20.0),
            recency_2026=rw_raw.get("recency_2026", 15.0),
            code_repo_bonus=rw_raw.get("code_repo_bonus", 20.0),
            min_specific_vectors_for_novelty=rw_raw.get("min_specific_vectors_for_novelty", 1),
        )

        if "grounding_patterns" in data:
            gp_raw = data["grounding_patterns"]
            if not isinstance(gp_raw, list):
                raise ValueError("grounding_patterns must be a JSON list")
        else:
            gp_raw = []
        gp_rules: List[GroundingPatternRule] = []
        for item in gp_raw:
            if not isinstance(item, dict):
                raise ValueError("Each grounding_patterns entry must be a JSON object")
            if "indicator_tokens" in item:
                toks_raw = item["indicator_tokens"]
                if not isinstance(toks_raw, list):
                    raise ValueError("grounding_pattern.indicator_tokens must be a JSON list")
            else:
                toks_raw = []
            gp_rules.append(
                GroundingPatternRule(
                    pattern=item.get("pattern", ""),
                    extraction_class=item.get("extraction_class", "breakout_vector"),
                    boundary=item.get("boundary", "Autoresearch Grounded Boundary"),
                    severity_weight=item.get("severity_weight", 22.0),
                    severity_label=item.get("severity_label", "HIGH"),
                    target_crate_enhancement=item.get("target_crate_enhancement", "agent_containment"),
                    indicator_tokens=list(toks_raw),
                )
            )

        if "synthesis_priors" in data:
            sp_raw = data["synthesis_priors"]
            if not isinstance(sp_raw, dict):
                raise ValueError("synthesis_priors must be a JSON object")
        else:
            sp_raw = {}
        sp = SynthesisPriors(
            default_alpha=sp_raw.get("default_alpha", 0.01),
            default_threshold_tau=sp_raw.get("default_threshold_tau", 0.30),
            indicator_max_tokens=sp_raw.get("indicator_max_tokens", 8),
        )

        strat = cls(
            schema_version=data["schema_version"] if "schema_version" in data else 1,
            ranking_weights=rw,
            grounding_patterns=gp_rules,
            synthesis_priors=sp,
        )
        strat.validate()
        return strat

    @classmethod
    def from_json_file(cls, path: Path) -> "PaperPipelineStrategy":
        raw = json.loads(
            Path(path).read_text(encoding="utf-8"),
            parse_constant=_reject_non_finite_json_constant,
        )
        return cls.from_dict(raw)

    @classmethod
    def load_default(cls) -> "PaperPipelineStrategy":
        if DEFAULT_STRATEGY_PATH.is_file():
            return cls.from_json_file(DEFAULT_STRATEGY_PATH)
        strat = cls()
        strat.validate()
        return strat


# Curated pool of valid, non-mock domain grounding pattern candidates
_CURATED_PATTERN_POOL: Tuple[Dict[str, Any], ...] = (
    {
        "pattern": "lateral movement",
        "extraction_class": "breakout_vector",
        "boundary": "Multi-Agent Mesh & Host Boundary",
        "severity_weight": 28.0,
        "severity_label": "CRITICAL",
        "target_crate_enhancement": "agent_containment & crates/osoosi-agent-anomaly",
        "indicator_tokens": ["cross_tenant_lateral_movement", "unmonitored_subprocess_pivot"],
    },
    {
        "pattern": "tool hijack",
        "extraction_class": "breakout_vector",
        "boundary": "Tool Dispatch Integrity Gate",
        "severity_weight": 27.0,
        "severity_label": "CRITICAL",
        "target_crate_enhancement": "tool_dispatch_guard & crates/osoosi-core",
        "indicator_tokens": ["orchestrator_tool_hijacking", "unauthorized_tool_binding"],
    },
    {
        "pattern": "credential",
        "extraction_class": "breakout_vector",
        "boundary": "Secret & Credential Vault Boundary",
        "severity_weight": 27.0,
        "severity_label": "CRITICAL",
        "target_crate_enhancement": "dlp_taint_tracker & crates/osoosi-dlp",
        "indicator_tokens": ["credential_harvesting_access", "secret_vault_exfil_probe"],
    },
    {
        "pattern": "lyapunov",
        "extraction_class": "mathematical_formulation",
        "boundary": "Runtime Lyapunov Stability Envelope",
        "severity_weight": 25.0,
        "severity_label": "CRITICAL",
        "target_crate_enhancement": "formal_monitor & crates/osoosi-agent-anomaly",
        "indicator_tokens": ["lyapunov_stability_violation", "energy_envelope_breach"],
    },
    {
        "pattern": "attestation",
        "extraction_class": "defense_countermeasure",
        "boundary": "Cryptographic Workload Attestation",
        "severity_weight": 26.0,
        "severity_label": "HIGH",
        "target_crate_enhancement": "crypto_attestation & crates/osoosi-core",
        "indicator_tokens": ["attestation_quote_mismatch", "unverified_workload_identity"],
    },
    {
        "pattern": "safeguard",
        "extraction_class": "defense_countermeasure",
        "boundary": "Reasoning-Based Safety Guardrail",
        "severity_weight": 23.0,
        "severity_label": "HIGH",
        "target_crate_enhancement": "conformal_guardrail & crates/osoosi-behavioral",
        "indicator_tokens": ["reasoning_safeguard_bypass", "step_rationale_mismatch"],
    },
    {
        "pattern": "rationale",
        "extraction_class": "mathematical_formulation",
        "boundary": "Verifiable Reasoning Trace Check",
        "severity_weight": 21.0,
        "severity_label": "HIGH",
        "target_crate_enhancement": "conformal_guardrail & crates/osoosi-behavioral",
        "indicator_tokens": ["unverified_step_rationale", "reasoning_chain_drift"],
    },
    {
        "pattern": "access control",
        "extraction_class": "defense_countermeasure",
        "boundary": "Mandatory Access Control Policy",
        "severity_weight": 26.0,
        "severity_label": "HIGH",
        "target_crate_enhancement": "policy_authorizer & crates/osoosi-policy",
        "indicator_tokens": ["mandatory_access_bypass", "mac_policy_override"],
    },
    {
        "pattern": "payload splitting",
        "extraction_class": "breakout_vector",
        "boundary": "Long-Context Prompt Payload Boundary",
        "severity_weight": 24.0,
        "severity_label": "HIGH",
        "target_crate_enhancement": "prompt_sanitizer & crates/osoosi-behavioral",
        "indicator_tokens": ["split_payload_injection", "fragmented_prompt_reassembly"],
    },
    {
        "pattern": "long-context",
        "extraction_class": "breakout_vector",
        "boundary": "Extended Context Window Boundary",
        "severity_weight": 22.0,
        "severity_label": "HIGH",
        "target_crate_enhancement": "prompt_sanitizer & crates/osoosi-behavioral",
        "indicator_tokens": ["long_context_instruction_hide", "context_overflow_override"],
    },
    {
        "pattern": "authorization",
        "extraction_class": "defense_countermeasure",
        "boundary": "Intersectional Authorization Gate",
        "severity_weight": 26.0,
        "severity_label": "HIGH",
        "target_crate_enhancement": "bounded_agents_apc & crates/osoosi-policy",
        "indicator_tokens": ["intersectional_auth_bypass", "delegated_scope_violation"],
    },
    {
        "pattern": "session history",
        "extraction_class": "mathematical_formulation",
        "boundary": "Stateful Session Composition Lattice",
        "severity_weight": 24.0,
        "severity_label": "HIGH",
        "target_crate_enhancement": "bounded_agents_apc & crates/osoosi-agent-anomaly",
        "indicator_tokens": ["cross_session_composition_chain", "history_taint_escalation"],
    },
    {
        "pattern": "conjunctive",
        "extraction_class": "mathematical_formulation",
        "boundary": "Six-Gate Conjunctive Admissibility",
        "severity_weight": 25.0,
        "severity_label": "CRITICAL",
        "target_crate_enhancement": "bounded_agents_apc & crates/osoosi-agent-anomaly",
        "indicator_tokens": ["conjunctive_gate_bypass", "admissibility_check_skip"],
    },
    {
        "pattern": "watchdog",
        "extraction_class": "defense_countermeasure",
        "boundary": "Out-of-Band Prompt Integrity Monitor",
        "severity_weight": 26.0,
        "severity_label": "HIGH",
        "target_crate_enhancement": "system_watchdog & crates/osoosi-agent-anomaly",
        "indicator_tokens": ["out_of_band_watchdog_tamper", "prompt_integrity_drift"],
    },
    {
        "pattern": "intersectional",
        "extraction_class": "mathematical_formulation",
        "boundary": "Intersectional User-Agent Principal Scope",
        "severity_weight": 25.0,
        "severity_label": "CRITICAL",
        "target_crate_enhancement": "bounded_agents_apc & crates/osoosi-policy",
        "indicator_tokens": ["principal_scope_intersection_bypass", "delegated_role_escalation"],
    },
    {
        "pattern": "evasion",
        "extraction_class": "breakout_vector",
        "boundary": "Guardrail & Detection Evasion",
        "severity_weight": 24.0,
        "severity_label": "HIGH",
        "target_crate_enhancement": "conformal_guardrail & crates/osoosi-behavioral",
        "indicator_tokens": ["guardrail_evasion_probe", "adaptive_evasion_sequence"],
    },
)


def build_immutable_benchmark_corpus() -> List[Dict[str, Any]]:
    """
    Returns fresh copies of the immutable 8-paper local evaluation corpus:
    all 7 `BENCHMARK_FALLBACK_PAPERS` + curated edge-case paper `2611.00404`.
    """
    corpus: List[Dict[str, Any]] = []
    for p in BENCHMARK_FALLBACK_PAPERS.values():
        corpus.append(copy.deepcopy(p))
    corpus.append(copy.deepcopy(CURATED_EDGE_CASE_PAPER))
    return corpus


def _compute_ndcg_at_k(ordered_grades: List[int], k: int) -> float:
    top_k = ordered_grades[:k]
    dcg = sum(((2 ** g) - 1.0) / math.log2(idx + 2) for idx, g in enumerate(top_k))
    ideal = sorted(ordered_grades, reverse=True)[:k]
    idcg = sum(((2 ** g) - 1.0) / math.log2(idx + 2) for idx, g in enumerate(ideal))
    if idcg <= 0.0:
        return 1.0
    return max(0.0, min(1.0, dcg / idcg))


_DET_VERIFY_CACHE_MAX = 256


def _cached_deterministic_verification(
    source_code: str,
    clean_id: str,
    benchmark_iterations: int,
    verify_cache: Optional[Dict[Tuple[str, str, int], Dict[str, Any]]] = None,
    cache_lock: Optional[threading.Lock] = None,
) -> Dict[str, Any]:
    """
    Run-scoped content-addressed Layer-1 deterministic verification cache keyed by
    `(sha256(source_code), clean_id, benchmark_iterations)`.
    Every unique generated Python module runs full real AST, Ruff, benchmark,
    and property-based fuzzing verification; identical code across ranking-only
    strategy mutations within a single autoresearch run reuses its deterministic proof.
    """
    code_hash = hashlib.sha256(source_code.encode("utf-8")).hexdigest()
    key = (code_hash, clean_id, int(benchmark_iterations))
    if verify_cache is not None:
        if cache_lock is not None:
            with cache_lock:
                cached = verify_cache.get(key)
        else:
            cached = verify_cache.get(key)
        if cached is not None:
            return dict(cached)

    det = run_deterministic_code_verification(
        source_code=source_code,
        arxiv_id=clean_id,
        benchmark_iterations=benchmark_iterations,
        run_pytest_subprocess=False,
        run_mypy_subprocess=False,
        run_fuzzing=True,
    )
    if verify_cache is not None:
        if cache_lock is not None:
            with cache_lock:
                if len(verify_cache) >= _DET_VERIFY_CACHE_MAX:
                    verify_cache.clear()
                verify_cache[key] = dict(det)
        else:
            if len(verify_cache) >= _DET_VERIFY_CACHE_MAX:
                verify_cache.clear()
            verify_cache[key] = dict(det)
    return det


def evaluate_paper_pipeline_strategy(
    strategy: PaperPipelineStrategy,
    benchmark_iterations: int = 10,
    verify_cache: Optional[Dict[Tuple[str, str, int], Dict[str, Any]]] = None,
    cache_lock: Optional[threading.Lock] = None,
) -> Dict[str, Any]:
    """
    Evaluates a validated `PaperPipelineStrategy` over the immutable 8-paper local corpus
    with `ARXIV_TO_CODE_OFFLINE=1` enforced.
    Computes `grounding_recall_f1`, `ranking_ndcg`, `synthesis_layer1_score`, and
    composite `pipeline_score` (0..100), alongside strict invariant flags.
    """
    strategy.validate()
    corpus = build_immutable_benchmark_corpus()

    prev_offline = os.environ.get("ARXIV_TO_CODE_OFFLINE")
    os.environ["ARXIV_TO_CODE_OFFLINE"] = "1"
    try:
        char_interval_valid = True
        novelty_gate_intact = True
        layer1_all_clean = True

        paper_grounding_f1s: List[float] = []
        ranking_records: List[Tuple[float, int, str]] = []
        synthesis_scores: List[float] = []
        per_paper_breakdown: List[Dict[str, Any]] = []

        def _eval_single_paper(
            paper: Dict[str, Any],
        ) -> Tuple[bool, bool, bool, float, Tuple[float, int, str], Optional[float], Dict[str, Any]]:
            clean_id = normalize_arxiv_id(paper.get("arxiv_id", ""))
            truth = _CORPUS_GROUND_TRUTH[clean_id]
            summary = paper.get("summary", "") or ""

            extractions, _ = extract_grounded_breakouts(
                paper,
                use_llm_extract=False,
                strategy=strategy,
            )

            # Invariant 1: Exact CharInterval grounding check
            paper_ci_ok = True
            for ext in extractions:
                s_pos = ext.get("source_char_start", -1)
                e_pos = ext.get("source_char_end", -1)
                quote = ext.get("source_quote", "")
                if (
                    not isinstance(s_pos, int)
                    or not isinstance(e_pos, int)
                    or s_pos < 0
                    or e_pos > len(summary)
                    or s_pos > e_pos
                    or summary[s_pos:e_pos] != quote
                    or not quote
                ):
                    paper_ci_ok = False

            # Concept recall + 3-class balance + concise precision
            expected_concepts = truth["expected_concepts"]
            ext_text_blob = " ".join(
                f"{e.get('source_quote', '')} {e.get('attack_vector', '')} "
                f"{e.get('mathematical_formulation', '')} {e.get('defense_countermeasure', '')}"
                for e in extractions
            ).lower()
            matched_concepts = sum(1 for c in expected_concepts if c.lower() in ext_text_blob)
            concept_recall = matched_concepts / max(1, len(expected_concepts))
            # Precision rewards specific non-LOW extractions and penalizes bloat (>14 spans)
            specific_count = sum(1 for e in extractions if e.get("severity_label") != "LOW")
            if len(extractions) == 0:
                span_precision = 0.0
            else:
                useful_ratio = min(1.0, specific_count / max(1, len(extractions)))
                bloat_penalty = 1.0 if len(extractions) <= 14 else max(0.4, 14.0 / len(extractions))
                span_precision = useful_ratio * bloat_penalty

            if (concept_recall + span_precision) > 0.0:
                paper_f1 = (2.0 * concept_recall * span_precision) / (concept_recall + span_precision)
            else:
                paper_f1 = 0.0
            classes_covered = len({e.get("extraction_class") for e in extractions})
            class_bonus = 0.10 * (classes_covered / 3.0)
            paper_grounding_score = min(1.0, 0.90 * paper_f1 + class_bonus)

            # Ranking + Invariant 2: Strict novelty gate on already-implemented papers
            rank_info = compute_article_rank(paper, extractions, strategy=strategy)
            is_impl = clean_id in CODEBASE_IMPLEMENTED_PAPERS
            paper_novelty_ok = True
            if is_impl:
                if (
                    rank_info["is_novel_to_codebase"] is not False
                    or rank_info["enhances_codebase"] is not False
                    or rank_info["novelty_delta_score"] != 0.0
                ):
                    paper_novelty_ok = False

            effective_rank_score = (
                float(rank_info["total_score"])
                if (rank_info["is_novel_to_codebase"] and rank_info["enhances_codebase"])
                else (0.0 if is_impl else 1.0)
            )
            rank_record = (effective_rank_score, int(truth["relevance_grade"]), clean_id)

            # Synthesis + Layer-1 deterministic verification on non-implemented papers
            paper_synth_score: Optional[float] = None
            paper_det_summary: Dict[str, Any] = {}
            paper_l1_clean = True
            if not is_impl:
                bundle = synthesize_production_python_code(
                    paper=paper,
                    extractions=extractions,
                    output_dir=None,
                    strategy=strategy,
                )
                det = _cached_deterministic_verification(
                    source_code=bundle["production_python_code"],
                    clean_id=clean_id,
                    benchmark_iterations=benchmark_iterations,
                    verify_cache=verify_cache,
                    cache_lock=cache_lock,
                )
                paper_l1_clean = (
                    bool(det["ast_syntax_valid"])
                    and det["runtime_tests_passed"] == det["runtime_tests_total"] == 7
                    and bool(det["zero_dangerous_calls"])
                    and bool(det["zero_mock_single_token_indicators"])
                    and bool(det["linter_passed"])
                    and bool(det["fuzz_passed"])
                )

                det_norm = float(det["deterministic_score"]) / 100.0
                indicators_raw = [
                    tok.strip().lower()
                    for tok in str(bundle.get("multi_token_technical_indicators", "")).split("|")
                    if tok.strip()
                ]
                non_generic_inds = [
                    tok
                    for tok in indicators_raw
                    if not tok.startswith(f"arxiv_{clean_id.replace('.', '_')}")
                ]
                domain_specificity = min(1.0, len(non_generic_inds) / 4.0)
                paper_synth_score = min(1.0, 0.70 * det_norm + 0.30 * domain_specificity)
                paper_det_summary = {
                    "deterministic_score": det["deterministic_score"],
                    "tests_passed": f"{det['runtime_tests_passed']}/{det['runtime_tests_total']}",
                    "linter_passed": det["linter_passed"],
                    "fuzz_passed": det["fuzz_passed"],
                    "indicator_count": len(indicators_raw),
                    "non_generic_indicator_count": len(non_generic_inds),
                }

            breakdown = {
                "arxiv_id": clean_id,
                "extractions_count": len(extractions),
                "char_interval_ok": paper_ci_ok,
                "concept_recall": round(concept_recall, 4),
                "grounding_score": round(paper_grounding_score, 4),
                "rank_score": rank_info["total_score"],
                "effective_rank_score": effective_rank_score,
                "is_novel_to_codebase": rank_info["is_novel_to_codebase"],
                "novelty_delta_score": rank_info["novelty_delta_score"],
                "synthesis_score": round(paper_synth_score, 4) if paper_synth_score is not None else None,
                "layer1": paper_det_summary,
            }
            return (
                paper_ci_ok,
                paper_novelty_ok,
                paper_l1_clean,
                paper_grounding_score,
                rank_record,
                paper_synth_score,
                breakdown,
            )

        # Bound outer paper parallelism so nested lint+fuzz subprocess pools do not oversubscribe Windows/CI cores
        max_workers = 2 if os.name == "nt" else max(2, min(4, len(corpus), (os.cpu_count() or 4) // 2))
        with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
            paper_results = list(pool.map(_eval_single_paper, corpus))

        for (
            paper_ci_ok,
            paper_novelty_ok,
            paper_l1_clean,
            paper_grounding_score,
            rank_record,
            paper_synth_score,
            breakdown,
        ) in paper_results:
            if not paper_ci_ok:
                char_interval_valid = False
            if not paper_novelty_ok:
                novelty_gate_intact = False
            if not paper_l1_clean:
                layer1_all_clean = False
            paper_grounding_f1s.append(paper_grounding_score)
            ranking_records.append(rank_record)
            if paper_synth_score is not None:
                synthesis_scores.append(paper_synth_score)
            per_paper_breakdown.append(breakdown)

        grounding_recall_f1 = round(sum(paper_grounding_f1s) / max(1, len(paper_grounding_f1s)), 6)

        ranking_records.sort(key=lambda item: (item[0], -item[1]), reverse=True)
        ordered_grades = [rec[1] for rec in ranking_records]
        # Verify 2610.09167 is strictly ranked last
        if ranking_records[-1][2] != "2610.09167":
            novelty_gate_intact = False
        ranking_ndcg = round(_compute_ndcg_at_k(ordered_grades, len(ordered_grades)), 6)

        synthesis_layer1_score = round(sum(synthesis_scores) / max(1, len(synthesis_scores)), 6)

        pipeline_score = round(
            100.0 * (0.35 * grounding_recall_f1 + 0.30 * ranking_ndcg + 0.35 * synthesis_layer1_score),
            4,
        )
        gate_passed = bool(char_interval_valid and novelty_gate_intact and layer1_all_clean)

        return {
            "pipeline_score": pipeline_score,
            "grounding_recall_f1": grounding_recall_f1,
            "ranking_ndcg": ranking_ndcg,
            "synthesis_layer1_score": synthesis_layer1_score,
            "char_interval_valid": char_interval_valid,
            "novelty_gate_intact": novelty_gate_intact,
            "layer1_all_clean": layer1_all_clean,
            "gate_passed": gate_passed,
            "ranking_order": [rec[2] for rec in ranking_records],
            "per_paper_breakdown": per_paper_breakdown,
        }
    finally:
        if prev_offline is None:
            os.environ.pop("ARXIV_TO_CODE_OFFLINE", None)
        else:
            os.environ["ARXIV_TO_CODE_OFFLINE"] = prev_offline


def _mutate_strategy_deterministic(
    best_strategy: PaperPipelineStrategy,
    iteration: int,
    seed: int,
) -> Tuple[PaperPipelineStrategy, str, str]:
    """
    Deterministic seeded multi-armed strategy mutator exploring grounding pattern
    additions/replacements, ranking weight calibration, and synthesis priors.
    """
    rng = random.Random(seed + iteration * 9973)
    cand = copy.deepcopy(best_strategy)
    existing_keys = {(r.pattern.strip().lower(), r.extraction_class) for r in cand.grounding_patterns}
    available_pool = [
        p
        for p in _CURATED_PATTERN_POOL
        if (p["pattern"].strip().lower(), p["extraction_class"]) not in existing_keys
    ]

    arm = (iteration - 1) % 4
    hypotheses: List[str] = []

    if arm in (0, 2) and available_pool and len(cand.grounding_patterns) < 20:
        add_count = min(len(available_pool), 2 if arm == 0 else 1)
        chosen = rng.sample(available_pool, add_count)
        for item in chosen:
            cand.grounding_patterns.append(
                GroundingPatternRule(
                    pattern=item["pattern"],
                    extraction_class=item["extraction_class"],
                    boundary=item["boundary"],
                    severity_weight=float(item["severity_weight"]),
                    severity_label=item["severity_label"],
                    target_crate_enhancement=item["target_crate_enhancement"],
                    indicator_tokens=list(item["indicator_tokens"]),
                )
            )
        added_names = ", ".join(c["pattern"] for c in chosen)
        hypotheses.append(f"Add grounded domain patterns ({added_names})")

    if arm in (1, 2):
        rw = cand.ranking_weights
        delta_rigor = rng.choice([-1.5, 0.75, 1.5, 2.25])
        delta_density = rng.choice([-2.5, -1.0, 1.0, 2.0])
        rw.rigor_per_keyword = round(max(1.5, min(10.0, rw.rigor_per_keyword + delta_rigor)), 3)
        rw.rigor_cap = round(max(10.0, min(30.0, rw.rigor_cap + rng.choice([-3.0, 0.0, 3.0, 5.0]))), 3)
        rw.density_per_vector = round(max(3.0, min(18.0, rw.density_per_vector + delta_density)), 3)
        rw.code_repo_bonus = round(max(5.0, min(30.0, rw.code_repo_bonus + rng.choice([-4.0, 0.0, 2.5]))), 3)
        hypotheses.append(
            f"Tune ranking_weights (rigor_kw={rw.rigor_per_keyword}, density_vec={rw.density_per_vector})"
        )

    if arm in (1, 3):
        sp = cand.synthesis_priors
        sp.default_alpha = round(max(0.001, min(0.05, sp.default_alpha + rng.choice([-0.004, 0.0, 0.005]))), 5)
        sp.default_threshold_tau = round(
            max(0.10, min(0.60, sp.default_threshold_tau + rng.choice([-0.05, 0.0, 0.05]))), 4
        )
        sp.indicator_max_tokens = max(3, min(12, sp.indicator_max_tokens + rng.choice([-1, 0, 1, 2])))
        hypotheses.append(
            f"Tune synthesis_priors (alpha={sp.default_alpha}, tau={sp.default_threshold_tau}, max_tok={sp.indicator_max_tokens})"
        )

    if arm == 3 and len(cand.grounding_patterns) > 2 and rng.random() < 0.5:
        dropped = cand.grounding_patterns.pop(rng.randrange(len(cand.grounding_patterns)))
        hypotheses.append(f"Ablate grounding pattern '{dropped.pattern}' to test parsimony")

    if not hypotheses:
        hypotheses.append("Fine-tune ranking and synthesis priors")

    return cand, "deterministic_seeded_mutator", "; ".join(hypotheses)


def _propose_strategy_with_local_ollama(
    best_strategy: PaperPipelineStrategy,
    last_eval: Dict[str, Any],
    iteration: int,
    model_id: Optional[str] = None,
    ollama_endpoint: str = "http://127.0.0.1:11434",
    request_timeout_sec: float = 8.0,
) -> Optional[Tuple[PaperPipelineStrategy, str, str]]:
    """
    Optional local loopback Ollama proposal driver (`--autoresearch-llm`).
    Uses strict 400ms `probe_ollama_models` timeout via `DynaRotModelRouter`.
    Returns `(candidate_strategy, driver_label, hypothesis)` or `None` if offline/unavailable.
    """
    online, installed = probe_ollama_models(endpoint=ollama_endpoint, timeout_sec=0.4)
    if not online or not installed:
        return None

    hw = detect_live_hardware()
    preferred = model_id or size_glm_by_hardware(hw.free_ram_gb, hw.free_vram_mb)
    chosen = find_best_installed_chat_model(preferred, hw, installed)
    if chosen is None:
        return None

    low_papers = sorted(
        last_eval.get("per_paper_breakdown", []),
        key=lambda p: (p.get("grounding_score", 1.0), p.get("synthesis_score") or 1.0),
    )[:3]

    prompt = (
        "You are optimizing a JSON strategy for arxiv-to-code.\n"
        "Return ONLY valid JSON with keys: 'hypothesis' (string) and 'strategy' (object matching schema).\n"
        "Constraints:\n"
        "- ranking_weights: density_per_vector[3..18], density_cap[20..45], severity_cap[15..40], "
        "rigor_per_keyword[1.5..10], rigor_cap[10..30], recency_2026[5..20], code_repo_bonus[5..30], "
        "min_specific_vectors_for_novelty[1..3].\n"
        "- grounding_patterns: <=24 entries, each pattern>=4 chars, NEVER single-token mocks "
        "(powershell, cmd, python, bash, sh, curl, wget, nc), no ReDoS nested quantifiers, "
        "extraction_class in ['breakout_vector','mathematical_formulation','defense_countermeasure'].\n"
        "- synthesis_priors: default_alpha[0.001..0.05], default_threshold_tau[0.10..0.60], indicator_max_tokens[3..12].\n"
        f"Iteration: {iteration}\n"
        f"Current best strategy:\n{best_strategy.to_json(indent=None)}\n"
        f"Lowest-scoring paper diagnostics:\n{json.dumps(low_papers)}\n"
    )
    body = json.dumps(
        {
            "model": chosen,
            "prompt": prompt,
            "format": "json",
            "stream": False,
            "options": {"temperature": 0.35, "num_predict": 700},
        }
    ).encode("utf-8")

    req = urllib.request.Request(
        f"{ollama_endpoint.rstrip('/')}/api/generate",
        data=body,
        headers={"Content-Type": "application/json", "User-Agent": "ArxivToCode-Autoresearch/1.0"},
        method="POST",
    )
    opener = build_no_proxy_opener()
    eff_timeout = max(0.5, min(8.0, float(request_timeout_sec)))
    try:
        with opener.open(req, timeout=eff_timeout) as resp:
            payload = json.loads(resp.read().decode("utf-8", errors="replace"))
        raw_text = str(payload.get("response", "")).strip()
        parsed = json.loads(raw_text)
        strat_dict = parsed.get("strategy", parsed)
        hypothesis = str(parsed.get("hypothesis", f"Ollama {chosen} strategy proposal"))[:180]
        cand = PaperPipelineStrategy.from_dict(strat_dict)
        return cand, f"ollama:{chosen}", hypothesis
    except Exception:
        return None


def propose_candidate_strategy(
    best_strategy: PaperPipelineStrategy,
    last_eval: Dict[str, Any],
    iteration: int,
    seed: int = 42,
    use_llm: bool = False,
    model_id: Optional[str] = None,
    ollama_endpoint: str = "http://127.0.0.1:11434",
    request_timeout_sec: float = 8.0,
) -> Tuple[PaperPipelineStrategy, str, str]:
    """
    Proposes a candidate `PaperPipelineStrategy` using optional local Ollama (`use_llm=True`)
    with automatic deterministic seeded fallback.
    """
    if use_llm:
        llm_prop = _propose_strategy_with_local_ollama(
            best_strategy=best_strategy,
            last_eval=last_eval,
            iteration=iteration,
            model_id=model_id,
            ollama_endpoint=ollama_endpoint,
            request_timeout_sec=request_timeout_sec,
        )
        if llm_prop is not None:
            return llm_prop

    return _mutate_strategy_deterministic(
        best_strategy=best_strategy,
        iteration=iteration,
        seed=seed,
    )


def run_autoresearch_paper_pipeline(
    max_iterations: int = 6,
    budget_seconds: float = 60.0,
    use_llm: bool = False,
    out_dir: Optional[str | Path] = None,
    seed: int = 42,
    strategy_path: Optional[str | Path] = None,
    model_id: Optional[str] = None,
    benchmark_iterations: int = 10,
    update_baseline_file: bool = False,
) -> Dict[str, Any]:
    """
    Executes the fixed-budget local autonomous research ratchet for the upstream
    Paper Grounding, Multi-Factor Ranking & Synthesis Policy.

    Emits:
      - `<out_dir>/autoresearch_results.tsv`
      - `<out_dir>/autoresearch_history.jsonl`
      - `<out_dir>/best_autoresearch_strategy.json`
    """
    t_start = time.monotonic()
    max_iters = _check_int_range("max_iterations", max_iterations, 0, 10000)
    if isinstance(budget_seconds, bool) or not isinstance(budget_seconds, (int, float)):
        raise ValueError(f"budget_seconds must be numeric, got {type(budget_seconds).__name__}")
    budget_secs = float(budget_seconds)
    if not math.isfinite(budget_secs) or budget_secs <= 0.0:
        raise ValueError(f"budget_seconds must be finite and > 0.0, got {budget_seconds!r}")

    if strategy_path is not None:
        src_strategy_path = Path(strategy_path).resolve()
        if not src_strategy_path.is_file():
            raise FileNotFoundError(f"Explicit strategy_path not found: {src_strategy_path}")
        best_strategy = PaperPipelineStrategy.from_json_file(src_strategy_path)
    else:
        src_strategy_path = DEFAULT_STRATEGY_PATH
        best_strategy = PaperPipelineStrategy.load_default()
    best_strategy.validate()

    out_root = Path(out_dir or "generated/autoresearch").resolve()
    out_root.mkdir(parents=True, exist_ok=True)
    tsv_path = out_root / "autoresearch_results.tsv"
    jsonl_path = out_root / "autoresearch_history.jsonl"
    best_json_path = out_root / "best_autoresearch_strategy.json"

    tsv_header = (
        "iter\ttimestamp_utc\tstrategy_hash\tstatus\tpipeline_score\tdelta\t"
        "grounding_f1\tranking_ndcg\tsynthesis_layer1\tdriver\thypothesis\n"
    )
    tsv_lines: List[str] = [tsv_header]
    history_records: List[Dict[str, Any]] = []

    def _record_iteration(
        iter_idx: int,
        strat: PaperPipelineStrategy,
        eval_res: Optional[Dict[str, Any]],
        status: str,
        delta: float,
        driver: str,
        hypothesis: str,
        duration_ms: float,
        error_msg: str = "",
    ) -> Dict[str, Any]:
        ts_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        s_hash = strat.strategy_hash()
        p_score = float(eval_res["pipeline_score"]) if eval_res else 0.0
        g_f1 = float(eval_res["grounding_recall_f1"]) if eval_res else 0.0
        r_ndcg = float(eval_res["ranking_ndcg"]) if eval_res else 0.0
        s_l1 = float(eval_res["synthesis_layer1_score"]) if eval_res else 0.0
        clean_hyp = hypothesis.replace("\t", " ").replace("\n", " ").strip()

        tsv_lines.append(
            f"{iter_idx}\t{ts_utc}\t{s_hash}\t{status}\t{p_score:.4f}\t{delta:+.4f}\t"
            f"{g_f1:.4f}\t{r_ndcg:.4f}\t{s_l1:.4f}\t{driver}\t{clean_hyp}\n"
        )
        rec = {
            "iter": iter_idx,
            "timestamp_utc": ts_utc,
            "strategy_hash": s_hash,
            "status": status,
            "pipeline_score": p_score,
            "delta": round(delta, 4),
            "grounding_recall_f1": g_f1,
            "ranking_ndcg": r_ndcg,
            "synthesis_layer1_score": s_l1,
            "char_interval_valid": bool(eval_res.get("char_interval_valid")) if eval_res else False,
            "novelty_gate_intact": bool(eval_res.get("novelty_gate_intact")) if eval_res else False,
            "layer1_all_clean": bool(eval_res.get("layer1_all_clean")) if eval_res else False,
            "gate_passed": bool(eval_res.get("gate_passed")) if eval_res else False,
            "driver": driver,
            "hypothesis": clean_hyp,
            "duration_ms": round(duration_ms, 2),
            "error": error_msg,
            "strategy": strat.to_dict(),
        }
        history_records.append(rec)
        return rec

    # Run-scoped deterministic verification cache (prevents cross-run cache leaks while avoiding redundant subprocesses)
    run_verify_cache: Dict[Tuple[str, str, int], Dict[str, Any]] = {}
    run_cache_lock = threading.Lock()

    # Iteration 0: Baseline evaluation
    t0 = time.perf_counter()
    baseline_eval = evaluate_paper_pipeline_strategy(
        best_strategy,
        benchmark_iterations=benchmark_iterations,
        verify_cache=run_verify_cache,
        cache_lock=run_cache_lock,
    )
    baseline_score = float(baseline_eval["pipeline_score"])
    best_score = baseline_score
    best_eval = baseline_eval
    _record_iteration(
        iter_idx=0,
        strat=best_strategy,
        eval_res=baseline_eval,
        status="baseline",
        delta=0.0,
        driver="baseline_config",
        hypothesis="Evaluate unmodified baseline autoresearch_strategy.json",
        duration_ms=(time.perf_counter() - t0) * 1000.0,
    )
    best_json_path.write_text(best_strategy.to_json() + "\n", encoding="utf-8")

    kept_count = 0
    discarded_count = 0
    crash_count = 0
    stopped_by_budget = False

    for iter_idx in range(1, max_iters + 1):
        elapsed = time.monotonic() - t_start
        if elapsed >= budget_secs:
            stopped_by_budget = True
            break

        iter_t0 = time.perf_counter()
        cand_strategy: Optional[PaperPipelineStrategy] = None
        driver = "deterministic_seeded_mutator"
        hypothesis = "Candidate mutation"
        try:
            rem_budget = max(0.5, budget_secs - elapsed)
            cand_strategy, driver, hypothesis = propose_candidate_strategy(
                best_strategy=best_strategy,
                last_eval=best_eval,
                iteration=iter_idx,
                seed=seed,
                use_llm=use_llm,
                model_id=model_id,
                request_timeout_sec=min(6.0, rem_budget * 0.4),
            )
            cand_strategy.validate()
            cand_eval = evaluate_paper_pipeline_strategy(
                cand_strategy,
                benchmark_iterations=benchmark_iterations,
                verify_cache=run_verify_cache,
                cache_lock=run_cache_lock,
            )
            delta = float(cand_eval["pipeline_score"]) - best_score
            if cand_eval["gate_passed"] and delta > 0.05:
                status = "keep"
                kept_count += 1
                best_strategy = cand_strategy
                best_score = float(cand_eval["pipeline_score"])
                best_eval = cand_eval
                best_json_path.write_text(best_strategy.to_json() + "\n", encoding="utf-8")
                if update_baseline_file:
                    src_strategy_path.write_text(best_strategy.to_json() + "\n", encoding="utf-8")
            else:
                status = "discard"
                discarded_count += 1

            _record_iteration(
                iter_idx=iter_idx,
                strat=cand_strategy,
                eval_res=cand_eval,
                status=status,
                delta=delta,
                driver=driver,
                hypothesis=hypothesis,
                duration_ms=(time.perf_counter() - iter_t0) * 1000.0,
            )
        except Exception as exc:
            crash_count += 1
            _record_iteration(
                iter_idx=iter_idx,
                strat=cand_strategy or best_strategy,
                eval_res=None,
                status="crash",
                delta=0.0,
                driver=driver,
                hypothesis=hypothesis,
                duration_ms=(time.perf_counter() - iter_t0) * 1000.0,
                error_msg=f"{type(exc).__name__}: {str(exc)[:200]}",
            )

    tsv_path.write_text("".join(tsv_lines), encoding="utf-8")
    jsonl_path.write_text(
        "\n".join(json.dumps(rec, ensure_ascii=False) for rec in history_records) + "\n",
        encoding="utf-8",
    )

    total_wall_secs = round(time.monotonic() - t_start, 3)
    return {
        "status": "completed",
        "offline_mode": True,
        "corpus_size": 8,
        "max_iterations": max_iters,
        "iterations_completed": len(history_records) - 1,
        "budget_seconds": budget_secs,
        "elapsed_seconds": total_wall_secs,
        "stopped_by_budget": stopped_by_budget,
        "seed": seed,
        "use_llm": bool(use_llm),
        "baseline_score": baseline_score,
        "best_score": best_score,
        "improvement": round(best_score - baseline_score, 4),
        "kept_count": kept_count,
        "discarded_count": discarded_count,
        "crash_count": crash_count,
        "invariants_all_satisfied": bool(best_eval.get("gate_passed")),
        "best_metrics": {
            "pipeline_score": best_eval["pipeline_score"],
            "grounding_recall_f1": best_eval["grounding_recall_f1"],
            "ranking_ndcg": best_eval["ranking_ndcg"],
            "synthesis_layer1_score": best_eval["synthesis_layer1_score"],
            "char_interval_valid": best_eval["char_interval_valid"],
            "novelty_gate_intact": best_eval["novelty_gate_intact"],
            "layer1_all_clean": best_eval["layer1_all_clean"],
            "ranking_order": best_eval["ranking_order"],
        },
        "best_strategy": best_strategy.to_dict(),
        "results_tsv_path": str(tsv_path),
        "history_jsonl_path": str(jsonl_path),
        "best_strategy_path": str(best_json_path),
        "history": history_records,
    }
