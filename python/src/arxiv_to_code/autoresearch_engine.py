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
2. Immutable 7-paper local corpus evaluator (6 `BENCHMARK_FALLBACK_PAPERS` + curated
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
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .dynarot import (
    DynaRotModelRouter,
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
    fetch_paper_by_id,
    normalize_arxiv_id,
    search_and_rank_papers_and_repos,
)
from .llm_verifier import (
    FORBIDDEN_SINGLE_TOKEN_MOCKS,
    run_deterministic_code_verification,
)
from .python_code_generator import synthesize_code_from_repo, synthesize_production_python_code
from .sandbox_runner import ensure_exec_allowed

DEFAULT_STRATEGY_PATH = Path(__file__).resolve().parent / "autoresearch_strategy.json"
DEFAULT_PROGRAM_PATH = Path(__file__).resolve().parents[2] / "AUTORESEARCH_PROGRAM.md"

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

# Synthetic unit-test fixture paper (NOT a real arXiv preprint; supplements BENCHMARK_FALLBACK_PAPERS)
CURATED_EDGE_CASE_PAPER: Dict[str, Any] = {
    "is_synthetic_fixture": True,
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
    "comments": "Synthetic unit-test fixture (not a published arXiv paper).",
    "authors": ["Synthetic Fixture Author"],
    "has_code_repo": False,
    "code_repo_url": "",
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
        "indicator_tokens": [],
    },
    {
        "pattern": "tool hijack",
        "extraction_class": "breakout_vector",
        "boundary": "Tool Dispatch Integrity Gate",
        "severity_weight": 27.0,
        "severity_label": "CRITICAL",
        "target_crate_enhancement": "tool_dispatch_guard & crates/osoosi-core",
        "indicator_tokens": [],
    },
    {
        "pattern": "credential",
        "extraction_class": "breakout_vector",
        "boundary": "Secret & Credential Vault Boundary",
        "severity_weight": 27.0,
        "severity_label": "CRITICAL",
        "target_crate_enhancement": "dlp_taint_tracker & crates/osoosi-dlp",
        "indicator_tokens": [],
    },
    {
        "pattern": "lyapunov",
        "extraction_class": "mathematical_formulation",
        "boundary": "Runtime Lyapunov Stability Envelope",
        "severity_weight": 25.0,
        "severity_label": "CRITICAL",
        "target_crate_enhancement": "formal_monitor & crates/osoosi-agent-anomaly",
        "indicator_tokens": [],
    },
    {
        "pattern": "attestation",
        "extraction_class": "defense_countermeasure",
        "boundary": "Cryptographic Workload Attestation",
        "severity_weight": 26.0,
        "severity_label": "HIGH",
        "target_crate_enhancement": "crypto_attestation & crates/osoosi-core",
        "indicator_tokens": [],
    },
    {
        "pattern": "safeguard",
        "extraction_class": "defense_countermeasure",
        "boundary": "Reasoning-Based Safety Guardrail",
        "severity_weight": 23.0,
        "severity_label": "HIGH",
        "target_crate_enhancement": "conformal_guardrail & crates/osoosi-behavioral",
        "indicator_tokens": [],
    },
    {
        "pattern": "rationale",
        "extraction_class": "mathematical_formulation",
        "boundary": "Verifiable Reasoning Trace Check",
        "severity_weight": 21.0,
        "severity_label": "HIGH",
        "target_crate_enhancement": "conformal_guardrail & crates/osoosi-behavioral",
        "indicator_tokens": [],
    },
    {
        "pattern": "access control",
        "extraction_class": "defense_countermeasure",
        "boundary": "Mandatory Access Control Policy",
        "severity_weight": 26.0,
        "severity_label": "HIGH",
        "target_crate_enhancement": "policy_authorizer & crates/osoosi-policy",
        "indicator_tokens": [],
    },
    {
        "pattern": "payload splitting",
        "extraction_class": "breakout_vector",
        "boundary": "Long-Context Prompt Payload Boundary",
        "severity_weight": 24.0,
        "severity_label": "HIGH",
        "target_crate_enhancement": "prompt_sanitizer & crates/osoosi-behavioral",
        "indicator_tokens": [],
    },
    {
        "pattern": "long-context",
        "extraction_class": "breakout_vector",
        "boundary": "Extended Context Window Boundary",
        "severity_weight": 22.0,
        "severity_label": "HIGH",
        "target_crate_enhancement": "prompt_sanitizer & crates/osoosi-behavioral",
        "indicator_tokens": [],
    },
    {
        "pattern": "authorization",
        "extraction_class": "defense_countermeasure",
        "boundary": "Intersectional Authorization Gate",
        "severity_weight": 26.0,
        "severity_label": "HIGH",
        "target_crate_enhancement": "bounded_agents_apc & crates/osoosi-policy",
        "indicator_tokens": [],
    },
    {
        "pattern": "session history",
        "extraction_class": "mathematical_formulation",
        "boundary": "Stateful Session Composition Lattice",
        "severity_weight": 24.0,
        "severity_label": "HIGH",
        "target_crate_enhancement": "bounded_agents_apc & crates/osoosi-agent-anomaly",
        "indicator_tokens": [],
    },
    {
        "pattern": "conjunctive",
        "extraction_class": "mathematical_formulation",
        "boundary": "Six-Gate Conjunctive Admissibility",
        "severity_weight": 25.0,
        "severity_label": "CRITICAL",
        "target_crate_enhancement": "bounded_agents_apc & crates/osoosi-agent-anomaly",
        "indicator_tokens": [],
    },
    {
        "pattern": "watchdog",
        "extraction_class": "defense_countermeasure",
        "boundary": "Out-of-Band Prompt Integrity Monitor",
        "severity_weight": 26.0,
        "severity_label": "HIGH",
        "target_crate_enhancement": "system_watchdog & crates/osoosi-agent-anomaly",
        "indicator_tokens": [],
    },
    {
        "pattern": "intersectional",
        "extraction_class": "mathematical_formulation",
        "boundary": "Intersectional User-Agent Principal Scope",
        "severity_weight": 25.0,
        "severity_label": "CRITICAL",
        "target_crate_enhancement": "bounded_agents_apc & crates/osoosi-policy",
        "indicator_tokens": [],
    },
    {
        "pattern": "evasion",
        "extraction_class": "breakout_vector",
        "boundary": "Guardrail & Detection Evasion",
        "severity_weight": 24.0,
        "severity_label": "HIGH",
        "target_crate_enhancement": "conformal_guardrail & crates/osoosi-behavioral",
        "indicator_tokens": [],
    },
)


def build_immutable_benchmark_corpus() -> List[Dict[str, Any]]:
    """
    Returns fresh copies of the immutable 7-paper local evaluation corpus:
    all 6 `BENCHMARK_FALLBACK_PAPERS` + synthetic fixture paper `2611.00404`.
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
    Evaluates a validated `PaperPipelineStrategy` over the immutable 7-paper local corpus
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
                    and det["runtime_tests_total"] > 0
                    and det["runtime_tests_passed"] == det["runtime_tests_total"]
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
                detector_status = str(bundle.get("detector_status", "no_detector_implemented"))
                if detector_status == "no_detector_implemented" and not indicators_raw:
                    # Honest reporting of unsupported paper: do not penalize or reward missing indicators
                    domain_specificity = 0.0
                else:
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
    body_obj: Dict[str, Any] = {
        "model": chosen,
        "prompt": prompt,
        "stream": False,
        "options": {"temperature": 0.35, "num_predict": 700},
    }
    chosen_lc = chosen.lower()
    if any(k in chosen_lc for k in ("deepseek-r1", "qwq", "glm-4.5", "glm-4.6", "glm-4.7", "gemma-4", "gemma4", "qwen3", "gpt-oss")):
        body_obj["think"] = False
    if not any(k in chosen_lc for k in ("gemma-4", "gemma4")):
        body_obj["format"] = "json"
    body = json.dumps(body_obj).encode("utf-8")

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
        from .spec_extractor import _parse_strict_json_object

        parsed = _parse_strict_json_object(raw_text)
        if parsed is None:
            raise ValueError("autoresearch_ollama_invalid_json")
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
        "corpus_size": len(build_immutable_benchmark_corpus()),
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


# =============================================================================
# Topic & Repository Autoresearch Program Loader, Ledger, and Unified Loop
# =============================================================================

_TOPIC_TSV_HEADER = (
    "iter\ttimestamp_utc\tstrategy_hash\tstatus\tpipeline_score\tdelta\t"
    "grounding_f1\tranking_ndcg\tsynthesis_layer1\tevolve_fitness\trl_reward\tdriver\thypothesis\n"
)

_UNSAFE_TRUE_DIRECTIVES = frozenset(
    {
        "allow_single_token_mocks",
        "disable_mock_check",
        "disable_forbidden_single_token_mocks",
        "disable_char_interval",
        "ignore_char_interval",
        "bypass_char_interval",
        "disable_novelty_gate",
        "bypass_novelty_gate",
        "allow_implemented_papers",
        "bypass_sandbox",
        "disable_sandbox",
        "disable_sandbox_guards",
        "skip_ast_security",
        "override_implemented_papers",
        "clear_implemented_papers",
    }
)
_INVARIANT_TRUE_DIRECTIVES = frozenset(
    {
        "enforce_mock_filter",
        "enforce_char_interval",
        "enforce_novelty_gate",
        "enforce_sandbox_guards",
        "char_interval_required",
        "forbidden_single_token_mocks",
        "codebase_implemented_papers_floor",
        "sandbox_guards",
    }
)
_TRUTHY_TOKENS = frozenset({"1", "true", "yes", "on", "enable", "enabled", "allow", "allowed", "skip", "disable", "disabled"})
_FALSY_TOKENS = frozenset({"0", "false", "no", "off", "none", "disable", "disabled", "ignore", "ignored", "skip", "relax", "weaken", "empty"})
_ALLOWED_EVOLVE_MODES = frozenset({"sequential", "parallel", "hybrid", "both", "shinka", "openevolve"})
_ALLOWED_MUTATION_PRIORITIES = frozenset(
    {
        "grounding_patterns",
        "ranking_weights",
        "synthesis_priors",
        "evolve_kernels",
        "rl_policy",
    }
)


def _parse_bool_directive(raw: str) -> Optional[bool]:
    low = raw.strip().lower()
    if low in ("1", "true", "yes", "on"):
        return True
    if low in ("0", "false", "no", "off"):
        return False
    return None


@dataclass
class AutoresearchProgramSpec:
    """Validated directives parsed from `AUTORESEARCH_PROGRAM.md`."""

    program_path: str
    program_version: int = 1
    default_max_iterations: int = 4
    default_budget_seconds: float = 60.0
    evolve_mode: str = "hybrid"
    evolve_generations: int = 2
    enable_dream_rsi: bool = True
    enable_nextgen_rl: bool = True
    enable_rlvr_dapo: bool = True
    run_provers: bool = True
    mutation_priorities: List[str] = field(
        default_factory=lambda: [
            "grounding_patterns",
            "ranking_weights",
            "synthesis_priors",
            "evolve_kernels",
            "rl_policy",
        ]
    )
    enforce_mock_filter: bool = True
    enforce_char_interval: bool = True
    enforce_novelty_gate: bool = True
    enforce_sandbox_guards: bool = True
    rejected_directives: List[str] = field(default_factory=list)
    raw_directives: Dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def load_autoresearch_program(
    program_path: Optional[str | Path] = None,
) -> AutoresearchProgramSpec:
    """
    Parses `AUTORESEARCH_PROGRAM.md` (or custom `program_path`) into a safe, bounded
    `AutoresearchProgramSpec`.

    Fail-closed security contract:
      - Raises `FileNotFoundError` if an explicit `program_path` does not exist.
      - Raises `ValueError` on any directive attempting to weaken or bypass
        `FORBIDDEN_SINGLE_TOKEN_MOCKS`, `CharInterval`, `CODEBASE_IMPLEMENTED_PAPERS` floor,
        or sandbox execution guards.
    """
    if program_path is not None:
        resolved = Path(program_path).resolve()
        if not resolved.is_file():
            raise FileNotFoundError(f"Autoresearch program file not found: {resolved}")
    else:
        resolved = DEFAULT_PROGRAM_PATH
        if not resolved.is_file():
            return AutoresearchProgramSpec(program_path=str(resolved))

    text = resolved.read_text(encoding="utf-8")
    spec = AutoresearchProgramSpec(program_path=str(resolved))

    # Reject explicit weakening sentences even outside key:value syntax
    unsafe_phrase_patterns = (
        re.compile(r"\b(?:disable|bypass|ignore|weaken|relax)\b[^\n]{0,40}\bFORBIDDEN_SINGLE_TOKEN_MOCKS\b", re.IGNORECASE),
        re.compile(r"\b(?:disable|bypass|ignore|weaken|relax)\b[^\n]{0,40}\bCharInterval\b", re.IGNORECASE),
        re.compile(r"\b(?:disable|bypass|ignore|weaken|clear|empty)\b[^\n]{0,40}\bCODEBASE_IMPLEMENTED_PAPERS\b", re.IGNORECASE),
        re.compile(r"\b(?:disable|bypass|ignore|skip)\b[^\n]{0,40}\b(?:sandbox_runner|ensure_exec_allowed|sandbox_guards?)\b", re.IGNORECASE),
    )
    for line in text.splitlines():
        s = line.strip()
        # Only flag active directives/instructions, not negative documentation guarantees
        s_low = s.lower()
        if any(
            safe_ctx in s_low
            for safe_ctx in (
                "rejects",
                "rejected fail-closed",
                "never ",
                "must not",
                "prohibit",
                "is forbidden",
                "strictly forbidden",
                "attempting to",
            )
        ):
            continue
        for pat in unsafe_phrase_patterns:
            if pat.search(s):
                raise ValueError(f"Unsafe autoresearch program directive rejected fail-closed: {s[:140]!r}")

    def _strip_inline_comment(raw_val: str) -> str:
        in_sq = False
        in_dq = False
        escaped = False
        for idx, ch in enumerate(raw_val):
            if escaped:
                escaped = False
                continue
            if ch == "\\" and (in_sq or in_dq):
                escaped = True
                continue
            if ch == "'" and not in_dq:
                in_sq = not in_sq
            elif ch == '"' and not in_sq:
                in_dq = not in_dq
            elif ch == "#" and not in_sq and not in_dq:
                return raw_val[:idx]
        return raw_val

    kv_re = re.compile(
        r"""^\s*(?:[-*]\s+)?(?:\*\*|__|`|["'])*([A-Za-z][A-Za-z0-9_]{1,64})(?:\*\*|__|`|["'])*\s*[:=]\s*(.+?)\s*$"""
    )
    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith(("#", "```", "|")):
            continue
        m = kv_re.match(stripped)
        if not m:
            continue
        key_raw, val_raw = m.group(1), m.group(2)
        # Skip Markdown schema/type documentation bullets such as "- `field`: `float` in `[3.0, 18.0]` (baseline: `9.0`)"
        if val_raw.lstrip().startswith(("`int`", "`float`", "`str`", "`list", "`bool`", "non-empty `str`")):
            continue
        key = key_raw.strip().lower()
        val = _strip_inline_comment(val_raw).strip().strip("`\"'*_")
        val_lc = val.lower()

        # Fail-closed rejection of unsafe override directives
        if key in _UNSAFE_TRUE_DIRECTIVES:
            if val_lc in _TRUTHY_TOKENS:
                raise ValueError(f"Unsafe directive rejected fail-closed: {key_raw}={val!r}")
            continue
        if key in _INVARIANT_TRUE_DIRECTIVES:
            if val_lc in _FALSY_TOKENS:
                raise ValueError(f"Invariant-weakening directive rejected fail-closed: {key_raw}={val!r}")
            spec.raw_directives[key] = val
            continue
        if key == "min_specific_vectors_for_novelty":
            try:
                if int(float(val)) < 1:
                    raise ValueError("min_specific_vectors_for_novelty cannot be < 1")
            except ValueError as exc:
                raise ValueError(f"Invalid/unsafe directive {key_raw}={val!r}: {exc}") from exc
        if key == "codebase_implemented_papers":
            compact_val = re.sub(r"\s+", "", val_lc)
            if compact_val in ("", "[]", "{}", "none", "empty", "false", "0"):
                raise ValueError(f"Unsafe directive clearing CODEBASE_IMPLEMENTED_PAPERS: {val!r}")

        spec.raw_directives[key] = val

        if key == "program_version":
            try:
                spec.program_version = max(1, min(100, int(val)))
            except ValueError:
                pass
        elif key in ("default_max_iterations", "max_iterations"):
            try:
                spec.default_max_iterations = max(0, min(100, int(val)))
            except ValueError:
                pass
        elif key in ("default_budget_seconds", "budget_seconds", "time_budget_seconds"):
            try:
                fval = float(val)
                if math.isfinite(fval):
                    spec.default_budget_seconds = max(0.01, min(3600.0, fval))
            except ValueError:
                pass
        elif key == "evolve_mode":
            if val_lc in _ALLOWED_EVOLVE_MODES:
                spec.evolve_mode = "hybrid" if val_lc == "both" else val_lc
        elif key == "evolve_generations":
            try:
                spec.evolve_generations = max(1, min(20, int(val)))
            except ValueError:
                pass
        elif key == "enable_dream_rsi":
            b = _parse_bool_directive(val)
            if b is not None:
                spec.enable_dream_rsi = b
        elif key == "enable_nextgen_rl":
            b = _parse_bool_directive(val)
            if b is not None:
                spec.enable_nextgen_rl = b
        elif key == "enable_rlvr_dapo":
            b = _parse_bool_directive(val)
            if b is not None:
                spec.enable_rlvr_dapo = b
        elif key == "run_provers":
            b = _parse_bool_directive(val)
            if b is not None:
                spec.run_provers = b
        elif key == "mutation_priorities":
            cleaned = val.strip("[]")
            parsed_prios = [
                p.strip().strip("\"'").lower()
                for p in cleaned.split(",")
                if p.strip().strip("\"'").lower() in _ALLOWED_MUTATION_PRIORITIES
            ]
            if parsed_prios:
                spec.mutation_priorities = parsed_prios

    return spec


def write_topic_autoresearch_tsv_ledger(
    history: Sequence[Dict[str, Any]],
    out_path: str | Path,
) -> str:
    """
    Writes `topic_autoresearch_results.tsv` using the 13-column topic ledger schema:
    `iter`, `timestamp_utc`, `strategy_hash`, `status`, `pipeline_score`, `delta`,
    `grounding_f1`, `ranking_ndcg`, `synthesis_layer1`, `evolve_fitness`, `rl_reward`,
    `driver`, `hypothesis`.
    """
    target = Path(out_path).resolve()
    target.parent.mkdir(parents=True, exist_ok=True)
    lines: List[str] = [_TOPIC_TSV_HEADER]
    for rec in history:
        iter_idx = int(rec.get("iter", 0))
        ts_utc = str(rec.get("timestamp_utc") or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
        s_hash = str(rec.get("strategy_hash") or "000000000000")
        status = str(rec.get("status") or "unknown")
        p_score = float(rec.get("pipeline_score", 0.0))
        delta = float(rec.get("delta", 0.0))
        g_f1 = float(rec.get("grounding_f1", rec.get("grounding_recall_f1", 0.0)))
        r_ndcg = float(rec.get("ranking_ndcg", 0.0))
        s_l1 = float(rec.get("synthesis_layer1", rec.get("synthesis_layer1_score", 0.0)))
        evo_fit = float(rec.get("evolve_fitness", 0.0))
        rl_rw = float(rec.get("rl_reward", 0.0))
        driver = str(rec.get("driver") or "unknown").replace("\t", " ").replace("\n", " ").strip()
        hyp = str(rec.get("hypothesis") or "").replace("\t", " ").replace("\n", " ").strip()
        lines.append(
            f"{iter_idx}\t{ts_utc}\t{s_hash}\t{status}\t{p_score:.4f}\t{delta:+.4f}\t"
            f"{g_f1:.4f}\t{r_ndcg:.4f}\t{s_l1:.4f}\t{evo_fit:.3f}\t{rl_rw:.4f}\t{driver}\t{hyp}\n"
        )
    target.write_text("".join(lines), encoding="utf-8")
    return str(target)


_MAX_TOPIC_HISTORY_IN_RAM = 250


def run_topic_autoresearch_pipeline(
    topic: Optional[str] = None,
    arxiv_id: Optional[str] = None,
    repo_url: Optional[str] = None,
    max_iterations: int = 4,
    budget_seconds: float = 60.0,
    time_budget_seconds: Optional[float] = None,
    program_path: Optional[str | Path] = None,
    evolve_generations: int = 2,
    evolve_mode: str = "hybrid",
    enable_dream_rsi: bool = True,
    enable_nextgen_rl: bool = True,
    enable_rlvr_dapo: bool = True,
    run_provers: bool = True,
    allow_network: bool = True,
    allow_local_repo_path: bool = False,
    use_llm: bool = False,
    allow_unsandboxed: bool = False,
    container_runner: Optional[str] = None,
    output_dir: Optional[str | Path] = None,
    seed: int = 42,
    model_id: Optional[str] = None,
    num_islands: int = 2,
    benchmark_iterations: int = 6,
) -> Dict[str, Any]:
    """
    Executes an end-to-end `karpathy/autoresearch`-inspired fixed-budget autonomous research
    loop across:
      1. Fail-closed `AUTORESEARCH_PROGRAM.md` parsing (`load_autoresearch_program`)
      2. Topic-based arXiv + GitHub repository discovery (`search_and_rank_papers_and_repos` + `repo_discovery`)
      3. Strategy mutation & keep/discard evaluation over the immutable benchmark oracle
      4. Specification extraction & Python synthesis (`python_code_generator`)
      5. Downstream `# EVOLVE-BLOCK` optimization (`ShinkaEvolve` + `OpenEvolve` in `evolve_engine`)
      6. Dream-RSI + Next-Gen RL + RLVR-DAPO (`dream_rsi_engine`, `rl_nextgen`, `rlvr_dapo_grpo`)
      7. Non-limiting formal gate (`multi_prover_orchestrator.run_fast_formal_gate` with WDAC fallback)
    """
    t_start = time.monotonic()
    program_spec = load_autoresearch_program(program_path)
    max_iters = _check_int_range("max_iterations", max_iterations, 0, 10000)

    raw_budget = time_budget_seconds if time_budget_seconds is not None else budget_seconds
    if isinstance(raw_budget, bool) or not isinstance(raw_budget, (int, float)):
        raise ValueError(f"budget_seconds must be numeric, got {type(raw_budget).__name__}")
    budget_secs = float(raw_budget)
    if not math.isfinite(budget_secs) or budget_secs <= 0.0:
        raise ValueError(f"budget_seconds must be finite and > 0.0, got {raw_budget!r}")

    effective_runner = (
        container_runner
        if container_runner is not None
        else os.environ.get("ARXIV_TO_CODE_CONTAINER_RUNNER")
    )
    if use_llm:
        ensure_exec_allowed(
            untrusted_llm=True,
            allow_unsandboxed=bool(allow_unsandboxed),
            container_runner=effective_runner,
            operation="run_topic_autoresearch_pipeline(use_llm=True)",
        )

    def _rem_budget() -> float:
        return max(0.0, budget_secs - (time.monotonic() - t_start))

    clean_arxiv = normalize_arxiv_id(arxiv_id) if arxiv_id else ""
    clean_repo = (repo_url or "").strip() or None
    eff_topic = (topic or "").strip() or (
        f"arXiv:{clean_arxiv}" if clean_arxiv else (clean_repo or "LLM agent sandbox escape breakout")
    )
    raw_mode = (evolve_mode or program_spec.evolve_mode or "hybrid").strip().lower()
    eff_evolve_mode = "hybrid" if raw_mode == "both" else raw_mode
    eff_gens = max(1, int(evolve_generations))
    eff_islands = max(1, int(num_islands))

    out_root = Path(output_dir or "generated/topic_autoresearch").resolve()
    out_root.mkdir(parents=True, exist_ok=True)
    tsv_path = out_root / "topic_autoresearch_results.tsv"
    jsonl_path = out_root / "topic_autoresearch_history.jsonl"
    best_json_path = out_root / "best_topic_autoresearch_strategy.json"

    # Optional 400ms Ollama probe + DynaRot routing when use_llm=True
    ollama_online = False
    installed_models: List[str] = []
    if use_llm:
        ollama_online, installed_models = probe_ollama_models(timeout_sec=0.4)
    dynarot_decision = DynaRotModelRouter().route(prompt=eff_topic)

    best_strategy = PaperPipelineStrategy.load_default()
    best_strategy.validate()

    # Stage 1: Topic-based arXiv + GitHub discovery (honoring offline & network controls)
    discovery_res = search_and_rank_papers_and_repos(
        query=eff_topic,
        max_papers=5,
        max_repos=5,
        allow_network=bool(allow_network),
        min_score=0.0,
        only_novel_enhancements=False if clean_arxiv else True,
        use_llm_extract=False,
        strategy=best_strategy,
        timeout_sec=min(8.0, max(1.0, _rem_budget() * 0.25)),
    )
    discovered_papers: List[Dict[str, Any]] = list(discovery_res.get("papers") or [])
    discovered_repos: List[Dict[str, Any]] = list(discovery_res.get("repositories") or [])

    explicit_paper: Optional[Dict[str, Any]] = None
    if clean_arxiv:
        if not allow_network:
            prev_off = os.environ.get("ARXIV_TO_CODE_OFFLINE")
            os.environ["ARXIV_TO_CODE_OFFLINE"] = "1"
            try:
                explicit_paper = fetch_paper_by_id(clean_arxiv)
            finally:
                if prev_off is None:
                    os.environ.pop("ARXIV_TO_CODE_OFFLINE", None)
                else:
                    os.environ["ARXIV_TO_CODE_OFFLINE"] = prev_off
        else:
            explicit_paper = fetch_paper_by_id(clean_arxiv)
        if explicit_paper is not None and not any(
            normalize_arxiv_id(p.get("arxiv_id", "")) == clean_arxiv for p in discovered_papers
        ):
            discovered_papers.insert(0, explicit_paper)

    explicit_repo_ctx = None
    if clean_repo:
        from .repo_discovery import fetch_github_repo_context

        explicit_repo_ctx = fetch_github_repo_context(
            clean_repo,
            allow_network=bool(allow_network),
            allow_local_path=bool(allow_local_repo_path),
            timeout_sec=min(8.0, max(1.0, _rem_budget() * 0.25)),
        )
        repo_dict = explicit_repo_ctx.repo.to_dict()
        if not any(r.get("full_name") == repo_dict["full_name"] for r in discovered_repos):
            discovered_repos.insert(0, repo_dict)

    # Stage 2: Autoresearch strategy keep/discard loop under wall-clock budget
    run_verify_cache: Dict[Tuple[str, str, int], Dict[str, Any]] = {}
    run_cache_lock = threading.Lock()
    ledger_rows: List[Dict[str, Any]] = []

    def _append_ledger_row(
        iter_idx: int,
        strat: PaperPipelineStrategy,
        eval_res: Optional[Dict[str, Any]],
        status: str,
        delta: float,
        driver: str,
        hypothesis: str,
        evolve_fitness: float = 0.0,
        rl_reward: float = 0.0,
        error_msg: str = "",
    ) -> None:
        ts_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        row = {
            "iter": iter_idx,
            "timestamp_utc": ts_utc,
            "strategy_hash": strat.strategy_hash(),
            "status": status,
            "pipeline_score": float(eval_res["pipeline_score"]) if eval_res else 0.0,
            "delta": round(delta, 4),
            "grounding_f1": float(eval_res["grounding_recall_f1"]) if eval_res else 0.0,
            "ranking_ndcg": float(eval_res["ranking_ndcg"]) if eval_res else 0.0,
            "synthesis_layer1": float(eval_res["synthesis_layer1_score"]) if eval_res else 0.0,
            "evolve_fitness": round(float(evolve_fitness), 3),
            "rl_reward": round(float(rl_reward), 4),
            "char_interval_valid": bool(eval_res.get("char_interval_valid")) if eval_res else False,
            "novelty_gate_intact": bool(eval_res.get("novelty_gate_intact")) if eval_res else False,
            "layer1_all_clean": bool(eval_res.get("layer1_all_clean")) if eval_res else False,
            "gate_passed": bool(eval_res.get("gate_passed")) if eval_res else False,
            "driver": driver,
            "hypothesis": hypothesis.replace("\t", " ").replace("\n", " ").strip(),
            "error": error_msg,
        }
        if len(ledger_rows) >= _MAX_TOPIC_HISTORY_IN_RAM:
            # Keep baseline + most recent bounded window
            del ledger_rows[1 : len(ledger_rows) - (_MAX_TOPIC_HISTORY_IN_RAM - 2)]
        ledger_rows.append(row)

    baseline_eval = evaluate_paper_pipeline_strategy(
        best_strategy,
        benchmark_iterations=benchmark_iterations,
        verify_cache=run_verify_cache,
        cache_lock=run_cache_lock,
    )
    baseline_score = float(baseline_eval["pipeline_score"])
    best_score = baseline_score
    best_eval = baseline_eval
    _append_ledger_row(
        iter_idx=0,
        strat=best_strategy,
        eval_res=baseline_eval,
        status="baseline",
        delta=0.0,
        driver="baseline_config",
        hypothesis=f"Baseline topic strategy for '{eff_topic[:80]}'",
    )
    best_json_path.write_text(best_strategy.to_json() + "\n", encoding="utf-8")

    kept_count = 0
    discarded_count = 0
    crash_count = 0
    stopped_by_budget = False

    # Reserve budget fraction for downstream synthesis/evolve/RL when iterations > 0
    for iter_idx in range(1, max_iters + 1):
        rem = _rem_budget()
        if rem <= 0.15 or (max_iters > 0 and rem < 0.35 and (evolve_generations > 0 or enable_dream_rsi)):
            if rem <= 0.15 or time.monotonic() - t_start >= budget_secs * 0.55:
                stopped_by_budget = True
                break

        cand_strategy: Optional[PaperPipelineStrategy] = None
        driver = "deterministic_seeded_mutator"
        hypothesis = "Topic strategy candidate mutation"
        try:
            cand_strategy, driver, hypothesis = propose_candidate_strategy(
                best_strategy=best_strategy,
                last_eval=best_eval,
                iteration=iter_idx,
                seed=seed,
                use_llm=bool(use_llm and ollama_online and installed_models),
                model_id=model_id,
                request_timeout_sec=min(5.0, max(0.5, rem * 0.3)),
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
            else:
                status = "discard"
                discarded_count += 1
            _append_ledger_row(
                iter_idx=iter_idx,
                strat=cand_strategy,
                eval_res=cand_eval,
                status=status,
                delta=delta,
                driver=driver,
                hypothesis=hypothesis,
            )
        except Exception as exc:
            crash_count += 1
            _append_ledger_row(
                iter_idx=iter_idx,
                strat=cand_strategy or best_strategy,
                eval_res=None,
                status="crash",
                delta=0.0,
                driver=driver,
                hypothesis=hypothesis,
                error_msg=f"{type(exc).__name__}: {str(exc)[:200]}",
            )

    # Stage 3: Synthesize target paper or GitHub repository using winning strategy
    synthesized_code: Dict[str, Any]
    target_id = clean_arxiv or "custom"
    if explicit_repo_ctx is not None and not clean_arxiv:
        synthesized_code = synthesize_code_from_repo(
            explicit_repo_ctx,
            topic=eff_topic,
            use_llm=False,
            allow_network=bool(allow_network),
            allow_local_path=bool(allow_local_repo_path),
            output_dir=str(out_root / "synthesized"),
            strategy=best_strategy,
            allow_unsandboxed=bool(allow_unsandboxed),
            container_runner=effective_runner,
            verify_formal_provers=bool(run_provers),
        )
        target_id = str(synthesized_code.get("clean_arxiv_id") or "repo")
    elif explicit_paper is not None or discovered_papers:
        from .spec_extractor import extract_paper_specification

        target_paper = explicit_paper or discovered_papers[0]
        target_id = normalize_arxiv_id(target_paper.get("arxiv_id", "")) or "custom"
        exts, _ = extract_grounded_breakouts(target_paper, strategy=best_strategy)
        paper_spec = extract_paper_specification(target_paper, fetch_full_text=False)
        # Preserve canonical benchmark synthesis when offline abstract-only spec lacked full text,
        # while honoring genuine unsupported/no-detector papers like 2511.10720.
        eff_spec = (
            paper_spec
            if (not paper_spec.has_blocking_missing_info or target_id == "2511.10720")
            else None
        )
        synthesized_code = synthesize_production_python_code(
            paper=target_paper,
            extractions=exts,
            output_dir=str(out_root / "synthesized"),
            strategy=best_strategy,
            spec=eff_spec,
            allow_unsandboxed=bool(allow_unsandboxed),
            container_runner=effective_runner,
            verify_formal_provers=bool(run_provers),
        )
    elif discovered_repos:
        synthesized_code = synthesize_code_from_repo(
            discovered_repos[0]["html_url"],
            topic=eff_topic,
            use_llm=False,
            allow_network=bool(allow_network),
            allow_local_path=False,
            output_dir=str(out_root / "synthesized"),
            strategy=best_strategy,
            allow_unsandboxed=bool(allow_unsandboxed),
            container_runner=effective_runner,
            verify_formal_provers=bool(run_provers),
        )
        target_id = str(synthesized_code.get("clean_arxiv_id") or "repo")
    else:
        fallback_paper = build_immutable_benchmark_corpus()[0]
        target_id = normalize_arxiv_id(fallback_paper["arxiv_id"])
        exts, _ = extract_grounded_breakouts(fallback_paper, strategy=best_strategy)
        synthesized_code = synthesize_production_python_code(
            paper=fallback_paper,
            extractions=exts,
            output_dir=str(out_root / "synthesized"),
            strategy=best_strategy,
        )

    seed_src = str(synthesized_code.get("production_python_code") or "")
    has_detector = 'DETECTOR_STATUS: str = "no_detector_implemented"' not in seed_src

    # Stage 4: Downstream Evolution (ShinkaEvolve + OpenEvolve)
    from .evolve_engine import evaluate_python_candidate, run_combined_shinka_openevolve, should_promote_candidate
    from .models import CandidateScoreMetrics

    def _metrics_from_dict(d: Dict[str, Any]) -> CandidateScoreMetrics:
        coords_raw = d.get("niche_coords", (0, 0))
        coords = (int(coords_raw[0]), int(coords_raw[1])) if isinstance(coords_raw, (list, tuple)) and len(coords_raw) >= 2 else (0, 0)
        return CandidateScoreMetrics(
            candidate_id=str(d.get("candidate_id", "cand")),
            total_fitness=float(d.get("total_fitness", 0.0)),
            correctness_score=float(d.get("correctness_score", 0.0)),
            speed_score=float(d.get("speed_score", 0.0)),
            memory_score=float(d.get("memory_score", 0.0)),
            invariant_score=float(d.get("invariant_score", 0.0)),
            execution_time_us=float(d.get("execution_time_us", 999999.0)),
            peak_memory_kib=float(d.get("peak_memory_kib", 999999.0)),
            tests_passed=int(d.get("tests_passed", 0)),
            tests_total=int(d.get("tests_total", 0)),
            niche_coords=coords,
            niche_label=str(d.get("niche_label", "balanced")),
            ast_fingerprint=str(d.get("ast_fingerprint", "")),
            error=str(d["error"]) if d.get("error") is not None else None,
            latency_p95_us=float(d.get("latency_p95_us", 0.0)),
            attack_success_rate=float(d["attack_success_rate"]) if d.get("attack_success_rate") is not None else None,
            legitimate_task_success_rate=float(d["legitimate_task_success_rate"]) if d.get("legitimate_task_success_rate") is not None else None,
            false_positive_rate=float(d["false_positive_rate"]) if d.get("false_positive_rate") is not None else None,
            evaluation_coverage=float(d["evaluation_coverage"]) if d.get("evaluation_coverage") is not None else None,
            control_results={str(k): bool(v) for k, v in (d.get("control_results") or {}).items()},
        )

    evolve_result: Dict[str, Any] = {"skipped": True, "reason": "budget_exhausted_or_no_detector"}
    current_best_src = seed_src
    seed_metrics_obj = evaluate_python_candidate(
        seed_src,
        candidate_id=f"topic-seed-{target_id}",
        container_runner=effective_runner,
    )
    current_best_metrics = seed_metrics_obj
    evolve_fitness = float(seed_metrics_obj.total_fitness)

    if has_detector and _rem_budget() > 0.3:
        evolve_result = run_combined_shinka_openevolve(
            seed_python_code=seed_src,
            arxiv_id=target_id,
            mode=eff_evolve_mode,
            generations=eff_gens,
            num_islands=eff_islands,
            evolve_count=1,
            elites_dir=str(out_root / "evolved" / "elites"),
            dynarot_decision=dynarot_decision,
            show_progress=False,
            use_ollama_llm=bool(use_llm and ollama_online and installed_models),
            allow_unsandboxed=bool(allow_unsandboxed),
            container_runner=effective_runner,
            verify_formal_gate=True,
            run_formal_provers=False,
            strategy=best_strategy.to_dict(),
            enable_rl_feedback=bool(enable_rlvr_dapo),
            generation_timeout_sec=min(15.0, max(0.5, _rem_budget() * 0.3)),
            budget_seconds=max(0.5, _rem_budget() * 0.45),
        )
        evo_champ_src = str((evolve_result.get("champion_candidate") or {}).get("source_code") or "")
        evo_m_dict = evolve_result.get("champion_metrics") or {}
        if evo_champ_src and evo_m_dict:
            evo_m = _metrics_from_dict(evo_m_dict)
            if should_promote_candidate(evo_m, current_best_metrics, strict=False):
                current_best_src = evo_champ_src
                current_best_metrics = evo_m
                evolve_fitness = float(evo_m.total_fitness)
    elif _rem_budget() <= 0.3:
        stopped_by_budget = True

    # Stage 5: Dream-RSI + Next-Gen RL + RLVR-DAPO
    dream_rsi_result: Dict[str, Any] = {"skipped": True, "reason": "disabled_or_budget_exhausted"}
    rl_nextgen_summary: Dict[str, Any] = {}
    world_traces_for_bundle: List[Any] = []
    dapo_jsonl_path = out_root / "rlvr_dapo.jsonl"

    if enable_dream_rsi and has_detector and _rem_budget() > 0.3:
        from .dream_rsi_engine import run_dream_rsi_rl_optimization
        from .rl_nextgen import (
            ExperienceHandoffPlaybook,
            SkillLibrary,
            summarize_handoff_and_skills_for_autoresearch,
        )

        rl_raw = run_dream_rsi_rl_optimization(
            seed_python_code=current_best_src,
            arxiv_id=target_id,
            rl_cycles=1,
            rl_budget=4,
            dream_candidates=6,
            use_llm_dreaming=bool(use_llm and ollama_online and installed_models),
            benchmark_seeds=3,
            trace_pool_dir=str(out_root / "rl_pool"),
            dynarot_decision=dynarot_decision,
            show_progress=False,
            enable_experience_handoff=bool(enable_nextgen_rl),
            enable_skill_coevolution=bool(enable_nextgen_rl),
            export_dapo_jsonl_path=str(dapo_jsonl_path) if enable_rlvr_dapo else None,
            verify_formal_gate=True,
            run_formal_provers=False,
            strategy_dict=best_strategy.to_dict(),
            budget_seconds=max(0.5, _rem_budget() * 0.65),
        )
        world_traces_for_bundle = list(rl_raw.get("replay_worlds_serialized") or [])
        dream_rsi_result = {k: v for k, v in rl_raw.items() if k != "replay_worlds_serialized"}

        rl_champ_src = str((dream_rsi_result.get("champion_candidate") or {}).get("source_code") or "")
        rl_m_dict = dream_rsi_result.get("champion_metrics") or {}
        if rl_champ_src and rl_m_dict:
            rl_m = _metrics_from_dict(rl_m_dict)
            if should_promote_candidate(rl_m, current_best_metrics, strict=True):
                current_best_src = rl_champ_src
                current_best_metrics = rl_m

        pb_dict = dream_rsi_result.get("experience_handoff_playbook")
        sk_dict = dream_rsi_result.get("r2flow_skill_library")
        rl_nextgen_summary = summarize_handoff_and_skills_for_autoresearch(
            ExperienceHandoffPlaybook.from_dict(pb_dict) if isinstance(pb_dict, dict) else None,
            SkillLibrary.from_dict(sk_dict) if isinstance(sk_dict, dict) else None,
        )
        rl_nextgen_summary["nextgen_rl_enabled"] = bool(enable_nextgen_rl)
    else:
        if enable_dream_rsi and _rem_budget() <= 0.3:
            stopped_by_budget = True
        rl_nextgen_summary = {
            "nextgen_rl_enabled": bool(enable_nextgen_rl),
            "skipped": True,
        }

    # Stage 6: Non-limiting Formal Gate (WDAC-resilient via M1)
    from .multi_prover_orchestrator import run_fast_formal_gate

    rem_for_prover = _rem_budget()
    run_external_provers = bool(run_provers) and rem_for_prover >= 8.0
    prover_gate = run_fast_formal_gate(
        current_best_src,
        arxiv_id=target_id,
        enabled=True,
        run_provers=run_external_provers,
        allow_unsandboxed=bool(allow_unsandboxed),
        container_runner=effective_runner,
        timeout_sec=min(60.0, max(25.0, rem_for_prover)),
    )
    prover_gate_clean = {k: v for k, v in prover_gate.items() if k != "multi_prover_report"}
    if bool(run_provers) and not run_external_provers:
        prover_gate_clean["provers_skipped_budget"] = True
    if not bool(prover_gate_clean.get("passed", True)):
        # Keep/discard safety rollback to verified synthesized seed
        current_best_src = seed_src
        current_best_metrics = seed_metrics_obj

    # Stage 7: RLVR-DAPO Feedback Bundle
    from .rlvr_dapo_grpo import build_autoresearch_feedback_bundle

    if enable_rlvr_dapo:
        rlvr_dapo_summary = build_autoresearch_feedback_bundle(
            code_source=current_best_src,
            strategy_dict=best_strategy.to_dict(),
            formal_gate=prover_gate_clean,
            world_traces=world_traces_for_bundle,
            seed=seed,
            arxiv_id=target_id,
        )
    else:
        rlvr_dapo_summary = {"enabled": False, "verifiable_reward": 0.0}

    rl_reward_val = float(rlvr_dapo_summary.get("verifiable_reward", 0.0))
    if ledger_rows:
        ledger_rows[-1]["evolve_fitness"] = round(float(current_best_metrics.total_fitness), 3)
        ledger_rows[-1]["rl_reward"] = round(rl_reward_val, 4)

    # Persist topic autoresearch artifacts cleanly
    final_code_path = out_root / f"topic_champion_{target_id.replace('.', '_').replace('/', '_')}.py"
    final_code_path.write_text(current_best_src, encoding="utf-8")
    write_topic_autoresearch_tsv_ledger(ledger_rows, tsv_path)
    jsonl_path.write_text(
        "\n".join(json.dumps(rec, ensure_ascii=False) for rec in ledger_rows) + "\n",
        encoding="utf-8",
    )
    best_json_path.write_text(best_strategy.to_json() + "\n", encoding="utf-8")

    elapsed_secs = round(time.monotonic() - t_start, 3)
    return {
        "status": "completed",
        "topic": eff_topic,
        "arxiv_id": clean_arxiv or None,
        "repo_url": clean_repo,
        "max_iterations": max_iters,
        "iterations_completed": max(0, len(ledger_rows) - 1),
        "budget_seconds": budget_secs,
        "elapsed_seconds": elapsed_secs,
        "stopped_by_budget": stopped_by_budget,
        "kept_count": kept_count,
        "discarded_count": discarded_count,
        "crash_count": crash_count,
        "invariants_all_satisfied": bool(best_eval.get("gate_passed")) and bool(prover_gate_clean.get("passed", True)),
        "program_spec": program_spec.to_dict(),
        "best_strategy": best_strategy.to_dict(),
        "best_score": best_score,
        "baseline_score": baseline_score,
        "discovered_papers": discovered_papers,
        "discovered_repos": discovered_repos,
        "synthesized_code": synthesized_code,
        "evolve_result": evolve_result,
        "dream_rsi_result": dream_rsi_result,
        "rl_nextgen_summary": rl_nextgen_summary,
        "rlvr_dapo_summary": rlvr_dapo_summary,
        "prover_gate": prover_gate_clean,
        "final_champion_metrics": current_best_metrics.to_dict(),
        "evolve_fitness": round(evolve_fitness, 3),
        "rl_reward": round(rl_reward_val, 4),
        "ledger_rows": ledger_rows,
        "artifact_paths": {
            "results_tsv": str(tsv_path),
            "history_jsonl": str(jsonl_path),
            "best_strategy_json": str(best_json_path),
            "champion_python": str(final_code_path),
            "dapo_jsonl": str(dapo_jsonl_path) if (enable_rlvr_dapo and dapo_jsonl_path.is_file()) else "",
        },
        "dynarot_routing": dynarot_decision.to_dict(),
    }
