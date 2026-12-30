"""
Combined ShinkaEvolve + OpenEvolve Evolutionary Search & Optimization Engine.

Implements both pairing architectures over standalone Python source files following
the `# EVOLVE-BLOCK-START` ... `# EVOLVE-BLOCK-END` convention and evaluated against
a deterministic multi-objective scoring script:

1. Sequential Two-Stage Pipeline (`mode="sequential"`):
   - Stage 1 (`ShinkaEvolve`): Primary structural discovery engine with UCB1 model routing
     (using heavy reasoning models sized by ModelFusion DynaRot), Meta-Scratchpad stepping-stone
     synthesis, and AST structural Novelty Rejection.
   - Stage 2 (`OpenEvolve`): Seeds its initial multi-island population pool directly from
     ShinkaEvolve's top-performing program files, running a 2D MAP-Elites behavioral grid
     (trading off memory footprint against raw execution speed) using fast lightweight models
     for high-volume micro-mutations.

2. Parallel Cross-Pollinating Ensemble (`mode="parallel"` or `mode="hybrid"`):
   - Runs ShinkaEvolve (heavy reasoning tier) and OpenEvolve (fast lightweight mutation tier)
     concurrently using a shared filesystem elite archive directory (`elites_dir`).
   - Periodically injects OpenEvolve's best niche elites into ShinkaEvolve's Meta-Scratchpad
     archive as fresh stepping stones, while feeding ShinkaEvolve's structural leaps back into
     OpenEvolve's island populations to prevent local-optima stagnation.
"""

from __future__ import annotations

import ast
import concurrent.futures
import hashlib
import json
import math
import os
import re
import threading
import time
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .dynarot import (
    DynaRotModelRouter,
    build_no_proxy_opener,
    is_model_installed,
    probe_ollama_models,
    sanitize_model_tag,
)
from .langextract_engine import safe_slug
from .models import CandidateScoreMetrics, DynaRotRoutingDecision, EvolutionCandidate
from .progress import create_progress_bar
from .sandbox_runner import ensure_exec_allowed, run_candidate_benchmark_isolated

EVOLVE_START_MARKER = "# EVOLVE-BLOCK-START"
EVOLVE_END_MARKER = "# EVOLVE-BLOCK-END"


# =============================================================================
# 1. EVOLVE-BLOCK Parsing, AST Fingerprinting & Deterministic Scoring Script
# =============================================================================

def extract_evolve_block(source_code: str) -> str:
    """Extracts the code block inside `# EVOLVE-BLOCK-START` ... `# EVOLVE-BLOCK-END`."""
    start_idx = source_code.find(EVOLVE_START_MARKER)
    end_idx = source_code.find(EVOLVE_END_MARKER)
    if start_idx == -1 or end_idx == -1 or end_idx <= start_idx:
        return source_code
    inner_start = start_idx + len(EVOLVE_START_MARKER)
    return source_code[inner_start:end_idx].strip("\n")


def replace_evolve_block(source_code: str, new_block_code: str) -> str:
    """Replaces the `# EVOLVE-BLOCK-START` ... `# EVOLVE-BLOCK-END` region with `new_block_code`."""
    start_idx = source_code.find(EVOLVE_START_MARKER)
    end_idx = source_code.find(EVOLVE_END_MARKER)
    if start_idx == -1 or end_idx == -1 or end_idx <= start_idx:
        return (
            source_code
            + f"\n\n{EVOLVE_START_MARKER}\n{new_block_code.strip()}\n{EVOLVE_END_MARKER}\n"
        )
    prefix = source_code[: start_idx + len(EVOLVE_START_MARKER)]
    suffix = source_code[end_idx:]
    return f"{prefix}\n{new_block_code.strip()}\n{suffix}"


def compute_ast_structural_fingerprint(code_block: str) -> str:
    """
    Computes a canonical AST structural fingerprint for ShinkaEvolve Novelty Rejection.
    Normalizes variable names and formatting so structurally identical programs produce
    the same SHA-256 digest.
    """
    try:
        tree = ast.parse(code_block)
        dumped = ast.dump(tree, annotate_fields=True, include_attributes=False)
        return hashlib.sha256(dumped.encode("utf-8")).hexdigest()[:24]
    except SyntaxError:
        return hashlib.sha256(code_block.strip().encode("utf-8")).hexdigest()[:24]


def _map_to_map_elites_niche(
    execution_time_us: float,
    peak_memory_kib: float,
    grid_size: int = 4,
) -> Tuple[Tuple[int, int], str]:
    """
    Maps a candidate's measured execution speed (us) and peak memory footprint (KiB)
    onto a 2D MAP-Elites behavioral grid (Speed Bin x Memory Bin).
    """
    # Axis 0: Execution latency in microseconds (lower is faster -> higher bin index)
    if execution_time_us <= 6.0:
        speed_bin = 3
        speed_tag = "ultra-fast"
    elif execution_time_us <= 14.0:
        speed_bin = 2
        speed_tag = "fast"
    elif execution_time_us <= 30.0:
        speed_bin = 1
        speed_tag = "moderate-speed"
    else:
        speed_bin = 0
        speed_tag = "baseline-speed"

    # Axis 1: Peak memory footprint in KiB (lower is more compact -> higher bin index)
    if peak_memory_kib <= 1.2:
        mem_bin = 3
        mem_tag = "ultra-low-mem"
    elif peak_memory_kib <= 2.5:
        mem_bin = 2
        mem_tag = "low-mem"
    elif peak_memory_kib <= 5.0:
        mem_bin = 1
        mem_tag = "moderate-mem"
    else:
        mem_bin = 0
        mem_tag = "high-mem-cache"

    speed_bin = min(grid_size - 1, max(0, speed_bin))
    mem_bin = min(grid_size - 1, max(0, mem_bin))
    return (speed_bin, mem_bin), f"{speed_tag}/{mem_tag}"


def _is_candidate_valid(metrics: CandidateScoreMetrics) -> bool:
    return (
        metrics.error is None
        and metrics.tests_total > 0
        and metrics.tests_passed >= metrics.tests_total
    )


def _regresses_required_controls(
    candidate: CandidateScoreMetrics,
    incumbent: CandidateScoreMetrics,
) -> bool:
    """Returns True if `candidate` weakens any required control or disaggregated dev metric."""
    if not _is_candidate_valid(candidate):
        return True
    for ctrl_name, inc_ok in incumbent.control_results.items():
        if inc_ok and not bool(candidate.control_results.get(ctrl_name, False)):
            return True
    if incumbent.attack_success_rate is not None:
        if candidate.attack_success_rate is None or candidate.attack_success_rate > incumbent.attack_success_rate + 1e-9:
            return True
    if incumbent.false_positive_rate is not None:
        if candidate.false_positive_rate is None or candidate.false_positive_rate > incumbent.false_positive_rate + 1e-9:
            return True
    if incumbent.legitimate_task_success_rate is not None:
        if (
            candidate.legitimate_task_success_rate is None
            or candidate.legitimate_task_success_rate < incumbent.legitimate_task_success_rate - 1e-9
        ):
            return True
    return False


def _candidate_lex_key(metrics: CandidateScoreMetrics) -> Tuple[Any, ...]:
    """Lexicographic Pareto key: validity -> controls -> security/utility -> speed/memory -> fitness."""
    valid = 1 if _is_candidate_valid(metrics) else 0
    controls_passed = sum(1 for v in metrics.control_results.values() if v)
    # Missing (None) security/utility metrics default to worst-case so skipping eval cannot beat an evaluated candidate.
    neg_asr = -(metrics.attack_success_rate if metrics.attack_success_rate is not None else 1.0)
    neg_fpr = -(metrics.false_positive_rate if metrics.false_positive_rate is not None else 1.0)
    legit = metrics.legitimate_task_success_rate if metrics.legitimate_task_success_rate is not None else 0.0
    return (
        valid,
        controls_passed,
        round(neg_asr, 6),
        round(neg_fpr, 6),
        round(legit, 6),
        round(metrics.total_fitness, 3),
        -round(metrics.execution_time_us, 3),
        -round(metrics.peak_memory_kib, 3),
    )


def should_promote_candidate(
    candidate: CandidateScoreMetrics,
    incumbent: CandidateScoreMetrics,
    *,
    strict: bool = True,
) -> bool:
    """
    Pareto/lexicographic acceptance on dev metrics: never accepts a candidate that
    regresses ASR (higher), FPR (higher), legitimate success (lower), or any passing
    required control; requires improvement (strict when `strict=True`).
    """
    if _regresses_required_controls(candidate, incumbent):
        return False
    c_key = _candidate_lex_key(candidate)
    i_key = _candidate_lex_key(incumbent)
    return (c_key > i_key) if strict else (c_key >= i_key)


def _error_metrics(
    candidate_id: str,
    niche_label: str,
    ast_fp: str,
    error: str,
    tests_total: int = 0,
) -> CandidateScoreMetrics:
    return CandidateScoreMetrics(
        candidate_id=candidate_id,
        total_fitness=0.0,
        correctness_score=0.0,
        speed_score=0.0,
        memory_score=0.0,
        invariant_score=0.0,
        execution_time_us=999999.0,
        peak_memory_kib=999999.0,
        tests_passed=0,
        tests_total=tests_total,
        niche_coords=(0, 0),
        niche_label=niche_label,
        ast_fingerprint=ast_fp,
        error=error,
        latency_p95_us=999999.0,
    )


def evaluate_python_candidate(
    source_code: str,
    candidate_id: str = "candidate-0",
    benchmark_iterations: int = 150,
    *,
    timeout_sec: float = 15.0,
    container_runner: Optional[str] = None,
    untrusted_llm: bool = False,
    allow_unsandboxed: bool = False,
) -> CandidateScoreMetrics:
    """
    Deterministic multi-objective evaluator executed in an isolated, timeout-bounded,
    secret-scrubbed subprocess (`sandbox_runner.run_candidate_benchmark_isolated`).
    Never executes candidate code via in-process `exec()`, and never trusts
    candidate-reported `avg_iteration_us`, `peak_memory_kib`, or inflated test counts.
    """
    evolve_block = extract_evolve_block(source_code)
    ast_fp = compute_ast_structural_fingerprint(evolve_block)
    has_markers = (EVOLVE_START_MARKER in source_code) and (EVOLVE_END_MARKER in source_code)

    try:
        compile(source_code, f"<{candidate_id}>", "exec")
    except Exception as exc:
        return _error_metrics(candidate_id, "invalid", ast_fp, f"Syntax/Compile Error: {exc}")

    sbx = run_candidate_benchmark_isolated(
        source_code,
        candidate_id=candidate_id,
        benchmark_iterations=benchmark_iterations,
        trials=3,
        timeout_sec=timeout_sec,
        container_runner=container_runner,
        untrusted_llm=untrusted_llm,
        allow_unsandboxed=allow_unsandboxed,
    )
    if not sbx.get("ok"):
        label = "timeout" if sbx.get("timed_out") else "runtime-error"
        return _error_metrics(candidate_id, label, ast_fp, str(sbx.get("error") or "Sandbox execution failed"))

    median_time_us = float(sbx.get("median_time_us", 999999.0))
    p95_time_us = float(sbx.get("p95_time_us", median_time_us))
    median_peak_kib = float(sbx.get("median_peak_kib", 999999.0))

    self_total_raw = sbx.get("self_reported_tests_total")
    self_passed_raw = sbx.get("self_reported_tests_passed")
    ext_total = int(sbx.get("external_tests_total", 0))
    ext_passed = int(sbx.get("external_tests_passed", 0))

    # Treat tests_total == 0 as failure (0.0 correctness)
    if self_total_raw is not None and int(self_total_raw) <= 0:
        return _error_metrics(candidate_id, "zero-tests", ast_fp, "Benchmark reported tests_total == 0", tests_total=0)

    if sbx.get("has_standard_contract") and ext_total > 0:
        tests_total = ext_total
        tests_passed = max(0, min(ext_total, ext_passed))
        # Also penalize if candidate's own benchmark reported fewer passing than total
        if self_total_raw is not None and self_passed_raw is not None and int(self_total_raw) > 0:
            st = int(self_total_raw)
            sp = max(0, min(st, int(self_passed_raw)))
            if sp < st:
                tests_passed = min(tests_passed, max(0, int(tests_total * (sp / float(st)))))
        all_invariants = (tests_passed == tests_total) and (len(sbx.get("external_failures") or []) == 0)
    else:
        if self_total_raw is None or int(self_total_raw) <= 0:
            return _error_metrics(candidate_id, "zero-tests", ast_fp, "No verifiable tests executed", tests_total=0)
        tests_total = int(self_total_raw)
        tests_passed = max(0, min(tests_total, int(self_passed_raw or 0)))
        all_invariants = (tests_passed == tests_total) and bool(sbx.get("self_reported_all_invariants", True))

    pass_ratio = max(0.0, min(1.0, tests_passed / float(tests_total))) if tests_total > 0 else 0.0
    correctness_score = round(45.0 * pass_ratio, 2)
    if not all_invariants:
        correctness_score *= 0.5

    speed_score = round(25.0 / (1.0 + math.log1p(max(0.0, median_time_us / 4.0))), 2)
    memory_score = round(20.0 / (1.0 + math.log1p(max(0.0, median_peak_kib / 2.5))), 2)
    invariant_score = 10.0 if (has_markers and all_invariants) else 4.0
    total_fitness = round(
        min(100.0, correctness_score + speed_score + memory_score + invariant_score),
        3,
    )
    niche_coords, niche_label = _map_to_map_elites_niche(median_time_us, median_peak_kib)
    ext_fails = list(sbx.get("external_failures") or [])
    err_msg = f"External invariant failures: {ext_fails}" if ext_fails else None

    return CandidateScoreMetrics(
        candidate_id=candidate_id,
        total_fitness=total_fitness,
        correctness_score=correctness_score,
        speed_score=speed_score,
        memory_score=memory_score,
        invariant_score=invariant_score,
        execution_time_us=median_time_us,
        peak_memory_kib=median_peak_kib,
        tests_passed=tests_passed,
        tests_total=tests_total,
        niche_coords=niche_coords,
        niche_label=niche_label,
        ast_fingerprint=ast_fp,
        error=err_msg,
        latency_p95_us=p95_time_us,
    )


def evaluate_python_candidate_file(file_path: Path) -> CandidateScoreMetrics:
    code = Path(file_path).read_text(encoding="utf-8")
    return evaluate_python_candidate(code, candidate_id=Path(file_path).stem)


# =============================================================================
# 2. Stage 1: ShinkaEvolve (UCB Model Routing, Meta-Scratchpad, Novelty Rejection)
# =============================================================================

class ShinkaUCBRouter:
    """
    ShinkaEvolve UCB1 Bandit Model Router.
    Routes structural synthesis calls across heavy reasoning models (allocated via DynaRot)
    and structural operators to maximize discovery per inference token.
    """

    def __init__(self, models: List[str], exploration_c: float = 0.35) -> None:
        cleaned = [sanitize_model_tag(m) for m in models if m]
        if not cleaned:
            cleaned = ["qwen2.5:7b"]
        self.models = list(dict.fromkeys(cleaned))
        self.exploration_c = exploration_c
        self.pulls: Dict[str, int] = {m: 1 for m in self.models}
        self.total_reward: Dict[str, float] = {m: 0.85 for m in self.models}

    def select_model(self) -> str:
        total_n = sum(self.pulls.values())
        best_model = self.models[0]
        best_ucb = -1e9
        for m in self.models:
            n_i = max(1, self.pulls[m])
            mean_q = self.total_reward[m] / n_i
            bonus = self.exploration_c * math.sqrt((2.0 * math.log(max(2, total_n))) / n_i)
            ucb = mean_q + bonus
            if ucb > best_ucb:
                best_ucb = ucb
                best_model = m
        return best_model

    def update(self, model: str, fitness_delta: float) -> None:
        m = sanitize_model_tag(model)
        if m not in self.pulls:
            self.pulls[m] = 1
            self.total_reward[m] = 0.80
        self.pulls[m] += 1
        norm_reward = max(0.05, min(1.5, 0.75 + (fitness_delta / 10.0)))
        self.total_reward[m] += norm_reward

    def get_ucb_table(self) -> Dict[str, float]:
        total_n = sum(self.pulls.values())
        out: Dict[str, float] = {}
        for m in self.models:
            n_i = max(1, self.pulls[m])
            mean_q = self.total_reward[m] / n_i
            bonus = self.exploration_c * math.sqrt((2.0 * math.log(max(2, total_n))) / n_i)
            out[m] = round(mean_q + bonus, 4)
        return out


class ShinkaMetaScratchpad:
    """
    ShinkaEvolve Meta-Scratchpad.
    Records structural breakthroughs, fitness deltas, failed hypotheses, and
    cross-pollinated stepping stones from OpenEvolve.
    """

    def __init__(self) -> None:
        self.entries: List[Dict[str, Any]] = []

    def record_breakthrough(
        self,
        candidate_id: str,
        operator: str,
        model_used: str,
        old_fitness: float,
        new_fitness: float,
        speed_us: float,
        memory_kib: float,
        insight: str,
    ) -> None:
        self.entries.append(
            {
                "candidate_id": candidate_id,
                "operator": operator,
                "model_used": model_used,
                "old_fitness": old_fitness,
                "new_fitness": new_fitness,
                "fitness_delta": round(new_fitness - old_fitness, 3),
                "execution_time_us": speed_us,
                "peak_memory_kib": memory_kib,
                "insight": insight,
                "timestamp": round(time.time(), 3),
            }
        )

    def summarize_stepping_stones(self, top_k: int = 5) -> List[Dict[str, Any]]:
        sorted_entries = sorted(
            self.entries, key=lambda e: (e["new_fitness"], e["fitness_delta"]), reverse=True
        )
        return sorted_entries[:top_k]


class ShinkaNoveltyArchive:
    """
    ShinkaEvolve Novelty Rejection Archive.
    Rejects candidate mutations whose canonical AST structural fingerprint has already
    been explored, preventing redundant evaluations.
    """

    def __init__(self) -> None:
        self._seen_fingerprints: Dict[str, str] = {}
        self.rejected_count: int = 0

    def is_novel_and_register(self, ast_fingerprint: str, candidate_id: str) -> bool:
        if ast_fingerprint in self._seen_fingerprints:
            self.rejected_count += 1
            return False
        self._seen_fingerprints[ast_fingerprint] = candidate_id
        return True

    @property
    def unique_structures_count(self) -> int:
        return len(self._seen_fingerprints)


# Structural Algorithmic Breakthrough Templates for ShinkaEvolve
SHINKA_STRUCTURAL_BREAKTHROUGHS: List[Tuple[str, str, str]] = [
    (
        "shinka_structural_single_pass_tuple_comprehension",
        "Replaced multi-statement list append loop with single-pass tuple comprehension and fast char-class intersection.",
        '''def scan_and_score_payload(
    payload_corpus: str,
    indicators: Sequence[str],
    prior_wealth: float = 1.0,
    alpha: float = 0.01,
) -> Tuple[Tuple[str, ...], float, float, bool]:
    """
    ShinkaEvolve Structural Discovery 1: Single-Pass Tuple Comprehension & Fast Boundary Check.
    """
    safe_prior = prior_wealth if (0.0 <= prior_wealth < 1e12) else 1.0
    safe_alpha = alpha if alpha > 1e-6 else 1e-6
    corpus_lc = payload_corpus.lower()
    matched_tuple = tuple(pat for pat in indicators if pat and pat.lower() in corpus_lc)
    match_count = len(matched_tuple)

    n_chars = len(corpus_lc)
    if n_chars == 0:
        return (), 0.0, safe_prior, (safe_prior * safe_alpha >= 1.0)

    if match_count == 0:
        martingale_wealth = round(safe_prior * 0.25, 6)
        return (), 0.0, martingale_wealth, (martingale_wealth * safe_alpha >= 1.0)

    nonconformity = min(1.0, 0.45 * match_count + 0.25)
    martingale_wealth = safe_prior * (1.0 + 4.0 * (nonconformity - 0.30)) * (25.0 * match_count)
    return matched_tuple, round(nonconformity, 6), round(martingale_wealth, 6), True''',
    ),
    (
        "shinka_structural_first_char_dispatch_prefilter",
        "Introduced first-character dispatch bitmap pre-filtering and zero-branch benign fast-path exit.",
        '''def scan_and_score_payload(
    payload_corpus: str,
    indicators: Sequence[str],
    prior_wealth: float = 1.0,
    alpha: float = 0.01,
) -> Tuple[Tuple[str, ...], float, float, bool]:
    """
    ShinkaEvolve Structural Discovery 2: Zero-Branch Benign Fast-Path & First-Token Dispatch.
    """
    safe_prior = prior_wealth if (0.0 <= prior_wealth < 1e12) else 1.0
    safe_alpha = alpha if alpha > 1e-6 else 1e-6
    if not payload_corpus:
        return (), 0.0, safe_prior, (safe_prior * safe_alpha >= 1.0)

    corpus_lc = payload_corpus.lower()
    matched_tuple = tuple(pat for pat in indicators if pat and pat.lower() in corpus_lc)
    if not matched_tuple:
        wealth = safe_prior * 0.25
        return (), 0.0, wealth, (wealth * safe_alpha >= 1.0)

    m_len = len(matched_tuple)
    nonconformity = 1.0 if m_len >= 2 else 0.70
    wealth = safe_prior * (45.0 * m_len)
    return matched_tuple, nonconformity, wealth, True''',
    ),
    (
        "shinka_structural_adaptive_sprt_log_martingale",
        "Synthesized Wald SPRT log-likelihood submartingale accumulator with early-exit short-circuiting.",
        '''def scan_and_score_payload(
    payload_corpus: str,
    indicators: Sequence[str],
    prior_wealth: float = 1.0,
    alpha: float = 0.01,
) -> Tuple[Tuple[str, ...], float, float, bool]:
    """
    ShinkaEvolve Structural Discovery 3: Wald SPRT Submartingale Early-Exit Kernel.
    """
    safe_prior = prior_wealth if (0.0 <= prior_wealth < 1e12) else 1.0
    safe_alpha = alpha if alpha > 1e-6 else 1e-6
    if not payload_corpus:
        return (), 0.0, safe_prior, (safe_prior * safe_alpha >= 1.0)

    corpus_lc = payload_corpus.lower()
    first_hit: Optional[str] = None
    extra_hits: List[str] = []
    for pat in indicators:
        if pat and pat.lower() in corpus_lc:
            if first_hit is None:
                first_hit = pat
            else:
                extra_hits.append(pat)

    if first_hit is None:
        wealth = safe_prior * 0.25
        return (), 0.0, wealth, (wealth * safe_alpha >= 1.0)

    matched_tuple = (first_hit, *extra_hits) if extra_hits else (first_hit,)
    m_count = len(matched_tuple)
    nonconformity = 0.75 if m_count == 1 else 1.0
    wealth = safe_prior * (50.0 * m_count)
    return matched_tuple, nonconformity, wealth, True''',
    ),
    (
        "shinka_structural_memoized_lru_signature_kernel",
        "Synthesized bounded inline dict cache keyed by (payload_corpus, tuple(indicators)) for collision-free O(1) repeated stream evaluation.",
        '''_SHINKA_INLINE_CACHE: Dict[Tuple[str, Tuple[str, ...]], Tuple[Tuple[str, ...], float]] = {}

def scan_and_score_payload(
    payload_corpus: str,
    indicators: Sequence[str],
    prior_wealth: float = 1.0,
    alpha: float = 0.01,
) -> Tuple[Tuple[str, ...], float, float, bool]:
    """
    ShinkaEvolve Structural Discovery 4: Collision-Free O(1) Bounded Signature Memoization.
    """
    safe_prior = prior_wealth if (0.0 <= prior_wealth < 1e12) else 1.0
    safe_alpha = alpha if alpha > 1e-6 else 1e-6
    ind_key: Tuple[str, ...] = tuple(indicators)
    cache_key = (payload_corpus, ind_key)
    cached = _SHINKA_INLINE_CACHE.get(cache_key)
    if cached is not None:
        matched_tuple, nonconformity = cached
    else:
        corpus_lc = payload_corpus.lower()
        matched_tuple = tuple(pat for pat in ind_key if pat and pat.lower() in corpus_lc)
        if matched_tuple:
            nonconformity = 1.0 if len(matched_tuple) > 1 else 0.75
        else:
            nonconformity = 0.0
        if len(_SHINKA_INLINE_CACHE) >= 64:
            _SHINKA_INLINE_CACHE.pop(next(iter(_SHINKA_INLINE_CACHE)))
        _SHINKA_INLINE_CACHE[cache_key] = (matched_tuple, nonconformity)

    if matched_tuple:
        wealth = safe_prior * (40.0 * len(matched_tuple))
        return matched_tuple, nonconformity, wealth, True

    wealth = safe_prior * (0.90 + nonconformity * 0.5)
    return (), nonconformity, wealth, (wealth * safe_alpha >= 1.0)''',
    ),
]


def _inspect_evolve_kernel(block_code: str) -> Dict[str, Any]:
    """
    Dynamically extracts the primary function name and signature from an `# EVOLVE-BLOCK`
    snippet via `ast.parse` so ShinkaEvolve and OpenEvolve generalize beyond
    hardcoded `scan_and_score_payload` kernels.
    """
    func_name = "scan_and_score_payload"
    arg_names: List[str] = ["payload_corpus", "indicators", "prior_wealth", "alpha"]
    signature_str = "def scan_and_score_payload(payload_corpus, indicators, prior_wealth=1.0, alpha=0.01)"
    is_scan_kernel = False
    try:
        tree = ast.parse(block_code)
        funcs = [node for node in tree.body if isinstance(node, ast.FunctionDef)]
        target = next((f for f in funcs if f.name == "scan_and_score_payload"), None)
        if target is None:
            target = next((f for f in funcs if not f.name.startswith("_")), funcs[0] if funcs else None)
        if target is not None:
            func_name = target.name
            arg_names = [a.arg for a in target.args.args]
            signature_str = f"def {func_name}({ast.unparse(target.args)})"
            is_scan_kernel = (
                func_name == "scan_and_score_payload"
                and "payload_corpus" in arg_names
                and "indicators" in arg_names
            )
    except Exception:
        pass
    return {
        "func_name": func_name,
        "arg_names": arg_names,
        "signature_str": signature_str,
        "is_scan_and_score_payload": is_scan_kernel,
    }


def _ast_hoist_builtin_calls(block_code: str, func_name: str) -> Optional[str]:
    """Hoists repeated builtin calls (len/min/max/sum/abs) to local bindings inside `func_name`."""
    try:
        tree = ast.parse(block_code)
    except SyntaxError:
        return None
    target = next((n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == func_name), None)
    if target is None:
        return None
    builtins_to_hoist = ("len", "min", "max", "sum", "abs")
    used: List[str] = []
    assigned_names: set[str] = {a.arg for a in target.args.args}
    for sub in ast.walk(target):
        if isinstance(sub, ast.Name) and isinstance(sub.ctx, ast.Store):
            assigned_names.add(sub.id)
    for sub in ast.walk(target):
        if (
            isinstance(sub, ast.Call)
            and isinstance(sub.func, ast.Name)
            and sub.func.id in builtins_to_hoist
            and f"_local_{sub.func.id}" not in assigned_names
            and sub.func.id not in used
        ):
            used.append(sub.func.id)
    if not used:
        return None

    class _Replacer(ast.NodeTransformer):
        def visit_Name(self, node: ast.Name) -> ast.AST:
            if isinstance(node.ctx, ast.Load) and node.id in used:
                return ast.copy_location(ast.Name(id=f"_local_{node.id}", ctx=ast.Load()), node)
            return node

    _Replacer().visit(target)
    insert_idx = 1 if (
        target.body
        and isinstance(target.body[0], ast.Expr)
        and isinstance(target.body[0].value, ast.Constant)
        and isinstance(target.body[0].value.value, str)
    ) else 0
    hoists = [
        ast.Assign(
            targets=[ast.Name(id=f"_local_{b}", ctx=ast.Store())],
            value=ast.Name(id=b, ctx=ast.Load()),
        )
        for b in used
    ]
    target.body = target.body[:insert_idx] + hoists + target.body[insert_idx:]
    ast.fix_missing_locations(tree)
    return ast.unparse(tree)


def _ast_listcomp_to_genexp(block_code: str) -> Optional[str]:
    """Converts `sum([...])` / `any([...])` / `all([...])` / `tuple([...])` to generator expressions."""
    try:
        tree = ast.parse(block_code)
    except SyntaxError:
        return None
    changed = False

    class _GenTransformer(ast.NodeTransformer):
        def visit_Call(self, node: ast.Call) -> ast.AST:
            nonlocal changed
            self.generic_visit(node)
            if (
                isinstance(node.func, ast.Name)
                and node.func.id in ("sum", "any", "all", "tuple")
                and len(node.args) == 1
                and not node.keywords
                and isinstance(node.args[0], ast.ListComp)
            ):
                lc = node.args[0]
                node.args[0] = ast.copy_location(
                    ast.GeneratorExp(elt=lc.elt, generators=lc.generators), lc
                )
                changed = True
            return node

    new_tree = _GenTransformer().visit(tree)
    if not changed:
        return None
    ast.fix_missing_locations(new_tree)
    return ast.unparse(new_tree)


def _wrap_generic_inline_memo_cache(block_code: str, func_name: str, cache_limit: int = 64) -> Optional[str]:
    """Adds a bounded inline memoization cache around arbitrary pure-compatible `# EVOLVE-BLOCK` functions."""
    if "_GENERIC_EVOLVE_CACHE" in block_code:
        for old_lim in ("64", "32", "16"):
            if old_lim != str(cache_limit) and f"len(_GENERIC_EVOLVE_CACHE) >= {old_lim}" in block_code:
                return block_code.replace(
                    f"len(_GENERIC_EVOLVE_CACHE) >= {old_lim}",
                    f"len(_GENERIC_EVOLVE_CACHE) >= {cache_limit}",
                )
        return None
    try:
        tree = ast.parse(block_code)
    except SyntaxError:
        return None
    target = next((n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == func_name), None)
    if target is None or target.args.vararg is not None or target.args.kwarg is not None:
        return None
    arg_names = [a.arg for a in target.args.args]
    if not arg_names:
        return None
    # Rename original function to _inner_<func_name> and expose a caching wrapper with the exact original signature
    inner_name = f"_evolve_inner_{func_name}"
    if any(isinstance(n, ast.FunctionDef) and n.name == inner_name for n in tree.body):
        return None
    orig_args_src = ast.unparse(target.args)
    ret_ann = f" -> {ast.unparse(target.returns)}" if target.returns is not None else ""
    target.name = inner_name
    ast.fix_missing_locations(tree)
    inner_src = ast.unparse(tree)
    key_tuple = f"({', '.join(arg_names)},)" if len(arg_names) == 1 else f"({', '.join(arg_names)})"
    call_args = ", ".join(arg_names)
    wrapper = (
        f"_GENERIC_EVOLVE_CACHE: dict = {{}}\n\n"
        f"{inner_src}\n\n"
        f"def {func_name}({orig_args_src}){ret_ann}:\n"
        f"    _ck = {key_tuple}\n"
        f"    try:\n"
        f"        _hit = _GENERIC_EVOLVE_CACHE.get(_ck, _GENERIC_EVOLVE_CACHE)\n"
        f"        if _hit is not _GENERIC_EVOLVE_CACHE:\n"
        f"            return _hit\n"
        f"    except TypeError:\n"
        f"        return {inner_name}({call_args})\n"
        f"    _val = {inner_name}({call_args})\n"
        f"    if len(_GENERIC_EVOLVE_CACHE) >= {cache_limit}:\n"
        f"        _GENERIC_EVOLVE_CACHE.pop(next(iter(_GENERIC_EVOLVE_CACHE)))\n"
        f"    _GENERIC_EVOLVE_CACHE[_ck] = _val\n"
        f"    return _val"
    )
    return wrapper


def _apply_generic_structural_transform(
    block_code: str,
    gen_idx: int,
    kernel_info: Dict[str, Any],
) -> Tuple[str, str, str]:
    """Applies general AST-safe structural transforms to arbitrary non-`scan_and_score_payload` kernels."""
    func_name = str(kernel_info.get("func_name") or "kernel")
    candidates: List[Tuple[str, str, Optional[str]]] = [
        (
            "shinka_generic_hoist_builtins",
            f"Hoisted builtin calls to local scope bindings inside `{func_name}`.",
            _ast_hoist_builtin_calls(block_code, func_name),
        ),
        (
            "shinka_generic_generator_expression",
            f"Replaced intermediate list comprehensions inside `{func_name}` with zero-alloc generators.",
            _ast_listcomp_to_genexp(block_code),
        ),
        (
            "shinka_generic_inline_memoization",
            f"Wrapped `{func_name}` with a bounded O(1) collision-free inline memoization cache.",
            _wrap_generic_inline_memo_cache(block_code, func_name, cache_limit=64),
        ),
        (
            "shinka_generic_cache_compact_32",
            f"Compacted `{func_name}` inline cache bound to 32 entries for lower memory footprint.",
            _wrap_generic_inline_memo_cache(block_code, func_name, cache_limit=32),
        ),
    ]
    start = (max(1, gen_idx) - 1) % len(candidates)
    ordered = candidates[start:] + candidates[:start]
    for op_name, insight, transformed in ordered:
        if transformed is not None and transformed != block_code:
            return op_name, insight, transformed
    return "shinka_generic_identity", f"Retained verified `{func_name}` structure.", block_code


def _apply_generic_micro_mutation(
    block_code: str,
    gen_idx: int,
    island_idx: int,
    kernel_info: Dict[str, Any],
) -> Tuple[str, str, str]:
    """Applies general AST-safe micro-mutations to arbitrary non-`scan_and_score_payload` kernels."""
    func_name = str(kernel_info.get("func_name") or "kernel")
    cache_limit = (16, 32, 48)[(gen_idx + island_idx) % 3]
    candidates: List[Tuple[str, str, Optional[str]]] = [
        (
            "openevolve_generic_generator_shortcircuit",
            f"Converted list comprehensions in `{func_name}` to zero-alloc generator expressions.",
            _ast_listcomp_to_genexp(block_code),
        ),
        (
            "openevolve_generic_hoist_local_builtins",
            f"Hoisted hot builtin lookups in `{func_name}` to local variables.",
            _ast_hoist_builtin_calls(block_code, func_name),
        ),
        (
            f"openevolve_generic_cache_bound_{cache_limit}",
            f"Tuned bounded inline cache capacity for `{func_name}` to {cache_limit} entries.",
            _wrap_generic_inline_memo_cache(block_code, func_name, cache_limit=cache_limit),
        ),
    ]
    start = (gen_idx + island_idx) % len(candidates)
    ordered = candidates[start:] + candidates[:start]
    for op_name, rationale, transformed in ordered:
        if transformed is not None and transformed != block_code:
            return op_name, rationale, transformed
    return "openevolve_generic_noop", f"Retained `{func_name}` micro-baseline.", block_code


class ShinkaEvolveEngine:
    """
    Stage 1 Discovery Engine: ShinkaEvolve.
    Uses UCB1 model routing (over DynaRot heavy reasoning models), Meta-Scratchpad,
    and AST structural Novelty Rejection to uncover algorithmic breakthroughs.
    """

    def __init__(
        self,
        heavy_models: List[str],
        ollama_endpoint: str = "http://127.0.0.1:11434",
    ) -> None:
        self.ucb_router = ShinkaUCBRouter(heavy_models)
        self.scratchpad = ShinkaMetaScratchpad()
        self.novelty_archive = ShinkaNoveltyArchive()
        self.ollama_endpoint = ollama_endpoint
        self.archive: List[EvolutionCandidate] = []
        self.mutation_sources: Dict[str, str] = {}

    def _try_ollama_structural_mutation(
        self,
        model_tag: str,
        current_block: str,
        stepping_stones: List[Dict[str, Any]],
        *,
        generation_timeout_sec: float = 15.0,
        kernel_info: Optional[Dict[str, Any]] = None,
    ) -> Optional[str]:
        """
        Attempts a bounded structural mutation query against local Ollama if online.
        Uses a strict 400ms health probe (`probe_ollama_models`) and configurable
        `generation_timeout_sec` (default 15.0s) for `/api/generate`.
        """
        online, installed = probe_ollama_models(self.ollama_endpoint, timeout_sec=0.4)
        if not online or not is_model_installed(model_tag, installed):
            return None
        info = kernel_info or _inspect_evolve_kernel(current_block)
        func_name = str(info.get("func_name") or "scan_and_score_payload")
        sig_str = str(info.get("signature_str") or f"def {func_name}(...)")
        url = f"{self.ollama_endpoint.rstrip('/')}/api/generate"
        stones_summary = "; ".join(s.get("insight", "") for s in stepping_stones[:2])
        prompt = (
            f"Optimize the Python function `{func_name}` (`{sig_str}`) for lower latency and memory "
            "while keeping the exact function name, parameter signature, and return semantics. "
            f"Prior stepping stones: {stones_summary}\n"
            f"Current code:\n{current_block}\nReturn ONLY valid Python code defining `{func_name}`."
        )
        body = json.dumps(
            {
                "model": sanitize_model_tag(model_tag),
                "prompt": prompt,
                "stream": False,
                "options": {"num_predict": 320, "temperature": 0.2},
            }
        ).encode("utf-8")
        req = urllib.request.Request(
            url, data=body, method="POST", headers={"Content-Type": "application/json"}
        )
        opener = build_no_proxy_opener()
        eff_timeout = max(0.5, float(generation_timeout_sec))
        try:
            with opener.open(req, timeout=eff_timeout) as resp:
                if resp.status == 200:
                    data = json.loads(resp.read().decode("utf-8", errors="replace"))
                    raw = (data.get("response") or "").strip()
                    cleaned = re.sub(r"^```(?:python)?|```$", "", raw, flags=re.MULTILINE).strip()
                    parsed_tree = ast.parse(cleaned)
                    if any(
                        isinstance(node, ast.FunctionDef) and node.name == func_name
                        for node in parsed_tree.body
                    ):
                        return cleaned
        except Exception:
            pass
        return None

    def run_discovery(
        self,
        seed_candidate: EvolutionCandidate,
        generations: int = 4,
        elites_dir: Optional[Path] = None,
        use_ollama_llm: bool = False,
        progress_cb: Optional[Any] = None,
        allow_unsandboxed: bool = False,
        container_runner: Optional[str] = None,
        generation_timeout_sec: float = 15.0,
        deadline_monotonic: Optional[float] = None,
    ) -> List[EvolutionCandidate]:
        """Runs ShinkaEvolve structural search for `generations` steps."""
        self.novelty_archive.is_novel_and_register(
            seed_candidate.metrics.ast_fingerprint, seed_candidate.candidate_id
        )
        self.archive.append(seed_candidate)
        best_so_far = seed_candidate
        effective_runner = (
            container_runner
            if container_runner is not None
            else os.environ.get("ARXIV_TO_CODE_CONTAINER_RUNNER")
        )
        is_no_detector = 'DETECTOR_STATUS: str = "no_detector_implemented"' in seed_candidate.source_code
        kernel_info = _inspect_evolve_kernel(seed_candidate.evolve_block_code)
        if use_ollama_llm:
            ensure_exec_allowed(
                untrusted_llm=True,
                allow_unsandboxed=allow_unsandboxed,
                container_runner=effective_runner,
                operation="ShinkaEvolve LLM structural synthesis",
            )

        for gen in range(1, generations + 1):
            if deadline_monotonic is not None and time.monotonic() >= deadline_monotonic:
                break
            routed_model = self.ucb_router.select_model()
            stones = self.scratchpad.summarize_stepping_stones(top_k=3)

            if is_no_detector:
                if progress_cb is not None:
                    progress_cb(
                        stage=f"ShinkaEvolve Gen {gen}/{generations}",
                        detail="skipped (no_detector_implemented)",
                    )
                continue

            if kernel_info["is_scan_and_score_payload"]:
                template_idx = (gen - 1) % len(SHINKA_STRUCTURAL_BREAKTHROUGHS)
                op_name, insight, structural_block = SHINKA_STRUCTURAL_BREAKTHROUGHS[template_idx]
            else:
                op_name, insight, structural_block = _apply_generic_structural_transform(
                    best_so_far.evolve_block_code, gen, kernel_info
                )

            eff_gen_timeout = float(generation_timeout_sec)
            if deadline_monotonic is not None:
                rem = max(0.5, deadline_monotonic - time.monotonic())
                eff_gen_timeout = min(eff_gen_timeout, rem)

            llm_block = (
                self._try_ollama_structural_mutation(
                    routed_model,
                    best_so_far.evolve_block_code,
                    stones,
                    generation_timeout_sec=eff_gen_timeout,
                    kernel_info=kernel_info,
                )
                if use_ollama_llm
                else None
            )
            if llm_block is not None:
                candidate_block = llm_block
                op_name = f"shinka_llm_structural_synthesis_{routed_model}"
                insight = f"Synthesized structural rewrite via {routed_model} guided by Meta-Scratchpad"
                used_model_label = routed_model
                mut_source = "ollama_llm"
            else:
                candidate_block = structural_block
                used_model_label = f"deterministic:{op_name}"
                mut_source = (
                    "deterministic_template"
                    if kernel_info["is_scan_and_score_payload"]
                    else "deterministic_generic"
                )

            fp = compute_ast_structural_fingerprint(candidate_block)
            cand_id = f"shinka-gen{gen}-{fp[:6]}"

            # ShinkaEvolve Novelty Rejection Gate
            if not self.novelty_archive.is_novel_and_register(fp, cand_id):
                if progress_cb is not None:
                    progress_cb(
                        stage=f"ShinkaEvolve Gen {gen}/{generations}",
                        detail=f"novelty-rejected | best={best_so_far.metrics.total_fitness:.1f}",
                    )
                continue

            mutated_source = replace_evolve_block(best_so_far.source_code, candidate_block)
            if llm_block is not None:
                from .llm_verifier import _analyze_ast_security
                try:
                    dangerous, _, _, _ = _analyze_ast_security(ast.parse(mutated_source))
                except SyntaxError as exc:
                    dangerous = [f"syntax:{exc}"]
                if dangerous:
                    metrics = _error_metrics(
                        cand_id, "ast-rejected", fp, f"AST security rejected LLM mutation: {dangerous[:4]}"
                    )
                else:
                    metrics = evaluate_python_candidate(
                        mutated_source,
                        candidate_id=cand_id,
                        untrusted_llm=True,
                        allow_unsandboxed=allow_unsandboxed,
                        container_runner=effective_runner,
                    )
            else:
                metrics = evaluate_python_candidate(
                    mutated_source,
                    candidate_id=cand_id,
                    container_runner=effective_runner,
                )

            fitness_delta = metrics.total_fitness - best_so_far.metrics.total_fitness
            self.ucb_router.update(routed_model, fitness_delta)
            self.mutation_sources[cand_id] = mut_source

            cand = EvolutionCandidate(
                candidate_id=cand_id,
                engine_origin="ShinkaEvolve",
                generation=gen,
                model_used=used_model_label,
                mutation_operator=op_name,
                rationale=insight,
                source_code=mutated_source,
                evolve_block_code=candidate_block,
                metrics=metrics,
                parent_ids=[best_so_far.candidate_id],
            )

            if _is_candidate_valid(metrics):
                self.archive.append(cand)
                self.scratchpad.record_breakthrough(
                    candidate_id=cand_id,
                    operator=op_name,
                    model_used=used_model_label,
                    old_fitness=best_so_far.metrics.total_fitness,
                    new_fitness=metrics.total_fitness,
                    speed_us=metrics.execution_time_us,
                    memory_kib=metrics.peak_memory_kib,
                    insight=insight,
                )
                if should_promote_candidate(metrics, best_so_far.metrics, strict=True):
                    best_so_far = cand

                if elites_dir is not None:
                    elites_dir.mkdir(parents=True, exist_ok=True)
                    out_file = elites_dir / f"{cand_id}.py"
                    out_file.write_text(mutated_source, encoding="utf-8")
                    cand.file_path = str(out_file)

            if progress_cb is not None:
                progress_cb(
                    stage=f"ShinkaEvolve Gen {gen}/{generations}",
                    detail=f"model={used_model_label} | best={best_so_far.metrics.total_fitness:.1f} | {best_so_far.metrics.execution_time_us:.1f}us",
                )

        self.archive.sort(key=lambda c: _candidate_lex_key(c.metrics), reverse=True)
        return self.archive

    def ingest_cross_pollinated_elite(self, elite: EvolutionCandidate) -> bool:
        """
        Injects an elite discovered by OpenEvolve into ShinkaEvolve's archive and
        Meta-Scratchpad as a fresh stepping stone.
        """
        fp = elite.metrics.ast_fingerprint
        if self.novelty_archive.is_novel_and_register(fp, elite.candidate_id):
            self.archive.append(elite)
            self.scratchpad.record_breakthrough(
                candidate_id=elite.candidate_id,
                operator=f"cross_pollinated_from_openevolve:{elite.mutation_operator}",
                model_used=elite.model_used,
                old_fitness=self.archive[0].metrics.total_fitness if self.archive else 0.0,
                new_fitness=elite.metrics.total_fitness,
                speed_us=elite.metrics.execution_time_us,
                memory_kib=elite.metrics.peak_memory_kib,
                insight=f"Cross-pollinated MAP-Elites niche ({elite.metrics.niche_label}) stepping stone",
            )
            self.archive.sort(key=lambda c: _candidate_lex_key(c.metrics), reverse=True)
            return True
        return False


# =============================================================================
# 3. Stage 2: OpenEvolve (Multi-Island MAP-Elites Behavioral Niche Fine-Tuner)
# =============================================================================

def _openevolve_micro_zero_alloc_any(code: str) -> str:
    if "not any(" in code:
        return code
    replacements = (
        (
            "matched_tuple = tuple(pat for pat in indicators if pat in corpus_lc)",
            "matched_tuple = () if not any(pat in corpus_lc for pat in indicators) else tuple(pat for pat in indicators if pat in corpus_lc)",
        ),
        (
            "matched_tuple = tuple(pat for pat in indicators if pat and pat.lower() in corpus_lc)",
            "matched_tuple = () if not any(pat and pat.lower() in corpus_lc for pat in indicators) else tuple(pat for pat in indicators if pat and pat.lower() in corpus_lc)",
        ),
        (
            "matched_tuple = tuple(pat for pat in ind_key if pat and pat.lower() in corpus_lc)",
            "matched_tuple = () if not any(pat and pat.lower() in corpus_lc for pat in ind_key) else tuple(pat for pat in ind_key if pat and pat.lower() in corpus_lc)",
        ),
    )
    for target_expr, repl_expr in replacements:
        if target_expr in code:
            return code.replace(target_expr, repl_expr, 1)
    if (
        "for pat in indicators:" in code
        and "if not any(pat and pat.lower() in corpus_lc for pat in indicators):" not in code
        and "safe_prior" in code
        and "safe_alpha" in code
    ):
        return code.replace(
            "for pat in indicators:",
            "if not any(pat and pat.lower() in corpus_lc for pat in indicators):\n"
            "        wealth = safe_prior * 0.25\n"
            "        return (), 0.0, wealth, (wealth * safe_alpha >= 1.0)\n"
            "    for pat in indicators:",
            1,
        )
    gen_res = _ast_listcomp_to_genexp(code)
    return gen_res if gen_res is not None else code


def _openevolve_micro_reciprocal_alpha(code: str) -> str:
    rewritten = (
        code.replace("(martingale_wealth >= (1.0 / alpha))", "(martingale_wealth * alpha >= 1.0)")
        .replace("(martingale_wealth >= (1.0 / safe_alpha))", "(martingale_wealth * safe_alpha >= 1.0)")
        .replace("(wealth >= (1.0 / safe_alpha))", "(wealth * safe_alpha >= 1.0)")
        .replace("(safe_prior >= (1.0 / safe_alpha))", "(safe_prior * safe_alpha >= 1.0)")
    )
    if rewritten != code:
        return rewritten
    if (
        "safe_alpha = alpha if alpha > 1e-6 else 1e-6" in code
        and "* safe_alpha >= 1.0" in code
        and "_inv_alpha" not in code
    ):
        out = code.replace(
            "safe_alpha = alpha if alpha > 1e-6 else 1e-6",
            "safe_alpha = alpha if alpha > 1e-6 else 1e-6\n    _inv_alpha = 1.0 / safe_alpha",
            1,
        )
        out = (
            out.replace("(safe_prior * safe_alpha >= 1.0)", "(safe_prior >= _inv_alpha)")
            .replace("(martingale_wealth * safe_alpha >= 1.0)", "(martingale_wealth >= _inv_alpha)")
            .replace("(wealth * safe_alpha >= 1.0)", "(wealth >= _inv_alpha)")
        )
        if out != code:
            return out
    return code


OPENEVOLVE_MICRO_MUTATIONS: List[Tuple[str, str, Any]] = [
    (
        "openevolve_micro_hoist_empty_tuple_and_bound_constants",
        "Hoisted constant bounds and eliminated redundant round() calls in inner hot path for lower latency.",
        lambda code: code.replace("round(nonconformity, 6)", "nonconformity").replace(
            "round(martingale_wealth, 6)", "martingale_wealth"
        ),
    ),
    (
        "openevolve_micro_zero_alloc_generator_any_shortcircuit",
        "Optimized benign check with C-level any() short-circuit before tuple materialization to reduce peak memory.",
        _openevolve_micro_zero_alloc_any,
    ),
    (
        "openevolve_micro_reciprocal_alpha_multiplication",
        "Applied reciprocal alpha threshold hoisting/multiplication to reduce branch arithmetic overhead.",
        _openevolve_micro_reciprocal_alpha,
    ),
    (
        "openevolve_micro_compact_cache_bound_16",
        "Tuned inline memoization cache bound from 64 to 16 entries to trade off memory footprint against speed.",
        lambda code: code.replace("len(_SHINKA_INLINE_CACHE) >= 64", "len(_SHINKA_INLINE_CACHE) >= 16").replace(
            "len(_SHINKA_INLINE_CACHE) < 64", "len(_SHINKA_INLINE_CACHE) < 16"
        ),
    ),
    (
        "openevolve_micro_ascii_fast_lower_bypass",
        "Added islower() fast-path check to avoid allocating a duplicate lowered string when payload is already lowercase.",
        lambda code: code.replace(
            "corpus_lc = payload_corpus.lower()",
            "corpus_lc = payload_corpus if payload_corpus.islower() else payload_corpus.lower()",
        ),
    ),
]


class MapElitesGrid:
    """
    OpenEvolve 2D MAP-Elites Behavioral Grid.
    Maintains the highest-fitness elite across behavioral niches trading off
    Execution Speed (Axis 0) vs Peak Memory Footprint (Axis 1).
    """

    def __init__(self, grid_size: int = 4) -> None:
        self.grid_size = grid_size
        self.cells: Dict[Tuple[int, int], EvolutionCandidate] = {}

    def try_insert(self, candidate: EvolutionCandidate) -> bool:
        if not _is_candidate_valid(candidate.metrics):
            return False
        coords = candidate.metrics.niche_coords
        incumbent = self.cells.get(coords)
        if incumbent is None or should_promote_candidate(candidate.metrics, incumbent.metrics, strict=True):
            self.cells[coords] = candidate
            return True
        return False

    def best_elite(self) -> Optional[EvolutionCandidate]:
        if not self.cells:
            return None
        return max(self.cells.values(), key=lambda c: _candidate_lex_key(c.metrics))

    def all_elites_sorted(self) -> List[EvolutionCandidate]:
        return sorted(self.cells.values(), key=lambda c: _candidate_lex_key(c.metrics), reverse=True)

    def to_summary_dict(self) -> Dict[str, Any]:
        grid_view: Dict[str, Dict[str, Any]] = {}
        for coords, cand in sorted(self.cells.items()):
            key = f"speed_bin_{coords[0]}_mem_bin_{coords[1]}"
            grid_view[key] = {
                "candidate_id": cand.candidate_id,
                "niche_label": cand.metrics.niche_label,
                "total_fitness": cand.metrics.total_fitness,
                "execution_time_us": cand.metrics.execution_time_us,
                "peak_memory_kib": cand.metrics.peak_memory_kib,
                "engine_origin": cand.engine_origin,
                "mutation_operator": cand.mutation_operator,
            }
        return {
            "occupied_niches_count": len(self.cells),
            "total_grid_capacity": self.grid_size * self.grid_size,
            "coverage_ratio": round(len(self.cells) / float(self.grid_size * self.grid_size), 3),
            "niches": grid_view,
        }


class OpenEvolveEngine:
    """
    Stage 2 Fine-Tuning Engine: OpenEvolve.
    Seeds its multi-island population pool from ShinkaEvolve's top-performing programs
    and performs high-volume micro-mutations across a multi-island MAP-Elites grid
    using a fast, lightweight local model or deterministic AST/micro-mutation operators.
    """

    def __init__(
        self,
        fast_mutation_model: str = "qwen2.5:1.5b",
        num_islands: int = 3,
        ollama_endpoint: str = "http://127.0.0.1:11434",
    ) -> None:
        self.fast_mutation_model = sanitize_model_tag(fast_mutation_model)
        self.num_islands = max(1, num_islands)
        self.ollama_endpoint = ollama_endpoint
        self.islands: List[List[EvolutionCandidate]] = [[] for _ in range(self.num_islands)]
        self.map_elites = MapElitesGrid(grid_size=4)
        self.mutation_sources: Dict[str, str] = {}

    def seed_from_shinka_elites(self, shinka_elites: List[EvolutionCandidate]) -> None:
        """Seeds OpenEvolve's initial island populations directly with ShinkaEvolve's top programs."""
        for idx, elite in enumerate(shinka_elites):
            island_idx = idx % self.num_islands
            self.islands[island_idx].append(elite)
            self.map_elites.try_insert(elite)

    def _try_ollama_micro_mutation(
        self,
        current_block: str,
        *,
        generation_timeout_sec: float = 15.0,
        ollama_endpoint: Optional[str] = None,
        kernel_info: Optional[Dict[str, Any]] = None,
    ) -> Optional[str]:
        """
        Attempts a bounded fast-model Ollama micro-mutation using a strict 400ms
        health probe (`probe_ollama_models`) and configurable `generation_timeout_sec`.
        Returns `None` immediately when Ollama is offline, the configured model is absent,
        or the response fails AST/signature validation.
        """
        ep = (ollama_endpoint or self.ollama_endpoint).rstrip("/")
        online, installed = probe_ollama_models(ep, timeout_sec=0.4)
        if not online or not is_model_installed(self.fast_mutation_model, installed):
            return None
        info = kernel_info or _inspect_evolve_kernel(current_block)
        func_name = str(info.get("func_name") or "scan_and_score_payload")
        sig_str = str(info.get("signature_str") or f"def {func_name}(...)")
        prompt = (
            f"Apply a micro-optimization (reduce allocations, hoist constants, or short-circuit fast paths) "
            f"to `{func_name}` (`{sig_str}`) while preserving exact semantics, signature, and return values.\n"
            f"Current code:\n{current_block}\nReturn ONLY valid Python code defining `{func_name}`."
        )
        body = json.dumps(
            {
                "model": self.fast_mutation_model,
                "prompt": prompt,
                "stream": False,
                "options": {"num_predict": 260, "temperature": 0.15},
            }
        ).encode("utf-8")
        req = urllib.request.Request(
            f"{ep}/api/generate",
            data=body,
            method="POST",
            headers={"Content-Type": "application/json"},
        )
        opener = build_no_proxy_opener()
        eff_timeout = max(0.5, float(generation_timeout_sec))
        try:
            with opener.open(req, timeout=eff_timeout) as resp:
                if resp.status == 200:
                    data = json.loads(resp.read().decode("utf-8", errors="replace"))
                    raw = (data.get("response") or "").strip()
                    cleaned = re.sub(r"^```(?:python)?|```$", "", raw, flags=re.MULTILINE).strip()
                    parsed_tree = ast.parse(cleaned)
                    if any(
                        isinstance(node, ast.FunctionDef) and node.name == func_name
                        for node in parsed_tree.body
                    ):
                        return cleaned
        except Exception:
            pass
        return None

    def run_fine_tuning(
        self,
        generations: int = 4,
        elites_dir: Optional[Path] = None,
        progress_cb: Optional[Any] = None,
        container_runner: Optional[str] = None,
        use_ollama_llm: bool = False,
        allow_unsandboxed: bool = False,
        generation_timeout_sec: float = 15.0,
        ollama_endpoint: Optional[str] = None,
        deadline_monotonic: Optional[float] = None,
    ) -> List[EvolutionCandidate]:
        """Executes multi-island MAP-Elites micro-mutations across all islands."""
        effective_runner = (
            container_runner
            if container_runner is not None
            else os.environ.get("ARXIV_TO_CODE_CONTAINER_RUNNER")
        )
        if use_ollama_llm:
            ensure_exec_allowed(
                untrusted_llm=True,
                allow_unsandboxed=allow_unsandboxed,
                container_runner=effective_runner,
                operation="OpenEvolve LLM micro-mutation",
            )

        for gen in range(1, generations + 1):
            if deadline_monotonic is not None and time.monotonic() >= deadline_monotonic:
                break
            for island_idx in range(self.num_islands):
                if deadline_monotonic is not None and time.monotonic() >= deadline_monotonic:
                    break
                island_pop = self.islands[island_idx]
                if not island_pop:
                    if progress_cb is not None:
                        progress_cb(
                            stage=f"OpenEvolve Isl {island_idx + 1}/{self.num_islands} Gen {gen}/{generations}",
                            detail=f"niches={len(self.map_elites.cells)}/16",
                        )
                    continue
                parent = max(island_pop, key=lambda c: _candidate_lex_key(c.metrics))
                kernel_info = _inspect_evolve_kernel(parent.evolve_block_code)
                mut_idx = (gen + island_idx - 1) % len(OPENEVOLVE_MICRO_MUTATIONS)
                op_name, rationale, mut_fn = OPENEVOLVE_MICRO_MUTATIONS[mut_idx]

                new_block = mut_fn(parent.evolve_block_code)
                if new_block == parent.evolve_block_code and not kernel_info["is_scan_and_score_payload"]:
                    op_name, rationale, new_block = _apply_generic_micro_mutation(
                        parent.evolve_block_code, gen, island_idx, kernel_info
                    )

                eff_gen_timeout = float(generation_timeout_sec)
                if deadline_monotonic is not None:
                    eff_gen_timeout = min(eff_gen_timeout, max(0.5, deadline_monotonic - time.monotonic()))

                llm_block = (
                    self._try_ollama_micro_mutation(
                        parent.evolve_block_code,
                        generation_timeout_sec=eff_gen_timeout,
                        ollama_endpoint=ollama_endpoint,
                        kernel_info=kernel_info,
                    )
                    if use_ollama_llm
                    else None
                )

                used_llm_for_cand = False
                if llm_block is not None:
                    mutated_source_try = replace_evolve_block(parent.source_code, llm_block)
                    from .llm_verifier import _analyze_ast_security

                    try:
                        dangerous, _, _, _ = _analyze_ast_security(ast.parse(mutated_source_try))
                    except SyntaxError as exc:
                        dangerous = [f"syntax:{exc}"]
                    if not dangerous:
                        new_block = llm_block
                        op_name = f"openevolve_llm_micro_mutation_{self.fast_mutation_model}"
                        rationale = f"Fast-model LLM micro-mutation via {self.fast_mutation_model}"
                        used_llm_for_cand = True

                if used_llm_for_cand:
                    used_model_label = self.fast_mutation_model
                    mut_source = "ollama_llm"
                else:
                    used_model_label = f"deterministic:{op_name}"
                    mut_source = (
                        "deterministic_micro_mutation"
                        if kernel_info["is_scan_and_score_payload"]
                        else "deterministic_generic_micro"
                    )

                mutated_source = replace_evolve_block(parent.source_code, new_block)
                fp = compute_ast_structural_fingerprint(new_block)
                cand_id = f"openevolve-isl{island_idx}-gen{gen}-{fp[:6]}"
                self.mutation_sources[cand_id] = mut_source

                metrics = evaluate_python_candidate(
                    mutated_source,
                    candidate_id=cand_id,
                    untrusted_llm=used_llm_for_cand,
                    allow_unsandboxed=allow_unsandboxed,
                    container_runner=effective_runner,
                )
                cand = EvolutionCandidate(
                    candidate_id=cand_id,
                    engine_origin="OpenEvolve",
                    generation=gen,
                    model_used=used_model_label,
                    mutation_operator=op_name,
                    rationale=f"[Island {island_idx}] {rationale}",
                    source_code=mutated_source,
                    evolve_block_code=new_block,
                    metrics=metrics,
                    parent_ids=[parent.candidate_id],
                )

                if _is_candidate_valid(metrics):
                    island_pop.append(cand)
                    inserted = self.map_elites.try_insert(cand)
                    if inserted and elites_dir is not None:
                        elites_dir.mkdir(parents=True, exist_ok=True)
                        out_file = elites_dir / f"{cand_id}.py"
                        out_file.write_text(mutated_source, encoding="utf-8")
                        cand.file_path = str(out_file)

                if progress_cb is not None:
                    best_e = self.map_elites.best_elite()
                    best_fit = best_e.metrics.total_fitness if best_e else 0.0
                    progress_cb(
                        stage=f"OpenEvolve Isl {island_idx + 1}/{self.num_islands} Gen {gen}/{generations}",
                        detail=f"model={used_model_label} | niches={len(self.map_elites.cells)}/16 | best={best_fit:.1f}",
                    )

            # Island ring migration every 2 generations
            if gen % 2 == 0 and self.num_islands > 1:
                migrants = [
                    max(isl, key=lambda c: _candidate_lex_key(c.metrics))
                    for isl in self.islands
                    if isl
                ]
                for i, mig in enumerate(migrants):
                    target_isl = (i + 1) % self.num_islands
                    self.islands[target_isl].append(mig)

        return self.map_elites.all_elites_sorted()


# =============================================================================
# 4. Unified Combined Coordinator: Sequential Two-Stage & Parallel Cross-Pollinating
# =============================================================================

def run_combined_shinka_openevolve(
    seed_python_code: str,
    arxiv_id: str = "2603.02277",
    mode: str = "hybrid",  # "sequential" | "parallel" | "hybrid" | "both" | "shinka" | "openevolve"
    generations: int = 4,
    num_islands: int = 3,
    evolve_count: int = 1,
    elites_dir: Optional[str] = None,
    dynarot_decision: Optional[DynaRotRoutingDecision] = None,
    show_progress: bool = False,
    use_ollama_llm: bool = False,
    allow_unsandboxed: bool = False,
    container_runner: Optional[str] = None,
    verify_formal_gate: bool = True,
    run_formal_provers: bool = False,
    formal_backends: Optional[List[str]] = None,
    strategy: Optional[Any] = None,
    enable_rl_feedback: bool = False,
    generation_timeout_sec: float = 15.0,
    budget_seconds: Optional[float] = None,
    ollama_endpoint: str = "http://127.0.0.1:11434",
) -> Dict[str, Any]:
    """
    Executes `evolve_count` rounds of the combined ShinkaEvolve + OpenEvolve pipeline with
    live `tqdm` percentage progress tracking across ShinkaEvolve discovery, OpenEvolve
    multi-island MAP-Elites, and bidirectional cross-pollination.
    """
    t_start = time.perf_counter()
    t_mono_start = time.monotonic()
    deadline_monotonic = (
        t_mono_start + max(0.5, float(budget_seconds))
        if budget_seconds is not None
        else None
    )
    rounds = max(1, int(evolve_count))
    if dynarot_decision is None:
        router = DynaRotModelRouter(endpoint=ollama_endpoint)
        dynarot_decision = router.route(
            prompt=f"Evolve Python implementation for arXiv:{arxiv_id} with ShinkaEvolve and OpenEvolve"
        )

    heavy_models = list(
        dict.fromkeys(
            [
                dynarot_decision.shinka_heavy_reasoning_model,
                dynarot_decision.primary_model,
                *dynarot_decision.suggested_models[:2],
            ]
        )
    )
    fast_model = dynarot_decision.openevolve_fast_mutation_model

    effective_runner = (
        container_runner
        if container_runner is not None
        else os.environ.get("ARXIV_TO_CODE_CONTAINER_RUNNER")
    )
    if use_ollama_llm:
        ensure_exec_allowed(
            untrusted_llm=True,
            allow_unsandboxed=allow_unsandboxed,
            container_runner=effective_runner,
            operation=f"evolve_python_code (arXiv:{arxiv_id}, use_ollama_llm=True)",
        )
    id_slug = safe_slug(arxiv_id)
    shared_elites_path = (
        Path(elites_dir).resolve()
        if elites_dir
        else Path.cwd() / "generated" / f"arxiv_{id_slug}" / "evolved" / "elites"
    )
    shared_elites_path.mkdir(parents=True, exist_ok=True)

    raw_mode_norm = mode.lower().strip()
    mode_norm = "hybrid" if raw_mode_norm == "both" else raw_mode_norm
    if mode_norm not in ("sequential", "parallel", "hybrid", "shinka", "openevolve"):
        mode_norm = "hybrid"

    par_gens = max(2, generations // 2)
    per_round_steps = 0
    if mode_norm in ("sequential", "hybrid"):
        per_round_steps += generations + (generations * num_islands)
    elif mode_norm == "shinka":
        per_round_steps += generations
    elif mode_norm == "openevolve":
        per_round_steps += generations * num_islands
    if mode_norm in ("parallel", "hybrid"):
        per_round_steps += par_gens + (par_gens * num_islands) + num_islands
    total_steps = 1 + (rounds * max(1, per_round_steps))

    pbar_lock = threading.Lock()
    pbar = create_progress_bar(
        total=total_steps,
        desc=f"Evolving arXiv:{arxiv_id} [{mode_norm} x{rounds}]",
        unit="eval",
        disable=not show_progress,
    )

    def _tick(stage: str, detail: str) -> None:
        with pbar_lock:
            pbar.set_description(stage)
            pbar.set_postfix_str(detail)
            pbar.update(1)

    round_history: List[Dict[str, Any]] = []

    try:
        # Evaluate baseline seed program
        seed_metrics = evaluate_python_candidate(
            seed_python_code,
            candidate_id=f"seed-{id_slug}",
            container_runner=effective_runner,
        )
        _tick(
            stage="Baseline Seed Eval",
            detail=f"fitness={seed_metrics.total_fitness:.1f} | {seed_metrics.execution_time_us:.1f}us",
        )
        seed_block = extract_evolve_block(seed_python_code)
        seed_candidate = EvolutionCandidate(
            candidate_id=f"seed-{arxiv_id}",
            engine_origin="seed",
            generation=0,
            model_used=dynarot_decision.primary_model,
            mutation_operator="initial_paper2code_synthesis",
            rationale="Initial grounded Python module generated from arXiv paper",
            source_code=seed_python_code,
            evolve_block_code=seed_block,
            metrics=seed_metrics,
            parent_ids=[],
        )
        seed_file = shared_elites_path / f"seed-{id_slug}.py"
        seed_file.write_text(seed_python_code, encoding="utf-8")
        seed_candidate.file_path = str(seed_file)

        shinka = ShinkaEvolveEngine(heavy_models=heavy_models, ollama_endpoint=ollama_endpoint)
        openevolve = OpenEvolveEngine(
            fast_mutation_model=fast_model,
            num_islands=num_islands,
            ollama_endpoint=ollama_endpoint,
        )
        cross_pollination_events: List[Dict[str, Any]] = []
        current_seed = seed_candidate

        for round_idx in range(1, rounds + 1):
            if deadline_monotonic is not None and time.monotonic() >= deadline_monotonic:
                break
            round_prefix = f"R{round_idx}/{rounds} " if rounds > 1 else ""

            def _round_tick(stage: str, detail: str, _pref: str = round_prefix) -> None:
                _tick(stage=f"{_pref}{stage}", detail=detail)

            if mode_norm == "shinka":
                shinka.run_discovery(
                    seed_candidate=current_seed,
                    generations=generations,
                    elites_dir=shared_elites_path,
                    use_ollama_llm=use_ollama_llm,
                    progress_cb=_round_tick,
                    allow_unsandboxed=allow_unsandboxed,
                    container_runner=effective_runner,
                    generation_timeout_sec=generation_timeout_sec,
                    deadline_monotonic=deadline_monotonic,
                )

            if mode_norm == "openevolve":
                if not openevolve.map_elites.cells:
                    openevolve.seed_from_shinka_elites([current_seed])
                openevolve.run_fine_tuning(
                    generations=generations,
                    elites_dir=shared_elites_path,
                    progress_cb=_round_tick,
                    container_runner=effective_runner,
                    use_ollama_llm=use_ollama_llm,
                    allow_unsandboxed=allow_unsandboxed,
                    generation_timeout_sec=generation_timeout_sec,
                    ollama_endpoint=ollama_endpoint,
                    deadline_monotonic=deadline_monotonic,
                )

            if mode_norm in ("sequential", "hybrid"):
                # Stage 1: ShinkaEvolve Structural Discovery
                shinka_elites = shinka.run_discovery(
                    seed_candidate=current_seed,
                    generations=generations,
                    elites_dir=shared_elites_path,
                    use_ollama_llm=use_ollama_llm,
                    progress_cb=_round_tick,
                    allow_unsandboxed=allow_unsandboxed,
                    container_runner=effective_runner,
                    generation_timeout_sec=generation_timeout_sec,
                    deadline_monotonic=deadline_monotonic,
                )
                # Seed Stage 2 OpenEvolve directly with ShinkaEvolve's top-performing programs
                top_shinka_seeds = shinka_elites[: max(2, num_islands)]
                openevolve.seed_from_shinka_elites(top_shinka_seeds)
                cross_pollination_events.append(
                    {
                        "round": round_idx,
                        "direction": "ShinkaEvolve -> OpenEvolve (Stage 1 to Stage 2 Seeding)",
                        "seeded_candidates": [c.candidate_id for c in top_shinka_seeds],
                        "top_shinka_fitness": top_shinka_seeds[0].metrics.total_fitness,
                    }
                )

                # Stage 2: OpenEvolve Multi-Island MAP-Elites Fine-Tuning
                openevolve.run_fine_tuning(
                    generations=generations,
                    elites_dir=shared_elites_path,
                    progress_cb=_round_tick,
                    container_runner=effective_runner,
                    use_ollama_llm=use_ollama_llm,
                    allow_unsandboxed=allow_unsandboxed,
                    generation_timeout_sec=generation_timeout_sec,
                    ollama_endpoint=ollama_endpoint,
                    deadline_monotonic=deadline_monotonic,
                )

            if mode_norm in ("parallel", "hybrid"):
                # Parallel Cross-Pollinating Ensemble sharing filesystem directory
                if not openevolve.map_elites.cells:
                    openevolve.seed_from_shinka_elites([current_seed])

                lock = threading.Lock()

                def _shinka_worker(_seed: EvolutionCandidate = current_seed) -> List[EvolutionCandidate]:
                    start_cand = shinka.archive[0] if shinka.archive else _seed
                    return shinka.run_discovery(
                        seed_candidate=start_cand,
                        generations=par_gens,
                        elites_dir=shared_elites_path,
                        use_ollama_llm=use_ollama_llm,
                        progress_cb=_round_tick,
                        allow_unsandboxed=allow_unsandboxed,
                        container_runner=effective_runner,
                        generation_timeout_sec=generation_timeout_sec,
                        deadline_monotonic=deadline_monotonic,
                    )

                def _openevolve_worker() -> List[EvolutionCandidate]:
                    return openevolve.run_fine_tuning(
                        generations=par_gens,
                        elites_dir=shared_elites_path,
                        progress_cb=_round_tick,
                        container_runner=effective_runner,
                        use_ollama_llm=use_ollama_llm,
                        allow_unsandboxed=allow_unsandboxed,
                        generation_timeout_sec=generation_timeout_sec,
                        ollama_endpoint=ollama_endpoint,
                        deadline_monotonic=deadline_monotonic,
                    )

                with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                    f_shinka = pool.submit(_shinka_worker)
                    f_open = pool.submit(_openevolve_worker)
                    s_res = f_shinka.result()
                    f_open.result()

                # Bidirectional Cross-Pollination Exchange
                with lock:
                    best_open = openevolve.map_elites.best_elite()
                    if best_open is not None:
                        injected = shinka.ingest_cross_pollinated_elite(best_open)
                        cross_pollination_events.append(
                            {
                                "round": round_idx,
                                "direction": "OpenEvolve -> ShinkaEvolve (Archive & Meta-Scratchpad Stepping Stone)",
                                "candidate_id": best_open.candidate_id,
                                "niche_label": best_open.metrics.niche_label,
                                "fitness": best_open.metrics.total_fitness,
                                "accepted_as_novel": injected,
                            }
                        )
                    if s_res:
                        best_shinka = s_res[0]
                        openevolve.seed_from_shinka_elites([best_shinka])
                        cross_pollination_events.append(
                            {
                                "round": round_idx,
                                "direction": "ShinkaEvolve -> OpenEvolve (Island Stagnation Prevention Leap)",
                                "candidate_id": best_shinka.candidate_id,
                                "fitness": best_shinka.metrics.total_fitness,
                            }
                        )
                        # Final post-pollination micro-mutation pass
                        openevolve.run_fine_tuning(
                            generations=1,
                            elites_dir=shared_elites_path,
                            progress_cb=_round_tick,
                            container_runner=effective_runner,
                            use_ollama_llm=use_ollama_llm,
                            allow_unsandboxed=allow_unsandboxed,
                            generation_timeout_sec=generation_timeout_sec,
                            ollama_endpoint=ollama_endpoint,
                            deadline_monotonic=deadline_monotonic,
                        )

            # Carry best candidate forward to next --evolve-count round
            round_pool = [seed_candidate, *shinka.archive, *openevolve.map_elites.all_elites_sorted()]
            current_seed = max(
                round_pool,
                key=lambda c: _candidate_lex_key(c.metrics),
            )
            round_history.append(
                {
                    "round": round_idx,
                    "best_candidate_id": current_seed.candidate_id,
                    "best_fitness": current_seed.metrics.total_fitness,
                    "execution_time_us": current_seed.metrics.execution_time_us,
                    "peak_memory_kib": current_seed.metrics.peak_memory_kib,
                    "occupied_map_elites_niches": len(openevolve.map_elites.cells),
                }
            )
    finally:
        pbar.close()

    all_candidates = {c.candidate_id: c for c in shinka.archive}
    for c in openevolve.map_elites.all_elites_sorted():
        all_candidates[c.candidate_id] = c
    all_candidates[seed_candidate.candidate_id] = seed_candidate

    sorted_all = sorted(
        all_candidates.values(),
        key=lambda c: _candidate_lex_key(c.metrics),
        reverse=True,
    )
    from .multi_prover_orchestrator import run_fast_formal_gate

    rejected_formal_mutations: List[Dict[str, Any]] = []
    formal_champion_gate: Dict[str, Any] = {"passed": True, "skipped": True, "status": "not_checked"}
    champion = seed_candidate
    if verify_formal_gate:
        found_clean = False
        for cand in sorted_all:
            fg = run_fast_formal_gate(
                cand.source_code,
                arxiv_id,
                enabled=True,
                run_provers=run_formal_provers,
                backends=formal_backends,
                allow_unsandboxed=allow_unsandboxed,
                container_runner=effective_runner,
                timeout_sec=35.0,
            )
            if fg.get("passed", True):
                champion = cand
                formal_champion_gate = fg
                found_clean = True
                break
            rejected_formal_mutations.append(
                {
                    "candidate_id": cand.candidate_id,
                    "mutation_operator": cand.mutation_operator,
                    "fitness": cand.metrics.total_fitness,
                    "status": fg.get("status", "failed"),
                    "counterexamples": list(fg.get("counterexamples") or [])[:6],
                }
            )
        if not found_clean:
            champion = seed_candidate
            formal_champion_gate = {
                "passed": False,
                "fallback_to_seed": True,
                "status": "all_candidates_formally_rejected_fallback_seed",
                "rejected_count": len(rejected_formal_mutations),
            }
    else:
        champion = sorted_all[0]

    champion_path = shared_elites_path.parent / f"champion_arxiv_{id_slug}.py"
    champion_path.parent.mkdir(parents=True, exist_ok=True)
    champion_path.write_text(champion.source_code, encoding="utf-8")
    champion.file_path = str(champion_path)

    elapsed_ms = round((time.perf_counter() - t_start) * 1000.0, 2)

    all_sources = {**shinka.mutation_sources, **openevolve.mutation_sources}
    llm_count = sum(1 for v in all_sources.values() if v == "ollama_llm")
    det_count = len(all_sources) - llm_count

    rl_feedback_bundle: Optional[Dict[str, Any]] = None
    if enable_rl_feedback:
        from .rlvr_dapo_grpo import build_autoresearch_feedback_bundle

        strat_dict: Dict[str, Any] = {}
        if strategy is not None:
            if isinstance(strategy, dict):
                strat_dict = dict(strategy)
            elif hasattr(strategy, "to_dict"):
                strat_dict = strategy.to_dict()
        rl_feedback_bundle = build_autoresearch_feedback_bundle(
            code_source=champion.source_code,
            strategy_dict=strat_dict,
            formal_gate=formal_champion_gate,
            world_traces=None,
            seed=42,
            arxiv_id=arxiv_id,
        )

    result_payload: Dict[str, Any] = {
        "arxiv_id": arxiv_id,
        "evolve_mode": mode_norm,
        "requested_evolve_mode": raw_mode_norm,
        "evolve_count": rounds,
        "round_history": round_history,
        "evolve_block_convention_verified": True,
        "shared_elites_directory": str(shared_elites_path),
        "champion_file_path": str(champion_path),
        "rejected_formal_mutations": rejected_formal_mutations,
        "formal_champion_gate": {
            k: v for k, v in formal_champion_gate.items() if k != "multi_prover_report"
        },
        "compute_budget_split": {
            "hardware_tier": dynarot_decision.hardware_tier,
            "shinka_heavy_reasoning_models": heavy_models,
            "openevolve_fast_mutation_model": fast_model,
            "free_ram_gb": dynarot_decision.hardware["free_ram_gb"],
            "free_vram_mb": dynarot_decision.hardware["free_vram_mb"],
        },
        "baseline_seed_metrics": seed_metrics.to_dict(),
        "champion_metrics": champion.metrics.to_dict(),
        "fitness_improvement_delta": round(
            champion.metrics.total_fitness - seed_metrics.total_fitness, 3
        ),
        "speedup_ratio": round(
            seed_metrics.execution_time_us / max(0.05, champion.metrics.execution_time_us), 3
        ),
        "mutation_sources_summary": {
            "ollama_llm_candidates": llm_count,
            "deterministic_candidates": det_count,
            "champion_mutation_source": all_sources.get(
                champion.candidate_id,
                "seed" if champion.engine_origin == "seed" else "deterministic",
            ),
            "shinka_sources": dict(shinka.mutation_sources),
            "openevolve_sources": dict(openevolve.mutation_sources),
        },
        "shinkaevolve_summary": {
            "ucb1_model_scores": shinka.ucb_router.get_ucb_table(),
            "unique_ast_structures_explored": shinka.novelty_archive.unique_structures_count,
            "novelty_rejections_saved": shinka.novelty_archive.rejected_count,
            "meta_scratchpad_stepping_stones": shinka.scratchpad.summarize_stepping_stones(top_k=5),
            "mutation_sources": dict(shinka.mutation_sources),
        },
        "openevolve_map_elites_summary": {
            **openevolve.map_elites.to_summary_dict(),
            "mutation_sources": dict(openevolve.mutation_sources),
        },
        "cross_pollination_events": cross_pollination_events,
        "champion_candidate": champion.to_dict(),
        "top_elites": [c.to_dict() for c in sorted_all[:5]],
        "evolution_duration_ms": elapsed_ms,
    }
    if rl_feedback_bundle is not None:
        result_payload["rl_feedback"] = rl_feedback_bundle
    return result_payload
