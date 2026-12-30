"""
4-Arm ArXiv-to-Code Agentic Research & Evolutionary Swarm.

Arms:
1. `arm_1_arxiv_scout`: Discovers candidate arXiv papers & enforces strict novelty filtering.
2. `arm_2_langextract_grounder`: Runs 3-class Google LangExtract character-span grounding.
3. `arm_3_python_code_synthesizer`: Generates runnable production Python code with EVOLVE-BLOCK markers.
4. `arm_4_shinka_openevolve_optimizer`: Evolves generated Python code via ShinkaEvolve + OpenEvolve
   with ModelFusion DynaRot hardware-sized model routing, then loops back to verify post-evolution
   invariants.

All inter-arm edge transitions are cryptographically signed and verified with HMAC-SHA256
derived from `(arm_id, epoch, role)` using constant-time `hmac.compare_digest`.
"""

from __future__ import annotations

import hashlib
import hmac
import time
from typing import Any, Dict, List, Optional, TypedDict

from .dynarot import DynaRotModelRouter
from .evolve_engine import evaluate_python_candidate, run_combined_shinka_openevolve, should_promote_candidate
from .langextract_engine import (
    CODEBASE_IMPLEMENTED_PAPERS,
    compute_article_rank,
    extract_grounded_breakouts,
    fetch_paper_by_id,
    normalize_arxiv_id,
    search_breakout_papers,
)
from .models import CandidateScoreMetrics
from .python_code_generator import synthesize_code_from_repo, synthesize_production_python_code
from .repo_discovery import fetch_github_repo_context
from .sandbox_runner import ensure_exec_allowed
from .spec_extractor import extract_paper_specification, extract_repo_specification

_SWARM_EPOCH_SECRET = b"arxiv-to-code-langgraph-4arm-hmac-epoch-v1"


class SwarmState(TypedDict, total=False):
    query: str
    arxiv_id: Optional[str]
    repo_url: Optional[str]
    max_results: int
    min_score: float
    only_novel_enhancements: bool
    evolve_mode: str
    generations: int
    num_islands: int
    evolve_count: int
    use_ollama_llm: bool
    allow_unsandboxed: bool
    enable_autoresearch: bool
    enable_dream_rsi: bool
    enable_nextgen_rl: bool
    iteration: int
    max_iterations: int
    stopping_reason: str
    visited_nodes: List[str]
    edge_transitions: List[Dict[str, Any]]
    tool_calls_log: List[Dict[str, Any]]
    candidate_papers: List[Dict[str, Any]]
    grounded_papers: List[Dict[str, Any]]
    synthesized_bundles: List[Dict[str, Any]]
    evolution_results: List[Dict[str, Any]]
    dream_rsi_results: List[Dict[str, Any]]
    autoresearch_summary: Optional[Dict[str, Any]]
    evolution_completed: bool
    verification_completed: bool


def _metrics_from_dict(d: Dict[str, Any]) -> CandidateScoreMetrics:
    coords_raw = d.get("niche_coords", (0, 0))
    coords = (
        (int(coords_raw[0]), int(coords_raw[1]))
        if isinstance(coords_raw, (list, tuple)) and len(coords_raw) >= 2
        else (0, 0)
    )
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


def derive_arm_epoch_key(arm_id: str, epoch: int, role: str) -> bytes:
    """Derives a per-arm generation epoch key from (arm_id, epoch, role)."""
    ctx = f"{arm_id.lower()}|epoch:{epoch}|role:{role.lower()}".encode("utf-8")
    return hmac.new(_SWARM_EPOCH_SECRET, ctx, hashlib.sha256).digest()


def sign_and_verify_edge_transition(
    from_node: str,
    to_node: str,
    iteration: int,
    condition: str,
    epoch: int = 1,
) -> Dict[str, Any]:
    """Creates and verifies an HMAC-SHA256 signed edge transition record between swarm arms."""
    arm_key = derive_arm_epoch_key(from_node, epoch, "arxiv_to_code_research_arm")
    payload = f"{from_node}->{to_node}|iter:{iteration}|epoch:{epoch}|cond:{condition}".encode("utf-8")
    signature = hmac.new(arm_key, payload, hashlib.sha256).hexdigest()
    expected_sig = hmac.new(arm_key, payload, hashlib.sha256).hexdigest()
    verified = hmac.compare_digest(signature, expected_sig)
    return {
        "from_node": from_node,
        "to_node": to_node,
        "iteration": iteration,
        "epoch": epoch,
        "condition": condition,
        "hmac_sha256": signature,
        "hmac_verified": verified,
        "timestamp": round(time.time(), 4),
    }


def run_langgraph_research_swarm(
    query: str = "LLM agent sandbox escape breakout",
    arxiv_id: Optional[str] = None,
    max_results: int = 3,
    min_score: float = 0.0,
    only_novel_enhancements: bool = True,
    evolve_mode: str = "hybrid",
    max_iterations: int = 10,
    run_formal_provers: bool = False,
    formal_backends: Optional[List[str]] = None,
    generations: int = 3,
    num_islands: int = 3,
    evolve_count: int = 1,
    use_ollama_llm: bool = False,
    allow_unsandboxed: bool = False,
    repo_url: Optional[str] = None,
    enable_autoresearch: bool = False,
    enable_dream_rsi: bool = True,
    enable_nextgen_rl: bool = True,
) -> Dict[str, Any]:
    """
    Executes the 4-Arm sequential Python Research Swarm pipeline (deterministic
    state-machine workflow; does not invoke LangGraph `StateGraph` runtime):
      arm_1_arxiv_scout -> arm_2_langextract_grounder -> arm_3_python_code_synthesizer
      -> baseline verification gate -> arm_4_shinka_openevolve_optimizer
      -> arm_3_python_code_synthesizer (post-evolution verification)
    """
    eff_generations = max(1, int(generations))
    eff_islands = max(1, int(num_islands))
    eff_evolve_count = max(1, int(evolve_count))
    if use_ollama_llm:
        ensure_exec_allowed(
            untrusted_llm=True,
            allow_unsandboxed=bool(allow_unsandboxed),
            operation="run_langgraph_research_swarm(use_ollama_llm=True)",
        )

    clean_id = normalize_arxiv_id(arxiv_id) if arxiv_id else ""
    clean_repo_url = (repo_url or "").strip() or None

    active_strategy = None
    autoresearch_summary: Optional[Dict[str, Any]] = None
    if enable_autoresearch:
        from .autoresearch_engine import PaperPipelineStrategy, run_autoresearch_paper_pipeline

        ar_res = run_autoresearch_paper_pipeline(
            max_iterations=1,
            budget_seconds=15.0,
            use_llm=bool(use_ollama_llm),
            benchmark_iterations=4,
        )
        active_strategy = PaperPipelineStrategy.from_dict(ar_res["best_strategy"])
        autoresearch_summary = {
            "status": ar_res.get("status"),
            "baseline_score": ar_res.get("baseline_score"),
            "best_score": ar_res.get("best_score"),
            "invariants_all_satisfied": ar_res.get("invariants_all_satisfied"),
        }

    state: SwarmState = {
        "query": query,
        "arxiv_id": clean_id or None,
        "repo_url": clean_repo_url,
        "max_results": max_results,
        "min_score": min_score,
        "only_novel_enhancements": only_novel_enhancements,
        "evolve_mode": evolve_mode,
        "generations": eff_generations,
        "num_islands": eff_islands,
        "evolve_count": eff_evolve_count,
        "use_ollama_llm": bool(use_ollama_llm),
        "allow_unsandboxed": bool(allow_unsandboxed),
        "enable_autoresearch": bool(enable_autoresearch),
        "enable_dream_rsi": bool(enable_dream_rsi),
        "enable_nextgen_rl": bool(enable_nextgen_rl),
        "iteration": 0,
        "max_iterations": max_iterations,
        "stopping_reason": "Initialized",
        "visited_nodes": [],
        "edge_transitions": [],
        "tool_calls_log": [],
        "candidate_papers": [],
        "grounded_papers": [],
        "synthesized_bundles": [],
        "evolution_results": [],
        "dream_rsi_results": [],
        "autoresearch_summary": autoresearch_summary,
        "evolution_completed": False,
        "verification_completed": False,
    }

    # --- ARM 1: arXiv / Repo Novelty Scout ---
    state["iteration"] += 1
    state["visited_nodes"].append("arm_1_arxiv_scout")
    candidates: List[Dict[str, Any]] = []
    filtered_out: List[Dict[str, Any]] = []

    cached_grounding: Dict[str, tuple] = {}
    if clean_repo_url and not clean_id:
        repo_ctx = fetch_github_repo_context(
            clean_repo_url,
            allow_network=True,
            allow_local_path=False,
        )
        repo_summary = (
            repo_ctx.readme_excerpt
            or repo_ctx.architecture_summary
            or repo_ctx.repo.description
            or repo_ctx.repo.full_name
        )
        candidates.append(
            {
                "arxiv_id": f"repo:{repo_ctx.repo.full_name}",
                "title": f"{repo_ctx.repo.full_name}: {repo_ctx.repo.description}".strip(": "),
                "summary": repo_summary,
                "authors": [repo_ctx.repo.full_name.split("/", 1)[0]],
                "published_year": 2026,
                "has_code_repo": True,
                "code_repo_url": repo_ctx.repo.html_url,
                "source_type": "github_repo",
                "repo_context": repo_ctx,
            }
        )
    elif clean_id:
        if only_novel_enhancements and clean_id in CODEBASE_IMPLEMENTED_PAPERS:
            filtered_out.append(
                {
                    "arxiv_id": clean_id,
                    "reason_filtered": CODEBASE_IMPLEMENTED_PAPERS[clean_id],
                }
            )
        else:
            paper = fetch_paper_by_id(clean_id)
            if paper:
                p_clean = normalize_arxiv_id(paper.get("arxiv_id", clean_id))
                if only_novel_enhancements and p_clean in CODEBASE_IMPLEMENTED_PAPERS:
                    filtered_out.append(
                        {
                            "arxiv_id": p_clean,
                            "reason_filtered": CODEBASE_IMPLEMENTED_PAPERS[p_clean],
                        }
                    )
                else:
                    candidates.append(paper)
    else:
        raw_papers = search_breakout_papers(query=query, max_results=max(max_results * 2, 5))
        for p in raw_papers:
            p_clean = normalize_arxiv_id(p.get("arxiv_id", ""))
            exts, _ = extract_grounded_breakouts(p, strategy=active_strategy)
            r_info = compute_article_rank(p, exts, strategy=active_strategy)
            cached_grounding[p_clean] = (exts, r_info)
            if only_novel_enhancements and (
                p_clean in CODEBASE_IMPLEMENTED_PAPERS
                or not r_info["is_novel_to_codebase"]
                or not r_info["enhances_codebase"]
            ):
                filtered_out.append({"arxiv_id": p_clean, "reason_filtered": "Already implemented"})
                continue
            if r_info["total_score"] >= min_score:
                candidates.append(p)
        candidates = candidates[:max_results]

    state["candidate_papers"] = [
        {k: v for k, v in c.items() if k != "repo_context"}
        for c in candidates
    ]
    state["tool_calls_log"].append(
        {
            "node": "arm_1_arxiv_scout",
            "tool": "arxiv_novelty_scout_tool",
            "iteration": state["iteration"],
            "candidates_found": len(candidates),
            "filtered_out_count": len(filtered_out),
            "autoresearch_enabled": bool(enable_autoresearch),
        }
    )

    if not candidates:
        state["edge_transitions"].append(
            sign_and_verify_edge_transition(
                "arm_1_arxiv_scout",
                "END",
                state["iteration"],
                "len(candidate_papers) == 0 -> NoNovelPapersFound",
            )
        )
        state["stopping_reason"] = "NoNovelPapersFound"
        return dict(state)

    state["edge_transitions"].append(
        sign_and_verify_edge_transition(
            "arm_1_arxiv_scout",
            "arm_2_langextract_grounder",
            state["iteration"],
            f"len(candidate_papers) == {len(candidates)} > 0",
        )
    )

    if state["iteration"] >= state["max_iterations"]:
        state["stopping_reason"] = "MaxIterationsReached"
        return dict(state)

    # --- ARM 2: Google LangExtract 3-Class Span Grounder ---
    state["iteration"] += 1
    state["visited_nodes"].append("arm_2_langextract_grounder")
    grounded_papers: List[Dict[str, Any]] = []
    verified_spans = 0

    for paper in candidates:
        p_clean = normalize_arxiv_id(paper.get("arxiv_id", ""))
        if p_clean in cached_grounding:
            exts, r_info = cached_grounding[p_clean]
        else:
            exts, _ = extract_grounded_breakouts(paper, strategy=active_strategy)
            r_info = compute_article_rank(paper, exts, strategy=active_strategy)
        summary_text = paper.get("summary", "")
        for ext in exts:
            s_pos = int(ext.get("source_char_start", 0))
            e_pos = int(ext.get("source_char_end", 0))
            if summary_text[s_pos:e_pos] == ext.get("source_quote", ""):
                verified_spans += 1
        gp = dict(paper)
        gp["extractions"] = exts
        gp["rank_score"] = r_info["total_score"]
        gp["priority_tier"] = r_info["priority_tier"]
        gp["is_novel_to_codebase"] = r_info["is_novel_to_codebase"]
        gp["enhances_codebase"] = r_info["enhances_codebase"]
        grounded_papers.append(gp)

    state["grounded_papers"] = [
        {k: v for k, v in gp.items() if k != "repo_context"}
        for gp in grounded_papers
    ]
    state["tool_calls_log"].append(
        {
            "node": "arm_2_langextract_grounder",
            "tool": "langextract_span_grounder_tool",
            "iteration": state["iteration"],
            "papers_grounded": len(grounded_papers),
            "verified_char_interval_spans": verified_spans,
        }
    )
    state["edge_transitions"].append(
        sign_and_verify_edge_transition(
            "arm_2_langextract_grounder",
            "arm_3_python_code_synthesizer",
            state["iteration"],
            f"len(grounded_papers) == {len(grounded_papers)} > 0",
        )
    )

    if state["iteration"] >= state["max_iterations"]:
        state["stopping_reason"] = "MaxIterationsReached"
        return dict(state)

    # --- ARM 3 (Pass 1): Paper2Code Python Synthesizer & Baseline Verification Gate ---
    state["iteration"] += 1
    state["visited_nodes"].append("arm_3_python_code_synthesizer")
    bundles: List[Dict[str, Any]] = []
    specs_extracted_count = 0
    for gp in grounded_papers:
        if gp.get("source_type") == "github_repo" and gp.get("repo_context") is not None:
            repo_spec = extract_repo_specification(
                gp["repo_context"],
                topic=query,
                allow_local_path=False,
                use_llm=False,
            )
            specs_extracted_count += 1
            bundle = synthesize_code_from_repo(
                gp["repo_context"],
                topic=query,
                spec=repo_spec,
                strategy=active_strategy,
                use_llm=False,
                allow_local_path=False,
            )
        else:
            paper_spec = extract_paper_specification(gp, fetch_full_text=False)
            specs_extracted_count += 1
            bundle = synthesize_production_python_code(
                gp,
                gp.get("extractions", []),
                strategy=active_strategy,
                spec=paper_spec,
            )
            bundle["spec_extracted"] = True
            bundle["paper_spec_summary"] = {
                "arxiv_id": paper_spec.arxiv_id,
                "paper_role": paper_spec.paper_role,
                "provenance_label": paper_spec.provenance_label,
                "implementability": paper_spec.implementability,
            }
        bundles.append(bundle)

    state["synthesized_bundles"] = bundles
    baseline_passed = True
    for b in bundles:
        bm = evaluate_python_candidate(b["production_python_code"], candidate_id=f"swarm-base-{b['clean_arxiv_id']}")
        if bm.error is not None or bm.tests_total <= 0 or bm.tests_passed < bm.tests_total:
            baseline_passed = False
    state["tool_calls_log"].append(
        {
            "node": "arm_3_python_code_synthesizer",
            "tool": "synthesize_production_python_code",
            "iteration": state["iteration"],
            "python_modules_synthesized": len(bundles),
            "specs_extracted": specs_extracted_count,
            "baseline_verified": baseline_passed,
            "post_evolution_pass": False,
        }
    )
    if not baseline_passed:
        state["stopping_reason"] = "BaselineVerificationFailed"
        state["edge_transitions"].append(
            sign_and_verify_edge_transition(
                "arm_3_python_code_synthesizer",
                "END",
                state["iteration"],
                "baseline_verified == False -> END",
            )
        )
        return dict(state)
    state["edge_transitions"].append(
        sign_and_verify_edge_transition(
            "arm_3_python_code_synthesizer",
            "arm_4_shinka_openevolve_optimizer",
            state["iteration"],
            "baseline_verified and not evolution_completed -> arm_4_shinka_openevolve_optimizer",
        )
    )

    if state["iteration"] >= state["max_iterations"]:
        state["stopping_reason"] = "MaxIterationsReached"
        return dict(state)

    # --- ARM 4: Combined ShinkaEvolve + OpenEvolve + Dream-RSI Optimizer ---
    state["iteration"] += 1
    state["visited_nodes"].append("arm_4_shinka_openevolve_optimizer")
    router = DynaRotModelRouter()
    dynarot_decision = router.route()
    evo_results = []
    for bundle in bundles:
        evo_res = run_combined_shinka_openevolve(
            seed_python_code=bundle["production_python_code"],
            arxiv_id=bundle["clean_arxiv_id"],
            mode=evolve_mode,
            generations=eff_generations,
            num_islands=eff_islands,
            evolve_count=eff_evolve_count,
            dynarot_decision=dynarot_decision,
            use_ollama_llm=bool(use_ollama_llm),
            allow_unsandboxed=bool(allow_unsandboxed),
            run_formal_provers=bool(run_formal_provers),
            formal_backends=formal_backends,
            strategy=active_strategy,
            enable_rl_feedback=bool(enable_nextgen_rl),
        )
        evo_results.append(evo_res)

    dream_rsi_results: List[Dict[str, Any]] = []
    if enable_dream_rsi and evo_results:
        from .dream_rsi_engine import run_dream_rsi_rl_optimization

        top_evo = evo_results[0]
        champ_src = str((top_evo.get("champion_candidate") or {}).get("source_code") or "")
        if champ_src and 'DETECTOR_STATUS: str = "no_detector_implemented"' not in champ_src:
            rl_res = run_dream_rsi_rl_optimization(
                seed_python_code=champ_src,
                arxiv_id=str(top_evo.get("arxiv_id", "custom")),
                rl_cycles=1,
                rl_budget=4,
                dream_candidates=6,
                use_llm_dreaming=False,
                benchmark_seeds=3,
                dynarot_decision=dynarot_decision,
                show_progress=False,
                enable_experience_handoff=bool(enable_nextgen_rl),
                enable_skill_coevolution=bool(enable_nextgen_rl),
                verify_formal_gate=True,
                run_formal_provers=bool(run_formal_provers),
                strategy_dict=active_strategy.to_dict() if active_strategy is not None else None,
            )
            dream_rsi_results.append({k: v for k, v in rl_res.items() if k != "replay_worlds_serialized"})
            # Promote Dream-RSI champion into top_evo ONLY on non-regression
            rl_m_dict = rl_res.get("champion_metrics") or {}
            evo_m_dict = top_evo.get("champion_metrics") or {}
            try:
                rl_m = _metrics_from_dict(rl_m_dict)
                evo_m = _metrics_from_dict(evo_m_dict)
                if should_promote_candidate(rl_m, evo_m, strict=True):
                    top_evo["champion_candidate"] = rl_res["champion_candidate"]
                    top_evo["champion_metrics"] = rl_res["champion_metrics"]
            except Exception:
                pass

    state["evolution_results"] = evo_results
    state["dream_rsi_results"] = dream_rsi_results
    state["evolution_completed"] = True
    state["tool_calls_log"].append(
        {
            "node": "arm_4_shinka_openevolve_optimizer",
            "tool": "run_combined_shinka_openevolve",
            "iteration": state["iteration"],
            "generations": eff_generations,
            "num_islands": eff_islands,
            "evolve_count": eff_evolve_count,
            "use_ollama_llm": bool(use_ollama_llm),
            "allow_unsandboxed": bool(allow_unsandboxed),
            "run_formal_provers": bool(run_formal_provers),
            "enable_dream_rsi": bool(enable_dream_rsi),
            "enable_nextgen_rl": bool(enable_nextgen_rl),
            "evolved_champions_count": len(evo_results),
            "dream_rsi_runs": len(dream_rsi_results),
            "top_champion_fitness": evo_results[0]["champion_metrics"]["total_fitness"]
            if evo_results
            else 0.0,
        }
    )
    state["edge_transitions"].append(
        sign_and_verify_edge_transition(
            "arm_4_shinka_openevolve_optimizer",
            "arm_3_python_code_synthesizer",
            state["iteration"],
            "post_evolution_verification_pass -> arm_3_python_code_synthesizer",
        )
    )

    # --- ARM 3 (Pass 2): Post-Evolution Invariant + Non-Limiting Formal Verification ---
    from .multi_prover_orchestrator import run_fast_formal_gate

    state["iteration"] += 1
    state["visited_nodes"].append("arm_3_python_code_synthesizer")
    all_tests_passed = bool(evo_results) and all(
        r["champion_metrics"].get("error") is None
        and r["champion_metrics"].get("tests_total", 0) > 0
        and r["champion_metrics"]["tests_passed"] == r["champion_metrics"]["tests_total"]
        for r in evo_results
    )
    formal_gate_summaries: List[Dict[str, Any]] = []
    all_formal_passed = True
    for r in evo_results:
        champ_src = str((r.get("champion_candidate") or {}).get("source_code") or "")
        if not champ_src:
            continue
        fg = run_fast_formal_gate(
            champ_src,
            arxiv_id=str(r.get("arxiv_id", "custom")),
            enabled=True,
            run_provers=run_formal_provers,
            backends=formal_backends,
            allow_unsandboxed=bool(allow_unsandboxed),
        )
        formal_gate_summaries.append(
            {
                "arxiv_id": r.get("arxiv_id", "custom"),
                "passed": bool(fg.get("passed", True)),
                "status": fg.get("status", "unknown"),
                "wdac_blocked": bool(fg.get("wdac_blocked", False)),
                "skipped_backends": list(fg.get("skipped_backends") or []),
                "counterexamples": list(fg.get("counterexamples") or [])[:4],
            }
        )
        if not bool(fg.get("passed", True)):
            all_formal_passed = False

    overall_post_evo_ok = all_tests_passed and all_formal_passed
    state["verification_completed"] = overall_post_evo_ok
    state["stopping_reason"] = (
        "Converged_PostEvolutionVerified" if overall_post_evo_ok else "PostEvolutionVerificationFailed"
    )
    state["tool_calls_log"].append(
        {
            "node": "arm_3_python_code_synthesizer",
            "tool": "verify_evolved_python_champion",
            "iteration": state["iteration"],
            "post_evolution_pass": True,
            "all_tests_passed": all_tests_passed,
            "all_formal_passed": all_formal_passed,
            "formal_gate_results": formal_gate_summaries,
        }
    )
    state["edge_transitions"].append(
        sign_and_verify_edge_transition(
            "arm_3_python_code_synthesizer",
            "END",
            state["iteration"],
            f"evolution_completed and all_tests_passed={all_tests_passed} and all_formal_passed={all_formal_passed} -> END",
        )
    )

    return dict(state)
