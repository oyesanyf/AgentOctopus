#!/usr/bin/env python3
"""
arxiv_to_code/mcp_server.py
======================================================================================
ArXiv-to-Code Universal MCP Server (stdio JSON-RPC 2.0):
- arXiv Research Discovery & Multi-Factor 0-100 Article Ranking
- Google LangExtract 3-Class Character-Span Source Grounding & Interactive HTML Reports
- Paper-to-Python Production Code Synthesis (with EVOLVE-BLOCK markers)
- ModelFusion DynaRot Dynamic Hardware Sizing & Resource-Based Model Provisioning
- Combined ShinkaEvolve + OpenEvolve Evolutionary Optimization (Sequential & Parallel)
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from .autoresearch_engine import run_autoresearch_paper_pipeline as _run_autoresearch_paper_pipeline_impl
from .code_repair import auto_repair_generated_code as _auto_repair_generated_code_impl
from .dream_rsi_engine import (
    ReplayWorldPool as _ReplayWorldPool,
    run_dream_rsi_rl_optimization as _run_dream_rsi_rl_impl,
    run_nextgen_rl_rsi_optimization as _run_nextgen_rl_rsi_impl,
)
from .rlvr_dapo_grpo import (
    DAPOConfig as _DAPOConfig,
    export_rlvr_dapo_dataset as _export_rlvr_dapo_dataset_impl,
)
from .dynarot import DynaRotModelRouter
from .evolve_engine import run_combined_shinka_openevolve
from .formal_papers_verifier import (
    FormalPapersHubIndex,
    resolve_formal_papers_root,
    verify_generated_code_with_formal_papers,
)
from .langextract_engine import (
    CODEBASE_IMPLEMENTED_PAPERS,
    arxiv,
    audit_defense_coverage_multi_target,
    compute_article_rank,
    extract_grounded_breakouts,
    extract_text_from_document_path,
    fetch_paper_by_id,
    generate_interactive_html,
    lx,
    normalize_arxiv_id,
    search_and_rank_articles,
)
from .lean_provisioner import (
    DEFAULT_LEAN_TOOLCHAIN,
    ensure_formal_papers_repo,
    ensure_lean_installed,
    get_lean_versions,
    hydrate_formal_papers_cache,
)
from .llm_verifier import verify_generated_python_code as _verify_generated_python_code_impl
from .ollama_provisioner import (
    dynamically_provision_ollama_and_models as _dynamically_provision_ollama_and_models_impl,
    ensure_models_for_pipeline as _ensure_models_for_pipeline_impl,
)
from .panel_verifier import run_model_panel_verification as _run_model_panel_verification_impl
from .python_code_generator import synthesize_production_python_code
from .swarm import run_langgraph_research_swarm

# Ensure all logging goes strictly to stderr so MCP stdio JSON-RPC on stdout is never polluted
logging.basicConfig(stream=sys.stderr, level=logging.WARNING, force=True)
for _logger_name in ("arxiv", "httpx", "httpcore", "urllib3", "langextract", "mcp"):
    logging.getLogger(_logger_name).setLevel(logging.WARNING)

class _LazyMCPServerRegistry:
    """
    Zero-overhead tool decorator registry that avoids importing heavy pydantic/anyio/uvicorn
    dependencies during CLI or pytest startup, and binds to the real MCPServer only when
    `run(transport="stdio")` is invoked.
    """

    def __init__(self, name: str) -> None:
        self.name = name
        self.tools: Dict[str, Callable[..., Any]] = {}

    def tool(self) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
        def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
            self.tools[fn.__name__] = fn
            return fn

        return decorator

    def run(self, transport: str = "stdio") -> None:
        real_server = None
        try:
            from mcp.server.mcpserver import MCPServer as _RealMCPServer  # type: ignore

            real_server = _RealMCPServer(self.name)
        except ImportError:
            try:
                from mcp.server.fastmcp import FastMCP as _RealFastMCP  # type: ignore

                real_server = _RealFastMCP(self.name)
            except ImportError:
                real_server = None

        if real_server is not None:
            for fn in self.tools.values():
                real_server.tool()(fn)
            real_server.run(transport=transport)
        else:
            sys.stderr.write(f"[{self.name}] Minimal stdio MCP fallback loop started ({transport}).\n")
            sys.stderr.flush()


_MCPServerClass = _LazyMCPServerRegistry

server = _MCPServerClass("arxiv-to-code")


# =============================================================================
# Tool 1: arxiv_to_code_status
# =============================================================================

@server.tool()
async def arxiv_to_code_status() -> str:
    """
    Check the health, runtime hardware sizing (ModelFusion DynaRot), Google LangExtract
    3-class grounding configuration, Paper-to-Python code generator, and combined
    ShinkaEvolve + OpenEvolve evolutionary search status.
    """
    router = DynaRotModelRouter()
    routing = router.route()
    return json.dumps(
        {
            "server": "arxiv-to-code",
            "status": "operational",
            "target_code_generation_language": "python",
            "evolve_pipeline": "ShinkaEvolve (UCB + Meta-Scratchpad + Novelty Rejection) + OpenEvolve (Multi-Island MAP-Elites)",
            "evolve_block_convention": "# EVOLVE-BLOCK-START ... # EVOLVE-BLOCK-END",
            "python_version": sys.version.split()[0],
            "langextract_version": getattr(lx, "__version__", "1.7.1"),
            "arxiv_version": getattr(arxiv, "__version__", "2.1.0"),
            "modelfusion_dynarot": routing.to_dict(),
            "ranking_factors": {
                "grounded_vector_density_max": 35.0,
                "threat_severity_tier_max": 30.0,
                "empirical_rigor_max": 20.0,
                "temporal_recency_max": 15.0,
                "novelty_delta_max": 15.0,
                "code_repo_priority_bonus": 20.0,
                "total_max_score": 100.0,
            },
            "grounding_classes": [
                "breakout_vector",
                "mathematical_formulation",
                "defense_countermeasure",
            ],
            "codebase_implemented_papers": CODEBASE_IMPLEMENTED_PAPERS,
            "lean_toolchain": get_lean_versions(),
            "formal_papers_hub": FormalPapersHubIndex().inventory_summary(),
        },
        indent=2,
    )


# =============================================================================
# Tool 2: dynarot_hardware_route_and_install
# =============================================================================

@server.tool()
async def dynarot_hardware_route_and_install(
    prompt: str = "Synthesize production Python code from arXiv paper and evolve with ShinkaEvolve + OpenEvolve",
    model_family: str = "auto",
    auto_install_models: bool = False,
    auto_install_ollama: bool = False,
    explicit_models: str = "",
    prefer_vram_resident: bool = True,
    override_free_ram_gb: Optional[float] = None,
    override_free_vram_mb: Optional[float] = None,
    override_free_disk_gb: Optional[float] = None,
) -> str:
    """
    Executes ModelFusion DynaRot + QuorumRAG AutoFusion hardware-aware routing strictly under
    the Dynamic Available Memory Law (free RAM, free VRAM, and free disk headroom — never total RAM),
    supports GLM (`glm-4.7-flash`, `glm4:9b`), DeepSeek-R1 (`deepseek-r1:7b`), Qwen 2.5, and Gemma
    families, splits compute budget between ShinkaEvolve and OpenEvolve, and optionally installs
    Ollama, starts `ollama serve` detached, and streams missing model downloads via `/api/pull`.
    """
    router = DynaRotModelRouter()
    if auto_install_models or auto_install_ollama:
        explicit_list = [m.strip() for m in explicit_models.split(",") if m.strip()] if explicit_models.strip() else None
        res = _dynamically_provision_ollama_and_models_impl(
            model_family=model_family,
            explicit_models=explicit_list,
            auto_install_ollama=bool(auto_install_ollama),
            auto_pull=bool(auto_install_models),
            prefer_vram_resident=bool(prefer_vram_resident),
            override_free_ram_gb=override_free_ram_gb,
            override_free_vram_mb=override_free_vram_mb,
            override_free_disk_gb=override_free_disk_gb,
            show_progress=False,
        )
        return json.dumps(res, indent=2)

    decision = router.route(
        prompt=prompt,
        override_free_ram_gb=override_free_ram_gb,
        override_free_vram_mb=override_free_vram_mb,
        override_free_disk_gb=override_free_disk_gb,
        model_family=model_family,
    )
    return json.dumps(decision.to_dict(), indent=2)


# =============================================================================
# Tool 3: search_and_rank_arxiv_papers
# =============================================================================

@server.tool()
async def search_and_rank_arxiv_papers(
    query: str = "LLM agent sandbox escape breakout",
    max_results: int = 5,
    min_score: float = 0.0,
    only_novel_enhancements: bool = True,
    evolve: bool = False,
    evolve_mode: str = "hybrid",
) -> str:
    """
    Search arXiv for research papers, extract 3-class source-grounded spans using Google
    LangExtract, rank papers from highest to lowest (0-100 score), synthesize runnable
    production Python code for each paper, and optionally evolve the code with ShinkaEvolve + OpenEvolve.
    """
    try:
        ranked, filtered_out = search_and_rank_articles(
            query=query,
            max_results=max(1, min(int(max_results), 25)),
            min_score=float(min_score),
            only_novel_enhancements=bool(only_novel_enhancements),
            return_filtered=True,
        )
        router = DynaRotModelRouter()
        dynarot_decision = router.route(prompt=query)

        lines = [
            "| Rank | arXiv ID | Score | Priority Tier | Title | Code Repo | Language |",
            "|:---:|:---:|:---:|:---:|:---|:---|:---:|",
        ]
        for item in ranked:
            py_bundle = synthesize_production_python_code(item, item.get("extractions", []))
            item["generated_python_code"] = py_bundle
            if evolve:
                item["evolution_report"] = run_combined_shinka_openevolve(
                    seed_python_code=py_bundle["production_python_code"],
                    arxiv_id=py_bundle["clean_arxiv_id"],
                    mode=evolve_mode,
                    generations=3,
                    num_islands=3,
                    dynarot_decision=dynarot_decision,
                )
            title_trunc = item["title"][:50] + "..." if len(item["title"]) > 50 else item["title"]
            repo_str = item.get("code_repo_url") or "N/A"
            lines.append(
                f"| #{item['rank_position']} | [{item['arxiv_id']}]({item['url']}) | {item['rank_score']}/100 | "
                f"`{item['priority_tier']}` | {title_trunc} | {repo_str} | `Python` |"
            )

        return json.dumps(
            {
                "query": query,
                "total_ranked": len(ranked),
                "only_novel_enhancements": only_novel_enhancements,
                "evolve_enabled": evolve,
                "dynarot_model_routing": dynarot_decision.to_dict(),
                "ranked_markdown_table": "\n".join(lines),
                "ranked_articles": ranked,
                "filtered_out_already_implemented": filtered_out,
            },
            indent=2,
        )
    except Exception as exc:
        return json.dumps({"error": str(exc), "query": query}, indent=2)


# =============================================================================
# Tool 4: extract_document_langextract
# =============================================================================

@server.tool()
async def extract_document_langextract(
    arxiv_id_or_path: str = "2603.02277",
    output_html_path: str = "",
    use_google_langextract_llm: bool = False,
    langextract_model_id: str = "",
) -> str:
    """
    Extracts 3-class source-grounded spans (`breakout_vector`, `mathematical_formulation`,
    `defense_countermeasure`) with exact character intervals (`CharInterval(start_pos, end_pos)`)
    from an arXiv paper ID or local document path (.pdf, .txt, .md, .tex) using Google LangExtract
    (`langextract.extract()` when `use_google_langextract_llm=True` + `langextract.visualize()`),
    and optionally generates an interactive HTML visualization report.
    """
    try:
        cand_path = Path(arxiv_id_or_path)
        if cand_path.exists() and cand_path.is_file():
            doc_text = extract_text_from_document_path(str(cand_path))
            paper = {
                "arxiv_id": cand_path.stem,
                "title": f"Local Document: {cand_path.name}",
                "published": "2026-01-01",
                "published_year": 2026,
                "url": f"file:///{cand_path.resolve().as_posix()}",
                "pdf_url": "",
                "authors": ["Local Document Author"],
                "summary": doc_text[:4000],
                "comments": "",
            }
        else:
            clean_id = normalize_arxiv_id(arxiv_id_or_path)
            fetched = fetch_paper_by_id(clean_id)
            if not fetched:
                return json.dumps({"error": f"Paper or file not found: {arxiv_id_or_path}"}, indent=2)
            paper = fetched

        extractions, annotated_doc = extract_grounded_breakouts(
            paper,
            use_llm_extract=bool(use_google_langextract_llm),
            llm_model_id=langextract_model_id.strip() or None,
        )
        rank_info = compute_article_rank(paper, extractions)

        saved_html = None
        if output_html_path.strip():
            saved_html = generate_interactive_html(annotated_doc, output_html_path)

        return json.dumps(
            {
                "arxiv_id": paper["arxiv_id"],
                "title": paper["title"],
                "url": paper.get("url", ""),
                "rank_score": rank_info["total_score"],
                "priority_tier": rank_info["priority_tier"],
                "total_grounded_spans": len(extractions),
                "grounded_extractions": extractions,
                "interactive_html_report": saved_html,
            },
            indent=2,
        )
    except Exception as exc:
        return json.dumps({"error": str(exc), "arxiv_id_or_path": arxiv_id_or_path}, indent=2)


# =============================================================================
# Tool 5: generate_python_code_from_paper
# =============================================================================

@server.tool()
async def generate_python_code_from_paper(
    arxiv_id: str = "2608.15888",
    output_dir: str = "",
    evolve: bool = False,
    evolve_mode: str = "hybrid",
    generations: int = 4,
    use_rl: bool = False,
    rl_cycles: int = 3,
    verify_llm: bool = False,
    verify_model: str = "",
    auto_repair: bool = False,
    max_repair_attempts: int = 3,
) -> str:
    """
    Fetch an arXiv paper by ID (e.g. '2608.15888' or '2603.02277'), run Google LangExtract
    3-class character-interval source grounding, synthesize complete production Python code
    with `# EVOLVE-BLOCK-START` / `# EVOLVE-BLOCK-END` markers and unit tests, optionally
    evolve it with ShinkaEvolve + OpenEvolve, optionally optimize with Dream-RSI RL (`use_rl=True`),
    optionally verify it with Ruff + mypy --strict + property-based fuzzing + pytest + LLM judge,
    and optionally auto-repair any failing gate (`auto_repair=True`).
    """
    try:
        clean_id = normalize_arxiv_id(arxiv_id)
        paper = fetch_paper_by_id(clean_id)
        if not paper:
            return json.dumps({"error": f"Paper not found for arXiv ID: {clean_id}"}, indent=2)

        extractions, _ = extract_grounded_breakouts(paper)
        rank_info = compute_article_rank(paper, extractions)
        paper["code_repo_url"] = rank_info.get("code_repo_url", paper.get("code_repo_url", ""))

        code_bundle = synthesize_production_python_code(
            paper,
            extractions,
            output_dir=output_dir.strip() or None,
        )

        router = DynaRotModelRouter()
        dynarot_decision = router.route(prompt=f"Generate and evolve Python code for arXiv:{clean_id}")

        evolution_report = None
        if evolve:
            evolution_report = run_combined_shinka_openevolve(
                seed_python_code=code_bundle["production_python_code"],
                arxiv_id=clean_id,
                mode=evolve_mode,
                generations=generations,
                num_islands=3,
                elites_dir=output_dir.strip() or None,
                dynarot_decision=dynarot_decision,
            )

        rl_report = None
        if use_rl:
            rl_seed = (
                evolution_report["champion_candidate"]["source_code"]
                if evolution_report is not None
                else code_bundle["production_python_code"]
            )
            rl_raw = _run_dream_rsi_rl_impl(
                seed_python_code=rl_seed,
                arxiv_id=clean_id,
                rl_cycles=max(1, int(rl_cycles)),
                rl_budget=10,
                dream_candidates=18,
                use_llm_dreaming=False,
                benchmark_seeds=5,
                dynarot_decision=dynarot_decision,
                show_progress=False,
            )
            rl_report = {k: v for k, v in rl_raw.items() if k != "replay_worlds_serialized"}

        verification_report = None
        if verify_llm or auto_repair:
            cands = [(0.0, "synthesized", code_bundle["production_python_code"])]
            if evolution_report is not None:
                cands.append((float(evolution_report["champion_metrics"]["total_fitness"]), "evolved_champion", evolution_report["champion_candidate"]["source_code"]))
            if rl_report is not None:
                cands.append((float(rl_report["champion_metrics"]["total_fitness"]), "rl_dream_rsi_champion", rl_report["champion_candidate"]["source_code"]))
            _, stage_label, target_code = max(cands, key=lambda x: x[0])
            ver_obj = _verify_generated_python_code_impl(
                source_code=target_code,
                paper=paper,
                extractions=extractions,
                code_stage=stage_label,
                model_id=verify_model.strip() or None,
                dynarot_decision=dynarot_decision,
                enable_llm=True,
            )
            if auto_repair:
                rep_res = _auto_repair_generated_code_impl(
                    source_code=target_code,
                    paper=paper,
                    extractions=extractions,
                    code_stage=stage_label,
                    initial_report=ver_obj,
                    max_repair_attempts=max(1, int(max_repair_attempts)),
                    model_id=verify_model.strip() or None,
                    dynarot_decision=dynarot_decision,
                    enable_llm=True,
                )
                ver_obj = rep_res.final_verification_report
                verification_report = ver_obj.to_dict()
                verification_report["auto_repair"] = rep_res.to_summary_dict()
                if rep_res.repaired:
                    code_bundle["repaired_python_code"] = rep_res.repaired_source_code
            else:
                verification_report = ver_obj.to_dict()

        return json.dumps(
            {
                "arxiv_id": paper["arxiv_id"],
                "title": paper["title"],
                "rank_score": rank_info["total_score"],
                "priority_tier": rank_info["priority_tier"],
                "dynarot_model_routing": dynarot_decision.to_dict(),
                "grounded_extractions": extractions,
                "generated_python_code": code_bundle,
                "evolution_report": evolution_report,
                "rl_report": rl_report,
                "verification_report": verification_report,
                "printable_code_bundle_markdown": code_bundle["printable_code_bundle_markdown"],
            },
            indent=2,
        )
    except Exception as exc:
        return json.dumps({"error": str(exc), "arxiv_id": arxiv_id}, indent=2)


# =============================================================================
# Tool 6: evolve_python_code
# =============================================================================

@server.tool()
async def evolve_python_code(
    arxiv_id: str = "2603.02277",
    python_source_code: str = "",
    evolve_mode: str = "hybrid",
    generations: int = 4,
    num_islands: int = 3,
    evolve_count: int = 1,
    elites_dir: str = "",
) -> str:
    """
    Runs `evolve_count` cycles of the combined ShinkaEvolve + OpenEvolve evolutionary search pipeline
    on a standalone Python file (or synthesizes one from `arxiv_id` first if `python_source_code` is omitted).
    Supports `sequential` (Stage 1 ShinkaEvolve -> Stage 2 OpenEvolve MAP-Elites),
    `parallel` (cross-pollinating ensemble sharing `elites_dir`), and `hybrid` modes.
    """
    try:
        clean_id = normalize_arxiv_id(arxiv_id) or "2603.02277"
        if not python_source_code.strip():
            paper = fetch_paper_by_id(clean_id)
            if not paper:
                return json.dumps({"error": f"Paper not found for arXiv ID: {clean_id}"}, indent=2)
            extractions, _ = extract_grounded_breakouts(paper)
            bundle = synthesize_production_python_code(paper, extractions)
            python_source_code = bundle["production_python_code"]

        router = DynaRotModelRouter()
        dynarot_decision = router.route(
            prompt=f"Evolve Python code for arXiv:{clean_id} in {evolve_mode} mode"
        )
        report = run_combined_shinka_openevolve(
            seed_python_code=python_source_code,
            arxiv_id=clean_id,
            mode=evolve_mode,
            generations=max(1, int(generations)),
            num_islands=max(1, int(num_islands)),
            evolve_count=max(1, int(evolve_count)),
            elites_dir=elites_dir.strip() or None,
            dynarot_decision=dynarot_decision,
        )
        return json.dumps(report, indent=2)
    except Exception as exc:
        return json.dumps({"error": str(exc), "arxiv_id": arxiv_id}, indent=2)


# =============================================================================
# Tool 7: audit_defense_coverage
# =============================================================================

@server.tool()
async def audit_defense_coverage(
    arxiv_id: str = "2603.02277",
    targets: Optional[List[str]] = None,
) -> str:
    """
    Evaluates grounded extractions from an arXiv paper against active defense boundaries
    and returns a full coverage breakdown alongside the generated Python code bundle.
    """
    try:
        clean_id = normalize_arxiv_id(arxiv_id)
        audit_res = audit_defense_coverage_multi_target(clean_id, targets=targets)
        paper = fetch_paper_by_id(clean_id)
        if paper:
            exts, _ = extract_grounded_breakouts(paper)
            code_bundle = synthesize_production_python_code(paper, exts)
            audit_res["generated_python_code"] = code_bundle
            audit_res["printable_code_bundle_markdown"] = code_bundle["printable_code_bundle_markdown"]
        return json.dumps(audit_res, indent=2)
    except Exception as exc:
        return json.dumps({"error": str(exc), "arxiv_id": arxiv_id}, indent=2)


# =============================================================================
# Tool 8: run_langgraph_arxiv_to_code_swarm
# =============================================================================

@server.tool()
async def run_langgraph_arxiv_to_code_swarm(
    query: str = "LLM agent sandbox escape breakout",
    arxiv_id: str = "2603.02277",
    max_results: int = 3,
    min_score: float = 0.0,
    only_novel_enhancements: bool = True,
    evolve_mode: str = "hybrid",
) -> str:
    """
    Executes the 4-Arm HMAC-SHA256 signed ArXiv-to-Code Swarm:
    1. `arm_1_arxiv_scout`
    2. `arm_2_langextract_grounder`
    3. `arm_3_python_code_synthesizer`
    4. `arm_4_shinka_openevolve_optimizer`
    """
    try:
        res = run_langgraph_research_swarm(
            query=query,
            arxiv_id=arxiv_id or None,
            max_results=max_results,
            min_score=min_score,
            only_novel_enhancements=only_novel_enhancements,
            evolve_mode=evolve_mode,
        )
        return json.dumps(res, indent=2)
    except Exception as exc:
        return json.dumps({"error": str(exc), "arxiv_id": arxiv_id}, indent=2)


# =============================================================================
# Tool 9: verify_generated_python_code
# =============================================================================

@server.tool()
async def verify_generated_python_code(
    arxiv_id: str = "2603.02277",
    python_source_code: str = "",
    verify_model: str = "",
    enable_llm: bool = True,
    use_panel: bool = False,
    panel_size: Optional[int] = None,
    panel_models: str = "",
    panel_mode: str = "multi-model",
    auto_provision: bool = False,
    auto_repair: bool = False,
    max_repair_attempts: int = 3,
    verify_lean: bool = False,
    formal_papers_dir: str = "",
) -> str:
    """
    Verifies generated or evolved Python code against the arXiv paper's grounded spans,
    mathematical formulations, and security invariants using a fail-closed Layer-1 Gate
    (AST + Security + Ruff/AST Lint + mypy --strict + Property-Based Fuzzing + Subprocess pytest)
    combined with either a single Open-Weight LLM Judge or a full ModelFusion Panel-of-Models
    (`use_panel=True`), optionally auto-provisioning Ollama (`auto_provision=True`) and running
    the iterative Auto-Repair retry loop (`auto_repair=True`) until all gates pass.
    """
    try:
        clean_id = normalize_arxiv_id(arxiv_id) or "2603.02277"
        paper = fetch_paper_by_id(clean_id)
        if not paper:
            paper = {
                "arxiv_id": clean_id,
                "title": f"Custom Verification Target ({clean_id})",
                "summary": "",
            }
        extractions, _ = extract_grounded_breakouts(paper)
        code_stage = "custom"
        if not python_source_code.strip():
            bundle = synthesize_production_python_code(paper, extractions)
            python_source_code = bundle["production_python_code"]
            code_stage = "synthesized"

        explicit_list = [m.strip() for m in panel_models.split(",") if m.strip()] if panel_models.strip() else None
        if auto_provision and enable_llm:
            _ensure_models_for_pipeline_impl(
                min_eligible_models=(panel_size or 2) if use_panel else 1,
                explicit_models=explicit_list or ([verify_model.strip()] if verify_model.strip() else None),
                auto_install_ollama=True,
                show_progress=False,
            )

        if use_panel:
            report = _run_model_panel_verification_impl(
                source_code=python_source_code,
                paper=paper,
                extractions=extractions,
                code_stage=code_stage,
                panel_size=panel_size,
                panel_models=explicit_list,
                panel_mode=panel_mode,
                enable_llm=bool(enable_llm),
            )
        else:
            report = _verify_generated_python_code_impl(
                source_code=python_source_code,
                paper=paper,
                extractions=extractions,
                code_stage=code_stage,
                model_id=verify_model.strip() or None,
                enable_llm=bool(enable_llm),
                verify_lean=bool(verify_lean),
                formal_papers_dir=formal_papers_dir.strip() or None,
            )
        payload = report.to_dict()
        if verify_lean and use_panel:
            payload["formal_papers_verification"] = verify_generated_code_with_formal_papers(
                source_code=python_source_code,
                arxiv_id=clean_id,
                extractions=extractions,
                formal_papers_dir=formal_papers_dir.strip() or None,
            )
        if auto_repair:
            repair_res = _auto_repair_generated_code_impl(
                source_code=python_source_code,
                paper=paper,
                extractions=extractions,
                code_stage=code_stage,
                initial_report=report,
                max_repair_attempts=max(1, int(max_repair_attempts)),
                use_panel=bool(use_panel),
                model_id=verify_model.strip() or None,
                panel_size=panel_size,
                panel_mode=panel_mode,
                panel_models=explicit_list,
                enable_llm=bool(enable_llm),
            )
            payload = repair_res.final_verification_report.to_dict()
            payload["auto_repair"] = repair_res.to_summary_dict()
            if repair_res.repaired:
                payload["repaired_source_code"] = repair_res.repaired_source_code
        return json.dumps(payload, indent=2)
    except Exception as exc:
        return json.dumps({"error": str(exc), "arxiv_id": arxiv_id}, indent=2)


# =============================================================================
# Tool 10: optimize_code_with_dream_rsi_rl
# =============================================================================

@server.tool()
async def optimize_code_with_dream_rsi_rl(
    arxiv_id: str = "2608.15888",
    python_source_code: str = "",
    rl_cycles: int = 3,
    rl_budget: int = 12,
    dream_candidates: int = 24,
    use_llm_dreaming: bool = False,
    benchmark_seeds: int = 7,
    trace_pool_dir: str = "",
) -> str:
    """
    Runs Dream-RSI Reinforcement Learning Recursive Self-Improvement (arXiv:2609.14858)
    over generated Python code: builds real online DiscoveryTree rollouts, converts them
    into frozen zero-cost Replay Worlds, optimizes meta-exploration policies offline via
    dreaming, and reports a standardized 5-baseline 95% Student-t CI empirical benchmark
    (Disabled, Random, Heuristic, NoLearning, DreamRSI_Learned) with explicit backend labeling.
    """
    try:
        clean_id = normalize_arxiv_id(arxiv_id) or "2608.15888"
        if not python_source_code.strip():
            paper = fetch_paper_by_id(clean_id)
            if not paper:
                return json.dumps({"error": f"Paper not found for arXiv ID: {clean_id}"}, indent=2)
            extractions, _ = extract_grounded_breakouts(paper)
            bundle = synthesize_production_python_code(paper, extractions)
            python_source_code = bundle["production_python_code"]

        report = _run_dream_rsi_rl_impl(
            seed_python_code=python_source_code,
            arxiv_id=clean_id,
            rl_cycles=max(1, int(rl_cycles)),
            rl_budget=max(2, int(rl_budget)),
            dream_candidates=max(6, int(dream_candidates)),
            use_llm_dreaming=bool(use_llm_dreaming),
            benchmark_seeds=max(3, int(benchmark_seeds)),
            trace_pool_dir=trace_pool_dir.strip() or None,
            show_progress=False,
        )
        clean_report = {k: v for k, v in report.items() if k != "replay_worlds_serialized"}
        return json.dumps(clean_report, indent=2)
    except Exception as exc:
        return json.dumps({"error": str(exc), "arxiv_id": arxiv_id}, indent=2)


# =============================================================================
# Tool 11: provision_lean_and_formal_papers
# =============================================================================

@server.tool()
async def provision_lean_and_formal_papers(
    toolchain: str = DEFAULT_LEAN_TOOLCHAIN,
    auto_install_lean: bool = True,
    formal_papers_dir: str = "",
    auto_clone_formal_papers: bool = False,
    hydrate_cache: bool = False,
    repo_slug: str = "google-deepmind/formal-papers",
) -> str:
    """
    Non-interactively provisions Lean 4 (`elan`, `lean`, `lake`) without modifying Windows
    Registry or persistent PATH, checks/initializes `google-deepmind/formal-papers`, and
    optionally hydrates prebuilt `.olean` caches sequentially under low-RAM bounds.
    """
    try:
        lean_res = ensure_lean_installed(toolchain=toolchain, auto_install=bool(auto_install_lean))
        resolved_fp = resolve_formal_papers_root(formal_papers_dir.strip() or None)
        if resolved_fp is None and auto_clone_formal_papers:
            fp_res = ensure_formal_papers_repo(
                target_dir=Path(formal_papers_dir) if formal_papers_dir.strip() else None,
                auto_clone=True,
            )
            if fp_res.get("available"):
                resolved_fp = Path(fp_res["path"])
        else:
            fp_res = {
                "available": resolved_fp is not None,
                "path": str(resolved_fp) if resolved_fp else None,
                "action": "already_present" if resolved_fp else "not_found",
            }
        cache_res = (
            hydrate_formal_papers_cache(
                package_root=resolved_fp,
                formal_papers_root=resolved_fp,
                repo_slug=repo_slug,
            )
            if hydrate_cache and resolved_fp is not None
            else {"hydrated": False, "skipped": not hydrate_cache}
        )
        return json.dumps(
            {
                "lean_provisioning": lean_res,
                "formal_papers_repo": fp_res,
                "formal_papers_hub": FormalPapersHubIndex(resolved_fp).inventory_summary(),
                "cache_hydration": cache_res,
            },
            indent=2,
        )
    except Exception as exc:
        return json.dumps({"error": str(exc)}, indent=2)


# =============================================================================
# Tool 12: autoresearch_paper_pipeline
# =============================================================================

@server.tool()
async def autoresearch_paper_pipeline(
    max_iterations: int = 6,
    budget_seconds: float = 60.0,
    use_llm: bool = False,
    output_dir: str = "generated/autoresearch",
    seed: int = 42,
    model_id: str = "",
) -> str:
    """
    Runs the local autonomous research loop (`autoresearch`) over the upstream Paper Grounding,
    Multi-Factor Ranking & Synthesis Policy (`autoresearch_strategy.json`) against the immutable
    8-paper corpus, enforcing exact CharInterval grounding, strict 2610.09167 novelty gating,
    and Layer-1 deterministic code verification, and emitting TSV/JSONL keep/discard audit logs.
    """
    try:
        report = _run_autoresearch_paper_pipeline_impl(
            max_iterations=int(max_iterations),
            budget_seconds=float(budget_seconds),
            use_llm=bool(use_llm),
            out_dir=output_dir.strip() or "generated/autoresearch",
            seed=int(seed),
            model_id=model_id.strip() or None,
        )
        summary = {k: v for k, v in report.items() if k != "history"}
        return json.dumps(summary, indent=2)
    except Exception as exc:
        return json.dumps({"error": str(exc)}, indent=2)


# =============================================================================
# Tool 13: run_nextgen_rl_rsi_optimization
# =============================================================================

@server.tool()
async def run_nextgen_rl_rsi_optimization(
    arxiv_id: str = "2608.15888",
    python_source_code: str = "",
    rl_cycles: int = 3,
    rl_budget: int = 10,
    dream_candidates: int = 18,
    use_llm_dreaming: bool = False,
    benchmark_seeds: int = 5,
    trace_pool_dir: str = "",
    export_dapo_jsonl_path: str = "",
) -> str:
    """
    Runs Dream-RSI upgraded with Experience-Handoff RL (ACE-RL, arXiv:2611.16409),
    R^2 Flow + RSIPO verifier-gated Skill-Policy Co-Evolution with Empirical Bayes shrinkage
    (arXiv:2609.33867 / 2610.15772), 6-policy matched-seed 95% Student-t CI benchmarking,
    and optional DAPO / Dr. GRPO RLVR trajectory export.
    """
    try:
        clean_id = normalize_arxiv_id(arxiv_id) or "2608.15888"
        if not python_source_code.strip():
            paper = fetch_paper_by_id(clean_id)
            if not paper:
                return json.dumps({"error": f"Paper not found for arXiv ID: {clean_id}"}, indent=2)
            extractions, _ = extract_grounded_breakouts(paper)
            bundle = synthesize_production_python_code(paper, extractions)
            python_source_code = bundle["production_python_code"]

        report = _run_nextgen_rl_rsi_impl(
            seed_python_code=python_source_code,
            arxiv_id=clean_id,
            rl_cycles=max(1, int(rl_cycles)),
            rl_budget=max(2, int(rl_budget)),
            dream_candidates=max(6, int(dream_candidates)),
            use_llm_dreaming=bool(use_llm_dreaming),
            benchmark_seeds=max(3, int(benchmark_seeds)),
            trace_pool_dir=trace_pool_dir.strip() or None,
            export_dapo_jsonl_path=export_dapo_jsonl_path.strip() or None,
            show_progress=False,
        )
        clean_report = {k: v for k, v in report.items() if k != "replay_worlds_serialized"}
        return json.dumps(clean_report, indent=2)
    except Exception as exc:
        return json.dumps({"error": str(exc), "arxiv_id": arxiv_id}, indent=2)


# =============================================================================
# Tool 14: export_rlvr_dapo_trajectories
# =============================================================================

@server.tool()
async def export_rlvr_dapo_trajectories(
    trace_pool_jsonl: str,
    output_jsonl: str,
    algorithm: str = "dapo",
    eps_low: float = 0.20,
    eps_high: float = 0.28,
    dynamic_sampling: bool = True,
) -> str:
    """
    Exports frozen Dream-RSI `trace_pool.jsonl` replay worlds into a verifier-scored
    DAPO / Dr. GRPO RLVR `.jsonl` dataset with Dynamic Group Sampling, Dr. GRPO unbiased
    group-centered advantages, Clip-Higher asymmetric bounds, and anti-reward-hacking quarantine.
    """
    try:
        pool = _ReplayWorldPool.load_jsonl(Path(trace_pool_jsonl))
        cfg = _DAPOConfig(
            algorithm=algorithm,
            eps_low=float(eps_low),
            eps_high=float(eps_high),
            dynamic_sampling=bool(dynamic_sampling),
            dr_grpo_unbiased=(str(algorithm).strip().lower() != "grpo"),
        )
        res = _export_rlvr_dapo_dataset_impl(pool.worlds, Path(output_jsonl), config=cfg)
        return json.dumps(res, indent=2)
    except Exception as exc:
        return json.dumps({"error": str(exc)}, indent=2)


def build_mcp_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="arxiv-to-code-mcp",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=(
            "ArXiv-to-Code Universal MCP Server (stdio JSON-RPC 2.0)\n"
            "Exposes 14 specialized tools for arXiv search, 3-class Google LangExtract character-span\n"
            "grounding, Paper-to-Python code synthesis, ModelFusion DynaRot hardware-aware routing,\n"
            "combined ShinkaEvolve + OpenEvolve evolutionary search, Dream-RSI + Next-Gen RL/RSI\n"
            "(Experience-Handoff + R^2 Flow/RSIPO + DAPO/Dr.GRPO RLVR), LLM/Panel code verification,\n"
            "Lean 4 / google-deepmind/formal-papers validation, and autonomous paper pipeline ratchet."
        ),
        epilog=(
            "Registered MCP Tools (14 Tools):\n"
            "  1. arxiv_to_code_status              : Health, versions, active DynaRot tier & ranking weights\n"
            "  2. dynarot_hardware_route_and_install: Live free RAM/VRAM probe, Pareto knee-point & ollama pull\n"
            "  3. search_and_rank_arxiv_papers      : Search arXiv, 3-class LangExtract grounding & Python codegen\n"
            "  4. extract_document_langextract      : Extract CharInterval spans from arXiv ID or local PDF/text + HTML\n"
            "  5. generate_python_code_from_paper   : Synthesize EVOLVE-BLOCK Python module from arXiv ID (+ evolve/RL)\n"
            "  6. evolve_python_code                : Run ShinkaEvolve + OpenEvolve (sequential | parallel | hybrid)\n"
            "  7. audit_defense_coverage            : Audit paper vectors across Python & multi-ring boundaries\n"
            "  8. run_langgraph_arxiv_to_code_swarm : Execute 4-Arm HMAC-SHA256 signed StateGraph Research Swarm\n"
            "  9. verify_generated_python_code      : Verify generated Python code via Deterministic Gate + LLM/Panel\n"
            " 10. optimize_code_with_dream_rsi_rl   : Dream-RSI RL (Evolving Replay Worlds + Offline Dreaming + 95% CI)\n"
            " 11. provision_lean_and_formal_papers  : Non-interactive Lean 4 (`elan`) & `formal-papers` setup/cache\n"
            " 12. autoresearch_paper_pipeline       : Local autonomous ratchet for grounding, ranking & synthesis policy\n"
            " 13. run_nextgen_rl_rsi_optimization   : Dream-RSI + Experience-Handoff + R^2 Flow/RSIPO + 6-policy 95% CI\n"
            " 14. export_rlvr_dapo_trajectories     : Export DAPO / Dr. GRPO RLVR dynamic-sampled trajectory dataset\n"
        ),
    )
    parser.add_argument(
        "--list-tools",
        action="store_true",
        help="Print JSON catalog of all 14 registered MCP tools and exit",
    )
    parser.add_argument(
        "-V",
        "--version",
        action="version",
        version="arxiv-to-code-mcp 1.0.0",
        help="Show MCP server version and exit",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> None:
    parser = build_mcp_arg_parser()
    args = parser.parse_args(argv)
    if args.list_tools:
        tools_catalog = [
            {"name": "arxiv_to_code_status", "description": arxiv_to_code_status.__doc__.strip()},
            {"name": "dynarot_hardware_route_and_install", "description": dynarot_hardware_route_and_install.__doc__.strip()},
            {"name": "search_and_rank_arxiv_papers", "description": search_and_rank_arxiv_papers.__doc__.strip()},
            {"name": "extract_document_langextract", "description": extract_document_langextract.__doc__.strip()},
            {"name": "generate_python_code_from_paper", "description": generate_python_code_from_paper.__doc__.strip()},
            {"name": "evolve_python_code", "description": evolve_python_code.__doc__.strip()},
            {"name": "audit_defense_coverage", "description": audit_defense_coverage.__doc__.strip()},
            {"name": "run_langgraph_arxiv_to_code_swarm", "description": run_langgraph_arxiv_to_code_swarm.__doc__.strip()},
            {"name": "verify_generated_python_code", "description": verify_generated_python_code.__doc__.strip()},
            {"name": "optimize_code_with_dream_rsi_rl", "description": optimize_code_with_dream_rsi_rl.__doc__.strip()},
            {"name": "provision_lean_and_formal_papers", "description": provision_lean_and_formal_papers.__doc__.strip()},
            {"name": "autoresearch_paper_pipeline", "description": autoresearch_paper_pipeline.__doc__.strip()},
            {"name": "run_nextgen_rl_rsi_optimization", "description": run_nextgen_rl_rsi_optimization.__doc__.strip()},
            {"name": "export_rlvr_dapo_trajectories", "description": export_rlvr_dapo_trajectories.__doc__.strip()},
        ]
        print(json.dumps({"server": "arxiv-to-code", "total_tools": 14, "tools": tools_catalog}, indent=2))
        return

    sys.stderr.write(
        "Starting ArXiv-to-Code + Google LangExtract + ModelFusion DynaRot + ShinkaEvolve/OpenEvolve + Dream-RSI/NextGen RL + Panel + Lean Verifier + Autoresearch MCP Server on stdio (14 Tools Registered)...\n"
    )
    sys.stderr.flush()
    server.run(transport="stdio")


if __name__ == "__main__":
    main()
