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
import os
import re
import sys
from pathlib import Path
from typing import Any, Callable, Dict, List, Literal, Optional, Tuple

from .autoresearch_engine import (
    PaperPipelineStrategy as _PaperPipelineStrategy,
    run_autoresearch_paper_pipeline as _run_autoresearch_paper_pipeline_impl,
    run_topic_autoresearch_pipeline as _run_topic_autoresearch_pipeline_impl,
)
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
from .evolve_engine import evaluate_python_candidate, run_combined_shinka_openevolve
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
    search_and_rank_papers_and_repos,
)
from .lean_provisioner import (
    DEFAULT_LEAN_TOOLCHAIN,
    ensure_formal_papers_repo,
    ensure_lean_installed,
    get_lean_versions,
    hydrate_formal_papers_cache,
)
from .llm_verifier import (
    evaluate_deterministic_hard_fail as _evaluate_deterministic_hard_fail,
    run_deterministic_code_verification as _run_deterministic_code_verification,
    verify_generated_python_code as _verify_generated_python_code_impl,
)
from .ollama_provisioner import (
    dynamically_provision_ollama_and_models as _dynamically_provision_ollama_and_models_impl,
    ensure_models_for_pipeline as _ensure_models_for_pipeline_impl,
)
from .panel_verifier import run_model_panel_verification as _run_model_panel_verification_impl
from .multi_prover_orchestrator import run_multi_ecosystem_verification as _run_multi_ecosystem_verification_impl
from .python_code_generator import synthesize_code_from_repo, synthesize_production_python_code
from .repo_discovery import (
    fetch_github_repo_context,
    parse_github_repo_slug,
)
from .sandbox_runner import ensure_exec_allowed
from .spec_extractor import extract_paper_specification, extract_repo_specification
from .swarm import run_langgraph_research_swarm
from .verifier_provisioner import (
    detect_all_verifiers as _detect_all_verifiers_impl,
    provision_verifiers as _provision_verifiers_impl,
)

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

    def run(self, transport: Literal["stdio", "sse", "streamable-http"] = "stdio") -> None:
        real_server: Any = None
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
            raise RuntimeError(
                f"[{self.name}] The 'mcp' Python SDK is required to run the {transport} MCP server "
                "(install with `pip install mcp>=1.0.0`)."
            )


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
    lean_cwd = (
        Path(__file__).resolve().parents[2] / "formal" / "lean4"
        if (Path(__file__).resolve().parents[2] / "formal" / "lean4").is_dir()
        else None
    )
    lean_info = get_lean_versions(cwd=lean_cwd)
    lean_wdac_blocked = bool(lean_info.get("wdac_blocked", False))
    lean_bins = lean_info.get("binaries") or {}
    lean_rcs = lean_info.get("exit_codes") or {}
    lake_available = bool((not lean_wdac_blocked) and lean_bins.get("lake") and lean_rcs.get("lake") == 0)
    lean_available = bool((not lean_wdac_blocked) and lean_bins.get("lean") and lean_rcs.get("lean") == 0)
    ollama_available = routing.routed_by == "modelfusion_dynarot_quorum_calibrated"
    gpu_or_cpu_mode = "gpu" if routing.hardware.get("has_usable_gpu") else "cpu"
    return json.dumps(
        {
            "server": "arxiv-to-code",
            "status": "operational",
            "target_code_generation_language": "python",
            "evolve_pipeline": "ShinkaEvolve (UCB + Meta-Scratchpad + Novelty Rejection) + OpenEvolve (Multi-Island MAP-Elites)",
            "evolve_block_convention": "# EVOLVE-BLOCK-START ... # EVOLVE-BLOCK-END",
            "python_version": sys.version.split()[0],
            "langextract_version": getattr(lx, "__version__", "not_installed"),
            "langextract_installed": getattr(lx, "__version__", "not_installed") != "not_installed",
            "arxiv_client": "stdlib_urllib_atom",
            "arxiv_version": getattr(arxiv, "__version__", "2.1.3-atom-stdlib"),
            "lean_wdac_blocked": lean_wdac_blocked,
            "lake_available": lake_available,
            "lean_available": lean_available,
            "ollama_available": ollama_available,
            "gpu_or_cpu_mode": gpu_or_cpu_mode,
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
            "lean_toolchain": lean_info,
            "formal_papers_hub": FormalPapersHubIndex().inventory_summary(),
            "formal_verifiers": _detect_all_verifiers_impl(),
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
    generations: int = 3,
    num_islands: int = 3,
    evolve_count: int = 1,
    use_ollama_llm: bool = False,
    allow_unsandboxed: bool = False,
    verify_formal_gate: bool = True,
    run_formal_provers: bool = False,
    include_github_repos: bool = False,
    max_repos: int = 5,
) -> str:
    """
    Search arXiv for research papers (and optionally GitHub repositories), extract 3-class
    source-grounded spans using Google LangExtract, rank papers from highest to lowest (0-100 score),
    synthesize runnable production Python code for each paper, and optionally evolve the code with
    ShinkaEvolve + OpenEvolve.
    """
    try:
        if evolve and use_ollama_llm:
            ensure_exec_allowed(
                untrusted_llm=True,
                allow_unsandboxed=bool(allow_unsandboxed),
                operation="MCP search_and_rank_arxiv_papers(evolve=True, use_ollama_llm=True)",
            )
        github_repositories: List[Dict[str, Any]] = []
        repo_discovery_mode: Optional[str] = None
        if include_github_repos:
            combined = search_and_rank_papers_and_repos(
                query=query,
                max_papers=max(1, min(int(max_results), 25)),
                max_repos=max(1, min(int(max_repos), 25)),
                allow_network=True,
                min_score=float(min_score),
                only_novel_enhancements=bool(only_novel_enhancements),
            )
            github_repositories = list(combined.get("repositories") or [])
            repo_discovery_mode = str(combined.get("repo_discovery_mode") or "offline_fixture")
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
        eff_gens = max(1, int(generations))
        eff_islands = max(1, int(num_islands))
        eff_evolve_count = max(1, int(evolve_count))
        for item in ranked:
            paper_spec = extract_paper_specification(item, fetch_full_text=False)
            py_bundle = synthesize_production_python_code(item, item.get("extractions", []), spec=paper_spec)
            item["generated_python_code"] = py_bundle
            det_status = str(py_bundle.get("detector_status", "unknown"))
            item["detector_status"] = det_status
            item["paper_role"] = str(getattr(paper_spec, "paper_role", "unknown"))
            item["provenance_label"] = str(getattr(paper_spec, "provenance_label", "unknown"))
            item["implementability"] = str(getattr(paper_spec, "implementability", "unknown"))
            if evolve:
                base_det = _run_deterministic_code_verification(
                    py_bundle["production_python_code"],
                    arxiv_id=py_bundle["clean_arxiv_id"],
                )
                baseline_ok = not _evaluate_deterministic_hard_fail(base_det)
                item["baseline_verified"] = baseline_ok
                if (
                    baseline_ok
                    and det_status != "no_detector_implemented"
                    and item["implementability"] != "unsupported"
                ):
                    item["evolution_report"] = run_combined_shinka_openevolve(
                        seed_python_code=py_bundle["production_python_code"],
                        arxiv_id=py_bundle["clean_arxiv_id"],
                        mode=evolve_mode,
                        generations=eff_gens,
                        num_islands=eff_islands,
                        evolve_count=eff_evolve_count,
                        dynarot_decision=dynarot_decision,
                        use_ollama_llm=bool(use_ollama_llm),
                        allow_unsandboxed=bool(allow_unsandboxed),
                        verify_formal_gate=bool(verify_formal_gate),
                        run_formal_provers=bool(run_formal_provers),
                    )
                else:
                    reason = (
                        "baseline_verification_failed"
                        if not baseline_ok
                        else f"skipped_unsupported_or_no_detector ({det_status})"
                    )
                    item["evolution_report"] = {"skipped": True, "reason": reason}
            title_trunc = item["title"][:50] + "..." if len(item["title"]) > 50 else item["title"]
            repo_str = item.get("code_repo_url") or "N/A"
            lines.append(
                f"| #{item['rank_position']} | [{item['arxiv_id']}]({item['url']}) | {item['rank_score']}/100 | "
                f"`{item['priority_tier']}` | {title_trunc} | {repo_str} | `Python` |"
            )

        payload: Dict[str, Any] = {
            "query": query,
            "total_ranked": len(ranked),
            "only_novel_enhancements": only_novel_enhancements,
            "evolve_enabled": evolve,
            "evolve_config": {
                "evolve_mode": evolve_mode,
                "generations": eff_gens,
                "num_islands": eff_islands,
                "evolve_count": eff_evolve_count,
                "use_ollama_llm": bool(use_ollama_llm),
                "verify_formal_gate": bool(verify_formal_gate),
                "run_formal_provers": bool(run_formal_provers),
            },
            "dynarot_model_routing": dynarot_decision.to_dict(),
            "ranked_markdown_table": "\n".join(lines),
            "ranked_articles": ranked,
            "filtered_out_already_implemented": filtered_out,
        }
        if include_github_repos:
            payload["include_github_repos"] = True
            payload["repo_discovery_mode"] = repo_discovery_mode
            payload["github_repositories"] = github_repositories
        return json.dumps(payload, indent=2)
    except Exception as exc:
        return json.dumps({"error": str(exc), "query": query}, indent=2)


# =============================================================================
# Tool 4: extract_document_langextract
# =============================================================================

_ARXIV_ID_CORE = r"(?:\d{4}\.\d{4,5}|[A-Za-z\-]+(?:\.[A-Za-z]{2})?/\d{7})(?:v\d+)?"
_ARXIV_ID_INPUT_RE = re.compile(
    rf"^(?:(?:arxiv:\s*)?{_ARXIV_ID_CORE}|https?://(?:www\.|export\.)?arxiv\.org/(?:abs|pdf|e-print)/{_ARXIV_ID_CORE}(?:\.pdf)?)$",
    flags=re.IGNORECASE,
)


def _is_path_within_any(candidate_nc: str, roots_nc: List[str]) -> bool:
    for root_nc in roots_nc:
        try:
            if os.path.commonpath([root_nc, candidate_nc]) == root_nc:
                return True
        except ValueError:
            continue
    return False


def _validate_mcp_path_root(
    raw_path: str,
    env_var: str,
    label: str,
    *,
    default_cwd: bool = False,
) -> Tuple[Optional[Path], Optional[str]]:
    """Checks lexical + resolved containment of `raw_path` under `env_var` (or cwd if `default_cwd`)."""
    cleaned = (raw_path or "").strip()
    root_env = os.environ.get(env_var, "").strip()
    if not root_env and not default_cwd:
        return Path(cleaned).expanduser(), None
    denied = (
        f"Access denied: {label} '{raw_path}' is outside the allowed root. "
        f"Set {env_var} to permit."
    )
    if "\x00" in cleaned:
        return None, denied
    raw_roots = [Path(root_env).expanduser()] if root_env else [Path.cwd()]
    resolved_roots_nc = [os.path.normcase(str(r.resolve())) for r in raw_roots]
    lexical_roots_nc = [os.path.normcase(os.path.abspath(str(r))) for r in raw_roots] + resolved_roots_nc
    expanded = Path(cleaned).expanduser()
    lexical_nc = os.path.normcase(os.path.abspath(str(expanded)))
    if not _is_path_within_any(lexical_nc, lexical_roots_nc):
        return None, denied
    resolved = expanded.resolve(strict=False)
    if not _is_path_within_any(os.path.normcase(str(resolved)), resolved_roots_nc):
        return None, denied
    return resolved, None


def _validate_mcp_repo_url(raw_repo_url: str) -> Tuple[Optional[str], bool, Optional[str]]:
    """
    Validates `repo_url` passed to MCP tools:
      - Allows strict GitHub HTTPS URLs (`https://github.com/<owner>/<repo>`) or `<owner>/<repo>` slugs
        without ever touching the local filesystem (`allow_local_path=False`).
      - Rejects non-GitHub URLs, non-HTTPS schemes, SSRF hosts, and traversal/control characters.
      - Allows local repository directories ONLY when strictly inside `ARXIV_TO_CODE_ALLOWED_DOC_ROOT`
        (or `cwd` if unset) via lexical + resolved containment before disk stat (`allow_local_path=True`).
    """
    cleaned = (raw_repo_url or "").strip()
    if not cleaned or any(ord(ch) < 32 or ch == "\x7f" for ch in cleaned):
        return None, False, f"Access denied: invalid repo_url {raw_repo_url!r}."

    # Reject any non-GitHub / non-HTTPS scheme URLs immediately (no filesystem fallback)
    if "://" in cleaned:
        try:
            owner, repo = parse_github_repo_slug(cleaned)
            return f"{owner}/{repo}", False, None
        except ValueError as exc:
            return None, False, f"Access denied: disallowed repo_url '{raw_repo_url}' ({exc})."

    # Reject obvious local-path syntax before slug parsing unless validated against allowed doc root
    looks_local = (
        cleaned.startswith(("/", "\\", "./", "../", ".\\", "..\\", "~/"))
        or "\\" in cleaned
        or (len(cleaned) >= 2 and cleaned[0].isalpha() and cleaned[1] == ":")
    )
    if not looks_local:
        try:
            owner, repo = parse_github_repo_slug(cleaned)
            return f"{owner}/{repo}", False, None
        except ValueError:
            pass

    resolved, err = _validate_mcp_path_root(
        cleaned,
        "ARXIV_TO_CODE_ALLOWED_DOC_ROOT",
        "repo_url",
        default_cwd=True,
    )
    if err is not None or resolved is None:
        return None, False, err or f"Access denied: disallowed repo_url '{raw_repo_url}'."
    return str(resolved), True, None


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
        raw_ref = (arxiv_id_or_path or "").strip()
        if not raw_ref:
            return json.dumps({"error": f"Paper or file not found: {arxiv_id_or_path}"}, indent=2)
        if _ARXIV_ID_INPUT_RE.match(raw_ref):
            clean_id = normalize_arxiv_id(raw_ref)
            fetched = fetch_paper_by_id(clean_id)
            if not fetched:
                return json.dumps({"error": f"Paper or file not found: {arxiv_id_or_path}"}, indent=2)
            paper = fetched
        else:
            denied_payload = json.dumps(
                {
                    "error": (
                        f"Access denied: local file '{arxiv_id_or_path}' is outside the allowed document root. "
                        "Set ARXIV_TO_CODE_ALLOWED_DOC_ROOT to permit."
                    ),
                    "arxiv_id_or_path": arxiv_id_or_path,
                },
                indent=2,
            )
            if "\x00" in raw_ref:
                return denied_payload
            allowed_root_env = os.environ.get("ARXIV_TO_CODE_ALLOWED_DOC_ROOT", "").strip()
            raw_roots = [Path(allowed_root_env).expanduser()] if allowed_root_env else [Path.cwd()]
            resolved_roots_nc = [os.path.normcase(str(r.resolve())) for r in raw_roots]
            lexical_roots_nc = [os.path.normcase(os.path.abspath(str(r))) for r in raw_roots] + resolved_roots_nc
            expanded_cand = Path(raw_ref).expanduser()
            lexical_cand_nc = os.path.normcase(os.path.abspath(str(expanded_cand)))
            # Reject outside paths lexically BEFORE calling resolve()/exists() so symlinks/junctions
            # outside the root and OS stat calls cannot act as a file-existence oracle.
            if not _is_path_within_any(lexical_cand_nc, lexical_roots_nc):
                return denied_payload
            resolved_cand = expanded_cand.resolve(strict=False)
            if not _is_path_within_any(os.path.normcase(str(resolved_cand)), resolved_roots_nc):
                return denied_payload
            if not (resolved_cand.exists() and resolved_cand.is_file()):
                return json.dumps({"error": f"Paper or file not found: {arxiv_id_or_path}"}, indent=2)
            doc_text = extract_text_from_document_path(str(resolved_cand))
            paper = {
                "arxiv_id": resolved_cand.stem,
                "title": f"Local Document: {resolved_cand.name}",
                "published": "2026-01-01",
                "published_year": 2026,
                "url": f"file:///{resolved_cand.as_posix()}",
                "pdf_url": "",
                "authors": ["Local Document Author"],
                "summary": doc_text,
                "comments": "",
            }

        extractions, annotated_doc = extract_grounded_breakouts(
            paper,
            use_llm_extract=bool(use_google_langextract_llm),
            llm_model_id=langextract_model_id.strip() or None,
        )
        rank_info = compute_article_rank(paper, extractions)

        saved_html = None
        if output_html_path.strip():
            raw_out = output_html_path.strip()
            allowed_out_env = os.environ.get("ARXIV_TO_CODE_ALLOWED_OUTPUT_ROOT", "").strip()
            if allowed_out_env:
                out_denied_payload = json.dumps(
                    {
                        "error": (
                            f"Access denied: output HTML path '{output_html_path}' is outside the allowed output root. "
                            "Update ARXIV_TO_CODE_ALLOWED_OUTPUT_ROOT to permit."
                        ),
                        "output_html_path": output_html_path,
                    },
                    indent=2,
                )
                if "\x00" in raw_out:
                    return out_denied_payload
                raw_out_roots = [Path(allowed_out_env).expanduser()]
                resolved_out_roots_nc = [os.path.normcase(str(r.resolve())) for r in raw_out_roots]
                lexical_out_roots_nc = [os.path.normcase(os.path.abspath(str(r))) for r in raw_out_roots] + resolved_out_roots_nc
                expanded_out = Path(raw_out).expanduser()
                lexical_out_nc = os.path.normcase(os.path.abspath(str(expanded_out)))
                if not _is_path_within_any(lexical_out_nc, lexical_out_roots_nc):
                    return out_denied_payload
                resolved_out = expanded_out.resolve(strict=False)
                if not _is_path_within_any(os.path.normcase(str(resolved_out)), resolved_out_roots_nc):
                    return out_denied_payload
                saved_html = generate_interactive_html(annotated_doc, str(resolved_out))
            else:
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
    num_islands: int = 3,
    evolve_count: int = 1,
    use_ollama_llm: bool = False,
    verify_formal_gate: bool = True,
    run_formal_provers: bool = False,
    repo_url: Optional[str] = None,
    apply_autoresearch_strategy: bool = False,
    optimize_with_rl: bool = False,
    use_rl: bool = False,
    rl_cycles: int = 3,
    verify_llm: bool = False,
    verify_model: str = "",
    auto_repair: bool = False,
    max_repair_attempts: int = 3,
    synth_llm: bool = False,
    synth_llm_model: str = "",
    max_llm_synth_attempts: int = 2,
    fetch_full_text: bool = False,
    extract_spec_llm: bool = False,
    verify_lean: bool = False,
    allow_unsandboxed: bool = False,
) -> str:
    """
    Fetch an arXiv paper by ID (e.g. '2608.15888' or '2603.02277') or GitHub repository
    (`repo_url`), run Google LangExtract 3-class character-interval source grounding, synthesize
    complete production Python code with `# EVOLVE-BLOCK-START` / `# EVOLVE-BLOCK-END` markers
    and unit tests, optionally apply the autoresearch strategy, evolve it with ShinkaEvolve +
    OpenEvolve, optionally optimize with Dream-RSI RL (`use_rl=True` / `optimize_with_rl=True`),
    verify with Ruff + mypy + fuzzing + pytest + LLM judge, and auto-repair failing gates.
    """
    try:
        clean_repo_ref: Optional[str] = None
        allow_local_repo = False
        if repo_url is not None and repo_url.strip():
            clean_repo_ref, allow_local_repo, repo_err = _validate_mcp_repo_url(repo_url)
            if repo_err is not None or clean_repo_ref is None:
                return json.dumps({"error": repo_err, "repo_url": repo_url}, indent=2)

        if auto_repair or synth_llm or (evolve and use_ollama_llm):
            ensure_exec_allowed(
                untrusted_llm=True,
                allow_unsandboxed=bool(allow_unsandboxed),
                operation="MCP generate_python_code_from_paper(auto_repair / synth_llm / use_ollama_llm)",
            )

        active_strategy: Optional[_PaperPipelineStrategy] = None
        autoresearch_summary: Optional[Dict[str, Any]] = None
        if apply_autoresearch_strategy:
            ar_res = _run_autoresearch_paper_pipeline_impl(
                max_iterations=1,
                budget_seconds=10.0,
                use_llm=False,
                out_dir=output_dir.strip() or None,
                benchmark_iterations=4,
            )
            active_strategy = _PaperPipelineStrategy.from_dict(ar_res["best_strategy"])
            autoresearch_summary = {
                "status": ar_res.get("status"),
                "baseline_score": ar_res.get("baseline_score"),
                "best_score": ar_res.get("best_score"),
                "invariants_all_satisfied": ar_res.get("invariants_all_satisfied"),
            }

        router = DynaRotModelRouter()
        eff_gens = max(1, int(generations))
        eff_islands = max(1, int(num_islands))
        eff_evolve_count = max(1, int(evolve_count))
        eff_use_rl = bool(use_rl or optimize_with_rl)

        if clean_repo_ref is not None:
            repo_ctx = fetch_github_repo_context(
                clean_repo_ref,
                allow_network=True,
                allow_local_path=allow_local_repo,
            )
            paper_spec = extract_repo_specification(
                repo_ctx,
                allow_network=True,
                allow_local_path=allow_local_repo,
                use_llm=bool(extract_spec_llm),
            )
            clean_id = paper_spec.arxiv_id
            paper = {
                "arxiv_id": clean_id,
                "title": paper_spec.title,
                "summary": repo_ctx.readme_excerpt or repo_ctx.architecture_summary or repo_ctx.repo.description,
                "authors": list(paper_spec.authors),
                "code_repo_url": repo_ctx.repo.html_url,
                "has_code_repo": True,
                "published_year": 2026,
            }
            extractions, _ = extract_grounded_breakouts(paper, strategy=active_strategy)
            rank_info = compute_article_rank(paper, extractions, strategy=active_strategy)
            code_bundle = synthesize_code_from_repo(
                repo_ctx,
                spec=paper_spec,
                use_llm=bool(synth_llm),
                allow_network=True,
                allow_local_path=allow_local_repo,
                output_dir=output_dir.strip() or None,
                strategy=active_strategy,
                llm_synth_model=synth_llm_model.strip() or None,
                max_llm_synth_attempts=max(1, int(max_llm_synth_attempts)),
                allow_unsandboxed=bool(allow_unsandboxed),
                verify_formal_provers=bool(run_formal_provers),
            )
            dynarot_decision = router.route(prompt=f"Generate and evolve Python code for {clean_id}")
        else:
            clean_id = normalize_arxiv_id(arxiv_id)
            fetched_paper = fetch_paper_by_id(clean_id)
            if not fetched_paper:
                return json.dumps({"error": f"Paper not found for arXiv ID: {clean_id}"}, indent=2)
            paper = fetched_paper
            extractions, _ = extract_grounded_breakouts(paper, strategy=active_strategy)
            rank_info = compute_article_rank(paper, extractions, strategy=active_strategy)
            paper["code_repo_url"] = rank_info.get("code_repo_url", paper.get("code_repo_url", ""))
            paper_spec = extract_paper_specification(
                paper,
                fetch_full_text=bool(fetch_full_text or extract_spec_llm),
                use_llm=bool(extract_spec_llm),
            )
            code_bundle = synthesize_production_python_code(
                paper,
                extractions,
                output_dir=output_dir.strip() or None,
                strategy=active_strategy,
                spec=paper_spec,
                use_llm_synth=bool(synth_llm),
                llm_synth_model=synth_llm_model.strip() or None,
                max_llm_synth_attempts=max(1, int(max_llm_synth_attempts)),
                allow_unsandboxed=bool(allow_unsandboxed),
                verify_formal_provers=bool(run_formal_provers),
            )
            dynarot_decision = router.route(prompt=f"Generate and evolve Python code for arXiv:{clean_id}")

        baseline_verified: Optional[bool] = None
        can_optimize = True
        if evolve or eff_use_rl:
            base_det = _run_deterministic_code_verification(
                code_bundle["production_python_code"],
                arxiv_id=code_bundle["clean_arxiv_id"],
            )
            baseline_verified = not _evaluate_deterministic_hard_fail(base_det)
            det_status = str(code_bundle.get("detector_status", "unknown"))
            can_optimize = (
                baseline_verified
                and det_status != "no_detector_implemented"
                and str(paper_spec.implementability) != "unsupported"
            )

        evolution_report = None
        if evolve and can_optimize:
            evolution_report = run_combined_shinka_openevolve(
                seed_python_code=code_bundle["production_python_code"],
                arxiv_id=code_bundle["clean_arxiv_id"],
                mode=evolve_mode,
                generations=eff_gens,
                num_islands=eff_islands,
                evolve_count=eff_evolve_count,
                elites_dir=output_dir.strip() or None,
                dynarot_decision=dynarot_decision,
                use_ollama_llm=bool(use_ollama_llm),
                allow_unsandboxed=bool(allow_unsandboxed),
                verify_formal_gate=bool(verify_formal_gate),
                run_formal_provers=bool(run_formal_provers),
                strategy=active_strategy,
            )
        elif evolve:
            evolution_report = {
                "skipped": True,
                "reason": "baseline_verification_failed" if baseline_verified is False else "unsupported_or_no_detector",
            }

        rl_report = None
        if eff_use_rl and can_optimize:
            rl_seed = (
                evolution_report["champion_candidate"]["source_code"]
                if (evolution_report is not None and "champion_candidate" in evolution_report)
                else code_bundle["production_python_code"]
            )
            rl_raw = _run_dream_rsi_rl_impl(
                seed_python_code=rl_seed,
                arxiv_id=code_bundle["clean_arxiv_id"],
                rl_cycles=max(1, int(rl_cycles)),
                rl_budget=10,
                dream_candidates=18,
                use_llm_dreaming=False,
                benchmark_seeds=5,
                dynarot_decision=dynarot_decision,
                show_progress=False,
                enable_experience_handoff=bool(optimize_with_rl),
                enable_skill_coevolution=bool(optimize_with_rl),
                verify_formal_gate=bool(verify_formal_gate),
                run_formal_provers=bool(run_formal_provers),
                strategy_dict=active_strategy.to_dict() if active_strategy is not None else None,
            )
            rl_report = {k: v for k, v in rl_raw.items() if k != "replay_worlds_serialized"}
        elif eff_use_rl:
            rl_report = {
                "skipped": True,
                "reason": "baseline_verification_failed" if baseline_verified is False else "unsupported_or_no_detector",
            }

        verification_report = None
        if verify_llm or auto_repair:
            base_m = evaluate_python_candidate(
                code_bundle["production_python_code"],
                candidate_id=f"mcp-synth-{code_bundle['clean_arxiv_id']}",
            )
            cands = [
                (
                    (1 if (base_m.error is None and base_m.tests_total > 0 and base_m.tests_passed >= base_m.tests_total) else 0, float(base_m.total_fitness)),
                    "synthesized",
                    code_bundle["production_python_code"],
                )
            ]
            if evolution_report is not None and "champion_metrics" in evolution_report:
                em = evolution_report["champion_metrics"]
                cands.append(((1 if (em.get("error") is None and em.get("tests_total", 0) > 0 and em.get("tests_passed", 0) >= em.get("tests_total", 0)) else 0, float(em["total_fitness"])), "evolved_champion", evolution_report["champion_candidate"]["source_code"]))
            if rl_report is not None and "champion_metrics" in rl_report:
                rm = rl_report["champion_metrics"]
                cands.append(((1 if (rm.get("error") is None and rm.get("tests_total", 0) > 0 and rm.get("tests_passed", 0) >= rm.get("tests_total", 0)) else 0, float(rm["total_fitness"])), "rl_dream_rsi_champion", rl_report["champion_candidate"]["source_code"]))
            _, stage_label, target_code = max(cands, key=lambda x: x[0])
            ver_obj = _verify_generated_python_code_impl(
                source_code=target_code,
                paper=paper,
                extractions=extractions,
                code_stage=stage_label,
                model_id=verify_model.strip() or None,
                dynarot_decision=dynarot_decision,
                enable_llm=True,
                verify_lean=bool(verify_lean),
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

        formal_papers_verification = None
        if verify_lean and verification_report is None:
            formal_papers_verification = verify_generated_code_with_formal_papers(
                source_code=code_bundle["production_python_code"],
                arxiv_id=code_bundle["clean_arxiv_id"],
                extractions=extractions,
            )

        out_payload: Dict[str, Any] = {
            "arxiv_id": paper["arxiv_id"],
            "title": paper["title"],
            "rank_score": rank_info["total_score"],
            "priority_tier": rank_info["priority_tier"],
            "baseline_verified": baseline_verified,
            "dynarot_model_routing": dynarot_decision.to_dict(),
            "grounded_extractions": extractions,
            "generated_python_code": code_bundle,
            "evolution_report": evolution_report,
            "rl_report": rl_report,
            "verification_report": verification_report,
            "formal_papers_verification": formal_papers_verification,
            "printable_code_bundle_markdown": code_bundle["printable_code_bundle_markdown"],
        }
        if autoresearch_summary is not None:
            out_payload["autoresearch_strategy_summary"] = autoresearch_summary
        return json.dumps(out_payload, indent=2)
    except Exception as exc:
        return json.dumps({"error": str(exc), "arxiv_id": arxiv_id, "repo_url": repo_url}, indent=2)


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
    use_ollama_llm: bool = False,
    allow_unsandboxed: bool = False,
    verify_formal_gate: bool = True,
    run_formal_provers: bool = False,
) -> str:
    """
    Runs `evolve_count` cycles of the combined ShinkaEvolve + OpenEvolve evolutionary search pipeline
    on a standalone Python file (or synthesizes one from `arxiv_id` first if `python_source_code` is omitted).
    Supports `sequential` (Stage 1 ShinkaEvolve -> Stage 2 OpenEvolve MAP-Elites),
    `parallel` (cross-pollinating ensemble sharing `elites_dir`), `hybrid`, `shinka`, and `openevolve` modes.
    """
    try:
        if use_ollama_llm:
            ensure_exec_allowed(
                untrusted_llm=True,
                allow_unsandboxed=bool(allow_unsandboxed),
                operation="MCP evolve_python_code(use_ollama_llm=True)",
            )
        clean_id = normalize_arxiv_id(arxiv_id) or "2603.02277"
        if not python_source_code.strip():
            paper = fetch_paper_by_id(clean_id)
            if not paper:
                return json.dumps({"error": f"Paper not found for arXiv ID: {clean_id}"}, indent=2)
            extractions, _ = extract_grounded_breakouts(paper)
            paper_spec = extract_paper_specification(paper, fetch_full_text=False)
            bundle = synthesize_production_python_code(paper, extractions, spec=paper_spec)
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
            use_ollama_llm=bool(use_ollama_llm),
            allow_unsandboxed=bool(allow_unsandboxed),
            verify_formal_gate=bool(verify_formal_gate),
            run_formal_provers=bool(run_formal_provers),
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
            paper_spec = extract_paper_specification(paper, fetch_full_text=False)
            code_bundle = synthesize_production_python_code(paper, exts, spec=paper_spec)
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
    generations: int = 3,
    num_islands: int = 3,
    evolve_count: int = 1,
    use_ollama_llm: bool = False,
    allow_unsandboxed: bool = False,
    repo_url: Optional[str] = None,
    enable_autoresearch: bool = False,
    enable_dream_rsi: bool = True,
    enable_nextgen_rl: bool = True,
) -> str:
    """
    Executes the 4-Arm HMAC-SHA256 signed ArXiv-to-Code Swarm (linear Python pipeline;
    the `langgraph` prefix is retained for backwards compatibility — no `langgraph.StateGraph`
    dependency is used):
    1. `arm_1_arxiv_scout`
    2. `arm_2_langextract_grounder`
    3. `arm_3_python_code_synthesizer`
    4. `arm_4_shinka_openevolve_optimizer`
    """
    try:
        clean_repo_ref: Optional[str] = None
        if repo_url is not None and repo_url.strip():
            clean_repo_ref, allow_local_repo, repo_err = _validate_mcp_repo_url(repo_url)
            if repo_err is not None or clean_repo_ref is None:
                return json.dumps({"error": repo_err, "repo_url": repo_url}, indent=2)
            if allow_local_repo:
                return json.dumps(
                    {
                        "error": (
                            "Access denied: swarm repo_url must be a GitHub repository slug or HTTPS URL "
                            f"(got local path '{repo_url}')."
                        ),
                        "repo_url": repo_url,
                    },
                    indent=2,
                )
        res = run_langgraph_research_swarm(
            query=query,
            arxiv_id=(arxiv_id or None) if clean_repo_ref is None else None,
            max_results=max_results,
            min_score=min_score,
            only_novel_enhancements=only_novel_enhancements,
            evolve_mode=evolve_mode,
            generations=max(1, int(generations)),
            num_islands=max(1, int(num_islands)),
            evolve_count=max(1, int(evolve_count)),
            use_ollama_llm=bool(use_ollama_llm),
            allow_unsandboxed=bool(allow_unsandboxed),
            repo_url=clean_repo_ref,
            enable_autoresearch=bool(enable_autoresearch),
            enable_dream_rsi=bool(enable_dream_rsi),
            enable_nextgen_rl=bool(enable_nextgen_rl),
        )
        return json.dumps(res, indent=2)
    except Exception as exc:
        return json.dumps({"error": str(exc), "arxiv_id": arxiv_id, "repo_url": repo_url}, indent=2)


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
    allow_unsandboxed: bool = False,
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
        if auto_repair and enable_llm:
            ensure_exec_allowed(
                untrusted_llm=True,
                allow_unsandboxed=bool(allow_unsandboxed),
                operation="MCP verify_generated_python_code(auto_repair=True, enable_llm=True)",
            )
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
            paper_spec = extract_paper_specification(paper, fetch_full_text=False)
            bundle = synthesize_production_python_code(paper, extractions, spec=paper_spec)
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
        fp_verification: Optional[Dict[str, Any]] = None
        if verify_lean and use_panel:
            fp_verification = verify_generated_code_with_formal_papers(
                source_code=python_source_code,
                arxiv_id=clean_id,
                extractions=extractions,
                formal_papers_dir=formal_papers_dir.strip() or None,
            )
            payload["formal_papers_verification"] = fp_verification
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
            if verify_lean and use_panel:
                payload["formal_papers_verification"] = (
                    verify_generated_code_with_formal_papers(
                        source_code=repair_res.repaired_source_code,
                        arxiv_id=clean_id,
                        extractions=extractions,
                        formal_papers_dir=formal_papers_dir.strip() or None,
                    )
                    if repair_res.repaired
                    else fp_verification
                )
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
    include_evolve: bool = False,
    strategy_override: Optional[Dict[str, Any]] = None,
) -> str:
    """
    Runs Dream-RSI Reinforcement Learning Recursive Self-Improvement (arXiv:2609.14858)
    over generated Python code (optionally preceded by ShinkaEvolve + OpenEvolve when
    `include_evolve=True` and guided by `strategy_override`): builds real online DiscoveryTree
    rollouts, converts them into frozen zero-cost Replay Worlds, optimizes meta-exploration
    policies offline via dreaming, and reports a standardized 5-baseline 95% Student-t CI
    empirical benchmark with explicit backend labeling.
    """
    try:
        if use_llm_dreaming:
            ensure_exec_allowed(
                untrusted_llm=True,
                operation="MCP optimize_code_with_dream_rsi_rl(use_llm_dreaming=True)",
            )
        clean_id = normalize_arxiv_id(arxiv_id) or "2608.15888"
        strategy_obj: Optional[_PaperPipelineStrategy] = (
            _PaperPipelineStrategy.from_dict(strategy_override)
            if strategy_override is not None
            else None
        )
        if not python_source_code.strip():
            paper = fetch_paper_by_id(clean_id)
            if not paper:
                return json.dumps({"error": f"Paper not found for arXiv ID: {clean_id}"}, indent=2)
            extractions, _ = extract_grounded_breakouts(paper, strategy=strategy_obj)
            paper_spec = extract_paper_specification(paper, fetch_full_text=False)
            bundle = synthesize_production_python_code(
                paper,
                extractions,
                spec=paper_spec,
                strategy=strategy_obj,
            )
            python_source_code = bundle["production_python_code"]

        evolve_report: Optional[Dict[str, Any]] = None
        seed_for_rl = python_source_code
        if include_evolve:
            evolve_report = run_combined_shinka_openevolve(
                seed_python_code=python_source_code,
                arxiv_id=clean_id,
                mode="hybrid",
                generations=2,
                num_islands=2,
                evolve_count=1,
                strategy=strategy_obj,
            )
            evo_champ = str((evolve_report.get("champion_candidate") or {}).get("source_code") or "")
            if evo_champ:
                seed_for_rl = evo_champ

        report = _run_dream_rsi_rl_impl(
            seed_python_code=seed_for_rl,
            arxiv_id=clean_id,
            rl_cycles=max(1, int(rl_cycles)),
            rl_budget=max(2, int(rl_budget)),
            dream_candidates=max(6, int(dream_candidates)),
            use_llm_dreaming=bool(use_llm_dreaming),
            benchmark_seeds=max(3, int(benchmark_seeds)),
            trace_pool_dir=trace_pool_dir.strip() or None,
            show_progress=False,
            strategy_dict=strategy_obj.to_dict() if strategy_obj is not None else None,
        )
        clean_report = {k: v for k, v in report.items() if k != "replay_worlds_serialized"}
        if evolve_report is not None:
            clean_report["evolve_report"] = evolve_report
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
        resolved_fp = resolve_formal_papers_root(formal_papers_dir.strip() or None)
        lean_res = ensure_lean_installed(
            toolchain=toolchain,
            auto_install=bool(auto_install_lean),
            cwd=resolved_fp,
        )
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
    topic: Optional[str] = None,
    arxiv_id: Optional[str] = None,
    repo_url: Optional[str] = None,
    time_budget_seconds: Optional[float] = None,
    program_path: Optional[str] = None,
    evolve_mode: str = "hybrid",
    enable_dream_rsi: bool = True,
    enable_nextgen_rl: bool = True,
    enable_rlvr_dapo: bool = True,
    run_provers: bool = True,
    allow_unsandboxed: bool = False,
    container_runner: Optional[str] = None,
) -> str:
    """
    Runs the local autonomous research loop (`autoresearch`).
    When `topic`, `arxiv_id`, `repo_url`, `program_path`, or `time_budget_seconds` is provided,
    executes the unified end-to-end topic/repository autoresearch pipeline (`run_topic_autoresearch_pipeline`)
    chaining discovery, synthesis, ShinkaEvolve + OpenEvolve, Dream-RSI, NextGen RL, RLVR-DAPO, and
    formal gates. Otherwise preserves the legacy 7-paper strategy ratchet (`run_autoresearch_paper_pipeline`).
    """
    try:
        clean_topic = topic.strip() if isinstance(topic, str) and topic.strip() else None
        clean_arxiv = arxiv_id.strip() if isinstance(arxiv_id, str) and arxiv_id.strip() else None
        clean_repo_raw = repo_url.strip() if isinstance(repo_url, str) and repo_url.strip() else None
        clean_prog_raw = program_path.strip() if isinstance(program_path, str) and program_path.strip() else None

        is_topic_mode = any(
            x is not None
            for x in (clean_topic, clean_arxiv, clean_repo_raw, clean_prog_raw, time_budget_seconds)
        )
        if not is_topic_mode:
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

        validated_repo: Optional[str] = None
        allow_local_repo = False
        if clean_repo_raw is not None:
            validated_repo, allow_local_repo, repo_err = _validate_mcp_repo_url(clean_repo_raw)
            if repo_err is not None or validated_repo is None:
                return json.dumps({"error": repo_err, "repo_url": repo_url}, indent=2)

        validated_program: Optional[Path] = None
        if clean_prog_raw is not None:
            validated_program, prog_err = _validate_mcp_path_root(
                clean_prog_raw,
                "ARXIV_TO_CODE_ALLOWED_DOC_ROOT",
                "program_path",
                default_cwd=True,
            )
            if prog_err is not None or validated_program is None:
                return json.dumps({"error": prog_err, "program_path": program_path}, indent=2)

        topic_report = _run_topic_autoresearch_pipeline_impl(
            topic=clean_topic,
            arxiv_id=clean_arxiv,
            repo_url=validated_repo,
            max_iterations=int(max_iterations),
            budget_seconds=float(budget_seconds),
            time_budget_seconds=time_budget_seconds,
            program_path=validated_program,
            evolve_mode=evolve_mode,
            enable_dream_rsi=bool(enable_dream_rsi),
            enable_nextgen_rl=bool(enable_nextgen_rl),
            enable_rlvr_dapo=bool(enable_rlvr_dapo),
            run_provers=bool(run_provers),
            allow_network=True,
            allow_local_repo_path=allow_local_repo,
            use_llm=bool(use_llm),
            allow_unsandboxed=bool(allow_unsandboxed),
            container_runner=container_runner,
            output_dir=output_dir.strip() or "generated/topic_autoresearch",
            seed=int(seed),
            model_id=model_id.strip() or None,
        )
        return json.dumps(topic_report, indent=2)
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
        if use_llm_dreaming:
            ensure_exec_allowed(
                untrusted_llm=True,
                operation="MCP run_nextgen_rl_rsi_optimization(use_llm_dreaming=True)",
            )
        clean_id = normalize_arxiv_id(arxiv_id) or "2608.15888"
        if not python_source_code.strip():
            paper = fetch_paper_by_id(clean_id)
            if not paper:
                return json.dumps({"error": f"Paper not found for arXiv ID: {clean_id}"}, indent=2)
            extractions, _ = extract_grounded_breakouts(paper)
            paper_spec = extract_paper_specification(paper, fetch_full_text=False)
            bundle = synthesize_production_python_code(paper, extractions, spec=paper_spec)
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
        in_path, in_err = _validate_mcp_path_root(
            trace_pool_jsonl, "ARXIV_TO_CODE_ALLOWED_DOC_ROOT", "trace_pool_jsonl"
        )
        if in_err is not None or in_path is None:
            return json.dumps({"error": in_err}, indent=2)
        out_path, out_err = _validate_mcp_path_root(
            output_jsonl, "ARXIV_TO_CODE_ALLOWED_OUTPUT_ROOT", "output_jsonl"
        )
        if out_err is not None or out_path is None:
            return json.dumps({"error": out_err}, indent=2)
        pool = _ReplayWorldPool.load_jsonl(in_path)
        cfg = _DAPOConfig(
            algorithm=algorithm,
            eps_low=float(eps_low),
            eps_high=float(eps_high),
            dynamic_sampling=bool(dynamic_sampling),
            dr_grpo_unbiased=(str(algorithm).strip().lower() != "grpo"),
        )
        res = _export_rlvr_dapo_dataset_impl(pool.worlds, out_path, config=cfg)
        return json.dumps(res, indent=2)
    except Exception as exc:
        return json.dumps({"error": str(exc)}, indent=2)


# =============================================================================
# Tool 15: provision_formal_verifiers
# =============================================================================

@server.tool()
async def provision_formal_verifiers(
    backends: str = "all",
    build_docker: bool = True,
    install_afp: bool = True,
    install_scilean: bool = True,
    status_only: bool = False,
) -> str:
    """
    Detect or non-interactively provision all 8 formal verification ecosystems
    (Lean 4 + Lake + Mathlib/CSLib/SciLean/PaperLib, Rocq 9 + MathComp + Opam/Dune,
    Isabelle/HOL + AFP, F* + Low*/HACL* + Z3, Dafny + Z3, Verus + Z3, Kani + CBMC,
    and Charon + Aeneas -> Lean 4) strictly in user cache / local Docker images
    without modifying Windows Registry or persistent PATH.
    """
    if status_only:
        return json.dumps(_detect_all_verifiers_impl(), indent=2)
    res = _provision_verifiers_impl(
        backends=backends,
        build_docker=bool(build_docker),
        install_afp=bool(install_afp),
        install_scilean=bool(install_scilean),
    )
    return json.dumps(res, indent=2)


# =============================================================================
# Tool 16: verify_code_multi_prover
# =============================================================================

@server.tool()
async def verify_code_multi_prover(
    arxiv_id: str = "2608.15888",
    python_source_code: str = "",
    rust_source_code: str = "",
    profile: str = "fast",
    backends: str = "",
    require_all_selected: bool = False,
    allow_unsandboxed: bool = False,
    use_rust_engine: bool = False,
    formal_papers_dir: str = "",
) -> str:
    """
    Verify generated Python (and optional Rust) code across Lean 4 (Mathlib/CSLib/SciLean/PaperLib),
    Rocq + MathComp + Dune + coqchk, Isabelle/HOL + AFP, F* + Low*, Dafny (+ translate py/rs
    100-case differential equivalence oracle), Verus, Kani, and Charon + Aeneas -> Lean 4.
    """
    try:
        clean_id = normalize_arxiv_id(arxiv_id) or "2608.15888"
        paper = fetch_paper_by_id(clean_id) or {
            "arxiv_id": clean_id,
            "title": f"Custom Module ({clean_id})",
            "summary": "",
        }
        extractions, _ = extract_grounded_breakouts(paper)
        paper_spec = extract_paper_specification(paper, fetch_full_text=False)
        if not python_source_code.strip():
            bundle = synthesize_production_python_code(paper, extractions, spec=paper_spec)
            python_source_code = bundle["production_python_code"]

        container_runner = os.environ.get("ARXIV_TO_CODE_CONTAINER_RUNNER", "").strip() or None
        if allow_unsandboxed or container_runner:
            ensure_exec_allowed(
                untrusted_llm=True,
                allow_unsandboxed=bool(allow_unsandboxed),
                container_runner=container_runner,
                operation="verify_code_multi_prover",
            )

        report = _run_multi_ecosystem_verification_impl(
            source_code=python_source_code,
            arxiv_id=clean_id,
            spec=paper_spec,
            extractions=extractions,
            backends=backends.strip() or None,
            profile=profile,
            formal_papers_dir=formal_papers_dir.strip() or None,
            rust_source_override=rust_source_code.strip() or None,
            allow_unsandboxed=bool(allow_unsandboxed),
            container_runner=container_runner,
            require_all_selected=bool(require_all_selected),
            use_rust_engine=bool(use_rust_engine),
        )
        return json.dumps(report, indent=2)
    except Exception as exc:
        return json.dumps({"error": f"{type(exc).__name__}: {exc}", "passed": False}, indent=2)


def build_mcp_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="arxiv-to-code-mcp",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=(
            "ArXiv-to-Code Universal MCP Server (stdio JSON-RPC 2.0)\n"
            "Exposes 16 specialized tools for arXiv search, 3-class Google LangExtract character-span\n"
            "grounding, Paper-to-Python code synthesis, ModelFusion DynaRot hardware-aware routing,\n"
            "combined ShinkaEvolve + OpenEvolve evolutionary search, Dream-RSI + Next-Gen RL/RSI\n"
            "(Experience-Handoff + R^2 Flow/RSIPO + DAPO/Dr.GRPO RLVR), LLM/Panel code verification,\n"
            "Lean 4 / google-deepmind/formal-papers validation, and autonomous paper pipeline ratchet."
        ),
        epilog=(
            "Registered MCP Tools (16 Tools):\n"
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
            " 15. provision_formal_verifiers        : Detect/provision all 8 formal verification & solver ecosystems\n"
            " 16. verify_code_multi_prover          : Multi-ecosystem formal proof + Dafny/Lean differential oracle gate\n"
        ),
    )
    parser.add_argument(
        "--list-tools",
        action="store_true",
        help="Print JSON catalog of all 16 registered MCP tools and exit",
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
            {"name": "arxiv_to_code_status", "description": (arxiv_to_code_status.__doc__ or "").strip()},
            {"name": "dynarot_hardware_route_and_install", "description": (dynarot_hardware_route_and_install.__doc__ or "").strip()},
            {"name": "search_and_rank_arxiv_papers", "description": (search_and_rank_arxiv_papers.__doc__ or "").strip()},
            {"name": "extract_document_langextract", "description": (extract_document_langextract.__doc__ or "").strip()},
            {"name": "generate_python_code_from_paper", "description": (generate_python_code_from_paper.__doc__ or "").strip()},
            {"name": "evolve_python_code", "description": (evolve_python_code.__doc__ or "").strip()},
            {"name": "audit_defense_coverage", "description": (audit_defense_coverage.__doc__ or "").strip()},
            {"name": "run_langgraph_arxiv_to_code_swarm", "description": (run_langgraph_arxiv_to_code_swarm.__doc__ or "").strip()},
            {"name": "verify_generated_python_code", "description": (verify_generated_python_code.__doc__ or "").strip()},
            {"name": "optimize_code_with_dream_rsi_rl", "description": (optimize_code_with_dream_rsi_rl.__doc__ or "").strip()},
            {"name": "provision_lean_and_formal_papers", "description": (provision_lean_and_formal_papers.__doc__ or "").strip()},
            {"name": "autoresearch_paper_pipeline", "description": (autoresearch_paper_pipeline.__doc__ or "").strip()},
            {"name": "run_nextgen_rl_rsi_optimization", "description": (run_nextgen_rl_rsi_optimization.__doc__ or "").strip()},
            {"name": "export_rlvr_dapo_trajectories", "description": (export_rlvr_dapo_trajectories.__doc__ or "").strip()},
            {"name": "provision_formal_verifiers", "description": (provision_formal_verifiers.__doc__ or "").strip()},
            {"name": "verify_code_multi_prover", "description": (verify_code_multi_prover.__doc__ or "").strip()},
        ]
        print(json.dumps({"server": "arxiv-to-code", "total_tools": 16, "tools": tools_catalog}, indent=2))
        return

    sys.stderr.write(
        "Starting ArXiv-to-Code + Google LangExtract + ModelFusion DynaRot + ShinkaEvolve/OpenEvolve + Dream-RSI/NextGen RL + Panel + Multi-Prover Formal Verifier + Autoresearch MCP Server on stdio (16 Tools Registered)...\n"
    )
    sys.stderr.flush()
    server.run(transport="stdio")


if __name__ == "__main__":
    main()
