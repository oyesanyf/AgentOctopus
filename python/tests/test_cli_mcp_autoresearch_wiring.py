"""Tests for Milestone M4: CLI, MCP Server (16 tools), Workspace Layout & Package Exports Wiring."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any, Dict

import pytest

import arxiv_to_code
from arxiv_to_code.autoresearch_engine import PaperPipelineStrategy
from arxiv_to_code.cli import build_arg_parser, main as cli_main
from arxiv_to_code.mcp_server import (
    arxiv_to_code_status,
    autoresearch_paper_pipeline,
    evolve_python_code,
    generate_python_code_from_paper,
    main as mcp_main,
    optimize_code_with_dream_rsi_rl,
    run_langgraph_arxiv_to_code_swarm,
    search_and_rank_arxiv_papers,
)
from arxiv_to_code.workspace_layout import (
    prepare_paper_workspace,
    write_organized_paper_artifacts,
    write_topic_autoresearch_artifacts,
)


def test_m4_public_exports_and_mcp_tool_count_is_16(capsys: pytest.CaptureFixture[str]) -> None:
    mcp_main(["--list-tools"])
    catalog = json.loads(capsys.readouterr().out)
    assert catalog["total_tools"] == 16

    expected_exports = [
        "AutoresearchProgramSpec",
        "GitHubRepoCandidate",
        "GitHubRepoContext",
        "OFFLINE_GITHUB_REPO_FIXTURES",
        "WDAC_BLOCKED_EXIT_CODES",
        "WDAC_BLOCKED_WINERRORS",
        "build_autoresearch_feedback_bundle",
        "extract_repo_specification",
        "fetch_github_repo_context",
        "is_incompatible_license",
        "is_ssrf_blocked_host",
        "is_wdac_blocked_exception",
        "is_wdac_blocked_returncode",
        "load_autoresearch_program",
        "parse_github_repo_slug",
        "prepare_paper_workspace",
        "run_topic_autoresearch_pipeline",
        "search_and_rank_papers_and_repos",
        "search_github_repositories",
        "synthesize_code_from_repo",
        "write_organized_paper_artifacts",
        "write_topic_autoresearch_artifacts",
        "write_topic_autoresearch_tsv_ledger",
    ]
    for sym in expected_exports:
        assert sym in arxiv_to_code.__all__, f"Missing {sym} from arxiv_to_code.__all__"
        assert hasattr(arxiv_to_code, sym), f"Missing {sym} attribute on arxiv_to_code"


def test_m4_mcp_tool_1_status_fields(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ARXIV_TO_CODE_OFFLINE", "1")
    monkeypatch.setattr(
        "arxiv_to_code.mcp_server.get_lean_versions",
        lambda cwd=None: {
            "installed": False,
            "wdac_blocked": True,
            "wdac_blocked_tools": ["lean", "lake"],
            "elan_home": "",
            "binaries": {"elan": "elan.exe", "lean": "lean.exe", "lake": "lake.exe"},
            "versions": {"elan": "", "lean": "", "lake": ""},
            "exit_codes": {"elan": 0, "lean": -1058471934, "lake": -1058471934},
        },
    )
    status = json.loads(asyncio.run(arxiv_to_code_status()))
    assert status["status"] == "operational"
    assert status["lean_wdac_blocked"] is True
    assert status["lake_available"] is False
    assert status["lean_available"] is False
    assert isinstance(status["ollama_available"], bool)
    assert status["gpu_or_cpu_mode"] in ("gpu", "cpu")


def test_m4_mcp_tool_3_forwarding_and_github_repos(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ARXIV_TO_CODE_OFFLINE", "1")
    seen_calls: list[Dict[str, Any]] = []
    real_run = arxiv_to_code.run_combined_shinka_openevolve

    def _spy_evolve(*args: Any, **kwargs: Any) -> Dict[str, Any]:
        seen_calls.append(dict(kwargs))
        return real_run(*args, **kwargs)

    monkeypatch.setattr("arxiv_to_code.mcp_server.run_combined_shinka_openevolve", _spy_evolve)

    raw = asyncio.run(
        search_and_rank_arxiv_papers(
            query="agentic principal chain delegation",
            max_results=3,
            evolve=True,
            evolve_mode="shinka",
            generations=2,
            num_islands=2,
            evolve_count=2,
            use_ollama_llm=False,
            allow_unsandboxed=True,
            verify_formal_gate=False,
            run_formal_provers=False,
            include_github_repos=True,
            max_repos=3,
        )
    )
    data = json.loads(raw)
    assert data["total_ranked"] >= 1
    assert data["include_github_repos"] is True
    assert len(data["github_repositories"]) >= 1
    assert seen_calls, "Expected run_combined_shinka_openevolve to be invoked"
    call_kw = seen_calls[0]
    assert call_kw["mode"] == "shinka"
    assert call_kw["generations"] == 2
    assert call_kw["num_islands"] == 2
    assert call_kw["evolve_count"] == 2
    assert call_kw["use_ollama_llm"] is False
    assert call_kw["allow_unsandboxed"] is True
    assert call_kw["verify_formal_gate"] is False
    assert call_kw["run_formal_provers"] is False


def test_m4_mcp_tool_5_6_8_10_12_forwarding_and_ssrf_local_oracle_guards(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ARXIV_TO_CODE_OFFLINE", "1")
    allowed_dir = tmp_path / "allowed"
    allowed_dir.mkdir()
    outside_dir = tmp_path / "outside"
    outside_dir.mkdir()
    outside_repo = outside_dir / "secret_repo"
    outside_repo.mkdir()
    outside_prog = outside_dir / "secret_prog.md"
    outside_prog.write_text("default_max_iterations: 1\n", encoding="utf-8")
    monkeypatch.setenv("ARXIV_TO_CODE_ALLOWED_DOC_ROOT", str(allowed_dir))

    # Reject SSRF and outside local path on Tools 5, 8, and 12 without probing outside disk
    orig_exists = Path.exists
    probed_outside: list[str] = []

    def _guarded_exists(self: Path) -> bool:
        if "outside" in self.parts:
            probed_outside.append(str(self))
        return orig_exists(self)

    monkeypatch.setattr(Path, "exists", _guarded_exists)

    bad_refs = (
        "http://169.254.169.254/latest/meta-data",
        "https://127.0.0.1/admin/repo",
        "https://evil.example.com/org/repo",
        "file:///etc/passwd",
        str(outside_repo),
        str(allowed_dir / ".." / "outside" / "secret_repo"),
    )
    for bad_ref in bad_refs:
        r5 = json.loads(asyncio.run(generate_python_code_from_paper(repo_url=bad_ref)))
        assert "Access denied" in r5.get("error", ""), (bad_ref, r5)
        r8 = json.loads(asyncio.run(run_langgraph_arxiv_to_code_swarm(repo_url=bad_ref)))
        assert "Access denied" in r8.get("error", ""), (bad_ref, r8)
        r12 = json.loads(
            asyncio.run(
                autoresearch_paper_pipeline(
                    repo_url=bad_ref,
                    output_dir=str(tmp_path / "bad_ar_12"),
                )
            )
        )
        assert "Access denied" in r12.get("error", ""), (bad_ref, r12)

    r12_prog = json.loads(
        asyncio.run(
            autoresearch_paper_pipeline(
                topic="sandbox escape",
                program_path=str(outside_prog),
                output_dir=str(tmp_path / "bad_prog_12"),
            )
        )
    )
    assert "Access denied" in r12_prog.get("error", ""), r12_prog
    assert probed_outside == []

    # Tool 5 forwarding + repo_url + apply_autoresearch_strategy + optimize_with_rl
    seen_t5: list[Dict[str, Any]] = []
    real_run = arxiv_to_code.run_combined_shinka_openevolve

    def _spy_t5(*args: Any, **kwargs: Any) -> Dict[str, Any]:
        seen_t5.append(dict(kwargs))
        return real_run(*args, **kwargs)

    monkeypatch.setattr("arxiv_to_code.mcp_server.run_combined_shinka_openevolve", _spy_t5)
    t5_out = json.loads(
        asyncio.run(
            generate_python_code_from_paper(
                repo_url="https://github.com/xmuruaga/bounded-agents",
                output_dir=str(tmp_path / "t5_out"),
                evolve=True,
                evolve_mode="hybrid",
                generations=2,
                num_islands=2,
                evolve_count=2,
                use_ollama_llm=False,
                verify_formal_gate=False,
                run_formal_provers=False,
                apply_autoresearch_strategy=True,
                optimize_with_rl=True,
                rl_cycles=1,
            )
        )
    )
    assert t5_out["generated_python_code"]["source_type"] == "github_repo"
    assert t5_out["autoresearch_strategy_summary"]["status"] == "completed"
    assert t5_out["rl_report"]["nextgen_rl_enabled"] is True
    assert seen_t5 and seen_t5[0]["num_islands"] == 2 and seen_t5[0]["evolve_count"] == 2
    assert seen_t5[0]["verify_formal_gate"] is False

    # Tool 6 forwarding
    seen_t6: list[Dict[str, Any]] = []

    def _spy_t6(*args: Any, **kwargs: Any) -> Dict[str, Any]:
        seen_t6.append(dict(kwargs))
        return real_run(*args, **kwargs)

    monkeypatch.setattr("arxiv_to_code.mcp_server.run_combined_shinka_openevolve", _spy_t6)
    t6_out = json.loads(
        asyncio.run(
            evolve_python_code(
                arxiv_id="2608.15888",
                evolve_mode="openevolve",
                generations=2,
                num_islands=2,
                evolve_count=1,
                elites_dir=str(tmp_path / "t6_elites"),
                use_ollama_llm=False,
                allow_unsandboxed=True,
                verify_formal_gate=False,
                run_formal_provers=False,
            )
        )
    )
    assert t6_out["evolve_mode"] == "openevolve"
    assert seen_t6 and seen_t6[0]["allow_unsandboxed"] is True
    assert seen_t6[0]["verify_formal_gate"] is False

    # Tool 8 forwarding
    t8_out = json.loads(
        asyncio.run(
            run_langgraph_arxiv_to_code_swarm(
                query="agent delegation",
                repo_url="xmuruaga/bounded-agents",
                generations=2,
                num_islands=2,
                evolve_count=1,
                use_ollama_llm=False,
                allow_unsandboxed=False,
                enable_autoresearch=True,
                enable_dream_rsi=True,
                enable_nextgen_rl=True,
            )
        )
    )
    assert t8_out["stopping_reason"] == "Converged_PostEvolutionVerified"
    assert t8_out["generations"] == 2
    assert t8_out["num_islands"] == 2
    assert t8_out["autoresearch_summary"] is not None
    assert len(t8_out["dream_rsi_results"]) == 1

    # Tool 10 include_evolve & strategy_override
    custom_strat = PaperPipelineStrategy.load_default().to_dict()
    t10_out = json.loads(
        asyncio.run(
            optimize_code_with_dream_rsi_rl(
                arxiv_id="2608.15888",
                rl_cycles=1,
                rl_budget=4,
                dream_candidates=6,
                benchmark_seeds=3,
                include_evolve=True,
                strategy_override=custom_strat,
            )
        )
    )
    assert "evolve_report" in t10_out
    assert t10_out["evolve_report"]["champion_metrics"]["tests_passed"] > 0

    # Tool 12 legacy mode vs topic mode
    t12_legacy = json.loads(
        asyncio.run(
            autoresearch_paper_pipeline(
                max_iterations=1,
                budget_seconds=20.0,
                use_llm=False,
                output_dir=str(tmp_path / "t12_legacy"),
                seed=42,
            )
        )
    )
    assert t12_legacy["corpus_size"] == 7
    assert Path(t12_legacy["results_tsv_path"]).name == "autoresearch_results.tsv"

    t12_topic = json.loads(
        asyncio.run(
            autoresearch_paper_pipeline(
                topic="agent delegation semilattice",
                repo_url="xmuruaga/bounded-agents",
                max_iterations=1,
                time_budget_seconds=30.0,
                evolve_mode="hybrid",
                enable_dream_rsi=True,
                enable_nextgen_rl=True,
                enable_rlvr_dapo=True,
                run_provers=False,
                output_dir=str(tmp_path / "t12_topic"),
            )
        )
    )
    assert t12_topic["status"] == "completed"
    assert Path(t12_topic["artifact_paths"]["results_tsv"]).name == "topic_autoresearch_results.tsv"
    assert len(t12_topic["discovered_repos"]) >= 1


def test_m4_cli_standalone_early_exit_vs_downstream_strategy_propagation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("ARXIV_TO_CODE_OFFLINE", "1")
    parser = build_arg_parser()
    ns_alias = parser.parse_args(["--autoresearch-budget-sec", "15", "--evolve-mode", "both"])
    assert ns_alias.autoresearch_budget_secs == 15.0
    assert ns_alias.evolve_mode == "both"

    # 1. Standalone --autoresearch preserves early-exit (does not run downstream search)
    standalone_out = tmp_path / "cli_standalone_ar"
    gen_out_unused = tmp_path / "unused_gen"
    rc_standalone = cli_main(
        [
            "--autoresearch",
            "--autoresearch-iters",
            "1",
            "--autoresearch-budget-secs",
            "20",
            "--autoresearch-out",
            str(standalone_out),
            "--output-dir",
            str(gen_out_unused),
            "--no-progress",
        ]
    )
    assert rc_standalone == 0
    assert (standalone_out / "autoresearch_results.tsv").is_file()
    assert not (gen_out_unused / "MANIFEST.json").exists()
    capsys.readouterr()

    # 2. --autoresearch combined with explicit --search propagates best_strategy downstream
    seen_strategies: list[Any] = []
    real_synth = arxiv_to_code.synthesize_production_python_code

    def _spy_synth(*args: Any, **kwargs: Any) -> Dict[str, Any]:
        seen_strategies.append(kwargs.get("strategy"))
        return real_synth(*args, **kwargs)

    monkeypatch.setattr("arxiv_to_code.cli.synthesize_production_python_code", _spy_synth)
    ar_search_out = tmp_path / "cli_ar_search_out"
    ar_dir = tmp_path / "cli_ar_search_state"
    rc_combined = cli_main(
        [
            "--autoresearch",
            "--autoresearch-iters",
            "2",
            "--autoresearch-budget-sec",
            "30",
            "--autoresearch-out",
            str(ar_dir),
            "--search",
            "container sandbox escape",
            "--max-results",
            "1",
            "--evolves",
            "--evolve-mode",
            "shinka",
            "--generations",
            "2",
            "--output-dir",
            str(ar_search_out),
            "--no-progress",
        ]
    )
    assert rc_combined == 0
    combined_stdout = capsys.readouterr().out
    assert "Applied winning strategy" in combined_stdout
    assert seen_strategies and isinstance(seen_strategies[0], PaperPipelineStrategy)
    assert (ar_search_out / "MANIFEST.json").exists()
    assert len(list(ar_search_out.glob("arxiv_*/evolved/champion_arxiv_*.py"))) >= 1


def test_m4_cli_repo_url_search_repos_unified_pipeline_and_workspace_layout(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ARXIV_TO_CODE_OFFLINE", "1")

    # 1. --repo-url creates repo_<owner>_<repo>/ workspace folder with repo_context.json
    repo_out = tmp_path / "repo_ws"
    rc_repo = cli_main(
        [
            "--repo-url",
            "karpathy/autoresearch",
            "--evolves",
            "--evolve-mode",
            "both",
            "--generations",
            "2",
            "--islands",
            "2",
            "--output-dir",
            str(repo_out),
            "--no-progress",
        ]
    )
    assert rc_repo == 0
    repo_folder = repo_out / "repo_karpathy_autoresearch"
    assert repo_folder.is_dir()
    assert (repo_folder / "repo_context.json").is_file()
    assert (repo_folder / "metadata.json").is_file()
    assert len(list((repo_folder / "src").glob("*.py"))) == 1
    assert len(list((repo_folder / "eval").glob("*.py"))) == 1
    assert len(list((repo_folder / "evolved").glob("champion_*.py"))) == 1
    manifest = json.loads((repo_out / "MANIFEST.json").read_text(encoding="utf-8"))
    assert "repositories" in manifest and manifest["repositories"]

    # 2. --search-repos discovers offline fixture repos and synthesizes modules
    sr_out = tmp_path / "search_repos_ws"
    rc_sr = cli_main(
        [
            "--search-repos",
            "semilattice delegation",
            "--max-results",
            "1",
            "--output-dir",
            str(sr_out),
            "--no-progress",
        ]
    )
    assert rc_sr == 0
    assert (sr_out / "MANIFEST.json").is_file()
    assert len(list(sr_out.glob("repo_*/repo_context.json"))) == 1

    # 3. --unified-pipeline writes topic_autoresearch_* ledger + strategy artifacts
    uni_ar_out = tmp_path / "unified_ar"
    uni_ws_out = tmp_path / "unified_ws"
    rc_uni = cli_main(
        [
            "--unified-pipeline",
            "--search",
            "agent delegation semilattice",
            "--autoresearch-iters",
            "1",
            "--autoresearch-budget-sec",
            "30",
            "--autoresearch-out",
            str(uni_ar_out),
            "--output-dir",
            str(uni_ws_out),
            "--generations",
            "2",
            "--islands",
            "2",
            "--no-progress",
        ]
    )
    assert rc_uni == 0
    assert (uni_ar_out / "topic_autoresearch_results.tsv").is_file()
    assert (uni_ar_out / "topic_autoresearch_history.jsonl").is_file()
    assert (uni_ar_out / "best_topic_autoresearch_strategy.json").is_file()
    assert (uni_ws_out / "topic_autoresearch_results.tsv").is_file()
    assert (uni_ws_out / "INDEX.md").is_file()

    # 4. Direct workspace_layout helper sanity check preserves arxiv_2608_15888_* paths
    ws_paths = prepare_paper_workspace(
        str(tmp_path / "compat_ws"),
        {"arxiv_id": "2608.15888", "title": "Agentic Principal Chain"},
    )
    assert ws_paths["paper_dir"].name.startswith("arxiv_2608_15888_")
    topic_art = write_topic_autoresearch_artifacts(
        tmp_path / "topic_art_ws",
        {
            "topic": "test topic",
            "status": "completed",
            "best_score": 82.5,
            "baseline_score": 80.0,
            "best_strategy": PaperPipelineStrategy.load_default().to_dict(),
            "ledger_rows": [
                {
                    "iter": 0,
                    "strategy_hash": "abc123",
                    "status": "baseline",
                    "pipeline_score": 80.0,
                    "delta": 0.0,
                    "grounding_f1": 0.8,
                    "ranking_ndcg": 0.9,
                    "synthesis_layer1": 0.85,
                    "evolve_fitness": 78.0,
                    "rl_reward": 1.0,
                    "driver": "baseline_config",
                    "hypothesis": "baseline",
                }
            ],
        },
    )
    assert Path(topic_art["results_tsv"]).is_file()
    assert Path(topic_art["best_strategy_json"]).is_file()
    # Keep unused import referenced cleanly
    assert callable(write_organized_paper_artifacts)
