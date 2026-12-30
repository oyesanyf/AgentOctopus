"""Black-box static AST import/call-graph and runtime wiring acceptance tests."""

from __future__ import annotations

import ast
import asyncio
import json
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple

import pytest

from arxiv_to_code import formal_papers_verifier, lean_provisioner, mcp_server
from arxiv_to_code.autoresearch_engine import run_topic_autoresearch_pipeline
from arxiv_to_code.cli import main as cli_main
from arxiv_to_code.evolve_engine import (
    OpenEvolveEngine,
    ShinkaEvolveEngine,
    run_combined_shinka_openevolve,
)
from arxiv_to_code.langextract_engine import extract_grounded_breakouts, fetch_paper_by_id
from arxiv_to_code.models import SystemHardwareResources
from arxiv_to_code.python_code_generator import synthesize_production_python_code
from arxiv_to_code.swarm import run_langgraph_research_swarm
from arxiv_to_code.verifiers.lean_ecosystem_verifier import verify_with_lean_ecosystem

SRC_PKG_ROOT = Path(__file__).resolve().parents[1] / "src" / "arxiv_to_code"

ISOLATED_FIVE_MODULES = (
    "evolve_engine",
    "autoresearch_engine",
    "dream_rsi_engine",
    "rl_nextgen",
    "rlvr_dapo_grpo",
)
PIPELINE_WIRING_MODULES = ISOLATED_FIVE_MODULES + ("repo_discovery", "swarm")
LEAN_PIPELINE_MODULES = (
    "lean_provisioner",
    "formal_papers_verifier",
    "multi_prover_orchestrator",
    "verifiers.lean_ecosystem_verifier",
)


def _discover_package_modules() -> Dict[str, Path]:
    modules: Dict[str, Path] = {}
    for py_file in sorted(SRC_PKG_ROOT.rglob("*.py")):
        rel = py_file.relative_to(SRC_PKG_ROOT)
        parts = list(rel.parts)
        if parts[-1] == "__init__.py":
            mod_name = ".".join(parts[:-1]) if len(parts) > 1 else "__init__"
        else:
            parts[-1] = parts[-1][:-3]
            mod_name = ".".join(parts)
        modules[mod_name] = py_file
    return modules


def _resolve_relative_import(current_mod: str, is_pkg: bool, module: str | None, level: int) -> str | None:
    if level == 0:
        if module and module.startswith("arxiv_to_code."):
            return module[len("arxiv_to_code.") :]
        if module == "arxiv_to_code":
            return "__init__"
        return None
    if current_mod == "__init__":
        pkg_parts: List[str] = []
    elif is_pkg:
        pkg_parts = current_mod.split(".")
    else:
        pkg_parts = current_mod.split(".")[:-1]
    up = level - 1
    if up > len(pkg_parts):
        return None
    base_parts = pkg_parts[: len(pkg_parts) - up]
    if module:
        return ".".join(base_parts + module.split("."))
    return ".".join(base_parts) if base_parts else "__init__"


def _extract_internal_imports_and_calls(mod_name: str, path: Path, known: Set[str]) -> Tuple[Set[str], Set[str]]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    is_pkg = path.name == "__init__.py"
    imports: Set[str] = set()
    names_used: Set[str] = set()

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.startswith("arxiv_to_code."):
                    sub = alias.name[len("arxiv_to_code.") :]
                    if sub in known:
                        imports.add(sub)
        elif isinstance(node, ast.ImportFrom):
            base = _resolve_relative_import(mod_name, is_pkg, node.module, node.level)
            if base is None:
                continue
            if base in known:
                imports.add(base)
            for alias in node.names:
                cand = f"{base}.{alias.name}" if base != "__init__" else alias.name
                if cand in known:
                    imports.add(cand)
        elif isinstance(node, ast.Name):
            names_used.add(node.id)
        elif isinstance(node, ast.Attribute):
            names_used.add(node.attr)

    return imports, names_used


def _bfs_reachable(graph: Dict[str, Set[str]], start: str) -> Set[str]:
    visited: Set[str] = {start}
    queue: List[str] = [start]
    while queue:
        cur = queue.pop(0)
        for nxt in sorted(graph.get(cur, set())):
            if nxt not in visited:
                visited.add(nxt)
                queue.append(nxt)
    return visited


def test_static_ast_import_and_call_graph_reachability_from_cli_and_mcp() -> None:
    modules = _discover_package_modules()
    known = set(modules.keys())
    graph: Dict[str, Set[str]] = {}
    symbols: Dict[str, Set[str]] = {}

    for mod_name, path in modules.items():
        imps, syms = _extract_internal_imports_and_calls(mod_name, path, known)
        graph[mod_name] = imps
        symbols[mod_name] = syms

    cli_reach = _bfs_reachable(graph, "cli")
    mcp_reach = _bfs_reachable(graph, "mcp_server")

    for target in PIPELINE_WIRING_MODULES:
        assert target in cli_reach, f"{target} is not statically reachable from cli.py"
        assert target in mcp_reach, f"{target} is not statically reachable from mcp_server.py"

    for lean_mod in LEAN_PIPELINE_MODULES:
        assert lean_mod in cli_reach, f"{lean_mod} is not statically reachable from cli.py"
        assert lean_mod in mcp_reach, f"{lean_mod} is not statically reachable from mcp_server.py"

    # Verify concrete callable symbol wiring in cli.py and mcp_server.py
    expected_cli_symbols = {
        "run_combined_shinka_openevolve",
        "run_autoresearch_paper_pipeline",
        "run_topic_autoresearch_pipeline",
        "run_dream_rsi_rl_optimization",
        "DAPOConfig",
        "fetch_github_repo_context",
        "search_github_repositories",
        "run_langgraph_research_swarm",
        "ensure_lean_installed",
        "verify_generated_code_with_formal_papers",
        "run_multi_ecosystem_verification",
    }
    assert expected_cli_symbols <= symbols["cli"]

    expected_mcp_tools = {
        "evolve_python_code",
        "autoresearch_paper_pipeline",
        "optimize_code_with_dream_rsi_rl",
        "run_nextgen_rl_rsi_optimization",
        "export_rlvr_dapo_trajectories",
        "run_langgraph_arxiv_to_code_swarm",
        "provision_lean_and_formal_papers",
        "verify_code_multi_prover",
    }
    assert expected_mcp_tools <= set(mcp_server.server.tools.keys())


def test_shinka_and_openevolve_static_and_runtime_wiring(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    offline_env: None,
) -> None:
    modules = _discover_package_modules()
    evolve_src = modules["evolve_engine"].read_text(encoding="utf-8")
    evolve_tree = ast.parse(evolve_src)
    defined_classes = {n.name for n in ast.walk(evolve_tree) if isinstance(n, ast.ClassDef)}
    assert {"ShinkaEvolveEngine", "OpenEvolveEngine"} <= defined_classes

    # Verify run_combined_shinka_openevolve instantiates both engines in AST
    combined_fn = next(
        n for n in ast.walk(evolve_tree)
        if isinstance(n, ast.FunctionDef) and n.name == "run_combined_shinka_openevolve"
    )
    called_names = {
        n.func.id
        for n in ast.walk(combined_fn)
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
    }
    assert {"ShinkaEvolveEngine", "OpenEvolveEngine"} <= called_names

    # Static wiring of run_combined_shinka_openevolve in autoresearch_engine, swarm, cli, mcp_server
    for caller in ("autoresearch_engine", "swarm", "cli", "mcp_server"):
        src = modules[caller].read_text(encoding="utf-8")
        tree = ast.parse(src)
        used = {
            n.id for n in ast.walk(tree) if isinstance(n, ast.Name)
        } | {
            n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)
        }
        assert "run_combined_shinka_openevolve" in used, f"{caller}.py does not wire run_combined_shinka_openevolve"

    # Runtime verification: hybrid execution invokes both ShinkaEvolveEngine and OpenEvolveEngine
    paper = fetch_paper_by_id("2608.15888")
    assert paper is not None
    exts, _ = extract_grounded_breakouts(paper)
    seed_code = synthesize_production_python_code(paper, exts)["production_python_code"]

    shinka_calls: List[str] = []
    open_calls: List[str] = []
    orig_shinka = ShinkaEvolveEngine.run_discovery
    orig_open = OpenEvolveEngine.run_fine_tuning

    def _spy_shinka(self: Any, *args: Any, **kwargs: Any) -> Any:
        shinka_calls.append("shinka")
        return orig_shinka(self, *args, **kwargs)

    def _spy_open(self: Any, *args: Any, **kwargs: Any) -> Any:
        open_calls.append("openevolve")
        return orig_open(self, *args, **kwargs)

    monkeypatch.setattr(ShinkaEvolveEngine, "run_discovery", _spy_shinka)
    monkeypatch.setattr(OpenEvolveEngine, "run_fine_tuning", _spy_open)

    evo_res = run_combined_shinka_openevolve(
        seed_python_code=seed_code,
        arxiv_id="2608.15888",
        mode="hybrid",
        generations=1,
        num_islands=1,
        evolve_count=1,
        elites_dir=str(tmp_path / "elites"),
        show_progress=False,
        use_ollama_llm=False,
        verify_formal_gate=False,
    )
    assert shinka_calls, "ShinkaEvolveEngine.run_discovery was not invoked in hybrid mode"
    assert open_calls, "OpenEvolveEngine.run_fine_tuning was not invoked in hybrid mode"
    assert evo_res["champion_candidate"]["source_code"]

    # Verify CLI and MCP entrypoints invoke run_combined_shinka_openevolve at runtime
    rc = cli_main(
        [
            "--arxiv-id",
            "2608.15888",
            "--evolves",
            "--evolve-mode",
            "hybrid",
            "--evolve-count",
            "1",
            "--generations",
            "1",
            "--islands",
            "1",
            "--elites-dir",
            str(tmp_path / "cli_elites"),
            "--output-dir",
            str(tmp_path / "cli_out"),
            "--no-progress",
        ]
    )
    assert rc == 0

    mcp_raw = asyncio.run(
        mcp_server.evolve_python_code(
            python_source_code=seed_code,
            arxiv_id="2608.15888",
            evolve_mode="hybrid",
            generations=1,
            num_islands=1,
            evolve_count=1,
            elites_dir=str(tmp_path / "mcp_elites"),
            use_ollama_llm=False,
            verify_formal_gate=False,
        )
    )
    mcp_payload = json.loads(mcp_raw)
    assert "champion_candidate" in mcp_payload or "champion_metrics" in mcp_payload

    # Verify swarm.py invokes both engines at runtime
    swarm_state = run_langgraph_research_swarm(
        arxiv_id="2608.15888",
        evolve_mode="hybrid",
        generations=1,
        num_islands=1,
        evolve_count=1,
        enable_autoresearch=False,
        enable_dream_rsi=False,
        enable_nextgen_rl=False,
    )
    assert swarm_state["evolution_completed"] is True

    # Verify autoresearch_engine.py invokes both engines at runtime
    ar_res = run_topic_autoresearch_pipeline(
        topic="delegation security",
        arxiv_id="2608.15888",
        max_iterations=0,
        budget_seconds=15.0,
        evolve_generations=1,
        evolve_mode="hybrid",
        num_islands=1,
        benchmark_iterations=2,
        enable_dream_rsi=False,
        enable_nextgen_rl=False,
        enable_rlvr_dapo=False,
        run_provers=False,
        allow_network=False,
        use_llm=False,
        output_dir=str(tmp_path / "ar_out"),
    )
    assert ar_res["status"] == "completed"
    assert len(shinka_calls) >= 5
    assert len(open_calls) >= 5


def test_lean_lake_wiring_no_platform_system_and_wdac_fallback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Static AST: zero platform.system() / import platform in Lean & verifier modules
    no_platform_modules = (
        SRC_PKG_ROOT / "lean_provisioner.py",
        SRC_PKG_ROOT / "verifier_provisioner.py",
        SRC_PKG_ROOT / "verifiers" / "lean_ecosystem_verifier.py",
    )
    for path in no_platform_modules:
        src = path.read_text(encoding="utf-8")
        tree = ast.parse(src, filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name != "platform", f"{path.name} must not import platform"
            elif isinstance(node, ast.ImportFrom):
                assert node.module != "platform", f"{path.name} must not import from platform"
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                if (
                    isinstance(node.func.value, ast.Name)
                    and node.func.value.id == "platform"
                    and node.func.attr == "system"
                ):
                    raise AssertionError(f"{path.name} calls platform.system()")
        assert "sys.platform" in src

    # Static check that lean & lake are wired across all 4 Lean pipeline modules
    for mod in LEAN_PIPELINE_MODULES:
        rel = mod.replace(".", "/") + ".py"
        txt = (SRC_PKG_ROOT / rel).read_text(encoding="utf-8").lower()
        assert "lean" in txt and "lake" in txt, f"{rel} missing lean/lake wiring"

    # Runtime WDAC fallback verification (3236495362 and WinError 4551)
    elan_home = tmp_path / "elan_wdac"
    bin_dir = elan_home / "bin"
    bin_dir.mkdir(parents=True)
    ext = ".exe" if sys.platform == "win32" else ""
    for exe in ("elan", "lean", "lake"):
        (bin_dir / f"{exe}{ext}").write_text("stub", encoding="utf-8")

    def _wdac_rc_run(cmd: List[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(
            cmd,
            3236495362,
            stdout="",
            stderr="An Application Control policy has blocked this file (0xC0E90002)",
        )

    monkeypatch.setattr(lean_provisioner.subprocess, "run", _wdac_rc_run)
    vers = lean_provisioner.get_lean_versions(elan_home=elan_home)
    assert vers["installed"] is False
    assert vers["wdac_blocked"] is True

    def _winerror_4551_run(cmd: List[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        err = OSError(13, "Application Control blocked")
        err.winerror = 4551  # type: ignore[attr-defined]
        raise err

    monkeypatch.setattr(lean_provisioner.subprocess, "run", _winerror_4551_run)
    vers_4551 = lean_provisioner.get_lean_versions(elan_home=elan_home)
    assert vers_4551["installed"] is False
    assert vers_4551["wdac_blocked"] is True

    paper = fetch_paper_by_id("2608.15888")
    assert paper is not None
    exts, _ = extract_grounded_breakouts(paper)
    code = synthesize_production_python_code(paper, exts)["production_python_code"]

    ok_hw = SystemHardwareResources(16.0, 8.0, 8, None, 0.0, 0.0)
    monkeypatch.setattr(formal_papers_verifier, "detect_live_hardware", lambda: ok_hw)
    monkeypatch.setattr(formal_papers_verifier, "get_lean_versions", lambda elan_home=None, cwd=None: vers_4551)
    fp_res = formal_papers_verifier.verify_generated_code_with_formal_papers(
        source_code=code,
        arxiv_id="2608.15888",
        lean_spec_dir=tmp_path / "fp_wdac",
        formal_papers_dir=tmp_path / "no_fp",
        run_lean_build=True,
    )
    assert fp_res["status"] == "skipped_unverified"
    assert fp_res["passed"] is False
    assert fp_res["wdac_blocked"] is True

    monkeypatch.setattr(
        "arxiv_to_code.verifiers.lean_ecosystem_verifier.detect_lean_ecosystem",
        lambda cache_dir=None: {
            "available": False,
            "wdac_blocked": True,
            "wdac_blocked_tools": ["lean", "lake"],
            "venue": "wdac_blocked",
            "executable": None,
            "lake_executable": None,
            "libraries": {"scilean_docker": False},
        },
    )
    eco_res = verify_with_lean_ecosystem(
        source_code=code,
        arxiv_id="2608.15888",
        output_dir=tmp_path / "eco_wdac",
        formal_papers_dir=tmp_path / "no_fp",
        enable_scilean_docker=False,
    )
    assert eco_res.status == "skipped_unavailable"
    assert eco_res.passed is False
    assert eco_res.venue == "wdac_blocked"


def test_zero_heldout_substring_leaks_in_isolated_five_modules() -> None:
    forbidden_substrings = ("run_heldout_evaluation", "ARXIV_TO_CODE_HELDOUT_DIR")
    for mod in ISOLATED_FIVE_MODULES:
        path = SRC_PKG_ROOT / f"{mod}.py"
        text = path.read_text(encoding="utf-8")
        for needle in forbidden_substrings:
            assert needle not in text, f"Held-out leak {needle!r} found in {path.name}"
        tree = ast.parse(text, filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                for needle in forbidden_substrings:
                    assert needle not in node.value
            elif isinstance(node, ast.Name):
                for needle in forbidden_substrings:
                    assert needle not in node.id
