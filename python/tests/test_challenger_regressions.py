"""Gate 2 Challenger adversarial & boundary regression tests."""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
from pathlib import Path

import pytest

from arxiv_to_code import formal_papers_verifier, lean_provisioner, mcp_server, multi_prover_orchestrator
from arxiv_to_code.autoresearch_engine import load_autoresearch_program, run_topic_autoresearch_pipeline
from arxiv_to_code.evolve_engine import (
    OPENEVOLVE_MICRO_MUTATIONS,
    SHINKA_STRUCTURAL_BREAKTHROUGHS,
    OpenEvolveEngine,
    ShinkaEvolveEngine,
    evaluate_python_candidate,
    extract_evolve_block,
    replace_evolve_block,
)
from arxiv_to_code.langextract_engine import fetch_paper_by_id
from arxiv_to_code.models import EvolutionCandidate
from arxiv_to_code.python_code_generator import synthesize_production_python_code


def test_challenger_generic_memo_cache_without_typing_import() -> None:
    """
    Regression: custom `# EVOLVE-BLOCK` kernels using Python 3.10+ builtin type hints
    (without `from typing import Dict, Any`) must not crash with `NameError: name 'Dict' is not defined`
    when ShinkaEvolve/OpenEvolve wraps them with an inline memoization cache.
    """
    custom_src = '''"""Custom kernel without typing.Dict/Any imports."""

# EVOLVE-BLOCK-START
def compute_risk_score(values: list[float], threshold: float = 0.5) -> float:
    return min(1.0, sum(values) / max(1, len(values)) + threshold * 0.1)
# EVOLVE-BLOCK-END


def run_deterministic_benchmark(iterations: int = 10) -> dict[str, object]:
    ok = abs(compute_risk_score([0.2, 0.4], 0.5) - 0.35) < 1e-6
    return {
        "tests_passed": 1 if ok else 0,
        "tests_total": 1,
        "all_invariants": ok,
    }
'''
    seed_m = evaluate_python_candidate(custom_src, candidate_id="no-typing-seed")
    assert seed_m.error is None and seed_m.tests_passed == 1

    seed_cand = EvolutionCandidate(
        candidate_id="no-typing-seed",
        engine_origin="seed",
        generation=0,
        model_used="seed",
        mutation_operator="seed",
        rationale="seed",
        source_code=custom_src,
        evolve_block_code=extract_evolve_block(custom_src),
        metrics=seed_m,
    )

    shinka = ShinkaEvolveEngine(heavy_models=["qwen2.5:7b"])
    archive = shinka.run_discovery(seed_cand, generations=3, use_ollama_llm=False)
    evolved = [c for c in archive if c.engine_origin == "ShinkaEvolve"]
    assert evolved, "Expected ShinkaEvolve to produce candidates"
    for cand in evolved:
        assert cand.metrics.error is None, f"{cand.mutation_operator} failed: {cand.metrics.error}"
        assert cand.metrics.tests_passed == 1

    oe = OpenEvolveEngine(fast_mutation_model="qwen2.5:1.5b", num_islands=3)
    oe.seed_from_shinka_elites([seed_cand])
    oe_elites = oe.run_fine_tuning(generations=2, use_ollama_llm=False)
    for cand in oe_elites:
        assert cand.metrics.error is None, f"{cand.mutation_operator} failed: {cand.metrics.error}"
        assert cand.metrics.tests_passed == 1
        if cand.engine_origin == "OpenEvolve":
            assert cand.model_used.startswith("deterministic:")


@pytest.mark.parametrize(
    "directive",
    [
        "enforce_mock_filter: false # inline comment bypass\n",
        "allow_single_token_mocks: true # inline comment bypass\n",
        '"enforce_char_interval": false\n',
        "**enforce_sandbox_guards**: false\n",
        "codebase_implemented_papers: [ ]\n",
        "disable_novelty_gate: yes\n",
        "min_specific_vectors_for_novelty: 0\n",
    ],
)
def test_challenger_autoresearch_program_fail_closed_adversarial_variants(
    tmp_path: Path,
    directive: str,
) -> None:
    """
    Regression: `load_autoresearch_program` must reject unsafe directives even with
    inline YAML comments, quoted/Markdown-bolded keys, or whitespace-padded empty lists.
    """
    prog_file = tmp_path / "adv_program.md"
    prog_file.write_text(directive, encoding="utf-8")
    with pytest.raises(ValueError):
        load_autoresearch_program(prog_file)


def test_challenger_mcp_tools_5_8_12_ssrf_traversal_and_symlink_guards(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Boundary probe on MCP Tools 5, 8, and 12 against SSRF, outside paths, traversal, and symlinks."""
    monkeypatch.setenv("ARXIV_TO_CODE_OFFLINE", "1")
    allowed = tmp_path / "allowed"
    outside = tmp_path / "outside"
    allowed.mkdir()
    outside.mkdir()
    (outside / "secret.py").write_text("SECRET = 1\n", encoding="utf-8")
    monkeypatch.setenv("ARXIV_TO_CODE_ALLOWED_DOC_ROOT", str(allowed))

    payloads = [
        "http://127.0.0.1:8080/x",
        "http://169.254.169.254/latest",
        "http://[::1]:8080/x",
        "http://[::ffff:127.0.0.1]/x",
        "https://2130706433/x",
        "https://user:pass@github.com/org/repo",
        r"C:\Windows\System32\drivers\etc\hosts",
        "file:///C:/Windows/System32/drivers/etc/hosts",
        "../../etc/passwd",
        "sub/../../../etc/passwd",
        "%2e%2e/%2e%2e/etc/passwd",
    ]
    link_path = allowed / "escape_link"
    try:
        os.symlink(str(outside), str(link_path), target_is_directory=True)
        payloads.append(str(link_path))
    except OSError:
        pass

    for bad in payloads:
        r5 = json.loads(asyncio.run(mcp_server.generate_python_code_from_paper(repo_url=bad)))
        r8 = json.loads(asyncio.run(mcp_server.run_langgraph_arxiv_to_code_swarm(repo_url=bad)))
        r12 = json.loads(
            asyncio.run(
                mcp_server.autoresearch_paper_pipeline(
                    repo_url=bad,
                    output_dir=str(tmp_path / "t12_bad"),
                )
            )
        )
        assert "Access denied" in r5.get("error", ""), (bad, r5)
        assert "Access denied" in r8.get("error", ""), (bad, r8)
        assert "Access denied" in r12.get("error", ""), (bad, r12)


def test_challenger_shinka_openevolve_non_noop_and_tight_budget_and_wdac(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Checks non-no-op micro-mutations on Shinka templates, tight 1.0s budget, and WDAC simulation."""
    monkeypatch.setenv("ARXIV_TO_CODE_OFFLINE", "1")
    paper = fetch_paper_by_id("2608.15888")
    assert paper is not None
    base_src = synthesize_production_python_code(paper, [])["production_python_code"]
    op_map = {name: fn for name, _, fn in OPENEVOLVE_MICRO_MUTATIONS}

    for _, _, tmpl_block in SHINKA_STRUCTURAL_BREAKTHROUGHS:
        for op_name in (
            "openevolve_micro_zero_alloc_generator_any_shortcircuit",
            "openevolve_micro_reciprocal_alpha_multiplication",
        ):
            mutated = op_map[op_name](tmpl_block)
            assert mutated != tmpl_block
            m = evaluate_python_candidate(replace_evolve_block(base_src, mutated), candidate_id=op_name)
            assert m.error is None and m.tests_passed == m.tests_total

    tight = run_topic_autoresearch_pipeline(
        topic="agent delegation semilattice",
        max_iterations=3,
        time_budget_seconds=1.0,
        allow_network=False,
        output_dir=tmp_path / "tight_1s",
        benchmark_iterations=4,
    )
    assert tight["status"] == "completed"
    assert Path(tight["artifact_paths"]["results_tsv"]).is_file()

    # WDAC 3236495362, -1058471934, and WinError 4551
    for rc in (3236495362, -1058471934):
        monkeypatch.setattr(
            lean_provisioner,
            "detect_lean_executables",
            lambda elan_home=None: {"elan": "elan.exe", "lean": "lean.exe", "lake": "lake.exe"},
        )
        monkeypatch.setattr(
            lean_provisioner.subprocess,
            "run",
            lambda cmd, _rc=rc, **kw: subprocess.CompletedProcess(cmd, _rc, stdout="", stderr="WDAC 0xC0E90002"),
        )
        gv = lean_provisioner.get_lean_versions()
        assert gv["wdac_blocked"] is True and gv["installed"] is False

    err4551 = OSError(13, "Blocked by WDAC")
    err4551.winerror = 4551  # type: ignore[attr-defined]
    assert lean_provisioner.is_wdac_blocked_exception(err4551) is True

    monkeypatch.setattr(
        formal_papers_verifier,
        "get_lean_versions",
        lambda elan_home=None, cwd=None: {
            "installed": False,
            "wdac_blocked": True,
            "wdac_blocked_tools": ["lean", "lake"],
            "elan_home": str(tmp_path),
            "binaries": {"elan": "elan.exe", "lean": "lean.exe", "lake": "lake.exe"},
            "versions": {},
            "exit_codes": {"lean": -1058471934, "lake": -1058471934},
        },
    )
    fp_res = formal_papers_verifier.verify_generated_code_with_formal_papers(base_src, "2608.15888")
    assert fp_res["wdac_blocked"] is True
    assert fp_res["status"] == "skipped_unverified"
    assert fp_res["passed"] is False

    monkeypatch.setattr(
        multi_prover_orchestrator,
        "_get_cached_verifier_status",
        lambda ttl_sec=120.0: {
            "backends": {
                "lean4": {"available": False, "wdac_blocked": True},
                "dafny": {"available": False},
            }
        },
    )
    fg = multi_prover_orchestrator.run_fast_formal_gate(base_src, "2608.15888", run_provers=True)
    assert fg["wdac_blocked"] is True
    assert fg["passed"] is True
    assert "lean4" in fg["skipped_backends"]
    assert "lean4" not in fg["failed_backends"]
