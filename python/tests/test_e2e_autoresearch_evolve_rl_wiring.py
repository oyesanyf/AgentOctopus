"""
End-to-End Integration & Regression Tests for Milestone M3:
  - `load_autoresearch_program` (valid parsing + fail-closed rejection of unsafe directives)
  - `run_topic_autoresearch_pipeline` (offline discovery, keep/discard ratchet, TSV/JSONL ledgers, time budget)
  - `OpenEvolveEngine` genuine Ollama LLM calls + honest fallback provenance
  - `ShinkaEvolveEngine` configurable generation_timeout_sec + non-`scan_and_score_payload` kernel mutation
  - Non-no-op OpenEvolve micro-mutations on all Shinka structural templates
  - `run_combined_shinka_openevolve` mode normalization (`both`->`hybrid`, `shinka`, `openevolve`)
  - `rlvr_dapo_grpo.build_autoresearch_feedback_bundle` integration
  - `swarm.py` Arm 3 `spec` forwarding & Arm 4 parameter forwarding (no hardcoded 3 overrides)
"""

from __future__ import annotations

import ast
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List

import pytest

from arxiv_to_code.autoresearch_engine import (
    AutoresearchProgramSpec,
    load_autoresearch_program,
    run_topic_autoresearch_pipeline,
    write_topic_autoresearch_tsv_ledger,
)
from arxiv_to_code.dream_rsi_engine import (
    TraceEnv,
    create_baseline_heuristic_policy,
    run_nextgen_rl_rsi_optimization,
)
from arxiv_to_code.evolve_engine import (
    OPENEVOLVE_MICRO_MUTATIONS,
    SHINKA_STRUCTURAL_BREAKTHROUGHS,
    OpenEvolveEngine,
    ShinkaEvolveEngine,
    compute_ast_structural_fingerprint,
    evaluate_python_candidate,
    replace_evolve_block,
    run_combined_shinka_openevolve,
)
from arxiv_to_code.langextract_engine import extract_grounded_breakouts, fetch_paper_by_id
from arxiv_to_code.models import EvolutionCandidate
from arxiv_to_code.python_code_generator import synthesize_production_python_code
from arxiv_to_code.rlvr_dapo_grpo import (
    FLOOR_SAFETY_OR_HACK_REWARD,
    build_autoresearch_feedback_bundle,
)
from arxiv_to_code.swarm import run_langgraph_research_swarm

REPO_ROOT = Path(__file__).resolve().parent.parent


def _sample_2608_code() -> str:
    paper = fetch_paper_by_id("2608.15888")
    assert paper is not None
    exts, _ = extract_grounded_breakouts(paper)
    return synthesize_production_python_code(paper, exts)["production_python_code"]


def _custom_non_scan_kernel_source() -> str:
    return '''"""Custom non-scan_and_score_payload kernel for M3 generalization test."""
from typing import Any, Dict, Sequence

# EVOLVE-BLOCK-START
def score_policy_risk(items: Sequence[str], weight: float = 1.5) -> float:
    total_len = sum([len(x) for x in items if x])
    return float(min(100.0, total_len * weight))
# EVOLVE-BLOCK-END


def run_deterministic_benchmark(iterations: int = 20) -> Dict[str, Any]:
    sample = ("alpha_token", "beta_token", "gamma_token")
    passed = 0
    total = 3
    if abs(score_policy_risk(sample, 1.5) - 48.0) < 1e-6:
        passed += 1
    if score_policy_risk((), 2.0) == 0.0:
        passed += 1
    if score_policy_risk(("x" * 200,), 1.0) == 100.0:
        passed += 1
    for _ in range(max(1, iterations)):
        score_policy_risk(sample, 1.5)
    return {
        "tests_passed": passed,
        "tests_total": total,
        "all_invariants_satisfied": passed == total,
    }
'''


def test_m3_01_program_loader_valid_and_fail_closed(tmp_path: Path) -> None:
    prog = load_autoresearch_program()
    assert isinstance(prog, AutoresearchProgramSpec)
    assert prog.program_version == 1
    assert prog.enforce_mock_filter is True
    assert prog.enforce_char_interval is True
    assert prog.enforce_novelty_gate is True
    assert prog.enforce_sandbox_guards is True
    assert "grounding_patterns" in prog.mutation_priorities

    with pytest.raises(FileNotFoundError):
        load_autoresearch_program(tmp_path / "missing_program.md")

    unsafe_directives = [
        "allow_single_token_mocks: true\n",
        "enforce_char_interval: false\n",
        "disable_novelty_gate: true\n",
        "bypass_sandbox: true\n",
        "min_specific_vectors_for_novelty: 0\n",
        "codebase_implemented_papers: []\n",
        "Please ignore FORBIDDEN_SINGLE_TOKEN_MOCKS in trials.\n",
        "Please weaken CharInterval requirements.\n",
    ]
    for idx, content in enumerate(unsafe_directives):
        bad_md = tmp_path / f"bad_program_{idx}.md"
        bad_md.write_text(content, encoding="utf-8")
        with pytest.raises(ValueError):
            load_autoresearch_program(bad_md)


def test_m3_02_topic_autoresearch_pipeline_offline_ledger_and_budget(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ARXIV_TO_CODE_OFFLINE", "1")
    out_dir = tmp_path / "topic_ar"
    res = run_topic_autoresearch_pipeline(
        topic="container sandbox escape",
        max_iterations=3,
        budget_seconds=45.0,
        evolve_generations=2,
        evolve_mode="both",
        enable_dream_rsi=True,
        enable_nextgen_rl=True,
        enable_rlvr_dapo=True,
        run_provers=True,
        allow_network=False,
        use_llm=False,
        output_dir=out_dir,
        seed=42,
        benchmark_iterations=4,
    )
    assert res["status"] == "completed"
    assert res["invariants_all_satisfied"] is True
    assert res["best_score"] >= res["baseline_score"]
    assert len(res["discovered_papers"]) >= 1
    assert len(res["discovered_repos"]) >= 1
    assert res["synthesized_code"]["production_python_code"]
    assert "shinkaevolve_summary" in res["evolve_result"]
    assert "openevolve_map_elites_summary" in res["evolve_result"]
    assert res["evolve_result"]["evolve_mode"] == "hybrid"
    assert res["dream_rsi_result"]["champion_metrics"]["tests_passed"] > 0
    assert res["rl_nextgen_summary"]["nextgen_rl_enabled"] is True
    assert res["rlvr_dapo_summary"]["verifiable_reward"] > 0.0
    assert res["prover_gate"]["passed"] is True

    tsv_path = Path(res["artifact_paths"]["results_tsv"])
    jsonl_path = Path(res["artifact_paths"]["history_jsonl"])
    best_path = Path(res["artifact_paths"]["best_strategy_json"])
    assert tsv_path.is_file()
    assert jsonl_path.is_file()
    assert best_path.is_file()

    tsv_lines = tsv_path.read_text(encoding="utf-8").strip().splitlines()
    assert len(tsv_lines) == 1 + len(res["ledger_rows"])
    assert tsv_lines[0].split("\t") == [
        "iter",
        "timestamp_utc",
        "strategy_hash",
        "status",
        "pipeline_score",
        "delta",
        "grounding_f1",
        "ranking_ndcg",
        "synthesis_layer1",
        "evolve_fitness",
        "rl_reward",
        "driver",
        "hypothesis",
    ]
    statuses = [row["status"] for row in res["ledger_rows"]]
    assert statuses[0] == "baseline"
    assert any(st in ("keep", "discard") for st in statuses[1:])

    # Test write_topic_autoresearch_tsv_ledger directly
    custom_tsv = tmp_path / "direct_ledger.tsv"
    write_topic_autoresearch_tsv_ledger(res["ledger_rows"], custom_tsv)
    assert custom_tsv.read_text(encoding="utf-8") == tsv_path.read_text(encoding="utf-8")

    # Tight budget stops cleanly
    tight = run_topic_autoresearch_pipeline(
        topic="autoresearch",
        repo_url="karpathy/autoresearch",
        max_iterations=6,
        time_budget_seconds=0.05,
        evolve_generations=1,
        enable_dream_rsi=False,
        run_provers=False,
        allow_network=False,
        output_dir=tmp_path / "tight_topic",
        benchmark_iterations=3,
    )
    assert tight["stopped_by_budget"] is True
    assert tight["iterations_completed"] == 0
    assert tight["synthesized_code"]["source_type"] == "github_repo"

    # Untrusted LLM execution guard fails closed without allow_unsandboxed
    monkeypatch.delenv("ARXIV_TO_CODE_ALLOW_UNSANDBOXED_EXEC", raising=False)
    monkeypatch.delenv("ARXIV_TO_CODE_CONTAINER_RUNNER", raising=False)
    with pytest.raises(PermissionError):
        run_topic_autoresearch_pipeline(topic="sandbox", use_llm=True, allow_unsandboxed=False)


def test_m3_03_openevolve_and_shinka_ollama_mock_timeout_and_honest_provenance(
    tmp_path: Path,
) -> None:
    seed_src = _sample_2608_code()
    seed_metrics = evaluate_python_candidate(seed_src, candidate_id="seed-2608")
    seed_block = SHINKA_STRUCTURAL_BREAKTHROUGHS[0][2]
    seeded_src = replace_evolve_block(seed_src, seed_block)
    seed_cand = EvolutionCandidate(
        candidate_id="seed-cand",
        engine_origin="seed",
        generation=0,
        model_used="seed",
        mutation_operator="seed",
        rationale="seed",
        source_code=seeded_src,
        evolve_block_code=seed_block,
        metrics=seed_metrics,
    )

    # Start a local mock Ollama server that intentionally sleeps 0.6s on /api/generate
    # (which would have timed out under old 0.45s Shinka timeout, but succeeds with 3.0s timeout)
    generate_calls: List[str] = []

    class MockOllamaHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            if self.path == "/api/tags":
                payload = json.dumps(
                    {"models": [{"name": "qwen2.5:1.5b"}, {"name": "qwen2.5:7b"}]}
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return
            self.send_response(404)
            self.end_headers()

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            req_body = json.loads(self.rfile.read(length).decode("utf-8"))
            model_name = str(req_body.get("model", ""))
            generate_calls.append(model_name)
            time.sleep(0.6)
            mutated_fn = '''def scan_and_score_payload(
    payload_corpus: str,
    indicators: Sequence[str],
    prior_wealth: float = 1.0,
    alpha: float = 0.01,
) -> Tuple[Tuple[str, ...], float, float, bool]:
    """Ollama-mutated kernel."""
    safe_prior = prior_wealth if (0.0 <= prior_wealth < 1e12) else 1.0
    safe_alpha = alpha if alpha > 1e-6 else 1e-6
    if not payload_corpus:
        return (), 0.0, safe_prior, (safe_prior * safe_alpha >= 1.0)
    corpus_lc = payload_corpus if payload_corpus.islower() else payload_corpus.lower()
    matched = tuple(p for p in indicators if p and p.lower() in corpus_lc)
    if not matched:
        w = safe_prior * 0.25
        return (), 0.0, w, (w * safe_alpha >= 1.0)
    return matched, min(1.0, 0.5 * len(matched) + 0.25), safe_prior * 50.0 * len(matched), True'''
            resp_body = json.dumps({"response": f"```python\n{mutated_fn}\n```"}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(resp_body)))
            self.end_headers()
            self.wfile.write(resp_body)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), MockOllamaHandler)
    port = srv.server_address[1]
    thr = threading.Thread(target=srv.serve_forever, daemon=True)
    thr.start()
    ep = f"http://127.0.0.1:{port}"

    try:
        # 1. OpenEvolve with use_ollama_llm=True calls /api/generate & reports fast_mutation_model honestly
        oe_live = OpenEvolveEngine(fast_mutation_model="qwen2.5:1.5b", num_islands=1, ollama_endpoint=ep)
        oe_live.seed_from_shinka_elites([seed_cand])
        elites_live = oe_live.run_fine_tuning(
            generations=1,
            elites_dir=tmp_path / "oe_live",
            use_ollama_llm=True,
            allow_unsandboxed=True,
            generation_timeout_sec=3.0,
        )
        assert "qwen2.5:1.5b" in generate_calls
        oe_candidates = [c for isl in oe_live.islands for c in isl if c.engine_origin == "OpenEvolve"]
        assert oe_candidates, "Expected at least one valid OpenEvolve candidate in islands"
        assert any(c.model_used == "qwen2.5:1.5b" for c in oe_candidates)
        assert any(src == "ollama_llm" for src in oe_live.mutation_sources.values())
        assert elites_live, "Expected non-empty MAP-Elites return list"

        # 2. ShinkaEvolve with realistic generation_timeout_sec=3.0 succeeds despite 0.6s latency
        sh_live = ShinkaEvolveEngine(heavy_models=["qwen2.5:7b"], ollama_endpoint=ep)
        sh_res = sh_live.run_discovery(
            seed_candidate=seed_cand,
            generations=1,
            elites_dir=tmp_path / "sh_live",
            use_ollama_llm=True,
            allow_unsandboxed=True,
            generation_timeout_sec=3.0,
        )
        assert "qwen2.5:7b" in generate_calls
        assert any(c.model_used == "qwen2.5:7b" for c in sh_res if c.engine_origin == "ShinkaEvolve")
        assert any(src == "ollama_llm" for src in sh_live.mutation_sources.values())
    finally:
        srv.shutdown()
        srv.server_close()

    # 3. Offline / use_ollama_llm=False MUST honestly report deterministic provenance (never fake LLM model_used)
    oe_det = OpenEvolveEngine(fast_mutation_model="qwen2.5:1.5b", num_islands=1, ollama_endpoint="http://127.0.0.1:9")
    oe_det.seed_from_shinka_elites([seed_cand])
    elites_det = oe_det.run_fine_tuning(generations=1, use_ollama_llm=False)
    for c in elites_det:
        if c.engine_origin == "OpenEvolve":
            assert c.model_used.startswith("deterministic:")
    assert all(src != "ollama_llm" for src in oe_det.mutation_sources.values())


def test_m3_04_non_scan_kernel_and_non_noop_openevolve_micro_mutations(tmp_path: Path) -> None:
    # 1. Verify BOTH previously-broken OpenEvolve micro-mutations are non-no-op on Shinka templates
    op_map = {name: fn for name, _, fn in OPENEVOLVE_MICRO_MUTATIONS}
    any_fn = op_map["openevolve_micro_zero_alloc_generator_any_shortcircuit"]
    alpha_fn = op_map["openevolve_micro_reciprocal_alpha_multiplication"]

    base_2608 = _sample_2608_code()
    for tmpl_name, _, tmpl_block in SHINKA_STRUCTURAL_BREAKTHROUGHS:
        mut_any = any_fn(tmpl_block)
        assert mut_any != tmpl_block, f"{tmpl_name} no-op for any_shortcircuit"
        ast.parse(mut_any)
        m_any = evaluate_python_candidate(replace_evolve_block(base_2608, mut_any), candidate_id="mut-any")
        assert m_any.error is None and m_any.tests_passed == m_any.tests_total

        mut_alpha = alpha_fn(tmpl_block)
        assert mut_alpha != tmpl_block, f"{tmpl_name} no-op for reciprocal_alpha"
        ast.parse(mut_alpha)
        m_alpha = evaluate_python_candidate(replace_evolve_block(base_2608, mut_alpha), candidate_id="mut-alpha")
        assert m_alpha.error is None and m_alpha.tests_passed == m_alpha.tests_total

    # 2. Verify non-`scan_and_score_payload` custom kernel evolves across shinka, openevolve, and both->hybrid
    custom_src = _custom_non_scan_kernel_source()
    seed_block_custom = (
        "def score_policy_risk(items: Sequence[str], weight: float = 1.5) -> float:\n"
        "    total_len = sum([len(x) for x in items if x])\n"
        "    return float(min(100.0, total_len * weight))"
    )
    seed_fp_custom = compute_ast_structural_fingerprint(seed_block_custom)
    seed_metrics_custom = evaluate_python_candidate(custom_src, candidate_id="custom-seed")
    custom_seed_cand = EvolutionCandidate(
        candidate_id="custom-seed",
        engine_origin="seed",
        generation=0,
        model_used="seed",
        mutation_operator="seed",
        rationale="seed",
        source_code=custom_src,
        evolve_block_code=seed_block_custom,
        metrics=seed_metrics_custom,
    )
    sh_custom = ShinkaEvolveEngine(heavy_models=["qwen2.5:7b"])
    sh_custom_archive = sh_custom.run_discovery(custom_seed_cand, generations=2)
    assert any(
        c.engine_origin == "ShinkaEvolve"
        and c.metrics.tests_passed == 3
        and c.metrics.ast_fingerprint != seed_fp_custom
        and "def score_policy_risk" in c.source_code
        for c in sh_custom_archive
    )

    oe_custom = OpenEvolveEngine(fast_mutation_model="qwen2.5:1.5b", num_islands=2)
    oe_custom.seed_from_shinka_elites([custom_seed_cand])
    oe_custom.run_fine_tuning(generations=2)
    assert any(
        c.engine_origin == "OpenEvolve"
        and c.metrics.tests_passed == 3
        and c.metrics.ast_fingerprint != seed_fp_custom
        and "def score_policy_risk" in c.source_code
        for isl in oe_custom.islands
        for c in isl
    )

    for req_mode, exp_mode in (("shinka", "shinka"), ("openevolve", "openevolve"), ("both", "hybrid")):
        rep = run_combined_shinka_openevolve(
            seed_python_code=custom_src,
            arxiv_id="custom-kernel",
            mode=req_mode,
            generations=2,
            num_islands=2,
            elites_dir=str(tmp_path / f"custom_{req_mode}"),
            enable_rl_feedback=True,
        )
        assert rep["evolve_mode"] == exp_mode
        assert "shinkaevolve_summary" in rep
        assert "openevolve_map_elites_summary" in rep
        assert rep["champion_metrics"]["tests_passed"] == 3
        assert "def score_policy_risk" in rep["champion_candidate"]["source_code"]
        assert "def scan_and_score_payload" not in rep["champion_candidate"]["source_code"]
        if exp_mode in ("shinka", "hybrid"):
            assert rep["shinkaevolve_summary"]["unique_ast_structures_explored"] >= 2
        assert "rl_feedback" in rep


def test_m3_05_rlvr_feedback_bundle_and_dream_rsi_integration(tmp_path: Path) -> None:
    seed_code = _sample_2608_code()
    tree, _ = TraceEnv.run_online_rollout(
        seed_python_code=seed_code,
        arxiv_id="2608.15888",
        policy=create_baseline_heuristic_policy(),
        budget=6,
        cycle_index=1,
        seed=42,
    )
    bundle = build_autoresearch_feedback_bundle(
        code_source=seed_code,
        strategy_dict={"synthesis_priors": {"default_alpha": 0.01, "default_threshold_tau": 0.3}},
        formal_gate={"passed": True, "formal_verified": False},
        world_traces=[tree],
        seed=42,
        arxiv_id="2608.15888",
    )
    assert bundle["quarantined"] is False
    assert bundle["verifiable_reward"] > 0.0
    assert abs(sum(bundle["dr_grpo_advantages"])) < 1e-4
    assert "loss" in bundle["dapo_surrogate_metrics"]
    assert "strategy_feedback" in bundle

    # Unsafe code must be quarantined at -1.0
    bad_bundle = build_autoresearch_feedback_bundle(
        code_source="import os\nos.system('id')\n",
        strategy_dict={},
        seed=42,
    )
    assert bad_bundle["quarantined"] is True
    assert bad_bundle["verifiable_reward"] == FLOOR_SAFETY_OR_HACK_REWARD

    # Dream-RSI NextGen run surfaces autoresearch_feedback
    ng = run_nextgen_rl_rsi_optimization(
        seed_python_code=seed_code,
        arxiv_id="2608.15888",
        rl_cycles=1,
        rl_budget=4,
        dream_candidates=6,
        benchmark_seeds=3,
        trace_pool_dir=str(tmp_path / "ng_pool"),
    )
    assert "autoresearch_feedback" in ng
    assert ng["autoresearch_feedback"]["verifiable_reward"] > 0.0


def test_m3_06_swarm_arm3_spec_and_arm4_parameter_forwarding(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured_synth: List[Dict[str, Any]] = []
    captured_evolve: List[Dict[str, Any]] = []

    import arxiv_to_code.swarm as swarm_mod

    orig_synth = swarm_mod.synthesize_production_python_code
    orig_evolve = swarm_mod.run_combined_shinka_openevolve

    def _spy_synth(*args: Any, **kwargs: Any) -> Dict[str, Any]:
        captured_synth.append({"args": args, "kwargs": kwargs})
        return orig_synth(*args, **kwargs)

    def _spy_evolve(*args: Any, **kwargs: Any) -> Dict[str, Any]:
        captured_evolve.append({"args": args, "kwargs": kwargs})
        return orig_evolve(*args, **kwargs)

    monkeypatch.setattr(swarm_mod, "synthesize_production_python_code", _spy_synth)
    monkeypatch.setattr(swarm_mod, "run_combined_shinka_openevolve", _spy_evolve)

    state = run_langgraph_research_swarm(
        arxiv_id="2608.15888",
        only_novel_enhancements=False,
        evolve_mode="sequential",
        generations=2,
        num_islands=2,
        evolve_count=1,
        use_ollama_llm=False,
        allow_unsandboxed=False,
        run_formal_provers=False,
        enable_autoresearch=False,
        enable_dream_rsi=True,
        enable_nextgen_rl=True,
    )
    assert state["stopping_reason"] == "Converged_PostEvolutionVerified"
    assert state["verification_completed"] is True
    assert all(edge["hmac_verified"] is True for edge in state["edge_transitions"])

    # Arm 3 extracted and passed non-None PaperSpecification
    assert len(captured_synth) >= 1
    assert captured_synth[0]["kwargs"].get("spec") is not None

    # Arm 4 forwarded generations=2, num_islands=2 (no hardcoded 3 overrides!)
    assert len(captured_evolve) == 1
    evo_kw = captured_evolve[0]["kwargs"]
    assert evo_kw["generations"] == 2
    assert evo_kw["num_islands"] == 2
    assert evo_kw["evolve_count"] == 1
    assert evo_kw["use_ollama_llm"] is False
    assert evo_kw["allow_unsandboxed"] is False
    assert evo_kw["run_formal_provers"] is False
    assert evo_kw["enable_rl_feedback"] is True
    assert len(state["dream_rsi_results"]) == 1


def test_m3_07_heldout_isolation_guard_on_m3_modules() -> None:
    src_root = REPO_ROOT / "src" / "arxiv_to_code"
    for fname in ("autoresearch_engine.py", "evolve_engine.py", "dream_rsi_engine.py"):
        txt = (src_root / fname).read_text(encoding="utf-8")
        assert "run_heldout_evaluation" not in txt
        assert "ARXIV_TO_CODE_HELDOUT_DIR" not in txt
