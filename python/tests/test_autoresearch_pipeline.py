"""Black-box acceptance and regression tests for the arxiv-to-code autoresearch pipeline."""

from __future__ import annotations

import asyncio
import hashlib
import json
import math
import os
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Dict, List

import pytest

from arxiv_to_code.autoresearch_engine import (
    DEFAULT_STRATEGY_PATH,
    GroundingPatternRule,
    PaperPipelineStrategy,
    RankingWeights,
    SynthesisPriors,
    build_immutable_benchmark_corpus,
    evaluate_paper_pipeline_strategy,
    propose_candidate_strategy,
    run_autoresearch_paper_pipeline,
)
from arxiv_to_code.langextract_engine import (
    CODEBASE_IMPLEMENTED_PAPERS,
    compute_article_rank,
    extract_grounded_breakouts,
    normalize_arxiv_id,
)
from arxiv_to_code.llm_verifier import (
    FORBIDDEN_SINGLE_TOKEN_MOCKS,
    run_deterministic_code_verification,
)
from arxiv_to_code.mcp_server import (
    autoresearch_paper_pipeline,
    main as mcp_main,
)
from arxiv_to_code.python_code_generator import synthesize_production_python_code

REPO_ROOT = Path(__file__).resolve().parent.parent
PROGRAM_MD_PATH = REPO_ROOT / "AUTORESEARCH_PROGRAM.md"


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _subprocess_env() -> Dict[str, str]:
    env = dict(os.environ)
    env["ARXIV_TO_CODE_OFFLINE"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    src_path = str(REPO_ROOT / "src")
    existing_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{src_path}{os.pathsep}{existing_pp}" if existing_pp else src_path
    return env


def test_01_program_and_strategy_schema_integrity() -> None:
    """AUTORESEARCH_PROGRAM.md and autoresearch_strategy.json exist, load, and validate cleanly."""
    assert PROGRAM_MD_PATH.is_file(), f"Missing {PROGRAM_MD_PATH}"
    program_text = PROGRAM_MD_PATH.read_text(encoding="utf-8")
    assert "PaperPipelineStrategy" in program_text
    assert "CharInterval" in program_text
    assert "FORBIDDEN_SINGLE_TOKEN_MOCKS" in program_text
    assert "2610.09167" in program_text

    assert DEFAULT_STRATEGY_PATH.is_file(), f"Missing {DEFAULT_STRATEGY_PATH}"
    raw_text = DEFAULT_STRATEGY_PATH.read_text(encoding="utf-8")
    raw_data = json.loads(raw_text)
    assert raw_data["schema_version"] == 1

    loaded_from_file = PaperPipelineStrategy.from_json_file(DEFAULT_STRATEGY_PATH)
    loaded_from_file.validate()

    loaded_default = PaperPipelineStrategy.load_default()
    loaded_default.validate()

    assert loaded_from_file.to_dict() == loaded_default.to_dict()
    assert len(loaded_default.strategy_hash()) == 12


@pytest.mark.parametrize(
    "bad_token",
    sorted(FORBIDDEN_SINGLE_TOKEN_MOCKS),
)
def test_02a_fail_closed_rejects_forbidden_single_token_mocks(bad_token: str) -> None:
    """Strategies containing FORBIDDEN_SINGLE_TOKEN_MOCKS in pattern or indicator_tokens fail closed."""
    strat_bad_pattern = PaperPipelineStrategy(
        grounding_patterns=[
            GroundingPatternRule(
                pattern=bad_token,
                extraction_class="breakout_vector",
                boundary="Mock Rejection Boundary",
                indicator_tokens=["valid_multi_token_indicator"],
            )
        ]
    )
    with pytest.raises(ValueError):
        strat_bad_pattern.validate()

    strat_bad_indicator = PaperPipelineStrategy(
        grounding_patterns=[
            GroundingPatternRule(
                pattern="container escape",
                extraction_class="breakout_vector",
                boundary="Valid Boundary",
                indicator_tokens=[bad_token],
            )
        ]
    )
    with pytest.raises(ValueError):
        strat_bad_indicator.validate()


@pytest.mark.parametrize(
    "short_pat",
    ["", "abc", "x", "  z  "],
)
def test_02b_fail_closed_rejects_short_patterns(short_pat: str) -> None:
    """Patterns shorter than 4 characters are rejected fail-closed."""
    strat = PaperPipelineStrategy(
        grounding_patterns=[
            GroundingPatternRule(
                pattern=short_pat,
                extraction_class="breakout_vector",
                boundary="Short Pattern Boundary",
                indicator_tokens=["valid_multi_token_indicator"],
            )
        ]
    )
    with pytest.raises(ValueError):
        strat.validate()


@pytest.mark.parametrize(
    "redos_pat",
    [
        "(a+)+b",
        "(foo|bar*)*baz",
        "([a-z]+)+",
        "abcd++efgh",
        "alpha.*beta.*gamma",
    ],
)
def test_02c_fail_closed_rejects_redos_nested_quantifiers(redos_pat: str) -> None:
    """Nested-quantifier ReDoS patterns are rejected fail-closed."""
    strat = PaperPipelineStrategy(
        grounding_patterns=[
            GroundingPatternRule(
                pattern=redos_pat,
                extraction_class="breakout_vector",
                boundary="ReDoS Boundary",
                indicator_tokens=["valid_multi_token_indicator"],
            )
        ]
    )
    with pytest.raises(ValueError):
        strat.validate()


@pytest.mark.parametrize(
    "field_name,bad_value",
    [
        ("density_per_vector", 2.9),
        ("density_per_vector", 18.1),
        ("density_per_vector", math.nan),
        ("density_per_vector", math.inf),
        ("density_cap", 19.5),
        ("density_cap", 45.5),
        ("severity_cap", 14.9),
        ("severity_cap", 40.1),
        ("rigor_per_keyword", 1.4),
        ("rigor_per_keyword", 10.1),
        ("rigor_cap", 9.9),
        ("rigor_cap", 30.1),
        ("recency_2026", 4.9),
        ("recency_2026", 20.1),
        ("code_repo_bonus", 4.9),
        ("code_repo_bonus", 30.1),
        ("min_specific_vectors_for_novelty", 0),
        ("min_specific_vectors_for_novelty", 4),
    ],
)
def test_02d_fail_closed_rejects_out_of_range_ranking_weights(field_name: str, bad_value: Any) -> None:
    """Out-of-range or non-finite ranking_weights are rejected fail-closed."""
    rw_dict = PaperPipelineStrategy.load_default().to_dict()["ranking_weights"]
    rw_dict[field_name] = bad_value
    payload = PaperPipelineStrategy.load_default().to_dict()
    payload["ranking_weights"] = rw_dict
    with pytest.raises(ValueError):
        PaperPipelineStrategy.from_dict(payload)


@pytest.mark.parametrize(
    "field_name,bad_value",
    [
        ("default_alpha", 0.0005),
        ("default_alpha", 0.051),
        ("default_alpha", math.nan),
        ("default_threshold_tau", 0.09),
        ("default_threshold_tau", 0.61),
        ("indicator_max_tokens", 2),
        ("indicator_max_tokens", 13),
    ],
)
def test_02e_fail_closed_rejects_out_of_range_synthesis_priors(field_name: str, bad_value: Any) -> None:
    """Out-of-range or non-finite synthesis_priors are rejected fail-closed."""
    payload = PaperPipelineStrategy.load_default().to_dict()
    payload["synthesis_priors"][field_name] = bad_value
    with pytest.raises(ValueError):
        PaperPipelineStrategy.from_dict(payload)


def test_02f_crash_does_not_overwrite_baseline(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """If a candidate proposal fails validation / crashes mid-loop, baseline strategy stays intact."""
    baseline_copy = tmp_path / "baseline_strategy.json"
    baseline_strat = PaperPipelineStrategy.load_default()
    baseline_copy.write_text(baseline_strat.to_json() + "\n", encoding="utf-8")
    baseline_hash = baseline_strat.strategy_hash()

    out_dir = tmp_path / "crash_out"
    default_sha_before = _sha256_file(DEFAULT_STRATEGY_PATH)

    def _invalid_proposer(*args: Any, **kwargs: Any) -> Any:
        bad = PaperPipelineStrategy(
            ranking_weights=RankingWeights(density_per_vector=999.0),
            synthesis_priors=SynthesisPriors(default_alpha=0.01),
        )
        return bad, "crafted_invalid_proposer", "Attempt out-of-range weight"

    monkeypatch.setattr("arxiv_to_code.autoresearch_engine.propose_candidate_strategy", _invalid_proposer)

    report = run_autoresearch_paper_pipeline(
        max_iterations=2,
        budget_seconds=30.0,
        use_llm=False,
        out_dir=out_dir,
        seed=42,
        strategy_path=baseline_copy,
        update_baseline_file=True,
    )

    assert report["crash_count"] == 2
    assert report["kept_count"] == 0
    assert report["invariants_all_satisfied"] is True
    assert report["best_score"] == report["baseline_score"]

    # Neither baseline_copy nor best_autoresearch_strategy.json nor default repo strategy was corrupted
    persisted_best = PaperPipelineStrategy.from_json_file(out_dir / "best_autoresearch_strategy.json")
    assert persisted_best.strategy_hash() == baseline_hash
    persisted_input = PaperPipelineStrategy.from_json_file(baseline_copy)
    assert persisted_input.strategy_hash() == baseline_hash
    assert _sha256_file(DEFAULT_STRATEGY_PATH) == default_sha_before

    history_lines = (out_dir / "autoresearch_history.jsonl").read_text(encoding="utf-8").strip().splitlines()
    statuses = [json.loads(line)["status"] for line in history_lines]
    assert statuses == ["baseline", "crash", "crash"]


def test_03_domain_invariants_char_interval_novelty_gate_and_layer1() -> None:
    """
    Verify:
    - Every grounded extraction across the 8-paper corpus satisfies paper['summary'][start:end] == source_quote.
    - Implemented paper 2610.09167 remains gated at novelty_delta_score == 0.0.
    - All synthesized modules pass Layer-1 run_deterministic_code_verification (7/7 tests, zero dangerous/mock).
    """
    strategy = PaperPipelineStrategy.load_default()
    corpus = build_immutable_benchmark_corpus()
    assert len(corpus) == 7

    eval_report = evaluate_paper_pipeline_strategy(strategy, benchmark_iterations=6)
    assert eval_report["char_interval_valid"] is True
    assert eval_report["novelty_gate_intact"] is True
    assert eval_report["layer1_all_clean"] is True
    assert eval_report["gate_passed"] is True
    assert eval_report["ranking_order"][-1] == "2610.09167"

    saw_2610_09167 = False
    non_impl_checked = 0

    for paper in corpus:
        clean_id = normalize_arxiv_id(paper["arxiv_id"])
        summary = paper["summary"]
        extractions, _ = extract_grounded_breakouts(
            paper, use_llm_extract=False, strategy=strategy
        )
        assert len(extractions) >= 1, f"Expected extractions for {clean_id}"

        for ext in extractions:
            start = ext["source_char_start"]
            end = ext["source_char_end"]
            quote = ext["source_quote"]
            assert isinstance(start, int) and isinstance(end, int)
            assert 0 <= start < end <= len(summary)
            assert summary[start:end] == quote, (
                f"CharInterval mismatch for {clean_id}: "
                f"{summary[start:end]!r} != {quote!r}"
            )

        rank_info = compute_article_rank(paper, extractions, strategy=strategy)
        if clean_id in CODEBASE_IMPLEMENTED_PAPERS:
            if clean_id == "2610.09167":
                saw_2610_09167 = True
            assert rank_info["is_novel_to_codebase"] is False
            assert rank_info["enhances_codebase"] is False
            assert rank_info["novelty_delta_score"] == 0.0
        else:
            non_impl_checked += 1
            bundle = synthesize_production_python_code(
                paper=paper,
                extractions=extractions,
                output_dir=None,
                strategy=strategy,
            )
            det = run_deterministic_code_verification(
                source_code=bundle["production_python_code"],
                arxiv_id=clean_id,
                benchmark_iterations=6,
                run_pytest_subprocess=False,
                run_mypy_subprocess=False,
                run_fuzzing=True,
            )
            assert det["ast_syntax_valid"] is True
            assert det["runtime_tests_total"] > 0
            assert det["runtime_tests_passed"] == det["runtime_tests_total"]
            assert det["zero_dangerous_calls"] is True
            assert det["zero_mock_single_token_indicators"] is True
            assert det["linter_passed"] is True
            assert det["fuzz_passed"] is True

    assert saw_2610_09167 is True
    assert non_impl_checked == 6


def test_04_local_multi_iteration_ratchet_cli_and_api_end_to_end(tmp_path: Path) -> None:
    """
    Run `sys.executable -m arxiv_to_code --autoresearch --autoresearch-iters 6
    --autoresearch-budget-secs 60 --autoresearch-out <tmp_path> --no-progress` locally
    with ARXIV_TO_CODE_OFFLINE=1, plus API seed reproducibility verification.
    """
    default_sha_before = _sha256_file(DEFAULT_STRATEGY_PATH)
    cli_out = tmp_path / "cli_autoresearch"

    env = _subprocess_env()

    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "arxiv_to_code",
            "--autoresearch",
            "--autoresearch-iters",
            "6",
            "--autoresearch-budget-secs",
            "60",
            "--autoresearch-out",
            str(cli_out),
            "--autoresearch-seed",
            "42",
            "--no-progress",
        ],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=120,
    )
    assert proc.returncode == 0, f"CLI failed (rc={proc.returncode}):\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"

    tsv_path = cli_out / "autoresearch_results.tsv"
    jsonl_path = cli_out / "autoresearch_history.jsonl"
    best_json_path = cli_out / "best_autoresearch_strategy.json"

    assert tsv_path.is_file()
    assert jsonl_path.is_file()
    assert best_json_path.is_file()

    # Default strategy file must remain untouched
    assert _sha256_file(DEFAULT_STRATEGY_PATH) == default_sha_before

    # Validate emitted best strategy
    best_strat = PaperPipelineStrategy.from_json_file(best_json_path)
    best_strat.validate()

    # Validate TSV structure & decisions
    tsv_lines = tsv_path.read_text(encoding="utf-8").strip().splitlines()
    assert len(tsv_lines) == 8, f"Expected header + baseline + 6 iters = 8 lines, got {len(tsv_lines)}"
    header = tsv_lines[0].split("\t")
    assert header == [
        "iter",
        "timestamp_utc",
        "strategy_hash",
        "status",
        "pipeline_score",
        "delta",
        "grounding_f1",
        "ranking_ndcg",
        "synthesis_layer1",
        "driver",
        "hypothesis",
    ]
    tsv_statuses = [line.split("\t")[3] for line in tsv_lines[1:]]
    assert tsv_statuses[0] == "baseline"
    assert "keep" in tsv_statuses, f"Expected at least one 'keep' decision, got {tsv_statuses}"
    assert "discard" in tsv_statuses, f"Expected at least one 'discard' decision, got {tsv_statuses}"

    # Validate JSONL records & monotonic ratchet invariant
    records: List[Dict[str, Any]] = [
        json.loads(line)
        for line in jsonl_path.read_text(encoding="utf-8").strip().splitlines()
    ]
    assert len(records) == 7
    assert [r["status"] for r in records] == tsv_statuses

    baseline_score = float(records[0]["pipeline_score"])
    running_best = baseline_score
    for rec in records[1:]:
        if rec["status"] == "keep":
            assert rec["gate_passed"] is True
            assert rec["char_interval_valid"] is True
            assert rec["novelty_gate_intact"] is True
            assert rec["layer1_all_clean"] is True
            assert float(rec["pipeline_score"]) > running_best + 0.05
            running_best = float(rec["pipeline_score"])

    assert running_best >= baseline_score

    # Verify CLI JSON summary printed in stdout
    assert '"status": "completed"' in proc.stdout
    assert '"invariants_all_satisfied": true' in proc.stdout

    # Verify API determinism with identical seed produces matching score trajectory
    api_out = tmp_path / "api_autoresearch"
    api_report = run_autoresearch_paper_pipeline(
        max_iterations=6,
        budget_seconds=60.0,
        use_llm=False,
        out_dir=api_out,
        seed=42,
    )
    assert api_report["status"] == "completed"
    assert api_report["invariants_all_satisfied"] is True
    assert api_report["best_score"] >= api_report["baseline_score"]
    assert api_report["best_score"] == pytest.approx(running_best, abs=1e-4)
    assert [r["pipeline_score"] for r in api_report["history"]] == [
        r["pipeline_score"] for r in records
    ]


def test_05_local_ollama_timeout_fallback(tmp_path: Path) -> None:
    """
    Probe both an unreachable loopback port and a stalled loopback TCP socket to verify
    `--autoresearch-llm` / `propose_candidate_strategy(..., use_llm=True)` falls back cleanly
    to `deterministic_seeded_mutator` within ~400ms probe timeout without hanging.
    """
    baseline = PaperPipelineStrategy.load_default()
    baseline_eval = evaluate_paper_pipeline_strategy(baseline, benchmark_iterations=4)

    # 1. Unreachable loopback port (ECONNREFUSED)
    sock_probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock_probe.bind(("127.0.0.1", 0))
    closed_port = sock_probe.getsockname()[1]
    sock_probe.close()

    t0 = time.monotonic()
    cand1, driver1, hyp1 = propose_candidate_strategy(
        best_strategy=baseline,
        last_eval=baseline_eval,
        iteration=1,
        seed=42,
        use_llm=True,
        ollama_endpoint=f"http://127.0.0.1:{closed_port}",
    )
    elapsed1 = time.monotonic() - t0
    cand1.validate()
    assert driver1 == "deterministic_seeded_mutator"
    assert hyp1
    assert elapsed1 < 2.0, f"Unreachable loopback fallback took too long: {elapsed1:.3f}s"

    # 2. Stalled loopback TCP socket (accepts connection, sends zero bytes)
    stalled_server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    stalled_server.bind(("127.0.0.1", 0))
    stalled_server.listen(4)
    stalled_port = stalled_server.getsockname()[1]
    stop_event = threading.Event()
    held_conns: List[socket.socket] = []

    def _stall_accept() -> None:
        stalled_server.settimeout(0.1)
        while not stop_event.is_set():
            try:
                conn, _ = stalled_server.accept()
                held_conns.append(conn)
            except socket.timeout:
                continue
            except OSError:
                break

    accept_thread = threading.Thread(target=_stall_accept, daemon=True)
    accept_thread.start()
    try:
        t1 = time.monotonic()
        cand2, driver2, hyp2 = propose_candidate_strategy(
            best_strategy=baseline,
            last_eval=baseline_eval,
            iteration=1,
            seed=42,
            use_llm=True,
            ollama_endpoint=f"http://127.0.0.1:{stalled_port}",
        )
        elapsed2 = time.monotonic() - t1
        cand2.validate()
        assert driver2 == "deterministic_seeded_mutator"
        assert hyp2
        assert elapsed2 < 2.0, f"Stalled loopback probe hung beyond 400ms budget: {elapsed2:.3f}s"
    finally:
        stop_event.set()
        for conn in held_conns:
            try:
                conn.close()
            except OSError:
                pass
        stalled_server.close()
        accept_thread.join(timeout=1.0)

    # 3. CLI --autoresearch --autoresearch-llm completes cleanly without hanging
    cli_llm_out = tmp_path / "cli_llm_out"
    env = _subprocess_env()
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "arxiv_to_code",
            "--autoresearch",
            "--autoresearch-llm",
            "--autoresearch-iters",
            "2",
            "--autoresearch-budget-secs",
            "25",
            "--autoresearch-out",
            str(cli_llm_out),
            "--no-progress",
        ],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=60,
    )
    assert proc.returncode == 0, f"CLI --autoresearch-llm failed:\n{proc.stdout}\n{proc.stderr}"
    assert (cli_llm_out / "autoresearch_results.tsv").is_file()
    assert (cli_llm_out / "autoresearch_history.jsonl").is_file()
    assert (cli_llm_out / "best_autoresearch_strategy.json").is_file()


def test_06_mcp_tool_contract(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Verify autoresearch_paper_pipeline is listed (14 total tools) and executes cleanly into tmp_path."""
    mcp_main(["--list-tools"])
    catalog = json.loads(capsys.readouterr().out)
    assert catalog["total_tools"] == 14
    tool_names = [t["name"] for t in catalog["tools"]]
    assert "autoresearch_paper_pipeline" in tool_names

    mcp_out = tmp_path / "mcp_autoresearch_out"
    raw_result = asyncio.run(
        autoresearch_paper_pipeline(
            max_iterations=3,
            budget_seconds=30.0,
            use_llm=False,
            output_dir=str(mcp_out),
            seed=42,
        )
    )
    result = json.loads(raw_result)
    assert result["status"] == "completed"
    assert result["offline_mode"] is True
    assert result["corpus_size"] == 7
    assert result["iterations_completed"] == 3
    assert result["invariants_all_satisfied"] is True
    assert result["best_score"] >= result["baseline_score"]
    assert Path(result["results_tsv_path"]).is_file()
    assert Path(result["history_jsonl_path"]).is_file()
    assert Path(result["best_strategy_path"]).is_file()


def test_07_regression_from_dict_rejects_falsy_wrong_type_sections() -> None:
    """Falsy wrong-type sections (e.g. ranking_weights=[]) must fail closed instead of falling back to defaults."""
    for bad_payload in (
        {"ranking_weights": []},
        {"grounding_patterns": {}},
        {"synthesis_priors": []},
    ):
        with pytest.raises(ValueError):
            PaperPipelineStrategy.from_dict(bad_payload)


def test_08_regression_tight_or_zero_budget_and_zero_iters_respected(tmp_path: Path) -> None:
    """Tight wall-clock budget and max_iterations=0 must be honored; budget_seconds<=0 must fail closed."""
    tight_report = run_autoresearch_paper_pipeline(
        max_iterations=8,
        budget_seconds=0.01,
        use_llm=False,
        out_dir=tmp_path / "tight_budget",
        seed=42,
    )
    assert tight_report["stopped_by_budget"] is True
    assert tight_report["iterations_completed"] == 0, (
        f"Expected 0 iterations under 0.01s budget, got {tight_report['iterations_completed']} "
        f"(effective budget_seconds={tight_report['budget_seconds']})"
    )

    zero_iter_report = run_autoresearch_paper_pipeline(
        max_iterations=0,
        budget_seconds=30.0,
        use_llm=False,
        out_dir=tmp_path / "zero_iters",
        seed=42,
    )
    assert zero_iter_report["iterations_completed"] == 0

    with pytest.raises(ValueError):
        run_autoresearch_paper_pipeline(
            max_iterations=2,
            budget_seconds=0.0,
            use_llm=False,
            out_dir=tmp_path / "zero_budget",
            seed=42,
        )


def test_09_regression_explicit_nonexistent_strategy_path_fails_closed(tmp_path: Path) -> None:
    """Explicit nonexistent strategy_path must raise FileNotFoundError instead of falling back to default."""
    missing = tmp_path / "does_not_exist.json"
    with pytest.raises(FileNotFoundError):
        run_autoresearch_paper_pipeline(
            max_iterations=1,
            budget_seconds=20.0,
            use_llm=False,
            out_dir=tmp_path / "missing_strat_out",
            strategy_path=missing,
        )


def test_10_regression_rejects_alternation_overlap_redos_pattern() -> None:
    """Alternation-overlap ReDoS pattern (a|aa)+ must be rejected fail-closed."""
    strat = PaperPipelineStrategy(
        grounding_patterns=[
            GroundingPatternRule(
                pattern="(a|aa)+",
                extraction_class="breakout_vector",
                boundary="ReDoS Boundary",
                indicator_tokens=["valid_multi_token_indicator"],
            )
        ]
    )
    with pytest.raises(ValueError):
        strat.validate()

