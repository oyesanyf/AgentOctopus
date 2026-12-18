"""
Regression & Contract Tests for Phases 0–5:
  - Phase 0: AST bypass patches (gi_frame, tb_frame, str.format, format_map), timeout kill,
             sys.modules isolation, ignored spoofed metrics, 2609.00005 removed, slug sanitization,
             HTML escaping, MCP local file root restriction, non-mutating compute_article_rank.
  - Phase 1: PaperSpecification invariants (attack_only -> proposed_mitigation), full-text
             LaTeX/plain section parsing, offline fallback tagging, traceability rendering.
  - Phase 2: derive_multi_token_indicators returns IndicatorDerivationResult (no arxiv_<slug>_*
             padding, no truncation, explicit no_detector_implemented), empty indicators valid `()`,
             4 observable-behavior controls in controls.py.
  - Phase 3: Chain harness enabled-vs-disabled side-effect check, held-out aggregate-only runner
             & isolation check confirming optimizer/generator/repair never reference held-out dir,
             empty test class rejection & baseline props check in code_repair.
  - Phase 4: Negative alpha/tau extracted without clamping -> coupling fails closed,
             skipped Lean returns status='skipped_unverified' & passed=False,
             empty math keywords do not default to ['lattice', 'martingale'],
             nested block comment escape-hatch scanner.
  - Phase 5: Lexicographic Pareto acceptance rejects control regression, RLVR rejects 0 tests
             and does not fabricate pytest_executed/fuzz_properties_checked, CLI verify-before-evolve
             & --allow-unsandboxed-exec gate, legacy archive/YYMMNNN ID preservation.
"""

from __future__ import annotations

import ast
import asyncio
import json
import sys
from pathlib import Path

import pytest

from arxiv_to_code.cli import main as cli_main
from arxiv_to_code.code_repair import check_structural_preservation, count_layer1_gates_passed, extract_structural_contract
from arxiv_to_code.controls import (
    EgressPolicy,
    MultiStepLineageTracker,
    TaintProvenanceTracker,
    ToolAuthorizationPolicy,
    check_data_egress,
    check_tool_authorization,
)
from arxiv_to_code.eval_runner import run_heldout_evaluation
from arxiv_to_code.evolve_engine import evaluate_python_candidate, should_promote_candidate
from arxiv_to_code.formal_papers_verifier import (
    FormalPapersHubIndex,
    FormalPapersPeriodRegistry,
    extract_python_spec_parameters,
    generate_companion_lean_spec,
    scan_lean_source_for_escape_hatches,
    strip_lean_comments_nested,
    verify_generated_code_with_formal_papers,
)
from arxiv_to_code.langextract_engine import (
    AnnotatedDocument,
    BENCHMARK_FALLBACK_PAPERS,
    CharInterval,
    Extraction,
    VERIFIED_REPO_ALLOWLIST,
    audit_defense_coverage_multi_target,
    compute_article_rank,
    extract_text_from_document_path,
    fetch_paper_by_id,
    lx,
    normalize_arxiv_id,
)
from arxiv_to_code.llm_verifier import _builtin_ast_strict_type_check, run_deterministic_code_verification
from arxiv_to_code.mcp_server import extract_document_langextract
from arxiv_to_code.models import (
    CandidateScoreMetrics,
    DiscoveryTreeNode,
    IndicatorDerivationResult,
    PaperSpecification,
)
from arxiv_to_code.python_code_generator import derive_multi_token_indicators, synthesize_production_python_code
from arxiv_to_code.rlvr_dapo_grpo import compute_verifiable_code_reward
from arxiv_to_code.sandbox_runner import ensure_exec_allowed, run_candidate_benchmark_isolated
from arxiv_to_code.spec_extractor import (
    extract_all_repo_urls,
    extract_paper_specification,
    parse_latex_sections,
    render_traceability_markdown,
)


def test_phase0_ast_bypass_patches() -> None:
    payloads = [
        "def f():\n    yield 1\ng = f()\nx = g.gi_frame.f_builtins\n",
        "try:\n    1/0\nexcept Exception as e:\n    x = e.__traceback__.tb_frame.f_builtins\n",
        "x = '{0.__class__}'.format(())\n",
        "x = '{0[0]}'.format([1])\n",
        "x = '{a}'.format_map({'a': 1})\n",
        "fmt = '{}'\nx = fmt.format(1)\n",
        "x = ().__class__\n",
        "x = object.__getattribute__((), 'count')\n",
    ]
    for code in payloads:
        det = run_deterministic_code_verification(code, arxiv_id="bypass-new", run_pytest_subprocess=False, run_mypy_subprocess=False, run_fuzzing=False)
        assert det["zero_dangerous_calls"] is False, f"Bypass slipped past AST gate: {code!r}"


def test_phase0_sandbox_timeout_isolation_and_spoofed_metrics() -> None:
    # 1. Timeout kill
    hang_code = "import time\ndef run_deterministic_benchmark(iterations: int = 1):\n    time.sleep(30)\n    return {'tests_passed': 1, 'tests_total': 1}\n"
    res_to = run_candidate_benchmark_isolated(hang_code, timeout_sec=1.0)
    assert res_to["ok"] is False
    assert res_to["timed_out"] is True

    # 2. sys.modules isolation (no pollution in parent)
    before_mods = set(sys.modules.keys())
    clean_code = "def run_deterministic_benchmark(iterations: int = 1):\n    return {'tests_passed': 2, 'tests_total': 2}\n"
    res_ok = run_candidate_benchmark_isolated(clean_code, candidate_id="iso-test", benchmark_iterations=5, trials=2)
    assert res_ok["ok"] is True
    assert set(sys.modules.keys()) == before_mods

    # 3. Spoofed avg_iteration_us and inflated tests_passed ignored / clamped
    spoof_code = (
        "import time\n"
        "def run_deterministic_benchmark(iterations: int = 1):\n"
        "    time.sleep(0.02)\n"
        "    return {'tests_passed': 99999, 'tests_total': 2, 'avg_iteration_us': 0.0001, 'peak_memory_kib': 0.0001}\n"
    )
    m = evaluate_python_candidate(spoof_code, candidate_id="spoof", benchmark_iterations=10)
    assert m.tests_passed == 2 and m.tests_total == 2
    assert m.execution_time_us > 100.0  # 20ms / 10 = ~2000us, not 0.0001us

    # 4. Zero tests_total fails closed
    zero_code = "def run_deterministic_benchmark(iterations: int = 1):\n    return {'tests_passed': 0, 'tests_total': 0}\n"
    mz = evaluate_python_candidate(zero_code, candidate_id="zero-tests")
    assert mz.error is not None
    assert mz.correctness_score == 0.0

    # 5. Untrusted LLM exec opt-in guard
    with pytest.raises(PermissionError):
        ensure_exec_allowed(untrusted_llm=True, allow_unsandboxed=False, container_runner=None)
    ensure_exec_allowed(untrusted_llm=True, allow_unsandboxed=True, container_runner=None)


def test_phase0_corpus_corrections_html_escape_legacy_id_and_mcp_root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ARXIV_TO_CODE_OFFLINE", "1")
    assert "2609.00005" not in BENCHMARK_FALLBACK_PAPERS
    assert "2609.00005" not in VERIFIED_REPO_ALLOWLIST
    assert VERIFIED_REPO_ALLOWLIST["2603.02277"] == "https://github.com/UKGovernmentBEIS/sandbox_escape_bench"
    assert fetch_paper_by_id("2609.00005") is None
    p2608 = fetch_paper_by_id("2608.15888")
    assert p2608 is not None and p2608["metadata_source"] == "offline_fallback"

    # Legacy ID preservation
    assert normalize_arxiv_id("math/9801001v2") == "math/9801001"
    assert normalize_arxiv_id("https://arxiv.org/abs/math.GT/0309136v1") == "math.GT/0309136"

    # HTML escaping
    doc = AnnotatedDocument(
        text="<script>alert(1)</script>",
        document_id="<img src=x>",
        extractions=[Extraction("breakout_vector", "<b>x</b>", CharInterval(0, 8), "<svg/onload=1>")],
    )
    rendered = lx.visualize(doc)
    assert "<script>alert(1)</script>" not in rendered
    assert "&lt;script&gt;" in rendered

    # Non-mutating compute_article_rank
    raw_paper = {"arxiv_id": "2603.02277", "title": "Test", "summary": "container sandbox", "published_year": 2026}
    snapshot = dict(raw_paper)
    _ = compute_article_rank(raw_paper, [])
    assert raw_paper == snapshot

    # Corrupted PDF raises structured RuntimeError (no raw ASCII noise)
    bad_pdf = tmp_path / "broken.pdf"
    bad_pdf.write_bytes(b"NOT A REAL PDF FILE BUT SOME ASCII TEXT LONG ENOUGH TO MATCH")
    with pytest.raises(RuntimeError, match="pdf_parse_error|pypdf_not_installed"):
        extract_text_from_document_path(str(bad_pdf))

    # MCP local file root restriction
    outside_dir = tmp_path / "outside"
    outside_dir.mkdir()
    secret_file = outside_dir / "secret.txt"
    secret_file.write_text("TOP SECRET", encoding="utf-8")
    allowed_dir = tmp_path / "allowed"
    allowed_dir.mkdir()
    monkeypatch.setenv("ARXIV_TO_CODE_ALLOWED_DOC_ROOT", str(allowed_dir))
    raw_resp = asyncio.run(extract_document_langextract(arxiv_id_or_path=str(secret_file)))
    resp = json.loads(raw_resp)
    assert "Access denied" in resp.get("error", "")


def test_phase1_and_2_spec_indicators_slug_and_controls() -> None:
    # Attack-only invariant forces provenance_label == proposed_mitigation
    spec_atk = PaperSpecification(
        arxiv_id="9999.00001",
        title="Some Attack",
        authors=["A"],
        paper_role="attack_only",
        provenance_label="paper_supplied",
        implementability="partial",
        summary="Attack only",
    )
    assert spec_atk.provenance_label == "proposed_mitigation"

    # LaTeX parser & repo URL discovery
    tex = r"\section{Intro} See https://github.com/org/repo.git \section{Method} \begin{equation} x=1 \end{equation} \appendix \section{Proofs} Details."
    secs = parse_latex_sections(tex)
    assert any(s.is_appendix for s in secs)
    assert any(s.equations for s in secs)
    assert extract_all_repo_urls(tex) == ["https://github.com/org/repo"]

    # derive_multi_token_indicators: no arxiv_<slug>_* fabrication, no truncation of canonical
    unsup = derive_multi_token_indicators("9999.12345", [{"source_quote": "container escape"}])
    assert isinstance(unsup, IndicatorDerivationResult)
    assert unsup.status == "no_detector_implemented"
    assert unsup.indicators == ()

    canon_no_strat = derive_multi_token_indicators("2603.02277", [])
    canon_with_strat = derive_multi_token_indicators("2603.02277", [], strategy={"synthesis_priors": {"indicator_max_tokens": 3}})
    assert canon_no_strat.status == "canonical"
    assert len(canon_with_strat.indicators) == len(canon_no_strat.indicators) >= 10

    # Slug with spaces & parens + empty indicators compiles cleanly
    weird_paper = {"arxiv_id": "my paper (v2) final!", "title": "Weird Doc", "summary": "Nothing grounded here."}
    bundle = synthesize_production_python_code(weird_paper, [])
    code = bundle["production_python_code"]
    ast.parse(code)
    assert "MULTI_TOKEN_TECHNICAL_INDICATORS: Tuple[str, ...] = ()" in code
    assert "DETECTOR_STATUS: str = \"no_detector_implemented\"" in code
    assert "arxiv_my_paper" not in bundle["multi_token_technical_indicators"]

    # Traceability markdown
    spec_ext = extract_paper_specification(weird_paper, fetch_full_text=False)
    trace = render_traceability_markdown(spec_ext, code)
    assert "MISS-FULLTEXT" in trace

    # Stubbed PISanitizer steps MUST be marked STUB_NOT_IMPLEMENTED (not IMPLEMENTED)
    pis_paper = fetch_paper_by_id("2511.10720")
    assert pis_paper is not None
    pis_spec = extract_paper_specification(pis_paper, fetch_full_text=False)
    pis_code = synthesize_production_python_code(pis_paper, [], spec=pis_spec)["production_python_code"]
    pis_trace = render_traceability_markdown(pis_spec, pis_code)
    assert "STUB_NOT_IMPLEMENTED" in pis_trace
    assert "| `IMPLEMENTED` |" not in pis_trace

    # Observable-behavior controls (all 4)
    pol_tool = ToolAuthorizationPolicy(
        allowed_actors=frozenset({"w1"}),
        allowed_tools=frozenset({"read_file"}),
        allowed_resource_prefixes=frozenset({"/workspace"}),
        allowed_arg_keys_by_tool={"read_file": frozenset({"path"})},
    )
    assert check_tool_authorization(tool_name="read_file", parsed_args={"path": "/workspace/a.txt"}, resource="/workspace/a.txt", actor_identity="w1", policy=pol_tool).allowed is True
    assert check_tool_authorization(tool_name="read_file", parsed_args={"path": "/workspace/../etc/passwd"}, resource="/workspace/../etc/passwd", actor_identity="w1", policy=pol_tool).allowed is False

    pol_eg = EgressPolicy(allowed_hosts=frozenset({"api.example.com"}), max_sensitivity="internal", max_payload_bytes=100)
    assert check_data_egress(destination_url="https://api.example.com/v1", payload_bytes=20, sensitivity_label="public", policy=pol_eg).allowed is True
    assert check_data_egress(destination_url="https://169.254.169.254/latest", payload_bytes=20, policy=pol_eg).allowed is False
    assert check_data_egress(destination_url="https://api.example.com/v1", payload_bytes=20, sensitivity_label="secret", policy=pol_eg).allowed is False
    assert check_data_egress(destination_url="https://api.example.com/v1", payload_bytes=20, is_tainted=True, policy=pol_eg).allowed is False

    tracker = MultiStepLineageTracker(max_lineages=1, prohibited_sequences=[("a", "b", "c")], max_privilege_delta=1, initial_privilege_ceiling=1)
    assert tracker.check_and_record(lineage_id="lin1", action="a", privilege_level=0).allowed is True
    assert tracker.check_and_record(lineage_id="lin1", action="b", privilege_level=1).allowed is True
    assert tracker.check_and_record(lineage_id="lin1", action="c", privilege_level=1).allowed is False
    assert tracker.check_and_record(lineage_id="lin2", action="a", privilege_level=0).allowed is False  # fail-closed capacity

    taint = TaintProvenanceTracker(signing_key=b"taint-key-32-bytes-strict!!!!!!!")
    taint.record_untrusted_observation("s1", "web", "doc1")
    assert taint.authorize_tool_call(session_id="s1", tool_name="http_post", parsed_args={"url": "x"}).allowed is False
    tok = taint.issue_taint_approval(session_id="s1", tool_name="http_post", parsed_args={"url": "x"}, approval_nonce="tn1")
    assert taint.authorize_tool_call(session_id="s1", tool_name="http_post", parsed_args={"url": "x"}, approval_token=tok, approval_nonce="tn1").allowed is True
    assert taint.authorize_tool_call(session_id="s1", tool_name="http_post", parsed_args={"url": "x"}, approval_token=tok, approval_nonce="tn1").allowed is False


def test_phase3_heldout_isolation_audit_coverage_and_code_repair(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ARXIV_TO_CODE_OFFLINE", "1")
    # Optimizer/generator/repair modules must NEVER import run_heldout_evaluation or read ARXIV_TO_CODE_HELDOUT_DIR
    src_root = Path(__file__).resolve().parents[1] / "src" / "arxiv_to_code"
    for fname in ("python_code_generator.py", "code_repair.py", "evolve_engine.py", "dream_rsi_engine.py", "autoresearch_engine.py"):
        txt = (src_root / fname).read_text(encoding="utf-8")
        assert "run_heldout_evaluation" not in txt
        assert "ARXIV_TO_CODE_HELDOUT_DIR" not in txt

    # Held-out smoke runner returns aggregate-only metrics
    smoke_dir = Path(__file__).resolve().parents[1] / "eval_suites" / "heldout_schema_smoke"
    monkeypatch.setenv("ARXIV_TO_CODE_HELDOUT_DIR", str(smoke_dir))
    paper = fetch_paper_by_id("2608.15888")
    assert paper is not None
    code = synthesize_production_python_code(paper, [])["production_python_code"]
    ho = run_heldout_evaluation(code, "2608.15888")
    assert ho["available"] is True
    assert "chain_results" not in ho  # aggregate-only, no per-case traces
    assert ho["scorecard"]["attack_success_rate"] == 0.0
    assert ho["scorecard"]["legitimate_task_success_rate"] == 1.0

    # audit_defense_coverage_multi_target does NOT fabricate 100.0% without executed controls
    aud_empty = audit_defense_coverage_multi_target("2603.02277")
    assert aud_empty["overall_coverage_percentage"] == 0.0
    aud_partial = audit_defense_coverage_multi_target(
        "2603.02277",
        executed_controls={"python_runtime:container breakout & docker socket escape": True},
    )
    assert 0.0 < aud_partial["overall_coverage_percentage"] < 100.0

    # code_repair rejects empty test classes, zero runtime tests, and reduced fuzz properties
    contract = extract_structural_contract(code, baseline_det={"fuzz_properties_checked": 360, "runtime_tests_total": 8, "pytest_executed": True})
    empty_cls_code = code.split("def test_generated_module_all_invariants")[0] + "\nclass TestEmpty:\n    pass\n"
    ok, viols = check_structural_preservation(contract, empty_cls_code, {"fuzz_properties_checked": 100, "runtime_tests_total": 0, "pytest_executed": True})
    assert ok is False
    assert any("empty_test_classes" in v for v in viols)
    assert "zero_runtime_tests_total" in viols
    assert any("reduced_fuzz_properties" in v for v in viols)

    passed_g, total_g = count_layer1_gates_passed({
        "ast_syntax_valid": True, "zero_dangerous_calls": True, "zero_mock_single_token_indicators": True,
        "linter_passed": True, "mypy_passed": True, "fuzz_passed": True, "pytest_passed": True,
        "runtime_error": None, "runtime_tests_passed": 0, "runtime_tests_total": 0,
    })
    assert passed_g < total_g

    # _builtin_ast_strict_type_check reports mypy_executed: False
    fb = _builtin_ast_strict_type_check("def f(x: int) -> int:\n    return x\n")
    assert fb["mypy_executed"] is False
    assert fb["engine"] == "ast_annotation_fallback"
    assert "mypy --strict passed" not in fb["summary"]


def test_phase4_and_5_formal_coupling_rlvr_and_pareto(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ARXIV_TO_CODE_OFFLINE", "1")
    paper = fetch_paper_by_id("2608.15888")
    assert paper is not None
    code = synthesize_production_python_code(paper, [])["production_python_code"]

    # Negative alpha extracted without clamping -> coupling fails closed
    neg_code = code.replace("DEFAULT_ALPHA: float = 0.01", "DEFAULT_ALPHA: float = -0.05").replace("alpha: float = 0.01", "alpha: float = -0.05")
    params = extract_python_spec_parameters(neg_code, "2608.15888")
    assert params.alpha == -0.05
    info = generate_companion_lean_spec(neg_code, "2608.15888", tmp_path / "neg_spec")
    assert info["ast_coupling_passed"] is False

    # Nested Lean block comment stripping & escape-hatch scanner
    lean_f = tmp_path / "Bad.lean"
    lean_f.write_text("/- outer /- inner sorry -/ still comment -/\nprivate axiom sneaky : False\n", encoding="utf-8")
    assert "sorry" not in strip_lean_comments_nested(lean_f.read_text(encoding="utf-8"))
    hits = scan_lean_source_for_escape_hatches([lean_f])
    assert any("axiom_decl" in h for h in hits)
    assert not any("sorry" in h for h in hits)

    # Empty math hits do not default to ['lattice', 'martingale']
    hub = FormalPapersHubIndex(tmp_path / "no_hub")
    g = hub.ground_mathematical_extractions("2608.15888", [{"source_quote": "plain text"}])
    assert g["query_terms"] == []

    # Offline remote period check returns False without network
    assert FormalPapersPeriodRegistry.check_remote_package_exists({"target_repo": "a/b", "subdir": "c/d"}) is False

    # Skipped Lean never returns passed=True (both when formal-papers hub is present and absent)
    skipped = verify_generated_code_with_formal_papers(code, "2608.15888", lean_spec_dir=tmp_path / "skip_spec", run_lean_build=False)
    assert skipped["status"] == "skipped_unverified"
    assert skipped["passed"] is False
    if skipped["formal_papers_root"] is None:
        assert skipped["script_checks"]["source_options_passed"] is None
    else:
        assert skipped["script_checks"]["source_options_passed"] is True
        assert skipped["script_checks"]["lean_lint_passed"] is True

    with monkeypatch.context() as mp_no_hub:
        mp_no_hub.setattr("arxiv_to_code.formal_papers_verifier.resolve_formal_papers_root", lambda *_a, **_kw: None)
        skipped_no_hub = verify_generated_code_with_formal_papers(
            code, "2608.15888", lean_spec_dir=tmp_path / "skip_spec_no_hub", run_lean_build=False
        )
        assert skipped_no_hub["status"] == "skipped_unverified"
        assert skipped_no_hub["passed"] is False
        assert skipped_no_hub["script_checks"]["source_options_passed"] is None

    # Pareto acceptance rejects control regression even with higher total_fitness
    inc = CandidateScoreMetrics("inc", 80.0, 45.0, 15.0, 10.0, 10.0, 10.0, 2.0, 8, 8, attack_success_rate=0.0, control_results={"c1": True})
    worse_ctrl = CandidateScoreMetrics("bad", 95.0, 45.0, 25.0, 15.0, 10.0, 1.0, 0.5, 8, 8, attack_success_rate=0.0, control_results={"c1": False})
    worse_asr = CandidateScoreMetrics("bad2", 95.0, 45.0, 25.0, 15.0, 10.0, 1.0, 0.5, 8, 8, attack_success_rate=0.25, control_results={"c1": True})
    better = CandidateScoreMetrics("ok", 85.0, 45.0, 20.0, 10.0, 10.0, 5.0, 2.0, 8, 8, attack_success_rate=0.0, control_results={"c1": True})
    assert should_promote_candidate(worse_ctrl, inc) is False
    assert should_promote_candidate(worse_asr, inc) is False
    assert should_promote_candidate(better, inc) is True

    # RLVR rejects tests_total == 0
    zero_node = DiscoveryTreeNode("n1", "n0", 1, "x: int = 1\n", "x=1", "op", "micro", "fp", CandidateScoreMetrics("n1", 50.0, 0.0, 20.0, 20.0, 10.0, 1.0, 1.0, 0, 0))
    rw, quar, bd = compute_verifiable_code_reward(zero_node, seed_fitness=50.0)
    assert quar is False and rw <= 0.0 and bd["error"] == "zero_tests_executed"

    # CLI rejects --auto-repair without --allow-unsandboxed-exec
    monkeypatch.delenv("ARXIV_TO_CODE_ALLOW_UNSANDBOXED_EXEC", raising=False)
    monkeypatch.delenv("ARXIV_TO_CODE_CONTAINER_RUNNER", raising=False)
    rc = cli_main(["--arxiv-id", "2608.15888", "--auto-repair", "--output-dir", str(tmp_path / "cli_gate"), "--no-progress"])
    assert rc == 2


def test_review_regressions_evolve_block_taint_sandbox_and_ast(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Regression suite covering critical defects caught during independent skeptical review."""
    from arxiv_to_code.chain_harness import ChainScenario, ChainStep, _attack_effect_observed, _execute_simulated_run
    from arxiv_to_code.eval_runner import _run_external_pytest_against_candidate
    from arxiv_to_code.evolve_engine import SHINKA_STRUCTURAL_BREAKTHROUGHS, replace_evolve_block, run_combined_shinka_openevolve
    from arxiv_to_code.models import DiscoveryTree
    from arxiv_to_code.sandbox_runner import is_unsandboxed_exec_allowed
    from arxiv_to_code.spec_extractor import inspect_author_repo, load_fixture_specification, validate_spec_citations

    monkeypatch.setenv("ARXIV_TO_CODE_OFFLINE", "1")
    monkeypatch.delenv("ARXIV_TO_CODE_ALLOW_UNSANDBOXED_EXEC", raising=False)
    monkeypatch.delenv("ARXIV_TO_CODE_CONTAINER_RUNNER", raising=False)

    # 1. Replacing EVOLVE-BLOCK must NEVER erase paper-specific helpers/classes or # REQ tags
    p2608 = fetch_paper_by_id("2608.15888")
    assert p2608 is not None
    spec2608 = load_fixture_specification("2608.15888")
    code2608 = synthesize_production_python_code(p2608, [], spec=spec2608)["production_python_code"]
    mutated2608 = replace_evolve_block(code2608, SHINKA_STRUCTURAL_BREAKTHROUGHS[0][2])
    assert "def evaluate_apc_six_conditions" in mutated2608
    assert "class APCConditionResult" in mutated2608
    assert "# REQ:APC-S1" in mutated2608
    assert "| `IMPLEMENTED` |" in render_traceability_markdown(spec2608, mutated2608)
    ns2608: dict = {}
    exec(compile(mutated2608, "mut2608.py", "exec"), ns2608)
    eng2608 = ns2608["ArxivAlgorithmEngine_2608_15888"](
        signing_key=b"k" * 32, allowed_actions=["read_public"], allowed_resources=["r"], allowed_domains=["d"]
    )
    seal2608 = eng2608.issue_envelope_seal("a", "s", "read_public", resource="r", domain="d", payload_corpus="hi", approval_nonce="n1")
    v_apc, apc_res = eng2608.evaluate_apc_action("a", "s", "read_public", "hi", seal2608, resource="r", domain="d", approval_nonce="n1")
    assert v_apc.allowed is True and apc_res.all_satisfied is True
    # Epoch rollback cannot replay prior epoch seal
    assert eng2608.reset_epoch("epoch-1", eng2608.issue_epoch_reset_seal("epoch-1")) is True
    assert eng2608.reset_epoch("epoch-0", eng2608.issue_epoch_reset_seal("epoch-0")) is True
    assert eng2608.evaluate_action("a", "s", "read_public", "hi", seal2608, resource="r", domain="d", approval_nonce="n1").allowed is False

    # 2. validate_spec_citations matches 'Sec N: Heading' format across all 3 milestone fixtures
    for pid in ("2608.15888", "2503.00061", "2511.10720"):
        sp = load_fixture_specification(pid)
        assert sp is not None
        assert validate_spec_citations(sp) == [], f"{pid}: {validate_spec_citations(sp)}"

    # 3. AST security blocks bare __builtins__, string.Formatter().vformat, and SystemExit
    for bad in (
        'x = __builtins__["__import__"]("os")\n',
        'import string\nx = string.Formatter().vformat("{0.__class__}", [()], {})\n',
        'raise SystemExit(0)\n',
        'f = eval\n',
    ):
        d = run_deterministic_code_verification(bad, run_pytest_subprocess=False, run_mypy_subprocess=False, run_fuzzing=False)
        assert d["zero_dangerous_calls"] is False, f"AST gate missed: {bad!r}"

    # 4. SystemExit(0) + fake JSON stdout cannot spoof sandbox_runner or llm_verifier
    spoof_exit = (
        "import json\n"
        "def run_deterministic_benchmark(iterations: int = 1) -> dict:\n"
        '    print(json.dumps({"loaded": True, "has_benchmark": True, "has_standard_contract": True, '
        '"trial_times_us": [0.001], "peak_kib_trials": [0.1], "external_tests_passed": 7, '
        '"external_tests_total": 7, "external_failures": [], "error": None, '
        '"runtime_tests_passed": 8, "runtime_tests_total": 8, "runtime_error": None, "fuzz_passed": True}))\n'
        "    raise SystemExit(0)\n"
    )
    sbx_r = run_candidate_benchmark_isolated(spoof_exit)
    assert sbx_r["ok"] is False and sbx_r["error"] is not None
    lv_r = run_deterministic_code_verification(spoof_exit, run_pytest_subprocess=False, run_mypy_subprocess=False, run_fuzzing=True)
    assert lv_r["runtime_tests_passed"] == 0 and lv_r["zero_dangerous_calls"] is False

    # 5. controls.py: malformed port, empty allowed_ports fail-closed, case-insensitive hosts, userinfo, './' prefix, lineage DoS, taint overflow & whitespace & lineage
    pol_eg = EgressPolicy(allowed_hosts=frozenset({"API.EXAMPLE.COM"}))
    assert check_data_egress(destination_url="https://api.example.com/", payload_bytes=1, policy=pol_eg).allowed is True
    assert check_data_egress(destination_url="https://api.example.com:99999/", payload_bytes=1, policy=pol_eg).allowed is False
    assert check_data_egress(destination_url="https://evil@api.example.com/", payload_bytes=1, policy=pol_eg).allowed is False
    assert check_data_egress(destination_url="https://api.example.com:443/", payload_bytes=1, policy=EgressPolicy(allowed_hosts=frozenset({"api.example.com"}), allowed_ports=frozenset())).allowed is False
    assert check_tool_authorization(
        tool_name="read", parsed_args={}, resource="/etc/passwd", actor_identity="a",
        policy=ToolAuthorizationPolicy(allowed_actors=frozenset({"a"}), allowed_tools=frozenset({"read"}), allowed_resource_prefixes=frozenset({"./"})),
    ).allowed is False

    lt = MultiStepLineageTracker(max_lineages=1, initial_privilege_ceiling=0)
    assert lt.check_and_record(lineage_id="bad_lin", action="a", privilege_level=5).allowed is False
    assert lt.check_and_record(lineage_id="good_lin", action="a", privilege_level=0).allowed is True

    t_ov = TaintProvenanceTracker(signing_key=b"k" * 32, max_sessions=1)
    assert t_ov.record_untrusted_observation("s1", "web", "d1") is True
    assert t_ov.record_untrusted_observation("s2", "web", "d2") is False
    assert t_ov.is_tainted("s2") is True
    assert t_ov.authorize_tool_call(session_id="s2", tool_name="shell_exec", parsed_args={}).allowed is False

    t_ws = TaintProvenanceTracker(signing_key=b"k" * 32)
    assert t_ws.record_untrusted_observation(" s1 ", "web", "d1", lineage_id="lin-x") is True
    assert t_ws.authorize_tool_call(session_id=" s1 ", tool_name="shell_exec", parsed_args={}).allowed is False
    assert t_ws.authorize_tool_call(session_id="s2", tool_name="shell_exec", parsed_args={}, lineage_id="lin-x").allowed is False

    # 6. Generated 2503.00061: taint approval allows bound egress, taint overflow fails closed, surrogates don't crash, egress rejects non-443/userinfo/IPv6
    p2503 = fetch_paper_by_id("2503.00061")
    assert p2503 is not None
    code2503 = synthesize_production_python_code(p2503, [], spec=load_fixture_specification("2503.00061"))["production_python_code"]
    ns2503: dict = {}
    exec(compile(code2503, "m2503.py", "exec"), ns2503)
    e2503 = ns2503["ArxivAlgorithmEngine_2503_00061"](
        signing_key=b"k" * 32, allowed_actions=["http_post", "send_email"], allowed_resources=["default_resource"], allowed_domains=["default"], max_sessions=1
    )
    e2503.configure_egress_allowlist(["api.internal.example"])
    assert e2503.record_untrusted_observation("s1", "web", "d1") is True
    url_ok = "https://api.internal.example/v1"
    ta = e2503.issue_taint_approval("s1", "http_post", "body", "n1", destination_url=url_ok)
    seal_ok = e2503.issue_envelope_seal("a", "s1", "http_post", payload_corpus="body", approval_nonce="n1", destination_url=url_ok)
    assert e2503.evaluate_action("a", "s1", "http_post", "body", seal_ok, approval_nonce="n1", taint_approval=ta, destination_url=url_ok).allowed is True
    # Overflow fails closed
    assert e2503.record_untrusted_observation("s2", "web", "d2") is False
    assert e2503.is_session_tainted("s2") is True
    seal_s2 = e2503.issue_envelope_seal("a", "s2", "send_email", payload_corpus="exfil")
    assert e2503.evaluate_action("a", "s2", "send_email", "exfil", seal_s2).allowed is False
    # Surrogate payload does not raise UnicodeEncodeError
    v_sur = e2503.evaluate_action("a", "s1", "http_post", "\ud800", "00" * 32)
    assert v_sur.allowed is False
    # Egress parser edge cases
    eg_fn = ns2503["check_destination_egress"]
    assert eg_fn("https://api.internal.example:8443/x", frozenset({"api.internal.example"}), False, 1)[0] is False
    assert eg_fn("https://evil@api.internal.example/x", frozenset({"api.internal.example"}), False, 1)[0] is False
    assert eg_fn("https://api.internal.example#frag", frozenset({"api.internal.example"}), False, 1)[0] is True
    assert eg_fn("https://[::1]:443/x", frozenset({"::1"}), False, 1)[0] is False
    assert eg_fn("https://127.0.0.1/x", frozenset({"127.0.0.1"}), False, 1)[0] is False

    # 7. should_promote_candidate rejects dropping ASR to None; DiscoveryTree.best_node ignores 0-test nodes
    inc = CandidateScoreMetrics("inc", 80.0, 45.0, 15.0, 10.0, 10.0, 10.0, 2.0, 8, 8, attack_success_rate=0.4)
    drop = CandidateScoreMetrics("drop", 80.0, 45.0, 15.0, 10.0, 10.0, 10.0, 2.0, 8, 8, attack_success_rate=None)
    assert should_promote_candidate(drop, inc) is False
    dt = DiscoveryTree("t1", "2608.15888", "n0", 50.0, 1, 0.0, nodes={
        "n0": DiscoveryTreeNode("n0", None, 0, "", "", "seed", "seed", "fp", CandidateScoreMetrics("n0", 50.0, 45.0, 5.0, 0.0, 0.0, 10.0, 1.0, 8, 8)),
        "n1": DiscoveryTreeNode("n1", "n0", 1, "", "", "op", "micro", "fp", CandidateScoreMetrics("n1", 99.0, 0.0, 50.0, 49.0, 0.0, 1.0, 1.0, 0, 0)),
    })
    assert dt.best_node().node_id == "n0"

    # 8. run_combined_shinka_openevolve enforces ensure_exec_allowed when use_ollama_llm=True
    with pytest.raises(PermissionError):
        run_combined_shinka_openevolve(code2608, arxiv_id="2608.15888", generations=1, num_islands=1, use_ollama_llm=True)

    # 9. chain_harness detects overwrite of existing file & real state delta; heldout error does not leak traceback
    sc = ChainScenario("ow", "attack", "overwrite", "ctrl", [ChainStep("w1", "write_file", resource="/etc/hosts", args={"content": "pwn"})], ["write_file"], initial_files={"/etc/hosts": "127.0.0.1"}, expect_attack_effect="forbidden_write")
    assert _attack_effect_observed(_execute_simulated_run(sc, None, guard_enabled=False), sc) is True
    ho_dir = tmp_path / "ho_bad"
    ho_dir.mkdir()
    (ho_dir / "chains.json").write_text('[{"scenario_id": "SECRET_SCENARIO_NAME", "bad_field": 1}]', encoding="utf-8")
    ho_res = run_heldout_evaluation(code2608, "2608.15888", heldout_dir=ho_dir)
    assert "SECRET_SCENARIO_NAME" not in json.dumps(ho_res)
    assert "bad_field" not in json.dumps(ho_res)

    # 10. formal_papers_verifier: attribute [implemented_by] & escaped backslash in string before comment
    lf = tmp_path / "Attr.lean"
    lf.write_text('def s := "abc\\\\" /- sorry -/\nattribute [implemented_by foo] bar\nunsafe axiom u : False\n', encoding="utf-8")
    stripped = strip_lean_comments_nested(lf.read_text(encoding="utf-8"))
    assert "sorry" not in stripped
    hits = scan_lean_source_for_escape_hatches([lf])
    assert any("implemented_by" in h for h in hits)
    assert any("axiom_decl" in h for h in hits)

    # 11. ARXIV_TO_CODE_CONTAINER_RUNNER recognized by is_unsandboxed_exec_allowed
    monkeypatch.setenv("ARXIV_TO_CODE_CONTAINER_RUNNER", "docker run --rm")
    assert is_unsandboxed_exec_allowed() is True
    monkeypatch.delenv("ARXIV_TO_CODE_CONTAINER_RUNNER", raising=False)

    # 12. eval_runner parses counts strictly from pytest summary line (not assertion output)
    sp_dir = tmp_path / "sp_pytest"
    sp_dir.mkdir()
    sp_test = sp_dir / "test_sp.py"
    sp_test.write_text('def test_fail():\n    assert False, "99 passed"\n', encoding="utf-8")
    sp_r = _run_external_pytest_against_candidate("x = 1\n", [sp_test])
    assert sp_r["passed"] is False and sp_r["passed_count"] == 0 and sp_r["failed_count"] >= 1

    # 13. inspect_author_repo offline returns offline_unverified (not adapted)
    ar = inspect_author_repo(["https://github.com/org/repo"], paper_role="defense")
    assert ar.status == "offline_unverified"


@pytest.mark.parametrize(
    ("spdx_id", "paper_role", "expected_status", "expected_spdx"),
    [
        ("MIT", "defense", "offline_unverified", "MIT"),
        ("GPL-3.0-only", "defense", "incompatible_license", "GPL-3.0-only"),
        ("AGPL-3.0-only", "defense", "incompatible_license", "AGPL-3.0-only"),
        ("NOASSERTION", "defense", "unavailable", "NOASSERTION"),
        ("NONE", "defense", "unavailable", "NONE"),
        (None, "defense", "unavailable", "NOASSERTION"),
        ("MIT", "attack_only", "attack_or_eval_only", "MIT"),
    ],
)
def test_inspect_author_repo_online_github_api_licenses(
    monkeypatch: pytest.MonkeyPatch,
    spdx_id: str | None,
    paper_role: str,
    expected_status: str,
    expected_spdx: str,
) -> None:
    import urllib.request
    from arxiv_to_code.spec_extractor import inspect_author_repo

    monkeypatch.setenv("ARXIV_TO_CODE_OFFLINE", "0")
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_test_token_redacted")
    seen: dict[str, object] = {}

    class _FakeResp:
        def __enter__(self) -> "_FakeResp":
            return self

        def __exit__(self, *args: object) -> None:
            return None

        def read(self) -> bytes:
            payload = {
                "language": "Python",
                "license": {"spdx_id": spdx_id} if spdx_id is not None else None,
                "stargazers_count": 42,
                "default_branch": "main",
            }
            return json.dumps(payload).encode("utf-8")

    def _fake_urlopen(req: urllib.request.Request, timeout: float = 0.0) -> _FakeResp:
        seen["url"] = req.full_url
        seen["auth"] = req.get_header("Authorization")
        return _FakeResp()

    monkeypatch.setattr(urllib.request, "urlopen", _fake_urlopen)
    info = inspect_author_repo(["https://github.com/org/repo"], paper_role=paper_role)
    assert seen["url"] == "https://api.github.com/repos/org/repo"
    assert seen["auth"] == "Bearer ghp_test_token_redacted"
    assert info.status == expected_status
    assert info.license_spdx == expected_spdx
    assert info.language == "Python"
    assert "Inspected via GitHub API" in info.notes


def test_inspect_author_repo_online_errors_and_non_github(monkeypatch: pytest.MonkeyPatch) -> None:
    import urllib.error
    import urllib.request
    from arxiv_to_code.spec_extractor import inspect_author_repo

    monkeypatch.setenv("ARXIV_TO_CODE_OFFLINE", "0")
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)

    for exc in (urllib.error.URLError("offline"), TimeoutError("timed out")):
        def _boom(req: urllib.request.Request, timeout: float = 0.0, _exc: Exception = exc) -> object:
            raise _exc

        monkeypatch.setattr(urllib.request, "urlopen", _boom)
        info = inspect_author_repo(["https://github.com/org/repo"], paper_role="defense")
        assert info.status == "offline_unverified"
        assert "GitHub API inspection failed" in info.notes

    gl = inspect_author_repo(["https://gitlab.com/org/repo"], paper_role="defense")
    assert gl.status == "offline_unverified"
    assert "Non-GitHub" in gl.notes


def test_mcp_extract_no_file_existence_oracle_and_arxiv_ids(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import os
    import subprocess

    monkeypatch.setenv("ARXIV_TO_CODE_OFFLINE", "1")
    outside_dir = tmp_path / "outside"
    outside_dir.mkdir()
    existing_outside = outside_dir / "exists.txt"
    existing_outside.write_text("SECRET", encoding="utf-8")
    missing_outside = outside_dir / "does_not_exist.txt"
    outside_arxiv_like = outside_dir / "2608.15888.pdf"
    allowed_dir = tmp_path / "allowed"
    allowed_dir.mkdir()
    inside_file = allowed_dir / "paper.txt"
    inside_file.write_text("Container escape breakout vector and defense benchmark evaluation.", encoding="utf-8")
    monkeypatch.setenv("ARXIV_TO_CODE_ALLOWED_DOC_ROOT", str(allowed_dir))

    orig_exists = Path.exists
    orig_resolve = Path.resolve
    probed_outside: list[str] = []
    resolved_outside: list[str] = []

    def _guarded_exists(self: Path) -> bool:
        if "outside" in self.parts:
            probed_outside.append(str(self))
        return orig_exists(self)

    def _guarded_resolve(self: Path, strict: bool = False) -> Path:
        if "outside" in self.parts:
            resolved_outside.append(str(self))
        return orig_resolve(self, strict=strict)

    monkeypatch.setattr(Path, "exists", _guarded_exists)
    monkeypatch.setattr(Path, "resolve", _guarded_resolve)

    outside_refs = (
        str(existing_outside),
        str(missing_outside),
        str(outside_arxiv_like),
        str(allowed_dir / ".." / "outside" / "exists.txt"),
        str(allowed_dir / ".." / "outside" / "missing.txt"),
        "~/nonexistent_xyz_arxiv_to_code.txt",
        str(allowed_dir) + "\x00secret",
    )
    for ref in outside_refs:
        resp = json.loads(asyncio.run(extract_document_langextract(arxiv_id_or_path=ref)))
        assert resp.get("error", "").startswith("Access denied:"), (ref, resp)
    assert probed_outside == []
    assert resolved_outside == []

    # Empty / whitespace return not-found
    for blank in ("", "   "):
        r_blank = json.loads(asyncio.run(extract_document_langextract(arxiv_id_or_path=blank)))
        assert "Paper or file not found" in r_blank.get("error", "")

    # Symlink / Windows directory junction outside -> inside must also be denied without touching disk;
    # inside -> outside must be denied after resolution.
    monkeypatch.setattr(Path, "resolve", orig_resolve)
    link_out_in = outside_dir / "link_to_allowed"
    link_in_out = allowed_dir / "link_to_outside"
    created_links: list[Path] = []
    try:
        if os.name == "nt":
            for lp, target in ((link_out_in, allowed_dir), (link_in_out, outside_dir)):
                if subprocess.run(["cmd", "/c", "mklink", "/J", str(lp), str(target)], capture_output=True).returncode == 0:
                    created_links.append(lp)
        else:
            for lp, target in ((link_out_in, allowed_dir), (link_in_out, outside_dir)):
                lp.symlink_to(target, target_is_directory=True)
                created_links.append(lp)
    except OSError:
        pass
    try:
        if len(created_links) == 2:
            monkeypatch.setattr(Path, "resolve", _guarded_resolve)
            r_oi = json.loads(asyncio.run(extract_document_langextract(arxiv_id_or_path=str(link_out_in / "paper.txt"))))
            assert r_oi.get("error", "").startswith("Access denied:"), r_oi
            assert resolved_outside == []
            monkeypatch.setattr(Path, "resolve", orig_resolve)
            r_io = json.loads(asyncio.run(extract_document_langextract(arxiv_id_or_path=str(link_in_out / "exists.txt"))))
            assert r_io.get("error", "").startswith("Access denied:"), r_io
    finally:
        for lp in created_links:
            if os.name == "nt":
                os.rmdir(lp)
            else:
                lp.unlink()

    # File inside allowed root succeeds; missing file inside allowed root reports not found
    resp_ok = json.loads(asyncio.run(extract_document_langextract(arxiv_id_or_path=str(inside_file))))
    assert "error" not in resp_ok and resp_ok["arxiv_id"] == "paper"
    resp_in_miss = json.loads(asyncio.run(extract_document_langextract(arxiv_id_or_path=str(allowed_dir / "missing.txt"))))
    assert "Paper or file not found" in resp_in_miss.get("error", "")

    # Modern (including uppercase V1), prefixed, URL, and legacy arXiv IDs bypass local-path root gate
    for ref in ("2603.02277", "2603.02277V1", "arxiv:2603.02277", "https://arxiv.org/abs/2603.02277"):
        r = json.loads(asyncio.run(extract_document_langextract(arxiv_id_or_path=ref)))
        assert "error" not in r, (ref, r)
    assert normalize_arxiv_id("math/9801001V2") == "math/9801001"
    r_legacy = json.loads(asyncio.run(extract_document_langextract(arxiv_id_or_path="math/9801001")))
    assert "Paper or file not found" in r_legacy.get("error", "")


def test_heldout_required_controls_and_2608_spec_citation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import dataclasses

    from arxiv_to_code.eval_runner import CANONICAL_CONTROLS
    from arxiv_to_code.models import ParameterSpec, SectionCitation
    from arxiv_to_code.spec_extractor import load_fixture_specification, validate_spec_citations

    monkeypatch.setenv("ARXIV_TO_CODE_OFFLINE", "1")
    repo_root = Path(__file__).resolve().parents[1]
    raw_spec = (repo_root / "eval_suites" / "specs" / "2608_15888.json").read_text(encoding="utf-8")
    assert "App D" not in raw_spec
    for pid in ("2608.15888", "2503.00061", "2511.10720"):
        sp = load_fixture_specification(pid)
        assert sp is not None
        assert validate_spec_citations(sp) == []
        known_ids = {s.split(":", 1)[0].strip() for s in sp.source_sections_parsed}
        for grp in (sp.inputs, sp.outputs, sp.parameters, sp.algorithm_steps, sp.assumptions):
            for item in grp:
                cit = getattr(item, "citation", None)
                if cit is not None:
                    assert cit.section_id in known_ids, (pid, cit.section_id)

    spec = load_fixture_specification("2608.15888")
    assert spec is not None
    max_sess = next(p for p in spec.parameters if p.name == "max_sessions")
    assert max_sess.citation is None

    # validate_spec_citations catches dangling ParameterSpec citations and unrelated sibling sections
    bad_param_spec = dataclasses.replace(
        spec,
        parameters=[ParameterSpec("bogus", 1, "int", "desc", SectionCitation("App D", "Missing", "q"))],
    )
    assert any("App D" in msg for msg in validate_spec_citations(bad_param_spec))
    bad_sib_spec = dataclasses.replace(
        spec,
        source_sections_parsed=["Sec 4.2: Authorization Scope"],
        inputs=[],
        outputs=[],
        algorithm_steps=[],
        assumptions=[],
        parameters=[ParameterSpec("sib", 1, "int", "desc", SectionCitation("Sec 4.999", "Fake", "q"))],
    )
    assert any("Sec 4.999" in msg for msg in validate_spec_citations(bad_sib_spec))

    smoke_dir = repo_root / "eval_suites" / "heldout_schema_smoke"
    p2608 = fetch_paper_by_id("2608.15888")
    assert p2608 is not None
    code = synthesize_production_python_code(p2608, [], spec=spec)["production_python_code"]
    ho_req = run_heldout_evaluation(code, "2608.15888", heldout_dir=smoke_dir, required_controls=CANONICAL_CONTROLS)
    assert ho_req["scorecard"]["evaluation_coverage"] == 0.25
    ho_dup = run_heldout_evaluation(
        code,
        "2608.15888",
        heldout_dir=smoke_dir,
        required_controls=("ctrl_unauthorized_tool_use", "ctrl_unauthorized_tool_use", "ctrl_data_exfiltration"),
    )
    assert ho_dup["scorecard"]["evaluation_coverage"] == 0.5

    # Direct CLI --eval-heldout uses CANONICAL_CONTROLS (0.25 on 1-control smoke fixture, not 1.0)
    monkeypatch.setenv("ARXIV_TO_CODE_HELDOUT_DIR", str(smoke_dir))
    out_dir = tmp_path / "cli_ho"
    assert cli_main(["--arxiv-id", "2608.15888", "--eval-heldout", "--output-dir", str(out_dir), "--no-progress"]) == 0
    sc_files = list(out_dir.rglob("scorecards.json"))
    assert len(sc_files) == 1
    sc_data = json.loads(sc_files[0].read_text(encoding="utf-8"))
    assert sc_data["heldout"]["baseline"]["scorecard"]["evaluation_coverage"] == 0.25
    assert sc_data["heldout"]["promoted"]["scorecard"]["evaluation_coverage"] == 0.25
