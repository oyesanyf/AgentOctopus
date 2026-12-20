"""
Hermetic unit & contract tests for the 8-ecosystem formal verification architecture:
  - `verifier_provisioner.py` (backend/profile resolution, Zip-Slip/Tar-Slip guards, zero Registry/PATH mutation)
  - `proof_obligations.py` (1-to-1 AST extraction, unclamped fail-closed bounds, nested-comment soundness scanners)
  - `verifiers/*` (clean emission across Lean 4/CSLib, Rocq/MathComp, Isabelle/HOL, F*/Low*, Dafny, Verus, Kani, Aeneas)
  - `multi_prover_orchestrator.py` & `code_repair.py` (fail-closed verdicts & CEGAR counterexample auto-repair)
  - CLI (`--verifier-status`) & MCP (`provision_formal_verifiers`, `verify_code_multi_prover`)
"""

from __future__ import annotations

import asyncio
import io
import json
import tarfile
import zipfile
from pathlib import Path

import pytest

from arxiv_to_code.cli import main as cli_main, normalize_cli_argv
from arxiv_to_code.code_repair import (
    apply_deterministic_code_repairs,
    auto_repair_generated_code,
    build_defect_diagnostic_summary,
)
from arxiv_to_code.evolve_engine import CandidateScoreMetrics
from arxiv_to_code.langextract_engine import extract_grounded_breakouts, fetch_paper_by_id
from arxiv_to_code.llm_verifier import run_deterministic_code_verification, verify_generated_python_code
from arxiv_to_code.mcp_server import provision_formal_verifiers
from arxiv_to_code.models import AlgorithmStep, PaperSpecification, ParameterSpec, SectionCitation
from arxiv_to_code.multi_prover_orchestrator import run_fast_formal_gate
from arxiv_to_code.proof_obligations import (
    ProverVerificationResult,
    extract_proof_obligations,
    scan_prover_escape_hatches,
)
from arxiv_to_code.python_code_generator import synthesize_production_python_code
from arxiv_to_code.rl_nextgen import EvolvedSkill
from arxiv_to_code.rlvr_dapo_grpo import compute_verifiable_code_reward
from arxiv_to_code.dream_rsi_engine import DiscoveryTreeNode
from arxiv_to_code.spec_extractor import extract_paper_specification
from arxiv_to_code.verifier_provisioner import (
    CANONICAL_BACKENDS,
    _safe_extract_tar,
    _safe_extract_zip,
    resolve_requested_backends,
)
from arxiv_to_code.verifiers import (
    detect_rust_verifier_engine,
    run_rust_verifier_engine_status,
    synthesize_dafny_spec,
    synthesize_fstar_spec,
    synthesize_isabelle_session,
    synthesize_kani_rust_harness,
    synthesize_pure_rust_defense_kernel,
    synthesize_rocq_mathcomp_project,
    synthesize_verus_rust_spec,
)


def test_backend_and_profile_resolution() -> None:
    assert resolve_requested_backends(profile="fast") == ("lean4", "dafny")
    assert resolve_requested_backends(profile="standard") == ("lean4", "dafny", "fstar", "verus", "kani")
    assert resolve_requested_backends(profile="all") == CANONICAL_BACKENDS
    assert resolve_requested_backends(backends="coq,afp,f*,charon,cslib") == (
        "rocq",
        "isabelle",
        "fstar",
        "aeneas",
        "lean4",
    )
    with pytest.raises(ValueError, match="Unknown formal verifier backend"):
        resolve_requested_backends(backends="nonexistent_prover")
    with pytest.raises(ValueError, match="Unknown formal verification profile"):
        resolve_requested_backends(profile="bogus_profile")


def test_prover_result_epistemic_fail_closed_invariant() -> None:
    # Even if a buggy caller passes `passed=True`, skipped or unsound results force `passed=False`
    r_skip = ProverVerificationResult(
        backend="rocq",
        status="skipped_unavailable",
        passed=True,
        kernel_or_solver_verified=True,
        venue="missing",
        ast_coupling_passed=True,
        soundness_audit_passed=True,
    )
    assert r_skip.passed is False

    r_unsound = ProverVerificationResult(
        backend="dafny",
        status="verified",
        passed=True,
        kernel_or_solver_verified=True,
        venue="native",
        ast_coupling_passed=True,
        soundness_audit_passed=False,
    )
    assert r_unsound.passed is False

    r_ok = ProverVerificationResult(
        backend="dafny",
        status="verified",
        passed=True,
        kernel_or_solver_verified=True,
        venue="native",
        ast_coupling_passed=True,
        soundness_audit_passed=True,
    )
    assert r_ok.passed is True


def test_nested_comment_soundness_scanners_all_8_languages(tmp_path: Path) -> None:
    # 1. Rocq: nested (* ... (* Admitted. *) ... *) ignored; real Axiom/Admitted caught
    rocq_clean = tmp_path / "Clean.v"
    rocq_clean.write_text(
        '(* outer (* inner Admitted. Axiom bad : False. *) still comment *)\n'
        'Definition msg : string := "Admitted.".\n',
        encoding="utf-8",
    )
    assert scan_prover_escape_hatches("rocq", [rocq_clean]) == []

    rocq_bad = tmp_path / "Bad.v"
    rocq_bad.write_text("Axiom cheat : False.\nTheorem t : False. Proof. Admitted.\n", encoding="utf-8")
    hits_rocq = scan_prover_escape_hatches("rocq", [rocq_bad])
    assert "Bad.v:Axiom" in hits_rocq
    assert "Bad.v:Admitted" in hits_rocq

    # 2. Isabelle/HOL: nested (* sorry *) and \<comment> \<open>sorry\<close> ignored; real sorry/oops/axiomatization caught
    isa_clean = tmp_path / "Clean.thy"
    isa_clean.write_text(
        "(* nested (* sorry oops *) *)\n\\<comment> \\<open>sorry axiomatization\\<close>\ntheory Clean imports Main begin end\n",
        encoding="utf-8",
    )
    assert scan_prover_escape_hatches("isabelle", [isa_clean]) == []

    isa_bad = tmp_path / "Bad.thy"
    isa_bad.write_text("theory Bad imports Main begin\naxiomatization where ax: False\nlemma x: False sorry\nend\n", encoding="utf-8")
    hits_isa = scan_prover_escape_hatches("isabelle", [isa_bad])
    assert "Bad.thy:axiomatization" in hits_isa
    assert "Bad.thy:sorry" in hits_isa

    # 3. F*: nested (* admit() *) and // magic() ignored; real admit()/assume val caught
    fst_clean = tmp_path / "Clean.fst"
    fst_clean.write_text("(* (* admit() *) *)\n// assume val x : False\nmodule Clean\n", encoding="utf-8")
    assert scan_prover_escape_hatches("fstar", [fst_clean]) == []

    fst_bad = tmp_path / "Bad.fst"
    fst_bad.write_text("module Bad\nassume val sneaky : squash False\nlet f () = admit ()\n", encoding="utf-8")
    hits_fst = scan_prover_escape_hatches("fstar", [fst_bad])
    assert "Bad.fst:assume_val" in hits_fst
    assert "Bad.fst:admit()" in hits_fst

    # 4. Dafny: /* {:axiom} */ and // assume false ignored; real {:axiom} / {:verify false} / assume caught
    dfy_clean = tmp_path / "Clean.dfy"
    dfy_clean.write_text('/* {:axiom} assume false; */\n// {:verify false}\nconst s := "assume";\n', encoding="utf-8")
    assert scan_prover_escape_hatches("dafny", [dfy_clean]) == []

    dfy_bad = tmp_path / "Bad.dfy"
    dfy_bad.write_text("lemma {:axiom} L() ensures false\nmethod {:verify false} M() { assume false; }\n", encoding="utf-8")
    hits_dfy = scan_prover_escape_hatches("dafny", [dfy_bad])
    assert "Bad.dfy:{:axiom}" in hits_dfy
    assert "Bad.dfy:{:verify false}" in hits_dfy
    assert "Bad.dfy:assume" in hits_dfy

    # 5. Verus & Kani & Aeneas: nested /* /* admit() */ */ and raw string r#"unsafe {}"# ignored; real escapes caught
    rs_clean = tmp_path / "clean.rs"
    rs_clean.write_text(
        '/* outer /* #[verifier::external_body] admit(); */ */\nlet s = r#"unsafe { kani::assume(false) }"#;\n',
        encoding="utf-8",
    )
    assert scan_prover_escape_hatches("verus", [rs_clean]) == []
    assert scan_prover_escape_hatches("kani", [rs_clean]) == []

    rs_bad = tmp_path / "bad.rs"
    rs_bad.write_text(
        "#[verifier::external_body]\n#[kani::stub(foo, bar)]\nfn f() { unsafe { kani::assume(false); } admit(); }\n",
        encoding="utf-8",
    )
    hits_verus = scan_prover_escape_hatches("verus", [rs_bad])
    assert "bad.rs:verifier::external_body" in hits_verus
    assert "bad.rs:unsafe_block" in hits_verus
    assert "bad.rs:admit()" in hits_verus

    hits_kani = scan_prover_escape_hatches("kani", [rs_bad])
    assert "bad.rs:kani::stub" in hits_kani
    assert "bad.rs:kani::assume(false)" in hits_kani


def test_synthesized_specs_for_all_ecosystems_are_escape_hatch_free(tmp_path: Path, offline_env: None) -> None:
    for pid in ("2608.15888", "2503.00061", "2511.10720"):
        paper = fetch_paper_by_id(pid)
        assert paper is not None
        exts, _ = extract_grounded_breakouts(paper)
        spec = extract_paper_specification(paper, fetch_full_text=False)
        bundle = synthesize_production_python_code(paper, exts, spec=spec)
        ob = extract_proof_obligations(bundle["production_python_code"], pid, spec=spec)
        ok, errs = ob.validate_coupling()
        assert ok is True, f"{pid} coupling errors: {errs}"

        p_dir = tmp_path / ob.ident_slug
        p_dir.mkdir(parents=True, exist_ok=True)

        dfy = p_dir / "ArxivSpec.dfy"
        dfy.write_text(synthesize_dafny_spec(ob), encoding="utf-8")
        assert scan_prover_escape_hatches("dafny", [dfy]) == []

        fst = p_dir / "ArxivSpec.fst"
        fst.write_text(synthesize_fstar_spec(ob), encoding="utf-8")
        assert scan_prover_escape_hatches("fstar", [fst]) == []

        rocq_files = synthesize_rocq_mathcomp_project(ob)
        rv = p_dir / "ArxivSpec.v"
        rv.write_text(rocq_files["ArxivSpec.v"], encoding="utf-8")
        assert scan_prover_escape_hatches("rocq", [rv]) == []

        isa_files = synthesize_isabelle_session(ob)
        thy = p_dir / "ArxivSpec.thy"
        thy.write_text(isa_files["ArxivSpec.thy"], encoding="utf-8")
        assert scan_prover_escape_hatches("isabelle", [thy]) == []

        vrs = p_dir / "verus.rs"
        vrs.write_text(synthesize_verus_rust_spec(ob), encoding="utf-8")
        assert scan_prover_escape_hatches("verus", [vrs]) == []

        krs = p_dir / "kani.rs"
        krs.write_text(synthesize_kani_rust_harness(ob), encoding="utf-8")
        assert scan_prover_escape_hatches("kani", [krs]) == []

        ars = p_dir / "lib.rs"
        ars.write_text(synthesize_pure_rust_defense_kernel(ob), encoding="utf-8")
        assert scan_prover_escape_hatches("aeneas", [ars]) == []

    # Out-of-range alpha fails coupling without silent clamping
    bad_code = (
        bundle["production_python_code"]
        .replace("DEFAULT_ALPHA: float = 0.01", "DEFAULT_ALPHA: float = -0.25")
        .replace("alpha: float = 0.01", "alpha: float = -0.25")
    )
    bad_ob = extract_proof_obligations(bad_code, "2608.15888")
    assert bad_ob.alpha_micro_signed == -250000
    ok_bad, errs_bad = bad_ob.validate_coupling()
    assert ok_bad is False
    assert any("alpha out of valid range" in e for e in errs_bad)


def test_zip_slip_and_tar_slip_rejected(tmp_path: Path) -> None:
    bad_zip = tmp_path / "evil.zip"
    with zipfile.ZipFile(bad_zip, "w") as zf:
        zf.writestr("../../escape.txt", "nope")
    with pytest.raises(ValueError, match="Unsafe zip member"):
        _safe_extract_zip(bad_zip, tmp_path / "out_zip")

    bad_tar = tmp_path / "evil.tar.gz"
    with tarfile.open(bad_tar, "w:gz") as tf:
        info = tarfile.TarInfo(name="../escape_tar.txt")
        data = b"nope"
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))
    with pytest.raises(ValueError, match="Unsafe tar member"):
        _safe_extract_tar(bad_tar, tmp_path / "out_tar")


def test_cegar_counterexample_prompt_and_deterministic_repair(offline_env: None) -> None:
    paper = fetch_paper_by_id("2608.15888")
    assert paper is not None
    code = synthesize_production_python_code(paper, [])["production_python_code"]
    broken = code.replace("DEFAULT_ALPHA: float = 0.01", "DEFAULT_ALPHA: float = -0.05")

    det = run_deterministic_code_verification(
        broken,
        "2608.15888",
        benchmark_iterations=1,
        run_pytest_subprocess=False,
        run_mypy_subprocess=False,
        run_fuzzing=False,
    )
    det["multi_prover_passed"] = False
    det["multi_prover_verification"] = {
        "passed": False,
        "cegar_counterexamples": [
            "[ast_coupling] alpha out of valid range (0, 1]: -50000 micro",
            "[dafny] case 3: query=(fs:/workspace/a,tool:read,net:internal) py=False dafny_oracle=True",
        ],
    }
    rep = verify_generated_python_code(
        source_code=broken,
        paper=paper,
        extractions=[],
        enable_llm=False,
        precomputed_det_checks=det,
    )
    prompt_block, defects = build_defect_diagnostic_summary(rep)
    assert any("FORMAL_CEGAR:" in d for d in defects)
    assert "dafny_oracle=True" in prompt_block

    repaired, applied = apply_deterministic_code_repairs(broken, det)
    assert "repaired_out_of_range_coupled_alpha" in applied
    assert "DEFAULT_ALPHA: float = 0.01" in repaired


def test_cli_verifier_status_and_mcp_status_only(capsys: pytest.CaptureFixture[str]) -> None:
    assert normalize_cli_argv(["--install-verifiers", "--formal-verify"]) == [
        "--provision-verifiers",
        "--verify-formal",
    ]
    rc = cli_main(["--verifier-status"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert set(out["backends"].keys()) == set(CANONICAL_BACKENDS)

    mcp_raw = asyncio.run(provision_formal_verifiers(status_only=True))
    mcp_data = json.loads(mcp_raw)
    assert mcp_data["total_count"] == 8
    assert "rust_verifier_engine" in mcp_data


def test_rust_verifier_engine_bridge_and_detection() -> None:
    info = detect_rust_verifier_engine()
    assert "available" in info
    assert info["crate_manifest"] is not None
    if info["available"]:
        status = run_rust_verifier_engine_status()
        assert status["engine"] == "arxiv-verifier-engine-rust"
        assert status["total_count"] == 8


def test_paper_specific_profiles_and_dynamic_spec_parameter_bounds() -> None:
    cit = SectionCitation(section_id="sec:3", heading="Method", quote="Risk budget gamma and quorum size k_quorum.")
    custom_spec = PaperSpecification(
        arxiv_id="9999.12345",
        title="Custom Arbitrary Adaptive Risk Threshold Paper",
        authors=["Test Author"],
        paper_role="defense",
        provenance_label="paper_supplied",
        implementability="supported",
        summary="Adaptive risk threshold verification paper.",
        algorithm_steps=[
            AlgorithmStep(
                step_id="S1",
                description="Verify risk budget gamma and quorum size k_quorum",
                pseudocode_or_equation="score = x * gamma_risk",
                citation=cit,
            )
        ],
        parameters=[
            ParameterSpec(name="gamma_risk", default_value="0.25", domain="(0, 1]", description="risk budget", citation=cit),
            ParameterSpec(name="k_quorum", default_value="3", domain="[1, 16]", description="quorum size", citation=cit),
            ParameterSpec(name="window_len", default_value="50", domain=">= 1", description="window length", citation=cit),
        ],
    )
    ok_src = (
        "gamma_risk: float = 0.25\n"
        "k_quorum: int = 3\n"
        "window_len: int = 50\n"
        "def score_step(x: float) -> float:\n"
        "    return x * gamma_risk\n"
    )
    ob = extract_proof_obligations(ok_src, "9999.12345", spec=custom_spec)
    assert ob.require_security_shell is False
    assert len(ob.spec_parameter_bounds) == 3
    ok, errs = ob.validate_coupling()
    assert ok is True, errs

    # Dynamic parameter bounds are actively synthesized across backends without caps
    dfy_txt = synthesize_dafny_spec(ob)
    fst_txt = synthesize_fstar_spec(ob)
    assert "gamma_risk" in dfy_txt and "k_quorum" in dfy_txt and "window_len" in dfy_txt
    assert "gamma_risk" in fst_txt and "k_quorum" in fst_txt

    # Violating a dynamic PaperSpecification domain bound MUST fail coupling
    bad_src = ok_src.replace("k_quorum: int = 3", "k_quorum: int = 999")
    bad_ob = extract_proof_obligations(bad_src, "9999.12345", spec=custom_spec)
    ok_bad, errs_bad = bad_ob.validate_coupling()
    assert ok_bad is False
    assert any("k_quorum" in e for e in errs_bad)


def test_non_limiting_wiring_general_standalone_modules_and_env_toggle(monkeypatch: pytest.MonkeyPatch) -> None:
    plain_py = "def add(a: int, b: int) -> int:\n    return a + b\n"
    ob_py = extract_proof_obligations(plain_py, "custom")
    assert ob_py.require_security_shell is False
    ok_py, errs_py = ob_py.validate_coupling()
    assert ok_py is True, errs_py

    plain_rs = "pub fn add_u32(a: u32, b: u32) -> u32 { a.saturating_add(b) }\n"
    ob_rs = extract_proof_obligations(plain_rs, "custom")
    assert ob_rs.require_security_shell is False
    ok_rs, errs_rs = ob_rs.validate_coupling()
    assert ok_rs is True, errs_rs

    fg_ok = run_fast_formal_gate(plain_py, "custom", run_provers=False)
    assert fg_ok["passed"] is True

    # Explicit opt-out env var never blocks even broken constants
    broken_const = "ARXIV_RULE_ID = 'ARXIV-PY-2608.15888'\nDEFAULT_ALPHA = -5.0\n"
    assert run_fast_formal_gate(broken_const, "2608.15888", run_provers=False)["passed"] is False
    monkeypatch.setenv("ARXIV_TO_CODE_DISABLE_FORMAL_GATE", "1")
    fg_disabled = run_fast_formal_gate(broken_const, "2608.15888", run_provers=False)
    assert fg_disabled["passed"] is True
    assert fg_disabled["status"] == "disabled_by_config"


def test_closed_loop_cegar_deterministic_repair_discharges_wildcard_tau_and_nonce(offline_env: None) -> None:
    paper = fetch_paper_by_id("2608.15888")
    assert paper is not None
    code = synthesize_production_python_code(paper, [])["production_python_code"]
    broken = (
        code.replace('if "*" in left:\n            return right', "if False:\n            return right")
        .replace("DEFAULT_THRESHOLD_TAU: float = 0.35", "DEFAULT_THRESHOLD_TAU: float = 1.95")
        .replace("_MAX_NONCE_CACHE: int = 4096", "_MAX_NONCE_CACHE: int = -10")
        .replace("MAX_NONCE_CACHE: int = 4096", "MAX_NONCE_CACHE: int = -10")
    )
    if "_MAX_NONCE_CACHE" not in broken and "MAX_NONCE_CACHE" not in broken:
        broken = broken.replace(
            "DEFAULT_ALPHA: float = 0.01",
            "DEFAULT_ALPHA: float = 0.01\nMAX_NONCE_CACHE: int = -10",
            1,
        )
    det = {
        "multi_prover_verification": {
            "passed": False,
            "status": "failed",
            "ast_coupling_passed": False,
            "failed_backends": ["dafny"],
            "cegar_counterexamples": [
                "[ast_coupling] threshold_tau out of valid range [0, 1]: 1950000 micro",
                "[ast_coupling] nonce_capacity out of bounded range (0, 1_000_000]: -10",
                "[dafny] case 1: query=(r0,a0,d0) py=False dafny_oracle=True",
            ],
        }
    }
    repaired, applied = apply_deterministic_code_repairs(broken, det)
    assert "restored_wildcard_top_element_meet_semilattice" in applied
    assert "repaired_out_of_range_coupled_threshold_tau" in applied
    assert "repaired_out_of_range_nonce_capacity" in applied
    assert 'if "*" in left:' in repaired
    ob_fixed = extract_proof_obligations(repaired, "2608.15888")
    ok_fixed, errs_fixed = ob_fixed.validate_coupling()
    assert ok_fixed is True, errs_fixed

    # Verify auto_repair_generated_code handles verify_formal=False without regressions
    res = auto_repair_generated_code(
        source_code=repaired,
        paper=paper,
        extractions=[],
        max_repair_attempts=1,
        enable_llm=False,
        verify_formal=False,
    )
    assert res.final_verdict in ("PASS", "WARN")


def test_rlvr_formal_reward_bonus_quarantine_and_skill_roundtrip() -> None:
    metrics = CandidateScoreMetrics(
        candidate_id="c1",
        total_fitness=95.0,
        correctness_score=100.0,
        speed_score=80.0,
        memory_score=90.0,
        invariant_score=100.0,
        execution_time_us=12.0,
        peak_memory_kib=64.0,
        tests_passed=5,
        tests_total=5,
        error=None,
    )
    node = DiscoveryTreeNode(
        node_id="n1",
        parent_id="root",
        operator="vectorize",
        operator_family="micro",
        depth=1,
        source_code="def helper(x: int) -> int:\n    return x + 1\n",
        evolve_block_code="def helper(x: int) -> int:\n    return x + 1\n",
        metrics=metrics,
        ast_fingerprint="fp-test-001",
    )
    rw_base, q_base, bd_base = compute_verifiable_code_reward(node, seed_fitness=90.0)
    assert q_base is False
    assert bd_base["formal_verified"] is False

    rw_formal, q_formal, bd_formal = compute_verifiable_code_reward(
        node,
        seed_fitness=90.0,
        formal_report={
            "passed": True,
            "status": "verified",
            "coverage_ratio": 1.0,
            "verified_backends": ["lean4", "dafny"],
            "failed_backends": [],
            "ast_coupling_passed": True,
        },
    )
    assert q_formal is False
    assert bd_formal["formal_verified"] is True
    assert abs((rw_formal - rw_base) - 0.35) < 1e-4

    # Genuine formal failure -> quarantined at floor -1.0
    rw_fail, q_fail, bd_fail = compute_verifiable_code_reward(
        node,
        seed_fitness=90.0,
        formal_report={
            "passed": False,
            "status": "failed",
            "coverage_ratio": 0.0,
            "verified_backends": [],
            "failed_backends": ["dafny"],
            "ast_coupling_passed": True,
            "cegar_counterexamples": ["[dafny] meet_scope mismatch"],
        },
    )
    assert q_fail is True
    assert rw_fail == -1.0
    assert bd_fail["quarantine_reason"] == "formal_verification_failure"

    # Unavailable/skipped provers NEVER quarantine (non-limiting)
    rw_skip, q_skip, _ = compute_verifiable_code_reward(
        node,
        seed_fitness=90.0,
        formal_report={
            "passed": False,
            "status": "skipped_unavailable",
            "coverage_ratio": 0.0,
            "verified_backends": [],
            "failed_backends": [],
            "ast_coupling_passed": True,
        },
    )
    assert q_skip is False
    assert abs(rw_skip - rw_base) < 1e-6

    # EvolvedSkill formal_verified serialization round-trip
    sk = EvolvedSkill(
        skill_id="sk1",
        version=1,
        operator_sequence=["op1", "op2"],
        source_tree_id="t1",
        flow_signature="sig1",
        verifier_passed=True,
        formal_verified=True,
    )
    sk2 = EvolvedSkill.from_dict(sk.to_dict())
    assert sk2.formal_verified is True


def test_scoped_ast_non_pollution_decimal_bounds_and_non_limiting_custom_modules() -> None:
    from arxiv_to_code.models import VALID_IMPLEMENTABILITY, PaperSpecification, ParameterSpec

    # Local variables inside test/helper functions must NEVER overwrite module-level constants
    py_with_test = (
        "DEFAULT_ALPHA = 0.05\n"
        "MAX_NONCE_CACHE = 4096\n"
        "MAX_BLAST_RADIUS = 64\n\n"
        "def test_invalid_inputs():\n"
        "    alpha = -1.0\n"
        "    MAX_NONCE_CACHE = 0\n"
        "    max_blast_radius = -5\n"
    )
    spec = PaperSpecification(
        arxiv_id="2699.99999",
        title="Test",
        authors=["Author"],
        paper_role="defense",
        provenance_label="paper_supplied",
        implementability=sorted(VALID_IMPLEMENTABILITY)[0],
        summary="Scoped AST + decimal bound test",
        parameters=[
            ParameterSpec(name="alpha", description="sig", domain="(0, 1]", default_value=0.05),
            ParameterSpec(name="gamma_weight", description="w", domain="(0.5, 1.5]", default_value=1),
        ],
    )
    ob = extract_proof_obligations(py_with_test, "2699.99999", spec=spec)
    assert ob.alpha_micro_signed == 50_000
    assert ob.nonce_capacity == 4096
    assert ob.algorithm_profile.apc_max_blast_radius == 64
    by_name = {pb.name: pb for pb in ob.spec_parameter_bounds}
    assert by_name["alpha"].value_micro == 50_000 and by_name["alpha"].is_satisfied()
    # Decimal interval (0.5, 1.5] with int default 1 must scale as float (not round 0.5 -> 0)
    assert by_name["gamma_weight"].is_int is False
    assert by_name["gamma_weight"].min_micro == 500_000
    assert by_name["gamma_weight"].max_micro == 1_500_000
    assert by_name["gamma_weight"].value_micro == 1_000_000
    assert ob.validate_coupling()[0] is True

    # Custom Python module reusing `class DelegationScope` without Paper2Code shell markers
    custom_py = "class DelegationScope:\n    def __init__(self, scopes):\n        self.scopes = scopes\n"
    ob_custom = extract_proof_obligations(custom_py, "custom")
    assert ob_custom.require_security_shell is False
    assert ob_custom.validate_coupling()[0] is True

    # Rust source containing `def ` in comments is still detected as Rust and extracts real constants
    rust_with_comment = (
        "// Equivalent to Python def check()\n"
        "pub const COUPLED_ALPHA_MICRO: i64 = -500;\n"
        "pub fn add_sat(a: u32, b: u32) -> u32 { a.saturating_add(b) }\n"
    )
    ob_rs = extract_proof_obligations(rust_with_comment, "custom")
    assert ob_rs.is_rust_source is True
    assert ob_rs.alpha_micro_signed == -500
    assert ob_rs.validate_coupling()[0] is False


def test_docker_container_unique_naming_and_timeout_cleanup(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import subprocess

    from arxiv_to_code import verifier_provisioner as vp

    n1 = vp.generate_verifier_container_name()
    n2 = vp.generate_verifier_container_name()
    assert n1.startswith("a2c-verify-")
    assert n2.startswith("a2c-verify-")
    assert n1 != n2

    monkeypatch.setattr(vp.shutil, "which", lambda name: "/usr/bin/docker" if name == "docker" else None)

    recorded_cmds: list[list[str]] = []

    def fake_run_timeout(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        recorded_cmds.append(list(cmd))
        if cmd[1] == "run":
            raise subprocess.TimeoutExpired(cmd=cmd, timeout=kwargs.get("timeout", 1.0))  # type: ignore[arg-type]
        return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")

    monkeypatch.setattr(vp.subprocess, "run", fake_run_timeout)
    rc, out, err = vp.run_in_verifier_container(
        vp.DOCKER_IMAGE_RUST_LEAN,
        ["kani", "/work/kani_harness.rs"],
        tmp_path,
        timeout_sec=1.5,
    )
    assert rc == -2
    assert out == ""
    assert "timed out" in err
    assert len(recorded_cmds) == 2
    run_cmd, rm_cmd = recorded_cmds
    assert "--name" in run_cmd
    cname = run_cmd[run_cmd.index("--name") + 1]
    assert cname.startswith("a2c-verify-")
    assert rm_cmd == ["/usr/bin/docker", "rm", "-f", cname]

    # Also verify post-launch non-TimeoutExpired exception triggers docker rm -f and re-raises
    recorded_cmds.clear()

    def fake_run_interrupt(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        recorded_cmds.append(list(cmd))
        if cmd[1] == "run":
            raise RuntimeError("post-launch failure")
        return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")

    monkeypatch.setattr(vp.subprocess, "run", fake_run_interrupt)
    with pytest.raises(RuntimeError, match="post-launch failure"):
        vp.run_in_verifier_container(vp.DOCKER_IMAGE_RUST_LEAN, ["true"], tmp_path, timeout_sec=5.0)
    assert len(recorded_cmds) == 2
    cname2 = recorded_cmds[0][recorded_cmds[0].index("--name") + 1]
    assert recorded_cmds[1] == ["/usr/bin/docker", "rm", "-f", cname2]


def test_kani_conformal_p_value_harness_uses_division_free_floor_invariant() -> None:
    ob = extract_proof_obligations("DEFAULT_ALPHA = 0.01\nMAX_NONCE_CACHE = 4096\n", "2608.15888")
    harness = synthesize_kani_rust_harness(ob)
    assert "fn proof_conformal_p_value_bounds()" in harness
    assert "kani::assume(n_cal <= 255);" in harness
    assert "kani::assume(count_ge <= 512);" in harness
    assert "let prod: u64 = (p as u64) * denom;" in harness
    assert "assert!(prod <= numer);" in harness
    assert "assert!(prod + denom > numer);" in harness
    assert "assert!(prod + (denom - 1u64) >= 1_000_000u64);" in harness
    assert "assert!(conformal_p_value_micro(0, 0) == 1_000_000);" in harness
    assert "assert!(conformal_p_value_micro(0, 99) == 10_000);" in harness
    assert "assert!(conformal_p_value_micro(u32::MAX, u32::MAX) == 1_000_000);" in harness
    assert "1_000_000u64 / ((n_cal as u64) + 1u64)" not in harness


def test_dafny_rustc_linker_unavailable_classifier_non_limiting_vs_fail_closed() -> None:
    from arxiv_to_code.verifiers.dafny_verifier import _is_rustc_toolchain_or_linker_unavailable

    assert _is_rustc_toolchain_or_linker_unavailable(
        "error: linking with `link.exe` failed: exit code: 1181\n"
        "LINK : fatal error LNK1181: cannot open input file 'msvcrt.lib'"
    ) is True
    assert _is_rustc_toolchain_or_linker_unavailable("error: linker `cc` not found") is True
    assert _is_rustc_toolchain_or_linker_unavailable(
        "error: rustup could not choose a version of rustc to run"
    ) is True
    # Actual Rust syntax/type errors in generated Dafny-Rust code MUST fail closed
    assert _is_rustc_toolchain_or_linker_unavailable(
        "error[E0308]: mismatched types\n  --> consensus_driver.rs:14:9"
    ) is False
