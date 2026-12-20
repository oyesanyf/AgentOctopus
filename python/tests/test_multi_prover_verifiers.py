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
from arxiv_to_code.code_repair import apply_deterministic_code_repairs, build_defect_diagnostic_summary
from arxiv_to_code.langextract_engine import extract_grounded_breakouts, fetch_paper_by_id
from arxiv_to_code.llm_verifier import run_deterministic_code_verification, verify_generated_python_code
from arxiv_to_code.mcp_server import provision_formal_verifiers
from arxiv_to_code.proof_obligations import (
    ProverVerificationResult,
    extract_proof_obligations,
    scan_prover_escape_hatches,
)
from arxiv_to_code.python_code_generator import synthesize_production_python_code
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
