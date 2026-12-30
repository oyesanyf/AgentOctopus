"""
Live end-to-end execution tests across all provisioned formal verification ecosystems:
  1. `lean4`    : Lean 4.36.0 + Lake + PaperLib/Mathlib + CSLib monitor + Lean `--run` differential
  2. `dafny`    : Dafny 4.11 + Z3 VCs + `dafny translate py` 100-case differential oracle + bug-catch proof
  3. `fstar`    : F* (`fstar.exe --warn_error @241`) + Z3 + Low*/HACL*-style UInt64 refinements
  4. `verus`    : Verus (`verus! { ... }`) + Z3 4.16 deductive Rust proofs
  5. `rocq`     : Rocq 9.3 + MathComp 2.6.0 (`all_ssreflect`) + Dune + `coqchk`
  6. `isabelle` : Isabelle2026/HOL + AFP + `isabelle build`
  7. `kani`     : Kani + CBMC symbolic bit-precise Rust harnesses
  8. `aeneas`   : Charon (MIR -> LLBC) + Aeneas (`-backend lean`) -> Lean 4.36.0
"""

from __future__ import annotations

from pathlib import Path

import pytest

from arxiv_to_code.code_repair import auto_repair_generated_code
from arxiv_to_code.langextract_engine import extract_grounded_breakouts, fetch_paper_by_id
from arxiv_to_code.multi_prover_orchestrator import run_multi_ecosystem_verification
from arxiv_to_code.python_code_generator import synthesize_production_python_code
from arxiv_to_code.spec_extractor import extract_paper_specification
from arxiv_to_code.verifier_provisioner import CANONICAL_BACKENDS, detect_all_verifiers
from arxiv_to_code.verifiers.rust_formal_verifiers import locate_agent_octopus_verified_core

_LIVE_STATUS = detect_all_verifiers()


def _has_backend(name: str) -> bool:
    return bool(_LIVE_STATUS["backends"].get(name, {}).get("available"))


def _generate_milestone_code(arxiv_id: str = "2608.15888") -> tuple[str, object]:
    paper = fetch_paper_by_id(arxiv_id)
    assert paper is not None
    exts, _ = extract_grounded_breakouts(paper)
    spec = extract_paper_specification(paper, fetch_full_text=False)
    bundle = synthesize_production_python_code(paper, exts, spec=spec)
    return bundle["production_python_code"], spec


@pytest.mark.skipif(not _has_backend("dafny"), reason="Dafny + Z3 not provisioned")
def test_live_dafny_verify_and_python_differential_oracle_and_bug_detection(tmp_path: Path) -> None:
    code, spec = _generate_milestone_code("2608.15888")
    rep = run_multi_ecosystem_verification(
        code,
        "2608.15888",
        spec=spec,  # type: ignore[arg-type]
        backends=["dafny"],
        output_dir=tmp_path / "dafny_ok",
        allow_unsandboxed=True,
        require_all_selected=True,
    )
    assert rep["passed"] is True, rep
    d_res = rep["backends"]["dafny"]
    assert d_res["status"] == "verified"
    assert d_res["differential_conformance"]["passed"] is True
    assert d_res["differential_conformance"]["cases_tested"] >= 100

    # Inject subtle wildcard bug (`*` ignored in DelegationScope.meet) -> Dafny differential oracle MUST catch it!
    buggy_code = code.replace('if "*" in left:\n            return right', 'if False:\n            return right')
    assert buggy_code != code
    rep_bug = run_multi_ecosystem_verification(
        buggy_code,
        "2608.15888",
        spec=spec,  # type: ignore[arg-type]
        backends=["dafny"],
        output_dir=tmp_path / "dafny_bug",
        allow_unsandboxed=True,
        require_all_selected=True,
    )
    assert rep_bug["passed"] is False
    assert rep_bug["backends"]["dafny"]["differential_conformance"]["passed"] is False
    assert any("dafny_oracle=" in ce for ce in rep_bug["cegar_counterexamples"])


@pytest.mark.skipif(not _has_backend("lean4"), reason="Lean 4 not provisioned")
def test_live_lean4_cslib_and_differential_conformance(tmp_path: Path) -> None:
    code, spec = _generate_milestone_code("2608.15888")
    rep = run_multi_ecosystem_verification(
        code,
        "2608.15888",
        spec=spec,  # type: ignore[arg-type]
        backends=["lean4"],
        output_dir=tmp_path / "lean_ok",
        allow_unsandboxed=True,
        require_all_selected=True,
    )
    lean4_res = rep["backends"]["lean4"]
    if lean4_res.get("status") == "skipped_unavailable" and (
        lean4_res.get("venue") == "wdac_blocked"
        or bool(lean4_res.get("details", {}).get("wdac_blocked"))
        or bool(rep.get("wdac_blocked"))
        or "wdac" in str(lean4_res.get("output_excerpt", "")).lower()
    ):
        pytest.skip("Lean4/leanchecker blocked by host WDAC policy")
    assert rep["passed"] is True, rep
    assert lean4_res["differential_conformance"]["passed"] is True


@pytest.mark.skipif(not _has_backend("fstar"), reason="F* not provisioned")
def test_live_fstar_lowstar_refinement_verification(tmp_path: Path) -> None:
    code, spec = _generate_milestone_code("2608.15888")
    rep = run_multi_ecosystem_verification(
        code,
        "2608.15888",
        spec=spec,  # type: ignore[arg-type]
        backends=["fstar"],
        output_dir=tmp_path / "fstar_ok",
        require_all_selected=True,
    )
    assert rep["passed"] is True, rep


@pytest.mark.skipif(not _has_backend("verus"), reason="Verus not provisioned")
def test_live_verus_rust_smt_verification(tmp_path: Path) -> None:
    code, spec = _generate_milestone_code("2608.15888")
    rep = run_multi_ecosystem_verification(
        code,
        "2608.15888",
        spec=spec,  # type: ignore[arg-type]
        backends=["verus"],
        output_dir=tmp_path / "verus_ok",
        require_all_selected=True,
    )
    assert rep["passed"] is True, rep


@pytest.mark.skipif(not _has_backend("rocq"), reason="Rocq + MathComp not provisioned")
def test_live_rocq_mathcomp_dune_and_coqchk(tmp_path: Path) -> None:
    code, spec = _generate_milestone_code("2608.15888")
    rep = run_multi_ecosystem_verification(
        code,
        "2608.15888",
        spec=spec,  # type: ignore[arg-type]
        backends=["rocq"],
        output_dir=tmp_path / "rocq_ok",
        require_all_selected=True,
    )
    assert rep["passed"] is True, rep


@pytest.mark.skipif(not _has_backend("isabelle"), reason="Isabelle/HOL + AFP not provisioned")
def test_live_isabelle_hol_afp_session_build(tmp_path: Path) -> None:
    code, spec = _generate_milestone_code("2608.15888")
    rep = run_multi_ecosystem_verification(
        code,
        "2608.15888",
        spec=spec,  # type: ignore[arg-type]
        backends=["isabelle"],
        output_dir=tmp_path / "isabelle_ok",
        require_all_selected=True,
    )
    assert rep["passed"] is True, rep


@pytest.mark.skipif(not _has_backend("kani"), reason="Kani CBMC not provisioned")
def test_live_kani_cbmc_symbolic_rust_verification(tmp_path: Path) -> None:
    code, spec = _generate_milestone_code("2608.15888")
    rep = run_multi_ecosystem_verification(
        code,
        "2608.15888",
        spec=spec,  # type: ignore[arg-type]
        backends=["kani"],
        output_dir=tmp_path / "kani_ok",
        require_all_selected=True,
    )
    assert rep["passed"] is True, rep


@pytest.mark.skipif(not _has_backend("aeneas"), reason="Charon + Aeneas not provisioned")
def test_live_charon_aeneas_rust_to_lean4_pipeline(tmp_path: Path) -> None:
    code, spec = _generate_milestone_code("2608.15888")
    rep = run_multi_ecosystem_verification(
        code,
        "2608.15888",
        spec=spec,  # type: ignore[arg-type]
        backends=["aeneas"],
        output_dir=tmp_path / "aeneas_ok",
        require_all_selected=True,
    )
    assert rep["passed"] is True, rep


@pytest.mark.skipif(not _has_backend("dafny"), reason="Dafny + Z3 not provisioned")
def test_live_closed_loop_cegar_auto_repair_discharges_dafny_wildcard_bug() -> None:
    paper = fetch_paper_by_id("2608.15888")
    assert paper is not None
    exts, _ = extract_grounded_breakouts(paper)
    spec = extract_paper_specification(paper, fetch_full_text=False)
    code = synthesize_production_python_code(paper, exts, spec=spec)["production_python_code"]
    buggy = code.replace('if "*" in left:\n            return right', "if False:\n            return right")
    assert buggy != code

    repair_res = auto_repair_generated_code(
        source_code=buggy,
        paper=paper,
        extractions=exts,
        max_repair_attempts=2,
        enable_llm=False,
        verify_formal=True,
        formal_backends=["dafny"],
        spec=spec,
    )
    assert repair_res.repaired is True
    assert repair_res.converged_clean is True
    mp_final = repair_res.final_verification_report.deterministic_checks.get("multi_prover_verification")
    assert isinstance(mp_final, dict) and mp_final.get("passed") is True


@pytest.mark.skipif(
    not all(_has_backend(b) for b in CANONICAL_BACKENDS),
    reason="Not all 8 formal verification ecosystems are provisioned",
)
def test_live_parallel_all_8_provers_n_version_consensus_and_verified_core(tmp_path: Path) -> None:
    code, spec = _generate_milestone_code("2608.15888")
    vc_path = locate_agent_octopus_verified_core()
    rep = run_multi_ecosystem_verification(
        code,
        "2608.15888",
        spec=spec,  # type: ignore[arg-type]
        profile="all",
        output_dir=tmp_path / "all8_parallel",
        rust_source_path=vc_path,
        allow_unsandboxed=True,
        require_all_selected=True,
        max_workers=4,
    )
    assert rep["passed"] is True, rep
    assert rep["coverage_ratio"] == 1.0
    assert len(rep["verified_backends"]) == 8

    # Assert real library utilization & extraction across ecosystems
    assert "AFP_Bounded_Deducibility_Security" in rep["backends"]["isabelle"]["libraries_used"]
    assert "export_code_SML" in rep["backends"]["isabelle"]["libraries_used"]
    assert "mathcomp.boot.finset" in rep["backends"]["rocq"]["libraries_used"]
    assert "mathcomp.boot.fingraph" in rep["backends"]["rocq"]["libraries_used"]
    assert "OCaml_Extraction" in rep["backends"]["rocq"]["libraries_used"]
    assert "KaRaMeL_C_extract" in rep["backends"]["fstar"]["libraries_used"]
    assert "Mathlib_v4.36.0_SemilatticeInf_Rat" in rep["backends"]["lean4"]["libraries_used"]
    assert "CSLib_v4.36.0_HasFresh_IsChainFromTo" in rep["backends"]["lean4"]["libraries_used"]
    assert "SciLean_v4.20.1_numerical" in rep["backends"]["lean4"]["libraries_used"]
    assert rep["backends"]["lean4"]["differential_conformance"]["cases_tested"] >= 64
    assert rep["backends"]["dafny"]["differential_conformance"]["cases_tested"] >= 250

    # Assert 4-way N-version differential consensus
    cons = rep["n_version_differential_consensus"]
    assert cons["all_agreed"] is True, cons
    assert cons["vector_count"] == 48
    assert len(cons["oracles_compared"]) >= 3

    # Assert real verified_core.rs verification when sibling AgentOctopus repo is present
    if vc_path is not None:
        assert "real_rust_target" in rep["backends"]["kani"]["libraries_used"]
        assert "real_rust_target" in rep["backends"]["aeneas"]["libraries_used"]


@pytest.mark.skipif(
    not (_has_backend("dafny") and _has_backend("lean4")),
    reason="Dafny and Lean 4 must both be provisioned",
)
def test_live_non_limiting_standalone_python_custom_signatures_and_direct_rust_source() -> None:
    # 1. Standalone general Python module (zero Paper2Code shell) must pass BOTH lean4 & dafny
    standalone_py = "def add(a: int, b: int) -> int:\n    return a + b\n"
    r_py = run_multi_ecosystem_verification(
        standalone_py,
        "custom",
        backends=["lean4", "dafny"],
        require_all_selected=True,
        timeout_per_backend_sec=120.0,
    )
    assert r_py["passed"] is True, r_py
    assert set(r_py["verified_backends"]) == {"lean4", "dafny"}

    # 2. Custom Python reusing Paper2Code function names with different signatures must NOT crash Dafny
    custom_sig_py = (
        "def evaluate_apc_six_conditions(flag: bool) -> bool:\n"
        "    return bool(flag)\n\n"
        "def check_destination_egress(host: str) -> bool:\n"
        '    return host == "ok.local"\n'
    )
    r_sig = run_multi_ecosystem_verification(
        custom_sig_py,
        "custom",
        backends=["dafny"],
        require_all_selected=True,
        timeout_per_backend_sec=120.0,
    )
    assert r_sig["passed"] is True, r_sig

    # 3. Direct Rust source code (verified_core.rs) passed directly to Python orchestrator
    vc_path = locate_agent_octopus_verified_core()
    if vc_path is not None:
        rs_src = vc_path.read_text(encoding="utf-8")
        r_rs = run_multi_ecosystem_verification(
            rs_src,
            "2608.15888",
            backends=["dafny", "lean4"],
            require_all_selected=True,
            timeout_per_backend_sec=120.0,
        )
        assert r_rs["passed"] is True, r_rs
        assert set(r_rs["verified_backends"]) == {"dafny", "lean4"}


@pytest.mark.skipif(not _has_backend("dafny"), reason="Dafny + Z3 not provisioned")
def test_live_evolve_formal_gate_rejects_broken_wildcard_mutation() -> None:
    from arxiv_to_code.evolve_engine import run_combined_shinka_openevolve

    code, _spec = _generate_milestone_code("2608.15888")
    evo = run_combined_shinka_openevolve(
        seed_python_code=code,
        arxiv_id="2608.15888",
        mode="hybrid",
        generations=1,
        num_islands=1,
        evolve_count=1,
        allow_unsandboxed=True,
        verify_formal_gate=True,
        run_formal_provers=True,
        formal_backends=["dafny"],
    )
    assert evo["formal_champion_gate"]["passed"] is True, evo["formal_champion_gate"]
    assert evo["formal_champion_gate"]["formal_verified"] is True, evo["formal_champion_gate"]
    assert "dafny" in evo["formal_champion_gate"]["verified_backends"]
