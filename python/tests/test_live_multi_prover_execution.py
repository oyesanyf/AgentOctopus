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

from arxiv_to_code.langextract_engine import extract_grounded_breakouts, fetch_paper_by_id
from arxiv_to_code.multi_prover_orchestrator import run_multi_ecosystem_verification
from arxiv_to_code.python_code_generator import synthesize_production_python_code
from arxiv_to_code.spec_extractor import extract_paper_specification
from arxiv_to_code.verifier_provisioner import detect_all_verifiers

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
    assert rep["passed"] is True, rep
    assert rep["backends"]["lean4"]["differential_conformance"]["passed"] is True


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
