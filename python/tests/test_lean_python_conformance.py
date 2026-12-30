"""
Differential Lean 4 <-> Python Conformance Tests (`tests/test_lean_python_conformance.py`).

Explicitly connects the companion Lean 4 specification (`DelegationMask`,
`recordNonceBounded`, `combineTaint`, `propagateTaint`) to the synthesized Python
implementation (`DelegationScope`, bounded nonce store) using `hypothesis` to
generate randomized inputs and comparing outputs 1-to-1 against `lake env lean --run`.
"""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from pathlib import Path
from typing import Any, List, Optional, Tuple

import pytest

from arxiv_to_code.formal_papers_verifier import verify_generated_code_with_formal_papers
from arxiv_to_code.langextract_engine import extract_grounded_breakouts, fetch_paper_by_id
from arxiv_to_code.lean_provisioner import build_lean_process_env, get_lean_versions
from arxiv_to_code.python_code_generator import synthesize_production_python_code

pytest.importorskip("hypothesis")
from hypothesis import given, settings, strategies as st  # noqa: E402

UNIVERSE_RES = ("r0", "r1", "r2", "r3")
UNIVERSE_ACT = ("a0", "a1", "a2", "a3")
UNIVERSE_DOM = ("d0", "d1", "d2")


def _mask_to_frozenset(mask: Optional[int], universe: Tuple[str, ...]) -> frozenset[str]:
    if mask is None:
        return frozenset(["*"])
    return frozenset(name for idx, name in enumerate(universe) if (mask >> idx) & 1)


def _lean_opt_nat(val: Optional[int]) -> str:
    return "none" if val is None else f"(some {val})"


def _load_2608_module(tmp_path: Path) -> Tuple[Any, str]:
    paper = fetch_paper_by_id("2608.15888")
    assert paper is not None
    exts, _ = extract_grounded_breakouts(paper)
    bundle = synthesize_production_python_code(paper, exts)
    code = bundle["production_python_code"]
    mod_file = tmp_path / "mod_2608.py"
    mod_file.write_text(code, encoding="utf-8")
    spec = importlib.util.spec_from_file_location("_diff_mod_2608", str(mod_file))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules["_diff_mod_2608"] = mod
    spec.loader.exec_module(mod)
    return mod, code


@pytest.mark.requires_lean
def test_differential_lean_python_delegation_and_nonce_conformance(tmp_path: Path) -> None:
    lean_info = get_lean_versions()
    if not lean_info["installed"]:
        pytest.skip("Lean 4 toolchain not installed; skipping differential Lean<->Python test")

    mod, code = _load_2608_module(tmp_path)
    spec_dir = tmp_path / "lean_spec"
    rep = verify_generated_code_with_formal_papers(
        source_code=code,
        arxiv_id="2608.15888",
        lean_spec_dir=spec_dir,
        run_lean_build=True,
    )
    if rep.get("wdac_blocked"):
        assert rep["status"] == "skipped_unverified"
        assert rep["passed"] is False
        assert rep["lean_kernel_verified"] is False
        pytest.skip("Lean 4 / leanchecker blocked by host WDAC policy")
    assert rep["passed"] is True, rep
    assert rep["status"] == "verified"
    assert rep["lean_kernel_verified"] is True
    lib_name = rep["companion_spec"]["lib_name"]

    # Collect 120 deterministic-seed Hypothesis cases for DelegationScope.meet/allows
    cases: List[dict] = []
    opt_r = st.one_of(st.none(), st.integers(min_value=0, max_value=15))
    opt_a = st.one_of(st.none(), st.integers(min_value=0, max_value=15))
    opt_d = st.one_of(st.none(), st.integers(min_value=0, max_value=7))
    prohib = st.integers(min_value=0, max_value=7)

    @settings(max_examples=120, database=None, derandomize=True, deadline=None)
    @given(
        pr=opt_r, pa=opt_a, pd=opt_d, pp=prohib,
        cr=opt_r, ca=opt_a, cd=opt_d, cp=prohib,
        qr=st.integers(0, 3), qa=st.integers(0, 3), qd=st.integers(0, 2),
    )
    def _collect(pr, pa, pd, pp, cr, ca, cd, cp, qr, qa, qd):
        cases.append(dict(pr=pr, pa=pa, pd=pd, pp=pp, cr=cr, ca=ca, cd=cd, cp=cp, qr=qr, qa=qa, qd=qd))

    _collect()
    assert len(cases) == 120

    # Collect 40 bounded nonce sequences
    nonce_seqs: List[Tuple[int, List[str]]] = []

    @settings(max_examples=40, database=None, derandomize=True, deadline=None)
    @given(
        cap=st.integers(min_value=1, max_value=5),
        seq=st.lists(st.sampled_from(["n0", "n1", "n2", "n3", "n4", "n5"]), min_size=1, max_size=10),
    )
    def _collect_nonces(cap, seq):
        nonce_seqs.append((cap, seq))

    _collect_nonces()

    # Build executable Lean driver
    DS = mod.DelegationScope
    Eng = mod.ArxivAlgorithmEngine_2608_15888
    lean_lines = [
        f"import {lib_name}.Spec",
        f"open {lib_name}",
        "def runNonceSeq (cap : Nat) (seq : List String) : List Bool :=",
        "  let rec go (seen : List String) : List String → List Bool",
        "    | [] => []",
        "    | n :: ns =>",
        "      match recordNonceBounded cap seen n with",
        "      | none => false :: go seen ns",
        "      | some seen' => true :: go seen' ns",
        "  go [] seq",
        "def main : IO Unit := do",
    ]
    py_scope_results: List[Tuple[bool, bool, bool]] = []
    for c in cases:
        p_scope = DS(_mask_to_frozenset(c["pr"], UNIVERSE_RES), _mask_to_frozenset(c["pa"], UNIVERSE_ACT), _mask_to_frozenset(c["pd"], UNIVERSE_DOM))
        c_scope = DS(_mask_to_frozenset(c["cr"], UNIVERSE_RES), _mask_to_frozenset(c["ca"], UNIVERSE_ACT), _mask_to_frozenset(c["cd"], UNIVERSE_DOM))
        m_scope = p_scope.meet(c_scope)
        r_s, a_s, d_s = UNIVERSE_RES[c["qr"]], UNIVERSE_ACT[c["qa"]], UNIVERSE_DOM[c["qd"]]
        py_scope_results.append((
            p_scope.allows(r_s, a_s, d_s),
            c_scope.allows(r_s, a_s, d_s),
            m_scope.allows(r_s, a_s, d_s),
        ))
        lean_lines.append(
            f"  let p : DelegationMask := {{ resources := {_lean_opt_nat(c['pr'])}, actions := {_lean_opt_nat(c['pa'])}, "
            f"domains := {_lean_opt_nat(c['pd'])}, prohibitedCompositions := {c['pp']}, prohibitedSequences := 0 }}"
        )
        lean_lines.append(
            f"  let ch : DelegationMask := {{ resources := {_lean_opt_nat(c['cr'])}, actions := {_lean_opt_nat(c['ca'])}, "
            f"domains := {_lean_opt_nat(c['cd'])}, prohibitedCompositions := {c['cp']}, prohibitedSequences := 0 }}"
        )
        lean_lines.append(
            f"  IO.println s!\"S:{{p.allows {c['qr']} {c['qa']} {c['qd']}}},{{ch.allows {c['qr']} {c['qa']} {c['qd']}}},{{(DelegationMask.meet p ch).allows {c['qr']} {c['qa']} {c['qd']}}}\""
        )

    py_nonce_results: List[List[bool]] = []
    for cap, seq in nonce_seqs:
        eng = Eng(
            signing_key=b"diff-key-32-bytes-strict!!!!!!!!",
            allowed_actions=["read_public"],
            allowed_resources=["r0"],
            allowed_domains=["d0"],
            max_sessions=16,
            max_history_per_session=32,
            max_nonces=cap,
        )
        trace: List[bool] = []
        for n in seq:
            seal = eng.issue_envelope_seal("a", "s", "read_public", resource="r0", domain="d0", payload_corpus="ok", approval_nonce=n)
            v = eng.evaluate_action("a", "s", "read_public", "ok", seal, resource="r0", domain="d0", approval_nonce=n)
            trace.append(bool(v.allowed))
        py_nonce_results.append(trace)
        seq_lit = "[" + ", ".join(json.dumps(x) for x in seq) + "]"
        lean_lines.append(f"  IO.println (\"N:\" ++ toString (runNonceSeq {cap} {seq_lit}))")

    driver_file = tmp_path / "DiffDriver.lean"
    driver_file.write_text("\n".join(lean_lines) + "\n", encoding="utf-8")
    env = build_lean_process_env()
    proc = subprocess.run(
        [lean_info["binaries"]["lake"] or "lake", "env", lean_info["binaries"]["lean"] or "lean", "--run", str(driver_file)],
        cwd=str(spec_dir),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
    )
    assert proc.returncode == 0, f"Lean diff driver failed:\n{proc.stdout}\n{proc.stderr}"

    s_lines = [ln[2:] for ln in proc.stdout.splitlines() if ln.startswith("S:")]
    n_lines = [ln[2:] for ln in proc.stdout.splitlines() if ln.startswith("N:")]
    assert len(s_lines) == len(py_scope_results)
    assert len(n_lines) == len(py_nonce_results)

    for idx, (lean_s, py_t) in enumerate(zip(s_lines, py_scope_results, strict=True)):
        parts = tuple(tok == "true" for tok in lean_s.split(","))
        assert parts == py_t, f"Scope mismatch at case {idx} ({cases[idx]}): lean={parts} py={py_t}"

    for idx, (lean_n, py_l) in enumerate(zip(n_lines, py_nonce_results, strict=True)):
        inner = lean_n.strip().strip("[]").strip()
        lean_list = [tok.strip() == "true" for tok in inner.split(",")] if inner else []
        assert lean_list == py_l, f"Nonce mismatch at seq {idx} ({nonce_seqs[idx]}): lean={lean_list} py={py_l}"


@pytest.mark.requires_lean
def test_differential_lean_python_rlvr_reward_conformance(tmp_path: Path) -> None:
    """Differential test linking `NextGenRLInvariants.computeCodeReward100` to `rlvr_dapo_grpo.compute_verifiable_code_reward`."""
    lean_info = get_lean_versions()
    if not lean_info["installed"]:
        pytest.skip("Lean 4 toolchain not installed; skipping RLVR differential Lean<->Python test")

    from arxiv_to_code.models import CandidateScoreMetrics, DiscoveryTreeNode
    from arxiv_to_code.rlvr_dapo_grpo import DAPOConfig, compute_verifiable_code_reward

    formal_dir = Path(__file__).resolve().parents[1] / "formal" / "lean4"
    cases: List[dict] = []

    @settings(max_examples=80, database=None, derandomize=True, deadline=None)
    @given(
        has_error=st.booleans(),
        tp=st.integers(min_value=0, max_value=12),
        tt=st.integers(min_value=0, max_value=10),
        fit_bonus_100=st.integers(min_value=-40, max_value=100),
        speed_bonus_100=st.integers(min_value=0, max_value=40),
    )
    def _collect(has_error: bool, tp: int, tt: int, fit_bonus_100: int, speed_bonus_100: int) -> None:
        cases.append(dict(has_error=has_error, tp=tp, tt=tt, fb=fit_bonus_100, sb=speed_bonus_100))

    _collect()
    cfg = DAPOConfig()
    lean_lines = [
        "import NextGenRLInvariants",
        "open ArxivToCode.NextGenRL",
        "def main : IO Unit := do",
    ]
    py_rewards_100: List[float] = []
    for idx, c in enumerate(cases):
        seed_fit = 50.0
        # Python: fit_bonus = fit_delta / 25.0 -> fit_bonus_100 = fit_delta * 4
        cand_fit = seed_fit + (c["fb"] / 4.0)
        # Python: speed_bonus = speed_score / 400.0 -> speed_bonus_100 = speed_score / 4
        speed_score = float(c["sb"] * 4)
        node = DiscoveryTreeNode(
            node_id=f"n{idx}",
            parent_id="n0",
            depth=1,
            source_code="x: int = 1\n",
            evolve_block_code="x: int = 1",
            operator="op",
            operator_family="micro",
            ast_fingerprint="fp",
            metrics=CandidateScoreMetrics(
                candidate_id=f"n{idx}",
                total_fitness=cand_fit,
                correctness_score=45.0,
                speed_score=speed_score,
                memory_score=10.0,
                invariant_score=10.0,
                execution_time_us=5.0,
                peak_memory_kib=2.0,
                tests_passed=c["tp"],
                tests_total=c["tt"],
                error="err" if c["has_error"] else None,
            ),
        )
        rw, quar, _ = compute_verifiable_code_reward(node, seed_fitness=seed_fit, config=cfg)
        assert quar is False
        py_rewards_100.append(rw * 100.0)
        he_lit = "true" if c["has_error"] else "false"
        fb_lit = f"({c['fb']})" if c["fb"] < 0 else str(c["fb"])
        lean_lines.append(
            f"  IO.println (\"R:\" ++ toString (computeCodeReward100 "
            f"{{ astSafe := true, structuralOk := true, hasError := {he_lit}, "
            f"testsPassed := {c['tp']}, testsTotal := {c['tt']}, "
            f"fitBonus100 := {fb_lit}, speedBonus100 := {c['sb']}, overlongPen100 := 0 }}))"
        )

    driver = tmp_path / "RlvrDiff.lean"
    driver.write_text("\n".join(lean_lines) + "\n", encoding="utf-8")
    env = build_lean_process_env()
    proc = subprocess.run(
        [lean_info["binaries"]["lake"] or "lake", "env", lean_info["binaries"]["lean"] or "lean", "--run", str(driver)],
        cwd=str(formal_dir),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
    )
    assert proc.returncode == 0, f"RLVR Lean diff driver failed:\n{proc.stdout}\n{proc.stderr}"
    r_lines = [int(ln[2:].strip()) for ln in proc.stdout.splitlines() if ln.startswith("R:")]
    assert len(r_lines) == len(py_rewards_100)
    for idx, (lean_r, py_r) in enumerate(zip(r_lines, py_rewards_100, strict=True)):
        # Allow <= 1.0 unit (0.01 reward) integer-division truncation difference on partial pass_ratio
        assert abs(py_r - float(lean_r)) <= 1.0 + 1e-4, (
            f"RLVR reward mismatch at case {idx} ({cases[idx]}): lean={lean_r}, py*100={py_r}"
        )
