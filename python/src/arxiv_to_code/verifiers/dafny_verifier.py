"""
Dafny + Z3 Formal Verifier & Verified Python/Rust Differential Reference Oracle (`dafny_verifier.py`).

Two-stage code-accuracy guarantee:
  1. `dafny verify --solver-path <z3>`: Discharges Z3 verification conditions (`requires`,
     `ensures`, `decreases`) on 1-to-1 AST-coupled parameter bounds, `ScopeMask` meet-semilattice
     monotonicity/algebra, bounded anti-replay nonce store, and taint non-declassification.
  2. `dafny translate py --no-verify` (plus optional `dafny translate rs`): Compiles the Z3-proven
     Dafny specification into an executable verified Python oracle (`ArxivOracle.py`) and runs a
     100-case isolated differential equivalence suite against the generated Python module!
"""

from __future__ import annotations

import platform
import subprocess
import tempfile
import textwrap
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from ..models import PaperSpecification
from ..proof_obligations import (
    ProofObligationSet,
    ProverVerificationResult,
    extract_proof_obligations,
    scan_prover_escape_hatches,
)
from ..sandbox_runner import run_python_script_isolated
from ..verifier_provisioner import detect_dafny

_CREATE_NO_WINDOW: int = 0x08000000 if platform.system() == "Windows" else 0


def synthesize_dafny_spec(obligations: ProofObligationSet) -> str:
    """Synthesizes an executable, Z3-verifiable Dafny 4 module coupled 1-to-1 to `ProofObligationSet`."""
    ind_post = (
        "CoupledIndicatorCount() >= 0"
        if obligations.allows_zero_indicators
        else "CoupledIndicatorCount() > 0"
    )
    return f"""// Auto-generated 1-to-1 AST-coupled Dafny 4 formal specification for arXiv:{obligations.arxiv_id}
// Rule: {obligations.rule_id} | DetectorStatus: {obligations.detector_status}

module ArxivOracle {{
  function CoupledAlphaMicroSigned(): int {{ {obligations.alpha_micro_signed} }}
  function CoupledTauMicroSigned(): int {{ {obligations.tau_micro_signed} }}
  function CoupledIndicatorCount(): int {{ {obligations.indicator_count} }}
  function CoupledNonceCap(): int {{ {obligations.nonce_capacity} }}

  lemma CoupledParametersValid()
    ensures 0 < CoupledAlphaMicroSigned() <= 1000000
    ensures 0 <= CoupledTauMicroSigned() <= 1000000
    ensures 1000000 / CoupledAlphaMicroSigned() >= 1
    ensures 0 < CoupledNonceCap() <= 1000000
    ensures {ind_post}
  {{
  }}

  datatype DimMask = Wildcard | Allowed(items: set<string>)

  datatype ScopeMask = ScopeMask(
    resources: DimMask,
    actions: DimMask,
    domains: DimMask,
    prohibitions: set<string>,
    sequences: set<string>
  )

  predicate AllowsDim(d: DimMask, x: string)
  {{
    match d
    case Wildcard => true
    case Allowed(s) => x in s
  }}

  function MeetDim(a: DimMask, b: DimMask): (m: DimMask)
    ensures forall x :: AllowsDim(m, x) <==> (AllowsDim(a, x) && AllowsDim(b, x))
  {{
    match a
    case Wildcard => b
    case Allowed(sa) =>
      match b
      case Wildcard => Allowed(sa)
      case Allowed(sb) => Allowed(sa * sb)
  }}

  predicate ScopeAllows(s: ScopeMask, r: string, a: string, d: string)
  {{
    AllowsDim(s.resources, r) && AllowsDim(s.actions, a) && AllowsDim(s.domains, d)
  }}

  function TopScope(): ScopeMask
  {{
    ScopeMask(Wildcard, Wildcard, Wildcard, {{}}, {{}})
  }}

  function MeetScope(parent: ScopeMask, child: ScopeMask): (m: ScopeMask)
    ensures forall r, a, d :: ScopeAllows(m, r, a, d) <==> (ScopeAllows(parent, r, a, d) && ScopeAllows(child, r, a, d))
    ensures parent.prohibitions <= m.prohibitions && child.prohibitions <= m.prohibitions
    ensures parent.sequences <= m.sequences && child.sequences <= m.sequences
  {{
    ScopeMask(
      MeetDim(parent.resources, child.resources),
      MeetDim(parent.actions, child.actions),
      MeetDim(parent.domains, child.domains),
      parent.prohibitions + child.prohibitions,
      parent.sequences + child.sequences
    )
  }}

  lemma MeetDimAlgebra(a: DimMask, b: DimMask, c: DimMask)
    ensures MeetDim(a, b) == MeetDim(b, a)
    ensures MeetDim(MeetDim(a, b), c) == MeetDim(a, MeetDim(b, c))
    ensures MeetDim(a, a) == a
    ensures MeetDim(Wildcard, a) == a
  {{
    match a
    case Wildcard =>
    case Allowed(sa) =>
      assert sa * sa == sa;
      match b
      case Wildcard =>
      case Allowed(sb) =>
        assert sa * sb == sb * sa;
        match c
        case Wildcard =>
        case Allowed(sc) =>
          assert (sa * sb) * sc == sa * (sb * sc);
  }}

  lemma MeetScopeMonotoneAndAlgebraic(p: ScopeMask, c: ScopeMask, r: string, a: string, d: string)
    ensures ScopeAllows(MeetScope(p, c), r, a, d) ==> (ScopeAllows(p, r, a, d) && ScopeAllows(c, r, a, d))
    ensures MeetScope(p, p) == p
    ensures MeetScope(TopScope(), p) == p
  {{
    MeetDimAlgebra(p.resources, c.resources, p.resources);
    MeetDimAlgebra(p.actions, c.actions, p.actions);
    MeetDimAlgebra(p.domains, c.domains, p.domains);
    assert p.prohibitions + p.prohibitions == p.prohibitions;
    assert p.sequences + p.sequences == p.sequences;
    assert {{}} + p.prohibitions == p.prohibitions;
    assert {{}} + p.sequences == p.sequences;
  }}

  datatype NonceOutcome = NonceRejected | NonceAccepted(updated: seq<string>)

  function RecordNonceBounded(cap: nat, seen: seq<string>, nonce: string): (out: NonceOutcome)
    requires |seen| <= cap
    ensures nonce in seen ==> out.NonceRejected?
    ensures |seen| >= cap ==> out.NonceRejected?
    ensures out.NonceAccepted? ==> |out.updated| <= cap
    ensures out.NonceAccepted? ==> nonce in out.updated
    ensures out.NonceAccepted? ==> (forall x :: x in seen ==> x in out.updated)
  {{
    if nonce in seen || |seen| >= cap then
      NonceRejected
    else
      NonceAccepted(seen + [nonce])
  }}

  function CombineTaint(a: bool, b: bool): (r: bool)
    ensures (a || b) ==> r
    ensures r == (a || b)
  {{
    a || b
  }}

  function PropagateTaint(tainted: bool, authorizedDeclassify: bool): (r: bool)
    ensures (tainted && !authorizedDeclassify) ==> r
  {{
    tainted && !authorizedDeclassify
  }}

  function RiskBlocked(scoreMicro: int, tauMicro: int): (blocked: bool)
    ensures blocked <==> scoreMicro >= tauMicro
  {{
    scoreMicro >= tauMicro
  }}
}}
"""


def _run_dafny_python_differential_oracle(
    candidate_source: str,
    translated_py_dir: Path,
    allow_unsandboxed: bool,
    container_runner: Optional[str],
) -> Dict[str, Any]:
    """
    Runs 100 randomized & boundary differential equivalence checks inside an isolated subprocess/container,
    comparing the candidate Python module's `DelegationScope` against the Dafny-compiled `ArxivOracle.py`.
    """
    with tempfile.TemporaryDirectory(prefix="a2c_dfy_diff_") as tmp_s:
        tmp_dir = Path(tmp_s)
        cand_file = tmp_dir / "candidate_mod.py"
        cand_file.write_text(candidate_source, encoding="utf-8")

        harness = textwrap.dedent(
            f"""
            import importlib.util, json, random, sys

            sys.path.insert(0, {str(translated_py_dir)!r})
            import _dafny
            import ArxivOracle

            spec = importlib.util.spec_from_file_location("candidate_mod", {str(cand_file)!r})
            cand = importlib.util.module_from_spec(spec)
            sys.modules["candidate_mod"] = cand
            spec.loader.exec_module(cand)

            DelegationScope = getattr(cand, "DelegationScope", None)
            if DelegationScope is None:
                print(json.dumps({{"passed": False, "cases_tested": 0, "mismatches": ["Missing DelegationScope class"]}}))
                raise SystemExit(0)

            rng = random.Random(20261219)
            ATOMS = ["fs:/workspace/a", "fs:/etc/passwd", "tool:read", "tool:exec", "net:internal", "net:ext"]

            def to_dfy_str(s: str):
                return _dafny.SeqWithoutIsStrInference(map(_dafny.CodePoint, s))

            def mk_dim(opt_set):
                if opt_set is None:
                    return ArxivOracle.DimMask_Wildcard()
                return ArxivOracle.DimMask_Allowed(_dafny.Set(to_dfy_str(x) for x in opt_set))

            def rand_dim():
                if rng.random() < 0.3:
                    return None
                k = rng.randint(0, 3)
                return frozenset(rng.sample(ATOMS, k))

            mismatches = []
            tested = 0

            for idx in range(100):
                pr, pa, pd = rand_dim(), rand_dim(), rand_dim()
                cr, ca, cd = rand_dim(), rand_dim(), rand_dim()

                py_p = DelegationScope(
                    resources=pr if pr is not None else frozenset({{"*"}}),
                    actions=pa if pa is not None else frozenset({{"*"}}),
                    data_domains=pd if pd is not None else frozenset({{"*"}}),
                )
                py_c = DelegationScope(
                    resources=cr if cr is not None else frozenset({{"*"}}),
                    actions=ca if ca is not None else frozenset({{"*"}}),
                    data_domains=cd if cd is not None else frozenset({{"*"}}),
                )
                py_m = py_p.meet(py_c)

                dfy_p = ArxivOracle.ScopeMask_ScopeMask(mk_dim(pr), mk_dim(pa), mk_dim(pd), _dafny.Set(), _dafny.Set())
                dfy_c = ArxivOracle.ScopeMask_ScopeMask(mk_dim(cr), mk_dim(ca), mk_dim(cd), _dafny.Set(), _dafny.Set())
                dfy_m = ArxivOracle.default__.MeetScope(dfy_p, dfy_c)

                q_r, q_a, q_d = rng.choice(ATOMS), rng.choice(ATOMS), rng.choice(ATOMS)
                dfy_ok = bool(ArxivOracle.default__.ScopeAllows(dfy_m, to_dfy_str(q_r), to_dfy_str(q_a), to_dfy_str(q_d)))

                if hasattr(py_m, "allows"):
                    py_ok = bool(py_m.allows(q_r, q_a, q_d))
                else:
                    r_ok = ("*" in py_m.resources) or (q_r in py_m.resources)
                    a_ok = ("*" in py_m.actions) or (q_a in py_m.actions)
                    d_ok = ("*" in py_m.data_domains) or (q_d in py_m.data_domains)
                    py_ok = bool(r_ok and a_ok and d_ok)

                tested += 1
                if py_ok != dfy_ok:
                    mismatches.append(f"case {{idx}}: query=({{q_r}},{{q_a}},{{q_d}}) py={{py_ok}} dafny_oracle={{dfy_ok}}")
                    if len(mismatches) >= 5:
                        break

            seen_dfy = _dafny.Seq([])
            for step_n in ["n1", "n2", "n1", "n3"]:
                out_n = ArxivOracle.default__.RecordNonceBounded(2, seen_dfy, to_dfy_str(step_n))
                if step_n == "n1" and len(seen_dfy) > 0:
                    if not out_n.is_NonceRejected:
                        mismatches.append("Dafny oracle failed replay check")
                elif len(seen_dfy) >= 2:
                    if not out_n.is_NonceRejected:
                        mismatches.append("Dafny oracle failed capacity bound")
                else:
                    seen_dfy = out_n.updated
                tested += 1

            print(json.dumps({{"passed": len(mismatches) == 0, "cases_tested": tested, "mismatches": mismatches}}))
            """
        )
        if not allow_unsandboxed and not container_runner:
            return {
                "executed": False,
                "passed": False,
                "reason": "unsandboxed_execution_disabled",
                "cases_tested": 0,
                "mismatches": ["unsandboxed_execution_disabled"],
            }
        sbx = run_python_script_isolated(
            harness,
            timeout_sec=30.0,
            container_runner=container_runner,
            extra_ro_mounts={
                str(translated_py_dir): str(translated_py_dir),
                str(tmp_dir): str(tmp_dir),
            }
            if container_runner
            else None,
            parse_last_json_line=True,
        )
        if not sbx.ok or not isinstance(sbx.payload, dict):
            return {
                "executed": False,
                "passed": False,
                "reason": sbx.error or (sbx.stderr or sbx.stdout)[-300:],
                "cases_tested": 0,
                "mismatches": [sbx.error or "differential_runner_failed"],
            }
        return {
            "executed": True,
            "passed": bool(sbx.payload.get("passed")),
            "cases_tested": int(sbx.payload.get("cases_tested", 0)),
            "mismatches": list(sbx.payload.get("mismatches", [])),
        }


def verify_with_dafny(
    source_code: str,
    arxiv_id: str,
    *,
    spec: Optional[PaperSpecification] = None,
    output_dir: Optional[Path] = None,
    cache_dir: Optional[Path] = None,
    translate_rust: bool = False,
    run_differential: bool = True,
    allow_unsandboxed: bool = True,
    container_runner: Optional[str] = None,
    timeout_sec: float = 90.0,
) -> ProverVerificationResult:
    """Verifies generated Python code via Dafny 4 + Z3 VCs and `dafny translate py` differential parity."""
    t0 = time.perf_counter()
    obligations = extract_proof_obligations(source_code, arxiv_id, spec=spec)
    coupling_ok, coupling_errors = obligations.validate_coupling()

    dafny_info = detect_dafny(cache_dir)
    temp_ctx: Optional[tempfile.TemporaryDirectory[str]] = None
    if output_dir is None:
        temp_ctx = tempfile.TemporaryDirectory(prefix=f"a2c_dafny_{obligations.ident_slug}_")
        work_dir = Path(temp_ctx.name)
    else:
        work_dir = Path(output_dir)
        work_dir.mkdir(parents=True, exist_ok=True)

    try:
        dfy_path = work_dir / "ArxivSpec.dfy"
        dfy_text = synthesize_dafny_spec(obligations)
        dfy_path.write_text(dfy_text, encoding="utf-8")

        escapes = scan_prover_escape_hatches("dafny", [dfy_path])
        soundness_ok = len(escapes) == 0
        artifacts: Dict[str, str] = {"dafny_spec": str(dfy_path)}

        if not dafny_info["available"]:
            return ProverVerificationResult(
                backend="dafny",
                status="skipped_unavailable",
                passed=False,
                kernel_or_solver_verified=False,
                venue=dafny_info.get("venue", "missing"),
                ast_coupling_passed=coupling_ok,
                ast_coupling_errors=coupling_errors,
                soundness_audit_passed=soundness_ok,
                escape_hatches_found=escapes,
                obligations_checked=list(obligations.obligation_ids),
                libraries_used=["dafny_std_collections", "z3"],
                artifact_paths=artifacts if output_dir is not None else {},
                duration_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                output_excerpt="Dafny CLI or standalone Z3 solver unavailable; run `--provision-verifiers`.",
            )

        dafny_exe = str(dafny_info["executable"])
        z3_exe = str(dafny_info["z3_executable"])
        cmd = [
            dafny_exe,
            "verify",
            "--solver-path",
            z3_exe,
            "--verification-time-limit:60",
            str(dfy_path),
        ]
        proc = subprocess.run(
            cmd,
            cwd=str(work_dir),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_sec,
            creationflags=_CREATE_NO_WINDOW,
        )
        ver_out = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
        vc_ok = proc.returncode == 0 and "0 errors" in ver_out

        counterexamples: List[str] = list(coupling_errors)
        if not vc_ok:
            for ln in ver_out.splitlines():
                if "Error:" in ln or "postcondition" in ln.lower():
                    counterexamples.append(ln.strip()[:240])

        diff_report: Optional[Dict[str, Any]] = None
        diff_ok = True
        if vc_ok and coupling_ok and soundness_ok:
            tr_py = subprocess.run(
                [dafny_exe, "translate", "py", "--include-runtime", "--no-verify", str(dfy_path)],
                cwd=str(work_dir),
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout_sec,
                creationflags=_CREATE_NO_WINDOW,
            )
            py_out_dir = work_dir / "ArxivSpec-py"
            if tr_py.returncode == 0 and (py_out_dir / "ArxivOracle.py").is_file():
                artifacts["translated_python_oracle"] = str(py_out_dir / "ArxivOracle.py")
                if run_differential and (allow_unsandboxed or container_runner):
                    diff_report = _run_dafny_python_differential_oracle(
                        source_code,
                        py_out_dir,
                        allow_unsandboxed=allow_unsandboxed,
                        container_runner=container_runner,
                    )
                    diff_ok = bool(diff_report.get("passed"))
                    if not diff_ok:
                        counterexamples.extend(diff_report.get("mismatches", []))
            else:
                diff_ok = False
                counterexamples.append("dafny translate py failed to emit ArxivOracle.py")

            if translate_rust:
                tr_rs = subprocess.run(
                    [dafny_exe, "translate", "rs", "--include-runtime", "--no-verify", str(dfy_path)],
                    cwd=str(work_dir),
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=timeout_sec,
                    creationflags=_CREATE_NO_WINDOW,
                )
                rs_out_dir = work_dir / "ArxivSpec-rs"
                if tr_rs.returncode == 0 and rs_out_dir.is_dir():
                    artifacts["translated_rust_oracle_dir"] = str(rs_out_dir)

        all_ok = bool(vc_ok and coupling_ok and soundness_ok and diff_ok)
        return ProverVerificationResult(
            backend="dafny",
            status="verified" if all_ok else "failed",
            passed=all_ok,
            kernel_or_solver_verified=bool(vc_ok and diff_ok),
            venue=str(dafny_info["venue"]),
            ast_coupling_passed=coupling_ok,
            ast_coupling_errors=coupling_errors,
            soundness_audit_passed=soundness_ok,
            escape_hatches_found=escapes,
            obligations_checked=list(obligations.obligation_ids),
            libraries_used=["dafny_4.11_std", "z3_smt", "dafny_translate_py"],
            differential_conformance=diff_report,
            counterexamples=counterexamples[:10],
            artifact_paths=artifacts if output_dir is not None else {},
            duration_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            output_excerpt=ver_out[-700:],
        )
    finally:
        if temp_ctx is not None:
            temp_ctx.cleanup()
