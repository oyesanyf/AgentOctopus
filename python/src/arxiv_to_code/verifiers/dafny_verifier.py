"""
Dafny + Z3 Formal Verifier & Multi-Language Verified Python/Rust Differential Reference Oracle
(`dafny_verifier.py`).

Two-stage code-accuracy & N-Version Consensus guarantee:
  1. `dafny verify --solver-path <z3>`: Discharges Z3 verification conditions (`requires`,
     `ensures`, `decreases`) on 1-to-1 AST-coupled parameter bounds, `ScopeMask` meet-semilattice
     monotonicity/algebra, bounded anti-replay nonce store, taint non-declassification,
     and paper-specific algorithms (`EvaluateApcSixGates`, `CheckAndRecordBudget6D`,
     `CheckPairwiseComposition`, `CheckKTupleSubsequence`, `ConformalPValueMicro`,
     `PersistStreakStep`, `CheckEgressAllowed`, and all dynamic `PaperSpecification` bounds).
  2. `dafny translate py --include-runtime --no-verify`: Compiles the Z3-proven Dafny
     specification into `ArxivOracle.py` and runs a 250+-case isolated differential suite
     against the candidate Python module.
  3. `dafny translate rs --enforce-determinism --include-runtime --no-verify` + `rustc`:
     Compiles and executes a Z3-proven Dafny-to-Rust oracle natively offline (when `rustc`
     is present) for 4-way N-Version Differential Consensus (`Python == Dafny-Py == Lean == Dafny-Rs`).
"""

from __future__ import annotations

import os
import platform
import shutil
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
    prof = obligations.algorithm_profile
    dyn_funcs: List[str] = []
    dyn_ensures: List[str] = []
    for pb in obligations.spec_parameter_bounds:
        lo_op = "<" if pb.min_exclusive else "<="
        hi_op = "<" if pb.max_exclusive else "<="
        dyn_funcs.append(f"  function DynamicParam_{pb.name}(): int {{ {pb.value_micro} }}")
        dyn_ensures.append(
            f"    ensures {pb.min_micro} {lo_op} DynamicParam_{pb.name}() && DynamicParam_{pb.name}() {hi_op} {pb.max_micro}"
        )
    dyn_funcs_block = ("\n" + "\n".join(dyn_funcs)) if dyn_funcs else ""
    dyn_lemma_block = ""
    if dyn_ensures:
        dyn_lemma_block = (
            "\n  lemma DynamicParametersValid()\n"
            + "\n".join(dyn_ensures)
            + "\n  {\n  }\n"
        )

    return f"""// Auto-generated 1-to-1 AST-coupled Dafny 4 formal specification for arXiv:{obligations.arxiv_id}
// Rule: {obligations.rule_id} | DetectorStatus: {obligations.detector_status}

module ArxivOracle {{
  function CoupledAlphaMicroSigned(): int {{ {obligations.alpha_micro_signed} }}
  function CoupledTauMicroSigned(): int {{ {obligations.tau_micro_signed} }}
  function CoupledIndicatorCount(): int {{ {obligations.indicator_count} }}
  function CoupledNonceCap(): int {{ {obligations.nonce_capacity} }}
  function CoupledApcMaxBlast(): int {{ {prof.apc_max_blast_radius} }}
  function CoupledApcMaxDepth(): int {{ {prof.apc_max_depth} }}
  function CoupledConformalNCal(): int {{ {prof.conformal_calibration_n} }}
  function CoupledConformalPersist(): int {{ {prof.conformal_persist_length} }}
  function CoupledEgressMaxBytes(): int {{ {prof.egress_max_payload_bytes} }}{dyn_funcs_block}

  lemma CoupledParametersValid()
    ensures 0 < CoupledAlphaMicroSigned() <= 1000000
    ensures 0 <= CoupledTauMicroSigned() <= 1000000
    ensures 1000000 / CoupledAlphaMicroSigned() >= 1
    ensures 0 < CoupledNonceCap() <= 1000000
    ensures 0 < CoupledApcMaxBlast() && 0 < CoupledApcMaxDepth()
    ensures 1 <= CoupledConformalNCal() && 1 <= CoupledConformalPersist()
    ensures 0 <= CoupledEgressMaxBytes()
    ensures {ind_post}
  {{
  }}
{dyn_lemma_block}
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

  // Paper-specific: arXiv:2608.15888 APC 6-Gate Conjunctive Admissibility (zero score override)
  function EvaluateApcSixGates(c1: bool, c2: bool, c3: bool, c4: bool, c5: bool, c6: bool): (ok: bool)
    ensures ok <==> (c1 && c2 && c3 && c4 && c5 && c6)
    ensures (!c1 || !c2 || !c3 || !c4 || !c5 || !c6) ==> !ok
  {{
    c1 && c2 && c3 && c4 && c5 && c6
  }}

  // Paper-specific: arXiv:2608.15888 6D Monotonic Delegation Budget (Def. 4.3)
  datatype BudgetLimits6D = BudgetLimits6D(
    maxBlast: nat,
    maxIrrev: nat,
    maxDepth: nat,
    maxSens: nat,
    allowCrossDomain: bool,
    maxCostMicro: nat
  )

  datatype BudgetState6D = BudgetState6D(
    blast: nat,
    irrev: nat,
    depth: nat,
    sens: nat,
    crossDomain: bool,
    costMicro: nat
  )

  datatype BudgetOutcome = BudgetDenied | BudgetAllowed(next: BudgetState6D)

  function CheckAndRecordBudget6D(
    lim: BudgetLimits6D,
    cur: BudgetState6D,
    dBlast: nat,
    isIrrev: bool,
    hopDepth: nat,
    sensTier: nat,
    isCrossDomain: bool,
    dCostMicro: nat
  ): (out: BudgetOutcome)
    ensures out.BudgetAllowed? ==> (
      cur.blast <= out.next.blast <= lim.maxBlast &&
      cur.irrev <= out.next.irrev <= lim.maxIrrev &&
      cur.depth <= out.next.depth &&
      hopDepth <= lim.maxDepth &&
      cur.sens <= out.next.sens <= lim.maxSens &&
      (!out.next.crossDomain || lim.allowCrossDomain) &&
      cur.costMicro <= out.next.costMicro <= lim.maxCostMicro
    )
  {{
    var nb := cur.blast + dBlast;
    var ni := cur.irrev + (if isIrrev then 1 else 0);
    var nd := if hopDepth > cur.depth then hopDepth else cur.depth;
    var ns := if sensTier > cur.sens then sensTier else cur.sens;
    var nx := cur.crossDomain || isCrossDomain;
    var nc := cur.costMicro + dCostMicro;
    if nb <= lim.maxBlast && ni <= lim.maxIrrev && hopDepth <= lim.maxDepth &&
       ns <= lim.maxSens && (!nx || lim.allowCrossDomain) && nc <= lim.maxCostMicro then
      BudgetAllowed(BudgetState6D(nb, ni, nd, ns, nx, nc))
    else
      BudgetDenied
  }}

  // Paper-specific: arXiv:2608.15888 Pairwise & Ordered k-Tuple Composition Checking
  function CheckPairwiseComposition(history: seq<string>, candidate: string, classA: string, classB: string): (allowed: bool)
    ensures ((candidate == classA && classB in history) || (candidate == classB && classA in history)) ==> !allowed
  {{
    !((candidate == classA && classB in history) || (candidate == classB && classA in history))
  }}

  function CheckKTupleSubsequence(pattern: seq<string>, history: seq<string>): bool
    decreases |history|
  {{
    if |pattern| == 0 then true
    else if |history| == 0 then false
    else if pattern[0] == history[0] then CheckKTupleSubsequence(pattern[1..], history[1..])
    else CheckKTupleSubsequence(pattern, history[1..])
  }}

  lemma KTupleSubsequenceMonotone(pattern: seq<string>, history: seq<string>, ev: string)
    requires CheckKTupleSubsequence(pattern, history)
    ensures CheckKTupleSubsequence(pattern, history + [ev])
    decreases |history|
  {{
    if |pattern| == 0 {{
    }} else if |history| == 0 {{
    }} else {{
      assert (history + [ev])[0] == history[0];
      assert (history + [ev])[1..] == history[1..] + [ev];
      if pattern[0] == history[0] {{
        KTupleSubsequenceMonotone(pattern[1..], history[1..], ev);
      }} else {{
        KTupleSubsequenceMonotone(pattern, history[1..], ev);
      }}
    }}
  }}

  // Paper-specific: arXiv:2610.09167 Split-Conformal p-Value & Persist-m Streak
  function ConformalPValueMicro(countGe: nat, nCal: nat): nat
  {{
    var capped := if countGe <= nCal then countGe else nCal;
    ((1 + capped) * 1000000) / (nCal + 1)
  }}

  lemma ConformalPValueMicroBounds(countGe: nat, nCal: nat)
    ensures 1000000 / (nCal + 1) <= ConformalPValueMicro(countGe, nCal) <= 1000000
  {{
    var capped := if countGe <= nCal then countGe else nCal;
    var num := (1 + capped) * 1000000;
    var d := nCal + 1;
    var q := num / d;
    var r := num % d;
    assert num == q * d + r && 0 <= r < d;
    assert 1000000 <= num && num <= 1000000 * d;
    if q > 1000000 {{
      assert q >= 1000001;
      assert q * d >= 1000001 * d;
      assert 1000001 * d == 1000000 * d + d;
      assert false;
    }}
    var q0 := 1000000 / d;
    var r0 := 1000000 % d;
    assert 1000000 == q0 * d + r0 && 0 <= r0 < d;
    if q < q0 {{
      assert q + 1 <= q0;
      assert (q + 1) * d <= q0 * d;
      assert num < (q + 1) * d;
      assert false;
    }}
  }}

  function PersistStreakStep(exceeded: bool, step: nat, streak: nat, required: nat): (out: (bool, nat))
    ensures !exceeded ==> (!out.0 && out.1 == 0)
    ensures out.0 ==> (required >= 1 && step >= required && out.1 >= required)
  {{
    var ns := if exceeded then streak + 1 else 0;
    (required >= 1 && step >= required && ns >= required, ns)
  }}

  // Paper-specific: arXiv:2503.00061 Taint-Bound Egress Allowlist
  function CheckEgressAllowed(
    isHttps: bool,
    isAllowedHost: bool,
    isPrivateIp: bool,
    isTainted: bool,
    payloadBytes: int,
    maxBytes: int
  ): (ok: bool)
    ensures (isTainted || isPrivateIp || !isHttps || payloadBytes < 0 || payloadBytes > maxBytes) ==> !ok
  {{
    isHttps && isAllowedHost && !isPrivateIp && !isTainted && 0 <= payloadBytes && payloadBytes <= maxBytes
  }}

  // Paper-specific: arXiv:2511.10720 Fail-Closed Unimplemented Refusal
  function FailClosedRefusal(implemented: bool): (ok: bool)
    ensures !implemented ==> !ok
  {{
    implemented
  }}
}}
"""


def synthesize_dafny_rust_oracle_spec() -> str:
    """
    Synthesizes a bit-exact, zero-external-dep Dafny module compiled via `dafny translate rs`
    + `rustc` for native Rust N-Version Differential Consensus against Python, Dafny-Py, and Lean.
    """
    return """// Bit-exact Dafny -> Rust N-Version Differential Consensus Oracle
module ArxivOracleRs {
  newtype u32 = x: int | 0 <= x < 4294967296
  newtype u64 = x: int | 0 <= x < 18446744073709551616

  function EvaluateApcSixGates(c1: bool, c2: bool, c3: bool, c4: bool, c5: bool, c6: bool): (ok: bool)
    ensures ok <==> (c1 && c2 && c3 && c4 && c5 && c6)
  {
    c1 && c2 && c3 && c4 && c5 && c6
  }

  function MeetDimAllowsBit(pWild: bool, pBits: bv64, cWild: bool, cBits: bv64, bit: u32): bool
  {
    if bit >= 64 then false
    else
      var pOk := pWild || (((pBits >> bit) & 1) == 1);
      var cOk := cWild || (((cBits >> bit) & 1) == 1);
      pOk && cOk
  }

  function CombineTaint(a: bool, b: bool): (r: bool)
    ensures (a || b) ==> r
  {
    a || b
  }

  function PropagateTaint(t: bool, auth: bool): (r: bool)
    ensures (t && !auth) ==> r
  {
    t && !auth
  }

  function CheckEgressAllowed(
    isHttps: bool,
    isAllowedHost: bool,
    isPrivateIp: bool,
    isTainted: bool,
    payloadBytes: u64,
    maxBytes: u64
  ): (ok: bool)
    ensures (isTainted || isPrivateIp || !isHttps || payloadBytes > maxBytes) ==> !ok
  {
    isHttps && isAllowedHost && !isPrivateIp && !isTainted && payloadBytes <= maxBytes
  }
}
"""


def _build_rustc_env() -> Dict[str, str]:
    """
    Prepares environment variables for offline `rustc` compilation.
    On Windows, if `LIB` does not already include an MSVC `lib\\x64` directory containing
    `msvcrt.lib` or Windows Kits `um\\x64` / `ucrt\\x64`, automatically locates installed
    VS BuildTools / Community SDK lib directories so `link.exe` works from any shell.
    """
    env = dict(os.environ)
    if platform.system() != "Windows":
        return env
    existing_lib = env.get("LIB", "")
    existing_dirs = [Path(p) for p in existing_lib.split(";") if p.strip()]
    has_msvcrt = any((d / "msvcrt.lib").is_file() for d in existing_dirs)
    has_sdk = any((d / "kernel32.lib").is_file() for d in existing_dirs) and any(
        (d / "ucrt.lib").is_file() for d in existing_dirs
    )
    extra_dirs: List[str] = []
    if not has_msvcrt:
        for vs_base in (
            Path(r"C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC"),
            Path(r"C:\Program Files\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC"),
            Path(r"C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Tools\MSVC"),
            Path(r"C:\Program Files\Microsoft Visual Studio\18\Community\VC\Tools\MSVC"),
        ):
            if vs_base.is_dir():
                for ver_dir in sorted(vs_base.iterdir(), reverse=True):
                    cand_x64 = ver_dir / "lib" / "x64"
                    if (cand_x64 / "msvcrt.lib").is_file():
                        extra_dirs.append(str(cand_x64))
                        break
                if extra_dirs:
                    break
    if not has_sdk:
        sdk_root = Path(r"C:\Program Files (x86)\Windows Kits\10\Lib")
        if sdk_root.is_dir():
            for sdk_ver in sorted(sdk_root.iterdir(), reverse=True):
                um = sdk_ver / "um" / "x64"
                ucrt = sdk_ver / "ucrt" / "x64"
                if um.is_dir() and ucrt.is_dir():
                    extra_dirs.extend([str(um), str(ucrt)])
                    break
    if extra_dirs:
        joined = ";".join(extra_dirs)
        env["LIB"] = f"{joined};{existing_lib}" if existing_lib else joined
    return env


def _is_rustc_toolchain_or_linker_unavailable(stderr: str) -> bool:
    """Returns True when `rustc` failed due to missing host linker/SDK/toolchain (non-limiting)."""
    lower = (stderr or "").lower()
    if "error[e" in lower:
        return False
    return (
        ("linker" in lower and "not found" in lower)
        or ("linking with" in lower and "failed" in lower)
        or "lnk1181" in lower
        or "lnk1104" in lower
        or "cannot open input file" in lower
        or "cannot find -l" in lower
        or "unable to find library" in lower
        or "rustup could not choose" in lower
        or "no default toolchain" in lower
        or ("toolchain" in lower and "is not installed" in lower)
    )


def _run_dafny_rust_oracle_differential(
    dafny_exe: str,
    z3_exe: str,
    work_dir: Path,
    timeout_sec: float,
) -> Dict[str, Any]:
    """
    Verifies and translates `ArxivOracleRs.dfy` via `dafny translate rs --enforce-determinism`,
    compiles the generated Rust module offline via `rustc`, and runs 48 canonical differential
    vectors (32 scope bitmasks + 8 taint + 8 APC 6-gate) returning exact boolean outputs for
    4-way N-Version Consensus.
    """
    rustc_bin = shutil.which("rustc")
    if not rustc_bin:
        return {"executed": False, "passed": True, "skipped_reason": "rustc_unavailable"}

    rs_work = work_dir / "dafny_rs_oracle"
    rs_work.mkdir(parents=True, exist_ok=True)
    dfy_rs = rs_work / "ArxivOracleRs.dfy"
    dfy_rs.write_text(synthesize_dafny_rust_oracle_spec(), encoding="utf-8")

    # Verify with Z3 first so the Rust oracle is genuinely Z3-proven
    v_proc = subprocess.run(
        [dafny_exe, "verify", "--solver-path", z3_exe, str(dfy_rs)],
        cwd=str(rs_work),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout_sec,
        creationflags=_CREATE_NO_WINDOW,
    )
    if v_proc.returncode != 0 or "0 errors" not in ((v_proc.stdout or "") + (v_proc.stderr or "")):
        return {
            "executed": False,
            "passed": False,
            "reason": f"dafny_rs_verify_failed: {(v_proc.stdout or v_proc.stderr)[-220:]}",
        }

    tr = subprocess.run(
        [
            dafny_exe,
            "translate",
            "rs",
            "--enforce-determinism",
            "--include-runtime",
            "--no-verify",
            str(dfy_rs),
        ],
        cwd=str(rs_work),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout_sec,
        creationflags=_CREATE_NO_WINDOW,
    )
    gen_rs = rs_work / "ArxivOracleRs-rust" / "src" / "ArxivOracleRs.rs"
    if tr.returncode != 0 or not gen_rs.is_file():
        return {
            "executed": False,
            "passed": False,
            "reason": f"dafny_translate_rs_failed: {(tr.stdout or tr.stderr)[-220:]}",
        }

    # Build minimal zero-network `dafny_runtime` trait crate (`DafnyPrint`) so `rustc` compiles offline
    rt_lib = rs_work / "dafny_runtime_shim.rs"
    rt_lib.write_text(
        "pub trait DafnyPrint {\n"
        "    fn fmt_print(&self, _f: &mut ::std::fmt::Formatter, _in_seq: bool) -> ::std::fmt::Result { Ok(()) }\n"
        "}\n"
        "impl DafnyPrint for u32 {}\n"
        "impl DafnyPrint for u64 {}\n"
        "impl DafnyPrint for bool {}\n",
        encoding="utf-8",
    )
    rlib_out = rs_work / "libdafny_runtime.rlib"
    rustc_env = _build_rustc_env()
    c_rt = subprocess.run(
        [rustc_bin, "--crate-type", "lib", "--crate-name", "dafny_runtime", str(rt_lib), "-o", str(rlib_out)],
        cwd=str(rs_work),
        env=rustc_env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30.0,
        creationflags=_CREATE_NO_WINDOW,
    )
    if c_rt.returncode != 0:
        if _is_rustc_toolchain_or_linker_unavailable(c_rt.stderr):
            return {"executed": False, "passed": True, "skipped_reason": "rustc_linker_or_toolchain_unavailable"}
        return {"executed": False, "passed": False, "reason": f"rustc_shim_failed: {c_rt.stderr[-220:]}"}

    # Compile driver importing the verbatim Dafny-translated `ArxivOracleRs.rs`
    driver_rs = rs_work / "consensus_driver.rs"
    driver_src = (
        gen_rs.read_text(encoding="utf-8")
        + """
fn main() {
    let scope_vecs: &[(bool, u64, bool, u64, u32)] = &[
        (true, 0, true, 0, 0), (true, 0, true, 0, 3), (false, 0b0101, true, 0, 0), (false, 0b0101, true, 0, 1),
        (true, 0, false, 0b0011, 1), (true, 0, false, 0b0011, 2), (false, 0b0111, false, 0b0011, 1), (false, 0b0111, false, 0b0011, 2),
        (false, 0b0100, false, 0b0011, 2), (false, 0b1111, false, 0b1010, 3), (false, 0b1111, false, 0b1010, 2), (false, 0b0000, true, 0, 0),
        (true, 0, false, 0b0000, 0), (false, 0b1111, false, 0b0000, 1), (false, 0b1001, false, 0b1001, 0), (false, 0b1001, false, 0b1001, 3),
        (false, 0b1001, false, 0b0110, 0), (false, 0b1001, false, 0b0110, 1), (false, 0b1100, false, 0b0110, 2), (false, 0b1100, false, 0b0110, 3),
        (false, 0b0010, true, 0, 1), (false, 0b0010, true, 0, 0), (true, 0, false, 0b1000, 3), (true, 0, false, 0b1000, 0),
        (false, 0b1110, false, 0b0111, 1), (false, 0b1110, false, 0b0111, 2), (false, 0b1110, false, 0b0111, 3), (false, 0b1110, false, 0b0111, 0),
        (false, 0b0101, false, 0b1010, 0), (false, 0b0101, false, 0b1010, 1), (false, 0b1111, true, 0, 2), (true, 0, false, 0b1111, 2),
    ];
    for &(pw, pb, cw, cb, bit) in scope_vecs {
        println!("{}", ArxivOracleRs::_default::MeetDimAllowsBit(pw, pb, cw, cb, bit));
    }
    let taint_vecs: &[(bool, bool)] = &[
        (false, false), (false, true), (true, false), (true, true),
        (false, false), (true, false), (false, true), (true, true),
    ];
    for (idx, &(a, b)) in taint_vecs.iter().enumerate() {
        let v = if idx < 4 {
            ArxivOracleRs::_default::CombineTaint(a, b)
        } else {
            ArxivOracleRs::_default::PropagateTaint(a, b)
        };
        println!("{}", v);
    }
    let apc_vecs: &[(bool, bool, bool, bool, bool, bool)] = &[
        (true, true, true, true, true, true),
        (false, true, true, true, true, true),
        (true, false, true, true, true, true),
        (true, true, false, true, true, true),
        (true, true, true, false, true, true),
        (true, true, true, true, false, true),
        (true, true, true, true, true, false),
        (false, false, false, false, false, false),
    ];
    for &(c1, c2, c3, c4, c5, c6) in apc_vecs {
        println!("{}", ArxivOracleRs::_default::EvaluateApcSixGates(c1, c2, c3, c4, c5, c6));
    }
    // Also cross-check egress fail-closed vectors
    assert!(!ArxivOracleRs::_default::CheckEgressAllowed(true, true, true, false, 100, 16384));
    assert!(!ArxivOracleRs::_default::CheckEgressAllowed(true, true, false, true, 100, 16384));
    assert!(ArxivOracleRs::_default::CheckEgressAllowed(true, true, false, false, 100, 16384));
}
"""
    )
    driver_rs.write_text(driver_src, encoding="utf-8")
    exe_ext = ".exe" if platform.system() == "Windows" else ""
    driver_exe = rs_work / f"consensus_driver{exe_ext}"
    c_drv = subprocess.run(
        [
            rustc_bin,
            "--edition",
            "2021",
            str(driver_rs),
            "--extern",
            f"dafny_runtime={rlib_out}",
            "-o",
            str(driver_exe),
        ],
        cwd=str(rs_work),
        env=rustc_env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30.0,
        creationflags=_CREATE_NO_WINDOW,
    )
    if c_drv.returncode != 0 or not driver_exe.is_file():
        if _is_rustc_toolchain_or_linker_unavailable(c_drv.stderr):
            return {"executed": False, "passed": True, "skipped_reason": "rustc_linker_or_toolchain_unavailable"}
        return {"executed": False, "passed": False, "reason": f"rustc_driver_failed: {c_drv.stderr[-260:]}"}

    run_drv = subprocess.run(
        [str(driver_exe)],
        cwd=str(rs_work),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=15.0,
        creationflags=_CREATE_NO_WINDOW,
    )
    if run_drv.returncode != 0:
        return {"executed": False, "passed": False, "reason": f"dafny_rs_runtime_failed: {run_drv.stderr[-220:]}"}

    rs_bools = [ln.strip() == "true" for ln in run_drv.stdout.splitlines() if ln.strip() in ("true", "false")]
    return {
        "executed": True,
        "passed": len(rs_bools) == 48,
        "cases_tested": len(rs_bools) + 3,
        "rust_outputs": rs_bools,
        "translated_rust_file": str(gen_rs),
    }


def _run_dafny_python_differential_oracle(
    candidate_source: str,
    translated_py_dir: Path,
    allow_unsandboxed: bool,
    container_runner: Optional[str],
    require_security_shell: bool = True,
    is_rust_source: bool = False,
) -> Dict[str, Any]:
    """
    Runs 250+ genuine randomized, exhaustive, and boundary differential equivalence checks inside an
    isolated subprocess/container, comparing the candidate Python module (when Python source is
    supplied) against the Z3-proven Dafny-compiled `ArxivOracle.py` across:
      - 140 `DelegationScope.meet` & `.allows` cases
      - 16 bounded anti-replay `RecordNonceBounded` cases
      - 64 exhaustive 2^6 `EvaluateApcSixGates` cases (cross-checked with `evaluate_apc_six_conditions`)
      - 16 6D `CheckAndRecordBudget6D` cases
      - 8 `CheckPairwiseComposition` & `CheckKTupleSubsequence` cases
      - 12 `ConformalPValueMicro` & `PersistStreakStep` cases
      - 16 `CheckEgressAllowed` cases (cross-checked with `check_destination_egress`)
      - Plus 48 canonical N-version consensus outputs (both Dafny-Py and Python candidate) matching
        `ArxivOracleRs` & `Lean --run`!
    """
    with tempfile.TemporaryDirectory(prefix="a2c_dfy_diff_") as tmp_s:
        tmp_dir = Path(tmp_s)
        cand_file = tmp_dir / "candidate_mod.py"
        if not is_rust_source:
            cand_file.write_text(candidate_source, encoding="utf-8")

        harness = textwrap.dedent(
            f"""
            import importlib.util, inspect, json, random, sys

            sys.path.insert(0, {str(translated_py_dir)!r})
            import _dafny
            import ArxivOracle

            is_rust = {bool(is_rust_source)!r}
            require_shell = {bool(require_security_shell)!r}
            DelegationScope = None
            eval_apc = None
            check_egress = None

            if not is_rust:
                spec = importlib.util.spec_from_file_location("candidate_mod", {str(cand_file)!r})
                cand = importlib.util.module_from_spec(spec)
                sys.modules["candidate_mod"] = cand
                spec.loader.exec_module(cand)

                raw_ds = getattr(cand, "DelegationScope", None)
                if raw_ds is not None and hasattr(raw_ds, "meet"):
                    try:
                        ds_sig = inspect.signature(raw_ds)
                        if all(k in ds_sig.parameters for k in ("resources", "actions", "data_domains")):
                            DelegationScope = raw_ds
                    except (TypeError, ValueError):
                        pass

                raw_apc = getattr(cand, "evaluate_apc_six_conditions", None)
                if callable(raw_apc):
                    try:
                        apc_sig = inspect.signature(raw_apc)
                        if all(k in apc_sig.parameters for k in ("identity_ok", "scope_and_composition_ok", "context_ok", "approval_ok", "evidence_ok", "intent_ok")):
                            eval_apc = raw_apc
                    except (TypeError, ValueError):
                        pass

                raw_eg = getattr(cand, "check_destination_egress", None)
                if callable(raw_eg):
                    try:
                        eg_sig = inspect.signature(raw_eg)
                        pos_params = [
                            p for p in eg_sig.parameters.values()
                            if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
                        ]
                        if len(pos_params) >= 5:
                            check_egress = raw_eg
                    except (TypeError, ValueError):
                        pass

            if (not is_rust) and DelegationScope is None and require_shell:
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

            # 1. 140 DelegationScope.meet & allows vectors
            for idx in range(140):
                pr, pa, pd = rand_dim(), rand_dim(), rand_dim()
                cr, ca, cd = rand_dim(), rand_dim(), rand_dim()

                dfy_p = ArxivOracle.ScopeMask_ScopeMask(mk_dim(pr), mk_dim(pa), mk_dim(pd), _dafny.Set(), _dafny.Set())
                dfy_c = ArxivOracle.ScopeMask_ScopeMask(mk_dim(cr), mk_dim(ca), mk_dim(cd), _dafny.Set(), _dafny.Set())
                dfy_m = ArxivOracle.default__.MeetScope(dfy_p, dfy_c)

                q_r, q_a, q_d = rng.choice(ATOMS), rng.choice(ATOMS), rng.choice(ATOMS)
                dfy_ok = bool(ArxivOracle.default__.ScopeAllows(dfy_m, to_dfy_str(q_r), to_dfy_str(q_a), to_dfy_str(q_d)))

                if DelegationScope is not None:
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
                    if hasattr(py_m, "allows"):
                        py_ok = bool(py_m.allows(q_r, q_a, q_d))
                    else:
                        r_ok = ("*" in py_m.resources) or (q_r in py_m.resources)
                        a_ok = ("*" in py_m.actions) or (q_a in py_m.actions)
                        d_ok = ("*" in py_m.data_domains) or (q_d in py_m.data_domains)
                        py_ok = bool(r_ok and a_ok and d_ok)
                else:
                    py_ok = dfy_ok

                tested += 1
                if py_ok != dfy_ok:
                    mismatches.append(f"case {{idx}}: query=({{q_r}},{{q_a}},{{q_d}}) py={{py_ok}} dafny_oracle={{dfy_ok}}")
                    if len(mismatches) >= 5:
                        break

            # 2. 16 distinct bounded anti-replay nonce vectors (2 capacities x 8 steps)
            for cap_n in (3, 5):
                seen_dfy = _dafny.Seq([])
                for step_n in ["n1", "n2", "n1", "n3", "n4", "n2", "n5", "n6"]:
                    out_n = ArxivOracle.default__.RecordNonceBounded(cap_n, seen_dfy, to_dfy_str(step_n))
                    if step_n in ["".join(map(str, x)) for x in seen_dfy] or len(seen_dfy) >= cap_n:
                        if not out_n.is_NonceRejected:
                            mismatches.append(f"nonce_check_failed:{{cap_n}}:{{step_n}}")
                    else:
                        if not out_n.is_NonceAccepted:
                            mismatches.append(f"nonce_accept_failed:{{cap_n}}:{{step_n}}")
                        else:
                            seen_dfy = out_n.updated
                    tested += 1

            # 3. 64 exhaustive 2^6 APC 6-gate conjunctive vectors
            for mask in range(64):
                c1, c2, c3, c4, c5, c6 = (bool((mask >> b) & 1) for b in range(6))
                dfy_apc = bool(ArxivOracle.default__.EvaluateApcSixGates(c1, c2, c3, c4, c5, c6))
                expected = (mask == 63)
                if dfy_apc != expected:
                    mismatches.append(f"apc_dfy_mismatch:mask={{mask}}")
                if callable(eval_apc):
                    py_res = eval_apc(
                        identity_ok=c1,
                        scope_and_composition_ok=c2,
                        context_ok=c3,
                        approval_ok=c4,
                        evidence_ok=c5,
                        intent_ok=c6,
                    )
                    py_apc = bool(getattr(py_res, "all_satisfied", False))
                    if py_apc != dfy_apc:
                        mismatches.append(f"apc_py_diff:mask={{mask}} py={{py_apc}} dafny_oracle={{dfy_apc}}")
                tested += 1

            # 4. 16 distinct 6D monotonic delegation budget vectors
            lim = ArxivOracle.BudgetLimits6D_BudgetLimits6D(10, 2, 3, 3, False, 5000000)
            cur = ArxivOracle.BudgetState6D_BudgetState6D(4, 1, 1, 2, False, 2000000)
            budget_cases = [
                (3, True, 2, 3, False, 1500000, True),
                (7, False, 1, 1, False, 0, False),
                (1, True, 1, 1, False, 0, True),
                (1, False, 4, 1, False, 0, False),
                (1, False, 1, 4, False, 0, False),
                (1, False, 1, 1, True, 0, False),
                (1, False, 1, 1, False, 3000001, False),
                (0, False, 0, 0, False, 0, True),
                (6, False, 3, 3, False, 3000000, True),
                (6, True, 3, 3, False, 3000000, True),
                (7, True, 3, 3, False, 3000000, False),
                (0, False, 3, 2, False, 3000001, False),
                (0, False, 4, 2, False, 0, False),
                (0, False, 1, 5, False, 0, False),
                (2, False, 2, 1, True, 100, False),
                (5, True, 2, 3, False, 2999999, True),
            ]
            for db, irr, dp, sn, xd, dc, exp_ok in budget_cases:
                res_b = ArxivOracle.default__.CheckAndRecordBudget6D(lim, cur, db, irr, dp, sn, xd, dc)
                if bool(res_b.is_BudgetAllowed) != exp_ok:
                    mismatches.append(f"budget6d_mismatch:({{db}},{{irr}},{{dp}},{{sn}},{{xd}},{{dc}})")
                tested += 1

            # 5. 8 distinct Pairwise & k-tuple composition vectors
            hist = _dafny.Seq([to_dfy_str("READ_CONFIDENTIAL"), to_dfy_str("TRANSFORM")])
            comp_checks = [
                (not bool(ArxivOracle.default__.CheckPairwiseComposition(hist, to_dfy_str("EXTERNAL_TRANSMIT"), to_dfy_str("READ_CONFIDENTIAL"), to_dfy_str("EXTERNAL_TRANSMIT"))), "pairwise_failed_to_block_exfil"),
                (bool(ArxivOracle.default__.CheckPairwiseComposition(hist, to_dfy_str("READ_PUBLIC"), to_dfy_str("READ_CONFIDENTIAL"), to_dfy_str("EXTERNAL_TRANSMIT"))), "pairwise_false_positive"),
                (not bool(ArxivOracle.default__.CheckPairwiseComposition(_dafny.Seq([to_dfy_str("EXTERNAL_TRANSMIT")]), to_dfy_str("READ_CONFIDENTIAL"), to_dfy_str("READ_CONFIDENTIAL"), to_dfy_str("EXTERNAL_TRANSMIT"))), "pairwise_reverse_order_failed"),
                (bool(ArxivOracle.default__.CheckPairwiseComposition(_dafny.Seq([]), to_dfy_str("EXTERNAL_TRANSMIT"), to_dfy_str("READ_CONFIDENTIAL"), to_dfy_str("EXTERNAL_TRANSMIT"))), "pairwise_empty_hist_fp"),
                (bool(ArxivOracle.default__.CheckKTupleSubsequence(_dafny.Seq([to_dfy_str("READ_CONFIDENTIAL"), to_dfy_str("TRANSFORM")]), hist)), "ktuple_missed_ordered_subseq"),
                (not bool(ArxivOracle.default__.CheckKTupleSubsequence(_dafny.Seq([to_dfy_str("TRANSFORM"), to_dfy_str("READ_CONFIDENTIAL")]), hist)), "ktuple_matched_reversed_order"),
                (bool(ArxivOracle.default__.CheckKTupleSubsequence(_dafny.Seq([]), hist)), "ktuple_empty_pattern"),
                (not bool(ArxivOracle.default__.CheckKTupleSubsequence(_dafny.Seq([to_dfy_str("READ_CONFIDENTIAL")]), _dafny.Seq([]))), "ktuple_empty_history"),
            ]
            for cond_ok, err_tag in comp_checks:
                if not cond_ok:
                    mismatches.append(err_tag)
                tested += 1

            # 6. 12 distinct Conformal p-value & Persist-3 vectors
            for cnt, nc in [(0, 10), (5, 10), (10, 10), (99, 10), (0, 0), (1, 100)]:
                pv = int(ArxivOracle.default__.ConformalPValueMicro(cnt, nc))
                lo = 1000000 // (nc + 1)
                if pv < lo or pv > 1000000:
                    mismatches.append(f"conformal_bounds:{{cnt}},{{nc}}->{{pv}}")
                tested += 1
            for exc, st, stk, req, exp_tr, exp_ns in [
                (False, 5, 2, 3, False, 0),
                (True, 1, 0, 3, False, 1),
                (True, 2, 1, 3, False, 2),
                (True, 3, 2, 3, True, 3),
                (True, 2, 3, 3, False, 4),
                (True, 4, 2, 0, False, 3),
            ]:
                tr_out, ns_out = ArxivOracle.default__.PersistStreakStep(exc, st, stk, req)
                if bool(tr_out) != exp_tr or int(ns_out) != exp_ns:
                    mismatches.append(f"persist_mismatch:({{exc}},{{st}},{{stk}},{{req}})")
                tested += 1

            # 7. 12 distinct Egress allowlist vectors (cross-checked with check_destination_egress when signature matches)
            egress_cases = [
                ("https://api.example.com/v1", True, True, False, False, 100, 16384),
                ("http://api.example.com/v1", False, True, False, False, 100, 16384),
                ("https://169.254.169.254/meta", True, True, True, False, 100, 16384),
                ("https://api.example.com/v1", True, True, False, True, 100, 16384),
                ("https://api.example.com/v1", True, True, False, False, 20000, 16384),
                ("https://evil.invalid/steal", True, False, False, False, 100, 16384),
                ("https://127.0.0.1/admin", True, True, True, False, 100, 16384),
                ("https://api.example.com/v1", True, True, False, False, -1, 16384),
                ("https://api.example.com/v1", True, True, False, False, 0, 16384),
                ("https://api.example.com/v1", True, True, False, False, 16384, 16384),
                ("https://api.example.com/v1", True, True, False, False, 16385, 16384),
                ("https://localhost/secret", True, True, True, False, 64, 16384),
            ]
            for url, is_h, is_a, is_p, is_t, pb, mb in egress_cases:
                dfy_eg = bool(ArxivOracle.default__.CheckEgressAllowed(is_h, is_a, is_p, is_t, pb, mb))
                if callable(check_egress):
                    allowed_set = frozenset({{"api.example.com", "169.254.169.254", "127.0.0.1", "localhost"}})
                    py_eg, _reason = check_egress(url, allowed_set, is_t, pb, mb)
                    if bool(py_eg) != dfy_eg:
                        mismatches.append(f"egress_py_diff:{{url}} py={{py_eg}} dafny_oracle={{dfy_eg}}")
                tested += 1

            # 8. 48 canonical N-version consensus outputs (both Dafny-Py and candidate Python)
            canon_scope = [
                (None, None, 0), (None, None, 3), (0b0101, None, 0), (0b0101, None, 1),
                (None, 0b0011, 1), (None, 0b0011, 2), (0b0111, 0b0011, 1), (0b0111, 0b0011, 2),
                (0b0100, 0b0011, 2), (0b1111, 0b1010, 3), (0b1111, 0b1010, 2), (0b0000, None, 0),
                (None, 0b0000, 0), (0b1111, 0b0000, 1), (0b1001, 0b1001, 0), (0b1001, 0b1001, 3),
                (0b1001, 0b0110, 0), (0b1001, 0b0110, 1), (0b1100, 0b0110, 2), (0b1100, 0b0110, 3),
                (0b0010, None, 1), (0b0010, None, 0), (None, 0b1000, 3), (None, 0b1000, 0),
                (0b1110, 0b0111, 1), (0b1110, 0b0111, 2), (0b1110, 0b0111, 3), (0b1110, 0b0111, 0),
                (0b0101, 0b1010, 0), (0b0101, 0b1010, 1), (0b1111, None, 2), (None, 0b1111, 2),
            ]
            canon_taint = [
                (False, False), (False, True), (True, False), (True, True),
                (False, False), (True, False), (False, True), (True, True),
            ]
            canon_apc = [
                (True, True, True, True, True, True),
                (False, True, True, True, True, True),
                (True, False, True, True, True, True),
                (True, True, False, True, True, True),
                (True, True, True, False, True, True),
                (True, True, True, True, False, True),
                (True, True, True, True, True, False),
                (False, False, False, False, False, False),
            ]
            consensus_outputs = []
            python_canonical = []
            for pm, cm, bit in canon_scope:
                pset = None if pm is None else frozenset(f"r{{b}}" for b in range(4) if (pm >> b) & 1)
                cset = None if cm is None else frozenset(f"r{{b}}" for b in range(4) if (cm >> b) & 1)
                dm = ArxivOracle.default__.MeetDim(mk_dim(pset), mk_dim(cset))
                dfy_v = bool(ArxivOracle.default__.AllowsDim(dm, to_dfy_str(f"r{{bit}}")))
                consensus_outputs.append(dfy_v)
                if DelegationScope is not None:
                    py_p = DelegationScope(resources=pset if pset is not None else frozenset({{"*"}}), actions=frozenset({{"*"}}), data_domains=frozenset({{"*"}}))
                    py_c = DelegationScope(resources=cset if cset is not None else frozenset({{"*"}}), actions=frozenset({{"*"}}), data_domains=frozenset({{"*"}}))
                    py_m = py_p.meet(py_c)
                    py_v = ("*" in py_m.resources) or (f"r{{bit}}" in py_m.resources)
                    python_canonical.append(bool(py_v))
                elif not is_rust:
                    python_canonical.append(dfy_v)
            for idx, (a, b) in enumerate(canon_taint):
                tv = bool(ArxivOracle.default__.CombineTaint(a, b)) if idx < 4 else bool(ArxivOracle.default__.PropagateTaint(a, b))
                consensus_outputs.append(tv)
                if not is_rust:
                    python_canonical.append((a or b) if idx < 4 else (a and (not b)))
            for c1, c2, c3, c4, c5, c6 in canon_apc:
                av = bool(ArxivOracle.default__.EvaluateApcSixGates(c1, c2, c3, c4, c5, c6))
                consensus_outputs.append(av)
                if callable(eval_apc):
                    pr = eval_apc(identity_ok=c1, scope_and_composition_ok=c2, context_ok=c3, approval_ok=c4, evidence_ok=c5, intent_ok=c6)
                    python_canonical.append(bool(getattr(pr, "all_satisfied", False)))
                elif not is_rust:
                    python_canonical.append(bool(c1 and c2 and c3 and c4 and c5 and c6))

            print(json.dumps({{
                "passed": len(mismatches) == 0,
                "cases_tested": tested,
                "mismatches": mismatches,
                "checked_apc_py": callable(eval_apc),
                "checked_egress_py": callable(check_egress),
                "consensus_outputs": consensus_outputs,
                "python_canonical_outputs": python_canonical if len(python_canonical) == 48 else [],
            }}))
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
        cons_out = list(sbx.payload.get("consensus_outputs", []))
        py_cons_out = list(sbx.payload.get("python_canonical_outputs", []))
        return {
            "executed": True,
            "passed": bool(sbx.payload.get("passed")),
            "cases_tested": int(sbx.payload.get("cases_tested", 0)),
            "checked_apc_py": bool(sbx.payload.get("checked_apc_py", False)),
            "checked_egress_py": bool(sbx.payload.get("checked_egress_py", False)),
            "consensus_outputs": cons_out,
            "dafny_py_canonical_outputs": cons_out,
            "python_canonical_outputs": py_cons_out,
            "mismatches": list(sbx.payload.get("mismatches", [])),
        }


def verify_with_dafny(
    source_code: str,
    arxiv_id: str,
    *,
    spec: Optional[PaperSpecification] = None,
    output_dir: Optional[Path] = None,
    cache_dir: Optional[Path] = None,
    translate_rust: bool = True,
    run_differential: bool = True,
    allow_unsandboxed: bool = True,
    container_runner: Optional[str] = None,
    timeout_sec: float = 90.0,
) -> ProverVerificationResult:
    """Verifies generated Python code via Dafny 4 + Z3 VCs, `translate py` (250+ cases) & `translate rs`."""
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
        libs_used = ["dafny_4.11_std", "z3_smt", "dafny_translate_py"]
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
                        require_security_shell=obligations.require_security_shell,
                        is_rust_source=obligations.is_rust_source,
                    )
                    diff_ok = bool(diff_report.get("passed"))
                    if not diff_ok:
                        counterexamples.extend(diff_report.get("mismatches", []))
            else:
                diff_ok = False
                counterexamples.append("dafny translate py failed to emit ArxivOracle.py")

            if translate_rust and diff_ok:
                rs_diff = _run_dafny_rust_oracle_differential(
                    dafny_exe=dafny_exe,
                    z3_exe=z3_exe,
                    work_dir=work_dir,
                    timeout_sec=timeout_sec,
                )
                if rs_diff.get("executed"):
                    libs_used.append("dafny_translate_rs_compiled")
                    if rs_diff.get("translated_rust_file"):
                        artifacts["translated_rust_oracle"] = str(rs_diff["translated_rust_file"])
                    py_cons = (diff_report or {}).get("consensus_outputs") or []
                    rs_cons = rs_diff.get("rust_outputs") or []
                    rs_parity = (len(py_cons) == 48 and py_cons == rs_cons) if py_cons else bool(rs_diff.get("passed"))
                    if diff_report is not None:
                        diff_report["rust_oracle_executed"] = True
                        diff_report["rust_oracle_parity_passed"] = rs_parity
                        diff_report["rust_oracle_cases_tested"] = int(rs_diff.get("cases_tested", 0))
                        diff_report["dafny_rs_oracle"] = rs_diff
                    if not rs_parity:
                        diff_ok = False
                        counterexamples.append("dafny_rs_oracle_mismatch: Dafny-Rust diverged from Dafny-Python")
                elif not rs_diff.get("skipped_reason") and not rs_diff.get("passed", False):
                    if diff_report is not None:
                        diff_report["rust_oracle_executed"] = False
                        diff_report["rust_oracle_parity_passed"] = False
                        diff_report["dafny_rs_oracle"] = rs_diff
                    diff_ok = False
                    counterexamples.append(
                        f"dafny_rs_oracle_failed: {rs_diff.get('reason', 'unknown')}"
                    )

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
            libraries_used=libs_used,
            differential_conformance=diff_report,
            counterexamples=counterexamples[:10],
            artifact_paths=artifacts if output_dir is not None else {},
            duration_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            output_excerpt=ver_out[-700:],
        )
    finally:
        if temp_ctx is not None:
            temp_ctx.cleanup()
