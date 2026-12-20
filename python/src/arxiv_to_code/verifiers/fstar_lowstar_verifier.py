"""
F* + Z3 + Low* / HACL* Refinement & KaRaMeL (`krml`) Verified C Extractor (`fstar_lowstar_verifier.py`).

Verifies 1-to-1 AST-coupled parameter bounds, paper-specific `AlgorithmProofProfile`
refinements (6D `FStar.UInt64` overflow-free budget, 6-gate APC admissibility, constant-time
`UInt64.eq_mask` approval-token verification, split-conformal p-value micro bounds,
taint/egress control, and dynamic `PaperSpecification` bounds), meet-semilattice delegation
narrowing, bounded anti-replay nonce sequences, and taint non-declassification.
Runs `fstar.exe --warn_error @241` (admit warning = hard failure) and invokes bundled `krml`
when available to extract verified Low* C source/headers (`ArxivLowStar.c` / `.h`).
"""

from __future__ import annotations

import os
import platform
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Dict, List, Optional

from ..models import PaperSpecification
from ..proof_obligations import (
    ProofObligationSet,
    ProverVerificationResult,
    extract_proof_obligations,
    scan_prover_escape_hatches,
)
from ..verifier_provisioner import detect_fstar

_CREATE_NO_WINDOW: int = 0x08000000 if platform.system() == "Windows" else 0


def _build_fstar_profile_refinements(obligations: ProofObligationSet) -> str:
    """Emits paper-specific & dynamic-spec F* dependent refinement types and proofs."""
    prof = obligations.algorithm_profile
    blocks: List[str] = []

    if prof.has_profile("apc_six_gate"):
        blocks.append(
            f"""
(* Paper-specific profile: arXiv:2608.15888 APC 6-Gate PDP, 6D U64 Budget & k-Tuple Composition *)
let evaluate_apc_six_gates (c1 c2 c3 c4 c5 c6 : bool)
  : Tot (b:bool{{b <==> (c1 && c2 && c3 && c4 && c5 && c6)}}) =
  c1 && c2 && c3 && c4 && c5 && c6

let apc_six_gates_no_override (c1 c2 c3 c4 c5 c6 : bool)
  : Lemma (requires (not c1 || not c2 || not c3 || not c4 || not c5 || not c6))
          (ensures (evaluate_apc_six_gates c1 c2 c3 c4 c5 c6 = false)) = ()

let apc_coupled_limits_valid : squash ({prof.apc_max_blast_radius} > 0 /\\ {prof.apc_max_depth} > 0 /\\ {prof.apc_max_cost_micro} >= 0) = ()

type bounded_u64 = x:U64.t{{U64.v x <= 1000000000000}}

noeq type budget_state_6d = {{
  blast : bounded_u64;
  irrev : bounded_u64;
  depth : bounded_u64;
  sens  : bounded_u64;
  xdom  : bool;
  cost  : bounded_u64;
}}

let check_budget_6d_u64
  (lim cur : budget_state_6d)
  (db di ddepth dsens dcost : bounded_u64)
  (dxdom : bool)
  : Pure (option budget_state_6d)
    (requires True)
    (ensures fun res ->
      match res with
      | None -> True
      | Some nxt ->
        U64.v nxt.blast >= U64.v cur.blast /\\ U64.v nxt.blast <= U64.v lim.blast /\\
        U64.v nxt.irrev >= U64.v cur.irrev /\\ U64.v nxt.irrev <= U64.v lim.irrev /\\
        U64.v nxt.sens >= U64.v cur.sens /\\ U64.v nxt.sens <= U64.v lim.sens /\\
        U64.v nxt.cost >= U64.v cur.cost /\\ U64.v nxt.cost <= U64.v lim.cost) =
  let nb = U64.add cur.blast db in
  let ni = U64.add cur.irrev di in
  let ns = if U64.gt dsens cur.sens then dsens else cur.sens in
  let nd = if U64.gt ddepth cur.depth then ddepth else cur.depth in
  let nx = cur.xdom || dxdom in
  let nc = U64.add cur.cost dcost in
  if U64.lte nb lim.blast && U64.lte ni lim.irrev && U64.lte ddepth lim.depth
     && U64.lte ns lim.sens && (not nx || lim.xdom) && U64.lte nc lim.cost
  then Some {{ blast = nb; irrev = ni; depth = nd; sens = ns; xdom = nx; cost = nc }}
  else None
"""
        )

    if prof.has_profile("conformal_detection"):
        blocks.append(
            f"""
(* Paper-specific profile: arXiv:2610.09167 Split-Conformal p-Value & Persist-m Streak *)
let conformal_p_value_micro (count_ge : nat) (n_cal : pos)
  : Pure nat
    (requires True)
    (ensures fun p -> 1000000 / (n_cal + 1) <= p /\\ p <= 1000000) =
  let capped = if count_ge <= n_cal then count_ge else n_cal in
  ((1 + capped) * 1000000) / (n_cal + 1)

let persist_streak_step (exceeded : bool) (step streak req : nat)
  : Pure (bool & nat)
    (requires True)
    (ensures fun res -> (not exceeded ==> (fst res = false /\\ snd res = 0))) =
  let next_s = if exceeded then streak + 1 else 0 in
  ((req > 0 && step >= req && next_s >= req), next_s)

let conformal_coupled_params_valid : squash ({prof.conformal_calibration_n} >= 1 /\\ {prof.conformal_persist_length} >= 1) = ()
"""
        )

    if prof.has_profile("taint_egress_control"):
        blocks.append(
            f"""
(* Paper-specific profile: arXiv:2503.00061 Taint-Bound Tool Call & Egress Allowlisting *)
let egress_allowed (is_https is_allowed_host is_private_ip is_tainted : bool) (payload_bytes max_bytes : nat)
  : Pure bool
    (requires True)
    (ensures fun ok -> (is_tainted || is_private_ip || not is_https) ==> not ok) =
  is_https && is_allowed_host && not is_private_ip && not is_tainted && payload_bytes <= max_bytes

let egress_max_payload_valid : squash ({prof.egress_max_payload_bytes} >= 0) = ()
"""
        )

    if prof.has_profile("fail_closed_unimplemented"):
        blocks.append(
            """
(* Paper-specific profile: arXiv:2511.10720 Fail-Closed Unimplemented Refusal *)
let fail_closed_refusal (implemented : bool) : Pure bool (requires True) (ensures fun ok -> not implemented ==> not ok) =
  implemented
"""
        )

    for pb in obligations.spec_parameter_bounds:
        lo_op = "<" if pb.min_exclusive else "<="
        hi_op = "<" if pb.max_exclusive else "<="
        blocks.append(
            f"let dynamic_param_{pb.name} : int = {pb.value_micro}\n"
            f"let dynamic_param_{pb.name}_valid : squash ({pb.min_micro} {lo_op} dynamic_param_{pb.name} /\\ dynamic_param_{pb.name} {hi_op} {pb.max_micro}) = ()"
        )

    return "\n".join(blocks)


def synthesize_fstar_lowstar_c_module(obligations: ProofObligationSet) -> str:
    """
    Synthesizes a pure Low* (`FStar.UInt64` + `bool`, zero heap allocation) module
    extractable to verified C (`ArxivLowStar.c` / `.h`) via KaRaMeL (`krml`).
    """
    return f"""(* Low* / HACL* C-extractable verified security kernel for arXiv:{obligations.arxiv_id} *)
module ArxivLowStar

module U64 = FStar.UInt64

let constant_time_tag_eq (expected actual : U64.t) : Tot bool =
  let mask = U64.eq_mask expected actual in
  U64.eq mask 0xffffffffffffffffuL

let saturating_risk_add (cur delta : U64.t) : Tot U64.t =
  let cur_c = if U64.gt cur 1000000uL then 1000000uL else cur in
  let del_c = if U64.gt delta 1000000uL then 1000000uL else delta in
  let sum = U64.add cur_c del_c in
  if U64.gt sum 1000000uL then 1000000uL else sum

let evaluate_apc_six_gates (c1 c2 c3 c4 c5 c6 : bool) : Tot bool =
  c1 && c2 && c3 && c4 && c5 && c6

let check_budget_step_ok
  (cur_blast add_blast lim_blast cur_cost add_cost lim_cost : U64.t)
  : Tot bool =
  let b_ok = U64.lte cur_blast lim_blast && U64.lte add_blast (U64.sub lim_blast cur_blast) in
  let c_ok = U64.lte cur_cost lim_cost && U64.lte add_cost (U64.sub lim_cost cur_cost) in
  b_ok && c_ok

let combine_taint (a b : bool) : Tot bool = a || b

let propagate_taint (tainted auth : bool) : Tot bool = tainted && not auth
"""


def _locate_krml_executable(fstar_exe: str) -> Optional[Path]:
    """Finds KaRaMeL (`krml` / `krml.exe`) alongside `fstar.exe` or on PATH."""
    fstar_dir = Path(fstar_exe).parent
    for name in ("krml.exe", "krml"):
        cand = fstar_dir / name
        if cand.is_file():
            return cand
    found = shutil.which("krml")
    return Path(found) if found else None


def synthesize_fstar_spec(obligations: ProofObligationSet) -> str:
    """Synthesizes `ArxivSpec.fst` with dependent refinement types and `FStar.UInt64` Low*/HACL* checks."""
    ind_ref = (
        "coupled_indicator_count >= 0"
        if obligations.allows_zero_indicators
        else "coupled_indicator_count > 0"
    )
    profile_block = _build_fstar_profile_refinements(obligations)
    return f"""(* Auto-generated 1-to-1 AST-coupled F* + Low*/HACL*-style specification for arXiv:{obligations.arxiv_id} *)
module ArxivSpec

open FStar.List.Tot
module U64 = FStar.UInt64

let coupled_alpha_micro : int = {obligations.alpha_micro_signed}
let coupled_tau_micro : int = {obligations.tau_micro_signed}
let coupled_indicator_count : int = {obligations.indicator_count}
let coupled_nonce_cap : int = {obligations.nonce_capacity}

let coupled_alpha_valid : squash (coupled_alpha_micro > 0 /\\ coupled_alpha_micro <= 1000000) = ()
let coupled_tau_valid : squash (coupled_tau_micro >= 0 /\\ coupled_tau_micro <= 1000000) = ()
let coupled_nonce_cap_valid : squash (coupled_nonce_cap > 0 /\\ coupled_nonce_cap <= 1000000) = ()
let coupled_indicators_valid : squash ({ind_ref}) = ()
let conformal_barrier_ge_one : squash (1000000 / coupled_alpha_micro >= 1) = ()

(* HACL* / Low* constant-time machine-word equality mask & overflow-free fixed-point addition *)
let constant_time_tag_eq (expected actual : U64.t) : Tot (b:bool{{b <==> expected == actual}}) =
  let mask = U64.eq_mask expected actual in
  U64.v mask = U64.v 0xffffffffffffffffuL

type micro_prob = x:U64.t{{U64.v x <= 1000000}}

let saturating_risk_add (cur delta : micro_prob) : Tot (next:micro_prob{{U64.v next >= U64.v cur}}) =
  let sum = U64.add cur delta in
  if U64.gt sum 1000000uL then 1000000uL else sum

(* Meet-semilattice delegation narrowing *)
type dim_mask =
  | Wildcard
  | Allowed : list nat -> dim_mask

let allows_dim (d : dim_mask) (x : nat) : Tot bool =
  match d with
  | Wildcard -> true
  | Allowed xs -> mem x xs

let rec filter_in (xs ys : list nat) : Tot (zs:list nat{{forall z. mem z zs <==> (mem z xs /\\ mem z ys)}}) =
  match xs with
  | [] -> []
  | hd :: tl ->
    let rest = filter_in tl ys in
    if mem hd ys then hd :: rest else rest

let meet_dim (a b : dim_mask) : Tot (m:dim_mask{{forall x. allows_dim m x <==> (allows_dim a x /\\ allows_dim b x)}}) =
  match a, b with
  | Wildcard, y -> y
  | Allowed xs, Wildcard -> Allowed xs
  | Allowed xs, Allowed ys -> Allowed (filter_in xs ys)

noeq type scope_mask = {{
  res_dim : dim_mask;
  act_dim : dim_mask;
  dom_dim : dim_mask;
  prohibs : list nat;
  seqs    : list nat;
}}

let scope_allows (s : scope_mask) (r a d : nat) : Tot bool =
  allows_dim s.res_dim r && allows_dim s.act_dim a && allows_dim s.dom_dim d

let rec append_mem (xs ys : list nat) (k : nat)
  : Lemma (ensures (mem k (xs @ ys) <==> (mem k xs \\/ mem k ys)))
          (decreases xs) =
  match xs with
  | [] -> ()
  | _ :: tl -> append_mem tl ys k

let meet_scope (p c : scope_mask)
  : Pure scope_mask
    (requires True)
    (ensures fun m ->
      (forall r a d. scope_allows m r a d ==> (scope_allows p r a d /\\ scope_allows c r a d)) /\\
      (forall k. (mem k p.prohibs \\/ mem k c.prohibs) ==> mem k m.prohibs)) =
  let m = {{
    res_dim = meet_dim p.res_dim c.res_dim;
    act_dim = meet_dim p.act_dim c.act_dim;
    dom_dim = meet_dim p.dom_dim c.dom_dim;
    prohibs = p.prohibs @ c.prohibs;
    seqs    = p.seqs @ c.seqs;
  }} in
  let aux (k : nat) : Lemma (mem k (p.prohibs @ c.prohibs) <==> (mem k p.prohibs \\/ mem k c.prohibs)) =
    append_mem p.prohibs c.prohibs k
  in
  Classical.forall_intro aux;
  m

(* Bounded anti-replay nonce store with dependent length & membership refinement *)
let record_nonce_bounded (cap : pos) (seen : list nat{{length seen <= cap}}) (n : nat)
  : Pure (option (s:list nat{{length s <= cap /\\ mem n s}}))
    (requires True)
    (ensures fun res ->
      (mem n seen ==> None? res) /\\
      (length seen >= cap ==> None? res)) =
  if mem n seen || length seen >= cap then None
  else Some (n :: seen)

(* Taint lattice non-declassification *)
let combine_taint (a b : bool) : Pure bool (requires True) (ensures fun r -> (a || b) ==> r) =
  a || b

let propagate_taint (tainted auth : bool) : Pure bool (requires True) (ensures fun r -> (tainted && not auth) ==> r) =
  tainted && not auth
{profile_block}
"""


def verify_with_fstar(
    source_code: str,
    arxiv_id: str,
    *,
    spec: Optional[PaperSpecification] = None,
    output_dir: Optional[Path] = None,
    cache_dir: Optional[Path] = None,
    extract_c_with_krml: bool = True,
    timeout_sec: float = 120.0,
) -> ProverVerificationResult:
    """Verifies generated code obligations with F* (`fstar.exe --warn_error @241`) + Z3 + KaRaMeL."""
    t0 = time.perf_counter()
    obligations = extract_proof_obligations(source_code, arxiv_id, spec=spec)
    coupling_ok, coupling_errors = obligations.validate_coupling()
    fstar_info = detect_fstar(cache_dir)

    temp_ctx: Optional[tempfile.TemporaryDirectory[str]] = None
    if output_dir is None:
        temp_ctx = tempfile.TemporaryDirectory(prefix=f"a2c_fstar_{obligations.ident_slug}_")
        work_dir = Path(temp_ctx.name)
    else:
        work_dir = Path(output_dir)
        work_dir.mkdir(parents=True, exist_ok=True)

    try:
        fst_path = work_dir / "ArxivSpec.fst"
        fst_path.write_text(synthesize_fstar_spec(obligations), encoding="utf-8")
        lowstar_path = work_dir / "ArxivLowStar.fst"
        lowstar_path.write_text(synthesize_fstar_lowstar_c_module(obligations), encoding="utf-8")

        escapes = scan_prover_escape_hatches("fstar", [fst_path, lowstar_path])
        soundness_ok = len(escapes) == 0
        artifacts: Dict[str, str] = {
            "fstar_spec": str(fst_path),
            "fstar_lowstar_spec": str(lowstar_path),
        }

        if not fstar_info["available"]:
            return ProverVerificationResult(
                backend="fstar",
                status="skipped_unavailable",
                passed=False,
                kernel_or_solver_verified=False,
                venue="missing",
                ast_coupling_passed=coupling_ok,
                ast_coupling_errors=coupling_errors,
                soundness_audit_passed=soundness_ok,
                escape_hatches_found=escapes,
                obligations_checked=list(obligations.obligation_ids),
                libraries_used=["FStar.UInt64", "FStar.List.Tot", "LowStar_HACL_discipline", "Z3"],
                artifact_paths=artifacts if output_dir is not None else {},
                duration_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                output_excerpt="F* unavailable; run `--provision-verifiers --formal-backends fstar`.",
            )

        fstar_exe = str(fstar_info["executable"])
        env = dict(os.environ)
        prepend = [str(Path(fstar_exe).parent)]
        if fstar_info.get("z3_executable"):
            prepend.append(str(Path(str(fstar_info["z3_executable"])).parent))
        env["PATH"] = os.pathsep.join(prepend + [env.get("PATH", "")])

        cmd = [fstar_exe, "--warn_error", "@241"]
        if fstar_info.get("z3_executable") and Path(str(fstar_info["z3_executable"])).is_file():
            cmd.extend(["--smt", str(fstar_info["z3_executable"])])
        cmd.append(str(fst_path))

        proc = subprocess.run(
            cmd,
            cwd=str(work_dir),
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_sec,
            creationflags=_CREATE_NO_WINDOW,
        )
        out = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
        smt_ok = proc.returncode == 0
        libs_used = ["FStar.UInt64", "FStar.List.Tot", "LowStar_HACL_discipline", "Z3"]

        # Optional KaRaMeL (`krml`) + F* Custard verified C extraction when bundled in cache
        krml_bin = _locate_krml_executable(fstar_exe) if extract_c_with_krml else None
        if smt_ok and soundness_ok and krml_bin is not None:
            c_out_dir = work_dir / "fstar_c"
            c_out_dir.mkdir(parents=True, exist_ok=True)
            z3_args: List[str] = []
            if fstar_info.get("z3_executable") and Path(str(fstar_info["z3_executable"])).is_file():
                z3_args = ["--smt", str(fstar_info["z3_executable"])]

            # Step 1: check & cache ArxivLowStar.fst.checked (required for F* 2026 cross-module inlining)
            proc_chk = subprocess.run(
                [fstar_exe, "--warn_error", "@241", "--cache_checked_modules", *z3_args, str(lowstar_path)],
                cwd=str(work_dir),
                env=env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout_sec,
                creationflags=_CREATE_NO_WINDOW,
            )
            krml_file = work_dir / "ArxivLowStar.krml"
            if proc_chk.returncode == 0:
                # Step 2: emit .krml AST via F* Custard KrmlC backend
                proc_cg = subprocess.run(
                    [
                        fstar_exe,
                        "--warn_error",
                        "@241",
                        "--codegen",
                        "KrmlC",
                        "--custard_entry_module",
                        "ArxivLowStar",
                        "-o",
                        str(krml_file),
                        *z3_args,
                        str(lowstar_path),
                    ],
                    cwd=str(work_dir),
                    env=env,
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=timeout_sec,
                    creationflags=_CREATE_NO_WINDOW,
                )
                if proc_cg.returncode == 0 and krml_file.is_file():
                    proc_krml = subprocess.run(
                        [
                            str(krml_bin),
                            "-skip-compilation",
                            "-tmpdir",
                            str(c_out_dir),
                            str(krml_file),
                        ],
                        cwd=str(work_dir),
                        env=env,
                        stdin=subprocess.DEVNULL,
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        timeout=timeout_sec,
                        creationflags=_CREATE_NO_WINDOW,
                    )
                    if proc_krml.returncode == 0:
                        c_candidates = sorted(c_out_dir.glob("*.c"))
                        h_candidates = sorted(c_out_dir.glob("*.h"))
                        if c_candidates:
                            # Copy canonical ArxivSpec.c / ArxivSpec.h alongside KaRaMeL output
                            canon_c = c_out_dir / "ArxivSpec.c"
                            if c_candidates[0] != canon_c:
                                canon_c.write_text(c_candidates[0].read_text(encoding="utf-8", errors="replace"), encoding="utf-8")
                            artifacts["karamel_extracted_c"] = str(canon_c)
                            if h_candidates:
                                canon_h = c_out_dir / "ArxivSpec.h"
                                if h_candidates[0] != canon_h:
                                    canon_h.write_text(h_candidates[0].read_text(encoding="utf-8", errors="replace"), encoding="utf-8")
                                artifacts["karamel_extracted_h"] = str(canon_h)
                            libs_used.append("KaRaMeL_C_extract")

        all_ok = bool(smt_ok and coupling_ok and soundness_ok)
        counterexamples = list(coupling_errors)
        if not smt_ok:
            counterexamples.append(out[-300:] or f"fstar.exe exited with {proc.returncode}")

        return ProverVerificationResult(
            backend="fstar",
            status="verified" if all_ok else "failed",
            passed=all_ok,
            kernel_or_solver_verified=smt_ok,
            venue=str(fstar_info["venue"]),
            ast_coupling_passed=coupling_ok,
            ast_coupling_errors=coupling_errors,
            soundness_audit_passed=soundness_ok,
            escape_hatches_found=escapes,
            obligations_checked=list(obligations.obligation_ids),
            libraries_used=libs_used,
            counterexamples=counterexamples[:10],
            artifact_paths=artifacts if output_dir is not None else {},
            duration_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            output_excerpt=out[-700:],
        )
    finally:
        if temp_ctx is not None:
            temp_ctx.cleanup()
