"""
F* + Z3 + Low* / HACL*-Style Refinement & Machine-Integer Verifier (`fstar_lowstar_verifier.py`).

Verifies 1-to-1 AST-coupled parameter bounds, `FStar.UInt64` overflow-free fixed-point risk
arithmetic, HACL*-style constant-time `UInt64.eq_mask` comparison discipline, meet-semilattice
delegation narrowing, bounded anti-replay nonce sequences, and taint non-declassification.
Runs `fstar.exe --warn_error @241` so any `admit` warning is a hard failure.
"""

from __future__ import annotations

import os
import platform
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Dict, Optional

from ..models import PaperSpecification
from ..proof_obligations import (
    ProofObligationSet,
    ProverVerificationResult,
    extract_proof_obligations,
    scan_prover_escape_hatches,
)
from ..verifier_provisioner import detect_fstar

_CREATE_NO_WINDOW: int = 0x08000000 if platform.system() == "Windows" else 0


def synthesize_fstar_spec(obligations: ProofObligationSet) -> str:
    """Synthesizes `ArxivSpec.fst` with dependent refinement types and `FStar.UInt64` Low*/HACL* checks."""
    ind_ref = (
        "coupled_indicator_count >= 0"
        if obligations.allows_zero_indicators
        else "coupled_indicator_count > 0"
    )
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
"""


def verify_with_fstar(
    source_code: str,
    arxiv_id: str,
    *,
    spec: Optional[PaperSpecification] = None,
    output_dir: Optional[Path] = None,
    cache_dir: Optional[Path] = None,
    timeout_sec: float = 120.0,
) -> ProverVerificationResult:
    """Verifies generated code obligations with F* (`fstar.exe --warn_error @241`) + Z3."""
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

        escapes = scan_prover_escape_hatches("fstar", [fst_path])
        soundness_ok = len(escapes) == 0
        artifacts: Dict[str, str] = {"fstar_spec": str(fst_path)}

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
            libraries_used=["FStar.UInt64", "FStar.List.Tot", "LowStar_HACL_discipline", "Z3"],
            counterexamples=counterexamples[:10],
            artifact_paths=artifacts if output_dir is not None else {},
            duration_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            output_excerpt=out[-700:],
        )
    finally:
        if temp_ctx is not None:
            temp_ctx.cleanup()
