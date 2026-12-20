"""
Rocq Prover (>= 9.0, formerly Coq) + MathComp 2.6 (`finset`, `fintype`, `fingraph`, `order`)
+ Opam/Dune + OCaml `Extraction` + `rocqchk` Verifier (`rocq_mathcomp_verifier.py`).

Emits a Dune-managed Rocq project (`dune-project`, `dune`, `_CoqProject`, `ArxivSpec.v`,
`AxiomAudit.v`, `ExtractOracle.v`) importing `mathcomp.boot` (`finset`/`fintype`/`fingraph`)
and `mathcomp.order`, proving finite-state multi-step privilege-escalation non-reachability
via `connect`, paper-specific `AlgorithmProofProfile` theorems, and emitting verified OCaml
reference code (`ArxivSpecExtract.ml`) alongside standalone `rocqchk` kernel replay.
"""

from __future__ import annotations

import platform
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
from ..verifier_provisioner import DOCKER_IMAGE_ROCQ, detect_rocq, run_in_verifier_container

_CREATE_NO_WINDOW: int = 0x08000000 if platform.system() == "Windows" else 0


def _build_rocq_profile_theorems(obligations: ProofObligationSet) -> str:
    """Emits paper-specific & dynamic-spec Rocq/MathComp definitions and kernel proofs."""
    prof = obligations.algorithm_profile
    blocks: List[str] = []

    if prof.has_profile("apc_six_gate"):
        blocks.append(
            f"""
(* Paper-specific profile: arXiv:2608.15888 APC 6-Gate PDP, 6D Budget & k-Tuple Composition *)
Definition evaluate_apc_six_gates (c1 c2 c3 c4 c5 c6 : bool) : bool :=
  c1 && c2 && c3 && c4 && c5 && c6.

Theorem apc_six_gates_conjunctive (c1 c2 c3 c4 c5 c6 : bool) :
  evaluate_apc_six_gates c1 c2 c3 c4 c5 c6 = true <->
  (c1 = true /\\ c2 = true /\\ c3 = true /\\ c4 = true /\\ c5 = true /\\ c6 = true).
Proof.
  rewrite /evaluate_apc_six_gates; split.
  - by move=> /andP[/andP[/andP[/andP[/andP[-> ->] ->] ->] ->] ->].
  - by move=> [-> [-> [-> [-> [-> ->]]]]].
Qed.

Record budget_6d := Budget6D {{
  b_blast : nat;
  b_irrev : nat;
  b_depth : nat;
  b_sens  : nat;
  b_xdom  : bool;
  b_cost  : nat
}}.

Definition check_budget_6d (lim cur : budget_6d) (db di depth sens dcost : nat) (dxdom : bool)
  : option budget_6d :=
  let nb := (b_blast cur + db)%N in
  let ni := (b_irrev cur + di)%N in
  let ns := maxn (b_sens cur) sens in
  let nd := maxn (b_depth cur) depth in
  let nx := b_xdom cur || dxdom in
  let nc := (b_cost cur + dcost)%N in
  if (nb <= b_blast lim)%N && (ni <= b_irrev lim)%N && (depth <= b_depth lim)%N &&
     (ns <= b_sens lim)%N && ((~~ nx) || b_xdom lim) && (nc <= b_cost lim)%N
  then Some (Budget6D nb ni nd ns nx nc)
  else None.

Theorem budget_6d_monotone (lim cur nxt : budget_6d) (db di depth sens dcost : nat) (dxdom : bool) :
  check_budget_6d lim cur db di depth sens dcost dxdom = Some nxt ->
  (b_blast cur <= b_blast nxt)%N /\\ (b_irrev cur <= b_irrev nxt)%N /\\
  (b_cost cur <= b_cost nxt)%N /\\ (b_blast nxt <= b_blast lim)%N /\\ (b_cost nxt <= b_cost lim)%N.
Proof.
  rewrite /check_budget_6d.
  case: ifP => // /andP[/andP[/andP[/andP[/andP[hb _] _] _] _] hc] [<-] /=.
  repeat split; try exact: leq_addr; assumption.
Qed.

Fixpoint is_subseq (pat hist : seq nat) : bool :=
  match pat, hist with
  | [::], _ => true
  | _ :: _, [::] => false
  | p :: ps, h :: hs => if p == h then is_subseq ps hs else is_subseq (p :: ps) hs
  end.

Theorem ktuple_subseq_monotone (pat hist : seq nat) (ev : nat) :
  is_subseq pat hist -> is_subseq pat (rcons hist ev).
Proof.
  elim: hist pat => [|h hs ih] [|p ps] //=.
  case: ifP => _.
  - exact: ih.
  - exact: (ih (p :: ps)).
Qed.

Theorem apc_coupled_budget_limits_valid :
  (0 < {prof.apc_max_blast_radius})%Z /\\ (0 < {prof.apc_max_depth})%Z /\\ (0 <= {prof.apc_max_cost_micro})%Z.
Proof. lia. Qed.
"""
        )

    if prof.has_profile("conformal_detection"):
        blocks.append(
            f"""
(* Paper-specific profile: arXiv:2610.09167 Split-Conformal p-Value & Persist-m Streak *)
Definition conformal_p_micro (count_ge n_cal : nat) : nat :=
  ((1 + minn count_ge n_cal) * 1000000) %/ (n_cal + 1).

Lemma conformal_p_scale_upper (count_ge n_cal scale : nat) :
  (((1 + minn count_ge n_cal) * scale) %/ (n_cal + 1) <= scale)%N.
Proof.
  have hle : (1 + minn count_ge n_cal <= n_cal + 1)%N by rewrite addnC leq_add2r geq_minr.
  have hnum : ((1 + minn count_ge n_cal) * scale <= (n_cal + 1) * scale)%N by rewrite leq_mul2r hle orbT.
  have hpos : (0 < n_cal + 1)%N by rewrite addn1.
  by apply: (leq_trans (leq_div2r (n_cal + 1) hnum)); rewrite mulKn.
Qed.

Theorem conformal_p_micro_upper (count_ge n_cal : nat) :
  (conformal_p_micro count_ge n_cal <= 1000000)%N.
Proof.
  exact: conformal_p_scale_upper.
Qed.

Theorem conformal_coupled_params_valid :
  (1 <= {prof.conformal_calibration_n})%Z /\\ (1 <= {prof.conformal_persist_length})%Z.
Proof. lia. Qed.
"""
        )

    if prof.has_profile("taint_egress_control"):
        blocks.append(
            f"""
(* Paper-specific profile: arXiv:2503.00061 Taint-Bound Tool Call & Egress Control *)
Definition egress_allowed (is_https is_allowed_host is_private_ip is_tainted : bool) (payload max_b : nat) : bool :=
  is_https && is_allowed_host && (~~ is_private_ip) && (~~ is_tainted) && (payload <= max_b)%N.

Theorem egress_denies_tainted_or_private (h a p t : bool) (pb mb : nat) :
  t || p || (~~ h) -> egress_allowed h a p t pb mb = false.
Proof.
  by case: h; case: a; case: p; case: t.
Qed.

Theorem egress_max_payload_valid : (0 <= {prof.egress_max_payload_bytes})%Z.
Proof. lia. Qed.
"""
        )

    if prof.has_profile("fail_closed_unimplemented"):
        blocks.append(
            """
(* Paper-specific profile: arXiv:2511.10720 Fail-Closed Unimplemented Refusal *)
Definition fail_closed_refusal (implemented : bool) : bool := implemented.

Theorem unimplemented_fails_closed : fail_closed_refusal false = false.
Proof. by []. Qed.
"""
        )

    for pb in obligations.spec_parameter_bounds:
        lo_op = "<" if pb.min_exclusive else "<="
        hi_op = "<" if pb.max_exclusive else "<="
        blocks.append(
            f"Definition dynamic_param_{pb.name} : Z := ({pb.value_micro})%Z.\n"
            f"Theorem dynamic_param_{pb.name}_valid : ({pb.min_micro} {lo_op} dynamic_param_{pb.name} /\\ dynamic_param_{pb.name} {hi_op} {pb.max_micro})%Z.\n"
            f"Proof. unfold dynamic_param_{pb.name}; lia. Qed."
        )

    return "\n".join(blocks)


def synthesize_rocq_mathcomp_project(obligations: ProofObligationSet) -> Dict[str, str]:
    """Synthesizes `dune-project`, `dune`, `_CoqProject`, `ArxivSpec.v`, `AxiomAudit.v`, and `ExtractOracle.v`."""
    ind_goal = (
        "(0 <= coupled_indicator_count)%Z"
        if obligations.allows_zero_indicators
        else "(0 < coupled_indicator_count)%Z"
    )
    profile_v = _build_rocq_profile_theorems(obligations)
    spec_v = f"""(* Auto-generated 1-to-1 AST-coupled Rocq + MathComp 2.6 specification for arXiv:{obligations.arxiv_id} *)
From Stdlib Require Import ZArith Lia Bool List.
From mathcomp Require Import boot order.
Import Order.POrderTheory.
Set Implicit Arguments.
Unset Strict Implicit.
Unset Printing Implicit Defensive.

Section ArxivCoupledSpec.

Definition coupled_alpha_micro : Z := ({obligations.alpha_micro_signed})%Z.
Definition coupled_tau_micro : Z := ({obligations.tau_micro_signed})%Z.
Definition coupled_indicator_count : Z := ({obligations.indicator_count})%Z.
Definition coupled_nonce_cap : nat := {obligations.nonce_capacity}.

Theorem coupled_alpha_valid : (0 < coupled_alpha_micro <= 1000000)%Z.
Proof. unfold coupled_alpha_micro; lia. Qed.

Theorem coupled_tau_valid : (0 <= coupled_tau_micro <= 1000000)%Z.
Proof. unfold coupled_tau_micro; lia. Qed.

Theorem coupled_nonce_cap_valid : (0 < Z.of_nat coupled_nonce_cap <= 1000000)%Z.
Proof. unfold coupled_nonce_cap; lia. Qed.

Theorem coupled_indicators_valid : {ind_goal}.
Proof. unfold coupled_indicator_count; lia. Qed.

(* Finite-state multi-step privilege-escalation non-reachability via MathComp finset + fingraph + order *)
Definition cap_set := {{set 'I_4}}.

Definition confined_step (root : cap_set) : rel cap_set :=
  fun s1 s2 => (s1 \\subset root) && (s2 \\subset s1).

Lemma confined_step_preserves_root (root s1 s2 : cap_set) :
  confined_step root s1 s2 -> s2 \\subset root.
Proof.
  by move=> /andP[h1 h2]; exact: subset_trans h2 h1.
Qed.

Theorem no_multi_step_privilege_escalation (root s0 s1 : cap_set) :
  s0 \\subset root ->
  connect (confined_step root) s0 s1 ->
  s1 \\subset root.
Proof.
  move=> h0 /connectP[p].
  elim: p s0 h0 => [|x p ih] s0 h0 /=.
  - by move=> _ ->.
  - move=> /andP[hstep hp] hlast.
    exact: (ih x (confined_step_preserves_root hstep) hp hlast).
Qed.

Theorem finset_meet_order_narrowing (p c : cap_set) :
  ((p :&: c) \\subset p) && ((p :&: c) \\subset c).
Proof.
  by rewrite subsetIl subsetIr.
Qed.

(* Finite sequence / wildcard meet-semilattice using MathComp ssreflect eqType & mem *)
Definition dim_mask := option (seq nat).

Definition allows_dim (d : dim_mask) (x : nat) : bool :=
  match d with
  | None => true
  | Some xs => x \\in xs
  end.

Definition meet_dim (a b : dim_mask) : dim_mask :=
  match a, b with
  | None, y => y
  | Some xs, None => Some xs
  | Some xs, Some ys => Some [seq u <- xs | u \\in ys]
  end.

Theorem meet_dim_monotone (a b : dim_mask) (x : nat) :
  allows_dim (meet_dim a b) x -> allows_dim a x && allows_dim b x.
Proof.
  case: a => [xs|] /=; case: b => [ys|] /=; rewrite ?andbT //.
  by rewrite mem_filter => /andP[hy hx]; rewrite hx hy.
Qed.

Record scope_mask := ScopeMask {{
  res_dim : dim_mask;
  act_dim : dim_mask;
  dom_dim : dim_mask;
  prohibs : seq nat;
  seqs    : seq nat
}}.

Definition scope_allows (s : scope_mask) (r a d : nat) : bool :=
  allows_dim (res_dim s) r && allows_dim (act_dim s) a && allows_dim (dom_dim s) d.

Definition meet_scope (p c : scope_mask) : scope_mask :=
  ScopeMask
    (meet_dim (res_dim p) (res_dim c))
    (meet_dim (act_dim p) (act_dim c))
    (meet_dim (dom_dim p) (dom_dim c))
    (prohibs p ++ prohibs c)
    (seqs p ++ seqs c).

Theorem meet_scope_monotone (p c : scope_mask) (r a d : nat) :
  scope_allows (meet_scope p c) r a d -> scope_allows p r a d && scope_allows c r a d.
Proof.
  rewrite /scope_allows /meet_scope /=.
  move=> /andP[/andP[hr ha] hd].
  move/meet_dim_monotone: hr => /andP[hrp hrc].
  move/meet_dim_monotone: ha => /andP[hap hac].
  move/meet_dim_monotone: hd => /andP[hdp hdc].
  by rewrite hrp hap hdp hrc hac hdc.
Qed.

Theorem prohibitions_accumulate (p c : scope_mask) (k : nat) :
  (k \\in prohibs p) || (k \\in prohibs c) -> k \\in prohibs (meet_scope p c).
Proof.
  by rewrite /meet_scope /= mem_cat.
Qed.

(* Bounded-capacity anti-replay nonce store *)
Definition record_nonce (cap : nat) (seen : seq nat) (n : nat) : option (seq nat) :=
  if (n \\in seen) || (cap <= size seen)%N then None
  else Some (n :: seen).

Theorem record_nonce_rejects_replay (cap : nat) (seen : seq nat) (n : nat) :
  (n \\in seen) -> record_nonce cap seen n = None.
Proof.
  by move=> h; rewrite /record_nonce h.
Qed.

Theorem record_nonce_rejects_overflow (cap : nat) (seen : seq nat) (n : nat) :
  (cap <= size seen)%N -> record_nonce cap seen n = None.
Proof.
  by move=> h; rewrite /record_nonce h orbT.
Qed.

(* Two-point taint lattice non-declassification *)
Definition combine_taint (a b : bool) : bool := a || b.
Definition propagate_taint (tainted auth : bool) : bool := tainted && ~~ auth.

Theorem taint_non_declassification (a b : bool) :
  a || b -> combine_taint a b = true.
Proof. by []. Qed.

Theorem taint_requires_authorization (t : bool) :
  t = true -> propagate_taint t false = true.
Proof. by move->. Qed.
{profile_v}

End ArxivCoupledSpec.
"""
    axiom_v = """From ArxivSpec Require Import ArxivSpec.
Print Assumptions coupled_alpha_valid.
Print Assumptions coupled_tau_valid.
Print Assumptions no_multi_step_privilege_escalation.
Print Assumptions meet_scope_monotone.
Print Assumptions prohibitions_accumulate.
Print Assumptions record_nonce_rejects_replay.
Print Assumptions taint_non_declassification.
"""
    extract_v = """From Stdlib Require Import Extraction.
From ArxivSpec Require Import ArxivSpec.
Extraction "ArxivSpecExtract.ml" meet_dim meet_scope record_nonce combine_taint propagate_taint.
"""
    dune_project = "(lang dune 3.21)\n(using rocq 0.11)\n(name arxiv_spec)\n"
    dune_file = (
        "(rocq.theory\n"
        " (name ArxivSpec)\n"
        " (theories Stdlib HB elpi mathcomp.boot mathcomp.order)\n"
        " (modules ArxivSpec AxiomAudit))\n"
    )
    coq_project = "-R . ArxivSpec\nArxivSpec.v\nAxiomAudit.v\n"
    return {
        "dune-project": dune_project,
        "dune": dune_file,
        "_CoqProject": coq_project,
        "ArxivSpec.v": spec_v,
        "AxiomAudit.v": axiom_v,
        "ExtractOracle.v": extract_v,
    }


def verify_with_rocq(
    source_code: str,
    arxiv_id: str,
    *,
    spec: Optional[PaperSpecification] = None,
    output_dir: Optional[Path] = None,
    timeout_sec: float = 180.0,
) -> ProverVerificationResult:
    """Verifies generated code obligations with Rocq 9 + MathComp 2.6 + Dune + Extraction + `rocqchk`."""
    t0 = time.perf_counter()
    obligations = extract_proof_obligations(source_code, arxiv_id, spec=spec)
    coupling_ok, coupling_errors = obligations.validate_coupling()
    rocq_info = detect_rocq()

    temp_ctx: Optional[tempfile.TemporaryDirectory[str]] = None
    if output_dir is None:
        temp_ctx = tempfile.TemporaryDirectory(prefix=f"a2c_rocq_{obligations.ident_slug}_")
        work_dir = Path(temp_ctx.name)
    else:
        work_dir = Path(output_dir)
        work_dir.mkdir(parents=True, exist_ok=True)

    try:
        files = synthesize_rocq_mathcomp_project(obligations)
        written: Dict[str, str] = {}
        for fname, content in files.items():
            fp = work_dir / fname
            fp.write_text(content, encoding="utf-8")
            written[fname] = str(fp)

        escapes = scan_prover_escape_hatches("rocq", [work_dir / "ArxivSpec.v", work_dir / "AxiomAudit.v"])
        soundness_ok = len(escapes) == 0

        if not rocq_info["available"]:
            return ProverVerificationResult(
                backend="rocq",
                status="skipped_unavailable",
                passed=False,
                kernel_or_solver_verified=False,
                venue="missing",
                ast_coupling_passed=coupling_ok,
                ast_coupling_errors=coupling_errors,
                soundness_audit_passed=soundness_ok,
                escape_hatches_found=escapes,
                obligations_checked=list(obligations.obligation_ids),
                libraries_used=["mathcomp.boot.finset", "mathcomp.boot.fingraph", "mathcomp.order", "dune", "rocqchk"],
                artifact_paths=written if output_dir is not None else {},
                duration_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                output_excerpt="Rocq + MathComp unavailable; run `--provision-verifiers --formal-backends rocq`.",
            )

        shell_script = (
            "set -eu; "
            "if command -v dune >/dev/null 2>&1 && dune build --root=. --build-dir=/tmp/dune_build >/dev/null 2>&1; then "
            "  BUILD_DIR=/tmp/dune_build/default; "
            "else "
            "  BUILD_DIR=.; "
            "  if command -v rocq >/dev/null 2>&1; then "
            "    rocq compile -R . ArxivSpec ArxivSpec.v && rocq compile -R . ArxivSpec AxiomAudit.v; "
            "  else "
            "    coqc -R . ArxivSpec ArxivSpec.v && coqc -R . ArxivSpec AxiomAudit.v; "
            "  fi; "
            "fi; "
            "if command -v rocq >/dev/null 2>&1; then "
            "  rocq compile -R \"${BUILD_DIR}\" ArxivSpec AxiomAudit.v; "
            "  rocq compile -R \"${BUILD_DIR}\" ArxivSpec ExtractOracle.v >/dev/null 2>&1 || true; "
            "else "
            "  coqc -R \"${BUILD_DIR}\" ArxivSpec AxiomAudit.v; "
            "  coqc -R \"${BUILD_DIR}\" ArxivSpec ExtractOracle.v >/dev/null 2>&1 || true; "
            "fi; "
            "echo '---ROCQCHK_START---'; "
            "if command -v rocqchk >/dev/null 2>&1; then "
            "  rocqchk -silent -o -R \"${BUILD_DIR}\" ArxivSpec -norec ArxivSpec.ArxivSpec; "
            "elif command -v coqchk >/dev/null 2>&1; then "
            "  coqchk -silent -o -R \"${BUILD_DIR}\" ArxivSpec -norec ArxivSpec.ArxivSpec; "
            "fi"
        )

        if rocq_info["venue"] == "docker":
            rc, out_s, err_s = run_in_verifier_container(
                DOCKER_IMAGE_ROCQ,
                ["sh", "-ec", shell_script],
                work_dir,
                timeout_sec=timeout_sec,
            )
            full_out = (out_s + "\n" + err_s).strip()
        else:
            proc = subprocess.run(
                ["sh", "-ec", shell_script],
                cwd=str(work_dir),
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout_sec,
                creationflags=_CREATE_NO_WINDOW,
            )
            rc = int(proc.returncode)
            full_out = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()

        axiom_section = full_out.split("---ROCQCHK_START---", 1)[0]
        closed_count = axiom_section.count("Closed under the global context")
        axioms_found: List[str] = []
        if "Axioms:" in axiom_section:
            axioms_found.append("Unexpected Rocq axiom reported by Print Assumptions")
            soundness_ok = False

        libs = ["rocq_kernel", "mathcomp.boot.finset", "mathcomp.boot.fingraph", "mathcomp.order", "opam_dune", "rocqchk"]
        ml_file = work_dir / "ArxivSpecExtract.ml"
        if ml_file.is_file():
            written["ocaml_extracted_oracle"] = str(ml_file)
            libs.append("OCaml_Extraction")

        kernel_ok = rc == 0 and closed_count >= 7
        all_ok = bool(kernel_ok and coupling_ok and soundness_ok)
        counterexamples = list(coupling_errors)
        if not kernel_ok:
            counterexamples.append(full_out[-300:] or f"Rocq exited with {rc}")

        return ProverVerificationResult(
            backend="rocq",
            status="verified" if all_ok else "failed",
            passed=all_ok,
            kernel_or_solver_verified=kernel_ok,
            venue=str(rocq_info["venue"]),
            ast_coupling_passed=coupling_ok,
            ast_coupling_errors=coupling_errors,
            soundness_audit_passed=soundness_ok,
            escape_hatches_found=escapes,
            axioms_or_assumptions=axioms_found,
            obligations_checked=list(obligations.obligation_ids),
            libraries_used=libs,
            counterexamples=counterexamples[:10],
            artifact_paths=written if output_dir is not None else {},
            duration_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            output_excerpt=full_out[-700:],
        )
    finally:
        if temp_ctx is not None:
            temp_ctx.cleanup()
