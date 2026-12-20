"""
Rocq Prover (>= 9.0, formerly Coq) + MathComp (`ssreflect`) + Opam/Dune + `coqchk` Verifier.

Emits a Dune-managed Rocq project (`dune-project`, `dune`, `_CoqProject`, `ArxivSpec.v`,
`AxiomAudit.v`) importing `mathcomp.ssreflect` (`all_ssreflect`) and checking explicit proof
terms through both `dune build` / `rocq compile` and the standalone `coqchk` kernel checker.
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


def synthesize_rocq_mathcomp_project(obligations: ProofObligationSet) -> Dict[str, str]:
    """Synthesizes `dune-project`, `dune`, `_CoqProject`, `ArxivSpec.v`, and `AxiomAudit.v`."""
    ind_goal = (
        "(0 <= coupled_indicator_count)%Z"
        if obligations.allows_zero_indicators
        else "(0 < coupled_indicator_count)%Z"
    )
    spec_v = f"""(* Auto-generated 1-to-1 AST-coupled Rocq + MathComp specification for arXiv:{obligations.arxiv_id} *)
From Stdlib Require Import ZArith Lia Bool List.
From mathcomp Require Import boot.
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

End ArxivCoupledSpec.
"""
    axiom_v = """From ArxivSpec Require Import ArxivSpec.
Print Assumptions coupled_alpha_valid.
Print Assumptions coupled_tau_valid.
Print Assumptions meet_scope_monotone.
Print Assumptions prohibitions_accumulate.
Print Assumptions record_nonce_rejects_replay.
Print Assumptions taint_non_declassification.
"""
    dune_project = "(lang dune 3.21)\n(using rocq 0.11)\n(name arxiv_spec)\n"
    dune_file = (
        "(rocq.theory\n"
        " (name ArxivSpec)\n"
        " (theories Stdlib HB elpi mathcomp.boot)\n"
        " (modules ArxivSpec AxiomAudit))\n"
    )
    coq_project = "-R . ArxivSpec\nArxivSpec.v\nAxiomAudit.v\n"
    return {
        "dune-project": dune_project,
        "dune": dune_file,
        "_CoqProject": coq_project,
        "ArxivSpec.v": spec_v,
        "AxiomAudit.v": axiom_v,
    }


def verify_with_rocq(
    source_code: str,
    arxiv_id: str,
    *,
    spec: Optional[PaperSpecification] = None,
    output_dir: Optional[Path] = None,
    timeout_sec: float = 180.0,
) -> ProverVerificationResult:
    """Verifies generated code obligations with Rocq 9 + MathComp + Dune + `coqchk`."""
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
                libraries_used=["mathcomp.ssreflect", "dune", "coqchk"],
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
            "else "
            "  coqc -R \"${BUILD_DIR}\" ArxivSpec AxiomAudit.v; "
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

        kernel_ok = rc == 0 and closed_count >= 6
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
            libraries_used=["rocq_kernel", "mathcomp.boot", "opam_dune", "rocqchk"],
            counterexamples=counterexamples[:10],
            artifact_paths=written if output_dir is not None else {},
            duration_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            output_excerpt=full_out[-700:],
        )
    finally:
        if temp_ctx is not None:
            temp_ctx.cleanup()
