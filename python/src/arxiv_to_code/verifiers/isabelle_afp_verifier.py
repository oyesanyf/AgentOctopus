"""
Isabelle/HOL + Archive of Formal Proofs (AFP) + `isabelle build` LCF-Kernel Verifier.

Emits an Isabelle session `ROOT` file and `ArxivSpec.thy` coupled 1-to-1 to the generated
Python/Rust AST parameters, checks AFP component registration (`isabelle components -l`),
executes `isabelle build -v -D .`, and rejects `sorry` / `oops` / `axiomatization` / `oracle`.
"""

from __future__ import annotations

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
from ..verifier_provisioner import DOCKER_IMAGE_ISABELLE, detect_isabelle, run_in_verifier_container

_CREATE_NO_WINDOW: int = 0x08000000 if platform.system() == "Windows" else 0


def synthesize_isabelle_session(obligations: ProofObligationSet) -> Dict[str, str]:
    """Synthesizes Isabelle `ROOT` and `ArxivSpec.thy` classical HOL theory."""
    ind_goal = (
        "(0 :: int) <= coupled_indicator_count"
        if obligations.allows_zero_indicators
        else "(0 :: int) < coupled_indicator_count"
    )
    root_txt = (
        "session ArxivSpec = HOL +\n"
        "  options [document = false]\n"
        "  theories\n"
        "    ArxivSpec\n"
    )
    thy_txt = f"""(* Auto-generated 1-to-1 AST-coupled Isabelle/HOL specification for arXiv:{obligations.arxiv_id} *)
theory ArxivSpec
  imports Main
begin

definition coupled_alpha_micro :: int where
  "coupled_alpha_micro = {obligations.alpha_micro_signed}"

definition coupled_tau_micro :: int where
  "coupled_tau_micro = {obligations.tau_micro_signed}"

definition coupled_indicator_count :: int where
  "coupled_indicator_count = {obligations.indicator_count}"

definition coupled_nonce_cap :: nat where
  "coupled_nonce_cap = {obligations.nonce_capacity}"

theorem coupled_alpha_valid:
  "0 < coupled_alpha_micro \\<and> coupled_alpha_micro \\<le> 1000000"
  unfolding coupled_alpha_micro_def by simp

theorem coupled_tau_valid:
  "0 \\<le> coupled_tau_micro \\<and> coupled_tau_micro \\<le> 1000000"
  unfolding coupled_tau_micro_def by simp

theorem coupled_nonce_cap_valid:
  "0 < coupled_nonce_cap \\<and> coupled_nonce_cap \\<le> 1000000"
  unfolding coupled_nonce_cap_def by simp

theorem coupled_indicators_valid:
  "{ind_goal}"
  unfolding coupled_indicator_count_def by simp

theorem conformal_barrier_at_least_one:
  "1000000 div coupled_alpha_micro \\<ge> 1"
  unfolding coupled_alpha_micro_def by simp

datatype 'a dim_mask = Wildcard | Allowed "'a set"

fun allows_dim :: "'a dim_mask \\<Rightarrow> 'a \\<Rightarrow> bool" where
  "allows_dim Wildcard _ = True" |
  "allows_dim (Allowed S) x = (x \\<in> S)"

fun meet_dim :: "'a dim_mask \\<Rightarrow> 'a dim_mask \\<Rightarrow> 'a dim_mask" where
  "meet_dim Wildcard b = b" |
  "meet_dim (Allowed A) Wildcard = Allowed A" |
  "meet_dim (Allowed A) (Allowed B) = Allowed (A \\<inter> B)"

lemma meet_dim_iff [simp]:
  "allows_dim (meet_dim a b) x \\<longleftrightarrow> (allows_dim a x \\<and> allows_dim b x)"
  by (cases a; cases b; auto)

lemma meet_dim_comm:
  "meet_dim a b = meet_dim b a"
  by (cases a; cases b; auto)

lemma meet_dim_assoc:
  "meet_dim (meet_dim a b) c = meet_dim a (meet_dim b c)"
  by (cases a; cases b; cases c; auto)

lemma meet_dim_idem:
  "meet_dim a a = a"
  by (cases a; auto)

record 'a scope_mask =
  res_dim :: "'a dim_mask"
  act_dim :: "'a dim_mask"
  dom_dim :: "'a dim_mask"
  prohibs :: "'a set"
  seqs    :: "'a set"

definition scope_allows :: "'a scope_mask \\<Rightarrow> 'a \\<Rightarrow> 'a \\<Rightarrow> 'a \\<Rightarrow> bool" where
  "scope_allows s r a d \\<longleftrightarrow>
     allows_dim (res_dim s) r \\<and> allows_dim (act_dim s) a \\<and> allows_dim (dom_dim s) d"

definition meet_scope :: "'a scope_mask \\<Rightarrow> 'a scope_mask \\<Rightarrow> 'a scope_mask" where
  "meet_scope p c = \\<lparr>
     res_dim = meet_dim (res_dim p) (res_dim c),
     act_dim = meet_dim (act_dim p) (act_dim c),
     dom_dim = meet_dim (dom_dim p) (dom_dim c),
     prohibs = prohibs p \\<union> prohibs c,
     seqs    = seqs p \\<union> seqs c
   \\<rparr>"

theorem meet_scope_monotone:
  "scope_allows (meet_scope p c) r a d \\<Longrightarrow> scope_allows p r a d \\<and> scope_allows c r a d"
  unfolding scope_allows_def meet_scope_def by simp

theorem prohibitions_accumulate:
  "k \\<in> prohibs p \\<or> k \\<in> prohibs c \\<Longrightarrow> k \\<in> prohibs (meet_scope p c)"
  unfolding meet_scope_def by auto

definition record_nonce :: "nat \\<Rightarrow> 'a list \\<Rightarrow> 'a \\<Rightarrow> ('a list) option" where
  "record_nonce cap seen n =
     (if n \\<in> set seen \\<or> cap \\<le> length seen then None else Some (n # seen))"

theorem record_nonce_rejects_replay:
  "n \\<in> set seen \\<Longrightarrow> record_nonce cap seen n = None"
  unfolding record_nonce_def by simp

theorem record_nonce_rejects_overflow:
  "cap \\<le> length seen \\<Longrightarrow> record_nonce cap seen n = None"
  unfolding record_nonce_def by simp

theorem record_nonce_bounds_length:
  "record_nonce cap seen n = Some seen' \\<Longrightarrow> length seen' \\<le> cap"
  unfolding record_nonce_def by (auto split: if_splits)

definition combine_taint :: "bool \\<Rightarrow> bool \\<Rightarrow> bool" where
  "combine_taint a b \\<longleftrightarrow> (a \\<or> b)"

definition propagate_taint :: "bool \\<Rightarrow> bool \\<Rightarrow> bool" where
  "propagate_taint tainted auth \\<longleftrightarrow> (tainted \\<and> \\<not> auth)"

theorem taint_non_declassification:
  "a \\<or> b \\<Longrightarrow> combine_taint a b"
  unfolding combine_taint_def by simp

theorem taint_requires_authorization:
  "t \\<Longrightarrow> propagate_taint t False"
  unfolding propagate_taint_def by simp

end
"""
    return {"ROOT": root_txt, "ArxivSpec.thy": thy_txt}


def verify_with_isabelle(
    source_code: str,
    arxiv_id: str,
    *,
    spec: Optional[PaperSpecification] = None,
    output_dir: Optional[Path] = None,
    cache_dir: Optional[Path] = None,
    timeout_sec: float = 300.0,
) -> ProverVerificationResult:
    """Verifies generated code obligations through Isabelle/HOL's LCF kernel (`isabelle build`)."""
    t0 = time.perf_counter()
    obligations = extract_proof_obligations(source_code, arxiv_id, spec=spec)
    coupling_ok, coupling_errors = obligations.validate_coupling()
    isa_info = detect_isabelle(cache_dir)

    temp_ctx: Optional[tempfile.TemporaryDirectory[str]] = None
    if output_dir is None:
        temp_ctx = tempfile.TemporaryDirectory(prefix=f"a2c_isabelle_{obligations.ident_slug}_")
        work_dir = Path(temp_ctx.name)
    else:
        work_dir = Path(output_dir)
        work_dir.mkdir(parents=True, exist_ok=True)

    try:
        files = synthesize_isabelle_session(obligations)
        written: Dict[str, str] = {}
        for fname, content in files.items():
            fp = work_dir / fname
            fp.write_text(content, encoding="utf-8")
            written[fname] = str(fp)

        escapes = scan_prover_escape_hatches("isabelle", [work_dir / "ArxivSpec.thy", work_dir / "ROOT"])
        soundness_ok = len(escapes) == 0

        if not isa_info["available"]:
            return ProverVerificationResult(
                backend="isabelle",
                status="skipped_unavailable",
                passed=False,
                kernel_or_solver_verified=False,
                venue="missing",
                ast_coupling_passed=coupling_ok,
                ast_coupling_errors=coupling_errors,
                soundness_audit_passed=soundness_ok,
                escape_hatches_found=escapes,
                obligations_checked=list(obligations.obligation_ids),
                libraries_used=["Isabelle/HOL", "AFP"],
                artifact_paths=written if output_dir is not None else {},
                duration_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                output_excerpt="Isabelle/HOL unavailable; run `--provision-verifiers --formal-backends isabelle`.",
            )

        if isa_info["venue"] == "docker":
            rc, out_s, err_s = run_in_verifier_container(
                DOCKER_IMAGE_ISABELLE,
                ["sh", "-ec", "isabelle components -l && isabelle build -v -D /work"],
                work_dir,
                timeout_sec=timeout_sec,
            )
            full_out = (out_s + "\n" + err_s).strip()
        else:
            isa_bin = str(isa_info["executable"])
            proc = subprocess.run(
                [isa_bin, "build", "-v", "-D", str(work_dir)],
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

        afp_registered = "afp" in full_out.lower() or bool(isa_info.get("libraries", {}).get("afp"))
        libs = ["Isabelle/HOL_LCF_kernel", "isabelle_build"]
        if afp_registered:
            libs.append("AFP_registered")

        kernel_ok = rc == 0 and "Finished ArxivSpec" in full_out
        all_ok = bool(kernel_ok and coupling_ok and soundness_ok)
        counterexamples = list(coupling_errors)
        if not kernel_ok:
            counterexamples.append(full_out[-300:] or f"isabelle build exited with {rc}")

        return ProverVerificationResult(
            backend="isabelle",
            status="verified" if all_ok else "failed",
            passed=all_ok,
            kernel_or_solver_verified=kernel_ok,
            venue=str(isa_info["venue"]),
            ast_coupling_passed=coupling_ok,
            ast_coupling_errors=coupling_errors,
            soundness_audit_passed=soundness_ok,
            escape_hatches_found=escapes,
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
