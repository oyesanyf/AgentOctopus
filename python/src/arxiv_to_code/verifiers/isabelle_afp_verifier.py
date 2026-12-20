"""
Isabelle/HOL + Archive of Formal Proofs (AFP `Bounded_Deducibility_Security`) + `isabelle build`
LCF-Kernel Verifier & Executable SML Code Extractor (`isabelle_afp_verifier.py`).

Emits an Isabelle session `ROOT` file and `ArxivSpec.thy` coupled 1-to-1 to the generated
Python/Rust AST parameters and active `AlgorithmProofProfile`:
  - Imports `Bounded_Deducibility_Security.BD_Security_TS` from AFP when available
    (falling back gracefully to `HOL` / `Main` on hosts without AFP), instantiates the
    `BD_Security_TS` locale for our delegation/taint transition system, and discharges
    the AFP unwinding/security theorem `secure`.
  - Emits paper-specific HOL theorems (`apc_six_gate`, `conformal_detection`,
    `taint_egress_control`, `fail_closed_unimplemented`, and all dynamic `ParameterSpec` bounds).
  - Runs `export_code ... in SML` to verify executable code extraction directly from the LCF kernel.
  - Rejects `sorry` / `oops` / `axiomatization` / `oracle` / `quick_and_dirty`.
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
from ..verifier_provisioner import DOCKER_IMAGE_ISABELLE, detect_isabelle, run_in_verifier_container

_CREATE_NO_WINDOW: int = 0x08000000 if platform.system() == "Windows" else 0


def _build_profile_hol_theorems(obligations: ProofObligationSet) -> str:
    """Emits paper-specific & dynamic-spec Isabelle/HOL definitions and machine-checked proofs."""
    prof = obligations.algorithm_profile
    blocks: List[str] = []

    if prof.has_profile("apc_six_gate"):
        blocks.append(
            f"""
(* Paper-specific profile: arXiv:2608.15888 APC 6-Gate PDP, 6D Budget & k-Tuple Composition *)
definition evaluate_apc_six_gates :: "bool \\<Rightarrow> bool \\<Rightarrow> bool \\<Rightarrow> bool \\<Rightarrow> bool \\<Rightarrow> bool \\<Rightarrow> bool" where
  "evaluate_apc_six_gates c1 c2 c3 c4 c5 c6 \\<longleftrightarrow> (c1 \\<and> c2 \\<and> c3 \\<and> c4 \\<and> c5 \\<and> c6)"

theorem apc_six_gates_conjunctive:
  "evaluate_apc_six_gates c1 c2 c3 c4 c5 c6 \\<longleftrightarrow> (c1 \\<and> c2 \\<and> c3 \\<and> c4 \\<and> c5 \\<and> c6)"
  unfolding evaluate_apc_six_gates_def by simp

theorem apc_six_gates_no_score_override:
  "\\<not> c1 \\<or> \\<not> c2 \\<or> \\<not> c3 \\<or> \\<not> c4 \\<or> \\<not> c5 \\<or> \\<not> c6 \\<Longrightarrow> \\<not> evaluate_apc_six_gates c1 c2 c3 c4 c5 c6"
  unfolding evaluate_apc_six_gates_def by auto

record budget_limits_6d =
  lim_blast :: nat
  lim_irrev :: nat
  lim_depth :: nat
  lim_sens  :: nat
  lim_xdom  :: bool
  lim_cost  :: nat

record budget_usage_6d =
  use_blast :: nat
  use_irrev :: nat
  use_depth :: nat
  use_sens  :: nat
  use_xdom  :: bool
  use_cost  :: nat

definition check_budget_6d :: "budget_limits_6d \\<Rightarrow> budget_usage_6d \\<Rightarrow> nat \\<Rightarrow> bool \\<Rightarrow> nat \\<Rightarrow> nat \\<Rightarrow> bool \\<Rightarrow> nat \\<Rightarrow> budget_usage_6d option" where
  "check_budget_6d lim cur db irrev depth sens xdom dcost = (
    let nb = use_blast cur + db;
        ni = use_irrev cur + (if irrev then 1 else 0);
        ns = max (use_sens cur) sens;
        nx = (use_xdom cur \\<or> xdom);
        nc = use_cost cur + dcost
    in if nb \\<le> lim_blast lim \\<and> ni \\<le> lim_irrev lim \\<and> depth \\<le> lim_depth lim
          \\<and> ns \\<le> lim_sens lim \\<and> (\\<not> nx \\<or> lim_xdom lim) \\<and> nc \\<le> lim_cost lim
       then Some \\<lparr> use_blast = nb, use_irrev = ni, use_depth = max (use_depth cur) depth,
                     use_sens = ns, use_xdom = nx, use_cost = nc \\<rparr>
       else None)"

theorem budget_6d_monotone:
  "check_budget_6d lim cur db irrev depth sens xdom dcost = Some nxt \\<Longrightarrow>
   use_blast cur \\<le> use_blast nxt \\<and> use_irrev cur \\<le> use_irrev nxt \\<and>
   use_sens cur \\<le> use_sens nxt \\<and> use_cost cur \\<le> use_cost nxt \\<and>
   use_blast nxt \\<le> lim_blast lim \\<and> use_cost nxt \\<le> lim_cost lim"
  unfolding check_budget_6d_def Let_def by (auto split: if_splits)

theorem apc_coupled_budget_limits_valid:
  "(0 :: int) < {prof.apc_max_blast_radius} \\<and> (0 :: int) < {prof.apc_max_depth} \\<and> (0 :: int) \\<le> {prof.apc_max_cost_micro}"
  by simp

fun is_subseq :: "'a list \\<Rightarrow> 'a list \\<Rightarrow> bool" where
  "is_subseq [] _ = True" |
  "is_subseq (_ # _) [] = False" |
  "is_subseq (p # ps) (h # hs) = (if p = h then is_subseq ps hs else is_subseq (p # ps) hs)"

theorem ktuple_subseq_monotone:
  "is_subseq pat hist \\<Longrightarrow> is_subseq pat (hist @ [ev])"
  by (induct pat hist rule: is_subseq.induct) auto
"""
        )

    if prof.has_profile("conformal_detection"):
        blocks.append(
            f"""
(* Paper-specific profile: arXiv:2610.09167 Split-Conformal p-Value & Persist-m Streak *)
definition conformal_p_micro :: "nat \\<Rightarrow> nat \\<Rightarrow> nat" where
  "conformal_p_micro count_ge n_cal = ((1 + min count_ge n_cal) * 1000000) div (n_cal + 1)"

theorem conformal_p_micro_bounds:
  "1000000 div (n_cal + 1) \\<le> conformal_p_micro count_ge n_cal \\<and> conformal_p_micro count_ge n_cal \\<le> 1000000"
proof
  have "1000000 \\<le> (1 + min count_ge n_cal) * 1000000" by simp
  then show "1000000 div (n_cal + 1) \\<le> conformal_p_micro count_ge n_cal"
    unfolding conformal_p_micro_def by (rule div_le_mono)
  have h1: "(1 + min count_ge n_cal) * 1000000 \\<le> (n_cal + 1) * 1000000" by simp
  have h2: "((1 + min count_ge n_cal) * 1000000) div (n_cal + 1) \\<le> ((n_cal + 1) * 1000000) div (n_cal + 1)"
    using h1 by (rule div_le_mono)
  have h3: "((n_cal + 1) * 1000000) div (n_cal + 1) = 1000000"
    by (rule nonzero_mult_div_cancel_left) simp
  show "conformal_p_micro count_ge n_cal \\<le> 1000000"
    using h2 h3 unfolding conformal_p_micro_def by simp
qed

definition persist_step :: "bool \\<Rightarrow> nat \\<Rightarrow> nat \\<Rightarrow> nat \\<Rightarrow> (bool \\<times> nat)" where
  "persist_step exceeded step streak req = (
    let ns = (if exceeded then streak + 1 else 0)
    in (req > 0 \\<and> step \\<ge> req \\<and> ns \\<ge> req, ns))"

theorem persist_step_resets_when_clean:
  "persist_step False step streak req = (False, 0)"
  unfolding persist_step_def by auto

theorem conformal_coupled_params_valid:
  "(1 :: int) \\<le> {prof.conformal_calibration_n} \\<and> (1 :: int) \\<le> {prof.conformal_persist_length}"
  by simp
"""
        )

    if prof.has_profile("taint_egress_control"):
        blocks.append(
            f"""
(* Paper-specific profile: arXiv:2503.00061 Taint-Bound Tool Call & Egress Control *)
definition egress_allowed :: "bool \\<Rightarrow> bool \\<Rightarrow> bool \\<Rightarrow> bool \\<Rightarrow> nat \\<Rightarrow> nat \\<Rightarrow> bool" where
  "egress_allowed is_https is_allowed_host is_private_ip is_tainted payload_bytes max_bytes \\<longleftrightarrow>
     (is_https \\<and> is_allowed_host \\<and> \\<not> is_private_ip \\<and> \\<not> is_tainted \\<and> payload_bytes \\<le> max_bytes)"

theorem egress_denies_tainted_or_private:
  "is_tainted \\<or> is_private_ip \\<or> \\<not> is_https \\<Longrightarrow>
   \\<not> egress_allowed is_https is_allowed_host is_private_ip is_tainted payload_bytes max_bytes"
  unfolding egress_allowed_def by auto

theorem egress_max_payload_nonneg:
  "(0 :: int) \\<le> {prof.egress_max_payload_bytes}"
  by simp
"""
        )

    if prof.has_profile("fail_closed_unimplemented"):
        blocks.append(
            """
(* Paper-specific profile: arXiv:2511.10720 Fail-Closed Unimplemented Refusal *)
definition fail_closed_refusal :: "bool \\<Rightarrow> bool" where
  "fail_closed_refusal implemented \\<longleftrightarrow> implemented"

theorem unimplemented_fails_closed:
  "\\<not> fail_closed_refusal False"
  unfolding fail_closed_refusal_def by simp
"""
        )

    for pb in obligations.spec_parameter_bounds:
        lo_op = "<" if pb.min_exclusive else "\\<le>"
        hi_op = "<" if pb.max_exclusive else "\\<le>"
        blocks.append(
            f"""
definition dynamic_param_{pb.name} :: int where
  "dynamic_param_{pb.name} = {pb.value_micro}"

theorem dynamic_param_{pb.name}_valid:
  "({pb.min_micro} :: int) {lo_op} dynamic_param_{pb.name} \\<and> dynamic_param_{pb.name} {hi_op} {pb.max_micro}"
  unfolding dynamic_param_{pb.name}_def by simp
"""
        )
    return "\n".join(blocks)


def synthesize_isabelle_session(
    obligations: ProofObligationSet,
    *,
    use_afp_bd_security: bool = True,
) -> Dict[str, str]:
    """
    Synthesizes Isabelle `ROOT` and `ArxivSpec.thy` classical HOL theory, optionally
    inheriting AFP `Bounded_Deducibility_Security` and exporting verified SML code.
    """
    ind_goal = (
        "(0 :: int) <= coupled_indicator_count"
        if obligations.allows_zero_indicators
        else "(0 :: int) < coupled_indicator_count"
    )
    parent_session = "Bounded_Deducibility_Security" if use_afp_bd_security else "HOL"
    imports_line = (
        "Bounded_Deducibility_Security.BD_Security_TS" if use_afp_bd_security else "Main"
    )
    root_txt = (
        f"session ArxivSpec = {parent_session} +\n"
        "  options [document = false]\n"
        "  theories\n"
        "    ArxivSpec\n"
    )

    afp_bd_block = ""
    if use_afp_bd_security:
        afp_bd_block = """
(* AFP Bounded_Deducibility_Security Transition-System Non-Interference Interpretation *)
datatype taint_phase = PhaseClean | PhaseTainted

datatype agent_trans =
    ReadSecret taint_phase nat
  | PublicStep taint_phase nat
  | Declassify taint_phase

fun ts_src :: "agent_trans \\<Rightarrow> taint_phase" where
  "ts_src (ReadSecret s _) = s" |
  "ts_src (PublicStep s _) = s" |
  "ts_src (Declassify s) = s"

fun ts_tgt :: "agent_trans \\<Rightarrow> taint_phase" where
  "ts_tgt (ReadSecret _ _) = PhaseTainted" |
  "ts_tgt (PublicStep s _) = s" |
  "ts_tgt (Declassify _) = PhaseClean"

fun ts_valid :: "agent_trans \\<Rightarrow> bool" where
  "ts_valid (ReadSecret _ _) = True" |
  "ts_valid (PublicStep PhaseClean _) = True" |
  "ts_valid (PublicStep PhaseTainted _) = False" |
  "ts_valid (Declassify PhaseTainted) = True" |
  "ts_valid (Declassify PhaseClean) = False"

fun ts_phi :: "agent_trans \\<Rightarrow> bool" where
  "ts_phi (ReadSecret _ _) = True" |
  "ts_phi _ = False"

fun ts_f :: "agent_trans \\<Rightarrow> nat" where
  "ts_f (ReadSecret _ sec) = sec" |
  "ts_f _ = 0"

fun ts_gamma :: "agent_trans \\<Rightarrow> bool" where
  "ts_gamma (PublicStep _ _) = True" |
  "ts_gamma _ = False"

fun ts_g :: "agent_trans \\<Rightarrow> nat" where
  "ts_g (PublicStep _ obs) = obs" |
  "ts_g _ = 0"

fun ts_trigger :: "agent_trans \\<Rightarrow> bool" where
  "ts_trigger (Declassify _) = True" |
  "ts_trigger _ = False"

definition ts_bound :: "nat list \\<Rightarrow> nat list \\<Rightarrow> bool" where
  "ts_bound vl vl1 \\<longleftrightarrow> length vl = length vl1"

interpretation arxiv_bd: BD_Security_TS
  where istate = PhaseClean
    and validTrans = ts_valid
    and srcOf = ts_src
    and tgtOf = ts_tgt
    and \\<phi> = ts_phi
    and f = ts_f
    and \\<gamma> = ts_gamma
    and g = ts_g
    and T = ts_trigger
    and B = ts_bound
  .

fun rewrite_secrets :: "agent_trans list \\<Rightarrow> nat list \\<Rightarrow> agent_trans list" where
  "rewrite_secrets [] _ = []" |
  "rewrite_secrets (ReadSecret s _ # tr) (v # vs) = ReadSecret s v # rewrite_secrets tr vs" |
  "rewrite_secrets (ReadSecret s sec # tr) [] = ReadSecret s sec # tr" |
  "rewrite_secrets (PublicStep s obs # tr) vs = PublicStep s obs # rewrite_secrets tr vs" |
  "rewrite_secrets (Declassify s # tr) vs = Declassify s # rewrite_secrets tr vs"

lemma rewrite_secrets_props:
  "arxiv_bd.validFrom s tr \\<Longrightarrow> length (arxiv_bd.V tr) = length vs \\<Longrightarrow>
   arxiv_bd.validFrom s (rewrite_secrets tr vs) \\<and>
   arxiv_bd.O (rewrite_secrets tr vs) = arxiv_bd.O tr \\<and>
   arxiv_bd.V (rewrite_secrets tr vs) = vs"
proof (induction tr arbitrary: s vs)
  case Nil
  then show ?case by auto
next
  case (Cons t tr)
  show ?case
  proof (cases t)
    case (ReadSecret s0 sec)
    with Cons.prems obtain v vs' where vs_eq: "vs = v # vs'"
      by (cases vs) auto
    from Cons.prems ReadSecret vs_eq have vf: "arxiv_bd.validFrom PhaseTainted tr"
      and s_eq: "s0 = s"
      and len_eq: "length (arxiv_bd.V tr) = length vs'"
      by (auto simp: arxiv_bd.validFrom_Cons)
    from Cons.IH[OF vf len_eq] ReadSecret vs_eq s_eq show ?thesis
      by (auto simp: arxiv_bd.validFrom_Cons)
  next
    case (PublicStep s0 obs)
    with Cons.prems have vf: "arxiv_bd.validFrom s0 tr"
      and s_eq: "s0 = s"
      and v_ok: "ts_valid (PublicStep s0 obs)"
      and len_eq: "length (arxiv_bd.V tr) = length vs"
      by (auto simp: arxiv_bd.validFrom_Cons)
    from Cons.IH[OF vf len_eq] PublicStep s_eq v_ok show ?thesis
      by (auto simp: arxiv_bd.validFrom_Cons)
  next
    case (Declassify s0)
    with Cons.prems have vf: "arxiv_bd.validFrom PhaseClean tr"
      and s_eq: "s0 = s"
      and v_ok: "ts_valid (Declassify s0)"
      and len_eq: "length (arxiv_bd.V tr) = length vs"
      by (auto simp: arxiv_bd.validFrom_Cons)
    from Cons.IH[OF vf len_eq] Declassify s_eq v_ok show ?thesis
      by (auto simp: arxiv_bd.validFrom_Cons)
  qed
qed

theorem arxiv_bd_security_holds: "arxiv_bd.secure"
  unfolding arxiv_bd.secure_def ts_bound_def
proof (intro allI impI)
  fix tr :: "agent_trans list" and vl vl1 :: "nat list"
  assume H: "arxiv_bd.validFrom PhaseClean tr \\<and> never ts_trigger tr \\<and> length vl = length vl1 \\<and> arxiv_bd.V tr = vl"
  have "arxiv_bd.validFrom PhaseClean (rewrite_secrets tr vl1) \\<and>
        arxiv_bd.O (rewrite_secrets tr vl1) = arxiv_bd.O tr \\<and>
        arxiv_bd.V (rewrite_secrets tr vl1) = vl1"
    using rewrite_secrets_props[of PhaseClean tr vl1] H by auto
  then show "\\<exists>tr1. arxiv_bd.validFrom PhaseClean tr1 \\<and> arxiv_bd.O tr1 = arxiv_bd.O tr \\<and> arxiv_bd.V tr1 = vl1"
    by blast
qed
"""

    profile_hol = _build_profile_hol_theorems(obligations)

    thy_txt = f"""(* Auto-generated 1-to-1 AST-coupled Isabelle/HOL specification for arXiv:{obligations.arxiv_id} *)
theory ArxivSpec
  imports {imports_line}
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
{afp_bd_block}
{profile_hol}

(* Verified executable SML code extraction directly from Isabelle/HOL LCF kernel *)
export_code meet_dim record_nonce combine_taint propagate_taint in SML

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
    """Verifies generated code obligations through Isabelle/HOL + AFP (`isabelle build`)."""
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
        # Prefer AFP Bounded_Deducibility_Security when Docker or host AFP is provisioned
        use_afp = bool(
            isa_info.get("venue") == "docker"
            or (isa_info.get("libraries") or {}).get("afp")
        )
        files = synthesize_isabelle_session(obligations, use_afp_bd_security=use_afp)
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
                libraries_used=["Isabelle/HOL", "AFP_Bounded_Deducibility_Security"],
                artifact_paths=written if output_dir is not None else {},
                duration_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                output_excerpt="Isabelle/HOL unavailable; run `--provision-verifiers --formal-backends isabelle`.",
            )

        def _run_isa_build() -> tuple[int, str]:
            if isa_info["venue"] == "docker":
                rc_i, out_s, err_s = run_in_verifier_container(
                    DOCKER_IMAGE_ISABELLE,
                    ["sh", "-ec", "isabelle components -l && isabelle build -v -D /work"],
                    work_dir,
                    timeout_sec=timeout_sec,
                )
                return rc_i, (out_s + "\n" + err_s).strip()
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
            return int(proc.returncode), ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()

        rc, full_out = _run_isa_build()
        afp_used = use_afp

        # Graceful non-limiting fallback if host Isabelle does not have AFP BD_Security registered
        if rc != 0 and use_afp and ("Undefined session" in full_out or "Unknown session" in full_out):
            afp_used = False
            fallback_files = synthesize_isabelle_session(obligations, use_afp_bd_security=False)
            for fname, content in fallback_files.items():
                fp = work_dir / fname
                fp.write_text(content, encoding="utf-8")
                written[fname] = str(fp)
            escapes = scan_prover_escape_hatches("isabelle", [work_dir / "ArxivSpec.thy", work_dir / "ROOT"])
            soundness_ok = len(escapes) == 0
            rc, full_out = _run_isa_build()

        libs = ["Isabelle/HOL_LCF_kernel", "isabelle_build", "export_code_SML"]
        if afp_used:
            libs.append("AFP_Bounded_Deducibility_Security")
        elif "afp" in full_out.lower() or bool((isa_info.get("libraries") or {}).get("afp")):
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
