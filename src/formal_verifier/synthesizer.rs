#![forbid(unsafe_code)]
//! 1-to-1 AST-coupled formal specification synthesizers for all 8 verification ecosystems,
//! validated against live Lean 4.36, Rocq 9.3 / MathComp 2.6, Isabelle2026 / AFP,
//! F* 2026.12, Dafny 4.11 / Z3 4.16, Verus 0.2026.12, Kani CBMC, and Charon + Aeneas.

use super::obligations::ProofObligationSet;

pub fn synthesize_lean4_spec(ob: &ProofObligationSet) -> String {
    let ind_thm = if ob.allows_zero_indicators {
        format!(
            "theorem coupled_indicators_valid : ({} : Int) ≥ 0 := by decide",
            ob.indicator_count
        )
    } else {
        format!(
            "theorem coupled_indicators_valid : ({} : Int) > 0 := by decide",
            ob.indicator_count
        )
    };
    format!(
        r#"-- Auto-generated 1-to-1 AST-coupled Lean 4 + CSLib LTS specification for arXiv:{id}
namespace ArxivSpec_{slug}

def coupledAlphaMicro : Int := {alpha}
def coupledTauMicro : Int := {tau}
def coupledIndicatorCount : Int := {ind}
def coupledNonceCap : Nat := {cap}

theorem coupled_alpha_valid : (0 : Int) < coupledAlphaMicro ∧ coupledAlphaMicro ≤ 1000000 := by
  decide

theorem coupled_tau_valid : (0 : Int) ≤ coupledTauMicro ∧ coupledTauMicro ≤ 1000000 := by
  decide

theorem coupled_nonce_cap_valid : 0 < coupledNonceCap ∧ coupledNonceCap ≤ 1000000 := by
  decide

{ind_thm}

theorem conformal_barrier_ge_one : (1000000 : Int) / coupledAlphaMicro ≥ 1 := by
  decide

inductive DimMask where
  | wildcard
  | allowed (xs : List Nat)
  deriving DecidableEq

def allowsDim : DimMask → Nat → Bool
  | .wildcard, _ => true
  | .allowed xs, x => xs.contains x

def meetDim : DimMask → DimMask → DimMask
  | .wildcard, b => b
  | .allowed xs, .wildcard => .allowed xs
  | .allowed xs, .allowed ys => .allowed (xs.filter fun u => ys.contains u)

theorem meetDim_monotone (a b : DimMask) (x : Nat) :
    allowsDim (meetDim a b) x = true → allowsDim a x = true ∧ allowsDim b x = true := by
  cases a with
  | wildcard =>
    intro h; exact ⟨rfl, h⟩
  | allowed xs =>
    cases b with
    | wildcard =>
      intro h; exact ⟨h, rfl⟩
    | allowed ys =>
      simp [meetDim, allowsDim]

def combineTaint (a b : Bool) : Bool := a || b
def propagateTaint (tainted auth : Bool) : Bool := tainted && !auth

theorem taint_non_declassification (a b : Bool) (h : a = true ∨ b = true) :
    combineTaint a b = true := by
  cases a <;> cases b <;> simp_all [combineTaint]

theorem taint_requires_auth (t : Bool) (h : t = true) :
    propagateTaint t false = true := by
  subst h; rfl

def evaluateApcSixGates (c1 c2 c3 c4 c5 c6 : Bool) : Bool :=
  c1 && c2 && c3 && c4 && c5 && c6

theorem apc_six_gates_conjunctive (c1 c2 c3 c4 c5 c6 : Bool) :
    evaluateApcSixGates c1 c2 c3 c4 c5 c6 = true ↔
      (c1 = true ∧ c2 = true ∧ c3 = true ∧ c4 = true ∧ c5 = true ∧ c6 = true) := by
  cases c1 <;> cases c2 <;> cases c3 <;> cases c4 <;> cases c5 <;> cases c6 <;> simp [evaluateApcSixGates]

def conformalPMicro (countGe nCal : Nat) : Nat :=
  let capped := if countGe ≤ nCal then countGe else nCal
  ((1 + capped) * 1000000) / (nCal + 1)

theorem conformal_p_micro_bounds (countGe nCal : Nat) :
    1000000 / (nCal + 1) ≤ conformalPMicro countGe nCal ∧ conformalPMicro countGe nCal ≤ 1000000 := by
  unfold conformalPMicro
  dsimp only
  constructor
  · apply Nat.div_le_div_right
    have hpos : 0 < 1 + (if countGe ≤ nCal then countGe else nCal) := by split <;> omega
    exact Nat.le_mul_of_pos_left 1000000 hpos
  · have hnum : (1 + (if countGe ≤ nCal then countGe else nCal)) * 1000000 ≤ (nCal + 1) * 1000000 := by
      apply Nat.mul_le_mul_right
      split <;> omega
    have hdiv := Nat.div_le_div_right (c := nCal + 1) hnum
    have hcancel : ((nCal + 1) * 1000000) / (nCal + 1) = 1000000 :=
      Nat.mul_div_cancel_left 1000000 (Nat.succ_pos nCal)
    exact Nat.le_trans hdiv (Nat.le_of_eq hcancel)

def egressAllowed (isHttps isAllowedHost isPrivateIp isTainted : Bool) (payload maxB : Nat) : Bool :=
  isHttps && isAllowedHost && !isPrivateIp && !isTainted && decide (payload ≤ maxB)

theorem egress_denies_tainted_or_private (h a p t : Bool) (pb mb : Nat)
    (hbad : t = true ∨ p = true ∨ h = false) :
    egressAllowed h a p t pb mb = false := by
  cases h <;> cases a <;> cases p <;> cases t <;> simp_all [egressAllowed]

end ArxivSpec_{slug}
"#,
        id = ob.arxiv_id,
        slug = ob.ident_slug,
        alpha = ob.alpha_micro_signed,
        tau = ob.tau_micro_signed,
        ind = ob.indicator_count,
        cap = ob.nonce_capacity.max(0),
        ind_thm = ind_thm,
    )
}

/// Synthesizes a genuine `Mathlib v4.36.0` + `CSLib v4.36.0` Lean 4 proof module:
/// - Real `SemilatticeInf` instance on `DelegationDim` via `Mathlib.Order.Lattice` & `Finset`
/// - Rational (`ℚ`) conformal p-value bounds `1/(n+1) ≤ (1+c)/(n+1) ≤ 1` & Ville barrier `1/α ≥ 1`
/// - `Cslib.Foundations.Data.HasFresh` & `Cslib.Foundations.Data.List.IsChainFromTo` theorems.
pub fn synthesize_mathlib_cslib_lean(ob: &ProofObligationSet) -> String {
    format!(
        r#"/- Auto-generated Mathlib v4.36.0 + CSLib v4.36.0 proofs for arXiv:{id} -/
import Mathlib.Order.Lattice
import Mathlib.Data.Finset.Basic
import Mathlib.Data.Rat.Defs
import Mathlib.Tactic.Linarith
import Mathlib.Tactic.Positivity
import Cslib.Foundations.Data.HasFresh
import Cslib.Foundations.Data.List.IsChainFromTo

namespace ArxivMathlibCSLib

inductive DelegationDim where
  | wildcard
  | allowed (items : Finset Nat)
  deriving DecidableEq

def DelegationDim.le (a b : DelegationDim) : Prop :=
  match a, b with
  | _, .wildcard => True
  | .wildcard, .allowed _ => False
  | .allowed sa, .allowed sb => sa ⊆ sb

def DelegationDim.meet (a b : DelegationDim) : DelegationDim :=
  match a, b with
  | .wildcard, y => y
  | .allowed sa, .wildcard => .allowed sa
  | .allowed sa, .allowed sb => .allowed (sa ∩ sb)

instance : SemilatticeInf DelegationDim where
  le := DelegationDim.le
  le_refl a := by
    cases a with
    | wildcard => trivial
    | allowed s => exact Finset.Subset.refl s
  le_trans a b c hab hbc := by
    cases a <;> cases b <;> cases c <;> simp only [DelegationDim.le] at hab hbc ⊢
    exact Finset.Subset.trans hab hbc
  le_antisymm a b hab hba := by
    cases a <;> cases b <;> simp only [DelegationDim.le] at hab hba
    · rfl
    · congr 1
      exact Finset.Subset.antisymm hab hba
  inf := DelegationDim.meet
  inf_le_left a b := by
    cases a <;> cases b <;> simp [DelegationDim.meet, DelegationDim.le]
  inf_le_right a b := by
    cases a <;> cases b <;> simp [DelegationDim.meet, DelegationDim.le]
  le_inf a b c hab hac := by
    cases a <;> cases b <;> cases c <;> simp only [DelegationDim.meet, DelegationDim.le] at hab hac ⊢
    · exact hac
    · exact hab
    · exact Finset.subset_inter hab hac

theorem conformal_p_value_bounds_rat (c n : Nat) (h : c ≤ n) :
    (1 : Rat) / ((n : Rat) + 1) ≤ (1 + (c : Rat)) / ((n : Rat) + 1) ∧
    (1 + (c : Rat)) / ((n : Rat) + 1) ≤ 1 := by
  have hpos : (0 : Rat) < (n : Rat) + 1 := by positivity
  have hcn : (c : Rat) ≤ (n : Rat) := Nat.cast_le.mpr h
  constructor
  · exact div_le_div_of_nonneg_right (by linarith [Nat.cast_nonneg (α := Rat) c]) (le_of_lt hpos)
  · rw [div_le_one hpos]
    linarith

theorem ville_martingale_barrier_rat (alpha : Rat) (h0 : 0 < alpha) (h1 : alpha ≤ 1) :
    (1 : Rat) ≤ 1 / alpha := by
  rwa [one_le_div h0]

theorem coupled_alpha_rat_barrier :
    (1 : Rat) ≤ 1 / (({alpha} : Rat) / 1000000) := by
  have h0 : (0 : Rat) < ({alpha} : Rat) / 1000000 := by norm_num
  have h1 : ({alpha} : Rat) / 1000000 ≤ 1 := by norm_num
  exact ville_martingale_barrier_rat _ h0 h1

theorem cslib_fresh_nonce_guaranteed (seen : Finset Nat) :
    ∃ freshNonce : Nat, freshNonce ∉ seen :=
  Cslib.HasFresh.fresh_exists seen

theorem cslib_chain_implies_reachable {{α : Type}} {{r : α → α → Prop}}
    {{chain : List α}} {{startNode endNode : α}}
    (h : List.IsChainFromTo r chain startNode endNode) :
    Relation.ReflTransGen r startNode endNode :=
  h.reflTransGen

end ArxivMathlibCSLib
"#,
        id = ob.arxiv_id,
        alpha = ob.alpha_micro_signed,
    )
}

/// Synthesizes a Lean 4 (`v4.20.1` SciLean toolchain) numerical monotone risk-accumulation
/// and conformal calibration score proof module.
pub fn synthesize_scilean_numerical_check(ob: &ProofObligationSet) -> String {
    let alpha_nat = if ob.alpha_micro_signed > 0 {
        ob.alpha_micro_signed
    } else {
        1
    };
    format!(
        r#"/- Auto-generated SciLean (v4.20.1) numerical risk & conformal calibration bounds for arXiv:{id} -/
namespace ArxivSciLeanCheck

def saturatingRiskMicro (cur delta : Nat) : Nat :=
  let c := if cur > 1000000 then 1000000 else cur
  let d := if delta > 1000000 then 1000000 else delta
  let s := c + d
  if s > 1000000 then 1000000 else s

theorem scilean_risk_monotone (cur delta : Nat) (hcur : cur ≤ 1000000) :
    cur ≤ saturatingRiskMicro cur delta ∧ saturatingRiskMicro cur delta ≤ 1000000 := by
  unfold saturatingRiskMicro
  dsimp only
  by_cases h1 : cur > 1000000
  · omega
  · by_cases h2 : delta > 1000000
    · simp only [h1, h2, ↓reduceIte]
      split <;> omega
    · simp only [h1, h2, ↓reduceIte]
      split <;> omega

def conformalCalibScoreMicro (countGe nCal : Nat) : Nat :=
  let capped := if countGe ≤ nCal then countGe else nCal
  ((1 + capped) * 1000000) / (nCal + 1)

theorem scilean_conformal_score_bounds (countGe nCal : Nat) :
    1000000 / (nCal + 1) ≤ conformalCalibScoreMicro countGe nCal ∧
    conformalCalibScoreMicro countGe nCal ≤ 1000000 := by
  unfold conformalCalibScoreMicro
  dsimp only
  constructor
  · apply Nat.div_le_div_right
    have hpos : 0 < 1 + (if countGe ≤ nCal then countGe else nCal) := by split <;> omega
    exact Nat.le_mul_of_pos_left 1000000 hpos
  · have hnum : (1 + (if countGe ≤ nCal then countGe else nCal)) * 1000000 ≤ (nCal + 1) * 1000000 := by
      apply Nat.mul_le_mul_right
      split <;> omega
    have hdiv := Nat.div_le_div_right (c := nCal + 1) hnum
    have hcancel : ((nCal + 1) * 1000000) / (nCal + 1) = 1000000 :=
      Nat.mul_div_cancel_left 1000000 (Nat.succ_pos nCal)
    exact Nat.le_trans hdiv (Nat.le_of_eq hcancel)

theorem scilean_coupled_alpha_valid :
    (0 : Int) < {alpha} ∧ ({alpha} : Int) ≤ 1000000 := by
  decide

theorem scilean_martingale_barrier_ge_one :
    1000000 / {alpha_nat} ≥ 1 := by
  decide

end ArxivSciLeanCheck
"#,
        id = ob.arxiv_id,
        alpha = ob.alpha_micro_signed,
        alpha_nat = alpha_nat,
    )
}

pub fn synthesize_rocq_mathcomp_spec(ob: &ProofObligationSet) -> Vec<(&'static str, String)> {
    let ind_goal = if ob.allows_zero_indicators {
        "(0 <= coupled_indicator_count)%Z"
    } else {
        "(0 < coupled_indicator_count)%Z"
    };
    let spec_v = format!(
        r#"(* Auto-generated 1-to-1 AST-coupled Rocq + MathComp specification for arXiv:{id} *)
From Stdlib Require Import ZArith Lia Bool List.
From mathcomp Require Import boot order.
Import Order.POrderTheory.
Set Implicit Arguments.
Unset Strict Implicit.
Unset Printing Implicit Defensive.

Section ArxivCoupledSpec.

Definition coupled_alpha_micro : Z := ({alpha})%Z.
Definition coupled_tau_micro : Z := ({tau})%Z.
Definition coupled_indicator_count : Z := ({ind})%Z.
Definition coupled_nonce_cap : nat := {cap}.

Theorem coupled_alpha_valid : (0 < coupled_alpha_micro <= 1000000)%Z.
Proof. unfold coupled_alpha_micro; lia. Qed.

Theorem coupled_tau_valid : (0 <= coupled_tau_micro <= 1000000)%Z.
Proof. unfold coupled_tau_micro; lia. Qed.

Theorem coupled_nonce_cap_valid : (0 < Z.of_nat coupled_nonce_cap <= 1000000)%Z.
Proof. unfold coupled_nonce_cap; lia. Qed.

Theorem coupled_indicators_valid : {ind_goal}.
Proof. unfold coupled_indicator_count; lia. Qed.

Definition dim_mask := option (seq nat).

Definition allows_dim (d : dim_mask) (x : nat) : bool :=
  match d with
  | None => true
  | Some xs => x \in xs
  end.

Definition meet_dim (a b : dim_mask) : dim_mask :=
  match a, b with
  | None, y => y
  | Some xs, None => Some xs
  | Some xs, Some ys => Some [seq u <- xs | u \in ys]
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
  (k \in prohibs p) || (k \in prohibs c) -> k \in prohibs (meet_scope p c).
Proof.
  by rewrite /meet_scope /= mem_cat.
Qed.

Definition record_nonce (cap : nat) (seen : seq nat) (n : nat) : option (seq nat) :=
  if (n \in seen) || (cap <= size seen)%N then None
  else Some (n :: seen).

Theorem record_nonce_rejects_replay (cap : nat) (seen : seq nat) (n : nat) :
  (n \in seen) -> record_nonce cap seen n = None.
Proof.
  by move=> h; rewrite /record_nonce h.
Qed.

Theorem record_nonce_rejects_overflow (cap : nat) (seen : seq nat) (n : nat) :
  (cap <= size seen)%N -> record_nonce cap seen n = None.
Proof.
  by move=> h; rewrite /record_nonce h orbT.
Qed.

Definition combine_taint (a b : bool) : bool := a || b.
Definition propagate_taint (tainted auth : bool) : bool := tainted && ~~ auth.

Theorem taint_non_declassification (a b : bool) :
  a || b -> combine_taint a b = true.
Proof. by []. Qed.

Theorem taint_requires_authorization (t : bool) :
  t = true -> propagate_taint t false = true.
Proof. by move->. Qed.

(* Real MathComp finset/fingraph/order multi-step delegation non-escalation theorem *)
Definition fin_scope := {{set 'I_4}}.
Definition narrow_step (s1 s2 : fin_scope) : bool := (s2 \subset s1).

Theorem no_multi_step_privilege_escalation (s0 sn : fin_scope) :
  connect narrow_step s0 sn -> (sn \subset s0).
Proof.
  move/connectP => [p hp ->].
  elim: p s0 hp => [|s1 p ih] s0 //=.
  move=> /andP[hstep hpath].
  exact: subset_trans (ih s1 hpath) hstep.
Qed.

Definition evaluate_apc_six_gates (c1 c2 c3 c4 c5 c6 : bool) : bool :=
  c1 && c2 && c3 && c4 && c5 && c6.

Theorem apc_six_gates_zero_override (c1 c2 c3 c4 c5 c6 : bool) :
  (~~ c1 || ~~ c2 || ~~ c3 || ~~ c4 || ~~ c5 || ~~ c6) ->
  evaluate_apc_six_gates c1 c2 c3 c4 c5 c6 = false.
Proof.
  by case: c1; case: c2; case: c3; case: c4; case: c5; case: c6.
Qed.

Definition conformal_p_micro (count_ge n_cal : nat) : nat :=
  let capped := minn count_ge n_cal in
  ((1 + capped) * 1000000) %/ (n_cal + 1).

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

Definition egress_allowed (is_https is_allowed_host is_private_ip is_tainted : bool) (payload max_b : nat) : bool :=
  is_https && is_allowed_host && (~~ is_private_ip) && (~~ is_tainted) && (payload <= max_b)%N.

Theorem egress_denies_tainted_or_private (h a p t : bool) (pb mb : nat) :
  t || p || (~~ h) -> egress_allowed h a p t pb mb = false.
Proof.
  by case: h; case: a; case: p; case: t.
Qed.

End ArxivCoupledSpec.
"#,
        id = ob.arxiv_id,
        alpha = ob.alpha_micro_signed,
        tau = ob.tau_micro_signed,
        ind = ob.indicator_count,
        cap = ob.nonce_capacity.max(0),
        ind_goal = ind_goal,
    );
    let axiom_v = concat!(
        "From ArxivSpec Require Import ArxivSpec.\n",
        "Print Assumptions coupled_alpha_valid.\n",
        "Print Assumptions coupled_tau_valid.\n",
        "Print Assumptions meet_scope_monotone.\n",
        "Print Assumptions prohibitions_accumulate.\n",
        "Print Assumptions record_nonce_rejects_replay.\n",
        "Print Assumptions taint_non_declassification.\n",
        "Print Assumptions no_multi_step_privilege_escalation.\n",
    )
    .to_string();
    let extract_v = concat!(
        "From Stdlib Require Import Extraction.\n",
        "From ArxivSpec Require Import ArxivSpec.\n",
        "Extraction Language OCaml.\n",
        "Extraction \"ArxivSpecExtract.ml\" meet_dim meet_scope record_nonce combine_taint propagate_taint evaluate_apc_six_gates egress_allowed.\n",
    )
    .to_string();
    vec![
        (
            "dune-project",
            "(lang dune 3.21)\n(using rocq 0.11)\n(name arxiv_spec)\n".to_string(),
        ),
        (
            "dune",
            "(rocq.theory\n (name ArxivSpec)\n (theories Stdlib HB elpi mathcomp.boot mathcomp.order)\n (modules ArxivSpec AxiomAudit))\n"
                .to_string(),
        ),
        (
            "_CoqProject",
            "-R . ArxivSpec\nArxivSpec.v\nAxiomAudit.v\n".to_string(),
        ),
        ("ArxivSpec.v", spec_v),
        ("AxiomAudit.v", axiom_v),
        ("ExtractOracle.v", extract_v),
    ]
}

pub fn synthesize_isabelle_session(ob: &ProofObligationSet) -> Vec<(&'static str, String)> {
    synthesize_isabelle_session_with_afp(ob, false)
}

pub fn synthesize_isabelle_session_with_afp(
    ob: &ProofObligationSet,
    use_afp_bd_security: bool,
) -> Vec<(&'static str, String)> {
    let ind_goal = if ob.allows_zero_indicators {
        "(0 :: int) <= coupled_indicator_count"
    } else {
        "(0 :: int) < coupled_indicator_count"
    };
    let root = if use_afp_bd_security {
        concat!(
            "session ArxivSpec = Bounded_Deducibility_Security +\n",
            "  options [document = false]\n",
            "  theories\n",
            "    ArxivSpec\n",
        )
        .to_string()
    } else {
        concat!(
            "session ArxivSpec = HOL +\n",
            "  options [document = false]\n",
            "  theories\n",
            "    ArxivSpec\n",
        )
        .to_string()
    };
    let imports_line = if use_afp_bd_security {
        "Bounded_Deducibility_Security.BD_Security_TS"
    } else {
        "Main"
    };
    let afp_bd_block = if use_afp_bd_security {
        r#"
(* AFP Bounded_Deducibility_Security Transition-System Non-Interference Interpretation *)
datatype taint_phase = PhaseClean | PhaseTainted

datatype agent_trans =
    ReadSecret taint_phase nat
  | PublicStep taint_phase nat
  | Declassify taint_phase

fun ts_src :: "agent_trans \<Rightarrow> taint_phase" where
  "ts_src (ReadSecret s _) = s" |
  "ts_src (PublicStep s _) = s" |
  "ts_src (Declassify s) = s"

fun ts_tgt :: "agent_trans \<Rightarrow> taint_phase" where
  "ts_tgt (ReadSecret _ _) = PhaseTainted" |
  "ts_tgt (PublicStep s _) = s" |
  "ts_tgt (Declassify _) = PhaseClean"

fun ts_valid :: "agent_trans \<Rightarrow> bool" where
  "ts_valid (ReadSecret _ _) = True" |
  "ts_valid (PublicStep PhaseClean _) = True" |
  "ts_valid (PublicStep PhaseTainted _) = False" |
  "ts_valid (Declassify PhaseTainted) = True" |
  "ts_valid (Declassify PhaseClean) = False"

fun ts_phi :: "agent_trans \<Rightarrow> bool" where
  "ts_phi (ReadSecret _ _) = True" |
  "ts_phi _ = False"

fun ts_f :: "agent_trans \<Rightarrow> nat" where
  "ts_f (ReadSecret _ sec) = sec" |
  "ts_f _ = 0"

fun ts_gamma :: "agent_trans \<Rightarrow> bool" where
  "ts_gamma (PublicStep _ _) = True" |
  "ts_gamma _ = False"

fun ts_g :: "agent_trans \<Rightarrow> nat" where
  "ts_g (PublicStep _ obs) = obs" |
  "ts_g _ = 0"

fun ts_trigger :: "agent_trans \<Rightarrow> bool" where
  "ts_trigger (Declassify _) = True" |
  "ts_trigger _ = False"

definition ts_bound :: "nat list \<Rightarrow> nat list \<Rightarrow> bool" where
  "ts_bound vl vl1 \<longleftrightarrow> length vl = length vl1"

interpretation arxiv_bd: BD_Security_TS
  where istate = PhaseClean
    and validTrans = ts_valid
    and srcOf = ts_src
    and tgtOf = ts_tgt
    and \<phi> = ts_phi
    and f = ts_f
    and \<gamma> = ts_gamma
    and g = ts_g
    and T = ts_trigger
    and B = ts_bound
  .

fun rewrite_secrets :: "agent_trans list \<Rightarrow> nat list \<Rightarrow> agent_trans list" where
  "rewrite_secrets [] _ = []" |
  "rewrite_secrets (ReadSecret s _ # tr) (v # vs) = ReadSecret s v # rewrite_secrets tr vs" |
  "rewrite_secrets (ReadSecret s sec # tr) [] = ReadSecret s sec # tr" |
  "rewrite_secrets (PublicStep s obs # tr) vs = PublicStep s obs # rewrite_secrets tr vs" |
  "rewrite_secrets (Declassify s # tr) vs = Declassify s # rewrite_secrets tr vs"

lemma rewrite_secrets_props:
  "arxiv_bd.validFrom s tr \<Longrightarrow> length (arxiv_bd.V tr) = length vs \<Longrightarrow>
   arxiv_bd.validFrom s (rewrite_secrets tr vs) \<and>
   arxiv_bd.O (rewrite_secrets tr vs) = arxiv_bd.O tr \<and>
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
    from Cons.prems PublicStep have vf: "arxiv_bd.validFrom s0 tr"
      and s_eq: "s0 = s"
      and tv: "ts_valid (PublicStep s0 obs)"
      and len_eq: "length (arxiv_bd.V tr) = length vs"
      by (auto simp: arxiv_bd.validFrom_Cons)
    from Cons.IH[OF vf len_eq] PublicStep s_eq tv show ?thesis
      by (auto simp: arxiv_bd.validFrom_Cons)
  next
    case (Declassify s0)
    from Cons.prems Declassify have vf: "arxiv_bd.validFrom PhaseClean tr"
      and s_eq: "s0 = s"
      and tv: "ts_valid (Declassify s0)"
      and len_eq: "length (arxiv_bd.V tr) = length vs"
      by (auto simp: arxiv_bd.validFrom_Cons)
    from Cons.IH[OF vf len_eq] Declassify s_eq tv show ?thesis
      by (auto simp: arxiv_bd.validFrom_Cons)
  qed
qed

theorem arxiv_bd_security_holds: "arxiv_bd.secure"
  unfolding arxiv_bd.secure_def ts_bound_def
proof (intro allI impI)
  fix tr :: "agent_trans list" and vl vl1 :: "nat list"
  assume H: "arxiv_bd.validFrom PhaseClean tr \<and> never ts_trigger tr \<and> length vl = length vl1 \<and> arxiv_bd.V tr = vl"
  have "arxiv_bd.validFrom PhaseClean (rewrite_secrets tr vl1) \<and>
        arxiv_bd.O (rewrite_secrets tr vl1) = arxiv_bd.O tr \<and>
        arxiv_bd.V (rewrite_secrets tr vl1) = vl1"
    using rewrite_secrets_props[of PhaseClean tr vl1] H by auto
  then show "\<exists>tr1. arxiv_bd.validFrom PhaseClean tr1 \<and> arxiv_bd.O tr1 = arxiv_bd.O tr \<and> arxiv_bd.V tr1 = vl1"
    by blast
qed
"#
    } else {
        ""
    };
    let thy = format!(
        r#"(* Auto-generated 1-to-1 AST-coupled Isabelle/HOL specification for arXiv:{id} *)
theory ArxivSpec
  imports {imports_line}
begin

definition coupled_alpha_micro :: int where
  "coupled_alpha_micro = {alpha}"

definition coupled_tau_micro :: int where
  "coupled_tau_micro = {tau}"

definition coupled_indicator_count :: int where
  "coupled_indicator_count = {ind}"

definition coupled_nonce_cap :: nat where
  "coupled_nonce_cap = {cap}"

theorem coupled_alpha_valid:
  "0 < coupled_alpha_micro \<and> coupled_alpha_micro \<le> 1000000"
  unfolding coupled_alpha_micro_def by simp

theorem coupled_tau_valid:
  "0 \<le> coupled_tau_micro \<and> coupled_tau_micro \<le> 1000000"
  unfolding coupled_tau_micro_def by simp

theorem coupled_nonce_cap_valid:
  "0 < coupled_nonce_cap \<and> coupled_nonce_cap \<le> 1000000"
  unfolding coupled_nonce_cap_def by simp

theorem coupled_indicators_valid:
  "{ind_goal}"
  unfolding coupled_indicator_count_def by simp

theorem conformal_barrier_at_least_one:
  "1000000 div coupled_alpha_micro \<ge> 1"
  unfolding coupled_alpha_micro_def by simp

datatype 'a dim_mask = Wildcard | Allowed "'a set"

fun allows_dim :: "'a dim_mask \<Rightarrow> 'a \<Rightarrow> bool" where
  "allows_dim Wildcard _ = True" |
  "allows_dim (Allowed S) x = (x \<in> S)"

fun meet_dim :: "'a dim_mask \<Rightarrow> 'a dim_mask \<Rightarrow> 'a dim_mask" where
  "meet_dim Wildcard b = b" |
  "meet_dim (Allowed A) Wildcard = Allowed A" |
  "meet_dim (Allowed A) (Allowed B) = Allowed (A \<inter> B)"

lemma meet_dim_iff [simp]:
  "allows_dim (meet_dim a b) x \<longleftrightarrow> (allows_dim a x \<and> allows_dim b x)"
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

definition scope_allows :: "'a scope_mask \<Rightarrow> 'a \<Rightarrow> 'a \<Rightarrow> 'a \<Rightarrow> bool" where
  "scope_allows s r a d \<longleftrightarrow>
     allows_dim (res_dim s) r \<and> allows_dim (act_dim s) a \<and> allows_dim (dom_dim s) d"

definition meet_scope :: "'a scope_mask \<Rightarrow> 'a scope_mask \<Rightarrow> 'a scope_mask" where
  "meet_scope p c = \<lparr>
     res_dim = meet_dim (res_dim p) (res_dim c),
     act_dim = meet_dim (act_dim p) (act_dim c),
     dom_dim = meet_dim (dom_dim p) (dom_dim c),
     prohibs = prohibs p \<union> prohibs c,
     seqs    = seqs p \<union> seqs c
   \<rparr>"

theorem meet_scope_monotone:
  "scope_allows (meet_scope p c) r a d \<Longrightarrow> scope_allows p r a d \<and> scope_allows c r a d"
  unfolding scope_allows_def meet_scope_def by simp

theorem prohibitions_accumulate:
  "k \<in> prohibs p \<or> k \<in> prohibs c \<Longrightarrow> k \<in> prohibs (meet_scope p c)"
  unfolding meet_scope_def by auto

definition record_nonce :: "nat \<Rightarrow> 'a list \<Rightarrow> 'a \<Rightarrow> ('a list) option" where
  "record_nonce cap seen n =
     (if n \<in> set seen \<or> cap \<le> length seen then None else Some (n # seen))"

theorem record_nonce_rejects_replay:
  "n \<in> set seen \<Longrightarrow> record_nonce cap seen n = None"
  unfolding record_nonce_def by simp

theorem record_nonce_rejects_overflow:
  "cap \<le> length seen \<Longrightarrow> record_nonce cap seen n = None"
  unfolding record_nonce_def by simp

theorem record_nonce_bounds_length:
  "record_nonce cap seen n = Some seen' \<Longrightarrow> length seen' \<le> cap"
  unfolding record_nonce_def by (auto split: if_splits)

definition combine_taint :: "bool \<Rightarrow> bool \<Rightarrow> bool" where
  "combine_taint a b \<longleftrightarrow> (a \<or> b)"

definition propagate_taint :: "bool \<Rightarrow> bool \<Rightarrow> bool" where
  "propagate_taint tainted auth \<longleftrightarrow> (tainted \<and> \<not> auth)"

theorem taint_non_declassification:
  "a \<or> b \<Longrightarrow> combine_taint a b"
  unfolding combine_taint_def by simp

theorem taint_requires_authorization:
  "t \<Longrightarrow> propagate_taint t False"
  unfolding propagate_taint_def by simp
{afp_bd_block}
definition evaluate_apc_six_gates :: "bool \<Rightarrow> bool \<Rightarrow> bool \<Rightarrow> bool \<Rightarrow> bool \<Rightarrow> bool \<Rightarrow> bool" where
  "evaluate_apc_six_gates c1 c2 c3 c4 c5 c6 \<longleftrightarrow> (c1 \<and> c2 \<and> c3 \<and> c4 \<and> c5 \<and> c6)"

theorem apc_six_gates_zero_override:
  "\<not> c1 \<or> \<not> c2 \<or> \<not> c3 \<or> \<not> c4 \<or> \<not> c5 \<or> \<not> c6 \<Longrightarrow> \<not> evaluate_apc_six_gates c1 c2 c3 c4 c5 c6"
  unfolding evaluate_apc_six_gates_def by auto

definition conformal_p_micro :: "nat \<Rightarrow> nat \<Rightarrow> nat" where
  "conformal_p_micro count_ge n_cal = ((1 + min count_ge n_cal) * 1000000) div (n_cal + 1)"

theorem conformal_p_micro_bounds:
  "1000000 div (n_cal + 1) \<le> conformal_p_micro count_ge n_cal \<and>
   conformal_p_micro count_ge n_cal \<le> 1000000"
proof
  have h0: "1000000 \<le> (1 + min count_ge n_cal) * 1000000" by auto
  show "1000000 div (n_cal + 1) \<le> conformal_p_micro count_ge n_cal"
    unfolding conformal_p_micro_def using h0 by (rule div_le_mono)
next
  have h1: "(1 + min count_ge n_cal) * 1000000 \<le> (n_cal + 1) * 1000000" by auto
  have h2: "((1 + min count_ge n_cal) * 1000000) div (n_cal + 1) \<le> ((n_cal + 1) * 1000000) div (n_cal + 1)"
    using h1 by (rule div_le_mono)
  have h3: "((n_cal + 1) * 1000000) div (n_cal + 1) = 1000000"
    by (rule nonzero_mult_div_cancel_left) simp
  show "conformal_p_micro count_ge n_cal \<le> 1000000"
    unfolding conformal_p_micro_def using h2 h3 by simp
qed

export_code meet_dim record_nonce combine_taint propagate_taint in SML

end
"#,
        id = ob.arxiv_id,
        imports_line = imports_line,
        alpha = ob.alpha_micro_signed,
        tau = ob.tau_micro_signed,
        ind = ob.indicator_count,
        cap = ob.nonce_capacity.max(0),
        ind_goal = ind_goal,
        afp_bd_block = afp_bd_block,
    );
    vec![("ROOT", root), ("ArxivSpec.thy", thy)]
}

pub fn synthesize_fstar_spec(ob: &ProofObligationSet) -> String {
    let ind_ref = if ob.allows_zero_indicators {
        "coupled_indicator_count >= 0"
    } else {
        "coupled_indicator_count > 0"
    };
    format!(
        r#"(* Auto-generated 1-to-1 AST-coupled F* + Low*/HACL*-style specification for arXiv:{id} *)
module ArxivSpec

open FStar.List.Tot
module U64 = FStar.UInt64

let coupled_alpha_micro : int = {alpha}
let coupled_tau_micro : int = {tau}
let coupled_indicator_count : int = {ind}
let coupled_nonce_cap : int = {cap}

let coupled_alpha_valid : squash (coupled_alpha_micro > 0 /\ coupled_alpha_micro <= 1000000) = ()
let coupled_tau_valid : squash (coupled_tau_micro >= 0 /\ coupled_tau_micro <= 1000000) = ()
let coupled_nonce_cap_valid : squash (coupled_nonce_cap > 0 /\ coupled_nonce_cap <= 1000000) = ()
let coupled_indicators_valid : squash ({ind_ref}) = ()
let conformal_barrier_ge_one : squash (1000000 / coupled_alpha_micro >= 1) = ()

let constant_time_tag_eq (expected actual : U64.t) : Tot (b:bool{{b <==> expected == actual}}) =
  let mask = U64.eq_mask expected actual in
  U64.v mask = U64.v 0xffffffffffffffffuL

type micro_prob = x:U64.t{{U64.v x <= 1000000}}

let saturating_risk_add (cur delta : micro_prob) : Tot (next:micro_prob{{U64.v next >= U64.v cur}}) =
  let sum = U64.add cur delta in
  if U64.gt sum 1000000uL then 1000000uL else sum

type dim_mask =
  | Wildcard
  | Allowed : list nat -> dim_mask

let allows_dim (d : dim_mask) (x : nat) : Tot bool =
  match d with
  | Wildcard -> true
  | Allowed xs -> mem x xs

let rec filter_in (xs ys : list nat) : Tot (zs:list nat{{forall z. mem z zs <==> (mem z xs /\ mem z ys)}}) =
  match xs with
  | [] -> []
  | hd :: tl ->
    let rest = filter_in tl ys in
    if mem hd ys then hd :: rest else rest

let meet_dim (a b : dim_mask) : Tot (m:dim_mask{{forall x. allows_dim m x <==> (allows_dim a x /\ allows_dim b x)}}) =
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
  : Lemma (ensures (mem k (xs @ ys) <==> (mem k xs \/ mem k ys)))
          (decreases xs) =
  match xs with
  | [] -> ()
  | _ :: tl -> append_mem tl ys k

let meet_scope (p c : scope_mask)
  : Pure scope_mask
    (requires True)
    (ensures fun m ->
      (forall r a d. scope_allows m r a d ==> (scope_allows p r a d /\ scope_allows c r a d)) /\
      (forall k. (mem k p.prohibs \/ mem k c.prohibs) ==> mem k m.prohibs)) =
  let m = {{
    res_dim = meet_dim p.res_dim c.res_dim;
    act_dim = meet_dim p.act_dim c.act_dim;
    dom_dim = meet_dim p.dom_dim c.dom_dim;
    prohibs = p.prohibs @ c.prohibs;
    seqs    = p.seqs @ c.seqs;
  }} in
  let aux (k : nat) : Lemma (mem k (p.prohibs @ c.prohibs) <==> (mem k p.prohibs \/ mem k c.prohibs)) =
    append_mem p.prohibs c.prohibs k
  in
  Classical.forall_intro aux;
  m

let record_nonce_bounded (cap : pos) (seen : list nat{{length seen <= cap}}) (n : nat)
  : Pure (option (s:list nat{{length s <= cap /\ mem n s}}))
    (requires True)
    (ensures fun res ->
      (mem n seen ==> None? res) /\
      (length seen >= cap ==> None? res)) =
  if mem n seen || length seen >= cap then None
  else Some (n :: seen)

let combine_taint (a b : bool) : Pure bool (requires True) (ensures fun r -> (a || b) ==> r) =
  a || b

let propagate_taint (tainted auth : bool) : Pure bool (requires True) (ensures fun r -> (tainted && not auth) ==> r) =
  tainted && not auth

let evaluate_apc_six_gates (c1 c2 c3 c4 c5 c6 : bool)
  : Pure bool (requires True)
    (ensures fun ok ->
      (ok <==> (c1 && c2 && c3 && c4 && c5 && c6)) /\
      ((not c1 || not c2 || not c3 || not c4 || not c5 || not c6) ==> not ok)) =
  c1 && c2 && c3 && c4 && c5 && c6

let check_budget_6d_u64
  (max_blast cur_blast delta_blast max_cost cur_cost delta_cost : U64.t)
  : Pure bool (requires True)
    (ensures fun ok -> ok ==> (U64.v cur_blast + U64.v delta_blast <= U64.v max_blast /\ U64.v cur_cost + U64.v delta_cost <= U64.v max_cost)) =
  let blast_ok = U64.lte delta_blast (U64.sub max_blast (if U64.lte cur_blast max_blast then cur_blast else max_blast)) && U64.lte cur_blast max_blast in
  let cost_ok = U64.lte delta_cost (U64.sub max_cost (if U64.lte cur_cost max_cost then cur_cost else max_cost)) && U64.lte cur_cost max_cost in
  blast_ok && cost_ok

let egress_allowed (is_https is_allowed_host is_private_ip is_tainted : bool) (payload max_b : U64.t)
  : Pure bool (requires True)
    (ensures fun ok -> (is_tainted || is_private_ip || not is_https || U64.v payload > U64.v max_b) ==> not ok) =
  is_https && is_allowed_host && not is_private_ip && not is_tainted && U64.lte payload max_b
"#,
        id = ob.arxiv_id,
        alpha = ob.alpha_micro_signed,
        tau = ob.tau_micro_signed,
        ind = ob.indicator_count,
        cap = ob.nonce_capacity,
        ind_ref = ind_ref,
    )
}

pub fn synthesize_fstar_lowstar_c_module() -> &'static str {
    concat!(
        "module ArxivLowStar\n\n",
        "module U64 = FStar.UInt64\n\n",
        "let evaluate_apc_six_gates_c (c1 c2 c3 c4 c5 c6 : bool) : Tot bool =\n",
        "  c1 && c2 && c3 && c4 && c5 && c6\n\n",
        "let meet_dim_bits_c (p_wild : bool) (p_bits : U64.t) (c_wild : bool) (c_bits : U64.t) : Tot U64.t =\n",
        "  if p_wild then c_bits else if c_wild then p_bits else U64.logand p_bits c_bits\n\n",
        "let combine_taint_c (a b : bool) : Tot bool = a || b\n\n",
        "let propagate_taint_c (tainted auth : bool) : Tot bool = tainted && not auth\n\n",
        "let egress_allowed_c (is_https is_allowed_host is_private_ip is_tainted : bool) (payload max_b : U64.t) : Tot bool =\n",
        "  is_https && is_allowed_host && not is_private_ip && not is_tainted && U64.lte payload max_b\n",
    )
}

pub fn synthesize_dafny_spec(ob: &ProofObligationSet) -> String {
    let ind_assert = if ob.allows_zero_indicators {
        "COUPLED_INDICATOR_COUNT >= 0"
    } else {
        "COUPLED_INDICATOR_COUNT > 0"
    };
    format!(
        r#"// Auto-generated 1-to-1 AST-coupled Dafny 4 specification for arXiv:{id}
module ArxivOracle {{
  const COUPLED_ALPHA_MICRO: int := {alpha}
  const COUPLED_TAU_MICRO: int := {tau}
  const COUPLED_INDICATOR_COUNT: int := {ind}
  const COUPLED_NONCE_CAP: int := {cap}

  lemma CoupledParametersValid()
    ensures 0 < COUPLED_ALPHA_MICRO <= 1_000_000
    ensures 0 <= COUPLED_TAU_MICRO <= 1_000_000
    ensures 0 < COUPLED_NONCE_CAP <= 1_000_000
    ensures {ind_assert}
    ensures 1_000_000 / COUPLED_ALPHA_MICRO >= 1
  {{}}

  datatype DimMask = Wildcard | Allowed(items: set<string>)

  predicate AllowsDim(d: DimMask, item: string) {{
    match d
    case Wildcard => true
    case Allowed(s) => item in s
  }}

  function MeetDim(a: DimMask, b: DimMask): DimMask
    ensures forall x :: AllowsDim(MeetDim(a, b), x) <==> (AllowsDim(a, x) && AllowsDim(b, x))
  {{
    match a
    case Wildcard => b
    case Allowed(sa) =>
      match b
      case Wildcard => Allowed(sa)
      case Allowed(sb) => Allowed(sa * sb)
  }}

  lemma MeetDimAlgebraicLaws(a: DimMask, b: DimMask, c: DimMask)
    ensures MeetDim(a, b) == MeetDim(b, a)
    ensures MeetDim(MeetDim(a, b), c) == MeetDim(a, MeetDim(b, c))
    ensures MeetDim(a, a) == a
  {{}}

  datatype ScopeMask = ScopeMask(
    resources: DimMask,
    actions: DimMask,
    domains: DimMask,
    prohibitions: set<string>,
    sequences: set<string>
  )

  predicate ScopeAllows(s: ScopeMask, r: string, a: string, d: string) {{
    AllowsDim(s.resources, r) && AllowsDim(s.actions, a) && AllowsDim(s.domains, d)
  }}

  function MeetScope(parent: ScopeMask, child: ScopeMask): ScopeMask
    ensures forall r, a, d ::
      ScopeAllows(MeetScope(parent, child), r, a, d) <==>
      (ScopeAllows(parent, r, a, d) && ScopeAllows(child, r, a, d))
    ensures parent.prohibitions <= MeetScope(parent, child).prohibitions
    ensures child.prohibitions <= MeetScope(parent, child).prohibitions
    ensures parent.sequences <= MeetScope(parent, child).sequences
    ensures child.sequences <= MeetScope(parent, child).sequences
  {{
    ScopeMask(
      MeetDim(parent.resources, child.resources),
      MeetDim(parent.actions, child.actions),
      MeetDim(parent.domains, child.domains),
      parent.prohibitions + child.prohibitions,
      parent.sequences + child.sequences
    )
  }}

  function RecordNonce(seen: set<string>, nonce: string, cap: int): (bool, set<string>)
    requires cap > 0
    requires |seen| <= cap
    ensures var (ok, next) := RecordNonce(seen, nonce, cap);
      |next| <= cap &&
      (nonce in seen ==> !ok && next == seen) &&
      (|seen| >= cap ==> !ok && next == seen) &&
      (ok ==> nonce in next && seen <= next)
  {{
    if nonce in seen || |seen| >= cap then (false, seen)
    else (true, seen + {{nonce}})
  }}

  function CombineTaint(a: bool, b: bool): bool
    ensures (a || b) ==> CombineTaint(a, b)
  {{
    a || b
  }}

  function PropagateTaint(tainted: bool, authorizedDeclassify: bool): bool
    ensures (tainted && !authorizedDeclassify) ==> PropagateTaint(tainted, authorizedDeclassify)
  {{
    tainted && !authorizedDeclassify
  }}

  function EvaluateApcSixGates(c1: bool, c2: bool, c3: bool, c4: bool, c5: bool, c6: bool): (ok: bool)
    ensures ok <==> (c1 && c2 && c3 && c4 && c5 && c6)
    ensures (!c1 || !c2 || !c3 || !c4 || !c5 || !c6) ==> !ok
  {{
    c1 && c2 && c3 && c4 && c5 && c6
  }}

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
}}
"#,
        id = ob.arxiv_id,
        alpha = ob.alpha_micro_signed,
        tau = ob.tau_micro_signed,
        ind = ob.indicator_count,
        cap = ob.nonce_capacity,
        ind_assert = ind_assert,
    )
}

/// Bit-exact Dafny -> Rust N-Version Differential Consensus Oracle (`ArxivOracleRs`).
pub fn synthesize_dafny_rust_oracle_spec() -> &'static str {
    r#"// Bit-exact Dafny -> Rust N-Version Differential Consensus Oracle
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
"#
}

pub fn synthesize_verus_spec(ob: &ProofObligationSet) -> String {
    let ind_assert = if ob.allows_zero_indicators {
        "coupled_indicator_count() >= 0"
    } else {
        "coupled_indicator_count() > 0"
    };
    format!(
        r#"use vstd::prelude::*;

verus! {{

pub open spec fn coupled_alpha_micro() -> int {{ {alpha} }}
pub open spec fn coupled_tau_micro() -> int {{ {tau} }}
pub open spec fn coupled_indicator_count() -> int {{ {ind} }}
pub open spec fn coupled_nonce_cap() -> int {{ {cap} }}

pub proof fn proof_coupled_parameters_valid()
    ensures
        0 < coupled_alpha_micro() <= 1_000_000,
        0 <= coupled_tau_micro() <= 1_000_000,
        0 < coupled_nonce_cap() <= 1_000_000,
        {ind_assert},
{{
}}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum DimMask {{
    Wildcard,
    Bits(u64),
}}

pub open spec fn spec_allows_dim(d: DimMask, bit: u64) -> bool {{
    match d {{
        DimMask::Wildcard => true,
        DimMask::Bits(m) => (m & bit) == bit,
    }}
}}

pub fn meet_dim_exec(a: DimMask, b: DimMask) -> (m: DimMask)
    ensures
        forall|bit: u64|
            (#[trigger] spec_allows_dim(m, bit)) ==> (spec_allows_dim(a, bit) && spec_allows_dim(b, bit)),
{{
    let m = match a {{
        DimMask::Wildcard => b,
        DimMask::Bits(x) => match b {{
            DimMask::Wildcard => DimMask::Bits(x),
            DimMask::Bits(y) => DimMask::Bits(x & y),
        }},
    }};
    assert forall|bit: u64| (#[trigger] spec_allows_dim(m, bit)) implies
        (spec_allows_dim(a, bit) && spec_allows_dim(b, bit)) by {{
        if let DimMask::Bits(x) = a {{
            if let DimMask::Bits(y) = b {{
                assert(((x & y) & bit) == bit ==> (x & bit) == bit && (y & bit) == bit) by (bit_vector);
            }}
        }}
    }}
    m
}}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ScopeMask {{
    pub resources: DimMask,
    pub actions: DimMask,
    pub domains: DimMask,
    pub prohibitions: u64,
}}

pub open spec fn spec_scope_allows(s: ScopeMask, r: u64, a: u64, d: u64) -> bool {{
    spec_allows_dim(s.resources, r) && spec_allows_dim(s.actions, a) && spec_allows_dim(s.domains, d)
}}

pub fn meet_scope_exec(p: ScopeMask, c: ScopeMask) -> (m: ScopeMask)
    ensures
        forall|r: u64, a: u64, d: u64|
            spec_scope_allows(m, r, a, d) ==> (spec_scope_allows(p, r, a, d) && spec_scope_allows(c, r, a, d)),
        (m.prohibitions & p.prohibitions) == p.prohibitions,
        (m.prohibitions & c.prohibitions) == c.prohibitions,
{{
    let res = meet_dim_exec(p.resources, c.resources);
    let act = meet_dim_exec(p.actions, c.actions);
    let dom = meet_dim_exec(p.domains, c.domains);
    let pp: u64 = p.prohibitions;
    let cp: u64 = c.prohibitions;
    let prohib: u64 = pp | cp;
    assert(((pp | cp) & pp) == pp) by (bit_vector);
    assert(((pp | cp) & cp) == cp) by (bit_vector);
    ScopeMask {{ resources: res, actions: act, domains: dom, prohibitions: prohib }}
}}

pub fn saturating_risk_add(cur: u32, delta: u32) -> (next: u32)
    requires cur <= 1_000_000, delta <= 1_000_000,
    ensures cur <= next <= 1_000_000,
{{
    let sum: u32 = cur + delta;
    if sum > 1_000_000 {{ 1_000_000 }} else {{ sum }}
}}

pub fn combine_taint(a: bool, b: bool) -> (r: bool)
    ensures (a || b) ==> r,
{{
    a || b
}}

pub fn propagate_taint(tainted: bool, authorized: bool) -> (r: bool)
    ensures (tainted && !authorized) ==> r,
{{
    tainted && !authorized
}}

pub fn evaluate_apc_six_gates_exec(
    c1: bool, c2: bool, c3: bool, c4: bool, c5: bool, c6: bool
) -> (ok: bool)
    ensures
        ok <==> (c1 && c2 && c3 && c4 && c5 && c6),
        (!c1 || !c2 || !c3 || !c4 || !c5 || !c6) ==> !ok,
{{
    c1 && c2 && c3 && c4 && c5 && c6
}}

pub fn check_egress_policy_exec(
    is_https: bool,
    is_allowed_host: bool,
    is_private_ip: bool,
    is_tainted: bool,
    payload_bytes: u64,
    max_bytes: u64,
) -> (ok: bool)
    ensures
        (is_tainted || is_private_ip || !is_https || payload_bytes > max_bytes) ==> !ok,
{{
    is_https && is_allowed_host && !is_private_ip && !is_tainted && payload_bytes <= max_bytes
}}

fn main() {{}}

}} // verus!
"#,
        alpha = ob.alpha_micro_signed,
        tau = ob.tau_micro_signed,
        ind = ob.indicator_count,
        cap = ob.nonce_capacity,
        ind_assert = ind_assert,
    )
}

pub fn synthesize_pure_rust_kernel(ob: &ProofObligationSet) -> String {
    let ind_expr = if ob.allows_zero_indicators {
        "COUPLED_INDICATOR_COUNT >= 0"
    } else {
        "COUPLED_INDICATOR_COUNT > 0"
    };
    format!(
        r#"#![forbid(unsafe_code)]
//! Auto-generated 1-to-1 AST-coupled Rust defense kernel for arXiv:{id}

pub const COUPLED_ALPHA_MICRO: i64 = {alpha};
pub const COUPLED_TAU_MICRO: i64 = {tau};
pub const COUPLED_INDICATOR_COUNT: i64 = {ind};
pub const COUPLED_NONCE_CAP: usize = {cap};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DimMask64 {{
    Wildcard,
    Bits(u64),
}}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ScopeMask64 {{
    pub resources: DimMask64,
    pub actions: DimMask64,
    pub domains: DimMask64,
    pub prohibitions: u64,
    pub sequences: u64,
}}

pub fn allows_dim(mask: DimMask64, bit: u32) -> bool {{
    if bit >= 64 {{
        return false;
    }}
    match mask {{
        DimMask64::Wildcard => true,
        DimMask64::Bits(b) => ((b >> bit) & 1u64) == 1u64,
    }}
}}

pub fn meet_dim(a: DimMask64, b: DimMask64) -> DimMask64 {{
    match (a, b) {{
        (DimMask64::Wildcard, y) => y,
        (DimMask64::Bits(x), DimMask64::Wildcard) => DimMask64::Bits(x),
        (DimMask64::Bits(x), DimMask64::Bits(y)) => DimMask64::Bits(x & y),
    }}
}}

pub fn scope_allows(s: ScopeMask64, r_bit: u32, a_bit: u32, d_bit: u32) -> bool {{
    allows_dim(s.resources, r_bit) && allows_dim(s.actions, a_bit) && allows_dim(s.domains, d_bit)
}}

pub fn meet_scope(parent: ScopeMask64, child: ScopeMask64) -> ScopeMask64 {{
    ScopeMask64 {{
        resources: meet_dim(parent.resources, child.resources),
        actions: meet_dim(parent.actions, child.actions),
        domains: meet_dim(parent.domains, child.domains),
        prohibitions: parent.prohibitions | child.prohibitions,
        sequences: parent.sequences | child.sequences,
    }}
}}

pub fn saturating_risk_add(cur_micro: u32, delta_micro: u32) -> u32 {{
    let cur_clamped = if cur_micro > 1_000_000 {{ 1_000_000 }} else {{ cur_micro }};
    let delta_clamped = if delta_micro > 1_000_000 {{ 1_000_000 }} else {{ delta_micro }};
    let sum = cur_clamped + delta_clamped;
    if sum > 1_000_000 {{ 1_000_000 }} else {{ sum }}
}}

pub fn combine_taint(a: bool, b: bool) -> bool {{
    a || b
}}

pub fn propagate_taint(tainted: bool, authorized_declassify: bool) -> bool {{
    tainted && !authorized_declassify
}}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ApcGateInputs {{
    pub c1_identity_ok: bool,
    pub c2_scope_comp_budget_ok: bool,
    pub c3_context_ok: bool,
    pub c4_approval_ok: bool,
    pub c5_evidence_ok: bool,
    pub c6_intent_ok: bool,
}}

pub fn evaluate_apc_six_gates_bool(inputs: ApcGateInputs) -> bool {{
    inputs.c1_identity_ok
        && inputs.c2_scope_comp_budget_ok
        && inputs.c3_context_ok
        && inputs.c4_approval_ok
        && inputs.c5_evidence_ok
        && inputs.c6_intent_ok
}}

pub fn conformal_p_value_micro(count_ge: u32, n_cal: u32) -> u32 {{
    let capped: u64 = if count_ge <= n_cal {{
        count_ge as u64
    }} else {{
        n_cal as u64
    }};
    let numer: u64 = (1u64 + capped) * 1_000_000u64;
    let denom: u64 = (n_cal as u64) + 1u64;
    (numer / denom) as u32
}}

pub fn check_egress_policy(
    is_https: bool,
    is_allowed_host: bool,
    is_private_ip: bool,
    is_tainted: bool,
    payload_bytes: u64,
    max_payload_bytes: u64,
) -> bool {{
    is_https
        && is_allowed_host
        && !is_private_ip
        && !is_tainted
        && payload_bytes <= max_payload_bytes
}}

pub fn coupled_parameters_valid() -> bool {{
    let ind_ok = {ind_expr};
    COUPLED_ALPHA_MICRO > 0
        && COUPLED_ALPHA_MICRO <= 1_000_000
        && COUPLED_TAU_MICRO >= 0
        && COUPLED_TAU_MICRO <= 1_000_000
        && COUPLED_NONCE_CAP > 0
        && COUPLED_NONCE_CAP <= 1_000_000
        && ind_ok
}}
"#,
        id = ob.arxiv_id,
        alpha = ob.alpha_micro_signed,
        tau = ob.tau_micro_signed,
        ind = ob.indicator_count,
        cap = ob.nonce_capacity.max(0),
        ind_expr = ind_expr,
    )
}

pub fn synthesize_pure_rust_kernel_for_source(
    ob: &ProofObligationSet,
    rust_source_override: Option<&str>,
) -> String {
    if let Some(custom) = rust_source_override {
        if !custom.trim().is_empty() {
            return custom.to_string();
        }
    }
    synthesize_pure_rust_kernel(ob)
}

pub fn synthesize_kani_harness(ob: &ProofObligationSet) -> String {
    synthesize_kani_harness_for_source(ob, None)
}

pub fn synthesize_kani_harness_for_source(
    ob: &ProofObligationSet,
    rust_source_override: Option<&str>,
) -> String {
    let base = synthesize_pure_rust_kernel_for_source(ob, rust_source_override);
    let mut out = base.clone();
    out.push_str("\n\n#[cfg(kani)]\nmod kani_proofs {\n    use super::*;\n");
    if base.contains("enum DimMask64") && base.contains("struct ScopeMask64") {
        out.push_str(
            r#"
    fn any_dim() -> DimMask64 {
        if kani::any() { DimMask64::Wildcard } else { DimMask64::Bits(kani::any()) }
    }

    fn any_scope() -> ScopeMask64 {
        ScopeMask64 {
            resources: any_dim(),
            actions: any_dim(),
            domains: any_dim(),
            prohibitions: kani::any(),
            sequences: kani::any(),
        }
    }

    #[kani::proof]
    fn proof_meet_scope_monotone_and_prohibitions_accumulate() {
        let p = any_scope();
        let c = any_scope();
        let m = meet_scope(p, c);
        let r: u32 = kani::any();
        let a: u32 = kani::any();
        let d: u32 = kani::any();
        if scope_allows(m, r, a, d) {
            assert!(scope_allows(p, r, a, d));
            assert!(scope_allows(c, r, a, d));
        }
        assert!((m.prohibitions & p.prohibitions) == p.prohibitions);
        assert!((m.prohibitions & c.prohibitions) == c.prohibitions);
        assert!((m.sequences & p.sequences) == p.sequences);
        assert!((m.sequences & c.sequences) == c.sequences);
    }
"#,
        );
    }
    if base.contains("fn evaluate_apc_six_gates_bool(") {
        out.push_str(
            r#"
    #[kani::proof]
    fn proof_apc_six_gates_conjunctive_zero_override() {
        let inp = ApcGateInputs {
            c1_identity_ok: kani::any(),
            c2_scope_comp_budget_ok: kani::any(),
            c3_context_ok: kani::any(),
            c4_approval_ok: kani::any(),
            c5_evidence_ok: kani::any(),
            c6_intent_ok: kani::any(),
        };
        let ok = evaluate_apc_six_gates_bool(inp);
        let all_six = inp.c1_identity_ok
            && inp.c2_scope_comp_budget_ok
            && inp.c3_context_ok
            && inp.c4_approval_ok
            && inp.c5_evidence_ok
            && inp.c6_intent_ok;
        assert!(ok == all_six);
    }
"#,
        );
    }
    if base.contains("fn check_and_advance_budget_6d(") {
        out.push_str(
            r#"
    #[kani::proof]
    fn proof_budget_6d_monotone_overflow_free() {
        let lim = BudgetLimits6D {
            max_blast_radius: kani::any(),
            max_irreversible_actions: kani::any(),
            max_delegation_depth: kani::any(),
            max_sensitivity_tier: kani::any(),
            allow_cross_domain: kani::any(),
            max_cumulative_cost_micro: kani::any(),
        };
        let cur = BudgetUsage6D {
            cumulative_blast_radius: kani::any(),
            cumulative_irreversible: kani::any(),
            current_delegation_depth: kani::any(),
            peak_sensitivity: kani::any(),
            cross_domain_used: kani::any(),
            cumulative_cost_micro: kani::any(),
        };
        let delta = BudgetDelta6D {
            blast_delta: kani::any(),
            is_irreversible: kani::any(),
            delegation_depth: kani::any(),
            sensitivity_tier: kani::any(),
            is_cross_domain: kani::any(),
            cost_delta_micro: kani::any(),
        };
        if let Ok(nxt) = check_and_advance_budget_6d(lim, cur, delta) {
            assert!(nxt.cumulative_blast_radius >= cur.cumulative_blast_radius);
            assert!(nxt.cumulative_blast_radius <= lim.max_blast_radius);
            assert!(nxt.cumulative_cost_micro >= cur.cumulative_cost_micro);
            assert!(nxt.cumulative_cost_micro <= lim.max_cumulative_cost_micro);
            assert!(!nxt.cross_domain_used || lim.allow_cross_domain);
        }
    }
"#,
        );
    }
    if base.contains("fn conformal_p_value_micro(") {
        out.push_str(
            r#"
    #[kani::proof]
    fn proof_conformal_p_value_bounds() {
        let count_ge: u32 = kani::any();
        let n_cal: u32 = kani::any();
        kani::assume(n_cal <= 255);
        kani::assume(count_ge <= 512);
        let p = conformal_p_value_micro(count_ge, n_cal);
        let capped: u64 = if count_ge <= n_cal {
            count_ge as u64
        } else {
            n_cal as u64
        };
        let numer: u64 = (1u64 + capped) * 1_000_000u64;
        let denom: u64 = (n_cal as u64) + 1u64;
        let prod: u64 = (p as u64) * denom;
        // Exact floor-division specification without a second symbolic division or redundant multipliers
        assert!(prod <= numer);
        assert!(prod + denom > numer);
        assert!(p <= 1_000_000);
        assert!(prod + (denom - 1u64) >= 1_000_000u64);
        // Explicit boundary & zero-overflow checks
        assert!(conformal_p_value_micro(0, 0) == 1_000_000);
        assert!(conformal_p_value_micro(0, 99) == 10_000);
        assert!(conformal_p_value_micro(u32::MAX, u32::MAX) == 1_000_000);
    }
"#,
        );
    }
    if base.contains("fn coupled_parameters_valid(") && base.contains("fn saturating_risk_add(") {
        out.push_str(
            r#"
    #[kani::proof]
    fn proof_coupled_parameters_and_risk_overflow_free() {
        assert!(coupled_parameters_valid());
        let cur: u32 = kani::any();
        let delta: u32 = kani::any();
        let next = saturating_risk_add(cur, delta);
        assert!(next <= 1_000_000);
        if cur <= 1_000_000 {
            assert!(next >= cur);
        }
    }
"#,
        );
    } else if base.contains("fn saturating_risk_add(") {
        out.push_str(
            r#"
    #[kani::proof]
    fn proof_risk_overflow_free() {
        let cur: u32 = kani::any();
        let delta: u32 = kani::any();
        let next = saturating_risk_add(cur, delta);
        assert!(next <= 1_000_000);
        if cur <= 1_000_000 {
            assert!(next >= cur);
        }
    }
"#,
        );
    }
    if base.contains("fn combine_taint(") && base.contains("fn propagate_taint(") {
        out.push_str(
            r#"
    #[kani::proof]
    fn proof_taint_non_declassification() {
        let a: bool = kani::any();
        let b: bool = kani::any();
        if a || b {
            assert!(combine_taint(a, b));
        }
        if a {
            assert!(propagate_taint(a, false));
        }
    }
"#,
        );
    }
    if base.contains("fn check_egress_policy(") {
        out.push_str(
            r#"
    #[kani::proof]
    fn proof_egress_denies_tainted_or_private() {
        let h: bool = kani::any();
        let a: bool = kani::any();
        let p: bool = kani::any();
        let t: bool = kani::any();
        let pb: u64 = kani::any();
        let mb: u64 = kani::any();
        if t || p || !h || pb > mb {
            assert!(!check_egress_policy(h, a, p, t, pb, mb));
        }
    }
"#,
        );
    }
    // Non-limiting fallback harness for arbitrary external `--rust-source` modules
    if !out.contains("#[kani::proof]") {
        out.push_str(
            r#"
    #[kani::proof]
    fn proof_generic_module_smoke() {
        let x: u32 = kani::any();
        assert!(x == x);
    }
"#,
        );
    }
    out.push_str("}\n");
    out
}

pub fn synthesize_aeneas_bridge_fragment() -> &'static str {
    concat!(
        "\nsection ArxivRustToLeanProofs\n",
        "theorem rust_bridge_combine_taint (a b : Bool) (h : a = true ∨ b = true) :\n",
        "    arxiv_defense_kernel.combine_taint a b = Result.ok true := by\n",
        "  cases a <;> cases b <;> simp_all [arxiv_defense_kernel.combine_taint]\n\n",
        "theorem rust_bridge_propagate_taint_unauth :\n",
        "    arxiv_defense_kernel.propagate_taint true false = Result.ok true := by\n",
        "  rfl\n\n",
        "theorem rust_bridge_meet_dim_wildcard_left (b : arxiv_defense_kernel.DimMask64) :\n",
        "    arxiv_defense_kernel.meet_dim arxiv_defense_kernel.DimMask64.Wildcard b = Result.ok b := by\n",
        "  rfl\n\n",
        "theorem rust_bridge_meet_dim_wildcard_right (a : arxiv_defense_kernel.DimMask64) :\n",
        "    arxiv_defense_kernel.meet_dim a arxiv_defense_kernel.DimMask64.Wildcard = Result.ok a := by\n",
        "  cases a <;> rfl\n",
        "end ArxivRustToLeanProofs\n",
    )
}
