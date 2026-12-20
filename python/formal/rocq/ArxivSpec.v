(* Auto-generated 1-to-1 AST-coupled Rocq + MathComp specification for arXiv:2608.15888 *)
From Stdlib Require Import ZArith Lia Bool List.
From mathcomp Require Import boot order.
Import Order.POrderTheory.
Set Implicit Arguments.
Unset Strict Implicit.
Unset Printing Implicit Defensive.

Section ArxivCoupledSpec.

Definition coupled_alpha_micro : Z := (10000)%Z.
Definition coupled_tau_micro : Z := (300000)%Z.
Definition coupled_indicator_count : Z := (6)%Z.
Definition coupled_nonce_cap : nat := 4096.

Theorem coupled_alpha_valid : (0 < coupled_alpha_micro <= 1000000)%Z.
Proof. unfold coupled_alpha_micro; lia. Qed.

Theorem coupled_tau_valid : (0 <= coupled_tau_micro <= 1000000)%Z.
Proof. unfold coupled_tau_micro; lia. Qed.

Theorem coupled_nonce_cap_valid : (0 < Z.of_nat coupled_nonce_cap <= 1000000)%Z.
Proof. unfold coupled_nonce_cap; lia. Qed.

Theorem coupled_indicators_valid : (0 <= coupled_indicator_count)%Z.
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

Record scope_mask := ScopeMask {
  res_dim : dim_mask;
  act_dim : dim_mask;
  dom_dim : dim_mask;
  prohibs : seq nat;
  seqs    : seq nat
}.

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
Definition fin_scope := {set 'I_4}.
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
