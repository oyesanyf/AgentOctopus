(* Auto-generated 1-to-1 AST-coupled Rocq + MathComp specification for arXiv:2608.15888 *)
From Stdlib Require Import ZArith Lia Bool List.
From mathcomp Require Import boot.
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

Theorem coupled_indicators_valid : (0 < coupled_indicator_count)%Z.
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

End ArxivCoupledSpec.
