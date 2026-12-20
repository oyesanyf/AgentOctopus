(* Threat: STRIDE-S-001 | Category: Spoofing | Component: cedar_temporal_gate *)
From Coq Require Import Bool Arith Lia.

Definition authorize_cedar (p e a f : bool) : bool :=
  p && e && a && negb f.

Theorem forbid_dominates_permit : forall p e a : bool,
  authorize_cedar p e a true = false.
Proof. intros p e a; destruct p, e, a; reflexivity. Qed.

Theorem spoofed_or_revoked_denied : forall p e a f : bool,
  (p = false \/ e = false) -> authorize_cedar p e a f = false.
Proof. intros p e a f [Hp | He]; subst; destruct p || destruct e; reflexivity. Qed.
