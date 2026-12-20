(* Threat: STRIDE-T-001 | Category: Tampering | Component: formal_verifier_gate *)
From Coq Require Import Bool Arith Lia.

Definition next_manifest (m t : bool) : bool := m && negb t.
Definition next_quarantined (m q t : bool) : bool := q || t || negb m.
Definition allow_after_step (m q t : bool) : bool :=
  negb (next_quarantined m q t) && next_manifest m t.

Theorem tamper_latches_quarantine : forall m q : bool,
  next_manifest m true = false /\
  next_quarantined m q true = true /\
  allow_after_step m q true = false.
Proof. intros m q; destruct m, q; repeat split; reflexivity. Qed.

Theorem quarantine_absorbing : forall m t : bool,
  next_quarantined m true t = true /\ allow_after_step m true t = false.
Proof. intros m t; destruct m, t; split; reflexivity. Qed.
