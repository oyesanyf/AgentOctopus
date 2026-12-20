(* Threat: STRIDE-R-001 | Category: Repudiation | Component: merkle_audit_log *)
From Coq Require Import Bool Arith Lia.

Definition leaf_tag : nat := 0.
Definition node_tag : nat := 1.
Definition append_audit_event (prev_size : nat) : nat := S prev_size.

Theorem domain_separation : leaf_tag <> node_tag.
Proof. discriminate. Qed.

Theorem monotonic_tree_size : forall prev_size : nat,
  append_audit_event prev_size > prev_size.
Proof. intros prev_size; unfold append_audit_event; lia. Qed.
