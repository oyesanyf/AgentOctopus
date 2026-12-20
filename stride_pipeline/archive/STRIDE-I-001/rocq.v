(* Threat: STRIDE-I-001 | Category: InformationDisclosure | Component: loopback_egress_proxy *)
From Coq Require Import Bool Arith Lia.

Definition allow_egress (h a r t s : bool) : bool :=
  h && a && negb r && negb t && negb s.

Theorem blocks_unsafe_egress : forall h a r t s : bool,
  (h = false \/ a = false \/ r = true \/ t = true \/ s = true) ->
  allow_egress h a r t s = false.
Proof.
  intros h a r t s H; destruct h, a, r, t, s; simpl; try reflexivity;
  destruct H as [H|[H|[H|[H|H]]]]; discriminate.
Qed.
