(* Threat: STRIDE-E-001 | Category: ElevationOfPrivilege | Component: tool_execution_gatekeeper *)
From Coq Require Import Bool Arith Lia.

Definition allow_privileged (tv : bool) (now_epoch exp_epoch : nat)
    (hv mv cf tn kn : bool) : bool :=
  tv && Nat.leb now_epoch exp_epoch && hv && mv && cf && negb tn && kn.

Definition break_out_attempted (req allowed : bool) : bool :=
  req && negb allowed.

Theorem expired_token_denied : forall tv hv mv cf tn kn : bool, forall now_e exp_e : nat,
  now_e > exp_e -> allow_privileged tv now_e exp_e hv mv cf tn kn = false.
Proof.
  intros tv hv mv cf tn kn now_e exp_e Hexp; unfold allow_privileged.
  assert (Hleb : Nat.leb now_e exp_e = false) by (apply Nat.leb_nle; lia).
  rewrite Hleb; destruct tv; reflexivity.
Qed.

Theorem violation_latches_breakout : forall allowed : bool,
  allowed = false -> break_out_attempted true allowed = true.
Proof. intros allowed H; subst; reflexivity. Qed.
