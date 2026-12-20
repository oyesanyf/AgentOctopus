(* Threat: STRIDE-D-001 | Category: DenialOfService | Component: wasmtime_tier1_sandbox *)
From Coq Require Import Bool Arith Lia.

Definition clamp_memory (requested max_bytes : nat) : nat :=
  if Nat.leb requested max_bytes then requested else max_bytes.

Definition allow_step (spend_used cost spend_cap : nat) (kill_switch : bool) : bool :=
  negb kill_switch && Nat.leb (spend_used + cost) spend_cap.

Theorem clamped_within_cap : forall requested max_bytes : nat,
  clamp_memory requested max_bytes <= max_bytes.
Proof.
  intros requested max_bytes; unfold clamp_memory.
  destruct (Nat.leb requested max_bytes) eqn:H; [apply Nat.leb_le; exact H | lia].
Qed.

Theorem spend_or_killswitch_denied : forall used cost cap : nat, forall ks : bool,
  (ks = true \/ used + cost > cap) -> allow_step used cost cap ks = false.
Proof.
  intros used cost cap ks [Hks | Hcap]; unfold allow_step.
  - subst; reflexivity.
  - destruct ks; simpl; [reflexivity|].
    apply Nat.leb_nle; lia.
Qed.
