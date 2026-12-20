// Threat: STRIDE-D-001 | Category: DenialOfService | Component: wasmtime_tier1_sandbox
module Fstar

let clamp_memory (requested max_bytes : nat) : nat =
  if requested <= max_bytes then requested else max_bytes

let allow_step (spend_used cost spend_cap : nat) (kill_switch : bool) : bool =
  not kill_switch && (spend_used + cost <= spend_cap)

let clamped_within_cap (requested max_bytes : nat)
  : Lemma (ensures (clamp_memory requested max_bytes <= max_bytes)) = ()

let spend_or_killswitch_denied (spend_used cost spend_cap : nat) (kill_switch : bool)
  : Lemma (requires (kill_switch || spend_used + cost > spend_cap))
          (ensures (allow_step spend_used cost spend_cap kill_switch == false)) = ()
