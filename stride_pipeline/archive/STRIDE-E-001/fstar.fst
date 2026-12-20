// Threat: STRIDE-E-001 | Category: ElevationOfPrivilege | Component: tool_execution_gatekeeper
module Fstar

let allow_privileged (token_valid : bool) (now_epoch token_exp_epoch : nat)
    (hitl_verified manifest_verified confined tainted kill_normal : bool) : bool =
  token_valid && (now_epoch <= token_exp_epoch) && hitl_verified &&
  manifest_verified && confined && not tainted && kill_normal

let break_out_attempted (requesting_priv allowed : bool) : bool =
  requesting_priv && not allowed

let expired_or_unverified_denied (tv : bool) (now_epoch exp_epoch : nat)
    (hv mv cf tn kn : bool)
  : Lemma (requires (not tv || now_epoch > exp_epoch || not hv || not mv || not cf || tn || not kn))
          (ensures (allow_privileged tv now_epoch exp_epoch hv mv cf tn kn == false)) = ()

let violation_latches_breakout (allowed : bool)
  : Lemma (requires (not allowed))
          (ensures (break_out_attempted true allowed == true)) = ()
