// Threat: STRIDE-S-001 | Category: Spoofing | Component: cedar_temporal_gate
module Fstar

let authorize_cedar (principal_verified epoch_active explicit_permit explicit_forbid : bool) : bool =
  principal_verified && epoch_active && explicit_permit && not explicit_forbid

let forbid_dominates_permit (p e a : bool)
  : Lemma (ensures (authorize_cedar p e a true == false)) = ()

let spoofed_or_revoked_denied (p e a f : bool)
  : Lemma (requires (not p || not e)) (ensures (authorize_cedar p e a f == false)) = ()
