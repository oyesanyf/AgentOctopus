// Threat: STRIDE-T-001 | Category: Tampering | Component: formal_verifier_gate
module Fstar

let next_manifest (manifest_verified integrity_tamper : bool) : bool =
  manifest_verified && not integrity_tamper

let next_quarantined (manifest_verified kill_quarantined integrity_tamper : bool) : bool =
  kill_quarantined || integrity_tamper || not manifest_verified

let allow_after_step (manifest_verified kill_quarantined integrity_tamper : bool) : bool =
  not (next_quarantined manifest_verified kill_quarantined integrity_tamper) &&
  next_manifest manifest_verified integrity_tamper

let tamper_latches_quarantine (m q : bool)
  : Lemma (ensures (next_manifest m true == false && next_quarantined m q true == true && allow_after_step m q true == false)) = ()

let quarantine_absorbing (m t : bool)
  : Lemma (ensures (next_quarantined m true t == true && allow_after_step m true t == false)) = ()
