// Threat: STRIDE-T-001 | Category: Tampering | Component: formal_verifier_gate
module Stride_STRIDE_T_001 {
  function NextManifest(manifestVerified: bool, integrityTamper: bool): bool {
    manifestVerified && !integrityTamper
  }

  function NextQuarantined(manifestVerified: bool, killQuarantined: bool, integrityTamper: bool): bool {
    killQuarantined || integrityTamper || !manifestVerified
  }

  function AllowAfterStep(manifestVerified: bool, killQuarantined: bool, integrityTamper: bool): bool {
    !NextQuarantined(manifestVerified, killQuarantined, integrityTamper) &&
    NextManifest(manifestVerified, integrityTamper)
  }

  lemma TamperLatchesQuarantine(m: bool, q: bool)
    ensures NextManifest(m, true) == false
    ensures NextQuarantined(m, q, true) == true
    ensures AllowAfterStep(m, q, true) == false
  {}

  lemma QuarantineAbsorbing(m: bool, t: bool)
    ensures NextQuarantined(m, true, t) == true
    ensures AllowAfterStep(m, true, t) == false
  {}
}
