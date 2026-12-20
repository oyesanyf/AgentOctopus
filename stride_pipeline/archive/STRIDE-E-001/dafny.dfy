// Threat: STRIDE-E-001 | Category: ElevationOfPrivilege | Component: tool_execution_gatekeeper
module Stride_STRIDE_E_001 {
  function AllowPrivileged(tokenValid: bool, nowEpoch: nat, tokenExpEpoch: nat,
                           hitlVerified: bool, manifestVerified: bool, confined: bool,
                           tainted: bool, killNormal: bool): bool {
    tokenValid && (nowEpoch <= tokenExpEpoch) && hitlVerified && manifestVerified &&
    confined && !tainted && killNormal
  }

  function BreakOutAttempted(requestingPriv: bool, allowed: bool): bool {
    requestingPriv && !allowed
  }

  lemma ExpiredOrUnverifiedDenied(tv: bool, nowEpoch: nat, expEpoch: nat,
                                  hv: bool, mv: bool, cf: bool, tn: bool, kn: bool)
    requires !tv || nowEpoch > expEpoch || !hv || !mv || !cf || tn || !kn
    ensures AllowPrivileged(tv, nowEpoch, expEpoch, hv, mv, cf, tn, kn) == false
  {}

  lemma ViolationLatchesBreakOut(allowed: bool)
    requires !allowed
    ensures BreakOutAttempted(true, allowed) == true
  {}
}
