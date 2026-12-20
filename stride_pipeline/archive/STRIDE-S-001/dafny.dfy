// Threat: STRIDE-S-001 | Category: Spoofing | Component: cedar_temporal_gate
module Stride_STRIDE_S_001 {
  function AuthorizeCedar(principalVerified: bool, epochActive: bool, explicitPermit: bool, explicitForbid: bool): bool {
    principalVerified && epochActive && explicitPermit && !explicitForbid
  }

  lemma ForbidDominatesPermit(p: bool, e: bool, a: bool)
    ensures AuthorizeCedar(p, e, a, true) == false
  {}

  lemma SpoofedOrRevokedDenied(p: bool, e: bool, a: bool, f: bool)
    requires !p || !e
    ensures AuthorizeCedar(p, e, a, f) == false
  {}
}
