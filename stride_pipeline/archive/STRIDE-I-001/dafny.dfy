// Threat: STRIDE-I-001 | Category: InformationDisclosure | Component: loopback_egress_proxy
module Stride_STRIDE_I_001 {
  function AllowEgress(isHttps: bool, hostAllowlisted: bool, isRestrictedIp: bool, tainted: bool, hasSecretOrWeights: bool): bool {
    isHttps && hostAllowlisted && !isRestrictedIp && !tainted && !hasSecretOrWeights
  }

  lemma BlocksUnsafeEgress(h: bool, a: bool, r: bool, t: bool, s: bool)
    requires !h || !a || r || t || s
    ensures AllowEgress(h, a, r, t, s) == false
  {}
}
