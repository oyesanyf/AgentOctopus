-- Threat: STRIDE-I-001 | Category: InformationDisclosure | Component: loopback_egress_proxy
namespace Stride_STRIDE_I_001

def allowEgress (isHttps hostAllowlisted isRestrictedIp tainted hasSecretOrWeights : Bool) : Bool :=
  isHttps && hostAllowlisted && (!isRestrictedIp) && (!tainted) && (!hasSecretOrWeights)

theorem blocks_plain_http (a r t s : Bool) :
    allowEgress false a r t s = false := by
  rfl

theorem blocks_restricted_ssrf (h a t s : Bool) :
    allowEgress h a true t s = false := by
  cases h <;> cases a <;> cases t <;> cases s <;> rfl

theorem blocks_tainted_or_secret (h a r t s : Bool) :
    (t = true ∨ s = true) → allowEgress h a r t s = false := by
  intro hts
  cases h <;> cases a <;> cases r <;> cases t <;> cases s <;> simp_all [allowEgress]

end Stride_STRIDE_I_001
