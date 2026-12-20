// Threat: STRIDE-D-001 | Category: DenialOfService | Component: wasmtime_tier1_sandbox
module Stride_STRIDE_D_001 {
  function ClampMemory(requested: nat, maxBytes: nat): nat {
    if requested <= maxBytes then requested else maxBytes
  }

  function AllowStep(spendUsed: nat, cost: nat, spendCap: nat, killSwitch: bool): bool {
    !killSwitch && (spendUsed + cost <= spendCap)
  }

  lemma ClampedWithinCap(requested: nat, maxBytes: nat)
    ensures ClampMemory(requested, maxBytes) <= maxBytes
  {}

  lemma SpendOrKillSwitchDenied(spendUsed: nat, cost: nat, spendCap: nat, killSwitch: bool)
    requires killSwitch || spendUsed + cost > spendCap
    ensures AllowStep(spendUsed, cost, spendCap, killSwitch) == false
  {}
}
