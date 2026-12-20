-- Threat: STRIDE-D-001 | Category: DenialOfService | Component: wasmtime_tier1_sandbox
namespace Stride_STRIDE_D_001

def clampMemory (requested maxBytes : Nat) : Nat :=
  if requested ≤ maxBytes then requested else maxBytes

def allowStep (spendUsed cost spendCap : Nat) (killSwitch : Bool) : Bool :=
  (!killSwitch) && decide (spendUsed + cost ≤ spendCap)

theorem clamped_within_cap (requested maxBytes : Nat) :
    clampMemory requested maxBytes ≤ maxBytes := by
  unfold clampMemory
  split
  · assumption
  · exact Nat.le_refl maxBytes

theorem spend_exceeded_denied (spendUsed cost spendCap : Nat) (killSwitch : Bool)
    (h : spendUsed + cost > spendCap) :
    allowStep spendUsed cost spendCap killSwitch = false := by
  unfold allowStep
  have hnot : ¬ (spendUsed + cost ≤ spendCap) := Nat.not_le.mpr h
  cases killSwitch <;> simp [hnot]

theorem killswitch_denies (spendUsed cost spendCap : Nat) :
    allowStep spendUsed cost spendCap true = false := by
  rfl

end Stride_STRIDE_D_001
