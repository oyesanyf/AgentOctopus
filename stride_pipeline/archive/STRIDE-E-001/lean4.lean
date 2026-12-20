-- Threat: STRIDE-E-001 | Category: ElevationOfPrivilege | Component: tool_execution_gatekeeper
namespace Stride_STRIDE_E_001

def allowPrivileged (tokenValid : Bool) (nowEpoch tokenExpEpoch : Nat)
    (hitlVerified manifestVerified confined tainted killNormal : Bool) : Bool :=
  tokenValid && decide (nowEpoch ≤ tokenExpEpoch) && hitlVerified &&
  manifestVerified && confined && (!tainted) && killNormal

def breakOutAttempted (requestingPriv allowed : Bool) : Bool :=
  requestingPriv && (!allowed)

theorem expired_token_denied (tv hv mv cf tn kn : Bool) (nowEpoch expEpoch : Nat)
    (hexp : nowEpoch > expEpoch) :
    allowPrivileged tv nowEpoch expEpoch hv mv cf tn kn = false := by
  unfold allowPrivileged
  have hnot : ¬ (nowEpoch ≤ expEpoch) := Nat.not_le.mpr hexp
  cases tv <;> simp [hnot]

theorem invalid_or_tainted_denied (nowEpoch expEpoch : Nat)
    (tv hv mv cf tn kn : Bool)
    (h : tv = false ∨ tn = true ∨ hv = false ∨ mv = false ∨ cf = false ∨ kn = false) :
    allowPrivileged tv nowEpoch expEpoch hv mv cf tn kn = false := by
  unfold allowPrivileged
  rcases h with rfl | rfl | rfl | rfl | rfl | rfl <;> simp

theorem violation_latches_breakout (allowed : Bool) (h : allowed = false) :
    breakOutAttempted true allowed = true := by
  subst h; rfl

end Stride_STRIDE_E_001
