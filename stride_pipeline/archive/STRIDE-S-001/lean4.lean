-- Threat: STRIDE-S-001 | Category: Spoofing | Component: cedar_temporal_gate
namespace Stride_STRIDE_S_001

def authorizeCedar (principalVerified epochActive explicitPermit explicitForbid : Bool) : Bool :=
  principalVerified && epochActive && explicitPermit && (!explicitForbid)

theorem forbid_dominates_permit (p e a : Bool) :
    authorizeCedar p e a true = false := by
  cases p <;> cases e <;> cases a <;> rfl

theorem spoofed_principal_denied (e a f : Bool) :
    authorizeCedar false e a f = false := by
  rfl

theorem revoked_epoch_denied (p a f : Bool) :
    authorizeCedar p false a f = false := by
  cases p <;> rfl

end Stride_STRIDE_S_001
