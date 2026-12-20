-- Threat: STRIDE-T-001 | Category: Tampering | Component: formal_verifier_gate
namespace Stride_STRIDE_T_001

def nextManifest (manifestVerified integrityTamper : Bool) : Bool :=
  manifestVerified && (!integrityTamper)

def nextQuarantined (manifestVerified killQuarantined integrityTamper : Bool) : Bool :=
  killQuarantined || integrityTamper || (!manifestVerified)

def allowAfterStep (manifestVerified killQuarantined integrityTamper : Bool) : Bool :=
  (!(nextQuarantined manifestVerified killQuarantined integrityTamper)) &&
  (nextManifest manifestVerified integrityTamper)

theorem tamper_latches_quarantine (m q : Bool) :
    nextManifest m true = false ∧
    nextQuarantined m q true = true ∧
    allowAfterStep m q true = false := by
  cases m <;> cases q <;> decide

theorem quarantine_absorbing (m t : Bool) :
    nextQuarantined m true t = true ∧ allowAfterStep m true t = false := by
  cases m <;> cases t <;> decide

end Stride_STRIDE_T_001
