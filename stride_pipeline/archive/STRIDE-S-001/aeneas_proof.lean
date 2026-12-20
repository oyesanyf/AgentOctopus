
-- Aeneas Lean verification for STRIDE-S-001
theorem ae_forbid_dominates_STRIDE_S_001 (p e a : Bool) :
    ae.authorize_cedar p e a true = .ok false := by
  cases p <;> cases e <;> cases a <;> rfl
