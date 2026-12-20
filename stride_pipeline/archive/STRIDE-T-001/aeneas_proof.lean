
-- Aeneas Lean verification for STRIDE-T-001
theorem ae_tamper_blocks_step_STRIDE_T_001 (m q : Bool) :
    ae.allow_after_tamper_step m q true = .ok false := by
  cases m <;> cases q <;> rfl

theorem ae_quarantine_absorbing_STRIDE_T_001 (m t : Bool) :
    ae.allow_after_tamper_step m true t = .ok false := by
  cases m <;> cases t <;> rfl
