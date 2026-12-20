
-- Aeneas Lean verification for STRIDE-E-001
theorem ae_invalid_token_denied_STRIDE_E_001 (n e : Std.U64) (hv mv cf tn kn : Bool) :
    ae.allow_privileged false n e hv mv cf tn kn = .ok false := by
  rfl

theorem ae_violation_latches_breakout_STRIDE_E_001 :
    ae.break_out_attempted true false = .ok true := by
  rfl
