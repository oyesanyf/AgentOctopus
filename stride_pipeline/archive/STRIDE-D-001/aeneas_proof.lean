
-- Aeneas Lean verification for STRIDE-D-001
theorem ae_killswitch_denies_STRIDE_D_001 (u c cap : Std.U64) :
    ae.allow_step u c cap true = .ok false := by
  rfl
