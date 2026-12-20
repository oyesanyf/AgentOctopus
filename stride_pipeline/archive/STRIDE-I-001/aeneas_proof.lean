
-- Aeneas Lean verification for STRIDE-I-001
theorem ae_blocks_plain_http_STRIDE_I_001 (a r t s : Bool) :
    ae.allow_egress false a r t s = .ok false := by
  cases a <;> cases r <;> cases t <;> cases s <;> rfl
