module

public section

/-
  ArXiv-to-Code Formal Verification Suite (Lean 4.36.0 Core - Zero External Dependencies)
  Module: NextGenRLInvariants.lean

  Machine-checks the core safety and mathematical soundness invariants of:
    - `src/arxiv_to_code/rl_nextgen.py` (Experience-Handoff RL + R^2 Flow / RSIPO)
    - `src/arxiv_to_code/rlvr_dapo_grpo.py` (DAPO / Dr. GRPO RLVR)

  Theorems Proved (Zero `sorry` / Zero Custom Axioms):
    1. dapo_clip_higher_bounds_valid
    2. dapo_dynamic_sampling_filters_zero_variance
    3. dr_grpo_centered_advantages_zero_sum
    4. ast_evasion_strictly_floored_and_quarantined
    5. rsipo_empirical_bayes_within_convex_hull
    6. rsipo_empirical_bayes_zero_tau_collapses_to_prior
    7. experience_handoff_gate_strictly_non_degrading
-/

namespace ArxivToCode.NextGenRL

/-- Lower DAPO clipping bound scaled x100 (`1 - eps_low`). -/
def clipLow100 (epsLow : Int) : Int := 100 - epsLow

/-- Upper DAPO Clip-Higher bound scaled x100 (`1 + eps_high`). -/
def clipHigh100 (epsHigh : Int) : Int := 100 + epsHigh

/-- Theorem 1: Valid DAPO Clip-Higher bounds strictly satisfy `0 < 1 - eps_low < 1 + eps_high`. -/
theorem dapo_clip_higher_bounds_valid
    (epsLow epsHigh : Int)
    (hPos : 0 < epsLow)
    (hAsym : epsLow ≤ epsHigh)
    (hBound : epsLow < 100) :
    0 < clipLow100 epsLow ∧ clipLow100 epsLow < clipHigh100 epsHigh := by
  unfold clipLow100 clipHigh100
  omega

/-- DAPO Dynamic Sampling group filter: keeps groups with >= 2 samples and strictly positive spread. -/
def keepDapoGroup (groupSize : Nat) (minReward maxReward : Int) : Bool :=
  decide (2 ≤ groupSize) && decide (minReward < maxReward)

/-- Theorem 2: Zero-variance groups (`minReward = maxReward`) are strictly dropped by Dynamic Sampling. -/
theorem dapo_dynamic_sampling_filters_zero_variance
    (groupSize : Nat) (r : Int) :
    keepDapoGroup groupSize r r = false := by
  simp [keepDapoGroup]

/-- Exact integer list sum for Dr. GRPO zero-sum centering proof. -/
def sumInts : List Int → Int
  | [] => 0
  | x :: xs => x + sumInts xs

/-- Exact integer-scaled Dr. GRPO centered advantages `n * r_i - sum(r)`. -/
def centeredAdvantagesScaled (rs : List Int) : List Int :=
  let n : Int := (rs.length : Int)
  let s : Int := sumInts rs
  rs.map (fun r => n * r - s)

private theorem sumInts_map_linear (xs : List Int) (k c : Int) :
    sumInts (xs.map (fun r => k * r - c)) = k * sumInts xs - (xs.length : Int) * c := by
  induction xs with
  | nil => simp [sumInts]
  | cons x xs ih =>
    simp only [List.map_cons, sumInts, ih, List.length_cons]
    have hlen : ((xs.length + 1 : Nat) : Int) = (xs.length : Int) + 1 := by omega
    rw [hlen]
    have h1 : k * (x + sumInts xs) = k * x + k * sumInts xs := Int.mul_add k x (sumInts xs)
    have h2 : ((xs.length : Int) + 1) * c = (xs.length : Int) * c + c := by
      rw [Int.add_mul, Int.one_mul]
    omega

/-- Theorem 3: Dr. GRPO unbiased group-centered advantages sum identically to zero.
    Note: Python `compute_dr_grpo_advantages` rounds each `r_i - mean(r)` to 6 decimal places,
    so the sum of rounded floats satisfies `|sum(A_i)| <= 0.5e-6 * n` (rounding tolerance). -/
theorem dr_grpo_centered_advantages_zero_sum (rs : List Int) :
    sumInts (centeredAdvantagesScaled rs) = 0 := by
  unfold centeredAdvantagesScaled
  rw [sumInts_map_linear]
  omega

/-- Deterministic RLVR verification inputs for generated code candidates (scaled x100).
    Mirrors `rlvr_dapo_grpo.compute_verifiable_code_reward` including `pass_ratio`,
    clamped `fit_bonus`/`speed_bonus`, `hasError`, and `testsTotal = 0` rejection. -/
structure CodeRlvrInput where
  astSafe         : Bool
  structuralOk    : Bool
  hasError        : Bool
  testsPassed     : Nat
  testsTotal      : Nat
  fitBonus100     : Int
  speedBonus100   : Int
  overlongPen100  : Int
  deriving DecidableEq, Repr

/-- Integer clamp helper. -/
def clampInt (lo hi x : Int) : Int :=
  if x < lo then lo else if hi < x then hi else x

/-- Quarantine predicate: any AST security or structural-contract breach quarantines the rollout. -/
def isQuarantinedCode (x : CodeRlvrInput) : Bool :=
  !(x.astSafe && x.structuralOk)

/-- Deterministic RLVR reward scaled x100 (`-100` = `-1.0` safety/reward-hacking floor).
    Matches Python `compute_verifiable_code_reward`:
      - Quarantined -> `-100`
      - `hasError` or `testsTotal = 0` or `testsPassed < testsTotal` ->
        `clamp(-85, 0, -35 + 25 * passRatio - overlongPen100)`
      - Otherwise -> `max(5, 100 + clamp(-20, 60, fitBonus100) + clamp(0, 25, speedBonus100) - overlongPen100)` -/
def computeCodeReward100 (x : CodeRlvrInput) : Int :=
  if isQuarantinedCode x then -100
  else if x.hasError || x.testsTotal == 0 || x.testsPassed < x.testsTotal then
    let clampedPass : Int :=
      if x.testsTotal == 0 then 0
      else clampInt 0 100 (((x.testsPassed : Int) * 100) / (x.testsTotal : Int))
    let raw : Int := -35 + (25 * clampedPass) / 100 - x.overlongPen100
    clampInt (-85) 0 raw
  else
    let fb := clampInt (-20) 60 x.fitBonus100
    let sb := clampInt 0 25 x.speedBonus100
    let raw : Int := 100 + fb + sb - x.overlongPen100
    if raw < 5 then 5 else raw

/-- Theorem 4: Any AST security or structural-contract evasion strictly receives floor `-100` and quarantine. -/
theorem ast_evasion_strictly_floored_and_quarantined
    (x : CodeRlvrInput)
    (hBad : x.astSafe = false ∨ x.structuralOk = false) :
    isQuarantinedCode x = true ∧ computeCodeReward100 x = -100 := by
  rcases hBad with hA | hS
  · simp [isQuarantinedCode, computeCodeReward100, hA]
  · simp [isQuarantinedCode, computeCodeReward100, hS]

/-- Theorem 4b: Zero-test candidates (`testsTotal = 0`) cannot receive a positive reward. -/
theorem zero_tests_never_positive
    (x : CodeRlvrInput)
    (hZero : x.testsTotal = 0) :
    computeCodeReward100 x ≤ 0 := by
  unfold computeCodeReward100
  by_cases hq : isQuarantinedCode x
  · simp [hq]
  · simp only [hq, ↓reduceIte, hZero, beq_self_eq_true, Bool.or_true, Bool.true_or, clampInt]
    split <;> omega

/-- Numerator of RSIPO Empirical Bayes shrinkage `(tau^2 * sampleMean + obsVar * priorMean)`. -/
def ebNumerator (tau2 obsVar sampleMean priorMean : Int) : Int :=
  tau2 * sampleMean + obsVar * priorMean

/-- Denominator of RSIPO Empirical Bayes shrinkage `(tau^2 + obsVar)`. -/
def ebDenominator (tau2 obsVar : Int) : Int :=
  tau2 + obsVar

/-- Theorem 5: Empirical Bayes shrunk estimate lies strictly within the convex hull `[lo, hi]` of `(sampleMean, priorMean)`. -/
theorem rsipo_empirical_bayes_within_convex_hull
    (tau2 obsVar sampleMean priorMean lo hi : Int)
    (hTau : 0 ≤ tau2)
    (hObs : 0 < obsVar)
    (hLoS : lo ≤ sampleMean)
    (hLoP : lo ≤ priorMean)
    (hHiS : sampleMean ≤ hi)
    (hHiP : priorMean ≤ hi) :
    ebDenominator tau2 obsVar * lo ≤ ebNumerator tau2 obsVar sampleMean priorMean
      ∧ ebNumerator tau2 obsVar sampleMean priorMean ≤ ebDenominator tau2 obsVar * hi := by
  unfold ebDenominator ebNumerator
  have hObsNonNeg : 0 ≤ obsVar := by omega
  have h1 : tau2 * lo ≤ tau2 * sampleMean := Int.mul_le_mul_of_nonneg_left hLoS hTau
  have h2 : obsVar * lo ≤ obsVar * priorMean := Int.mul_le_mul_of_nonneg_left hLoP hObsNonNeg
  have h3 : tau2 * sampleMean ≤ tau2 * hi := Int.mul_le_mul_of_nonneg_left hHiS hTau
  have h4 : obsVar * priorMean ≤ obsVar * hi := Int.mul_le_mul_of_nonneg_left hHiP hObsNonNeg
  have hLoDist : (tau2 + obsVar) * lo = tau2 * lo + obsVar * lo := Int.add_mul tau2 obsVar lo
  have hHiDist : (tau2 + obsVar) * hi = tau2 * hi + obsVar * hi := Int.add_mul tau2 obsVar hi
  omega

/-- Theorem 6: When prior variance `tau^2 = 0`, Empirical Bayes collapses identically to `priorMean`. -/
theorem rsipo_empirical_bayes_zero_tau_collapses_to_prior
    (obsVar sampleMean priorMean : Int) :
    ebNumerator 0 obsVar sampleMean priorMean = ebDenominator 0 obsVar * priorMean := by
  simp [ebNumerator, ebDenominator]

/-- Held-out validation promotion predicate for Experience-Handoff Playbooks. -/
def promotePlaybook (incVal candVal : Int) : Bool :=
  decide (incVal < candVal)

/-- Resulting held-out validation score after gating candidate playbook promotion. -/
def selectedPlaybookVal (incVal candVal : Int) : Int :=
  if promotePlaybook incVal candVal then candVal else incVal

/-- Theorem 7: Experience-Handoff held-out curation gate is strictly non-degrading. -/
theorem experience_handoff_gate_strictly_non_degrading (incVal candVal : Int) :
    incVal ≤ selectedPlaybookVal incVal candVal := by
  unfold selectedPlaybookVal promotePlaybook
  by_cases h : incVal < candVal
  · simp [h]
    omega
  · simp [h]

end ArxivToCode.NextGenRL
