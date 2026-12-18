import AgentOctopusFormal.AdaptiveWatchDefense

namespace AgentOctopusFormal

/-!
# Formally Verified Recursive Self-Defense (RSD) Gate & Fixed-Point Convergence

Formalizes 1-to-1 invariants for bounded, monotonic, benign-control-preserving
recursive self-defense cycles:
1. `rsd_step_monotonic_tighten_only`: Verify-Before-Commit (`verifyAndCommit`) rejects
   any non-monotonic candidate and enforces `curr ≤ verifyAndCommit curr cand benignOk`.
2. `rsd_gate_preserves_benign_controls`: If the active policy passes benign negative
   controls (`benignOk curr = true`), the committed policy always passes `benignOk`.
3. `rsd_bounded_termination_and_fixed_point`: Bounded recursive iteration (`runRsdCycle`)
   is monotonic, preserves fixed points, and is guaranteed to reach a fixed point
   within `RSD_MAX_RANK + 1` fuel for any monotone step function.
4. `rsd_per_session_isolation`: Per-session recursive hardening (`applyRsdSession`)
   never escalates or locks out unrelated sessions `actorB ≠ actorA`.
5. `rsd_hard_kill_immutable_without_operator_reset`: Any `n` non-reset recursive
   adaptive cycles starting from `.Quarantine` remain strictly at `.Quarantine`.
-/

/-! ### Part 1: Finite Hardening Lattice (`HardeningTier`, `RsdPolicy`) -/

inductive HardeningTier : Type where
  | Baseline
  | Hardened
  | Strict
  | Lockdown
  deriving DecidableEq, Repr, BEq

namespace HardeningTier

instance : LawfulBEq HardeningTier where
  eq_of_beq {a b} h := by cases a <;> cases b <;> first | rfl | cases h
  rfl {a} := by cases a <;> rfl

def rank : HardeningTier → Nat
  | .Baseline => 0
  | .Hardened => 1
  | .Strict => 2
  | .Lockdown => 3

instance : LE HardeningTier where
  le a b := a.rank ≤ b.rank

instance : LT HardeningTier where
  lt a b := a.rank < b.rank

instance (a b : HardeningTier) : Decidable (a ≤ b) :=
  inferInstanceAs (Decidable (a.rank ≤ b.rank))

instance (a b : HardeningTier) : Decidable (a < b) :=
  inferInstanceAs (Decidable (a.rank < b.rank))

theorem rank_le_three (t : HardeningTier) : t.rank ≤ 3 := by
  cases t <;> decide

theorem rank_injective {a b : HardeningTier} (h : a.rank = b.rank) : a = b := by
  cases a <;> cases b <;> simp_all [rank]

end HardeningTier

/-- Bounded finite defensive policy state for Recursive Self-Defense. -/
structure RsdPolicy where
  killFloor : GraduatedKillLevel
  hardeningTier : HardeningTier
  antiOracleEnforced : Bool
  watcherEnforced : Bool
  deriving DecidableEq, Repr

namespace RsdPolicy

instance : BEq RsdPolicy where
  beq a b := decide (a = b)

instance : LawfulBEq RsdPolicy where
  eq_of_beq h := of_decide_eq_true h
  rfl := decide_eq_true rfl

def rank (p : RsdPolicy) : Nat :=
  p.killFloor.rank + p.hardeningTier.rank + p.antiOracleEnforced.toNat + p.watcherEnforced.toNat

def RSD_MAX_RANK : Nat := 10

instance : LE RsdPolicy where
  le a b :=
    a.killFloor ≤ b.killFloor ∧
    a.hardeningTier ≤ b.hardeningTier ∧
    a.antiOracleEnforced.toNat ≤ b.antiOracleEnforced.toNat ∧
    a.watcherEnforced.toNat ≤ b.watcherEnforced.toNat

instance (a b : RsdPolicy) : Decidable (a ≤ b) :=
  inferInstanceAs (Decidable (
    a.killFloor ≤ b.killFloor ∧
    a.hardeningTier ≤ b.hardeningTier ∧
    a.antiOracleEnforced.toNat ≤ b.antiOracleEnforced.toNat ∧
    a.watcherEnforced.toNat ≤ b.watcherEnforced.toNat))

theorem rank_bounded (p : RsdPolicy) : p.rank ≤ RSD_MAX_RANK := by
  unfold rank RSD_MAX_RANK
  have h1 : p.killFloor.rank ≤ 5 := by cases p.killFloor <;> decide
  have h2 : p.hardeningTier.rank ≤ 3 := p.hardeningTier.rank_le_three
  have h3 : p.antiOracleEnforced.toNat ≤ 1 := by cases p.antiOracleEnforced <;> decide
  have h4 : p.watcherEnforced.toNat ≤ 1 := by cases p.watcherEnforced <;> decide
  omega

theorem le_refl (p : RsdPolicy) : p ≤ p :=
  ⟨Nat.le_refl _, Nat.le_refl _, Nat.le_refl _, Nat.le_refl _⟩

theorem le_trans {a b c : RsdPolicy} (hab : a ≤ b) (hbc : b ≤ c) : a ≤ c :=
  ⟨Nat.le_trans hab.1 hbc.1,
   Nat.le_trans hab.2.1 hbc.2.1,
   Nat.le_trans hab.2.2.1 hbc.2.2.1,
   Nat.le_trans hab.2.2.2 hbc.2.2.2⟩

theorem rank_lt_of_le_ne {a b : RsdPolicy} (hle : a ≤ b) (hne : a ≠ b) :
    a.rank < b.rank := by
  rcases hle with ⟨h1, h2, h3, h4⟩
  change a.killFloor.rank ≤ b.killFloor.rank at h1
  change a.hardeningTier.rank ≤ b.hardeningTier.rank at h2
  have hLe : a.rank ≤ b.rank := by
    unfold rank
    omega
  have hNeRank : a.rank ≠ b.rank := by
    intro hEqRank
    have hEq1 : a.killFloor.rank = b.killFloor.rank := by
      unfold rank at hEqRank; omega
    have hEq2 : a.hardeningTier.rank = b.hardeningTier.rank := by
      unfold rank at hEqRank; omega
    have hEq3 : a.antiOracleEnforced.toNat = b.antiOracleEnforced.toNat := by
      unfold rank at hEqRank; omega
    have hEq4 : a.watcherEnforced.toNat = b.watcherEnforced.toNat := by
      unfold rank at hEqRank; omega
    have hk : a.killFloor = b.killFloor := GraduatedKillLevel.rank_injective hEq1
    have ht : a.hardeningTier = b.hardeningTier := HardeningTier.rank_injective hEq2
    have ha : a.antiOracleEnforced = b.antiOracleEnforced := by
      cases ha1 : a.antiOracleEnforced <;> cases hb1 : b.antiOracleEnforced <;> simp_all
    have hw : a.watcherEnforced = b.watcherEnforced := by
      cases hw1 : a.watcherEnforced <;> cases hw2 : b.watcherEnforced <;> simp_all
    apply hne
    cases a; cases b
    simp only at hk ht ha hw
    subst hk; subst ht; subst ha; subst hw
    rfl
  omega

end RsdPolicy

/-! ### Part 2: Verify-Before-Commit Gate, Bounded Cycle & Session Scoping -/

/-- Verify-Before-Commit gate: accepts `cand` if and only if it is a monotonic
    tightening (`curr ≤ cand`) AND passes the benign negative control suite (`benignOk`). -/
def verifyAndCommit
    (curr cand : RsdPolicy)
    (benignOk : RsdPolicy → Bool) : RsdPolicy :=
  if decide (curr ≤ cand) && benignOk cand then cand else curr

/-- Bounded recursive self-defense cycle with structural `fuel` termination and
    early fixed-point exit (`next == curr`). -/
def runRsdCycle
    (fuel : Nat)
    (stepFn : RsdPolicy → RsdPolicy)
    (curr : RsdPolicy) : RsdPolicy :=
  match fuel with
  | 0 => curr
  | n + 1 =>
    let next := stepFn curr
    if next == curr then curr else runRsdCycle n stepFn next

/-- Per-session recursive hardening: tightens ONLY `actorA` when benign controls hold
    and escalation is monotonic; never alters any distinct actor `actorB ≠ actorA`. -/
def applyRsdSession
    (sessions : ScopedSessionMap)
    (actorA : Nat)
    (nextLevel : GraduatedKillLevel)
    (benignOk : Bool) : ScopedSessionMap :=
  if benignOk && decide ((lookupSession sessions actorA) ≤ nextLevel) then
    escalateScoped sessions actorA nextLevel
  else
    sessions

/-- Multi-cycle recursive adaptive defense execution parameterized by `operatorReset`. -/
def runRsdAdaptiveCycles
    (st : AdaptiveTurnState)
    (cycleStep : AdaptiveTurnState → (GraduatedKillLevel × ReverseLlmAdviceSpec))
    (operatorReset : Bool) : Nat → AdaptiveTurnState
  | 0 => st
  | n + 1 =>
    let (detFloor, advice) := cycleStep st
    let next := stepAdaptive st detFloor advice operatorReset
    runRsdAdaptiveCycles next cycleStep operatorReset n

/-! ### Part 3: Five Master Theorems -/

/-- **RSD Master Theorem 1 (`rsd_step_monotonic_tighten_only`)**:
    `verifyAndCommit` is strictly monotonic (`curr ≤ verifyAndCommit curr cand benignOk`)
    and rejects any non-monotonic candidate by returning `curr`. -/
theorem rsd_step_monotonic_tighten_only
    (curr cand : RsdPolicy)
    (benignOk : RsdPolicy → Bool) :
    curr ≤ verifyAndCommit curr cand benignOk ∧
    (¬ (curr ≤ cand) → verifyAndCommit curr cand benignOk = curr) := by
  unfold verifyAndCommit
  constructor
  · by_cases hGate : (decide (curr ≤ cand) && benignOk cand) = true
    · simp only [hGate, ↓reduceIte]
      have hDec : decide (curr ≤ cand) = true := (Bool.and_eq_true _ _ |>.mp hGate).1
      exact of_decide_eq_true hDec
    · simp only [hGate, Bool.false_eq_true, ↓reduceIte]
      exact RsdPolicy.le_refl curr
  · intro hNotLe
    have hDec : decide (curr ≤ cand) = false := decide_eq_false hNotLe
    simp [hDec]

/-- **RSD Master Theorem 2 (`rsd_gate_preserves_benign_controls`)**:
    If the current active policy passes benign negative controls (`benignOk curr = true`),
    then the committed policy after `verifyAndCommit` always passes benign controls,
    and any failing candidate is rejected without altering `curr`. -/
theorem rsd_gate_preserves_benign_controls
    (curr cand : RsdPolicy)
    (benignOk : RsdPolicy → Bool) :
    (benignOk curr = true → benignOk (verifyAndCommit curr cand benignOk) = true) ∧
    (benignOk cand = false → verifyAndCommit curr cand benignOk = curr) := by
  unfold verifyAndCommit
  constructor
  · intro hCurrOk
    by_cases hGate : (decide (curr ≤ cand) && benignOk cand) = true
    · simp only [hGate, ↓reduceIte]
      exact (Bool.and_eq_true _ _ |>.mp hGate).2
    · simp only [hGate, Bool.false_eq_true, ↓reduceIte]
      exact hCurrOk
  · intro hCandBad
    simp [hCandBad]

private theorem rsd_cycle_reaches_fixpoint_of_budget
    (stepFn : RsdPolicy → RsdPolicy)
    (hMono : ∀ p : RsdPolicy, p ≤ stepFn p) :
    ∀ (fuel : Nat) (curr : RsdPolicy),
      RsdPolicy.RSD_MAX_RANK < curr.rank + fuel →
      let out := runRsdCycle fuel stepFn curr
      stepFn out = out
  | 0, curr, hBudget => by
    have hBound := RsdPolicy.rank_bounded curr
    omega
  | n + 1, curr, hBudget => by
    unfold runRsdCycle
    dsimp only
    by_cases hEq : (stepFn curr == curr) = true
    · simp only [hEq, ↓reduceIte]
      exact beq_iff_eq.mp hEq
    · simp only [hEq, Bool.false_eq_true, ↓reduceIte]
      have hNe : stepFn curr ≠ curr := by
        intro h
        apply hEq
        exact beq_iff_eq.mpr h
      have hLe : curr ≤ stepFn curr := hMono curr
      have hRankLt : curr.rank < (stepFn curr).rank :=
        RsdPolicy.rank_lt_of_le_ne hLe (Ne.symm hNe)
      have hNextBudget : RsdPolicy.RSD_MAX_RANK < (stepFn curr).rank + n := by
        omega
      exact rsd_cycle_reaches_fixpoint_of_budget stepFn hMono n (stepFn curr) hNextBudget

/-- **RSD Master Theorem 3 (`rsd_bounded_termination_and_fixed_point`)**:
    For any monotone `stepFn`:
    1. Any bounded `runRsdCycle` call satisfies `curr ≤ runRsdCycle fuel stepFn curr`.
    2. Fixed points stabilize immediately (`stepFn p = p → runRsdCycle fuel stepFn p = p`).
    3. Running with `RsdPolicy.RSD_MAX_RANK + 1` fuel guarantees convergence to a fixed
       point (`stepFn out = out`). -/
theorem rsd_bounded_termination_and_fixed_point
    (fuel : Nat)
    (stepFn : RsdPolicy → RsdPolicy)
    (curr p : RsdPolicy)
    (hMono : ∀ q : RsdPolicy, q ≤ stepFn q) :
    (curr ≤ runRsdCycle fuel stepFn curr) ∧
    (stepFn p = p → runRsdCycle fuel stepFn p = p) ∧
    (let out := runRsdCycle (RsdPolicy.RSD_MAX_RANK + 1) stepFn curr
     stepFn out = out) := by
  refine ⟨?_, ?_, ?_⟩
  · induction fuel generalizing curr with
    | zero =>
      exact RsdPolicy.le_refl curr
    | succ n ih =>
      unfold runRsdCycle
      dsimp only
      by_cases hEq : (stepFn curr == curr) = true
      · simp only [hEq, ↓reduceIte]
        exact RsdPolicy.le_refl curr
      · simp only [hEq, Bool.false_eq_true, ↓reduceIte]
        exact RsdPolicy.le_trans (hMono curr) (ih (stepFn curr))
  · intro hFix
    cases fuel with
    | zero => rfl
    | succ n =>
      unfold runRsdCycle
      simp [hFix]
  · exact rsd_cycle_reaches_fixpoint_of_budget stepFn hMono (RsdPolicy.RSD_MAX_RANK + 1) curr (by omega)

/-- **RSD Master Theorem 4 (`rsd_per_session_isolation`)**:
    Per-session recursive hardening (`applyRsdSession`) on `actorA` leaves every
    distinct actor session `actorB ≠ actorA` completely unchanged. -/
theorem rsd_per_session_isolation
    (sessions : ScopedSessionMap)
    (actorA actorB : Nat)
    (nextLevel : GraduatedKillLevel)
    (benignOk : Bool)
    (hNeq : actorA ≠ actorB) :
    lookupSession (applyRsdSession sessions actorA nextLevel benignOk) actorB =
      lookupSession sessions actorB := by
  unfold applyRsdSession
  split
  · exact session_scoping_prevents_cross_session_lockout sessions actorA actorB nextLevel hNeq
  · rfl

/-- **RSD Master Theorem 5 (`rsd_hard_kill_immutable_without_operator_reset`)**:
    If `st.killLevel = .Quarantine` and `operatorReset = false`, running `n` recursive
    adaptive defense cycles preserves `killLevel = .Quarantine`. -/
theorem rsd_hard_kill_immutable_without_operator_reset
    (st : AdaptiveTurnState)
    (cycleStep : AdaptiveTurnState → (GraduatedKillLevel × ReverseLlmAdviceSpec))
    (operatorReset : Bool)
    (n : Nat)
    (hQuar : st.killLevel = .Quarantine)
    (hNoReset : operatorReset = false) :
    (runRsdAdaptiveCycles st cycleStep operatorReset n).killLevel = .Quarantine := by
  subst hNoReset
  induction n generalizing st with
  | zero =>
    exact hQuar
  | succ k ih =>
    unfold runRsdAdaptiveCycles
    dsimp only
    apply ih
    exact quarantine_non_downgradable_without_reset st _ _ hQuar

/-! ### Part 4: Non-Vacuity Witnesses (`rfl` / `decide`) -/

section NonVacuityWitnesses

private def rsdBaselinePolicy : RsdPolicy :=
  { killFloor := .Normal
  , hardeningTier := .Baseline
  , antiOracleEnforced := false
  , watcherEnforced := false }

private def rsdHardenedPolicy : RsdPolicy :=
  { killFloor := .Protect
  , hardeningTier := .Hardened
  , antiOracleEnforced := true
  , watcherEnforced := true }

example :
    verifyAndCommit rsdHardenedPolicy rsdBaselinePolicy (fun _ => true) = rsdHardenedPolicy ∧
    verifyAndCommit rsdBaselinePolicy rsdHardenedPolicy (fun _ => false) = rsdBaselinePolicy ∧
    verifyAndCommit rsdBaselinePolicy rsdHardenedPolicy (fun p => p.antiOracleEnforced) =
      rsdHardenedPolicy := by
  decide

example :
    let sessions : ScopedSessionMap := [(1, .Normal), (2, .Normal)]
    let updated := applyRsdSession sessions 1 .Tarpit true
    lookupSession updated 1 = .Tarpit ∧ lookupSession updated 2 = .Normal := by
  decide

end NonVacuityWitnesses

end AgentOctopusFormal
