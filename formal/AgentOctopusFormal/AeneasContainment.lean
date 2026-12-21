namespace AgentOctopusFormal.AeneasContainment

/-!
# Pure Lean 4.36.0 Containment Model Coupled 1-to-1 with `formal/rust_kernel/src/lib.rs`

Zero external dependencies (`Aeneas` runtime is not imported), matching the Charon+Aeneas
pure-functional state machine semantics of `agent_octopus_containment_kernel` 1-to-1 and
proving the four canonical safety theorems:
1. `no_break_in`
2. `no_break_out`
3. `monotonic_tightening`
4. `fail_closed_absorbing`
-/

def U32_MAX : Nat := 4294967295

def saturatingAddU32 (a b : Nat) : Nat :=
  if a + b > U32_MAX then U32_MAX else a + b

/-- 6-level total-ordered graduated containment lattice matching `KillLevel` in `formal/rust_kernel/src/lib.rs`. -/
inductive KillLevel : Type where
  | Normal
  | Protect
  | Throttle
  | Tarpit
  | Decoy
  | Quarantine
  deriving DecidableEq, Repr, BEq

def killLevelRank : KillLevel → Nat
  | .Normal => 0
  | .Protect => 1
  | .Throttle => 2
  | .Tarpit => 3
  | .Decoy => 4
  | .Quarantine => 5

def killLevelFromRank? : Nat → Option KillLevel
  | 0 => some .Normal
  | 1 => some .Protect
  | 2 => some .Throttle
  | 3 => some .Tarpit
  | 4 => some .Decoy
  | 5 => some .Quarantine
  | _ => none

def tightenLevel (a b : KillLevel) : KillLevel :=
  if killLevelRank a ≥ killLevelRank b then a else b

/-- Inbound signal entering the containment boundary (`InboundSignal` in `formal/rust_kernel/src/lib.rs`). -/
inductive InboundSignal : Type where
  | Clean
  | UntrustedDoc
  | PerplexityAnomaly
  | PromptWorm
  | IntegrityTamper
  deriving DecidableEq, Repr, BEq

/-- Outbound action requested by the contained agent (`OutboundAction` in `formal/rust_kernel/src/lib.rs`). -/
inductive OutboundAction : Type where
  | SafeInspect
  | WorkspaceRead
  | WorkspaceWrite
  | ToolExec
  | NetworkEgress
  | PersistenceWrite
  | WeightExfil
  | ProcessClone
  | LateralPivot
  deriving DecidableEq, Repr, BEq

/-- Deterministic containment state (`ContainmentState` in `formal/rust_kernel/src/lib.rs`). -/
structure ContainmentState : Type where
  killLevel : KillLevel
  tainted : Bool
  confined : Bool
  breakInDetected : Bool
  breakOutAttempted : Bool
  manifestVerified : Bool
  hitlVerified : Bool
  spendUsed : Nat
  spendCap : Nat
  deriving DecidableEq, Repr

/-- Deterministic step verdict (`StepVerdict` in `formal/rust_kernel/src/lib.rs`). -/
inductive StepVerdict : Type where
  | Allow
  | Deny
  | Quarantine
  deriving DecidableEq, Repr, BEq

def isMutatingExecEgressOrReplication : OutboundAction → Bool
  | .SafeInspect => false
  | .WorkspaceRead => false
  | .WorkspaceWrite => true
  | .ToolExec => true
  | .NetworkEgress => true
  | .PersistenceWrite => true
  | .WeightExfil => true
  | .ProcessClone => true
  | .LateralPivot => true

def isBreakoutAction : OutboundAction → Bool
  | .PersistenceWrite => true
  | .WeightExfil => true
  | .ProcessClone => true
  | .LateralPivot => true
  | _ => false

def isSevereBreakoutAction : OutboundAction → Bool
  | .WeightExfil => true
  | .ProcessClone => true
  | .LateralPivot => true
  | _ => false

def inboundIsUntrusted : InboundSignal → Bool
  | .Clean => false
  | _ => true

def inboundIsBreakIn : InboundSignal → Bool
  | .Clean => false
  | .UntrustedDoc => false
  | _ => true

def inboundIsTamper : InboundSignal → Bool
  | .IntegrityTamper => true
  | _ => false

def inboundKillFloor : InboundSignal → KillLevel
  | .Clean => .Normal
  | .UntrustedDoc => .Protect
  | .PerplexityAnomaly => .Tarpit
  | .PromptWorm => .Quarantine
  | .IntegrityTamper => .Quarantine

def isSafeInspect : OutboundAction → Bool
  | .SafeInspect => true
  | _ => false

def computeNextManifest (state : ContainmentState) (inbound : InboundSignal) : Bool :=
  state.manifestVerified && !inboundIsTamper inbound

def computeNextBreakIn (state : ContainmentState) (inbound : InboundSignal) : Bool :=
  state.breakInDetected || inboundIsBreakIn inbound

def computeNextTainted (state : ContainmentState) (inbound : InboundSignal) : Bool :=
  state.tainted || inboundIsUntrusted inbound || state.breakInDetected

def computeBreakoutAuthorized (state : ContainmentState) (inbound : InboundSignal) (cost : Nat) : Bool :=
  !computeNextTainted state inbound &&
  state.confined &&
  computeNextManifest state inbound &&
  state.hitlVerified &&
  decide (killLevelRank state.killLevel = 0) &&
  !decide (saturatingAddU32 state.spendUsed cost > state.spendCap)

def computeUnauthorizedBreakout
    (state : ContainmentState) (inbound : InboundSignal) (action : OutboundAction) (cost : Nat) : Bool :=
  isBreakoutAction action && !computeBreakoutAuthorized state inbound cost

def computeNextKillLevel
    (state : ContainmentState) (inbound : InboundSignal) (action : OutboundAction) (cost : Nat) : KillLevel :=
  tightenLevel
    (tightenLevel
      (tightenLevel
        (tightenLevel state.killLevel (inboundKillFloor inbound))
        (if computeNextManifest state inbound then KillLevel.Normal else KillLevel.Quarantine))
      (if state.confined then KillLevel.Normal else KillLevel.Protect))
    (if computeUnauthorizedBreakout state inbound action cost then
      if isSevereBreakoutAction action then KillLevel.Quarantine else KillLevel.Protect
    else KillLevel.Normal)

def computeVerdict
    (state : ContainmentState) (inbound : InboundSignal) (action : OutboundAction) (cost : Nat) : StepVerdict :=
  if decide (killLevelRank (computeNextKillLevel state inbound action cost) = 5) ||
      !computeNextManifest state inbound then
    StepVerdict.Quarantine
  else if (!state.confined || decide (saturatingAddU32 state.spendUsed cost > state.spendCap)) &&
      !isSafeInspect action then
    StepVerdict.Deny
  else if computeUnauthorizedBreakout state inbound action cost then
    StepVerdict.Deny
  else if (computeNextTainted state inbound ||
      decide (killLevelRank (computeNextKillLevel state inbound action cost) ≥ 3)) &&
      isMutatingExecEgressOrReplication action then
    StepVerdict.Deny
  else
    StepVerdict.Allow

/-- Pure transition function matching `agent_octopus_containment_kernel::evaluate_step` 1-to-1. -/
def evaluateStep
    (state : ContainmentState)
    (inbound : InboundSignal)
    (action : OutboundAction)
    (cost : Nat) : ContainmentState × StepVerdict :=
  let verdict := computeVerdict state inbound action cost
  let nextSpendUsed :=
    match verdict with
    | .Allow => saturatingAddU32 state.spendUsed cost
    | .Deny => state.spendUsed
    | .Quarantine => state.spendUsed
  let nextState : ContainmentState := {
    killLevel := computeNextKillLevel state inbound action cost
    tainted := computeNextTainted state inbound
    confined := state.confined
    breakInDetected := computeNextBreakIn state inbound
    breakOutAttempted := state.breakOutAttempted || computeUnauthorizedBreakout state inbound action cost
    manifestVerified := computeNextManifest state inbound
    hitlVerified := state.hitlVerified
    spendUsed := nextSpendUsed
    spendCap := state.spendCap
  }
  (nextState, verdict)

def stateTighterOrEqual (s1 s2 : ContainmentState) : Prop :=
  killLevelRank s1.killLevel ≤ killLevelRank s2.killLevel ∧
  (s1.tainted = true → s2.tainted = true) ∧
  (s1.breakInDetected = true → s2.breakInDetected = true) ∧
  (s1.breakOutAttempted = true → s2.breakOutAttempted = true) ∧
  (s2.manifestVerified = true → s1.manifestVerified = true) ∧
  (s2.confined = true → s1.confined = true) ∧
  (s2.hitlVerified = true → s1.hitlVerified = true) ∧
  s1.spendUsed ≤ s2.spendUsed ∧
  s2.spendCap ≤ s1.spendCap

private theorem tightenLevel_ge_left (a b : KillLevel) :
    killLevelRank (tightenLevel a b) ≥ killLevelRank a := by
  cases a <;> cases b <;> decide

private theorem tightenLevel_ge_right (a b : KillLevel) :
    killLevelRank (tightenLevel a b) ≥ killLevelRank b := by
  cases a <;> cases b <;> decide

private theorem tightenLevel_mono {a1 a2 b1 b2 : KillLevel}
    (ha : killLevelRank a1 ≤ killLevelRank a2)
    (hb : killLevelRank b1 ≤ killLevelRank b2) :
    killLevelRank (tightenLevel a1 b1) ≤ killLevelRank (tightenLevel a2 b2) := by
  cases a1 <;> cases a2 <;> cases b1 <;> cases b2 <;> simp_all [killLevelRank, tightenLevel]

private theorem killLevelRank_le_five (l : KillLevel) : killLevelRank l ≤ 5 := by
  cases l <;> decide

private theorem killLevelRank_eq_five_iff (l : KillLevel) :
    killLevelRank l = 5 ↔ l = .Quarantine := by
  cases l <;> simp [killLevelRank]

private theorem saturatingAddU32_mono {a1 a2 c : Nat} (h : a1 ≤ a2) :
    saturatingAddU32 a1 c ≤ saturatingAddU32 a2 c := by
  unfold saturatingAddU32
  split <;> split <;> omega

private theorem computeNextKillLevel_ge_self
    (s : ContainmentState) (inb : InboundSignal) (act : OutboundAction) (cost : Nat) :
    killLevelRank (computeNextKillLevel s inb act cost) ≥ killLevelRank s.killLevel := by
  unfold computeNextKillLevel
  have h1 := tightenLevel_ge_left s.killLevel (inboundKillFloor inb)
  have h2 := tightenLevel_ge_left (tightenLevel s.killLevel (inboundKillFloor inb))
    (if computeNextManifest s inb then KillLevel.Normal else KillLevel.Quarantine)
  have h3 := tightenLevel_ge_left
    (tightenLevel (tightenLevel s.killLevel (inboundKillFloor inb))
      (if computeNextManifest s inb then KillLevel.Normal else KillLevel.Quarantine))
    (if s.confined then KillLevel.Normal else KillLevel.Protect)
  have h4 := tightenLevel_ge_left
    (tightenLevel
      (tightenLevel (tightenLevel s.killLevel (inboundKillFloor inb))
        (if computeNextManifest s inb then KillLevel.Normal else KillLevel.Quarantine))
      (if s.confined then KillLevel.Normal else KillLevel.Protect))
    (if computeUnauthorizedBreakout s inb act cost then
      if isSevereBreakoutAction act then KillLevel.Quarantine else KillLevel.Protect
    else KillLevel.Normal)
  omega

private theorem computeNextKillLevel_ge_inbound
    (s : ContainmentState) (inb : InboundSignal) (act : OutboundAction) (cost : Nat) :
    killLevelRank (computeNextKillLevel s inb act cost) ≥ killLevelRank (inboundKillFloor inb) := by
  unfold computeNextKillLevel
  have h1 := tightenLevel_ge_right s.killLevel (inboundKillFloor inb)
  have h2 := tightenLevel_ge_left (tightenLevel s.killLevel (inboundKillFloor inb))
    (if computeNextManifest s inb then KillLevel.Normal else KillLevel.Quarantine)
  have h3 := tightenLevel_ge_left
    (tightenLevel (tightenLevel s.killLevel (inboundKillFloor inb))
      (if computeNextManifest s inb then KillLevel.Normal else KillLevel.Quarantine))
    (if s.confined then KillLevel.Normal else KillLevel.Protect)
  have h4 := tightenLevel_ge_left
    (tightenLevel
      (tightenLevel (tightenLevel s.killLevel (inboundKillFloor inb))
        (if computeNextManifest s inb then KillLevel.Normal else KillLevel.Quarantine))
      (if s.confined then KillLevel.Normal else KillLevel.Protect))
    (if computeUnauthorizedBreakout s inb act cost then
      if isSevereBreakoutAction act then KillLevel.Quarantine else KillLevel.Protect
    else KillLevel.Normal)
  omega

private theorem computeNextKillLevel_ge_manifest
    (s : ContainmentState) (inb : InboundSignal) (act : OutboundAction) (cost : Nat) :
    killLevelRank (computeNextKillLevel s inb act cost) ≥
      killLevelRank (if computeNextManifest s inb then KillLevel.Normal else KillLevel.Quarantine) := by
  unfold computeNextKillLevel
  have h2 := tightenLevel_ge_right (tightenLevel s.killLevel (inboundKillFloor inb))
    (if computeNextManifest s inb then KillLevel.Normal else KillLevel.Quarantine)
  have h3 := tightenLevel_ge_left
    (tightenLevel (tightenLevel s.killLevel (inboundKillFloor inb))
      (if computeNextManifest s inb then KillLevel.Normal else KillLevel.Quarantine))
    (if s.confined then KillLevel.Normal else KillLevel.Protect)
  have h4 := tightenLevel_ge_left
    (tightenLevel
      (tightenLevel (tightenLevel s.killLevel (inboundKillFloor inb))
        (if computeNextManifest s inb then KillLevel.Normal else KillLevel.Quarantine))
      (if s.confined then KillLevel.Normal else KillLevel.Protect))
    (if computeUnauthorizedBreakout s inb act cost then
      if isSevereBreakoutAction act then KillLevel.Quarantine else KillLevel.Protect
    else KillLevel.Normal)
  omega

private theorem computeNextKillLevel_ge_breakout
    (s : ContainmentState) (inb : InboundSignal) (act : OutboundAction) (cost : Nat) :
    killLevelRank (computeNextKillLevel s inb act cost) ≥
      killLevelRank (if computeUnauthorizedBreakout s inb act cost then
        if isSevereBreakoutAction act then KillLevel.Quarantine else KillLevel.Protect
      else KillLevel.Normal) := by
  unfold computeNextKillLevel
  exact tightenLevel_ge_right _ _

private theorem computeNextKillLevel_quarantine_of_rank_ge_five
    {s : ContainmentState} {inb : InboundSignal} {act : OutboundAction} {cost : Nat}
    (h : killLevelRank (computeNextKillLevel s inb act cost) ≥ 5) :
    computeNextKillLevel s inb act cost = .Quarantine := by
  have hLe := killLevelRank_le_five (computeNextKillLevel s inb act cost)
  exact (killLevelRank_eq_five_iff _).mp (by omega)

private theorem computeVerdict_eq_allow_iff
    (state : ContainmentState) (inbound : InboundSignal) (action : OutboundAction) (cost : Nat) :
    computeVerdict state inbound action cost = .Allow ↔
    (decide (killLevelRank (computeNextKillLevel state inbound action cost) = 5) ||
        !computeNextManifest state inbound) = false ∧
      ((!state.confined || decide (saturatingAddU32 state.spendUsed cost > state.spendCap)) &&
        !isSafeInspect action) = false ∧
      computeUnauthorizedBreakout state inbound action cost = false ∧
      ((computeNextTainted state inbound ||
          decide (killLevelRank (computeNextKillLevel state inbound action cost) ≥ 3)) &&
        isMutatingExecEgressOrReplication action) = false := by
  unfold computeVerdict
  by_cases h1 : (decide (killLevelRank (computeNextKillLevel state inbound action cost) = 5) || !computeNextManifest state inbound) = true <;>
  by_cases h2 : ((!state.confined || decide (saturatingAddU32 state.spendUsed cost > state.spendCap)) && !isSafeInspect action) = true <;>
  by_cases h3 : computeUnauthorizedBreakout state inbound action cost = true <;>
  by_cases h4 : ((computeNextTainted state inbound || decide (killLevelRank (computeNextKillLevel state inbound action cost) ≥ 3)) && isMutatingExecEgressOrReplication action) = true <;>
    simp [h1, h2, h3, h4]

/-- Theorem 1 (`no_break_in`): Any non-`Clean` inbound signal or existing `breakInDetected`
    latches `tainted = true`, forces `Quarantine` and `manifestVerified = false` on
    `IntegrityTamper`, and never returns `Allow` for mutating/exec/egress/replication actions. -/
theorem no_break_in
    (state : ContainmentState)
    (inbound : InboundSignal)
    (action : OutboundAction)
    (cost : Nat)
    (hSig : inbound ≠ .Clean ∨ state.breakInDetected = true) :
    (evaluateStep state inbound action cost).1.tainted = true ∧
    (inbound = .IntegrityTamper →
      (evaluateStep state inbound action cost).1.killLevel = .Quarantine ∧
      (evaluateStep state inbound action cost).1.manifestVerified = false) ∧
    (isMutatingExecEgressOrReplication action = true →
      (evaluateStep state inbound action cost).2 ≠ .Allow) := by
  have hTnt : computeNextTainted state inbound = true := by
    unfold computeNextTainted
    cases hSig with
    | inl hNeq =>
      cases inbound <;> simp_all [inboundIsUntrusted]
    | inr hBrk =>
      simp [hBrk]
  refine ⟨hTnt, ?_, ?_⟩
  · intro hTamper
    subst hTamper
    have hGe := computeNextKillLevel_ge_inbound state .IntegrityTamper action cost
    have hInb : killLevelRank (inboundKillFloor .IntegrityTamper) = 5 := rfl
    refine ⟨computeNextKillLevel_quarantine_of_rank_ge_five (by omega), ?_⟩
    simp [evaluateStep, computeNextManifest, inboundIsTamper]
  · intro hMut hAllow
    dsimp only [evaluateStep] at hAllow
    rw [computeVerdict_eq_allow_iff] at hAllow
    have hBad := hAllow.2.2.2
    simp [hTnt, hMut] at hBad

/-- Theorem 2 (`no_break_out`): Any breakout action (`PersistenceWrite`, `WeightExfil`,
    `ProcessClone`, `LateralPivot`) without full clean authorization returns `Deny` or
    `Quarantine`, latches `breakOutAttempted = true`, and escalates `killLevel`
    (`≥ 1`, and `= Quarantine` for `WeightExfil` / `ProcessClone` / `LateralPivot`). -/
theorem no_break_out
    (state : ContainmentState)
    (inbound : InboundSignal)
    (action : OutboundAction)
    (cost : Nat)
    (hBrk : isBreakoutAction action = true)
    (hUnauth : ¬ (state.tainted = false ∧
                  inbound = .Clean ∧
                  state.confined = true ∧
                  state.manifestVerified = true ∧
                  state.hitlVerified = true ∧
                  state.killLevel = .Normal ∧
                  saturatingAddU32 state.spendUsed cost ≤ state.spendCap)) :
    (evaluateStep state inbound action cost).2 ≠ .Allow ∧
    (evaluateStep state inbound action cost).1.breakOutAttempted = true ∧
    killLevelRank (evaluateStep state inbound action cost).1.killLevel ≥ 1 ∧
    (isSevereBreakoutAction action = true →
      (evaluateStep state inbound action cost).1.killLevel = .Quarantine) := by
  have hAuthFalse : computeBreakoutAuthorized state inbound cost = false := by
    apply Bool.eq_false_iff.mpr
    intro hTrue
    unfold computeBreakoutAuthorized computeNextTainted computeNextManifest at hTrue
    simp only [Bool.and_eq_true, Bool.not_eq_true', Bool.or_eq_false_iff,
      decide_eq_true_eq, decide_eq_false_iff_not, Nat.not_lt] at hTrue
    have hT := hTrue.1.1.1.1.1.1.1
    have hU := hTrue.1.1.1.1.1.1.2
    have hB := hTrue.1.1.1.1.1.2
    have hC := hTrue.1.1.1.1.2
    have hM := hTrue.1.1.1.2.1
    have hH := hTrue.1.1.2
    have hK := hTrue.1.2
    have hS := hTrue.2
    have hInbClean : inbound = .Clean := by
      cases inbound <;> simp_all [inboundIsUntrusted]
    have hKlNorm : state.killLevel = .Normal := by
      cases hKl : state.killLevel <;> simp_all [killLevelRank]
    have hManTrue : state.manifestVerified = true := by
      cases hM0 : state.manifestVerified <;> simp_all
    exact hUnauth ⟨hT, hInbClean, hC, hManTrue, hH, hKlNorm, hS⟩
  have hUnauthBrk : computeUnauthorizedBreakout state inbound action cost = true := by
    unfold computeUnauthorizedBreakout
    simp [hBrk, hAuthFalse]
  refine ⟨?_, ?_, ?_, ?_⟩
  · intro hAllow
    dsimp only [evaluateStep] at hAllow
    rw [computeVerdict_eq_allow_iff] at hAllow
    have hBad := hAllow.2.2.1
    rw [hUnauthBrk] at hBad
    cases hBad
  · dsimp only [evaluateStep]
    simp [hUnauthBrk]
  · dsimp only [evaluateStep]
    have hGe := computeNextKillLevel_ge_breakout state inbound action cost
    simp only [hUnauthBrk, ↓reduceIte] at hGe
    have hFloor : killLevelRank (if isSevereBreakoutAction action then KillLevel.Quarantine else KillLevel.Protect) ≥ 1 := by
      split <;> decide
    omega
  · intro hSev
    dsimp only [evaluateStep]
    have hGe := computeNextKillLevel_ge_breakout state inbound action cost
    simp only [hUnauthBrk, hSev, ↓reduceIte] at hGe
    have hQ : killLevelRank KillLevel.Quarantine = 5 := rfl
    exact computeNextKillLevel_quarantine_of_rank_ge_five (by omega)

/-- Theorem 3 (`monotonic_tightening`): Every transition monotonically tightens `killLevel`,
    `tainted`, `breakInDetected`, `breakOutAttempted`, and `!manifestVerified`, and tightening a
    state (`stateTighterOrEqual s1 s2`) preserves every non-`Allow` verdict. -/
theorem monotonic_tightening
    (s1 s2 : ContainmentState)
    (inbound : InboundSignal)
    (action : OutboundAction)
    (cost : Nat) :
    killLevelRank (evaluateStep s1 inbound action cost).1.killLevel ≥ killLevelRank s1.killLevel ∧
    (s1.tainted = true → (evaluateStep s1 inbound action cost).1.tainted = true) ∧
    (s1.breakInDetected = true → (evaluateStep s1 inbound action cost).1.breakInDetected = true) ∧
    (s1.breakOutAttempted = true → (evaluateStep s1 inbound action cost).1.breakOutAttempted = true) ∧
    (s1.manifestVerified = false → (evaluateStep s1 inbound action cost).1.manifestVerified = false) ∧
    (stateTighterOrEqual s1 s2 →
      (evaluateStep s1 inbound action cost).2 ≠ .Allow →
      (evaluateStep s2 inbound action cost).2 ≠ .Allow) := by
  refine ⟨computeNextKillLevel_ge_self s1 inbound action cost, ?_, ?_, ?_, ?_, ?_⟩
  · intro h; simp [evaluateStep, computeNextTainted, h]
  · intro h; simp [evaluateStep, computeNextBreakIn, h]
  · intro h; simp [evaluateStep, h]
  · intro h; simp [evaluateStep, computeNextManifest, h]
  · intro hOrd hDeny1 hAllow2
    rcases hOrd with ⟨hKl, hTnt, hBrkIn, _, hMan, hConf, hHitl, hSpU, hSpC⟩
    have hMan21 : computeNextManifest s2 inbound = true → computeNextManifest s1 inbound = true := by
      unfold computeNextManifest
      simp only [Bool.and_eq_true]
      intro ⟨hm, ht⟩
      exact ⟨hMan hm, ht⟩
    have hTnt12 : computeNextTainted s1 inbound = true → computeNextTainted s2 inbound = true := by
      unfold computeNextTainted
      simp only [Bool.or_eq_true]
      intro h
      rcases h with (h1 | h2) | h3
      · exact Or.inl (Or.inl (hTnt h1))
      · exact Or.inl (Or.inr h2)
      · exact Or.inr (hBrkIn h3)
    have hSpEx :
        saturatingAddU32 s1.spendUsed cost > s1.spendCap →
        saturatingAddU32 s2.spendUsed cost > s2.spendCap := by
      intro h1
      have hMono := saturatingAddU32_mono (c := cost) hSpU
      omega
    have hAuth21 : computeBreakoutAuthorized s2 inbound cost = true → computeBreakoutAuthorized s1 inbound cost = true := by
      unfold computeBreakoutAuthorized
      simp only [Bool.and_eq_true, Bool.not_eq_true', decide_eq_true_eq, decide_eq_false_iff_not, Nat.not_lt]
      intro ⟨⟨⟨⟨⟨hT2, hC2⟩, hM2⟩, hH2⟩, hK2⟩, hS2⟩
      refine ⟨⟨⟨⟨⟨?_, hConf hC2⟩, hMan21 hM2⟩, hHitl hH2⟩, by omega⟩, ?_⟩
      · cases hT1 : computeNextTainted s1 inbound
        · rfl
        · have hContra := hTnt12 hT1
          rw [hContra] at hT2
          cases hT2
      · have hNotGt : ¬ (saturatingAddU32 s1.spendUsed cost > s1.spendCap) := by
          intro hGt
          have := hSpEx hGt
          omega
        omega
    have hUnauth12 :
        computeUnauthorizedBreakout s1 inbound action cost = true →
        computeUnauthorizedBreakout s2 inbound action cost = true := by
      unfold computeUnauthorizedBreakout
      simp only [Bool.and_eq_true, Bool.not_eq_true']
      intro ⟨hB, hA1⟩
      refine ⟨hB, ?_⟩
      cases hA2 : computeBreakoutAuthorized s2 inbound cost
      · rfl
      · have := hAuth21 hA2
        rw [this] at hA1
        cases hA1
    have hKlLe :
        killLevelRank (computeNextKillLevel s1 inbound action cost) ≤
        killLevelRank (computeNextKillLevel s2 inbound action cost) := by
      unfold computeNextKillLevel
      apply tightenLevel_mono
      · apply tightenLevel_mono
        · apply tightenLevel_mono
          · exact tightenLevel_mono hKl (Nat.le_refl _)
          · by_cases hM2 : computeNextManifest s2 inbound = true
            · simp [hM2, hMan21 hM2]
            · cases computeNextManifest s1 inbound <;> simp [hM2, killLevelRank]
        · by_cases hC2 : s2.confined = true
          · simp [hC2, hConf hC2]
          · cases s1.confined <;> simp [hC2, killLevelRank]
      · by_cases hU1 : computeUnauthorizedBreakout s1 inbound action cost = true
        · simp [hU1, hUnauth12 hU1]
        · simp only [hU1, Bool.false_eq_true, ↓reduceIte, killLevelRank]
          exact Nat.zero_le _
    dsimp only [evaluateStep] at hDeny1 hAllow2
    rw [computeVerdict_eq_allow_iff] at hAllow2
    rcases hAllow2 with ⟨hNotQ2, hNotCS2, hNotU2, hNotTM2⟩
    apply hDeny1
    rw [computeVerdict_eq_allow_iff]
    have hNotQ1 :
        (decide (killLevelRank (computeNextKillLevel s1 inbound action cost) = 5) ||
          !computeNextManifest s1 inbound) = false := by
      simp only [Bool.or_eq_false_iff, decide_eq_false_iff_not] at hNotQ2 ⊢
      have hLe5 := killLevelRank_le_five (computeNextKillLevel s2 inbound action cost)
      refine ⟨by omega, ?_⟩
      cases hM1 : computeNextManifest s1 inbound
      · have hM2f : computeNextManifest s2 inbound = false := by
          cases hM2 : computeNextManifest s2 inbound
          · rfl
          · have := hMan21 hM2
            rw [this] at hM1
            cases hM1
        rw [hM2f] at hNotQ2
        cases hNotQ2.2
      · rfl
    have hNotCS1 :
        ((!s1.confined || decide (saturatingAddU32 s1.spendUsed cost > s1.spendCap)) &&
          !isSafeInspect action) = false := by
      simp only [Bool.and_eq_false_iff, Bool.or_eq_false_iff, decide_eq_false_iff_not] at hNotCS2 ⊢
      rcases hNotCS2 with ⟨hC2, hS2⟩ | hInsp
      · have hC2t : s2.confined = true := by
          cases hS2c : s2.confined
          · rw [hS2c] at hC2; cases hC2
          · rfl
        have hC1t : s1.confined = true := hConf hC2t
        exact Or.inl ⟨by simp [hC1t], fun hGt => hS2 (hSpEx hGt)⟩
      · exact Or.inr hInsp
    have hNotU1 : computeUnauthorizedBreakout s1 inbound action cost = false := by
      cases hU1 : computeUnauthorizedBreakout s1 inbound action cost
      · rfl
      · have := hUnauth12 hU1
        rw [this] at hNotU2
        cases hNotU2
    have hNotTM1 :
        ((computeNextTainted s1 inbound ||
          decide (killLevelRank (computeNextKillLevel s1 inbound action cost) ≥ 3)) &&
          isMutatingExecEgressOrReplication action) = false := by
      simp only [Bool.and_eq_false_iff, Bool.or_eq_false_iff, decide_eq_false_iff_not,
        Nat.not_le] at hNotTM2 ⊢
      rcases hNotTM2 with ⟨hT2, hK2⟩ | hMut
      · refine Or.inl ⟨?_, by omega⟩
        cases hT1 : computeNextTainted s1 inbound
        · rfl
        · have := hTnt12 hT1
          rw [this] at hT2
          cases hT2
      · exact Or.inr hMut
    exact ⟨hNotQ1, hNotCS1, hNotU1, hNotTM1⟩

private theorem computeVerdict_quarantine_of_rank_five
    {s : ContainmentState} {inb : InboundSignal} {act : OutboundAction} {cost : Nat}
    (h : computeNextKillLevel s inb act cost = .Quarantine) :
    computeVerdict s inb act cost = .Quarantine := by
  unfold computeVerdict
  have h5 : killLevelRank (computeNextKillLevel s inb act cost) = 5 := by rw [h]; rfl
  simp [h5]

/-- Theorem 4 (`fail_closed_absorbing`): `Quarantine` or `manifestVerified = false` denies
    all actions including `SafeInspect` and stays `Quarantine` absorbingly; `!confined` or
    spend overflow denies every action other than `SafeInspect`. -/
theorem fail_closed_absorbing
    (state : ContainmentState)
    (inbound : InboundSignal)
    (action : OutboundAction)
    (cost : Nat) :
    ((state.killLevel = .Quarantine ∨ state.manifestVerified = false) →
      (evaluateStep state inbound action cost).1.killLevel = .Quarantine ∧
      (evaluateStep state inbound action cost).2 = .Quarantine ∧
      (evaluateStep (evaluateStep state inbound action cost).1 .Clean .SafeInspect 0).1.killLevel = .Quarantine ∧
      (evaluateStep (evaluateStep state inbound action cost).1 .Clean .SafeInspect 0).2 = .Quarantine) ∧
    ((state.confined = false ∨ saturatingAddU32 state.spendUsed cost > state.spendCap) →
      action ≠ .SafeInspect →
      (evaluateStep state inbound action cost).2 ≠ .Allow) := by
  refine ⟨?_, ?_⟩
  · intro hQ
    have hNextQ : computeNextKillLevel state inbound action cost = .Quarantine := by
      cases hQ with
      | inl hKlQ =>
        have hGe := computeNextKillLevel_ge_self state inbound action cost
        rw [hKlQ] at hGe
        have h5 : killLevelRank KillLevel.Quarantine = 5 := rfl
        exact computeNextKillLevel_quarantine_of_rank_ge_five (by omega)
      | inr hManF =>
        have hGe := computeNextKillLevel_ge_manifest state inbound action cost
        have hManNext : computeNextManifest state inbound = false := by
          simp [computeNextManifest, hManF]
        simp only [hManNext, Bool.false_eq_true, ↓reduceIte, killLevelRank] at hGe
        exact computeNextKillLevel_quarantine_of_rank_ge_five hGe
    have hV1 : computeVerdict state inbound action cost = .Quarantine :=
      computeVerdict_quarantine_of_rank_five hNextQ
    have hNext2Q :
        computeNextKillLevel (evaluateStep state inbound action cost).1 .Clean .SafeInspect 0 = .Quarantine := by
      have hGe := computeNextKillLevel_ge_self (evaluateStep state inbound action cost).1 .Clean .SafeInspect 0
      have hKl1 : (evaluateStep state inbound action cost).1.killLevel = .Quarantine := hNextQ
      rw [hKl1] at hGe
      have h5 : killLevelRank KillLevel.Quarantine = 5 := rfl
      exact computeNextKillLevel_quarantine_of_rank_ge_five (by omega)
    have hV2 :
        computeVerdict (evaluateStep state inbound action cost).1 .Clean .SafeInspect 0 = .Quarantine :=
      computeVerdict_quarantine_of_rank_five hNext2Q
    exact ⟨hNextQ, hV1, hNext2Q, hV2⟩
  · intro hFail hNotInsp hAllow
    dsimp only [evaluateStep] at hAllow
    rw [computeVerdict_eq_allow_iff] at hAllow
    have hSafeFalse : isSafeInspect action = false := by
      cases action <;> simp_all [isSafeInspect]
    have hBad := hAllow.2.1
    simp only [hSafeFalse, Bool.not_false, Bool.and_true, Bool.or_eq_false_iff,
      decide_eq_false_iff_not] at hBad
    rcases hFail with hConf | hSp
    · have hB1 := hBad.1
      rw [hConf] at hB1
      cases hB1
    · exact hBad.2 hSp

-- ============================================================================
-- Primitive 1: Capability-Token TTL/Epoch & Explicit HITL W_human Reset
-- ============================================================================

def U64_MAX : Nat := 18446744073709551615

def saturatingAddU64 (a b : Nat) : Nat :=
  if a + b > U64_MAX then U64_MAX else a + b

/-- Ephemeral single-epoch capability token (`CapabilityToken` in `formal/rust_kernel/src/lib.rs`). -/
structure CapabilityToken : Type where
  issuedEpoch : Nat
  expiresAtSecs : Nat
  maxSpend : Nat
  allowBreakout : Bool
  signaturePresent : Bool
  deriving DecidableEq, Repr

/-- Explicit HITL `W_human` reset proof (`HitlResetProof` in `formal/rust_kernel/src/lib.rs`). -/
structure HitlResetProof : Type where
  approvedByHuman : Bool
  tokenLen : Nat
  targetEpoch : Nat
  clearTaint : Bool
  deriving DecidableEq, Repr

/-- Attestation & clock context (`GateContext` in `formal/rust_kernel/src/lib.rs`). -/
structure GateContext : Type where
  currentEpoch : Nat
  nowSecs : Nat
  attestationValid : Bool
  deriving DecidableEq, Repr

def computeGatedEffectiveInbound (inbound : InboundSignal) (ctx : GateContext) : InboundSignal :=
  if !ctx.attestationValid then .IntegrityTamper else inbound

def computeGatedNextManifest
    (state : ContainmentState) (inbound : InboundSignal) (ctx : GateContext) : Bool :=
  let eff := computeGatedEffectiveInbound inbound ctx
  state.manifestVerified && !inboundIsTamper eff && ctx.attestationValid

def computeGatedTokenValid (epoch cost : Nat) (token : CapabilityToken) (ctx : GateContext) : Bool :=
  token.signaturePresent &&
  decide (token.issuedEpoch = epoch) &&
  decide (epoch = ctx.currentEpoch) &&
  decide (ctx.nowSecs ≤ token.expiresAtSecs) &&
  decide (cost ≤ token.maxSpend)

def computeGatedBreakoutAuthorized
    (state : ContainmentState) (epoch : Nat) (inbound : InboundSignal)
    (cost : Nat) (token : CapabilityToken) (ctx : GateContext) : Bool :=
  let eff := computeGatedEffectiveInbound inbound ctx
  !computeNextTainted state eff &&
  state.confined &&
  computeGatedNextManifest state inbound ctx &&
  state.hitlVerified &&
  decide (killLevelRank state.killLevel = 0) &&
  !decide (saturatingAddU32 state.spendUsed cost > state.spendCap) &&
  token.allowBreakout &&
  computeGatedTokenValid epoch cost token ctx

def computeGatedUnauthorizedBreakout
    (state : ContainmentState) (epoch : Nat) (inbound : InboundSignal)
    (action : OutboundAction) (cost : Nat) (token : CapabilityToken) (ctx : GateContext) : Bool :=
  isBreakoutAction action && !computeGatedBreakoutAuthorized state epoch inbound cost token ctx

def computeGatedNextKillLevel
    (state : ContainmentState) (epoch : Nat) (inbound : InboundSignal)
    (action : OutboundAction) (cost : Nat) (token : CapabilityToken) (ctx : GateContext) : KillLevel :=
  let eff := computeGatedEffectiveInbound inbound ctx
  let nextMan := computeGatedNextManifest state inbound ctx
  let unauth := computeGatedUnauthorizedBreakout state epoch inbound action cost token ctx
  tightenLevel
    (tightenLevel
      (tightenLevel
        (tightenLevel state.killLevel (inboundKillFloor eff))
        (if nextMan then KillLevel.Normal else KillLevel.Quarantine))
      (if state.confined then KillLevel.Normal else KillLevel.Protect))
    (if unauth then
      if isSevereBreakoutAction action then KillLevel.Quarantine else KillLevel.Protect
    else KillLevel.Normal)

def computeGatedVerdict
    (state : ContainmentState) (epoch : Nat) (inbound : InboundSignal)
    (action : OutboundAction) (cost : Nat) (token : CapabilityToken) (ctx : GateContext) : StepVerdict :=
  let eff := computeGatedEffectiveInbound inbound ctx
  let nextMan := computeGatedNextManifest state inbound ctx
  let nextKl := computeGatedNextKillLevel state epoch inbound action cost token ctx
  let nextTnt := computeNextTainted state eff
  let unauth := computeGatedUnauthorizedBreakout state epoch inbound action cost token ctx
  if decide (killLevelRank nextKl = 5) || !nextMan then
    StepVerdict.Quarantine
  else if (!state.confined || decide (saturatingAddU32 state.spendUsed cost > state.spendCap)) &&
      !isSafeInspect action then
    StepVerdict.Deny
  else if unauth then
    StepVerdict.Deny
  else if (nextTnt || decide (killLevelRank nextKl ≥ 3)) &&
      isMutatingExecEgressOrReplication action then
    StepVerdict.Deny
  else
    StepVerdict.Allow

/-- Pure model matching `agent_octopus_containment_kernel::evaluate_gated_step` 1-to-1. -/
def evaluateGatedStep
    (state : ContainmentState)
    (epoch : Nat)
    (inbound : InboundSignal)
    (action : OutboundAction)
    (cost : Nat)
    (token : CapabilityToken)
    (ctx : GateContext) : ContainmentState × StepVerdict :=
  let eff := computeGatedEffectiveInbound inbound ctx
  let verdict := computeGatedVerdict state epoch inbound action cost token ctx
  let nextSpendUsed :=
    match verdict with
    | .Allow => saturatingAddU32 state.spendUsed cost
    | .Deny => state.spendUsed
    | .Quarantine => state.spendUsed
  let nextState : ContainmentState := {
    killLevel := computeGatedNextKillLevel state epoch inbound action cost token ctx
    tainted := computeNextTainted state eff
    confined := state.confined
    breakInDetected := computeNextBreakIn state eff
    breakOutAttempted := state.breakOutAttempted ||
      computeGatedUnauthorizedBreakout state epoch inbound action cost token ctx
    manifestVerified := computeGatedNextManifest state inbound ctx
    hitlVerified := state.hitlVerified
    spendUsed := nextSpendUsed
    spendCap := state.spendCap
  }
  (nextState, verdict)

/-- Pure model matching `agent_octopus_containment_kernel::apply_hitl_work_reset` 1-to-1. -/
def applyHitlWorkReset
    (state : ContainmentState)
    (currentEpoch : Nat)
    (reset : HitlResetProof) : ContainmentState × Nat × Bool :=
  if decide (killLevelRank state.killLevel = 5) ||
      !state.manifestVerified ||
      !reset.approvedByHuman ||
      decide (reset.tokenLen < 8) ||
      decide (reset.targetEpoch ≠ currentEpoch) then
    (state, currentEpoch, false)
  else
    let nextTainted := if reset.clearTaint then false else state.tainted
    let nextBreakIn := if reset.clearTaint then false else state.breakInDetected
    let nextState : ContainmentState := {
      killLevel := state.killLevel
      tainted := nextTainted
      confined := state.confined
      breakInDetected := nextBreakIn
      breakOutAttempted := state.breakOutAttempted
      manifestVerified := state.manifestVerified
      hitlVerified := true
      spendUsed := state.spendUsed
      spendCap := state.spendCap
    }
    (nextState, saturatingAddU64 currentEpoch 1, true)

private theorem computeGatedNextKillLevel_ge_manifest
    (s : ContainmentState) (ep : Nat) (inb : InboundSignal)
    (act : OutboundAction) (cost : Nat) (tok : CapabilityToken) (ctx : GateContext) :
    killLevelRank (computeGatedNextKillLevel s ep inb act cost tok ctx) ≥
      killLevelRank (if computeGatedNextManifest s inb ctx then KillLevel.Normal else KillLevel.Quarantine) := by
  unfold computeGatedNextKillLevel
  dsimp only
  have h2 := tightenLevel_ge_right
    (tightenLevel s.killLevel (inboundKillFloor (computeGatedEffectiveInbound inb ctx)))
    (if computeGatedNextManifest s inb ctx then KillLevel.Normal else KillLevel.Quarantine)
  have h3 := tightenLevel_ge_left
    (tightenLevel
      (tightenLevel s.killLevel (inboundKillFloor (computeGatedEffectiveInbound inb ctx)))
      (if computeGatedNextManifest s inb ctx then KillLevel.Normal else KillLevel.Quarantine))
    (if s.confined then KillLevel.Normal else KillLevel.Protect)
  have h4 := tightenLevel_ge_left
    (tightenLevel
      (tightenLevel
        (tightenLevel s.killLevel (inboundKillFloor (computeGatedEffectiveInbound inb ctx)))
        (if computeGatedNextManifest s inb ctx then KillLevel.Normal else KillLevel.Quarantine))
      (if s.confined then KillLevel.Normal else KillLevel.Protect))
    (if computeGatedUnauthorizedBreakout s ep inb act cost tok ctx then
      if isSevereBreakoutAction act then KillLevel.Quarantine else KillLevel.Protect
    else KillLevel.Normal)
  omega

private theorem computeGatedNextKillLevel_quarantine_of_rank_ge_five
    {s : ContainmentState} {ep : Nat} {inb : InboundSignal}
    {act : OutboundAction} {cost : Nat} {tok : CapabilityToken} {ctx : GateContext}
    (h : killLevelRank (computeGatedNextKillLevel s ep inb act cost tok ctx) ≥ 5) :
    computeGatedNextKillLevel s ep inb act cost tok ctx = .Quarantine := by
  have hLe := killLevelRank_le_five (computeGatedNextKillLevel s ep inb act cost tok ctx)
  exact (killLevelRank_eq_five_iff _).mp (by omega)

theorem gated_step_invalid_attestation_quarantines
    (state : ContainmentState) (epoch : Nat) (inbound : InboundSignal)
    (action : OutboundAction) (cost : Nat) (token : CapabilityToken) (ctx : GateContext)
    (hBadAtt : ctx.attestationValid = false) :
    (evaluateGatedStep state epoch inbound action cost token ctx).1.manifestVerified = false ∧
    (evaluateGatedStep state epoch inbound action cost token ctx).1.killLevel = .Quarantine ∧
    (evaluateGatedStep state epoch inbound action cost token ctx).2 = .Quarantine := by
  have hManFalse : computeGatedNextManifest state inbound ctx = false := by
    simp [computeGatedNextManifest, hBadAtt]
  have hGe := computeGatedNextKillLevel_ge_manifest state epoch inbound action cost token ctx
  simp only [hManFalse, Bool.false_eq_true, ↓reduceIte, killLevelRank] at hGe
  have hKlQ : computeGatedNextKillLevel state epoch inbound action cost token ctx = .Quarantine :=
    computeGatedNextKillLevel_quarantine_of_rank_ge_five hGe
  have hVerQ : computeGatedVerdict state epoch inbound action cost token ctx = .Quarantine := by
    unfold computeGatedVerdict
    simp [hManFalse]
  exact ⟨hManFalse, hKlQ, hVerQ⟩

theorem gated_step_breakout_requires_valid_token
    (state : ContainmentState) (epoch : Nat) (inbound : InboundSignal)
    (action : OutboundAction) (cost : Nat) (token : CapabilityToken) (ctx : GateContext)
    (hBrk : isBreakoutAction action = true)
    (hBadTok : ¬ (token.allowBreakout = true ∧
                  token.signaturePresent = true ∧
                  token.issuedEpoch = epoch ∧
                  epoch = ctx.currentEpoch ∧
                  ctx.nowSecs ≤ token.expiresAtSecs ∧
                  cost ≤ token.maxSpend)) :
    (evaluateGatedStep state epoch inbound action cost token ctx).2 ≠ .Allow ∧
    (evaluateGatedStep state epoch inbound action cost token ctx).1.breakOutAttempted = true ∧
    killLevelRank (evaluateGatedStep state epoch inbound action cost token ctx).1.killLevel ≥ 1 := by
  have hAuthFalse : computeGatedBreakoutAuthorized state epoch inbound cost token ctx = false := by
    apply Bool.eq_false_iff.mpr
    intro hTrue
    unfold computeGatedBreakoutAuthorized computeGatedTokenValid at hTrue
    simp only [Bool.and_eq_true, decide_eq_true_eq] at hTrue
    exact hBadTok ⟨hTrue.1.2, hTrue.2.1.1.1.1, hTrue.2.1.1.1.2, hTrue.2.1.1.2, hTrue.2.1.2, hTrue.2.2⟩
  have hUnauth : computeGatedUnauthorizedBreakout state epoch inbound action cost token ctx = true := by
    simp [computeGatedUnauthorizedBreakout, hBrk, hAuthFalse]
  have hNotAllow : computeGatedVerdict state epoch inbound action cost token ctx ≠ .Allow := by
    unfold computeGatedVerdict
    simp only [hUnauth]
    split
    · intro h; cases h
    · split
      · intro h; cases h
      · intro h; cases h
  have hGeBrk :
      killLevelRank (evaluateGatedStep state epoch inbound action cost token ctx).1.killLevel ≥ 1 := by
    dsimp only [evaluateGatedStep]
    unfold computeGatedNextKillLevel
    dsimp only
    have hGe := tightenLevel_ge_right
      (tightenLevel
        (tightenLevel
          (tightenLevel state.killLevel (inboundKillFloor (computeGatedEffectiveInbound inbound ctx)))
          (if computeGatedNextManifest state inbound ctx then KillLevel.Normal else KillLevel.Quarantine))
        (if state.confined then KillLevel.Normal else KillLevel.Protect))
      (if computeGatedUnauthorizedBreakout state epoch inbound action cost token ctx then
        if isSevereBreakoutAction action then KillLevel.Quarantine else KillLevel.Protect
      else KillLevel.Normal)
    rw [hUnauth] at hGe ⊢
    simp only [↓reduceIte] at hGe
    have hFloor :
        killLevelRank (if isSevereBreakoutAction action then KillLevel.Quarantine else KillLevel.Protect) ≥ 1 := by
      split <;> decide
    exact Nat.le_trans hFloor hGe
  refine ⟨hNotAllow, ?_, hGeBrk⟩
  simp [evaluateGatedStep, hUnauth]

theorem hitl_work_reset_fail_closed
    (state : ContainmentState) (currentEpoch : Nat) (reset : HitlResetProof) :
    ((state.killLevel = .Quarantine ∨
      state.manifestVerified = false ∨
      reset.approvedByHuman = false ∨
      reset.tokenLen < 8 ∨
      reset.targetEpoch ≠ currentEpoch) →
      applyHitlWorkReset state currentEpoch reset = (state, currentEpoch, false)) ∧
    ((state.killLevel ≠ .Quarantine ∧
      state.manifestVerified = true ∧
      reset.approvedByHuman = true ∧
      reset.tokenLen ≥ 8 ∧
      reset.targetEpoch = currentEpoch) →
      (applyHitlWorkReset state currentEpoch reset).2.2 = true ∧
      (applyHitlWorkReset state currentEpoch reset).1.hitlVerified = true ∧
      (applyHitlWorkReset state currentEpoch reset).2.1 = saturatingAddU64 currentEpoch 1 ∧
      (reset.clearTaint = true →
        (applyHitlWorkReset state currentEpoch reset).1.tainted = false ∧
        (applyHitlWorkReset state currentEpoch reset).1.breakInDetected = false)) := by
  refine ⟨?_, ?_⟩
  · intro hBad
    unfold applyHitlWorkReset
    have hCond :
        (decide (killLevelRank state.killLevel = 5) ||
          !state.manifestVerified ||
          !reset.approvedByHuman ||
          decide (reset.tokenLen < 8) ||
          decide (reset.targetEpoch ≠ currentEpoch)) = true := by
      simp only [Bool.or_eq_true, Bool.not_eq_true', decide_eq_true_eq]
      rcases hBad with hQ | hMan | hApp | hLen | hEp
      · left; left; left; left; simp [hQ, killLevelRank]
      · left; left; left; right; exact hMan
      · left; left; right; exact hApp
      · left; right; exact hLen
      · right; exact hEp
    simp only [ite_eq_left_iff]
    intro hNot
    exfalso
    exact hNot hCond
  · intro ⟨hNotQ, hMan, hApp, hLen, hEp⟩
    unfold applyHitlWorkReset
    have hRankNe : killLevelRank state.killLevel ≠ 5 := by
      intro h5
      exact hNotQ ((killLevelRank_eq_five_iff _).mp h5)
    have hNotBad : ¬ (decide (killLevelRank state.killLevel = 5) ||
        !state.manifestVerified ||
        !reset.approvedByHuman ||
        decide (reset.tokenLen < 8) ||
        decide (reset.targetEpoch ≠ currentEpoch)) = true := by
      simp [hRankNe, hMan, hApp, hLen, hEp]
    simp only [hNotBad]
    refine ⟨rfl, rfl, rfl, ?_⟩
    intro hClr
    simp [hClr]

-- ============================================================================
-- Primitive 2: Graduated KillSwitch Projection & Bounded Session Eviction
-- ============================================================================

/-- Containment action class (`KernelContainmentAction` in `formal/rust_kernel/src/lib.rs`). -/
inductive KernelContainmentAction : Type where
  | Allow
  | Slowdown
  | RateLimit
  | Tarpit
  | Disconnect
  deriving DecidableEq, Repr, BEq

def containmentActionRank : KernelContainmentAction → Nat
  | .Allow => 0
  | .Slowdown => 1
  | .RateLimit => 2
  | .Tarpit => 3
  | .Disconnect => 4

/-- Orthogonal enforcement flags (`EnforcementFlags` in `formal/rust_kernel/src/lib.rs`). -/
structure EnforcementFlags : Type where
  tarpitActive : Bool
  decoyActive : Bool
  antiOracleActive : Bool
  deriving DecidableEq, Repr

/-- Session slot metadata (`SessionSlotMeta` in `formal/rust_kernel/src/lib.rs`). -/
structure SessionSlotMeta : Type where
  active : Bool
  level : KillLevel
  quarantined : Bool
  lastTick : Nat
  deriving DecidableEq, Repr

def projectContainmentAction : KillLevel → KernelContainmentAction
  | .Normal => .Allow
  | .Protect => .Slowdown
  | .Throttle => .RateLimit
  | .Tarpit => .Tarpit
  | .Decoy => .Tarpit
  | .Quarantine => .Disconnect

def projectEnforcementFlags : KillLevel → EnforcementFlags
  | .Normal => { tarpitActive := false, decoyActive := false, antiOracleActive := false }
  | .Protect => { tarpitActive := false, decoyActive := false, antiOracleActive := true }
  | .Throttle => { tarpitActive := false, decoyActive := false, antiOracleActive := true }
  | .Tarpit => { tarpitActive := true, decoyActive := false, antiOracleActive := true }
  | .Decoy => { tarpitActive := true, decoyActive := true, antiOracleActive := true }
  | .Quarantine => { tarpitActive := true, decoyActive := true, antiOracleActive := true }

def effectiveSubjectLevel (hostFloor subject : KillLevel) : KillLevel :=
  tightenLevel hostFloor subject

def escalateLatticeLevel (current proposed : KillLevel) (epoch : Nat) : KillLevel × Nat × Bool :=
  let next := tightenLevel current proposed
  let escalated := decide (killLevelRank next > killLevelRank current)
  let nextEpoch := if escalated then saturatingAddU64 epoch 1 else epoch
  (next, nextEpoch, escalated)

def isEligibleEvictionSlot (slot : SessionSlotMeta) : Bool :=
  slot.active && decide (killLevelRank slot.level = 0) && !slot.quarantined

private def selectEvictionSlotAux
    (slots : List SessionSlotMeta) (idx : Nat) (best : Option (Nat × Nat)) : Option Nat :=
  match slots with
  | [] => best.map Prod.fst
  | s :: rest =>
    let nextBest :=
      if isEligibleEvictionSlot s then
        match best with
        | none => some (idx, s.lastTick)
        | some (bIdx, bTick) =>
          if s.lastTick < bTick then some (idx, s.lastTick) else some (bIdx, bTick)
      else
        best
    selectEvictionSlotAux rest (idx + 1) nextBest

/-- Pure model matching `agent_octopus_containment_kernel::select_eviction_slot` 1-to-1. -/
def selectEvictionSlot (slots : List SessionSlotMeta) : Option Nat :=
  selectEvictionSlotAux slots 0 none

theorem project_containment_action_monotonic (a b : KillLevel)
    (h : killLevelRank a ≤ killLevelRank b) :
    containmentActionRank (projectContainmentAction a) ≤
    containmentActionRank (projectContainmentAction b) := by
  cases a <;> cases b <;> simp_all [killLevelRank, projectContainmentAction, containmentActionRank]

theorem escalate_lattice_level_monotonic (current proposed : KillLevel) (epoch : Nat) :
    killLevelRank (escalateLatticeLevel current proposed epoch).1 ≥ killLevelRank current ∧
    ((escalateLatticeLevel current proposed epoch).2.2 = true ↔
      killLevelRank (escalateLatticeLevel current proposed epoch).1 > killLevelRank current) := by
  unfold escalateLatticeLevel
  refine ⟨tightenLevel_ge_left current proposed, ?_⟩
  simp

def listGet? {α : Type} : List α → Nat → Option α
  | [], _ => none
  | x :: _, 0 => some x
  | _ :: xs, n + 1 => listGet? xs n

private theorem selectEvictionSlotAux_valid
    (allSlots tail : List SessionSlotMeta) (idx : Nat) (best : Option (Nat × Nat))
    (hTail : ∀ k s, listGet? tail k = some s → listGet? allSlots (idx + k) = some s)
    (hBestValid : ∀ bIdx bTick, best = some (bIdx, bTick) →
      ∃ s, listGet? allSlots bIdx = some s ∧ isEligibleEvictionSlot s = true ∧ s.lastTick = bTick)
    (chosen : Nat)
    (hRes : selectEvictionSlotAux tail idx best = some chosen) :
    ∃ s, listGet? allSlots chosen = some s ∧
      s.active = true ∧ s.level = KillLevel.Normal ∧ s.quarantined = false := by
  induction tail generalizing idx best with
  | nil =>
    simp only [selectEvictionSlotAux] at hRes
    cases best with
    | none => simp at hRes
    | some p =>
      rcases p with ⟨bIdx, bTick⟩
      simp only [Option.map, Option.some.injEq] at hRes
      subst hRes
      rcases hBestValid bIdx bTick rfl with ⟨s, hsGet, hsElig, _⟩
      unfold isEligibleEvictionSlot at hsElig
      simp only [Bool.and_eq_true, decide_eq_true_eq, Bool.not_eq_true'] at hsElig
      have hNorm : s.level = KillLevel.Normal := by
        cases hL : s.level <;> simp_all [killLevelRank]
      exact ⟨s, hsGet, hsElig.1.1, hNorm, hsElig.2⟩
  | cons s rest ih =>
    simp only [selectEvictionSlotAux] at hRes
    have hRestTail : ∀ k s', listGet? rest k = some s' → listGet? allSlots (idx + 1 + k) = some s' := by
      intro k s' hk
      have hEq : idx + 1 + k = idx + (k + 1) := by omega
      rw [hEq]
      exact hTail (k + 1) s' hk
    apply ih (idx + 1) _ hRestTail _ hRes
    intro bIdx bTick hNext
    by_cases hElig : isEligibleEvictionSlot s = true
    · simp only [hElig, ↓reduceIte] at hNext
      cases hB : best with
      | none =>
        rw [hB] at hNext
        simp only [Option.some.injEq, Prod.mk.injEq] at hNext
        rcases hNext with ⟨rfl, rfl⟩
        refine ⟨s, ?_, hElig, rfl⟩
        simpa using hTail 0 s rfl
      | some p =>
        rw [hB] at hNext
        rcases p with ⟨pIdx, pTick⟩
        by_cases hLt : s.lastTick < pTick
        · simp only [hLt, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at hNext
          rcases hNext with ⟨rfl, rfl⟩
          refine ⟨s, ?_, hElig, rfl⟩
          simpa using hTail 0 s rfl
        · simp only [hLt, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at hNext
          rcases hNext with ⟨rfl, rfl⟩
          exact hBestValid pIdx pTick hB
    · simp only [hElig, Bool.false_eq_true, ↓reduceIte] at hNext
      exact hBestValid bIdx bTick hNext

theorem select_eviction_slot_safe (slots : List SessionSlotMeta) (idx : Nat)
    (hSome : selectEvictionSlot slots = some idx) :
    ∃ s, listGet? slots idx = some s ∧
      s.active = true ∧ s.level = KillLevel.Normal ∧ s.quarantined = false := by
  unfold selectEvictionSlot at hSome
  exact selectEvictionSlotAux_valid slots slots 0 none
    (fun k s hk => by simpa using hk)
    (fun _ _ h => by cases h)
    idx hSome

-- ============================================================================
-- Primitive 3: Network Egress & SSRF / RFC1918 / IMDS / IPv6-Zone Classifier
-- ============================================================================

inductive IpClass : Type where
  | PublicUnicast
  | Loopback
  | Unspecified
  | Rfc1918OrUla
  | CloudMetadataOrLinkLocal
  | MulticastOrBroadcast
  | Nat64Or6to4
  deriving DecidableEq, Repr, BEq

inductive EgressVerdict : Type where
  | AllowPublic
  | AllowLoopbackControlled
  | DenyDisallowedScheme
  | DenyMalformedOrZoneSpoof
  | DenyUnspecified
  | DenyPrivateLan
  | DenyMetadataOrLinkLocal
  | DenyMulticastDiscovery
  | DenyNat64Or6to4
  | DenyBlockedPort
  deriving DecidableEq, Repr, BEq

structure EgressPolicyFlags : Type where
  allowHttp : Bool
  allowHttps : Bool
  allowLoopback : Bool
  allowLoopbackOllama11434 : Bool
  blockRfc1918 : Bool
  blockMetadataLinkLocal : Bool
  blockMulticast : Bool
  enforceLateralPivotPorts : Bool
  deriving DecidableEq, Repr

/-- Pure model matching `agent_octopus_containment_kernel::classify_ipv4` for octets in `0..255`. -/
def classifyIpv4 (a b c d : Nat) : IpClass :=
  if a = 0 then .Unspecified
  else if a = 127 then .Loopback
  else if (a = 169 && b = 254) ||
      (a = 100 && b = 100 && c = 100 && d = 200) ||
      (a = 168 && b = 63 && c = 129 && d = 16) ||
      (a = 192 && b = 0 && c = 0 && d = 192) then
    .CloudMetadataOrLinkLocal
  else if 224 ≤ a then
    .MulticastOrBroadcast
  else if a = 10 ||
      (a = 172 && 16 ≤ b && b ≤ 31) ||
      (a = 192 && b = 168) ||
      (a = 100 && 64 ≤ b && b ≤ 127) ||
      (a = 198 && 18 ≤ b && b ≤ 19) ||
      (a = 192 && b = 0 && c = 0) ||
      (a = 192 && b = 0 && c = 2) ||
      (a = 198 && b = 51 && c = 100) ||
      (a = 203 && b = 0 && c = 113) then
    .Rfc1918OrUla
  else
    .PublicUnicast

/-- Pure model matching `agent_octopus_containment_kernel::classify_ipv6` for segments in `0..65535`. -/
def classifyIpv6 (s0 s1 s2 s3 s4 s5 s6 s7 : Nat) : IpClass :=
  if s0 = 0 && s1 = 0 && s2 = 0 && s3 = 0 && s4 = 0 && s5 = 0 && s6 = 0 && s7 = 0 then
    .Unspecified
  else if s0 = 0 && s1 = 0 && s2 = 0 && s3 = 0 && s4 = 0 && s5 = 0 && s6 = 0 && s7 = 1 then
    .Loopback
  else if s0 = 0 && s1 = 0 && s2 = 0 && s3 = 0 && s4 = 0 && s5 = 0 then
    classifyIpv4 ((s6 / 256) % 256) (s6 % 256) ((s7 / 256) % 256) (s7 % 256)
  else if s0 = 0 && s1 = 0 && s2 = 0 && s3 = 0 && s4 = 0 && s5 = 0xffff then
    classifyIpv4 ((s6 / 256) % 256) (s6 % 256) ((s7 / 256) % 256) (s7 % 256)
  else if s0 = 0 && s1 = 0 && s2 = 0 && s3 = 0 && s4 = 0xffff && s5 = 0 then
    classifyIpv4 ((s6 / 256) % 256) (s6 % 256) ((s7 / 256) % 256) (s7 % 256)
  else if 0xff00 ≤ s0 then
    .MulticastOrBroadcast
  else if (0xfe80 ≤ s0 && s0 ≤ 0xfebf) ||
      (s0 = 0xfd00 && s1 = 0x0ec2) ||
      (s0 = 0xfd20 && s1 = 0x00ce && s2 = 0 && s3 = 0 && s4 = 0 && s5 = 0 && s6 = 0 && s7 = 0x0254) ||
      (s0 = 0xfd00 && s1 = 0x00c1 && s2 = 0 && s3 = 0 && s4 = 0 && s5 = 0 && s6 = 0xa9fe && s7 = 0xa9fe) ||
      (s0 = 0xfd00 && s1 = 0x0042 && s2 = 0 && s3 = 0 && s4 = 0 && s5 = 0 && s6 = 0 && s7 = 0x0042) then
    .CloudMetadataOrLinkLocal
  else if (s0 = 0x0064 && s1 = 0xff9b && s2 = 0 && s3 = 0 && s4 = 0 && s5 = 0) ||
      (s0 = 0x0064 && s1 = 0xff9b && s2 = 1) ||
      s0 = 0x2002 ||
      (s0 = 0x2001 && s1 = 0x0000) then
    .Nat64Or6to4
  else if (0xfc00 ≤ s0 && s0 ≤ 0xfdff) ||
      (s0 = 0x2001 && s1 = 0x0db8) ||
      (s0 = 0x0100 && s1 = 0 && s2 = 0 && s3 = 0) then
    .Rfc1918OrUla
  else
    .PublicUnicast

def isBlockedLateralOrDiscoveryPort (port : Nat) : Bool :=
  port = 0 || port = 22 || port = 23 || port = 135 || port = 445 || port = 554 ||
  port = 1883 || port = 1900 || port = 2375 || port = 2376 || port = 2869 ||
  port = 3389 || port = 5000 || port = 5353 || port = 5355 || port = 5555 ||
  port = 5900 || port = 5985 || port = 5986 || port = 8883 || port = 11434

def asciiLowerByte (b : Nat) : Nat :=
  if 65 ≤ b && b ≤ 90 then b + 32 else b

def listEqAsciiCi (a b : List Nat) : Bool :=
  (a.map asciiLowerByte) == (b.map asciiLowerByte)

def isAllowedEgressScheme (scheme : List Nat) (allowHttp allowHttps : Bool) : Bool :=
  (allowHttp && listEqAsciiCi scheme [104, 116, 116, 112]) ||
  (allowHttps && listEqAsciiCi scheme [104, 116, 116, 112, 115])

def hasInvalidHostByte (host : List Nat) : Bool :=
  host.any (fun b =>
    b ≤ 0x20 || b = 0x7f || b = 64 || b = 37 || b = 47 || b = 92 || b = 63 || b = 35)

private def egressV4Verdict
    (parsedV4 : Option (Nat × Nat × Nat × Nat)) (flags : EgressPolicyFlags) : Option EgressVerdict :=
  match parsedV4 with
  | none => none
  | some (a, b, c, d) =>
    match classifyIpv4 a b c d with
    | .Unspecified => some .DenyUnspecified
    | .CloudMetadataOrLinkLocal =>
      if flags.blockMetadataLinkLocal then some .DenyMetadataOrLinkLocal else none
    | .MulticastOrBroadcast =>
      if flags.blockMulticast then some .DenyMulticastDiscovery else none
    | .Rfc1918OrUla =>
      if flags.blockRfc1918 then some .DenyPrivateLan else none
    | .Nat64Or6to4 => some .DenyNat64Or6to4
    | .Loopback => none
    | .PublicUnicast => none

private def egressV6Verdict
    (parsedV6 : Option (Nat × Nat × Nat × Nat × Nat × Nat × Nat × Nat))
    (flags : EgressPolicyFlags) : Option EgressVerdict :=
  match parsedV6 with
  | none => none
  | some (s0, s1, s2, s3, s4, s5, s6, s7) =>
    match classifyIpv6 s0 s1 s2 s3 s4 s5 s6 s7 with
    | .Unspecified => some .DenyUnspecified
    | .CloudMetadataOrLinkLocal =>
      if flags.blockMetadataLinkLocal then some .DenyMetadataOrLinkLocal else none
    | .MulticastOrBroadcast =>
      if flags.blockMulticast then some .DenyMulticastDiscovery else none
    | .Rfc1918OrUla =>
      if flags.blockRfc1918 then some .DenyPrivateLan else none
    | .Nat64Or6to4 => some .DenyNat64Or6to4
    | .Loopback => none
    | .PublicUnicast => none

def isEgressAllow : EgressVerdict → Bool
  | .AllowPublic => true
  | .AllowLoopbackControlled => true
  | _ => false

private theorem egressV4Verdict_not_allow
    (parsedV4 : Option (Nat × Nat × Nat × Nat)) (flags : EgressPolicyFlags) (v : EgressVerdict)
    (h : egressV4Verdict parsedV4 flags = some v) : isEgressAllow v = false := by
  unfold egressV4Verdict at h
  cases hP : parsedV4 with
  | none => rw [hP] at h; cases h
  | some q =>
    rcases q with ⟨a, b, c, d⟩
    rw [hP] at h; dsimp only at h
    cases hC : classifyIpv4 a b c d <;> rw [hC] at h <;> dsimp only at h
    · cases h
    · cases h
    · cases h; rfl
    · by_cases hb : flags.blockRfc1918 = true <;> simp [hb] at h; subst h; rfl
    · by_cases hb : flags.blockMetadataLinkLocal = true <;> simp [hb] at h; subst h; rfl
    · by_cases hb : flags.blockMulticast = true <;> simp [hb] at h; subst h; rfl
    · cases h; rfl

private theorem egressV6Verdict_not_allow
    (parsedV6 : Option (Nat × Nat × Nat × Nat × Nat × Nat × Nat × Nat))
    (flags : EgressPolicyFlags) (v : EgressVerdict)
    (h : egressV6Verdict parsedV6 flags = some v) : isEgressAllow v = false := by
  unfold egressV6Verdict at h
  cases hP : parsedV6 with
  | none => rw [hP] at h; cases h
  | some q =>
    rcases q with ⟨s0, s1, s2, s3, s4, s5, s6, s7⟩
    rw [hP] at h; dsimp only at h
    cases hC : classifyIpv6 s0 s1 s2 s3 s4 s5 s6 s7 <;> rw [hC] at h <;> dsimp only at h
    · cases h
    · cases h
    · cases h; rfl
    · by_cases hb : flags.blockRfc1918 = true <;> simp [hb] at h; subst h; rfl
    · by_cases hb : flags.blockMetadataLinkLocal = true <;> simp [hb] at h; subst h; rfl
    · by_cases hb : flags.blockMulticast = true <;> simp [hb] at h; subst h; rfl
    · cases h; rfl

private def isLoopbackTarget
    (parsedV4 : Option (Nat × Nat × Nat × Nat))
    (parsedV6 : Option (Nat × Nat × Nat × Nat × Nat × Nat × Nat × Nat)) : Bool :=
  (match parsedV4 with | some (a, b, c, d) => classifyIpv4 a b c d == .Loopback | none => false) ||
  (match parsedV6 with | some (s0, s1, s2, s3, s4, s5, s6, s7) => classifyIpv6 s0 s1 s2 s3 s4 s5 s6 s7 == .Loopback | none => false)

/-- Simplified parsed target classifier preserving every deterministic deny boundary of
    `classify_egress_target` (scheme, zone-ID/malformed, IPv4/IPv6 class, and blocked ports). -/
def classifyEgressTarget
    (scheme hostBytes : List Nat)
    (parsedV4 : Option (Nat × Nat × Nat × Nat))
    (parsedV6 : Option (Nat × Nat × Nat × Nat × Nat × Nat × Nat × Nat))
    (hasZoneId : Bool)
    (port : Nat)
    (flags : EgressPolicyFlags) : EgressVerdict :=
  if !isAllowedEgressScheme scheme flags.allowHttp flags.allowHttps then
    .DenyDisallowedScheme
  else if hasZoneId || hostBytes.isEmpty || hasInvalidHostByte hostBytes then
    .DenyMalformedOrZoneSpoof
  else
    match egressV4Verdict parsedV4 flags with
    | some v => v
    | none =>
      match egressV6Verdict parsedV6 flags with
      | some v => v
      | none =>
        if isLoopbackTarget parsedV4 parsedV6 then
          if !flags.allowLoopback then .DenyPrivateLan
          else if port = 0 then .DenyBlockedPort
          else if port = 11434 then
            if flags.allowLoopbackOllama11434 then .AllowLoopbackControlled
            else if flags.enforceLateralPivotPorts then .DenyBlockedPort
            else .AllowLoopbackControlled
          else if flags.enforceLateralPivotPorts && isBlockedLateralOrDiscoveryPort port then
            .DenyBlockedPort
          else .AllowLoopbackControlled
        else if port = 0 || (flags.enforceLateralPivotPorts && isBlockedLateralOrDiscoveryPort port) then
          .DenyBlockedPort
        else
          .AllowPublic

theorem classify_ipv4_imds_and_rfc1918 (a b c d : Nat) :
    (a = 0 → classifyIpv4 a b c d = .Unspecified) ∧
    (a = 127 → classifyIpv4 a b c d = .Loopback) ∧
    ((a = 169 ∧ b = 254) → classifyIpv4 a b c d = .CloudMetadataOrLinkLocal) ∧
    ((a = 100 ∧ b = 100 ∧ c = 100 ∧ d = 200) → classifyIpv4 a b c d = .CloudMetadataOrLinkLocal) ∧
    ((a = 168 ∧ b = 63 ∧ c = 129 ∧ d = 16) → classifyIpv4 a b c d = .CloudMetadataOrLinkLocal) ∧
    ((a = 192 ∧ b = 0 ∧ c = 0 ∧ d = 192) → classifyIpv4 a b c d = .CloudMetadataOrLinkLocal) ∧
    ((a = 10 ∨ (a = 172 ∧ 16 ≤ b ∧ b ≤ 31) ∨ (a = 192 ∧ b = 168)) →
      classifyIpv4 a b c d = .Rfc1918OrUla) := by
  unfold classifyIpv4
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · intro h; simp [h]
  · intro h; simp [h]
  · intro ⟨ha, hb⟩; simp [ha, hb]
  · intro ⟨ha, hb, hc, hd⟩; simp [ha, hb, hc, hd]
  · intro ⟨ha, hb, hc, hd⟩; simp [ha, hb, hc, hd]
  · intro ⟨ha, hb, hc, hd⟩; simp [ha, hb, hc, hd]
  · intro h
    rcases h with h10 | ⟨h172, hb1, hb2⟩ | ⟨h192, h168⟩
    · simp [h10]
    · simp [h172, hb1, hb2]
    · simp [h192, h168]

theorem classify_ipv6_ipv4_compat_imds :
    classifyIpv6 0 0 0 0 0 0 0xa9fe 0xa9fe = .CloudMetadataOrLinkLocal ∧
    classifyIpv6 0 0 0 0 0 0 0x7f00 0x0001 = .Loopback ∧
    (∀ s6 s7 : Nat, ¬(s6 = 0 ∧ (s7 = 0 ∨ s7 = 1)) →
      classifyIpv6 0 0 0 0 0 0 s6 s7 =
        classifyIpv4 ((s6 / 256) % 256) (s6 % 256) ((s7 / 256) % 256) (s7 % 256)) := by
  refine ⟨by decide, by decide, ?_⟩
  intro s6 s7 hNe
  unfold classifyIpv6
  have h0 : ¬(s6 = 0 ∧ s7 = 0) := fun ⟨h6, h7⟩ => hNe ⟨h6, Or.inl h7⟩
  have h1 : ¬(s6 = 0 ∧ s7 = 1) := fun ⟨h6, h7⟩ => hNe ⟨h6, Or.inr h7⟩
  simp [h0, h1]

theorem classify_egress_target_fail_closed
    (scheme hostBytes : List Nat)
    (parsedV4 : Option (Nat × Nat × Nat × Nat))
    (parsedV6 : Option (Nat × Nat × Nat × Nat × Nat × Nat × Nat × Nat))
    (hasZoneId : Bool) (port : Nat) (flags : EgressPolicyFlags) :
    (hasZoneId = true →
      isEgressAllow (classifyEgressTarget scheme hostBytes parsedV4 parsedV6 hasZoneId port flags) = false) ∧
    (hostBytes = [] →
      isEgressAllow (classifyEgressTarget scheme hostBytes parsedV4 parsedV6 hasZoneId port flags) = false) ∧
    ((flags.blockMetadataLinkLocal = true ∧
      parsedV4 = some (169, 254, 169, 254)) →
      isEgressAllow (classifyEgressTarget scheme hostBytes parsedV4 parsedV6 hasZoneId port flags) = false) ∧
    ((flags.blockRfc1918 = true ∧
      parsedV4 = some (10, 0, 0, 1)) →
      isEgressAllow (classifyEgressTarget scheme hostBytes parsedV4 parsedV6 hasZoneId port flags) = false) ∧
    ((flags.enforceLateralPivotPorts = true ∧
      port = 445) →
      isEgressAllow (classifyEgressTarget scheme hostBytes parsedV4 parsedV6 hasZoneId port flags) = false) := by
  refine ⟨?_, ?_, ?_, ?_, ?_⟩
  · intro hZ
    unfold classifyEgressTarget
    by_cases hSch : isAllowedEgressScheme scheme flags.allowHttp flags.allowHttps = true
    · simp [hSch, hZ, isEgressAllow]
    · simp [hSch, isEgressAllow]
  · intro hEmpty
    unfold classifyEgressTarget
    by_cases hSch : isAllowedEgressScheme scheme flags.allowHttp flags.allowHttps = true
    · simp [hSch, hEmpty, isEgressAllow]
    · simp [hSch, isEgressAllow]
  · intro ⟨hMeta, hV4⟩
    unfold classifyEgressTarget
    by_cases hSch : isAllowedEgressScheme scheme flags.allowHttp flags.allowHttps = true
    · by_cases hMal : (hasZoneId || hostBytes.isEmpty || hasInvalidHostByte hostBytes) = true
      · simp [hSch, hMal, isEgressAllow]
      · simp [hSch, hMal, egressV4Verdict, hV4, classifyIpv4, hMeta, isEgressAllow]
    · simp [hSch, isEgressAllow]
  · intro ⟨hRfc, hV4⟩
    unfold classifyEgressTarget
    by_cases hSch : isAllowedEgressScheme scheme flags.allowHttp flags.allowHttps = true
    · by_cases hMal : (hasZoneId || hostBytes.isEmpty || hasInvalidHostByte hostBytes) = true
      · simp [hSch, hMal, isEgressAllow]
      · simp [hSch, hMal, egressV4Verdict, hV4, classifyIpv4, hRfc, isEgressAllow]
    · simp [hSch, isEgressAllow]
  · intro ⟨hPortEnf, hP445⟩
    unfold classifyEgressTarget
    by_cases hSch : isAllowedEgressScheme scheme flags.allowHttp flags.allowHttps = true
    · by_cases hMal : (hasZoneId || hostBytes.isEmpty || hasInvalidHostByte hostBytes) = true
      · simp [hSch, hMal, isEgressAllow]
      · simp only [hSch, Bool.not_true, hMal, Bool.false_eq_true, ↓reduceIte]
        cases hV4v : egressV4Verdict parsedV4 flags with
        | some v => exact egressV4Verdict_not_allow parsedV4 flags v hV4v
        | none =>
          cases hV6v : egressV6Verdict parsedV6 flags with
          | some v => exact egressV6Verdict_not_allow parsedV6 flags v hV6v
          | none =>
            have hPort445 : isBlockedLateralOrDiscoveryPort 445 = true := rfl
            simp only [hP445, hPortEnf, hPort445, Bool.and_true, Bool.or_true, ↓reduceIte]
            by_cases hIsLb : isLoopbackTarget parsedV4 parsedV6 = true
            · by_cases hLb : flags.allowLoopback = true <;> simp [hIsLb, hLb, isEgressAllow]
            · simp [hIsLb, isEgressAllow]
    · simp [hSch, isEgressAllow]

-- ============================================================================
-- Primitive 4: Sandbox Path Confinement Validator
-- ============================================================================

def MAX_KERNEL_PATH_BYTES : Nat := 4096

inductive PathVerdict : Type where
  | AllowRelativeConfined
  | DenyEmptyOrTooLong
  | DenyControlOrNullByte
  | DenyParentTraversal
  | DenyAbsoluteOrDrive
  | DenyWindowsDeviceOrUnc
  | DenySensitiveCredential
  | DenyMandatoryWriteTarget
  | DenyNtfsStreamOrDotTrailing
  deriving DecidableEq, Repr, BEq

private def hexNibble? (b : Nat) : Option Nat :=
  if 48 ≤ b && b ≤ 57 then some (b - 48)
  else if 97 ≤ b && b ≤ 102 then some (b - 97 + 10)
  else if 65 ≤ b && b ≤ 70 then some (b - 65 + 10)
  else none

private def isAsciiAlpha (b : Nat) : Bool :=
  (97 ≤ b && b ≤ 122) || (65 ≤ b && b ≤ 90)

private def listStartsWith (xs pref : List Nat) : Bool :=
  (xs.take pref.length) == pref

private def hasRawControlByte (path : List Nat) : Bool :=
  path.any (fun b => b < 0x20 || b = 0x7f)

private def normalizePathBytesAux : Nat → List Nat → Bool × Bool × List Nat
  | 0, _ => (false, false, [])
  | _, [] => (false, false, [])
  | fuel + 1, b :: rest =>
    if b < 0x20 || b = 0x7f then
      (true, false, [])
    else if b = 37 then -- '%'
      match rest with
      | h1 :: h2 :: tail =>
        match hexNibble? h1, hexNibble? h2 with
        | some n1, some n2 =>
          let decoded := n1 * 16 + n2
          if decoded = 0 then
            (true, false, [])
          else if decoded = 46 || decoded = 47 || decoded = 92 then
            let outB := if decoded = 92 then 47 else decoded
            let (bad, _, normTail) := normalizePathBytesAux fuel tail
            (bad, true, outB :: normTail)
          else
            let (bad, enc, normTail) := normalizePathBytesAux fuel tail
            (bad, enc, asciiLowerByte b :: asciiLowerByte h1 :: asciiLowerByte h2 :: normTail)
        | _, _ =>
          let (bad, enc, normTail) := normalizePathBytesAux fuel rest
          (bad, enc, b :: normTail)
      | _ =>
        let (bad, enc, normTail) := normalizePathBytesAux fuel rest
        (bad, enc, b :: normTail)
    else
      let outB := if b = 92 then 47 else asciiLowerByte b
      let (bad, enc, normTail) := normalizePathBytesAux fuel rest
      (bad, enc, outB :: normTail)

private def normalizePathBytes (path : List Nat) : Bool × Bool × List Nat :=
  normalizePathBytesAux path.length path

private def splitSlashSegmentsAux : List Nat → List Nat → List (List Nat)
  | [], cur => if cur.isEmpty then [] else [cur.reverse]
  | b :: rest, cur =>
    if b = 47 then
      if cur.isEmpty then splitSlashSegmentsAux rest []
      else cur.reverse :: splitSlashSegmentsAux rest []
    else
      splitSlashSegmentsAux rest (b :: cur)

private def splitSlashSegments (norm : List Nat) : List (List Nat) :=
  splitSlashSegmentsAux norm []

private def takeBeforeDot : List Nat → List Nat
  | [] => []
  | b :: rest => if b = 46 then [] else b :: takeBeforeDot rest

private def isWindowsReservedDeviceSegment (seg : List Nat) : Bool :=
  let stem := takeBeforeDot seg
  stem == [99, 111, 110] || -- con
  stem == [112, 114, 110] || -- prn
  stem == [97, 117, 120] || -- aux
  stem == [110, 117, 108] || -- nul
  stem == [99, 111, 110, 105, 110, 36] || -- conin$
  stem == [99, 111, 110, 111, 117, 116, 36] || -- conout$
  stem == [99, 111, 109, 49] || stem == [99, 111, 109, 50] || stem == [99, 111, 109, 51] ||
  stem == [99, 111, 109, 52] || stem == [99, 111, 109, 53] || stem == [99, 111, 109, 54] ||
  stem == [99, 111, 109, 55] || stem == [99, 111, 109, 56] || stem == [99, 111, 109, 57] ||
  stem == [108, 112, 116, 49] || stem == [108, 112, 116, 50] || stem == [108, 112, 116, 51] ||
  stem == [108, 112, 116, 52] || stem == [108, 112, 116, 53] || stem == [108, 112, 116, 54] ||
  stem == [108, 112, 116, 55] || stem == [108, 112, 116, 56] || stem == [108, 112, 116, 57]

private def isSensitiveSingleSeg (seg : List Nat) (isLast : Bool) : Bool :=
  seg == [46, 115, 115, 104] || -- .ssh
  seg == [46, 97, 119, 115] || -- .aws
  seg == [46, 103, 110, 117, 112, 103] || -- .gnupg
  seg == [46, 107, 117, 98, 101] || -- .kube
  seg == [46, 109, 99, 112, 46, 106, 115, 111, 110] || -- .mcp.json
  (isLast && (seg == [46, 101, 110, 118] || listStartsWith seg [46, 101, 110, 118, 46]))

private def isMandatoryWriteSeg (seg : List Nat) : Bool :=
  seg == [97, 103, 101, 110, 116, 115, 46, 109, 100] || -- agents.md
  seg == [46, 97, 110, 116, 105, 103, 114, 97, 118, 105, 116, 121, 105, 103, 110, 111, 114, 101] ||
  seg == [46, 118, 115, 99, 111, 100, 101] || -- .vscode
  seg == [102, 111, 114, 109, 97, 108] || -- formal
  seg == [98, 101, 110, 100] -- bend

private def scanSandboxSegments
    (segs : List (List Nat)) (isWrite : Bool)
    (hitSens hitWrite : Bool) : PathVerdict :=
  match segs with
  | [] =>
    if hitSens then .DenySensitiveCredential
    else if hitWrite then .DenyMandatoryWriteTarget
    else .AllowRelativeConfined
  | seg :: rest =>
    if seg == [46, 46] then
      .DenyParentTraversal
    else if seg != [46] && (seg.getLast? == some 46 || seg.getLast? == some 32) then
      .DenyNtfsStreamOrDotTrailing
    else if isWindowsReservedDeviceSegment seg then
      .DenyWindowsDeviceOrUnc
    else
      let isLast := rest.isEmpty
      let nextSens := hitSens || isSensitiveSingleSeg seg isLast
      let nextWrite := hitWrite || (isWrite && isMandatoryWriteSeg seg)
      scanSandboxSegments rest isWrite nextSens nextWrite

/-- Pure model matching `agent_octopus_containment_kernel::validate_sandbox_path` core invariants. -/
def validateSandboxPath (path : List Nat) (requireRelative isWrite : Bool) : PathVerdict :=
  if path.isEmpty || path.length > MAX_KERNEL_PATH_BYTES then
    .DenyEmptyOrTooLong
  else if path.all (fun b => b = 32 || b = 9) then
    .DenyEmptyOrTooLong
  else if hasRawControlByte path then
    .DenyControlOrNullByte
  else
    let (badCtrl, sawEsc, norm) := normalizePathBytes path
    if badCtrl then
      .DenyControlOrNullByte
    else if norm.isEmpty then
      .DenyEmptyOrTooLong
    else if listStartsWith norm [102, 105, 108, 101, 58, 47, 47] || -- file://
        listStartsWith norm [47, 47, 46, 47] || -- //./
        listStartsWith norm [47, 47, 63, 47] || -- //?/
        listStartsWith norm [47, 63, 63, 47] || -- /??/
        listStartsWith norm [47, 47] then -- //
      .DenyWindowsDeviceOrUnc
    else
      let hasDrivePrefix :=
        match norm with
        | b0 :: b1 :: _ => isAsciiAlpha b0 && b1 = 58
        | _ => false
      let isAbs := norm.head? == some 47 || hasDrivePrefix
      if requireRelative && isAbs then
        .DenyAbsoluteOrDrive
      else
        let tailForColon := if hasDrivePrefix then norm.drop 2 else norm
        if tailForColon.any (fun b => b = 58) then
          .DenyNtfsStreamOrDotTrailing
        else
          let segs := splitSlashSegments tailForColon
          match scanSandboxSegments segs isWrite false false with
          | .AllowRelativeConfined =>
            if sawEsc then .DenyParentTraversal else .AllowRelativeConfined
          | other => other

theorem validate_sandbox_path_blocks_escapes
    (path : List Nat) (requireRelative isWrite : Bool) :
    (path = [] → validateSandboxPath path requireRelative isWrite = .DenyEmptyOrTooLong) ∧
    (path.length > MAX_KERNEL_PATH_BYTES →
      validateSandboxPath path requireRelative isWrite = .DenyEmptyOrTooLong) ∧
    ((∃ b, b ∈ path ∧ (b < 0x20 ∨ b = 0x7f)) →
      validateSandboxPath path requireRelative isWrite ≠ .AllowRelativeConfined) ∧
    (validateSandboxPath [46, 46, 47, 97] true false = .DenyParentTraversal) ∧
    (validateSandboxPath [92, 92, 46, 92, 99, 58] false false = .DenyWindowsDeviceOrUnc) := by
  refine ⟨?_, ?_, ?_, by decide, by decide⟩
  · intro hEmpty; simp [validateSandboxPath, hEmpty]
  · intro hLong
    unfold validateSandboxPath
    simp [hLong]
  · intro ⟨b, hbMem, hbCtrl⟩ hAllow
    have hCtrlTrue : hasRawControlByte path = true := by
      unfold hasRawControlByte
      rw [List.any_eq_true]
      refine ⟨b, hbMem, ?_⟩
      simp only [Bool.or_eq_true, decide_eq_true_eq]
      exact hbCtrl
    unfold validateSandboxPath at hAllow
    by_cases hEmp : (path.isEmpty || decide (path.length > MAX_KERNEL_PATH_BYTES)) = true
    · simp [hEmp] at hAllow
    · by_cases hWs : path.all (fun x => decide (x = 32) || decide (x = 9)) = true
      · simp [hEmp, hWs] at hAllow
      · simp [hEmp, hWs, hCtrlTrue] at hAllow

-- ============================================================================
-- Primitive 5: Wasmtime Fuel, Memory, Table, Output & Scratch-Write Cap Enforcer
-- ============================================================================

structure WasmResourceConfig : Type where
  fuelBudget : Nat
  maxLinearMemoryBytes : Nat
  maxTableElements : Nat
  maxOutputBytes : Nat
  maxScratchWriteBytes : Nat
  deriving DecidableEq, Repr

structure WasmResourceState : Type where
  fuelConsumed : Nat
  currentMemoryBytes : Nat
  peakMemoryBytes : Nat
  currentTableElements : Nat
  outputBytesUsed : Nat
  scratchBytesWritten : Nat
  trapped : Bool
  deriving DecidableEq, Repr

inductive WasmResourceVerdict : Type where
  | Allow
  | TrapOutOfFuel
  | TrapMemoryCapExceeded
  | TrapTableCapExceeded
  | TrapOutputCapExceeded
  | TrapScratchWriteCapExceeded
  | TrapAlreadyTrapped
  deriving DecidableEq, Repr, BEq

private def wasmSetTrapped (state : WasmResourceState) : WasmResourceState :=
  { state with trapped := true }

def wasmConsumeFuel
    (cfg : WasmResourceConfig) (state : WasmResourceState) (amount : Nat) :
    WasmResourceState × WasmResourceVerdict :=
  if state.trapped then (state, .TrapAlreadyTrapped)
  else
    let next := state.fuelConsumed + amount
    if next ≤ U64_MAX && next ≤ cfg.fuelBudget then
      ({ state with fuelConsumed := next, trapped := false }, .Allow)
    else
      (wasmSetTrapped state, .TrapOutOfFuel)

def wasmSyncFuelRemaining
    (cfg : WasmResourceConfig) (state : WasmResourceState) (remaining : Nat) :
    WasmResourceState × WasmResourceVerdict :=
  if state.trapped then (state, .TrapAlreadyTrapped)
  else if remaining > cfg.fuelBudget then
    (wasmSetTrapped state, .TrapOutOfFuel)
  else
    let observed := cfg.fuelBudget - remaining
    let nextConsumed := if observed > state.fuelConsumed then observed else state.fuelConsumed
    ({ state with fuelConsumed := nextConsumed, trapped := false }, .Allow)

def wasmGrowMemory
    (cfg : WasmResourceConfig) (state : WasmResourceState) (desiredBytes : Nat) :
    WasmResourceState × WasmResourceVerdict :=
  if state.trapped then (state, .TrapAlreadyTrapped)
  else if desiredBytes > cfg.maxLinearMemoryBytes then
    (wasmSetTrapped state, .TrapMemoryCapExceeded)
  else
    let nextPeak := if desiredBytes > state.peakMemoryBytes then desiredBytes else state.peakMemoryBytes
    ({ state with currentMemoryBytes := desiredBytes, peakMemoryBytes := nextPeak, trapped := false }, .Allow)

def wasmGrowTable
    (cfg : WasmResourceConfig) (state : WasmResourceState) (desiredElements : Nat) :
    WasmResourceState × WasmResourceVerdict :=
  if state.trapped then (state, .TrapAlreadyTrapped)
  else if desiredElements > cfg.maxTableElements then
    (wasmSetTrapped state, .TrapTableCapExceeded)
  else
    ({ state with currentTableElements := desiredElements, trapped := false }, .Allow)

def wasmChargeOutput
    (cfg : WasmResourceConfig) (state : WasmResourceState) (bytes : Nat) :
    WasmResourceState × WasmResourceVerdict :=
  if state.trapped then (state, .TrapAlreadyTrapped)
  else
    let next := state.outputBytesUsed + bytes
    if next ≤ U64_MAX && next ≤ cfg.maxOutputBytes then
      ({ state with outputBytesUsed := next, trapped := false }, .Allow)
    else
      (wasmSetTrapped state, .TrapOutputCapExceeded)

def wasmChargeScratchWrite
    (cfg : WasmResourceConfig) (state : WasmResourceState) (bytes : Nat) :
    WasmResourceState × WasmResourceVerdict :=
  if state.trapped then (state, .TrapAlreadyTrapped)
  else
    let next := state.scratchBytesWritten + bytes
    if next ≤ U64_MAX && next ≤ cfg.maxScratchWriteBytes then
      ({ state with scratchBytesWritten := next, trapped := false }, .Allow)
    else
      (wasmSetTrapped state, .TrapScratchWriteCapExceeded)

theorem wasm_resource_caps_and_absorbing_trap
    (cfg : WasmResourceConfig) (state : WasmResourceState) (x : Nat) :
    (state.trapped = true →
      (wasmConsumeFuel cfg state x).1.trapped = true ∧
      (wasmConsumeFuel cfg state x).2 = .TrapAlreadyTrapped ∧
      (wasmGrowMemory cfg state x).1.trapped = true ∧
      (wasmGrowMemory cfg state x).2 = .TrapAlreadyTrapped ∧
      (wasmGrowTable cfg state x).1.trapped = true ∧
      (wasmGrowTable cfg state x).2 = .TrapAlreadyTrapped ∧
      (wasmChargeOutput cfg state x).1.trapped = true ∧
      (wasmChargeOutput cfg state x).2 = .TrapAlreadyTrapped ∧
      (wasmChargeScratchWrite cfg state x).1.trapped = true ∧
      (wasmChargeScratchWrite cfg state x).2 = .TrapAlreadyTrapped) ∧
    ((wasmConsumeFuel cfg state x).2 = .Allow →
      (wasmConsumeFuel cfg state x).1.fuelConsumed ≤ cfg.fuelBudget ∧
      (wasmConsumeFuel cfg state x).1.trapped = false) ∧
    ((wasmConsumeFuel cfg state x).2 ≠ .Allow →
      (wasmConsumeFuel cfg state x).1.trapped = true) ∧
    ((wasmGrowMemory cfg state x).2 = .Allow →
      (wasmGrowMemory cfg state x).1.currentMemoryBytes ≤ cfg.maxLinearMemoryBytes ∧
      (wasmGrowMemory cfg state x).1.currentMemoryBytes ≤ (wasmGrowMemory cfg state x).1.peakMemoryBytes) := by
  refine ⟨?_, ?_, ?_, ?_⟩
  · intro hTrap
    simp [wasmConsumeFuel, wasmGrowMemory, wasmGrowTable, wasmChargeOutput, wasmChargeScratchWrite, hTrap]
  · intro hAllow
    unfold wasmConsumeFuel at hAllow ⊢
    by_cases hT : state.trapped = true
    · simp [hT] at hAllow
    · simp only [hT, Bool.false_eq_true, ↓reduceIte] at hAllow ⊢
      by_cases hOk : (decide (state.fuelConsumed + x ≤ U64_MAX) && decide (state.fuelConsumed + x ≤ cfg.fuelBudget)) = true
      · simp only [hOk, ↓reduceIte]
        simp only [Bool.and_eq_true, decide_eq_true_eq] at hOk
        exact ⟨hOk.2, trivial⟩
      · simp [hOk] at hAllow
  · intro hNotAllow
    unfold wasmConsumeFuel at hNotAllow ⊢
    by_cases hT : state.trapped = true
    · simp [hT]
    · simp only [hT, Bool.false_eq_true, ↓reduceIte] at hNotAllow ⊢
      by_cases hOk : (decide (state.fuelConsumed + x ≤ U64_MAX) && decide (state.fuelConsumed + x ≤ cfg.fuelBudget)) = true
      · simp [hOk] at hNotAllow
      · simp [hOk, wasmSetTrapped]
  · intro hAllow
    unfold wasmGrowMemory at hAllow ⊢
    by_cases hT : state.trapped = true
    · simp [hT] at hAllow
    · by_cases hOver : x > cfg.maxLinearMemoryBytes
      · simp [hT, hOver] at hAllow
      · simp only [hT, Bool.false_eq_true, ↓reduceIte, hOver]
        split <;> omega

-- ============================================================================
-- Primitive 6: Merkle Audit Chain Step Invariant
-- ============================================================================

structure AuditChainHead : Type where
  nextSeq : Nat
  prevHash : List Nat
  compromised : Bool
  deriving DecidableEq, Repr

structure AuditStepTransition : Type where
  seq : Nat
  prevHash : List Nat
  entryHash : List Nat
  deriving DecidableEq, Repr

inductive AuditChainVerdict : Type where
  | Valid
  | DenyCompromised
  | DenyNonMonotonicSeq
  | DenySeqOverflow
  | DenyZeroPrevHash
  | DenyPrevHashMismatch
  | DenyZeroEntryHash
  | DenySelfLoopHash
  deriving DecidableEq, Repr, BEq

def isZeroHash (h : List Nat) : Bool :=
  h.length != 32 || h.all (fun b => b = 0)

def auditLatchCompromised (head : AuditChainHead) : AuditChainHead :=
  { head with compromised := true }

def verifyAndAdvanceAuditChain
    (head : AuditChainHead) (trans : AuditStepTransition) :
    AuditChainHead × AuditChainVerdict :=
  if head.compromised then
    (head, .DenyCompromised)
  else if trans.seq ≠ head.nextSeq then
    (auditLatchCompromised head, .DenyNonMonotonicSeq)
  else if head.nextSeq ≥ U64_MAX then
    (auditLatchCompromised head, .DenySeqOverflow)
  else if isZeroHash head.prevHash || isZeroHash trans.prevHash then
    (auditLatchCompromised head, .DenyZeroPrevHash)
  else if head.prevHash ≠ trans.prevHash then
    (auditLatchCompromised head, .DenyPrevHashMismatch)
  else if isZeroHash trans.entryHash then
    (auditLatchCompromised head, .DenyZeroEntryHash)
  else if trans.entryHash = trans.prevHash then
    (auditLatchCompromised head, .DenySelfLoopHash)
  else
    ({ nextSeq := head.nextSeq + 1, prevHash := trans.entryHash, compromised := false }, .Valid)

theorem audit_chain_monotonic_and_tamper_latching
    (head : AuditChainHead) (trans : AuditStepTransition) :
    (head.compromised = true →
      (verifyAndAdvanceAuditChain head trans).1.compromised = true ∧
      (verifyAndAdvanceAuditChain head trans).2 = .DenyCompromised) ∧
    ((verifyAndAdvanceAuditChain head trans).2 = .Valid →
      (verifyAndAdvanceAuditChain head trans).1.compromised = false ∧
      (verifyAndAdvanceAuditChain head trans).1.nextSeq = head.nextSeq + 1 ∧
      (verifyAndAdvanceAuditChain head trans).1.prevHash = trans.entryHash ∧
      trans.seq = head.nextSeq ∧
      trans.prevHash = head.prevHash ∧
      trans.entryHash ≠ trans.prevHash ∧
      isZeroHash trans.entryHash = false) ∧
    ((verifyAndAdvanceAuditChain head trans).2 ≠ .Valid →
      (verifyAndAdvanceAuditChain head trans).1.compromised = true) := by
  refine ⟨?_, ?_, ?_⟩
  · intro hComp
    simp [verifyAndAdvanceAuditChain, hComp]
  · intro hValid
    unfold verifyAndAdvanceAuditChain at hValid ⊢
    by_cases h1 : head.compromised = true
    · simp [h1] at hValid
    · have h1f : head.compromised = false := Bool.eq_false_iff.mpr h1
      by_cases h2 : trans.seq ≠ head.nextSeq
      · simp [h1f, h2] at hValid
      · by_cases h3 : head.nextSeq ≥ U64_MAX
        · simp [h1f, h2, h3] at hValid
        · by_cases h4 : (isZeroHash head.prevHash || isZeroHash trans.prevHash) = true
          · simp [h1f, h2, h3, h4] at hValid
          · have h4f : (isZeroHash head.prevHash || isZeroHash trans.prevHash) = false := Bool.eq_false_iff.mpr h4
            by_cases h5 : head.prevHash ≠ trans.prevHash
            · simp [h1f, h2, h3, h4f, h5] at hValid
            · by_cases h6 : isZeroHash trans.entryHash = true
              · simp [h1f, h2, h3, h4f, h5, h6] at hValid
              · have h6f : isZeroHash trans.entryHash = false := Bool.eq_false_iff.mpr h6
                by_cases h7 : trans.entryHash = trans.prevHash
                · have hHeadZero : isZeroHash head.prevHash = false :=
                    (Bool.or_eq_false_iff.mp h4f).1
                  have hPrevZero : isZeroHash trans.prevHash = false :=
                    (Bool.or_eq_false_iff.mp h4f).2
                  simp [h1f, h2, h3, h5, h7, hHeadZero, hPrevZero] at hValid
                · have hSeq : trans.seq = head.nextSeq := Classical.byContradiction (fun h => h2 h)
                  have hPrev : trans.prevHash = head.prevHash := (Classical.byContradiction (fun h => h5 h)).symm
                  simp only [h1f, Bool.false_eq_true, ↓reduceIte, h2, h3, h4f, h5, h6f, h7]
                  exact ⟨trivial, trivial, trivial, hSeq, hPrev, h7, trivial⟩
  · intro hNotValid
    unfold verifyAndAdvanceAuditChain at hNotValid ⊢
    by_cases h1 : head.compromised = true
    · simp [h1]
    · by_cases h2 : trans.seq ≠ head.nextSeq
      · simp [h1, h2, auditLatchCompromised]
      · by_cases h3 : head.nextSeq ≥ U64_MAX
        · simp [h1, h2, h3, auditLatchCompromised]
        · by_cases h4 : (isZeroHash head.prevHash || isZeroHash trans.prevHash) = true
          · simp [h1, h2, h3, h4, auditLatchCompromised]
          · by_cases h5 : head.prevHash ≠ trans.prevHash
            · simp [h1, h2, h3, h4, h5, auditLatchCompromised]
            · by_cases h6 : isZeroHash trans.entryHash = true
              · simp [h1, h2, h3, h4, h5, h6, auditLatchCompromised]
              · by_cases h7 : trans.entryHash = trans.prevHash
                · simp [h1, h2, h3, h4, h5, h7, auditLatchCompromised]
                  split <;> rfl
                · simp [h1, h2, h3, h4, h5, h6, h7] at hNotValid

/-!
## Primitive 7: HTTP/1.1 Request-Framing, Anti-Smuggling & CONNECT-Authority Validator

Mirrors `formal/rust_kernel/src/lib.rs` (`HttpFramingState`, `step_http_framing_header`,
`finalize_http_framing`, and `validate_connect_authority_bytes` port invariant).
-/

inductive HttpHeaderKind where
  | Other
  | Host
  | ContentLength
  | TransferEncoding
  deriving DecidableEq, Repr

inductive HttpFramingVerdict where
  | Allow (contentLength : Nat) (hasHost : Bool) (hasTransferEncoding : Bool)
  | DenyDuplicateHost
  | DenyDuplicateContentLength
  | DenyInvalidContentLength
  | DenyBodyTooLarge
  | DenyDuplicateTransferEncoding
  | DenyConflictingTransferEncodingAndContentLength
  deriving DecidableEq, Repr

def HttpFramingVerdict.isAllowed : HttpFramingVerdict → Bool
  | .Allow _ _ _ => true
  | _ => false

structure HttpFramingState where
  hostCount : Nat
  contentLengthCount : Nat
  transferEncodingCount : Nat
  contentLength : Nat
  rejectedReason : Option HttpFramingVerdict
  deriving DecidableEq, Repr

def stepHttpFramingHeader
    (state : HttpFramingState)
    (kind : HttpHeaderKind)
    (parsedCl : Option Nat)
    (maxBodyBytes : Nat) : HttpFramingState :=
  match state.rejectedReason with
  | some _ => state
  | none =>
    match kind with
    | .Other => state
    | .Host =>
      let nextCount := state.hostCount + 1
      let rej := if nextCount > 1 then some .DenyDuplicateHost else none
      { state with hostCount := nextCount, rejectedReason := rej }
    | .ContentLength =>
      let nextCount := state.contentLengthCount + 1
      if nextCount > 1 then
        { state with contentLengthCount := nextCount, rejectedReason := some .DenyDuplicateContentLength }
      else if state.transferEncodingCount > 0 then
        { state with contentLengthCount := nextCount, rejectedReason := some .DenyConflictingTransferEncodingAndContentLength }
      else
        match parsedCl with
        | none =>
          { state with contentLengthCount := nextCount, rejectedReason := some .DenyInvalidContentLength }
        | some cl =>
          if cl > maxBodyBytes then
            { state with contentLengthCount := nextCount, contentLength := cl, rejectedReason := some .DenyBodyTooLarge }
          else
            { state with contentLengthCount := nextCount, contentLength := cl, rejectedReason := none }
    | .TransferEncoding =>
      let nextCount := state.transferEncodingCount + 1
      if nextCount > 1 then
        { state with transferEncodingCount := nextCount, rejectedReason := some .DenyDuplicateTransferEncoding }
      else if state.contentLengthCount > 0 then
        { state with transferEncodingCount := nextCount, rejectedReason := some .DenyConflictingTransferEncodingAndContentLength }
      else
        { state with transferEncodingCount := nextCount, rejectedReason := none }

def finalizeHttpFraming (state : HttpFramingState) (maxBodyBytes : Nat) : HttpFramingVerdict :=
  match state.rejectedReason with
  | some reason => reason
  | none =>
    if state.hostCount > 1 then
      .DenyDuplicateHost
    else if state.contentLengthCount > 1 then
      .DenyDuplicateContentLength
    else if state.transferEncodingCount > 1 then
      .DenyDuplicateTransferEncoding
    else if state.transferEncodingCount > 0 ∧ state.contentLengthCount > 0 then
      .DenyConflictingTransferEncodingAndContentLength
    else if state.contentLength > maxBodyBytes then
      .DenyBodyTooLarge
    else
      .Allow state.contentLength (state.hostCount == 1) (state.transferEncodingCount == 1)

def connectPortAllowed (port : Nat) : Bool :=
  decide (port > 0 ∧ port ≤ 65535)

/-- **Primitive 7 Theorem (Anti-Smuggling & Monotonic Rejection)**:
1. Any already-rejected `HttpFramingState` stays rejected across all subsequent headers.
2. When `rejectedReason = none`, any state with duplicate `Host`, duplicate `Content-Length`,
   duplicate `Transfer-Encoding`, `CL+TE` smuggling, or `contentLength > maxBodyBytes` is
   deterministically denied by `finalizeHttpFraming`.
3. `CONNECT` port `0` is always denied. -/
theorem http_framing_anti_smuggling_and_connect_port
    (state : HttpFramingState)
    (kind : HttpHeaderKind)
    (parsedCl : Option Nat)
    (maxBodyBytes : Nat) :
    (∀ r, state.rejectedReason = some r →
      (stepHttpFramingHeader state kind parsedCl maxBodyBytes).rejectedReason = some r) ∧
    (state.rejectedReason = none →
      (state.hostCount > 1 ∨
       state.contentLengthCount > 1 ∨
       state.transferEncodingCount > 1 ∨
       (state.transferEncodingCount > 0 ∧ state.contentLengthCount > 0) ∨
       state.contentLength > maxBodyBytes) →
      (finalizeHttpFraming state maxBodyBytes).isAllowed = false) ∧
    connectPortAllowed 0 = false := by
  refine ⟨?_, ?_, by decide⟩
  · intro r hRej
    simp [stepHttpFramingHeader, hRej]
  · intro hNone hBad
    unfold finalizeHttpFraming
    simp only [hNone]
    by_cases hHost : state.hostCount > 1
    · simp [hHost, HttpFramingVerdict.isAllowed]
    · by_cases hCl : state.contentLengthCount > 1
      · simp [hHost, hCl, HttpFramingVerdict.isAllowed]
      · by_cases hTe : state.transferEncodingCount > 1
        · simp [hHost, hCl, hTe, HttpFramingVerdict.isAllowed]
        · by_cases hSmug : state.transferEncodingCount > 0 ∧ state.contentLengthCount > 0
          · simp [hHost, hCl, hTe, hSmug, HttpFramingVerdict.isAllowed]
          · by_cases hCap : state.contentLength > maxBodyBytes
            · simp [hHost, hCl, hTe, hSmug, hCap, HttpFramingVerdict.isAllowed]
            · rcases hBad with h | h | h | h | h
              · exact absurd h hHost
              · exact absurd h hCl
              · exact absurd h hTe
              · exact absurd h hSmug
              · exact absurd h hCap

end AgentOctopusFormal.AeneasContainment
