import AgentOctopusFormal.CoreTypes
import AgentOctopusFormal.PreExecReaAndLatentShield

namespace AgentOctopusFormal

/-!
# Formally Verified Complex Mathematical Defense & Multi-Agent Counter-Swarm

Formalizes 1-to-1 with:
- `src/security/math_defense.rs` (`ContainmentAction`, `ContainmentBoundary`,
  `ActionCategory`, pinned milli-scaled scoring constants, closed-domain feature
  validation, bounded Wald SPRT / CUSUM, Hawkes burst intensity, fail-closed
  non-finite / out-of-domain / clock-regression / killswitch handling, and
  monotonic tighten-only lattice join `det_floor.max(math_action)`)
- `src/swarm/counter_swarm.rs` (`CounterSwarmRole`, `ArmRole` projection,
  6-agent coordination strictly confined to `LocalRuntime | LoopbackProxy`)
-/

/-! ### Part 1: Containment Action Lattice, Boundary & Counter-Swarm Roles -/

/-- Exact 6-level total-ordered containment escalation lattice (`math_defense.rs`).
    `Allow(0) < Decoy(1) < Slowdown(2) < RateLimit(3) < Tarpit(4) < Disconnect(5)`. -/
inductive ContainmentAction : Type where
  | Allow
  | Decoy
  | Slowdown
  | RateLimit
  | Tarpit
  | Disconnect
  deriving DecidableEq, Repr, BEq

namespace ContainmentAction

instance : LawfulBEq ContainmentAction where
  eq_of_beq {a b} h := by cases a <;> cases b <;> first | rfl | cases h
  rfl {a} := by cases a <;> rfl

def all : List ContainmentAction :=
  [ .Allow, .Decoy, .Slowdown, .RateLimit, .Tarpit, .Disconnect ]

def rank : ContainmentAction → Nat
  | .Allow => 0
  | .Decoy => 1
  | .Slowdown => 2
  | .RateLimit => 3
  | .Tarpit => 4
  | .Disconnect => 5

def fromRank? : Nat → Option ContainmentAction
  | 0 => some .Allow
  | 1 => some .Decoy
  | 2 => some .Slowdown
  | 3 => some .RateLimit
  | 4 => some .Tarpit
  | 5 => some .Disconnect
  | _ => none

instance : LE ContainmentAction where
  le a b := a.rank ≤ b.rank

instance : LT ContainmentAction where
  lt a b := a.rank < b.rank

instance (a b : ContainmentAction) : Decidable (a ≤ b) :=
  inferInstanceAs (Decidable (a.rank ≤ b.rank))

instance (a b : ContainmentAction) : Decidable (a < b) :=
  inferInstanceAs (Decidable (a.rank < b.rank))

def isActiveContainment : ContainmentAction → Bool
  | .Allow => false
  | _ => true

def blocksOrDisconnects : ContainmentAction → Bool
  | .RateLimit | .Tarpit | .Disconnect => true
  | _ => false

/-- Monotonic join operator (`max`) on `ContainmentAction`. -/
def tighten (a b : ContainmentAction) : ContainmentAction :=
  if a.rank ≥ b.rank then a else b

theorem all_length : all.length = 6 := rfl

theorem all_complete (a : ContainmentAction) : a ∈ all := by
  cases a <;> simp [all]

theorem rank_injective {a b : ContainmentAction} (h : a.rank = b.rank) : a = b := by
  cases a <;> cases b <;> simp_all [rank]

theorem fromRank_rank (a : ContainmentAction) : fromRank? a.rank = some a := by
  cases a <;> rfl

end ContainmentAction

/-- Strict defensive confinement boundary (`math_defense.rs`).
    Confinement is enforced by type construction: no external network retaliation variant exists. -/
inductive ContainmentBoundary : Type where
  | LocalRuntime
  | LoopbackProxy
  deriving DecidableEq, Repr, BEq

namespace ContainmentBoundary

def all : List ContainmentBoundary :=
  [ .LocalRuntime, .LoopbackProxy ]

def isStrictlyLocalOrLoopback : ContainmentBoundary → Bool
  | .LocalRuntime => true
  | .LoopbackProxy => true

theorem all_length : all.length = 2 := rfl

theorem all_complete (b : ContainmentBoundary) : b ∈ all := by
  cases b <;> simp [all]

end ContainmentBoundary

/-- 6-bucket categorical action taxonomy (`math_defense.rs`). -/
inductive ActionCategory : Type where
  | BenignRead
  | BenignWrite
  | Exec
  | Egress
  | SensitiveProbe
  | Tamper
  deriving DecidableEq, Repr, BEq

def MATH_ACTION_CATEGORIES : Nat := 6

/-- Six specialized defensive roles (`src/swarm/counter_swarm.rs`). -/
inductive CounterSwarmRole : Type where
  | SensorAgent
  | MathArbiterAgent
  | DecoyDeceptionAgent
  | ThrottlePacingAgent
  | TarpitStallAgent
  | DisconnectQuarantineAgent
  deriving DecidableEq, Repr, BEq

namespace CounterSwarmRole

def all : List CounterSwarmRole :=
  [ .SensorAgent
  , .MathArbiterAgent
  , .DecoyDeceptionAgent
  , .ThrottlePacingAgent
  , .TarpitStallAgent
  , .DisconnectQuarantineAgent
  ]

def armRole : CounterSwarmRole → ArmRole
  | .SensorAgent => .AnomalyDetection
  | .MathArbiterAgent => .CedarPolicyEvaluation
  | .DecoyDeceptionAgent => .TarpitDecoyDefense
  | .ThrottlePacingAgent => .NetworkEgress
  | .TarpitStallAgent => .TarpitDecoyDefense
  | .DisconnectQuarantineAgent => .KernelLevelSentinel

theorem all_length : all.length = 6 := rfl

theorem all_complete (r : CounterSwarmRole) : r ∈ all := by
  cases r <;> simp [all]

end CounterSwarmRole

/-! ### Part 2: Pinned Milli-Scaled Mathematical Constants (`math_defense.rs` & `counter_swarm.rs`) -/

def MATH_FEATURE_DIM : Nat := 6
def MATH_MAX_TRACKED_SUBJECTS : Nat := 1024
def MATH_MAX_SPRT_MILLI : Nat := 64_000
def MATH_MAX_HAWKES_MILLI : Nat := 128_000
def MATH_BASE_HAWKES_MILLI : Nat := 1_000
def MATH_MAX_DELAY_MS : Nat := 5_000
def MATH_HYSTERESIS_CLEAN_STREAK : Nat := 3
def MATH_MAX_CLOCK_SKEW_REGRESSION_MS : Nat := 5_000
def MATH_MAX_BURST_RATE_MILLI : Nat := 10_000
def MATH_MAX_UNIT_FEATURE_MILLI : Nat := 1_000

def MATH_THETA_DECOY_MILLI : Nat := 220
def MATH_THETA_SLOWDOWN_MILLI : Nat := 380
def MATH_THETA_RATE_LIMIT_MILLI : Nat := 550
def MATH_THETA_TARPIT_MILLI : Nat := 720
def MATH_THETA_DISCONNECT_MILLI : Nat := 880
def MATH_HYSTERESIS_MARGIN_MILLI : Nat := 50

def MATH_SPRT_GAMMA_MILLI : Nat := 850
def MATH_SPRT_TAU_BENIGN_MILLI : Nat := 1_500
def MATH_SPRT_BIAS_B0_MILLI : Nat := 750
def MATH_SPRT_L_MAX_MILLI : Nat := 12_000
def MATH_SPRT_W_MAHAL_MILLI : Nat := 450
def MATH_SPRT_W_JS_MILLI : Nat := 2_000
def MATH_SPRT_W_DET_MILLI : Nat := 6_000

def MATH_HAWKES_OMEGA_PER_SEC_MILLI : Nat := 250
def MATH_HAWKES_BETA_EXCITE_MILLI : Nat := 2_500

def MATH_LYAPUNOV_KAPPA_S_MILLI : Nat := 60
def MATH_LYAPUNOV_KAPPA_M_MILLI : Nat := 40
def MATH_LYAPUNOV_KAPPA_H_MILLI : Nat := 30

def COUNTER_SWARM_DEFAULT_MAX_AUDIT_LEAVES : Nat := 512
def COUNTER_SWARM_MAX_AUDIT_LEAVES : Nat := 8192

theorem thresholds_strictly_ordered :
    0 < MATH_THETA_DECOY_MILLI ∧
    MATH_THETA_DECOY_MILLI < MATH_THETA_SLOWDOWN_MILLI ∧
    MATH_THETA_SLOWDOWN_MILLI < MATH_THETA_RATE_LIMIT_MILLI ∧
    MATH_THETA_RATE_LIMIT_MILLI < MATH_THETA_TARPIT_MILLI ∧
    MATH_THETA_TARPIT_MILLI < MATH_THETA_DISCONNECT_MILLI ∧
    MATH_THETA_DISCONNECT_MILLI < 1_000 ∧
    MATH_HYSTERESIS_MARGIN_MILLI < MATH_THETA_DECOY_MILLI := by
  decide

/-! ### Part 3: Closed-Domain Validation, Bounded SPRT/Hawkes & Fail-Closed Evaluation -/

def featureMaxMilliAt (idx : Nat) : Int :=
  if idx == 1 then Int.ofNat MATH_MAX_BURST_RATE_MILLI else Int.ofNat MATH_MAX_UNIT_FEATURE_MILLI

def isValidMilliFeature (idx : Nat) (v : FloatVal) : Bool :=
  match v with
  | .finite m => decide (0 ≤ m ∧ m ≤ featureMaxMilliAt idx)
  | .nan | .posInf | .negInf => false

def isValidMilliFeatureAux (idx : Nat) : List FloatVal → Bool
  | [] => true
  | f :: fs => isValidMilliFeature idx f && isValidMilliFeatureAux (idx + 1) fs

/-- Strict closed-domain validator matching `is_valid_milli_feature_domain` and
    `SignalFeatureVector::validate_domain`. Rejects non-finite, negative, out-of-range,
    or wrong-dimension feature vectors (never silently clamping). -/
def isValidMilliFeatureDomain (features : List FloatVal) : Bool :=
  decide (features.length = MATH_FEATURE_DIM) && isValidMilliFeatureAux 0 features

/-- Exact milli-scaled classifier matching `eval_milli_action` (`math_defense.rs`). -/
def evalMilliAction (riskMilli : Int) : ContainmentAction :=
  if riskMilli < 0 then .Disconnect
  else if riskMilli ≥ Int.ofNat MATH_THETA_DISCONNECT_MILLI then .Disconnect
  else if riskMilli ≥ Int.ofNat MATH_THETA_TARPIT_MILLI then .Tarpit
  else if riskMilli ≥ Int.ofNat MATH_THETA_RATE_LIMIT_MILLI then .RateLimit
  else if riskMilli ≥ Int.ofNat MATH_THETA_SLOWDOWN_MILLI then .Slowdown
  else if riskMilli ≥ Int.ofNat MATH_THETA_DECOY_MILLI then .Decoy
  else .Allow

/-- Fail-closed FloatVal risk classifier: non-finite, negative, or `> 1000` yields `.Disconnect`. -/
def evalFloatRiskAction : FloatVal → ContainmentAction
  | .finite m =>
    if 0 ≤ m ∧ m ≤ 1000 then evalMilliAction m else .Disconnect
  | .nan | .posInf | .negInf => .Disconnect

def clampInt (x lo hi : Int) : Int :=
  if x < lo then lo else if x > hi then hi else x

/-- Exact bounded Wald SPRT / CUSUM transition matching `clamp_sprt_step_milli`. -/
def clampSprtStepMilli (prevSMilli gammaMilli ellMilli sMaxMilli : Int) : Int :=
  let sMax := max 0 sMaxMilli
  let prev := clampInt prevSMilli 0 sMax
  let gamma := clampInt gammaMilli 0 1000
  let decayed := (prev * gamma) / 1000
  clampInt (decayed + ellMilli) 0 sMax

/-- Exact bounded Hawkes burst intensity transition matching `clamp_hawkes_step_milli`. -/
def clampHawkesStepMilli
    (prevLambdaMilli lambda0Milli decayMilli betaMilli : Int)
    (suspicious : Bool)
    (lambdaMaxMilli : Int) : Int :=
  let base := max 0 lambda0Milli
  let maxL := max base lambdaMaxMilli
  let excess := max 0 (prevLambdaMilli - base)
  let decay := clampInt decayMilli 0 1000
  let excite := if suspicious then max 0 betaMilli else 0
  clampInt (base + (excess * decay) / 1000 + excite) base maxL

structure MathDefenseEvalInput where
  subjectNonEmpty : Bool
  configValid : Bool
  latchedQuarantine : Bool
  features : List FloatVal
  riskScore : FloatVal
  clockSkewRegressionMs : Nat
  detFloor : ContainmentAction
  killswitchTripped : Bool
  deriving DecidableEq, Repr

/-- Unified fail-closed, monotonic mathematical defense evaluation (`evaluate_subject`). -/
def evaluateMathDefenseAction (inp : MathDefenseEvalInput) : ContainmentAction :=
  let failClosed :=
    !inp.subjectNonEmpty ||
    !inp.configValid ||
    inp.latchedQuarantine ||
    inp.killswitchTripped ||
    !isValidMilliFeatureDomain inp.features ||
    !inp.riskScore.isFinite ||
    decide (inp.clockSkewRegressionMs > MATH_MAX_CLOCK_SKEW_REGRESSION_MS)
  if failClosed then
    .Disconnect
  else
    let mathAction := evalFloatRiskAction inp.riskScore
    inp.detFloor.tighten mathAction

/-! ### Part 4: Multi-Agent Counter-Swarm Coordination Model (`counter_swarm.rs`) -/

structure CounterSwarmAgentReportSpec where
  role : CounterSwarmRole
  armRole : ArmRole
  engaged : Bool
  recommendedAction : ContainmentAction
  deriving DecidableEq, Repr

structure CounterSwarmResponseSpec where
  boundary : ContainmentBoundary
  finalAction : ContainmentAction
  decoyEngaged : Bool
  slowdownEngaged : Bool
  rateLimitEngaged : Bool
  tarpitEngaged : Bool
  disconnectEngaged : Bool
  quarantined : Bool
  killswitchTripped : Bool
  reports : List CounterSwarmAgentReportSpec
  deriving DecidableEq, Repr

def buildCounterSwarmReports (detFloor finalAction : ContainmentAction) :
    List CounterSwarmAgentReportSpec :=
  [ { role := .SensorAgent
      armRole := CounterSwarmRole.SensorAgent.armRole
      engaged := true
      recommendedAction := detFloor }
  , { role := .MathArbiterAgent
      armRole := CounterSwarmRole.MathArbiterAgent.armRole
      engaged := true
      recommendedAction := finalAction }
  , { role := .DecoyDeceptionAgent
      armRole := CounterSwarmRole.DecoyDeceptionAgent.armRole
      engaged := decide (finalAction ≥ .Decoy)
      recommendedAction := if finalAction ≥ .Decoy then .Decoy else .Allow }
  , { role := .ThrottlePacingAgent
      armRole := CounterSwarmRole.ThrottlePacingAgent.armRole
      engaged := decide (finalAction ≥ .Slowdown)
      recommendedAction :=
        if finalAction ≥ .RateLimit then .RateLimit
        else if finalAction == .Slowdown then .Slowdown
        else .Allow }
  , { role := .TarpitStallAgent
      armRole := CounterSwarmRole.TarpitStallAgent.armRole
      engaged := (finalAction == .Tarpit)
      recommendedAction := if finalAction == .Tarpit then .Tarpit else .Allow }
  , { role := .DisconnectQuarantineAgent
      armRole := CounterSwarmRole.DisconnectQuarantineAgent.armRole
      engaged := (finalAction == .Disconnect)
      recommendedAction := if finalAction == .Disconnect then .Disconnect else .Allow }
  ]

def coordinateCounterSwarm
    (boundary : ContainmentBoundary)
    (inp : MathDefenseEvalInput) : CounterSwarmResponseSpec :=
  let finalAction := evaluateMathDefenseAction inp
  { boundary := boundary
    finalAction := finalAction
    decoyEngaged := decide (finalAction ≥ .Decoy)
    slowdownEngaged := decide (finalAction ≥ .Slowdown)
    rateLimitEngaged := decide (finalAction ≥ .RateLimit)
    tarpitEngaged := (finalAction == .Tarpit)
    disconnectEngaged := (finalAction == .Disconnect)
    quarantined := inp.latchedQuarantine || (finalAction == .Disconnect)
    killswitchTripped := inp.killswitchTripped || (finalAction == .Disconnect)
    reports := buildCounterSwarmReports inp.detFloor finalAction }

/-! ### Part 5: Helper Lemmas & Six Machine-Checked Master Theorems -/

private theorem isValidMilliFeature_nonfinite (idx : Nat) (f : FloatVal)
    (hNf : f.isFinite = false) : isValidMilliFeature idx f = false := by
  cases f with
  | finite _ => simp [FloatVal.isFinite] at hNf
  | nan => rfl
  | posInf => rfl
  | negInf => rfl

private theorem isValidMilliFeatureAux_false_of_mem_nonfinite :
    ∀ {xs : List FloatVal} {idx : Nat} {f : FloatVal},
      f ∈ xs → f.isFinite = false → isValidMilliFeatureAux idx xs = false
  | [], _, _, hx, _ => by cases hx
  | a :: as, idx, f, hx, hNf => by
    unfold isValidMilliFeatureAux
    cases hx with
    | head =>
      rw [isValidMilliFeature_nonfinite idx a hNf]
      rfl
    | tail _ hm =>
      have hRec := isValidMilliFeatureAux_false_of_mem_nonfinite (idx := idx + 1) hm hNf
      simp [hRec]

private theorem isValidMilliFeatureAux_false_of_getElem? :
    ∀ {xs : List FloatVal} {idx i : Nat} {f : FloatVal},
      xs[i]? = some f →
      isValidMilliFeature (idx + i) f = false →
      isValidMilliFeatureAux idx xs = false
  | [], _, _, _, hGet, _ => by simp at hGet
  | a :: as, idx, 0, f, hGet, hBad => by
    simp only [List.getElem?_cons_zero] at hGet
    injection hGet with hEq
    subst hEq
    simp only [Nat.add_zero] at hBad
    unfold isValidMilliFeatureAux
    simp [hBad]
  | a :: as, idx, i + 1, f, hGet, hBad => by
    simp only [List.getElem?_cons_succ] at hGet
    have hBad' : isValidMilliFeature ((idx + 1) + i) f = false := by
      have hAssoc : (idx + 1) + i = idx + (i + 1) := by omega
      rw [hAssoc]
      exact hBad
    have hRec := isValidMilliFeatureAux_false_of_getElem? (xs := as) (idx := idx + 1) (i := i) hGet hBad'
    unfold isValidMilliFeatureAux
    simp [hRec]

/-- **Theorem 1 (`containment_action_total_order`)**:
    `ContainmentAction` is a strict total order on `{0..5}` (`Allow < Decoy < Slowdown <
    RateLimit < Tarpit < Disconnect`), `LE` is reflexive, antisymmetric, transitive, and
    total, and `tighten` is the commutative associative lattice join (`max`). -/
theorem containment_action_total_order (a b c : ContainmentAction) :
    ContainmentAction.Allow < ContainmentAction.Decoy ∧
    ContainmentAction.Decoy < ContainmentAction.Slowdown ∧
    ContainmentAction.Slowdown < ContainmentAction.RateLimit ∧
    ContainmentAction.RateLimit < ContainmentAction.Tarpit ∧
    ContainmentAction.Tarpit < ContainmentAction.Disconnect ∧
    (a ≤ a) ∧
    (a ≤ b → b ≤ a → a = b) ∧
    (a ≤ b → b ≤ c → a ≤ c) ∧
    (a ≤ b ∨ b ≤ a) ∧
    (a.tighten b = b.tighten a) := by
  refine ⟨by decide, by decide, by decide, by decide, by decide, ?_, ?_, ?_, ?_, ?_⟩
  · cases a <;> decide
  · cases a <;> cases b <;> decide
  · cases a <;> cases b <;> cases c <;> decide
  · cases a <;> cases b <;> decide
  · cases a <;> cases b <;> rfl

/-- **Theorem 2 (`counter_swarm_roles_complete`)**:
    All 6 specialized counter-swarm roles are enumerated by `CounterSwarmRole.all`, project to
    valid 18-variant `ArmRole` entries without extending `ArmRole`, and every
    `coordinateCounterSwarm` response contains reports for all 6 roles. -/
theorem counter_swarm_roles_complete
    (boundary : ContainmentBoundary)
    (inp : MathDefenseEvalInput)
    (r : CounterSwarmRole) :
    CounterSwarmRole.all.length = 6 ∧
    r ∈ CounterSwarmRole.all ∧
    r.armRole ∈ ArmRole.all ∧
    (coordinateCounterSwarm boundary inp).reports.length = 6 ∧
    r ∈ (coordinateCounterSwarm boundary inp).reports.map (·.role) := by
  refine ⟨rfl, ?_, ?_, rfl, ?_⟩
  · cases r <;> simp [CounterSwarmRole.all]
  · cases r <;> simp [CounterSwarmRole.armRole, ArmRole.all]
  · cases r <;> simp [coordinateCounterSwarm, buildCounterSwarmReports]

/-- **Theorem 3 (`math_defense_strict_tighten_only`)**:
    Mathematical defense evaluation is strictly monotonic / tighten-only over `detFloor`:
    1. `detFloor ≤ evaluateMathDefenseAction inp` (never weakens a deterministic floor).
    2. If `detFloor = .Disconnect`, the result is ALWAYS `.Disconnect`.
    3. `detFloor.tighten mathAct` bounds both `detFloor` and `mathAct` from above and is
       symmetric and idempotent. -/
theorem math_defense_strict_tighten_only
    (inp : MathDefenseEvalInput) (mathAct : ContainmentAction) :
    inp.detFloor ≤ evaluateMathDefenseAction inp ∧
    (inp.detFloor = .Disconnect → evaluateMathDefenseAction inp = .Disconnect) ∧
    (inp.detFloor ≤ inp.detFloor.tighten mathAct ∧
     mathAct ≤ inp.detFloor.tighten mathAct) ∧
    (inp.detFloor.tighten inp.detFloor = inp.detFloor) := by
  refine ⟨?_, ?_, ?_, ?_⟩
  · unfold evaluateMathDefenseAction
    dsimp only
    split
    · cases inp.detFloor <;> decide
    · cases inp.detFloor <;> cases evalFloatRiskAction inp.riskScore <;> decide
  · intro hDisc
    unfold evaluateMathDefenseAction
    dsimp only
    split
    · rfl
    · rw [hDisc]
      cases evalFloatRiskAction inp.riskScore <;> rfl
  · cases inp.detFloor <;> cases mathAct <;> decide
  · cases inp.detFloor <;> rfl

/-- **Theorem 4 (`math_defense_fail_closed_non_finite_and_bounds`)**:
    Every anomaly in input validity or control plane fails closed to `.Disconnect`:
    1. Any non-finite (`nan`, `posInf`, `negInf`) feature value
    2. Any negative or out-of-domain finite feature value (`isValidMilliFeature i f = false`)
    3. Feature dimension mismatch (`features.length ≠ MATH_FEATURE_DIM`)
    4. Non-finite `riskScore`
    5. Negative or `> 1000` finite `riskScore`
    6. Clock regression exceeding `MATH_MAX_CLOCK_SKEW_REGRESSION_MS`
    7. `killswitchTripped = true`, `latchedQuarantine = true`, `configValid = false`, or `subjectNonEmpty = false` -/
theorem math_defense_fail_closed_non_finite_and_bounds (inp : MathDefenseEvalInput) :
    ((∃ f ∈ inp.features, f.isFinite = false) → evaluateMathDefenseAction inp = .Disconnect) ∧
    ((∃ i f, inp.features[i]? = some f ∧ isValidMilliFeature i f = false) →
      evaluateMathDefenseAction inp = .Disconnect) ∧
    (inp.features.length ≠ MATH_FEATURE_DIM → evaluateMathDefenseAction inp = .Disconnect) ∧
    (inp.riskScore.isFinite = false → evaluateMathDefenseAction inp = .Disconnect) ∧
    ((∃ m, inp.riskScore = .finite m ∧ (m < 0 ∨ m > 1000)) →
      evaluateMathDefenseAction inp = .Disconnect) ∧
    (inp.clockSkewRegressionMs > MATH_MAX_CLOCK_SKEW_REGRESSION_MS →
      evaluateMathDefenseAction inp = .Disconnect) ∧
    (inp.killswitchTripped = true → evaluateMathDefenseAction inp = .Disconnect) ∧
    (inp.latchedQuarantine = true → evaluateMathDefenseAction inp = .Disconnect) ∧
    (inp.configValid = false → evaluateMathDefenseAction inp = .Disconnect) ∧
    (inp.subjectNonEmpty = false → evaluateMathDefenseAction inp = .Disconnect) := by
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · rintro ⟨f, hf, hNf⟩
    have hAux := isValidMilliFeatureAux_false_of_mem_nonfinite (idx := 0) hf hNf
    have hDom : isValidMilliFeatureDomain inp.features = false := by
      simp [isValidMilliFeatureDomain, hAux]
    simp [evaluateMathDefenseAction, hDom]
  · rintro ⟨i, f, hGet, hBad⟩
    have hBad0 : isValidMilliFeature (0 + i) f = false := by simpa using hBad
    have hAux := isValidMilliFeatureAux_false_of_getElem? (idx := 0) (i := i) hGet hBad0
    have hDom : isValidMilliFeatureDomain inp.features = false := by
      simp [isValidMilliFeatureDomain, hAux]
    simp [evaluateMathDefenseAction, hDom]
  · intro hLen
    have hF : decide (inp.features.length = MATH_FEATURE_DIM) = false := decide_eq_false hLen
    have hDom : isValidMilliFeatureDomain inp.features = false := by
      simp [isValidMilliFeatureDomain, hF]
    simp [evaluateMathDefenseAction, hDom]
  · intro hNf
    simp [evaluateMathDefenseAction, hNf]
  · rintro ⟨m, hEq, hOut⟩
    unfold evaluateMathDefenseAction
    dsimp only
    split
    · rfl
    · have hEval : evalFloatRiskAction inp.riskScore = .Disconnect := by
        rw [hEq]
        unfold evalFloatRiskAction
        have hNot : ¬ (0 ≤ m ∧ m ≤ 1000) := by omega
        simp [hNot]
      rw [hEval]
      cases inp.detFloor <;> rfl
  · intro hSkew
    have hDec : decide (inp.clockSkewRegressionMs > MATH_MAX_CLOCK_SKEW_REGRESSION_MS) = true :=
      decide_eq_true hSkew
    simp [evaluateMathDefenseAction, hDec]
  · intro hKs; simp [evaluateMathDefenseAction, hKs]
  · intro hLat; simp [evaluateMathDefenseAction, hLat]
  · intro hCfg; simp [evaluateMathDefenseAction, hCfg]
  · intro hSub; simp [evaluateMathDefenseAction, hSub]

private theorem clampInt_bounds (x lo hi : Int) (hLoHi : lo ≤ hi) :
    lo ≤ clampInt x lo hi ∧ clampInt x lo hi ≤ hi := by
  unfold clampInt
  split
  · exact ⟨Int.le_refl lo, hLoHi⟩
  · split <;> omega

private theorem clampInt_le_of_le (x lo hi bound : Int)
    (hLo : lo ≤ bound) (hx : x ≤ bound) :
    clampInt x lo hi ≤ bound := by
  unfold clampInt
  split
  · exact hLo
  · split <;> omega

private theorem int_mul_div_1000_le (a g : Int) (ha : 0 ≤ a) (_hg0 : 0 ≤ g) (hg1 : g ≤ 1000) :
    (a * g) / 1000 ≤ a := by
  have hMul : a * g ≤ a * 1000 := Int.mul_le_mul_of_nonneg_left hg1 ha
  have hDiv : (a * g) / 1000 ≤ (a * 1000) / 1000 := Int.ediv_le_ediv (by omega) hMul
  have hExact : (a * 1000) / 1000 = a := Int.mul_ediv_cancel a (by omega)
  omega

/-- **Theorem 5 (`sprt_hawkes_benign_decay_bounded`)**:
    1. `clampSprtStepMilli` unconditionally stays in `[0, max 0 sMax]`.
    2. `clampHawkesStepMilli` unconditionally stays in `[max 0 lambda0, max (max 0 lambda0) lambdaMax]`.
    3. Under benign steps (`ell ≤ 0` for SPRT; `suspicious = false` for Hawkes), neither
       statistic increases (`S_next ≤ S_prev` and `lambda_next ≤ lambda_prev`). -/
theorem sprt_hawkes_benign_decay_bounded
    (prevS gamma ell sMax prevL lambda0 decay beta lambdaMax : Int)
    (susp : Bool) :
    (0 ≤ clampSprtStepMilli prevS gamma ell sMax ∧
     clampSprtStepMilli prevS gamma ell sMax ≤ max 0 sMax) ∧
    (max 0 lambda0 ≤ clampHawkesStepMilli prevL lambda0 decay beta susp lambdaMax ∧
     clampHawkesStepMilli prevL lambda0 decay beta susp lambdaMax ≤
       max (max 0 lambda0) lambdaMax) ∧
    (0 ≤ prevS → prevS ≤ sMax → ell ≤ 0 →
      clampSprtStepMilli prevS gamma ell sMax ≤ prevS) ∧
    (0 ≤ lambda0 → lambda0 ≤ prevL → prevL ≤ lambdaMax →
      clampHawkesStepMilli prevL lambda0 decay beta false lambdaMax ≤ prevL) := by
  refine ⟨?_, ?_, ?_, ?_⟩
  · apply clampInt_bounds
    omega
  · apply clampInt_bounds
    omega
  · intro hS0 hSMax hEll
    unfold clampSprtStepMilli
    dsimp only
    have hPrevEq : clampInt prevS 0 (max 0 sMax) = prevS := by
      unfold clampInt
      split
      · omega
      · split <;> omega
    have hG0 : 0 ≤ clampInt gamma 0 1000 := (clampInt_bounds gamma 0 1000 (by omega)).1
    have hG1 : clampInt gamma 0 1000 ≤ 1000 := (clampInt_bounds gamma 0 1000 (by omega)).2
    have hDecLe : (clampInt prevS 0 (max 0 sMax) * clampInt gamma 0 1000) / 1000 ≤ prevS := by
      rw [hPrevEq]
      exact int_mul_div_1000_le prevS _ hS0 hG0 hG1
    apply clampInt_le_of_le
    · exact hS0
    · omega
  · intro hL0 hLow hHigh
    unfold clampHawkesStepMilli
    dsimp only
    have hExEq : max 0 (prevL - max 0 lambda0) = prevL - lambda0 := by omega
    have hD0 : 0 ≤ clampInt decay 0 1000 := (clampInt_bounds decay 0 1000 (by omega)).1
    have hD1 : clampInt decay 0 1000 ≤ 1000 := (clampInt_bounds decay 0 1000 (by omega)).2
    have hDivLe : (max 0 (prevL - max 0 lambda0) * clampInt decay 0 1000) / 1000 ≤ prevL - lambda0 := by
      rw [hExEq]
      exact int_mul_div_1000_le (prevL - lambda0) _ (by omega) hD0 hD1
    apply clampInt_le_of_le
    · omega
    · simp only [Bool.false_eq_true, ↓reduceIte]
      omega

/-- **Theorem 6 (`counter_swarm_boundary_strictly_confined`)**:
    Every counter-swarm response:
    1. Preserves the requested local/loopback boundary with `isStrictlyLocalOrLoopback = true`
       (never external network retaliation).
    2. Enforces `inp.detFloor ≤ resp.finalAction` (monotonic tighten-only).
    3. On `Allow` (benign traffic), engages zero containment actuators (`decoy`, `slowdown`,
       `rateLimit`, `tarpit`, `disconnect` are all `false`).
    4. On `Disconnect`, engages `disconnectEngaged = true`, `quarantined = true`, and
       `killswitchTripped = true`. -/
theorem counter_swarm_boundary_strictly_confined
    (boundary : ContainmentBoundary)
    (inp : MathDefenseEvalInput) :
    let resp := coordinateCounterSwarm boundary inp
    resp.boundary = boundary ∧
    resp.boundary.isStrictlyLocalOrLoopback = true ∧
    (resp.boundary = .LocalRuntime ∨ resp.boundary = .LoopbackProxy) ∧
    inp.detFloor ≤ resp.finalAction ∧
    (resp.finalAction = .Allow →
      resp.decoyEngaged = false ∧
      resp.slowdownEngaged = false ∧
      resp.rateLimitEngaged = false ∧
      resp.tarpitEngaged = false ∧
      resp.disconnectEngaged = false) ∧
    (resp.finalAction = .Disconnect →
      resp.disconnectEngaged = true ∧
      resp.quarantined = true ∧
      resp.killswitchTripped = true) := by
  dsimp only
  refine ⟨rfl, ?_, ?_, ?_, ?_, ?_⟩
  · cases boundary <;> rfl
  · cases boundary
    · exact Or.inl rfl
    · exact Or.inr rfl
  · exact (math_defense_strict_tighten_only inp .Allow).1
  · intro hAllow
    dsimp only [coordinateCounterSwarm] at hAllow
    simp [coordinateCounterSwarm, hAllow]
    decide
  · intro hDisc
    dsimp only [coordinateCounterSwarm] at hDisc
    simp [coordinateCounterSwarm, hDisc]

/-! ### Part 6: Non-Vacuity Witnesses (`rfl` / `decide`) -/

section NonVacuityWitnesses

private def benignSampleFeatures : List FloatVal :=
  [ .finite 250, .finite 1000, .finite 20, .finite 20, .finite 20, .finite 10 ]

example :
    evaluateMathDefenseAction
      { subjectNonEmpty := true
      , configValid := true
      , latchedQuarantine := false
      , features := benignSampleFeatures
      , riskScore := .finite 50
      , clockSkewRegressionMs := 0
      , detFloor := .Allow
      , killswitchTripped := false } = .Allow := by
  rfl

example :
    evaluateMathDefenseAction
      { subjectNonEmpty := true
      , configValid := true
      , latchedQuarantine := false
      , features := [ .finite 250, .nan, .finite 20, .finite 20, .finite 20, .finite 10 ]
      , riskScore := .finite 50
      , clockSkewRegressionMs := 0
      , detFloor := .Allow
      , killswitchTripped := false } = .Disconnect := by
  rfl

example :
    evaluateMathDefenseAction
      { subjectNonEmpty := true
      , configValid := true
      , latchedQuarantine := false
      , features := [ .finite (-1), .finite 1000, .finite 20, .finite 20, .finite 20, .finite 10 ]
      , riskScore := .finite 50
      , clockSkewRegressionMs := 0
      , detFloor := .Allow
      , killswitchTripped := false } = .Disconnect := by
  rfl

example :
    evalMilliAction 0 = .Allow ∧
    evalMilliAction 220 = .Decoy ∧
    evalMilliAction 380 = .Slowdown ∧
    evalMilliAction 550 = .RateLimit ∧
    evalMilliAction 720 = .Tarpit ∧
    evalMilliAction 880 = .Disconnect ∧
    evalMilliAction (-1) = .Disconnect := by
  decide

example :
    clampSprtStepMilli 10_000 850 (-750) 64_000 = 7_750 ∧
    clampHawkesStepMilli 5_000 1_000 500 2_500 false 128_000 = 3_000 ∧
    clampHawkesStepMilli 1_000 1_000 1_000 2_500 true 128_000 = 3_500 := by
  decide

example :
    (coordinateCounterSwarm .LoopbackProxy
      { subjectNonEmpty := true
      , configValid := true
      , latchedQuarantine := false
      , features := benignSampleFeatures
      , riskScore := .finite 750
      , clockSkewRegressionMs := 0
      , detFloor := .Allow
      , killswitchTripped := false }).tarpitEngaged = true := by
  rfl

end NonVacuityWitnesses

end AgentOctopusFormal
