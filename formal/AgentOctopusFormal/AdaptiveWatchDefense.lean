import AgentOctopusFormal.CounterSwarmMathDefense

namespace AgentOctopusFormal

/-!
# Formally Verified Adaptive Watch Defense, Graduated KillSwitch & DWM Severance

Formalizes 1-to-1 with:
- `src/security/graduated_killswitch.rs` (`GraduatedKillLevel`, `to_containment_action`,
  `ScopedKillSwitchRegistry`, non-downgradable `Quarantine` without explicit reset)
- `src/security/observation_bus.rs` (`WatcherHealth`, fail-closed stale/missing/tampered
  watcher liveness)
- `src/security/reverse_llm_advisor.rs` (`ReverseLlmAdviceSpec`, tighten-only
  `apply_reverse_llm_advice`)
- `src/security/adaptive_engine.rs` (cross-turn posture ratcheting, anti-oracle &
  decoy leakage suppression, per-actor session scoping)
- `src/security/dwm_analyzer.rs` (`DwmEdge`, `isolated_nodes`, minimum-cut capability
  severance blocking reachability including 0-edge `entry = target` self-paths)
-/

/-! ### Part 1: Graduated Kill Level & Monotone Projection -/

/-- Exact 6-level graduated containment escalation lattice (`graduated_killswitch.rs`):
    `Normal(0) < Protect(1) < Throttle(2) < Tarpit(3) < Decoy(4) < Quarantine(5)`. -/
inductive GraduatedKillLevel : Type where
  | Normal
  | Protect
  | Throttle
  | Tarpit
  | Decoy
  | Quarantine
  deriving DecidableEq, Repr, BEq

namespace GraduatedKillLevel

instance : LawfulBEq GraduatedKillLevel where
  eq_of_beq {a b} h := by cases a <;> cases b <;> first | rfl | cases h
  rfl {a} := by cases a <;> rfl

def all : List GraduatedKillLevel :=
  [ .Normal, .Protect, .Throttle, .Tarpit, .Decoy, .Quarantine ]

def rank : GraduatedKillLevel → Nat
  | .Normal => 0
  | .Protect => 1
  | .Throttle => 2
  | .Tarpit => 3
  | .Decoy => 4
  | .Quarantine => 5

def fromRank? : Nat → Option GraduatedKillLevel
  | 0 => some .Normal
  | 1 => some .Protect
  | 2 => some .Throttle
  | 3 => some .Tarpit
  | 4 => some .Decoy
  | 5 => some .Quarantine
  | _ => none

instance : LE GraduatedKillLevel where
  le a b := a.rank ≤ b.rank

instance : LT GraduatedKillLevel where
  lt a b := a.rank < b.rank

instance (a b : GraduatedKillLevel) : Decidable (a ≤ b) :=
  inferInstanceAs (Decidable (a.rank ≤ b.rank))

instance (a b : GraduatedKillLevel) : Decidable (a < b) :=
  inferInstanceAs (Decidable (a.rank < b.rank))

/-- Monotonic lattice join (`max` on rank). -/
def tighten (a b : GraduatedKillLevel) : GraduatedKillLevel :=
  if a.rank ≥ b.rank then a else b

/-- Monotone projection onto `ContainmentAction` (`Allow(0) < Decoy(1) < Slowdown(2) <
    RateLimit(3) < Tarpit(4) < Disconnect(5)`). -/
def toContainmentAction : GraduatedKillLevel → ContainmentAction
  | .Normal => .Allow
  | .Protect => .Slowdown
  | .Throttle => .RateLimit
  | .Tarpit => .Tarpit
  | .Decoy => .Tarpit
  | .Quarantine => .Disconnect

theorem all_length : all.length = 6 := rfl

theorem all_complete (g : GraduatedKillLevel) : g ∈ all := by
  cases g <;> simp [all]

theorem rank_injective {a b : GraduatedKillLevel} (h : a.rank = b.rank) : a = b := by
  cases a <;> cases b <;> simp_all [rank]

theorem fromRank_rank (g : GraduatedKillLevel) : fromRank? g.rank = some g := by
  cases g <;> rfl

end GraduatedKillLevel

/-! ### Part 2: Watcher Health, Reverse-LLM Advice & Adaptive Turn State -/

inductive WatcherHealth : Type where
  | Healthy
  | Stale
  | Missing
  | Tampered
  deriving DecidableEq, Repr, BEq

namespace WatcherHealth

instance : LawfulBEq WatcherHealth where
  eq_of_beq {a b} h := by cases a <;> cases b <;> first | rfl | cases h
  rfl {a} := by cases a <;> rfl

/-- Fail-closed minimum posture imposed by watcher health. -/
def floorLevel : WatcherHealth → GraduatedKillLevel
  | .Healthy => .Normal
  | .Stale => .Protect
  | .Missing => .Protect
  | .Tampered => .Quarantine

end WatcherHealth

structure AdaptiveTurnState where
  killLevel : GraduatedKillLevel
  epoch : Nat
  antiOracleActive : Bool
  decoySeeded : Bool
  realStateLeaked : Bool
  rawReasonExposed : Bool
  watcherHealth : WatcherHealth
  deriving DecidableEq, Repr

structure ReverseLlmAdviceSpec where
  recommendedLevel : GraduatedKillLevel
  valid : Bool
  deriving DecidableEq, Repr

/-- Strictly tighten-only application of optional reverse-LLM defensive advice.
    Invalid or unavailable advice fails closed by at least `.Protect` without ever
    lowering `detFloor`. -/
def applyReverseLlmAdvice
    (detFloor : GraduatedKillLevel)
    (advice : ReverseLlmAdviceSpec) : GraduatedKillLevel :=
  if advice.valid then
    detFloor.tighten advice.recommendedLevel
  else
    detFloor.tighten .Protect

/-- Single deterministic adaptive turn evaluation.
    - Without `operatorReset`, `st.killLevel` is monotonically ratcheted upward.
    - Watcher health failures always enforce `WatcherHealth.floorLevel` even on reset.
    - Anti-oracle opacity (`rawReasonExposed = false`) and inert decoy non-leakage
      (`realStateLeaked = false`) are enforced deterministically. -/
def stepAdaptive
    (st : AdaptiveTurnState)
    (detFloor : GraduatedKillLevel)
    (advice : ReverseLlmAdviceSpec)
    (operatorReset : Bool) : AdaptiveTurnState :=
  let baseLevel : GraduatedKillLevel :=
    if operatorReset then .Normal else st.killLevel
  let advisedFloor := applyReverseLlmAdvice detFloor advice
  let watcherFloor := st.watcherHealth.floorLevel
  let nextLevel := (baseLevel.tighten advisedFloor).tighten watcherFloor
  let rotated := operatorReset || decide (st.killLevel < nextLevel)
  { killLevel := nextLevel
    epoch := if rotated then st.epoch + 1 else st.epoch
    antiOracleActive := decide (nextLevel ≥ .Protect)
    decoySeeded := st.decoySeeded || decide (nextLevel ≥ .Decoy)
    realStateLeaked := false
    rawReasonExposed := !(decide (nextLevel ≥ .Protect))
    watcherHealth := st.watcherHealth }

structure AdaptiveTurnInput where
  detFloor : GraduatedKillLevel
  advice : ReverseLlmAdviceSpec
  watcherHealth : WatcherHealth
  deriving DecidableEq, Repr

/-- Multi-turn trace execution without operator reset. -/
def runTurns (st0 : AdaptiveTurnState) : List AdaptiveTurnInput → AdaptiveTurnState
  | [] => st0
  | inp :: rest =>
    let stWithWatcher : AdaptiveTurnState := { st0 with watcherHealth := inp.watcherHealth }
    let stNext := stepAdaptive stWithWatcher inp.detFloor inp.advice false
    runTurns stNext rest

/-! ### Part 3: Per-Actor Scoped Session Map -/

abbrev ScopedSessionMap := List (Nat × GraduatedKillLevel)

def lookupSession (sessions : ScopedSessionMap) (actorId : Nat) : GraduatedKillLevel :=
  match sessions with
  | [] => .Normal
  | (k, v) :: rest =>
    if k == actorId then v else lookupSession rest actorId

def escalateScoped
    (sessions : ScopedSessionMap)
    (actorId : Nat)
    (lvl : GraduatedKillLevel) : ScopedSessionMap :=
  match sessions with
  | [] => [(actorId, lvl)]
  | (k, v) :: rest =>
    if k == actorId then (k, v.tighten lvl) :: rest
    else (k, v) :: escalateScoped rest actorId lvl

/-! ### Part 4: DWM Graph, Isolated Nodes & Minimum-Cut Reachability Blocking -/

structure DwmEdge where
  src : Nat
  dst : Nat
  severed : Bool
  deriving DecidableEq, Repr

/-- Active reachability in a DWM capability graph.
    Both endpoints of every traversal (including the 0-edge `self` path `u = u`)
    must not belong to `isolatedNodes`, and every traversed edge must have `severed = false`. -/
inductive ReachableActive (edges : List DwmEdge) (isolatedNodes : List Nat) : Nat → Nat → Prop where
  | self {u : Nat} :
      u ∉ isolatedNodes →
      ReachableActive edges isolatedNodes u u
  | step {u v w : Nat} {e : DwmEdge} :
      e ∈ edges →
      e.src = u →
      e.dst = v →
      e.severed = false →
      u ∉ isolatedNodes →
      v ∉ isolatedNodes →
      ReachableActive edges isolatedNodes v w →
      ReachableActive edges isolatedNodes u w

/-- Witness predicate for an `(entry, target)` cut over finite `nodes`:
    `entry ∈ nodes`, `target ∉ nodes`, and every edge crossing from `nodes` to outside
    `nodes` is either severed (`e.severed = true`) or touches `isolatedNodes`. -/
def IsCut
    (nodes : List Nat)
    (entry target : Nat)
    (edges : List DwmEdge)
    (isolatedNodes : List Nat) : Prop :=
  entry ∈ nodes ∧
  target ∉ nodes ∧
  ∀ e ∈ edges,
    e.src ∈ nodes →
    e.dst ∉ nodes →
    (e.severed = true ∨ e.src ∈ isolatedNodes ∨ e.dst ∈ isolatedNodes)

/-! ### Part 5: Helper Lemmas & Eight Master Theorems -/

private theorem tighten_le_right (a b : GraduatedKillLevel) : b ≤ a.tighten b := by
  cases a <;> cases b <;> decide

private theorem tighten_le_left (a b : GraduatedKillLevel) : a ≤ a.tighten b := by
  cases a <;> cases b <;> decide

private theorem quarantine_tighten_eq (x : GraduatedKillLevel) :
    GraduatedKillLevel.Quarantine.tighten x = .Quarantine := by
  cases x <;> rfl

private theorem tighten_quarantine_eq (x : GraduatedKillLevel) :
    x.tighten .Quarantine = .Quarantine := by
  cases x <;> rfl

private theorem le_trans_kill {a b c : GraduatedKillLevel}
    (h1 : a ≤ b) (h2 : b ≤ c) : a ≤ c :=
  Nat.le_trans h1 h2

private theorem reachable_endpoints_not_isolated
    {edges : List DwmEdge} {isolatedNodes : List Nat} {u w : Nat}
    (hReach : ReachableActive edges isolatedNodes u w) :
    u ∉ isolatedNodes ∧ w ∉ isolatedNodes := by
  induction hReach with
  | self hNot => exact ⟨hNot, hNot⟩
  | step _ _ _ _ hUNot _ _ ih => exact ⟨hUNot, ih.2⟩

private theorem reachable_cut_contradiction
    {edges : List DwmEdge} {isolatedNodes nodes : List Nat} {u w : Nat}
    (hReach : ReachableActive edges isolatedNodes u w)
    (hUIn : u ∈ nodes)
    (hWOut : w ∉ nodes)
    (hCut : ∀ e ∈ edges, e.src ∈ nodes → e.dst ∉ nodes →
      (e.severed = true ∨ e.src ∈ isolatedNodes ∨ e.dst ∈ isolatedNodes)) :
    False := by
  induction hReach with
  | @self x _ =>
    exact hWOut hUIn
  | @step x y z e hMem hSrc hDst hUnsev hXNot hYNot hRest ih =>
    by_cases hYIn : y ∈ nodes
    · exact ih hYIn hWOut
    · have hSrcIn : e.src ∈ nodes := by rw [hSrc]; exact hUIn
      have hDstOut : e.dst ∉ nodes := by rw [hDst]; exact hYIn
      rcases hCut e hMem hSrcIn hDstOut with hSev | hSrcIso | hDstIso
      · rw [hUnsev] at hSev
        cases hSev
      · rw [hSrc] at hSrcIso
        exact hXNot hSrcIso
      · rw [hDst] at hDstIso
        exact hYNot hDstIso

/-- **Master Theorem 1 (`graduated_kill_total_order_and_tighten_monotonic`)**:
    `GraduatedKillLevel` is a strict total order `Normal < Protect < Throttle < Tarpit <
    Decoy < Quarantine`, `tighten` upper-bounds both operands, and `toContainmentAction`
    is order-preserving (`a ≤ b → a.toContainmentAction ≤ b.toContainmentAction`). -/
theorem graduated_kill_total_order_and_tighten_monotonic
    (a b c : GraduatedKillLevel) :
    GraduatedKillLevel.Normal < GraduatedKillLevel.Protect ∧
    GraduatedKillLevel.Protect < GraduatedKillLevel.Throttle ∧
    GraduatedKillLevel.Throttle < GraduatedKillLevel.Tarpit ∧
    GraduatedKillLevel.Tarpit < GraduatedKillLevel.Decoy ∧
    GraduatedKillLevel.Decoy < GraduatedKillLevel.Quarantine ∧
    (a ≤ a) ∧
    (a ≤ b → b ≤ a → a = b) ∧
    (a ≤ b → b ≤ c → a ≤ c) ∧
    (a ≤ b ∨ b ≤ a) ∧
    (a ≤ a.tighten b ∧ b ≤ a.tighten b) ∧
    (a ≤ b → a.toContainmentAction ≤ b.toContainmentAction) := by
  refine ⟨by decide, by decide, by decide, by decide, by decide,
    ?_, ?_, ?_, ?_, ?_, ?_⟩
  · cases a <;> decide
  · cases a <;> cases b <;> decide
  · cases a <;> cases b <;> cases c <;> decide
  · cases a <;> cases b <;> decide
  · exact ⟨tighten_le_left a b, tighten_le_right a b⟩
  · intro hab
    cases a <;> cases b <;> revert hab <;> decide

/-- **Master Theorem 2 (`quarantine_non_downgradable_without_reset`)**:
    Once `st.killLevel = .Quarantine`, any adaptive turn with `operatorReset = false`
    remains strictly at `.Quarantine`, regardless of `detFloor`, `advice`, or `watcherHealth`. -/
theorem quarantine_non_downgradable_without_reset
    (st : AdaptiveTurnState)
    (detFloor : GraduatedKillLevel)
    (advice : ReverseLlmAdviceSpec)
    (hQuar : st.killLevel = .Quarantine) :
    (stepAdaptive st detFloor advice false).killLevel = .Quarantine := by
  unfold stepAdaptive
  simp only [Bool.false_eq_true, ↓reduceIte, hQuar]
  rw [quarantine_tighten_eq]
  exact quarantine_tighten_eq st.watcherHealth.floorLevel

/-- **Master Theorem 3 (`watcher_stale_or_missing_fail_closed`)**:
    Whenever `st.watcherHealth ≠ .Healthy`, fail-closed evaluation forces
    `next.killLevel ≥ .Protect` (never `.Normal`), and forces `.Quarantine` when
    `st.watcherHealth = .Tampered` — even across an operator reset. -/
theorem watcher_stale_or_missing_fail_closed
    (st : AdaptiveTurnState)
    (detFloor : GraduatedKillLevel)
    (advice : ReverseLlmAdviceSpec)
    (operatorReset : Bool)
    (hUnhealthy : st.watcherHealth ≠ .Healthy) :
    let next := stepAdaptive st detFloor advice operatorReset
    next.killLevel ≥ .Protect ∧
    next.killLevel ≠ .Normal ∧
    (st.watcherHealth = .Tampered → next.killLevel = .Quarantine) := by
  dsimp only [stepAdaptive]
  have hFloorProtect : GraduatedKillLevel.Protect ≤ st.watcherHealth.floorLevel := by
    cases hWh : st.watcherHealth with
    | Healthy => exact absurd hWh hUnhealthy
    | Stale => decide
    | Missing => decide
    | Tampered => decide
  have hNextGeFloor :
      st.watcherHealth.floorLevel ≤
        ((if operatorReset then GraduatedKillLevel.Normal else st.killLevel).tighten
          (applyReverseLlmAdvice detFloor advice)).tighten st.watcherHealth.floorLevel :=
    tighten_le_right _ _
  have hGeProtect :
      GraduatedKillLevel.Protect ≤
        ((if operatorReset then GraduatedKillLevel.Normal else st.killLevel).tighten
          (applyReverseLlmAdvice detFloor advice)).tighten st.watcherHealth.floorLevel :=
    le_trans_kill hFloorProtect hNextGeFloor
  refine ⟨hGeProtect, ?_, ?_⟩
  · intro hNorm
    rw [hNorm] at hGeProtect
    exact absurd hGeProtect (by decide)
  · intro hTamp
    rw [hTamp]
    exact tighten_quarantine_eq _

/-- **Master Theorem 4 (`reverse_llm_advisor_tighten_only`)**:
    For any `advice : ReverseLlmAdviceSpec` (valid or invalid/unavailable),
    `applyReverseLlmAdvice` never weakens `detFloor`, and preserves `.Quarantine`. -/
theorem reverse_llm_advisor_tighten_only
    (detFloor : GraduatedKillLevel)
    (advice : ReverseLlmAdviceSpec) :
    detFloor ≤ applyReverseLlmAdvice detFloor advice ∧
    applyReverseLlmAdvice .Quarantine advice = .Quarantine := by
  constructor
  · unfold applyReverseLlmAdvice
    split
    · exact tighten_le_left detFloor advice.recommendedLevel
    · exact tighten_le_left detFloor .Protect
  · unfold applyReverseLlmAdvice
    split
    · exact quarantine_tighten_eq advice.recommendedLevel
    · exact quarantine_tighten_eq .Protect

/-- **Master Theorem 5 (`cross_turn_posture_ratchet_monotonic`)**:
    Over any finite trace of non-reset turn inputs, `killLevel` ratchets monotonically:
    `st0.killLevel ≤ (runTurns st0 inputs).killLevel`. -/
theorem cross_turn_posture_ratchet_monotonic
    (st0 : AdaptiveTurnState)
    (inputs : List AdaptiveTurnInput) :
    st0.killLevel ≤ (runTurns st0 inputs).killLevel := by
  induction inputs generalizing st0 with
  | nil =>
    exact Nat.le_refl st0.killLevel.rank
  | cons inp rest ih =>
    unfold runTurns
    have hStep :
        st0.killLevel ≤
          (stepAdaptive { st0 with watcherHealth := inp.watcherHealth }
            inp.detFloor inp.advice false).killLevel := by
      unfold stepAdaptive
      dsimp only
      have h1 :
          st0.killLevel ≤
            st0.killLevel.tighten (applyReverseLlmAdvice inp.detFloor inp.advice) :=
        tighten_le_left _ _
      have h2 :
          st0.killLevel.tighten (applyReverseLlmAdvice inp.detFloor inp.advice) ≤
            (st0.killLevel.tighten (applyReverseLlmAdvice inp.detFloor inp.advice)).tighten
              inp.watcherHealth.floorLevel :=
        tighten_le_left _ _
      exact le_trans_kill h1 h2
    exact le_trans_kill hStep (ih _)

/-- **Master Theorem 6 (`dwm_min_cut_severance_blocks_reachability`)**:
    If `entry` is isolated, `target` is isolated (covering 0-edge `entry = target`
    self-paths), or there exists a cut `nodes` separating `entry` and `target` where every
    crossing edge is severed or touches `isolatedNodes`, then `ReachableActive` is blocked. -/
theorem dwm_min_cut_severance_blocks_reachability
    (edges : List DwmEdge)
    (isolatedNodes : List Nat)
    (entry target : Nat)
    (hBlocked :
      entry ∈ isolatedNodes ∨
      target ∈ isolatedNodes ∨
      ∃ nodes : List Nat, IsCut nodes entry target edges isolatedNodes) :
    ¬ ReachableActive edges isolatedNodes entry target := by
  intro hReach
  rcases hBlocked with hEntryIso | hTargetIso | ⟨nodes, hEntryIn, hTargetOut, hCut⟩
  · exact (reachable_endpoints_not_isolated hReach).1 hEntryIso
  · exact (reachable_endpoints_not_isolated hReach).2 hTargetIso
  · exact reachable_cut_contradiction hReach hEntryIn hTargetOut hCut

/-- **Master Theorem 7 (`anti_oracle_and_decoy_suppress_leakage`)**:
    Whenever an adaptive step results in `next.killLevel ≥ .Protect` (including `.Decoy`
    and `.Quarantine`), anti-oracle shaping is active (`antiOracleActive = true`),
    raw internal policy reasons are suppressed (`rawReasonExposed = false`), and
    real state is never leaked (`realStateLeaked = false`). -/
theorem anti_oracle_and_decoy_suppress_leakage
    (st : AdaptiveTurnState)
    (detFloor : GraduatedKillLevel)
    (advice : ReverseLlmAdviceSpec)
    (operatorReset : Bool) :
    let next := stepAdaptive st detFloor advice operatorReset
    (next.killLevel ≥ .Protect →
      next.antiOracleActive = true ∧
      next.rawReasonExposed = false ∧
      next.realStateLeaked = false) ∧
    (next.killLevel = .Decoy →
      next.decoySeeded = true ∧
      next.rawReasonExposed = false ∧
      next.realStateLeaked = false) ∧
    (next.killLevel = .Quarantine →
      next.rawReasonExposed = false ∧
      next.realStateLeaked = false) := by
  dsimp only [stepAdaptive]
  refine ⟨?_, ?_, ?_⟩
  · intro hProt
    have hDec : decide (GraduatedKillLevel.Protect ≤
        ((if operatorReset then GraduatedKillLevel.Normal else st.killLevel).tighten
          (applyReverseLlmAdvice detFloor advice)).tighten st.watcherHealth.floorLevel) = true :=
      decide_eq_true hProt
    simp [hDec]
  · intro hDecoy
    rw [hDecoy]
    have hDec : decide (GraduatedKillLevel.Protect ≤ GraduatedKillLevel.Decoy) = true := by decide
    have hDec2 : decide (GraduatedKillLevel.Decoy ≤ GraduatedKillLevel.Decoy) = true := by decide
    simp [hDec, hDec2]
  · intro hQuar
    rw [hQuar]
    have hDec : decide (GraduatedKillLevel.Protect ≤ GraduatedKillLevel.Quarantine) = true := by decide
    simp [hDec]

/-- **Master Theorem 8 (`session_scoping_prevents_cross_session_lockout`)**:
    Escalating or quarantining `actorA` inside `ScopedSessionMap` leaves every distinct
    session `actorB ≠ actorA` completely unchanged (no noisy-neighbor global lockout). -/
theorem session_scoping_prevents_cross_session_lockout
    (sessions : ScopedSessionMap)
    (actorA actorB : Nat)
    (lvl : GraduatedKillLevel)
    (hNeq : actorA ≠ actorB) :
    lookupSession (escalateScoped sessions actorA lvl) actorB = lookupSession sessions actorB := by
  induction sessions with
  | nil =>
    have hBeq : (actorA == actorB) = false := beq_false_of_ne hNeq
    simp [escalateScoped, lookupSession, hBeq]
  | cons entry rest ih =>
    rcases entry with ⟨k, v⟩
    unfold escalateScoped
    by_cases hKA : k = actorA
    · subst hKA
      have hNeqB : (k == actorB) = false := beq_false_of_ne hNeq
      simp [lookupSession, hNeqB]
    · have hBeqKA : (k == actorA) = false := beq_false_of_ne hKA
      simp only [hBeqKA, Bool.false_eq_true, ↓reduceIte]
      unfold lookupSession
      by_cases hKB : k = actorB
      · subst hKB
        simp
      · have hBeqKB : (k == actorB) = false := beq_false_of_ne hKB
        simp [hBeqKB, ih]

/-! ### Part 6: Non-Vacuity Witnesses (`rfl` / `decide`) -/

section NonVacuityWitnesses

private def baselineState : AdaptiveTurnState :=
  { killLevel := .Normal
  , epoch := 0
  , antiOracleActive := false
  , decoySeeded := false
  , realStateLeaked := false
  , rawReasonExposed := true
  , watcherHealth := .Healthy }

example :
    GraduatedKillLevel.Normal.toContainmentAction = .Allow ∧
    GraduatedKillLevel.Protect.toContainmentAction = .Slowdown ∧
    GraduatedKillLevel.Throttle.toContainmentAction = .RateLimit ∧
    GraduatedKillLevel.Tarpit.toContainmentAction = .Tarpit ∧
    GraduatedKillLevel.Decoy.toContainmentAction = .Tarpit ∧
    GraduatedKillLevel.Quarantine.toContainmentAction = .Disconnect := by
  decide

example :
    let st1 := stepAdaptive baselineState .Normal { recommendedLevel := .Normal, valid := false } false
    st1.killLevel = .Protect ∧
    st1.antiOracleActive = true ∧
    st1.rawReasonExposed = false ∧
    st1.realStateLeaked = false := by
  decide

example :
    let stQ := { baselineState with killLevel := .Quarantine }
    (stepAdaptive stQ .Normal { recommendedLevel := .Normal, valid := true } false).killLevel =
      .Quarantine := by
  rfl

example :
    let sessions : ScopedSessionMap := [(101, .Normal), (202, .Normal)]
    let updated := escalateScoped sessions 101 .Quarantine
    lookupSession updated 101 = .Quarantine ∧ lookupSession updated 202 = .Normal := by
  decide

example :
    let edges : List DwmEdge := [ { src := 1, dst := 2, severed := true }, { src := 2, dst := 3, severed := false } ]
    IsCut [1] 1 3 edges [] := by
  refine ⟨by decide, by decide, ?_⟩
  intro e he hSrc hDst
  simp only [List.mem_cons, List.not_mem_nil, or_false] at he
  rcases he with rfl | rfl
  · exact Or.inl rfl
  · simp at hSrc

example :
    ¬ ReachableActive
        [ { src := 1, dst := 2, severed := true }, { src := 2, dst := 3, severed := false } ]
        [] 1 3 := by
  apply dwm_min_cut_severance_blocks_reachability
  right; right
  refine ⟨[1], by decide, by decide, ?_⟩
  intro e he hSrc hDst
  simp only [List.mem_cons, List.not_mem_nil, or_false] at he
  rcases he with rfl | rfl
  · exact Or.inl rfl
  · simp at hSrc

example :
    ¬ ReachableActive [] [42] 42 42 := by
  apply dwm_min_cut_severance_blocks_reachability
  exact Or.inl (by decide)

end NonVacuityWitnesses

end AgentOctopusFormal
