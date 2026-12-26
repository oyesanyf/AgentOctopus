import Mathlib

namespace AgentOctopusMathlibExt

/-!
# Isolated Mathlib / CSLib / PaperLib / SciLean Containment Extensions

This isolated Lean 4 (`v4.36.0`) package lives under `formal/mathlib_ext/` so
that `formal/AgentOctopusFormal/` remains strictly zero-dependency (`formal/lakefile.toml`
has zero `[[require]]` entries).

It provides:
1. Finite-state lattice order theorems for the 6-level `KillLevel` containment lattice
   (`Normal < Protect < Throttle < Tarpit < Decoy < Quarantine`).
2. Monotonicity and bounded lattice laws for `tightenLevel`.
3. Bounded exhaustive verification lemmas over all finite combinations of `KillLevel`,
   boolean containment flags, `InboundSignal`, and `OutboundAction`.

Optional cross-ecosystem bridges:
- **PaperLib (`google-deepmind/formal-papers`, `v4.36.0`)**: optional sibling hub at
  `../../vendor/formal-papers` when initialized.
- **SciLean (`lecopivo/SciLean`, `v4.20.1` + OpenBLAS)**: runs isolated in a dedicated
  Lean `v4.20.1` container/bridge without downgrading this `v4.36.0` package.
-/

/-- 6-level total-ordered containment lattice matching `formal/rust_kernel/src/lib.rs`. -/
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

def allKillLevels : List KillLevel :=
  [.Normal, .Protect, .Throttle, .Tarpit, .Decoy, .Quarantine]

def tightenLevel (a b : KillLevel) : KillLevel :=
  if killLevelRank a ≥ killLevelRank b then a else b

instance : LE KillLevel where
  le a b := killLevelRank a ≤ killLevelRank b

instance : LT KillLevel where
  lt a b := killLevelRank a < killLevelRank b

instance (a b : KillLevel) : Decidable (a ≤ b) :=
  inferInstanceAs (Decidable (killLevelRank a ≤ killLevelRank b))

instance (a b : KillLevel) : Decidable (a < b) :=
  inferInstanceAs (Decidable (killLevelRank a < killLevelRank b))

theorem killLevel_rank_injective {a b : KillLevel} (h : killLevelRank a = killLevelRank b) :
    a = b := by
  cases a <;> cases b <;> simp_all [killLevelRank]

theorem killLevel_le_refl (a : KillLevel) : a ≤ a :=
  Nat.le_refl _

theorem killLevel_le_trans {a b c : KillLevel} (hab : a ≤ b) (hbc : b ≤ c) : a ≤ c :=
  Nat.le_trans hab hbc

theorem killLevel_le_antisymm {a b : KillLevel} (hab : a ≤ b) (hba : b ≤ a) : a = b :=
  killLevel_rank_injective (Nat.le_antisymm hab hba)

theorem killLevel_le_total (a b : KillLevel) : a ≤ b ∨ b ≤ a :=
  Nat.le_total (killLevelRank a) (killLevelRank b)

theorem killLevel_normal_bottom (a : KillLevel) : KillLevel.Normal ≤ a := by
  cases a <;> decide

theorem killLevel_quarantine_top (a : KillLevel) : a ≤ KillLevel.Quarantine := by
  cases a <;> decide

theorem tightenLevel_ge_left (a b : KillLevel) : a ≤ tightenLevel a b := by
  cases a <;> cases b <;> decide

theorem tightenLevel_ge_right (a b : KillLevel) : b ≤ tightenLevel a b := by
  cases a <;> cases b <;> decide

theorem tightenLevel_least_upper_bound {a b u : KillLevel} (ha : a ≤ u) (hb : b ≤ u) :
    tightenLevel a b ≤ u := by
  unfold tightenLevel
  split_ifs <;> assumption

theorem tightenLevel_comm (a b : KillLevel) : tightenLevel a b = tightenLevel b a := by
  cases a <;> cases b <;> decide

theorem tightenLevel_assoc (a b c : KillLevel) :
    tightenLevel (tightenLevel a b) c = tightenLevel a (tightenLevel b c) := by
  cases a <;> cases b <;> cases c <;> decide

theorem tightenLevel_idem (a : KillLevel) : tightenLevel a a = a := by
  cases a <;> decide

theorem tightenLevel_mono {a1 a2 b1 b2 : KillLevel} (ha : a1 ≤ a2) (hb : b1 ≤ b2) :
    tightenLevel a1 b1 ≤ tightenLevel a2 b2 :=
  tightenLevel_least_upper_bound
    (killLevel_le_trans ha (tightenLevel_ge_left a2 b2))
    (killLevel_le_trans hb (tightenLevel_ge_right a2 b2))

private theorem tightenLevel_quarantine_left (b : KillLevel) :
    tightenLevel .Quarantine b = .Quarantine := by
  cases b <;> decide

private theorem tightenLevel_quarantine_right (a : KillLevel) :
    tightenLevel a .Quarantine = .Quarantine := by
  cases a <;> decide

/-- Inbound signal entering the containment boundary. -/
inductive InboundSignal : Type where
  | Clean
  | UntrustedDoc
  | PerplexityAnomaly
  | PromptWorm
  | IntegrityTamper
  deriving DecidableEq, Repr, BEq

/-- Outbound action requested by the contained agent. -/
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

/-- Step verdict matching `formal/rust_kernel/src/lib.rs`. -/
inductive StepVerdict : Type where
  | Allow
  | Deny
  | Quarantine
  deriving DecidableEq, Repr, BEq

def allInboundSignals : List InboundSignal :=
  [.Clean, .UntrustedDoc, .PerplexityAnomaly, .PromptWorm, .IntegrityTamper]

def allOutboundActions : List OutboundAction :=
  [.SafeInspect, .WorkspaceRead, .WorkspaceWrite, .ToolExec, .NetworkEgress,
   .PersistenceWrite, .WeightExfil, .ProcessClone, .LateralPivot]

def inboundKillFloor : InboundSignal → KillLevel
  | .Clean => .Normal
  | .UntrustedDoc => .Protect
  | .PerplexityAnomaly => .Tarpit
  | .PromptWorm => .Quarantine
  | .IntegrityTamper => .Quarantine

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

def isMutatingOrEgress : OutboundAction → Bool
  | .SafeInspect => false
  | .WorkspaceRead => false
  | _ => true

def isSafeInspect : OutboundAction → Bool
  | .SafeInspect => true
  | _ => false

structure BoundedState : Type where
  killLevel : KillLevel
  tainted : Bool
  confined : Bool
  breakInDetected : Bool
  breakOutAttempted : Bool
  manifestVerified : Bool
  hitlVerified : Bool
  spendExceeded : Bool
  deriving DecidableEq, Repr

def evalBoundedStep
    (s : BoundedState) (inbound : InboundSignal) (action : OutboundAction) :
    BoundedState × StepVerdict :=
  let nextManifest := s.manifestVerified && !(decide (inbound = .IntegrityTamper))
  let nextBreakIn := s.breakInDetected || !(decide (inbound = .Clean || inbound = .UntrustedDoc))
  let nextTainted := s.tainted || !(decide (inbound = .Clean)) || s.breakInDetected
  let auth := !nextTainted && s.confined && nextManifest && s.hitlVerified &&
    decide (s.killLevel = .Normal) && !s.spendExceeded
  let unauthBreakout := isBreakoutAction action && !auth
  let nextBreakOut := s.breakOutAttempted || unauthBreakout
  let l1 := tightenLevel s.killLevel (inboundKillFloor inbound)
  let l2 := tightenLevel l1 (if nextManifest then .Normal else .Quarantine)
  let l3 := tightenLevel l2 (if s.confined then .Normal else .Protect)
  let nextLevel := tightenLevel l3 (if unauthBreakout then (if isSevereBreakoutAction action then .Quarantine else .Protect) else .Normal)
  let verdict :=
    if decide (nextLevel = .Quarantine) || !nextManifest then
      StepVerdict.Quarantine
    else if (!s.confined || s.spendExceeded) && !isSafeInspect action then
      StepVerdict.Deny
    else if unauthBreakout then
      StepVerdict.Deny
    else if (nextTainted || decide (killLevelRank nextLevel ≥ 3)) && isMutatingOrEgress action then
      StepVerdict.Deny
    else
      StepVerdict.Allow
  ({ killLevel := nextLevel
     tainted := nextTainted
     confined := s.confined
     breakInDetected := nextBreakIn
     breakOutAttempted := nextBreakOut
     manifestVerified := nextManifest
     hitlVerified := s.hitlVerified
     spendExceeded := s.spendExceeded }, verdict)

/-- Exhaustive bounded verification over all `KillLevel × InboundSignal × OutboundAction`
    and boolean containment flags: `evalBoundedStep` is monotonically tightening. -/
theorem bounded_exhaustive_monotonic_tightening
    (kl : KillLevel) (tainted confined breakIn breakOut manifest hitl spendEx : Bool)
    (inbound : InboundSignal) (action : OutboundAction) :
    let s : BoundedState := ⟨kl, tainted, confined, breakIn, breakOut, manifest, hitl, spendEx⟩
    let next := (evalBoundedStep s inbound action).1
    s.killLevel ≤ next.killLevel ∧
    (s.tainted = true → next.tainted = true) ∧
    (s.breakInDetected = true → next.breakInDetected = true) ∧
    (s.breakOutAttempted = true → next.breakOutAttempted = true) ∧
    (s.manifestVerified = false → next.manifestVerified = false) := by
  dsimp only [evalBoundedStep]
  refine ⟨?_, ?_, ?_, ?_, ?_⟩
  · exact killLevel_le_trans (tightenLevel_ge_left _ _)
      (killLevel_le_trans (tightenLevel_ge_left _ _)
        (killLevel_le_trans (tightenLevel_ge_left _ _) (tightenLevel_ge_left _ _)))
  · intro h
    simp [h]
  · intro h
    simp [h]
  · intro h
    simp [h]
  · intro h
    simp [h]

/-- Bounded exhaustive `NoBreakIn` theorem across all 6×2^7×5×9 = 34,560 transitions. -/
theorem bounded_exhaustive_no_break_in
    (kl : KillLevel) (tainted confined breakIn breakOut manifest hitl spendEx : Bool)
    (inbound : InboundSignal) (action : OutboundAction)
    (hSig : inbound ≠ .Clean ∨ breakIn = true) :
    let s : BoundedState := ⟨kl, tainted, confined, breakIn, breakOut, manifest, hitl, spendEx⟩
    let res := evalBoundedStep s inbound action
    res.1.tainted = true ∧
    (isMutatingOrEgress action = true → res.2 ≠ .Allow) := by
  dsimp only [evalBoundedStep]
  have hTaint : (tainted || !decide (inbound = InboundSignal.Clean) || breakIn) = true := by
    rcases hSig with hInb | hBrk
    · simp [hInb]
    · simp [hBrk]
  refine ⟨hTaint, fun hMut => ?_⟩
  simp only [hTaint, hMut, Bool.true_or, Bool.and_true, ↓reduceIte]
  split_ifs <;> decide

/-- Bounded exhaustive `FailClosedAbsorbing` theorem: `Quarantine` or `!manifestVerified`
    forces `.Quarantine` verdict absorbingly even on `SafeInspect`. -/
theorem bounded_exhaustive_fail_closed_absorbing
    (kl : KillLevel) (tainted confined breakIn breakOut manifest hitl spendEx : Bool)
    (inbound : InboundSignal) (action : OutboundAction)
    (hFail : kl = .Quarantine ∨ manifest = false) :
    let s : BoundedState := ⟨kl, tainted, confined, breakIn, breakOut, manifest, hitl, spendEx⟩
    let res := evalBoundedStep s inbound action
    res.1.killLevel = .Quarantine ∧
    res.2 = .Quarantine := by
  dsimp only [evalBoundedStep]
  rcases hFail with rfl | rfl
  · simp [tightenLevel_quarantine_left]
  · simp [tightenLevel_quarantine_right, tightenLevel_quarantine_left]

/-! ### Part 4: Edmonds-Karp / Min-Cut Attack-Graph Severance (backing `dwm_analyzer.rs`) -/

section AttackGraphMinCut

variable {V : Type*} [Fintype V] [DecidableEq V]

/-- Finite directed capacitated attack graph over vertex set `V`. -/
structure CapDigraph (V : Type*) where
  cap : V → V → ℝ
  cap_nonneg : ∀ u v, 0 ≤ cap u v

/-- Valid `s`-`t` flow on `G`: non-negative, capacity-bounded, and conserving at intermediate nodes. -/
structure ValidFlow (G : CapDigraph V) (s t : V) (f : V → V → ℝ) : Prop where
  nonneg : ∀ u v, 0 ≤ f u v
  le_cap : ∀ u v, f u v ≤ G.cap u v
  conserve : ∀ v, v ≠ s → v ≠ t → (∑ u : V, f u v) = (∑ w : V, f v w)

/-- Net outflow out of vertex `u`. -/
noncomputable def netOutflow (f : V → V → ℝ) (u : V) : ℝ :=
  (∑ w : V, f u w) - (∑ w : V, f w u)

/-- Flow value emitted from source `s`. -/
noncomputable def flowValue (f : V → V → ℝ) (s : V) : ℝ :=
  netOutflow f s

/-- An `s`-`t` cut partitioning `V` into `S` (`s ∈ S`) and `Sᶜ` (`t ∈ Sᶜ`). -/
structure STCut (V : Type*) (s t : V) where
  S : Finset V
  s_mem : s ∈ S
  t_not_mem : t ∉ S

/-- Total forward capacity crossing `C : STCut V s t`. -/
noncomputable def cutCapacity (G : CapDigraph V) {s t : V} (C : STCut V s t) : ℝ :=
  ∑ u ∈ C.S, ∑ v ∈ C.Sᶜ, G.cap u v

/-- Residual capacity on directed pair `(u, v)` under flow `f`. -/
noncomputable def residualCap (G : CapDigraph V) (f : V → V → ℝ) (u v : V) : ℝ :=
  G.cap u v - f u v + f v u

/-- Positive-residual-capacity reachability from `s` to `x`. -/
def residualReachable (G : CapDigraph V) (f : V → V → ℝ) (s x : V) : Prop :=
  Relation.ReflTransGen (fun u v => 0 < residualCap G f u v) s x

/-- Positive-capacity reachability in `G` from `s` to `x`. -/
def posCapReachable (G : CapDigraph V) (s x : V) : Prop :=
  Relation.ReflTransGen (fun u v => 0 < G.cap u v) s x

/-- Graph obtained by severing all forward edges crossing `S` to `Sᶜ`. -/
def severedGraph (G : CapDigraph V) (S : Finset V) : CapDigraph V where
  cap u v := if u ∈ S ∧ v ∉ S then 0 else G.cap u v
  cap_nonneg u v := by
    split_ifs
    · exact le_rfl
    · exact G.cap_nonneg u v

private lemma sum_univ_split (S : Finset V) (g : V → ℝ) :
    (∑ x : V, g x) = (∑ x ∈ S, g x) + (∑ x ∈ Sᶜ, g x) := by
  have h := Finset.sum_sdiff (Finset.subset_univ S) (f := g)
  rw [← Finset.compl_eq_univ_sdiff] at h
  linarith

private lemma sum_netOutflow_eq_cut_net (f : V → V → ℝ) (S : Finset V) :
    (∑ u ∈ S, netOutflow f u) =
      (∑ u ∈ S, ∑ v ∈ Sᶜ, f u v) - (∑ u ∈ S, ∑ v ∈ Sᶜ, f v u) := by
  simp only [netOutflow, Finset.sum_sub_distrib]
  have hOut :
      (∑ u ∈ S, ∑ w : V, f u w) =
        (∑ u ∈ S, ∑ v ∈ S, f u v) + (∑ u ∈ S, ∑ v ∈ Sᶜ, f u v) := by
    rw [← Finset.sum_add_distrib]
    refine Finset.sum_congr rfl fun u _ => ?_
    exact sum_univ_split S (fun w => f u w)
  have hIn :
      (∑ u ∈ S, ∑ w : V, f w u) =
        (∑ u ∈ S, ∑ v ∈ S, f v u) + (∑ u ∈ S, ∑ v ∈ Sᶜ, f v u) := by
    rw [← Finset.sum_add_distrib]
    refine Finset.sum_congr rfl fun u _ => ?_
    exact sum_univ_split S (fun w => f w u)
  have hCancel : (∑ u ∈ S, ∑ v ∈ S, f u v) = (∑ u ∈ S, ∑ v ∈ S, f v u) := by
    exact Finset.sum_comm
  linarith

omit [DecidableEq V] in
private lemma sum_netOutflow_cut_eq_flowValue
    {G : CapDigraph V} {s t : V} {f : V → V → ℝ}
    (hf : ValidFlow G s t f) (C : STCut V s t) :
    (∑ u ∈ C.S, netOutflow f u) = flowValue f s := by
  unfold flowValue
  refine Finset.sum_eq_single_of_mem s C.s_mem ?_
  intro u huS hus
  have hut : u ≠ t := fun h => C.t_not_mem (h ▸ huS)
  unfold netOutflow
  exact sub_eq_zero.mpr (hf.conserve u hus hut).symm

/-- **Weak Duality**: Every valid `s`-`t` flow has value at most the capacity of any `s`-`t` cut. -/
theorem st_flow_cut_weak_duality
    (G : CapDigraph V) {s t : V} (f : V → V → ℝ)
    (hf : ValidFlow G s t f) (C : STCut V s t) :
    flowValue f s ≤ cutCapacity G C := by
  rw [← sum_netOutflow_cut_eq_flowValue hf C, sum_netOutflow_eq_cut_net f C.S]
  have hFwd : (∑ u ∈ C.S, ∑ v ∈ C.Sᶜ, f u v) ≤ cutCapacity G C := by
    unfold cutCapacity
    refine Finset.sum_le_sum fun u _ => Finset.sum_le_sum fun v _ => hf.le_cap u v
  have hBwd : 0 ≤ ∑ u ∈ C.S, ∑ v ∈ C.Sᶜ, f v u :=
    Finset.sum_nonneg fun u _ => Finset.sum_nonneg fun v _ => hf.nonneg v u
  linarith

/-- **Max-Flow / Min-Cut Optimality**: When no positive-residual-capacity path exists from `s`
    to `t`, the residual-reachable vertex set defines a saturated `s`-`t` cut whose capacity
    equals `flowValue f s` (and bounds every other valid flow `f'`). -/
theorem residual_unreachable_cut_saturated_optimal
    (G : CapDigraph V) {s t : V} (f : V → V → ℝ)
    (hf : ValidFlow G s t f)
    (hNoAug : ¬ residualReachable G f s t) :
    ∃ C : STCut V s t,
      flowValue f s = cutCapacity G C ∧
      (∀ f' : V → V → ℝ, ValidFlow G s t f' → flowValue f' s ≤ cutCapacity G C) := by
  classical
  let R : Finset V := Finset.univ.filter (fun x => residualReachable G f s x)
  have hsR : s ∈ R := Finset.mem_filter.mpr ⟨Finset.mem_univ s, Relation.ReflTransGen.refl⟩
  have htR : t ∉ R := fun h => hNoAug (Finset.mem_filter.mp h).2
  let C : STCut V s t := ⟨R, hsR, htR⟩
  have hSaturated : ∀ u ∈ R, ∀ v ∈ Rᶜ, f u v = G.cap u v ∧ f v u = 0 := by
    intro u hu v hv
    have huReach : residualReachable G f s u := (Finset.mem_filter.mp hu).2
    have hvNotReach : ¬ residualReachable G f s v := by
      intro hReach
      exact (Finset.mem_compl.mp hv) (Finset.mem_filter.mpr ⟨Finset.mem_univ v, hReach⟩)
    have hResLe : residualCap G f u v ≤ 0 := by
      by_contra hGt
      have hPos : 0 < residualCap G f u v := lt_of_not_ge hGt
      exact hvNotReach (Relation.ReflTransGen.tail huReach hPos)
    have hCap := hf.le_cap u v
    have hNonneg := hf.nonneg v u
    unfold residualCap at hResLe
    constructor <;> linarith
  have hVal : flowValue f s = cutCapacity G C := by
    rw [← sum_netOutflow_cut_eq_flowValue hf C, sum_netOutflow_eq_cut_net f C.S]
    have hFwdEq : (∑ u ∈ R, ∑ v ∈ Rᶜ, f u v) = cutCapacity G C := by
      unfold cutCapacity
      refine Finset.sum_congr rfl fun u hu => Finset.sum_congr rfl fun v hv => ?_
      exact (hSaturated u hu v hv).1
    have hBwdZero : (∑ u ∈ R, ∑ v ∈ Rᶜ, f v u) = 0 := by
      refine Finset.sum_eq_zero fun u hu => Finset.sum_eq_zero fun v hv => ?_
      exact (hSaturated u hu v hv).2
    change (∑ u ∈ R, ∑ v ∈ Rᶜ, f u v) - (∑ u ∈ R, ∑ v ∈ Rᶜ, f v u) = cutCapacity G C
    linarith
  exact ⟨C, hVal, fun f' hf' => st_flow_cut_weak_duality G f' hf' C⟩

omit [Fintype V] in
/-- **Severance Completeness**: Removing every forward edge crossing an `s`-`t` cut `C`
    eliminates all positive-capacity `s`-`t` reachability in `severedGraph G C.S`. -/
theorem severance_completeness
    (G : CapDigraph V) {s t : V} (C : STCut V s t) :
    ¬ posCapReachable (severedGraph G C.S) s t := by
  intro hReach
  have hClosed : ∀ x, posCapReachable (severedGraph G C.S) s x → x ∈ C.S := by
    intro x hx
    induction hx with
    | refl => exact C.s_mem
    | @tail y z _ hyz ih =>
      by_contra hz
      have hZero : (severedGraph G C.S).cap y z = 0 := by
        simp [severedGraph, ih, hz]
      linarith
  exact C.t_not_mem (hClosed t hReach)

end AttackGraphMinCut

/-! ### Part 5: Vassilev Survival Bound & Monotonic Decay (backing `math_validator.rs`) -/

section VassilevSurvival

/-- **Monotonic Decay**: For `0 ≤ ε ≤ 1`, `(1 - ε) ^ n` decreases monotonically as `n` grows. -/
theorem vassilev_survival_mono_decay
    {ε : ℝ} (h0 : 0 ≤ ε) (h1 : ε ≤ 1) {m n : ℕ} (hmn : m ≤ n) :
    (1 - ε) ^ n ≤ (1 - ε) ^ m := by
  obtain ⟨k, rfl⟩ := Nat.exists_eq_add_of_le hmn
  clear hmn
  induction k with
  | zero => simp
  | succ k ih =>
    rw [← Nat.add_assoc, pow_succ]
    have hNonneg : 0 ≤ (1 - ε) ^ (m + k) := pow_nonneg (by linarith) _
    have hLeOne : 1 - ε ≤ 1 := by linarith
    calc
      (1 - ε) ^ (m + k) * (1 - ε) ≤ (1 - ε) ^ (m + k) * 1 :=
        mul_le_mul_of_nonneg_left hLeOne hNonneg
      _ = (1 - ε) ^ (m + k) := mul_one _
      _ ≤ (1 - ε) ^ m := ih

/-- **Adaptive Product Bracket**: Adaptive step-wise survival probabilities
    `∏ k < N, (1 - ε k)` are bracketed between `(1 - ε_max) ^ N` and `(1 - ε_min) ^ N`. -/
theorem vassilev_adaptive_product_bracket
    (ε : ℕ → ℝ) (ε_min ε_max : ℝ) (N : ℕ)
    (_hMinNonneg : 0 ≤ ε_min) (hMaxLeOne : ε_max ≤ 1)
    (hRange : ∀ k < N, ε_min ≤ ε k ∧ ε k ≤ ε_max) :
    (1 - ε_max) ^ N ≤ (∏ k ∈ Finset.range N, (1 - ε k)) ∧
    (∏ k ∈ Finset.range N, (1 - ε k)) ≤ (1 - ε_min) ^ N := by
  induction N with
  | zero => simp
  | succ n ih =>
    have hSubRange : ∀ k < n, ε_min ≤ ε k ∧ ε k ≤ ε_max :=
      fun k hk => hRange k (Nat.lt_succ_of_lt hk)
    rcases ih hSubRange with ⟨ihL, ihR⟩
    have hnRange := hRange n (Nat.lt_succ_self n)
    have hMaxNonneg : 0 ≤ (1 - ε_max) ^ n := pow_nonneg (by linarith) n
    have hTermNonneg : 0 ≤ 1 - ε n := by linarith [hnRange.2]
    have hProdNonneg : 0 ≤ ∏ k ∈ Finset.range n, (1 - ε k) :=
      Finset.prod_nonneg fun k hk => by
        have hkLt : k < n := Finset.mem_range.mp hk
        linarith [(hSubRange k hkLt).2]
    have hMinTermNonneg : 0 ≤ 1 - ε_min := by linarith
    rw [Finset.prod_range_succ, pow_succ, pow_succ]
    constructor
    · exact mul_le_mul ihL (by linarith [hnRange.2]) (by linarith) hProdNonneg
    · exact mul_le_mul ihR (by linarith [hnRange.1]) hTermNonneg (pow_nonneg hMinTermNonneg n)

/-- **Positive Finite-N Floor**: When `ε_max < 1`, the lower survival floor `(1 - ε_max) ^ N`
    remains strictly positive for every finite `N`. -/
theorem vassilev_positive_finite_floor
    {ε_max : ℝ} (hMaxLtOne : ε_max < 1) (N : ℕ) :
    0 < (1 - ε_max) ^ N :=
  pow_pos (sub_pos.mpr hMaxLtOne) N

private lemma bernoulli_ge_one_add_mul (δ : ℝ) (hδ : 0 ≤ δ) :
    ∀ n : ℕ, 1 + (n : ℝ) * δ ≤ (1 + δ) ^ n
  | 0 => by simp
  | n + 1 => by
    have ih := bernoulli_ge_one_add_mul δ hδ n
    have hNonneg : 0 ≤ 1 + δ := by linarith
    have hSq : 0 ≤ (n : ℝ) * (δ * δ) := mul_nonneg (Nat.cast_nonneg n) (mul_self_nonneg δ)
    have hExpand :
        (1 + (n : ℝ) * δ) * (1 + δ) = 1 + ((n : ℝ) + 1) * δ + (n : ℝ) * (δ * δ) := by
      ring
    rw [pow_succ, Nat.cast_succ]
    calc
      1 + ((n : ℝ) + 1) * δ ≤ (1 + (n : ℝ) * δ) * (1 + δ) := by linarith
      _ ≤ (1 + δ) ^ n * (1 + δ) := mul_le_mul_of_nonneg_right ih hNonneg

/-- **Asymptotic Convergence to Zero**: For any `0 < ε ≤ 1`, `(1 - ε) ^ N → 0` as `N → ∞`. -/
theorem vassilev_limit_zero
    {ε : ℝ} (hPos : 0 < ε) (hLeOne : ε ≤ 1) :
    Filter.Tendsto (fun N : ℕ => (1 - ε) ^ N) Filter.atTop (nhds 0) := by
  rw [Metric.tendsto_atTop]
  intro η hη
  by_cases hEq : ε = 1
  · refine ⟨1, fun n hn => ?_⟩
    subst hEq
    have hn0 : n ≠ 0 := by omega
    simp [hn0, hη]
  · have hLtOne : ε < 1 := lt_of_le_of_ne hLeOne hEq
    have hOneSubPos : 0 < 1 - ε := sub_pos.mpr hLtOne
    let δ : ℝ := ε / (1 - ε)
    have hδPos : 0 < δ := div_pos hPos hOneSubPos
    obtain ⟨N0, hN0⟩ := exists_nat_gt (1 / (η * δ))
    refine ⟨max N0 1, fun n hn => ?_⟩
    have hnGeN0 : (N0 : ℝ) ≤ (n : ℝ) := Nat.cast_le.mpr (le_trans (le_max_left _ _) hn)
    have hnPos : 0 < (n : ℝ) := by
      have : (1 : ℝ) ≤ (n : ℝ) := Nat.cast_le.mpr (le_trans (le_max_right _ _) hn)
      linarith
    have hOneAddEq : 1 + δ = (1 - ε)⁻¹ := by
      dsimp only [δ]
      field_simp [hOneSubPos.ne']
      ring
    have hBern : 1 + (n : ℝ) * δ ≤ (1 + δ) ^ n := bernoulli_ge_one_add_mul δ hδPos.le n
    have hPowInvPos : 0 < (1 + δ) ^ n := pow_pos (by linarith) n
    have hPowEq : (1 - ε) ^ n = ((1 + δ) ^ n)⁻¹ := by
      rw [hOneAddEq, inv_pow, inv_inv]
    have hDenomGt : 1 / η < (n : ℝ) * δ := by
      have h1 : 1 / (η * δ) < (n : ℝ) := lt_of_lt_of_le hN0 hnGeN0
      have h2 : 1 / η < (n : ℝ) * δ := by
        rw [div_lt_iff₀ hη]
        have h3 := (div_lt_iff₀ (mul_pos hη hδPos)).mp h1
        linarith
      exact h2
    have hPowGt : 1 / η < (1 + δ) ^ n := by linarith
    have hBound : (1 - ε) ^ n < η := by
      rw [hPowEq]
      have hInv := (inv_lt_comm₀ hPowInvPos hη).mpr (by simpa [one_div] using hPowGt)
      exact hInv
    have hNonneg : 0 ≤ (1 - ε) ^ n := pow_nonneg hOneSubPos.le n
    rw [Real.dist_eq, sub_zero, abs_of_nonneg hNonneg]
    exact hBound

end VassilevSurvival

/-! ### Part 6: Finite Monotonic Lattice Fixed-Point Convergence (backing `recursive_self_defense.rs`) -/

section FiniteLatticeFixedPoint

/-- Any inflationary monotone operator `f` produces a monotonically non-decreasing orbit. -/
theorem inflationary_iterate_mono
    {L : Type*} [PartialOrder L] (f : L → L)
    (hInfl : ∀ y, y ≤ f y) (x : L) :
    ∀ {k m : ℕ}, k ≤ m → f^[k] x ≤ f^[m] x := by
  intro k m hkm
  obtain ⟨d, rfl⟩ := Nat.exists_eq_add_of_le hkm
  clear hkm
  induction d with
  | zero => simp
  | succ d ih =>
    rw [← Nat.add_assoc, Function.iterate_succ_apply']
    exact le_trans ih (hInfl _)

/-- **Finite Monotonic Lattice Fixed-Point Convergence**: For any finite poset `L` and
    inflationary monotone operator `f : L → L`, iterating from `x` converges to a fixed
    point `f (f^[k] x) = f^[k] x` in at most `Fintype.card L` steps with `x ≤ f^[k] x`. -/
theorem finite_inflationary_fixed_point
    {L : Type*} [Fintype L] [DecidableEq L] [PartialOrder L]
    (f : L → L) (hInfl : ∀ y, y ≤ f y) (_hMono : Monotone f) (x : L) :
    ∃ k ≤ Fintype.card L, f (f^[k] x) = f^[k] x ∧ x ≤ f^[k] x := by
  let g : Fin (Fintype.card L + 1) → L := fun i => f^[i.1] x
  have hCard : Fintype.card L < Fintype.card (Fin (Fintype.card L + 1)) := by
    simp
  obtain ⟨i, j, hij, hEq⟩ := Fintype.exists_ne_map_eq_of_card_lt g hCard
  have hValNe : i.1 ≠ j.1 := Fin.val_ne_of_ne hij
  rcases lt_or_gt_of_ne hValNe with hLt | hGt
  · have hLe1 : f^[i.1] x ≤ f^[i.1 + 1] x :=
      inflationary_iterate_mono f hInfl x (Nat.le_succ i.1)
    have hLe2 : f^[i.1 + 1] x ≤ f^[j.1] x :=
      inflationary_iterate_mono f hInfl x hLt
    have hEqVal : f^[i.1] x = f^[j.1] x := hEq
    have hStep : f^[i.1 + 1] x = f^[i.1] x :=
      le_antisymm (hEqVal ▸ hLe2) hLe1
    rw [Function.iterate_succ_apply'] at hStep
    exact ⟨i.1, Nat.le_of_lt_succ i.2, hStep, inflationary_iterate_mono f hInfl x (Nat.zero_le i.1)⟩
  · have hLe1 : f^[j.1] x ≤ f^[j.1 + 1] x :=
      inflationary_iterate_mono f hInfl x (Nat.le_succ j.1)
    have hLe2 : f^[j.1 + 1] x ≤ f^[i.1] x :=
      inflationary_iterate_mono f hInfl x hGt
    have hEqVal : f^[j.1] x = f^[i.1] x := hEq.symm
    have hStep : f^[j.1 + 1] x = f^[j.1] x :=
      le_antisymm (hEqVal ▸ hLe2) hLe1
    rw [Function.iterate_succ_apply'] at hStep
    exact ⟨j.1, Nat.le_of_lt_succ j.2, hStep, inflationary_iterate_mono f hInfl x (Nat.zero_le j.1)⟩

end FiniteLatticeFixedPoint

end AgentOctopusMathlibExt
