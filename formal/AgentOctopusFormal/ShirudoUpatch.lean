/-
  AgentOctopusFormal.ShirudoUpatch
  Formal Lean 4 safety proofs for Cross-OS Shirudo Live-Micropatch Shield:
  1. Unsigned or revoked upatches never enter `loaded` once `keyringSealed = true`.
  2. Foreign unloads without a valid signed `UNLD` token preserve `loaded` and increment `tamperCount`.
  3. `tamperCount` is monotonically non-decreasing and `tamperCount > 0` latches `HealthStatus.tampered`.
  4. Every accepted load/unload strictly advances `pcrEventCount`.
-/

namespace AgentOctopusFormal.ShirudoUpatch

inductive HealthStatus where
  | ok
  | degraded
  | tampered
  deriving DecidableEq, Repr

structure UpatchState where
  keyringSealed : Bool
  loaded : List Nat
  revokedKeys : List Nat
  revokedDigests : List Nat
  tamperCount : Nat
  pcrEventCount : Nat
  deriving DecidableEq, Repr

def healthStatus (s : UpatchState) : HealthStatus :=
  if s.tamperCount > 0 then HealthStatus.tampered
  else if !s.keyringSealed then HealthStatus.degraded
  else HealthStatus.ok

structure LoadReq where
  upatchId : Nat
  digest : Nat
  keyId : Nat
  sigValid : Bool
  selectorMatches : Bool
  deriving DecidableEq, Repr

structure UnloadReq where
  upatchId : Nat
  unloadSigValid : Bool
  deriving DecidableEq, Repr

def stepLoad (s : UpatchState) (req : LoadReq) : UpatchState :=
  if !s.keyringSealed || !req.sigValid || s.revokedKeys.contains req.keyId || s.revokedDigests.contains req.digest then
    { s with tamperCount := s.tamperCount + 1, pcrEventCount := s.pcrEventCount + 1 }
  else if !req.selectorMatches then
    s
  else
    { s with
      loaded := if s.loaded.contains req.upatchId then s.loaded else req.upatchId :: s.loaded,
      pcrEventCount := s.pcrEventCount + 1 }

def stepUnload (s : UpatchState) (req : UnloadReq) : UpatchState :=
  if !s.keyringSealed || !req.unloadSigValid then
    { s with tamperCount := s.tamperCount + 1, pcrEventCount := s.pcrEventCount + 1 }
  else
    { s with
      loaded := s.loaded.filter (fun id => id != req.upatchId),
      pcrEventCount := s.pcrEventCount + 1 }

/-- Theorem 1: An unsigned or revoked upatch can never alter `loaded`. -/
theorem unsigned_or_revoked_upatch_never_loads
    (s : UpatchState) (req : LoadReq)
    (hbad : req.sigValid = false ∨ s.revokedKeys.contains req.keyId = true ∨ s.revokedDigests.contains req.digest = true) :
    (stepLoad s req).loaded = s.loaded ∧ (stepLoad s req).tamperCount = s.tamperCount + 1 := by
  unfold stepLoad
  rcases hbad with hsig | hkey | hdig
  · simp [hsig]
  · rw [hkey]
    simp
  · rw [hdig]
    simp

/-- Theorem 2: A foreign unload lacking a valid signed UNLD token preserves `loaded` and increments `tamperCount`. -/
theorem foreign_unload_preserves_loaded_set
    (s : UpatchState) (req : UnloadReq)
    (hforged : req.unloadSigValid = false) :
    (stepUnload s req).loaded = s.loaded ∧ (stepUnload s req).tamperCount = s.tamperCount + 1 := by
  unfold stepUnload
  simp [hforged]

/-- Theorem 3: Both load and unload preserve tamper counter monotonicity, and any tamper latches `tampered`. -/
theorem tamper_counter_monotonic_load (s : UpatchState) (req : LoadReq) :
    s.tamperCount ≤ (stepLoad s req).tamperCount := by
  unfold stepLoad
  split
  · exact Nat.le_succ s.tamperCount
  · split <;> exact Nat.le_refl s.tamperCount

theorem tamper_counter_monotonic_unload (s : UpatchState) (req : UnloadReq) :
    s.tamperCount ≤ (stepUnload s req).tamperCount := by
  unfold stepUnload
  split
  · exact Nat.le_succ s.tamperCount
  · exact Nat.le_refl s.tamperCount

theorem positive_tamper_latches_tampered (s : UpatchState) (h : s.tamperCount > 0) :
    healthStatus s = HealthStatus.tampered := by
  unfold healthStatus
  simp [h]

/-- Theorem 4: Every accepted load or unload strictly advances `pcrEventCount`. -/
theorem accepted_load_advances_pcr
    (s : UpatchState) (req : LoadReq)
    (hseal : s.keyringSealed = true)
    (hsig : req.sigValid = true)
    (hkey : s.revokedKeys.contains req.keyId = false)
    (hdig : s.revokedDigests.contains req.digest = false)
    (hsel : req.selectorMatches = true) :
    (stepLoad s req).pcrEventCount = s.pcrEventCount + 1 := by
  unfold stepLoad
  rw [hseal, hsig, hkey, hdig, hsel]
  simp

theorem accepted_unload_advances_pcr
    (s : UpatchState) (req : UnloadReq)
    (hseal : s.keyringSealed = true)
    (hsig : req.unloadSigValid = true) :
    (stepUnload s req).pcrEventCount = s.pcrEventCount + 1 := by
  unfold stepUnload
  simp [hseal, hsig]

end AgentOctopusFormal.ShirudoUpatch
