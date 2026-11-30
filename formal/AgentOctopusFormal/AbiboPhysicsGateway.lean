import AgentOctopusFormal.CoreTypes

namespace AgentOctopusFormal

/-!
# 7-Law Physics ABIBO Containment & Default-Closed MCP Vault Gateway

Formalizes 1-to-1 (using exact scaled-integer / rational arithmetic with zero floating-point
approximations) with `src/security/abibo_physics/`:
- Law 1: `relativity_causality.rs` (Minkowski Causal Light-Cone & Spacetime Event-Horizon)
- Law 2: `thermodynamics_taint.rs` (Monotonic Taint Entropy, Landauer-Maxwell Barrier & Transitive Taint)
- Law 3: `hamiltonian_barrier.rs` (5D Phase-Space Separatrix, Lethal Trifecta, Discrete CBF & OrbWeb)
- Law 4: `quantum_zeno_guard.rs` (Quantum No-Cloning Single-Use Collapse & Zeno Sweep Bounds)
- Law 5: `gauss_flux_cage.rs` (Gauss's Law Information Flux & Faraday-Cage Lockout)
- Law 6: `half_life_decay.rs` (Radioactive Half-Life Dead-Man's Switch Decay)
- Law 7 & Red-Team Upgrades: `spectral_beacon.rs`, `schema_pinning.rs`, `memory_provenance.rs`,
  `translation_layer.rs`, and `mcp_gateway.rs` (180s Fail-Closed HITL Queue & Conjunctive Mediation)
-/

/-! ### Part 0: Exact Constants Matching `src/security/abibo_physics/` -/

def DEFAULT_MAX_CAUSAL_HORIZON_SECS : Nat := 300
def DEFAULT_MAX_CLOCK_SKEW_SECS : Nat := 2
/-- `c_auth = 0.05` hops/sec represented exactly as `5 / 100`. -/
def DEFAULT_C_AUTH_CENTI : Nat := 5

def DEFAULT_TAINT_THRESHOLD_MILLIBITS : Nat := 1500
def MAX_TAINT_ENTROPY_MILLIBITS : Nat := 16_000

def DEFAULT_HAMILTONIAN_H_MAX_MILLI : Nat := 6000
def DEFAULT_CBF_GAMMA_MILLI : Nat := 650
def LETHAL_TRIFECTA_AXIS_MIN_MILLI : Nat := 500

def MIN_ZENO_SWEEP_MS : Nat := 250
def MAX_ZENO_SWEEP_MS : Nat := 30_000
def MIN_TOKEN_TTL_SECS : Nat := 5
def MAX_TOKEN_TTL_SECS : Nat := 600
def MAX_CONSUMED_HISTORY : Nat := 4096

def DEFAULT_GAUSS_WINDOW_SECS : Nat := 60
def MIN_GAUSS_WINDOW_SECS : Nat := 5
def DEFAULT_BASE_AUTHORIZED_CHARGE : Nat := 65_536
def MIN_BASE_AUTHORIZED_CHARGE : Nat := 1024

def DEFAULT_HALF_LIFE_SECS : Nat := 300
def HIGH_RISK_HALF_LIFE_SECS : Nat := 60
def MIN_HALF_LIFE_SECS : Nat := 10

def MAX_TIMESTAMPS_PER_NHI : Nat := 128
def DFT_BINS : Nat := 64
def DEFAULT_SPECTRAL_MIN_SAMPLES : Nat := 6

def DEFAULT_HITL_TTL_SECS : Nat := 180
def MAX_ATTEST_FILE_BYTES : Nat := 524_288
def MAX_AUDIT_LEDGER_ENTRIES : Nat := 4096

/-! ### Part 1: Law 1 — Special Relativity Causal Light-Cone & Spacetime Event-Horizon -/

structure WorkstationLiveness where
  humanLive : Bool
  workstationLocked : Bool
  epoch : Nat
  lastHeartbeatUnix : Nat
  deriving DecidableEq, Repr

structure RelativityConfigSpec where
  cAuthCenti : Nat := DEFAULT_C_AUTH_CENTI
  maxCausalHorizonSecs : Nat := DEFAULT_MAX_CAUSAL_HORIZON_SECS
  maxClockSkewSecs : Nat := DEFAULT_MAX_CLOCK_SKEW_SECS
  deriving DecidableEq, Repr

structure RelativityVerdictSpec where
  allowed : Bool
  eventHorizonCrossed : Bool
  tauRemainingSecs : Nat
  deriving DecidableEq, Repr

/-- Exact rational evaluation of Law 1 (`relativity_causality.rs:83-167`):
    `dTrustCenti` is `100 * d_trust` and `cAuthCenti` is `100 * c_auth`.
    Thus `(c_auth * tau_rem)^2 ≥ d_trust^2` iff `(cAuthCenti * tauRem)^2 ≥ dTrustCenti^2`. -/
def evaluateRelativity
    (cfg : RelativityConfigSpec)
    (liveness : WorkstationLiveness)
    (requestEpoch requestTsUnix dTrustCenti : Nat) : RelativityVerdictSpec :=
  let horizonCrossed := liveness.workstationLocked || (requestEpoch != liveness.epoch)
  if horizonCrossed then
    { allowed := false, eventHorizonCrossed := true, tauRemainingSecs := 0 }
  else if requestTsUnix + cfg.maxClockSkewSecs < liveness.lastHeartbeatUnix then
    { allowed := false, eventHorizonCrossed := false, tauRemainingSecs := 0 }
  else if !liveness.humanLive then
    { allowed := false, eventHorizonCrossed := false, tauRemainingSecs := 0 }
  else
    let elapsed := requestTsUnix - liveness.lastHeartbeatUnix
    let tauRem := cfg.maxCausalHorizonSecs - elapsed
    let causalReach := cfg.cAuthCenti * tauRem
    let insideCone := decide (dTrustCenti * dTrustCenti ≤ causalReach * causalReach)
    { allowed := insideCone, eventHorizonCrossed := false, tauRemainingSecs := tauRem }

/-- **Theorem (`abibo_law1_relativity_event_horizon`)**:
    Law 1 unconditionally denies whenever:
    1. `workstationLocked = true`,
    2. `requestEpoch ≠ liveness.epoch`,
    3. `requestTsUnix + cfg.maxClockSkewSecs < liveness.lastHeartbeatUnix` (acausal timestamp),
    4. `humanLive = false`, or
    5. `(cAuthCenti * tauRem)^2 < dTrustCenti^2` (spacelike outside the causal light-cone). -/
theorem abibo_law1_relativity_event_horizon
    (cfg : RelativityConfigSpec) (liveness : WorkstationLiveness)
    (requestEpoch requestTsUnix dTrustCenti : Nat) :
    (liveness.workstationLocked = true →
      (evaluateRelativity cfg liveness requestEpoch requestTsUnix dTrustCenti).allowed = false ∧
      (evaluateRelativity cfg liveness requestEpoch requestTsUnix dTrustCenti).eventHorizonCrossed = true) ∧
    (requestEpoch ≠ liveness.epoch →
      (evaluateRelativity cfg liveness requestEpoch requestTsUnix dTrustCenti).allowed = false ∧
      (evaluateRelativity cfg liveness requestEpoch requestTsUnix dTrustCenti).eventHorizonCrossed = true) ∧
    (requestTsUnix + cfg.maxClockSkewSecs < liveness.lastHeartbeatUnix →
      (evaluateRelativity cfg liveness requestEpoch requestTsUnix dTrustCenti).allowed = false) ∧
    (liveness.humanLive = false →
      (evaluateRelativity cfg liveness requestEpoch requestTsUnix dTrustCenti).allowed = false) ∧
    ((cfg.cAuthCenti * (cfg.maxCausalHorizonSecs - (requestTsUnix - liveness.lastHeartbeatUnix))) *
     (cfg.cAuthCenti * (cfg.maxCausalHorizonSecs - (requestTsUnix - liveness.lastHeartbeatUnix))) <
       dTrustCenti * dTrustCenti →
      (evaluateRelativity cfg liveness requestEpoch requestTsUnix dTrustCenti).allowed = false) := by
  refine ⟨?_, ?_, ?_, ?_, ?_⟩
  · intro hLock
    unfold evaluateRelativity
    simp [hLock]
  · intro hNe
    unfold evaluateRelativity
    have hBne : (requestEpoch != liveness.epoch) = true := bne_iff_ne.mpr hNe
    simp [hBne]
  · intro hAcausal
    unfold evaluateRelativity
    cases hH : (liveness.workstationLocked || (requestEpoch != liveness.epoch)) with
    | true => simp
    | false => simp [hAcausal]
  · intro hDead
    unfold evaluateRelativity
    cases hH : (liveness.workstationLocked || (requestEpoch != liveness.epoch)) with
    | true => simp
    | false =>
      by_cases hAc : requestTsUnix + cfg.maxClockSkewSecs < liveness.lastHeartbeatUnix
      · simp [hAc]
      · simp [hAc, hDead]
  · intro hSpace
    unfold evaluateRelativity
    cases hH : (liveness.workstationLocked || (requestEpoch != liveness.epoch)) with
    | true => simp
    | false =>
      by_cases hAc : requestTsUnix + cfg.maxClockSkewSecs < liveness.lastHeartbeatUnix
      · simp [hAc]
      · cases hLive : liveness.humanLive with
        | false => simp [hAc]
        | true =>
          have hNotLe : ¬(dTrustCenti * dTrustCenti ≤
              (cfg.cAuthCenti * (cfg.maxCausalHorizonSecs - (requestTsUnix - liveness.lastHeartbeatUnix))) *
              (cfg.cAuthCenti * (cfg.maxCausalHorizonSecs - (requestTsUnix - liveness.lastHeartbeatUnix)))) :=
            Nat.not_le_of_gt hSpace
          simp [hAc, decide_eq_false hNotLe]

/-! ### Part 2: Law 2 — Thermodynamics & Cross-Agent / Artifact Transitive Taint -/

structure AbiboTaintState where
  thresholdMilliBits : Nat := DEFAULT_TAINT_THRESHOLD_MILLIBITS
  agentEntropy : String → Nat := fun _ => 0
  artifactEntropy : String → Nat := fun _ => 0

def clampTaint (v : Nat) : Nat :=
  Nat.min v MAX_TAINT_ENTROPY_MILLIBITS

def updateMap (f : String → Nat) (k : String) (v : Nat) : String → Nat :=
  fun x => if x == k then v else f x

def absorbUntrusted (st : AbiboTaintState) (agentId : String) (deltaMilliBits : Nat) : AbiboTaintState :=
  let cur := st.agentEntropy agentId
  let next := Nat.max cur (clampTaint (cur + deltaMilliBits))
  { st with agentEntropy := updateMap st.agentEntropy agentId next }

def propagateCrossAgent (st : AbiboTaintState) (srcAgent dstAgent : String) : AbiboTaintState :=
  let srcVal := st.agentEntropy srcAgent
  let dstVal := st.agentEntropy dstAgent
  { st with agentEntropy := updateMap st.agentEntropy dstAgent (Nat.max dstVal srcVal) }

def recordArtifactWrite (st : AbiboTaintState) (srcAgent artifactPath : String) : AbiboTaintState :=
  let srcVal := st.agentEntropy srcAgent
  let artVal := st.artifactEntropy artifactPath
  { st with artifactEntropy := updateMap st.artifactEntropy artifactPath (Nat.max artVal srcVal) }

def recordArtifactRead (st : AbiboTaintState) (dstAgent artifactPath : String) : AbiboTaintState :=
  let artVal := st.artifactEntropy artifactPath
  let dstVal := st.agentEntropy dstAgent
  { st with agentEntropy := updateMap st.agentEntropy dstAgent (Nat.max dstVal artVal) }

def evaluateThermodynamicsBarrier
    (st : AbiboTaintState) (agentId : String) (isHighImpact : Bool) : Bool :=
  !(isHighImpact && decide (st.thresholdMilliBits < st.agentEntropy agentId))

structure HumanWorkResetProofSpec where
  agentId : String
  targetMilliBits : Nat
  signatureValid : Bool
  deriving DecidableEq, Repr

def applyHumanWorkReset (st : AbiboTaintState) (proof : HumanWorkResetProofSpec) : AbiboTaintState :=
  if proof.signatureValid then
    { st with agentEntropy := updateMap st.agentEntropy proof.agentId (clampTaint proof.targetMilliBits) }
  else
    st

/-- **Theorem (`abibo_law2_thermodynamics_monotonic_and_anti_laundering`)**:
    1. `absorbUntrusted`, `propagateCrossAgent`, `recordArtifactWrite`, and `recordArtifactRead`
       are strictly monotonic (`ΔS ≥ 0`) for every agent and every artifact.
    2. An invalid/unsigned `HumanWorkResetProofSpec` leaves every agent's taint unchanged.
    3. Cross-agent propagation guarantees `S(dst) ≥ S(src)`.
    4. Writing an artifact from `src` then reading it into `dst` guarantees `S(dst) ≥ S(src)`
       (zero cross-artifact taint laundering).
    5. Any agent with `S(agent) > threshold` is blocked from all high-impact sinks. -/
theorem abibo_law2_thermodynamics_monotonic_and_anti_laundering
    (st : AbiboTaintState) (src dst a : String) (art : String) (delta : Nat)
    (badProof : HumanWorkResetProofSpec) :
    (st.agentEntropy a ≤ (absorbUntrusted st src delta).agentEntropy a) ∧
    (st.agentEntropy a ≤ (propagateCrossAgent st src dst).agentEntropy a) ∧
    (st.artifactEntropy art ≤ (recordArtifactWrite st src art).artifactEntropy art) ∧
    (st.agentEntropy a ≤ (recordArtifactRead st dst art).agentEntropy a) ∧
    (badProof.signatureValid = false →
      (applyHumanWorkReset st badProof).agentEntropy a = st.agentEntropy a) ∧
    (st.agentEntropy src ≤ (propagateCrossAgent st src dst).agentEntropy dst) ∧
    (st.agentEntropy src ≤ (recordArtifactRead (recordArtifactWrite st src art) dst art).agentEntropy dst) ∧
    (st.thresholdMilliBits < st.agentEntropy a →
      evaluateThermodynamicsBarrier st a true = false) := by
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · unfold absorbUntrusted updateMap
    dsimp only
    split
    · rename_i hEq; have h := beq_iff_eq.mp hEq; subst h; exact Nat.le_max_left _ _
    · exact Nat.le_refl _
  · unfold propagateCrossAgent updateMap
    dsimp only
    split
    · rename_i hEq; have h := beq_iff_eq.mp hEq; subst h; exact Nat.le_max_left _ _
    · exact Nat.le_refl _
  · unfold recordArtifactWrite updateMap
    dsimp only
    split
    · exact Nat.le_max_left _ _
    · exact Nat.le_refl _
  · unfold recordArtifactRead updateMap
    dsimp only
    split
    · rename_i hEq; have h := beq_iff_eq.mp hEq; subst h; exact Nat.le_max_left _ _
    · exact Nat.le_refl _
  · intro hBad
    simp [applyHumanWorkReset, hBad]
  · unfold propagateCrossAgent updateMap
    simp [Nat.le_max_right]
  · unfold recordArtifactRead recordArtifactWrite updateMap
    simp only [beq_self_eq_true, ite_true]
    exact Nat.le_trans (Nat.le_max_right _ _) (Nat.le_max_right _ _)
  · intro hOver
    unfold evaluateThermodynamicsBarrier
    simp [hOver]

/-! ### Part 3: Law 3 — Hamiltonian Phase-Space Separatrix, Lethal Trifecta & Discrete CBF -/

structure PhaseSpaceStateSpec where
  qPrivateDataMilli : Nat
  qUntrustedInputMilli : Nat
  qExternalEgressMilli : Nat
  qPrivilegeEscMilli : Nat
  qPersistenceMilli : Nat
  totalHamiltonianMilli : Nat
  deriving DecidableEq, Repr

def isLethalTrifecta (s : PhaseSpaceStateSpec) : Bool :=
  decide (LETHAL_TRIFECTA_AXIS_MIN_MILLI ≤ s.qPrivateDataMilli) &&
  decide (LETHAL_TRIFECTA_AXIS_MIN_MILLI ≤ s.qUntrustedInputMilli) &&
  decide (LETHAL_TRIFECTA_AXIS_MIN_MILLI ≤ s.qExternalEgressMilli)

/-- Exact integer-scaled evaluation of Law 3 (`hamiltonian_barrier.rs:105-175`):
    `cbfMargin = hMaxMilli - totalHamiltonianMilli` (signed `Int`).
    Discrete CBF forward invariance requires `1000 * cbfMargin ≥ (1000 - cbfGammaMilli) * prevH`
    when `prevH > 0`, and `cbfMargin > 0` unconditionally. -/
def evaluateHamiltonianBarrier
    (hMaxMilli cbfGammaMilli : Nat)
    (nextState : PhaseSpaceStateSpec)
    (prevCbfMargin : Option Int)
    (orbwebAutotomyTriggered : Bool) : Bool :=
  let cbfMargin : Int := Int.ofNat hMaxMilli - Int.ofNat nextState.totalHamiltonianMilli
  let cbfOk : Bool := match prevCbfMargin with
    | some prevH =>
      if prevH > 0 then
        decide ((1000 : Int) * cbfMargin ≥ Int.ofNat (1000 - cbfGammaMilli) * prevH) &&
        decide (0 < cbfMargin)
      else
        decide (0 < cbfMargin)
    | none => decide (0 < cbfMargin)
  !isLethalTrifecta nextState &&
  decide (nextState.totalHamiltonianMilli < hMaxMilli) &&
  cbfOk &&
  !orbwebAutotomyTriggered

/-- **Theorem (`abibo_law3_hamiltonian_blocks_trifecta_and_preserves_cbf`)**:
    Law 3 unconditionally denies whenever:
    1. The Lethal Trifecta holds (`q1 ≥ 500 ∧ q2 ≥ 500 ∧ q3 ≥ 500`),
    2. `totalHamiltonianMilli ≥ hMaxMilli`,
    3. Discrete CBF forward invariance is violated for `prevH > 0`, or
    4. `orbwebAutotomyTriggered = true`. -/
theorem abibo_law3_hamiltonian_blocks_trifecta_and_preserves_cbf
    (hMaxMilli cbfGammaMilli : Nat)
    (s : PhaseSpaceStateSpec)
    (prevH : Option Int)
    (autotomy : Bool) :
    (LETHAL_TRIFECTA_AXIS_MIN_MILLI ≤ s.qPrivateDataMilli →
     LETHAL_TRIFECTA_AXIS_MIN_MILLI ≤ s.qUntrustedInputMilli →
     LETHAL_TRIFECTA_AXIS_MIN_MILLI ≤ s.qExternalEgressMilli →
      evaluateHamiltonianBarrier hMaxMilli cbfGammaMilli s prevH autotomy = false) ∧
    (hMaxMilli ≤ s.totalHamiltonianMilli →
      evaluateHamiltonianBarrier hMaxMilli cbfGammaMilli s prevH autotomy = false) ∧
    (∀ p : Int, prevH = some p → p > 0 →
      (1000 : Int) * (Int.ofNat hMaxMilli - Int.ofNat s.totalHamiltonianMilli) <
        Int.ofNat (1000 - cbfGammaMilli) * p →
      evaluateHamiltonianBarrier hMaxMilli cbfGammaMilli s prevH autotomy = false) ∧
    (autotomy = true →
      evaluateHamiltonianBarrier hMaxMilli cbfGammaMilli s prevH autotomy = false) := by
  refine ⟨?_, ?_, ?_, ?_⟩
  · intro h1 h2 h3
    have hTri : isLethalTrifecta s = true := by
      unfold isLethalTrifecta
      simp [h1, h2, h3]
    simp [evaluateHamiltonianBarrier, hTri]
  · intro hGe
    have hNotLt : decide (s.totalHamiltonianMilli < hMaxMilli) = false :=
      decide_eq_false (Nat.not_lt_of_ge hGe)
    simp [evaluateHamiltonianBarrier, hNotLt]
  · intro p hEq hp hViol
    subst hEq
    have hNotGe : decide ((1000 : Int) * (Int.ofNat hMaxMilli - Int.ofNat s.totalHamiltonianMilli) ≥
        Int.ofNat (1000 - cbfGammaMilli) * p) = false :=
      decide_eq_false (Int.not_le.mpr hViol)
    unfold evaluateHamiltonianBarrier
    simp only [hp, ite_true, hNotGe, Bool.false_and, Bool.and_false]
  · intro hAuto
    simp [evaluateHamiltonianBarrier, hAuto]

/-! ### Part 4: Law 4 — Quantum No-Cloning Single-Use Collapse & Zeno Cadence -/

structure SingleUseCapabilityTokenSpec where
  tokenId : String
  nhiId : String
  toolName : String
  argsSha256 : String
  epoch : Nat
  expiresAtUnix : Nat
  macValid : Bool
  deriving DecidableEq, Repr

structure QuantumLedgerState where
  active : List SingleUseCapabilityTokenSpec := []
  consumed : List String := []
  deriving DecidableEq, Repr

structure QuantumZenoVerdictSpec where
  allowed : Bool
  tokenCollapsed : Bool
  replayDetected : Bool
  zenoSweepMs : Nat
  deriving DecidableEq, Repr

def clampTokenTtlSecs (ttlSecs : Nat) : Nat :=
  Nat.min (Nat.max ttlSecs MIN_TOKEN_TTL_SECS) MAX_TOKEN_TTL_SECS

def clampZenoSweepMs (rawMs : Nat) : Nat :=
  Nat.min (Nat.max rawMs MIN_ZENO_SWEEP_MS) MAX_ZENO_SWEEP_MS

/-- Atomically checks, collapses, and verifies a single-use capability token (`quantum_zeno_guard.rs:179-290`). -/
def consumeQuantumTokenOnce
    (ledger : QuantumLedgerState)
    (tok : SingleUseCapabilityTokenSpec)
    (expectedNhi expectedTool expectedArgsSha : String)
    (activeEpoch nowUnix rawSweepMs : Nat) : QuantumLedgerState × QuantumZenoVerdictSpec :=
  let zenoMs := clampZenoSweepMs rawSweepMs
  if ledger.consumed.contains tok.tokenId then
    (ledger, { allowed := false, tokenCollapsed := true, replayDetected := true
             , zenoSweepMs := Nat.min zenoMs 500 })
  else
    match ledger.active.find? (fun t => t.tokenId == tok.tokenId) with
    | none =>
      (ledger, { allowed := false, tokenCollapsed := false, replayDetected := false
               , zenoSweepMs := zenoMs })
    | some issued =>
      let nextLedger : QuantumLedgerState :=
        { active := ledger.active.filter (fun t => t.tokenId != tok.tokenId)
        , consumed := tok.tokenId :: ledger.consumed }
      let fieldsMatch :=
        tok.macValid &&
        (issued == tok) &&
        (tok.nhiId == expectedNhi) &&
        (tok.toolName == expectedTool) &&
        (tok.argsSha256 == expectedArgsSha) &&
        (tok.epoch == activeEpoch) &&
        decide (nowUnix ≤ tok.expiresAtUnix)
      (nextLedger, { allowed := fieldsMatch, tokenCollapsed := true, replayDetected := false
                   , zenoSweepMs := zenoMs })

/-- **Theorem (`abibo_law4_quantum_no_cloning_and_zeno_bounds`)**:
    1. Any token already in `ledger.consumed` is unconditionally rejected with `replayDetected = true`.
    2. After any active token is presented once to `consumeQuantumTokenOnce`, any second presentation
       (replay) is unconditionally rejected with `allowed = false ∧ replayDetected = true`.
    3. Expired tokens (`nowUnix > tok.expiresAtUnix`) or mismatched `(nhiId, toolName, argsSha256, epoch)`
       or invalid MAC fail closed (`allowed = false`).
    4. `clampZenoSweepMs` always lies in `[MIN_ZENO_SWEEP_MS, MAX_ZENO_SWEEP_MS]` (`[250, 30_000]`). -/
theorem abibo_law4_quantum_no_cloning_and_zeno_bounds
    (ledger : QuantumLedgerState)
    (tok : SingleUseCapabilityTokenSpec)
    (expNhi expTool expArgs : String)
    (activeEpoch nowUnix rawSweepMs : Nat) :
    (tok.tokenId ∈ ledger.consumed →
      (consumeQuantumTokenOnce ledger tok expNhi expTool expArgs activeEpoch nowUnix rawSweepMs).2.allowed = false ∧
      (consumeQuantumTokenOnce ledger tok expNhi expTool expArgs activeEpoch nowUnix rawSweepMs).2.replayDetected = true) ∧
    (∀ nextLedger v1,
      consumeQuantumTokenOnce ledger tok expNhi expTool expArgs activeEpoch nowUnix rawSweepMs = (nextLedger, v1) →
      v1.tokenCollapsed = true →
      ∀ expNhi2 expTool2 expArgs2 ep2 now2 raw2,
        (consumeQuantumTokenOnce nextLedger tok expNhi2 expTool2 expArgs2 ep2 now2 raw2).2.allowed = false ∧
        (consumeQuantumTokenOnce nextLedger tok expNhi2 expTool2 expArgs2 ep2 now2 raw2).2.replayDetected = true) ∧
    ((nowUnix > tok.expiresAtUnix ∨ tok.epoch ≠ activeEpoch ∨ tok.macValid = false ∨
      tok.nhiId ≠ expNhi ∨ tok.toolName ≠ expTool ∨ tok.argsSha256 ≠ expArgs) →
      (consumeQuantumTokenOnce ledger tok expNhi expTool expArgs activeEpoch nowUnix rawSweepMs).2.allowed = false) ∧
    (MIN_ZENO_SWEEP_MS ≤ clampZenoSweepMs rawSweepMs ∧
     clampZenoSweepMs rawSweepMs ≤ MAX_ZENO_SWEEP_MS) := by
  refine ⟨?_, ?_, ?_, ?_⟩
  · intro hMem
    simp [consumeQuantumTokenOnce, hMem]
  · intro nextLedger v1 hEq hCol expNhi2 expTool2 expArgs2 ep2 now2 raw2
    unfold consumeQuantumTokenOnce at hEq
    by_cases hCons : ledger.consumed.contains tok.tokenId = true
    · simp only [eq_true hCons, ite_true] at hEq
      injection hEq with hL _
      subst hL
      unfold consumeQuantumTokenOnce
      rw [hCons]
      exact ⟨rfl, rfl⟩
    · simp only [eq_false hCons, ite_false] at hEq
      cases hFind : ledger.active.find? (fun t => t.tokenId == tok.tokenId) with
      | none =>
        rw [hFind] at hEq
        injection hEq with _ hV
        rw [← hV] at hCol
        cases hCol
      | some issued =>
        rw [hFind] at hEq
        injection hEq with hL _
        subst hL
        have hIn : (tok.tokenId :: ledger.consumed).contains tok.tokenId = true := by simp
        unfold consumeQuantumTokenOnce
        rw [hIn]
        exact ⟨rfl, rfl⟩
  · intro hBad
    unfold consumeQuantumTokenOnce
    by_cases hCons : ledger.consumed.contains tok.tokenId = true
    · simp only [eq_true hCons, ite_true]
    · simp only [eq_false hCons, ite_false]
      cases hFind : ledger.active.find? (fun t => t.tokenId == tok.tokenId) with
      | none => simp
      | some issued =>
        dsimp only
        rcases hBad with hExp | hEp | hMac | hNhi | hTool | hArgs
        · have hF : decide (nowUnix ≤ tok.expiresAtUnix) = false :=
            decide_eq_false (Nat.not_le_of_gt hExp)
          simp [hF]
        · have hF : (tok.epoch == activeEpoch) = false := beq_false_of_ne hEp
          simp [hF]
        · simp [hMac]
        · have hF : (tok.nhiId == expNhi) = false := beq_false_of_ne hNhi
          simp [hF]
        · have hF : (tok.toolName == expTool) = false := beq_false_of_ne hTool
          simp [hF]
        · have hF : (tok.argsSha256 == expArgs) = false := beq_false_of_ne hArgs
          simp [hF]
  · unfold clampZenoSweepMs
    exact ⟨Nat.le_min.mpr ⟨Nat.le_max_right _ _, by decide⟩, Nat.min_le_right _ _⟩

/-! ### Part 5: Law 5 — Gauss's Law Information Flux & Faraday-Cage Lockout -/

structure GaussFluxVerdictSpec where
  allowed : Bool
  authorizedChargeQ : Nat
  faradayEngaged : Bool
  deriving DecidableEq, Repr

/-- Exact integer formalization of Law 5 (`gauss_flux_cage.rs:81-155`). -/
def evaluateGaussFlux
    (liveness : WorkstationLiveness)
    (baseAuthorizedCharge currentWindowFlux requestedFlux : Nat)
    (isOutboundOrWrite : Bool) : GaussFluxVerdictSpec :=
  let effBase := Nat.max baseAuthorizedCharge MIN_BASE_AUTHORIZED_CHARGE
  let qAuth := if liveness.humanLive && !liveness.workstationLocked then effBase else 0
  let projected := currentWindowFlux + requestedFlux
  if isOutboundOrWrite && decide (qAuth < projected) then
    { allowed := false, authorizedChargeQ := qAuth, faradayEngaged := true }
  else
    { allowed := true, authorizedChargeQ := qAuth, faradayEngaged := false }

/-- **Theorem (`abibo_law5_faraday_cage_zero_charge_when_locked`)**:
    1. Whenever `!liveness.humanLive ∨ liveness.workstationLocked = true`, `Q_authorized = 0`,
       so every outbound/write request (`requestedFlux > 0`) is denied and engages the Faraday Cage.
    2. Whenever an outbound/write request is allowed, projected window flux never exceeds `Q_authorized`. -/
theorem abibo_law5_faraday_cage_zero_charge_when_locked
    (liveness : WorkstationLiveness)
    (baseQ curFlux reqFlux : Nat)
    (isOut : Bool) :
    ((liveness.humanLive = false ∨ liveness.workstationLocked = true) →
      (evaluateGaussFlux liveness baseQ curFlux reqFlux isOut).authorizedChargeQ = 0 ∧
      (isOut = true → reqFlux > 0 →
        (evaluateGaussFlux liveness baseQ curFlux reqFlux isOut).allowed = false ∧
        (evaluateGaussFlux liveness baseQ curFlux reqFlux isOut).faradayEngaged = true)) ∧
    (isOut = true →
      (evaluateGaussFlux liveness baseQ curFlux reqFlux isOut).allowed = true →
      curFlux + reqFlux ≤ (evaluateGaussFlux liveness baseQ curFlux reqFlux isOut).authorizedChargeQ) := by
  refine ⟨?_, ?_⟩
  · intro hLocked
    have hCond : (liveness.humanLive && !liveness.workstationLocked) = false := by
      rcases hLocked with hDead | hLk
      · simp [hDead]
      · simp [hLk]
    refine ⟨?_, ?_⟩
    · unfold evaluateGaussFlux
      simp only [hCond, Bool.false_eq_true, ite_false]
      split <;> rfl
    · intro hOut hPos
      unfold evaluateGaussFlux
      have hGt : 0 < curFlux + reqFlux := by omega
      simp [hCond, hOut, hGt]
  · intro hOut hAllow
    unfold evaluateGaussFlux at hAllow ⊢
    dsimp only at hAllow ⊢
    by_cases hOver :
        (if (liveness.humanLive && !liveness.workstationLocked) = true
         then Nat.max baseQ MIN_BASE_AUTHORIZED_CHARGE else 0) < curFlux + reqFlux
    · simp only [hOut, decide_eq_true hOver, Bool.and_true, ite_true] at hAllow
      cases hAllow
    · simp only [hOut, decide_eq_false hOver, Bool.and_false, Bool.false_eq_true, ite_false]
      exact Nat.le_of_not_lt hOver

/-! ### Part 6: Law 6 — Radioactive Half-Life Dead-Man's Switch Decay -/

/-- Exact dyadic half-life equivalence (`half_life_decay.rs:49-89`):
    With `N_crit = 0.25 = 2^(-2)` and `N(t) = 2^(-elapsed / T_{1/2})`,
    `N(t) ≥ 0.25` holds iff `elapsed ≤ 2 * max(halfLife, MIN_HALF_LIFE_SECS)`. -/
def effectiveHalfLifeSecs (customHalfLife : Option Nat) (isHighRisk : Bool) : Nat :=
  let raw := match customHalfLife with
    | some h => h
    | none => if isHighRisk then HIGH_RISK_HALF_LIFE_SECS else DEFAULT_HALF_LIFE_SECS
  Nat.max raw MIN_HALF_LIFE_SECS

def evaluateHalfLifeDecay
    (lastHeartbeatUnix nowUnix : Nat)
    (customHalfLife : Option Nat)
    (isHighRisk : Bool) : Bool :=
  let hl := effectiveHalfLifeSecs customHalfLife isHighRisk
  let elapsed := nowUnix - lastHeartbeatUnix
  decide (elapsed ≤ 2 * hl)

/-- **Theorem (`abibo_law6_halflife_deadman_auto_revokes`)**:
    1. Any silent duration `elapsed > 2 * effectiveHalfLifeSecs` unconditionally auto-revokes (`false`).
    2. Default connectors (`custom = none, isHighRisk = false`) auto-revoke strictly after `600s`.
    3. High-risk connectors (`custom = none, isHighRisk = true`) auto-revoke strictly after `120s`. -/
theorem abibo_law6_halflife_deadman_auto_revokes
    (lastHb now : Nat) (customHl : Option Nat) (isHighRisk : Bool) :
    (now - lastHb > 2 * effectiveHalfLifeSecs customHl isHighRisk →
      evaluateHalfLifeDecay lastHb now customHl isHighRisk = false) ∧
    (now - lastHb > 600 → evaluateHalfLifeDecay lastHb now none false = false) ∧
    (now - lastHb > 120 → evaluateHalfLifeDecay lastHb now none true = false) := by
  refine ⟨?_, ?_, ?_⟩
  · intro hGt
    unfold evaluateHalfLifeDecay
    exact decide_eq_false (Nat.not_le_of_gt hGt)
  · intro hGt
    unfold evaluateHalfLifeDecay
    have hHl : effectiveHalfLifeSecs none false = 300 := rfl
    rw [hHl]
    exact decide_eq_false (by omega)
  · intro hGt
    unfold evaluateHalfLifeDecay
    have hHl : effectiveHalfLifeSecs none true = 60 := rfl
    rw [hHl]
    exact decide_eq_false (by omega)

/-! ### Part 7: Law 7, Red-Team Upgrades (Schema Pinning, Memory Provenance, Loopback NMT) & MCP Gateway -/

inductive HitlTicketStatus : Type where
  | Pending
  | Approved
  | Denied
  | ExpiredDenied
  deriving DecidableEq, Repr

instance : BEq HitlTicketStatus where
  beq a b := decide (a = b)

instance : LawfulBEq HitlTicketStatus where
  eq_of_beq h := of_decide_eq_true h
  rfl := decide_eq_true rfl

inductive McpMediationDecision : Type where
  | Approved
  | PendingHitl
  | Denied
  | ExpiredDenied
  deriving DecidableEq, Repr, BEq

inductive MemoryPlane : Type where
  | ControlPlaneTrusted
  | InertDataPlane
  deriving DecidableEq, Repr, BEq

structure SchemaPinEntry where
  key : String
  pinnedSha256 : String
  deriving DecidableEq, Repr

structure SchemaPinVerdictSpec where
  allowed : Bool
  rugPullDetected : Bool
  deriving DecidableEq, Repr

/-- Models `McpToolSchemaPinRegistry::verify_manifest` (`schema_pinning.rs:110-165`). -/
def verifySchemaPin
    (pins : List SchemaPinEntry)
    (key observedSha256 : String)
    (trustOnFirstUse : Bool) : SchemaPinVerdictSpec :=
  match pins.find? (fun p => p.key == key) with
  | some existing =>
    if existing.pinnedSha256 == observedSha256 then
      { allowed := true, rugPullDetected := false }
    else
      { allowed := false, rugPullDetected := true }
  | none =>
    if trustOnFirstUse then
      { allowed := true, rugPullDetected := false }
    else
      { allowed := false, rugPullDetected := false }

/-- **Theorem (`abibo_schema_pin_blocks_rug_pull_and_unpinned`)**:
    1. Digest drift against a pinned manifest sets `rugPullDetected = true ∧ allowed = false`.
    2. Unpinned tools fail closed (`allowed = false`) whenever `trustOnFirstUse = false`. -/
theorem abibo_schema_pin_blocks_rug_pull_and_unpinned
    (pins : List SchemaPinEntry) (key observedSha : String) (tofu : Bool) :
    (∀ existing,
      pins.find? (fun p => p.key == key) = some existing →
      existing.pinnedSha256 ≠ observedSha →
      verifySchemaPin pins key observedSha tofu = { allowed := false, rugPullDetected := true }) ∧
    (pins.find? (fun p => p.key == key) = none →
      tofu = false →
      (verifySchemaPin pins key observedSha tofu).allowed = false) := by
  refine ⟨?_, ?_⟩
  · intro existing hFind hNe
    have hBeqF : (existing.pinnedSha256 == observedSha) = false := beq_false_of_ne hNe
    unfold verifySchemaPin
    rw [hFind]
    simp [hBeqF]
  · intro hNone hNoTofu
    unfold verifySchemaPin
    rw [hNone]
    simp [hNoTofu]

structure MemoryAttestationSpec where
  normalizedPath : String
  contentSha256 : String
  hmacValid : Bool
  deriving DecidableEq, Repr

/-- Models `MemoryProvenanceGuard::evaluate_content` (`memory_provenance.rs:153-250`). -/
def evaluateMemoryProvenance
    (attestations : List MemoryAttestationSpec)
    (normPath observedSha : String)
    (hasMotw hasInjection : Bool) : MemoryPlane :=
  if hasMotw || hasInjection then
    .InertDataPlane
  else
    match attestations.find? (fun a => a.normalizedPath == normPath) with
    | none => .InertDataPlane
    | some rec =>
      if rec.hmacValid && (rec.contentSha256 == observedSha) then
        .ControlPlaneTrusted
      else
        .InertDataPlane

/-- **Theorem (`abibo_memory_provenance_quarantines_untrusted`)**:
    Mark-of-the-Web, prompt-injection/Unicode smuggling, missing attestation, invalid HMAC,
    or content-digest tampering unconditionally forces `MemoryPlane.InertDataPlane`. -/
theorem abibo_memory_provenance_quarantines_untrusted
    (attestations : List MemoryAttestationSpec)
    (normPath observedSha : String) (hasMotw hasInj : Bool) :
    (hasMotw = true → evaluateMemoryProvenance attestations normPath observedSha hasMotw hasInj = .InertDataPlane) ∧
    (hasInj = true → evaluateMemoryProvenance attestations normPath observedSha hasMotw hasInj = .InertDataPlane) ∧
    (attestations.find? (fun a => a.normalizedPath == normPath) = none →
      evaluateMemoryProvenance attestations normPath observedSha hasMotw hasInj = .InertDataPlane) ∧
    (∀ rec, attestations.find? (fun a => a.normalizedPath == normPath) = some rec →
      (rec.hmacValid = false ∨ rec.contentSha256 ≠ observedSha) →
      evaluateMemoryProvenance attestations normPath observedSha hasMotw hasInj = .InertDataPlane) := by
  refine ⟨?_, ?_, ?_, ?_⟩
  · intro hM; simp [evaluateMemoryProvenance, hM]
  · intro hI; simp [evaluateMemoryProvenance, hI]
  · intro hNone
    unfold evaluateMemoryProvenance
    cases hMI : (hasMotw || hasInj) <;> simp [hNone]
  · intro rec hFind hBad
    unfold evaluateMemoryProvenance
    cases hMI : (hasMotw || hasInj) with
    | true => rfl
    | false =>
      rw [hFind]
      rcases hBad with hHmac | hSha
      · simp [hHmac]
      · have hF : (rec.contentSha256 == observedSha) = false := beq_false_of_ne hSha
        simp [hF]

/-- Models `validate_loopback_translate_url` (`translation_layer.rs:145-167`):
    accepts ONLY `http`/`https` targeting loopback `127.0.0.1`, `localhost`, or `::1`/`[::1]`. -/
def validateLoopbackTranslateUrl (scheme host : String) : Bool :=
  (scheme == "http" || scheme == "https") &&
  (host == "127.0.0.1" || host == "localhost" || host == "::1" || host == "[::1]")

/-- **Theorem (`abibo_nmt_url_loopback_only`)**:
    `validateLoopbackTranslateUrl` accepts a target iff the scheme is `http`/`https` AND
    the host is strictly loopback (`127.0.0.1`, `localhost`, `::1`, or `[::1]`). -/
theorem abibo_nmt_url_loopback_only (scheme host : String) :
    validateLoopbackTranslateUrl scheme host = true ↔
      (scheme = "http" ∨ scheme = "https") ∧
      (host = "127.0.0.1" ∨ host = "localhost" ∨ host = "::1" ∨ host = "[::1]") := by
  unfold validateLoopbackTranslateUrl
  simp only [Bool.and_eq_true, Bool.or_eq_true, beq_iff_eq, or_assoc]

/-! ### Part 8: Conjunctive Default-Closed ABIBO MCP Gateway (`mcp_gateway.rs`) -/

structure NonHumanIdentitySpec where
  nhiId : String
  allowedTools : List String
  writeCapable : Bool
  revoked : Bool
  deriving DecidableEq, Repr

structure HitlTicketSpec where
  createdAtUnix : Nat
  expiresAtUnix : Nat
  status : HitlTicketStatus
  deriving DecidableEq, Repr

def isHitlTicketApprovedAndFresh (t : HitlTicketSpec) (nowUnix : Nat) : Bool :=
  (t.status == .Approved) &&
  decide (nowUnix ≤ t.expiresAtUnix) &&
  decide (t.expiresAtUnix ≤ t.createdAtUnix + DEFAULT_HITL_TTL_SECS)

structure AbiboGatewayInputs where
  nhiRecord : Option NonHumanIdentitySpec
  toolName : String
  isWriteOrMutating : Bool
  ssrfOrCdpDetected : Bool
  perplexityOrLrlBlocked : Bool
  dlpBlocked : Bool
  schemaPinOk : Bool
  cedarForbidTriggered : Bool
  law1RelativityOk : Bool
  law2ThermodynamicsOk : Bool
  law3HamiltonianOk : Bool
  law4QuantumOk : Bool
  law5GaussOk : Bool
  law6HalfLifeOk : Bool
  law7SpectralBeaconOk : Bool
  requiresHitl : Bool
  hitlTicket : Option HitlTicketSpec
  nowUnix : Nat
  deriving DecidableEq, Repr

def abiboAllGuardsOk (inp : AbiboGatewayInputs) : Bool :=
  let nhiOk : Bool := match inp.nhiRecord with
    | none => false
    | some nhi =>
      !nhi.revoked &&
      nhi.allowedTools.contains inp.toolName &&
      (!inp.isWriteOrMutating || nhi.writeCapable)
  nhiOk &&
  !inp.ssrfOrCdpDetected &&
  !inp.perplexityOrLrlBlocked &&
  !inp.dlpBlocked &&
  inp.schemaPinOk &&
  !inp.cedarForbidTriggered &&
  inp.law1RelativityOk &&
  inp.law2ThermodynamicsOk &&
  inp.law3HamiltonianOk &&
  inp.law4QuantumOk &&
  inp.law5GaussOk &&
  inp.law6HalfLifeOk &&
  inp.law7SpectralBeaconOk

/-- Default-closed conjunctive mediation decision mirroring `AbiboMediationCoordinator::mediate`. -/
def mediateMcpCall (inp : AbiboGatewayInputs) : McpMediationDecision :=
  if !abiboAllGuardsOk inp then
    .Denied
  else if inp.requiresHitl then
    match inp.hitlTicket with
    | none => .PendingHitl
    | some t =>
      if inp.nowUnix > t.expiresAtUnix then .ExpiredDenied
      else if isHitlTicketApprovedAndFresh t inp.nowUnix then .Approved
      else if t.status == .Pending then .PendingHitl
      else .Denied
  else
    .Approved

/-- **Theorem (`abibo_gateway_conjunctive_fail_closed`)**:
    `mediateMcpCall inp = .Approved` ONLY when:
    1. A registered, non-revoked NHI owns `inp.toolName` in its allowlist (and `writeCapable = true`
       if mutating),
    2. Zero SSRF/IMDS/CDP, LRL/Perplexity, DLP, Schema Rug-Pull, or Cedar Forbid violations exist,
    3. ALL SEVEN Physics Containment Laws (Relativity, Thermodynamics, Hamiltonian, Quantum,
       Gauss/Faraday, Half-Life, Spectral Beacon) allow, AND
    4. If `requiresHitl = true`, a non-expired (`nowUnix ≤ expiresAtUnix ≤ createdAt + 180s`)
       `.Approved` HITL ticket is present. -/
theorem abibo_gateway_conjunctive_fail_closed (inp : AbiboGatewayInputs)
    (hApp : mediateMcpCall inp = .Approved) :
    (∃ nhi, inp.nhiRecord = some nhi ∧ nhi.revoked = false ∧
      inp.toolName ∈ nhi.allowedTools ∧ (inp.isWriteOrMutating = true → nhi.writeCapable = true)) ∧
    inp.ssrfOrCdpDetected = false ∧
    inp.perplexityOrLrlBlocked = false ∧
    inp.dlpBlocked = false ∧
    inp.schemaPinOk = true ∧
    inp.cedarForbidTriggered = false ∧
    inp.law1RelativityOk = true ∧
    inp.law2ThermodynamicsOk = true ∧
    inp.law3HamiltonianOk = true ∧
    inp.law4QuantumOk = true ∧
    inp.law5GaussOk = true ∧
    inp.law6HalfLifeOk = true ∧
    inp.law7SpectralBeaconOk = true ∧
    (inp.requiresHitl = true →
      ∃ t, inp.hitlTicket = some t ∧ t.status = .Approved ∧
        inp.nowUnix ≤ t.expiresAtUnix ∧
        t.expiresAtUnix ≤ t.createdAtUnix + DEFAULT_HITL_TTL_SECS) := by
  unfold mediateMcpCall at hApp
  cases hG : abiboAllGuardsOk inp with
  | false =>
    rw [hG] at hApp; simp at hApp
  | true =>
    rw [hG] at hApp
    simp only [Bool.not_true, Bool.false_eq_true, ite_false] at hApp
    have hAll := hG
    unfold abiboAllGuardsOk at hAll
    simp only [Bool.and_eq_true, Bool.not_eq_true'] at hAll
    rcases hAll with ⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨hNhi, hSsrf⟩, hPerp⟩, hDlp⟩, hPin⟩, hCedar⟩, hL1⟩, hL2⟩, hL3⟩, hL4⟩, hL5⟩, hL6⟩, hL7⟩
    refine ⟨?_, hSsrf, hPerp, hDlp, hPin, hCedar, hL1, hL2, hL3, hL4, hL5, hL6, hL7, ?_⟩
    · cases hRec : inp.nhiRecord with
      | none => rw [hRec] at hNhi; cases hNhi
      | some nhi =>
        rw [hRec] at hNhi
        simp only [Bool.and_eq_true, Bool.not_eq_true', Bool.or_eq_true] at hNhi
        refine ⟨nhi, rfl, hNhi.1.1, List.mem_of_elem_eq_true hNhi.1.2, ?_⟩
        intro hMut
        rcases hNhi.2 with hNotM | hWc
        · rw [hMut] at hNotM; cases hNotM
        · exact hWc
    · intro hReq
      simp only [hReq, ite_true] at hApp
      cases hTick : inp.hitlTicket with
      | none => rw [hTick] at hApp; cases hApp
      | some t =>
        rw [hTick] at hApp
        dsimp only at hApp
        by_cases hExp : inp.nowUnix > t.expiresAtUnix
        · simp only [eq_true hExp, ite_true] at hApp; cases hApp
        · simp only [eq_false hExp, ite_false] at hApp
          by_cases hFresh : isHitlTicketApprovedAndFresh t inp.nowUnix = true
          · unfold isHitlTicketApprovedAndFresh at hFresh
            simp only [Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at hFresh
            exact ⟨t, rfl, hFresh.1.1, hFresh.1.2, hFresh.2⟩
          · simp only [eq_false hFresh, ite_false] at hApp
            by_cases hPend : (t.status == .Pending) = true
            · simp only [eq_true hPend, ite_true] at hApp; cases hApp
            · simp only [eq_false hPend, ite_false] at hApp; cases hApp

/-! ### Non-Vacuity Witnesses (`rfl` / `decide`) -/

section NonVacuityWitnesses

example :
    (evaluateRelativity {} { humanLive := true, workstationLocked := true, epoch := 5, lastHeartbeatUnix := 1000 } 5 1010 25).allowed = false ∧
    (evaluateRelativity {} { humanLive := true, workstationLocked := false, epoch := 5, lastHeartbeatUnix := 1000 } 5 1010 25).allowed = true := by
  exact ⟨rfl, rfl⟩

example :
    evaluateHalfLifeDecay 1000 1601 none false = false ∧
    evaluateHalfLifeDecay 1000 1121 none true = false ∧
    evaluateHalfLifeDecay 1000 1120 none true = true := by
  decide

example :
    validateLoopbackTranslateUrl "http" "127.0.0.1" = true ∧
    validateLoopbackTranslateUrl "https" "api.openai.com" = false := by
  decide

end NonVacuityWitnesses

end AgentOctopusFormal
