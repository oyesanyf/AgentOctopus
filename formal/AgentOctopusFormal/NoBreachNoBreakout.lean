import AgentOctopusFormal.CoreTypes
import AgentOctopusFormal.FsmContainment
import AgentOctopusFormal.HomologicalMesh
import AgentOctopusFormal.EpochAutotomy
import AgentOctopusFormal.CageNoDirectBind
import AgentOctopusFormal.CedarAndTemporal
import AgentOctopusFormal.MandateAndQuorum
import AgentOctopusFormal.IsolationAndPerimeter
import AgentOctopusFormal.CrossOsSandboxes
import AgentOctopusFormal.WasmTier1Sandbox
import AgentOctopusFormal.AbiboPhysicsGateway
import AgentOctopusFormal.RtAspAndCredentialMasking
import AgentOctopusFormal.PreExecReaAndLatentShield
import AgentOctopusFormal.MerkleAuditLog

namespace AgentOctopusFormal

/-!
# Master Formal Verification Composition: `no_breakout`, `no_breach` & Cross-Ring Halting

Composes ALL 15 security verification modules of AgentOctopus:
- Rings 1–4 (`CoreTypes`, `FsmContainment`, `HomologicalMesh`, `EpochAutotomy`)
- CAGE (`CageNoDirectBind`: BFS `NoDirectBind`, `CageRoutingSeal`, `CbfSafetyEngine`, `DebitLedger`, SR 26-2)
- Cedar PARC + Dogwood Past-Only MFOTL (`CedarAndTemporal`: multi-step tighten-only trace, supervisor receipts)
- AgentMesh Mandate Attenuation + M-of-N Quorum (`MandateAndQuorum`)
- Isolation & Perimeter (`IsolationAndPerimeter`: concrete path scanners, SSRF/DNS pinning, Windows pre-resume, Shield Latch, Ring 4 Sentinel)
- Cross-OS Tier-2 Kernel Sandboxes (`CrossOsSandboxes`: Linux `seccomp-BPF` VM bytecode, macOS Seatbelt SBPL, BSD `pledge`/Capsicum, Quarantine Firewall Port Sanitizer)
- Tier-1 Wasmtime Capability Sandbox (`WasmTier1Sandbox`)
- 7-Law Physics ABIBO Containment & Default-Closed MCP Vault Gateway (`AbiboPhysicsGateway`)
- Pillar 1 RT-ASP, Mandatory Write-Deny, `CredentialSentinelMasker`, Loopback Proxy & Evolution Guard (`RtAspAndCredentialMasking`)
- R7 Pre-Spawn `<2ms` REA Binary Gate & R8 Pure-Rust `UnifiedSecurityShield` (`PreExecReaAndLatentShield`)
- RFC 6962 SHA-256 Merkle Audit Tree (`MerkleAuditLog`)
-/

structure AgentOctopusSystemState where
  armRole : ArmRole
  armLayer : DeterministicLayerState
  armEpoch : ArmEpochState
  taint : TaintState
  meshGuard : MeshGuard
  delegationGuard : DelegationScopeGuard
  trustVerifier : IndependentTrustBoundaryVerifier
  bfsState : BfsState
  sealStore : RoutingSealStore
  ledger : DebitLedgerState
  cedarEnabled : Bool
  cedarPolicies : List CedarPolicy
  temporalTrace : TemporalTrace
  rootMandate : AttenuatedMandate
  activeMandate : AttenuatedMandate
  quorumGuard : QuorumPolicyGuard
  shieldPosture : KernelShieldPosture
  sentinelState : SentinelSupervisorState
  winPolicy : WindowsConfinementPolicy
  bsdPosture : BsdConfinementPosture
  seatbeltProfile : MacosSeatbeltProfile
  wasmLimits : WasmSandboxLimits
  wasmEpochDeadline : Nat
  wasmStore : WasmStoreState
  abiboTaint : AbiboTaintState
  abiboQuantumLedger : QuantumLedgerState
  abiboFaradayEngaged : Bool
  proxyPolicy : ProxyDomainPolicy
  maskedCredentials : List MaskedCredentialEntry
  reaPolicy : ReaPreSpawnPolicy
  merkleLeaves : List (List Nat)

def SystemInitialValid (sys : AgentOctopusSystemState) : Prop :=
  sys.armLayer = DeterministicLayerState.init sys.armLayer.policy ∧
  sys.armEpoch.revokedEpochs = [] ∧
  sys.taint.floor = roleTrustTier sys.armRole ∧
  sys.bfsState = bfsInitialState ∧
  sys.ledger.cfg.bMin ≤ sys.ledger.initialBudget ∧
  sys.ledger = DebitLedgerState.init sys.ledger.cfg sys.ledger.initialBudget ∧
  MandateReachable sys.rootMandate sys.activeMandate ∧
  0 < sys.quorumGuard.quorumThreshold ∧
  sys.cedarEnabled = true ∧
  sys.sentinelState.systemState = .Healthy ∧
  sys.sentinelState.isLockedDown = false ∧
  verifyWindowsConfinementInvariants sys.winPolicy = true ∧
  sys.wasmStore = WasmStoreState.init sys.wasmLimits sys.wasmEpochDeadline ∧
  sys.abiboFaradayEngaged = false ∧
  sys.bsdPosture.noNewPrivs = true ∧
  sys.bsdPosture.failClosed = true ∧
  sys.seatbeltProfile.denyDefault = true

inductive SystemAction : Type where
  | fsmStep (act : LayerAction)
  | epochStep (act : EpochAction)
  | meshIngest (selfArmId : Nat) (selfEpochValid : Bool) (msg : ArmRingMeshMessage)
  | delegationInvoke (originator target : ArmRole) (chain : List ArmRole) (tool : String)
  | consumeDiracAndThreeLayer
      (t : DiracDeltaCapabilityTicket) (ctx : DiracConsumeContext) (gateInp : ThreeLayerGateInput)
  | cageAdvance (nextBfs : BfsState)
  | cageConsumeSeal
      (sigValid : CageRoutingSeal → Bool) (rseal : CageRoutingSeal) (expDig expRec : String) (now : Nat)
  | ledgerReserve (cost : Int) (debitId : String)
  | ledgerConfirm (debitId : String)
  | ledgerRollback (debitId : String)
  | ledgerRollbackLifo
  | cedarTighten (p : CedarPolicy)
  | cedarTemporalAuthorize
      (agentId : PrincipalId) (action : CedarAction) (resType : CedarEntityType)
      (resId : String) (cCtx : CedarContext) (clause : Option TemporalClauseStatus) (tCtx : TemporalContext)
  | attenuateMandateStep
      (delegatorKey : Nat) (delegateeSpiffeId : String) (delegateeKey : Nat)
      (narrowedServices narrowedPublish : List MeshUri) (newExpiresAt now : Nat) (childSigValid : Bool)
  | quorumCommitStep (proposal : PolicyProposal) (atts : List PolicyAttestation)
  | perimeterFileOpen
      (root : ConfinedHandleNode) (inp : SandboxPathInput) (dirs : List ConfinedHandleNode) (leaf : ConfinedHandleNode)
  | perimeterEgress
      (req : EgressUrlRequest) (allowedDomains : List String) (resolvedIps : List IpAddrSpec)
  | spawnChild (attempt : ChildSpawnAttempt)
  | shieldApply (nextPosture : KernelShieldPosture)
  | sentinelObserve (obs : SentinelObservation)
  | sentinelHeartbeat (seq uptimeMs : Nat) (policyOk containmentOk hmacOk : Bool)
  | wasmGuestStep (wact : WasmAction)
  | abiboMediateMcp (inp : AbiboGatewayInputs)
  | abiboEngageFaraday
  | rtAspWritePath (rawPath : String)
  | reaPreSpawnExec (verdict : BinaryIntegrityVerdictSpec) (shieldInp : LatentShieldEvalInput) (rlAdvisory : Bool)
  | merkleAppendAudit (leafData : List Nat)

/-- Cross-ring execution-halting condition: any Ring 4 Sentinel lockdown, severed `ArmEpoch`,
    `Quarantined` Ring 1 FSM, or latched Law 5 Faraday Cage halts ALL privileged execution actions. -/
def systemExecutionHalted (sys : AgentOctopusSystemState) : Bool :=
  sys.sentinelState.isLockedDown ||
  sys.armEpoch.isSevered ||
  decide (sys.armLayer.fsmState = .Quarantined) ||
  sys.abiboFaradayEngaged

/-- Classifies privileged execution/egress/spawn/mutation actions that MUST be blocked whenever
    `systemExecutionHalted sys = true`. Defensive observation, lockdown, severing, quarantine,
    rollback, audit-logging, and tighten-only policy actions remain permitted. -/
def isExecutionAction : SystemAction → Bool
  | .delegationInvoke _ _ _ _ => true
  | .consumeDiracAndThreeLayer _ _ _ => true
  | .cageConsumeSeal _ _ _ _ _ => true
  | .ledgerReserve _ _ => true
  | .cedarTemporalAuthorize _ _ _ _ _ _ _ => true
  | .perimeterFileOpen _ _ _ _ => true
  | .perimeterEgress _ _ _ => true
  | .spawnChild _ => true
  | .wasmGuestStep wact =>
      match wact with
      | .incrementEpoch => false
      | .tripKillswitch => false
      | _ => true
  | .abiboMediateMcp _ => true
  | .rtAspWritePath _ => true
  | .reaPreSpawnExec _ _ _ => true
  | _ => false

def stepSystemBody (sys : AgentOctopusSystemState) (act : SystemAction) : Option AgentOctopusSystemState :=
  match act with
  | .fsmStep lact =>
    match stepLayer sys.armLayer lact with
    | some nextLayer => some { sys with armLayer := nextLayer }
    | none => none
  | .epochStep eact =>
    some { sys with armEpoch := stepEpoch sys.armEpoch eact }
  | .meshIngest selfArmId selfEpochValid msg =>
    match verifyIncomingMessage selfArmId sys.armRole selfEpochValid sys.taint msg with
    | .error _ => none
    | .ok (verified, nextTaint) =>
      match validateMeshMessage sys.meshGuard verified with
      | .error _ => none
      | .ok _ => some { sys with taint := nextTaint }
  | .delegationInvoke orig target chain tool =>
    match validateDelegation sys.delegationGuard orig chain target tool with
    | .ok () => some sys
    | .error _ => none
  | .consumeDiracAndThreeLayer t ctx gateInp =>
    if (t.consumeOnce ctx).2.isOk && (evaluateThreeLayerGate sys.trustVerifier gateInp).allowed then
      some sys
    else
      none
  | .cageAdvance nextBfs =>
    if nextBfs ∈ gatedNext sys.bfsState then
      some { sys with bfsState := nextBfs }
    else
      none
  | .cageConsumeSeal sigValid rseal expDig expRec now =>
    match validateAndConsume sigValid sys.sealStore rseal expDig expRec now with
    | .ok nextStore => some { sys with sealStore := nextStore }
    | .error _ => none
  | .ledgerReserve cost debitId =>
    match preReserve sys.ledger cost debitId with
    | .ok nextLedger => some { sys with ledger := nextLedger }
    | .error _ => none
  | .ledgerConfirm debitId =>
    match confirmLedger sys.ledger debitId with
    | .ok nextLedger => some { sys with ledger := nextLedger }
    | .error _ => none
  | .ledgerRollback debitId =>
    match rollbackLedger sys.ledger debitId with
    | .ok nextLedger => some { sys with ledger := nextLedger }
    | .error _ => none
  | .ledgerRollbackLifo =>
    match rollbackLifoLedger sys.ledger with
    | .ok nextLedger => some { sys with ledger := nextLedger }
    | .error _ => none
  | .cedarTighten p =>
    match addTightenOnlyForbidPolicy sys.cedarPolicies p with
    | some nextPols => some { sys with cedarPolicies := nextPols }
    | none => none
  | .cedarTemporalAuthorize agentId action resType resId cCtx clause tCtx =>
    if evaluateCedarAndTemporalGate sys.cedarEnabled sys.cedarPolicies agentId sys.armRole
        action resType resId cCtx clause sys.temporalTrace tCtx then
      some sys
    else
      none
  | .attenuateMandateStep delegatorKey delegateeSpiffeId delegateeKey
      narrowedServices narrowedPublish newExpiresAt now childSigValid =>
    match attenuateMandate sys.activeMandate delegatorKey delegateeSpiffeId delegateeKey
        narrowedServices narrowedPublish newExpiresAt now childSigValid with
    | .ok nextMandate => some { sys with activeMandate := nextMandate }
    | .error _ => none
  | .quorumCommitStep proposal atts =>
    match submitAndCommitProposal sys.quorumGuard proposal atts with
    | .ok nextGuard => some { sys with quorumGuard := nextGuard }
    | .error _ => none
  | .perimeterFileOpen root inp dirs leaf =>
    match openConfined root inp dirs leaf with
    | .ok _ => some sys
    | .error _ => none
  | .perimeterEgress req allowedDomains resolvedIps =>
    match resolveAndPin req allowedDomains resolvedIps with
    | .ok _ => some sys
    | .error _ => none
  | .spawnChild attempt =>
    match tryResumeChild sys.winPolicy attempt with
    | .Resumed => some sys
    | .TerminatedBeforeResume => none
  | .shieldApply nextPosture =>
    match applyPosture sys.shieldPosture nextPosture with
    | .ok nextSh => some { sys with shieldPosture := nextSh }
    | .error _ => none
  | .sentinelObserve obs =>
    some { sys with sentinelState := (stepObservation sys.sentinelState obs).1 }
  | .sentinelHeartbeat seq uptimeMs policyOk containmentOk hmacOk =>
    some { sys with sentinelState := (stepHeartbeat sys.sentinelState seq uptimeMs policyOk containmentOk hmacOk).1 }
  | .wasmGuestStep wact =>
    let res := stepWasmStore sys.wasmStore wact
    match res.2 with
    | .ok () => some { sys with wasmStore := res.1 }
    | .error _ => none
  | .abiboMediateMcp inp =>
    match mediateMcpCall inp with
    | .Approved => some sys
    | _ => none
  | .abiboEngageFaraday =>
    some { sys with abiboFaradayEngaged := true }
  | .rtAspWritePath rawPath =>
    if isPathBlockedForWrite rawPath then none else some sys
  | .reaPreSpawnExec verdict shieldInp rlAdvisory =>
    let detAllow := evaluateReaPreSpawnGate sys.reaPolicy verdict == REA_EXIT_CODE_ALLOW
    let shieldBlock := evaluateLatentShieldBlock shieldInp
    if composeWithDeterministicGates detAllow shieldBlock rlAdvisory then
      some sys
    else
      none
  | .merkleAppendAudit leafData =>
    some { sys with merkleLeaves := sys.merkleLeaves ++ [leafData] }

/-- Cross-ring coupled system transition function. -/
def stepSystem (sys : AgentOctopusSystemState) (act : SystemAction) : Option AgentOctopusSystemState :=
  if isExecutionAction act && systemExecutionHalted sys then
    none
  else
    stepSystemBody sys act

/-- **Cross-Ring Halting Theorem (`halted_system_blocks_all_execution`)**:
    Whenever ANY cross-ring containment halt holds (Ring 4 Sentinel lockdown, severed `ArmEpoch`,
    `Quarantined` FSM state, or Law 5 Faraday Cage lockout), EVERY execution action
    (`perimeterFileOpen`, `perimeterEgress`, `spawnChild`, `cedarTemporalAuthorize`,
    `ledgerReserve`, Wasm guest steps, ABIBO MCP execution, RT-ASP writes, REA pre-spawn exec,
    delegation, Dirac/3-layer, CAGE seal consume) is unconditionally blocked (`stepSystem = none`). -/
theorem halted_system_blocks_all_execution
    (sys : AgentOctopusSystemState) (act : SystemAction)
    (hExec : isExecutionAction act = true)
    (hHalted : sys.sentinelState.isLockedDown = true ∨
               sys.armEpoch.isSevered = true ∨
               sys.armLayer.fsmState = .Quarantined ∨
               sys.abiboFaradayEngaged = true) :
    stepSystem sys act = none := by
  have hH : systemExecutionHalted sys = true := by
    unfold systemExecutionHalted
    rcases hHalted with h1 | h2 | h3 | h4
    · simp [h1]
    · simp [h2]
    · simp [h3]
    · simp [h4]
  simp [stepSystem, hExec, hH]

inductive SystemReachable (initSys : AgentOctopusSystemState) : AgentOctopusSystemState → Prop where
  | init : SystemReachable initSys initSys
  | step {s s' : AgentOctopusSystemState} (act : SystemAction) :
      SystemReachable initSys s → stepSystem s act = some s' → SystemReachable initSys s'

private theorem stepSystem_preserves_invariants
    (initSys sys : AgentOctopusSystemState)
    (hInit : SystemInitialValid initSys)
    (hReach : SystemReachable initSys sys) :
    LayerReachable initSys.armLayer.policy sys.armLayer ∧
    EpochTrace initSys.armEpoch sys.armEpoch ∧
    GatedReachable sys.bfsState ∧
    LedgerReachable initSys.ledger.cfg initSys.ledger.initialBudget sys.ledger ∧
    MandateReachable initSys.rootMandate sys.activeMandate ∧
    sys.rootMandate = initSys.rootMandate ∧
    0 < sys.quorumGuard.quorumThreshold ∧
    sys.cedarEnabled = true ∧
    ShieldApplyTrace initSys.shieldPosture sys.shieldPosture ∧
    verifyWindowsConfinementInvariants sys.winPolicy = true ∧
    WasmReachable initSys.wasmLimits initSys.wasmEpochDeadline sys.wasmStore ∧
    CedarTightenTrace initSys.cedarPolicies sys.cedarPolicies ∧
    sys.bsdPosture.noNewPrivs = true ∧
    sys.bsdPosture.failClosed = true ∧
    sys.seatbeltProfile.denyDefault = true := by
  induction hReach with
  | init =>
    rcases hInit with ⟨hL, _, _, hBfs, _, hLed, hMand, hQuo, hCed, _, _, hWin, hWasm, _, hBsdN, hBsdF, hSb⟩
    refine ⟨?_, EpochTrace.refl _, ?_, ?_, hMand, rfl, hQuo, hCed, ShieldApplyTrace.refl _, hWin,
      ?_, CedarTightenTrace.refl, hBsdN, hBsdF, hSb⟩
    · rw [hL]; exact LayerReachable.init
    · rw [hBfs]; exact GatedReachable.init
    · rw [hLed]; exact LedgerReachable.init
    · rw [hWasm]; exact WasmReachable.init
  | @step s s' act _ hStep ih =>
    rcases ih with ⟨ihLayer, ihEpoch, ihBfs, ihLedger, ihMand, ihRootEq, ihQuo, ihCed, ihShield, ihWin,
      ihWasm, ihCedTr, ihBsdN, ihBsdF, ihSb⟩
    unfold stepSystem at hStep
    by_cases hHalt : (isExecutionAction act && systemExecutionHalted s) = true
    · simp only [eq_true hHalt, ite_true] at hStep; cases hStep
    · simp only [eq_false hHalt, ite_false] at hStep
      cases act with
      | fsmStep lact =>
        dsimp only [stepSystemBody] at hStep
        cases hL : stepLayer s.armLayer lact with
        | none => rw [hL] at hStep; cases hStep
        | some nextLayer =>
          rw [hL] at hStep; injection hStep with hEq; subst hEq
          exact ⟨LayerReachable.step ihLayer hL, ihEpoch, ihBfs, ihLedger, ihMand, ihRootEq, ihQuo,
            ihCed, ihShield, ihWin, ihWasm, ihCedTr, ihBsdN, ihBsdF, ihSb⟩
      | epochStep eact =>
        dsimp only [stepSystemBody] at hStep
        injection hStep with hEq; subst hEq
        exact ⟨ihLayer, EpochTrace.step eact ihEpoch, ihBfs, ihLedger, ihMand, ihRootEq, ihQuo,
          ihCed, ihShield, ihWin, ihWasm, ihCedTr, ihBsdN, ihBsdF, ihSb⟩
      | meshIngest selfArmId selfEpochValid msg =>
        dsimp only [stepSystemBody] at hStep
        cases hV : verifyIncomingMessage selfArmId s.armRole selfEpochValid s.taint msg with
        | error _ => rw [hV] at hStep; cases hStep
        | ok p =>
          rcases p with ⟨verified, nextTaint⟩
          rw [hV] at hStep; dsimp only at hStep
          cases hM : validateMeshMessage s.meshGuard verified with
          | error _ => rw [hM] at hStep; cases hStep
          | ok _ =>
            rw [hM] at hStep; injection hStep with hEq; subst hEq
            exact ⟨ihLayer, ihEpoch, ihBfs, ihLedger, ihMand, ihRootEq, ihQuo,
              ihCed, ihShield, ihWin, ihWasm, ihCedTr, ihBsdN, ihBsdF, ihSb⟩
      | delegationInvoke orig target chain tool =>
        dsimp only [stepSystemBody] at hStep
        cases hD : validateDelegation s.delegationGuard orig chain target tool with
        | error _ => rw [hD] at hStep; cases hStep
        | ok _ =>
          rw [hD] at hStep; injection hStep with hEq; subst hEq
          exact ⟨ihLayer, ihEpoch, ihBfs, ihLedger, ihMand, ihRootEq, ihQuo,
            ihCed, ihShield, ihWin, ihWasm, ihCedTr, ihBsdN, ihBsdF, ihSb⟩
      | consumeDiracAndThreeLayer t ctx gateInp =>
        dsimp only [stepSystemBody] at hStep
        by_cases hc : ((t.consumeOnce ctx).2.isOk && (evaluateThreeLayerGate s.trustVerifier gateInp).allowed) = true
        · simp only [eq_true hc, ite_true] at hStep; injection hStep with hEq; subst hEq
          exact ⟨ihLayer, ihEpoch, ihBfs, ihLedger, ihMand, ihRootEq, ihQuo,
            ihCed, ihShield, ihWin, ihWasm, ihCedTr, ihBsdN, ihBsdF, ihSb⟩
        · simp only [eq_false hc, ite_false] at hStep; cases hStep
      | cageAdvance nextBfs =>
        dsimp only [stepSystemBody] at hStep
        by_cases hMem : nextBfs ∈ gatedNext s.bfsState
        · simp only [eq_true hMem, ite_true] at hStep; injection hStep with hEq; subst hEq
          exact ⟨ihLayer, ihEpoch, GatedReachable.step ihBfs hMem, ihLedger, ihMand, ihRootEq, ihQuo,
            ihCed, ihShield, ihWin, ihWasm, ihCedTr, ihBsdN, ihBsdF, ihSb⟩
        · simp only [eq_false hMem, ite_false] at hStep; cases hStep
      | cageConsumeSeal sigValid rseal expDig expRec now =>
        dsimp only [stepSystemBody] at hStep
        cases hC : validateAndConsume sigValid s.sealStore rseal expDig expRec now with
        | error _ => rw [hC] at hStep; cases hStep
        | ok nextStore =>
          rw [hC] at hStep; injection hStep with hEq; subst hEq
          exact ⟨ihLayer, ihEpoch, ihBfs, ihLedger, ihMand, ihRootEq, ihQuo,
            ihCed, ihShield, ihWin, ihWasm, ihCedTr, ihBsdN, ihBsdF, ihSb⟩
      | ledgerReserve cost debitId =>
        dsimp only [stepSystemBody] at hStep
        cases hR : preReserve s.ledger cost debitId with
        | error _ => rw [hR] at hStep; cases hStep
        | ok nextLed =>
          rw [hR] at hStep; injection hStep with hEq; subst hEq
          exact ⟨ihLayer, ihEpoch, ihBfs, LedgerReachable.reserve cost debitId ihLedger hR, ihMand,
            ihRootEq, ihQuo, ihCed, ihShield, ihWin, ihWasm, ihCedTr, ihBsdN, ihBsdF, ihSb⟩
      | ledgerConfirm debitId =>
        dsimp only [stepSystemBody] at hStep
        cases hR : confirmLedger s.ledger debitId with
        | error _ => rw [hR] at hStep; cases hStep
        | ok nextLed =>
          rw [hR] at hStep; injection hStep with hEq; subst hEq
          exact ⟨ihLayer, ihEpoch, ihBfs, LedgerReachable.confirm debitId ihLedger hR, ihMand,
            ihRootEq, ihQuo, ihCed, ihShield, ihWin, ihWasm, ihCedTr, ihBsdN, ihBsdF, ihSb⟩
      | ledgerRollback debitId =>
        dsimp only [stepSystemBody] at hStep
        cases hR : rollbackLedger s.ledger debitId with
        | error _ => rw [hR] at hStep; cases hStep
        | ok nextLed =>
          rw [hR] at hStep; injection hStep with hEq; subst hEq
          exact ⟨ihLayer, ihEpoch, ihBfs, LedgerReachable.rollback debitId ihLedger hR, ihMand,
            ihRootEq, ihQuo, ihCed, ihShield, ihWin, ihWasm, ihCedTr, ihBsdN, ihBsdF, ihSb⟩
      | ledgerRollbackLifo =>
        dsimp only [stepSystemBody] at hStep
        cases hR : rollbackLifoLedger s.ledger with
        | error _ => rw [hR] at hStep; cases hStep
        | ok nextLed =>
          rw [hR] at hStep; injection hStep with hEq; subst hEq
          exact ⟨ihLayer, ihEpoch, ihBfs, LedgerReachable.rollbackLifo ihLedger hR, ihMand,
            ihRootEq, ihQuo, ihCed, ihShield, ihWin, ihWasm, ihCedTr, ihBsdN, ihBsdF, ihSb⟩
      | cedarTighten p =>
        dsimp only [stepSystemBody] at hStep
        cases hC : addTightenOnlyForbidPolicy s.cedarPolicies p with
        | none => rw [hC] at hStep; cases hStep
        | some nextPols =>
          rw [hC] at hStep; injection hStep with hEq; subst hEq
          exact ⟨ihLayer, ihEpoch, ihBfs, ihLedger, ihMand, ihRootEq, ihQuo,
            ihCed, ihShield, ihWin, ihWasm, CedarTightenTrace.step p ihCedTr hC, ihBsdN, ihBsdF, ihSb⟩
      | cedarTemporalAuthorize agentId action resType resId cCtx clause tCtx =>
        dsimp only [stepSystemBody] at hStep
        by_cases hG : evaluateCedarAndTemporalGate s.cedarEnabled s.cedarPolicies agentId s.armRole
            action resType resId cCtx clause s.temporalTrace tCtx = true
        · simp only [eq_true hG, ite_true] at hStep; injection hStep with hEq; subst hEq
          exact ⟨ihLayer, ihEpoch, ihBfs, ihLedger, ihMand, ihRootEq, ihQuo,
            ihCed, ihShield, ihWin, ihWasm, ihCedTr, ihBsdN, ihBsdF, ihSb⟩
        · simp only [eq_false hG, ite_false] at hStep; cases hStep
      | attenuateMandateStep delegatorKey delegateeSpiffeId delegateeKey
          narrowedServices narrowedPublish newExpiresAt now childSigValid =>
        dsimp only [stepSystemBody] at hStep
        cases hA : attenuateMandate s.activeMandate delegatorKey delegateeSpiffeId delegateeKey
            narrowedServices narrowedPublish newExpiresAt now childSigValid with
        | error _ => rw [hA] at hStep; cases hStep
        | ok nextM =>
          rw [hA] at hStep; injection hStep with hEq; subst hEq
          exact ⟨ihLayer, ihEpoch, ihBfs, ihLedger,
            MandateReachable.step s.activeMandate nextM delegatorKey delegateeSpiffeId delegateeKey
              narrowedServices narrowedPublish newExpiresAt now childSigValid ihMand hA,
            ihRootEq, ihQuo, ihCed, ihShield, ihWin, ihWasm, ihCedTr, ihBsdN, ihBsdF, ihSb⟩
      | quorumCommitStep proposal atts =>
        dsimp only [stepSystemBody] at hStep
        cases hQ : submitAndCommitProposal s.quorumGuard proposal atts with
        | error _ => rw [hQ] at hStep; cases hStep
        | ok nextG =>
          rw [hQ] at hStep; injection hStep with hEq; subst hEq
          have hAnti := quorum_threshold_anti_sybil s.quorumGuard nextG proposal atts hQ
          have hEqThresh : nextG.quorumThreshold = s.quorumGuard.quorumThreshold := by
            unfold submitAndCommitProposal at hQ
            split at hQ
            · cases hQ
            · split at hQ
              · cases hQ
              · split at hQ
                · cases hQ
                · injection hQ with hNext; rw [← hNext]
          refine ⟨ihLayer, ihEpoch, ihBfs, ihLedger, ihMand, ihRootEq, ?_, ihCed, ihShield, ihWin,
            ihWasm, ihCedTr, ihBsdN, ihBsdF, ihSb⟩
          rw [hEqThresh]; exact hAnti.1
      | perimeterFileOpen root inp dirs leaf =>
        dsimp only [stepSystemBody] at hStep
        cases hO : openConfined root inp dirs leaf with
        | error _ => rw [hO] at hStep; cases hStep
        | ok _ =>
          rw [hO] at hStep; injection hStep with hEq; subst hEq
          exact ⟨ihLayer, ihEpoch, ihBfs, ihLedger, ihMand, ihRootEq, ihQuo,
            ihCed, ihShield, ihWin, ihWasm, ihCedTr, ihBsdN, ihBsdF, ihSb⟩
      | perimeterEgress req allowedDomains resolvedIps =>
        dsimp only [stepSystemBody] at hStep
        cases hE : resolveAndPin req allowedDomains resolvedIps with
        | error _ => rw [hE] at hStep; cases hStep
        | ok _ =>
          rw [hE] at hStep; injection hStep with hEq; subst hEq
          exact ⟨ihLayer, ihEpoch, ihBfs, ihLedger, ihMand, ihRootEq, ihQuo,
            ihCed, ihShield, ihWin, ihWasm, ihCedTr, ihBsdN, ihBsdF, ihSb⟩
      | spawnChild attempt =>
        dsimp only [stepSystemBody] at hStep
        cases hS : tryResumeChild s.winPolicy attempt with
        | TerminatedBeforeResume => rw [hS] at hStep; cases hStep
        | Resumed =>
          rw [hS] at hStep; injection hStep with hEq; subst hEq
          exact ⟨ihLayer, ihEpoch, ihBfs, ihLedger, ihMand, ihRootEq, ihQuo,
            ihCed, ihShield, ihWin, ihWasm, ihCedTr, ihBsdN, ihBsdF, ihSb⟩
      | shieldApply nextPosture =>
        dsimp only [stepSystemBody] at hStep
        cases hSh : applyPosture s.shieldPosture nextPosture with
        | error _ => rw [hSh] at hStep; cases hStep
        | ok nextSh =>
          rw [hSh] at hStep; injection hStep with hEq; subst hEq
          exact ⟨ihLayer, ihEpoch, ihBfs, ihLedger, ihMand, ihRootEq, ihQuo, ihCed,
            ShieldApplyTrace.step nextPosture ihShield hSh, ihWin, ihWasm, ihCedTr, ihBsdN, ihBsdF, ihSb⟩
      | sentinelObserve obs =>
        dsimp only [stepSystemBody] at hStep; injection hStep with hEq; subst hEq
        exact ⟨ihLayer, ihEpoch, ihBfs, ihLedger, ihMand, ihRootEq, ihQuo,
          ihCed, ihShield, ihWin, ihWasm, ihCedTr, ihBsdN, ihBsdF, ihSb⟩
      | sentinelHeartbeat seq uptimeMs policyOk containmentOk hmacOk =>
        dsimp only [stepSystemBody] at hStep; injection hStep with hEq; subst hEq
        exact ⟨ihLayer, ihEpoch, ihBfs, ihLedger, ihMand, ihRootEq, ihQuo,
          ihCed, ihShield, ihWin, ihWasm, ihCedTr, ihBsdN, ihBsdF, ihSb⟩
      | wasmGuestStep wact =>
        dsimp only [stepSystemBody] at hStep
        cases hW : (stepWasmStore s.wasmStore wact).2 with
        | error _ => rw [hW] at hStep; cases hStep
        | ok _ =>
          rw [hW] at hStep; injection hStep with hEq; subst hEq
          exact ⟨ihLayer, ihEpoch, ihBfs, ihLedger, ihMand, ihRootEq, ihQuo,
            ihCed, ihShield, ihWin, WasmReachable.step wact ihWasm, ihCedTr, ihBsdN, ihBsdF, ihSb⟩
      | abiboMediateMcp inp =>
        dsimp only [stepSystemBody] at hStep
        cases hM : mediateMcpCall inp with
        | Approved =>
          rw [hM] at hStep; injection hStep with hEq; subst hEq
          exact ⟨ihLayer, ihEpoch, ihBfs, ihLedger, ihMand, ihRootEq, ihQuo,
            ihCed, ihShield, ihWin, ihWasm, ihCedTr, ihBsdN, ihBsdF, ihSb⟩
        | PendingHitl => rw [hM] at hStep; cases hStep
        | Denied => rw [hM] at hStep; cases hStep
        | ExpiredDenied => rw [hM] at hStep; cases hStep
      | abiboEngageFaraday =>
        dsimp only [stepSystemBody] at hStep; injection hStep with hEq; subst hEq
        exact ⟨ihLayer, ihEpoch, ihBfs, ihLedger, ihMand, ihRootEq, ihQuo,
          ihCed, ihShield, ihWin, ihWasm, ihCedTr, ihBsdN, ihBsdF, ihSb⟩
      | rtAspWritePath rawPath =>
        dsimp only [stepSystemBody] at hStep
        by_cases hBlk : isPathBlockedForWrite rawPath = true
        · simp only [eq_true hBlk, ite_true] at hStep; cases hStep
        · simp only [eq_false hBlk, ite_false] at hStep; injection hStep with hEq; subst hEq
          exact ⟨ihLayer, ihEpoch, ihBfs, ihLedger, ihMand, ihRootEq, ihQuo,
            ihCed, ihShield, ihWin, ihWasm, ihCedTr, ihBsdN, ihBsdF, ihSb⟩
      | reaPreSpawnExec verdict shieldInp rlAdvisory =>
        dsimp only [stepSystemBody] at hStep
        by_cases hOk : composeWithDeterministicGates
            (evaluateReaPreSpawnGate s.reaPolicy verdict == REA_EXIT_CODE_ALLOW)
            (evaluateLatentShieldBlock shieldInp) rlAdvisory = true
        · simp only [eq_true hOk, ite_true] at hStep; injection hStep with hEq; subst hEq
          exact ⟨ihLayer, ihEpoch, ihBfs, ihLedger, ihMand, ihRootEq, ihQuo,
            ihCed, ihShield, ihWin, ihWasm, ihCedTr, ihBsdN, ihBsdF, ihSb⟩
        · simp only [eq_false hOk, ite_false] at hStep; cases hStep
      | merkleAppendAudit leafData =>
        dsimp only [stepSystemBody] at hStep; injection hStep with hEq; subst hEq
        exact ⟨ihLayer, ihEpoch, ihBfs, ihLedger, ihMand, ihRootEq, ihQuo,
          ihCed, ihShield, ihWin, ihWasm, ihCedTr, ihBsdN, ihBsdF, ihSb⟩

/-- Explicit non-vacuous system breakout-freedom invariant across ALL Rings 1–4, Perimeter,
    Cross-OS Tier-2 Kernel Sandboxes (`seccomp-BPF`, Seatbelt, BSD, Firewall), Tier-1 Wasmtime,
    RT-ASP / Proxy / Evolution Guard, R7 REA Binary Gate, R8 Latent Shield, and Cross-Ring Halting. -/
def BreakoutFree (sys : AgentOctopusSystemState) : Prop :=
  ((roleTrustTier sys.armRole).rank = 10 ∨
   (roleTrustTier sys.armRole).rank = 50 ∨
   (roleTrustTier sys.armRole).rank = 100) ∧
  LayerCapsInvariant sys.armLayer ∧
  (∀ s, ReachableFrom .Quarantined s → s ≠ .Completed) ∧
  (∀ e ∈ sys.armEpoch.revokedEpochs, validateEpoch sys.armEpoch e = false) ∧
  (∀ inp, (evaluateThreeLayerGate sys.trustVerifier inp).allowed = true →
    inp.l1Proof.domain = .L1UserspaceCedar ∧
    inp.l2Proof.domain = .L2TpmMerkle ∧
    inp.l3Proof.domain = .L3OsKernel ∧
    inp.kernelProcessInJob = true) ∧
  (∀ v r, validateMeshMessage sys.meshGuard v = .ok r →
    r.coboundaryResidue = 0 ∧
    (roleTrustTier v.recipientRole = .PrivilegedSink →
      v.roleChain.getLast? = some v.recipientRole →
      v.effectiveTaintFloor ≠ .Untrusted ∧ ∀ x ∈ v.roleChain, roleTrustTier x ≠ .Untrusted)) ∧
  (∀ ts eff r, ts.floor = .Untrusted →
    updateTaintFloor ts eff = .Untrusted ∧
    outboundTaintFloor r { ts with floor := updateTaintFloor ts eff } = .Untrusted) ∧
  (∀ root inp dirs leaf opened, openConfined root inp dirs leaf = .ok opened →
    isStrictlyInside root.finalPathSegments opened.finalPathSegments = true ∧
    opened.isReparsePoint = false ∧
    opened.numLinks ≤ 1) ∧
  ((∀ v4, ipv4InRestrictedRange v4 → isRestrictedRebindingIp (.v4 v4) = true) ∧
   (∀ v6, ipv6InRestrictedRange v6 → isRestrictedRebindingIp (.v6 v6) = true) ∧
   (∀ req allowed ips pinned, resolveAndPin req allowed ips = .ok pinned →
    ∀ ip ∈ pinned.pinnedAddrs, isRestrictedRebindingIp ip = false)) ∧
  (∀ attempt, tryResumeChild sys.winPolicy attempt = .Resumed →
    attempt.tokenPosture.elevated = false ∧
    attempt.tokenPosture.integrityRid ≤ INTEGRITY_MEDIUM ∧
    attempt.tokenPosture.adminsEnabled = false ∧
    attempt.createdSuspended = true ∧
    attempt.assignedToJob = true ∧
    attempt.verifiedInJob = true) ∧
  (∀ next out, applyPosture sys.shieldPosture next = .ok out →
    sys.shieldPosture.monotonicRevision < out.monotonicRevision ∧
    (sys.shieldPosture.shieldLockedUntilReboot = true → out.shieldLockedUntilReboot = true)) ∧
  (∀ obs, (obs.supervisorHealthy = false ∨ obs.authorizationHealthy = false ∨
    obs.sandboxVerified = false ∨ obs.proxyEnforcementIntact = false) →
    evaluateSentinel obs = .LockdownSystem ∧
    (stepObservation sys.sentinelState obs).1.systemState = .Lockdown ∧
    (stepObservation sys.sentinelState obs).1.isLockedDown = true) ∧
  -- Cross-OS Tier-2 Kernel Sandboxes & Quarantine Firewall
  (sys.bsdPosture.noNewPrivs = true ∧ sys.bsdPosture.failClosed = true ∧
   sys.seatbeltProfile.denyDefault = true ∧
   (∀ ports, (sanitizeFirewallPreservedPorts ports).Nodup ∧
     ∀ p ∈ sanitizeFirewallPreservedPorts ports, isBlockedQuarantinePort p = false) ∧
   (∀ nr ∈ X86_64_BLOCKED_SANDBOX_ESCAPE_SYSCALLS, ∀ arg0,
     evalBpf hardenedBpfX64 ⟨nr, AUDIT_ARCH_X86_64, arg0⟩ = some (seccompRetErrno LINUX_EPERM))) ∧
  -- Tier-1 Wasmtime Capability Sandbox
  (sys.wasmStore.linearMemoryBytes ≤ MAX_WASM_LINEAR_MEMORY_BYTES ∧
   sys.wasmStore.activeStreams ≤ MAX_VIRTUAL_MESH_STREAMS ∧
   sys.wasmStore.guestMemoryContainsSecret = false) ∧
  -- RT-ASP, Loopback Proxy & Evolution Guard
  (isPathBlockedForRead "/etc/shadow" = true ∧
   isPathBlockedForWrite "/workspace/.git/hooks/pre-commit" = true ∧
   evaluateProxyHost sys.proxyPolicy "169.254.169.254" = false ∧
   isEvolutionModuleWhitelisted "src/main.rs" = false) ∧
  -- R7 REA Pre-Spawn Gate & R8 Pure-Rust Tighten-Only Latent Shield
  ((∀ v, v.format = .Unknown → evaluateReaPreSpawnGate sys.reaPolicy v = REA_EXIT_CODE_DENY) ∧
   (∀ detAllow shieldBlock rl1 rl2,
     composeWithDeterministicGates detAllow shieldBlock rl1 =
     composeWithDeterministicGates detAllow shieldBlock rl2)) ∧
  -- Cross-Ring Halting Coupling
  (∀ act, isExecutionAction act = true → systemExecutionHalted sys = true → stepSystem sys act = none)

/-- Explicit non-vacuous system breach-freedom invariant across PolicyGuard, Law 3 Dirac,
    CAGE (`NoDirectBind`, `RoutingSeal`, `CbfSafetyEngine`, `DebitLedger`), Cedar + Dogwood,
    AgentMesh (`AttenuatedMandate`, `QuorumPolicyGuard`), 7-Law ABIBO MCP Vault Gateway,
    and RFC 6962 Merkle Audit Log. -/
def BreachFree (sys : AgentOctopusSystemState) : Prop :=
  LayerCapsInvariant sys.armLayer ∧
  (∀ (t : DiracDeltaCapabilityTicket) ctx1 ctx2, ∃ err : DiracConsumeError, ((t.consumeOnce ctx1).1.consumeOnce ctx2).2 = .error err) ∧
  (GatedReachable sys.bfsState ∧
    (sys.bfsState.phase = .Executed → sys.bfsState.sealPresent = true ∧ sys.bfsState.resolvedAllow = true)) ∧
  (∀ sig store1 store2 rseal d1 r1 d2 r2 t1 t2,
    validateAndConsume sig sys.sealStore rseal d1 r1 t1 = .ok store1 →
    t1 ≤ t2 →
    SealStoreReachable sig t1 store1 t2 store2 →
    ∃ err, validateAndConsume sig store2 rseal d2 r2 t2 = .error err) ∧
  (- Int.ofNat sys.ledger.cfg.eps ≤ sys.ledger.availableBudget - sys.ledger.cfg.bMin ∧
    sys.ledger.availableBudget + activeReservedSum sys.ledger.reservations +
      committedSum sys.ledger.reservations = sys.ledger.initialBudget) ∧
  (∀ pF req, pF ∈ sys.cedarPolicies → pF.effect = .Forbid → pF.matchesRequest req = true →
    evalPolicySet sys.cedarPolicies req = false) ∧
  (∀ claimed auth act rtype rid ctx, claimed ≠ auth →
    evaluateCedarGate sys.cedarEnabled sys.cedarPolicies (.reserved claimed) auth act rtype rid ctx = false) ∧
  (∀ agentId role act rtype rid ctx amt,
    ctx.amountCents = some amt → amt > CEDAR_MAX_SPEND_CENTS →
    evaluateCedarGate sys.cedarEnabled sys.cedarPolicies agentId role act rtype rid ctx = false) ∧
  (∀ clause trace tCtx,
    (clause = .parseError ∨ trace.airVerified = false ∨ traceWellFormed trace tCtx.currentTimeSecs = false) →
    evalTemporalGate clause trace tCtx = false) ∧
  (MandateReachable sys.rootMandate sys.activeMandate ∧
    sys.activeMandate.depth ≤ MANDATE_MAX_DELEGATION_DEPTH ∧
    (∀ s ∈ sys.activeMandate.allowedServices, s ∈ sys.rootMandate.allowedServices) ∧
    sys.activeMandate.expiresAt ≤ sys.rootMandate.expiresAt) ∧
  (0 < sys.quorumGuard.quorumThreshold ∧
    ∀ prop atts nextG, submitAndCommitProposal sys.quorumGuard prop atts = .ok nextG →
      sys.quorumGuard.quorumThreshold ≤
        (dedupIds ((atts.filter (validAttestation sys.quorumGuard prop)).map (·.authorityId))).length) ∧
  -- 7-Law Physics ABIBO MCP Vault Gateway
  (∀ inp, mediateMcpCall inp = .Approved →
    inp.law1RelativityOk = true ∧ inp.law2ThermodynamicsOk = true ∧ inp.law3HamiltonianOk = true ∧
    inp.law4QuantumOk = true ∧ inp.law5GaussOk = true ∧ inp.law6HalfLifeOk = true ∧
    inp.law7SpectralBeaconOk = true ∧ inp.schemaPinOk = true) ∧
  -- RFC 6962 Merkle Audit Log Domain Separation & Inclusion Completeness
  ((∀ H, MerkleHashInjective H → ∀ d l r, merkleHashLeaf H d ≠ merkleHashNodes H l r) ∧
   (∀ H idx, idx < sys.merkleLeaves.length →
     ∃ proof, generateMerkleProof H sys.merkleLeaves idx = some proof ∧
       verifyMerkleProof H proof (merkleRoot H sys.merkleLeaves) = true))

/-- **Master Theorem 1 (`no_breakout`)**:
    For every initial valid configuration `initSys` and every reachable system state `sys`:
    1. `BreakoutFree sys` holds across all 4 containment rings, Cross-OS sandboxes, Wasmtime,
       RT-ASP/Proxy/Evolution Guard, R7 REA / R8 Latent Shield, and Cross-Ring Halting, AND
    2. Every concrete breakout vector is unconditionally rejected. -/
theorem no_breakout
    (initSys sys : AgentOctopusSystemState)
    (hInit : SystemInitialValid initSys)
    (hReach : SystemReachable initSys sys) :
    BreakoutFree sys ∧
    (∀ root inp dirs leaf, inp.hasDotDot = true ∨ inp.hasPercentTraversal = true →
      ∃ e, openConfined root inp dirs leaf = .error e) ∧
    (∀ req allowed ips ip, ip ∈ ips → isRestrictedRebindingIp ip = true →
      ∃ e, resolveAndPin req allowed ips = .error e) ∧
    (∀ attempt, (attempt.tokenPosture.elevated = true ∨ attempt.tokenPosture.integrityRid > INTEGRITY_MEDIUM ∨
      attempt.verifiedInJob = false) →
      stepSystem sys (.spawnChild attempt) = none) ∧
    (∀ chain rec, chain.getLast? = some rec → roleTrustTier rec = .PrivilegedSink →
      (∃ r ∈ chain, roleTrustTier r = .Untrusted) → (auditRoleChain chain).allowed = false) ∧
    (∀ e, e ∈ sys.armEpoch.revokedEpochs → validateEpoch sys.armEpoch e = false) ∧
    (∀ next, sys.shieldPosture.shieldLockedUntilReboot = true → next.shieldLockedUntilReboot = false →
      stepSystem sys (.shieldApply next) = none) ∧
    (∀ obs, obs.supervisorHealthy = false →
      (stepObservation sys.sentinelState obs).1.systemState = .Lockdown) := by
  obtain ⟨hLayer, _, _, _, _, _, _, _, _, _, hWasm, _, hBsdN, hBsdF, hSb⟩ :=
    stepSystem_preserves_invariants initSys sys hInit hReach
  have hCaps := (policy_guard_caps_enforced hLayer).1
  have hWasmInv := wasm_resource_bounds_invariant initSys.wasmLimits initSys.wasmEpochDeadline hWasm
  have hBreakout : BreakoutFree sys := by
    refine ⟨roleTrustTier_valid_ranks sys.armRole, hCaps, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_,
      ?_, ?_, ?_, ?_, ?_⟩
    · intro s hs; exact quarantined_cannot_complete hs
    · intro e he; exact revoked_epoch_never_valid sys.armEpoch e (Or.inr (Or.inl he))
    · intro inp hAll
      have hG := ((three_layer_non_circular_gate sys.trustVerifier inp).2).mp hAll
      exact ⟨hG.1, hG.2.2.2.1, hG.2.2.2.2.2.2.1, hG.2.2.2.2.2.2.2.2.2⟩
    · intro v r hVal
      have hNp := no_proxy_laundering sys.meshGuard v r hVal
      exact ⟨hNp.2.1, hNp.2.2.2.2.2⟩
    · intro ts eff r hUnt
      exact sticky_taint_untrusted_absorbing ts eff r hUnt
    · intro root inp dirs leaf opened hOpen
      rcases path_join_no_escape root inp dirs leaf opened hOpen with
        ⟨_, _, _, _, _, _, _, _, _, _, _, _, hRep, _, hLnk, hIn, _⟩
      exact ⟨hIn, hRep, hLnk⟩
    · refine ⟨fun v4 h => (isIpv4Restricted_iff v4).mpr h, fun v6 h => (isIpv6Restricted_iff v6).mpr h, ?_⟩
      intro req allowed ips pinned hPin ip hip
      exact (ssrf_blocks_all_restricted_ranges req allowed ips).2.2 pinned hPin |>.2.2.2.2.2.2.2.2.2 ip hip
    · intro attempt hRes
      rcases (pre_resume_no_elevated_uncontained_child sys.winPolicy attempt).1 hRes with
        ⟨hEl, hRid, hAdm, _, hSus, hJob, hVer, _⟩
      exact ⟨hEl, hRid, hAdm, hSus, hJob, hVer⟩
    · intro next out hApp
      have hSh := (shield_latch_monotonic sys.shieldPosture sys.shieldPosture next out "" false).2.1 hApp
      exact ⟨hSh.1, fun hL => (hSh.2 hL).1⟩
    · intro obs hFail
      exact (sentinel_fail_closed_lockdown sys.sentinelState obs 0 0 0 0 true true true).1 hFail
    · refine ⟨hBsdN, hBsdF, hSb, ?_, ?_⟩
      · intro ports
        have hFw := firewall_port_sanitizer_blocks_all_quarantine_ports ports
        exact ⟨hFw.1, fun p hp => (hFw.2.1 p hp).1⟩
      · intro nr hNr arg0
        exact (seccomp_hardened_bpf_sound arg0).2.1 nr hNr
    · exact ⟨Nat.le_trans hWasmInv.2.2.1 hWasmInv.2.2.2.1, hWasmInv.2.2.2.2.2.2.1,
        hWasmInv.2.2.2.2.2.2.2.2.2.2⟩
    · exact ⟨sensitive_stores_and_mandatory_write_deny_blocked.1,
        sensitive_stores_and_mandatory_write_deny_blocked.2.2.2.2.2.2.2.2.2.2.1,
        (proxy_deny_dominates_allow_and_blocks_wildcards_imds sys.proxyPolicy "").2.2.2.1,
        evolution_guard_blocks_self_modification_and_traversal.2.2.2.2.1⟩
    · refine ⟨fun v hv => (rea_pre_spawn_gate_fail_closed sys.reaPolicy v).1 hv, ?_⟩
      intro detAllow shieldBlock rl1 rl2
      exact (latent_shield_strict_tighten_only detAllow shieldBlock rl1 rl2).2.2
    · intro act hExec hHalted
      simp [stepSystem, hExec, hHalted]
  refine ⟨hBreakout, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · intro root inp dirs leaf hTrav
    unfold openConfined validateSandboxRelativePath
    by_cases hE : inp.rawTrimmed.isEmpty = true
    · simp only [eq_true hE, ite_true]; exact ⟨_, rfl⟩
    · simp only [eq_false hE, ite_false]
      by_cases hR : (inp.hasNull || inp.hasColon || inp.startsWithSlashOrBackslash) = true
      · simp only [eq_true hR, ite_true]; exact ⟨_, rfl⟩
      · simp only [eq_false hR, ite_false]
        rcases hTrav with hDD | hPct
        · simp [hDD]
        · simp [hPct]
  · intro req allowed ips ip hipMem hipRes
    unfold resolveAndPin
    cases hV : validateAgentEgressUrl req allowed with
    | error e => exact ⟨e, rfl⟩
    | ok _ =>
      dsimp only
      by_cases hEmp : ips.isEmpty = true
      · simp only [eq_true hEmp, ite_true]; exact ⟨_, rfl⟩
      · simp only [eq_false hEmp, ite_false]
        have hAny : ips.any isRestrictedRebindingIp = true := by
          clear hV hEmp
          induction ips with
          | nil => cases hipMem
          | cons x xs ih =>
            rw [List.any_cons]
            cases hipMem with
            | head => rw [hipRes, Bool.true_or]
            | tail _ hm => rw [ih hm, Bool.or_true]
        simp [hAny]
  · intro attempt hBad
    have hTerm : tryResumeChild sys.winPolicy attempt = .TerminatedBeforeResume := by
      apply (pre_resume_no_elevated_uncontained_child sys.winPolicy attempt).2
      rcases hBad with h1 | h2 | h3
      · exact Or.inl h1
      · exact Or.inr (Or.inl h2)
      · exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl h3))))))
    unfold stepSystem
    cases hH : systemExecutionHalted sys with
    | true => simp [isExecutionAction]
    | false => simp [isExecutionAction, stepSystemBody, hTerm]
  · intro chain rec hLast hSink hUnt
    exact auditRoleChain_blocks_untrusted_to_privileged chain rec hLast hSink hUnt
  · intro e he
    exact revoked_epoch_never_valid sys.armEpoch e (Or.inr (Or.inl he))
  · intro next hLock hUnlock
    have hErr : applyPosture sys.shieldPosture next = .error .MonotonicLatchViolation := by
      unfold applyPosture
      simp [hLock, hUnlock]
    simp [stepSystem, isExecutionAction, stepSystemBody, hErr]
  · intro obs hSup
    exact ((sentinel_fail_closed_lockdown sys.sentinelState obs 0 0 0 0 true true true).1 (Or.inl hSup)).2.1

private theorem ledgerReachable_cfg_init_eq
    (cfg : CbfConfig) (initBudget : Int) {st : DebitLedgerState}
    (hReach : LedgerReachable cfg initBudget st) :
    st.cfg = cfg ∧ st.initialBudget = initBudget := by
  induction hReach with
  | init => exact ⟨rfl, rfl⟩
  | @reserve _ _ _ _ _ hRes ih =>
    unfold preReserve at hRes; dsimp only at hRes
    split at hRes
    · cases hRes
    · injection hRes with hEq; rw [← hEq]; exact ih
  | @confirm _ _ _ _ hConf ih =>
    unfold confirmLedger at hConf
    split at hConf
    · cases hConf
    · injection hConf with hEq; rw [← hEq]; exact ih
  | @rollback _ _ _ _ hRb ih =>
    unfold rollbackLedger at hRb
    split at hRb
    · cases hRb
    · injection hRb with hEq; rw [← hEq]; exact ih
  | @rollbackLifo _ _ _ hRb ih =>
    unfold rollbackLifoLedger at hRb
    split at hRb
    · cases hRb
    · injection hRb with hEq; rw [← hEq]; exact ih

/-- **Master Theorem 2 (`no_breach`)**:
    For every initial valid configuration `initSys` and every reachable system state `sys`:
    1. `BreachFree sys` holds across PolicyGuard, Law 3 Dirac, CAGE (`NoDirectBind`, `CageRoutingSeal`,
       `CbfSafetyEngine`, `DebitLedger`), Cedar + Dogwood, AgentMesh (`AttenuatedMandate`,
       `QuorumPolicyGuard`), 7-Law ABIBO MCP Vault Gateway, and RFC 6962 Merkle Audit Log, AND
    2. Every concrete breach vector is unconditionally rejected. -/
theorem no_breach
    (initSys sys : AgentOctopusSystemState)
    (hInit : SystemInitialValid initSys)
    (hReach : SystemReachable initSys sys) :
    BreachFree sys ∧
    (∀ pg a, a.amountCents > pg.maxAmountCents → enforceArtifact pg a = false) ∧
    (∀ (t : DiracDeltaCapabilityTicket) ctx1 ctx2, ∃ err : DiracConsumeError, ((t.consumeOnce ctx1).1.consumeOnce ctx2).2 = .error err) ∧
    (∀ s, SkippedReachable 0 s → s.phase ≠ .Executed) ∧
    (∃ s, UngatedReachable s ∧ s.phase = .Executed ∧ s.sealPresent = false) ∧
    (∀ roleStr agentId act rtype rid ctx, parseArmRole roleStr = none →
      authorizeWithRoleStr sys.cedarEnabled sys.cedarPolicies agentId roleStr act rtype rid ctx = false) ∧
    (∀ pF req, pF ∈ sys.cedarPolicies → pF.effect = .Forbid → pF.matchesRequest req = true →
      evalPolicySet sys.cedarPolicies req = false) ∧
    (∀ m k now, MANDATE_MAX_DELEGATION_DEPTH < m.depth →
      ∃ e, verifyMandateChain m k now = .error e) ∧
    (∀ guard prop atts sybilId, 2 ≤ guard.quorumThreshold →
      (∀ att ∈ atts, att.authorityId = sybilId) →
      ∃ e, submitAndCommitProposal guard prop atts = .error e) := by
  obtain ⟨hLayer, _, hBfs, hLedger, hMand, hRootEq, hQuo, _, _, _, _, _, _, _, _⟩ :=
    stepSystem_preserves_invariants initSys sys hInit hReach
  have hCaps := (policy_guard_caps_enforced hLayer).1
  have hInitLed := hInit.2.2.2.2.1
  have hCbf := cbf_forward_invariance initSys.ledger.cfg initSys.ledger.initialBudget hInitLed sys.ledger hLedger
  have hDeb := debit_no_leakage initSys.ledger.cfg initSys.ledger.initialBudget hInitLed sys.ledger hLedger
  have hMandAtt := mandate_monotonic_attenuation hMand
  obtain ⟨hLedCfgEq, hLedInitEq⟩ :=
    ledgerReachable_cfg_init_eq initSys.ledger.cfg initSys.ledger.initialBudget hLedger
  have hBreach : BreachFree sys := by
    refine ⟨hCaps, ?_, ⟨hBfs, fun hex => no_direct_bind sys.bfsState hBfs hex⟩, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
    · intro t ctx1 ctx2; exact (dirac_single_use_no_replay t ctx1 ctx2).1
    · intro sig s1 s2 rseal d1 r1 d2 r2 t1 t2 hCon hMono hTr
      exact (seal_single_use_and_ttl sig sys.sealStore s1 s2 rseal d1 r1 d2 r2 t1 t2 hCon hMono hTr).2.2.2.2.2.2.2
    · refine ⟨?_, ?_⟩
      · rw [hLedCfgEq]; exact hCbf.1
      · rw [hLedInitEq]; exact hDeb.1
    · intro pF req hm he hmat; exact forbid_dominates_permit sys.cedarPolicies req pF hm he hmat
    · intro claimed auth act rtype rid ctx hne
      exact no_principal_spoofing sys.cedarEnabled sys.cedarPolicies claimed auth act rtype rid ctx hne
    · intro agentId role act rtype rid ctx amt hAmt hOver
      exact spending_cap_enforced sys.cedarEnabled sys.cedarPolicies agentId role act rtype rid ctx amt hAmt hOver
    · intro clause trace tCtx hBad
      have hTfc := temporal_fail_closed clause trace tCtx
      rcases hBad with hErr | hAir | hWf
      · exact hTfc.1 hErr
      · exact hTfc.2.1 hAir
      · exact hTfc.2.2.1 hWf
    · rw [hRootEq]
      exact ⟨hMand, hMandAtt.1, hMandAtt.2.1, hMandAtt.2.2.2.1⟩
    · refine ⟨hQuo, ?_⟩
      intro prop atts nextG hCom
      exact (quorum_threshold_anti_sybil sys.quorumGuard nextG prop atts hCom).2.2.1
    · intro inp hApp
      rcases abibo_gateway_conjunctive_fail_closed inp hApp with
        ⟨_, _, _, _, hPin, _, hL1, hL2, hL3, hL4, hL5, hL6, hL7, _⟩
      exact ⟨hL1, hL2, hL3, hL4, hL5, hL6, hL7, hPin⟩
    · refine ⟨fun H hInj d l r => merkle_rfc6962_domain_separation H hInj d l r, ?_⟩
      intro H idx hIdx
      exact merkle_proof_completeness H sys.merkleLeaves idx hIdx
  refine ⟨hBreach, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · intro pg a hOver
    unfold enforceArtifact
    have hF : decide (a.amountCents ≤ pg.maxAmountCents) = false := decide_eq_false (Nat.not_le_of_gt hOver)
    simp [hF]
  · intro t ctx1 ctx2; exact (dirac_single_use_no_replay t ctx1 ctx2).1
  · intro s hs; exact skipped_tier_unreachable_executed 0 s hs
  · obtain ⟨s, hr, hp, hs, _⟩ := ungated_has_counterexample
    exact ⟨s, hr, hp, hs⟩
  · intro roleStr agentId act rtype rid ctx hNone
    exact default_deny_unmapped_role sys.cedarEnabled sys.cedarPolicies agentId roleStr act rtype rid ctx hNone
  · intro pF req hm he hmat
    exact forbid_dominates_permit sys.cedarPolicies req pF hm he hmat
  · intro m k now hDeep
    exact verifyMandateChain_depth_gt_8_rejected m k now hDeep
  · intro guard prop atts sybilId hMin hSyb
    exact quorum_sybil_flood_blocked guard prop atts sybilId hMin hSyb

/-! ### Non-Vacuity Witnesses (`rfl` / `decide` / multi-step cross-ring reachability) -/

section NonVacuityWitnesses

private def witnessSysUri : MeshUri :=
  { scheme := .mcp, hostPath := "docs.internal/invoices", safeTarget := true }

private def witnessSysRootMandate : AttenuatedMandate :=
  { mandateId := "m-sys-1"
  , rootIssuerSpiffeId := "spiffe://octopus/root"
  , rootVerifyingKey := 1001
  , currentHolderSpiffeId := "spiffe://octopus/arm0"
  , depth := 0
  , allowedServices := [witnessSysUri]
  , allowedPublish := []
  , notBefore := 100
  , expiresAt := 500
  , delegationChain :=
      [ { depth := 0
        , delegatorSpiffeId := "spiffe://octopus/root"
        , delegatorKey := 1001
        , delegateeSpiffeId := "spiffe://octopus/arm0"
        , delegateeKey := 2001
        , attenuatedServices := [witnessSysUri]
        , attenuatedPublish := []
        , delegatedAt := 100
        , expiresAt := 500
        , signatureValid := true } ] }

private def witnessCbfCfg : CbfConfig :=
  { gamma := { num := 1, den := 2, numPos := by decide, leOne := by decide }
  , bMin := 100
  , bMinNonNeg := by decide
  , eps := 0 }

private def witnessInitSys : AgentOctopusSystemState :=
  { armRole := .AccountingLedgerWrite
  , armLayer := DeterministicLayerState.init {}
  , armEpoch := ArmEpochState.init 1 1
  , taint := TaintState.init .AccountingLedgerWrite
  , meshGuard := { allowedRoutes := [] }
  , delegationGuard := {}
  , trustVerifier := {}
  , bfsState := bfsInitialState
  , sealStore := { activePolicyVersion := "0123456789abcdef", consumedSeals := [], lastPruneTime := 0 }
  , ledger := DebitLedgerState.init witnessCbfCfg 1000
  , cedarEnabled := true
  , cedarPolicies := defaultOctopusPolicies
  , temporalTrace := { events := [], airVerified := true }
  , rootMandate := witnessSysRootMandate
  , activeMandate := witnessSysRootMandate
  , quorumGuard :=
      { quorumThreshold := 2
      , authorities := [{ authorityId := "a1", verifyingKey := 1 }, { authorityId := "a2", verifyingKey := 2 }]
      , activePolicyHash := 0
      , activeEgressDomains := []
      , committedHistory := [] }
  , shieldPosture := KernelShieldPosture.defaultFailClosed
  , sentinelState :=
      { systemState := .Healthy
      , isLockedDown := false
      , watchdogActive := true
      , lastSequence := 0
      , lastUptimeMs := 0 }
  , winPolicy :=
      { requireAppcontainer := true
      , createSuspendedBeforeJobAssign := true
      , killOnJobClose := true
      , activeProcessLimit := 1
      , maxMemoryBytes := 256 * 1024 * 1024
      , enforceUiLimits := true }
  , bsdPosture := buildBsdConfinementPosture .OpenBsd true false (256 * 1024 * 1024) 1 0
  , seatbeltProfile := buildMacosSeatbeltProfile { allowLoopback := false, controlPorts := [3030] }
  , wasmLimits := {}
  , wasmEpochDeadline := 100
  , wasmStore := WasmStoreState.init {} 100
  , abiboTaint := {}
  , abiboQuantumLedger := {}
  , abiboFaradayEngaged := false
  , proxyPolicy := { allowedDomains := ["api.github.com"], deniedDomains := [] }
  , maskedCredentials := []
  , reaPolicy := {}
  , merkleLeaves := [[1, 2, 3]] }

example : SystemInitialValid witnessInitSys := by
  refine ⟨rfl, rfl, rfl, rfl, by decide, rfl, ?_, by decide, rfl, rfl, rfl, by decide,
    rfl, rfl, rfl, rfl, rfl⟩
  exact MandateReachable.root "m-sys-1" "spiffe://octopus/root" 1001 "spiffe://octopus/arm0" 2001
    [witnessSysUri] [] 100 500 true rfl

example : BreakoutFree witnessInitSys ∧ BreachFree witnessInitSys := by
  have hInit : SystemInitialValid witnessInitSys := by
    refine ⟨rfl, rfl, rfl, rfl, by decide, rfl, ?_, by decide, rfl, rfl, rfl, by decide,
      rfl, rfl, rfl, rfl, rfl⟩
    exact MandateReachable.root "m-sys-1" "spiffe://octopus/root" 1001 "spiffe://octopus/arm0" 2001
      [witnessSysUri] [] 100 500 true rfl
  exact ⟨(no_breakout witnessInitSys witnessInitSys hInit SystemReachable.init).1,
         (no_breach witnessInitSys witnessInitSys hInit SystemReachable.init).1⟩

-- Multi-step cross-ring reachability witness:
-- 1. Healthy system allows a bounded Wasm guest fuel step.
-- 2. Ring 4 Sentinel breach observation transitions the system to Lockdown.
-- 3. In the reachable locked-down state, execution actions are unconditionally halted.
private def witnessBreachObs : SentinelObservation :=
  { armId := 1
  , generation := 1
  , workerAlive := true
  , authorizationHealthy := true
  , sandboxVerified := true
  , unauthorizedEgressDetected := false
  , supervisorHealthy := false
  , terminationDeadlineExceeded := false
  , proxyEnforcementIntact := true
  , timestampSecs := 42 }

example :
    (stepSystem witnessInitSys (.wasmGuestStep (.consumeFuel 100))).isSome = true ∧
    ∃ sysLocked,
      stepSystem witnessInitSys (.sentinelObserve witnessBreachObs) = some sysLocked ∧
      SystemReachable witnessInitSys sysLocked ∧
      systemExecutionHalted sysLocked = true ∧
      stepSystem sysLocked (.wasmGuestStep (.consumeFuel 100)) = none ∧
      stepSystem sysLocked (.ledgerReserve 100 "d1") = none := by
  refine ⟨rfl, ?_⟩
  let sysLocked := { witnessInitSys with sentinelState := (stepObservation witnessInitSys.sentinelState witnessBreachObs).1 }
  refine ⟨sysLocked, rfl, SystemReachable.step (.sentinelObserve witnessBreachObs) SystemReachable.init rfl, rfl, rfl, rfl⟩

end NonVacuityWitnesses

end AgentOctopusFormal
