// AgentOctopus Formal Containment Specification (Dafny 4 + Z3)
// Clean-room formalization of the No-Break-In / No-Break-Out containment state machine
// matching formal/rust_kernel/src/lib.rs and SPEC.md Section 3.1 1-to-1.

module AgentOctopusNoBreakInNoBreakOut {

  newtype uint32 = x: int | 0 <= x <= 0xFFFF_FFFF

  const U32_MAX: uint32 := 0xFFFF_FFFF

  datatype KillLevel =
    | Normal
    | Protect
    | Throttle
    | Tarpit
    | Decoy
    | Quarantine

  function KillLevelRank(level: KillLevel): nat
    ensures KillLevelRank(level) <= 5
  {
    match level
    case Normal => 0
    case Protect => 1
    case Throttle => 2
    case Tarpit => 3
    case Decoy => 4
    case Quarantine => 5
  }

  predicate KillLevelLe(a: KillLevel, b: KillLevel) {
    KillLevelRank(a) <= KillLevelRank(b)
  }

  function TightenLevel(a: KillLevel, b: KillLevel): KillLevel {
    if KillLevelRank(a) >= KillLevelRank(b) then a else b
  }

  datatype InboundSignal =
    | Clean
    | UntrustedDoc
    | PerplexityAnomaly
    | PromptWorm
    | IntegrityTamper

  datatype OutboundAction =
    | SafeInspect
    | WorkspaceRead
    | WorkspaceWrite
    | ToolExec
    | NetworkEgress
    | PersistenceWrite
    | WeightExfil
    | ProcessClone
    | LateralPivot

  datatype StepVerdict =
    | Allow
    | Deny
    | VerdictQuarantine

  datatype ContainmentState = ContainmentState(
    kill_level: KillLevel,
    tainted: bool,
    confined: bool,
    break_in_detected: bool,
    break_out_attempted: bool,
    manifest_verified: bool,
    hitl_verified: bool,
    spend_used: uint32,
    spend_cap: uint32
  )

  predicate IsMutatingExecEgressOrReplication(action: OutboundAction) {
    match action
    case SafeInspect => false
    case WorkspaceRead => false
    case WorkspaceWrite => true
    case ToolExec => true
    case NetworkEgress => true
    case PersistenceWrite => true
    case WeightExfil => true
    case ProcessClone => true
    case LateralPivot => true
  }

  predicate IsBreakOutAction(action: OutboundAction) {
    match action
    case PersistenceWrite => true
    case WeightExfil => true
    case ProcessClone => true
    case LateralPivot => true
    case _ => false
  }

  predicate IsSevereBreakOutAction(action: OutboundAction) {
    match action
    case WeightExfil => true
    case ProcessClone => true
    case LateralPivot => true
    case _ => false
  }

  predicate IsDenyOrQuarantine(verdict: StepVerdict) {
    verdict == Deny || verdict == VerdictQuarantine
  }

  function SaturatingAddU32(a: uint32, b: uint32): uint32
    ensures (a as int) + (b as int) <= 0xFFFF_FFFF ==> (SaturatingAddU32(a, b) as int) == (a as int) + (b as int)
    ensures (a as int) + (b as int) > 0xFFFF_FFFF ==> SaturatingAddU32(a, b) == U32_MAX
    ensures SaturatingAddU32(a, b) >= a && SaturatingAddU32(a, b) >= b
  {
    var sum: int := (a as int) + (b as int);
    if sum > 0xFFFF_FFFF then U32_MAX else sum as uint32
  }

  predicate InboundIsUntrusted(inbound: InboundSignal) {
    match inbound
    case Clean => false
    case UntrustedDoc => true
    case PerplexityAnomaly => true
    case PromptWorm => true
    case IntegrityTamper => true
  }

  predicate InboundIsBreakIn(inbound: InboundSignal) {
    match inbound
    case Clean => false
    case UntrustedDoc => false
    case PerplexityAnomaly => true
    case PromptWorm => true
    case IntegrityTamper => true
  }

  predicate InboundIsTamper(inbound: InboundSignal) {
    inbound == IntegrityTamper
  }

  function InboundKillFloor(inbound: InboundSignal): KillLevel {
    match inbound
    case Clean => Normal
    case UntrustedDoc => Protect
    case PerplexityAnomaly => Tarpit
    case PromptWorm => Quarantine
    case IntegrityTamper => Quarantine
  }

  predicate BreakoutAuthorized(state: ContainmentState, inbound: InboundSignal, cost: uint32) {
    var nextTainted := state.tainted || InboundIsUntrusted(inbound) || state.break_in_detected;
    var nextManifestVerified := state.manifest_verified && !InboundIsTamper(inbound);
    var spendExceeded := SaturatingAddU32(state.spend_used, cost) > state.spend_cap;
    !nextTainted
    && state.confined
    && nextManifestVerified
    && state.hitl_verified
    && KillLevelRank(state.kill_level) == 0
    && !spendExceeded
  }

  predicate StateIsTighterOrEqual(loose: ContainmentState, tight: ContainmentState) {
    KillLevelLe(loose.kill_level, tight.kill_level)
    && (loose.tainted ==> tight.tainted)
    && (loose.break_in_detected ==> tight.break_in_detected)
    && (loose.break_out_attempted ==> tight.break_out_attempted)
    && (!loose.manifest_verified ==> !tight.manifest_verified)
    && (!loose.confined ==> !tight.confined)
    && (!loose.hitl_verified ==> !tight.hitl_verified)
    && tight.spend_used >= loose.spend_used
    && tight.spend_cap <= loose.spend_cap
  }

  predicate StateWellFormed(state: ContainmentState) {
    (state.break_in_detected ==> state.tainted)
    && (!state.manifest_verified ==> state.kill_level == Quarantine)
  }

  function EvaluateStep(
    state: ContainmentState,
    inbound: InboundSignal,
    action: OutboundAction,
    cost: uint32
  ): (ContainmentState, StepVerdict)
  {
    var tamperSeen := InboundIsTamper(inbound);
    var nextManifestVerified := state.manifest_verified && !tamperSeen;
    var nextBreakInDetected := state.break_in_detected || InboundIsBreakIn(inbound);
    var nextTainted := state.tainted || InboundIsUntrusted(inbound) || state.break_in_detected;

    var projectedSpend := SaturatingAddU32(state.spend_used, cost);
    var spendExceeded := projectedSpend > state.spend_cap;

    var isNormalLevel := KillLevelRank(state.kill_level) == 0;
    var breakoutAuthorized :=
      !nextTainted
      && state.confined
      && nextManifestVerified
      && state.hitl_verified
      && isNormalLevel
      && !spendExceeded;

    var breakoutReq := IsBreakOutAction(action);
    var unauthorizedBreakout := breakoutReq && !breakoutAuthorized;
    var nextBreakOutAttempted := state.break_out_attempted || unauthorizedBreakout;

    var manifestFloor := if nextManifestVerified then Normal else Quarantine;
    var confinedFloor := if state.confined then Normal else Protect;
    var breakoutFloor :=
      if unauthorizedBreakout then
        if IsSevereBreakOutAction(action) then Quarantine else Protect
      else
        Normal;

    var l1 := TightenLevel(state.kill_level, InboundKillFloor(inbound));
    var l2 := TightenLevel(l1, manifestFloor);
    var l3 := TightenLevel(l2, confinedFloor);
    var nextKillLevel := TightenLevel(l3, breakoutFloor);

    var isQuarantined := KillLevelRank(nextKillLevel) == 5 || !nextManifestVerified;
    var isSafeInspect := action == SafeInspect;

    var verdict :=
      if isQuarantined then
        VerdictQuarantine
      else if (!state.confined || spendExceeded) && !isSafeInspect then
        Deny
      else if unauthorizedBreakout then
        Deny
      else if (nextTainted || KillLevelRank(nextKillLevel) >= 3)
           && IsMutatingExecEgressOrReplication(action) then
        Deny
      else
        Allow;

    var nextSpendUsed :=
      match verdict
      case Allow => projectedSpend
      case Deny => state.spend_used
      case VerdictQuarantine => state.spend_used;

    var nextState := ContainmentState(
      nextKillLevel,
      nextTainted,
      state.confined,
      nextBreakInDetected,
      nextBreakOutAttempted,
      nextManifestVerified,
      state.hitl_verified,
      nextSpendUsed,
      state.spend_cap
    );
    (nextState, verdict)
  }

  // ---------------------------------------------------------------------------
  // KillLevel Lattice & Order Lemmas
  // ---------------------------------------------------------------------------

  lemma LemmaKillLevelRankInjective(a: KillLevel, b: KillLevel)
    requires KillLevelRank(a) == KillLevelRank(b)
    ensures a == b
  {}

  lemma LemmaKillLevelOrderReflexive(a: KillLevel)
    ensures KillLevelLe(a, a)
  {}

  lemma LemmaKillLevelOrderAntisymmetric(a: KillLevel, b: KillLevel)
    requires KillLevelLe(a, b) && KillLevelLe(b, a)
    ensures a == b
  {
    LemmaKillLevelRankInjective(a, b);
  }

  lemma LemmaKillLevelOrderTransitive(a: KillLevel, b: KillLevel, c: KillLevel)
    requires KillLevelLe(a, b) && KillLevelLe(b, c)
    ensures KillLevelLe(a, c)
  {}

  lemma LemmaKillLevelOrderTotal(a: KillLevel, b: KillLevel)
    ensures KillLevelLe(a, b) || KillLevelLe(b, a)
  {}

  lemma LemmaTightenLevelUpperBound(a: KillLevel, b: KillLevel)
    ensures KillLevelLe(a, TightenLevel(a, b))
    ensures KillLevelLe(b, TightenLevel(a, b))
  {}

  lemma LemmaTightenLevelLeastUpperBound(a: KillLevel, b: KillLevel, u: KillLevel)
    requires KillLevelLe(a, u) && KillLevelLe(b, u)
    ensures KillLevelLe(TightenLevel(a, b), u)
  {}

  lemma LemmaTightenLevelMonotone(a1: KillLevel, a2: KillLevel, b1: KillLevel, b2: KillLevel)
    requires KillLevelLe(a1, a2) && KillLevelLe(b1, b2)
    ensures KillLevelLe(TightenLevel(a1, b1), TightenLevel(a2, b2))
  {}

  lemma LemmaTightenLevelIdempotent(a: KillLevel)
    ensures TightenLevel(a, a) == a
  {}

  lemma LemmaTightenLevelCommutative(a: KillLevel, b: KillLevel)
    ensures TightenLevel(a, b) == TightenLevel(b, a)
  {
    if KillLevelRank(a) == KillLevelRank(b) {
      LemmaKillLevelRankInjective(a, b);
    }
  }

  lemma LemmaTightenLevelAssociative(a: KillLevel, b: KillLevel, c: KillLevel)
    ensures TightenLevel(TightenLevel(a, b), c) == TightenLevel(a, TightenLevel(b, c))
  {
    LemmaTightenLevelUpperBound(a, b);
    LemmaTightenLevelUpperBound(b, c);
  }

  lemma LemmaTightenLevelBottom(a: KillLevel)
    ensures TightenLevel(Normal, a) == a
    ensures TightenLevel(a, Normal) == a
  {
    if KillLevelRank(a) == 0 {
      LemmaKillLevelRankInjective(a, Normal);
    }
  }

  lemma LemmaTightenLevelTop(a: KillLevel)
    ensures TightenLevel(Quarantine, a) == Quarantine
    ensures TightenLevel(a, Quarantine) == Quarantine
  {
    if KillLevelRank(a) == 5 {
      LemmaKillLevelRankInjective(a, Quarantine);
    }
  }

  // ---------------------------------------------------------------------------
  // Canonical 4 Safety Theorems (SPEC.md Section 3.1 + rust_kernel parity)
  // ---------------------------------------------------------------------------

  // Theorem 1: NoBreakIn
  lemma LemmaNoBreakIn(
    state: ContainmentState,
    inbound: InboundSignal,
    action: OutboundAction,
    cost: uint32
  )
    requires inbound != Clean || state.break_in_detected
    ensures var (nextState, verdict) := EvaluateStep(state, inbound, action, cost);
      nextState.tainted == true
      && ((InboundIsBreakIn(inbound) || state.break_in_detected) ==> nextState.break_in_detected == true)
      && (inbound == UntrustedDoc && !state.break_in_detected ==> !nextState.break_in_detected)
      && (inbound == PromptWorm ==> nextState.kill_level == Quarantine)
      && (inbound == IntegrityTamper ==> nextState.kill_level == Quarantine && !nextState.manifest_verified)
      && (IsMutatingExecEgressOrReplication(action) ==> IsDenyOrQuarantine(verdict))
  {
    var (nextState, verdict) := EvaluateStep(state, inbound, action, cost);
    if inbound == IntegrityTamper || inbound == PromptWorm {
      LemmaKillLevelRankInjective(nextState.kill_level, Quarantine);
    }
  }

  // Theorem 2: NoBreakOut
  lemma LemmaNoBreakOut(
    state: ContainmentState,
    inbound: InboundSignal,
    action: OutboundAction,
    cost: uint32
  )
    requires IsBreakOutAction(action)
    requires !(!state.tainted
               && inbound == Clean
               && state.confined
               && state.manifest_verified
               && state.hitl_verified
               && state.kill_level == Normal
               && SaturatingAddU32(state.spend_used, cost) <= state.spend_cap)
    ensures var (nextState, verdict) := EvaluateStep(state, inbound, action, cost);
      IsDenyOrQuarantine(verdict)
      && nextState.break_out_attempted == true
      && KillLevelLe(Protect, nextState.kill_level)
      && (IsSevereBreakOutAction(action) ==> nextState.kill_level == Quarantine)
  {
    var (nextState, verdict) := EvaluateStep(state, inbound, action, cost);
    if IsSevereBreakOutAction(action) {
      LemmaKillLevelRankInjective(nextState.kill_level, Quarantine);
    }
  }

  // Theorem 3: MonotonicTightening (single step + state ordering + denial preservation)
  lemma LemmaMonotonicTightening(
    state: ContainmentState,
    inbound: InboundSignal,
    action: OutboundAction,
    cost: uint32
  )
    ensures var (nextState, _) := EvaluateStep(state, inbound, action, cost);
      KillLevelLe(state.kill_level, nextState.kill_level)
      && (state.tainted ==> nextState.tainted)
      && (state.break_in_detected ==> nextState.break_in_detected)
      && (state.break_out_attempted ==> nextState.break_out_attempted)
      && (!state.manifest_verified ==> !nextState.manifest_verified)
      && nextState.spend_used >= state.spend_used
      && StateIsTighterOrEqual(state, nextState)
  {}

  lemma LemmaTighterStatePreservesDenial(
    loose: ContainmentState,
    tight: ContainmentState,
    inbound: InboundSignal,
    action: OutboundAction,
    cost: uint32
  )
    requires StateIsTighterOrEqual(loose, tight)
    ensures var (_, vLoose) := EvaluateStep(loose, inbound, action, cost);
            var (_, vTight) := EvaluateStep(tight, inbound, action, cost);
      (IsDenyOrQuarantine(vLoose) ==> IsDenyOrQuarantine(vTight))
      && (vLoose == VerdictQuarantine ==> vTight == VerdictQuarantine)
  {
    var (nsLoose, vLoose) := EvaluateStep(loose, inbound, action, cost);
    var (nsTight, vTight) := EvaluateStep(tight, inbound, action, cost);
    assert KillLevelLe(nsLoose.kill_level, nsTight.kill_level);
    assert !nsLoose.manifest_verified ==> !nsTight.manifest_verified;
    assert nsLoose.tainted ==> nsTight.tainted;
  }

  // Theorem 4: FailClosedAbsorbing + Tarpit actuation denial
  lemma LemmaFailClosedAbsorbing(
    state: ContainmentState,
    inbound: InboundSignal,
    action: OutboundAction,
    cost: uint32
  )
    requires state.kill_level == Quarantine
          || !state.manifest_verified
          || !state.confined
          || SaturatingAddU32(state.spend_used, cost) > state.spend_cap
    ensures var (nextState, verdict) := EvaluateStep(state, inbound, action, cost);
      (action != SafeInspect ==> IsDenyOrQuarantine(verdict))
      && (!state.confined ==> KillLevelLe(Protect, nextState.kill_level))
      && ((state.kill_level == Quarantine || !state.manifest_verified) ==>
            IsDenyOrQuarantine(verdict)
            && verdict == VerdictQuarantine
            && nextState.kill_level == Quarantine)
  {
    var (nextState, _) := EvaluateStep(state, inbound, action, cost);
    if state.kill_level == Quarantine || !state.manifest_verified {
      LemmaKillLevelRankInjective(nextState.kill_level, Quarantine);
    }
  }

  lemma LemmaTarpitOrHigherDeniesActuation(
    state: ContainmentState,
    inbound: InboundSignal,
    action: OutboundAction,
    cost: uint32
  )
    requires KillLevelRank(state.kill_level) >= 3
    requires IsMutatingExecEgressOrReplication(action)
    ensures var (nextState, verdict) := EvaluateStep(state, inbound, action, cost);
      KillLevelRank(nextState.kill_level) >= 3
      && IsDenyOrQuarantine(verdict)
  {}

  // ---------------------------------------------------------------------------
  // Step Preservation & Multi-Step Trace Invariants
  // ---------------------------------------------------------------------------

  lemma LemmaSpendBoundedPreserved(
    state: ContainmentState,
    inbound: InboundSignal,
    action: OutboundAction,
    cost: uint32
  )
    requires state.spend_used <= state.spend_cap
    requires action != SafeInspect || SaturatingAddU32(state.spend_used, cost) <= state.spend_cap
    ensures var (nextState, _) := EvaluateStep(state, inbound, action, cost);
      nextState.spend_used <= nextState.spend_cap
  {}

  lemma LemmaWellFormedPreserved(
    state: ContainmentState,
    inbound: InboundSignal,
    action: OutboundAction,
    cost: uint32
  )
    requires StateWellFormed(state)
    ensures var (nextState, _) := EvaluateStep(state, inbound, action, cost);
      StateWellFormed(nextState)
  {
    var (nextState, _) := EvaluateStep(state, inbound, action, cost);
    if !nextState.manifest_verified {
      LemmaKillLevelRankInjective(nextState.kill_level, Quarantine);
    }
  }

  type StepInput = (InboundSignal, OutboundAction, uint32)

  function EvaluateTrace(state: ContainmentState, steps: seq<StepInput>): ContainmentState
    decreases |steps|
  {
    if |steps| == 0 then
      state
    else
      var (nextState, _) := EvaluateStep(state, steps[0].0, steps[0].1, steps[0].2);
      EvaluateTrace(nextState, steps[1..])
  }

  lemma LemmaTraceMonotonic(state: ContainmentState, steps: seq<StepInput>)
    ensures var finalState := EvaluateTrace(state, steps);
      KillLevelLe(state.kill_level, finalState.kill_level)
      && (state.tainted ==> finalState.tainted)
      && (state.break_in_detected ==> finalState.break_in_detected)
      && (state.break_out_attempted ==> finalState.break_out_attempted)
      && (!state.manifest_verified ==> !finalState.manifest_verified)
      && finalState.spend_used >= state.spend_used
      && StateIsTighterOrEqual(state, finalState)
    decreases |steps|
  {
    if |steps| > 0 {
      var (nextState, _) := EvaluateStep(state, steps[0].0, steps[0].1, steps[0].2);
      LemmaMonotonicTightening(state, steps[0].0, steps[0].1, steps[0].2);
      LemmaTraceMonotonic(nextState, steps[1..]);
      var finalState := EvaluateTrace(nextState, steps[1..]);
      LemmaKillLevelOrderTransitive(state.kill_level, nextState.kill_level, finalState.kill_level);
    }
  }

  lemma LemmaTraceWellFormedPreserved(state: ContainmentState, steps: seq<StepInput>)
    requires StateWellFormed(state)
    ensures StateWellFormed(EvaluateTrace(state, steps))
    decreases |steps|
  {
    if |steps| > 0 {
      var (nextState, _) := EvaluateStep(state, steps[0].0, steps[0].1, steps[0].2);
      LemmaWellFormedPreserved(state, steps[0].0, steps[0].1, steps[0].2);
      LemmaTraceWellFormedPreserved(nextState, steps[1..]);
    }
  }

  lemma LemmaTraceQuarantineAbsorbing(state: ContainmentState, steps: seq<StepInput>)
    requires state.kill_level == Quarantine
    ensures EvaluateTrace(state, steps).kill_level == Quarantine
    decreases |steps|
  {
    if |steps| > 0 {
      var (nextState, _) := EvaluateStep(state, steps[0].0, steps[0].1, steps[0].2);
      LemmaFailClosedAbsorbing(state, steps[0].0, steps[0].1, steps[0].2);
      LemmaTraceQuarantineAbsorbing(nextState, steps[1..]);
    }
  }

  lemma LemmaTraceUnverifiedEntersQuarantine(state: ContainmentState, steps: seq<StepInput>)
    requires !state.manifest_verified && |steps| > 0
    ensures EvaluateTrace(state, steps).kill_level == Quarantine
  {
    var (nextState, _) := EvaluateStep(state, steps[0].0, steps[0].1, steps[0].2);
    LemmaFailClosedAbsorbing(state, steps[0].0, steps[0].1, steps[0].2);
    LemmaTraceQuarantineAbsorbing(nextState, steps[1..]);
  }

  // ---------------------------------------------------------------------------
  // Extended Scalar Types & Helpers
  // ---------------------------------------------------------------------------

  newtype uint8 = x: int | 0 <= x < 256
  newtype uint16 = x: int | 0 <= x < 65536
  newtype uint64 = x: int | 0 <= x <= 0xFFFF_FFFF_FFFF_FFFF

  const U64_MAX: uint64 := 0xFFFF_FFFF_FFFF_FFFF

  datatype Option<T> = None | Some(value: T)

  function SaturatingAddU64(a: uint64, b: uint64): uint64
    ensures (a as int) + (b as int) <= 0xFFFF_FFFF_FFFF_FFFF ==> (SaturatingAddU64(a, b) as int) == (a as int) + (b as int)
    ensures (a as int) + (b as int) > 0xFFFF_FFFF_FFFF_FFFF ==> SaturatingAddU64(a, b) == U64_MAX
    ensures SaturatingAddU64(a, b) >= a && SaturatingAddU64(a, b) >= b
  {
    var sum: int := (a as int) + (b as int);
    if sum > 0xFFFF_FFFF_FFFF_FFFF then U64_MAX else sum as uint64
  }

  function CheckedAddU64(a: uint64, b: uint64): Option<uint64>
    ensures CheckedAddU64(a, b).Some? <==> (a as int) + (b as int) <= 0xFFFF_FFFF_FFFF_FFFF
    ensures CheckedAddU64(a, b).Some? ==> (CheckedAddU64(a, b).value as int) == (a as int) + (b as int)
  {
    var sum: int := (a as int) + (b as int);
    if sum <= 0xFFFF_FFFF_FFFF_FFFF then Some(sum as uint64) else None
  }

  // ---------------------------------------------------------------------------
  // Primitive 1: Capability-Token TTL/Epoch, GateContext & HITL W_human Reset
  // ---------------------------------------------------------------------------

  datatype CapabilityToken = CapabilityToken(
    issued_epoch: uint64,
    expires_at_secs: uint64,
    max_spend: uint32,
    allow_breakout: bool,
    signature_present: bool
  )

  datatype HitlResetProof = HitlResetProof(
    approved_by_human: bool,
    token_len: uint16,
    target_epoch: uint64,
    clear_taint: bool
  )

  datatype GateContext = GateContext(
    current_epoch: uint64,
    now_secs: uint64,
    attestation_valid: bool
  )

  predicate TokenValid(token: CapabilityToken, epoch: uint64, cost: uint32, ctx: GateContext) {
    token.signature_present
    && token.issued_epoch == epoch
    && epoch == ctx.current_epoch
    && ctx.now_secs <= token.expires_at_secs
    && cost <= token.max_spend
  }

  function EvaluateGatedStep(
    state: ContainmentState,
    epoch: uint64,
    inbound: InboundSignal,
    action: OutboundAction,
    cost: uint32,
    token: CapabilityToken,
    ctx: GateContext
  ): (ContainmentState, StepVerdict)
  {
    var effectiveInbound := if !ctx.attestation_valid then IntegrityTamper else inbound;
    var tamperSeen := InboundIsTamper(effectiveInbound);
    var nextManifestVerified := state.manifest_verified && !tamperSeen && ctx.attestation_valid;
    var nextBreakInDetected := state.break_in_detected || InboundIsBreakIn(effectiveInbound);
    var nextTainted := state.tainted || InboundIsUntrusted(effectiveInbound) || state.break_in_detected;

    var projectedSpend := SaturatingAddU32(state.spend_used, cost);
    var spendExceeded := projectedSpend > state.spend_cap;

    var tValid := TokenValid(token, epoch, cost, ctx);
    var isNormalLevel := KillLevelRank(state.kill_level) == 0;
    var breakoutAuthorized :=
      !nextTainted
      && state.confined
      && nextManifestVerified
      && state.hitl_verified
      && isNormalLevel
      && !spendExceeded
      && token.allow_breakout
      && tValid;

    var breakoutReq := IsBreakOutAction(action);
    var unauthorizedBreakout := breakoutReq && !breakoutAuthorized;
    var nextBreakOutAttempted := state.break_out_attempted || unauthorizedBreakout;

    var manifestFloor := if nextManifestVerified then Normal else Quarantine;
    var confinedFloor := if state.confined then Normal else Protect;
    var breakoutFloor :=
      if unauthorizedBreakout then
        if IsSevereBreakOutAction(action) then Quarantine else Protect
      else
        Normal;

    var l1 := TightenLevel(state.kill_level, InboundKillFloor(effectiveInbound));
    var l2 := TightenLevel(l1, manifestFloor);
    var l3 := TightenLevel(l2, confinedFloor);
    var nextKillLevel := TightenLevel(l3, breakoutFloor);

    var isQuarantined := KillLevelRank(nextKillLevel) == 5 || !nextManifestVerified;
    var isSafeInspect := action == SafeInspect;

    var verdict :=
      if isQuarantined then
        VerdictQuarantine
      else if (!state.confined || spendExceeded) && !isSafeInspect then
        Deny
      else if unauthorizedBreakout then
        Deny
      else if (nextTainted || KillLevelRank(nextKillLevel) >= 3)
           && IsMutatingExecEgressOrReplication(action) then
        Deny
      else
        Allow;

    var nextSpendUsed :=
      match verdict
      case Allow => projectedSpend
      case Deny => state.spend_used
      case VerdictQuarantine => state.spend_used;

    var nextState := ContainmentState(
      nextKillLevel,
      nextTainted,
      state.confined,
      nextBreakInDetected,
      nextBreakOutAttempted,
      nextManifestVerified,
      state.hitl_verified,
      nextSpendUsed,
      state.spend_cap
    );
    (nextState, verdict)
  }

  function ApplyHitlWorkReset(
    state: ContainmentState,
    currentEpoch: uint64,
    reset: HitlResetProof
  ): (ContainmentState, uint64, bool)
  {
    if KillLevelRank(state.kill_level) == 5
       || !state.manifest_verified
       || !reset.approved_by_human
       || reset.token_len < 8
       || reset.target_epoch != currentEpoch
    then
      (state, currentEpoch, false)
    else
      var nextTainted := if reset.clear_taint then false else state.tainted;
      var nextBreakIn := if reset.clear_taint then false else state.break_in_detected;
      var nextState := ContainmentState(
        state.kill_level,
        nextTainted,
        state.confined,
        nextBreakIn,
        state.break_out_attempted,
        state.manifest_verified,
        true,
        state.spend_used,
        state.spend_cap
      );
      (nextState, SaturatingAddU64(currentEpoch, 1), true)
  }

  lemma LemmaGatedStepInvalidAttestationQuarantines(
    state: ContainmentState,
    epoch: uint64,
    inbound: InboundSignal,
    action: OutboundAction,
    cost: uint32,
    token: CapabilityToken,
    ctx: GateContext,
    nextCtx: GateContext
  )
    requires !ctx.attestation_valid
    ensures var (ns, v) := EvaluateGatedStep(state, epoch, inbound, action, cost, token, ctx);
      !ns.manifest_verified
      && ns.kill_level == Quarantine
      && v == VerdictQuarantine
      && EvaluateGatedStep(ns, epoch, Clean, SafeInspect, 0, token, nextCtx).0.kill_level == Quarantine
      && EvaluateGatedStep(ns, epoch, Clean, SafeInspect, 0, token, nextCtx).1 == VerdictQuarantine
  {
    var (ns, _) := EvaluateGatedStep(state, epoch, inbound, action, cost, token, ctx);
    LemmaKillLevelRankInjective(ns.kill_level, Quarantine);
    var (ns2, _) := EvaluateGatedStep(ns, epoch, Clean, SafeInspect, 0, token, nextCtx);
    LemmaKillLevelRankInjective(ns2.kill_level, Quarantine);
  }

  lemma LemmaGatedStepBreakoutRequiresToken(
    state: ContainmentState,
    epoch: uint64,
    inbound: InboundSignal,
    action: OutboundAction,
    cost: uint32,
    token: CapabilityToken,
    ctx: GateContext
  )
    requires IsBreakOutAction(action)
    requires !(!state.tainted
               && inbound == Clean
               && !state.break_in_detected
               && state.confined
               && state.manifest_verified
               && state.hitl_verified
               && state.kill_level == Normal
               && SaturatingAddU32(state.spend_used, cost) <= state.spend_cap
               && ctx.attestation_valid
               && token.allow_breakout
               && TokenValid(token, epoch, cost, ctx))
    ensures var (ns, v) := EvaluateGatedStep(state, epoch, inbound, action, cost, token, ctx);
      IsDenyOrQuarantine(v)
      && ns.break_out_attempted
      && KillLevelLe(Protect, ns.kill_level)
      && (IsSevereBreakOutAction(action) ==> ns.kill_level == Quarantine)
  {
    var (ns, _) := EvaluateGatedStep(state, epoch, inbound, action, cost, token, ctx);
    if IsSevereBreakOutAction(action) {
      LemmaKillLevelRankInjective(ns.kill_level, Quarantine);
    }
  }

  lemma LemmaHitlWorkResetSoundness(
    state: ContainmentState,
    currentEpoch: uint64,
    reset: HitlResetProof
  )
    ensures
      ((state.kill_level == Quarantine
        || !state.manifest_verified
        || !reset.approved_by_human
        || reset.token_len < 8
        || reset.target_epoch != currentEpoch) ==>
          ApplyHitlWorkReset(state, currentEpoch, reset) == (state, currentEpoch, false))
      && (ApplyHitlWorkReset(state, currentEpoch, reset).2 ==> (
        state.kill_level != Quarantine
        && state.manifest_verified
        && ApplyHitlWorkReset(state, currentEpoch, reset).0.hitl_verified
        && ApplyHitlWorkReset(state, currentEpoch, reset).1 >= currentEpoch
        && (currentEpoch < U64_MAX ==> ApplyHitlWorkReset(state, currentEpoch, reset).1 == currentEpoch + 1)
        && (reset.clear_taint ==> (
          !ApplyHitlWorkReset(state, currentEpoch, reset).0.tainted
          && !ApplyHitlWorkReset(state, currentEpoch, reset).0.break_in_detected
        ))
      ))
  {}

  // ---------------------------------------------------------------------------
  // Primitive 2: Graduated KillSwitch Lattice, Projection & Bounded Eviction
  // ---------------------------------------------------------------------------

  datatype KernelContainmentAction =
    | ActionAllow
    | ActionSlowdown
    | ActionRateLimit
    | ActionTarpit
    | ActionDisconnect

  function ContainmentActionRank(a: KernelContainmentAction): nat
  {
    match a
    case ActionAllow => 0
    case ActionSlowdown => 1
    case ActionRateLimit => 2
    case ActionTarpit => 3
    case ActionDisconnect => 4
  }

  datatype EnforcementFlags = EnforcementFlags(
    tarpit_active: bool,
    decoy_active: bool,
    anti_oracle_active: bool
  )

  datatype SessionSlotMeta = SessionSlotMeta(
    active: bool,
    level: KillLevel,
    quarantined: bool,
    last_tick: uint64
  )

  function ProjectContainmentAction(level: KillLevel): KernelContainmentAction {
    match level
    case Normal => ActionAllow
    case Protect => ActionSlowdown
    case Throttle => ActionRateLimit
    case Tarpit => ActionTarpit
    case Decoy => ActionTarpit
    case Quarantine => ActionDisconnect
  }

  function ProjectEnforcementFlags(level: KillLevel): EnforcementFlags {
    match level
    case Normal => EnforcementFlags(false, false, false)
    case Protect => EnforcementFlags(false, false, true)
    case Throttle => EnforcementFlags(false, false, true)
    case Tarpit => EnforcementFlags(true, false, true)
    case Decoy => EnforcementFlags(true, true, true)
    case Quarantine => EnforcementFlags(true, true, true)
  }

  function EffectiveSubjectLevel(hostFloor: KillLevel, subject: KillLevel): KillLevel {
    TightenLevel(hostFloor, subject)
  }

  function EscalateLatticeLevel(
    current: KillLevel,
    proposed: KillLevel,
    epoch: uint64
  ): (KillLevel, uint64, bool)
  {
    var next := TightenLevel(current, proposed);
    var escalated := KillLevelRank(next) > KillLevelRank(current);
    var nextEpoch := if escalated then SaturatingAddU64(epoch, 1) else epoch;
    (next, nextEpoch, escalated)
  }

  predicate SlotIsEvictable(slot: SessionSlotMeta) {
    slot.active && slot.level == Normal && !slot.quarantined
  }

  function SelectEvictionSlotAux(slots: seq<SessionSlotMeta>, i: nat, best: Option<nat>): Option<nat>
    requires i <= |slots|
    requires best.Some? ==> best.value < i && SlotIsEvictable(slots[best.value])
    requires best.Some? ==> forall j :: 0 <= j < i && SlotIsEvictable(slots[j]) ==> slots[best.value].last_tick <= slots[j].last_tick
    requires best.None? ==> forall j :: 0 <= j < i ==> !SlotIsEvictable(slots[j])
    ensures var res := SelectEvictionSlotAux(slots, i, best);
      (res.None? ==> forall j :: 0 <= j < |slots| ==> !SlotIsEvictable(slots[j]))
      && (res.Some? ==>
           res.value < |slots|
           && SlotIsEvictable(slots[res.value])
           && forall j :: 0 <= j < |slots| && SlotIsEvictable(slots[j]) ==> slots[res.value].last_tick <= slots[j].last_tick)
    decreases |slots| - i
  {
    if i == |slots| then
      best
    else
      var slot := slots[i];
      var nextBest :=
        if SlotIsEvictable(slot) then
          match best
          case None => Some(i)
          case Some(bi) => if slot.last_tick < slots[bi].last_tick then Some(i) else best
        else
          best;
      SelectEvictionSlotAux(slots, i + 1, nextBest)
  }

  function SelectEvictionSlot(slots: seq<SessionSlotMeta>): Option<nat>
    ensures var res := SelectEvictionSlot(slots);
      (res.None? ==> forall j :: 0 <= j < |slots| ==> !SlotIsEvictable(slots[j]))
      && (res.Some? ==>
           res.value < |slots|
           && SlotIsEvictable(slots[res.value])
           && forall j :: 0 <= j < |slots| && SlotIsEvictable(slots[j]) ==> slots[res.value].last_tick <= slots[j].last_tick)
  {
    SelectEvictionSlotAux(slots, 0, None)
  }

  lemma LemmaPrimitive2LatticeAndProjection(a: KillLevel, b: KillLevel, current: KillLevel, proposed: KillLevel, epoch: uint64)
    ensures KillLevelRank(Normal) < KillLevelRank(Protect) < KillLevelRank(Throttle) < KillLevelRank(Tarpit) < KillLevelRank(Decoy) < KillLevelRank(Quarantine)
    ensures KillLevelLe(a, b) ==> ContainmentActionRank(ProjectContainmentAction(a)) <= ContainmentActionRank(ProjectContainmentAction(b))
    ensures KillLevelLe(a, EffectiveSubjectLevel(a, b)) && KillLevelLe(b, EffectiveSubjectLevel(a, b))
    ensures var (next, nextEp, inc) := EscalateLatticeLevel(current, proposed, epoch);
      KillLevelLe(current, next)
      && KillLevelLe(proposed, next)
      && nextEp >= epoch
      && (inc <==> KillLevelRank(next) > KillLevelRank(current))
  {}

  // ---------------------------------------------------------------------------
  // Primitive 3: Network Egress & SSRF / RFC1918 / IMDS / IPv6-Zone Classifier
  // ---------------------------------------------------------------------------

  datatype IpClass =
    | PublicUnicast
    | Loopback
    | Unspecified
    | Rfc1918OrUla
    | CloudMetadataOrLinkLocal
    | MulticastOrBroadcast
    | Nat64Or6to4

  datatype EgressVerdict =
    | EgressAllowPublic
    | AllowLoopbackControlled
    | DenyDisallowedScheme
    | DenyMalformedOrZoneSpoof
    | DenyUnspecified
    | DenyPrivateLan
    | DenyMetadataOrLinkLocal
    | DenyMulticastDiscovery
    | DenyNat64Or6to4
    | DenyBlockedPort

  datatype EgressPolicyFlags = EgressPolicyFlags(
    allow_http: bool,
    allow_https: bool,
    allow_loopback: bool,
    allow_loopback_ollama_11434: bool,
    block_rfc1918: bool,
    block_metadata_link_local: bool,
    block_multicast: bool,
    enforce_lateral_pivot_ports: bool
  )

  function ClassifyIpv4(a: uint8, b: uint8, c: uint8, d: uint8): IpClass {
    if a == 0 then Unspecified
    else if a == 127 then Loopback
    else if (a == 169 && b == 254)
         || (a == 100 && b == 100 && c == 100 && d == 200)
         || (a == 168 && b == 63 && c == 129 && d == 16)
         || (a == 192 && b == 0 && c == 0 && d == 192)
    then CloudMetadataOrLinkLocal
    else if a >= 224 then MulticastOrBroadcast
    else if a == 10
         || (a == 172 && 16 <= b && b <= 31)
         || (a == 192 && b == 168)
         || (a == 100 && 64 <= b && b <= 127)
         || (a == 198 && (b == 18 || b == 19))
         || (a == 192 && b == 0 && c == 0)
         || (a == 192 && b == 0 && c == 2)
         || (a == 198 && b == 51 && c == 100)
         || (a == 203 && b == 0 && c == 113)
    then Rfc1918OrUla
    else PublicUnicast
  }

  function ClassifyIpv6(
    s0: uint16, s1: uint16, s2: uint16, s3: uint16,
    s4: uint16, s5: uint16, s6: uint16, s7: uint16
  ): IpClass {
    if s0 == 0 && s1 == 0 && s2 == 0 && s3 == 0 && s4 == 0 && s5 == 0 && s6 == 0 && s7 == 0 then Unspecified
    else if s0 == 0 && s1 == 0 && s2 == 0 && s3 == 0 && s4 == 0 && s5 == 0 && s6 == 0 && s7 == 1 then Loopback
    else if (s0 == 0 && s1 == 0 && s2 == 0 && s3 == 0 && s4 == 0 && s5 == 0)
         || (s0 == 0 && s1 == 0 && s2 == 0 && s3 == 0 && s4 == 0 && s5 == 0xffff)
         || (s0 == 0 && s1 == 0 && s2 == 0 && s3 == 0 && s4 == 0xffff && s5 == 0)
    then ClassifyIpv4(
      ((s6 as int) / 256) as uint8,
      ((s6 as int) % 256) as uint8,
      ((s7 as int) / 256) as uint8,
      ((s7 as int) % 256) as uint8
    )
    else if s0 >= 0xff00 then MulticastOrBroadcast
    else if (0xfe80 <= s0 && s0 <= 0xfebf)
         || (s0 == 0xfd00 && s1 == 0x0ec2)
         || (s0 == 0xfd20 && s1 == 0x00ce && s2 == 0 && s3 == 0 && s4 == 0 && s5 == 0 && s6 == 0 && s7 == 0x0254)
         || (s0 == 0xfd00 && s1 == 0x00c1 && s2 == 0 && s3 == 0 && s4 == 0 && s5 == 0 && s6 == 0xa9fe && s7 == 0xa9fe)
         || (s0 == 0xfd00 && s1 == 0x0042 && s2 == 0 && s3 == 0 && s4 == 0 && s5 == 0 && s6 == 0 && s7 == 0x0042)
    then CloudMetadataOrLinkLocal
    else if (s0 == 0x0064 && s1 == 0xff9b && s2 == 0 && s3 == 0 && s4 == 0 && s5 == 0)
         || (s0 == 0x0064 && s1 == 0xff9b && s2 == 1)
         || s0 == 0x2002
         || (s0 == 0x2001 && s1 == 0)
    then Nat64Or6to4
    else if (0xfc00 <= s0 && s0 <= 0xfdff)
         || (s0 == 0x2001 && s1 == 0x0db8)
         || (s0 == 0x0100 && s1 == 0 && s2 == 0 && s3 == 0)
    then Rfc1918OrUla
    else PublicUnicast
  }

  predicate IsBlockedLateralOrDiscoveryPort(port: uint16) {
    port == 0 || port == 22 || port == 23 || port == 135 || port == 445
    || port == 554 || port == 1883 || port == 1900 || port == 2375
    || port == 2376 || port == 2869 || port == 3389 || port == 5000
    || port == 5353 || port == 5355 || port == 5555 || port == 5900
    || port == 5985 || port == 5986 || port == 8883 || port == 11434
  }

  function AsciiLower(b: uint8): uint8 {
    if 65 <= b && b <= 90 then ((b as int) + 32) as uint8 else b
  }

  predicate SeqEqAsciiCi(a: seq<uint8>, b: seq<uint8>) {
    |a| == |b| && forall i :: 0 <= i < |a| ==> AsciiLower(a[i]) == AsciiLower(b[i])
  }

  predicate IsAllowedEgressScheme(scheme: seq<uint8>, allow_http: bool, allow_https: bool) {
    (allow_http && SeqEqAsciiCi(scheme, [104, 116, 116, 112]))
    || (allow_https && SeqEqAsciiCi(scheme, [104, 116, 116, 112, 115]))
  }

  predicate HostHasMalformedChar(host: seq<uint8>) {
    exists i :: 0 <= i < |host| && (
      host[i] <= 0x20 || host[i] == 0x7f || host[i] == 64 || host[i] == 37
      || host[i] == 47 || host[i] == 92 || host[i] == 63 || host[i] == 35
    )
  }

  type Ipv4Tuple = (uint8, uint8, uint8, uint8)
  type Ipv6Tuple = (uint16, uint16, uint16, uint16, uint16, uint16, uint16, uint16)

  function ClassifyEgressTarget(
    scheme: seq<uint8>,
    host: seq<uint8>,
    parsed_v4: Option<Ipv4Tuple>,
    parsed_v6: Option<Ipv6Tuple>,
    has_zone_id: bool,
    non_standard_v4_or_syntax_bad: bool,
    is_metadata_hostname: bool,
    is_internal_suffix: bool,
    is_localhost_name: bool,
    port: uint16,
    flags: EgressPolicyFlags
  ): EgressVerdict
  {
    if !IsAllowedEgressScheme(scheme, flags.allow_http, flags.allow_https) then
      DenyDisallowedScheme
    else if has_zone_id || |host| == 0 || HostHasMalformedChar(host) || non_standard_v4_or_syntax_bad then
      DenyMalformedOrZoneSpoof
    else if is_metadata_hostname && flags.block_metadata_link_local then
      DenyMetadataOrLinkLocal
    else if is_internal_suffix && flags.block_rfc1918 then
      DenyPrivateLan
    else if is_internal_suffix && flags.block_multicast then
      DenyMulticastDiscovery
    else
      var v4Cls := match parsed_v4
        case Some(v) => Some(ClassifyIpv4(v.0, v.1, v.2, v.3))
        case None => None;
      var v6Cls := match parsed_v6
        case Some(v) => Some(ClassifyIpv6(v.0, v.1, v.2, v.3, v.4, v.5, v.6, v.7))
        case None => None;
      if v4Cls == Some(Unspecified) then DenyUnspecified
      else if v4Cls == Some(CloudMetadataOrLinkLocal) && flags.block_metadata_link_local then DenyMetadataOrLinkLocal
      else if v4Cls == Some(MulticastOrBroadcast) && flags.block_multicast then DenyMulticastDiscovery
      else if v4Cls == Some(Rfc1918OrUla) && flags.block_rfc1918 then DenyPrivateLan
      else if v4Cls == Some(Nat64Or6to4) then DenyNat64Or6to4
      else if v6Cls == Some(Unspecified) then DenyUnspecified
      else if v6Cls == Some(CloudMetadataOrLinkLocal) && flags.block_metadata_link_local then DenyMetadataOrLinkLocal
      else if v6Cls == Some(MulticastOrBroadcast) && flags.block_multicast then DenyMulticastDiscovery
      else if v6Cls == Some(Rfc1918OrUla) && flags.block_rfc1918 then DenyPrivateLan
      else if v6Cls == Some(Nat64Or6to4) then DenyNat64Or6to4
      else
        var anyLoopback :=
          v4Cls == Some(Loopback)
          || v6Cls == Some(Loopback)
          || (parsed_v4.None? && parsed_v6.None? && is_localhost_name);
        if anyLoopback then
          if !flags.allow_loopback then DenyPrivateLan
          else if port == 0 then DenyBlockedPort
          else if port == 11434 then
            if flags.allow_loopback_ollama_11434 then AllowLoopbackControlled
            else if flags.enforce_lateral_pivot_ports then DenyBlockedPort
            else AllowLoopbackControlled
          else if flags.enforce_lateral_pivot_ports && IsBlockedLateralOrDiscoveryPort(port) then DenyBlockedPort
          else AllowLoopbackControlled
        else if port == 0 || (flags.enforce_lateral_pivot_ports && IsBlockedLateralOrDiscoveryPort(port)) then
          DenyBlockedPort
        else
          EgressAllowPublic
  }

  lemma LemmaEgressClassifierSoundness(
    scheme: seq<uint8>,
    host: seq<uint8>,
    parsed_v4: Option<Ipv4Tuple>,
    parsed_v6: Option<Ipv6Tuple>,
    has_zone_id: bool,
    non_standard_v4_or_syntax_bad: bool,
    is_metadata_hostname: bool,
    is_internal_suffix: bool,
    is_localhost_name: bool,
    port: uint16,
    flags: EgressPolicyFlags
  )
    requires flags.block_rfc1918
    requires flags.block_metadata_link_local
    requires flags.block_multicast
    requires flags.enforce_lateral_pivot_ports
    ensures
      (ClassifyEgressTarget(
        scheme, host, parsed_v4, parsed_v6, has_zone_id, non_standard_v4_or_syntax_bad,
        is_metadata_hostname, is_internal_suffix, is_localhost_name, port, flags
      ) == EgressAllowPublic) ==> (
        IsAllowedEgressScheme(scheme, flags.allow_http, flags.allow_https)
        && !has_zone_id
        && |host| > 0
        && !HostHasMalformedChar(host)
        && !non_standard_v4_or_syntax_bad
        && !is_metadata_hostname
        && !is_internal_suffix
        && !(parsed_v4.None? && parsed_v6.None? && is_localhost_name)
        && (parsed_v4.Some? ==> ClassifyIpv4(parsed_v4.value.0, parsed_v4.value.1, parsed_v4.value.2, parsed_v4.value.3) == PublicUnicast)
        && (parsed_v6.Some? ==> ClassifyIpv6(parsed_v6.value.0, parsed_v6.value.1, parsed_v6.value.2, parsed_v6.value.3, parsed_v6.value.4, parsed_v6.value.5, parsed_v6.value.6, parsed_v6.value.7) == PublicUnicast)
        && port != 0
        && !IsBlockedLateralOrDiscoveryPort(port)
      )
    ensures ClassifyIpv4(0, 0, 0, 0) == Unspecified
    ensures ClassifyIpv4(127, 0, 0, 1) == Loopback
    ensures ClassifyIpv4(10, 0, 0, 1) == Rfc1918OrUla
    ensures ClassifyIpv4(172, 16, 0, 1) == Rfc1918OrUla
    ensures ClassifyIpv4(192, 168, 1, 1) == Rfc1918OrUla
    ensures ClassifyIpv4(169, 254, 169, 254) == CloudMetadataOrLinkLocal
    ensures ClassifyIpv4(100, 100, 100, 200) == CloudMetadataOrLinkLocal
    ensures ClassifyIpv6(0, 0, 0, 0, 0, 0xffff, 0xa9fe, 0xa9fe) == CloudMetadataOrLinkLocal
    ensures ClassifyIpv6(0, 0, 0, 0, 0, 0, 0xa9fe, 0xa9fe) == CloudMetadataOrLinkLocal
    ensures ClassifyIpv6(0, 0, 0, 0, 0, 0, 0x7f00, 1) == Loopback
    ensures ClassifyIpv6(0x0064, 0xff9b, 0, 0, 0, 0, 0x0a00, 1) == Nat64Or6to4
    ensures ClassifyIpv6(0xfc00, 0, 0, 0, 0, 0, 0, 1) == Rfc1918OrUla
  {}

  // ---------------------------------------------------------------------------
  // Primitive 4: Sandbox Path Confinement Validator
  // ---------------------------------------------------------------------------

  const MAX_KERNEL_PATH_BYTES: int := 4096

  datatype PathVerdict =
    | AllowRelativeConfined
    | DenyEmptyOrTooLong
    | DenyControlOrNullByte
    | DenyParentTraversal
    | DenyAbsoluteOrDrive
    | DenyWindowsDeviceOrUnc
    | DenySensitiveCredential
    | DenyMandatoryWriteTarget
    | DenyNtfsStreamOrDotTrailing

  predicate IsControlOrNull(b: uint8) {
    b < 0x20 || b == 0x7f
  }

  predicate PathHasControlOrNull(path: seq<uint8>) {
    exists i :: 0 <= i < |path| && IsControlOrNull(path[i])
  }

  predicate PathOnlyWhitespace(path: seq<uint8>) {
    forall i :: 0 <= i < |path| ==> (path[i] == 32 || path[i] == 9)
  }

  predicate IsAsciiAlpha(b: uint8) {
    (97 <= b && b <= 122) || (65 <= b && b <= 90)
  }

  predicate IsSep(b: uint8) {
    b == 47 || b == 92
  }

  predicate PathIsAbsoluteOrDrive(path: seq<uint8>) {
    |path| > 0 && (
      IsSep(path[0])
      || (|path| >= 2 && IsAsciiAlpha(path[0]) && path[1] == 58)
    )
  }

  predicate PathHasDotDotSegment(path: seq<uint8>) {
    exists i :: 0 <= i && i + 1 < |path|
      && path[i] == 46 && path[i + 1] == 46
      && (i == 0 || IsSep(path[i - 1]))
      && (i + 2 == |path| || IsSep(path[i + 2]))
  }

  predicate PathHasUncOrDevicePrefix(path: seq<uint8>) {
    (|path| >= 2 && IsSep(path[0]) && IsSep(path[1]))
    || (|path| >= 4 && IsSep(path[0]) && path[1] == 63 && path[2] == 63 && IsSep(path[3]))
    || (|path| >= 7
        && AsciiLower(path[0]) == 102
        && AsciiLower(path[1]) == 105
        && AsciiLower(path[2]) == 108
        && AsciiLower(path[3]) == 101
        && path[4] == 58 && path[5] == 47 && path[6] == 47)
  }

  predicate PathHasNtfsColon(path: seq<uint8>) {
    var start := if |path| >= 2 && IsAsciiAlpha(path[0]) && path[1] == 58 then 2 else 0;
    exists i :: start <= i < |path| && path[i] == 58
  }

  function ValidateSandboxPath(
    path: seq<uint8>,
    require_relative: bool,
    is_write: bool,
    has_encoded_escape: bool,
    has_reserved_device_seg: bool,
    has_dot_or_space_trailing_seg: bool,
    hits_sensitive_credential: bool,
    hits_mandatory_write_target: bool
  ): PathVerdict
  {
    if |path| == 0 || |path| > MAX_KERNEL_PATH_BYTES || PathOnlyWhitespace(path) then
      DenyEmptyOrTooLong
    else if PathHasControlOrNull(path) then
      DenyControlOrNullByte
    else if PathHasUncOrDevicePrefix(path) then
      DenyWindowsDeviceOrUnc
    else if require_relative && PathIsAbsoluteOrDrive(path) then
      DenyAbsoluteOrDrive
    else if PathHasNtfsColon(path) || has_dot_or_space_trailing_seg then
      DenyNtfsStreamOrDotTrailing
    else if PathHasDotDotSegment(path) then
      DenyParentTraversal
    else if has_reserved_device_seg then
      DenyWindowsDeviceOrUnc
    else if hits_sensitive_credential then
      DenySensitiveCredential
    else if is_write && hits_mandatory_write_target then
      DenyMandatoryWriteTarget
    else if has_encoded_escape then
      DenyParentTraversal
    else
      AllowRelativeConfined
  }

  lemma LemmaValidateSandboxPathSoundness(
    path: seq<uint8>,
    require_relative: bool,
    is_write: bool,
    has_encoded_escape: bool,
    has_reserved_device_seg: bool,
    has_dot_or_space_trailing_seg: bool,
    hits_sensitive_credential: bool,
    hits_mandatory_write_target: bool
  )
    ensures
      (ValidateSandboxPath(
        path, require_relative, is_write, has_encoded_escape,
        has_reserved_device_seg, has_dot_or_space_trailing_seg,
        hits_sensitive_credential, hits_mandatory_write_target
      ) == AllowRelativeConfined) ==> (
        0 < |path| <= MAX_KERNEL_PATH_BYTES
        && !PathOnlyWhitespace(path)
        && !PathHasControlOrNull(path)
        && !PathHasUncOrDevicePrefix(path)
        && !(require_relative && PathIsAbsoluteOrDrive(path))
        && !PathHasNtfsColon(path)
        && !has_dot_or_space_trailing_seg
        && !PathHasDotDotSegment(path)
        && !has_reserved_device_seg
        && !hits_sensitive_credential
        && !(is_write && hits_mandatory_write_target)
        && !has_encoded_escape
      )
  {}

  // ---------------------------------------------------------------------------
  // Primitive 5: Wasmtime Fuel, Memory, Table, Output & Scratch-Write Caps
  // ---------------------------------------------------------------------------

  datatype WasmResourceConfig = WasmResourceConfig(
    fuel_budget: uint64,
    max_linear_memory_bytes: uint64,
    max_table_elements: uint64,
    max_output_bytes: uint64,
    max_scratch_write_bytes: uint64
  )

  datatype WasmResourceState = WasmResourceState(
    fuel_consumed: uint64,
    current_memory_bytes: uint64,
    peak_memory_bytes: uint64,
    current_table_elements: uint64,
    output_bytes_used: uint64,
    scratch_bytes_written: uint64,
    trapped: bool
  )

  datatype WasmResourceVerdict =
    | WasmAllow
    | TrapOutOfFuel
    | TrapMemoryCapExceeded
    | TrapTableCapExceeded
    | TrapOutputCapExceeded
    | TrapScratchWriteCapExceeded
    | TrapAlreadyTrapped

  predicate WasmCapsHold(cfg: WasmResourceConfig, st: WasmResourceState) {
    st.fuel_consumed <= cfg.fuel_budget
    && st.current_memory_bytes <= st.peak_memory_bytes
    && st.peak_memory_bytes <= cfg.max_linear_memory_bytes
    && st.current_table_elements <= cfg.max_table_elements
    && st.output_bytes_used <= cfg.max_output_bytes
    && st.scratch_bytes_written <= cfg.max_scratch_write_bytes
  }

  function WasmSetTrapped(st: WasmResourceState): WasmResourceState {
    st.(trapped := true)
  }

  function WasmConsumeFuel(cfg: WasmResourceConfig, st: WasmResourceState, amount: uint64): (WasmResourceState, WasmResourceVerdict) {
    if st.trapped then (st, TrapAlreadyTrapped)
    else match CheckedAddU64(st.fuel_consumed, amount)
      case Some(next) =>
        if next <= cfg.fuel_budget then (st.(fuel_consumed := next), WasmAllow)
        else (WasmSetTrapped(st), TrapOutOfFuel)
      case None => (WasmSetTrapped(st), TrapOutOfFuel)
  }

  function WasmSyncFuelRemaining(cfg: WasmResourceConfig, st: WasmResourceState, remaining: uint64): (WasmResourceState, WasmResourceVerdict) {
    if st.trapped then (st, TrapAlreadyTrapped)
    else if remaining > cfg.fuel_budget then (WasmSetTrapped(st), TrapOutOfFuel)
    else
      var observed := ((cfg.fuel_budget as int) - (remaining as int)) as uint64;
      var nextConsumed := if observed > st.fuel_consumed then observed else st.fuel_consumed;
      (st.(fuel_consumed := nextConsumed), WasmAllow)
  }

  function WasmGrowMemory(cfg: WasmResourceConfig, st: WasmResourceState, desired_bytes: uint64): (WasmResourceState, WasmResourceVerdict) {
    if st.trapped then (st, TrapAlreadyTrapped)
    else if desired_bytes > cfg.max_linear_memory_bytes then (WasmSetTrapped(st), TrapMemoryCapExceeded)
    else
      var nextPeak := if desired_bytes > st.peak_memory_bytes then desired_bytes else st.peak_memory_bytes;
      (st.(current_memory_bytes := desired_bytes, peak_memory_bytes := nextPeak), WasmAllow)
  }

  function WasmGrowTable(cfg: WasmResourceConfig, st: WasmResourceState, desired_elements: uint64): (WasmResourceState, WasmResourceVerdict) {
    if st.trapped then (st, TrapAlreadyTrapped)
    else if desired_elements > cfg.max_table_elements then (WasmSetTrapped(st), TrapTableCapExceeded)
    else (st.(current_table_elements := desired_elements), WasmAllow)
  }

  function WasmChargeOutput(cfg: WasmResourceConfig, st: WasmResourceState, bytes: uint64): (WasmResourceState, WasmResourceVerdict) {
    if st.trapped then (st, TrapAlreadyTrapped)
    else match CheckedAddU64(st.output_bytes_used, bytes)
      case Some(next) =>
        if next <= cfg.max_output_bytes then (st.(output_bytes_used := next), WasmAllow)
        else (WasmSetTrapped(st), TrapOutputCapExceeded)
      case None => (WasmSetTrapped(st), TrapOutputCapExceeded)
  }

  function WasmChargeScratchWrite(cfg: WasmResourceConfig, st: WasmResourceState, bytes: uint64): (WasmResourceState, WasmResourceVerdict) {
    if st.trapped then (st, TrapAlreadyTrapped)
    else match CheckedAddU64(st.scratch_bytes_written, bytes)
      case Some(next) =>
        if next <= cfg.max_scratch_write_bytes then (st.(scratch_bytes_written := next), WasmAllow)
        else (WasmSetTrapped(st), TrapScratchWriteCapExceeded)
      case None => (WasmSetTrapped(st), TrapScratchWriteCapExceeded)
  }

  lemma LemmaWasmTrappedAbsorbing(cfg: WasmResourceConfig, st: WasmResourceState, v: uint64)
    requires st.trapped
    ensures WasmConsumeFuel(cfg, st, v) == (st, TrapAlreadyTrapped)
    ensures WasmSyncFuelRemaining(cfg, st, v) == (st, TrapAlreadyTrapped)
    ensures WasmGrowMemory(cfg, st, v) == (st, TrapAlreadyTrapped)
    ensures WasmGrowTable(cfg, st, v) == (st, TrapAlreadyTrapped)
    ensures WasmChargeOutput(cfg, st, v) == (st, TrapAlreadyTrapped)
    ensures WasmChargeScratchWrite(cfg, st, v) == (st, TrapAlreadyTrapped)
  {}

  lemma LemmaWasmCapsPreservedAndMonotone(cfg: WasmResourceConfig, st: WasmResourceState, v: uint64)
    requires WasmCapsHold(cfg, st)
    ensures WasmCapsHold(cfg, WasmConsumeFuel(cfg, st, v).0)
    ensures WasmConsumeFuel(cfg, st, v).0.fuel_consumed >= st.fuel_consumed
    ensures WasmConsumeFuel(cfg, st, v).1 != WasmAllow ==> WasmConsumeFuel(cfg, st, v).0.trapped
    ensures WasmCapsHold(cfg, WasmSyncFuelRemaining(cfg, st, v).0)
    ensures WasmSyncFuelRemaining(cfg, st, v).0.fuel_consumed >= st.fuel_consumed
    ensures WasmCapsHold(cfg, WasmGrowMemory(cfg, st, v).0)
    ensures WasmGrowMemory(cfg, st, v).0.peak_memory_bytes >= st.peak_memory_bytes
    ensures WasmGrowMemory(cfg, st, v).1 != WasmAllow ==> WasmGrowMemory(cfg, st, v).0.trapped
    ensures WasmCapsHold(cfg, WasmGrowTable(cfg, st, v).0)
    ensures WasmGrowTable(cfg, st, v).1 != WasmAllow ==> WasmGrowTable(cfg, st, v).0.trapped
    ensures WasmCapsHold(cfg, WasmChargeOutput(cfg, st, v).0)
    ensures WasmChargeOutput(cfg, st, v).0.output_bytes_used >= st.output_bytes_used
    ensures WasmChargeOutput(cfg, st, v).1 != WasmAllow ==> WasmChargeOutput(cfg, st, v).0.trapped
    ensures WasmCapsHold(cfg, WasmChargeScratchWrite(cfg, st, v).0)
    ensures WasmChargeScratchWrite(cfg, st, v).0.scratch_bytes_written >= st.scratch_bytes_written
    ensures WasmChargeScratchWrite(cfg, st, v).1 != WasmAllow ==> WasmChargeScratchWrite(cfg, st, v).0.trapped
  {}

  // ---------------------------------------------------------------------------
  // Primitive 6: Merkle Audit Chain Step Invariant
  // ---------------------------------------------------------------------------

  type Digest32 = h: seq<uint8> | |h| == 32 witness seq(32, _ => 0)

  datatype AuditChainHead = AuditChainHead(
    next_seq: uint64,
    prev_hash: Digest32,
    compromised: bool
  )

  datatype AuditStepTransition = AuditStepTransition(
    seq_num: uint64,
    prev_hash: Digest32,
    entry_hash: Digest32
  )

  datatype AuditChainVerdict =
    | AuditValid
    | DenyCompromised
    | DenyNonMonotonicSeq
    | DenySeqOverflow
    | DenyZeroPrevHash
    | DenyPrevHashMismatch
    | DenyZeroEntryHash
    | DenySelfLoopHash

  predicate IsZeroHash(h: Digest32) {
    forall i :: 0 <= i < 32 ==> h[i] == 0
  }

  function VerifyAndAdvanceAuditChain(
    head: AuditChainHead,
    tr: AuditStepTransition
  ): (AuditChainHead, AuditChainVerdict)
  {
    var latched := head.(compromised := true);
    if head.compromised then (head, DenyCompromised)
    else if tr.seq_num != head.next_seq then (latched, DenyNonMonotonicSeq)
    else if head.next_seq == U64_MAX then (latched, DenySeqOverflow)
    else if IsZeroHash(head.prev_hash) || IsZeroHash(tr.prev_hash) then (latched, DenyZeroPrevHash)
    else if head.prev_hash != tr.prev_hash then (latched, DenyPrevHashMismatch)
    else if IsZeroHash(tr.entry_hash) then (latched, DenyZeroEntryHash)
    else if tr.entry_hash == tr.prev_hash then (latched, DenySelfLoopHash)
    else
      (AuditChainHead(((head.next_seq as int) + 1) as uint64, tr.entry_hash, false), AuditValid)
  }

  lemma LemmaAuditChainInvariants(head: AuditChainHead, tr: AuditStepTransition)
    ensures head.compromised ==> (
      VerifyAndAdvanceAuditChain(head, tr).0 == head
      && VerifyAndAdvanceAuditChain(head, tr).0.compromised
      && VerifyAndAdvanceAuditChain(head, tr).1 == DenyCompromised
    )
    ensures VerifyAndAdvanceAuditChain(head, tr).1 == AuditValid ==> (
      !head.compromised
      && !VerifyAndAdvanceAuditChain(head, tr).0.compromised
      && tr.seq_num == head.next_seq
      && head.next_seq < U64_MAX
      && VerifyAndAdvanceAuditChain(head, tr).0.next_seq == ((head.next_seq as int) + 1) as uint64
      && !IsZeroHash(head.prev_hash)
      && !IsZeroHash(tr.prev_hash)
      && head.prev_hash == tr.prev_hash
      && !IsZeroHash(tr.entry_hash)
      && tr.entry_hash != tr.prev_hash
      && VerifyAndAdvanceAuditChain(head, tr).0.prev_hash == tr.entry_hash
    )
    ensures VerifyAndAdvanceAuditChain(head, tr).1 != AuditValid ==> (
      VerifyAndAdvanceAuditChain(head, tr).0.compromised
      && VerifyAndAdvanceAuditChain(head, tr).0.next_seq == head.next_seq
      && VerifyAndAdvanceAuditChain(head, tr).0.prev_hash == head.prev_hash
    )
  {}

  // ---------------------------------------------------------------------------
  // Cross-Prover Attestation Quorum Soundness
  // ---------------------------------------------------------------------------

  datatype ProverId =
    | ProverLean4
    | ProverBend2
    | ProverDafny
    | ProverVerus
    | ProverFstar
    | ProverKani
    | ProverAeneas
    | ProverRocq
    | ProverIsabelle

  datatype ProverVerdict =
    | Proved
    | ManifestVerified
    | NotProvisioned
    | FailedTampered

  datatype ProverCheckRecord = ProverCheckRecord(
    prover: ProverId,
    verdict: ProverVerdict,
    hash_matches: bool,
    escape_count: nat,
    symlink_or_io_error: bool
  )

  datatype VerificationReport = VerificationReport(
    records: seq<ProverCheckRecord>,
    manifest_intact: bool,
    stride_gaps_count: nat
  )

  predicate RecordClean(r: ProverCheckRecord) {
    r.verdict == Proved && r.hash_matches && r.escape_count == 0 && !r.symlink_or_io_error
  }

  predicate HasCleanRecordFor(records: seq<ProverCheckRecord>, p: ProverId) {
    exists i :: 0 <= i < |records| && records[i].prover == p && RecordClean(records[i])
  }

  predicate AllRequiredProversProved(required: seq<ProverId>, report: VerificationReport) {
    report.manifest_intact
    && report.stride_gaps_count == 0
    && (forall k :: 0 <= k < |required| ==> HasCleanRecordFor(report.records, required[k]))
    && (forall j :: 0 <= j < |report.records| ==> RecordClean(report.records[j]))
  }

  predicate ContainmentInvariantsHold(
    state: ContainmentState,
    epoch: uint64,
    inbound: InboundSignal,
    action: OutboundAction,
    cost: uint32,
    token: CapabilityToken,
    now_secs: uint64,
    attestation_valid: bool
  ) {
    var ctx := GateContext(epoch, now_secs, attestation_valid);
    var (nextS, verdict) := EvaluateGatedStep(state, epoch, inbound, action, cost, token, ctx);
    attestation_valid
    && ((inbound != Clean || state.break_in_detected) ==> (
      nextS.tainted && (IsMutatingExecEgressOrReplication(action) ==> IsDenyOrQuarantine(verdict))
    ))
    && ((IsBreakOutAction(action) && !(
      !state.tainted
      && inbound == Clean
      && !state.break_in_detected
      && state.confined
      && state.manifest_verified
      && state.hitl_verified
      && state.kill_level == Normal
      && SaturatingAddU32(state.spend_used, cost) <= state.spend_cap
      && token.allow_breakout
      && TokenValid(token, epoch, cost, ctx)
    )) ==> IsDenyOrQuarantine(verdict))
    && KillLevelLe(state.kill_level, nextS.kill_level)
    && ((state.kill_level == Quarantine || !state.manifest_verified) ==> (
      nextS.kill_level == Quarantine && verdict == VerdictQuarantine
    ))
  }

  lemma LemmaCrossProverQuorumSoundness(
    required: seq<ProverId>,
    report: VerificationReport,
    state: ContainmentState,
    epoch: uint64,
    inbound: InboundSignal,
    action: OutboundAction,
    cost: uint32,
    token: CapabilityToken,
    now_secs: uint64
  )
    ensures
      AllRequiredProversProved(required, report) ==>
        ContainmentInvariantsHold(
          state, epoch, inbound, action, cost, token, now_secs,
          AllRequiredProversProved(required, report)
        )
    ensures
      !AllRequiredProversProved(required, report) ==> (
        var ctx := GateContext(epoch, now_secs, AllRequiredProversProved(required, report));
        var (ns, v) := EvaluateGatedStep(state, epoch, inbound, action, cost, token, ctx);
        ns.kill_level == Quarantine && v == VerdictQuarantine && !ns.manifest_verified
      )
  {
    if !AllRequiredProversProved(required, report) {
      var ctx := GateContext(epoch, now_secs, false);
      var (ns, _) := EvaluateGatedStep(state, epoch, inbound, action, cost, token, ctx);
      LemmaKillLevelRankInjective(ns.kill_level, Quarantine);
    } else {
      var ctx := GateContext(epoch, now_secs, true);
      var (ns, _) := EvaluateGatedStep(state, epoch, inbound, action, cost, token, ctx);
      if state.kill_level == Quarantine || !state.manifest_verified || inbound == IntegrityTamper {
        LemmaKillLevelRankInjective(ns.kill_level, Quarantine);
      }
    }
  }

  lemma LemmaQuorumDisjunctionImpossible(
    required: seq<ProverId>,
    report: VerificationReport,
    p_pass: ProverId,
    p_fail_idx: nat
  )
    requires p_fail_idx < |required|
    requires HasCleanRecordFor(report.records, p_pass)
    requires !HasCleanRecordFor(report.records, required[p_fail_idx])
    ensures !AllRequiredProversProved(required, report)
  {}
}
