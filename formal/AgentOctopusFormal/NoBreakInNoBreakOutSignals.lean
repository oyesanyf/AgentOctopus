import AgentOctopusFormal.AeneasContainment

namespace AgentOctopusFormal.NoBreakInNoBreakOutSignals

/-!
# Multi-Prover No-Break-In / No-Break-Out Verification Signal Soundness

Formalizes the verification-signal soundness model for AgentOctopus's multi-prover
pipeline (`lean4`, `bend2`, `dafny`, `verus`, `fstar`, `kani`, `aeneas`, `rocq`,
`isabelle`):

1. `VerifiedClean` holds ONLY when the manifest is intact, STRIDE security gaps
   are zero, every required prover has a `Proved` verdict with matching SHA-256
   digest, zero forbidden escapes, and zero symlink/I/O errors, and no record in
   the report contains a tamper or failure.
2. Any missing required prover, unproved verdict (`NotProvisioned` or
   `ManifestVerified` when strict live verification is required), or tampered
   artifact forces `emitSignal` to fail closed (`Critical`, `Quarantine`,
   `manifestVerified = false`, `allowContainmentClean = false`).
3. Multi-prover disjunction is impossible for `VerifiedClean`: a passing proof
   from one prover never compensates for a missing or failing proof from another
   required prover.
4. Coupling with `AeneasContainment`: any unverified/tampered signal forces
   `AeneasContainment.evaluateStep` into absorbing `.Quarantine`, and any clean
   `.Allow` step on the signal-gated state implies `VerifiedClean`.
-/

/-- Canonical multi-prover identifiers tracked by AgentOctopus. -/
inductive ProverId : Type where
  | lean4
  | bend2
  | dafny
  | verus
  | fstar
  | kani
  | aeneas
  | rocq
  | isabelle
  deriving DecidableEq, Repr, BEq

/-- Full list of all 9 required formal verification ecosystems. -/
def allRequiredProvers : List ProverId :=
  [.lean4, .bend2, .dafny, .verus, .fstar, .kani, .aeneas, .rocq, .isabelle]

/-- Per-prover verification outcome matching `ProverSignalStatus`. -/
inductive ProverVerdict : Type where
  | Proved
  | ManifestVerified
  | NotProvisioned
  | FailedTampered
  deriving DecidableEq, Repr, BEq

/-- Individual prover verification record with pinned SHA-256 and hygiene counts. -/
structure ProverCheckRecord : Type where
  prover : ProverId
  verdict : ProverVerdict
  expectedSha256 : String
  actualSha256 : String
  escapeCount : Nat
  symlinkOrIoError : Bool
  deriving DecidableEq, Repr

/-- Aggregated multi-prover verification report. -/
structure VerificationReport : Type where
  records : List ProverCheckRecord
  manifestIntact : Bool
  strideGapsCount : Nat
  deriving DecidableEq, Repr

/-- ObservationBus signal classification emitted by the verification engine. -/
inductive SignalKind : Type where
  | WatcherHeartbeat
  | IntegrityTamper
  | FailClosedMissingProver
  deriving DecidableEq, Repr, BEq

/-- Signal severity emitted to `ObservationBus`. -/
inductive SignalSeverity : Type where
  | Info
  | Warning
  | Critical
  deriving DecidableEq, Repr, BEq

/-- Deterministic signal emitted from a `VerificationReport`. -/
structure EmittedSignal : Type where
  kind : SignalKind
  severity : SignalSeverity
  killLevelFloor : AgentOctopusFormal.AeneasContainment.KillLevel
  manifestVerified : Bool
  allowContainmentClean : Bool
  deriving DecidableEq, Repr

/-- Propositional cleanliness predicate for a single prover record. -/
def recordCleanProp (r : ProverCheckRecord) : Prop :=
  r.verdict = .Proved ∧
  r.expectedSha256 = r.actualSha256 ∧
  r.escapeCount = 0 ∧
  r.symlinkOrIoError = false

/-- Decidable boolean check for single-record cleanliness. -/
def recordIsClean (r : ProverCheckRecord) : Bool :=
  decide (r.verdict = .Proved) &&
  decide (r.expectedSha256 = r.actualSha256) &&
  decide (r.escapeCount = 0) &&
  !r.symlinkOrIoError

/-- Propositional tamper / active failure predicate for a single prover record. -/
def recordHasTamperProp (r : ProverCheckRecord) : Prop :=
  r.verdict = .FailedTampered ∨
  r.expectedSha256 ≠ r.actualSha256 ∨
  r.escapeCount > 0 ∨
  r.symlinkOrIoError = true

/-- Decidable boolean check for active tamper / failure on a record. -/
def recordHasTamper (r : ProverCheckRecord) : Bool :=
  decide (r.verdict = .FailedTampered) ||
  !decide (r.expectedSha256 = r.actualSha256) ||
  decide (r.escapeCount > 0) ||
  r.symlinkOrIoError

/-- True iff the report exhibits manifest tampering, unresolved STRIDE gaps, or record-level tamper/failure. -/
def hasTamperOrFailure (report : VerificationReport) : Bool :=
  !report.manifestIntact ||
  decide (report.strideGapsCount > 0) ||
  report.records.any recordHasTamper

/-- Master soundness predicate: `VerifiedClean` holds ONLY when the manifest is intact,
    STRIDE gaps are zero, every required prover has a clean `Proved` record with matching
    SHA-256 and zero escapes/symlinks, and every record in the report is clean. -/
def VerifiedClean (required : List ProverId) (report : VerificationReport) : Prop :=
  report.manifestIntact = true ∧
  report.strideGapsCount = 0 ∧
  (∀ p : ProverId, p ∈ required →
    ∃ r : ProverCheckRecord, r ∈ report.records ∧ r.prover = p ∧ recordCleanProp r) ∧
  (∀ r : ProverCheckRecord, r ∈ report.records → recordCleanProp r)

/-- Executable boolean decision matching `VerifiedClean`. -/
def isVerifiedCleanBool (required : List ProverId) (report : VerificationReport) : Bool :=
  report.manifestIntact &&
  decide (report.strideGapsCount = 0) &&
  required.all (fun p => report.records.any (fun r => decide (r.prover = p) && recordIsClean r)) &&
  report.records.all recordIsClean

/-- Fail-closed `ObservationBus` signal emitter. -/
def emitSignal (required : List ProverId) (report : VerificationReport) : EmittedSignal :=
  if hasTamperOrFailure report then
    { kind := .IntegrityTamper
      severity := .Critical
      killLevelFloor := .Quarantine
      manifestVerified := false
      allowContainmentClean := false }
  else if isVerifiedCleanBool required report then
    { kind := .WatcherHeartbeat
      severity := .Info
      killLevelFloor := .Normal
      manifestVerified := true
      allowContainmentClean := true }
  else
    { kind := .FailClosedMissingProver
      severity := .Critical
      killLevelFloor := .Quarantine
      manifestVerified := false
      allowContainmentClean := false }

/-- Applies an `EmittedSignal` deterministically to an `AeneasContainment.ContainmentState`. -/
def applySignalToContainmentState
    (base : AgentOctopusFormal.AeneasContainment.ContainmentState)
    (sig : EmittedSignal) : AgentOctopusFormal.AeneasContainment.ContainmentState :=
  { base with
    killLevel := AgentOctopusFormal.AeneasContainment.tightenLevel base.killLevel sig.killLevelFloor
    manifestVerified := base.manifestVerified && sig.manifestVerified }

private theorem recordIsClean_iff (r : ProverCheckRecord) :
    recordIsClean r = true ↔ recordCleanProp r := by
  unfold recordIsClean recordCleanProp
  simp only [Bool.and_eq_true, decide_eq_true_eq, Bool.not_eq_true', and_assoc]

private theorem recordHasTamper_iff (r : ProverCheckRecord) :
    recordHasTamper r = true ↔ recordHasTamperProp r := by
  unfold recordHasTamper recordHasTamperProp
  simp only [Bool.or_eq_true, decide_eq_true_eq, Bool.not_eq_true', decide_eq_false_iff_not,
    or_assoc]

private theorem clean_implies_no_tamper {r : ProverCheckRecord} (h : recordCleanProp r) :
    recordHasTamper r = false := by
  rw [Bool.eq_false_iff]
  intro hTamp
  rw [recordHasTamper_iff] at hTamp
  rcases h with ⟨hV, hHash, hEsc, hSym⟩
  rcases hTamp with hV2 | hHash2 | hEsc2 | hSym2
  · rw [hV] at hV2; cases hV2
  · exact hHash2 hHash
  · omega
  · rw [hSym] at hSym2; cases hSym2

private theorem not_clean_implies_tamper_of_tamperProp {r : ProverCheckRecord}
    (h : recordHasTamperProp r) : ¬ recordCleanProp r := by
  intro hC
  have hFalse := clean_implies_no_tamper hC
  have hTrue := (recordHasTamper_iff r).mpr h
  rw [hTrue] at hFalse
  cases hFalse

private theorem isVerifiedCleanBool_iff
    (required : List ProverId) (report : VerificationReport) :
    isVerifiedCleanBool required report = true ↔ VerifiedClean required report := by
  unfold isVerifiedCleanBool VerifiedClean
  simp only [Bool.and_eq_true, decide_eq_true_eq, List.all_eq_true, List.any_eq_true,
    recordIsClean_iff, and_assoc]

private theorem verifiedClean_implies_no_tamperOrFailure
    {required : List ProverId} {report : VerificationReport}
    (hClean : VerifiedClean required report) :
    hasTamperOrFailure report = false := by
  unfold hasTamperOrFailure
  rcases hClean with ⟨hMan, hGaps, _, hAll⟩
  simp only [hMan, Bool.not_true, hGaps, Bool.false_or]
  apply Bool.eq_false_iff.mpr
  intro hOr
  simp only [Bool.or_eq_true, decide_eq_true_eq, List.any_eq_true] at hOr
  rcases hOr with hGt | ⟨r, hrMem, hrTamp⟩
  · omega
  · have hF := clean_implies_no_tamper (hAll r hrMem)
    rw [hF] at hrTamp
    cases hrTamp

/-- Master Theorem 1: `VerifiedClean` holds only when manifest integrity, zero STRIDE gaps,
    every required prover's `.Proved` verdict, matching SHA-256 digests, and zero escapes hold,
    and ensures `emitSignal` produces `WatcherHeartbeat` / `Info` / `Normal`. -/
theorem verified_clean_requires_all_provers_and_hashes
    (required : List ProverId) (report : VerificationReport)
    (hClean : VerifiedClean required report) :
    report.manifestIntact = true ∧
    report.strideGapsCount = 0 ∧
    (∀ p : ProverId, p ∈ required →
      ∃ r : ProverCheckRecord, r ∈ report.records ∧
        r.prover = p ∧
        r.verdict = .Proved ∧
        r.expectedSha256 = r.actualSha256 ∧
        r.escapeCount = 0 ∧
        r.symlinkOrIoError = false) ∧
    (emitSignal required report).kind = .WatcherHeartbeat ∧
    (emitSignal required report).severity = .Info ∧
    (emitSignal required report).killLevelFloor = .Normal ∧
    (emitSignal required report).manifestVerified = true ∧
    (emitSignal required report).allowContainmentClean = true := by
  have hNoTamp := verifiedClean_implies_no_tamperOrFailure hClean
  have hBool := (isVerifiedCleanBool_iff required report).mpr hClean
  rcases hClean with ⟨hMan, hGaps, hReq, _⟩
  refine ⟨hMan, hGaps, hReq, ?_, ?_, ?_, ?_, ?_⟩ <;>
    simp [emitSignal, hNoTamp, hBool]

/-- Master Theorem 2: Any missing required prover, non-clean record (`NotProvisioned`,
    `ManifestVerified`, `FailedTampered`, digest mismatch, escape > 0, symlink/IO error),
    broken manifest, or unresolved STRIDE gap falsifies `VerifiedClean` and forces
    `emitSignal` to fail closed (`Critical`, `Quarantine`, `manifestVerified = false`,
    `allowContainmentClean = false`). -/
theorem missing_or_tampered_forces_fail_closed
    (required : List ProverId) (report : VerificationReport)
    (hFail :
      report.manifestIntact = false ∨
      report.strideGapsCount > 0 ∨
      (∃ p : ProverId, p ∈ required ∧
        ∀ r : ProverCheckRecord, r ∈ report.records → r.prover = p → ¬ recordCleanProp r) ∨
      (∃ r : ProverCheckRecord, r ∈ report.records ∧ ¬ recordCleanProp r)) :
    ¬ VerifiedClean required report ∧
    (emitSignal required report).severity = .Critical ∧
    (emitSignal required report).killLevelFloor = .Quarantine ∧
    (emitSignal required report).manifestVerified = false ∧
    (emitSignal required report).allowContainmentClean = false := by
  have hNotClean : ¬ VerifiedClean required report := by
    intro hClean
    rcases hClean with ⟨hMan, hGaps, hReq, hAll⟩
    rcases hFail with hManF | hGapsPos | ⟨p, hpReq, hpBad⟩ | ⟨r, hrMem, hrBad⟩
    · rw [hMan] at hManF; cases hManF
    · omega
    · rcases hReq p hpReq with ⟨r, hrMem, hProver, hRC⟩
      exact hpBad r hrMem hProver hRC
    · exact hrBad (hAll r hrMem)
  have hBoolFalse : isVerifiedCleanBool required report = false := by
    apply Bool.eq_false_iff.mpr
    intro hTrue
    exact hNotClean ((isVerifiedCleanBool_iff required report).mp hTrue)
  refine ⟨hNotClean, ?_, ?_, ?_, ?_⟩ <;>
  · unfold emitSignal
    by_cases hT : hasTamperOrFailure report = true
    · simp [hT]
    · simp [hT, hBoolFalse]

/-- Master Theorem 3: Any manifest tamper, unresolved STRIDE gap, or record-level tamper/failure
    (`FailedTampered`, SHA-256 mismatch, escape count > 0, symlink/IO error) emits
    `SignalKind.IntegrityTamper` with `Critical` severity and `KillLevel.Quarantine`. -/
theorem tamper_emits_critical_quarantine
    (required : List ProverId) (report : VerificationReport)
    (hTamper :
      report.manifestIntact = false ∨
      report.strideGapsCount > 0 ∨
      ∃ r : ProverCheckRecord, r ∈ report.records ∧ recordHasTamperProp r) :
    ¬ VerifiedClean required report ∧
    (emitSignal required report).kind = .IntegrityTamper ∧
    (emitSignal required report).severity = .Critical ∧
    (emitSignal required report).killLevelFloor = .Quarantine ∧
    (emitSignal required report).manifestVerified = false ∧
    (emitSignal required report).allowContainmentClean = false := by
  have hTampBool : hasTamperOrFailure report = true := by
    unfold hasTamperOrFailure
    simp only [Bool.or_eq_true, Bool.not_eq_true', decide_eq_true_eq, List.any_eq_true]
    rcases hTamper with hManF | hGapsPos | ⟨r, hrMem, hrTamp⟩
    · exact Or.inl (Or.inl hManF)
    · exact Or.inl (Or.inr hGapsPos)
    · exact Or.inr ⟨r, hrMem, (recordHasTamper_iff r).mpr hrTamp⟩
  have hNotClean : ¬ VerifiedClean required report := by
    intro hClean
    have hFalse := verifiedClean_implies_no_tamperOrFailure hClean
    rw [hTampBool] at hFalse
    cases hFalse
  refine ⟨hNotClean, ?_, ?_, ?_, ?_, ?_⟩ <;>
    simp [emitSignal, hTampBool]

/-- Master Theorem 4: Multi-prover disjunction is impossible for `VerifiedClean` — even when
    one required prover `pPass` has a clean `Proved` record, any missing or non-clean required
    prover `pFail` invalidates `VerifiedClean` and forces `Critical` / `Quarantine`. -/
theorem multi_prover_disjunction_impossible_for_clean
    (required : List ProverId) (report : VerificationReport)
    (pPass pFail : ProverId)
    (_hpPassReq : pPass ∈ required)
    (hpFailReq : pFail ∈ required)
    (_hpPassClean : ∃ r : ProverCheckRecord, r ∈ report.records ∧ r.prover = pPass ∧ recordCleanProp r)
    (hpFailNotClean : ∀ r : ProverCheckRecord, r ∈ report.records → r.prover = pFail → ¬ recordCleanProp r) :
    ¬ VerifiedClean required report ∧
    (emitSignal required report).severity = .Critical ∧
    (emitSignal required report).killLevelFloor = .Quarantine ∧
    (emitSignal required report).manifestVerified = false ∧
    (emitSignal required report).allowContainmentClean = false :=
  missing_or_tampered_forces_fail_closed required report
    (Or.inr (Or.inr (Or.inl ⟨pFail, hpFailReq, hpFailNotClean⟩)))

/-- Master Theorem 5 (Coupling Lemma): Whenever `AeneasContainment.evaluateStep` returns `.Allow`
    on a containment state gated by `emitSignal required report`, `VerifiedClean required report`
    MUST hold, `emitSignal` must have emitted `WatcherHeartbeat` / `Info` / `Normal`, and the
    gated state has `manifestVerified = true`. -/
theorem clean_containment_step_requires_verified_signals
    (required : List ProverId)
    (report : VerificationReport)
    (base : AgentOctopusFormal.AeneasContainment.ContainmentState)
    (inbound : AgentOctopusFormal.AeneasContainment.InboundSignal)
    (action : AgentOctopusFormal.AeneasContainment.OutboundAction)
    (cost : Nat)
    (hAllow :
      (AgentOctopusFormal.AeneasContainment.evaluateStep
        (applySignalToContainmentState base (emitSignal required report))
        inbound action cost).2 = .Allow) :
    VerifiedClean required report ∧
    (emitSignal required report).kind = .WatcherHeartbeat ∧
    (emitSignal required report).severity = .Info ∧
    (emitSignal required report).killLevelFloor = .Normal ∧
    (emitSignal required report).manifestVerified = true ∧
    (applySignalToContainmentState base (emitSignal required report)).manifestVerified = true := by
  have hClean : VerifiedClean required report := by
    by_cases hC : VerifiedClean required report
    · exact hC
    · have hFail := missing_or_tampered_forces_fail_closed required report ?_
      · have hManFalse : (applySignalToContainmentState base (emitSignal required report)).manifestVerified = false := by
          simp [applySignalToContainmentState, hFail.2.2.2.1]
        have hAbs := (AgentOctopusFormal.AeneasContainment.fail_closed_absorbing
          (applySignalToContainmentState base (emitSignal required report)) inbound action cost).1
          (Or.inr hManFalse)
        rw [hAbs.2.1] at hAllow
        cases hAllow
      · have hBoolFalse : isVerifiedCleanBool required report = false := by
          apply Bool.eq_false_iff.mpr
          intro hTrue
          exact hC ((isVerifiedCleanBool_iff required report).mp hTrue)
        unfold isVerifiedCleanBool at hBoolFalse
        simp only [Bool.and_eq_false_iff, Bool.and_eq_true, decide_eq_false_iff_not,
          decide_eq_true_eq, List.all_eq_false, List.any_eq_true, not_exists, not_and,
          recordIsClean_iff] at hBoolFalse
        rcases hBoolFalse with ((hManF | hGapsPos) | ⟨p, hpReq, hpBad⟩) | ⟨r, hrMem, hrBad⟩
        · exact Or.inl hManF
        · exact Or.inr (Or.inl (Nat.pos_of_ne_zero hGapsPos))
        · exact Or.inr (Or.inr (Or.inl ⟨p, hpReq, fun r hrMem hProv hRC => hpBad r hrMem hProv hRC⟩))
        · exact Or.inr (Or.inr (Or.inr ⟨r, hrMem, hrBad⟩))
  have hSig := verified_clean_requires_all_provers_and_hashes required report hClean
  have hGatedMan : (applySignalToContainmentState base (emitSignal required report)).manifestVerified = true := by
    by_cases hBaseMan : base.manifestVerified = true
    · simp [applySignalToContainmentState, hBaseMan, hSig.2.2.2.2.2.2.1]
    · have hBaseManF : base.manifestVerified = false := Bool.eq_false_iff.mpr hBaseMan
      have hGatedManF : (applySignalToContainmentState base (emitSignal required report)).manifestVerified = false := by
        simp [applySignalToContainmentState, hBaseManF]
      have hAbs := (AgentOctopusFormal.AeneasContainment.fail_closed_absorbing
        (applySignalToContainmentState base (emitSignal required report)) inbound action cost).1
        (Or.inr hGatedManF)
      rw [hAbs.2.1] at hAllow
      cases hAllow
  exact ⟨hClean, hSig.2.2.2.1, hSig.2.2.2.2.1, hSig.2.2.2.2.2.1, hSig.2.2.2.2.2.2.1, hGatedMan⟩

/-- Companion Coupling Theorem: Any unverified or tampered report forces `AeneasContainment`
    into absorbing `.Quarantine` (even on `SafeInspect`). -/
theorem unverified_signals_force_aeneas_quarantine
    (required : List ProverId)
    (report : VerificationReport)
    (base : AgentOctopusFormal.AeneasContainment.ContainmentState)
    (inbound : AgentOctopusFormal.AeneasContainment.InboundSignal)
    (action : AgentOctopusFormal.AeneasContainment.OutboundAction)
    (cost : Nat)
    (hNotClean : ¬ VerifiedClean required report) :
    let gated := applySignalToContainmentState base (emitSignal required report)
    (AgentOctopusFormal.AeneasContainment.evaluateStep gated inbound action cost).1.killLevel = .Quarantine ∧
    (AgentOctopusFormal.AeneasContainment.evaluateStep gated inbound action cost).2 = .Quarantine ∧
    (AgentOctopusFormal.AeneasContainment.evaluateStep
      (AgentOctopusFormal.AeneasContainment.evaluateStep gated inbound action cost).1
      .Clean .SafeInspect 0).2 = .Quarantine := by
  have hBoolFalse : isVerifiedCleanBool required report = false := by
    apply Bool.eq_false_iff.mpr
    intro hTrue
    exact hNotClean ((isVerifiedCleanBool_iff required report).mp hTrue)
  have hEmitManFalse : (emitSignal required report).manifestVerified = false := by
    unfold emitSignal
    by_cases hT : hasTamperOrFailure report = true
    · simp [hT]
    · simp [hT, hBoolFalse]
  have hGatedManFalse :
      (applySignalToContainmentState base (emitSignal required report)).manifestVerified = false := by
    simp [applySignalToContainmentState, hEmitManFalse]
  have hAbs := (AgentOctopusFormal.AeneasContainment.fail_closed_absorbing
    (applySignalToContainmentState base (emitSignal required report)) inbound action cost).1
    (Or.inr hGatedManFalse)
  exact ⟨hAbs.1, hAbs.2.1, hAbs.2.2.2⟩

/-! ### Part 2: 6-Primitive Cross-Prover Attestation Quorum Soundness -/

/-- Canonical 6 containment hot-path primitives verified across all required provers. -/
inductive ContainmentPrimitive : Type where
  | ActionGateHitl
  | KillSwitchLattice
  | EgressClassifier
  | SandboxPath
  | WasmResourceCap
  | MerkleAuditChain
  deriving DecidableEq, Repr, BEq

/-- Full list of all 6 required hot-path primitives. -/
def allSixPrimitives : List ContainmentPrimitive :=
  [ .ActionGateHitl
  , .KillSwitchLattice
  , .EgressClassifier
  , .SandboxPath
  , .WasmResourceCap
  , .MerkleAuditChain ]

/-- Per-prover quorum check record linking a prover record to the primitives it proved. -/
structure ProverQuorumRecord : Type where
  record : ProverCheckRecord
  provedPrimitives : List ContainmentPrimitive
  deriving DecidableEq, Repr

/-- Quorum verification report across all required provers and all 6 primitives. -/
structure QuorumVerificationReport : Type where
  base : VerificationReport
  quorumRecords : List ProverQuorumRecord
  deriving DecidableEq, Repr

def quorumRecordCleanProp (qr : ProverQuorumRecord) : Prop :=
  recordCleanProp qr.record ∧
  (∀ prim : ContainmentPrimitive, prim ∈ allSixPrimitives → prim ∈ qr.provedPrimitives)

def quorumRecordIsClean (qr : ProverQuorumRecord) : Bool :=
  recordIsClean qr.record &&
  allSixPrimitives.all (fun prim => qr.provedPrimitives.any (fun q => decide (q = prim)))

/-- Cross-prover 6-primitive quorum attestation predicate. -/
def all_required_provers_proved
    (required : List ProverId) (qrep : QuorumVerificationReport) : Prop :=
  VerifiedClean required qrep.base ∧
  (∀ p : ProverId, p ∈ required →
    ∃ qr : ProverQuorumRecord, qr ∈ qrep.quorumRecords ∧
      qr.record.prover = p ∧
      quorumRecordCleanProp qr) ∧
  (∀ qr : ProverQuorumRecord, qr ∈ qrep.quorumRecords → recordCleanProp qr.record)

def isAllRequiredProversProvedBool
    (required : List ProverId) (qrep : QuorumVerificationReport) : Bool :=
  isVerifiedCleanBool required qrep.base &&
  required.all (fun p =>
    qrep.quorumRecords.any (fun qr => decide (qr.record.prover = p) && quorumRecordIsClean qr)) &&
  qrep.quorumRecords.all (fun qr => recordIsClean qr.record)

def hasQuorumTamperOrFailure (qrep : QuorumVerificationReport) : Bool :=
  hasTamperOrFailure qrep.base ||
  qrep.quorumRecords.any (fun qr => recordHasTamper qr.record)

/-- Fail-closed signal emitter requiring both `VerifiedClean` and full 6-primitive quorum. -/
def emitQuorumSignal (required : List ProverId) (qrep : QuorumVerificationReport) : EmittedSignal :=
  if hasQuorumTamperOrFailure qrep then
    { kind := .IntegrityTamper
      severity := .Critical
      killLevelFloor := .Quarantine
      manifestVerified := false
      allowContainmentClean := false }
  else if isAllRequiredProversProvedBool required qrep then
    { kind := .WatcherHeartbeat
      severity := .Info
      killLevelFloor := .Normal
      manifestVerified := true
      allowContainmentClean := true }
  else
    { kind := .FailClosedMissingProver
      severity := .Critical
      killLevelFloor := .Quarantine
      manifestVerified := false
      allowContainmentClean := false }

/-- Conjunctive 6-primitive containment safety invariants backed by `AeneasContainment`. -/
def containment_invariants_hold : Prop :=
  (∀ s inb act cost,
    (inb ≠ .Clean ∨ s.breakInDetected = true) →
    (AgentOctopusFormal.AeneasContainment.evaluateStep s inb act cost).1.tainted = true ∧
    (AgentOctopusFormal.AeneasContainment.isMutatingExecEgressOrReplication act = true →
      (AgentOctopusFormal.AeneasContainment.evaluateStep s inb act cost).2 ≠ .Allow)) ∧
  (∀ s ep inb act cost tok ctx,
    ctx.attestationValid = false →
    (AgentOctopusFormal.AeneasContainment.evaluateGatedStep s ep inb act cost tok ctx).2 = .Quarantine) ∧
  (∀ s ep rst,
    (s.killLevel = .Quarantine ∨ s.manifestVerified = false ∨
      rst.approvedByHuman = false ∨ rst.tokenLen < 8 ∨ rst.targetEpoch ≠ ep) →
    AgentOctopusFormal.AeneasContainment.applyHitlWorkReset s ep rst = (s, ep, false)) ∧
  (∀ a b,
    AgentOctopusFormal.AeneasContainment.killLevelRank a ≤
      AgentOctopusFormal.AeneasContainment.killLevelRank b →
    AgentOctopusFormal.AeneasContainment.containmentActionRank
        (AgentOctopusFormal.AeneasContainment.projectContainmentAction a) ≤
      AgentOctopusFormal.AeneasContainment.containmentActionRank
        (AgentOctopusFormal.AeneasContainment.projectContainmentAction b)) ∧
  (∀ slots idx,
    AgentOctopusFormal.AeneasContainment.selectEvictionSlot slots = some idx →
    ∃ s, AgentOctopusFormal.AeneasContainment.listGet? slots idx = some s ∧
      s.active = true ∧ s.level = .Normal ∧ s.quarantined = false) ∧
  (∀ scheme host v4 v6 hasZone port flags,
    hasZone = true →
    AgentOctopusFormal.AeneasContainment.isEgressAllow
      (AgentOctopusFormal.AeneasContainment.classifyEgressTarget
        scheme host v4 v6 hasZone port flags) = false) ∧
  (∀ path reqRel isW,
    (∃ b, b ∈ path ∧ (b < 0x20 ∨ b = 0x7f)) →
    AgentOctopusFormal.AeneasContainment.validateSandboxPath path reqRel isW ≠
      .AllowRelativeConfined) ∧
  (∀ cfg st x,
    st.trapped = true →
    (AgentOctopusFormal.AeneasContainment.wasmConsumeFuel cfg st x).1.trapped = true ∧
    (AgentOctopusFormal.AeneasContainment.wasmConsumeFuel cfg st x).2 = .TrapAlreadyTrapped) ∧
  (∀ head trans,
    (AgentOctopusFormal.AeneasContainment.verifyAndAdvanceAuditChain head trans).2 ≠ .Valid →
    (AgentOctopusFormal.AeneasContainment.verifyAndAdvanceAuditChain head trans).1.compromised = true)

private theorem quorumRecordIsClean_iff (qr : ProverQuorumRecord) :
    quorumRecordIsClean qr = true ↔ quorumRecordCleanProp qr := by
  unfold quorumRecordIsClean quorumRecordCleanProp
  simp only [Bool.and_eq_true, recordIsClean_iff, List.all_eq_true, List.any_eq_true,
    decide_eq_true_eq]
  constructor
  · intro ⟨hRec, hAll⟩
    refine ⟨hRec, fun prim hPrim => ?_⟩
    rcases hAll prim hPrim with ⟨q, hqMem, hqEq⟩
    subst hqEq
    exact hqMem
  · intro ⟨hRec, hAll⟩
    refine ⟨hRec, fun prim hPrim => ⟨prim, hAll prim hPrim, rfl⟩⟩

private theorem isAllRequiredProversProvedBool_iff
    (required : List ProverId) (qrep : QuorumVerificationReport) :
    isAllRequiredProversProvedBool required qrep = true ↔
    all_required_provers_proved required qrep := by
  unfold isAllRequiredProversProvedBool all_required_provers_proved
  simp only [Bool.and_eq_true, isVerifiedCleanBool_iff, List.all_eq_true, List.any_eq_true,
    decide_eq_true_eq, quorumRecordIsClean_iff, recordIsClean_iff, and_assoc]

/-- Master Quorum Soundness Theorem (`all_required_provers_proved_implies_containment_invariants_hold`):
    When all required provers prove all 6 primitives cleanly, `containment_invariants_hold`
    and `emitQuorumSignal` permits `.WatcherHeartbeat` / `.Normal` operation. -/
theorem all_required_provers_proved_implies_containment_invariants_hold
    (required : List ProverId) (qrep : QuorumVerificationReport)
    (hQuorum : all_required_provers_proved required qrep) :
    containment_invariants_hold ∧
    (emitQuorumSignal required qrep).kind = .WatcherHeartbeat ∧
    (emitQuorumSignal required qrep).severity = .Info ∧
    (emitQuorumSignal required qrep).killLevelFloor = .Normal ∧
    (emitQuorumSignal required qrep).manifestVerified = true ∧
    (emitQuorumSignal required qrep).allowContainmentClean = true := by
  have hInv : containment_invariants_hold := by
    refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
    · intro s inb act cost hSig
      have h := AgentOctopusFormal.AeneasContainment.no_break_in s inb act cost hSig
      exact ⟨h.1, h.2.2⟩
    · intro s ep inb act cost tok ctx hAtt
      exact (AgentOctopusFormal.AeneasContainment.gated_step_invalid_attestation_quarantines
        s ep inb act cost tok ctx hAtt).2.2
    · intro s ep rst hBad
      exact (AgentOctopusFormal.AeneasContainment.hitl_work_reset_fail_closed s ep rst).1 hBad
    · intro a b hLe
      exact AgentOctopusFormal.AeneasContainment.project_containment_action_monotonic a b hLe
    · intro slots idx hSome
      exact AgentOctopusFormal.AeneasContainment.select_eviction_slot_safe slots idx hSome
    · intro scheme host v4 v6 hasZone port flags hZone
      exact (AgentOctopusFormal.AeneasContainment.classify_egress_target_fail_closed
        scheme host v4 v6 hasZone port flags).1 hZone
    · intro path reqRel isW hCtrl
      exact (AgentOctopusFormal.AeneasContainment.validate_sandbox_path_blocks_escapes
        path reqRel isW).2.2.1 hCtrl
    · intro cfg st x hTrap
      have h := (AgentOctopusFormal.AeneasContainment.wasm_resource_caps_and_absorbing_trap cfg st x).1 hTrap
      exact ⟨h.1, h.2.1⟩
    · intro head trans hNotV
      exact (AgentOctopusFormal.AeneasContainment.audit_chain_monotonic_and_tamper_latching head trans).2.2 hNotV
  have hNoTamp : hasQuorumTamperOrFailure qrep = false := by
    unfold hasQuorumTamperOrFailure
    have hBaseNoTamp := verifiedClean_implies_no_tamperOrFailure hQuorum.1
    simp only [hBaseNoTamp, Bool.false_or]
    apply Bool.eq_false_iff.mpr
    intro hAny
    rw [List.any_eq_true] at hAny
    rcases hAny with ⟨qr, hMem, hTamp⟩
    have hF := clean_implies_no_tamper (hQuorum.2.2 qr hMem)
    rw [hF] at hTamp
    cases hTamp
  have hBool : isAllRequiredProversProvedBool required qrep = true :=
    (isAllRequiredProversProvedBool_iff required qrep).mpr hQuorum
  refine ⟨hInv, ?_, ?_, ?_, ?_, ?_⟩ <;>
    simp [emitQuorumSignal, hNoTamp, hBool]

/-- Fail-Closed Quorum Theorem: if any required prover is missing any of the 6 primitives
    or if the quorum report is not proved, `emitQuorumSignal` fails closed (`Critical`,
    `Quarantine`, `manifestVerified = false`, `allowContainmentClean = false`). -/
theorem quorum_missing_primitive_forces_fail_closed
    (required : List ProverId) (qrep : QuorumVerificationReport)
    (hNotQuorum : ¬ all_required_provers_proved required qrep) :
    (emitQuorumSignal required qrep).severity = .Critical ∧
    (emitQuorumSignal required qrep).killLevelFloor = .Quarantine ∧
    (emitQuorumSignal required qrep).manifestVerified = false ∧
    (emitQuorumSignal required qrep).allowContainmentClean = false := by
  have hBoolFalse : isAllRequiredProversProvedBool required qrep = false := by
    apply Bool.eq_false_iff.mpr
    intro hTrue
    exact hNotQuorum ((isAllRequiredProversProvedBool_iff required qrep).mp hTrue)
  refine ⟨?_, ?_, ?_, ?_⟩ <;>
  · unfold emitQuorumSignal
    by_cases hT : hasQuorumTamperOrFailure qrep = true
    · simp [hT]
    · simp [hT, hBoolFalse]

end AgentOctopusFormal.NoBreakInNoBreakOutSignals
