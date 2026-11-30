import AgentOctopusFormal.CoreTypes

namespace AgentOctopusFormal

/-!
# R7 Pre-Spawn `<2ms` REA Binary Gate & R8 Pure-Rust `UnifiedSecurityShield`

Formalizes 1-to-1 with:
- `src/security/rea_binary_gate.rs` (12 bounded-I/O scan constants, 10-variant `BinaryFormat`,
  total bounds-checked `ByteCursor`, fail-closed pre-spawn exit code `2` gate)
- `src/security/latent_shield.rs` (14 model & CycloneDX SBOM bound constants, explicit IEEE-754
  non-finite `NaN`/`±Inf` fail-closed handling, strictly monotonic tighten-only composition with
  zero `rl_defense` allow/deny authority)
-/

/-! ### Part 1: R7 Pre-Spawn REA Binary Gate (`src/security/rea_binary_gate.rs`) -/

def REA_HEADER_WINDOW_BYTES : Nat := 65_536
def REA_MAX_SECTION_ENTROPY_BYTES : Nat := 262_144
def REA_MAX_TOTAL_EXEC_SCAN_BYTES : Nat := 524_288
def REA_MIN_SECTION_SCAN_SLICE : Nat := 32_768
def REA_MAX_PE_SECTIONS : Nat := 512
def REA_MAX_PE_LFANEW_BYTES : Nat := 16_777_216
def REA_MAX_STUB_DETAILS : Nat := 32
def REA_MAX_ELF_PHDRS : Nat := 64
def REA_MAX_ELF_SHDRS : Nat := 128
def REA_MAX_MACHO_CMDS : Nat := 256
def REA_MAX_MACHO_FAT_ARCHS : Nat := 16
def REA_CACHE_CAPACITY_LIMIT : Nat := 256

def REA_EXIT_CODE_ALLOW : Nat := 0
def REA_EXIT_CODE_DENY : Nat := 2

inductive BinaryFormat : Type where
  | Pe32
  | Pe64
  | Elf32
  | Elf64
  | MachO32
  | MachO64
  | MachOFat
  | Wasm
  | ScriptShebang
  | Unknown
  deriving DecidableEq, Repr

instance : BEq BinaryFormat where
  beq a b := decide (a = b)

instance : LawfulBEq BinaryFormat where
  eq_of_beq h := of_decide_eq_true h
  rfl := decide_eq_true rfl

def BinaryFormat.all : List BinaryFormat :=
  [ .Pe32, .Pe64, .Elf32, .Elf64, .MachO32, .MachO64, .MachOFat, .Wasm, .ScriptShebang, .Unknown ]

def BINARY_FORMAT_COUNT : Nat := 10

theorem binary_format_count : BinaryFormat.all.length = BINARY_FORMAT_COUNT := rfl

/-- Total zero-panic bounds-checked byte cursor mirroring `ByteCursor` in `rea_binary_gate.rs`. -/
structure ByteCursor where
  bytes : List Nat
  deriving DecidableEq, Repr

def ByteCursor.slice (cur : ByteCursor) (offset len : Nat) : Option (List Nat) :=
  if offset + len ≤ cur.bytes.length then
    some ((cur.bytes.drop offset).take len)
  else
    none

def ByteCursor.u8At (cur : ByteCursor) (offset : Nat) : Option Nat :=
  match cur.slice offset 1 with
  | some [b0] => some (b0 % 256)
  | _ => none

def ByteCursor.u16Le (cur : ByteCursor) (offset : Nat) : Option Nat :=
  match cur.slice offset 2 with
  | some [b0, b1] => some ((b0 % 256) + (b1 % 256) * 256)
  | _ => none

def ByteCursor.u32Le (cur : ByteCursor) (offset : Nat) : Option Nat :=
  match cur.slice offset 4 with
  | some [b0, b1, b2, b3] =>
    some ((b0 % 256) + (b1 % 256) * 256 + (b2 % 256) * 65536 + (b3 % 256) * 16777216)
  | _ => none

/-- **Theorem (`byte_cursor_slice_bounds_safe`)**:
    `ByteCursor.slice cur offset len` succeeds with an output slice of exact length `len`
    if and only if `offset + len ≤ cur.bytes.length` (zero out-of-bounds panics or silent
    short-slice truncations). -/
theorem byte_cursor_slice_bounds_safe (cur : ByteCursor) (offset len : Nat) :
    (∃ out, cur.slice offset len = some out ∧ out.length = len) ↔
      offset + len ≤ cur.bytes.length := by
  constructor
  · rintro ⟨out, hSlice, _⟩
    unfold ByteCursor.slice at hSlice
    split at hSlice
    · assumption
    · cases hSlice
  · intro hBound
    refine ⟨(cur.bytes.drop offset).take len, ?_, ?_⟩
    · unfold ByteCursor.slice
      simp [hBound]
    · rw [List.length_take, List.length_drop]
      omega

structure ReaPreSpawnPolicy where
  requireSignedBinaries : Bool := false
  blockWxViolations : Bool := true
  blockPackerMarkers : Bool := true
  blockDirectSyscalls : Bool := true
  blockByovdDrivers : Bool := true
  deriving DecidableEq, Repr

structure BinaryIntegrityVerdictSpec where
  format : BinaryFormat
  hasWxViolation : Bool
  hasPackerMarker : Bool
  directSyscallCount : Nat
  isByovdMatch : Bool
  headerAnomalies : List String
  isAuthenticodeSigned : Bool
  isCodeSigned : Bool
  deriving DecidableEq, Repr

/-- Deterministic pre-spawn REA gate decision returning `0` (allow) or `2` (fail-closed deny). -/
def evaluateReaPreSpawnGate
    (pol : ReaPreSpawnPolicy) (v : BinaryIntegrityVerdictSpec) : Nat :=
  let isSigned := v.isAuthenticodeSigned || v.isCodeSigned
  let deny :=
    (v.format == .Unknown) ||
    (pol.blockWxViolations && v.hasWxViolation) ||
    (pol.blockPackerMarkers && v.hasPackerMarker) ||
    (pol.blockDirectSyscalls && decide (0 < v.directSyscallCount)) ||
    (pol.blockByovdDrivers && v.isByovdMatch) ||
    !v.headerAnomalies.isEmpty ||
    (pol.requireSignedBinaries && !isSigned)
  if deny then REA_EXIT_CODE_DENY else REA_EXIT_CODE_ALLOW

/-- **Theorem (`rea_pre_spawn_gate_fail_closed`)**:
    Under active fail-closed policy flags (`ReaPreSpawnPolicy`), any `W^X` violation, packer
    marker, direct-syscall stub (`directSyscallCount > 0`), BYOVD match, non-empty
    `headerAnomalies`, `BinaryFormat.Unknown`, or missing signature when
    `requireSignedBinaries = true` deterministically blocks execution with exit code `2`
    before process spawn. -/
theorem rea_pre_spawn_gate_fail_closed
    (pol : ReaPreSpawnPolicy) (v : BinaryIntegrityVerdictSpec) :
    (v.format = .Unknown → evaluateReaPreSpawnGate pol v = REA_EXIT_CODE_DENY) ∧
    (pol.blockWxViolations = true → v.hasWxViolation = true →
      evaluateReaPreSpawnGate pol v = REA_EXIT_CODE_DENY) ∧
    (pol.blockPackerMarkers = true → v.hasPackerMarker = true →
      evaluateReaPreSpawnGate pol v = REA_EXIT_CODE_DENY) ∧
    (pol.blockDirectSyscalls = true → v.directSyscallCount > 0 →
      evaluateReaPreSpawnGate pol v = REA_EXIT_CODE_DENY) ∧
    (pol.blockByovdDrivers = true → v.isByovdMatch = true →
      evaluateReaPreSpawnGate pol v = REA_EXIT_CODE_DENY) ∧
    (v.headerAnomalies ≠ [] →
      evaluateReaPreSpawnGate pol v = REA_EXIT_CODE_DENY) ∧
    (pol.requireSignedBinaries = true →
      v.isAuthenticodeSigned = false → v.isCodeSigned = false →
      evaluateReaPreSpawnGate pol v = REA_EXIT_CODE_DENY) := by
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · intro hUnk; simp [evaluateReaPreSpawnGate, hUnk]
  · intro hP hV; simp [evaluateReaPreSpawnGate, hP, hV]
  · intro hP hV; simp [evaluateReaPreSpawnGate, hP, hV]
  · intro hP hPos
    have hGt : decide (0 < v.directSyscallCount) = true := decide_eq_true hPos
    simp [evaluateReaPreSpawnGate, hP, hGt]
  · intro hP hV; simp [evaluateReaPreSpawnGate, hP, hV]
  · intro hNe
    have hNotEmp : v.headerAnomalies.isEmpty = false := by
      cases hL : v.headerAnomalies with
      | nil => exact absurd hL hNe
      | cons _ _ => rfl
    simp [evaluateReaPreSpawnGate, hNotEmp]
  · intro hReq hA hC; simp [evaluateReaPreSpawnGate, hReq, hA, hC]

/-! ### Part 2: R8 Pure-Rust `UnifiedSecurityShield` (`src/security/latent_shield.rs`) -/

def SBOM_OBS_DIM : Nat := 6
def SBOM_ACTION_DIM : Nat := 3
def RUNTIME_OBS_DIM : Nat := 6
def RUNTIME_ACTION_DIM : Nat := 3
def DEFAULT_LATENT_DIM : Nat := 4
def MAX_MODEL_DIM : Nat := 256

def MAX_SBOM_JSON_BYTES : Nat := 4_194_304
def MAX_SBOM_COMPONENTS : Nat := 4096
def MAX_SBOM_DEPENDENCIES : Nat := 8192
def MAX_SBOM_EDGES : Nat := 32_768
def MAX_SBOM_LICENSES_PER_COMPONENT : Nat := 32
def MAX_SBOM_PROPERTIES_PER_COMPONENT : Nat := 64
def MAX_SBOM_STRING_LEN : Nat := 4096
def MAX_WEIGHTS_JSON_BYTES : Nat := 2_097_152

/-- Explicit IEEE-754 floating-point value domain including non-finite `NaN`, `+Inf`, `-Inf`. -/
inductive FloatVal : Type where
  | finite (scaledMilli : Int)
  | nan
  | posInf
  | negInf
  deriving DecidableEq, Repr, BEq

def FloatVal.isFinite : FloatVal → Bool
  | .finite _ => true
  | .nan => false
  | .posInf => false
  | .negInf => false

structure SbomBoundsInput where
  jsonBytes : Nat
  componentCount : Nat
  dependencyCount : Nat
  edgeCount : Nat
  maxLicensesOnComponent : Nat
  maxPropertiesOnComponent : Nat
  maxStringLen : Nat
  hasSymlinkOrNul : Bool
  deriving DecidableEq, Repr

def sbomBoundsValid (b : SbomBoundsInput) : Bool :=
  !b.hasSymlinkOrNul &&
  decide (b.jsonBytes ≤ MAX_SBOM_JSON_BYTES) &&
  decide (b.componentCount ≤ MAX_SBOM_COMPONENTS) &&
  decide (b.dependencyCount ≤ MAX_SBOM_DEPENDENCIES) &&
  decide (b.edgeCount ≤ MAX_SBOM_EDGES) &&
  decide (b.maxLicensesOnComponent ≤ MAX_SBOM_LICENSES_PER_COMPONENT) &&
  decide (b.maxPropertiesOnComponent ≤ MAX_SBOM_PROPERTIES_PER_COMPONENT) &&
  decide (b.maxStringLen ≤ MAX_SBOM_STRING_LEN)

structure LatentShieldEvalInput where
  obsVals : List FloatVal
  expectedObsDim : Nat
  weightsVals : List FloatVal
  weightsJsonBytes : Nat
  threshold : FloatVal
  surpriseScore : FloatVal
  sbomBounds : Option SbomBoundsInput
  deriving DecidableEq, Repr

/-- Fail-closed pure-Rust `UnifiedSecurityShield` evaluation (`latent_shield.rs`).
    Returns `blockExecution = true` on any non-finite value, dimension mismatch, weight cap
    overflow, SBOM bound overflow, or surprise score exceeding threshold. -/
def evaluateLatentShieldBlock (inp : LatentShieldEvalInput) : Bool :=
  let dimsOk :=
    decide (inp.obsVals.length = inp.expectedObsDim) &&
    decide (inp.expectedObsDim ≤ MAX_MODEL_DIM) &&
    decide (inp.weightsJsonBytes ≤ MAX_WEIGHTS_JSON_BYTES)
  let finiteOk :=
    inp.obsVals.all FloatVal.isFinite &&
    inp.weightsVals.all FloatVal.isFinite &&
    inp.threshold.isFinite &&
    inp.surpriseScore.isFinite
  let sbomOk := match inp.sbomBounds with
    | none => true
    | some sb => sbomBoundsValid sb
  if !dimsOk || !finiteOk || !sbomOk then
    true
  else
    match inp.surpriseScore, inp.threshold with
    | .finite sc, .finite th =>
      let effTh : Int := if th ≥ 0 then th else 0
      decide (sc > effTh)
    | _, _ => true

/-- Strictly monotonic tighten-only composition of deterministic security gates (`detAllow`)
    with the R8 `UnifiedSecurityShield` (`shieldBlock`). The optional offline `rl_defense`
    advisory signal (`rlAdvisory`) has ZERO allow/deny authority. -/
def composeWithDeterministicGates
    (detAllow : Bool) (shieldBlock : Bool) (_rlAdvisory : Bool) : Bool :=
  detAllow && !shieldBlock

/-- **Theorem (`latent_shield_strict_tighten_only`)**:
    1. If deterministic gates deny (`detAllow = false`), the composed verdict is ALWAYS `false`.
    2. If the latent shield blocks (`shieldBlock = true`), the composed verdict is ALWAYS `false`.
    3. `composeWithDeterministicGates` is mathematically invariant to `rlAdvisory` (`rl_defense`
       can never authorize or override any execution decision). -/
theorem latent_shield_strict_tighten_only
    (detAllow shieldBlock rl1 rl2 : Bool) :
    (detAllow = false → composeWithDeterministicGates detAllow shieldBlock rl1 = false) ∧
    (shieldBlock = true → composeWithDeterministicGates detAllow shieldBlock rl1 = false) ∧
    (composeWithDeterministicGates detAllow shieldBlock rl1 =
     composeWithDeterministicGates detAllow shieldBlock rl2) := by
  refine ⟨?_, ?_, rfl⟩
  · intro hD; simp [composeWithDeterministicGates, hD]
  · intro hS; simp [composeWithDeterministicGates, hS]

private theorem list_all_false_of_mem_false {α : Type} (p : α → Bool) :
    ∀ {xs : List α} {x : α}, x ∈ xs → p x = false → xs.all p = false
  | [], _, hx, _ => by cases hx
  | a :: as, x, hx, hpx => by
    rw [List.all_cons]
    cases hx with
    | head => simp [hpx]
    | tail _ hm => simp [list_all_false_of_mem_false p hm hpx]

/-- **Theorem (`latent_shield_fail_closed_non_finite_and_bounds`)**:
    Any non-finite (`nan`/`posInf`/`negInf`) observation, weight, threshold, or surprise score,
    observation dimension mismatch, weights size overflow, or SBOM safety-bound/symlink violation
    unconditionally yields `evaluateLatentShieldBlock inp = true` (block execution). -/
theorem latent_shield_fail_closed_non_finite_and_bounds (inp : LatentShieldEvalInput) :
    ((∃ x ∈ inp.obsVals, x.isFinite = false) → evaluateLatentShieldBlock inp = true) ∧
    ((∃ w ∈ inp.weightsVals, w.isFinite = false) → evaluateLatentShieldBlock inp = true) ∧
    (inp.threshold.isFinite = false → evaluateLatentShieldBlock inp = true) ∧
    (inp.surpriseScore.isFinite = false → evaluateLatentShieldBlock inp = true) ∧
    (inp.obsVals.length ≠ inp.expectedObsDim → evaluateLatentShieldBlock inp = true) ∧
    (inp.weightsJsonBytes > MAX_WEIGHTS_JSON_BYTES → evaluateLatentShieldBlock inp = true) ∧
    (∀ sb, inp.sbomBounds = some sb → sbomBoundsValid sb = false →
      evaluateLatentShieldBlock inp = true) := by
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · rintro ⟨x, hx, hNf⟩
    have hAllF : inp.obsVals.all FloatVal.isFinite = false := list_all_false_of_mem_false _ hx hNf
    simp [evaluateLatentShieldBlock, hAllF]
  · rintro ⟨w, hw, hNf⟩
    have hAllF : inp.weightsVals.all FloatVal.isFinite = false := list_all_false_of_mem_false _ hw hNf
    simp [evaluateLatentShieldBlock, hAllF]
  · intro hNf; simp [evaluateLatentShieldBlock, hNf]
  · intro hNf; simp [evaluateLatentShieldBlock, hNf]
  · intro hNe
    have hF : decide (inp.obsVals.length = inp.expectedObsDim) = false := decide_eq_false hNe
    simp [evaluateLatentShieldBlock, hF]
  · intro hOver
    have hF : decide (inp.weightsJsonBytes ≤ MAX_WEIGHTS_JSON_BYTES) = false :=
      decide_eq_false (Nat.not_le_of_gt hOver)
    simp [evaluateLatentShieldBlock, hF]
  · intro sb hEq hBad
    simp [evaluateLatentShieldBlock, hEq, hBad]

/-! ### Non-Vacuity Witnesses (`rfl` / `decide`) -/

section NonVacuityWitnesses

example :
    ByteCursor.u16Le ⟨[0x4d, 0x5a, 0x90]⟩ 0 = some 0x5a4d ∧
    ByteCursor.u32Le ⟨[0x4d, 0x5a]⟩ 0 = none := by
  decide

example :
    evaluateLatentShieldBlock
      { obsVals := [.finite 100, .nan, .finite 0, .finite 0, .finite 0, .finite 0]
      , expectedObsDim := RUNTIME_OBS_DIM
      , weightsVals := [.finite 10]
      , weightsJsonBytes := 1024
      , threshold := .finite 500
      , surpriseScore := .finite 100
      , sbomBounds := none } = true := by
  rfl

end NonVacuityWitnesses

end AgentOctopusFormal
