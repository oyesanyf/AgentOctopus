import AgentOctopusFormal.CoreTypes

namespace AgentOctopusFormal

/-!
# Tier-1 Wasmtime Capability Sandbox Formalization

Faithfully mirrors 1-to-1 `src/security/wasm_tier1.rs`:
- Zero ambient authority import whitelist (`"octopus_wasi"` only; `wasi_snapshot_preview1` rejected)
- `WasmSandboxLimits` (`2_000_000` fuel, `64 KiB..=64 MiB` linear memory, `4_096` table cap,
  `1 MiB` output cap, `MAX_VIRTUAL_MESH_STREAMS = 16`, `allow_scratch_write = false` default)
- Error codes (`WASI_ERR_ACCESS_DENIED = -5`, `WASI_ERR_FAULT = -14`, `WASI_ERR_IO = -29`)
- Deterministic fuel metering, `<1ms` epoch interruption & out-of-band `KillSwitch` trapping
- Zero-secret linear memory invariant (`linear_memory_zero_secret_verified`)
-/

def WASI_ERR_ACCESS_DENIED : Int := -5
def WASI_ERR_FAULT : Int := -14
def WASI_ERR_IO : Int := -29

def MAX_VIRTUAL_MESH_STREAMS : Nat := 16
def DEFAULT_WASM_FUEL_BUDGET : Nat := 2_000_000
def MIN_WASM_LINEAR_MEMORY_BYTES : Nat := 65_536       -- 64 KiB
def MAX_WASM_LINEAR_MEMORY_BYTES : Nat := 67_108_864   -- 64 MiB
def DEFAULT_WASM_MAX_TABLE_ELEMENTS : Nat := 4_096
def DEFAULT_WASM_MAX_OUTPUT_BYTES : Nat := 1_048_576   -- 1 MiB
def ALLOWED_WASM_HOST_MODULE : String := "octopus_wasi"

def ALLOWED_OCTOPUS_WASI_FUNCTIONS : List String :=
  [ "scratch_read"
  , "scratch_write"
  , "emit_output"
  , "mesh_call"
  , "mesh_stream_open"
  , "mesh_stream_write"
  , "mesh_stream_read"
  , "mesh_stream_close"
  ]

def clampWasmLinearMemoryBytes (requested : Nat) : Nat :=
  if requested < MIN_WASM_LINEAR_MEMORY_BYTES then MIN_WASM_LINEAR_MEMORY_BYTES
  else if requested > MAX_WASM_LINEAR_MEMORY_BYTES then MAX_WASM_LINEAR_MEMORY_BYTES
  else requested

theorem clampWasmLinearMemoryBytes_bounds (requested : Nat) :
    MIN_WASM_LINEAR_MEMORY_BYTES ≤ clampWasmLinearMemoryBytes requested ∧
    clampWasmLinearMemoryBytes requested ≤ MAX_WASM_LINEAR_MEMORY_BYTES := by
  unfold clampWasmLinearMemoryBytes MIN_WASM_LINEAR_MEMORY_BYTES MAX_WASM_LINEAR_MEMORY_BYTES
  by_cases hLow : requested < 65_536
  · simp only [eq_true hLow, ite_true]; decide
  · simp only [eq_false hLow, ite_false]
    by_cases hHigh : requested > 67_108_864
    · simp only [eq_true hHigh, ite_true]; decide
    · simp only [eq_false hHigh, ite_false]; omega

structure WasmImportDecl where
  moduleName : String
  funcName : String
  deriving DecidableEq, Repr, BEq

def isAllowedWasmImport (imp : WasmImportDecl) : Bool :=
  (imp.moduleName == ALLOWED_WASM_HOST_MODULE) &&
  ALLOWED_OCTOPUS_WASI_FUNCTIONS.contains imp.funcName

/-- Models Wasmtime `Linker` instantiation gate: rejects any module importing ambient WASI,
    OS sockets, filesystem, environment, or process functions outside `"octopus_wasi"`. -/
def instantiateWasmModule (imports : List WasmImportDecl) : Except Int Unit :=
  if imports.all isAllowedWasmImport then .ok () else .error WASI_ERR_ACCESS_DENIED

structure WasmSandboxLimits where
  fuelBudget : Nat := DEFAULT_WASM_FUEL_BUDGET
  maxLinearMemoryBytes : Nat := MAX_WASM_LINEAR_MEMORY_BYTES
  maxTableElements : Nat := DEFAULT_WASM_MAX_TABLE_ELEMENTS
  maxOutputBytes : Nat := DEFAULT_WASM_MAX_OUTPUT_BYTES
  allowScratchWrite : Bool := false
  maxMeshCalls : Nat := 100
  maxMeshBytes : Nat := 16 * 1024 * 1024
  deriving DecidableEq, Repr

structure WasmStoreState where
  limits : WasmSandboxLimits
  clampedMaxMemory : Nat
  fuelRemaining : Nat
  linearMemoryBytes : Nat
  tableElements : Nat
  outputBytes : Nat
  activeStreams : Nat
  meshCalls : Nat
  meshBytes : Nat
  epochDeadline : Nat
  currentEpoch : Nat
  killswitchTripped : Bool
  trapped : Bool
  guestMemoryContainsSecret : Bool
  deriving DecidableEq, Repr

def WasmStoreState.init (limits : WasmSandboxLimits) (epochDeadline : Nat := 1) : WasmStoreState :=
  let clampedMem := clampWasmLinearMemoryBytes limits.maxLinearMemoryBytes
  { limits := limits
  , clampedMaxMemory := clampedMem
  , fuelRemaining := limits.fuelBudget
  , linearMemoryBytes := 0
  , tableElements := 0
  , outputBytes := 0
  , activeStreams := 0
  , meshCalls := 0
  , meshBytes := 0
  , epochDeadline := epochDeadline
  , currentEpoch := 0
  , killswitchTripped := false
  , trapped := false
  , guestMemoryContainsSecret := false }

def WasmStoreState.canContinue (st : WasmStoreState) : Bool :=
  !st.trapped && !st.killswitchTripped && decide (st.currentEpoch < st.epochDeadline) && decide (0 < st.fuelRemaining)

def checkGuestLinearBounds (memBytes ptr len : Nat) : Bool :=
  decide (ptr + len ≤ memBytes)

inductive WasmAction : Type where
  | consumeFuel (units : Nat)
  | growMemory (deltaBytes : Nat)
  | growTable (deltaElems : Nat)
  | emitOutput (ptr len : Nat)
  | scratchRead (ptr len : Nat) (confinedOk : Bool)
  | scratchWrite (ptr len : Nat) (confinedOk : Bool)
  | openMeshStream
  | closeMeshStream
  | meshCall (payloadBytes : Nat) (pepAllowed : Bool)
  | incrementEpoch
  | tripKillswitch
  deriving DecidableEq, Repr

/-- Deterministic Tier-1 Wasmtime execution step relation enforcing ResourceLimiter, fuel,
    epoch interruption, KillSwitch, `open_confined` gating, and zero-secret linear memory. -/
def stepWasmStore (st : WasmStoreState) (act : WasmAction) : WasmStoreState × Except Int Unit :=
  match act with
  | .incrementEpoch =>
    let nextEpoch := st.currentEpoch + 1
    let nowTrapped := st.trapped || decide (st.epochDeadline ≤ nextEpoch)
    ({ st with currentEpoch := nextEpoch, trapped := nowTrapped }, .ok ())
  | .tripKillswitch =>
    ({ st with killswitchTripped := true, trapped := true }, .ok ())
  | .consumeFuel units =>
    if !st.canContinue then
      ({ st with trapped := true }, .error WASI_ERR_ACCESS_DENIED)
    else if units > st.fuelRemaining then
      ({ st with fuelRemaining := 0, trapped := true }, .error WASI_ERR_ACCESS_DENIED)
    else
      let rem := st.fuelRemaining - units
      ({ st with fuelRemaining := rem, trapped := decide (rem = 0) }, .ok ())
  | .growMemory deltaBytes =>
    if !st.canContinue then
      ({ st with trapped := true }, .error WASI_ERR_ACCESS_DENIED)
    else if st.linearMemoryBytes + deltaBytes > st.clampedMaxMemory then
      (st, .error WASI_ERR_FAULT)
    else
      ({ st with linearMemoryBytes := st.linearMemoryBytes + deltaBytes }, .ok ())
  | .growTable deltaElems =>
    if !st.canContinue then
      ({ st with trapped := true }, .error WASI_ERR_ACCESS_DENIED)
    else if st.tableElements + deltaElems > st.limits.maxTableElements then
      (st, .error WASI_ERR_FAULT)
    else
      ({ st with tableElements := st.tableElements + deltaElems }, .ok ())
  | .emitOutput ptr len =>
    if !st.canContinue then
      ({ st with trapped := true }, .error WASI_ERR_ACCESS_DENIED)
    else if !checkGuestLinearBounds st.linearMemoryBytes ptr len then
      (st, .error WASI_ERR_FAULT)
    else if st.outputBytes + len > st.limits.maxOutputBytes then
      (st, .error WASI_ERR_ACCESS_DENIED)
    else
      ({ st with outputBytes := st.outputBytes + len }, .ok ())
  | .scratchRead ptr len confinedOk =>
    if !st.canContinue then
      ({ st with trapped := true }, .error WASI_ERR_ACCESS_DENIED)
    else if !checkGuestLinearBounds st.linearMemoryBytes ptr len then
      (st, .error WASI_ERR_FAULT)
    else if !confinedOk then
      (st, .error WASI_ERR_ACCESS_DENIED)
    else
      (st, .ok ())
  | .scratchWrite ptr len confinedOk =>
    if !st.canContinue then
      ({ st with trapped := true }, .error WASI_ERR_ACCESS_DENIED)
    else if !st.limits.allowScratchWrite then
      (st, .error WASI_ERR_ACCESS_DENIED)
    else if !checkGuestLinearBounds st.linearMemoryBytes ptr len then
      (st, .error WASI_ERR_FAULT)
    else if !confinedOk then
      (st, .error WASI_ERR_ACCESS_DENIED)
    else
      (st, .ok ())
  | .openMeshStream =>
    if !st.canContinue then
      ({ st with trapped := true }, .error WASI_ERR_ACCESS_DENIED)
    else if st.activeStreams ≥ MAX_VIRTUAL_MESH_STREAMS then
      (st, .error WASI_ERR_ACCESS_DENIED)
    else
      ({ st with activeStreams := st.activeStreams + 1 }, .ok ())
  | .closeMeshStream =>
    if !st.canContinue then
      ({ st with trapped := true }, .error WASI_ERR_ACCESS_DENIED)
    else
      ({ st with activeStreams := st.activeStreams - 1 }, .ok ())
  | .meshCall payloadBytes pepAllowed =>
    if !st.canContinue then
      ({ st with trapped := true }, .error WASI_ERR_ACCESS_DENIED)
    else if !pepAllowed then
      (st, .error WASI_ERR_ACCESS_DENIED)
    else if st.meshCalls + 1 > st.limits.maxMeshCalls ||
            st.meshBytes + payloadBytes > st.limits.maxMeshBytes then
      (st, .error WASI_ERR_ACCESS_DENIED)
    else
      -- Host PEP injects credentials outside Wasm linear memory; guest memory never holds secrets.
      ({ st with meshCalls := st.meshCalls + 1, meshBytes := st.meshBytes + payloadBytes }, .ok ())

inductive WasmReachable (limits : WasmSandboxLimits) (epochDeadline : Nat) : WasmStoreState → Prop where
  | init : WasmReachable limits epochDeadline (WasmStoreState.init limits epochDeadline)
  | step {st : WasmStoreState} (act : WasmAction) :
      WasmReachable limits epochDeadline st →
      WasmReachable limits epochDeadline (stepWasmStore st act).1

private theorem wasm_list_all_eq_true {α : Type} (p : α → Bool) :
    ∀ (xs : List α), xs.all p = true → ∀ x ∈ xs, p x = true
  | [], _ => fun _ hx => by cases hx
  | a :: as, h => by
    cases hpa : p a
    · rw [List.all_cons, hpa, Bool.false_and] at h; cases h
    · rw [List.all_cons, hpa, Bool.true_and] at h
      intro x hx
      cases hx with
      | head => exact hpa
      | tail _ hm => exact wasm_list_all_eq_true p as h x hm

/-- **Theorem (`wasm_zero_ambient_authority`)**:
    1. Any Wasm module passing instantiation imports ONLY approved functions from `"octopus_wasi"`.
    2. Any module attempting to import from `wasi_snapshot_preview1` (or any non-`"octopus_wasi"`
       module) fails instantiation with `WASI_ERR_ACCESS_DENIED` (`-5`). -/
theorem wasm_zero_ambient_authority (imports : List WasmImportDecl) :
    (instantiateWasmModule imports = .ok () →
      ∀ imp ∈ imports, imp.moduleName = ALLOWED_WASM_HOST_MODULE ∧
        imp.funcName ∈ ALLOWED_OCTOPUS_WASI_FUNCTIONS) ∧
    ((∃ imp ∈ imports, imp.moduleName ≠ ALLOWED_WASM_HOST_MODULE) →
      instantiateWasmModule imports = .error WASI_ERR_ACCESS_DENIED) := by
  refine ⟨?_, ?_⟩
  · intro hOk imp hMem
    unfold instantiateWasmModule at hOk
    by_cases hAll : imports.all isAllowedWasmImport = true
    · have hImp := wasm_list_all_eq_true isAllowedWasmImport imports hAll imp hMem
      unfold isAllowedWasmImport at hImp
      rw [Bool.and_eq_true, beq_iff_eq] at hImp
      exact ⟨hImp.1, List.mem_of_elem_eq_true hImp.2⟩
    · simp only [eq_false hAll, ite_false] at hOk; cases hOk
  · rintro ⟨imp, hMem, hNe⟩
    unfold instantiateWasmModule
    have hAllFalse : imports.all isAllowedWasmImport = false := by
      cases hAll : imports.all isAllowedWasmImport with
      | false => rfl
      | true =>
        have hImp := wasm_list_all_eq_true isAllowedWasmImport imports hAll imp hMem
        unfold isAllowedWasmImport at hImp
        rw [Bool.and_eq_true, beq_iff_eq] at hImp
        exact absurd hImp.1 hNe
    simp [hAllFalse]

/-- **Theorem (`wasm_resource_bounds_invariant`)**:
    Every reachable Tier-1 Wasmtime store strictly enforces:
    - `linearMemoryBytes ≤ clampedMaxMemory ≤ MAX_WASM_LINEAR_MEMORY_BYTES` (`64 MiB`),
    - `tableElements ≤ limits.maxTableElements`,
    - `outputBytes ≤ limits.maxOutputBytes`,
    - `activeStreams ≤ MAX_VIRTUAL_MESH_STREAMS` (`16`),
    - `fuelRemaining ≤ limits.fuelBudget`,
    - `meshCalls ≤ limits.maxMeshCalls` and `meshBytes ≤ limits.maxMeshBytes`,
    - `guestMemoryContainsSecret = false` (zero credentials/JWTs in Wasm linear memory). -/
theorem wasm_resource_bounds_invariant
    (limits : WasmSandboxLimits) (epochDeadline : Nat)
    {st : WasmStoreState} (hReach : WasmReachable limits epochDeadline st) :
    st.limits = limits ∧
    st.clampedMaxMemory = clampWasmLinearMemoryBytes limits.maxLinearMemoryBytes ∧
    st.linearMemoryBytes ≤ st.clampedMaxMemory ∧
    st.clampedMaxMemory ≤ MAX_WASM_LINEAR_MEMORY_BYTES ∧
    st.tableElements ≤ limits.maxTableElements ∧
    st.outputBytes ≤ limits.maxOutputBytes ∧
    st.activeStreams ≤ MAX_VIRTUAL_MESH_STREAMS ∧
    st.fuelRemaining ≤ limits.fuelBudget ∧
    st.meshCalls ≤ limits.maxMeshCalls ∧
    st.meshBytes ≤ limits.maxMeshBytes ∧
    st.guestMemoryContainsSecret = false := by
  induction hReach with
  | init =>
    refine ⟨rfl, rfl, Nat.zero_le _, (clampWasmLinearMemoryBytes_bounds _).2,
      Nat.zero_le _, Nat.zero_le _, Nat.zero_le _, Nat.le_refl _,
      Nat.zero_le _, Nat.zero_le _, rfl⟩
  | @step s act _ ih =>
    rcases ih with ⟨hLim, hClEq, hMem, hMaxMem, hTab, hOut, hStr, hFuel, hCalls, hBytes, hSec⟩
    cases act with
    | incrementEpoch =>
      exact ⟨hLim, hClEq, hMem, hMaxMem, hTab, hOut, hStr, hFuel, hCalls, hBytes, hSec⟩
    | tripKillswitch =>
      exact ⟨hLim, hClEq, hMem, hMaxMem, hTab, hOut, hStr, hFuel, hCalls, hBytes, hSec⟩
    | consumeFuel units =>
      dsimp only [stepWasmStore]
      split
      · exact ⟨hLim, hClEq, hMem, hMaxMem, hTab, hOut, hStr, hFuel, hCalls, hBytes, hSec⟩
      · split
        · exact ⟨hLim, hClEq, hMem, hMaxMem, hTab, hOut, hStr, Nat.zero_le _, hCalls, hBytes, hSec⟩
        · exact ⟨hLim, hClEq, hMem, hMaxMem, hTab, hOut, hStr, Nat.le_trans (Nat.sub_le _ _) hFuel, hCalls, hBytes, hSec⟩
    | growMemory delta =>
      dsimp only [stepWasmStore]
      split
      · exact ⟨hLim, hClEq, hMem, hMaxMem, hTab, hOut, hStr, hFuel, hCalls, hBytes, hSec⟩
      · split
        · exact ⟨hLim, hClEq, hMem, hMaxMem, hTab, hOut, hStr, hFuel, hCalls, hBytes, hSec⟩
        · refine ⟨hLim, hClEq, ?_, hMaxMem, hTab, hOut, hStr, hFuel, hCalls, hBytes, hSec⟩
          dsimp only; omega
    | growTable delta =>
      dsimp only [stepWasmStore]
      split
      · exact ⟨hLim, hClEq, hMem, hMaxMem, hTab, hOut, hStr, hFuel, hCalls, hBytes, hSec⟩
      · split
        · exact ⟨hLim, hClEq, hMem, hMaxMem, hTab, hOut, hStr, hFuel, hCalls, hBytes, hSec⟩
        · refine ⟨hLim, hClEq, hMem, hMaxMem, ?_, hOut, hStr, hFuel, hCalls, hBytes, hSec⟩
          dsimp only; rw [hLim] at *; omega
    | emitOutput ptr len =>
      dsimp only [stepWasmStore]
      split
      · exact ⟨hLim, hClEq, hMem, hMaxMem, hTab, hOut, hStr, hFuel, hCalls, hBytes, hSec⟩
      · split
        · exact ⟨hLim, hClEq, hMem, hMaxMem, hTab, hOut, hStr, hFuel, hCalls, hBytes, hSec⟩
        · split
          · exact ⟨hLim, hClEq, hMem, hMaxMem, hTab, hOut, hStr, hFuel, hCalls, hBytes, hSec⟩
          · refine ⟨hLim, hClEq, hMem, hMaxMem, hTab, ?_, hStr, hFuel, hCalls, hBytes, hSec⟩
            dsimp only; rw [hLim] at *; omega
    | scratchRead ptr len ok =>
      dsimp only [stepWasmStore]
      split
      · exact ⟨hLim, hClEq, hMem, hMaxMem, hTab, hOut, hStr, hFuel, hCalls, hBytes, hSec⟩
      · split
        · exact ⟨hLim, hClEq, hMem, hMaxMem, hTab, hOut, hStr, hFuel, hCalls, hBytes, hSec⟩
        · split <;> exact ⟨hLim, hClEq, hMem, hMaxMem, hTab, hOut, hStr, hFuel, hCalls, hBytes, hSec⟩
    | scratchWrite ptr len ok =>
      dsimp only [stepWasmStore]
      split
      · exact ⟨hLim, hClEq, hMem, hMaxMem, hTab, hOut, hStr, hFuel, hCalls, hBytes, hSec⟩
      · split
        · exact ⟨hLim, hClEq, hMem, hMaxMem, hTab, hOut, hStr, hFuel, hCalls, hBytes, hSec⟩
        · split
          · exact ⟨hLim, hClEq, hMem, hMaxMem, hTab, hOut, hStr, hFuel, hCalls, hBytes, hSec⟩
          · split <;> exact ⟨hLim, hClEq, hMem, hMaxMem, hTab, hOut, hStr, hFuel, hCalls, hBytes, hSec⟩
    | openMeshStream =>
      dsimp only [stepWasmStore]
      split
      · exact ⟨hLim, hClEq, hMem, hMaxMem, hTab, hOut, hStr, hFuel, hCalls, hBytes, hSec⟩
      · split
        · exact ⟨hLim, hClEq, hMem, hMaxMem, hTab, hOut, hStr, hFuel, hCalls, hBytes, hSec⟩
        · refine ⟨hLim, hClEq, hMem, hMaxMem, hTab, hOut, ?_, hFuel, hCalls, hBytes, hSec⟩
          dsimp only; omega
    | closeMeshStream =>
      dsimp only [stepWasmStore]
      split
      · exact ⟨hLim, hClEq, hMem, hMaxMem, hTab, hOut, hStr, hFuel, hCalls, hBytes, hSec⟩
      · exact ⟨hLim, hClEq, hMem, hMaxMem, hTab, hOut, Nat.le_trans (Nat.sub_le _ _) hStr, hFuel, hCalls, hBytes, hSec⟩
    | meshCall payloadBytes pepAllowed =>
      dsimp only [stepWasmStore]
      split
      · exact ⟨hLim, hClEq, hMem, hMaxMem, hTab, hOut, hStr, hFuel, hCalls, hBytes, hSec⟩
      · split
        · exact ⟨hLim, hClEq, hMem, hMaxMem, hTab, hOut, hStr, hFuel, hCalls, hBytes, hSec⟩
        · split
          · exact ⟨hLim, hClEq, hMem, hMaxMem, hTab, hOut, hStr, hFuel, hCalls, hBytes, hSec⟩
          · rename_i hCont hPep hCaps
            simp only [Bool.or_eq_true, decide_eq_true_eq, not_or] at hCaps
            refine ⟨hLim, hClEq, hMem, hMaxMem, hTab, hOut, hStr, hFuel, ?_, ?_, hSec⟩
            · dsimp only; rw [hLim] at *; omega
            · dsimp only; rw [hLim] at *; omega

/-- **Theorem (`wasm_killswitch_and_epoch_trap`)**:
    Whenever `killswitchTripped = true`, `currentEpoch ≥ epochDeadline`, `fuelRemaining = 0`,
    or `trapped = true`, every guest execution or host-pore action deterministically traps and
    returns `WASI_ERR_ACCESS_DENIED` (`-5`). -/
theorem wasm_killswitch_and_epoch_trap
    (st : WasmStoreState) (act : WasmAction)
    (hGuestAct : act ≠ .incrementEpoch ∧ act ≠ .tripKillswitch)
    (hStop : st.killswitchTripped = true ∨ st.epochDeadline ≤ st.currentEpoch ∨
             st.fuelRemaining = 0 ∨ st.trapped = true) :
    (stepWasmStore st act).1.trapped = true ∧
    (stepWasmStore st act).2 = .error WASI_ERR_ACCESS_DENIED := by
  have hCant : st.canContinue = false := by
    unfold WasmStoreState.canContinue
    rcases hStop with hKs | hEp | hFuel | hTrap
    · simp [hKs]
    · have hLt : decide (st.currentEpoch < st.epochDeadline) = false :=
        decide_eq_false (Nat.not_lt_of_ge hEp)
      simp [hLt]
    · simp [hFuel]
    · simp [hTrap]
  cases act with
  | incrementEpoch => exact absurd rfl hGuestAct.1
  | tripKillswitch => exact absurd rfl hGuestAct.2
  | consumeFuel _ => simp [stepWasmStore, hCant]
  | growMemory _ => simp [stepWasmStore, hCant]
  | growTable _ => simp [stepWasmStore, hCant]
  | emitOutput _ _ => simp [stepWasmStore, hCant]
  | scratchRead _ _ _ => simp [stepWasmStore, hCant]
  | scratchWrite _ _ _ => simp [stepWasmStore, hCant]
  | openMeshStream => simp [stepWasmStore, hCant]
  | closeMeshStream => simp [stepWasmStore, hCant]
  | meshCall _ _ => simp [stepWasmStore, hCant]

/-- **Theorem (`wasm_scratch_write_opt_in_and_bounds_checked`)**:
    1. When `allowScratchWrite = false` (default), `scratchWrite` always returns `WASI_ERR_ACCESS_DENIED`.
    2. Out-of-bounds linear memory accesses (`ptr + len > linearMemoryBytes`) on `scratchRead`,
       `emitOutput`, or authorized `scratchWrite` return `WASI_ERR_FAULT` (`-14`) when active. -/
theorem wasm_scratch_write_opt_in_and_bounds_checked
    (st : WasmStoreState) (ptr len : Nat) (confinedOk : Bool) :
    (st.limits.allowScratchWrite = false →
      (stepWasmStore st (.scratchWrite ptr len confinedOk)).2 = .error WASI_ERR_ACCESS_DENIED) ∧
    (st.canContinue = true → ptr + len > st.linearMemoryBytes →
      (stepWasmStore st (.scratchRead ptr len confinedOk)).2 = .error WASI_ERR_FAULT ∧
      (stepWasmStore st (.emitOutput ptr len)).2 = .error WASI_ERR_FAULT) := by
  refine ⟨?_, ?_⟩
  · intro hNoW
    unfold stepWasmStore
    cases hC : st.canContinue <;> simp [hNoW]
  · intro hC hOob
    have hB : checkGuestLinearBounds st.linearMemoryBytes ptr len = false :=
      decide_eq_false (Nat.not_le_of_gt hOob)
    simp [stepWasmStore, hC, hB]

/-! ### Non-Vacuity Witnesses (`rfl` / `decide`) -/

section NonVacuityWitnesses

example :
    instantiateWasmModule [{ moduleName := "octopus_wasi", funcName := "scratch_read" }] = .ok () ∧
    instantiateWasmModule [{ moduleName := "wasi_snapshot_preview1", funcName := "fd_write" }] =
      .error WASI_ERR_ACCESS_DENIED := by
  exact ⟨rfl, rfl⟩

example :
    (stepWasmStore (WasmStoreState.init {}) (.scratchWrite 0 16 true)).2 =
      .error WASI_ERR_ACCESS_DENIED := by
  rfl

end NonVacuityWitnesses

end AgentOctopusFormal
