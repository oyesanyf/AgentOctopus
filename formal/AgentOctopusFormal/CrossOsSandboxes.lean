import AgentOctopusFormal.CoreTypes

namespace AgentOctopusFormal

/-!
# Cross-OS Tier-2 Kernel Sandboxes & Host Network Quarantine Formalization

Faithfully mirrors 1-to-1:
- `src/security/linux_sandbox.rs` (classic `seccomp-BPF` VM semantics, `build_syscall_policy_bpf`,
  `build_hardened_sandbox_bpf`, `build_virtual_patch_socket_family_bpf`, x86_64 & aarch64 syscall tables)
- `src/security/macos_sandbox.rs` (`generate_macos_seatbelt_profile`, fail-closed `(deny default)` + kernel denies)
- `src/security/bsd_sandbox.rs` (`build_bsd_confinement_posture`, OpenBSD `unveil`/`pledge`, FreeBSD Capsicum, NetBSD)
- `src/security/host_network_isolation.rs` (`is_blocked_quarantine_port`, `sanitize_firewall_preserved_ports`,
  `BLOCKED_L2_ETHERTYPES`)
-/

/-! ### Part 1: Host Network Quarantine Port Sanitizer (`src/security/host_network_isolation.rs`) -/

def DEFAULT_OCTOPUS_PORT : Nat := 5005
def FORBIDDEN_PORT_5000 : Nat := 5000

def QUARANTINE_BLOCKED_LOOPBACK_PROXY_PORTS : List Nat :=
  [1080, 3128, 8080, 8888, 9050]

def QUARANTINE_BLOCKED_LATERAL_PORTS : List Nat :=
  [135, 445, 5985, 5986]

def QUARANTINE_BLOCKED_DISCOVERY_PORTS : List Nat :=
  [53, 67, 68, 546, 547, 853]

def BLOCKED_L2_ETHERTYPES : List Nat :=
  [0x88E5, 0x88F7, 0x8809, 0xAEFE]

theorem blocked_quarantine_port_table_lengths :
    QUARANTINE_BLOCKED_LOOPBACK_PROXY_PORTS.length = 5 ∧
    QUARANTINE_BLOCKED_LATERAL_PORTS.length = 4 ∧
    QUARANTINE_BLOCKED_DISCOVERY_PORTS.length = 6 ∧
    BLOCKED_L2_ETHERTYPES.length = 4 := by
  decide

def isExplicitlyBlockedQuarantinePort (port : Nat) : Bool :=
  (port == FORBIDDEN_PORT_5000) ||
  QUARANTINE_BLOCKED_LOOPBACK_PROXY_PORTS.contains port ||
  QUARANTINE_BLOCKED_LATERAL_PORTS.contains port ||
  QUARANTINE_BLOCKED_DISCOVERY_PORTS.contains port

/-- Exact mirror of `is_blocked_quarantine_port` (`host_network_isolation.rs:70-72`). -/
def isBlockedQuarantinePort (port : Nat) : Bool :=
  (port == 0) || (port == FORBIDDEN_PORT_5000) || isExplicitlyBlockedQuarantinePort port

private def sanitizePortsAux (acc : List Nat) : List Nat → List Nat
  | [] => acc
  | p :: ps =>
    if !isBlockedQuarantinePort p && !acc.contains p then
      sanitizePortsAux (acc ++ [p]) ps
    else
      sanitizePortsAux acc ps

/-- Exact mirror of `sanitize_firewall_preserved_ports` (`host_network_isolation.rs:83-91`). -/
def sanitizeFirewallPreservedPorts (ports : List Nat) : List Nat :=
  sanitizePortsAux [] ports

private theorem sanitizePortsAux_invariants :
    ∀ (ps acc : List Nat),
      acc.Nodup →
      (∀ x ∈ acc, isBlockedQuarantinePort x = false) →
      (sanitizePortsAux acc ps).Nodup ∧
      (∀ x ∈ sanitizePortsAux acc ps, isBlockedQuarantinePort x = false) ∧
      (∀ x ∈ sanitizePortsAux acc ps, x ∈ acc ∨ x ∈ ps)
  | [], acc, hnd, hsafe => ⟨hnd, hsafe, fun _ hx => Or.inl hx⟩
  | p :: ps, acc, hnd, hsafe => by
    unfold sanitizePortsAux
    by_cases hkeep : (!isBlockedQuarantinePort p && !acc.contains p) = true
    · simp only [eq_true hkeep, ite_true]
      rw [Bool.and_eq_true, Bool.not_eq_true', Bool.not_eq_true'] at hkeep
      have hpSafe : isBlockedQuarantinePort p = false := hkeep.1
      have hpNotMem : p ∉ acc := by
        intro hm
        have hc : acc.contains p = true := List.elem_eq_true_of_mem hm
        rw [hc] at hkeep
        cases hkeep.2
      have hndNext : (acc ++ [p]).Nodup := by
        rw [List.nodup_append]
        refine ⟨hnd, by simp, ?_⟩
        intro a ha b hb hab
        simp only [List.mem_singleton] at hb
        subst hb
        subst hab
        exact hpNotMem ha
      have hsafeNext : ∀ x ∈ acc ++ [p], isBlockedQuarantinePort x = false := by
        intro x hx
        rcases List.mem_append.mp hx with hL | hR
        · exact hsafe x hL
        · simp only [List.mem_singleton] at hR
          subst hR
          exact hpSafe
      obtain ⟨hndRes, hsafeRes, hmemRes⟩ := sanitizePortsAux_invariants ps (acc ++ [p]) hndNext hsafeNext
      refine ⟨hndRes, hsafeRes, ?_⟩
      intro x hx
      rcases hmemRes x hx with hInAccP | hInPs
      · rcases List.mem_append.mp hInAccP with hL | hR
        · exact Or.inl hL
        · simp only [List.mem_singleton] at hR
          subst hR
          exact Or.inr (List.Mem.head _)
      · exact Or.inr (List.Mem.tail _ hInPs)
    · simp only [eq_false hkeep, ite_false]
      obtain ⟨hndRes, hsafeRes, hmemRes⟩ := sanitizePortsAux_invariants ps acc hnd hsafe
      refine ⟨hndRes, hsafeRes, ?_⟩
      intro x hx
      rcases hmemRes x hx with hL | hR
      · exact Or.inl hL
      · exact Or.inr (List.Mem.tail _ hR)

/-- **Theorem (`firewall_port_sanitizer_blocks_all_quarantine_ports`)**:
    `sanitizeFirewallPreservedPorts` returns a strictly deduplicated (`Nodup`) subset of `ports`
    that unconditionally excludes port `0`, `5000`, all 5 loopback proxy ports, all 4 lateral ports,
    and all 6 discovery ports. -/
theorem firewall_port_sanitizer_blocks_all_quarantine_ports (ports : List Nat) :
    (sanitizeFirewallPreservedPorts ports).Nodup ∧
    (∀ p ∈ sanitizeFirewallPreservedPorts ports,
      isBlockedQuarantinePort p = false ∧
      p ≠ 0 ∧
      p ≠ FORBIDDEN_PORT_5000 ∧
      p ∉ QUARANTINE_BLOCKED_LOOPBACK_PROXY_PORTS ∧
      p ∉ QUARANTINE_BLOCKED_LATERAL_PORTS ∧
      p ∉ QUARANTINE_BLOCKED_DISCOVERY_PORTS) ∧
    (∀ p ∈ sanitizeFirewallPreservedPorts ports, p ∈ ports) := by
  obtain ⟨hnd, hsafe, hsub⟩ :=
    sanitizePortsAux_invariants ports [] List.nodup_nil (fun _ h => by cases h)
  refine ⟨hnd, ?_, ?_⟩
  · intro p hp
    have hb := hsafe p hp
    refine ⟨hb, ?_, ?_, ?_, ?_, ?_⟩
    · intro h0; subst h0; simp [isBlockedQuarantinePort] at hb
    · intro h5; subst h5; simp [isBlockedQuarantinePort, FORBIDDEN_PORT_5000] at hb
    · intro hm
      simp [isBlockedQuarantinePort, isExplicitlyBlockedQuarantinePort] at hb
      exact hb.2.1.1.2 hm
    · intro hm
      simp [isBlockedQuarantinePort, isExplicitlyBlockedQuarantinePort] at hb
      exact hb.2.1.2 hm
    · intro hm
      simp [isBlockedQuarantinePort, isExplicitlyBlockedQuarantinePort] at hb
      exact hb.2.2 hm
  · intro p hp
    rcases hsub p hp with hNil | hIn
    · cases hNil
    · exact hIn

/-! ### Part 2: Linux Classic `seccomp-BPF` VM & Bytecode Verification (`src/security/linux_sandbox.rs`) -/

def BPF_LD_W_ABS : Nat := 0x20
def BPF_JMP_JEQ_K : Nat := 0x15
def BPF_RET_K : Nat := 0x06

def SECCOMP_RET_KILL_PROCESS : Nat := 0x8000_0000
def SECCOMP_RET_ERRNO : Nat := 0x0005_0000
def SECCOMP_RET_ALLOW : Nat := 0x7fff_0000

def AUDIT_ARCH_X86_64 : Nat := 0xc000_003e
def AUDIT_ARCH_AARCH64 : Nat := 0xc000_00b7

def LINUX_EPERM : Nat := 1
def LINUX_EACCES : Nat := 13
def LINUX_ENOSYS : Nat := 38
def LINUX_EAFNOSUPPORT : Nat := 97
def LINUX_SYS_CLONE3 : Nat := 435

def seccompRetErrno (errnoCode : Nat) : Nat :=
  SECCOMP_RET_ERRNO + (errnoCode % 65536)

/-- Exact 18 blocked socket syscalls on Linux x86_64 (`linux_sandbox.rs:69-88`). -/
def X86_64_BLOCKED_SOCKET_SYSCALLS : List Nat :=
  [41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 288, 299, 307]

/-- Exact 18 blocked socket syscalls on Linux aarch64 (`linux_sandbox.rs:91-110`). -/
def AARCH64_BLOCKED_SOCKET_SYSCALLS : List Nat :=
  [198, 199, 200, 201, 202, 203, 204, 205, 206, 207, 208, 209, 210, 211, 212, 242, 243, 269]

/-- Exact 4 exotic blocked socket families (`AF_PACKET`, `AF_RDS`, `AF_TIPC`, `AF_VSOCK`, `linux_sandbox.rs:124`). -/
def EXOTIC_BLOCKED_SOCKET_FAMILIES : List Nat :=
  [17, 21, 30, 40]

/-- Exact 12 virtual-patch CVE EoP syscalls on Linux x86_64 (`linux_sandbox.rs:129-142`). -/
def X86_64_VIRTUAL_PATCH_CVE_SYSCALLS : List Nat :=
  [101, 175, 176, 246, 248, 249, 250, 298, 313, 320, 321, 323]

/-- Exact 12 virtual-patch CVE EoP syscalls on Linux aarch64 (`linux_sandbox.rs:145-158`). -/
def AARCH64_VIRTUAL_PATCH_CVE_SYSCALLS : List Nat :=
  [104, 105, 106, 117, 217, 218, 219, 241, 273, 280, 282, 294]

/-- Exact 15 sandbox escape syscalls on Linux x86_64 (`linux_sandbox.rs:162-178`). -/
def X86_64_BLOCKED_SANDBOX_ESCAPE_SYSCALLS : List Nat :=
  [155, 165, 166, 272, 308, 425, 426, 427, 428, 429, 430, 431, 432, 433, 442]

/-- Exact 15 sandbox escape syscalls on Linux aarch64 (`linux_sandbox.rs:181-197`). -/
def AARCH64_BLOCKED_SANDBOX_ESCAPE_SYSCALLS : List Nat :=
  [39, 40, 41, 97, 268, 425, 426, 427, 428, 429, 430, 431, 432, 433, 442]

theorem linux_syscall_table_lengths :
    X86_64_BLOCKED_SOCKET_SYSCALLS.length = 18 ∧
    AARCH64_BLOCKED_SOCKET_SYSCALLS.length = 18 ∧
    X86_64_VIRTUAL_PATCH_CVE_SYSCALLS.length = 12 ∧
    AARCH64_VIRTUAL_PATCH_CVE_SYSCALLS.length = 12 ∧
    X86_64_BLOCKED_SANDBOX_ESCAPE_SYSCALLS.length = 15 ∧
    AARCH64_BLOCKED_SANDBOX_ESCAPE_SYSCALLS.length = 15 ∧
    EXOTIC_BLOCKED_SOCKET_FAMILIES.length = 4 := by
  decide

/-- Classic BPF instruction (`sock_filter`, `linux_sandbox.rs:52-57`). -/
structure SockFilter where
  code : Nat
  jt : Nat
  jf : Nat
  k : Nat
  deriving DecidableEq, Repr, BEq

/-- Subset of Linux `struct seccomp_data` loaded by AgentOctopus filters (offsets 0, 4, 16). -/
structure SeccompData where
  nr : Nat
  arch : Nat
  arg0 : Nat
  deriving DecidableEq, Repr

def readSeccompWord (data : SeccompData) (offset : Nat) : Option Nat :=
  if offset == 0 then some data.nr
  else if offset == 4 then some data.arch
  else if offset == 16 then some data.arg0
  else none

/-- Total fuel-bounded Linux classic BPF virtual machine interpreter. -/
def evalBpfAux (prog : List SockFilter) (data : SeccompData) (pc acc : Nat) : Nat → Option Nat
  | 0 => none
  | fuel + 1 =>
    match prog[pc]? with
    | none => none
    | some insn =>
      if insn.code == BPF_LD_W_ABS then
        match readSeccompWord data insn.k with
        | some v => evalBpfAux prog data (pc + 1) v fuel
        | none => none
      else if insn.code == BPF_JMP_JEQ_K then
        let nextPc := if acc == insn.k then pc + 1 + insn.jt else pc + 1 + insn.jf
        evalBpfAux prog data nextPc acc fuel
      else if insn.code == BPF_RET_K then
        some insn.k
      else
        none

def evalBpf (prog : List SockFilter) (data : SeccompData) : Option Nat :=
  evalBpfAux prog data 0 0 (prog.length + 1)

private def emitRuleGroupChecks (totalSyscalls : Nat) :
    Nat → Nat → List (List Nat × Nat) → List SockFilter
  | _, _, [] => []
  | ruleIdx, flatIdx, (syscalls, _) :: rest =>
    let rec emitList (fi : Nat) : List Nat → List SockFilter × Nat
      | [] => ([], fi)
      | nr :: nrs =>
        let jmp := (totalSyscalls - fi) + ruleIdx
        let insn : SockFilter := { code := BPF_JMP_JEQ_K, jt := jmp, jf := 0, k := nr }
        let (tail, fiEnd) := emitList (fi + 1) nrs
        (insn :: tail, fiEnd)
    let (groupInsns, nextFlat) := emitList flatIdx syscalls
    groupInsns ++ emitRuleGroupChecks totalSyscalls (ruleIdx + 1) nextFlat rest

/-- Exact mirror of `build_syscall_policy_bpf` (`linux_sandbox.rs:205-282`). -/
def buildSyscallPolicyBpf (expectedArch : Nat) (rules : List (List Nat × Nat)) : List SockFilter :=
  let totalSyscalls := rules.foldl (fun acc r => acc + r.1.length) 0
  let header : List SockFilter :=
    [ { code := BPF_LD_W_ABS, jt := 0, jf := 0, k := 4 }
    , { code := BPF_JMP_JEQ_K, jt := 1, jf := 0, k := expectedArch }
    , { code := BPF_RET_K, jt := 0, jf := 0, k := SECCOMP_RET_KILL_PROCESS }
    , { code := BPF_LD_W_ABS, jt := 0, jf := 0, k := 0 }
    ]
  let checks := emitRuleGroupChecks totalSyscalls 0 0 rules
  let allowInsn : SockFilter := { code := BPF_RET_K, jt := 0, jf := 0, k := SECCOMP_RET_ALLOW }
  let errnoInsns := rules.map (fun r =>
    { code := BPF_RET_K, jt := 0, jf := 0, k := seccompRetErrno r.2 : SockFilter })
  header ++ checks ++ [allowInsn] ++ errnoInsns

/-- Exact mirror of `build_hardened_sandbox_bpf` (`linux_sandbox.rs:297-321`). -/
def buildHardenedSandboxBpf (expectedArch : Nat) : Option (List SockFilter) :=
  if expectedArch == AUDIT_ARCH_X86_64 then
    some (buildSyscallPolicyBpf expectedArch
      [ (X86_64_BLOCKED_SOCKET_SYSCALLS, LINUX_EACCES)
      , (X86_64_BLOCKED_SANDBOX_ESCAPE_SYSCALLS, LINUX_EPERM)
      , (X86_64_VIRTUAL_PATCH_CVE_SYSCALLS, LINUX_EPERM)
      , ([LINUX_SYS_CLONE3], LINUX_ENOSYS)
      ])
  else if expectedArch == AUDIT_ARCH_AARCH64 then
    some (buildSyscallPolicyBpf expectedArch
      [ (AARCH64_BLOCKED_SOCKET_SYSCALLS, LINUX_EACCES)
      , (AARCH64_BLOCKED_SANDBOX_ESCAPE_SYSCALLS, LINUX_EPERM)
      , (AARCH64_VIRTUAL_PATCH_CVE_SYSCALLS, LINUX_EPERM)
      , ([LINUX_SYS_CLONE3], LINUX_ENOSYS)
      ])
  else
    none

private def emitExoticFamilyChecks (famCount : Nat) : Nat → List Nat → List SockFilter
  | _, [] => []
  | i, af :: rest =>
    { code := BPF_JMP_JEQ_K, jt := famCount - i, jf := 0, k := af } ::
      emitExoticFamilyChecks famCount (i + 1) rest

/-- Exact mirror of `build_virtual_patch_socket_family_bpf` (`linux_sandbox.rs:329-467`). -/
def buildVirtualPatchSocketFamilyBpf (expectedArch : Nat) (blockAllSockets : Bool) :
    Option (List SockFilter) :=
  if blockAllSockets then
    buildHardenedSandboxBpf expectedArch
  else if expectedArch == AUDIT_ARCH_X86_64 || expectedArch == AUDIT_ARCH_AARCH64 then
    let isX64 := expectedArch == AUDIT_ARCH_X86_64
    let sysSocketNr := if isX64 then 41 else 198
    let escapeSyscalls :=
      if isX64 then X86_64_BLOCKED_SANDBOX_ESCAPE_SYSCALLS else AARCH64_BLOCKED_SANDBOX_ESCAPE_SYSCALLS
    let cveSyscalls :=
      if isX64 then X86_64_VIRTUAL_PATCH_CVE_SYSCALLS else AARCH64_VIRTUAL_PATCH_CVE_SYSCALLS
    let rules : List (List Nat × Nat) :=
      [ (escapeSyscalls, LINUX_EPERM)
      , (cveSyscalls, LINUX_EPERM)
      , ([LINUX_SYS_CLONE3], LINUX_ENOSYS)
      ]
    let totalSyscalls := rules.foldl (fun acc r => acc + r.1.length) 0
    let socketBranchJump := totalSyscalls + 1 + rules.length
    let header : List SockFilter :=
      [ { code := BPF_LD_W_ABS, jt := 0, jf := 0, k := 4 }
      , { code := BPF_JMP_JEQ_K, jt := 1, jf := 0, k := expectedArch }
      , { code := BPF_RET_K, jt := 0, jf := 0, k := SECCOMP_RET_KILL_PROCESS }
      , { code := BPF_LD_W_ABS, jt := 0, jf := 0, k := 0 }
      , { code := BPF_JMP_JEQ_K, jt := socketBranchJump, jf := 0, k := sysSocketNr }
      ]
    let checks := emitRuleGroupChecks totalSyscalls 0 0 rules
    let allowInsn : SockFilter := { code := BPF_RET_K, jt := 0, jf := 0, k := SECCOMP_RET_ALLOW }
    let errnoInsns := rules.map (fun r =>
      { code := BPF_RET_K, jt := 0, jf := 0, k := seccompRetErrno r.2 : SockFilter })
    let familyBlock : List SockFilter :=
      { code := BPF_LD_W_ABS, jt := 0, jf := 0, k := 16 } ::
      emitExoticFamilyChecks EXOTIC_BLOCKED_SOCKET_FAMILIES.length 0 EXOTIC_BLOCKED_SOCKET_FAMILIES ++
      [ { code := BPF_RET_K, jt := 0, jf := 0, k := SECCOMP_RET_ALLOW }
      , { code := BPF_RET_K, jt := 0, jf := 0, k := seccompRetErrno LINUX_EAFNOSUPPORT }
      ]
    some (header ++ checks ++ [allowInsn] ++ errnoInsns ++ familyBlock)
  else
    none

/-- Static BPF verifier predicate: every `jt`/`jf` fits in `u8` (`≤ 255`), every jump lands strictly
    in bounds, and every program ends in a `BPF_RET_K`. -/
def verifyBpfBytecodeSafe (prog : List SockFilter) : Bool :=
  let n := prog.length
  let rec go (idx : Nat) : List SockFilter → Bool
    | [] => true
    | insn :: rest =>
      let ok :=
        decide (insn.jt ≤ 255) &&
        decide (insn.jf ≤ 255) &&
        (if insn.code == BPF_JMP_JEQ_K then
          decide (idx + 1 + insn.jt < n) && decide (idx + 1 + insn.jf < n)
        else if insn.code == BPF_LD_W_ABS then
          decide (idx + 1 < n) && (insn.k == 0 || insn.k == 4 || insn.k == 16)
        else
          insn.code == BPF_RET_K)
      ok && go (idx + 1) rest
  decide (0 < n) && go 0 prog

def hardenedBpfX64 : List SockFilter :=
  (buildHardenedSandboxBpf AUDIT_ARCH_X86_64).getD []

def hardenedBpfArm64 : List SockFilter :=
  (buildHardenedSandboxBpf AUDIT_ARCH_AARCH64).getD []

def vpatchBpfX64 : List SockFilter :=
  (buildVirtualPatchSocketFamilyBpf AUDIT_ARCH_X86_64 false).getD []

def vpatchBpfArm64 : List SockFilter :=
  (buildVirtualPatchSocketFamilyBpf AUDIT_ARCH_AARCH64 false).getD []

theorem seccomp_bpf_all_programs_verified_u8_and_in_bounds :
    verifyBpfBytecodeSafe hardenedBpfX64 = true ∧
    verifyBpfBytecodeSafe hardenedBpfArm64 = true ∧
    verifyBpfBytecodeSafe vpatchBpfX64 = true ∧
    verifyBpfBytecodeSafe vpatchBpfArm64 = true := by
  decide

private theorem evalBpf_wrong_arch_header
    (expectedArch : Nat) (tail : List SockFilter) (data : SeccompData)
    (hNe : data.arch ≠ expectedArch) :
    evalBpf
      ({ code := BPF_LD_W_ABS, jt := 0, jf := 0, k := 4 } ::
       { code := BPF_JMP_JEQ_K, jt := 1, jf := 0, k := expectedArch } ::
       { code := BPF_RET_K, jt := 0, jf := 0, k := SECCOMP_RET_KILL_PROCESS } :: tail)
      data = some SECCOMP_RET_KILL_PROCESS := by
  unfold evalBpf
  have hBeq : (data.arch == expectedArch) = false := beq_false_of_ne hNe
  simp [evalBpfAux, readSeccompWord, BPF_LD_W_ABS, BPF_JMP_JEQ_K, BPF_RET_K, hBeq]

/-- **Theorem (`seccomp_bpf_wrong_arch_kills`)**:
    For ANY syscall number `nr`, ANY `arg0`, and ANY mismatched architecture `arch ≠ expectedArch`,
    both hardened and virtual-patch `seccomp-BPF` programs on x86_64 and aarch64 unconditionally
    return `SECCOMP_RET_KILL_PROCESS` (`0x8000_0000`). -/
theorem seccomp_bpf_wrong_arch_kills (nr arch arg0 : Nat) :
    (arch ≠ AUDIT_ARCH_X86_64 →
      evalBpf hardenedBpfX64 ⟨nr, arch, arg0⟩ = some SECCOMP_RET_KILL_PROCESS ∧
      evalBpf vpatchBpfX64 ⟨nr, arch, arg0⟩ = some SECCOMP_RET_KILL_PROCESS) ∧
    (arch ≠ AUDIT_ARCH_AARCH64 →
      evalBpf hardenedBpfArm64 ⟨nr, arch, arg0⟩ = some SECCOMP_RET_KILL_PROCESS ∧
      evalBpf vpatchBpfArm64 ⟨nr, arch, arg0⟩ = some SECCOMP_RET_KILL_PROCESS) := by
  refine ⟨?_, ?_⟩
  · intro hNe
    exact ⟨evalBpf_wrong_arch_header AUDIT_ARCH_X86_64 _ ⟨nr, arch, arg0⟩ hNe,
           evalBpf_wrong_arch_header AUDIT_ARCH_X86_64 _ ⟨nr, arch, arg0⟩ hNe⟩
  · intro hNe
    exact ⟨evalBpf_wrong_arch_header AUDIT_ARCH_AARCH64 _ ⟨nr, arch, arg0⟩ hNe,
           evalBpf_wrong_arch_header AUDIT_ARCH_AARCH64 _ ⟨nr, arch, arg0⟩ hNe⟩

private theorem evalBpfAux_arg0_irrelevant_of_no_off16
    (prog : List SockFilter)
    (hNo16 : ∀ insn ∈ prog, insn.code = BPF_LD_W_ABS → insn.k ≠ 16)
    (nr arch arg0 arg0' : Nat) :
    ∀ (fuel pc acc : Nat),
      evalBpfAux prog ⟨nr, arch, arg0⟩ pc acc fuel =
      evalBpfAux prog ⟨nr, arch, arg0'⟩ pc acc fuel
  | 0, _, _ => rfl
  | fuel + 1, pc, acc => by
    unfold evalBpfAux
    cases hGet : prog[pc]? with
    | none => rfl
    | some insn =>
      dsimp only
      by_cases hLd : (insn.code == BPF_LD_W_ABS) = true
      · simp only [eq_true hLd, ite_true]
        have hMem : insn ∈ prog := List.mem_of_getElem? hGet
        have hNe16 : insn.k ≠ 16 := hNo16 insn hMem (beq_iff_eq.mp hLd)
        have hRead : readSeccompWord ⟨nr, arch, arg0⟩ insn.k =
            readSeccompWord ⟨nr, arch, arg0'⟩ insn.k := by
          unfold readSeccompWord
          have h16F : (insn.k == 16) = false := beq_false_of_ne hNe16
          simp [h16F]
        rw [hRead]
        cases readSeccompWord ⟨nr, arch, arg0'⟩ insn.k with
        | none => rfl
        | some v => exact evalBpfAux_arg0_irrelevant_of_no_off16 prog hNo16 nr arch arg0 arg0' fuel (pc + 1) v
      · simp only [eq_false hLd, ite_false]
        by_cases hJmp : (insn.code == BPF_JMP_JEQ_K) = true
        · simp only [eq_true hJmp, ite_true]
          exact evalBpfAux_arg0_irrelevant_of_no_off16 prog hNo16 nr arch arg0 arg0' fuel _ acc
        · simp only [eq_false hJmp, ite_false]

private theorem hardenedBpfX64_no_off16 :
    ∀ insn ∈ hardenedBpfX64, insn.code = BPF_LD_W_ABS → insn.k ≠ 16 := by
  decide

private theorem hardenedBpfArm64_no_off16 :
    ∀ insn ∈ hardenedBpfArm64, insn.code = BPF_LD_W_ABS → insn.k ≠ 16 := by
  decide

/-- **Theorem (`seccomp_hardened_bpf_sound`)**:
    For both Linux x86_64 and aarch64, and for arbitrary `arg0`:
    1. All 18 socket syscalls return `SECCOMP_RET_ERRNO | EACCES`,
    2. All 15 sandbox-escape (`io_uring`, `mount`, `unshare`, `setns`, `pivot_root`) syscalls
       return `SECCOMP_RET_ERRNO | EPERM`,
    3. All 12 virtual-patch CVE EoP (`bpf`, `userfaultfd`, `keyctl`, `ptrace`, `kexec_load`, etc.)
       syscalls return `SECCOMP_RET_ERRNO | EPERM`,
    4. `SYS_clone3` (`435`) returns `SECCOMP_RET_ERRNO | ENOSYS`. -/
theorem seccomp_hardened_bpf_sound (arg0 : Nat) :
    (∀ nr ∈ X86_64_BLOCKED_SOCKET_SYSCALLS,
      evalBpf hardenedBpfX64 ⟨nr, AUDIT_ARCH_X86_64, arg0⟩ = some (seccompRetErrno LINUX_EACCES)) ∧
    (∀ nr ∈ X86_64_BLOCKED_SANDBOX_ESCAPE_SYSCALLS,
      evalBpf hardenedBpfX64 ⟨nr, AUDIT_ARCH_X86_64, arg0⟩ = some (seccompRetErrno LINUX_EPERM)) ∧
    (∀ nr ∈ X86_64_VIRTUAL_PATCH_CVE_SYSCALLS,
      evalBpf hardenedBpfX64 ⟨nr, AUDIT_ARCH_X86_64, arg0⟩ = some (seccompRetErrno LINUX_EPERM)) ∧
    (evalBpf hardenedBpfX64 ⟨LINUX_SYS_CLONE3, AUDIT_ARCH_X86_64, arg0⟩ = some (seccompRetErrno LINUX_ENOSYS)) ∧
    (∀ nr ∈ AARCH64_BLOCKED_SOCKET_SYSCALLS,
      evalBpf hardenedBpfArm64 ⟨nr, AUDIT_ARCH_AARCH64, arg0⟩ = some (seccompRetErrno LINUX_EACCES)) ∧
    (∀ nr ∈ AARCH64_BLOCKED_SANDBOX_ESCAPE_SYSCALLS,
      evalBpf hardenedBpfArm64 ⟨nr, AUDIT_ARCH_AARCH64, arg0⟩ = some (seccompRetErrno LINUX_EPERM)) ∧
    (∀ nr ∈ AARCH64_VIRTUAL_PATCH_CVE_SYSCALLS,
      evalBpf hardenedBpfArm64 ⟨nr, AUDIT_ARCH_AARCH64, arg0⟩ = some (seccompRetErrno LINUX_EPERM)) ∧
    (evalBpf hardenedBpfArm64 ⟨LINUX_SYS_CLONE3, AUDIT_ARCH_AARCH64, arg0⟩ = some (seccompRetErrno LINUX_ENOSYS)) := by
  have hX64 : ∀ nr, evalBpf hardenedBpfX64 ⟨nr, AUDIT_ARCH_X86_64, arg0⟩ =
      evalBpf hardenedBpfX64 ⟨nr, AUDIT_ARCH_X86_64, 0⟩ := fun nr =>
    evalBpfAux_arg0_irrelevant_of_no_off16 hardenedBpfX64 hardenedBpfX64_no_off16
      nr AUDIT_ARCH_X86_64 arg0 0 _ 0 0
  have hArm : ∀ nr, evalBpf hardenedBpfArm64 ⟨nr, AUDIT_ARCH_AARCH64, arg0⟩ =
      evalBpf hardenedBpfArm64 ⟨nr, AUDIT_ARCH_AARCH64, 0⟩ := fun nr =>
    evalBpfAux_arg0_irrelevant_of_no_off16 hardenedBpfArm64 hardenedBpfArm64_no_off16
      nr AUDIT_ARCH_AARCH64 arg0 0 _ 0 0
  have hBase :
      (∀ nr ∈ X86_64_BLOCKED_SOCKET_SYSCALLS,
        evalBpf hardenedBpfX64 ⟨nr, AUDIT_ARCH_X86_64, 0⟩ = some (seccompRetErrno LINUX_EACCES)) ∧
      (∀ nr ∈ X86_64_BLOCKED_SANDBOX_ESCAPE_SYSCALLS,
        evalBpf hardenedBpfX64 ⟨nr, AUDIT_ARCH_X86_64, 0⟩ = some (seccompRetErrno LINUX_EPERM)) ∧
      (∀ nr ∈ X86_64_VIRTUAL_PATCH_CVE_SYSCALLS,
        evalBpf hardenedBpfX64 ⟨nr, AUDIT_ARCH_X86_64, 0⟩ = some (seccompRetErrno LINUX_EPERM)) ∧
      (evalBpf hardenedBpfX64 ⟨LINUX_SYS_CLONE3, AUDIT_ARCH_X86_64, 0⟩ = some (seccompRetErrno LINUX_ENOSYS)) ∧
      (∀ nr ∈ AARCH64_BLOCKED_SOCKET_SYSCALLS,
        evalBpf hardenedBpfArm64 ⟨nr, AUDIT_ARCH_AARCH64, 0⟩ = some (seccompRetErrno LINUX_EACCES)) ∧
      (∀ nr ∈ AARCH64_BLOCKED_SANDBOX_ESCAPE_SYSCALLS,
        evalBpf hardenedBpfArm64 ⟨nr, AUDIT_ARCH_AARCH64, 0⟩ = some (seccompRetErrno LINUX_EPERM)) ∧
      (∀ nr ∈ AARCH64_VIRTUAL_PATCH_CVE_SYSCALLS,
        evalBpf hardenedBpfArm64 ⟨nr, AUDIT_ARCH_AARCH64, 0⟩ = some (seccompRetErrno LINUX_EPERM)) ∧
      (evalBpf hardenedBpfArm64 ⟨LINUX_SYS_CLONE3, AUDIT_ARCH_AARCH64, 0⟩ = some (seccompRetErrno LINUX_ENOSYS)) := by
    decide
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · intro nr h; rw [hX64]; exact hBase.1 nr h
  · intro nr h; rw [hX64]; exact hBase.2.1 nr h
  · intro nr h; rw [hX64]; exact hBase.2.2.1 nr h
  · rw [hX64]; exact hBase.2.2.2.1
  · intro nr h; rw [hArm]; exact hBase.2.2.2.2.1 nr h
  · intro nr h; rw [hArm]; exact hBase.2.2.2.2.2.1 nr h
  · intro nr h; rw [hArm]; exact hBase.2.2.2.2.2.2.1 nr h
  · rw [hArm]; exact hBase.2.2.2.2.2.2.2

/-- **Theorem (`seccomp_vpatch_socket_family_sound`)**:
    In loopback-proxy mode (`blockAllSockets = false`), the virtual-patch socket-family BPF
    program on BOTH x86_64 (`SYS_socket = 41`) and aarch64 (`SYS_socket = 198`):
    1. Rejects all 4 exotic socket families (`AF_PACKET`, `AF_RDS`, `AF_TIPC`, `AF_VSOCK`) with
       `SECCOMP_RET_ERRNO | EAFNOSUPPORT`,
    2. Permits standard loopback proxy families `AF_UNIX` (`1`), `AF_INET` (`2`), `AF_INET6` (`10`),
    3. Continues blocking all 15 sandbox escape syscalls, all 12 CVE EoP syscalls, and `clone3`. -/
theorem seccomp_vpatch_socket_family_sound :
    (∀ af ∈ EXOTIC_BLOCKED_SOCKET_FAMILIES,
      evalBpf vpatchBpfX64 ⟨41, AUDIT_ARCH_X86_64, af⟩ = some (seccompRetErrno LINUX_EAFNOSUPPORT) ∧
      evalBpf vpatchBpfArm64 ⟨198, AUDIT_ARCH_AARCH64, af⟩ = some (seccompRetErrno LINUX_EAFNOSUPPORT)) ∧
    (∀ af ∈ ([1, 2, 10] : List Nat),
      evalBpf vpatchBpfX64 ⟨41, AUDIT_ARCH_X86_64, af⟩ = some SECCOMP_RET_ALLOW ∧
      evalBpf vpatchBpfArm64 ⟨198, AUDIT_ARCH_AARCH64, af⟩ = some SECCOMP_RET_ALLOW) ∧
    (∀ nr ∈ X86_64_BLOCKED_SANDBOX_ESCAPE_SYSCALLS,
      evalBpf vpatchBpfX64 ⟨nr, AUDIT_ARCH_X86_64, 0⟩ = some (seccompRetErrno LINUX_EPERM)) ∧
    (∀ nr ∈ X86_64_VIRTUAL_PATCH_CVE_SYSCALLS,
      evalBpf vpatchBpfX64 ⟨nr, AUDIT_ARCH_X86_64, 0⟩ = some (seccompRetErrno LINUX_EPERM)) ∧
    (evalBpf vpatchBpfX64 ⟨LINUX_SYS_CLONE3, AUDIT_ARCH_X86_64, 0⟩ = some (seccompRetErrno LINUX_ENOSYS)) ∧
    (∀ nr ∈ AARCH64_BLOCKED_SANDBOX_ESCAPE_SYSCALLS,
      evalBpf vpatchBpfArm64 ⟨nr, AUDIT_ARCH_AARCH64, 0⟩ = some (seccompRetErrno LINUX_EPERM)) ∧
    (∀ nr ∈ AARCH64_VIRTUAL_PATCH_CVE_SYSCALLS,
      evalBpf vpatchBpfArm64 ⟨nr, AUDIT_ARCH_AARCH64, 0⟩ = some (seccompRetErrno LINUX_EPERM)) ∧
    (evalBpf vpatchBpfArm64 ⟨LINUX_SYS_CLONE3, AUDIT_ARCH_AARCH64, 0⟩ = some (seccompRetErrno LINUX_ENOSYS)) := by
  decide

/-! ### Part 3: macOS Seatbelt SBPL & BSD Tier-2 Confinement (`macos_sandbox.rs`, `bsd_sandbox.rs`) -/

def MACOS_MANDATORY_KERNEL_DENIES : List String :=
  [ "system-kext-load"
  , "iokit-open"
  , "system-fsctl"
  , "system-nfssvc"
  , "system-privilege"
  , "system-acct"
  , "system-swap"
  ]

structure MacosSeatbeltConfig where
  allowLoopback : Bool
  controlPorts : List Nat
  deriving DecidableEq, Repr

structure MacosSeatbeltProfile where
  sbplVersion : Nat
  denyDefault : Bool
  denyNetworkWildcard : Bool
  deniedKernelOps : List String
  permittedLoopbackPorts : List Nat
  deriving DecidableEq, Repr

/-- Exact structural mirror of `generate_macos_seatbelt_profile` (`macos_sandbox.rs:104-204`). -/
def buildMacosSeatbeltProfile (cfg : MacosSeatbeltConfig) : MacosSeatbeltProfile :=
  { sbplVersion := 1
  , denyDefault := true
  , denyNetworkWildcard := true
  , deniedKernelOps := MACOS_MANDATORY_KERNEL_DENIES
  , permittedLoopbackPorts :=
      if cfg.allowLoopback then sanitizeFirewallPreservedPorts cfg.controlPorts else [] }

/-- **Theorem (`macos_seatbelt_fail_closed_and_kernel_ops_denied`)**:
    Every generated macOS Seatbelt profile enforces `(version 1)`, `(deny default)`,
    `(deny network*)`, blocks all 7 mandatory kernel ops (kext, IOKit, fsctl, nfssvc, privilege,
    acct, swap), permits zero loopback ports when `allowLoopback = false`, and never permits any
    blocked quarantine port (`0`, `5000`, proxy, lateral, discovery) even when `allowLoopback = true`. -/
theorem macos_seatbelt_fail_closed_and_kernel_ops_denied (cfg : MacosSeatbeltConfig) :
    let prof := buildMacosSeatbeltProfile cfg
    prof.sbplVersion = 1 ∧
    prof.denyDefault = true ∧
    prof.denyNetworkWildcard = true ∧
    (∀ op ∈ MACOS_MANDATORY_KERNEL_DENIES, op ∈ prof.deniedKernelOps) ∧
    (cfg.allowLoopback = false → prof.permittedLoopbackPorts = []) ∧
    prof.permittedLoopbackPorts.Nodup ∧
    (∀ p ∈ prof.permittedLoopbackPorts, isBlockedQuarantinePort p = false) := by
  dsimp only [buildMacosSeatbeltProfile]
  refine ⟨rfl, rfl, rfl, fun op hop => hop, ?_, ?_, ?_⟩
  · intro hNo; simp [hNo]
  · cases cfg.allowLoopback with
    | false => exact List.nodup_nil
    | true => exact (firewall_port_sanitizer_blocks_all_quarantine_ports cfg.controlPorts).1
  · intro p hp
    cases hLb : cfg.allowLoopback with
    | false => simp [hLb] at hp
    | true =>
      simp only [hLb, ite_true] at hp
      exact ((firewall_port_sanitizer_blocks_all_quarantine_ports cfg.controlPorts).2.1 p hp).1

inductive BsdTargetOs : Type where
  | OpenBsd
  | FreeBsd
  | NetBsd
  | Other (name : String)
  deriving DecidableEq, Repr, BEq

structure BsdConfinementPosture where
  osTarget : BsdTargetOs
  noNewPrivs : Bool
  pledgePromises : Option (List String)
  unveilRuleCount : Nat
  capsicumEnabled : Bool
  rlimitMemBytes : Nat
  rlimitCoreZero : Bool
  failClosed : Bool
  deriving DecidableEq, Repr

/-- Exact mirror of `build_bsd_confinement_posture` (`bsd_sandbox.rs:26-89`). -/
def buildBsdConfinementPosture
    (osTarget : BsdTargetOs) (strict allowLoopback : Bool)
    (memBytes roCount rwCount : Nat) : BsdConfinementPosture :=
  match osTarget with
  | .OpenBsd =>
    let promises :=
      if allowLoopback then ["stdio", "rpath", "wpath", "cpath", "proc", "exec", "inet"]
      else if strict then ["stdio", "rpath", "proc", "exec"]
      else ["stdio", "rpath", "wpath", "cpath", "proc", "exec"]
    { osTarget := .OpenBsd
    , noNewPrivs := true
    , pledgePromises := some promises
    , unveilRuleCount := roCount + rwCount
    , capsicumEnabled := false
    , rlimitMemBytes := memBytes
    , rlimitCoreZero := true
    , failClosed := true }
  | .FreeBsd =>
    { osTarget := .FreeBsd
    , noNewPrivs := true
    , pledgePromises := none
    , unveilRuleCount := 0
    , capsicumEnabled := strict && !allowLoopback
    , rlimitMemBytes := memBytes
    , rlimitCoreZero := true
    , failClosed := true }
  | .NetBsd =>
    { osTarget := .NetBsd
    , noNewPrivs := true
    , pledgePromises := none
    , unveilRuleCount := 0
    , capsicumEnabled := false
    , rlimitMemBytes := memBytes
    , rlimitCoreZero := true
    , failClosed := true }
  | .Other n =>
    { osTarget := .Other n
    , noNewPrivs := true
    , pledgePromises := none
    , unveilRuleCount := 0
    , capsicumEnabled := false
    , rlimitMemBytes := memBytes
    , rlimitCoreZero := true
    , failClosed := true }

/-- **Theorem (`bsd_confinement_no_new_privs_and_fail_closed`)**:
    Across OpenBSD, FreeBSD, NetBSD, and any unknown BSD target:
    1. `noNewPrivs = true`, `rlimitCoreZero = true`, and `failClosed = true` always hold.
    2. On OpenBSD with `allowLoopback = false`, `"inet"` is excluded from `pledgePromises`, and
       when `strict = true` as well, `"wpath"` and `"cpath"` are also excluded.
    3. On FreeBSD, Capsicum `cap_enter()` is enabled iff `strict = true ∧ allowLoopback = false`. -/
theorem bsd_confinement_no_new_privs_and_fail_closed
    (osTarget : BsdTargetOs) (strict allowLoopback : Bool)
    (memBytes roCount rwCount : Nat) :
    let p := buildBsdConfinementPosture osTarget strict allowLoopback memBytes roCount rwCount
    p.noNewPrivs = true ∧
    p.rlimitCoreZero = true ∧
    p.failClosed = true ∧
    (osTarget = .OpenBsd → allowLoopback = false →
      ∃ proms, p.pledgePromises = some proms ∧ "inet" ∉ proms ∧
        (strict = true → "wpath" ∉ proms ∧ "cpath" ∉ proms)) ∧
    (osTarget = .FreeBsd → (p.capsicumEnabled = true ↔ strict = true ∧ allowLoopback = false)) := by
  cases osTarget with
  | OpenBsd =>
    refine ⟨rfl, rfl, rfl, ?_, fun h => by cases h⟩
    intro _ hNoLb
    cases strict with
    | false =>
      refine ⟨["stdio", "rpath", "wpath", "cpath", "proc", "exec"], ?_, by decide, fun h => by cases h⟩
      simp [buildBsdConfinementPosture, hNoLb]
    | true =>
      refine ⟨["stdio", "rpath", "proc", "exec"], ?_, by decide, fun _ => by decide⟩
      simp [buildBsdConfinementPosture, hNoLb]
  | FreeBsd =>
    refine ⟨rfl, rfl, rfl, (fun h => by cases h), ?_⟩
    intro _
    simp [buildBsdConfinementPosture]
  | NetBsd =>
    exact ⟨rfl, rfl, rfl, (fun h => by cases h), (fun h => by cases h)⟩
  | Other n =>
    exact ⟨rfl, rfl, rfl, (fun h => by cases h), (fun h => by cases h)⟩

/-! ### Non-Vacuity Witnesses (`rfl` / `decide`) -/

section NonVacuityWitnesses

example :
    sanitizeFirewallPreservedPorts [0, 5000, 1080, 445, 53, 5005, 5005, 3030] = [5005, 3030] := by
  rfl

example :
    evalBpf hardenedBpfX64 ⟨41, AUDIT_ARCH_X86_64, 2⟩ = some (seccompRetErrno LINUX_EACCES) ∧
    evalBpf hardenedBpfX64 ⟨321, AUDIT_ARCH_X86_64, 0⟩ = some (seccompRetErrno LINUX_EPERM) ∧
    evalBpf hardenedBpfX64 ⟨435, AUDIT_ARCH_X86_64, 0⟩ = some (seccompRetErrno LINUX_ENOSYS) ∧
    evalBpf hardenedBpfX64 ⟨1, AUDIT_ARCH_AARCH64, 0⟩ = some SECCOMP_RET_KILL_PROCESS := by
  decide

example :
    evalBpf vpatchBpfX64 ⟨41, AUDIT_ARCH_X86_64, 17⟩ = some (seccompRetErrno LINUX_EAFNOSUPPORT) ∧
    evalBpf vpatchBpfX64 ⟨41, AUDIT_ARCH_X86_64, 2⟩ = some SECCOMP_RET_ALLOW := by
  decide

end NonVacuityWitnesses

end AgentOctopusFormal
