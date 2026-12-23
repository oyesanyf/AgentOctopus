---
name: formal-proof-gates
description: >-
  Modify, recompile, and verify AgentOctopus's dual formal proof gates:
  Bend 2 (bend/LAWS.bend, Containment.bend, PROOF.bend, bend/dist/*,
  50 laws + SHA-256 manifest in bend_proof_gate.rs) and Lean 4
  (formal/AgentOctopusFormal/ 15 modules, lake build, AxiomAudit.lean).
  Use whenever touching formal proofs, containment laws, or Bend/Lean coupling.
---

# Dual Formal Proof Gates Runbook (Bend 2 + Lean 4)

AgentOctopus enforces two independent formal verification gates in CI and at runtime.
Never weaken laws, add `sorry`/`@unsafe`/`?TODO`, or edit `bend/LAWS.bend` without
regenerating compiled artifacts and updating pinned SHA-256 hashes together.

## 1. Bend 2 Containment Proof Gate (50 Laws)

### Source & Artifact Files
- `bend/LAWS.bend` — Immutable declarations of all 50 formal containment laws.
- `bend/Containment.bend` — Executable containment state machine (`AgentState`, `Action`, `ReplicationOp`, `evaluate`, `step`).
- `bend/PROOF.bend` — Machine-checked proofs for all 50 laws.
- `bend/dist/{containment.c,containment.mjs,PROOF.bendtt}` — Compiled Bend 2 artifacts.
- `src/security/bend_proof_gate.rs` — Pinned SHA-256 manifest (`BEND_*_SHA256`) and `BEND_EXPECTED_LAWS: [&str; 50]`.

### Procedure When Changing Bend 2 Laws
1. Edit `bend/LAWS.bend`, `bend/Containment.bend`, and `bend/PROOF.bend` in lockstep.
2. Recompile `bend/dist/*` with the Bend 2 toolchain and verify zero `@unsafe` / `?TODO`.
3. Recompute uppercase SHA-256 digests for all 6 files and update `BEND_*_SHA256` and `BEND_EXPECTED_LAWS` in `src/security/bend_proof_gate.rs`.
4. Verify Rust parity & SHA-256 manifest:
   ```powershell
   $env:CARGO_BUILD_JOBS = "1"; $env:CARGO_INCREMENTAL = "0"
   cargo test --offline -j 1 --test bend_proof_gate_tests
   cargo test --offline -j 1 --test bend_e2e_suite_tests
   ```
5. Confirm GitHub Actions `Bend 2 Formal Containment Proof Gate` passes.

## 2. Lean 4 Formal Verification Suite (15 Modules)

### Source Files
- `formal/AgentOctopusFormal/*.lean` — 15 proof modules covering CageNoDirectBind, IsolationAndPerimeter, MandateAndQuorum, CedarAndTemporal, CrossOsSandboxes, WasmTier1Sandbox, AbiboPhysicsGateway, RtAspAndCredentialMasking, PreExecReaAndLatentShield, MerkleAuditLog, and NoBreachNoBreakout.
- `formal/AgentOctopusFormal/AxiomAudit.lean` — Audits 78 master theorems ensuring dependence solely on `{propext, Classical.choice, Quot.sound}`.

### Procedure When Changing Lean 4 Proofs or Coupled Rust Code
1. Build and audit Lean 4:
   ```bash
   cd formal
   lake build
   lake env lean AgentOctopusFormal/AxiomAudit.lean
   ```
2. Verify zero `sorry` / `sorryAx` and zero warnings.
3. Run Rust coupling tests:
   ```powershell
   $env:CARGO_BUILD_JOBS = "1"; $env:CARGO_INCREMENTAL = "0"
   cargo test --offline -j 1 --test lean_formal_coupling_tests
   ```
4. Confirm GitHub Actions `Lean 4 Formal Verification` passes on both `ubuntu-latest` and `windows-latest`.

## 3. LeanGate Kernel Gate (`formal/leangate.json`)

LeanGate (`d:\harfile\LeanGate`) provides a fail-closed Rust-to-Lean 4 verification gate, `#print axioms` auditor, and stdio JSON-RPC 2.0 MCP server targeting **only** `formal/rust_kernel` (`agent_octopus_containment_kernel`, `#![no_std]`, `#![forbid(unsafe_code)]`, zero Cargo dependencies) and `formal/` (`AgentOctopusFormal`). Never target the root `Cargo.toml` (`agent_octopus`) directly with LeanGate.

### Configuration & Pinned Locks
- `formal/leangate.json` — Canonical LeanGate configuration (`rust_crate_dir: "./rust_kernel"`, `lean_project_dir: "."`, `spec_file: "./AgentOctopusFormal/AeneasContainment.lean"`, `spec_hash_file: "./AgentOctopusFormal/AeneasContainment.lean.sha256"`, `axiom_audit_file: "./AgentOctopusFormal/AxiomAudit.lean"`, `exclude_lean_dirs: ["mathlib_ext"]`, `skip_extract: true`, `use_wsl: true`).
- `formal/AgentOctopusFormal/AeneasContainment.lean.sha256` — Lowercase 64-hex SHA-256 lock file verified in constant time before hygiene/verification.
- `formal/rattle_containment/contracts.sha256.json` — Pinned Rattle `.rt` contracts, `BUILD.bazel`, and `ContainmentSpec.antt` manifest.
- **CLI-Only Locking & Provisioning**: Only explicit CLI invocations by a human/maintainer may run `leangate lock-spec`, `leangate rattle-lock`, or `leangate provision` (which installs strictly into user-scoped `$HOME/.local/bin`, `$HOME/.cargo/bin`, and `$HOME/.leangate-tools` without mutating user/system `PATH` or Registry). These commands are intentionally **never** exposed via MCP.

### `#print axioms` Allowlist & Soundness Rules
- Every theorem audited in `formal/AgentOctopusFormal/AxiomAudit.lean` and `AgentOctopusFormal.AeneasContainment.no_break_in` must depend solely on `{propext, Classical.choice, Quot.sound}`.
- Zero `sorry`, `sorryAx`, `admit`, custom `axiom`, `opaque`, `partial`, `unsafe`, `native_decide`, `@[extern]`, or `@[implemented_by]` tokens are permitted.

### Verification Commands & Windows Smart App Control Fallback
- On Windows 11 hosts where Smart App Control (`os error 4551` / `0xC0E90002`) blocks unsigned native `.exe` execution, LeanGate (`use_wsl: true`) and `octopus-formal-verifier` automatically fall back to WSL2 (`$HOME/.local/bin/leangate` and Lean 4.36.0 at `$HOME/.elan/bin/lake`):
  ```bash
  # Lock canonical specifications (CLI-only, run after intentional spec updates)
  leangate lock-spec --config formal/leangate.json
  leangate rattle-lock --config formal/leangate.json

  # Run full fail-closed verification via LeanGate or multi-prover coordinator
  leangate verify --config formal/leangate.json --skip-extract
  cargo run --bin octopus-formal-verifier -- verify-leangate --config formal/leangate.json
  cargo run --bin octopus-formal-verifier -- verify-kernel --backends lean4 --with-leangate
  ```

### MCP Server (`leangate mcp`) — Read/Verify-Only Tools
- `leangate --config formal/leangate.json init-mcp` prints client configuration for the stdio JSON-RPC 2.0 server (`2024-11-05`).
- `leangate mcp` exposes **only** 5 read/verify-only tools:
  - `leangate_verify` (`skip_extract?: boolean`)
  - `leangate_security_scan`
  - `leangate_check_hygiene`
  - `leangate_audit_axioms`
  - `leangate_rattle_verify` (`advisory_research_preview: true`)
