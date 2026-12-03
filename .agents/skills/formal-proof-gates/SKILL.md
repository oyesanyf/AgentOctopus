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
