# AgentOctopus Rattle + AnTT Containment Sidecar (Additive 10th Prover)

This directory contains AgentOctopus's **additive, strictly monotonic (tighten-only)** Rattle + AnTT containment specification and policy gate:

- `antt/ContainmentSpec.antt` — Dependent-type specification in AnTT mirroring `formal/rust_kernel/src/lib.rs` (Primitives 1–7: No-Break-In, No-Break-Out, Monotonic Tightening, Fail-Closed Absorbing, and HTTP/1.1 anti-smuggling + non-zero `CONNECT` port).
- `src/containment_gate.rt` — `#[total]` Rattle functions annotated with `requires` / `ensures` contracts targeting freestanding x86-64 Linux executables.
- `BUILD.bazel` — Bazel build targets for x86-64 Linux / Docker verification.

## Threat Model & Non-Weakening Guarantee

Per upstream `anthropics/rattle` guidance, Rattle and AnTT are research previews targeting x86-64 Linux only and must **never** be the sole production security authority.

In AgentOctopus:
1. Primary deterministic containment authority stays in the Cargo-integrated `#![no_std]` `formal/rust_kernel/` (proven by **Verus**, **Lean 4**, **Kani**, **Dafny**, **F\***, **Rocq**, **Isabelle/HOL**, and **Bend 2**).
2. `src/security/rattle_sidecar.rs` invokes the compiled Rattle Linux binary (or WSL2/Docker wrapper) strictly via **`combine_monotonic`**:
   - A `Deny` or `Quarantine` from `formal/rust_kernel/` can **never** be weakened by Rattle.
   - A `Deny` or `Quarantine` from Rattle tightens the Rust decision.
   - On Windows without a configured Linux/WSL2/Docker sidecar binary, AgentOctopus honestly reports `STANDBY_LINUX_SIDECAR_REQUIRED`.
3. Both `antt/ContainmentSpec.antt` and `src/containment_gate.rt` are SHA-256 pinned in `formal/proof_manifest.json` and `src/security/formal_verification_signals.rs`.
