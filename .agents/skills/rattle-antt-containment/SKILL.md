---
name: rattle-antt-containment
description: Maintain and verify AgentOctopus's additive Rattle + AnTT containment specification (formal/rattle_containment/) and monotonic Linux x86-64 IPC sidecar (src/security/rattle_sidecar.rs) in sync with formal/rust_kernel/.
---

# Rattle + AnTT Containment Workflow

Use this skill whenever modifying containment invariants in `formal/rust_kernel/src/lib.rs`, `formal/rattle_containment/`, or `src/security/rattle_sidecar.rs`.

## Non-Negotiable Rules

1. **Strictly Additive & Monotonic (Tighten-Only)**:
   - Rattle/AnTT is an x86-64 Linux research-preview sidecar oracle.
   - `combine_monotonic_verdict(rust_verdict, rattle_verdict)` MUST NEVER weaken a `Deny` or `Quarantine` from `formal/rust_kernel/` (Verus / Lean 4 / Kani / Bend 2).
2. **Cross-OS & Windows MSI Honesty**:
   - Windows/macOS builds must never fail when Bazel/Rattle is absent; report `RattleSidecarStatus::StandbyLinuxSidecarRequired` unless a Linux/WSL2/Docker sidecar executable is explicitly configured and reachable.
3. **SHA-256 Pinning & Escape-Hatch Hygiene**:
   - After editing `formal/rattle_containment/antt/ContainmentSpec.antt` or `formal/rattle_containment/src/containment_gate.rt`, update their SHA-256 digests in `formal/proof_manifest.json` AND `src/security/formal_verification_signals.rs`, and run `cargo test --offline -j 1 --test formal_verification_signals_tests --test rattle_sidecar_tests`.
4. **No Unchecked Escape Hatches**:
   - Never introduce `admit`, `sorry`, `unsafe`, or `todo` in `.antt` or `.rt` files.
