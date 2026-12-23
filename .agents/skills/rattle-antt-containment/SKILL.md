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

## LeanGate Rattle / AnTT Integration (`formal/leangate.json`)

5. **CLI-Only Contract Locking (`leangate rattle-lock`)**:
   - `formal/rattle_containment/contracts.sha256.json` is generated and updated solely via CLI (`leangate rattle-lock --config formal/leangate.json`), pinning all 5 `#[total]` functions (`requires`/`ensures`) in `src/containment_gate.rt`, `BUILD.bazel`, and `antt/ContainmentSpec.antt`.
   - `leangate lock-spec`, `leangate rattle-lock`, and `leangate provision` are CLI-only and intentionally **never** exposed via `leangate mcp` (which exposes only the 5 read/verify-only tools: `leangate_verify`, `leangate_security_scan`, `leangate_check_hygiene`, `leangate_audit_axioms`, `leangate_rattle_verify`).
6. **Advisory Research-Preview Contract (`advisory_research_preview: true`)**:
   - Both `leangate.json` (`rattle.advisory_research_preview: true`) and reports from `leangate rattle`, `leangate verify --backend rattle|both`, and MCP `leangate_rattle_verify` always carry `"advisory_research_preview": true`.
   - Rattle/AnTT results are non-authoritative research previews and never override or weaken the Lean 4 kernel gate (`#print axioms` allowlist `{propext, Classical.choice, Quot.sound}`), Verus, Kani, or Bend 2.
7. **WSL2 Smart App Control Fallback & `task-220` Provisioning Status**:
   - On Windows 11 hosts enforcing Smart App Control (`os error 4551` / `0xC0E90002`), `rattle.use_wsl: true` in `formal/leangate.json` and `octopus-formal-verifier verify-leangate` route execution through WSL2 (`$HOME/.local/bin/leangate`) with isolated `ANTT_CACHE_DIR` / `XDG_CACHE_HOME`.
   - Under WSL2 `task-220` (`scripts/provision_wsl_tools.sh --rattle`), 13/14 tools are provisioned including `antt` (`$HOME/.local/bin/antt`), while upstream `rattle` (`bootstrap.sh`) may still be pending/missing. When `rattle` is absent, `--backend lean4` continues to pass the authoritative Lean 4 gate, whereas `--backend rattle` or `--backend both` gates cleanly and fails closed at `stage_reached: "rattle:toolchain_discovery"` with `"advisory_research_preview": true`.
   - Commands:
     ```bash
     leangate rattle-lock --config formal/leangate.json
     leangate rattle --config formal/leangate.json
     leangate verify --config formal/leangate.json --backend both
     cargo run --bin octopus-formal-verifier -- verify-leangate --config formal/leangate.json --backend both
     ```
