# AgentOctopus Workspace Grounding Rules (`AGENTS.md`)

Single source of truth for AI coding agents working in `AgentOctopus` (`oyesanyf/AgentOctopus`). Do not create duplicate `GEMINI.md` copies.

---

## 1. Non-Negotiable Architectural Invariants

1. **100% Deterministic Containment Authority**:
   - Every security `allow`/`deny`/`quarantine` decision MUST be enforced deterministically at the host, binary, syscall, proxy, or process boundary.
   - Any learned, statistical, or RL module (`src/security/latent_shield`, `src/security/rl_defense`) is strictly **monotonic / tighten-only** or **advisory-only (`enabled: false` by default)** and may NEVER weaken or override a deterministic deny.
2. **Fail-Closed Everything**:
   - Missing/invalid policies, symlinked config/artifact paths, oversized JSON/log inputs, non-finite floats (`NaN`/`Inf`), failed Bend 2 proof checks, or tripped `KillSwitch` / Ring-4 `SentinelSupervisor` MUST fail closed (`Deny` or `Quarantine`, never silently pass).
3. **Dual Formal Proof Gates Must Stay Verified**:
   - **Bend 2 (`bend/`)**: `bend/LAWS.bend`, `bend/Containment.bend`, `bend/PROOF.bend`, and compiled `bend/dist/{containment.c,containment.mjs,PROOF.bendtt}` define **50 formal laws** (including the 6 `ReplicationOp` anti-replicator laws). All 6 SHA-256 digests are pinned in `src/security/bend_proof_gate.rs`. Never introduce `@unsafe` or `?TODO`.
   - **Lean 4 (`formal/`)**: 15 modules under `formal/AgentOctopusFormal/` checked by `lake build` and `AxiomAudit.lean`. Zero `sorry`, zero `sorryAx`, zero custom axioms beyond `{propext, Classical.choice, Quot.sound}`.
4. **Zero Hardcoded or Tautological Benchmark Passes**:
   - Never hardcode `"blocked": true` or fake passing results in any benchmark, API route, or test runner (`src/web/standalone_test_runner.rs`, `src/security/atlas_arm/test_generator.rs`, `src/web/api.rs`).
   - Every adversarial test suite MUST execute real security engines AND include matched benign negative controls (false-positive checks).
   - Air-gapped/offline API lookups (e.g., OSV) MUST honestly report `OFFLINE_API_UNREACHABLE`, never fake `0 vulnerabilities`.
5. **Standalone Windows MSI Compatibility**:
   - Production binaries (`start.exe`, `octopus.exe`, `agent_octopus.exe`) run installed under `%LOCALAPPDATA%\AgentOctopus` WITHOUT the source repository or Python scripts on disk.
   - All Web UI test suites (`ROGUE-AI Bench` 161 scenarios / 322 checks, combined `ALL` 745 checks, MITRE ATLAS 208, Anti-Replicator 5 upgrades) MUST execute natively in-process via `src/web/standalone_test_runner.rs` and `src/web/rogue_bench_catalog.rs`.
   - All authenticated Web UI download actions MUST use token-authenticated `fetch()` (`downloadAuthenticatedFile`), never bare `<a href="/api/...">` links (which return HTTP 401).

---

## 2. Core Codebase Grounding Map

| Subsystem | Source Path | Primary Test Target |
| --- | --- | --- |
| Unified Deterministic Agent Harness & CLI | `src/harness.rs`, `src/cli/mod.rs` (`octopus harness`) | `tests/agent_harness_tests.rs` |
| Upgrade 1: LAN/IoT Lateral-Movement Blocker | `src/security/host_network_isolation.rs`, `src/security/active_sockets.rs` | `tests/anti_replicator_hardening_tests.rs` |
| Upgrade 2: Model-Weight & Self-Copy Guard | `src/security/file_lineage.rs`, `src/security/dlp_lineage.rs`, `src/security/exec_sensor.rs` | `tests/anti_replicator_hardening_tests.rs` |
| Upgrade 3: Persistence & 24h–7d Drift Watchdog | `src/security/persistence_watchdog.rs`, `src/cli/proxy.rs`, `src/security/active_sockets.rs` | `tests/anti_replicator_hardening_tests.rs` |
| Upgrade 4: Outbound Prompt-Worm + Bend 2 `ReplicationOp` | `src/security/agentjacking_guard.rs`, `src/security/bend_proof_gate.rs`, `bend/*.bend` | `tests/anti_replicator_hardening_tests.rs`, `tests/bend_proof_gate_tests.rs` |
| Upgrade 5: Optional Micro-VM Isolation Tier | `src/security/microvm_runner.rs`, `src/cli/run.rs` | `tests/anti_replicator_hardening_tests.rs` |
| Full 161-Scenario ROGUE-AI Bench & 825-Check `ALL` | `src/web/rogue_bench_catalog.rs`, `src/web/standalone_test_runner.rs` | `tests/rogue_bench_ui_integration_tests.rs` |
| AI Monitorability & Evasion Defenses (UK AISI) | `src/security/monitorability/`, `src/harness.rs` | `tests/ai_monitorability_bench_tests.rs` |
| Web Dashboard API & Embedded UI | `src/web/api.rs`, `src/web/server.rs`, `src/web/static_files.rs` | `tests/rogue_bench_ui_integration_tests.rs` |
| Lean 4 Formal Coupling & Temporal Cedar | `formal/AgentOctopusFormal/`, `src/security/cedar_arm/` | `tests/lean_formal_coupling_tests.rs` |

---

## 3. Workspace Grounding Skills (`.agents/skills/`)

Load the relevant skill before executing specialized workflows:
- `agent-harness-grounding`: Running/extending `src/harness.rs`, `octopus harness doctor|check|eval`, Merkle audit checkpoints, and opt-in Antigravity `PreToolUse` hooks.
- `auto-compact-guard`: Automated `PreInvocation`/`Stop` transcript & low-RAM monitoring, secret-scrubbed handoff digests, and one-command `ConversationService` session rollover.
- `anti-replicator-defense`: Modifying or verifying the 5 anti-replicator upgrades and 4 host/network hardening controls.
- `formal-proof-gates`: Editing Bend 2 (`bend/*.bend`) or Lean 4 (`formal/`) proofs, recompiling artifacts, and updating SHA-256 manifests safely.
- `benchmark-accuracy-audit`: Auditing ROGUE-AI Bench (161 scenarios / 322 checks), combined `ALL` (825 checks), MITRE ATLAS 208 negative controls, and standalone MSI parity.

---

## 4. Build, Verification & CI Discipline

- **Low-RAM Safe Rust Builds (`<= 16 GB` hosts)**:
  Always set process-scoped `$env:CARGO_BUILD_JOBS = "1"` and `$env:CARGO_INCREMENTAL = "0"`, and run targeted `--offline -j 1 --test <target>` runs rather than parallel workspace compilation.
- **Pre-Push Gate (Matches GitHub Actions CI)**:
  1. `cargo fmt -- --check`
  2. `cargo clippy --offline -j 1 --all-targets --all-features -- -D warnings -A clippy::bool_assert_comparison -A clippy::doc_lazy_continuation -A clippy::field_reassign_with_default -A clippy::const_is_empty -A clippy::type_complexity -A clippy::too_many_arguments -A clippy::needless_borrows_for_generic_args -A clippy::upper_case_acronyms -A clippy::unnecessary_cast`
  3. Targeted integration tests (`agent_harness_tests`, `anti_replicator_hardening_tests`, `bend_proof_gate_tests`, `rogue_bench_ui_integration_tests`).
  4. Cross-OS `#[cfg(windows)]` hygiene: gate Windows-only constants and test imports inside `#[cfg(windows)]` so Linux/macOS CI never fails `-D dead-code` or `-D unused-imports`.
- **Forbidden Commits**: Never stage `.env*`, `*.db`, `deploy/*.msi`, `target/`, `logs/`, or temporary scratch files.
- **Browser Safety**: Never click `Disconnect Internet` or `Engage Host KillSwitch` during automated dashboard verification.
