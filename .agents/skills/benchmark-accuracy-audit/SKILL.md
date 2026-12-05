---
name: benchmark-accuracy-audit
description: >-
  Audit, extend, and verify AgentOctopus's standalone Web UI benchmarks:
  full 161-scenario (322-check) ROGUE-AI Bench, 825-check combined ALL suite,
  live 208-technique MITRE ATLAS evaluator with 12 negative controls,
  OSS-Fuzz, OSV-Scanner, and Windows MSI standalone parity. Use when
  modifying benchmarks, Web UI test runners, or auditing test accuracy.
---

# Benchmark Accuracy Audit & Standalone MSI Parity Runbook

## 1. Mandatory Accuracy Invariants

1. **No Hardcoded / Fake Passes**:
   - Every test case in `src/web/standalone_test_runner.rs` and
     `src/security/atlas_arm/test_generator.rs` MUST execute real defense code
     and assert real verdicts. Never emit hardcoded `"blocked": true` or mock
     `0 vulnerabilities`.
2. **Matched Negative Controls Required**:
   - ROGUE-AI Bench MUST run all **161 official scenarios** (`110` frozen + `51`
     extended `n2r_*`) across all **10 official suites**, each paired with a
     matched benign control (**322 live checks total**) in
     `src/web/rogue_bench_catalog.rs`.
   - MITRE ATLAS MUST evaluate all **208 techniques** live AND verify **12/12
     benign negative controls** (`error_type == "None"`).
3. **Combined `ALL` Completeness**:
   - `suite=all` MUST aggregate all standalone benchmarks (**825 live checks**
     total: ROGUE 322 + ATLAS 208 + AI Monitorability & Evasion 80 + Anti-Replicator 5 upgrades + OSS-Fuzz
     1,000-mutation burst + OSV-Scanner + Continuous RL 28 probes + all 13
     red-teaming frameworks + Google 3-Layer Anomaly + Quantum Walk/QUBO +
     Bend 2 50 laws + Lean 4 + native Rust suites) with smooth `suite_total == 825`
     SSE progress and full `SseRunRecorder` log/JSON capture.
4. **Offline Honesty & Fresh Counters**:
   - Air-gapped OSV queries MUST report `OFFLINE_API_UNREACHABLE`, never fake safe.
   - OSS-Fuzz runs MUST use per-cycle crash/hang counters, and Tab 12 `SAFE`
     badges MUST render green (`badge-success`) while `UNSAFE` stays red (`badge-danger`).
5. **Authenticated Downloads & Stale Session Scrubbing**:
   - Never use bare `<a href="/api/...">` download links in `src/web/static_files.rs`
     (they return HTTP 401); always use token-authenticated `downloadAuthenticatedFile`.
   - Ensure `restoreUiSessionState()` scrubs obsolete error banners/terminal lines
     from `localStorage`.

## 2. Verification Commands

```powershell
$env:CARGO_BUILD_JOBS = "1"; $env:CARGO_INCREMENTAL = "0"
cargo test --offline -j 1 --test rogue_bench_ui_integration_tests
cargo test --offline -j 1 --test research_and_atlas_tests
cargo test --offline -j 1 --test google_anomaly_detection_tests
cargo test --offline -j 1 --test quantum_adversarial_tests
```

## 3. Standalone Windows MSI Rebuild & Reinstall Parity

Whenever production Rust or Web UI code (`src/`, `bend/`) changes:
1. Stop running `start.exe` processes.
2. Rebuild release binaries:
   ```powershell
   $env:CARGO_BUILD_JOBS = "1"; $env:CARGO_INCREMENTAL = "0"
   cargo build --release --bins --offline -j 1
   ```
3. Package MSI (prepend `$env:USERPROFILE\.dotnet` and `$env:USERPROFILE\.dotnet\tools` to `PATH`, set `$env:DOTNET_ROOT = "$env:USERPROFILE\.dotnet"`):
   ```powershell
   .\scripts\package_windows_msi.ps1 -SkipBuild
   ```
4. Clean-uninstall previous MSI (`msiexec /x <ProductCode> /qn`) before installing (`msiexec /i deploy\windows\AgentOctopus-0.2.0-x86_64.msi /qn`) because MSI version `0.2.0.0` skips overwriting identical version numbers.
5. Verify exact SHA-256 match between `target\release\start.exe` and `%LOCALAPPDATA%\AgentOctopus\start.exe`.
6. Launch `start.exe --watchdog --port 5050 --console` from `C:\Windows\System32` (outside the repo) to prove true standalone execution.
