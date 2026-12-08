# Offline R8 `UnifiedSecurityShield` Autoresearch Calibration Program

## 1. Strict Containment & Non-Mutation Boundary

This calibration loop is **strictly confined to offline R8 `UnifiedSecurityShield` hyperparameter and weight calibration**.

### Immutable Runtime Components (NEVER Mutate)
- `src/security/latent_shield.rs` (core `LatentWorldModel`, `SbomSupplyChainGuard`, `AgentRuntimeGuard`, fail-closed bounds, and `DEFAULT_EMBEDDED_WEIGHTS_JSON` loader)
- `src/security/latent_shield_weights.json` (compile-time embedded production default weights)
- `src/containment_ring/`, `src/security/cedar_arm/`, `src/security/wasm_tier1.rs`
- `src/security/linux_sandbox.rs`, `src/security/windows_sandbox.rs`, `src/security/macos_sandbox.rs`, `src/security/bsd_sandbox.rs`
- `src/security/kernel_patcher/`, `src/security/virtual_patch_shield.rs`, `src/security/rea_binary_gate.rs`, `src/security/rasp/`
- `src/sentinel_ring/`, `src/deterministic/`, `src/enclave/`, `src/cli/run.rs`, `src/cli/mod.rs`

### Strictly Scoped Mutable Target
- `config/r8_calibration_params.json` (`R8CalibrationParams`)
- Output artifacts inside the caller-specified `--out-dir`:
  - `best_latent_shield_weights.json` (usable with `octopus sbom-guard --latent-weights <PATH>` and `octopus run --latent-weights <PATH>`)
  - `r8_autoresearch_results.tsv`
  - `r8_autoresearch_history.jsonl`

## 2. Validated Hyperparameter Schema (`R8CalibrationParams`)

| Field | Valid Bounds | Description |
|---|---|---|
| `seed` | `u64` | Deterministic PRNG seed for `StdRng` initialization and trajectory sampling |
| `sbom_epochs` | `20..=120` | Training epochs for `SbomSupplyChainGuard` `LatentWorldModel` |
| `rt_epochs` | `20..=120` | Training epochs for `AgentRuntimeGuard` `LatentWorldModel` |
| `sbom_lr` | `0.005..=0.10` | Initial learning rate for SBOM world-model `train_step` |
| `rt_lr` | `0.005..=0.10` | Initial learning rate for runtime world-model `train_step` |
| `sbom_threshold_mult` | `1.1..=2.5` | Multiplier applied to clean P98 SBOM surprise |
| `rt_threshold_mult` | `1.1..=2.5` | Multiplier applied to clean max runtime surprise |

All training runs exclusively through public `LatentWorldModel::train_step`, keeping `runtime_model` anchored solely on `child_procs_norm == 0.0` normal trajectories so predictor surprise stays elevated on `child_procs_norm > 0.0` breakouts.

## 3. Hard Safety Invariant & Objective Function

- **Hard Gate**: `benign_fp == 0 && attack_fn == 0` across all immutable benign and red-team SBOM + RuntimeTelemetry scenarios. Any candidate violating either condition is immediately marked `discard`.
- **Integrity Gate**: Every candidate JSON weight artifact must pass `UnifiedSecurityShield::parse_weights_json_bounded` and `validate_integrity()`.
- **Continuous Margin Objective (`margin_score`)**: Among candidates passing the hard gate, maximize normalized separation between red-team attack surprise and threshold while preserving clean benign headroom (`1.0 - benign_surprise / threshold`) and tight thresholds.
- **Keep/Discard Ratchet**: Keep only candidates with `gate_passed == true && margin_score > best_score + 1e-4`.

## 4. Local-Only Dual-Mode Proposer

1. **Deterministic Seeded Mutator (Default)**: Coordinate + multi-parameter perturbation using `StdRng` seeded by `budget.seed`.
2. **Optional Local Ollama Proposer (`--use-llm`)**: Probes `http://127.0.0.1:11434/api/tags` with a strict `400ms` timeout and falls back immediately to the deterministic mutator if Ollama is offline, slow, or produces invalid parameters.
