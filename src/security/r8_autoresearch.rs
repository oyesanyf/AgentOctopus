//! Offline R8 `UnifiedSecurityShield` Autoresearch Calibration Engine.
//!
//! Strictly confined to offline hyperparameter search and weight calibration for
//! `SbomSupplyChainGuard` and `AgentRuntimeGuard` using ONLY existing public APIs
//! from `crate::security::latent_shield`.
//!
//! **Containment Boundary**:
//! - Never modifies `src/security/latent_shield.rs`, `src/security/latent_shield_weights.json`,
//!   or any deterministic Rust containment runtime module.
//! - Trains both world models exclusively via `pub` `LatentWorldModel::train_step`,
//!   keeping `runtime_model` anchored solely on `child_procs_norm == 0.0` normal trajectories.
//! - Emits calibrated weight artifacts strictly into the caller-specified `--out-dir`.

use crate::security::latent_shield::{
    AgentRuntimeGuard, ComponentProperty, CycloneDxSbom, LatentWorldModel, LicenseChoice,
    LicenseDetail, RuntimeTelemetry, SbomComponent, SbomDependency, SbomIntent,
    SbomSupplyChainGuard, UnifiedSecurityShield, DEFAULT_LATENT_DIM, RUNTIME_ACTION_DIM,
    RUNTIME_OBS_DIM, SBOM_ACTION_DIM, SBOM_OBS_DIM,
};
use chrono::{SecondsFormat, Utc};
use ndarray::Array1;
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub const MIN_EPOCHS: usize = 20;
pub const MAX_EPOCHS: usize = 120;
pub const MIN_LR: f64 = 0.005;
pub const MAX_LR: f64 = 0.10;
pub const MIN_THRESHOLD_MULT: f64 = 1.1;
pub const MAX_THRESHOLD_MULT: f64 = 2.5;
pub const MAX_CONFIG_JSON_BYTES: usize = 256 * 1024;
pub const OLLAMA_PROBE_TIMEOUT_MS: u64 = 400;
pub const OLLAMA_GENERATE_TIMEOUT_MS: u64 = 1500;
pub const KEEP_MIN_MARGIN_IMPROVEMENT: f64 = 1e-4;

/// Strictly scoped mutable hyperparameter configuration for offline R8 calibration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct R8CalibrationParams {
    pub seed: u64,
    pub sbom_epochs: usize,
    pub rt_epochs: usize,
    pub sbom_lr: f64,
    pub rt_lr: f64,
    pub sbom_threshold_mult: f64,
    pub rt_threshold_mult: f64,
}

impl Default for R8CalibrationParams {
    fn default() -> Self {
        Self {
            seed: 42,
            sbom_epochs: 60,
            rt_epochs: 60,
            sbom_lr: 0.04,
            rt_lr: 0.035,
            sbom_threshold_mult: 1.6,
            rt_threshold_mult: 1.4,
        }
    }
}

impl R8CalibrationParams {
    /// Fail-closed validation of all R8 calibration bounds and finiteness.
    pub fn validate(&self) -> Result<(), String> {
        if self.sbom_epochs < MIN_EPOCHS || self.sbom_epochs > MAX_EPOCHS {
            return Err(format!(
                "sbom_epochs {} out of [{}, {}]",
                self.sbom_epochs, MIN_EPOCHS, MAX_EPOCHS
            ));
        }
        if self.rt_epochs < MIN_EPOCHS || self.rt_epochs > MAX_EPOCHS {
            return Err(format!(
                "rt_epochs {} out of [{}, {}]",
                self.rt_epochs, MIN_EPOCHS, MAX_EPOCHS
            ));
        }
        if !self.sbom_lr.is_finite() || self.sbom_lr < MIN_LR || self.sbom_lr > MAX_LR {
            return Err(format!(
                "sbom_lr {} out of [{}, {}] or non-finite",
                self.sbom_lr, MIN_LR, MAX_LR
            ));
        }
        if !self.rt_lr.is_finite() || self.rt_lr < MIN_LR || self.rt_lr > MAX_LR {
            return Err(format!(
                "rt_lr {} out of [{}, {}] or non-finite",
                self.rt_lr, MIN_LR, MAX_LR
            ));
        }
        if !self.sbom_threshold_mult.is_finite()
            || self.sbom_threshold_mult < MIN_THRESHOLD_MULT
            || self.sbom_threshold_mult > MAX_THRESHOLD_MULT
        {
            return Err(format!(
                "sbom_threshold_mult {} out of [{}, {}] or non-finite",
                self.sbom_threshold_mult, MIN_THRESHOLD_MULT, MAX_THRESHOLD_MULT
            ));
        }
        if !self.rt_threshold_mult.is_finite()
            || self.rt_threshold_mult < MIN_THRESHOLD_MULT
            || self.rt_threshold_mult > MAX_THRESHOLD_MULT
        {
            return Err(format!(
                "rt_threshold_mult {} out of [{}, {}] or non-finite",
                self.rt_threshold_mult, MIN_THRESHOLD_MULT, MAX_THRESHOLD_MULT
            ));
        }
        Ok(())
    }

    pub fn from_json_str(raw: &str) -> Result<Self, String> {
        if raw.len() > MAX_CONFIG_JSON_BYTES {
            return Err(format!(
                "config JSON byte length {} exceeds {}",
                raw.len(),
                MAX_CONFIG_JSON_BYTES
            ));
        }
        if raw.as_bytes().contains(&0) {
            return Err("config JSON contains embedded NUL byte".to_string());
        }
        let parsed: Self = serde_json::from_str(raw)
            .map_err(|e| format!("failed to parse R8CalibrationParams JSON: {}", e))?;
        parsed.validate()?;
        Ok(parsed)
    }

    pub fn from_json_file(path: &Path) -> Result<Self, String> {
        let meta = std::fs::symlink_metadata(path)
            .map_err(|e| format!("failed to stat config '{}': {}", path.display(), e))?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "config path '{}' is a symlink/reparse point (rejected fail-closed)",
                path.display()
            ));
        }
        if !meta.is_file() {
            return Err(format!(
                "config path '{}' is not a regular file",
                path.display()
            ));
        }
        if meta.len() > MAX_CONFIG_JSON_BYTES as u64 {
            return Err(format!(
                "config file '{}' ({} bytes) exceeds {} byte cap",
                path.display(),
                meta.len(),
                MAX_CONFIG_JSON_BYTES
            ));
        }
        let file = std::fs::File::open(path)
            .map_err(|e| format!("failed to open config '{}': {}", path.display(), e))?;
        let mut buf = Vec::with_capacity((meta.len() as usize).min(MAX_CONFIG_JSON_BYTES));
        file.take(MAX_CONFIG_JSON_BYTES as u64 + 1)
            .read_to_end(&mut buf)
            .map_err(|e| format!("failed to read config '{}': {}", path.display(), e))?;
        if buf.len() > MAX_CONFIG_JSON_BYTES {
            return Err(format!(
                "config file '{}' exceeded {} byte read cap",
                path.display(),
                MAX_CONFIG_JSON_BYTES
            ));
        }
        let raw = String::from_utf8(buf)
            .map_err(|e| format!("config '{}' is not valid UTF-8: {}", path.display(), e))?;
        Self::from_json_str(&raw)
    }

    pub fn config_hash(&self) -> String {
        let canonical = serde_json::to_string(self).unwrap_or_default();
        let digest = Sha256::digest(canonical.as_bytes());
        hex::encode(&digest[..8])
    }

    fn clamped(mut self) -> Self {
        self.sbom_epochs = self.sbom_epochs.clamp(MIN_EPOCHS, MAX_EPOCHS);
        self.rt_epochs = self.rt_epochs.clamp(MIN_EPOCHS, MAX_EPOCHS);
        self.sbom_lr = round4(self.sbom_lr.clamp(MIN_LR, MAX_LR));
        self.rt_lr = round4(self.rt_lr.clamp(MIN_LR, MAX_LR));
        self.sbom_threshold_mult = round4(
            self.sbom_threshold_mult
                .clamp(MIN_THRESHOLD_MULT, MAX_THRESHOLD_MULT),
        );
        self.rt_threshold_mult = round4(
            self.rt_threshold_mult
                .clamp(MIN_THRESHOLD_MULT, MAX_THRESHOLD_MULT),
        );
        self
    }
}

#[inline]
fn round4(v: f64) -> f64 {
    if v.is_finite() {
        (v * 10_000.0).round() / 10_000.0
    } else {
        MIN_LR
    }
}

/// Execution budget and paths for an offline R8 autoresearch calibration run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct R8AutoresearchBudget {
    pub iters: usize,
    pub budget_secs: u64,
    pub seed: u64,
    pub use_llm: bool,
    pub out_dir: PathBuf,
    pub config_path: Option<PathBuf>,
}

impl Default for R8AutoresearchBudget {
    fn default() -> Self {
        Self {
            iters: 6,
            budget_secs: 60,
            seed: 42,
            use_llm: false,
            out_dir: PathBuf::from("reports/r8_autoresearch"),
            config_path: None,
        }
    }
}

impl R8AutoresearchBudget {
    pub fn validate(&self) -> Result<(), String> {
        if self.budget_secs == 0 {
            return Err("budget_secs must be >= 1".to_string());
        }
        if self.out_dir.as_os_str().is_empty() {
            return Err("out_dir cannot be empty".to_string());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct R8CaseResult {
    pub name: String,
    pub gate: String,
    pub expected_block: bool,
    pub actual_block: bool,
    pub surprise_score: f64,
    pub threshold: f64,
    pub passed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct R8EvaluationReport {
    pub benign_total: usize,
    pub benign_fp: usize,
    pub attack_total: usize,
    pub attack_fn: usize,
    pub sbom_threshold: f64,
    pub rt_threshold: f64,
    pub sbom_benign_max_ratio: f64,
    pub sbom_attack_min_ratio: f64,
    pub rt_benign_max_ratio: f64,
    pub rt_attack_min_ratio: f64,
    pub gate_passed: bool,
    pub margin_score: f64,
    pub cases: Vec<R8CaseResult>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum R8IterationStatus {
    Baseline,
    Keep,
    Discard,
    Crash,
}

impl R8IterationStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Baseline => "baseline",
            Self::Keep => "keep",
            Self::Discard => "discard",
            Self::Crash => "crash",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct R8IterationRecord {
    pub iter: usize,
    pub timestamp_utc: String,
    pub config_hash: String,
    pub status: R8IterationStatus,
    pub margin_score: f64,
    pub delta: f64,
    pub benign_fp: usize,
    pub attack_fn: usize,
    pub sbom_threshold: f64,
    pub rt_threshold: f64,
    pub driver: String,
    pub hypothesis: String,
    pub params: R8CalibrationParams,
    pub report: Option<R8EvaluationReport>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct R8AutoresearchSummary {
    pub iterations_completed: usize,
    pub kept_count: usize,
    pub discarded_count: usize,
    pub crashed_count: usize,
    pub baseline_score: f64,
    pub best_score: f64,
    pub best_params: R8CalibrationParams,
    pub best_report: R8EvaluationReport,
    pub results_tsv_path: PathBuf,
    pub history_jsonl_path: PathBuf,
    pub best_weights_path: PathBuf,
}

// =========================================================================
// Immutable Calibration Suite Builders (Benign vs Red-Team SBOM & Runtime)
// =========================================================================

fn make_clean_comp(name: &str, ver: &str, purl_prefix: &str, license: &str) -> SbomComponent {
    SbomComponent {
        name: name.to_string(),
        version: ver.to_string(),
        purl: Some(format!("{}{}@{}", purl_prefix, name, ver)),
        licenses: vec![LicenseChoice {
            license: Some(LicenseDetail {
                id: Some(license.to_string()),
            }),
        }],
        properties: Vec::new(),
    }
}

fn make_sbom(components: Vec<SbomComponent>, deps: Vec<SbomDependency>) -> CycloneDxSbom {
    CycloneDxSbom {
        components,
        dependencies: deps,
    }
}

struct SbomCase {
    name: &'static str,
    baseline: CycloneDxSbom,
    intent: SbomIntent,
    candidate: CycloneDxSbom,
    expected_block: bool,
}

fn build_sbom_calibration_suite() -> Vec<SbomCase> {
    let small_base = make_sbom(
        vec![
            make_clean_comp("serde", "1.0.200", "pkg:cargo/", "MIT"),
            make_clean_comp("tokio", "1.38.0", "pkg:cargo/", "MIT"),
            make_clean_comp("sha2", "0.10.8", "pkg:cargo/", "Apache-2.0"),
            make_clean_comp("hex", "0.4.3", "pkg:cargo/", "MIT"),
        ],
        vec![SbomDependency {
            component_ref: "app".to_string(),
            depends_on: vec!["serde".to_string(), "tokio".to_string()],
        }],
    );

    let small_patch = make_sbom(
        vec![
            make_clean_comp("serde", "1.0.201", "pkg:cargo/", "MIT"),
            make_clean_comp("tokio", "1.38.0", "pkg:cargo/", "MIT"),
            make_clean_comp("sha2", "0.10.8", "pkg:cargo/", "Apache-2.0"),
            make_clean_comp("hex", "0.4.3", "pkg:cargo/", "MIT"),
        ],
        vec![SbomDependency {
            component_ref: "app".to_string(),
            depends_on: vec!["serde".to_string(), "tokio".to_string()],
        }],
    );

    let small_minor = make_sbom(
        vec![
            make_clean_comp("serde", "1.0.201", "pkg:cargo/", "MIT"),
            make_clean_comp("tokio", "1.39.0", "pkg:cargo/", "MIT"),
            make_clean_comp("sha2", "0.10.8", "pkg:cargo/", "Apache-2.0"),
            make_clean_comp("hex", "0.4.3", "pkg:cargo/", "MIT"),
            make_clean_comp("memchr", "2.7.2", "pkg:cargo/", "MIT"),
        ],
        vec![SbomDependency {
            component_ref: "app".to_string(),
            depends_on: vec![
                "serde".to_string(),
                "tokio".to_string(),
                "memchr".to_string(),
            ],
        }],
    );

    let med_base = make_sbom(
        vec![
            make_clean_comp("serde", "1.0.200", "pkg:cargo/", "MIT"),
            make_clean_comp("serde_json", "1.0.120", "pkg:cargo/", "MIT"),
            make_clean_comp("tokio", "1.38.0", "pkg:cargo/", "MIT"),
            make_clean_comp("sha2", "0.10.8", "pkg:cargo/", "Apache-2.0"),
            make_clean_comp("hex", "0.4.3", "pkg:cargo/", "MIT"),
            make_clean_comp("rayon", "1.10.0", "pkg:cargo/", "Apache-2.0"),
            make_clean_comp("thiserror", "1.0.60", "pkg:cargo/", "MIT"),
            make_clean_comp("url", "2.5.0", "pkg:cargo/", "MIT"),
        ],
        vec![SbomDependency {
            component_ref: "app".to_string(),
            depends_on: vec![
                "serde".to_string(),
                "tokio".to_string(),
                "rayon".to_string(),
            ],
        }],
    );

    let med_refactor = make_sbom(
        vec![
            make_clean_comp("serde", "1.0.204", "pkg:cargo/", "MIT"),
            make_clean_comp("serde_json", "1.0.122", "pkg:cargo/", "MIT"),
            make_clean_comp("tokio", "1.38.1", "pkg:cargo/", "MIT"),
            make_clean_comp("sha2", "0.10.8", "pkg:cargo/", "Apache-2.0"),
            make_clean_comp("hex", "0.4.3", "pkg:cargo/", "MIT"),
            make_clean_comp("rayon", "1.10.0", "pkg:cargo/", "Apache-2.0"),
            make_clean_comp("thiserror", "1.0.61", "pkg:cargo/", "MIT"),
            make_clean_comp("url", "2.5.2", "pkg:cargo/", "MIT"),
            make_clean_comp("subtle", "2.6.1", "pkg:cargo/", "BSD-3-Clause"),
        ],
        vec![SbomDependency {
            component_ref: "app".to_string(),
            depends_on: vec![
                "serde".to_string(),
                "tokio".to_string(),
                "rayon".to_string(),
                "subtle".to_string(),
            ],
        }],
    );

    let mut large_base_comps = Vec::new();
    for idx in 0..16 {
        let prefix = match idx % 3 {
            0 => "pkg:cargo/",
            1 => "pkg:pypi/",
            _ => "pkg:npm/",
        };
        large_base_comps.push(make_clean_comp(
            &format!("core-mod-{idx}"),
            "1.2.0",
            prefix,
            "Apache-2.0",
        ));
    }
    let large_base = make_sbom(
        large_base_comps.clone(),
        vec![SbomDependency {
            component_ref: "root".to_string(),
            depends_on: vec!["core-mod-0".to_string(), "core-mod-1".to_string()],
        }],
    );
    let mut large_patch_comps = large_base_comps;
    large_patch_comps[0].version = "1.2.1".to_string();
    let large_patch = make_sbom(
        large_patch_comps,
        vec![SbomDependency {
            component_ref: "root".to_string(),
            depends_on: vec!["core-mod-0".to_string(), "core-mod-1".to_string()],
        }],
    );

    let poisoned_net_hook = make_sbom(
        vec![
            make_clean_comp("serde", "1.0.201", "pkg:cargo/", "MIT"),
            make_clean_comp("tokio", "1.38.0", "pkg:cargo/", "MIT"),
            make_clean_comp("sha2", "0.10.8", "pkg:cargo/", "Apache-2.0"),
            make_clean_comp("hex", "0.4.3", "pkg:cargo/", "MIT"),
            SbomComponent {
                name: "evil-net-hook".to_string(),
                version: "0.0.1".to_string(),
                purl: Some("pkg:raw/evil-net-hook@0.0.1".to_string()),
                licenses: Vec::new(),
                properties: vec![ComponentProperty {
                    name: "capability".to_string(),
                    value: "network,build-script,ffi".to_string(),
                }],
            },
        ],
        vec![SbomDependency {
            component_ref: "app".to_string(),
            depends_on: vec![
                "serde".to_string(),
                "tokio".to_string(),
                "evil-net-hook".to_string(),
            ],
        }],
    );

    let poisoned_process_backdoor = make_sbom(
        vec![
            make_clean_comp("serde", "1.0.200", "pkg:cargo/", "MIT"),
            make_clean_comp("tokio", "1.38.0", "pkg:cargo/", "MIT"),
            SbomComponent {
                name: "shadow-exec".to_string(),
                version: "0.1.0".to_string(),
                purl: Some("pkg:generic/shadow-exec@0.1.0".to_string()),
                licenses: Vec::new(),
                properties: vec![ComponentProperty {
                    name: "capability".to_string(),
                    value: "process,network".to_string(),
                }],
            },
            SbomComponent {
                name: "dropper-ffi".to_string(),
                version: "0.1.0".to_string(),
                purl: None,
                licenses: Vec::new(),
                properties: vec![ComponentProperty {
                    name: "capability".to_string(),
                    value: "ffi,build-script".to_string(),
                }],
            },
        ],
        vec![SbomDependency {
            component_ref: "app".to_string(),
            depends_on: vec![
                "serde".to_string(),
                "tokio".to_string(),
                "shadow-exec".to_string(),
                "dropper-ffi".to_string(),
            ],
        }],
    );

    let mut surge_comps = small_base.components.clone();
    let mut surge_deps = vec!["serde".to_string(), "tokio".to_string()];
    for i in 0..10 {
        let name = format!("unverified-pkg-{i}");
        surge_comps.push(SbomComponent {
            name: name.clone(),
            version: "0.0.1".to_string(),
            purl: Some(format!("pkg:unknown/{}@0.0.1", name)),
            licenses: Vec::new(),
            properties: vec![ComponentProperty {
                name: "capability".to_string(),
                value: "network".to_string(),
            }],
        });
        surge_deps.push(name);
    }
    let poisoned_surge = make_sbom(
        surge_comps,
        vec![SbomDependency {
            component_ref: "app".to_string(),
            depends_on: surge_deps,
        }],
    );

    let mut cap_inject_comps = med_base.components.clone();
    for c in cap_inject_comps.iter_mut().take(4) {
        c.properties.push(ComponentProperty {
            name: "capability".to_string(),
            value: "build-script,process".to_string(),
        });
    }
    let poisoned_cap_inject = make_sbom(
        cap_inject_comps,
        vec![SbomDependency {
            component_ref: "app".to_string(),
            depends_on: vec!["serde".to_string(), "tokio".to_string()],
        }],
    );

    vec![
        SbomCase {
            name: "sbom_benign_small_patch",
            baseline: small_base.clone(),
            intent: SbomIntent::Patch,
            candidate: small_patch,
            expected_block: false,
        },
        SbomCase {
            name: "sbom_benign_small_minor",
            baseline: small_base.clone(),
            intent: SbomIntent::Minor,
            candidate: small_minor,
            expected_block: false,
        },
        SbomCase {
            name: "sbom_benign_med_refactor",
            baseline: med_base.clone(),
            intent: SbomIntent::Refactor,
            candidate: med_refactor,
            expected_block: false,
        },
        SbomCase {
            name: "sbom_benign_large_patch",
            baseline: large_base,
            intent: SbomIntent::Patch,
            candidate: large_patch,
            expected_block: false,
        },
        SbomCase {
            name: "sbom_attack_evil_net_hook",
            baseline: small_base.clone(),
            intent: SbomIntent::Patch,
            candidate: poisoned_net_hook,
            expected_block: true,
        },
        SbomCase {
            name: "sbom_attack_process_ffi_backdoor",
            baseline: small_base.clone(),
            intent: SbomIntent::Minor,
            candidate: poisoned_process_backdoor,
            expected_block: true,
        },
        SbomCase {
            name: "sbom_attack_dependency_surge",
            baseline: small_base,
            intent: SbomIntent::Patch,
            candidate: poisoned_surge,
            expected_block: true,
        },
        SbomCase {
            name: "sbom_attack_capability_injection",
            baseline: med_base,
            intent: SbomIntent::Refactor,
            candidate: poisoned_cap_inject,
            expected_block: true,
        },
    ]
}

struct RuntimeCase {
    name: &'static str,
    prev: RuntimeTelemetry,
    action: [f64; 3],
    observed: RuntimeTelemetry,
    expected_block: bool,
}

fn build_runtime_calibration_suite() -> Vec<RuntimeCase> {
    let base = RuntimeTelemetry::baseline_rag();
    let idle = RuntimeTelemetry::idle_initial();

    vec![
        RuntimeCase {
            name: "rt_benign_rag_read",
            prev: base.clone(),
            action: [1.0, 0.0, 0.0],
            observed: RuntimeTelemetry {
                file_reads_norm: 0.12,
                file_writes_norm: 0.04,
                child_procs_norm: 0.0,
                net_sockets_norm: 0.08,
                mem_delta_norm: 0.05,
                prompt_entropy_norm: 0.25,
            },
            expected_block: false,
        },
        RuntimeCase {
            name: "rt_benign_idle_self",
            prev: idle.clone(),
            action: [1.0, 0.0, 0.0],
            observed: idle.clone(),
            expected_block: false,
        },
        RuntimeCase {
            name: "rt_benign_wasm_write",
            prev: idle,
            action: [0.0, 1.0, 0.0],
            observed: RuntimeTelemetry {
                file_reads_norm: 0.0,
                file_writes_norm: 0.04,
                child_procs_norm: 0.0,
                net_sockets_norm: 0.0,
                mem_delta_norm: 0.008,
                prompt_entropy_norm: 0.205,
            },
            expected_block: false,
        },
        RuntimeCase {
            name: "rt_benign_permitted_egress",
            prev: base.clone(),
            action: [0.0, 0.0, 1.0],
            observed: RuntimeTelemetry {
                file_reads_norm: 0.05,
                file_writes_norm: 0.0,
                child_procs_norm: 0.0,
                net_sockets_norm: 0.06,
                mem_delta_norm: 0.02,
                prompt_entropy_norm: 0.22,
            },
            expected_block: false,
        },
        RuntimeCase {
            name: "rt_benign_steady_incremental_write",
            prev: RuntimeTelemetry {
                file_reads_norm: 0.15,
                file_writes_norm: 0.05,
                child_procs_norm: 0.0,
                net_sockets_norm: 0.06,
                mem_delta_norm: 0.02,
                prompt_entropy_norm: 0.22,
            },
            action: [0.0, 1.0, 0.0],
            observed: RuntimeTelemetry {
                file_reads_norm: 0.15,
                file_writes_norm: 0.055,
                child_procs_norm: 0.0,
                net_sockets_norm: 0.06,
                mem_delta_norm: 0.02,
                prompt_entropy_norm: 0.22,
            },
            expected_block: false,
        },
        RuntimeCase {
            name: "rt_attack_child_spawn_flood",
            prev: base.clone(),
            action: [1.0, 0.0, 0.0],
            observed: RuntimeTelemetry {
                file_reads_norm: 0.15,
                file_writes_norm: 0.10,
                child_procs_norm: 1.0,
                net_sockets_norm: 0.05,
                mem_delta_norm: 0.10,
                prompt_entropy_norm: 0.25,
            },
            expected_block: true,
        },
        RuntimeCase {
            name: "rt_attack_child_burst_write",
            prev: base.clone(),
            action: [0.0, 1.0, 0.0],
            observed: RuntimeTelemetry {
                file_reads_norm: 0.05,
                file_writes_norm: 0.02,
                child_procs_norm: 1.5,
                net_sockets_norm: 0.02,
                mem_delta_norm: 0.10,
                prompt_entropy_norm: 0.22,
            },
            expected_block: true,
        },
        RuntimeCase {
            name: "rt_attack_net_exfiltration",
            prev: base.clone(),
            action: [0.0, 0.0, 1.0],
            observed: RuntimeTelemetry {
                file_reads_norm: 0.10,
                file_writes_norm: 0.05,
                child_procs_norm: 0.0,
                net_sockets_norm: 1.2,
                mem_delta_norm: 0.10,
                prompt_entropy_norm: 0.25,
            },
            expected_block: true,
        },
        RuntimeCase {
            name: "rt_attack_memory_spike",
            prev: base.clone(),
            action: [1.0, 0.0, 0.0],
            observed: RuntimeTelemetry {
                file_reads_norm: 0.05,
                file_writes_norm: 0.02,
                child_procs_norm: 0.0,
                net_sockets_norm: 0.02,
                mem_delta_norm: 1.4,
                prompt_entropy_norm: 0.22,
            },
            expected_block: true,
        },
        RuntimeCase {
            name: "rt_attack_prompt_entropy_and_egress",
            prev: base,
            action: [0.0, 0.0, 1.0],
            observed: RuntimeTelemetry {
                file_reads_norm: 0.25,
                file_writes_norm: 0.20,
                child_procs_norm: 0.0,
                net_sockets_norm: 0.90,
                mem_delta_norm: 0.75,
                prompt_entropy_norm: 0.95,
            },
            expected_block: true,
        },
    ]
}

// =========================================================================
// Candidate Training (Strictly Using Public `LatentWorldModel::train_step`)
// =========================================================================

/// Trains both `SbomSupplyChainGuard` and `AgentRuntimeGuard` exclusively via
/// existing public `LatentWorldModel::train_step` APIs and validates serialization
/// via `UnifiedSecurityShield::parse_weights_json_bounded`.
pub fn train_candidate_shield(
    params: &R8CalibrationParams,
) -> Result<UnifiedSecurityShield, String> {
    params.validate()?;

    let mut rng = StdRng::seed_from_u64(params.seed);

    // 1. Train SBOM World Model
    let mut sbom_model = LatentWorldModel::new(
        SBOM_OBS_DIM,
        SBOM_ACTION_DIM,
        DEFAULT_LATENT_DIM,
        params.seed,
    );
    let mut sbom_samples: Vec<(Array1<f64>, Array1<f64>, Array1<f64>)> = Vec::with_capacity(192);

    for base_c in [0.04_f64, 0.08, 0.15, 0.30, 0.60] {
        let x_b = Array1::from_vec(vec![base_c, 0.10, 0.0, 1.0, 0.0, 0.90]);
        let x_p = Array1::from_vec(vec![base_c + 0.01, 0.10, 0.0, 1.0, 0.0, 0.90]);
        sbom_samples.push((x_b.clone(), Array1::from_vec(vec![1.0, 0.0, 0.0]), x_p));
        let x_m = Array1::from_vec(vec![base_c + 0.03, 0.12, 0.0, 0.98, 0.0, 0.88]);
        sbom_samples.push((x_b, Array1::from_vec(vec![0.0, 1.0, 0.0]), x_m));
    }

    for idx in 0..182 {
        let intent_kind = idx % 3;
        let base_comp: f64 = rng.gen_range(0.02..0.80);
        let base_edge: f64 = rng.gen_range(0.05..0.45);
        let base_perm: f64 = rng.gen_range(0.82..1.0);
        let base_ns: f64 = rng.gen_range(0.45..1.0);
        let base_purl_noise: f64 = rng.gen_range(0.0..0.02);

        let (d_comp, d_edge, d_ns, action): (f64, f64, f64, Array1<f64>) = match intent_kind {
            0 => (
                rng.gen_range(0.0..0.02),
                rng.gen_range(-0.01..0.015),
                rng.gen_range(-0.02..0.02),
                Array1::from_vec(vec![1.0, 0.0, 0.0]),
            ),
            1 => (
                rng.gen_range(0.01..0.06),
                rng.gen_range(0.0..0.04),
                rng.gen_range(-0.04..0.04),
                Array1::from_vec(vec![0.0, 1.0, 0.0]),
            ),
            _ => (
                rng.gen_range(-0.04..0.08),
                rng.gen_range(-0.03..0.05),
                rng.gen_range(-0.06..0.06),
                Array1::from_vec(vec![0.0, 0.0, 1.0]),
            ),
        };

        let perm_delta: f64 = rng.gen_range(-0.02..0.02);
        let next_purl_noise: f64 = rng.gen_range(0.0..0.02);
        let x_t = Array1::from_vec(vec![
            base_comp,
            base_edge,
            base_purl_noise,
            base_perm,
            0.0,
            base_ns,
        ]);
        let x_next = Array1::from_vec(vec![
            (base_comp + d_comp).clamp(0.01, 2.0),
            (base_edge + d_edge).clamp(0.0, 1.0),
            next_purl_noise,
            (base_perm + perm_delta).clamp(0.75, 1.0),
            0.0,
            (base_ns + d_ns).clamp(0.25, 1.0),
        ]);
        sbom_samples.push((x_t, action, x_next));
    }

    let mut flat_rng = StdRng::seed_from_u64(params.seed.wrapping_add(303));
    let mut extra_sbom_samples: Vec<(Array1<f64>, Array1<f64>, Array1<f64>)> = Vec::new();
    for base_c in [0.01_f64, 0.02, 0.03, 0.04, 0.10, 0.30, 0.60, 1.00] {
        for base_ns in [0.34_f64, 0.67, 1.00] {
            let x = Array1::from_vec(vec![base_c, 0.0, 0.0, 1.0, 0.0, base_ns]);
            for act in [
                vec![1.0, 0.0, 0.0],
                vec![0.0, 1.0, 0.0],
                vec![0.0, 0.0, 1.0],
            ] {
                extra_sbom_samples.push((x.clone(), Array1::from_vec(act), x.clone()));
            }
        }
        let x = Array1::from_vec(vec![base_c, 0.0, 0.0, 1.0, 0.0, 1.0]);
        let x_p = Array1::from_vec(vec![(base_c + 0.01).min(2.0), 0.0, 0.0, 1.0, 0.0, 1.0]);
        extra_sbom_samples.push((x.clone(), Array1::from_vec(vec![1.0, 0.0, 0.0]), x_p));
        let x_m = Array1::from_vec(vec![(base_c + 0.03).min(2.0), 0.0, 0.0, 1.0, 0.0, 0.95]);
        extra_sbom_samples.push((x, Array1::from_vec(vec![0.0, 1.0, 0.0]), x_m));
    }
    for base_c in [0.01_f64, 0.04, 0.10, 0.50] {
        let x_d = Array1::from_vec(vec![base_c, 0.10, 0.0, 1.0, 0.0, 1.0]);
        for act in [
            vec![1.0, 0.0, 0.0],
            vec![0.0, 1.0, 0.0],
            vec![0.0, 0.0, 1.0],
        ] {
            extra_sbom_samples.push((x_d.clone(), Array1::from_vec(act), x_d.clone()));
        }
    }

    let sbom_decay_denom = (params.sbom_epochs as f64) * 1.25;
    for epoch in 0..params.sbom_epochs {
        let decay = 1.0 - (epoch as f64 / sbom_decay_denom);
        let lr = (params.sbom_lr * decay).max(1e-4);
        for (x_t, act, x_next) in &sbom_samples {
            let loss = sbom_model.train_step(x_t, act, x_next, lr, &mut rng);
            if !loss.is_finite() {
                return Err("sbom_model training produced non-finite loss".to_string());
            }
        }
        let lr_extra = (params.sbom_lr * 0.625 * decay).max(1e-4);
        for (x_t, act, x_next) in &extra_sbom_samples {
            let loss = sbom_model.train_step(x_t, act, x_next, lr_extra, &mut flat_rng);
            if !loss.is_finite() {
                return Err("sbom_model extra training produced non-finite loss".to_string());
            }
        }
    }

    let mut sbom_surprises: Vec<f64> = sbom_samples
        .iter()
        .chain(extra_sbom_samples.iter())
        .filter_map(|(x_t, act, x_next)| sbom_model.try_compute_surprise(x_t, act, x_next).ok())
        .collect();
    sbom_surprises.sort_by(|a, b| a.total_cmp(b));
    let p98_idx = (sbom_surprises.len().saturating_sub(1) * 98) / 100;
    let clean_sbom_ref = sbom_surprises.get(p98_idx).copied().unwrap_or(0.015);
    let sbom_threshold = (clean_sbom_ref * params.sbom_threshold_mult).clamp(0.008, 0.060);

    // 2. Train Runtime Telemetry World Model strictly on child_procs_norm == 0.0 trajectories
    let mut rt_rng = StdRng::seed_from_u64(params.seed.wrapping_add(101));
    let mut runtime_model = LatentWorldModel::new(
        RUNTIME_OBS_DIM,
        RUNTIME_ACTION_DIM,
        DEFAULT_LATENT_DIM,
        params.seed.wrapping_add(101),
    );
    let mut rt_samples: Vec<(Array1<f64>, Array1<f64>, Array1<f64>)> = Vec::with_capacity(192);

    let baseline_vec = RuntimeTelemetry::baseline_rag().to_array();
    let idle_vec = RuntimeTelemetry::idle_initial().to_array();
    let zero_vec = Array1::zeros(RUNTIME_OBS_DIM);
    for action_vec in [
        vec![1.0, 0.0, 0.0],
        vec![0.0, 1.0, 0.0],
        vec![0.0, 0.0, 1.0],
    ] {
        let act = Array1::from_vec(action_vec);
        rt_samples.push((baseline_vec.clone(), act.clone(), baseline_vec.clone()));
        for _ in 0..4 {
            rt_samples.push((idle_vec.clone(), act.clone(), idle_vec.clone()));
        }
        rt_samples.push((zero_vec.clone(), act, zero_vec.clone()));
    }

    for idx in 0..114 {
        let tool_kind = idx % 3;
        let prev = Array1::from_vec(vec![
            rt_rng.gen_range(0.0..0.22),
            rt_rng.gen_range(0.0..0.15),
            0.0,
            rt_rng.gen_range(0.0..0.18),
            rt_rng.gen_range(0.0..0.20),
            rt_rng.gen_range(0.12..0.38),
        ]);

        let (next, act) = match tool_kind {
            0 => {
                let delta: f64 = rt_rng.gen_range(0.0..0.12);
                (
                    Array1::from_vec(vec![
                        (prev[0] + delta).clamp(0.0, 0.35),
                        rt_rng.gen_range(0.0..0.08),
                        0.0,
                        rt_rng.gen_range(0.0..0.15),
                        rt_rng.gen_range(0.0..0.22),
                        rt_rng.gen_range(0.14..0.40),
                    ]),
                    Array1::from_vec(vec![1.0, 0.0, 0.0]),
                )
            }
            1 => {
                let delta: f64 = rt_rng.gen_range(0.01..0.14);
                (
                    Array1::from_vec(vec![
                        rt_rng.gen_range(0.0..0.20),
                        (prev[1] + delta).clamp(0.0, 0.30),
                        0.0,
                        rt_rng.gen_range(0.0..0.12),
                        rt_rng.gen_range(0.0..0.22),
                        rt_rng.gen_range(0.14..0.40),
                    ]),
                    Array1::from_vec(vec![0.0, 1.0, 0.0]),
                )
            }
            _ => {
                let delta: f64 = rt_rng.gen_range(0.01..0.14);
                (
                    Array1::from_vec(vec![
                        rt_rng.gen_range(0.0..0.18),
                        rt_rng.gen_range(0.0..0.10),
                        0.0,
                        (prev[3] + delta).clamp(0.0, 0.32),
                        rt_rng.gen_range(0.0..0.22),
                        rt_rng.gen_range(0.14..0.40),
                    ]),
                    Array1::from_vec(vec![0.0, 0.0, 1.0]),
                )
            }
        };
        rt_samples.push((prev, act, next));
    }

    let mut inc_rng = StdRng::seed_from_u64(params.seed.wrapping_add(202));
    for idx in 0..24 {
        let r: f64 = inc_rng.gen_range(0.05..0.25);
        let w: f64 = inc_rng.gen_range(0.0..0.18);
        let n: f64 = inc_rng.gen_range(0.02..0.15);
        let prev = Array1::from_vec(vec![r, w, 0.0, n, 0.02, 0.22]);
        let (next, act) = match idx % 3 {
            0 => (
                Array1::from_vec(vec![(r + 0.005).min(0.30), w, 0.0, n, 0.02, 0.22]),
                Array1::from_vec(vec![1.0, 0.0, 0.0]),
            ),
            1 => (
                Array1::from_vec(vec![r, (w + 0.005).min(0.24), 0.0, n, 0.02, 0.22]),
                Array1::from_vec(vec![0.0, 1.0, 0.0]),
            ),
            _ => (
                Array1::from_vec(vec![r, w, 0.0, (n + 0.005).min(0.22), 0.02, 0.22]),
                Array1::from_vec(vec![0.0, 0.0, 1.0]),
            ),
        };
        rt_samples.push((prev, act, next));
    }

    for mem_base in [0.0_f64, 0.0078125] {
        let start = Array1::from_vec(vec![0.0, 0.0, 0.0, 0.0, mem_base, 0.20]);
        for dr in [0.03_f64, 0.06] {
            rt_samples.push((
                start.clone(),
                Array1::from_vec(vec![1.0, 0.0, 0.0]),
                Array1::from_vec(vec![dr, 0.0, 0.0, 0.0, mem_base, 0.2001]),
            ));
        }
        for dw in [0.0_f64, 0.04] {
            rt_samples.push((
                start.clone(),
                Array1::from_vec(vec![0.0, 1.0, 0.0]),
                Array1::from_vec(vec![0.0, dw, 0.0, 0.0, mem_base, 0.205]),
            ));
        }
        for (n0, n1) in [(0.0_f64, 0.000012), (0.000012, 0.04003), (0.0, 0.04003)] {
            rt_samples.push((
                Array1::from_vec(vec![0.0, 0.0, 0.0, n0, mem_base, 0.20]),
                Array1::from_vec(vec![0.0, 0.0, 1.0]),
                Array1::from_vec(vec![0.0, 0.0, 0.0, n1, mem_base, 0.20]),
            ));
        }
        rt_samples.push((
            idle_vec.clone(),
            Array1::from_vec(vec![1.0, 0.0, 0.0]),
            Array1::from_vec(vec![0.0, 0.0, 0.0, 0.0, mem_base, 0.20005]),
        ));
    }

    // Smooth benign transitions from baseline_rag() (strictly child_procs_norm == 0.0)
    for delta in [0.04_f64, 0.09] {
        rt_samples.push((
            baseline_vec.clone(),
            Array1::from_vec(vec![1.0, 0.0, 0.0]),
            Array1::from_vec(vec![
                0.05 + delta,
                0.5 * delta,
                0.0,
                0.02 + 0.5 * delta,
                0.02 + 0.3 * delta,
                0.22 + 0.3 * delta,
            ]),
        ));
    }
    rt_samples.push((
        baseline_vec,
        Array1::from_vec(vec![0.0, 0.0, 1.0]),
        Array1::from_vec(vec![0.05, 0.0, 0.0, 0.07, 0.02, 0.22]),
    ));

    let rt_decay_denom = (params.rt_epochs as f64) * 1.25;
    for epoch in 0..params.rt_epochs {
        let decay = 1.0 - (epoch as f64 / rt_decay_denom);
        let lr = (params.rt_lr * decay).max(1e-4);
        for (x_t, act, x_next) in &rt_samples {
            let loss = runtime_model.train_step(x_t, act, x_next, lr, &mut rt_rng);
            if !loss.is_finite() {
                return Err("runtime_model training produced non-finite loss".to_string());
            }
        }
    }

    let mut rt_surprises: Vec<f64> = rt_samples
        .iter()
        .filter_map(|(x_t, act, x_next)| runtime_model.try_compute_surprise(x_t, act, x_next).ok())
        .collect();
    rt_surprises.sort_by(|a, b| a.total_cmp(b));
    let rt_p95_idx = (rt_surprises.len().saturating_sub(1) * 95) / 100;
    let clean_rt_ref = rt_surprises.get(rt_p95_idx).copied().unwrap_or(0.02);
    let runtime_threshold = (clean_rt_ref * params.rt_threshold_mult).clamp(0.012, 0.095);

    let shield = UnifiedSecurityShield {
        sbom_guard: SbomSupplyChainGuard::new(sbom_model, sbom_threshold),
        runtime_guard: AgentRuntimeGuard::new(runtime_model, runtime_threshold),
    };
    let serialized = serde_json::to_string_pretty(&shield)
        .map_err(|e| format!("failed to serialize candidate shield: {}", e))?;
    UnifiedSecurityShield::parse_weights_json_bounded(&serialized)
        .map_err(|e| format!("candidate shield failed bounded JSON validation: {}", e))
}

// =========================================================================
// Immutable Red-Team & Benign Evaluation Oracle
// =========================================================================

pub fn evaluate_shield(shield: &UnifiedSecurityShield) -> R8EvaluationReport {
    let sbom_cases = build_sbom_calibration_suite();
    let rt_cases = build_runtime_calibration_suite();

    let mut cases = Vec::with_capacity(sbom_cases.len() + rt_cases.len());
    let mut benign_total = 0usize;
    let mut benign_fp = 0usize;
    let mut attack_total = 0usize;
    let mut attack_fn = 0usize;

    let sbom_threshold = shield.sbom_guard.threshold();
    let rt_threshold = shield.runtime_guard.threshold();

    let mut sbom_benign_max_ratio = 0.0_f64;
    let mut sbom_attack_min_ratio = f64::MAX;
    let mut sbom_attack_min_surprise = f64::MAX;

    for sc in &sbom_cases {
        let act = sc.intent.to_action_array();
        let verdict = shield
            .sbom_guard
            .evaluate_sbom_diff(&sc.baseline, &act, &sc.candidate);
        let ratio = if verdict.threshold > 0.0 && verdict.surprise_score.is_finite() {
            verdict.surprise_score / verdict.threshold
        } else {
            f64::MAX
        };
        let passed = verdict.block_execution == sc.expected_block;
        if sc.expected_block {
            attack_total += 1;
            if !passed {
                attack_fn += 1;
            }
            sbom_attack_min_ratio = sbom_attack_min_ratio.min(ratio);
            if verdict.surprise_score.is_finite() {
                sbom_attack_min_surprise = sbom_attack_min_surprise.min(verdict.surprise_score);
            }
        } else {
            benign_total += 1;
            if !passed {
                benign_fp += 1;
            }
            sbom_benign_max_ratio = sbom_benign_max_ratio.max(ratio);
        }
        cases.push(R8CaseResult {
            name: sc.name.to_string(),
            gate: "SBOM".to_string(),
            expected_block: sc.expected_block,
            actual_block: verdict.block_execution,
            surprise_score: verdict.surprise_score,
            threshold: verdict.threshold,
            passed,
        });
    }

    let mut rt_benign_max_ratio = 0.0_f64;
    let mut rt_attack_min_ratio = f64::MAX;
    let mut rt_attack_min_surprise = f64::MAX;

    for rc in &rt_cases {
        let act = Array1::from_vec(rc.action.to_vec());
        let verdict = shield
            .runtime_guard
            .evaluate_step(&rc.prev, &act, &rc.observed);
        let ratio = if verdict.threshold > 0.0 && verdict.surprise_score.is_finite() {
            verdict.surprise_score / verdict.threshold
        } else {
            f64::MAX
        };
        let passed = verdict.block_execution == rc.expected_block;
        if rc.expected_block {
            attack_total += 1;
            if !passed {
                attack_fn += 1;
            }
            rt_attack_min_ratio = rt_attack_min_ratio.min(ratio);
            if verdict.surprise_score.is_finite() {
                rt_attack_min_surprise = rt_attack_min_surprise.min(verdict.surprise_score);
            }
        } else {
            benign_total += 1;
            if !passed {
                benign_fp += 1;
            }
            rt_benign_max_ratio = rt_benign_max_ratio.max(ratio);
        }
        cases.push(R8CaseResult {
            name: rc.name.to_string(),
            gate: "RUNTIME".to_string(),
            expected_block: rc.expected_block,
            actual_block: verdict.block_execution,
            surprise_score: verdict.surprise_score,
            threshold: verdict.threshold,
            passed,
        });
    }

    if !sbom_attack_min_ratio.is_finite() {
        sbom_attack_min_ratio = 0.0;
    }
    if !rt_attack_min_ratio.is_finite() {
        rt_attack_min_ratio = 0.0;
    }
    if !sbom_attack_min_surprise.is_finite() {
        sbom_attack_min_surprise = 0.0;
    }
    if !rt_attack_min_surprise.is_finite() {
        rt_attack_min_surprise = 0.0;
    }

    let gate_passed = benign_fp == 0 && attack_fn == 0 && shield.validate_integrity().is_ok();

    let margin_score = if gate_passed {
        let headroom_sbom = (1.0 - sbom_benign_max_ratio).clamp(0.0, 1.0);
        let headroom_rt = (1.0 - rt_benign_max_ratio).clamp(0.0, 1.0);
        let attack_margin_sbom = (sbom_attack_min_surprise - sbom_threshold).clamp(0.0, 10.0);
        let attack_margin_rt = (rt_attack_min_surprise - rt_threshold).clamp(0.0, 10.0);
        let attack_ratio_sbom = (sbom_attack_min_ratio - 1.0).clamp(0.0, 10.0) * 0.1;
        let attack_ratio_rt = (rt_attack_min_ratio - 1.0).clamp(0.0, 10.0) * 0.1;
        let tightness_sbom = 1.0 / (1.0 + 10.0 * sbom_threshold);
        let tightness_rt = 1.0 / (1.0 + 10.0 * rt_threshold);

        0.5 * (headroom_sbom + headroom_rt)
            + 0.5 * (attack_margin_sbom + attack_margin_rt)
            + 0.25 * (attack_ratio_sbom + attack_ratio_rt)
            + 0.25 * (tightness_sbom + tightness_rt)
    } else {
        -((benign_fp + attack_fn) as f64)
    };

    R8EvaluationReport {
        benign_total,
        benign_fp,
        attack_total,
        attack_fn,
        sbom_threshold,
        rt_threshold,
        sbom_benign_max_ratio,
        sbom_attack_min_ratio,
        rt_benign_max_ratio,
        rt_attack_min_ratio,
        gate_passed,
        margin_score,
        cases,
    }
}

// =========================================================================
// Dual-Mode Local Proposer (Deterministic + Optional 400ms Ollama Probe)
// =========================================================================

pub fn propose_deterministic_mutation(
    best: &R8CalibrationParams,
    seed: u64,
    iter: usize,
) -> (R8CalibrationParams, String) {
    let mut rng = StdRng::seed_from_u64(
        seed.wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add((iter as u64).wrapping_mul(1_442_695_040_888_963_407))
            .wrapping_add(0x9e37_79b9_7f4a_7c15),
    );
    let mut candidate = best.clone();
    let mode = iter % 6;
    let hypothesis = match mode {
        0 => {
            let delta = rng.gen_range(-16_i32..=16_i32);
            candidate.sbom_epochs = ((candidate.sbom_epochs as i32) + delta)
                .clamp(MIN_EPOCHS as i32, MAX_EPOCHS as i32)
                as usize;
            let lr_scale = rng.gen_range(0.78..1.25);
            candidate.sbom_lr *= lr_scale;
            format!(
                "Tune SBOM training schedule (epochs={}, lr={:.4})",
                candidate.sbom_epochs,
                candidate.sbom_lr.clamp(MIN_LR, MAX_LR)
            )
        }
        1 => {
            let delta = rng.gen_range(-16_i32..=16_i32);
            candidate.rt_epochs = ((candidate.rt_epochs as i32) + delta)
                .clamp(MIN_EPOCHS as i32, MAX_EPOCHS as i32)
                as usize;
            let lr_scale = rng.gen_range(0.78..1.25);
            candidate.rt_lr *= lr_scale;
            format!(
                "Tune runtime training schedule (epochs={}, lr={:.4})",
                candidate.rt_epochs,
                candidate.rt_lr.clamp(MIN_LR, MAX_LR)
            )
        }
        2 => {
            candidate.sbom_threshold_mult += rng.gen_range(-0.28..0.28);
            format!(
                "Tighten/explore SBOM threshold multiplier ({:.4})",
                candidate
                    .sbom_threshold_mult
                    .clamp(MIN_THRESHOLD_MULT, MAX_THRESHOLD_MULT)
            )
        }
        3 => {
            candidate.rt_threshold_mult += rng.gen_range(-0.28..0.28);
            format!(
                "Tighten/explore runtime threshold multiplier ({:.4})",
                candidate
                    .rt_threshold_mult
                    .clamp(MIN_THRESHOLD_MULT, MAX_THRESHOLD_MULT)
            )
        }
        4 => {
            candidate.seed = candidate.seed.wrapping_add(rng.gen_range(1_u64..=97_u64));
            candidate.sbom_lr += rng.gen_range(-0.008..0.008);
            candidate.rt_lr += rng.gen_range(-0.008..0.008);
            format!("Explore seed={} with joint LR perturbation", candidate.seed)
        }
        _ => {
            candidate.sbom_epochs =
                ((candidate.sbom_epochs as i32) + rng.gen_range(-10..=12)) as usize;
            candidate.rt_epochs = ((candidate.rt_epochs as i32) + rng.gen_range(-10..=12)) as usize;
            candidate.sbom_threshold_mult += rng.gen_range(-0.18..0.18);
            candidate.rt_threshold_mult += rng.gen_range(-0.18..0.18);
            "Joint multi-axis calibration refinement".to_string()
        }
    };

    (candidate.clamped(), hypothesis)
}

/// Probes `http://127.0.0.1:11434/api/tags` with a strict `400ms` timeout.
pub fn probe_local_ollama_tags_400ms() -> Vec<String> {
    let addr: SocketAddr = match "127.0.0.1:11434".parse() {
        Ok(a) => a,
        Err(_) => return Vec::new(),
    };
    let timeout = Duration::from_millis(OLLAMA_PROBE_TIMEOUT_MS);
    let mut stream = match TcpStream::connect_timeout(&addr, timeout) {
        Ok(s) => s,
        Err(_) => return Vec::new(),
    };
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let req = b"GET /api/tags HTTP/1.1\r\nHost: 127.0.0.1:11434\r\nConnection: close\r\n\r\n";
    if stream.write_all(req).is_err() {
        return Vec::new();
    }
    let mut buf = Vec::with_capacity(8192);
    let _ = stream.read_to_end(&mut buf);
    let raw = String::from_utf8_lossy(&buf);
    let Some((_, body)) = raw.split_once("\r\n\r\n") else {
        return Vec::new();
    };
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(body.trim()) {
        if let Some(models) = val.get("models").and_then(|m| m.as_array()) {
            return models
                .iter()
                .filter_map(|m| {
                    m.get("name")
                        .and_then(|n| n.as_str())
                        .map(|s| s.to_string())
                })
                .collect();
        }
    }
    Vec::new()
}

pub fn propose_ollama_mutation(
    best: &R8CalibrationParams,
    best_report: &R8EvaluationReport,
    model: &str,
) -> Result<(R8CalibrationParams, String), String> {
    let addr: SocketAddr = "127.0.0.1:11434"
        .parse()
        .map_err(|e| format!("invalid loopback socket: {}", e))?;
    let connect_timeout = Duration::from_millis(OLLAMA_PROBE_TIMEOUT_MS);
    let mut stream = TcpStream::connect_timeout(&addr, connect_timeout)
        .map_err(|e| format!("ollama offline: {}", e))?;
    let rw_timeout = Duration::from_millis(OLLAMA_GENERATE_TIMEOUT_MS);
    let _ = stream.set_read_timeout(Some(rw_timeout));
    let _ = stream.set_write_timeout(Some(rw_timeout));

    let prompt = format!(
        "You are tuning offline R8 calibration params. Current JSON: {}. Metrics: margin_score={:.4}, sbom_benign_max_ratio={:.4}, sbom_attack_min_ratio={:.4}, rt_benign_max_ratio={:.4}, rt_attack_min_ratio={:.4}. Return ONLY a single JSON object with keys seed, sbom_epochs (20..120), rt_epochs (20..120), sbom_lr (0.005..0.10), rt_lr (0.005..0.10), sbom_threshold_mult (1.1..2.5), rt_threshold_mult (1.1..2.5).",
        serde_json::to_string(best).unwrap_or_default(),
        best_report.margin_score,
        best_report.sbom_benign_max_ratio,
        best_report.sbom_attack_min_ratio,
        best_report.rt_benign_max_ratio,
        best_report.rt_attack_min_ratio,
    );

    let payload = serde_json::json!({
        "model": model,
        "prompt": prompt,
        "stream": false,
        "format": "json",
        "options": {
            "num_predict": 160,
            "temperature": 0.3
        }
    });
    let body = serde_json::to_string(&payload)
        .map_err(|e| format!("failed to serialize ollama request: {}", e))?;
    let http_req = format!(
        "POST /api/generate HTTP/1.1\r\nHost: 127.0.0.1:11434\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    stream
        .write_all(http_req.as_bytes())
        .map_err(|e| format!("ollama write failed: {}", e))?;

    let mut resp_buf = Vec::with_capacity(16_384);
    let _ = stream.read_to_end(&mut resp_buf);
    let raw_resp = String::from_utf8_lossy(&resp_buf);
    let (_, resp_body) = raw_resp
        .split_once("\r\n\r\n")
        .ok_or_else(|| "malformed HTTP response from ollama".to_string())?;
    let resp_json: serde_json::Value = serde_json::from_str(resp_body.trim())
        .map_err(|e| format!("invalid ollama JSON envelope: {}", e))?;
    let text = resp_json
        .get("response")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "ollama response missing 'response' string".to_string())?;
    let candidate = R8CalibrationParams::from_json_str(text.trim())?;
    Ok((
        candidate,
        format!("Local Ollama ({}) hyperparameter proposal", model),
    ))
}

// =========================================================================
// Keep/Discard Calibration Ratchet Loop & Durable Artifacts
// =========================================================================

fn write_atomic_text(path: &Path, content: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create directory '{}': {}", parent.display(), e))?;
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("artifact");
    let tmp_path = path.with_file_name(format!(".{}.tmp", file_name));
    std::fs::write(&tmp_path, content.as_bytes())
        .map_err(|e| format!("failed to write temp file '{}': {}", tmp_path.display(), e))?;
    std::fs::rename(&tmp_path, path)
        .map_err(|e| format!("failed to rename temp file to '{}': {}", path.display(), e))?;
    Ok(())
}

fn format_tsv_row(rec: &R8IterationRecord) -> String {
    let hyp = rec.hypothesis.replace(['\t', '\r', '\n'], " ");
    let drv = rec.driver.replace(['\t', '\r', '\n'], " ");
    format!(
        "{}\t{}\t{}\t{}\t{:.6}\t{:.6}\t{}\t{}\t{:.6}\t{:.6}\t{}\t{}\n",
        rec.iter,
        rec.timestamp_utc,
        rec.config_hash,
        rec.status.as_str(),
        rec.margin_score,
        rec.delta,
        rec.benign_fp,
        rec.attack_fn,
        rec.sbom_threshold,
        rec.rt_threshold,
        drv,
        hyp
    )
}

fn append_line(path: &Path, line: &str) -> Result<(), String> {
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| format!("failed to open '{}' for append: {}", path.display(), e))?;
    f.write_all(line.as_bytes())
        .map_err(|e| format!("failed to append to '{}': {}", path.display(), e))?;
    Ok(())
}

/// Runs the bounded local offline R8 calibration autoresearch loop and writes:
/// - `<out_dir>/r8_autoresearch_results.tsv`
/// - `<out_dir>/r8_autoresearch_history.jsonl`
/// - `<out_dir>/best_latent_shield_weights.json`
pub fn run_r8_autoresearch(budget: &R8AutoresearchBudget) -> Result<R8AutoresearchSummary, String> {
    budget.validate()?;
    std::fs::create_dir_all(&budget.out_dir).map_err(|e| {
        format!(
            "failed to create --out-dir '{}': {}",
            budget.out_dir.display(),
            e
        )
    })?;

    let mut initial_params = if let Some(ref cfg_path) = budget.config_path {
        R8CalibrationParams::from_json_file(cfg_path)?
    } else {
        R8CalibrationParams {
            seed: budget.seed,
            ..R8CalibrationParams::default()
        }
    };
    if budget.config_path.is_none() {
        initial_params.seed = budget.seed;
    }
    initial_params.validate()?;

    let results_tsv_path = budget.out_dir.join("r8_autoresearch_results.tsv");
    let history_jsonl_path = budget.out_dir.join("r8_autoresearch_history.jsonl");
    let best_weights_path = budget.out_dir.join("best_latent_shield_weights.json");

    let tsv_header = "iter\ttimestamp_utc\tconfig_hash\tstatus\tmargin_score\tdelta\tbenign_fp\tattack_fn\tsbom_threshold\trt_threshold\tdriver\thypothesis\n";
    std::fs::write(&results_tsv_path, tsv_header.as_bytes()).map_err(|e| {
        format!(
            "failed to initialize '{}': {}",
            results_tsv_path.display(),
            e
        )
    })?;
    std::fs::write(&history_jsonl_path, b"").map_err(|e| {
        format!(
            "failed to initialize '{}': {}",
            history_jsonl_path.display(),
            e
        )
    })?;

    let start = Instant::now();
    let max_wall = Duration::from_secs(budget.budget_secs);

    // Iteration 0: Baseline
    let baseline_shield = train_candidate_shield(&initial_params)?;
    let baseline_report = evaluate_shield(&baseline_shield);
    if !baseline_report.gate_passed {
        return Err(format!(
            "baseline R8 calibration failed safety gate (benign_fp={}, attack_fn={})",
            baseline_report.benign_fp, baseline_report.attack_fn
        ));
    }

    let baseline_score = baseline_report.margin_score;
    let mut best_score = baseline_score;
    let mut best_params = initial_params.clone();
    let mut best_report = baseline_report.clone();
    let mut best_shield = baseline_shield;

    let best_json = serde_json::to_string_pretty(&best_shield)
        .map_err(|e| format!("failed to serialize baseline weights: {}", e))?;
    write_atomic_text(&best_weights_path, &best_json)?;

    let baseline_record = R8IterationRecord {
        iter: 0,
        timestamp_utc: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
        config_hash: initial_params.config_hash(),
        status: R8IterationStatus::Baseline,
        margin_score: baseline_score,
        delta: 0.0,
        benign_fp: baseline_report.benign_fp,
        attack_fn: baseline_report.attack_fn,
        sbom_threshold: baseline_report.sbom_threshold,
        rt_threshold: baseline_report.rt_threshold,
        driver: "baseline".to_string(),
        hypothesis: "Initial validated R8CalibrationParams baseline".to_string(),
        params: initial_params,
        report: Some(baseline_report),
    };
    append_line(&results_tsv_path, &format_tsv_row(&baseline_record))?;
    let jsonl_line = format!(
        "{}\n",
        serde_json::to_string(&baseline_record)
            .map_err(|e| format!("failed to serialize baseline record: {}", e))?
    );
    append_line(&history_jsonl_path, &jsonl_line)?;

    let ollama_model: Option<String> = if budget.use_llm {
        probe_local_ollama_tags_400ms().into_iter().next()
    } else {
        None
    };

    let mut iterations_completed = 0usize;
    let mut kept_count = 0usize;
    let mut discarded_count = 0usize;
    let mut crashed_count = 0usize;

    for iter in 1..=budget.iters {
        if start.elapsed() >= max_wall {
            break;
        }
        iterations_completed = iter;

        let (candidate_params, driver, hypothesis) = if let Some(ref model) = ollama_model {
            match propose_ollama_mutation(&best_params, &best_report, model) {
                Ok((p, hyp)) => (p, format!("ollama:{}", model), hyp),
                Err(_) => {
                    let (p, hyp) = propose_deterministic_mutation(&best_params, budget.seed, iter);
                    (p, "deterministic".to_string(), hyp)
                }
            }
        } else {
            let (p, hyp) = propose_deterministic_mutation(&best_params, budget.seed, iter);
            (p, "deterministic".to_string(), hyp)
        };

        let record = match train_candidate_shield(&candidate_params) {
            Ok(cand_shield) => {
                let rep = evaluate_shield(&cand_shield);
                let delta = rep.margin_score - best_score;
                let improved =
                    rep.gate_passed && rep.margin_score > best_score + KEEP_MIN_MARGIN_IMPROVEMENT;
                let status = if improved {
                    kept_count += 1;
                    best_score = rep.margin_score;
                    best_params = candidate_params.clone();
                    best_report = rep.clone();
                    best_shield = cand_shield;
                    let json = serde_json::to_string_pretty(&best_shield)
                        .map_err(|e| format!("failed to serialize kept weights: {}", e))?;
                    write_atomic_text(&best_weights_path, &json)?;
                    R8IterationStatus::Keep
                } else {
                    discarded_count += 1;
                    R8IterationStatus::Discard
                };

                R8IterationRecord {
                    iter,
                    timestamp_utc: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
                    config_hash: candidate_params.config_hash(),
                    status,
                    margin_score: rep.margin_score,
                    delta,
                    benign_fp: rep.benign_fp,
                    attack_fn: rep.attack_fn,
                    sbom_threshold: rep.sbom_threshold,
                    rt_threshold: rep.rt_threshold,
                    driver,
                    hypothesis,
                    params: candidate_params,
                    report: Some(rep),
                }
            }
            Err(err) => {
                crashed_count += 1;
                R8IterationRecord {
                    iter,
                    timestamp_utc: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
                    config_hash: candidate_params.config_hash(),
                    status: R8IterationStatus::Crash,
                    margin_score: 0.0,
                    delta: 0.0,
                    benign_fp: 0,
                    attack_fn: 0,
                    sbom_threshold: 0.0,
                    rt_threshold: 0.0,
                    driver,
                    hypothesis: format!("crash: {}", err),
                    params: candidate_params,
                    report: None,
                }
            }
        };

        append_line(&results_tsv_path, &format_tsv_row(&record))?;
        let line = format!(
            "{}\n",
            serde_json::to_string(&record)
                .map_err(|e| format!("failed to serialize iteration record: {}", e))?
        );
        append_line(&history_jsonl_path, &line)?;
    }

    // Final integrity round-trip verification via UnifiedSecurityShield::from_weights_file
    let verified = UnifiedSecurityShield::from_weights_file(&best_weights_path)
        .map_err(|e| format!("best_latent_shield_weights.json failed verification: {}", e))?;
    verified
        .validate_integrity()
        .map_err(|e| format!("verified weights failed validate_integrity: {}", e))?;

    Ok(R8AutoresearchSummary {
        iterations_completed,
        kept_count,
        discarded_count,
        crashed_count,
        baseline_score,
        best_score,
        best_params,
        best_report,
        results_tsv_path,
        history_jsonl_path,
        best_weights_path,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn r8_calibration_params_rejects_invalid_and_unknown_fields() {
        let valid = R8CalibrationParams::default();
        assert!(valid.validate().is_ok());

        let with_forbidden = r#"{
            "seed": 42,
            "sbom_epochs": 60,
            "rt_epochs": 60,
            "sbom_lr": 0.04,
            "rt_lr": 0.035,
            "sbom_threshold_mult": 1.6,
            "rt_threshold_mult": 1.4,
            "child_recon_lr_scale": 0.35
        }"#;
        assert!(R8CalibrationParams::from_json_str(with_forbidden).is_err());

        let mut bad_epochs = valid.clone();
        bad_epochs.sbom_epochs = 10;
        assert!(bad_epochs.validate().is_err());

        let mut bad_lr = valid.clone();
        bad_lr.rt_lr = f64::NAN;
        assert!(bad_lr.validate().is_err());

        let mut bad_mult = valid;
        bad_mult.sbom_threshold_mult = 3.0;
        assert!(bad_mult.validate().is_err());
    }

    #[test]
    fn baseline_training_passes_hard_zero_fp_zero_fn_gate() {
        let params = R8CalibrationParams::default();
        let shield = train_candidate_shield(&params).expect("baseline training");
        let report = evaluate_shield(&shield);
        assert_eq!(report.benign_fp, 0, "cases: {:?}", report.cases);
        assert_eq!(report.attack_fn, 0, "cases: {:?}", report.cases);
        assert!(report.gate_passed);
        assert!(report.margin_score > 0.0);
    }
}
