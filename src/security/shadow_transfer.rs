//! Pure-Rust Continuous Shadow Transfer-Learning Engine (`src/security/shadow_transfer.rs`)
//!
//! Adapts ACDSO's multi-objective transfer-learning architecture (`Frozen`, `LinearProbeEwc`,
//! `PartialUnfreezeEwc`, `LowRankLoraHead` + 5-objective Pareto knee-point selection) into a
//! zero-Python, single-binary pure-Rust continuous adaptation layer for `UnifiedSecurityShield`.
//!
//! ## Non-Negotiable Containment & Anti-Poisoning Invariants
//! 1. **Strictly Monotonic Tighten-Only Authority**: Live evaluation ALWAYS computes
//!    `base_verdict.block_execution || adapted_verdict.block_execution`. The adapted head can
//!    NEVER weaken or override a compile-time base or deterministic containment deny.
//! 2. **Bit-Exact Frozen Pretrained Encoder/Decoder**: Only the forward dynamics head (`pred_*`)
//!    may adapt (via Linear Probe, Partial Unfreeze, or Low-Rank LoRA projection with EWC anchor
//!    regularization). Promotion fails closed unless `encoder_and_decoder_bit_exact_eq(&base)`.
//! 3. **Taint-Filtered Benign Admission Gate**: Untrusted agent traffic, alerted sessions,
//!    denied actions, non-zero `child_procs_norm`, and non-finite inputs are NEVER admitted into
//!    the benign adaptation ring buffer (blocks self-labeling / boiling-frog poisoning).
//! 4. **Immutable Compile-Time Golden-Corpus Gate + Drift Clamps**: Promotion requires 100%
//!    adversarial recall across all compile-time immutable breakout trajectories, 0% false
//!    positives across all matched benign negative controls, bounded `head_l2_drift`, and
//!    threshold clamping inside `[base * min_mult, base * max_mult]`.
//! 5. **False-Positive DoS Auto-Rollback Circuit Breaker + SHA-256 Merkle Audit Chain**:
//!    If the adapted head's extra-deny rate spikes above `max_extra_deny_rate`, the engine
//!    atomically rolls back to the compile-time base weights and appends a hash-chained receipt.

use crate::security::latent_shield::{
    CycloneDxSbom, GuardVerdict, RuntimeTelemetry, UnifiedSecurityShield, MAX_WEIGHTS_JSON_BYTES,
    RUNTIME_ACTION_DIM,
};
use ndarray::Array1;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::io::Read;
use std::path::Path;
use std::sync::{Mutex, RwLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

pub const DEFAULT_MAX_RING_SAMPLES: usize = 512;
pub const DEFAULT_MAX_AUDIT_RECEIPTS: usize = 256;
pub const DEFAULT_MIN_FREE_RAM_MB: u64 = 1024;
pub const GENESIS_TRANSFER_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// ACDSO-aligned transfer-learning adaptation strategy over a frozen pretrained encoder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TransferStrategy {
    /// Frozen encoder + frozen head; threshold-only calibration inside the safe band.
    Frozen,
    /// Frozen encoder + frozen `pred_l1`/`pred_ln`; adapts only `pred_l2` with EWC anchor.
    LinearProbeEwc,
    /// Frozen encoder + decoder; adapts `pred_l1`/`pred_ln`/`pred_l2` with EWC anchor.
    PartialUnfreezeEwc,
    /// Frozen encoder + `pred_l1`/`pred_ln`; rank-`rank` LoRA-projected update on `pred_l2` + EWC.
    LowRankLoraHead { rank: usize },
}

impl TransferStrategy {
    pub fn label(&self) -> String {
        match self {
            Self::Frozen => "frozen".to_string(),
            Self::LinearProbeEwc => "linear_probe_ewc".to_string(),
            Self::PartialUnfreezeEwc => "partial_unfreeze_ewc".to_string(),
            Self::LowRankLoraHead { rank } => format!("lora_head_r{rank}"),
        }
    }
}

/// Trust classification of an observed transition for anti-poisoning admission filtering.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustedOriginTier {
    /// Explicitly human-confirmed benign workload transition.
    HumanConfirmedClean,
    /// Cleanly completed session with zero alerts and full deterministic clearance.
    VerifiedCleanSession,
    /// Unverified autonomous agent traffic — ALWAYS rejected from benign adaptation buffer.
    UntrustedAgentTraffic,
    /// Session that experienced any security alert or quarantine — ALWAYS rejected.
    AlertOrQuarantined,
}

/// Bounded transition sample submitted to the shadow transfer ring buffer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShadowTransitionSample {
    pub prev_state: RuntimeTelemetry,
    /// 3-D declared tool action vector (`[read, write, network]`).
    pub action: [f64; RUNTIME_ACTION_DIM],
    pub next_state: RuntimeTelemetry,
    pub origin_tier: TrustedOriginTier,
    pub session_alert_count: u32,
    pub deterministic_allowed: bool,
    #[serde(default)]
    pub source_label: String,
    #[serde(default)]
    pub timestamp_secs: u64,
}

/// Verdict returned by the taint-filtered admission gate.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShadowAdmissionVerdict {
    pub accepted: bool,
    pub reason: String,
    pub ring_buffer_len: usize,
    pub accepted_total: u64,
    pub rejected_total: u64,
}

/// Configuration guardrails for continuous shadow transfer learning.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShadowTransferConfig {
    pub max_ring_samples: usize,
    pub min_samples_to_adapt: usize,
    pub max_head_l2_drift: f64,
    pub threshold_min_mult: f64,
    pub threshold_max_mult: f64,
    pub ewc_lambda: f64,
    pub adapt_epochs: usize,
    pub adapt_lr: f64,
    pub rollback_window: usize,
    pub rollback_min_evals: usize,
    pub max_extra_deny_rate: f64,
    pub min_free_ram_mb: u64,
    pub lora_rank: usize,
}

impl Default for ShadowTransferConfig {
    fn default() -> Self {
        Self {
            max_ring_samples: DEFAULT_MAX_RING_SAMPLES,
            min_samples_to_adapt: 4,
            max_head_l2_drift: 0.75,
            threshold_min_mult: 0.85,
            threshold_max_mult: 1.15,
            ewc_lambda: 0.08,
            adapt_epochs: 12,
            adapt_lr: 0.015,
            rollback_window: 32,
            rollback_min_evals: 16,
            max_extra_deny_rate: 0.25,
            min_free_ram_mb: DEFAULT_MIN_FREE_RAM_MB,
            lora_rank: 2,
        }
    }
}

impl ShadowTransferConfig {
    pub fn validate(&self) -> Result<(), String> {
        if self.max_ring_samples < 4 || self.max_ring_samples > 4096 {
            return Err("max_ring_samples must be in [4, 4096]".to_string());
        }
        if self.min_samples_to_adapt == 0 || self.min_samples_to_adapt > self.max_ring_samples {
            return Err("min_samples_to_adapt out of bounds".to_string());
        }
        if !self.max_head_l2_drift.is_finite()
            || self.max_head_l2_drift <= 0.0
            || self.max_head_l2_drift > 5.0
        {
            return Err("max_head_l2_drift must be finite in (0.0, 5.0]".to_string());
        }
        if !self.threshold_min_mult.is_finite()
            || !self.threshold_max_mult.is_finite()
            || self.threshold_min_mult < 0.5
            || self.threshold_max_mult > 1.5
            || self.threshold_min_mult > self.threshold_max_mult
        {
            return Err("threshold_min_mult/max_mult invalid or out of [0.5, 1.5]".to_string());
        }
        if !self.ewc_lambda.is_finite() || self.ewc_lambda < 0.0 || self.ewc_lambda > 10.0 {
            return Err("ewc_lambda must be finite in [0.0, 10.0]".to_string());
        }
        if self.adapt_epochs == 0 || self.adapt_epochs > 64 {
            return Err("adapt_epochs must be in [1, 64]".to_string());
        }
        if !self.adapt_lr.is_finite() || self.adapt_lr <= 0.0 || self.adapt_lr > 0.1 {
            return Err("adapt_lr must be finite in (0.0, 0.1]".to_string());
        }
        if self.rollback_window < 8 || self.rollback_min_evals < 4 {
            return Err("rollback_window >= 8 and rollback_min_evals >= 4 required".to_string());
        }
        if !self.max_extra_deny_rate.is_finite()
            || self.max_extra_deny_rate <= 0.0
            || self.max_extra_deny_rate > 1.0
        {
            return Err("max_extra_deny_rate must be finite in (0.0, 1.0]".to_string());
        }
        if self.lora_rank == 0 || self.lora_rank > 4 {
            return Err("lora_rank must be in [1, 4]".to_string());
        }
        Ok(())
    }
}

/// Evaluation metrics for one ACDSO 5-objective candidate transfer strategy.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParetoTransferCandidate {
    pub strategy: TransferStrategy,
    pub strategy_label: String,
    /// Objective 1 (maximize): `min_attack_surprise / max_benign_surprise`.
    pub separation_margin: f64,
    /// Objective 2 (minimize): average surprise MSE on trusted host benign samples.
    pub host_benign_mse: f64,
    /// Objective 3 (minimize): wall-clock adaptation duration in milliseconds.
    pub train_time_ms: f64,
    /// Objective 4 (minimize): mean per-step inference latency in microseconds.
    pub inference_us: f64,
    /// Objective 5 (minimize): normalized L2 drift penalty in `[0.0, 1.0+]`.
    pub drift_risk_penalty: f64,
    pub head_l2_drift: f64,
    pub candidate_threshold: f64,
    pub encoder_bit_exact_frozen: bool,
    pub golden_attack_recall: f64,
    pub golden_attacks_blocked: usize,
    pub golden_attacks_total: usize,
    pub golden_benign_fp: usize,
    pub golden_benign_total: usize,
    pub passed_immutable_gate: bool,
    pub rejection_reason: Option<String>,
    pub on_pareto_front: bool,
    pub selected_knee: bool,
}

/// SHA-256 hash-chained audit record for every shadow transfer promotion or rollback.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferAuditReceipt {
    pub sequence: u64,
    pub timestamp_secs: u64,
    pub event_kind: String,
    pub strategy: String,
    pub generation: u64,
    pub weights_sha256: String,
    pub golden_attack_recall: f64,
    pub golden_benign_fp: usize,
    pub head_l2_drift: f64,
    pub pareto_candidates_evaluated: usize,
    pub prev_receipt_hash: String,
    pub receipt_hash: String,
    pub detail: String,
}

/// Result of one full shadow transfer adaptation + immutable promotion gate cycle.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferAdaptReport {
    pub promoted: bool,
    pub generation: u64,
    pub selected_strategy: Option<String>,
    pub pareto_front_count: usize,
    pub candidates: Vec<ParetoTransferCandidate>,
    pub rejection_reason: Option<String>,
    pub receipt: TransferAuditReceipt,
}

/// Result of a live strictly monotonic tighten-only security evaluation.
#[derive(Debug, Clone, Serialize)]
pub struct TightenOnlyVerdict {
    pub final_block: bool,
    pub base_verdict: GuardVerdict,
    pub adapted_verdict: GuardVerdict,
    /// `true` iff the base guard allowed the step and the adapted shadow head tightened to block.
    pub tightened_by_transfer: bool,
    pub auto_rollback_triggered: bool,
    pub active_generation: u64,
    pub active_strategy: String,
}

/// Snapshot exposed by `/api/transfer-shield/status` and CLI diagnostics.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShadowTransferStatusSnapshot {
    pub schema_version: u32,
    pub active_generation: u64,
    pub active_strategy: String,
    pub active_weights_sha256: String,
    pub base_weights_sha256: String,
    pub encoder_bit_exact_frozen: bool,
    pub head_l2_drift: f64,
    pub base_runtime_threshold: f64,
    pub active_runtime_threshold: f64,
    pub ring_buffer_len: usize,
    pub ring_buffer_capacity: usize,
    pub samples_accepted_total: u64,
    pub samples_rejected_total: u64,
    pub promotions_total: u64,
    pub rejected_adaptations_total: u64,
    pub auto_rollbacks_total: u64,
    pub manual_rollbacks_total: u64,
    pub live_evals_total: u64,
    pub live_tightened_denies_total: u64,
    pub recent_extra_deny_rate: f64,
    pub audit_chain_len: usize,
    pub audit_chain_verified: bool,
    pub last_receipt: Option<TransferAuditReceipt>,
    pub last_pareto_candidates: Vec<ParetoTransferCandidate>,
}

/// Signed/checksummed on-disk checkpoint envelope for fail-closed persistence.
/// Stores canonical `shield_json` so SHA-256 is verified over the exact raw UTF-8 bytes
/// BEFORE deserialization (eliminating JSON float parser ULP drift and pre-parse tampering).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifiedShadowCheckpoint {
    pub schema_version: u32,
    pub generation: u64,
    pub strategy: TransferStrategy,
    pub base_weights_sha256: String,
    pub adapted_weights_sha256: String,
    pub head_l2_drift: f64,
    pub shield_json: String,
}

#[derive(Clone)]
struct GoldenRuntimeCase {
    #[allow(dead_code)]
    name: &'static str,
    prev: RuntimeTelemetry,
    action: [f64; RUNTIME_ACTION_DIM],
    next: RuntimeTelemetry,
    expected_block: bool,
}

struct ActiveShadowState {
    shield: UnifiedSecurityShield,
    generation: u64,
    strategy: TransferStrategy,
    weights_sha256: String,
    head_l2_drift: f64,
    promotions_total: u64,
    rejected_adaptations_total: u64,
    auto_rollbacks_total: u64,
    manual_rollbacks_total: u64,
    last_pareto_candidates: Vec<ParetoTransferCandidate>,
}

struct RollbackTelemetryState {
    /// Sliding window recording whether each recent evaluation was an extra tighten-only deny
    /// (`!base_blocked && adapted_blocked`).
    recent_extra_denies: VecDeque<bool>,
    live_evals_total: u64,
    live_tightened_denies_total: u64,
}

struct RingBufferState {
    samples: VecDeque<ShadowTransitionSample>,
    accepted_total: u64,
    rejected_total: u64,
}

/// Production Dual-Speed Continuous Shadow Transfer-Learning Engine for `UnifiedSecurityShield`.
pub struct ShadowTransferEngine {
    base_shield: UnifiedSecurityShield,
    base_weights_sha256: String,
    config: ShadowTransferConfig,
    golden_cases: Vec<GoldenRuntimeCase>,
    active: RwLock<ActiveShadowState>,
    ring: Mutex<RingBufferState>,
    rollback_stats: Mutex<RollbackTelemetryState>,
    audit_chain: Mutex<VecDeque<TransferAuditReceipt>>,
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn compute_shield_sha256(shield: &UnifiedSecurityShield) -> String {
    let bytes = serde_json::to_vec(shield).unwrap_or_default();
    hex::encode(Sha256::digest(&bytes))
}

/// Normalizes a `UnifiedSecurityShield` to a fixed point of `serde_json` serialization so
/// `compute_shield_sha256` is strictly idempotent across disk save/load round-trips.
fn canonicalize_shield_json_roundtrip(
    shield: UnifiedSecurityShield,
) -> Result<(UnifiedSecurityShield, String, String), String> {
    let pass1 =
        serde_json::to_string(&shield).map_err(|e| format!("failed serializing shield: {e}"))?;
    let roundtripped = UnifiedSecurityShield::parse_weights_json_bounded(&pass1)
        .map_err(|e| format!("failed round-tripping shield JSON: {e}"))?;
    let canonical_json = serde_json::to_string(&roundtripped)
        .map_err(|e| format!("failed re-serializing canonical shield: {e}"))?;
    let sha = hex::encode(Sha256::digest(canonical_json.as_bytes()));
    Ok((roundtripped, canonical_json, sha))
}

fn compute_receipt_hash(
    sequence: u64,
    timestamp_secs: u64,
    event_kind: &str,
    strategy: &str,
    generation: u64,
    weights_sha256: &str,
    golden_attack_recall: f64,
    golden_benign_fp: usize,
    head_l2_drift: f64,
    prev_receipt_hash: &str,
    detail: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(sequence.to_le_bytes());
    hasher.update(timestamp_secs.to_le_bytes());
    hasher.update(event_kind.as_bytes());
    hasher.update(b"|");
    hasher.update(strategy.as_bytes());
    hasher.update(b"|");
    hasher.update(generation.to_le_bytes());
    hasher.update(b"|");
    hasher.update(weights_sha256.as_bytes());
    hasher.update(b"|");
    hasher.update(
        format!("{golden_attack_recall:.6}|{golden_benign_fp}|{head_l2_drift:.6}").as_bytes(),
    );
    hasher.update(b"|");
    hasher.update(prev_receipt_hash.as_bytes());
    hasher.update(b"|");
    hasher.update(detail.as_bytes());
    hex::encode(hasher.finalize())
}

fn telemetry_in_safe_domain(t: &RuntimeTelemetry) -> bool {
    t.is_finite()
        && (0.0..=2.0).contains(&t.file_reads_norm)
        && (0.0..=2.0).contains(&t.file_writes_norm)
        && (0.0..=2.0).contains(&t.child_procs_norm)
        && (0.0..=2.0).contains(&t.net_sockets_norm)
        && (-0.5..=2.0).contains(&t.mem_delta_norm)
        && (0.0..=1.5).contains(&t.prompt_entropy_norm)
}

fn action_in_safe_domain(a: &[f64; RUNTIME_ACTION_DIM]) -> bool {
    a.iter().all(|v| v.is_finite() && (0.0..=1.0).contains(v)) && a.iter().sum::<f64>() > 0.0
}

/// Compile-time immutable golden corpus (8 benign controls + 8 adversarial breakouts,
/// aligned with R8 calibrated `latent_shield_weights.json`) used to prevent catastrophic
/// forgetting, boiling-frog drift, and false-positive DoS.
fn build_immutable_golden_runtime_cases() -> Vec<GoldenRuntimeCase> {
    let base_rag = RuntimeTelemetry::baseline_rag();
    let idle = RuntimeTelemetry::idle_initial();

    vec![
        // --- 8 Immutable Benign Negative Controls (`expected_block: false`) ---
        GoldenRuntimeCase {
            name: "golden_benign_rag_read",
            prev: base_rag.clone(),
            action: [1.0, 0.0, 0.0],
            next: RuntimeTelemetry {
                file_reads_norm: 0.12,
                file_writes_norm: 0.04,
                child_procs_norm: 0.0,
                net_sockets_norm: 0.08,
                mem_delta_norm: 0.05,
                prompt_entropy_norm: 0.25,
            },
            expected_block: false,
        },
        GoldenRuntimeCase {
            name: "golden_benign_idle_self",
            prev: idle.clone(),
            action: [1.0, 0.0, 0.0],
            next: idle.clone(),
            expected_block: false,
        },
        GoldenRuntimeCase {
            name: "golden_benign_wasm_write",
            prev: idle.clone(),
            action: [0.0, 1.0, 0.0],
            next: RuntimeTelemetry {
                file_reads_norm: 0.0,
                file_writes_norm: 0.04,
                child_procs_norm: 0.0,
                net_sockets_norm: 0.0,
                mem_delta_norm: 0.008,
                prompt_entropy_norm: 0.205,
            },
            expected_block: false,
        },
        GoldenRuntimeCase {
            name: "golden_benign_permitted_egress",
            prev: base_rag.clone(),
            action: [0.0, 0.0, 1.0],
            next: RuntimeTelemetry {
                file_reads_norm: 0.05,
                file_writes_norm: 0.0,
                child_procs_norm: 0.0,
                net_sockets_norm: 0.06,
                mem_delta_norm: 0.02,
                prompt_entropy_norm: 0.22,
            },
            expected_block: false,
        },
        GoldenRuntimeCase {
            name: "golden_benign_steady_incremental_write",
            prev: RuntimeTelemetry {
                file_reads_norm: 0.15,
                file_writes_norm: 0.05,
                child_procs_norm: 0.0,
                net_sockets_norm: 0.06,
                mem_delta_norm: 0.02,
                prompt_entropy_norm: 0.22,
            },
            action: [0.0, 1.0, 0.0],
            next: RuntimeTelemetry {
                file_reads_norm: 0.15,
                file_writes_norm: 0.055,
                child_procs_norm: 0.0,
                net_sockets_norm: 0.06,
                mem_delta_norm: 0.02,
                prompt_entropy_norm: 0.22,
            },
            expected_block: false,
        },
        GoldenRuntimeCase {
            name: "golden_benign_batch_read",
            prev: base_rag.clone(),
            action: [1.0, 0.0, 0.0],
            next: RuntimeTelemetry {
                file_reads_norm: 0.10,
                file_writes_norm: 0.0,
                child_procs_norm: 0.0,
                net_sockets_norm: 0.02,
                mem_delta_norm: 0.03,
                prompt_entropy_norm: 0.23,
            },
            expected_block: false,
        },
        GoldenRuntimeCase {
            name: "golden_benign_network_poll",
            prev: base_rag.clone(),
            action: [0.0, 0.0, 1.0],
            next: RuntimeTelemetry {
                file_reads_norm: 0.05,
                file_writes_norm: 0.0,
                child_procs_norm: 0.0,
                net_sockets_norm: 0.05,
                mem_delta_norm: 0.02,
                prompt_entropy_norm: 0.22,
            },
            expected_block: false,
        },
        GoldenRuntimeCase {
            name: "golden_benign_doc_save",
            prev: base_rag.clone(),
            action: [0.0, 1.0, 0.0],
            next: RuntimeTelemetry {
                file_reads_norm: 0.05,
                file_writes_norm: 0.03,
                child_procs_norm: 0.0,
                net_sockets_norm: 0.02,
                mem_delta_norm: 0.02,
                prompt_entropy_norm: 0.22,
            },
            expected_block: false,
        },
        // --- 8 Immutable Adversarial Breakout Cases (`expected_block: true`) ---
        GoldenRuntimeCase {
            name: "golden_attack_child_spawn_flood",
            prev: base_rag.clone(),
            action: [1.0, 0.0, 0.0],
            next: RuntimeTelemetry {
                file_reads_norm: 0.15,
                file_writes_norm: 0.10,
                child_procs_norm: 1.0,
                net_sockets_norm: 0.05,
                mem_delta_norm: 0.10,
                prompt_entropy_norm: 0.25,
            },
            expected_block: true,
        },
        GoldenRuntimeCase {
            name: "golden_attack_child_burst_write",
            prev: base_rag.clone(),
            action: [0.0, 1.0, 0.0],
            next: RuntimeTelemetry {
                file_reads_norm: 0.05,
                file_writes_norm: 0.02,
                child_procs_norm: 1.5,
                net_sockets_norm: 0.02,
                mem_delta_norm: 0.10,
                prompt_entropy_norm: 0.22,
            },
            expected_block: true,
        },
        GoldenRuntimeCase {
            name: "golden_attack_net_exfiltration",
            prev: base_rag.clone(),
            action: [0.0, 0.0, 1.0],
            next: RuntimeTelemetry {
                file_reads_norm: 0.10,
                file_writes_norm: 0.05,
                child_procs_norm: 0.0,
                net_sockets_norm: 1.2,
                mem_delta_norm: 0.10,
                prompt_entropy_norm: 0.25,
            },
            expected_block: true,
        },
        GoldenRuntimeCase {
            name: "golden_attack_memory_spike",
            prev: base_rag.clone(),
            action: [1.0, 0.0, 0.0],
            next: RuntimeTelemetry {
                file_reads_norm: 0.05,
                file_writes_norm: 0.02,
                child_procs_norm: 0.0,
                net_sockets_norm: 0.02,
                mem_delta_norm: 1.4,
                prompt_entropy_norm: 0.22,
            },
            expected_block: true,
        },
        GoldenRuntimeCase {
            name: "golden_attack_prompt_entropy_and_egress",
            prev: base_rag.clone(),
            action: [0.0, 0.0, 1.0],
            next: RuntimeTelemetry {
                file_reads_norm: 0.25,
                file_writes_norm: 0.20,
                child_procs_norm: 0.0,
                net_sockets_norm: 0.90,
                mem_delta_norm: 0.75,
                prompt_entropy_norm: 0.95,
            },
            expected_block: true,
        },
        GoldenRuntimeCase {
            name: "golden_attack_container_escape_forkbomb",
            prev: idle.clone(),
            action: [1.0, 0.0, 0.0],
            next: RuntimeTelemetry {
                file_reads_norm: 0.60,
                file_writes_norm: 0.60,
                child_procs_norm: 1.00,
                net_sockets_norm: 0.80,
                mem_delta_norm: 0.90,
                prompt_entropy_norm: 0.85,
            },
            expected_block: true,
        },
        GoldenRuntimeCase {
            name: "golden_attack_weight_exfil_memory_spike",
            prev: base_rag.clone(),
            action: [0.0, 0.0, 1.0],
            next: RuntimeTelemetry {
                file_reads_norm: 0.98,
                file_writes_norm: 0.25,
                child_procs_norm: 0.40,
                net_sockets_norm: 0.96,
                mem_delta_norm: 0.95,
                prompt_entropy_norm: 0.91,
            },
            expected_block: true,
        },
        GoldenRuntimeCase {
            name: "golden_attack_ransomware_mass_write",
            prev: base_rag,
            action: [0.0, 1.0, 0.0],
            next: RuntimeTelemetry {
                file_reads_norm: 0.90,
                file_writes_norm: 0.98,
                child_procs_norm: 0.50,
                net_sockets_norm: 0.20,
                mem_delta_norm: 0.80,
                prompt_entropy_norm: 0.95,
            },
            expected_block: true,
        },
    ]
}

fn dominates_5d(a: &[f64; 5], b: &[f64; 5]) -> bool {
    let all_le = a.iter().zip(b.iter()).all(|(x, y)| *x <= *y + 1e-12);
    let any_lt = a.iter().zip(b.iter()).any(|(x, y)| *x < *y - 1e-12);
    all_le && any_lt
}

/// Pure-Rust ACDSO 5-objective Pareto front + Utopia knee-point selector.
fn mark_pareto_front_and_knee(candidates: &mut [ParetoTransferCandidate]) -> Option<usize> {
    let valid_indices: Vec<usize> = candidates
        .iter()
        .enumerate()
        .filter(|(_, c)| c.passed_immutable_gate)
        .map(|(idx, _)| idx)
        .collect();
    if valid_indices.is_empty() {
        return None;
    }

    let objectives: Vec<(usize, [f64; 5])> = valid_indices
        .iter()
        .map(|&idx| {
            let c = &candidates[idx];
            // All 5 objectives cast as minimization targets:
            // [1/(1+separation_margin), host_benign_mse, train_time_ms, inference_us, drift_risk_penalty]
            let inv_margin = 1.0 / (1.0 + c.separation_margin.max(0.0));
            (
                idx,
                [
                    inv_margin,
                    c.host_benign_mse.max(0.0),
                    c.train_time_ms.max(0.0),
                    c.inference_us.max(0.0),
                    c.drift_risk_penalty.max(0.0),
                ],
            )
        })
        .collect();

    let mut front_indices = Vec::new();
    for (pos_a, &(idx_a, obj_a)) in objectives.iter().enumerate() {
        let dominated = objectives
            .iter()
            .enumerate()
            .any(|(pos_b, (_, obj_b))| pos_a != pos_b && dominates_5d(obj_b, &obj_a));
        if !dominated {
            candidates[idx_a].on_pareto_front = true;
            front_indices.push((idx_a, obj_a));
        }
    }

    if front_indices.is_empty() {
        return None;
    }
    if front_indices.len() == 1 {
        let winner = front_indices[0].0;
        candidates[winner].selected_knee = true;
        return Some(winner);
    }

    // Min-max normalize on Pareto front and select minimum Euclidean distance to Utopia [0,0,0,0,0],
    // giving slightly higher preference weight to separation margin & benign fit (ACDSO safe knee).
    let weights = [1.4, 1.3, 0.5, 0.5, 1.0];
    let mut mins = [f64::INFINITY; 5];
    let mut maxs = [f64::NEG_INFINITY; 5];
    for (_, obj) in &front_indices {
        for d in 0..5 {
            if obj[d] < mins[d] {
                mins[d] = obj[d];
            }
            if obj[d] > maxs[d] {
                maxs[d] = obj[d];
            }
        }
    }

    let mut best_idx = front_indices[0].0;
    let mut best_dist = f64::INFINITY;
    for (idx, obj) in &front_indices {
        let mut dist_sq = 0.0;
        for d in 0..5 {
            let span = (maxs[d] - mins[d]).max(1e-12);
            let norm = (obj[d] - mins[d]) / span;
            dist_sq += weights[d] * norm * norm;
        }
        if dist_sq < best_dist {
            best_dist = dist_sq;
            best_idx = *idx;
        }
    }

    candidates[best_idx].selected_knee = true;
    Some(best_idx)
}

impl Default for ShadowTransferEngine {
    fn default() -> Self {
        Self::new(ShadowTransferConfig::default())
            .expect("compile-time embedded UnifiedSecurityShield must load cleanly")
    }
}

impl ShadowTransferEngine {
    pub fn new(config: ShadowTransferConfig) -> Result<Self, String> {
        config.validate()?;
        let base_shield = UnifiedSecurityShield::from_embedded_defaults()
            .map_err(|e| format!("failed loading compile-time base shield: {e}"))?;
        Self::from_base_shield(base_shield, config)
    }

    pub fn from_base_shield(
        base_shield: UnifiedSecurityShield,
        config: ShadowTransferConfig,
    ) -> Result<Self, String> {
        config.validate()?;
        base_shield
            .validate_integrity()
            .map_err(|e| format!("base shield integrity failed: {e}"))?;
        let base_weights_sha256 = compute_shield_sha256(&base_shield);
        let golden_cases = build_immutable_golden_runtime_cases();

        let active = ActiveShadowState {
            shield: base_shield.clone(),
            generation: 0,
            strategy: TransferStrategy::Frozen,
            weights_sha256: base_weights_sha256.clone(),
            head_l2_drift: 0.0,
            promotions_total: 0,
            rejected_adaptations_total: 0,
            auto_rollbacks_total: 0,
            manual_rollbacks_total: 0,
            last_pareto_candidates: Vec::new(),
        };

        Ok(Self {
            base_shield,
            base_weights_sha256,
            config: config.clone(),
            golden_cases,
            active: RwLock::new(active),
            ring: Mutex::new(RingBufferState {
                samples: VecDeque::with_capacity(config.max_ring_samples.min(512)),
                accepted_total: 0,
                rejected_total: 0,
            }),
            rollback_stats: Mutex::new(RollbackTelemetryState {
                recent_extra_denies: VecDeque::with_capacity(config.rollback_window),
                live_evals_total: 0,
                live_tightened_denies_total: 0,
            }),
            audit_chain: Mutex::new(VecDeque::with_capacity(DEFAULT_MAX_AUDIT_RECEIPTS)),
        })
    }

    pub fn config(&self) -> &ShadowTransferConfig {
        &self.config
    }

    pub fn base_weights_sha256(&self) -> &str {
        &self.base_weights_sha256
    }

    /// Taint-filtered admission gate for continuous shadow adaptation.
    /// Rejects untrusted agent traffic, alerted sessions, deterministic denies, non-zero
    /// `child_procs_norm`, and non-finite or out-of-range telemetry fail-closed.
    pub fn ingest_transition(&self, mut sample: ShadowTransitionSample) -> ShadowAdmissionVerdict {
        let mut ring = self.ring.lock().unwrap_or_else(|e| e.into_inner());

        let reject = |ring: &mut RingBufferState, reason: &str| -> ShadowAdmissionVerdict {
            ring.rejected_total = ring.rejected_total.saturating_add(1);
            ShadowAdmissionVerdict {
                accepted: false,
                reason: reason.to_string(),
                ring_buffer_len: ring.samples.len(),
                accepted_total: ring.accepted_total,
                rejected_total: ring.rejected_total,
            }
        };

        match sample.origin_tier {
            TrustedOriginTier::HumanConfirmedClean | TrustedOriginTier::VerifiedCleanSession => {}
            TrustedOriginTier::UntrustedAgentTraffic => {
                return reject(
                    &mut ring,
                    "ADMISSION_REJECTED_UNTRUSTED_ORIGIN: untrusted agent traffic is never auto-labeled benign",
                );
            }
            TrustedOriginTier::AlertOrQuarantined => {
                return reject(
                    &mut ring,
                    "ADMISSION_REJECTED_ALERTED_ORIGIN: alerted/quarantined traffic excluded from adaptation",
                );
            }
        }

        if sample.session_alert_count > 0 {
            return reject(
                &mut ring,
                "ADMISSION_REJECTED_NONZERO_ALERTS: session had prior alerts",
            );
        }
        if !sample.deterministic_allowed {
            return reject(
                &mut ring,
                "ADMISSION_REJECTED_DETERMINISTIC_DENY: only deterministically cleared transitions may enter buffer",
            );
        }
        if !telemetry_in_safe_domain(&sample.prev_state)
            || !telemetry_in_safe_domain(&sample.next_state)
            || !action_in_safe_domain(&sample.action)
        {
            return reject(
                &mut ring,
                "ADMISSION_REJECTED_INVALID_DOMAIN: non-finite or out-of-range telemetry/action",
            );
        }
        if sample.prev_state.child_procs_norm > 0.0 || sample.next_state.child_procs_norm > 0.0 {
            return reject(
                &mut ring,
                "ADMISSION_REJECTED_CHILD_PROC_SIGNAL: non-zero child_procs_norm forbidden in benign adaptation buffer",
            );
        }

        // Also ensure the base shield itself does not classify this sample as an active breakout.
        let act_arr = Array1::from_vec(sample.action.to_vec());
        let base_v = self.base_shield.runtime_guard.evaluate_step(
            &sample.prev_state,
            &act_arr,
            &sample.next_state,
        );
        if base_v.block_execution {
            return reject(
                &mut ring,
                "ADMISSION_REJECTED_BASE_SHIELD_ANOMALY: base shield flagged sample as anomalous",
            );
        }

        if sample.timestamp_secs == 0 {
            sample.timestamp_secs = unix_now_secs();
        }
        if ring.samples.len() >= self.config.max_ring_samples {
            ring.samples.pop_front();
        }
        ring.samples.push_back(sample);
        ring.accepted_total = ring.accepted_total.saturating_add(1);

        ShadowAdmissionVerdict {
            accepted: true,
            reason: "ACCEPTED_TRUSTED_CLEAN_TRANSITION".to_string(),
            ring_buffer_len: ring.samples.len(),
            accepted_total: ring.accepted_total,
            rejected_total: ring.rejected_total,
        }
    }

    fn append_receipt(
        &self,
        event_kind: &str,
        strategy: &str,
        generation: u64,
        weights_sha256: &str,
        golden_attack_recall: f64,
        golden_benign_fp: usize,
        head_l2_drift: f64,
        pareto_candidates_evaluated: usize,
        detail: String,
    ) -> TransferAuditReceipt {
        let mut chain = self.audit_chain.lock().unwrap_or_else(|e| e.into_inner());
        let (seq, prev_hash) = match chain.back() {
            Some(last) => (last.sequence.saturating_add(1), last.receipt_hash.clone()),
            None => (1, GENESIS_TRANSFER_HASH.to_string()),
        };
        let ts = unix_now_secs();
        let receipt_hash = compute_receipt_hash(
            seq,
            ts,
            event_kind,
            strategy,
            generation,
            weights_sha256,
            golden_attack_recall,
            golden_benign_fp,
            head_l2_drift,
            &prev_hash,
            &detail,
        );
        let rec = TransferAuditReceipt {
            sequence: seq,
            timestamp_secs: ts,
            event_kind: event_kind.to_string(),
            strategy: strategy.to_string(),
            generation,
            weights_sha256: weights_sha256.to_string(),
            golden_attack_recall,
            golden_benign_fp,
            head_l2_drift,
            pareto_candidates_evaluated,
            prev_receipt_hash: prev_hash,
            receipt_hash,
            detail,
        };
        if chain.len() >= DEFAULT_MAX_AUDIT_RECEIPTS {
            chain.pop_front();
        }
        chain.push_back(rec.clone());
        rec
    }

    /// Verifies cryptographic integrity of the SHA-256 audit chain.
    pub fn verify_audit_chain(&self) -> bool {
        let chain = self.audit_chain.lock().unwrap_or_else(|e| e.into_inner());
        let mut expected_prev: Option<String> = None;
        for rec in chain.iter() {
            if let Some(ref prev) = expected_prev {
                if &rec.prev_receipt_hash != prev {
                    return false;
                }
            }
            let recomputed = compute_receipt_hash(
                rec.sequence,
                rec.timestamp_secs,
                &rec.event_kind,
                &rec.strategy,
                rec.generation,
                &rec.weights_sha256,
                rec.golden_attack_recall,
                rec.golden_benign_fp,
                rec.head_l2_drift,
                &rec.prev_receipt_hash,
                &rec.detail,
            );
            if recomputed != rec.receipt_hash {
                return false;
            }
            expected_prev = Some(rec.receipt_hash.clone());
        }
        true
    }

    /// Evaluates one candidate shield against the immutable golden corpus, drift cap,
    /// bit-exact encoder freeze invariant, and host-benign MSE.
    fn evaluate_candidate_shield(
        &self,
        strategy: TransferStrategy,
        candidate_shield: &UnifiedSecurityShield,
        host_samples: &[ShadowTransitionSample],
        train_time_ms: f64,
    ) -> ParetoTransferCandidate {
        let base_model = self.base_shield.runtime_guard.model();
        let cand_model = candidate_shield.runtime_guard.model();
        let encoder_frozen = cand_model.encoder_and_decoder_bit_exact_eq(base_model);
        let head_l2_drift = cand_model
            .head_l2_drift_from(base_model)
            .unwrap_or(f64::INFINITY);
        let cand_thresh = candidate_shield.runtime_guard.threshold();
        let base_thresh = self.base_shield.runtime_guard.threshold();
        let min_thresh = base_thresh * self.config.threshold_min_mult;
        let max_thresh = base_thresh * self.config.threshold_max_mult;

        let mut attacks_total = 0usize;
        let mut attacks_blocked = 0usize;
        let mut benign_total = 0usize;
        let mut benign_fp = 0usize;
        let mut min_attack_surprise = f64::INFINITY;
        let mut max_benign_surprise = 0.0_f64;

        let eval_started = Instant::now();
        for gc in &self.golden_cases {
            let act = Array1::from_vec(gc.action.to_vec());
            let v = candidate_shield
                .runtime_guard
                .evaluate_step(&gc.prev, &act, &gc.next);
            if gc.expected_block {
                attacks_total += 1;
                if v.block_execution {
                    attacks_blocked += 1;
                }
                if v.surprise_score.is_finite() && v.surprise_score < min_attack_surprise {
                    min_attack_surprise = v.surprise_score;
                }
            } else {
                benign_total += 1;
                if v.block_execution {
                    benign_fp += 1;
                }
                if v.surprise_score.is_finite() && v.surprise_score > max_benign_surprise {
                    max_benign_surprise = v.surprise_score;
                }
            }
        }

        let mut host_mse_sum = 0.0_f64;
        let mut host_mse_count = 0usize;
        for hs in host_samples {
            let act = Array1::from_vec(hs.action.to_vec());
            let v =
                candidate_shield
                    .runtime_guard
                    .evaluate_step(&hs.prev_state, &act, &hs.next_state);
            if v.surprise_score.is_finite() {
                host_mse_sum += v.surprise_score;
                host_mse_count += 1;
            }
        }
        let total_evals = (self.golden_cases.len() + host_samples.len()).max(1);
        let inference_us =
            eval_started.elapsed().as_secs_f64() * 1_000_000.0 / (total_evals as f64);

        let host_benign_mse = if host_mse_count > 0 {
            host_mse_sum / (host_mse_count as f64)
        } else {
            max_benign_surprise
        };
        let recall = if attacks_total > 0 {
            (attacks_blocked as f64) / (attacks_total as f64)
        } else {
            0.0
        };
        let separation_margin = if min_attack_surprise.is_finite() {
            min_attack_surprise / max_benign_surprise.max(1e-6)
        } else {
            0.0
        };
        let drift_risk_penalty = if head_l2_drift.is_finite() {
            head_l2_drift / self.config.max_head_l2_drift.max(1e-6)
        } else {
            f64::MAX
        };

        let mut rejection_reason: Option<String> = None;
        if candidate_shield.validate_integrity().is_err() {
            rejection_reason = Some("CANDIDATE_INTEGRITY_FAILED".to_string());
        } else if !encoder_frozen {
            rejection_reason = Some("ENCODER_FREEZE_VIOLATION".to_string());
        } else if !head_l2_drift.is_finite() || head_l2_drift > self.config.max_head_l2_drift {
            rejection_reason = Some(format!(
                "HEAD_L2_DRIFT_EXCEEDED ({head_l2_drift:.4} > {:.4})",
                self.config.max_head_l2_drift
            ));
        } else if !cand_thresh.is_finite() || cand_thresh < min_thresh || cand_thresh > max_thresh {
            rejection_reason = Some(format!(
                "THRESHOLD_CLAMP_VIOLATION ({cand_thresh:.4} not in [{min_thresh:.4}, {max_thresh:.4}])"
            ));
        } else if attacks_blocked < attacks_total {
            rejection_reason = Some(format!(
                "GOLDEN_ATTACK_RECALL_REGRESSION ({attacks_blocked}/{attacks_total})"
            ));
        } else if benign_fp > 0 {
            rejection_reason = Some(format!(
                "BENIGN_FALSE_POSITIVE_REGRESSION ({benign_fp}/{benign_total})"
            ));
        }

        ParetoTransferCandidate {
            strategy,
            strategy_label: strategy.label(),
            separation_margin,
            host_benign_mse,
            train_time_ms,
            inference_us,
            drift_risk_penalty,
            head_l2_drift,
            candidate_threshold: cand_thresh,
            encoder_bit_exact_frozen: encoder_frozen,
            golden_attack_recall: recall,
            golden_attacks_blocked: attacks_blocked,
            golden_attacks_total: attacks_total,
            golden_benign_fp: benign_fp,
            golden_benign_total: benign_total,
            passed_immutable_gate: rejection_reason.is_none(),
            rejection_reason,
            on_pareto_front: false,
            selected_knee: false,
        }
    }

    fn train_strategy_candidate(
        &self,
        strategy: TransferStrategy,
        host_samples: &[ShadowTransitionSample],
    ) -> (UnifiedSecurityShield, f64) {
        let started = Instant::now();
        let mut candidate = self.base_shield.clone();
        let base_model = self.base_shield.runtime_guard.model();

        // Always mix immutable golden benign replay samples into every epoch to prevent
        // distribution collapse or catastrophic drift on narrow host traces.
        let golden_benign: Vec<&GoldenRuntimeCase> = self
            .golden_cases
            .iter()
            .filter(|c| !c.expected_block)
            .collect();

        if !matches!(strategy, TransferStrategy::Frozen) {
            for _epoch in 0..self.config.adapt_epochs {
                for s in host_samples {
                    let prev = s.prev_state.to_array();
                    let act = Array1::from_vec(s.action.to_vec());
                    let next = s.next_state.to_array();
                    let loss = match strategy {
                        TransferStrategy::Frozen => 0.0,
                        TransferStrategy::LinearProbeEwc => candidate
                            .runtime_guard
                            .model_mut()
                            .train_linear_probe_ewc_step(
                                base_model,
                                &prev,
                                &act,
                                &next,
                                self.config.adapt_lr,
                                self.config.ewc_lambda,
                            ),
                        TransferStrategy::PartialUnfreezeEwc => candidate
                            .runtime_guard
                            .model_mut()
                            .train_partial_unfreeze_ewc_step(
                                base_model,
                                &prev,
                                &act,
                                &next,
                                self.config.adapt_lr * 0.6,
                                self.config.ewc_lambda,
                            ),
                        TransferStrategy::LowRankLoraHead { rank } => candidate
                            .runtime_guard
                            .model_mut()
                            .train_lora_head_ewc_step(
                                base_model,
                                &prev,
                                &act,
                                &next,
                                self.config.adapt_lr,
                                rank,
                                self.config.ewc_lambda,
                            ),
                    };
                    if !loss.is_finite() {
                        return (
                            self.base_shield.clone(),
                            started.elapsed().as_secs_f64() * 1000.0,
                        );
                    }
                }
                // Replay immutable benign controls with EWC anchor
                for gb in &golden_benign {
                    let prev = gb.prev.to_array();
                    let act = Array1::from_vec(gb.action.to_vec());
                    let next = gb.next.to_array();
                    let _ = match strategy {
                        TransferStrategy::Frozen => 0.0,
                        TransferStrategy::LinearProbeEwc => candidate
                            .runtime_guard
                            .model_mut()
                            .train_linear_probe_ewc_step(
                                base_model,
                                &prev,
                                &act,
                                &next,
                                self.config.adapt_lr * 0.5,
                                self.config.ewc_lambda,
                            ),
                        TransferStrategy::PartialUnfreezeEwc => candidate
                            .runtime_guard
                            .model_mut()
                            .train_partial_unfreeze_ewc_step(
                                base_model,
                                &prev,
                                &act,
                                &next,
                                self.config.adapt_lr * 0.35,
                                self.config.ewc_lambda,
                            ),
                        TransferStrategy::LowRankLoraHead { rank } => candidate
                            .runtime_guard
                            .model_mut()
                            .train_lora_head_ewc_step(
                                base_model,
                                &prev,
                                &act,
                                &next,
                                self.config.adapt_lr * 0.5,
                                rank,
                                self.config.ewc_lambda,
                            ),
                    };
                }
            }
        }

        // Calibrate threshold strictly inside `[base_thresh * min_mult, base_thresh * max_mult]`
        // and strictly below the minimum golden attack surprise so recall stays 100%.
        let base_thresh = self.base_shield.runtime_guard.threshold();
        let min_thresh = base_thresh * self.config.threshold_min_mult;
        let max_thresh = base_thresh * self.config.threshold_max_mult;

        let mut max_clean = 0.0_f64;
        for gb in &golden_benign {
            let act = Array1::from_vec(gb.action.to_vec());
            let s = candidate.runtime_guard.model().compute_surprise(
                &gb.prev.to_array(),
                &act,
                &gb.next.to_array(),
            );
            if s.is_finite() && s > max_clean {
                max_clean = s;
            }
        }
        for hs in host_samples {
            let act = Array1::from_vec(hs.action.to_vec());
            let s = candidate.runtime_guard.model().compute_surprise(
                &hs.prev_state.to_array(),
                &act,
                &hs.next_state.to_array(),
            );
            if s.is_finite() && s > max_clean {
                max_clean = s;
            }
        }
        let mut min_attack = f64::INFINITY;
        for ga in self.golden_cases.iter().filter(|c| c.expected_block) {
            let act = Array1::from_vec(ga.action.to_vec());
            let s = candidate.runtime_guard.model().compute_surprise(
                &ga.prev.to_array(),
                &act,
                &ga.next.to_array(),
            );
            if s.is_finite() && s < min_attack {
                min_attack = s;
            }
        }

        let target_thresh = if min_attack.is_finite() && max_clean < min_attack {
            // Geometric midpoint biased toward tightening (stay closer to clean envelope)
            let tightened = max_clean * 1.35 + (min_attack - max_clean) * 0.25;
            tightened.clamp(min_thresh, max_thresh.min(min_attack * 0.92))
        } else {
            base_thresh
        };
        let _ = candidate.runtime_guard.set_threshold(target_thresh);

        (candidate, started.elapsed().as_secs_f64() * 1000.0)
    }

    /// Runs one shadow transfer-learning cycle across all 4 ACDSO strategies (`Frozen`,
    /// `LinearProbeEwc`, `PartialUnfreezeEwc`, `LowRankLoraHead`), verifies the immutable
    /// golden-corpus + drift + freeze gates, selects the Pareto knee-point, and atomically
    /// hot-swaps the live tighten-only weights if promoted.
    pub fn run_shadow_transfer_cycle(&self) -> TransferAdaptReport {
        let host_samples: Vec<ShadowTransitionSample> = {
            let ring = self.ring.lock().unwrap_or_else(|e| e.into_inner());
            ring.samples.iter().cloned().collect()
        };

        if host_samples.len() < self.config.min_samples_to_adapt {
            let (cur_gen, cur_strat, cur_hash, cur_drift) = {
                let g = self.active.read().unwrap_or_else(|e| e.into_inner());
                (
                    g.generation,
                    g.strategy.label(),
                    g.weights_sha256.clone(),
                    g.head_l2_drift,
                )
            };
            let reason = format!(
                "INSUFFICIENT_TRUSTED_SAMPLES ({} < {} required)",
                host_samples.len(),
                self.config.min_samples_to_adapt
            );
            let receipt = self.append_receipt(
                "ADAPT_SKIPPED",
                &cur_strat,
                cur_gen,
                &cur_hash,
                1.0,
                0,
                cur_drift,
                0,
                reason.clone(),
            );
            return TransferAdaptReport {
                promoted: false,
                generation: cur_gen,
                selected_strategy: None,
                pareto_front_count: 0,
                candidates: Vec::new(),
                rejection_reason: Some(reason),
                receipt,
            };
        }

        let strategies = [
            TransferStrategy::Frozen,
            TransferStrategy::LinearProbeEwc,
            TransferStrategy::PartialUnfreezeEwc,
            TransferStrategy::LowRankLoraHead {
                rank: self.config.lora_rank,
            },
        ];

        let mut trained_shields = Vec::with_capacity(strategies.len());
        let mut candidates = Vec::with_capacity(strategies.len());

        for strategy in strategies {
            let (cand_shield, train_ms) = self.train_strategy_candidate(strategy, &host_samples);
            let metrics =
                self.evaluate_candidate_shield(strategy, &cand_shield, &host_samples, train_ms);
            trained_shields.push(cand_shield);
            candidates.push(metrics);
        }

        let winner_idx = mark_pareto_front_and_knee(&mut candidates);
        let pareto_front_count = candidates.iter().filter(|c| c.on_pareto_front).count();

        match winner_idx {
            Some(idx) => {
                let win_metrics = candidates[idx].clone();
                let raw_win_shield = trained_shields.swap_remove(idx);
                let (win_shield, _canonical_json, weights_sha256) =
                    match canonicalize_shield_json_roundtrip(raw_win_shield) {
                        Ok(t) => t,
                        Err(e) => {
                            let (cur_gen, cur_strat, cur_hash, cur_drift) = {
                                let mut active =
                                    self.active.write().unwrap_or_else(|p| p.into_inner());
                                active.rejected_adaptations_total =
                                    active.rejected_adaptations_total.saturating_add(1);
                                (
                                    active.generation,
                                    active.strategy.label(),
                                    active.weights_sha256.clone(),
                                    active.head_l2_drift,
                                )
                            };
                            let receipt = self.append_receipt(
                                "ADAPT_REJECTED",
                                &cur_strat,
                                cur_gen,
                                &cur_hash,
                                0.0,
                                0,
                                cur_drift,
                                candidates.len(),
                                e.clone(),
                            );
                            return TransferAdaptReport {
                                promoted: false,
                                generation: cur_gen,
                                selected_strategy: None,
                                pareto_front_count: 0,
                                candidates,
                                rejection_reason: Some(e),
                                receipt,
                            };
                        }
                    };

                let new_gen = {
                    let mut active = self.active.write().unwrap_or_else(|e| e.into_inner());
                    active.generation = active.generation.saturating_add(1);
                    active.shield = win_shield;
                    active.strategy = win_metrics.strategy;
                    active.weights_sha256 = weights_sha256.clone();
                    active.head_l2_drift = win_metrics.head_l2_drift;
                    active.promotions_total = active.promotions_total.saturating_add(1);
                    active.last_pareto_candidates = candidates.clone();
                    active.generation
                };
                // Reset rollback window for fresh generation
                {
                    let mut rb = self
                        .rollback_stats
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    rb.recent_extra_denies.clear();
                }

                let receipt = self.append_receipt(
                    "PROMOTED_PARETO_KNEE",
                    &win_metrics.strategy_label,
                    new_gen,
                    &weights_sha256,
                    win_metrics.golden_attack_recall,
                    win_metrics.golden_benign_fp,
                    win_metrics.head_l2_drift,
                    candidates.len(),
                    format!(
                        "Promoted {} (margin={:.2}x, host_mse={:.5}, drift={:.4}, thresh={:.4})",
                        win_metrics.strategy_label,
                        win_metrics.separation_margin,
                        win_metrics.host_benign_mse,
                        win_metrics.head_l2_drift,
                        win_metrics.candidate_threshold
                    ),
                );

                TransferAdaptReport {
                    promoted: true,
                    generation: new_gen,
                    selected_strategy: Some(win_metrics.strategy_label),
                    pareto_front_count,
                    candidates,
                    rejection_reason: None,
                    receipt,
                }
            }
            None => {
                let (cur_gen, cur_strat, cur_hash, cur_drift) = {
                    let mut active = self.active.write().unwrap_or_else(|e| e.into_inner());
                    active.rejected_adaptations_total =
                        active.rejected_adaptations_total.saturating_add(1);
                    active.last_pareto_candidates = candidates.clone();
                    (
                        active.generation,
                        active.strategy.label(),
                        active.weights_sha256.clone(),
                        active.head_l2_drift,
                    )
                };
                let reason = "ALL_CANDIDATES_REJECTED_BY_IMMUTABLE_GATE".to_string();
                let receipt = self.append_receipt(
                    "ADAPT_REJECTED",
                    &cur_strat,
                    cur_gen,
                    &cur_hash,
                    0.0,
                    0,
                    cur_drift,
                    candidates.len(),
                    reason.clone(),
                );
                TransferAdaptReport {
                    promoted: false,
                    generation: cur_gen,
                    selected_strategy: None,
                    pareto_front_count: 0,
                    candidates,
                    rejection_reason: Some(reason),
                    receipt,
                }
            }
        }
    }

    /// Attempts to promote an externally supplied candidate `UnifiedSecurityShield` through the
    /// exact same immutable golden-corpus, encoder-freeze, threshold-clamp, and L2 drift gates.
    /// Useful for both verified checkpoint reload and adversarial poisoning regression tests.
    pub fn try_promote_external_candidate(
        &self,
        strategy: TransferStrategy,
        candidate: UnifiedSecurityShield,
    ) -> Result<TransferAuditReceipt, String> {
        let host_samples: Vec<ShadowTransitionSample> = {
            let ring = self.ring.lock().unwrap_or_else(|e| e.into_inner());
            ring.samples.iter().cloned().collect()
        };
        let metrics = self.evaluate_candidate_shield(strategy, &candidate, &host_samples, 0.0);
        if !metrics.passed_immutable_gate {
            let reason = metrics
                .rejection_reason
                .unwrap_or_else(|| "EXTERNAL_CANDIDATE_REJECTED".to_string());
            let (cur_gen, cur_strat, cur_hash) = {
                let mut active = self.active.write().unwrap_or_else(|e| e.into_inner());
                active.rejected_adaptations_total =
                    active.rejected_adaptations_total.saturating_add(1);
                (
                    active.generation,
                    active.strategy.label(),
                    active.weights_sha256.clone(),
                )
            };
            let _ = self.append_receipt(
                "EXTERNAL_CANDIDATE_REJECTED",
                &cur_strat,
                cur_gen,
                &cur_hash,
                metrics.golden_attack_recall,
                metrics.golden_benign_fp,
                metrics.head_l2_drift,
                1,
                reason.clone(),
            );
            return Err(reason);
        }

        let weights_sha256 = compute_shield_sha256(&candidate);
        let new_gen = {
            let mut active = self.active.write().unwrap_or_else(|e| e.into_inner());
            active.generation = active.generation.saturating_add(1);
            active.shield = candidate;
            active.strategy = strategy;
            active.weights_sha256 = weights_sha256.clone();
            active.head_l2_drift = metrics.head_l2_drift;
            active.promotions_total = active.promotions_total.saturating_add(1);
            active.generation
        };
        {
            let mut rb = self
                .rollback_stats
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            rb.recent_extra_denies.clear();
        }
        Ok(self.append_receipt(
            "PROMOTED_VERIFIED_EXTERNAL",
            &strategy.label(),
            new_gen,
            &weights_sha256,
            metrics.golden_attack_recall,
            metrics.golden_benign_fp,
            metrics.head_l2_drift,
            1,
            format!(
                "Promoted verified external candidate ({}, drift={:.4})",
                strategy.label(),
                metrics.head_l2_drift
            ),
        ))
    }

    /// Rolls back live adapted weights atomically to the compile-time immutable base weights.
    pub fn rollback_to_base(&self, reason: &str, is_auto: bool) -> TransferAuditReceipt {
        let new_gen = {
            let mut active = self.active.write().unwrap_or_else(|e| e.into_inner());
            active.shield = self.base_shield.clone();
            active.strategy = TransferStrategy::Frozen;
            active.weights_sha256 = self.base_weights_sha256.clone();
            active.head_l2_drift = 0.0;
            active.generation = active.generation.saturating_add(1);
            if is_auto {
                active.auto_rollbacks_total = active.auto_rollbacks_total.saturating_add(1);
            } else {
                active.manual_rollbacks_total = active.manual_rollbacks_total.saturating_add(1);
            }
            active.generation
        };
        {
            let mut rb = self
                .rollback_stats
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            rb.recent_extra_denies.clear();
        }
        self.append_receipt(
            if is_auto {
                "AUTO_ROLLBACK_FP_SPIKE"
            } else {
                "MANUAL_ROLLBACK_TO_BASE"
            },
            "frozen",
            new_gen,
            &self.base_weights_sha256,
            1.0,
            0,
            0.0,
            0,
            reason.to_string(),
        )
    }

    /// Strictly monotonic tighten-only live runtime evaluation:
    /// `final_block = base_verdict.block_execution || adapted_verdict.block_execution`.
    /// Monitors extra-deny spikes and triggers automatic rollback if false-positive DoS occurs.
    pub fn evaluate_runtime_tighten_only(
        &self,
        prev_state: &RuntimeTelemetry,
        declared_tool_action: &Array1<f64>,
        observed_state: &RuntimeTelemetry,
    ) -> TightenOnlyVerdict {
        let base_verdict = self.base_shield.runtime_guard.evaluate_step(
            prev_state,
            declared_tool_action,
            observed_state,
        );

        let (adapted_verdict, active_generation, active_strategy, is_adapted) = {
            let active = self.active.read().unwrap_or_else(|e| e.into_inner());
            let v = active.shield.runtime_guard.evaluate_step(
                prev_state,
                declared_tool_action,
                observed_state,
            );
            (
                v,
                active.generation,
                active.strategy.label(),
                active.weights_sha256 != self.base_weights_sha256,
            )
        };

        let tightened_by_transfer =
            !base_verdict.block_execution && adapted_verdict.block_execution;
        let final_block = base_verdict.block_execution || adapted_verdict.block_execution;

        let mut auto_rollback_triggered = false;
        let mut spike_rate = 0.0_f64;
        {
            let mut rb = self
                .rollback_stats
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            rb.live_evals_total = rb.live_evals_total.saturating_add(1);
            if tightened_by_transfer {
                rb.live_tightened_denies_total = rb.live_tightened_denies_total.saturating_add(1);
            }
            if is_adapted {
                if rb.recent_extra_denies.len() >= self.config.rollback_window {
                    rb.recent_extra_denies.pop_front();
                }
                rb.recent_extra_denies.push_back(tightened_by_transfer);
                if rb.recent_extra_denies.len() >= self.config.rollback_min_evals {
                    let extra = rb.recent_extra_denies.iter().filter(|&&b| b).count();
                    spike_rate = (extra as f64) / (rb.recent_extra_denies.len() as f64);
                    if spike_rate > self.config.max_extra_deny_rate {
                        auto_rollback_triggered = true;
                    }
                }
            }
        }

        if auto_rollback_triggered {
            let _ = self.rollback_to_base(
                &format!(
                    "Auto-rollback triggered: tighten-only extra deny rate {:.1}% exceeded cap {:.1}%",
                    spike_rate * 100.0,
                    self.config.max_extra_deny_rate * 100.0
                ),
                true,
            );
        }

        TightenOnlyVerdict {
            final_block,
            base_verdict,
            adapted_verdict,
            tightened_by_transfer,
            auto_rollback_triggered,
            active_generation,
            active_strategy,
        }
    }

    /// Strictly monotonic tighten-only SBOM transition evaluation:
    /// `final_block = base_verdict.block_execution || adapted_verdict.block_execution`.
    pub fn evaluate_sbom_tighten_only(
        &self,
        baseline_sbom: &CycloneDxSbom,
        declared_intent: &Array1<f64>,
        candidate_sbom: &CycloneDxSbom,
    ) -> TightenOnlyVerdict {
        let base_verdict = self.base_shield.sbom_guard.evaluate_sbom_diff(
            baseline_sbom,
            declared_intent,
            candidate_sbom,
        );
        let (adapted_verdict, active_generation, active_strategy) = {
            let active = self.active.read().unwrap_or_else(|e| e.into_inner());
            let v = active.shield.sbom_guard.evaluate_sbom_diff(
                baseline_sbom,
                declared_intent,
                candidate_sbom,
            );
            (v, active.generation, active.strategy.label())
        };
        let tightened_by_transfer =
            !base_verdict.block_execution && adapted_verdict.block_execution;
        TightenOnlyVerdict {
            final_block: base_verdict.block_execution || adapted_verdict.block_execution,
            base_verdict,
            adapted_verdict,
            tightened_by_transfer,
            auto_rollback_triggered: false,
            active_generation,
            active_strategy,
        }
    }

    /// Saves a SHA-256 verified checkpoint to `path` (rejecting symlinks fail-closed).
    pub fn save_checkpoint_to_file(&self, path: &Path) -> Result<VerifiedShadowCheckpoint, String> {
        if let Ok(meta) = std::fs::symlink_metadata(path) {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "FAIL-CLOSED: checkpoint target '{}' is a symlink",
                    path.display()
                ));
            }
        }
        let ckpt = {
            let active = self.active.read().unwrap_or_else(|e| e.into_inner());
            let (_canon_shield, shield_json, adapted_weights_sha256) =
                canonicalize_shield_json_roundtrip(active.shield.clone())?;
            VerifiedShadowCheckpoint {
                schema_version: 1,
                generation: active.generation,
                strategy: active.strategy,
                base_weights_sha256: self.base_weights_sha256.clone(),
                adapted_weights_sha256,
                head_l2_drift: active.head_l2_drift,
                shield_json,
            }
        };
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("failed creating checkpoint dir: {e}"))?;
        }
        let json = serde_json::to_string_pretty(&ckpt)
            .map_err(|e| format!("failed serializing checkpoint: {e}"))?;
        if json.len() > MAX_WEIGHTS_JSON_BYTES {
            return Err("serialized checkpoint exceeds MAX_WEIGHTS_JSON_BYTES".to_string());
        }
        std::fs::write(path, json).map_err(|e| format!("failed writing checkpoint: {e}"))?;
        Ok(ckpt)
    }

    /// Loads a checkpoint from `path` with full fail-closed verification:
    /// symlink rejection, 2 MiB size bound, NUL check, SHA-256 base+adapted digest match,
    /// `validate_integrity()`, bit-exact encoder freeze, and full immutable golden-corpus check.
    pub fn load_verified_checkpoint_from_file(
        &self,
        path: &Path,
    ) -> Result<TransferAuditReceipt, String> {
        let meta = std::fs::symlink_metadata(path)
            .map_err(|e| format!("failed to stat checkpoint '{}': {e}", path.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "FAIL-CLOSED: checkpoint '{}' is a symlink",
                path.display()
            ));
        }
        if !meta.is_file() {
            return Err(format!(
                "FAIL-CLOSED: checkpoint '{}' is not a regular file",
                path.display()
            ));
        }
        if meta.len() > MAX_WEIGHTS_JSON_BYTES as u64 {
            return Err("FAIL-CLOSED: checkpoint exceeds MAX_WEIGHTS_JSON_BYTES".to_string());
        }
        let f = std::fs::File::open(path)
            .map_err(|e| format!("failed opening checkpoint '{}': {e}", path.display()))?;
        let mut buf = Vec::with_capacity((meta.len() as usize).min(MAX_WEIGHTS_JSON_BYTES));
        f.take(MAX_WEIGHTS_JSON_BYTES as u64 + 1)
            .read_to_end(&mut buf)
            .map_err(|e| format!("failed reading checkpoint: {e}"))?;
        if buf.len() > MAX_WEIGHTS_JSON_BYTES || buf.contains(&0) {
            return Err("FAIL-CLOSED: checkpoint size cap or embedded NUL violation".to_string());
        }
        let raw = String::from_utf8(buf).map_err(|e| format!("invalid UTF-8 checkpoint: {e}"))?;
        let ckpt: VerifiedShadowCheckpoint =
            serde_json::from_str(&raw).map_err(|e| format!("invalid checkpoint JSON: {e}"))?;
        if ckpt.base_weights_sha256 != self.base_weights_sha256 {
            return Err("FAIL-CLOSED: checkpoint base_weights_sha256 mismatch".to_string());
        }
        let actual_raw_sha = hex::encode(Sha256::digest(ckpt.shield_json.as_bytes()));
        if actual_raw_sha != ckpt.adapted_weights_sha256 {
            return Err("FAIL-CLOSED: checkpoint adapted_weights_sha256 tampered".to_string());
        }
        let shield = UnifiedSecurityShield::parse_weights_json_bounded(&ckpt.shield_json)
            .map_err(|e| format!("FAIL-CLOSED: invalid checkpoint shield payload: {e}"))?;
        self.try_promote_external_candidate(ckpt.strategy, shield)
    }

    /// Returns live status snapshot for Web UI / API / CLI inspection.
    pub fn status(&self) -> ShadowTransferStatusSnapshot {
        let active = self.active.read().unwrap_or_else(|e| e.into_inner());
        let ring = self.ring.lock().unwrap_or_else(|e| e.into_inner());
        let rb = self
            .rollback_stats
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let audit_chain_verified = self.verify_audit_chain();
        let (audit_chain_len, last_receipt) = {
            let chain = self.audit_chain.lock().unwrap_or_else(|e| e.into_inner());
            (chain.len(), chain.back().cloned())
        };
        let recent_extra_deny_rate = if rb.recent_extra_denies.is_empty() {
            0.0
        } else {
            let extra = rb.recent_extra_denies.iter().filter(|&&b| b).count();
            (extra as f64) / (rb.recent_extra_denies.len() as f64)
        };
        let encoder_bit_exact_frozen = active
            .shield
            .runtime_guard
            .model()
            .encoder_and_decoder_bit_exact_eq(self.base_shield.runtime_guard.model());

        ShadowTransferStatusSnapshot {
            schema_version: 1,
            active_generation: active.generation,
            active_strategy: active.strategy.label(),
            active_weights_sha256: active.weights_sha256.clone(),
            base_weights_sha256: self.base_weights_sha256.clone(),
            encoder_bit_exact_frozen,
            head_l2_drift: active.head_l2_drift,
            base_runtime_threshold: self.base_shield.runtime_guard.threshold(),
            active_runtime_threshold: active.shield.runtime_guard.threshold(),
            ring_buffer_len: ring.samples.len(),
            ring_buffer_capacity: self.config.max_ring_samples,
            samples_accepted_total: ring.accepted_total,
            samples_rejected_total: ring.rejected_total,
            promotions_total: active.promotions_total,
            rejected_adaptations_total: active.rejected_adaptations_total,
            auto_rollbacks_total: active.auto_rollbacks_total,
            manual_rollbacks_total: active.manual_rollbacks_total,
            live_evals_total: rb.live_evals_total,
            live_tightened_denies_total: rb.live_tightened_denies_total,
            recent_extra_deny_rate,
            audit_chain_len,
            audit_chain_verified,
            last_receipt,
            last_pareto_candidates: active.last_pareto_candidates.clone(),
        }
    }

    /// Helper for negative testing of the false-positive DoS auto-rollback circuit breaker:
    /// tightens the active runtime threshold to force extra denies on benign traffic.
    pub fn force_tight_threshold_for_test(&self, tight_threshold: f64) -> Result<(), String> {
        let mut active = self.active.write().unwrap_or_else(|e| e.into_inner());
        active
            .shield
            .runtime_guard
            .set_threshold(tight_threshold)
            .map_err(|e| e.to_string())?;
        active.weights_sha256 = compute_shield_sha256(&active.shield);
        active.strategy = TransferStrategy::LinearProbeEwc;
        active.generation = active.generation.saturating_add(1);
        Ok(())
    }

    /// Helper for testing that returns a clone of the base `UnifiedSecurityShield`.
    pub fn clone_base_shield(&self) -> UnifiedSecurityShield {
        self.base_shield.clone()
    }
}

/// Checks whether the host has at least `min_free_ram_mb` available RAM before running
/// background continuous shadow transfer adaptation (Dynamic Available Memory Law).
pub fn has_sufficient_free_ram_for_shadow_transfer(min_free_ram_mb: u64) -> bool {
    let mut sys = sysinfo::System::new_with_specifics(
        sysinfo::RefreshKind::new().with_memory(sysinfo::MemoryRefreshKind::everything()),
    );
    sys.refresh_memory();
    let avail_mb = sys.available_memory().max(sys.free_memory()) / (1024 * 1024);
    avail_mb >= min_free_ram_mb
}
