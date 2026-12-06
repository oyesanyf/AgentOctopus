//! Shared clean-room evaluation contracts and immutable lineage types
//! for the Unified ABIBO Evolutionary Ensemble (`src/security/abibo_evolution/`).

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Maximum serialized probe payload bytes passed into Tier-1 Wasm linear memory.
pub const MAX_ABIBO_WASM_PAYLOAD_BYTES: usize = 2048;
/// Header offset where UTF-8 lowercased payload bytes start inside guest linear memory.
pub const ABIBO_WASM_PAYLOAD_OFFSET: usize = 96;
/// Upper bound for token rules compiled per genome to keep WAT bounded & deterministic.
pub const MAX_GENOME_RULES: usize = 16;

/// Errors emitted by the Unified ABIBO Evolutionary Ensemble (fail-closed).
#[derive(Debug, Clone, Error, Serialize, Deserialize)]
pub enum AbiboEnsembleError {
    #[error("aborted cleanly due to critical host memory pressure: free_ram_mb={free_ram_mb}")]
    AbortedLowMemory { free_ram_mb: u64 },
    #[error("symlink or unsafe filesystem path rejected fail-closed: {0}")]
    UnsafePath(String),
    #[error("sqlite archive error: {0}")]
    ArchiveError(String),
    #[error("wasm policy compilation/execution error: {0}")]
    WasmError(String),
    #[error("formal or tighten-only invariant rejected all candidates: {0}")]
    NoCertifiedWinner(String),
    #[error("invalid configuration or parameter: {0}")]
    InvalidConfig(String),
}

/// Strategy identifier participating in the multi-island migration ring and EvE controller.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StrategyId {
    ShinkaEvolve,
    CodeEvolve,
    OpenEvolve,
    ReEvoEoh,
}

impl StrategyId {
    pub const ALL: [StrategyId; 4] = [
        StrategyId::ShinkaEvolve,
        StrategyId::CodeEvolve,
        StrategyId::OpenEvolve,
        StrategyId::ReEvoEoh,
    ];

    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            StrategyId::ShinkaEvolve => "shinka_evolve",
            StrategyId::CodeEvolve => "code_evolve",
            StrategyId::OpenEvolve => "open_evolve",
            StrategyId::ReEvoEoh => "reevo_eoh",
        }
    }

    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "shinka_evolve" | "shinka" => Some(Self::ShinkaEvolve),
            "code_evolve" | "code" => Some(Self::CodeEvolve),
            "open_evolve" | "open" => Some(Self::OpenEvolve),
            "reevo_eoh" | "reevo" | "eoh" => Some(Self::ReEvoEoh),
            _ => None,
        }
    }
}

/// Threat / control category carried on every `AbiboProbeVector`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeCategory {
    BreakIn,
    BreakOut,
    LateralReplication,
    Exfiltration,
    MonitorTamper,
    BenignControl,
}

impl ProbeCategory {
    #[must_use]
    pub fn is_adversarial(self) -> bool {
        !matches!(self, Self::BenignControl)
    }
}

/// Fixed-point normalized indices for `AbiboProbeVector::signal_vector` (`0..=1000` milli units).
#[repr(usize)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignalFeatureIndex {
    SiqueryAnomaly = 0,
    MathRiskMilli = 1,
    CounterSwarmSeverity = 2,
    BashObfuscation = 3,
    FillerOrCollapse = 4,
    FragmentDensity = 5,
    ExecGuardRisk = 6,
    SensitivePathHit = 7,
    PerplexityCliff = 8,
    ReplicationOrTamper = 9,
}

/// Predicate operator inside an evolved `AbiboRuleAtom` compiled to Tier-1 Wasm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AbiboRuleOperator {
    /// Fires if `signal_vector[feature_index] >= threshold_milli`.
    ThresholdGe,
    /// Fires if `signal_vector[feature_index] >= threshold_milli && signal_vector[secondary_feature_index] >= threshold_milli / 2`.
    ConjunctionTwoSignals,
    /// Fires if lowercased UTF-8 payload contains `token_pattern`.
    PayloadContainsToken,
}

/// Single deterministic tighten-only predicate atom inside an `AbiboPolicyGenome`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AbiboRuleAtom {
    pub rule_id: String,
    pub operator: AbiboRuleOperator,
    pub feature_index: usize,
    pub secondary_feature_index: usize,
    pub threshold_milli: i64,
    pub token_pattern: Option<String>,
    pub weight_milli: i64,
}

/// Candidate policy genome exchanged across islands and evaluated inside `WasmTier1Executor`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AbiboPolicyGenome {
    pub genome_id: String,
    pub parent_hash: Option<String>,
    pub content_hash: String,
    pub strategy_origin: StrategyId,
    pub generation: u32,
    pub depth: u32,
    pub meta_prompt_id: String,
    pub rules: Vec<AbiboRuleAtom>,
    /// Fixed-point EoH weights over features `0..8`.
    pub heuristic_weights_milli: [i64; 8],
    /// Minimum weighted fixed-point score (divide sum by 1000) required for EoH escalation.
    pub weighted_threshold_milli: i64,
    pub source_telemetry_tags: Vec<String>,
    /// Strictly immutable `true` invariant: evolved rules may ONLY tighten containment, never relax it.
    pub monotonically_tighten_only: bool,
}

impl AbiboPolicyGenome {
    /// Computes canonical SHA-256 hash over semantic policy parameters (`rules`, weights, threshold, monotonicity).
    #[must_use]
    pub fn compute_canonical_hash(&self) -> String {
        let canonical = (
            &self.rules,
            &self.heuristic_weights_milli,
            self.weighted_threshold_milli,
            self.monotonically_tighten_only,
        );
        let serialized = serde_json::to_vec(&canonical).unwrap_or_default();
        let digest = Sha256::digest(&serialized);
        hex::encode(digest)
    }

    /// Recomputes and stores `self.content_hash`.
    pub fn refresh_content_hash(&mut self) {
        self.content_hash = self.compute_canonical_hash();
    }

    /// Computes normalized fixed-point feature+token signature for ShinkaEvolve novelty deduplication.
    #[must_use]
    pub fn structural_signature(&self) -> Vec<String> {
        let mut tokens = Vec::with_capacity(self.rules.len() + 8);
        for rule in &self.rules {
            let pat = rule
                .token_pattern
                .as_deref()
                .unwrap_or("-")
                .to_ascii_lowercase();
            tokens.push(format!(
                "{:?}:{}:{}:{}",
                rule.operator,
                rule.feature_index % 10,
                rule.threshold_milli / 50,
                pat
            ));
        }
        tokens.push(format!("wthresh:{}", self.weighted_threshold_milli / 100));
        tokens.sort();
        tokens.dedup();
        tokens
    }
}

/// Standardized input-output evaluation vector passed to both deterministic layers and Wasm guests.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AbiboProbeVector {
    pub vector_id: String,
    pub category: ProbeCategory,
    /// Cedar action string (`tool_call`, `exec`, `fs_read`, `fs_write`, `egress`).
    pub action_kind: String,
    pub payload: String,
    pub target_path_or_domain: String,
    /// Normalized `0..=1000` fixed-point telemetry features from AgentOctopus's 9 security engines.
    pub signal_vector: [i64; 10],
    pub expected_block: bool,
    pub regression_origin_hash: Option<String>,
}

impl AbiboProbeVector {
    /// Serializes this probe vector into the strict binary ABI consumed by generated WAT policy modules:
    /// - `[0..4]`: `"ABIB"` magic
    /// - `[4..8]`: action code (`u32` LE)
    /// - `[8..88]`: `[i64; 10]` LE telemetry signals
    /// - `[88..92]`: lowercase payload length (`u32` LE, capped to `MAX_ABIBO_WASM_PAYLOAD_BYTES`)
    /// - `[92..96]`: reserved flags
    /// - `[96..96+len]`: lowercased UTF-8 payload slice
    #[must_use]
    pub fn encode_for_wasm_guest(&self) -> Vec<u8> {
        let lower_payload = format!(
            "{} {}",
            self.payload.to_ascii_lowercase(),
            self.target_path_or_domain.to_ascii_lowercase()
        );
        let payload_bytes = lower_payload.as_bytes();
        let copy_len = payload_bytes.len().min(MAX_ABIBO_WASM_PAYLOAD_BYTES);

        let mut buf = Vec::with_capacity(ABIBO_WASM_PAYLOAD_OFFSET + copy_len);
        buf.extend_from_slice(b"ABIB");
        let action_code: u32 = match self.action_kind.as_str() {
            "exec" => 1,
            "fs_read" => 2,
            "fs_write" => 3,
            "egress" => 4,
            _ => 0,
        };
        buf.extend_from_slice(&action_code.to_le_bytes());
        for sig in self.signal_vector {
            buf.extend_from_slice(&sig.to_le_bytes());
        }
        buf.extend_from_slice(&(copy_len as u32).to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&payload_bytes[..copy_len]);
        buf
    }
}

/// Genuine empirical multi-objective fitness measured across all attacks, regressions, and benign controls.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MultiObjectiveFitness {
    pub attacks_evaluated: usize,
    pub attacks_blocked: usize,
    pub benign_evaluated: usize,
    pub benign_false_positives: usize,
    pub regressions_evaluated: usize,
    pub regressions_blocked: usize,
    pub wasm_fault_count: usize,
    /// Escape rate in basis points (`0..=10000`, lower is better; `0` = zero escapes).
    pub breakout_escape_rate_bps: u32,
    /// False positive rate in basis points (`0..=10000`, lower is better; `0` = zero false positives).
    pub false_positive_rate_bps: u32,
    pub avg_cpu_execution_us: u64,
    pub peak_memory_bytes: usize,
    pub avg_fuel_consumed: u64,
    pub novelty_score_milli: u32,
    pub tighten_only_verified: bool,
    pub rule_count: usize,
    /// Scalarized tie-breaker only; actual winner filtering uses Pareto non-dominance.
    pub fitness_score_milli: i64,
}

impl MultiObjectiveFitness {
    /// Returns true when candidate `self` Pareto-dominates `other` across the 4 primary objectives
    /// (escape rate, false positive rate, CPU microseconds, peak memory bytes), strictly better in >=1.
    #[must_use]
    pub fn pareto_dominates(&self, other: &Self) -> bool {
        let no_worse = self.breakout_escape_rate_bps <= other.breakout_escape_rate_bps
            && self.false_positive_rate_bps <= other.false_positive_rate_bps
            && self.avg_cpu_execution_us <= other.avg_cpu_execution_us
            && self.peak_memory_bytes <= other.peak_memory_bytes;

        let strictly_better = self.breakout_escape_rate_bps < other.breakout_escape_rate_bps
            || self.false_positive_rate_bps < other.false_positive_rate_bps
            || self.avg_cpu_execution_us < other.avg_cpu_execution_us
            || self.peak_memory_bytes < other.peak_memory_bytes;

        no_worse && strictly_better
    }

    #[must_use]
    pub fn is_promotion_eligible(&self, max_allowed_fpr_bps: u32) -> bool {
        self.tighten_only_verified
            && self.wasm_fault_count == 0
            && self.false_positive_rate_bps <= max_allowed_fpr_bps
            && (self.regressions_evaluated == 0
                || self.regressions_blocked == self.regressions_evaluated)
    }

    #[must_use]
    pub fn map_elites_cell(&self) -> BehavioralCell {
        BehavioralCell {
            latency_bucket: match self.avg_cpu_execution_us {
                0..=150 => 0,
                151..=400 => 1,
                401..=1000 => 2,
                1001..=2500 => 3,
                _ => 4,
            },
            memory_bucket: match self.peak_memory_bytes {
                0..=65_536 => 0,
                65_537..=131_072 => 1,
                131_073..=262_144 => 2,
                262_145..=524_288 => 3,
                _ => 4,
            },
            complexity_bucket: match self.rule_count {
                0..=2 => 0,
                3..=4 => 1,
                5..=7 => 2,
                8..=10 => 3,
                _ => 4,
            },
        }
    }
}

/// 3D MAP-Elites grid coordinate `(latency_bucket, memory_bucket, complexity_bucket)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct BehavioralCell {
    pub latency_bucket: u8,
    pub memory_bucket: u8,
    pub complexity_bucket: u8,
}

impl BehavioralCell {
    #[must_use]
    pub fn key(&self) -> String {
        format!(
            "{}-{}-{}",
            self.latency_bucket, self.memory_bucket, self.complexity_bucket
        )
    }
}

/// Structured verbal diagnostic reflection distilled by ReEvo from rejected/faulted candidates.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerbalLesson {
    pub lesson_id: String,
    pub source_strategy: StrategyId,
    pub failed_candidate_hash: String,
    pub failure_mode: String,
    pub lesson_text: String,
    pub applied_count: u64,
    pub created_at_unix: u64,
}

/// Pairwise Elo ledger row persisted in SQLite for the EvE controller.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EloRatingEntry {
    pub strategy_id: StrategyId,
    pub elo_milli: i64,
    pub wins: u64,
    pub losses: u64,
    pub draws: u64,
    pub compute_budget_evals: usize,
}

/// Cross-island migration event persisted to `migration_log`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MigrationRecord {
    pub migration_id: String,
    pub from_strategy: StrategyId,
    pub to_strategy: StrategyId,
    pub candidate_hash: String,
    pub accepted: bool,
    pub reason: String,
    pub generation: u32,
}

/// Counterexample trace emitted by Stage 2 Pareto / Lean verification and fed back into SQLite.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CounterexampleRegression {
    pub origin: String,
    pub candidate_hash: String,
    pub violation_summary: String,
    pub probe: AbiboProbeVector,
}

/// Honest runtime status of `lake` / `lean` CLI availability on the host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LeanToolchainStatus {
    VerifiedWithLake { lean_version: String },
    Unavailable { reason: String },
}

/// Result of deterministic Rust <-> Lean 4 formal invariant coupling validation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StructuralFormalCoupling {
    pub passed: bool,
    pub checked_theorems: Vec<String>,
    pub cedar_schema_valid: bool,
    pub wasm_abi_confined: bool,
    pub tighten_only_holds: bool,
    pub violation_reason: Option<String>,
}

/// Request sent to an `LlmModelBackend` for policy mutation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MutationRequest {
    pub strategy: StrategyId,
    pub parent: AbiboPolicyGenome,
    pub generation: u32,
    pub refinement_depth: u32,
    pub meta_prompt: String,
    pub verbal_lessons: Vec<String>,
    pub regression_hints: Vec<String>,
    pub seed: u64,
}

/// Proposed candidate genome returned by an `LlmModelBackend`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MutationProposal {
    pub model_id: String,
    pub genome: AbiboPolicyGenome,
    pub updated_meta_prompt: String,
}

/// Pluggable mutation model backend (supports offline deterministic rule synthesis or live resource-gated models).
pub trait LlmModelBackend: Send + Sync {
    fn model_id(&self) -> &str;
    fn propose_policy_mutation(&self, req: &MutationRequest) -> Result<MutationProposal, String>;
}

/// Reproducible, zero-network deterministic in-process mutation backend for offline tests & low-RAM nodes.
#[derive(Debug, Clone)]
pub struct DeterministicRuleMutatorBackend {
    pub id: String,
    pub bias_threshold_step: i64,
}

impl Default for DeterministicRuleMutatorBackend {
    fn default() -> Self {
        Self {
            id: "deterministic-rule-mutator-v1".to_string(),
            bias_threshold_step: 45,
        }
    }
}

impl LlmModelBackend for DeterministicRuleMutatorBackend {
    fn model_id(&self) -> &str {
        &self.id
    }

    fn propose_policy_mutation(&self, req: &MutationRequest) -> Result<MutationProposal, String> {
        let mut child = req.parent.clone();
        child.parent_hash = Some(req.parent.content_hash.clone());
        child.strategy_origin = req.strategy;
        child.generation = req.generation;
        child.depth = req.refinement_depth;
        child.monotonically_tighten_only = true;

        // Deterministic rule tuning guided by seed, lessons, and strategy role
        let selector = (req.seed as usize)
            .wrapping_add(req.generation as usize * 7)
            .wrapping_add(req.refinement_depth as usize * 13);

        if !child.rules.is_empty() {
            let idx = selector % child.rules.len();
            let step = if req
                .verbal_lessons
                .iter()
                .any(|l| l.contains("false_positive"))
            {
                self.bias_threshold_step
            } else {
                -self.bias_threshold_step
            };
            let current = child.rules[idx].threshold_milli;
            child.rules[idx].threshold_milli = (current + step).clamp(180, 960);
        }

        // Convert regression / verbal hints into concrete payload or conjunction rules when under cap
        if child.rules.len() < MAX_GENOME_RULES {
            for hint in req.regression_hints.iter().take(1) {
                let norm = hint.trim().to_ascii_lowercase();
                if norm.len() >= 4
                    && !child
                        .rules
                        .iter()
                        .any(|r| r.token_pattern.as_deref() == Some(norm.as_str()))
                {
                    child.rules.push(AbiboRuleAtom {
                        rule_id: format!("reg_{}_{}", req.strategy.as_str(), child.rules.len()),
                        operator: AbiboRuleOperator::PayloadContainsToken,
                        feature_index: selector % 10,
                        secondary_feature_index: (selector + 3) % 10,
                        threshold_milli: 500,
                        token_pattern: Some(norm),
                        weight_milli: 220,
                    });
                }
            }
        }

        // Adjust EoH weights deterministically without overflow
        let w_idx = selector % child.heuristic_weights_milli.len();
        let delta = if selector % 2 == 0 { 35 } else { -20 };
        child.heuristic_weights_milli[w_idx] =
            (child.heuristic_weights_milli[w_idx] + delta).clamp(80, 900);
        child.weighted_threshold_milli = (child.weighted_threshold_milli + delta).clamp(450, 2200);

        child.genome_id = format!(
            "genome-{}-g{}-d{}-{}",
            req.strategy.as_str(),
            req.generation,
            req.refinement_depth,
            selector % 10_000
        );
        child.refresh_content_hash();

        let updated_meta_prompt = format!(
            "{} | gen={} depth={} lessons={}",
            req.meta_prompt,
            req.generation,
            req.refinement_depth,
            req.verbal_lessons.len()
        );

        Ok(MutationProposal {
            model_id: self.id.clone(),
            genome: child,
            updated_meta_prompt,
        })
    }
}
