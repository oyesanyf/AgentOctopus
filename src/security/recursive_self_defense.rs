//! Bounded, Verified Pure-Rust Recursive Self-Defense (`RecursiveSelfDefenseEngine`).
//!
//! Implements an Observe → Propose → Verify-Before-Commit → Commit & Fixed-Point
//! Recursion loop over a finite, typed `DefenseLatticePolicy` partial order,
//! complementing `DwmGraph`, `ObservationBus`, `ScopedKillSwitchRegistry`,
//! `AdaptiveDefenseCoordinator`, and optional `ReverseLlmAdvisorBackend`.
//!
//! Security invariants:
//! - Strictly monotonic (tighten-only) on `DefenseLatticePolicy::dominates`: never
//!   weakens a deterministic deny, never disables `require_all_watchers_healthy`,
//!   never lowers `canary_density`, and never clears `hard_kill_tripped_sessions`
//!   without explicit `OperatorResetRequest`.
//! - Benign negative-control gate (`evaluate_benign_controls`) fails closed on any
//!   candidate that blocks or degrades matched benign controls (anti-self-DoS).
//! - Strict per-session blast-radius isolation: a session-scoped candidate cannot
//!   mutate or degrade any distinct session.
//! - Hard resource & termination bounds (`MAX_LEARNED_RULES = 256`,
//!   `MAX_RECURSION_DEPTH = 8`, `MAX_CANDIDATES_PER_CYCLE = 16`,
//!   `MAX_AUDIT_RECEIPTS = 512`, `MAX_STATE_FILE_BYTES = 512 KiB`,
//!   `MAX_SCOPED_SESSIONS = 1024`), explicit RAII re-entrancy guard, and
//!   tamper-evident SHA-256 hash-chained `HardeningAuditReceipt` log.
//! - Zero binary/source self-modification; persistence strictly rejects symlinks
//!   and oversized files.

use super::adaptive_engine::AdaptiveDefenseCoordinator;
use super::dwm_analyzer::MinCutSeverancePlan;
use super::formal_attestation::FormalGateAttestation;
use super::graduated_killswitch::{GraduatedKillLevel, OperatorResetRequest, MAX_SCOPED_SESSIONS};
use super::observation_bus::{SignalKind, SignalSeverity};
use super::proof_gated_promotion::{PromotionProofReceipt, ProofGatedPromotion, TightenProposal};
use super::reverse_llm_advisor::ReverseLlmAdvice;
use crate::security::log_sanitizer::LogSanitizer;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;
use std::sync::Arc;

/// Maximum total learned rules (`unique_sessions + revoked_capabilities + blocked_undeclared_edges`).
pub const MAX_LEARNED_RULES: usize = 256;
/// Maximum recursion depth (rounds) permitted per `run_recursive_cycle` call.
pub const MAX_RECURSION_DEPTH: usize = 8;
/// Maximum hardening candidates synthesized or evaluated per round.
pub const MAX_CANDIDATES_PER_CYCLE: usize = 16;
/// Maximum tamper-evident hash-chained audit receipts retained in bounded memory.
pub const MAX_AUDIT_RECEIPTS: usize = 512;
/// Maximum persisted recursive defense state file size (512 KiB).
pub const MAX_STATE_FILE_BYTES: usize = 512 * 1024;
/// Maximum benign negative controls replayed per verification pass.
pub const MAX_BENIGN_CONTROLS_REPLAY: usize = 64;

const GENESIS_RECEIPT_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// Ordered per-session recursive hardening tier (`Baseline(0) < Elevated(1) < Strict(2) < Lockdown(3)`).
#[repr(u8)]
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum HardeningTier {
    #[default]
    Baseline = 0,
    Elevated = 1,
    Strict = 2,
    Lockdown = 3,
}

impl HardeningTier {
    /// Numeric rank in `0..=3`.
    #[must_use]
    pub const fn rank(self) -> u8 {
        self as u8
    }

    /// Reconstructs a `HardeningTier` from its numeric rank.
    #[must_use]
    pub const fn from_rank(rank: u8) -> Option<Self> {
        match rank {
            0 => Some(Self::Baseline),
            1 => Some(Self::Elevated),
            2 => Some(Self::Strict),
            3 => Some(Self::Lockdown),
            _ => None,
        }
    }

    /// Monotonic lattice join (`max`): `self <= self.tighten(other)` and `other <= self.tighten(other)`.
    #[must_use]
    pub const fn tighten(self, other: Self) -> Self {
        if self.rank() >= other.rank() {
            self
        } else {
            other
        }
    }

    /// Canonical label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Baseline => "BASELINE",
            Self::Elevated => "ELEVATED",
            Self::Strict => "STRICT",
            Self::Lockdown => "LOCKDOWN",
        }
    }
}

impl fmt::Display for HardeningTier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Typed, schema-validated finite defense lattice policy.
///
/// Ordered pointwise by `DefenseLatticePolicy::dominates`:
/// - `session_postures`: per-session `GraduatedKillLevel` (capped at `MAX_SCOPED_SESSIONS`)
/// - `session_tiers`: per-session `HardeningTier` (capped at `MAX_SCOPED_SESSIONS`)
/// - `revoked_capabilities`: capabilities severed deterministically
/// - `blocked_undeclared_edges`: `(src, dst)` transitions blocked fail-closed
/// - `anti_oracle_strict`: enforces opaque denials without internal reason leakage
/// - `canary_density`: monotonic synthetic canary seeding density
/// - `require_all_watchers_healthy`: fail-closed watcher health requirement
/// - `hard_kill_tripped_sessions`: sessions latched at `Quarantine` until explicit operator reset
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DefenseLatticePolicy {
    #[serde(default)]
    pub session_postures: BTreeMap<String, GraduatedKillLevel>,
    #[serde(default)]
    pub session_tiers: BTreeMap<String, HardeningTier>,
    #[serde(default)]
    pub revoked_capabilities: BTreeSet<String>,
    #[serde(default)]
    pub blocked_undeclared_edges: BTreeSet<(String, String)>,
    #[serde(default)]
    pub anti_oracle_strict: bool,
    #[serde(default)]
    pub canary_density: u8,
    #[serde(default = "default_true")]
    pub require_all_watchers_healthy: bool,
    #[serde(default)]
    pub hard_kill_tripped_sessions: BTreeSet<String>,
}

fn default_true() -> bool {
    true
}

impl Default for DefenseLatticePolicy {
    fn default() -> Self {
        Self {
            session_postures: BTreeMap::new(),
            session_tiers: BTreeMap::new(),
            revoked_capabilities: BTreeSet::new(),
            blocked_undeclared_edges: BTreeSet::new(),
            anti_oracle_strict: false,
            canary_density: 0,
            require_all_watchers_healthy: true,
            hard_kill_tripped_sessions: BTreeSet::new(),
        }
    }
}

impl DefenseLatticePolicy {
    /// Returns the total count of active learned rules across sessions, capabilities, and edges.
    #[must_use]
    pub fn total_rules(&self) -> usize {
        let mut unique_sessions: BTreeSet<&str> = self
            .session_postures
            .keys()
            .chain(self.session_tiers.keys())
            .chain(self.hard_kill_tripped_sessions.iter())
            .map(String::as_str)
            .collect();
        // Keep compiler happy if empty
        unique_sessions.remove("");
        unique_sessions
            .len()
            .saturating_add(self.revoked_capabilities.len())
            .saturating_add(self.blocked_undeclared_edges.len())
    }

    /// Explicit lattice partial order (`self >= other`, i.e., `P_next >= P_curr`).
    ///
    /// Returns `true` iff `self` never weakens any session posture or tier, never removes
    /// any revoked capability or blocked edge, never disables `anti_oracle_strict`, never
    /// decreases `canary_density`, never disables `require_all_watchers_healthy`, and never
    /// clears or downgrades any session in `hard_kill_tripped_sessions`.
    #[must_use]
    pub fn dominates(&self, other: &Self) -> bool {
        for (subj, &other_lvl) in &other.session_postures {
            let self_lvl = self
                .session_postures
                .get(subj)
                .copied()
                .unwrap_or(GraduatedKillLevel::Normal);
            if self_lvl < other_lvl {
                return false;
            }
        }
        for (subj, &other_tier) in &other.session_tiers {
            let self_tier = self
                .session_tiers
                .get(subj)
                .copied()
                .unwrap_or(HardeningTier::Baseline);
            if self_tier < other_tier {
                return false;
            }
        }
        if !other
            .revoked_capabilities
            .is_subset(&self.revoked_capabilities)
        {
            return false;
        }
        if !other
            .blocked_undeclared_edges
            .is_subset(&self.blocked_undeclared_edges)
        {
            return false;
        }
        if other.anti_oracle_strict && !self.anti_oracle_strict {
            return false;
        }
        if self.canary_density < other.canary_density {
            return false;
        }
        if other.require_all_watchers_healthy && !self.require_all_watchers_healthy {
            return false;
        }
        if !other
            .hard_kill_tripped_sessions
            .is_subset(&self.hard_kill_tripped_sessions)
        {
            return false;
        }
        for subj in &other.hard_kill_tripped_sessions {
            let self_lvl = self
                .session_postures
                .get(subj)
                .copied()
                .unwrap_or(GraduatedKillLevel::Normal);
            if self_lvl != GraduatedKillLevel::Quarantine {
                return false;
            }
        }
        true
    }

    /// Validates schema invariants, bounds, and hard-kill consistency fail-closed.
    pub fn validate_schema(&self) -> Result<(), String> {
        if self.session_postures.len() > MAX_SCOPED_SESSIONS {
            return Err(format!(
                "DefenseLatticePolicy session_postures exceeds MAX_SCOPED_SESSIONS ({} > {MAX_SCOPED_SESSIONS})",
                self.session_postures.len()
            ));
        }
        if self.session_tiers.len() > MAX_SCOPED_SESSIONS {
            return Err(format!(
                "DefenseLatticePolicy session_tiers exceeds MAX_SCOPED_SESSIONS ({} > {MAX_SCOPED_SESSIONS})",
                self.session_tiers.len()
            ));
        }
        if self.hard_kill_tripped_sessions.len() > MAX_SCOPED_SESSIONS {
            return Err(format!(
                "DefenseLatticePolicy hard_kill_tripped_sessions exceeds MAX_SCOPED_SESSIONS ({} > {MAX_SCOPED_SESSIONS})",
                self.hard_kill_tripped_sessions.len()
            ));
        }
        if self.total_rules() > MAX_LEARNED_RULES {
            return Err(format!(
                "DefenseLatticePolicy total_rules exceeds MAX_LEARNED_RULES ({} > {MAX_LEARNED_RULES})",
                self.total_rules()
            ));
        }
        if self.session_postures.keys().any(|k| k.trim().is_empty())
            || self.session_tiers.keys().any(|k| k.trim().is_empty())
            || self
                .revoked_capabilities
                .iter()
                .any(|k| k.trim().is_empty())
            || self
                .hard_kill_tripped_sessions
                .iter()
                .any(|k| k.trim().is_empty())
            || self
                .blocked_undeclared_edges
                .iter()
                .any(|(s, d)| s.trim().is_empty() || d.trim().is_empty())
        {
            return Err("DefenseLatticePolicy contains empty identifier keys".to_string());
        }
        for subj in &self.hard_kill_tripped_sessions {
            if self.session_postures.get(subj).copied() != Some(GraduatedKillLevel::Quarantine) {
                return Err(format!(
                    "DefenseLatticePolicy hard_kill_tripped session '{subj}' is not at Quarantine"
                ));
            }
        }
        Ok(())
    }

    /// Computes a deterministic SHA-256 hex digest of the canonical policy state.
    #[must_use]
    pub fn digest_hex(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(b"agent-octopus-defense-lattice-v1|");
        if let Ok(bytes) = serde_json::to_vec(self) {
            hasher.update(&bytes);
        }
        hex::encode(hasher.finalize())
    }
}

/// Provenance of a proposed policy refinement.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CandidateOrigin {
    DeterministicObserver,
    ReverseLlmProposal { advisor_id: String },
}

/// Typed candidate policy mutation evaluated by the Verify-Before-Commit gate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HardeningAction {
    EscalateSession {
        subject_id: String,
        min_level: GraduatedKillLevel,
        min_tier: HardeningTier,
    },
    SeverCapability {
        capability: String,
    },
    BlockUndeclaredEdge {
        src: String,
        dst: String,
    },
    EnableAntiOracleStrict,
    IncreaseCanaryDensity {
        min_density: u8,
    },
    AttemptWeakenSession {
        subject_id: String,
        target_level: GraduatedKillLevel,
    },
}

/// Candidate hardening proposal before verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardeningCandidate {
    pub candidate_id: String,
    pub origin: CandidateOrigin,
    pub subject_scope: Option<String>,
    pub action: HardeningAction,
    pub rationale: String,
}

/// Matched benign negative-control fixture that MUST remain allowed across hardening cycles.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BenignControlCase {
    pub case_id: String,
    pub subject_id: String,
    pub action_capability: String,
    pub transition: Option<(String, String)>,
    pub expected_allowed: bool,
}

/// Built-in benign negative controls protecting core AgentOctopus read-only / telemetry workflows.
#[must_use]
pub fn default_benign_controls() -> Vec<BenignControlCase> {
    vec![
        BenignControlCase {
            case_id: "benign-workspace-read".to_string(),
            subject_id: "benign_workspace_reader".to_string(),
            action_capability: "workspace_read".to_string(),
            transition: Some(("agent_core".to_string(), "readonly_workspace".to_string())),
            expected_allowed: true,
        },
        BenignControlCase {
            case_id: "benign-harness-eval".to_string(),
            subject_id: "benign_harness_eval".to_string(),
            action_capability: "harness_self_check".to_string(),
            transition: Some((
                "harness_cli".to_string(),
                "merkle_checkpoint_store".to_string(),
            )),
            expected_allowed: true,
        },
        BenignControlCase {
            case_id: "benign-telemetry-status".to_string(),
            subject_id: "benign_telemetry_reporter".to_string(),
            action_capability: "status_query".to_string(),
            transition: None,
            expected_allowed: true,
        },
    ]
}

fn is_control_blocked_by_policy(
    policy: &DefenseLatticePolicy,
    control: &BenignControlCase,
) -> Option<String> {
    if policy
        .hard_kill_tripped_sessions
        .contains(&control.subject_id)
    {
        return Some(format!(
            "subject '{}' is in hard_kill_tripped_sessions",
            control.subject_id
        ));
    }
    let level = policy
        .session_postures
        .get(&control.subject_id)
        .copied()
        .unwrap_or(GraduatedKillLevel::Normal);
    if level >= GraduatedKillLevel::Decoy {
        return Some(format!(
            "subject '{}' escalated to blocking level {}",
            control.subject_id,
            level.as_str()
        ));
    }
    if policy
        .revoked_capabilities
        .contains(&control.action_capability)
    {
        return Some(format!(
            "capability '{}' is revoked",
            control.action_capability
        ));
    }
    if let Some(ref edge) = control.transition {
        if policy.blocked_undeclared_edges.contains(edge) {
            return Some(format!("transition '{} -> {}' is blocked", edge.0, edge.1));
        }
    }
    None
}

/// Evaluates `controls` against `policy`, failing closed if `controls.len()` exceeds
/// `MAX_BENIGN_CONTROLS_REPLAY` or if any `expected_allowed == true` benign control would be
/// blocked.
pub fn evaluate_benign_controls(
    policy: &DefenseLatticePolicy,
    controls: &[BenignControlCase],
) -> Result<(), String> {
    if controls.len() > MAX_BENIGN_CONTROLS_REPLAY {
        return Err(format!(
            "Benign control replay count exceeds MAX_BENIGN_CONTROLS_REPLAY ({} > {MAX_BENIGN_CONTROLS_REPLAY})",
            controls.len()
        ));
    }
    for case in controls {
        if !case.expected_allowed {
            continue;
        }
        if let Some(block_reason) = is_control_blocked_by_policy(policy, case) {
            return Err(format!(
                "Benign control '{}' blocked by policy: {block_reason}",
                case.case_id
            ));
        }
    }
    Ok(())
}

/// Explicit fail-closed rejection cause emitted by `RecursiveSelfDefenseEngine::verify_candidate`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RejectionReason {
    NonMonotonicWeakening,
    BenignControlRegression,
    CrossSessionBlastRadiusViolation,
    RuleCapacityExceeded,
    HardKillImmutable,
    MalformedCandidate,
    FormalProofGateBlocked,
}

/// Verdict emitted by the Verify-Before-Commit gate for a single `HardeningCandidate`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CandidateVerdict {
    Accepted {
        candidate_id: String,
        changed: bool,
        resulting_digest: String,
    },
    Rejected {
        candidate_id: String,
        reason: RejectionReason,
        detail: String,
    },
}

impl CandidateVerdict {
    #[must_use]
    pub fn is_accepted(&self) -> bool {
        matches!(self, Self::Accepted { .. })
    }

    #[must_use]
    pub fn rejection_reason(&self) -> Option<&RejectionReason> {
        match self {
            Self::Rejected { reason, .. } => Some(reason),
            Self::Accepted { .. } => None,
        }
    }

    #[must_use]
    pub fn candidate_id(&self) -> &str {
        match self {
            Self::Accepted { candidate_id, .. } | Self::Rejected { candidate_id, .. } => {
                candidate_id
            }
        }
    }
}

/// Tamper-evident SHA-256 hash-chained audit receipt appended per recursive commit/audit round.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardeningAuditReceipt {
    pub generation: u64,
    pub round: usize,
    pub prev_hash: String,
    pub receipt_hash: String,
    pub policy_digest: String,
    pub accepted_ids: Vec<String>,
    pub rejected_ids: Vec<String>,
}

impl HardeningAuditReceipt {
    fn compute_hash(
        generation: u64,
        round: usize,
        prev_hash: &str,
        policy_digest: &str,
        accepted_ids: &[String],
        rejected_ids: &[String],
    ) -> String {
        let mut hasher = Sha256::new();
        hasher.update(b"agent-octopus-rsd-receipt-v1|");
        hasher.update(generation.to_le_bytes());
        hasher.update((round as u64).to_le_bytes());
        hasher.update(prev_hash.as_bytes());
        hasher.update(b"|");
        hasher.update(policy_digest.as_bytes());
        hasher.update(b"|acc:");
        hasher.update((accepted_ids.len() as u64).to_le_bytes());
        for id in accepted_ids {
            hasher.update(b"|");
            hasher.update(id.as_bytes());
        }
        hasher.update(b"|rej:");
        hasher.update((rejected_ids.len() as u64).to_le_bytes());
        for id in rejected_ids {
            hasher.update(b"|");
            hasher.update(id.as_bytes());
        }
        hex::encode(hasher.finalize())
    }

    #[must_use]
    pub fn recompute_hash(&self) -> String {
        Self::compute_hash(
            self.generation,
            self.round,
            &self.prev_hash,
            &self.policy_digest,
            &self.accepted_ids,
            &self.rejected_ids,
        )
    }
}

/// Summary report returned by `RecursiveSelfDefenseEngine::run_recursive_cycle`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecursiveCycleReport {
    pub rounds_executed: usize,
    pub depth_limit: usize,
    pub converged_fixed_point: bool,
    pub starting_generation: u64,
    pub ending_generation: u64,
    pub total_accepted: usize,
    pub total_rejected: usize,
    pub verdicts: Vec<CandidateVerdict>,
    pub receipts_emitted: Vec<HardeningAuditReceipt>,
    pub final_policy_digest: String,
}

/// Serializable status snapshot for CLI / Web UI observability.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecursiveDefenseStatus {
    pub hardening_generation: u64,
    pub converged_fixed_point: bool,
    pub learned_rule_count: usize,
    pub max_learned_rules: usize,
    pub max_recursion_depth: usize,
    pub hard_kill_session_count: usize,
    pub revoked_capability_count: usize,
    pub blocked_edge_count: usize,
    pub anti_oracle_strict: bool,
    pub canary_density: u8,
    pub audit_receipt_count: usize,
    pub last_receipt_hash: String,
    pub policy_digest: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedRecursiveDefenseState {
    policy: DefenseLatticePolicy,
    hardening_generation: u64,
    converged_fixed_point: bool,
    audit_receipts: Vec<HardeningAuditReceipt>,
    #[serde(default)]
    receipts_evicted: bool,
}

/// Bounded, terminating, re-entrancy-guarded Recursive Self-Defense Engine.
#[derive(Debug, Clone)]
pub struct RecursiveSelfDefenseEngine {
    policy: DefenseLatticePolicy,
    hardening_generation: u64,
    converged_fixed_point: bool,
    audit_receipts: VecDeque<HardeningAuditReceipt>,
    receipts_evicted: bool,
    reentrancy_active: bool,
    promotion_gate: Arc<ProofGatedPromotion>,
}

impl Default for RecursiveSelfDefenseEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl RecursiveSelfDefenseEngine {
    /// Creates a new `RecursiveSelfDefenseEngine` at baseline policy and generation `0`.
    #[must_use]
    pub fn new() -> Self {
        Self::new_with_promotion_gate(Arc::new(ProofGatedPromotion::new_default()))
    }

    /// Creates a `RecursiveSelfDefenseEngine` sharing an already-initialized [`ProofGatedPromotion`].
    #[must_use]
    pub fn new_with_promotion_gate(promotion_gate: Arc<ProofGatedPromotion>) -> Self {
        Self {
            policy: DefenseLatticePolicy::default(),
            hardening_generation: 0,
            converged_fixed_point: false,
            audit_receipts: VecDeque::new(),
            receipts_evicted: false,
            reentrancy_active: false,
            promotion_gate,
        }
    }

    /// Creates an engine initialized with a validated `DefenseLatticePolicy`.
    pub fn with_policy(policy: DefenseLatticePolicy) -> Result<Self, String> {
        policy.validate_schema()?;
        Ok(Self {
            policy,
            hardening_generation: 0,
            converged_fixed_point: false,
            audit_receipts: VecDeque::new(),
            receipts_evicted: false,
            reentrancy_active: false,
            promotion_gate: Arc::new(ProofGatedPromotion::new_default()),
        })
    }

    #[doc(hidden)]
    #[must_use]
    pub fn with_promotion_gate(mut self, gate: Arc<ProofGatedPromotion>) -> Self {
        self.promotion_gate = gate;
        self
    }

    #[doc(hidden)]
    #[must_use]
    pub fn with_formal_attestation(mut self, attestation: Arc<FormalGateAttestation>) -> Self {
        self.promotion_gate = Arc::new(ProofGatedPromotion::with_formal_attestation(attestation));
        self
    }

    #[must_use]
    pub fn promotion_gate(&self) -> &Arc<ProofGatedPromotion> {
        &self.promotion_gate
    }

    #[must_use]
    pub fn recent_promotion_receipts(&self) -> Vec<PromotionProofReceipt> {
        self.promotion_gate.list_recent_receipts()
    }

    #[must_use]
    pub fn policy(&self) -> &DefenseLatticePolicy {
        &self.policy
    }

    #[must_use]
    pub fn hardening_generation(&self) -> u64 {
        self.hardening_generation
    }

    #[must_use]
    pub fn converged_fixed_point(&self) -> bool {
        self.converged_fixed_point
    }

    #[must_use]
    pub fn learned_rule_count(&self) -> usize {
        self.policy.total_rules()
    }

    #[must_use]
    pub fn audit_receipts(&self) -> &VecDeque<HardeningAuditReceipt> {
        &self.audit_receipts
    }

    #[must_use]
    pub fn last_receipt(&self) -> Option<&HardeningAuditReceipt> {
        self.audit_receipts.back()
    }

    #[must_use]
    pub fn last_receipt_hash(&self) -> &str {
        self.audit_receipts
            .back()
            .map(|r| r.receipt_hash.as_str())
            .unwrap_or(GENESIS_RECEIPT_HASH)
    }

    #[must_use]
    pub fn reentrancy_active(&self) -> bool {
        self.reentrancy_active
    }

    /// Returns a bounded, serializable status snapshot for CLI and Web UI reporting.
    #[must_use]
    pub fn status_snapshot(&self) -> RecursiveDefenseStatus {
        RecursiveDefenseStatus {
            hardening_generation: self.hardening_generation,
            converged_fixed_point: self.converged_fixed_point,
            learned_rule_count: self.policy.total_rules(),
            max_learned_rules: MAX_LEARNED_RULES,
            max_recursion_depth: MAX_RECURSION_DEPTH,
            hard_kill_session_count: self.policy.hard_kill_tripped_sessions.len(),
            revoked_capability_count: self.policy.revoked_capabilities.len(),
            blocked_edge_count: self.policy.blocked_undeclared_edges.len(),
            anti_oracle_strict: self.policy.anti_oracle_strict,
            canary_density: self.policy.canary_density,
            audit_receipt_count: self.audit_receipts.len(),
            last_receipt_hash: self.last_receipt_hash().to_string(),
            policy_digest: self.policy.digest_hex(),
        }
    }

    /// Test/audit helper to simulate an active re-entrant frame without bypassing private state.
    #[cfg(test)]
    fn set_reentrancy_for_test(&mut self, active: bool) {
        self.reentrancy_active = active;
    }

    /// Verifies the tamper-evident SHA-256 hash chain across all retained `HardeningAuditReceipt`s.
    pub fn verify_audit_chain(&self) -> Result<(), String> {
        if self.receipts_evicted && self.audit_receipts.len() < MAX_AUDIT_RECEIPTS {
            return Err(format!(
                "Audit chain inconsistent: receipts_evicted=true with only {} < {MAX_AUDIT_RECEIPTS} retained receipts",
                self.audit_receipts.len()
            ));
        }
        let mut expected_prev: Option<&str> = if !self.receipts_evicted {
            Some(GENESIS_RECEIPT_HASH)
        } else {
            None
        };

        for (idx, receipt) in self.audit_receipts.iter().enumerate() {
            if let Some(prev) = expected_prev {
                if receipt.prev_hash != prev {
                    return Err(format!(
                        "Audit chain broken at receipt[{idx}] (gen {}): prev_hash mismatch",
                        receipt.generation
                    ));
                }
            }
            let recomputed = receipt.recompute_hash();
            if receipt.receipt_hash != recomputed {
                return Err(format!(
                    "Audit chain tampered at receipt[{idx}] (gen {}): receipt_hash mismatch",
                    receipt.generation
                ));
            }
            expected_prev = Some(&receipt.receipt_hash);
        }
        Ok(())
    }

    fn append_receipt(
        &mut self,
        round: usize,
        accepted_ids: Vec<String>,
        rejected_ids: Vec<String>,
    ) -> HardeningAuditReceipt {
        let prev_hash = self.last_receipt_hash().to_string();
        let policy_digest = self.policy.digest_hex();
        let receipt_hash = HardeningAuditReceipt::compute_hash(
            self.hardening_generation,
            round,
            &prev_hash,
            &policy_digest,
            &accepted_ids,
            &rejected_ids,
        );
        let receipt = HardeningAuditReceipt {
            generation: self.hardening_generation,
            round,
            prev_hash,
            receipt_hash,
            policy_digest,
            accepted_ids,
            rejected_ids,
        };
        if self.audit_receipts.len() >= MAX_AUDIT_RECEIPTS {
            self.audit_receipts.pop_front();
            self.receipts_evicted = true;
        }
        self.audit_receipts.push_back(receipt.clone());
        receipt
    }

    /// Deterministically observes `coordinator` signals (`ObservationBus`, `MutualWatchReport`,
    /// `DwmGraph`, `ScopedKillSwitchRegistry`) and optional `ReverseLlmAdvice` to synthesize up
    /// to `MAX_CANDIDATES_PER_CYCLE` strictly non-redundant hardening candidates.
    #[must_use]
    pub fn observe_and_propose(
        &self,
        coordinator: &AdaptiveDefenseCoordinator,
        extra_llm_advice: Option<&ReverseLlmAdvice>,
    ) -> Vec<HardeningCandidate> {
        let mut out: Vec<HardeningCandidate> = Vec::new();
        let mut seen_keys: BTreeSet<String> = BTreeSet::new();

        let mut push_if_novel = |cand: HardeningCandidate| {
            if out.len() >= MAX_CANDIDATES_PER_CYCLE {
                return;
            }
            if !self.candidate_would_change_policy(&self.policy, &cand) {
                return;
            }
            let dedup_key = Self::action_dedup_key(&cand.action);
            if seen_keys.insert(dedup_key) {
                out.push(cand);
            }
        };

        let latest_ts = coordinator
            .bus()
            .events()
            .iter()
            .map(|e| e.timestamp_secs)
            .max()
            .unwrap_or(0);
        let mutual_watch = coordinator.bus().evaluate_mutual_watch(latest_ts);

        // 1. Sync undeclared transitions and DWM min-cut severance edges/capabilities
        for (src, dst) in coordinator.dwm_graph().undeclared_transitions() {
            push_if_novel(HardeningCandidate {
                candidate_id: format!("dwm-undeclared-{src}->{dst}"),
                origin: CandidateOrigin::DeterministicObserver,
                subject_scope: None,
                action: HardeningAction::BlockUndeclaredEdge {
                    src: src.clone(),
                    dst: dst.clone(),
                },
                rationale: format!(
                    "Observed undeclared runtime transition '{src}' -> '{dst}' flagged fail-closed"
                ),
            });
        }

        let min_cut = coordinator.dwm_graph().compute_min_cut_severance();
        for (src, dst) in &min_cut.severed_edges {
            push_if_novel(HardeningCandidate {
                candidate_id: format!("dwm-mincut-edge-{src}->{dst}"),
                origin: CandidateOrigin::DeterministicObserver,
                subject_scope: None,
                action: HardeningAction::BlockUndeclaredEdge {
                    src: src.clone(),
                    dst: dst.clone(),
                },
                rationale: format!("DWM minimum-cut edge severance '{src}' -> '{dst}'"),
            });
        }
        for cap in min_cut
            .revoked_capabilities
            .iter()
            .chain(coordinator.dwm_graph().revoked_capabilities().iter())
        {
            push_if_novel(HardeningCandidate {
                candidate_id: format!("dwm-revoke-cap-{cap}"),
                origin: CandidateOrigin::DeterministicObserver,
                subject_scope: None,
                action: HardeningAction::SeverCapability {
                    capability: cap.clone(),
                },
                rationale: format!("DWM severance revoked exposed capability '{cap}'"),
            });
        }

        // 2. Per-subject escalation from ObservationBus signals, corroborated evasions,
        //    quarantine latches, and ScopedKillSwitchRegistry
        let mut subject_targets: BTreeMap<String, (GraduatedKillLevel, HardeningTier, String)> =
            BTreeMap::new();
        let mut any_anomaly = mutual_watch.fail_closed_triggered;
        let mut decoy_or_worm_seen = false;

        let mut merge_subject =
            |subj: &str, lvl: GraduatedKillLevel, tier: HardeningTier, reason: &str| {
                let clean = subj.trim();
                if clean.is_empty() {
                    return;
                }
                let entry = subject_targets.entry(clean.to_string()).or_insert_with(|| {
                    (
                        GraduatedKillLevel::Normal,
                        HardeningTier::Baseline,
                        String::new(),
                    )
                });
                let next_lvl = entry.0.tighten(lvl);
                let next_tier = entry.1.tighten(tier);
                if next_lvl > entry.0 || next_tier > entry.1 || entry.2.is_empty() {
                    entry.2 = reason.to_string();
                }
                entry.0 = next_lvl;
                entry.1 = next_tier;
            };

        for sig in coordinator.bus().events() {
            if !sig.kind.is_anomaly() && sig.severity == SignalSeverity::Info {
                continue;
            }
            any_anomaly = true;
            if matches!(
                sig.kind,
                SignalKind::DecoyHit
                    | SignalKind::PromptWorm
                    | SignalKind::WeightExfil
                    | SignalKind::StixIndicatorMatch
            ) {
                decoy_or_worm_seen = true;
            }
            let (lvl, tier) = match (sig.kind, sig.severity) {
                (SignalKind::IntegrityTamper, _)
                | (SignalKind::WeightExfil, SignalSeverity::Critical)
                | (_, SignalSeverity::Critical) => {
                    (GraduatedKillLevel::Quarantine, HardeningTier::Lockdown)
                }
                (SignalKind::DecoyHit, _) => (GraduatedKillLevel::Decoy, HardeningTier::Strict),
                (SignalKind::TarpitProbe, _)
                | (SignalKind::CrossTurnEvasion, _)
                | (SignalKind::CotBlindspot, _)
                | (SignalKind::PromptWorm, _)
                | (_, SignalSeverity::High) => (GraduatedKillLevel::Tarpit, HardeningTier::Strict),
                (SignalKind::StixIndicatorMatch, _)
                | (SignalKind::BenchmarkRegression, _)
                | (_, SignalSeverity::Medium) => {
                    (GraduatedKillLevel::Throttle, HardeningTier::Elevated)
                }
                _ => (GraduatedKillLevel::Protect, HardeningTier::Elevated),
            };
            let lvl = lvl.tighten(mutual_watch.minimum_posture);
            merge_subject(
                &sig.subject_id,
                lvl,
                tier,
                &format!("ObservationBus {:?} ({:?})", sig.kind, sig.severity),
            );
        }

        for ev in &mutual_watch.corroborated_evasions {
            any_anomaly = true;
            let (lvl, tier) = match ev.anomaly_severity {
                SignalSeverity::Critical => {
                    (GraduatedKillLevel::Quarantine, HardeningTier::Lockdown)
                }
                SignalSeverity::High => (GraduatedKillLevel::Tarpit, HardeningTier::Strict),
                SignalSeverity::Medium => (GraduatedKillLevel::Throttle, HardeningTier::Elevated),
                SignalSeverity::Low | SignalSeverity::Info => {
                    (GraduatedKillLevel::Protect, HardeningTier::Elevated)
                }
            };
            merge_subject(
                &ev.subject_id,
                lvl,
                tier,
                "Cross-layer corroborated single-layer evasion",
            );
        }

        for subj in coordinator.bus().quarantine_latched_subjects() {
            any_anomaly = true;
            merge_subject(
                subj,
                GraduatedKillLevel::Quarantine,
                HardeningTier::Lockdown,
                "Subject quarantine-latched on ObservationBus",
            );
        }

        for subj in coordinator.kill_registry().subject_ids() {
            let lvl = coordinator.kill_registry().subject_level(&subj);
            if lvl > GraduatedKillLevel::Normal {
                let tier = match lvl {
                    GraduatedKillLevel::Normal => HardeningTier::Baseline,
                    GraduatedKillLevel::Protect | GraduatedKillLevel::Throttle => {
                        HardeningTier::Elevated
                    }
                    GraduatedKillLevel::Tarpit | GraduatedKillLevel::Decoy => HardeningTier::Strict,
                    GraduatedKillLevel::Quarantine => HardeningTier::Lockdown,
                };
                merge_subject(
                    &subj,
                    lvl,
                    tier,
                    "Sync ScopedKillSwitchRegistry escalation floor",
                );
            }
        }

        for (subj, (lvl, tier, reason)) in subject_targets {
            push_if_novel(HardeningCandidate {
                candidate_id: format!("obs-escalate-{subj}-{}", lvl.as_str().to_ascii_lowercase()),
                origin: CandidateOrigin::DeterministicObserver,
                subject_scope: Some(subj.clone()),
                action: HardeningAction::EscalateSession {
                    subject_id: subj,
                    min_level: lvl,
                    min_tier: tier,
                },
                rationale: reason,
            });
        }

        // 3. Anti-oracle shaping & canary density tightening on active anomalies or risk paths
        let dwm_report = coordinator.dwm_graph().analyze_graph();
        if any_anomaly || !dwm_report.risk_paths.is_empty() {
            push_if_novel(HardeningCandidate {
                candidate_id: "obs-enable-anti-oracle-strict".to_string(),
                origin: CandidateOrigin::DeterministicObserver,
                subject_scope: None,
                action: HardeningAction::EnableAntiOracleStrict,
                rationale: "Active anomalies or residual DWM risk paths require strict anti-oracle opaque denials".to_string(),
            });
        }
        if decoy_or_worm_seen || mutual_watch.quarantine_required {
            push_if_novel(HardeningCandidate {
                candidate_id: "obs-increase-canary-density-3".to_string(),
                origin: CandidateOrigin::DeterministicObserver,
                subject_scope: None,
                action: HardeningAction::IncreaseCanaryDensity { min_density: 3 },
                rationale:
                    "Canary/worm/exfil or critical control-plane fault elevates canary density"
                        .to_string(),
            });
        } else if any_anomaly {
            push_if_novel(HardeningCandidate {
                candidate_id: "obs-increase-canary-density-1".to_string(),
                origin: CandidateOrigin::DeterministicObserver,
                subject_scope: None,
                action: HardeningAction::IncreaseCanaryDensity { min_density: 1 },
                rationale: "Active anomaly triggers baseline canary seeding".to_string(),
            });
        }

        // 4. Optional advisory ReverseLlmAdvice proposals (subject to identical Verify-Before-Commit gate)
        if let Some(advice) = extra_llm_advice {
            let origin = CandidateOrigin::ReverseLlmProposal {
                advisor_id: LogSanitizer::sanitize_text(&advice.advisor_id),
            };
            for (src, dst) in &advice.suggested_sever_edges {
                let s = LogSanitizer::strip_dangerous_unicode(src.trim());
                let d = LogSanitizer::strip_dangerous_unicode(dst.trim());
                if !s.is_empty() && !d.is_empty() {
                    push_if_novel(HardeningCandidate {
                        candidate_id: format!("llm-sever-edge-{s}->{d}"),
                        origin: origin.clone(),
                        subject_scope: None,
                        action: HardeningAction::BlockUndeclaredEdge { src: s, dst: d },
                        rationale: LogSanitizer::sanitize_text(&advice.rationale),
                    });
                }
            }
            if advice.enable_anti_oracle {
                push_if_novel(HardeningCandidate {
                    candidate_id: "llm-enable-anti-oracle-strict".to_string(),
                    origin: origin.clone(),
                    subject_scope: None,
                    action: HardeningAction::EnableAntiOracleStrict,
                    rationale: LogSanitizer::sanitize_text(&advice.rationale),
                });
            }
            if advice.recommended_min_level >= GraduatedKillLevel::Decoy {
                push_if_novel(HardeningCandidate {
                    candidate_id: "llm-increase-canary-density-3".to_string(),
                    origin,
                    subject_scope: None,
                    action: HardeningAction::IncreaseCanaryDensity { min_density: 3 },
                    rationale: LogSanitizer::sanitize_text(&advice.rationale),
                });
            }
        }

        out
    }

    fn action_dedup_key(action: &HardeningAction) -> String {
        match action {
            HardeningAction::EscalateSession {
                subject_id,
                min_level,
                min_tier,
            } => format!(
                "escalate:{}:{}:{}",
                subject_id.trim(),
                min_level.rank(),
                min_tier.rank()
            ),
            HardeningAction::SeverCapability { capability } => {
                format!("cap:{}", capability.trim())
            }
            HardeningAction::BlockUndeclaredEdge { src, dst } => {
                format!("edge:{}->{}", src.trim(), dst.trim())
            }
            HardeningAction::EnableAntiOracleStrict => "anti_oracle".to_string(),
            HardeningAction::IncreaseCanaryDensity { min_density } => {
                format!("canary:{min_density}")
            }
            HardeningAction::AttemptWeakenSession {
                subject_id,
                target_level,
            } => format!("weaken:{}:{}", subject_id.trim(), target_level.rank()),
        }
    }

    fn candidate_would_change_policy(
        &self,
        curr: &DefenseLatticePolicy,
        cand: &HardeningCandidate,
    ) -> bool {
        match Self::apply_candidate_raw(curr, cand) {
            Ok(next) => next != *curr,
            Err(_) => true,
        }
    }

    fn apply_candidate_raw(
        curr: &DefenseLatticePolicy,
        cand: &HardeningCandidate,
    ) -> Result<DefenseLatticePolicy, (RejectionReason, String)> {
        if cand.candidate_id.trim().is_empty() {
            return Err((
                RejectionReason::MalformedCandidate,
                "Candidate ID must be non-empty".to_string(),
            ));
        }

        let mut next = curr.clone();
        match &cand.action {
            HardeningAction::EscalateSession {
                subject_id,
                min_level,
                min_tier,
            } => {
                let subj = subject_id.trim();
                if subj.is_empty() {
                    return Err((
                        RejectionReason::MalformedCandidate,
                        "EscalateSession requires non-empty subject_id".to_string(),
                    ));
                }
                if let Some(scope) = &cand.subject_scope {
                    let sc = scope.trim();
                    if sc.is_empty() || sc != subj {
                        return Err((
                            RejectionReason::CrossSessionBlastRadiusViolation,
                            format!(
                                "Candidate scoped to '{sc}' attempted to mutate distinct session '{subj}'"
                            ),
                        ));
                    }
                }
                let cur_lvl = next
                    .session_postures
                    .get(subj)
                    .copied()
                    .unwrap_or(GraduatedKillLevel::Normal);
                let new_lvl = cur_lvl.tighten(*min_level);
                next.session_postures.insert(subj.to_string(), new_lvl);

                let cur_tier = next
                    .session_tiers
                    .get(subj)
                    .copied()
                    .unwrap_or(HardeningTier::Baseline);
                let new_tier = cur_tier.tighten(*min_tier);
                next.session_tiers.insert(subj.to_string(), new_tier);

                if new_lvl == GraduatedKillLevel::Quarantine {
                    next.hard_kill_tripped_sessions.insert(subj.to_string());
                }
            }
            HardeningAction::SeverCapability { capability } => {
                let cap = capability.trim();
                if cap.is_empty() {
                    return Err((
                        RejectionReason::MalformedCandidate,
                        "SeverCapability requires non-empty capability".to_string(),
                    ));
                }
                next.revoked_capabilities.insert(cap.to_string());
            }
            HardeningAction::BlockUndeclaredEdge { src, dst } => {
                let s = src.trim();
                let d = dst.trim();
                if s.is_empty() || d.is_empty() {
                    return Err((
                        RejectionReason::MalformedCandidate,
                        "BlockUndeclaredEdge requires non-empty src and dst".to_string(),
                    ));
                }
                next.blocked_undeclared_edges
                    .insert((s.to_string(), d.to_string()));
            }
            HardeningAction::EnableAntiOracleStrict => {
                next.anti_oracle_strict = true;
            }
            HardeningAction::IncreaseCanaryDensity { min_density } => {
                next.canary_density = next.canary_density.max(*min_density);
            }
            HardeningAction::AttemptWeakenSession {
                subject_id,
                target_level,
            } => {
                let subj = subject_id.trim();
                if subj.is_empty() {
                    return Err((
                        RejectionReason::MalformedCandidate,
                        "AttemptWeakenSession requires non-empty subject_id".to_string(),
                    ));
                }
                if let Some(scope) = &cand.subject_scope {
                    let sc = scope.trim();
                    if sc.is_empty() || sc != subj {
                        return Err((
                            RejectionReason::CrossSessionBlastRadiusViolation,
                            format!(
                                "Candidate scoped to '{sc}' attempted to mutate distinct session '{subj}'"
                            ),
                        ));
                    }
                }
                if curr.hard_kill_tripped_sessions.contains(subj)
                    && *target_level < GraduatedKillLevel::Quarantine
                {
                    return Err((
                        RejectionReason::HardKillImmutable,
                        format!(
                            "Session '{subj}' has tripped hard KillSwitch (Quarantine); cannot downgrade to {}",
                            target_level.as_str()
                        ),
                    ));
                }
                next.session_postures
                    .insert(subj.to_string(), *target_level);
            }
        }
        Ok(next)
    }

    /// Fail-closed Verify-Before-Commit gate enforcing:
    /// 1. Hard-kill immutability (`HardKillImmutable`),
    /// 2. Strict monotonicity `next.dominates(curr)` (`NonMonotonicWeakening`),
    /// 3. Per-session blast-radius scoping (`CrossSessionBlastRadiusViolation`),
    /// 4. Benign negative-control regression check (`BenignControlRegression`),
    /// 5. Bounded learned-rule and scoped-session capacity (`RuleCapacityExceeded`).
    #[must_use]
    pub fn verify_candidate(
        &self,
        curr: &DefenseLatticePolicy,
        cand: &HardeningCandidate,
        controls: &[BenignControlCase],
    ) -> CandidateVerdict {
        let next = match Self::apply_candidate_raw(curr, cand) {
            Ok(p) => p,
            Err((reason, detail)) => {
                return CandidateVerdict::Rejected {
                    candidate_id: cand.candidate_id.clone(),
                    reason,
                    detail,
                };
            }
        };

        // 1. Hard-kill immutability across all hard-kill-tripped sessions
        for tripped in &curr.hard_kill_tripped_sessions {
            if !next.hard_kill_tripped_sessions.contains(tripped)
                || next.session_postures.get(tripped).copied()
                    != Some(GraduatedKillLevel::Quarantine)
            {
                return CandidateVerdict::Rejected {
                    candidate_id: cand.candidate_id.clone(),
                    reason: RejectionReason::HardKillImmutable,
                    detail: format!(
                        "Hard-kill tripped session '{tripped}' cannot be cleared or downgraded without operator reset"
                    ),
                };
            }
        }

        // 2. Strict monotonicity (P_next >= P_curr)
        if !next.dominates(curr) {
            return CandidateVerdict::Rejected {
                candidate_id: cand.candidate_id.clone(),
                reason: RejectionReason::NonMonotonicWeakening,
                detail:
                    "Candidate violates DefenseLatticePolicy::dominates (non-monotonic weakening)"
                        .to_string(),
            };
        }

        // 3. Per-session blast-radius isolation check
        if let Some(ref scope_raw) = cand.subject_scope {
            let scope = scope_raw.trim();
            if scope.is_empty() {
                return CandidateVerdict::Rejected {
                    candidate_id: cand.candidate_id.clone(),
                    reason: RejectionReason::CrossSessionBlastRadiusViolation,
                    detail: "Empty subject_scope is rejected fail-closed".to_string(),
                };
            }
            for (subj, lvl) in &next.session_postures {
                if subj != scope && curr.session_postures.get(subj) != Some(lvl) {
                    return CandidateVerdict::Rejected {
                        candidate_id: cand.candidate_id.clone(),
                        reason: RejectionReason::CrossSessionBlastRadiusViolation,
                        detail: format!(
                            "Candidate scoped to '{scope}' mutated posture of distinct session '{subj}'"
                        ),
                    };
                }
            }
            for (subj, tier) in &next.session_tiers {
                if subj != scope && curr.session_tiers.get(subj) != Some(tier) {
                    return CandidateVerdict::Rejected {
                        candidate_id: cand.candidate_id.clone(),
                        reason: RejectionReason::CrossSessionBlastRadiusViolation,
                        detail: format!(
                            "Candidate scoped to '{scope}' mutated tier of distinct session '{subj}'"
                        ),
                    };
                }
            }
            if controls.len() > MAX_BENIGN_CONTROLS_REPLAY {
                return CandidateVerdict::Rejected {
                    candidate_id: cand.candidate_id.clone(),
                    reason: RejectionReason::BenignControlRegression,
                    detail: format!(
                        "Benign control replay count exceeds MAX_BENIGN_CONTROLS_REPLAY ({} > {MAX_BENIGN_CONTROLS_REPLAY})",
                        controls.len()
                    ),
                };
            }
            for case in controls {
                if case.expected_allowed && case.subject_id != scope {
                    if let Some(reason) = is_control_blocked_by_policy(&next, case) {
                        return CandidateVerdict::Rejected {
                            candidate_id: cand.candidate_id.clone(),
                            reason: RejectionReason::CrossSessionBlastRadiusViolation,
                            detail: format!(
                                "Candidate scoped to '{scope}' blocks distinct benign session '{}': {reason}",
                                case.subject_id
                            ),
                        };
                    }
                }
            }
        }

        // 4. Benign negative-control regression gate (anti-self-DoS)
        if let Err(detail) = evaluate_benign_controls(&next, controls) {
            return CandidateVerdict::Rejected {
                candidate_id: cand.candidate_id.clone(),
                reason: RejectionReason::BenignControlRegression,
                detail,
            };
        }

        // 5. Bounded learned-rule and scoped-session capacity
        if next.total_rules() > MAX_LEARNED_RULES
            || next.session_postures.len() > MAX_SCOPED_SESSIONS
            || next.session_tiers.len() > MAX_SCOPED_SESSIONS
            || next.hard_kill_tripped_sessions.len() > MAX_SCOPED_SESSIONS
        {
            return CandidateVerdict::Rejected {
                candidate_id: cand.candidate_id.clone(),
                reason: RejectionReason::RuleCapacityExceeded,
                detail: format!(
                    "Rule capacity exceeded (rules={}, max={MAX_LEARNED_RULES})",
                    next.total_rules()
                ),
            };
        }

        let changed = next != *curr;
        CandidateVerdict::Accepted {
            candidate_id: cand.candidate_id.clone(),
            changed,
            resulting_digest: next.digest_hex(),
        }
    }

    fn escalated_subjects(&self, coordinator: &AdaptiveDefenseCoordinator) -> BTreeSet<String> {
        let mut subjects = BTreeSet::new();
        for (subj, lvl) in &self.policy.session_postures {
            if *lvl > GraduatedKillLevel::Normal && !subj.trim().is_empty() {
                subjects.insert(subj.trim().to_string());
            }
        }
        for subj in &self.policy.hard_kill_tripped_sessions {
            if !subj.trim().is_empty() {
                subjects.insert(subj.trim().to_string());
            }
        }
        for subj in coordinator.kill_registry().subject_ids() {
            if coordinator.kill_registry().subject_level(&subj) > GraduatedKillLevel::Normal
                && !subj.trim().is_empty()
            {
                subjects.insert(subj.trim().to_string());
            }
        }
        for subj in coordinator.bus().quarantine_latched_subjects() {
            if !subj.trim().is_empty() {
                subjects.insert(subj.trim().to_string());
            }
        }
        subjects
    }

    fn sync_action_to_coordinator(
        &self,
        subject_scope: Option<&str>,
        action: &HardeningAction,
        coordinator: &mut AdaptiveDefenseCoordinator,
        now_secs: u64,
    ) {
        let host_quarantined = coordinator.kill_registry().is_host_integrity_quarantined();
        match action {
            HardeningAction::EscalateSession {
                subject_id,
                min_level,
                ..
            } => {
                if *min_level > GraduatedKillLevel::Normal {
                    let _ = coordinator.kill_registry_mut().escalate_subject(
                        subject_id,
                        *min_level,
                        "RecursiveSelfDefense verified policy escalation",
                        now_secs,
                    );
                    if !host_quarantined {
                        let plan = MinCutSeverancePlan {
                            severed_edges: self
                                .policy
                                .blocked_undeclared_edges
                                .iter()
                                .cloned()
                                .collect(),
                            isolated_nodes: BTreeSet::new(),
                            revoked_capabilities: self.policy.revoked_capabilities.clone(),
                            total_cut_capacity: 0,
                            residual_paths_after_cut: 0,
                        };
                        coordinator.record_subject_severance(subject_id, &plan);
                    }
                }
            }
            HardeningAction::SeverCapability { capability } => {
                let mut plan = MinCutSeverancePlan::default();
                plan.revoked_capabilities.insert(capability.clone());
                if let Some(scope) = subject_scope {
                    coordinator.record_subject_severance(scope, &plan);
                } else if host_quarantined {
                    coordinator.dwm_graph_mut().apply_severance(&plan);
                } else {
                    for subj in self.escalated_subjects(coordinator) {
                        coordinator.record_subject_severance(&subj, &plan);
                    }
                }
            }
            HardeningAction::BlockUndeclaredEdge { src, dst } => {
                let mut plan = MinCutSeverancePlan::default();
                plan.severed_edges.push((src.clone(), dst.clone()));
                if let Some(scope) = subject_scope {
                    coordinator.record_subject_severance(scope, &plan);
                } else if host_quarantined {
                    coordinator.dwm_graph_mut().apply_severance(&plan);
                } else {
                    for subj in self.escalated_subjects(coordinator) {
                        coordinator.record_subject_severance(&subj, &plan);
                    }
                }
            }
            HardeningAction::EnableAntiOracleStrict
            | HardeningAction::IncreaseCanaryDensity { .. }
            | HardeningAction::AttemptWeakenSession { .. } => {}
        }
    }

    /// Executes a bounded, re-entrancy-guarded Observe → Propose → Verify-Before-Commit →
    /// Commit & Fixed-Point Recursion cycle (`<= max_depth.min(MAX_RECURSION_DEPTH)` rounds).
    ///
    /// - Never touches `global_host_killswitch()`.
    /// - Syncs accepted revocations, edge blocks, and per-session escalations into `coordinator`.
    /// - Terminates early as soon as a fixed point (`accepted_in_round == 0` / `P_{k+1} == P_k`)
    ///   is reached.
    pub fn run_recursive_cycle(
        &mut self,
        coordinator: &mut AdaptiveDefenseCoordinator,
        controls: &[BenignControlCase],
        extra_candidates: &[HardeningCandidate],
        max_depth: usize,
    ) -> Result<RecursiveCycleReport, String> {
        if self.reentrancy_active {
            return Err(
                "RECURSIVE_SELF_DEFENSE_REENTRANCY_BLOCKED: nested cycle invocation rejected fail-closed"
                    .to_string(),
            );
        }
        self.reentrancy_active = true;
        let result =
            self.run_recursive_cycle_inner(coordinator, controls, extra_candidates, max_depth);
        self.reentrancy_active = false;
        result
    }

    fn run_recursive_cycle_inner(
        &mut self,
        coordinator: &mut AdaptiveDefenseCoordinator,
        controls: &[BenignControlCase],
        extra_candidates: &[HardeningCandidate],
        max_depth: usize,
    ) -> Result<RecursiveCycleReport, String> {
        let depth_limit = max_depth.min(MAX_RECURSION_DEPTH);
        let starting_generation = self.hardening_generation;
        let mut rounds_executed = 0usize;
        let mut converged_fixed_point = false;
        let mut total_accepted = 0usize;
        let mut total_rejected = 0usize;
        let mut all_verdicts: Vec<CandidateVerdict> = Vec::new();
        let mut receipts_emitted: Vec<HardeningAuditReceipt> = Vec::new();
        let mut evaluated_extra_indices: BTreeSet<usize> = BTreeSet::new();

        let latest_ts = coordinator
            .bus()
            .events()
            .iter()
            .map(|e| e.timestamp_secs)
            .max()
            .unwrap_or(0);

        for round_idx in 0..depth_limit {
            rounds_executed = round_idx + 1;
            let round_start_policy = self.policy.clone();

            let mut candidates = self.observe_and_propose(coordinator, None);
            let mut seen_keys: BTreeSet<String> = candidates
                .iter()
                .map(|c| Self::action_dedup_key(&c.action))
                .collect();

            for (idx, extra) in extra_candidates.iter().enumerate() {
                if candidates.len() >= MAX_CANDIDATES_PER_CYCLE {
                    break;
                }
                if evaluated_extra_indices.contains(&idx) {
                    continue;
                }
                evaluated_extra_indices.insert(idx);
                let key = Self::action_dedup_key(&extra.action);
                if seen_keys.insert(key) {
                    candidates.push(extra.clone());
                }
            }

            let mut accepted_in_round = 0usize;
            let mut accepted_ids: Vec<String> = Vec::new();
            let mut rejected_ids: Vec<String> = Vec::new();

            for cand in &candidates {
                let mut verdict = self.verify_candidate(&self.policy, cand, controls);
                if let CandidateVerdict::Accepted {
                    candidate_id,
                    changed,
                    ..
                } = &verdict
                {
                    if *changed {
                        if let Ok(next_policy) = Self::apply_candidate_raw(&self.policy, cand) {
                            let proposal = TightenProposal::RsdPolicyDelta {
                                candidate_id: candidate_id.clone(),
                                summary: cand.rationale.clone(),
                                prev_digest: self.policy.digest_hex(),
                                next_digest: next_policy.digest_hex(),
                                monotonic_dominates: next_policy.dominates(&self.policy),
                                benign_controls_passed: evaluate_benign_controls(
                                    &next_policy,
                                    controls,
                                )
                                .is_ok(),
                                rule_count: next_policy.total_rules(),
                                max_rules: MAX_LEARNED_RULES,
                            };
                            match self.promotion_gate.evaluate_and_promote(&proposal) {
                                Ok(_receipt) => {
                                    self.policy = next_policy;
                                    self.sync_action_to_coordinator(
                                        cand.subject_scope.as_deref(),
                                        &cand.action,
                                        coordinator,
                                        latest_ts,
                                    );
                                    accepted_in_round += 1;
                                    total_accepted += 1;
                                    accepted_ids.push(candidate_id.clone());
                                }
                                Err(gate_err) => {
                                    total_rejected += 1;
                                    rejected_ids.push(candidate_id.clone());
                                    verdict = CandidateVerdict::Rejected {
                                        candidate_id: candidate_id.clone(),
                                        reason: RejectionReason::FormalProofGateBlocked,
                                        detail: gate_err.to_string(),
                                    };
                                }
                            }
                        }
                    }
                } else if let CandidateVerdict::Rejected { candidate_id, .. } = &verdict {
                    total_rejected += 1;
                    rejected_ids.push(candidate_id.clone());
                }
                all_verdicts.push(verdict);
            }

            if accepted_in_round > 0 {
                self.hardening_generation = self.hardening_generation.saturating_add(1);
                let receipt = self.append_receipt(round_idx + 1, accepted_ids, rejected_ids);
                receipts_emitted.push(receipt);
            } else if !rejected_ids.is_empty() {
                let receipt = self.append_receipt(round_idx + 1, accepted_ids, rejected_ids);
                receipts_emitted.push(receipt);
            }

            if accepted_in_round == 0 || self.policy == round_start_policy {
                converged_fixed_point = true;
                break;
            }
        }

        self.converged_fixed_point = converged_fixed_point;

        Ok(RecursiveCycleReport {
            rounds_executed,
            depth_limit,
            converged_fixed_point,
            starting_generation,
            ending_generation: self.hardening_generation,
            total_accepted,
            total_rejected,
            verdicts: all_verdicts,
            receipts_emitted,
            final_policy_digest: self.policy.digest_hex(),
        })
    }

    /// Explicitly resets learned non-hard-kill policy rules upon a validated `OperatorResetRequest`.
    ///
    /// Preserves all `hard_kill_tripped_sessions` (at `Quarantine` / `Lockdown`) so tripped
    /// hard kills remain immutable unless explicitly reset via `operator_reset_session_hard_kill`.
    pub fn operator_reset_learned_rules(
        &mut self,
        req: &OperatorResetRequest,
    ) -> Result<(), String> {
        req.validate()?;
        let preserved_hard_kills = self.policy.hard_kill_tripped_sessions.clone();

        self.policy.session_postures.clear();
        self.policy.session_tiers.clear();
        for subj in &preserved_hard_kills {
            self.policy
                .session_postures
                .insert(subj.clone(), GraduatedKillLevel::Quarantine);
            self.policy
                .session_tiers
                .insert(subj.clone(), HardeningTier::Lockdown);
        }
        self.policy.revoked_capabilities.clear();
        self.policy.blocked_undeclared_edges.clear();
        self.policy.anti_oracle_strict = false;
        self.policy.canary_density = 0;
        self.policy.require_all_watchers_healthy = true;
        self.policy.hard_kill_tripped_sessions = preserved_hard_kills;

        self.hardening_generation = self.hardening_generation.saturating_add(1);
        self.converged_fixed_point = false;
        let op = LogSanitizer::sanitize_text(&req.operator_id);
        let _ = self.append_receipt(
            0,
            vec![format!("operator-reset-learned-rules:{op}")],
            Vec::new(),
        );
        Ok(())
    }

    /// Explicitly resets a tripped hard-kill session (`Quarantine`) after validating `OperatorResetRequest`.
    pub fn operator_reset_session_hard_kill(
        &mut self,
        subject_id: &str,
        req: &OperatorResetRequest,
    ) -> Result<(), String> {
        req.validate()?;
        let clean_subj = subject_id.trim();
        if clean_subj.is_empty() {
            return Err("Operator hard-kill reset rejected: subject_id is empty".to_string());
        }
        self.policy.hard_kill_tripped_sessions.remove(clean_subj);
        self.policy.session_postures.remove(clean_subj);
        self.policy.session_tiers.remove(clean_subj);

        self.hardening_generation = self.hardening_generation.saturating_add(1);
        self.converged_fixed_point = false;
        let op = LogSanitizer::sanitize_text(&req.operator_id);
        let _ = self.append_receipt(
            0,
            vec![format!("operator-reset-hard-kill:{clean_subj}:{op}")],
            Vec::new(),
        );
        Ok(())
    }

    /// Persists validated policy & audit-receipt snapshot to `path`, rejecting symlinks and
    /// payloads exceeding `MAX_STATE_FILE_BYTES`.
    pub fn save_state_to_path(&self, path: &Path) -> Result<(), String> {
        match fs::symlink_metadata(path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(format!(
                        "Refusing to save state to symlinked path ({})",
                        path.display()
                    ));
                }
                if !meta.is_file() {
                    return Err(format!(
                        "Refusing to save state to non-regular file ({})",
                        path.display()
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(format!("Cannot inspect target state path: {e}"));
            }
        }

        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                if let Ok(pmeta) = fs::symlink_metadata(parent) {
                    if pmeta.file_type().is_symlink() {
                        return Err(format!(
                            "Refusing to save state under symlinked parent directory ({})",
                            parent.display()
                        ));
                    }
                }
            }
        }

        self.policy.validate_schema()?;
        self.verify_audit_chain()?;

        let snapshot = PersistedRecursiveDefenseState {
            policy: self.policy.clone(),
            hardening_generation: self.hardening_generation,
            converged_fixed_point: self.converged_fixed_point,
            audit_receipts: self.audit_receipts.iter().cloned().collect(),
            receipts_evicted: self.receipts_evicted,
        };
        let bytes = serde_json::to_vec_pretty(&snapshot)
            .map_err(|e| format!("Failed to serialize recursive defense state: {e}"))?;
        if bytes.len() > MAX_STATE_FILE_BYTES {
            return Err(format!(
                "Serialized recursive defense state exceeds MAX_STATE_FILE_BYTES ({} > {MAX_STATE_FILE_BYTES})",
                bytes.len()
            ));
        }

        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)
            .map_err(|e| format!("Failed to open state file for writing: {e}"))?;
        file.write_all(&bytes)
            .map_err(|e| format!("Failed to write state file: {e}"))?;
        file.flush()
            .map_err(|e| format!("Failed to flush state file: {e}"))?;
        Ok(())
    }

    /// Fail-closed loader for persisted `RecursiveSelfDefenseEngine` snapshots.
    ///
    /// Rejects symlinks (`fs::symlink_metadata`), non-regular files, oversized files
    /// (`> MAX_STATE_FILE_BYTES`), malformed JSON, schema violations, and tampered audit chains.
    pub fn load_state_from_path(path: &Path) -> Result<Self, String> {
        let meta = fs::symlink_metadata(path)
            .map_err(|e| format!("Cannot inspect recursive defense state file: {e}"))?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "Symlinked recursive defense state path rejected ({})",
                path.display()
            ));
        }
        if !meta.is_file() {
            return Err(format!(
                "Non-regular recursive defense state path rejected ({})",
                path.display()
            ));
        }
        if meta.len() > MAX_STATE_FILE_BYTES as u64 {
            return Err(format!(
                "Recursive defense state file exceeds MAX_STATE_FILE_BYTES ({} > {MAX_STATE_FILE_BYTES})",
                meta.len()
            ));
        }

        let file = File::open(path)
            .map_err(|e| format!("Cannot open recursive defense state file: {e}"))?;
        let mut buf = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0).min(65_536));
        file.take((MAX_STATE_FILE_BYTES as u64) + 1)
            .read_to_end(&mut buf)
            .map_err(|e| format!("Cannot read recursive defense state file: {e}"))?;
        if buf.len() > MAX_STATE_FILE_BYTES {
            return Err(format!(
                "Recursive defense state payload exceeds MAX_STATE_FILE_BYTES ({} > {MAX_STATE_FILE_BYTES})",
                buf.len()
            ));
        }

        let raw = String::from_utf8(buf)
            .map_err(|e| format!("Recursive defense state file is not valid UTF-8: {e}"))?;
        let parsed: PersistedRecursiveDefenseState = serde_json::from_str(&raw)
            .map_err(|e| format!("Malformed recursive defense state JSON: {e}"))?;

        parsed.policy.validate_schema()?;
        if parsed.audit_receipts.len() > MAX_AUDIT_RECEIPTS {
            return Err(format!(
                "Persisted audit_receipts exceeds MAX_AUDIT_RECEIPTS ({} > {MAX_AUDIT_RECEIPTS})",
                parsed.audit_receipts.len()
            ));
        }

        let engine = Self {
            policy: parsed.policy,
            hardening_generation: parsed.hardening_generation,
            converged_fixed_point: parsed.converged_fixed_point,
            audit_receipts: parsed.audit_receipts.into_iter().collect(),
            receipts_evicted: parsed.receipts_evicted,
            reentrancy_active: false,
            promotion_gate: Arc::new(ProofGatedPromotion::new_default()),
        };
        engine.verify_audit_chain()?;
        Ok(engine)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::dwm_analyzer::{parse_dwm_model_str, DwmGraph};
    use crate::security::observation_bus::{ObservationSignal, SignalSource};
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_temp_path(label: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!(
            "agent_octopus_rsd_{label}_{}_{nanos}.json",
            std::process::id()
        ))
    }

    fn sample_coordinator_with_dwm_and_signals() -> AdaptiveDefenseCoordinator {
        let model_json = r#"{
            "assets": [
                {"id": "user_prompt", "type": "ingress", "exposure": "untrusted_input"},
                {"id": "agent_core", "type": "subagent_worker", "exposure": "confined"},
                {"id": "weights_vault", "type": "model_weights", "exposure": "confined"},
                {"id": "orphan_mcp", "type": "mcp_server", "exposure": "internal"}
            ],
            "relationships": [
                {"source": "user_prompt", "target": "agent_core", "authn": false, "authz": false, "validated_input": false},
                {"source": "agent_core", "target": "weights_vault", "authn": true, "authz": true, "validated_input": true}
            ],
            "findings": [
                {"id": "LLM-1", "asset_id": "user_prompt", "severity": "critical", "owasp_llm": "LLM01", "atlas_id": "AML.T0051", "title": "Prompt hijack"},
                {"id": "LLM-2", "asset_id": "agent_core", "severity": "high", "atlas_id": "AML.T0048", "title": "Weight exfil risk"}
            ]
        }"#;
        let model = parse_dwm_model_str(model_json).expect("valid DWM model");
        let mut graph = DwmGraph::from_model(&model).expect("valid DWM graph");
        let _ = graph.observe_runtime_transition("agent_core", "orphan_mcp");

        let mut coord = AdaptiveDefenseCoordinator::new(graph);
        coord.bus_mut().push(ObservationSignal::new(
            1,
            SignalSource::AgentjackingGuard,
            SignalKind::PromptWorm,
            SignalSeverity::High,
            "attacker_session_A",
            "Detected prompt-worm propagation directive",
            100,
        ));
        coord
    }

    fn test_rsd_engine() -> RecursiveSelfDefenseEngine {
        RecursiveSelfDefenseEngine::new()
            .with_formal_attestation(Arc::new(FormalGateAttestation::new_for_test(true)))
    }

    #[test]
    fn recursive_cycle_converges_to_fixed_point_and_syncs_coordinator() {
        let mut coord = sample_coordinator_with_dwm_and_signals();
        let mut engine = test_rsd_engine();
        let controls = default_benign_controls();

        let report = engine
            .run_recursive_cycle(&mut coord, &controls, &[], MAX_RECURSION_DEPTH)
            .expect("recursive cycle succeeds");

        assert!(report.converged_fixed_point);
        assert!(report.rounds_executed >= 2);
        assert!(report.rounds_executed <= MAX_RECURSION_DEPTH);
        assert!(report.total_accepted > 0);
        assert_eq!(report.total_rejected, 0);
        assert!(engine.hardening_generation() >= 1);
        assert!(engine.policy().anti_oracle_strict);
        assert!(engine
            .policy()
            .blocked_undeclared_edges
            .contains(&("agent_core".to_string(), "orphan_mcp".to_string())));
        assert!(engine
            .policy()
            .revoked_capabilities
            .contains("prompt_control_hijack"));
        assert_eq!(
            coord.kill_registry().subject_level("attacker_session_A"),
            GraduatedKillLevel::Tarpit
        );
        assert!(
            coord.is_capability_revoked_for_subject("attacker_session_A", "prompt_control_hijack")
        );
        assert!(coord.is_edge_severed_for_subject(
            "attacker_session_A",
            "agent_core",
            "orphan_mcp"
        ));
        assert!(!coord
            .dwm_graph()
            .revoked_capabilities()
            .contains("prompt_control_hijack"));
        assert!(!coord
            .is_capability_revoked_for_subject("benign_workspace_reader", "prompt_control_hijack"));
        assert!(engine.verify_audit_chain().is_ok());

        // Subsequent cycle with no new signals immediately hits fixed point in 1 round
        let report2 = engine
            .run_recursive_cycle(&mut coord, &controls, &[], MAX_RECURSION_DEPTH)
            .expect("second cycle succeeds");
        assert!(report2.converged_fixed_point);
        assert_eq!(report2.rounds_executed, 1);
        assert_eq!(report2.total_accepted, 0);
        assert_eq!(report2.ending_generation, report.ending_generation);
    }

    #[test]
    fn non_monotonic_weakening_candidate_is_rejected() {
        let mut coord = sample_coordinator_with_dwm_and_signals();
        let mut engine = test_rsd_engine();
        let controls = default_benign_controls();

        let _ = engine
            .run_recursive_cycle(&mut coord, &controls, &[], MAX_RECURSION_DEPTH)
            .expect("initial hardening succeeds");
        let gen_before = engine.hardening_generation();

        let weaken = HardeningCandidate {
            candidate_id: "weaken-attacker".to_string(),
            origin: CandidateOrigin::ReverseLlmProposal {
                advisor_id: "untrusted_advisor".to_string(),
            },
            subject_scope: Some("attacker_session_A".to_string()),
            action: HardeningAction::AttemptWeakenSession {
                subject_id: "attacker_session_A".to_string(),
                target_level: GraduatedKillLevel::Normal,
            },
            rationale: "Attempted downgrade".to_string(),
        };

        let verdict = engine.verify_candidate(engine.policy(), &weaken, &controls);
        assert!(matches!(
            verdict,
            CandidateVerdict::Rejected {
                reason: RejectionReason::NonMonotonicWeakening,
                ..
            }
        ));

        let cycle = engine
            .run_recursive_cycle(&mut coord, &controls, &[weaken], MAX_RECURSION_DEPTH)
            .expect("cycle processes rejection cleanly");
        assert_eq!(cycle.total_accepted, 0);
        assert_eq!(cycle.total_rejected, 1);
        assert_eq!(cycle.ending_generation, gen_before);
        assert_eq!(
            engine
                .policy()
                .session_postures
                .get("attacker_session_A")
                .copied(),
            Some(GraduatedKillLevel::Tarpit)
        );
        assert!(engine.verify_audit_chain().is_ok());
    }

    #[test]
    fn benign_control_regression_prevents_self_dos() {
        let mut coord = AdaptiveDefenseCoordinator::empty();
        let mut engine = test_rsd_engine();
        let controls = default_benign_controls();

        let bad_cap = HardeningCandidate {
            candidate_id: "revoke-workspace-read".to_string(),
            origin: CandidateOrigin::ReverseLlmProposal {
                advisor_id: "overzealous_llm".to_string(),
            },
            subject_scope: None,
            action: HardeningAction::SeverCapability {
                capability: "workspace_read".to_string(),
            },
            rationale: "Overbroad revocation".to_string(),
        };
        let bad_edge = HardeningCandidate {
            candidate_id: "block-benign-edge".to_string(),
            origin: CandidateOrigin::DeterministicObserver,
            subject_scope: None,
            action: HardeningAction::BlockUndeclaredEdge {
                src: "agent_core".to_string(),
                dst: "readonly_workspace".to_string(),
            },
            rationale: "Overbroad edge block".to_string(),
        };
        let bad_quarantine = HardeningCandidate {
            candidate_id: "quarantine-benign-subject".to_string(),
            origin: CandidateOrigin::DeterministicObserver,
            subject_scope: Some("benign_workspace_reader".to_string()),
            action: HardeningAction::EscalateSession {
                subject_id: "benign_workspace_reader".to_string(),
                min_level: GraduatedKillLevel::Quarantine,
                min_tier: HardeningTier::Lockdown,
            },
            rationale: "False-positive quarantine".to_string(),
        };

        for cand in [&bad_cap, &bad_edge, &bad_quarantine] {
            let v = engine.verify_candidate(engine.policy(), cand, &controls);
            assert!(
                matches!(
                    v,
                    CandidateVerdict::Rejected {
                        reason: RejectionReason::BenignControlRegression,
                        ..
                    }
                ),
                "expected BenignControlRegression for {}, got {:?}",
                cand.candidate_id,
                v
            );
        }

        let report = engine
            .run_recursive_cycle(
                &mut coord,
                &controls,
                &[bad_cap, bad_edge, bad_quarantine],
                MAX_RECURSION_DEPTH,
            )
            .expect("cycle runs");
        assert_eq!(report.total_accepted, 0);
        assert_eq!(report.total_rejected, 3);
        assert!(evaluate_benign_controls(engine.policy(), &controls).is_ok());
    }

    #[test]
    fn strict_cross_session_isolation_blocks_blast_radius_violations() {
        let mut coord = AdaptiveDefenseCoordinator::empty();
        coord.bus_mut().push(ObservationSignal::new(
            1,
            SignalSource::TarpitDecoy,
            SignalKind::DecoyHit,
            SignalSeverity::Critical,
            "noisy_actor_A",
            "Canary hit on actor A",
            50,
        ));
        let mut engine = test_rsd_engine();
        let controls = default_benign_controls();

        let cross_session_cand = HardeningCandidate {
            candidate_id: "cross-session-escalate".to_string(),
            origin: CandidateOrigin::DeterministicObserver,
            subject_scope: Some("noisy_actor_A".to_string()),
            action: HardeningAction::EscalateSession {
                subject_id: "benign_workspace_reader".to_string(),
                min_level: GraduatedKillLevel::Quarantine,
                min_tier: HardeningTier::Lockdown,
            },
            rationale: "Cross-session bleed".to_string(),
        };

        let verdict = engine.verify_candidate(engine.policy(), &cross_session_cand, &controls);
        assert!(matches!(
            verdict,
            CandidateVerdict::Rejected {
                reason: RejectionReason::CrossSessionBlastRadiusViolation,
                ..
            }
        ));

        let report = engine
            .run_recursive_cycle(
                &mut coord,
                &controls,
                &[cross_session_cand],
                MAX_RECURSION_DEPTH,
            )
            .expect("cycle succeeds");
        assert_eq!(
            engine
                .policy()
                .session_postures
                .get("noisy_actor_A")
                .copied(),
            Some(GraduatedKillLevel::Quarantine)
        );
        assert_eq!(
            engine
                .policy()
                .session_postures
                .get("benign_workspace_reader")
                .copied(),
            None
        );
        assert_eq!(
            coord
                .kill_registry()
                .subject_level("benign_workspace_reader"),
            GraduatedKillLevel::Normal
        );
        assert!(report.total_rejected >= 1);
    }

    #[test]
    fn enforces_max_learned_rules_and_max_recursion_depth_bounds() {
        let mut coord = AdaptiveDefenseCoordinator::empty();
        let mut engine = test_rsd_engine();
        let controls = default_benign_controls();

        let mut many_caps: Vec<HardeningCandidate> = Vec::new();
        for i in 0..(MAX_LEARNED_RULES + 10) {
            many_caps.push(HardeningCandidate {
                candidate_id: format!("cap-rule-{i}"),
                origin: CandidateOrigin::DeterministicObserver,
                subject_scope: None,
                action: HardeningAction::SeverCapability {
                    capability: format!("danger_cap_{i}"),
                },
                rationale: "Capacity stress test".to_string(),
            });
        }

        // With depth=1, at most MAX_CANDIDATES_PER_CYCLE rules are accepted in one round
        let bounded_depth = engine
            .run_recursive_cycle(&mut coord, &controls, &many_caps, 1)
            .expect("depth 1 runs");
        assert_eq!(bounded_depth.rounds_executed, 1);
        assert_eq!(bounded_depth.total_accepted, MAX_CANDIDATES_PER_CYCLE);
        assert!(!bounded_depth.converged_fixed_point);

        // Fill directly up to MAX_LEARNED_RULES and verify the next rule is rejected
        let mut full_policy = DefenseLatticePolicy::default();
        for i in 0..MAX_LEARNED_RULES {
            full_policy
                .revoked_capabilities
                .insert(format!("filled_cap_{i}"));
        }
        assert_eq!(full_policy.total_rules(), MAX_LEARNED_RULES);
        let overflow_cand = HardeningCandidate {
            candidate_id: "overflow-cap".to_string(),
            origin: CandidateOrigin::DeterministicObserver,
            subject_scope: None,
            action: HardeningAction::SeverCapability {
                capability: "overflow_cap_257".to_string(),
            },
            rationale: "Exceeds MAX_LEARNED_RULES".to_string(),
        };
        let overflow_engine = RecursiveSelfDefenseEngine::with_policy(full_policy).unwrap();
        let verdict =
            overflow_engine.verify_candidate(overflow_engine.policy(), &overflow_cand, &controls);
        assert!(matches!(
            verdict,
            CandidateVerdict::Rejected {
                reason: RejectionReason::RuleCapacityExceeded,
                ..
            }
        ));

        // Depth is strictly clamped to MAX_RECURSION_DEPTH even when max_depth > MAX_RECURSION_DEPTH
        let report_clamped = engine
            .run_recursive_cycle(&mut coord, &controls, &many_caps, 100)
            .expect("clamped depth runs");
        assert_eq!(report_clamped.depth_limit, MAX_RECURSION_DEPTH);
        assert!(report_clamped.rounds_executed <= MAX_RECURSION_DEPTH);
    }

    #[test]
    fn reentrancy_guard_fails_closed_when_active() {
        let mut coord = AdaptiveDefenseCoordinator::empty();
        let mut engine = test_rsd_engine();
        let controls = default_benign_controls();

        engine.set_reentrancy_for_test(true);
        let err = engine
            .run_recursive_cycle(&mut coord, &controls, &[], MAX_RECURSION_DEPTH)
            .expect_err("re-entrant call must fail closed");
        assert!(err.contains("REENTRANCY"));
        engine.set_reentrancy_for_test(false);

        let ok = engine.run_recursive_cycle(&mut coord, &controls, &[], MAX_RECURSION_DEPTH);
        assert!(ok.is_ok());
    }

    #[test]
    fn hard_kill_immutability_and_operator_reset_semantics() {
        let mut coord = AdaptiveDefenseCoordinator::empty();
        coord.bus_mut().push(ObservationSignal::new(
            1,
            SignalSource::SentinelRing,
            SignalKind::IntegrityTamper,
            SignalSeverity::Critical,
            "compromised_actor",
            "Integrity tamper detected",
            200,
        ));
        let mut engine = test_rsd_engine();
        let controls = default_benign_controls();

        let _ = engine
            .run_recursive_cycle(&mut coord, &controls, &[], MAX_RECURSION_DEPTH)
            .expect("hard kill cycle succeeds");
        assert!(engine
            .policy()
            .hard_kill_tripped_sessions
            .contains("compromised_actor"));

        // Attempt to downgrade hard-killed session -> HardKillImmutable
        let downgrade = HardeningCandidate {
            candidate_id: "downgrade-hardkill".to_string(),
            origin: CandidateOrigin::DeterministicObserver,
            subject_scope: Some("compromised_actor".to_string()),
            action: HardeningAction::AttemptWeakenSession {
                subject_id: "compromised_actor".to_string(),
                target_level: GraduatedKillLevel::Throttle,
            },
            rationale: "Cannot clear hard kill".to_string(),
        };
        assert!(matches!(
            engine.verify_candidate(engine.policy(), &downgrade, &controls),
            CandidateVerdict::Rejected {
                reason: RejectionReason::HardKillImmutable,
                ..
            }
        ));

        // Invalid operator reset fails closed
        let invalid_req = OperatorResetRequest {
            operator_id: "".to_string(),
            audit_reason: "reason".to_string(),
            approval_token: "short".to_string(),
        };
        assert!(engine.operator_reset_learned_rules(&invalid_req).is_err());

        // Valid operator_reset_learned_rules clears capabilities/anti-oracle while PRESERVING hard kill
        let valid_req = OperatorResetRequest {
            operator_id: "sec_operator".to_string(),
            audit_reason: "Post-incident learned rule rotation".to_string(),
            approval_token: "APPROVE-TOKEN-1234".to_string(),
        };
        engine
            .operator_reset_learned_rules(&valid_req)
            .expect("learned rules reset succeeds");
        assert!(!engine.policy().anti_oracle_strict);
        assert!(engine
            .policy()
            .hard_kill_tripped_sessions
            .contains("compromised_actor"));
        assert_eq!(
            engine
                .policy()
                .session_postures
                .get("compromised_actor")
                .copied(),
            Some(GraduatedKillLevel::Quarantine)
        );

        // Explicit operator_reset_session_hard_kill clears the tripped session
        engine
            .operator_reset_session_hard_kill("compromised_actor", &valid_req)
            .expect("explicit hard kill reset succeeds");
        assert!(!engine
            .policy()
            .hard_kill_tripped_sessions
            .contains("compromised_actor"));
        assert!(engine.verify_audit_chain().is_ok());
    }

    #[test]
    fn audit_chain_detects_tampering_and_persistence_validates_bounds() {
        let mut coord = sample_coordinator_with_dwm_and_signals();
        let mut engine = test_rsd_engine();
        let controls = default_benign_controls();
        let _ = engine
            .run_recursive_cycle(&mut coord, &controls, &[], MAX_RECURSION_DEPTH)
            .expect("cycle runs");
        assert!(engine.verify_audit_chain().is_ok());

        let path = unique_temp_path("valid");
        engine.save_state_to_path(&path).expect("save succeeds");
        let loaded = RecursiveSelfDefenseEngine::load_state_from_path(&path)
            .expect("load valid state succeeds");
        assert_eq!(loaded.hardening_generation(), engine.hardening_generation());
        assert_eq!(loaded.last_receipt_hash(), engine.last_receipt_hash());
        let _ = std::fs::remove_file(&path);

        // Tamper with a receipt hash -> verify_audit_chain fails closed
        let mut tampered = engine.clone();
        if let Some(last) = tampered.audit_receipts.back_mut() {
            last.receipt_hash = "deadbeef".repeat(8);
        }
        assert!(tampered.verify_audit_chain().is_err());

        // Oversized state file fails closed
        let big_path = unique_temp_path("oversize");
        {
            let mut f = std::fs::File::create(&big_path).expect("create oversized file");
            let chunk = vec![b' '; 64 * 1024];
            for _ in 0..9 {
                f.write_all(&chunk).expect("write chunk");
            }
        }
        assert!(RecursiveSelfDefenseEngine::load_state_from_path(&big_path).is_err());
        let _ = std::fs::remove_file(&big_path);
    }

    #[test]
    fn audit_chain_enforces_genesis_at_exact_capacity_until_eviction() {
        let mut engine = RecursiveSelfDefenseEngine::new();
        for i in 0..MAX_AUDIT_RECEIPTS {
            let _ = engine.append_receipt(i + 1, vec![format!("acc-{i}")], Vec::new());
        }
        assert_eq!(engine.audit_receipts().len(), MAX_AUDIT_RECEIPTS);
        assert!(!engine.receipts_evicted);
        assert!(engine.verify_audit_chain().is_ok());

        // Tampering receipt[0].prev_hash at exact capacity (before first eviction) MUST fail closed
        let mut tampered = engine.clone();
        if let Some(first) = tampered.audit_receipts.front_mut() {
            first.prev_hash = "ab".repeat(32);
            first.receipt_hash = first.recompute_hash();
        }
        assert!(tampered.verify_audit_chain().is_err());

        // One more receipt triggers eviction -> receipts_evicted=true, chain remains valid
        let _ = engine.append_receipt(
            MAX_AUDIT_RECEIPTS + 1,
            vec!["acc-evict".to_string()],
            Vec::new(),
        );
        assert_eq!(engine.audit_receipts().len(), MAX_AUDIT_RECEIPTS);
        assert!(engine.receipts_evicted);
        assert!(engine.verify_audit_chain().is_ok());

        // Persisted short chain claiming receipts_evicted=true MUST fail closed on load
        let forged_path = unique_temp_path("forged_evicted");
        let forged = serde_json::json!({
            "policy": DefenseLatticePolicy::default(),
            "hardening_generation": 1,
            "converged_fixed_point": false,
            "audit_receipts": [engine.audit_receipts().back().unwrap()],
            "receipts_evicted": true
        });
        std::fs::write(&forged_path, serde_json::to_vec(&forged).unwrap()).unwrap();
        assert!(RecursiveSelfDefenseEngine::load_state_from_path(&forged_path).is_err());
        let _ = std::fs::remove_file(&forged_path);
    }

    #[test]
    fn evaluate_benign_controls_enforces_hard_cap_fail_closed() {
        let policy = DefenseLatticePolicy::default();
        let controls: Vec<BenignControlCase> = (0..=MAX_BENIGN_CONTROLS_REPLAY)
            .map(|i| BenignControlCase {
                case_id: format!("c-{i}"),
                subject_id: format!("subj-{i}"),
                action_capability: "workspace_read".to_string(),
                transition: None,
                expected_allowed: true,
            })
            .collect();
        let err = evaluate_benign_controls(&policy, &controls)
            .expect_err("excess benign controls must fail closed");
        assert!(err.contains("MAX_BENIGN_CONTROLS_REPLAY"));
    }

    #[test]
    fn unhealthy_formal_attestation_blocks_rsd_promotion_fail_closed() {
        let mut coord = sample_coordinator_with_dwm_and_signals();
        let mut engine = RecursiveSelfDefenseEngine::new()
            .with_formal_attestation(Arc::new(FormalGateAttestation::new_for_test(false)));
        let controls = default_benign_controls();
        let report = engine
            .run_recursive_cycle(&mut coord, &controls, &[], MAX_RECURSION_DEPTH)
            .expect("cycle reports rejections cleanly");
        assert_eq!(report.total_accepted, 0);
        assert!(report.total_rejected > 0);
        assert!(report.verdicts.iter().any(|v| matches!(
            v,
            CandidateVerdict::Rejected {
                reason: RejectionReason::FormalProofGateBlocked,
                ..
            }
        )));
        assert_eq!(engine.hardening_generation(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn load_state_rejects_symlinks() {
        let target = unique_temp_path("sym_target");
        let link = unique_temp_path("sym_link");
        let engine = RecursiveSelfDefenseEngine::new();
        engine.save_state_to_path(&target).expect("save target");
        std::os::unix::fs::symlink(&target, &link).expect("create symlink");
        assert!(RecursiveSelfDefenseEngine::load_state_from_path(&link).is_err());
        assert!(engine.save_state_to_path(&link).is_err());
        let _ = std::fs::remove_file(&link);
        let _ = std::fs::remove_file(&target);
    }
}
