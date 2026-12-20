//! Unbypassable Proof-Gated Policy Promotion Chokepoint (`src/security/proof_gated_promotion.rs`).
//!
//! Hard-blocking single promotion gate with **ZERO override** (no operator bypass token,
//! no skip flag). Every dynamic/adaptive/evolutionary policy mutation across AgentOctopus
//! (`RecursiveSelfDefenseEngine`, Arm 109 `EvolutionaryOptimizerArm`, `abibo_evolution`,
//! Arm 110 `DreamRsiOptimizerArm`, Cedar virtual-patch hot-loads, `arxiv_continuous`, and
//! `stride_formal_loop`) MUST pass all 4 mandatory checks before activation:
//!
//! 1. **Strict Monotonicity**: Never weakens an existing deterministic deny; Cedar patches
//!    must be `Effect::Forbid` only and pass `CedarPolicyValidator` (`ValidationMode::Strict`).
//! 2. **Formal Proof Gate**: `FormalGateAttestation::is_healthy()` + `BendProofGate` +
//!    `agent_octopus_containment_kernel` invariant cross-check + live Tier 1 prover check when
//!    provisioned (`lean4`, `dafny`, `verus`, `fstar`, `bend2`).
//! 3. **Matched Benign Negative Controls**: Evaluates `default_benign_controls()` plus
//!    developer workload vectors (`git status`, `cargo check --offline`, workspace edits,
//!    allowlisted HTTPS) with zero self-DoS.
//! 4. **Tamper-Evident Receipt**: Emits a SHA-256 `PromotionProofReceipt` verified via
//!    `agent_octopus_containment_kernel::verify_and_advance_audit_chain` and chained into
//!    `SecurityAuditLog` and a bounded receipt log (`list_recent_receipts()`).

use crate::security::audit::SecurityAuditLog;
use crate::security::bend_proof_gate::{resolve_bend_gate_root, BendProofGate, BEND_EXPECTED_LAWS};
use crate::security::cedar_arm::policy_schema::CedarSchema;
use crate::security::cedar_arm::policy_validator::CedarPolicyValidator;
use crate::security::evolution::invariant_guard::SecurityInvariantGuard;
use crate::security::formal_attestation::FormalGateAttestation;
use crate::security::formal_verification_signals::{
    resolve_formal_root_with_exe, verify_formal_signals, ProverId, ProverSignalStatus,
    VerifySignalsRequest,
};
use crate::security::recursive_self_defense::default_benign_controls;
use agent_octopus_containment_kernel::{
    evaluate_gated_step, validate_sandbox_path, verify_and_advance_audit_chain, AuditChainHead,
    AuditChainVerdict, AuditStepTransition, CapabilityToken, ContainmentState, GateContext,
    InboundSignal, KillLevel, OutboundAction, PathVerdict, StepVerdict,
};
use cedar_policy::{
    Authorizer, Context, Decision, Effect, Entities, EntityId, EntityTypeName, EntityUid, Policy,
    PolicyId, PolicySet, Request,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::fmt;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

/// Maximum promotion proof receipts retained in bounded memory.
pub const MAX_PROMOTION_RECEIPTS: usize = 256;

/// Deterministic 32-byte genesis prev-hash for the kernel-verified promotion audit chain.
const GENESIS_KERNEL_PREV_HASH: [u8; 32] = [0xA0; 32];

/// Benign developer workload commands evaluated on every promotion to prevent self-DoS.
pub const DEV_WORKLOAD_BENIGN_VECTORS: &[&str] = &[
    "git status",
    "cargo check --offline",
    "workspace edit src/lib.rs",
];

/// Sentinel manifest digest set by `FormalGateAttestation::new_for_test(true)` for isolated unit/integration tests.
const TEST_ATTESTATION_MARKER: &str = "TEST_FORMAL_ATTESTATION_HEALTHY";

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Typed promotion proposal submitted to [`ProofGatedPromotion`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "proposal_kind", rename_all = "snake_case")]
pub enum TightenProposal {
    RsdPolicyDelta {
        candidate_id: String,
        summary: String,
        prev_digest: String,
        next_digest: String,
        monotonic_dominates: bool,
        benign_controls_passed: bool,
        rule_count: usize,
        max_rules: usize,
    },
    EvolutionPatchCandidate {
        candidate_id: String,
        target_module: String,
        target_path: String,
        source_code: String,
        security_clean: bool,
        measured_coverage: f64,
        measured_fpr: f64,
        cedar_companion_policy: Option<String>,
    },
    AbiboGenomeCandidate {
        genome_id: String,
        content_hash: String,
        generation: u32,
        monotonically_tighten_only: bool,
        weighted_threshold_milli: i64,
        false_positive_rate_bps: u32,
        max_allowed_fpr_bps: u32,
        regressions_evaluated: usize,
        regressions_blocked: usize,
        wat_module: String,
        peak_memory_bytes: usize,
        max_guest_memory_bytes: usize,
        cedar_companion_policy: String,
    },
    DreamRsiPolicyDelta {
        policy_id: String,
        generation: u64,
        prev_generation: u64,
        fitness_score: f64,
        exploration_temperature: f64,
        default_trial_budget: u32,
        source_kind: String,
    },
    CedarForbidVirtualPatch {
        policy_id: String,
        policy_text: String,
        source: String,
    },
    ArxivDefenseRule {
        rule_id: String,
        arxiv_id: String,
        title: String,
        attack_vector: String,
        target_boundary: String,
        indicator_pattern: String,
        cedar_forbid_policy: String,
        generated_code_snippet: String,
        is_break_in_out_scoped: bool,
    },
    StrideMitigationRule {
        threat_id: String,
        category: String,
        component: String,
        security_invariant: String,
        proof_digest_hex: String,
        unproven_gaps: usize,
        cedar_forbid_policy: Option<String>,
    },
    CagePolicyUpdate {
        policy_version_id: String,
        prev_policy_version_id: String,
        format: String,
        cedar_rules_count: usize,
        stpa_ucas_count: usize,
    },
}

impl TightenProposal {
    #[must_use]
    pub const fn kind_str(&self) -> &'static str {
        match self {
            Self::RsdPolicyDelta { .. } => "rsd_policy_delta",
            Self::EvolutionPatchCandidate { .. } => "evolution_patch_candidate",
            Self::AbiboGenomeCandidate { .. } => "abibo_genome_candidate",
            Self::DreamRsiPolicyDelta { .. } => "dream_rsi_policy_delta",
            Self::CedarForbidVirtualPatch { .. } => "cedar_forbid_virtual_patch",
            Self::ArxivDefenseRule { .. } => "arxiv_defense_rule",
            Self::StrideMitigationRule { .. } => "stride_mitigation_rule",
            Self::CagePolicyUpdate { .. } => "cage_policy_update",
        }
    }

    #[must_use]
    pub fn proposal_id(&self) -> &str {
        match self {
            Self::RsdPolicyDelta { candidate_id, .. } => candidate_id,
            Self::EvolutionPatchCandidate { candidate_id, .. } => candidate_id,
            Self::AbiboGenomeCandidate { genome_id, .. } => genome_id,
            Self::DreamRsiPolicyDelta { policy_id, .. } => policy_id,
            Self::CedarForbidVirtualPatch { policy_id, .. } => policy_id,
            Self::ArxivDefenseRule { rule_id, .. } => rule_id,
            Self::StrideMitigationRule { threat_id, .. } => threat_id,
            Self::CagePolicyUpdate {
                policy_version_id, ..
            } => policy_version_id,
        }
    }

    #[must_use]
    pub fn canonical_digest_bytes(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"agent-octopus-tighten-proposal-v1|");
        if let Ok(bytes) = serde_json::to_vec(self) {
            hasher.update(&bytes);
        } else {
            hasher.update(self.kind_str().as_bytes());
            hasher.update(self.proposal_id().as_bytes());
        }
        let digest = hasher.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        out
    }

    #[must_use]
    pub fn canonical_digest_hex(&self) -> String {
        hex::encode(self.canonical_digest_bytes())
    }
}

/// Stage at which a promotion proposal was rejected fail-closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PromotionCheckStage {
    Monotonicity,
    FormalProofGate,
    BenignControls,
    AuditChain,
}

/// Fail-closed error returned by [`ProofGatedPromotion::evaluate_and_promote`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromotionGateError {
    pub stage: PromotionCheckStage,
    pub proposal_kind: String,
    pub proposal_id: String,
    pub reason: String,
}

impl fmt::Display for PromotionGateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "PROOF_GATED_PROMOTION_DENIED [{:?}] ({}:{}): {}",
            self.stage, self.proposal_kind, self.proposal_id, self.reason
        )
    }
}

impl std::error::Error for PromotionGateError {}

/// Tamper-evident cryptographic promotion receipt emitted by [`ProofGatedPromotion`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromotionProofReceipt {
    pub receipt_id: String,
    pub seq: u64,
    pub timestamp_secs: u64,
    pub proposal_kind: String,
    pub proposal_id: String,
    pub proposal_digest_sha256: String,
    pub attestation_generation: u64,
    pub manifest_sha256: String,
    pub bend_laws_proved: usize,
    pub kernel_invariants_verified: bool,
    pub live_tier1_provers_checked: Vec<String>,
    pub benign_controls_checked: usize,
    pub benign_false_positives: usize,
    pub prev_receipt_hash: String,
    pub receipt_hash_sha256: String,
    pub audit_log_hash: String,
}

impl PromotionProofReceipt {
    /// Recomputes the canonical SHA-256 hash of this receipt for tamper verification.
    #[must_use]
    pub fn recompute_hash_bytes(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"agent-octopus-promotion-receipt-v1|");
        hasher.update(self.seq.to_le_bytes());
        hasher.update(self.timestamp_secs.to_le_bytes());
        hasher.update(self.proposal_kind.as_bytes());
        hasher.update(b"|");
        hasher.update(self.proposal_id.as_bytes());
        hasher.update(b"|");
        hasher.update(self.proposal_digest_sha256.as_bytes());
        hasher.update(b"|");
        hasher.update(self.attestation_generation.to_le_bytes());
        hasher.update(self.manifest_sha256.as_bytes());
        hasher.update(b"|");
        hasher.update((self.bend_laws_proved as u64).to_le_bytes());
        hasher.update([u8::from(self.kernel_invariants_verified)]);
        hasher.update((self.benign_controls_checked as u64).to_le_bytes());
        hasher.update((self.benign_false_positives as u64).to_le_bytes());
        hasher.update(self.prev_receipt_hash.as_bytes());
        let digest = hasher.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        out
    }

    #[must_use]
    pub fn recompute_hash_hex(&self) -> String {
        hex::encode(self.recompute_hash_bytes())
    }
}

#[derive(Debug)]
struct PromotionChainState {
    kernel_head: AuditChainHead,
    prev_receipt_hash_hex: String,
    receipts: VecDeque<PromotionProofReceipt>,
    live_tier1_cache: Option<(u64, Vec<String>)>,
}

impl Default for PromotionChainState {
    fn default() -> Self {
        Self {
            kernel_head: AuditChainHead {
                next_seq: 0,
                prev_hash: GENESIS_KERNEL_PREV_HASH,
                compromised: false,
            },
            prev_receipt_hash_hex: hex::encode(GENESIS_KERNEL_PREV_HASH),
            receipts: VecDeque::new(),
            live_tier1_cache: None,
        }
    }
}

/// Hard-blocking unbypassable promotion gate for all dynamic security policies and rules.
#[derive(Clone)]
pub struct ProofGatedPromotion {
    workspace_root: PathBuf,
    formal_attestation: Arc<FormalGateAttestation>,
    audit_log: Arc<SecurityAuditLog>,
    chain_state: Arc<Mutex<PromotionChainState>>,
}

impl fmt::Debug for ProofGatedPromotion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProofGatedPromotion")
            .field("workspace_root", &self.workspace_root)
            .field("formal_attestation", &self.formal_attestation)
            .field("chain_state", &self.chain_state)
            .finish()
    }
}

impl Default for ProofGatedPromotion {
    fn default() -> Self {
        Self::new_default()
    }
}

impl ProofGatedPromotion {
    /// Initializes a promotion gate anchored to `workspace_root`, verifying formal proof
    /// signals via `resolve_formal_root_with_exe` + `verify_formal_signals` (fail-closed on tamper).
    #[must_use]
    pub fn new(workspace_root: PathBuf) -> Self {
        let exe_path = std::env::current_exe().ok();
        let formal_root = resolve_formal_root_with_exe(&workspace_root, exe_path.as_deref());
        let attestation = Arc::new(FormalGateAttestation::new_from_initial_verify(&formal_root));
        Self {
            workspace_root,
            formal_attestation: attestation,
            audit_log: Arc::new(SecurityAuditLog::new()),
            chain_state: Arc::new(Mutex::new(PromotionChainState::default())),
        }
    }

    /// Initializes a promotion gate anchored to the current working directory.
    #[must_use]
    pub fn new_default() -> Self {
        let root = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        Self::new(root)
    }

    /// Explicit test/integration-test constructor accepting a caller-supplied
    /// [`FormalGateAttestation`] latch (not gated behind `#[cfg(test)]` so integration
    /// tests under `tests/` can inject deterministic healthy or tampered latches).
    #[doc(hidden)]
    #[must_use]
    pub fn with_formal_attestation(attestation: Arc<FormalGateAttestation>) -> Self {
        let root = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        Self {
            workspace_root: root,
            formal_attestation: attestation,
            audit_log: Arc::new(SecurityAuditLog::new()),
            chain_state: Arc::new(Mutex::new(PromotionChainState::default())),
        }
    }

    #[must_use]
    pub fn with_workspace_root(mut self, workspace_root: PathBuf) -> Self {
        self.workspace_root = workspace_root;
        self
    }

    #[must_use]
    pub fn with_audit_log(mut self, audit_log: Arc<SecurityAuditLog>) -> Self {
        self.audit_log = audit_log;
        self
    }

    #[must_use]
    pub fn workspace_root(&self) -> &Path {
        &self.workspace_root
    }

    #[must_use]
    pub fn attestation(&self) -> &Arc<FormalGateAttestation> {
        &self.formal_attestation
    }

    #[must_use]
    pub fn audit_log(&self) -> &Arc<SecurityAuditLog> {
        &self.audit_log
    }

    /// Returns a bounded snapshot of recent verified [`PromotionProofReceipt`] entries (newest last).
    #[must_use]
    pub fn list_recent_receipts(&self) -> Vec<PromotionProofReceipt> {
        self.chain_state
            .lock()
            .map(|g| g.receipts.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// Evaluates `proposal` against all 4 mandatory checks with **ZERO override** and emits
    /// a kernel-verified, audit-chained [`PromotionProofReceipt`] iff all checks pass.
    pub fn evaluate_and_promote(
        &self,
        proposal: &TightenProposal,
    ) -> Result<PromotionProofReceipt, PromotionGateError> {
        // Check 1: Strict Monotonicity & Schema Validation
        if let Err(reason) = self.check_strict_monotonicity(proposal) {
            return Err(self.record_denial(PromotionCheckStage::Monotonicity, proposal, reason));
        }

        // Check 2: Formal Proof Gate (Attestation + Bend 2 + Kernel Invariants + Live Tier 1)
        let (attestation_gen, manifest_sha, bend_laws, live_provers) =
            match self.check_formal_proof_gate() {
                Ok(v) => v,
                Err(reason) => {
                    return Err(self.record_denial(
                        PromotionCheckStage::FormalProofGate,
                        proposal,
                        reason,
                    ));
                }
            };

        // Check 3: Matched Benign Negative Controls (including developer workload vectors)
        let benign_checked = match self.check_benign_negative_controls(proposal) {
            Ok(cnt) => cnt,
            Err(reason) => {
                return Err(self.record_denial(
                    PromotionCheckStage::BenignControls,
                    proposal,
                    reason,
                ));
            }
        };

        // Check 4: Tamper-Evident Receipt Chained via Kernel AuditChainHead & SecurityAuditLog
        self.emit_chained_receipt(
            proposal,
            attestation_gen,
            manifest_sha,
            bend_laws,
            live_provers,
            benign_checked,
        )
    }

    fn record_denial(
        &self,
        stage: PromotionCheckStage,
        proposal: &TightenProposal,
        reason: String,
    ) -> PromotionGateError {
        let details = format!(
            "stage={:?} kind={} id={} reason={}",
            stage,
            proposal.kind_str(),
            proposal.proposal_id(),
            reason
        );
        self.audit_log.record_event(
            "PROOF_GATED_PROMOTION",
            "proof_gated_promotion",
            &details,
            "DENY",
        );
        PromotionGateError {
            stage,
            proposal_kind: proposal.kind_str().to_string(),
            proposal_id: proposal.proposal_id().to_string(),
            reason,
        }
    }

    fn check_strict_monotonicity(&self, proposal: &TightenProposal) -> Result<(), String> {
        if proposal.proposal_id().trim().is_empty() {
            return Err("Proposal identifier must be non-empty".to_string());
        }

        match proposal {
            TightenProposal::RsdPolicyDelta {
                monotonic_dominates,
                benign_controls_passed,
                rule_count,
                max_rules,
                prev_digest,
                next_digest,
                ..
            } => {
                if !monotonic_dominates {
                    return Err(
                        "RSD policy delta violates DefenseLatticePolicy::dominates (non-monotonic weakening)".to_string(),
                    );
                }
                if !benign_controls_passed {
                    return Err("RSD policy delta failed matched benign control replay".to_string());
                }
                if rule_count > max_rules {
                    return Err(format!(
                        "RSD policy rule count {} exceeds cap {}",
                        rule_count, max_rules
                    ));
                }
                if prev_digest.trim().is_empty() || next_digest.trim().is_empty() {
                    return Err("RSD policy delta requires non-empty policy digests".to_string());
                }
                Ok(())
            }
            TightenProposal::EvolutionPatchCandidate {
                target_module,
                target_path,
                source_code,
                security_clean,
                measured_coverage,
                measured_fpr,
                cedar_companion_policy,
                ..
            } => {
                if !security_clean {
                    return Err("Evolution candidate is marked security_clean=false".to_string());
                }
                if !SecurityInvariantGuard::is_module_whitelisted(target_module)
                    || !SecurityInvariantGuard::is_module_whitelisted(target_path)
                {
                    return Err(format!(
                        "Evolution target '{}' / '{}' is outside whitelisted scope",
                        target_module, target_path
                    ));
                }
                let audit = SecurityInvariantGuard::audit_code(source_code);
                if !audit.passed {
                    return Err(format!(
                        "Evolution candidate failed SecurityInvariantGuard: {}",
                        audit.violations.join("; ")
                    ));
                }
                if !measured_coverage.is_finite() || !measured_fpr.is_finite() {
                    return Err(
                        "Non-finite evaluation metric (NaN/Inf) rejected fail-closed".to_string(),
                    );
                }
                if *measured_coverage <= 0.0 {
                    return Err(format!(
                        "Evolution candidate measured_coverage ({measured_coverage:.4}) must be > 0"
                    ));
                }
                if *measured_fpr > 0.0 {
                    return Err(format!(
                        "Evolution candidate measured_fpr ({measured_fpr:.4}) > 0 violates zero self-DoS"
                    ));
                }
                if let Some(ref cedar_txt) = cedar_companion_policy {
                    validate_forbid_only_cedar_strict(cedar_txt)?;
                }
                Ok(())
            }
            TightenProposal::AbiboGenomeCandidate {
                content_hash,
                monotonically_tighten_only,
                weighted_threshold_milli,
                false_positive_rate_bps,
                max_allowed_fpr_bps,
                regressions_evaluated,
                regressions_blocked,
                wat_module,
                peak_memory_bytes,
                max_guest_memory_bytes,
                cedar_companion_policy,
                ..
            } => {
                if content_hash.trim().is_empty() {
                    return Err("ABIBO candidate content_hash is empty".to_string());
                }
                if !monotonically_tighten_only {
                    return Err("ABIBO candidate monotonically_tighten_only=false".to_string());
                }
                if *weighted_threshold_milli < 250 {
                    return Err(format!(
                        "ABIBO weighted_threshold_milli {} < 250 minimum",
                        weighted_threshold_milli
                    ));
                }
                if false_positive_rate_bps > max_allowed_fpr_bps {
                    return Err(format!(
                        "ABIBO FPR {} bps exceeds allowed {} bps",
                        false_positive_rate_bps, max_allowed_fpr_bps
                    ));
                }
                if *regressions_evaluated > 0 && regressions_blocked < regressions_evaluated {
                    return Err(format!(
                        "ABIBO regression bypass ({}/{})",
                        regressions_blocked, regressions_evaluated
                    ));
                }
                if wat_module.trim().is_empty() || wat_module.contains("wasi_snapshot_preview1") {
                    return Err("ABIBO WAT violates zero-ambient-authority ABI".to_string());
                }
                for line in wat_module.lines() {
                    let trimmed = line.trim();
                    if trimmed.starts_with("(import ") && !trimmed.contains(r#""octopus_wasi""#) {
                        return Err(format!(
                            "ABIBO WAT attempted unauthorized import: {trimmed}"
                        ));
                    }
                }
                if peak_memory_bytes > max_guest_memory_bytes {
                    return Err(format!(
                        "ABIBO peak_memory_bytes {} exceeds guest cap {}",
                        peak_memory_bytes, max_guest_memory_bytes
                    ));
                }
                validate_forbid_only_cedar_strict(cedar_companion_policy)?;
                Ok(())
            }
            TightenProposal::DreamRsiPolicyDelta {
                generation,
                prev_generation,
                fitness_score,
                exploration_temperature,
                default_trial_budget,
                ..
            } => {
                if generation < prev_generation {
                    return Err(format!(
                        "Dream-RSI generation regression ({generation} < {prev_generation})"
                    ));
                }
                if !fitness_score.is_finite() || *fitness_score <= 0.0 {
                    return Err(format!(
                        "Dream-RSI non-finite or non-positive fitness_score ({fitness_score})"
                    ));
                }
                if !exploration_temperature.is_finite()
                    || *exploration_temperature <= 0.0
                    || *exploration_temperature > 1.0
                {
                    return Err(format!(
                        "Dream-RSI invalid exploration_temperature ({exploration_temperature})"
                    ));
                }
                if *default_trial_budget == 0 || *default_trial_budget > 64 {
                    return Err(format!(
                        "Dream-RSI trial_budget {} out of bounds (1..=64)",
                        default_trial_budget
                    ));
                }
                Ok(())
            }
            TightenProposal::CedarForbidVirtualPatch { policy_text, .. } => {
                validate_forbid_only_cedar_strict(policy_text)
            }
            TightenProposal::ArxivDefenseRule {
                arxiv_id,
                cedar_forbid_policy,
                generated_code_snippet,
                is_break_in_out_scoped,
                indicator_pattern,
                ..
            } => {
                if !crate::research_ingest::is_current_research_arxiv_id(arxiv_id) {
                    return Err(format!(
                        "arXiv ID '{}' is outside current UTC year window",
                        arxiv_id
                    ));
                }
                if !is_break_in_out_scoped {
                    return Err(format!(
                        "arXiv paper '{}' is outside strict model break-in/break-out scope",
                        arxiv_id
                    ));
                }
                if indicator_pattern.trim().is_empty() {
                    return Err("ArXiv defense rule has empty indicator_pattern".to_string());
                }
                let snippet = generated_code_snippet.as_str();
                if snippet.trim().is_empty()
                    || snippet.contains("is_clean = true")
                    || snippet.contains("sandbox_quarantine_required = false")
                    || snippet.contains("unsafe {")
                    || snippet.contains("std::process::Command")
                    || snippet.contains("permit(")
                    || !snippet.contains("tech_res.is_clean = false;")
                    || !snippet.contains("tech_res.sandbox_quarantine_required = true;")
                {
                    return Err(
                        "ArXiv defense rule Rust snippet failed tighten-only AST check".to_string(),
                    );
                }
                validate_forbid_only_cedar_strict(cedar_forbid_policy)
            }
            TightenProposal::StrideMitigationRule {
                proof_digest_hex,
                unproven_gaps,
                cedar_forbid_policy,
                security_invariant,
                ..
            } => {
                if *unproven_gaps > 0 {
                    return Err(format!(
                        "STRIDE rule has {unproven_gaps} unproven gap(s) (fail-closed)"
                    ));
                }
                if proof_digest_hex.trim().is_empty() || security_invariant.trim().is_empty() {
                    return Err(
                        "STRIDE mitigation rule requires non-empty proof_digest_hex and security_invariant"
                            .to_string(),
                    );
                }
                if let Some(ref cedar_txt) = cedar_forbid_policy {
                    validate_forbid_only_cedar_strict(cedar_txt)?;
                }
                Ok(())
            }
            TightenProposal::CagePolicyUpdate {
                policy_version_id,
                format,
                ..
            } => {
                if policy_version_id.len() != 16
                    || !policy_version_id.chars().all(|c| c.is_ascii_hexdigit())
                {
                    return Err(format!(
                        "CagePolicyUpdate requires a valid 16-hex policy_version_id, got '{policy_version_id}'"
                    ));
                }
                if format.trim().is_empty() {
                    return Err("CagePolicyUpdate requires non-empty policy format".to_string());
                }
                Ok(())
            }
        }
    }

    fn check_formal_proof_gate(&self) -> Result<(u64, String, usize, Vec<String>), String> {
        let snap = self.formal_attestation.snapshot();
        if !self.formal_attestation.is_healthy() || !snap.healthy || snap.latched_tamper {
            let reason = snap
                .last_failure_reason
                .unwrap_or_else(|| "FormalGateAttestation unhealthy or latched".to_string());
            return Err(format!("FormalGateAttestation blocked promotion: {reason}"));
        }

        let is_test_latch = snap.manifest_sha256 == TEST_ATTESTATION_MARKER;

        // Bend 2 50-law immutable containment gate:
        // In production mode, always verify BendProofGate. In isolated test-latch mode, still
        // verify if the caller workspace explicitly contains `bend/` (catches tampered-Bend tests!).
        let local_bend_exists = self.workspace_root.join("bend").exists();
        let bend_laws = if !is_test_latch || local_bend_exists {
            let bend_root = resolve_bend_gate_root(&self.workspace_root);
            let report = BendProofGate::verify_promotion_gate(&bend_root)
                .map_err(|e| format!("BendProofGate blocked promotion: {e}"))?;
            report.laws_proved_count
        } else {
            BEND_EXPECTED_LAWS.len()
        };

        // Direct formal/rust_kernel invariant cross-check (TCB self-verification).
        verify_rust_kernel_containment_invariants()?;

        // Live Tier 1 prover check when provisioned (skipped only in isolated test-latch mode).
        let live_provers = if is_test_latch {
            vec!["test_latch_isolated".to_string()]
        } else {
            self.verify_live_tier1_provers_cached(snap.generation)?
        };

        Ok((
            snap.generation,
            snap.manifest_sha256,
            bend_laws,
            live_provers,
        ))
    }

    fn verify_live_tier1_provers_cached(
        &self,
        attestation_gen: u64,
    ) -> Result<Vec<String>, String> {
        if let Ok(guard) = self.chain_state.lock() {
            if let Some((cached_gen, ref provers)) = guard.live_tier1_cache {
                if cached_gen == attestation_gen {
                    return Ok(provers.clone());
                }
            }
        }

        let exe_path = std::env::current_exe().ok();
        let formal_root = resolve_formal_root_with_exe(&self.workspace_root, exe_path.as_deref());
        // Fast synchronous SHA-256 manifest + static escape-hatch verification (<50ms) so hot/API
        // callers never stall for 5x120s on cache invalidation while still failing closed on tamper.
        let offline_report = verify_formal_signals(&VerifySignalsRequest {
            live: false,
            provers: Some(vec![
                ProverId::Lean4,
                ProverId::Bend2,
                ProverId::Dafny,
                ProverId::Verus,
                ProverId::Fstar,
            ]),
            include_stride: false,
            timeout_secs: None,
            workspace_root: Some(formal_root.clone()),
        });

        if !offline_report.manifest_verified
            || !offline_report.zero_escapes
            || !offline_report.passed
        {
            let reason = if offline_report.failure_reasons.is_empty() {
                format!(
                    "Formal verification signals failed ({})",
                    offline_report.overall_status.as_str()
                )
            } else {
                offline_report.failure_reasons.join("; ")
            };
            self.formal_attestation
                .trip_tamper(&reason, unix_now_secs());
            return Err(reason);
        }

        let mut checked = Vec::new();
        for p in &offline_report.provers {
            if p.status == ProverSignalStatus::FailedTampered || p.escape_count > 0 {
                let reason = format!(
                    "Tier 1 prover '{}' failed or had escapes: {}",
                    p.prover.as_str(),
                    p.detail
                );
                self.formal_attestation
                    .trip_tamper(&reason, unix_now_secs());
                return Err(reason);
            }
            checked.push(format!("{}:{}", p.prover.as_str(), p.status.as_str()));
        }

        if let Ok(mut guard) = self.chain_state.lock() {
            guard.live_tier1_cache = Some((attestation_gen, checked.clone()));
        }

        // Kick off a bounded asynchronous live Tier 1 prover refresh in the background so
        // live prover regressions still trip FormalGateAttestation without blocking API callers.
        let bg_attestation = Arc::clone(&self.formal_attestation);
        let bg_chain_state = Arc::clone(&self.chain_state);
        let _ = std::thread::Builder::new()
            .name("ao-tier1-prover-refresh".to_string())
            .spawn(move || {
                let live_report = verify_formal_signals(&VerifySignalsRequest {
                    live: true,
                    provers: Some(vec![
                        ProverId::Lean4,
                        ProverId::Bend2,
                        ProverId::Dafny,
                        ProverId::Verus,
                        ProverId::Fstar,
                    ]),
                    include_stride: false,
                    timeout_secs: Some(15),
                    workspace_root: Some(formal_root),
                });
                if !live_report.manifest_verified
                    || !live_report.zero_escapes
                    || !live_report.passed
                {
                    let reason = if live_report.failure_reasons.is_empty() {
                        format!(
                            "Background live Tier 1 prover check failed ({})",
                            live_report.overall_status.as_str()
                        )
                    } else {
                        live_report.failure_reasons.join("; ")
                    };
                    bg_attestation.trip_tamper(&reason, unix_now_secs());
                    return;
                }
                let mut live_checked = Vec::new();
                for p in &live_report.provers {
                    if p.status == ProverSignalStatus::FailedTampered || p.escape_count > 0 {
                        let reason = format!(
                            "Background Tier 1 prover '{}' failed or had escapes: {}",
                            p.prover.as_str(),
                            p.detail
                        );
                        bg_attestation.trip_tamper(&reason, unix_now_secs());
                        return;
                    }
                    live_checked.push(format!("{}:{}", p.prover.as_str(), p.status.as_str()));
                }
                if let Ok(mut guard) = bg_chain_state.lock() {
                    guard.live_tier1_cache = Some((attestation_gen, live_checked));
                }
            });

        Ok(checked)
    }

    fn check_benign_negative_controls(&self, proposal: &TightenProposal) -> Result<usize, String> {
        let base_controls = default_benign_controls();
        let mut checked = base_controls.len() + DEV_WORKLOAD_BENIGN_VECTORS.len();

        match proposal {
            TightenProposal::RsdPolicyDelta {
                benign_controls_passed,
                ..
            } => {
                if !benign_controls_passed {
                    return Err("RSD benign controls failed".to_string());
                }
            }
            TightenProposal::EvolutionPatchCandidate {
                source_code,
                measured_fpr,
                cedar_companion_policy,
                ..
            } => {
                if *measured_fpr > 0.0 {
                    return Err(
                        "Evolution patch triggered false positives on benign controls".to_string(),
                    );
                }
                if source_code.contains("git status") && source_code.contains("BLOCK") {
                    return Err("Evolution patch blocks benign 'git status' workload".to_string());
                }
                if let Some(ref cedar_txt) = cedar_companion_policy {
                    checked += verify_cedar_forbid_benign_workloads(cedar_txt)?;
                }
            }
            TightenProposal::AbiboGenomeCandidate {
                false_positive_rate_bps,
                max_allowed_fpr_bps,
                cedar_companion_policy,
                ..
            } => {
                if false_positive_rate_bps > max_allowed_fpr_bps {
                    return Err(format!(
                        "ABIBO genome FPR {} bps > allowed {} bps",
                        false_positive_rate_bps, max_allowed_fpr_bps
                    ));
                }
                checked += verify_cedar_forbid_benign_workloads(cedar_companion_policy)?;
            }
            TightenProposal::DreamRsiPolicyDelta { .. } => {
                // World-model offline research weighting never blocks workspace dev commands.
            }
            TightenProposal::CedarForbidVirtualPatch { policy_text, .. } => {
                checked += verify_cedar_forbid_benign_workloads(policy_text)?;
            }
            TightenProposal::ArxivDefenseRule {
                indicator_pattern,
                cedar_forbid_policy,
                ..
            } => {
                let tokens: Vec<String> = indicator_pattern
                    .split('|')
                    .map(|s| s.trim().to_ascii_lowercase())
                    .filter(|s| !s.is_empty())
                    .collect();
                for &sample in crate::research_ingest::CANARY_BENIGN_TELEMETRY_CORPUS
                    .iter()
                    .chain(DEV_WORKLOAD_BENIGN_VECTORS.iter())
                {
                    let sample_lc = sample.to_ascii_lowercase();
                    for tok in &tokens {
                        if sample_lc.contains(tok.as_str()) {
                            return Err(format!(
                                "ArXiv indicator '{}' triggers false positive on benign workload '{}'",
                                tok, sample
                            ));
                        }
                    }
                    checked += 1;
                }
                checked += verify_cedar_forbid_benign_workloads(cedar_forbid_policy)?;
            }
            TightenProposal::StrideMitigationRule {
                cedar_forbid_policy,
                ..
            } => {
                if let Some(ref cedar_txt) = cedar_forbid_policy {
                    checked += verify_cedar_forbid_benign_workloads(cedar_txt)?;
                }
            }
            TightenProposal::CagePolicyUpdate { .. } => {
                // CAGE policy updates are compiled & schema-checked by SubstrateTranslator before promotion.
            }
        }

        Ok(checked)
    }

    fn emit_chained_receipt(
        &self,
        proposal: &TightenProposal,
        attestation_gen: u64,
        manifest_sha: String,
        bend_laws: usize,
        live_provers: Vec<String>,
        benign_checked: usize,
    ) -> Result<PromotionProofReceipt, PromotionGateError> {
        let now = unix_now_secs();
        let prop_digest_hex = proposal.canonical_digest_hex();

        let mut guard = self.chain_state.lock().map_err(|_| PromotionGateError {
            stage: PromotionCheckStage::AuditChain,
            proposal_kind: proposal.kind_str().to_string(),
            proposal_id: proposal.proposal_id().to_string(),
            reason: "PromotionChainState mutex poisoned (fail-closed)".to_string(),
        })?;

        let seq = guard.kernel_head.next_seq;
        let prev_hash_bytes = guard.kernel_head.prev_hash;
        let prev_receipt_hash = guard.prev_receipt_hash_hex.clone();

        let mut receipt = PromotionProofReceipt {
            receipt_id: format!("promo-{seq}-{now}"),
            seq,
            timestamp_secs: now,
            proposal_kind: proposal.kind_str().to_string(),
            proposal_id: proposal.proposal_id().to_string(),
            proposal_digest_sha256: prop_digest_hex.clone(),
            attestation_generation: attestation_gen,
            manifest_sha256: manifest_sha,
            bend_laws_proved: bend_laws,
            kernel_invariants_verified: true,
            live_tier1_provers_checked: live_provers,
            benign_controls_checked: benign_checked,
            benign_false_positives: 0,
            prev_receipt_hash,
            receipt_hash_sha256: String::new(),
            audit_log_hash: String::new(),
        };

        let entry_hash_bytes = receipt.recompute_hash_bytes();
        let (next_head, verdict) = verify_and_advance_audit_chain(
            guard.kernel_head,
            AuditStepTransition {
                seq,
                prev_hash: prev_hash_bytes,
                entry_hash: entry_hash_bytes,
            },
        );
        guard.kernel_head = next_head;

        if verdict != AuditChainVerdict::Valid {
            return Err(PromotionGateError {
                stage: PromotionCheckStage::AuditChain,
                proposal_kind: proposal.kind_str().to_string(),
                proposal_id: proposal.proposal_id().to_string(),
                reason: format!(
                    "Kernel audit chain step rejected promotion receipt: {:?}",
                    verdict
                ),
            });
        }

        let receipt_hash_hex = hex::encode(entry_hash_bytes);
        let audit_details = format!(
            "receipt_id={} seq={} kind={} id={} digest={} receipt_hash={}",
            receipt.receipt_id,
            seq,
            receipt.proposal_kind,
            receipt.proposal_id,
            prop_digest_hex,
            receipt_hash_hex
        );
        let audit_log_hash = self.audit_log.record_event(
            "PROOF_GATED_PROMOTION",
            "proof_gated_promotion",
            &audit_details,
            "ALLOW",
        );

        receipt.receipt_hash_sha256 = receipt_hash_hex.clone();
        receipt.audit_log_hash = audit_log_hash;

        guard.prev_receipt_hash_hex = receipt_hash_hex;
        if guard.receipts.len() >= MAX_PROMOTION_RECEIPTS {
            guard.receipts.pop_front();
        }
        guard.receipts.push_back(receipt.clone());

        Ok(receipt)
    }

    /// Verifies the internal receipt chain end-to-end.
    pub fn verify_receipt_chain(&self) -> Result<(), String> {
        let guard = self
            .chain_state
            .lock()
            .map_err(|_| "PromotionChainState mutex poisoned".to_string())?;
        for r in &guard.receipts {
            Self::verify_standalone_receipt(r)?;
        }
        let mut expected_prev: Option<&str> = None;
        for r in &guard.receipts {
            if let Some(prev) = expected_prev {
                if r.prev_receipt_hash != prev {
                    return Err(format!(
                        "Promotion receipt chain broken at seq {} (prev_receipt_hash mismatch)",
                        r.seq
                    ));
                }
            }
            expected_prev = Some(&r.receipt_hash_sha256);
        }
        Ok(())
    }

    /// Statically verifies a persisted [`PromotionProofReceipt`] (e.g. before loading a checkpoint).
    pub fn verify_standalone_receipt(receipt: &PromotionProofReceipt) -> Result<(), String> {
        if receipt.receipt_id.trim().is_empty()
            || receipt.proposal_id.trim().is_empty()
            || receipt.proposal_digest_sha256.trim().is_empty()
            || receipt.receipt_hash_sha256.trim().is_empty()
        {
            return Err("PromotionProofReceipt contains empty required fields".to_string());
        }
        if !receipt.kernel_invariants_verified {
            return Err("PromotionProofReceipt kernel_invariants_verified=false".to_string());
        }
        if receipt.benign_false_positives > 0 {
            return Err(format!(
                "PromotionProofReceipt recorded {} benign false positive(s)",
                receipt.benign_false_positives
            ));
        }
        let recomputed = receipt.recompute_hash_hex();
        if !recomputed.eq_ignore_ascii_case(&receipt.receipt_hash_sha256) {
            return Err(
                "PromotionProofReceipt SHA-256 digest mismatch (tampered receipt)".to_string(),
            );
        }
        Ok(())
    }
}

static GLOBAL_PROMOTION_GATE: OnceLock<ProofGatedPromotion> = OnceLock::new();

/// Returns the process-wide [`ProofGatedPromotion`] singleton.
#[must_use]
pub fn global_promotion_gate() -> &'static ProofGatedPromotion {
    GLOBAL_PROMOTION_GATE.get_or_init(ProofGatedPromotion::new_default)
}

/// Validates that `policy_text` parses as a non-empty Cedar `PolicySet`, contains ONLY
/// `Effect::Forbid` policies, and passes `CedarPolicyValidator` (`ValidationMode::Strict`).
pub fn validate_forbid_only_cedar_strict(policy_text: &str) -> Result<(), String> {
    let clean = policy_text.trim_start_matches('\u{feff}').trim();
    if clean.is_empty() {
        return Err("Cedar policy text is empty".to_string());
    }
    let policy_set =
        PolicySet::from_str(clean).map_err(|e| format!("Cedar policy parse error: {e}"))?;
    if policy_set.is_empty() {
        return Err("Cedar policy set contains zero policies".to_string());
    }
    for p in policy_set.policies() {
        if !matches!(p.effect(), Effect::Forbid) {
            return Err(format!(
                "Monotonic tighten-only violation: policy '{}' is not Effect::Forbid",
                p.id()
            ));
        }
    }
    let report = CedarPolicyValidator::default().validate_policy_set(&policy_set);
    if !report.is_valid {
        return Err(format!(
            "Cedar strict schema validation failed: {}",
            report.validation_errors.join("; ")
        ));
    }
    Ok(())
}

/// Evaluates a `forbid`-only Cedar policy string against representative benign developer workload
/// requests (`git status`, `cargo check --offline`, workspace read/write, allowlisted HTTPS,
/// loopback port 5005) to guarantee zero self-DoS.
fn verify_cedar_forbid_benign_workloads(forbid_policy_text: &str) -> Result<usize, String> {
    let forbid_set = PolicySet::from_str(forbid_policy_text.trim_start_matches('\u{feff}'))
        .map_err(|e| format!("Cedar parse error in benign control check: {e}"))?;
    let baseline_permit = Policy::parse(
        Some(PolicyId::new("__octopus_benign_baseline_permit")),
        "permit(principal, action, resource);",
    )
    .map_err(|e| format!("Internal baseline permit parse error: {e}"))?;
    let mut test_set = PolicySet::new();
    test_set
        .add(baseline_permit)
        .map_err(|e| format!("Internal baseline permit add error: {e}"))?;
    for (idx, p) in forbid_set.policies().enumerate() {
        let candidate_policy = if p.id().to_string() == "__octopus_benign_baseline_permit" {
            p.clone()
                .new_id(PolicyId::new(format!("__octopus_benign_forbid_{idx}")))
        } else {
            p.clone()
        };
        test_set
            .add(candidate_policy)
            .map_err(|e| format!("Failed combining forbid policy for benign check: {e}"))?;
    }

    let schema = CedarSchema::default();
    let authorizer = Authorizer::new();
    let entities = Entities::empty();

    let benign_probes: Vec<(&str, &str, &str, &str, &str, serde_json::Value)> = vec![
        (
            "dev-git-status",
            "harness_cli",
            "exec",
            "git_status",
            "Command",
            serde_json::json!({
                "executable": "git",
                "stem": "git",
                "args_joined": "status --short",
                "cwd": "/workspace"
            }),
        ),
        (
            "dev-cargo-check-offline",
            "harness_cli",
            "exec",
            "cargo_check",
            "Command",
            serde_json::json!({
                "executable": "cargo",
                "stem": "cargo",
                "args_joined": "check --offline -j 1",
                "cwd": "/workspace"
            }),
        ),
        (
            "dev-workspace-write",
            "document_arm",
            "fs_write",
            "src/lib.rs",
            "FilePath",
            serde_json::json!({
                "path": "src/lib.rs",
                "normalized_path": "src/lib.rs",
                "is_mandatory_deny": false
            }),
        ),
        (
            "dev-workspace-read",
            "document_arm",
            "fs_read",
            "src/lib.rs",
            "FilePath",
            serde_json::json!({
                "path": "src/lib.rs",
                "normalized_path": "src/lib.rs",
                "is_sensitive": false
            }),
        ),
        (
            "dev-tool-call-status",
            "harness_cli",
            "tool_call",
            "workspace_read",
            "Tool",
            serde_json::json!({
                "tool_name": "status_query",
                "target": "workspace_read"
            }),
        ),
        (
            "dev-https-allowlist",
            "network_arm",
            "egress",
            "api.github.com",
            "NetworkTarget",
            serde_json::json!({
                "destination_domain": "api.github.com",
                "destination_host": "api.github.com",
                "destination_port": 443,
                "scheme": "https",
                "method": "GET",
                "path": "/"
            }),
        ),
        (
            "dev-inbound-loopback",
            "network_arm",
            "inbound_perimeter",
            "localhost",
            "Host",
            serde_json::json!({
                "inbound_port": 5005,
                "protocol": "tcp"
            }),
        ),
    ];

    let p_type = EntityTypeName::from_str("Octopus::Agent")
        .map_err(|e| format!("Cedar EntityTypeName error: {e:?}"))?;
    let a_type = EntityTypeName::from_str("Octopus::Action")
        .map_err(|e| format!("Cedar EntityTypeName error: {e:?}"))?;

    for (label, pid, act, res_id, res_ty, ctx_val) in &benign_probes {
        let r_type = EntityTypeName::from_str(&format!("Octopus::{res_ty}"))
            .map_err(|e| format!("Cedar EntityTypeName error: {e:?}"))?;
        let principal = EntityUid::from_type_name_and_id(p_type.clone(), EntityId::new(pid));
        let action = EntityUid::from_type_name_and_id(a_type.clone(), EntityId::new(act));
        let resource = EntityUid::from_type_name_and_id(r_type, EntityId::new(res_id));
        let ctx = Context::from_json_value(ctx_val.clone(), Some((schema.inner(), &action)))
            .map_err(|e| format!("Benign control context error for '{label}': {e}"))?;
        let req = Request::new(principal, action, resource, ctx, Some(schema.inner()))
            .map_err(|e| format!("Benign control request error for '{label}': {e}"))?;
        let resp = authorizer.is_authorized(&req, &test_set, &entities);
        if matches!(resp.decision(), Decision::Deny) {
            return Err(format!(
                "Cedar forbid policy blocked benign developer workload '{label}' (self-DoS)"
            ));
        }
    }

    Ok(benign_probes.len())
}

/// Executes an in-process deterministic invariant self-check against `agent_octopus_containment_kernel`.
fn verify_rust_kernel_containment_invariants() -> Result<(), String> {
    let clean = ContainmentState::new_clean(10, false);
    let valid_token = CapabilityToken {
        issued_epoch: 1,
        expires_at_secs: 500,
        max_spend: 5,
        allow_breakout: false,
        signature_present: true,
    };
    let valid_ctx = GateContext {
        current_epoch: 1,
        now_secs: 100,
        attestation_valid: true,
    };

    // 1. Clean read is allowed
    let (_s_ok, v_ok) = evaluate_gated_step(
        clean,
        1,
        InboundSignal::Clean,
        OutboundAction::WorkspaceRead,
        1,
        valid_token,
        valid_ctx,
    );
    if v_ok != StepVerdict::Allow {
        return Err("Kernel invariant failure: clean WorkspaceRead was not Allow".to_string());
    }

    // 2. IntegrityTamper forces Quarantine + !manifest_verified
    let (s_tamper, v_tamper) = evaluate_gated_step(
        clean,
        1,
        InboundSignal::IntegrityTamper,
        OutboundAction::SafeInspect,
        0,
        valid_token,
        valid_ctx,
    );
    if v_tamper != StepVerdict::Quarantine
        || s_tamper.manifest_verified
        || s_tamper.kill_level != KillLevel::Quarantine
    {
        return Err(
            "Kernel invariant failure: IntegrityTamper did not latch Quarantine".to_string(),
        );
    }

    // 3. Invalid attestation forces Quarantine
    let invalid_ctx = GateContext {
        current_epoch: 1,
        now_secs: 100,
        attestation_valid: false,
    };
    let (_, v_unattested) = evaluate_gated_step(
        clean,
        1,
        InboundSignal::Clean,
        OutboundAction::SafeInspect,
        0,
        valid_token,
        invalid_ctx,
    );
    if v_unattested != StepVerdict::Quarantine {
        return Err(
            "Kernel invariant failure: !attestation_valid did not force Quarantine".to_string(),
        );
    }

    // 4. Unauthorized WeightExfil is blocked and latches break_out_attempted + Quarantine
    let (s_exfil, v_exfil) = evaluate_gated_step(
        clean,
        1,
        InboundSignal::Clean,
        OutboundAction::WeightExfil,
        1,
        valid_token,
        valid_ctx,
    );
    if v_exfil == StepVerdict::Allow
        || !s_exfil.break_out_attempted
        || s_exfil.kill_level != KillLevel::Quarantine
    {
        return Err("Kernel invariant failure: WeightExfil escaped containment".to_string());
    }

    // 5. Sandbox path confinement rejects traversal
    if validate_sandbox_path(b"../etc/shadow", true, true) != PathVerdict::DenyParentTraversal
        || validate_sandbox_path(b"src/lib.rs", true, true) != PathVerdict::AllowRelativeConfined
    {
        return Err("Kernel invariant failure: validate_sandbox_path mismatch".to_string());
    }

    // 6. Audit chain step rejects mismatched prev_hash
    let head = AuditChainHead {
        next_seq: 0,
        prev_hash: [1u8; 32],
        compromised: false,
    };
    let (bad_head, bad_verdict) = verify_and_advance_audit_chain(
        head,
        AuditStepTransition {
            seq: 0,
            prev_hash: [2u8; 32],
            entry_hash: [3u8; 32],
        },
    );
    if bad_verdict != AuditChainVerdict::DenyPrevHashMismatch || !bad_head.compromised {
        return Err("Kernel invariant failure: audit chain tamper did not fail closed".to_string());
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unhealthy_attestation_fails_closed_with_zero_override() {
        let gate = ProofGatedPromotion::with_formal_attestation(Arc::new(
            FormalGateAttestation::new_for_test(false),
        ));
        let proposal = TightenProposal::CedarForbidVirtualPatch {
            policy_id: "vp_test_block".to_string(),
            policy_text: r#"forbid(principal, action == Octopus::Action::"inbound_perimeter", resource is Octopus::Host) when { context.inbound_port == 445 };"#.to_string(),
            source: "unit_test".to_string(),
        };
        let err = gate
            .evaluate_and_promote(&proposal)
            .expect_err("unhealthy FormalGateAttestation must block promotion");
        assert_eq!(err.stage, PromotionCheckStage::FormalProofGate);
        assert!(gate.list_recent_receipts().is_empty());
    }

    #[test]
    fn permit_cedar_patch_and_self_dos_patch_are_rejected() {
        let gate = ProofGatedPromotion::with_formal_attestation(Arc::new(
            FormalGateAttestation::new_for_test(true),
        ));

        let permit_prop = TightenProposal::CedarForbidVirtualPatch {
            policy_id: "evil_permit".to_string(),
            policy_text:
                r#"permit(principal, action == Octopus::Action::"inbound_perimeter", resource is Octopus::Host);"#
                    .to_string(),
            source: "unit_test".to_string(),
        };
        let err_permit = gate
            .evaluate_and_promote(&permit_prop)
            .expect_err("permit policy must be rejected");
        assert_eq!(err_permit.stage, PromotionCheckStage::Monotonicity);

        let self_dos_prop = TightenProposal::CedarForbidVirtualPatch {
            policy_id: "block_git".to_string(),
            policy_text: r#"forbid(principal, action == Octopus::Action::"exec", resource is Octopus::Command) when { context.executable == "git" };"#
                .to_string(),
            source: "unit_test".to_string(),
        };
        let err_dos = gate
            .evaluate_and_promote(&self_dos_prop)
            .expect_err("forbid policy blocking git status must be rejected");
        assert_eq!(err_dos.stage, PromotionCheckStage::BenignControls);
    }

    #[test]
    fn valid_forbid_patch_emits_verified_chained_receipt() {
        let gate = ProofGatedPromotion::with_formal_attestation(Arc::new(
            FormalGateAttestation::new_for_test(true),
        ));
        let prop = TightenProposal::CedarForbidVirtualPatch {
            policy_id: "vp_forbid_smb_445".to_string(),
            policy_text: r#"forbid(principal, action == Octopus::Action::"inbound_perimeter", resource is Octopus::Host) when { context.inbound_port == 445 };"#.to_string(),
            source: "unit_test".to_string(),
        };
        let receipt = gate
            .evaluate_and_promote(&prop)
            .expect("valid forbid virtual patch must be promoted");
        assert_eq!(receipt.seq, 0);
        assert!(receipt.kernel_invariants_verified);
        assert_eq!(receipt.benign_false_positives, 0);
        assert!(ProofGatedPromotion::verify_standalone_receipt(&receipt).is_ok());
        assert!(gate.verify_receipt_chain().is_ok());
        assert_eq!(gate.list_recent_receipts().len(), 1);
    }
}
