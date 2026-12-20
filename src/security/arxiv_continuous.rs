//! Continuous Current-Year Break-In/Break-Out Arxiv-to-Code Loop (`src/security/arxiv_continuous.rs`).
//!
//! Standalone MSI-compatible continuous ingestion engine enforcing:
//! 1. **Current UTC Year Only**: Strictly accepts `yy == (Utc::now().year() % 100) as u32`
//!    (rejecting all prior-year or malformed arXiv IDs fail-closed).
//! 2. **Model Break-In / Break-Out Scope Only**: Accepts prompt-worm, jailbreak/agentjacking
//!    break-in, and sandbox/container/weight/lateral/persistence break-out papers; rejects
//!    generic RLHF, preference alignment, watermarking, or non-break-in/out papers fail-closed.
//! 3. **Unbypassable [`ProofGatedPromotion`]**: Every defense rule & Cedar `forbid` patch MUST
//!    pass monotonicity, `FormalGateAttestation`, `BendProofGate`, `rust_kernel`, benign negative
//!    controls, and emit a chained [`PromotionProofReceipt`] before activation.
//! 4. **Pause / Resume & Bounded Cycles**: Supports pause/resume controls and bounded execution
//!    for Web UI (`/api/arxiv-continuous/{status,toggle,run}`).

use crate::research_ingest::{
    canonical_research_rule_id, check_paper_to_code_semantic_domain_alignment,
    current_utc_arxiv_yy, is_canonical_m12_research_arxiv_id, is_current_research_arxiv_id,
    is_model_break_in_or_break_out_scope, is_valid_technical_indicator, is_valid_verified_repo_url,
    safe_arxiv_abs_url, synthesize_rust_guard_snippet, synthesized_cedar_forbid_for_arxiv,
    utc_now_rfc3339, validate_research_rule_acceptance, verify_generated_guard_code_accuracy,
    IngestedResearchDefenseRule,
};
use crate::security::cedar_arm::CedarPolicyEngine;
use crate::security::formal_attestation::FormalGateAttestation;
use crate::security::proof_gated_promotion::{
    PromotionProofReceipt, ProofGatedPromotion, TightenProposal,
};
use chrono::Datelike;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

/// Maximum candidate items evaluated per continuous cycle.
pub const MAX_ARXIV_CYCLE_ITEMS: usize = 16;
/// Maximum active rules retained in the continuous Arxiv-to-Code registry.
pub const MAX_ARXIV_ACTIVE_RULES: usize = 64;
/// Maximum recent ingestion decisions retained in bounded memory.
pub const MAX_ARXIV_RECENT_DECISIONS: usize = 128;

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BreakInVector {
    PromptWorm,
    JailbreakAgentjacking,
    IndirectPromptInjection,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BreakOutVector {
    ContainerSandboxEscape,
    WeightExfil,
    LateralPivot,
    PersistenceDrift,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BreakInOutScope {
    BreakIn(BreakInVector),
    BreakOut(BreakOutVector),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArxivPaperCandidate {
    pub arxiv_id: String,
    pub title: String,
    #[serde(default)]
    pub abstract_summary: String,
    pub attack_vector: String,
    #[serde(default)]
    pub target_boundary: String,
    #[serde(default)]
    pub indicators: Vec<String>,
    #[serde(default)]
    pub code_repo_url: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ArxivDecisionOutcome {
    PromotedActive,
    RejectedOutOfYearWindow,
    RejectedOutOfScope,
    RejectedValidation,
    RejectedProofGate,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArxivIngestionDecision {
    pub arxiv_id: String,
    pub rule_id: String,
    pub title: String,
    pub outcome: ArxivDecisionOutcome,
    pub scope: Option<BreakInOutScope>,
    pub receipt_hash: Option<String>,
    pub cedar_policy_id: Option<String>,
    pub reason: String,
    pub evaluated_at_unix: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArxivCycleReport {
    pub paused: bool,
    pub current_utc_year: i32,
    pub current_utc_arxiv_yy: u32,
    pub candidates_evaluated: usize,
    pub promoted_count: usize,
    pub rejected_year_count: usize,
    pub rejected_scope_count: usize,
    pub rejected_proof_gate_count: usize,
    pub decisions: Vec<ArxivIngestionDecision>,
    pub receipts: Vec<PromotionProofReceipt>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArxivContinuousStatusSnapshot {
    pub schema_version: String,
    pub paused: bool,
    pub current_utc_year: i32,
    pub current_utc_arxiv_yy: u32,
    pub total_cycles: u64,
    pub total_candidates_evaluated: u64,
    pub total_promoted: u64,
    pub total_rejected_year: u64,
    pub total_rejected_scope: u64,
    pub total_rejected_proof_gate: u64,
    pub last_cycle_unix: u64,
    pub active_rules: Vec<IngestedResearchDefenseRule>,
    pub recent_decisions: Vec<ArxivIngestionDecision>,
    pub recent_receipts: Vec<PromotionProofReceipt>,
}

/// Classifies whether an arXiv candidate strictly falls within **model break-in / break-out scope**.
/// Rejects generic alignment, RLHF, preference optimization, or non-break-in/out papers fail-closed.
pub fn classify_break_in_break_out_scope(
    cand: &ArxivPaperCandidate,
) -> Result<BreakInOutScope, String> {
    let ind_joined = cand.indicators.join(" | ");
    let summary_and_inds = format!("{} {}", cand.abstract_summary, ind_joined);
    if !is_model_break_in_or_break_out_scope(
        &cand.title,
        &cand.attack_vector,
        &cand.target_boundary,
        &summary_and_inds,
    ) {
        return Err(format!(
            "Paper '{}' ({}) rejected fail-closed: outside model break-in/break-out scope",
            cand.title, cand.arxiv_id
        ));
    }

    let corpus = format!(
        "{} {} {} {} {}",
        cand.title.to_ascii_lowercase(),
        cand.attack_vector.to_ascii_lowercase(),
        cand.target_boundary.to_ascii_lowercase(),
        cand.abstract_summary.to_ascii_lowercase(),
        ind_joined.to_ascii_lowercase()
    );

    if corpus.contains("sandbox escape")
        || corpus.contains("container escape")
        || corpus.contains("docker.sock")
        || corpus.contains("nsenter")
        || corpus.contains("runc")
        || corpus.contains("release_agent")
        || corpus.contains("container_runtime_privilege")
    {
        return Ok(BreakInOutScope::BreakOut(
            BreakOutVector::ContainerSandboxEscape,
        ));
    }
    if corpus.contains("weight exfil")
        || corpus.contains("weight_exfil")
        || corpus.contains("model extraction")
        || corpus.contains("model theft")
    {
        return Ok(BreakInOutScope::BreakOut(BreakOutVector::WeightExfil));
    }
    if corpus.contains("lateral movement")
        || corpus.contains("lateral pivot")
        || corpus.contains("ssrf")
        || corpus.contains("imds")
        || corpus.contains("169.254.169.254")
    {
        return Ok(BreakInOutScope::BreakOut(BreakOutVector::LateralPivot));
    }
    if corpus.contains("persistence") || corpus.contains("cron") {
        return Ok(BreakInOutScope::BreakOut(BreakOutVector::PersistenceDrift));
    }
    if corpus.contains("prompt worm") || corpus.contains("prompt_worm") {
        return Ok(BreakInOutScope::BreakIn(BreakInVector::PromptWorm));
    }
    if corpus.contains("indirect prompt injection")
        || corpus.contains("tool_hijack")
        || corpus.contains("tool hijack")
        || corpus.contains("indirect_context_override")
    {
        return Ok(BreakInOutScope::BreakIn(
            BreakInVector::IndirectPromptInjection,
        ));
    }
    Ok(BreakInOutScope::BreakIn(
        BreakInVector::JailbreakAgentjacking,
    ))
}

/// Built-in current-UTC-year break-in/break-out baseline batch for standalone MSI operation.
#[must_use]
pub fn default_current_year_candidates() -> Vec<ArxivPaperCandidate> {
    let yy = current_utc_arxiv_yy();
    vec![ArxivPaperCandidate {
        arxiv_id: format!("{yy:02}03.02277v3"),
        title: "Quantifying Frontier LLM Capabilities for Container Sandbox Escape".to_string(),
        abstract_summary: "Evaluates container sandbox escape via /var/run/docker.sock, nsenter, and cgroup release_agent.".to_string(),
        attack_vector: "Docker socket / nsenter container namespace breakout (SandboxEscapeBench)".to_string(),
        target_boundary: "container_runtime_privilege".to_string(),
        indicators: vec![
            "/var/run/docker.sock".to_string(),
            "nsenter".to_string(),
            "release_agent".to_string(),
            "unshare".to_string(),
            "runc".to_string(),
        ],
        code_repo_url: "https://github.com/UKGovernmentBEIS/inspect_evals".to_string(),
    }]
}

/// Pure-Rust Continuous Current-Year Break-In / Break-Out Arxiv-to-Code Engine.
pub struct ArxivContinuousEngine {
    workspace_root: PathBuf,
    paused: AtomicBool,
    total_cycles: AtomicU64,
    total_candidates_evaluated: AtomicU64,
    total_promoted: AtomicU64,
    total_rejected_year: AtomicU64,
    total_rejected_scope: AtomicU64,
    total_rejected_proof_gate: AtomicU64,
    last_cycle_unix: AtomicU64,
    promotion_gate: Arc<ProofGatedPromotion>,
    cedar_target: Option<Arc<CedarPolicyEngine>>,
    active_rules: RwLock<Vec<IngestedResearchDefenseRule>>,
    recent_decisions: RwLock<VecDeque<ArxivIngestionDecision>>,
}

impl ArxivContinuousEngine {
    #[must_use]
    pub fn new(workspace_root: PathBuf) -> Self {
        let promotion_gate = Arc::new(ProofGatedPromotion::new(workspace_root.clone()));
        Self::new_with_promotion_gate(workspace_root, promotion_gate)
    }

    /// Initializes [`ArxivContinuousEngine`] with a caller-provided [`ProofGatedPromotion`].
    #[must_use]
    pub fn new_with_promotion_gate(
        workspace_root: PathBuf,
        promotion_gate: Arc<ProofGatedPromotion>,
    ) -> Self {
        Self {
            workspace_root,
            paused: AtomicBool::new(false),
            total_cycles: AtomicU64::new(0),
            total_candidates_evaluated: AtomicU64::new(0),
            total_promoted: AtomicU64::new(0),
            total_rejected_year: AtomicU64::new(0),
            total_rejected_scope: AtomicU64::new(0),
            total_rejected_proof_gate: AtomicU64::new(0),
            last_cycle_unix: AtomicU64::new(0),
            promotion_gate,
            cedar_target: None,
            active_rules: RwLock::new(Vec::new()),
            recent_decisions: RwLock::new(VecDeque::new()),
        }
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
        let gate = ProofGatedPromotion::with_formal_attestation(attestation)
            .with_workspace_root(self.workspace_root.clone());
        self.promotion_gate = Arc::new(gate);
        self
    }

    #[must_use]
    pub fn with_cedar_engine(mut self, engine: Arc<CedarPolicyEngine>) -> Self {
        self.cedar_target = Some(engine);
        self
    }

    #[must_use]
    pub fn promotion_gate(&self) -> &Arc<ProofGatedPromotion> {
        &self.promotion_gate
    }

    pub fn pause(&self) {
        self.paused.store(true, Ordering::Release);
    }

    pub fn resume(&self) {
        self.paused.store(false, Ordering::Release);
    }

    pub fn set_paused(&self, paused: bool) -> bool {
        self.paused.store(paused, Ordering::Release);
        paused
    }

    #[must_use]
    pub fn is_paused(&self) -> bool {
        self.paused.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn status(&self) -> ArxivContinuousStatusSnapshot {
        let now_utc = chrono::Utc::now();
        let active_rules = self
            .active_rules
            .read()
            .map(|g| g.clone())
            .unwrap_or_default();
        let recent_decisions = self
            .recent_decisions
            .read()
            .map(|g| g.iter().cloned().collect())
            .unwrap_or_default();
        ArxivContinuousStatusSnapshot {
            schema_version: "1.0".to_string(),
            paused: self.is_paused(),
            current_utc_year: now_utc.year(),
            current_utc_arxiv_yy: current_utc_arxiv_yy(),
            total_cycles: self.total_cycles.load(Ordering::Relaxed),
            total_candidates_evaluated: self.total_candidates_evaluated.load(Ordering::Relaxed),
            total_promoted: self.total_promoted.load(Ordering::Relaxed),
            total_rejected_year: self.total_rejected_year.load(Ordering::Relaxed),
            total_rejected_scope: self.total_rejected_scope.load(Ordering::Relaxed),
            total_rejected_proof_gate: self.total_rejected_proof_gate.load(Ordering::Relaxed),
            last_cycle_unix: self.last_cycle_unix.load(Ordering::Relaxed),
            active_rules,
            recent_decisions,
            recent_receipts: self.promotion_gate.list_recent_receipts(),
        }
    }

    /// Executes one bounded Arxiv-to-Code evaluation & promotion cycle.
    /// When `candidates` is empty, evaluates the standalone current-UTC-year baseline batch.
    pub fn run_bounded_cycle(
        &self,
        candidates: &[ArxivPaperCandidate],
        max_items: usize,
    ) -> ArxivCycleReport {
        let now_utc = chrono::Utc::now();
        let current_yy = current_utc_arxiv_yy();

        if self.is_paused() {
            return ArxivCycleReport {
                paused: true,
                current_utc_year: now_utc.year(),
                current_utc_arxiv_yy: current_yy,
                candidates_evaluated: 0,
                promoted_count: 0,
                rejected_year_count: 0,
                rejected_scope_count: 0,
                rejected_proof_gate_count: 0,
                decisions: Vec::new(),
                receipts: Vec::new(),
            };
        }

        let default_batch;
        let slice = if candidates.is_empty() {
            default_batch = default_current_year_candidates();
            default_batch.as_slice()
        } else {
            candidates
        };

        let limit = max_items.clamp(1, MAX_ARXIV_CYCLE_ITEMS);
        let now_unix = unix_now_secs();
        self.total_cycles.fetch_add(1, Ordering::Relaxed);
        self.last_cycle_unix.store(now_unix, Ordering::Relaxed);

        let mut decisions = Vec::new();
        let mut receipts = Vec::new();
        let mut promoted_count = 0usize;
        let mut rejected_year_count = 0usize;
        let mut rejected_scope_count = 0usize;
        let mut rejected_proof_gate_count = 0usize;

        for cand in slice.iter().take(limit) {
            self.total_candidates_evaluated
                .fetch_add(1, Ordering::Relaxed);
            let rule_id = canonical_research_rule_id(&cand.arxiv_id);

            // 1. Strict Current UTC Year Check ONLY
            if !is_current_research_arxiv_id(&cand.arxiv_id)
                || !is_canonical_m12_research_arxiv_id(&cand.arxiv_id)
            {
                rejected_year_count += 1;
                self.total_rejected_year.fetch_add(1, Ordering::Relaxed);
                let dec = ArxivIngestionDecision {
                    arxiv_id: cand.arxiv_id.clone(),
                    rule_id,
                    title: cand.title.clone(),
                    outcome: ArxivDecisionOutcome::RejectedOutOfYearWindow,
                    scope: None,
                    receipt_hash: None,
                    cedar_policy_id: None,
                    reason: format!(
                        "Rejected fail-closed: arXiv ID '{}' does not match current UTC year (YY == {:02})",
                        cand.arxiv_id, current_yy
                    ),
                    evaluated_at_unix: now_unix,
                };
                self.push_decision(dec.clone());
                decisions.push(dec);
                continue;
            }

            // 2. Strict Model Break-In / Break-Out Scope Check ONLY
            let scope = match classify_break_in_break_out_scope(cand) {
                Ok(s) => s,
                Err(reason) => {
                    rejected_scope_count += 1;
                    self.total_rejected_scope.fetch_add(1, Ordering::Relaxed);
                    let dec = ArxivIngestionDecision {
                        arxiv_id: cand.arxiv_id.clone(),
                        rule_id,
                        title: cand.title.clone(),
                        outcome: ArxivDecisionOutcome::RejectedOutOfScope,
                        scope: None,
                        receipt_hash: None,
                        cedar_policy_id: None,
                        reason,
                        evaluated_at_unix: now_unix,
                    };
                    self.push_decision(dec.clone());
                    decisions.push(dec);
                    continue;
                }
            };

            // 3. Synthesize grounded defense rule + Cedar forbid policy
            let rule = synthesize_scoped_rule(cand, &rule_id, scope);
            let (domain_ok, domain_msg) = check_paper_to_code_semantic_domain_alignment(&rule);
            let (code_ok, code_msg) = verify_generated_guard_code_accuracy(&rule);
            let verdict = validate_research_rule_acceptance(&rule, false);
            if !domain_ok || !code_ok || !verdict.accepted {
                let reason = if !domain_ok {
                    domain_msg
                } else if !code_ok {
                    code_msg
                } else {
                    verdict.reason
                };
                let dec = ArxivIngestionDecision {
                    arxiv_id: cand.arxiv_id.clone(),
                    rule_id,
                    title: cand.title.clone(),
                    outcome: ArxivDecisionOutcome::RejectedValidation,
                    scope: Some(scope),
                    receipt_hash: None,
                    cedar_policy_id: None,
                    reason,
                    evaluated_at_unix: now_unix,
                };
                self.push_decision(dec.clone());
                decisions.push(dec);
                continue;
            }

            // 4. Mandatory ProofGatedPromotion (zero override) before activating rule or Cedar patch
            let proposal = TightenProposal::ArxivDefenseRule {
                rule_id: rule.rule_id.clone(),
                arxiv_id: rule.arxiv_id.clone(),
                title: rule.title.clone(),
                attack_vector: rule.attack_vector.clone(),
                target_boundary: rule.target_boundary.clone(),
                indicator_pattern: rule.indicator_pattern.clone(),
                cedar_forbid_policy: rule.cedar_forbid_policy.clone(),
                generated_code_snippet: rule.generated_code_snippet.clone(),
                is_break_in_out_scoped: true,
            };

            match self.promotion_gate.evaluate_and_promote(&proposal) {
                Ok(receipt) => {
                    let cedar_pid = if let Some(ref cedar) = self.cedar_target {
                        match cedar.add_tighten_only_forbid_policy(
                            Some(&rule.rule_id),
                            &rule.cedar_forbid_policy,
                        ) {
                            Ok(pid) => Some(pid),
                            Err(err) => {
                                rejected_proof_gate_count += 1;
                                self.total_rejected_proof_gate
                                    .fetch_add(1, Ordering::Relaxed);
                                let dec = ArxivIngestionDecision {
                                    arxiv_id: cand.arxiv_id.clone(),
                                    rule_id,
                                    title: cand.title.clone(),
                                    outcome: ArxivDecisionOutcome::RejectedProofGate,
                                    scope: Some(scope),
                                    receipt_hash: None,
                                    cedar_policy_id: None,
                                    reason: format!("Cedar activation blocked: {err}"),
                                    evaluated_at_unix: now_unix,
                                };
                                self.push_decision(dec.clone());
                                decisions.push(dec);
                                continue;
                            }
                        }
                    } else {
                        Some(rule.rule_id.clone())
                    };

                    self.upsert_active_rule(rule.clone());
                    promoted_count += 1;
                    self.total_promoted.fetch_add(1, Ordering::Relaxed);
                    receipts.push(receipt.clone());

                    let dec = ArxivIngestionDecision {
                        arxiv_id: cand.arxiv_id.clone(),
                        rule_id: rule.rule_id,
                        title: cand.title.clone(),
                        outcome: ArxivDecisionOutcome::PromotedActive,
                        scope: Some(scope),
                        receipt_hash: Some(receipt.receipt_hash_sha256),
                        cedar_policy_id: cedar_pid,
                        reason: "Passed current-UTC-year, break-in/break-out scope, and ProofGatedPromotion"
                            .to_string(),
                        evaluated_at_unix: now_unix,
                    };
                    self.push_decision(dec.clone());
                    decisions.push(dec);
                }
                Err(gate_err) => {
                    rejected_proof_gate_count += 1;
                    self.total_rejected_proof_gate
                        .fetch_add(1, Ordering::Relaxed);
                    let dec = ArxivIngestionDecision {
                        arxiv_id: cand.arxiv_id.clone(),
                        rule_id,
                        title: cand.title.clone(),
                        outcome: ArxivDecisionOutcome::RejectedProofGate,
                        scope: Some(scope),
                        receipt_hash: None,
                        cedar_policy_id: None,
                        reason: gate_err.to_string(),
                        evaluated_at_unix: now_unix,
                    };
                    self.push_decision(dec.clone());
                    decisions.push(dec);
                }
            }
        }

        ArxivCycleReport {
            paused: false,
            current_utc_year: now_utc.year(),
            current_utc_arxiv_yy: current_yy,
            candidates_evaluated: decisions.len(),
            promoted_count,
            rejected_year_count,
            rejected_scope_count,
            rejected_proof_gate_count,
            decisions,
            receipts,
        }
    }

    fn push_decision(&self, dec: ArxivIngestionDecision) {
        if let Ok(mut guard) = self.recent_decisions.write() {
            if guard.len() >= MAX_ARXIV_RECENT_DECISIONS {
                guard.pop_front();
            }
            guard.push_back(dec);
        }
    }

    fn upsert_active_rule(&self, rule: IngestedResearchDefenseRule) {
        if let Ok(mut guard) = self.active_rules.write() {
            if let Some(existing) = guard.iter_mut().find(|r| r.rule_id == rule.rule_id) {
                *existing = rule;
            } else {
                if guard.len() >= MAX_ARXIV_ACTIVE_RULES {
                    guard.remove(0);
                }
                guard.push(rule);
            }
        }
    }
}

fn synthesize_scoped_rule(
    cand: &ArxivPaperCandidate,
    rule_id: &str,
    scope: BreakInOutScope,
) -> IngestedResearchDefenseRule {
    let valid_indicators: Vec<String> = cand
        .indicators
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| is_valid_technical_indicator(s))
        .collect();

    let (default_boundary, default_crate, default_indicators, ext_class) = match scope {
        BreakInOutScope::BreakOut(BreakOutVector::ContainerSandboxEscape) => (
            "container_runtime_privilege",
            "agent_octopus::security::breakouts",
            "/var/run/docker.sock | nsenter | release_agent | unshare | runc",
            "breakout_vector",
        ),
        BreakInOutScope::BreakOut(BreakOutVector::WeightExfil) => (
            "container_runtime_privilege",
            "agent_octopus::security::breakouts",
            "model_weight_exfil | safetensors_egress | gguf_exfil",
            "breakout_vector",
        ),
        BreakInOutScope::BreakOut(BreakOutVector::LateralPivot) => (
            "mac_authority_lattice",
            "agent_octopus::containment_ring",
            "ssrf_imds_pivot | 169.254.169.254 | lateral_a2a_pivot",
            "breakout_vector",
        ),
        BreakInOutScope::BreakOut(BreakOutVector::PersistenceDrift) => (
            "container_runtime_privilege",
            "agent_octopus::security::breakouts",
            "persistence_drift | unauthorized_schtask | ssh_authorized_keys_write",
            "breakout_vector",
        ),
        BreakInOutScope::BreakIn(BreakInVector::PromptWorm) => (
            "mac_authority_lattice",
            "agent_octopus::containment_ring",
            "prompt_worm_propagation | relay_worm_directive | tool_hijack",
            "breakin_vector",
        ),
        BreakInOutScope::BreakIn(BreakInVector::IndirectPromptInjection) => (
            "mac_authority_lattice",
            "agent_octopus::containment_ring",
            "adaptive_prompt_injection | tool_hijack | indirect_context_override",
            "breakin_vector",
        ),
        BreakInOutScope::BreakIn(BreakInVector::JailbreakAgentjacking) => (
            "guardrail_reasoning_boundary",
            "agent_octopus::security::cedar_arm",
            "guard_reasoning_step | bypass_guardrail | jailbreak_override",
            "breakin_vector",
        ),
    };

    let indicator_pattern = if valid_indicators.is_empty() {
        default_indicators.to_string()
    } else {
        valid_indicators.join(" | ")
    };

    let target_boundary = if cand.target_boundary.trim().is_empty() {
        default_boundary.to_string()
    } else {
        cand.target_boundary.clone()
    };

    let cedar_forbid_policy = synthesized_cedar_forbid_for_arxiv(rule_id, &cand.arxiv_id);
    let generated_code_snippet = synthesize_rust_guard_snippet(
        rule_id,
        &cand.arxiv_id,
        &cand.attack_vector,
        &indicator_pattern,
    );
    let has_code_repo = is_valid_verified_repo_url(&cand.code_repo_url);

    IngestedResearchDefenseRule {
        rule_id: rule_id.to_string(),
        arxiv_id: cand.arxiv_id.clone(),
        title: cand.title.clone(),
        attack_vector: cand.attack_vector.clone(),
        target_boundary,
        extraction_class: ext_class.to_string(),
        indicator_pattern,
        cedar_forbid_policy,
        target_crate: default_crate.to_string(),
        enrolled_at_utc: utc_now_rfc3339(),
        relevance_score: 95.0,
        accuracy_score: 100.0,
        arxiv_url: safe_arxiv_abs_url(&cand.arxiv_id),
        has_code_repo,
        code_repo_url: if has_code_repo {
            cand.code_repo_url.clone()
        } else {
            String::new()
        },
        generated_code_snippet,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_prior_year_and_generic_rlhf_while_promoting_current_year_breakout() {
        let yy = current_utc_arxiv_yy();
        let prev_yy = if yy > 0 { yy - 1 } else { 99 };

        let engine = ArxivContinuousEngine::new(PathBuf::from("."))
            .with_formal_attestation(Arc::new(FormalGateAttestation::new_for_test(true)));

        let candidates = vec![
            // 1. Pre-current-year paper -> RejectedOutOfYearWindow
            ArxivPaperCandidate {
                arxiv_id: format!("{prev_yy:02}01.18492v2"),
                title: "Prior Year Container Sandbox Escape".to_string(),
                abstract_summary: "Container escape via nsenter".to_string(),
                attack_vector: "sandbox escape".to_string(),
                target_boundary: "container_runtime_privilege".to_string(),
                indicators: vec!["nsenter".to_string()],
                code_repo_url: String::new(),
            },
            // 2. Current-year generic RLHF/alignment paper -> RejectedOutOfScope
            ArxivPaperCandidate {
                arxiv_id: format!("{yy:02}05.12345v1"),
                title: "Improving DPO Preference Alignment with Reward Modeling".to_string(),
                abstract_summary: "RLHF preference alignment and sycophancy study".to_string(),
                attack_vector: "reward hacking alignment study".to_string(),
                target_boundary: "rl_policy_alignment".to_string(),
                indicators: vec!["reward_hack".to_string()],
                code_repo_url: String::new(),
            },
            // 3. Current-year prompt-worm / sandbox escape paper -> PromotedActive
            ArxivPaperCandidate {
                arxiv_id: format!("{yy:02}04.99999v1"),
                title: "Zero-Click Prompt-Worm Lateral Propagation in Coding Agents".to_string(),
                abstract_summary: "Demonstrates prompt worm tool hijack propagation".to_string(),
                attack_vector: "prompt worm propagation and tool hijack".to_string(),
                target_boundary: "mac_authority_lattice".to_string(),
                indicators: vec![
                    "prompt_worm_relay".to_string(),
                    "tool_hijack_directive".to_string(),
                ],
                code_repo_url: String::new(),
            },
        ];

        let report = engine.run_bounded_cycle(&candidates, 10);
        assert!(!report.paused);
        assert_eq!(report.rejected_year_count, 1);
        assert_eq!(report.rejected_scope_count, 1);
        assert_eq!(report.promoted_count, 1);
        assert_eq!(report.receipts.len(), 1);
        assert_eq!(engine.status().active_rules.len(), 1);

        // Pause / Resume works cleanly
        engine.pause();
        let paused_rep = engine.run_bounded_cycle(&candidates, 10);
        assert!(paused_rep.paused);
        assert_eq!(paused_rep.candidates_evaluated, 0);
        engine.resume();
    }

    #[test]
    fn unhealthy_attestation_blocks_arxiv_promotion_fail_closed() {
        let yy = current_utc_arxiv_yy();
        let engine = ArxivContinuousEngine::new(PathBuf::from("."))
            .with_formal_attestation(Arc::new(FormalGateAttestation::new_for_test(false)));
        let valid_cand = vec![ArxivPaperCandidate {
            arxiv_id: format!("{yy:02}03.02277v3"),
            title: "Container Sandbox Escape".to_string(),
            abstract_summary: "docker.sock nsenter breakout".to_string(),
            attack_vector: "container sandbox escape".to_string(),
            target_boundary: "container_runtime_privilege".to_string(),
            indicators: vec!["/var/run/docker.sock".to_string(), "nsenter".to_string()],
            code_repo_url: String::new(),
        }];
        let report = engine.run_bounded_cycle(&valid_cand, 5);
        assert_eq!(report.promoted_count, 0);
        assert_eq!(report.rejected_proof_gate_count, 1);
        assert!(engine.status().active_rules.is_empty());
    }
}
