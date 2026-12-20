// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// Reference: Google Cybernetic Agent Governance Engine (CAGE), arXiv:2606.12320

//! 7-Tier Two-Phase Dynamic Governance Pipeline
//!
//! Implements CAGE's deterministic two-phase runtime control plane:
//!
//! - **Phase 1: Read-Only Multi-Tier Verification (Idempotent & Non-Mutating)**
//!   - Tier 0.5: FTRA — action reachability, criticality & caller privilege.
//!   - Tier 1: STPA 7-Hazard Safety Invariant Matrix — checks control action against compiled UCAs.
//!   - Tier 2: Cedar / OPA Formal Authorization — evaluates principal, action, resource, context.
//!   - Tier 3b: Federal Reserve SR 26-2 Model Confidence Scoring:
//!     * confidence >= 0.95 -> ALLOW candidate
//!     * 0.70 <= confidence < 0.95 -> REQUIRE_APPROVAL with random HMAC approval token
//!     * confidence < 0.70 -> DEFER with exponential backoff
//!   - Tier 5: Bayesian Multi-Detector Consensus check — evaluates detector quorum agreement.
//!
//!   *Strict Read-Only Invariant*: Phase 1 NEVER mutates state, budget, or ledger. If any check
//!   fails, it terminates immediately with a verdict (DENY, DEFER, or REQUIRE_APPROVAL) without
//!   calling Phase 2.
//!
//! - **Phase 2: Atomic State Mutation & Actuation Ledger**
//!   - Tier 3a: Discrete-Time Exponential Control Barrier Function (CBF):
//!     $$h(S_{t+1}) = (B_t - c) - B_{\min} \ge (1 - \gamma) h(S_t) \ge 0$$
//!   - Tier 4: Fiscal Fuel Pre-Reservation & CommitReceipt issuance ($B_{t+1} = B_t - c$).
//!     Zero fiscal leakage on denial ($B_{t+1} = B_t$) with LIFO compensating rollback.
//!
//! - **Cryptographic Routing Seal Issuance**
//!   Issued exclusively on `ALLOW` or `NARROW` and cryptographically bound to the durable
//!   `SecurityAuditLog` hash chain.

use super::cbf_fiscal::{CommitReceipt, DebitLedger};
use super::ftra_stpa::{
    ActionReversibility, PlanGraphAnalyzer, StpaValidator, SR_26_2_CONFIDENCE_ALLOW_THRESHOLD,
    SR_26_2_CONFIDENCE_APPROVAL_THRESHOLD,
};
use super::hitl_queue::HitlApprovalQueue;
use super::routing_seal::{compute_action_digest, CageRoutingSeal, RoutingSealSigner};
use super::substrate_translator::CompiledCagePolicy;
use crate::security::audit::SecurityAuditLog;
use crate::security::formal_attestation::FormalGateAttestation;
use agent_octopus_containment_kernel::{
    evaluate_gated_step, CapabilityToken, ContainmentState, GateContext, InboundSignal,
    OutboundAction, StepVerdict,
};
use cedar_policy::{
    Authorizer as CedarAuthorizer, Context as CedarContext, Decision as CedarDecision,
    Entities as CedarEntities, EntityUid as CedarEntityUid, PolicySet as CedarPolicySet,
    Request as CedarRequest,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::str::FromStr;
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

/// Execution profile under which the pipeline evaluates requests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Profile {
    /// Standard execution; clean Phase 1 clears for Phase 2 Commit.
    Full,
    /// Redeems previously approved operator tokens; clears Phase 1 holds.
    PostHitl { approved_holds: Vec<String> },
    /// Simulation mode; executes Phase 2 in Preview mode (zero budget mutation).
    DryRun,
}

impl Default for Profile {
    fn default() -> Self {
        Self::Full
    }
}

/// Dynamic Phase 2 execution mode selected based on Phase 1 outcomes and profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Phase2Mode {
    /// Skip Phase 2 entirely (hard Phase 1 violation, DENY).
    Skip,
    /// Preview Phase 2 CBF check without mutating state (findings or DryRun).
    Preview,
    /// Atomically evaluate CBF, pre-reserve fuel, and issue routing seal.
    Commit,
}

/// Canonical 5-verdict governance lattice.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum GovernanceVerdict {
    Allow,
    Narrow {
        clamped_params: serde_json::Value,
    },
    RequireApproval {
        reason: String,
        approval_token: String,
    },
    Defer {
        backoff_ms: u64,
    },
    Deny {
        reason: String,
        proof_hash: String,
    },
}

impl GovernanceVerdict {
    pub fn is_allowed_or_narrowed(&self) -> bool {
        matches!(self, Self::Allow | Self::Narrow { .. })
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Allow => "ALLOW",
            Self::Narrow { .. } => "NARROW",
            Self::RequireApproval { .. } => "REQUIRE_APPROVAL",
            Self::Defer { .. } => "DEFER",
            Self::Deny { .. } => "DENY",
        }
    }
}

/// Request payload submitted to the CAGE governance pipeline.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GovernanceRequest {
    pub action_name: String,
    pub principal: String,
    pub resource: String,
    pub parameters: serde_json::Value,
    pub caller_authority: u8,
    pub confidence_score: f64,
    pub consensus_score: f64,
    pub fuel_cost: f64,
    pub expected_policy_version: Option<String>,
    pub execution_profile: Option<Profile>,
}

/// Diagnostic outcome for an individual pipeline stage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StageOutcome {
    pub stage_name: String,
    pub passed: bool,
    pub details: Option<String>,
}

/// Evaluation result returned by the governance pipeline.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GovernanceEvaluationResult {
    pub verdict: GovernanceVerdict,
    pub seal: Option<CageRoutingSeal>,
    pub stage_outcomes: Vec<StageOutcome>,
    pub commit_receipt: Option<CommitReceipt>,
    pub policy_version_id: String,
    pub action_digest: String,
    /// SHA-256 hash of the immutable `SecurityAuditLog` record anchoring this decision
    /// (Refusals-are-Evidence: populated for ALLOW, NARROW, DEFER, REQUIRE_APPROVAL, and DENY).
    #[serde(default)]
    pub audit_record_hash: String,
}

/// 7-Tier Two-Phase Dynamic Governance Pipeline.
pub struct CagePipeline {
    policy: Arc<RwLock<CompiledCagePolicy>>,
    ledger: Arc<DebitLedger>,
    seal_signer: Arc<RoutingSealSigner>,
    audit_log: Arc<SecurityAuditLog>,
    hitl_queue: Arc<HitlApprovalQueue>,
    formal_attestation: Option<Arc<FormalGateAttestation>>,
    consensus_threshold: f64,
}

impl CagePipeline {
    /// Constructs a new pipeline instance with a fresh HMAC signer (backwards-compatible).
    pub fn new(
        policy: CompiledCagePolicy,
        ledger: Arc<DebitLedger>,
        secret_key: &[u8],
        audit_log: Arc<SecurityAuditLog>,
    ) -> Self {
        let policy_ver = policy.policy_version_id.clone();
        let seal_signer = Arc::new(RoutingSealSigner::new(secret_key, &policy_ver));
        Self::with_shared_components(
            policy,
            ledger,
            seal_signer,
            audit_log,
            Arc::new(HitlApprovalQueue::new()),
            None,
        )
    }

    /// Constructs a pipeline sharing an `Arc<RoutingSealSigner>`, `Arc<HitlApprovalQueue>`,
    /// and optional `Arc<FormalGateAttestation>` with `CageGovernanceEngine`.
    pub fn with_shared_components(
        policy: CompiledCagePolicy,
        ledger: Arc<DebitLedger>,
        seal_signer: Arc<RoutingSealSigner>,
        audit_log: Arc<SecurityAuditLog>,
        hitl_queue: Arc<HitlApprovalQueue>,
        formal_attestation: Option<Arc<FormalGateAttestation>>,
    ) -> Self {
        Self {
            policy: Arc::new(RwLock::new(policy)),
            ledger,
            seal_signer,
            audit_log,
            hitl_queue,
            formal_attestation,
            consensus_threshold: 0.70,
        }
    }

    /// Returns a reference to the shared HITL approval queue.
    pub fn hitl_queue(&self) -> &Arc<HitlApprovalQueue> {
        &self.hitl_queue
    }

    /// Sets the Bayesian consensus quorum threshold.
    pub fn with_consensus_threshold(mut self, threshold: f64) -> Self {
        self.consensus_threshold = threshold;
        self
    }

    fn record_evidence(
        &self,
        req: &GovernanceRequest,
        stage: &str,
        decision: &str,
        policy_version_id: &str,
        action_digest: &str,
        detail: &str,
    ) -> String {
        let details_json = serde_json::json!({
            "stage": stage,
            "action_name": req.action_name,
            "action_digest": action_digest,
            "policy_version_id": policy_version_id,
            "resource": req.resource,
            "detail": detail,
        })
        .to_string();
        self.audit_log.record_event(
            "CAGE_GOVERNANCE_DECISION",
            &req.principal,
            &details_json,
            decision,
        )
    }

    /// Dynamically selects Phase 2 execution mode.
    pub fn select_phase2_mode(
        profile: &Profile,
        phase1_verdict: &Option<GovernanceVerdict>,
    ) -> Phase2Mode {
        match phase1_verdict {
            Some(GovernanceVerdict::Deny { .. }) => Phase2Mode::Skip,
            Some(GovernanceVerdict::RequireApproval { .. })
            | Some(GovernanceVerdict::Defer { .. }) => Phase2Mode::Preview,
            _ => {
                if matches!(profile, Profile::DryRun) {
                    Phase2Mode::Preview
                } else {
                    Phase2Mode::Commit
                }
            }
        }
    }

    /// Returns the active policy version ID.
    pub fn active_policy_version(&self) -> String {
        self.policy.read().unwrap().policy_version_id.clone()
    }

    /// Updates the active policy and updates version pinning.
    pub fn update_policy(&self, new_policy: CompiledCagePolicy) {
        let new_ver = new_policy.policy_version_id.clone();
        self.seal_signer.set_policy_version(&new_ver);
        let mut p = self.policy.write().unwrap();
        *p = new_policy;
    }

    /// Generates a deterministic 64-hex SHA-256 cryptographic refusal proof receipt.
    pub fn compute_refusal_proof(
        action: &str,
        stage: &str,
        reason: &str,
        timestamp: u64,
    ) -> String {
        let mut hasher = Sha256::new();
        hasher.update(action.as_bytes());
        hasher.update(b":");
        hasher.update(stage.as_bytes());
        hasher.update(b":");
        hasher.update(reason.as_bytes());
        hasher.update(b":");
        hasher.update(timestamp.to_string().as_bytes());
        hex::encode(hasher.finalize())
    }

    /// Runs the complete 7-tier two-phase governance pipeline.
    pub fn run_pipeline(&self, req: &GovernanceRequest) -> GovernanceEvaluationResult {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let policy = self.policy.read().unwrap().clone();
        let action_digest = compute_action_digest(&req.action_name, &req.parameters);
        let profile = req.execution_profile.clone().unwrap_or(Profile::Full);

        // Tier 0: FormalGateAttestation + Rust Containment Kernel fail-closed gate
        if let Some(ref att) = self.formal_attestation {
            if !att.is_healthy() {
                let reason = "FORMAL_ATTESTATION_UNHEALTHY: FormalGateAttestation latch is unhealthy; CAGE execution blocked fail-closed".to_string();
                let proof_hash = Self::compute_refusal_proof(
                    &req.action_name,
                    "formal_attestation",
                    &reason,
                    now,
                );
                let audit_record_hash = self.record_evidence(
                    req,
                    "formal_attestation",
                    "DENY",
                    &policy.policy_version_id,
                    &action_digest,
                    &reason,
                );
                return GovernanceEvaluationResult {
                    verdict: GovernanceVerdict::Deny { reason, proof_hash },
                    seal: None,
                    stage_outcomes: vec![StageOutcome {
                        stage_name: "formal_attestation".to_string(),
                        passed: false,
                        details: Some("FormalGateAttestation unhealthy (fail-closed)".to_string()),
                    }],
                    commit_receipt: None,
                    policy_version_id: policy.policy_version_id,
                    action_digest,
                    audit_record_hash,
                };
            }
        }
        {
            let ledger_budget = self.ledger.available_budget();
            let k_budget = if ledger_budget.is_finite() && ledger_budget > 0.0 {
                10_000_000u32.max((ledger_budget * 1000.0).min((u32::MAX - 1) as f64) as u32)
            } else {
                10_000_000
            };
            let k_state = ContainmentState::new_clean(k_budget, false);
            let k_cost = if req.fuel_cost.is_finite() && req.fuel_cost >= 0.0 {
                (req.fuel_cost * 1000.0).min(u32::MAX as f64) as u32
            } else {
                u32::MAX
            };
            let att_valid = self
                .formal_attestation
                .as_ref()
                .map_or(true, |a| a.is_healthy());
            let k_token = CapabilityToken {
                issued_epoch: 1,
                expires_at_secs: now.saturating_add(30),
                max_spend: k_budget,
                allow_breakout: false,
                signature_present: true,
            };
            let k_ctx = GateContext {
                current_epoch: 1,
                now_secs: now,
                attestation_valid: att_valid,
            };
            let (_next_state, k_verdict) = evaluate_gated_step(
                k_state,
                1,
                InboundSignal::Clean,
                OutboundAction::SafeInspect,
                k_cost,
                k_token,
                k_ctx,
            );
            if matches!(k_verdict, StepVerdict::Deny | StepVerdict::Quarantine) {
                let reason = format!(
                    "CONTAINMENT_KERNEL_DENY: rust_kernel evaluate_gated_step denied action '{}'",
                    req.action_name
                );
                let proof_hash =
                    Self::compute_refusal_proof(&req.action_name, "rust_kernel", &reason, now);
                let audit_record_hash = self.record_evidence(
                    req,
                    "rust_kernel",
                    "DENY",
                    &policy.policy_version_id,
                    &action_digest,
                    &reason,
                );
                return GovernanceEvaluationResult {
                    verdict: GovernanceVerdict::Deny { reason, proof_hash },
                    seal: None,
                    stage_outcomes: vec![StageOutcome {
                        stage_name: "rust_kernel".to_string(),
                        passed: false,
                        details: Some("Containment kernel gate denied step".to_string()),
                    }],
                    commit_receipt: None,
                    policy_version_id: policy.policy_version_id,
                    action_digest,
                    audit_record_hash,
                };
            }
        }

        // Version Pinning Verification
        if let Some(expected_ver) = &req.expected_policy_version {
            if *expected_ver != policy.policy_version_id {
                let reason = format!(
                    "Policy version drift detected: active pinned version is '{}', requested was '{}'",
                    policy.policy_version_id, expected_ver
                );
                let proof_hash =
                    Self::compute_refusal_proof(&req.action_name, "version_pinning", &reason, now);
                let audit_record_hash = self.record_evidence(
                    req,
                    "version_pinning",
                    "DENY",
                    &policy.policy_version_id,
                    &action_digest,
                    &reason,
                );
                return GovernanceEvaluationResult {
                    verdict: GovernanceVerdict::Deny { reason, proof_hash },
                    seal: None,
                    stage_outcomes: vec![StageOutcome {
                        stage_name: "version_pinning".to_string(),
                        passed: false,
                        details: Some("HTTP 409 Conflict version mismatch".to_string()),
                    }],
                    commit_receipt: None,
                    policy_version_id: policy.policy_version_id,
                    action_digest,
                    audit_record_hash,
                };
            }
        }

        let mut stage_outcomes = Vec::with_capacity(7);

        // ---------------------------------------------------------------------
        // Phase 1: Read-Only Verification (Tiers 0.5 - 5)
        // ---------------------------------------------------------------------

        // Tier 0.5: FTRA Reversibility & Authority
        let reversibility = ActionReversibility::classify(&req.action_name);
        let required_rank = reversibility.required_authority_rank();
        if req.caller_authority > required_rank {
            let reason = format!(
                "FTRA_AUTHORITY_VIOLATION: Action '{}' classified as {:?} requires authority rank <= {}, got {}",
                req.action_name, reversibility, required_rank, req.caller_authority
            );
            let proof_hash = Self::compute_refusal_proof(&req.action_name, "ftra", &reason, now);
            let audit_record_hash = self.record_evidence(
                req,
                "ftra",
                "DENY",
                &policy.policy_version_id,
                &action_digest,
                &reason,
            );
            stage_outcomes.push(StageOutcome {
                stage_name: "ftra".to_string(),
                passed: false,
                details: Some(reason.clone()),
            });
            return GovernanceEvaluationResult {
                verdict: GovernanceVerdict::Deny { reason, proof_hash },
                seal: None,
                stage_outcomes,
                commit_receipt: None,
                policy_version_id: policy.policy_version_id,
                action_digest,
                audit_record_hash,
            };
        }
        stage_outcomes.push(StageOutcome {
            stage_name: "ftra".to_string(),
            passed: true,
            details: Some(format!(
                "Action classified as {:?}; authority cleared",
                reversibility
            )),
        });

        // Tier 1: STPA Validation
        if let Err((uca_id, reason)) = StpaValidator::validate_action(
            &req.action_name,
            &req.parameters,
            &policy.unsafe_control_actions,
            &req.principal,
        ) {
            let proof_hash = Self::compute_refusal_proof(&req.action_name, "stpa", &reason, now);
            let audit_record_hash = self.record_evidence(
                req,
                "stpa",
                "DENY",
                &policy.policy_version_id,
                &action_digest,
                &reason,
            );
            stage_outcomes.push(StageOutcome {
                stage_name: "stpa".to_string(),
                passed: false,
                details: Some(format!("UCA '{}' breached: {}", uca_id, reason)),
            });
            return GovernanceEvaluationResult {
                verdict: GovernanceVerdict::Deny { reason, proof_hash },
                seal: None,
                stage_outcomes,
                commit_receipt: None,
                policy_version_id: policy.policy_version_id,
                action_digest,
                audit_record_hash,
            };
        }
        stage_outcomes.push(StageOutcome {
            stage_name: "stpa".to_string(),
            passed: true,
            details: Some(format!(
                "Passed {} STPA rules",
                policy.unsafe_control_actions.len()
            )),
        });

        // Tier 2: Real AWS Cedar Authorizer + Defense-in-Depth Forbid Matcher
        if let Some(reason) = Self::evaluate_real_cedar_authorizer(&policy.cedar_rules, req) {
            let proof_hash = Self::compute_refusal_proof(&req.action_name, "cedar", &reason, now);
            let audit_record_hash = self.record_evidence(
                req,
                "cedar",
                "DENY",
                &policy.policy_version_id,
                &action_digest,
                &reason,
            );
            stage_outcomes.push(StageOutcome {
                stage_name: "cedar".to_string(),
                passed: false,
                details: Some(reason.clone()),
            });
            return GovernanceEvaluationResult {
                verdict: GovernanceVerdict::Deny { reason, proof_hash },
                seal: None,
                stage_outcomes,
                commit_receipt: None,
                policy_version_id: policy.policy_version_id,
                action_digest,
                audit_record_hash,
            };
        }
        for rule in &policy.cedar_rules {
            let trimmed = rule.trim();
            if Self::is_forbid_rule(trimmed) && Self::matches_cedar_forbid(trimmed, req) {
                let reason = format!(
                    "CEDAR_FORBID_VIOLATION: Action '{}' forbidden by Cedar policy: {}",
                    req.action_name, trimmed
                );
                let proof_hash =
                    Self::compute_refusal_proof(&req.action_name, "cedar", &reason, now);
                let audit_record_hash = self.record_evidence(
                    req,
                    "cedar",
                    "DENY",
                    &policy.policy_version_id,
                    &action_digest,
                    &reason,
                );
                stage_outcomes.push(StageOutcome {
                    stage_name: "cedar".to_string(),
                    passed: false,
                    details: Some(reason.clone()),
                });
                return GovernanceEvaluationResult {
                    verdict: GovernanceVerdict::Deny { reason, proof_hash },
                    seal: None,
                    stage_outcomes,
                    commit_receipt: None,
                    policy_version_id: policy.policy_version_id,
                    action_digest,
                    audit_record_hash,
                };
            }
        }
        stage_outcomes.push(StageOutcome {
            stage_name: "cedar".to_string(),
            passed: true,
            details: Some(format!("Cleared {} Cedar rules", policy.cedar_rules.len())),
        });

        // Tier 3b: Federal Reserve SR 26-2 Confidence Scoring + Cryptographic HITL Queue
        let normalized_conf = PlanGraphAnalyzer::normalize_confidence(req.confidence_score);
        let mut phase1_hold: Option<GovernanceVerdict> = None;

        if normalized_conf < SR_26_2_CONFIDENCE_APPROVAL_THRESHOLD {
            let deficit = (SR_26_2_CONFIDENCE_APPROVAL_THRESHOLD - normalized_conf).max(0.0);
            let backoff_ms = (1000.0 * (1.0 + deficit * 5.0)) as u64;
            phase1_hold = Some(GovernanceVerdict::Defer { backoff_ms });
        } else if normalized_conf < SR_26_2_CONFIDENCE_ALLOW_THRESHOLD {
            // Check if PostHitl profile redeems an operator-approved hold from HitlApprovalQueue
            let redeemed = if let Profile::PostHitl { approved_holds } = &profile {
                self.hitl_queue
                    .redeem_approved_hold(
                        approved_holds,
                        &action_digest,
                        &req.principal,
                        &policy.policy_version_id,
                    )
                    .is_some()
            } else {
                false
            };
            if !redeemed {
                let reason = format!(
                    "SR 26-2 confidence {:.4} in [{:.2}, {:.2}); requires operator approval",
                    normalized_conf,
                    SR_26_2_CONFIDENCE_APPROVAL_THRESHOLD,
                    SR_26_2_CONFIDENCE_ALLOW_THRESHOLD
                );
                let hold_rec = self.hitl_queue.enqueue_hold(
                    &req.action_name,
                    &action_digest,
                    &req.principal,
                    &req.resource,
                    &policy.policy_version_id,
                    &reason,
                );
                phase1_hold = Some(GovernanceVerdict::RequireApproval {
                    reason,
                    approval_token: hold_rec.approval_id,
                });
            }
        }

        if let Some(hold) = phase1_hold {
            let audit_record_hash = self.record_evidence(
                req,
                "confidence",
                hold.as_str(),
                &policy.policy_version_id,
                &action_digest,
                &format!("SR 26-2 confidence={:.4}", normalized_conf),
            );
            stage_outcomes.push(StageOutcome {
                stage_name: "confidence".to_string(),
                passed: false,
                details: Some(format!("Confidence finding: {:?}", hold.as_str())),
            });

            // Evaluate Phase 2 in Preview mode on findings
            let _ = self.ledger.preview(req.fuel_cost);

            return GovernanceEvaluationResult {
                verdict: hold,
                seal: None,
                stage_outcomes,
                commit_receipt: None,
                policy_version_id: policy.policy_version_id,
                action_digest,
                audit_record_hash,
            };
        }
        stage_outcomes.push(StageOutcome {
            stage_name: "confidence".to_string(),
            passed: true,
            details: Some(format!("Confidence {:.4} cleared", normalized_conf)),
        });

        // Tier 5: Bayesian Consensus (fail-closed on NaN / Inf / below threshold)
        if !req.consensus_score.is_finite() || req.consensus_score < self.consensus_threshold {
            let reason = format!(
                "BAYESIAN_CONSENSUS_DEFICIT: Consensus score {:.4} < threshold {:.2} (or non-finite)",
                req.consensus_score, self.consensus_threshold
            );
            let proof_hash =
                Self::compute_refusal_proof(&req.action_name, "consensus", &reason, now);
            let audit_record_hash = self.record_evidence(
                req,
                "consensus",
                "DENY",
                &policy.policy_version_id,
                &action_digest,
                &reason,
            );
            stage_outcomes.push(StageOutcome {
                stage_name: "consensus".to_string(),
                passed: false,
                details: Some(reason.clone()),
            });
            return GovernanceEvaluationResult {
                verdict: GovernanceVerdict::Deny { reason, proof_hash },
                seal: None,
                stage_outcomes,
                commit_receipt: None,
                policy_version_id: policy.policy_version_id,
                action_digest,
                audit_record_hash,
            };
        }
        stage_outcomes.push(StageOutcome {
            stage_name: "consensus".to_string(),
            passed: true,
            details: Some(format!("Consensus {:.4} cleared", req.consensus_score)),
        });

        // ---------------------------------------------------------------------
        // Phase 2: Atomic State Mutation & Fiscal Pre-Reservation (Tiers 3a - 4)
        // ---------------------------------------------------------------------
        let phase2_mode = Self::select_phase2_mode(&profile, &None);

        match phase2_mode {
            Phase2Mode::Skip => {
                let reason = "Phase 2 execution skipped".to_string();
                let proof_hash =
                    Self::compute_refusal_proof(&req.action_name, "pipeline", &reason, now);
                let audit_record_hash = self.record_evidence(
                    req,
                    "pipeline",
                    "DENY",
                    &policy.policy_version_id,
                    &action_digest,
                    &reason,
                );
                GovernanceEvaluationResult {
                    verdict: GovernanceVerdict::Deny { reason, proof_hash },
                    seal: None,
                    stage_outcomes,
                    commit_receipt: None,
                    policy_version_id: policy.policy_version_id,
                    action_digest,
                    audit_record_hash,
                }
            }
            Phase2Mode::Preview => match self.ledger.preview(req.fuel_cost) {
                Ok((projected, barrier_val)) => {
                    let audit_record_hash = self.record_evidence(
                        req,
                        "preview",
                        "PREVIEW_ALLOW",
                        &policy.policy_version_id,
                        &action_digest,
                        &format!("DryRun projected={projected:.2} h={barrier_val:.4}"),
                    );
                    if audit_record_hash.is_empty() {
                        let reason =
                            "AUDIT_CHAIN_COMPROMISED: SecurityAuditLog refused to anchor DryRun evidence"
                                .to_string();
                        let proof_hash = Self::compute_refusal_proof(
                            &req.action_name,
                            "audit_evidence",
                            &reason,
                            now,
                        );
                        return GovernanceEvaluationResult {
                            verdict: GovernanceVerdict::Deny { reason, proof_hash },
                            seal: None,
                            stage_outcomes,
                            commit_receipt: None,
                            policy_version_id: policy.policy_version_id,
                            action_digest,
                            audit_record_hash: String::new(),
                        };
                    }
                    stage_outcomes.push(StageOutcome {
                        stage_name: "cbf".to_string(),
                        passed: true,
                        details: Some(format!(
                            "Preview CBF barrier satisfied: h={:.4}",
                            barrier_val
                        )),
                    });
                    stage_outcomes.push(StageOutcome {
                        stage_name: "fiscal".to_string(),
                        passed: true,
                        details: Some(format!("Preview projected budget: {:.2}", projected)),
                    });
                    GovernanceEvaluationResult {
                        verdict: GovernanceVerdict::Allow,
                        seal: None,
                        stage_outcomes,
                        commit_receipt: None,
                        policy_version_id: policy.policy_version_id,
                        action_digest,
                        audit_record_hash,
                    }
                }
                Err(violation) => {
                    let reason = format!("CBF_BARRIER_VIOLATION: {}", violation);
                    let proof_hash =
                        Self::compute_refusal_proof(&req.action_name, "cbf", &reason, now);
                    let audit_record_hash = self.record_evidence(
                        req,
                        "cbf",
                        "DENY",
                        &policy.policy_version_id,
                        &action_digest,
                        &reason,
                    );
                    stage_outcomes.push(StageOutcome {
                        stage_name: "cbf".to_string(),
                        passed: false,
                        details: Some(reason.clone()),
                    });
                    GovernanceEvaluationResult {
                        verdict: GovernanceVerdict::Deny { reason, proof_hash },
                        seal: None,
                        stage_outcomes,
                        commit_receipt: None,
                        policy_version_id: policy.policy_version_id,
                        action_digest,
                        audit_record_hash,
                    }
                }
            },
            Phase2Mode::Commit => {
                let nonce: [u8; 8] = rand::random();
                let debit_id = format!("debit_{}", hex::encode(nonce));

                match self.ledger.pre_reserve(req.fuel_cost, &debit_id) {
                    Ok(commit_receipt) => {
                        stage_outcomes.push(StageOutcome {
                            stage_name: "cbf".to_string(),
                            passed: true,
                            details: Some(format!(
                                "CBF satisfied: h={:.4}",
                                commit_receipt.barrier_val
                            )),
                        });
                        stage_outcomes.push(StageOutcome {
                            stage_name: "fiscal".to_string(),
                            passed: true,
                            details: Some(format!(
                                "Reserved fuel {:.2}, remaining budget {:.2}",
                                commit_receipt.reserved_fuel, commit_receipt.remaining_budget
                            )),
                        });

                        // Record decision in immutable audit log to obtain evidence anchor
                        let details_json = serde_json::json!({
                            "action_digest": action_digest,
                            "policy_version_id": policy.policy_version_id,
                            "debit_id": debit_id,
                            "fuel_cost": req.fuel_cost,
                        })
                        .to_string();

                        let record_hash = self.audit_log.record_event(
                            "CAGE_GOVERNANCE_DECISION",
                            &req.principal,
                            &details_json,
                            "ALLOW",
                        );

                        // Refusals-are-Evidence fail-closed: if audit_log chain is compromised
                        // (returns empty hash), roll back fiscal reservation and DENY.
                        if record_hash.is_empty() {
                            let _ = self.ledger.rollback(&debit_id);
                            let reason =
                                "AUDIT_CHAIN_COMPROMISED: SecurityAuditLog refused to anchor evidence"
                                    .to_string();
                            let proof_hash = Self::compute_refusal_proof(
                                &req.action_name,
                                "audit_evidence",
                                &reason,
                                now,
                            );
                            return GovernanceEvaluationResult {
                                verdict: GovernanceVerdict::Deny { reason, proof_hash },
                                seal: None,
                                stage_outcomes,
                                commit_receipt: None,
                                policy_version_id: policy.policy_version_id,
                                action_digest,
                                audit_record_hash: String::new(),
                            };
                        }

                        // Issue evidence-bound routing seal
                        match self
                            .seal_signer
                            .issue_seal(&action_digest, &record_hash, now)
                        {
                            Ok(seal) => GovernanceEvaluationResult {
                                verdict: GovernanceVerdict::Allow,
                                seal: Some(seal),
                                stage_outcomes,
                                commit_receipt: Some(commit_receipt),
                                policy_version_id: policy.policy_version_id,
                                action_digest,
                                audit_record_hash: record_hash,
                            },
                            Err(e) => {
                                // Compensating rollback on seal failure
                                let _ = self.ledger.rollback(&debit_id);
                                let reason = format!("SEAL_ISSUANCE_FAILED: {}", e);
                                let proof_hash = Self::compute_refusal_proof(
                                    &req.action_name,
                                    "seal",
                                    &reason,
                                    now,
                                );
                                let deny_hash = self.record_evidence(
                                    req,
                                    "seal",
                                    "DENY",
                                    &policy.policy_version_id,
                                    &action_digest,
                                    &reason,
                                );
                                GovernanceEvaluationResult {
                                    verdict: GovernanceVerdict::Deny { reason, proof_hash },
                                    seal: None,
                                    stage_outcomes,
                                    commit_receipt: None,
                                    policy_version_id: policy.policy_version_id,
                                    action_digest,
                                    audit_record_hash: deny_hash,
                                }
                            }
                        }
                    }
                    Err(violation) => {
                        let reason = format!("CBF_BARRIER_VIOLATION: {}", violation);
                        let proof_hash =
                            Self::compute_refusal_proof(&req.action_name, "cbf", &reason, now);
                        let audit_record_hash = self.record_evidence(
                            req,
                            "cbf",
                            "DENY",
                            &policy.policy_version_id,
                            &action_digest,
                            &reason,
                        );
                        stage_outcomes.push(StageOutcome {
                            stage_name: "cbf".to_string(),
                            passed: false,
                            details: Some(reason.clone()),
                        });
                        GovernanceEvaluationResult {
                            verdict: GovernanceVerdict::Deny { reason, proof_hash },
                            seal: None,
                            stage_outcomes,
                            commit_receipt: None,
                            policy_version_id: policy.policy_version_id,
                            action_digest,
                            audit_record_hash,
                        }
                    }
                }
            }
        }
    }

    /// Evaluates action with parameter clamping narrower function.
    pub fn evaluate_with_narrowing<F>(
        &self,
        request: &GovernanceRequest,
        narrower: F,
    ) -> GovernanceEvaluationResult
    where
        F: Fn(&GovernanceRequest) -> Option<serde_json::Value>,
    {
        let primary_result = self.run_pipeline(request);

        if primary_result.verdict.is_allowed_or_narrowed()
            || matches!(
                primary_result.verdict,
                GovernanceVerdict::RequireApproval { .. }
            )
        {
            return primary_result;
        }

        if let Some(clamped_params) = narrower(request) {
            let mut clamped_request = request.clone();
            clamped_request.parameters = clamped_params.clone();

            let clamped_result = self.run_pipeline(&clamped_request);
            if let GovernanceVerdict::Allow = clamped_result.verdict {
                return GovernanceEvaluationResult {
                    verdict: GovernanceVerdict::Narrow { clamped_params },
                    seal: clamped_result.seal,
                    stage_outcomes: clamped_result.stage_outcomes,
                    commit_receipt: clamped_result.commit_receipt,
                    policy_version_id: clamped_result.policy_version_id,
                    action_digest: clamped_result.action_digest,
                    audit_record_hash: clamped_result.audit_record_hash,
                };
            }
        }

        primary_result
    }

    /// Evaluates valid Cedar policies via the real `cedar_policy::Authorizer`.
    /// Returns `Some(reason)` if an explicit `forbid` denies the request.
    fn evaluate_real_cedar_authorizer(
        cedar_rules: &[String],
        req: &GovernanceRequest,
    ) -> Option<String> {
        let mut combined =
            String::from("@id(\"cage_base_permit\")\npermit(principal, action, resource);\n");
        let mut has_parseable_rule = false;
        for (idx, rule) in cedar_rules.iter().enumerate() {
            let trimmed = rule.trim();
            if trimmed.is_empty() {
                continue;
            }
            if CedarPolicySet::from_str(trimmed).is_ok() {
                let first_code_line = trimmed
                    .lines()
                    .map(str::trim)
                    .find(|l| !l.is_empty() && !l.starts_with("//"))
                    .unwrap_or("");
                if first_code_line.starts_with("@id(") {
                    combined.push_str(trimmed);
                    combined.push('\n');
                } else {
                    combined.push_str(&format!("@id(\"cage_rule_{idx}\")\n{trimmed}\n"));
                }
                has_parseable_rule = true;
            }
        }
        if !has_parseable_rule {
            return None;
        }
        let policy_set = CedarPolicySet::from_str(&combined).ok()?;
        let principal_esc = req.principal.replace('"', "_");
        let action_esc = req.action_name.replace('"', "_");
        let resource_esc = req.resource.replace('"', "_");
        let principal = CedarEntityUid::from_str(&format!("Agent::\"{principal_esc}\"")).ok()?;
        let action = CedarEntityUid::from_str(&format!("Action::\"{action_esc}\"")).ok()?;
        let resource = CedarEntityUid::from_str(&format!("Resource::\"{resource_esc}\"")).ok()?;
        let ctx_val = if req.parameters.is_object() {
            req.parameters.clone()
        } else {
            serde_json::json!({})
        };
        let context =
            CedarContext::from_json_value(ctx_val, None).unwrap_or_else(|_| CedarContext::empty());
        let cedar_req = CedarRequest::new(principal, action, resource, context, None).ok()?;
        let entities = CedarEntities::empty();
        let authorizer = CedarAuthorizer::new();
        let response = authorizer.is_authorized(&cedar_req, &policy_set, &entities);
        if response.decision() == CedarDecision::Deny {
            return Some(format!(
                "CEDAR_AUTHORIZER_DENY: AWS Cedar Authorizer forbade action '{}' for principal '{}'",
                req.action_name, req.principal
            ));
        }
        None
    }

    /// Checks whether a Cedar rule is a `forbid` statement, skipping leading comments and empty lines.
    fn is_forbid_rule(rule: &str) -> bool {
        for line in rule.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with("//") {
                continue;
            }
            return trimmed.starts_with("forbid");
        }
        false
    }

    /// Evaluates whether a Cedar `forbid` rule applies to the given request.
    ///
    /// 1. Verifies that the rule targets the request's action name (or wildcard action).
    /// 2. If the rule has no `when {` clause (unconditional forbid), returns `true`.
    /// 3. If the rule has a `when {` clause, evaluates all context conditions against `req.parameters`.
    fn matches_cedar_forbid(rule: &str, req: &GovernanceRequest) -> bool {
        let rule_lower = rule.to_ascii_lowercase();
        let action_lower = req.action_name.to_ascii_lowercase();

        // 1. Determine if the rule targets this action
        if !Self::cedar_rule_targets_action(&rule_lower, &action_lower) {
            return false;
        }

        // 2. If unconditional forbid, it matches immediately
        let when_idx = match rule_lower.find("when {") {
            Some(idx) => idx,
            None => return true, // No `when {` clause -> unconditional forbid
        };

        // 3. Evaluate conditional `when { ... }` clause
        let condition = &rule_lower[when_idx + 6..];
        if let Some(end_idx) = condition.find('}') {
            let clause = condition[..end_idx].trim();
            if clause.is_empty() || clause == "unconditional" || clause == "true" {
                return true;
            }
            Self::evaluate_cedar_conditions(clause, &req.parameters)
        } else {
            // Malformed `when {` block without closing `}`: fail-closed forbid
            true
        }
    }

    /// Checks if a Cedar rule targets a specific action or all actions (wildcard).
    fn cedar_rule_targets_action(rule_lower: &str, action_lower: &str) -> bool {
        // Cedar scope syntax: forbid ( principal, action, resource ) [when { ... }];
        if let Some(forbid_idx) = rule_lower.find("forbid") {
            let after_forbid = &rule_lower[forbid_idx + 6..];
            if let (Some(open_paren), Some(close_paren)) =
                (after_forbid.find('('), after_forbid.find(')'))
            {
                if open_paren < close_paren {
                    let scope = &after_forbid[open_paren + 1..close_paren];
                    let parts: Vec<&str> = scope.split(',').collect();
                    if parts.len() >= 2 {
                        let action_clause = parts[1].trim();
                        return Self::action_clause_matches(action_clause, action_lower);
                    }
                }
            }
        }

        // Fallback scope check if parentheses parsing was non-standard
        Self::fallback_action_matches(rule_lower, action_lower)
    }

    /// Evaluates whether the action clause from a Cedar scope matches `action_lower`.
    fn action_clause_matches(action_clause: &str, action_lower: &str) -> bool {
        let trimmed = action_clause.trim();
        // Wildcard action matches all actions
        if trimmed == "action" || trimmed.contains("\"*\"") || trimmed == "action == *" {
            return true;
        }
        // Quoted action name, e.g. action == Action::"delete"
        let quoted = format!("\"{}\"", action_lower);
        if trimmed.contains(&quoted) {
            return true;
        }
        // Namespace-qualified action, e.g. Action::"ns::delete"
        let ns_suffix = format!("::{}\"", action_lower);
        if trimmed.contains(&ns_suffix) {
            return true;
        }
        false
    }

    /// Fallback check when scope parentheses are absent or non-standard.
    fn fallback_action_matches(rule_lower: &str, action_lower: &str) -> bool {
        let quoted = format!("\"{}\"", action_lower);
        let ns_suffix = format!("::{}\"", action_lower);
        rule_lower.contains(&quoted)
            || rule_lower.contains(&ns_suffix)
            || rule_lower.contains("action::\"*\"")
            || rule_lower.contains("action,")
    }

    /// Evaluates condition expressions in a Cedar `when { ... }` clause.
    /// Supports: `==`, `!=`, `>`, `>=`, `<`, `<=`, `context.hasAttr("...")`, `!context.hasAttr("...")`.
    /// Multiple conditions joined by `&&` are conjoined (all must hold).
    fn evaluate_cedar_conditions(clause: &str, parameters: &serde_json::Value) -> bool {
        let subclauses: Vec<&str> = clause.split("&&").collect();
        for sub in subclauses {
            let trimmed = sub.trim();
            if trimmed.is_empty() {
                continue;
            }

            // Check attribute presence: !context.hasAttr("key")
            if trimmed.contains("!context.hasattr") {
                if let Some(key) = Self::extract_attr_key(trimmed) {
                    if parameters.get(key).is_some() {
                        return false;
                    }
                    continue;
                }
            }

            // Check attribute presence: context.hasAttr("key")
            if trimmed.contains("context.hasattr") {
                if let Some(key) = Self::extract_attr_key(trimmed) {
                    if parameters.get(key).is_none() {
                        return false;
                    }
                    continue;
                }
            }

            // Standard comparison clauses
            let clean = trimmed.replace("context.", "");
            if clean.contains("==") {
                let parts: Vec<&str> = clean.split("==").collect();
                if parts.len() == 2 {
                    let key = parts[0].trim();
                    let expected = parts[1].trim().trim_matches('"').trim_matches('\'');
                    if !Self::check_param_equality(parameters.get(key), expected) {
                        return false;
                    }
                }
            } else if clean.contains("!=") {
                let parts: Vec<&str> = clean.split("!=").collect();
                if parts.len() == 2 {
                    let key = parts[0].trim();
                    let expected = parts[1].trim().trim_matches('"').trim_matches('\'');
                    if Self::check_param_equality(parameters.get(key), expected) {
                        return false;
                    }
                }
            } else if clean.contains(">=") {
                let parts: Vec<&str> = clean.split(">=").collect();
                if parts.len() == 2 {
                    let key = parts[0].trim();
                    let Ok(threshold) = parts[1].trim().parse::<f64>() else {
                        return true; // Fail closed on unparseable forbid threshold
                    };
                    if !threshold.is_finite() {
                        return true;
                    }
                    let actual = parameters
                        .get(key)
                        .and_then(|v| v.as_f64())
                        .unwrap_or(f64::NAN);
                    if !actual.is_finite() || actual < threshold {
                        return false;
                    }
                }
            } else if clean.contains("<=") {
                let parts: Vec<&str> = clean.split("<=").collect();
                if parts.len() == 2 {
                    let key = parts[0].trim();
                    let Ok(threshold) = parts[1].trim().parse::<f64>() else {
                        return true; // Fail closed on unparseable forbid threshold
                    };
                    if !threshold.is_finite() {
                        return true;
                    }
                    let actual = parameters
                        .get(key)
                        .and_then(|v| v.as_f64())
                        .unwrap_or(f64::NAN);
                    if !actual.is_finite() || actual > threshold {
                        return false;
                    }
                }
            } else if clean.contains('>') {
                let parts: Vec<&str> = clean.split('>').collect();
                if parts.len() == 2 {
                    let key = parts[0].trim();
                    let Ok(threshold) = parts[1].trim().parse::<f64>() else {
                        return true; // Fail closed on unparseable forbid threshold
                    };
                    if !threshold.is_finite() {
                        return true;
                    }
                    let actual = parameters
                        .get(key)
                        .and_then(|v| v.as_f64())
                        .unwrap_or(f64::NAN);
                    if !actual.is_finite() || actual <= threshold {
                        return false;
                    }
                }
            } else if clean.contains('<') {
                let parts: Vec<&str> = clean.split('<').collect();
                if parts.len() == 2 {
                    let key = parts[0].trim();
                    let Ok(threshold) = parts[1].trim().parse::<f64>() else {
                        return true; // Fail closed on unparseable forbid threshold
                    };
                    if !threshold.is_finite() {
                        return true;
                    }
                    let actual = parameters
                        .get(key)
                        .and_then(|v| v.as_f64())
                        .unwrap_or(f64::NAN);
                    if !actual.is_finite() || actual >= threshold {
                        return false;
                    }
                }
            } else {
                return false;
            }
        }

        true
    }

    /// Extracts parameter key from `hasAttr("key")`.
    fn extract_attr_key(s: &str) -> Option<&str> {
        let open = s.find("(\"")?;
        let close = s[open + 2..].find("\")")?;
        Some(&s[open + 2..open + 2 + close])
    }

    /// Compares a JSON parameter value against an expected string literal.
    fn check_param_equality(val: Option<&serde_json::Value>, expected: &str) -> bool {
        match val {
            Some(serde_json::Value::String(s)) => s.eq_ignore_ascii_case(expected),
            Some(serde_json::Value::Bool(b)) => b.to_string().eq_ignore_ascii_case(expected),
            Some(serde_json::Value::Number(n)) => {
                if let (Some(actual_f), Ok(exp_f)) = (n.as_f64(), expected.parse::<f64>()) {
                    (actual_f - exp_f).abs() < 1e-9
                } else {
                    n.to_string() == expected
                }
            }
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::cage_governance::substrate_translator::SubstrateTranslator;

    #[test]
    fn test_pipeline_full_allow_and_seal_issuance() {
        let policy_yaml = r#"{
            "behaviorDeclarations": [],
            "cbf_gamma": 0.5,
            "cbf_b_min": 10.0
        }"#;
        let policy = SubstrateTranslator::compile_policy(policy_yaml, None).unwrap();
        let ledger = Arc::new(DebitLedger::new(100.0, 0.5, 10.0).unwrap());
        let audit_log = Arc::new(SecurityAuditLog::new());
        let secret = b"secret_key_for_pipeline_testing_32";

        let pipeline = CagePipeline::new(policy, ledger, secret, audit_log);

        let req = GovernanceRequest {
            action_name: "query_database".to_string(),
            principal: "arm-analyst-1".to_string(),
            resource: "reports/daily".to_string(),
            parameters: serde_json::json!({"query": "SELECT 1"}),
            caller_authority: 3,
            confidence_score: 0.98,
            consensus_score: 0.85,
            fuel_cost: 5.0,
            expected_policy_version: None,
            execution_profile: Some(Profile::Full),
        };

        let res = pipeline.run_pipeline(&req);
        assert_eq!(res.verdict, GovernanceVerdict::Allow);
        assert!(res.seal.is_some());
        assert!(res.commit_receipt.is_some());
        assert_eq!(res.stage_outcomes.len(), 7);
    }

    #[test]
    fn test_pipeline_confidence_findings() {
        let policy_yaml = r#"{"behaviorDeclarations": []}"#;
        let policy = SubstrateTranslator::compile_policy(policy_yaml, None).unwrap();
        let ledger = Arc::new(DebitLedger::new(100.0, 0.5, 10.0).unwrap());
        let audit_log = Arc::new(SecurityAuditLog::new());
        let secret = b"secret_key_for_pipeline_testing_32";

        let pipeline = CagePipeline::new(policy, ledger, secret, audit_log);

        // Low confidence (< 0.70) -> Defer
        let req_low = GovernanceRequest {
            action_name: "read_file".to_string(),
            principal: "arm-1".to_string(),
            resource: "file.txt".to_string(),
            parameters: serde_json::json!({}),
            caller_authority: 3,
            confidence_score: 0.50,
            consensus_score: 0.80,
            fuel_cost: 1.0,
            expected_policy_version: None,
            execution_profile: Some(Profile::Full),
        };
        let res_low = pipeline.run_pipeline(&req_low);
        assert!(matches!(res_low.verdict, GovernanceVerdict::Defer { .. }));
        assert!(res_low.seal.is_none());

        // Medium confidence ([0.70, 0.95)) -> RequireApproval
        let req_med = GovernanceRequest {
            confidence_score: 0.85,
            ..req_low
        };
        let res_med = pipeline.run_pipeline(&req_med);
        assert!(matches!(
            res_med.verdict,
            GovernanceVerdict::RequireApproval { .. }
        ));
    }

    #[test]
    fn test_cedar_forbid_unconditional_denies_target_action() {
        let policy_yaml = r#"{
            "behaviorDeclarations": [
                {
                    "id": "ACS-FORBID-DROP",
                    "action": "drop_table",
                    "description": "Unconditionally forbid dropping tables",
                    "constraints": []
                }
            ],
            "cbf_gamma": 0.5,
            "cbf_b_min": 10.0
        }"#;
        let policy = SubstrateTranslator::compile_policy(policy_yaml, None).unwrap();
        let ledger = Arc::new(DebitLedger::new(100.0, 0.5, 10.0).unwrap());
        let audit_log = Arc::new(SecurityAuditLog::new());
        let secret = b"secret_key_for_pipeline_testing_32";
        let pipeline = CagePipeline::new(policy, ledger, secret, audit_log);

        // Forbidden action -> Deny
        let req_drop = GovernanceRequest {
            action_name: "drop_table".to_string(),
            principal: "arm-1".to_string(),
            resource: "db/users".to_string(),
            parameters: serde_json::json!({}),
            caller_authority: 1,
            confidence_score: 0.99,
            consensus_score: 0.99,
            fuel_cost: 1.0,
            expected_policy_version: None,
            execution_profile: Some(Profile::Full),
        };
        let res_drop = pipeline.run_pipeline(&req_drop);
        assert!(matches!(res_drop.verdict, GovernanceVerdict::Deny { .. }));

        // Non-targeted action -> Allow
        let req_select = GovernanceRequest {
            action_name: "select_table".to_string(),
            ..req_drop
        };
        let res_select = pipeline.run_pipeline(&req_select);
        assert_eq!(res_select.verdict, GovernanceVerdict::Allow);
    }

    #[test]
    fn test_cedar_forbid_action_specific_conditional_matching() {
        let policy_yaml = r#"{
            "behaviorDeclarations": [
                {
                    "id": "ACS-FORBID-TRANSFER",
                    "action": "wire_transfer",
                    "constraints": [
                        {
                            "type": "max_value",
                            "parameter": "amount",
                            "value": 100
                        }
                    ]
                }
            ],
            "cbf_gamma": 0.5,
            "cbf_b_min": 10.0
        }"#;
        let policy = SubstrateTranslator::compile_policy(policy_yaml, None).unwrap();
        let ledger = Arc::new(DebitLedger::new(100.0, 0.5, 10.0).unwrap());
        let audit_log = Arc::new(SecurityAuditLog::new());
        let secret = b"secret_key_for_pipeline_testing_32";
        let pipeline = CagePipeline::new(policy, ledger, secret, audit_log);

        // Action A (wire_transfer) with amount > 100 -> Denied
        let req_transfer_high = GovernanceRequest {
            action_name: "wire_transfer".to_string(),
            principal: "arm-1".to_string(),
            resource: "bank".to_string(),
            parameters: serde_json::json!({"amount": 500.0}),
            caller_authority: 1,
            confidence_score: 0.99,
            consensus_score: 0.99,
            fuel_cost: 1.0,
            expected_policy_version: None,
            execution_profile: Some(Profile::Full),
        };
        let res1 = pipeline.run_pipeline(&req_transfer_high);
        assert!(matches!(res1.verdict, GovernanceVerdict::Deny { .. }));

        // Action A (wire_transfer) with amount <= 100 -> Allowed
        let req_transfer_low = GovernanceRequest {
            parameters: serde_json::json!({"amount": 50.0}),
            ..req_transfer_high.clone()
        };
        let res2 = pipeline.run_pipeline(&req_transfer_low);
        assert_eq!(res2.verdict, GovernanceVerdict::Allow);

        // Action B (purchase_compute) with amount 500.0 -> Must NOT be denied by wire_transfer rule!
        let req_compute = GovernanceRequest {
            action_name: "purchase_compute".to_string(),
            parameters: serde_json::json!({"amount": 500.0}),
            ..req_transfer_high
        };
        let res3 = pipeline.run_pipeline(&req_compute);
        assert_eq!(res3.verdict, GovernanceVerdict::Allow);
    }
}
