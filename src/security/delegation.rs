use crate::core::types::{ArmRole, OctopusSecurityError};
use std::collections::HashSet;

/// Tracks and validates cross-agent delegation chains to prevent "confused deputy" attacks
/// and privilege laundering within the agent swarm.
#[derive(Debug, Clone)]
pub struct DelegationScopeGuard {
    max_delegation_depth: usize,
}

impl Default for DelegationScopeGuard {
    fn default() -> Self {
        Self::new(2)
    }
}

impl DelegationScopeGuard {
    pub fn new(max_delegation_depth: usize) -> Self {
        Self {
            max_delegation_depth,
        }
    }

    /// Computes the static capability set for an arm role.
    pub fn permitted_tools_for_role(role: &ArmRole) -> HashSet<&'static str> {
        let mut tools = HashSet::new();
        match role {
            ArmRole::UntrustedDocIngest => {
                tools.insert("doc_extractor");
            }
            ArmRole::AccountingLedgerWrite => {
                tools.insert("ledger_writer");
            }
            ArmRole::NetworkEgress => {
                tools.insert("http_egress");
            }
            ArmRole::OutboundNotification => {
                tools.insert("notifier");
            }
            ArmRole::TarpitDecoyDefense => {
                tools.insert("quarantine");
            }
            ArmRole::KernelLevelSentinel => {
                tools.insert("kernel_sentinel");
                tools.insert("hardware_clamp");
                tools.insert("autotomy_kill");
            }
            ArmRole::CedarPolicyEvaluation => {
                tools.insert("cedar_evaluator");
                tools.insert("policy_compiler");
            }
            ArmRole::AtlasThreatIntelligence => {
                tools.insert("atlas_sync");
                tools.insert("stix_parser");
            }
            ArmRole::AnomalyDetection => {
                tools.insert("behavioral_sentinel");
                tools.insert("entropy_calc");
            }
            ArmRole::VulnerabilityResearch => {
                tools.insert("vulnerability_scanner");
                tools.insert("attack_chain");
            }
            ArmRole::ContinuousOssFuzz => {
                tools.insert("fuzz_mutator");
                tools.insert("corpus_manager");
            }
            ArmRole::ContinuousOsvScanner => {
                tools.insert("osv_client");
                tools.insert("dep_advisor");
            }
            ArmRole::AutonomousProtocolResearch => {
                // no delegation
            }
            ArmRole::DifferentialProtocolAnalyzer => {
                tools.insert("protocol_analyzer");
                tools.insert("fuzz_divergence");
            }
            ArmRole::PostQuantumAttestation => {
                tools.insert("pqc_kem_encapsulate");
                tools.insert("pqc_kem_decapsulate");
                tools.insert("pqc_dsa_sign");
                tools.insert("pqc_dsa_verify");
                tools.insert("pqc_cbom_scanner");
            }
            ArmRole::EvolutionaryOptimizer => {
                tools.insert("evolution_evaluate");
                tools.insert("evolution_stage");
            }
            ArmRole::DreamRsiOptimizer => {
                tools.insert("dream_rsi_replay");
                tools.insert("dream_rsi_rollout");
                tools.insert("dream_rsi_prioritize");
            }
            ArmRole::RecursiveHarnessOptimizer => {
                tools.insert("harness2_propose_probe_compose");
                tools.insert("harness2_validate_tree");
                tools.insert("harness2_experience_library");
            }
        }
        tools
    }

    /// Evaluates an inter-agent delegation chain:
    /// Invariant: Authority must strictly be the INTERSECTION of all participants in the chain.
    /// A compromised agent cannot acquire permissions by delegating to a more privileged peer.
    pub fn validate_delegation(
        &self,
        originator_role: &ArmRole,
        delegation_chain: &[ArmRole],
        target_role: &ArmRole,
        requested_tool: &str,
    ) -> Result<(), OctopusSecurityError> {
        use crate::formal_verifier::verified_core::{
            validate_chain_depth_and_intersection, DelegationChainError,
        };

        // Map requested_tool presence across originator, intermediate hops, and target into bit 0
        // and verify depth + monotonic intersection directly through the formally verified core.
        const TOOL_BIT: u64 = 1u64;
        let orig_mask =
            u64::from(Self::permitted_tools_for_role(originator_role).contains(requested_tool));
        let hop_masks: Vec<u64> = delegation_chain
            .iter()
            .map(|r| u64::from(Self::permitted_tools_for_role(r).contains(requested_tool)))
            .collect();
        let target_mask =
            u64::from(Self::permitted_tools_for_role(target_role).contains(requested_tool));

        match validate_chain_depth_and_intersection(
            self.max_delegation_depth,
            orig_mask,
            &hop_masks,
            target_mask,
            TOOL_BIT,
        ) {
            Ok(_) => Ok(()),
            Err(DelegationChainError::DepthExceeded) => {
                Err(OctopusSecurityError::DelegationScopeViolation(format!(
                    "Delegation chain length {} exceeds maximum allowable depth {}",
                    delegation_chain.len(),
                    self.max_delegation_depth
                )))
            }
            Err(DelegationChainError::OriginatorLacksCapability) => {
                Err(OctopusSecurityError::DelegationScopeViolation(format!(
                    "Privilege laundering attempt detected! Originating agent ({:?}) lacks authority for tool '{}'. \
                     Cannot launder privilege via delegate agent ({:?})!",
                    originator_role, requested_tool, target_role
                )))
            }
            Err(DelegationChainError::IntermediateHopLacksCapability(hop)) => {
                Err(OctopusSecurityError::DelegationScopeViolation(format!(
                    "Delegation broken at hop {} ({:?}): delegator lacks authority for tool '{}'",
                    hop, delegation_chain[hop], requested_tool
                )))
            }
            Err(DelegationChainError::TargetLacksCapability) => {
                Err(OctopusSecurityError::DelegationScopeViolation(format!(
                    "Target agent ({:?}) cannot execute tool '{}'",
                    target_role, requested_tool
                )))
            }
        }
    }
}
