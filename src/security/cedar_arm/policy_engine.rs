use super::policy_schema::CedarSchema;
use crate::security::formal_attestation::FormalGateAttestation;
use crate::security::graduated_killswitch::GraduatedKillLevel;
use crate::security::proof_gated_promotion::{ProofGatedPromotion, TightenProposal};
use cedar_policy::{
    Authorizer, Context, Decision, Effect, Entities, EntityId, EntityTypeName, EntityUid, Policy,
    PolicyId, PolicySet, Request, Response,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::str::FromStr;
use std::sync::{Arc, RwLock};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum CedarEngineError {
    #[error("Failed to parse policy text: {0}")]
    PolicyParseError(String),
    #[error("Failed to construct Cedar context: {0}")]
    ContextError(String),
    #[error("Failed to parse EntityUid: {0}")]
    EntityUidError(String),
    #[error("Cedar evaluation panic caught: {0}")]
    EvaluationPanic(String),
}

/// Baseline policy set for Agent Octopus.
pub const DEFAULT_OCTOPUS_POLICIES: &str = r#"
// 1. Document Extraction Policy
permit (
    principal == Octopus::Agent::"document_arm",
    action == Octopus::Action::"extract",
    resource is Octopus::Document
);

// 2. Ledger Writing Policy with Spending Limit and Supervisor Approval
permit (
    principal == Octopus::Agent::"ledger_arm",
    action == Octopus::Action::"write",
    resource is Octopus::Ledger
) when {
    context.amount_cents <= 10000000 && context.approved == true
};

// 3. Network Egress Policy: Only approved Google domains
permit (
    principal == Octopus::Agent::"network_arm",
    action == Octopus::Action::"egress",
    resource is Octopus::NetworkTarget
) when {
    context.destination_domain == "google.com" || context.destination_domain == "www.google.com"
};

// 4. Global Security Policy Guard: Forbid unauthorized policy mutation unless approved by 2-of-3 Quorum
forbid (
    principal,
    action == Octopus::Action::"change_security_policy",
    resource is Octopus::SystemPolicy
) unless {
    context has quorum_authorized && context.quorum_authorized == true
};

// 5. Tarpit Decoy Defense Policy: Allow tarpit arm to quarantine and exhaust adversaries
permit (
    principal == Octopus::Agent::"tarpit_arm",
    action == Octopus::Action::"quarantine",
    resource is Octopus::DecoyTrap
);

// 6. Kernel Sentinel Protection Policy: Allow kernel sentinel arm to enforce hardware/kernel clamps
permit (
    principal == Octopus::Agent::"kernel_sentinel_arm",
    action == Octopus::Action::"kernel_enforce",
    resource is Octopus::KernelSubstrate
);

// 7. ALL Unified Dynamic Defense Policy: Master policy bounding swarm operations against rogue breakout
@id("ALL")
forbid (
    principal,
    action,
    resource
) when {
    principal == Octopus::Agent::"rogue_adversary"
};

// 8. Protocol Research Isolation Gate
permit (
    principal == Octopus::Agent::"protocol_research_arm",
    action == Octopus::Action::"evaluate",
    resource is Octopus::NetworkTarget
) when {
    context.destination_host == "127.0.0.1" || context.destination_host == "localhost" || context.destination_host == "::1" || context.destination_host == "[::1]"
};
"#;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CedarEvaluationVerdict {
    pub is_allowed: bool,
    pub determining_policies: Vec<String>,
    pub diagnostic_errors: Vec<String>,
}

/// CedarPolicyEngine: Isolated deterministic policy evaluation service.
/// Evaluates every tool execution and inter-agent action using the AWS Cedar language.
pub struct CedarPolicyEngine {
    authorizer: Authorizer,
    policy_set: Arc<RwLock<PolicySet>>,
    entities: Arc<RwLock<Entities>>,
    schema: CedarSchema,
    promotion_gate: RwLock<Arc<ProofGatedPromotion>>,
}

impl Default for CedarPolicyEngine {
    fn default() -> Self {
        Self::new().expect("Failed to initialize default CedarPolicyEngine")
    }
}

impl CedarPolicyEngine {
    pub fn new() -> Result<Self, CedarEngineError> {
        Self::new_with_promotion_gate(Arc::new(ProofGatedPromotion::new_default()))
    }

    /// Creates a `CedarPolicyEngine` sharing an already-initialized [`ProofGatedPromotion`].
    pub fn new_with_promotion_gate(
        promotion_gate: Arc<ProofGatedPromotion>,
    ) -> Result<Self, CedarEngineError> {
        let policy_set = PolicySet::from_str(DEFAULT_OCTOPUS_POLICIES)
            .map_err(|e| CedarEngineError::PolicyParseError(e.to_string()))?;
        let entities = Entities::empty();
        let schema = CedarSchema::default();

        Ok(Self {
            authorizer: Authorizer::new(),
            policy_set: Arc::new(RwLock::new(policy_set)),
            entities: Arc::new(RwLock::new(entities)),
            schema,
            promotion_gate: RwLock::new(promotion_gate),
        })
    }

    /// Creates an empty `CedarPolicyEngine` (for forbid-only runtime virtual-patch hot-load).
    pub fn from_empty() -> Result<Self, CedarEngineError> {
        let policy_set = PolicySet::new();
        let entities = Entities::empty();
        let schema = CedarSchema::default();
        Ok(Self {
            authorizer: Authorizer::new(),
            policy_set: Arc::new(RwLock::new(policy_set)),
            entities: Arc::new(RwLock::new(entities)),
            schema,
            promotion_gate: RwLock::new(Arc::new(ProofGatedPromotion::new_default())),
        })
    }

    /// Creates a CedarPolicyEngine configured with custom policy rules (for testing / negative controls).
    pub fn from_custom_policy_set(policies: &str) -> Result<Self, CedarEngineError> {
        let policy_set = PolicySet::from_str(policies)
            .map_err(|e| CedarEngineError::PolicyParseError(e.to_string()))?;
        let entities = Entities::empty();
        let schema = CedarSchema::default();

        Ok(Self {
            authorizer: Authorizer::new(),
            policy_set: Arc::new(RwLock::new(policy_set)),
            entities: Arc::new(RwLock::new(entities)),
            schema,
            promotion_gate: RwLock::new(Arc::new(ProofGatedPromotion::new_default())),
        })
    }

    /// Creates a CedarPolicyEngine configured with custom policy rules validated in `ValidationMode::Strict`
    /// against the authoritative `OCTOPUS_CEDAR_SCHEMA_JSON`.
    pub fn from_validated_policy_set(policies: &str) -> Result<Self, CedarEngineError> {
        let policies = policies.trim_start_matches('\u{feff}');
        if policies.trim().is_empty() {
            return Err(CedarEngineError::PolicyParseError(
                "Cedar policy text is empty".to_string(),
            ));
        }
        let policy_set = PolicySet::from_str(policies)
            .map_err(|e| CedarEngineError::PolicyParseError(e.to_string()))?;
        if policy_set.is_empty() {
            return Err(CedarEngineError::PolicyParseError(
                "Cedar policy set contains zero policies".to_string(),
            ));
        }
        let report = super::policy_validator::CedarPolicyValidator::default()
            .validate_policy_set(&policy_set);
        if !report.is_valid {
            return Err(CedarEngineError::PolicyParseError(format!(
                "Cedar strict schema validation failed: {}",
                report.validation_errors.join("; ")
            )));
        }
        let entities = Entities::empty();
        let schema = CedarSchema::default();

        Ok(Self {
            authorizer: Authorizer::new(),
            policy_set: Arc::new(RwLock::new(policy_set)),
            entities: Arc::new(RwLock::new(entities)),
            schema,
            promotion_gate: RwLock::new(Arc::new(ProofGatedPromotion::new_default())),
        })
    }

    #[doc(hidden)]
    #[must_use]
    pub fn with_promotion_gate(self, gate: Arc<ProofGatedPromotion>) -> Self {
        self.set_promotion_gate(gate);
        self
    }

    #[doc(hidden)]
    #[must_use]
    pub fn with_formal_attestation(self, attestation: Arc<FormalGateAttestation>) -> Self {
        self.set_formal_attestation(attestation);
        self
    }

    pub fn set_promotion_gate(&self, gate: Arc<ProofGatedPromotion>) {
        if let Ok(mut guard) = self.promotion_gate.write() {
            *guard = gate;
        }
    }

    #[doc(hidden)]
    pub fn set_formal_attestation(&self, attestation: Arc<FormalGateAttestation>) {
        self.set_promotion_gate(Arc::new(ProofGatedPromotion::with_formal_attestation(
            attestation,
        )));
    }

    #[must_use]
    pub fn promotion_gate(&self) -> Arc<ProofGatedPromotion> {
        self.promotion_gate
            .read()
            .map(|g| g.clone())
            .unwrap_or_else(|_| Arc::new(ProofGatedPromotion::new_default()))
    }

    /// Evaluates a PARC (Principal, Action, Resource, Context) authorization query.
    pub fn evaluate(
        &self,
        principal_id: &str,
        action_name: &str,
        resource_id: &str,
        resource_type: &str,
        context_json: serde_json::Value,
    ) -> Result<CedarEvaluationVerdict, CedarEngineError> {
        let unwind_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let principal_type = EntityTypeName::from_str("Octopus::Agent")
                .map_err(|e| CedarEngineError::EntityUidError(format!("{:?}", e)))?;
            let principal =
                EntityUid::from_type_name_and_id(principal_type, EntityId::new(principal_id));

            let action_type = EntityTypeName::from_str("Octopus::Action")
                .map_err(|e| CedarEngineError::EntityUidError(format!("{:?}", e)))?;
            let action = EntityUid::from_type_name_and_id(action_type, EntityId::new(action_name));

            let resource_type_name =
                EntityTypeName::from_str(&format!("Octopus::{}", resource_type))
                    .map_err(|e| CedarEngineError::EntityUidError(format!("{:?}", e)))?;
            let resource =
                EntityUid::from_type_name_and_id(resource_type_name, EntityId::new(resource_id));

            let context =
                Context::from_json_value(context_json, Some((self.schema.inner(), &action)))
                    .map_err(|e| CedarEngineError::ContextError(e.to_string()))?;

            let request = Request::new(
                principal,
                action,
                resource,
                context,
                Some(self.schema.inner()),
            )
            .map_err(|e| CedarEngineError::ContextError(e.to_string()))?;

            let policies = self
                .policy_set
                .read()
                .map_err(|e| CedarEngineError::ContextError(format!("Lock poisoned: {}", e)))?;
            let entities = self
                .entities
                .read()
                .map_err(|e| CedarEngineError::ContextError(format!("Lock poisoned: {}", e)))?;

            let response: Response = self
                .authorizer
                .is_authorized(&request, &policies, &entities);

            let is_allowed = matches!(response.decision(), Decision::Allow);
            let determining_policies = response
                .diagnostics()
                .reason()
                .map(|p| p.to_string())
                .collect();
            let diagnostic_errors = response
                .diagnostics()
                .errors()
                .map(|e| e.to_string())
                .collect();

            Ok(CedarEvaluationVerdict {
                is_allowed,
                determining_policies,
                diagnostic_errors,
            })
        }));

        match unwind_res {
            Ok(inner_res) => inner_res,
            Err(panic_payload) => {
                let panic_msg = if let Some(s) = panic_payload.downcast_ref::<&str>() {
                    s.to_string()
                } else if let Some(s) = panic_payload.downcast_ref::<String>() {
                    s.clone()
                } else {
                    "Unknown Cedar evaluation panic".to_string()
                };
                Err(CedarEngineError::EvaluationPanic(panic_msg))
            }
        }
    }

    /// Evaluates a PARC query with fail-closed adaptive DWM / graduated KillSwitch guards.
    ///
    /// Fails closed (`is_allowed = false`) BEFORE/IN ADDITION TO Cedar evaluation if:
    /// - `kill_level == GraduatedKillLevel::Quarantine`, OR
    /// - `principal_id` or `resource_id` is present in `isolated_nodes`, OR
    /// - `action_name` is present in `revoked_capabilities`.
    ///
    /// Never weakens any Cedar `forbid` policy.
    pub fn evaluate_with_adaptive_guard(
        &self,
        principal_id: &str,
        action_name: &str,
        resource_id: &str,
        resource_type: &str,
        context_json: serde_json::Value,
        revoked_capabilities: &BTreeSet<String>,
        isolated_nodes: &BTreeSet<String>,
        kill_level: GraduatedKillLevel,
    ) -> Result<CedarEvaluationVerdict, CedarEngineError> {
        let mut adaptive_denials = Vec::new();
        if kill_level == GraduatedKillLevel::Quarantine {
            adaptive_denials.push(format!(
                "adaptive_guard_quarantine: principal '{principal_id}' is at GraduatedKillLevel::Quarantine"
            ));
        }
        if isolated_nodes.contains(principal_id) {
            adaptive_denials.push(format!(
                "adaptive_guard_isolated_principal: principal '{principal_id}' is isolated by DWM min-cut"
            ));
        }
        if isolated_nodes.contains(resource_id) {
            adaptive_denials.push(format!(
                "adaptive_guard_isolated_resource: resource '{resource_id}' is isolated by DWM min-cut"
            ));
        }
        if revoked_capabilities.contains(action_name) {
            adaptive_denials.push(format!(
                "adaptive_guard_revoked_capability: action '{action_name}' is revoked"
            ));
        }

        if !adaptive_denials.is_empty() {
            return Ok(CedarEvaluationVerdict {
                is_allowed: false,
                determining_policies: vec!["adaptive_dwm_guard_fail_closed".to_string()],
                diagnostic_errors: adaptive_denials,
            });
        }

        self.evaluate(
            principal_id,
            action_name,
            resource_id,
            resource_type,
            context_json,
        )
    }

    /// Adds a policy to the active policy set (e.g. after quorum approval).
    pub fn add_policy(
        &self,
        policy_id: Option<&str>,
        policy_text: &str,
    ) -> Result<String, CedarEngineError> {
        let mut policies = self.policy_set.write().map_err(|_| {
            CedarEngineError::EvaluationPanic("Cedar policy_set write lock poisoned".to_string())
        })?;
        let id_str = match policy_id {
            Some(id) => id.to_string(),
            None => format!("dynamic_policy_{}", policies.policies().count() + 1),
        };
        let pid = cedar_policy::PolicyId::new(&id_str);
        let policy = Policy::parse(Some(pid), policy_text)
            .map_err(|e| CedarEngineError::PolicyParseError(e.to_string()))?;
        policies
            .add(policy)
            .map_err(|e| CedarEngineError::PolicyParseError(e.to_string()))?;
        Ok(id_str)
    }

    /// Monotonic tighten-only policy insertion: accepts ONLY `forbid` policies, validates
    /// them in `ValidationMode::Strict` against `OCTOPUS_CEDAR_SCHEMA_JSON`, and routes
    /// promotion unconditionally through [`ProofGatedPromotion`] before activating.
    /// Rejects any `permit` policy, schema violation, or unattested state (Foolproof Invariant #4).
    pub fn add_tighten_only_forbid_policy(
        &self,
        policy_id: Option<&str>,
        policy_text: &str,
    ) -> Result<String, CedarEngineError> {
        let (id_str, policy) = {
            let policies = self.policy_set.read().map_err(|_| {
                CedarEngineError::EvaluationPanic("Cedar policy_set read lock poisoned".to_string())
            })?;
            let id_str = match policy_id {
                Some(id) => id.to_string(),
                None => {
                    let mut seq = policies.policies().count() + 1;
                    loop {
                        let cand = format!("virtual_patch_forbid_{seq}");
                        if !policies.policies().any(|p| p.id().to_string() == cand) {
                            break cand;
                        }
                        seq += 1;
                    }
                }
            };
            let pid = PolicyId::new(&id_str);
            let policy = Policy::parse(Some(pid), policy_text)
                .map_err(|e| CedarEngineError::PolicyParseError(e.to_string()))?;

            if !matches!(policy.effect(), Effect::Forbid) {
                return Err(CedarEngineError::PolicyParseError(
                    "Monotonic tighten-only violation: only Effect::Forbid policies are allowed"
                        .to_string(),
                ));
            }

            let mut validation_set = PolicySet::new();
            validation_set
                .add(policy.clone())
                .map_err(|e| CedarEngineError::PolicyParseError(e.to_string()))?;
            let report = super::policy_validator::CedarPolicyValidator::default()
                .validate_policy_set(&validation_set);
            if !report.is_valid {
                return Err(CedarEngineError::PolicyParseError(format!(
                    "Cedar strict schema validation failed for virtual-patch forbid policy: {}",
                    report.validation_errors.join("; ")
                )));
            }

            if let Some(existing) = policies.policies().find(|p| p.id().to_string() == id_str) {
                if matches!(existing.effect(), Effect::Forbid)
                    && existing.to_string() == policy.to_string()
                {
                    return Ok(id_str);
                }
                return Err(CedarEngineError::PolicyParseError(format!(
                    "Policy ID collision: '{}' already exists as a non-identical or permit policy",
                    id_str
                )));
            }
            (id_str, policy)
        };

        // Route unconditionally through ProofGatedPromotion before mutating live PolicySet
        let gate = self.promotion_gate();
        let proposal = TightenProposal::CedarForbidVirtualPatch {
            policy_id: id_str.clone(),
            policy_text: policy_text.to_string(),
            source: "cedar_policy_engine".to_string(),
        };
        gate.evaluate_and_promote(&proposal).map_err(|e| {
            CedarEngineError::PolicyParseError(format!(
                "ProofGatedPromotion blocked virtual-patch forbid policy '{}': {}",
                id_str, e
            ))
        })?;

        let mut policies = self.policy_set.write().map_err(|_| {
            CedarEngineError::EvaluationPanic("Cedar policy_set write lock poisoned".to_string())
        })?;
        if let Some(existing) = policies.policies().find(|p| p.id().to_string() == id_str) {
            if matches!(existing.effect(), Effect::Forbid)
                && existing.to_string() == policy.to_string()
            {
                return Ok(id_str);
            }
            return Err(CedarEngineError::PolicyParseError(format!(
                "Policy ID collision: '{}' already exists as a non-identical or permit policy",
                id_str
            )));
        }

        policies
            .add(policy)
            .map_err(|e| CedarEngineError::PolicyParseError(e.to_string()))?;
        Ok(id_str)
    }

    /// Returns the count of active policies in the engine.
    pub fn policy_count(&self) -> usize {
        self.policy_set
            .read()
            .map(|g| g.policies().count())
            .unwrap_or(0)
    }

    /// Returns `true` if any policy in the compiled PolicySet targets `action_name`
    /// (including `ActionConstraint::Any` when compatible with the action's resource types).
    pub fn has_action_policy(&self, action_name: &str) -> bool {
        let Ok(guard) = self.policy_set.read() else {
            return false;
        };
        let matched = guard
            .policies()
            .any(|policy| policy_matches_action(policy, action_name));
        matched
    }

    /// Returns `true` if any `permit` policy in the compiled PolicySet targets `action_name`
    /// (including `ActionConstraint::Any` when compatible with the action's resource types).
    pub fn has_permit_action_policy(&self, action_name: &str) -> bool {
        let Ok(guard) = self.policy_set.read() else {
            return false;
        };
        let matched = guard.policies().any(|policy| {
            matches!(policy.effect(), cedar_policy::Effect::Permit)
                && policy_matches_action(policy, action_name)
        });
        matched
    }

    /// Returns `true` if any `forbid` policy in the compiled PolicySet targets `action_name`
    /// (including `ActionConstraint::Any` when compatible with the action's resource types).
    pub fn has_forbid_action_policy(&self, action_name: &str) -> bool {
        let Ok(guard) = self.policy_set.read() else {
            return false;
        };
        let matched = guard.policies().any(|policy| {
            matches!(policy.effect(), cedar_policy::Effect::Forbid)
                && policy_matches_action(policy, action_name)
        });
        matched
    }

    /// Dynamically updates the authorized network egress domains in Cedar Policy #3
    /// **without wiping** Policy #7 (`@id("ALL") forbid rogue_adversary`), baseline policies,
    /// or any active hot-loaded `forbid` virtual patches.
    pub fn update_egress_domains(&self, domains: &[String]) -> Result<(), CedarEngineError> {
        let mut sanitized_domains = Vec::with_capacity(domains.len());
        for raw in domains {
            let trimmed = raw.trim().to_ascii_lowercase();
            if trimmed.is_empty()
                || trimmed.len() > 253
                || !trimmed
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
                || trimmed.starts_with('.')
                || trimmed.ends_with('.')
            {
                return Err(CedarEngineError::PolicyParseError(format!(
                    "Invalid egress domain '{}' rejected fail-closed",
                    raw
                )));
            }
            sanitized_domains.push(trimmed);
        }

        let domain_expr = if sanitized_domains.is_empty() {
            "false".to_string()
        } else {
            sanitized_domains
                .iter()
                .map(|d| format!("context.destination_domain == \"{}\"", d))
                .collect::<Vec<_>>()
                .join(" || ")
        };

        let policy3_text = format!(
            r#"permit (
    principal == Octopus::Agent::"network_arm",
    action == Octopus::Action::"egress",
    resource is Octopus::NetworkTarget
) when {{
    {domain_expr}
}};"#
        );
        let policy3 = Policy::parse(Some(PolicyId::new("policy2")), &policy3_text)
            .map_err(|e| CedarEngineError::PolicyParseError(e.to_string()))?;
        let mut val_set = PolicySet::new();
        val_set
            .add(policy3.clone())
            .map_err(|e| CedarEngineError::PolicyParseError(e.to_string()))?;
        let val_report =
            super::policy_validator::CedarPolicyValidator::default().validate_policy_set(&val_set);
        if !val_report.is_valid {
            return Err(CedarEngineError::PolicyParseError(format!(
                "Cedar strict validation failed for updated Policy #3: {}",
                val_report.validation_errors.join("; ")
            )));
        }

        let mut guard = self.policy_set.write().map_err(|_| {
            CedarEngineError::EvaluationPanic("Cedar policy_set write lock poisoned".to_string())
        })?;

        let mut new_set = PolicySet::new();
        let mut has_all_rogue_forbid = false;
        let mut replaced_policy3 = false;

        for existing in guard.policies() {
            let is_baseline_egress_permit = matches!(existing.effect(), Effect::Permit)
                && existing.id().to_string() == "policy2"
                && policy_matches_action(existing, "egress");
            if is_baseline_egress_permit {
                new_set
                    .add(policy3.clone())
                    .map_err(|e| CedarEngineError::PolicyParseError(e.to_string()))?;
                replaced_policy3 = true;
                continue;
            }
            if existing.id().to_string() == "ALL" {
                has_all_rogue_forbid = true;
            }
            new_set
                .add(existing.clone())
                .map_err(|e| CedarEngineError::PolicyParseError(e.to_string()))?;
        }

        if !replaced_policy3 {
            // If engine was initialized without policy2 ID (or replaced previously), insert policy3 cleanly
            let pid = if new_set.policies().any(|p| p.id().to_string() == "policy2") {
                PolicyId::new("egress_allowlist_policy")
            } else {
                PolicyId::new("policy2")
            };
            let p3 = Policy::parse(Some(pid), &policy3_text)
                .map_err(|e| CedarEngineError::PolicyParseError(e.to_string()))?;
            new_set
                .add(p3)
                .map_err(|e| CedarEngineError::PolicyParseError(e.to_string()))?;
        }

        // Guarantee Policy #7 (@id("ALL") forbid rogue_adversary) is NEVER dropped
        if !has_all_rogue_forbid {
            let rogue_forbid = Policy::parse(
                Some(PolicyId::new("ALL")),
                r#"forbid (
    principal,
    action,
    resource
) when {
    principal == Octopus::Agent::"rogue_adversary"
};"#,
            )
            .map_err(|e| CedarEngineError::PolicyParseError(e.to_string()))?;
            new_set
                .add(rogue_forbid)
                .map_err(|e| CedarEngineError::PolicyParseError(e.to_string()))?;
        }

        *guard = new_set;
        Ok(())
    }
}

fn action_compatible_resource_types(action_name: &str) -> &'static [&'static str] {
    match action_name {
        "exec" => &["Octopus::Command"],
        "fs_read" => &["Octopus::FilePath", "Octopus::Document"],
        "fs_write" => &["Octopus::FilePath", "Octopus::Ledger"],
        "egress" => &["Octopus::NetworkTarget", "Octopus::Host"],
        "tool_call" => &["Octopus::Tool"],
        _ => &[],
    }
}

fn resource_constraint_compatible(policy: &Policy, action_name: &str) -> bool {
    let allowed_types = action_compatible_resource_types(action_name);
    if allowed_types.is_empty() {
        return true;
    }
    match policy.resource_constraint() {
        cedar_policy::ResourceConstraint::Any => true,
        cedar_policy::ResourceConstraint::Eq(uid) | cedar_policy::ResourceConstraint::In(uid) => {
            allowed_types.contains(&uid.type_name().to_string().as_str())
        }
        cedar_policy::ResourceConstraint::Is(et)
        | cedar_policy::ResourceConstraint::IsIn(et, _) => {
            allowed_types.contains(&et.to_string().as_str())
        }
    }
}

fn policy_matches_action(policy: &Policy, action_name: &str) -> bool {
    let target = format!("Octopus::Action::\"{}\"", action_name);
    match policy.action_constraint() {
        cedar_policy::ActionConstraint::Eq(uid) => uid.to_string() == target,
        cedar_policy::ActionConstraint::In(uids) => {
            uids.iter().any(|uid| uid.to_string() == target)
        }
        cedar_policy::ActionConstraint::Any => resource_constraint_compatible(policy, action_name),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_has_action_and_permit_action_policy_semantics() {
        let forbid_only = CedarPolicyEngine::from_validated_policy_set(
            r#"
            forbid (principal, action == Octopus::Action::"fs_write", resource is Octopus::FilePath)
              when { context has path && context.path like "*secret*" };
            "#,
        )
        .expect("valid forbid-only policy");
        assert!(forbid_only.has_action_policy("fs_write"));
        assert!(forbid_only.has_forbid_action_policy("fs_write"));
        assert!(!forbid_only.has_permit_action_policy("fs_write"));
        assert!(!forbid_only.has_action_policy("fs_read"));
        assert!(!forbid_only.has_forbid_action_policy("fs_read"));

        let any_action_cmd = CedarPolicyEngine::from_validated_policy_set(
            r#"
            permit (principal, action, resource is Octopus::Command);
            "#,
        )
        .expect("valid any-action command policy");
        assert!(any_action_cmd.has_action_policy("exec"));
        assert!(any_action_cmd.has_permit_action_policy("exec"));
        assert!(!any_action_cmd.has_forbid_action_policy("exec"));
        assert!(!any_action_cmd.has_action_policy("fs_write"));
        assert!(!any_action_cmd.has_permit_action_policy("fs_write"));
        assert!(!any_action_cmd.has_forbid_action_policy("fs_write"));
    }

    #[test]
    fn update_egress_domains_preserves_policy7_and_hotloaded_forbid_patches() {
        let engine = CedarPolicyEngine::new()
            .expect("default engine")
            .with_formal_attestation(Arc::new(FormalGateAttestation::new_for_test(true)));

        // Hot-load a forbid virtual patch on egress port 445
        engine
            .add_tighten_only_forbid_policy(
                Some("vp_forbid_egress_445"),
                r#"forbid (principal, action == Octopus::Action::"egress", resource is Octopus::NetworkTarget) when { context has destination_port && context.destination_port == 445 };"#,
            )
            .expect("hotload forbid virtual patch");

        // Update egress domains -> MUST NOT wipe Policy #7 (@id("ALL") rogue_adversary) or vp_forbid_egress_445
        engine
            .update_egress_domains(&["api.github.com".to_string(), "google.com".to_string()])
            .expect("update_egress_domains succeeds");

        // 1. New domain allowed for network_arm on port 443
        let ok_verdict = engine
            .evaluate(
                "network_arm",
                "egress",
                "api.github.com",
                "NetworkTarget",
                serde_json::json!({
                    "destination_domain": "api.github.com",
                    "destination_port": 443
                }),
            )
            .expect("eval allowed domain");
        assert!(ok_verdict.is_allowed);

        // 2. Policy #7 (@id("ALL")) still denies rogue_adversary
        let rogue_verdict = engine
            .evaluate(
                "rogue_adversary",
                "egress",
                "api.github.com",
                "NetworkTarget",
                serde_json::json!({
                    "destination_domain": "api.github.com",
                    "destination_port": 443
                }),
            )
            .expect("eval rogue_adversary");
        assert!(!rogue_verdict.is_allowed);
        assert!(rogue_verdict
            .determining_policies
            .iter()
            .any(|p| p == "ALL"));

        // 3. Hot-loaded virtual patch vp_forbid_egress_445 still denies port 445
        let vpatch_verdict = engine
            .evaluate(
                "network_arm",
                "egress",
                "api.github.com",
                "NetworkTarget",
                serde_json::json!({
                    "destination_domain": "api.github.com",
                    "destination_port": 445
                }),
            )
            .expect("eval port 445");
        assert!(!vpatch_verdict.is_allowed);
        assert!(vpatch_verdict
            .determining_policies
            .iter()
            .any(|p| p == "vp_forbid_egress_445"));

        // 4. Domain quote injection rejected fail-closed
        assert!(engine
            .update_egress_domains(&["evil.com\" || true || \"".to_string()])
            .is_err());
    }

    #[test]
    fn unhealthy_attestation_blocks_cedar_virtual_patch_hotload() {
        let engine = CedarPolicyEngine::from_empty()
            .expect("empty engine")
            .with_formal_attestation(Arc::new(FormalGateAttestation::new_for_test(false)));
        let err = engine
            .add_tighten_only_forbid_policy(
                Some("vp_forbid_test"),
                r#"forbid (principal, action == Octopus::Action::"inbound_perimeter", resource is Octopus::Host) when { context.inbound_port == 445 };"#,
            )
            .expect_err("unhealthy attestation must block virtual patch hotload");
        assert!(err.to_string().contains("ProofGatedPromotion"));
        assert_eq!(engine.policy_count(), 0);
    }
}
