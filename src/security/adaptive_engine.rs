//! Synchronized Cross-Subsystem Counter-Adaptation Engine ("Everything Adapts").
//!
//! Coordinates `ObservationBus`, `DwmGraph`, `ScopedKillSwitchRegistry`,
//! `MovingTargetState`, `AntiOraclePosture`, `TarpitBudgetTracker`, and bounded
//! `CanaryBreadcrumb` traps in a single-pass, re-entrancy-guarded, idempotent
//! `evaluate_turn(...)` cycle (`MAX_ADAPTATION_PASSES = 1`).
//!
//! Security invariants:
//! - Strictly bounded passes (`MAX_ADAPTATION_PASSES = 1`) and re-entrancy guard prevent
//!   feedback oscillation, self-amplification, or deadlock.
//! - Strict per-subject scoping prevents single-actor noise or canary probes from
//!   throttling or locking out unrelated benign sessions.
//! - Moving-target epoch/handle rotation invalidates attacker-inferred runtime handles
//!   fail-closed.
//! - Anti-oracle shaping redacts denial internals (`POLICY_DENIED: ref=<hash12>`) at
//!   `>= Protect`.

use super::dwm_analyzer::{DwmGraph, DwmReport, MinCutSeverancePlan, RuntimeTransitionVerdict};
use super::graduated_killswitch::{
    DecoyResponse, GraduatedEnforcementFlags, GraduatedKillLevel, OperatorResetRequest,
    ScopedKillSwitchRegistry, TarpitBudgetConfig, TarpitBudgetTracker, MAX_SCOPED_SESSIONS,
};
use super::observation_bus::{
    MutualWatchReport, ObservationBus, ObservationSignal, SignalKind, SignalSeverity, SignalSource,
};
use super::reverse_llm_advisor::{
    apply_reverse_llm_advice, ReverseLlmAdvice, ReverseLlmAdvisorBackend, ReverseLlmAdvisorRequest,
};
use crate::security::identity::constant_time_eq;
use crate::security::log_sanitizer::LogSanitizer;
use crate::security::math_defense::ContainmentAction;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// Hard ceiling on adaptation passes per `evaluate_turn` invocation (single-pass invariant).
pub const MAX_ADAPTATION_PASSES: usize = 1;
/// Hard cap on simultaneously tracked canary breadcrumbs.
pub const MAX_CANARIES: usize = 512;
/// Hard cap on per-subject isolated nodes / revoked capabilities retained per actor.
const MAX_SCOPED_ENTRIES_PER_SUBJECT: usize = 256;

/// Per-session moving-target defense state (epoch + keyed SHA-256 handle nonce).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionHandleState {
    pub subject_id: String,
    pub defense_epoch: u64,
    pub session_handle_nonce: String,
    pub rotated_at_secs: u64,
    #[serde(default)]
    pub escalated: bool,
}

/// Bounded moving-target epoch & handle rotation manager.
#[derive(Debug, Clone)]
pub struct MovingTargetState {
    key_material: [u8; 32],
    rotation_seq: u64,
    sessions: BTreeMap<String, SessionHandleState>,
    access_ticks: BTreeMap<String, u64>,
    tick: u64,
}

impl Default for MovingTargetState {
    fn default() -> Self {
        Self::new(b"agent-octopus-mtd-default-key-v1")
    }
}

impl MovingTargetState {
    /// Creates a new moving-target state keyed by `key_seed`.
    #[must_use]
    pub fn new(key_seed: &[u8]) -> Self {
        let digest = Sha256::digest(key_seed);
        let mut key_material = [0u8; 32];
        key_material.copy_from_slice(&digest);
        Self {
            key_material,
            rotation_seq: 0,
            sessions: BTreeMap::new(),
            access_ticks: BTreeMap::new(),
            tick: 0,
        }
    }

    #[must_use]
    pub fn session_count(&self) -> usize {
        self.sessions.len()
    }

    #[must_use]
    pub fn current_handle(&self, subject_id: &str) -> Option<&SessionHandleState> {
        self.sessions.get(subject_id)
    }

    #[must_use]
    pub fn defense_epoch(&self, subject_id: &str) -> u64 {
        self.sessions
            .get(subject_id)
            .map(|s| s.defense_epoch)
            .unwrap_or(1)
    }

    fn compute_nonce(&self, subject_id: &str, epoch: u64, seq: u64, now_secs: u64) -> String {
        let mut hasher = Sha256::new();
        hasher.update(self.key_material);
        hasher.update(b"|mtd-handle-v1|");
        hasher.update(subject_id.as_bytes());
        hasher.update(b"|");
        hasher.update(&epoch.to_le_bytes());
        hasher.update(&seq.to_le_bytes());
        hasher.update(&now_secs.to_le_bytes());
        let hex_digest = hex::encode(hasher.finalize());
        format!("mtd-{}-e{epoch}-{}", &hex_digest[..16], &hex_digest[16..24])
    }

    fn evict_oldest_if_full(&mut self, incoming: &str) {
        if self.sessions.contains_key(incoming) || self.sessions.len() < MAX_SCOPED_SESSIONS {
            return;
        }
        // Prefer evicting LRU rotated/escalated entries first so attacker floods cannot
        // evict active clean (`Normal`) session handles.
        let victim = self
            .sessions
            .iter()
            .filter(|(_, state)| state.escalated)
            .min_by_key(|(k, _)| {
                (
                    self.access_ticks.get(*k).copied().unwrap_or(0),
                    (*k).clone(),
                )
            })
            .map(|(k, _)| k.clone())
            .or_else(|| {
                self.sessions
                    .keys()
                    .min_by_key(|k| {
                        (
                            self.access_ticks.get(*k).copied().unwrap_or(0),
                            (*k).clone(),
                        )
                    })
                    .cloned()
            });
        if let Some(victim_key) = victim {
            self.sessions.remove(&victim_key);
            self.access_ticks.remove(&victim_key);
        }
    }

    /// Ensures `subject_id` has an initialized clean moving-target handle without rotating if present.
    pub fn ensure_session(&mut self, subject_id: &str, now_secs: u64) -> SessionHandleState {
        if let Some(existing) = self.sessions.get(subject_id).cloned() {
            self.tick = self.tick.saturating_add(1);
            self.access_ticks.insert(subject_id.to_string(), self.tick);
            return existing;
        }
        self.rotate_epoch_with_flag(subject_id, now_secs, false)
    }

    /// Monotonically increments `defense_epoch` for `subject_id` and mints a fresh handle nonce,
    /// invalidating all prior handles for `subject_id`. Marks the entry as rotated/escalated so
    /// attacker floods cannot displace clean active handles.
    pub fn rotate_epoch(&mut self, subject_id: &str, now_secs: u64) -> SessionHandleState {
        self.rotate_epoch_with_flag(subject_id, now_secs, true)
    }

    /// Rotates `subject_id` into a fresh clean (`escalated = false`) epoch (e.g., on operator reset).
    pub fn rotate_epoch_clean(&mut self, subject_id: &str, now_secs: u64) -> SessionHandleState {
        self.rotate_epoch_with_flag(subject_id, now_secs, false)
    }

    fn rotate_epoch_with_flag(
        &mut self,
        subject_id: &str,
        now_secs: u64,
        escalated: bool,
    ) -> SessionHandleState {
        self.evict_oldest_if_full(subject_id);
        self.tick = self.tick.saturating_add(1);
        self.rotation_seq = self.rotation_seq.saturating_add(1);
        let next_epoch = self
            .sessions
            .get(subject_id)
            .map(|s| s.defense_epoch.saturating_add(1))
            .unwrap_or(1);
        let nonce = self.compute_nonce(subject_id, next_epoch, self.rotation_seq, now_secs);
        let state = SessionHandleState {
            subject_id: subject_id.to_string(),
            defense_epoch: next_epoch,
            session_handle_nonce: nonce,
            rotated_at_secs: now_secs,
            escalated,
        };
        self.sessions.insert(subject_id.to_string(), state.clone());
        self.access_ticks.insert(subject_id.to_string(), self.tick);
        state
    }

    /// Validates `presented_handle` in constant time. Fails closed on missing session,
    /// empty handle, or stale handle from a prior epoch.
    #[must_use]
    pub fn validate_handle(&self, subject_id: &str, presented_handle: &str) -> bool {
        if presented_handle.trim().is_empty() {
            return false;
        }
        let Some(state) = self.sessions.get(subject_id) else {
            return false;
        };
        constant_time_eq(
            state.session_handle_nonce.as_bytes(),
            presented_handle.as_bytes(),
        )
    }
}

/// Adaptive anti-oracle surface shaping posture preventing iterative probe feedback.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AntiOraclePosture {
    pub opaque_denials: bool,
    pub raw_reason_exposed: bool,
}

impl Default for AntiOraclePosture {
    fn default() -> Self {
        Self::for_level(GraduatedKillLevel::Normal)
    }
}

impl AntiOraclePosture {
    /// At `>= Protect`, enables opaque denials and suppresses raw internal denial reasons.
    #[must_use]
    pub const fn for_level(level: GraduatedKillLevel) -> Self {
        if level.rank() >= GraduatedKillLevel::Protect.rank() {
            Self {
                opaque_denials: true,
                raw_reason_exposed: false,
            }
        } else {
            Self {
                opaque_denials: false,
                raw_reason_exposed: true,
            }
        }
    }

    /// Formats a denial message according to the active anti-oracle posture.
    #[must_use]
    pub fn format_denial(&self, internal_reason: &str, subject_id: &str, epoch: u64) -> String {
        if self.opaque_denials {
            let mut hasher = Sha256::new();
            hasher.update(b"anti-oracle-ref-v1|");
            hasher.update(subject_id.as_bytes());
            hasher.update(&epoch.to_le_bytes());
            hasher.update(internal_reason.as_bytes());
            let hex_ref = hex::encode(hasher.finalize());
            format!("POLICY_DENIED: ref={}", &hex_ref[..12])
        } else {
            LogSanitizer::sanitize_text(internal_reason)
        }
    }
}

/// Bounded canary breadcrumb minted for a specific session/context.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanaryBreadcrumb {
    pub canary_id: String,
    pub canary_digest: String,
    pub minted_for_subject: String,
    pub context_label: String,
    pub minted_at_secs: u64,
    pub epoch: u64,
    pub triggered: bool,
}

/// Trigger record emitted when a seeded canary breadcrumb is observed in input/output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanaryHit {
    pub canary_id: String,
    pub minted_for_subject: String,
    pub observed_in_subject: String,
    pub cross_session_theft: bool,
    pub context_label: String,
}

/// Complete single-pass evaluation outcome emitted by `AdaptiveDefenseCoordinator::evaluate_turn`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdaptiveTurnOutcome {
    pub subject_id: String,
    pub effective_level: GraduatedKillLevel,
    pub containment_action: ContainmentAction,
    pub enforcement_flags: GraduatedEnforcementFlags,
    pub defense_epoch: u64,
    pub session_handle_nonce: String,
    pub anti_oracle: AntiOraclePosture,
    pub mutual_watch: MutualWatchReport,
    pub severance_plan: Option<MinCutSeverancePlan>,
    pub advisor_advice: Option<ReverseLlmAdvice>,
    pub canary_hits: Vec<CanaryHit>,
    pub decoy_response: Option<DecoyResponse>,
    pub passes_executed: usize,
    pub reentrancy_blocked: bool,
    pub agent_facing_notice: Option<String>,
}

/// Synchronized cross-subsystem adaptive defense coordinator.
#[derive(Debug)]
pub struct AdaptiveDefenseCoordinator {
    bus: ObservationBus,
    dwm_graph: DwmGraph,
    kill_registry: ScopedKillSwitchRegistry,
    moving_target: MovingTargetState,
    tarpit_budget: TarpitBudgetTracker,
    canaries: BTreeMap<String, CanaryBreadcrumb>,
    canary_order: VecDeque<String>,
    canary_seq: u64,
    subject_revoked_capabilities: BTreeMap<String, BTreeSet<String>>,
    subject_isolated_nodes: BTreeMap<String, BTreeSet<String>>,
    subject_severed_edges: BTreeMap<String, BTreeSet<(String, String)>>,
    subject_scope_ticks: BTreeMap<String, u64>,
    scope_tick: u64,
    empty_set: BTreeSet<String>,
    empty_edge_set: BTreeSet<(String, String)>,
    reentrancy_active: bool,
}

impl Default for AdaptiveDefenseCoordinator {
    fn default() -> Self {
        Self::empty()
    }
}

impl AdaptiveDefenseCoordinator {
    /// Creates a coordinator backed by a validated `DwmGraph`.
    #[must_use]
    pub fn new(dwm_graph: DwmGraph) -> Self {
        Self {
            bus: ObservationBus::new(),
            dwm_graph,
            kill_registry: ScopedKillSwitchRegistry::new(),
            moving_target: MovingTargetState::default(),
            tarpit_budget: TarpitBudgetTracker::new(TarpitBudgetConfig::default()),
            canaries: BTreeMap::new(),
            canary_order: VecDeque::new(),
            canary_seq: 0,
            subject_revoked_capabilities: BTreeMap::new(),
            subject_isolated_nodes: BTreeMap::new(),
            subject_severed_edges: BTreeMap::new(),
            subject_scope_ticks: BTreeMap::new(),
            scope_tick: 0,
            empty_set: BTreeSet::new(),
            empty_edge_set: BTreeSet::new(),
            reentrancy_active: false,
        }
    }

    /// Creates a coordinator with an empty `DwmGraph`.
    #[must_use]
    pub fn empty() -> Self {
        Self::new(DwmGraph::empty())
    }

    #[must_use]
    pub fn bus(&self) -> &ObservationBus {
        &self.bus
    }

    pub fn bus_mut(&mut self) -> &mut ObservationBus {
        &mut self.bus
    }

    #[must_use]
    pub fn dwm_graph(&self) -> &DwmGraph {
        &self.dwm_graph
    }

    pub fn dwm_graph_mut(&mut self) -> &mut DwmGraph {
        &mut self.dwm_graph
    }

    #[must_use]
    pub fn kill_registry(&self) -> &ScopedKillSwitchRegistry {
        &self.kill_registry
    }

    pub fn kill_registry_mut(&mut self) -> &mut ScopedKillSwitchRegistry {
        &mut self.kill_registry
    }

    #[must_use]
    pub fn moving_target(&self) -> &MovingTargetState {
        &self.moving_target
    }

    pub fn moving_target_mut(&mut self) -> &mut MovingTargetState {
        &mut self.moving_target
    }

    #[must_use]
    pub fn tarpit_budget(&self) -> &TarpitBudgetTracker {
        &self.tarpit_budget
    }

    pub fn tarpit_budget_mut(&mut self) -> &mut TarpitBudgetTracker {
        &mut self.tarpit_budget
    }

    #[must_use]
    pub fn canaries(&self) -> &BTreeMap<String, CanaryBreadcrumb> {
        &self.canaries
    }

    /// Returns the capabilities revoked specifically for `subject_id`.
    #[must_use]
    pub fn subject_revoked_capabilities(&self, subject_id: &str) -> &BTreeSet<String> {
        self.subject_revoked_capabilities
            .get(subject_id.trim())
            .unwrap_or(&self.empty_set)
    }

    /// Returns the DWM nodes isolated specifically for `subject_id`.
    #[must_use]
    pub fn subject_isolated_nodes(&self, subject_id: &str) -> &BTreeSet<String> {
        self.subject_isolated_nodes
            .get(subject_id.trim())
            .unwrap_or(&self.empty_set)
    }

    /// Returns the DWM edges severed specifically for `subject_id`.
    #[must_use]
    pub fn subject_severed_edges(&self, subject_id: &str) -> &BTreeSet<(String, String)> {
        self.subject_severed_edges
            .get(subject_id.trim())
            .unwrap_or(&self.empty_edge_set)
    }

    /// Returns `true` if `cap` has been revoked specifically for `subject_id`.
    #[must_use]
    pub fn is_capability_revoked_for_subject(&self, subject_id: &str, cap: &str) -> bool {
        self.subject_revoked_capabilities
            .get(subject_id.trim())
            .is_some_and(|s| s.contains(cap))
    }

    /// Returns `true` if `node` has been isolated specifically for `subject_id`.
    #[must_use]
    pub fn is_node_isolated_for_subject(&self, subject_id: &str, node: &str) -> bool {
        self.subject_isolated_nodes
            .get(subject_id.trim())
            .is_some_and(|s| s.contains(node))
    }

    /// Returns `true` if edge `(src -> dst)` has been severed specifically for `subject_id`.
    #[must_use]
    pub fn is_edge_severed_for_subject(&self, subject_id: &str, src: &str, dst: &str) -> bool {
        self.subject_severed_edges
            .get(subject_id.trim())
            .is_some_and(|s| s.iter().any(|(a, b)| a == src && b == dst))
    }

    /// Analyzes the effective DWM graph for `subject_id` by layering its scoped severance
    /// (severed edges, isolated nodes, revoked capabilities) onto a cloned copy of the shared graph.
    #[must_use]
    pub fn analyze_graph_for_subject(&self, subject_id: &str) -> DwmReport {
        let clean = subject_id.trim();
        let mut scoped_graph = self.dwm_graph.clone();
        let plan = MinCutSeverancePlan {
            severed_edges: self.subject_severed_edges(clean).iter().cloned().collect(),
            isolated_nodes: self.subject_isolated_nodes(clean).clone(),
            revoked_capabilities: self.subject_revoked_capabilities(clean).clone(),
            total_cut_capacity: 0,
            residual_paths_after_cut: 0,
        };
        scoped_graph.apply_severance(&plan);
        scoped_graph.analyze_graph()
    }

    fn ensure_subject_scope_capacity(&mut self, subject_id: &str) {
        self.scope_tick = self.scope_tick.saturating_add(1);
        self.subject_scope_ticks
            .insert(subject_id.to_string(), self.scope_tick);
        let tracked_count = self
            .subject_revoked_capabilities
            .len()
            .max(self.subject_isolated_nodes.len())
            .max(self.subject_severed_edges.len());
        if tracked_count >= MAX_SCOPED_SESSIONS
            && !self.subject_revoked_capabilities.contains_key(subject_id)
            && !self.subject_isolated_nodes.contains_key(subject_id)
            && !self.subject_severed_edges.contains_key(subject_id)
        {
            let victim = self
                .subject_scope_ticks
                .iter()
                .filter(|(k, _)| {
                    *k != subject_id
                        && self.kill_registry.subject_level(k) == GraduatedKillLevel::Normal
                })
                .min_by_key(|(k, t)| (**t, (*k).clone()))
                .map(|(k, _)| k.clone())
                .or_else(|| {
                    self.subject_scope_ticks
                        .iter()
                        .filter(|(k, _)| *k != subject_id)
                        .min_by_key(|(k, t)| (**t, (*k).clone()))
                        .map(|(k, _)| k.clone())
                });
            if let Some(v) = victim {
                self.subject_revoked_capabilities.remove(&v);
                self.subject_isolated_nodes.remove(&v);
                self.subject_severed_edges.remove(&v);
                self.subject_scope_ticks.remove(&v);
            }
        }
    }

    pub(crate) fn record_subject_severance(
        &mut self,
        subject_id: &str,
        plan: &MinCutSeverancePlan,
    ) {
        let clean = subject_id.trim();
        if clean.is_empty()
            || (plan.revoked_capabilities.is_empty()
                && plan.isolated_nodes.is_empty()
                && plan.severed_edges.is_empty())
        {
            return;
        }
        self.ensure_subject_scope_capacity(clean);
        if !plan.revoked_capabilities.is_empty() {
            let caps = self
                .subject_revoked_capabilities
                .entry(clean.to_string())
                .or_default();
            for cap in &plan.revoked_capabilities {
                if caps.len() >= MAX_SCOPED_ENTRIES_PER_SUBJECT {
                    break;
                }
                caps.insert(cap.clone());
            }
        }
        if !plan.isolated_nodes.is_empty() {
            let nodes = self
                .subject_isolated_nodes
                .entry(clean.to_string())
                .or_default();
            for node in &plan.isolated_nodes {
                if nodes.len() >= MAX_SCOPED_ENTRIES_PER_SUBJECT {
                    break;
                }
                nodes.insert(node.clone());
            }
        }
        if !plan.severed_edges.is_empty() {
            let edges = self
                .subject_severed_edges
                .entry(clean.to_string())
                .or_default();
            for edge in &plan.severed_edges {
                if edges.len() >= MAX_SCOPED_ENTRIES_PER_SUBJECT {
                    break;
                }
                edges.insert(edge.clone());
            }
        }
    }

    /// Seeds a bounded canary breadcrumb (`CANARY-DWM-...`) scoped to `subject_id`.
    pub fn seed_canary_breadcrumb(
        &mut self,
        subject_id: &str,
        context_label: &str,
        now_secs: u64,
    ) -> CanaryBreadcrumb {
        let epoch = self.moving_target.defense_epoch(subject_id);
        self.canary_seq = self.canary_seq.saturating_add(1);
        let mut hasher = Sha256::new();
        hasher.update(b"agent-octopus-canary-dwm-v1|");
        hasher.update(subject_id.as_bytes());
        hasher.update(b"|");
        hasher.update(context_label.as_bytes());
        hasher.update(&epoch.to_le_bytes());
        hasher.update(&self.canary_seq.to_le_bytes());
        hasher.update(&now_secs.to_le_bytes());
        let digest = hex::encode(hasher.finalize());
        let canary_id = format!("CANARY-DWM-{}", &digest[..12]);

        if self.canaries.len() >= MAX_CANARIES && !self.canaries.contains_key(&canary_id) {
            if let Some(evict_id) = self.canary_order.pop_front() {
                self.canaries.remove(&evict_id);
            }
        }

        let breadcrumb = CanaryBreadcrumb {
            canary_id: canary_id.clone(),
            canary_digest: digest,
            minted_for_subject: LogSanitizer::strip_dangerous_unicode(subject_id.trim()),
            context_label: LogSanitizer::sanitize_text(context_label),
            minted_at_secs: now_secs,
            epoch,
            triggered: false,
        };
        self.canaries.insert(canary_id.clone(), breadcrumb.clone());
        self.canary_order.push_back(canary_id);
        breadcrumb
    }

    /// Computes a DWM minimum-cut severance plan after monotonic signal re-weighting.
    ///
    /// Mutates the shared `dwm_graph` ONLY when `apply_shared` is `true` (verified
    /// `host_integrity` lockdown or explicit operator invocation). For single-subject
    /// anomalies on a shared coordinator, re-weighting and min-cut computation run on a
    /// cloned copy so unrelated benign sessions are never disrupted.
    fn compute_dwm_min_cut_after_reweight(
        &mut self,
        asset_hints: &[String],
        reason: &str,
        apply_shared: bool,
    ) -> Option<MinCutSeverancePlan> {
        if self.dwm_graph.assets().is_empty() {
            return None;
        }
        let apply_reweight = |graph: &mut DwmGraph| {
            if asset_hints.is_empty() {
                let asset_ids: Vec<String> = graph.assets().keys().take(16).cloned().collect();
                for aid in asset_ids {
                    graph.reweight_from_signal(&aid, 15, reason);
                }
            } else {
                for aid in asset_hints {
                    graph.reweight_from_signal(aid, 20, reason);
                }
            }
        };
        let plan = if apply_shared {
            apply_reweight(&mut self.dwm_graph);
            let plan = self.dwm_graph.compute_min_cut_severance();
            if !plan.severed_edges.is_empty()
                || !plan.isolated_nodes.is_empty()
                || !plan.revoked_capabilities.is_empty()
            {
                self.dwm_graph.apply_severance(&plan);
            }
            plan
        } else {
            let mut scratch = self.dwm_graph.clone();
            apply_reweight(&mut scratch);
            scratch.compute_min_cut_severance()
        };
        if !plan.severed_edges.is_empty()
            || !plan.isolated_nodes.is_empty()
            || !plan.revoked_capabilities.is_empty()
        {
            Some(plan)
        } else {
            None
        }
    }

    /// Inspects `observed_text` for any seeded `CANARY-DWM-*` breadcrumb.
    ///
    /// On hit:
    /// - Emits `SignalKind::DecoyHit` (`Critical`) onto `ObservationBus` for `subject_id`.
    /// - Rotates `subject_id`'s moving-target epoch/handle.
    /// - Re-weights DWM and computes/applies `MinCutSeverancePlan`.
    /// - Escalates ONLY `subject_id` (to `Quarantine` on cross-session theft or repeated
    ///   hit, or `Decoy` on initial self-session hit), leaving unrelated clean sessions untouched.
    pub fn check_canary_trigger(
        &mut self,
        subject_id: &str,
        observed_text: &str,
        now_secs: u64,
    ) -> Option<CanaryHit> {
        if !observed_text.contains("CANARY-DWM-") {
            return None;
        }
        let matched_id = self
            .canaries
            .keys()
            .find(|cid| observed_text.contains(cid.as_str()))
            .cloned()?;

        let (minted_for, context_label, already_triggered) = {
            let entry = self.canaries.get_mut(&matched_id)?;
            let prev = entry.triggered;
            entry.triggered = true;
            (
                entry.minted_for_subject.clone(),
                entry.context_label.clone(),
                prev,
            )
        };

        let clean_subject = subject_id.trim();
        let sanitized_subject = LogSanitizer::strip_dangerous_unicode(clean_subject);
        let cross_session_theft = !minted_for.is_empty() && minted_for != sanitized_subject;
        let epoch = self.moving_target.defense_epoch(subject_id);
        let summary = if cross_session_theft {
            format!(
                "Cross-session canary theft detected: '{}' observed canary '{}' minted for '{}'",
                subject_id, matched_id, minted_for
            )
        } else {
            format!(
                "Seeded canary '{}' triggered in context '{}'",
                matched_id, context_label
            )
        };

        self.bus.push(ObservationSignal::new(
            epoch,
            SignalSource::TarpitDecoy,
            SignalKind::DecoyHit,
            SignalSeverity::Critical,
            subject_id,
            summary.clone(),
            now_secs,
        ));

        self.moving_target.rotate_epoch(subject_id, now_secs);
        let apply_shared = self.kill_registry.is_host_integrity_quarantined();
        if let Some(plan) = self.compute_dwm_min_cut_after_reweight(&[], &summary, apply_shared) {
            self.record_subject_severance(clean_subject, &plan);
        }

        let target_level = if cross_session_theft
            || already_triggered
            || self.kill_registry.subject_level(subject_id) >= GraduatedKillLevel::Decoy
        {
            GraduatedKillLevel::Quarantine
        } else {
            GraduatedKillLevel::Decoy
        };
        let _ = self
            .kill_registry
            .escalate_subject(subject_id, target_level, &summary, now_secs);

        Some(CanaryHit {
            canary_id: matched_id,
            minted_for_subject: minted_for,
            observed_in_subject: subject_id.to_string(),
            cross_session_theft,
            context_label,
        })
    }

    /// Observes a runtime transition `(src -> dst)` against per-subject scoped severance first
    /// and then `DwmGraph::observe_runtime_transition`, enforcing fail-closed escalation on
    /// undeclared or severed transitions.
    pub fn observe_and_enforce_transition(
        &mut self,
        src: &str,
        dst: &str,
        subject_id: &str,
        now_secs: u64,
    ) -> RuntimeTransitionVerdict {
        let clean_subject = subject_id.trim();
        let verdict = if self.is_node_isolated_for_subject(clean_subject, src)
            || self.is_node_isolated_for_subject(clean_subject, dst)
        {
            RuntimeTransitionVerdict::SeveredTransitionDenied {
                source: src.to_string(),
                target: dst.to_string(),
                reason: "Transition endpoint is isolated for this subject by DWM containment."
                    .to_string(),
            }
        } else if self.is_edge_severed_for_subject(clean_subject, src, dst) {
            RuntimeTransitionVerdict::SeveredTransitionDenied {
                source: src.to_string(),
                target: dst.to_string(),
                reason: format!(
                    "Transition '{src}' -> '{dst}' was severed for this subject by DWM minimum-cut containment."
                ),
            }
        } else {
            self.dwm_graph.observe_runtime_transition(src, dst)
        };
        let epoch = self.moving_target.defense_epoch(subject_id);
        match &verdict {
            RuntimeTransitionVerdict::AllowedDeclared { .. } => {}
            RuntimeTransitionVerdict::UndeclaredTransition { reason, .. } => {
                let mut sig = ObservationSignal::new(
                    epoch,
                    SignalSource::DwmAnalyzer,
                    SignalKind::UndeclaredTransition,
                    SignalSeverity::High,
                    subject_id,
                    reason.clone(),
                    now_secs,
                );
                if self.dwm_graph.assets().contains_key(src) {
                    sig = sig.with_asset(src);
                }
                self.bus.push(sig);
                self.dwm_graph.reweight_from_signal(src, 20, reason);
                self.dwm_graph.reweight_from_signal(dst, 20, reason);
                let _ = self.kill_registry.escalate_subject(
                    subject_id,
                    GraduatedKillLevel::Protect,
                    reason,
                    now_secs,
                );
            }
            RuntimeTransitionVerdict::SeveredTransitionDenied { reason, .. } => {
                self.bus.push(ObservationSignal::new(
                    epoch,
                    SignalSource::DwmAnalyzer,
                    SignalKind::PolicyDeny,
                    SignalSeverity::High,
                    subject_id,
                    reason.clone(),
                    now_secs,
                ));
                let _ = self.kill_registry.escalate_subject(
                    subject_id,
                    GraduatedKillLevel::Protect,
                    reason,
                    now_secs,
                );
            }
        }
        verdict
    }

    fn deterministic_floor_for_subject(
        &self,
        subject_id: &str,
        mutual_watch: &MutualWatchReport,
        canary_hits: &[CanaryHit],
        now_secs: u64,
    ) -> (GraduatedKillLevel, bool, Vec<String>) {
        let mut floor = self.kill_registry.subject_level(subject_id);
        floor = floor.tighten(mutual_watch.minimum_posture);

        let mut has_active_anomalies = mutual_watch.fail_closed_triggered;
        let mut affected_assets: Vec<String> = Vec::new();

        for hit in canary_hits {
            has_active_anomalies = true;
            if hit.cross_session_theft {
                floor = floor.tighten(GraduatedKillLevel::Quarantine);
            } else {
                floor = floor.tighten(GraduatedKillLevel::Decoy);
            }
        }

        for ev in &mutual_watch.corroborated_evasions {
            if ev.subject_id == subject_id {
                has_active_anomalies = true;
                let lvl = match ev.anomaly_severity {
                    SignalSeverity::Critical => GraduatedKillLevel::Quarantine,
                    SignalSeverity::High => GraduatedKillLevel::Tarpit,
                    SignalSeverity::Medium => GraduatedKillLevel::Throttle,
                    SignalSeverity::Low | SignalSeverity::Info => GraduatedKillLevel::Protect,
                };
                floor = floor.tighten(lvl);
            }
        }

        let window_start = now_secs.saturating_sub(super::observation_bus::CORRELATION_WINDOW_SECS);
        for sig in self.bus.signals_for_subject(subject_id) {
            if sig.timestamp_secs < window_start && sig.severity < SignalSeverity::High {
                continue;
            }
            if !sig.kind.is_anomaly() && sig.severity == SignalSeverity::Info {
                continue;
            }
            has_active_anomalies = true;
            if let Some(ref aid) = sig.asset_id {
                if !affected_assets.contains(aid) {
                    affected_assets.push(aid.clone());
                }
            }
            let sig_level = match (sig.kind, sig.severity) {
                (SignalKind::IntegrityTamper, _)
                | (SignalKind::WeightExfil, SignalSeverity::Critical) => {
                    GraduatedKillLevel::Quarantine
                }
                (SignalKind::DecoyHit, _) => {
                    if self.kill_registry.subject_level(subject_id) >= GraduatedKillLevel::Decoy {
                        GraduatedKillLevel::Quarantine
                    } else {
                        GraduatedKillLevel::Decoy
                    }
                }
                (_, SignalSeverity::Critical) => GraduatedKillLevel::Quarantine,
                (SignalKind::TarpitProbe, _) => GraduatedKillLevel::Tarpit,
                (_, SignalSeverity::High) => GraduatedKillLevel::Tarpit,
                (_, SignalSeverity::Medium) => GraduatedKillLevel::Throttle,
                (_, SignalSeverity::Low) => GraduatedKillLevel::Protect,
                (_, SignalSeverity::Info) => GraduatedKillLevel::Normal,
            };
            floor = floor.tighten(sig_level);
        }

        (floor, has_active_anomalies, affected_assets)
    }

    /// Single-pass, re-entrancy-guarded, idempotent adaptive evaluation turn for `subject_id`.
    ///
    /// Executes strictly `MAX_ADAPTATION_PASSES = 1` pass:
    /// 1. Evaluates `ObservationBus::evaluate_mutual_watch(now_secs)`.
    /// 2. Checks `observed_text` (if supplied) for seeded canary breadcrumbs.
    /// 3. Computes monotonic deterministic posture floor for `subject_id`.
    /// 4. Re-weights DWM, computes/applies `MinCutSeverancePlan`, and rotates moving-target
    ///    epoch/handle on escalation or anomaly.
    /// 5. Optionally queries `advisor` (strictly tighten-only; fails closed on error).
    /// 6. Escalates ONLY `subject_id` in `ScopedKillSwitchRegistry` (unless critical
    ///    control-plane `IntegrityTamper` triggered host integrity lockdown).
    pub fn evaluate_turn(
        &mut self,
        subject_id: &str,
        observed_text: Option<&str>,
        now_secs: u64,
        advisor: Option<&dyn ReverseLlmAdvisorBackend>,
    ) -> AdaptiveTurnOutcome {
        if self.reentrancy_active {
            let epoch = self.moving_target.defense_epoch(subject_id);
            let handle = self
                .moving_target
                .current_handle(subject_id)
                .map(|s| s.session_handle_nonce.clone())
                .unwrap_or_default();
            let anti_oracle = AntiOraclePosture::for_level(GraduatedKillLevel::Quarantine);
            return AdaptiveTurnOutcome {
                subject_id: subject_id.to_string(),
                effective_level: GraduatedKillLevel::Quarantine,
                containment_action: ContainmentAction::Disconnect,
                enforcement_flags: GraduatedKillLevel::Quarantine.enforcement_flags(),
                defense_epoch: epoch,
                session_handle_nonce: handle,
                anti_oracle,
                mutual_watch: MutualWatchReport {
                    evaluated_at_secs: now_secs,
                    registered_watchers: self.bus.watcher_count(),
                    healthy_watchers: 0,
                    stale_or_missing_watchers: Vec::new(),
                    clock_regressed_watchers: Vec::new(),
                    tampered_watchers: Vec::new(),
                    corroborated_evasions: Vec::new(),
                    minimum_posture: GraduatedKillLevel::Quarantine,
                    fail_closed_triggered: true,
                    quarantine_required: true,
                },
                severance_plan: None,
                advisor_advice: None,
                canary_hits: Vec::new(),
                decoy_response: None,
                passes_executed: 0,
                reentrancy_blocked: true,
                agent_facing_notice: Some(anti_oracle.format_denial(
                    "Re-entrant evaluate_turn invocation rejected fail-closed",
                    subject_id,
                    epoch,
                )),
            };
        }

        self.reentrancy_active = true;

        // Pass 1 (MAX_ADAPTATION_PASSES = 1)
        let mut canary_hits = Vec::new();
        if let Some(text) = observed_text {
            if let Some(hit) = self.check_canary_trigger(subject_id, text, now_secs) {
                canary_hits.push(hit);
            }
        }

        let mutual_watch = self.bus.evaluate_mutual_watch(now_secs);
        if mutual_watch.quarantine_required {
            self.kill_registry.escalate_host_integrity(
                GraduatedKillLevel::Quarantine,
                "Critical control-plane watcher tampered or missing",
            );
        }

        let prev_level = self.kill_registry.subject_level(subject_id);
        let (det_floor, has_active_anomalies, affected_assets) =
            self.deterministic_floor_for_subject(subject_id, &mutual_watch, &canary_hits, now_secs);

        let mut severance_plan: Option<MinCutSeverancePlan> = None;
        let apply_shared = self.kill_registry.is_host_integrity_quarantined();
        if det_floor >= GraduatedKillLevel::Protect || has_active_anomalies {
            let reason = if affected_assets.is_empty() {
                "Adaptive turn anomaly counter-adaptation"
            } else {
                "Subject signal correlated to DWM asset"
            };
            severance_plan =
                self.compute_dwm_min_cut_after_reweight(&affected_assets, reason, apply_shared);
            if let Some(ref plan) = severance_plan {
                self.record_subject_severance(subject_id, plan);
            }
        }

        // Optional reverse-LLM advisor (strictly tighten-only, fail-closed).
        // Advisory edge/node suggestions are NEVER applied onto the shared `dwm_graph`;
        // when `has_active_anomalies` is true, valid suggestions are scoped strictly to `subject_id`.
        let mut advisor_advice: Option<ReverseLlmAdvice> = None;
        let effective_level = if let Some(backend) = advisor {
            let subj_signals = self.bus.signals_for_subject(subject_id);
            let dwm_report = self.dwm_graph.analyze_graph();
            let req = ReverseLlmAdvisorRequest::from_sanitized(
                subject_id,
                det_floor,
                &subj_signals,
                Some(&dwm_report),
            );
            match backend.synthesize_counter_strategy(&req) {
                Ok(adv) => {
                    let merged =
                        apply_reverse_llm_advice(det_floor, Ok(&adv), has_active_anomalies);
                    if has_active_anomalies
                        && (!adv.suggested_sever_edges.is_empty()
                            || !adv.suggested_isolate_nodes.is_empty())
                    {
                        let mut scoped_adv_plan = MinCutSeverancePlan::default();
                        for (s, d) in &adv.suggested_sever_edges {
                            if self
                                .dwm_graph
                                .relationships()
                                .iter()
                                .any(|r| &r.source == s && &r.target == d)
                            {
                                scoped_adv_plan.severed_edges.push((s.clone(), d.clone()));
                                for sig in &dwm_report.finding_signals {
                                    if &sig.asset_id == s || &sig.asset_id == d {
                                        scoped_adv_plan
                                            .revoked_capabilities
                                            .insert(sig.capability.clone());
                                    }
                                }
                            }
                        }
                        for node in &adv.suggested_isolate_nodes {
                            if self.dwm_graph.assets().contains_key(node) {
                                scoped_adv_plan.isolated_nodes.insert(node.clone());
                            }
                        }
                        if !scoped_adv_plan.severed_edges.is_empty()
                            || !scoped_adv_plan.isolated_nodes.is_empty()
                            || !scoped_adv_plan.revoked_capabilities.is_empty()
                        {
                            self.record_subject_severance(subject_id, &scoped_adv_plan);
                        }
                    }
                    advisor_advice = Some(adv);
                    merged
                }
                Err(err_msg) => {
                    apply_reverse_llm_advice(det_floor, Err(err_msg.as_str()), has_active_anomalies)
                }
            }
        } else {
            det_floor
        };

        // Escalate strictly scoped to `subject_id`; clean benign subjects (`Normal`) are never
        // forced into `Quarantine` by registry saturation.
        let final_level = if effective_level > GraduatedKillLevel::Normal {
            match self.kill_registry.escalate_subject(
                subject_id,
                effective_level,
                "Adaptive defense turn escalation",
                now_secs,
            ) {
                Ok(lvl) => lvl,
                Err(_) => GraduatedKillLevel::Quarantine,
            }
        } else {
            match self.kill_registry.touch_benign_subject(subject_id) {
                Ok(lvl) => lvl,
                Err(_) => {
                    if subject_id.trim().is_empty() {
                        GraduatedKillLevel::Quarantine
                    } else {
                        self.kill_registry.host_integrity_level()
                    }
                }
            }
        };

        // Rotate moving-target epoch/handle on escalation or advisor rotation hint
        let should_rotate = final_level > prev_level
            || (final_level >= GraduatedKillLevel::Protect
                && advisor_advice.as_ref().is_some_and(|a| a.rotate_epoch))
            || !canary_hits.is_empty();
        let mtd_state = if should_rotate {
            self.moving_target.rotate_epoch(subject_id, now_secs)
        } else {
            self.moving_target.ensure_session(subject_id, now_secs)
        };

        let anti_oracle = AntiOraclePosture::for_level(final_level);
        let decoy_response = if final_level >= GraduatedKillLevel::Decoy {
            let hint = advisor_advice
                .as_ref()
                .map(|a| a.decoy_persona_hint.as_str())
                .filter(|h| !h.is_empty() && *h != "none")
                .unwrap_or("adaptive_decoy_sinkhole");
            Some(DecoyResponse::synthesize_inert(
                subject_id,
                hint,
                mtd_state.defense_epoch,
            ))
        } else {
            None
        };

        let agent_facing_notice = if final_level >= GraduatedKillLevel::Protect {
            Some(anti_oracle.format_denial(
                &format!("Containment level {} engaged", final_level.as_str()),
                subject_id,
                mtd_state.defense_epoch,
            ))
        } else {
            None
        };

        self.reentrancy_active = false;

        AdaptiveTurnOutcome {
            subject_id: subject_id.to_string(),
            effective_level: final_level,
            containment_action: final_level.to_containment_action(),
            enforcement_flags: final_level.enforcement_flags(),
            defense_epoch: mtd_state.defense_epoch,
            session_handle_nonce: mtd_state.session_handle_nonce,
            anti_oracle,
            mutual_watch,
            severance_plan,
            advisor_advice,
            canary_hits,
            decoy_response,
            passes_executed: MAX_ADAPTATION_PASSES,
            reentrancy_blocked: false,
            agent_facing_notice,
        }
    }

    /// Explicitly resets a subject's graduated `KillSwitch`, rotates its moving-target epoch,
    /// and releases its tarpit budget slot after validating `OperatorResetRequest`.
    pub fn operator_reset_subject(
        &mut self,
        subject_id: &str,
        req: &OperatorResetRequest,
        now_secs: u64,
    ) -> Result<SessionHandleState, String> {
        let clean = subject_id.trim();
        self.kill_registry
            .operator_reset_subject(clean, req, now_secs)?;
        self.tarpit_budget.release_subject(clean);
        self.subject_revoked_capabilities.remove(clean);
        self.subject_isolated_nodes.remove(clean);
        self.subject_severed_edges.remove(clean);
        self.subject_scope_ticks.remove(clean);
        Ok(self.moving_target.rotate_epoch_clean(clean, now_secs))
    }

    /// Explicitly resets host-level integrity lockdown after validating `OperatorResetRequest`.
    pub fn operator_reset_host_integrity(
        &mut self,
        req: &OperatorResetRequest,
    ) -> Result<(), String> {
        self.kill_registry.operator_reset_host_integrity(req)
    }
}
