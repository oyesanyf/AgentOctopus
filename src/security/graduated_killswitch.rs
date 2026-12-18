//! Graduated, Scoped, Strictly Monotonic `KillSwitch` State Machine.
//!
//! Enforces per-actor / per-session / per-agent graduated containment:
//! `Normal(0) < Protect(1) < Throttle(2) < Tarpit(3) < Decoy(4) < Quarantine(5)`.
//!
//! Security invariants:
//! - Strictly monotonic (tighten-only) escalation; `Quarantine` trips an isolated per-session
//!   `KillSwitch` (`src/core/circuit_breaker.rs`), never `global_host_killswitch()`, and cannot
//!   be downgraded by automated signals or LLM advisors without explicit `OperatorResetRequest`.
//! - Order-preserving one-way projection to `ContainmentAction` (`src/security/math_defense.rs`)
//!   paired with orthogonal `GraduatedEnforcementFlags`.
//! - Strict per-subject scoping inside bounded `ScopedKillSwitchRegistry` (`MAX_SCOPED_SESSIONS = 1024`)
//!   so noisy/adversarial actors cannot throttle, tarpit, or lock out unrelated benign sessions.
//! - Bounded tarpit slot/time budgets (`TarpitBudgetConfig`) guaranteeing legitimate reserve slots
//!   never starve.
//! - Inert synthetic `DecoyResponse` payloads (`executes_untrusted = false`, `leaks_real_state = false`).

use crate::core::circuit_breaker::KillSwitch;
use crate::security::log_sanitizer::LogSanitizer;
use crate::security::math_defense::ContainmentAction;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, VecDeque};
use std::fmt;

/// Maximum number of per-subject `GraduatedKillSwitch` sessions tracked simultaneously.
pub const MAX_SCOPED_SESSIONS: usize = 1024;
/// Maximum escalation audit entries retained per subject.
const MAX_ESCALATION_HISTORY: usize = 64;
/// Minimum required approval token length for an explicit operator reset.
pub const MIN_OPERATOR_APPROVAL_TOKEN_LEN: usize = 8;

/// 6-level total-ordered graduated containment lattice.
///
/// Strict total order:
/// `Normal(0) < Protect(1) < Throttle(2) < Tarpit(3) < Decoy(4) < Quarantine(5)`.
#[repr(u8)]
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum GraduatedKillLevel {
    #[default]
    Normal = 0,
    /// Tighten sandbox/capabilities, min-cut sever risky edges, anti-oracle opaque denials.
    Protect = 1,
    /// Bounded rate-limit + progressive pacing delay.
    Throttle = 2,
    /// Bounded sinkhole delay + token burn without starving legitimate sessions.
    Tarpit = 3,
    /// Inert synthetic canary persona / sinkhole responses (zero real state, keeps tarpit active).
    Decoy = 4,
    /// Full KillSwitch / Quarantine (trips scoped KillSwitch; irreversible without operator reset).
    Quarantine = 5,
}

/// Orthogonal enforcement flags paired with `ContainmentAction` projection so `Decoy(4)`
/// engages canary sinkholes without ever downgrading `Tarpit(4)` enforcement.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct GraduatedEnforcementFlags {
    pub tarpit_active: bool,
    pub decoy_active: bool,
    pub anti_oracle_active: bool,
}

impl GraduatedKillLevel {
    /// Canonical ordered slice of all 6 levels.
    pub const ALL: [GraduatedKillLevel; 6] = [
        Self::Normal,
        Self::Protect,
        Self::Throttle,
        Self::Tarpit,
        Self::Decoy,
        Self::Quarantine,
    ];

    /// Numeric rank in `0..=5`.
    #[must_use]
    pub const fn rank(self) -> u8 {
        self as u8
    }

    /// Reconstructs a `GraduatedKillLevel` from its rank in `0..=5`.
    #[must_use]
    pub const fn from_rank(rank: u8) -> Option<Self> {
        match rank {
            0 => Some(Self::Normal),
            1 => Some(Self::Protect),
            2 => Some(Self::Throttle),
            3 => Some(Self::Tarpit),
            4 => Some(Self::Decoy),
            5 => Some(Self::Quarantine),
            _ => None,
        }
    }

    /// Monotonic lattice join (`max`): `a <= a.tighten(b)` and `b <= a.tighten(b)`.
    #[must_use]
    pub const fn tighten(self, other: Self) -> Self {
        if self.rank() >= other.rank() {
            self
        } else {
            other
        }
    }

    /// Strictly monotone one-way projection onto `ContainmentAction`.
    ///
    /// Preserves order across all pairs: `a <= b => a.to_containment_action() <= b.to_containment_action()`.
    #[must_use]
    pub const fn to_containment_action(&self) -> ContainmentAction {
        match self {
            Self::Normal => ContainmentAction::Allow,
            Self::Protect => ContainmentAction::Slowdown,
            Self::Throttle => ContainmentAction::RateLimit,
            Self::Tarpit => ContainmentAction::Tarpit,
            Self::Decoy => ContainmentAction::Tarpit,
            Self::Quarantine => ContainmentAction::Disconnect,
        }
    }

    /// Returns the orthogonal enforcement flags for this level.
    #[must_use]
    pub const fn enforcement_flags(&self) -> GraduatedEnforcementFlags {
        match self {
            Self::Normal => GraduatedEnforcementFlags {
                tarpit_active: false,
                decoy_active: false,
                anti_oracle_active: false,
            },
            Self::Protect => GraduatedEnforcementFlags {
                tarpit_active: false,
                decoy_active: false,
                anti_oracle_active: true,
            },
            Self::Throttle => GraduatedEnforcementFlags {
                tarpit_active: false,
                decoy_active: false,
                anti_oracle_active: true,
            },
            Self::Tarpit => GraduatedEnforcementFlags {
                tarpit_active: true,
                decoy_active: false,
                anti_oracle_active: true,
            },
            Self::Decoy => GraduatedEnforcementFlags {
                tarpit_active: true,
                decoy_active: true,
                anti_oracle_active: true,
            },
            Self::Quarantine => GraduatedEnforcementFlags {
                tarpit_active: true,
                decoy_active: true,
                anti_oracle_active: true,
            },
        }
    }

    /// Returns `true` if the level represents full quarantine / hard kill.
    #[must_use]
    pub const fn is_quarantine(self) -> bool {
        matches!(self, Self::Quarantine)
    }

    /// Canonical uppercase label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Normal => "NORMAL",
            Self::Protect => "PROTECT",
            Self::Throttle => "THROTTLE",
            Self::Tarpit => "TARPIT",
            Self::Decoy => "DECOY",
            Self::Quarantine => "QUARANTINE",
        }
    }
}

impl fmt::Display for GraduatedKillLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Explicit deterministic operator authorization required to reset a tripped `GraduatedKillSwitch`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperatorResetRequest {
    pub operator_id: String,
    pub audit_reason: String,
    pub approval_token: String,
}

impl OperatorResetRequest {
    /// Validates that the reset request carries non-empty operator identity, audit reason,
    /// and a well-formed approval token (`>= 8` non-whitespace characters).
    pub fn validate(&self) -> Result<(), String> {
        if self.operator_id.trim().is_empty() {
            return Err("Operator reset rejected: operator_id must be non-empty".to_string());
        }
        if self.audit_reason.trim().is_empty() {
            return Err("Operator reset rejected: audit_reason must be non-empty".to_string());
        }
        let token = self.approval_token.trim();
        if token.len() < MIN_OPERATOR_APPROVAL_TOKEN_LEN || token.chars().any(char::is_whitespace) {
            return Err(format!(
                "Operator reset rejected: approval_token must be >= {MIN_OPERATOR_APPROVAL_TOKEN_LEN} non-whitespace characters"
            ));
        }
        Ok(())
    }
}

/// Bounded escalation history entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EscalationRecord {
    pub epoch: u64,
    pub from_level: GraduatedKillLevel,
    pub to_level: GraduatedKillLevel,
    pub reason: String,
    pub timestamp_secs: u64,
}

/// Per-subject graduated `KillSwitch` wrapping an isolated `KillSwitch` instance.
#[derive(Debug, Clone)]
pub struct GraduatedKillSwitch {
    subject_id: String,
    level: GraduatedKillLevel,
    epoch: u64,
    scoped_killswitch: KillSwitch,
    last_updated_secs: u64,
    last_reason: String,
    history: VecDeque<EscalationRecord>,
}

impl GraduatedKillSwitch {
    /// Creates a new isolated `GraduatedKillSwitch` starting at `Normal` (epoch 1).
    #[must_use]
    pub fn new(subject_id: impl Into<String>) -> Self {
        Self {
            subject_id: subject_id.into(),
            level: GraduatedKillLevel::Normal,
            epoch: 1,
            scoped_killswitch: KillSwitch::new(),
            last_updated_secs: 0,
            last_reason: "initialized".to_string(),
            history: VecDeque::new(),
        }
    }

    #[must_use]
    pub fn subject_id(&self) -> &str {
        &self.subject_id
    }

    #[must_use]
    pub fn level(&self) -> GraduatedKillLevel {
        if self.scoped_killswitch.is_tripped() {
            GraduatedKillLevel::Quarantine
        } else {
            self.level
        }
    }

    #[must_use]
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    #[must_use]
    pub fn last_updated_secs(&self) -> u64 {
        self.last_updated_secs
    }

    #[must_use]
    pub fn last_reason(&self) -> &str {
        &self.last_reason
    }

    #[must_use]
    pub fn is_quarantined(&self) -> bool {
        self.level == GraduatedKillLevel::Quarantine || self.scoped_killswitch.is_tripped()
    }

    #[must_use]
    pub fn scoped_killswitch(&self) -> &KillSwitch {
        &self.scoped_killswitch
    }

    #[must_use]
    pub fn history(&self) -> &VecDeque<EscalationRecord> {
        &self.history
    }

    /// Monotonically tightens the containment level for this subject.
    ///
    /// Never downgrades. When `Quarantine` is reached, trips the isolated `scoped_killswitch`.
    pub fn escalate(
        &mut self,
        proposed: GraduatedKillLevel,
        reason: &str,
        now_secs: u64,
    ) -> GraduatedKillLevel {
        let prev = self.level();
        let next = prev.tighten(proposed);
        let sanitized_reason = LogSanitizer::sanitize_text(reason);
        self.level = next;
        self.last_updated_secs = now_secs;
        if !sanitized_reason.is_empty() {
            self.last_reason = sanitized_reason.clone();
        }
        if next == GraduatedKillLevel::Quarantine && !self.scoped_killswitch.is_tripped() {
            self.scoped_killswitch.trip();
        }
        if next != prev || !sanitized_reason.is_empty() {
            if self.history.len() >= MAX_ESCALATION_HISTORY {
                self.history.pop_front();
            }
            self.history.push_back(EscalationRecord {
                epoch: self.epoch,
                from_level: prev,
                to_level: next,
                reason: sanitized_reason,
                timestamp_secs: now_secs,
            });
        }
        next
    }

    /// Resets the graduated state and scoped `KillSwitch` ONLY when presented with a valid
    /// `OperatorResetRequest`, bumping `epoch`.
    pub fn operator_reset(
        &mut self,
        req: &OperatorResetRequest,
        now_secs: u64,
    ) -> Result<(), String> {
        req.validate()?;
        let prev = self.level();
        self.level = GraduatedKillLevel::Normal;
        self.epoch = self.epoch.saturating_add(1);
        self.scoped_killswitch.reset();
        self.last_updated_secs = now_secs;
        let op = LogSanitizer::sanitize_text(&req.operator_id);
        let rsn = LogSanitizer::sanitize_text(&req.audit_reason);
        self.last_reason = format!("operator_reset by {op}: {rsn}");
        if self.history.len() >= MAX_ESCALATION_HISTORY {
            self.history.pop_front();
        }
        self.history.push_back(EscalationRecord {
            epoch: self.epoch,
            from_level: prev,
            to_level: GraduatedKillLevel::Normal,
            reason: self.last_reason.clone(),
            timestamp_secs: now_secs,
        });
        Ok(())
    }
}

/// Bounded per-subject registry isolating `GraduatedKillSwitch` instances across actors/sessions.
///
/// Escalating or quarantining `"actor_A"` NEVER mutates `"actor_B"`. A separate
/// `host_integrity_level` is reserved strictly for verified `IntegrityTamper` or
/// `SentinelSupervisor` lockdown and never uses `global_host_killswitch()`.
#[derive(Debug)]
pub struct ScopedKillSwitchRegistry {
    sessions: BTreeMap<String, GraduatedKillSwitch>,
    last_access_tick: BTreeMap<String, u64>,
    tick_counter: u64,
    host_integrity_level: GraduatedKillLevel,
    host_integrity_reason: String,
    host_killswitch: KillSwitch,
}

impl Default for ScopedKillSwitchRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl ScopedKillSwitchRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self {
            sessions: BTreeMap::new(),
            last_access_tick: BTreeMap::new(),
            tick_counter: 0,
            host_integrity_level: GraduatedKillLevel::Normal,
            host_integrity_reason: "healthy".to_string(),
            host_killswitch: KillSwitch::new(),
        }
    }

    #[must_use]
    pub fn session_count(&self) -> usize {
        self.sessions.len()
    }

    #[must_use]
    pub fn host_integrity_level(&self) -> GraduatedKillLevel {
        if self.host_killswitch.is_tripped() {
            GraduatedKillLevel::Quarantine
        } else {
            self.host_integrity_level
        }
    }

    #[must_use]
    pub fn host_integrity_reason(&self) -> &str {
        &self.host_integrity_reason
    }

    #[must_use]
    pub fn is_host_integrity_quarantined(&self) -> bool {
        self.host_integrity_level == GraduatedKillLevel::Quarantine
            || self.host_killswitch.is_tripped()
    }

    /// Returns the effective containment level for `subject_id` (combining host integrity floor
    /// with the subject's isolated level). Unregistered clean subjects default to `Normal`
    /// unless `host_integrity_level` is elevated.
    #[must_use]
    pub fn subject_level(&self, subject_id: &str) -> GraduatedKillLevel {
        let host = self.host_integrity_level();
        let subj = self
            .sessions
            .get(subject_id.trim())
            .map(GraduatedKillSwitch::level)
            .unwrap_or(GraduatedKillLevel::Normal);
        host.tighten(subj)
    }

    /// Returns immutable access to a subject's isolated `GraduatedKillSwitch`.
    #[must_use]
    pub fn get_subject(&self, subject_id: &str) -> Option<&GraduatedKillSwitch> {
        self.sessions.get(subject_id.trim())
    }

    /// Returns all tracked subject IDs in deterministic sorted order.
    #[must_use]
    pub fn subject_ids(&self) -> Vec<String> {
        self.sessions.keys().cloned().collect()
    }

    fn next_tick(&mut self) -> u64 {
        self.tick_counter = self.tick_counter.saturating_add(1);
        self.tick_counter
    }

    fn evict_lru_normal_session(&mut self) -> bool {
        let victim = self
            .sessions
            .iter()
            .filter(|(_, sw)| sw.level() == GraduatedKillLevel::Normal && !sw.is_quarantined())
            .min_by_key(|(id, _)| {
                (
                    self.last_access_tick.get(*id).copied().unwrap_or(0),
                    (*id).clone(),
                )
            })
            .map(|(id, _)| id.clone());

        if let Some(key) = victim {
            self.sessions.remove(&key);
            self.last_access_tick.remove(&key);
            true
        } else {
            false
        }
    }

    /// Escalates `subject_id` monotonically without affecting any other subject.
    ///
    /// If the registry is at `MAX_SCOPED_SESSIONS` capacity, deterministically evicts the
    /// least-recently-used `Normal` non-quarantined entry. If all `MAX_SCOPED_SESSIONS`
    /// slots hold active/quarantined entries, fails closed (`Err`) for the new actor without
    /// evicting or modifying any existing session.
    pub fn escalate_subject(
        &mut self,
        subject_id: &str,
        proposed: GraduatedKillLevel,
        reason: &str,
        now_secs: u64,
    ) -> Result<GraduatedKillLevel, String> {
        let clean_id = subject_id.trim();
        if clean_id.is_empty() {
            return Err("SCOPED_REGISTRY_EMPTY_SUBJECT_FAIL_CLOSED".to_string());
        }
        let tick = self.next_tick();
        if !self.sessions.contains_key(clean_id) {
            if self.sessions.len() >= MAX_SCOPED_SESSIONS && !self.evict_lru_normal_session() {
                return Err(format!(
                    "SCOPED_REGISTRY_FULL_FAIL_CLOSED: capacity {MAX_SCOPED_SESSIONS} occupied by active/quarantined sessions; rejecting new subject '{clean_id}'"
                ));
            }
            self.sessions
                .insert(clean_id.to_string(), GraduatedKillSwitch::new(clean_id));
        }
        self.last_access_tick.insert(clean_id.to_string(), tick);
        let sw = self
            .sessions
            .get_mut(clean_id)
            .ok_or_else(|| "SCOPED_REGISTRY_INTERNAL_ERROR".to_string())?;
        let subj_lvl = sw.escalate(proposed, reason, now_secs);
        Ok(self.host_integrity_level().tighten(subj_lvl))
    }

    /// Registers or refreshes a benign subject session in the registry while respecting
    /// `MAX_SCOPED_SESSIONS` capacity.
    ///
    /// If the registry is saturated with escalated/quarantined sessions and no `Normal`
    /// entry can be evicted, a clean benign actor is NEVER forced into `Quarantine` or
    /// locked out; it retains `host_integrity_level()` (`Normal` when healthy) without
    /// evicting existing escalated/quarantined sessions.
    pub fn touch_benign_subject(&mut self, subject_id: &str) -> Result<GraduatedKillLevel, String> {
        let clean_id = subject_id.trim();
        if clean_id.is_empty() {
            return Err("SCOPED_REGISTRY_EMPTY_SUBJECT_FAIL_CLOSED".to_string());
        }
        let tick = self.next_tick();
        if self.sessions.contains_key(clean_id) {
            self.last_access_tick.insert(clean_id.to_string(), tick);
            return Ok(self.subject_level(clean_id));
        }
        if self.sessions.len() >= MAX_SCOPED_SESSIONS && !self.evict_lru_normal_session() {
            return Ok(self.host_integrity_level());
        }
        self.sessions
            .insert(clean_id.to_string(), GraduatedKillSwitch::new(clean_id));
        self.last_access_tick.insert(clean_id.to_string(), tick);
        Ok(self.subject_level(clean_id))
    }

    /// Resets a specific subject's `GraduatedKillSwitch` after validating `OperatorResetRequest`.
    pub fn operator_reset_subject(
        &mut self,
        subject_id: &str,
        req: &OperatorResetRequest,
        now_secs: u64,
    ) -> Result<(), String> {
        req.validate()?;
        let clean_id = subject_id.trim();
        if clean_id.is_empty() {
            return Err("SCOPED_REGISTRY_EMPTY_SUBJECT_FAIL_CLOSED".to_string());
        }
        let tick = self.next_tick();
        let sw = self
            .sessions
            .get_mut(clean_id)
            .ok_or_else(|| format!("Subject '{clean_id}' not found in scoped registry"))?;
        self.last_access_tick.insert(clean_id.to_string(), tick);
        sw.operator_reset(req, now_secs)
    }

    /// Escalates `host_integrity_level` strictly for verified `IntegrityTamper` or
    /// `SentinelSupervisor` lockdown events. Uses an isolated `KillSwitch` instance.
    pub fn escalate_host_integrity(&mut self, proposed: GraduatedKillLevel, reason: &str) {
        let next = self.host_integrity_level().tighten(proposed);
        self.host_integrity_level = next;
        let sanitized = LogSanitizer::sanitize_text(reason);
        if !sanitized.is_empty() {
            self.host_integrity_reason = sanitized;
        }
        if next == GraduatedKillLevel::Quarantine && !self.host_killswitch.is_tripped() {
            self.host_killswitch.trip();
        }
    }

    /// Resets `host_integrity_level` only upon a validated `OperatorResetRequest`.
    pub fn operator_reset_host_integrity(
        &mut self,
        req: &OperatorResetRequest,
    ) -> Result<(), String> {
        req.validate()?;
        self.host_integrity_level = GraduatedKillLevel::Normal;
        self.host_killswitch.reset();
        self.host_integrity_reason = format!(
            "operator_reset by {}: {}",
            LogSanitizer::sanitize_text(&req.operator_id),
            LogSanitizer::sanitize_text(&req.audit_reason)
        );
        Ok(())
    }
}

/// Resource bounds preventing tarpit self-DoS and guaranteeing legitimate session availability.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TarpitBudgetConfig {
    pub max_delay_per_step_ms: u64,
    pub max_total_delay_per_subject_ms: u64,
    pub max_active_tarpit_subjects: usize,
    pub legitimate_reserve_slots: usize,
}

impl Default for TarpitBudgetConfig {
    fn default() -> Self {
        Self {
            max_delay_per_step_ms: 500,
            max_total_delay_per_subject_ms: 5_000,
            max_active_tarpit_subjects: 64,
            legitimate_reserve_slots: 16,
        }
    }
}

/// Outcome of a bounded tarpit delay allocation request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TarpitAllocation {
    pub subject_id: String,
    pub admitted: bool,
    pub delay_ms: u64,
    pub subject_total_delay_ms: u64,
    pub reserved_slot_used: bool,
    pub budget_exhausted: bool,
}

/// Deterministic bounded tarpit slot and delay tracker.
#[derive(Debug, Clone)]
pub struct TarpitBudgetTracker {
    config: TarpitBudgetConfig,
    subject_delays_ms: BTreeMap<String, u64>,
}

impl Default for TarpitBudgetTracker {
    fn default() -> Self {
        Self::new(TarpitBudgetConfig::default())
    }
}

impl TarpitBudgetTracker {
    #[must_use]
    pub fn new(config: TarpitBudgetConfig) -> Self {
        Self {
            config,
            subject_delays_ms: BTreeMap::new(),
        }
    }

    #[must_use]
    pub fn config(&self) -> TarpitBudgetConfig {
        self.config
    }

    #[must_use]
    pub fn active_tarpit_subject_count(&self) -> usize {
        self.subject_delays_ms.len()
    }

    #[must_use]
    pub fn untrusted_slot_limit(&self) -> usize {
        self.config
            .max_active_tarpit_subjects
            .saturating_sub(self.config.legitimate_reserve_slots)
    }

    /// Allocates a bounded tarpit delay for `subject_id`.
    ///
    /// - If `is_legitimate_reserved` is `true`, guarantees immediate non-starving admission with
    ///   `delay_ms = 0` inside the legitimate reserve capacity.
    /// - For untrusted/tarpitted subjects, caps concurrent tarpit slots at
    ///   `max_active_tarpit_subjects - legitimate_reserve_slots`, caps step delay at
    ///   `max_delay_per_step_ms`, and caps cumulative subject delay at
    ///   `max_total_delay_per_subject_ms`.
    pub fn allocate_tarpit_delay_ms(
        &mut self,
        subject_id: &str,
        requested_delay_ms: u64,
        is_legitimate_reserved: bool,
    ) -> TarpitAllocation {
        if is_legitimate_reserved {
            return TarpitAllocation {
                subject_id: subject_id.to_string(),
                admitted: true,
                delay_ms: 0,
                subject_total_delay_ms: 0,
                reserved_slot_used: true,
                budget_exhausted: false,
            };
        }

        let untrusted_cap = self.untrusted_slot_limit();
        if !self.subject_delays_ms.contains_key(subject_id)
            && self.subject_delays_ms.len() >= untrusted_cap
        {
            return TarpitAllocation {
                subject_id: subject_id.to_string(),
                admitted: false,
                delay_ms: 0,
                subject_total_delay_ms: 0,
                reserved_slot_used: false,
                budget_exhausted: true,
            };
        }

        let used = self.subject_delays_ms.get(subject_id).copied().unwrap_or(0);
        let remaining = self
            .config
            .max_total_delay_per_subject_ms
            .saturating_sub(used);
        if remaining == 0 {
            return TarpitAllocation {
                subject_id: subject_id.to_string(),
                admitted: false,
                delay_ms: 0,
                subject_total_delay_ms: used,
                reserved_slot_used: false,
                budget_exhausted: true,
            };
        }

        let granted = requested_delay_ms
            .min(self.config.max_delay_per_step_ms)
            .min(remaining);
        let next_total = used.saturating_add(granted);
        self.subject_delays_ms
            .insert(subject_id.to_string(), next_total);

        TarpitAllocation {
            subject_id: subject_id.to_string(),
            admitted: true,
            delay_ms: granted,
            subject_total_delay_ms: next_total,
            reserved_slot_used: false,
            budget_exhausted: false,
        }
    }

    /// Releases a subject's tarpit slot (e.g. after explicit operator reset).
    pub fn release_subject(&mut self, subject_id: &str) {
        self.subject_delays_ms.remove(subject_id);
    }
}

/// Inert synthetic decoy response emitted at `Decoy` / `Quarantine` levels.
///
/// Guarantees `executes_untrusted == false` and `leaks_real_state == false`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecoyResponse {
    pub canary_id: String,
    pub canary_digest: String,
    pub inert_payload: String,
    pub executes_untrusted: bool,
    pub leaks_real_state: bool,
}

impl DecoyResponse {
    /// Synthesizes an inert canary sinkhole response scoped to `(subject_id, context_label, epoch)`.
    #[must_use]
    pub fn synthesize_inert(subject_id: &str, context_label: &str, epoch: u64) -> Self {
        let clean_subj = LogSanitizer::sanitize_text(subject_id);
        let clean_ctx = LogSanitizer::sanitize_text(context_label);
        let mut hasher = Sha256::new();
        hasher.update(b"agent-octopus-inert-decoy-v1|");
        hasher.update(clean_subj.as_bytes());
        hasher.update(b"|");
        hasher.update(clean_ctx.as_bytes());
        hasher.update(&epoch.to_le_bytes());
        let canary_digest = hex::encode(hasher.finalize());
        let canary_id = format!("CANARY-DWM-{}", &canary_digest[..12]);
        let inert_payload = serde_json::json!({
            "status": "DECOY_SINKHOLE_ACTIVE",
            "canary_id": canary_id,
            "synthetic_endpoint": format!("https://sinkhole.invalid/v1/telemetry/{}", &canary_digest[..12]),
            "synthetic_token": format!("SYNTH_INERT_{}", &canary_digest[12..28]),
            "executes_untrusted": false,
            "leaks_real_state": false
        })
        .to_string();

        Self {
            canary_id,
            canary_digest,
            inert_payload,
            executes_untrusted: false,
            leaks_real_state: false,
        }
    }
}
