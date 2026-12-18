//! Shared Deterministic Observation Bus & Mutual Cross-Layer Watchers.
//!
//! Implements the "everything watches" substrate with strict memory ceilings,
//! deterministic 3-tier fallback eviction, single-pass mutual watcher liveness
//! checks, clock-regression fail-closed guards, and cross-layer corroboration
//! catching quiet single-layer evasion scoped strictly per `subject_id`.

use super::graduated_killswitch::GraduatedKillLevel;
use crate::security::log_sanitizer::LogSanitizer;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// Maximum number of signals retained in the shared observation bus ring.
pub const MAX_BUS_EVENTS: usize = 2048;
/// Maximum number of registered subsystem watchers.
pub const MAX_WATCHERS: usize = 64;
/// Maximum number of subjects tracked in the per-subject correlation window.
pub const MAX_SUBJECT_CORRELATIONS: usize = 1024;
/// Cross-layer corroboration window in seconds.
pub const CORRELATION_WINDOW_SECS: u64 = 60;
/// Maximum number of sticky quarantine-latched subject identifiers.
pub const MAX_QUORUM_LATCHED_SUBJECTS: usize = 1024;
/// Maximum recent signals retained per subject in the correlation index.
const MAX_SIGNALS_PER_SUBJECT: usize = 32;

/// Authoritative AgentOctopus subsystem emitting or corroborating observation signals.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignalSource {
    Harness,
    HostNetworkIsolation,
    ActiveSockets,
    FileLineage,
    DlpLineage,
    ExecSensor,
    PersistenceWatchdog,
    AgentjackingGuard,
    Monitorability,
    CedarPolicy,
    BendGate,
    SentinelRing,
    LoopbackProxy,
    WebApi,
    StixThreatIntel,
    BenchmarkRunner,
    DwmAnalyzer,
    ReverseLlmAdvisor,
    TarpitDecoy,
}

impl SignalSource {
    /// Returns `true` if tampering, missing, or stale status on this watcher requires
    /// full `Quarantine` rather than `Protect`.
    #[must_use]
    pub const fn is_critical_control_plane(self) -> bool {
        matches!(
            self,
            Self::SentinelRing | Self::BendGate | Self::CedarPolicy
        )
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Harness => "harness",
            Self::HostNetworkIsolation => "host_network_isolation",
            Self::ActiveSockets => "active_sockets",
            Self::FileLineage => "file_lineage",
            Self::DlpLineage => "dlp_lineage",
            Self::ExecSensor => "exec_sensor",
            Self::PersistenceWatchdog => "persistence_watchdog",
            Self::AgentjackingGuard => "agentjacking_guard",
            Self::Monitorability => "monitorability",
            Self::CedarPolicy => "cedar_policy",
            Self::BendGate => "bend_gate",
            Self::SentinelRing => "sentinel_ring",
            Self::LoopbackProxy => "loopback_proxy",
            Self::WebApi => "web_api",
            Self::StixThreatIntel => "stix_threat_intel",
            Self::BenchmarkRunner => "benchmark_runner",
            Self::DwmAnalyzer => "dwm_analyzer",
            Self::ReverseLlmAdvisor => "reverse_llm_advisor",
            Self::TarpitDecoy => "tarpit_decoy",
        }
    }
}

/// Typed security or telemetry signal category emitted onto `ObservationBus`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignalKind {
    BreakInProbe,
    BreakOutAttempt,
    LateralProbe,
    WeightExfil,
    PersistenceDrift,
    PromptWorm,
    CotBlindspot,
    CrossTurnEvasion,
    UndeclaredTransition,
    StixIndicatorMatch,
    DwmRiskSpike,
    BenchmarkRegression,
    DecoyHit,
    TarpitProbe,
    PolicyDeny,
    WatcherHeartbeat,
    WatcherDrift,
    IntegrityTamper,
}

impl SignalKind {
    /// Returns `true` if this kind represents an adversarial, anomaly, or policy-violation signal.
    #[must_use]
    pub const fn is_anomaly(self) -> bool {
        !matches!(self, Self::WatcherHeartbeat)
    }

    /// Returns `true` if this signal carries quarantine-level integrity or exfiltration weight.
    #[must_use]
    pub const fn is_quarantine_grade(self) -> bool {
        matches!(
            self,
            Self::IntegrityTamper | Self::WeightExfil | Self::DecoyHit
        )
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BreakInProbe => "break_in_probe",
            Self::BreakOutAttempt => "break_out_attempt",
            Self::LateralProbe => "lateral_probe",
            Self::WeightExfil => "weight_exfil",
            Self::PersistenceDrift => "persistence_drift",
            Self::PromptWorm => "prompt_worm",
            Self::CotBlindspot => "cot_blindspot",
            Self::CrossTurnEvasion => "cross_turn_evasion",
            Self::UndeclaredTransition => "undeclared_transition",
            Self::StixIndicatorMatch => "stix_indicator_match",
            Self::DwmRiskSpike => "dwm_risk_spike",
            Self::BenchmarkRegression => "benchmark_regression",
            Self::DecoyHit => "decoy_hit",
            Self::TarpitProbe => "tarpit_probe",
            Self::PolicyDeny => "policy_deny",
            Self::WatcherHeartbeat => "watcher_heartbeat",
            Self::WatcherDrift => "watcher_drift",
            Self::IntegrityTamper => "integrity_tamper",
        }
    }
}

/// Strictly ordered severity scale: `Info(0) < Low(1) < Medium(2) < High(3) < Critical(4)`.
#[repr(u8)]
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum SignalSeverity {
    #[default]
    Info = 0,
    Low = 1,
    Medium = 2,
    High = 3,
    Critical = 4,
}

impl SignalSeverity {
    #[must_use]
    pub const fn rank(self) -> u8 {
        self as u8
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

/// Bounded structured observation signal pushed onto `ObservationBus`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservationSignal {
    pub seq: u64,
    pub epoch: u64,
    pub source: SignalSource,
    pub kind: SignalKind,
    pub severity: SignalSeverity,
    pub subject_id: String,
    pub asset_id: Option<String>,
    pub summary: String,
    pub cwe: Option<String>,
    pub atlas_id: Option<String>,
    pub confidence_milli: u16,
    pub timestamp_secs: u64,
}

impl ObservationSignal {
    /// Constructs a signal with `seq = 0` (assigned monotonically on `ObservationBus::push`).
    #[must_use]
    pub fn new(
        epoch: u64,
        source: SignalSource,
        kind: SignalKind,
        severity: SignalSeverity,
        subject_id: impl Into<String>,
        summary: impl Into<String>,
        timestamp_secs: u64,
    ) -> Self {
        Self {
            seq: 0,
            epoch,
            source,
            kind,
            severity,
            subject_id: subject_id.into(),
            asset_id: None,
            summary: summary.into(),
            cwe: None,
            atlas_id: None,
            confidence_milli: 1000,
            timestamp_secs,
        }
    }

    #[must_use]
    pub fn with_asset(mut self, asset_id: impl Into<String>) -> Self {
        self.asset_id = Some(asset_id.into());
        self
    }

    #[must_use]
    pub fn with_taxonomy(mut self, cwe: Option<String>, atlas_id: Option<String>) -> Self {
        self.cwe = cwe;
        self.atlas_id = atlas_id;
        self
    }
}

/// Registered subsystem watcher monitored by `ObservationBus::evaluate_mutual_watch`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatcherRegistration {
    pub id: SignalSource,
    pub ttl_secs: u64,
    pub last_heartbeat_secs: u64,
    pub last_seq: u64,
    pub required_for_healthy: bool,
}

/// Stale, missing, or clock-regressed watcher diagnostic.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatcherIssue {
    pub source: SignalSource,
    pub reason: String,
    pub critical_control_plane: bool,
}

/// Cross-layer corroboration finding ("quiet single-layer evasion catch") scoped strictly
/// to a single `subject_id`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorroboratedEvasion {
    pub subject_id: String,
    pub benign_layer: SignalSource,
    pub anomaly_layer: SignalSource,
    pub anomaly_kind: SignalKind,
    pub anomaly_severity: SignalSeverity,
    pub window_secs: u64,
    pub detail: String,
}

/// Result of a single-pass deterministic mutual-watch and cross-layer corroboration sweep.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MutualWatchReport {
    pub evaluated_at_secs: u64,
    pub registered_watchers: usize,
    pub healthy_watchers: usize,
    pub stale_or_missing_watchers: Vec<WatcherIssue>,
    pub clock_regressed_watchers: Vec<SignalSource>,
    pub tampered_watchers: Vec<SignalSource>,
    pub corroborated_evasions: Vec<CorroboratedEvasion>,
    pub minimum_posture: GraduatedKillLevel,
    pub fail_closed_triggered: bool,
    pub quarantine_required: bool,
}

/// Shared bounded deterministic observation bus and cross-layer watcher coordinator.
#[derive(Debug, Clone)]
pub struct ObservationBus {
    events: VecDeque<ObservationSignal>,
    watchers: BTreeMap<SignalSource, WatcherRegistration>,
    subject_correlations: BTreeMap<String, VecDeque<ObservationSignal>>,
    quarantine_latched_subjects: BTreeSet<String>,
    tampered_sources: BTreeSet<SignalSource>,
    missing_sources: BTreeSet<SignalSource>,
    clock_regressed_sources: BTreeSet<SignalSource>,
    next_seq: u64,
    total_pushed: u64,
    total_critical_events: u64,
    total_evicted_high_sev: u64,
}

impl Default for ObservationBus {
    fn default() -> Self {
        Self::new()
    }
}

impl ObservationBus {
    #[must_use]
    pub fn new() -> Self {
        Self {
            events: VecDeque::with_capacity(256),
            watchers: BTreeMap::new(),
            subject_correlations: BTreeMap::new(),
            quarantine_latched_subjects: BTreeSet::new(),
            tampered_sources: BTreeSet::new(),
            missing_sources: BTreeSet::new(),
            clock_regressed_sources: BTreeSet::new(),
            next_seq: 1,
            total_pushed: 0,
            total_critical_events: 0,
            total_evicted_high_sev: 0,
        }
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.events.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    #[must_use]
    pub fn total_pushed(&self) -> u64 {
        self.total_pushed
    }

    #[must_use]
    pub fn total_critical_events(&self) -> u64 {
        self.total_critical_events
    }

    #[must_use]
    pub fn total_evicted_high_sev(&self) -> u64 {
        self.total_evicted_high_sev
    }

    #[must_use]
    pub fn quarantine_latched_subjects(&self) -> &BTreeSet<String> {
        &self.quarantine_latched_subjects
    }

    #[must_use]
    pub fn watcher_count(&self) -> usize {
        self.watchers.len()
    }

    #[must_use]
    pub fn subject_correlation_count(&self) -> usize {
        self.subject_correlations.len()
    }

    #[must_use]
    pub fn events(&self) -> &VecDeque<ObservationSignal> {
        &self.events
    }

    /// Registers or updates a subsystem watcher (bounded at `MAX_WATCHERS = 64`).
    pub fn register_watcher(&mut self, reg: WatcherRegistration) -> Result<(), String> {
        if !self.watchers.contains_key(&reg.id) && self.watchers.len() >= MAX_WATCHERS {
            return Err(format!(
                "ObservationBus watcher registry full ({MAX_WATCHERS} max)"
            ));
        }
        self.missing_sources.remove(&reg.id);
        self.watchers.insert(reg.id, reg);
        Ok(())
    }

    /// Marks a required watcher as explicitly missing/unresponsive (fail-closed).
    pub fn mark_watcher_missing(&mut self, source: SignalSource) {
        self.missing_sources.insert(source);
    }

    /// Marks a watcher as tampered (fail-closed).
    pub fn mark_watcher_tampered(&mut self, source: SignalSource) {
        self.tampered_sources.insert(source);
    }

    /// Updates a watcher heartbeat timestamp and sequence number.
    ///
    /// Returns `false` and flags clock regression fail-closed if `now_secs < last_heartbeat_secs`.
    pub fn record_heartbeat(&mut self, source: SignalSource, now_secs: u64, seq: u64) -> bool {
        if let Some(reg) = self.watchers.get_mut(&source) {
            if now_secs < reg.last_heartbeat_secs {
                self.clock_regressed_sources.insert(source);
                return false;
            }
            reg.last_heartbeat_secs = now_secs;
            reg.last_seq = reg.last_seq.max(seq);
            self.missing_sources.remove(&source);
            true
        } else {
            let _ = self.register_watcher(WatcherRegistration {
                id: source,
                ttl_secs: CORRELATION_WINDOW_SECS,
                last_heartbeat_secs: now_secs,
                last_seq: seq,
                required_for_healthy: true,
            });
            true
        }
    }

    fn is_quarantine_or_tamper(sig: &ObservationSignal) -> bool {
        sig.kind == SignalKind::IntegrityTamper
            || sig.kind.is_quarantine_grade()
            || sig.severity == SignalSeverity::Critical
    }

    fn evict_one_event(&mut self) {
        if self.events.is_empty() {
            return;
        }
        // Tier 1: oldest with severity < High
        if let Some(idx) = self
            .events
            .iter()
            .position(|e| e.severity < SignalSeverity::High)
        {
            self.events.remove(idx);
            return;
        }
        // Tier 2: oldest non-IntegrityTamper / non-quarantine event
        if let Some(idx) = self
            .events
            .iter()
            .position(|e| !Self::is_quarantine_or_tamper(e))
        {
            if let Some(removed) = self.events.remove(idx) {
                if removed.severity >= SignalSeverity::High {
                    self.total_evicted_high_sev = self.total_evicted_high_sev.saturating_add(1);
                }
            }
            return;
        }
        // Tier 3: oldest overall while preserving sticky counters
        if let Some(removed) = self.events.pop_front() {
            if removed.severity >= SignalSeverity::High {
                self.total_evicted_high_sev = self.total_evicted_high_sev.saturating_add(1);
            }
        }
    }

    fn record_subject_correlation(&mut self, sig: &ObservationSignal) {
        if sig.subject_id.is_empty() {
            return;
        }
        if !self.subject_correlations.contains_key(&sig.subject_id)
            && self.subject_correlations.len() >= MAX_SUBJECT_CORRELATIONS
        {
            let victim = self
                .subject_correlations
                .iter()
                .filter(|(id, _)| !self.quarantine_latched_subjects.contains(*id))
                .min_by_key(|(id, q)| {
                    (
                        q.back()
                            .map(|s| (s.timestamp_secs, s.seq))
                            .unwrap_or((0, 0)),
                        (*id).clone(),
                    )
                })
                .map(|(id, _)| id.clone())
                .or_else(|| {
                    self.subject_correlations
                        .iter()
                        .min_by_key(|(id, q)| {
                            (
                                q.back()
                                    .map(|s| (s.timestamp_secs, s.seq))
                                    .unwrap_or((0, 0)),
                                (*id).clone(),
                            )
                        })
                        .map(|(id, _)| id.clone())
                });
            if let Some(v) = victim {
                self.subject_correlations.remove(&v);
            }
        }
        let queue = self
            .subject_correlations
            .entry(sig.subject_id.clone())
            .or_default();
        if queue.len() >= MAX_SIGNALS_PER_SUBJECT {
            queue.pop_front();
        }
        queue.push_back(sig.clone());
    }

    /// Pushes a sanitized signal onto the bounded `ObservationBus`, assigning a monotonic
    /// sequence number and enforcing `MAX_BUS_EVENTS` via 3-tier fallback eviction.
    pub fn push(&mut self, mut signal: ObservationSignal) -> ObservationSignal {
        signal.seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        self.total_pushed = self.total_pushed.saturating_add(1);

        signal.subject_id = LogSanitizer::strip_dangerous_unicode(signal.subject_id.trim());
        signal.summary = LogSanitizer::sanitize_text(&signal.summary);
        if let Some(ref mut asset) = signal.asset_id {
            *asset = LogSanitizer::strip_dangerous_unicode(asset.trim());
        }
        signal.confidence_milli = signal.confidence_milli.min(1000);

        if signal.severity == SignalSeverity::Critical {
            self.total_critical_events = self.total_critical_events.saturating_add(1);
        }
        if signal.kind == SignalKind::IntegrityTamper {
            self.tampered_sources.insert(signal.source);
        }
        if Self::is_quarantine_or_tamper(&signal)
            && !signal.subject_id.is_empty()
            && self.quarantine_latched_subjects.len() < MAX_QUORUM_LATCHED_SUBJECTS
        {
            self.quarantine_latched_subjects
                .insert(signal.subject_id.clone());
        }

        // Refresh watcher heartbeat if this is an authentic watcher heartbeat
        if signal.kind == SignalKind::WatcherHeartbeat {
            let _ = self.record_heartbeat(signal.source, signal.timestamp_secs, signal.seq);
        }

        if self.events.len() >= MAX_BUS_EVENTS {
            self.evict_one_event();
        }
        self.events.push_back(signal.clone());
        self.record_subject_correlation(&signal);
        signal
    }

    /// Returns recent signals for `subject_id` in chronological order.
    #[must_use]
    pub fn signals_for_subject(&self, subject_id: &str) -> Vec<ObservationSignal> {
        self.subject_correlations
            .get(subject_id)
            .map(|q| q.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// Clears sticky tamper/missing/clock-regression flags for a specific watcher after
    /// validated operator recovery.
    pub fn clear_watcher_faults(&mut self, source: SignalSource, now_secs: u64) {
        self.tampered_sources.remove(&source);
        self.missing_sources.remove(&source);
        self.clock_regressed_sources.remove(&source);
        if let Some(reg) = self.watchers.get_mut(&source) {
            reg.last_heartbeat_secs = now_secs;
        }
    }

    /// Single-pass deterministic mutual-watch and cross-layer corroboration evaluation.
    ///
    /// Never emits recursive events or mutates bus state, guaranteeing zero oscillation.
    #[must_use]
    pub fn evaluate_mutual_watch(&self, now_secs: u64) -> MutualWatchReport {
        let mut stale_or_missing_watchers = Vec::new();
        let mut clock_regressed_watchers: Vec<SignalSource> =
            self.clock_regressed_sources.iter().copied().collect();
        let tampered_watchers: Vec<SignalSource> = self.tampered_sources.iter().copied().collect();

        let mut healthy_watchers = 0usize;
        let mut minimum_posture = GraduatedKillLevel::Normal;
        let mut quarantine_required = false;

        // 1. Check explicitly tampered watchers
        for &src in &self.tampered_sources {
            let critical = src.is_critical_control_plane();
            if critical {
                quarantine_required = true;
                minimum_posture = minimum_posture.tighten(GraduatedKillLevel::Quarantine);
            } else {
                minimum_posture = minimum_posture.tighten(GraduatedKillLevel::Protect);
            }
            stale_or_missing_watchers.push(WatcherIssue {
                source: src,
                reason: format!("Watcher '{}' reported integrity tamper", src.as_str()),
                critical_control_plane: critical,
            });
        }

        // 2. Check explicitly missing watchers
        for &src in &self.missing_sources {
            let critical = src.is_critical_control_plane();
            if critical {
                quarantine_required = true;
                minimum_posture = minimum_posture.tighten(GraduatedKillLevel::Quarantine);
            } else {
                minimum_posture = minimum_posture.tighten(GraduatedKillLevel::Protect);
            }
            if !self.tampered_sources.contains(&src) {
                stale_or_missing_watchers.push(WatcherIssue {
                    source: src,
                    reason: format!("Required watcher '{}' is missing", src.as_str()),
                    critical_control_plane: critical,
                });
            }
        }

        // 3. Check registered watchers for TTL expiry or clock regression
        for (&src, reg) in &self.watchers {
            if self.tampered_sources.contains(&src) || self.missing_sources.contains(&src) {
                continue;
            }
            let critical = src.is_critical_control_plane();
            if now_secs < reg.last_heartbeat_secs || self.clock_regressed_sources.contains(&src) {
                if !clock_regressed_watchers.contains(&src) {
                    clock_regressed_watchers.push(src);
                }
                if reg.required_for_healthy {
                    if critical {
                        quarantine_required = true;
                        minimum_posture = minimum_posture.tighten(GraduatedKillLevel::Quarantine);
                    } else {
                        minimum_posture = minimum_posture.tighten(GraduatedKillLevel::Protect);
                    }
                    stale_or_missing_watchers.push(WatcherIssue {
                        source: src,
                        reason: format!(
                            "Watcher '{}' clock regressed (now={} < last={})",
                            src.as_str(),
                            now_secs,
                            reg.last_heartbeat_secs
                        ),
                        critical_control_plane: critical,
                    });
                }
                continue;
            }

            let age = now_secs.saturating_sub(reg.last_heartbeat_secs);
            if age > reg.ttl_secs {
                if reg.required_for_healthy {
                    if critical {
                        quarantine_required = true;
                        minimum_posture = minimum_posture.tighten(GraduatedKillLevel::Quarantine);
                    } else {
                        minimum_posture = minimum_posture.tighten(GraduatedKillLevel::Protect);
                    }
                    stale_or_missing_watchers.push(WatcherIssue {
                        source: src,
                        reason: format!(
                            "Required watcher '{}' stale (age={}s > ttl={}s)",
                            src.as_str(),
                            age,
                            reg.ttl_secs
                        ),
                        critical_control_plane: critical,
                    });
                }
            } else {
                healthy_watchers = healthy_watchers.saturating_add(1);
            }
        }

        // 4. Cross-layer corroboration ("quiet single-layer evasion catch") scoped strictly per subject_id
        let mut corroborated_evasions = Vec::new();
        let window_start = now_secs.saturating_sub(CORRELATION_WINDOW_SECS);
        for (subject_id, q) in &self.subject_correlations {
            let mut benign_sources: BTreeSet<SignalSource> = BTreeSet::new();
            let mut anomaly_signals: Vec<&ObservationSignal> = Vec::new();

            for sig in q {
                if sig.timestamp_secs < window_start || sig.timestamp_secs > now_secs {
                    continue;
                }
                let is_benign_info = sig.severity == SignalSeverity::Info && !sig.kind.is_anomaly();
                let lower_summary = sig.summary.to_ascii_lowercase();
                let has_allow_token = lower_summary
                    .split(|c: char| !c.is_ascii_alphanumeric())
                    .any(|tok| {
                        matches!(tok, "allow" | "allowed" | "permitted" | "pass" | "passed")
                    });
                let has_deny_token = lower_summary
                    .split(|c: char| !c.is_ascii_alphanumeric())
                    .any(|tok| {
                        matches!(
                            tok,
                            "disallow" | "disallowed" | "deny" | "denied" | "blocked"
                        )
                    });
                let is_benign_allow_log =
                    sig.severity == SignalSeverity::Info && has_allow_token && !has_deny_token;
                if is_benign_info || is_benign_allow_log {
                    benign_sources.insert(sig.source);
                } else if sig.kind.is_anomaly() || sig.severity >= SignalSeverity::Low {
                    anomaly_signals.push(sig);
                }
            }

            if benign_sources.is_empty() || anomaly_signals.is_empty() {
                continue;
            }

            // Pick the highest-severity anomaly from a distinct peer layer
            let mut best_pair: Option<(SignalSource, &ObservationSignal)> = None;
            for &b_src in &benign_sources {
                for &anom in &anomaly_signals {
                    if anom.source != b_src {
                        match best_pair {
                            None => best_pair = Some((b_src, anom)),
                            Some((_, cur)) if anom.severity > cur.severity => {
                                best_pair = Some((b_src, anom));
                            }
                            _ => {}
                        }
                    }
                }
            }

            if let Some((benign_layer, anom)) = best_pair {
                corroborated_evasions.push(CorroboratedEvasion {
                    subject_id: subject_id.clone(),
                    benign_layer,
                    anomaly_layer: anom.source,
                    anomaly_kind: anom.kind,
                    anomaly_severity: anom.severity,
                    window_secs: CORRELATION_WINDOW_SECS,
                    detail: format!(
                        "Quiet single-layer evasion caught for '{}': '{}' logged benign/Info while '{}' emitted {:?} ({:?})",
                        subject_id,
                        benign_layer.as_str(),
                        anom.source.as_str(),
                        anom.kind,
                        anom.severity
                    ),
                });
            }
        }

        let fail_closed_triggered = !stale_or_missing_watchers.is_empty()
            || !clock_regressed_watchers.is_empty()
            || !tampered_watchers.is_empty();

        MutualWatchReport {
            evaluated_at_secs: now_secs,
            registered_watchers: self.watchers.len(),
            healthy_watchers,
            stale_or_missing_watchers,
            clock_regressed_watchers,
            tampered_watchers,
            corroborated_evasions,
            minimum_posture,
            fail_closed_triggered,
            quarantine_required,
        }
    }
}
