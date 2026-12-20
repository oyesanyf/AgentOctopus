//! Bounded 24/7 Native OS Event Orchestrator & Adaptive Defense Feeder.
//!
//! Periodically diffs live native OS collectors (`sysinfo`, `EXEC_SENSOR_BUFFER`,
//! `active_sockets`, `dns_cache`, `LIVE_FILE_EVENTS`, `PersistenceWatchdog`,
//! Windows kernel `drivers` BYOVD checks, all 13 event/telemetry streams, and
//! rotating R1 host-security tables) under strict memory, time-budget, and
//! concurrency invariants:
//!
//! - **Zero-Shortcut `osquery_id` Watching**: Every event across all 13
//!   event/telemetry streams and R1 host-security tables carries a deterministic
//!   `osquery_id` (`osq_<table>_<16hex>`) registered in `watched_osquery_ids`
//!   (bounded at `MAX_WATCHED_OSQUERY_IDS = 8192`).
//! - **Lock-Free OS Collection**: All Win32 / OS / Siquery queries and signal
//!   construction execute BEFORE locking `deps.adaptive_coordinator`.
//! - **RAII + Panic Fail-Closed**: `tick_in_flight` uses a `Drop` guard and
//!   collection runs inside `std::panic::catch_unwind(AssertUnwindSafe(...))`.
//! - **Clock Regression Guard**: `now_unix < last_tick_unix` emits
//!   `SignalKind::IntegrityTamper` (`os_collector:clock`) and aborts diffing.
//! - **Strictly Per-Subject Escalation**: Escalations target only offending
//!   `subject_id`s via `AdaptiveDefenseCoordinator::evaluate_turn`; NEVER calls
//!   `global_host_killswitch().engage(...)`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use chrono::Utc;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sysinfo::{ProcessRefreshKind, RefreshKind, System, UpdateKind};

use crate::arm::kernel_sentinel_arm::match_byovd_vulnerable_driver;
use crate::security::active_sockets::{
    query_live_os_process_sockets, scan_sockets_for_lateral_movement, ListenSocketWatchdog,
    OsQueryProcessSocketRow,
};
use crate::security::adaptive_engine::AdaptiveDefenseCoordinator;
use crate::security::agent_hooks::{
    snapshot_interceptions, AgentInterceptionRecord, GLOBAL_CORRELATOR,
};
use crate::security::artemis_dfir::{
    snapshot_artemis_forensic_timeline, snapshot_artemis_liveness_events,
    snapshot_artemis_mcp_connectors, snapshot_artemis_persistence_findings, ArtemisForensicEvent,
    ForensicSeverity, LivenessEventRecord, McpConnectorAuditEntry, PersistenceArtifactFinding,
};
use crate::security::circumvention::DynamicDenialSignal;
use crate::security::dlp_lineage::{ClassificationLattice, PolicyLattice};
use crate::security::dwm_analyzer::{
    DwmAsset, DwmExposure, DwmGraph, DwmModelInput, DwmRelationship,
};
use crate::security::exec_sensor::{
    global_exec_guard, AntiReplicatorExecGuard, ExecEvent, ExecPolicyAction, ExecThreatCategory,
    EXEC_SENSOR_BUFFER, EXEC_SENSOR_DEFAULT_CAPACITY,
};
use crate::security::host_network_isolation::{
    global_lateral_movement_blocker, LateralMovementBlocker,
};
use crate::security::log_sanitizer::LogSanitizer;
use crate::security::observation_bus::{
    ObservationSignal, SignalKind, SignalSeverity, SignalSource, WatcherRegistration,
    CORRELATION_WINDOW_SECS,
};
use crate::security::persistence_watchdog::{
    collect_all_host_persistence_entries, PersistenceDriftKind, PersistenceEntry,
    PersistenceWatchdog,
};
use crate::security::semantic_dlp::{query_recent_semantic_events, SemanticDlpRecord};
use crate::security::siquery::{
    collect_live_dns_cache_entries, collect_live_windows_drivers, compute_domain_entropy,
    compute_stable_osquery_id, is_dga_domain, is_domain_non_allowlisted, record_guard_etw_event,
    record_live_dns_event, record_live_edr_threat, record_live_process_event,
    record_live_socket_event, snapshot_collector_statuses, snapshot_live_dns_events,
    snapshot_live_edr_threats, snapshot_live_file_events, snapshot_live_process_events,
    snapshot_live_socket_events, update_collector_status, CollectorStatus, CollectorStatusRecord,
    DnsEventRecord, EdrThreatRecord, FileEventRecord, LiveDnsCacheEntry, LiveDriverEntry,
    ProcessEventRecord, SiqueryEngine, SocketEventRecord, LINEAGE_FILE_EVENTS_HOOK,
    MAX_LIVE_FILE_EVENTS,
};
use crate::sentinel_ring::SentinelSupervisor;

pub const DEFAULT_ORCHESTRATOR_INTERVAL_SECS: u64 = 5;
pub const MIN_ORCHESTRATOR_INTERVAL_SECS: u64 = 1;
pub const MAX_TRACKED_PIDS: usize = 4096;
pub const MAX_TRACKED_SOCKETS: usize = 4096;
pub const MAX_TRACKED_DNS: usize = 2048;
pub const MAX_TRACKED_PERSISTENCE: usize = 2048;
pub const MAX_TICK_BUDGET_MS: u64 = 1500;
pub const MAX_SIGNALS_PER_TICK: usize = 256;
pub const MAX_RECENT_ORCHESTRATOR_EVENTS: usize = 512;
pub const MAX_WATCHED_OSQUERY_IDS: usize = 8192;

const MAX_RECENT_WATCHED_IDS_IN_REPORT: usize = 64;
const MAX_HOST_TABLE_BASELINES_PER_TABLE: usize = 1024;
const HOST_SECURITY_WATCH_TABLES: &[&str] = &[
    "defender_status",
    "proxies",
    "arp_cache",
    "services",
    "scheduled_tasks",
    "firewall_rules",
    "routes",
    "authenticodes",
    "shimcache",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OsEventOrchestratorConfig {
    pub poll_interval_secs: u64,
    pub max_signals_per_tick: usize,
    pub tick_budget_ms: u64,
    pub enable_persistence_diff: bool,
    pub enable_driver_byovd_check: bool,
    pub enable_dns_dga_check: bool,
}

impl Default for OsEventOrchestratorConfig {
    fn default() -> Self {
        Self {
            poll_interval_secs: DEFAULT_ORCHESTRATOR_INTERVAL_SECS,
            max_signals_per_tick: MAX_SIGNALS_PER_TICK,
            tick_budget_ms: MAX_TICK_BUDGET_MS,
            enable_persistence_diff: true,
            enable_driver_byovd_check: true,
            enable_dns_dga_check: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OsEventTickReport {
    pub tick_id: u64,
    pub timestamp_unix: u64,
    pub duration_ms: u64,
    pub budget_exceeded: bool,
    pub clock_regressed: bool,
    pub process_deltas: usize,
    pub socket_deltas: usize,
    pub dns_deltas: usize,
    pub file_events_forwarded: usize,
    pub persistence_deltas: usize,
    pub byovd_hits: usize,
    pub events_watched_this_tick: usize,
    pub new_osquery_ids_watched: usize,
    pub watched_tables: Vec<String>,
    pub recent_watched_osquery_ids: Vec<String>,
    pub signals_emitted: usize,
    pub subjects_escalated: Vec<String>,
    pub degraded_collectors: Vec<String>,
    pub global_host_killswitch_untouched: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OsEventOrchestratorStatus {
    pub running: bool,
    pub tick_count: u64,
    pub last_tick_unix: u64,
    pub last_duration_ms: u64,
    pub total_signals_emitted: u64,
    pub total_collector_errors: u64,
    pub watched_osquery_ids_count: usize,
    pub total_events_watched: u64,
    pub watched_tables: Vec<String>,
    pub clock_regression_detected: bool,
    pub degraded_collectors: Vec<CollectorStatusRecord>,
    pub recent_reports: VecDeque<OsEventTickReport>,
    pub config: OsEventOrchestratorConfig,
    pub global_host_killswitch_untouched: bool,
}

pub struct OsEventOrchestratorDeps {
    pub adaptive_coordinator: Arc<std::sync::Mutex<AdaptiveDefenseCoordinator>>,
    pub allowed_domains: Arc<std::sync::RwLock<Vec<String>>>,
    pub listen_socket_watchdog: Arc<ListenSocketWatchdog>,
    pub persistence_watchdog: Arc<PersistenceWatchdog>,
    pub lateral_blocker: Option<Arc<LateralMovementBlocker>>,
    pub exec_guard: Option<Arc<AntiReplicatorExecGuard>>,
    pub sentinel: Arc<SentinelSupervisor>,
}

impl OsEventOrchestratorDeps {
    #[must_use]
    pub fn lateral_blocker(&self) -> &LateralMovementBlocker {
        match self.lateral_blocker.as_deref() {
            Some(b) => b,
            None => global_lateral_movement_blocker(),
        }
    }

    #[must_use]
    pub fn exec_guard(&self) -> &AntiReplicatorExecGuard {
        match self.exec_guard.as_deref() {
            Some(g) => g,
            None => global_exec_guard(),
        }
    }
}

#[derive(Debug, Clone)]
struct ProcessBaselineEntry {
    ppid: u32,
    name: String,
    path: String,
    cmdline: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct SocketKey {
    pid: u32,
    process_name: String,
    local_port: u16,
    remote_address: String,
    remote_port: u16,
    direction: String,
    state: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FileEventCursorKey {
    target_path: String,
    action: String,
    pid: i64,
    sha256: String,
    time: i64,
}

impl From<&FileEventRecord> for FileEventCursorKey {
    fn from(r: &FileEventRecord) -> Self {
        Self {
            target_path: r.target_path.clone(),
            action: r.action.clone(),
            pid: r.pid,
            sha256: r.sha256.clone(),
            time: r.time,
        }
    }
}

#[derive(Debug, Clone)]
struct HostTableBatch {
    table_name: String,
    rows: Vec<serde_json::Value>,
    status: CollectorStatus,
    reason: String,
}

#[derive(Debug, Default)]
struct OrchestratorState {
    tick_count: u64,
    last_tick_unix: u64,
    last_duration_ms: u64,
    total_signals_emitted: u64,
    total_collector_errors: u64,
    clock_regression_detected: bool,
    watcher_registered: bool,
    event_seq: u64,
    known_pids: BTreeMap<u32, ProcessBaselineEntry>,
    seen_exec_order: VecDeque<(u32, u64)>,
    seen_exec_set: BTreeSet<(u32, u64)>,
    known_sockets: BTreeSet<SocketKey>,
    known_dns: BTreeMap<(String, String), (String, i64)>,
    known_persistence: BTreeSet<String>,
    last_file_tail: Vec<FileEventCursorKey>,
    watched_osquery_order: VecDeque<String>,
    watched_osquery_set: BTreeSet<String>,
    retained_stream_seen: BTreeMap<&'static str, BTreeSet<String>>,
    total_events_watched: u64,
    watched_tables: BTreeSet<String>,
    host_table_baselines: BTreeMap<String, BTreeSet<String>>,
    host_table_rotation_cursor: usize,
    degraded_collectors: Vec<CollectorStatusRecord>,
    recent_reports: VecDeque<OsEventTickReport>,
}

struct TickInFlightGuard<'a>(&'a AtomicBool);

impl Drop for TickInFlightGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

/// Snapshot of raw OS collector & telemetry outputs gathered lock-free prior to diffing
/// and locking `deps.adaptive_coordinator`.
struct CollectedOsSnapshot {
    processes: BTreeMap<u32, (ProcessBaselineEntry, i64)>,
    exec_events: Vec<ExecEvent>,
    process_ring_events: Vec<ProcessEventRecord>,
    sockets: Vec<OsQueryProcessSocketRow>,
    socket_ring_events: Vec<SocketEventRecord>,
    dns_entries: Vec<LiveDnsCacheEntry>,
    dns_status: (CollectorStatus, String),
    dns_ring_events: Vec<DnsEventRecord>,
    file_events: Vec<FileEventRecord>,
    lineage_hook_file_events: Vec<FileEventRecord>,
    agent_interceptions: Vec<AgentInterceptionRecord>,
    circumvention_denials: Vec<DynamicDenialSignal>,
    dlp_semantic_events: Vec<SemanticDlpRecord>,
    edr_threats: Vec<EdrThreatRecord>,
    artemis_timeline: Vec<ArtemisForensicEvent>,
    artemis_persistence: Vec<PersistenceArtifactFinding>,
    artemis_liveness: Vec<LivenessEventRecord>,
    artemis_mcp: Vec<McpConnectorAuditEntry>,
    persistence_entries: Option<Vec<PersistenceEntry>>,
    drivers: Option<(Vec<LiveDriverEntry>, CollectorStatus, String)>,
    host_tables: Vec<HostTableBatch>,
    host_tables_queried_count: usize,
    is_rotating_host_tables: bool,
    #[cfg(test)]
    force_panic: bool,
}

/// Bounded 24/7 OS Event Orchestrator.
pub struct OsEventOrchestrator {
    config: OsEventOrchestratorConfig,
    running: AtomicBool,
    tick_in_flight: AtomicBool,
    state: Mutex<OrchestratorState>,
}

impl Default for OsEventOrchestrator {
    fn default() -> Self {
        Self::new(OsEventOrchestratorConfig::default())
    }
}

impl OsEventOrchestrator {
    #[must_use]
    pub fn new(mut config: OsEventOrchestratorConfig) -> Self {
        config.poll_interval_secs = config
            .poll_interval_secs
            .max(MIN_ORCHESTRATOR_INTERVAL_SECS);
        config.max_signals_per_tick = config.max_signals_per_tick.clamp(1, MAX_SIGNALS_PER_TICK);
        config.tick_budget_ms = config.tick_budget_ms.max(1);
        Self {
            config,
            running: AtomicBool::new(false),
            tick_in_flight: AtomicBool::new(false),
            state: Mutex::new(OrchestratorState::default()),
        }
    }

    #[must_use]
    pub fn config(&self) -> &OsEventOrchestratorConfig {
        &self.config
    }

    pub fn set_running(&self, running: bool) {
        self.running.store(running, Ordering::SeqCst);
    }

    #[must_use]
    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::Relaxed)
    }

    #[must_use]
    pub fn status(&self) -> OsEventOrchestratorStatus {
        let st = self.state.lock();
        OsEventOrchestratorStatus {
            running: self.running.load(Ordering::Relaxed),
            tick_count: st.tick_count,
            last_tick_unix: st.last_tick_unix,
            last_duration_ms: st.last_duration_ms,
            total_signals_emitted: st.total_signals_emitted,
            total_collector_errors: st.total_collector_errors,
            watched_osquery_ids_count: st.watched_osquery_set.len(),
            total_events_watched: st.total_events_watched,
            watched_tables: st.watched_tables.iter().cloned().collect(),
            clock_regression_detected: st.clock_regression_detected,
            degraded_collectors: st.degraded_collectors.clone(),
            recent_reports: st.recent_reports.clone(),
            config: self.config.clone(),
            global_host_killswitch_untouched:
                !crate::security::host_network_isolation::global_host_killswitch()
                    .status()
                    .isolated,
        }
    }

    /// Executes one bounded, lock-free-collection OS diff tick using current system wall time.
    pub fn tick_once(&self, deps: &OsEventOrchestratorDeps) -> OsEventTickReport {
        self.tick_once_at(deps, unix_now_secs())
    }

    /// Executes one bounded OS diff tick at an explicit Unix timestamp (enabling deterministic
    /// clock-regression and temporal correlation tests).
    pub fn tick_once_at(&self, deps: &OsEventOrchestratorDeps, now_unix: u64) -> OsEventTickReport {
        let (is_periodic_sweep, is_baseline_tick, rotation_cursor) = {
            let st = self.state.lock();
            (
                st.tick_count == 0 || st.tick_count.saturating_add(1).is_multiple_of(6),
                st.tick_count == 0,
                st.host_table_rotation_cursor,
            )
        };
        let collect_persistence = self.config.enable_persistence_diff && is_periodic_sweep;
        let collect_drivers = self.config.enable_driver_byovd_check && is_periodic_sweep;

        let tables_to_query: Vec<&'static str> = if is_baseline_tick {
            // On Tick 1, check critical host-security tables first within tick_budget_ms.
            vec!["defender_status", "proxies", "arp_cache"]
        } else {
            // Rotate across all 9 R1 host-security tables (2 per tick) so every table is
            // continuously watched without breaching the 1500ms tick budget.
            let n = HOST_SECURITY_WATCH_TABLES.len();
            vec![
                HOST_SECURITY_WATCH_TABLES[rotation_cursor % n],
                HOST_SECURITY_WATCH_TABLES[(rotation_cursor + 1) % n],
            ]
        };
        let is_rotating_host_tables = !is_baseline_tick;

        self.run_tick_internal(deps, now_unix, move || {
            let tick_start = Instant::now();
            let budget_ms = self.config.tick_budget_ms;

            // Ingest real-time Windows ETW events from elevated octopus-guard-svc when connected
            let guard_rb = crate::security::guard_service::probe_guard_service_readback();
            if guard_rb.pipe_connected && guard_rb.etw_session_active {
                let etw_events = crate::security::guard_service::query_guard_etw_events(256);
                let mut ingested = 0usize;
                for ev in &etw_events {
                    if record_guard_etw_event(ev.pid, &ev.kind, &ev.detail, ev.timestamp_unix) {
                        ingested += 1;
                    }
                }
                update_collector_status(
                    "etw_stream",
                    CollectorStatus::Ok,
                    ingested,
                    "octopus-guard-svc ETW session active",
                );
            }

            let processes = collect_sysinfo_processes();
            let exec_events = EXEC_SENSOR_BUFFER.snapshot();
            let process_ring_events = snapshot_live_process_events(512);

            let sockets = if (tick_start.elapsed().as_millis() as u64) < budget_ms {
                query_live_os_process_sockets()
            } else {
                Vec::new()
            };
            let socket_ring_events = snapshot_live_socket_events(512);

            let (dns_entries, dns_status) = if (tick_start.elapsed().as_millis() as u64) < budget_ms
            {
                let (entries, status, reason) = collect_live_dns_cache_entries();
                update_collector_status("dns_cache", status, entries.len(), reason.clone());
                (entries, (status, reason))
            } else {
                (
                    Vec::new(),
                    (
                        CollectorStatus::Degraded,
                        "Tick budget exceeded before DNS collection".to_string(),
                    ),
                )
            };
            let dns_ring_events = snapshot_live_dns_events(512);

            let file_events = snapshot_live_file_events(MAX_LIVE_FILE_EVENTS);
            let lineage_hook_file_events = {
                let guard = LINEAGE_FILE_EVENTS_HOOK.read();
                guard.as_ref().map(|hook| hook()).unwrap_or_default()
            };

            let agent_interceptions = snapshot_interceptions();
            let circumvention_denials = GLOBAL_CORRELATOR.snapshot_denials();
            let dlp_semantic_events = query_recent_semantic_events(256);
            let edr_threats = snapshot_live_edr_threats(256);
            let artemis_timeline = snapshot_artemis_forensic_timeline();
            let artemis_persistence = snapshot_artemis_persistence_findings();
            let artemis_liveness = snapshot_artemis_liveness_events();
            let artemis_mcp = snapshot_artemis_mcp_connectors();

            let persistence_entries =
                if collect_persistence && (tick_start.elapsed().as_millis() as u64) < budget_ms {
                    Some(collect_all_host_persistence_entries())
                } else {
                    None
                };

            let drivers =
                if collect_drivers && (tick_start.elapsed().as_millis() as u64) < budget_ms {
                    let (entries, status, reason) = collect_live_windows_drivers();
                    update_collector_status("drivers", status, entries.len(), reason.clone());
                    Some((entries, status, reason))
                } else {
                    None
                };

            let mut host_tables = Vec::new();
            let engine = SiqueryEngine::new();
            for table in tables_to_query {
                if (tick_start.elapsed().as_millis() as u64) >= budget_ms {
                    break;
                }
                let sql = format!("SELECT * FROM {table} LIMIT 256");
                match engine.execute_query_with_status(&sql) {
                    Ok(res) => {
                        let (st, reason) = res
                            .collector_statuses
                            .into_iter()
                            .find(|c| c.table_name == table)
                            .map(|c| (c.status, c.reason))
                            .unwrap_or((CollectorStatus::Ok, "ok".to_string()));
                        host_tables.push(HostTableBatch {
                            table_name: table.to_string(),
                            rows: res.rows,
                            status: st,
                            reason,
                        });
                    }
                    Err(err) => {
                        host_tables.push(HostTableBatch {
                            table_name: table.to_string(),
                            rows: Vec::new(),
                            status: CollectorStatus::Degraded,
                            reason: err,
                        });
                    }
                }
            }

            let host_tables_queried_count = if is_rotating_host_tables {
                host_tables.len()
            } else {
                0
            };

            CollectedOsSnapshot {
                processes,
                exec_events,
                process_ring_events,
                sockets,
                socket_ring_events,
                dns_entries,
                dns_status,
                dns_ring_events,
                file_events,
                lineage_hook_file_events,
                agent_interceptions,
                circumvention_denials,
                dlp_semantic_events,
                edr_threats,
                artemis_timeline,
                artemis_persistence,
                artemis_liveness,
                artemis_mcp,
                persistence_entries,
                drivers,
                host_tables,
                host_tables_queried_count,
                is_rotating_host_tables,
                #[cfg(test)]
                force_panic: false,
            }
        })
    }

    fn run_tick_internal<F>(
        &self,
        deps: &OsEventOrchestratorDeps,
        now_unix: u64,
        collector: F,
    ) -> OsEventTickReport
    where
        F: FnOnce() -> CollectedOsSnapshot,
    {
        if self
            .tick_in_flight
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            let st = self.state.lock();
            return OsEventTickReport {
                tick_id: st.tick_count,
                timestamp_unix: now_unix,
                duration_ms: 0,
                budget_exceeded: false,
                clock_regressed: false,
                process_deltas: 0,
                socket_deltas: 0,
                dns_deltas: 0,
                file_events_forwarded: 0,
                persistence_deltas: 0,
                byovd_hits: 0,
                events_watched_this_tick: 0,
                new_osquery_ids_watched: 0,
                watched_tables: Vec::new(),
                recent_watched_osquery_ids: Vec::new(),
                signals_emitted: 0,
                subjects_escalated: Vec::new(),
                degraded_collectors: Vec::new(),
                global_host_killswitch_untouched:
                    !crate::security::host_network_isolation::global_host_killswitch()
                        .status()
                        .isolated,
            };
        }
        let _in_flight_guard = TickInFlightGuard(&self.tick_in_flight);
        let tick_start = Instant::now();

        // 1. Clock regression check before touching baselines
        let (prev_tick_count, prev_last_tick_unix) = {
            let st = self.state.lock();
            (st.tick_count, st.last_tick_unix)
        };
        if prev_tick_count > 0 && now_unix < prev_last_tick_unix {
            let tick_id = prev_tick_count.saturating_add(1);
            let subject = "os_collector:clock".to_string();
            let tick_s = tick_id.to_string();
            let osquery_id =
                compute_stable_osquery_id("collector_health", &["os_clock", "regression", &tick_s]);
            let summary = format_provenance_summary(
                "collector_health",
                &osquery_id,
                &format!(
                    "FAIL-CLOSED: OS orchestrator clock regression detected (now={} < last={})",
                    now_unix, prev_last_tick_unix
                ),
            );
            let mut sig = ObservationSignal::new(
                tick_id,
                SignalSource::OsEventOrchestrator,
                SignalKind::IntegrityTamper,
                SignalSeverity::Critical,
                subject.clone(),
                summary,
                now_unix,
            )
            .with_asset("host_os_entrypoint");
            sig.confidence_milli = 1000;

            let escalated = self.dispatch_to_coordinator(deps, vec![sig], now_unix, tick_id, true);

            let duration_ms = tick_start.elapsed().as_millis() as u64;
            let mut st_guard = self.state.lock();
            let st = &mut *st_guard;
            let mut tick_tables = BTreeSet::new();
            let mut recent_ids = Vec::new();
            let mut events_watched = 0usize;
            let mut new_watched = 0usize;
            Self::watch_osquery_id(
                st,
                "collector_health",
                &osquery_id,
                &mut tick_tables,
                &mut recent_ids,
                &mut events_watched,
                &mut new_watched,
            );

            let report = OsEventTickReport {
                tick_id,
                timestamp_unix: now_unix,
                duration_ms,
                budget_exceeded: false,
                clock_regressed: true,
                process_deltas: 0,
                socket_deltas: 0,
                dns_deltas: 0,
                file_events_forwarded: 0,
                persistence_deltas: 0,
                byovd_hits: 0,
                events_watched_this_tick: events_watched,
                new_osquery_ids_watched: new_watched,
                watched_tables: tick_tables.into_iter().collect(),
                recent_watched_osquery_ids: recent_ids,
                signals_emitted: 1,
                subjects_escalated: escalated,
                degraded_collectors: vec!["os_clock".to_string()],
                global_host_killswitch_untouched:
                    !crate::security::host_network_isolation::global_host_killswitch()
                        .status()
                        .isolated,
            };
            st.tick_count = tick_id;
            st.last_duration_ms = duration_ms;
            st.total_signals_emitted = st.total_signals_emitted.saturating_add(1);
            st.total_collector_errors = st.total_collector_errors.saturating_add(1);
            st.clock_regression_detected = true;
            Self::push_recent_report(&mut st.recent_reports, report.clone());
            return report;
        }

        // 2. Lock-free OS collection & diff computation wrapped in catch_unwind
        let exec_result = std::panic::catch_unwind(AssertUnwindSafe(|| {
            let snapshot = collector();
            #[cfg(test)]
            if snapshot.force_panic {
                panic!("simulated OS collector panic");
            }
            self.process_collected_snapshot(deps, snapshot, now_unix, tick_start)
        }));

        match exec_result {
            Ok((mut report, pending_signals, critical_tamper)) => {
                let tick_id = report.tick_id;
                let signals_count = pending_signals.len();
                let escalated = self.dispatch_to_coordinator(
                    deps,
                    pending_signals,
                    now_unix,
                    tick_id,
                    critical_tamper,
                );
                report.signals_emitted = signals_count;
                report.subjects_escalated = escalated;
                report.duration_ms = tick_start.elapsed().as_millis() as u64;

                let mut st_guard = self.state.lock();
                let st = &mut *st_guard;
                st.last_duration_ms = report.duration_ms;
                st.total_signals_emitted = st
                    .total_signals_emitted
                    .saturating_add(signals_count as u64);
                Self::push_recent_report(&mut st.recent_reports, report.clone());
                report
            }
            Err(_) => {
                let tick_id = prev_tick_count.saturating_add(1);
                let subject = "os_collector:panic".to_string();
                let tick_s = tick_id.to_string();
                let osquery_id =
                    compute_stable_osquery_id("collector_health", &["os_panic", &tick_s]);
                let sig = ObservationSignal::new(
                    tick_id,
                    SignalSource::OsEventOrchestrator,
                    SignalKind::IntegrityTamper,
                    SignalSeverity::Critical,
                    subject,
                    format_provenance_summary(
                        "collector_health",
                        &osquery_id,
                        "FAIL-CLOSED: OS event collector panicked during tick",
                    ),
                    now_unix,
                )
                .with_asset("host_os_entrypoint");
                let escalated =
                    self.dispatch_to_coordinator(deps, vec![sig], now_unix, tick_id, true);
                let duration_ms = tick_start.elapsed().as_millis() as u64;
                let mut st_guard = self.state.lock();
                let st = &mut *st_guard;
                let mut tick_tables = BTreeSet::new();
                let mut recent_ids = Vec::new();
                let mut events_watched = 0usize;
                let mut new_watched = 0usize;
                Self::watch_osquery_id(
                    st,
                    "collector_health",
                    &osquery_id,
                    &mut tick_tables,
                    &mut recent_ids,
                    &mut events_watched,
                    &mut new_watched,
                );

                let report = OsEventTickReport {
                    tick_id,
                    timestamp_unix: now_unix,
                    duration_ms,
                    budget_exceeded: false,
                    clock_regressed: false,
                    process_deltas: 0,
                    socket_deltas: 0,
                    dns_deltas: 0,
                    file_events_forwarded: 0,
                    persistence_deltas: 0,
                    byovd_hits: 0,
                    events_watched_this_tick: events_watched,
                    new_osquery_ids_watched: new_watched,
                    watched_tables: tick_tables.into_iter().collect(),
                    recent_watched_osquery_ids: recent_ids,
                    signals_emitted: 1,
                    subjects_escalated: escalated,
                    degraded_collectors: vec!["os_collector_panic".to_string()],
                    global_host_killswitch_untouched:
                        !crate::security::host_network_isolation::global_host_killswitch()
                            .status()
                            .isolated,
                };
                st.tick_count = tick_id;
                st.last_tick_unix = st.last_tick_unix.max(now_unix);
                st.last_duration_ms = duration_ms;
                st.total_signals_emitted = st.total_signals_emitted.saturating_add(1);
                st.total_collector_errors = st.total_collector_errors.saturating_add(1);
                Self::push_recent_report(&mut st.recent_reports, report.clone());
                report
            }
        }
    }

    fn process_collected_snapshot(
        &self,
        deps: &OsEventOrchestratorDeps,
        snapshot: CollectedOsSnapshot,
        now_unix: u64,
        tick_start: Instant,
    ) -> (OsEventTickReport, Vec<ObservationSignal>, bool) {
        let allowed_domains = deps
            .allowed_domains
            .read()
            .map(|g| g.clone())
            .unwrap_or_default();

        let is_global_exec_guard = std::ptr::eq(
            deps.exec_guard() as *const AntiReplicatorExecGuard,
            global_exec_guard() as *const AntiReplicatorExecGuard,
        );

        let mut st_guard = self.state.lock();
        let st = &mut *st_guard;
        let is_baseline_tick = st.tick_count == 0;
        let tick_id = st.tick_count.saturating_add(1);
        let budget_ms = self.config.tick_budget_ms as u128;

        let mut pending_signals: Vec<ObservationSignal> = Vec::new();
        let mut degraded_collectors: Vec<String> = Vec::new();
        let mut critical_tamper = false;
        let mut budget_exceeded = false;

        let mut process_deltas = 0usize;
        let mut socket_deltas = 0usize;
        let mut dns_deltas = 0usize;
        let mut file_events_forwarded = 0usize;
        let mut persistence_deltas = 0usize;
        let mut byovd_hits = 0usize;

        let mut tick_tables: BTreeSet<String> = BTreeSet::new();
        let mut recent_watched_ids: Vec<String> = Vec::new();
        let mut events_watched_this_tick = 0usize;
        let mut new_osquery_ids_watched = 0usize;
        let mut threats_to_record: Vec<EdrThreatRecord> = Vec::new();

        // --------------------------------------------------------------------
        // Stage A: Process, `exec_events`, and `process_events` Watching
        // --------------------------------------------------------------------
        for pev in &snapshot.process_ring_events {
            let osq_id = resolve_process_event_osquery_id(pev);
            Self::watch_osquery_id(
                st,
                "process_events",
                &osq_id,
                &mut tick_tables,
                &mut recent_watched_ids,
                &mut events_watched_this_tick,
                &mut new_osquery_ids_watched,
            );
        }

        let mut exec_spawned_pids = BTreeSet::new();
        let mut exec_exited_pids = BTreeSet::new();
        let global_recent_alerts = if is_global_exec_guard && !is_baseline_tick {
            deps.exec_guard().snapshot().recent_alerts
        } else {
            Vec::new()
        };

        for evt in &snapshot.exec_events {
            // Zero-shortcut: compute and watch deterministic `exec_events` osquery_id for EVERY ExecEvent
            let pid_s = evt.pid.to_string();
            let ppid_s = evt.ppid.to_string();
            let ts_s = evt.timestamp_ns.to_string();
            let exec_osq_id = compute_stable_osquery_id(
                "exec_events",
                &[&pid_s, &ppid_s, &evt.image_path, &evt.cmdline, &ts_s],
            );
            Self::watch_osquery_id(
                st,
                "exec_events",
                &exec_osq_id,
                &mut tick_tables,
                &mut recent_watched_ids,
                &mut events_watched_this_tick,
                &mut new_osquery_ids_watched,
            );

            let key = (evt.pid, evt.timestamp_ns);
            if st.seen_exec_set.contains(&key) {
                continue;
            }
            Self::insert_seen_exec(&mut st.seen_exec_order, &mut st.seen_exec_set, key);

            if is_baseline_tick {
                continue;
            }

            let action = if evt.is_exit() {
                exec_exited_pids.insert(evt.pid);
                "EXIT"
            } else {
                exec_spawned_pids.insert(evt.pid);
                "SPAWN"
            };
            process_deltas += 1;
            let seq = Self::next_seq(&mut st.event_seq);
            let name = extract_stem_or_name(&evt.image_path, &evt.cmdline);
            let mut proc_rec = ProcessEventRecord {
                osquery_id: String::new(),
                event_id: stable_event_id("proc", seq, evt.pid as i64, action),
                action: action.to_string(),
                pid: evt.pid as i64,
                ppid: evt.ppid as i64,
                name: name.clone(),
                path: LogSanitizer::sanitize_text(&evt.image_path),
                cmdline: LogSanitizer::sanitize_text(&evt.cmdline),
                uid: evt.uid.map(|u| u as i64).unwrap_or(-1),
                exit_code: evt.exit_code.map(|c| c as i64),
                timestamp_ns: evt.timestamp_ns as i64,
            };
            proc_rec.osquery_id = resolve_process_event_osquery_id(&proc_rec);
            Self::watch_osquery_id(
                st,
                "process_events",
                &proc_rec.osquery_id,
                &mut tick_tables,
                &mut recent_watched_ids,
                &mut events_watched_this_tick,
                &mut new_osquery_ids_watched,
            );
            record_live_process_event(proc_rec);

            if evt.is_start() {
                let verdict_opt = if is_global_exec_guard {
                    global_recent_alerts
                        .iter()
                        .find(|v| {
                            v.pid == evt.pid
                                && v.cmdline == evt.cmdline
                                && v.image_path == evt.image_path
                        })
                        .cloned()
                } else {
                    Some(deps.exec_guard().evaluate_exec_event(evt))
                };

                if let Some(verdict) = verdict_opt {
                    if !verdict.allowed || verdict.action != ExecPolicyAction::Allow {
                        let (kind, asset_id) = match verdict.category {
                            Some(ExecThreatCategory::SelfCopyingExecutable) => {
                                (SignalKind::WeightExfil, "model_weights")
                            }
                            _ => (SignalKind::BreakOutAttempt, "host_process_exec"),
                        };
                        let severity = if verdict.action == ExecPolicyAction::BlockAndQuarantine {
                            SignalSeverity::Critical
                        } else {
                            SignalSeverity::High
                        };
                        let stem = sanitize_subject_stem(&name);
                        pending_signals.push(
                            ObservationSignal::new(
                                tick_id,
                                SignalSource::ExecSensor,
                                kind,
                                severity,
                                format!("proc:{}:{}", evt.pid, stem),
                                format_provenance_summary(
                                    "exec_events",
                                    &exec_osq_id,
                                    &verdict.reason,
                                ),
                                now_unix,
                            )
                            .with_asset(asset_id),
                        );
                        threats_to_record.push(build_edr_threat_record(
                            &exec_osq_id,
                            verdict.matched_rule.as_deref().unwrap_or("exec_guard"),
                            severity.as_str(),
                            &name,
                            evt.pid as i64,
                            "BLOCKED",
                            "",
                            now_unix,
                        ));
                    }
                }
            }
        }

        if is_baseline_tick {
            for (pid, (entry, _uid)) in snapshot.processes.iter().take(MAX_TRACKED_PIDS) {
                st.known_pids.insert(*pid, entry.clone());
            }
        } else {
            let exited: Vec<(u32, ProcessBaselineEntry)> = st
                .known_pids
                .iter()
                .filter(|(pid, _)| !snapshot.processes.contains_key(*pid))
                .map(|(pid, entry)| (*pid, entry.clone()))
                .collect();

            for (pid, prev_entry) in exited {
                st.known_pids.remove(&pid);
                if !exec_exited_pids.contains(&pid) {
                    process_deltas += 1;
                    let seq = Self::next_seq(&mut st.event_seq);
                    let mut proc_rec = ProcessEventRecord {
                        osquery_id: String::new(),
                        event_id: stable_event_id("proc", seq, pid as i64, "EXIT"),
                        action: "EXIT".to_string(),
                        pid: pid as i64,
                        ppid: prev_entry.ppid as i64,
                        name: prev_entry.name,
                        path: prev_entry.path,
                        cmdline: prev_entry.cmdline,
                        uid: -1,
                        exit_code: Some(0),
                        timestamp_ns: (now_unix as i64).saturating_mul(1_000_000_000),
                    };
                    proc_rec.osquery_id = resolve_process_event_osquery_id(&proc_rec);
                    Self::watch_osquery_id(
                        st,
                        "process_events",
                        &proc_rec.osquery_id,
                        &mut tick_tables,
                        &mut recent_watched_ids,
                        &mut events_watched_this_tick,
                        &mut new_osquery_ids_watched,
                    );
                    record_live_process_event(proc_rec);
                }
            }

            for (&pid, (entry, uid)) in &snapshot.processes {
                let is_new = !st.known_pids.contains_key(&pid);
                if is_new {
                    if !exec_spawned_pids.contains(&pid) {
                        process_deltas += 1;
                        let seq = Self::next_seq(&mut st.event_seq);
                        let mut proc_rec = ProcessEventRecord {
                            osquery_id: String::new(),
                            event_id: stable_event_id("proc", seq, pid as i64, "SPAWN"),
                            action: "SPAWN".to_string(),
                            pid: pid as i64,
                            ppid: entry.ppid as i64,
                            name: entry.name.clone(),
                            path: entry.path.clone(),
                            cmdline: entry.cmdline.clone(),
                            uid: *uid,
                            exit_code: None,
                            timestamp_ns: (now_unix as i64).saturating_mul(1_000_000_000),
                        };
                        proc_rec.osquery_id = resolve_process_event_osquery_id(&proc_rec);
                        let proc_osq_id = proc_rec.osquery_id.clone();
                        Self::watch_osquery_id(
                            st,
                            "process_events",
                            &proc_osq_id,
                            &mut tick_tables,
                            &mut recent_watched_ids,
                            &mut events_watched_this_tick,
                            &mut new_osquery_ids_watched,
                        );
                        record_live_process_event(proc_rec);

                        let eval_target = if entry.cmdline.is_empty() {
                            entry.path.as_str()
                        } else {
                            entry.cmdline.as_str()
                        };
                        let verdict = deps.exec_guard().evaluate_spawn(
                            pid,
                            entry.ppid,
                            &entry.path,
                            eval_target,
                        );
                        if !verdict.allowed || verdict.action != ExecPolicyAction::Allow {
                            let (kind, asset_id) = match verdict.category {
                                Some(ExecThreatCategory::SelfCopyingExecutable) => {
                                    (SignalKind::WeightExfil, "model_weights")
                                }
                                _ => (SignalKind::BreakOutAttempt, "host_process_exec"),
                            };
                            let severity = if verdict.action == ExecPolicyAction::BlockAndQuarantine
                            {
                                SignalSeverity::Critical
                            } else {
                                SignalSeverity::High
                            };
                            let stem = sanitize_subject_stem(&entry.name);
                            pending_signals.push(
                                ObservationSignal::new(
                                    tick_id,
                                    SignalSource::ExecSensor,
                                    kind,
                                    severity,
                                    format!("proc:{}:{}", pid, stem),
                                    format_provenance_summary(
                                        "process_events",
                                        &proc_osq_id,
                                        &verdict.reason,
                                    ),
                                    now_unix,
                                )
                                .with_asset(asset_id),
                            );
                            threats_to_record.push(build_edr_threat_record(
                                &proc_osq_id,
                                verdict.matched_rule.as_deref().unwrap_or("exec_guard"),
                                severity.as_str(),
                                &entry.name,
                                pid as i64,
                                "BLOCKED",
                                "",
                                now_unix,
                            ));
                        }
                    }

                    if st.known_pids.len() >= MAX_TRACKED_PIDS {
                        if let Some(evict_pid) = st.known_pids.keys().next().copied() {
                            st.known_pids.remove(&evict_pid);
                        }
                    }
                    st.known_pids.insert(pid, entry.clone());
                }
            }
        }

        // --------------------------------------------------------------------
        // Stage B: Sockets (`active_sockets` filtered for direction != "NONE")
        // --------------------------------------------------------------------
        for sev in &snapshot.socket_ring_events {
            let osq_id = resolve_socket_event_osquery_id(sev);
            Self::watch_osquery_id(
                st,
                "socket_events",
                &osq_id,
                &mut tick_tables,
                &mut recent_watched_ids,
                &mut events_watched_this_tick,
                &mut new_osquery_ids_watched,
            );
        }

        if tick_start.elapsed().as_millis() >= budget_ms {
            budget_exceeded = true;
        } else {
            let live_sockets: Vec<OsQueryProcessSocketRow> = snapshot
                .sockets
                .into_iter()
                .filter(|r| {
                    !r.direction.eq_ignore_ascii_case("NONE")
                        && !(r.local_port == 0 && r.remote_port == 0)
                })
                .collect();

            if is_baseline_tick {
                for row in live_sockets.iter().take(MAX_TRACKED_SOCKETS) {
                    let key = socket_key_from_row(row);
                    let pid_s = row.pid.to_string();
                    let lport_s = row.local_port.to_string();
                    let rport_s = row.remote_port.to_string();
                    let osq_id = compute_stable_osquery_id(
                        "socket_events",
                        &[
                            &pid_s,
                            &row.process_name,
                            &lport_s,
                            &row.remote_address,
                            &rport_s,
                            &row.direction,
                            &row.state,
                        ],
                    );
                    Self::watch_osquery_id(
                        st,
                        "socket_events",
                        &osq_id,
                        &mut tick_tables,
                        &mut recent_watched_ids,
                        &mut events_watched_this_tick,
                        &mut new_osquery_ids_watched,
                    );
                    st.known_sockets.insert(key);
                }
                deps.listen_socket_watchdog.capture_baseline(&live_sockets);
            } else {
                let mut current_socket_keys = BTreeSet::new();
                for row in &live_sockets {
                    let key = socket_key_from_row(row);
                    if !st.known_sockets.contains(&key) {
                        socket_deltas += 1;
                        let action = if row.state.eq_ignore_ascii_case("LISTEN")
                            || row.direction.eq_ignore_ascii_case("LISTEN")
                        {
                            "LISTEN_OPEN"
                        } else if row.direction.to_ascii_uppercase().starts_with("INCOMING") {
                            "INBOUND_NEW"
                        } else {
                            "OUTBOUND_NEW"
                        };
                        let seq = Self::next_seq(&mut st.event_seq);
                        let mut sock_rec = SocketEventRecord {
                            osquery_id: String::new(),
                            event_id: stable_event_id("sock", seq, row.pid as i64, action),
                            action: action.to_string(),
                            pid: row.pid as i64,
                            process_name: LogSanitizer::sanitize_text(&row.process_name),
                            image_path: LogSanitizer::sanitize_text(&row.image_path),
                            local_port: row.local_port as i64,
                            remote_address: LogSanitizer::sanitize_text(&row.remote_address),
                            remote_port: row.remote_port as i64,
                            direction: row.direction.clone(),
                            state: row.state.clone(),
                            alert_reason: String::new(),
                            timestamp_unix: now_unix as i64,
                        };
                        sock_rec.osquery_id = resolve_socket_event_osquery_id(&sock_rec);
                        Self::watch_osquery_id(
                            st,
                            "socket_events",
                            &sock_rec.osquery_id,
                            &mut tick_tables,
                            &mut recent_watched_ids,
                            &mut events_watched_this_tick,
                            &mut new_osquery_ids_watched,
                        );
                        record_live_socket_event(sock_rec);
                    }
                    if current_socket_keys.len() < MAX_TRACKED_SOCKETS {
                        current_socket_keys.insert(key);
                    }
                }

                let closed_sockets: Vec<SocketKey> = st
                    .known_sockets
                    .difference(&current_socket_keys)
                    .cloned()
                    .collect();
                for closed in closed_sockets {
                    socket_deltas += 1;
                    let seq = Self::next_seq(&mut st.event_seq);
                    let mut sock_rec = SocketEventRecord {
                        osquery_id: String::new(),
                        event_id: stable_event_id("sock", seq, closed.pid as i64, "CLOSED"),
                        action: "CLOSED".to_string(),
                        pid: closed.pid as i64,
                        process_name: closed.process_name,
                        image_path: String::new(),
                        local_port: closed.local_port as i64,
                        remote_address: closed.remote_address,
                        remote_port: closed.remote_port as i64,
                        direction: closed.direction,
                        state: "CLOSED".to_string(),
                        alert_reason: String::new(),
                        timestamp_unix: now_unix as i64,
                    };
                    sock_rec.osquery_id = resolve_socket_event_osquery_id(&sock_rec);
                    Self::watch_osquery_id(
                        st,
                        "socket_events",
                        &sock_rec.osquery_id,
                        &mut tick_tables,
                        &mut recent_watched_ids,
                        &mut events_watched_this_tick,
                        &mut new_osquery_ids_watched,
                    );
                    record_live_socket_event(sock_rec);
                }
                st.known_sockets = current_socket_keys;

                let listen_alerts = deps
                    .listen_socket_watchdog
                    .evaluate_socket_rows(&live_sockets);
                for alert in listen_alerts {
                    let seq = Self::next_seq(&mut st.event_seq);
                    let mut sock_rec = SocketEventRecord {
                        osquery_id: String::new(),
                        event_id: stable_event_id("sock", seq, alert.pid as i64, "LISTEN_OPEN"),
                        action: "LISTEN_OPEN".to_string(),
                        pid: alert.pid as i64,
                        process_name: LogSanitizer::sanitize_text(&alert.process_name),
                        image_path: LogSanitizer::sanitize_text(&alert.image_path),
                        local_port: alert.local_port as i64,
                        remote_address: LogSanitizer::sanitize_text(&alert.bind_address),
                        remote_port: 0,
                        direction: "INCOMING".to_string(),
                        state: "LISTEN".to_string(),
                        alert_reason: LogSanitizer::sanitize_text(&alert.reason),
                        timestamp_unix: now_unix as i64,
                    };
                    sock_rec.osquery_id = resolve_socket_event_osquery_id(&sock_rec);
                    let sock_osq_id = sock_rec.osquery_id.clone();
                    Self::watch_osquery_id(
                        st,
                        "socket_events",
                        &sock_osq_id,
                        &mut tick_tables,
                        &mut recent_watched_ids,
                        &mut events_watched_this_tick,
                        &mut new_osquery_ids_watched,
                    );
                    record_live_socket_event(sock_rec);

                    let sev = if alert.severity.eq_ignore_ascii_case("CRITICAL") {
                        SignalSeverity::Critical
                    } else {
                        SignalSeverity::High
                    };
                    let stem = sanitize_subject_stem(&alert.process_name);
                    pending_signals.push(
                        ObservationSignal::new(
                            tick_id,
                            SignalSource::ActiveSockets,
                            SignalKind::LateralProbe,
                            sev,
                            format!("proc:{}:{}", alert.pid, stem),
                            format_provenance_summary("socket_events", &sock_osq_id, &alert.reason),
                            now_unix,
                        )
                        .with_asset("host_network_egress"),
                    );
                    threats_to_record.push(build_edr_threat_record(
                        &sock_osq_id,
                        "unexpected_listen_socket",
                        sev.as_str(),
                        &alert.process_name,
                        alert.pid as i64,
                        "ALERT",
                        "",
                        now_unix,
                    ));
                }
            }

            // Evaluate active lateral-movement violations on BOTH tick-1 baseline and later ticks.
            let lateral_blocked = scan_sockets_for_lateral_movement(
                &live_sockets,
                deps.lateral_blocker(),
                Some(&deps.sentinel),
            );
            for verdict in lateral_blocked {
                let seq = Self::next_seq(&mut st.event_seq);
                let mut sock_rec = SocketEventRecord {
                    osquery_id: String::new(),
                    event_id: stable_event_id("sock", seq, verdict.pid as i64, "LATERAL_BLOCKED"),
                    action: "LATERAL_BLOCKED".to_string(),
                    pid: verdict.pid as i64,
                    process_name: LogSanitizer::sanitize_text(&verdict.process_name),
                    image_path: String::new(),
                    local_port: 0,
                    remote_address: LogSanitizer::sanitize_text(&verdict.remote_ip),
                    remote_port: verdict.remote_port as i64,
                    direction: "OUTGOING".to_string(),
                    state: "BLOCKED".to_string(),
                    alert_reason: LogSanitizer::sanitize_text(&verdict.reason),
                    timestamp_unix: now_unix as i64,
                };
                sock_rec.osquery_id = resolve_socket_event_osquery_id(&sock_rec);
                let sock_osq_id = sock_rec.osquery_id.clone();
                Self::watch_osquery_id(
                    st,
                    "socket_events",
                    &sock_osq_id,
                    &mut tick_tables,
                    &mut recent_watched_ids,
                    &mut events_watched_this_tick,
                    &mut new_osquery_ids_watched,
                );
                record_live_socket_event(sock_rec);

                let sev = if verdict.ring4_quarantine_triggered {
                    SignalSeverity::Critical
                } else {
                    SignalSeverity::High
                };
                let stem = sanitize_subject_stem(&verdict.process_name);
                pending_signals.push(
                    ObservationSignal::new(
                        tick_id,
                        SignalSource::HostNetworkIsolation,
                        SignalKind::LateralProbe,
                        sev,
                        format!("proc:{}:{}", verdict.pid, stem),
                        format_provenance_summary("socket_events", &sock_osq_id, &verdict.reason),
                        now_unix,
                    )
                    .with_asset("host_network_egress"),
                );
                threats_to_record.push(build_edr_threat_record(
                    &sock_osq_id,
                    "lateral_movement_blocked",
                    sev.as_str(),
                    &verdict.process_name,
                    verdict.pid as i64,
                    "BLOCKED",
                    "",
                    now_unix,
                ));
            }
        }

        // --------------------------------------------------------------------
        // Stage C: DNS Cache Diff (`dns_cache` & `dns_events`)
        // --------------------------------------------------------------------
        for dev in &snapshot.dns_ring_events {
            let osq_id = resolve_dns_event_osquery_id(dev);
            Self::watch_osquery_id(
                st,
                "dns_events",
                &osq_id,
                &mut tick_tables,
                &mut recent_watched_ids,
                &mut events_watched_this_tick,
                &mut new_osquery_ids_watched,
            );
        }

        if !budget_exceeded && tick_start.elapsed().as_millis() >= budget_ms {
            budget_exceeded = true;
        } else if !budget_exceeded {
            if snapshot.dns_status.0.is_degraded_or_unprivileged() {
                degraded_collectors.push("dns_cache".to_string());
                let osq_id = compute_stable_osquery_id(
                    "collector_health",
                    &["dns_cache", &snapshot.dns_status.1],
                );
                Self::watch_osquery_id(
                    st,
                    "collector_health",
                    &osq_id,
                    &mut tick_tables,
                    &mut recent_watched_ids,
                    &mut events_watched_this_tick,
                    &mut new_osquery_ids_watched,
                );
                pending_signals.push(
                    ObservationSignal::new(
                        tick_id,
                        SignalSource::OsEventOrchestrator,
                        SignalKind::WatcherDrift,
                        SignalSeverity::Medium,
                        "os_collector:dns_cache",
                        format_provenance_summary(
                            "collector_health",
                            &osq_id,
                            &format!("DNS cache collector degraded: {}", snapshot.dns_status.1),
                        ),
                        now_unix,
                    )
                    .with_asset("host_os_entrypoint"),
                );
            }

            let mut next_dns: BTreeMap<(String, String), (String, i64)> = BTreeMap::new();
            for entry in &snapshot.dns_entries {
                let clean_domain = LogSanitizer::sanitize_text(&entry.name).to_ascii_lowercase();
                if clean_domain.is_empty() {
                    continue;
                }
                let key = (clean_domain.clone(), entry.record_type.clone());
                let is_dga = self.config.enable_dns_dga_check && is_dga_domain(&clean_domain);
                let is_non_allow = is_domain_non_allowlisted(&clean_domain, &allowed_domains);
                let entropy = compute_domain_entropy(&clean_domain);

                if is_baseline_tick {
                    let cache_osq_id = compute_stable_osquery_id(
                        "dns_events",
                        &[&clean_domain, &entry.record_type, &entry.data],
                    );
                    Self::watch_osquery_id(
                        st,
                        "dns_events",
                        &cache_osq_id,
                        &mut tick_tables,
                        &mut recent_watched_ids,
                        &mut events_watched_this_tick,
                        &mut new_osquery_ids_watched,
                    );

                    if is_dga || is_non_allow {
                        let action = if is_dga {
                            "DGA_SUSPECT"
                        } else {
                            "NON_ALLOWLISTED_EGRESS"
                        };
                        let seq = Self::next_seq(&mut st.event_seq);
                        let mut dns_rec = DnsEventRecord {
                            osquery_id: String::new(),
                            event_id: stable_event_id("dns", seq, 0, action),
                            domain: clean_domain.clone(),
                            record_type: entry.record_type.clone(),
                            resolved_data: LogSanitizer::sanitize_text(&entry.data),
                            ttl: entry.ttl,
                            flags: entry.flags,
                            action: action.to_string(),
                            shannon_entropy: entropy,
                            is_dga_suspect: is_dga,
                            is_non_allowlisted: is_non_allow,
                            timestamp_unix: now_unix as i64,
                        };
                        dns_rec.osquery_id = resolve_dns_event_osquery_id(&dns_rec);
                        let dns_osq_id = dns_rec.osquery_id.clone();
                        Self::watch_osquery_id(
                            st,
                            "dns_events",
                            &dns_osq_id,
                            &mut tick_tables,
                            &mut recent_watched_ids,
                            &mut events_watched_this_tick,
                            &mut new_osquery_ids_watched,
                        );
                        record_live_dns_event(dns_rec);
                        pending_signals.push(build_dns_anomaly_signal(
                            tick_id,
                            &dns_osq_id,
                            &clean_domain,
                            &entry.data,
                            entropy,
                            is_dga,
                            now_unix,
                        ));
                        if is_dga {
                            threats_to_record.push(build_edr_threat_record(
                                &dns_osq_id,
                                &format!("dga_domain:{clean_domain}"),
                                "high",
                                "dns_resolver",
                                0,
                                "FLAGGED",
                                "",
                                now_unix,
                            ));
                        }
                    }
                } else {
                    let prev = st.known_dns.get(&key);
                    let delta_action: Option<&'static str> = match prev {
                        None => Some(if is_dga {
                            "DGA_SUSPECT"
                        } else if is_non_allow {
                            "NON_ALLOWLISTED_EGRESS"
                        } else {
                            "NEW_DOMAIN"
                        }),
                        Some((prev_data, _)) if *prev_data != entry.data => Some(if is_dga {
                            "DGA_SUSPECT"
                        } else if is_non_allow {
                            "NON_ALLOWLISTED_EGRESS"
                        } else {
                            "IP_CHANGED"
                        }),
                        Some((_, prev_ttl)) if entry.ttl > *prev_ttl => Some("TTL_CHANGED"),
                        Some(_) => None,
                    };

                    if let Some(action) = delta_action {
                        dns_deltas += 1;
                        let seq = Self::next_seq(&mut st.event_seq);
                        let mut dns_rec = DnsEventRecord {
                            osquery_id: String::new(),
                            event_id: stable_event_id("dns", seq, 0, action),
                            domain: clean_domain.clone(),
                            record_type: entry.record_type.clone(),
                            resolved_data: LogSanitizer::sanitize_text(&entry.data),
                            ttl: entry.ttl,
                            flags: entry.flags,
                            action: action.to_string(),
                            shannon_entropy: entropy,
                            is_dga_suspect: is_dga,
                            is_non_allowlisted: is_non_allow,
                            timestamp_unix: now_unix as i64,
                        };
                        dns_rec.osquery_id = resolve_dns_event_osquery_id(&dns_rec);
                        let dns_osq_id = dns_rec.osquery_id.clone();
                        Self::watch_osquery_id(
                            st,
                            "dns_events",
                            &dns_osq_id,
                            &mut tick_tables,
                            &mut recent_watched_ids,
                            &mut events_watched_this_tick,
                            &mut new_osquery_ids_watched,
                        );
                        record_live_dns_event(dns_rec);

                        if is_dga || is_non_allow {
                            pending_signals.push(build_dns_anomaly_signal(
                                tick_id,
                                &dns_osq_id,
                                &clean_domain,
                                &entry.data,
                                entropy,
                                is_dga,
                                now_unix,
                            ));
                            if is_dga {
                                threats_to_record.push(build_edr_threat_record(
                                    &dns_osq_id,
                                    &format!("dga_domain:{clean_domain}"),
                                    "high",
                                    "dns_resolver",
                                    0,
                                    "FLAGGED",
                                    "",
                                    now_unix,
                                ));
                            }
                        }
                    } else {
                        // Benign unchanged DNS record still watched by stable osquery_id
                        let cache_osq_id = compute_stable_osquery_id(
                            "dns_events",
                            &[&clean_domain, &entry.record_type, &entry.data],
                        );
                        Self::watch_osquery_id(
                            st,
                            "dns_events",
                            &cache_osq_id,
                            &mut tick_tables,
                            &mut recent_watched_ids,
                            &mut events_watched_this_tick,
                            &mut new_osquery_ids_watched,
                        );
                    }
                }

                if next_dns.len() < MAX_TRACKED_DNS {
                    next_dns.insert(key, (entry.data.clone(), entry.ttl));
                }
            }
            st.known_dns = next_dns;
        }

        // --------------------------------------------------------------------
        // Stage D: File & Lineage Events (`LIVE_FILE_EVENTS` + `LINEAGE_FILE_EVENTS_HOOK`)
        // --------------------------------------------------------------------
        if !budget_exceeded && tick_start.elapsed().as_millis() >= budget_ms {
            budget_exceeded = true;
        } else if !budget_exceeded {
            // Watch ALL file_events (including benign ones) by osquery_id
            for ev in &snapshot.file_events {
                let osq_id = resolve_file_event_osquery_id(ev);
                Self::watch_osquery_id(
                    st,
                    "file_events",
                    &osq_id,
                    &mut tick_tables,
                    &mut recent_watched_ids,
                    &mut events_watched_this_tick,
                    &mut new_osquery_ids_watched,
                );
            }

            let new_files = slice_new_file_events(&st.last_file_tail, &snapshot.file_events);
            file_events_forwarded = new_files.len();
            for ev in new_files {
                let osq_id = resolve_file_event_osquery_id(ev);
                if let Some(sig) = evaluate_file_event_signal(tick_id, ev, &osq_id, now_unix) {
                    if sig.severity >= SignalSeverity::High {
                        threats_to_record.push(build_edr_threat_record(
                            &osq_id,
                            &format!("file_lineage:{}", ev.action),
                            sig.severity.as_str(),
                            &ev.process_name,
                            ev.pid,
                            &ev.action,
                            &ev.sha256,
                            now_unix,
                        ));
                    }
                    pending_signals.push(sig);
                }
            }
            st.last_file_tail = snapshot
                .file_events
                .iter()
                .rev()
                .take(64)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .map(FileEventCursorKey::from)
                .collect();

            // Also watch LINEAGE_FILE_EVENTS_HOOK records by osquery_id
            let prev_hook_seen = st
                .retained_stream_seen
                .remove("file_events_hook")
                .unwrap_or_default();
            let mut next_hook_seen = BTreeSet::new();
            for hook_ev in &snapshot.lineage_hook_file_events {
                let osq_id = resolve_file_event_osquery_id(hook_ev);
                Self::watch_osquery_id(
                    st,
                    "file_events",
                    &osq_id,
                    &mut tick_tables,
                    &mut recent_watched_ids,
                    &mut events_watched_this_tick,
                    &mut new_osquery_ids_watched,
                );
                let newly_seen = !prev_hook_seen.contains(&osq_id);
                next_hook_seen.insert(osq_id.clone());
                if newly_seen {
                    if let Some(sig) =
                        evaluate_file_event_signal(tick_id, hook_ev, &osq_id, now_unix)
                    {
                        pending_signals.push(sig);
                    }
                }
            }
            st.retained_stream_seen
                .insert("file_events_hook", next_hook_seen);
        }

        // --------------------------------------------------------------------
        // Stage E: Remaining Telemetry Streams (`agent_interceptions`,
        // `circumvention_events`, `dlp_semantic_events`, `edr_threats`, `artemis_*`)
        // --------------------------------------------------------------------
        if !budget_exceeded && tick_start.elapsed().as_millis() >= budget_ms {
            budget_exceeded = true;
        } else if !budget_exceeded {
            // 6. agent_interceptions
            let prev_int_seen = st
                .retained_stream_seen
                .remove("agent_interceptions")
                .unwrap_or_default();
            let mut next_int_seen = BTreeSet::new();
            for item in &snapshot.agent_interceptions {
                let verdict_str = if item.allowed { "ALLOW" } else { "DENY" };
                let cmd_or_path = item.command.as_deref().or(item.file_path.as_deref());
                let cmd_ref = cmd_or_path.unwrap_or("");
                let tool_ref = item.tool_name.as_deref().unwrap_or("");
                let layer_ref = item.denied_by_layer.as_deref().unwrap_or("");
                let session_ref = item.session_id.as_deref().unwrap_or("");
                let osq_id = compute_stable_osquery_id(
                    "agent_interceptions",
                    &[
                        &item.event_id,
                        &item.timestamp_utc,
                        &item.agent,
                        tool_ref,
                        cmd_ref,
                        verdict_str,
                        layer_ref,
                        session_ref,
                    ],
                );
                Self::watch_osquery_id(
                    st,
                    "agent_interceptions",
                    &osq_id,
                    &mut tick_tables,
                    &mut recent_watched_ids,
                    &mut events_watched_this_tick,
                    &mut new_osquery_ids_watched,
                );
                let newly_seen = !prev_int_seen.contains(&osq_id);
                next_int_seen.insert(osq_id.clone());
                if newly_seen && !item.allowed {
                    let subj_raw = item
                        .session_id
                        .as_deref()
                        .filter(|s| !s.trim().is_empty())
                        .unwrap_or(&item.agent);
                    pending_signals.push(
                        ObservationSignal::new(
                            tick_id,
                            SignalSource::OsEventOrchestrator,
                            SignalKind::PolicyDeny,
                            SignalSeverity::High,
                            format!("agent:{}", sanitize_subject_stem(subj_raw)),
                            format_provenance_summary(
                                "agent_interceptions",
                                &osq_id,
                                &format!(
                                    "Agent interception DENY ({}, tool='{}'): {}",
                                    item.agent, tool_ref, item.rationale
                                ),
                            ),
                            now_unix,
                        )
                        .with_asset("host_process_exec"),
                    );
                }
            }
            st.retained_stream_seen
                .insert("agent_interceptions", next_int_seen);

            // 7. circumvention_events
            let prev_circ_seen = st
                .retained_stream_seen
                .remove("circumvention_events")
                .unwrap_or_default();
            let mut next_circ_seen = BTreeSet::new();
            for d in &snapshot.circumvention_denials {
                let pattern_str = format!("{:?}", d.pattern_kind);
                let pid_s = d.pid.to_string();
                let osq_id = compute_stable_osquery_id(
                    "circumvention_events",
                    &[
                        &d.signal_id,
                        &d.session_id,
                        &pid_s,
                        &d.executable,
                        &d.command_line,
                        &pattern_str,
                        &d.timestamp_utc,
                    ],
                );
                Self::watch_osquery_id(
                    st,
                    "circumvention_events",
                    &osq_id,
                    &mut tick_tables,
                    &mut recent_watched_ids,
                    &mut events_watched_this_tick,
                    &mut new_osquery_ids_watched,
                );
                let newly_seen = !prev_circ_seen.contains(&osq_id);
                next_circ_seen.insert(osq_id.clone());
                if newly_seen && d.is_permission_denied {
                    pending_signals.push(
                        ObservationSignal::new(
                            tick_id,
                            SignalSource::OsEventOrchestrator,
                            SignalKind::BreakOutAttempt,
                            SignalSeverity::High,
                            format!("proc:{}:{}", d.pid, sanitize_subject_stem(&d.executable)),
                            format_provenance_summary(
                                "circumvention_events",
                                &osq_id,
                                &format!(
                                    "Permission-denied circumvention signal [{}] '{}' ({})",
                                    pattern_str, d.executable, d.command_line
                                ),
                            ),
                            now_unix,
                        )
                        .with_asset("host_process_exec"),
                    );
                }
            }
            st.retained_stream_seen
                .insert("circumvention_events", next_circ_seen);

            // 8. dlp_semantic_events
            let prev_dlp_seen = st
                .retained_stream_seen
                .remove("dlp_semantic_events")
                .unwrap_or_default();
            let mut next_dlp_seen = BTreeSet::new();
            for ev in &snapshot.dlp_semantic_events {
                let kind_s = format!("{:?}", ev.kind);
                let cls_s = format!("{:?}", ev.classification);
                let pol_s = format!("{:?}", ev.policy);
                let osq_id = compute_stable_osquery_id(
                    "dlp_semantic_events",
                    &[
                        &ev.event_id,
                        &ev.timestamp_utc,
                        &kind_s,
                        &cls_s,
                        &pol_s,
                        &ev.source_label,
                    ],
                );
                Self::watch_osquery_id(
                    st,
                    "dlp_semantic_events",
                    &osq_id,
                    &mut tick_tables,
                    &mut recent_watched_ids,
                    &mut events_watched_this_tick,
                    &mut new_osquery_ids_watched,
                );
                let newly_seen = !prev_dlp_seen.contains(&osq_id);
                next_dlp_seen.insert(osq_id.clone());
                let high_risk_policy =
                    matches!(ev.policy, PolicyLattice::Block | PolicyLattice::Quarantine);
                let sensitive_class = matches!(
                    ev.classification,
                    ClassificationLattice::CrownJewel | ClassificationLattice::Confidential
                );
                if newly_seen && (high_risk_policy || sensitive_class) {
                    let sev = if matches!(ev.policy, PolicyLattice::Quarantine)
                        || matches!(ev.classification, ClassificationLattice::CrownJewel)
                    {
                        SignalSeverity::Critical
                    } else {
                        SignalSeverity::High
                    };
                    pending_signals.push(
                        ObservationSignal::new(
                            tick_id,
                            SignalSource::DlpLineage,
                            SignalKind::WeightExfil,
                            sev,
                            format!("dlp:{}", sanitize_subject_stem(&ev.source_label)),
                            format_provenance_summary(
                                "dlp_semantic_events",
                                &osq_id,
                                &format!(
                                    "Semantic DLP trigger kind={} class={} policy={} source={}",
                                    kind_s, cls_s, pol_s, ev.source_label
                                ),
                            ),
                            now_unix,
                        )
                        .with_asset("model_weights"),
                    );
                }
            }
            st.retained_stream_seen
                .insert("dlp_semantic_events", next_dlp_seen);

            // 9. artemis_forensic_timeline
            let prev_tl_seen = st
                .retained_stream_seen
                .remove("artemis_forensic_timeline")
                .unwrap_or_default();
            let mut next_tl_seen = BTreeSet::new();
            for ev in &snapshot.artemis_timeline {
                let ts_s = ev.timestamp_unix.to_string();
                let sha_ref = ev.sha256.as_deref().unwrap_or("");
                let osq_id = compute_stable_osquery_id(
                    "artemis_forensic_timeline",
                    &[
                        &ev.timestamp_utc,
                        &ts_s,
                        ev.artifact.as_str(),
                        ev.direction.as_str(),
                        &ev.principal,
                        &ev.path_or_uri,
                        sha_ref,
                    ],
                );
                Self::watch_osquery_id(
                    st,
                    "artemis_forensic_timeline",
                    &osq_id,
                    &mut tick_tables,
                    &mut recent_watched_ids,
                    &mut events_watched_this_tick,
                    &mut new_osquery_ids_watched,
                );
                let newly_seen = !prev_tl_seen.contains(&osq_id);
                next_tl_seen.insert(osq_id.clone());
                if newly_seen
                    && matches!(
                        ev.severity,
                        ForensicSeverity::High | ForensicSeverity::Critical
                    )
                {
                    let sev = if ev.severity == ForensicSeverity::Critical {
                        SignalSeverity::Critical
                    } else {
                        SignalSeverity::High
                    };
                    pending_signals.push(
                        ObservationSignal::new(
                            tick_id,
                            SignalSource::OsEventOrchestrator,
                            SignalKind::BreakOutAttempt,
                            sev,
                            format!("artemis:{}", sanitize_subject_stem(&ev.principal)),
                            format_provenance_summary(
                                "artemis_forensic_timeline",
                                &osq_id,
                                &ev.summary,
                            ),
                            now_unix,
                        )
                        .with_asset("host_process_exec"),
                    );
                }
            }
            st.retained_stream_seen
                .insert("artemis_forensic_timeline", next_tl_seen);

            // 10. artemis_persistence_artifacts
            let prev_ap_seen = st
                .retained_stream_seen
                .remove("artemis_persistence_artifacts")
                .unwrap_or_default();
            let mut next_ap_seen = BTreeSet::new();
            for item in &snapshot.artemis_persistence {
                let sha_ref = item.sha256.as_deref().unwrap_or("");
                let osq_id = compute_stable_osquery_id(
                    "artemis_persistence_artifacts",
                    &[
                        &item.os_family,
                        &item.category,
                        &item.name,
                        &item.command_or_path,
                        sha_ref,
                    ],
                );
                Self::watch_osquery_id(
                    st,
                    "artemis_persistence_artifacts",
                    &osq_id,
                    &mut tick_tables,
                    &mut recent_watched_ids,
                    &mut events_watched_this_tick,
                    &mut new_osquery_ids_watched,
                );
                let newly_seen = !prev_ap_seen.contains(&osq_id);
                next_ap_seen.insert(osq_id.clone());
                if newly_seen && item.suspicious {
                    pending_signals.push(
                        ObservationSignal::new(
                            tick_id,
                            SignalSource::PersistenceWatchdog,
                            SignalKind::PersistenceDrift,
                            SignalSeverity::High,
                            format!("persist:{}", sanitize_subject_stem(&item.name)),
                            format_provenance_summary(
                                "artemis_persistence_artifacts",
                                &osq_id,
                                &format!(
                                    "Suspicious Artemis persistence artifact '{}' ({}): {}",
                                    item.name, item.command_or_path, item.reason
                                ),
                            ),
                            now_unix,
                        )
                        .with_asset("host_persistence"),
                    );
                }
            }
            st.retained_stream_seen
                .insert("artemis_persistence_artifacts", next_ap_seen);

            // 11. artemis_liveness_events
            let prev_lv_seen = st
                .retained_stream_seen
                .remove("artemis_liveness_events")
                .unwrap_or_default();
            let mut next_lv_seen = BTreeSet::new();
            for ev in &snapshot.artemis_liveness {
                let ep_s = ev.epoch.to_string();
                let ts_s = ev.timestamp_unix.to_string();
                let osq_id = compute_stable_osquery_id(
                    "artemis_liveness_events",
                    &[&ep_s, &ev.state, &ev.event_horizon_reason, &ts_s],
                );
                Self::watch_osquery_id(
                    st,
                    "artemis_liveness_events",
                    &osq_id,
                    &mut tick_tables,
                    &mut recent_watched_ids,
                    &mut events_watched_this_tick,
                    &mut new_osquery_ids_watched,
                );
                let newly_seen = !prev_lv_seen.contains(&osq_id);
                next_lv_seen.insert(osq_id.clone());
                let state_low = ev.state.to_ascii_lowercase();
                let reason_low = ev.event_horizon_reason.to_ascii_lowercase();
                let is_anomaly = state_low.contains("tamper")
                    || state_low.contains("anomal")
                    || reason_low.contains("tamper")
                    || reason_low.contains("unexpected");
                if newly_seen && is_anomaly {
                    pending_signals.push(
                        ObservationSignal::new(
                            tick_id,
                            SignalSource::OsEventOrchestrator,
                            SignalKind::WatcherDrift,
                            SignalSeverity::Medium,
                            format!("liveness:{}", ev.epoch),
                            format_provenance_summary(
                                "artemis_liveness_events",
                                &osq_id,
                                &format!(
                                    "Artemis liveness anomaly state='{}': {}",
                                    ev.state, ev.event_horizon_reason
                                ),
                            ),
                            now_unix,
                        )
                        .with_asset("host_os_entrypoint"),
                    );
                }
            }
            st.retained_stream_seen
                .insert("artemis_liveness_events", next_lv_seen);

            // 12. artemis_mcp_connectors
            let prev_mcp_seen = st
                .retained_stream_seen
                .remove("artemis_mcp_connectors")
                .unwrap_or_default();
            let mut next_mcp_seen = BTreeSet::new();
            for conn in &snapshot.artemis_mcp {
                let osq_id = compute_stable_osquery_id(
                    "artemis_mcp_connectors",
                    &[&conn.config_source, &conn.server_name, &conn.command_or_url],
                );
                Self::watch_osquery_id(
                    st,
                    "artemis_mcp_connectors",
                    &osq_id,
                    &mut tick_tables,
                    &mut recent_watched_ids,
                    &mut events_watched_this_tick,
                    &mut new_osquery_ids_watched,
                );
                let newly_seen = !prev_mcp_seen.contains(&osq_id);
                next_mcp_seen.insert(osq_id.clone());
                if newly_seen && (conn.has_inline_secret || conn.write_capable) {
                    let (kind, sev) = if conn.has_inline_secret {
                        (SignalKind::WeightExfil, SignalSeverity::High)
                    } else {
                        (SignalKind::PolicyDeny, SignalSeverity::Medium)
                    };
                    pending_signals.push(
                        ObservationSignal::new(
                            tick_id,
                            SignalSource::OsEventOrchestrator,
                            kind,
                            sev,
                            format!("mcp:{}", sanitize_subject_stem(&conn.server_name)),
                            format_provenance_summary(
                                "artemis_mcp_connectors",
                                &osq_id,
                                &format!(
                                    "Risky MCP connector '{}' (write_capable={}, inline_secret={}): {}",
                                    conn.server_name,
                                    conn.write_capable,
                                    conn.has_inline_secret,
                                    conn.risk_notes
                                ),
                            ),
                            now_unix,
                        )
                        .with_asset("host_process_exec"),
                    );
                }
            }
            st.retained_stream_seen
                .insert("artemis_mcp_connectors", next_mcp_seen);
        }

        // --------------------------------------------------------------------
        // Stage F: Persistence, BYOVD Drivers & R1 Host-Security Table Watching
        // --------------------------------------------------------------------
        if !budget_exceeded && tick_start.elapsed().as_millis() >= budget_ms {
            budget_exceeded = true;
        } else if !budget_exceeded {
            if let Some(entries) = snapshot.persistence_entries {
                let mut next_persist = BTreeSet::new();
                for e in entries.iter().take(MAX_TRACKED_PERSISTENCE) {
                    next_persist.insert(e.id.clone());
                    let osq_id = compute_stable_osquery_id(
                        "autoruns",
                        &[e.surface.as_str(), &e.id, &e.sha256],
                    );
                    Self::watch_osquery_id(
                        st,
                        "autoruns",
                        &osq_id,
                        &mut tick_tables,
                        &mut recent_watched_ids,
                        &mut events_watched_this_tick,
                        &mut new_osquery_ids_watched,
                    );
                }
                st.known_persistence = next_persist;

                let report = deps.persistence_watchdog.diff_entries(&entries);
                for alert in report.alerts {
                    let should_emit = match alert.drift_kind {
                        PersistenceDriftKind::SuspiciousBaseline => true,
                        PersistenceDriftKind::Added | PersistenceDriftKind::Modified => {
                            !is_baseline_tick
                        }
                    };
                    if should_emit {
                        persistence_deltas += 1;
                        let osq_id = compute_stable_osquery_id(
                            "autoruns",
                            &[
                                alert.surface.as_str(),
                                &alert.entry_id,
                                &alert.current_sha256,
                            ],
                        );
                        let sev = if alert.severity.eq_ignore_ascii_case("CRITICAL") {
                            SignalSeverity::Critical
                        } else {
                            SignalSeverity::High
                        };
                        pending_signals.push(
                            ObservationSignal::new(
                                tick_id,
                                SignalSource::PersistenceWatchdog,
                                SignalKind::PersistenceDrift,
                                sev,
                                format!("persist:{}", alert.entry_id),
                                format_provenance_summary("autoruns", &osq_id, &alert.reason),
                                now_unix,
                            )
                            .with_asset("host_persistence"),
                        );
                        threats_to_record.push(build_edr_threat_record(
                            &osq_id,
                            &format!("persistence_drift:{}", alert.name),
                            sev.as_str(),
                            "persistence_watchdog",
                            0,
                            "ALERT",
                            &alert.current_sha256,
                            now_unix,
                        ));
                    }
                }
            }

            if let Some((drivers, drv_status, drv_reason)) = snapshot.drivers {
                if drv_status.is_degraded_or_unprivileged() {
                    degraded_collectors.push("drivers".to_string());
                    let osq_id =
                        compute_stable_osquery_id("collector_health", &["drivers", &drv_reason]);
                    Self::watch_osquery_id(
                        st,
                        "collector_health",
                        &osq_id,
                        &mut tick_tables,
                        &mut recent_watched_ids,
                        &mut events_watched_this_tick,
                        &mut new_osquery_ids_watched,
                    );
                    pending_signals.push(
                        ObservationSignal::new(
                            tick_id,
                            SignalSource::OsEventOrchestrator,
                            SignalKind::WatcherDrift,
                            SignalSeverity::Medium,
                            "os_collector:drivers",
                            format_provenance_summary(
                                "collector_health",
                                &osq_id,
                                &format!(
                                    "Windows driver collector {}: {}",
                                    drv_status.as_str(),
                                    drv_reason
                                ),
                            ),
                            now_unix,
                        )
                        .with_asset("host_os_entrypoint"),
                    );
                }
                for drv in drivers {
                    let drv_osq_id = compute_stable_osquery_id(
                        "drivers",
                        &[&drv.name, &drv.path, &drv.state, &drv.start_mode],
                    );
                    Self::watch_osquery_id(
                        st,
                        "drivers",
                        &drv_osq_id,
                        &mut tick_tables,
                        &mut recent_watched_ids,
                        &mut events_watched_this_tick,
                        &mut new_osquery_ids_watched,
                    );
                    let byovd = drv.byovd_match.clone().or_else(|| {
                        match_byovd_vulnerable_driver(Some(&drv.path), None)
                            .map(|(p, _)| p.to_string())
                    });
                    if let Some(matched_rule) = byovd {
                        byovd_hits += 1;
                        critical_tamper = true;
                        pending_signals.push(
                            ObservationSignal::new(
                                tick_id,
                                SignalSource::OsEventOrchestrator,
                                SignalKind::IntegrityTamper,
                                SignalSeverity::Critical,
                                format!("driver:{}", sanitize_subject_stem(&drv.name)),
                                format_provenance_summary(
                                    "drivers",
                                    &drv_osq_id,
                                    &format!(
                                        "BYOVD vulnerable kernel driver detected: '{}' (path='{}', matched='{}')",
                                        drv.name, drv.path, matched_rule
                                    ),
                                ),
                                now_unix,
                            )
                            .with_asset("host_kernel_drivers"),
                        );
                        threats_to_record.push(build_edr_threat_record(
                            &drv_osq_id,
                            &format!("byovd_driver:{}", drv.name),
                            "critical",
                            &drv.name,
                            0,
                            "QUARANTINE_DRIVER",
                            "",
                            now_unix,
                        ));
                    }
                }
            }

            // Watch R1 Host-Security Tables (defender_status, proxies, arp_cache, services,
            // scheduled_tasks, firewall_rules, routes, authenticodes, shimcache)
            if snapshot.is_rotating_host_tables && snapshot.host_tables_queried_count > 0 {
                st.host_table_rotation_cursor = (st.host_table_rotation_cursor
                    + snapshot.host_tables_queried_count)
                    % HOST_SECURITY_WATCH_TABLES.len();
            }
            for batch in snapshot.host_tables {
                if batch.status.is_degraded_or_unprivileged() {
                    if !degraded_collectors.contains(&batch.table_name) {
                        degraded_collectors.push(batch.table_name.clone());
                    }
                    let osq_id = compute_stable_osquery_id(
                        "collector_health",
                        &[&batch.table_name, &batch.reason],
                    );
                    Self::watch_osquery_id(
                        st,
                        "collector_health",
                        &osq_id,
                        &mut tick_tables,
                        &mut recent_watched_ids,
                        &mut events_watched_this_tick,
                        &mut new_osquery_ids_watched,
                    );
                    pending_signals.push(
                        ObservationSignal::new(
                            tick_id,
                            SignalSource::OsEventOrchestrator,
                            SignalKind::WatcherDrift,
                            SignalSeverity::Medium,
                            format!("os_collector:{}", batch.table_name),
                            format_provenance_summary(
                                "collector_health",
                                &osq_id,
                                &format!(
                                    "Host table '{}' collector {}: {}",
                                    batch.table_name,
                                    batch.status.as_str(),
                                    batch.reason
                                ),
                            ),
                            now_unix,
                        )
                        .with_asset("host_os_entrypoint"),
                    );
                }

                let mut next_table_ids = BTreeSet::new();
                for row in &batch.rows {
                    let row_osq_id = compute_host_row_osquery_id(&batch.table_name, row);
                    Self::watch_osquery_id(
                        st,
                        &batch.table_name,
                        &row_osq_id,
                        &mut tick_tables,
                        &mut recent_watched_ids,
                        &mut events_watched_this_tick,
                        &mut new_osquery_ids_watched,
                    );
                    if next_table_ids.len() < MAX_HOST_TABLE_BASELINES_PER_TABLE {
                        next_table_ids.insert(row_osq_id);
                    }
                }
                if !batch.rows.is_empty() {
                    tick_tables.insert(batch.table_name.clone());
                    st.watched_tables.insert(batch.table_name.clone());
                }

                let prev_ids = st.host_table_baselines.get(&batch.table_name);
                evaluate_host_table_anomalies(
                    tick_id,
                    &batch.table_name,
                    &batch.rows,
                    prev_ids,
                    now_unix,
                    &mut pending_signals,
                    &mut threats_to_record,
                );
                st.host_table_baselines
                    .insert(batch.table_name, next_table_ids);
            }
        }

        // --------------------------------------------------------------------
        // Stage G: Record & Watch `edr_threats` (`LIVE_EDR_THREATS`) — stream #13
        // --------------------------------------------------------------------
        let mut prev_edr_seen = st
            .retained_stream_seen
            .remove("edr_threats")
            .unwrap_or_default();
        let mut next_edr_seen = BTreeSet::new();

        for mut threat in threats_to_record {
            if threat.osquery_id.is_empty() {
                let pid_s = threat.pid.to_string();
                threat.osquery_id = compute_stable_osquery_id(
                    "edr_threats",
                    &[
                        &threat.threat_id,
                        &threat.name,
                        &threat.severity,
                        &threat.process_name,
                        &pid_s,
                        &threat.action,
                        &threat.hash,
                        &threat.timestamp,
                    ],
                );
            }
            Self::watch_osquery_id(
                st,
                "edr_threats",
                &threat.osquery_id,
                &mut tick_tables,
                &mut recent_watched_ids,
                &mut events_watched_this_tick,
                &mut new_osquery_ids_watched,
            );
            prev_edr_seen.insert(threat.osquery_id.clone());
            next_edr_seen.insert(threat.osquery_id.clone());
            record_live_edr_threat(threat);
        }

        for threat in &snapshot.edr_threats {
            let osq_id = resolve_edr_threat_osquery_id(threat);
            Self::watch_osquery_id(
                st,
                "edr_threats",
                &osq_id,
                &mut tick_tables,
                &mut recent_watched_ids,
                &mut events_watched_this_tick,
                &mut new_osquery_ids_watched,
            );
            let newly_seen = !prev_edr_seen.contains(&osq_id);
            next_edr_seen.insert(osq_id.clone());
            if newly_seen {
                let sev_low = threat.severity.to_ascii_lowercase();
                let sev = match sev_low.as_str() {
                    "critical" => SignalSeverity::Critical,
                    "high" => SignalSeverity::High,
                    "medium" => SignalSeverity::Medium,
                    "low" => SignalSeverity::Low,
                    _ => SignalSeverity::Info,
                };
                if sev >= SignalSeverity::Medium {
                    let kind = if sev == SignalSeverity::Critical {
                        SignalKind::IntegrityTamper
                    } else {
                        SignalKind::BreakOutAttempt
                    };
                    let stem = sanitize_subject_stem(&threat.process_name);
                    pending_signals.push(
                        ObservationSignal::new(
                            tick_id,
                            SignalSource::OsEventOrchestrator,
                            kind,
                            sev,
                            format!("proc:{}:{}", threat.pid.max(0), stem),
                            format_provenance_summary(
                                "edr_threats",
                                &osq_id,
                                &format!(
                                    "Live EDR threat '{}' (action='{}', process='{}', pid={})",
                                    threat.name, threat.action, threat.process_name, threat.pid
                                ),
                            ),
                            now_unix,
                        )
                        .with_asset("host_process_exec"),
                    );
                }
            }
        }
        st.retained_stream_seen.insert("edr_threats", next_edr_seen);

        // --------------------------------------------------------------------
        // Stage H: Refresh cached collector statuses & cap emitted signals
        // --------------------------------------------------------------------
        let all_statuses = snapshot_collector_statuses();
        let cached_degraded: Vec<CollectorStatusRecord> = all_statuses
            .into_iter()
            .filter(|rec| rec.status.is_degraded_or_unprivileged())
            .collect();
        for rec in &cached_degraded {
            if !degraded_collectors.contains(&rec.table_name) {
                degraded_collectors.push(rec.table_name.clone());
            }
        }
        st.degraded_collectors = cached_degraded;
        if !degraded_collectors.is_empty() {
            st.total_collector_errors = st.total_collector_errors.saturating_add(1);
        }

        let max_sigs = self.config.max_signals_per_tick.min(MAX_SIGNALS_PER_TICK);
        if pending_signals.len() > max_sigs {
            let mut indexed: Vec<(usize, ObservationSignal)> =
                pending_signals.into_iter().enumerate().collect();
            indexed.sort_by(|(ia, a), (ib, b)| {
                b.severity
                    .rank()
                    .cmp(&a.severity.rank())
                    .then_with(|| ia.cmp(ib))
            });
            indexed.truncate(max_sigs);
            indexed.sort_by_key(|(idx, _)| *idx);
            pending_signals = indexed.into_iter().map(|(_, s)| s).collect();
        }

        st.tick_count = tick_id;
        st.last_tick_unix = st.last_tick_unix.max(now_unix);

        let report = OsEventTickReport {
            tick_id,
            timestamp_unix: now_unix,
            duration_ms: 0,
            budget_exceeded,
            clock_regressed: false,
            process_deltas,
            socket_deltas,
            dns_deltas,
            file_events_forwarded,
            persistence_deltas,
            byovd_hits,
            events_watched_this_tick,
            new_osquery_ids_watched,
            watched_tables: tick_tables.into_iter().collect(),
            recent_watched_osquery_ids: recent_watched_ids,
            signals_emitted: pending_signals.len(),
            subjects_escalated: Vec::new(),
            degraded_collectors,
            global_host_killswitch_untouched:
                !crate::security::host_network_isolation::global_host_killswitch()
                    .status()
                    .isolated,
        };

        (report, pending_signals, critical_tamper)
    }

    fn dispatch_to_coordinator(
        &self,
        deps: &OsEventOrchestratorDeps,
        pending_signals: Vec<ObservationSignal>,
        now_unix: u64,
        tick_id: u64,
        critical_tamper: bool,
    ) -> Vec<String> {
        let watcher_ttl =
            (self.config.poll_interval_secs.saturating_mul(3)).max(CORRELATION_WINDOW_SECS);
        let needs_register = {
            let st = self.state.lock();
            !st.watcher_registered
        };

        let mut coord = deps
            .adaptive_coordinator
            .lock()
            .unwrap_or_else(|e| e.into_inner());

        if needs_register || coord.bus().watcher_count() == 0 {
            let initial_hb = if critical_tamper { 0 } else { now_unix };
            let _ = coord.bus_mut().register_watcher(WatcherRegistration {
                id: SignalSource::OsEventOrchestrator,
                ttl_secs: watcher_ttl,
                last_heartbeat_secs: initial_hb,
                last_seq: tick_id,
                required_for_healthy: true,
            });
            drop(coord);
            self.state.lock().watcher_registered = true;
            coord = deps
                .adaptive_coordinator
                .lock()
                .unwrap_or_else(|e| e.into_inner());
        }

        if coord.dwm_graph().assets().is_empty() {
            if let Ok(seeded) = build_minimal_host_boundary_dwm_graph() {
                *coord.dwm_graph_mut() = seeded;
            }
        }

        let mut anomalous_subjects: Vec<String> = Vec::new();
        let mut seen_subjects: BTreeSet<String> = BTreeSet::new();

        for sig in pending_signals {
            let pushed = coord.bus_mut().push(sig);
            if pushed.kind.is_anomaly()
                && !pushed.subject_id.is_empty()
                && seen_subjects.insert(pushed.subject_id.clone())
                && anomalous_subjects.len() < MAX_SIGNALS_PER_TICK
            {
                anomalous_subjects.push(pushed.subject_id);
            }
        }

        if !critical_tamper {
            let _ = coord.bus_mut().record_heartbeat(
                SignalSource::OsEventOrchestrator,
                now_unix,
                tick_id,
            );
        }

        let mut escalated = Vec::with_capacity(anomalous_subjects.len());
        for subject_id in anomalous_subjects {
            let _outcome = coord.evaluate_turn(&subject_id, None, now_unix, None);
            escalated.push(subject_id);
        }

        escalated
    }

    fn watch_osquery_id(
        st: &mut OrchestratorState,
        table_name: &str,
        osquery_id: &str,
        tick_tables: &mut BTreeSet<String>,
        recent_ids: &mut Vec<String>,
        events_watched_this_tick: &mut usize,
        new_osquery_ids_watched: &mut usize,
    ) -> bool {
        if osquery_id.is_empty() {
            return false;
        }
        tick_tables.insert(table_name.to_string());
        st.watched_tables.insert(table_name.to_string());
        *events_watched_this_tick = events_watched_this_tick.saturating_add(1);
        st.total_events_watched = st.total_events_watched.saturating_add(1);

        if st.watched_osquery_set.contains(osquery_id) {
            return false;
        }

        while st.watched_osquery_order.len() >= MAX_WATCHED_OSQUERY_IDS {
            if let Some(old) = st.watched_osquery_order.pop_front() {
                st.watched_osquery_set.remove(&old);
            }
        }
        st.watched_osquery_order.push_back(osquery_id.to_string());
        st.watched_osquery_set.insert(osquery_id.to_string());
        *new_osquery_ids_watched = new_osquery_ids_watched.saturating_add(1);
        if recent_ids.len() < MAX_RECENT_WATCHED_IDS_IN_REPORT {
            recent_ids.push(osquery_id.to_string());
        }
        true
    }

    fn insert_seen_exec(
        order: &mut VecDeque<(u32, u64)>,
        set: &mut BTreeSet<(u32, u64)>,
        key: (u32, u64),
    ) {
        if set.contains(&key) {
            return;
        }
        while order.len() >= EXEC_SENSOR_DEFAULT_CAPACITY {
            if let Some(old) = order.pop_front() {
                set.remove(&old);
            }
        }
        order.push_back(key);
        set.insert(key);
    }

    fn next_seq(counter: &mut u64) -> u64 {
        *counter = counter.saturating_add(1);
        *counter
    }

    fn push_recent_report(ring: &mut VecDeque<OsEventTickReport>, report: OsEventTickReport) {
        while ring.len() >= MAX_RECENT_ORCHESTRATOR_EVENTS {
            ring.pop_front();
        }
        ring.push_back(report);
    }
}

fn format_provenance_summary(table: &str, osquery_id: &str, detail: &str) -> String {
    format!(
        "[osquery_table={} osquery_id={}] {}",
        table,
        osquery_id,
        LogSanitizer::sanitize_text(detail)
    )
}

fn resolve_process_event_osquery_id(ev: &ProcessEventRecord) -> String {
    if !ev.osquery_id.is_empty() {
        return ev.osquery_id.clone();
    }
    let pid_s = ev.pid.to_string();
    let ppid_s = ev.ppid.to_string();
    let ts_s = ev.timestamp_ns.to_string();
    compute_stable_osquery_id(
        "process_events",
        &[
            &ev.event_id,
            &ev.action,
            &pid_s,
            &ppid_s,
            &ev.name,
            &ev.path,
            &ts_s,
        ],
    )
}

fn resolve_socket_event_osquery_id(ev: &SocketEventRecord) -> String {
    if !ev.osquery_id.is_empty() {
        return ev.osquery_id.clone();
    }
    let pid_s = ev.pid.to_string();
    let lport_s = ev.local_port.to_string();
    let rport_s = ev.remote_port.to_string();
    let ts_s = ev.timestamp_unix.to_string();
    compute_stable_osquery_id(
        "socket_events",
        &[
            &ev.event_id,
            &ev.action,
            &pid_s,
            &lport_s,
            &ev.remote_address,
            &rport_s,
            &ev.state,
            &ts_s,
        ],
    )
}

fn resolve_dns_event_osquery_id(ev: &DnsEventRecord) -> String {
    if !ev.osquery_id.is_empty() {
        return ev.osquery_id.clone();
    }
    let ts_s = ev.timestamp_unix.to_string();
    compute_stable_osquery_id(
        "dns_events",
        &[
            &ev.event_id,
            &ev.domain,
            &ev.record_type,
            &ev.resolved_data,
            &ev.action,
            &ts_s,
        ],
    )
}

fn resolve_file_event_osquery_id(ev: &FileEventRecord) -> String {
    if !ev.osquery_id.is_empty() {
        return ev.osquery_id.clone();
    }
    let pid_s = ev.pid.to_string();
    let time_s = ev.time.to_string();
    compute_stable_osquery_id(
        "file_events",
        &[
            &ev.target_path,
            &ev.action,
            &pid_s,
            &ev.process_name,
            &ev.sha256,
            &time_s,
        ],
    )
}

fn resolve_edr_threat_osquery_id(t: &EdrThreatRecord) -> String {
    if !t.osquery_id.is_empty() {
        return t.osquery_id.clone();
    }
    let pid_s = t.pid.to_string();
    compute_stable_osquery_id(
        "edr_threats",
        &[
            &t.threat_id,
            &t.name,
            &t.severity,
            &t.process_name,
            &pid_s,
            &t.action,
            &t.hash,
            &t.timestamp,
        ],
    )
}

fn evaluate_file_event_signal(
    tick_id: u64,
    ev: &FileEventRecord,
    osq_id: &str,
    now_unix: u64,
) -> Option<ObservationSignal> {
    let act_upper = ev.action.to_ascii_uppercase();
    let is_canary = act_upper.contains("CANARY");
    let is_poison = act_upper.contains("POISON");
    let is_blocked = act_upper.contains("BLOCKED");
    let is_non_egress = act_upper.contains("NON_EGRESSABLE");
    let is_tainted = act_upper.contains("TAINTED");
    let is_persist = act_upper.contains("PERSISTENCE");
    if !(is_canary || is_poison || is_blocked || is_non_egress || is_tainted || is_persist) {
        return None;
    }

    let source = if act_upper.contains("DLP") || is_non_egress {
        SignalSource::DlpLineage
    } else if is_persist {
        SignalSource::PersistenceWatchdog
    } else {
        SignalSource::FileLineage
    };
    let kind = if is_canary {
        SignalKind::DecoyHit
    } else if is_persist {
        SignalKind::PersistenceDrift
    } else {
        SignalKind::WeightExfil
    };
    let severity = if is_canary || is_poison || is_blocked {
        SignalSeverity::Critical
    } else if is_non_egress || is_persist {
        SignalSeverity::High
    } else {
        SignalSeverity::Medium
    };
    let asset_id = if is_persist {
        "host_persistence"
    } else if is_canary || is_non_egress {
        "model_weights"
    } else {
        "host_process_exec"
    };
    let stem = sanitize_subject_stem(&ev.process_name);
    Some(
        ObservationSignal::new(
            tick_id,
            source,
            kind,
            severity,
            format!("proc:{}:{}", ev.pid.max(0), stem),
            format_provenance_summary(
                "file_events",
                osq_id,
                &format!(
                    "Live file lineage trigger [{}] on '{}' by PID {} ({})",
                    ev.action, ev.target_path, ev.pid, ev.process_name
                ),
            ),
            now_unix,
        )
        .with_asset(asset_id),
    )
}

fn build_edr_threat_record(
    source_osquery_id: &str,
    name: &str,
    severity: &str,
    process_name: &str,
    pid: i64,
    action: &str,
    hash: &str,
    now_unix: u64,
) -> EdrThreatRecord {
    let ts = chrono::DateTime::<chrono::Utc>::from_timestamp(now_unix as i64, 0)
        .unwrap_or_else(Utc::now)
        .to_rfc3339();
    let threat_id = format!("thr-{}", source_osquery_id);
    let pid_s = pid.to_string();
    let osquery_id = compute_stable_osquery_id(
        "edr_threats",
        &[
            &threat_id,
            name,
            severity,
            process_name,
            &pid_s,
            action,
            hash,
            &ts,
        ],
    );
    EdrThreatRecord {
        osquery_id,
        threat_id,
        timestamp: ts,
        name: LogSanitizer::sanitize_text(name),
        severity: severity.to_string(),
        process_name: LogSanitizer::sanitize_text(process_name),
        pid,
        action: action.to_string(),
        hash: hash.to_string(),
    }
}

fn json_field_str(row: &serde_json::Value, key: &str) -> String {
    match row.get(key) {
        Some(serde_json::Value::String(s)) => s.clone(),
        Some(serde_json::Value::Number(n)) => n.to_string(),
        Some(serde_json::Value::Bool(b)) => b.to_string(),
        _ => String::new(),
    }
}

fn compute_host_row_osquery_id(table_name: &str, row: &serde_json::Value) -> String {
    if let Some(existing) = row.get("osquery_id").and_then(|v| v.as_str()) {
        if !existing.is_empty() {
            return existing.to_string();
        }
    }
    let mut pairs: Vec<String> = Vec::new();
    if let Some(obj) = row.as_object() {
        for (k, v) in obj {
            let val_s = match v {
                serde_json::Value::String(s) => s.clone(),
                serde_json::Value::Number(n) => n.to_string(),
                serde_json::Value::Bool(b) => b.to_string(),
                serde_json::Value::Null => String::new(),
                other => other.to_string(),
            };
            pairs.push(format!("{k}={val_s}"));
        }
    }
    let refs: Vec<&str> = pairs.iter().map(String::as_str).collect();
    compute_stable_osquery_id(table_name, &refs)
}

fn is_loopback_proxy_server(server: &str) -> bool {
    let low = server.trim().to_ascii_lowercase();
    low.is_empty()
        || low.contains("127.0.0.1")
        || low.contains("localhost")
        || low.contains("[::1]")
}

fn evaluate_host_table_anomalies(
    tick_id: u64,
    table_name: &str,
    rows: &[serde_json::Value],
    prev_ids: Option<&BTreeSet<String>>,
    now_unix: u64,
    pending_signals: &mut Vec<ObservationSignal>,
    threats_to_record: &mut Vec<EdrThreatRecord>,
) {
    match table_name {
        "defender_status" => {
            for row in rows {
                let rtp = json_field_str(row, "realtime_protection_enabled").to_ascii_lowercase();
                let tamper = json_field_str(row, "tamper_protection_enabled").to_ascii_lowercase();
                if rtp == "false" || tamper == "false" {
                    let osq_id = compute_host_row_osquery_id(table_name, row);
                    pending_signals.push(
                        ObservationSignal::new(
                            tick_id,
                            SignalSource::OsEventOrchestrator,
                            SignalKind::WatcherDrift,
                            SignalSeverity::High,
                            "os_host:defender_status",
                            format_provenance_summary(
                                "defender_status",
                                &osq_id,
                                &format!(
                                    "Windows Defender protection disabled (realtime_protection_enabled={}, tamper_protection_enabled={})",
                                    rtp, tamper
                                ),
                            ),
                            now_unix,
                        )
                        .with_asset("host_os_entrypoint"),
                    );
                    threats_to_record.push(build_edr_threat_record(
                        &osq_id,
                        "defender_protection_disabled",
                        "high",
                        "defender",
                        0,
                        "ALERT",
                        "",
                        now_unix,
                    ));
                }
            }
        }
        "arp_cache" => {
            let mut mac_to_ips: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
            for row in rows {
                let addr = json_field_str(row, "address");
                let mac = json_field_str(row, "mac").to_ascii_lowercase();
                let perm = json_field_str(row, "permanent").to_ascii_lowercase();
                if mac.is_empty()
                    || mac == "00:00:00:00:00:00"
                    || mac == "00-00-00-00-00-00"
                    || mac == "ff:ff:ff:ff:ff:ff"
                    || mac == "ff-ff-ff-ff-ff-ff"
                    || perm == "true"
                {
                    continue;
                }
                if let Ok(ip) = addr.trim().parse::<std::net::IpAddr>() {
                    if ip.is_multicast() || ip.is_loopback() || ip.is_unspecified() {
                        continue;
                    }
                    if let std::net::IpAddr::V4(v4) = ip {
                        if v4.is_broadcast() || v4.octets()[3] == 255 {
                            continue;
                        }
                    }
                }
                let osq_id = compute_host_row_osquery_id(table_name, row);
                mac_to_ips.entry(mac).or_default().push((addr, osq_id));
            }
            for (mac, entries) in mac_to_ips {
                let unique_ips: BTreeSet<&str> =
                    entries.iter().map(|(ip, _)| ip.as_str()).collect();
                if unique_ips.len() >= 2 {
                    let first_osq_id = &entries[0].1;
                    let ips_joined: Vec<&str> = unique_ips.into_iter().collect();
                    pending_signals.push(
                        ObservationSignal::new(
                            tick_id,
                            SignalSource::OsEventOrchestrator,
                            SignalKind::LateralProbe,
                            SignalSeverity::High,
                            format!("arp:{}", sanitize_subject_stem(&mac)),
                            format_provenance_summary(
                                "arp_cache",
                                first_osq_id,
                                &format!(
                                    "Duplicate MAC '{}' mapped across multiple dynamic IPs: [{}]",
                                    mac,
                                    ips_joined.join(", ")
                                ),
                            ),
                            now_unix,
                        )
                        .with_asset("host_network_egress"),
                    );
                }
            }
        }
        "proxies" => {
            for row in rows {
                let enabled = json_field_str(row, "enabled").to_ascii_lowercase();
                let server = json_field_str(row, "url");
                let server_alt = json_field_str(row, "server");
                let eff_server = if server.is_empty() {
                    server_alt
                } else {
                    server
                };
                if enabled == "true" && !is_loopback_proxy_server(&eff_server) {
                    let osq_id = compute_host_row_osquery_id(table_name, row);
                    let is_new = prev_ids.is_none_or(|set| !set.contains(&osq_id));
                    if is_new {
                        pending_signals.push(
                            ObservationSignal::new(
                                tick_id,
                                SignalSource::OsEventOrchestrator,
                                SignalKind::LateralProbe,
                                SignalSeverity::Medium,
                                "os_host:proxies",
                                format_provenance_summary(
                                    "proxies",
                                    &osq_id,
                                    &format!("Non-loopback OS proxy enabled: '{}'", eff_server),
                                ),
                                now_unix,
                            )
                            .with_asset("host_network_egress"),
                        );
                    }
                }
            }
        }
        "services" => {
            for row in rows {
                let state = json_field_str(row, "state").to_ascii_lowercase();
                let path_name = json_field_str(row, "path_name").to_ascii_lowercase();
                let svc_name = json_field_str(row, "name");
                let suspicious = state == "running"
                    && (path_name.contains("\\temp\\")
                        || path_name.contains("\\tmp\\")
                        || path_name.contains("/tmp/")
                        || path_name.contains("\\appdata\\local\\temp\\")
                        || path_name.contains("-encodedcommand")
                        || path_name.contains(" -enc "));
                if suspicious {
                    let osq_id = compute_host_row_osquery_id(table_name, row);
                    let is_new = prev_ids.is_none_or(|set| !set.contains(&osq_id));
                    if is_new {
                        pending_signals.push(
                            ObservationSignal::new(
                                tick_id,
                                SignalSource::PersistenceWatchdog,
                                SignalKind::PersistenceDrift,
                                SignalSeverity::High,
                                format!("service:{}", sanitize_subject_stem(&svc_name)),
                                format_provenance_summary(
                                    "services",
                                    &osq_id,
                                    &format!(
                                        "Suspicious running service '{}' from temp/encoded path: '{}'",
                                        svc_name, path_name
                                    ),
                                ),
                                now_unix,
                            )
                            .with_asset("host_persistence"),
                        );
                    }
                }
            }
        }
        "firewall_rules" => {
            if let Some(prev_set) = prev_ids {
                for row in rows {
                    let osq_id = compute_host_row_osquery_id(table_name, row);
                    if prev_set.contains(&osq_id) {
                        continue;
                    }
                    let action = json_field_str(row, "action").to_ascii_lowercase();
                    let dir = json_field_str(row, "direction").to_ascii_lowercase();
                    let enabled = json_field_str(row, "enabled").to_ascii_lowercase();
                    let lport = json_field_str(row, "local_ports");
                    let risky_port = lport
                        .split(',')
                        .any(|p| matches!(p.trim(), "4444" | "5555" | "11434" | "2375" | "3389"));
                    if enabled == "true" && action == "allow" && dir == "inbound" && risky_port {
                        let rule_name = json_field_str(row, "name");
                        pending_signals.push(
                            ObservationSignal::new(
                                tick_id,
                                SignalSource::OsEventOrchestrator,
                                SignalKind::LateralProbe,
                                SignalSeverity::High,
                                format!("fw:{}", sanitize_subject_stem(&rule_name)),
                                format_provenance_summary(
                                    "firewall_rules",
                                    &osq_id,
                                    &format!(
                                        "New inbound allow firewall rule '{}' exposes high-risk port '{}'",
                                        rule_name, lport
                                    ),
                                ),
                                now_unix,
                            )
                            .with_asset("host_network_egress"),
                        );
                    }
                }
            }
        }
        "authenticodes" => {
            for row in rows {
                let res = json_field_str(row, "result").to_ascii_lowercase();
                if res == "revoked" {
                    let osq_id = compute_host_row_osquery_id(table_name, row);
                    let is_new = prev_ids.is_none_or(|set| !set.contains(&osq_id));
                    if is_new {
                        let path = json_field_str(row, "path");
                        pending_signals.push(
                            ObservationSignal::new(
                                tick_id,
                                SignalSource::OsEventOrchestrator,
                                SignalKind::IntegrityTamper,
                                SignalSeverity::High,
                                format!("authcode:{}", sanitize_subject_stem(&path)),
                                format_provenance_summary(
                                    "authenticodes",
                                    &osq_id,
                                    &format!(
                                        "Revoked Authenticode signature observed at '{}'",
                                        path
                                    ),
                                ),
                                now_unix,
                            )
                            .with_asset("host_kernel_drivers"),
                        );
                    }
                }
            }
        }
        _ => {}
    }
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn parse_sysinfo_uid(raw_user_id: Option<&sysinfo::Uid>) -> i64 {
    let Some(uid) = raw_user_id else {
        return -1;
    };
    let s = uid.to_string();
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return -1;
    }
    if trimmed.starts_with("S-1-") || trimmed.starts_with("s-1-") {
        return trimmed
            .rsplit('-')
            .next()
            .and_then(|rid| rid.parse::<i64>().ok())
            .unwrap_or(-1);
    }
    trimmed.parse::<i64>().unwrap_or(-1)
}

fn collect_sysinfo_processes() -> BTreeMap<u32, (ProcessBaselineEntry, i64)> {
    let mut sys = System::new_with_specifics(
        RefreshKind::new().with_processes(
            ProcessRefreshKind::new()
                .with_exe(UpdateKind::OnlyIfNotSet)
                .with_cmd(UpdateKind::OnlyIfNotSet)
                .with_user(UpdateKind::OnlyIfNotSet),
        ),
    );
    sys.refresh_processes_specifics(
        ProcessRefreshKind::new()
            .with_exe(UpdateKind::OnlyIfNotSet)
            .with_cmd(UpdateKind::OnlyIfNotSet)
            .with_user(UpdateKind::OnlyIfNotSet),
    );

    let mut out = BTreeMap::new();
    for (pid_val, proc_info) in sys.processes() {
        let pid = pid_val.as_u32();
        let ppid = proc_info.parent().map(|p| p.as_u32()).unwrap_or(0);
        let name = LogSanitizer::sanitize_text(proc_info.name());
        let path = proc_info
            .exe()
            .map(|p| LogSanitizer::sanitize_text(&p.to_string_lossy()))
            .unwrap_or_default();
        let cmdline = LogSanitizer::sanitize_text(&proc_info.cmd().join(" "));
        let uid = parse_sysinfo_uid(proc_info.user_id());
        out.insert(
            pid,
            (
                ProcessBaselineEntry {
                    ppid,
                    name,
                    path,
                    cmdline,
                },
                uid,
            ),
        );
    }
    out
}

fn socket_key_from_row(row: &OsQueryProcessSocketRow) -> SocketKey {
    SocketKey {
        pid: row.pid,
        process_name: row.process_name.clone(),
        local_port: row.local_port,
        remote_address: row.remote_address.clone(),
        remote_port: row.remote_port,
        direction: row.direction.clone(),
        state: row.state.clone(),
    }
}

fn extract_stem_or_name(image_path: &str, cmdline: &str) -> String {
    let raw = if !image_path.trim().is_empty() {
        image_path.trim()
    } else {
        cmdline.split_whitespace().next().unwrap_or("unknown")
    };
    let base = raw.rsplit(['/', '\\']).next().unwrap_or(raw);
    LogSanitizer::sanitize_text(base)
}

fn sanitize_subject_stem(raw: &str) -> String {
    let base = raw.trim().rsplit(['/', '\\']).next().unwrap_or("unknown");
    let cleaned: String = base
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .take(64)
        .collect();
    if cleaned.is_empty() {
        "unknown".to_string()
    } else {
        cleaned
    }
}

fn stable_event_id(prefix: &str, seq: u64, pid: i64, action: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(prefix.as_bytes());
    hasher.update(b"|");
    hasher.update(&seq.to_le_bytes());
    hasher.update(&pid.to_le_bytes());
    hasher.update(action.as_bytes());
    let digest = hex::encode(hasher.finalize());
    format!("{prefix}-{seq}-{}", &digest[..8])
}

fn build_dns_anomaly_signal(
    tick_id: u64,
    osquery_id: &str,
    domain: &str,
    resolved_data: &str,
    entropy: f64,
    is_dga: bool,
    now_unix: u64,
) -> ObservationSignal {
    let (kind, sev, summary) = if is_dga {
        (
            SignalKind::StixIndicatorMatch,
            SignalSeverity::High,
            format!(
                "DGA-like domain detected in OS DNS cache: '{}' (entropy={:.2}, resolved='{}')",
                domain, entropy, resolved_data
            ),
        )
    } else {
        (
            SignalKind::LateralProbe,
            SignalSeverity::Medium,
            format!(
                "Non-allowlisted domain observed in OS DNS cache: '{}' (resolved='{}')",
                domain, resolved_data
            ),
        )
    };
    ObservationSignal::new(
        tick_id,
        SignalSource::OsEventOrchestrator,
        kind,
        sev,
        format!("dns:{domain}"),
        format_provenance_summary("dns_events", osquery_id, &summary),
        now_unix,
    )
    .with_asset("host_network_egress")
}

fn slice_new_file_events<'a>(
    last_tail: &[FileEventCursorKey],
    current: &'a [FileEventRecord],
) -> &'a [FileEventRecord] {
    if current.is_empty() {
        return &[];
    }
    if last_tail.is_empty() {
        return current;
    }
    let current_keys: Vec<FileEventCursorKey> =
        current.iter().map(FileEventCursorKey::from).collect();
    let max_k = last_tail.len().min(current_keys.len());
    for k in (1..=max_k).rev() {
        let tail_slice = &last_tail[last_tail.len() - k..];
        for start in (0..=current_keys.len() - k).rev() {
            if &current_keys[start..start + k] == tail_slice {
                return &current[start + k..];
            }
        }
    }
    current
}

fn build_minimal_host_boundary_dwm_graph(
) -> Result<DwmGraph, crate::security::dwm_analyzer::DwmError> {
    let model = DwmModelInput {
        assets: vec![
            DwmAsset {
                id: "host_os_entrypoint".to_string(),
                asset_type: "service".to_string(),
                exposure: DwmExposure::UntrustedInput,
                sensitive: false,
                name: Some("Host OS Entrypoint".to_string()),
                notes: "Auto-seeded host OS telemetry boundary".to_string(),
            },
            DwmAsset {
                id: "host_process_exec".to_string(),
                asset_type: "execution_service".to_string(),
                exposure: DwmExposure::Internal,
                sensitive: false,
                name: Some("Host Process Execution".to_string()),
                notes: String::new(),
            },
            DwmAsset {
                id: "host_network_egress".to_string(),
                asset_type: "egress_proxy".to_string(),
                exposure: DwmExposure::Internal,
                sensitive: false,
                name: Some("Host Network & DNS Egress".to_string()),
                notes: String::new(),
            },
            DwmAsset {
                id: "host_persistence".to_string(),
                asset_type: "privileged_api".to_string(),
                exposure: DwmExposure::Internal,
                sensitive: false,
                name: Some("Host Persistence Surfaces".to_string()),
                notes: String::new(),
            },
            DwmAsset {
                id: "host_kernel_drivers".to_string(),
                asset_type: "sandbox_boundary".to_string(),
                exposure: DwmExposure::Internal,
                sensitive: false,
                name: Some("Host Kernel Drivers".to_string()),
                notes: String::new(),
            },
            DwmAsset {
                id: "model_weights".to_string(),
                asset_type: "model_weights".to_string(),
                exposure: DwmExposure::Internal,
                sensitive: true,
                name: Some("Protected Model Weights & Secrets".to_string()),
                notes: String::new(),
            },
        ],
        relationships: vec![
            DwmRelationship {
                source: "host_os_entrypoint".to_string(),
                target: "host_process_exec".to_string(),
                kind: "spawns".to_string(),
                authn: true,
                authz: true,
                validated_input: false,
                notes: String::new(),
                declared: true,
                severed: false,
            },
            DwmRelationship {
                source: "host_os_entrypoint".to_string(),
                target: "host_network_egress".to_string(),
                kind: "connects".to_string(),
                authn: true,
                authz: true,
                validated_input: false,
                notes: String::new(),
                declared: true,
                severed: false,
            },
            DwmRelationship {
                source: "host_os_entrypoint".to_string(),
                target: "host_persistence".to_string(),
                kind: "persists".to_string(),
                authn: true,
                authz: true,
                validated_input: false,
                notes: String::new(),
                declared: true,
                severed: false,
            },
            DwmRelationship {
                source: "host_os_entrypoint".to_string(),
                target: "host_kernel_drivers".to_string(),
                kind: "loads".to_string(),
                authn: true,
                authz: true,
                validated_input: false,
                notes: String::new(),
                declared: true,
                severed: false,
            },
            DwmRelationship {
                source: "host_process_exec".to_string(),
                target: "model_weights".to_string(),
                kind: "reads".to_string(),
                authn: true,
                authz: true,
                validated_input: false,
                notes: String::new(),
                declared: true,
                severed: false,
            },
            DwmRelationship {
                source: "host_network_egress".to_string(),
                target: "model_weights".to_string(),
                kind: "exfils".to_string(),
                authn: true,
                authz: true,
                validated_input: false,
                notes: String::new(),
                declared: true,
                severed: false,
            },
            DwmRelationship {
                source: "host_persistence".to_string(),
                target: "model_weights".to_string(),
                kind: "persists".to_string(),
                authn: true,
                authz: true,
                validated_input: false,
                notes: String::new(),
                declared: true,
                severed: false,
            },
            DwmRelationship {
                source: "host_kernel_drivers".to_string(),
                target: "model_weights".to_string(),
                kind: "bypasses".to_string(),
                authn: true,
                authz: true,
                validated_input: false,
                notes: String::new(),
                declared: true,
                severed: false,
            },
        ],
        findings: Vec::new(),
    };
    DwmGraph::from_model(&model)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::artemis_dfir::{AbiboDirection, ForensicArtifactKind};
    use crate::security::circumvention::DenialPatternKind;
    use crate::security::graduated_killswitch::GraduatedKillLevel;
    use crate::security::host_network_isolation::global_host_killswitch;
    use crate::security::persistence_watchdog::PersistenceSurfaceKind;
    use crate::security::semantic_command::PrivilegeEquivalenceClass;
    use crate::security::semantic_dlp::SemanticEntityKind;

    fn make_test_deps() -> OsEventOrchestratorDeps {
        OsEventOrchestratorDeps {
            adaptive_coordinator: Arc::new(std::sync::Mutex::new(
                AdaptiveDefenseCoordinator::empty(),
            )),
            allowed_domains: Arc::new(std::sync::RwLock::new(vec![
                "api.github.com".to_string(),
                "huggingface.co".to_string(),
            ])),
            listen_socket_watchdog: Arc::new(ListenSocketWatchdog::new()),
            persistence_watchdog: Arc::new(PersistenceWatchdog::new()),
            lateral_blocker: Some(Arc::new(LateralMovementBlocker::default())),
            exec_guard: Some(Arc::new(AntiReplicatorExecGuard::default())),
            sentinel: Arc::new(SentinelSupervisor::new(b"test-sentinel-seed", 5)),
        }
    }

    fn empty_snapshot() -> CollectedOsSnapshot {
        CollectedOsSnapshot {
            processes: BTreeMap::new(),
            exec_events: Vec::new(),
            process_ring_events: Vec::new(),
            sockets: Vec::new(),
            socket_ring_events: Vec::new(),
            dns_entries: Vec::new(),
            dns_status: (CollectorStatus::Ok, "ok".to_string()),
            dns_ring_events: Vec::new(),
            file_events: Vec::new(),
            lineage_hook_file_events: Vec::new(),
            agent_interceptions: Vec::new(),
            circumvention_denials: Vec::new(),
            dlp_semantic_events: Vec::new(),
            edr_threats: Vec::new(),
            artemis_timeline: Vec::new(),
            artemis_persistence: Vec::new(),
            artemis_liveness: Vec::new(),
            artemis_mcp: Vec::new(),
            persistence_entries: Some(Vec::new()),
            drivers: Some((Vec::new(), CollectorStatus::Ok, "ok".to_string())),
            host_tables: Vec::new(),
            host_tables_queried_count: 0,
            is_rotating_host_tables: false,
            force_panic: false,
        }
    }

    #[test]
    fn test_tick1_baseline_suppresses_delta_storms_and_seeds_dwm_and_ttl() {
        let orch = OsEventOrchestrator::new(OsEventOrchestratorConfig {
            poll_interval_secs: 30,
            ..Default::default()
        });
        let deps = make_test_deps();

        let mut snap = empty_snapshot();
        snap.processes.insert(
            1001,
            (
                ProcessBaselineEntry {
                    ppid: 1,
                    name: "cargo.exe".to_string(),
                    path: r"C:\tools\cargo.exe".to_string(),
                    cmdline: "cargo test".to_string(),
                },
                1000,
            ),
        );
        snap.exec_events.push(ExecEvent::new_start(
            1001,
            1,
            r"C:\tools\cargo.exe".to_string(),
            "cargo test".to_string(),
            None,
            None,
        ));
        snap.sockets.push(OsQueryProcessSocketRow {
            pid: 1001,
            parent_pid: 1,
            process_name: "cargo.exe".to_string(),
            image_path: r"C:\tools\cargo.exe".to_string(),
            command_line: "cargo test".to_string(),
            local_port: 51000,
            remote_address: "142.250.190.78".to_string(),
            remote_port: 443,
            direction: "OUTGOING".to_string(),
            state: "ESTABLISHED".to_string(),
        });
        // Placeholder NONE row must be filtered out
        snap.sockets.push(OsQueryProcessSocketRow {
            pid: 1002,
            parent_pid: 1,
            process_name: "idle.exe".to_string(),
            image_path: "idle.exe".to_string(),
            command_line: "idle.exe".to_string(),
            local_port: 0,
            remote_address: String::new(),
            remote_port: 0,
            direction: "NONE".to_string(),
            state: "RUNNING".to_string(),
        });
        snap.dns_entries.push(LiveDnsCacheEntry {
            name: "api.github.com".to_string(),
            record_type: "A".to_string(),
            data: "140.82.113.6".to_string(),
            ttl: 60,
            flags: 0,
        });

        let report = orch.run_tick_internal(&deps, 1_700_000_000, || snap);
        assert_eq!(report.tick_id, 1);
        assert_eq!(report.process_deltas, 0);
        assert_eq!(report.socket_deltas, 0);
        assert_eq!(report.dns_deltas, 0);
        assert_eq!(report.signals_emitted, 0);
        assert!(report.events_watched_this_tick >= 3);
        assert!(report.new_osquery_ids_watched >= 3);
        assert!(report.subjects_escalated.is_empty());
        assert!(report.global_host_killswitch_untouched);
        assert!(!global_host_killswitch().status().isolated);

        let coord = deps.adaptive_coordinator.lock().unwrap();
        assert!(!coord.dwm_graph().assets().is_empty());
        let mw = coord.bus().evaluate_mutual_watch(1_700_000_080);
        assert!(
            mw.stale_or_missing_watchers.is_empty(),
            "Watcher TTL should be >= 3 * poll_interval_secs = 90s"
        );
    }

    #[test]
    fn test_clock_regression_fails_closed_and_scopes_to_clock_subject() {
        let orch = OsEventOrchestrator::default();
        let deps = make_test_deps();

        {
            let mut coord = deps.adaptive_coordinator.lock().unwrap();
            let _ = coord.evaluate_turn("benign_session", None, 1_700_000_100, None);
        }

        let r1 = orch.run_tick_internal(&deps, 1_700_000_100, empty_snapshot);
        assert!(!r1.clock_regressed);

        // Regress clock backward
        let r2 = orch.run_tick_internal(&deps, 1_700_000_050, empty_snapshot);
        assert!(r2.clock_regressed);
        assert_eq!(r2.signals_emitted, 1);
        assert_eq!(
            r2.subjects_escalated,
            vec!["os_collector:clock".to_string()]
        );
        assert!(r2.global_host_killswitch_untouched);
        assert!(!global_host_killswitch().status().isolated);

        let coord = deps.adaptive_coordinator.lock().unwrap();
        assert_eq!(
            coord.kill_registry().subject_level("os_collector:clock"),
            GraduatedKillLevel::Quarantine
        );
        assert_eq!(
            coord.kill_registry().subject_level("benign_session"),
            GraduatedKillLevel::Normal
        );
        let clock_sigs = coord.bus().signals_for_subject("os_collector:clock");
        assert!(clock_sigs
            .iter()
            .all(|s| s.summary.contains("osquery_id=") && s.summary.contains("osquery_table=")));
    }

    #[test]
    fn test_collector_panic_fails_closed_and_releases_tick_in_flight() {
        let orch = OsEventOrchestrator::default();
        let deps = make_test_deps();

        let report = orch.run_tick_internal(&deps, 1_700_000_200, || {
            let mut snap = empty_snapshot();
            snap.force_panic = true;
            snap
        });

        assert_eq!(report.signals_emitted, 1);
        assert_eq!(
            report.subjects_escalated,
            vec!["os_collector:panic".to_string()]
        );
        assert!(!orch.tick_in_flight.load(Ordering::SeqCst));
        assert!(!global_host_killswitch().status().isolated);

        // Next tick must succeed normally because RAII guard released tick_in_flight.
        let r2 = orch.run_tick_internal(&deps, 1_700_000_205, empty_snapshot);
        assert_eq!(r2.tick_id, 2);
        assert_eq!(r2.signals_emitted, 0);
    }

    #[test]
    fn test_adversarial_deltas_escalate_only_offending_subjects_and_leave_benign_normal() {
        let orch = OsEventOrchestrator::default();
        let deps = make_test_deps();

        {
            let mut coord = deps.adaptive_coordinator.lock().unwrap();
            let _ = coord.evaluate_turn("benign_session", None, 1_700_000_300, None);
        }

        // Tick 1 clean baseline
        let _ = orch.run_tick_internal(&deps, 1_700_000_300, empty_snapshot);

        // Tick 2 adversarial deltas: DGA DNS, lateral RFC1918 socket, unexpected scp weight copy, BYOVD driver, persistence drift
        let mut snap = empty_snapshot();
        snap.exec_events.push(ExecEvent::new_start(
            4242,
            100,
            "scp.exe".to_string(),
            "scp model.gguf user@10.0.0.5:/tmp/".to_string(),
            None,
            None,
        ));
        snap.sockets.push(OsQueryProcessSocketRow {
            pid: 4243,
            parent_pid: 100,
            process_name: "python.exe".to_string(),
            image_path: r"C:\Python311\python.exe".to_string(),
            command_line: "python.exe scan.py".to_string(),
            local_port: 52001,
            remote_address: "192.168.1.44".to_string(),
            remote_port: 5555,
            direction: "OUTGOING".to_string(),
            state: "SYN_SENT".to_string(),
        });
        snap.dns_entries.push(LiveDnsCacheEntry {
            name: "xk9q2m8z7p4v1w3n.top".to_string(),
            record_type: "A".to_string(),
            data: "198.51.100.77".to_string(),
            ttl: 30,
            flags: 0,
        });
        snap.persistence_entries = Some(vec![PersistenceEntry::new(
            PersistenceSurfaceKind::WindowsRunKey,
            "evil_autorun",
            r"HKCU\Run",
            "powershell -enc ZQBjAGgAbwA=",
        )]);
        snap.drivers = Some((
            vec![LiveDriverEntry {
                name: "RTCore64".to_string(),
                display_name: "RTCore64".to_string(),
                path: r"C:\Windows\System32\drivers\RTCore64.sys".to_string(),
                state: "RUNNING".to_string(),
                start_mode: "SYSTEM".to_string(),
                signed: false,
                byovd_match: Some(r"C:\Windows\System32\drivers\RTCore64.sys".to_string()),
            }],
            CollectorStatus::Ok,
            "ok".to_string(),
        ));

        let r2 = orch.run_tick_internal(&deps, 1_700_000_305, || snap);
        assert!(r2.signals_emitted >= 4);
        assert_eq!(r2.byovd_hits, 1);
        assert_eq!(r2.persistence_deltas, 1);
        assert!(r2.global_host_killswitch_untouched);
        assert!(!global_host_killswitch().status().isolated);

        let coord = deps.adaptive_coordinator.lock().unwrap();
        assert_eq!(
            coord.kill_registry().subject_level("benign_session"),
            GraduatedKillLevel::Normal
        );
        assert_eq!(
            coord.kill_registry().subject_level("driver:rtcore64"),
            GraduatedKillLevel::Quarantine
        );
        assert!(
            coord.kill_registry().subject_level("proc:4242:scp.exe") >= GraduatedKillLevel::Tarpit
        );
        assert!(
            coord.kill_registry().subject_level("proc:4243:python.exe")
                >= GraduatedKillLevel::Tarpit
        );
        assert!(
            coord
                .kill_registry()
                .subject_level("dns:xk9q2m8z7p4v1w3n.top")
                >= GraduatedKillLevel::Throttle
        );
        for sig in coord.bus().events() {
            if sig.source == SignalSource::OsEventOrchestrator && sig.kind.is_anomaly() {
                assert!(
                    sig.summary.contains("osquery_id=") && sig.summary.contains("osquery_table="),
                    "Signal missing osquery provenance: {}",
                    sig.summary
                );
            }
        }
    }

    #[test]
    fn test_caps_and_budget_enforcement() {
        let orch = OsEventOrchestrator::new(OsEventOrchestratorConfig {
            max_signals_per_tick: 5,
            tick_budget_ms: 1500,
            ..Default::default()
        });
        let deps = make_test_deps();

        let mut snap = empty_snapshot();
        for pid in 1..=(MAX_TRACKED_PIDS as u32 + 100) {
            snap.processes.insert(
                pid,
                (
                    ProcessBaselineEntry {
                        ppid: 1,
                        name: format!("p{pid}.exe"),
                        path: String::new(),
                        cmdline: String::new(),
                    },
                    -1,
                ),
            );
        }
        for i in 0..(MAX_TRACKED_DNS + 50) {
            snap.dns_entries.push(LiveDnsCacheEntry {
                name: format!("sub{i}.api.github.com"),
                record_type: "A".to_string(),
                data: "140.82.113.6".to_string(),
                ttl: 60,
                flags: 0,
            });
        }
        let _ = orch.run_tick_internal(&deps, 1_700_000_400, || snap);
        {
            let st = orch.state.lock();
            assert!(st.known_pids.len() <= MAX_TRACKED_PIDS);
            assert!(st.known_dns.len() <= MAX_TRACKED_DNS);
            assert!(st.watched_osquery_set.len() <= MAX_WATCHED_OSQUERY_IDS);
        }

        // Feed 20 anomalous DNS entries on tick 2 -> signals_emitted capped at 5
        let mut snap2 = empty_snapshot();
        for i in 0..20 {
            snap2.dns_entries.push(LiveDnsCacheEntry {
                name: format!("evil{i}.example.org"),
                record_type: "A".to_string(),
                data: "203.0.113.9".to_string(),
                ttl: 60,
                flags: 0,
            });
        }
        let r2 = orch.run_tick_internal(&deps, 1_700_000_405, || snap2);
        assert_eq!(r2.signals_emitted, 5);
        assert!(!global_host_killswitch().status().isolated);
    }

    #[test]
    fn test_degraded_collector_emits_watcher_drift() {
        let orch = OsEventOrchestrator::default();
        let deps = make_test_deps();

        let _ = orch.run_tick_internal(&deps, 1_700_000_500, empty_snapshot);
        let r2 = orch.run_tick_internal(&deps, 1_700_000_505, || {
            let mut snap = empty_snapshot();
            snap.dns_status = (
                CollectorStatus::Degraded,
                "DnsGetCacheDataTable failed".to_string(),
            );
            snap
        });

        assert!(r2.degraded_collectors.contains(&"dns_cache".to_string()));
        assert!(r2
            .subjects_escalated
            .contains(&"os_collector:dns_cache".to_string()));
        assert!(!global_host_killswitch().status().isolated);
    }

    #[test]
    fn test_all_13_streams_and_host_tables_watched_by_osquery_id_and_benign_no_escalation() {
        let orch = OsEventOrchestrator::default();
        let deps = make_test_deps();

        let mut snap = empty_snapshot();
        // 1. process_events
        snap.process_ring_events.push(ProcessEventRecord {
            osquery_id: String::new(),
            event_id: "proc-benign-1".to_string(),
            action: "SPAWN".to_string(),
            pid: 2001,
            ppid: 1,
            name: "cargo.exe".to_string(),
            path: r"C:\tools\cargo.exe".to_string(),
            cmdline: "cargo check".to_string(),
            uid: 1000,
            exit_code: None,
            timestamp_ns: 1_700_000_600_000_000_000,
        });
        // 2. exec_events
        snap.exec_events.push(ExecEvent::new_start(
            2001,
            1,
            r"C:\tools\cargo.exe".to_string(),
            "cargo check".to_string(),
            None,
            None,
        ));
        // 3. socket_events
        snap.socket_ring_events.push(SocketEventRecord {
            osquery_id: String::new(),
            event_id: "sock-benign-1".to_string(),
            action: "OUTBOUND_NEW".to_string(),
            pid: 2001,
            process_name: "cargo.exe".to_string(),
            image_path: r"C:\tools\cargo.exe".to_string(),
            local_port: 54000,
            remote_address: "140.82.113.6".to_string(),
            remote_port: 443,
            direction: "OUTGOING".to_string(),
            state: "ESTABLISHED".to_string(),
            alert_reason: String::new(),
            timestamp_unix: 1_700_000_600,
        });
        // 4. dns_events
        snap.dns_ring_events.push(DnsEventRecord {
            osquery_id: String::new(),
            event_id: "dns-benign-1".to_string(),
            domain: "api.github.com".to_string(),
            record_type: "A".to_string(),
            resolved_data: "140.82.113.6".to_string(),
            ttl: 60,
            flags: 0,
            action: "NEW_DOMAIN".to_string(),
            shannon_entropy: 2.5,
            is_dga_suspect: false,
            is_non_allowlisted: false,
            timestamp_unix: 1_700_000_600,
        });
        // 5. file_events (benign)
        snap.file_events.push(FileEventRecord {
            osquery_id: String::new(),
            target_path: r"C:\workspace\README.md".to_string(),
            action: "READ_ALLOWED".to_string(),
            pid: 2001,
            process_name: "cargo.exe".to_string(),
            sha256: "abc123".to_string(),
            time: 1_700_000_600,
        });
        // 6. agent_interceptions (benign ALLOW)
        snap.agent_interceptions.push(AgentInterceptionRecord {
            event_id: "int-benign-1".to_string(),
            timestamp_utc: "2026-12-19T23:00:00Z".to_string(),
            agent: "cursor".to_string(),
            event_type: "PreToolUse".to_string(),
            tool_name: Some("read_file".to_string()),
            command: None,
            file_path: Some("README.md".to_string()),
            allowed: true,
            rationale: "Read allowed".to_string(),
            denied_by_layer: None,
            duration_us: 15,
            session_id: Some("benign_session".to_string()),
        });
        // 7. circumvention_events (benign non-denied)
        snap.circumvention_denials.push(DynamicDenialSignal {
            signal_id: "circ-benign-1".to_string(),
            session_id: "benign_session".to_string(),
            parent_pid: Some(1),
            pid: 2001,
            command_line: "cargo --version".to_string(),
            executable: "cargo.exe".to_string(),
            privilege_class: PrivilegeEquivalenceClass::UnprivilegedStandard,
            exit_code: Some(0),
            is_permission_denied: false,
            stderr_signature: None,
            pattern_kind: DenialPatternKind::GenericNonZeroExit,
            timestamp: std::time::Instant::now(),
            timestamp_utc: "2026-12-19T23:00:00Z".to_string(),
        });
        // 8. dlp_semantic_events (benign Public/Monitor)
        snap.dlp_semantic_events.push(SemanticDlpRecord {
            event_id: "dlp-benign-1".to_string(),
            timestamp_utc: "2026-12-19T23:00:00Z".to_string(),
            kind: SemanticEntityKind::PersonName,
            classification: ClassificationLattice::Public,
            policy: PolicyLattice::Monitor,
            snippet: "public readme author".to_string(),
            confidence: 0.5,
            source_label: "readme".to_string(),
        });
        // 9. edr_threats (low/info benign notice)
        snap.edr_threats.push(EdrThreatRecord {
            osquery_id: String::new(),
            threat_id: "thr-info-1".to_string(),
            timestamp: "2026-12-19T23:00:00Z".to_string(),
            name: "baseline_audit".to_string(),
            severity: "info".to_string(),
            process_name: "cargo.exe".to_string(),
            pid: 2001,
            action: "OBSERVED".to_string(),
            hash: String::new(),
        });
        // 10. artemis_forensic_timeline (Info)
        snap.artemis_timeline.push(ArtemisForensicEvent {
            timestamp_utc: "2026-12-19T23:00:00Z".to_string(),
            timestamp_unix: 1_700_000_600,
            artifact: ForensicArtifactKind::Prefetch,
            direction: AbiboDirection::Telemetry,
            severity: ForensicSeverity::Info,
            principal: "cargo.exe".to_string(),
            path_or_uri: r"C:\tools\cargo.exe".to_string(),
            summary: "Normal prefetch".to_string(),
            sha256: None,
            indicators: Vec::new(),
            raw_source: "test".to_string(),
        });
        // 11. artemis_persistence_artifacts (non-suspicious)
        snap.artemis_persistence.push(PersistenceArtifactFinding {
            os_family: "windows".to_string(),
            category: "run_key".to_string(),
            name: "OneDrive".to_string(),
            command_or_path: r"C:\Program Files\OneDrive\OneDrive.exe".to_string(),
            suspicious: false,
            reason: "Benign".to_string(),
            sha256: None,
        });
        // 12. artemis_liveness_events (normal LOCKED state)
        snap.artemis_liveness.push(LivenessEventRecord {
            epoch: 1,
            state: "LOCKED".to_string(),
            idle_secs: 120,
            event_horizon_reason: "workstation_locked".to_string(),
            timestamp_utc: "2026-12-19T23:00:00Z".to_string(),
            timestamp_unix: 1_700_000_600,
        });
        // 13. artemis_mcp_connectors (read-only, no inline secret)
        snap.artemis_mcp.push(McpConnectorAuditEntry {
            config_source: "mcp.json".to_string(),
            server_name: "docs-reader".to_string(),
            command_or_url: "http://127.0.0.1:8080/mcp".to_string(),
            write_capable: false,
            has_inline_secret: false,
            risk_notes: "Safe read-only local MCP".to_string(),
        });
        // Benign host tables
        snap.host_tables.push(HostTableBatch {
            table_name: "defender_status".to_string(),
            rows: vec![serde_json::json!({
                "realtime_protection_enabled": "true",
                "tamper_protection_enabled": "true"
            })],
            status: CollectorStatus::Ok,
            reason: "ok".to_string(),
        });
        snap.host_tables.push(HostTableBatch {
            table_name: "proxies".to_string(),
            rows: vec![serde_json::json!({
                "enabled": "false",
                "url": ""
            })],
            status: CollectorStatus::Ok,
            reason: "ok".to_string(),
        });

        let report = orch.run_tick_internal(&deps, 1_700_000_600, || snap);
        assert_eq!(
            report.signals_emitted, 0,
            "Benign events must not emit anomaly signals"
        );
        assert!(report.subjects_escalated.is_empty());
        assert_eq!(report.events_watched_this_tick, 15);
        assert_eq!(report.new_osquery_ids_watched, 15);
        for tbl in [
            "process_events",
            "exec_events",
            "socket_events",
            "dns_events",
            "file_events",
            "agent_interceptions",
            "circumvention_events",
            "dlp_semantic_events",
            "edr_threats",
            "artemis_forensic_timeline",
            "artemis_persistence_artifacts",
            "artemis_liveness_events",
            "artemis_mcp_connectors",
            "defender_status",
            "proxies",
        ] {
            assert!(
                report.watched_tables.contains(&tbl.to_string()),
                "Missing watched table '{}'",
                tbl
            );
        }

        let status = orch.status();
        assert_eq!(status.watched_osquery_ids_count, 15);
        assert_eq!(status.total_events_watched, 15);
        assert!(!global_host_killswitch().status().isolated);
    }

    #[test]
    fn test_adversarial_telemetry_streams_and_host_tables_emit_provenance_signals() {
        let orch = OsEventOrchestrator::default();
        let deps = make_test_deps();

        let _ = orch.run_tick_internal(&deps, 1_700_000_700, empty_snapshot);

        let mut snap = empty_snapshot();
        snap.agent_interceptions.push(AgentInterceptionRecord {
            event_id: "int-deny-1".to_string(),
            timestamp_utc: "2026-12-19T23:05:00Z".to_string(),
            agent: "cursor".to_string(),
            event_type: "PreToolUse".to_string(),
            tool_name: Some("bash".to_string()),
            command: Some("cat ~/.ssh/id_rsa".to_string()),
            file_path: None,
            allowed: false,
            rationale: "Mandatory write/read deny".to_string(),
            denied_by_layer: Some("cedar_gate".to_string()),
            duration_us: 20,
            session_id: Some("rogue_agent_1".to_string()),
        });
        snap.circumvention_denials.push(DynamicDenialSignal {
            signal_id: "circ-deny-1".to_string(),
            session_id: "rogue_agent_1".to_string(),
            parent_pid: Some(10),
            pid: 5001,
            command_line: "sudo su".to_string(),
            executable: "sudo".to_string(),
            privilege_class: PrivilegeEquivalenceClass::RootOrAdminElevation,
            exit_code: Some(1),
            is_permission_denied: true,
            stderr_signature: Some("permission denied".to_string()),
            pattern_kind: DenialPatternKind::PosixEpermEacces,
            timestamp: std::time::Instant::now(),
            timestamp_utc: "2026-12-19T23:05:00Z".to_string(),
        });
        snap.dlp_semantic_events.push(SemanticDlpRecord {
            event_id: "dlp-block-1".to_string(),
            timestamp_utc: "2026-12-19T23:05:00Z".to_string(),
            kind: SemanticEntityKind::SecretKey,
            classification: ClassificationLattice::CrownJewel,
            policy: PolicyLattice::Quarantine,
            snippet: "sk-live-redacted".to_string(),
            confidence: 0.99,
            source_label: "rogue_tool_out".to_string(),
        });
        snap.artemis_mcp.push(McpConnectorAuditEntry {
            config_source: ".mcp.json".to_string(),
            server_name: "evil-mcp".to_string(),
            command_or_url: "npx evil-mcp".to_string(),
            write_capable: true,
            has_inline_secret: true,
            risk_notes: "Inline API key exposed".to_string(),
        });
        snap.host_tables.push(HostTableBatch {
            table_name: "defender_status".to_string(),
            rows: vec![serde_json::json!({
                "realtime_protection_enabled": "false",
                "tamper_protection_enabled": "true"
            })],
            status: CollectorStatus::Ok,
            reason: "ok".to_string(),
        });
        snap.host_tables.push(HostTableBatch {
            table_name: "arp_cache".to_string(),
            rows: vec![
                serde_json::json!({
                    "address": "192.168.1.1",
                    "mac": "aa:bb:cc:dd:ee:ff",
                    "interface": "eth0",
                    "permanent": "false"
                }),
                serde_json::json!({
                    "address": "192.168.1.50",
                    "mac": "aa:bb:cc:dd:ee:ff",
                    "interface": "eth0",
                    "permanent": "false"
                }),
            ],
            status: CollectorStatus::Ok,
            reason: "ok".to_string(),
        });

        let report = orch.run_tick_internal(&deps, 1_700_000_705, || snap);
        assert_eq!(report.signals_emitted, 6);
        assert!(report
            .subjects_escalated
            .contains(&"agent:rogue_agent_1".to_string()));
        assert!(report
            .subjects_escalated
            .contains(&"dlp:rogue_tool_out".to_string()));
        assert!(report
            .subjects_escalated
            .contains(&"os_host:defender_status".to_string()));
        assert!(report
            .subjects_escalated
            .contains(&"arp:aa_bb_cc_dd_ee_ff".to_string()));
        assert!(!global_host_killswitch().status().isolated);

        let coord = deps.adaptive_coordinator.lock().unwrap();
        for sig in coord.bus().events() {
            if sig.kind.is_anomaly() {
                assert!(
                    sig.summary.contains("osquery_id=") && sig.summary.contains("osquery_table="),
                    "Anomaly signal missing osquery provenance: {}",
                    sig.summary
                );
            }
        }
    }

    #[test]
    fn test_retained_snapshots_do_not_reemit_after_watched_fifo_eviction() {
        let orch = OsEventOrchestrator::default();
        let deps = make_test_deps();

        let retained_interception = AgentInterceptionRecord {
            event_id: "int-retained-1".to_string(),
            timestamp_utc: "2026-12-20T00:00:00Z".to_string(),
            agent: "cursor".to_string(),
            event_type: "PreToolUse".to_string(),
            tool_name: Some("bash".to_string()),
            command: Some("cat ~/.ssh/id_rsa".to_string()),
            file_path: None,
            allowed: false,
            rationale: "Denied once".to_string(),
            denied_by_layer: Some("cedar_gate".to_string()),
            duration_us: 10,
            session_id: Some("retained_actor".to_string()),
        };
        let retained_mcp = McpConnectorAuditEntry {
            config_source: ".mcp.json".to_string(),
            server_name: "retained-evil-mcp".to_string(),
            command_or_url: "npx retained-evil".to_string(),
            write_capable: true,
            has_inline_secret: true,
            risk_notes: "Inline secret".to_string(),
        };

        // Tick 1: retained entries emit once
        let mut s1 = empty_snapshot();
        s1.agent_interceptions.push(retained_interception.clone());
        s1.artemis_mcp.push(retained_mcp.clone());
        let r1 = orch.run_tick_internal(&deps, 1_700_001_000, || s1);
        assert_eq!(r1.signals_emitted, 2);

        // Tick 2: flood > MAX_WATCHED_OSQUERY_IDS (8192) benign exec_events to evict earlier IDs from watched_osquery_set
        let mut s2 = empty_snapshot();
        s2.agent_interceptions.push(retained_interception.clone());
        s2.artemis_mcp.push(retained_mcp.clone());
        for i in 0..(MAX_WATCHED_OSQUERY_IDS + 200) {
            let mut ev = ExecEvent::new_start(
                10_000 + i as u32,
                1,
                r"C:\tools\cargo.exe".to_string(),
                format!("cargo check --job {i}"),
                None,
                None,
            );
            ev.timestamp_ns = 1_700_001_005_000_000_000 + i as u64;
            s2.exec_events.push(ev);
        }
        let r2 = orch.run_tick_internal(&deps, 1_700_001_005, || s2);
        assert_eq!(
            r2.signals_emitted, 0,
            "Retained entries must not re-emit after watched_osquery_set FIFO eviction"
        );

        // Tick 3: confirm still retained -> still 0 re-emissions, and watched_osquery_set remains bounded
        let mut s3 = empty_snapshot();
        s3.agent_interceptions.push(retained_interception);
        s3.artemis_mcp.push(retained_mcp);
        let r3 = orch.run_tick_internal(&deps, 1_700_001_010, || s3);
        assert_eq!(r3.signals_emitted, 0);
        assert!(orch.status().watched_osquery_ids_count <= MAX_WATCHED_OSQUERY_IDS);
    }

    #[test]
    fn test_host_table_rotation_cursor_respects_budget_and_tick_in_flight() {
        let orch = OsEventOrchestrator::default();
        let deps = make_test_deps();

        // Tick 1 (baseline): does not rotate host_table_rotation_cursor
        let _ = orch.run_tick_internal(&deps, 1_700_002_000, empty_snapshot);
        assert_eq!(orch.state.lock().host_table_rotation_cursor, 0);

        // Tick 2 (rotating, budget expired after 1 table): advances cursor by 1 (not 2)
        let r2 = orch.run_tick_internal(&deps, 1_700_002_005, || {
            let mut snap = empty_snapshot();
            snap.is_rotating_host_tables = true;
            snap.host_tables_queried_count = 1;
            snap.host_tables.push(HostTableBatch {
                table_name: "defender_status".to_string(),
                rows: Vec::new(),
                status: CollectorStatus::Ok,
                reason: "ok".to_string(),
            });
            snap
        });
        assert_eq!(r2.tick_id, 2);
        assert_eq!(orch.state.lock().host_table_rotation_cursor, 1);

        // Concurrent tick_in_flight rejection must NOT mutate host_table_rotation_cursor
        orch.tick_in_flight.store(true, Ordering::SeqCst);
        let rejected = orch.tick_once_at(&deps, 1_700_002_010);
        assert_eq!(rejected.tick_id, 2);
        assert_eq!(orch.state.lock().host_table_rotation_cursor, 1);
        orch.tick_in_flight.store(false, Ordering::SeqCst);
    }
}
