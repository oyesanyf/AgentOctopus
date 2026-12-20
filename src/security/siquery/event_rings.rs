//! Bounded Event Ring Buffers, Collector Health Status & Lineage Hooks for Siquery.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::{Arc, LazyLock};
use std::time::{SystemTime, UNIX_EPOCH};

use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::security::dlp_lineage::DlpLineageEngine;
use crate::security::file_lineage::FileLineageTracker;
use crate::security::persistence_watchdog::{PersistenceDriftKind, PersistenceWatchdog};

pub const MAX_LIVE_FILE_EVENTS: usize = 1024;
pub const MAX_LIVE_DNS_EVENTS: usize = 1024;
pub const MAX_LIVE_PROCESS_EVENTS: usize = 2048;
pub const MAX_LIVE_SOCKET_EVENTS: usize = 2048;
pub const MAX_LIVE_EDR_THREATS: usize = 1024;

/// Computes a deterministic, index-independent `osquery_id` (`osq_<table_name>_<16_hex_sha256>`)
/// from canonical event fields.
#[must_use]
pub fn compute_stable_osquery_id(table_name: &str, canonical_fields: &[&str]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"osq-v1|");
    hasher.update(table_name.as_bytes());
    for field in canonical_fields {
        hasher.update(b"\0");
        hasher.update(field.as_bytes());
    }
    let hex_digest = hex::encode(hasher.finalize());
    format!("osq_{}_{}", table_name, &hex_digest[..16])
}

pub(crate) fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// ============================================================================
// Collector Health & Degraded Status Contract
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CollectorStatus {
    Ok,
    Degraded,
    Unprivileged,
    UnsupportedOs,
}

impl CollectorStatus {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Degraded => "degraded",
            Self::Unprivileged => "unprivileged",
            Self::UnsupportedOs => "unsupported_os",
        }
    }

    #[must_use]
    pub fn is_degraded_or_unprivileged(self) -> bool {
        matches!(self, Self::Degraded | Self::Unprivileged)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CollectorStatusRecord {
    pub table_name: String,
    pub status: CollectorStatus,
    pub row_count: usize,
    pub reason: String,
    pub last_collected_unix: u64,
}

pub static SIQUERY_COLLECTOR_STATUS: LazyLock<RwLock<BTreeMap<String, CollectorStatusRecord>>> =
    LazyLock::new(|| RwLock::new(BTreeMap::new()));

pub fn update_collector_status(
    table_name: &str,
    status: CollectorStatus,
    row_count: usize,
    reason: impl Into<String>,
) {
    let rec = CollectorStatusRecord {
        table_name: table_name.to_string(),
        status,
        row_count,
        reason: reason.into(),
        last_collected_unix: unix_now_secs(),
    };
    SIQUERY_COLLECTOR_STATUS
        .write()
        .insert(table_name.to_string(), rec);
}

#[must_use]
pub fn snapshot_collector_statuses() -> Vec<CollectorStatusRecord> {
    SIQUERY_COLLECTOR_STATUS.read().values().cloned().collect()
}

// ============================================================================
// 1. LIVE_FILE_EVENTS (cap = 1024) + Lineage Hooks
// ============================================================================

/// A single live file event record queryable via the `file_events` table.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileEventRecord {
    #[serde(default)]
    pub osquery_id: String,
    pub target_path: String,
    pub action: String,
    pub pid: i64,
    pub process_name: String,
    pub sha256: String,
    pub time: i64,
}

/// Global in-memory ring buffer (1024 entries) for live file events.
pub static LIVE_FILE_EVENTS: LazyLock<RwLock<VecDeque<FileEventRecord>>> =
    LazyLock::new(|| RwLock::new(VecDeque::with_capacity(MAX_LIVE_FILE_EVENTS)));

/// Records a live file event into the global in-memory buffer with strict FIFO eviction.
pub fn record_live_file_event(mut event: FileEventRecord) {
    if event.osquery_id.is_empty() {
        let pid_s = event.pid.to_string();
        let time_s = event.time.to_string();
        event.osquery_id = compute_stable_osquery_id(
            "file_events",
            &[
                &event.target_path,
                &event.action,
                &pid_s,
                &event.process_name,
                &event.sha256,
                &time_s,
            ],
        );
    }
    let mut q = LIVE_FILE_EVENTS.write();
    while q.len() >= MAX_LIVE_FILE_EVENTS {
        q.pop_front();
    }
    q.push_back(event);
}

/// Returns up to `limit` most recent live file events (newest first if limit < len, or chronological).
#[must_use]
pub fn snapshot_live_file_events(limit: usize) -> Vec<FileEventRecord> {
    if limit == 0 {
        return Vec::new();
    }
    let q = LIVE_FILE_EVENTS.read();
    let skip = q.len().saturating_sub(limit);
    q.iter().skip(skip).cloned().collect()
}

pub type LineageOpenFilesHook = Box<dyn Fn() -> Vec<(i64, i64, String)> + Send + Sync>;
pub type LineageFileEventsHook = Box<dyn Fn() -> Vec<FileEventRecord> + Send + Sync>;

pub static LINEAGE_OPEN_FILES_HOOK: RwLock<Option<LineageOpenFilesHook>> = RwLock::new(None);
pub static LINEAGE_FILE_EVENTS_HOOK: RwLock<Option<LineageFileEventsHook>> = RwLock::new(None);

/// Registers a callback providing active open file descriptors from DLP lineage tracking.
pub fn register_lineage_open_files_hook<F>(hook: F)
where
    F: Fn() -> Vec<(i64, i64, String)> + Send + Sync + 'static,
{
    *LINEAGE_OPEN_FILES_HOOK.write() = Some(Box::new(hook));
}

/// Registers a callback providing active file events from DLP lineage tracking.
pub fn register_lineage_file_events_hook<F>(hook: F)
where
    F: Fn() -> Vec<FileEventRecord> + Send + Sync + 'static,
{
    *LINEAGE_FILE_EVENTS_HOOK.write() = Some(Box::new(hook));
}

/// Wires default lineage & persistence hooks backed by `FileLineageTracker`,
/// `DlpLineageEngine`, and `PersistenceWatchdog` into Siquery's `open_files` and `file_events`.
pub fn wire_default_lineage_hooks(
    file_lineage: Arc<FileLineageTracker>,
    dlp_lineage: Arc<DlpLineageEngine>,
    persistence_watchdog: Arc<PersistenceWatchdog>,
) {
    let fl_open = Arc::clone(&file_lineage);
    let dlp_open = Arc::clone(&dlp_lineage);
    register_lineage_open_files_hook(move || {
        let host_pid = std::process::id() as i64;
        let mut out = Vec::new();
        for (path, kind) in fl_open.snapshot_non_egressable_paths() {
            out.push((
                host_pid,
                0i64,
                format!("non-egressable:{}:{}", kind.as_str(), path),
            ));
        }
        for (art_key, baggage) in dlp_open.snapshot_artifact_keys() {
            out.push((
                host_pid,
                0i64,
                format!(
                    "dlp-artifact:{} [{}]",
                    art_key,
                    baggage.classification.as_str()
                ),
            ));
        }
        out
    });

    let fl_events = Arc::clone(&file_lineage);
    let pw_events = Arc::clone(&persistence_watchdog);
    register_lineage_file_events_hook(move || {
        let host_pid = std::process::id() as i64;
        let mut out = Vec::new();
        for rec in fl_events.snapshot_records() {
            let action = if rec.is_canary_trap {
                "LINEAGE_CANARY"
            } else if rec.is_tainted_external {
                "LINEAGE_TAINTED"
            } else {
                "LINEAGE_TRACKED"
            };
            let pid_s = host_pid.to_string();
            let time_s = rec.timestamp_secs.to_string();
            let osquery_id = compute_stable_osquery_id(
                "file_events",
                &[
                    &rec.normalized_path,
                    action,
                    &pid_s,
                    &rec.ingested_by_agent,
                    &rec.sha256_digest,
                    &time_s,
                ],
            );
            out.push(FileEventRecord {
                osquery_id,
                target_path: rec.normalized_path,
                action: action.to_string(),
                pid: host_pid,
                process_name: rec.ingested_by_agent,
                sha256: rec.sha256_digest,
                time: rec.timestamp_secs as i64,
            });
        }
        for alert in pw_events.snapshot().recent_alerts {
            let action = match alert.drift_kind {
                PersistenceDriftKind::Added => "PERSISTENCE_ADDED",
                PersistenceDriftKind::Modified => "PERSISTENCE_MODIFIED",
                PersistenceDriftKind::SuspiciousBaseline => "PERSISTENCE_SUSPICIOUS_BASELINE",
            };
            let target_path = if alert.location.is_empty() {
                alert.name
            } else {
                format!("{}::{}", alert.location, alert.name)
            };
            let pid_s = host_pid.to_string();
            let time_s = alert.detected_at_unix.to_string();
            let osquery_id = compute_stable_osquery_id(
                "file_events",
                &[
                    &target_path,
                    action,
                    &pid_s,
                    "persistence_watchdog",
                    &alert.current_sha256,
                    &time_s,
                ],
            );
            out.push(FileEventRecord {
                osquery_id,
                target_path,
                action: action.to_string(),
                pid: host_pid,
                process_name: "persistence_watchdog".to_string(),
                sha256: alert.current_sha256,
                time: alert.detected_at_unix as i64,
            });
        }
        out
    });
}

// ============================================================================
// 2. LIVE_DNS_EVENTS (cap = 1024) + DGA / Egress Helpers
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsEventRecord {
    #[serde(default)]
    pub osquery_id: String,
    pub event_id: String,
    pub domain: String,
    pub record_type: String,
    pub resolved_data: String,
    pub ttl: i64,
    pub flags: i64,
    pub action: String,
    pub shannon_entropy: f64,
    pub is_dga_suspect: bool,
    pub is_non_allowlisted: bool,
    pub timestamp_unix: i64,
}

pub static LIVE_DNS_EVENTS: LazyLock<RwLock<VecDeque<DnsEventRecord>>> =
    LazyLock::new(|| RwLock::new(VecDeque::with_capacity(MAX_LIVE_DNS_EVENTS)));

pub fn record_live_dns_event(mut event: DnsEventRecord) {
    if event.osquery_id.is_empty() {
        let ts_s = event.timestamp_unix.to_string();
        event.osquery_id = compute_stable_osquery_id(
            "dns_events",
            &[
                &event.event_id,
                &event.domain,
                &event.record_type,
                &event.resolved_data,
                &event.action,
                &ts_s,
            ],
        );
    }
    let mut q = LIVE_DNS_EVENTS.write();
    while q.len() >= MAX_LIVE_DNS_EVENTS {
        q.pop_front();
    }
    q.push_back(event);
}

#[must_use]
pub fn snapshot_live_dns_events(limit: usize) -> Vec<DnsEventRecord> {
    if limit == 0 {
        return Vec::new();
    }
    let q = LIVE_DNS_EVENTS.read();
    let skip = q.len().saturating_sub(limit);
    q.iter().skip(skip).cloned().collect()
}

/// Computes Shannon entropy (bits/char, clamped finite to `0.0..=8.0`) over the longest
/// non-TLD label of `domain`.
#[must_use]
pub fn compute_domain_entropy(domain: &str) -> f64 {
    let clean = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if clean.is_empty() {
        return 0.0;
    }
    let labels: Vec<&str> = clean.split('.').filter(|l| !l.is_empty()).collect();
    if labels.is_empty() {
        return 0.0;
    }
    let candidates = if labels.len() >= 2 {
        &labels[..labels.len() - 1]
    } else {
        &labels[..]
    };
    let target = candidates
        .iter()
        .copied()
        .max_by_key(|l| l.len())
        .unwrap_or("");
    if target.is_empty() {
        return 0.0;
    }
    let mut counts: HashMap<u8, usize> = HashMap::new();
    let bytes = target.as_bytes();
    for &b in bytes {
        *counts.entry(b).or_insert(0) += 1;
    }
    let total = bytes.len() as f64;
    let mut entropy = 0.0f64;
    for &cnt in counts.values() {
        let p = (cnt as f64) / total;
        if p > 0.0 {
            entropy -= p * p.log2();
        }
    }
    if entropy.is_finite() {
        entropy.clamp(0.0, 8.0)
    } else {
        0.0
    }
}

/// Flags potential DGA domains: longest non-TLD label `>= 12` chars and entropy `>= 3.80`,
/// excluding localhost, `.local`, and `.arpa`.
#[must_use]
pub fn is_dga_domain(domain: &str) -> bool {
    let clean = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if clean.is_empty()
        || clean == "localhost"
        || clean.ends_with(".localhost")
        || clean.ends_with(".local")
        || clean.ends_with(".arpa")
    {
        return false;
    }
    let labels: Vec<&str> = clean.split('.').filter(|l| !l.is_empty()).collect();
    let candidates = if labels.len() >= 2 {
        &labels[..labels.len() - 1]
    } else {
        &labels[..]
    };
    let max_len = candidates.iter().map(|l| l.len()).max().unwrap_or(0);
    max_len >= 12 && compute_domain_entropy(&clean) >= 3.80
}

/// Checks whether `domain` is outside `allowlist` (ignoring `.local`, `.arpa`, `localhost`, `*.lan`).
#[must_use]
pub fn is_domain_non_allowlisted(domain: &str, allowlist: &[String]) -> bool {
    let clean = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if clean.is_empty()
        || clean == "localhost"
        || clean.ends_with(".localhost")
        || clean.ends_with(".local")
        || clean.ends_with(".arpa")
        || clean.ends_with(".lan")
    {
        return false;
    }
    // Ignore literal IPv4/IPv6 strings
    if clean.parse::<std::net::IpAddr>().is_ok() {
        return false;
    }
    !allowlist.iter().any(|entry| {
        let pat = entry
            .trim()
            .trim_start_matches("*.")
            .trim_end_matches('.')
            .to_ascii_lowercase();
        !pat.is_empty() && (clean == pat || clean.ends_with(&format!(".{pat}")))
    })
}

// ============================================================================
// 3. LIVE_PROCESS_EVENTS (cap = 2048)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessEventRecord {
    #[serde(default)]
    pub osquery_id: String,
    pub event_id: String,
    pub action: String,
    pub pid: i64,
    pub ppid: i64,
    pub name: String,
    pub path: String,
    pub cmdline: String,
    pub uid: i64,
    pub exit_code: Option<i64>,
    pub timestamp_ns: i64,
}

pub static LIVE_PROCESS_EVENTS: LazyLock<RwLock<VecDeque<ProcessEventRecord>>> =
    LazyLock::new(|| RwLock::new(VecDeque::with_capacity(MAX_LIVE_PROCESS_EVENTS)));

pub fn record_live_process_event(mut event: ProcessEventRecord) {
    if event.osquery_id.is_empty() {
        let pid_s = event.pid.to_string();
        let ppid_s = event.ppid.to_string();
        let ts_s = event.timestamp_ns.to_string();
        event.osquery_id = compute_stable_osquery_id(
            "process_events",
            &[
                &event.event_id,
                &event.action,
                &pid_s,
                &ppid_s,
                &event.name,
                &event.path,
                &ts_s,
            ],
        );
    }
    let mut q = LIVE_PROCESS_EVENTS.write();
    while q.len() >= MAX_LIVE_PROCESS_EVENTS {
        q.pop_front();
    }
    q.push_back(event);
}

#[must_use]
pub fn snapshot_live_process_events(limit: usize) -> Vec<ProcessEventRecord> {
    if limit == 0 {
        return Vec::new();
    }
    let q = LIVE_PROCESS_EVENTS.read();
    let skip = q.len().saturating_sub(limit);
    q.iter().skip(skip).cloned().collect()
}

// ============================================================================
// 4. LIVE_SOCKET_EVENTS (cap = 2048)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SocketEventRecord {
    #[serde(default)]
    pub osquery_id: String,
    pub event_id: String,
    pub action: String,
    pub pid: i64,
    pub process_name: String,
    pub image_path: String,
    pub local_port: i64,
    pub remote_address: String,
    pub remote_port: i64,
    pub direction: String,
    pub state: String,
    pub alert_reason: String,
    pub timestamp_unix: i64,
}

pub static LIVE_SOCKET_EVENTS: LazyLock<RwLock<VecDeque<SocketEventRecord>>> =
    LazyLock::new(|| RwLock::new(VecDeque::with_capacity(MAX_LIVE_SOCKET_EVENTS)));

pub fn record_live_socket_event(mut event: SocketEventRecord) {
    if event.osquery_id.is_empty() {
        let pid_s = event.pid.to_string();
        let lport_s = event.local_port.to_string();
        let rport_s = event.remote_port.to_string();
        let ts_s = event.timestamp_unix.to_string();
        event.osquery_id = compute_stable_osquery_id(
            "socket_events",
            &[
                &event.event_id,
                &event.action,
                &pid_s,
                &lport_s,
                &event.remote_address,
                &rport_s,
                &event.state,
                &ts_s,
            ],
        );
    }
    let mut q = LIVE_SOCKET_EVENTS.write();
    while q.len() >= MAX_LIVE_SOCKET_EVENTS {
        q.pop_front();
    }
    q.push_back(event);
}

#[must_use]
pub fn snapshot_live_socket_events(limit: usize) -> Vec<SocketEventRecord> {
    if limit == 0 {
        return Vec::new();
    }
    let q = LIVE_SOCKET_EVENTS.read();
    let skip = q.len().saturating_sub(limit);
    q.iter().skip(skip).cloned().collect()
}

// ============================================================================
// 5. LIVE_EDR_THREATS (cap = 1024)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EdrThreatRecord {
    #[serde(default)]
    pub osquery_id: String,
    pub threat_id: String,
    pub timestamp: String,
    pub name: String,
    pub severity: String,
    pub process_name: String,
    pub pid: i64,
    pub action: String,
    pub hash: String,
}

pub static LIVE_EDR_THREATS: LazyLock<RwLock<VecDeque<EdrThreatRecord>>> =
    LazyLock::new(|| RwLock::new(VecDeque::with_capacity(MAX_LIVE_EDR_THREATS)));

pub fn record_live_edr_threat(mut event: EdrThreatRecord) {
    if event.osquery_id.is_empty() {
        let pid_s = event.pid.to_string();
        event.osquery_id = compute_stable_osquery_id(
            "edr_threats",
            &[
                &event.threat_id,
                &event.name,
                &event.severity,
                &event.process_name,
                &pid_s,
                &event.action,
                &event.hash,
                &event.timestamp,
            ],
        );
    }
    let mut q = LIVE_EDR_THREATS.write();
    while q.len() >= MAX_LIVE_EDR_THREATS {
        q.pop_front();
    }
    q.push_back(event);
}

#[must_use]
pub fn snapshot_live_edr_threats(limit: usize) -> Vec<EdrThreatRecord> {
    if limit == 0 {
        return Vec::new();
    }
    let q = LIVE_EDR_THREATS.read();
    let skip = q.len().saturating_sub(limit);
    q.iter().skip(skip).cloned().collect()
}

// ============================================================================
// 6. Elevated Windows Guard Service ETW Event Ingestion (Deduplicated)
// ============================================================================

const MAX_SEEN_ETW_KEYS: usize = 2048;

static SEEN_ETW_KEYS: LazyLock<RwLock<(VecDeque<String>, std::collections::BTreeSet<String>)>> =
    LazyLock::new(|| {
        RwLock::new((
            VecDeque::with_capacity(MAX_SEEN_ETW_KEYS),
            std::collections::BTreeSet::new(),
        ))
    });

/// Routes a real-time ETW event received from `octopus-guard-svc` into the appropriate
/// Siquery live event ring buffer (`LIVE_PROCESS_EVENTS`, `LIVE_FILE_EVENTS`,
/// `LIVE_SOCKET_EVENTS`, or `LIVE_DNS_EVENTS`) with bounded deduplication.
/// Returns `true` if the event was newly ingested, `false` if already seen.
pub fn record_guard_etw_event(pid: u32, kind: &str, detail: &str, timestamp_unix: u64) -> bool {
    let dedup_key = compute_stable_osquery_id(
        "etw",
        &[&pid.to_string(), kind, detail, &timestamp_unix.to_string()],
    );
    {
        let mut seen = SEEN_ETW_KEYS.write();
        if seen.1.contains(&dedup_key) {
            return false;
        }
        while seen.0.len() >= MAX_SEEN_ETW_KEYS {
            if let Some(oldest) = seen.0.pop_front() {
                seen.1.remove(&oldest);
            }
        }
        seen.0.push_back(dedup_key.clone());
        seen.1.insert(dedup_key.clone());
    }

    let kind_low = kind.trim().to_ascii_lowercase();
    let ts_ns = (timestamp_unix as i64).saturating_mul(1_000_000_000);
    if matches!(kind_low.as_str(), "etw_file" | "file") || kind_low.contains("file") {
        record_live_file_event(FileEventRecord {
            osquery_id: String::new(),
            target_path: detail.to_string(),
            action: format!("ETW_{}", kind_low.to_ascii_uppercase()),
            pid: pid as i64,
            process_name: "etw_guard_svc".to_string(),
            sha256: String::new(),
            time: timestamp_unix as i64,
        });
    } else if matches!(kind_low.as_str(), "etw_dns" | "dns") || kind_low.contains("dns") {
        let domain = detail.trim().to_string();
        let entropy = compute_domain_entropy(&domain);
        let dga = is_dga_domain(&domain);
        record_live_dns_event(DnsEventRecord {
            osquery_id: String::new(),
            event_id: dedup_key,
            domain,
            record_type: "ETW".to_string(),
            resolved_data: String::new(),
            ttl: 0,
            flags: 0,
            action: if dga {
                "ETW_DGA_SUSPECT".to_string()
            } else {
                "ETW_DNS_QUERY".to_string()
            },
            shannon_entropy: entropy,
            is_dga_suspect: dga,
            is_non_allowlisted: false,
            timestamp_unix: timestamp_unix as i64,
        });
    } else if matches!(kind_low.as_str(), "etw_network" | "etw_socket")
        || kind_low.contains("socket")
        || kind_low.contains("net")
    {
        record_live_socket_event(SocketEventRecord {
            osquery_id: String::new(),
            event_id: dedup_key,
            action: format!("ETW_{}", kind_low.to_ascii_uppercase()),
            pid: pid as i64,
            process_name: "etw_guard_svc".to_string(),
            image_path: String::new(),
            local_port: 0,
            remote_address: detail.to_string(),
            remote_port: 0,
            direction: "OUTGOING".to_string(),
            state: "ETW_EVENT".to_string(),
            alert_reason: String::new(),
            timestamp_unix: timestamp_unix as i64,
        });
    } else {
        record_live_process_event(ProcessEventRecord {
            osquery_id: String::new(),
            event_id: dedup_key,
            action: format!("ETW_{}", kind_low.to_ascii_uppercase()),
            pid: pid as i64,
            ppid: 0,
            name: "etw_guard_svc".to_string(),
            path: String::new(),
            cmdline: detail.to_string(),
            uid: -1,
            exit_code: None,
            timestamp_ns: ts_ns,
        });
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn etw_file_routes_into_live_file_events_not_process_events() {
        let before_proc = snapshot_live_process_events(MAX_LIVE_PROCESS_EVENTS).len();
        let unique_detail = format!("provider=etw_file path=/tmp/ao_etw_{}", unix_now_secs());
        assert!(record_guard_etw_event(
            4242,
            "etw_file",
            &unique_detail,
            1_700_000_042
        ));
        let files = snapshot_live_file_events(MAX_LIVE_FILE_EVENTS);
        assert!(
            files
                .iter()
                .any(|f| f.pid == 4242 && f.target_path == unique_detail),
            "etw_file event must route into LIVE_FILE_EVENTS"
        );
        let after_proc = snapshot_live_process_events(MAX_LIVE_PROCESS_EVENTS).len();
        assert_eq!(
            after_proc, before_proc,
            "etw_file event must not be pushed into LIVE_PROCESS_EVENTS"
        );
    }
}
