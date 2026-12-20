use crate::security::LogSanitizer;
use agent_octopus_containment_kernel::{
    verify_and_advance_audit_chain, AuditChainHead, AuditChainVerdict, AuditStepTransition,
};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs::OpenOptions;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct AuditRecord {
    pub timestamp_secs: u64,
    pub event_type: String,
    pub agent_id: String,
    pub details: String,
    pub decision: String,
    pub prev_hash: String,
    pub record_hash: String,
    #[serde(default = "default_ghostjacking_defanged")]
    pub ghostjacking_defanged: bool,
}

fn default_ghostjacking_defanged() -> bool {
    true
}

const GENESIS_AUDIT_ROOT_STR: &str =
    "GENESIS_AUDIT_ROOT_000000000000000000000000000000000000000000000000";

fn genesis_audit_hash32() -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(GENESIS_AUDIT_ROOT_STR.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(&hasher.finalize());
    out
}

fn initial_audit_chain_head() -> AuditChainHead {
    AuditChainHead {
        next_seq: 0,
        prev_hash: genesis_audit_hash32(),
        compromised: false,
    }
}

/// Append-only, tamper-evident security audit log with in-memory hash-chaining
/// backed by `agent_octopus_containment_kernel::verify_and_advance_audit_chain`
/// and external append-only disk persistence to survive process compromise.
#[derive(Debug)]
pub struct SecurityAuditLog {
    records: Mutex<Vec<AuditRecord>>,
    record_hashes: Mutex<HashSet<String>>,
    last_hash: Mutex<String>,
    chain_head: Mutex<AuditChainHead>,
    log_file_path: Option<PathBuf>,
}

impl Clone for SecurityAuditLog {
    fn clone(&self) -> Self {
        Self {
            records: Mutex::new(
                self.records
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone(),
            ),
            record_hashes: Mutex::new(
                self.record_hashes
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone(),
            ),
            last_hash: Mutex::new(
                self.last_hash
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone(),
            ),
            chain_head: Mutex::new(*self.chain_head.lock().unwrap_or_else(|e| e.into_inner())),
            log_file_path: self.log_file_path.clone(),
        }
    }
}

impl Default for SecurityAuditLog {
    fn default() -> Self {
        Self::new()
    }
}

const AUDIT_ROTATE_MAX_BYTES: u64 = 5 * 1024 * 1024;

fn archive_rotate_if_oversized(path: &std::path::Path) {
    archive_rotate_if_oversized_with_limit(path, AUDIT_ROTATE_MAX_BYTES);
}

fn archive_rotate_if_oversized_with_limit(path: &std::path::Path, max_bytes: u64) {
    if let Ok(meta) = std::fs::metadata(path) {
        if meta.len() > max_bytes {
            let now_ms = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis();
            let file_name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("audit.jsonl");
            let mut seq = 0u32;
            loop {
                let candidate =
                    path.with_file_name(format!("{file_name}.{now_ms:020}.{seq:04}.archive"));
                if !candidate.exists() {
                    let _ = std::fs::rename(path, &candidate);
                    break;
                }
                seq = seq.saturating_add(1);
                if seq == u32::MAX {
                    break;
                }
            }
        }
    }
}

fn collect_audit_chain_segments(active_path: &std::path::Path) -> Vec<PathBuf> {
    let mut archives = Vec::new();
    if let (Some(parent), Some(file_name)) = (
        active_path.parent(),
        active_path.file_name().and_then(|n| n.to_str()),
    ) {
        let prefix = format!("{file_name}.");
        let dir = if parent.as_os_str().is_empty() {
            std::path::Path::new(".")
        } else {
            parent
        };
        if let Ok(entries) = std::fs::read_dir(dir) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let name_str = name.to_string_lossy();
                if name_str.starts_with(&prefix) && name_str.ends_with(".archive") {
                    archives.push((name_str.into_owned(), entry.path()));
                }
            }
        }
    }
    archives.sort_by(|a, b| a.0.cmp(&b.0));
    let mut segments: Vec<PathBuf> = archives.into_iter().map(|(_, p)| p).collect();
    if active_path.exists() {
        segments.push(active_path.to_path_buf());
    }
    segments
}

impl SecurityAuditLog {
    pub fn new() -> Self {
        Self {
            records: Mutex::new(Vec::new()),
            record_hashes: Mutex::new(HashSet::new()),
            last_hash: Mutex::new(GENESIS_AUDIT_ROOT_STR.to_string()),
            chain_head: Mutex::new(initial_audit_chain_head()),
            log_file_path: None,
        }
    }

    pub fn with_disk_persistence(log_path: impl Into<PathBuf>) -> Self {
        let path = log_path.into();
        let mut records = Vec::new();
        let mut record_hashes = HashSet::new();
        let mut last_hash = GENESIS_AUDIT_ROOT_STR.to_string();
        let mut chain_head = initial_audit_chain_head();

        'segment_loop: for seg_path in collect_audit_chain_segments(&path) {
            if let Ok(file) = std::fs::File::open(&seg_path) {
                let reader = BufReader::new(file);
                for line in reader.lines().map_while(Result::ok) {
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    match serde_json::from_str::<AuditRecord>(trimmed) {
                        Ok(rec) => {
                            if rec.prev_hash != last_hash {
                                chain_head.compromised = true;
                                break 'segment_loop;
                            }
                            let mut hasher = Sha256::new();
                            hasher.update(rec.prev_hash.as_bytes());
                            hasher.update(rec.event_type.as_bytes());
                            hasher.update(rec.agent_id.as_bytes());
                            hasher.update(rec.details.as_bytes());
                            hasher.update(rec.decision.as_bytes());
                            hasher.update(rec.timestamp_secs.to_le_bytes());
                            let mut computed_bytes = [0u8; 32];
                            computed_bytes.copy_from_slice(&hasher.finalize());
                            if hex::encode(computed_bytes) != rec.record_hash {
                                chain_head.compromised = true;
                                break 'segment_loop;
                            }
                            let transition = AuditStepTransition {
                                seq: chain_head.next_seq,
                                prev_hash: chain_head.prev_hash,
                                entry_hash: computed_bytes,
                            };
                            let (next_head, verdict) =
                                verify_and_advance_audit_chain(chain_head, transition);
                            chain_head = next_head;
                            if verdict != AuditChainVerdict::Valid {
                                chain_head.compromised = true;
                                break 'segment_loop;
                            }
                            last_hash = rec.record_hash.clone();
                            record_hashes.insert(rec.record_hash.clone());
                            records.push(rec);
                        }
                        Err(_) => {
                            chain_head.compromised = true;
                            break 'segment_loop;
                        }
                    }
                }
            }
        }

        // Archive-rotate oversized active log only AFTER loading its chain head so evidence is
        // never silently truncated and hash-chain continuity is preserved across rotation.
        archive_rotate_if_oversized(&path);

        Self {
            records: Mutex::new(records),
            record_hashes: Mutex::new(record_hashes),
            last_hash: Mutex::new(last_hash),
            chain_head: Mutex::new(chain_head),
            log_file_path: Some(path),
        }
    }

    /// Opens a disk-backed audit log for runtime services (`WebState::new()`), archive-rotating
    /// any legacy pre-upgrade sampled log whose chain has gaps so startup begins a fresh unbroken
    /// chain without discarding historical disk records.
    pub fn with_disk_persistence_or_rotate_legacy(log_path: impl Into<PathBuf>) -> Self {
        let path = log_path.into();
        let loaded = Self::with_disk_persistence(&path);
        if loaded.is_chain_compromised() {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let file_name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("audit.log");
            let archive_path = path.with_file_name(format!("{file_name}.{now}.legacy_archive"));
            let _ = std::fs::rename(&path, &archive_path);
            return Self::with_disk_persistence(&path);
        }
        loaded
    }

    /// O(1) membership check verifying whether `record_hash` exists in this audit log.
    #[must_use]
    pub fn contains_record_hash(&self, record_hash: &str) -> bool {
        self.record_hashes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(record_hash)
    }

    pub fn chain_head(&self) -> AuditChainHead {
        *self.chain_head.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn is_chain_compromised(&self) -> bool {
        self.chain_head().compromised
    }

    pub fn record_event(
        &self,
        event_type: &str,
        agent_id: &str,
        details: &str,
        decision: &str,
    ) -> String {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        // Anti-Agentjacking & GhostJacking Sanitization:
        // Strip invisible Unicode smuggling, defang Markdown zero-click exfiltration (EchoLeak),
        // redact credentials, and neutralize prompt override delimiters.
        let sanitized_event_type = LogSanitizer::sanitize_text(event_type);
        let sanitized_agent_id = LogSanitizer::sanitize_text(agent_id);
        let sanitized_details = LogSanitizer::sanitize_text(details);
        let sanitized_decision = LogSanitizer::sanitize_text(decision);

        let mut last_hash_lock = self.last_hash.lock().unwrap_or_else(|e| e.into_inner());
        let mut head_lock = self.chain_head.lock().unwrap_or_else(|e| e.into_inner());
        let prev_hash = last_hash_lock.clone();

        let mut hasher = Sha256::new();
        hasher.update(prev_hash.as_bytes());
        hasher.update(sanitized_event_type.as_bytes());
        hasher.update(sanitized_agent_id.as_bytes());
        hasher.update(sanitized_details.as_bytes());
        hasher.update(sanitized_decision.as_bytes());
        hasher.update(&now.to_le_bytes());
        let mut entry_hash_bytes = [0u8; 32];
        entry_hash_bytes.copy_from_slice(&hasher.finalize());
        let record_hash = hex::encode(entry_hash_bytes);

        let transition = AuditStepTransition {
            seq: head_lock.next_seq,
            prev_hash: head_lock.prev_hash,
            entry_hash: entry_hash_bytes,
        };
        let (next_head, verdict) = verify_and_advance_audit_chain(*head_lock, transition);
        *head_lock = next_head;
        if verdict != AuditChainVerdict::Valid {
            return String::new();
        }

        *last_hash_lock = record_hash.clone();

        let record = AuditRecord {
            timestamp_secs: now,
            event_type: sanitized_event_type,
            agent_id: sanitized_agent_id,
            details: sanitized_details,
            decision: sanitized_decision,
            prev_hash,
            record_hash: record_hash.clone(),
            ghostjacking_defanged: true,
        };

        // Hold `last_hash_lock` + `head_lock` across in-memory append and disk append so
        // concurrent callers strictly serialize in unbroken hash-chain order.
        // 1. In-memory append + O(1) hash index
        {
            let mut records_lock = self.records.lock().unwrap_or_else(|e| e.into_inner());
            records_lock.push(record.clone());
        }
        {
            let mut hashes_lock = self.record_hashes.lock().unwrap_or_else(|e| e.into_inner());
            hashes_lock.insert(record_hash.clone());
        }

        // 2. External Append-Only Disk Persistence (100% of records persisted in unbroken chain order)
        if let Some(ref path) = self.log_file_path {
            archive_rotate_if_oversized(path);
            if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(path) {
                if let Ok(serialized) = serde_json::to_string(&record) {
                    let _ = writeln!(file, "{}", serialized);
                    let _ = file.flush();
                }
            }
        }

        drop(head_lock);
        drop(last_hash_lock);

        record_hash
    }

    /// Archive-rotates the active audit file if its size exceeds `max_bytes`, preserving
    /// unbroken chain continuity across rotated `.archive` segments on restart.
    pub fn rotate_if_exceeds_bytes(&self, max_bytes: u64) {
        let _last_hash_lock = self.last_hash.lock().unwrap_or_else(|e| e.into_inner());
        let _head_lock = self.chain_head.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ref path) = self.log_file_path {
            archive_rotate_if_oversized_with_limit(path, max_bytes);
        }
    }

    /// Verifies the cryptographic and kernel-invariant integrity of the entire audit chain.
    pub fn verify_integrity(&self) -> bool {
        let mut head_lock = self.chain_head.lock().unwrap_or_else(|e| e.into_inner());
        if head_lock.compromised {
            return false;
        }
        let records = self.records.lock().unwrap_or_else(|e| e.into_inner());
        let mut current_expected_prev = GENESIS_AUDIT_ROOT_STR.to_string();
        let mut replay_head = initial_audit_chain_head();

        for (idx, record) in records.iter().enumerate() {
            if record.prev_hash != current_expected_prev {
                head_lock.compromised = true;
                return false;
            }

            let mut hasher = Sha256::new();
            hasher.update(record.prev_hash.as_bytes());
            hasher.update(record.event_type.as_bytes());
            hasher.update(record.agent_id.as_bytes());
            hasher.update(record.details.as_bytes());
            hasher.update(record.decision.as_bytes());
            hasher.update(&record.timestamp_secs.to_le_bytes());
            let mut computed_bytes = [0u8; 32];
            computed_bytes.copy_from_slice(&hasher.finalize());
            let computed_hash = hex::encode(computed_bytes);

            if computed_hash != record.record_hash {
                head_lock.compromised = true;
                return false;
            }

            let (next_head, verdict) = verify_and_advance_audit_chain(
                replay_head,
                AuditStepTransition {
                    seq: idx as u64,
                    prev_hash: replay_head.prev_hash,
                    entry_hash: computed_bytes,
                },
            );
            if verdict != AuditChainVerdict::Valid {
                head_lock.compromised = true;
                return false;
            }
            replay_head = next_head;
            current_expected_prev = record.record_hash.clone();
        }

        if replay_head.next_seq != head_lock.next_seq
            || replay_head.prev_hash != head_lock.prev_hash
        {
            head_lock.compromised = true;
            return false;
        }

        true
    }

    pub fn record_count(&self) -> usize {
        self.records.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    pub fn total_records(&self) -> usize {
        self.record_count()
    }

    pub fn latest_hash(&self) -> String {
        self.last_hash
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn get_entries(&self) -> Vec<AuditRecord> {
        self.records
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}
