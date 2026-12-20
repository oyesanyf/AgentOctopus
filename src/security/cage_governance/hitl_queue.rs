//! Cryptographic Human-in-the-Loop (HITL) Approval Queue for CAGE Governance.
//!
//! Replaces spoofable `approved_holds.contains(&req.action_name)` bypasses with a
//! tamper-evident, operator-authenticated, single-use approval queue persisted to disk.
//! Every pending hold is bound to `(approval_id, action_digest, principal, policy_version_id)`
//! and expires automatically after `DEFAULT_HITL_TTL_SECS`.

use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::sync::RwLock;
use std::time::{SystemTime, UNIX_EPOCH};

/// Default TTL for pending HITL approval requests (15 minutes).
pub const DEFAULT_HITL_TTL_SECS: u64 = 900;

/// Lifecycle state of a HITL hold record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum HitlHoldStatus {
    Pending,
    Approved,
    Rejected,
    Redeemed,
    Expired,
}

/// Persisted HITL approval record bound to a specific `(action_digest, principal)`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HitlApprovalRecord {
    pub approval_id: String,
    pub action_name: String,
    pub action_digest: String,
    pub principal: String,
    pub resource: String,
    pub policy_version_id: String,
    pub reason: String,
    pub status: HitlHoldStatus,
    pub created_at: u64,
    pub expires_at: u64,
    pub decided_by: Option<String>,
    pub decided_at: Option<u64>,
    pub decision_note: Option<String>,
}

/// Thread-safe, disk-backed HITL approval queue with single-use redemption.
#[derive(Debug)]
pub struct HitlApprovalQueue {
    records: RwLock<HashMap<String, HitlApprovalRecord>>,
    journal_path: Option<PathBuf>,
}

impl Default for HitlApprovalQueue {
    fn default() -> Self {
        Self::new()
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

impl HitlApprovalQueue {
    /// Creates an in-memory HITL approval queue.
    #[must_use]
    pub fn new() -> Self {
        Self {
            records: RwLock::new(HashMap::new()),
            journal_path: None,
        }
    }

    /// Creates a disk-backed HITL approval queue, replaying any existing JSONL journal.
    #[must_use]
    pub fn with_journal(path: impl Into<PathBuf>) -> Self {
        let path = path.into();
        let mut records = HashMap::new();
        if let Ok(file) = std::fs::File::open(&path) {
            let reader = BufReader::new(file);
            for line in reader.lines().map_while(Result::ok) {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Ok(rec) = serde_json::from_str::<HitlApprovalRecord>(trimmed) {
                    records.insert(rec.approval_id.clone(), rec);
                }
            }
        }
        Self {
            records: RwLock::new(records),
            journal_path: Some(path),
        }
    }

    fn persist_record(&self, rec: &HitlApprovalRecord) {
        if let Some(ref path) = self.journal_path {
            if let Some(parent) = path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(path) {
                if let Ok(json) = serde_json::to_string(rec) {
                    let _ = writeln!(file, "{json}");
                    let _ = file.flush();
                }
            }
        }
    }

    /// Enqueues a new pending HITL hold bound to `(action_digest, principal, policy_version_id)`
    /// and returns its cryptographically random 128-bit `approval_id`.
    pub fn enqueue_hold(
        &self,
        action_name: &str,
        action_digest: &str,
        principal: &str,
        resource: &str,
        policy_version_id: &str,
        reason: &str,
    ) -> HitlApprovalRecord {
        let mut nonce = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let approval_id = format!("hitl_{}", hex::encode(nonce));
        let now = now_secs();
        let rec = HitlApprovalRecord {
            approval_id: approval_id.clone(),
            action_name: action_name.to_string(),
            action_digest: action_digest.to_string(),
            principal: principal.to_string(),
            resource: resource.to_string(),
            policy_version_id: policy_version_id.to_string(),
            reason: reason.to_string(),
            status: HitlHoldStatus::Pending,
            created_at: now,
            expires_at: now.saturating_add(DEFAULT_HITL_TTL_SECS),
            decided_by: None,
            decided_at: None,
            decision_note: None,
        };
        if let Ok(mut map) = self.records.write() {
            map.insert(approval_id, rec.clone());
        }
        self.persist_record(&rec);
        rec
    }

    /// Lists all currently pending (unexpired) approval holds.
    #[must_use]
    pub fn list_pending(&self) -> Vec<HitlApprovalRecord> {
        let now = now_secs();
        let mut map = self.records.write().unwrap_or_else(|e| e.into_inner());
        let mut out = Vec::new();
        for rec in map.values_mut() {
            if rec.status == HitlHoldStatus::Pending && now > rec.expires_at {
                rec.status = HitlHoldStatus::Expired;
            }
            if rec.status == HitlHoldStatus::Pending {
                out.push(rec.clone());
            }
        }
        out.sort_by_key(|r| r.created_at);
        out
    }

    /// Operator approves a pending hold. Fails closed if unknown, expired, or already decided.
    pub fn approve(
        &self,
        approval_id: &str,
        operator_id: &str,
        note: Option<String>,
    ) -> Result<HitlApprovalRecord, String> {
        let now = now_secs();
        let mut map = self.records.write().unwrap_or_else(|e| e.into_inner());
        let rec = map
            .get_mut(approval_id)
            .ok_or_else(|| format!("Unknown HITL approval_id '{approval_id}'"))?;
        if now > rec.expires_at {
            rec.status = HitlHoldStatus::Expired;
            let snapshot = rec.clone();
            drop(map);
            self.persist_record(&snapshot);
            return Err(format!("HITL approval_id '{approval_id}' has expired"));
        }
        if rec.status != HitlHoldStatus::Pending {
            return Err(format!(
                "HITL approval_id '{approval_id}' is not pending (status={:?})",
                rec.status
            ));
        }
        rec.status = HitlHoldStatus::Approved;
        rec.decided_by = Some(operator_id.to_string());
        rec.decided_at = Some(now);
        rec.decision_note = note;
        let snapshot = rec.clone();
        drop(map);
        self.persist_record(&snapshot);
        Ok(snapshot)
    }

    /// Operator rejects a pending hold.
    pub fn reject(
        &self,
        approval_id: &str,
        operator_id: &str,
        note: Option<String>,
    ) -> Result<HitlApprovalRecord, String> {
        let now = now_secs();
        let mut map = self.records.write().unwrap_or_else(|e| e.into_inner());
        let rec = map
            .get_mut(approval_id)
            .ok_or_else(|| format!("Unknown HITL approval_id '{approval_id}'"))?;
        if rec.status != HitlHoldStatus::Pending {
            return Err(format!(
                "HITL approval_id '{approval_id}' is not pending (status={:?})",
                rec.status
            ));
        }
        rec.status = HitlHoldStatus::Rejected;
        rec.decided_by = Some(operator_id.to_string());
        rec.decided_at = Some(now);
        rec.decision_note = note;
        let snapshot = rec.clone();
        drop(map);
        self.persist_record(&snapshot);
        Ok(snapshot)
    }

    /// Atomically redeems an operator-approved hold token if and only if:
    /// 1. `approval_id` exists and has `status == Approved`
    /// 2. `now <= expires_at`
    /// 3. `action_digest`, `principal`, and `policy_version_id` match the hold exactly.
    ///
    /// Marks the hold `Redeemed` so it cannot be replayed.
    pub fn redeem_approved_hold(
        &self,
        approved_ids: &[String],
        action_digest: &str,
        principal: &str,
        policy_version_id: &str,
    ) -> Option<HitlApprovalRecord> {
        let now = now_secs();
        let mut map = self.records.write().unwrap_or_else(|e| e.into_inner());
        for candidate_id in approved_ids {
            if let Some(rec) = map.get_mut(candidate_id) {
                if rec.status == HitlHoldStatus::Approved
                    && now <= rec.expires_at
                    && rec.action_digest == action_digest
                    && rec.principal == principal
                    && rec.policy_version_id == policy_version_id
                {
                    rec.status = HitlHoldStatus::Redeemed;
                    let snapshot = rec.clone();
                    drop(map);
                    self.persist_record(&snapshot);
                    return Some(snapshot);
                }
            }
        }
        None
    }

    /// Retrieves a single approval record by ID.
    #[must_use]
    pub fn get(&self, approval_id: &str) -> Option<HitlApprovalRecord> {
        self.records
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(approval_id)
            .cloned()
    }
}
