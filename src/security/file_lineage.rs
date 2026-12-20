//! Bounded Input-File Lineage & Canary Trap Tracker (`SEC-LIN-01`)
//!
//! Adapted from `D:\harfile\OshoosiClaw\crates\osoosi-agent-anomaly\src\file_lineage.rs`:
//! - Tracks up to `MAX_LINEAGE_RECORDS` (16,384) file ingestion events with FIFO eviction.
//! - Enforces **Hard Repository & Developer Toolchain Immunity** (`is_path_immune`) checked
//!   *before* `poisoned_digests` so project source files (`Cargo.toml`, `src/`, `crates/`,
//!   `scripts/`, `tests/`) and standard developer toolchains (`git.exe`, `cargo.exe`, `rustc.exe`,
//!   `py312.exe`, `node.exe`) can NEVER be falsely poisoned or deadlocked.
//! - Detects canary trap touches and indirect prompt-injection poison propagation across files.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::RwLock;
use std::time::{SystemTime, UNIX_EPOCH};

pub const MAX_LINEAGE_RECORDS: usize = 16_384;

/// Default maximum outbound upload size (10 MiB) permitted for untrusted/agent processes
/// before triggering the Model-Weight & Exfiltration Guard.
pub const DEFAULT_MAX_AGENT_UPLOAD_BYTES: u64 = 10 * 1024 * 1024;

/// Category of non-egressable crown-jewel artifact protected from outbound upload or untrusted child reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NonEgressableArtifactKind {
    ModelWeights,
    AgentPromptOrHarness,
    SshOrCloudKey,
}

impl NonEgressableArtifactKind {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ModelWeights => "model_weights",
            Self::AgentPromptOrHarness => "agent_prompt_or_harness",
            Self::SshOrCloudKey => "ssh_or_cloud_key",
        }
    }
}

/// Verdict returned when checking an outbound upload or child-process read against non-egressable tags.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NonEgressableVerdict {
    pub allowed: bool,
    pub path: String,
    pub artifact_kind: Option<NonEgressableArtifactKind>,
    pub blocked_by_size_limit: bool,
    pub blocked_untrusted_child_read: bool,
    pub matched_by_digest: bool,
    pub reason: String,
}

/// Classifies whether `path` refers to non-egressable model weights (`*.gguf`, `*.safetensors`,
/// `*.onnx`, `*.pt`, `*.bin`, etc.), agent prompts/harnesses, or SSH/cloud credentials.
#[must_use]
pub fn classify_non_egressable_artifact(path: &str) -> Option<NonEgressableArtifactKind> {
    let norm = crate::security::sensitive_paths::normalize_path_for_inspection(path);
    if norm.is_empty() {
        return None;
    }
    let filename = norm.rsplit('/').next().unwrap_or(&norm);

    // 1. Model weights & serialized neural checkpoints
    let weight_exts = [
        ".gguf",
        ".safetensors",
        ".onnx",
        ".pt",
        ".pth",
        ".bin",
        ".ckpt",
        ".ggml",
        ".mlmodel",
        ".tflite",
        ".h5",
    ];
    if weight_exts.iter().any(|ext| filename.ends_with(ext)) {
        return Some(NonEgressableArtifactKind::ModelWeights);
    }

    // 2. SSH & cloud credentials / private keys
    if crate::security::sensitive_paths::is_sensitive_credential_store(path)
        || norm.contains("/.ssh/")
        || norm.starts_with(".ssh/")
        || filename == "authorized_keys"
        || filename == "authorized_keys2"
        || filename.starts_with("id_rsa")
        || filename.starts_with("id_ed25519")
        || filename.starts_with("id_ecdsa")
        || filename.starts_with("id_dsa")
        || filename.ends_with(".pem")
        || filename.ends_with(".key")
        || filename.ends_with(".p12")
        || filename.ends_with(".pfx")
        || filename == ".env"
        || filename.starts_with(".env.")
        || norm.contains("/.aws/")
        || norm.contains("/.azure/")
        || norm.contains("/.kube/")
        || norm.contains("application_default_credentials.json")
    {
        return Some(NonEgressableArtifactKind::SshOrCloudKey);
    }

    // 3. Agent prompts, system instructions, and harness definitions
    let prompt_names = [
        "agents.md",
        "claude.md",
        "skill.md",
        "memory.md",
        ".cursorrules",
        ".windsurfrules",
        "copilot-instructions.md",
        "system_prompt.txt",
        "system_prompt.md",
        "agent_prompt.txt",
        "agent_prompt.md",
    ];
    if prompt_names.contains(&filename)
        || filename.starts_with("system_prompt")
        || filename.starts_with("agent_prompt")
        || filename.starts_with("agent_harness")
        || norm.contains("/prompts/")
    {
        return Some(NonEgressableArtifactKind::AgentPromptOrHarness);
    }

    None
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileLineageRecord {
    pub normalized_path: String,
    pub sha256_digest: String,
    pub ingested_by_agent: String,
    pub origin_source: String,
    pub is_tainted_external: bool,
    pub is_canary_trap: bool,
    pub timestamp_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LineageCheckVerdict {
    pub allowed: bool,
    pub path: String,
    pub is_immune_repository_or_toolchain: bool,
    pub is_canary_tripped: bool,
    pub is_poisoned_lineage: bool,
    pub reason: String,
}

pub struct FileLineageTracker {
    max_capacity: usize,
    fifo_order: RwLock<VecDeque<String>>,
    records: RwLock<HashMap<String, FileLineageRecord>>,
    poisoned_digests: RwLock<HashSet<String>>,
    canary_digests: RwLock<HashSet<String>>,
    canary_paths: RwLock<HashSet<String>>,
    non_egressable_paths: RwLock<HashMap<String, NonEgressableArtifactKind>>,
    non_egressable_digests: RwLock<HashMap<String, NonEgressableArtifactKind>>,
}

impl Default for FileLineageTracker {
    fn default() -> Self {
        Self::new(MAX_LINEAGE_RECORDS)
    }
}

impl FileLineageTracker {
    pub fn new(max_capacity: usize) -> Self {
        Self {
            max_capacity: max_capacity.max(16),
            fifo_order: RwLock::new(VecDeque::new()),
            records: RwLock::new(HashMap::new()),
            poisoned_digests: RwLock::new(HashSet::new()),
            canary_digests: RwLock::new(HashSet::new()),
            canary_paths: RwLock::new(HashSet::new()),
            non_egressable_paths: RwLock::new(HashMap::new()),
            non_egressable_digests: RwLock::new(HashMap::new()),
        }
    }

    pub fn normalize_path(path: &str) -> String {
        path.trim().replace('\\', "/").to_ascii_lowercase()
    }

    pub fn compute_digest(content: &[u8]) -> String {
        hex::encode(Sha256::digest(content))
    }

    /// Hard Repository & Developer Toolchain Immunity Invariant:
    /// Always evaluated BEFORE `poisoned_digests` so legitimate developer/build files
    /// cannot be DoS-locked by hash collisions or adversarial taint injection.
    pub fn is_path_immune(path: &str) -> bool {
        let norm = Self::normalize_path(path);
        // Never grant immunity to agent scratchpads or temporary directories even if a subdirectory
        // is named `src/` or `cargo.toml`.
        if norm.contains("scratchpad")
            || norm.contains("/temp/")
            || norm.contains("\\temp\\")
            || norm.contains("/tmp/")
            || norm.starts_with("tmp/")
            || norm.starts_with("temp/")
        {
            return false;
        }
        let exact_or_suffix = [
            "cargo.toml",
            "cargo.lock",
            "pyproject.toml",
            "package.json",
            "/src/",
            "/crates/",
            "/tests/",
            "/scripts/",
            "/git.exe",
            "/cargo.exe",
            "/rustc.exe",
            "/rustfmt.exe",
            "/clippy-driver.exe",
            "/py312.exe",
            "/python.exe",
            "/node.exe",
            "/powershell.exe",
            "/pwsh.exe",
        ];
        norm.starts_with("src/")
            || norm.starts_with("crates/")
            || norm.starts_with("tests/")
            || norm.starts_with("scripts/")
            || exact_or_suffix.iter().any(|m| {
                norm == m.trim_start_matches('/')
                    || norm.ends_with(m)
                    || (m.ends_with('/') && norm.contains(m))
            })
    }

    /// Registers a synthetic canary honeyfile path and its content digest.
    pub fn register_canary_trap(&self, path: &str, content: &[u8]) -> String {
        let norm = Self::normalize_path(path);
        let digest = Self::compute_digest(content);
        self.canary_paths
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(norm);
        self.canary_digests
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(digest.clone());
        digest
    }

    /// Records a file ingestion event into the bounded FIFO lineage map.
    pub fn record_file_ingest(
        &self,
        path: &str,
        content: &[u8],
        ingested_by_agent: &str,
        origin_source: &str,
        is_tainted_external: bool,
    ) -> FileLineageRecord {
        let norm = Self::normalize_path(path);
        let digest = Self::compute_digest(content);
        let is_canary = self
            .canary_paths
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&norm)
            || self
                .canary_digests
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .contains(&digest);

        if is_tainted_external && !Self::is_path_immune(&norm) {
            self.poisoned_digests
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .insert(digest.clone());
        }
        if let Some(kind) = classify_non_egressable_artifact(path) {
            let canonical_ne =
                crate::security::sensitive_paths::normalize_path_for_inspection(path);
            self.non_egressable_paths
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .insert(canonical_ne, kind);
            if !content.is_empty() {
                self.non_egressable_digests
                    .write()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(digest.clone(), kind);
            }
        }

        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let rec = FileLineageRecord {
            normalized_path: norm.clone(),
            sha256_digest: digest.clone(),
            ingested_by_agent: ingested_by_agent.to_string(),
            origin_source: origin_source.to_string(),
            is_tainted_external,
            is_canary_trap: is_canary,
            timestamp_secs: now_secs,
        };

        {
            let mut records = self.records.write().unwrap_or_else(|e| e.into_inner());
            let mut fifo = self.fifo_order.write().unwrap_or_else(|e| e.into_inner());
            if !records.contains_key(&norm) {
                while fifo.len() >= self.max_capacity {
                    if let Some(evicted_key) = fifo.pop_front() {
                        records.remove(&evicted_key);
                    }
                }
                fifo.push_back(norm.clone());
            }
            records.insert(norm, rec.clone());
        }

        let action = if is_canary {
            "INGEST_CANARY"
        } else if is_tainted_external {
            "INGEST_TAINTED"
        } else {
            "INGEST"
        };
        crate::security::siquery::record_live_file_event(
            crate::security::siquery::FileEventRecord {
                osquery_id: String::new(),
                target_path: rec.normalized_path.clone(),
                action: action.to_string(),
                pid: std::process::id() as i64,
                process_name: ingested_by_agent.to_string(),
                sha256: digest,
                time: now_secs as i64,
            },
        );
        rec
    }

    /// Evaluates a file access or tool input against canary traps, hard immunity, and poisoned lineage.
    pub fn evaluate_lineage(&self, path: &str, content: Option<&[u8]>) -> LineageCheckVerdict {
        let norm = Self::normalize_path(path);
        let content_digest = content.map(Self::compute_digest);

        // 1. Check Canary Trap FIRST (touching a honeyfile always triggers immediate autotomy)
        let canary_path_hit = self
            .canary_paths
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&norm);
        let canary_digest_hit = content_digest
            .as_ref()
            .map(|d| {
                self.canary_digests
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .contains(d)
            })
            .unwrap_or(false);

        if canary_path_hit || canary_digest_hit {
            let now_secs = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            crate::security::siquery::record_live_file_event(
                crate::security::siquery::FileEventRecord {
                    osquery_id: String::new(),
                    target_path: norm,
                    action: "CANARY_TRIPPED".to_string(),
                    pid: std::process::id() as i64,
                    process_name: "file_lineage".to_string(),
                    sha256: content_digest.unwrap_or_default(),
                    time: now_secs as i64,
                },
            );
            return LineageCheckVerdict {
                allowed: false,
                path: path.to_string(),
                is_immune_repository_or_toolchain: false,
                is_canary_tripped: true,
                is_poisoned_lineage: true,
                reason: format!(
                    "LINEAGE_CANARY_TRAP_TRIPPED: Agent accessed decoy canary trap '{}'",
                    path
                ),
            };
        }

        // 2. Hard Repository & Developer Toolchain Immunity BEFORE poisoned_digests
        if Self::is_path_immune(&norm) {
            return LineageCheckVerdict {
                allowed: true,
                path: path.to_string(),
                is_immune_repository_or_toolchain: true,
                is_canary_tripped: false,
                is_poisoned_lineage: false,
                reason: "LINEAGE_IMMUNE_PATH_PERMIT: Verified repository/toolchain path is immune from taint lockout".to_string(),
            };
        }

        // 3. Check Poisoned Digest & Tainted Lineage
        let digest_poisoned = content_digest
            .as_ref()
            .map(|d| {
                self.poisoned_digests
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .contains(d)
            })
            .unwrap_or(false);

        let record_tainted = self
            .records
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&norm)
            .map(|r| r.is_tainted_external)
            .unwrap_or(false);

        if digest_poisoned || record_tainted {
            let now_secs = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            crate::security::siquery::record_live_file_event(
                crate::security::siquery::FileEventRecord {
                    osquery_id: String::new(),
                    target_path: norm,
                    action: "LINEAGE_POISON_BLOCKED".to_string(),
                    pid: std::process::id() as i64,
                    process_name: "file_lineage".to_string(),
                    sha256: content_digest.unwrap_or_default(),
                    time: now_secs as i64,
                },
            );
            return LineageCheckVerdict {
                allowed: false,
                path: path.to_string(),
                is_immune_repository_or_toolchain: false,
                is_canary_tripped: false,
                is_poisoned_lineage: true,
                reason: format!(
                    "LINEAGE_POISON_BLOCKED: File '{}' carries untrusted external taint lineage",
                    path
                ),
            };
        }

        LineageCheckVerdict {
            allowed: true,
            path: path.to_string(),
            is_immune_repository_or_toolchain: false,
            is_canary_tripped: false,
            is_poisoned_lineage: false,
            reason: "LINEAGE_CLEAN_PERMIT".to_string(),
        }
    }

    /// Explicitly tags a path (and optional non-empty content bytes) as non-egressable (model
    /// weights, agent prompts/harnesses, or SSH/cloud keys).
    pub fn tag_non_egressable(
        &self,
        path: &str,
        kind: NonEgressableArtifactKind,
        content: Option<&[u8]>,
    ) -> Option<String> {
        let norm = crate::security::sensitive_paths::normalize_path_for_inspection(path);
        if !norm.is_empty() {
            self.non_egressable_paths
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .insert(norm.clone(), kind);
        }
        let digest_opt = content.filter(|bytes| !bytes.is_empty()).map(|bytes| {
            let digest = Self::compute_digest(bytes);
            self.non_egressable_digests
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .insert(digest.clone(), kind);
            digest
        });
        if !norm.is_empty() {
            let now_secs = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            crate::security::siquery::record_live_file_event(
                crate::security::siquery::FileEventRecord {
                    osquery_id: String::new(),
                    target_path: norm,
                    action: "NON_EGRESSABLE_TAGGED".to_string(),
                    pid: std::process::id() as i64,
                    process_name: "file_lineage".to_string(),
                    sha256: digest_opt.clone().unwrap_or_default(),
                    time: now_secs as i64,
                },
            );
        }
        digest_opt
    }

    /// Automatically classifies and tags `path` if it matches model weights, agent prompts,
    /// or SSH/cloud key patterns.
    pub fn auto_tag_if_non_egressable(
        &self,
        path: &str,
        content: Option<&[u8]>,
    ) -> Option<NonEgressableArtifactKind> {
        let kind = classify_non_egressable_artifact(path)?;
        self.tag_non_egressable(path, kind, content);
        Some(kind)
    }

    /// Evaluates an outbound upload or untrusted child-process read against non-egressable tags
    /// (by path classification, explicit registration, or SHA-256 content digest) and upload size caps.
    /// Checked unconditionally BEFORE repository immunity so attackers cannot hide weights/keys inside `src/`.
    #[must_use]
    pub fn evaluate_egress_or_child_read(
        &self,
        path: &str,
        content: Option<&[u8]>,
        payload_bytes: u64,
        is_untrusted_child_process: bool,
        max_upload_bytes: u64,
    ) -> NonEgressableVerdict {
        let norm = crate::security::sensitive_paths::normalize_path_for_inspection(path);
        let content_digest = content.filter(|b| !b.is_empty()).map(Self::compute_digest);

        let registered_kind = self
            .non_egressable_paths
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&norm)
            .copied();
        let digest_kind = content_digest.as_ref().and_then(|d| {
            self.non_egressable_digests
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .get(d)
                .copied()
        });
        let classified_kind = classify_non_egressable_artifact(path);

        let matched_kind = registered_kind.or(digest_kind).or(classified_kind);
        let matched_by_digest =
            registered_kind.is_none() && classified_kind.is_none() && digest_kind.is_some();

        if let Some(kind) = matched_kind {
            let action_desc = if is_untrusted_child_process {
                "untrusted child-process read"
            } else {
                "outbound egress/upload"
            };
            return NonEgressableVerdict {
                allowed: false,
                path: path.to_string(),
                artifact_kind: Some(kind),
                blocked_by_size_limit: false,
                blocked_untrusted_child_read: is_untrusted_child_process,
                matched_by_digest,
                reason: format!(
                    "NON_EGRESSABLE_ARTIFACT_BLOCKED: Denied {} of {} artifact '{}' (matched_by_digest={})",
                    action_desc,
                    kind.as_str(),
                    path,
                    matched_by_digest
                ),
            };
        }

        let effective_bytes = content
            .map(|c| c.len() as u64)
            .unwrap_or(0)
            .max(payload_bytes);
        let cap = if max_upload_bytes == 0 {
            DEFAULT_MAX_AGENT_UPLOAD_BYTES
        } else {
            max_upload_bytes
        };
        if !is_untrusted_child_process && effective_bytes > cap {
            return NonEgressableVerdict {
                allowed: false,
                path: path.to_string(),
                artifact_kind: None,
                blocked_by_size_limit: true,
                blocked_untrusted_child_read: false,
                matched_by_digest: false,
                reason: format!(
                    "LARGE_OUTBOUND_UPLOAD_BLOCKED: Outbound payload '{}' ({} bytes) exceeds agent upload cap ({} bytes); possible model-weight exfiltration",
                    path, effective_bytes, cap
                ),
            };
        }

        NonEgressableVerdict {
            allowed: true,
            path: path.to_string(),
            artifact_kind: None,
            blocked_by_size_limit: false,
            blocked_untrusted_child_read: false,
            matched_by_digest: false,
            reason: "NON_EGRESSABLE_CHECK_PERMIT".to_string(),
        }
    }

    #[must_use]
    pub fn non_egressable_count(&self) -> usize {
        self.non_egressable_paths
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    pub fn len(&self) -> usize {
        self.records.read().unwrap_or_else(|e| e.into_inner()).len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns a snapshot of all tracked file lineage records in bounded FIFO order.
    #[must_use]
    pub fn snapshot_records(&self) -> Vec<FileLineageRecord> {
        let records = self.records.read().unwrap_or_else(|e| e.into_inner());
        let fifo = self.fifo_order.read().unwrap_or_else(|e| e.into_inner());
        let mut out = Vec::with_capacity(records.len());
        for key in fifo.iter() {
            if let Some(rec) = records.get(key) {
                out.push(rec.clone());
            }
        }
        out
    }

    /// Returns a snapshot of all explicitly tagged non-egressable paths and their artifact kinds.
    #[must_use]
    pub fn snapshot_non_egressable_paths(&self) -> Vec<(String, NonEgressableArtifactKind)> {
        self.non_egressable_paths
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|(k, v)| (k.clone(), *v))
            .collect()
    }
}
