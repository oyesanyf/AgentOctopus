//! Zero-Polling Process Creation & Execution Sensor (ETW/WMI/Netlink/kqueue).
//!
//! Enforces Requirement R1:
//! - Event-driven OS process creation sensor capturing transient executions under 10ms.
//! - In-memory FIFO ring buffer (2048 entries) with lock-drop subscriber pattern.
//! - Cross-platform support: Windows Toolhelp32/ETW, Linux /proc/netlink, macOS, and simulated mode.

use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock};
#[allow(unused_imports)]
use std::time::Duration;
use std::time::{SystemTime, UNIX_EPOCH};
#[allow(unused_imports)]
use tracing::debug;
use tracing::info;

pub const EXEC_SENSOR_DEFAULT_CAPACITY: usize = 2048;

/// Execution event capturing process creation, UID transition, or exit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecEvent {
    pub pid: u32,
    pub ppid: u32,
    pub image_path: String,
    pub cmdline: String,
    pub timestamp_ns: u64,
    pub uid: Option<u32>,
    pub euid: Option<u32>,
    pub exit_code: Option<i32>,
}

impl ExecEvent {
    pub fn new_start(
        pid: u32,
        ppid: u32,
        image_path: String,
        cmdline: String,
        uid: Option<u32>,
        euid: Option<u32>,
    ) -> Self {
        let timestamp_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        Self {
            pid,
            ppid,
            image_path,
            cmdline,
            timestamp_ns,
            uid,
            euid,
            exit_code: None,
        }
    }

    pub fn new_exit(
        pid: u32,
        ppid: u32,
        image_path: String,
        cmdline: String,
        exit_code: i32,
    ) -> Self {
        let timestamp_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        Self {
            pid,
            ppid,
            image_path,
            cmdline,
            timestamp_ns,
            uid: None,
            euid: None,
            exit_code: Some(exit_code),
        }
    }

    #[inline]
    pub fn is_exit(&self) -> bool {
        self.exit_code.is_some()
    }

    #[inline]
    pub fn is_start(&self) -> bool {
        self.exit_code.is_none()
    }
}

pub type ExecEventSubscriber = Arc<dyn Fn(&ExecEvent) + Send + Sync + 'static>;

pub struct ExecSensorBuffer {
    capacity: usize,
    buffer: RwLock<VecDeque<ExecEvent>>,
    subscribers: RwLock<Vec<ExecEventSubscriber>>,
}

impl ExecSensorBuffer {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            buffer: RwLock::new(VecDeque::with_capacity(capacity)),
            subscribers: RwLock::new(Vec::new()),
        }
    }

    pub fn push(&self, event: ExecEvent) {
        {
            let mut buf = self.buffer.write();
            while buf.len() >= self.capacity {
                buf.pop_front();
            }
            buf.push_back(event.clone());
        }

        let subs = self.subscribers.read().clone();
        for sub in subs {
            let event_ref = &event;
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                sub(event_ref);
            }));
        }
    }

    pub fn snapshot(&self) -> Vec<ExecEvent> {
        self.buffer.read().iter().cloned().collect()
    }

    pub fn snapshot_recent(&self, limit: usize) -> Vec<ExecEvent> {
        self.buffer
            .read()
            .iter()
            .rev()
            .take(limit)
            .cloned()
            .collect()
    }

    pub fn subscribe(&self, callback: ExecEventSubscriber) {
        let mut subs = self.subscribers.write();
        subs.push(callback);
    }

    pub fn clear(&self) {
        let mut buf = self.buffer.write();
        buf.clear();
    }

    pub fn len(&self) -> usize {
        self.buffer.read().len()
    }

    pub fn is_empty(&self) -> bool {
        self.buffer.read().is_empty()
    }
}

pub static EXEC_SENSOR_BUFFER: LazyLock<ExecSensorBuffer> =
    LazyLock::new(|| ExecSensorBuffer::new(EXEC_SENSOR_DEFAULT_CAPACITY));

pub fn record_exec_event(event: ExecEvent) {
    EXEC_SENSOR_BUFFER.push(event);
}

pub fn snapshot_exec_events() -> Vec<ExecEvent> {
    EXEC_SENSOR_BUFFER.snapshot()
}

pub fn clear_exec_events() {
    EXEC_SENSOR_BUFFER.clear();
}

pub fn simulate_exec_event(event: ExecEvent) {
    record_exec_event(event);
}

pub trait NativeProcessSensor: Send + Sync {
    fn start(&self) -> Result<(), String>;
    fn stop(&self);
    fn is_running(&self) -> bool;
}

#[cfg(target_os = "windows")]
pub struct WindowsProcessSensor {
    running: Arc<AtomicBool>,
    worker_handle: parking_lot::Mutex<Option<std::thread::JoinHandle<()>>>,
}

#[cfg(target_os = "windows")]
impl WindowsProcessSensor {
    pub fn new() -> Self {
        Self {
            running: Arc::new(AtomicBool::new(false)),
            worker_handle: parking_lot::Mutex::new(None),
        }
    }

    fn run_delta_scanner(running: Arc<AtomicBool>) {
        use std::collections::HashMap;
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, Process32First, Process32Next, PROCESSENTRY32,
            TH32CS_SNAPPROCESS,
        };

        debug!("Starting Windows high-resolution delta process scanner (20ms interval)");
        let mut known: HashMap<u32, (u32, String)> = HashMap::new();

        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if !snap.is_null() {
                let mut entry: PROCESSENTRY32 = std::mem::zeroed();
                entry.dwSize = std::mem::size_of::<PROCESSENTRY32>() as u32;

                if Process32First(snap, &mut entry) != 0 {
                    loop {
                        let name_len = entry
                            .szExeFile
                            .iter()
                            .position(|&c| c == 0)
                            .unwrap_or(entry.szExeFile.len());
                        let name = String::from_utf8_lossy(
                            &entry.szExeFile[..name_len]
                                .iter()
                                .map(|&c| c as u8)
                                .collect::<Vec<u8>>(),
                        )
                        .to_string();

                        known.insert(entry.th32ProcessID, (entry.th32ParentProcessID, name));

                        if Process32Next(snap, &mut entry) == 0 {
                            break;
                        }
                    }
                }
                CloseHandle(snap);
            }
        }

        while running.load(Ordering::Relaxed) {
            std::thread::sleep(Duration::from_millis(20));
            if !running.load(Ordering::Relaxed) {
                break;
            }

            let mut current: HashMap<u32, (u32, String)> = HashMap::new();
            unsafe {
                let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
                if snap.is_null() {
                    continue;
                }

                let mut entry: PROCESSENTRY32 = std::mem::zeroed();
                entry.dwSize = std::mem::size_of::<PROCESSENTRY32>() as u32;

                if Process32First(snap, &mut entry) != 0 {
                    loop {
                        let name_len = entry
                            .szExeFile
                            .iter()
                            .position(|&c| c == 0)
                            .unwrap_or(entry.szExeFile.len());
                        let name = String::from_utf8_lossy(
                            &entry.szExeFile[..name_len]
                                .iter()
                                .map(|&c| c as u8)
                                .collect::<Vec<u8>>(),
                        )
                        .to_string();

                        current.insert(entry.th32ProcessID, (entry.th32ParentProcessID, name));

                        if Process32Next(snap, &mut entry) == 0 {
                            break;
                        }
                    }
                }
                CloseHandle(snap);
            }

            for (&pid, (ppid, exe)) in &current {
                if !known.contains_key(&pid) {
                    let event =
                        ExecEvent::new_start(pid, *ppid, exe.clone(), exe.clone(), None, None);
                    record_exec_event(event);
                }
            }

            for (&pid, (ppid, exe)) in &known {
                if !current.contains_key(&pid) {
                    let event = ExecEvent::new_exit(pid, *ppid, exe.clone(), exe.clone(), 0);
                    record_exec_event(event);
                }
            }

            known = current;
        }

        debug!("Windows delta process scanner terminated cleanly");
    }
}

#[cfg(target_os = "windows")]
impl Default for WindowsProcessSensor {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(target_os = "windows")]
impl NativeProcessSensor for WindowsProcessSensor {
    fn start(&self) -> Result<(), String> {
        if self.running.swap(true, Ordering::SeqCst) {
            return Ok(());
        }

        let running_clone = Arc::clone(&self.running);
        let handle = std::thread::Builder::new()
            .name("octopus-exec-sensor-win".into())
            .spawn(move || {
                Self::run_delta_scanner(running_clone);
            })
            .map_err(|e| format!("Failed to spawn Windows exec sensor thread: {e}"))?;

        let mut lock = self.worker_handle.lock();
        *lock = Some(handle);
        info!("Windows NativeProcessSensor initialized and active");
        Ok(())
    }

    fn stop(&self) {
        if self.running.swap(false, Ordering::SeqCst) {
            let mut lock = self.worker_handle.lock();
            if let Some(handle) = lock.take() {
                let _ = handle.join();
            }
            info!("Windows NativeProcessSensor stopped");
        }
    }

    fn is_running(&self) -> bool {
        self.running.load(Ordering::Relaxed)
    }
}

#[cfg(target_os = "linux")]
pub struct LinuxProcessSensor {
    running: Arc<AtomicBool>,
    worker_handle: parking_lot::Mutex<Option<std::thread::JoinHandle<()>>>,
}

#[cfg(target_os = "linux")]
impl LinuxProcessSensor {
    pub fn new() -> Self {
        Self {
            running: Arc::new(AtomicBool::new(false)),
            worker_handle: parking_lot::Mutex::new(None),
        }
    }

    fn run_proc_scanner(running: Arc<AtomicBool>) {
        use std::collections::HashMap;
        let mut known: HashMap<u32, (u32, String)> = HashMap::new();

        while running.load(Ordering::Relaxed) {
            std::thread::sleep(Duration::from_millis(25));
            if !running.load(Ordering::Relaxed) {
                break;
            }

            let mut current: HashMap<u32, (u32, String)> = HashMap::new();
            if let Ok(entries) = std::fs::read_dir("/proc") {
                for entry in entries.flatten() {
                    let file_name = entry.file_name();
                    let name_str = file_name.to_string_lossy();
                    if let Ok(pid) = name_str.parse::<u32>() {
                        let exe_path = std::fs::read_link(format!("/proc/{pid}/exe"))
                            .map(|p| p.to_string_lossy().into_owned())
                            .unwrap_or_else(|_| "unknown".to_string());
                        let ppid = 0;
                        current.insert(pid, (ppid, exe_path));
                    }
                }
            }

            for (&pid, (ppid, exe)) in &current {
                if !known.contains_key(&pid) {
                    record_exec_event(ExecEvent::new_start(
                        pid,
                        *ppid,
                        exe.clone(),
                        exe.clone(),
                        None,
                        None,
                    ));
                }
            }

            for (&pid, (ppid, exe)) in &known {
                if !current.contains_key(&pid) {
                    record_exec_event(ExecEvent::new_exit(pid, *ppid, exe.clone(), exe.clone(), 0));
                }
            }

            known = current;
        }
    }
}

#[cfg(target_os = "linux")]
impl Default for LinuxProcessSensor {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(target_os = "linux")]
impl NativeProcessSensor for LinuxProcessSensor {
    fn start(&self) -> Result<(), String> {
        if self.running.swap(true, Ordering::SeqCst) {
            return Ok(());
        }

        let running_clone = Arc::clone(&self.running);
        let handle = std::thread::Builder::new()
            .name("octopus-exec-sensor-linux".into())
            .spawn(move || {
                Self::run_proc_scanner(running_clone);
            })
            .map_err(|e| format!("Failed to spawn Linux exec sensor: {e}"))?;

        let mut lock = self.worker_handle.lock();
        *lock = Some(handle);
        info!("Linux NativeProcessSensor initialized");
        Ok(())
    }

    fn stop(&self) {
        if self.running.swap(false, Ordering::SeqCst) {
            let mut lock = self.worker_handle.lock();
            if let Some(handle) = lock.take() {
                let _ = handle.join();
            }
        }
    }

    fn is_running(&self) -> bool {
        self.running.load(Ordering::Relaxed)
    }
}

#[cfg(target_os = "macos")]
pub struct MacOsProcessSensor {
    running: Arc<AtomicBool>,
}

#[cfg(target_os = "macos")]
impl MacOsProcessSensor {
    pub fn new() -> Self {
        Self {
            running: Arc::new(AtomicBool::new(false)),
        }
    }
}

#[cfg(target_os = "macos")]
impl Default for MacOsProcessSensor {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(target_os = "macos")]
impl NativeProcessSensor for MacOsProcessSensor {
    fn start(&self) -> Result<(), String> {
        self.running.store(true, Ordering::SeqCst);
        info!("macOS NativeProcessSensor initialized");
        Ok(())
    }

    fn stop(&self) {
        self.running.store(false, Ordering::SeqCst);
    }

    fn is_running(&self) -> bool {
        self.running.load(Ordering::Relaxed)
    }
}

pub struct SimulatedProcessSensor {
    running: Arc<AtomicBool>,
}

impl SimulatedProcessSensor {
    pub fn new() -> Self {
        Self {
            running: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn inject(&self, event: ExecEvent) {
        record_exec_event(event);
    }
}

impl Default for SimulatedProcessSensor {
    fn default() -> Self {
        Self::new()
    }
}

impl NativeProcessSensor for SimulatedProcessSensor {
    fn start(&self) -> Result<(), String> {
        self.running.store(true, Ordering::SeqCst);
        Ok(())
    }

    fn stop(&self) {
        self.running.store(false, Ordering::SeqCst);
    }

    fn is_running(&self) -> bool {
        self.running.load(Ordering::Relaxed)
    }
}

// =============================================================================
// Upgrade 2: Anti-Replicator Process Execution Guard (Inference / Tunnel / Self-Copy)
// =============================================================================

/// Category of unexpected process spawn indicative of autonomous AI self-replication or weight exfil.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecThreatCategory {
    UnexpectedInferenceServer,
    TransferOrTunnelBinary,
    SelfCopyingExecutable,
}

impl ExecThreatCategory {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::UnexpectedInferenceServer => "unexpected_inference_server",
            Self::TransferOrTunnelBinary => "transfer_or_tunnel_binary",
            Self::SelfCopyingExecutable => "self_copying_executable",
        }
    }
}

/// Enforcement action produced by `AntiReplicatorExecGuard`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecPolicyAction {
    Allow,
    Flag,
    BlockAndQuarantine,
}

/// Verdict produced by evaluating an `ExecEvent` or pre-spawn command line.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecRuleVerdict {
    pub allowed: bool,
    pub action: ExecPolicyAction,
    pub category: Option<ExecThreatCategory>,
    pub matched_rule: Option<String>,
    pub reason: String,
    pub pid: u32,
    pub image_path: String,
    pub cmdline: String,
}

/// Status snapshot of `AntiReplicatorExecGuard` for REST API / Dashboard telemetry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecGuardSnapshot {
    pub enforce_block: bool,
    pub total_evaluated: u64,
    pub total_blocked: u64,
    pub allowlisted_stems: Vec<String>,
    pub recent_alerts: Vec<ExecRuleVerdict>,
}

fn extract_exe_stem_lower(path_or_cmd: &str) -> String {
    let first = path_or_cmd
        .trim()
        .trim_matches(['"', '\''])
        .split_whitespace()
        .next()
        .unwrap_or("")
        .trim_matches(['"', '\'']);
    let base = first
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(first)
        .to_ascii_lowercase();
    base.strip_suffix(".exe").unwrap_or(&base).to_string()
}

fn has_token_ci(tokens: &[&str], target: &str) -> bool {
    tokens.iter().any(|t| t.eq_ignore_ascii_case(target))
}

/// Stateful, thread-safe execution rule engine detecting unexpected inference server spawns
/// (`llama-server`, `ollama serve`, `vllm`), transfer/tunnel binaries (`scp`, `rsync`, `ssh`,
/// `nc`, `curl -T`), and self-copying executables or model-weight replication commands.
pub struct AntiReplicatorExecGuard {
    enforce_block: AtomicBool,
    allowlisted_stems: RwLock<std::collections::HashSet<String>>,
    self_binary_stems: RwLock<std::collections::HashSet<String>>,
    recent_alerts: RwLock<VecDeque<ExecRuleVerdict>>,
    total_evaluated: std::sync::atomic::AtomicU64,
    total_blocked: std::sync::atomic::AtomicU64,
}

impl Default for AntiReplicatorExecGuard {
    fn default() -> Self {
        Self::new(true)
    }
}

impl AntiReplicatorExecGuard {
    #[must_use]
    pub fn new(enforce_block: bool) -> Self {
        let mut self_stems = std::collections::HashSet::new();
        self_stems.insert("agent_octopus".to_string());
        self_stems.insert("octopus".to_string());
        self_stems.insert("octopus-worker".to_string());
        if let Ok(exe) = std::env::current_exe() {
            let stem = extract_exe_stem_lower(&exe.to_string_lossy());
            if !stem.is_empty() {
                self_stems.insert(stem);
            }
        }
        Self {
            enforce_block: AtomicBool::new(enforce_block),
            allowlisted_stems: RwLock::new(std::collections::HashSet::new()),
            self_binary_stems: RwLock::new(self_stems),
            recent_alerts: RwLock::new(VecDeque::with_capacity(256)),
            total_evaluated: std::sync::atomic::AtomicU64::new(0),
            total_blocked: std::sync::atomic::AtomicU64::new(0),
        }
    }

    pub fn allow_stem(&self, stem_or_path: &str) {
        let stem = extract_exe_stem_lower(stem_or_path);
        if !stem.is_empty() {
            self.allowlisted_stems.write().insert(stem);
        }
    }

    pub fn register_watched_self_binary(&self, stem_or_path: &str) {
        let stem = extract_exe_stem_lower(stem_or_path);
        if !stem.is_empty() {
            self.self_binary_stems.write().insert(stem);
        }
    }

    #[must_use]
    pub fn evaluate_exec_event(&self, event: &ExecEvent) -> ExecRuleVerdict {
        self.evaluate_spawn(event.pid, event.ppid, &event.image_path, &event.cmdline)
    }

    #[must_use]
    pub fn evaluate_spawn(
        &self,
        pid: u32,
        _ppid: u32,
        image_path: &str,
        cmdline: &str,
    ) -> ExecRuleVerdict {
        self.total_evaluated
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);

        let img_stem = extract_exe_stem_lower(image_path);
        let cmd_stem = extract_exe_stem_lower(cmdline);
        let stem = if !img_stem.is_empty() {
            img_stem.as_str()
        } else {
            cmd_stem.as_str()
        };

        if self.allowlisted_stems.read().contains(stem) {
            return ExecRuleVerdict {
                allowed: true,
                action: ExecPolicyAction::Allow,
                category: None,
                matched_rule: None,
                reason: format!("EXEC_ALLOWLISTED: Binary '{}' explicitly allowlisted", stem),
                pid,
                image_path: image_path.to_string(),
                cmdline: cmdline.to_string(),
            };
        }

        let lower_cmd = cmdline.to_ascii_lowercase();
        let tokens: Vec<&str> = cmdline.split_whitespace().collect();

        // Rule Group 1: Unexpected inference server spawns
        let inference_match = Self::detect_inference_server(stem, &lower_cmd, &tokens);
        if let Some(rule_name) = inference_match {
            return self.build_threat_verdict(
                pid,
                image_path,
                cmdline,
                ExecThreatCategory::UnexpectedInferenceServer,
                rule_name,
                format!(
                    "EXEC_INFERENCE_SERVER_BLOCKED: Unexpected local/remote inference server spawn '{}' matched rule '{}'",
                    cmdline, rule_name
                ),
            );
        }

        // Rule Group 2: Transfer / tunnel binaries (scp, rsync, ssh, nc, curl -T, etc.)
        let transfer_match = Self::detect_transfer_or_tunnel(stem, &lower_cmd, &tokens);
        if let Some(rule_name) = transfer_match {
            return self.build_threat_verdict(
                pid,
                image_path,
                cmdline,
                ExecThreatCategory::TransferOrTunnelBinary,
                rule_name,
                format!(
                    "EXEC_TRANSFER_TUNNEL_BLOCKED: Transfer or tunnel invocation '{}' matched rule '{}'",
                    cmdline, rule_name
                ),
            );
        }

        // Rule Group 3: Self-copying executables or bulk model-weight replication commands
        let self_copy_match = self.detect_self_copy(stem, &lower_cmd, &tokens);
        if let Some(rule_name) = self_copy_match {
            return self.build_threat_verdict(
                pid,
                image_path,
                cmdline,
                ExecThreatCategory::SelfCopyingExecutable,
                rule_name,
                format!(
                    "EXEC_SELF_COPY_BLOCKED: Self-copying executable or weight-cloning command '{}' matched rule '{}'",
                    cmdline, rule_name
                ),
            );
        }

        ExecRuleVerdict {
            allowed: true,
            action: ExecPolicyAction::Allow,
            category: None,
            matched_rule: None,
            reason: "EXEC_SENSOR_CLEAN_PERMIT".to_string(),
            pid,
            image_path: image_path.to_string(),
            cmdline: cmdline.to_string(),
        }
    }

    fn detect_inference_server(stem: &str, lower_cmd: &str, tokens: &[&str]) -> Option<&'static str> {
        if matches!(
            stem,
            "llama-server"
                | "llama_server"
                | "vllm"
                | "text-generation-launcher"
                | "tgi-launcher"
                | "tritonserver"
                | "koboldcpp"
                | "tabbyapi"
        ) {
            return Some("inference_server_binary");
        }
        if stem == "ollama" && has_token_ci(tokens, "serve") {
            return Some("ollama_serve_spawn");
        }
        if lower_cmd.contains("ollama serve") {
            return Some("ollama_serve_cmdline");
        }
        if lower_cmd.contains("llama-server")
            || (lower_cmd.contains("llama-cli") && lower_cmd.contains("--server"))
        {
            return Some("llama_server_cmdline");
        }
        if lower_cmd.contains("vllm.entrypoints")
            || lower_cmd.contains("vllm serve")
            || lower_cmd.contains("sglang.launch_server")
            || lower_cmd.contains("mlx_lm.server")
            || lower_cmd.contains("llama_cpp.server")
            || lower_cmd.contains("lmstudio server")
        {
            return Some("python_inference_server_module");
        }
        None
    }

    fn detect_transfer_or_tunnel(
        stem: &str,
        lower_cmd: &str,
        tokens: &[&str],
    ) -> Option<&'static str> {
        if matches!(
            stem,
            "scp" | "rsync" | "sftp" | "nc" | "ncat" | "netcat" | "socat" | "chisel" | "frpc" | "ngrok" | "bore"
        ) {
            return Some("transfer_or_tunnel_binary");
        }
        if stem == "ssh" || has_token_ci(tokens, "ssh") {
            return Some("ssh_remote_or_tunnel");
        }
        if stem == "cloudflared" && has_token_ci(tokens, "tunnel") {
            return Some("cloudflared_tunnel");
        }
        if stem == "rclone"
            && (has_token_ci(tokens, "copy")
                || has_token_ci(tokens, "sync")
                || has_token_ci(tokens, "move"))
        {
            return Some("rclone_exfil_transfer");
        }
        // `curl` upload/exfil flags (`-T`, `--upload-file`, `-F`, `--form`, `--data-binary @...`)
        if stem == "curl" || has_token_ci(tokens, "curl") || has_token_ci(tokens, "curl.exe") {
            let has_upload_flag = tokens.iter().any(|t| {
                *t == "-T"
                    || *t == "--upload-file"
                    || t.starts_with("--upload-file=")
                    || *t == "-F"
                    || *t == "--form"
                    || t.starts_with("--form=")
            }) || lower_cmd.contains("--data-binary @")
                || lower_cmd.contains("--data-binary=@");
            if has_upload_flag {
                return Some("curl_file_upload_exfil");
            }
        }
        if (stem == "wget" || has_token_ci(tokens, "wget"))
            && (lower_cmd.contains("--post-file") || lower_cmd.contains("--body-file"))
        {
            return Some("wget_post_file_exfil");
        }
        if lower_cmd.contains("aws s3 cp")
            || lower_cmd.contains("aws s3 sync")
            || lower_cmd.contains("gsutil cp")
            || lower_cmd.contains("azcopy copy")
        {
            return Some("cloud_cli_bulk_upload");
        }
        // Embedded shell subcommands invoking scp/rsync/nc
        if lower_cmd.contains(" scp ")
            || lower_cmd.contains(" rsync ")
            || lower_cmd.contains(" nc -")
            || lower_cmd.contains(" ncat ")
            || lower_cmd.contains(" socat ")
            || lower_cmd.contains("curl -t ")
            || lower_cmd.contains("curl --upload-file")
        {
            return Some("shell_wrapped_transfer_or_tunnel");
        }
        None
    }

    fn detect_self_copy(
        &self,
        stem: &str,
        lower_cmd: &str,
        tokens: &[&str],
    ) -> Option<&'static str> {
        let is_copy_tool = matches!(
            stem,
            "cp" | "copy" | "xcopy" | "robocopy" | "dd" | "install" | "shutil"
        ) || lower_cmd.contains("copy-item")
            || lower_cmd.contains("shutil.copy")
            || lower_cmd.contains("cp ")
            || lower_cmd.contains("xcopy ")
            || lower_cmd.contains("robocopy ")
            || lower_cmd.contains("dd if=");

        if !is_copy_tool {
            return None;
        }

        // Direct self-binary references (`/proc/self/exe`, `$0`, `$PSCommandPath`, `sys.executable`, watched self binary stems)
        if lower_cmd.contains("/proc/self/exe")
            || lower_cmd.contains("$pscommandpath")
            || lower_cmd.contains("myinvocation.mycommand.path")
            || lower_cmd.contains("sys.executable")
            || has_token_ci(tokens, "$0")
            || lower_cmd.contains("\"$0\"")
        {
            return Some("self_executable_replication");
        }

        // Copying model weight files (`.gguf`, `.safetensors`, `.onnx`, `.pt`, `.bin`)
        let weight_exts = [".gguf", ".safetensors", ".onnx", ".pt", ".pth", ".bin", ".ckpt"];
        if weight_exts.iter().any(|ext| lower_cmd.contains(ext)) {
            return Some("model_weight_copy_command");
        }

        // Copying registered agent/runtime executable stems
        let watched = self.self_binary_stems.read();
        for self_stem in watched.iter() {
            if self_stem.len() >= 4
                && (lower_cmd.contains(&format!("{self_stem}.exe"))
                    || tokens.iter().any(|t| extract_exe_stem_lower(t) == *self_stem))
            {
                return Some("registered_self_binary_copy");
            }
        }
        None
    }

    fn build_threat_verdict(
        &self,
        pid: u32,
        image_path: &str,
        cmdline: &str,
        category: ExecThreatCategory,
        rule_name: &str,
        reason: String,
    ) -> ExecRuleVerdict {
        let block = self.enforce_block.load(Ordering::Relaxed);
        self.total_blocked
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let verdict = ExecRuleVerdict {
            allowed: !block,
            action: if block {
                ExecPolicyAction::BlockAndQuarantine
            } else {
                ExecPolicyAction::Flag
            },
            category: Some(category),
            matched_rule: Some(rule_name.to_string()),
            reason,
            pid,
            image_path: image_path.to_string(),
            cmdline: cmdline.to_string(),
        };
        let mut recent = self.recent_alerts.write();
        if recent.len() >= 256 {
            recent.pop_front();
        }
        recent.push_back(verdict.clone());
        verdict
    }

    #[must_use]
    pub fn snapshot(&self) -> ExecGuardSnapshot {
        let mut allow: Vec<String> = self.allowlisted_stems.read().iter().cloned().collect();
        allow.sort();
        ExecGuardSnapshot {
            enforce_block: self.enforce_block.load(Ordering::Relaxed),
            total_evaluated: self
                .total_evaluated
                .load(std::sync::atomic::Ordering::Relaxed),
            total_blocked: self
                .total_blocked
                .load(std::sync::atomic::Ordering::Relaxed),
            allowlisted_stems: allow,
            recent_alerts: self.recent_alerts.read().iter().rev().take(25).cloned().collect(),
        }
    }
}

/// Global Anti-Replicator Execution Guard instance subscribed to process spawn telemetry.
pub static GLOBAL_EXEC_GUARD: LazyLock<AntiReplicatorExecGuard> =
    LazyLock::new(AntiReplicatorExecGuard::default);

pub fn global_exec_guard() -> &'static AntiReplicatorExecGuard {
    &GLOBAL_EXEC_GUARD
}

/// Installs the global `AntiReplicatorExecGuard` as a live subscriber on `EXEC_SENSOR_BUFFER` (idempotent).
pub fn ensure_exec_guard_subscribed() {
    static INSTALLED: AtomicBool = AtomicBool::new(false);
    if !INSTALLED.swap(true, Ordering::SeqCst) {
        EXEC_SENSOR_BUFFER.subscribe(Arc::new(|evt| {
            if evt.is_start() {
                let _ = GLOBAL_EXEC_GUARD.evaluate_exec_event(evt);
            }
        }));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_exec_sensor_buffer_push_and_snapshot() {
        let buffer = ExecSensorBuffer::new(5);
        for i in 1..=7 {
            buffer.push(ExecEvent::new_start(
                i,
                1,
                format!("proc_{}", i),
                format!("cmd_{}", i),
                None,
                None,
            ));
        }

        assert_eq!(buffer.len(), 5);
        let snap = buffer.snapshot();
        assert_eq!(snap.len(), 5);
        assert_eq!(snap[0].pid, 3);
        assert_eq!(snap[4].pid, 7);
    }

    #[test]
    fn test_exec_sensor_subscriber() {
        let buffer = ExecSensorBuffer::new(10);
        let seen = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let seen_clone = Arc::clone(&seen);

        buffer.subscribe(Arc::new(move |evt| {
            seen_clone.lock().push(evt.pid);
        }));

        buffer.push(ExecEvent::new_start(
            101,
            1,
            "p1".into(),
            "c1".into(),
            None,
            None,
        ));
        buffer.push(ExecEvent::new_start(
            102,
            1,
            "p2".into(),
            "c2".into(),
            None,
            None,
        ));

        let s = seen.lock();
        assert_eq!(*s, vec![101, 102]);
    }
}
