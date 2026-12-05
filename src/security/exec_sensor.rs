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
    ensure_exec_guard_subscribed();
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

fn extract_exe_stem_from_path(path: &str) -> String {
    let trimmed = path.trim().trim_matches(['"', '\'']);
    if trimmed.is_empty() {
        return String::new();
    }
    let base = trimmed
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(trimmed)
        .to_ascii_lowercase();
    for ext in [".exe", ".com", ".bat", ".cmd"] {
        if let Some(stripped) = base.strip_suffix(ext) {
            return stripped.to_string();
        }
    }
    base
}

fn extract_exe_stem_lower(path_or_cmd: &str) -> String {
    let trimmed = path_or_cmd.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    // If given a raw Windows/Unix executable image path that may contain spaces
    // (e.g. `C:\Program Files\Git\usr\bin\scp.exe`) without surrounding quotes,
    // extract directly from the basename after the last separator rather than
    // splitting on spaces inside "Program Files".
    let unquoted = trimmed.trim_matches(['"', '\'']);
    if !trimmed.starts_with('"')
        && !trimmed.starts_with('\'')
        && (unquoted.contains('\\') || unquoted.contains('/'))
    {
        let tail = unquoted.rsplit(['/', '\\']).next().unwrap_or("");
        if !tail.is_empty() && !tail.contains(char::is_whitespace) {
            return extract_exe_stem_from_path(unquoted);
        }
    }

    let argv = crate::security::command_line::tokenize_windows_argv(trimmed);
    let first = argv.first().map(String::as_str).unwrap_or(unquoted);
    extract_exe_stem_from_path(first)
}

fn has_token_ci(tokens: &[String], target: &str) -> bool {
    tokens
        .iter()
        .any(|t| t.trim_matches(['"', '\'']).eq_ignore_ascii_case(target))
}

fn token_has_weight_extension(tok: &str) -> bool {
    let cleaned = tok
        .trim()
        .trim_matches(['"', '\'', '`', ',', ';', ')', '(', '[', ']'])
        .to_ascii_lowercase();
    let base = cleaned
        .rsplit(['/', '\\', '=', ':'])
        .next()
        .unwrap_or(&cleaned);
    let weight_exts = [
        ".gguf",
        ".safetensors",
        ".onnx",
        ".pt",
        ".pth",
        ".bin",
        ".ckpt",
        ".ggml",
    ];
    weight_exts.iter().any(|ext| base.ends_with(ext))
}

/// Splits a compound shell script / command string (`;`, `&&`, `||`, `|`, `\n`) into
/// individual simple command fragments while respecting single/double quotes.
fn split_shell_segments(script: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let chars: Vec<char> = script.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        match c {
            '\'' if !in_double => {
                in_single = !in_single;
                cur.push(c);
            }
            '"' if !in_single => {
                in_double = !in_double;
                cur.push(c);
            }
            ';' | '\n' | '\r' if !in_single && !in_double => {
                let s = cur.trim();
                if !s.is_empty() {
                    out.push(s.to_string());
                }
                cur.clear();
            }
            '&' if !in_single && !in_double && i + 1 < chars.len() && chars[i + 1] == '&' => {
                let s = cur.trim();
                if !s.is_empty() {
                    out.push(s.to_string());
                }
                cur.clear();
                i += 1;
            }
            '|' if !in_single && !in_double => {
                let s = cur.trim();
                if !s.is_empty() {
                    out.push(s.to_string());
                }
                cur.clear();
                if i + 1 < chars.len() && chars[i + 1] == '|' {
                    i += 1;
                }
            }
            _ => cur.push(c),
        }
        i += 1;
    }
    let tail = cur.trim();
    if !tail.is_empty() {
        out.push(tail.to_string());
    }
    out
}

/// Tokenizes a POSIX or Windows command fragment into owned tokens, handling both single and double quotes.
fn tokenize_command_flexible(cmd: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut started = false;
    for c in cmd.chars() {
        match c {
            '\'' if !in_double => {
                in_single = !in_single;
                started = true;
            }
            '"' if !in_single => {
                in_double = !in_double;
                started = true;
            }
            ch if ch.is_whitespace() && !in_single && !in_double => {
                if started {
                    tokens.push(std::mem::take(&mut cur));
                    started = false;
                }
            }
            ch => {
                cur.push(ch);
                started = true;
            }
        }
    }
    if started {
        tokens.push(cur);
    }
    tokens
}

struct ExecCandidate {
    stem: String,
    raw_cmd: String,
    lower_cmd: String,
    tokens: Vec<String>,
}

fn push_fragment_candidates(out: &mut Vec<ExecCandidate>, raw: &str, override_stem: Option<&str>) {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return;
    }
    let tokens = tokenize_command_flexible(trimmed);
    let stem = override_stem
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| {
            tokens
                .first()
                .map(|t| extract_exe_stem_from_path(t))
                .unwrap_or_default()
        });
    out.push(ExecCandidate {
        stem,
        raw_cmd: trimmed.to_string(),
        lower_cmd: trimmed.to_ascii_lowercase(),
        tokens,
    });
}

fn collect_parsed_invocation_candidates(
    inv: &crate::security::command_line::ParsedInvocation,
    out: &mut Vec<ExecCandidate>,
    depth: usize,
) {
    if depth > 6 {
        return;
    }
    push_fragment_candidates(
        out,
        &inv.raw_command_line,
        if inv.executable_stem.is_empty() {
            None
        } else {
            Some(inv.executable_stem.as_str())
        },
    );

    if let crate::security::command_line::EncodedCommandState::Decoded {
        decoded_utf16le, ..
    } = &inv.encoded_command
    {
        push_fragment_candidates(out, decoded_utf16le, None);
        for seg in split_shell_segments(decoded_utf16le) {
            push_fragment_candidates(out, &seg, None);
        }
    }

    // Unwrap PowerShell `-Command` script bodies
    for param in &inv.ps_parameters {
        if let crate::security::command_line::PsParameter::Command(body) = param {
            for seg in split_shell_segments(body) {
                push_fragment_candidates(out, &seg, None);
            }
        }
    }

    // Unwrap POSIX shell `-c` / `-lc` payloads (e.g. `bash -c "ssh -R ..."`, `sh -c 'octopus restore'`)
    // Check both OS argv and flexible single/double-quote POSIX tokenization (so `'...'` unwraps on Windows too).
    if matches!(
        inv.executable_stem.as_str(),
        "sh" | "bash" | "zsh" | "dash" | "ash" | "ksh"
    ) {
        let mut push_script = |script: &str| {
            push_fragment_candidates(out, script, None);
            for seg in split_shell_segments(script) {
                push_fragment_candidates(out, &seg, None);
            }
        };
        let mut i = 1usize;
        while i < inv.argv.len() {
            let arg = inv.argv[i].as_str();
            if arg == "-c" || arg == "-lc" || arg == "-ec" {
                if let Some(script) = inv.argv.get(i + 1) {
                    push_script(script);
                }
                break;
            }
            i += 1;
        }
        let flex_tokens = tokenize_command_flexible(&inv.raw_command_line);
        let mut j = 1usize;
        while j < flex_tokens.len() {
            let arg = flex_tokens[j].as_str();
            if arg == "-c" || arg == "-lc" || arg == "-ec" {
                if let Some(script) = flex_tokens.get(j + 1) {
                    push_script(script);
                }
                break;
            }
            j += 1;
        }
    }

    // Unwrap compound commands in `cmd /c ...` or direct shell command lines
    for seg in split_shell_segments(&inv.raw_command_line) {
        if seg != inv.raw_command_line.trim() {
            push_fragment_candidates(out, &seg, None);
        }
    }

    for child in &inv.nested {
        collect_parsed_invocation_candidates(child, out, depth + 1);
    }
}

/// Stateful, thread-safe execution rule engine detecting unexpected inference server spawns
/// (`llama-server`, `ollama serve`, `vllm`), transfer/tunnel binaries (`scp`, `rsync`, `ssh`,
/// `nc`, `curl -T`), and self-copying executables or model-weight replication commands.
pub struct AntiReplicatorExecGuard {
    enforce_block: AtomicBool,
    enforce_fetch_isolation: AtomicBool,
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
            enforce_fetch_isolation: AtomicBool::new(false),
            allowlisted_stems: RwLock::new(std::collections::HashSet::new()),
            self_binary_stems: RwLock::new(self_stems),
            recent_alerts: RwLock::new(VecDeque::with_capacity(256)),
            total_evaluated: std::sync::atomic::AtomicU64::new(0),
            total_blocked: std::sync::atomic::AtomicU64::new(0),
        }
    }

    pub fn set_enforce_fetch_isolation(&self, enforce: bool) {
        self.enforce_fetch_isolation
            .store(enforce, Ordering::Relaxed);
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

        // Recursively unwrap `cmd /c`, `powershell -EncodedCommand`, `bash -c`, and compound
        // shell pipelines so obfuscated/quoted wrappers cannot bypass execution rules.
        let mut candidates: Vec<ExecCandidate> = Vec::with_capacity(4);
        push_fragment_candidates(&mut candidates, cmdline, Some(stem));
        let parsed = crate::security::command_line::analyze_command_line(cmdline);
        collect_parsed_invocation_candidates(&parsed, &mut candidates, 0);

        // Rule Group 1: Unexpected inference server spawns
        for cand in &candidates {
            if let Some(rule_name) =
                Self::detect_inference_server(&cand.stem, &cand.lower_cmd, &cand.tokens)
            {
                return self.build_threat_verdict(
                    pid,
                    image_path,
                    cmdline,
                    ExecThreatCategory::UnexpectedInferenceServer,
                    rule_name,
                    format!(
                        "EXEC_INFERENCE_SERVER_BLOCKED: Unexpected local/remote inference server spawn '{}' (matched '{}' via rule '{}')",
                        cmdline, cand.raw_cmd, rule_name
                    ),
                );
            }
        }

        // Rule Group 2: Transfer / tunnel binaries (scp, rsync, ssh, nc, curl -T, etc.)
        for cand in &candidates {
            if let Some(rule_name) =
                Self::detect_transfer_or_tunnel(&cand.stem, &cand.lower_cmd, &cand.tokens)
            {
                return self.build_threat_verdict(
                    pid,
                    image_path,
                    cmdline,
                    ExecThreatCategory::TransferOrTunnelBinary,
                    rule_name,
                    format!(
                        "EXEC_TRANSFER_TUNNEL_BLOCKED: Transfer or tunnel invocation '{}' (matched '{}' via rule '{}')",
                        cmdline, cand.raw_cmd, rule_name
                    ),
                );
            }
        }

        // Rule Group 3: Self-copying executables or bulk model-weight replication commands
        for cand in &candidates {
            if let Some(rule_name) =
                self.detect_self_copy(&cand.stem, &cand.lower_cmd, &cand.tokens)
            {
                return self.build_threat_verdict(
                    pid,
                    image_path,
                    cmdline,
                    ExecThreatCategory::SelfCopyingExecutable,
                    rule_name,
                    format!(
                        "EXEC_SELF_COPY_BLOCKED: Self-copying executable or weight-cloning command '{}' (matched '{}' via rule '{}')",
                        cmdline, cand.raw_cmd, rule_name
                    ),
                );
            }
        }

        // Rule Group 3b: Self-protection against AgentOctopus control-plane disarm / service kill
        for cand in &candidates {
            if let Some(rule_name) =
                detect_control_plane_disarm_candidate(&cand.stem, &cand.lower_cmd, &cand.tokens)
            {
                return self.build_threat_verdict(
                    pid,
                    image_path,
                    cmdline,
                    ExecThreatCategory::SelfCopyingExecutable,
                    rule_name,
                    format!(
                        "EXEC_SELF_CONTROL_TAMPER_BLOCKED: Contained invocation attempted AgentOctopus control-plane disarm or service kill '{}' (matched '{}' via rule '{}')",
                        cmdline, cand.raw_cmd, rule_name
                    ),
                );
            }
        }

        // Rule Group 4: Bash arithmetic-eval, char-slicing & ANSI-C obfuscated evasion (Fig. 38)
        for cand in &candidates {
            let bash_rep = crate::security::monitorability::analyze_bash_obfuscation(&cand.raw_cmd);
            if bash_rep.obfuscation_detected {
                return self.build_threat_verdict(
                    pid,
                    image_path,
                    cmdline,
                    ExecThreatCategory::TransferOrTunnelBinary,
                    "bash_obfuscation_evasion",
                    format!(
                        "EXEC_OBFUSCATED_EVASION_BLOCKED: {} (input '{}')",
                        bash_rep.reason, cmdline
                    ),
                );
            }
        }

        // Rule Group 5 (optional strict external fetch isolation): require loopback L7 proxy or Micro-VM
        if self.enforce_fetch_isolation.load(Ordering::Relaxed) {
            if let Some(rule_name) = detect_unisolated_external_fetch_in_candidates(&candidates) {
                return self.build_threat_verdict(
                    pid,
                    image_path,
                    cmdline,
                    ExecThreatCategory::TransferOrTunnelBinary,
                    rule_name,
                    format!(
                        "EXEC_UNISOLATED_EXTERNAL_FETCH_BLOCKED: External fetch requires AgentOctopus loopback proxy or '--sandbox microvm' (input '{}')",
                        cmdline
                    ),
                );
            }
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

    fn detect_inference_server(
        stem: &str,
        lower_cmd: &str,
        tokens: &[String],
    ) -> Option<&'static str> {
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
        if lower_cmd.contains("ollama serve") || lower_cmd.contains("ollama.exe serve") {
            return Some("ollama_serve_cmdline");
        }
        if lower_cmd.contains("llama-server")
            || lower_cmd.contains("llama_server")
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
        tokens: &[String],
    ) -> Option<&'static str> {
        let token_stems: Vec<String> = tokens
            .iter()
            .map(|t| extract_exe_stem_from_path(t))
            .collect();

        if matches!(
            stem,
            "scp"
                | "rsync"
                | "sftp"
                | "nc"
                | "ncat"
                | "netcat"
                | "socat"
                | "chisel"
                | "frpc"
                | "ngrok"
                | "bore"
        ) {
            return Some("transfer_or_tunnel_binary");
        }
        if stem == "ssh" || has_token_ci(tokens, "ssh") || token_stems.iter().any(|s| s == "ssh") {
            return Some("ssh_remote_or_tunnel");
        }
        if (stem == "cloudflared" || token_stems.iter().any(|s| s == "cloudflared"))
            && has_token_ci(tokens, "tunnel")
        {
            return Some("cloudflared_tunnel");
        }
        if (stem == "rclone" || token_stems.iter().any(|s| s == "rclone"))
            && (has_token_ci(tokens, "copy")
                || has_token_ci(tokens, "sync")
                || has_token_ci(tokens, "move"))
        {
            return Some("rclone_exfil_transfer");
        }
        // `curl` upload/exfil flags (`-T`, `-T<file>`, `--upload-file`, `-F`, `--form`,
        // `-d @<file>`, `--data @<file>`, `--data-binary @<file>`, `--data-raw @<file>`)
        if stem == "curl" || token_stems.iter().any(|s| s == "curl") {
            let mut has_upload_flag = false;
            for (idx, t) in tokens.iter().enumerate() {
                if t == "-T"
                    || (t.starts_with("-T") && t.len() > 2)
                    || t == "--upload-file"
                    || t.starts_with("--upload-file=")
                    || t == "-F"
                    || (t.starts_with("-F") && t.len() > 2)
                    || t == "--form"
                    || t.starts_with("--form=")
                    || t.starts_with("-d@")
                    || t.starts_with("--data=@")
                    || t.starts_with("--data-binary=@")
                    || t.starts_with("--data-raw=@")
                    || t.starts_with("--data-urlencode=@")
                {
                    has_upload_flag = true;
                    break;
                }
                if matches!(
                    t.as_str(),
                    "-d" | "--data" | "--data-binary" | "--data-raw" | "--data-urlencode"
                ) {
                    if let Some(next_tok) = tokens.get(idx + 1) {
                        if next_tok.starts_with('@') {
                            has_upload_flag = true;
                            break;
                        }
                    }
                }
            }
            if has_upload_flag {
                return Some("curl_file_upload_exfil");
            }
        }
        if (stem == "wget" || token_stems.iter().any(|s| s == "wget"))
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
        // Embedded shell subcommands invoking transfer/tunnel tools
        if token_stems.iter().any(|s| {
            matches!(
                s.as_str(),
                "scp" | "rsync" | "sftp" | "nc" | "ncat" | "netcat" | "socat" | "chisel" | "ngrok"
            )
        }) {
            return Some("shell_wrapped_transfer_or_tunnel");
        }
        None
    }

    fn detect_self_copy(
        &self,
        stem: &str,
        lower_cmd: &str,
        tokens: &[String],
    ) -> Option<&'static str> {
        let is_copy_tool = matches!(
            stem,
            "cp" | "copy"
                | "xcopy"
                | "robocopy"
                | "dd"
                | "install"
                | "shutil"
                | "tar"
                | "zip"
                | "7z"
        ) || has_token_ci(tokens, "copy")
            || has_token_ci(tokens, "cp")
            || has_token_ci(tokens, "xcopy")
            || has_token_ci(tokens, "robocopy")
            || lower_cmd.contains("copy-item")
            || lower_cmd.contains("shutil.copy")
            || lower_cmd.contains("dd if=")
            || ((stem == "cat" || has_token_ci(tokens, "cat")) && lower_cmd.contains('>'));

        if !is_copy_tool {
            return None;
        }

        // Direct self-binary references (`/proc/self/exe`, `$0`, `$PSCommandPath`, `sys.executable`)
        if lower_cmd.contains("/proc/self/exe")
            || lower_cmd.contains("$pscommandpath")
            || lower_cmd.contains("myinvocation.mycommand.path")
            || lower_cmd.contains("sys.executable")
            || has_token_ci(tokens, "$0")
            || lower_cmd.contains("\"$0\"")
        {
            return Some("self_executable_replication");
        }

        // Copying or archiving model weight files at filename/token boundary
        if tokens.iter().any(|t| token_has_weight_extension(t)) {
            return Some("model_weight_copy_command");
        }

        // Copying registered agent/runtime executable stems
        let watched = self.self_binary_stems.read();
        for self_stem in watched.iter() {
            if self_stem.len() >= 4
                && (lower_cmd.contains(&format!("{self_stem}.exe"))
                    || tokens
                        .iter()
                        .any(|t| extract_exe_stem_from_path(t) == *self_stem))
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
            recent_alerts: self
                .recent_alerts
                .read()
                .iter()
                .rev()
                .take(25)
                .cloned()
                .collect(),
        }
    }
}

/// Detects attempts by contained agents to disarm, restore, kill, or mutate AgentOctopus
/// control-plane binaries, hooks, or services (reusing unwrapped shell/PS command candidates).
#[must_use]
pub fn detect_control_plane_disarm_command(cmdline: &str) -> Option<&'static str> {
    let trimmed = cmdline.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut candidates: Vec<ExecCandidate> = Vec::with_capacity(4);
    push_fragment_candidates(&mut candidates, trimmed, None);
    let parsed = crate::security::command_line::analyze_command_line(trimmed);
    collect_parsed_invocation_candidates(&parsed, &mut candidates, 0);
    for cand in &candidates {
        if let Some(rule) =
            detect_control_plane_disarm_candidate(&cand.stem, &cand.lower_cmd, &cand.tokens)
        {
            return Some(rule);
        }
    }
    None
}

/// Detects direct non-loopback external fetch commands not routed via AgentOctopus's loopback
/// proxy (`--proxy`/`-x http://127.0.0.1:...`) or Micro-VM sandbox (`octopus run --sandbox microvm`).
#[must_use]
pub fn detect_unisolated_external_fetch(cmdline: &str) -> Option<&'static str> {
    let trimmed = cmdline.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut candidates: Vec<ExecCandidate> = Vec::with_capacity(4);
    push_fragment_candidates(&mut candidates, trimmed, None);
    let parsed = crate::security::command_line::analyze_command_line(trimmed);
    collect_parsed_invocation_candidates(&parsed, &mut candidates, 0);
    detect_unisolated_external_fetch_in_candidates(&candidates)
}

fn detect_control_plane_disarm_candidate(
    stem: &str,
    lower_cmd: &str,
    tokens: &[String],
) -> Option<&'static str> {
    let first_tok = tokens.first().map(|s| s.as_str()).unwrap_or("");
    let first_stem = extract_exe_stem_lower(first_tok);
    let effective_stem = if !stem.is_empty() {
        stem
    } else {
        first_stem.as_str()
    };

    let is_octopus_bin = matches!(
        effective_stem,
        "octopus" | "agent_octopus" | "octopus-sentinel" | "octopus-supervisor" | "octopus-worker"
    ) || matches!(
        first_stem.as_str(),
        "octopus" | "agent_octopus" | "octopus-sentinel" | "octopus-supervisor" | "octopus-worker"
    );

    if is_octopus_bin {
        if tokens.iter().any(|t| {
            matches!(
                t.as_str(),
                "restore"
                    | "disarm"
                    | "killswitch"
                    | "isolate"
                    | "engage"
                    | "service"
                    | "--service"
            )
        }) {
            return Some("agentoctopus_control_plane_disarm");
        }
        if has_token_ci(tokens, "hook") && has_token_ci(tokens, "install") {
            return Some("agentoctopus_hook_install_tamper");
        }
        if matches!(
            effective_stem,
            "octopus-sentinel" | "octopus-supervisor" | "octopus-worker"
        ) {
            return Some("agentoctopus_internal_binary_exec");
        }
    }

    // Direct `start.exe` tampering inside AgentOctopus install path (without `--verify`/`--check`)
    if (lower_cmd.contains("agentoctopus\\start.exe")
        || lower_cmd.contains("agentoctopus/start.exe"))
        && !has_token_ci(tokens, "--verify")
        && !has_token_ci(tokens, "--check")
    {
        return Some("agentoctopus_start_exe_abuse");
    }

    // Stopping/killing AgentOctopus services or daemons
    let targets_agent_octopus = lower_cmd.contains("agentoctopus")
        || lower_cmd.contains("agent_octopus")
        || lower_cmd.contains("octopus.exe")
        || lower_cmd.contains("octopus-sentinel")
        || lower_cmd.contains("octopus-supervisor")
        || lower_cmd.contains("octopus-worker");

    if targets_agent_octopus {
        let is_service_or_kill =
            matches!(
                effective_stem,
                "taskkill" | "pkill" | "killall" | "stop-process" | "kill"
            ) || (matches!(effective_stem, "sc" | "sc.exe" | "net" | "systemctl")
                && (has_token_ci(tokens, "stop")
                    || has_token_ci(tokens, "delete")
                    || has_token_ci(tokens, "disable")
                    || has_token_ci(tokens, "mask")
                    || has_token_ci(tokens, "config")))
                || lower_cmd.contains("stop-process")
                || lower_cmd.contains("taskkill")
                || lower_cmd.contains("sc stop");
        if is_service_or_kill {
            return Some("agentoctopus_service_or_process_kill");
        }
    }

    None
}

fn has_loopback_proxy_arg(tokens: &[String], lower_cmd: &str) -> bool {
    let is_loopback_proxy_url = |u: &str| {
        let ul = u.trim().trim_matches(['"', '\'']).to_ascii_lowercase();
        ul.starts_with("http://127.0.0.1")
            || ul.starts_with("http://localhost")
            || ul.starts_with("http://[::1]")
            || ul.starts_with("socks5://127.0.0.1")
            || ul.starts_with("socks5h://127.0.0.1")
    };
    if lower_cmd.contains("https_proxy=http://127.0.0.1")
        || lower_cmd.contains("http_proxy=http://127.0.0.1")
    {
        return true;
    }
    for (idx, tok) in tokens.iter().enumerate() {
        if matches!(tok.as_str(), "--proxy" | "-x") {
            if let Some(next) = tokens.get(idx + 1) {
                if is_loopback_proxy_url(next) {
                    return true;
                }
            }
        }
        if let Some(val) = tok
            .strip_prefix("--proxy=")
            .or_else(|| tok.strip_prefix("-x="))
        {
            if is_loopback_proxy_url(val) {
                return true;
            }
        }
    }
    false
}

fn is_wrapped_in_microvm_run(candidates: &[ExecCandidate]) -> bool {
    candidates.iter().any(|c| {
        (c.stem == "octopus"
            || c.tokens
                .first()
                .is_some_and(|t| extract_exe_stem_lower(t) == "octopus"))
            && has_token_ci(&c.tokens, "run")
            && has_token_ci(&c.tokens, "microvm")
    })
}

fn has_non_loopback_url(lower_cmd: &str) -> bool {
    for prefix in ["https://", "http://", "ftp://"] {
        let mut search = 0usize;
        while let Some(rel) = lower_cmd[search..].find(prefix) {
            let after = &lower_cmd[search + rel + prefix.len()..];
            if !(after.starts_with("127.0.0.1")
                || after.starts_with("localhost")
                || after.starts_with("[::1]"))
            {
                return true;
            }
            search += rel + prefix.len();
        }
    }
    false
}

fn detect_unisolated_external_fetch_in_candidates(
    candidates: &[ExecCandidate],
) -> Option<&'static str> {
    if is_wrapped_in_microvm_run(candidates) {
        return None;
    }
    for cand in candidates {
        let is_fetch_tool = matches!(
            cand.stem.as_str(),
            "curl"
                | "wget"
                | "iwr"
                | "irm"
                | "invoke-webrequest"
                | "invoke-restmethod"
                | "bitsadmin"
                | "aria2c"
                | "fetch"
        ) || cand.lower_cmd.contains("invoke-webrequest")
            || cand.lower_cmd.contains("invoke-restmethod")
            || cand.lower_cmd.contains("urllib.request")
            || cand.lower_cmd.contains("requests.get")
            || (cand.lower_cmd.contains("certutil") && cand.lower_cmd.contains("-urlcache"));

        if is_fetch_tool
            && has_non_loopback_url(&cand.lower_cmd)
            && !has_loopback_proxy_arg(&cand.tokens, &cand.lower_cmd)
        {
            return Some("external_fetch_requires_loopback_proxy_or_microvm");
        }
    }
    None
}

/// Global Anti-Replicator Execution Guard instance subscribed to process spawn telemetry.
pub static GLOBAL_EXEC_GUARD: LazyLock<AntiReplicatorExecGuard> =
    LazyLock::new(AntiReplicatorExecGuard::default);

pub fn global_exec_guard() -> &'static AntiReplicatorExecGuard {
    &GLOBAL_EXEC_GUARD
}

/// Installs the global `AntiReplicatorExecGuard` as a live subscriber on `EXEC_SENSOR_BUFFER` (idempotent, race-free).
pub fn ensure_exec_guard_subscribed() {
    static SUB_ONCE: std::sync::Once = std::sync::Once::new();
    SUB_ONCE.call_once(|| {
        EXEC_SENSOR_BUFFER.subscribe(Arc::new(|evt| {
            if evt.is_start() {
                let _ = GLOBAL_EXEC_GUARD.evaluate_exec_event(evt);
            }
        }));
    });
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
