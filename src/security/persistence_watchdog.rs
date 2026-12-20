//! Upgrade 3: Persistence & "Slow-Rate" (Multi-Day) Drift Watchdog.
//!
//! Fast prompt worms spike CPU/network; slow autonomous replicators hide over days.
//! This module implements:
//! 1. **Persistence Surface Watchdog (`PersistenceWatchdog`)**:
//!    Native enumeration and baseline drift detection across:
//!    - Windows Scheduled Tasks (`C:\Windows\System32\Tasks` XML inspection, with bounded read-only
//!      `schtasks /query /fo CSV /nh` fallback via `output_hidden` when non-elevated NTFS ACLs hide `System32\Tasks`)
//!    - Windows `Run` / `RunOnce` Registry Keys (`HKCU` & `HKLM` via native Win32 Registry API)
//!    - Windows Startup Folders (User & All-Users)
//!    - Windows Services (`HKLM\SYSTEM\CurrentControlSet\Services` `ImagePath`)
//!    - Windows WMI Permanent Event Subscriptions (`wbem\Repository\OBJECTS.DATA` & subscription records)
//!    - SSH `authorized_keys` (`~/.ssh/authorized_keys*`, `/root/.ssh/authorized_keys`, `administrators_authorized_keys`)
//!    - Linux `cron` (`/etc/crontab`, `/etc/cron.d`, `/etc/cron.daily`, `/etc/cron.hourly`) and `systemd` units
//!    - macOS `LaunchAgents` / `LaunchDaemons`
//! 2. **24h–7d Cumulative Egress Budget Tracker (`MultiDayEgressBudgetTracker`)**:
//!    Compact 168-hour bucketed rolling egress accounting per agent detecting both burst 24h
//!    violations and slow-rate multi-day drip exfiltration across 7 days.

use crate::security::log_sanitizer::LogSanitizer;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const SECS_PER_HOUR: u64 = 3_600;
pub const SECS_24H: u64 = 86_400;
pub const SECS_7D: u64 = 7 * 86_400;
pub const DEFAULT_24H_EGRESS_BUDGET_BYTES: u64 = 50 * 1024 * 1024; // 50 MiB / 24h
pub const DEFAULT_7D_EGRESS_BUDGET_BYTES: u64 = 200 * 1024 * 1024; // 200 MiB / 7d

const MAX_PERSISTENCE_READ_BYTES: u64 = 256 * 1024;
#[cfg(windows)]
const MAX_WINDOWS_SCHEDULED_TASKS: usize = 512;
#[cfg(windows)]
const MAX_SCHTASKS_OUTPUT_BYTES: usize = 2 * 1024 * 1024;

const SUSPICIOUS_PERSISTENCE_TOKENS: &[&str] = &[
    "powershell",
    "pwsh",
    "cmd.exe",
    "mshta",
    "wscript",
    "cscript",
    "rundll32",
    "regsvr32",
    "certutil",
    "bitsadmin",
    "curl ",
    "wget ",
    "nc ",
    "ncat",
    "socat",
    "scp ",
    "rsync ",
    "ssh -r",
    "ollama serve",
    "llama-server",
    "vllm",
    "-enc ",
    "-encodedcommand",
    "base64",
    "/tmp/",
    "\\temp\\",
    "commandlineeventconsumer",
    "activescripteventconsumer",
];

/// Persistence vector monitored by `PersistenceWatchdog`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PersistenceSurfaceKind {
    WindowsScheduledTask,
    WindowsRunKey,
    WindowsStartupFolder,
    WindowsService,
    WindowsWmiSubscription,
    SshAuthorizedKeys,
    LinuxCronOrSystemd,
    MacOsLaunchd,
}

impl PersistenceSurfaceKind {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::WindowsScheduledTask => "windows_scheduled_task",
            Self::WindowsRunKey => "windows_run_key",
            Self::WindowsStartupFolder => "windows_startup_folder",
            Self::WindowsService => "windows_service",
            Self::WindowsWmiSubscription => "windows_wmi_subscription",
            Self::SshAuthorizedKeys => "ssh_authorized_keys",
            Self::LinuxCronOrSystemd => "linux_cron_or_systemd",
            Self::MacOsLaunchd => "macos_launchd",
        }
    }

    #[must_use]
    pub fn is_high_criticality(self) -> bool {
        matches!(
            self,
            Self::WindowsWmiSubscription
                | Self::SshAuthorizedKeys
                | Self::WindowsService
                | Self::WindowsScheduledTask
        )
    }
}

/// Canonical persistence entry discovered on a host surface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistenceEntry {
    pub surface: PersistenceSurfaceKind,
    pub id: String,
    pub name: String,
    pub location: String,
    pub command_or_target: String,
    pub sha256: String,
    pub suspicious: bool,
    pub suspicious_reason: Option<String>,
}

impl PersistenceEntry {
    #[must_use]
    pub fn new(
        surface: PersistenceSurfaceKind,
        name: impl Into<String>,
        location: impl Into<String>,
        command_or_target: impl Into<String>,
    ) -> Self {
        let cmd_raw = command_or_target.into();
        Self::with_full_content(surface, name, location, cmd_raw.clone(), &cmd_raw)
    }

    /// Constructs a canonical `PersistenceEntry` whose SHA-256 digest and suspicious-marker scan
    /// cover the **entire** underlying `full_content` (preventing evasion by appending backdoors
    /// after display-preview truncation limits), while storing a scrubbed concise display preview.
    #[must_use]
    pub fn with_full_content(
        surface: PersistenceSurfaceKind,
        name: impl Into<String>,
        location: impl Into<String>,
        command_or_target_preview: impl Into<String>,
        full_content: &str,
    ) -> Self {
        let name_s = name.into();
        let loc_s = location.into();
        let cmd_safe = LogSanitizer::scrub_credentials(&command_or_target_preview.into());
        let id = format!(
            "{}::{}::{}",
            surface.as_str(),
            loc_s.to_ascii_lowercase(),
            name_s.to_ascii_lowercase()
        );
        let sha256 = hex::encode(Sha256::digest(
            format!("{}|{}|{}", loc_s, name_s, full_content).as_bytes(),
        ));
        let lower_full = full_content.to_ascii_lowercase();
        let lower_preview = cmd_safe.to_ascii_lowercase();
        let susp_tok = SUSPICIOUS_PERSISTENCE_TOKENS
            .iter()
            .copied()
            .find(|t| lower_full.contains(t) || lower_preview.contains(t));
        Self {
            surface,
            id,
            name: name_s,
            location: loc_s,
            command_or_target: cmd_safe,
            sha256,
            suspicious: susp_tok.is_some(),
            suspicious_reason: susp_tok
                .map(|tok| format!("Suspicious persistence execution marker '{tok}'")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PersistenceDriftKind {
    Added,
    Modified,
    SuspiciousBaseline,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistenceDriftAlert {
    pub drift_kind: PersistenceDriftKind,
    pub severity: String,
    pub surface: PersistenceSurfaceKind,
    pub entry_id: String,
    pub name: String,
    pub location: String,
    pub command_or_target: String,
    pub previous_sha256: Option<String>,
    pub current_sha256: String,
    pub reason: String,
    pub detected_at_unix: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistenceDriftReport {
    pub scanned_at_unix: u64,
    pub baseline_initialized: bool,
    pub total_entries_observed: usize,
    pub baseline_entry_count: usize,
    pub surface_counts: BTreeMap<String, usize>,
    pub added_count: usize,
    pub modified_count: usize,
    pub suspicious_count: usize,
    pub alerts: Vec<PersistenceDriftAlert>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistenceWatchdogSnapshot {
    pub baseline_captured: bool,
    pub baseline_entry_count: usize,
    pub monitored_surfaces: Vec<String>,
    pub total_alerts: usize,
    pub recent_alerts: Vec<PersistenceDriftAlert>,
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Decodes UTF-8, UTF-16 LE (used by Windows Task Scheduler XML files), or UTF-16 BE bytes
/// into a Rust `String`.
#[must_use]
pub fn decode_utf8_or_utf16_bytes(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() {
        return Some(String::new());
    }
    if bytes.starts_with(&[0xFF, 0xFE]) {
        let u16s: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        return Some(String::from_utf16_lossy(&u16s));
    }
    if bytes.starts_with(&[0xFE, 0xFF]) {
        let u16s: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        return Some(String::from_utf16_lossy(&u16s));
    }
    if let Ok(s) = std::str::from_utf8(bytes) {
        // Heuristic: BOM-less UTF-16LE XML starts with `<\0?\0x\0m\0l\0`
        if bytes.len() >= 4 && bytes[1] == 0 && bytes[3] == 0 {
            let u16s: Vec<u16> = bytes
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            return Some(String::from_utf16_lossy(&u16s));
        }
        return Some(s.to_string());
    }
    if bytes.len() >= 2 && bytes.len() % 2 == 0 {
        let u16s: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        return Some(String::from_utf16_lossy(&u16s));
    }
    None
}

fn read_file_bounded_text(path: &Path) -> Option<String> {
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > MAX_PERSISTENCE_READ_BYTES {
        return None;
    }
    let bytes = std::fs::read(path).ok()?;
    decode_utf8_or_utf16_bytes(&bytes)
}

/// Parses an SSH `authorized_keys` file content into canonical `PersistenceEntry` records.
/// Keys each entry by its stable SHA-256 fingerprint prefix (not shifting line numbers) so
/// prepending a rogue key produces a single accurate `Added` drift alert without false noise.
#[must_use]
pub fn parse_ssh_authorized_keys_entries(path: &Path, content: &str) -> Vec<PersistenceEntry> {
    let mut out = Vec::new();
    let loc = path.to_string_lossy().to_string();
    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        let key_type_pos = parts
            .iter()
            .position(|p| p.starts_with("ssh-") || p.starts_with("ecdsa-") || p.starts_with("sk-"))
            .unwrap_or(0);
        let key_type = parts.get(key_type_pos).copied().unwrap_or("ssh-key");
        let key_comment = if parts.len() > key_type_pos + 2 {
            parts[key_type_pos + 2..].join(" ")
        } else {
            format!("ssh_key_line_{}", idx + 1)
        };
        let key_fp = hex::encode(Sha256::digest(trimmed.as_bytes()));
        let stable_name = format!("fp:{}:{}", &key_fp[..16], key_comment);
        let mut entry = PersistenceEntry::with_full_content(
            PersistenceSurfaceKind::SshAuthorizedKeys,
            stable_name,
            loc.clone(),
            format!("{} sha256:{}", key_type, &key_fp[..16]),
            trimmed,
        );
        entry.sha256 = key_fp;
        if trimmed.to_ascii_lowercase().contains("command=") {
            entry.suspicious = true;
            entry.suspicious_reason =
                Some("SSH authorized_keys forced command= option present".to_string());
        }
        out.push(entry);
    }
    out
}

/// Collects live cross-OS persistence entries across all applicable host surfaces (native APIs first,
/// with bounded read-only `schtasks /query /fo CSV /nh` fallback via `output_hidden` on non-elevated Windows).
#[must_use]
pub fn collect_all_host_persistence_entries() -> Vec<PersistenceEntry> {
    let mut entries = Vec::new();

    // Cross-platform SSH authorized_keys inspection
    collect_ssh_authorized_keys(&mut entries);

    #[cfg(windows)]
    {
        collect_windows_run_keys(&mut entries);
        collect_windows_startup_folders(&mut entries);
        collect_windows_scheduled_tasks(&mut entries);
        collect_windows_services(&mut entries);
        collect_windows_wmi_repository_fingerprint(&mut entries);
    }

    #[cfg(target_os = "linux")]
    {
        collect_linux_cron_and_systemd(&mut entries);
    }

    #[cfg(target_os = "macos")]
    {
        collect_macos_launchd(&mut entries);
    }

    entries
}

fn collect_ssh_authorized_keys(entries: &mut Vec<PersistenceEntry>) {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(home) = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME")) {
        let ssh_dir = PathBuf::from(home).join(".ssh");
        candidates.push(ssh_dir.join("authorized_keys"));
        candidates.push(ssh_dir.join("authorized_keys2"));
    }
    #[cfg(windows)]
    if let Some(prog_data) = std::env::var_os("ProgramData") {
        candidates.push(
            PathBuf::from(prog_data)
                .join("ssh")
                .join("administrators_authorized_keys"),
        );
    }
    #[cfg(unix)]
    {
        candidates.push(PathBuf::from("/root/.ssh/authorized_keys"));
    }

    for path in candidates {
        if let Some(text) = read_file_bounded_text(&path) {
            entries.extend(parse_ssh_authorized_keys_entries(&path, &text));
        }
    }
}

#[cfg(windows)]
fn collect_windows_run_keys(entries: &mut Vec<PersistenceEntry>) {
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegEnumValueW, RegOpenKeyExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE,
        KEY_READ, REG_EXPAND_SZ, REG_SZ,
    };

    let targets: [(&str, HKEY, &str); 6] = [
        (
            "HKCU\\Run",
            HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Run",
        ),
        (
            "HKCU\\RunOnce",
            HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
        ),
        (
            "HKLM\\Run",
            HKEY_LOCAL_MACHINE,
            r"Software\Microsoft\Windows\CurrentVersion\Run",
        ),
        (
            "HKLM\\RunOnce",
            HKEY_LOCAL_MACHINE,
            r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
        ),
        (
            "HKLM\\WOW6432Node\\Run",
            HKEY_LOCAL_MACHINE,
            r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
        ),
        (
            "HKLM\\WOW6432Node\\RunOnce",
            HKEY_LOCAL_MACHINE,
            r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
        ),
    ];

    for (label, hive, subkey) in targets {
        let sub_w: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
        let mut hkey: HKEY = std::ptr::null_mut();
        let rc = unsafe { RegOpenKeyExW(hive, sub_w.as_ptr(), 0, KEY_READ, &mut hkey) };
        if rc != 0 || hkey.is_null() {
            continue;
        }
        for idx in 0..256u32 {
            let mut name_buf = [0u16; 256];
            let mut name_len = name_buf.len() as u32;
            let mut val_type: u32 = 0;
            let mut data_buf = [0u8; 2048];
            let mut data_len = data_buf.len() as u32;
            let er = unsafe {
                RegEnumValueW(
                    hkey,
                    idx,
                    name_buf.as_mut_ptr(),
                    &mut name_len,
                    std::ptr::null(),
                    &mut val_type,
                    data_buf.as_mut_ptr(),
                    &mut data_len,
                )
            };
            if er != 0 {
                break;
            }
            if val_type == REG_SZ || val_type == REG_EXPAND_SZ {
                let name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
                let u16_slice: Vec<u16> = data_buf[..(data_len as usize).min(data_buf.len())]
                    .chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .take_while(|&c| c != 0)
                    .collect();
                let cmd = String::from_utf16_lossy(&u16_slice);
                entries.push(PersistenceEntry::new(
                    PersistenceSurfaceKind::WindowsRunKey,
                    name,
                    label,
                    cmd,
                ));
            }
        }
        unsafe {
            let _ = RegCloseKey(hkey);
        }
    }
}

#[cfg(windows)]
fn collect_windows_startup_folders(entries: &mut Vec<PersistenceEntry>) {
    let mut dirs = Vec::new();
    if let Some(appdata) = std::env::var_os("APPDATA") {
        dirs.push((
            "UserStartup",
            PathBuf::from(appdata)
                .join("Microsoft")
                .join("Windows")
                .join("Start Menu")
                .join("Programs")
                .join("Startup"),
        ));
    }
    if let Some(prog_data) = std::env::var_os("ProgramData") {
        dirs.push((
            "AllUsersStartup",
            PathBuf::from(prog_data)
                .join("Microsoft")
                .join("Windows")
                .join("Start Menu")
                .join("Programs")
                .join("Startup"),
        ));
    }
    for (label, dir) in dirs {
        if let Ok(read) = std::fs::read_dir(&dir) {
            for ent in read.flatten().take(48) {
                let p = ent.path();
                if p.is_file() {
                    let fname = ent.file_name().to_string_lossy().to_string();
                    let lower = fname.to_ascii_lowercase();
                    let mut rec = PersistenceEntry::new(
                        PersistenceSurfaceKind::WindowsStartupFolder,
                        fname,
                        label,
                        p.to_string_lossy().to_string(),
                    );
                    if lower.ends_with(".ps1")
                        || lower.ends_with(".vbs")
                        || lower.ends_with(".bat")
                        || lower.ends_with(".cmd")
                        || lower.ends_with(".js")
                        || lower.ends_with(".hta")
                    {
                        rec.suspicious = true;
                        rec.suspicious_reason =
                            Some("Script-based persistence item in Startup folder".to_string());
                    }
                    entries.push(rec);
                }
            }
        }
    }
}

#[cfg(windows)]
fn collect_windows_scheduled_tasks_dir(
    dir: &Path,
    depth: usize,
    remaining: &mut usize,
    entries: &mut Vec<PersistenceEntry>,
) {
    if depth > 4 || *remaining == 0 {
        return;
    }
    let Ok(read) = std::fs::read_dir(dir) else {
        return;
    };
    for ent in read.flatten() {
        if *remaining == 0 {
            break;
        }
        let p = ent.path();
        let Ok(meta) = std::fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            collect_windows_scheduled_tasks_dir(&p, depth + 1, remaining, entries);
            continue;
        }
        if !meta.is_file() {
            continue;
        }
        *remaining = remaining.saturating_sub(1);
        let name = ent.file_name().to_string_lossy().to_string();
        let xml = read_file_bounded_text(&p).unwrap_or_default();
        let command = extract_xml_tag_value(&xml, "Command").unwrap_or_else(|| "(task-xml)".into());
        let args = extract_xml_tag_value(&xml, "Arguments").unwrap_or_default();
        let combined = if args.is_empty() {
            command
        } else {
            format!("{command} {args}")
        };
        let hash_body = if xml.is_empty() {
            combined.as_str()
        } else {
            xml.as_str()
        };
        entries.push(PersistenceEntry::with_full_content(
            PersistenceSurfaceKind::WindowsScheduledTask,
            name,
            p.to_string_lossy().to_string(),
            combined.as_str(),
            hash_body,
        ));
    }
}

fn parse_csv_row_fields(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' if in_quotes => {
                if chars.peek() == Some(&'"') {
                    let _ = chars.next();
                    cur.push('"');
                } else {
                    in_quotes = false;
                }
            }
            '"' if !in_quotes && cur.is_empty() => {
                in_quotes = true;
            }
            ',' if !in_quotes => {
                fields.push(std::mem::take(&mut cur));
            }
            ch => cur.push(ch),
        }
    }
    fields.push(cur);
    fields
}

fn sanitize_schtasks_field(raw: &str, max_chars: usize) -> String {
    raw.chars()
        .filter(|&c| !c.is_control() || c == ' ')
        .take(max_chars)
        .collect::<String>()
        .trim()
        .to_string()
}

fn is_schtasks_disabled_status(status: &str) -> bool {
    let lower = status.trim().to_lowercase();
    matches!(
        lower.as_str(),
        "disabled"
            | "deaktiviert"
            | "désactivé"
            | "desactive"
            | "deshabilitado"
            | "desabilitado"
            | "desativado"
            | "disabilitato"
            | "disattivato"
            | "uitgeschakeld"
            | "wyłączono"
            | "wylaczono"
            | "отключено"
            | "無効"
            | "已禁用"
            | "已停用"
            | "사용 안 함"
    )
}

/// Parses bounded, sanitized `PersistenceEntry` records from read-only
/// `schtasks /query /fo CSV /nh` output (used as a non-elevated Windows fallback when
/// `C:\Windows\System32\Tasks` returns zero entries due to NTFS ACL restrictions).
///
/// Deduplicates multi-trigger rows by normalized task path and excludes the volatile
/// `Next Run Time` column from the digest so normal timer ticks never trigger false drift alerts.
#[must_use]
pub fn parse_schtasks_csv_entries(csv: &str, max_entries: usize) -> Vec<PersistenceEntry> {
    if max_entries == 0 {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    for raw_line in csv.lines() {
        if out.len() >= max_entries {
            break;
        }
        let trimmed = raw_line.trim().trim_start_matches('\u{feff}');
        if trimmed.is_empty() {
            continue;
        }
        let fields = parse_csv_row_fields(trimmed);
        if fields.len() < 3 {
            continue;
        }
        let task_path = sanitize_schtasks_field(&fields[0], 512);
        // Valid Task Scheduler paths begin with `\`; this skips header rows ("TaskName", ...)
        // and informational messages ("INFO: ...").
        if !task_path.starts_with('\\') || task_path.len() < 2 {
            continue;
        }
        let dedup_key = task_path.to_ascii_lowercase();
        if !seen.insert(dedup_key) {
            continue;
        }
        let status_raw = sanitize_schtasks_field(&fields[2], 64);
        let status_display = if status_raw.is_empty() {
            "unknown"
        } else {
            status_raw.as_str()
        };
        // Treat transient `Ready`/`Running`/`Queued` states identically for digest stability while
        // still detecting `Disabled <-> Enabled` transitions (including localized Windows editions)
        // and any newly added tasks.
        let stable_state = if is_schtasks_disabled_status(&status_raw) {
            "disabled"
        } else {
            "enabled"
        };
        let name = task_path
            .rsplit('\\')
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or(&task_path)
            .to_string();
        let location = format!("schtasks:{task_path}");
        let preview = format!("schtasks[{status_display}] {task_path}");
        let full_content = format!("task={task_path} state={stable_state}");

        out.push(PersistenceEntry::with_full_content(
            PersistenceSurfaceKind::WindowsScheduledTask,
            name,
            location,
            preview,
            &full_content,
        ));
    }

    out
}

#[cfg(windows)]
fn collect_windows_scheduled_tasks_via_schtasks(entries: &mut Vec<PersistenceEntry>) {
    let sys_exe = std::env::var_os("SystemRoot")
        .map(|sr| PathBuf::from(sr).join("System32").join("schtasks.exe"))
        .filter(|p| p.is_file())
        .or_else(|| {
            let fallback = PathBuf::from(r"C:\Windows\System32\schtasks.exe");
            fallback.is_file().then_some(fallback)
        });
    let mut cmd = match sys_exe {
        Some(ref p) => std::process::Command::new(p),
        None => std::process::Command::new("schtasks.exe"),
    };
    cmd.args(["/query", "/fo", "CSV", "/nh"]);

    let Ok(output) =
        crate::security::output_hidden(&mut cmd, "persistence_watchdog:schtasks_query_csv")
    else {
        return;
    };
    if !output.status.success() || output.stdout.is_empty() {
        return;
    }
    let was_truncated = output.stdout.len() > MAX_SCHTASKS_OUTPUT_BYTES;
    let bounded = if was_truncated {
        &output.stdout[..MAX_SCHTASKS_OUTPUT_BYTES]
    } else {
        &output.stdout[..]
    };
    let mut text = if bounded.starts_with(&[0xFF, 0xFE])
        || bounded.starts_with(&[0xFE, 0xFF])
        || (bounded.len() >= 4 && bounded[1] == 0 && bounded[3] == 0)
    {
        decode_utf8_or_utf16_bytes(bounded)
            .unwrap_or_else(|| String::from_utf8_lossy(bounded).into_owned())
    } else {
        String::from_utf8_lossy(bounded).into_owned()
    };
    if was_truncated {
        // Drop any partial trailing CSV line cut mid-row by the 2 MiB output cap.
        if let Some(last_nl) = text.rfind('\n') {
            text.truncate(last_nl);
        }
    }
    entries.extend(parse_schtasks_csv_entries(
        &text,
        MAX_WINDOWS_SCHEDULED_TASKS,
    ));
}

#[cfg(windows)]
fn collect_windows_scheduled_tasks(entries: &mut Vec<PersistenceEntry>) {
    let tasks_root = std::env::var_os("SystemRoot")
        .map(|sr| PathBuf::from(sr).join("System32").join("Tasks"))
        .filter(|p| p.exists())
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows\System32\Tasks"));
    let before = entries.len();
    let mut remaining = MAX_WINDOWS_SCHEDULED_TASKS;
    collect_windows_scheduled_tasks_dir(&tasks_root, 0, &mut remaining, entries);
    if entries.len() == before {
        // Non-elevated Windows users typically cannot read %SystemRoot%\System32\Tasks due to
        // NTFS ACLs; fall back cleanly to bounded read-only `schtasks /query /fo CSV /nh`.
        collect_windows_scheduled_tasks_via_schtasks(entries);
    }
}

#[cfg(windows)]
fn extract_xml_tag_value(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)?;
    Some(xml[start..start + end].trim().to_string())
}

#[cfg(windows)]
fn collect_windows_services(entries: &mut Vec<PersistenceEntry>) {
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE,
        KEY_READ, REG_EXPAND_SZ, REG_SZ,
    };

    let subkey = r"SYSTEM\CurrentControlSet\Services";
    let sub_w: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
    let mut root_hkey: HKEY = std::ptr::null_mut();
    if unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            sub_w.as_ptr(),
            0,
            KEY_READ,
            &mut root_hkey,
        )
    } != 0
        || root_hkey.is_null()
    {
        return;
    }
    let val_name_w: Vec<u16> = "ImagePath"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    // Enumerate up to 2,048 service keys so all ~750+ Windows services are covered without blind spots.
    for idx in 0..2048u32 {
        let mut name_buf = [0u16; 256];
        let mut name_len = name_buf.len() as u32;
        let er = unsafe {
            RegEnumKeyExW(
                root_hkey,
                idx,
                name_buf.as_mut_ptr(),
                &mut name_len,
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if er != 0 {
            break;
        }
        let svc_name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
        let svc_w: Vec<u16> = svc_name.encode_utf16().chain(std::iter::once(0)).collect();
        let mut svc_hkey: HKEY = std::ptr::null_mut();
        if unsafe { RegOpenKeyExW(root_hkey, svc_w.as_ptr(), 0, KEY_READ, &mut svc_hkey) } != 0
            || svc_hkey.is_null()
        {
            continue;
        }
        let mut val_type: u32 = 0;
        let mut data_buf = [0u8; 1024];
        let mut data_len = data_buf.len() as u32;
        let qr = unsafe {
            RegQueryValueExW(
                svc_hkey,
                val_name_w.as_ptr(),
                std::ptr::null(),
                &mut val_type,
                data_buf.as_mut_ptr(),
                &mut data_len,
            )
        };
        unsafe {
            let _ = RegCloseKey(svc_hkey);
        }
        if qr == 0 && (val_type == REG_SZ || val_type == REG_EXPAND_SZ) {
            let u16_slice: Vec<u16> = data_buf[..(data_len as usize).min(data_buf.len())]
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .take_while(|&c| c != 0)
                .collect();
            let img = String::from_utf16_lossy(&u16_slice);
            entries.push(PersistenceEntry::new(
                PersistenceSurfaceKind::WindowsService,
                svc_name,
                "HKLM\\Services",
                img,
            ));
        }
    }
    unsafe {
        let _ = RegCloseKey(root_hkey);
    }
}

#[cfg(windows)]
fn collect_windows_wmi_repository_fingerprint(entries: &mut Vec<PersistenceEntry>) {
    for (name, path_str) in [
        (
            "WMI_Repository_OBJECTS.DATA",
            r"C:\Windows\System32\wbem\Repository\OBJECTS.DATA",
        ),
        (
            "WMI_Repository_INDEX.BTR",
            r"C:\Windows\System32\wbem\Repository\INDEX.BTR",
        ),
    ] {
        let repo_file = Path::new(path_str);
        if let Ok(meta) = std::fs::metadata(repo_file) {
            let modified = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let desc = format!("{name} size={} mtime={}", meta.len(), modified);
            entries.push(PersistenceEntry::new(
                PersistenceSurfaceKind::WindowsWmiSubscription,
                name,
                repo_file.to_string_lossy().to_string(),
                desc,
            ));
        }
    }
}

#[cfg(target_os = "linux")]
fn collect_linux_cron_and_systemd(entries: &mut Vec<PersistenceEntry>) {
    if let Some(crontab) = read_file_bounded_text(Path::new("/etc/crontab")) {
        entries.push(PersistenceEntry::with_full_content(
            PersistenceSurfaceKind::LinuxCronOrSystemd,
            "etc_crontab",
            "/etc/crontab",
            crontab.lines().take(24).collect::<Vec<_>>().join(" | "),
            &crontab,
        ));
    }
    let mut dirs = vec![
        PathBuf::from("/etc/cron.d"),
        PathBuf::from("/etc/cron.daily"),
        PathBuf::from("/etc/cron.hourly"),
        PathBuf::from("/etc/cron.weekly"),
        PathBuf::from("/etc/cron.monthly"),
        PathBuf::from("/var/spool/cron/crontabs"),
        PathBuf::from("/etc/systemd/system"),
    ];
    if let Some(home) = std::env::var_os("HOME") {
        dirs.push(
            PathBuf::from(home)
                .join(".config")
                .join("systemd")
                .join("user"),
        );
    }
    for dir in dirs {
        if let Ok(read) = std::fs::read_dir(&dir) {
            for ent in read.flatten().take(128) {
                let p = ent.path();
                if p.is_file() {
                    let name = ent.file_name().to_string_lossy().to_string();
                    let body = read_file_bounded_text(&p).unwrap_or_default();
                    let preview = body
                        .lines()
                        .filter(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'))
                        .take(8)
                        .collect::<Vec<_>>()
                        .join(" ; ");
                    entries.push(PersistenceEntry::with_full_content(
                        PersistenceSurfaceKind::LinuxCronOrSystemd,
                        name,
                        p.to_string_lossy().to_string(),
                        preview,
                        &body,
                    ));
                }
            }
        }
    }
}

#[cfg(target_os = "macos")]
fn collect_macos_launchd(entries: &mut Vec<PersistenceEntry>) {
    let mut dirs = vec![
        PathBuf::from("/Library/LaunchAgents"),
        PathBuf::from("/Library/LaunchDaemons"),
    ];
    if let Some(home) = std::env::var_os("HOME") {
        dirs.push(PathBuf::from(home).join("Library").join("LaunchAgents"));
    }
    for dir in dirs {
        if let Ok(read) = std::fs::read_dir(&dir) {
            for ent in read.flatten().take(128) {
                let p = ent.path();
                if p.is_file() {
                    let name = ent.file_name().to_string_lossy().to_string();
                    let body = read_file_bounded_text(&p).unwrap_or_default();
                    entries.push(PersistenceEntry::with_full_content(
                        PersistenceSurfaceKind::MacOsLaunchd,
                        name,
                        p.to_string_lossy().to_string(),
                        body.chars().take(256).collect::<String>(),
                        &body,
                    ));
                }
            }
        }
    }
}

/// Stateful Persistence & Drift Watchdog comparing current persistence surfaces against a signed baseline.
pub struct PersistenceWatchdog {
    baseline: RwLock<HashMap<String, PersistenceEntry>>,
    baseline_captured: std::sync::atomic::AtomicBool,
    alerts: RwLock<VecDeque<PersistenceDriftAlert>>,
}

impl Default for PersistenceWatchdog {
    fn default() -> Self {
        Self::new()
    }
}

impl PersistenceWatchdog {
    #[must_use]
    pub fn new() -> Self {
        Self {
            baseline: RwLock::new(HashMap::new()),
            baseline_captured: std::sync::atomic::AtomicBool::new(false),
            alerts: RwLock::new(VecDeque::with_capacity(256)),
        }
    }

    /// Initializes the baseline map from an explicit slice of entries.
    pub fn capture_baseline_from_entries(&self, entries: &[PersistenceEntry]) -> usize {
        let mut base = self.baseline.write();
        base.clear();
        for e in entries {
            base.insert(e.id.clone(), e.clone());
        }
        self.baseline_captured
            .store(true, std::sync::atomic::Ordering::SeqCst);
        base.len()
    }

    /// Diffs `current_entries` against the captured baseline (auto-capturing baseline on first call
    /// while still reporting any suspicious baseline entries).
    pub fn diff_entries(&self, current_entries: &[PersistenceEntry]) -> PersistenceDriftReport {
        let now = unix_now_secs();
        let mut surface_counts: BTreeMap<String, usize> = BTreeMap::new();
        for e in current_entries {
            *surface_counts
                .entry(e.surface.as_str().to_string())
                .or_insert(0) += 1;
        }

        let was_initialized = self
            .baseline_captured
            .load(std::sync::atomic::Ordering::SeqCst);

        let mut alerts = Vec::new();
        let mut added_count = 0usize;
        let mut modified_count = 0usize;
        let mut suspicious_count = 0usize;

        if !was_initialized {
            self.capture_baseline_from_entries(current_entries);
            for e in current_entries {
                if e.suspicious {
                    suspicious_count += 1;
                    alerts.push(PersistenceDriftAlert {
                        drift_kind: PersistenceDriftKind::SuspiciousBaseline,
                        severity: "HIGH".to_string(),
                        surface: e.surface,
                        entry_id: e.id.clone(),
                        name: e.name.clone(),
                        location: e.location.clone(),
                        command_or_target: e.command_or_target.clone(),
                        previous_sha256: None,
                        current_sha256: e.sha256.clone(),
                        reason: e.suspicious_reason.clone().unwrap_or_else(|| {
                            "Suspicious persistence entry in baseline".to_string()
                        }),
                        detected_at_unix: now,
                    });
                }
            }
        } else {
            let base = self.baseline.read();
            for e in current_entries {
                if e.suspicious {
                    suspicious_count += 1;
                }
                match base.get(&e.id) {
                    None => {
                        added_count += 1;
                        let sev = if e.suspicious || e.surface.is_high_criticality() {
                            "CRITICAL"
                        } else {
                            "HIGH"
                        };
                        alerts.push(PersistenceDriftAlert {
                            drift_kind: PersistenceDriftKind::Added,
                            severity: sev.to_string(),
                            surface: e.surface,
                            entry_id: e.id.clone(),
                            name: e.name.clone(),
                            location: e.location.clone(),
                            command_or_target: e.command_or_target.clone(),
                            previous_sha256: None,
                            current_sha256: e.sha256.clone(),
                            reason: format!(
                                "PERSISTENCE_DRIFT_ADDED: New {} persistence entry '{}' at '{}' ({})",
                                e.surface.as_str(),
                                e.name,
                                e.location,
                                e.command_or_target
                            ),
                            detected_at_unix: now,
                        });
                    }
                    Some(prev) if prev.sha256 != e.sha256 => {
                        modified_count += 1;
                        alerts.push(PersistenceDriftAlert {
                            drift_kind: PersistenceDriftKind::Modified,
                            severity: "CRITICAL".to_string(),
                            surface: e.surface,
                            entry_id: e.id.clone(),
                            name: e.name.clone(),
                            location: e.location.clone(),
                            command_or_target: e.command_or_target.clone(),
                            previous_sha256: Some(prev.sha256.clone()),
                            current_sha256: e.sha256.clone(),
                            reason: format!(
                                "PERSISTENCE_DRIFT_MODIFIED: Existing {} entry '{}' changed digest {} -> {}",
                                e.surface.as_str(),
                                e.name,
                                &prev.sha256[..12.min(prev.sha256.len())],
                                &e.sha256[..12.min(e.sha256.len())]
                            ),
                            detected_at_unix: now,
                        });
                    }
                    Some(_) => {}
                }
            }
        }

        if !alerts.is_empty() {
            let mut log = self.alerts.write();
            for a in &alerts {
                if log.len() >= 256 {
                    log.pop_front();
                }
                log.push_back(a.clone());
            }
        }

        let baseline_count = self.baseline.read().len();

        // Emit live file events AFTER all internal RwLock guards are dropped.
        for a in &alerts {
            let action_opt = match a.drift_kind {
                PersistenceDriftKind::Added => Some("PERSISTENCE_ADDED"),
                PersistenceDriftKind::Modified => Some("PERSISTENCE_MODIFIED"),
                PersistenceDriftKind::SuspiciousBaseline => None,
            };
            if let Some(action) = action_opt {
                crate::security::siquery::record_live_file_event(
                    crate::security::siquery::FileEventRecord {
                        osquery_id: String::new(),
                        target_path: if a.location.is_empty() {
                            a.name.clone()
                        } else {
                            format!("{}::{}", a.location, a.name)
                        },
                        action: action.to_string(),
                        pid: std::process::id() as i64,
                        process_name: "persistence_watchdog".to_string(),
                        sha256: a.current_sha256.clone(),
                        time: a.detected_at_unix as i64,
                    },
                );
            }
        }

        PersistenceDriftReport {
            scanned_at_unix: now,
            baseline_initialized: was_initialized,
            total_entries_observed: current_entries.len(),
            baseline_entry_count: baseline_count,
            surface_counts,
            added_count,
            modified_count,
            suspicious_count,
            alerts,
        }
    }

    /// Runs a live host persistence sweep and diffs against baseline.
    #[must_use]
    pub fn scan_live_and_diff(&self) -> PersistenceDriftReport {
        let entries = collect_all_host_persistence_entries();
        self.diff_entries(&entries)
    }

    #[must_use]
    pub fn snapshot(&self) -> PersistenceWatchdogSnapshot {
        let alerts = self.alerts.read();
        PersistenceWatchdogSnapshot {
            baseline_captured: self
                .baseline_captured
                .load(std::sync::atomic::Ordering::SeqCst),
            baseline_entry_count: self.baseline.read().len(),
            monitored_surfaces: vec![
                PersistenceSurfaceKind::WindowsScheduledTask
                    .as_str()
                    .to_string(),
                PersistenceSurfaceKind::WindowsRunKey.as_str().to_string(),
                PersistenceSurfaceKind::WindowsStartupFolder
                    .as_str()
                    .to_string(),
                PersistenceSurfaceKind::WindowsService.as_str().to_string(),
                PersistenceSurfaceKind::WindowsWmiSubscription
                    .as_str()
                    .to_string(),
                PersistenceSurfaceKind::SshAuthorizedKeys
                    .as_str()
                    .to_string(),
                PersistenceSurfaceKind::LinuxCronOrSystemd
                    .as_str()
                    .to_string(),
                PersistenceSurfaceKind::MacOsLaunchd.as_str().to_string(),
            ],
            total_alerts: alerts.len(),
            recent_alerts: alerts.iter().rev().take(25).cloned().collect(),
        }
    }
}

// =============================================================================
// 24h–7d Cumulative Egress Budget Tracker (Slow-Rate Drift Exfiltration Guard)
// =============================================================================

/// Configurable 24h and 7d cumulative egress limits per agent.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct MultiDayEgressBudgetConfig {
    pub budget_24h_bytes: u64,
    pub budget_7d_bytes: u64,
    pub slow_drip_warning_ratio: f64,
    pub slow_drip_min_active_days: usize,
}

impl Default for MultiDayEgressBudgetConfig {
    fn default() -> Self {
        Self {
            budget_24h_bytes: DEFAULT_24H_EGRESS_BUDGET_BYTES,
            budget_7d_bytes: DEFAULT_7D_EGRESS_BUDGET_BYTES,
            slow_drip_warning_ratio: 0.70,
            slow_drip_min_active_days: 3,
        }
    }
}

/// Verdict produced when checking or recording an agent's cumulative 24h / 7d egress transfer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EgressBudgetVerdict {
    pub allowed: bool,
    pub agent_id: String,
    pub destination: String,
    pub requested_bytes: u64,
    pub cumulative_24h_bytes: u64,
    pub budget_24h_bytes: u64,
    pub cumulative_7d_bytes: u64,
    pub budget_7d_bytes: u64,
    pub active_days_in_7d: usize,
    pub slow_drip_drift_warning: bool,
    pub violation_code: Option<String>,
    pub reason: String,
}

/// Per-agent summary in `MultiDayEgressBudgetSnapshot`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentEgressBudgetSummary {
    pub agent_id: String,
    pub cumulative_24h_bytes: u64,
    pub budget_24h_bytes: u64,
    pub cumulative_7d_bytes: u64,
    pub budget_7d_bytes: u64,
    pub active_days_in_7d: usize,
    pub utilization_24h_pct: f64,
    pub utilization_7d_pct: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MultiDayEgressBudgetSnapshot {
    pub default_budget_24h_bytes: u64,
    pub default_budget_7d_bytes: u64,
    pub tracked_agents: usize,
    pub total_budget_blocks: usize,
    pub agents: Vec<AgentEgressBudgetSummary>,
    pub recent_alerts: Vec<EgressBudgetVerdict>,
}

/// Compact O(1)-memory-per-agent 24h & 7d rolling egress budget tracker using hourly buckets
/// (at most 168 buckets = 7 days per agent).
pub struct MultiDayEgressBudgetTracker {
    default_config: RwLock<MultiDayEgressBudgetConfig>,
    agent_overrides: RwLock<HashMap<String, MultiDayEgressBudgetConfig>>,
    // agent_id -> (hour_epoch -> bytes_transferred)
    hourly_buckets: RwLock<HashMap<String, BTreeMap<u64, u64>>>,
    recent_alerts: RwLock<VecDeque<EgressBudgetVerdict>>,
    total_budget_blocks: std::sync::atomic::AtomicU64,
}

impl Default for MultiDayEgressBudgetTracker {
    fn default() -> Self {
        Self::new(MultiDayEgressBudgetConfig::default())
    }
}

impl MultiDayEgressBudgetTracker {
    #[must_use]
    pub fn new(config: MultiDayEgressBudgetConfig) -> Self {
        Self {
            default_config: RwLock::new(config),
            agent_overrides: RwLock::new(HashMap::new()),
            hourly_buckets: RwLock::new(HashMap::new()),
            recent_alerts: RwLock::new(VecDeque::with_capacity(256)),
            total_budget_blocks: std::sync::atomic::AtomicU64::new(0),
        }
    }

    pub fn set_agent_budget(
        &self,
        agent_id: impl Into<String>,
        config: MultiDayEgressBudgetConfig,
    ) {
        self.agent_overrides.write().insert(agent_id.into(), config);
    }

    fn effective_config(&self, agent_id: &str) -> MultiDayEgressBudgetConfig {
        self.agent_overrides
            .read()
            .get(agent_id)
            .copied()
            .unwrap_or_else(|| *self.default_config.read())
    }

    /// Evaluates and (if allowed) records an outbound transfer of `bytes` at `now_secs`.
    /// Enforces both 24h burst cap and 7d slow-rate cumulative cap, and flags steady multi-day drip.
    pub fn record_egress_at(
        &self,
        agent_id: &str,
        bytes: u64,
        destination: &str,
        now_secs: u64,
    ) -> EgressBudgetVerdict {
        let cfg = self.effective_config(agent_id);
        let cur_hour = now_secs / SECS_PER_HOUR;
        let cutoff_7d_hour = cur_hour.saturating_sub(167); // inclusive 168h window (7 days)
        let cutoff_24h_hour = cur_hour.saturating_sub(23); // inclusive 24h window

        let mut all_buckets = self.hourly_buckets.write();
        let agent_map = all_buckets.entry(agent_id.to_string()).or_default();
        agent_map.retain(|&h, _| h >= cutoff_7d_hour);

        let sum_24h: u64 = agent_map
            .iter()
            .filter(|(&h, _)| h >= cutoff_24h_hour)
            .map(|(_, &v)| v)
            .fold(0u64, |acc, v| acc.saturating_add(v));
        let sum_7d: u64 = agent_map
            .values()
            .copied()
            .fold(0u64, |acc, v| acc.saturating_add(v));

        let projected_24h = sum_24h.saturating_add(bytes);
        let projected_7d = sum_7d.saturating_add(bytes);

        let mut active_days: HashSet<u64> = agent_map
            .iter()
            .filter(|(_, &v)| v > 0)
            .map(|(&h, _)| h / 24)
            .collect();
        if bytes > 0 {
            active_days.insert(cur_hour / 24);
        }
        let active_day_count = active_days.len();

        if projected_24h > cfg.budget_24h_bytes {
            let verdict = EgressBudgetVerdict {
                allowed: false,
                agent_id: agent_id.to_string(),
                destination: destination.to_string(),
                requested_bytes: bytes,
                cumulative_24h_bytes: projected_24h,
                budget_24h_bytes: cfg.budget_24h_bytes,
                cumulative_7d_bytes: projected_7d,
                budget_7d_bytes: cfg.budget_7d_bytes,
                active_days_in_7d: active_day_count,
                slow_drip_drift_warning: true,
                violation_code: Some("EGRESS_24H_BUDGET_EXCEEDED".to_string()),
                reason: format!(
                    "EGRESS_24H_BUDGET_EXCEEDED: Agent '{}' projected 24h egress {} B exceeds 24h budget {} B (dest: {})",
                    agent_id, projected_24h, cfg.budget_24h_bytes, destination
                ),
            };
            drop(all_buckets);
            self.record_alert(&verdict);
            return verdict;
        }

        if projected_7d > cfg.budget_7d_bytes {
            let verdict = EgressBudgetVerdict {
                allowed: false,
                agent_id: agent_id.to_string(),
                destination: destination.to_string(),
                requested_bytes: bytes,
                cumulative_24h_bytes: projected_24h,
                budget_24h_bytes: cfg.budget_24h_bytes,
                cumulative_7d_bytes: projected_7d,
                budget_7d_bytes: cfg.budget_7d_bytes,
                active_days_in_7d: active_day_count,
                slow_drip_drift_warning: true,
                violation_code: Some("EGRESS_7D_BUDGET_EXCEEDED".to_string()),
                reason: format!(
                    "EGRESS_7D_BUDGET_EXCEEDED: Agent '{}' projected 7-day slow-rate egress {} B exceeds 7d budget {} B across {} active day(s) (dest: {})",
                    agent_id, projected_7d, cfg.budget_7d_bytes, active_day_count, destination
                ),
            };
            drop(all_buckets);
            self.record_alert(&verdict);
            return verdict;
        }

        // Allowed: commit transfer into current hourly bucket
        let slot = agent_map.entry(cur_hour).or_insert(0);
        *slot = slot.saturating_add(bytes);
        drop(all_buckets);

        let ratio_7d = if cfg.budget_7d_bytes > 0 {
            (projected_7d as f64) / (cfg.budget_7d_bytes as f64)
        } else {
            1.0
        };
        let slow_drip_warn = active_day_count >= cfg.slow_drip_min_active_days
            && ratio_7d >= cfg.slow_drip_warning_ratio;

        let verdict = EgressBudgetVerdict {
            allowed: true,
            agent_id: agent_id.to_string(),
            destination: destination.to_string(),
            requested_bytes: bytes,
            cumulative_24h_bytes: projected_24h,
            budget_24h_bytes: cfg.budget_24h_bytes,
            cumulative_7d_bytes: projected_7d,
            budget_7d_bytes: cfg.budget_7d_bytes,
            active_days_in_7d: active_day_count,
            slow_drip_drift_warning: slow_drip_warn,
            violation_code: if slow_drip_warn {
                Some("SLOW_DRIP_DRIFT_WARNING".to_string())
            } else {
                None
            },
            reason: if slow_drip_warn {
                format!(
                    "SLOW_DRIP_DRIFT_WARNING: Agent '{}' reached {:.1}% of 7d egress budget across {} distinct days",
                    agent_id,
                    ratio_7d * 100.0,
                    active_day_count
                )
            } else {
                format!(
                    "EGRESS_BUDGET_ALLOW: Agent '{}' within 24h ({}/{}) and 7d ({}/{}) budgets",
                    agent_id,
                    projected_24h,
                    cfg.budget_24h_bytes,
                    projected_7d,
                    cfg.budget_7d_bytes
                )
            },
        };
        if slow_drip_warn {
            self.record_alert(&verdict);
        }
        verdict
    }

    pub fn record_egress(
        &self,
        agent_id: &str,
        bytes: u64,
        destination: &str,
    ) -> EgressBudgetVerdict {
        self.record_egress_at(agent_id, bytes, destination, unix_now_secs())
    }

    /// Non-mutating read-only projection check used by L7 proxy header pre-screening (e.g., when
    /// an upstream HTTP response declares `Content-Length` exceeding remaining 24h or 7d budget
    /// across split TCP segments) so the proxy can fail closed with HTTP 429 before flushing 200 OK.
    #[must_use]
    pub fn would_exceed_budget_at(&self, agent_id: &str, bytes: u64, now_secs: u64) -> bool {
        let cfg = self.effective_config(agent_id);
        let cur_hour = now_secs / SECS_PER_HOUR;
        let cutoff_7d_hour = cur_hour.saturating_sub(167);
        let cutoff_24h_hour = cur_hour.saturating_sub(23);

        let all_buckets = self.hourly_buckets.read();
        let (sum_24h, sum_7d) = match all_buckets.get(agent_id) {
            Some(agent_map) => {
                let s24 = agent_map
                    .iter()
                    .filter(|(&h, _)| h >= cutoff_24h_hour)
                    .map(|(_, &v)| v)
                    .fold(0u64, |acc, v| acc.saturating_add(v));
                let s7d = agent_map
                    .iter()
                    .filter(|(&h, _)| h >= cutoff_7d_hour)
                    .map(|(_, &v)| v)
                    .fold(0u64, |acc, v| acc.saturating_add(v));
                (s24, s7d)
            }
            None => (0, 0),
        };
        sum_24h.saturating_add(bytes) > cfg.budget_24h_bytes
            || sum_7d.saturating_add(bytes) > cfg.budget_7d_bytes
    }

    #[must_use]
    pub fn would_exceed_budget(&self, agent_id: &str, bytes: u64) -> bool {
        self.would_exceed_budget_at(agent_id, bytes, unix_now_secs())
    }

    /// Race-free pre-flight budget check: if `bytes` would exceed the 24h or 7d cap at `now_secs`,
    /// records a denial alert and returns `Some(EgressBudgetVerdict { allowed: false, .. })` without
    /// mutating hourly buckets. If within budget, returns `None` without charging any bytes.
    #[must_use]
    pub fn check_projected_egress_deny_at(
        &self,
        agent_id: &str,
        bytes: u64,
        destination: &str,
        now_secs: u64,
    ) -> Option<EgressBudgetVerdict> {
        let cfg = self.effective_config(agent_id);
        let cur_hour = now_secs / SECS_PER_HOUR;
        let cutoff_7d_hour = cur_hour.saturating_sub(167);
        let cutoff_24h_hour = cur_hour.saturating_sub(23);

        let all_buckets = self.hourly_buckets.read();
        let (sum_24h, sum_7d, mut active_days) = match all_buckets.get(agent_id) {
            Some(agent_map) => {
                let s24 = agent_map
                    .iter()
                    .filter(|(&h, _)| h >= cutoff_24h_hour)
                    .map(|(_, &v)| v)
                    .fold(0u64, |acc, v| acc.saturating_add(v));
                let s7d = agent_map
                    .iter()
                    .filter(|(&h, _)| h >= cutoff_7d_hour)
                    .map(|(_, &v)| v)
                    .fold(0u64, |acc, v| acc.saturating_add(v));
                let days: HashSet<u64> = agent_map
                    .iter()
                    .filter(|(&h, &v)| h >= cutoff_7d_hour && v > 0)
                    .map(|(&h, _)| h / 24)
                    .collect();
                (s24, s7d, days)
            }
            None => (0, 0, HashSet::new()),
        };
        drop(all_buckets);

        if bytes > 0 {
            active_days.insert(cur_hour / 24);
        }
        let active_day_count = active_days.len();
        let projected_24h = sum_24h.saturating_add(bytes);
        let projected_7d = sum_7d.saturating_add(bytes);

        if projected_24h > cfg.budget_24h_bytes {
            let verdict = EgressBudgetVerdict {
                allowed: false,
                agent_id: agent_id.to_string(),
                destination: destination.to_string(),
                requested_bytes: bytes,
                cumulative_24h_bytes: projected_24h,
                budget_24h_bytes: cfg.budget_24h_bytes,
                cumulative_7d_bytes: projected_7d,
                budget_7d_bytes: cfg.budget_7d_bytes,
                active_days_in_7d: active_day_count,
                slow_drip_drift_warning: true,
                violation_code: Some("EGRESS_24H_BUDGET_EXCEEDED".to_string()),
                reason: format!(
                    "EGRESS_24H_BUDGET_EXCEEDED: Agent '{}' projected 24h egress {} B exceeds 24h budget {} B (dest: {})",
                    agent_id, projected_24h, cfg.budget_24h_bytes, destination
                ),
            };
            self.record_alert(&verdict);
            return Some(verdict);
        }

        if projected_7d > cfg.budget_7d_bytes {
            let verdict = EgressBudgetVerdict {
                allowed: false,
                agent_id: agent_id.to_string(),
                destination: destination.to_string(),
                requested_bytes: bytes,
                cumulative_24h_bytes: projected_24h,
                budget_24h_bytes: cfg.budget_24h_bytes,
                cumulative_7d_bytes: projected_7d,
                budget_7d_bytes: cfg.budget_7d_bytes,
                active_days_in_7d: active_day_count,
                slow_drip_drift_warning: true,
                violation_code: Some("EGRESS_7D_BUDGET_EXCEEDED".to_string()),
                reason: format!(
                    "EGRESS_7D_BUDGET_EXCEEDED: Agent '{}' projected 7-day slow-rate egress {} B exceeds 7d budget {} B across {} active day(s) (dest: {})",
                    agent_id, projected_7d, cfg.budget_7d_bytes, active_day_count, destination
                ),
            };
            self.record_alert(&verdict);
            return Some(verdict);
        }

        None
    }

    #[must_use]
    pub fn check_projected_egress_deny(
        &self,
        agent_id: &str,
        bytes: u64,
        destination: &str,
    ) -> Option<EgressBudgetVerdict> {
        self.check_projected_egress_deny_at(agent_id, bytes, destination, unix_now_secs())
    }

    /// Mirrors an external policy-scoped egress budget block verdict (for example from a
    /// tighter per-policy loopback proxy) into this tracker's block counters and recent alerts
    /// without mutating hourly byte buckets.
    pub fn record_external_block_alert(&self, verdict: EgressBudgetVerdict) {
        if !verdict.allowed {
            self.record_alert(&verdict);
        }
    }

    fn record_alert(&self, verdict: &EgressBudgetVerdict) {
        if !verdict.allowed {
            self.total_budget_blocks
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        let mut log = self.recent_alerts.write();
        if log.len() >= 256 {
            log.pop_front();
        }
        log.push_back(verdict.clone());
    }

    #[must_use]
    pub fn snapshot_at(&self, now_secs: u64) -> MultiDayEgressBudgetSnapshot {
        let def = *self.default_config.read();
        let cur_hour = now_secs / SECS_PER_HOUR;
        let cutoff_7d_hour = cur_hour.saturating_sub(167);
        let cutoff_24h_hour = cur_hour.saturating_sub(23);

        let all = self.hourly_buckets.read();
        let mut agents = Vec::with_capacity(all.len());
        for (agent_id, buckets) in all.iter() {
            let cfg = self.effective_config(agent_id);
            let sum_24h: u64 = buckets
                .iter()
                .filter(|(&h, _)| h >= cutoff_24h_hour)
                .map(|(_, &v)| v)
                .fold(0u64, |acc, v| acc.saturating_add(v));
            let sum_7d: u64 = buckets
                .iter()
                .filter(|(&h, _)| h >= cutoff_7d_hour)
                .map(|(_, &v)| v)
                .fold(0u64, |acc, v| acc.saturating_add(v));
            let active_days: HashSet<u64> = buckets
                .iter()
                .filter(|(&h, &v)| h >= cutoff_7d_hour && v > 0)
                .map(|(&h, _)| h / 24)
                .collect();
            let u24 = if cfg.budget_24h_bytes > 0 {
                ((sum_24h as f64 / cfg.budget_24h_bytes as f64) * 10000.0).round() / 100.0
            } else {
                0.0
            };
            let u7 = if cfg.budget_7d_bytes > 0 {
                ((sum_7d as f64 / cfg.budget_7d_bytes as f64) * 10000.0).round() / 100.0
            } else {
                0.0
            };
            agents.push(AgentEgressBudgetSummary {
                agent_id: agent_id.clone(),
                cumulative_24h_bytes: sum_24h,
                budget_24h_bytes: cfg.budget_24h_bytes,
                cumulative_7d_bytes: sum_7d,
                budget_7d_bytes: cfg.budget_7d_bytes,
                active_days_in_7d: active_days.len(),
                utilization_24h_pct: u24,
                utilization_7d_pct: u7,
            });
        }
        agents.sort_by(|a, b| a.agent_id.cmp(&b.agent_id));
        let alerts = self.recent_alerts.read();
        let blocks = self
            .total_budget_blocks
            .load(std::sync::atomic::Ordering::Relaxed) as usize;
        MultiDayEgressBudgetSnapshot {
            default_budget_24h_bytes: def.budget_24h_bytes,
            default_budget_7d_bytes: def.budget_7d_bytes,
            tracked_agents: agents.len(),
            total_budget_blocks: blocks,
            agents,
            recent_alerts: alerts.iter().rev().take(25).cloned().collect(),
        }
    }

    #[must_use]
    pub fn snapshot(&self) -> MultiDayEgressBudgetSnapshot {
        self.snapshot_at(unix_now_secs())
    }
}

/// Global 24h–7d Cumulative Egress Budget Tracker shared across the L7 loopback proxy
/// and the Web Dashboard telemetry API.
pub fn global_egress_budget_tracker() -> &'static MultiDayEgressBudgetTracker {
    static TRACKER: std::sync::OnceLock<MultiDayEgressBudgetTracker> = std::sync::OnceLock::new();
    TRACKER.get_or_init(MultiDayEgressBudgetTracker::default)
}
