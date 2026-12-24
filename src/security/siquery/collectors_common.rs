//! Cross-Platform Native Collectors & Telemetry Table Populators for Siquery.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use rusqlite::Transaction;
use sysinfo::{Disks, System};

use crate::security::active_sockets::query_live_os_process_sockets;
use crate::security::agent_hooks::{snapshot_interceptions, GLOBAL_CORRELATOR};
use crate::security::exec_sensor::EXEC_SENSOR_BUFFER;
use crate::security::log_sanitizer::LogSanitizer;
use crate::security::semantic_dlp::query_recent_semantic_events;
use crate::security::siquery::event_rings::{
    compute_stable_osquery_id, snapshot_collector_statuses, update_collector_status,
    CollectorStatus, LINEAGE_FILE_EVENTS_HOOK, LIVE_DNS_EVENTS, LIVE_EDR_THREATS, LIVE_FILE_EVENTS,
    LIVE_PROCESS_EVENTS, LIVE_SOCKET_EVENTS,
};

pub const MAX_COLLECTOR_ROWS: usize = 4096;

#[cfg(windows)]
fn enrich_windows_processes() -> (HashMap<u32, String>, HashMap<u32, i64>) {
    use std::ffi::c_void;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    let mut exe_map: HashMap<u32, String> = HashMap::new();
    let mut thread_map: HashMap<u32, i64> = HashMap::new();

    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap != INVALID_HANDLE_VALUE && !snap.is_null() {
            let mut entry: PROCESSENTRY32W = std::mem::zeroed();
            entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
            if Process32FirstW(snap, &mut entry) != 0 {
                loop {
                    let pid = entry.th32ProcessID;
                    thread_map.insert(pid, entry.cntThreads as i64);
                    if pid > 4 {
                        let h: HANDLE = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
                        if !h.is_null() {
                            let mut buf = [0u16; 1024];
                            let mut len = buf.len() as u32;
                            if QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len) != 0
                                && len > 0
                            {
                                let path = String::from_utf16_lossy(&buf[..len as usize]);
                                exe_map.insert(pid, path);
                            }
                            let _ = CloseHandle(h as *mut c_void);
                        }
                    }
                    if Process32NextW(snap, &mut entry) == 0 {
                        break;
                    }
                }
            }
            let _ = CloseHandle(snap as *mut c_void);
        }
    }

    (exe_map, thread_map)
}

#[cfg(not(windows))]
fn enrich_windows_processes() -> (HashMap<u32, String>, HashMap<u32, i64>) {
    (HashMap::new(), HashMap::new())
}

fn parse_uid_value(raw_user_id: Option<&sysinfo::Uid>) -> i64 {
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

pub fn populate_processes(tx: &Transaction, sys: &System) -> Result<(), String> {
    let mut stmt = tx
        .prepare_cached(
            "INSERT INTO processes (pid, name, path, cmdline, state, cwd, root, uid, gid, \
             euid, egid, suid, sgid, on_disk, wired_size, resident_size, total_size, \
             user_time, system_time, start_time, parent, pgroup, threads, nice, \
             ppid, cpu_percent, memory_rss_mb) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .map_err(|e| format!("Prepare processes insert error: {}", e))?;

    let (win_exes, win_threads) = enrich_windows_processes();
    let mut count = 0usize;

    for (pid_val, proc_info) in sys.processes() {
        if count >= MAX_COLLECTOR_ROWS {
            break;
        }
        let pid_u32 = pid_val.as_u32();
        let pid = pid_u32 as i64;
        let name = LogSanitizer::sanitize_text(proc_info.name());
        let mut path = proc_info
            .exe()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_default();
        if path.is_empty() {
            if let Some(win_path) = win_exes.get(&pid_u32) {
                path = win_path.clone();
            }
        }
        let path_clean = LogSanitizer::sanitize_text(&path);
        let on_disk = if !path.is_empty() && Path::new(&path).exists() {
            1i64
        } else {
            0i64
        };
        let cmdline = LogSanitizer::sanitize_text(&proc_info.cmd().join(" "));
        let proc_state = match proc_info.status() {
            sysinfo::ProcessStatus::Run => "RUNNING",
            sysinfo::ProcessStatus::Sleep => "SLEEPING",
            sysinfo::ProcessStatus::Idle => "IDLE",
            sysinfo::ProcessStatus::Zombie => "ZOMBIE",
            sysinfo::ProcessStatus::Stop => "STOPPED",
            _ => "UNKNOWN",
        };
        let cwd = proc_info
            .cwd()
            .map(|p| LogSanitizer::sanitize_text(&p.to_string_lossy()))
            .unwrap_or_default();
        let root = proc_info
            .root()
            .map(|p| LogSanitizer::sanitize_text(&p.to_string_lossy()))
            .unwrap_or_default();
        let parent = proc_info.parent().map(|p| p.as_u32() as i64).unwrap_or(0);
        let mem_bytes = proc_info.memory();
        let mem_rss_mb = (mem_bytes as f64) / (1024.0 * 1024.0);
        let cpu = proc_info.cpu_usage() as f64;
        let start = proc_info.start_time() as i64;
        let uid_num = parse_uid_value(proc_info.user_id());
        let gid_num = proc_info
            .group_id()
            .and_then(|g| g.to_string().trim().parse::<i64>().ok())
            .unwrap_or(-1);
        let threads = win_threads.get(&pid_u32).copied().unwrap_or(1);

        stmt.execute(rusqlite::params![
            pid,
            name,
            path_clean,
            cmdline,
            proc_state,
            cwd,
            root,
            uid_num,
            gid_num,
            uid_num,
            gid_num,
            -1i64,
            -1i64,
            on_disk,
            0i64,
            mem_bytes as i64,
            mem_bytes as i64,
            0i64,
            0i64,
            start,
            parent,
            0i64,
            threads,
            0i64,
            parent,
            cpu,
            mem_rss_mb,
        ])
        .map_err(|e| format!("Execute process insert error: {}", e))?;
        count += 1;
    }

    if count == 0 {
        update_collector_status(
            "processes",
            CollectorStatus::Degraded,
            0,
            "Process enumeration returned 0 rows",
        );
    } else {
        update_collector_status("processes", CollectorStatus::Ok, count, "ok");
    }
    Ok(())
}

pub fn populate_sockets(tx: &Transaction) -> Result<(), String> {
    let sockets = query_live_os_process_sockets();

    let mut stmt_sock = tx
        .prepare_cached(
            "INSERT INTO process_open_sockets (pid, fd, socket, family, protocol, \
             local_address, remote_address, local_port, remote_port, path, state) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .map_err(|e| e.to_string())?;

    let mut stmt_tcp = tx
        .prepare_cached(
            "INSERT INTO tcp_sockets (pid, local_address, local_port, remote_address, remote_port, state) \
             VALUES (?, ?, ?, ?, ?, ?)",
        )
        .map_err(|e| e.to_string())?;

    let mut stmt_listen = tx
        .prepare_cached(
            "INSERT INTO listening_ports (pid, port, protocol, family, address) \
             VALUES (?, ?, ?, ?, ?)",
        )
        .map_err(|e| e.to_string())?;

    let mut open_count = 0usize;
    let mut tcp_count = 0usize;
    let mut listen_count = 0usize;

    for s in sockets {
        // Filter out non-socket placeholder rows emitted by query_live_os_process_sockets()
        if s.direction == "NONE" || (s.local_port == 0 && s.remote_port == 0) {
            continue;
        }
        if open_count >= MAX_COLLECTOR_ROWS {
            break;
        }

        let pid = s.pid as i64;
        let lport = s.local_port as i64;
        let rport = s.remote_port as i64;
        let state = s.state.as_str();
        let is_listen = state == "LISTEN" || state == "LISTENING";
        let is_udp = state == "UDP_ACTIVE" || s.direction.contains("UDP");

        let (laddr, raddr): (String, String) = if is_listen || is_udp {
            let bind_ip = if !s.remote_address.is_empty() {
                s.remote_address.clone()
            } else {
                "0.0.0.0".to_string()
            };
            (bind_ip, String::new())
        } else {
            (String::new(), s.remote_address.clone())
        };

        let is_ipv6 = laddr.contains(':') || raddr.contains(':');
        let family_num: i64 = if is_ipv6 { 10 } else { 2 };
        let family_str = if is_ipv6 { "AF_INET6" } else { "AF_INET" };
        let proto_num: i64 = if is_udp { 17 } else { 6 };
        let image_clean = LogSanitizer::sanitize_text(&s.image_path);

        stmt_sock
            .execute(rusqlite::params![
                pid,
                0i64,
                0i64,
                family_num,
                proto_num,
                &laddr,
                &raddr,
                lport,
                rport,
                image_clean,
                state,
            ])
            .map_err(|e| e.to_string())?;
        open_count += 1;

        if !is_udp {
            stmt_tcp
                .execute(rusqlite::params![pid, &laddr, lport, &raddr, rport, state])
                .map_err(|e| e.to_string())?;
            tcp_count += 1;
        }

        if lport > 0 && (is_listen || (is_udp && s.direction.starts_with("INCOMING"))) {
            let proto_str = if is_udp { "UDP" } else { "TCP" };
            stmt_listen
                .execute(rusqlite::params![pid, lport, proto_str, family_str, &laddr])
                .map_err(|e| e.to_string())?;
            listen_count += 1;
        }
    }

    update_collector_status(
        "process_open_sockets",
        CollectorStatus::Ok,
        open_count,
        "ok",
    );
    update_collector_status("tcp_sockets", CollectorStatus::Ok, tcp_count, "ok");
    update_collector_status("listening_ports", CollectorStatus::Ok, listen_count, "ok");
    Ok(())
}

fn find_executable_in_path(
    tool: &str,
    path_dirs: &[PathBuf],
    pathext: &[String],
) -> Option<PathBuf> {
    for dir in path_dirs {
        let direct = dir.join(tool);
        if direct.is_file() {
            return Some(direct);
        }
        for ext in pathext {
            let candidate = dir.join(format!("{}{}", tool, ext));
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

#[cfg(windows)]
fn read_pe_file_version(path: &Path) -> Option<String> {
    use std::ffi::c_void;

    #[repr(C)]
    struct VsFixedFileInfo {
        dw_signature: u32,
        dw_struc_version: u32,
        dw_file_version_ms: u32,
        dw_file_version_ls: u32,
        dw_product_version_ms: u32,
        dw_product_version_ls: u32,
        dw_file_flags_mask: u32,
        dw_file_flags: u32,
        dw_file_os: u32,
        dw_file_type: u32,
        dw_file_subtype: u32,
        dw_file_date_ms: u32,
        dw_file_date_ls: u32,
    }

    #[link(name = "version")]
    extern "system" {
        fn GetFileVersionInfoSizeW(lptstr_filename: *const u16, lpdw_handle: *mut u32) -> u32;
        fn GetFileVersionInfoW(
            lptstr_filename: *const u16,
            dw_handle: u32,
            dw_len: u32,
            lp_data: *mut c_void,
        ) -> i32;
        fn VerQueryValueW(
            p_block: *const c_void,
            lp_sub_block: *const u16,
            lplp_buffer: *mut *mut c_void,
            pu_len: *mut u32,
        ) -> i32;
    }

    let wide: Vec<u16> = path
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut handle: u32 = 0;
    let size = unsafe { GetFileVersionInfoSizeW(wide.as_ptr(), &mut handle) };
    if size == 0 || size > 2 * 1024 * 1024 {
        return None;
    }
    let mut buf = vec![0u8; size as usize];
    if unsafe { GetFileVersionInfoW(wide.as_ptr(), 0, size, buf.as_mut_ptr().cast()) } == 0 {
        return None;
    }
    let sub: [u16; 2] = [b'\\' as u16, 0];
    let mut ptr: *mut c_void = std::ptr::null_mut();
    let mut len: u32 = 0;
    if unsafe { VerQueryValueW(buf.as_ptr().cast(), sub.as_ptr(), &mut ptr, &mut len) } == 0
        || ptr.is_null()
        || (len as usize) < std::mem::size_of::<VsFixedFileInfo>()
    {
        return None;
    }
    let info = unsafe { std::ptr::read_unaligned(ptr as *const VsFixedFileInfo) };
    if info.dw_signature != 0xFEEF_04BD {
        return None;
    }
    let major = (info.dw_file_version_ms >> 16) & 0xFFFF;
    let minor = info.dw_file_version_ms & 0xFFFF;
    let build = (info.dw_file_version_ls >> 16) & 0xFFFF;
    let rev = info.dw_file_version_ls & 0xFFFF;
    Some(format!("{major}.{minor}.{build}.{rev}"))
}

#[cfg(not(windows))]
fn read_pe_file_version(_path: &Path) -> Option<String> {
    None
}

pub fn populate_coding_tools(tx: &Transaction) -> Result<(), String> {
    let mut stmt = tx
        .prepare_cached(
            "INSERT INTO coding_tools (category, tool_name, version, path, \
             can_spawn_shell, can_network_egress, pore_radius) \
             VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .map_err(|e| e.to_string())?;

    let path_env = std::env::var_os("PATH").unwrap_or_default();
    #[cfg_attr(not(windows), allow(unused_mut))]
    let mut path_dirs: Vec<PathBuf> = std::env::split_paths(&path_env).collect();

    #[cfg(windows)]
    {
        if let Ok(local_app) = std::env::var("LOCALAPPDATA") {
            path_dirs.push(
                PathBuf::from(&local_app)
                    .join("Programs")
                    .join("Microsoft VS Code")
                    .join("bin"),
            );
            path_dirs.push(
                PathBuf::from(&local_app)
                    .join("Programs")
                    .join("cursor")
                    .join("resources")
                    .join("app")
                    .join("bin"),
            );
            path_dirs.push(
                PathBuf::from(&local_app)
                    .join("Programs")
                    .join("Windsurf")
                    .join("bin"),
            );
            path_dirs.push(PathBuf::from(&local_app).join("Programs").join("Ollama"));
        }
        if let Ok(user_prof) = std::env::var("USERPROFILE") {
            path_dirs.push(PathBuf::from(&user_prof).join(".cargo").join("bin"));
            path_dirs.push(PathBuf::from(&user_prof).join(".local").join("bin"));
        }
    }

    let pathext: Vec<String> = if cfg!(windows) {
        std::env::var("PATHEXT")
            .unwrap_or_else(|_| ".EXE;.CMD;.BAT;.COM".to_string())
            .split(';')
            .filter(|s| !s.trim().is_empty())
            .map(|s| s.trim().to_ascii_lowercase())
            .collect()
    } else {
        Vec::new()
    };

    let candidates: &[(&str, &str, i64, i64, f64)] = &[
        ("compiler", "cargo", 1, 1, 0.45),
        ("compiler", "rustc", 0, 0, 0.15),
        ("runtime", "python", 1, 1, 0.65),
        ("runtime", "python3", 1, 1, 0.65),
        ("runtime", "node", 1, 1, 0.60),
        ("runtime", "npm", 1, 1, 0.55),
        ("shell", "powershell", 1, 1, 0.90),
        ("shell", "pwsh", 1, 1, 0.90),
        ("shell", "git", 1, 1, 0.40),
        ("shell", "bash", 1, 1, 0.85),
        ("agent_runtime", "claude", 1, 1, 0.85),
        ("agent_runtime", "cursor", 1, 1, 0.80),
        ("agent_runtime", "windsurf", 1, 1, 0.80),
        ("agent_runtime", "code", 1, 1, 0.75),
        ("agent_runtime", "opencode", 1, 1, 0.70),
        ("inference", "ollama", 1, 1, 0.85),
        ("inference", "llama-server", 0, 1, 0.80),
        ("container", "docker", 1, 1, 0.85),
        ("network", "curl", 0, 1, 0.75),
        ("network", "ssh", 1, 1, 0.90),
        ("network", "scp", 0, 1, 0.90),
    ];

    let mut seen_paths: HashSet<String> = HashSet::new();
    let mut count = 0usize;

    for (cat, name, shell, net, radius) in candidates {
        if let Some(found_path) = find_executable_in_path(name, &path_dirs, &pathext) {
            let p_str = found_path.to_string_lossy().to_string();
            if seen_paths.insert(p_str.to_ascii_lowercase()) {
                let version =
                    read_pe_file_version(&found_path).unwrap_or_else(|| "unknown".to_string());
                stmt.execute(rusqlite::params![
                    cat,
                    name,
                    version,
                    LogSanitizer::sanitize_text(&p_str),
                    shell,
                    net,
                    radius
                ])
                .map_err(|e| e.to_string())?;
                count += 1;
            }
        }
    }

    update_collector_status("coding_tools", CollectorStatus::Ok, count, "ok");
    Ok(())
}

pub fn populate_ide_extensions(tx: &Transaction) -> Result<(), String> {
    let mut stmt = tx
        .prepare_cached(
            "INSERT INTO ide_extensions (ide, name, identifier, publisher, version, ai_capable, path) \
             VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .map_err(|e| e.to_string())?;

    let home = std::env::var("USERPROFILE")
        .or_else(|_| std::env::var("HOME"))
        .unwrap_or_default();

    let mut count = 0usize;
    if !home.is_empty() {
        let search_dirs = [
            (
                "vscode",
                Path::new(&home).join(".vscode").join("extensions"),
            ),
            (
                "cursor",
                Path::new(&home).join(".cursor").join("extensions"),
            ),
            (
                "windsurf",
                Path::new(&home).join(".windsurf").join("extensions"),
            ),
        ];

        for (ide, base_dir) in &search_dirs {
            if let Ok(entries) = std::fs::read_dir(base_dir) {
                for entry in entries.flatten() {
                    if count >= MAX_COLLECTOR_ROWS {
                        break;
                    }
                    let path = entry.path();
                    if path.is_dir() {
                        let name = path
                            .file_name()
                            .map(|n| n.to_string_lossy().to_string())
                            .unwrap_or_default();
                        let pkg_json = path.join("package.json");
                        let mut ai_capable = 0i64;
                        let mut version = String::new();
                        let mut publisher = String::new();

                        if pkg_json.is_file() {
                            if let Ok(meta) = std::fs::metadata(&pkg_json) {
                                if meta.len() <= 512 * 1024 {
                                    if let Ok(content) = std::fs::read_to_string(&pkg_json) {
                                        let lc = content.to_ascii_lowercase();
                                        if lc.contains("copilot")
                                            || lc.contains("gemini")
                                            || lc.contains("claude")
                                            || lc.contains("agent")
                                            || lc.contains("mcp")
                                            || lc.contains("continue")
                                            || lc.contains("ollama")
                                        {
                                            ai_capable = 1;
                                        }
                                        if let Ok(val) =
                                            serde_json::from_str::<serde_json::Value>(&content)
                                        {
                                            if let Some(v) =
                                                val.get("version").and_then(|v| v.as_str())
                                            {
                                                version = v.to_string();
                                            }
                                            if let Some(p) =
                                                val.get("publisher").and_then(|p| p.as_str())
                                            {
                                                publisher = p.to_string();
                                            }
                                        }
                                    }
                                }
                            }
                        }

                        let identifier = if publisher.is_empty() {
                            name.clone()
                        } else {
                            format!("{}.{}", publisher, name)
                        };

                        stmt.execute(rusqlite::params![
                            ide,
                            LogSanitizer::sanitize_text(&name),
                            LogSanitizer::sanitize_text(&identifier),
                            LogSanitizer::sanitize_text(&publisher),
                            LogSanitizer::sanitize_text(&version),
                            ai_capable,
                            LogSanitizer::sanitize_text(&path.to_string_lossy()),
                        ])
                        .map_err(|e| e.to_string())?;
                        count += 1;
                    }
                }
            }
        }
    }

    update_collector_status("ide_extensions", CollectorStatus::Ok, count, "ok");
    Ok(())
}

pub fn populate_etc_hosts(tx: &Transaction) -> Result<(), String> {
    let mut stmt = tx
        .prepare_cached("INSERT INTO etc_hosts (address, hostnames) VALUES (?, ?)")
        .map_err(|e| e.to_string())?;

    let hosts_path = if cfg!(windows) {
        let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
        PathBuf::from(sys_root)
            .join("System32")
            .join("drivers")
            .join("etc")
            .join("hosts")
    } else {
        PathBuf::from("/etc/hosts")
    };

    match std::fs::read_to_string(&hosts_path) {
        Ok(content) => {
            let mut count = 0usize;
            for line in content.lines() {
                if count >= MAX_COLLECTOR_ROWS {
                    break;
                }
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    continue;
                }
                let stripped = trimmed.split('#').next().unwrap_or("").trim();
                let parts: Vec<&str> = stripped.split_whitespace().collect();
                if parts.len() >= 2 {
                    let addr = LogSanitizer::sanitize_text(parts[0]);
                    let hostnames = LogSanitizer::sanitize_text(&parts[1..].join(" "));
                    stmt.execute(rusqlite::params![addr, hostnames])
                        .map_err(|e| e.to_string())?;
                    count += 1;
                }
            }
            update_collector_status("etc_hosts", CollectorStatus::Ok, count, "ok");
        }
        Err(e) => {
            update_collector_status(
                "etc_hosts",
                CollectorStatus::Degraded,
                0,
                format!(
                    "Failed to read hosts file '{}': {}",
                    hosts_path.display(),
                    e
                ),
            );
        }
    }
    Ok(())
}

pub fn populate_system_info(tx: &Transaction, sys: &System) -> Result<(), String> {
    let mut stmt = tx
        .prepare_cached(
            "INSERT INTO system_info (computer_name, cpu_brand, cpu_logical_cores, physical_memory) \
             VALUES (?, ?, ?, ?)",
        )
        .map_err(|e| e.to_string())?;

    let hostname = System::host_name().unwrap_or_default();
    let cpu_brand = sys
        .cpus()
        .first()
        .map(|c| c.brand().to_string())
        .unwrap_or_default();
    let cores = sys.cpus().len() as i64;
    let mem = sys.total_memory() as i64;

    stmt.execute(rusqlite::params![
        LogSanitizer::sanitize_text(&hostname),
        LogSanitizer::sanitize_text(&cpu_brand),
        cores,
        mem
    ])
    .map_err(|e| e.to_string())?;
    update_collector_status("system_info", CollectorStatus::Ok, 1, "ok");
    Ok(())
}

pub fn populate_cpu_info(tx: &Transaction, sys: &System) -> Result<(), String> {
    let mut stmt = tx
        .prepare_cached(
            "INSERT INTO cpu_info (device_id, model, manufacturer, number_of_cores, \
             logical_processors, current_clock_speed, max_clock_speed) \
             VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .map_err(|e| e.to_string())?;

    let cpus = sys.cpus();
    let brand = cpus
        .first()
        .map(|c| c.brand().to_string())
        .unwrap_or_default();
    let vendor = cpus
        .first()
        .map(|c| c.vendor_id().to_string())
        .unwrap_or_default();
    let freq = cpus.first().map(|c| c.frequency() as i64).unwrap_or(0);
    let logical = cpus.len() as i64;
    let physical = sys
        .physical_core_count()
        .map(|c| c as i64)
        .unwrap_or(logical);

    stmt.execute(rusqlite::params![
        "CPU0",
        LogSanitizer::sanitize_text(&brand),
        LogSanitizer::sanitize_text(&vendor),
        physical,
        logical,
        freq,
        freq,
    ])
    .map_err(|e| e.to_string())?;
    update_collector_status("cpu_info", CollectorStatus::Ok, 1, "ok");
    Ok(())
}

pub fn populate_uptime(tx: &Transaction) -> Result<(), String> {
    let mut stmt = tx
        .prepare_cached(
            "INSERT INTO uptime (days, hours, minutes, seconds, total_seconds) \
             VALUES (?, ?, ?, ?, ?)",
        )
        .map_err(|e| e.to_string())?;

    let total_secs = System::uptime() as i64;
    let days = total_secs / 86400;
    let hours = (total_secs % 86400) / 3600;
    let mins = (total_secs % 3600) / 60;
    let secs = total_secs % 60;

    stmt.execute(rusqlite::params![days, hours, mins, secs, total_secs])
        .map_err(|e| e.to_string())?;
    update_collector_status("uptime", CollectorStatus::Ok, 1, "ok");
    Ok(())
}

pub fn populate_logical_drives(tx: &Transaction) -> Result<(), String> {
    let mut stmt = tx
        .prepare_cached(
            "INSERT INTO logical_drives (device_id, type, free_space, size, file_system) \
             VALUES (?, ?, ?, ?, ?)",
        )
        .map_err(|e| e.to_string())?;

    let disks = Disks::new_with_refreshed_list();
    let mut count = 0usize;
    for disk in &disks {
        if count >= MAX_COLLECTOR_ROWS {
            break;
        }
        let id = LogSanitizer::sanitize_text(&disk.mount_point().to_string_lossy());
        let kind_str = match disk.kind() {
            sysinfo::DiskKind::HDD => "Fixed-HDD",
            sysinfo::DiskKind::SSD => "Fixed-SSD",
            _ => {
                if disk.is_removable() {
                    "Removable"
                } else {
                    "Fixed"
                }
            }
        };
        let free = disk.available_space() as i64;
        let size = disk.total_space() as i64;
        let fs = LogSanitizer::sanitize_text(&disk.file_system().to_string_lossy());

        stmt.execute(rusqlite::params![id, kind_str, free, size, fs])
            .map_err(|e| e.to_string())?;
        count += 1;
    }

    if count == 0 {
        update_collector_status(
            "logical_drives",
            CollectorStatus::Degraded,
            0,
            "No logical drives discovered by OS",
        );
    } else {
        update_collector_status("logical_drives", CollectorStatus::Ok, count, "ok");
    }
    Ok(())
}

pub fn populate_process_envs(tx: &Transaction, sys: &System) -> Result<(), String> {
    let mut stmt = tx
        .prepare_cached("INSERT INTO process_envs (pid, key, value) VALUES (?, ?, ?)")
        .map_err(|e| e.to_string())?;

    let mut count = 0usize;
    let my_pid = std::process::id() as i64;
    for (k, v) in std::env::vars() {
        if count >= MAX_COLLECTOR_ROWS {
            break;
        }
        let _ = stmt.execute(rusqlite::params![
            my_pid,
            LogSanitizer::sanitize_text(&k),
            LogSanitizer::sanitize_text(&v)
        ]);
        count += 1;
    }
    for (pid_val, proc_info) in sys.processes() {
        if count >= MAX_COLLECTOR_ROWS {
            break;
        }
        let pid = pid_val.as_u32() as i64;
        if pid != my_pid {
            for env_str in proc_info.environ() {
                if count >= MAX_COLLECTOR_ROWS {
                    break;
                }
                if let Some((k, v)) = env_str.split_once('=') {
                    let _ = stmt.execute(rusqlite::params![
                        pid,
                        LogSanitizer::sanitize_text(k),
                        LogSanitizer::sanitize_text(v)
                    ]);
                    count += 1;
                }
            }
        }
    }
    update_collector_status("process_envs", CollectorStatus::Ok, count, "ok");
    Ok(())
}

pub fn populate_suid_binaries(tx: &Transaction) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut stmt = tx
            .prepare_cached(
                "INSERT INTO suid_binaries (path, username, permissions, size) VALUES (?, ?, ?, ?)",
            )
            .map_err(|e| e.to_string())?;
        let mut count = 0usize;
        let suid_candidates = ["/bin/su", "/usr/bin/sudo", "/usr/bin/passwd"];
        for p in &suid_candidates {
            if let Ok(meta) = std::fs::metadata(p) {
                let mode = meta.permissions().mode();
                if mode & 0o4000 != 0 {
                    let size = meta.len() as i64;
                    let perms = format!("{:04o}", mode & 0o7777);
                    stmt.execute(rusqlite::params![*p, "root", perms, size])
                        .map_err(|e| e.to_string())?;
                    count += 1;
                }
            }
        }
        update_collector_status("suid_binaries", CollectorStatus::Ok, count, "ok");
    }
    #[cfg(not(unix))]
    {
        let _ = tx;
        update_collector_status(
            "suid_binaries",
            CollectorStatus::UnsupportedOs,
            0,
            "POSIX SUID/SGID binaries are not supported on Windows",
        );
    }
    Ok(())
}

pub fn populate_file_events(tx: &Transaction) -> Result<(), String> {
    let mut stmt = tx
        .prepare_cached(
            "INSERT INTO file_events (osquery_id, target_path, action, pid, process_name, sha256, time) \
             VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .map_err(|e| e.to_string())?;

    let mut count = 0usize;
    let ring_events: Vec<_> = {
        let guard = LIVE_FILE_EVENTS.read();
        guard.iter().cloned().collect()
    };
    for ev in ring_events {
        if count >= MAX_COLLECTOR_ROWS {
            break;
        }
        let osq_id = if ev.osquery_id.is_empty() {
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
        } else {
            ev.osquery_id
        };
        stmt.execute(rusqlite::params![
            osq_id,
            LogSanitizer::sanitize_text(&ev.target_path),
            ev.action,
            ev.pid,
            LogSanitizer::sanitize_text(&ev.process_name),
            ev.sha256,
            ev.time,
        ])
        .map_err(|e| e.to_string())?;
        count += 1;
    }

    let hook_events = {
        let guard = LINEAGE_FILE_EVENTS_HOOK.read();
        guard.as_ref().map(|hook| hook()).unwrap_or_default()
    };
    for ev in hook_events {
        if count >= MAX_COLLECTOR_ROWS {
            break;
        }
        let osq_id = if ev.osquery_id.is_empty() {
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
        } else {
            ev.osquery_id
        };
        stmt.execute(rusqlite::params![
            osq_id,
            LogSanitizer::sanitize_text(&ev.target_path),
            ev.action,
            ev.pid,
            LogSanitizer::sanitize_text(&ev.process_name),
            ev.sha256,
            ev.time,
        ])
        .map_err(|e| e.to_string())?;
        count += 1;
    }

    update_collector_status("file_events", CollectorStatus::Ok, count, "ok");
    update_collector_status("live_file_events", CollectorStatus::Ok, count, "ok");
    Ok(())
}

pub fn populate_dns_events(tx: &Transaction) -> Result<(), String> {
    let mut stmt = tx
        .prepare_cached(
            "INSERT INTO dns_events (osquery_id, event_id, domain, record_type, resolved_data, ttl, flags, \
             action, shannon_entropy, is_dga_suspect, is_non_allowlisted, timestamp_unix) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .map_err(|e| e.to_string())?;

    let events: Vec<_> = LIVE_DNS_EVENTS.read().iter().cloned().collect();
    let mut count = 0usize;
    for ev in events {
        if count >= MAX_COLLECTOR_ROWS {
            break;
        }
        let osq_id = if ev.osquery_id.is_empty() {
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
        } else {
            ev.osquery_id
        };
        stmt.execute(rusqlite::params![
            osq_id,
            ev.event_id,
            LogSanitizer::sanitize_text(&ev.domain),
            ev.record_type,
            LogSanitizer::sanitize_text(&ev.resolved_data),
            ev.ttl,
            ev.flags,
            ev.action,
            ev.shannon_entropy,
            if ev.is_dga_suspect { 1i64 } else { 0i64 },
            if ev.is_non_allowlisted { 1i64 } else { 0i64 },
            ev.timestamp_unix,
        ])
        .map_err(|e| e.to_string())?;
        count += 1;
    }
    update_collector_status("dns_events", CollectorStatus::Ok, count, "ok");
    Ok(())
}

pub fn populate_process_events(tx: &Transaction) -> Result<(), String> {
    let mut stmt = tx
        .prepare_cached(
            "INSERT INTO process_events (osquery_id, event_id, action, pid, ppid, name, path, cmdline, \
             uid, exit_code, timestamp_ns) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .map_err(|e| e.to_string())?;

    let events: Vec<_> = LIVE_PROCESS_EVENTS.read().iter().cloned().collect();
    let mut count = 0usize;
    for ev in events {
        if count >= MAX_COLLECTOR_ROWS {
            break;
        }
        let osq_id = if ev.osquery_id.is_empty() {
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
        } else {
            ev.osquery_id
        };
        stmt.execute(rusqlite::params![
            osq_id,
            ev.event_id,
            ev.action,
            ev.pid,
            ev.ppid,
            LogSanitizer::sanitize_text(&ev.name),
            LogSanitizer::sanitize_text(&ev.path),
            LogSanitizer::sanitize_text(&ev.cmdline),
            ev.uid,
            ev.exit_code,
            ev.timestamp_ns,
        ])
        .map_err(|e| e.to_string())?;
        count += 1;
    }
    update_collector_status("process_events", CollectorStatus::Ok, count, "ok");
    Ok(())
}

pub fn populate_socket_events(tx: &Transaction) -> Result<(), String> {
    let mut stmt = tx
        .prepare_cached(
            "INSERT INTO socket_events (osquery_id, event_id, action, pid, process_name, image_path, \
             local_port, remote_address, remote_port, direction, state, alert_reason, timestamp_unix) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .map_err(|e| e.to_string())?;

    let events: Vec<_> = LIVE_SOCKET_EVENTS.read().iter().cloned().collect();
    let mut count = 0usize;
    for ev in events {
        if count >= MAX_COLLECTOR_ROWS {
            break;
        }
        let osq_id = if ev.osquery_id.is_empty() {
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
        } else {
            ev.osquery_id
        };
        stmt.execute(rusqlite::params![
            osq_id,
            ev.event_id,
            ev.action,
            ev.pid,
            LogSanitizer::sanitize_text(&ev.process_name),
            LogSanitizer::sanitize_text(&ev.image_path),
            ev.local_port,
            LogSanitizer::sanitize_text(&ev.remote_address),
            ev.remote_port,
            ev.direction,
            ev.state,
            LogSanitizer::sanitize_text(&ev.alert_reason),
            ev.timestamp_unix,
        ])
        .map_err(|e| e.to_string())?;
        count += 1;
    }
    update_collector_status("socket_events", CollectorStatus::Ok, count, "ok");
    Ok(())
}

pub fn populate_collector_health(tx: &Transaction) -> Result<(), String> {
    let mut stmt = tx
        .prepare_cached(
            "INSERT INTO collector_health (table_name, status, row_count, reason, last_collected_unix) \
             VALUES (?, ?, ?, ?, ?)",
        )
        .map_err(|e| e.to_string())?;

    let statuses = snapshot_collector_statuses();
    for rec in statuses {
        stmt.execute(rusqlite::params![
            rec.table_name,
            rec.status.as_str(),
            rec.row_count as i64,
            LogSanitizer::sanitize_text(&rec.reason),
            rec.last_collected_unix as i64,
        ])
        .map_err(|e| e.to_string())?;
    }
    Ok(())
}

// ============================================================================
// Telemetry Virtual Tables
// ============================================================================

pub fn populate_agent_interceptions(tx: &Transaction) -> Result<(), String> {
    let mut stmt = tx
        .prepare_cached(
            "INSERT INTO agent_interceptions (osquery_id, event_id, timestamp_utc, agent_kind, tool_name, \
             command_line, verdict, rationale, pid, denied_by_layer, file_path, session_id) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .map_err(|e| e.to_string())?;

    let host_pid = std::process::id() as i64;
    let interceptions = snapshot_interceptions();
    let count = interceptions.len();
    for item in interceptions {
        let verdict_str = if item.allowed { "ALLOW" } else { "DENY" };
        let cmd_or_path = item.command.or_else(|| item.file_path.clone());
        let cmd_ref = cmd_or_path.as_deref().unwrap_or("");
        let tool_ref = item.tool_name.as_deref().unwrap_or("");
        let layer_ref = item.denied_by_layer.as_deref().unwrap_or("");
        let session_ref = item.session_id.as_deref().unwrap_or("");
        let osquery_id = compute_stable_osquery_id(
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
        let event_id = if item.event_id.is_empty() {
            osquery_id.clone()
        } else {
            item.event_id
        };

        stmt.execute(rusqlite::params![
            osquery_id,
            event_id,
            item.timestamp_utc,
            item.agent,
            item.tool_name,
            cmd_or_path,
            verdict_str,
            item.rationale,
            host_pid,
            item.denied_by_layer,
            item.file_path,
            item.session_id,
        ])
        .map_err(|e| e.to_string())?;
    }
    update_collector_status("agent_interceptions", CollectorStatus::Ok, count, "ok");
    Ok(())
}

pub fn populate_exec_events(tx: &Transaction) -> Result<(), String> {
    let mut stmt = tx
        .prepare_cached(
            "INSERT INTO exec_events (osquery_id, event_id, timestamp_ns, pid, ppid, image_path, \
             cmdline, uid, euid, exit_code) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .map_err(|e| e.to_string())?;

    let events = EXEC_SENSOR_BUFFER.snapshot();
    let count = events.len();
    for ev in events {
        let pid_s = ev.pid.to_string();
        let ppid_s = ev.ppid.to_string();
        let ts_s = ev.timestamp_ns.to_string();
        let osquery_id = compute_stable_osquery_id(
            "exec_events",
            &[&pid_s, &ppid_s, &ev.image_path, &ev.cmdline, &ts_s],
        );
        stmt.execute(rusqlite::params![
            osquery_id,
            osquery_id,
            ev.timestamp_ns as i64,
            ev.pid as i64,
            ev.ppid as i64,
            ev.image_path,
            ev.cmdline,
            ev.uid.map(|u| u as i64).unwrap_or(0),
            ev.euid.map(|u| u as i64).unwrap_or(0),
            ev.exit_code.map(|c| c as i64),
        ])
        .map_err(|e| e.to_string())?;
    }
    update_collector_status("exec_events", CollectorStatus::Ok, count, "ok");
    Ok(())
}

pub fn populate_circumvention_events(tx: &Transaction) -> Result<(), String> {
    let mut stmt = tx
        .prepare_cached(
            "INSERT INTO circumvention_events (osquery_id, signal_id, session_id, pid, parent_pid, \
             command_line, executable, privilege_class, exit_code, is_permission_denied, \
             pattern_kind, timestamp_utc) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .map_err(|e| e.to_string())?;

    let denials = GLOBAL_CORRELATOR.snapshot_denials();
    let count = denials.len();
    for d in denials {
        let ppid_val = d.parent_pid.map(|p| p as i64).unwrap_or(0);
        let code_val = d.exit_code.map(|c| c as i64).unwrap_or(1);
        let pattern_str = format!("{:?}", d.pattern_kind);
        let pid_s = d.pid.to_string();
        let osquery_id = compute_stable_osquery_id(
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

        stmt.execute(rusqlite::params![
            osquery_id,
            d.signal_id,
            d.session_id,
            d.pid as i64,
            ppid_val,
            d.command_line,
            d.executable,
            format!("{:?}", d.privilege_class),
            code_val,
            if d.is_permission_denied { 1i64 } else { 0i64 },
            pattern_str,
            d.timestamp_utc,
        ])
        .map_err(|e| e.to_string())?;
    }
    update_collector_status("circumvention_events", CollectorStatus::Ok, count, "ok");
    Ok(())
}

pub fn populate_dlp_semantic_events(tx: &Transaction) -> Result<(), String> {
    let mut stmt = tx
        .prepare_cached(
            "INSERT INTO dlp_semantic_events (osquery_id, event_id, timestamp_utc, kind, classification, \
             policy, snippet, confidence, source_label) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .map_err(|e| e.to_string())?;

    let events = query_recent_semantic_events(1000);
    let count = events.len();
    for ev in events {
        let kind_s = format!("{:?}", ev.kind);
        let cls_s = format!("{:?}", ev.classification);
        let pol_s = format!("{:?}", ev.policy);
        let osquery_id = compute_stable_osquery_id(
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
        stmt.execute(rusqlite::params![
            osquery_id,
            ev.event_id,
            ev.timestamp_utc,
            kind_s,
            cls_s,
            pol_s,
            ev.snippet,
            ev.confidence as f64,
            ev.source_label,
        ])
        .map_err(|e| e.to_string())?;
    }
    update_collector_status("dlp_semantic_events", CollectorStatus::Ok, count, "ok");
    Ok(())
}

pub fn populate_edr_threats(tx: &Transaction) -> Result<(), String> {
    let mut stmt = tx
        .prepare_cached(
            "INSERT INTO edr_threats (osquery_id, threat_id, timestamp, name, severity, \
             process_name, pid, action, hash) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .map_err(|e| e.to_string())?;

    let threats: Vec<_> = LIVE_EDR_THREATS.read().iter().cloned().collect();
    let count = threats.len();
    for t in threats {
        let osq_id = if t.osquery_id.is_empty() {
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
        } else {
            t.osquery_id
        };
        stmt.execute(rusqlite::params![
            osq_id,
            t.threat_id,
            t.timestamp,
            LogSanitizer::sanitize_text(&t.name),
            t.severity,
            LogSanitizer::sanitize_text(&t.process_name),
            t.pid,
            t.action,
            t.hash,
        ])
        .map_err(|e| e.to_string())?;
    }
    update_collector_status("edr_threats", CollectorStatus::Ok, count, "ok");
    Ok(())
}

pub fn populate_artemis_forensic_timeline(tx: &Transaction) -> Result<(), String> {
    let mut stmt = tx
        .prepare_cached(
            "INSERT INTO artemis_forensic_timeline \
             (osquery_id, timestamp_utc, timestamp_unix, artifact, direction, severity, principal, path_or_uri, summary, sha256, indicators, raw_source) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .map_err(|e| e.to_string())?;
    let events = crate::security::artemis_dfir::snapshot_artemis_forensic_timeline();
    let count = events.len();
    for ev in events {
        let ts_s = ev.timestamp_unix.to_string();
        let sha_ref = ev.sha256.as_deref().unwrap_or("");
        let osquery_id = compute_stable_osquery_id(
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
        stmt.execute(rusqlite::params![
            osquery_id,
            ev.timestamp_utc,
            ev.timestamp_unix as i64,
            ev.artifact.as_str(),
            ev.direction.as_str(),
            ev.severity.as_str(),
            ev.principal,
            ev.path_or_uri,
            ev.summary,
            ev.sha256.unwrap_or_default(),
            ev.indicators.join("; "),
            ev.raw_source,
        ])
        .map_err(|e| e.to_string())?;
    }
    update_collector_status(
        "artemis_forensic_timeline",
        CollectorStatus::Ok,
        count,
        "ok",
    );
    Ok(())
}

pub fn populate_artemis_persistence_artifacts(tx: &Transaction) -> Result<(), String> {
    let mut stmt = tx
        .prepare_cached(
            "INSERT INTO artemis_persistence_artifacts \
             (osquery_id, os_family, category, name, command_or_path, suspicious, reason, sha256) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .map_err(|e| e.to_string())?;
    let items = crate::security::artemis_dfir::snapshot_artemis_persistence_findings();
    let count = items.len();
    for item in items {
        let sha_ref = item.sha256.as_deref().unwrap_or("");
        let osquery_id = compute_stable_osquery_id(
            "artemis_persistence_artifacts",
            &[
                &item.os_family,
                &item.category,
                &item.name,
                &item.command_or_path,
                sha_ref,
            ],
        );
        stmt.execute(rusqlite::params![
            osquery_id,
            item.os_family,
            item.category,
            item.name,
            item.command_or_path,
            if item.suspicious { 1i64 } else { 0i64 },
            item.reason,
            item.sha256.unwrap_or_default(),
        ])
        .map_err(|e| e.to_string())?;
    }
    update_collector_status(
        "artemis_persistence_artifacts",
        CollectorStatus::Ok,
        count,
        "ok",
    );
    Ok(())
}

pub fn populate_artemis_liveness_events(tx: &Transaction) -> Result<(), String> {
    let mut stmt = tx
        .prepare_cached(
            "INSERT INTO artemis_liveness_events \
             (osquery_id, epoch, state, idle_secs, event_horizon_reason, timestamp_utc, timestamp_unix) \
             VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .map_err(|e| e.to_string())?;
    let events = crate::security::artemis_dfir::snapshot_artemis_liveness_events();
    let count = events.len();
    for ev in events {
        let ep_s = ev.epoch.to_string();
        let ts_s = ev.timestamp_unix.to_string();
        let osquery_id = compute_stable_osquery_id(
            "artemis_liveness_events",
            &[&ep_s, &ev.state, &ev.event_horizon_reason, &ts_s],
        );
        stmt.execute(rusqlite::params![
            osquery_id,
            ev.epoch as i64,
            ev.state,
            ev.idle_secs as i64,
            ev.event_horizon_reason,
            ev.timestamp_utc,
            ev.timestamp_unix as i64,
        ])
        .map_err(|e| e.to_string())?;
    }
    update_collector_status("artemis_liveness_events", CollectorStatus::Ok, count, "ok");
    Ok(())
}

pub fn populate_artemis_mcp_connectors(tx: &Transaction) -> Result<(), String> {
    let mut stmt = tx
        .prepare_cached(
            "INSERT INTO artemis_mcp_connectors \
             (osquery_id, config_source, server_name, command_or_url, write_capable, has_inline_secret, risk_notes) \
             VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .map_err(|e| e.to_string())?;
    let conns = crate::security::artemis_dfir::snapshot_artemis_mcp_connectors();
    let count = conns.len();
    for conn in conns {
        let osquery_id = compute_stable_osquery_id(
            "artemis_mcp_connectors",
            &[&conn.config_source, &conn.server_name, &conn.command_or_url],
        );
        stmt.execute(rusqlite::params![
            osquery_id,
            conn.config_source,
            conn.server_name,
            conn.command_or_url,
            if conn.write_capable { 1i64 } else { 0i64 },
            if conn.has_inline_secret { 1i64 } else { 0i64 },
            conn.risk_notes,
        ])
        .map_err(|e| e.to_string())?;
    }
    update_collector_status("artemis_mcp_connectors", CollectorStatus::Ok, count, "ok");
    Ok(())
}
