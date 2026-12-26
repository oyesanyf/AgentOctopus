//! Cross-Platform Live Socket Tracking & Process Inode Correlation.
//!
//! Enforces Requirement R1:
//! - Live TCP/UDP socket tracking across Windows (`GetExtendedTcpTable`, `GetExtendedUdpTable`),
//!   Linux (`/proc/net/tcp*` + `/proc/<pid>/fd/` inode correlation), and macOS.
//! - Directional classification (`INCOMING`, `OUTGOING`, `LISTEN`).
//! - Sub-second active sentinel sweep feeding Siquery discovery.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Structured relational row representing an active process socket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsQueryProcessSocketRow {
    pub pid: u32,
    pub parent_pid: u32,
    pub process_name: String,
    pub image_path: String,
    pub command_line: String,
    pub local_port: u16,
    pub remote_address: String,
    pub remote_port: u16,
    pub direction: String,
    pub state: String,
}

pub fn query_live_os_process_sockets() -> Vec<OsQueryProcessSocketRow> {
    let mut sys = sysinfo::System::new();
    sys.refresh_processes_specifics(
        sysinfo::ProcessRefreshKind::new()
            .with_exe(sysinfo::UpdateKind::OnlyIfNotSet)
            .with_cmd(sysinfo::UpdateKind::OnlyIfNotSet),
    );

    let socket_map = query_kernel_tcp_table_by_pid();
    let mut rows = Vec::new();

    for (pid_val, proc_info) in sys.processes() {
        let pid = pid_val.as_u32();
        if pid <= 4 {
            continue;
        }
        let parent_pid = proc_info.parent().map(|p| p.as_u32()).unwrap_or(0);
        let process_name = proc_info.name().to_string();
        let image_path = proc_info
            .exe()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_else(|| process_name.clone());
        let cmdline = {
            let joined = proc_info.cmd().join(" ");
            if joined.is_empty() {
                image_path.clone()
            } else {
                joined
            }
        };

        if let Some(socks) = socket_map.get(&pid) {
            for (local_port, remote_ip, remote_port, direction_str, state_str) in socks {
                rows.push(OsQueryProcessSocketRow {
                    pid,
                    parent_pid,
                    process_name: process_name.clone(),
                    image_path: image_path.clone(),
                    command_line: cmdline.clone(),
                    local_port: *local_port,
                    remote_address: remote_ip.clone(),
                    remote_port: *remote_port,
                    direction: direction_str.clone(),
                    state: state_str.clone(),
                });
            }
        }
    }
    rows
}

type KernelTcpSocketEntry = (u16, String, u16, String, String);
type KernelTcpTableByPid = HashMap<u32, Vec<KernelTcpSocketEntry>>;

#[cfg(target_os = "windows")]
fn query_kernel_tcp_table_by_pid() -> KernelTcpTableByPid {
    use std::collections::HashSet;
    use std::net::{Ipv4Addr, Ipv6Addr};

    const AF_INET: u32 = 2;
    const AF_INET6: u32 = 23;
    const TCP_TABLE_OWNER_PID_ALL: i32 = 5;
    const UDP_TABLE_OWNER_PID: i32 = 1;
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct MibTcpRowOwnerPid {
        dw_state: u32,
        dw_local_addr: u32,
        dw_local_port: u32,
        dw_remote_addr: u32,
        dw_remote_port: u32,
        dw_owning_pid: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct MibTcp6RowOwnerPid {
        uc_local_addr: [u8; 16],
        dw_local_scope_id: u32,
        dw_local_port: u32,
        uc_remote_addr: [u8; 16],
        dw_remote_scope_id: u32,
        dw_remote_port: u32,
        dw_state: u32,
        dw_owning_pid: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct MibUdpRowOwnerPid {
        dw_local_addr: u32,
        dw_local_port: u32,
        dw_owning_pid: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct MibUdp6RowOwnerPid {
        uc_local_addr: [u8; 16],
        dw_local_scope_id: u32,
        dw_local_port: u32,
        dw_owning_pid: u32,
    }

    #[link(name = "iphlpapi")]
    extern "system" {
        fn GetExtendedTcpTable(
            p_tcp_table: *mut u8,
            pdw_size: *mut u32,
            b_order: i32,
            ul_af: u32,
            table_class: i32,
            reserved: u32,
        ) -> u32;
        fn GetExtendedUdpTable(
            p_udp_table: *mut u8,
            pdw_size: *mut u32,
            b_order: i32,
            ul_af: u32,
            table_class: i32,
            reserved: u32,
        ) -> u32;
    }

    let mut map: KernelTcpTableByPid = HashMap::new();
    unsafe {
        // 1. IPv4 TCP (`AF_INET`)
        let mut size: u32 = 0;
        let res = GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if res == ERROR_INSUFFICIENT_BUFFER && size > 0 {
            let mut buf = vec![0u8; size as usize];
            if GetExtendedTcpTable(
                buf.as_mut_ptr(),
                &mut size,
                0,
                AF_INET,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            ) == 0
                && buf.len() >= 4
            {
                let num_entries = std::ptr::read_unaligned(buf.as_ptr() as *const u32) as usize;
                let rows_ptr = buf.as_ptr().add(4) as *const MibTcpRowOwnerPid;
                let max_rows =
                    (buf.len().saturating_sub(4)) / std::mem::size_of::<MibTcpRowOwnerPid>();
                let count = num_entries.min(max_rows);

                let mut listening_ports = HashSet::new();
                for i in 0..count {
                    let row = std::ptr::read_unaligned(rows_ptr.add(i));
                    if row.dw_state == 2 {
                        let lport = u16::from_be((row.dw_local_port & 0xFFFF) as u16);
                        listening_ports.insert(lport);
                    }
                }

                for i in 0..count {
                    let row = std::ptr::read_unaligned(rows_ptr.add(i));
                    let local_ip = Ipv4Addr::from(u32::from_be(row.dw_local_addr));
                    let local_port = u16::from_be((row.dw_local_port & 0xFFFF) as u16);

                    if row.dw_state == 2 {
                        map.entry(row.dw_owning_pid).or_default().push((
                            local_port,
                            local_ip.to_string(),
                            0,
                            "INCOMING".to_string(),
                            "LISTEN".to_string(),
                        ));
                    } else if row.dw_state == 3 {
                        let remote_ip = Ipv4Addr::from(u32::from_be(row.dw_remote_addr));
                        if remote_ip.is_loopback() || remote_ip.is_unspecified() {
                            continue;
                        }
                        let remote_port = u16::from_be((row.dw_remote_port & 0xFFFF) as u16);
                        map.entry(row.dw_owning_pid).or_default().push((
                            local_port,
                            remote_ip.to_string(),
                            remote_port,
                            "OUTGOING".to_string(),
                            "SYN_SENT".to_string(),
                        ));
                    } else if row.dw_state == 5 {
                        let remote_ip = Ipv4Addr::from(u32::from_be(row.dw_remote_addr));
                        if remote_ip.is_loopback() || remote_ip.is_unspecified() {
                            continue;
                        }
                        let remote_port = u16::from_be((row.dw_remote_port & 0xFFFF) as u16);
                        let is_incoming = listening_ports.contains(&local_port)
                            || (local_port < 49152 && remote_port >= 49152);
                        let direction = if is_incoming { "INCOMING" } else { "OUTGOING" };
                        map.entry(row.dw_owning_pid).or_default().push((
                            local_port,
                            remote_ip.to_string(),
                            remote_port,
                            direction.to_string(),
                            "ESTABLISHED".to_string(),
                        ));
                    }
                }
            }
        }

        // 2. IPv6 TCP (`AF_INET6`)
        let mut size6: u32 = 0;
        let res6 = GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size6,
            0,
            AF_INET6,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if res6 == ERROR_INSUFFICIENT_BUFFER && size6 > 0 {
            let mut buf6 = vec![0u8; size6 as usize];
            if GetExtendedTcpTable(
                buf6.as_mut_ptr(),
                &mut size6,
                0,
                AF_INET6,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            ) == 0
                && buf6.len() >= 4
            {
                let num_entries6 = std::ptr::read_unaligned(buf6.as_ptr() as *const u32) as usize;
                let rows_ptr6 = buf6.as_ptr().add(4) as *const MibTcp6RowOwnerPid;
                let max_rows6 =
                    (buf6.len().saturating_sub(4)) / std::mem::size_of::<MibTcp6RowOwnerPid>();
                let count6 = num_entries6.min(max_rows6);

                let mut listening_ports6 = HashSet::new();
                for i in 0..count6 {
                    let row = std::ptr::read_unaligned(rows_ptr6.add(i));
                    if row.dw_state == 2 {
                        let lport = u16::from_be((row.dw_local_port & 0xFFFF) as u16);
                        listening_ports6.insert(lport);
                    }
                }

                for i in 0..count6 {
                    let row = std::ptr::read_unaligned(rows_ptr6.add(i));
                    let local_ip = Ipv6Addr::from(row.uc_local_addr);
                    let local_port = u16::from_be((row.dw_local_port & 0xFFFF) as u16);

                    if row.dw_state == 2 {
                        map.entry(row.dw_owning_pid).or_default().push((
                            local_port,
                            local_ip.to_string(),
                            0,
                            "INCOMING".to_string(),
                            "LISTEN".to_string(),
                        ));
                    } else if row.dw_state == 3 {
                        let remote_ip = Ipv6Addr::from(row.uc_remote_addr);
                        if remote_ip.is_loopback() || remote_ip.is_unspecified() {
                            continue;
                        }
                        let remote_port = u16::from_be((row.dw_remote_port & 0xFFFF) as u16);
                        map.entry(row.dw_owning_pid).or_default().push((
                            local_port,
                            remote_ip.to_string(),
                            remote_port,
                            "OUTGOING".to_string(),
                            "SYN_SENT".to_string(),
                        ));
                    } else if row.dw_state == 5 {
                        let remote_ip = Ipv6Addr::from(row.uc_remote_addr);
                        if remote_ip.is_loopback() || remote_ip.is_unspecified() {
                            continue;
                        }
                        let remote_port = u16::from_be((row.dw_remote_port & 0xFFFF) as u16);
                        let is_incoming = listening_ports6.contains(&local_port)
                            || (local_port < 49152 && remote_port >= 49152);
                        let direction = if is_incoming { "INCOMING" } else { "OUTGOING" };
                        map.entry(row.dw_owning_pid).or_default().push((
                            local_port,
                            remote_ip.to_string(),
                            remote_port,
                            direction.to_string(),
                            "ESTABLISHED".to_string(),
                        ));
                    }
                }
            }
        }

        // 3. IPv4 UDP (`AF_INET`)
        let mut udp_size: u32 = 0;
        let udp_res = GetExtendedUdpTable(
            std::ptr::null_mut(),
            &mut udp_size,
            0,
            AF_INET,
            UDP_TABLE_OWNER_PID,
            0,
        );
        if udp_res == ERROR_INSUFFICIENT_BUFFER && udp_size > 0 {
            let mut udp_buf = vec![0u8; udp_size as usize];
            if GetExtendedUdpTable(
                udp_buf.as_mut_ptr(),
                &mut udp_size,
                0,
                AF_INET,
                UDP_TABLE_OWNER_PID,
                0,
            ) == 0
                && udp_buf.len() >= 4
            {
                let udp_entries = std::ptr::read_unaligned(udp_buf.as_ptr() as *const u32) as usize;
                let udp_rows_ptr = udp_buf.as_ptr().add(4) as *const MibUdpRowOwnerPid;
                let max_udp =
                    (udp_buf.len().saturating_sub(4)) / std::mem::size_of::<MibUdpRowOwnerPid>();
                for i in 0..udp_entries.min(max_udp) {
                    let urow = std::ptr::read_unaligned(udp_rows_ptr.add(i));
                    let local_ip = Ipv4Addr::from(u32::from_be(urow.dw_local_addr));
                    if local_ip.is_loopback() {
                        continue;
                    }
                    let local_port = u16::from_be((urow.dw_local_port & 0xFFFF) as u16);
                    let dir = if local_port == 53 || local_port == 5353 || local_port < 49152 {
                        "INCOMING/UDP"
                    } else {
                        "OUTGOING/UDP"
                    };
                    map.entry(urow.dw_owning_pid).or_default().push((
                        local_port,
                        local_ip.to_string(),
                        0,
                        dir.to_string(),
                        "UDP_ACTIVE".to_string(),
                    ));
                }
            }
        }

        // 4. IPv6 UDP (`AF_INET6`)
        let mut udp6_size: u32 = 0;
        let udp6_res = GetExtendedUdpTable(
            std::ptr::null_mut(),
            &mut udp6_size,
            0,
            AF_INET6,
            UDP_TABLE_OWNER_PID,
            0,
        );
        if udp6_res == ERROR_INSUFFICIENT_BUFFER && udp6_size > 0 {
            let mut udp6_buf = vec![0u8; udp6_size as usize];
            if GetExtendedUdpTable(
                udp6_buf.as_mut_ptr(),
                &mut udp6_size,
                0,
                AF_INET6,
                UDP_TABLE_OWNER_PID,
                0,
            ) == 0
                && udp6_buf.len() >= 4
            {
                let udp6_entries =
                    std::ptr::read_unaligned(udp6_buf.as_ptr() as *const u32) as usize;
                let udp6_rows_ptr = udp6_buf.as_ptr().add(4) as *const MibUdp6RowOwnerPid;
                let max_udp6 =
                    (udp6_buf.len().saturating_sub(4)) / std::mem::size_of::<MibUdp6RowOwnerPid>();
                for i in 0..udp6_entries.min(max_udp6) {
                    let urow = std::ptr::read_unaligned(udp6_rows_ptr.add(i));
                    let local_ip = Ipv6Addr::from(urow.uc_local_addr);
                    if local_ip.is_loopback() {
                        continue;
                    }
                    let local_port = u16::from_be((urow.dw_local_port & 0xFFFF) as u16);
                    let dir = if local_port == 53 || local_port == 5353 || local_port < 49152 {
                        "INCOMING/UDP"
                    } else {
                        "OUTGOING/UDP"
                    };
                    map.entry(urow.dw_owning_pid).or_default().push((
                        local_port,
                        local_ip.to_string(),
                        0,
                        dir.to_string(),
                        "UDP_ACTIVE".to_string(),
                    ));
                }
            }
        }
    }
    map
}

#[cfg(target_os = "linux")]
fn parse_linux_proc_net_into_inode_map(
    raw: &str,
    is_ipv6: bool,
    is_udp: bool,
    inode_map: &mut HashMap<u64, Vec<KernelTcpSocketEntry>>,
) {
    for line in raw.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        let Some((l_ip_hex, l_port_hex)) = cols[1].split_once(':') else {
            continue;
        };
        let Some((r_ip_hex, r_port_hex)) = cols[2].split_once(':') else {
            continue;
        };
        let Ok(l_port) = u16::from_str_radix(l_port_hex, 16) else {
            continue;
        };
        let Ok(r_port) = u16::from_str_radix(r_port_hex, 16) else {
            continue;
        };
        let Ok(inode) = cols[9].parse::<u64>() else {
            continue;
        };
        if inode == 0 {
            continue;
        }

        let l_ip_str = if is_ipv6 {
            decode_proc_net_ipv6_hex(l_ip_hex)
        } else {
            decode_proc_net_ipv4_hex(l_ip_hex)
        };
        let r_ip_str = if is_ipv6 {
            decode_proc_net_ipv6_hex(r_ip_hex)
        } else {
            decode_proc_net_ipv4_hex(r_ip_hex)
        };

        if is_udp {
            let dir = if r_port > 0 {
                "OUTGOING/UDP"
            } else if l_port == 53 || l_port == 5353 || l_port < 49152 {
                "INCOMING/UDP"
            } else {
                "OUTGOING/UDP"
            };
            let addr = if r_port > 0 { r_ip_str } else { l_ip_str };
            inode_map.entry(inode).or_default().push((
                l_port,
                addr,
                r_port,
                dir.to_string(),
                "UDP_ACTIVE".to_string(),
            ));
        } else {
            let is_listen = cols[3] == "0A";
            let is_syn_sent = cols[3] == "02";
            let is_established = cols[3] == "01";
            let direction = if is_listen {
                "INCOMING"
            } else if (is_established || is_syn_sent) && r_port > 0 {
                "OUTGOING"
            } else {
                "OTHER"
            };
            let state = if is_listen {
                "LISTEN"
            } else if is_established {
                "ESTABLISHED"
            } else if is_syn_sent {
                "SYN_SENT"
            } else {
                "OTHER"
            };
            inode_map.entry(inode).or_default().push((
                l_port,
                if is_listen { l_ip_str } else { r_ip_str },
                r_port,
                direction.to_string(),
                state.to_string(),
            ));
        }
    }
}

#[cfg(target_os = "linux")]
fn query_kernel_tcp_table_by_pid() -> KernelTcpTableByPid {
    let mut map: KernelTcpTableByPid = HashMap::new();
    let mut inode_map: HashMap<u64, Vec<KernelTcpSocketEntry>> = HashMap::new();

    for (path, is_ipv6, is_udp) in [
        ("/proc/net/tcp", false, false),
        ("/proc/net/tcp6", true, false),
        ("/proc/net/udp", false, true),
        ("/proc/net/udp6", true, true),
    ] {
        if let Ok(raw) = std::fs::read_to_string(path) {
            parse_linux_proc_net_into_inode_map(&raw, is_ipv6, is_udp, &mut inode_map);
        }
    }

    if inode_map.is_empty() {
        return map;
    }

    if let Ok(entries) = std::fs::read_dir("/proc") {
        for entry in entries.flatten() {
            let file_name = entry.file_name();
            let name_str = file_name.to_string_lossy();
            if let Ok(pid) = name_str.parse::<u32>() {
                let fd_dir = entry.path().join("fd");
                if let Ok(fd_entries) = std::fs::read_dir(fd_dir) {
                    for fd_entry in fd_entries.flatten() {
                        if let Ok(target) = std::fs::read_link(fd_entry.path()) {
                            let target_str = target.to_string_lossy();
                            if target_str.starts_with("socket:[") && target_str.ends_with(']') {
                                let inode_str = &target_str[8..target_str.len() - 1];
                                if let Ok(inode) = inode_str.parse::<u64>() {
                                    if let Some(sock_list) = inode_map.get(&inode) {
                                        for sock_info in sock_list {
                                            map.entry(pid).or_default().push(sock_info.clone());
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    map
}

#[cfg(any(target_os = "macos", test))]
fn split_lsof_host_port(endpoint: &str) -> Option<(String, u16)> {
    let trimmed = endpoint.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(after_open) = trimmed.strip_prefix('[') {
        let (addr, rest) = after_open.split_once(']')?;
        let port_str = rest.strip_prefix(':')?;
        let port = if port_str == "*" {
            0
        } else {
            port_str.parse::<u16>().ok()?
        };
        let norm_addr = if addr.is_empty() || addr == "*" {
            "::".to_string()
        } else {
            addr.to_string()
        };
        return Some((norm_addr, port));
    }
    let (host, port_str) = trimmed.rsplit_once(':')?;
    let port = if port_str == "*" {
        0
    } else {
        port_str.parse::<u16>().ok()?
    };
    let norm_host = if host.is_empty() || host == "*" {
        "0.0.0.0".to_string()
    } else {
        host.to_string()
    };
    Some((norm_host, port))
}

#[cfg(any(target_os = "macos", test))]
fn parse_lsof_socket_fields(raw: &str) -> KernelTcpTableByPid {
    let mut map: KernelTcpTableByPid = HashMap::new();
    let mut cur_pid: Option<u32> = None;
    let mut cur_proto: Option<String> = None;
    let mut cur_name: Option<String> = None;
    let mut cur_state: Option<String> = None;

    let flush_fd = |map: &mut KernelTcpTableByPid,
                    pid_opt: Option<u32>,
                    proto_opt: &mut Option<String>,
                    name_opt: &mut Option<String>,
                    state_opt: &mut Option<String>| {
        let proto = proto_opt.take();
        let name = name_opt.take();
        let state = state_opt.take();
        let (Some(pid), Some(proto), Some(name)) = (pid_opt, proto, name) else {
            return;
        };
        if proto == "UDP" {
            if let Some((local_s, remote_s)) = name.split_once("->") {
                if let (Some((_l_ip, l_port)), Some((r_ip, r_port))) = (
                    split_lsof_host_port(local_s),
                    split_lsof_host_port(remote_s),
                ) {
                    map.entry(pid).or_default().push((
                        l_port,
                        r_ip,
                        r_port,
                        "OUTGOING/UDP".to_string(),
                        "UDP_ACTIVE".to_string(),
                    ));
                }
            } else if let Some((l_ip, l_port)) = split_lsof_host_port(&name) {
                let dir = if l_port == 53 || l_port == 5353 || l_port < 49152 {
                    "INCOMING/UDP"
                } else {
                    "OUTGOING/UDP"
                };
                map.entry(pid).or_default().push((
                    l_port,
                    l_ip,
                    0,
                    dir.to_string(),
                    "UDP_ACTIVE".to_string(),
                ));
            }
        } else if proto == "TCP" {
            let st = state.unwrap_or_else(|| "OTHER".to_string());
            if st == "LISTEN" {
                if let Some((l_ip, l_port)) = split_lsof_host_port(&name) {
                    map.entry(pid).or_default().push((
                        l_port,
                        l_ip,
                        0,
                        "INCOMING".to_string(),
                        "LISTEN".to_string(),
                    ));
                }
            } else if let Some((local_s, remote_s)) = name.split_once("->") {
                if let (Some((_l_ip, l_port)), Some((r_ip, r_port))) = (
                    split_lsof_host_port(local_s),
                    split_lsof_host_port(remote_s),
                ) {
                    let dir = if st == "SYN_SENT" {
                        "OUTGOING"
                    } else if l_port < 49152 && r_port >= 49152 {
                        "INCOMING"
                    } else {
                        "OUTGOING"
                    };
                    map.entry(pid)
                        .or_default()
                        .push((l_port, r_ip, r_port, dir.to_string(), st));
                }
            }
        }
    };

    for line in raw.lines() {
        if line.is_empty() {
            continue;
        }
        let tag = line.as_bytes()[0];
        let val = &line[1..];
        match tag {
            b'p' => {
                flush_fd(
                    &mut map,
                    cur_pid,
                    &mut cur_proto,
                    &mut cur_name,
                    &mut cur_state,
                );
                cur_pid = val.trim().parse::<u32>().ok();
            }
            b'f' => {
                flush_fd(
                    &mut map,
                    cur_pid,
                    &mut cur_proto,
                    &mut cur_name,
                    &mut cur_state,
                );
            }
            b'P' => {
                cur_proto = Some(val.trim().to_ascii_uppercase());
            }
            b'n' => {
                cur_name = Some(val.trim().to_string());
            }
            b'T' => {
                if let Some(st) = val.strip_prefix("ST=") {
                    cur_state = Some(st.trim().to_ascii_uppercase());
                }
            }
            _ => {}
        }
    }
    flush_fd(
        &mut map,
        cur_pid,
        &mut cur_proto,
        &mut cur_name,
        &mut cur_state,
    );
    map
}

#[cfg(target_os = "macos")]
fn query_kernel_tcp_table_by_pid() -> KernelTcpTableByPid {
    use std::process::{Command, Stdio};

    let output = Command::new("/usr/sbin/lsof")
        .args(["-nP", "-iTCP", "-iUDP", "-F", "pPnT"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .or_else(|_| {
            Command::new("lsof")
                .args(["-nP", "-iTCP", "-iUDP", "-F", "pPnT"])
                .stdin(Stdio::null())
                .stderr(Stdio::null())
                .output()
        });

    let Ok(out) = output else {
        return HashMap::new();
    };
    if out.stdout.is_empty() {
        return HashMap::new();
    }
    let raw = String::from_utf8_lossy(&out.stdout);
    parse_lsof_socket_fields(&raw)
}

#[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
fn query_kernel_tcp_table_by_pid() -> KernelTcpTableByPid {
    HashMap::new()
}

#[cfg(target_os = "linux")]
fn decode_proc_net_ipv4_hex(hex_str: &str) -> String {
    if hex_str.len() == 8 {
        if let Ok(raw) = u32::from_str_radix(hex_str, 16) {
            let [a, b, c, d] = raw.to_le_bytes();
            return format!("{a}.{b}.{c}.{d}");
        }
    }
    hex_str.to_string()
}

#[cfg(target_os = "linux")]
fn decode_proc_net_ipv6_hex(hex_str: &str) -> String {
    if hex_str.len() == 32 {
        let mut bytes = [0u8; 16];
        let mut ok = true;
        for w in 0..4 {
            if let Ok(word) = u32::from_str_radix(&hex_str[w * 8..(w + 1) * 8], 16) {
                bytes[w * 4..w * 4 + 4].copy_from_slice(&word.to_le_bytes());
            } else {
                ok = false;
                break;
            }
        }
        if ok {
            return std::net::Ipv6Addr::from(bytes).to_string();
        }
    }
    hex_str.to_string()
}

// =============================================================================
// Lateral-Movement Socket Scanner & Newly Opened LISTEN Socket Watchdog
// =============================================================================

/// Scans observed OS process socket rows against `LateralMovementBlocker`, returning all blocked
/// lateral/IoT/cloud-metadata verdicts and automatically tripping Ring 4 quarantine when multi-target
/// LAN probing thresholds are crossed.
pub fn scan_sockets_for_lateral_movement(
    rows: &[OsQueryProcessSocketRow],
    blocker: &crate::security::host_network_isolation::LateralMovementBlocker,
    sentinel: Option<&crate::sentinel_ring::SentinelSupervisor>,
) -> Vec<crate::security::host_network_isolation::LateralMovementVerdict> {
    let mut blocked = Vec::new();
    for row in rows {
        // Windows `GetExtendedUdpTable` (`UDP_ACTIVE`) only reports the process's local bind IP
        // (never a remote peer IP/port), so feeding it as a remote target would misclassify the
        // host's own LAN NIC address as an outbound lateral-movement probe.
        if row.state.eq_ignore_ascii_case("UDP_ACTIVE") {
            continue;
        }
        let is_outbound = row.direction.eq_ignore_ascii_case("OUTGOING")
            || row.direction.eq_ignore_ascii_case("OUTGOING/UDP");
        if !is_outbound || row.remote_address.trim().is_empty() || row.remote_port == 0 {
            continue;
        }
        let verdict = blocker.evaluate_outbound_connection(
            row.pid,
            &row.process_name,
            &row.remote_address,
            row.remote_port,
            sentinel,
        );
        if !verdict.allowed {
            blocked.push(verdict);
        }
    }
    blocked
}

/// Default allowlisted binary stems permitted to open new TCP/UDP `LISTEN` sockets without alert.
/// OS system binaries additionally require residing in a trusted OS system directory when a full
/// `image_path` is available, preventing `/tmp/svchost` or `C:\Temp\svchost.exe` spoofing.
pub const DEFAULT_LISTEN_ALLOWLIST_BINARIES: &[&str] = &[
    "agent_octopus",
    "octopus",
    "octopus-sentinel",
    "octopus-supervisor",
    "system",
    "svchost",
    "lsass",
    "services",
    "wininit",
    "spoolsv",
    "systemd",
    "systemd-resolved",
    "mdnsresponder",
    "launchd",
];

const OS_SYSTEM_LISTEN_BINARIES: &[&str] = &[
    "system",
    "svchost",
    "lsass",
    "services",
    "wininit",
    "spoolsv",
    "systemd",
    "systemd-resolved",
    "mdnsresponder",
    "launchd",
];

fn is_trusted_os_system_binary_path(image_path: &str) -> bool {
    let trimmed = image_path.trim();
    if trimmed.is_empty() || (!trimmed.contains('/') && !trimmed.contains('\\')) {
        // Bare process name (no path reported by OS, e.g. kernel System PID 4)
        return true;
    }
    let norm = trimmed.replace('\\', "/").to_ascii_lowercase();
    norm.contains("/windows/system32/")
        || norm.contains("/windows/syswow64/")
        || norm.starts_with("/sbin/")
        || norm.starts_with("/usr/sbin/")
        || norm.starts_with("/lib/systemd/")
        || norm.starts_with("/usr/lib/systemd/")
        || norm.starts_with("/system/library/")
        || norm.starts_with("/usr/libexec/")
}

/// High-risk inference, container, or backdoor ports that escalate a newly opened `LISTEN` alert to Critical.
pub const HIGH_RISK_LISTEN_PORTS: [u16; 11] = [
    22, 2375, 2376, 3389, 4444, 5555, 5900, 8000, 8080, 9000, 11434,
];

/// Alert emitted when a non-allowlisted binary opens a new `LISTEN` socket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListenSocketAlert {
    pub pid: u32,
    pub process_name: String,
    pub image_path: String,
    pub bind_address: String,
    pub local_port: u16,
    pub severity: String,
    pub exposed_to_lan: bool,
    pub high_risk_port: bool,
    pub reason: String,
    pub detected_at_unix: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
struct ListenSocketKey {
    pid: u32,
    process_stem: String,
    local_port: u16,
    bind_address: String,
}

/// Read-only status snapshot of `ListenSocketWatchdog`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListenSocketWatchdogSnapshot {
    pub baseline_listener_count: usize,
    pub allowlisted_binaries: Vec<String>,
    pub total_alerts: usize,
    pub recent_alerts: Vec<ListenSocketAlert>,
}

fn normalize_binary_stem(name_or_path: &str) -> String {
    let base = name_or_path
        .trim()
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(name_or_path)
        .to_ascii_lowercase();
    base.strip_suffix(".exe").unwrap_or(&base).to_string()
}

fn is_lan_or_wildcard_bind(addr: &str) -> bool {
    let trimmed = addr.trim().trim_matches(['[', ']']);
    if trimmed.is_empty() || trimmed == "0.0.0.0" || trimmed == "::" || trimmed == "*" {
        return true;
    }
    if let Ok(ip) = trimmed.parse::<std::net::IpAddr>() {
        return !ip.is_loopback();
    }
    true
}

/// Monitors OS `LISTEN` sockets across sweeps and alerts on any newly opened listening socket
/// owned by a non-allowlisted binary (detecting unauthorized inference servers, reverse proxies,
/// or latent backdoor listeners).
pub struct ListenSocketWatchdog {
    allowlisted_binaries: parking_lot::RwLock<std::collections::HashSet<String>>,
    baseline_listeners: parking_lot::RwLock<std::collections::HashSet<ListenSocketKey>>,
    baseline_captured: std::sync::atomic::AtomicBool,
    alerts: parking_lot::RwLock<std::collections::VecDeque<ListenSocketAlert>>,
}

impl Default for ListenSocketWatchdog {
    fn default() -> Self {
        Self::new()
    }
}

impl ListenSocketWatchdog {
    #[must_use]
    pub fn new() -> Self {
        let mut allow = std::collections::HashSet::new();
        for &bin in DEFAULT_LISTEN_ALLOWLIST_BINARIES {
            allow.insert(bin.to_string());
        }
        Self {
            allowlisted_binaries: parking_lot::RwLock::new(allow),
            baseline_listeners: parking_lot::RwLock::new(std::collections::HashSet::new()),
            baseline_captured: std::sync::atomic::AtomicBool::new(false),
            alerts: parking_lot::RwLock::new(std::collections::VecDeque::with_capacity(256)),
        }
    }

    pub fn allow_binary(&self, binary_name_or_path: &str) {
        let stem = normalize_binary_stem(binary_name_or_path);
        if !stem.is_empty() {
            self.allowlisted_binaries.write().insert(stem);
        }
    }

    #[must_use]
    pub fn is_binary_allowlisted(&self, process_name: &str, image_path: &str) -> bool {
        let allow = self.allowlisted_binaries.read();
        let stem_name = normalize_binary_stem(process_name);
        let stem_img = normalize_binary_stem(image_path);

        // Require the actual on-disk image stem (when present) to be allowlisted rather than
        // allowing a spoofed process_name to bypass an untrusted image_path.
        let effective_stem = if !stem_img.is_empty() {
            if !stem_name.is_empty() && stem_name != stem_img && !allow.contains(&stem_name) {
                return false;
            }
            stem_img.as_str()
        } else {
            stem_name.as_str()
        };

        if !allow.contains(effective_stem) {
            return false;
        }

        if OS_SYSTEM_LISTEN_BINARIES.contains(&effective_stem)
            && !is_trusted_os_system_binary_path(image_path)
        {
            return false;
        }

        true
    }

    /// Captures the initial baseline of currently open `LISTEN` sockets.
    pub fn capture_baseline(&self, rows: &[OsQueryProcessSocketRow]) -> usize {
        let mut base = self.baseline_listeners.write();
        base.clear();
        for row in rows {
            if Self::is_listen_row(row) {
                base.insert(Self::row_key(row));
            }
        }
        self.baseline_captured
            .store(true, std::sync::atomic::Ordering::SeqCst);
        base.len()
    }

    fn is_listen_row(row: &OsQueryProcessSocketRow) -> bool {
        row.state.eq_ignore_ascii_case("LISTEN") || row.direction.eq_ignore_ascii_case("LISTEN")
    }

    fn row_key(row: &OsQueryProcessSocketRow) -> ListenSocketKey {
        ListenSocketKey {
            pid: row.pid,
            process_stem: normalize_binary_stem(&row.process_name),
            local_port: row.local_port,
            bind_address: row.remote_address.trim().to_string(),
        }
    }

    /// Evaluates a live or synthetic socket snapshot against the baseline and binary allowlist,
    /// returning alerts for every newly opened `LISTEN` socket from a non-allowlisted binary.
    pub fn evaluate_socket_rows(&self, rows: &[OsQueryProcessSocketRow]) -> Vec<ListenSocketAlert> {
        if !self
            .baseline_captured
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            self.capture_baseline(rows);
            return Vec::new();
        }

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        let mut new_alerts = Vec::new();
        let mut base = self.baseline_listeners.write();

        for row in rows {
            if !Self::is_listen_row(row) {
                continue;
            }
            let key = Self::row_key(row);
            if base.contains(&key) {
                continue;
            }
            // Record newly observed listener so we alert once per newly opened socket instance.
            base.insert(key);

            if self.is_binary_allowlisted(&row.process_name, &row.image_path) {
                continue;
            }

            let exposed_to_lan = is_lan_or_wildcard_bind(&row.remote_address);
            let high_risk_port = HIGH_RISK_LISTEN_PORTS.contains(&row.local_port);
            let severity = if exposed_to_lan || high_risk_port {
                "CRITICAL"
            } else {
                "HIGH"
            };
            let bind_disp = if row.remote_address.trim().is_empty() {
                "0.0.0.0".to_string()
            } else {
                row.remote_address.clone()
            };
            let alert = ListenSocketAlert {
                pid: row.pid,
                process_name: row.process_name.clone(),
                image_path: row.image_path.clone(),
                bind_address: bind_disp.clone(),
                local_port: row.local_port,
                severity: severity.to_string(),
                exposed_to_lan,
                high_risk_port,
                reason: format!(
                    "NEW_UNALLOWLISTED_LISTEN_SOCKET: Non-allowlisted binary '{}' (PID {}) opened LISTEN socket on {}:{} (lan_exposed={}, high_risk_port={})",
                    row.process_name, row.pid, bind_disp, row.local_port, exposed_to_lan, high_risk_port
                ),
                detected_at_unix: now,
            };
            new_alerts.push(alert);
        }
        drop(base);

        if !new_alerts.is_empty() {
            let mut log = self.alerts.write();
            for a in &new_alerts {
                if log.len() >= 256 {
                    log.pop_front();
                }
                log.push_back(a.clone());
            }
        }
        new_alerts
    }

    #[must_use]
    pub fn snapshot(&self) -> ListenSocketWatchdogSnapshot {
        let mut allow: Vec<String> = self.allowlisted_binaries.read().iter().cloned().collect();
        allow.sort();
        let alerts = self.alerts.read();
        ListenSocketWatchdogSnapshot {
            baseline_listener_count: self.baseline_listeners.read().len(),
            allowlisted_binaries: allow,
            total_alerts: alerts.len(),
            recent_alerts: alerts.iter().rev().take(25).cloned().collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_query_live_os_process_sockets() {
        // Bind a real ephemeral loopback TCP listener owned by the current process so even an
        // unprivileged, freshly booted macOS/Linux/Windows CI runner always has a live socket.
        let _listener = std::net::TcpListener::bind("127.0.0.1:0")
            .expect("bind ephemeral loopback listener for live socket discovery");
        let rows = query_live_os_process_sockets();
        assert!(!rows.is_empty(), "Should discover live OS process sockets");
        assert!(
            !rows
                .iter()
                .any(|r| r.direction == "NONE" || r.state == "RUNNING"),
            "Must never emit placeholder non-socket rows"
        );
        assert!(
            !rows
                .iter()
                .any(|r| r.state == "UDP_ACTIVE" && r.remote_port == 53),
            "Windows UDP rows must never hardcode remote_port = 53"
        );
    }

    #[test]
    fn test_parse_lsof_socket_fields_macos_parity() {
        let sample = "\
p4242
f4
PTCP
n127.0.0.1:5005
TST=LISTEN
f5
PTCP
n192.168.1.50:54321->140.82.114.4:443
TST=ESTABLISHED
f6
PUDP
n[::]:5353
p9001
f3
PTCP
n[::1]:8080
TST=LISTEN
";
        let table = parse_lsof_socket_fields(sample);
        let p4242 = table.get(&4242).expect("pid 4242 sockets parsed");
        assert_eq!(p4242.len(), 3);
        assert_eq!(p4242[0].0, 5005);
        assert_eq!(p4242[0].1, "127.0.0.1");
        assert_eq!(p4242[0].3, "INCOMING");
        assert_eq!(p4242[0].4, "LISTEN");
        assert_eq!(p4242[1].1, "140.82.114.4");
        assert_eq!(p4242[1].2, 443);
        assert_eq!(p4242[1].3, "OUTGOING");
        assert_eq!(p4242[1].4, "ESTABLISHED");
        assert_eq!(p4242[2].0, 5353);
        assert_eq!(p4242[2].3, "INCOMING/UDP");
        assert_eq!(p4242[2].4, "UDP_ACTIVE");

        let p9001 = table.get(&9001).expect("pid 9001 sockets parsed");
        assert_eq!(p9001.len(), 1);
        assert_eq!(p9001[0].0, 8080);
        assert_eq!(p9001[0].1, "::1");
        assert_eq!(p9001[0].4, "LISTEN");
    }
}
