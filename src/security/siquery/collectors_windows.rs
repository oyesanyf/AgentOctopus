//! Native Windows OS Collectors (and Honest UnsupportedOs Stubs) for Siquery.
//!
//! Pure-Rust implementation using `windows-sys`, `LoadLibraryW`/`GetProcAddress`,
//! and `#[link(name = ...)]` with zero external `osqueryd` or copied open-source code.

use rusqlite::Transaction;
use sysinfo::System;

use crate::security::siquery::event_rings::{update_collector_status, CollectorStatus};

pub const MAX_DNS_CACHE_NODES: usize = 4096;
pub const MAX_OPEN_FILE_HANDLES: usize = 512;

/// Live DNS cache entry extracted from Windows DNS client cache (`dnsapi.dll`).
#[derive(Debug, Clone)]
pub struct LiveDnsCacheEntry {
    pub name: String,
    pub record_type: String,
    pub data: String,
    pub ttl: i64,
    pub flags: i64,
}

/// Live kernel driver entry extracted from SCM + `executable_identity` + BYOVD matcher.
#[derive(Debug, Clone)]
pub struct LiveDriverEntry {
    pub name: String,
    pub display_name: String,
    pub path: String,
    pub state: String,
    pub start_mode: String,
    pub signed: bool,
    pub byovd_match: Option<String>,
}

// ============================================================================
// Pure-Rust Cross-OS Binary & Text Parsers (Testable on All Platforms)
// ============================================================================

/// Converts a Windows `FILETIME` (100-nanosecond intervals since 1601-01-01 UTC) to ISO-8601 UTC.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn filetime_to_iso8601(filetime: u64) -> String {
    const EPOCH_DIFF_SECS: u64 = 11_644_473_600;
    let total_secs = filetime / 10_000_000;
    if total_secs <= EPOCH_DIFF_SECS {
        return String::new();
    }
    let unix_secs = (total_secs - EPOCH_DIFF_SECS) as i64;
    chrono::DateTime::<chrono::Utc>::from_timestamp(unix_secs, 0)
        .map(|dt| dt.format("%Y-%m-%d %H:%M:%S").to_string())
        .unwrap_or_default()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ShimcacheEntry {
    pub path: String,
    pub size: i64,
    pub exec_flag: i64,
    pub last_modified: String,
}

/// Pure-Rust Windows 10/11 `10ts` AppCompatCache binary parser with strict checked bounds.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn parse_shimcache_10ts(data: &[u8], max_entries: usize) -> Vec<ShimcacheEntry> {
    let mut out = Vec::new();
    if data.len() < 0x34 || max_entries == 0 {
        return out;
    }

    let hdr_size = u32::from_le_bytes([data[0], data[1], data[2], data[3]]) as usize;
    let mut offset = if (hdr_size == 0x30 || hdr_size == 0x34)
        && hdr_size + 12 <= data.len()
        && &data[hdr_size..hdr_size + 4] == b"10ts"
    {
        hdr_size
    } else if data.len() >= 0x34 + 12 && &data[0x34..0x38] == b"10ts" {
        0x34
    } else if data.len() >= 0x30 + 12 && &data[0x30..0x34] == b"10ts" {
        0x30
    } else {
        return out;
    };

    while offset + 12 <= data.len() && out.len() < max_entries {
        if &data[offset..offset + 4] != b"10ts" {
            break;
        }
        let entry_data_size = u32::from_le_bytes([
            data[offset + 8],
            data[offset + 9],
            data[offset + 10],
            data[offset + 11],
        ]) as usize;

        let Some(next_offset) = offset
            .checked_add(12)
            .and_then(|v| v.checked_add(entry_data_size))
        else {
            break;
        };
        if next_offset > data.len() || entry_data_size < 14 {
            break;
        }

        let payload_start = offset + 12;
        let path_len = u16::from_le_bytes([data[payload_start], data[payload_start + 1]]) as usize;
        let Some(path_start) = payload_start.checked_add(2) else {
            break;
        };
        let Some(path_end) = path_start.checked_add(path_len) else {
            break;
        };
        if path_end + 8 > next_offset {
            offset = next_offset;
            continue;
        }

        let path_u16: Vec<u16> = data[path_start..path_end]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .take_while(|&c| c != 0)
            .collect();
        let raw_path = String::from_utf16_lossy(&path_u16);
        let norm_path = crate::security::executable_identity::normalize_windows_nt_path(&raw_path);
        let path_clean = crate::security::log_sanitizer::LogSanitizer::sanitize_text(&norm_path);

        let ft_bytes = &data[path_end..path_end + 8];
        let filetime = u64::from_le_bytes([
            ft_bytes[0],
            ft_bytes[1],
            ft_bytes[2],
            ft_bytes[3],
            ft_bytes[4],
            ft_bytes[5],
            ft_bytes[6],
            ft_bytes[7],
        ]);
        let last_modified = filetime_to_iso8601(filetime);

        let blob_size = if path_end + 12 <= next_offset {
            u32::from_le_bytes([
                data[path_end + 8],
                data[path_end + 9],
                data[path_end + 10],
                data[path_end + 11],
            ]) as i64
        } else {
            0
        };

        if !path_clean.is_empty() {
            out.push(ShimcacheEntry {
                path: path_clean,
                size: blob_size,
                exec_flag: 1,
                last_modified,
            });
        }

        offset = next_offset;
    }

    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedFirewallRule {
    pub name: String,
    pub app_name: String,
    pub action: String,
    pub direction: String,
    pub protocol: String,
    pub local_ports: String,
    pub remote_ports: String,
    pub remote_addresses: String,
    pub enabled: String,
    pub profile: String,
}

/// Pure-Rust parser for Windows Defender Firewall registry rule strings (`v2.xx|Action=...|...`).
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn parse_firewall_rule_v2(rule_name: &str, raw_value: &str) -> ParsedFirewallRule {
    let mut action = String::new();
    let mut active = "true".to_string();
    let mut direction = String::new();
    let mut protocol = "Any".to_string();
    let mut local_ports = Vec::new();
    let mut remote_ports = Vec::new();
    let mut remote_addrs = Vec::new();
    let mut app_name = String::new();
    let mut display_name = rule_name.to_string();
    let mut profiles = Vec::new();

    for part in raw_value.split('|') {
        if let Some((k, v)) = part.split_once('=') {
            match k {
                "Action" => action = v.to_string(),
                "Active" => {
                    active = if v.eq_ignore_ascii_case("TRUE") {
                        "true".to_string()
                    } else {
                        "false".to_string()
                    };
                }
                "Dir" => {
                    direction = match v.to_ascii_lowercase().as_str() {
                        "in" => "Inbound".to_string(),
                        "out" => "Outbound".to_string(),
                        _ => v.to_string(),
                    };
                }
                "Protocol" => {
                    protocol = match v {
                        "6" => "TCP".to_string(),
                        "17" => "UDP".to_string(),
                        "1" => "ICMPv4".to_string(),
                        "58" => "ICMPv6".to_string(),
                        "256" => "Any".to_string(),
                        other => other.to_string(),
                    };
                }
                "LPort" => local_ports.push(v.to_string()),
                "RPort" => remote_ports.push(v.to_string()),
                "RA4" | "RA6" => remote_addrs.push(v.to_string()),
                "App" => app_name = v.to_string(),
                "Name" => display_name = v.to_string(),
                "Profile" => profiles.push(v.to_string()),
                _ => {}
            }
        }
    }

    ParsedFirewallRule {
        name: crate::security::log_sanitizer::LogSanitizer::sanitize_text(&display_name),
        app_name: crate::security::log_sanitizer::LogSanitizer::sanitize_text(&app_name),
        action,
        direction,
        protocol,
        local_ports: if local_ports.is_empty() {
            "*".to_string()
        } else {
            local_ports.join(",")
        },
        remote_ports: if remote_ports.is_empty() {
            "*".to_string()
        } else {
            remote_ports.join(",")
        },
        remote_addresses: if remote_addrs.is_empty() {
            "*".to_string()
        } else {
            remote_addrs.join(",")
        },
        enabled: active,
        profile: if profiles.is_empty() {
            "All".to_string()
        } else {
            profiles.join(",")
        },
    }
}

/// Pure-Rust parser for `WinHttpSettings` binary registry blob.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn parse_winhttp_settings_bytes(
    data: &[u8],
) -> Option<(String, String, String, String)> {
    if data.len() < 16 {
        return None;
    }
    let flags = u32::from_le_bytes([data[8], data[9], data[10], data[11]]);
    let proxy_len = u32::from_le_bytes([data[12], data[13], data[14], data[15]]) as usize;
    let proxy_end = 16usize.checked_add(proxy_len)?;
    if proxy_end > data.len() || proxy_len > 8192 {
        return None;
    }
    let proxy_url = String::from_utf8_lossy(&data[16..proxy_end])
        .trim_end_matches('\0')
        .to_string();

    let mut exceptions = String::new();
    if proxy_end + 4 <= data.len() {
        let bypass_len = u32::from_le_bytes([
            data[proxy_end],
            data[proxy_end + 1],
            data[proxy_end + 2],
            data[proxy_end + 3],
        ]) as usize;
        if let Some(bypass_end) = (proxy_end + 4).checked_add(bypass_len) {
            if bypass_end <= data.len() && bypass_len <= 8192 {
                exceptions = String::from_utf8_lossy(&data[proxy_end + 4..bypass_end])
                    .trim_end_matches('\0')
                    .to_string();
            }
        }
    }

    let enabled = if (flags & 0x02) != 0 && !proxy_url.is_empty() {
        "true"
    } else {
        "false"
    };
    let protocol = if enabled == "true" {
        "WINHTTP"
    } else {
        "DIRECT"
    };
    Some((
        proxy_url,
        protocol.to_string(),
        exceptions,
        enabled.to_string(),
    ))
}

// ============================================================================
// Windows Implementation (`#[cfg(windows)]`)
// ============================================================================

#[cfg(windows)]
mod win_impl {
    use super::*;
    use std::collections::{BTreeMap, HashMap, HashSet};
    use std::ffi::c_void;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::path::Path;
    use std::sync::LazyLock;

    use parking_lot::RwLock;
    use sha2::{Digest, Sha256};

    use crate::security::executable_identity::{
        normalize_windows_nt_path, verify_windows_file_or_catalog_signature,
    };
    use crate::security::log_sanitizer::LogSanitizer;
    use crate::security::siquery::collectors_common::MAX_COLLECTOR_ROWS;
    use crate::security::siquery::event_rings::{unix_now_secs, LINEAGE_OPEN_FILES_HOOK};

    const MAX_DNS_QUERY_PER_SWEEP: usize = 128;
    const MAX_DNS_QUERY_CACHE_ENTRIES: usize = 2048;

    static DNS_QUERY_CACHE: LazyLock<RwLock<BTreeMap<(String, u16), (String, i64, u64)>>> =
        LazyLock::new(|| RwLock::new(BTreeMap::new()));

    fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn read_wide_ptr(ptr: *const u16, max_chars: usize) -> String {
        if ptr.is_null() {
            return String::new();
        }
        let mut len = 0usize;
        unsafe {
            while len < max_chars && *ptr.add(len) != 0 {
                len += 1;
            }
            String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
        }
    }

    fn reg_read_string(
        hive: windows_sys::Win32::System::Registry::HKEY,
        subkey: &str,
        value_name: &str,
    ) -> Result<String, u32> {
        use windows_sys::Win32::System::Registry::{
            RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, KEY_READ, REG_EXPAND_SZ, REG_SZ,
        };
        let sub_w = to_wide(subkey);
        let mut hkey: HKEY = std::ptr::null_mut();
        let rc = unsafe { RegOpenKeyExW(hive, sub_w.as_ptr(), 0, KEY_READ, &mut hkey) };
        if rc != 0 || hkey.is_null() {
            return Err(rc as u32);
        }
        let val_w = to_wide(value_name);
        let mut val_type: u32 = 0;
        let mut buf = [0u8; 4096];
        let mut buf_len = buf.len() as u32;
        let qr = unsafe {
            RegQueryValueExW(
                hkey,
                val_w.as_ptr(),
                std::ptr::null(),
                &mut val_type,
                buf.as_mut_ptr(),
                &mut buf_len,
            )
        };
        unsafe {
            let _ = RegCloseKey(hkey);
        }
        if qr != 0 {
            return Err(qr as u32);
        }
        if val_type != REG_SZ && val_type != REG_EXPAND_SZ {
            return Err(13); // ERROR_INVALID_DATA
        }
        let u16s: Vec<u16> = buf[..(buf_len as usize).min(buf.len())]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .take_while(|&c| c != 0)
            .collect();
        Ok(String::from_utf16_lossy(&u16s))
    }

    fn reg_read_dword(
        hive: windows_sys::Win32::System::Registry::HKEY,
        subkey: &str,
        value_name: &str,
    ) -> Result<u32, u32> {
        use windows_sys::Win32::System::Registry::{
            RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, KEY_READ, REG_DWORD,
        };
        let sub_w = to_wide(subkey);
        let mut hkey: HKEY = std::ptr::null_mut();
        let rc = unsafe { RegOpenKeyExW(hive, sub_w.as_ptr(), 0, KEY_READ, &mut hkey) };
        if rc != 0 || hkey.is_null() {
            return Err(rc as u32);
        }
        let val_w = to_wide(value_name);
        let mut val_type: u32 = 0;
        let mut data: u32 = 0;
        let mut data_len: u32 = 4;
        let qr = unsafe {
            RegQueryValueExW(
                hkey,
                val_w.as_ptr(),
                std::ptr::null(),
                &mut val_type,
                (&mut data as *mut u32).cast(),
                &mut data_len,
            )
        };
        unsafe {
            let _ = RegCloseKey(hkey);
        }
        if qr != 0 {
            return Err(qr as u32);
        }
        if val_type != REG_DWORD || data_len != 4 {
            return Err(13);
        }
        Ok(data)
    }

    fn reg_read_binary(
        hive: windows_sys::Win32::System::Registry::HKEY,
        subkey: &str,
        value_name: &str,
        max_bytes: usize,
    ) -> Result<Vec<u8>, u32> {
        use windows_sys::Win32::System::Registry::{
            RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, KEY_READ, REG_BINARY,
        };
        let sub_w = to_wide(subkey);
        let mut hkey: HKEY = std::ptr::null_mut();
        let rc = unsafe { RegOpenKeyExW(hive, sub_w.as_ptr(), 0, KEY_READ, &mut hkey) };
        if rc != 0 || hkey.is_null() {
            return Err(rc as u32);
        }
        let val_w = to_wide(value_name);
        let mut val_type: u32 = 0;
        let mut data_len: u32 = 0;
        let qr = unsafe {
            RegQueryValueExW(
                hkey,
                val_w.as_ptr(),
                std::ptr::null(),
                &mut val_type,
                std::ptr::null_mut(),
                &mut data_len,
            )
        };
        if qr != 0 {
            unsafe {
                let _ = RegCloseKey(hkey);
            }
            return Err(qr as u32);
        }
        if val_type != REG_BINARY || data_len == 0 || (data_len as usize) > max_bytes {
            unsafe {
                let _ = RegCloseKey(hkey);
            }
            return Err(13);
        }
        let mut buf = vec![0u8; data_len as usize];
        let qr2 = unsafe {
            RegQueryValueExW(
                hkey,
                val_w.as_ptr(),
                std::ptr::null(),
                &mut val_type,
                buf.as_mut_ptr(),
                &mut data_len,
            )
        };
        unsafe {
            let _ = RegCloseKey(hkey);
        }
        if qr2 != 0 {
            return Err(qr2 as u32);
        }
        buf.truncate(data_len as usize);
        Ok(buf)
    }

    fn dns_type_label(w_type: u16) -> String {
        match w_type {
            1 => "A".to_string(),
            2 => "NS".to_string(),
            5 => "CNAME".to_string(),
            6 => "SOA".to_string(),
            12 => "PTR".to_string(),
            15 => "MX".to_string(),
            16 => "TXT".to_string(),
            28 => "AAAA".to_string(),
            33 => "SRV".to_string(),
            65 => "HTTPS".to_string(),
            other => format!("TYPE{}", other),
        }
    }

    // ------------------------------------------------------------------------
    // 1. DNS Cache (`dnsapi.dll`: DnsGetCacheDataTable + bounded DnsQuery_W)
    // ------------------------------------------------------------------------
    pub fn collect_live_dns_cache_entries() -> (Vec<LiveDnsCacheEntry>, CollectorStatus, String) {
        use windows_sys::Win32::Foundation::FreeLibrary;
        use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

        #[repr(C)]
        struct DnsCacheEntry {
            p_next: *mut DnsCacheEntry,
            psz_name: *mut u16,
            w_type: u16,
            w_data_length: u16,
            dw_flags: u32,
        }

        #[repr(C)]
        struct DnsRecordW {
            p_next: *mut DnsRecordW,
            p_name: *mut u16,
            w_type: u16,
            w_data_length: u16,
            flags: u32,
            dw_ttl: u32,
            dw_reserved: u32,
            data: [u8; 40],
        }

        type FnDnsGetCacheDataTable = unsafe extern "system" fn(*mut *mut DnsCacheEntry) -> i32;
        type FnDnsFree = unsafe extern "system" fn(*mut c_void, i32);
        type FnDnsQueryW = unsafe extern "system" fn(
            *const u16,
            u16,
            u32,
            *mut c_void,
            *mut *mut DnsRecordW,
            *mut c_void,
        ) -> i32;
        type FnDnsRecordListFree = unsafe extern "system" fn(*mut c_void, i32);

        const DNS_QUERY_NO_WIRE_QUERY: u32 = 0x0000_0100;
        const DNS_FREE_FLAT: i32 = 0;
        const DNS_FREE_RECORD_LIST: i32 = 1;

        let dll_w = to_wide("dnsapi.dll");
        let h_mod = unsafe { LoadLibraryW(dll_w.as_ptr()) };
        if h_mod.is_null() {
            return (
                Vec::new(),
                CollectorStatus::Degraded,
                "Failed to load dnsapi.dll".to_string(),
            );
        }

        let get_table_addr = unsafe { GetProcAddress(h_mod, b"DnsGetCacheDataTable\0".as_ptr()) };
        let dns_free_addr = unsafe { GetProcAddress(h_mod, b"DnsFree\0".as_ptr()) };
        let dns_query_addr = unsafe { GetProcAddress(h_mod, b"DnsQuery_W\0".as_ptr()) };
        let dns_rec_free_addr = unsafe { GetProcAddress(h_mod, b"DnsRecordListFree\0".as_ptr()) };

        let (Some(get_table_fn), Some(dns_free_fn)) = (get_table_addr, dns_free_addr) else {
            unsafe {
                let _ = FreeLibrary(h_mod);
            }
            return (
                Vec::new(),
                CollectorStatus::Degraded,
                "dnsapi.dll missing DnsGetCacheDataTable or DnsFree".to_string(),
            );
        };

        let dns_get_cache_table: FnDnsGetCacheDataTable =
            unsafe { std::mem::transmute(get_table_fn) };
        let dns_free: FnDnsFree = unsafe { std::mem::transmute(dns_free_fn) };
        let dns_query_opt: Option<FnDnsQueryW> =
            dns_query_addr.map(|p| unsafe { std::mem::transmute(p) });
        let dns_rec_free_opt: Option<FnDnsRecordListFree> =
            dns_rec_free_addr.map(|p| unsafe { std::mem::transmute(p) });

        let mut head: *mut DnsCacheEntry = std::ptr::null_mut();
        let ok = unsafe { dns_get_cache_table(&mut head) };
        if ok == 0 {
            unsafe {
                let _ = FreeLibrary(h_mod);
            }
            return (
                Vec::new(),
                CollectorStatus::Degraded,
                "DnsGetCacheDataTable returned FALSE".to_string(),
            );
        }

        let mut raw_nodes: Vec<(String, u16, u32)> = Vec::new();
        let mut to_free: Vec<(*mut DnsCacheEntry, *mut u16)> = Vec::new();
        let mut visited: HashSet<usize> = HashSet::new();

        let mut cur = head;
        while !cur.is_null() && visited.len() < MAX_DNS_CACHE_NODES {
            let addr = cur as usize;
            if !visited.insert(addr) {
                break; // Cycle guard
            }
            let (next, name_ptr, w_type, dw_flags) = unsafe {
                let entry = &*cur;
                (entry.p_next, entry.psz_name, entry.w_type, entry.dw_flags)
            };
            let name = read_wide_ptr(name_ptr, 512);
            if !name.is_empty() {
                raw_nodes.push((name, w_type, dw_flags));
            }
            to_free.push((cur, name_ptr));
            cur = next;
        }

        // Deterministic heap cleanup for every visited node and psz_name
        for (node_ptr, name_ptr) in to_free {
            unsafe {
                if !name_ptr.is_null() {
                    dns_free(name_ptr.cast(), DNS_FREE_FLAT);
                }
                dns_free(node_ptr.cast(), DNS_FREE_FLAT);
            }
        }

        let now = unix_now_secs();
        let mut uncached_queries = 0usize;
        let mut entries = Vec::with_capacity(raw_nodes.len());

        for (name, w_type, dw_flags) in raw_nodes {
            let clean_name = LogSanitizer::sanitize_text(&name);
            let cache_key = (clean_name.to_ascii_lowercase(), w_type);
            let mut resolved_data = String::new();
            let mut ttl: i64 = 0;

            let cache_hit = {
                let cache = DNS_QUERY_CACHE.read();
                cache.get(&cache_key).and_then(|(d, t, exp)| {
                    if *exp > now {
                        Some((d.clone(), *t))
                    } else {
                        None
                    }
                })
            };

            if let Some((d, t)) = cache_hit {
                resolved_data = d;
                ttl = t;
            } else if uncached_queries < MAX_DNS_QUERY_PER_SWEEP {
                if let (Some(dns_query), Some(dns_rec_free)) = (dns_query_opt, dns_rec_free_opt) {
                    uncached_queries += 1;
                    let wide_name = to_wide(&name);
                    let mut p_rec: *mut DnsRecordW = std::ptr::null_mut();
                    let q_status = unsafe {
                        dns_query(
                            wide_name.as_ptr(),
                            w_type,
                            DNS_QUERY_NO_WIRE_QUERY,
                            std::ptr::null_mut(),
                            &mut p_rec,
                            std::ptr::null_mut(),
                        )
                    };
                    if q_status == 0 && !p_rec.is_null() {
                        let mut r_cur = p_rec;
                        let mut r_visited: HashSet<usize> = HashSet::new();
                        let mut datas: Vec<String> = Vec::new();
                        while !r_cur.is_null() && r_visited.len() < 32 {
                            if !r_visited.insert(r_cur as usize) {
                                break;
                            }
                            let rec = unsafe { &*r_cur };
                            if rec.w_type == w_type || datas.is_empty() {
                                if ttl == 0 {
                                    ttl = rec.dw_ttl as i64;
                                }
                                match rec.w_type {
                                    1 => {
                                        let ip = Ipv4Addr::new(
                                            rec.data[0],
                                            rec.data[1],
                                            rec.data[2],
                                            rec.data[3],
                                        );
                                        datas.push(ip.to_string());
                                    }
                                    28 => {
                                        let mut octets = [0u8; 16];
                                        octets.copy_from_slice(&rec.data[..16]);
                                        let ip = Ipv6Addr::from(octets);
                                        datas.push(ip.to_string());
                                    }
                                    5 | 12 | 2 => {
                                        let host_ptr = unsafe {
                                            std::ptr::read_unaligned(
                                                rec.data.as_ptr() as *const *const u16
                                            )
                                        };
                                        let target = read_wide_ptr(host_ptr, 512);
                                        if !target.is_empty() {
                                            datas.push(target);
                                        }
                                    }
                                    _ => {}
                                }
                            }
                            r_cur = rec.p_next;
                        }
                        unsafe {
                            dns_rec_free(p_rec.cast(), DNS_FREE_RECORD_LIST);
                        }
                        resolved_data = LogSanitizer::sanitize_text(&datas.join(", "));
                        let exp = now.saturating_add((ttl.max(30) as u64).min(300));
                        let mut cache = DNS_QUERY_CACHE.write();
                        if cache.len() >= MAX_DNS_QUERY_CACHE_ENTRIES {
                            cache.clear();
                        }
                        cache.insert(cache_key, (resolved_data.clone(), ttl, exp));
                    }
                }
            }

            entries.push(LiveDnsCacheEntry {
                name: clean_name,
                record_type: dns_type_label(w_type),
                data: resolved_data,
                ttl,
                flags: dw_flags as i64,
            });
        }

        unsafe {
            let _ = FreeLibrary(h_mod);
        }
        (entries, CollectorStatus::Ok, "ok".to_string())
    }

    pub fn populate_dns_cache(tx: &Transaction) -> Result<(), String> {
        let mut stmt = tx
            .prepare_cached(
                "INSERT INTO dns_cache (name, type, data, ttl, flags) VALUES (?, ?, ?, ?, ?)",
            )
            .map_err(|e| e.to_string())?;

        let (entries, status, reason) = collect_live_dns_cache_entries();
        let count = entries.len();
        for e in entries {
            stmt.execute(rusqlite::params![
                e.name,
                e.record_type,
                e.data,
                e.ttl,
                e.flags
            ])
            .map_err(|err| err.to_string())?;
        }
        update_collector_status("dns_cache", status, count, reason);
        Ok(())
    }

    // ------------------------------------------------------------------------
    // 2. OS Version (`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`)
    // ------------------------------------------------------------------------
    pub fn populate_os_version(tx: &Transaction) -> Result<(), String> {
        use windows_sys::Win32::System::Registry::HKEY_LOCAL_MACHINE;
        let mut stmt = tx
            .prepare_cached(
                "INSERT INTO os_version (name, version, major, minor, build, platform, codename, arch) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .map_err(|e| e.to_string())?;

        let subkey = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
        let product_name = reg_read_string(HKEY_LOCAL_MACHINE, subkey, "ProductName")
            .or_else(|_| Ok::<_, u32>(System::name().unwrap_or_else(|| "Windows".to_string())))
            .unwrap_or_default();
        let major = reg_read_dword(HKEY_LOCAL_MACHINE, subkey, "CurrentMajorVersionNumber")
            .map(|v| v as i64)
            .unwrap_or(10);
        let minor = reg_read_dword(HKEY_LOCAL_MACHINE, subkey, "CurrentMinorVersionNumber")
            .map(|v| v as i64)
            .unwrap_or(0);
        let build_num =
            reg_read_string(HKEY_LOCAL_MACHINE, subkey, "CurrentBuildNumber").unwrap_or_default();
        let ubr = reg_read_dword(HKEY_LOCAL_MACHINE, subkey, "UBR").ok();
        let display_ver = reg_read_string(HKEY_LOCAL_MACHINE, subkey, "DisplayVersion")
            .or_else(|_| reg_read_string(HKEY_LOCAL_MACHINE, subkey, "ReleaseId"))
            .unwrap_or_default();
        let edition = reg_read_string(HKEY_LOCAL_MACHINE, subkey, "EditionID").unwrap_or_default();
        let version_str = match ubr {
            Some(u) if !build_num.is_empty() => format!("{}.{}.{}.{}", major, minor, build_num, u),
            _ => System::os_version().unwrap_or_else(|| format!("{}.{}", major, minor)),
        };
        let codename = if !display_ver.is_empty() {
            display_ver
        } else {
            edition
        };
        let arch = System::cpu_arch().unwrap_or_else(|| std::env::consts::ARCH.to_string());

        stmt.execute(rusqlite::params![
            LogSanitizer::sanitize_text(&product_name),
            version_str,
            major,
            minor,
            build_num,
            "windows",
            codename,
            arch,
        ])
        .map_err(|e| e.to_string())?;
        update_collector_status("os_version", CollectorStatus::Ok, 1, "ok");
        Ok(())
    }

    // ------------------------------------------------------------------------
    // 3. Network Interfaces (`iphlpapi.dll` GetIpAddrTable + Luid/Alias + sysinfo)
    // ------------------------------------------------------------------------
    fn resolve_if_alias(if_index: u32) -> String {
        #[link(name = "iphlpapi")]
        extern "system" {
            fn ConvertInterfaceIndexToLuid(interface_index: u32, interface_luid: *mut u64) -> u32;
            fn ConvertInterfaceLuidToAlias(
                interface_luid: *const u64,
                interface_alias: *mut u16,
                length: usize,
            ) -> u32;
        }
        let mut luid: u64 = 0;
        if unsafe { ConvertInterfaceIndexToLuid(if_index, &mut luid) } == 0 {
            let mut buf = [0u16; 257];
            if unsafe { ConvertInterfaceLuidToAlias(&luid, buf.as_mut_ptr(), buf.len()) } == 0 {
                let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
                let alias = String::from_utf16_lossy(&buf[..end]);
                if !alias.is_empty() {
                    return alias;
                }
            }
        }
        format!("if{}", if_index)
    }

    pub fn populate_network(tx: &Transaction) -> Result<(), String> {
        const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

        #[repr(C)]
        #[derive(Clone, Copy)]
        struct MibIpAddrRow {
            dw_addr: u32,
            dw_index: u32,
            dw_mask: u32,
            dw_bcast_addr: u32,
            dw_reasm_size: u32,
            unused1: u16,
            w_type: u16,
        }

        #[repr(C)]
        #[derive(Clone, Copy)]
        struct MibIfRow {
            wsz_name: [u16; 256],
            dw_index: u32,
            dw_type: u32,
            dw_mtu: u32,
            dw_speed: u32,
            dw_phys_addr_len: u32,
            b_phys_addr: [u8; 8],
            dw_admin_status: u32,
            dw_oper_status: u32,
            dw_last_change: u32,
            dw_in_octets: u32,
            dw_in_ucast_pkts: u32,
            dw_in_nucast_pkts: u32,
            dw_in_discards: u32,
            dw_in_errors: u32,
            dw_in_unknown_protos: u32,
            dw_out_octets: u32,
            dw_out_ucast_pkts: u32,
            dw_out_nucast_pkts: u32,
            dw_out_discards: u32,
            dw_out_errors: u32,
            dw_out_qlen: u32,
            dw_descr_len: u32,
            b_descr: [u8; 256],
        }

        #[repr(C)]
        #[derive(Clone, Copy)]
        struct MibIpForwardRow {
            dw_forward_dest: u32,
            dw_forward_mask: u32,
            dw_forward_policy: u32,
            dw_forward_next_hop: u32,
            dw_forward_if_index: u32,
            dw_forward_type: u32,
            dw_forward_proto: u32,
            dw_forward_age: u32,
            dw_forward_next_hop_as: u32,
            dw_forward_metric1: u32,
            dw_forward_metric2: u32,
            dw_forward_metric3: u32,
            dw_forward_metric4: u32,
            dw_forward_metric5: u32,
        }

        #[link(name = "iphlpapi")]
        extern "system" {
            fn GetIpAddrTable(p_ip_addr_table: *mut u8, pdw_size: *mut u32, b_order: i32) -> u32;
            fn GetIfTable(p_if_table: *mut u8, pdw_size: *mut u32, b_order: i32) -> u32;
            fn GetIpForwardTable(
                p_ip_forward_table: *mut u8,
                pdw_size: *mut u32,
                b_order: i32,
            ) -> u32;
        }

        let mut stmt_if = tx
            .prepare_cached(
                "INSERT INTO network_interfaces (interface, address, mask, interface_type, friendly_name) \
                 VALUES (?, ?, ?, ?, ?)",
            )
            .map_err(|e| e.to_string())?;

        let mut stmt_addr = tx
            .prepare_cached(
                "INSERT INTO interface_address (interface, address, mask, interface_type, friendly_name) \
                 VALUES (?, ?, ?, ?, ?)",
            )
            .map_err(|e| e.to_string())?;

        let mut stmt_det = tx
            .prepare_cached(
                "INSERT INTO interface_details (interface, mac, type, mtu, metric, \
                 ipackets, opackets, ibytes, obytes, ierrors, oerrors) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .map_err(|e| e.to_string())?;

        let mut if_count = 0usize;
        let mut ip_table_ok = false;

        unsafe {
            let mut size: u32 = 0;
            let rc = GetIpAddrTable(std::ptr::null_mut(), &mut size, 1);
            if (rc == ERROR_INSUFFICIENT_BUFFER || rc == 0) && size >= 4 {
                let mut buf = vec![0u8; size as usize];
                if GetIpAddrTable(buf.as_mut_ptr(), &mut size, 1) == 0 {
                    ip_table_ok = true;
                    let num = std::ptr::read_unaligned(buf.as_ptr() as *const u32) as usize;
                    let rows_ptr = buf.as_ptr().add(4) as *const MibIpAddrRow;
                    let max_rows =
                        buf.len().saturating_sub(4) / std::mem::size_of::<MibIpAddrRow>();
                    for i in 0..num.min(max_rows).min(MAX_COLLECTOR_ROWS) {
                        let row = std::ptr::read_unaligned(rows_ptr.add(i));
                        let addr = Ipv4Addr::from(u32::from_be(row.dw_addr)).to_string();
                        let mask = Ipv4Addr::from(u32::from_be(row.dw_mask)).to_string();
                        let alias = resolve_if_alias(row.dw_index);
                        let if_type = if Ipv4Addr::from(u32::from_be(row.dw_addr)).is_loopback() {
                            "Loopback"
                        } else {
                            "Ethernet/IPv4"
                        };
                        let alias_clean = LogSanitizer::sanitize_text(&alias);
                        stmt_if
                            .execute(rusqlite::params![
                                &alias_clean,
                                &addr,
                                &mask,
                                if_type,
                                &alias_clean
                            ])
                            .map_err(|e| e.to_string())?;
                        stmt_addr
                            .execute(rusqlite::params![
                                &alias_clean,
                                &addr,
                                &mask,
                                if_type,
                                &alias_clean
                            ])
                            .map_err(|e| e.to_string())?;
                        if_count += 1;
                    }
                }
            }
        }

        let mut if_metrics: HashMap<u32, i64> = HashMap::new();
        unsafe {
            let mut fsize: u32 = 0;
            let frc = GetIpForwardTable(std::ptr::null_mut(), &mut fsize, 0);
            if (frc == ERROR_INSUFFICIENT_BUFFER || frc == 0) && fsize >= 4 {
                let mut fbuf = vec![0u8; fsize as usize];
                if GetIpForwardTable(fbuf.as_mut_ptr(), &mut fsize, 0) == 0 {
                    let fnum = std::ptr::read_unaligned(fbuf.as_ptr() as *const u32) as usize;
                    let fptr = fbuf.as_ptr().add(4) as *const MibIpForwardRow;
                    let fmax =
                        fbuf.len().saturating_sub(4) / std::mem::size_of::<MibIpForwardRow>();
                    for i in 0..fnum.min(fmax) {
                        let frow = std::ptr::read_unaligned(fptr.add(i));
                        let m = frow.dw_forward_metric1 as i64;
                        if m > 0 {
                            if_metrics
                                .entry(frow.dw_forward_if_index)
                                .and_modify(|cur| {
                                    if m < *cur {
                                        *cur = m;
                                    }
                                })
                                .or_insert(m);
                        }
                    }
                }
            }
        }

        let mut if_details_by_alias: HashMap<String, (i64, i64, i64)> = HashMap::new();
        let mut if_table_ok = false;
        unsafe {
            let mut isize: u32 = 0;
            let irc = GetIfTable(std::ptr::null_mut(), &mut isize, 0);
            if (irc == ERROR_INSUFFICIENT_BUFFER || irc == 0) && isize >= 4 {
                let mut ibuf = vec![0u8; isize as usize];
                if GetIfTable(ibuf.as_mut_ptr(), &mut isize, 0) == 0 {
                    if_table_ok = true;
                    let inum = std::ptr::read_unaligned(ibuf.as_ptr() as *const u32) as usize;
                    let iptr = ibuf.as_ptr().add(4) as *const MibIfRow;
                    let imax = ibuf.len().saturating_sub(4) / std::mem::size_of::<MibIfRow>();
                    for i in 0..inum.min(imax) {
                        let irow = std::ptr::read_unaligned(iptr.add(i));
                        let alias = resolve_if_alias(irow.dw_index);
                        let metric = if_metrics.get(&irow.dw_index).copied().unwrap_or(0);
                        if_details_by_alias.insert(
                            alias.to_ascii_lowercase(),
                            (irow.dw_type as i64, irow.dw_mtu as i64, metric),
                        );
                    }
                }
            }
        }

        let nets = sysinfo::Networks::new_with_refreshed_list();
        let mut det_count = 0usize;
        for (name, net) in &nets {
            if det_count >= MAX_COLLECTOR_ROWS {
                break;
            }
            let name_clean = LogSanitizer::sanitize_text(name);
            let mac = net.mac_address().to_string();
            let (if_type, mtu, metric) = if_details_by_alias
                .get(&name.to_ascii_lowercase())
                .copied()
                .unwrap_or((0, 0, 0));
            let ibytes = net.total_received() as i64;
            let obytes = net.total_transmitted() as i64;
            let ipackets = net.total_packets_received() as i64;
            let opackets = net.total_packets_transmitted() as i64;
            let ierrors = net.total_errors_on_received() as i64;
            let oerrors = net.total_errors_on_transmitted() as i64;
            stmt_det
                .execute(rusqlite::params![
                    name_clean, mac, if_type, mtu, metric, ipackets, opackets, ibytes, obytes,
                    ierrors, oerrors
                ])
                .map_err(|e| e.to_string())?;
            det_count += 1;
        }

        let status = if ip_table_ok {
            CollectorStatus::Ok
        } else {
            CollectorStatus::Degraded
        };
        let reason = if ip_table_ok {
            "ok"
        } else {
            "GetIpAddrTable failed"
        };
        update_collector_status("network_interfaces", status, if_count, reason);
        update_collector_status("interface_address", status, if_count, reason);
        if if_table_ok {
            update_collector_status("interface_details", CollectorStatus::Ok, det_count, "ok");
        } else {
            update_collector_status(
                "interface_details",
                CollectorStatus::Degraded,
                det_count,
                "GetIfTable failed; MTU/type/metric unavailable",
            );
        }
        Ok(())
    }

    // ------------------------------------------------------------------------
    // 4. User Accounts (`netapi32.dll` NetUserEnum + NetLocalGroupGetMembers)
    // ------------------------------------------------------------------------
    fn lookup_user_rid(username: &str) -> i64 {
        #[link(name = "advapi32")]
        extern "system" {
            fn LookupAccountNameW(
                lp_system_name: *const u16,
                lp_account_name: *const u16,
                sid: *mut u8,
                cb_sid: *mut u32,
                referenced_domain_name: *mut u16,
                cch_referenced_domain_name: *mut u32,
                pe_use: *mut i32,
            ) -> i32;
        }
        let user_w = to_wide(username);
        let mut sid = [0u8; 128];
        let mut sid_len = sid.len() as u32;
        let mut dom = [0u16; 128];
        let mut dom_len = dom.len() as u32;
        let mut use_kind: i32 = 0;
        let ok = unsafe {
            LookupAccountNameW(
                std::ptr::null(),
                user_w.as_ptr(),
                sid.as_mut_ptr(),
                &mut sid_len,
                dom.as_mut_ptr(),
                &mut dom_len,
                &mut use_kind,
            )
        };
        if ok != 0 && sid_len >= 12 {
            let sub_auth_cnt = sid[1] as usize;
            let expected_len = 8 + sub_auth_cnt * 4;
            if expected_len <= sid_len as usize && sub_auth_cnt >= 1 {
                let off = 8 + (sub_auth_cnt - 1) * 4;
                return u32::from_le_bytes([sid[off], sid[off + 1], sid[off + 2], sid[off + 3]])
                    as i64;
            }
        }
        -1
    }

    pub fn populate_user_accounts(tx: &Transaction) -> Result<(), String> {
        use windows_sys::Win32::Foundation::FreeLibrary;
        use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

        #[repr(C)]
        struct UserInfo1 {
            usri1_name: *mut u16,
            usri1_password: *mut u16,
            usri1_password_age: u32,
            usri1_priv: u32,
            usri1_home_dir: *mut u16,
            usri1_comment: *mut u16,
            usri1_flags: u32,
            usri1_script_path: *mut u16,
        }

        #[repr(C)]
        struct LocalGroupMembersInfo1 {
            lgrmi1_sid: *mut c_void,
            lgrmi1_sidusage: u32,
            lgrmi1_name: *mut u16,
        }

        #[repr(C)]
        struct UserInfo3 {
            usri3_name: *mut u16,
            usri3_password: *mut u16,
            usri3_password_age: u32,
            usri3_priv: u32,
            usri3_home_dir: *mut u16,
            usri3_comment: *mut u16,
            usri3_flags: u32,
            usri3_script_path: *mut u16,
            usri3_auth_flags: u32,
            usri3_full_name: *mut u16,
            usri3_usr_comment: *mut u16,
            usri3_parms: *mut u16,
            usri3_workstations: *mut u16,
            usri3_last_logon: u32,
            usri3_last_logoff: u32,
            usri3_acct_expires: u32,
            usri3_max_storage: u32,
            usri3_units_per_week: u32,
            usri3_logon_hours: *mut u8,
            usri3_bad_pw_count: u32,
            usri3_num_logons: u32,
            usri3_logon_server: *mut u16,
            usri3_country_code: u32,
            usri3_code_page: u32,
            usri3_user_id: u32,
            usri3_primary_group_id: u32,
            usri3_profile: *mut u16,
            usri3_home_dir_drive: *mut u16,
            usri3_password_expired: u32,
        }

        type FnNetUserEnum = unsafe extern "system" fn(
            *const u16,
            u32,
            u32,
            *mut *mut u8,
            u32,
            *mut u32,
            *mut u32,
            *mut u32,
        ) -> u32;
        type FnNetUserGetInfo =
            unsafe extern "system" fn(*const u16, *const u16, u32, *mut *mut u8) -> u32;
        type FnNetLocalGroupGetMembers = unsafe extern "system" fn(
            *const u16,
            *const u16,
            u32,
            *mut *mut u8,
            u32,
            *mut u32,
            *mut u32,
            *mut usize,
        ) -> u32;
        type FnNetApiBufferFree = unsafe extern "system" fn(*mut c_void) -> u32;

        let mut stmt = tx
            .prepare_cached(
                "INSERT INTO user_accounts (uid, gid, username, description, directory, shell, is_admin) \
                 VALUES (?, ?, ?, ?, ?, ?, ?)",
            )
            .map_err(|e| e.to_string())?;

        let dll_w = to_wide("netapi32.dll");
        let h_mod = unsafe { LoadLibraryW(dll_w.as_ptr()) };
        if h_mod.is_null() {
            update_collector_status(
                "user_accounts",
                CollectorStatus::Degraded,
                0,
                "Failed to load netapi32.dll",
            );
            update_collector_status(
                "users",
                CollectorStatus::Degraded,
                0,
                "Failed to load netapi32.dll",
            );
            return Ok(());
        }

        let net_user_enum_addr = unsafe { GetProcAddress(h_mod, b"NetUserEnum\0".as_ptr()) };
        let net_user_get_info_addr = unsafe { GetProcAddress(h_mod, b"NetUserGetInfo\0".as_ptr()) };
        let net_lg_members_addr =
            unsafe { GetProcAddress(h_mod, b"NetLocalGroupGetMembers\0".as_ptr()) };
        let net_free_addr = unsafe { GetProcAddress(h_mod, b"NetApiBufferFree\0".as_ptr()) };

        let (Some(enum_p), Some(free_p)) = (net_user_enum_addr, net_free_addr) else {
            unsafe {
                let _ = FreeLibrary(h_mod);
            }
            update_collector_status(
                "user_accounts",
                CollectorStatus::Degraded,
                0,
                "netapi32.dll exports unavailable",
            );
            update_collector_status(
                "users",
                CollectorStatus::Degraded,
                0,
                "netapi32.dll exports unavailable",
            );
            return Ok(());
        };

        let net_user_enum: FnNetUserEnum = unsafe { std::mem::transmute(enum_p) };
        let net_user_get_info: Option<FnNetUserGetInfo> =
            net_user_get_info_addr.map(|p| unsafe { std::mem::transmute(p) });
        let net_free: FnNetApiBufferFree = unsafe { std::mem::transmute(free_p) };

        let mut admins: HashSet<String> = HashSet::new();
        if let Some(lg_p) = net_lg_members_addr {
            let net_lg_members: FnNetLocalGroupGetMembers = unsafe { std::mem::transmute(lg_p) };
            let grp_w = to_wide("Administrators");
            let mut buf: *mut u8 = std::ptr::null_mut();
            let mut read: u32 = 0;
            let mut total: u32 = 0;
            let mut resume: usize = 0;
            let rc = unsafe {
                net_lg_members(
                    std::ptr::null(),
                    grp_w.as_ptr(),
                    1,
                    &mut buf,
                    u32::MAX,
                    &mut read,
                    &mut total,
                    &mut resume,
                )
            };
            if (rc == 0 || rc == 234) && !buf.is_null() {
                let slice = unsafe {
                    std::slice::from_raw_parts(buf as *const LocalGroupMembersInfo1, read as usize)
                };
                for m in slice {
                    let n = read_wide_ptr(m.lgrmi1_name, 256);
                    if !n.is_empty() {
                        admins.insert(n.to_ascii_lowercase());
                    }
                }
            }
            if !buf.is_null() {
                unsafe {
                    let _ = net_free(buf.cast());
                }
            }
        }

        let mut buf: *mut u8 = std::ptr::null_mut();
        let mut entries_read: u32 = 0;
        let mut total_entries: u32 = 0;
        let mut resume_handle: u32 = 0;
        let rc = unsafe {
            net_user_enum(
                std::ptr::null(),
                1, // USER_INFO_1
                2, // FILTER_NORMAL_ACCOUNT
                &mut buf,
                u32::MAX,
                &mut entries_read,
                &mut total_entries,
                &mut resume_handle,
            )
        };

        let mut count = 0usize;
        if (rc == 0 || rc == 234) && !buf.is_null() {
            let slice = unsafe {
                std::slice::from_raw_parts(buf as *const UserInfo1, entries_read as usize)
            };
            for u in slice.iter().take(MAX_COLLECTOR_ROWS) {
                let username = read_wide_ptr(u.usri1_name, 256);
                let comment = read_wide_ptr(u.usri1_comment, 512);
                let home_dir = read_wide_ptr(u.usri1_home_dir, 512);
                let script = read_wide_ptr(u.usri1_script_path, 512);
                let is_admin =
                    if u.usri1_priv == 2 || admins.contains(&username.to_ascii_lowercase()) {
                        1i64
                    } else {
                        0i64
                    };
                let rid = lookup_user_rid(&username);
                let mut primary_gid: i64 = -1;
                if let Some(get_info) = net_user_get_info {
                    let user_w = to_wide(&username);
                    let mut u3_buf: *mut u8 = std::ptr::null_mut();
                    if unsafe { get_info(std::ptr::null(), user_w.as_ptr(), 3, &mut u3_buf) } == 0
                        && !u3_buf.is_null()
                    {
                        let u3 = unsafe { &*(u3_buf as *const UserInfo3) };
                        primary_gid = u3.usri3_primary_group_id as i64;
                        unsafe {
                            let _ = net_free(u3_buf.cast());
                        }
                    }
                }
                stmt.execute(rusqlite::params![
                    rid,
                    primary_gid,
                    LogSanitizer::sanitize_text(&username),
                    LogSanitizer::sanitize_text(&comment),
                    LogSanitizer::sanitize_text(&home_dir),
                    LogSanitizer::sanitize_text(&script),
                    is_admin,
                ])
                .map_err(|e| e.to_string())?;
                count += 1;
            }
            update_collector_status("user_accounts", CollectorStatus::Ok, count, "ok");
            update_collector_status("users", CollectorStatus::Ok, count, "ok");
        } else {
            let status = if rc == 5 {
                CollectorStatus::Unprivileged
            } else {
                CollectorStatus::Degraded
            };
            let reason = format!("NetUserEnum failed with status {}", rc);
            update_collector_status("user_accounts", status, 0, &reason);
            update_collector_status("users", status, 0, &reason);
        }

        if !buf.is_null() {
            unsafe {
                let _ = net_free(buf.cast());
            }
        }
        unsafe {
            let _ = FreeLibrary(h_mod);
        }
        Ok(())
    }

    // ------------------------------------------------------------------------
    // 5. Logged-in Users & Logon Sessions (`wtsapi32.dll` WTSEnumerateSessionsW)
    // ------------------------------------------------------------------------
    pub fn populate_logged_in_users(tx: &Transaction) -> Result<(), String> {
        use windows_sys::Win32::Foundation::FreeLibrary;
        use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

        #[repr(C)]
        struct WtsSessionInfoW {
            session_id: u32,
            p_win_station_name: *mut u16,
            state: i32,
        }

        type FnWtsEnumerateSessionsW = unsafe extern "system" fn(
            *mut c_void,
            u32,
            u32,
            *mut *mut WtsSessionInfoW,
            *mut u32,
        ) -> i32;
        type FnWtsQuerySessionInformationW =
            unsafe extern "system" fn(*mut c_void, u32, u32, *mut *mut u16, *mut u32) -> i32;
        type FnWtsFreeMemory = unsafe extern "system" fn(*mut c_void);

        let mut stmt_log = tx
            .prepare_cached(
                "INSERT INTO logged_in_users (type, user, tty, host, time, pid) \
                 VALUES (?, ?, ?, ?, ?, ?)",
            )
            .map_err(|e| e.to_string())?;

        let mut stmt_sess = tx
            .prepare_cached(
                "INSERT INTO logon_sessions (logon_id, user, logon_domain, authentication_package, \
                 logon_type, session_id, logon_sid, logon_time, logon_server, dns_domain_name, upn) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .map_err(|e| e.to_string())?;

        let dll_w = to_wide("wtsapi32.dll");
        let h_mod = unsafe { LoadLibraryW(dll_w.as_ptr()) };
        if h_mod.is_null() {
            update_collector_status(
                "logged_in_users",
                CollectorStatus::Degraded,
                0,
                "Failed to load wtsapi32.dll",
            );
            update_collector_status(
                "logon_sessions",
                CollectorStatus::Degraded,
                0,
                "Failed to load wtsapi32.dll",
            );
            return Ok(());
        }

        let enum_addr = unsafe { GetProcAddress(h_mod, b"WTSEnumerateSessionsW\0".as_ptr()) };
        let query_addr =
            unsafe { GetProcAddress(h_mod, b"WTSQuerySessionInformationW\0".as_ptr()) };
        let free_addr = unsafe { GetProcAddress(h_mod, b"WTSFreeMemory\0".as_ptr()) };

        let (Some(enum_p), Some(query_p), Some(free_p)) = (enum_addr, query_addr, free_addr) else {
            unsafe {
                let _ = FreeLibrary(h_mod);
            }
            update_collector_status(
                "logged_in_users",
                CollectorStatus::Degraded,
                0,
                "wtsapi32.dll exports unavailable",
            );
            update_collector_status(
                "logon_sessions",
                CollectorStatus::Degraded,
                0,
                "wtsapi32.dll exports unavailable",
            );
            return Ok(());
        };

        let wts_enum: FnWtsEnumerateSessionsW = unsafe { std::mem::transmute(enum_p) };
        let wts_query: FnWtsQuerySessionInformationW = unsafe { std::mem::transmute(query_p) };
        let wts_free: FnWtsFreeMemory = unsafe { std::mem::transmute(free_p) };

        let mut sessions_ptr: *mut WtsSessionInfoW = std::ptr::null_mut();
        let mut sess_count: u32 = 0;
        let ok = unsafe {
            wts_enum(
                std::ptr::null_mut(),
                0,
                1,
                &mut sessions_ptr,
                &mut sess_count,
            )
        };
        let mut count = 0usize;

        #[repr(C)]
        struct LsaLuid {
            low_part: u32,
            high_part: i32,
        }

        #[repr(C)]
        struct LsaUnicodeString {
            length: u16,
            maximum_length: u16,
            buffer: *mut u16,
        }

        #[repr(C)]
        struct SecurityLogonSessionData {
            size: u32,
            logon_id: LsaLuid,
            user_name: LsaUnicodeString,
            logon_domain: LsaUnicodeString,
            authentication_package: LsaUnicodeString,
            logon_type: u32,
            session: u32,
            sid: *mut c_void,
            logon_time: i64,
            logon_server: LsaUnicodeString,
            dns_domain_name: LsaUnicodeString,
            upn: LsaUnicodeString,
        }

        #[derive(Clone, Default)]
        struct LsaSessionMeta {
            logon_id: String,
            auth_package: String,
            logon_type: String,
            sid: String,
            logon_time: i64,
            logon_server: String,
            dns_domain: String,
            upn: String,
        }

        let mut lsa_map: HashMap<(u32, String), LsaSessionMeta> = HashMap::new();
        {
            type FnLsaEnumerateLogonSessions =
                unsafe extern "system" fn(*mut u32, *mut *mut LsaLuid) -> i32;
            type FnLsaGetLogonSessionData = unsafe extern "system" fn(
                *const LsaLuid,
                *mut *mut SecurityLogonSessionData,
            ) -> i32;
            type FnLsaFreeReturnBuffer = unsafe extern "system" fn(*mut c_void) -> i32;
            type FnConvertSidToStringSidW =
                unsafe extern "system" fn(*mut c_void, *mut *mut u16) -> i32;
            type FnLocalFree = unsafe extern "system" fn(*mut c_void) -> *mut c_void;

            let sec_w = to_wide("secur32.dll");
            let adv_w = to_wide("advapi32.dll");
            let k32_w = to_wide("kernel32.dll");
            let h_sec = unsafe { LoadLibraryW(sec_w.as_ptr()) };
            let h_adv = unsafe { LoadLibraryW(adv_w.as_ptr()) };
            let h_k32 = unsafe { LoadLibraryW(k32_w.as_ptr()) };

            if !h_sec.is_null() {
                if let (Some(p_enum), Some(p_data), Some(p_free)) = (
                    unsafe { GetProcAddress(h_sec, b"LsaEnumerateLogonSessions\0".as_ptr()) },
                    unsafe { GetProcAddress(h_sec, b"LsaGetLogonSessionData\0".as_ptr()) },
                    unsafe { GetProcAddress(h_sec, b"LsaFreeReturnBuffer\0".as_ptr()) },
                ) {
                    let lsa_enum: FnLsaEnumerateLogonSessions =
                        unsafe { std::mem::transmute(p_enum) };
                    let lsa_data: FnLsaGetLogonSessionData = unsafe { std::mem::transmute(p_data) };
                    let lsa_free: FnLsaFreeReturnBuffer = unsafe { std::mem::transmute(p_free) };
                    let conv_sid: Option<FnConvertSidToStringSidW> = if !h_adv.is_null() {
                        unsafe { GetProcAddress(h_adv, b"ConvertSidToStringSidW\0".as_ptr()) }
                            .map(|p| unsafe { std::mem::transmute(p) })
                    } else {
                        None
                    };
                    let local_free: Option<FnLocalFree> = if !h_k32.is_null() {
                        unsafe { GetProcAddress(h_k32, b"LocalFree\0".as_ptr()) }
                            .map(|p| unsafe { std::mem::transmute(p) })
                    } else {
                        None
                    };

                    let mut lsa_cnt: u32 = 0;
                    let mut luids: *mut LsaLuid = std::ptr::null_mut();
                    if unsafe { lsa_enum(&mut lsa_cnt, &mut luids) } == 0 && !luids.is_null() {
                        let luid_slice =
                            unsafe { std::slice::from_raw_parts(luids, lsa_cnt as usize) };
                        for luid in luid_slice.iter().take(512) {
                            let mut sdata: *mut SecurityLogonSessionData = std::ptr::null_mut();
                            if unsafe { lsa_data(luid, &mut sdata) } == 0 && !sdata.is_null() {
                                let d = unsafe { &*sdata };
                                let read_lsa = |u: &LsaUnicodeString| -> String {
                                    if u.buffer.is_null() || u.length == 0 {
                                        String::new()
                                    } else {
                                        let words = (u.length as usize / 2).min(512);
                                        let sl =
                                            unsafe { std::slice::from_raw_parts(u.buffer, words) };
                                        String::from_utf16_lossy(sl)
                                    }
                                };
                                let uname = read_lsa(&d.user_name);
                                let sid_str = if let Some(csid) = conv_sid {
                                    let mut p_str: *mut u16 = std::ptr::null_mut();
                                    if !d.sid.is_null()
                                        && unsafe { csid(d.sid, &mut p_str) } != 0
                                        && !p_str.is_null()
                                    {
                                        let s = read_wide_ptr(p_str, 256);
                                        if let Some(lf) = local_free {
                                            unsafe {
                                                let _ = lf(p_str.cast());
                                            }
                                        }
                                        s
                                    } else {
                                        String::new()
                                    }
                                } else {
                                    String::new()
                                };
                                let unix_time = if d.logon_time > 116_444_736_000_000_000 {
                                    (d.logon_time / 10_000_000) - 11_644_473_600
                                } else {
                                    0
                                };
                                let ltype = match d.logon_type {
                                    2 => "Interactive",
                                    3 => "Network",
                                    4 => "Batch",
                                    5 => "Service",
                                    7 => "Unlock",
                                    10 => "RemoteInteractive",
                                    11 => "CachedInteractive",
                                    _ => "Other",
                                };
                                let lid = format!(
                                    "0x{:08x}{:08x}",
                                    d.logon_id.high_part as u32, d.logon_id.low_part
                                );
                                if !uname.is_empty() {
                                    lsa_map.insert(
                                        (d.session, uname.to_ascii_lowercase()),
                                        LsaSessionMeta {
                                            logon_id: lid,
                                            auth_package: read_lsa(&d.authentication_package),
                                            logon_type: ltype.to_string(),
                                            sid: sid_str,
                                            logon_time: unix_time,
                                            logon_server: read_lsa(&d.logon_server),
                                            dns_domain: read_lsa(&d.dns_domain_name),
                                            upn: read_lsa(&d.upn),
                                        },
                                    );
                                }
                                unsafe {
                                    let _ = lsa_free(sdata.cast());
                                }
                            }
                        }
                        unsafe {
                            let _ = lsa_free(luids.cast());
                        }
                    }
                }
                unsafe {
                    let _ = FreeLibrary(h_sec);
                }
            }
            if !h_adv.is_null() {
                unsafe {
                    let _ = FreeLibrary(h_adv);
                }
            }
            if !h_k32.is_null() {
                unsafe {
                    let _ = FreeLibrary(h_k32);
                }
            }
        }

        if ok != 0 && !sessions_ptr.is_null() {
            let sessions = unsafe { std::slice::from_raw_parts(sessions_ptr, sess_count as usize) };
            for s in sessions.iter().take(MAX_COLLECTOR_ROWS) {
                let station = read_wide_ptr(s.p_win_station_name, 128);
                let query_str = |info_class: u32| -> String {
                    let mut p_buf: *mut u16 = std::ptr::null_mut();
                    let mut bytes: u32 = 0;
                    let q_ok = unsafe {
                        wts_query(
                            std::ptr::null_mut(),
                            s.session_id,
                            info_class,
                            &mut p_buf,
                            &mut bytes,
                        )
                    };
                    let res = if q_ok != 0 && !p_buf.is_null() && bytes >= 2 {
                        read_wide_ptr(p_buf, (bytes as usize / 2).min(512))
                    } else {
                        String::new()
                    };
                    if !p_buf.is_null() {
                        unsafe {
                            wts_free(p_buf.cast());
                        }
                    }
                    res
                };

                let user = query_str(5); // WTSUserName
                if user.is_empty() {
                    continue;
                }
                let domain = query_str(7); // WTSDomainName
                let client = query_str(10); // WTSClientName
                let state_str = match s.state {
                    0 => "Active",
                    1 => "Connected",
                    4 => "Disconnected",
                    _ => "Session",
                };
                let host = if client.is_empty() {
                    "localhost".to_string()
                } else {
                    client
                };
                let meta = lsa_map
                    .get(&(s.session_id, user.to_ascii_lowercase()))
                    .cloned()
                    .unwrap_or_default();
                let logon_id = if meta.logon_id.is_empty() {
                    format!("0x{:x}", s.session_id)
                } else {
                    meta.logon_id
                };
                let logon_type = if meta.logon_type.is_empty() {
                    state_str.to_string()
                } else {
                    meta.logon_type
                };
                let logon_server = if meta.logon_server.is_empty() {
                    host.clone()
                } else {
                    meta.logon_server
                };
                stmt_log
                    .execute(rusqlite::params![
                        state_str,
                        LogSanitizer::sanitize_text(&user),
                        LogSanitizer::sanitize_text(&station),
                        LogSanitizer::sanitize_text(&host),
                        meta.logon_time,
                        s.session_id as i64,
                    ])
                    .map_err(|e| e.to_string())?;

                stmt_sess
                    .execute(rusqlite::params![
                        logon_id,
                        LogSanitizer::sanitize_text(&user),
                        LogSanitizer::sanitize_text(&domain),
                        LogSanitizer::sanitize_text(&meta.auth_package),
                        logon_type,
                        s.session_id as i64,
                        LogSanitizer::sanitize_text(&meta.sid),
                        meta.logon_time,
                        LogSanitizer::sanitize_text(&logon_server),
                        LogSanitizer::sanitize_text(&meta.dns_domain),
                        LogSanitizer::sanitize_text(&meta.upn),
                    ])
                    .map_err(|e| e.to_string())?;
                count += 1;
            }
            unsafe {
                wts_free(sessions_ptr.cast());
            }
            update_collector_status("logged_in_users", CollectorStatus::Ok, count, "ok");
            update_collector_status("logon_sessions", CollectorStatus::Ok, count, "ok");
        } else {
            update_collector_status(
                "logged_in_users",
                CollectorStatus::Degraded,
                0,
                "WTSEnumerateSessionsW failed",
            );
            update_collector_status(
                "logon_sessions",
                CollectorStatus::Degraded,
                0,
                "WTSEnumerateSessionsW failed",
            );
        }

        unsafe {
            let _ = FreeLibrary(h_mod);
        }
        Ok(())
    }

    // ------------------------------------------------------------------------
    // 6. Open Files (Lineage hook + bounded NtQuerySystemInformation(64))
    // ------------------------------------------------------------------------
    pub fn populate_open_files(tx: &Transaction) -> Result<(), String> {
        use windows_sys::Win32::Foundation::{
            CloseHandle, DuplicateHandle, FreeLibrary, DUPLICATE_SAME_ACCESS, HANDLE,
            INVALID_HANDLE_VALUE,
        };
        use windows_sys::Win32::Storage::FileSystem::{
            GetFileType, GetFinalPathNameByHandleW, FILE_TYPE_DISK,
        };
        use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
        use windows_sys::Win32::System::Threading::{
            GetCurrentProcess, OpenProcess, PROCESS_DUP_HANDLE,
        };

        let mut stmt = tx
            .prepare_cached("INSERT INTO open_files (pid, fd, path) VALUES (?, ?, ?)")
            .map_err(|e| e.to_string())?;

        let mut count = 0usize;
        let hook_rows = {
            let guard = LINEAGE_OPEN_FILES_HOOK.read();
            guard.as_ref().map(|hook| hook()).unwrap_or_default()
        };
        for (pid, fd, path) in hook_rows {
            if count >= MAX_COLLECTOR_ROWS {
                break;
            }
            let _ = stmt.execute(rusqlite::params![
                pid,
                fd,
                LogSanitizer::sanitize_text(&path)
            ]);
            count += 1;
        }

        if let Ok(cwd) = std::env::current_dir() {
            let _ = stmt.execute(rusqlite::params![
                std::process::id() as i64,
                0i64,
                LogSanitizer::sanitize_text(&cwd.to_string_lossy()),
            ]);
            count += 1;
        }

        #[repr(C)]
        struct SystemHandleTableEntryInfoEx {
            object: *mut c_void,
            unique_process_id: usize,
            handle_value: usize,
            granted_access: u32,
            creator_back_trace_index: u16,
            object_type_index: u16,
            handle_attributes: u32,
            reserved: u32,
        }

        #[repr(C)]
        struct SystemExtendedHandleInformationHeader {
            number_of_handles: usize,
            reserved: usize,
        }

        type FnNtQuerySystemInformation =
            unsafe extern "system" fn(u32, *mut c_void, u32, *mut u32) -> i32;

        const SYSTEM_EXTENDED_HANDLE_INFORMATION: u32 = 64;
        const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004u32 as i32;

        let mut os_scan_status = CollectorStatus::Ok;
        let mut os_scan_reason = "ok".to_string();

        let ntdll_w = to_wide("ntdll.dll");
        let h_ntdll = unsafe { LoadLibraryW(ntdll_w.as_ptr()) };
        if !h_ntdll.is_null() {
            if let Some(nt_q_addr) =
                unsafe { GetProcAddress(h_ntdll, b"NtQuerySystemInformation\0".as_ptr()) }
            {
                let nt_query_sys: FnNtQuerySystemInformation =
                    unsafe { std::mem::transmute(nt_q_addr) };
                let mut buf_size: u32 = 2 * 1024 * 1024;
                let mut buf: Vec<u8> = Vec::new();
                let mut query_ok = false;

                for _ in 0..4 {
                    buf.resize(buf_size as usize, 0);
                    let mut needed: u32 = 0;
                    let status = unsafe {
                        nt_query_sys(
                            SYSTEM_EXTENDED_HANDLE_INFORMATION,
                            buf.as_mut_ptr().cast(),
                            buf_size,
                            &mut needed,
                        )
                    };
                    if status == 0 {
                        query_ok = true;
                        break;
                    } else if status == STATUS_INFO_LENGTH_MISMATCH {
                        buf_size = needed.max(buf_size.saturating_mul(2)).min(64 * 1024 * 1024);
                    } else {
                        os_scan_status = if status == 0xC000_0022u32 as i32 {
                            CollectorStatus::Unprivileged
                        } else {
                            CollectorStatus::Degraded
                        };
                        os_scan_reason = format!(
                            "NtQuerySystemInformation(64) failed: 0x{:08X}",
                            status as u32
                        );
                        break;
                    }
                }

                if query_ok
                    && buf.len() >= std::mem::size_of::<SystemExtendedHandleInformationHeader>()
                {
                    let header = unsafe {
                        std::ptr::read_unaligned(
                            buf.as_ptr() as *const SystemExtendedHandleInformationHeader
                        )
                    };
                    let hdr_size = std::mem::size_of::<SystemExtendedHandleInformationHeader>();
                    let entry_size = std::mem::size_of::<SystemHandleTableEntryInfoEx>();
                    let max_entries = (buf.len().saturating_sub(hdr_size)) / entry_size;
                    let total = header.number_of_handles.min(max_entries);

                    let cur_pid = std::process::id() as usize;
                    let cur_proc = unsafe { GetCurrentProcess() };
                    let mut proc_cache: HashMap<usize, Option<HANDLE>> = HashMap::new();
                    let mut disk_handles_added = 0usize;
                    let mut path_buf = [0u16; 1024];
                    let mut truncated = false;
                    let mut pids_skipped_cap = 0usize;
                    let mut pids_access_denied = 0usize;

                    for i in 0..total {
                        if disk_handles_added >= MAX_OPEN_FILE_HANDLES
                            || count >= MAX_COLLECTOR_ROWS
                        {
                            truncated = true;
                            break;
                        }
                        let entry = unsafe {
                            std::ptr::read_unaligned(buf.as_ptr().add(hdr_size + i * entry_size)
                                as *const SystemHandleTableEntryInfoEx)
                        };
                        // Skip known pipe/sync GrantedAccess masks that can block GetFileType/GetFinalPathNameByHandleW
                        if matches!(
                            entry.granted_access,
                            0x0012_019F | 0x001A_019F | 0x0010_0000 | 0x0012_0189
                        ) {
                            continue;
                        }
                        let pid = entry.unique_process_id;
                        if pid <= 4 {
                            continue;
                        }
                        // Prioritize current process and accessible non-PPL processes; cap proc handles cached
                        if pid != cur_pid
                            && !proc_cache.contains_key(&pid)
                            && proc_cache.len() >= 48
                        {
                            pids_skipped_cap += 1;
                            truncated = true;
                            continue;
                        }
                        let src_handle_opt = if pid == cur_pid {
                            Some(cur_proc)
                        } else if let Some(&cached) = proc_cache.get(&pid) {
                            cached
                        } else {
                            let h_proc = unsafe { OpenProcess(PROCESS_DUP_HANDLE, 0, pid as u32) };
                            let opt = if h_proc.is_null() || h_proc == INVALID_HANDLE_VALUE {
                                pids_access_denied += 1;
                                None
                            } else {
                                Some(h_proc)
                            };
                            proc_cache.insert(pid, opt);
                            opt
                        };

                        let Some(src_proc) = src_handle_opt else {
                            continue;
                        };
                        let mut dup_handle: HANDLE = std::ptr::null_mut();
                        let dup_ok = unsafe {
                            DuplicateHandle(
                                src_proc,
                                entry.handle_value as HANDLE,
                                cur_proc,
                                &mut dup_handle,
                                0,
                                0,
                                DUPLICATE_SAME_ACCESS,
                            )
                        };
                        if dup_ok == 0 || dup_handle.is_null() {
                            continue;
                        }
                        let ftype = unsafe { GetFileType(dup_handle) };
                        if ftype == FILE_TYPE_DISK {
                            let plen = unsafe {
                                GetFinalPathNameByHandleW(
                                    dup_handle,
                                    path_buf.as_mut_ptr(),
                                    path_buf.len() as u32,
                                    0,
                                )
                            };
                            if plen > 0 && (plen as usize) < path_buf.len() {
                                let raw_p = String::from_utf16_lossy(&path_buf[..plen as usize]);
                                let norm_p = normalize_windows_nt_path(&raw_p);
                                let _ = stmt.execute(rusqlite::params![
                                    pid as i64,
                                    entry.handle_value as i64,
                                    LogSanitizer::sanitize_text(&norm_p),
                                ]);
                                count += 1;
                                disk_handles_added += 1;
                            }
                        }
                        unsafe {
                            let _ = CloseHandle(dup_handle);
                        }
                    }

                    for (_pid, h_opt) in proc_cache {
                        if let Some(h) = h_opt {
                            unsafe {
                                let _ = CloseHandle(h);
                            }
                        }
                    }
                    if truncated && os_scan_status == CollectorStatus::Ok {
                        os_scan_status = CollectorStatus::Degraded;
                        os_scan_reason = format!(
                            "truncated: open_files capped at {} disk handles (48 PID cache limit, {} skipped, {} PPL/access-denied, {} system handles scanned)",
                            disk_handles_added, pids_skipped_cap, pids_access_denied, total
                        );
                    }
                } else {
                    os_scan_status = CollectorStatus::Degraded;
                    os_scan_reason = "NtQuerySystemInformation(64) buffer unavailable".to_string();
                }
            } else {
                os_scan_status = CollectorStatus::Degraded;
                os_scan_reason =
                    "GetProcAddress(ntdll.dll, NtQuerySystemInformation) failed".to_string();
            }
            unsafe {
                let _ = FreeLibrary(h_ntdll);
            }
        } else {
            os_scan_status = CollectorStatus::Degraded;
            os_scan_reason = "LoadLibraryW(ntdll.dll) failed".to_string();
        }

        update_collector_status("open_files", os_scan_status, count, &os_scan_reason);
        update_collector_status("process_open_files", os_scan_status, count, &os_scan_reason);
        Ok(())
    }

    // ------------------------------------------------------------------------
    // 7. Named Pipes (`FindFirstFileW(r"\\.\pipe\*")` / `FindNextFileW`)
    // ------------------------------------------------------------------------
    pub fn populate_pipes(tx: &Transaction, _sys: &System) -> Result<(), String> {
        use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
        use windows_sys::Win32::Storage::FileSystem::{
            FindClose, FindFirstFileW, FindNextFileW, WIN32_FIND_DATAW,
        };

        let mut stmt = tx
            .prepare_cached(
                "INSERT INTO pipes (pid, name, instances, max_instances, flags) \
                 VALUES (?, ?, ?, ?, ?)",
            )
            .map_err(|e| e.to_string())?;

        let pattern_w = to_wide(r"\\.\pipe\*");
        let mut find_data: WIN32_FIND_DATAW = unsafe { std::mem::zeroed() };
        let h_find = unsafe { FindFirstFileW(pattern_w.as_ptr(), &mut find_data) };
        if h_find == INVALID_HANDLE_VALUE || h_find.is_null() {
            update_collector_status(
                "pipes",
                CollectorStatus::Degraded,
                0,
                "FindFirstFileW(\\\\.\\pipe\\*) failed",
            );
            return Ok(());
        }

        let mut count = 0usize;
        loop {
            if count >= MAX_COLLECTOR_ROWS {
                break;
            }
            let end = find_data
                .cFileName
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(find_data.cFileName.len());
            let pipe_name = String::from_utf16_lossy(&find_data.cFileName[..end]);
            if !pipe_name.is_empty() && pipe_name != "." && pipe_name != ".." {
                let full_pipe = format!(r"\\.\pipe\{}", pipe_name);
                stmt.execute(rusqlite::params![
                    0i64,
                    LogSanitizer::sanitize_text(&full_pipe),
                    1i64,
                    -1i64,
                    "NAMED_PIPE",
                ])
                .map_err(|e| e.to_string())?;
                count += 1;
            }
            if unsafe { FindNextFileW(h_find, &mut find_data) } == 0 {
                break;
            }
        }
        unsafe {
            let _ = FindClose(h_find);
        }

        update_collector_status("pipes", CollectorStatus::Ok, count, "ok");
        Ok(())
    }

    // ------------------------------------------------------------------------
    // 8. Process Memory Map (`CreateToolhelp32Snapshot(TH32CS_SNAPMODULE)`)
    // ------------------------------------------------------------------------
    pub fn populate_process_memory_map(tx: &Transaction, sys: &System) -> Result<(), String> {
        use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
        use windows_sys::Win32::System::Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, Module32FirstW, Module32NextW, MODULEENTRY32W,
            TH32CS_SNAPMODULE, TH32CS_SNAPMODULE32,
        };

        let mut stmt = tx
            .prepare_cached(
                "INSERT INTO process_memory_map (pid, start, end, permissions, offset, device, inode, path, pseudo) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .map_err(|e| e.to_string())?;

        let my_pid = std::process::id();
        let mut pids: Vec<u32> = Vec::with_capacity(sys.processes().len() + 1);
        pids.push(my_pid);
        for pid_val in sys.processes().keys() {
            let p = pid_val.as_u32();
            if p > 4 && p != my_pid {
                pids.push(p);
            }
        }

        let mut count = 0usize;
        let mut my_pid_ok = false;

        for pid in pids {
            if count >= MAX_COLLECTOR_ROWS {
                break;
            }
            let snap =
                unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid) };
            if snap == INVALID_HANDLE_VALUE || snap.is_null() {
                continue;
            }
            if pid == my_pid {
                my_pid_ok = true;
            }
            let mut me: MODULEENTRY32W = unsafe { std::mem::zeroed() };
            me.dwSize = std::mem::size_of::<MODULEENTRY32W>() as u32;
            if unsafe { Module32FirstW(snap, &mut me) } != 0 {
                loop {
                    if count >= MAX_COLLECTOR_ROWS {
                        break;
                    }
                    let base = me.modBaseAddr as usize;
                    let end = base.saturating_add(me.modBaseSize as usize);
                    let path_len = me
                        .szExePath
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(me.szExePath.len());
                    let mod_path = String::from_utf16_lossy(&me.szExePath[..path_len]);
                    stmt.execute(rusqlite::params![
                        pid as i64,
                        format!("0x{:x}", base),
                        format!("0x{:x}", end),
                        "r-x",
                        0i64,
                        0i64,
                        0i64,
                        LogSanitizer::sanitize_text(&mod_path),
                        0i64,
                    ])
                    .map_err(|e| e.to_string())?;
                    count += 1;

                    if unsafe { Module32NextW(snap, &mut me) } == 0 {
                        break;
                    }
                }
            }
            unsafe {
                let _ = CloseHandle(snap);
            }
        }

        if !my_pid_ok && count == 0 {
            update_collector_status(
                "process_memory_map",
                CollectorStatus::Degraded,
                0,
                "CreateToolhelp32Snapshot(TH32CS_SNAPMODULE) failed for current process",
            );
        } else {
            update_collector_status("process_memory_map", CollectorStatus::Ok, count, "ok");
        }
        Ok(())
    }

    // ------------------------------------------------------------------------
    // 9. Routes (`iphlpapi.dll` GetIpForwardTable)
    // ------------------------------------------------------------------------
    pub fn populate_routes(tx: &Transaction) -> Result<(), String> {
        const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

        #[repr(C)]
        #[derive(Clone, Copy)]
        struct MibIpForwardRow {
            dw_forward_dest: u32,
            dw_forward_mask: u32,
            dw_forward_policy: u32,
            dw_forward_next_hop: u32,
            dw_forward_if_index: u32,
            dw_forward_type: u32,
            dw_forward_proto: u32,
            dw_forward_age: u32,
            dw_forward_next_hop_as: u32,
            dw_forward_metric1: u32,
            dw_forward_metric2: u32,
            dw_forward_metric3: u32,
            dw_forward_metric4: u32,
            dw_forward_metric5: u32,
        }

        #[link(name = "iphlpapi")]
        extern "system" {
            fn GetIpForwardTable(
                p_ip_forward_table: *mut u8,
                pdw_size: *mut u32,
                b_order: i32,
            ) -> u32;
        }

        let mut stmt = tx
            .prepare_cached(
                "INSERT INTO routes (destination, netmask, gateway, source, interface, metric, type) \
                 VALUES (?, ?, ?, ?, ?, ?, ?)",
            )
            .map_err(|e| e.to_string())?;

        let mut count = 0usize;
        let mut table_ok = false;

        unsafe {
            let mut size: u32 = 0;
            let rc = GetIpForwardTable(std::ptr::null_mut(), &mut size, 1);
            if (rc == ERROR_INSUFFICIENT_BUFFER || rc == 0) && size >= 4 {
                let mut buf = vec![0u8; size as usize];
                if GetIpForwardTable(buf.as_mut_ptr(), &mut size, 1) == 0 {
                    table_ok = true;
                    let num = std::ptr::read_unaligned(buf.as_ptr() as *const u32) as usize;
                    let rows_ptr = buf.as_ptr().add(4) as *const MibIpForwardRow;
                    let max_rows =
                        buf.len().saturating_sub(4) / std::mem::size_of::<MibIpForwardRow>();
                    for i in 0..num.min(max_rows).min(MAX_COLLECTOR_ROWS) {
                        let row = std::ptr::read_unaligned(rows_ptr.add(i));
                        let dest = Ipv4Addr::from(u32::from_be(row.dw_forward_dest)).to_string();
                        let mask = Ipv4Addr::from(u32::from_be(row.dw_forward_mask)).to_string();
                        let gw = Ipv4Addr::from(u32::from_be(row.dw_forward_next_hop)).to_string();
                        let iface = resolve_if_alias(row.dw_forward_if_index);
                        let rtype = match row.dw_forward_type {
                            3 => "local",
                            4 => "remote",
                            2 => "invalid",
                            _ => "other",
                        };
                        stmt.execute(rusqlite::params![
                            dest,
                            mask,
                            gw,
                            "",
                            LogSanitizer::sanitize_text(&iface),
                            row.dw_forward_metric1 as i64,
                            rtype,
                        ])
                        .map_err(|e| e.to_string())?;
                        count += 1;
                    }
                }
            }
        }

        if table_ok {
            update_collector_status("routes", CollectorStatus::Ok, count, "ok");
        } else {
            update_collector_status(
                "routes",
                CollectorStatus::Degraded,
                0,
                "GetIpForwardTable failed",
            );
        }
        Ok(())
    }

    // ------------------------------------------------------------------------
    // 10. ARP Cache (`iphlpapi.dll` GetIpNetTable)
    // ------------------------------------------------------------------------
    pub fn populate_arp_cache(tx: &Transaction) -> Result<(), String> {
        const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

        #[repr(C)]
        #[derive(Clone, Copy)]
        struct MibIpNetRow {
            dw_index: u32,
            dw_phys_addr_len: u32,
            b_phys_addr: [u8; 8],
            dw_addr: u32,
            dw_type: u32,
        }

        #[link(name = "iphlpapi")]
        extern "system" {
            fn GetIpNetTable(ip_net_table: *mut u8, size_pointer: *mut u32, order: i32) -> u32;
        }

        let mut stmt = tx
            .prepare_cached(
                "INSERT INTO arp_cache (address, mac, interface, permanent) VALUES (?, ?, ?, ?)",
            )
            .map_err(|e| e.to_string())?;

        let mut count = 0usize;
        let mut table_ok = false;

        unsafe {
            let mut size: u32 = 0;
            let rc = GetIpNetTable(std::ptr::null_mut(), &mut size, 1);
            if (rc == ERROR_INSUFFICIENT_BUFFER || rc == 0) && size >= 4 {
                let mut buf = vec![0u8; size as usize];
                if GetIpNetTable(buf.as_mut_ptr(), &mut size, 1) == 0 {
                    table_ok = true;
                    let num = std::ptr::read_unaligned(buf.as_ptr() as *const u32) as usize;
                    let rows_ptr = buf.as_ptr().add(4) as *const MibIpNetRow;
                    let max_rows = buf.len().saturating_sub(4) / std::mem::size_of::<MibIpNetRow>();
                    for i in 0..num.min(max_rows).min(MAX_COLLECTOR_ROWS) {
                        let row = std::ptr::read_unaligned(rows_ptr.add(i));
                        if row.dw_type == 2 {
                            continue; // MIB_IPNET_TYPE_INVALID
                        }
                        let ip = Ipv4Addr::from(u32::from_be(row.dw_addr)).to_string();
                        let mac_len = (row.dw_phys_addr_len as usize).min(8);
                        if mac_len == 0 {
                            continue;
                        }
                        let mac = row.b_phys_addr[..mac_len]
                            .iter()
                            .map(|b| format!("{:02x}", b))
                            .collect::<Vec<_>>()
                            .join(":");
                        let iface = resolve_if_alias(row.dw_index);
                        let permanent = if row.dw_type == 4 { "true" } else { "false" };
                        stmt.execute(rusqlite::params![
                            ip,
                            mac,
                            LogSanitizer::sanitize_text(&iface),
                            permanent,
                        ])
                        .map_err(|e| e.to_string())?;
                        count += 1;
                    }
                }
            }
        }

        if table_ok {
            update_collector_status("arp_cache", CollectorStatus::Ok, count, "ok");
        } else {
            update_collector_status(
                "arp_cache",
                CollectorStatus::Degraded,
                0,
                "GetIpNetTable failed",
            );
        }
        Ok(())
    }

    // ------------------------------------------------------------------------
    // 11 & 12. SCM Services & Drivers (`Win32_System_Services`)
    // ------------------------------------------------------------------------
    fn scm_service_state_str(state: u32) -> &'static str {
        match state {
            1 => "Stopped",
            2 => "Start Pending",
            3 => "Stop Pending",
            4 => "Running",
            5 => "Continue Pending",
            6 => "Pause Pending",
            7 => "Paused",
            _ => "Unknown",
        }
    }

    fn scm_start_type_str(start_type: u32) -> &'static str {
        match start_type {
            0 => "Boot",
            1 => "System",
            2 => "Auto",
            3 => "Manual",
            4 => "Disabled",
            _ => "Unknown",
        }
    }

    fn scm_error_control_str(err: u32) -> &'static str {
        match err {
            0 => "Ignore",
            1 => "Normal",
            2 => "Severe",
            3 => "Critical",
            _ => "Unknown",
        }
    }

    pub fn populate_services(tx: &Transaction) -> Result<(), String> {
        use windows_sys::Win32::Foundation::{GetLastError, ERROR_ACCESS_DENIED, ERROR_MORE_DATA};
        use windows_sys::Win32::System::Services::{
            CloseServiceHandle, EnumServicesStatusExW, OpenSCManagerW, OpenServiceW,
            QueryServiceConfig2W, QueryServiceConfigW, ENUM_SERVICE_STATUS_PROCESSW,
            QUERY_SERVICE_CONFIGW, SC_ENUM_PROCESS_INFO, SC_MANAGER_ENUMERATE_SERVICE,
            SERVICE_CONFIG_DESCRIPTION, SERVICE_DESCRIPTIONW, SERVICE_QUERY_CONFIG,
            SERVICE_STATE_ALL, SERVICE_WIN32,
        };

        let mut stmt = tx
            .prepare_cached(
                "INSERT INTO services (accept_pause, accept_stop, caption, description, display_name, \
                 error_control, exit_code, name, path_name, process_id, service_type, started, \
                 start_mode, start_name, state, status) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .map_err(|e| e.to_string())?;

        let h_scm = unsafe {
            OpenSCManagerW(
                std::ptr::null(),
                std::ptr::null(),
                SC_MANAGER_ENUMERATE_SERVICE,
            )
        };
        if h_scm.is_null() {
            let err = unsafe { GetLastError() };
            let status = if err == ERROR_ACCESS_DENIED {
                CollectorStatus::Unprivileged
            } else {
                CollectorStatus::Degraded
            };
            let reason = format!("OpenSCManagerW failed with error {}", err);
            update_collector_status("services", status, 0, &reason);
            update_collector_status("wmi_services", status, 0, &reason);
            return Ok(());
        }

        let mut bytes_needed: u32 = 0;
        let mut num_services: u32 = 0;
        let mut resume_handle: u32 = 0;
        unsafe {
            EnumServicesStatusExW(
                h_scm,
                SC_ENUM_PROCESS_INFO,
                SERVICE_WIN32,
                SERVICE_STATE_ALL,
                std::ptr::null_mut(),
                0,
                &mut bytes_needed,
                &mut num_services,
                &mut resume_handle,
                std::ptr::null(),
            );
        }
        let err = unsafe { GetLastError() };
        if bytes_needed == 0 || (err != ERROR_MORE_DATA && err != 0) {
            unsafe {
                let _ = CloseServiceHandle(h_scm);
            }
            let status = if err == ERROR_ACCESS_DENIED {
                CollectorStatus::Unprivileged
            } else {
                CollectorStatus::Degraded
            };
            let reason = format!("EnumServicesStatusExW sizing failed: {}", err);
            update_collector_status("services", status, 0, &reason);
            update_collector_status("wmi_services", status, 0, &reason);
            return Ok(());
        }

        let mut buf = vec![0u8; bytes_needed as usize];
        let ok = unsafe {
            EnumServicesStatusExW(
                h_scm,
                SC_ENUM_PROCESS_INFO,
                SERVICE_WIN32,
                SERVICE_STATE_ALL,
                buf.as_mut_ptr(),
                bytes_needed,
                &mut bytes_needed,
                &mut num_services,
                &mut resume_handle,
                std::ptr::null(),
            )
        };
        if ok == 0 {
            let err2 = unsafe { GetLastError() };
            unsafe {
                let _ = CloseServiceHandle(h_scm);
            }
            update_collector_status(
                "services",
                CollectorStatus::Degraded,
                0,
                format!("EnumServicesStatusExW failed: {}", err2),
            );
            update_collector_status(
                "wmi_services",
                CollectorStatus::Degraded,
                0,
                "EnumServicesStatusExW failed",
            );
            return Ok(());
        }

        let mut count = 0usize;
        let ptr = buf.as_ptr() as *const ENUM_SERVICE_STATUS_PROCESSW;
        let max_rows = buf.len() / std::mem::size_of::<ENUM_SERVICE_STATUS_PROCESSW>();
        let mut cfg_buf = vec![0u8; 8192];
        let mut desc_buf = vec![0u8; 4096];

        for i in 0..(num_services as usize)
            .min(max_rows)
            .min(MAX_COLLECTOR_ROWS)
        {
            let svc = unsafe { std::ptr::read_unaligned(ptr.add(i)) };
            let name = read_wide_ptr(svc.lpServiceName, 256);
            let display = read_wide_ptr(svc.lpDisplayName, 512);
            let state_str = scm_service_state_str(svc.ServiceStatusProcess.dwCurrentState);
            let started = if svc.ServiceStatusProcess.dwCurrentState == 4 {
                "true"
            } else {
                "false"
            };
            let accept_stop = if (svc.ServiceStatusProcess.dwControlsAccepted & 0x1) != 0 {
                "true"
            } else {
                "false"
            };
            let accept_pause = if (svc.ServiceStatusProcess.dwControlsAccepted & 0x2) != 0 {
                "true"
            } else {
                "false"
            };
            let svc_type = if (svc.ServiceStatusProcess.dwServiceType & 0x10) != 0 {
                "Own Process"
            } else if (svc.ServiceStatusProcess.dwServiceType & 0x20) != 0 {
                "Share Process"
            } else {
                "Win32"
            };

            let mut path_name = String::new();
            let mut start_mode = "Unknown".to_string();
            let mut start_name = String::new();
            let mut error_control = "Normal".to_string();
            let mut description = String::new();

            let h_svc = unsafe { OpenServiceW(h_scm, svc.lpServiceName, SERVICE_QUERY_CONFIG) };
            if !h_svc.is_null() {
                let mut needed_cfg: u32 = 0;
                if unsafe {
                    QueryServiceConfigW(
                        h_svc,
                        cfg_buf.as_mut_ptr().cast(),
                        cfg_buf.len() as u32,
                        &mut needed_cfg,
                    )
                } != 0
                {
                    let cfg = unsafe { &*(cfg_buf.as_ptr() as *const QUERY_SERVICE_CONFIGW) };
                    path_name = read_wide_ptr(cfg.lpBinaryPathName, 1024);
                    start_mode = scm_start_type_str(cfg.dwStartType).to_string();
                    start_name = read_wide_ptr(cfg.lpServiceStartName, 256);
                    error_control = scm_error_control_str(cfg.dwErrorControl).to_string();
                }

                let mut needed_desc: u32 = 0;
                if unsafe {
                    QueryServiceConfig2W(
                        h_svc,
                        SERVICE_CONFIG_DESCRIPTION,
                        desc_buf.as_mut_ptr(),
                        desc_buf.len() as u32,
                        &mut needed_desc,
                    )
                } != 0
                {
                    let desc = unsafe { &*(desc_buf.as_ptr() as *const SERVICE_DESCRIPTIONW) };
                    description = read_wide_ptr(desc.lpDescription, 1024);
                }

                unsafe {
                    let _ = CloseServiceHandle(h_svc);
                }
            }

            let exit_code = svc.ServiceStatusProcess.dwWin32ExitCode;
            let svc_status = if exit_code != 0 && exit_code != 1077 && exit_code != 1066 {
                format!("Error({})", exit_code)
            } else {
                match svc.ServiceStatusProcess.dwCurrentState {
                    4 => "OK".to_string(),
                    1 => "Stopped".to_string(),
                    7 => "Paused".to_string(),
                    2 | 3 | 5 | 6 => "Pending".to_string(),
                    _ => "Unknown".to_string(),
                }
            };

            stmt.execute(rusqlite::params![
                accept_pause,
                accept_stop,
                LogSanitizer::sanitize_text(&display),
                LogSanitizer::sanitize_text(&description),
                LogSanitizer::sanitize_text(&display),
                error_control,
                svc.ServiceStatusProcess.dwWin32ExitCode as i64,
                LogSanitizer::sanitize_text(&name),
                LogSanitizer::sanitize_text(&path_name),
                svc.ServiceStatusProcess.dwProcessId as i64,
                svc_type,
                started,
                start_mode,
                LogSanitizer::sanitize_text(&start_name),
                state_str,
                svc_status,
            ])
            .map_err(|e| e.to_string())?;
            count += 1;
        }

        unsafe {
            let _ = CloseServiceHandle(h_scm);
        }
        update_collector_status("services", CollectorStatus::Ok, count, "ok");
        update_collector_status("wmi_services", CollectorStatus::Ok, count, "ok");
        Ok(())
    }

    fn compute_bounded_sha256(path: &Path) -> Option<String> {
        let meta = std::fs::metadata(path).ok()?;
        if !meta.is_file() || meta.len() > 32 * 1024 * 1024 {
            return None;
        }
        let bytes = std::fs::read(path).ok()?;
        Some(hex::encode(Sha256::digest(&bytes)))
    }

    pub fn collect_live_windows_drivers() -> (Vec<LiveDriverEntry>, CollectorStatus, String) {
        use windows_sys::Win32::Foundation::{GetLastError, ERROR_ACCESS_DENIED, ERROR_MORE_DATA};
        use windows_sys::Win32::System::Services::{
            CloseServiceHandle, EnumServicesStatusExW, OpenSCManagerW, OpenServiceW,
            QueryServiceConfigW, ENUM_SERVICE_STATUS_PROCESSW, QUERY_SERVICE_CONFIGW,
            SC_ENUM_PROCESS_INFO, SC_MANAGER_ENUMERATE_SERVICE, SERVICE_DRIVER,
            SERVICE_QUERY_CONFIG, SERVICE_STATE_ALL,
        };

        let h_scm = unsafe {
            OpenSCManagerW(
                std::ptr::null(),
                std::ptr::null(),
                SC_MANAGER_ENUMERATE_SERVICE,
            )
        };
        if h_scm.is_null() {
            let err = unsafe { GetLastError() };
            let status = if err == ERROR_ACCESS_DENIED {
                CollectorStatus::Unprivileged
            } else {
                CollectorStatus::Degraded
            };
            return (
                Vec::new(),
                status,
                format!("OpenSCManagerW failed with error {}", err),
            );
        }

        let mut bytes_needed: u32 = 0;
        let mut num_drivers: u32 = 0;
        let mut resume_handle: u32 = 0;
        unsafe {
            EnumServicesStatusExW(
                h_scm,
                SC_ENUM_PROCESS_INFO,
                SERVICE_DRIVER,
                SERVICE_STATE_ALL,
                std::ptr::null_mut(),
                0,
                &mut bytes_needed,
                &mut num_drivers,
                &mut resume_handle,
                std::ptr::null(),
            );
        }
        let err = unsafe { GetLastError() };
        if bytes_needed == 0 || (err != ERROR_MORE_DATA && err != 0) {
            unsafe {
                let _ = CloseServiceHandle(h_scm);
            }
            let status = if err == ERROR_ACCESS_DENIED {
                CollectorStatus::Unprivileged
            } else {
                CollectorStatus::Degraded
            };
            return (
                Vec::new(),
                status,
                format!("EnumServicesStatusExW(SERVICE_DRIVER) failed: {}", err),
            );
        }

        let mut buf = vec![0u8; bytes_needed as usize];
        let ok = unsafe {
            EnumServicesStatusExW(
                h_scm,
                SC_ENUM_PROCESS_INFO,
                SERVICE_DRIVER,
                SERVICE_STATE_ALL,
                buf.as_mut_ptr(),
                bytes_needed,
                &mut bytes_needed,
                &mut num_drivers,
                &mut resume_handle,
                std::ptr::null(),
            )
        };
        if ok == 0 {
            let err2 = unsafe { GetLastError() };
            unsafe {
                let _ = CloseServiceHandle(h_scm);
            }
            return (
                Vec::new(),
                CollectorStatus::Degraded,
                format!("EnumServicesStatusExW(SERVICE_DRIVER) failed: {}", err2),
            );
        }

        let mut out = Vec::new();
        let ptr = buf.as_ptr() as *const ENUM_SERVICE_STATUS_PROCESSW;
        let max_rows = buf.len() / std::mem::size_of::<ENUM_SERVICE_STATUS_PROCESSW>();
        let mut cfg_buf = vec![0u8; 8192];

        for i in 0..(num_drivers as usize).min(max_rows).min(MAX_COLLECTOR_ROWS) {
            let drv = unsafe { std::ptr::read_unaligned(ptr.add(i)) };
            let name = read_wide_ptr(drv.lpServiceName, 256);
            let display_name = read_wide_ptr(drv.lpDisplayName, 512);
            let state = scm_service_state_str(drv.ServiceStatusProcess.dwCurrentState).to_string();

            let mut raw_path = String::new();
            let mut start_mode = "Unknown".to_string();
            let h_svc = unsafe { OpenServiceW(h_scm, drv.lpServiceName, SERVICE_QUERY_CONFIG) };
            if !h_svc.is_null() {
                let mut needed_cfg: u32 = 0;
                if unsafe {
                    QueryServiceConfigW(
                        h_svc,
                        cfg_buf.as_mut_ptr().cast(),
                        cfg_buf.len() as u32,
                        &mut needed_cfg,
                    )
                } != 0
                {
                    let cfg = unsafe { &*(cfg_buf.as_ptr() as *const QUERY_SERVICE_CONFIGW) };
                    raw_path = read_wide_ptr(cfg.lpBinaryPathName, 1024);
                    start_mode = scm_start_type_str(cfg.dwStartType).to_string();
                }
                unsafe {
                    let _ = CloseServiceHandle(h_svc);
                }
            }

            let norm_path = normalize_windows_nt_path(&raw_path);
            let p_obj = Path::new(&norm_path);
            let sig = if !norm_path.is_empty() && p_obj.is_file() {
                verify_windows_file_or_catalog_signature(p_obj)
            } else {
                crate::security::executable_identity::WindowsSignatureVerification {
                    signed: false,
                    result: "unreadable".to_string(),
                    serial_number: String::new(),
                    issuer_name: String::new(),
                    subject_name: String::new(),
                }
            };

            let sha256_opt = if !norm_path.is_empty() && p_obj.is_file() {
                compute_bounded_sha256(p_obj)
            } else {
                None
            };
            let byovd_match = crate::arm::kernel_sentinel_arm::match_byovd_vulnerable_driver(
                if norm_path.is_empty() {
                    Some(name.as_str())
                } else {
                    Some(norm_path.as_str())
                },
                sha256_opt.as_deref(),
            )
            .map(|(dp, dh)| format!("{} ({})", dp, dh));

            out.push(LiveDriverEntry {
                name: LogSanitizer::sanitize_text(&name),
                display_name: LogSanitizer::sanitize_text(&display_name),
                path: LogSanitizer::sanitize_text(&norm_path),
                state,
                start_mode,
                signed: sig.signed,
                byovd_match,
            });
        }

        unsafe {
            let _ = CloseServiceHandle(h_scm);
        }
        (out, CollectorStatus::Ok, "ok".to_string())
    }

    pub fn populate_drivers(tx: &Transaction) -> Result<(), String> {
        let mut stmt = tx
            .prepare_cached(
                "INSERT INTO drivers (name, display_name, path, state, start_mode, signed) \
                 VALUES (?, ?, ?, ?, ?, ?)",
            )
            .map_err(|e| e.to_string())?;

        let (drivers, status, reason) = collect_live_windows_drivers();
        let count = drivers.len();
        for d in drivers {
            let signed_str = if d.signed { "true" } else { "false" };
            stmt.execute(rusqlite::params![
                d.name,
                d.display_name,
                d.path,
                d.state,
                d.start_mode,
                signed_str,
            ])
            .map_err(|e| e.to_string())?;
        }
        update_collector_status("drivers", status, count, reason);
        Ok(())
    }

    // ------------------------------------------------------------------------
    // 13. Authenticodes (Bounded file+catalog verification over processes + drivers)
    // ------------------------------------------------------------------------
    pub fn populate_authenticodes(tx: &Transaction) -> Result<(), String> {
        use sysinfo::{ProcessRefreshKind, RefreshKind};

        let mut stmt = tx
            .prepare_cached(
                "INSERT INTO authenticodes (path, original_program_name, serial_number, issuer_name, subject_name, result) \
                 VALUES (?, ?, ?, ?, ?, ?)",
            )
            .map_err(|e| e.to_string())?;

        let mut paths: Vec<String> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        let push_unique = |raw: &str, paths: &mut Vec<String>, seen: &mut HashSet<String>| {
            if paths.len() >= 128 {
                return;
            }
            let norm = normalize_windows_nt_path(raw);
            if !norm.is_empty()
                && seen.insert(norm.to_ascii_lowercase())
                && Path::new(&norm).is_file()
            {
                paths.push(norm);
            }
        };

        if let Ok(cur_exe) = std::env::current_exe() {
            push_unique(&cur_exe.to_string_lossy(), &mut paths, &mut seen);
        }

        let sys =
            System::new_with_specifics(RefreshKind::new().with_processes(
                ProcessRefreshKind::new().with_exe(sysinfo::UpdateKind::OnlyIfNotSet),
            ));
        for proc_info in sys.processes().values() {
            if paths.len() >= 96 {
                break;
            }
            if let Some(exe) = proc_info.exe() {
                push_unique(&exe.to_string_lossy(), &mut paths, &mut seen);
            }
        }

        let (drivers, _, _) = collect_live_windows_drivers();
        for d in drivers {
            if paths.len() >= 128 {
                break;
            }
            if !d.path.is_empty() {
                push_unique(&d.path, &mut paths, &mut seen);
            }
        }

        let mut count = 0usize;
        for norm_path in paths {
            let p_obj = Path::new(&norm_path);
            let orig_name = p_obj
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            let sig = verify_windows_file_or_catalog_signature(p_obj);
            stmt.execute(rusqlite::params![
                LogSanitizer::sanitize_text(&norm_path),
                LogSanitizer::sanitize_text(&orig_name),
                sig.serial_number,
                LogSanitizer::sanitize_text(&sig.issuer_name),
                LogSanitizer::sanitize_text(&sig.subject_name),
                sig.result,
            ])
            .map_err(|e| e.to_string())?;
            count += 1;
        }

        update_collector_status("authenticodes", CollectorStatus::Ok, count, "ok");
        Ok(())
    }

    // ------------------------------------------------------------------------
    // 14. Autoruns (Win32 Registry Run/Winlogon/IFEO/AppInit + Startup folders)
    // ------------------------------------------------------------------------
    fn split_command_and_args(raw: &str) -> (String, String) {
        let t = raw.trim();
        if t.starts_with('"') {
            if let Some(end_q) = t[1..].find('"') {
                let path = t[1..1 + end_q].to_string();
                let args = t[1 + end_q + 1..].trim().to_string();
                return (path, args);
            }
        }
        if let Some((first, rest)) = t.split_once(char::is_whitespace) {
            (first.to_string(), rest.trim().to_string())
        } else {
            (t.to_string(), String::new())
        }
    }

    pub fn populate_autoruns(tx: &Transaction) -> Result<(), String> {
        use windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED;
        use windows_sys::Win32::System::Registry::{
            RegCloseKey, RegEnumKeyExW, RegEnumValueW, RegOpenKeyExW, HKEY, HKEY_CURRENT_USER,
            HKEY_LOCAL_MACHINE, KEY_READ, REG_EXPAND_SZ, REG_SZ,
        };

        let mut stmt = tx
            .prepare_cached(
                "INSERT INTO autoruns (name, path, args, source, location, status) \
                 VALUES (?, ?, ?, ?, ?, ?)",
            )
            .map_err(|e| e.to_string())?;

        let reg_targets: [(&str, HKEY, &str); 9] = [
            (
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\Run",
            ),
            (
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce",
                HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
            ),
            (
                r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run",
                HKEY_LOCAL_MACHINE,
                r"Software\Microsoft\Windows\CurrentVersion\Run",
            ),
            (
                r"HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce",
                HKEY_LOCAL_MACHINE,
                r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
            ),
            (
                r"HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnceEx",
                HKEY_LOCAL_MACHINE,
                r"Software\Microsoft\Windows\CurrentVersion\RunOnceEx",
            ),
            (
                r"HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
                HKEY_LOCAL_MACHINE,
                r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
            ),
            (
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
                HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
            ),
            (
                r"HKLM\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
                HKEY_LOCAL_MACHINE,
                r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
            ),
            (
                r"HKLM\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
                HKEY_LOCAL_MACHINE,
                r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
            ),
        ];

        let mut count = 0usize;
        let mut keys_opened = 0usize;
        let mut access_denied_count = 0usize;
        const ERROR_MORE_DATA_CODE: u32 = 234;
        const MAX_REG_VALUE_BYTES: usize = 64 * 1024;

        for (label, hive, subkey) in reg_targets {
            let sub_w = to_wide(subkey);
            let mut hkey: HKEY = std::ptr::null_mut();
            let rc = unsafe { RegOpenKeyExW(hive, sub_w.as_ptr(), 0, KEY_READ, &mut hkey) };
            if rc != 0 || hkey.is_null() {
                if rc as u32 == ERROR_ACCESS_DENIED {
                    access_denied_count += 1;
                }
                continue;
            }
            keys_opened += 1;
            for idx in 0..512u32 {
                if count >= MAX_COLLECTOR_ROWS {
                    break;
                }
                let mut name_buf = vec![0u16; 512];
                let mut name_len = name_buf.len() as u32;
                let mut val_type: u32 = 0;
                let mut data_buf = vec![0u8; 2048];
                let mut data_len = data_buf.len() as u32;
                let mut er = unsafe {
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
                if er as u32 == ERROR_MORE_DATA_CODE {
                    let next_data_cap = (data_len as usize)
                        .clamp(data_buf.len().saturating_mul(2), MAX_REG_VALUE_BYTES);
                    if (data_len as usize) <= MAX_REG_VALUE_BYTES {
                        name_buf.resize(1024, 0);
                        name_len = name_buf.len() as u32;
                        data_buf.resize(next_data_cap, 0);
                        data_len = data_buf.len() as u32;
                        er = unsafe {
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
                    }
                    if er as u32 == ERROR_MORE_DATA_CODE {
                        continue;
                    }
                }
                if er != 0 {
                    break;
                }
                if val_type == REG_SZ || val_type == REG_EXPAND_SZ {
                    let val_name = String::from_utf16_lossy(
                        &name_buf[..(name_len as usize).min(name_buf.len())],
                    );
                    let u16s: Vec<u16> = data_buf[..(data_len as usize).min(data_buf.len())]
                        .chunks_exact(2)
                        .map(|c| u16::from_le_bytes([c[0], c[1]]))
                        .take_while(|&c| c != 0)
                        .collect();
                    let raw_cmd = String::from_utf16_lossy(&u16s);
                    let (exe_path, args) = split_command_and_args(&raw_cmd);
                    stmt.execute(rusqlite::params![
                        LogSanitizer::sanitize_text(&val_name),
                        LogSanitizer::sanitize_text(&exe_path),
                        LogSanitizer::sanitize_text(&args),
                        "Registry",
                        label,
                        "Enabled",
                    ])
                    .map_err(|e| e.to_string())?;
                    count += 1;
                }
            }
            unsafe {
                let _ = RegCloseKey(hkey);
            }
        }

        // Winlogon Shell/Userinit & AppInit_DLLs
        for (loc, val_name) in [
            (
                r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
                "Shell",
            ),
            (
                r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
                "Userinit",
            ),
            (
                r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows",
                "AppInit_DLLs",
            ),
        ] {
            if let Ok(val) = reg_read_string(HKEY_LOCAL_MACHINE, loc, val_name) {
                let trimmed = val.trim();
                if !trimmed.is_empty() {
                    let (exe_path, args) = split_command_and_args(trimmed);
                    stmt.execute(rusqlite::params![
                        val_name,
                        LogSanitizer::sanitize_text(&exe_path),
                        LogSanitizer::sanitize_text(&args),
                        "Registry",
                        format!("HKLM\\{}", loc),
                        "Enabled",
                    ])
                    .map_err(|e| e.to_string())?;
                    count += 1;
                }
            }
        }

        // Image File Execution Options (Debugger hijacks)
        let ifeo_sub = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";
        let ifeo_w = to_wide(ifeo_sub);
        let mut ifeo_hkey: HKEY = std::ptr::null_mut();
        if unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                ifeo_w.as_ptr(),
                0,
                KEY_READ,
                &mut ifeo_hkey,
            )
        } == 0
            && !ifeo_hkey.is_null()
        {
            keys_opened += 1;
            for idx in 0..512u32 {
                if count >= MAX_COLLECTOR_ROWS {
                    break;
                }
                let mut sub_buf = [0u16; 256];
                let mut sub_len = sub_buf.len() as u32;
                let er = unsafe {
                    RegEnumKeyExW(
                        ifeo_hkey,
                        idx,
                        sub_buf.as_mut_ptr(),
                        &mut sub_len,
                        std::ptr::null(),
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                    )
                };
                if er != 0 {
                    break;
                }
                let target_exe = String::from_utf16_lossy(&sub_buf[..sub_len as usize]);
                let full_sub = format!("{}\\{}", ifeo_sub, target_exe);
                if let Ok(dbg_val) = reg_read_string(HKEY_LOCAL_MACHINE, &full_sub, "Debugger") {
                    if !dbg_val.trim().is_empty() {
                        let (exe_path, args) = split_command_and_args(&dbg_val);
                        stmt.execute(rusqlite::params![
                            format!("IFEO:{}", LogSanitizer::sanitize_text(&target_exe)),
                            LogSanitizer::sanitize_text(&exe_path),
                            LogSanitizer::sanitize_text(&args),
                            "Registry",
                            format!("HKLM\\{}", full_sub),
                            "Enabled",
                        ])
                        .map_err(|e| e.to_string())?;
                        count += 1;
                    }
                }
            }
            unsafe {
                let _ = RegCloseKey(ifeo_hkey);
            }
        }

        // User & AllUsers Startup folders
        let mut startup_dirs = Vec::new();
        if let Some(appdata) = std::env::var_os("APPDATA") {
            startup_dirs.push((
                "UserStartup",
                std::path::PathBuf::from(appdata)
                    .join("Microsoft")
                    .join("Windows")
                    .join("Start Menu")
                    .join("Programs")
                    .join("Startup"),
            ));
        }
        if let Some(prog_data) = std::env::var_os("ProgramData") {
            startup_dirs.push((
                "AllUsersStartup",
                std::path::PathBuf::from(prog_data)
                    .join("Microsoft")
                    .join("Windows")
                    .join("Start Menu")
                    .join("Programs")
                    .join("Startup"),
            ));
        }
        for (label, dir) in startup_dirs {
            if let Ok(read) = std::fs::read_dir(&dir) {
                for ent in read.flatten().take(128) {
                    if count >= MAX_COLLECTOR_ROWS {
                        break;
                    }
                    let p = ent.path();
                    if p.is_file() {
                        let fname = ent.file_name().to_string_lossy().to_string();
                        stmt.execute(rusqlite::params![
                            LogSanitizer::sanitize_text(&fname),
                            LogSanitizer::sanitize_text(&p.to_string_lossy()),
                            "",
                            "StartupFolder",
                            label,
                            "Enabled",
                        ])
                        .map_err(|e| e.to_string())?;
                        count += 1;
                    }
                }
            }
        }

        if keys_opened == 0 && access_denied_count > 0 && count == 0 {
            update_collector_status(
                "autoruns",
                CollectorStatus::Unprivileged,
                0,
                "All autorun registry keys denied access",
            );
        } else {
            update_collector_status("autoruns", CollectorStatus::Ok, count, "ok");
        }
        Ok(())
    }

    // ------------------------------------------------------------------------
    // 15. Scheduled Tasks (`System32\Tasks` XML + `TaskCache` Registry)
    // ------------------------------------------------------------------------
    fn extract_xml_tag(xml: &str, tag: &str) -> Option<String> {
        let open = format!("<{tag}>");
        let close = format!("</{tag}>");
        let start = xml.find(&open)? + open.len();
        let end = xml[start..].find(&close)?;
        Some(xml[start..start + end].trim().to_string())
    }

    fn scan_tasks_xml_dir(
        dir: &Path,
        root: &Path,
        depth: usize,
        rows: &mut Vec<(String, String, String, String, String)>,
    ) {
        if depth > 4 || rows.len() >= MAX_COLLECTOR_ROWS {
            return;
        }
        let Ok(read) = std::fs::read_dir(dir) else {
            return;
        };
        for ent in read.flatten() {
            if rows.len() >= MAX_COLLECTOR_ROWS {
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
                scan_tasks_xml_dir(&p, root, depth + 1, rows);
                continue;
            }
            if !meta.is_file() || meta.len() > 256 * 1024 {
                continue;
            }
            let Ok(bytes) = std::fs::read(&p) else {
                continue;
            };
            let xml = crate::security::persistence_watchdog::decode_utf8_or_utf16_bytes(&bytes)
                .unwrap_or_default();
            let name = ent.file_name().to_string_lossy().to_string();
            let rel = p
                .strip_prefix(root)
                .map(|r| format!("\\{}", r.to_string_lossy()))
                .unwrap_or_else(|_| p.to_string_lossy().to_string());
            let cmd = extract_xml_tag(&xml, "Command").unwrap_or_default();
            let args = extract_xml_tag(&xml, "Arguments").unwrap_or_default();
            let action = if args.is_empty() {
                cmd
            } else {
                format!("{} {}", cmd, args)
            };
            let enabled_val = extract_xml_tag(&xml, "Enabled")
                .map(|v| !v.eq_ignore_ascii_case("false"))
                .unwrap_or(true);
            let enabled_str = if enabled_val { "true" } else { "false" };
            let state_str = if enabled_val { "Ready" } else { "Disabled" };
            rows.push((
                name,
                rel,
                action,
                state_str.to_string(),
                enabled_str.to_string(),
            ));
        }
    }

    fn extract_task_actions_preview(bytes: &[u8]) -> String {
        // TaskCache Actions binary contains UTF-16LE path/args strings after the header.
        let mut runs: Vec<String> = Vec::new();
        let mut cur: Vec<u16> = Vec::new();
        for chunk in bytes.chunks_exact(2) {
            let u = u16::from_le_bytes([chunk[0], chunk[1]]);
            if (0x20..=0x7E).contains(&u) {
                cur.push(u);
            } else {
                if cur.len() >= 4 {
                    let s = String::from_utf16_lossy(&cur);
                    if s.contains('\\')
                        || s.contains('/')
                        || s.contains(".exe")
                        || s.contains(".ps1")
                        || s.contains(".dll")
                        || s.contains(".cmd")
                    {
                        runs.push(s);
                    }
                }
                cur.clear();
            }
        }
        if cur.len() >= 4 {
            let s = String::from_utf16_lossy(&cur);
            if s.contains('\\') || s.contains(".exe") {
                runs.push(s);
            }
        }
        runs.into_iter().take(3).collect::<Vec<_>>().join(" ")
    }

    pub fn populate_scheduled_tasks(tx: &Transaction) -> Result<(), String> {
        use windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED;
        use windows_sys::Win32::System::Registry::{
            RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ,
        };

        let mut stmt = tx
            .prepare_cached(
                "INSERT INTO scheduled_tasks (name, path, action, state, enabled, last_run_time, next_run_time) \
                 VALUES (?, ?, ?, ?, ?, ?, ?)",
            )
            .map_err(|e| e.to_string())?;

        let mut rows: Vec<(String, String, String, String, String)> = Vec::new();
        let tasks_root = std::env::var_os("SystemRoot")
            .map(|sr| std::path::PathBuf::from(sr).join("System32").join("Tasks"))
            .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Windows\System32\Tasks"));

        scan_tasks_xml_dir(&tasks_root, &tasks_root, 0, &mut rows);

        let mut reg_denied = false;
        let mut reg_opened = false;
        let tasks_key = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks";
        let tasks_key_w = to_wide(tasks_key);
        let mut h_tasks: HKEY = std::ptr::null_mut();
        let rc = unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                tasks_key_w.as_ptr(),
                0,
                KEY_READ,
                &mut h_tasks,
            )
        };
        if rc == 0 && !h_tasks.is_null() {
            reg_opened = true;
            let mut seen_paths: HashSet<String> =
                rows.iter().map(|r| r.1.to_ascii_lowercase()).collect();
            for idx in 0..2048u32 {
                if rows.len() >= MAX_COLLECTOR_ROWS {
                    break;
                }
                let mut guid_buf = [0u16; 128];
                let mut guid_len = guid_buf.len() as u32;
                let er = unsafe {
                    RegEnumKeyExW(
                        h_tasks,
                        idx,
                        guid_buf.as_mut_ptr(),
                        &mut guid_len,
                        std::ptr::null(),
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                    )
                };
                if er != 0 {
                    break;
                }
                let guid = String::from_utf16_lossy(&guid_buf[..guid_len as usize]);
                let sub = format!("{}\\{}", tasks_key, guid);
                let task_path = reg_read_string(HKEY_LOCAL_MACHINE, &sub, "Path")
                    .or_else(|_| reg_read_string(HKEY_LOCAL_MACHINE, &sub, "URI"))
                    .unwrap_or_else(|_| guid.clone());
                if !seen_paths.insert(task_path.to_ascii_lowercase()) {
                    continue;
                }
                let task_name = task_path
                    .rsplit('\\')
                    .next()
                    .filter(|s| !s.is_empty())
                    .unwrap_or(&task_path)
                    .to_string();
                let action = reg_read_binary(HKEY_LOCAL_MACHINE, &sub, "Actions", 64 * 1024)
                    .map(|b| extract_task_actions_preview(&b))
                    .unwrap_or_default();
                rows.push((
                    task_name,
                    task_path,
                    action,
                    "Registered".to_string(),
                    "true".to_string(),
                ));
            }
            unsafe {
                let _ = RegCloseKey(h_tasks);
            }
        } else if rc as u32 == ERROR_ACCESS_DENIED {
            reg_denied = true;
        }

        let mut full_rows: Vec<(String, String, String, String, String, String, String)> = rows
            .into_iter()
            .map(|(n, p, a, st, en)| (n, p, a, st, en, String::new(), String::new()))
            .collect();

        // Fallback to pinned `schtasks.exe /query /fo CSV /v /nh` when Tasks XML / TaskCache
        // are ACL-denied or to enrich last_run_time / next_run_time.
        if full_rows.is_empty() || reg_denied {
            let sys_root =
                std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
            let schtasks = std::path::PathBuf::from(sys_root)
                .join("System32")
                .join("schtasks.exe");
            if schtasks.is_file() {
                let mut cmd = std::process::Command::new(&schtasks);
                cmd.args(["/query", "/fo", "CSV", "/v", "/nh"])
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::piped());
                if let Ok(child) = crate::security::hidden_process_ledger::spawn_hidden(
                    &mut cmd,
                    "siquery: schtasks",
                ) {
                    let out = crate::security::formal_verification_signals::wait_child_with_timeout_captured(
                        child,
                        std::time::Duration::from_secs(15),
                    );
                    if out.success && !out.timed_out {
                        let stdout = out.stdout;
                        let mut seen_paths: HashSet<String> =
                            full_rows.iter().map(|r| r.1.to_ascii_lowercase()).collect();
                        for line in stdout.lines() {
                            if full_rows.len() >= MAX_COLLECTOR_ROWS {
                                break;
                            }
                            // Parse CSV fields quoted with "..."
                            let mut fields = Vec::new();
                            let mut cur = String::new();
                            let mut in_q = false;
                            let mut chars = line.chars().peekable();
                            while let Some(ch) = chars.next() {
                                if ch == '"' {
                                    if in_q && chars.peek() == Some(&'"') {
                                        cur.push('"');
                                        let _ = chars.next();
                                    } else {
                                        in_q = !in_q;
                                    }
                                } else if ch == ',' && !in_q {
                                    fields.push(std::mem::take(&mut cur));
                                } else {
                                    cur.push(ch);
                                }
                            }
                            fields.push(cur);
                            if fields.len() < 9 {
                                continue;
                            }
                            let task_path = fields[1].trim().to_string();
                            if task_path.is_empty()
                                || !seen_paths.insert(task_path.to_ascii_lowercase())
                            {
                                continue;
                            }
                            let next_run = fields.get(2).map(|s| s.trim()).unwrap_or("");
                            let status_col = fields.get(3).map(|s| s.trim()).unwrap_or("Ready");
                            let last_run = fields.get(5).map(|s| s.trim()).unwrap_or("");
                            let task_to_run = fields.get(8).map(|s| s.trim()).unwrap_or("");
                            let task_name = task_path
                                .rsplit('\\')
                                .next()
                                .filter(|s| !s.is_empty())
                                .unwrap_or(&task_path)
                                .to_string();
                            let enabled = if status_col.eq_ignore_ascii_case("Disabled") {
                                "false"
                            } else {
                                "true"
                            };
                            full_rows.push((
                                task_name,
                                task_path,
                                task_to_run.to_string(),
                                status_col.to_string(),
                                enabled.to_string(),
                                last_run.to_string(),
                                next_run.to_string(),
                            ));
                        }
                    }
                }
            }
        }

        let count = full_rows.len();
        for (name, path, action, state, enabled, last_run, next_run) in full_rows {
            stmt.execute(rusqlite::params![
                LogSanitizer::sanitize_text(&name),
                LogSanitizer::sanitize_text(&path),
                LogSanitizer::sanitize_text(&action),
                state,
                enabled,
                LogSanitizer::sanitize_text(&last_run),
                LogSanitizer::sanitize_text(&next_run),
            ])
            .map_err(|e| e.to_string())?;
        }

        if count == 0 && (!reg_opened || reg_denied) {
            update_collector_status(
                "scheduled_tasks",
                CollectorStatus::Unprivileged,
                0,
                "System32\\Tasks, TaskCache, and schtasks unreadable/access denied",
            );
        } else {
            update_collector_status("scheduled_tasks", CollectorStatus::Ok, count, "ok");
        }
        Ok(())
    }

    // ------------------------------------------------------------------------
    // 16. Firewall Rules (`HKLM\...\FirewallPolicy\FirewallRules`)
    // ------------------------------------------------------------------------
    pub fn populate_firewall_rules(tx: &Transaction) -> Result<(), String> {
        use windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED;
        use windows_sys::Win32::System::Registry::{
            RegCloseKey, RegEnumValueW, RegOpenKeyExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ, REG_SZ,
        };

        let mut stmt = tx
            .prepare_cached(
                "INSERT INTO firewall_rules (name, app_name, action, direction, protocol, \
                 local_ports, remote_ports, remote_addresses, enabled, profile) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .map_err(|e| e.to_string())?;

        let fw_keys = [
            r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules",
            r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\RestrictedServices\Configurable\System\FirewallRules",
        ];

        let mut count = 0usize;
        let mut any_opened = false;
        let mut any_denied = false;
        const ERROR_MORE_DATA_CODE: u32 = 234;
        const MAX_REG_VALUE_BYTES: usize = 64 * 1024;

        for subkey in fw_keys {
            let sub_w = to_wide(subkey);
            let mut hkey: HKEY = std::ptr::null_mut();
            let rc = unsafe {
                RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub_w.as_ptr(), 0, KEY_READ, &mut hkey)
            };
            if rc != 0 || hkey.is_null() {
                if rc as u32 == ERROR_ACCESS_DENIED {
                    any_denied = true;
                }
                continue;
            }
            any_opened = true;
            for idx in 0..8192u32 {
                if count >= MAX_COLLECTOR_ROWS {
                    break;
                }
                let mut name_buf = vec![0u16; 512];
                let mut name_len = name_buf.len() as u32;
                let mut val_type: u32 = 0;
                let mut data_buf = vec![0u8; 4096];
                let mut data_len = data_buf.len() as u32;
                let mut er = unsafe {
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
                if er as u32 == ERROR_MORE_DATA_CODE {
                    let next_data_cap = (data_len as usize)
                        .clamp(data_buf.len().saturating_mul(2), MAX_REG_VALUE_BYTES);
                    if (data_len as usize) <= MAX_REG_VALUE_BYTES {
                        name_buf.resize(1024, 0);
                        name_len = name_buf.len() as u32;
                        data_buf.resize(next_data_cap, 0);
                        data_len = data_buf.len() as u32;
                        er = unsafe {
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
                    }
                    if er as u32 == ERROR_MORE_DATA_CODE {
                        continue;
                    }
                }
                if er != 0 {
                    break;
                }
                if val_type == REG_SZ {
                    let rule_id = String::from_utf16_lossy(
                        &name_buf[..(name_len as usize).min(name_buf.len())],
                    );
                    let u16s: Vec<u16> = data_buf[..(data_len as usize).min(data_buf.len())]
                        .chunks_exact(2)
                        .map(|c| u16::from_le_bytes([c[0], c[1]]))
                        .take_while(|&c| c != 0)
                        .collect();
                    let raw_val = String::from_utf16_lossy(&u16s);
                    let parsed = parse_firewall_rule_v2(&rule_id, &raw_val);
                    stmt.execute(rusqlite::params![
                        parsed.name,
                        parsed.app_name,
                        parsed.action,
                        parsed.direction,
                        parsed.protocol,
                        parsed.local_ports,
                        parsed.remote_ports,
                        parsed.remote_addresses,
                        parsed.enabled,
                        parsed.profile,
                    ])
                    .map_err(|e| e.to_string())?;
                    count += 1;
                }
            }
            unsafe {
                let _ = RegCloseKey(hkey);
            }
        }

        if !any_opened {
            let status = if any_denied {
                CollectorStatus::Unprivileged
            } else {
                CollectorStatus::Degraded
            };
            update_collector_status(
                "firewall_rules",
                status,
                0,
                "FirewallPolicy registry keys unreadable",
            );
        } else {
            update_collector_status("firewall_rules", CollectorStatus::Ok, count, "ok");
        }
        Ok(())
    }

    // ------------------------------------------------------------------------
    // 17. Defender Status (`HKLM\SOFTWARE\Microsoft\Windows Defender` + SCM)
    // ------------------------------------------------------------------------
    fn query_service_running(svc_name: &str) -> Option<bool> {
        use windows_sys::Win32::System::Services::{
            CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatus,
            SC_MANAGER_CONNECT, SERVICE_QUERY_STATUS, SERVICE_STATUS,
        };
        let h_scm =
            unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT) };
        if h_scm.is_null() {
            return None;
        }
        let svc_w = to_wide(svc_name);
        let h_svc = unsafe { OpenServiceW(h_scm, svc_w.as_ptr(), SERVICE_QUERY_STATUS) };
        let mut running = None;
        if !h_svc.is_null() {
            let mut st: SERVICE_STATUS = unsafe { std::mem::zeroed() };
            if unsafe { QueryServiceStatus(h_svc, &mut st) } != 0 {
                running = Some(st.dwCurrentState == 4);
            }
            unsafe {
                let _ = CloseServiceHandle(h_svc);
            }
        }
        unsafe {
            let _ = CloseServiceHandle(h_scm);
        }
        running
    }

    pub fn populate_defender_status(tx: &Transaction) -> Result<(), String> {
        use windows_sys::Win32::System::Registry::HKEY_LOCAL_MACHINE;
        let mut stmt = tx
            .prepare_cached(
                "INSERT INTO defender_status (antivirus_enabled, realtime_protection_enabled, antispyware_enabled, \
                 behavior_monitor_enabled, ioav_protection_enabled, nis_enabled, tamper_protection_enabled) \
                 VALUES (?, ?, ?, ?, ?, ?, ?)",
            )
            .map_err(|e| e.to_string())?;

        let windefend_running = query_service_running("WinDefend");
        let wdnis_running = query_service_running("WdNisSvc");

        let read_disable_flag = |key1: &str, key2: &str, val: &str| -> Option<bool> {
            reg_read_dword(HKEY_LOCAL_MACHINE, key2, val)
                .or_else(|_| reg_read_dword(HKEY_LOCAL_MACHINE, key1, val))
                .ok()
                .map(|v| v == 0)
        };

        let disable_antispy = read_disable_flag(
            r"SOFTWARE\Microsoft\Windows Defender",
            r"SOFTWARE\Policies\Microsoft\Windows Defender",
            "DisableAntiSpyware",
        );
        let rtp_reg = read_disable_flag(
            r"SOFTWARE\Microsoft\Windows Defender\Real-Time Protection",
            r"SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection",
            "DisableRealtimeMonitoring",
        );
        let beh_reg = read_disable_flag(
            r"SOFTWARE\Microsoft\Windows Defender\Real-Time Protection",
            r"SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection",
            "DisableBehaviorMonitoring",
        );
        let ioav_reg = read_disable_flag(
            r"SOFTWARE\Microsoft\Windows Defender\Real-Time Protection",
            r"SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection",
            "DisableIOAVProtection",
        );
        let nis_reg = read_disable_flag(
            r"SOFTWARE\Microsoft\Windows Defender\NIS",
            r"SOFTWARE\Policies\Microsoft\Windows Defender\NIS",
            "DisableNetworkProtection",
        );
        let tamper_reg = reg_read_dword(
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows Defender\Features",
            "TamperProtection",
        )
        .ok()
        .map(|v| v != 0 && v != 4);

        let any_signal = windefend_running.is_some()
            || disable_antispy.is_some()
            || rtp_reg.is_some()
            || tamper_reg.is_some();

        if !any_signal {
            update_collector_status(
                "defender_status",
                CollectorStatus::Unprivileged,
                0,
                "Windows Defender registry keys and SCM status inaccessible",
            );
            return Ok(());
        }

        let fmt_opt = |opt: Option<bool>| -> &'static str {
            match opt {
                Some(true) => "true",
                Some(false) => "false",
                None => "unknown",
            }
        };

        let av_enabled = match (windefend_running, disable_antispy) {
            (Some(false), _) => Some(false),
            (Some(true), Some(false)) => Some(false),
            (Some(true), _) => Some(true),
            (None, other) => other,
        };
        let rtp_enabled = match (av_enabled, rtp_reg) {
            (Some(false), _) => Some(false),
            (_, Some(v)) => Some(v),
            (Some(true), None) => Some(true),
            (None, None) => None,
        };
        let nis_enabled = nis_reg.or(wdnis_running);

        stmt.execute(rusqlite::params![
            fmt_opt(av_enabled),
            fmt_opt(rtp_enabled),
            fmt_opt(disable_antispy.or(av_enabled)),
            fmt_opt(beh_reg.or(rtp_enabled)),
            fmt_opt(ioav_reg.or(rtp_enabled)),
            fmt_opt(nis_enabled),
            fmt_opt(tamper_reg),
        ])
        .map_err(|e| e.to_string())?;

        update_collector_status("defender_status", CollectorStatus::Ok, 1, "ok");
        Ok(())
    }

    // ------------------------------------------------------------------------
    // 18. Proxies (`Internet Settings` + `WinHttpSettings`)
    // ------------------------------------------------------------------------
    pub fn populate_proxies(tx: &Transaction) -> Result<(), String> {
        use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
        let mut stmt = tx
            .prepare_cached(
                "INSERT INTO proxies (url, protocol, exceptions, enabled) VALUES (?, ?, ?, ?)",
            )
            .map_err(|e| e.to_string())?;

        let subkey = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
        let mut count = 0usize;
        let mut any_readable = false;

        for (scope, hive) in [("HKCU", HKEY_CURRENT_USER), ("HKLM", HKEY_LOCAL_MACHINE)] {
            let enable_res = reg_read_dword(hive, subkey, "ProxyEnable");
            let server_res = reg_read_string(hive, subkey, "ProxyServer");
            let pac_res = reg_read_string(hive, subkey, "AutoConfigURL");
            if enable_res.is_ok() || server_res.is_ok() || pac_res.is_ok() {
                any_readable = true;
            }
            let enabled = enable_res.unwrap_or(0) != 0;
            let server = server_res.unwrap_or_default();
            let exceptions = reg_read_string(hive, subkey, "ProxyOverride").unwrap_or_default();
            let pac = pac_res.unwrap_or_default();

            if enabled || !server.is_empty() {
                stmt.execute(rusqlite::params![
                    LogSanitizer::sanitize_text(&server),
                    format!("WININET-{}", scope),
                    LogSanitizer::sanitize_text(&exceptions),
                    if enabled { "true" } else { "false" },
                ])
                .map_err(|e| e.to_string())?;
                count += 1;
            }
            if !pac.is_empty() {
                stmt.execute(rusqlite::params![
                    LogSanitizer::sanitize_text(&pac),
                    format!("PAC-{}", scope),
                    LogSanitizer::sanitize_text(&exceptions),
                    "true",
                ])
                .map_err(|e| e.to_string())?;
                count += 1;
            }
        }

        if let Ok(winhttp_bytes) = reg_read_binary(
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\Connections",
            "WinHttpSettings",
            64 * 1024,
        ) {
            any_readable = true;
            if let Some((url, proto, exc, en)) = parse_winhttp_settings_bytes(&winhttp_bytes) {
                if en == "true" || !url.is_empty() {
                    stmt.execute(rusqlite::params![
                        LogSanitizer::sanitize_text(&url),
                        proto,
                        LogSanitizer::sanitize_text(&exc),
                        en,
                    ])
                    .map_err(|e| e.to_string())?;
                    count += 1;
                }
            }
        }

        if !any_readable {
            update_collector_status(
                "proxies",
                CollectorStatus::Degraded,
                0,
                "Internet Settings registry keys unreadable",
            );
            return Ok(());
        }

        if count == 0 {
            update_collector_status(
                "proxies",
                CollectorStatus::Ok,
                0,
                "ok (no proxy configured)",
            );
        } else {
            update_collector_status("proxies", CollectorStatus::Ok, count, "ok");
        }
        Ok(())
    }

    // ------------------------------------------------------------------------
    // 19. Certificates (`crypt32.dll` CertOpenStore + CertEnumCertificatesInStore)
    // ------------------------------------------------------------------------
    fn system_filetime_to_u64(ft: &windows_sys::Win32::Foundation::FILETIME) -> u64 {
        ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64)
    }

    pub fn populate_certificates(tx: &Transaction) -> Result<(), String> {
        use windows_sys::Win32::Security::Cryptography::{
            CertCloseStore, CertEnumCertificatesInStore, CertFreeCertificateContext,
            CertGetCertificateContextProperty, CertGetNameStringW, CertOpenStore,
            CERT_NAME_ISSUER_FLAG, CERT_NAME_SIMPLE_DISPLAY_TYPE, CERT_SHA1_HASH_PROP_ID,
            CERT_STORE_PROV_SYSTEM_W, CERT_STORE_READONLY_FLAG, CERT_SYSTEM_STORE_CURRENT_USER,
            CERT_SYSTEM_STORE_LOCAL_MACHINE,
        };

        let mut stmt = tx
            .prepare_cached(
                "INSERT INTO certificates (common_name, subject, issuer, not_valid_before, not_valid_after, sha1, store_location, store) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .map_err(|e| e.to_string())?;

        let stores = [
            ("LocalMachine", "ROOT", CERT_SYSTEM_STORE_LOCAL_MACHINE),
            ("LocalMachine", "MY", CERT_SYSTEM_STORE_LOCAL_MACHINE),
            ("CurrentUser", "ROOT", CERT_SYSTEM_STORE_CURRENT_USER),
            ("CurrentUser", "MY", CERT_SYSTEM_STORE_CURRENT_USER),
        ];

        let mut count = 0usize;
        let mut any_store_opened = false;

        for (loc_label, store_name, loc_flag) in stores {
            let store_w = to_wide(store_name);
            let h_store = unsafe {
                CertOpenStore(
                    CERT_STORE_PROV_SYSTEM_W,
                    0,
                    0,
                    loc_flag | CERT_STORE_READONLY_FLAG,
                    store_w.as_ptr().cast(),
                )
            };
            if h_store.is_null() {
                continue;
            }
            any_store_opened = true;
            let mut prev: *const windows_sys::Win32::Security::Cryptography::CERT_CONTEXT =
                std::ptr::null();
            loop {
                if count >= MAX_COLLECTOR_ROWS {
                    if !prev.is_null() {
                        unsafe {
                            CertFreeCertificateContext(prev);
                        }
                    }
                    break;
                }
                let ctx = unsafe { CertEnumCertificatesInStore(h_store, prev) };
                if ctx.is_null() {
                    break;
                }

                let mut subj_buf = [0u16; 256];
                let subj_len = unsafe {
                    CertGetNameStringW(
                        ctx,
                        CERT_NAME_SIMPLE_DISPLAY_TYPE,
                        0,
                        std::ptr::null_mut(),
                        subj_buf.as_mut_ptr(),
                        subj_buf.len() as u32,
                    )
                };
                let subject = if subj_len > 1 {
                    String::from_utf16_lossy(&subj_buf[..(subj_len as usize - 1)])
                } else {
                    String::new()
                };

                let mut iss_buf = [0u16; 256];
                let iss_len = unsafe {
                    CertGetNameStringW(
                        ctx,
                        CERT_NAME_SIMPLE_DISPLAY_TYPE,
                        CERT_NAME_ISSUER_FLAG,
                        std::ptr::null_mut(),
                        iss_buf.as_mut_ptr(),
                        iss_buf.len() as u32,
                    )
                };
                let issuer = if iss_len > 1 {
                    String::from_utf16_lossy(&iss_buf[..(iss_len as usize - 1)])
                } else {
                    String::new()
                };

                let mut sha1_buf = [0u8; 20];
                let mut sha1_len = sha1_buf.len() as u32;
                let sha1_hex = if unsafe {
                    CertGetCertificateContextProperty(
                        ctx,
                        CERT_SHA1_HASH_PROP_ID,
                        sha1_buf.as_mut_ptr().cast(),
                        &mut sha1_len,
                    )
                } != 0
                {
                    hex::encode(&sha1_buf[..(sha1_len as usize).min(20)])
                } else {
                    String::new()
                };

                let (nvb, nva) = unsafe {
                    if !(*ctx).pCertInfo.is_null() {
                        let info = &*(*ctx).pCertInfo;
                        (
                            filetime_to_iso8601(system_filetime_to_u64(&info.NotBefore)),
                            filetime_to_iso8601(system_filetime_to_u64(&info.NotAfter)),
                        )
                    } else {
                        (String::new(), String::new())
                    }
                };

                stmt.execute(rusqlite::params![
                    LogSanitizer::sanitize_text(&subject),
                    LogSanitizer::sanitize_text(&subject),
                    LogSanitizer::sanitize_text(&issuer),
                    nvb,
                    nva,
                    sha1_hex,
                    loc_label,
                    store_name,
                ])
                .map_err(|e| e.to_string())?;
                count += 1;
                prev = ctx;
            }
            unsafe {
                CertCloseStore(h_store, 0);
            }
        }

        if any_store_opened {
            update_collector_status("certificates", CollectorStatus::Ok, count, "ok");
        } else {
            update_collector_status(
                "certificates",
                CollectorStatus::Degraded,
                0,
                "CertOpenStore failed for all Windows certificate stores",
            );
        }
        Ok(())
    }

    // ------------------------------------------------------------------------
    // 20. TPM Info (`tbs.dll` Tbsi_GetDeviceInfo + TPM registry)
    // ------------------------------------------------------------------------
    pub fn populate_tpm_info(tx: &Transaction) -> Result<(), String> {
        use windows_sys::Win32::Foundation::FreeLibrary;
        use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
        use windows_sys::Win32::System::Registry::HKEY_LOCAL_MACHINE;

        #[repr(C)]
        struct TbsDeviceInfo {
            struct_version: u32,
            tpm_version: u32,
            tpm_interface_type: u32,
            tpm_imp_revision: u32,
        }

        type FnTbsiGetDeviceInfo = unsafe extern "system" fn(u32, *mut TbsDeviceInfo) -> u32;

        let mut stmt = tx
            .prepare_cached(
                "INSERT INTO tpm_info (spec_version, manufacturer_id, manufacturer_name, manufacturer_version, \
                 enabled, activated, owned, tpm_present, tpm_ready, device_id) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .map_err(|e| e.to_string())?;

        let dll_w = to_wide("tbs.dll");
        let h_mod = unsafe { LoadLibraryW(dll_w.as_ptr()) };
        if h_mod.is_null() {
            update_collector_status(
                "tpm_info",
                CollectorStatus::Degraded,
                0,
                "tbs.dll unavailable on host",
            );
            return Ok(());
        }

        let proc_addr = unsafe { GetProcAddress(h_mod, b"Tbsi_GetDeviceInfo\0".as_ptr()) };
        let Some(p_fn) = proc_addr else {
            unsafe {
                let _ = FreeLibrary(h_mod);
            }
            update_collector_status(
                "tpm_info",
                CollectorStatus::Degraded,
                0,
                "Tbsi_GetDeviceInfo export unavailable",
            );
            return Ok(());
        };

        #[repr(C)]
        struct TbsContextParams2 {
            version: u32,
            flags: u32,
        }
        type FnTbsiContextCreate =
            unsafe extern "system" fn(*const TbsContextParams2, *mut *mut c_void) -> u32;
        type FnTbsipContextClose = unsafe extern "system" fn(*mut c_void) -> u32;

        let get_dev_info: FnTbsiGetDeviceInfo = unsafe { std::mem::transmute(p_fn) };
        let mut info = TbsDeviceInfo {
            struct_version: 0,
            tpm_version: 0,
            tpm_interface_type: 0,
            tpm_imp_revision: 0,
        };
        let rc = unsafe { get_dev_info(std::mem::size_of::<TbsDeviceInfo>() as u32, &mut info) };

        let mut activated_str = "unknown";
        if rc == 0 {
            if let (Some(p_ctx_create), Some(p_ctx_close)) = (
                unsafe { GetProcAddress(h_mod, b"Tbsi_Context_Create\0".as_ptr()) },
                unsafe { GetProcAddress(h_mod, b"Tbsip_Context_Close\0".as_ptr()) },
            ) {
                let ctx_create: FnTbsiContextCreate = unsafe { std::mem::transmute(p_ctx_create) };
                let ctx_close: FnTbsipContextClose = unsafe { std::mem::transmute(p_ctx_close) };
                let params = TbsContextParams2 {
                    version: 2,
                    flags: 0x06, // TBS_CONTEXT_CREATE_INCLUDE_TPM_12 | TBS_CONTEXT_CREATE_INCLUDE_TPM_20
                };
                let mut h_ctx: *mut c_void = std::ptr::null_mut();
                let ctx_rc = unsafe { ctx_create(&params, &mut h_ctx) };
                if ctx_rc == 0 {
                    activated_str = "true";
                    if !h_ctx.is_null() {
                        unsafe {
                            let _ = ctx_close(h_ctx);
                        }
                    }
                } else if ctx_rc == 0x8028_400F || ctx_rc == 0x8028_4001 {
                    activated_str = "false";
                }
            }
        }
        unsafe {
            let _ = FreeLibrary(h_mod);
        }

        if rc != 0 {
            update_collector_status(
                "tpm_info",
                CollectorStatus::Degraded,
                0,
                format!(
                    "Tbsi_GetDeviceInfo returned 0x{:08X} (TPM absent or inaccessible)",
                    rc
                ),
            );
            return Ok(());
        }

        let spec_ver = match info.tpm_version {
            1 => "1.2",
            2 => "2.0",
            _ => "unknown",
        };
        let tpm_svc_start = reg_read_dword(
            HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Services\TPM",
            "Start",
        )
        .ok();
        let enabled_str = match tpm_svc_start {
            Some(4) => "false",
            Some(_) => "true",
            None => "unknown",
        };
        let owned_str = reg_read_dword(
            HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Services\TPM\WMI\Admin",
            "StorageOwnerAuth",
        )
        .map(|_| "true")
        .unwrap_or("unknown");

        stmt.execute(rusqlite::params![
            spec_ver,
            format!("0x{:x}", info.tpm_interface_type),
            "TPM",
            format!("rev-{}", info.tpm_imp_revision),
            enabled_str,
            activated_str,
            owned_str,
            1i64,
            if activated_str == "true" { 1i64 } else { 0i64 },
            format!("TPM\\VER_{}\\{}", spec_ver, info.tpm_interface_type),
        ])
        .map_err(|e| e.to_string())?;

        update_collector_status("tpm_info", CollectorStatus::Ok, 1, "ok");
        Ok(())
    }

    // ------------------------------------------------------------------------
    // 21. Shimcache (`AppCompatCache` `10ts` binary parser, Unprivileged on deny)
    // ------------------------------------------------------------------------
    pub fn populate_shimcache(tx: &Transaction) -> Result<(), String> {
        use windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED;
        use windows_sys::Win32::System::Registry::HKEY_LOCAL_MACHINE;

        let mut stmt = tx
            .prepare_cached(
                "INSERT INTO shimcache (path, size, exec_flag, last_modified) VALUES (?, ?, ?, ?)",
            )
            .map_err(|e| e.to_string())?;

        let subkey = r"SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache";
        match reg_read_binary(
            HKEY_LOCAL_MACHINE,
            subkey,
            "AppCompatCache",
            4 * 1024 * 1024,
        ) {
            Ok(bytes) => {
                let entries = parse_shimcache_10ts(&bytes, MAX_COLLECTOR_ROWS);
                let count = entries.len();
                for e in entries {
                    stmt.execute(rusqlite::params![
                        e.path,
                        e.size,
                        e.exec_flag,
                        e.last_modified,
                    ])
                    .map_err(|err| err.to_string())?;
                }
                update_collector_status("shimcache", CollectorStatus::Ok, count, "ok");
            }
            Err(err) => {
                let status = if err == ERROR_ACCESS_DENIED {
                    CollectorStatus::Unprivileged
                } else {
                    CollectorStatus::Degraded
                };
                update_collector_status(
                    "shimcache",
                    status,
                    0,
                    format!("AppCompatCache read failed with error {}", err),
                );
            }
        }
        Ok(())
    }
}

#[cfg(windows)]
pub use win_impl::*;

// ============================================================================
// Non-Windows Honest UnsupportedOs Stubs (`#[cfg(not(windows))]`)
// ============================================================================

#[cfg(not(windows))]
mod non_win_impl {
    use super::*;
    use crate::security::siquery::event_rings::LINEAGE_OPEN_FILES_HOOK;

    pub fn collect_live_dns_cache_entries() -> (Vec<LiveDnsCacheEntry>, CollectorStatus, String) {
        (
            Vec::new(),
            CollectorStatus::UnsupportedOs,
            "Native Windows dnsapi.dll collector unavailable on non-Windows OS".to_string(),
        )
    }

    pub fn collect_live_windows_drivers() -> (Vec<LiveDriverEntry>, CollectorStatus, String) {
        (
            Vec::new(),
            CollectorStatus::UnsupportedOs,
            "Native Windows driver collector unavailable on non-Windows OS".to_string(),
        )
    }

    pub fn populate_dns_cache(_tx: &Transaction) -> Result<(), String> {
        update_collector_status(
            "dns_cache",
            CollectorStatus::UnsupportedOs,
            0,
            "Windows-only collector",
        );
        Ok(())
    }

    pub fn populate_os_version(tx: &Transaction) -> Result<(), String> {
        let mut stmt = tx
            .prepare_cached(
                "INSERT INTO os_version (name, version, major, minor, build, platform, codename, arch) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .map_err(|e| e.to_string())?;
        let name = System::name().unwrap_or_else(|| std::env::consts::OS.to_string());
        let ver = System::os_version().unwrap_or_default();
        let arch = System::cpu_arch().unwrap_or_else(|| std::env::consts::ARCH.to_string());
        stmt.execute(rusqlite::params![
            name,
            ver,
            0i64,
            0i64,
            "",
            std::env::consts::OS,
            "",
            arch,
        ])
        .map_err(|e| e.to_string())?;
        update_collector_status("os_version", CollectorStatus::Ok, 1, "ok");
        Ok(())
    }

    pub fn populate_network(tx: &Transaction) -> Result<(), String> {
        update_collector_status(
            "network_interfaces",
            CollectorStatus::UnsupportedOs,
            0,
            "Windows-only collector",
        );
        update_collector_status(
            "interface_address",
            CollectorStatus::UnsupportedOs,
            0,
            "Windows-only collector",
        );

        #[cfg(target_os = "linux")]
        {
            let mut stmt_det = tx
                .prepare_cached(
                    "INSERT INTO interface_details (interface, mac, type, mtu, metric, \
                     ipackets, opackets, ibytes, obytes, ierrors, oerrors) \
                     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                )
                .map_err(|e| e.to_string())?;
            let mut route_metrics: std::collections::HashMap<String, i64> =
                std::collections::HashMap::new();
            if let Ok(routes) = std::fs::read_to_string("/proc/net/route") {
                for line in routes.lines().skip(1) {
                    let cols: Vec<&str> = line.split_whitespace().collect();
                    if cols.len() >= 7 {
                        if let Ok(m) = cols[6].parse::<i64>() {
                            route_metrics
                                .entry(cols[0].to_string())
                                .and_modify(|cur| {
                                    if m < *cur {
                                        *cur = m;
                                    }
                                })
                                .or_insert(m);
                        }
                    }
                }
            }
            let nets = sysinfo::Networks::new_with_refreshed_list();
            let mut count = 0usize;
            for (name, net) in &nets {
                let sys_net = std::path::Path::new("/sys/class/net").join(name);
                let if_type = std::fs::read_to_string(sys_net.join("type"))
                    .ok()
                    .and_then(|s| s.trim().parse::<i64>().ok())
                    .unwrap_or(0);
                let mtu = std::fs::read_to_string(sys_net.join("mtu"))
                    .ok()
                    .and_then(|s| s.trim().parse::<i64>().ok())
                    .unwrap_or(0);
                let metric = route_metrics.get(name).copied().unwrap_or(0);
                stmt_det
                    .execute(rusqlite::params![
                        name,
                        net.mac_address().to_string(),
                        if_type,
                        mtu,
                        metric,
                        net.total_packets_received() as i64,
                        net.total_packets_transmitted() as i64,
                        net.total_received() as i64,
                        net.total_transmitted() as i64,
                        net.total_errors_on_received() as i64,
                        net.total_errors_on_transmitted() as i64,
                    ])
                    .map_err(|e| e.to_string())?;
                count += 1;
            }
            update_collector_status("interface_details", CollectorStatus::Ok, count, "ok");
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = tx;
            update_collector_status(
                "interface_details",
                CollectorStatus::UnsupportedOs,
                0,
                "Windows/Linux sysfs interface_details collector unavailable on this OS",
            );
        }
        Ok(())
    }

    pub fn populate_user_accounts(_tx: &Transaction) -> Result<(), String> {
        update_collector_status(
            "user_accounts",
            CollectorStatus::UnsupportedOs,
            0,
            "Windows-only collector",
        );
        update_collector_status(
            "users",
            CollectorStatus::UnsupportedOs,
            0,
            "Windows-only collector",
        );
        Ok(())
    }

    pub fn populate_logged_in_users(_tx: &Transaction) -> Result<(), String> {
        update_collector_status(
            "logged_in_users",
            CollectorStatus::UnsupportedOs,
            0,
            "Windows-only collector",
        );
        update_collector_status(
            "logon_sessions",
            CollectorStatus::UnsupportedOs,
            0,
            "Windows-only collector",
        );
        Ok(())
    }

    pub fn populate_open_files(tx: &Transaction) -> Result<(), String> {
        let mut stmt = tx
            .prepare_cached("INSERT INTO open_files (pid, fd, path) VALUES (?, ?, ?)")
            .map_err(|e| e.to_string())?;
        let mut count = 0usize;
        let hook_rows = {
            let guard = LINEAGE_OPEN_FILES_HOOK.read();
            guard.as_ref().map(|hook| hook()).unwrap_or_default()
        };
        for (pid, fd, path) in hook_rows {
            let _ = stmt.execute(rusqlite::params![pid, fd, path]);
            count += 1;
        }
        if let Ok(cwd) = std::env::current_dir() {
            let _ = stmt.execute(rusqlite::params![
                std::process::id() as i64,
                0i64,
                cwd.to_string_lossy().to_string(),
            ]);
            count += 1;
        }
        update_collector_status("open_files", CollectorStatus::Ok, count, "ok");
        update_collector_status("process_open_files", CollectorStatus::Ok, count, "ok");
        Ok(())
    }

    pub fn populate_pipes(_tx: &Transaction, _sys: &System) -> Result<(), String> {
        update_collector_status(
            "pipes",
            CollectorStatus::UnsupportedOs,
            0,
            "Windows-only collector",
        );
        Ok(())
    }

    pub fn populate_process_memory_map(_tx: &Transaction, _sys: &System) -> Result<(), String> {
        update_collector_status(
            "process_memory_map",
            CollectorStatus::UnsupportedOs,
            0,
            "Windows-only collector",
        );
        Ok(())
    }

    pub fn populate_routes(_tx: &Transaction) -> Result<(), String> {
        update_collector_status(
            "routes",
            CollectorStatus::UnsupportedOs,
            0,
            "Windows-only collector",
        );
        Ok(())
    }

    pub fn populate_arp_cache(_tx: &Transaction) -> Result<(), String> {
        update_collector_status(
            "arp_cache",
            CollectorStatus::UnsupportedOs,
            0,
            "Windows-only collector",
        );
        Ok(())
    }

    pub fn populate_services(_tx: &Transaction) -> Result<(), String> {
        update_collector_status(
            "services",
            CollectorStatus::UnsupportedOs,
            0,
            "Windows-only collector",
        );
        update_collector_status(
            "wmi_services",
            CollectorStatus::UnsupportedOs,
            0,
            "Windows-only collector",
        );
        Ok(())
    }

    pub fn populate_drivers(_tx: &Transaction) -> Result<(), String> {
        update_collector_status(
            "drivers",
            CollectorStatus::UnsupportedOs,
            0,
            "Windows-only collector",
        );
        Ok(())
    }

    pub fn populate_authenticodes(_tx: &Transaction) -> Result<(), String> {
        update_collector_status(
            "authenticodes",
            CollectorStatus::UnsupportedOs,
            0,
            "Windows-only collector",
        );
        Ok(())
    }

    pub fn populate_autoruns(_tx: &Transaction) -> Result<(), String> {
        update_collector_status(
            "autoruns",
            CollectorStatus::UnsupportedOs,
            0,
            "Windows-only collector",
        );
        Ok(())
    }

    pub fn populate_scheduled_tasks(_tx: &Transaction) -> Result<(), String> {
        update_collector_status(
            "scheduled_tasks",
            CollectorStatus::UnsupportedOs,
            0,
            "Windows-only collector",
        );
        Ok(())
    }

    pub fn populate_firewall_rules(_tx: &Transaction) -> Result<(), String> {
        update_collector_status(
            "firewall_rules",
            CollectorStatus::UnsupportedOs,
            0,
            "Windows-only collector",
        );
        Ok(())
    }

    pub fn populate_defender_status(_tx: &Transaction) -> Result<(), String> {
        update_collector_status(
            "defender_status",
            CollectorStatus::UnsupportedOs,
            0,
            "Windows-only collector",
        );
        Ok(())
    }

    pub fn populate_proxies(_tx: &Transaction) -> Result<(), String> {
        update_collector_status(
            "proxies",
            CollectorStatus::UnsupportedOs,
            0,
            "Windows-only collector",
        );
        Ok(())
    }

    pub fn populate_certificates(_tx: &Transaction) -> Result<(), String> {
        update_collector_status(
            "certificates",
            CollectorStatus::UnsupportedOs,
            0,
            "Windows-only collector",
        );
        Ok(())
    }

    pub fn populate_tpm_info(_tx: &Transaction) -> Result<(), String> {
        update_collector_status(
            "tpm_info",
            CollectorStatus::UnsupportedOs,
            0,
            "Windows-only collector",
        );
        Ok(())
    }

    pub fn populate_shimcache(_tx: &Transaction) -> Result<(), String> {
        update_collector_status(
            "shimcache",
            CollectorStatus::UnsupportedOs,
            0,
            "Windows-only collector",
        );
        Ok(())
    }
}

#[cfg(not(windows))]
pub use non_win_impl::*;
