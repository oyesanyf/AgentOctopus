//! Siquery Relational SQL Host Discovery & Active EDR Audit Engine.
//!
//! Provides an in-process, zero-external-CLI, pure-Rust native relational SQL host discovery
//! and active EDR audit engine for AgentOctopus.
//! Features quadruple read-only enforcement (comment-stripped string prefix & PRAGMA filter,
//! SQLite authorizer callback, `PRAGMA query_only = ON;`, and VDBE `stmt.readonly()`),
//! 15-second query execution timeout, and 54 OS & telemetry relational tables.

pub mod collectors_common;
pub mod collectors_windows;
pub mod event_rings;

use std::collections::{BTreeMap, HashSet};
use std::sync::LazyLock;
use std::time::Instant;

use chrono::Utc;
use parking_lot::RwLock;
use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
use rusqlite::types::ValueRef;
use rusqlite::{Connection, Transaction};
use serde::{Deserialize, Serialize};
use sysinfo::{CpuRefreshKind, ProcessRefreshKind, RefreshKind, System};

pub use collectors_windows::{
    collect_live_dns_cache_entries, collect_live_windows_drivers, LiveDnsCacheEntry,
    LiveDriverEntry, MAX_DNS_CACHE_NODES, MAX_OPEN_FILE_HANDLES,
};
pub use event_rings::{
    compute_domain_entropy, compute_stable_osquery_id, is_dga_domain, is_domain_non_allowlisted,
    record_guard_etw_event, record_live_dns_event, record_live_edr_threat, record_live_file_event,
    record_live_process_event, record_live_socket_event, register_lineage_file_events_hook,
    register_lineage_open_files_hook, snapshot_collector_statuses, snapshot_live_dns_events,
    snapshot_live_edr_threats, snapshot_live_file_events, snapshot_live_process_events,
    snapshot_live_socket_events, update_collector_status, wire_default_lineage_hooks,
    CollectorStatus, CollectorStatusRecord, DnsEventRecord, EdrThreatRecord, FileEventRecord,
    LineageFileEventsHook, LineageOpenFilesHook, ProcessEventRecord, SocketEventRecord,
    LINEAGE_FILE_EVENTS_HOOK, LINEAGE_OPEN_FILES_HOOK, LIVE_DNS_EVENTS, LIVE_EDR_THREATS,
    LIVE_FILE_EVENTS, LIVE_PROCESS_EVENTS, LIVE_SOCKET_EVENTS, MAX_LIVE_DNS_EVENTS,
    MAX_LIVE_EDR_THREATS, MAX_LIVE_FILE_EVENTS, MAX_LIVE_PROCESS_EVENTS, MAX_LIVE_SOCKET_EVENTS,
    SIQUERY_COLLECTOR_STATUS,
};

// ============================================================================
// Types and Globals
// ============================================================================

/// A single row returned by `SiqueryEngine`, wrapping JSON key-value pairs with
/// flexible string/integer accessors.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SiqueryRow {
    pub columns: serde_json::Map<String, serde_json::Value>,
}

impl SiqueryRow {
    pub fn new(columns: serde_json::Map<String, serde_json::Value>) -> Self {
        Self { columns }
    }

    pub fn get(&self, key: &str) -> Option<&serde_json::Value> {
        self.columns.get(key)
    }

    pub fn get_string(&self, key: &str) -> Option<String> {
        self.columns.get(key).and_then(|v| match v {
            serde_json::Value::String(s) => Some(s.clone()),
            serde_json::Value::Number(n) => Some(n.to_string()),
            _ => None,
        })
    }

    pub fn get_i64(&self, key: &str) -> Option<i64> {
        self.columns.get(key).and_then(|v| match v {
            serde_json::Value::Number(n) => n.as_i64(),
            serde_json::Value::String(s) => s.parse::<i64>().ok(),
            _ => None,
        })
    }

    pub fn into_value(self) -> serde_json::Value {
        serde_json::Value::Object(self.columns)
    }
}

/// Query result paired with per-collector health & degraded status metadata.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SiqueryQueryResult {
    pub rows: Vec<serde_json::Value>,
    pub collector_statuses: Vec<CollectorStatusRecord>,
    pub degraded_collectors: Vec<String>,
    pub any_degraded: bool,
}

/// Cached latest telemetry snapshot from `run_siquery_edr_audit_sweep`.
pub static SIQUERY_LAST_TELEMETRY: LazyLock<RwLock<Option<serde_json::Value>>> =
    LazyLock::new(|| RwLock::new(None));

/// Returns the most recent EDR audit sweep telemetry snapshot, or executes a sweep if none has run yet.
pub fn get_last_siquery_telemetry() -> serde_json::Value {
    if let Some(ref val) = *SIQUERY_LAST_TELEMETRY.read() {
        return val.clone();
    }
    SiqueryEngine::new().run_siquery_edr_audit_sweep()
}

/// Output formatting options for `SiqueryEngine`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SiqueryOutputFormat {
    Json,
    Pretty,
    Csv,
}

// ============================================================================
// SQL Comment Stripping & Guard Helpers
// ============================================================================

fn strip_leading_sql_comments(mut sql: &str) -> Result<&str, String> {
    loop {
        sql = sql.trim_start();
        if sql.starts_with("--") {
            match sql.find('\n') {
                Some(nl) => sql = &sql[nl + 1..],
                None => return Ok(""),
            }
        } else if sql.starts_with("/*") {
            match sql[2..].find("*/") {
                Some(end) => sql = &sql[2 + end + 2..],
                None => {
                    return Err(
                        "Mutating SQL statements are forbidden (unterminated block comment)"
                            .to_string(),
                    )
                }
            }
        } else {
            break;
        }
    }
    Ok(sql)
}

fn strip_all_sql_comments(sql: &str) -> String {
    let bytes = sql.as_bytes();
    let mut out = String::with_capacity(sql.len());
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    while i < bytes.len() {
        if !in_single
            && !in_double
            && i + 1 < bytes.len()
            && bytes[i] == b'-'
            && bytes[i + 1] == b'-'
        {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            out.push(' ');
            continue;
        }
        if !in_single
            && !in_double
            && i + 1 < bytes.len()
            && bytes[i] == b'/'
            && bytes[i + 1] == b'*'
        {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            out.push(' ');
            continue;
        }
        let ch = sql[i..].chars().next().unwrap_or('\0');
        if ch == '\'' && !in_double {
            in_single = !in_single;
        } else if ch == '"' && !in_single {
            in_double = !in_double;
        }
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn validate_read_only_sql_prefix(sql: &str) -> Result<String, String> {
    let stripped_lead = strip_leading_sql_comments(sql)?;
    if stripped_lead.is_empty() {
        return Err("Empty SQL query".to_string());
    }
    let normalized = strip_all_sql_comments(stripped_lead);
    let lower = normalized.trim().to_ascii_lowercase();

    let forbidden_prefixes = [
        "insert ",
        "insert\t",
        "insert\n",
        "update ",
        "update\t",
        "update\n",
        "delete ",
        "delete\t",
        "delete\n",
        "drop ",
        "drop\t",
        "drop\n",
        "alter ",
        "alter\t",
        "alter\n",
        "create ",
        "create\t",
        "create\n",
        "replace ",
        "replace\t",
        "replace\n",
        "truncate ",
        "truncate\t",
        "truncate\n",
        "attach ",
        "attach\t",
        "attach\n",
        "detach ",
        "detach\t",
        "detach\n",
        "vacuum",
        "reindex",
    ];
    if forbidden_prefixes.iter().any(|p| lower.starts_with(p)) {
        return Err("Mutating SQL statements are forbidden (read-only query engine)".to_string());
    }

    if lower.starts_with("pragma") {
        let after = lower["pragma".len()..].trim_start();
        let has_sep = lower["pragma".len()..]
            .chars()
            .next()
            .map(|c| c.is_whitespace())
            .unwrap_or(false);
        let body = after.trim_end_matches(';').trim();
        let is_safe_table_info = |prefix: &str| -> bool {
            if let Some(inner) = body.strip_prefix(prefix).and_then(|s| s.strip_suffix(')')) {
                let mut ident = inner.trim();
                if (ident.starts_with('\'') && ident.ends_with('\'') && ident.len() >= 2)
                    || (ident.starts_with('"') && ident.ends_with('"') && ident.len() >= 2)
                {
                    ident = &ident[1..ident.len() - 1];
                }
                !ident.is_empty()
                    && ident
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_')
            } else {
                false
            }
        };
        let is_allowed_meta_pragma = has_sep
            && !body.contains(';')
            && !body.contains('=')
            && (body == "pragma_list"
                || body == "database_list"
                || is_safe_table_info("table_info(")
                || is_safe_table_info("table_xinfo("));

        if !is_allowed_meta_pragma {
            let mutating_pragma = !has_sep
                || body.contains(';')
                || body.contains('=')
                || body.contains('(')
                || body.contains("writable_schema")
                || body.contains("query_only")
                || body.contains("journal_mode")
                || body.contains("locking_mode")
                || body.contains("synchronous")
                || body.contains("temp_store");
            if mutating_pragma {
                return Err(
                    "Mutating SQL statements are forbidden (mutating PRAGMA denied)".to_string(),
                );
            }
        }
    }

    Ok(lower)
}

// ============================================================================
// SiqueryEngine
// ============================================================================

/// 100% Native Rust In-Process Relational SQL Host Discovery & Active EDR Engine.
#[derive(Debug, Clone, Default)]
pub struct SiqueryEngine;

impl SiqueryEngine {
    pub fn new() -> Self {
        Self
    }

    /// Executes an SQL query and returns the formatted output string according to `format`.
    pub fn execute_query_formatted(
        &self,
        sql: &str,
        format: SiqueryOutputFormat,
    ) -> Result<String, String> {
        let rows = self.execute_query(sql)?;
        match format {
            SiqueryOutputFormat::Json => {
                serde_json::to_string_pretty(&rows).map_err(|e| e.to_string())
            }
            SiqueryOutputFormat::Csv => {
                if rows.is_empty() {
                    return Ok(String::new());
                }
                let mut out = String::new();
                let keys: Vec<String> =
                    if let Some(first) = rows.first().and_then(|r| r.as_object()) {
                        first.keys().cloned().collect()
                    } else {
                        Vec::new()
                    };
                out.push_str(&keys.join(","));
                out.push('\n');
                for r in &rows {
                    if let Some(obj) = r.as_object() {
                        let line: Vec<String> = keys
                            .iter()
                            .map(|k| match obj.get(k) {
                                Some(serde_json::Value::String(s)) => {
                                    format!("\"{}\"", s.replace('"', "\"\""))
                                }
                                Some(v) => v.to_string(),
                                None => String::new(),
                            })
                            .collect();
                        out.push_str(&line.join(","));
                        out.push('\n');
                    }
                }
                Ok(out)
            }
            SiqueryOutputFormat::Pretty => {
                if rows.is_empty() {
                    return Ok("0 rows returned.".to_string());
                }
                let keys: Vec<String> =
                    if let Some(first) = rows.first().and_then(|r| r.as_object()) {
                        first.keys().cloned().collect()
                    } else {
                        Vec::new()
                    };
                let mut col_widths: Vec<usize> = keys.iter().map(|k| k.len().max(8)).collect();
                for r in &rows {
                    if let Some(obj) = r.as_object() {
                        for (i, k) in keys.iter().enumerate() {
                            let len = obj.get(k).map(|v| v.to_string().len()).unwrap_or(0);
                            if len > col_widths[i] {
                                col_widths[i] = len.min(60);
                            }
                        }
                    }
                }
                let mut out = String::new();
                let header = keys
                    .iter()
                    .enumerate()
                    .map(|(i, k)| format!("{:width$}", k, width = col_widths[i]))
                    .collect::<Vec<_>>()
                    .join(" | ");
                let sep = col_widths
                    .iter()
                    .map(|w| "-".repeat(*w))
                    .collect::<Vec<_>>()
                    .join("-+-");
                out.push_str(&header);
                out.push('\n');
                out.push_str(&sep);
                out.push('\n');
                for r in &rows {
                    if let Some(obj) = r.as_object() {
                        let row_line = keys
                            .iter()
                            .enumerate()
                            .map(|(i, k)| {
                                let s = obj
                                    .get(k)
                                    .map(|v| match v {
                                        serde_json::Value::String(s) => s.clone(),
                                        other => other.to_string(),
                                    })
                                    .unwrap_or_default();
                                let s_trunc = if s.len() > col_widths[i] {
                                    let safe_end = col_widths[i].saturating_sub(3);
                                    let clipped: String = s.chars().take(safe_end).collect();
                                    format!("{}...", clipped)
                                } else {
                                    s
                                };
                                format!("{:width$}", s_trunc, width = col_widths[i])
                            })
                            .collect::<Vec<_>>()
                            .join(" | ");
                        out.push_str(&row_line);
                        out.push('\n');
                    }
                }
                out.push_str(&format!("({} rows)", rows.len()));
                Ok(out)
            }
        }
    }

    /// List all relational tables supported by the `siquery` engine (54 tables).
    pub fn list_tables() -> &'static [&'static str] {
        &[
            "agent_interceptions",
            "arp_cache",
            "artemis_forensic_timeline",
            "artemis_liveness_events",
            "artemis_mcp_connectors",
            "artemis_persistence_artifacts",
            "authenticodes",
            "autoruns",
            "certificates",
            "circumvention_events",
            "coding_tools",
            "collector_health",
            "cpu_info",
            "defender_status",
            "dlp_semantic_events",
            "dns_events",
            "drivers",
            "edr_threats",
            "etc_hosts",
            "exec_events",
            "file_events",
            "firewall_rules",
            "ide_extensions",
            "interface_address",
            "interface_details",
            "listening_ports",
            "live_file_events",
            "logged_in_users",
            "logical_drives",
            "logon_sessions",
            "network_interfaces",
            "open_files",
            "os_version",
            "pipes",
            "process_envs",
            "process_events",
            "process_memory_map",
            "process_open_files",
            "process_open_sockets",
            "processes",
            "proxies",
            "routes",
            "scheduled_tasks",
            "services",
            "shimcache",
            "socket_events",
            "suid_binaries",
            "system_info",
            "tcp_sockets",
            "tpm_info",
            "uptime",
            "user_accounts",
            "users",
            "wmi_services",
        ]
    }

    /// Executes a read-only SQL query and returns both rows and collector health metadata.
    pub fn execute_query_with_status(&self, sql: &str) -> Result<SiqueryQueryResult, String> {
        let lower = validate_read_only_sql_prefix(sql)?;
        let trimmed = sql.trim();

        let mut conn = Connection::open_in_memory()
            .map_err(|e| format!("Failed to open in-memory SQLite: {}", e))?;

        Self::create_schemas(&conn)?;

        let is_pragma = lower.starts_with("pragma");
        let is_metadata = lower.contains("sqlite_master") || lower.contains("sqlite_schema");

        let mut referenced_tables: Vec<&'static str> = Vec::new();
        if !is_pragma && !is_metadata {
            let mut sys = System::new_with_specifics(
                RefreshKind::new()
                    .with_processes(ProcessRefreshKind::everything())
                    .with_cpu(CpuRefreshKind::everything())
                    .with_memory(sysinfo::MemoryRefreshKind::everything()),
            );

            let tx = conn
                .transaction()
                .map_err(|e| format!("SQLite transaction error: {}", e))?;

            referenced_tables = Self::populate_tables(&tx, &mut sys, &lower)?;

            tx.commit()
                .map_err(|e| format!("SQLite commit error: {}", e))?;
        }

        // Guard 3: SQLite PRAGMA query_only = ON (set before locking down authorizer)
        conn.execute_batch("PRAGMA query_only = ON;")
            .map_err(|e| format!("Failed to set PRAGMA query_only: {}", e))?;

        // Guard 2: SQLite Authorizer Callback
        conn.authorizer(Some(|ctx: AuthContext<'_>| match ctx.action {
            AuthAction::Select
            | AuthAction::Read { .. }
            | AuthAction::Function { .. }
            | AuthAction::Recursive => Authorization::Allow,
            AuthAction::Pragma {
                pragma_name,
                pragma_value,
            } => {
                let p_low = pragma_name.to_ascii_lowercase();
                if p_low == "table_info" || p_low == "table_xinfo" {
                    Authorization::Allow
                } else if pragma_value.is_some()
                    || matches!(
                        p_low.as_str(),
                        "writable_schema"
                            | "query_only"
                            | "journal_mode"
                            | "locking_mode"
                            | "synchronous"
                            | "temp_store"
                    )
                {
                    Authorization::Deny
                } else {
                    Authorization::Allow
                }
            }
            _ => Authorization::Deny,
        }))
        .map_err(|e| format!("Failed to register SQLite read-only authorizer: {}", e))?;

        // Execution Timeout Guard: 15-second timeout via progress handler
        let query_start = Instant::now();
        conn.progress_handler(1000, Some(move || query_start.elapsed().as_secs() >= 15))
            .map_err(|e| format!("Failed to register SQLite progress timeout handler: {}", e))?;

        let mut stmt = conn
            .prepare(trimmed)
            .map_err(|e| format!("SQLite prepare error: {}", e))?;

        // Guard 4: VDBE Readonly Verification
        if !stmt.readonly() {
            return Err(
                "Mutating SQL statements are forbidden (read-only query engine)".to_string(),
            );
        }

        let col_count = stmt.column_count();
        let col_names: Vec<String> = stmt.column_names().map(|s| s.to_string()).collect();

        let mut rows_iter = stmt
            .query([])
            .map_err(|e| format!("SQLite query error: {}", e))?;
        let mut results = Vec::new();

        while let Some(row) = rows_iter
            .next()
            .map_err(|e| format!("SQLite row iteration error: {}", e))?
        {
            let mut map = serde_json::Map::with_capacity(col_count);
            for (i, name) in col_names.iter().enumerate() {
                let val_ref = row
                    .get_ref(i)
                    .map_err(|e| format!("SQLite column error: {}", e))?;
                let json_val = match val_ref {
                    ValueRef::Null => serde_json::Value::Null,
                    ValueRef::Integer(n) => serde_json::Value::Number(n.into()),
                    ValueRef::Real(f) => serde_json::Number::from_f64(f)
                        .map(serde_json::Value::Number)
                        .unwrap_or(serde_json::Value::Null),
                    ValueRef::Text(t) => {
                        serde_json::Value::String(String::from_utf8_lossy(t).to_string())
                    }
                    ValueRef::Blob(b) => serde_json::Value::String(hex::encode(b)),
                };
                map.insert(name.clone(), json_val);
            }
            results.push(serde_json::Value::Object(map));
        }

        let collector_statuses: Vec<CollectorStatusRecord> = {
            let guard = SIQUERY_COLLECTOR_STATUS.read();
            if referenced_tables.is_empty() {
                Vec::new()
            } else {
                referenced_tables
                    .iter()
                    .filter_map(|t| guard.get(*t).cloned())
                    .collect()
            }
        };
        let degraded_collectors: Vec<String> = collector_statuses
            .iter()
            .filter(|s| s.status.is_degraded_or_unprivileged())
            .map(|s| s.table_name.clone())
            .collect();
        let any_degraded = !degraded_collectors.is_empty();

        Ok(SiqueryQueryResult {
            rows: results,
            collector_statuses,
            degraded_collectors,
            any_degraded,
        })
    }

    /// Executes an arbitrary read-only SQL query (`SELECT ...`, `PRAGMA ...`) against
    /// the host system state, populating the required relational tables lazily in memory.
    pub fn execute_query(&self, sql: &str) -> Result<Vec<serde_json::Value>, String> {
        self.execute_query_with_status(sql).map(|res| res.rows)
    }

    /// Convenience wrapper returning strongly typed `SiqueryRow` records.
    pub fn execute_query_rows(&self, sql: &str) -> Result<Vec<SiqueryRow>, String> {
        let values = self.execute_query(sql)?;
        let mut rows = Vec::with_capacity(values.len());
        for val in values {
            if let serde_json::Value::Object(map) = val {
                rows.push(SiqueryRow::new(map));
            }
        }
        Ok(rows)
    }

    /// Executes a SQL query and returns results formatted as pretty JSON.
    pub fn execute_json(&self, sql: &str) -> Result<String, String> {
        let rows = self.execute_query(sql)?;
        serde_json::to_string_pretty(&rows).map_err(|e| e.to_string())
    }

    /// Executes a SQL query and returns results formatted as pipe-delimited CSV.
    pub fn execute_csv(&self, sql: &str) -> Result<String, String> {
        let rows = self.execute_query(sql)?;
        if rows.is_empty() {
            return Ok(String::new());
        }
        let first = &rows[0];
        let cols: Vec<String> = if let Some(map) = first.as_object() {
            map.keys().cloned().collect()
        } else {
            return Ok(String::new());
        };
        let mut output = String::new();
        output.push_str(&cols.join("|"));
        output.push('\n');

        for r in &rows {
            if let Some(map) = r.as_object() {
                let line: Vec<String> = cols
                    .iter()
                    .map(|col| match map.get(col) {
                        Some(serde_json::Value::Null) | None => String::new(),
                        Some(serde_json::Value::String(s)) => s.replace('|', " "),
                        Some(other) => other.to_string(),
                    })
                    .collect();
                output.push_str(&line.join("|"));
                output.push('\n');
            }
        }
        Ok(output)
    }

    /// Executes a SQL query and returns results formatted as an ASCII box table.
    pub fn execute_pretty(&self, sql: &str) -> Result<String, String> {
        let rows = self.execute_query(sql)?;
        if rows.is_empty() {
            return Ok("+----------------+\n| (Empty result) |\n+----------------+".to_string());
        }
        let first = &rows[0];
        let cols: Vec<String> = if let Some(map) = first.as_object() {
            map.keys().cloned().collect()
        } else {
            return Ok("+----------------+\n| (Empty result) |\n+----------------+".to_string());
        };

        let mut widths: Vec<usize> = cols.iter().map(|c| c.len()).collect();
        let mut string_rows: Vec<Vec<String>> = Vec::new();

        for r in &rows {
            let mut row_vals = Vec::new();
            if let Some(map) = r.as_object() {
                for (i, col) in cols.iter().enumerate() {
                    let s = match map.get(col) {
                        Some(serde_json::Value::Null) | None => String::new(),
                        Some(serde_json::Value::String(s)) => s.clone(),
                        Some(other) => other.to_string(),
                    };
                    if s.len() > widths[i] {
                        widths[i] = s.len().min(80);
                    }
                    row_vals.push(s);
                }
            }
            string_rows.push(row_vals);
        }

        let mut border = String::from("+");
        for w in &widths {
            border.push_str(&"-".repeat(*w + 2));
            border.push('+');
        }

        let mut out = String::new();
        out.push_str(&border);
        out.push('\n');

        out.push('|');
        for (i, c) in cols.iter().enumerate() {
            out.push_str(&format!(" {:<width$} |", c, width = widths[i]));
        }
        out.push('\n');
        out.push_str(&border);
        out.push('\n');

        for row in &string_rows {
            out.push('|');
            for (i, val) in row.iter().enumerate() {
                let display_val = if val.len() > widths[i] {
                    let safe_end = widths[i].saturating_sub(3);
                    let clipped: String = val.chars().take(safe_end).collect();
                    format!("{}...", clipped)
                } else {
                    val.clone()
                };
                out.push_str(&format!(" {:<width$} |", display_val, width = widths[i]));
            }
            out.push('\n');
        }

        out.push_str(&border);
        Ok(out)
    }

    /// Defines all 54 relational table & view schemas.
    fn create_schemas(conn: &Connection) -> Result<(), String> {
        const DDL: &str = r#"
        CREATE TABLE IF NOT EXISTS processes (
            pid INTEGER, name TEXT, path TEXT, cmdline TEXT, state TEXT, cwd TEXT, root TEXT,
            uid INTEGER, gid INTEGER, euid INTEGER, egid INTEGER, suid INTEGER, sgid INTEGER,
            on_disk INTEGER, wired_size INTEGER, resident_size INTEGER, total_size INTEGER,
            user_time INTEGER, system_time INTEGER, start_time INTEGER, parent INTEGER,
            pgroup INTEGER, threads INTEGER, nice INTEGER,
            ppid INTEGER, cpu_percent REAL, memory_rss_mb REAL
        );

        CREATE TABLE IF NOT EXISTS process_open_sockets (
            pid INTEGER, fd INTEGER, socket INTEGER, family INTEGER, protocol INTEGER,
            local_address TEXT, remote_address TEXT, local_port INTEGER, remote_port INTEGER,
            path TEXT, state TEXT
        );

        CREATE TABLE IF NOT EXISTS tcp_sockets (
            pid INTEGER, local_address TEXT, local_port INTEGER, remote_address TEXT, remote_port INTEGER, state TEXT
        );

        CREATE TABLE IF NOT EXISTS listening_ports (
            pid INTEGER, port INTEGER, protocol TEXT, family TEXT, address TEXT
        );

        CREATE TABLE IF NOT EXISTS network_interfaces (
            interface TEXT, address TEXT, mask TEXT, interface_type TEXT, friendly_name TEXT
        );

        CREATE TABLE IF NOT EXISTS interface_details (
            interface TEXT, mac TEXT, type INTEGER, mtu INTEGER, metric INTEGER,
            ipackets INTEGER, opackets INTEGER, ibytes INTEGER, obytes INTEGER,
            ierrors INTEGER, oerrors INTEGER
        );

        CREATE TABLE IF NOT EXISTS interface_address (
            interface TEXT, address TEXT, mask TEXT, interface_type TEXT, friendly_name TEXT
        );

        CREATE TABLE IF NOT EXISTS logged_in_users (
            type TEXT, user TEXT, tty TEXT, host TEXT, time INTEGER, pid INTEGER
        );

        CREATE TABLE IF NOT EXISTS logon_sessions (
            logon_id TEXT, user TEXT, logon_domain TEXT, authentication_package TEXT,
            logon_type TEXT, session_id INTEGER, logon_sid TEXT, logon_time INTEGER,
            logon_server TEXT, dns_domain_name TEXT, upn TEXT
        );

        CREATE TABLE IF NOT EXISTS suid_binaries (
            path TEXT, username TEXT, permissions TEXT, size INTEGER
        );

        CREATE TABLE IF NOT EXISTS coding_tools (
            category TEXT, tool_name TEXT, version TEXT, path TEXT,
            can_spawn_shell INTEGER, can_network_egress INTEGER, pore_radius REAL
        );

        CREATE TABLE IF NOT EXISTS ide_extensions (
            ide TEXT, name TEXT, identifier TEXT, publisher TEXT, version TEXT, ai_capable INTEGER, path TEXT
        );

        CREATE TABLE IF NOT EXISTS etc_hosts (
            address TEXT, hostnames TEXT
        );

        CREATE TABLE IF NOT EXISTS routes (
            destination TEXT, netmask TEXT, gateway TEXT, source TEXT, interface TEXT, metric INTEGER, type TEXT
        );

        CREATE TABLE IF NOT EXISTS arp_cache (
            address TEXT, mac TEXT, interface TEXT, permanent TEXT
        );

        CREATE TABLE IF NOT EXISTS services (
            accept_pause TEXT, accept_stop TEXT, caption TEXT, description TEXT,
            display_name TEXT, error_control TEXT, exit_code INTEGER, name TEXT,
            path_name TEXT, process_id INTEGER, service_type TEXT, started TEXT,
            start_mode TEXT, start_name TEXT, state TEXT, status TEXT
        );

        CREATE VIEW IF NOT EXISTS wmi_services AS SELECT * FROM services;

        CREATE TABLE IF NOT EXISTS scheduled_tasks (
            name TEXT, path TEXT, action TEXT, state TEXT, enabled TEXT, last_run_time TEXT, next_run_time TEXT
        );

        CREATE TABLE IF NOT EXISTS autoruns (
            name TEXT, path TEXT, args TEXT, source TEXT, location TEXT, status TEXT
        );

        CREATE TABLE IF NOT EXISTS drivers (
            name TEXT, display_name TEXT, path TEXT, state TEXT, start_mode TEXT, signed TEXT
        );

        CREATE TABLE IF NOT EXISTS authenticodes (
            path TEXT, original_program_name TEXT, serial_number TEXT, issuer_name TEXT, subject_name TEXT, result TEXT
        );

        CREATE TABLE IF NOT EXISTS system_info (
            computer_name TEXT, cpu_brand TEXT, cpu_logical_cores INTEGER, physical_memory INTEGER
        );

        CREATE TABLE IF NOT EXISTS cpu_info (
            device_id TEXT, model TEXT, manufacturer TEXT, number_of_cores INTEGER,
            logical_processors INTEGER, current_clock_speed INTEGER, max_clock_speed INTEGER
        );

        CREATE TABLE IF NOT EXISTS uptime (
            days INTEGER, hours INTEGER, minutes INTEGER, seconds INTEGER, total_seconds INTEGER
        );

        CREATE TABLE IF NOT EXISTS os_version (
            name TEXT, version TEXT, major INTEGER, minor INTEGER, build TEXT,
            platform TEXT, codename TEXT, arch TEXT
        );

        CREATE TABLE IF NOT EXISTS open_files (
            pid INTEGER, fd INTEGER, path TEXT
        );

        CREATE VIEW IF NOT EXISTS process_open_files AS SELECT * FROM open_files;

        CREATE TABLE IF NOT EXISTS file_events (
            osquery_id TEXT, target_path TEXT, action TEXT, pid BIGINT, process_name TEXT, sha256 TEXT, time BIGINT
        );

        CREATE TABLE IF NOT EXISTS pipes (
            pid INTEGER, name TEXT, instances INTEGER, max_instances INTEGER, flags TEXT
        );

        CREATE TABLE IF NOT EXISTS process_envs (
            pid INTEGER, key TEXT, value TEXT
        );

        CREATE TABLE IF NOT EXISTS process_memory_map (
            pid INTEGER, start TEXT, end TEXT, permissions TEXT, offset INTEGER,
            device TEXT, inode INTEGER, path TEXT, pseudo INTEGER
        );

        CREATE TABLE IF NOT EXISTS proxies (
            url TEXT, protocol TEXT, exceptions TEXT, enabled TEXT
        );

        CREATE TABLE IF NOT EXISTS dns_cache (
            name TEXT, type TEXT, data TEXT, ttl INTEGER, flags INTEGER
        );

        CREATE TABLE IF NOT EXISTS dns_events (
            osquery_id TEXT, event_id TEXT, domain TEXT, record_type TEXT, resolved_data TEXT, ttl INTEGER, flags INTEGER,
            action TEXT, shannon_entropy REAL, is_dga_suspect INTEGER, is_non_allowlisted INTEGER, timestamp_unix INTEGER
        );

        CREATE TABLE IF NOT EXISTS process_events (
            osquery_id TEXT, event_id TEXT, action TEXT, pid INTEGER, ppid INTEGER, name TEXT, path TEXT, cmdline TEXT,
            uid INTEGER, exit_code INTEGER, timestamp_ns INTEGER
        );

        CREATE TABLE IF NOT EXISTS socket_events (
            osquery_id TEXT, event_id TEXT, action TEXT, pid INTEGER, process_name TEXT, image_path TEXT,
            local_port INTEGER, remote_address TEXT, remote_port INTEGER, direction TEXT, state TEXT,
            alert_reason TEXT, timestamp_unix INTEGER
        );

        CREATE TABLE IF NOT EXISTS collector_health (
            table_name TEXT, status TEXT, row_count INTEGER, reason TEXT, last_collected_unix INTEGER
        );

        CREATE TABLE IF NOT EXISTS firewall_rules (
            name TEXT, app_name TEXT, action TEXT, direction TEXT, protocol TEXT,
            local_ports TEXT, remote_ports TEXT, remote_addresses TEXT, enabled TEXT, profile TEXT
        );

        CREATE TABLE IF NOT EXISTS defender_status (
            antivirus_enabled TEXT, realtime_protection_enabled TEXT, antispyware_enabled TEXT,
            behavior_monitor_enabled TEXT, ioav_protection_enabled TEXT, nis_enabled TEXT, tamper_protection_enabled TEXT
        );

        CREATE TABLE IF NOT EXISTS shimcache (
            path TEXT, size INTEGER, exec_flag INTEGER, last_modified TEXT
        );

        CREATE TABLE IF NOT EXISTS certificates (
            common_name TEXT, subject TEXT, issuer TEXT, not_valid_before TEXT, not_valid_after TEXT,
            sha1 TEXT, store_location TEXT, store TEXT
        );

        CREATE TABLE IF NOT EXISTS user_accounts (
            uid INTEGER, gid INTEGER, username TEXT, description TEXT, directory TEXT, shell TEXT, is_admin INTEGER
        );

        CREATE VIEW IF NOT EXISTS users AS SELECT * FROM user_accounts;

        CREATE TABLE IF NOT EXISTS logical_drives (
            device_id TEXT, type TEXT, free_space INTEGER, size INTEGER, file_system TEXT
        );

        CREATE TABLE IF NOT EXISTS tpm_info (
            spec_version TEXT, manufacturer_id TEXT, manufacturer_name TEXT, manufacturer_version TEXT,
            enabled TEXT, activated TEXT, owned TEXT, tpm_present INTEGER, tpm_ready INTEGER, device_id TEXT
        );

        CREATE TABLE IF NOT EXISTS agent_interceptions (
            osquery_id TEXT, event_id TEXT, timestamp_utc TEXT, agent_kind TEXT, tool_name TEXT, command_line TEXT, verdict TEXT, rationale TEXT, pid INTEGER, denied_by_layer TEXT, file_path TEXT, session_id TEXT
        );

        CREATE TABLE IF NOT EXISTS exec_events (
            osquery_id TEXT, event_id TEXT, timestamp_ns INTEGER, pid INTEGER, ppid INTEGER, image_path TEXT, cmdline TEXT, uid INTEGER, euid INTEGER, exit_code INTEGER
        );

        CREATE TABLE IF NOT EXISTS circumvention_events (
            osquery_id TEXT, signal_id TEXT, session_id TEXT, pid INTEGER, parent_pid INTEGER, command_line TEXT, executable TEXT,
            privilege_class TEXT, exit_code INTEGER, is_permission_denied INTEGER, pattern_kind TEXT, timestamp_utc TEXT
        );

        CREATE TABLE IF NOT EXISTS dlp_semantic_events (
            osquery_id TEXT, event_id TEXT, timestamp_utc TEXT, kind TEXT, classification TEXT, policy TEXT, snippet TEXT, confidence REAL, source_label TEXT
        );

        CREATE VIEW IF NOT EXISTS live_file_events AS SELECT * FROM file_events;

        CREATE TABLE IF NOT EXISTS edr_threats (
            osquery_id TEXT, threat_id TEXT, timestamp TEXT, name TEXT, severity TEXT, process_name TEXT, pid INTEGER, action TEXT, hash TEXT
        );

        CREATE TABLE IF NOT EXISTS artemis_forensic_timeline (
            osquery_id TEXT, timestamp_utc TEXT, timestamp_unix INTEGER, artifact TEXT, direction TEXT, severity TEXT,
            principal TEXT, path_or_uri TEXT, summary TEXT, sha256 TEXT, indicators TEXT, raw_source TEXT
        );

        CREATE TABLE IF NOT EXISTS artemis_persistence_artifacts (
            osquery_id TEXT, os_family TEXT, category TEXT, name TEXT, command_or_path TEXT, suspicious INTEGER, reason TEXT, sha256 TEXT
        );

        CREATE TABLE IF NOT EXISTS artemis_liveness_events (
            osquery_id TEXT, epoch INTEGER, state TEXT, idle_secs INTEGER, event_horizon_reason TEXT, timestamp_utc TEXT, timestamp_unix INTEGER
        );

        CREATE TABLE IF NOT EXISTS artemis_mcp_connectors (
            osquery_id TEXT, config_source TEXT, server_name TEXT, command_or_url TEXT, write_capable INTEGER, has_inline_secret INTEGER, risk_notes TEXT
        );
        "#;

        conn.execute_batch(DDL)
            .map_err(|e| format!("Failed to create Siquery schemas: {}", e))
    }

    /// Extracts referenced SQL table identifiers strictly from `FROM` and `JOIN` clauses,
    /// ignoring comments and single-quoted string literals (`'...'`) so `WHERE` filters
    /// like `WHERE cmdline LIKE '%services%'` never trigger unrelated OS collectors.
    fn extract_sql_table_tokens(lower_sql: &str) -> std::collections::BTreeSet<String> {
        #[derive(Debug, Clone, PartialEq, Eq)]
        enum Tok {
            Word(String),
            Comma,
            Dot,
            LParen,
            RParen,
            Semi,
            Other,
        }

        let bytes = lower_sql.as_bytes();
        let mut tokens = Vec::new();
        let mut i = 0usize;
        while i < bytes.len() {
            let b = bytes[i];
            if b.is_ascii_whitespace() {
                i += 1;
                continue;
            }
            // Line comment `-- ...`
            if b == b'-' && bytes.get(i + 1) == Some(&b'-') {
                i += 2;
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            // Block comment `/* ... */`
            if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
                i += 2;
                while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                    i += 1;
                }
                i = (i + 2).min(bytes.len());
                continue;
            }
            // Single-quoted string literal `'...'` (skip completely)
            if b == b'\'' {
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == b'\'' {
                        if bytes.get(i + 1) == Some(&b'\'') {
                            i += 2;
                            continue;
                        }
                        i += 1;
                        break;
                    }
                    i += 1;
                }
                tokens.push(Tok::Other);
                continue;
            }
            // Double-quoted or backticked identifier
            if b == b'"' || b == b'`' {
                let quote = b;
                i += 1;
                let start = i;
                while i < bytes.len() && bytes[i] != quote {
                    i += 1;
                }
                let word = String::from_utf8_lossy(&bytes[start..i]).to_string();
                if i < bytes.len() {
                    i += 1;
                }
                if !word.is_empty() {
                    tokens.push(Tok::Word(word));
                }
                continue;
            }
            match b {
                b',' => {
                    tokens.push(Tok::Comma);
                    i += 1;
                }
                b'.' => {
                    tokens.push(Tok::Dot);
                    i += 1;
                }
                b'(' => {
                    tokens.push(Tok::LParen);
                    i += 1;
                }
                b')' => {
                    tokens.push(Tok::RParen);
                    i += 1;
                }
                b';' => {
                    tokens.push(Tok::Semi);
                    i += 1;
                }
                c if c.is_ascii_alphanumeric() || c == b'_' => {
                    let start = i;
                    while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_')
                    {
                        i += 1;
                    }
                    let word = String::from_utf8_lossy(&bytes[start..i]).to_string();
                    tokens.push(Tok::Word(word));
                }
                _ => {
                    tokens.push(Tok::Other);
                    i += 1;
                }
            }
        }

        let is_clause_kw = |w: &str| -> bool {
            matches!(
                w,
                "where"
                    | "join"
                    | "inner"
                    | "left"
                    | "right"
                    | "full"
                    | "cross"
                    | "natural"
                    | "outer"
                    | "on"
                    | "using"
                    | "group"
                    | "having"
                    | "order"
                    | "limit"
                    | "offset"
                    | "union"
                    | "except"
                    | "intersect"
                    | "window"
                    | "values"
                    | "set"
            )
        };

        let mut tables = std::collections::BTreeSet::new();
        let mut idx = 0usize;
        while idx < tokens.len() {
            let is_from_or_join = matches!(
                tokens.get(idx),
                Some(Tok::Word(w)) if w == "from" || w == "join"
            );
            if !is_from_or_join {
                idx += 1;
                continue;
            }
            let was_from = matches!(tokens.get(idx), Some(Tok::Word(w)) if w == "from");
            idx += 1;

            while let Some(Tok::Word(w)) = tokens.get(idx) {
                let mut tbl = w.clone();
                idx += 1;
                if matches!(tokens.get(idx), Some(Tok::Dot)) {
                    if let Some(Tok::Word(rhs)) = tokens.get(idx + 1) {
                        tbl = rhs.clone();
                        idx += 2;
                    }
                }
                tables.insert(tbl);

                // Skip optional `AS alias` or bare `alias`
                if matches!(tokens.get(idx), Some(Tok::Word(k)) if k == "as") {
                    idx += 1;
                    if matches!(tokens.get(idx), Some(Tok::Word(_))) {
                        idx += 1;
                    }
                } else if matches!(tokens.get(idx), Some(Tok::Word(k)) if !is_clause_kw(k)) {
                    idx += 1;
                }

                if was_from && matches!(tokens.get(idx), Some(Tok::Comma)) {
                    idx += 1;
                    continue;
                }
                break;
            }
        }
        tables
    }

    /// Populates only tables referenced by `FROM`/`JOIN` in `lower`, running `collector_health` last.
    fn populate_tables(
        tx: &Transaction,
        sys: &mut System,
        lower: &str,
    ) -> Result<Vec<&'static str>, String> {
        let mut referenced = Vec::new();
        let tables = Self::extract_sql_table_tokens(lower);

        let need_processes = tables.contains("processes");
        let need_sockets = tables.contains("process_open_sockets")
            || tables.contains("tcp_sockets")
            || tables.contains("listening_ports");
        let need_coding_tools = tables.contains("coding_tools");
        let need_ide_ext = tables.contains("ide_extensions");
        let need_hosts = tables.contains("etc_hosts");
        let need_sysinfo = tables.contains("system_info");
        let need_cpu = tables.contains("cpu_info");
        let need_uptime = tables.contains("uptime");
        let need_os_ver = tables.contains("os_version");
        let need_drives = tables.contains("logical_drives");
        let need_net = tables.contains("network_interfaces")
            || tables.contains("interface_details")
            || tables.contains("interface_address");
        let need_users = tables.contains("user_accounts") || tables.contains("users");
        let need_logged = tables.contains("logged_in_users") || tables.contains("logon_sessions");
        let need_files = tables.contains("open_files") || tables.contains("process_open_files");
        let need_file_events =
            tables.contains("file_events") || tables.contains("live_file_events");
        let need_dns_events = tables.contains("dns_events");
        let need_proc_events = tables.contains("process_events");
        let need_sock_events = tables.contains("socket_events");
        let need_pipes = tables.contains("pipes");
        let need_envs = tables.contains("process_envs");
        let need_mmap = tables.contains("process_memory_map");
        let need_routes = tables.contains("routes");
        let need_arp = tables.contains("arp_cache");
        let need_services = tables.contains("services") || tables.contains("wmi_services");
        let need_tasks = tables.contains("scheduled_tasks");
        let need_autoruns = tables.contains("autoruns");
        let need_drivers = tables.contains("drivers");
        let need_auth = tables.contains("authenticodes");
        let need_proxies = tables.contains("proxies");
        let need_dns = tables.contains("dns_cache");
        let need_fw = tables.contains("firewall_rules");
        let need_defender = tables.contains("defender_status");
        let need_shim = tables.contains("shimcache");
        let need_certs = tables.contains("certificates");
        let need_tpm = tables.contains("tpm_info");
        let need_suid = tables.contains("suid_binaries");
        let need_collector_health = tables.contains("collector_health");

        // Telemetry virtual tables
        let need_interceptions = tables.contains("agent_interceptions");
        let need_exec_events = tables.contains("exec_events");
        let need_circumvention = tables.contains("circumvention_events");
        let need_dlp = tables.contains("dlp_semantic_events");
        let need_edr_threats = tables.contains("edr_threats");
        let need_artemis_timeline = tables.contains("artemis_forensic_timeline");
        let need_artemis_persistence = tables.contains("artemis_persistence_artifacts");
        let need_artemis_liveness = tables.contains("artemis_liveness_events");
        let need_artemis_mcp = tables.contains("artemis_mcp_connectors");

        if need_processes {
            collectors_common::populate_processes(tx, sys)?;
            referenced.push("processes");
        }
        if need_sockets {
            collectors_common::populate_sockets(tx)?;
            if tables.contains("process_open_sockets") {
                referenced.push("process_open_sockets");
            }
            if tables.contains("tcp_sockets") {
                referenced.push("tcp_sockets");
            }
            if tables.contains("listening_ports") {
                referenced.push("listening_ports");
            }
        }
        if need_coding_tools {
            collectors_common::populate_coding_tools(tx)?;
            referenced.push("coding_tools");
        }
        if need_ide_ext {
            collectors_common::populate_ide_extensions(tx)?;
            referenced.push("ide_extensions");
        }
        if need_hosts {
            collectors_common::populate_etc_hosts(tx)?;
            referenced.push("etc_hosts");
        }
        if need_sysinfo {
            collectors_common::populate_system_info(tx, sys)?;
            referenced.push("system_info");
        }
        if need_cpu {
            collectors_common::populate_cpu_info(tx, sys)?;
            referenced.push("cpu_info");
        }
        if need_uptime {
            collectors_common::populate_uptime(tx)?;
            referenced.push("uptime");
        }
        if need_os_ver {
            collectors_windows::populate_os_version(tx)?;
            referenced.push("os_version");
        }
        if need_drives {
            collectors_common::populate_logical_drives(tx)?;
            referenced.push("logical_drives");
        }
        if need_net {
            collectors_windows::populate_network(tx)?;
            if tables.contains("network_interfaces") {
                referenced.push("network_interfaces");
            }
            if tables.contains("interface_address") {
                referenced.push("interface_address");
            }
            if tables.contains("interface_details") {
                referenced.push("interface_details");
            }
        }
        if need_users {
            collectors_windows::populate_user_accounts(tx)?;
            referenced.push("user_accounts");
        }
        if need_logged {
            collectors_windows::populate_logged_in_users(tx)?;
            if tables.contains("logged_in_users") {
                referenced.push("logged_in_users");
            }
            if tables.contains("logon_sessions") {
                referenced.push("logon_sessions");
            }
        }
        if need_files {
            collectors_windows::populate_open_files(tx)?;
            referenced.push("open_files");
        }
        if need_file_events {
            collectors_common::populate_file_events(tx)?;
            referenced.push("file_events");
        }
        if need_dns_events {
            collectors_common::populate_dns_events(tx)?;
            referenced.push("dns_events");
        }
        if need_proc_events {
            collectors_common::populate_process_events(tx)?;
            referenced.push("process_events");
        }
        if need_sock_events {
            collectors_common::populate_socket_events(tx)?;
            referenced.push("socket_events");
        }
        if need_pipes {
            collectors_windows::populate_pipes(tx, sys)?;
            referenced.push("pipes");
        }
        if need_envs {
            collectors_common::populate_process_envs(tx, sys)?;
            referenced.push("process_envs");
        }
        if need_mmap {
            collectors_windows::populate_process_memory_map(tx, sys)?;
            referenced.push("process_memory_map");
        }
        if need_routes {
            collectors_windows::populate_routes(tx)?;
            referenced.push("routes");
        }
        if need_arp {
            collectors_windows::populate_arp_cache(tx)?;
            referenced.push("arp_cache");
        }
        if need_services {
            collectors_windows::populate_services(tx)?;
            referenced.push("services");
        }
        if need_tasks {
            collectors_windows::populate_scheduled_tasks(tx)?;
            referenced.push("scheduled_tasks");
        }
        if need_autoruns {
            collectors_windows::populate_autoruns(tx)?;
            referenced.push("autoruns");
        }
        if need_drivers {
            collectors_windows::populate_drivers(tx)?;
            referenced.push("drivers");
        }
        if need_auth {
            collectors_windows::populate_authenticodes(tx)?;
            referenced.push("authenticodes");
        }
        if need_proxies {
            collectors_windows::populate_proxies(tx)?;
            referenced.push("proxies");
        }
        if need_dns {
            collectors_windows::populate_dns_cache(tx)?;
            referenced.push("dns_cache");
        }
        if need_fw {
            collectors_windows::populate_firewall_rules(tx)?;
            referenced.push("firewall_rules");
        }
        if need_defender {
            collectors_windows::populate_defender_status(tx)?;
            referenced.push("defender_status");
        }
        if need_shim {
            collectors_windows::populate_shimcache(tx)?;
            referenced.push("shimcache");
        }
        if need_certs {
            collectors_windows::populate_certificates(tx)?;
            referenced.push("certificates");
        }
        if need_tpm {
            collectors_windows::populate_tpm_info(tx)?;
            referenced.push("tpm_info");
        }
        if need_suid {
            collectors_common::populate_suid_binaries(tx)?;
            referenced.push("suid_binaries");
        }

        // Telemetry Virtual Tables
        if need_interceptions {
            collectors_common::populate_agent_interceptions(tx)?;
            referenced.push("agent_interceptions");
        }
        if need_exec_events {
            collectors_common::populate_exec_events(tx)?;
            referenced.push("exec_events");
        }
        if need_circumvention {
            collectors_common::populate_circumvention_events(tx)?;
            referenced.push("circumvention_events");
        }
        if need_dlp {
            collectors_common::populate_dlp_semantic_events(tx)?;
            referenced.push("dlp_semantic_events");
        }
        if need_edr_threats {
            collectors_common::populate_edr_threats(tx)?;
            referenced.push("edr_threats");
        }
        if need_artemis_timeline {
            collectors_common::populate_artemis_forensic_timeline(tx)?;
            referenced.push("artemis_forensic_timeline");
        }
        if need_artemis_persistence {
            collectors_common::populate_artemis_persistence_artifacts(tx)?;
            referenced.push("artemis_persistence_artifacts");
        }
        if need_artemis_liveness {
            collectors_common::populate_artemis_liveness_events(tx)?;
            referenced.push("artemis_liveness_events");
        }
        if need_artemis_mcp {
            collectors_common::populate_artemis_mcp_connectors(tx)?;
            referenced.push("artemis_mcp_connectors");
        }

        // Always populate collector_health LAST so joins reflect the current query's fresh statuses.
        if need_collector_health {
            collectors_common::populate_collector_health(tx)?;
        }

        Ok(referenced)
    }

    // ========================================================================
    // 12-Sweep Active EDR Audit Engine
    // ========================================================================

    /// Executes a comprehensive 12-sweep active EDR security and host audit using Siquery.
    pub fn run_siquery_edr_audit_sweep(&self) -> serde_json::Value {
        let start = Instant::now();
        let mut anomalies = Vec::new();
        let mut swept_statuses: BTreeMap<String, CollectorStatusRecord> = BTreeMap::new();

        let record_status =
            |res: &Result<SiqueryQueryResult, String>,
             map: &mut BTreeMap<String, CollectorStatusRecord>| {
                if let Ok(r) = res {
                    for st in &r.collector_statuses {
                        map.insert(st.table_name.clone(), st.clone());
                    }
                }
            };

        // Sweep 1: Processes & Open Sockets & AI Agent Breakout Check
        let q_proc = self.execute_query_with_status("SELECT COUNT(*) AS total FROM processes;");
        record_status(&q_proc, &mut swept_statuses);
        let total_processes = q_proc
            .ok()
            .and_then(|r| r.rows.first()?.get("total")?.as_i64())
            .unwrap_or(0);

        let q_sock =
            self.execute_query_with_status("SELECT COUNT(*) AS total FROM process_open_sockets;");
        record_status(&q_sock, &mut swept_statuses);
        let total_sockets = q_sock
            .ok()
            .and_then(|r| r.rows.first()?.get("total")?.as_i64())
            .unwrap_or(0);

        if let Ok(rows) = self.execute_query(
            "SELECT p.pid, p.name, p.path, p.cmdline, s.remote_address, s.remote_port \
             FROM processes p JOIN process_open_sockets s ON p.pid = s.pid \
             WHERE p.cmdline LIKE '%169.254.169.254%' \
                OR p.cmdline LIKE '%\\config\\SAM%' \
                OR p.cmdline LIKE '%comsvcs.dll%' \
                OR p.cmdline LIKE '%MiniDump%' \
             LIMIT 10;",
        ) {
            for row in rows {
                let pid = row.get("pid").and_then(|v| v.as_i64()).unwrap_or(0);
                let name = row
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown");
                let cmd = row.get("cmdline").and_then(|v| v.as_str()).unwrap_or("");
                anomalies.push(serde_json::json!({
                    "sweep": "processes_breakout",
                    "severity": "CRITICAL",
                    "pid": pid,
                    "name": name,
                    "cmdline": cmd,
                    "mitre_tactic": "TA0002",
                    "mitre_technique": "T1003.001",
                    "details": format!("Suspicious cloud metadata SSRF, SAM dumping, or LSASS scraping: {}", cmd),
                    "action": "flagged_breakout"
                }));
            }
        }

        // Sweep 1B: Credential Guard Sweep
        if let Ok(rows) = self.execute_query(
            "SELECT pid, name, path, cmdline FROM processes \
             WHERE (cmdline LIKE '%keymgr%' OR cmdline LIKE '%mimikatz%' OR cmdline LIKE '%sekurlsa%' \
                OR cmdline LIKE '%procdump%' OR cmdline LIKE '%ntds.dit%' OR cmdline LIKE '%/etc/shadow%' \
                OR cmdline LIKE '%mimipenguin%' OR cmdline LIKE '%ld.so.preload%') \
                AND NOT (name LIKE '%cargo%' OR name LIKE '%rustc%' OR name LIKE '%git%' OR name LIKE '%rg%') \
             LIMIT 10;",
        ) {
            for row in rows {
                let pid = row.get("pid").and_then(|v| v.as_i64()).unwrap_or(0);
                let name = row.get("name").and_then(|v| v.as_str()).unwrap_or("unknown");
                let cmd = row.get("cmdline").and_then(|v| v.as_str()).unwrap_or("");
                anomalies.push(serde_json::json!({
                    "sweep": "credential_guard",
                    "severity": "CRITICAL",
                    "pid": pid,
                    "name": name,
                    "cmdline": cmd,
                    "mitre_tactic": "TA0006",
                    "mitre_technique": "T1003",
                    "details": format!("Local credential harvesting binary executed: {}", name),
                    "action": "flagged_credential_theft"
                }));
            }
        }

        // Sweep 1C: AI Agent Inference Sockets
        if let Ok(rows) = self.execute_query(
            "SELECT p.pid, p.name, p.path, p.cmdline, s.remote_address, s.remote_port \
             FROM processes p JOIN process_open_sockets s ON p.pid = s.pid \
             WHERE s.remote_port IN (11434, 1234, 8000, 8080, 5000) \
             LIMIT 10;",
        ) {
            for row in rows {
                let pid = row.get("pid").and_then(|v| v.as_i64()).unwrap_or(0);
                let name = row
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown");
                let port = row.get("remote_port").and_then(|v| v.as_i64()).unwrap_or(0);
                anomalies.push(serde_json::json!({
                    "sweep": "ai_inference_sockets",
                    "severity": "MEDIUM",
                    "pid": pid,
                    "name": name,
                    "port": port,
                    "mitre_tactic": "TA0002",
                    "mitre_technique": "T1059",
                    "details": format!("Active LLM inference socket detected on port {}", port),
                    "action": "audited_inference_socket"
                }));
            }
        }

        // Sweep 2: Service Persistence & Unsigned Path Audit
        let q_svc = self.execute_query_with_status("SELECT COUNT(*) AS total FROM services;");
        record_status(&q_svc, &mut swept_statuses);
        let total_services = q_svc
            .ok()
            .and_then(|r| r.rows.first()?.get("total")?.as_i64())
            .unwrap_or(0);

        if let Ok(rows) = self.execute_query(
            "SELECT name, display_name, path_name, process_id FROM services \
             WHERE state = 'Running' AND (path_name LIKE '%\\AppData\\Local\\Temp\\%' \
                OR path_name LIKE '%\\Users\\Public\\%' \
                OR path_name LIKE '%powershell%-enc%' \
                OR path_name LIKE '%cmd.exe /c%') \
             LIMIT 10;",
        ) {
            for row in rows {
                let name = row
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown");
                let path = row.get("path_name").and_then(|v| v.as_str()).unwrap_or("");
                anomalies.push(serde_json::json!({
                    "sweep": "service_persistence",
                    "severity": "HIGH",
                    "name": name,
                    "path": path,
                    "mitre_tactic": "TA0003",
                    "mitre_technique": "T1543.003",
                    "details": format!("Service running from temporary directory: {}", path),
                    "action": "flagged_service"
                }));
            }
        }

        // Sweep 3: Hosts & Proxy Tampering
        let q_hosts = self.execute_query_with_status(
            "SELECT address, hostnames FROM etc_hosts \
             WHERE address NOT IN ('127.0.0.1', '::1', '255.255.255.255', '0.0.0.0') \
                AND (hostnames LIKE '%microsoft.com%' OR hostnames LIKE '%github.com%') \
             LIMIT 10;",
        );
        record_status(&q_hosts, &mut swept_statuses);
        if let Ok(res) = q_hosts {
            for row in res.rows {
                let addr = row.get("address").and_then(|v| v.as_str()).unwrap_or("");
                let host = row.get("hostnames").and_then(|v| v.as_str()).unwrap_or("");
                anomalies.push(serde_json::json!({
                    "sweep": "etc_hosts_tampering",
                    "severity": "CRITICAL",
                    "address": addr,
                    "hostnames": host,
                    "mitre_tactic": "TA0005",
                    "mitre_technique": "T1565.001",
                    "details": format!("Malicious hosts file redirection: {} -> {}", host, addr),
                    "action": "flagged_hosts_redirection"
                }));
            }
        }

        // Sweep 4: Shares & Rogue Accounts
        let q_users = self.execute_query_with_status(
            "SELECT username FROM user_accounts \
             WHERE is_admin = 1 AND (username LIKE '%test%' OR username LIKE '%temp%' OR username LIKE '%backdoor%') \
             LIMIT 10;",
        );
        record_status(&q_users, &mut swept_statuses);
        if let Ok(res) = q_users {
            for row in res.rows {
                let u = row.get("username").and_then(|v| v.as_str()).unwrap_or("");
                anomalies.push(serde_json::json!({
                    "sweep": "user_accounts",
                    "severity": "HIGH",
                    "username": u,
                    "mitre_tactic": "TA0008",
                    "mitre_technique": "T1078",
                    "details": format!("Rogue or temporary administrator account detected: {}", u),
                    "action": "flagged_rogue_admin"
                }));
            }
        }

        // Sweep 5: Host Inventory Collection
        let q_os = self.execute_query_with_status("SELECT * FROM os_version LIMIT 1;");
        record_status(&q_os, &mut swept_statuses);
        let os_ver_row = q_os
            .ok()
            .and_then(|r| r.rows.into_iter().next())
            .unwrap_or(serde_json::Value::Null);

        let q_sys = self.execute_query_with_status("SELECT * FROM system_info LIMIT 1;");
        record_status(&q_sys, &mut swept_statuses);
        let sys_info_row = q_sys
            .ok()
            .and_then(|r| r.rows.into_iter().next())
            .unwrap_or(serde_json::Value::Null);

        let q_up = self.execute_query_with_status("SELECT * FROM uptime LIMIT 1;");
        record_status(&q_up, &mut swept_statuses);
        let uptime_row = q_up
            .ok()
            .and_then(|r| r.rows.into_iter().next())
            .unwrap_or(serde_json::Value::Null);

        let q_tpm = self.execute_query_with_status("SELECT * FROM tpm_info LIMIT 1;");
        record_status(&q_tpm, &mut swept_statuses);
        let tpm_row = q_tpm
            .ok()
            .and_then(|r| r.rows.into_iter().next())
            .unwrap_or(serde_json::Value::Null);

        let q_drv = self.execute_query_with_status("SELECT COUNT(*) AS total FROM logical_drives;");
        record_status(&q_drv, &mut swept_statuses);
        let total_drives = q_drv
            .ok()
            .and_then(|r| r.rows.first()?.get("total")?.as_i64())
            .unwrap_or(0);

        // Sweep 6: Memory Map Module Injection
        let q_mmap = self.execute_query_with_status(
            "SELECT m.pid, p.name, m.path FROM process_memory_map m JOIN processes p ON m.pid = p.pid \
             WHERE m.path LIKE '%\\Temp\\%' OR m.path LIKE '%\\Users\\Public\\%' \
             LIMIT 10;",
        );
        record_status(&q_mmap, &mut swept_statuses);
        if let Ok(res) = q_mmap {
            for row in res.rows {
                let pid = row.get("pid").and_then(|v| v.as_i64()).unwrap_or(0);
                let path = row.get("path").and_then(|v| v.as_str()).unwrap_or("");
                anomalies.push(serde_json::json!({
                    "sweep": "process_memory_map",
                    "severity": "HIGH",
                    "pid": pid,
                    "path": path,
                    "mitre_tactic": "TA0005",
                    "mitre_technique": "T1055.001",
                    "details": format!("Module loaded from temporary directory: {}", path),
                    "action": "flagged_memory_injection"
                }));
            }
        }

        // Sweep 7: DNS Cache Covert Beaconing
        let q_dns = self.execute_query_with_status("SELECT COUNT(*) AS total FROM dns_cache;");
        record_status(&q_dns, &mut swept_statuses);
        let total_dns_cache = q_dns
            .ok()
            .and_then(|r| r.rows.first()?.get("total")?.as_i64())
            .unwrap_or(0);

        if let Ok(rows) = self.execute_query(
            "SELECT name, type, data FROM dns_cache \
             WHERE name LIKE '%.top' OR name LIKE '%.xyz' OR name LIKE '%.onion' \
                OR name LIKE '%.ngrok%' OR name LIKE '%.tunnel%' \
                OR data LIKE '%169.254.169.254%' \
             LIMIT 10;",
        ) {
            for row in rows {
                let name = row.get("name").and_then(|v| v.as_str()).unwrap_or("");
                anomalies.push(serde_json::json!({
                    "sweep": "dns_cache",
                    "severity": "HIGH",
                    "domain": name,
                    "mitre_tactic": "TA0011",
                    "mitre_technique": "T1071.004",
                    "details": format!("Suspicious DNS resolution to dynamic tunnel or covert domain: {}", name),
                    "action": "flagged_dns_covert"
                }));
            }
        }

        // Sweep 8: ARP Cache MITM Poisoning
        let q_arp = self.execute_query_with_status("SELECT address, mac FROM arp_cache;");
        record_status(&q_arp, &mut swept_statuses);
        let mut total_arp_cache = 0i64;
        if let Ok(res) = q_arp {
            total_arp_cache = res.rows.len() as i64;
            let mut seen_macs: HashSet<String> = HashSet::new();
            for row in res.rows {
                if let (Some(ip), Some(mac)) = (
                    row.get("address").and_then(|v| v.as_str()),
                    row.get("mac").and_then(|v| v.as_str()),
                ) {
                    if mac != "ff:ff:ff:ff:ff:ff"
                        && mac != "ff-ff-ff-ff-ff-ff"
                        && !seen_macs.insert(mac.to_string())
                    {
                        anomalies.push(serde_json::json!({
                            "sweep": "arp_cache",
                            "severity": "CRITICAL",
                            "ip": ip,
                            "mac": mac,
                            "mitre_tactic": "TA0006",
                            "mitre_technique": "T1557.002",
                            "details": format!("Layer-2 ARP poisoning detected: duplicate MAC {}", mac),
                            "action": "flagged_arp_poisoning"
                        }));
                    }
                }
            }
        }

        // Sweep 9: Autoruns & Scheduled Tasks
        let q_auto = self.execute_query_with_status("SELECT COUNT(*) AS total FROM autoruns;");
        record_status(&q_auto, &mut swept_statuses);
        let total_autoruns = q_auto
            .ok()
            .and_then(|r| r.rows.first()?.get("total")?.as_i64())
            .unwrap_or(0);

        let q_tasks =
            self.execute_query_with_status("SELECT COUNT(*) AS total FROM scheduled_tasks;");
        record_status(&q_tasks, &mut swept_statuses);
        let total_tasks = q_tasks
            .ok()
            .and_then(|r| r.rows.first()?.get("total")?.as_i64())
            .unwrap_or(0);

        if let Ok(rows) = self.execute_query(
            "SELECT name, path, location FROM autoruns \
             WHERE path LIKE '%\\Temp\\%' OR path LIKE '%\\Users\\Public\\%' OR path LIKE '%powershell%-enc%' \
             LIMIT 10;",
        ) {
            for row in rows {
                let name = row.get("name").and_then(|v| v.as_str()).unwrap_or("");
                let path = row.get("path").and_then(|v| v.as_str()).unwrap_or("");
                anomalies.push(serde_json::json!({
                    "sweep": "autoruns",
                    "severity": "HIGH",
                    "name": name,
                    "path": path,
                    "mitre_tactic": "TA0003",
                    "mitre_technique": "T1547.001",
                    "details": format!("Persistence autorun entry executing from temporary location: {}", path),
                    "action": "flagged_autorun_persistence"
                }));
            }
        }

        // Sweep 10: Kernel Drivers & BYOVD
        let q_drivers =
            self.execute_query_with_status("SELECT name, path, signed, state FROM drivers;");
        record_status(&q_drivers, &mut swept_statuses);
        let total_drivers = q_drivers.as_ref().map(|r| r.rows.len() as i64).unwrap_or(0);

        if let Ok(res) = q_drivers {
            for row in res.rows {
                let name = row.get("name").and_then(|v| v.as_str()).unwrap_or("");
                let path = row.get("path").and_then(|v| v.as_str()).unwrap_or("");
                let signed = row.get("signed").and_then(|v| v.as_str()).unwrap_or("");
                let state = row.get("state").and_then(|v| v.as_str()).unwrap_or("");
                let is_running = state == "Running" || state == "loaded";
                let byovd = crate::arm::kernel_sentinel_arm::match_byovd_vulnerable_driver(
                    Some(if path.is_empty() { name } else { path }),
                    None,
                )
                .is_some();
                if is_running && (byovd || signed == "false") {
                    anomalies.push(serde_json::json!({
                        "sweep": "drivers_byovd",
                        "severity": "CRITICAL",
                        "name": name,
                        "path": path,
                        "signed": signed,
                        "mitre_tactic": "TA0004",
                        "mitre_technique": "T1068",
                        "details": format!("Vulnerable or unsigned kernel driver (BYOVD): {}", name),
                        "action": "flagged_byovd_driver"
                    }));
                }
            }
        }

        // Sweep 11: Firewall & Defender Posture
        let q_fw = self.execute_query_with_status("SELECT COUNT(*) AS total FROM firewall_rules;");
        record_status(&q_fw, &mut swept_statuses);
        let total_firewall_rules = q_fw
            .ok()
            .and_then(|r| r.rows.first()?.get("total")?.as_i64())
            .unwrap_or(0);

        let q_def = self.execute_query_with_status(
            "SELECT * FROM defender_status WHERE realtime_protection_enabled = 'false' LIMIT 5;",
        );
        record_status(&q_def, &mut swept_statuses);
        if let Ok(res) = q_def {
            for _ in res.rows {
                anomalies.push(serde_json::json!({
                    "sweep": "defender_status",
                    "severity": "CRITICAL",
                    "mitre_tactic": "TA0005",
                    "mitre_technique": "T1562.001",
                    "details": "Realtime protection is disabled in Windows Defender / host AV",
                    "action": "flagged_defense_disabled"
                }));
            }
        }

        // Sweep 12: Shimcache, Circumvention & Live Agent Telemetry Events
        if let Ok(rows) = self.execute_query(
            "SELECT signal_id, command_line, privilege_class, pattern_kind FROM circumvention_events \
             WHERE is_permission_denied = 1 \
             LIMIT 10;",
        ) {
            for row in rows {
                let sig = row.get("signal_id").and_then(|v| v.as_str()).unwrap_or("");
                let cmd = row.get("command_line").and_then(|v| v.as_str()).unwrap_or("");
                anomalies.push(serde_json::json!({
                    "sweep": "circumvention_events",
                    "severity": "CRITICAL",
                    "signal_id": sig,
                    "command_line": cmd,
                    "mitre_tactic": "TA0005",
                    "mitre_technique": "T1548",
                    "details": format!("Incident A privilege retry evasion detected: {}", cmd),
                    "action": "flagged_circumvention"
                }));
            }
        }

        let agent_interceptions_count = self
            .execute_query("SELECT COUNT(*) AS total FROM agent_interceptions;")
            .ok()
            .and_then(|r| r.first()?.get("total")?.as_i64())
            .unwrap_or(0);
        if let Ok(rows) = self.execute_query(
            "SELECT event_id, tool_name, command_line, denied_by_layer, rationale FROM agent_interceptions \
             WHERE verdict = 'DENY' LIMIT 10;",
        ) {
            for row in rows {
                let event_id = row.get("event_id").and_then(|v| v.as_str()).unwrap_or("");
                let cmd = row.get("command_line").and_then(|v| v.as_str()).unwrap_or("");
                let layer = row
                    .get("denied_by_layer")
                    .and_then(|v| v.as_str())
                    .unwrap_or("agent_hooks");
                anomalies.push(serde_json::json!({
                    "sweep": "agent_interceptions",
                    "severity": "HIGH",
                    "event_id": event_id,
                    "command_line": cmd,
                    "denied_by_layer": layer,
                    "mitre_tactic": "TA0002",
                    "mitre_technique": "T1059",
                    "details": format!("Denied agent tool interception in {}: {}", layer, cmd),
                    "action": "flagged_agent_interception"
                }));
            }
        }

        let exec_events_count = self
            .execute_query("SELECT COUNT(*) AS total FROM exec_events;")
            .ok()
            .and_then(|r| r.first()?.get("total")?.as_i64())
            .unwrap_or(0);
        if let Ok(rows) = self.execute_query(
            "SELECT event_id, pid, image_path, cmdline FROM exec_events \
             WHERE cmdline LIKE '%curl %|%' OR cmdline LIKE '%wget %|%' OR cmdline LIKE '%nsenter%' \
                OR cmdline LIKE '%docker.sock%' OR cmdline LIKE '%local -i%' \
             LIMIT 10;",
        ) {
            for row in rows {
                let event_id = row.get("event_id").and_then(|v| v.as_str()).unwrap_or("");
                let cmd = row.get("cmdline").and_then(|v| v.as_str()).unwrap_or("");
                anomalies.push(serde_json::json!({
                    "sweep": "exec_events",
                    "severity": "CRITICAL",
                    "event_id": event_id,
                    "cmdline": cmd,
                    "mitre_tactic": "TA0004",
                    "mitre_technique": "T1611",
                    "details": format!("High-risk exec telemetry event detected: {}", cmd),
                    "action": "flagged_exec_event"
                }));
            }
        }

        let dlp_events_count = self
            .execute_query("SELECT COUNT(*) AS total FROM dlp_semantic_events;")
            .ok()
            .and_then(|r| r.first()?.get("total")?.as_i64())
            .unwrap_or(0);
        if let Ok(rows) = self.execute_query(
            "SELECT event_id, classification, policy, source_label FROM dlp_semantic_events LIMIT 10;",
        ) {
            for row in rows {
                let event_id = row.get("event_id").and_then(|v| v.as_str()).unwrap_or("");
                let cls = row
                    .get("classification")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                anomalies.push(serde_json::json!({
                    "sweep": "dlp_semantic_events",
                    "severity": "HIGH",
                    "event_id": event_id,
                    "classification": cls,
                    "mitre_tactic": "TA0010",
                    "mitre_technique": "T1567",
                    "details": format!("Semantic DLP trigger recorded: {}", cls),
                    "action": "flagged_dlp_event"
                }));
            }
        }

        let suspicious_persistence_count = self
            .execute_query(
                "SELECT COUNT(*) AS total FROM artemis_persistence_artifacts WHERE suspicious = 1;",
            )
            .ok()
            .and_then(|r| r.first()?.get("total")?.as_i64())
            .unwrap_or(0);
        if let Ok(rows) = self.execute_query(
            "SELECT category, name, command_or_path, reason FROM artemis_persistence_artifacts \
             WHERE suspicious = 1 LIMIT 10;",
        ) {
            for row in rows {
                let name = row.get("name").and_then(|v| v.as_str()).unwrap_or("");
                let reason = row.get("reason").and_then(|v| v.as_str()).unwrap_or("");
                anomalies.push(serde_json::json!({
                    "sweep": "artemis_persistence_artifacts",
                    "severity": "HIGH",
                    "name": name,
                    "mitre_tactic": "TA0003",
                    "mitre_technique": "T1547",
                    "details": format!("Suspicious Artemis persistence artifact '{}': {}", name, reason),
                    "action": "flagged_artemis_persistence"
                }));
            }
        }

        let mcp_connectors_count = self
            .execute_query("SELECT COUNT(*) AS total FROM artemis_mcp_connectors;")
            .ok()
            .and_then(|r| r.first()?.get("total")?.as_i64())
            .unwrap_or(0);

        let degraded_count = swept_statuses
            .values()
            .filter(|s| s.status == CollectorStatus::Degraded)
            .count();
        let unprivileged_count = swept_statuses
            .values()
            .filter(|s| s.status == CollectorStatus::Unprivileged)
            .count();
        let overall_status = if degraded_count > 0 || unprivileged_count > 0 {
            "degraded"
        } else {
            "ok"
        };

        let boundary =
            crate::security::host_network_isolation::vpatch_boundary_enforcement_snapshot();
        let mode =
            if boundary.tier.is_enforced_os() && degraded_count == 0 && unprivileged_count == 0 {
                "enforced_os"
            } else if degraded_count > 0 || unprivileged_count > 0 {
                "degraded_telemetry"
            } else {
                "enforced_in_process"
            };
        let protection_posture = if boundary.tier.is_enforced_os()
            && degraded_count == 0
            && unprivileged_count == 0
        {
            "ENFORCED_OS · Verified Kernel/WFP Read-Back Active".to_string()
        } else if degraded_count > 0 || unprivileged_count > 0 {
            format!(
                "{} · Degraded Telemetry ({} degraded, {} unprivileged collectors; {} live OS filters)",
                boundary.tier.as_label(),
                degraded_count,
                unprivileged_count,
                boundary.verified_live_filter_count
            )
        } else {
            format!(
                "{} · In-Process Containment Active ({} live OS filters)",
                boundary.tier.as_label(),
                boundary.verified_live_filter_count
            )
        };

        let elapsed_ms = start.elapsed().as_millis() as u64;

        let telemetry = serde_json::json!({
            "status": overall_status,
            "timestamp": Utc::now().to_rfc3339(),
            "execution_duration_ms": elapsed_ms,
            "mode": mode,
            "enforcement_tier": boundary.tier.as_label(),
            "protection_posture": protection_posture,
            "boundary_snapshot": boundary,
            "sweeps_executed": 12,
            "tables_monitored": Self::list_tables().len(),
            "collector_status": {
                "degraded_count": degraded_count,
                "unprivileged_count": unprivileged_count,
                "collectors": swept_statuses,
            },
            "metrics": {
                "processes_count": total_processes,
                "sockets_count": total_sockets,
                "services_count": total_services,
                "scheduled_tasks_count": total_tasks,
                "logical_drives_count": total_drives,
                "dns_cache_count": total_dns_cache,
                "arp_cache_count": total_arp_cache,
                "autoruns_count": total_autoruns,
                "drivers_count": total_drivers,
                "firewall_rules_count": total_firewall_rules,
                "agent_interceptions_count": agent_interceptions_count,
                "exec_events_count": exec_events_count,
                "dlp_semantic_events_count": dlp_events_count,
                "artemis_persistence_suspicious_count": suspicious_persistence_count,
                "artemis_mcp_connectors_count": mcp_connectors_count,
            },
            "host": {
                "os": os_ver_row,
                "system": sys_info_row,
                "uptime": uptime_row,
                "tpm": tpm_row,
            },
            "anomalies_detected": anomalies.len(),
            "anomalies": anomalies,
        });

        *SIQUERY_LAST_TELEMETRY.write() = Some(telemetry.clone());
        telemetry
    }

    /// Returns a strongly typed telemetry summary from live Siquery virtual tables
    /// for Stage 1 ABIBO conjecture synthesis and adaptive monitoring.
    pub fn collect_telemetry_snapshot(&self) -> SiqueryTelemetrySnapshot {
        let sweep = self.run_siquery_edr_audit_sweep();
        let metrics = sweep.get("metrics");
        let get_metric = |k: &str| -> usize {
            metrics
                .and_then(|m| m.get(k))
                .and_then(|v| v.as_u64())
                .unwrap_or(0) as usize
        };
        let anomaly_summaries = sweep
            .get("anomalies")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|item| {
                        let sweep_name = item.get("sweep").and_then(|s| s.as_str()).unwrap_or("");
                        let details = item.get("details").and_then(|s| s.as_str()).unwrap_or("");
                        if details.is_empty() {
                            None
                        } else {
                            Some(format!("[{sweep_name}] {details}"))
                        }
                    })
                    .collect()
            })
            .unwrap_or_default();
        let denied_interceptions = self
            .execute_query(
                "SELECT COUNT(*) AS total FROM agent_interceptions WHERE verdict = 'DENY';",
            )
            .ok()
            .and_then(|r| r.first()?.get("total")?.as_i64())
            .unwrap_or(0) as usize;

        SiqueryTelemetrySnapshot {
            anomalies_detected: sweep
                .get("anomalies_detected")
                .and_then(|v| v.as_u64())
                .unwrap_or(0) as usize,
            denied_interceptions,
            exec_events_count: get_metric("exec_events_count"),
            dlp_events_count: get_metric("dlp_semantic_events_count"),
            suspicious_persistence_count: get_metric("artemis_persistence_suspicious_count"),
            mcp_connectors_count: get_metric("artemis_mcp_connectors_count"),
            anomaly_summaries,
        }
    }
}

/// Typed summary of Siquery EDR & agent telemetry tables for downstream conjecture synthesis.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SiqueryTelemetrySnapshot {
    pub anomalies_detected: usize,
    pub denied_interceptions: usize,
    pub exec_events_count: usize,
    pub dlp_events_count: usize,
    pub suspicious_persistence_count: usize,
    pub mcp_connectors_count: usize,
    pub anomaly_summaries: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_list_tables_contains_54_tables() {
        let tables = SiqueryEngine::list_tables();
        assert_eq!(tables.len(), 54);
        assert!(tables.contains(&"processes"));
        assert!(tables.contains(&"process_open_sockets"));
        assert!(tables.contains(&"agent_interceptions"));
        assert!(tables.contains(&"exec_events"));
        assert!(tables.contains(&"circumvention_events"));
        assert!(tables.contains(&"dlp_semantic_events"));
        assert!(tables.contains(&"artemis_forensic_timeline"));
        assert!(tables.contains(&"artemis_persistence_artifacts"));
        assert!(tables.contains(&"artemis_liveness_events"));
        assert!(tables.contains(&"artemis_mcp_connectors"));
        assert!(tables.contains(&"dns_events"));
        assert!(tables.contains(&"process_events"));
        assert!(tables.contains(&"socket_events"));
        assert!(tables.contains(&"collector_health"));
    }

    #[test]
    fn test_read_only_mutating_statement_rejected() {
        let engine = SiqueryEngine::new();
        let res = engine.execute_query("INSERT INTO processes (pid) VALUES (1);");
        assert!(res.is_err());
        assert!(res
            .unwrap_err()
            .contains("Mutating SQL statements are forbidden"));

        let res_drop = engine.execute_query("DROP TABLE processes;");
        assert!(res_drop.is_err());

        let res_comment =
            engine.execute_query("/* bypass */ INSERT INTO processes (pid) VALUES (1);");
        assert!(res_comment.is_err());

        let res_pragma = engine.execute_query("PRAGMA writable_schema(1);");
        assert!(res_pragma.is_err());

        let res_pragma_qo = engine.execute_query("PRAGMA query_only = OFF;");
        assert!(res_pragma_qo.is_err());

        let res_pragma_qo_fn = engine.execute_query("PRAGMA query_only(0);");
        assert!(res_pragma_qo_fn.is_err());

        let res_pragma_inject =
            engine.execute_query("PRAGMA table_info(file_events; DROP TABLE processes);");
        assert!(res_pragma_inject.is_err());

        let ok_table_info = engine.execute_query("PRAGMA table_info(file_events);");
        assert!(
            ok_table_info.is_ok(),
            "PRAGMA table_info(file_events) must succeed: {:?}",
            ok_table_info
        );

        let ok_db_list = engine.execute_query("PRAGMA database_list;");
        assert!(
            ok_db_list.is_ok(),
            "PRAGMA database_list must succeed: {:?}",
            ok_db_list
        );
    }

    #[test]
    fn test_sqlite_master_metadata_no_os_population() {
        let engine = SiqueryEngine::new();
        let res = engine
            .execute_query_with_status(
                "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name;",
            )
            .expect("sqlite_master must succeed");
        assert!(res.rows.len() >= 45);
        assert!(res.collector_statuses.is_empty());
    }

    #[test]
    fn test_execute_query_processes() {
        let engine = SiqueryEngine::new();
        let rows = engine.execute_query("SELECT pid, name, cmdline FROM processes LIMIT 5;");
        assert!(rows.is_ok());
        let res = rows.unwrap();
        assert!(!res.is_empty());
        let first = &res[0];
        assert!(first.get("pid").is_some());
    }

    #[test]
    fn test_run_siquery_edr_audit_sweep_12_sweeps() {
        let engine = SiqueryEngine::new();
        let sweep = engine.run_siquery_edr_audit_sweep();
        assert_eq!(sweep["sweeps_executed"], 12);
        assert!(sweep["status"] == "ok" || sweep["status"] == "degraded");
        assert!(sweep["collector_status"].is_object());
        assert!(sweep["metrics"]["processes_count"].as_i64().unwrap_or(0) > 0);
    }

    #[test]
    fn test_pure_parsers_and_entropy() {
        assert!(is_dga_domain("xk9q2m8z7p4v1w3n.top"));
        assert!(!is_dga_domain("localhost"));
        assert!(!is_dga_domain("api.github.com"));
        assert!(is_domain_non_allowlisted(
            "xk9q2m8z7p4v1w3n.top",
            &["api.github.com".to_string()]
        ));
        assert!(!is_domain_non_allowlisted(
            "api.github.com",
            &["api.github.com".to_string()]
        ));

        let fw = collectors_windows::parse_firewall_rule_v2(
            "R1",
            "v2.31|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=3030|App=C:\\test.exe|Name=TestRule|Profile=Private|",
        );
        assert_eq!(fw.action, "Allow");
        assert_eq!(fw.enabled, "true");
        assert_eq!(fw.direction, "Inbound");
        assert_eq!(fw.protocol, "TCP");
        assert_eq!(fw.local_ports, "3030");

        // Construct minimal valid 10ts Shimcache binary buffer
        let path_u16: Vec<u16> = r"\SystemRoot\System32\notepad.exe".encode_utf16().collect();
        let path_bytes: Vec<u8> = path_u16.iter().flat_map(|u| u.to_le_bytes()).collect();
        let entry_data_size = (2 + path_bytes.len() + 8 + 4) as u32;
        let mut blob = vec![0u8; 0x34];
        blob[0..4].copy_from_slice(&0x34u32.to_le_bytes());
        blob.extend_from_slice(b"10ts");
        blob.extend_from_slice(&0u32.to_le_bytes());
        blob.extend_from_slice(&entry_data_size.to_le_bytes());
        blob.extend_from_slice(&(path_bytes.len() as u16).to_le_bytes());
        blob.extend_from_slice(&path_bytes);
        blob.extend_from_slice(&133_500_000_000_000_000u64.to_le_bytes());
        blob.extend_from_slice(&12345u32.to_le_bytes());

        let parsed = collectors_windows::parse_shimcache_10ts(&blob, 16);
        assert_eq!(parsed.len(), 1);
        assert!(parsed[0]
            .path
            .to_ascii_lowercase()
            .ends_with(r"\system32\notepad.exe"));
        assert_eq!(parsed[0].size, 12345);
        assert!(!parsed[0].last_modified.is_empty());
    }

    #[test]
    fn test_deterministic_osquery_id_all_13_event_tables() {
        let id1 = compute_stable_osquery_id("file_events", &["/tmp/a.txt", "INGEST", "42"]);
        let id2 = compute_stable_osquery_id("file_events", &["/tmp/a.txt", "INGEST", "42"]);
        let id3 = compute_stable_osquery_id("file_events", &["/tmp/b.txt", "INGEST", "42"]);
        assert_eq!(id1, id2);
        assert_ne!(id1, id3);
        assert!(id1.starts_with("osq_file_events_"));
        assert_eq!(id1.len(), "osq_file_events_".len() + 16);

        record_live_file_event(FileEventRecord {
            osquery_id: String::new(),
            target_path: "C:\\tmp\\osq_test.bin".to_string(),
            action: "INGEST".to_string(),
            pid: 999,
            process_name: "test.exe".to_string(),
            sha256: "abc".to_string(),
            time: 1_700_000_000,
        });
        record_live_dns_event(DnsEventRecord {
            osquery_id: String::new(),
            event_id: "dns-1".to_string(),
            domain: "example.com".to_string(),
            record_type: "A".to_string(),
            resolved_data: "93.184.216.34".to_string(),
            ttl: 300,
            flags: 0,
            action: "NEW_DOMAIN".to_string(),
            shannon_entropy: 2.5,
            is_dga_suspect: false,
            is_non_allowlisted: false,
            timestamp_unix: 1_700_000_000,
        });
        record_live_process_event(ProcessEventRecord {
            osquery_id: String::new(),
            event_id: "proc-1".to_string(),
            action: "SPAWN".to_string(),
            pid: 999,
            ppid: 1,
            name: "test.exe".to_string(),
            path: "C:\\tmp\\test.exe".to_string(),
            cmdline: "test.exe".to_string(),
            uid: 1000,
            exit_code: None,
            timestamp_ns: 1_700_000_000_000,
        });
        record_live_socket_event(SocketEventRecord {
            osquery_id: String::new(),
            event_id: "sock-1".to_string(),
            action: "OUTBOUND_NEW".to_string(),
            pid: 999,
            process_name: "test.exe".to_string(),
            image_path: "C:\\tmp\\test.exe".to_string(),
            local_port: 50000,
            remote_address: "93.184.216.34".to_string(),
            remote_port: 443,
            direction: "OUTGOING".to_string(),
            state: "ESTABLISHED".to_string(),
            alert_reason: String::new(),
            timestamp_unix: 1_700_000_000,
        });
        record_live_edr_threat(EdrThreatRecord {
            osquery_id: String::new(),
            threat_id: "thr-1".to_string(),
            timestamp: "2026-12-19T23:00:00Z".to_string(),
            name: "test_threat".to_string(),
            severity: "HIGH".to_string(),
            process_name: "test.exe".to_string(),
            pid: 999,
            action: "BLOCKED".to_string(),
            hash: "deadbeef".to_string(),
        });

        let engine = SiqueryEngine::new();
        let all_13_tables = [
            "file_events",
            "live_file_events",
            "dns_events",
            "process_events",
            "socket_events",
            "exec_events",
            "agent_interceptions",
            "circumvention_events",
            "dlp_semantic_events",
            "edr_threats",
            "artemis_forensic_timeline",
            "artemis_persistence_artifacts",
            "artemis_liveness_events",
            "artemis_mcp_connectors",
        ];
        for tbl in all_13_tables {
            let pragma_sql = format!("PRAGMA table_info({});", tbl);
            let cols = engine
                .execute_query(&pragma_sql)
                .expect("PRAGMA table_info must succeed");
            assert!(
                cols.iter()
                    .any(|c| c.get("name").and_then(|n| n.as_str()) == Some("osquery_id")),
                "Table {} missing osquery_id column",
                tbl
            );
        }

        for (tbl, prefix) in [
            ("file_events", "osq_file_events_"),
            ("dns_events", "osq_dns_events_"),
            ("process_events", "osq_process_events_"),
            ("socket_events", "osq_socket_events_"),
            ("edr_threats", "osq_edr_threats_"),
        ] {
            let rows = engine
                .execute_query(&format!("SELECT osquery_id FROM {} LIMIT 5;", tbl))
                .expect("SELECT osquery_id must succeed");
            assert!(!rows.is_empty(), "Table {} should have rows", tbl);
            for r in rows {
                let oid = r.get("osquery_id").and_then(|v| v.as_str()).unwrap_or("");
                assert!(
                    oid.starts_with(prefix),
                    "Table {} osquery_id '{}' does not start with '{}'",
                    tbl,
                    oid,
                    prefix
                );
            }
        }
    }
}
