//! Black-box Acceptance & Regression Tests for Native Siquery OS Collectors (R1 / M1).
//!
//! Verifies:
//! - All native OS collector tables (`processes`, `services`, `drivers`, `autoruns`,
//!   `scheduled_tasks`, `firewall_rules`, `defender_status`, `proxies`, `routes`,
//!   `arp_cache`, `dns_cache`, `authenticodes`, `shimcache`, `network_interfaces`,
//!   `os_version`, `pipes`, `certificates`, `process_memory_map`, `user_accounts`,
//!   `logged_in_users`, `collector_health`) return real host rows or honest empty +
//!   `degraded`/`unprivileged`/`unsupported_os` status with zero fake fallbacks.
//! - `drivers` BYOVD cross-checking & catalog-signed inbox Windows driver verification,
//!   and honest `authenticodes` verification (never hardcoded `"trusted"`).
//! - Quadruple read-only SQL enforcement & `sqlite_master` lazy non-population.
//! - Bounded ring buffer capacities under overflow pushes.
//! - Deterministic `osquery_id` (`osq_<table>_<16hex>`) across all 14 event/telemetry tables,
//!   invariant across repeated queries and ring buffer shifts.
//! - `wire_default_lineage_hooks` + `FileLineageTracker`, `DlpLineageEngine`, and
//!   `PersistenceWatchdog` live population of `file_events` and `open_files`.

use std::collections::HashSet;
use std::sync::{Arc, Mutex};

use agent_octopus::arm::kernel_sentinel_arm::match_byovd_vulnerable_driver;
use agent_octopus::security::agent_hooks::{
    record_interception_event, AgentInterceptionEvent, GLOBAL_CORRELATOR,
};
use agent_octopus::security::artemis_dfir::{
    record_forensic_events, record_liveness_events, record_mcp_connectors,
    record_persistence_findings, AbiboDirection, ArtemisForensicEvent, ForensicArtifactKind,
    ForensicSeverity, LivenessEventRecord, McpConnectorAuditEntry, PersistenceArtifactFinding,
};
use agent_octopus::security::circumvention::DynamicDenialSignal;
use agent_octopus::security::dlp_lineage::{
    ClassificationLattice, DlpLineageEngine, PolicyLattice,
};
use agent_octopus::security::exec_sensor::{record_exec_event, ExecEvent};
use agent_octopus::security::file_lineage::FileLineageTracker;
use agent_octopus::security::persistence_watchdog::{
    PersistenceEntry, PersistenceSurfaceKind, PersistenceWatchdog,
};
use agent_octopus::security::semantic_command::PrivilegeEquivalenceClass;
use agent_octopus::security::semantic_dlp::{
    record_semantic_dlp_event, SemanticDlpRecord, SemanticEntityKind,
};
#[cfg(windows)]
use agent_octopus::security::siquery::collect_live_windows_drivers;
use agent_octopus::security::siquery::{
    compute_stable_osquery_id, record_live_dns_event, record_live_edr_threat,
    record_live_file_event, record_live_process_event, record_live_socket_event,
    wire_default_lineage_hooks, DnsEventRecord, EdrThreatRecord, FileEventRecord,
    ProcessEventRecord, SiqueryEngine, SocketEventRecord, LIVE_DNS_EVENTS, LIVE_EDR_THREATS,
    LIVE_FILE_EVENTS, LIVE_PROCESS_EVENTS, LIVE_SOCKET_EVENTS, MAX_LIVE_DNS_EVENTS,
    MAX_LIVE_EDR_THREATS, MAX_LIVE_FILE_EVENTS, MAX_LIVE_PROCESS_EVENTS, MAX_LIVE_SOCKET_EVENTS,
};

static RING_TEST_MUTEX: Mutex<()> = Mutex::new(());

fn is_16_lower_hex(s: &str) -> bool {
    s.len() == 16
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[test]
fn test_native_collector_tables_and_honest_collector_health() {
    let engine = SiqueryEngine::new();

    let native_tables = [
        "processes",
        "services",
        "drivers",
        "autoruns",
        "scheduled_tasks",
        "firewall_rules",
        "defender_status",
        "proxies",
        "routes",
        "arp_cache",
        "dns_cache",
        "authenticodes",
        "shimcache",
        "network_interfaces",
        "os_version",
        "pipes",
        "certificates",
        "process_memory_map",
        "user_accounts",
        "logged_in_users",
    ];

    let valid_statuses = ["ok", "degraded", "unprivileged", "unsupported_os"];

    for table in native_tables {
        let sql = format!("SELECT * FROM {table} LIMIT 32;");
        let res = engine
            .execute_query_with_status(&sql)
            .unwrap_or_else(|e| panic!("Query `{sql}` failed: {e}"));

        let health_rows = engine
            .execute_query(&format!(
                "SELECT table_name, status, row_count, reason FROM collector_health WHERE table_name = '{table}';"
            ))
            .expect("collector_health query must succeed");
        assert!(
            !health_rows.is_empty(),
            "collector_health missing entry for `{table}`"
        );
        let status_str = health_rows[0]["status"].as_str().unwrap_or("");
        assert!(
            valid_statuses.contains(&status_str),
            "Invalid collector_health status `{status_str}` for `{table}`"
        );

        #[cfg(not(windows))]
        {
            if !matches!(
                table,
                "processes"
                    | "network_interfaces"
                    | "os_version"
                    | "user_accounts"
                    | "logged_in_users"
            ) {
                let _ = res;
            }
        }

        #[cfg(windows)]
        {
            if table == "shimcache" {
                if status_str == "unprivileged" || status_str == "degraded" {
                    assert!(
                        res.rows.is_empty(),
                        "Unprivileged/degraded shimcache MUST return 0 rows (never fake cmd.exe), got {:?}",
                        res.rows
                    );
                } else {
                    assert_eq!(status_str, "ok");
                    // Real parsed AppCompatCache entries must have non-empty paths and never be a lone fake cmd.exe stub
                    for row in &res.rows {
                        assert!(!row["path"].as_str().unwrap_or("").is_empty());
                    }
                    if res.rows.len() == 1 {
                        assert_ne!(res.rows[0]["path"].as_str(), Some("cmd.exe"));
                    }
                }
            }

            if table == "proxies" && status_str == "ok" {
                for row in &res.rows {
                    if row["enabled"].as_str() == Some("false") {
                        assert_eq!(row["protocol"].as_str(), Some("DIRECT"));
                    }
                }
            }

            if table == "pipes" && status_str == "ok" {
                for row in &res.rows {
                    let name = row["name"].as_str().unwrap_or("");
                    assert!(
                        !name.contains("mcp-ipc-"),
                        "Synthetic placeholder pipe `{name}` must not exist"
                    );
                }
            }

            if matches!(
                table,
                "processes" | "os_version" | "services" | "drivers" | "network_interfaces"
            ) && status_str == "ok"
            {
                assert!(
                    !res.rows.is_empty(),
                    "Readable Windows table `{table}` with status=ok should return >= 1 real host row"
                );
            }
        }
    }

    // Also query collector_health directly and verify schema & non-empty status rows
    let all_health = engine
        .execute_query("SELECT table_name, status, row_count, reason, last_collected_unix FROM collector_health;")
        .expect("SELECT * FROM collector_health must succeed");
    assert!(!all_health.is_empty());
    for row in &all_health {
        let st = row["status"].as_str().unwrap_or("");
        assert!(
            valid_statuses.contains(&st),
            "Unexpected collector_health status `{st}`"
        );
    }

    // Verify 12-sweep audit preserves collector_status honesty
    let sweep = engine.run_siquery_edr_audit_sweep();
    assert_eq!(sweep["sweeps_executed"], 12);
    assert!(sweep["collector_status"]["collectors"].is_object());
    assert!(sweep["status"] == "ok" || sweep["status"] == "degraded");
}

#[test]
fn test_drivers_byovd_and_catalog_signed_authenticodes_honest() {
    // 1. BYOVD cross-check matcher rejects known vulnerable drivers and spares benign inbox drivers
    assert!(
        match_byovd_vulnerable_driver(Some(r"C:\Windows\System32\drivers\RTCore64.sys"), None)
            .is_some(),
        "Known BYOVD driver RTCore64.sys must match"
    );
    assert!(
        match_byovd_vulnerable_driver(Some(r"C:\Windows\System32\drivers\ntfs.sys"), None)
            .is_none(),
        "Inbox ntfs.sys must not false-positive as BYOVD"
    );

    #[cfg(windows)]
    {
        let engine = SiqueryEngine::new();
        let (live_drivers, drv_status, _) = collect_live_windows_drivers();
        let driver_rows = engine
            .execute_query("SELECT name, path, state, start_mode, signed FROM drivers;")
            .expect("drivers query must succeed");

        if drv_status == agent_octopus::security::siquery::CollectorStatus::Ok {
            assert!(!driver_rows.is_empty());
            assert!(!live_drivers.is_empty());

            // Verify inbox catalog-signed Windows drivers (ntfs.sys / tcpip.sys when present)
            // are recognized as signed="true" via file+catalog WinVerifyTrust verification.
            let sys_root =
                std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
            for inbox in ["ntfs.sys", "tcpip.sys"] {
                let disk_path = std::path::Path::new(&sys_root)
                    .join("System32")
                    .join("drivers")
                    .join(inbox);
                if disk_path.is_file() {
                    if let Some(row) = driver_rows.iter().find(|r| {
                        r["path"]
                            .as_str()
                            .unwrap_or("")
                            .to_ascii_lowercase()
                            .ends_with(inbox)
                    }) {
                        assert_eq!(
                            row["signed"].as_str(),
                            Some("true"),
                            "Inbox Windows driver `{}` should verify as catalog-signed `true`, got {:?}",
                            inbox,
                            row
                        );
                    }
                }
            }
        }

        // Authenticodes must never emit hardcoded `"trusted"` for our unsigned test binary
        let auth_rows = engine
            .execute_query("SELECT path, result, issuer_name, subject_name FROM authenticodes;")
            .expect("authenticodes query must succeed");
        if let Ok(cur_exe) = std::env::current_exe() {
            let cur_lc = cur_exe.to_string_lossy().to_ascii_lowercase();
            if let Some(self_row) = auth_rows
                .iter()
                .find(|r| r["path"].as_str().unwrap_or("").to_ascii_lowercase() == cur_lc)
            {
                assert_ne!(
                    self_row["result"].as_str(),
                    Some("trusted"),
                    "Unsigned test executable `{cur_lc}` must NEVER be hardcoded as trusted: {:?}",
                    self_row
                );
            }
        }
        for row in &auth_rows {
            let res = row["result"].as_str().unwrap_or("");
            assert!(
                matches!(
                    res,
                    "trusted" | "unsigned" | "untrusted" | "revoked" | "unreadable"
                ),
                "Unexpected authenticodes result `{res}`"
            );
            assert_ne!(
                row["path"].as_str().unwrap_or(""),
                r"C:\nonexistent\unsigned.exe"
            );
        }
    }
}

#[test]
fn test_quadruple_readonly_sql_and_sqlite_master_lazy_population() {
    let engine = SiqueryEngine::new();

    for forbidden in [
        "INSERT INTO processes (pid, name) VALUES (9999, 'evil');",
        "DROP TABLE processes;",
        "UPDATE processes SET name = 'evil';",
        "DELETE FROM processes;",
        "PRAGMA query_only = OFF;",
        "PRAGMA writable_schema(1);",
        "/* stealth */ INSERT INTO file_events (target_path) VALUES ('x');",
        "-- line comment\nDROP TABLE file_events;",
        "PRAGMA table_info(file_events; DROP TABLE processes);",
        "ATTACH DATABASE ':memory:' AS extra;",
    ] {
        let err = engine
            .execute_query(forbidden)
            .expect_err(&format!("Mutating SQL `{forbidden}` MUST be rejected"));
        assert!(
            err.contains("forbidden") || err.contains("denied") || err.contains("Mutating"),
            "Unexpected error message for `{forbidden}`: {err}"
        );
    }

    // Metadata query must succeed cleanly WITHOUT populating OS tables
    let meta = engine
        .execute_query_with_status(
            "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name;",
        )
        .expect("SELECT name FROM sqlite_master must succeed");
    assert!(
        meta.rows.len() >= 50,
        "Expected >= 50 tables in sqlite_master, got {}",
        meta.rows.len()
    );
    assert!(
        meta.collector_statuses.is_empty(),
        "sqlite_master metadata query must NOT trigger OS collectors"
    );

    let tbl_info = engine
        .execute_query("PRAGMA table_info(file_events);")
        .expect("PRAGMA table_info(file_events) must succeed");
    assert!(tbl_info
        .iter()
        .any(|c| c["name"].as_str() == Some("osquery_id")));
}

#[test]
fn test_bounded_ring_capacities_under_overflow() {
    let _guard = RING_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());

    for i in 0..(MAX_LIVE_FILE_EVENTS + 150) {
        record_live_file_event(FileEventRecord {
            osquery_id: String::new(),
            target_path: format!("C:\\tmp\\overflow_file_{i}.bin"),
            action: "WRITE".to_string(),
            pid: 9000 + (i as i64),
            process_name: "overflow_test.exe".to_string(),
            sha256: format!("{i:064x}"),
            time: 1_760_000_000 + (i as i64),
        });
    }
    assert!(LIVE_FILE_EVENTS.read().len() <= MAX_LIVE_FILE_EVENTS);

    for i in 0..(MAX_LIVE_DNS_EVENTS + 150) {
        record_live_dns_event(DnsEventRecord {
            osquery_id: String::new(),
            event_id: format!("dns-ovf-{i}"),
            domain: format!("host{i}.example.com"),
            record_type: "A".to_string(),
            resolved_data: "93.184.216.34".to_string(),
            ttl: 60,
            flags: 0,
            action: "NEW_DOMAIN".to_string(),
            shannon_entropy: 2.4,
            is_dga_suspect: false,
            is_non_allowlisted: false,
            timestamp_unix: 1_760_000_000 + (i as i64),
        });
    }
    assert!(LIVE_DNS_EVENTS.read().len() <= MAX_LIVE_DNS_EVENTS);

    for i in 0..(MAX_LIVE_PROCESS_EVENTS + 150) {
        record_live_process_event(ProcessEventRecord {
            osquery_id: String::new(),
            event_id: format!("proc-ovf-{i}"),
            action: "SPAWN".to_string(),
            pid: 10_000 + (i as i64),
            ppid: 1,
            name: "worker.exe".to_string(),
            path: "C:\\tools\\worker.exe".to_string(),
            cmdline: format!("worker.exe --id {i}"),
            uid: 1000,
            exit_code: None,
            timestamp_ns: 1_760_000_000_000_000_000 + (i as i64),
        });
    }
    assert!(LIVE_PROCESS_EVENTS.read().len() <= MAX_LIVE_PROCESS_EVENTS);

    for i in 0..(MAX_LIVE_SOCKET_EVENTS + 150) {
        record_live_socket_event(SocketEventRecord {
            osquery_id: String::new(),
            event_id: format!("sock-ovf-{i}"),
            action: "OUTBOUND_NEW".to_string(),
            pid: 10_000 + (i as i64),
            process_name: "worker.exe".to_string(),
            image_path: "C:\\tools\\worker.exe".to_string(),
            local_port: 40_000 + ((i % 20_000) as i64),
            remote_address: "93.184.216.34".to_string(),
            remote_port: 443,
            direction: "OUTGOING".to_string(),
            state: "ESTABLISHED".to_string(),
            alert_reason: String::new(),
            timestamp_unix: 1_760_000_000 + (i as i64),
        });
    }
    assert!(LIVE_SOCKET_EVENTS.read().len() <= MAX_LIVE_SOCKET_EVENTS);

    for i in 0..(MAX_LIVE_EDR_THREATS + 150) {
        record_live_edr_threat(EdrThreatRecord {
            osquery_id: String::new(),
            threat_id: format!("thr-ovf-{i}"),
            timestamp: "2026-12-20T00:00:00Z".to_string(),
            name: "overflow_probe".to_string(),
            severity: "low".to_string(),
            process_name: "worker.exe".to_string(),
            pid: 10_000 + (i as i64),
            action: "OBSERVED".to_string(),
            hash: format!("{i:064x}"),
        });
    }
    assert!(LIVE_EDR_THREATS.read().len() <= MAX_LIVE_EDR_THREATS);
}

#[test]
fn test_all_14_event_telemetry_tables_deterministic_osquery_id_across_shifts() {
    let _guard = RING_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());

    // Populate deterministic entries into ALL 14 event/telemetry tables
    let expected_file_id = compute_stable_osquery_id(
        "file_events",
        &[
            "C:\\tmp\\m4_stable_event.txt",
            "READ_ALLOWED",
            "5511",
            "m4_proc.exe",
            "m4sha",
            "1760000111",
        ],
    );
    record_live_file_event(FileEventRecord {
        osquery_id: String::new(),
        target_path: "C:\\tmp\\m4_stable_event.txt".to_string(),
        action: "READ_ALLOWED".to_string(),
        pid: 5511,
        process_name: "m4_proc.exe".to_string(),
        sha256: "m4sha".to_string(),
        time: 1_760_000_111,
    });
    record_live_dns_event(DnsEventRecord {
        osquery_id: String::new(),
        event_id: "m4-dns-1".to_string(),
        domain: "api.github.com".to_string(),
        record_type: "A".to_string(),
        resolved_data: "140.82.113.6".to_string(),
        ttl: 60,
        flags: 0,
        action: "NEW_DOMAIN".to_string(),
        shannon_entropy: 2.5,
        is_dga_suspect: false,
        is_non_allowlisted: false,
        timestamp_unix: 1_760_000_111,
    });
    record_live_process_event(ProcessEventRecord {
        osquery_id: String::new(),
        event_id: "m4-proc-1".to_string(),
        action: "SPAWN".to_string(),
        pid: 5511,
        ppid: 1,
        name: "m4_proc.exe".to_string(),
        path: "C:\\tools\\m4_proc.exe".to_string(),
        cmdline: "m4_proc.exe --ok".to_string(),
        uid: 1000,
        exit_code: None,
        timestamp_ns: 1_760_000_111_000_000_000,
    });
    record_live_socket_event(SocketEventRecord {
        osquery_id: String::new(),
        event_id: "m4-sock-1".to_string(),
        action: "OUTBOUND_NEW".to_string(),
        pid: 5511,
        process_name: "m4_proc.exe".to_string(),
        image_path: "C:\\tools\\m4_proc.exe".to_string(),
        local_port: 55110,
        remote_address: "140.82.113.6".to_string(),
        remote_port: 443,
        direction: "OUTGOING".to_string(),
        state: "ESTABLISHED".to_string(),
        alert_reason: String::new(),
        timestamp_unix: 1_760_000_111,
    });
    record_exec_event(ExecEvent::new_start(
        5511,
        1,
        "C:\\tools\\m4_proc.exe".to_string(),
        "m4_proc.exe --ok".to_string(),
        Some(1000),
        Some(1000),
    ));
    record_interception_event(AgentInterceptionEvent {
        event_id: "m4-int-1".to_string(),
        timestamp_utc: "2026-12-20T00:00:00Z".to_string(),
        agent: "cursor".to_string(),
        event_type: "PreToolUse".to_string(),
        tool_name: Some("read_file".to_string()),
        command: None,
        file_path: Some("README.md".to_string()),
        session_id: Some("m4-sess".to_string()),
        allowed: true,
        rationale: "Benign workspace read".to_string(),
        denied_by_layer: None,
        duration_us: 10,
    });
    GLOBAL_CORRELATOR.record_denial(DynamicDenialSignal::new(
        "m4-circ-1",
        "m4-sess",
        Some(1),
        5511,
        "cargo --version",
        PrivilegeEquivalenceClass::UnprivilegedStandard,
        Some(0),
        false,
        None,
        std::time::Instant::now(),
    ));
    record_semantic_dlp_event(SemanticDlpRecord {
        event_id: "m4-dlp-1".to_string(),
        timestamp_utc: "2026-12-20T00:00:00Z".to_string(),
        kind: SemanticEntityKind::PersonName,
        classification: ClassificationLattice::Public,
        policy: PolicyLattice::Monitor,
        snippet: "public note".to_string(),
        confidence: 0.4,
        source_label: "m4_readme".to_string(),
    });
    record_live_edr_threat(EdrThreatRecord {
        osquery_id: String::new(),
        threat_id: "m4-thr-1".to_string(),
        timestamp: "2026-12-20T00:00:00Z".to_string(),
        name: "m4_baseline_check".to_string(),
        severity: "info".to_string(),
        process_name: "m4_proc.exe".to_string(),
        pid: 5511,
        action: "OBSERVED".to_string(),
        hash: "0011".to_string(),
    });
    record_forensic_events(&[ArtemisForensicEvent {
        timestamp_utc: "2026-12-20T00:00:00Z".to_string(),
        timestamp_unix: 1_760_000_111,
        artifact: ForensicArtifactKind::Prefetch,
        direction: AbiboDirection::Telemetry,
        severity: ForensicSeverity::Info,
        principal: "m4_proc.exe".to_string(),
        path_or_uri: "C:\\tools\\m4_proc.exe".to_string(),
        summary: "Benign m4 telemetry".to_string(),
        sha256: None,
        indicators: Vec::new(),
        raw_source: "m4_test".to_string(),
    }]);
    record_persistence_findings(&[PersistenceArtifactFinding {
        os_family: "windows".to_string(),
        category: "run_key".to_string(),
        name: "m4_benign_app".to_string(),
        command_or_path: "C:\\Program Files\\Benign\\app.exe".to_string(),
        suspicious: false,
        reason: "Clean".to_string(),
        sha256: None,
    }]);
    record_liveness_events(&[LivenessEventRecord {
        epoch: 1,
        state: "ACTIVE".to_string(),
        idle_secs: 5,
        event_horizon_reason: "m4_heartbeat".to_string(),
        timestamp_utc: "2026-12-20T00:00:00Z".to_string(),
        timestamp_unix: 1_760_000_111,
    }]);
    record_mcp_connectors(&[McpConnectorAuditEntry {
        config_source: "mcp.json".to_string(),
        server_name: "m4-docs".to_string(),
        command_or_url: "http://127.0.0.1:8080/mcp".to_string(),
        write_capable: false,
        has_inline_secret: false,
        risk_notes: "Safe local docs MCP".to_string(),
    }]);

    let engine = SiqueryEngine::new();
    let table_prefixes = [
        ("file_events", "osq_file_events_"),
        ("live_file_events", "osq_file_events_"),
        ("dns_events", "osq_dns_events_"),
        ("process_events", "osq_process_events_"),
        ("socket_events", "osq_socket_events_"),
        ("exec_events", "osq_exec_events_"),
        ("agent_interceptions", "osq_agent_interceptions_"),
        ("circumvention_events", "osq_circumvention_events_"),
        ("dlp_semantic_events", "osq_dlp_semantic_events_"),
        ("edr_threats", "osq_edr_threats_"),
        (
            "artemis_forensic_timeline",
            "osq_artemis_forensic_timeline_",
        ),
        (
            "artemis_persistence_artifacts",
            "osq_artemis_persistence_artifacts_",
        ),
        ("artemis_liveness_events", "osq_artemis_liveness_events_"),
        ("artemis_mcp_connectors", "osq_artemis_mcp_connectors_"),
    ];

    let mut first_pass_ids: Vec<(String, Vec<String>)> = Vec::new();
    for (tbl, prefix) in table_prefixes {
        let rows = engine
            .execute_query(&format!("SELECT osquery_id FROM {tbl};"))
            .unwrap_or_else(|e| panic!("Query {tbl} failed: {e}"));
        assert!(!rows.is_empty(), "Table `{tbl}` must contain >= 1 row");
        let mut ids = Vec::with_capacity(rows.len());
        for r in &rows {
            let oid = r["osquery_id"].as_str().unwrap_or("");
            assert!(
                oid.starts_with(prefix),
                "Table `{tbl}` osquery_id `{oid}` missing prefix `{prefix}`"
            );
            let hex_part = &oid[prefix.len()..];
            assert!(
                is_16_lower_hex(hex_part),
                "Table `{tbl}` osquery_id `{oid}` tail `{hex_part}` is not 16 lowercase hex chars"
            );
            ids.push(oid.to_string());
        }
        first_pass_ids.push((tbl.to_string(), ids));
    }

    // Query again: every osquery_id MUST be identical across repeated queries
    for (tbl, expected_ids) in &first_pass_ids {
        let rows = engine
            .execute_query(&format!("SELECT osquery_id FROM {tbl};"))
            .expect("second query must succeed");
        let second_ids: Vec<String> = rows
            .iter()
            .map(|r| r["osquery_id"].as_str().unwrap_or("").to_string())
            .collect();
        assert_eq!(
            &second_ids, expected_ids,
            "Table `{tbl}` osquery_id changed across repeated queries"
        );
    }

    // Push additional records to shift ring indices, then confirm our target file_events osquery_id is unchanged
    for idx in 0..5 {
        record_live_file_event(FileEventRecord {
            osquery_id: String::new(),
            target_path: format!("C:\\tmp\\m4_shift_{idx}.txt"),
            action: "WRITE".to_string(),
            pid: 6000 + idx,
            process_name: "shifter.exe".to_string(),
            sha256: format!("shift{idx}"),
            time: 1_760_000_200 + idx,
        });
    }
    let shifted_rows = engine
        .execute_query(
            "SELECT osquery_id FROM file_events WHERE target_path = 'C:\\tmp\\m4_stable_event.txt';",
        )
        .expect("shifted file_events query must succeed");
    let shifted_set: HashSet<&str> = shifted_rows
        .iter()
        .filter_map(|r| r["osquery_id"].as_str())
        .collect();
    assert!(
        shifted_set.contains(expected_file_id.as_str()),
        "Expected deterministic osquery_id `{expected_file_id}` to survive ring buffer shift, got {:?}",
        shifted_set
    );
}

#[test]
fn test_lineage_hooks_and_watchdog_populate_file_events_and_open_files() {
    let _guard = RING_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());

    let file_lineage = Arc::new(FileLineageTracker::default());
    let dlp_lineage = Arc::new(DlpLineageEngine::new());
    let persistence_watchdog = Arc::new(PersistenceWatchdog::new());

    wire_default_lineage_hooks(
        Arc::clone(&file_lineage),
        Arc::clone(&dlp_lineage),
        Arc::clone(&persistence_watchdog),
    );

    // 1. Trigger FileLineageTracker::record_file_ingest (non-egressable model weights)
    file_lineage.record_file_ingest(
        r"C:\tmp\m4_hook_weights.gguf",
        b"GGUF_M4_HOOK_BYTES",
        "m4_lineage_agent",
        "local_test",
        false,
    );

    // 2. Trigger DlpLineageEngine::tag_non_egressable_path
    let tagged = dlp_lineage.tag_non_egressable_path(r"C:\tmp\m4_hook_key.pem", "deadbeef01");
    assert!(tagged.is_some());

    // 3. Trigger PersistenceWatchdog::diff_entries (baseline then Added entry)
    let base_entry = PersistenceEntry::new(
        PersistenceSurfaceKind::WindowsRunKey,
        "m4_base_item",
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
        r"C:\Program Files\Benign\helper.exe",
    );
    let _ = persistence_watchdog.diff_entries(&[base_entry.clone()]);
    let added_entry = PersistenceEntry::new(
        PersistenceSurfaceKind::WindowsRunKey,
        "m4_added_item",
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
        "powershell.exe -enc ZQBjAGgAbwA=",
    );
    let drift_report = persistence_watchdog.diff_entries(&[base_entry, added_entry]);
    assert_eq!(drift_report.added_count, 1);

    let engine = SiqueryEngine::new();
    let file_rows = engine
        .execute_query("SELECT osquery_id, target_path, action FROM file_events;")
        .expect("file_events query must succeed");
    assert!(!file_rows.is_empty());
    for row in &file_rows {
        let oid = row["osquery_id"].as_str().unwrap_or("");
        assert!(
            oid.starts_with("osq_file_events_")
                && is_16_lower_hex(&oid["osq_file_events_".len()..]),
            "Invalid file_events osquery_id `{oid}`"
        );
    }
    assert!(
        file_rows.iter().any(|r| {
            r["target_path"]
                .as_str()
                .unwrap_or("")
                .to_ascii_lowercase()
                .contains("m4_hook_weights.gguf")
        }),
        "file_events should contain FileLineageTracker ingested artifact"
    );
    assert!(
        file_rows.iter().any(|r| {
            r["action"].as_str() == Some("NON_EGRESSABLE_TAGGED")
                && r["target_path"]
                    .as_str()
                    .unwrap_or("")
                    .to_ascii_lowercase()
                    .contains("m4_hook_key.pem")
        }),
        "file_events should contain DlpLineageEngine non-egressable tag event"
    );
    assert!(
        file_rows.iter().any(|r| {
            r["action"].as_str() == Some("PERSISTENCE_ADDED")
                && r["target_path"]
                    .as_str()
                    .unwrap_or("")
                    .contains("m4_added_item")
        }),
        "file_events should contain PersistenceWatchdog Added drift event"
    );

    let open_rows = engine
        .execute_query("SELECT pid, path FROM open_files;")
        .expect("open_files query must succeed");
    assert!(
        open_rows.iter().any(|r| {
            r["path"]
                .as_str()
                .unwrap_or("")
                .to_ascii_lowercase()
                .contains("m4_hook_weights.gguf")
        }),
        "open_files should reflect wired FileLineageTracker non-egressable path"
    );
    assert!(
        open_rows
            .iter()
            .any(|r| { r["path"].as_str().unwrap_or("").contains("dlp-artifact:") }),
        "open_files should reflect wired DlpLineageEngine artifact"
    );
}

#[test]
fn test_gate2_readonly_sql_bypass_probes() {
    let engine = SiqueryEngine::new();

    // 1. Multi-statement attempts: must be rejected and must NOT drop/mutate `processes`
    for multi in [
        "SELECT 1 AS ok; DROP TABLE processes;",
        "SELECT 1 AS ok; INSERT INTO processes (pid, name) VALUES (9999, 'evil');",
        "SELECT 1; /* c */ DROP TABLE processes;",
    ] {
        let multi_res = engine.execute_query(multi);
        assert!(
            multi_res.is_err(),
            "Multi-statement SQL `{multi}` MUST be rejected, got {:?}",
            multi_res
        );
    }
    // Verify processes table still exists and returns real rows afterwards
    let proc_after = engine
        .execute_query("SELECT COUNT(*) AS cnt FROM processes;")
        .expect("processes table must remain intact after multi-statement probe");
    assert!(proc_after[0]["cnt"].as_i64().unwrap_or(0) > 0);

    // 2. Read-only CTE must succeed; writable CTEs must fail
    let ro_cte = engine
        .execute_query("WITH x AS (SELECT 42 AS v) SELECT v FROM x;")
        .expect("read-only CTE must succeed");
    assert_eq!(ro_cte[0]["v"].as_i64(), Some(42));

    let rec_cte = engine
        .execute_query("WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM cnt WHERE x<4) SELECT x FROM cnt;")
        .expect("bounded recursive CTE must succeed");
    assert_eq!(rec_cte.len(), 4);

    for writable_cte in [
        "WITH x AS (INSERT INTO processes (pid, name) VALUES (9999, 'evil') RETURNING pid) SELECT * FROM x;",
        "WITH x AS (DELETE FROM processes RETURNING pid) SELECT * FROM x;",
        "WITH x AS (UPDATE processes SET name = 'evil' RETURNING pid) SELECT * FROM x;",
    ] {
        let res = engine.execute_query(writable_cte);
        assert!(
            res.is_err(),
            "Writable CTE `{writable_cte}` must be rejected, got {:?}",
            res
        );
    }

    // 3. VACUUM / REINDEX / PRAGMA mutations / ATTACH / carriage-return prefix bypass / EXPLAIN DML
    for forbidden in [
        "VACUUM;",
        "VACUUM",
        "VACUUM INTO 'evil.db';",
        "/* stealth */ VACUUM;",
        "REINDEX;",
        "REINDEX processes;",
        "-- comment\nREINDEX;",
        "PRAGMA case_sensitive_like = 1;",
        "PRAGMA case_sensitive_like(1);",
        "PRAGMA writable_schema(1);",
        "PRAGMA writable_schema = ON;",
        "PRAGMA main.writable_schema(1);",
        "PRAGMA /* sneaky */ query_only = OFF;",
        "ATTACH DATABASE ':memory:' AS a;",
        "ATTACH\rDATABASE ':memory:' AS a;",
        "INSERT\rINTO processes (pid, name) VALUES (1, 'x');",
        "DROP\rTABLE processes;",
        "EXPLAIN INSERT INTO processes (pid, name) VALUES (1, 'x');",
    ] {
        let res = engine.execute_query(forbidden);
        assert!(
            res.is_err(),
            "Forbidden SQL `{forbidden}` MUST be rejected, got {:?}",
            res
        );
    }

    // 4. Nested / unterminated block comments
    for bad_comment in [
        "/* unterminated comment",
        "/* outer /* inner */ DROP TABLE processes;",
        "/* outer /* inner */ SELECT 1; */",
    ] {
        let res = engine.execute_query(bad_comment);
        assert!(
            res.is_err(),
            "Malformed/hostile comment SQL `{bad_comment}` MUST fail, got {:?}",
            res
        );
    }
    // Trailing unterminated comment after SELECT 1 (SQLite treats `/* ...` to EOF as comment):
    // ensure it only evaluates SELECT 1 or errors, and never drops/mutates anything.
    if let Ok(rows) = engine.execute_query("SELECT 1 AS v /* unterminated") {
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["v"].as_i64(), Some(1));
    }

    // 5. load_extension / fts3_tokenizer probes
    let load_ext_res = engine.execute_query("SELECT load_extension('kernel32.dll');");
    assert!(
        load_ext_res.is_err(),
        "load_extension MUST be rejected, got {:?}",
        load_ext_res
    );

    // 1-arg fts3_tokenizer must never leak a raw C pointer blob (must either error or return Null)
    match engine.execute_query("SELECT fts3_tokenizer('simple') AS tok;") {
        Err(_) => {}
        Ok(rows) => {
            assert_eq!(rows.len(), 1);
            assert!(
                rows[0]["tok"].is_null(),
                "1-arg fts3_tokenizer must NOT return a pointer blob, got {:?}",
                rows
            );
        }
    }
    // 2-arg fts3_tokenizer (arbitrary pointer registration) MUST fail
    let fts3_two_arg =
        engine.execute_query("SELECT fts3_tokenizer('simple', X'0000000000000000');");
    assert!(
        fts3_two_arg.is_err(),
        "2-arg fts3_tokenizer MUST be rejected, got {:?}",
        fts3_two_arg
    );
}

#[test]
fn test_gate2_domain_entropy_and_allowlist_boundaries() {
    use agent_octopus::security::siquery::{
        compute_domain_entropy, is_dga_domain, is_domain_non_allowlisted,
    };

    // Empty and dot-only inputs
    assert_eq!(compute_domain_entropy(""), 0.0);
    assert_eq!(compute_domain_entropy("."), 0.0);
    assert_eq!(compute_domain_entropy("..."), 0.0);
    assert!(!is_dga_domain(""));
    assert!(!is_dga_domain("..."));
    assert!(!is_domain_non_allowlisted("", &["example.com".to_string()]));

    // Trailing dots normalized cleanly
    let e_base = compute_domain_entropy("xk9q2m8z7p4v1w3n.top");
    let e_dot = compute_domain_entropy("xk9q2m8z7p4v1w3n.top.");
    assert!((e_base - e_dot).abs() < 1e-9);
    assert!(e_base.is_finite() && (0.0..=8.0).contains(&e_base));
    assert!(is_dga_domain("xk9q2m8z7p4v1w3n.top."));

    // Excluded local / arpa / localhost domains even with high-entropy labels
    assert!(!is_dga_domain("localhost"));
    assert!(!is_dga_domain("LOCALHOST."));
    assert!(!is_dga_domain("xk9q2m8z7p4v1w3n.localhost"));
    assert!(!is_dga_domain("xk9q2m8z7p4v1w3n.local"));
    assert!(!is_dga_domain("xk9q2m8z7p4v1w3n.in-addr.arpa"));
    assert!(!is_dga_domain("xk9q2m8z7p4v1w3n.ip6.arpa."));

    let allowlist = vec!["*.github.com".to_string(), "example.org.".to_string()];
    assert!(!is_domain_non_allowlisted("localhost", &allowlist));
    assert!(!is_domain_non_allowlisted("LOCALHOST.", &allowlist));
    assert!(!is_domain_non_allowlisted(
        "1.0.0.127.in-addr.arpa.",
        &allowlist
    ));
    assert!(!is_domain_non_allowlisted("myhost.local", &allowlist));
    assert!(!is_domain_non_allowlisted("printer.lan", &allowlist));
    assert!(!is_domain_non_allowlisted("api.github.com.", &allowlist));
    assert!(!is_domain_non_allowlisted("example.org", &allowlist));
    assert!(is_domain_non_allowlisted("notgithub.com", &allowlist));

    // Single-label and Punycode / non-ASCII domains
    let e_single = compute_domain_entropy("abcdefghijklmno");
    assert!(e_single.is_finite() && e_single >= 3.80);
    assert!(is_dga_domain("abcdefghijklmno"));

    let e_puny = compute_domain_entropy("xn--bcher-kva123456789.example");
    assert!(e_puny.is_finite() && (0.0..=8.0).contains(&e_puny));

    let e_utf8 = compute_domain_entropy("üäöüßéèêëàáâãäå.com");
    assert!(e_utf8.is_finite() && (0.0..=8.0).contains(&e_utf8));
}

#[cfg(windows)]
#[test]
fn test_gate2_catalog_signed_authenticodes_metadata_probe() {
    let engine = SiqueryEngine::new();
    let rows = engine
        .execute_query(
            "SELECT path, original_program_name, serial_number, issuer_name, subject_name, result \
             FROM authenticodes;",
        )
        .expect("authenticodes query must succeed");
    assert!(!rows.is_empty());

    let trusted_sys_rows: Vec<_> = rows
        .iter()
        .filter(|r| {
            let p = r["path"].as_str().unwrap_or("").to_ascii_lowercase();
            r["result"].as_str() == Some("trusted")
                && (p.contains("\\windows\\system32\\") || p.ends_with(".sys"))
        })
        .collect();
    let driver_sys_rows: Vec<_> = rows
        .iter()
        .filter(|r| {
            r["path"]
                .as_str()
                .unwrap_or("")
                .to_ascii_lowercase()
                .ends_with(".sys")
        })
        .collect();
    let blank_meta_count = trusted_sys_rows
        .iter()
        .filter(|r| {
            r["serial_number"].as_str().unwrap_or("").is_empty()
                || r["issuer_name"].as_str().unwrap_or("").is_empty()
                || r["subject_name"].as_str().unwrap_or("").is_empty()
        })
        .count();
    assert!(
        !trusted_sys_rows.is_empty(),
        "Expected >= 1 trusted inbox Windows binary/driver in authenticodes"
    );
    assert!(
        !driver_sys_rows.is_empty(),
        "Expected >= 1 Windows .sys driver in authenticodes"
    );
    assert_eq!(
        blank_meta_count, 0,
        "All trusted inbox Windows binaries/drivers must populate serial_number, issuer_name, and subject_name"
    );
}

#[test]
fn test_gate2_osquery_id_wraparound_and_sanitization() {
    let _guard = RING_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    use agent_octopus::security::siquery::SiqueryOutputFormat;

    // 1. Verify osquery_id is identical even after pushing > 2 * MAX_LIVE_FILE_EVENTS (full ring wrap-around)
    let probe_path = "C:\\tmp\\wraparound_probe_target.bin";
    let expected_id = compute_stable_osquery_id(
        "file_events",
        &[
            probe_path,
            "READ",
            "7777",
            "wrap_agent.exe",
            "deadbeef",
            "1760009999",
        ],
    );

    // Push past wrap-around twice, then re-record the exact same canonical event
    for i in 0..(MAX_LIVE_FILE_EVENTS * 2 + 17) {
        record_live_file_event(FileEventRecord {
            osquery_id: String::new(),
            target_path: format!("C:\\tmp\\wrap_noise_{i}.tmp"),
            action: "WRITE".to_string(),
            pid: 8000 + (i as i64),
            process_name: "noise.exe".to_string(),
            sha256: format!("{i:064x}"),
            time: 1_760_005_000 + (i as i64),
        });
    }
    record_live_file_event(FileEventRecord {
        osquery_id: String::new(),
        target_path: probe_path.to_string(),
        action: "READ".to_string(),
        pid: 7777,
        process_name: "wrap_agent.exe".to_string(),
        sha256: "deadbeef".to_string(),
        time: 1_760_009_999,
    });

    let engine = SiqueryEngine::new();
    let rows = engine
        .execute_query(
            "SELECT osquery_id FROM file_events WHERE target_path = 'C:\\tmp\\wraparound_probe_target.bin';",
        )
        .expect("file_events query must succeed");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["osquery_id"].as_str(), Some(expected_id.as_str()));

    // 2. Verify LogSanitizer + CSV pipe sanitization on ring events
    record_live_file_event(FileEventRecord {
        osquery_id: String::new(),
        target_path: "C:\\tmp\\pipe|evil\u{200B}\u{202E}<|im_start|>sk-1234567890abcdef1234567890"
            .to_string(),
        action: "WRITE".to_string(),
        pid: 7778,
        process_name: "san_probe|proc.exe".to_string(),
        sha256: "cafebabe".to_string(),
        time: 1_760_010_000,
    });

    let san_rows = engine
        .execute_query("SELECT target_path, process_name FROM file_events WHERE pid = 7778;")
        .expect("sanitized file_events query must succeed");
    assert_eq!(san_rows.len(), 1);
    let tp = san_rows[0]["target_path"].as_str().unwrap_or("");
    assert!(
        !tp.contains('\u{200B}'),
        "zero-width space must be stripped: {tp}"
    );
    assert!(
        !tp.contains('\u{202E}'),
        "bidi override must be stripped: {tp}"
    );
    assert!(
        !tp.contains("<|im_start|>"),
        "LLM delimiter must be defanged: {tp}"
    );
    assert!(
        !tp.contains("sk-1234567890abcdef1234567890"),
        "API key must be scrubbed: {tp}"
    );

    let csv = engine
        .execute_csv("SELECT target_path, process_name FROM file_events WHERE pid = 7778;")
        .expect("execute_csv must succeed");
    let data_line = csv.lines().nth(1).unwrap_or("");
    // CSV uses '|' as column delimiter; there should be exactly 1 '|' separating the 2 columns
    assert_eq!(
        data_line.matches('|').count(),
        1,
        "Pipe chars inside field values must be sanitized in execute_csv: `{data_line}`"
    );

    let json_fmt = engine
        .execute_query_formatted(
            "SELECT osquery_id FROM file_events WHERE pid = 7778;",
            SiqueryOutputFormat::Json,
        )
        .expect("execute_query_formatted(Json) must succeed");
    assert!(json_fmt.contains("osq_file_events_"));
}
