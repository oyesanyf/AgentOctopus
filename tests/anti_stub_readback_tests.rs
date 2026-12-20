//! Anti-Stub, Honest OS Read-Back & TCB Static CI Gate Tests (`tests/anti_stub_readback_tests.rs`).

use agent_octopus::security::active_sockets::query_live_os_process_sockets;
use agent_octopus::security::enforcement_posture::EnforcementTierStatus;
use agent_octopus::security::host_network_isolation::vpatch_boundary_enforcement_snapshot;
use agent_octopus::security::os_event_orchestrator::{
    OsEventOrchestrator, OsEventOrchestratorConfig,
};
use agent_octopus::security::siquery::{
    record_guard_etw_event, snapshot_live_file_events, snapshot_live_process_events,
    update_collector_status, CollectorStatus, SiqueryEngine, MAX_LIVE_FILE_EVENTS,
    MAX_LIVE_PROCESS_EVENTS,
};
use agent_octopus::web::api::{
    handle_adaptive_status, handle_anti_replicator_status, handle_breakout_guards_status,
    handle_kernel_patcher_status, handle_siquery_edr_status, handle_status, WebState,
};
use agent_octopus::web::static_files::INDEX_HTML;
use std::path::Path;

#[tokio::test]
async fn test_unprivileged_web_api_never_fabricates_ring0_or_enforced_os() {
    let state = WebState::default().with_isolated_anti_replicator_guards();
    let vpatch = vpatch_boundary_enforcement_snapshot();
    let kernel_stats = state.kernel_sentinel.stats();

    let status_raw = handle_status(&state);
    let kp_raw = handle_kernel_patcher_status(&state).await;
    let ar_raw = handle_anti_replicator_status(&state);
    let dwm_raw = handle_adaptive_status(&state);
    let bg_raw = handle_breakout_guards_status(&state);
    let (_, edr_raw) = handle_siquery_edr_status(&state, None, 5050);

    for (label, raw) in [
        ("/api/status", &status_raw),
        ("/api/kernel-patcher/status", &kp_raw),
        ("/api/anti-replicator/status", &ar_raw),
        ("/api/dwm/status", &dwm_raw),
        ("/api/breakout-guards/status", &bg_raw),
        ("/api/siquery/edr-status", &edr_raw),
    ] {
        assert!(
            !raw.contains("RING-0 KERNEL CLAMPED"),
            "{label} must never return hardcoded 'RING-0 KERNEL CLAMPED'"
        );
        assert!(
            !raw.contains("24/7 ACTIVE ENFORCEMENT"),
            "{label} must never return static '24/7 ACTIVE ENFORCEMENT'"
        );
        let parsed: serde_json::Value = serde_json::from_str(raw)
            .unwrap_or_else(|e| panic!("{label} must return valid JSON: {e}"));
        assert!(parsed.is_object(), "{label} must return JSON object");
    }

    let status_val: serde_json::Value = serde_json::from_str(&status_raw).expect("status json");
    let kp_val: serde_json::Value = serde_json::from_str(&kp_raw).expect("kp json");
    let ar_val: serde_json::Value = serde_json::from_str(&ar_raw).expect("ar json");
    let bg_val: serde_json::Value = serde_json::from_str(&bg_raw).expect("bg json");
    let edr_val: serde_json::Value = serde_json::from_str(&edr_raw).expect("edr json");

    if !kernel_stats.tier2_connected {
        assert_eq!(
            status_val["kernel_protection"]["tier2_ring0_driver"]["connected"],
            serde_json::json!(false),
            "/api/status must not report tier2_connected=true when OsoosiDriver is absent"
        );
        assert_eq!(
            edr_val["driver_attached"],
            serde_json::json!(false),
            "/api/siquery/edr-status must not report driver_attached=true without live driver"
        );
    }

    if vpatch.verified_live_filter_count == 0 {
        assert_eq!(
            vpatch.tier,
            EnforcementTierStatus::StandbyNeedsElevation,
            "vpatch snapshot with 0 verified live filters must report STANDBY_NEEDS_ELEVATION"
        );
        assert_eq!(
            kp_val["enforcement_tier"].as_str(),
            Some("STANDBY_NEEDS_ELEVATION"),
            "/api/kernel-patcher/status must report STANDBY_NEEDS_ELEVATION when vpatch_wfp == 0"
        );
        assert_eq!(
            edr_val["enforcement_tier"].as_str(),
            Some("STANDBY_NEEDS_ELEVATION"),
            "/api/siquery/edr-status must report STANDBY_NEEDS_ELEVATION when vpatch_wfp == 0"
        );
        assert_eq!(
            ar_val["enforcement_tier"].as_str(),
            Some("ENFORCED_IN_PROCESS"),
            "/api/anti-replicator/status must report ENFORCED_IN_PROCESS (never ENFORCED_OS) when vpatch_wfp == 0"
        );
        if !kernel_stats.tier2_connected {
            assert_eq!(
                status_val["os_isolation"]["overall_tier"].as_str(),
                Some("ENFORCED_IN_PROCESS"),
                "/api/status os_isolation.overall_tier must not claim ENFORCED_OS when vpatch_wfp == 0"
            );
            assert_eq!(
                bg_val["enforcement_tier"].as_str(),
                Some("ENFORCED_IN_PROCESS"),
                "/api/breakout-guards/status must not claim ENFORCED_OS when vpatch_wfp == 0"
            );
        }
    }
}

#[test]
fn test_siquery_and_sockets_zero_synthetic_placeholders_and_literal_sql_isolation() {
    // 1. Live OS sockets must never emit synthetic direction="NONE" or state="RUNNING" rows
    let sock_rows = query_live_os_process_sockets();
    for row in &sock_rows {
        assert_ne!(
            row.direction, "NONE",
            "process_open_sockets must emit 0 direction == 'NONE' placeholder rows: {:?}",
            row
        );
        assert_ne!(
            row.state, "RUNNING",
            "process_open_sockets must emit 0 state == 'RUNNING' placeholder rows: {:?}",
            row
        );
    }

    let engine = SiqueryEngine::new();

    // 2. `proxies` must emit 0 synthetic DIRECT fallback rows (with empty URL + enabled=false)
    let proxy_res = engine
        .execute_query_with_status("SELECT url, protocol, exceptions, enabled FROM proxies;")
        .expect("proxies query must succeed");
    for row in &proxy_res.rows {
        let is_synthetic_direct = row["url"].as_str().unwrap_or("").is_empty()
            && row["protocol"].as_str() == Some("DIRECT")
            && row["enabled"].as_str() == Some("false");
        assert!(
            !is_synthetic_direct,
            "proxies must emit 0 synthetic DIRECT fallback rows: {:?}",
            row
        );
    }

    // 3. `suid_binaries` on Windows must report UnsupportedOs
    #[cfg(windows)]
    {
        let suid_res = engine
            .execute_query_with_status("SELECT * FROM suid_binaries;")
            .expect("suid_binaries query must succeed");
        assert!(suid_res.rows.is_empty());
        assert_eq!(
            suid_res
                .collector_statuses
                .iter()
                .find(|r| r.table_name == "suid_binaries")
                .map(|r| r.status),
            Some(CollectorStatus::UnsupportedOs),
            "suid_binaries on Windows must report CollectorStatus::UnsupportedOs"
        );
    }

    // 4. SQL string literals in WHERE must NOT invoke unrelated collectors
    let lit_res = engine
        .execute_query_with_status(
            "SELECT pid, name FROM processes WHERE cmdline LIKE '%proxies%' LIMIT 8;",
        )
        .expect("processes LIKE '%proxies%' query must succeed");
    assert!(
        lit_res
            .collector_statuses
            .iter()
            .any(|r| r.table_name == "processes"),
        "processes collector should run for FROM processes"
    );
    assert!(
        !lit_res
            .collector_statuses
            .iter()
            .any(|r| r.table_name == "proxies"),
        "SQL string literal '%proxies%' in WHERE must NOT trigger unrelated proxies collector: {:?}",
        lit_res.collector_statuses
    );
}

#[test]
fn test_orchestrator_surfaces_unprivileged_collectors_in_degraded_collectors() {
    let state = WebState::default().with_isolated_anti_replicator_guards();
    let deps = state.orchestrator_deps();

    update_collector_status(
        "shimcache",
        CollectorStatus::Unprivileged,
        0,
        "Unprivileged readback test",
    );

    let orch = OsEventOrchestrator::new(OsEventOrchestratorConfig {
        tick_budget_ms: 60_000,
        ..Default::default()
    });
    let report = orch.tick_once_at(&deps, 1_760_100_000);
    let status = orch.status();

    assert!(
        report
            .degraded_collectors
            .iter()
            .any(|name| name == "shimcache"),
        "OsEventTickReport.degraded_collectors must surface CollectorStatus::Unprivileged collectors: {:?}",
        report.degraded_collectors
    );
    assert!(
        status
            .degraded_collectors
            .iter()
            .any(|rec| rec.table_name == "shimcache" && rec.status == CollectorStatus::Unprivileged),
        "OsEventOrchestratorStatus.degraded_collectors must retain CollectorStatus::Unprivileged record: {:?}",
        status.degraded_collectors
    );
}

#[test]
fn test_static_ci_anti_stub_tcb_delegation_and_ui_hygiene() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));

    for rel in [
        "src/harness.rs",
        "src/cli/proxy.rs",
        "src/security/graduated_killswitch.rs",
        "src/security/host_network_isolation.rs",
        "src/security/wasm_tier1.rs",
    ] {
        let src = std::fs::read_to_string(root.join(rel))
            .unwrap_or_else(|e| panic!("failed reading {rel}: {e}"));
        assert!(
            src.contains("agent_octopus_containment_kernel"),
            "TCB PEP `{rel}` must directly use `agent_octopus_containment_kernel`"
        );
    }

    assert!(
        !INDEX_HTML.contains(r#"href="/api/"#),
        "Static UI must have zero bare <a href=\"/api/...\"> unauthenticated downloads"
    );
    assert!(
        !INDEX_HTML.contains("RING-0 KERNEL CLAMPED"),
        "Static UI must have zero hardcoded 'RING-0 KERNEL CLAMPED' claims"
    );
    assert!(
        !INDEX_HTML.contains("24/7 ACTIVE ENFORCEMENT"),
        "Static UI must have zero hardcoded '24/7 ACTIVE ENFORCEMENT' claims"
    );
}

#[test]
fn test_record_guard_etw_file_routes_to_live_file_events_not_process_events() {
    let before_proc = snapshot_live_process_events(MAX_LIVE_PROCESS_EVENTS).len();
    let unique_detail = format!(
        "provider=etw_file path=C:\\temp\\ao_gate2_etw_{}.txt",
        std::process::id()
    );
    assert!(record_guard_etw_event(
        4949,
        "etw_file",
        &unique_detail,
        1_760_300_000,
    ));

    let files = snapshot_live_file_events(MAX_LIVE_FILE_EVENTS);
    assert!(
        files
            .iter()
            .any(|f| f.pid == 4949 && f.target_path == unique_detail),
        "record_guard_etw_event('etw_file', ...) must route to LIVE_FILE_EVENTS"
    );

    let after_proc = snapshot_live_process_events(MAX_LIVE_PROCESS_EVENTS).len();
    assert_eq!(
        after_proc, before_proc,
        "record_guard_etw_event('etw_file', ...) must NOT push into LIVE_PROCESS_EVENTS"
    );
}
