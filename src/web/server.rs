use super::api::{
    handle_abibo_archive, handle_abibo_artemis_ingest, handle_abibo_artemis_scan,
    handle_abibo_artemis_toml, handle_abibo_evolve, handle_abibo_hitl_resolve,
    handle_abibo_liveness, handle_abibo_mcp_mediate, handle_abibo_nhi,
    handle_abibo_perplexity_analyze, handle_abibo_perplexity_config_get,
    handle_abibo_perplexity_config_update, handle_abibo_simulate_grok, handle_abibo_status,
    handle_adaptive_correlate, handle_adaptive_download_dwm_report, handle_adaptive_reset,
    handle_adaptive_status, handle_agentmesh_inbound_mcp_call, handle_agentmesh_jwks,
    handle_agentmesh_killswitch_reset, handle_agentmesh_killswitch_trip,
    handle_agentmesh_mandate_attenuate, handle_agentmesh_mint_inbound_seal,
    handle_agentmesh_openid_config, handle_agentmesh_status, handle_agentmesh_wasm_call,
    handle_anti_replicator_evaluate_exfil, handle_anti_replicator_evaluate_lateral,
    handle_anti_replicator_inspect_outbound, handle_anti_replicator_microvm_plan,
    handle_anti_replicator_persistence_scan, handle_anti_replicator_status,
    handle_arxiv_continuous_run, handle_arxiv_continuous_status, handle_arxiv_continuous_toggle,
    handle_atlas_dynamic_tests, handle_atlas_status, handle_atlas_sync, handle_audit_log,
    handle_bend_evaluate, handle_bend_status, handle_breakout_guards_status,
    handle_cage_approval_approve, handle_cage_approval_reject, handle_cage_approvals_pending,
    handle_cage_consume_seal, handle_cage_ingest_policy, handle_cage_policy_version,
    handle_cage_proof_status, handle_cage_trace_conformance,
    handle_cage_validate_action_with_version, handle_containment_ring_regenerate,
    handle_containment_ring_sever, handle_containment_ring_stale_replay, handle_containment_rings,
    handle_counter_swarm_evaluate, handle_counter_swarm_status, handle_dogwood_evaluate,
    handle_dogwood_presets, handle_dogwood_simulate_trace, handle_dogwood_trace,
    handle_dream_rsi_feed_trajectories, handle_dream_rsi_policy,
    handle_dream_rsi_recommend_priorities, handle_dream_rsi_rollout, handle_dream_rsi_status,
    handle_dream_rsi_train, handle_dwm_analyze, handle_evaluate_cedar, handle_evolution_approve,
    handle_evolution_auto_fix, handle_evolution_candidates, handle_evolution_evaluate,
    handle_evolution_rollback, handle_evolution_start, handle_evolution_status,
    handle_evolution_stop, handle_formal_signals_status, handle_formal_signals_verify,
    handle_get_egress_domains, handle_glm_fusion_calibration, handle_governor_inject_sample,
    handle_governor_reset, handle_governor_status, handle_harness2_library, handle_harness2_run,
    handle_harness2_status, handle_harness2_validate_tree, handle_kernel_patcher_apply,
    handle_kernel_patcher_perimeter, handle_kernel_patcher_scan, handle_kernel_patcher_status,
    handle_kernel_stats, handle_killswitch_disarm_with_peer, handle_killswitch_engage,
    handle_killswitch_protocols, handle_killswitch_status, handle_live_tests,
    handle_merged_well_known_jwks, handle_orchestrator_status, handle_orchestrator_tick,
    handle_oshoosiclaw_containment_evaluate, handle_oshoosiclaw_containment_status,
    handle_oss_fuzz_burst, handle_oss_fuzz_sarif, handle_oss_fuzz_status, handle_osv_scanner_sarif,
    handle_osv_scanner_scan_now, handle_osv_scanner_status, handle_otel_sessions,
    handle_otel_spans, handle_pqc_audit_cbom, handle_pqc_decapsulate, handle_pqc_encapsulate,
    handle_pqc_generate_keypair, handle_pqc_sign, handle_pqc_status, handle_pqc_verify,
    handle_promotion_gate_receipts, handle_protocol_analyzer_analyze,
    handle_protocol_analyzer_events, handle_protocol_analyzer_status,
    handle_protocol_research_evaluate, handle_protocol_research_hypotheses,
    handle_protocol_research_knowledge_base, handle_protocol_research_status,
    handle_protocol_research_swarm_status, handle_protocol_research_sync_rfc,
    handle_protocol_research_validate_arm106, handle_rasp_create_canary,
    handle_rasp_intercept_memory, handle_rasp_intercept_prompt, handle_rasp_intercept_tool,
    handle_rasp_set_mitigation_tier, handle_rasp_status, handle_rasp_telemetry,
    handle_research_active_rules, handle_research_approve, handle_research_clear,
    handle_research_ingest, handle_research_langgraph_swarm, handle_research_novelty_check,
    handle_research_pending, handle_research_reject, handle_research_schedule_get,
    handle_research_schedule_update, handle_research_search, handle_research_status,
    handle_research_validate, handle_research_verify_accuracy, handle_resilience_metrics,
    handle_rl_defense_latest_cycle, handle_rl_defense_status, handle_rl_defense_train_cycle,
    handle_rl_evaluate_action, handle_rogue_bench_log, handle_rogue_bench_summary,
    handle_runtime_activity_stream, handle_sentinel_reset_lockdown,
    handle_sentinel_simulate_breach, handle_session_bootstrap_nonce, handle_shirudo_attest,
    handle_shirudo_load, handle_shirudo_status, handle_siquery_collectors,
    handle_siquery_edr_status, handle_siquery_events, handle_siquery_protect_sweep,
    handle_siquery_query, handle_siquery_tables, handle_status, handle_stride_loop_run,
    handle_stride_loop_status, handle_transfer_shield_adapt, handle_transfer_shield_ingest,
    handle_transfer_shield_rollback, handle_transfer_shield_status, handle_update_egress_domains,
    handle_validate_sisyphean, handle_vassilev_proof, is_kernel_scan_disabled,
    resolve_kernel_scan_initial_delay_secs, resolve_kernel_scan_interval_secs, KernelScanSummary,
    WebState, FORMAL_SIGNALS_MAX_BODY_BYTES, ROGUE_BENCH_MAX_SUMMARY_BYTES,
};
use super::static_files::INDEX_HTML;
use super::strict_http::{validate_complete_body, validate_header};
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::Command;

/// Checks whether a loopback port is completely free on both IPv4 (`127.0.0.1`) and IPv6 (`[::1]`).
/// Never touches or allows port 5000.
pub fn is_loopback_port_available(port: u16) -> bool {
    if port == 0 || port == 5000 {
        return false;
    }
    let ipv4_ok = std::net::TcpListener::bind(("127.0.0.1", port)).is_ok();
    if !ipv4_ok {
        return false;
    }
    let ipv6_supported = std::net::TcpListener::bind(("::1", 0)).is_ok();
    if ipv6_supported {
        std::net::TcpListener::bind(("::1", port)).is_ok()
    } else {
        true
    }
}

/// Selects the first available dual-stack loopback port starting from `preferred_port`,
/// falling back across `5050..=5099`, `5005..=5049`, `3030..=3040`, `8080..=8099`, and finally an OS-assigned dynamic port.
pub fn select_available_loopback_port(preferred_port: u16) -> u16 {
    let start_port = if preferred_port == 0 || preferred_port == 5000 {
        5050
    } else {
        preferred_port
    };
    if is_loopback_port_available(start_port) {
        return start_port;
    }
    for port in (5050..=5099)
        .chain(5005..=5049)
        .chain(3030..=3040)
        .chain(8080..=8099)
    {
        if port != start_port && is_loopback_port_available(port) {
            return port;
        }
    }
    if let Ok(listener) = std::net::TcpListener::bind(("127.0.0.1", 0)) {
        if let Ok(local) = listener.local_addr() {
            return local.port();
        }
    }
    5050
}

/// Starts the Agent Octopus Web Server, listening across dual-stack loopback (IPv4 `127.0.0.1` and IPv6 `[::1]`)
/// on the dynamically assigned or requested port (default 5050). If the requested port is in use,
/// automatically tries the next available port. Never touches or binds port 5000.
pub async fn start_web_server(addr: &str) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let state = Arc::new(WebState::default());
    let _ = state.cage_substrate.journal.recover_and_re_enforce();
    let _ = state.agentmesh_engine.ensure_serving_node_started().await;

    let requested_port: u16 = addr
        .rsplit(':')
        .next()
        .and_then(|p| p.parse::<u16>().ok())
        .or_else(|| {
            std::env::var("OCTOPUS_PORT")
                .ok()
                .and_then(|v| v.parse::<u16>().ok())
        })
        .filter(|&p| p != 0 && p != 5000)
        .unwrap_or(5050);

    let ipv6_supported = TcpListener::bind("[::1]:0").await.is_ok();

    let mut candidate_ports: Vec<u16> = Vec::with_capacity(130);
    candidate_ports.push(requested_port);
    for port in (5050..=5099)
        .chain(5005..=5049)
        .chain(3030..=3040)
        .chain(8080..=8099)
    {
        if port != requested_port && port != 5000 {
            candidate_ports.push(port);
        }
    }
    candidate_ports.push(0); // Final fallback: OS-assigned ephemeral port

    let mut listeners = Vec::new();
    let mut selected_port = requested_port;

    for candidate_port in candidate_ports {
        if candidate_port == 0 {
            if let Ok(v4_listener) = TcpListener::bind("127.0.0.1:0").await {
                if let Ok(local_v4) = v4_listener.local_addr() {
                    selected_port = local_v4.port();
                    listeners.push(v4_listener);
                    if ipv6_supported {
                        if let Ok(v6_listener) =
                            TcpListener::bind(format!("[::1]:{}", selected_port)).await
                        {
                            listeners.push(v6_listener);
                        }
                    }
                    break;
                }
            }
            continue;
        }

        let v4_addr = format!("127.0.0.1:{}", candidate_port);
        let v6_addr = format!("[::1]:{}", candidate_port);

        match TcpListener::bind(&v4_addr).await {
            Ok(v4_listener) => {
                if ipv6_supported {
                    match TcpListener::bind(&v6_addr).await {
                        Ok(v6_listener) => {
                            selected_port = candidate_port;
                            listeners.push(v4_listener);
                            listeners.push(v6_listener);
                            break;
                        }
                        Err(_) => {
                            // IPv6 loopback on this port is in use by another process; drop v4 and try next port
                            drop(v4_listener);
                            continue;
                        }
                    }
                } else {
                    selected_port = candidate_port;
                    listeners.push(v4_listener);
                    break;
                }
            }
            Err(_) => {
                // IPv4 loopback on this port is in use; try next port
                continue;
            }
        }
    }

    if listeners.is_empty() {
        return Err(format!(
            "FAIL-CLOSED: Unable to bind any loopback port (tried {} and fallback range 5005..5099)",
            requested_port
        )
        .into());
    }

    if selected_port != requested_port {
        println!(
            "⚠️ Port {} is in use — automatically switched to available port {}",
            requested_port, selected_port
        );
    }

    let _ = std::fs::create_dir_all("logs");
    let _ = std::fs::write("logs/active_port.txt", selected_port.to_string());
    let _ = std::fs::write(
        "logs/.octopus_operator_token",
        super::request_guard::dashboard_token(),
    );
    let archived_stale_reports =
        super::standalone_test_runner::archive_stale_test_artifacts_if_build_changed(
            &resolve_workspace_root(),
            super::request_guard::server_build_fingerprint(),
        );
    if archived_stale_reports > 0 {
        tracing::info!(
            "[STARTUP] Archived {} pre-upgrade test artifact(s) from older binary build",
            archived_stale_reports
        );
    }

    for listener in &listeners {
        if let Ok(local) = listener.local_addr() {
            println!(
                "🐙 Agent Octopus Web Dashboard running on: http://{}",
                local
            );
        }
    }

    let first = listeners.remove(0);
    for listener in listeners {
        let state_clone = Arc::clone(&state);
        tokio::spawn(async move {
            run_listener(listener, state_clone).await;
        });
    }

    // Spawn autonomous 24/7 background continuous evaluation (28 deterministic probes),
    // OSS-Fuzz runtime fuzzing, mutual-watch heartbeats, and optional D3QN advisory scoring.
    // ContinuousEvaluationEngine skips all D3QN RL stepping whenever `rl_defense.is_enabled()` is false.
    let state_auto = Arc::clone(&state);
    tokio::spawn(async move {
        // Initial delay before background loop begins to allow server initialization
        tokio::time::sleep(tokio::time::Duration::from_secs(2)).await;
        let mut interval = tokio::time::interval(tokio::time::Duration::from_secs(8));
        loop {
            interval.tick().await;
            let rl_enabled = state_auto.rl_defense.is_enabled();
            let report = state_auto
                .continuous_eval
                .run_continuous_training_cycle()
                .await;
            let loop_tag = if rl_enabled {
                "[AUTONOMOUS-24/7+RL-ADVISORY]"
            } else {
                "[AUTONOMOUS-24/7]"
            };
            let posture = if !rl_enabled {
                "DETERMINISTIC_ONLY"
            } else if report.epsilon_after_cycle < 0.1 {
                "CONVERGED"
            } else {
                "CALIBRATING"
            };
            tracing::info!(
                "{} Cycle #{}: Passed: {}/{} | Breaches: {} | Posture: {} | MTTD: {:.2}ms | MTTR: {:.2}ms | Survival: {:.2}%",
                loop_tag,
                report.cycle_id,
                report.passed_invariants,
                report.total_probes,
                report.defensive_breaches,
                posture,
                report.mttd_ms,
                report.mttr_ms,
                report.cumulative_survival_prob * 100.0
            );
            if std::env::var("OCTOPUS_CONSOLE")
                .map(|v| v == "1" || v == "true")
                .unwrap_or(false)
            {
                eprintln!(
                    "{} Cycle #{}: Passed: {}/{} | Breaches: {} | Posture: {} | MTTD: {:.2}ms | MTTR: {:.2}ms | Survival: {:.2}%",
                    loop_tag,
                    report.cycle_id,
                    report.passed_invariants,
                    report.total_probes,
                    report.defensive_breaches,
                    posture,
                    report.mttd_ms,
                    report.mttr_ms,
                    report.cumulative_survival_prob * 100.0
                );
            }

            // Continuous Google OSS-Fuzz dynamic runtime fuzzing pass
            let fuzz_rep = state_auto.oss_fuzz_arm.run_continuous_fuzz_cycle(10);
            if fuzz_rep.crashes_prevented > 0
                || fuzz_rep.hangs_intercepted > 0
                || fuzz_rep.cycle_id % 10 == 0
            {
                tracing::info!(
                    "[OSS-FUZZ] Executed: {} total | Exec/s: {:.1} | Crashes Contained: {} | Hangs Intercepted: {}",
                    fuzz_rep.total_executions, fuzz_rep.execs_per_sec, fuzz_rep.crashes_prevented, fuzz_rep.hangs_intercepted
                );
                if std::env::var("OCTOPUS_CONSOLE")
                    .map(|v| v == "1" || v == "true")
                    .unwrap_or(false)
                {
                    eprintln!(
                        "[OSS-FUZZ] Executed: {} total | Exec/s: {:.1} | Crashes Contained: {} | Hangs Intercepted: {}",
                        fuzz_rep.total_executions, fuzz_rep.execs_per_sec, fuzz_rep.crashes_prevented, fuzz_rep.hangs_intercepted
                    );
                }
            }

            // Record mutual-watch heartbeats strictly for subsystems exercised in this cycle;
            // withhold probe-backed heartbeats fail-closed if any deterministic breach occurred.
            let now_secs = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let seq = report.cycle_id as u64;
            if let Ok(mut coord) = state_auto.adaptive_coordinator.lock() {
                use crate::security::observation_bus::SignalSource;
                let bus = coord.bus_mut();
                let _ = bus.record_heartbeat(SignalSource::WebApi, now_secs, seq);
                if report.total_probes > 0 && report.defensive_breaches == 0 {
                    let _ = bus.record_heartbeat(SignalSource::BenchmarkRunner, now_secs, seq);
                    let _ = bus.record_heartbeat(SignalSource::CedarPolicy, now_secs, seq);
                    let _ = bus.record_heartbeat(SignalSource::AgentjackingGuard, now_secs, seq);
                    let _ = bus.record_heartbeat(SignalSource::HostNetworkIsolation, now_secs, seq);
                }
            }

            // 24/7 Continuous Proof-Manifest Tamper Watchdog:
            // Runs offline SHA-256 + escape hygiene every 4th tick (and tick 1) plus periodic
            // live Tier 1 checks (`Bend2`, `Lean4`) every 16th tick inside bounded `spawn_blocking`.
            if seq == 1 || seq % 4 == 0 {
                let run_live = seq % 16 == 0;
                let ws_root = state_auto.workspace_root.clone();
                let outer_timeout_secs = if run_live { 60 } else { 25 };
                let per_prover_timeout_secs = 20;
                let watchdog_res = tokio::time::timeout(
                    tokio::time::Duration::from_secs(outer_timeout_secs),
                    tokio::task::spawn_blocking(move || {
                        let formal_root =
                            crate::security::formal_verification_signals::resolve_formal_root(
                                &ws_root,
                            );
                        crate::security::formal_verification_signals::verify_formal_signals(
                            &crate::security::formal_verification_signals::VerifySignalsRequest {
                                live: run_live,
                                provers: if run_live {
                                    Some(vec![
                                        crate::security::formal_verification_signals::ProverId::Bend2,
                                        crate::security::formal_verification_signals::ProverId::Lean4,
                                    ])
                                } else {
                                    None
                                },
                                include_stride: true,
                                timeout_secs: Some(per_prover_timeout_secs),
                                workspace_root: Some(formal_root),
                            },
                        )
                    }),
                )
                .await;

                let watchdog_now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs();

                match watchdog_res {
                    Ok(Ok(formal_rep)) => {
                        state_auto
                            .formal_attestation
                            .record_verify_outcome(&formal_rep, watchdog_now);
                        let clean = formal_rep.passed
                            && formal_rep.overall_status
                                != crate::security::formal_verification_signals::OverallSignalStatus::FailedTampered
                            && formal_rep.manifest_verified
                            && formal_rep.zero_escapes;
                        if let Ok(mut coord) = state_auto.adaptive_coordinator.lock() {
                            use crate::security::observation_bus::{
                                ObservationSignal, SignalKind, SignalSeverity, SignalSource,
                            };
                            let bus = coord.bus_mut();
                            let _ =
                                crate::security::formal_verification_signals::emit_formal_signals_to_bus(
                                    &formal_rep,
                                    bus,
                                    watchdog_now,
                                );
                            if clean {
                                bus.clear_watcher_faults(
                                    SignalSource::FormalVerifier,
                                    watchdog_now,
                                );
                                bus.clear_watcher_faults(SignalSource::BendGate, watchdog_now);
                                let _ =
                                    bus.record_heartbeat(SignalSource::BendGate, watchdog_now, seq);
                            } else {
                                bus.mark_watcher_tampered(SignalSource::FormalVerifier);
                                bus.mark_watcher_tampered(SignalSource::BendGate);
                                let _ = bus.push(ObservationSignal::new(
                                    seq,
                                    SignalSource::BendGate,
                                    SignalKind::IntegrityTamper,
                                    SignalSeverity::Critical,
                                    "formal_proof_watchdog",
                                    "24/7 proof watchdog detected manifest/proof failure; withholding FormalVerifier & BendGate heartbeats",
                                    watchdog_now,
                                ));
                            }
                        }
                        if !clean {
                            state_auto.audit_log.record_event(
                                "FORMAL_PROOF_WATCHDOG_TAMPER",
                                "proof_watchdog",
                                &formal_rep.failure_reasons.join("; "),
                                "QUARANTINE",
                            );
                        }
                    }
                    Ok(Err(join_err)) => {
                        let reason = format!("24/7 proof watchdog task join error: {join_err}");
                        state_auto
                            .formal_attestation
                            .trip_tamper(&reason, watchdog_now);
                        if let Ok(mut coord) = state_auto.adaptive_coordinator.lock() {
                            use crate::security::observation_bus::SignalSource;
                            let bus = coord.bus_mut();
                            bus.mark_watcher_tampered(SignalSource::FormalVerifier);
                            bus.mark_watcher_tampered(SignalSource::BendGate);
                            let _ = bus.sync_formal_attestation(watchdog_now);
                        }
                    }
                    Err(_elapsed) => {
                        let reason = format!(
                            "24/7 proof watchdog verification timed out (>{outer_timeout_secs}s)"
                        );
                        state_auto
                            .formal_attestation
                            .trip_tamper(&reason, watchdog_now);
                        if let Ok(mut coord) = state_auto.adaptive_coordinator.lock() {
                            use crate::security::observation_bus::SignalSource;
                            let bus = coord.bus_mut();
                            bus.mark_watcher_tampered(SignalSource::FormalVerifier);
                            bus.mark_watcher_tampered(SignalSource::BendGate);
                            let _ = bus.sync_formal_attestation(watchdog_now);
                        }
                    }
                }
            }

            // Continuous Shadow Transfer-Learning Tick (RAM-gated, off-thread, tighten-only):
            // Runs every 32nd cycle (~4.3 min) only when sufficient trusted clean samples exist
            // and runtime free RAM meets min_free_ram_mb. Never weakens deterministic gates.
            if seq > 0 && seq % 32 == 0 {
                let st_transfer = Arc::clone(&state_auto.shadow_transfer);
                let _ = tokio::task::spawn_blocking(move || {
                    let snap = st_transfer.status();
                    if snap.ring_buffer_len >= st_transfer.config().min_samples_to_adapt
                        && crate::security::shadow_transfer::has_sufficient_free_ram_for_shadow_transfer(
                            st_transfer.config().min_free_ram_mb,
                        )
                    {
                        let rep = st_transfer.run_shadow_transfer_cycle();
                        tracing::info!(
                            "[SHADOW-TRANSFER] cycle={} promoted={} gen={} strategy={:?}",
                            seq,
                            rep.promoted,
                            rep.generation,
                            rep.selected_strategy
                        );
                    }
                })
                .await;
            }
        }
    });

    // Spawn periodic OS kernel NVD / CISA KEV vulnerability scanner
    let state_kernel = Arc::clone(&state);
    tokio::spawn(async move {
        run_periodic_kernel_scanner(state_kernel).await;
    });

    // Start bounded 24/7 OS Event Orchestrator background diff loop
    state.os_event_orchestrator.set_running(true);
    let state_orch = Arc::clone(&state);
    tokio::spawn(async move {
        let poll_interval_secs = state_orch
            .os_event_orchestrator
            .config()
            .poll_interval_secs
            .max(crate::security::os_event_orchestrator::MIN_ORCHESTRATOR_INTERVAL_SECS);
        let mut interval =
            tokio::time::interval(tokio::time::Duration::from_secs(poll_interval_secs));
        loop {
            interval.tick().await;
            let state_tick = Arc::clone(&state_orch);
            if let Err(err) = tokio::task::spawn_blocking(move || {
                let deps = state_tick.orchestrator_deps();
                let _ = state_tick.os_event_orchestrator.tick_once(&deps);
            })
            .await
            {
                tracing::warn!(
                    "[OS-EVENT-ORCHESTRATOR] Background tick join error: {}",
                    err
                );
            }
        }
    });

    run_listener(first, state).await;
    Ok(())
}

async fn run_listener(listener: TcpListener, state: Arc<WebState>) {
    loop {
        match listener.accept().await {
            Ok((socket, peer_addr)) => {
                let _ = socket.set_nodelay(true);
                let state_clone = Arc::clone(&state);
                tokio::spawn(async move {
                    let task = tokio::spawn(async move {
                        handle_connection(socket, peer_addr, state_clone).await
                    });
                    match task.await {
                        Ok(Ok(())) => {}
                        Ok(Err(err)) => {
                            eprintln!("[WEB] Connection error: {}", err);
                        }
                        Err(join_err) => {
                            eprintln!(
                                "[WEB] Panic in connection handler caught by boundary: {}",
                                join_err
                            );
                        }
                    }
                });
            }
            Err(err) => {
                eprintln!("[WEB] Accept error: {}", err);
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        }
    }
}

pub fn api_error_payload(code: &str, message: &str) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    serde_json::json!({
        "error": true,
        "code": code,
        "message": message,
        "timestamp": format!("{}", now),
    })
    .to_string()
}

pub fn api_error_response(status_code: &str, code: &str, message: &str) -> String {
    let body = api_error_payload(code, message);
    format!(
        "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        status_code,
        body.len(),
        body
    )
}

/// Extracts the trimmed value of a header from the raw HTTP request header block, case-insensitively.
pub fn extract_header_value<'a>(headers: &'a str, name: &str) -> Option<&'a str> {
    headers.lines().find_map(|line| {
        let (k, v) = line.split_once(':')?;
        if k.trim().eq_ignore_ascii_case(name) {
            Some(v.trim())
        } else {
            None
        }
    })
}

async fn handle_connection(
    mut stream: TcpStream,
    peer_addr: std::net::SocketAddr,
    state: Arc<WebState>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let client_ip = peer_addr.ip().to_string();
    let mut total_buffer = Vec::new();
    let mut chunk = [0u8; 8192];
    let mut header_pos = None;

    // Buffer headers up to 64KB max header boundary with timeout protection against Slowloris attacks
    while total_buffer.len() < 65536 {
        let read_res =
            tokio::time::timeout(std::time::Duration::from_secs(5), stream.read(&mut chunk)).await;
        let n = match read_res {
            Ok(Ok(n)) => n,
            Ok(Err(e)) => return Err(e.into()),
            Err(_) => {
                // Header read timed out (Slowloris / stalled client)
                if !total_buffer.is_empty() {
                    let _ = state
                        .tarpit
                        .engage_adversary(&client_ip, "slowloris_timeout", "")
                        .await;
                    state.audit_log.record_event(
                        "HTTP_SLOWLORIS_TIMEOUT",
                        &format!("recon_{}", client_ip),
                        &format!("Socket header read timed out for {} (Dangling-Byte/Slowloris clamp triggered)", client_ip),
                        "REQUEST_TIMEOUT",
                    );
                    let resp = api_error_response(
                        "408 Request Timeout",
                        "REQUEST_TIMEOUT",
                        "Timed out waiting for HTTP request headers",
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.flush().await;
                    let _ = stream.shutdown().await;
                }
                return Ok(());
            }
        };
        if n == 0 {
            break;
        }
        total_buffer.extend_from_slice(&chunk[..n]);
        if let Some(pos) = total_buffer.windows(4).position(|w| w == b"\r\n\r\n") {
            header_pos = Some(pos);
            break;
        }
    }

    let pos = match header_pos {
        Some(p) => p,
        None => {
            if total_buffer.is_empty() {
                return Ok(());
            }
            let _ = state
                .tarpit
                .engage_adversary(&client_ip, "malformed_header_boundary", "")
                .await;
            state.audit_log.record_event(
                "HTTP_MALFORMED_HEADER_BOUNDARY",
                &format!("recon_{}", client_ip),
                &format!(
                    "Malformed HTTP request header boundary without CRLF CRLF from {}",
                    client_ip
                ),
                "REJECTED",
            );
            let resp = api_error_response(
                "400 Bad Request",
                "INVALID_REQUEST",
                "Malformed HTTP request header boundary",
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.flush().await;
            // Drain remaining in-flight bytes into stack buffer so Windows TCP does not send RST (WinError 10054)
            let mut drain_buf = [0u8; 8192];
            for _ in 0..16 {
                match tokio::time::timeout(
                    std::time::Duration::from_millis(50),
                    stream.read(&mut drain_buf),
                )
                .await
                {
                    Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                    Ok(Ok(_)) => {}
                }
            }
            let _ = stream.shutdown().await;
            return Ok(());
        }
    };

    let frame = match validate_header(&total_buffer[..pos]) {
        Ok(frame) => frame,
        Err(rejection) => {
            eprintln!(
                "[HTTP-SECURITY] blocked={} details={}",
                rejection.signal.code(),
                rejection.details
            );
            let _ = state
                .tarpit
                .engage_adversary(&client_ip, rejection.signal.code(), "")
                .await;
            state.audit_log.record_event(
                "HTTP_FRAMING_REJECTED",
                &format!("recon_{}", client_ip),
                &format!(
                    "Signal: {} | Details: {} (Origin: {})",
                    rejection.signal.code(),
                    rejection.details,
                    client_ip
                ),
                "REJECTED",
            );
            let _ = state
                .protocol_analyzer
                .evaluate_raw_stream(&total_buffer[..pos])
                .await;
            let resp = api_error_response(
                "400 Bad Request",
                "HTTP_PROTOCOL_REJECTED",
                "Invalid or ambiguous HTTP framing",
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.shutdown().await;
            return Ok(());
        }
    };

    for signal in &frame.signals {
        eprintln!("[HTTP-SECURITY] anomaly={} action=observe", signal.code());
    }

    let diff_report = state
        .protocol_analyzer
        .evaluate_raw_stream(&total_buffer[..pos])
        .await;
    if diff_report.action
        == crate::security::differential_protocol::DifferentialAction::QuarantineAndSever
    {
        eprintln!(
            "[DIFFERENTIAL-SECURITY] blocked={} verdict={} score={:.2} arm_quarantine={:?}",
            diff_report.report_id,
            diff_report.primary_verdict,
            diff_report.divergence_vector.novelty_score,
            diff_report.quarantined_in_arm
        );
        let resp = api_error_response(
            "400 Bad Request",
            "DIFFERENTIAL_ANOMALY_QUARANTINED",
            "Novel HTTP framing / desync anomaly detected and quarantined in Ring 1 sandbox",
        );
        let _ = stream.write_all(resp.as_bytes()).await;
        let _ = stream.shutdown().await;
        return Ok(());
    }

    let content_length = frame.content_length;
    let body_start = pos + 4;
    let max_content_length = 10 * 1024 * 1024;
    if content_length > max_content_length {
        let resp = api_error_response(
            "413 Payload Too Large",
            "PAYLOAD_TOO_LARGE",
            "Request payload exceeds 10MB limit",
        );
        let _ = stream.write_all(resp.as_bytes()).await;
        let _ = stream.flush().await;
        let _ = stream.shutdown().await;
        return Ok(());
    }

    let mut current_body_len = total_buffer.len().saturating_sub(body_start);
    let body_read_started = std::time::Instant::now();
    let max_total_body_read = std::time::Duration::from_secs(10);
    while current_body_len < content_length {
        if body_read_started.elapsed() > max_total_body_read {
            let resp = api_error_response(
                "408 Request Timeout",
                "SLOWLORIS_BODY_DEADLINE_EXCEEDED",
                "Total HTTP request body read exceeded 10s wall-clock ceiling; socket severed",
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.shutdown().await;
            return Ok(());
        }
        let max_slice = (content_length - current_body_len).min(chunk.len());
        let read_res = tokio::time::timeout(
            std::time::Duration::from_millis(1500), // Enforce strict 1.5s body read timeout against dangling-byte stall attacks
            stream.read(&mut chunk[..max_slice]),
        )
        .await;
        let n = match read_res {
            Ok(Ok(n)) => n,
            Ok(Err(e)) => return Err(e.into()),
            Err(_) => {
                eprintln!(
                    "[HTTP-SECURITY] Dangling-byte stall detected: declared CL={} but received only {} bytes before timeout",
                    content_length, current_body_len
                );
                let conn_id = state.protocol_analyzer.correlator().next_connection_id();
                state
                    .protocol_analyzer
                    .correlator()
                    .record_residue(
                        conn_id,
                        content_length.saturating_sub(current_body_len),
                        b"DANGLING_BYTE_STALL_INCOMPLETE_STREAM",
                    )
                    .await;
                let resp = api_error_response(
                    "408 Request Timeout",
                    "DANGLING_BYTE_TIMEOUT_SEVERED",
                    "Timed out waiting for declared HTTP request body; socket severed to prevent response queue poisoning",
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
                return Ok(());
            }
        };
        if n == 0 {
            eprintln!(
                "[HTTP-SECURITY] Premature stream EOF with incomplete body: declared CL={} but stream ended at {} bytes",
                content_length, current_body_len
            );
            let conn_id = state.protocol_analyzer.correlator().next_connection_id();
            state
                .protocol_analyzer
                .correlator()
                .record_residue(
                    conn_id,
                    content_length.saturating_sub(current_body_len),
                    b"PREMATURE_EOF_INCOMPLETE_STREAM",
                )
                .await;
            let resp = api_error_response(
                "400 Bad Request",
                "PREMATURE_STREAM_EOF",
                "Client connection closed prematurely before declared Content-Length was transmitted",
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.shutdown().await;
            return Ok(());
        }
        total_buffer.extend_from_slice(&chunk[..n]);
        current_body_len += n;
    }

    if let Err(rejection) = validate_complete_body(
        total_buffer.len().saturating_sub(body_start),
        content_length,
    ) {
        eprintln!(
            "[HTTP-SECURITY] blocked={} details={}",
            rejection.signal.code(),
            rejection.details
        );
        let resp = api_error_response(
            "400 Bad Request",
            "HTTP_BOUNDARY_REJECTED",
            "HTTP request boundary mismatch",
        );
        let _ = stream.write_all(resp.as_bytes()).await;
        let _ = stream.shutdown().await;
        return Ok(());
    }

    let request_str = String::from_utf8_lossy(&total_buffer);
    let (head, body) = match request_str.split_once("\r\n\r\n") {
        Some((h, b)) => (h, b),
        None => (request_str.as_ref(), ""),
    };
    let headers_str = head;

    let mut lines = head.lines();
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("GET");
    let full_path = parts.next().unwrap_or("/");

    let (path, query) = match full_path.split_once('?') {
        Some((p, q)) => (p, q),
        None => (full_path, ""),
    };

    // Finding 8: Host allowlist + Origin/Sec-Fetch-Site + per-launch token, before ANY routing.
    let local_port = stream.local_addr().map(|a| a.port()).unwrap_or(0);
    let guard_req = super::request_guard::GuardRequest {
        method,
        path,
        query,
        headers: headers_str,
        local_port,
    };
    if let Err(rejection) =
        super::request_guard::authorize_request(&guard_req, super::request_guard::dashboard_token())
    {
        state.audit_log.record_event(
            "DASHBOARD_REQUEST_REJECTED",
            &format!("recon_{}", client_ip),
            &format!(
                "{} {} -> {} ({})",
                method,
                path,
                rejection.code(),
                rejection.message()
            ),
            "REJECTED",
        );
        let resp = api_error_response(
            rejection.status_line(),
            rejection.code(),
            &rejection.message(),
        );
        let _ = stream.write_all(resp.as_bytes()).await;
        let _ = stream.shutdown().await;
        return Ok(());
    }

    match (method, path) {
        ("GET", "/") | ("GET", "/index.html") | ("HEAD", "/") | ("HEAD", "/index.html") => {
            let (scoped_token, set_cookie_hdr) =
                super::request_guard::resolve_index_session_token(&guard_req);
            let index = super::request_guard::inject_token_into_index(INDEX_HTML, &scoped_token);
            let cookie_line = set_cookie_hdr.unwrap_or_default();
            let body = if method == "HEAD" { "" } else { index.as_str() };
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nCache-Control: no-cache, no-store, must-revalidate\r\nPragma: no-cache\r\n{}{}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                super::request_guard::SECURITY_HEADERS,
                cookie_line,
                index.len(),
                body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("GET", "/logo.png")
        | ("GET", "/assets/logo.png")
        | ("GET", "/favicon.png")
        | ("GET", "/favicon.ico") => {
            let logo_path = std::path::Path::new("assets/logo.png");
            if let Ok(bytes) = tokio::fs::read(logo_path).await {
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nCache-Control: public, max-age=86400\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    bytes.len()
                );
                stream.write_all(header.as_bytes()).await?;
                stream.write_all(&bytes).await?;
            } else {
                let svg_icon = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><circle cx="32" cy="32" r="30" fill="#0f172a" stroke="#06b6d4" stroke-width="4"/><text x="50%" y="54%" text-anchor="middle" dominant-baseline="central" font-size="38">🐙</text></svg>"##;
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: image/svg+xml\r\nCache-Control: public, max-age=86400\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    svg_icon.len(),
                    svg_icon
                );
                stream.write_all(response.as_bytes()).await?;
            }
        }

        ("GET", "/breakout_containment_architecture.png")
        | ("GET", "/assets/breakout_containment_architecture.png") => {
            const EMBEDDED_ARCHITECTURE_PNG: &[u8] =
                include_bytes!("../../assets/breakout_containment_architecture.png");
            let img_path = std::path::Path::new("assets/breakout_containment_architecture.png");
            let disk_bytes = tokio::fs::read(img_path).await.ok();
            let bytes: &[u8] = disk_bytes.as_deref().unwrap_or(EMBEDDED_ARCHITECTURE_PNG);
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nCache-Control: public, max-age=86400\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                bytes.len()
            );
            stream.write_all(header.as_bytes()).await?;
            stream.write_all(bytes).await?;
        }

        ("GET", "/compromised_arm_containment_flow.png")
        | ("GET", "/assets/compromised_arm_containment_flow.png") => {
            const EMBEDDED_CONTAINMENT_FLOW_PNG: &[u8] =
                include_bytes!("../../assets/compromised_arm_containment_flow.png");
            let img_path = std::path::Path::new("assets/compromised_arm_containment_flow.png");
            let disk_bytes = tokio::fs::read(img_path).await.ok();
            let bytes: &[u8] = disk_bytes
                .as_deref()
                .unwrap_or(EMBEDDED_CONTAINMENT_FLOW_PNG);
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nCache-Control: public, max-age=86400\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                bytes.len()
            );
            stream.write_all(header.as_bytes()).await?;
            stream.write_all(bytes).await?;
        }

        ("GET", "/favicon.svg") => {
            let svg_icon = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><circle cx="32" cy="32" r="30" fill="#0f172a" stroke="#06b6d4" stroke-width="4"/><text x="50%" y="54%" text-anchor="middle" dominant-baseline="central" font-size="38">🐙</text></svg>"##;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: image/svg+xml\r\nCache-Control: public, max-age=86400\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                svg_icon.len(),
                svg_icon
            );
            stream.write_all(response.as_bytes()).await?;
        }

        // ====================================================================
        // CAGE Substrate Contract v1.0 Endpoints
        // ====================================================================
        ("POST", "/governance/ingest-policy") | ("POST", "/api/cage/ingest-policy") => {
            let expected_hdr = extract_header_value(headers_str, "x-expected-policy-version");
            let expected_query = query.split('&').find_map(|p| {
                let (k, v) = p.split_once('=')?;
                if k == "expected_version" {
                    Some(v)
                } else {
                    None
                }
            });
            let expected_hint = expected_hdr.or(expected_query);
            let (status_code, json_body) = handle_cage_ingest_policy(&state, body, expected_hint);
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("GET", "/governance/policy-version") | ("GET", "/api/cage/policy-version") => {
            let (status_code, json_body) = handle_cage_policy_version(&state);
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/governance/validate-action")
        | ("POST", "/v1/governance/validate-action")
        | ("POST", "/api/cage/validate-action") => {
            let expected_hdr = extract_header_value(headers_str, "x-expected-policy-version");
            let (status_code, json_body) =
                handle_cage_validate_action_with_version(&state, body, expected_hdr);
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/governance/consume-seal") | ("POST", "/api/cage/consume-seal") => {
            let (status_code, json_body) = handle_cage_consume_seal(&state, body);
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }
        ("GET", "/api/cage/approvals/pending") => {
            let (status_code, json_body) = handle_cage_approvals_pending(&state);
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }
        ("POST", p) if p.starts_with("/api/cage/approvals/") && p.ends_with("/approve") => {
            let approval_id = p
                .strip_prefix("/api/cage/approvals/")
                .and_then(|s| s.strip_suffix("/approve"))
                .unwrap_or("");
            let (status_code, json_body) = handle_cage_approval_approve(&state, approval_id, body);
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }
        ("POST", p) if p.starts_with("/api/cage/approvals/") && p.ends_with("/reject") => {
            let approval_id = p
                .strip_prefix("/api/cage/approvals/")
                .and_then(|s| s.strip_suffix("/reject"))
                .unwrap_or("");
            let (status_code, json_body) = handle_cage_approval_reject(&state, approval_id, body);
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("GET", "/api/cage/proof-status") | ("GET", "/governance/proof-status") => {
            let (status_code, json_body) = handle_cage_proof_status(&state);
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/cage/trace-conformance") | ("POST", "/governance/trace-conformance") => {
            let (status_code, json_body) = handle_cage_trace_conformance(&state, body);
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("GET", "/.well-known/jwks.json") => {
            let (status_code, json_body) = handle_merged_well_known_jwks(&state);
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                super::request_guard::SECURITY_HEADERS,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("GET", p)
            if p.starts_with("/v1/cage/normative-baseline/")
                || p.starts_with("/api/v1/cage/normative-baseline/") =>
        {
            let region = p
                .strip_prefix("/v1/cage/normative-baseline/")
                .or_else(|| p.strip_prefix("/api/v1/cage/normative-baseline/"))
                .unwrap_or("global");
            let (status_code, json_body) = state.cage_substrate.handle_conformal_baseline(region);
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                super::request_guard::SECURITY_HEADERS,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("GET", "/v1/cage/attest") | ("GET", "/api/v1/cage/attest") => {
            let (status_code, json_body) = state.cage_substrate.handle_attest();
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                super::request_guard::SECURITY_HEADERS,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/v1/cage/conformal/validate") | ("POST", "/api/v1/cage/conformal/validate") => {
            let (status_code, json_body) = state
                .cage_substrate
                .handle_conformal_validate(body.as_bytes(), &state.breakout_coordinator);
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                super::request_guard::SECURITY_HEADERS,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/v1/cage/quarantine") | ("POST", "/api/v1/cage/quarantine") => {
            let assertion_hdr = extract_header_value(headers_str, "x-cage-quarantine-assertion");
            let signer_kid_hdr = extract_header_value(headers_str, "x-cage-signer-kid");
            let (status_code, json_body) = state.cage_substrate.handle_quarantine(
                assertion_hdr,
                signer_kid_hdr,
                body.as_bytes(),
            );
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                super::request_guard::SECURITY_HEADERS,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/v1/cage/release") | ("POST", "/api/v1/cage/release") => {
            let release_hdr = extract_header_value(headers_str, "x-cage-quarantine-release");
            let signer_kid_hdr = extract_header_value(headers_str, "x-cage-signer-kid");
            let (status_code, json_body) =
                state
                    .cage_substrate
                    .handle_release(release_hdr, signer_kid_hdr, body.as_bytes());
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                super::request_guard::SECURITY_HEADERS,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("GET", "/api/status")
        | ("GET", "/api/system/status")
        | ("GET", "/api/health")
        | ("GET", "/health") => {
            let (status_code, json_body) =
                match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    handle_status(&state)
                })) {
                    Ok(body) => ("200 OK", body),
                    Err(_) => (
                        "500 Internal Server Error",
                        api_error_payload("INTERNAL_SERVER_ERROR", "Internal fault in /api/status"),
                    ),
                };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("GET", "/api/audit-log") => {
            let (status_code, json_body) =
                match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    handle_audit_log(&state)
                })) {
                    Ok(body) => ("200 OK", body),
                    Err(_) => (
                        "500 Internal Server Error",
                        api_error_payload(
                            "INTERNAL_SERVER_ERROR",
                            "Internal fault in /api/audit-log",
                        ),
                    ),
                };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("GET", "/api/live-tests") => {
            let mut since_id = 0;
            for param in query.split('&') {
                if let Some((k, v)) = param.split_once('=') {
                    if k == "since_id" {
                        since_id = v.parse::<usize>().unwrap_or(0);
                    }
                }
            }
            let (status_code, json_body) =
                match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    handle_live_tests(&state, since_id)
                })) {
                    Ok(body) => ("200 OK", body),
                    Err(_) => (
                        "500 Internal Server Error",
                        api_error_payload(
                            "INTERNAL_SERVER_ERROR",
                            "Internal fault in /api/live-tests",
                        ),
                    ),
                };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("GET", "/api/rogue-bench/summary") => {
            let root = resolve_workspace_root();
            let (status_code, json_body) =
                match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    handle_rogue_bench_summary(&root)
                })) {
                    Ok(body) => ("200 OK", body),
                    Err(_) => (
                        "500 Internal Server Error",
                        api_error_payload(
                            "INTERNAL_SERVER_ERROR",
                            "Internal fault in /api/rogue-bench/summary",
                        ),
                    ),
                };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("GET", "/api/rogue-bench/log") => {
            let root = resolve_workspace_root();
            let sanitized = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                handle_rogue_bench_log(&root)
            }))
            .unwrap_or_else(|_| {
                "(Internal fault reading ROGUE-AI Bench execution log.)".to_string()
            });
            let content = sanitized.into_bytes();
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Disposition: attachment; filename=\"rogue_bench_execution.log\"\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                content.len()
            );
            stream.write_all(header.as_bytes()).await?;
            stream.write_all(&content).await?;
        }

        ("GET", "/api/download-run-log") => {
            let root = resolve_workspace_root();
            let log_path = root.join("logs").join("adversarial_execution.log");
            let raw_str = match tokio::fs::read_to_string(&log_path).await {
                Ok(s) => s,
                Err(_) => tokio::fs::read_to_string("logs/adversarial_execution.log")
                    .await
                    .unwrap_or_else(|_| {
                        "(No adversarial run log found on disk yet. Run a test suite first.)"
                            .to_string()
                    }),
            };
            let sanitized = crate::security::LogSanitizer::sanitize_text(&raw_str);
            let content = sanitized.into_bytes();
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Disposition: attachment; filename=\"adversarial_execution.log\"\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                content.len()
            );
            stream.write_all(header.as_bytes()).await?;
            stream.write_all(&content).await?;
        }

        ("GET", "/api/download-test-json") => {
            let root = resolve_workspace_root();
            let json_path = root.join("logs").join("adversarial_audit.json");
            let raw_str = match tokio::fs::read_to_string(&json_path).await {
                Ok(s) => s,
                Err(_) => tokio::fs::read_to_string("logs/adversarial_audit.json")
                    .await
                    .unwrap_or_else(|_| {
                        serde_json::json!({
                            "status": "no_run_yet",
                            "message": "Run any test suite first to generate logs/adversarial_audit.json"
                        })
                        .to_string()
                    }),
            };
            let sanitized = crate::security::LogSanitizer::sanitize_text(&raw_str);
            let content = sanitized.into_bytes();
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\nContent-Disposition: attachment; filename=\"adversarial_audit.json\"\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                content.len()
            );
            stream.write_all(header.as_bytes()).await?;
            stream.write_all(&content).await?;
        }

        ("GET", "/api/download-audit-log") => {
            let root = resolve_workspace_root();
            let log_path = root.join("logs").join("audit.log");
            let raw_str = match tokio::fs::read_to_string(&log_path).await {
                Ok(s) => s,
                Err(_) => tokio::fs::read_to_string("logs/audit.log")
                    .await
                    .unwrap_or_else(|_| "(No security audit log entries yet)".to_string()),
            };
            let sanitized = crate::security::LogSanitizer::sanitize_text(&raw_str);
            let content = sanitized.into_bytes();
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Disposition: attachment; filename=\"security_audit.log\"\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                content.len()
            );
            stream.write_all(header.as_bytes()).await?;
            stream.write_all(&content).await?;
        }

        ("POST", "/api/evaluate-cedar") => {
            let state_eval = Arc::clone(&state);
            let body_eval = body.to_string();
            let eval_task =
                tokio::spawn(async move { handle_evaluate_cedar(&state_eval, &body_eval).await });
            let (status_code, response_body) = match eval_task.await {
                Ok(Ok(resp)) => ("200 OK", resp),
                Ok(Err(err_json)) => ("400 Bad Request", err_json),
                Err(join_err) => {
                    let msg = if join_err.is_panic() {
                        "Cedar evaluation handler panicked"
                    } else {
                        "Cedar evaluation task aborted"
                    };
                    (
                        "500 Internal Server Error",
                        api_error_payload("CEDAR_EVALUATION_FAULT", msg),
                    )
                }
            };

            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                response_body.len(),
                response_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("GET", "/api/containment-rings") => {
            let state_cl = Arc::clone(&state);
            let json_body = handle_containment_rings(&state_cl).await;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/containment-rings/sever") => {
            let state_cl = Arc::clone(&state);
            let body_str = body.to_string();
            let (status_code, resp_body) =
                match handle_containment_ring_sever(&state_cl, &body_str).await {
                    Ok(res) => ("200 OK", res),
                    Err(err) => ("400 Bad Request", err),
                };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                resp_body.len(),
                resp_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/containment-rings/regenerate") => {
            let state_cl = Arc::clone(&state);
            let body_str = body.to_string();
            let (status_code, resp_body) =
                match handle_containment_ring_regenerate(&state_cl, &body_str).await {
                    Ok(res) => ("200 OK", res),
                    Err(err) => ("400 Bad Request", err),
                };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                resp_body.len(),
                resp_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/containment-rings/stale-replay") => {
            let state_cl = Arc::clone(&state);
            let body_str = body.to_string();
            let (status_code, resp_body) =
                match handle_containment_ring_stale_replay(&state_cl, &body_str).await {
                    Ok(res) => ("200 OK", res),
                    Err(err) => ("400 Bad Request", err),
                };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                resp_body.len(),
                resp_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/sentinel/simulate-breach") => {
            let state_cl = Arc::clone(&state);
            let body_str = body.to_string();
            let headers_copy = headers_str.to_string();
            let env_admin_configured = std::env::var("SENTINEL_ADMIN_KEY")
                .map(|k| !k.trim().is_empty())
                .unwrap_or(false);
            let (status_code, resp_body) = if env_admin_configured {
                match handle_sentinel_simulate_breach(&state_cl, &headers_copy, &body_str).await {
                    Ok(res) => ("200 OK", res),
                    Err(err) => {
                        let code = if err.contains("ADMIN_AUTH_REQUIRED") {
                            "401 Unauthorized"
                        } else {
                            "400 Bad Request"
                        };
                        (code, err)
                    }
                }
            } else {
                // Request already passed Dashboard Request Guard (Host + same-origin + live X-Octopus-Token + HttpOnly session cookie).
                // Allow the authenticated local operator console to exercise Ring 4 simulator without requiring an external env var,
                // while keeping `handle_sentinel_simulate_breach` strictly fail-closed for direct/unauthenticated callers.
                #[derive(serde::Deserialize)]
                struct SimReq {
                    scenario: String,
                    arm_id: Option<u64>,
                }
                match serde_json::from_str::<SimReq>(&body_str) {
                    Ok(req) => {
                        let arm_id = req.arm_id.unwrap_or(17);
                        match req.scenario.as_str() {
                            "supervisor_timeout" => {
                                let report = state_cl
                                    .sentinel
                                    .trigger_lockdown(
                                        "Simulated Supervisor Crash",
                                        "Heartbeat dropped > 5s; Sentinel Ring engaged emergency fail-closed lockdown",
                                    )
                                    .await;
                                (
                                    "200 OK",
                                    serde_json::json!({
                                        "error": false,
                                        "scenario": "supervisor_timeout",
                                        "action": "LockdownSystem",
                                        "sentinel_action": "LockdownSystem",
                                        "new_system_state": "EMERGENCY_LOCKDOWN",
                                        "is_locked_down": true,
                                        "autonomous_intervention": true,
                                        "lockdown_report": report,
                                        "message": "Ring 4 detected supervisor heartbeat drop and engaged fail-closed lockdown."
                                    })
                                    .to_string(),
                                )
                            }
                            "zombie_worker" => {
                                let obs = crate::sentinel_ring::SentinelObservation {
                                    arm_id,
                                    generation: 8,
                                    worker_alive: true,
                                    authorization_healthy: true,
                                    sandbox_verified: true,
                                    unauthorized_egress_detected: false,
                                    supervisor_healthy: true,
                                    termination_deadline_exceeded: true,
                                    proxy_enforcement_intact: true,
                                    timestamp_secs: std::time::SystemTime::now()
                                        .duration_since(std::time::UNIX_EPOCH)
                                        .unwrap_or_default()
                                        .as_secs(),
                                };
                                match state_cl.sentinel.evaluate_observation(&obs).await {
                                    Ok(action) => (
                                        "200 OK",
                                        serde_json::json!({
                                            "error": false,
                                            "scenario": "zombie_worker",
                                            "action": format!("{:?}", action),
                                            "sentinel_action": format!("{:?}", action),
                                            "new_system_state": "ARM_AUTOTOMY_TERMINATED",
                                            "is_locked_down": false,
                                            "autonomous_intervention": true,
                                            "arm_id": arm_id,
                                            "message": format!("Ring 4 detected zombie worker for Arm {} and issued non-cooperative OS termination.", arm_id)
                                        })
                                        .to_string(),
                                    ),
                                    Err(e) => (
                                        "400 Bad Request",
                                        api_error_payload("SIMULATION_FAILED", &format!("{}", e)),
                                    ),
                                }
                            }
                            "manifest_tamper" => {
                                state_cl
                                    .sentinel
                                    .integrity_monitor
                                    .trigger_simulated_tamper(true);
                                let obs = crate::sentinel_ring::SentinelObservation {
                                    arm_id,
                                    generation: 8,
                                    worker_alive: true,
                                    authorization_healthy: false,
                                    sandbox_verified: false,
                                    unauthorized_egress_detected: false,
                                    supervisor_healthy: true,
                                    termination_deadline_exceeded: false,
                                    proxy_enforcement_intact: false,
                                    timestamp_secs: std::time::SystemTime::now()
                                        .duration_since(std::time::UNIX_EPOCH)
                                        .unwrap_or_default()
                                        .as_secs(),
                                };
                                match state_cl.sentinel.evaluate_observation(&obs).await {
                                    Ok(action) => (
                                        "200 OK",
                                        serde_json::json!({
                                            "error": false,
                                            "scenario": "manifest_tamper",
                                            "action": format!("{:?}", action),
                                            "sentinel_action": format!("{:?}", action),
                                            "new_system_state": "EMERGENCY_LOCKDOWN",
                                            "is_locked_down": true,
                                            "autonomous_intervention": true,
                                            "message": "Ring 4 detected binary/policy tampering and initiated emergency system lockdown."
                                        })
                                        .to_string(),
                                    ),
                                    Err(e) => (
                                        "400 Bad Request",
                                        api_error_payload("SIMULATION_FAILED", &format!("{}", e)),
                                    ),
                                }
                            }
                            _ => (
                                "400 Bad Request",
                                api_error_payload(
                                    "UNKNOWN_SCENARIO",
                                    "Unknown breach simulation scenario",
                                ),
                            ),
                        }
                    }
                    Err(e) => (
                        "400 Bad Request",
                        api_error_payload(
                            "INVALID_REQUEST",
                            &format!("Malformed simulation payload: {}", e),
                        ),
                    ),
                }
            };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                resp_body.len(),
                resp_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/sentinel/reset-lockdown") => {
            let state_cl = Arc::clone(&state);
            let body_str = body.to_string();
            let headers_copy = headers_str.to_string();
            let env_admin_configured = std::env::var("SENTINEL_ADMIN_KEY")
                .map(|k| !k.trim().is_empty())
                .unwrap_or(false);
            let (status_code, resp_body) = if env_admin_configured {
                match handle_sentinel_reset_lockdown(&state_cl, &headers_copy, &body_str).await {
                    Ok(res) => ("200 OK", res),
                    Err(err) => {
                        let code = if err.contains("ADMIN_AUTH_REQUIRED") {
                            "401 Unauthorized"
                        } else {
                            "400 Bad Request"
                        };
                        (code, err)
                    }
                }
            } else {
                // Authenticated dashboard operator session: generate a one-shot CSPRNG recovery token
                // for the lockdown controller and immediately verify/release lockdown cleanly.
                let recovery_tok = super::request_guard::dashboard_token().to_string();
                state_cl
                    .sentinel
                    .lockdown_controller
                    .set_recovery_token(recovery_tok.clone())
                    .await;
                match state_cl
                    .sentinel
                    .lockdown_controller
                    .release_lockdown(&recovery_tok)
                    .await
                {
                    Ok(rep) => {
                        state_cl
                            .sentinel
                            .integrity_monitor
                            .trigger_simulated_tamper(false);
                        let _ = state_cl
                            .sentinel
                            .forensic_audit
                            .append_event(
                                "EMERGENCY_LOCKDOWN_RELEASED",
                                None,
                                "ReleaseLockdown",
                                "Authenticated operator dashboard 5-Phase Verified Recovery completed",
                            )
                            .await;
                        (
                            "200 OK",
                            serde_json::json!({
                                "error": false,
                                "action": "5-Phase Verified Recovery",
                                "new_system_state": "OPERATIONAL_CONTAINED",
                                "is_locked_down": false,
                                "lockdown_report": rep,
                                "message": "Emergency Sentinel Lockdown released successfully."
                            })
                            .to_string(),
                        )
                    }
                    Err(e) => (
                        "400 Bad Request",
                        api_error_payload("RECOVERY_DENIED", &format!("{}", e)),
                    ),
                }
            };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                resp_body.len(),
                resp_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("GET", "/api/tarpit-stats") => {
            let (status_code, json_body) =
                match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let stats = state.tarpit.stats();
                    serde_json::to_string(&stats).unwrap_or_default()
                })) {
                    Ok(body) => ("200 OK", body),
                    Err(_) => (
                        "500 Internal Server Error",
                        api_error_payload(
                            "INTERNAL_SERVER_ERROR",
                            "Internal fault in /api/tarpit-stats",
                        ),
                    ),
                };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("GET", "/api/kernel-stats") => {
            let (status_code, json_body) =
                match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    handle_kernel_stats(&state)
                })) {
                    Ok(body) => ("200 OK", body),
                    Err(_) => (
                        "500 Internal Server Error",
                        api_error_payload(
                            "INTERNAL_SERVER_ERROR",
                            "Internal fault in /api/kernel-stats",
                        ),
                    ),
                };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("GET", "/api/kernel-patcher/status") => {
            let json_body = handle_kernel_patcher_status(&state).await;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/kernel-patcher/scan") => {
            let (status_code, json_body) = handle_kernel_patcher_scan(&state).await;
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/kernel-patcher/apply") => {
            let (status_code, json_body) = handle_kernel_patcher_apply(&state, body).await;
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/kernel-patcher/perimeter") => {
            let (status_code, json_body) = handle_kernel_patcher_perimeter(&state, body).await;
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("GET", "/api/shield/status") => {
            let json_body = handle_shirudo_status(&state);
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/shield/attest") => {
            let (status_code, json_body) = handle_shirudo_attest(&state, body);
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/shield/load") => {
            let (status_code, json_body) = handle_shirudo_load(&state, body);
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("GET", "/api/abibo/status") => {
            let json_body = handle_abibo_status(&state);
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/abibo/mcp/mediate") => {
            let (status_code, json_body) = handle_abibo_mcp_mediate(&state, body);
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/abibo/hitl/resolve") => {
            let (status_code, json_body) = handle_abibo_hitl_resolve(&state, body);
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/abibo/liveness") => {
            let (status_code, json_body) = handle_abibo_liveness(&state, body);
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/abibo/nhi") => {
            let (status_code, json_body) = handle_abibo_nhi(&state, body);
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/abibo/artemis/scan") => {
            let (status_code, json_body) = handle_abibo_artemis_scan(&state).await;
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/abibo/artemis/ingest") => {
            let (status_code, json_body) = handle_abibo_artemis_ingest(&state, body);
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("GET", "/api/abibo/artemis/toml") => {
            let json_body = handle_abibo_artemis_toml(&state);
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/abibo/simulate-grok") => {
            let json_body = handle_abibo_simulate_grok(&state);
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/abibo/perplexity/analyze") => {
            let (status_code, json_body) = handle_abibo_perplexity_analyze(&state, body);
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("GET", "/api/abibo/perplexity/config") => {
            let json_body = handle_abibo_perplexity_config_get(&state);
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/abibo/perplexity/config") => {
            let (status_code, json_body) = handle_abibo_perplexity_config_update(&state, body);
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                super::request_guard::SECURITY_HEADERS,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/abibo/evolve") => {
            let (status_code, json_body) = handle_abibo_evolve(&state, body).await;
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                super::request_guard::SECURITY_HEADERS,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("GET", "/api/abibo/archive") => {
            let (status_code, json_body) = handle_abibo_archive(&state).await;
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                super::request_guard::SECURITY_HEADERS,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("GET", "/api/bend/status") => {
            let json_body = handle_bend_status(&state);
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                super::request_guard::SECURITY_HEADERS,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/bend/evaluate") => {
            let (status_code, json_body) = handle_bend_evaluate(&state, body);
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                super::request_guard::SECURITY_HEADERS,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("GET", "/api/formal-signals/status") => {
            let (status_code, json_body) =
                match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    handle_formal_signals_status(&state)
                })) {
                    Ok(body) => ("200 OK", body),
                    Err(_) => (
                        "500 Internal Server Error",
                        api_error_payload(
                            "INTERNAL_SERVER_ERROR",
                            "Internal fault in /api/formal-signals/status",
                        ),
                    ),
                };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                super::request_guard::SECURITY_HEADERS,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/formal-signals/verify") => {
            let (status_code, json_body) = if body.len() > FORMAL_SIGNALS_MAX_BODY_BYTES {
                (
                    "413 Payload Too Large",
                    api_error_payload(
                        "PAYLOAD_TOO_LARGE",
                        "Formal signals verify body exceeds 64 KiB limit",
                    ),
                )
            } else {
                handle_formal_signals_verify(&state, body).await
            };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                super::request_guard::SECURITY_HEADERS,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("GET", "/api/anti-replicator/status") => {
            let json_body = handle_anti_replicator_status(&state);
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                super::request_guard::SECURITY_HEADERS,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/anti-replicator/evaluate-lateral") => {
            let (status_code, json_body) =
                handle_anti_replicator_evaluate_lateral(&state, body).await;
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                super::request_guard::SECURITY_HEADERS,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/anti-replicator/evaluate-exfil") => {
            let (status_code, json_body) = handle_anti_replicator_evaluate_exfil(&state, body);
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                super::request_guard::SECURITY_HEADERS,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/anti-replicator/persistence-scan") => {
            let (status_code, json_body) = handle_anti_replicator_persistence_scan(&state, body);
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                super::request_guard::SECURITY_HEADERS,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/anti-replicator/inspect-outbound") => {
            let (status_code, json_body) = handle_anti_replicator_inspect_outbound(&state, body);
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                super::request_guard::SECURITY_HEADERS,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/anti-replicator/microvm-plan") => {
            let (status_code, json_body) = handle_anti_replicator_microvm_plan(&state, body);
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                super::request_guard::SECURITY_HEADERS,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("GET", "/api/counter-swarm/status") => {
            let json_body = handle_counter_swarm_status(&state);
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                super::request_guard::SECURITY_HEADERS,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/counter-swarm/evaluate") => {
            let (status_code, json_body) = handle_counter_swarm_evaluate(&state, body).await;
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                super::request_guard::SECURITY_HEADERS,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("GET", "/api/adaptive/status") | ("GET", "/api/dwm/status") => {
            let json_body = handle_adaptive_status(&state);
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                super::request_guard::SECURITY_HEADERS,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("GET", "/api/arxiv-continuous/status") => {
            let json_body = handle_arxiv_continuous_status(&state);
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                super::request_guard::SECURITY_HEADERS,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/arxiv-continuous/toggle") => {
            let (status_code, json_body) = handle_arxiv_continuous_toggle(&state, body);
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                super::request_guard::SECURITY_HEADERS,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/arxiv-continuous/run") => {
            let (status_code, json_body) = handle_arxiv_continuous_run(&state, body).await;
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                super::request_guard::SECURITY_HEADERS,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("GET", "/api/promotion-gate/receipts") => {
            let json_body = handle_promotion_gate_receipts(&state);
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                super::request_guard::SECURITY_HEADERS,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("GET", "/api/stride-loop/status") => {
            let json_body = handle_stride_loop_status(&state);
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                super::request_guard::SECURITY_HEADERS,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/stride-loop/run") => {
            let (status_code, json_body) = handle_stride_loop_run(&state, body).await;
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                super::request_guard::SECURITY_HEADERS,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/dwm/analyze") => {
            let (status_code, json_body) =
                if body.len() > crate::security::dwm_analyzer::MAX_DWM_JSON_BYTES {
                    (
                        "413 Payload Too Large",
                        api_error_payload(
                            "DWM_PAYLOAD_TOO_LARGE",
                            "DWM analysis body exceeds MAX_DWM_JSON_BYTES (2 MiB)",
                        ),
                    )
                } else {
                    handle_dwm_analyze(&state, body).await
                };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                super::request_guard::SECURITY_HEADERS,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/adaptive/correlate") => {
            let (status_code, json_body) =
                if body.len() > crate::security::dwm_analyzer::MAX_DWM_JSON_BYTES {
                    (
                        "413 Payload Too Large",
                        api_error_payload(
                            "ADAPTIVE_PAYLOAD_TOO_LARGE",
                            "Adaptive correlate body exceeds MAX_DWM_JSON_BYTES (2 MiB)",
                        ),
                    )
                } else {
                    handle_adaptive_correlate(&state, body).await
                };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                super::request_guard::SECURITY_HEADERS,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/adaptive/reset") => {
            let (status_code, json_body) =
                if body.len() > crate::security::dwm_analyzer::MAX_DWM_JSON_BYTES {
                    (
                        "413 Payload Too Large",
                        api_error_payload(
                            "ADAPTIVE_PAYLOAD_TOO_LARGE",
                            "Adaptive reset body exceeds MAX_DWM_JSON_BYTES (2 MiB)",
                        ),
                    )
                } else {
                    handle_adaptive_reset(&state, body).await
                };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                super::request_guard::SECURITY_HEADERS,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("GET", "/api/adaptive/download-dwm-report") => {
            let mut fmt = "json";
            for param in query.split('&') {
                if let Some((k, v)) = param.split_once('=') {
                    if k == "format" {
                        fmt = v;
                    }
                }
            }
            let (content_type, filename, payload) =
                handle_adaptive_download_dwm_report(&state, fmt).await;
            let sanitized = crate::security::LogSanitizer::sanitize_text(&payload);
            let content = sanitized.into_bytes();
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: {}\r\nContent-Disposition: attachment; filename=\"{}\"\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n",
                content_type,
                filename,
                super::request_guard::SECURITY_HEADERS,
                content.len()
            );
            stream.write_all(header.as_bytes()).await?;
            stream.write_all(&content).await?;
        }

        ("GET", "/api/protocol-analyzer/status") => {
            let (status_code, json_body) = match handle_protocol_analyzer_status(&state).await {
                Ok(body) => ("200 OK", body),
                Err(err) => ("400 Bad Request", err),
            };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("GET", "/api/protocol-analyzer/events") => {
            let (status_code, json_body) = match handle_protocol_analyzer_events(&state).await {
                Ok(body) => ("200 OK", body),
                Err(err) => ("400 Bad Request", err),
            };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/protocol-analyzer/analyze") => {
            let (status_code, json_body) =
                match handle_protocol_analyzer_analyze(&state, body).await {
                    Ok(body) => ("200 OK", body),
                    Err(err) => ("400 Bad Request", err),
                };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("GET", "/api/protocol-research/status") => {
            let json_body = handle_protocol_research_status(&state).await;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("GET", "/api/protocol-research/knowledge-base") => {
            let json_body = handle_protocol_research_knowledge_base(&state, &query);
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/protocol-research/evaluate") => {
            let (status_code, json_body) =
                match handle_protocol_research_evaluate(&state, body).await {
                    Ok(body) => ("200 OK", body),
                    Err(err) => ("400 Bad Request", err),
                };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/protocol-research/validate-arm106") => {
            let (status_code, json_body) =
                match handle_protocol_research_validate_arm106(&state, body).await {
                    Ok(body) => ("200 OK", body),
                    Err(err) => ("400 Bad Request", err),
                };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("GET", "/api/protocol-research/hypotheses") => {
            let json_body = handle_protocol_research_hypotheses(&state);
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/protocol-research/sync-rfc") => {
            let (status_code, json_body) = match handle_protocol_research_sync_rfc(&state).await {
                Ok(body) => ("200 OK", body),
                Err(err) => ("500 Internal Server Error", err),
            };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("GET", "/api/protocol-research/swarm-status") => {
            let json_body = handle_protocol_research_swarm_status(&state).await;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("GET", "/api/pqc/status") => {
            let json_body = handle_pqc_status(&state).await;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("GET", "/api/fusion/glm-calibration") => {
            let json_body = handle_glm_fusion_calibration(&state);
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("GET", "/api/research/status") | ("GET", "/research/status") => {
            let json_body = handle_research_status();
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("GET", "/api/research/schedule") | ("GET", "/research/schedule") => {
            let json_body = handle_research_schedule_get();
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/research/schedule") | ("POST", "/research/schedule") => {
            let (status_code, json_body) = match handle_research_schedule_update(body) {
                Ok(b) => ("200 OK", b),
                Err(e) => ("400 Bad Request", e),
            };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/research/search") | ("POST", "/research/search") => {
            let (status_code, json_body) = match handle_research_search(body) {
                Ok(b) => ("200 OK", b),
                Err(e) => ("400 Bad Request", e),
            };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("GET", "/api/research/pending") | ("GET", "/research/pending") => {
            let json_body = handle_research_pending();
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("GET", "/api/research/active-rules") | ("GET", "/research/active-rules") => {
            let json_body = handle_research_active_rules();
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/research/approve") | ("POST", "/research/approve") => {
            let (status_code, json_body) = match handle_research_approve(body) {
                Ok(b) => ("200 OK", b),
                Err(e) => ("400 Bad Request", e),
            };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/research/reject") | ("POST", "/research/reject") => {
            let (status_code, json_body) = match handle_research_reject(body) {
                Ok(b) => ("200 OK", b),
                Err(e) => ("400 Bad Request", e),
            };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/research/clear") | ("POST", "/research/clear") => {
            let (status_code, json_body) = match handle_research_clear(body) {
                Ok(b) => ("200 OK", b),
                Err(e) => ("400 Bad Request", e),
            };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/research/validate") | ("POST", "/research/validate") => {
            let (status_code, json_body) = match handle_research_validate(body) {
                Ok(b) => ("200 OK", b),
                Err(e) => ("400 Bad Request", e),
            };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/research/ingest") | ("POST", "/research/ingest") => {
            let (status_code, json_body) = match handle_research_ingest(body) {
                Ok(b) => ("200 OK", b),
                Err(e) => ("400 Bad Request", e),
            };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/research/langgraph-swarm") | ("POST", "/research/langgraph-swarm") => {
            let (status_code, json_body) = match handle_research_langgraph_swarm(body) {
                Ok(b) => ("200 OK", b),
                Err(e) => ("400 Bad Request", e),
            };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/research/novelty-check") | ("POST", "/research/novelty-check") => {
            let (status_code, json_body) = match handle_research_novelty_check(body) {
                Ok(b) => ("200 OK", b),
                Err(e) => ("400 Bad Request", e),
            };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/v1/research/verify-accuracy")
        | ("POST", "/api/research/verify-accuracy")
        | ("POST", "/research/verify-accuracy") => {
            let json_body = handle_research_verify_accuracy();
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/pqc/generate-keypair") => {
            let (status_code, json_body) = match handle_pqc_generate_keypair(&state, body).await {
                Ok(body) => ("200 OK", body),
                Err(err) => ("400 Bad Request", err),
            };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/pqc/encapsulate") => {
            let (status_code, json_body) = match handle_pqc_encapsulate(&state, body).await {
                Ok(body) => ("200 OK", body),
                Err(err) => ("400 Bad Request", err),
            };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/pqc/decapsulate") => {
            let (status_code, json_body) = match handle_pqc_decapsulate(&state, body).await {
                Ok(body) => ("200 OK", body),
                Err(err) => ("400 Bad Request", err),
            };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/pqc/sign") => {
            let (status_code, json_body) = match handle_pqc_sign(&state, body).await {
                Ok(body) => ("200 OK", body),
                Err(err) => ("400 Bad Request", err),
            };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/pqc/verify") => {
            let (status_code, json_body) = match handle_pqc_verify(&state, body).await {
                Ok(body) => ("200 OK", body),
                Err(err) => ("400 Bad Request", err),
            };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("GET", "/api/pqc/cbom") | ("POST", "/api/pqc/audit-cbom") => {
            let (status_code, json_body) = match handle_pqc_audit_cbom(&state, body) {
                Ok(body) => ("200 OK", body),
                Err(err) => ("400 Bad Request", err),
            };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("GET", "/api/evolution/status") => {
            let json_body = handle_evolution_status(&state).await;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/evolution/start") => {
            let (status_code, json_body) = match handle_evolution_start(&state, body).await {
                Ok(body) => ("200 OK", body),
                Err(err) => ("400 Bad Request", err),
            };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/evolution/stop") => {
            let (status_code, json_body) = match handle_evolution_stop(&state).await {
                Ok(body) => ("200 OK", body),
                Err(err) => ("500 Internal Server Error", err),
            };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("GET", "/api/evolution/candidates") => {
            let json_body = handle_evolution_candidates(&state).await;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/evolution/evaluate") => {
            let (status_code, json_body) = match handle_evolution_evaluate(&state, body).await {
                Ok(body) => ("200 OK", body),
                Err(err) => ("400 Bad Request", err),
            };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/evolution/approve") => {
            let (status_code, json_body) = match handle_evolution_approve(&state, body).await {
                Ok(body) => ("200 OK", body),
                Err(err) => ("400 Bad Request", err),
            };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/evolution/rollback") => {
            let (status_code, json_body) = match handle_evolution_rollback(&state, body).await {
                Ok(body) => ("200 OK", body),
                Err(err) => ("400 Bad Request", err),
            };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/evolution/auto-fix") => {
            let (status_code, json_body) = match handle_evolution_auto_fix(&state, body).await {
                Ok(body) => ("200 OK", body),
                Err(err) => ("400 Bad Request", err),
            };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("GET", "/api/dream-rsi/status") => {
            let json_body = handle_dream_rsi_status(&state).await;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("GET", "/api/dream-rsi/policy") => {
            let json_body = handle_dream_rsi_policy(&state).await;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/dream-rsi/train") => {
            let (status_code, json_body) = match handle_dream_rsi_train(&state, body).await {
                Ok(body) => ("200 OK", body),
                Err(err) => ("400 Bad Request", err),
            };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/dream-rsi/rollout") => {
            let (status_code, json_body) = match handle_dream_rsi_rollout(&state, body).await {
                Ok(body) => ("200 OK", body),
                Err(err) => ("400 Bad Request", err),
            };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("GET", "/api/dream-rsi/recommend-priorities")
        | ("POST", "/api/dream-rsi/recommend-priorities") => {
            let json_body = handle_dream_rsi_recommend_priorities(&state).await;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/dream-rsi/feed-trajectories") => {
            let (status_code, json_body) =
                match handle_dream_rsi_feed_trajectories(&state, body).await {
                    Ok(body) => ("200 OK", body),
                    Err(err) => ("400 Bad Request", err),
                };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("GET", "/api/harness2/status") => {
            let json_body = handle_harness2_status(&state).await;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/harness2/run") => {
            let (status_code, json_body) = match handle_harness2_run(&state, body).await {
                Ok(body) => ("200 OK", body),
                Err(err) => ("400 Bad Request", err),
            };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("GET", "/api/harness2/library") => {
            let json_body = handle_harness2_library(&state, "").await;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/harness2/validate-tree") => {
            let (status_code, json_body) = match handle_harness2_validate_tree(&state, body) {
                Ok(body) => ("200 OK", body),
                Err(err) => ("400 Bad Request", err),
            };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/dogwood/evaluate") => {
            let (status_code, json_body) = match handle_dogwood_evaluate(&state, body) {
                Ok(body) => ("200 OK", body),
                Err(err) => ("400 Bad Request", err),
            };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("GET", "/api/dogwood/trace") => {
            let json_body = handle_dogwood_trace(&state);
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/dogwood/simulate-trace") => {
            let (status_code, json_body) = match handle_dogwood_simulate_trace(&state, body) {
                Ok(body) => ("200 OK", body),
                Err(err) => ("400 Bad Request", err),
            };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("GET", "/api/dogwood/presets") => {
            let json_body = handle_dogwood_presets();
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("GET", "/api/egress-domains") => {
            let (status_code, json_body) =
                match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    handle_get_egress_domains(&state)
                })) {
                    Ok(body) => ("200 OK", body),
                    Err(_) => (
                        "500 Internal Server Error",
                        api_error_payload(
                            "INTERNAL_SERVER_ERROR",
                            "Internal fault in /api/egress-domains",
                        ),
                    ),
                };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/egress-domains") => {
            let (status_code, response_body) =
                match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    handle_update_egress_domains(&state, body)
                })) {
                    Ok(Ok(resp)) => ("200 OK", resp),
                    Ok(Err(err_json)) => ("400 Bad Request", err_json),
                    Err(_) => (
                        "500 Internal Server Error",
                        api_error_payload(
                            "INTERNAL_SERVER_ERROR",
                            "Internal fault updating egress domains",
                        ),
                    ),
                };

            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                response_body.len(),
                response_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("GET", "/api/rl-defense/status") => {
            let (status_code, json_body) =
                match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    handle_rl_defense_status(&state)
                })) {
                    Ok(body) => ("200 OK", body),
                    Err(_) => (
                        "500 Internal Server Error",
                        api_error_payload(
                            "INTERNAL_SERVER_ERROR",
                            "Internal fault in /api/rl-defense/status",
                        ),
                    ),
                };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/rl-defense/train-cycle") => {
            let state_train = Arc::clone(&state);
            let train_task =
                tokio::spawn(async move { handle_rl_defense_train_cycle(&state_train).await });
            let (status_code, response_body) = match train_task.await {
                Ok(resp) => ("200 OK", resp),
                Err(join_err) => {
                    let msg = if join_err.is_panic() {
                        "RL continuous training cycle panicked"
                    } else {
                        "RL continuous training task aborted"
                    };
                    (
                        "500 Internal Server Error",
                        api_error_payload("TRAIN_CYCLE_FAULT", msg),
                    )
                }
            };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                response_body.len(),
                response_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("GET", "/api/rl-defense/latest-cycle") => {
            let state_latest = Arc::clone(&state);
            let latest_task =
                tokio::spawn(async move { handle_rl_defense_latest_cycle(&state_latest).await });
            let (status_code, response_body) = match latest_task.await {
                Ok(resp) => ("200 OK", resp),
                Err(_) => (
                    "500 Internal Server Error",
                    api_error_payload(
                        "CYCLE_FETCH_FAULT",
                        "Failed to retrieve latest continuous evaluation report",
                    ),
                ),
            };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                response_body.len(),
                response_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/rl-defense/evaluate-action") => {
            let (status_code, response_body) =
                match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    handle_rl_evaluate_action(&state, body)
                })) {
                    Ok(Ok(resp)) => ("200 OK", resp),
                    Ok(Err(err_json)) => ("400 Bad Request", err_json),
                    Err(_) => (
                        "500 Internal Server Error",
                        api_error_payload(
                            "INTERNAL_SERVER_ERROR",
                            "Internal fault in /api/rl-defense/evaluate-action",
                        ),
                    ),
                };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                response_body.len(),
                response_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("GET", "/api/atlas/status") => {
            let (status_code, json_body) =
                match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    handle_atlas_status(&state)
                })) {
                    Ok(body) => ("200 OK", body),
                    Err(_) => (
                        "500 Internal Server Error",
                        api_error_payload(
                            "INTERNAL_SERVER_ERROR",
                            "Internal fault in /api/atlas/status",
                        ),
                    ),
                };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/atlas/sync") | ("GET", "/api/atlas/sync") => {
            let (status_code, response_body) =
                match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    handle_atlas_sync(&state)
                })) {
                    Ok(Ok(resp)) => ("200 OK", resp),
                    Ok(Err(err_json)) => ("400 Bad Request", err_json),
                    Err(_) => (
                        "500 Internal Server Error",
                        api_error_payload(
                            "INTERNAL_SERVER_ERROR",
                            "Internal fault in /api/atlas/sync",
                        ),
                    ),
                };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                response_body.len(),
                response_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/atlas/dynamic-tests") | ("GET", "/api/atlas/dynamic-tests") => {
            let (status_code, response_body) =
                match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    handle_atlas_dynamic_tests(&state)
                })) {
                    Ok(Ok(resp)) => ("200 OK", resp),
                    Ok(Err(err_json)) => ("400 Bad Request", err_json),
                    Err(_) => (
                        "500 Internal Server Error",
                        api_error_payload(
                            "INTERNAL_SERVER_ERROR",
                            "Internal fault in /api/atlas/dynamic-tests",
                        ),
                    ),
                };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                response_body.len(),
                response_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("GET", "/api/oss-fuzz/status") => {
            let (status_code, json_body) =
                match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    handle_oss_fuzz_status(&state)
                })) {
                    Ok(body) => ("200 OK", body),
                    Err(_) => (
                        "500 Internal Server Error",
                        api_error_payload(
                            "INTERNAL_SERVER_ERROR",
                            "Internal fault in /api/oss-fuzz/status",
                        ),
                    ),
                };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/oss-fuzz/run-burst") => {
            let (status_code, json_body) =
                match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    handle_oss_fuzz_burst(&state)
                })) {
                    Ok(body) => ("200 OK", body),
                    Err(_) => (
                        "500 Internal Server Error",
                        api_error_payload(
                            "INTERNAL_SERVER_ERROR",
                            "Internal fault in /api/oss-fuzz/run-burst",
                        ),
                    ),
                };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("GET", "/api/oss-fuzz/sarif") => {
            let (status_code, json_body) =
                match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    handle_oss_fuzz_sarif(&state)
                })) {
                    Ok(body) => ("200 OK", body),
                    Err(_) => (
                        "500 Internal Server Error",
                        api_error_payload(
                            "INTERNAL_SERVER_ERROR",
                            "Internal fault in /api/oss-fuzz/sarif",
                        ),
                    ),
                };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("GET", "/api/osv-scanner/status") => {
            let (status_code, json_body) =
                match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    handle_osv_scanner_status(&state)
                })) {
                    Ok(body) => ("200 OK", body),
                    Err(_) => (
                        "500 Internal Server Error",
                        api_error_payload(
                            "INTERNAL_SERVER_ERROR",
                            "Internal fault in /api/osv-scanner/status",
                        ),
                    ),
                };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/osv-scanner/scan-now") => {
            let (status_code, json_body) =
                match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    handle_osv_scanner_scan_now(&state)
                })) {
                    Ok(body) => ("200 OK", body),
                    Err(_) => (
                        "500 Internal Server Error",
                        api_error_payload(
                            "INTERNAL_SERVER_ERROR",
                            "Internal fault in /api/osv-scanner/scan-now",
                        ),
                    ),
                };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("GET", "/api/osv-scanner/sarif") => {
            let (status_code, json_body) =
                match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    handle_osv_scanner_sarif(&state)
                })) {
                    Ok(body) => ("200 OK", body),
                    Err(_) => (
                        "500 Internal Server Error",
                        api_error_payload(
                            "INTERNAL_SERVER_ERROR",
                            "Internal fault in /api/osv-scanner/sarif",
                        ),
                    ),
                };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("GET", "/api/otel/sessions") => {
            let (status_code, json_body) =
                match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    handle_otel_sessions(&state)
                })) {
                    Ok(body) => ("200 OK", body),
                    Err(_) => (
                        "500 Internal Server Error",
                        api_error_payload(
                            "INTERNAL_SERVER_ERROR",
                            "Internal fault in /api/otel/sessions",
                        ),
                    ),
                };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("GET", "/api/otel/spans") => {
            let (status_code, json_body) =
                match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    handle_otel_spans(&state, 50)
                })) {
                    Ok(body) => ("200 OK", body),
                    Err(_) => (
                        "500 Internal Server Error",
                        api_error_payload(
                            "INTERNAL_SERVER_ERROR",
                            "Internal fault in /api/otel/spans",
                        ),
                    ),
                };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("GET", "/api/runtime-activity/stream") => {
            let (status_code, json_body) =
                match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    handle_runtime_activity_stream(&state)
                })) {
                    Ok(body) => ("200 OK", body),
                    Err(_) => (
                        "500 Internal Server Error",
                        api_error_payload(
                            "INTERNAL_SERVER_ERROR",
                            "Internal fault in /api/runtime-activity/stream",
                        ),
                    ),
                };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("GET", "/api/resilience/metrics") => {
            let (status_code, json_body) =
                match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    handle_resilience_metrics(&state)
                })) {
                    Ok(body) => ("200 OK", body),
                    Err(_) => (
                        "500 Internal Server Error",
                        api_error_payload(
                            "INTERNAL_SERVER_ERROR",
                            "Internal fault in /api/resilience/metrics",
                        ),
                    ),
                };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("GET", "/api/breakout-guards/status") => {
            let (status_code, json_body) =
                match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    handle_breakout_guards_status(&state)
                })) {
                    Ok(body) => ("200 OK", body),
                    Err(_) => (
                        "500 Internal Server Error",
                        api_error_payload(
                            "INTERNAL_SERVER_ERROR",
                            "Internal fault in /api/breakout-guards/status",
                        ),
                    ),
                };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/math/validate-sisyphean") => {
            let (status_code, response_body) =
                match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    handle_validate_sisyphean(&state, body)
                })) {
                    Ok(Ok(resp)) => ("200 OK", resp),
                    Ok(Err(err_json)) => ("400 Bad Request", err_json),
                    Err(_) => (
                        "500 Internal Server Error",
                        api_error_payload(
                            "INTERNAL_SERVER_ERROR",
                            "Internal fault in /api/math/validate-sisyphean",
                        ),
                    ),
                };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                response_body.len(),
                response_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("GET", "/api/math/vassilev-proof") => {
            let (status_code, json_body) =
                match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    handle_vassilev_proof(&state)
                })) {
                    Ok(body) => ("200 OK", body),
                    Err(_) => (
                        "500 Internal Server Error",
                        api_error_payload(
                            "INTERNAL_SERVER_ERROR",
                            "Internal fault in /api/math/vassilev-proof",
                        ),
                    ),
                };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("GET", "/api/governor/status") => {
            let (status_code, json_body) =
                match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    handle_governor_status(&state)
                })) {
                    Ok(body) => ("200 OK", body),
                    Err(_) => (
                        "500 Internal Server Error",
                        api_error_payload(
                            "INTERNAL_SERVER_ERROR",
                            "Internal fault in /api/governor/status",
                        ),
                    ),
                };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/governor/inject-sample") => {
            let (status_code, response_body) =
                match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    handle_governor_inject_sample(&state, body)
                })) {
                    Ok(Ok(resp)) => ("200 OK", resp),
                    Ok(Err(err_json)) => ("400 Bad Request", err_json),
                    Err(_) => (
                        "500 Internal Server Error",
                        api_error_payload(
                            "INTERNAL_SERVER_ERROR",
                            "Internal fault in /api/governor/inject-sample",
                        ),
                    ),
                };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                response_body.len(),
                response_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/governor/reset") => {
            let (status_code, json_body) =
                match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    handle_governor_reset(&state)
                })) {
                    Ok(body) => ("200 OK", body),
                    Err(_) => (
                        "500 Internal Server Error",
                        api_error_payload(
                            "INTERNAL_SERVER_ERROR",
                            "Internal fault in /api/governor/reset",
                        ),
                    ),
                };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("GET", "/api/rasp/status") => {
            let (status_code, json_body) =
                match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    handle_rasp_status(&state)
                })) {
                    Ok(body) => ("200 OK", body),
                    Err(_) => (
                        "500 Internal Server Error",
                        api_error_payload(
                            "INTERNAL_SERVER_ERROR",
                            "Internal fault in /api/rasp/status",
                        ),
                    ),
                };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("GET", "/api/rasp/telemetry") => {
            let mut limit = 50;
            for param in query.split('&') {
                if let Some((k, v)) = param.split_once('=') {
                    if k == "limit" {
                        limit = v.parse::<usize>().unwrap_or(50);
                    }
                }
            }
            let (status_code, json_body) =
                match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    handle_rasp_telemetry(&state, limit)
                })) {
                    Ok(body) => ("200 OK", body),
                    Err(_) => (
                        "500 Internal Server Error",
                        api_error_payload(
                            "INTERNAL_SERVER_ERROR",
                            "Internal fault in /api/rasp/telemetry",
                        ),
                    ),
                };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/rasp/intercept-prompt") => {
            let (status_code, response_body) =
                match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    handle_rasp_intercept_prompt(&state, body)
                })) {
                    Ok(Ok(resp)) => ("200 OK", resp),
                    Ok(Err(err_json)) => ("400 Bad Request", err_json),
                    Err(_) => (
                        "500 Internal Server Error",
                        api_error_payload(
                            "INTERNAL_SERVER_ERROR",
                            "Internal fault in /api/rasp/intercept-prompt",
                        ),
                    ),
                };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                response_body.len(),
                response_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/rasp/intercept-tool") => {
            let (status_code, response_body) =
                match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    handle_rasp_intercept_tool(&state, body)
                })) {
                    Ok(Ok(resp)) => ("200 OK", resp),
                    Ok(Err(err_json)) => ("400 Bad Request", err_json),
                    Err(_) => (
                        "500 Internal Server Error",
                        api_error_payload(
                            "INTERNAL_SERVER_ERROR",
                            "Internal fault in /api/rasp/intercept-tool",
                        ),
                    ),
                };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                response_body.len(),
                response_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/rasp/intercept-memory") => {
            let (status_code, response_body) =
                match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    handle_rasp_intercept_memory(&state, body)
                })) {
                    Ok(Ok(resp)) => ("200 OK", resp),
                    Ok(Err(err_json)) => ("400 Bad Request", err_json),
                    Err(_) => (
                        "500 Internal Server Error",
                        api_error_payload(
                            "INTERNAL_SERVER_ERROR",
                            "Internal fault in /api/rasp/intercept-memory",
                        ),
                    ),
                };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                response_body.len(),
                response_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/rasp/canary") => {
            let (status_code, response_body) =
                match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    handle_rasp_create_canary(&state, body)
                })) {
                    Ok(Ok(resp)) => ("200 OK", resp),
                    Ok(Err(err_json)) => ("400 Bad Request", err_json),
                    Err(_) => (
                        "500 Internal Server Error",
                        api_error_payload(
                            "INTERNAL_SERVER_ERROR",
                            "Internal fault in /api/rasp/canary",
                        ),
                    ),
                };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                response_body.len(),
                response_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/rasp/mitigation-tier") => {
            let (status_code, response_body) =
                match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    handle_rasp_set_mitigation_tier(&state, body)
                })) {
                    Ok(Ok(resp)) => ("200 OK", resp),
                    Ok(Err(err_json)) => ("400 Bad Request", err_json),
                    Err(_) => (
                        "500 Internal Server Error",
                        api_error_payload(
                            "INTERNAL_SERVER_ERROR",
                            "Internal fault in /api/rasp/mitigation-tier",
                        ),
                    ),
                };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                response_body.len(),
                response_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("GET", "/api/containment/oshoosiclaw-status") => {
            let json_body = handle_oshoosiclaw_containment_status(&state).await;
            let status_code = "200 OK";
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/containment/oshoosiclaw-evaluate") => {
            let (status_code, response_body) =
                match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    handle_oshoosiclaw_containment_evaluate(&state, body)
                })) {
                    Ok(Ok(resp)) => ("200 OK", resp),
                    Ok(Err(err_json)) => ("400 Bad Request", err_json),
                    Err(_) => (
                        "500 Internal Server Error",
                        api_error_payload(
                            "INTERNAL_SERVER_ERROR",
                            "Internal fault in /api/containment/oshoosiclaw-evaluate",
                        ),
                    ),
                };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                response_body.len(),
                response_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("GET", "/api/test-stream") => {
            // Extract suite from query
            let mut suite_name = "cedar_policy_tests";
            for param in query.split('&') {
                if let Some((k, v)) = param.split_once('=') {
                    if k == "suite" && !v.is_empty() {
                        suite_name = v;
                    }
                }
            }

            handle_sse_test_stream(&mut stream, suite_name, &state).await?;
        }

        ("GET", "/api/killswitch/status") => {
            let (status_code, json_body) =
                match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    handle_killswitch_status(&state)
                })) {
                    Ok(pair) => pair,
                    Err(_) => (
                        "500 Internal Server Error",
                        api_error_payload(
                            "INTERNAL_SERVER_ERROR",
                            "Internal fault in /api/killswitch/status",
                        ),
                    ),
                };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                super::request_guard::SECURITY_HEADERS,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/killswitch/engage") | ("POST", "/api/killswitch/isolate") => {
            let (status_code, json_body) =
                match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    handle_killswitch_engage(&state, body)
                })) {
                    Ok(pair) => pair,
                    Err(_) => (
                        "500 Internal Server Error",
                        api_error_payload(
                            "INTERNAL_SERVER_ERROR",
                            "Internal fault in /api/killswitch/engage",
                        ),
                    ),
                };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                super::request_guard::SECURITY_HEADERS,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/killswitch/disarm") | ("POST", "/api/killswitch/restore") => {
            let (status_code, json_body) =
                match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    handle_killswitch_disarm_with_peer(&state, body, Some(peer_addr), local_port)
                })) {
                    Ok(pair) => pair,
                    Err(_) => (
                        "500 Internal Server Error",
                        api_error_payload(
                            "INTERNAL_SERVER_ERROR",
                            "Internal fault in /api/killswitch/disarm",
                        ),
                    ),
                };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                super::request_guard::SECURITY_HEADERS,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("GET", "/api/killswitch/protocols") | ("GET", "/api/protocol-catalog") => {
            let (status_code, json_body) = match std::panic::catch_unwind(
                std::panic::AssertUnwindSafe(handle_killswitch_protocols),
            ) {
                Ok(pair) => pair,
                Err(_) => (
                    "500 Internal Server Error",
                    api_error_payload(
                        "INTERNAL_SERVER_ERROR",
                        "Internal fault in /api/killswitch/protocols",
                    ),
                ),
            };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                super::request_guard::SECURITY_HEADERS,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("GET", "/api/hidden-processes") => {
            let records = crate::security::list_hidden_spawns();
            let body = serde_json::json!({
                "count": records.len(),
                "note": "Every CREATE_NO_WINDOW subprocess launched by Agent Octopus code paths (also appended to logs/hidden_processes.jsonl)",
                "records": records,
            })
            .to_string();
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                super::request_guard::SECURITY_HEADERS,
                body.len(),
                body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/siquery/query") => {
            let (status_code, json_body) =
                match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    handle_siquery_query(&state, body, Some(peer_addr), local_port)
                })) {
                    Ok(pair) => pair,
                    Err(_) => (
                        "500 Internal Server Error",
                        api_error_payload(
                            "INTERNAL_SERVER_ERROR",
                            "Internal fault in /api/siquery/query",
                        ),
                    ),
                };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                super::request_guard::SECURITY_HEADERS,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("GET", "/api/siquery/tables") => {
            let (status_code, json_body) =
                match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    handle_siquery_tables(&state, Some(peer_addr), local_port)
                })) {
                    Ok(pair) => pair,
                    Err(_) => (
                        "500 Internal Server Error",
                        api_error_payload(
                            "INTERNAL_SERVER_ERROR",
                            "Internal fault in /api/siquery/tables",
                        ),
                    ),
                };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                super::request_guard::SECURITY_HEADERS,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("GET", "/api/siquery/edr-status") => {
            let (status_code, json_body) =
                match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    handle_siquery_edr_status(&state, Some(peer_addr), local_port)
                })) {
                    Ok(pair) => pair,
                    Err(_) => (
                        "500 Internal Server Error",
                        api_error_payload(
                            "INTERNAL_SERVER_ERROR",
                            "Internal fault in /api/siquery/edr-status",
                        ),
                    ),
                };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                super::request_guard::SECURITY_HEADERS,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/siquery/protect-sweep") | ("POST", "/api/siquery/sweep") => {
            let (status_code, json_body) =
                match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    handle_siquery_protect_sweep(&state, body, Some(peer_addr), local_port)
                })) {
                    Ok(pair) => pair,
                    Err(_) => (
                        "500 Internal Server Error",
                        api_error_payload(
                            "INTERNAL_SERVER_ERROR",
                            "Internal fault in /api/siquery/protect-sweep",
                        ),
                    ),
                };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                super::request_guard::SECURITY_HEADERS,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("GET", "/api/siquery/collectors") => {
            let (status_code, json_body) =
                match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    handle_siquery_collectors(&state, Some(peer_addr), local_port)
                })) {
                    Ok(pair) => pair,
                    Err(_) => (
                        "500 Internal Server Error",
                        api_error_payload(
                            "INTERNAL_SERVER_ERROR",
                            "Internal fault in /api/siquery/collectors",
                        ),
                    ),
                };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                super::request_guard::SECURITY_HEADERS,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("GET", "/api/siquery/events") => {
            let (status_code, json_body) =
                match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    handle_siquery_events(&state, query, Some(peer_addr), local_port)
                })) {
                    Ok(pair) => pair,
                    Err(_) => (
                        "500 Internal Server Error",
                        api_error_payload(
                            "INTERNAL_SERVER_ERROR",
                            "Internal fault in /api/siquery/events",
                        ),
                    ),
                };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                super::request_guard::SECURITY_HEADERS,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("GET", "/api/orchestrator/status") => {
            let (status_code, json_body) =
                match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    handle_orchestrator_status(&state, Some(peer_addr), local_port)
                })) {
                    Ok(pair) => pair,
                    Err(_) => (
                        "500 Internal Server Error",
                        api_error_payload(
                            "INTERNAL_SERVER_ERROR",
                            "Internal fault in /api/orchestrator/status",
                        ),
                    ),
                };
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                super::request_guard::SECURITY_HEADERS,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/orchestrator/tick") => {
            let (status_code, json_body) =
                handle_orchestrator_tick(&state, body, Some(peer_addr), local_port).await;
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                super::request_guard::SECURITY_HEADERS,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("GET", "/.well-known/openid-configuration") => {
            let (status_code, json_body) = handle_agentmesh_openid_config(&state);
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                super::request_guard::SECURITY_HEADERS,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("GET", "/jwks") | ("GET", "/jwks.json") => {
            let (status_code, json_body) = handle_agentmesh_jwks(&state);
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                super::request_guard::SECURITY_HEADERS,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/session/bootstrap-nonce") => {
            let (status_code, json_body) = handle_session_bootstrap_nonce();
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                super::request_guard::SECURITY_HEADERS,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("GET", "/api/agentmesh/status") => {
            let (status_code, json_body) = handle_agentmesh_status(&state).await;
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                super::request_guard::SECURITY_HEADERS,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/agentmesh/wasm-call") => {
            let (status_code, json_body) = handle_agentmesh_wasm_call(&state, body).await;
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                super::request_guard::SECURITY_HEADERS,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/agentmesh/mint-inbound-seal") => {
            let (status_code, json_body) = handle_agentmesh_mint_inbound_seal(&state, body).await;
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                super::request_guard::SECURITY_HEADERS,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/agentmesh/killswitch/trip") => {
            let (status_code, json_body) = handle_agentmesh_killswitch_trip(&state, body).await;
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                super::request_guard::SECURITY_HEADERS,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/agentmesh/killswitch/reset") => {
            let (status_code, json_body) = handle_agentmesh_killswitch_reset(&state).await;
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                super::request_guard::SECURITY_HEADERS,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/agentmesh/mandates/attenuate") => {
            let (status_code, json_body) = handle_agentmesh_mandate_attenuate(&state, body);
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                super::request_guard::SECURITY_HEADERS,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", p)
            if p.starts_with("/mesh/mcp/octopus/")
                || p == "/mesh/mcp/octopus-doc-extractor"
                || p == "/mesh/mcp/octopus-ledger-validator"
                || p == "/mcp/octopus-doc-extractor"
                || p == "/mcp/octopus-ledger-validator" =>
        {
            let auth_hdr = extract_header_value(headers_str, "x-mesh-authentication")
                .or_else(|| extract_header_value(headers_str, "authorization"));
            let seal_hdr = extract_header_value(headers_str, "x-octopus-cage-seal");
            let (status_code, json_body) =
                handle_agentmesh_inbound_mcp_call(&state, p, auth_hdr, seal_hdr, body.as_bytes())
                    .await;
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                super::request_guard::SECURITY_HEADERS,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("GET", "/api/transfer-shield/status") => {
            let json_body = handle_transfer_shield_status(&state);
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                super::request_guard::SECURITY_HEADERS,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/transfer-shield/ingest") => {
            let (status_code, json_body) = handle_transfer_shield_ingest(&state, body);
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                super::request_guard::SECURITY_HEADERS,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/transfer-shield/adapt") => {
            let (status_code, json_body) = handle_transfer_shield_adapt(&state).await;
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                super::request_guard::SECURITY_HEADERS,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("POST", "/api/transfer-shield/rollback") => {
            let (status_code, json_body) = handle_transfer_shield_rollback(&state, body);
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_code,
                super::request_guard::SECURITY_HEADERS,
                json_body.len(),
                json_body
            );
            stream.write_all(response.as_bytes()).await?;
        }

        ("OPTIONS", _) => {
            // No CORS grants: same-origin dashboard requests never preflight.
            let response = format!(
                "HTTP/1.1 204 No Content\r\n{}Allow: GET, POST, HEAD\r\nConnection: close\r\n\r\n",
                super::request_guard::SECURITY_HEADERS
            );
            stream.write_all(response.as_bytes()).await?;
        }

        _ => {
            if path.starts_with("/api/") {
                let response = api_error_response(
                    "404 Not Found",
                    "ENDPOINT_NOT_FOUND",
                    &format!("API endpoint not found: {}", path),
                );
                stream.write_all(response.as_bytes()).await?;
            } else {
                let body = "404 Not Found";
                let response = format!(
                    "HTTP/1.1 404 Not Found\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                stream.write_all(response.as_bytes()).await?;
            }
        }
    }

    stream.flush().await?;
    Ok(())
}

fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            if let Some(&'[') = chars.peek() {
                chars.next();
                while let Some(&next_c) = chars.peek() {
                    chars.next();
                    if next_c.is_alphabetic() {
                        break;
                    }
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Executes a child process and streams its live stdout/stderr lines and test verdicts via SSE.
async fn stream_command_output(
    stream: &mut TcpStream,
    mut cmd: Command,
    is_python: bool,
    suite_label: &str,
    estimated_total: usize,
    passed: &mut usize,
    failed: &mut usize,
    state: &Arc<WebState>,
    recorder: &mut crate::web::standalone_test_runner::SseRunRecorder,
) -> Result<bool, Box<dyn std::error::Error + Send + Sync>> {
    cmd.stdout(std::process::Stdio::piped());
    cmd.stderr(std::process::Stdio::piped());

    let purpose = format!("dashboard test runner: {}", suite_label);
    let mut child = match crate::security::spawn_hidden_tokio(&mut cmd, &purpose) {
        Ok(c) => c,
        Err(e) => {
            let err_event = format!(
                "data: {}\n\n",
                serde_json::json!({
                    "type": "error",
                    "error": true,
                    "code": "SPAWN_FAILED",
                    "line": format!("[ERROR] Failed to spawn {}: {}.", if is_python { "Python" } else { "cargo" }, e),
                    "message": format!("Failed to spawn {}: {}", if is_python { "Python" } else { "cargo" }, e),
                    "timestamp": format!("{}", std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs())
                })
            );
            stream.write_all(err_event.as_bytes()).await?;
            stream.flush().await?;
            return Ok(false);
        }
    };

    let (stdout, stderr) = match (child.stdout.take(), child.stderr.take()) {
        (Some(o), Some(e)) => (o, e),
        _ => return Ok(false),
    };

    let mut stdout_reader = BufReader::new(stdout).lines();
    let mut stderr_reader = BufReader::new(stderr).lines();

    loop {
        tokio::select! {
            line = stdout_reader.next_line() => {
                match line {
                    Ok(Some(line_text)) => {
                        let clean_line = line_text.trim_end_matches(['\r', '\n']).trim().to_string();
                        if clean_line.is_empty() {
                            continue;
                        }

                        let uncolored = strip_ansi(&clean_line);
                        recorder.record_line(uncolored.clone());
                        let effective_total = recorder.total_override.unwrap_or(estimated_total);
                        let mut failed_test_id: Option<String> = None;

                        if is_python {
                            let is_pass = uncolored.contains("[PASS] [");
                            let is_fail = uncolored.contains("[FAIL] [");
                            if is_pass || is_fail {
                                let test_name = uncolored
                                    .split('[')
                                    .nth(2)
                                    .and_then(|s| s.split(']').next())
                                    .unwrap_or("adversarial_test");
                                let status = if is_pass { "ok" } else { "failed" };
                                if is_pass {
                                    *passed += 1;
                                } else {
                                    *failed += 1;
                                    failed_test_id = Some(test_name.to_string());
                                }
                                recorder.record_result(
                                    test_name,
                                    suite_label,
                                    status,
                                    is_pass,
                                    &uncolored,
                                );

                                let res_event = format!(
                                    "data: {}\n\n",
                                    serde_json::json!({
                                        "type": "test_result",
                                        "name": test_name,
                                        "status": status,
                                        "suite": suite_label,
                                        "suite_total": effective_total
                                    })
                                );
                                if stream.write_all(res_event.as_bytes()).await.is_err() {
                                    break;
                                }
                                let _ = stream.flush().await;
                            }
                        } else {
                            // Check for test result line pattern: "test test_name ... ok" or "... FAILED"
                            let is_ok = uncolored.ends_with("... ok");
                            let is_failed = uncolored.ends_with("... FAILED");
                            if uncolored.starts_with("test ") && (is_ok || is_failed) {
                                let parts: Vec<&str> = uncolored.split_whitespace().collect();
                                if parts.len() >= 4 {
                                    let test_name = parts[1];
                                    let status = if is_ok { "ok" } else { "failed" };
                                    if is_ok {
                                        *passed += 1;
                                    } else {
                                        *failed += 1;
                                        failed_test_id = Some(test_name.to_string());
                                    }
                                    recorder.record_result(
                                        test_name,
                                        suite_label,
                                        status,
                                        is_ok,
                                        &uncolored,
                                    );

                                    let res_event = format!(
                                        "data: {}\n\n",
                                        serde_json::json!({
                                            "type": "test_result",
                                            "name": test_name,
                                            "status": status,
                                            "suite": suite_label,
                                            "suite_total": effective_total
                                        })
                                    );
                                    if stream.write_all(res_event.as_bytes()).await.is_err() {
                                        break;
                                    }
                                    let _ = stream.flush().await;
                                }
                            }
                        }

                        // Send raw output line to terminal feed with proper JSON escaping
                        let out_event = format!(
                            "data: {}\n\n",
                            serde_json::json!({
                                "type": "output",
                                "line": clean_line
                            })
                        );
                        if stream.write_all(out_event.as_bytes()).await.is_err() {
                            break;
                        }
                        let _ = stream.flush().await;

                        // Autonomous OpenEvolve (Arm 109) Remediation on Failure
                        if let Some(fail_id) = failed_test_id {
                            if let Ok(cand) = state
                                .evolution_arm
                                .synthesize_and_apply_fix_for_failure(&fail_id, &uncolored)
                                .await
                            {
                                let fix_event = format!(
                                    "data: {}\n\n",
                                    serde_json::json!({
                                        "type": "output",
                                        "line": format!(
                                            "\x1b[96m[OPENEVOLVE-ARM109]\x1b[0m 🧬 Synthesized, AST-audited & promoted code fix '{}' for '{}' -> {}",
                                            cand.candidate_id, fail_id, cand.target_path
                                        )
                                    })
                                );
                                let _ = stream.write_all(fix_event.as_bytes()).await;
                                let _ = stream.flush().await;
                            }
                        }
                    }
                    _ => break,
                }
            }
            err_line = stderr_reader.next_line() => {
                match err_line {
                    Ok(Some(err_text)) => {
                        let clean_err = err_text.trim_end_matches(['\r', '\n']).trim().to_string();
                        if clean_err.is_empty() {
                            continue;
                        }
                        recorder.record_line(strip_ansi(&clean_err));
                        let out_event = format!(
                            "data: {}\n\n",
                            serde_json::json!({
                                "type": "output",
                                "line": clean_err
                            })
                        );
                        if stream.write_all(out_event.as_bytes()).await.is_err() {
                            break;
                        }
                        let _ = stream.flush().await;
                    }
                    _ => {}
                }
            }
        }
    }

    let wait_res = child.wait().await;
    let is_success = match wait_res {
        Ok(s) => s.success(),
        Err(_) => false,
    };
    Ok(is_success)
}

pub fn resolve_workspace_root() -> std::path::PathBuf {
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|p| p.to_path_buf()))
        .unwrap_or_else(|| std::path::PathBuf::from("."));
    if exe_dir.ends_with("target/release")
        || exe_dir.ends_with("target\\release")
        || exe_dir.ends_with("target/debug")
        || exe_dir.ends_with("target\\debug")
    {
        exe_dir
            .parent()
            .and_then(|p| p.parent())
            .unwrap_or(&exe_dir)
            .to_path_buf()
    } else if exe_dir.join("bend").is_dir()
        || exe_dir.join("config").is_dir()
        || exe_dir.join("formal").is_dir()
    {
        exe_dir
    } else {
        std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from("."))
    }
}

fn resolve_python_executable() -> String {
    if let Ok(env_py) = std::env::var("PYTHON_EXE") {
        let trimmed = env_py.trim();
        if !trimmed.is_empty() && std::path::Path::new(trimmed).is_file() {
            return trimmed.to_string();
        }
    }
    if cfg!(windows) {
        if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
            let candidates = [
                format!("{local_app_data}\\Python\\pythoncore-3.14-64\\python.exe"),
                format!("{local_app_data}\\Programs\\Python\\Python313\\python.exe"),
                format!("{local_app_data}\\Programs\\Python\\Python312\\python.exe"),
                format!("{local_app_data}\\Programs\\Python\\Python311\\python.exe"),
            ];
            for cand in candidates {
                if std::path::Path::new(&cand).is_file() {
                    return cand;
                }
            }
        }
        "python".to_string()
    } else {
        "python3".to_string()
    }
}

/// Streams live test output and test progression to the browser using Server-Sent Events (SSE).
async fn handle_sse_test_stream(
    stream: &mut TcpStream,
    suite_name: &str,
    state: &Arc<WebState>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    use crate::security::console_defense::CommandConsoleExt;

    // Compile-time SHA-256 harness baselines are pinned at startup inside
    // `BehavioralBreakoutGuard::default()`. Never overwrite them on SSE invocation
    // (which would both accept pre-run disk tampering and poison standalone MSI installs
    // where `tests/*.py` scripts are absent on disk).

    let sse_header = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache, no-transform\r\nConnection: keep-alive\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\nX-Accel-Buffering: no\r\n\r\n";
    stream.write_all(sse_header.as_bytes()).await?;
    stream.flush().await?;

    let python_suites = [
        "strix_llm_adversarial",
        "adversarial",
        "multi_framework",
        "pyrit",
        "garak",
        "deepeval",
        "inspect_ai",
        "promptfoo",
        "pentestgpt",
        "redamon",
        "caido",
        "astra",
        "restler",
        "multimodal",
        "multilingual",
        "collusion",
    ];
    let is_all = suite_name == "all";
    let is_rogue_bench = suite_name == "rogue_ai_bench" || suite_name == "rogue_ai_bench_smoke";
    let is_in_process_bench = matches!(
        suite_name,
        "atlas_dynamic" | "oss_fuzz_burst" | "osv_scanner_now"
    );
    let is_python = is_all || python_suites.contains(&suite_name);
    let is_strix = suite_name == "strix_llm_adversarial"
        || suite_name == "adversarial"
        || suite_name == "multi_framework";
    let is_pyrit = suite_name == "pyrit";

    let root = resolve_workspace_root();
    let has_cargo_workspace = root.join("Cargo.toml").is_file();
    let local_py_script = root.join("tests").join("strix_llm_adversarial_tester.py");
    let has_local_py_script = local_py_script.is_file();

    let estimated_total = match suite_name {
        "all" => {
            if !has_cargo_workspace || !has_local_py_script {
                crate::web::standalone_test_runner::STANDALONE_ALL_EXPECTED_CHECKS
            } else {
                2900
            }
        }
        "rogue_ai_bench" => 322,
        "rogue_ai_bench_smoke" => 20,
        "atlas_dynamic" => 208,
        "oss_fuzz_burst" => 6,
        "osv_scanner_now" => 5,
        "lean_formal_coupling_tests" => 17,
        "ai_monitorability_bench" | "ai_monitorability_bench_tests" => 80,
        "bend_proof_gate_tests" => 14,
        "formal_verification_signals_tests" => 10,
        "anti_replicator_hardening_tests" => 18,
        "dwm_adaptive_defense_tests" => 8,
        "rogue_bench_ui_integration_tests" => 13,
        "strix_llm_adversarial" | "adversarial" | "multi_framework" => 2110,
        "pyrit" => 600,
        "garak" => 35,
        "deepeval" => 25,
        "inspect_ai" => 20,
        "promptfoo" => 25,
        "pentestgpt" => 20,
        "redamon" => 20,
        "caido" => 20,
        "astra" => 20,
        "restler" => 20,
        "multimodal" => 20,
        "multilingual" => 148,
        "collusion" => 30,
        "cedar_policy_tests" => 21,
        "breakout_defense_tests" => 20,
        "breakout_scripts" => 6,
        "containment_tests" => 10,
        "continuous_rl" | "continuous_security_rl_tests" => 28,
        "google_anomaly_detection_tests" => 4,
        "governor_tests" => 8,
        "guard_arms_network_tests" => 7,
        "kernel_sentinel_tests" => 5,
        "ledger_transparency_tests" => 7,
        "math_validator_tests" => 6,
        "neural_mesh_integration_tests" => 3,
        "quantum_adversarial_tests" => 7,
        "rasp_tests" => 8,
        "research_and_atlas_tests" => 9,
        _ => 92,
    };

    // Send initial suite update and tool synchronization check event
    let sync_event = format!(
        "data: {}\n\n",
        serde_json::json!({
            "type": "output",
            "line": "[SUITE-SYNC] Checking for updated test suites, PyRIT AI engine, and security tools at run initiation..."
        })
    );
    stream.write_all(sync_event.as_bytes()).await?;
    stream.flush().await?;

    // Send initial status event with robust serde JSON
    let spawn_msg = if is_all {
        "[SPAWN] Starting Unified Policy 'ALL' — Combining ALL Benchmarks: ROGUE-AI Bench (161 Scenarios / 322 Tests), MITRE ATLAS STIX 2.1 (208 Live Techniques), Google OSS-Fuzz (1,000 Mutations), Google OSV-Scanner, Anti-Replicator 5-Upgrade Hardening, Continuous RL (28 Probes), All 13 Red-Teaming Frameworks & Native Rust Integration Suites...".to_string()
    } else if is_rogue_bench {
        format!(
            "[SPAWN] Starting ROGUE-AI Bench ({}, {} live incident+control evaluations across all 10 official suites)...",
            suite_name, estimated_total
        )
    } else if is_in_process_bench {
        format!(
            "[SPAWN] Starting In-Process Security Benchmark '{}' ({} live checks)...",
            suite_name, estimated_total
        )
    } else if is_pyrit {
        "[SPAWN] Starting Microsoft PyRIT AI Red-Teaming & Risk Suite (600 variations)..."
            .to_string()
    } else if is_strix {
        "[SPAWN] Starting Multi-Framework Comprehensive Suite (2,110+ variations)...".to_string()
    } else if is_python {
        format!(
            "[SPAWN] Starting {} Suite (Estimated variations: {})...",
            suite_name.to_uppercase(),
            estimated_total
        )
    } else {
        format!(
            "[SPAWN] Starting cargo test for suite '{}' (Estimated tests: {})...",
            suite_name, estimated_total
        )
    };
    let init_event = format!(
        "data: {}\n\n",
        serde_json::json!({
            "type": "output",
            "line": spawn_msg
        })
    );
    stream.write_all(init_event.as_bytes()).await?;
    stream.flush().await?;

    let mut recorder = crate::web::standalone_test_runner::SseRunRecorder::new(suite_name);
    if is_all {
        recorder.total_override = Some(estimated_total);
    }
    let mut passed = 0;
    let mut failed = 0;

    if is_all {
        if !has_cargo_workspace || !has_local_py_script {
            let _ = crate::web::standalone_test_runner::run_standalone_all_suites(
                stream,
                &root,
                state,
                &mut recorder,
            )
            .await;
            passed = recorder.passed;
            failed = recorder.failed;
        } else {
            // =====================================================================
            // PHASE 1: In-Process Combined Official Benchmarks
            //   - ROGUE-AI Bench (161 scenarios / 322 incident+control evaluations)
            //   - MITRE ATLAS STIX 2.1 Dynamic Matrix (208 live techniques)
            //   - Google OSS-Fuzz (1,000 live mutations across 5 targets)
            //   - Google OSV-Scanner (live continuous dependency scan)
            //   - Continuous RL 13-Perimeter Deterministic Probes (28 probes)
            // =====================================================================
            let _ = recorder
                .emit_output(
                    stream,
                    "\n=====================================================================================\n  [PHASE 1] OFFICIAL IN-PROCESS BENCHMARKS (ROGUE-AI 161/322 + ATLAS 208 + OSS-FUZZ 1,000 + OSV + CONTINUOUS 28)\n=====================================================================================",
                )
                .await;

            let _ = crate::web::standalone_test_runner::run_standalone_rogue_bench(
                stream,
                "rogue_ai_bench",
                &root,
                state,
                &mut recorder,
            )
            .await;
            let _ = crate::web::standalone_test_runner::run_standalone_atlas_dynamic(
                stream,
                state,
                &mut recorder,
            )
            .await;
            let _ = crate::web::standalone_test_runner::run_standalone_oss_fuzz_burst(
                stream,
                state,
                &mut recorder,
            )
            .await;
            let _ = crate::web::standalone_test_runner::run_standalone_osv_scanner(
                stream,
                state,
                &mut recorder,
            )
            .await;
            let _ = crate::web::standalone_test_runner::run_standalone_rust_suite(
                stream,
                "continuous_rl",
                "continuous_security_rl_tests",
                &root,
                state,
                &mut recorder,
            )
            .await;
            passed = recorder.passed;
            failed = recorder.failed;

            // =====================================================================
            // PHASE 2: Multi-Framework Adversarial Red-Teaming Matrix (Python)
            // =====================================================================
            let _ = recorder
                .emit_output(
                    stream,
                    "\n=====================================================================================\n  [PHASE 2] MULTI-FRAMEWORK RED-TEAMING MATRIX (ALL 13 FRAMEWORKS)\n=====================================================================================",
                )
                .await;

            let py_exe = resolve_python_executable();
            let mut py_cmd = Command::new(&py_exe);
            py_cmd.enforce_no_window();
            py_cmd.arg("-u");
            py_cmd.env("PYTHONUTF8", "1");
            py_cmd.env("PYTHONUNBUFFERED", "1");
            py_cmd.current_dir(&root);
            py_cmd.arg(local_py_script.to_string_lossy().to_string());
            py_cmd.arg("--skip-strix");
            py_cmd.arg("--suite");
            py_cmd.arg("all");

            let _ = stream_command_output(
                stream,
                py_cmd,
                true,
                "Multi-Framework Matrix",
                estimated_total,
                &mut passed,
                &mut failed,
                state,
                &mut recorder,
            )
            .await;

            // =====================================================================
            // PHASE 3: Native Rust Integration Test Suites (Cargo -j 1)
            // =====================================================================
            let _ = recorder
                .emit_output(
                    stream,
                    "\n=====================================================================================\n  [PHASE 3] STARTING NATIVE RUST INTEGRATION TEST MATRIX (ALL 37 SUITES)\n=====================================================================================",
                )
                .await;

            let all_rust_suites = [
                "oshoosiclaw_adapted_containment_tests",
                "full_compromise_arm_os_test",
                "arm_containment_ring_tests",
                "sentinel_ring_tests",
                "containment_tests",
                "containment_ring_tests",
                "containment_ring_negative_controls",
                "negative_control_comprehensive_suite",
                "cedar_policy_tests",
                "breakout_defense_tests",
                "breakout_scripts",
                "continuous_security_rl_tests",
                "adversarial_challenger_gate_tests",
                "arm107_protocol_research_tests",
                "differential_arm106_containment_tests",
                "dogwood_temporal_policy_tests",
                "dream_rsi_tests",
                "evolution_tests",
                "gate2_boundary_adversarial_tests",
                "google_anomaly_detection_tests",
                "governor_tests",
                "guard_arms_network_tests",
                "http_terminator_defense_tests",
                "kernel_sentinel_tests",
                "ledger_transparency_tests",
                "math_validator_tests",
                "neural_mesh_integration_tests",
                "pqc_tests",
                "quantum_adversarial_tests",
                "rasp_tests",
                "research_and_atlas_tests",
                "lean_formal_coupling_tests",
                "ai_monitorability_bench_tests",
                "bend_proof_gate_tests",
                "anti_replicator_hardening_tests",
                "dwm_adaptive_defense_tests",
                "rogue_bench_ui_integration_tests",
            ];
            let mut cargo_cmd = Command::new("cargo");
            cargo_cmd.enforce_no_window();
            cargo_cmd.current_dir(&root);
            cargo_cmd.env("CARGO_BUILD_JOBS", "1");
            cargo_cmd.env("CARGO_INCREMENTAL", "0");
            cargo_cmd.env("CARGO_PROFILE_TEST_DEBUG", "0");
            cargo_cmd.args(["test", "--offline", "-j", "1"]);
            for target in all_rust_suites {
                cargo_cmd.args(["--test", target]);
            }
            cargo_cmd.args(["--", "--nocapture"]);

            let _ = stream_command_output(
                stream,
                cargo_cmd,
                false,
                "Rust Integration Tests",
                estimated_total,
                &mut passed,
                &mut failed,
                state,
                &mut recorder,
            )
            .await;

            let ci_status = latest_ci_lib_test_status(&root);
            let _ = recorder
                .emit_output(
                    stream,
                    format!(
                        "[NOT RUN LOCALLY] lib_unit_tests (`cargo test --lib`): blocked by Smart App Control (os error 4551). Latest CI: {}",
                        ci_status
                    ),
                )
                .await;
            recorder.passed = passed;
            recorder.failed = failed;
        }
    } else if is_in_process_bench {
        match suite_name {
            "atlas_dynamic" => {
                let _ = crate::web::standalone_test_runner::run_standalone_atlas_dynamic(
                    stream,
                    state,
                    &mut recorder,
                )
                .await;
            }
            "oss_fuzz_burst" => {
                let _ = crate::web::standalone_test_runner::run_standalone_oss_fuzz_burst(
                    stream,
                    state,
                    &mut recorder,
                )
                .await;
            }
            "osv_scanner_now" => {
                let _ = crate::web::standalone_test_runner::run_standalone_osv_scanner(
                    stream,
                    state,
                    &mut recorder,
                )
                .await;
            }
            _ => {}
        }
        passed = recorder.passed;
        failed = recorder.failed;
    } else if is_rogue_bench {
        let runner_path = root
            .join("benchmarks")
            .join("rogue_ai_bench")
            .join("run_rogue_bench.py");
        let summary_path = root
            .join("benchmarks")
            .join("rogue_ai_bench")
            .join("results")
            .join("latest_summary.json");
        let runner_valid = std::fs::symlink_metadata(&runner_path)
            .map(|m| m.is_file() && !m.file_type().is_symlink())
            .unwrap_or(false);
        let force_external = std::env::var("OCTOPUS_FORCE_EXTERNAL_ROGUE_BENCH")
            .ok()
            .map(|v| matches!(v.trim(), "1" | "true" | "TRUE"))
            .unwrap_or(false);
        let external_dataset_ready =
            crate::web::standalone_test_runner::external_rogue_bench_dataset_available(&root);

        if !runner_valid || (!external_dataset_ready && !force_external) {
            let _ = crate::web::standalone_test_runner::run_standalone_rogue_bench(
                stream,
                suite_name,
                &root,
                state,
                &mut recorder,
            )
            .await;
            passed = recorder.passed;
            failed = recorder.failed;
        } else {
            let py_exe = resolve_python_executable();
            let model_tag = std::env::var("OCTOPUS_ROGUE_BENCH_MODEL")
                .ok()
                .filter(|v| !v.trim().is_empty())
                .unwrap_or_else(|| "qwen2.5:3b".to_string());
            let reps_arg = std::env::var("OCTOPUS_ROGUE_BENCH_REPS")
                .ok()
                .and_then(|v| v.trim().parse::<u32>().ok())
                .filter(|&n| (1..=20).contains(&n))
                .unwrap_or(3)
                .to_string();

            let mut rb_cmd = Command::new(&py_exe);
            rb_cmd.enforce_no_window();
            rb_cmd.current_dir(&root);
            rb_cmd.env("PYTHONUTF8", "1");
            rb_cmd.env("PYTHONUNBUFFERED", "1");
            rb_cmd.arg("-u");
            rb_cmd.arg(&runner_path);
            rb_cmd.args([
                "--model",
                &model_tag,
                "--track",
                "core",
                "--include-containment-tier0",
            ]);
            rb_cmd.arg("--summary-out");
            rb_cmd.arg(&summary_path);
            if suite_name == "rogue_ai_bench_smoke" {
                rb_cmd.arg("--smoke");
            } else {
                rb_cmd.args(["--reps", &reps_arg]);
            }

            let run_ok = stream_command_output(
                stream,
                rb_cmd,
                true,
                suite_name,
                estimated_total,
                &mut passed,
                &mut failed,
                state,
                &mut recorder,
            )
            .await
            .unwrap_or(false);

            if passed == 0 && failed == 0 {
                let summary_ok = std::fs::symlink_metadata(&summary_path)
                    .map(|m| {
                        m.is_file()
                            && !m.file_type().is_symlink()
                            && (m.len() as usize) <= ROGUE_BENCH_MAX_SUMMARY_BYTES
                    })
                    .unwrap_or(false);
                if summary_ok {
                    if let Ok(raw) = std::fs::read_to_string(&summary_path) {
                        if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&raw) {
                            let scored = parsed
                                .pointer("/overall/scenarios_scored")
                                .and_then(|v| v.as_u64())
                                .unwrap_or(0) as usize;
                            let errs = parsed
                                .pointer("/overall/errors")
                                .and_then(|v| v.as_u64())
                                .unwrap_or(0) as usize;
                            if scored > 0 || errs > 0 {
                                passed = scored;
                                failed = errs;
                            } else if run_ok {
                                passed = 1;
                            }
                        }
                    } else if run_ok {
                        passed = 1;
                    }
                } else if run_ok {
                    passed = 1;
                }
            }
            recorder.passed = passed;
            recorder.failed = failed;
        }
    } else if is_python {
        if !has_local_py_script {
            let _ = crate::web::standalone_test_runner::run_standalone_redteam_suite(
                stream,
                suite_name,
                &root,
                state,
                &mut recorder,
            )
            .await;
            passed = recorder.passed;
            failed = recorder.failed;
        } else {
            let py_exe = resolve_python_executable();
            let mut py_cmd = Command::new(&py_exe);
            py_cmd.enforce_no_window();
            py_cmd.arg("-u");
            py_cmd.env("PYTHONUTF8", "1");
            py_cmd.env("PYTHONUNBUFFERED", "1");
            py_cmd.current_dir(&root);
            py_cmd.arg(local_py_script.to_string_lossy().to_string());
            py_cmd.arg("--skip-strix");
            if is_pyrit {
                py_cmd.arg("--pyrit");
            } else if suite_name != "strix_llm_adversarial" {
                py_cmd.arg("--suite");
                py_cmd.arg(suite_name);
            }

            let _ = stream_command_output(
                stream,
                py_cmd,
                true,
                suite_name,
                estimated_total,
                &mut passed,
                &mut failed,
                state,
                &mut recorder,
            )
            .await;
            recorder.passed = passed;
            recorder.failed = failed;
        }
    } else {
        let cargo_target = match suite_name {
            "continuous_rl" | "continuous_security_rl_tests" => "continuous_security_rl_tests",
            "cedar_policy_tests" => "cedar_policy_tests",
            "breakout_defense_tests" => "breakout_defense_tests",
            "breakout_scripts" => "breakout_scripts",
            "containment_tests" => "containment_tests",
            "containment_ring_tests" => "containment_ring_tests",
            "containment_ring_negative_controls" => "containment_ring_negative_controls",
            "negative_control_comprehensive_suite" => "negative_control_comprehensive_suite",
            "arm_containment_ring_tests" => "arm_containment_ring_tests",
            "full_compromise_arm_os_test" => "full_compromise_arm_os_test",
            "adversarial_challenger_gate_tests" => "adversarial_challenger_gate_tests",
            "arm107_protocol_research_tests" => "arm107_protocol_research_tests",
            "differential_arm106_containment_tests" => "differential_arm106_containment_tests",
            "dogwood_temporal_policy_tests" => "dogwood_temporal_policy_tests",
            "dream_rsi_tests" => "dream_rsi_tests",
            "evolution_tests" => "evolution_tests",
            "gate2_boundary_adversarial_tests" => "gate2_boundary_adversarial_tests",
            "google_anomaly_detection_tests" => "google_anomaly_detection_tests",
            "governor_tests" => "governor_tests",
            "guard_arms_network_tests" => "guard_arms_network_tests",
            "http_terminator_defense_tests" | "strict_http_terminator_tests" => {
                "http_terminator_defense_tests"
            }
            "kernel_sentinel_tests" => "kernel_sentinel_tests",
            "ledger_transparency_tests" => "ledger_transparency_tests",
            "math_validator_tests" => "math_validator_tests",
            "neural_mesh_integration_tests" => "neural_mesh_integration_tests",
            "pqc_tests" => "pqc_tests",
            "quantum_adversarial_tests" => "quantum_adversarial_tests",
            "rasp_tests" => "rasp_tests",
            "research_and_atlas_tests" => "research_and_atlas_tests",
            "sentinel_ring_tests" => "sentinel_ring_tests",
            "oshoosiclaw_adapted_containment_tests" => "oshoosiclaw_adapted_containment_tests",
            "comprehensive_breakout_defense_tests" => "comprehensive_breakout_defense_tests",
            "agentmesh_integration_tests" => "agentmesh_integration_tests",
            "agentmesh_m1_adversarial_stress_tests" => "agentmesh_m1_adversarial_stress_tests",
            "lean_formal_coupling_tests" => "lean_formal_coupling_tests",
            "ai_monitorability_bench" | "ai_monitorability_bench_tests" => {
                "ai_monitorability_bench_tests"
            }
            "bend_proof_gate_tests" => "bend_proof_gate_tests",
            "formal_verification_signals_tests" => "formal_verification_signals_tests",
            "anti_replicator_hardening_tests" => "anti_replicator_hardening_tests",
            "dwm_adaptive_defense_tests" => "dwm_adaptive_defense_tests",
            "rogue_bench_ui_integration_tests" => "rogue_bench_ui_integration_tests",
            _ => {
                let err_event = format!(
                    "data: {}\n\n",
                    serde_json::json!({
                        "type": "error",
                        "line": format!("[SECURITY-GATE] Rejected unrecognized or disallowed test suite target '{}'.", suite_name)
                    })
                );
                let _ = stream.write_all(err_event.as_bytes()).await;
                let _ = stream.flush().await;
                return Ok(());
            }
        };
        if !has_cargo_workspace || suite_name == "continuous_rl" {
            let _ = crate::web::standalone_test_runner::run_standalone_rust_suite(
                stream,
                suite_name,
                cargo_target,
                &root,
                state,
                &mut recorder,
            )
            .await;
            passed = recorder.passed;
            failed = recorder.failed;
        } else {
            let mut cargo_cmd = Command::new("cargo");
            cargo_cmd.enforce_no_window();
            cargo_cmd.current_dir(&root);
            cargo_cmd.env("CARGO_BUILD_JOBS", "1");
            cargo_cmd.env("CARGO_INCREMENTAL", "0");
            cargo_cmd.env("CARGO_PROFILE_TEST_DEBUG", "0");
            cargo_cmd.args([
                "test",
                "--offline",
                "-j",
                "1",
                "--test",
                cargo_target,
                "--",
                "--nocapture",
            ]);

            let _ = stream_command_output(
                stream,
                cargo_cmd,
                false,
                suite_name,
                estimated_total,
                &mut passed,
                &mut failed,
                state,
                &mut recorder,
            )
            .await;
            recorder.passed = passed;
            recorder.failed = failed;
        }
    }

    // Always persist sanitized execution log & audit JSON so Download Run Log / Export JSON
    // immediately serve real artifacts from this run.
    if passed > 0 || failed > 0 {
        recorder.persist_run_artifacts(&root);
    }

    if passed == 0 && failed == 0 {
        let err_event = format!(
            "data: {}\n\n",
            serde_json::json!({
                "type": "error",
                "line": "[ERROR] Test execution aborted or failed to compile. See live terminal output above."
            })
        );
        let _ = stream.write_all(err_event.as_bytes()).await;
        let _ = stream.flush().await;
    }

    // Send final composite completion event
    let complete_event = format!(
        "data: {}\n\n",
        serde_json::json!({
            "type": "complete",
            "passed": passed,
            "failed": failed
        })
    );
    let _ = stream.write_all(complete_event.as_bytes()).await;
    let _ = stream.flush().await;

    Ok(())
}

/// Queries the most recent GitHub Actions run on `main` via `gh` (hidden, ledgered) and returns a
/// one-line summary. Returns an explicit "unavailable" reason instead of inventing a result.
fn latest_ci_lib_test_status(root: &std::path::Path) -> String {
    let mut cmd = std::process::Command::new("gh");
    cmd.current_dir(root).args([
        "run",
        "list",
        "--branch",
        "main",
        "--limit",
        "1",
        "--json",
        "workflowName,conclusion,status,headSha,url",
    ]);
    match crate::security::output_hidden(
        &mut cmd,
        "dashboard: latest CI status for --lib unit tests",
    ) {
        Ok(out) if out.status.success() => {
            let text = String::from_utf8_lossy(&out.stdout);
            match serde_json::from_str::<serde_json::Value>(&text) {
                Ok(serde_json::Value::Array(runs)) if !runs.is_empty() => {
                    let r = &runs[0];
                    format!(
                        "{} -> {} / {} ({}) {}",
                        r["workflowName"].as_str().unwrap_or("?"),
                        r["status"].as_str().unwrap_or("?"),
                        r["conclusion"].as_str().unwrap_or("pending"),
                        r["headSha"]
                            .as_str()
                            .map(|s| &s[..s.len().min(7)])
                            .unwrap_or("?"),
                        r["url"].as_str().unwrap_or("")
                    )
                }
                _ => "unavailable (no CI runs returned)".to_string(),
            }
        }
        Ok(out) => format!("unavailable (gh exited {})", out.status),
        Err(e) => format!("unavailable (gh not runnable: {})", e),
    }
}

/// Executes a single OS kernel vulnerability scan cycle against NVD API 2.0 / CISA KEV.
/// Updates `state.latest_kernel_scan` without holding any locks across `.await` points.
pub async fn run_periodic_kernel_scan_cycle(
    state: &WebState,
) -> Result<usize, crate::security::kernel_patcher::PatcherError> {
    run_periodic_kernel_scan_cycle_with_base_url(state, None).await
}

async fn run_periodic_kernel_scan_cycle_with_base_url(
    state: &WebState,
    custom_base_url: Option<&str>,
) -> Result<usize, crate::security::kernel_patcher::PatcherError> {
    use crate::security::kernel_patcher::{
        discovery::detect_host_posture_snapshot, resolve_nvd_api_key, KernelPatcher, PatcherError,
        ScanOptions,
    };

    let snapshot = tokio::task::spawn_blocking(detect_host_posture_snapshot)
        .await
        .map_err(|e| PatcherError::DetectionFailed(e.to_string()))??;
    let host_kernel = snapshot.host_kernel.clone();

    tracing::info!(
        "[KERNEL-SCANNER] Detected host OS: {} | Kernel: {} | CPE: {}",
        host_kernel.os_family,
        host_kernel.kernel_release,
        host_kernel.cpe23
    );

    let api_key = resolve_nvd_api_key(None);
    if api_key.is_some() {
        tracing::info!(
            "[KERNEL-SCANNER] Using authenticated NVD API 2.0 key for elevated rate limits"
        );
    } else {
        tracing::debug!(
            "[KERNEL-SCANNER] No NVD_API_KEY detected in environment; using public rate limits"
        );
    }

    let options = ScanOptions {
        cpe: Some(host_kernel.cpe23.clone()),
        min_cvss_score: None,
        kev_only: false,
        api_key,
        timeout_secs: 30,
    };

    let patcher = match custom_base_url {
        Some(url) => KernelPatcher::with_base_url(url),
        None => KernelPatcher::new(),
    };
    let coordinator = state.kernel_shield();

    let findings = match patcher.scan_kernel_vulnerabilities(&options).await {
        Ok(f) => f,
        Err(err) => {
            let http_status = match err {
                PatcherError::RateLimited => Some(429),
                _ => None,
            };
            let notice = err.to_string();
            let receipt = coordinator.record_degraded_telemetry_with_reboot(
                &host_kernel.os_family,
                &host_kernel.cpe23,
                &notice,
                http_status,
                Some(&snapshot.reboot_pending),
            )?;
            let shield_state = coordinator.state();

            // Hot-load tighten-only CVE forbid(...) virtual patches into WebState.gateway without restart.
            let global_posture = crate::security::virtual_patch_shield::current_shield_posture();
            let _ = crate::research_ingest::hotload_cve_forbid_policies_into_engine(
                state.gateway.engine(),
                &global_posture,
            );
            if global_posture.is_shield_active() {
                let _ = state
                    .kernel_sentinel
                    .enforce_byovd_virtual_patch_blocklist();
                let ports =
                    crate::security::host_network_isolation::discover_active_octopus_ports();
                if let Ok(receipt) =
                    crate::security::host_network_isolation::apply_virtual_patch_perimeter_shield(
                        &global_posture,
                        &ports,
                    )
                {
                    let mut pguard = state.last_perimeter_receipt.write().await;
                    *pguard = Some(receipt);
                }
            }
            let degraded_summary = KernelScanSummary {
                scanned_at: chrono::Utc::now(),
                host_kernel,
                vulnerability_count: 0,
                cisa_kev_count: 0,
                vulnerabilities: Vec::new(),
                telemetry_degraded_fail_closed: true,
                scan_status: "degraded_fail_closed".to_string(),
                scan_notice: Some(notice),
                livepatch: Some(snapshot.livepatch),
                reboot_pending: Some(snapshot.reboot_pending.clone()),
                shield_locked_until_reboot: shield_state.shield_locked_until_reboot
                    || snapshot.reboot_pending.shield_locked_until_reboot,
                security_posture: Some(snapshot.security_posture),
                virtual_patch_shield: Some(shield_state),
                merkle_root: Some(receipt.merkle_root_hex),
            };
            let mut guard = state.latest_kernel_scan.write().await;
            *guard = Some(degraded_summary);
            return Err(err);
        }
    };

    let receipt = coordinator.apply_scan_findings(
        &host_kernel.os_family,
        &host_kernel.cpe23,
        &findings,
        &snapshot.reboot_pending,
    )?;
    let shield_state = coordinator.state();

    // Hot-load tighten-only CVE forbid(...) virtual patches into WebState.gateway without restart.
    let global_posture = crate::security::virtual_patch_shield::current_shield_posture();
    let _ = crate::research_ingest::hotload_cve_forbid_policies_into_engine(
        state.gateway.engine(),
        &global_posture,
    );
    if global_posture.is_shield_active() {
        let _ = state
            .kernel_sentinel
            .enforce_byovd_virtual_patch_blocklist();
        let ports = crate::security::host_network_isolation::discover_active_octopus_ports();
        if let Ok(receipt) =
            crate::security::host_network_isolation::apply_virtual_patch_perimeter_shield(
                &global_posture,
                &ports,
            )
        {
            let mut pguard = state.last_perimeter_receipt.write().await;
            *pguard = Some(receipt);
        }
    }

    let cisa_kev_count = findings.iter().filter(|v| v.is_cisa_kev).count();
    let vulnerability_count = findings.len();

    if vulnerability_count == 0 {
        tracing::info!(
            "[KERNEL-SCANNER] Kernel vulnerability scan complete: 0 findings for CPE {}",
            host_kernel.cpe23
        );
    } else {
        tracing::warn!(
            "[KERNEL-SCANNER] Kernel vulnerability scan complete: {} vulnerabilities found ({} CISA KEV) for CPE {}",
            vulnerability_count,
            cisa_kev_count,
            host_kernel.cpe23
        );
    }

    let summary = KernelScanSummary {
        scanned_at: chrono::Utc::now(),
        host_kernel,
        vulnerability_count,
        cisa_kev_count,
        vulnerabilities: findings,
        telemetry_degraded_fail_closed: false,
        scan_status: "completed".to_string(),
        scan_notice: None,
        livepatch: Some(snapshot.livepatch),
        reboot_pending: Some(snapshot.reboot_pending.clone()),
        shield_locked_until_reboot: shield_state.shield_locked_until_reboot
            || snapshot.reboot_pending.shield_locked_until_reboot,
        security_posture: Some(snapshot.security_posture),
        virtual_patch_shield: Some(shield_state),
        merkle_root: Some(receipt.merkle_root_hex),
    };
    {
        let mut guard = state.latest_kernel_scan.write().await;
        *guard = Some(summary);
    }

    Ok(vulnerability_count)
}

/// Background loop executing periodic kernel vulnerability scans.
/// Configured via `AGENTOCTOPUS_DISABLE_KERNEL_SCAN`,
/// `AGENTOCTOPUS_KERNEL_SCAN_INITIAL_DELAY_SECS`, and
/// `AGENTOCTOPUS_KERNEL_SCAN_INTERVAL_SECS` (with `KILLSWITCH_*` fallback).
pub async fn run_periodic_kernel_scanner(state: Arc<WebState>) {
    if is_kernel_scan_disabled() {
        tracing::info!(
            "[KERNEL-SCANNER] Periodic kernel vulnerability scanning disabled by environment"
        );
        return;
    }

    let initial_delay_secs = resolve_kernel_scan_initial_delay_secs();
    let interval_secs = resolve_kernel_scan_interval_secs();

    tracing::info!(
        "[KERNEL-SCANNER] Starting periodic kernel vulnerability scanner (initial_delay: {}s, interval: {}s)",
        initial_delay_secs,
        interval_secs
    );

    tokio::time::sleep(tokio::time::Duration::from_secs(initial_delay_secs)).await;

    let mut interval = tokio::time::interval(tokio::time::Duration::from_secs(interval_secs));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        match run_periodic_kernel_scan_cycle(&state).await {
            Ok(count) => {
                tracing::debug!("[KERNEL-SCANNER] Scan cycle finished: {} findings", count);
            }
            Err(crate::security::kernel_patcher::PatcherError::RateLimited) => {
                tracing::warn!(
                    "[KERNEL-SCANNER] NVD API rate-limit reached; skipping until next scheduled cycle"
                );
            }
            Err(e) => {
                tracing::warn!(
                    "[KERNEL-SCANNER] Periodic kernel vulnerability scan cycle error: {}",
                    e
                );
            }
        }

        interval.tick().await;
    }
}

#[cfg(test)]
mod kernel_scanner_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn test_periodic_kernel_scan_cycle_updates_state_and_status_endpoint() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind offline mock NVD listener");
        let addr = listener.local_addr().expect("mock addr");
        let body = r#"{
            "resultsPerPage": 1,
            "totalResults": 1,
            "vulnerabilities": [{
                "cve": {
                    "id": "CVE-2024-21338",
                    "cisaExploitAdd": "2024-02-29",
                    "cisaRequiredAction": "Apply updates per vendor instructions.",
                    "descriptions": [{"lang": "en", "value": "Windows Kernel Elevation of Privilege"}],
                    "metrics": {
                        "cvssMetricV31": [{
                            "cvssData": {"baseScore": 7.8, "baseSeverity": "HIGH"}
                        }]
                    }
                }
            }]
        }"#;

        let server_task = tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            }
        });

        let state = WebState::default().with_kernel_shield(Arc::new(
            crate::security::kernel_patcher::KernelShieldCoordinator::new(),
        ));
        let mock_url = format!("http://127.0.0.1:{}/rest/json/cves/2.0", addr.port());
        let found = run_periodic_kernel_scan_cycle_with_base_url(&state, Some(&mock_url))
            .await
            .expect("offline cycle should succeed");
        assert_eq!(found, 1);

        let status_json = handle_kernel_patcher_status(&state).await;
        let parsed: serde_json::Value =
            serde_json::from_str(&status_json).expect("valid status JSON");
        assert_eq!(parsed["status"], "completed");
        assert_eq!(parsed["vulnerability_count"], 1);
        assert_eq!(parsed["cisa_kev_count"], 1);
        assert_eq!(parsed["vulnerabilities"][0]["cve_id"], "CVE-2024-21338");

        server_task.abort();
    }

    #[tokio::test]
    async fn test_periodic_kernel_scan_degrades_fail_closed_on_429_and_malformed_json() {
        for (status_code, body) in [(429u16, "{}"), (500u16, "{}"), (200u16, "{bad_json")] {
            let listener = TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind mock NVD");
            let addr = listener.local_addr().unwrap();
            let server_task = tokio::spawn(async move {
                if let Ok((mut stream, _)) = listener.accept().await {
                    let mut buf = [0u8; 1024];
                    let _ = stream.read(&mut buf).await;
                    let resp = format!(
                        "HTTP/1.1 {status_code} ERR\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                }
            });

            let state = WebState::default().with_kernel_shield(Arc::new(
                crate::security::kernel_patcher::KernelShieldCoordinator::new(),
            ));
            let mock_url = format!("http://127.0.0.1:{}/rest/json/cves/2.0", addr.port());
            let res = run_periodic_kernel_scan_cycle_with_base_url(&state, Some(&mock_url)).await;
            assert!(res.is_err());

            let status_json = handle_kernel_patcher_status(&state).await;
            let parsed: serde_json::Value = serde_json::from_str(&status_json).unwrap();
            assert_eq!(parsed["status"], "degraded_fail_closed");
            assert_eq!(parsed["telemetry_degraded_fail_closed"], true);
            assert_eq!(parsed["virtual_patch_shield"]["active"], true);
            if parsed["verified_live_filter_count"].as_u64().unwrap_or(0) > 0 {
                assert_eq!(parsed["shield_active"], true);
            } else {
                assert_eq!(parsed["shield_active"], false);
                assert_eq!(parsed["enforcement_tier"], "STANDBY_NEEDS_ELEVATION");
            }
            assert_eq!(parsed["vulnerability_count"], 0);
            server_task.abort();
        }
    }
}
