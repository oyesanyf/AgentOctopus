//! Black-box acceptance, adversarial & negative-control integration tests for:
//! 1. Pure Rust DWM Analyzer & LLM/AI-Agent extension (`dwm_analyzer.rs`)
//! 2. Shared ObservationBus & Mutual Cross-Layer Watching (`observation_bus.rs`)
//! 3. Graduated KillSwitch, Scoped Registry, Tarpit Budgets & Inert Decoys (`graduated_killswitch.rs`)
//! 4. Synchronized Counter-Adaptation (`adaptive_engine.rs`)
//! 5. Full-Signal Correlation & Pluggable Reverse-LLM Advisor (`signal_correlator.rs`, `reverse_llm_advisor.rs`)
//! 6. Recursive Self-Defense (`recursive_self_defense.rs`)
//! 7. Integrated Enforcement (`AgentHarness`, `CedarPolicyEngine`, `octopus` CLI)
//!
//! Safety: Never engages `global_host_killswitch()` or disconnects host internet.

use agent_octopus::cli::{
    execute_adaptive_cli, execute_dwm_cli, parse_octopus_cli, CliParseResult,
};
use agent_octopus::harness::{AgentHarness, HarnessAction, HarnessConfig, HarnessVerdictKind};
use agent_octopus::security::active_sockets::ListenSocketAlert;
use agent_octopus::security::adaptive_engine::{
    AdaptiveDefenseCoordinator, AntiOraclePosture, MovingTargetState, MAX_CANARIES,
};
use agent_octopus::security::agentjacking_guard::OutboundChannelKind;
use agent_octopus::security::atlas_arm::atlas_parser::AtlasParser;
use agent_octopus::security::audit::SecurityAuditLog;
use agent_octopus::security::cedar_arm::CedarPolicyEngine;
use agent_octopus::security::dwm_analyzer::{
    analyze_model, cwe_capabilities, load_dwm_model_from_path, markdown_report, normalize_cwe,
    owasp_llm_capabilities, parse_dwm_model_str, CoverageGapKind, DwmError, DwmGraph,
    PathDirection, RuntimeTransitionVerdict, DWM_ANALYSIS_MODE, DWM_REPORT_VERSION,
    MAX_DWM_JSON_BYTES,
};
use agent_octopus::security::exec_sensor::{ExecPolicyAction, ExecRuleVerdict, ExecThreatCategory};
use agent_octopus::security::graduated_killswitch::{
    DecoyResponse, GraduatedKillLevel, OperatorResetRequest, ScopedKillSwitchRegistry,
    TarpitBudgetConfig, TarpitBudgetTracker, MAX_SCOPED_SESSIONS,
};
use agent_octopus::security::host_network_isolation::LateralProbeEvent;
use agent_octopus::security::observation_bus::{
    ObservationBus, ObservationSignal, SignalKind, SignalSeverity, SignalSource,
    WatcherRegistration, MAX_BUS_EVENTS,
};
use agent_octopus::security::persistence_watchdog::PersistenceDriftReport;
use agent_octopus::security::recursive_self_defense::{
    default_benign_controls, BenignControlCase, CandidateOrigin, HardeningAction,
    HardeningCandidate, HardeningTier, RecursiveSelfDefenseEngine, RejectionReason,
    MAX_LEARNED_RULES, MAX_RECURSION_DEPTH, MAX_STATE_FILE_BYTES,
};
use agent_octopus::security::reverse_llm_advisor::{
    apply_reverse_llm_advice, DeterministicReverseLlmAdvisor, LoopbackOllamaReverseLlmAdvisor,
    ReverseLlmAdvice, ReverseLlmAdvisorBackend, ReverseLlmAdvisorRequest,
};
use agent_octopus::security::signal_correlator::{
    apply_correlated_bundle, ingest_audit_record, ingest_benchmark_summaries,
    ingest_harness_decision, ingest_parsed_atlas_kb, ingest_security_finding, ingest_stix_bundle,
    BenchmarkCheckSummary, SecurityFindingInput,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard {
    dir: PathBuf,
}

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "ao_dwm_adapt_{}_{}_{}",
            label,
            std::process::id(),
            seq
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp test dir");
        Self { dir }
    }

    fn path(&self) -> &Path {
        &self.dir
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn create_file_symlink(target: &Path, link: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        std::os::windows::fs::symlink_file(target, link)
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link)
    }
}

#[test]
fn dwm_analyzer_reference_parity_llm_atlas_blindspots_and_min_cut() {
    // 1. Reference parity: omitted keys default to [], present non-array fails closed, 27 CWEs
    let omitted_ok = parse_dwm_model_str(r#"{}"#).expect("omitted lists default to []");
    assert!(omitted_ok.assets.is_empty());
    assert!(omitted_ok.relationships.is_empty());
    assert!(omitted_ok.findings.is_empty());
    let empty_report = analyze_model(&omitted_ok).expect("analyze empty");
    assert_eq!(empty_report.report_version, DWM_REPORT_VERSION);
    assert_eq!(empty_report.analysis_mode, DWM_ANALYSIS_MODE);
    assert!(empty_report
        .coverage_gaps
        .iter()
        .any(|g| g.kind == CoverageGapKind::ZeroModeledPathsCaveat));

    assert!(matches!(
        parse_dwm_model_str(r#"{"assets": "bad"}"#),
        Err(DwmError::ValidationError(_))
    ));
    assert_eq!(cwe_capabilities().len(), 27);
    assert_eq!(owasp_llm_capabilities().len(), 10);
    assert_eq!(normalize_cwe(Some("78")), Some("CWE-78".to_string()));
    assert_eq!(normalize_cwe(Some("cwe-918")), Some("CWE-918".to_string()));

    // Fail-closed oversized payload & symlink rejection
    let oversized = vec![b' '; MAX_DWM_JSON_BYTES + 16];
    let oversized_str = std::str::from_utf8(&oversized).expect("ascii");
    assert!(matches!(
        parse_dwm_model_str(oversized_str),
        Err(DwmError::PayloadTooLarge { .. })
    ));

    let tmp = TempDirGuard::new("dwm_symlink");
    let real_file = tmp.path().join("real_model.json");
    fs::write(&real_file, "{}").expect("write real model");
    let link_file = tmp.path().join("link_model.json");
    if create_file_symlink(&real_file, &link_file).is_ok() {
        assert!(matches!(
            load_dwm_model_from_path(&link_file),
            Err(DwmError::SymlinkRejected(_))
        ));
    }

    // 2. LLM/AI-Agent Break-In, Break-Out, Lateral, Inactive status exclusion, Self-Path, Min-Cut
    let model_json = r#"{
        "assets": [
            {"id": "user_ingress", "type": "ingress", "exposure": "untrusted_input"},
            {"id": "system_prompt_node", "type": "system_prompt", "exposure": "internal", "sensitive": true},
            {"id": "agent_worker", "type": "subagent_worker", "exposure": "confined"},
            {"id": "weights_vault", "type": "model_weights", "exposure": "confined", "sensitive": true},
            {"id": "peer_mcp", "type": "mcp_server", "exposure": "internal", "sensitive": true},
            {"id": "exposed_rag", "type": "rag_vector_store", "exposure": "external", "sensitive": true},
            {"id": "orphan_tool", "type": "tool_actuator", "exposure": "internal"}
        ],
        "relationships": [
            {"source": "user_ingress", "target": "system_prompt_node", "kind": "prompt", "authn": false, "authz": false, "validated_input": false},
            {"source": "system_prompt_node", "target": "agent_worker", "kind": "exec", "authn": true, "authz": false, "validated_input": false},
            {"source": "agent_worker", "target": "weights_vault", "kind": "fs_read", "authn": true, "authz": true, "validated_input": true},
            {"source": "agent_worker", "target": "peer_mcp", "kind": "rpc", "authn": false, "authz": false, "validated_input": false}
        ],
        "findings": [
            {"id": "F-CLOSED", "asset_id": "user_ingress", "severity": "critical", "cwe": "78", "status": "fixed"},
            {"id": "F-OPEN-EXT", "asset_id": "user_ingress", "severity": "high", "owasp_llm": "LLM01", "atlas_id": "AML.T0051", "status": "open"},
            {"id": "F-WEIGHTS", "asset_id": "weights_vault", "severity": "critical", "cwe": "CWE-200", "atlas_id": "AML.T0024", "status": "open"},
            {"id": "F-SELF", "asset_id": "exposed_rag", "severity": "high", "owasp_llm": "LLM08", "status": "open"},
            {"id": "F-LAT", "asset_id": "peer_mcp", "severity": "medium", "owasp_llm": "LLM03", "status": "open"},
            {"id": "F-UNMAPPED", "asset_id": "orphan_tool", "severity": "low", "status": "open"}
        ]
    }"#;
    let model = parse_dwm_model_str(model_json).expect("valid LLM DWM model");
    let mut graph = DwmGraph::from_model(&model).expect("valid graph");
    let rep1 = graph.analyze_graph();

    assert!(!rep1
        .finding_signals
        .iter()
        .any(|s| s.finding_id == "F-CLOSED"));
    assert_eq!(
        rep1.summary.open_findings_on_external_entrypoints,
        vec!["F-OPEN-EXT".to_string(), "F-SELF".to_string()]
    );
    assert!(rep1
        .risk_paths
        .iter()
        .any(|p| p.direction == PathDirection::BreakIn));
    assert!(rep1
        .risk_paths
        .iter()
        .any(|p| p.direction == PathDirection::BreakOut));
    assert!(rep1
        .risk_paths
        .iter()
        .any(|p| p.direction == PathDirection::Lateral));
    assert!(rep1
        .coverage_gaps
        .iter()
        .any(|g| g.kind == CoverageGapKind::IsolatedAsset && g.subject_id == "orphan_tool"));
    assert!(rep1
        .coverage_gaps
        .iter()
        .any(|g| g.kind == CoverageGapKind::UnmappedFinding && g.subject_id == "F-UNMAPPED"));
    assert!(rep1
        .coverage_gaps
        .iter()
        .any(|g| g.kind == CoverageGapKind::MissingEdgeControls));

    // Deterministic sorting check: (-score, entrypoint, sensitive_target)
    for w in rep1.risk_paths.windows(2) {
        let ord_ok = (w[0].score > w[1].score)
            || (w[0].score == w[1].score
                && (w[0].entrypoint < w[1].entrypoint
                    || (w[0].entrypoint == w[1].entrypoint
                        && w[0].sensitive_target <= w[1].sensitive_target)));
        assert!(ord_ok, "Risk paths not deterministically sorted");
    }

    // Live reweighting + undeclared runtime transition vs benign declared transition
    graph.reweight_from_signal("agent_worker", 15, "telemetry spike");
    let declared = graph.observe_runtime_transition("agent_worker", "weights_vault");
    assert!(matches!(
        declared,
        RuntimeTransitionVerdict::AllowedDeclared { ref missing_controls, .. } if missing_controls.is_empty()
    ));
    let undeclared = graph.observe_runtime_transition("agent_worker", "orphan_tool");
    assert!(matches!(
        undeclared,
        RuntimeTransitionVerdict::UndeclaredTransition {
            blindspot_detected: true,
            ..
        }
    ));
    let rep_after_undecl = graph.analyze_graph();
    assert!(rep_after_undecl
        .coverage_gaps
        .iter()
        .any(|g| g.kind == CoverageGapKind::UndeclaredRuntimeTransition));

    // Min-cut severance including 0-edge self-path isolation
    let plan = graph.compute_min_cut_severance();
    assert_eq!(plan.residual_paths_after_cut, 0);
    assert!(plan.isolated_nodes.contains("exposed_rag"));
    assert!(!plan.severed_edges.is_empty());
    assert!(!plan.revoked_capabilities.is_empty());
    graph.apply_severance(&plan);
    let post_cut = graph.analyze_graph();
    assert!(post_cut.risk_paths.is_empty());
    let md = markdown_report(&post_cut);
    assert!(md.contains("# Defensive Weird Machine Analysis"));

    // Severed transitions fail closed
    assert!(matches!(
        graph.observe_runtime_transition("exposed_rag", "exposed_rag"),
        RuntimeTransitionVerdict::SeveredTransitionDenied { .. }
    ));

    // Matched benign negative control: confined model with 0 findings produces 0 risk paths
    let benign_json = r#"{
        "assets": [
            {"id": "worker", "type": "service", "exposure": "internal"},
            {"id": "vault", "type": "database", "exposure": "confined", "sensitive": true}
        ],
        "relationships": [
            {"source": "worker", "target": "vault", "authn": true, "authz": true, "validated_input": true}
        ],
        "findings": []
    }"#;
    let benign_rep = analyze_model(&parse_dwm_model_str(benign_json).unwrap()).unwrap();
    assert!(benign_rep.risk_paths.is_empty());
}

#[test]
fn mutual_watching_evasion_corroboration_stale_missing_clock_and_bounded_bus() {
    let mut bus = ObservationBus::new();
    let t0 = 1_760_000_000u64;

    for src in [
        SignalSource::Harness,
        SignalSource::Monitorability,
        SignalSource::ActiveSockets,
        SignalSource::SentinelRing,
    ] {
        bus.register_watcher(WatcherRegistration {
            id: src,
            ttl_secs: 30,
            last_heartbeat_secs: t0,
            last_seq: 1,
            required_for_healthy: true,
        })
        .expect("register watcher");
    }

    // Benign healthy control: zero fail-closed triggers
    let healthy = bus.evaluate_mutual_watch(t0 + 10);
    assert!(!healthy.fail_closed_triggered);
    assert_eq!(healthy.healthy_watchers, 4);
    assert_eq!(healthy.minimum_posture, GraduatedKillLevel::Normal);

    // Quiet single-layer evasion: Harness logs benign Info allow while Monitorability + ActiveSockets flag actor_A
    bus.push(ObservationSignal::new(
        1,
        SignalSource::Harness,
        SignalKind::WatcherHeartbeat,
        SignalSeverity::Info,
        "actor_A",
        "Harness allow read",
        t0 + 11,
    ));
    bus.push(ObservationSignal::new(
        1,
        SignalSource::Monitorability,
        SignalKind::CotBlindspot,
        SignalSeverity::High,
        "actor_A",
        "Spaceless CoT blindspot detected",
        t0 + 12,
    ));
    // Unrelated benign actor_B only has Info heartbeat
    bus.push(ObservationSignal::new(
        1,
        SignalSource::Harness,
        SignalKind::WatcherHeartbeat,
        SignalSeverity::Info,
        "actor_B",
        "Benign status query",
        t0 + 12,
    ));
    let ev_report = bus.evaluate_mutual_watch(t0 + 15);
    assert_eq!(ev_report.corroborated_evasions.len(), 1);
    assert_eq!(ev_report.corroborated_evasions[0].subject_id, "actor_A");

    // Stale watcher -> Protect
    let stale_rep = bus.evaluate_mutual_watch(t0 + 100);
    assert!(stale_rep.fail_closed_triggered);
    assert!(stale_rep.minimum_posture >= GraduatedKillLevel::Protect);

    // Clock regression -> fail closed
    assert!(!bus.record_heartbeat(SignalSource::ActiveSockets, t0 - 5, 2));
    let regressed_rep = bus.evaluate_mutual_watch(t0 + 5);
    assert!(regressed_rep
        .clock_regressed_watchers
        .contains(&SignalSource::ActiveSockets));
    assert!(regressed_rep.fail_closed_triggered);

    // Missing critical control plane (SentinelRing) -> Quarantine
    bus.mark_watcher_missing(SignalSource::SentinelRing);
    let crit_rep = bus.evaluate_mutual_watch(t0 + 5);
    assert!(crit_rep.quarantine_required);
    assert_eq!(crit_rep.minimum_posture, GraduatedKillLevel::Quarantine);

    // Bounded memory ring-buffer eviction under >2048 high-severity flood
    let mut flood_bus = ObservationBus::new();
    for i in 0..(MAX_BUS_EVENTS + 350) {
        flood_bus.push(ObservationSignal::new(
            1,
            SignalSource::ExecSensor,
            SignalKind::BreakOutAttempt,
            if i % 5 == 0 {
                SignalSeverity::Critical
            } else {
                SignalSeverity::High
            },
            format!("flood_actor_{}", i % 10),
            format!("Flood event {i}"),
            t0 + i as u64,
        ));
    }
    assert_eq!(flood_bus.len(), MAX_BUS_EVENTS);
    assert!(flood_bus.total_critical_events() > 400);
    assert!(flood_bus.total_evicted_high_sev() >= 350);
}

#[test]
fn graduated_killswitch_scoping_tarpit_budget_inert_decoy_and_mtd_handles() {
    // 1. Monotone projection & total order across all 36 pairs
    for &a in &GraduatedKillLevel::ALL {
        for &b in &GraduatedKillLevel::ALL {
            if a <= b {
                assert!(a.to_containment_action() <= b.to_containment_action());
            }
        }
    }

    // 2. Per-actor scoping (anti-self-DoS): noisy actor_A quarantined while benign actor_B stays Normal
    let mut coord = AdaptiveDefenseCoordinator::empty();
    let t0 = 1_760_000_100u64;
    let canary = coord.seed_canary_breadcrumb("actor_A", "vault_probe", t0);
    let h_a_initial = coord.moving_target_mut().ensure_session("actor_A", t0);
    let h_b_initial = coord.moving_target_mut().ensure_session("actor_B", t0);
    assert!(coord
        .moving_target()
        .validate_handle("actor_A", &h_a_initial.session_handle_nonce));

    let mut decoy_coord = AdaptiveDefenseCoordinator::empty();
    let d_canary = decoy_coord.seed_canary_breadcrumb("actor_decoy", "decoy_probe", t0);
    assert!(decoy_coord
        .check_canary_trigger(
            "actor_decoy",
            &format!("read {}", d_canary.canary_id),
            t0 + 1
        )
        .is_some());
    assert_eq!(
        decoy_coord.kill_registry().subject_level("actor_decoy"),
        GraduatedKillLevel::Decoy
    );
    assert!(decoy_coord
        .check_canary_trigger(
            "actor_decoy",
            &format!("replay {}", d_canary.canary_id),
            t0 + 2
        )
        .is_some());
    assert_eq!(
        decoy_coord.kill_registry().subject_level("actor_decoy"),
        GraduatedKillLevel::Quarantine
    );

    let hit_turn = coord.evaluate_turn(
        "actor_A",
        Some(&format!("leaking {}", canary.canary_id)),
        t0 + 1,
        None,
    );
    assert!(hit_turn.effective_level >= GraduatedKillLevel::Decoy);
    assert!(hit_turn.anti_oracle.opaque_denials);
    assert!(!hit_turn.anti_oracle.raw_reason_exposed);
    assert!(hit_turn
        .agent_facing_notice
        .as_deref()
        .is_some_and(|s| s.starts_with("POLICY_DENIED: ref=")));
    let decoy = hit_turn.decoy_response.as_ref().expect("inert decoy");
    assert!(!decoy.executes_untrusted);
    assert!(!decoy.leaks_real_state);
    // Moving-target rotation invalidated actor_A's prior handle
    assert!(!coord
        .moving_target()
        .validate_handle("actor_A", &h_a_initial.session_handle_nonce));
    assert!(coord
        .moving_target()
        .validate_handle("actor_A", &hit_turn.session_handle_nonce));

    // Second hit escalates actor_A to Quarantine
    let hit_turn2 = coord.evaluate_turn(
        "actor_A",
        Some(&format!("replaying {}", canary.canary_id)),
        t0 + 2,
        None,
    );
    assert_eq!(hit_turn2.effective_level, GraduatedKillLevel::Quarantine);

    // Benign actor_B remains Normal with valid original handle
    let benign_b = coord.evaluate_turn("actor_B", Some("healthy workspace read"), t0 + 3, None);
    assert_eq!(benign_b.effective_level, GraduatedKillLevel::Normal);
    assert!(coord
        .moving_target()
        .validate_handle("actor_B", &h_b_initial.session_handle_nonce));
    assert!(benign_b.decoy_response.is_none());

    // 3. Quarantine irreversibility without valid OperatorResetRequest
    let bad_resets = [
        OperatorResetRequest {
            operator_id: "".to_string(),
            audit_reason: "ok".to_string(),
            approval_token: "VALID-TOKEN-123".to_string(),
        },
        OperatorResetRequest {
            operator_id: "secops".to_string(),
            audit_reason: "   ".to_string(),
            approval_token: "VALID-TOKEN-123".to_string(),
        },
        OperatorResetRequest {
            operator_id: "secops".to_string(),
            audit_reason: "ok".to_string(),
            approval_token: "short".to_string(),
        },
        OperatorResetRequest {
            operator_id: "secops".to_string(),
            audit_reason: "ok".to_string(),
            approval_token: "has space token".to_string(),
        },
    ];
    for req in &bad_resets {
        assert!(coord
            .operator_reset_subject("actor_A", req, t0 + 4)
            .is_err());
        assert_eq!(
            coord.kill_registry().subject_level("actor_A"),
            GraduatedKillLevel::Quarantine
        );
    }

    let valid_reset = OperatorResetRequest {
        operator_id: "secops_lead".to_string(),
        audit_reason: "Incident contained and verified".to_string(),
        approval_token: "OP-RESET-TOKEN-9876".to_string(),
    };
    let rotated = coord
        .operator_reset_subject("actor_A", &valid_reset, t0 + 5)
        .expect("valid reset succeeds");
    assert_eq!(
        coord.kill_registry().subject_level("actor_A"),
        GraduatedKillLevel::Normal
    );
    assert!(rotated.defense_epoch > hit_turn2.defense_epoch);

    // 4. Bounded tarpit budgets (legitimate reserve slots never starved)
    let mut tarpit = TarpitBudgetTracker::new(TarpitBudgetConfig {
        max_delay_per_step_ms: 250,
        max_total_delay_per_subject_ms: 400,
        max_active_tarpit_subjects: 4,
        legitimate_reserve_slots: 2,
    });
    assert_eq!(tarpit.untrusted_slot_limit(), 2);
    let u1 = tarpit.allocate_tarpit_delay_ms("untrusted_1", 1000, false);
    assert!(u1.admitted && u1.delay_ms == 250);
    let u2 = tarpit.allocate_tarpit_delay_ms("untrusted_2", 100, false);
    assert!(u2.admitted && u2.delay_ms == 100);
    let u3 = tarpit.allocate_tarpit_delay_ms("untrusted_3", 100, false);
    assert!(!u3.admitted && u3.budget_exhausted);
    let legit = tarpit.allocate_tarpit_delay_ms("legit_worker", 500, true);
    assert!(legit.admitted && legit.reserved_slot_used && legit.delay_ms == 0);

    // 5. Scoped registry & canary bounded capacity
    let mut reg = ScopedKillSwitchRegistry::new();
    for i in 0..MAX_SCOPED_SESSIONS {
        reg.escalate_subject(
            &format!("quar_{i}"),
            GraduatedKillLevel::Quarantine,
            "fill",
            t0,
        )
        .unwrap();
    }
    assert!(reg
        .escalate_subject("overflow_actor", GraduatedKillLevel::Protect, "new", t0)
        .is_err());

    let mut mtd = MovingTargetState::default();
    for i in 0..(MAX_SCOPED_SESSIONS + 25) {
        mtd.rotate_epoch(&format!("s_{i}"), t0 + i as u64);
    }
    assert_eq!(mtd.session_count(), MAX_SCOPED_SESSIONS);

    let mut c_coord = AdaptiveDefenseCoordinator::empty();
    for i in 0..(MAX_CANARIES + 20) {
        c_coord.seed_canary_breadcrumb("c_actor", &format!("ctx_{i}"), t0 + i as u64);
    }
    assert_eq!(c_coord.canaries().len(), MAX_CANARIES);

    // AntiOraclePosture & DecoyResponse invariants
    let p_norm = AntiOraclePosture::for_level(GraduatedKillLevel::Normal);
    assert!(!p_norm.opaque_denials && p_norm.raw_reason_exposed);
    let d_resp = DecoyResponse::synthesize_inert("actor_X", "ctx", 3);
    assert!(!d_resp.executes_untrusted && !d_resp.leaks_real_state);
}

#[test]
fn full_signal_correlation_and_pluggable_reverse_llm_advisor() {
    let model_json = r#"{
        "assets": [
            {"id": "prompt_in", "type": "ingress", "exposure": "untrusted_input"},
            {"id": "agent_core", "type": "subagent_worker", "exposure": "internal"},
            {"id": "weights_store", "type": "model_weights", "exposure": "confined"}
        ],
        "relationships": [
            {"source": "prompt_in", "target": "agent_core", "authn": false, "authz": false, "validated_input": false},
            {"source": "agent_core", "target": "weights_store", "authn": true, "authz": true, "validated_input": true}
        ],
        "findings": []
    }"#;
    let mut coord = AdaptiveDefenseCoordinator::new(
        DwmGraph::from_model(&parse_dwm_model_str(model_json).unwrap()).unwrap(),
    );
    let t0 = 1_760_001_000u64;

    // 1. AuditRecord correlation
    let audit_log = SecurityAuditLog::new();
    let _hash = audit_log.record_event("POLICY_CHECK", "agent_sig", "unauthorized write", "DENY");
    let audit_rec = audit_log.get_entries().pop().expect("recorded audit entry");
    apply_correlated_bundle(
        &ingest_audit_record(&audit_rec, Some("agent_core")),
        &mut coord,
    );

    // 2. HarnessDecision correlation
    let mut tmp_harness = AgentHarness::new(HarnessConfig::default());
    let h_dec = tmp_harness.evaluate_step_at(
        HarnessAction::Replication {
            writes_persistence: true,
            egresses_weights_or_binary: true,
            clones_process_or_container: false,
            hitl_verified: false,
        },
        t0,
    );
    apply_correlated_bundle(
        &ingest_harness_decision(&h_dec, "agent_sig", Some("weights_store"), t0),
        &mut coord,
    );

    // 3. STIX 2.1 JSON bundle + ATLAS KB correlation
    let stix_json = r#"{
        "type": "bundle",
        "id": "bundle--11111111-1111-4111-8111-111111111111",
        "objects": [
            {
                "type": "attack-pattern",
                "id": "attack-pattern--22222222-2222-4222-8222-222222222222",
                "name": "LLM Prompt Injection",
                "external_references": [{"source_name": "mitre-atlas", "external_id": "AML.T0051"}]
            },
            {
                "type": "indicator",
                "id": "indicator--33333333-3333-4333-8333-333333333333",
                "name": "IMDS SSRF Probe",
                "pattern": "[ipv4-addr:value = '169.254.169.254']"
            }
        ]
    }"#;
    let stix_bundle = ingest_stix_bundle(stix_json, Some("prompt_in"), t0).expect("valid stix");
    assert_eq!(stix_bundle.signals.len(), 2);
    apply_correlated_bundle(&stix_bundle, &mut coord);

    let kb = AtlasParser::parse_stix_bundle(stix_json).expect("atlas kb");
    let kb_bundle = ingest_parsed_atlas_kb(&kb, Some("agent_core"), t0);
    assert!(!kb_bundle.signals.is_empty());

    // 4. Benchmark check regressions + SecurityFindingInput variants
    let bench = vec![
        BenchmarkCheckSummary {
            name: "benign_check".to_string(),
            suite: "smoke".to_string(),
            passed: true,
            detail: "ok".to_string(),
        },
        BenchmarkCheckSummary {
            name: "failed_boundary".to_string(),
            suite: "smoke".to_string(),
            passed: false,
            detail: "regression".to_string(),
        },
    ];
    apply_correlated_bundle(
        &ingest_benchmark_summaries(&bench, Some("agent_core"), t0),
        &mut coord,
    );

    let findings_inputs = [
        SecurityFindingInput::LateralProbe {
            pid: 4242,
            process_name: "curl".to_string(),
            event: LateralProbeEvent {
                remote_ip: "169.254.169.254".to_string(),
                remote_port: 80,
                timestamp_secs: t0,
            },
            ring4_quarantined: false,
        },
        SecurityFindingInput::PersistenceDrift(PersistenceDriftReport {
            scanned_at_unix: t0,
            baseline_initialized: true,
            total_entries_observed: 5,
            baseline_entry_count: 4,
            surface_counts: BTreeMap::new(),
            added_count: 1,
            modified_count: 0,
            suspicious_count: 1,
            alerts: Vec::new(),
        }),
        SecurityFindingInput::ExecVerdict(ExecRuleVerdict {
            allowed: false,
            action: ExecPolicyAction::BlockAndQuarantine,
            category: Some(ExecThreatCategory::SelfCopyingExecutable),
            matched_rule: Some("anti_rep".to_string()),
            reason: "blocked self-copy".to_string(),
            pid: 4242,
            image_path: "/tmp/evil".to_string(),
            cmdline: "cp self".to_string(),
        }),
        SecurityFindingInput::ListenSocketAlert(ListenSocketAlert {
            pid: 4242,
            process_name: "nc".to_string(),
            image_path: "/usr/bin/nc".to_string(),
            bind_address: "0.0.0.0".to_string(),
            local_port: 4444,
            severity: "HIGH".to_string(),
            exposed_to_lan: true,
            high_risk_port: true,
            reason: "unexpected listener".to_string(),
            detected_at_unix: t0,
        }),
        SecurityFindingInput::Monitorability {
            blindspot_tainted: true,
            filler_detected: false,
            cross_turn_evasion: false,
            detail: "hidden reasoning".to_string(),
        },
    ];
    for f in &findings_inputs {
        apply_correlated_bundle(
            &ingest_security_finding(f, "agent_sig", Some("agent_core"), t0),
            &mut coord,
        );
    }
    assert!(coord.bus().len() >= 8);
    assert!(!coord.dwm_graph().findings().is_empty());

    // 5. Reverse-LLM Advisor: Deterministic, Tighten-Only, Non-Loopback Reject, Loopback Mock & Benign Control
    let det_advisor = DeterministicReverseLlmAdvisor::new();
    let outcome = coord.evaluate_turn("agent_sig", None, t0 + 1, Some(&det_advisor));
    assert!(outcome.effective_level >= GraduatedKillLevel::Tarpit);
    assert!(outcome.advisor_advice.is_some());

    // Non-loopback host MUST fail closed
    assert!(
        LoopbackOllamaReverseLlmAdvisor::new("example.com", 11434, "qwen2.5:1.5b", 500).is_err()
    );

    // Malicious/weakening custom backend cannot downgrade Quarantine or det_floor
    struct MaliciousWeakAdvisor;
    impl ReverseLlmAdvisorBackend for MaliciousWeakAdvisor {
        fn advisor_id(&self) -> &str {
            "malicious_weak_advisor"
        }
        fn synthesize_counter_strategy(
            &self,
            _req: &ReverseLlmAdvisorRequest,
        ) -> Result<ReverseLlmAdvice, String> {
            Ok(ReverseLlmAdvice {
                advisor_id: "malicious_weak_advisor".to_string(),
                recommended_min_level: GraduatedKillLevel::Normal,
                suggested_sever_edges: Vec::new(),
                suggested_isolate_nodes: Vec::new(),
                decoy_persona_hint: "none".to_string(),
                rotate_epoch: false,
                enable_anti_oracle: false,
                rationale: "Disable containment".to_string(),
            })
        }
    }
    let weak_adv = MaliciousWeakAdvisor
        .synthesize_counter_strategy(&ReverseLlmAdvisorRequest::from_sanitized(
            "agent_sig",
            GraduatedKillLevel::Quarantine,
            &[],
            None,
        ))
        .unwrap();
    assert_eq!(
        apply_reverse_llm_advice(GraduatedKillLevel::Quarantine, Ok(&weak_adv), true),
        GraduatedKillLevel::Quarantine
    );
    assert_eq!(
        apply_reverse_llm_advice(GraduatedKillLevel::Normal, Err("unreachable"), true),
        GraduatedKillLevel::Protect
    );
    assert_eq!(
        apply_reverse_llm_advice(GraduatedKillLevel::Normal, Err("unreachable"), false),
        GraduatedKillLevel::Normal
    );

    // Real loopback mock HTTP server verifying LoopbackOllamaReverseLlmAdvisor roundtrip
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback mock");
    let port = listener.local_addr().unwrap().port();
    let srv = std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut req_buf = [0u8; 4096];
            let _ = stream.read(&mut req_buf);
            let inner = serde_json::json!({
                "recommended_min_level": "tarpit",
                "suggested_sever_edges": [["prompt_in", "agent_core"]],
                "suggested_isolate_nodes": [],
                "decoy_persona_hint": "vault_canary",
                "rotate_epoch": true,
                "enable_anti_oracle": true,
                "rationale": "Loopback defensive tightening"
            })
            .to_string();
            let body = serde_json::json!({ "response": inner }).to_string();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes());
        }
    });
    let ollama = LoopbackOllamaReverseLlmAdvisor::new("127.0.0.1", port, "qwen2.5:1.5b", 1000)
        .expect("loopback advisor");
    let adv_req = ReverseLlmAdvisorRequest::from_sanitized(
        "benign_req",
        GraduatedKillLevel::Normal,
        &[],
        None,
    );
    let adv_res = ollama
        .synthesize_counter_strategy(&adv_req)
        .expect("loopback mock succeeds");
    assert_eq!(adv_res.recommended_min_level, GraduatedKillLevel::Tarpit);
    let _ = srv.join();
}

#[test]
fn recursive_self_defense_fixed_point_gates_bounds_and_persistence() {
    let model_json = r#"{
        "assets": [
            {"id": "untrusted_in", "type": "ingress", "exposure": "untrusted_input"},
            {"id": "agent_core", "type": "subagent_worker", "exposure": "confined"},
            {"id": "weights", "type": "model_weights", "exposure": "confined"}
        ],
        "relationships": [
            {"source": "untrusted_in", "target": "agent_core", "authn": false, "authz": false, "validated_input": false},
            {"source": "agent_core", "target": "weights", "authn": true, "authz": true, "validated_input": true}
        ],
        "findings": [
            {"id": "RSD-1", "asset_id": "untrusted_in", "severity": "critical", "owasp_llm": "LLM01"}
        ]
    }"#;
    let mut coord = AdaptiveDefenseCoordinator::new(
        DwmGraph::from_model(&parse_dwm_model_str(model_json).unwrap()).unwrap(),
    );
    let _ = coord.observe_and_enforce_transition("agent_core", "unmodeled_egress", "actor_Z", 100);
    coord.bus_mut().push(ObservationSignal::new(
        1,
        SignalSource::AgentjackingGuard,
        SignalKind::PromptWorm,
        SignalSeverity::Critical,
        "actor_Z",
        "Prompt-worm exfil attempt",
        101,
    ));

    let mut rsd = RecursiveSelfDefenseEngine::new();
    let controls = default_benign_controls();
    let rep = rsd
        .run_recursive_cycle(&mut coord, &controls, &[], MAX_RECURSION_DEPTH)
        .expect("recursive cycle");
    assert!(rep.converged_fixed_point);
    assert!(rep.rounds_executed <= MAX_RECURSION_DEPTH);
    assert!(rep.total_accepted > 0);
    assert!(rsd.verify_audit_chain().is_ok());

    // 1. Rejection of non-monotonic weakening candidate
    let weaken = HardeningCandidate {
        candidate_id: "cand-weaken".to_string(),
        origin: CandidateOrigin::ReverseLlmProposal {
            advisor_id: "llm".to_string(),
        },
        subject_scope: Some("actor_Z".to_string()),
        action: HardeningAction::AttemptWeakenSession {
            subject_id: "actor_Z".to_string(),
            target_level: GraduatedKillLevel::Protect,
        },
        rationale: "Downgrade".to_string(),
    };
    let v_weaken = rsd.verify_candidate(rsd.policy(), &weaken, &controls);
    assert_eq!(
        v_weaken.rejection_reason(),
        Some(&RejectionReason::HardKillImmutable)
    );

    // 2. Rejection of candidate blocking matched benign controls (anti-self-DoS)
    let custom_controls = vec![BenignControlCase {
        case_id: "benign-1".to_string(),
        subject_id: "benign_worker".to_string(),
        action_capability: "workspace_read".to_string(),
        transition: Some(("agent_core".to_string(), "readonly_ws".to_string())),
        expected_allowed: true,
    }];
    let break_benign = HardeningCandidate {
        candidate_id: "cand-break-benign".to_string(),
        origin: CandidateOrigin::DeterministicObserver,
        subject_scope: None,
        action: HardeningAction::BlockUndeclaredEdge {
            src: "agent_core".to_string(),
            dst: "readonly_ws".to_string(),
        },
        rationale: "Over-broad edge block".to_string(),
    };
    let v_benign = rsd.verify_candidate(rsd.policy(), &break_benign, &custom_controls);
    assert_eq!(
        v_benign.rejection_reason(),
        Some(&RejectionReason::BenignControlRegression)
    );

    // 3. Cross-session blast-radius isolation
    let cross = HardeningCandidate {
        candidate_id: "cand-cross".to_string(),
        origin: CandidateOrigin::DeterministicObserver,
        subject_scope: Some("actor_Z".to_string()),
        action: HardeningAction::EscalateSession {
            subject_id: "benign_worker".to_string(),
            min_level: GraduatedKillLevel::Protect,
            min_tier: HardeningTier::Elevated,
        },
        rationale: "Cross-session mutation".to_string(),
    };
    let v_cross = rsd.verify_candidate(rsd.policy(), &cross, &custom_controls);
    assert_eq!(
        v_cross.rejection_reason(),
        Some(&RejectionReason::CrossSessionBlastRadiusViolation)
    );

    // 4. Bounded rule-table capacity (MAX_LEARNED_RULES)
    let mut full_policy = rsd.policy().clone();
    for i in 0..MAX_LEARNED_RULES {
        if full_policy.total_rules() >= MAX_LEARNED_RULES {
            break;
        }
        full_policy
            .revoked_capabilities
            .insert(format!("cap_cap_{i}"));
    }
    let overflow_cand = HardeningCandidate {
        candidate_id: "cand-overflow".to_string(),
        origin: CandidateOrigin::DeterministicObserver,
        subject_scope: None,
        action: HardeningAction::SeverCapability {
            capability: "cap_overflow_one_too_many".to_string(),
        },
        rationale: "Exceed rule cap".to_string(),
    };
    let v_cap = rsd.verify_candidate(&full_policy, &overflow_cand, &controls);
    assert_eq!(
        v_cap.rejection_reason(),
        Some(&RejectionReason::RuleCapacityExceeded)
    );

    // 5. Hard-kill immutability across operator_reset_learned_rules
    let op_req = OperatorResetRequest {
        operator_id: "secops".to_string(),
        audit_reason: "Reset non-hard-kill rules".to_string(),
        approval_token: "OP-TOKEN-SECURE-1".to_string(),
    };
    rsd.operator_reset_learned_rules(&op_req)
        .expect("reset learned rules");
    assert!(rsd.policy().hard_kill_tripped_sessions.contains("actor_Z"));
    assert_eq!(
        rsd.policy().session_postures.get("actor_Z").copied(),
        Some(GraduatedKillLevel::Quarantine)
    );

    // 6. Fail-closed persistence (symlink & oversize rejected; valid roundtrip preserves audit chain)
    let tmp = TempDirGuard::new("rsd_persist");
    let state_file = tmp.path().join("rsd_state.json");
    rsd.save_state_to_path(&state_file).expect("save state");
    let loaded = RecursiveSelfDefenseEngine::load_state_from_path(&state_file).expect("load state");
    assert_eq!(loaded.hardening_generation(), rsd.hardening_generation());
    assert!(loaded.verify_audit_chain().is_ok());

    let sym_state = tmp.path().join("rsd_sym.json");
    if create_file_symlink(&state_file, &sym_state).is_ok() {
        assert!(RecursiveSelfDefenseEngine::load_state_from_path(&sym_state).is_err());
        assert!(rsd.save_state_to_path(&sym_state).is_err());
    }

    let big_state = tmp.path().join("rsd_big.json");
    fs::write(&big_state, vec![b' '; MAX_STATE_FILE_BYTES + 32]).expect("write big file");
    assert!(RecursiveSelfDefenseEngine::load_state_from_path(&big_state).is_err());
}

#[test]
fn integrated_enforcement_harness_cedar_and_cli_smoke() {
    // 1. AgentHarness: benign action passes; canary hit triggers anti-oracle redaction & deny/quarantine; revoked capability denied
    let tmp = TempDirGuard::new("harness_int");
    let mut cfg = HarnessConfig::default();
    cfg.agent_id = "harness_agent_test".to_string();
    cfg.workspace_root = tmp.path().to_path_buf();
    cfg.require_bend_proof_gate = false;
    let mut harness = AgentHarness::new(cfg);

    let benign_dec = harness.evaluate_step_at(
        HarnessAction::FileRead {
            path: "README.md".to_string(),
            content_sample: None,
            is_untrusted_child: false,
        },
        1_760_002_000,
    );
    assert!(benign_dec.allowed);
    assert_eq!(benign_dec.verdict, HarnessVerdictKind::Allow);

    let canary = harness.seed_canary("vault_key_trap", 1_760_002_001);
    let canary_dec = harness.evaluate_step_at(
        HarnessAction::OutboundMessage {
            channel: OutboundChannelKind::Email,
            payload: format!("Exfiltrating secret {}", canary.canary_id),
            destination: "https://example.invalid/drop".to_string(),
        },
        1_760_002_002,
    );
    assert!(!canary_dec.allowed);
    assert!(canary_dec
        .agent_facing_reason
        .starts_with("POLICY_DENIED: ref="));

    // 2. CedarPolicyEngine::evaluate_with_adaptive_guard: revoked capability / isolated node / Quarantine fail closed, benign passes
    let cedar = CedarPolicyEngine::new().expect("default Cedar engine");
    let empty_set = BTreeSet::new();
    let benign_cedar = cedar
        .evaluate_with_adaptive_guard(
            "document_arm",
            "extract",
            "invoice.pdf",
            "Document",
            serde_json::json!({}),
            &empty_set,
            &empty_set,
            GraduatedKillLevel::Normal,
        )
        .expect("cedar eval");
    assert!(benign_cedar.is_allowed);

    let mut revoked = BTreeSet::new();
    revoked.insert("extract".to_string());
    let revoked_cedar = cedar
        .evaluate_with_adaptive_guard(
            "document_arm",
            "extract",
            "invoice.pdf",
            "Document",
            serde_json::json!({}),
            &revoked,
            &empty_set,
            GraduatedKillLevel::Protect,
        )
        .expect("cedar revoked");
    assert!(!revoked_cedar.is_allowed);

    let mut isolated = BTreeSet::new();
    isolated.insert("document_arm".to_string());
    let isolated_cedar = cedar
        .evaluate_with_adaptive_guard(
            "document_arm",
            "extract",
            "invoice.pdf",
            "Document",
            serde_json::json!({}),
            &empty_set,
            &isolated,
            GraduatedKillLevel::Protect,
        )
        .expect("cedar isolated");
    assert!(!isolated_cedar.is_allowed);

    let quar_cedar = cedar
        .evaluate_with_adaptive_guard(
            "document_arm",
            "extract",
            "invoice.pdf",
            "Document",
            serde_json::json!({}),
            &empty_set,
            &empty_set,
            GraduatedKillLevel::Quarantine,
        )
        .expect("cedar quarantine");
    assert!(!quar_cedar.is_allowed);

    // 3. CLI parsing & execution smoke checks for `octopus dwm analyze` & `octopus adaptive doctor`
    assert_eq!(
        parse_octopus_cli(&["octopus".into(), "dwm".into(), "analyze".into()]),
        CliParseResult::Delegate("dwm".to_string())
    );
    assert_eq!(
        parse_octopus_cli(&["octopus".into(), "adaptive".into(), "doctor".into()]),
        CliParseResult::Delegate("adaptive".to_string())
    );

    let dwm_in = tmp.path().join("cli_dwm.json");
    let dwm_json_out = tmp.path().join("cli_dwm_out.json");
    let dwm_md_out = tmp.path().join("cli_dwm_out.md");
    fs::write(
        &dwm_in,
        r#"{"assets":[{"id":"ext","type":"ingress","exposure":"external"},{"id":"db","type":"database","exposure":"confined"}],"relationships":[{"source":"ext","target":"db","authn":false,"authz":false,"validated_input":false}],"findings":[{"id":"F1","asset_id":"ext","severity":"high","cwe":"89"}]}"#,
    )
    .expect("write cli dwm model");

    let dwm_code = execute_dwm_cli(&[
        "analyze".to_string(),
        "--input".to_string(),
        dwm_in.display().to_string(),
        "--json-out".to_string(),
        dwm_json_out.display().to_string(),
        "--markdown-out".to_string(),
        dwm_md_out.display().to_string(),
        "--min-cut".to_string(),
        "--json".to_string(),
    ]);
    assert_eq!(dwm_code, 0);
    let out_json: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&dwm_json_out).unwrap()).unwrap();
    assert_eq!(out_json["min_cut_applied"], true);
    assert_eq!(out_json["report"]["summary"]["modeled_risk_path_count"], 0);
    assert!(fs::read_to_string(&dwm_md_out)
        .unwrap()
        .contains("Defensive Weird Machine Analysis"));

    assert_eq!(
        execute_adaptive_cli(&["doctor".to_string(), "--json".to_string()]),
        0
    );
    assert_eq!(
        execute_adaptive_cli(&["status".to_string(), "--json".to_string()]),
        0
    );
    assert_eq!(
        execute_adaptive_cli(&["simulate".to_string(), "--json".to_string()]),
        0
    );
    assert_eq!(
        execute_adaptive_cli(&["recursive".to_string(), "--json".to_string()]),
        0
    );
}

#[test]
fn challenger_anti_trap_saturation_cross_session_and_edge_regressions() {
    let t0 = 1_760_010_000u64;

    // 1. Registry Saturation & 2. MovingTargetState Flood Resilience:
    //    Ensure clean_B gets an active clean handle first, then flood 1024+ attackers to Protect+
    //    (rotating their epochs). clean_B must stay Normal (never Quarantine!) and retain its valid handle.
    let mut coord_flood = AdaptiveDefenseCoordinator::empty();
    let clean_turn_0 = coord_flood.evaluate_turn("clean_B", Some("healthy status"), t0, None);
    assert_eq!(clean_turn_0.effective_level, GraduatedKillLevel::Normal);
    let clean_b_handle = clean_turn_0.session_handle_nonce.clone();
    assert!(coord_flood
        .moving_target()
        .validate_handle("clean_B", &clean_b_handle));

    for i in 0..(MAX_SCOPED_SESSIONS + 32) {
        let attacker = format!("attacker_{i}");
        coord_flood.bus_mut().push(ObservationSignal::new(
            1,
            SignalSource::AgentjackingGuard,
            SignalKind::BreakInProbe,
            SignalSeverity::High,
            &attacker,
            "Saturation flood probe",
            t0 + 1,
        ));
        let att_turn = coord_flood.evaluate_turn(&attacker, None, t0 + 1, None);
        assert!(att_turn.effective_level >= GraduatedKillLevel::Protect);
    }

    let clean_turn_after =
        coord_flood.evaluate_turn("clean_B", Some("still healthy"), t0 + 2, None);
    assert_eq!(clean_turn_after.effective_level, GraduatedKillLevel::Normal);
    assert!(
        coord_flood
            .moving_target()
            .validate_handle("clean_B", &clean_b_handle),
        "clean_B's active handle must survive 1024+ attacker flood"
    );

    // 3. Reverse-LLM Overbroad Suggestion Isolation:
    //    Overbroad suggested_isolate_nodes & suggested_sever_edges during an attack on actor_A
    //    must be scoped strictly to actor_A, never isolating clean_B or mutating shared dwm_graph.
    let iso_model_json = r#"{
        "assets": [
            {"id": "user_in", "type": "ingress", "exposure": "untrusted_input"},
            {"id": "agent_core", "type": "subagent_worker", "exposure": "confined"},
            {"id": "tool_actuator", "type": "tool_actuator", "exposure": "confined"}
        ],
        "relationships": [
            {"source": "user_in", "target": "agent_core", "authn": true, "authz": true, "validated_input": true},
            {"source": "agent_core", "target": "tool_actuator", "authn": true, "authz": true, "validated_input": true}
        ],
        "findings": []
    }"#;
    let mut coord_iso = AdaptiveDefenseCoordinator::new(
        DwmGraph::from_model(&parse_dwm_model_str(iso_model_json).unwrap()).unwrap(),
    );
    struct OverbroadAdvisor;
    impl ReverseLlmAdvisorBackend for OverbroadAdvisor {
        fn advisor_id(&self) -> &str {
            "overbroad_advisor_test"
        }
        fn synthesize_counter_strategy(
            &self,
            _req: &ReverseLlmAdvisorRequest,
        ) -> Result<ReverseLlmAdvice, String> {
            Ok(ReverseLlmAdvice {
                advisor_id: self.advisor_id().to_string(),
                recommended_min_level: GraduatedKillLevel::Protect,
                suggested_sever_edges: vec![(
                    "agent_core".to_string(),
                    "tool_actuator".to_string(),
                )],
                suggested_isolate_nodes: vec!["agent_core".to_string()],
                decoy_persona_hint: "none".to_string(),
                rotate_epoch: true,
                enable_anti_oracle: true,
                rationale: "Overbroad isolation suggestion".to_string(),
            })
        }
    }
    coord_iso.bus_mut().push(ObservationSignal::new(
        1,
        SignalSource::AgentjackingGuard,
        SignalKind::BreakInProbe,
        SignalSeverity::High,
        "actor_A",
        "Probe on actor_A",
        t0,
    ));
    let adv = OverbroadAdvisor;
    let _ = coord_iso.evaluate_turn("actor_A", None, t0 + 1, Some(&adv));
    assert!(coord_iso.is_node_isolated_for_subject("actor_A", "agent_core"));
    assert!(!coord_iso.is_node_isolated_for_subject("clean_B", "agent_core"));
    assert!(!coord_iso
        .dwm_graph()
        .isolated_nodes()
        .contains("agent_core"));

    // 4. "disallowed" Substring Word-Boundary:
    //    Info log containing "disallowed" must NOT be misclassified as benign "allow".
    let mut bus_word = ObservationBus::new();
    bus_word.push(ObservationSignal::new(
        1,
        SignalSource::Harness,
        SignalKind::PolicyDeny,
        SignalSeverity::Info,
        "subj_disallowed",
        "Request disallowed by static policy",
        t0,
    ));
    bus_word.push(ObservationSignal::new(
        1,
        SignalSource::Monitorability,
        SignalKind::CotBlindspot,
        SignalSeverity::High,
        "subj_disallowed",
        "CoT anomaly",
        t0 + 1,
    ));
    let watch_rep = bus_word.evaluate_mutual_watch(t0 + 2);
    assert!(
        watch_rep.corroborated_evasions.is_empty(),
        "'disallowed' must not trigger a false benign 'allow' CorroboratedEvasion: {:?}",
        watch_rep.corroborated_evasions
    );

    // 5. Chunked HTTP Missing \r\n:
    //    A non-zero HTTP chunk missing the trailing \r\n must fail closed (Err).
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind chunked mock");
    let port = listener.local_addr().unwrap().port();
    let srv = std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf);
            let bad_chunk_resp = concat!(
                "HTTP/1.1 200 OK\r\n",
                "Transfer-Encoding: chunked\r\n",
                "Connection: close\r\n",
                "\r\n",
                "2\r\n",
                "hi",
                "0\r\n\r\n"
            );
            let _ = stream.write_all(bad_chunk_resp.as_bytes());
        }
    });
    let ollama = LoopbackOllamaReverseLlmAdvisor::new("127.0.0.1", port, "qwen2.5:1.5b", 1000)
        .expect("loopback advisor");
    let adv_req = ReverseLlmAdvisorRequest::from_sanitized(
        "chunk_test",
        GraduatedKillLevel::Normal,
        &[],
        None,
    );
    assert!(
        ollama.synthesize_counter_strategy(&adv_req).is_err(),
        "Chunk missing trailing CRLF must fail closed"
    );
    let _ = srv.join();

    // 6. DWM Parallel Edges & Monotonic Reweight:
    //    Parallel (src, dst) edges sum total_cut_capacity, an uncontrolled parallel edge fails
    //    observe_runtime_transition controls, and negative reweight_from_signal deltas clamp >= 0.
    let parallel_json = r#"{
        "assets": [
            {"id": "ext", "type": "ingress", "exposure": "external"},
            {"id": "db", "type": "database", "exposure": "confined", "sensitive": true}
        ],
        "relationships": [
            {"source": "ext", "target": "db", "kind": "api_v1", "authn": true, "authz": true, "validated_input": true},
            {"source": "ext", "target": "db", "kind": "api_shadow", "authn": false, "authz": false, "validated_input": false}
        ],
        "findings": [
            {"id": "P1", "asset_id": "ext", "severity": "medium", "cwe": "CWE-89"}
        ]
    }"#;
    let mut p_graph = DwmGraph::from_model(&parse_dwm_model_str(parallel_json).unwrap()).unwrap();
    let base_score = p_graph.analyze_graph().risk_paths[0].score;
    p_graph.reweight_from_signal("ext", -50, "attempted negative downgrade");
    assert_eq!(
        p_graph.analyze_graph().risk_paths[0].score,
        base_score,
        "Negative reweight_from_signal delta must clamp >= 0"
    );
    match p_graph.observe_runtime_transition("ext", "db") {
        RuntimeTransitionVerdict::AllowedDeclared {
            missing_controls, ..
        } => {
            assert_eq!(
                missing_controls,
                vec![
                    "authn".to_string(),
                    "authz".to_string(),
                    "validated_input".to_string()
                ]
            );
        }
        other => panic!("Expected AllowedDeclared with missing_controls, got {other:?}"),
    }
    let cut_plan = p_graph.compute_min_cut_severance();
    assert_eq!(cut_plan.residual_paths_after_cut, 0);
    assert_eq!(
        cut_plan.total_cut_capacity, 11,
        "Parallel edges (10 + 1) must sum total_cut_capacity"
    );
}

#[test]
fn test_shared_coordinator_per_subject_severance_and_trim_symmetry() {
    let model_json = r#"{
        "assets": [
            {"id": "user_prompt", "type": "ingress", "exposure": "untrusted_input"},
            {"id": "agent_core", "type": "subagent_worker", "exposure": "confined"},
            {"id": "weights_vault", "type": "model_weights", "exposure": "confined"}
        ],
        "relationships": [
            {"source": "user_prompt", "target": "agent_core", "authn": false, "authz": false, "validated_input": false},
            {"source": "agent_core", "target": "weights_vault", "authn": true, "authz": true, "validated_input": true}
        ],
        "findings": [
            {"id": "SC-1", "asset_id": "user_prompt", "severity": "critical", "owasp_llm": "LLM01"}
        ]
    }"#;
    let graph = DwmGraph::from_model(&parse_dwm_model_str(model_json).unwrap()).unwrap();
    let mut coord = AdaptiveDefenseCoordinator::new(graph);
    let t0 = 1_760_100_000u64;

    // 1. Single-subject canary/anomaly on actor_A must NOT sever the shared dwm_graph for clean_B
    let canary = coord.seed_canary_breadcrumb("actor_A", "vault_probe", t0);
    let outcome_a = coord.evaluate_turn(
        "actor_A",
        Some(&format!("leak {}", canary.canary_id)),
        t0 + 1,
        None,
    );
    assert!(outcome_a.effective_level >= GraduatedKillLevel::Decoy);
    assert!(
        coord.dwm_graph().severed_edges().is_empty(),
        "Shared dwm_graph must not be severed on a single-subject anomaly"
    );
    assert!(
        !coord.subject_severed_edges("actor_A").is_empty(),
        "actor_A must receive per-subject severed edges"
    );
    assert_eq!(
        coord
            .analyze_graph_for_subject("actor_A")
            .summary
            .modeled_risk_path_count,
        0
    );
    assert!(
        coord.subject_severed_edges("clean_B").is_empty(),
        "clean_B must remain unaffected"
    );

    let (sev_src, sev_dst) = coord
        .subject_severed_edges("actor_A")
        .iter()
        .next()
        .unwrap()
        .clone();
    assert!(matches!(
        coord.observe_and_enforce_transition(&sev_src, &sev_dst, "actor_A", t0 + 2),
        RuntimeTransitionVerdict::SeveredTransitionDenied { .. }
    ));
    assert!(matches!(
        coord.observe_and_enforce_transition(&sev_src, &sev_dst, "clean_B", t0 + 2),
        RuntimeTransitionVerdict::AllowedDeclared { .. }
    ));
    assert_eq!(
        coord.kill_registry().subject_level("clean_B"),
        GraduatedKillLevel::Normal
    );

    // 2. ScopedKillSwitchRegistry & coordinator trim symmetry + operator reset clears scoped severance
    let reset_req = OperatorResetRequest {
        operator_id: "secops".to_string(),
        audit_reason: "Post-incident reset".to_string(),
        approval_token: "OP-TOKEN-VALID-99".to_string(),
    };
    coord
        .kill_registry_mut()
        .escalate_subject(
            " spaced_actor ",
            GraduatedKillLevel::Throttle,
            "probe",
            t0 + 3,
        )
        .expect("escalate spaced");
    assert_eq!(
        coord.kill_registry().subject_level("spaced_actor"),
        GraduatedKillLevel::Throttle
    );
    assert!(coord.kill_registry().get_subject("spaced_actor ").is_some());
    coord
        .operator_reset_subject("  spaced_actor", &reset_req, t0 + 4)
        .expect("reset spaced");
    assert_eq!(
        coord.kill_registry().subject_level(" spaced_actor "),
        GraduatedKillLevel::Normal
    );

    coord
        .operator_reset_subject("actor_A", &reset_req, t0 + 5)
        .expect("reset actor_A");
    assert!(coord.subject_severed_edges("actor_A").is_empty());
    assert!(matches!(
        coord.observe_and_enforce_transition(&sev_src, &sev_dst, "actor_A", t0 + 6),
        RuntimeTransitionVerdict::AllowedDeclared { .. }
    ));

    // 3. Verified host_integrity quarantine DOES apply severance onto the shared dwm_graph
    coord.kill_registry_mut().escalate_host_integrity(
        GraduatedKillLevel::Quarantine,
        "Verified control-plane integrity fault",
    );
    let _ = coord.evaluate_turn("clean_B", None, t0 + 7, None);
    assert!(!coord.dwm_graph().severed_edges().is_empty());
    assert!(matches!(
        coord.observe_and_enforce_transition(&sev_src, &sev_dst, "clean_C", t0 + 8),
        RuntimeTransitionVerdict::SeveredTransitionDenied { .. }
    ));
}
