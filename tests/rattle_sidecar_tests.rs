use agent_octopus::security::rattle_sidecar::{
    combine_monotonic_verdict, RattlePolicyQuery, RattleSidecarClient, RattleSidecarConfig,
    RattleSidecarStatus,
};
use agent_octopus_containment_kernel::{
    ContainmentState, InboundSignal, OutboundAction, StepVerdict,
};
use std::path::PathBuf;

#[test]
fn test_rattle_monotonic_never_weakens_rust_deny_or_quarantine() {
    assert_eq!(
        combine_monotonic_verdict(StepVerdict::Quarantine, StepVerdict::Allow),
        StepVerdict::Quarantine
    );
    assert_eq!(
        combine_monotonic_verdict(StepVerdict::Quarantine, StepVerdict::Deny),
        StepVerdict::Quarantine
    );
    assert_eq!(
        combine_monotonic_verdict(StepVerdict::Deny, StepVerdict::Allow),
        StepVerdict::Deny
    );
    assert_eq!(
        combine_monotonic_verdict(StepVerdict::Allow, StepVerdict::Deny),
        StepVerdict::Deny
    );
    assert_eq!(
        combine_monotonic_verdict(StepVerdict::Allow, StepVerdict::Quarantine),
        StepVerdict::Quarantine
    );
    assert_eq!(
        combine_monotonic_verdict(StepVerdict::Allow, StepVerdict::Allow),
        StepVerdict::Allow
    );
}

#[test]
fn test_rattle_unconfigured_honest_standby_and_fail_closed_option() {
    let query = RattlePolicyQuery::from_kernel_inputs(
        ContainmentState::new_clean(100, true),
        InboundSignal::Clean,
        OutboundAction::WorkspaceRead,
        1,
    );

    let standby_client = RattleSidecarClient::new(RattleSidecarConfig::default());
    assert_eq!(
        standby_client.status(),
        RattleSidecarStatus::StandbyLinuxSidecarRequired
    );
    let (v_standby, out_standby) = standby_client.cross_check(StepVerdict::Allow, query);
    assert_eq!(v_standby, StepVerdict::Allow);
    assert_eq!(
        out_standby.status,
        RattleSidecarStatus::StandbyLinuxSidecarRequired
    );
    assert!(!out_standby.tightened_by_rattle);

    let strict_client = RattleSidecarClient::new(RattleSidecarConfig {
        binary_path: None,
        extra_args: Vec::new(),
        timeout_ms: 1_000,
        fail_closed_when_unavailable: true,
    });
    let (v_strict, out_strict) = strict_client.cross_check(StepVerdict::Allow, query);
    assert_eq!(v_strict, StepVerdict::Deny);
    assert!(out_strict.tightened_by_rattle);
}

#[test]
fn test_rattle_missing_binary_reports_tampered_or_unreachable() {
    let query = RattlePolicyQuery::from_kernel_inputs(
        ContainmentState::new_clean(100, true),
        InboundSignal::Clean,
        OutboundAction::WorkspaceRead,
        1,
    );
    let client = RattleSidecarClient::new(RattleSidecarConfig {
        binary_path: Some(PathBuf::from("nonexistent_rattle_sidecar_binary_xyz")),
        extra_args: Vec::new(),
        timeout_ms: 500,
        fail_closed_when_unavailable: true,
    });
    assert_eq!(client.status(), RattleSidecarStatus::TamperedOrUnreachable);
    let (v, out) = client.cross_check(StepVerdict::Allow, query);
    assert_eq!(v, StepVerdict::Deny);
    assert_eq!(out.status, RattleSidecarStatus::TamperedOrUnreachable);
}

#[test]
fn test_rattle_live_ipc_roundtrip_tightens_and_never_weakens() {
    // Use python3/python as a deterministic mock Rattle IPC executable to verify real
    // stdin/stdout JSON-line IPC, monotonic tightening, and fail-closed on invalid output.
    let python_exe = if cfg!(windows) {
        std::env::var_os("PATH")
            .and_then(|p| {
                std::env::split_paths(&p)
                    .map(|dir| dir.join("python.exe"))
                    .find(|cand| cand.is_file())
            })
            .expect("python.exe on PATH for IPC test")
    } else {
        PathBuf::from("/usr/bin/python3")
    };

    let query = RattlePolicyQuery::from_kernel_inputs(
        ContainmentState::new_clean(100, true),
        InboundSignal::Clean,
        OutboundAction::NetworkEgress,
        1,
    );

    // 1. Sidecar returns "deny" -> tightens Rust Allow to Deny
    let deny_client = RattleSidecarClient::new(RattleSidecarConfig {
        binary_path: Some(python_exe.clone()),
        extra_args: vec![
            "-c".to_string(),
            "import sys,json; _=json.loads(sys.stdin.readline()); print(json.dumps({'verdict':'deny','reason':'rattle_policy_deny'}))"
                .to_string(),
        ],
        timeout_ms: 3_000,
        fail_closed_when_unavailable: true,
    });
    let (v1, out1) = deny_client.cross_check(StepVerdict::Allow, query);
    assert_eq!(v1, StepVerdict::Deny);
    assert_eq!(out1.status, RattleSidecarStatus::VerifiedLinuxSidecar);
    assert!(out1.tightened_by_rattle);
    assert_eq!(out1.detail, "rattle_policy_deny");

    // 2. Sidecar returns "allow" while Rust returned Deny -> NEVER weakens Rust Deny
    let allow_client = RattleSidecarClient::new(RattleSidecarConfig {
        binary_path: Some(python_exe.clone()),
        extra_args: vec![
            "-c".to_string(),
            "import sys,json; _=json.loads(sys.stdin.readline()); print(json.dumps({'verdict':'allow'}))"
                .to_string(),
        ],
        timeout_ms: 3_000,
        fail_closed_when_unavailable: true,
    });
    let (v2, out2) = allow_client.cross_check(StepVerdict::Deny, query);
    assert_eq!(v2, StepVerdict::Deny);
    assert!(!out2.tightened_by_rattle);

    // 3. Sidecar returns malformed JSON with fail_closed_when_unavailable=true -> Deny
    let bad_client = RattleSidecarClient::new(RattleSidecarConfig {
        binary_path: Some(python_exe),
        extra_args: vec!["-c".to_string(), "print('not-json')".to_string()],
        timeout_ms: 3_000,
        fail_closed_when_unavailable: true,
    });
    let (v3, out3) = bad_client.cross_check(StepVerdict::Allow, query);
    assert_eq!(v3, StepVerdict::Deny);
    assert_eq!(out3.status, RattleSidecarStatus::TamperedOrUnreachable);
}

#[test]
fn test_agent_harness_with_rattle_sidecar_tighten_only() {
    use agent_octopus::harness::{AgentHarness, HarnessAction, HarnessConfig, HarnessVerdictKind};
    use std::sync::Arc;

    let mut cfg = HarnessConfig::default();
    cfg.require_formal_signals_gate = false;

    // Strict fail-closed Rattle sidecar with no binary configured tightens benign Allow -> Deny.
    let strict_rattle = Arc::new(RattleSidecarClient::new(RattleSidecarConfig {
        binary_path: None,
        extra_args: Vec::new(),
        timeout_ms: 500,
        fail_closed_when_unavailable: true,
    }));
    let mut harness = AgentHarness::new(cfg).with_rattle_sidecar(strict_rattle);
    assert!(harness.rattle_sidecar().is_some());

    let decision = harness.evaluate_step(HarnessAction::FileRead {
        path: "src/lib.rs".to_string(),
        content_sample: None,
        is_untrusted_child: false,
    });
    assert_eq!(decision.verdict, HarnessVerdictKind::Deny);
    assert!(
        decision
            .triggered_guards
            .iter()
            .any(|g| g == "RATTLE_SIDECAR_DENY"),
        "expected RATTLE_SIDECAR_DENY in {:?}",
        decision.triggered_guards
    );
}
