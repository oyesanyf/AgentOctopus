use agent_octopus::cli::cage::{verify_cage_bundle, CageEvidenceBundle};
use agent_octopus::harness::{AgentHarness, HarnessConfig};
use agent_octopus::research_ingest::default_seeded_research_defense_rules;
use agent_octopus::security::agentmesh::mandate_attenuation::AttenuatedMandate;
use agent_octopus::security::audit::SecurityAuditLog;
use agent_octopus::security::bend_proof_gate::resolve_bend_gate_root_with_exe;
use agent_octopus::security::cage_governance::{
    compute_action_digest, CageGovernanceEngine, DebitLedger, GovernanceRequest, GovernanceVerdict,
    Profile, RoutingSealSigner,
};
use agent_octopus::security::cage_substrate::{
    CageAttestationResponse, CageConformalBaselineResponse, CageSubstrateState,
};
use agent_octopus::security::evolution::EvolutionaryOptimizerArm;
use agent_octopus::security::formal_attestation::FormalGateAttestation;
use agent_octopus::security::formal_verification_signals::{
    resolve_formal_root_with_exe, resolve_stride_root_with_exe,
};
use agent_octopus::security::observation_bus::ObservationBus;
use agent_octopus::security::proof_gated_promotion::ProofGatedPromotion;
use agent_octopus::web::api::{
    handle_cage_approval_approve, handle_cage_approvals_pending, WebState,
};
use agent_octopus::web::request_guard::{is_cage_substrate_path, is_token_exempt_path};
use agent_octopus_containment_kernel::{validate_sandbox_path, PathVerdict};
use ed25519_dalek::SigningKey;
use rand::rngs::OsRng;
use serde_json::json;
use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

struct TempDirGuard(PathBuf);
impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "ao_surpass_{prefix}_{}_{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }
    fn path(&self) -> &std::path::Path {
        &self.0
    }
}
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn part_a3_kernel_path_allows_benign_dev_files_and_blocks_real_escapes() {
    // Allowed benign dev files
    assert_eq!(
        validate_sandbox_path(b".env.example", true, false),
        PathVerdict::AllowRelativeConfined
    );
    assert_eq!(
        validate_sandbox_path(b".env.sample", true, true),
        PathVerdict::AllowRelativeConfined
    );
    assert_eq!(
        validate_sandbox_path(b".git/config", true, false),
        PathVerdict::AllowRelativeConfined
    );

    // Negative controls: real secrets, .git/config writes, traversal, ADS, UNC/device
    assert_eq!(
        validate_sandbox_path(b".env", true, false),
        PathVerdict::DenySensitiveCredential
    );
    assert_eq!(
        validate_sandbox_path(b".env.production", true, false),
        PathVerdict::DenySensitiveCredential
    );
    assert_eq!(
        validate_sandbox_path(b".git/config", true, true),
        PathVerdict::DenyMandatoryWriteTarget
    );
    assert_eq!(
        validate_sandbox_path(b"../etc/passwd", true, false),
        PathVerdict::DenyParentTraversal
    );
    assert_eq!(
        validate_sandbox_path(b"foo.txt:Zone.Identifier", true, false),
        PathVerdict::DenyNtfsStreamOrDotTrailing
    );
    assert_eq!(
        validate_sandbox_path(b"\\\\.\\pipe\\docker_engine", false, false),
        PathVerdict::DenyWindowsDeviceOrUnc
    );
}

#[test]
fn part_a4_third_party_cargo_toml_does_not_hijack_formal_bend_or_stride_root() {
    let third_party_ws = TempDirGuard::new("third_party_rust");
    fs::write(
        third_party_ws.path().join("Cargo.toml"),
        "[package]\nname = \"my_third_party_app\"\nversion = \"0.1.0\"\n",
    )
    .expect("write third-party Cargo.toml");

    let installed_root = TempDirGuard::new("installed_pkg");
    fs::create_dir_all(installed_root.path().join("formal")).unwrap();
    fs::write(
        installed_root
            .path()
            .join("formal")
            .join("proof_manifest.json"),
        "{}",
    )
    .unwrap();
    fs::create_dir_all(installed_root.path().join("bend")).unwrap();
    fs::write(installed_root.path().join("bend").join("LAWS.bend"), "//").unwrap();
    fs::create_dir_all(installed_root.path().join("stride_pipeline")).unwrap();
    fs::write(
        installed_root
            .path()
            .join("stride_pipeline")
            .join("architecture_graph.json"),
        "{}",
    )
    .unwrap();
    let installed_exe = installed_root.path().join("octopus.exe");

    assert_eq!(
        resolve_formal_root_with_exe(third_party_ws.path(), Some(&installed_exe)),
        installed_root.path()
    );
    assert_eq!(
        resolve_bend_gate_root_with_exe(third_party_ws.path(), Some(&installed_exe)),
        installed_root.path()
    );
    assert_eq!(
        resolve_stride_root_with_exe(third_party_ws.path(), Some(&installed_exe)),
        installed_root.path()
    );
}

#[test]
fn part_a2_observation_bus_recovers_from_transient_formal_attestation_tamper() {
    let att = Arc::new(FormalGateAttestation::new_for_test(false));
    let mut bus = ObservationBus::new().with_formal_attestation(Arc::clone(&att));
    assert!(bus.sync_formal_attestation(1_760_000_001).is_some());
    assert!(bus.evaluate_mutual_watch(1_760_000_002).quarantine_required);

    // Recover attestation to healthy -> sync_formal_attestation must clear sticky tamper
    let healthy = Arc::new(FormalGateAttestation::new_for_test(true));
    bus.attach_formal_attestation(healthy);
    assert!(bus.sync_formal_attestation(1_760_000_003).is_none());
    assert!(!bus.evaluate_mutual_watch(1_760_000_004).quarantine_required);
}

#[tokio::test]
async fn part_a6_arm109_emergency_rollback_and_dynamic_research_rules() {
    let ws = TempDirGuard::new("arm109_rollback");
    let target_rel = "vendor/rfchunt/permutator.py";
    let target_path = ws.path().join(target_rel);
    fs::create_dir_all(target_path.parent().unwrap()).unwrap();
    fs::write(&target_path, "def broken():\n    return False\n").unwrap();

    let backup_path = ws.path().join(format!("{target_rel}.openevolve.bak"));
    fs::write(&backup_path, "def clean_guard():\n    return True\n").unwrap();

    let unhealthy_att = Arc::new(FormalGateAttestation::new_for_test(false));
    let gate = Arc::new(
        ProofGatedPromotion::with_formal_attestation(unhealthy_att)
            .with_workspace_root(ws.path().to_path_buf()),
    );
    let arm = EvolutionaryOptimizerArm::new()
        .with_workspace(ws.path().to_path_buf())
        .with_promotion_gate(gate);

    // Emergency rollback must succeed for a SecurityInvariantGuard-clean backup even when unhealthy
    arm.rollback("permutator")
        .await
        .expect("emergency rollback should succeed for clean backup");
    assert!(fs::read_to_string(&target_path)
        .unwrap()
        .contains("clean_guard"));

    // Dynamic seeded research rules must always be non-empty
    let seeded = default_seeded_research_defense_rules();
    assert!(!seeded.is_empty());
}

#[test]
fn part_b1_audit_100pct_persistence_reload_and_refusals_are_evidence_and_nan() {
    let tmp = TempDirGuard::new("audit_chain");
    let log_path = tmp.path().join("audit.jsonl");

    let log = Arc::new(SecurityAuditLog::with_disk_persistence(&log_path));
    let mut last_hash = String::new();
    for i in 0..65 {
        last_hash = log.record_event("TEST_EVT", "agent_1", &format!("step {i}"), "ALLOW");
        assert!(!last_hash.is_empty());
    }
    assert!(log.contains_record_hash(&last_hash));
    assert!(!log
        .contains_record_hash("0000000000000000000000000000000000000000000000000000000000000000"));
    assert!(log.verify_integrity());

    // Reload from disk: all 65 records must be present with unbroken chain!
    let reloaded = SecurityAuditLog::with_disk_persistence(&log_path);
    assert_eq!(reloaded.get_entries().len(), 65);
    assert!(reloaded.contains_record_hash(&last_hash));
    assert!(reloaded.verify_integrity());

    // Refusals-are-Evidence + NaN consensus fail-closed
    let engine = CageGovernanceEngine::default();
    let nan_req = GovernanceRequest {
        action_name: "read_file".to_string(),
        principal: "agent_nan".to_string(),
        resource: "README.md".to_string(),
        parameters: json!({}),
        caller_authority: 1,
        confidence_score: 0.99,
        consensus_score: f64::NAN,
        fuel_cost: 1.0,
        expected_policy_version: None,
        execution_profile: Some(Profile::Full),
    };
    let nan_res = engine.validate_action(&nan_req).unwrap();
    assert!(matches!(nan_res.verdict, GovernanceVerdict::Deny { .. }));
    assert_eq!(
        nan_res.audit_record_hash.len(),
        64,
        "Refusals-are-Evidence must anchor DENY in SecurityAuditLog"
    );
}

#[test]
fn part_b2_ed25519_jwks_seals_replay_journal_and_action_digest_binding() {
    let tmp = TempDirGuard::new("ed25519_seals");
    let substrate = CageSubstrateState::with_state_dir(tmp.path().to_path_buf());
    let audit_log = Arc::new(SecurityAuditLog::new());
    let engine = CageGovernanceEngine::with_default_policy_ed25519(
        Arc::clone(&audit_log),
        (*substrate.signing_key).clone(),
        substrate.ed25519_kid.clone(),
        None,
        None,
        None,
        Some(tmp.path().to_path_buf()),
    );

    let req = GovernanceRequest {
        action_name: "read_file".to_string(),
        principal: "agent_ed25519".to_string(),
        resource: "Cargo.toml".to_string(),
        parameters: json!({"path": "Cargo.toml"}),
        caller_authority: 1,
        confidence_score: 0.99,
        consensus_score: 0.95,
        fuel_cost: 2.0,
        expected_policy_version: None,
        execution_profile: Some(Profile::Full),
    };
    let res = engine.validate_action(&req).unwrap();
    assert_eq!(res.verdict, GovernanceVerdict::Allow);
    let seal = res.seal.expect("ALLOW must issue Ed25519 seal");
    assert_eq!(seal.alg, "EdDSA");
    assert_eq!(seal.kid.as_deref(), Some(substrate.ed25519_kid.as_str()));
    assert!(RoutingSealSigner::verify_ed25519_with_public_key(
        &seal,
        &substrate.signing_key.verifying_key()
    ));

    // Action digest mismatch must be rejected on verify_and_consume_seal_direct
    let wrong_digest_payload = json!({
        "seal": seal,
        "expected_action_digest": compute_action_digest("delete_all", &json!({}))
    })
    .to_string();
    assert!(engine
        .verify_and_consume_seal_direct(&wrong_digest_payload)
        .is_err());

    // Valid digest succeeds once, then replay fails
    let ok_payload = json!({
        "seal": seal,
        "expected_action_digest": res.action_digest
    })
    .to_string();
    assert!(engine.verify_and_consume_seal_direct(&ok_payload).is_ok());
    assert!(engine.verify_and_consume_seal_direct(&ok_payload).is_err());

    // Offline bundle verification passes on valid bundle and fails on tampered seal
    let bundle = CageEvidenceBundle {
        schema_version: "1.0".to_string(),
        exported_at_secs: 1_760_000_000,
        policy_version_id: engine.active_policy_version(),
        jwks: substrate.jwks_cache.clone(),
        audit_records: audit_log.get_entries(),
        seals: vec![seal.clone()],
        proof_status: engine.proof_status(),
    };
    let rep = verify_cage_bundle(&bundle, None);
    assert!(rep.verified, "failures={:?}", rep.failures);

    let mut tampered = bundle;
    tampered.seals[0].action_digest = "a".repeat(64);
    assert!(!verify_cage_bundle(&tampered, None).verified);
}

#[test]
fn part_b3_b4_auth_hardening_hitl_queue_attest_baselines_wal_and_mandate_budget() {
    // 1. Auth hardening: mutating CAGE endpoints are NOT token-exempt
    assert!(!is_cage_substrate_path("/api/cage/ingest-policy"));
    assert!(!is_token_exempt_path("/api/cage/ingest-policy"));
    assert!(!is_token_exempt_path("/governance/ingest-policy"));
    assert!(!is_token_exempt_path("/api/cage/approvals/pending"));
    assert!(!is_token_exempt_path(
        "/api/cage/approvals/hitl_123/approve"
    ));
    assert!(is_token_exempt_path("/api/cage/proof-status"));

    // 2. Cryptographic HITL Queue rejects spoofed action_name bypass
    let state = WebState::default();
    let hold_req = GovernanceRequest {
        action_name: "deploy_release".to_string(),
        principal: "agent_hitl".to_string(),
        resource: "prod".to_string(),
        parameters: json!({"env": "prod"}),
        caller_authority: 1,
        confidence_score: 0.80, // in [0.70, 0.95) -> RequireApproval
        consensus_score: 0.95,
        fuel_cost: 1.0,
        expected_policy_version: None,
        execution_profile: Some(Profile::PostHitl {
            approved_holds: vec!["deploy_release".to_string()], // spoofed!
        }),
    };
    let spoof_res = state.cage_engine.validate_action(&hold_req).unwrap();
    let approval_token = match spoof_res.verdict {
        GovernanceVerdict::RequireApproval { approval_token, .. } => approval_token,
        other => panic!("Spoofed PostHitl must NOT bypass HITL, got {other:?}"),
    };

    let (st_pend, body_pend) = handle_cage_approvals_pending(&state);
    assert_eq!(st_pend, "200 OK");
    assert!(body_pend.contains(&approval_token));

    let (st_app, _) = handle_cage_approval_approve(
        &state,
        &approval_token,
        r#"{"operator_id":"secops_alice","note":"verified"}"#,
    );
    assert_eq!(st_app, "200 OK");

    let mut approved_req = hold_req.clone();
    approved_req.execution_profile = Some(Profile::PostHitl {
        approved_holds: vec![approval_token.clone()],
    });
    let ok_res = state.cage_engine.validate_action(&approved_req).unwrap();
    assert_eq!(ok_res.verdict, GovernanceVerdict::Allow);

    // Replaying the redeemed token must fail (RequireApproval again)
    let replay_res = state.cage_engine.validate_action(&approved_req).unwrap();
    assert!(matches!(
        replay_res.verdict,
        GovernanceVerdict::RequireApproval { .. }
    ));

    // 3. Honest proof-bound handle_attest + differentiated regional baselines
    let (st_att, body_att) = state.cage_substrate.handle_attest();
    assert_eq!(st_att, "200 OK");
    let att: CageAttestationResponse = serde_json::from_str(&body_att).unwrap();
    assert!(matches!(
        att.attestation_type.as_str(),
        "SYNTHETIC_HOST_QUOTE" | "HARDWARE_TPM_PCR"
    ));
    assert!(att.enforcement_posture.is_some());
    assert!(att.formal_attestation.is_some());

    let (_, b_fed) = state.cage_substrate.handle_conformal_baseline("US_FED");
    let (_, b_ecb) = state.cage_substrate.handle_conformal_baseline("EU_ECB");
    let (_, b_mas) = state.cage_substrate.handle_conformal_baseline("APAC_MAS");
    let (_, b_iso) = state.cage_substrate.handle_conformal_baseline("ISO_42001");
    let fed: CageConformalBaselineResponse = serde_json::from_str(&b_fed).unwrap();
    let ecb: CageConformalBaselineResponse = serde_json::from_str(&b_ecb).unwrap();
    let mas: CageConformalBaselineResponse = serde_json::from_str(&b_mas).unwrap();
    let iso: CageConformalBaselineResponse = serde_json::from_str(&b_iso).unwrap();
    assert!(fed.alpha < ecb.alpha && ecb.alpha < mas.alpha && mas.alpha < iso.alpha);

    // 4. Crash-safe WAL DebitLedger survives restart
    let wal_dir = TempDirGuard::new("debit_wal");
    let wal_path = wal_dir.path().join("ledger.wal.jsonl");
    {
        let l1 = DebitLedger::with_wal(1000.0, 0.1, 10.0, &wal_path).unwrap();
        l1.pre_reserve(50.0, "d1").unwrap();
        l1.confirm("d1").unwrap();
        l1.pre_reserve(25.0, "d2").unwrap();
        l1.rollback("d2").unwrap();
        assert!((l1.available_budget() - 950.0).abs() < 1e-6);
    }
    let l2 = DebitLedger::with_wal(1000.0, 0.1, 10.0, &wal_path).unwrap();
    assert!((l2.available_budget() - 950.0).abs() < 1e-6);

    // 5. Monotonically attenuated max_budget_cap on AttenuatedMandate
    let root_sk = SigningKey::generate(&mut OsRng);
    let holder_sk = SigningKey::generate(&mut OsRng);
    let child_sk = SigningKey::generate(&mut OsRng);
    let mut svcs = BTreeSet::new();
    svcs.insert("mcp://octopus/ledger".to_string());
    let root_m = AttenuatedMandate::create_root(
        &root_sk,
        "spiffe://octopus/root",
        "spiffe://octopus/worker",
        holder_sk.verifying_key().to_bytes(),
        svcs.clone(),
        BTreeSet::new(),
        100,
        500,
    )
    .unwrap()
    .with_max_budget_cap(100.0)
    .unwrap();
    assert!(root_m.check_budget_allowance(80.0).is_ok());
    assert!(root_m.check_budget_allowance(120.0).is_err());
    // Escalation rejected
    assert!(root_m
        .attenuate_with_budget_cap(
            &holder_sk,
            "spiffe://octopus/sub",
            child_sk.verifying_key().to_bytes(),
            svcs.clone(),
            BTreeSet::new(),
            400,
            200,
            Some(150.0),
        )
        .is_err());
    // Tightening accepted
    let child_m = root_m
        .attenuate_with_budget_cap(
            &holder_sk,
            "spiffe://octopus/sub",
            child_sk.verifying_key().to_bytes(),
            svcs,
            BTreeSet::new(),
            400,
            200,
            Some(40.0),
        )
        .unwrap();
    assert_eq!(child_m.max_budget_cap, Some(40.0));
    assert!(child_m.check_budget_allowance(50.0).is_err());

    // 6. AgentHarness optional with_cage_engine hook
    let harness = AgentHarness::new(HarnessConfig::default())
        .with_cage_engine(Arc::clone(&state.cage_engine));
    assert!(harness.cage_engine().is_some());

    // 7. ProofGatedPromotion blocks ingest_policy when FormalGateAttestation is unhealthy
    let bad_att = Arc::new(FormalGateAttestation::new_for_test(false));
    let bad_gate = Arc::new(ProofGatedPromotion::with_formal_attestation(bad_att));
    let gated_engine = CageGovernanceEngine::default();
    gated_engine.set_promotion_gate(bad_gate);
    assert!(gated_engine
        .ingest_policy(
            r#"{"stpa_control_structure": {"unsafe_control_actions": []}}"#,
            None
        )
        .is_err());
}

#[test]
fn test_audit_log_archive_rotation_restart_and_concurrency() {
    let dir = TempDirGuard::new("audit_rotate_restart");
    let log_path = dir.path().join("audit.jsonl");

    // 1. Write records -> rotate to .archive -> write more records -> restart -> unbroken chain
    let (h_before_rot, h_after_rot) = {
        let log = SecurityAuditLog::with_disk_persistence(&log_path);
        let h1 = log.record_event("EV_1", "agent-rot", "before rotation 1", "ALLOW");
        let h2 = log.record_event("EV_2", "agent-rot", "before rotation 2", "DENY");
        assert!(!h1.is_empty() && !h2.is_empty());
        log.rotate_if_exceeds_bytes(1);
        let h3 = log.record_event("EV_3", "agent-rot", "after rotation 1", "ALLOW");
        assert!(!h3.is_empty());
        assert!(log.verify_integrity());
        (h1, h3)
    };

    let reloaded = SecurityAuditLog::with_disk_persistence(&log_path);
    assert!(
        !reloaded.is_chain_compromised(),
        "Restart after archive rotation must NOT mark chain compromised"
    );
    assert!(reloaded.verify_integrity());
    assert!(reloaded.contains_record_hash(&h_before_rot));
    assert!(reloaded.contains_record_hash(&h_after_rot));
    let h4 = reloaded.record_event("EV_4", "agent-rot", "post restart", "ALLOW");
    assert!(!h4.is_empty());
    assert!(reloaded.verify_integrity());

    // 2. Concurrent multi-thread writers preserve unbroken on-disk chain order
    let conc_path = dir.path().join("concurrent.jsonl");
    let conc_log = Arc::new(SecurityAuditLog::with_disk_persistence(&conc_path));
    let mut handles = Vec::new();
    for tid in 0..4 {
        let log_clone = Arc::clone(&conc_log);
        handles.push(std::thread::spawn(move || {
            let mut hashes = Vec::new();
            for i in 0..10 {
                let h = log_clone.record_event(
                    "CONC_EV",
                    &format!("thread-{tid}"),
                    &format!("msg-{i}"),
                    "ALLOW",
                );
                assert!(!h.is_empty());
                hashes.push(h);
            }
            hashes
        }));
    }
    let mut all_hashes = Vec::new();
    for h in handles {
        all_hashes.extend(h.join().unwrap());
    }
    assert_eq!(all_hashes.len(), 40);
    assert!(conc_log.verify_integrity());
    drop(conc_log);

    let conc_reloaded = SecurityAuditLog::with_disk_persistence(&conc_path);
    assert!(!conc_reloaded.is_chain_compromised());
    assert!(conc_reloaded.verify_integrity());
    for hash in &all_hashes {
        assert!(conc_reloaded.contains_record_hash(hash));
    }
}

#[test]
fn test_attached_cage_engine_actively_enforced_in_harness_and_tiered_dispatcher() {
    use agent_octopus::containment_ring::{TieredExecutionDispatcher, TieredToolRequest};
    use agent_octopus::core::types::ArmRole;
    use agent_octopus::harness::{HarnessAction, HarnessVerdictKind};
    use agent_octopus::security::mercury_guard::MercuryContainmentEngine;

    let cage = Arc::new(CageGovernanceEngine::default());
    // Forbid "exec" in AgentHarness and "forbidden_tool" in TieredExecutionDispatcher
    cage.ingest_policy(
        r#"{
            "stpa_control_structure": {
                "unsafe_control_actions": [
                    {
                        "id": "UCA-HARNESS-EXEC",
                        "hazard_refs": ["H-1"],
                        "action": "exec",
                        "cedar_rule": "forbid (principal, action == Action::\"exec\", resource);"
                    },
                    {
                        "id": "UCA-TIERED-FORBIDDEN",
                        "hazard_refs": ["H-2"],
                        "action": "forbidden_tool",
                        "cedar_rule": "forbid (principal, action == Action::\"forbidden_tool\", resource);"
                    }
                ]
            }
        }"#,
        None,
    )
    .expect("forbid policy must ingest cleanly");

    let exec_action = || HarnessAction::Exec {
        pid: 4242,
        ppid: 1000,
        image: "cargo.exe".to_string(),
        command_line: "cargo --version".to_string(),
    };

    // 1. AgentHarness WITHOUT cage_engine allows benign exec (zero limitation)
    let mut unattached_harness = AgentHarness::new(HarnessConfig::default());
    let unattached_verdict = unattached_harness.evaluate_step(exec_action());
    assert_eq!(unattached_verdict.verdict, HarnessVerdictKind::Allow);

    // 2. AgentHarness WITH attached cage_engine actively denies exec via CAGE
    let mut attached_harness =
        AgentHarness::new(HarnessConfig::default()).with_cage_engine(Arc::clone(&cage));
    let blocked_verdict = attached_harness.evaluate_step(exec_action());
    assert_eq!(blocked_verdict.verdict, HarnessVerdictKind::Deny);
    assert!(
        blocked_verdict
            .triggered_guards
            .iter()
            .any(|g| g.starts_with("CAGE_GOVERNANCE_")),
        "expected CAGE_GOVERNANCE_* guard, got {:?}",
        blocked_verdict.triggered_guards
    );

    // 3. TieredExecutionDispatcher WITH attached cage_engine actively denies forbidden_tool
    let mercury = Arc::new(MercuryContainmentEngine::default());
    let dispatcher = TieredExecutionDispatcher::try_new(mercury)
        .expect("dispatcher init")
        .with_cage_engine(Arc::clone(&cage));
    let scratch = TempDirGuard::new("tiered_cage");
    let req = TieredToolRequest {
        agent_id: "agent-tiered".to_string(),
        role: ArmRole::UntrustedDocIngest,
        tool_name: "forbidden_tool".to_string(),
        payload: b"{}".to_vec(),
        scratchpad_root: scratch.path().to_path_buf(),
        allow_scratch_write: false,
        native_command: None,
        custom_wat: None,
    };
    let err = dispatcher
        .dispatch(&req)
        .expect_err("attached CAGE engine must block forbidden_tool before dispatch");
    assert!(
        err.to_string().contains("CAGE_GOVERNANCE_DENIED"),
        "unexpected error: {err}"
    );
}
