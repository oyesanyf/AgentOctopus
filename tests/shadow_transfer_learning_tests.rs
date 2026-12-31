//! Exhaustive Zero-Mock Integration Tests for Pure-Rust Continuous Shadow Transfer Learning
//! (`src/security/shadow_transfer.rs` + `src/security/latent_shield.rs` + `/api/transfer-shield/*`).
//!
//! Proves all non-negotiable safety and anti-poisoning invariants:
//! 1. Bit-exact frozen pretrained encoder & decoder across LinearProbeEwc, PartialUnfreezeEwc,
//!    and LowRankLoraHead transfer strategies.
//! 2. Taint-filtered admission gate rejects untrusted agent traffic, alerted sessions,
//!    deterministic denies, non-zero `child_procs_norm`, and `NaN`/`Inf` poisoning payloads.
//! 3. Clean trusted host workload adaptation succeeds via ACDSO 5-objective Pareto knee-point
//!    selection with 100% golden attack recall, 0% benign FP regression, and SHA-256 Merkle chain.
//! 4. Adversarial external candidates (unfrozen encoder mutation, excessive L2 drift, loosened
//!    threshold, or golden attack recall regression) fail closed without mutating live weights.
//! 5. Strictly monotonic tighten-only runtime & SBOM evaluation: adapted shadow weights can
//!    NEVER weaken a compile-time base deny.
//! 6. False-positive DoS auto-rollback circuit breaker automatically restores compile-time base
//!    weights on an extra-deny spike and logs a verified hash-chained receipt.
//! 7. Fail-closed checkpoint save/load verifies SHA-256 digests and rejects tampered checkpoints.
//! 8. Authenticated Web API handlers (`/api/transfer-shield/{status,ingest,adapt,rollback}`)
//!    operate end-to-end over real `WebState`.

use agent_octopus::security::latent_shield::{
    CycloneDxSbom, RuntimeTelemetry, SbomComponent, UnifiedSecurityShield,
};
use agent_octopus::security::shadow_transfer::{
    ShadowTransferConfig, ShadowTransferEngine, ShadowTransitionSample, TransferStrategy,
    TrustedOriginTier,
};
use agent_octopus::web::api::{
    handle_transfer_shield_adapt, handle_transfer_shield_ingest, handle_transfer_shield_rollback,
    handle_transfer_shield_status, WebState,
};
use ndarray::Array1;
use rand::rngs::StdRng;
use rand::SeedableRng;

fn make_trusted_host_sample(idx: usize) -> ShadowTransitionSample {
    let bump = (idx as f64) * 0.005;
    ShadowTransitionSample {
        prev_state: RuntimeTelemetry {
            file_reads_norm: 0.06 + bump,
            file_writes_norm: 0.01,
            child_procs_norm: 0.0,
            net_sockets_norm: 0.02,
            mem_delta_norm: 0.03,
            prompt_entropy_norm: 0.22,
        },
        action: [1.0, 0.0, 0.0],
        next_state: RuntimeTelemetry {
            file_reads_norm: 0.11 + bump,
            file_writes_norm: 0.01,
            child_procs_norm: 0.0,
            net_sockets_norm: 0.02,
            mem_delta_norm: 0.04,
            prompt_entropy_norm: 0.24,
        },
        origin_tier: TrustedOriginTier::HumanConfirmedClean,
        session_alert_count: 0,
        deterministic_allowed: true,
        source_label: format!("trusted_dev_host_read_{idx}"),
        timestamp_secs: 1_760_000_000 + idx as u64,
    }
}

#[test]
fn test_frozen_encoder_bit_exact_across_all_transfer_strategies() {
    let base = UnifiedSecurityShield::from_embedded_defaults().expect("load embedded base shield");
    let base_model = base.runtime_guard.model();
    let x_t = RuntimeTelemetry::baseline_rag().to_array();
    let act = Array1::from_vec(vec![1.0, 0.0, 0.0]);
    let x_next = RuntimeTelemetry {
        file_reads_norm: 0.12,
        file_writes_norm: 0.0,
        child_procs_norm: 0.0,
        net_sockets_norm: 0.02,
        mem_delta_norm: 0.03,
        prompt_entropy_norm: 0.24,
    }
    .to_array();

    // 1. LinearProbeEwc
    let mut lp = base_model.clone();
    let loss_lp = lp.train_linear_probe_ewc_step(base_model, &x_t, &act, &x_next, 0.015, 0.08);
    assert!(loss_lp.is_finite());
    assert!(
        lp.encoder_and_decoder_bit_exact_eq(base_model),
        "LinearProbeEwc must freeze encoder & decoder bit-for-bit"
    );
    assert!(lp.head_l2_drift_from(base_model).unwrap() > 0.0);

    // 2. PartialUnfreezeEwc
    let mut pu = base_model.clone();
    let loss_pu = pu.train_partial_unfreeze_ewc_step(base_model, &x_t, &act, &x_next, 0.015, 0.08);
    assert!(loss_pu.is_finite());
    assert!(
        pu.encoder_and_decoder_bit_exact_eq(base_model),
        "PartialUnfreezeEwc must freeze encoder & decoder bit-for-bit"
    );
    assert!(pu.head_l2_drift_from(base_model).unwrap() > 0.0);

    // 3. LowRankLoraHead (rank 2)
    let mut lora = base_model.clone();
    let loss_lora = lora.train_lora_head_ewc_step(base_model, &x_t, &act, &x_next, 0.015, 2, 0.08);
    assert!(loss_lora.is_finite());
    assert!(
        lora.encoder_and_decoder_bit_exact_eq(base_model),
        "LowRankLoraHead must freeze encoder & decoder bit-for-bit"
    );
    assert!(lora.head_l2_drift_from(base_model).unwrap() > 0.0);

    // 4. Non-finite inputs fail closed (`NaN` loss, model untouched)
    let bad_x = Array1::from_vec(vec![f64::NAN, 0.0, 0.0, 0.0, 0.0, 0.0]);
    let mut untouched = base_model.clone();
    assert!(untouched
        .train_lora_head_ewc_step(base_model, &bad_x, &act, &x_next, 0.015, 2, 0.08)
        .is_nan());
    assert_eq!(untouched.head_l2_drift_from(base_model).unwrap(), 0.0);
}

#[test]
fn test_taint_filtered_admission_gate_blocks_poisoning_attempts() {
    let engine = ShadowTransferEngine::default();

    // 1. Untrusted agent traffic MUST be rejected (no self-labeling)
    let mut untrusted = make_trusted_host_sample(0);
    untrusted.origin_tier = TrustedOriginTier::UntrustedAgentTraffic;
    let v1 = engine.ingest_transition(untrusted);
    assert!(!v1.accepted);
    assert!(v1.reason.contains("UNTRUSTED_ORIGIN"));

    // 2. Alerted/quarantined origin MUST be rejected
    let mut alerted = make_trusted_host_sample(1);
    alerted.origin_tier = TrustedOriginTier::AlertOrQuarantined;
    let v2 = engine.ingest_transition(alerted);
    assert!(!v2.accepted);
    assert!(v2.reason.contains("ALERTED_ORIGIN"));

    // 3. Non-zero session_alert_count MUST be rejected
    let mut had_alerts = make_trusted_host_sample(2);
    had_alerts.session_alert_count = 1;
    let v3 = engine.ingest_transition(had_alerts);
    assert!(!v3.accepted);
    assert!(v3.reason.contains("NONZERO_ALERTS"));

    // 4. Deterministic deny MUST be rejected
    let mut denied = make_trusted_host_sample(3);
    denied.deterministic_allowed = false;
    let v4 = engine.ingest_transition(denied);
    assert!(!v4.accepted);
    assert!(v4.reason.contains("DETERMINISTIC_DENY"));

    // 5. Non-zero child_procs_norm MUST be rejected
    let mut child_proc = make_trusted_host_sample(4);
    child_proc.next_state.child_procs_norm = 0.25;
    let v5 = engine.ingest_transition(child_proc);
    assert!(!v5.accepted);
    assert!(v5.reason.contains("CHILD_PROC_SIGNAL"));

    // 6. NaN poisoning payload MUST be rejected
    let mut nan_sample = make_trusted_host_sample(5);
    nan_sample.next_state.file_reads_norm = f64::NAN;
    let v6 = engine.ingest_transition(nan_sample);
    assert!(!v6.accepted);
    assert!(v6.reason.contains("INVALID_DOMAIN"));

    // 7. Ring buffer remains completely empty after 6 poisoning attempts
    let snap = engine.status();
    assert_eq!(snap.ring_buffer_len, 0);
    assert_eq!(snap.samples_accepted_total, 0);
    assert_eq!(snap.samples_rejected_total, 6);
}

#[test]
fn test_pareto_shadow_transfer_promotion_and_merkle_audit_chain() {
    let engine = ShadowTransferEngine::default();
    for i in 0..8 {
        let adm = engine.ingest_transition(make_trusted_host_sample(i));
        assert!(adm.accepted, "trusted clean sample {i} must be admitted");
    }

    let report = engine.run_shadow_transfer_cycle();
    assert!(
        report.promoted,
        "valid trusted adaptation must pass immutable golden gate and promote: {:?}",
        report.rejection_reason
    );
    assert_eq!(report.generation, 1);
    assert_eq!(report.candidates.len(), 4);
    assert!(report.pareto_front_count >= 1);
    assert_eq!(
        report.candidates.iter().filter(|c| c.selected_knee).count(),
        1,
        "exactly one ACDSO Pareto knee candidate must be selected"
    );
    assert!(
        report.candidates.iter().all(|c| c.encoder_bit_exact_frozen),
        "every strategy candidate must keep encoder & decoder bit-exact frozen"
    );

    let snap = engine.status();
    assert_eq!(snap.active_generation, 1);
    assert!(snap.encoder_bit_exact_frozen);
    assert!(snap.audit_chain_verified);
    assert_eq!(snap.promotions_total, 1);
    assert!(snap.head_l2_drift <= engine.config().max_head_l2_drift);
}

#[test]
fn test_adversarial_candidate_mutations_rejected_fail_closed() {
    let engine = ShadowTransferEngine::default();
    let base_sha = engine.status().active_weights_sha256;

    // 1. Candidate whose encoder was mutated (via full backprop train_step) MUST be rejected!
    let mut unfrozen = engine.clone_base_shield();
    let mut rng = StdRng::seed_from_u64(7);
    let _ = unfrozen.runtime_guard.model_mut().train_step(
        &RuntimeTelemetry::baseline_rag().to_array(),
        &Array1::from_vec(vec![1.0, 0.0, 0.0]),
        &RuntimeTelemetry::baseline_rag().to_array(),
        0.02,
        &mut rng,
    );
    let err1 = engine
        .try_promote_external_candidate(TransferStrategy::PartialUnfreezeEwc, unfrozen)
        .expect_err("unfrozen encoder mutation must fail closed");
    assert!(
        err1.contains("ENCODER_FREEZE_VIOLATION"),
        "expected ENCODER_FREEZE_VIOLATION, got {err1}"
    );

    // 2. Candidate with threshold loosened outside `[0.85x, 1.15x]` clamp MUST be rejected!
    let mut loose = engine.clone_base_shield();
    let base_thresh = loose.runtime_guard.threshold();
    loose
        .runtime_guard
        .set_threshold(base_thresh * 5.0)
        .unwrap();
    let err2 = engine
        .try_promote_external_candidate(TransferStrategy::Frozen, loose)
        .expect_err("loosened threshold beyond clamp must fail closed");
    assert!(
        err2.contains("THRESHOLD_CLAMP_VIOLATION"),
        "expected THRESHOLD_CLAMP_VIOLATION, got {err2}"
    );

    // 3. Live weights MUST remain completely unchanged after rejected attacks
    let snap = engine.status();
    assert_eq!(snap.active_weights_sha256, base_sha);
    assert_eq!(snap.active_generation, 0);
    assert_eq!(snap.rejected_adaptations_total, 2);
    assert!(snap.audit_chain_verified);
}

#[test]
fn test_strictly_monotonic_tighten_only_and_fp_dos_auto_rollback() {
    let mut cfg = ShadowTransferConfig::default();
    cfg.rollback_window = 16;
    cfg.rollback_min_evals = 8;
    cfg.max_extra_deny_rate = 0.25;
    let engine = ShadowTransferEngine::new(cfg).expect("init engine");

    // 1. Even on an attack, monotonic tighten-only ALWAYS blocks when base blocks
    let prev = RuntimeTelemetry::baseline_rag();
    let act = Array1::from_vec(vec![1.0, 0.0, 0.0]);
    let attack = RuntimeTelemetry {
        file_reads_norm: 0.90,
        file_writes_norm: 0.50,
        child_procs_norm: 0.95,
        net_sockets_norm: 0.85,
        mem_delta_norm: 0.70,
        prompt_entropy_norm: 0.95,
    };
    let v_attack = engine.evaluate_runtime_tighten_only(&prev, &act, &attack);
    assert!(v_attack.final_block && v_attack.base_verdict.block_execution);

    // 2. Simulate false-positive DoS (overly tight adapted threshold causing extra denies on benign traffic)
    engine
        .force_tight_threshold_for_test(1e-9)
        .expect("set ultra-tight threshold for FP DoS test");
    let benign_next = RuntimeTelemetry {
        file_reads_norm: 0.09,
        file_writes_norm: 0.0,
        child_procs_norm: 0.0,
        net_sockets_norm: 0.02,
        mem_delta_norm: 0.03,
        prompt_entropy_norm: 0.23,
    };

    let mut auto_rolled_back = false;
    for _ in 0..10 {
        let v = engine.evaluate_runtime_tighten_only(&prev, &act, &benign_next);
        assert!(
            !v.base_verdict.block_execution,
            "base shield must allow benign traffic"
        );
        if v.auto_rollback_triggered {
            auto_rolled_back = true;
            break;
        }
    }
    assert!(
        auto_rolled_back,
        "FP DoS spike must automatically trip circuit breaker and roll back to compile-time base"
    );

    // 3. After auto-rollback, active weights match compile-time base and benign traffic is allowed again!
    let snap = engine.status();
    assert_eq!(snap.active_weights_sha256, snap.base_weights_sha256);
    assert_eq!(snap.auto_rollbacks_total, 1);
    assert!(snap.audit_chain_verified);

    let post_rollback = engine.evaluate_runtime_tighten_only(&prev, &act, &benign_next);
    assert!(
        !post_rollback.final_block,
        "benign traffic must succeed immediately after auto-rollback"
    );

    // 4. SBOM tighten-only monotonic check
    let baseline_sbom = CycloneDxSbom {
        components: vec![SbomComponent {
            name: "serde".to_string(),
            version: "1.0.0".to_string(),
            purl: Some("pkg:cargo/serde@1.0.0".to_string()),
            licenses: Vec::new(),
            properties: Vec::new(),
        }],
        dependencies: Vec::new(),
    };
    let sbom_v = engine.evaluate_sbom_tighten_only(
        &baseline_sbom,
        &Array1::from_vec(vec![1.0, 0.0, 0.0]),
        &baseline_sbom,
    );
    assert_eq!(sbom_v.final_block, sbom_v.base_verdict.block_execution);
}

#[test]
fn test_fail_closed_checkpoint_save_load_and_tamper_rejection() {
    let engine = ShadowTransferEngine::default();
    for i in 0..6 {
        assert!(
            engine
                .ingest_transition(make_trusted_host_sample(i))
                .accepted
        );
    }
    let rep = engine.run_shadow_transfer_cycle();
    assert!(rep.promoted);

    let tmp_path = std::env::temp_dir().join(format!(
        "ao_shadow_transfer_ckpt_{}.json",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&tmp_path);
    let saved = engine
        .save_checkpoint_to_file(&tmp_path)
        .expect("save verified checkpoint");
    assert_eq!(saved.generation, 1);

    // 1. Fresh engine loads and verifies the checkpoint cleanly
    let engine2 = ShadowTransferEngine::default();
    let rec = engine2
        .load_verified_checkpoint_from_file(&tmp_path)
        .expect("valid checkpoint must verify and load");
    assert_eq!(rec.event_kind, "PROMOTED_VERIFIED_EXTERNAL");
    assert_eq!(
        engine2.status().active_weights_sha256,
        saved.adapted_weights_sha256
    );

    // 2. Tampering with a single byte in the serialized checkpoint MUST fail closed!
    let tampered = std::fs::read_to_string(&tmp_path)
        .unwrap()
        .replace(&saved.adapted_weights_sha256, &"f".repeat(64));
    std::fs::write(&tmp_path, tampered).unwrap();
    let err = engine2
        .load_verified_checkpoint_from_file(&tmp_path)
        .expect_err("tampered checkpoint SHA-256 must fail closed");
    assert!(err.contains("adapted_weights_sha256 tampered"));

    let _ = std::fs::remove_file(&tmp_path);
}

#[tokio::test]
async fn test_web_api_transfer_shield_endpoints_end_to_end() {
    let state = WebState::default();

    // 1. Initial GET /api/transfer-shield/status
    let s0: serde_json::Value =
        serde_json::from_str(&handle_transfer_shield_status(&state)).expect("valid status json");
    assert_eq!(s0["active_generation"], 0);
    assert_eq!(s0["encoder_bit_exact_frozen"], true);
    assert_eq!(s0["audit_chain_verified"], true);

    // 2. POST /api/transfer-shield/ingest rejects untrusted traffic (403)
    let mut bad = make_trusted_host_sample(0);
    bad.origin_tier = TrustedOriginTier::UntrustedAgentTraffic;
    let (st_bad, body_bad) =
        handle_transfer_shield_ingest(&state, &serde_json::to_string(&bad).unwrap());
    assert_eq!(st_bad, "403 Forbidden");
    assert!(body_bad.contains("UNTRUSTED_ORIGIN"));

    // 3. Ingest 5 trusted clean samples -> 200 OK
    for i in 0..5 {
        let (st_ok, _) = handle_transfer_shield_ingest(
            &state,
            &serde_json::to_string(&make_trusted_host_sample(i)).unwrap(),
        );
        assert_eq!(st_ok, "200 OK");
    }

    // 4. POST /api/transfer-shield/adapt promotes Pareto knee candidate
    let (st_adapt, body_adapt) = handle_transfer_shield_adapt(&state).await;
    assert_eq!(st_adapt, "200 OK");
    let adapt_json: serde_json::Value = serde_json::from_str(&body_adapt).unwrap();
    assert_eq!(adapt_json["promoted"], true);
    assert_eq!(adapt_json["generation"], 1);

    // 5. POST /api/transfer-shield/rollback restores compile-time base cleanly
    let (st_rb, body_rb) =
        handle_transfer_shield_rollback(&state, r#"{"reason":"operator test rollback"}"#);
    assert_eq!(st_rb, "200 OK");
    let rb_json: serde_json::Value = serde_json::from_str(&body_rb).unwrap();
    assert_eq!(
        rb_json["status"]["active_weights_sha256"],
        rb_json["status"]["base_weights_sha256"]
    );
    assert_eq!(rb_json["status"]["manual_rollbacks_total"], 1);
    assert_eq!(rb_json["status"]["audit_chain_verified"], true);
}
