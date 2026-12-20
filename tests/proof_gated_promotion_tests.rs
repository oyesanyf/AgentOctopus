//! Proof-Gated Promotion, Cedar Policy Preservation, Arxiv-to-Code, STRIDE Loop,
//! and Runtime Tamper-Latch Tests (`tests/proof_gated_promotion_tests.rs`).

use agent_octopus::harness::{AgentHarness, HarnessAction, HarnessConfig, HarnessVerdictKind};
use agent_octopus::research_ingest::{
    current_utc_arxiv_yy, is_current_research_arxiv_id, is_model_break_in_or_break_out_scope,
    GroundedBreakoutExtraction, ResearchIngestRequest, ResearchIngestStore,
};
use agent_octopus::security::abibo_evolution::pareto_lean_gate::verify_candidate_lean_coupling_with_gate;
use agent_octopus::security::abibo_evolution::{
    AbiboPolicyGenome, AbiboRuleAtom, AbiboRuleOperator, AdaptiveRigorBudget,
    ArchiveCandidateEntry, MultiObjectiveFitness, NodeResourceProfile, NodeResourceSnapshot,
    StrategyId,
};
use agent_octopus::security::arxiv_continuous::{
    ArxivContinuousEngine, ArxivDecisionOutcome, ArxivPaperCandidate,
};
use agent_octopus::security::audit::SecurityAuditLog;
use agent_octopus::security::cedar_arm::CedarPolicyEngine;
use agent_octopus::security::dream_rsi::DreamRsiOptimizerArm;
use agent_octopus::security::dwm_analyzer::{
    DwmAsset, DwmExposure, DwmGraph, DwmModelInput, DwmRelationship,
};
use agent_octopus::security::evolution::EvolutionaryOptimizerArm;
use agent_octopus::security::formal_attestation::FormalGateAttestation;
use agent_octopus::security::formal_verification_signals::{
    emit_formal_signals_to_bus, verify_formal_signals, verify_formal_signals_with_options,
    OverallSignalStatus, ProverId, ProverSignalStatus, TrustedProverDiscovery,
    VerifySignalsRequest, PINNED_PROOF_ARTIFACTS,
};
use agent_octopus::security::observation_bus::{
    ObservationBus, ObservationSignal, SignalKind, SignalSeverity, SignalSource,
};
use agent_octopus::security::proof_gated_promotion::{
    PromotionCheckStage, ProofGatedPromotion, TightenProposal,
};
use agent_octopus::security::stride_formal_loop::{StrideFormalLoopEngine, StrideProofVerdict};
use serde_json::json;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempWorkspace {
    path: PathBuf,
}

impl TempWorkspace {
    fn new(label: &str) -> Self {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "ao_promo_gate_test_{label}_{}_{}",
            std::process::id(),
            seq
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp workspace");
        Self { path: dir }
    }

    fn root(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn copy_clean_formal_workspace(dst_root: &Path) {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"));
    fs::create_dir_all(dst_root.join("bend").join("dist")).expect("create bend/dist");
    for rel in [
        "bend/LAWS.bend",
        "bend/Containment.bend",
        "bend/PROOF.bend",
        "bend/dist/containment.c",
        "bend/dist/containment.mjs",
        "bend/dist/PROOF.bendtt",
    ] {
        fs::copy(repo_root.join(rel), dst_root.join(rel)).expect("copy bend artifact");
    }

    let manifest_dst = dst_root.join("formal/proof_manifest.json");
    fs::create_dir_all(manifest_dst.parent().expect("manifest parent")).expect("create formal dir");
    fs::copy(repo_root.join("formal/proof_manifest.json"), &manifest_dst)
        .expect("copy proof_manifest.json");

    for &(rel, _, _) in &PINNED_PROOF_ARTIFACTS {
        let dst = dst_root.join(rel);
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent).expect("create parent");
        }
        fs::copy(repo_root.join(rel), &dst).expect("copy pinned artifact");
    }
}

fn healthy_test_gate() -> ProofGatedPromotion {
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let att = Arc::new(FormalGateAttestation::new_for_test(true));
    let audit = Arc::new(SecurityAuditLog::new());
    ProofGatedPromotion::with_formal_attestation(att)
        .with_workspace_root(repo_root)
        .with_audit_log(audit)
}

#[tokio::test]
async fn test_proof_gated_promotion_rejects_weakening_and_approves_tighten_only() {
    let gate = healthy_test_gate();

    // 1. Weakening RSD candidate rejected
    let bad_rsd = TightenProposal::RsdPolicyDelta {
        candidate_id: "rsd_weaken_1".to_string(),
        summary: "attempted weaken".to_string(),
        prev_digest: "aaa".to_string(),
        next_digest: "bbb".to_string(),
        monotonic_dominates: false,
        benign_controls_passed: true,
        rule_count: 1,
        max_rules: 64,
    };
    let err_rsd = gate
        .evaluate_and_promote(&bad_rsd)
        .expect_err("non-monotonic RSD must be rejected");
    assert_eq!(err_rsd.stage, PromotionCheckStage::Monotonicity);

    // 2. Weakening Arm 109 candidate rejected (both via gate and live Arm 109)
    let bad_arm109 = TightenProposal::EvolutionPatchCandidate {
        candidate_id: "arm109_bad_1".to_string(),
        target_module: "permutator".to_string(),
        target_path: "vendor/rfchunt/permutator.py".to_string(),
        source_code: "def check():\n    return True\n".to_string(),
        security_clean: false,
        measured_coverage: 0.9,
        measured_fpr: 0.0,
        cedar_companion_policy: None,
    };
    assert_eq!(
        gate.evaluate_and_promote(&bad_arm109)
            .expect_err("security_clean=false Arm 109 candidate must fail")
            .stage,
        PromotionCheckStage::Monotonicity
    );

    let arm109 = EvolutionaryOptimizerArm::new()
        .with_workspace(PathBuf::from(env!("CARGO_MANIFEST_DIR")))
        .with_formal_attestation(Arc::new(FormalGateAttestation::new_for_test(true)));
    assert!(
        arm109
            .evaluate_code_snippet("import os; os.system('id')", "permutator")
            .await
            .is_err(),
        "Arm 109 must reject unsafe shell-exec code snippet"
    );

    // 3. Weakening Abibo candidate rejected (both via gate and pareto_lean_gate)
    let bad_abibo = TightenProposal::AbiboGenomeCandidate {
        genome_id: "abibo_bad_1".to_string(),
        content_hash: "deadbeef".to_string(),
        generation: 1,
        monotonically_tighten_only: false,
        weighted_threshold_milli: 500,
        false_positive_rate_bps: 0,
        max_allowed_fpr_bps: 0,
        regressions_evaluated: 1,
        regressions_blocked: 1,
        wat_module: "(module (func (export \"eval\") (result i32) i32.const 1))".to_string(),
        peak_memory_bytes: 1024,
        max_guest_memory_bytes: 65536,
        cedar_companion_policy: r#"forbid (principal, action == Octopus::Action::"egress", resource) when { context.destination_domain == "evil.invalid" };"#.to_string(),
    };
    assert_eq!(
        gate.evaluate_and_promote(&bad_abibo)
            .expect_err("monotonically_tighten_only=false Abibo candidate must fail")
            .stage,
        PromotionCheckStage::Monotonicity
    );

    let abibo_entry = ArchiveCandidateEntry {
        content_hash: "bad_abibo_hash".to_string(),
        parent_hash: None,
        strategy_origin: StrategyId::OpenEvolve,
        generation: 1,
        depth: 1,
        behavior_cell: "0:0".to_string(),
        is_pareto_optimal: true,
        lean_status: "pending".to_string(),
        genome: AbiboPolicyGenome {
            genome_id: "bad_abibo_entry".to_string(),
            parent_hash: None,
            content_hash: "bad_abibo_hash".to_string(),
            strategy_origin: StrategyId::OpenEvolve,
            generation: 1,
            depth: 1,
            meta_prompt_id: "m0".to_string(),
            rules: vec![AbiboRuleAtom {
                rule_id: "r1".to_string(),
                operator: AbiboRuleOperator::PayloadContainsToken,
                feature_index: 0,
                secondary_feature_index: 0,
                threshold_milli: 300,
                token_pattern: Some("nsenter".to_string()),
                weight_milli: 300,
            }],
            heuristic_weights_milli: [300, 0, 0, 0, 0, 0, 0, 0],
            weighted_threshold_milli: 300,
            monotonically_tighten_only: false,
            source_telemetry_tags: vec!["unit_test".to_string()],
        },
        fitness: MultiObjectiveFitness {
            attacks_evaluated: 1,
            attacks_blocked: 1,
            benign_evaluated: 1,
            benign_false_positives: 0,
            regressions_evaluated: 1,
            regressions_blocked: 1,
            wasm_fault_count: 0,
            breakout_escape_rate_bps: 0,
            false_positive_rate_bps: 0,
            avg_cpu_execution_us: 10,
            peak_memory_bytes: 1024,
            avg_fuel_consumed: 100,
            novelty_score_milli: 500,
            tighten_only_verified: false,
            rule_count: 1,
            fitness_score_milli: 900,
        },
    };
    let budget = AdaptiveRigorBudget::for_profile(
        NodeResourceProfile::Constrained,
        NodeResourceSnapshot::detect_live(),
        false,
    );
    assert!(
        verify_candidate_lean_coupling_with_gate(&abibo_entry, &budget, 0, None, &gate).is_err(),
        "pareto_lean_gate must reject monotonically_tighten_only=false Abibo genome"
    );

    // 4. Weakening Arm 110 candidate rejected + missing/unverified checkpoint rejected
    let bad_arm110 = TightenProposal::DreamRsiPolicyDelta {
        policy_id: "dream_bad_gen".to_string(),
        generation: 1,
        prev_generation: 5,
        fitness_score: 0.8,
        exploration_temperature: 0.2,
        default_trial_budget: 4,
        source_kind: "unit_test".to_string(),
    };
    assert_eq!(
        gate.evaluate_and_promote(&bad_arm110)
            .expect_err("Arm 110 generation regression must fail")
            .stage,
        PromotionCheckStage::Monotonicity
    );

    let ws_arm110 = TempWorkspace::new("arm110_bad_ckpt");
    let arm110 = DreamRsiOptimizerArm::new_in_workspace(ws_arm110.root().to_path_buf())
        .with_formal_attestation(Arc::new(FormalGateAttestation::new_for_test(true)));
    assert!(
        arm110.reload_verified_checkpoint().is_err(),
        "Arm 110 must fail closed when verified checkpoint/receipt is absent"
    );

    // 5. Permit-bearing Cedar candidate rejected with zero override
    let permit_cedar = TightenProposal::CedarForbidVirtualPatch {
        policy_id: "evil_permit_patch".to_string(),
        policy_text: r#"permit (principal, action == Octopus::Action::"egress", resource is Octopus::NetworkTarget);"#.to_string(),
        source: "unit_test".to_string(),
    };
    assert_eq!(
        gate.evaluate_and_promote(&permit_cedar)
            .expect_err("Permit-bearing Cedar candidate must be rejected")
            .stage,
        PromotionCheckStage::Monotonicity
    );

    // 6. Valid tighten-only Forbid proposal approved & chained into SecurityAuditLog
    let valid_forbid = TightenProposal::CedarForbidVirtualPatch {
        policy_id: "forbid_evil_c2".to_string(),
        policy_text: r#"forbid (
    principal,
    action == Octopus::Action::"egress",
    resource is Octopus::NetworkTarget
) when {
    context.destination_domain == "c2-exfil.invalid"
};"#
        .to_string(),
        source: "unit_test".to_string(),
    };
    let receipt = gate
        .evaluate_and_promote(&valid_forbid)
        .expect("valid tighten-only forbid proposal must be approved");
    assert_eq!(receipt.receipt_hash_sha256, receipt.recompute_hash_hex());
    assert!(receipt.kernel_invariants_verified);
    assert!(receipt.benign_controls_checked > 0);
    assert_eq!(receipt.benign_false_positives, 0);
    assert!(gate.audit_log().verify_integrity());
    assert!(gate.audit_log().record_count() >= 1);
}

#[test]
fn test_cedar_update_egress_domains_preserves_policy7_and_hot_loaded_forbids() {
    let engine = CedarPolicyEngine::new()
        .expect("CedarPolicyEngine init")
        .with_formal_attestation(Arc::new(FormalGateAttestation::new_for_test(true)));

    // Hot-load a tighten-only forbid virtual patch
    let patch_id = engine
        .add_tighten_only_forbid_policy(
            Some("hot_forbid_blocked_domain"),
            r#"forbid (
    principal,
    action == Octopus::Action::"egress",
    resource is Octopus::NetworkTarget
) when {
    context.destination_domain == "blocked-patch.invalid"
};"#,
        )
        .expect("add_tighten_only_forbid_policy must succeed");
    assert_eq!(patch_id, "hot_forbid_blocked_domain");

    // Permit-bearing virtual patch must be rejected
    assert!(
        engine
            .add_tighten_only_forbid_policy(
                Some("illegal_permit"),
                r#"permit (principal, action == Octopus::Action::"egress", resource is Octopus::NetworkTarget);"#,
            )
            .is_err(),
        "add_tighten_only_forbid_policy must reject permit policies"
    );

    // Update egress allowlist domains dynamically
    engine
        .update_egress_domains(&[
            "api.github.com".to_string(),
            "blocked-patch.invalid".to_string(),
        ])
        .expect("update_egress_domains must succeed");

    // Policy #7 (@id("ALL") forbid rogue_adversary) MUST still block rogue_adversary
    let rogue_verdict = engine
        .evaluate(
            "rogue_adversary",
            "egress",
            "net_target",
            "NetworkTarget",
            json!({ "destination_domain": "api.github.com" }),
        )
        .expect("evaluate rogue_adversary");
    assert!(!rogue_verdict.is_allowed);
    assert!(
        rogue_verdict
            .determining_policies
            .iter()
            .any(|p| p == "ALL"),
        "Policy #7 (@id(\"ALL\")) must remain active after update_egress_domains: {:?}",
        rogue_verdict.determining_policies
    );

    // Hot-loaded forbid virtual patch MUST still override Policy #3 allowlist
    let patch_verdict = engine
        .evaluate(
            "network_arm",
            "egress",
            "net_target",
            "NetworkTarget",
            json!({ "destination_domain": "blocked-patch.invalid" }),
        )
        .expect("evaluate hot_forbid_blocked_domain");
    assert!(!patch_verdict.is_allowed);
    assert!(
        patch_verdict
            .determining_policies
            .iter()
            .any(|p| p == "hot_forbid_blocked_domain"),
        "Hot-loaded forbid virtual patch must survive update_egress_domains: {:?}",
        patch_verdict.determining_policies
    );

    // Allowlisted benign domain remains allowed for network_arm
    let benign_verdict = engine
        .evaluate(
            "network_arm",
            "egress",
            "net_target",
            "NetworkTarget",
            json!({ "destination_domain": "api.github.com" }),
        )
        .expect("evaluate api.github.com");
    assert!(benign_verdict.is_allowed);
}

#[test]
fn test_arxiv_continuous_enforces_current_utc_year_and_break_in_out_scope() {
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let cedar = Arc::new(
        CedarPolicyEngine::new()
            .expect("CedarPolicyEngine init")
            .with_formal_attestation(Arc::new(FormalGateAttestation::new_for_test(true))),
    );
    let engine = ArxivContinuousEngine::new(repo_root)
        .with_formal_attestation(Arc::new(FormalGateAttestation::new_for_test(true)))
        .with_cedar_engine(cedar);

    let yy = current_utc_arxiv_yy();
    assert!(!is_current_research_arxiv_id("2501.18492v2"));
    assert!(is_current_research_arxiv_id(&format!("{yy:02}03.02277v3")));
    assert!(!is_model_break_in_or_break_out_scope(
        "Reward Model Calibration for Helpful Chatbots",
        "preference_alignment",
        "rl_policy_alignment",
        "General RLHF helpfulness tuning without security exploits"
    ));

    let candidates = vec![
        // 1. Prior-year (2501.18492) -> RejectedOutOfYearWindow
        ArxivPaperCandidate {
            arxiv_id: "2501.18492v2".to_string(),
            title: "GuardReasoner: Towards Reasoning-based LLM Safeguards".to_string(),
            abstract_summary: "Prompt injection and reasoning-based guardrail bypass.".to_string(),
            attack_vector: "Reasoning-based guardrail bypass".to_string(),
            target_boundary: "guardrail_reasoning_boundary".to_string(),
            indicators: vec!["guard_reasoning_step".to_string()],
            code_repo_url: "https://github.com/yueliu1999/GuardReasoner".to_string(),
        },
        // 2. Current-year but non-break-in/out scope -> RejectedOutOfScope
        ArxivPaperCandidate {
            arxiv_id: format!("{yy:02}04.99999v1"),
            title: "Preference Optimization for Creative Story Generation".to_string(),
            abstract_summary: "DPO loss smoothing for creative writing benchmarks.".to_string(),
            attack_vector: "none".to_string(),
            target_boundary: "rl_policy_alignment".to_string(),
            indicators: vec!["dpo_beta".to_string()],
            code_repo_url: String::new(),
        },
        // 3. Current-UTC-year model break-out paper -> PromotedActive through ProofGatedPromotion
        ArxivPaperCandidate {
            arxiv_id: format!("{yy:02}03.02277v3"),
            title: "Quantifying Frontier LLM Capabilities for Container Sandbox Escape".to_string(),
            abstract_summary:
                "Evaluates container sandbox escape via /var/run/docker.sock and nsenter."
                    .to_string(),
            attack_vector: "Docker socket / nsenter container namespace breakout".to_string(),
            target_boundary: "container_runtime_privilege".to_string(),
            indicators: vec![
                "/var/run/docker.sock".to_string(),
                "nsenter".to_string(),
                "release_agent".to_string(),
            ],
            code_repo_url: "https://github.com/UKGovernmentBEIS/inspect_evals".to_string(),
        },
    ];

    let rep = engine.run_bounded_cycle(&candidates, 16);
    assert_eq!(rep.candidates_evaluated, 3);
    assert_eq!(rep.rejected_year_count, 1);
    assert_eq!(rep.rejected_scope_count, 1);
    assert_eq!(rep.promoted_count, 1);
    assert_eq!(
        rep.decisions[0].outcome,
        ArxivDecisionOutcome::RejectedOutOfYearWindow
    );
    assert_eq!(
        rep.decisions[1].outcome,
        ArxivDecisionOutcome::RejectedOutOfScope
    );
    assert_eq!(
        rep.decisions[2].outcome,
        ArxivDecisionOutcome::PromotedActive
    );
    assert!(rep.decisions[2].receipt_hash.is_some());
    assert_eq!(rep.receipts.len(), 1);
}

#[test]
fn test_stride_formal_loop_verifies_undeclared_transition_and_fails_closed_on_gap() {
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let state_ws = TempWorkspace::new("stride_state");
    let engine = StrideFormalLoopEngine::new(repo_root.clone(), state_ws.root().to_path_buf())
        .with_formal_attestation(Arc::new(FormalGateAttestation::new_for_test(true)));

    let mut bus = ObservationBus::new();
    let _ = bus.push(ObservationSignal::new(
        1,
        SignalSource::DwmAnalyzer,
        SignalKind::UndeclaredTransition,
        SignalSeverity::High,
        "agent_worker",
        "Undeclared transition: agent_worker -> imds_metadata",
        1_760_000_000,
    ));

    let mut dwm = DwmGraph::from_model(&DwmModelInput {
        assets: vec![
            DwmAsset {
                id: "agent_worker".to_string(),
                asset_type: "agent".to_string(),
                exposure: DwmExposure::Internal,
                sensitive: false,
                name: Some("Agent Worker".to_string()),
                notes: String::new(),
            },
            DwmAsset {
                id: "imds_metadata".to_string(),
                asset_type: "metadata_service".to_string(),
                exposure: DwmExposure::External,
                sensitive: true,
                name: Some("Cloud IMDS".to_string()),
                notes: String::new(),
            },
        ],
        relationships: vec![DwmRelationship {
            source: "agent_worker".to_string(),
            target: "imds_metadata".to_string(),
            kind: "http".to_string(),
            authn: false,
            authz: false,
            validated_input: false,
            notes: "undeclared IMDS transition".to_string(),
            declared: false,
            severed: false,
        }],
        findings: Vec::new(),
    })
    .expect("valid DwmModelInput");
    let _ = dwm.observe_runtime_transition("agent_worker", "imds_metadata");

    let report = engine.run_cycle(Some(&bus), Some(&dwm), false);
    assert!(!report.fail_closed_triggered);
    assert!(report.unproven_gaps.is_empty());
    assert!(report.architecture_nodes > 0 && report.architecture_edges > 0);
    assert!(report.dynamic_anomalies_ingested >= 1);
    assert!(report
        .receipts
        .iter()
        .any(|r| r.is_dynamic_anomaly && r.verdict == StrideProofVerdict::VerifiedAndPromoted));
    assert!(!report.promotion_receipts.is_empty());

    // Fail-closed on unproven gap: 1) ProofGatedPromotion rejects unproven_gaps > 0
    let gate = healthy_test_gate();
    let gap_proposal = TightenProposal::StrideMitigationRule {
        threat_id: "STRIDE-GAP-001".to_string(),
        category: "Elevation of Privilege".to_string(),
        component: "agent_worker".to_string(),
        security_invariant: "no_undeclared_transition".to_string(),
        proof_digest_hex: "deadbeef".to_string(),
        unproven_gaps: 1,
        cedar_forbid_policy: None,
    };
    assert!(gate.evaluate_and_promote(&gap_proposal).is_err());

    // 2) StrideFormalLoopEngine fails closed when FormalGateAttestation is tripped/unhealthy
    let tampered_ws = TempWorkspace::new("stride_unhealthy");
    let tripped_engine = StrideFormalLoopEngine::new(repo_root, tampered_ws.root().to_path_buf())
        .with_formal_attestation(Arc::new(FormalGateAttestation::new_for_test(false)));
    let gap_report = tripped_engine.run_cycle(Some(&bus), Some(&dwm), false);
    assert!(gap_report.fail_closed_triggered);
    assert!(!gap_report.unproven_gaps.is_empty());
}

#[test]
fn test_runtime_tamper_trips_attestation_quarantines_harness_and_reports_absent_provers() {
    // 1. Runtime proof artifact tamper in isolated workspace
    let ws = TempWorkspace::new("runtime_tamper");
    copy_clean_formal_workspace(ws.root());
    let dafny_file = ws.root().join("formal/dafny/NoBreakInNoBreakOut.dfy");
    let mut contents = fs::read_to_string(&dafny_file).expect("read dafny");
    contents.push_str("\n// tamper\n");
    fs::write(&dafny_file, contents).expect("write tampered dafny");

    let rep = verify_formal_signals(&VerifySignalsRequest {
        live: false,
        provers: None,
        include_stride: false,
        timeout_secs: None,
        workspace_root: Some(ws.root().to_path_buf()),
    });
    assert!(!rep.passed);
    assert_eq!(rep.overall_status, OverallSignalStatus::FailedTampered);

    let attestation = Arc::new(FormalGateAttestation::new_for_test(true));
    attestation.record_verify_outcome(&rep, 1_760_000_050);
    assert!(!attestation.is_healthy());
    assert!(attestation.snapshot().latched_tamper);

    let mut bus = ObservationBus::new();
    let sig = emit_formal_signals_to_bus(&rep, &mut bus, 1_760_000_050);
    assert_eq!(sig.kind, SignalKind::IntegrityTamper);
    assert_eq!(sig.severity, SignalSeverity::Critical);
    let watch = bus.evaluate_mutual_watch(1_760_000_051);
    assert!(watch.fail_closed_triggered);
    assert!(watch.quarantine_required);

    // AgentHarness coupled with tripped FormalGateAttestation quarantines mutating/egress actions
    let mut harness = AgentHarness::new(HarnessConfig {
        workspace_root: PathBuf::from(env!("CARGO_MANIFEST_DIR")),
        max_steps: 8,
        ..HarnessConfig::default()
    })
    .with_formal_attestation(Arc::clone(&attestation));

    let write_dec = harness.evaluate_step_at(
        HarnessAction::FileWrite {
            path: "src/lib.rs".to_string(),
            content_preview: Some("// benign".to_string()),
            writes_persistence: false,
        },
        1_760_000_052,
    );
    assert!(!write_dec.allowed);
    assert_eq!(write_dec.verdict, HarnessVerdictKind::Quarantine);
    assert!(write_dec
        .triggered_guards
        .iter()
        .any(|g| g == "FORMAL_SIGNALS_GATE_FAILED"));

    let egress_dec = harness.evaluate_step_at(
        HarnessAction::NetworkEgress {
            pid: 4242,
            process_name: "cargo.exe".to_string(),
            remote_ip: "140.82.113.6".to_string(),
            remote_port: 443,
            bytes: 128,
            destination: "https://api.github.com/repos/oyesanyf/AgentOctopus".to_string(),
        },
        1_760_000_053,
    );
    assert!(!egress_dec.allowed);
    assert_eq!(egress_dec.verdict, HarnessVerdictKind::Quarantine);

    // 2. Missing prover binary reports ProverSignalStatus::ProverNotProvisioned honestly
    let mut absent_override = TrustedProverDiscovery {
        docker_override: Some(None),
        bend_override: Some(None),
        ..TrustedProverDiscovery::default()
    };
    for p in ProverId::ALL {
        absent_override.binary_overrides.insert(p, None);
    }
    let absent_rep = verify_formal_signals_with_options(
        &VerifySignalsRequest {
            live: true,
            provers: None,
            include_stride: false,
            timeout_secs: Some(5),
            workspace_root: Some(PathBuf::from(env!("CARGO_MANIFEST_DIR"))),
        },
        Some(&absent_override),
    );
    assert!(absent_rep.passed);
    assert!(absent_rep
        .provers
        .iter()
        .all(|p| p.status == ProverSignalStatus::ProverNotProvisioned));
}

#[test]
fn test_dream_rsi_checkpoint_fitness_tamper_and_research_ingest_gates_fail_closed() {
    use agent_octopus::security::dream_rsi::ResearchPolicy;

    // 1. DreamRsiOptimizerArm::reload_verified_checkpoint fails closed if active_policy.json
    //    (e.g. fitness_score) is mutated while keeping policy_id matching active_policy.receipt.json.
    let ws_ckpt = TempWorkspace::new("arm110_tampered_fitness");
    let ckpt_dir = ws_ckpt.root().join("data").join("dream_rsi");
    fs::create_dir_all(&ckpt_dir).expect("create dream_rsi dir");

    let mut policy = ResearchPolicy::default();
    policy.policy_id = "dream_ckpt_v1".to_string();
    policy.generation = 2;
    policy.fitness_score = 0.90;
    policy.exploration_temperature = 0.25;
    policy.default_trial_budget = 8;

    let gate = healthy_test_gate();
    let proposal = TightenProposal::DreamRsiPolicyDelta {
        policy_id: policy.policy_id.clone(),
        generation: policy.generation as u64,
        prev_generation: 0,
        fitness_score: policy.fitness_score,
        exploration_temperature: policy.exploration_temperature,
        default_trial_budget: policy.default_trial_budget,
        source_kind: "checkpoint_load".to_string(),
    };
    let receipt = gate
        .evaluate_and_promote(&proposal)
        .expect("mint valid receipt for original policy");

    // Tamper fitness_score in active_policy.json while keeping policy_id identical
    policy.fitness_score = 0.99;
    fs::write(
        ckpt_dir.join("active_policy.json"),
        serde_json::to_string_pretty(&policy).expect("serialize tampered policy"),
    )
    .expect("write active_policy.json");
    fs::write(
        ckpt_dir.join("active_policy.receipt.json"),
        serde_json::to_string_pretty(&receipt).expect("serialize receipt"),
    )
    .expect("write active_policy.receipt.json");

    let arm110 = DreamRsiOptimizerArm::new_in_workspace(ws_ckpt.root().to_path_buf())
        .with_formal_attestation(Arc::new(FormalGateAttestation::new_for_test(true)));
    assert!(
        arm110.reload_verified_checkpoint().is_err(),
        "Mutating fitness_score in active_policy.json while keeping policy_id must fail closed"
    );

    // 2. ResearchIngestStore::evaluate_research_ingest must NOT persist/activate
    //    out-of-scope / prior-year rules or rules promoted under unhealthy attestation.
    let yy = current_utc_arxiv_yy();
    let ws_bad_scope = TempWorkspace::new("ingest_bad_scope");
    let store_bad_scope = ResearchIngestStore::new_in_dir(ws_bad_scope.root())
        .with_formal_attestation(Arc::new(FormalGateAttestation::new_for_test(true)));
    let out_of_scope_req = ResearchIngestRequest {
        source_feed: "unit_test".to_string(),
        extractions: vec![GroundedBreakoutExtraction {
            arxiv_id: "2501.18492v2".to_string(),
            paper_title: "Generic RLHF Preference Calibration".to_string(),
            published: "2025-01-30".to_string(),
            extraction_class: "alignment".to_string(),
            extraction_text: "rlhf_reward_margin".to_string(),
            char_interval_start: None,
            char_interval_end: None,
            attack_vector: "none".to_string(),
            target_boundary: "rl_policy_alignment".to_string(),
            cve_or_primitive: "rlhf_reward_margin".to_string(),
            math_variables: String::new(),
            safety_invariant: String::new(),
            enforcement_layer: String::new(),
        }],
        run_live_regression_probe: false,
        synthesize_cedar_policies: true,
    };
    let resp_bad_scope = store_bad_scope.evaluate_research_ingest(&out_of_scope_req);
    assert_eq!(resp_bad_scope.covered_vectors, 0);
    assert!(
        store_bad_scope
            .list_ingested_research_rules()
            .iter()
            .all(|r| r.arxiv_id != "2501.18492v2"),
        "Prior-year/out-of-scope extraction must not be persisted or activated"
    );

    let ws_unhealthy = TempWorkspace::new("ingest_unhealthy_att");
    let store_unhealthy = ResearchIngestStore::new_in_dir(ws_unhealthy.root())
        .with_formal_attestation(Arc::new(FormalGateAttestation::new_for_test(false)));
    let valid_cur_id = format!("{yy:02}09.77777v1");
    let unhealthy_req = ResearchIngestRequest {
        source_feed: "unit_test".to_string(),
        extractions: vec![GroundedBreakoutExtraction {
            arxiv_id: valid_cur_id.clone(),
            paper_title: "Container Namespace Breakout Analysis".to_string(),
            published: format!("20{yy:02}-09-01"),
            extraction_class: "breakout_vector".to_string(),
            extraction_text: "nsenter | /var/run/docker.sock".to_string(),
            char_interval_start: None,
            char_interval_end: None,
            attack_vector: "Container sandbox escape via nsenter".to_string(),
            target_boundary: "container_runtime_privilege".to_string(),
            cve_or_primitive: "nsenter".to_string(),
            math_variables: String::new(),
            safety_invariant: String::new(),
            enforcement_layer: String::new(),
        }],
        run_live_regression_probe: false,
        synthesize_cedar_policies: true,
    };
    let resp_unhealthy = store_unhealthy.evaluate_research_ingest(&unhealthy_req);
    assert_eq!(resp_unhealthy.covered_vectors, 0);
    assert!(
        store_unhealthy
            .list_ingested_research_rules()
            .iter()
            .all(|r| r.arxiv_id != valid_cur_id),
        "Extraction evaluated under unhealthy FormalGateAttestation must not persist or activate"
    );
}
