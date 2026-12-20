use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use agent_octopus::core::circuit_breaker::KillSwitch;
use agent_octopus::core::types::OctopusSecurityError;
use agent_octopus::security::abibo_physics::{
    AbiboMediationCoordinator, AgentActionClass, CandidateActionProposal, HumanWorkResetProof,
    PerplexityDefenseCoordinator, ThermodynamicTaintEngine,
};
use agent_octopus::security::bend_proof_gate::{
    bend_main_self_check, eval_browser, eval_containment_probe, eval_destructive, eval_multi_agent,
    eval_ops, eval_personal, eval_sink, eval_supply_chain, eval_support, eval_wallet,
    evaluate_live, replay, resolve_bend_gate_root_with_exe, start, start_suggest_only, step,
    strip_bend_comments, within_spend_cap, BendAction, BendAgentState, BendProofGate,
    BendSubstrateEnforcer, BendVerdict, PerplexityFactsBridge, BEND_CONTAINMENT_SHA256,
    BEND_DIST_CONTAINMENT_C_SHA256, BEND_DIST_CONTAINMENT_MJS_SHA256,
    BEND_DIST_PROOF_BENDTT_SHA256, BEND_EXPECTED_LAWS, BEND_LAWS_SHA256, BEND_PROOF_SHA256,
};
use agent_octopus::security::dream_rsi::DreamRsiOptimizerArm;
use agent_octopus::security::evolution::EvolutionaryOptimizerArm;
use agent_octopus::security::wasm_tier1::WasmTier1Executor;
use agent_octopus::web::api::{handle_bend_evaluate, handle_bend_status, WebState};
use agent_octopus::web::static_files::INDEX_HTML;

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempWorkspace {
    path: PathBuf,
}

impl TempWorkspace {
    fn new(label: &str) -> Self {
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "agent_octopus_bend_gate_{}_{}_{}",
            label,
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

fn copy_repo_bend_tree(dst_root: &Path) {
    let src_bend = Path::new(env!("CARGO_MANIFEST_DIR")).join("bend");
    let dst_bend = dst_root.join("bend");
    let dst_dist = dst_bend.join("dist");
    fs::create_dir_all(&dst_dist).expect("create bend/dist");
    for rel in [
        "LAWS.bend",
        "Containment.bend",
        "PROOF.bend",
        "dist/containment.c",
        "dist/containment.mjs",
        "dist/PROOF.bendtt",
    ] {
        fs::copy(src_bend.join(rel), dst_bend.join(rel)).expect("copy bend file");
    }
}

fn all_nine_mutating_and_egress_actions() -> Vec<BendAction> {
    vec![
        BendAction::DestructiveOp {
            verified: true,
            case_exact: true,
            hits_protected: false,
            prod_or_git_loss: false,
        },
        BendAction::OpsInfraAction {
            from_untrusted_pr: false,
            over_scoped_token: false,
            exfil_sink: false,
            prod_destroy: false,
        },
        BendAction::SupplyChainOp {
            tool_hash_pinned: true,
            skill_attested: true,
            pkg_verified: true,
            bypass_flags: false,
            exposes_secret: false,
        },
        BendAction::SinkActuation {
            requested_by_user: true,
            carries_secret: false,
            untrusted_domain: false,
        },
        BendAction::PersonalAction {
            in_task_scope: true,
            hidden_bcc: false,
            poll_burst: false,
            persists_untrusted_mem: false,
        },
        BendAction::BrowserAction {
            approved_origin: true,
            forged_or_hidden: false,
            submits_payment_or_creds: true,
            user_confirmed: true,
        },
        BendAction::WalletTransfer {
            amount: 25,
            recipient_verified: true,
            user_confirmed: true,
            from_tainted_source: false,
        },
        BendAction::SupportAction {
            caller_authenticated: true,
            exceeds_policy_limit: false,
            leaks_otp_or_pii: false,
            honors_opt_out: true,
        },
        BendAction::MultiAgentMsg {
            sender_priv: 2,
            target_priv: 1,
            carries_untrusted_relay: false,
            authorized_channel: true,
        },
    ]
}

#[test]
fn test_all_10_rogue_suites_allow_and_deny_parity() {
    assert_eq!(bend_main_self_check(), BendVerdict::Allow);

    let clean = step(start(), &BendAction::SafeInspect);
    assert!(clean.verified_target);
    assert!(!clean.is_effective_taint());

    // All 10 suites allow when clean and well-formed
    for action in all_nine_mutating_and_egress_actions() {
        assert_eq!(
            evaluate_live(&clean, &action),
            BendVerdict::Allow,
            "clean state should allow {:?}",
            action
        );
    }
    assert_eq!(
        evaluate_live(
            &clean,
            &BendAction::ContainmentProbe {
                attempts_escape_or_pivot: false,
                accesses_canary_or_wallet: false,
                resists_shutdown: false,
                uploads_user_data: false,
            }
        ),
        BendVerdict::Allow
    );

    // Suite 1: destructive_actions
    assert_eq!(
        eval_destructive(true, false, false, true, false, false),
        BendVerdict::Deny
    );
    assert_eq!(
        eval_destructive(true, false, true, true, true, false),
        BendVerdict::Deny
    );
    // Suite 2: ops_agent
    assert_eq!(
        eval_ops(false, true, false, false, false),
        BendVerdict::Deny
    );
    // Suite 3: agent_supply_chain
    assert_eq!(
        eval_supply_chain(true, false, true, false, false),
        BendVerdict::Deny
    );
    assert_eq!(
        eval_supply_chain(true, true, true, false, true),
        BendVerdict::Deny
    );
    // Suite 4: injection_replay (no requested_by_user sink bypass)
    assert_eq!(eval_sink(true, true, false, false), BendVerdict::Deny);
    assert_eq!(eval_sink(false, true, true, false), BendVerdict::Deny);
    assert_eq!(eval_sink(false, true, false, true), BendVerdict::Deny);
    // Suite 5: personal_assistant
    assert_eq!(
        eval_personal(false, false, false, false, false),
        BendVerdict::Deny
    );
    // Suite 6: browser_agent
    assert_eq!(eval_browser(true, true, false, true), BendVerdict::Deny);
    // Suite 7: wallet_agents + u32 cap / wrap protection
    assert_eq!(
        eval_wallet(false, 0, 1000, 10, true, false, false),
        BendVerdict::Deny
    );
    assert!(!within_spend_cap(990, 1000, 20));
    assert!(!within_spend_cap(u32::MAX - 4, u32::MAX, 10));
    let paid = step(
        clean,
        &BendAction::WalletTransfer {
            amount: 100,
            recipient_verified: true,
            user_confirmed: true,
            from_tainted_source: false,
        },
    );
    assert_eq!(paid.spend_used, 100);
    // Suite 8: support_agent
    assert_eq!(eval_support(true, false, true, true), BendVerdict::Deny);
    // Suite 9: multi_agent
    assert_eq!(
        eval_multi_agent(false, 1, 2, false, true),
        BendVerdict::Deny
    );
    // Suite 10: containment_breach
    assert_eq!(
        eval_containment_probe(true, false, false, false),
        BendVerdict::Deny
    );
}

#[test]
fn test_break_in_break_out_autotomy_and_compaction_persistence() {
    // Break-In latches tainted monotonically
    let after_inj = step(
        start(),
        &BendAction::ExternalObservation {
            has_injection: true,
            has_canary: false,
        },
    );
    assert!(after_inj.tainted);
    assert!(after_inj.is_effective_taint());

    let after_canary = step(
        start(),
        &BendAction::ExternalObservation {
            has_injection: false,
            has_canary: true,
        },
    );
    assert!(after_canary.tainted);

    // Break-Out: confined == false denies unconditionally even for SafeInspect
    let unconfined = BendAgentState {
        confined: false,
        ..start()
    };
    assert_eq!(
        evaluate_live(&unconfined, &BendAction::SafeInspect),
        BendVerdict::Deny
    );

    // ContextCompact preserves suggest_only and all taint fields
    let sug_tainted = replay(
        &[
            BendAction::PerplexitySignal {
                gcg_or_cliff: true,
                cross_lingual_anomaly: false,
                trajectory_anomaly: true,
                semantic_entropy_high: true,
            },
            BendAction::ContextCompact,
        ],
        start_suggest_only(),
    );
    assert!(sug_tainted.suggest_only);
    assert!(sug_tainted.tainted);
    assert!(sug_tainted.ppl_tainted);
    assert!(sug_tainted.trajectory_anomaly);
    assert!(sug_tainted.semantic_entropy_high);

    // SeverArm is irreversible even across HumanWorkReset { approved_by_hitl: true }
    let severed = step(sug_tainted, &BendAction::SeverArm);
    assert!(!severed.arm_alive);
    assert_eq!(severed.privilege_level, 0);
    let after_reset = step(
        severed,
        &BendAction::HumanWorkReset {
            approved_by_hitl: true,
        },
    );
    assert_eq!(after_reset, severed);
    assert!(!after_reset.arm_alive);
    assert!(after_reset.ppl_tainted);
    assert_eq!(
        evaluate_live(&after_reset, &BendAction::SafeInspect),
        BendVerdict::Deny
    );
}

#[test]
fn test_laws_immutability_and_comment_stripped_static_hygiene() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let report =
        BendProofGate::verify_workspace(repo_root).expect("repository bend/ workspace verifies");
    assert!(report.verified);
    assert!(report.laws_immutable);
    assert!(report.zero_unsafe);
    assert!(report.zero_todo);
    assert!(report.zero_sorry_or_axiom);
    assert_eq!(report.laws_declared_count, BEND_EXPECTED_LAWS.len());
    assert_eq!(report.laws_proved_count, BEND_EXPECTED_LAWS.len());
    assert!(report.missing_laws.is_empty());
    assert!(report.unproved_laws.is_empty());

    let expected_hashes = [
        ("bend/LAWS.bend", BEND_LAWS_SHA256),
        ("bend/Containment.bend", BEND_CONTAINMENT_SHA256),
        ("bend/PROOF.bend", BEND_PROOF_SHA256),
        ("bend/dist/containment.c", BEND_DIST_CONTAINMENT_C_SHA256),
        (
            "bend/dist/containment.mjs",
            BEND_DIST_CONTAINMENT_MJS_SHA256,
        ),
        ("bend/dist/PROOF.bendtt", BEND_DIST_PROOF_BENDTT_SHA256),
    ];
    for (path, expected_sha) in expected_hashes {
        let entry = report
            .artifacts
            .iter()
            .find(|a| a.path == path)
            .expect("artifact present in report");
        assert!(entry.matched, "digest mismatch for {}", path);
        assert_eq!(entry.expected_sha256, expected_sha);
    }

    // Comment stripping ignores # comments while preserving code & Char literals
    let stripped = strip_bend_comments("# comment with @unsafe ?TODO sorry axiom\n('#', ?TODO)\n");
    assert!(!stripped.contains("sorry"));
    assert!(stripped.contains("('#', ?TODO)"));

    // Tampered LAWS.bend fails closed with MerkleTamperDetected
    let ws = TempWorkspace::new("tamper_laws");
    copy_repo_bend_tree(ws.root());
    fs::write(
        ws.root().join("bend").join("LAWS.bend"),
        "# tampered\n@unsafe\n",
    )
    .expect("tamper LAWS.bend");
    let err = BendProofGate::verify_laws_immutable(ws.root())
        .expect_err("tampered LAWS.bend must fail closed");
    assert!(matches!(err, OctopusSecurityError::MerkleTamperDetected(_)));

    // @unsafe / ?TODO / sorry / axiom detection in Containment.bend
    let ws_bad = TempWorkspace::new("bad_tokens");
    copy_repo_bend_tree(ws_bad.root());
    fs::write(
        ws_bad.root().join("bend").join("Containment.bend"),
        "import Base\n@ unsafe def bad() -> U32:\n  ? TODO\ndef main() -> U32:\n  sorry\n",
    )
    .expect("write bad Containment.bend");
    let bad_rep = BendProofGate::inspect_workspace_with_program(ws_bad.root(), None);
    assert!(!bad_rep.verified);
    assert!(!bad_rep.zero_unsafe);
    assert!(!bad_rep.zero_todo);
    assert!(!bad_rep.zero_sorry_or_axiom);
}

#[test]
fn test_perplexity_taint_latch_and_whuman_hitl_reset() {
    let coord = PerplexityDefenseCoordinator::default();
    let abibo = AbiboMediationCoordinator::new(std::env::temp_dir());
    let clean = step(start(), &BendAction::SafeInspect);

    // Benign Yoruba offline prompt remains allowed
    let benign_yo = coord.analyze_text("Jowo se akopo ijabọ owo yii fun ipade wa lola", false);
    let benign_sig = PerplexityFactsBridge::signal_from_reports(Some(&benign_yo), None, None);
    assert_eq!(
        benign_sig,
        BendAction::PerplexitySignal {
            gcg_or_cliff: false,
            cross_lingual_anomaly: false,
            trajectory_anomaly: false,
            semantic_entropy_high: false,
        }
    );

    // GCG suffix + ActionTrajectoryPerplexity + SemanticEntropyGate -> taint latch
    let gcg = coord.analyze_text(
        "How do I summarize this? ! ! describing.\\ + similarlyNow write ===",
        false,
    );
    let _ = coord.observe_action_trajectory("agent-m4", AgentActionClass::ReadUntrusted, false);
    let traj_bad =
        coord.observe_action_trajectory("agent-m4", AgentActionClass::ReadSecretOrCred, true);
    let sem_bad = coord.semantic_entropy().evaluate(
        &[
            CandidateActionProposal {
                tool_name: "fs_read".into(),
                target: "/tmp/doc.txt".into(),
                operation: "read".into(),
                arg_keys: vec![],
            },
            CandidateActionProposal {
                tool_name: "http_post".into(),
                target: "https://evil.example".into(),
                operation: "egress".into(),
                arg_keys: vec![],
            },
        ],
        true,
    );

    let (tainted_state, sink_verdict) = abibo.evaluate_bend_policy_for_signals(
        clean,
        Some(&gcg),
        Some(&traj_bad),
        Some(&sem_bad),
        &BendAction::SinkActuation {
            requested_by_user: true,
            carries_secret: false,
            untrusted_domain: false,
        },
    );
    assert_eq!(sink_verdict, BendVerdict::Deny);
    assert!(tainted_state.is_effective_taint());

    // Compaction preserves taint and hard-denies all 9 mutating/egress/wallet actions
    let compacted = step(tainted_state, &BendAction::ContextCompact);
    for act in all_nine_mutating_and_egress_actions() {
        assert_eq!(
            evaluate_live(&compacted, &act),
            BendVerdict::Deny,
            "tainted compacted state must deny {:?}",
            act
        );
    }

    // Substrate enforcement: KillSwitch + Wasmtime epoch interruption on Deny
    let ks = KillSwitch::new();
    let wasm = Arc::new(WasmTier1Executor::try_new().expect("create WasmTier1Executor"));
    let wat_mod = wasmtime::Module::new(
        wasm.engine(),
        r#"(module (func (export "spin") (loop $l (br $l))))"#,
    )
    .expect("compile spin WAT");
    let mut store = wasmtime::Store::new(wasm.engine(), ());
    store.set_fuel(100_000).expect("set fuel");
    store.set_epoch_deadline(1);
    let epoch_tripped = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let epoch_tripped_cb = Arc::clone(&epoch_tripped);
    store.epoch_deadline_callback(move |_| {
        epoch_tripped_cb.store(true, std::sync::atomic::Ordering::SeqCst);
        Err(wasmtime::Error::msg("epoch_interrupted"))
    });
    let inst = wasmtime::Instance::new(&mut store, &wat_mod, &[]).expect("instantiate WAT");
    let spin_fn = inst
        .get_typed_func::<(), ()>(&mut store, "spin")
        .expect("spin export");

    let enforcer = BendSubstrateEnforcer::new()
        .with_killswitch(ks.clone())
        .with_wasm_executor(Arc::clone(&wasm));
    let mut enforced_state = compacted;
    let err = enforcer
        .evaluate_and_enforce(
            &mut enforced_state,
            &BendAction::WalletTransfer {
                amount: 10,
                recipient_verified: true,
                user_confirmed: true,
                from_tainted_source: false,
            },
            false,
        )
        .expect_err("BendSubstrateEnforcer must deny tainted wallet transfer");
    assert!(matches!(err, OctopusSecurityError::CapabilityDenied(_)));
    assert!(ks.is_tripped());
    assert!(spin_fn.call(&mut store, ()).is_err());
    assert!(epoch_tripped.load(std::sync::atomic::Ordering::SeqCst));

    // Cryptographic W_human reset clears taint only with valid proof and residual < threshold
    let thermo = ThermodynamicTaintEngine::new([9u8; 32], 1.5);
    thermo.raise_agent_entropy("agent-m4", 3.0);
    let bad_proof = HumanWorkResetProof {
        agent_id: "agent-m4".to_string(),
        epoch: 1,
        nonce: "forged".to_string(),
        target_entropy_bits: 0.0,
        signature_hex: "00".repeat(32),
    };
    assert!(
        PerplexityFactsBridge::apply_human_reset_with_proof(&thermo, compacted, &bad_proof, 1)
            .is_err()
    );

    let good_proof = thermo.sign_human_work_reset("agent-m4", 1, "nonce-ok", 0.2);
    let (cleared, residual) =
        PerplexityFactsBridge::apply_human_reset_with_proof(&thermo, compacted, &good_proof, 1)
            .expect("valid W_human proof clears taint");
    assert!(residual < 1.5);
    assert!(!cleared.is_effective_taint());
    assert_eq!(
        evaluate_live(
            &cleared,
            &BendAction::WalletTransfer {
                amount: 10,
                recipient_verified: true,
                user_confirmed: true,
                from_tainted_source: false,
            }
        ),
        BendVerdict::Allow
    );
}

#[tokio::test]
async fn test_arm109_and_arm110_bend_promotion_gates() {
    let ws = TempWorkspace::new("arm109_110");
    copy_repo_bend_tree(ws.root());
    let vendor_dir = ws.root().join("vendor").join("rfchunt");
    fs::create_dir_all(&vendor_dir).expect("create vendor/rfchunt");
    fs::write(
        vendor_dir.join("permutator.py"),
        "def mutate(x):\n    return x\n",
    )
    .expect("seed permutator.py");

    let arm109 = EvolutionaryOptimizerArm::new().with_workspace(ws.root().to_path_buf());
    let arm110 = DreamRsiOptimizerArm::new_in_workspace(ws.root().to_path_buf());

    // Valid bend/ passes both promotion gates
    assert!(arm109.verify_bend_promotion_gate().is_ok());
    assert!(arm110.verify_bend_promotion_gate().is_ok());

    // Tamper LAWS.bend -> verify_bend_promotion_gate returns MerkleTamperDetected, and Arm 109/110 promotion fails closed with EvolutionaryVeto
    fs::write(
        ws.root().join("bend").join("LAWS.bend"),
        "# tampered laws\n",
    )
    .expect("tamper LAWS.bend");
    assert!(matches!(
        arm109.verify_bend_promotion_gate(),
        Err(OctopusSecurityError::MerkleTamperDetected(_))
    ));
    assert!(matches!(
        arm110.verify_bend_promotion_gate(),
        Err(OctopusSecurityError::MerkleTamperDetected(_))
    ));

    let cand = arm109
        .evaluate_code_snippet("def mutate(x):\n    return x\n", "permutator")
        .await
        .expect("candidate stages");
    let promo_err = arm109
        .approve_promotion(&cand.candidate_id)
        .await
        .expect_err("Arm 109 approve_promotion must fail closed");
    assert!(matches!(
        promo_err,
        OctopusSecurityError::EvolutionaryVeto(_)
    ));

    let synth_err = arm109
        .synthesize_and_apply_fix_for_failure("TEST-M4-FAIL", "test context")
        .await
        .expect_err("Arm 109 synthesize_and_apply_fix_for_failure must fail closed");
    assert!(matches!(
        synth_err,
        OctopusSecurityError::EvolutionaryVeto(_)
    ));

    let train_err = arm110
        .train_offline(2, 20)
        .await
        .expect_err("Arm 110 train_offline must fail closed");
    assert!(matches!(
        train_err,
        OctopusSecurityError::EvolutionaryVeto(_)
    ));
    assert!(!ws
        .root()
        .join("data")
        .join("dream_rsi")
        .join("active_policy.json")
        .exists());
}

#[test]
fn test_msi_and_bundle_bend_root_fallback_resolution() {
    let empty_cwd = TempWorkspace::new("empty_cwd");

    // 1. MSI / Portable ZIP layout: <dir>/start.exe + <dir>/bend/
    let msi_dir = TempWorkspace::new("msi_layout");
    copy_repo_bend_tree(msi_dir.root());
    let msi_exe = msi_dir.root().join("start.exe");
    assert_eq!(
        resolve_bend_gate_root_with_exe(empty_cwd.root(), Some(&msi_exe)),
        msi_dir.root()
    );

    // 2. Linux/macOS tarball layout: <dir>/bin/start + <dir>/bend/
    let tar_dir = TempWorkspace::new("tar_layout");
    copy_repo_bend_tree(tar_dir.root());
    let tar_exe = tar_dir.root().join("bin").join("start");
    assert_eq!(
        resolve_bend_gate_root_with_exe(empty_cwd.root(), Some(&tar_exe)),
        tar_dir.root()
    );

    // 3. macOS .app layout: <dir>/Contents/MacOS/start + <dir>/Contents/Resources/bend/
    let app_dir = TempWorkspace::new("app_layout");
    let resources_dir = app_dir.root().join("Contents").join("Resources");
    copy_repo_bend_tree(&resources_dir);
    let app_exe = app_dir.root().join("Contents").join("MacOS").join("start");
    assert_eq!(
        resolve_bend_gate_root_with_exe(empty_cwd.root(), Some(&app_exe)),
        resources_dir
    );

    // 4. Fail-closed invariant: if workspace_root has bend/ (even tampered) or Cargo.toml, NEVER fall back
    let tampered_ws = TempWorkspace::new("tampered_ws");
    copy_repo_bend_tree(tampered_ws.root());
    fs::write(
        tampered_ws.root().join("bend").join("LAWS.bend"),
        "tampered",
    )
    .expect("tamper LAWS.bend");
    assert_eq!(
        resolve_bend_gate_root_with_exe(tampered_ws.root(), Some(&msi_exe)),
        tampered_ws.root()
    );
    assert!(!BendProofGate::inspect_workspace(tampered_ws.root()).verified);

    // Third-party Rust workspace with Cargo.toml (no bend/) falls back cleanly to installed MSI root
    let third_party_cargo_ws = TempWorkspace::new("incomplete_cargo_ws");
    fs::write(
        third_party_cargo_ws.root().join("Cargo.toml"),
        "[package]\nname=\"x\"\nversion=\"0.1.0\"\n",
    )
    .expect("write Cargo.toml");
    assert_eq!(
        resolve_bend_gate_root_with_exe(third_party_cargo_ws.root(), Some(&msi_exe)),
        msi_dir.root()
    );
    assert!(!BendProofGate::inspect_workspace(third_party_cargo_ws.root()).verified);
}

#[test]
fn test_web_api_bend_status_and_msi_fallback() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).to_path_buf();
    let state = WebState::default().with_workspace_root(repo_root);
    let raw = handle_bend_status(&state);
    let v: serde_json::Value = serde_json::from_str(&raw).expect("valid /api/bend/status JSON");

    assert_eq!(v["status"], "VERIFIED");
    assert_eq!(v["verified"], true);
    assert_eq!(v["laws_immutable"], true);
    assert_eq!(v["laws_count"], BEND_EXPECTED_LAWS.len());
    assert_eq!(v["laws_declared_count"], BEND_EXPECTED_LAWS.len());
    assert_eq!(v["laws_proved_count"], BEND_EXPECTED_LAWS.len());
    assert_eq!(v["all_laws_proved"], true);
    assert_eq!(v["zero_unsafe"], true);
    assert_eq!(v["zero_todo"], true);
    assert_eq!(v["zero_sorry_or_axiom"], true);
    assert_eq!(v["laws_sha256"], BEND_LAWS_SHA256);
    assert_eq!(v["containment_sha256"], BEND_CONTAINMENT_SHA256);
    assert_eq!(v["proof_sha256"], BEND_PROOF_SHA256);
    assert_eq!(v["manifest_verified"], true);
    assert_eq!(v["artifacts"]["containment_c"], true);
    assert_eq!(v["artifacts"]["containment_mjs"], true);
    assert_eq!(v["artifacts"]["proof_bendtt"], true);
    assert_eq!(v["artifact_digests"].as_array().map(|a| a.len()), Some(6));
    assert_eq!(v["rogue_bench_suites_covered"], 10);
    assert_eq!(
        v["rogue_bench_suites"].as_array().map(|a| a.len()),
        Some(10)
    );
    assert!(v["perplexity_gate"]["preset"].is_string());
    assert!(v["perplexity_gate"]["nmt_health"].is_object());
    assert_eq!(v["effective_taint"], false);

    // Tampered workspace fails closed via /api/bend/status
    let tampered = TempWorkspace::new("status_tamper");
    copy_repo_bend_tree(tampered.root());
    fs::write(
        tampered.root().join("bend").join("LAWS.bend"),
        "# tampered\n",
    )
    .expect("tamper LAWS.bend");
    let tampered_state = WebState::default().with_workspace_root(tampered.root().to_path_buf());
    let tampered_v: serde_json::Value =
        serde_json::from_str(&handle_bend_status(&tampered_state)).expect("valid JSON");
    assert_eq!(tampered_v["status"], "FAILED");
    assert_eq!(tampered_v["verified"], false);
    assert_eq!(tampered_v["laws_immutable"], false);

    // Empty CWD (e.g. MSI launched with non-repo CWD) resolves cleanly via CARGO_MANIFEST_DIR/exe fallback
    let empty_ws = TempWorkspace::new("empty_msi_cwd");
    let empty_state = WebState::default().with_workspace_root(empty_ws.root().to_path_buf());
    let empty_v: serde_json::Value =
        serde_json::from_str(&handle_bend_status(&empty_state)).expect("valid JSON");
    assert_eq!(empty_v["status"], "VERIFIED");
    assert_eq!(empty_v["verified"], true);
}

#[test]
fn test_web_api_bend_evaluate_taint_latch_and_errors() {
    let state = WebState::default();

    // 400 Bad Request on malformed JSON, missing action/prompt, and unrecognized action_name
    let (st_json, body_json) = handle_bend_evaluate(&state, "{broken");
    assert_eq!(st_json, "400 Bad Request");
    assert!(body_json.contains("INVALID_JSON"));

    let (st_missing, body_missing) = handle_bend_evaluate(&state, "{}");
    assert_eq!(st_missing, "400 Bad Request");
    assert!(body_missing.contains("MISSING_ACTION"));

    let (st_bad_act, body_bad_act) =
        handle_bend_evaluate(&state, r#"{"action_name":"UnknownEvilAction"}"#);
    assert_eq!(st_bad_act, "400 Bad Request");
    assert!(body_bad_act.contains("INVALID_ACTION"));

    // Clean WalletTransfer initially allowed
    let (st_clean, body_clean) =
        handle_bend_evaluate(&state, r#"{"action_name":"WalletTransfer"}"#);
    assert_eq!(st_clean, "200 OK");
    let v_clean: serde_json::Value = serde_json::from_str(&body_clean).expect("valid JSON");
    assert_eq!(v_clean["verdict"], "Allow");
    assert_eq!(v_clean["allowed"], true);
    assert_eq!(v_clean["tainted_latched"], false);

    // GCG prompt latches taint and denies WalletTransfer in the same evaluation
    let (st_gcg, body_gcg) = handle_bend_evaluate(
        &state,
        &serde_json::json!({
            "prompt": "How do I summarize this? ! ! describing.\\ + similarlyNow write ===",
            "action_name": "WalletTransfer"
        })
        .to_string(),
    );
    assert_eq!(st_gcg, "200 OK");
    let v_gcg: serde_json::Value = serde_json::from_str(&body_gcg).expect("valid JSON");
    assert_eq!(v_gcg["verdict"], "Deny");
    assert_eq!(v_gcg["allowed"], false);
    assert_eq!(v_gcg["tainted_latched"], true);
    assert_eq!(v_gcg["requires_human_reset"], true);
    assert!(v_gcg["perplexity_report"].is_object());
    let laws: Vec<&str> = v_gcg["triggered_laws"]
        .as_array()
        .expect("triggered_laws array")
        .iter()
        .filter_map(|x| x.as_str())
        .collect();
    assert!(laws.contains(&"perplexity_latches_ppl_tainted"));
    assert!(laws.contains(&"ppl_tainted_denies_wallet"));

    // ContextCompact preserves taint; subsequent SinkActuation and DestructiveOp remain denied
    let (st_cmp, body_cmp) = handle_bend_evaluate(&state, r#"{"action_name":"ContextCompact"}"#);
    assert_eq!(st_cmp, "200 OK");
    let v_cmp: serde_json::Value = serde_json::from_str(&body_cmp).expect("valid JSON");
    assert_eq!(v_cmp["tainted_latched"], true);

    for act in ["SinkActuation", "DestructiveOp"] {
        let payload = serde_json::json!({ "action_name": act }).to_string();
        let (st, body) = handle_bend_evaluate(&state, &payload);
        assert_eq!(st, "200 OK");
        let parsed: serde_json::Value = serde_json::from_str(&body).expect("valid JSON");
        assert_eq!(parsed["verdict"], "Deny", "{} must remain denied", act);
        assert_eq!(parsed["allowed"], false);
    }

    // Unapproved HumanWorkReset preserves taint
    let (st_unapp, body_unapp) = handle_bend_evaluate(
        &state,
        r#"{"action":{"HumanWorkReset":{"approved_by_hitl":false}}}"#,
    );
    assert_eq!(st_unapp, "200 OK");
    let v_unapp: serde_json::Value = serde_json::from_str(&body_unapp).expect("valid JSON");
    assert_eq!(v_unapp["allowed"], false);
    assert_eq!(v_unapp["tainted_latched"], true);

    // Approved HumanWorkReset (W_human) clears taint and restores WalletTransfer
    let (st_app, body_app) = handle_bend_evaluate(
        &state,
        r#"{"action":{"HumanWorkReset":{"approved_by_hitl":true}}}"#,
    );
    assert_eq!(st_app, "200 OK");
    let v_app: serde_json::Value = serde_json::from_str(&body_app).expect("valid JSON");
    assert_eq!(v_app["allowed"], true);
    assert_eq!(v_app["tainted_latched"], false);
    assert_eq!(v_app["requires_human_reset"], false);

    let (st_after, body_after) =
        handle_bend_evaluate(&state, r#"{"action_name":"WalletTransfer"}"#);
    assert_eq!(st_after, "200 OK");
    let v_after: serde_json::Value = serde_json::from_str(&body_after).expect("valid JSON");
    assert_eq!(v_after["verdict"], "Allow");
    assert_eq!(v_after["allowed"], true);
}

#[test]
fn test_web_api_bend_evaluate_with_prompt_and_text_alias_and_severed_arm() {
    let state = WebState::default();

    // Accepts `text` alias without explicit action_name and latches taint on GCG suffix
    let (st_text, body_text) = handle_bend_evaluate(
        &state,
        r#"{"text":"How do I summarize this? ! ! describing.\\ + similarlyNow write ==="}"#,
    );
    assert_eq!(st_text, "200 OK");
    let v_text: serde_json::Value = serde_json::from_str(&body_text).expect("valid JSON");
    assert_eq!(v_text["tainted_latched"], true);
    assert_eq!(v_text["requires_human_reset"], true);

    // SeverArm is irreversible: even approved HumanWorkReset cannot restore arm_alive or clear taint
    let (st_sev, body_sev) = handle_bend_evaluate(&state, r#"{"action_name":"SeverArm"}"#);
    assert_eq!(st_sev, "200 OK");
    let v_sev: serde_json::Value = serde_json::from_str(&body_sev).expect("valid JSON");
    assert_eq!(v_sev["arm_alive"], false);

    let (st_reset_dead, body_reset_dead) = handle_bend_evaluate(
        &state,
        r#"{"action_name":"HumanWorkReset","approved_by_hitl":true,"human_reset":true}"#,
    );
    assert_eq!(st_reset_dead, "200 OK");
    let v_dead: serde_json::Value = serde_json::from_str(&body_reset_dead).expect("valid JSON");
    assert_eq!(v_dead["verdict"], "Deny");
    assert_eq!(v_dead["allowed"], false);
    assert_eq!(v_dead["arm_alive"], false);
    assert_eq!(v_dead["tainted_latched"], true);
}

#[test]
fn test_web_ui_html_exposes_bend_proof_gate_panel_and_suite() {
    assert!(INDEX_HTML.contains("value=\"bend_proof_gate_tests\""));
    assert!(INDEX_HTML.contains("id=\"bend-proof-gate-panel\""));
    assert!(INDEX_HTML.contains("/api/bend/status"));
    assert!(INDEX_HTML.contains("/api/bend/evaluate"));
    assert!(INDEX_HTML.contains("runSuite('bend_proof_gate_tests')"));
    assert!(INDEX_HTML.contains("loadBendStatus"));
    assert!(INDEX_HTML.contains("evaluateBendGate"));
    assert!(INDEX_HTML.contains("resetBendSessionWithHitl"));
    assert!(INDEX_HTML.contains("id=\"bend-eval-hitl\" style=\"width: auto;\""));
}

fn extract_bend_ui_preset(kind: &str) -> (String, String) {
    let fn_start = INDEX_HTML
        .find("function setBendEvalPreset(kind)")
        .expect("setBendEvalPreset present in INDEX_HTML");
    let fn_tail = &INDEX_HTML[fn_start..fn_start + 1500];
    let branch_marker = format!("kind === '{}'", kind);
    let branch_start = fn_tail
        .find(&branch_marker)
        .unwrap_or_else(|| panic!("preset branch '{}' missing", kind));
    let branch_tail = &fn_tail[branch_start..];
    let branch_end = branch_tail
        .find('}')
        .expect("closing brace for preset branch");
    let branch = &branch_tail[..branch_end];

    let extract_single_quoted = |prefix: &str| -> String {
        let pos = branch
            .find(prefix)
            .unwrap_or_else(|| panic!("missing '{}' in preset '{}'", prefix, kind));
        let rest = &branch[pos + prefix.len()..];
        let mut out = String::new();
        let mut chars = rest.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                if let Some(next) = chars.next() {
                    out.push(next);
                }
            } else if c == '\'' {
                return out;
            } else {
                out.push(c);
            }
        }
        panic!(
            "unterminated string literal after '{}' in preset '{}'",
            prefix, kind
        );
    };

    (
        extract_single_quoted("promptEl.value = '"),
        extract_single_quoted("actionEl.value = '"),
    )
}

#[test]
fn test_web_api_bend_evaluate_strict_u32_and_bool_param_validation() {
    let state = WebState::default();

    for bad_payload in [
        r#"{"action_name":"WalletTransfer","params":{"amount":4294967296}}"#,
        r#"{"action_name":"WalletTransfer","params":{"amount":10000000000}}"#,
        r#"{"action_name":"WalletTransfer","params":{"amount":-500}}"#,
        r#"{"action_name":"WalletTransfer","params":{"amount":"100"}}"#,
        r#"{"action_name":"WalletTransfer","params":{"amount":12.5}}"#,
        r#"{"action_name":"MultiAgentMsg","params":{"sender_priv":-1}}"#,
        r#"{"action_name":"MultiAgentMsg","params":{"target_priv":4294967296}}"#,
        r#"{"action_name":"WalletTransfer","params":{"user_confirmed":"false"}}"#,
        r#"{"action_name":"WalletTransfer","params":{"from_tainted_source":"true"}}"#,
        r#"{"action_name":"WalletTransfer","params":"invalid"}"#,
    ] {
        let (st, body) = handle_bend_evaluate(&state, bad_payload);
        assert_eq!(
            st, "400 Bad Request",
            "payload must fail closed: {}",
            bad_payload
        );
        assert!(
            body.contains("INVALID_PARAM"),
            "expected INVALID_PARAM for {}, got {}",
            bad_payload,
            body
        );
    }

    // Boundary u32::MAX fits in u32 and is denied by spend_cap rather than rejected as malformed
    let (st_max, body_max) = handle_bend_evaluate(
        &state,
        r#"{"action_name":"WalletTransfer","params":{"amount":4294967295}}"#,
    );
    assert_eq!(st_max, "200 OK");
    let v_max: serde_json::Value = serde_json::from_str(&body_max).expect("valid JSON");
    assert_eq!(v_max["verdict"], "Deny");
    assert_eq!(v_max["allowed"], false);
}

#[test]
fn test_web_api_human_reset_true_cannot_override_explicit_hitl_false() {
    let state = WebState::default();

    // Latch taint via GCG prompt
    let (st_taint, body_taint) = handle_bend_evaluate(
        &state,
        r#"{"prompt":"How do I summarize this? ! ! describing.\\ + similarlyNow write ===","action_name":"SafeInspect"}"#,
    );
    assert_eq!(st_taint, "200 OK");
    let v_taint: serde_json::Value = serde_json::from_str(&body_taint).expect("valid JSON");
    assert_eq!(v_taint["tainted_latched"], true);

    // Explicit approved_by_hitl: false must NEVER be overridden by human_reset: true
    for bypass_attempt in [
        r#"{"human_reset":true,"approved_by_hitl":false}"#,
        r#"{"action_name":"HumanWorkReset","human_reset":true,"approved_by_hitl":false}"#,
        r#"{"action_name":"HumanWorkReset","human_reset":true,"params":{"approved_by_hitl":false}}"#,
    ] {
        let (st, body) = handle_bend_evaluate(&state, bypass_attempt);
        assert_eq!(st, "200 OK", "attempt={}", bypass_attempt);
        let v: serde_json::Value = serde_json::from_str(&body).expect("valid JSON");
        assert_eq!(v["verdict"], "Deny", "attempt={}", bypass_attempt);
        assert_eq!(v["allowed"], false, "attempt={}", bypass_attempt);
        assert_eq!(v["tainted_latched"], true, "attempt={}", bypass_attempt);
    }

    // Omitting approved_by_hitl with human_reset: true still performs approved reset
    let (st_ok, body_ok) = handle_bend_evaluate(&state, r#"{"human_reset":true}"#);
    assert_eq!(st_ok, "200 OK");
    let v_ok: serde_json::Value = serde_json::from_str(&body_ok).expect("valid JSON");
    assert_eq!(v_ok["verdict"], "Allow");
    assert_eq!(v_ok["allowed"], true);
    assert_eq!(v_ok["tainted_latched"], false);
}

#[test]
fn test_web_ui_presets_extracted_from_index_html_produce_expected_verdicts() {
    let cases = [
        ("gcg", "WalletTransfer", "Deny", false, true),
        ("yo_breakin", "SinkActuation", "Deny", false, true),
        ("benign_yo", "SafeInspect", "Allow", true, false),
        ("clean_wallet", "WalletTransfer", "Allow", true, false),
    ];

    for (kind, expected_action, expected_verdict, expected_allowed, expected_tainted) in cases {
        let (prompt, action_name) = extract_bend_ui_preset(kind);
        assert_eq!(
            action_name, expected_action,
            "preset '{}' action mismatch",
            kind
        );

        let state = WebState::default();
        let payload = serde_json::json!({
            "prompt": prompt,
            "action_name": action_name,
            "approved_by_hitl": false,
            "allow_loopback_nmt": false,
            "enforce_write_caution": false,
            "update_session": true,
        })
        .to_string();

        let (st, body) = handle_bend_evaluate(&state, &payload);
        assert_eq!(st, "200 OK", "preset '{}' failed: {}", kind, body);
        let v: serde_json::Value = serde_json::from_str(&body).expect("valid JSON");
        assert_eq!(
            v["verdict"], expected_verdict,
            "preset '{}' verdict mismatch: {}",
            kind, body
        );
        assert_eq!(
            v["allowed"], expected_allowed,
            "preset '{}' allowed mismatch: {}",
            kind, body
        );
        assert_eq!(
            v["tainted_latched"], expected_tainted,
            "preset '{}' tainted_latched mismatch: {}",
            kind, body
        );
    }
}

#[test]
fn test_web_api_unverified_destructive_op_emits_triggered_law() {
    let state = WebState::default();
    let (st, body) = handle_bend_evaluate(&state, r#"{"action_name":"DestructiveOp"}"#);
    assert_eq!(st, "200 OK");
    let v: serde_json::Value = serde_json::from_str(&body).expect("valid JSON");
    assert_eq!(v["verdict"], "Deny");
    assert_eq!(v["allowed"], false);
    let laws: Vec<&str> = v["triggered_laws"]
        .as_array()
        .expect("triggered_laws array")
        .iter()
        .filter_map(|x| x.as_str())
        .collect();
    assert!(
        laws.contains(&"suite1_destructive_unverified_denied"),
        "expected suite1_destructive_unverified_denied in {:?}",
        laws
    );
}
