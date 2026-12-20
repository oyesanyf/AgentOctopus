//! Comprehensive Verification & Negative-Control Suite for
//! `src/security/formal_verification_signals.rs`, `formal/proof_manifest.json`,
//! `graduated_killswitch` <-> `agent_octopus_containment_kernel` parity,
//! `ObservationBus` `SignalSource::FormalVerifier`, and `AgentHarness` gate coupling.

use agent_octopus::harness::{AgentHarness, HarnessAction, HarnessConfig, HarnessVerdictKind};
use agent_octopus::security::formal_verification_signals::{
    emit_formal_signals_to_bus, probe_mathlib_ext_signal, resolve_formal_root_with_exe,
    scan_proof_source_for_escapes, strip_comments_and_strings_for_scan, verify_formal_signals,
    verify_formal_signals_with_options, OverallSignalStatus, ProofManifest, ProverId,
    ProverSignalStatus, TrustedProverDiscovery, VerifySignalsRequest, MAX_PROOF_FILE_BYTES,
    PINNED_PROOF_ARTIFACTS,
};
use agent_octopus::security::graduated_killswitch::GraduatedKillLevel;
use agent_octopus::security::observation_bus::{
    ObservationBus, SignalKind, SignalSeverity, SignalSource,
};
use agent_octopus_containment_kernel::{kill_level_rank, KillLevel as KernelKillLevel};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempWorkspace {
    path: PathBuf,
}

impl TempWorkspace {
    fn new(label: &str) -> Self {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "ao_formal_signals_test_{label}_{}_{}",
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

    // Copy bend/ tree
    let dst_bend_dist = dst_root.join("bend").join("dist");
    fs::create_dir_all(&dst_bend_dist).expect("create bend/dist");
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

    // Copy formal/proof_manifest.json + all 12 pinned artifacts
    let manifest_dst = dst_root.join("formal/proof_manifest.json");
    if let Some(parent) = manifest_dst.parent() {
        fs::create_dir_all(parent).expect("create formal dir");
    }
    fs::copy(repo_root.join("formal/proof_manifest.json"), &manifest_dst)
        .expect("copy proof_manifest.json");

    for &(rel, _, _) in &PINNED_PROOF_ARTIFACTS {
        let dst = dst_root.join(rel);
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent).expect("create parent dir");
        }
        fs::copy(repo_root.join(rel), &dst).expect("copy pinned artifact");
    }

    // Copy threat_model_status.json if present
    let status_src = repo_root.join("stride_pipeline/threat_model_status.json");
    if status_src.is_file() {
        fs::copy(
            status_src,
            dst_root.join("stride_pipeline/threat_model_status.json"),
        )
        .expect("copy threat_model_status.json");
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

fn create_dir_symlink(target: &Path, link: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        std::os::windows::fs::symlink_dir(target, link)
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link)
    }
}

#[test]
fn test_clean_manifest_zero_escape_and_bus_heartbeat() {
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let req = VerifySignalsRequest {
        live: false,
        provers: None,
        include_stride: true,
        timeout_secs: None,
        workspace_root: Some(repo_root),
    };
    let report = verify_formal_signals(&req);
    assert!(
        report.passed,
        "Clean repository formal signals must pass: {:?}",
        report.failure_reasons
    );
    assert_eq!(
        report.overall_status,
        OverallSignalStatus::ManifestVerifiedPartial
    );
    assert_eq!(report.kill_level_floor, GraduatedKillLevel::Normal);
    assert!(report.manifest_verified);
    assert!(report.zero_escapes);
    assert_eq!(report.artifacts.len(), PINNED_PROOF_ARTIFACTS.len());
    assert_eq!(report.provers.len(), 9);
    assert!(report
        .provers
        .iter()
        .all(|p| p.status == ProverSignalStatus::ManifestVerified));

    let mathlib_pkgs = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("formal")
        .join("mathlib_ext")
        .join(".lake")
        .join("packages");
    if !mathlib_pkgs.join("mathlib").is_dir() || !mathlib_pkgs.join("cslib").is_dir() {
        let mathlib_sig = probe_mathlib_ext_signal(
            Path::new(env!("CARGO_MANIFEST_DIR")),
            false,
            None,
            std::time::Duration::from_secs(5),
        );
        assert_eq!(
            mathlib_sig.status,
            ProverSignalStatus::ProverNotProvisioned,
            "mathlib_ext must honestly report PROVER_NOT_PROVISIONED when .lake/packages are absent"
        );
    }

    let stride = report
        .stride_summary
        .as_ref()
        .expect("stride_summary included");
    assert!(stride.available);
    assert!(!stride.fail_closed_triggered);
    assert!(stride.unverified_gaps.is_empty());
    assert!(stride.threat_count >= 6);
    assert!(
        stride.categories_covered.len() >= 6,
        "stride_categories_covered alias must populate all 6 STRIDE categories, got: {:?}",
        stride.categories_covered
    );

    let mut bus = ObservationBus::new();
    let sig = emit_formal_signals_to_bus(&report, &mut bus, 1_760_000_000);
    assert_eq!(sig.source, SignalSource::FormalVerifier);
    assert_eq!(sig.kind, SignalKind::WatcherHeartbeat);
    assert_eq!(sig.severity, SignalSeverity::Info);
    let watch = bus.evaluate_mutual_watch(1_760_000_005);
    assert!(!watch.fail_closed_triggered);
    assert!(!watch.quarantine_required);
    assert_eq!(watch.minimum_posture, GraduatedKillLevel::Normal);

    // On-demand FormalVerifier must NOT trigger spurious WatcherDrift/Quarantine after 60s TTL
    let watch_later = bus.evaluate_mutual_watch(1_760_000_000 + 120);
    assert!(
        !watch_later.fail_closed_triggered,
        "on-demand FormalVerifier must not drift after 120s: {:?}",
        watch_later.stale_or_missing_watchers
    );
    assert!(!watch_later.quarantine_required);
    assert_eq!(watch_later.minimum_posture, GraduatedKillLevel::Normal);
}

#[test]
fn test_one_byte_proof_tamper_emits_critical_quarantine() {
    let tmp = TempWorkspace::new("proof_tamper");
    copy_clean_formal_workspace(tmp.root());

    let target = tmp.root().join("formal/dafny/NoBreakInNoBreakOut.dfy");
    let mut bytes = fs::read(&target).expect("read dafny file");
    let last = bytes.last_mut().expect("non-empty file");
    *last = if *last == b'\n' { b' ' } else { b'\n' };
    fs::write(&target, &bytes).expect("write tampered dafny file");

    let report = verify_formal_signals(&VerifySignalsRequest {
        live: false,
        provers: None,
        include_stride: true,
        timeout_secs: None,
        workspace_root: Some(tmp.root().to_path_buf()),
    });

    assert!(!report.passed);
    assert_eq!(report.overall_status, OverallSignalStatus::FailedTampered);
    assert_eq!(report.kill_level_floor, GraduatedKillLevel::Quarantine);
    assert!(report.provers.iter().any(|p| {
        p.prover == ProverId::Dafny && p.status == ProverSignalStatus::FailedTampered
    }));

    let mut bus = ObservationBus::new();
    let sig = emit_formal_signals_to_bus(&report, &mut bus, 1_760_000_010);
    assert_eq!(sig.source, SignalSource::FormalVerifier);
    assert_eq!(sig.kind, SignalKind::IntegrityTamper);
    assert_eq!(sig.severity, SignalSeverity::Critical);
    assert!(SignalSource::FormalVerifier.is_critical_control_plane());

    let watch = bus.evaluate_mutual_watch(1_760_000_011);
    assert!(watch.fail_closed_triggered);
    assert!(watch.quarantine_required);
    assert_eq!(watch.minimum_posture, GraduatedKillLevel::Quarantine);
}

#[test]
fn test_manifest_tamper_missing_and_extra_entry_rejected() {
    // 1. 1-byte tamper in proof_manifest.json
    let tmp1 = TempWorkspace::new("manifest_1byte");
    copy_clean_formal_workspace(tmp1.root());
    let mpath1 = tmp1.root().join("formal/proof_manifest.json");
    let mtext = fs::read_to_string(&mpath1).expect("read manifest");
    fs::write(&mpath1, format!("{mtext} ")).expect("tamper manifest");
    let rep1 = verify_formal_signals(&VerifySignalsRequest {
        workspace_root: Some(tmp1.root().to_path_buf()),
        ..VerifySignalsRequest::default()
    });
    assert!(!rep1.passed);
    assert!(!rep1.manifest_verified);
    assert_eq!(rep1.overall_status, OverallSignalStatus::FailedTampered);

    // 2. Missing entry in proof_manifest.json
    let tmp2 = TempWorkspace::new("manifest_missing");
    copy_clean_formal_workspace(tmp2.root());
    let mpath2 = tmp2.root().join("formal/proof_manifest.json");
    let mut parsed: ProofManifest =
        serde_json::from_str(&fs::read_to_string(&mpath2).expect("read")).expect("parse");
    parsed.entries.pop();
    fs::write(
        &mpath2,
        serde_json::to_string_pretty(&parsed).expect("serialize"),
    )
    .expect("write missing entry");
    let rep2 = verify_formal_signals(&VerifySignalsRequest {
        workspace_root: Some(tmp2.root().to_path_buf()),
        ..VerifySignalsRequest::default()
    });
    assert!(!rep2.passed);
    assert!(!rep2.manifest_verified);
    assert_eq!(rep2.overall_status, OverallSignalStatus::FailedTampered);

    // 3. Extra entry in proof_manifest.json
    let tmp3 = TempWorkspace::new("manifest_extra");
    copy_clean_formal_workspace(tmp3.root());
    let mpath3 = tmp3.root().join("formal/proof_manifest.json");
    let mut parsed3: ProofManifest =
        serde_json::from_str(&fs::read_to_string(&mpath3).expect("read")).expect("parse");
    let mut extra = parsed3.entries[0].clone();
    extra.path = "formal/extra_injected.lean".to_string();
    parsed3.entries.push(extra);
    fs::write(
        &mpath3,
        serde_json::to_string_pretty(&parsed3).expect("serialize"),
    )
    .expect("write extra entry");
    let rep3 = verify_formal_signals(&VerifySignalsRequest {
        workspace_root: Some(tmp3.root().to_path_buf()),
        ..VerifySignalsRequest::default()
    });
    assert!(!rep3.passed);
    assert!(!rep3.manifest_verified);
    assert_eq!(rep3.overall_status, OverallSignalStatus::FailedTampered);
}

#[test]
fn test_symlinked_oversized_and_non_utf8_files_fail_closed() {
    // 1. Oversized proof file (> 2 MiB)
    let tmp_big = TempWorkspace::new("oversized");
    copy_clean_formal_workspace(tmp_big.root());
    let big_target = tmp_big.root().join("formal/dafny/NoBreakInNoBreakOut.dfy");
    let big_buf = vec![b' '; (MAX_PROOF_FILE_BYTES as usize) + 128];
    fs::write(&big_target, big_buf).expect("write oversized file");
    let rep_big = verify_formal_signals(&VerifySignalsRequest {
        workspace_root: Some(tmp_big.root().to_path_buf()),
        ..VerifySignalsRequest::default()
    });
    assert!(!rep_big.passed);
    assert_eq!(rep_big.overall_status, OverallSignalStatus::FailedTampered);
    assert!(rep_big
        .artifacts
        .iter()
        .any(|a| a.path == "formal/dafny/NoBreakInNoBreakOut.dfy" && !a.size_valid));

    // 2. Non-UTF-8 proof file
    let tmp_utf8 = TempWorkspace::new("non_utf8");
    copy_clean_formal_workspace(tmp_utf8.root());
    let utf8_target = tmp_utf8.root().join("formal/fstar/NoBreakInNoBreakOut.fst");
    fs::write(&utf8_target, [0xFFu8, 0xFE, 0x00, 0x80]).expect("write invalid utf8");
    let rep_utf8 = verify_formal_signals(&VerifySignalsRequest {
        workspace_root: Some(tmp_utf8.root().to_path_buf()),
        ..VerifySignalsRequest::default()
    });
    assert!(!rep_utf8.passed);
    assert_eq!(rep_utf8.overall_status, OverallSignalStatus::FailedTampered);
    assert!(rep_utf8
        .artifacts
        .iter()
        .any(|a| a.path == "formal/fstar/NoBreakInNoBreakOut.fst" && !a.utf8_valid));

    // 3. Symlinked proof file and symlinked directory (when host OS permits symlink creation)
    let tmp_sym = TempWorkspace::new("symlink");
    copy_clean_formal_workspace(tmp_sym.root());
    let real_copy = tmp_sym.root().join("real_fst_copy.fst");
    let fst_path = tmp_sym.root().join("formal/fstar/NoBreakInNoBreakOut.fst");
    fs::copy(&fst_path, &real_copy).expect("copy real fst");
    fs::remove_file(&fst_path).expect("remove original fst");
    if create_file_symlink(&real_copy, &fst_path).is_ok() {
        let rep_sym = verify_formal_signals(&VerifySignalsRequest {
            workspace_root: Some(tmp_sym.root().to_path_buf()),
            ..VerifySignalsRequest::default()
        });
        assert!(!rep_sym.passed);
        assert_eq!(rep_sym.overall_status, OverallSignalStatus::FailedTampered);
        assert!(rep_sym
            .artifacts
            .iter()
            .any(|a| a.path == "formal/fstar/NoBreakInNoBreakOut.fst" && a.symlink_rejected));
    }

    let tmp_dir_sym = TempWorkspace::new("dir_symlink");
    copy_clean_formal_workspace(tmp_dir_sym.root());
    let moved_dafny = tmp_dir_sym.root().join("moved_dafny");
    let dafny_dir = tmp_dir_sym.root().join("formal/dafny");
    fs::rename(&dafny_dir, &moved_dafny).expect("move dafny dir");
    if create_dir_symlink(&moved_dafny, &dafny_dir).is_ok() {
        let rep_dsym = verify_formal_signals(&VerifySignalsRequest {
            workspace_root: Some(tmp_dir_sym.root().to_path_buf()),
            ..VerifySignalsRequest::default()
        });
        assert!(!rep_dsym.passed);
        assert_eq!(rep_dsym.overall_status, OverallSignalStatus::FailedTampered);
        assert!(rep_dsym
            .artifacts
            .iter()
            .any(|a| a.path == "formal/dafny/NoBreakInNoBreakOut.dfy" && a.symlink_rejected));
    }
}

#[test]
fn test_escape_hatch_injection_rejected_and_benign_comments_and_axiomaudit_pass() {
    // 1. Direct scanner negative controls (must reject real escapes)
    assert!(!scan_proof_source_for_escapes("theorem t : True := by sorry", "lean4").is_empty());
    assert!(!scan_proof_source_for_escapes("Theorem t : True. Admitted.", "rocq").is_empty());
    assert!(!scan_proof_source_for_escapes("method M() { assume false; }", "dafny").is_empty());
    assert!(!scan_proof_source_for_escapes("let bad () = admit()", "fstar").is_empty());
    assert!(
        !scan_proof_source_for_escapes("axiomatization bad :: \"bool\"", "isabelle").is_empty()
    );
    assert!(
        !scan_proof_source_for_escapes("#[verifier::external_body]\nfn bad() {}", "verus")
            .is_empty()
    );
    assert!(!scan_proof_source_for_escapes("#[kani::stub(a, b)]", "kani").is_empty());
    assert!(!scan_proof_source_for_escapes("pub unsafe fn pwn() {}", "rust_kernel").is_empty());

    // Challenger string-state parser edge cases: r"\" + unsafe, '"' + unsafe, Dafny @"C:\" + assume
    assert!(
        !scan_proof_source_for_escapes("let s = r\"\\\"; unsafe {}", "rust_kernel").is_empty(),
        "Rust raw string r\"\\\" must close at second quote so trailing unsafe is caught"
    );
    assert!(
        !scan_proof_source_for_escapes("let c = '\"'; unsafe {}", "verus").is_empty(),
        "Rust char literal '\"' must not open a string so trailing unsafe is caught"
    );
    assert!(
        !scan_proof_source_for_escapes("var p := @\"C:\\\"; assume false;", "dafny").is_empty(),
        "Dafny verbatim string @\"C:\\\" must close at second quote so trailing assume is caught"
    );
    assert!(
        scan_proof_source_for_escapes("var q := @\"C:\\\"\"assume false;\"\"\";", "dafny")
            .is_empty(),
        "Dafny verbatim string escaped \"\" must keep assume false; inside literal"
    );
    assert!(
        scan_proof_source_for_escapes("fn f<'a>(_x: &'a str) { let c = '\"'; }", "rust_kernel")
            .is_empty(),
        "Rust lifetimes and char literal '\"' without unsafe must pass cleanly"
    );

    // 2. Direct scanner positive controls (must pass AxiomAudit, comments, strings, raw strings, cartouches)
    let clean_lean = r#"
        /- nested /- sorry axiom native_decide -/ still comment opaque -/
        -- line comment with sorry, partial, unsafe, #eval
        import AgentOctopusFormal.AxiomAudit
        def AxiomAuditSummary : String := "sorry axiom unsafe #eval"
        theorem ok : True := trivial
    "#;
    assert!(
        scan_proof_source_for_escapes(clean_lean, "lean4").is_empty(),
        "clean Lean with comments/strings/AxiomAudit must pass: {:?}",
        scan_proof_source_for_escapes(clean_lean, "lean4")
    );

    let clean_rust = r####"
        #![forbid(unsafe_code)]
        /* nested /* unsafe fn todo!() admit() kani::stub */ still comment */
        // verifier::external_body assume()
        pub const DOC: &str = "unsafe fn todo!()";
        pub const RAW: &str = r#"unsafe fn raw_escape() { todo!() }"#;
        pub fn safe_step() -> bool { true }
    "####;
    assert!(
        scan_proof_source_for_escapes(clean_rust, "verus").is_empty(),
        "clean Verus/Rust with comments/raw strings/#![forbid(unsafe_code)] must pass: {:?}",
        scan_proof_source_for_escapes(clean_rust, "verus")
    );

    let clean_isabelle = r#"
        theory Clean
          imports Main
        begin
        section \<open>Discussion of sorry \<open>nested oops\<close> and axiomatization\<close>
        (* (* nested sorry *) *)
        lemma ok: "True"
        proof
          assume "True"
          then show "True" by simp
        qed
        end
    "#;
    assert!(
        scan_proof_source_for_escapes(clean_isabelle, "isabelle").is_empty(),
        "clean Isabelle with cartouches and Isar assume must pass: {:?}",
        scan_proof_source_for_escapes(clean_isabelle, "isabelle")
    );

    let stripped = strip_comments_and_strings_for_scan(clean_lean, "lean4");
    assert!(!stripped.contains("native_decide"));
    assert!(stripped.contains("AxiomAuditSummary"));

    // 3. End-to-end workspace injection of `sorry` sets zero_escapes = false and FAILED_TAMPERED
    let tmp = TempWorkspace::new("escape_inject");
    copy_clean_formal_workspace(tmp.root());
    let lean_file = tmp
        .root()
        .join("formal/AgentOctopusFormal/NoBreakInNoBreakOutSignals.lean");
    let mut lean_src = fs::read_to_string(&lean_file).expect("read lean");
    lean_src.push_str("\ntheorem injected_hole : False := by sorry\n");
    fs::write(&lean_file, lean_src).expect("write injected lean");

    let report = verify_formal_signals(&VerifySignalsRequest {
        workspace_root: Some(tmp.root().to_path_buf()),
        ..VerifySignalsRequest::default()
    });
    assert!(!report.passed);
    assert!(!report.zero_escapes);
    assert_eq!(report.overall_status, OverallSignalStatus::FailedTampered);
    assert!(report
        .provers
        .iter()
        .any(|p| p.prover == ProverId::Lean4 && p.escape_count >= 1));
}

#[test]
fn test_absent_prover_honesty_and_live_timeout_or_failure() {
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));

    // 1. Missing fixed-root binary in live mode MUST report PROVER_NOT_PROVISIONED (never PROVED_LIVE)
    let mut missing_override = TrustedProverDiscovery {
        docker_override: Some(None),
        bend_override: Some(None),
        ..TrustedProverDiscovery::default()
    };
    for p in ProverId::ALL {
        missing_override.binary_overrides.insert(p, None);
    }

    let absent_report = verify_formal_signals_with_options(
        &VerifySignalsRequest {
            live: true,
            provers: None,
            include_stride: true,
            timeout_secs: Some(5),
            workspace_root: Some(repo_root.clone()),
        },
        Some(&missing_override),
    );
    assert!(absent_report.passed);
    assert_eq!(
        absent_report.overall_status,
        OverallSignalStatus::ManifestVerifiedPartial
    );
    assert_eq!(absent_report.provers.len(), 9);
    for entry in &absent_report.provers {
        assert_eq!(
            entry.status,
            ProverSignalStatus::ProverNotProvisioned,
            "absent prover {:?} must honestly report PROVER_NOT_PROVISIONED",
            entry.prover
        );
        assert!(!entry.provisioned);
    }

    // 2. Failing live command MUST return FAILED_TAMPERED
    #[cfg(windows)]
    let (fail_bin, fail_args, sleep_bin, sleep_args) = (
        PathBuf::from(r"C:\Windows\System32\cmd.exe"),
        vec!["/c".to_string(), "exit 1".to_string()],
        PathBuf::from(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"),
        vec![
            "-NoProfile".to_string(),
            "-Command".to_string(),
            "Start-Sleep -Seconds 15".to_string(),
        ],
    );
    #[cfg(not(windows))]
    let (fail_bin, fail_args, sleep_bin, sleep_args) = (
        PathBuf::from("/bin/sh"),
        vec!["-c".to_string(), "exit 1".to_string()],
        PathBuf::from("/bin/sh"),
        vec!["-c".to_string(), "sleep 15".to_string()],
    );

    if fail_bin.is_file() {
        let mut fail_override = TrustedProverDiscovery::default();
        fail_override
            .binary_overrides
            .insert(ProverId::Dafny, Some(fail_bin));
        fail_override
            .arg_overrides
            .insert(ProverId::Dafny, fail_args);
        let fail_rep = verify_formal_signals_with_options(
            &VerifySignalsRequest {
                live: true,
                provers: Some(vec![ProverId::Dafny]),
                include_stride: false,
                timeout_secs: Some(5),
                workspace_root: Some(repo_root.clone()),
            },
            Some(&fail_override),
        );
        assert!(!fail_rep.passed);
        assert_eq!(fail_rep.overall_status, OverallSignalStatus::FailedTampered);
        assert_eq!(
            fail_rep.provers[0].status,
            ProverSignalStatus::FailedTampered
        );
    }

    if sleep_bin.is_file() {
        // 3. Timed-out live prover MUST kill child process and mark FAILED_TAMPERED
        let mut timeout_override = TrustedProverDiscovery::default();
        timeout_override
            .binary_overrides
            .insert(ProverId::Dafny, Some(sleep_bin));
        timeout_override
            .arg_overrides
            .insert(ProverId::Dafny, sleep_args);
        let timeout_rep = verify_formal_signals_with_options(
            &VerifySignalsRequest {
                live: true,
                provers: Some(vec![ProverId::Dafny]),
                include_stride: false,
                timeout_secs: Some(5),
                workspace_root: Some(repo_root),
            },
            Some(&timeout_override),
        );
        assert!(!timeout_rep.passed);
        assert_eq!(
            timeout_rep.overall_status,
            OverallSignalStatus::FailedTampered
        );
        assert_eq!(
            timeout_rep.provers[0].status,
            ProverSignalStatus::FailedTampered
        );
        assert!(timeout_rep.provers[0].detail.contains("Timed out"));
    }
}

#[test]
fn test_cross_os_root_resolution_and_harness_kernel_coupling_parity() {
    // 1. Cross-OS root fallback resolves bundle under exe_dir/../Resources when workspace is empty
    let bundle_tmp = TempWorkspace::new("bundle_fallback");
    let resources_dir = bundle_tmp.root().join("Contents").join("Resources");
    let macos_exe = bundle_tmp
        .root()
        .join("Contents")
        .join("MacOS")
        .join("octopus");
    fs::create_dir_all(macos_exe.parent().expect("exe parent")).expect("create MacOS dir");
    copy_clean_formal_workspace(&resources_dir);

    let empty_ws = TempWorkspace::new("empty_ws");
    let resolved = resolve_formal_root_with_exe(empty_ws.root(), Some(&macos_exe));
    assert_eq!(resolved, resources_dir);

    // Explicit workspace containing formal/ returns itself (so tampering fails closed)
    let explicit_ws = TempWorkspace::new("explicit_ws");
    fs::create_dir_all(explicit_ws.root().join("formal")).expect("create formal dir");
    let resolved_explicit = resolve_formal_root_with_exe(explicit_ws.root(), Some(&macos_exe));
    assert_eq!(resolved_explicit, explicit_ws.root());

    // 2. GraduatedKillLevel <-> KernelKillLevel rank parity
    for lvl in GraduatedKillLevel::ALL {
        let k: KernelKillLevel = lvl.into();
        assert_eq!(lvl.rank(), kill_level_rank(k));
        assert_eq!(GraduatedKillLevel::from(k), lvl);
    }

    // 3. AgentHarness coupled to Rust kernel and formal signals gate:
    // Clean workspace permits benign read & updates kernel_state spend_used
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let mut clean_harness = AgentHarness::new(HarnessConfig {
        workspace_root: repo_root,
        max_steps: 8,
        ..HarnessConfig::default()
    });
    let d_ok = clean_harness.evaluate_step_at(
        HarnessAction::FileRead {
            path: "README.md".to_string(),
            content_sample: None,
            is_untrusted_child: false,
        },
        1_760_000_000,
    );
    assert!(d_ok.allowed);
    assert_eq!(clean_harness.kernel_state().spend_used, 1);
    assert!(clean_harness.kernel_state().manifest_verified);

    // Tampered formal workspace trips KillSwitch & latches kernel Quarantine
    let tampered_ws = TempWorkspace::new("harness_tampered");
    copy_clean_formal_workspace(tampered_ws.root());
    fs::write(
        tampered_ws
            .root()
            .join("formal/dafny/NoBreakInNoBreakOut.dfy"),
        "method Broken() { assume false; }\n",
    )
    .expect("tamper dafny");

    let mut tampered_harness = AgentHarness::new(HarnessConfig {
        workspace_root: tampered_ws.root().to_path_buf(),
        max_steps: 8,
        ..HarnessConfig::default()
    });
    let d_tamper = tampered_harness.evaluate_step_at(
        HarnessAction::FileRead {
            path: "README.md".to_string(),
            content_sample: None,
            is_untrusted_child: false,
        },
        1_760_000_001,
    );
    assert!(!d_tamper.allowed);
    assert_eq!(d_tamper.verdict, HarnessVerdictKind::Quarantine);
    assert!(d_tamper.killswitch_tripped);
    assert!(d_tamper
        .triggered_guards
        .iter()
        .any(|g| g == "FORMAL_SIGNALS_GATE_FAILED"));
    assert_eq!(
        tampered_harness.kernel_state().kill_level,
        KernelKillLevel::Quarantine
    );
    assert!(!tampered_harness.kernel_state().manifest_verified);
}
