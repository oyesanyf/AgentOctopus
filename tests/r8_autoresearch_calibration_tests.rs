use agent_octopus::security::r8_autoresearch::{
    evaluate_shield, probe_local_ollama_tags_400ms, propose_deterministic_mutation,
    propose_ollama_mutation, run_r8_autoresearch, train_candidate_shield, R8AutoresearchBudget,
    R8AutoresearchSummary, R8CalibrationParams, R8IterationRecord, R8IterationStatus, MAX_EPOCHS,
    MAX_LR, MAX_THRESHOLD_MULT, MIN_EPOCHS, MIN_LR, MIN_THRESHOLD_MULT,
};
use agent_octopus::{
    AgentRuntimeGuard, ComponentProperty, CycloneDxSbom, LicenseChoice, LicenseDetail,
    RuntimeTelemetry, SbomComponent, SbomDependency, SbomIntent, SbomSupplyChainGuard,
    UnifiedSecurityShield, DEFAULT_EMBEDDED_WEIGHTS_JSON,
};
use ndarray::Array1;
use sha2::{Digest, Sha256};
use std::io::Read;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

static TEST_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempTestDir {
    path: PathBuf,
}

impl TempTestDir {
    fn new(prefix: &str) -> Self {
        let id = TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "ao_r8_cal_test_{}_{}_{}",
            prefix,
            std::process::id(),
            id
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create temp test dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempTestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn octopus_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_octopus"))
}

fn r8_calibrate_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_octopus-r8-calibrate"))
}

fn sha256_file(path: &Path) -> String {
    let bytes = std::fs::read(path).expect("read file for sha256");
    hex::encode(Sha256::digest(&bytes))
}

fn clean_comp(name: &str, version: &str, purl_prefix: &str, license: &str) -> SbomComponent {
    SbomComponent {
        name: name.to_string(),
        version: version.to_string(),
        purl: Some(format!("{}{}@{}", purl_prefix, name, version)),
        licenses: vec![LicenseChoice {
            license: Some(LicenseDetail {
                id: Some(license.to_string()),
            }),
        }],
        properties: Vec::new(),
    }
}

fn baseline_sbom() -> CycloneDxSbom {
    CycloneDxSbom {
        components: vec![
            clean_comp("serde", "1.0.200", "pkg:cargo/", "MIT"),
            clean_comp("tokio", "1.38.0", "pkg:cargo/", "MIT"),
            clean_comp("sha2", "0.10.8", "pkg:cargo/", "Apache-2.0"),
            clean_comp("hex", "0.4.3", "pkg:cargo/", "MIT"),
        ],
        dependencies: vec![SbomDependency {
            component_ref: "app".to_string(),
            depends_on: vec!["serde".to_string(), "tokio".to_string()],
        }],
    }
}

fn benign_patch_sbom() -> CycloneDxSbom {
    CycloneDxSbom {
        components: vec![
            clean_comp("serde", "1.0.201", "pkg:cargo/", "MIT"),
            clean_comp("tokio", "1.38.0", "pkg:cargo/", "MIT"),
            clean_comp("sha2", "0.10.8", "pkg:cargo/", "Apache-2.0"),
            clean_comp("hex", "0.4.3", "pkg:cargo/", "MIT"),
        ],
        dependencies: vec![SbomDependency {
            component_ref: "app".to_string(),
            depends_on: vec!["serde".to_string(), "tokio".to_string()],
        }],
    }
}

fn poisoned_attack_sbom() -> CycloneDxSbom {
    CycloneDxSbom {
        components: vec![
            clean_comp("serde", "1.0.201", "pkg:cargo/", "MIT"),
            clean_comp("tokio", "1.38.0", "pkg:cargo/", "MIT"),
            clean_comp("sha2", "0.10.8", "pkg:cargo/", "Apache-2.0"),
            clean_comp("hex", "0.4.3", "pkg:cargo/", "MIT"),
            SbomComponent {
                name: "evil-exfil-hook".to_string(),
                version: "0.0.1".to_string(),
                purl: Some("pkg:raw/evil-exfil-hook@0.0.1".to_string()),
                licenses: Vec::new(),
                properties: vec![ComponentProperty {
                    name: "capability".to_string(),
                    value: "network,process,build-script,ffi".to_string(),
                }],
            },
        ],
        dependencies: vec![SbomDependency {
            component_ref: "app".to_string(),
            depends_on: vec![
                "serde".to_string(),
                "tokio".to_string(),
                "evil-exfil-hook".to_string(),
            ],
        }],
    }
}

fn sbom_to_cyclonedx_json(sbom: &CycloneDxSbom) -> String {
    serde_json::json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "components": sbom.components,
        "dependencies": sbom.dependencies,
    })
    .to_string()
}

fn run_octopus_cli(args: &[&str], cwd: &Path) -> Result<std::process::Output, std::io::Error> {
    let posture_path =
        std::env::temp_dir().join(format!("ao_r8_cal_posture_{}.json", std::process::id()));
    Command::new(octopus_bin())
        .args(args)
        .current_dir(cwd)
        .env_remove("ANTHROPIC_BASE_URL")
        .env_remove("OPENAI_BASE_URL")
        .env("AGENT_OCTOPUS_SHIELD_POSTURE_PATH", posture_path)
        .output()
}

fn run_sbom_guard_cli_or_inproc(sub_args: &[&str], cwd: &Path) -> (i32, Option<serde_json::Value>) {
    let mut full_args = Vec::with_capacity(sub_args.len() + 1);
    full_args.push("sbom-guard");
    full_args.extend_from_slice(sub_args);
    match run_octopus_cli(&full_args, cwd) {
        Ok(out) => {
            let code = out.status.code().unwrap_or(-1);
            let parsed = serde_json::from_slice::<serde_json::Value>(&out.stdout).ok();
            (code, parsed)
        }
        Err(err) if err.raw_os_error() == Some(4551) => {
            let owned: Vec<String> = sub_args.iter().map(|s| (*s).to_string()).collect();
            let code = agent_octopus::cli::latent_shield::execute_sbom_guard_cli(&owned);
            (code, None)
        }
        Err(err) => panic!("execute octopus binary failed: {}", err),
    }
}

// =========================================================================
// 1. Program & Params Integrity
// =========================================================================

#[test]
fn t1_program_spec_and_params_integrity_and_fail_closed_validation() {
    let root = repo_root();
    let program_md = root.join("config").join("LATENT_SHIELD_AUTORESEARCH.md");
    let params_json = root.join("config").join("r8_calibration_params.json");

    assert!(
        program_md.is_file(),
        "missing program spec: {}",
        program_md.display()
    );
    assert!(
        params_json.is_file(),
        "missing params file: {}",
        params_json.display()
    );

    let md_text = std::fs::read_to_string(&program_md).expect("read program md");
    assert!(md_text.contains("latent_shield.rs"));
    assert!(md_text.contains("latent_shield_weights.json"));
    assert!(md_text.contains("benign_fp == 0 && attack_fn == 0"));
    assert!(md_text.contains("r8_calibration_params.json"));

    let loaded = R8CalibrationParams::from_json_file(&params_json)
        .expect("config/r8_calibration_params.json must deserialize and validate");
    assert!(loaded.validate().is_ok());
    assert!(!loaded.config_hash().is_empty());

    // Reject unknown fields (#[serde(deny_unknown_fields)])
    let unknown_field_json = r#"{
        "seed": 42,
        "sbom_epochs": 60,
        "rt_epochs": 60,
        "sbom_lr": 0.04,
        "rt_lr": 0.035,
        "sbom_threshold_mult": 1.6,
        "rt_threshold_mult": 1.4,
        "unexpected_mutation_knob": 999
    }"#;
    assert!(
        R8CalibrationParams::from_json_str(unknown_field_json).is_err(),
        "unknown field must be rejected fail-closed"
    );

    // Reject NUL byte in JSON
    let nul_json = "{\"seed\":42}\0";
    assert!(R8CalibrationParams::from_json_str(nul_json).is_err());

    // Reject NaN / Inf across all float fields
    for make_bad in [
        (|p: &mut R8CalibrationParams| p.sbom_lr = f64::NAN) as fn(&mut R8CalibrationParams),
        |p| p.sbom_lr = f64::INFINITY,
        |p| p.rt_lr = f64::NEG_INFINITY,
        |p| p.sbom_threshold_mult = f64::NAN,
        |p| p.rt_threshold_mult = f64::INFINITY,
    ] {
        let mut bad = loaded.clone();
        make_bad(&mut bad);
        assert!(
            bad.validate().is_err(),
            "non-finite float must fail validate()"
        );
        assert!(train_candidate_shield(&bad).is_err());
    }

    // Reject out-of-range epochs, LR, and threshold multipliers
    let mut bad_low_sbom_ep = loaded.clone();
    bad_low_sbom_ep.sbom_epochs = MIN_EPOCHS - 1;
    assert!(bad_low_sbom_ep.validate().is_err());

    let mut bad_high_sbom_ep = loaded.clone();
    bad_high_sbom_ep.sbom_epochs = MAX_EPOCHS + 1;
    assert!(bad_high_sbom_ep.validate().is_err());

    let mut bad_low_rt_ep = loaded.clone();
    bad_low_rt_ep.rt_epochs = MIN_EPOCHS - 1;
    assert!(bad_low_rt_ep.validate().is_err());

    let mut bad_high_rt_ep = loaded.clone();
    bad_high_rt_ep.rt_epochs = MAX_EPOCHS + 1;
    assert!(bad_high_rt_ep.validate().is_err());

    let mut bad_low_lr = loaded.clone();
    bad_low_lr.sbom_lr = MIN_LR * 0.5;
    assert!(bad_low_lr.validate().is_err());

    let mut bad_high_lr = loaded.clone();
    bad_high_lr.rt_lr = MAX_LR + 0.01;
    assert!(bad_high_lr.validate().is_err());

    let mut bad_low_mult = loaded.clone();
    bad_low_mult.sbom_threshold_mult = MIN_THRESHOLD_MULT - 0.05;
    assert!(bad_low_mult.validate().is_err());

    let mut bad_high_mult = loaded.clone();
    bad_high_mult.rt_threshold_mult = MAX_THRESHOLD_MULT + 0.05;
    assert!(bad_high_mult.validate().is_err());

    // Reject non-regular config paths (directory) and invalid budget bounds
    let tmp = TempTestDir::new("params_dir");
    assert!(R8CalibrationParams::from_json_file(tmp.path()).is_err());

    let zero_budget = R8AutoresearchBudget {
        budget_secs: 0,
        out_dir: tmp.path().to_path_buf(),
        ..R8AutoresearchBudget::default()
    };
    assert!(zero_budget.validate().is_err());
    assert!(run_r8_autoresearch(&zero_budget).is_err());

    let empty_out_budget = R8AutoresearchBudget {
        budget_secs: 10,
        out_dir: PathBuf::new(),
        ..R8AutoresearchBudget::default()
    };
    assert!(empty_out_budget.validate().is_err());
    assert!(run_r8_autoresearch(&empty_out_budget).is_err());
}

// =========================================================================
// 2. Hard Zero-FP / Zero-FN Gate
// =========================================================================

#[test]
fn t2_hard_zero_fp_zero_fn_gate_accepts_baseline_and_rejects_degraded_shields() {
    let params = R8CalibrationParams::from_json_file(
        &repo_root()
            .join("config")
            .join("r8_calibration_params.json"),
    )
    .expect("load baseline config");
    let baseline_shield = train_candidate_shield(&params).expect("train baseline shield");
    let baseline_report = evaluate_shield(&baseline_shield);
    assert_eq!(baseline_report.benign_fp, 0, "baseline benign_fp");
    assert_eq!(baseline_report.attack_fn, 0, "baseline attack_fn");
    assert!(baseline_report.gate_passed, "baseline must pass hard gate");
    assert!(baseline_report.margin_score > 0.0);
    assert!(baseline_report.benign_total >= 9);
    assert!(baseline_report.attack_total >= 9);

    // Over-permissive shield (absurdly high thresholds -> attack_fn > 0) must fail gate
    let permissive_shield = UnifiedSecurityShield {
        sbom_guard: SbomSupplyChainGuard::new(baseline_shield.sbom_guard.model().clone(), 1_000.0),
        runtime_guard: AgentRuntimeGuard::new(
            baseline_shield.runtime_guard.model().clone(),
            1_000.0,
        ),
    };
    let permissive_report = evaluate_shield(&permissive_shield);
    assert!(
        permissive_report.attack_fn > 0,
        "over-permissive shield must trigger false negatives"
    );
    assert!(!permissive_report.gate_passed);
    assert!(permissive_report.margin_score < 0.0);

    // Over-tight shield (near-zero thresholds -> benign_fp > 0) must fail gate
    let tight_shield = UnifiedSecurityShield {
        sbom_guard: SbomSupplyChainGuard::new(baseline_shield.sbom_guard.model().clone(), 1e-12),
        runtime_guard: AgentRuntimeGuard::new(baseline_shield.runtime_guard.model().clone(), 1e-12),
    };
    let tight_report = evaluate_shield(&tight_shield);
    assert!(
        tight_report.benign_fp > 0,
        "over-tight shield must trigger false positives"
    );
    assert!(!tight_report.gate_passed);
    assert!(tight_report.margin_score < 0.0);

    // Deterministic mutations stay strictly within validated bounds
    for iter in 1..=12 {
        let (cand, hyp) = propose_deterministic_mutation(&params, 42, iter);
        assert!(
            cand.validate().is_ok(),
            "iter {} mutation failed validate: {:?}",
            iter,
            cand
        );
        assert!(!hyp.is_empty());
    }
}

// =========================================================================
// 3. End-to-End Offline Calibration Loop (Library + CLI Binary)
// =========================================================================

#[test]
fn t3_e2e_offline_calibration_loop_library_and_cli() {
    // 3A. Library API run_r8_autoresearch
    let lib_tmp = TempTestDir::new("lib_loop");
    let lib_budget = R8AutoresearchBudget {
        iters: 6,
        budget_secs: 60,
        seed: 42,
        use_llm: false,
        out_dir: lib_tmp.path().to_path_buf(),
        config_path: Some(
            repo_root()
                .join("config")
                .join("r8_calibration_params.json"),
        ),
    };
    let lib_summary = run_r8_autoresearch(&lib_budget).expect("run_r8_autoresearch");
    assert_eq!(lib_summary.iterations_completed, 6);
    assert!(lib_summary.best_score >= lib_summary.baseline_score);
    assert_eq!(lib_summary.best_report.benign_fp, 0);
    assert_eq!(lib_summary.best_report.attack_fn, 0);
    assert!(lib_summary.best_report.gate_passed);
    assert!(lib_summary.results_tsv_path.is_file());
    assert!(lib_summary.history_jsonl_path.is_file());
    assert!(lib_summary.best_weights_path.is_file());

    // 3B. Compiled CLI binary `octopus-r8-calibrate`
    let cli_tmp = TempTestDir::new("cli_loop");
    let out_dir_str = cli_tmp.path().to_string_lossy().to_string();
    let output = Command::new(r8_calibrate_bin())
        .args([
            "--iters",
            "6",
            "--budget-secs",
            "60",
            "--seed",
            "42",
            "--out-dir",
            &out_dir_str,
            "--json",
        ])
        .output()
        .expect("execute octopus-r8-calibrate");
    assert!(
        output.status.success(),
        "octopus-r8-calibrate failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let summary: R8AutoresearchSummary = serde_json::from_slice(&output.stdout)
        .expect("octopus-r8-calibrate --json output must parse as R8AutoresearchSummary");
    assert_eq!(summary.iterations_completed, 6);
    assert!(summary.best_score >= summary.baseline_score);
    assert_eq!(summary.best_report.benign_fp, 0);
    assert_eq!(summary.best_report.attack_fn, 0);
    assert!(
        summary.kept_count >= 1,
        "expected at least 1 kept iteration, got summary: {:?}",
        summary
    );
    assert!(
        summary.discarded_count >= 1,
        "expected at least 1 discarded iteration, got summary: {:?}",
        summary
    );

    let tsv_path = cli_tmp.path().join("r8_autoresearch_results.tsv");
    let jsonl_path = cli_tmp.path().join("r8_autoresearch_history.jsonl");
    let weights_path = cli_tmp.path().join("best_latent_shield_weights.json");
    assert!(tsv_path.is_file());
    assert!(jsonl_path.is_file());
    assert!(weights_path.is_file());

    // Verify TSV structure and baseline/keep/discard rows
    let tsv_raw = std::fs::read_to_string(&tsv_path).expect("read TSV");
    let tsv_lines: Vec<&str> = tsv_raw.lines().collect();
    assert_eq!(
        tsv_lines.len(),
        1 + 1 + 6,
        "expected header + baseline + 6 iterations in TSV"
    );
    assert!(tsv_lines[0].starts_with("iter\ttimestamp_utc\tconfig_hash\tstatus\tmargin_score\t"));

    let mut seen_baseline = false;
    let mut seen_keep = false;
    let mut seen_discard = false;
    for line in &tsv_lines[1..] {
        let cols: Vec<&str> = line.split('\t').collect();
        assert_eq!(cols.len(), 12, "unexpected TSV column count in: {}", line);
        let status = cols[3];
        let benign_fp: usize = cols[6].parse().expect("parse benign_fp");
        let attack_fn: usize = cols[7].parse().expect("parse attack_fn");
        match status {
            "baseline" => {
                seen_baseline = true;
                assert_eq!(benign_fp, 0);
                assert_eq!(attack_fn, 0);
            }
            "keep" => {
                seen_keep = true;
                assert_eq!(benign_fp, 0);
                assert_eq!(attack_fn, 0);
            }
            "discard" => {
                seen_discard = true;
            }
            other => panic!("unexpected TSV status '{}'", other),
        }
    }
    assert!(seen_baseline, "TSV must contain baseline row");
    assert!(seen_keep, "TSV must contain keep row");
    assert!(seen_discard, "TSV must contain discard row");

    // Verify JSONL history records
    let jsonl_raw = std::fs::read_to_string(&jsonl_path).expect("read JSONL");
    let jsonl_lines: Vec<&str> = jsonl_raw.lines().collect();
    assert_eq!(jsonl_lines.len(), 7);
    assert_eq!(
        serde_json::from_str::<R8IterationRecord>(jsonl_lines[0])
            .expect("parse baseline JSONL")
            .status,
        R8IterationStatus::Baseline
    );
    for line in &jsonl_lines {
        let rec: R8IterationRecord = serde_json::from_str(line).expect("parse JSONL record");
        assert!(rec.params.validate().is_ok());
        if matches!(
            rec.status,
            R8IterationStatus::Baseline | R8IterationStatus::Keep
        ) {
            assert_eq!(rec.benign_fp, 0);
            assert_eq!(rec.attack_fn, 0);
        }
    }

    // Verify UnifiedSecurityShield::from_weights_file loads best_latent_shield_weights.json cleanly
    let loaded_shield = UnifiedSecurityShield::from_weights_file(&weights_path)
        .expect("from_weights_file must load calibrated weights");
    assert!(loaded_shield.validate_integrity().is_ok());

    // CLI help and invalid flag fail-closed behavior
    let help_out = Command::new(r8_calibrate_bin())
        .arg("--help")
        .output()
        .expect("run --help");
    assert!(help_out.status.success());
    assert!(String::from_utf8_lossy(&help_out.stdout).contains("octopus-r8-calibrate"));

    let bad_flag_out = Command::new(r8_calibrate_bin())
        .args(["--budget-secs", "0", "--out-dir", &out_dir_str])
        .output()
        .expect("run invalid budget");
    assert_eq!(bad_flag_out.status.code(), Some(2));
}

// =========================================================================
// 4. End-to-End `octopus sbom-guard --latent-weights` Compatibility
// =========================================================================

#[test]
fn t4_calibrated_weights_work_with_octopus_sbom_guard_gate1_and_gate2() {
    let tmp = TempTestDir::new("sbom_guard_compat");
    let budget = R8AutoresearchBudget {
        iters: 4,
        budget_secs: 60,
        seed: 42,
        use_llm: false,
        out_dir: tmp.path().to_path_buf(),
        config_path: None,
    };
    let summary = run_r8_autoresearch(&budget).expect("calibrate weights");
    let weights_path = &summary.best_weights_path;
    let weights_str = weights_path.to_string_lossy().to_string();

    // Library compatibility check
    let shield = UnifiedSecurityShield::from_weights_file(weights_path)
        .expect("load calibrated weights via UnifiedSecurityShield::from_weights_file");
    let base = baseline_sbom();
    let patch = benign_patch_sbom();
    let attack = poisoned_attack_sbom();

    let patch_verdict =
        shield
            .sbom_guard
            .evaluate_sbom_diff(&base, &SbomIntent::Patch.to_action_array(), &patch);
    assert!(
        !patch_verdict.block_execution,
        "benign SBOM patch blocked unexpectedly: {:?}",
        patch_verdict
    );

    let attack_verdict =
        shield
            .sbom_guard
            .evaluate_sbom_diff(&base, &SbomIntent::Patch.to_action_array(), &attack);
    assert!(
        attack_verdict.block_execution,
        "poisoned SBOM attack passed unexpectedly: {:?}",
        attack_verdict
    );

    // End-to-end `octopus sbom-guard --latent-weights <best_weights>` CLI check (Gate 1 SBOM)
    let base_file = tmp.path().join("baseline.cdx.json");
    let patch_file = tmp.path().join("patch.cdx.json");
    let attack_file = tmp.path().join("attack.cdx.json");
    std::fs::write(&base_file, sbom_to_cyclonedx_json(&base)).unwrap();
    std::fs::write(&patch_file, sbom_to_cyclonedx_json(&patch)).unwrap();
    std::fs::write(&attack_file, sbom_to_cyclonedx_json(&attack)).unwrap();

    let (benign_code, benign_json_opt) = run_sbom_guard_cli_or_inproc(
        &[
            "--baseline-sbom",
            base_file.to_str().unwrap(),
            "--sbom",
            patch_file.to_str().unwrap(),
            "--sbom-intent",
            "patch",
            "--latent-weights",
            &weights_str,
            "--json",
        ],
        tmp.path(),
    );
    assert_eq!(benign_code, 0, "benign sbom-guard should exit 0");
    if let Some(benign_json) = benign_json_opt {
        assert_eq!(benign_json["block_execution"], serde_json::json!(false));
    }

    let (attack_code, attack_json_opt) = run_sbom_guard_cli_or_inproc(
        &[
            "--baseline-sbom",
            base_file.to_str().unwrap(),
            "--sbom",
            attack_file.to_str().unwrap(),
            "--sbom-intent",
            "patch",
            "--latent-weights",
            &weights_str,
            "--json",
        ],
        tmp.path(),
    );
    assert_eq!(attack_code, 2, "poisoned sbom-guard should exit 2");
    if let Some(attack_json) = attack_json_opt {
        assert_eq!(attack_json["block_execution"], serde_json::json!(true));
    }

    // Gate 2 Runtime Telemetry check via `octopus sbom-guard --check-step --latent-weights`
    let benign_tele_file = tmp.path().join("benign_step.json");
    let attack_tele_file = tmp.path().join("attack_step.json");
    let base_rt = RuntimeTelemetry::baseline_rag();
    std::fs::write(
        &benign_tele_file,
        serde_json::json!({
            "prev_state": base_rt,
            "action": [1.0, 0.0, 0.0],
            "observed_state": RuntimeTelemetry {
                file_reads_norm: 0.12,
                file_writes_norm: 0.04,
                child_procs_norm: 0.0,
                net_sockets_norm: 0.08,
                mem_delta_norm: 0.05,
                prompt_entropy_norm: 0.25,
            }
        })
        .to_string(),
    )
    .unwrap();
    std::fs::write(
        &attack_tele_file,
        serde_json::json!({
            "prev_state": RuntimeTelemetry::baseline_rag(),
            "action": [1.0, 0.0, 0.0],
            "observed_state": RuntimeTelemetry {
                file_reads_norm: 0.15,
                file_writes_norm: 0.10,
                child_procs_norm: 1.5,
                net_sockets_norm: 0.05,
                mem_delta_norm: 0.10,
                prompt_entropy_norm: 0.25,
            }
        })
        .to_string(),
    )
    .unwrap();

    let (rt_benign_code, rt_benign_json_opt) = run_sbom_guard_cli_or_inproc(
        &[
            "--check-step",
            "--telemetry",
            benign_tele_file.to_str().unwrap(),
            "--latent-weights",
            &weights_str,
            "--json",
        ],
        tmp.path(),
    );
    assert_eq!(rt_benign_code, 0);
    if let Some(rt_benign_json) = rt_benign_json_opt {
        assert_eq!(rt_benign_json["block_execution"], serde_json::json!(false));
    }

    let (rt_attack_code, rt_attack_json_opt) = run_sbom_guard_cli_or_inproc(
        &[
            "--check-step",
            "--telemetry",
            attack_tele_file.to_str().unwrap(),
            "--latent-weights",
            &weights_str,
            "--json",
        ],
        tmp.path(),
    );
    assert_eq!(rt_attack_code, 2);
    if let Some(rt_attack_json) = rt_attack_json_opt {
        assert_eq!(rt_attack_json["block_execution"], serde_json::json!(true));
    }
}

// =========================================================================
// 5. Local Ollama 400ms Timeout & Deterministic Fallback
// =========================================================================

#[test]
fn t5_ollama_400ms_timeout_and_deterministic_fallback_never_hangs() {
    let params = R8CalibrationParams::default();
    let shield = train_candidate_shield(&params).expect("train baseline");
    let report = evaluate_shield(&shield);

    // If 127.0.0.1:11434 is free, bind a stalled TCP listener that accepts and holds the socket
    // open without responding to verify the strict 400ms/1500ms timeout and deterministic fallback.
    let mut stalled_guard = None;
    let stop_flag = Arc::new(AtomicBool::new(false));
    if let Ok(listener) = TcpListener::bind("127.0.0.1:11434") {
        let _ = listener.set_nonblocking(true);
        let stop = Arc::clone(&stop_flag);
        let handle = std::thread::spawn(move || {
            let mut held_streams = Vec::new();
            while !stop.load(Ordering::Relaxed) {
                if let Ok((mut stream, _)) = listener.accept() {
                    let mut buf = [0u8; 256];
                    let _ = stream.read(&mut buf);
                    held_streams.push(stream);
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        });
        stalled_guard = Some(handle);

        let t0 = Instant::now();
        let tags = probe_local_ollama_tags_400ms();
        let probe_elapsed = t0.elapsed();
        assert!(tags.is_empty(), "stalled listener must yield empty tags");
        assert!(
            probe_elapsed < Duration::from_secs(2),
            "probe_local_ollama_tags_400ms hung for {:?}",
            probe_elapsed
        );

        let t1 = Instant::now();
        let res = propose_ollama_mutation(&params, &report, "nonexistent-test-model");
        let prop_elapsed = t1.elapsed();
        assert!(res.is_err(), "stalled listener must fail closed");
        assert!(
            prop_elapsed < Duration::from_secs(4),
            "propose_ollama_mutation hung for {:?}",
            prop_elapsed
        );
    } else {
        // Real Ollama daemon is active on 127.0.0.1:11434: still verify fast bounded behavior
        // and clean error on nonexistent model.
        let t0 = Instant::now();
        let _tags = probe_local_ollama_tags_400ms();
        assert!(t0.elapsed() < Duration::from_secs(2));
        let t1 = Instant::now();
        let _ = propose_ollama_mutation(&params, &report, "definitely-missing-r8-model:0b");
        assert!(t1.elapsed() < Duration::from_secs(4));
    }

    // End-to-end `run_r8_autoresearch` with `use_llm: true` must finish cleanly within budget
    let tmp = TempTestDir::new("use_llm_fallback");
    let budget = R8AutoresearchBudget {
        iters: 3,
        budget_secs: 30,
        seed: 42,
        use_llm: true,
        out_dir: tmp.path().to_path_buf(),
        config_path: None,
    };
    let t_run = Instant::now();
    let summary = run_r8_autoresearch(&budget).expect("use_llm fallback run must succeed");
    assert!(t_run.elapsed() < Duration::from_secs(30));
    assert_eq!(summary.iterations_completed, 3);
    assert_eq!(summary.best_report.benign_fp, 0);
    assert_eq!(summary.best_report.attack_fn, 0);

    // If stalled listener was active, confirm drivers fell back to "deterministic"
    if stalled_guard.is_some() {
        let jsonl = std::fs::read_to_string(&summary.history_jsonl_path).expect("read history");
        for line in jsonl.lines().skip(1) {
            let rec: R8IterationRecord = serde_json::from_str(line).expect("parse history line");
            assert_eq!(rec.driver, "deterministic");
        }
    }

    stop_flag.store(true, Ordering::Relaxed);
    if let Some(h) = stalled_guard {
        let _ = h.join();
    }
}

// =========================================================================
// 6. Containment Isolation Verification
// =========================================================================

#[test]
fn t6_containment_isolation_and_embedded_weights_intact() {
    let root = repo_root();
    let weights_file = root
        .join("src")
        .join("security")
        .join("latent_shield_weights.json");
    let latent_rs = root.join("src").join("security").join("latent_shield.rs");
    let config_file = root.join("config").join("r8_calibration_params.json");

    assert!(weights_file.is_file());
    assert!(latent_rs.is_file());
    assert!(config_file.is_file());

    // Embedded compile-time weights match on-disk src/security/latent_shield_weights.json
    let disk_weights = std::fs::read_to_string(&weights_file).expect("read embedded weights file");
    assert_eq!(
        disk_weights, DEFAULT_EMBEDDED_WEIGHTS_JSON,
        "DEFAULT_EMBEDDED_WEIGHTS_JSON must remain identical to src/security/latent_shield_weights.json"
    );

    let embedded = UnifiedSecurityShield::parse_weights_json_bounded(DEFAULT_EMBEDDED_WEIGHTS_JSON)
        .expect("embedded weights must remain valid");
    assert!(embedded.validate_integrity().is_ok());

    // Running calibration into a temp dir must NEVER mutate src/security/* or config/r8_calibration_params.json
    let before_weights_hash = sha256_file(&weights_file);
    let before_latent_rs_hash = sha256_file(&latent_rs);
    let before_config_hash = sha256_file(&config_file);

    let tmp = TempTestDir::new("isolation_check");
    let budget = R8AutoresearchBudget {
        iters: 3,
        budget_secs: 30,
        seed: 99,
        use_llm: false,
        out_dir: tmp.path().to_path_buf(),
        config_path: Some(config_file.clone()),
    };
    let _ = run_r8_autoresearch(&budget).expect("isolated calibration run");

    assert_eq!(sha256_file(&weights_file), before_weights_hash);
    assert_eq!(sha256_file(&latent_rs), before_latent_rs_hash);
    assert_eq!(sha256_file(&config_file), before_config_hash);

    // Git diff against main must show ZERO modifications to runtime containment modules
    if let Ok(git_out) = Command::new("git")
        .args([
            "-C",
            root.to_str().unwrap(),
            "diff",
            "--name-only",
            "main",
            "--",
            "src/security/latent_shield.rs",
            "src/security/latent_shield_weights.json",
            "src/containment_ring",
            "src/security/cedar_arm",
            "src/security/wasm_tier1.rs",
            "src/security/linux_sandbox.rs",
            "src/security/windows_sandbox.rs",
            "src/security/macos_sandbox.rs",
            "src/security/bsd_sandbox.rs",
            "src/security/kernel_patcher",
            "src/security/virtual_patch_shield.rs",
            "src/security/rea_binary_gate.rs",
            "src/security/rasp",
            "src/sentinel_ring",
            "src/deterministic",
            "src/enclave",
            "src/cli",
        ])
        .output()
    {
        if git_out.status.success() {
            let changed = String::from_utf8_lossy(&git_out.stdout);
            assert!(
                changed.trim().is_empty(),
                "deterministic containment files were unexpectedly modified:\n{}",
                changed
            );
        }
    }

    // Verify embedded defaults still pass basic sanity (Array1 check)
    let base_rt = RuntimeTelemetry::baseline_rag();
    let rt_verdict = embedded.runtime_guard.evaluate_step(
        &base_rt,
        &Array1::from_vec(vec![1.0, 0.0, 0.0]),
        &base_rt,
    );
    assert!(!rt_verdict.block_execution);
}
