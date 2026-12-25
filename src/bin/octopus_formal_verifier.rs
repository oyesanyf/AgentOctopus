#![forbid(unsafe_code)]
//! CLI entrypoint for the zero-dependency Rust multi-prover verification engine (`arxiv-verifier-engine`).
//!
//! Subcommands:
//!   - `status`
//!   - `audit --backend <name> <file...>`
//!   - `verify --source <path> [--arxiv-id <id>] [--profile <fast|standard|all>] [--backends <csv>] [--output-dir <dir>] [--require-all]`
//!   - `verify-kernel [--arxiv-id <id>] [--profile <fast|standard|all>] [--backends <csv>] [--output-dir <dir>] [--require-all]`
//!   - `emit-suites --output-dir <dir> [--arxiv-id <id>] [--source <path>]`

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use agent_octopus::formal_verifier::discovery::detect_all_verifiers;
use agent_octopus::formal_verifier::json_util::{escape_json, json_str_array};
use agent_octopus::formal_verifier::leangate_bridge::{
    run_leangate_verification, LeanGateBridgeReport, LeanGateRunOptions,
};
use agent_octopus::formal_verifier::obligations::{extract_proof_obligations, resolve_backends};
use agent_octopus::formal_verifier::orchestrator::{
    run_multi_prover_verification_with_options, VerificationOptions,
};
use agent_octopus::formal_verifier::soundness::scan_files;
use agent_octopus::formal_verifier::synthesizer::{
    synthesize_aeneas_bridge_fragment, synthesize_dafny_rust_oracle_spec, synthesize_dafny_spec,
    synthesize_fstar_lowstar_c_module, synthesize_fstar_spec, synthesize_isabelle_session,
    synthesize_kani_harness, synthesize_lean4_spec, synthesize_mathlib_cslib_lean,
    synthesize_pure_rust_kernel, synthesize_rocq_mathcomp_spec, synthesize_scilean_numerical_check,
    synthesize_verus_spec,
};

const CANONICAL_KERNEL_SOURCE: &str = r#"
ARXIV_RULE_ID = "ARXIV-PY-2608.15888"
DETECTOR_STATUS = "spec_derived"
COUPLED_ALPHA_MICRO = 10000
COUPLED_TAU_MICRO = 300000
COUPLED_INDICATOR_COUNT = 6
COUPLED_NONCE_CAP = 4096

struct ScopeMask64 {}
fn meet_scope() {}
fn constant_time_eq() {}
fn combine_taint() {}
"#;

fn print_usage() {
    eprintln!(
        "Usage:\n\
         \tarxiv-verifier-engine status\n\
         \tarxiv-verifier-engine audit --backend <lean4|rocq|isabelle|fstar|dafny|verus|kani|aeneas> <files...>\n\
         \tarxiv-verifier-engine verify --source <file> [--arxiv-id <id>] [--profile <fast|standard|all>] [--backends <csv>] [--output-dir <dir>] [--jobs <N>] [--rust-source <file>] [--require-all]\n\
         \tarxiv-verifier-engine verify-kernel [--arxiv-id <id>] [--profile <fast|standard|all>] [--backends <csv>] [--output-dir <dir>] [--jobs <N>] [--rust-source <file>] [--require-all] [--with-leangate] [--leangate-config <path>] [--leangate-bin <path>] [--leangate-backend <lean4|rattle|both>] [--use-wsl] [--require-leangate]\n\
         \tarxiv-verifier-engine verify-core [--profile <fast|standard|all>] [--backends <csv>] [--output-dir <dir>] [--jobs <N>] [--require-all]\n\
         \tarxiv-verifier-engine verify-leangate [--config <path>] [--leangate-bin <path>] [--backend <lean4|rattle|both>] [--skip-extract] [--with-cargo-audit] [--use-wsl] [--require-leangate]\n\
         \tarxiv-verifier-engine emit-suites --output-dir <dir> [--arxiv-id <id>] [--source <file>]"
    );
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        print_usage();
        return ExitCode::SUCCESS;
    }

    match args[0].as_str() {
        "status" => {
            let env_info = detect_all_verifiers();
            println!("{}", env_info.to_json());
            ExitCode::SUCCESS
        }
        "audit" => {
            let mut backend = String::new();
            let mut files: Vec<PathBuf> = Vec::new();
            let mut i = 1;
            while i < args.len() {
                if args[i] == "--backend" && i + 1 < args.len() {
                    backend = args[i + 1].clone();
                    i += 2;
                } else {
                    files.push(PathBuf::from(&args[i]));
                    i += 1;
                }
            }
            if backend.is_empty() || files.is_empty() {
                eprintln!("audit requires --backend <name> and at least one file path");
                return ExitCode::from(2);
            }
            let refs: Vec<&Path> = files.iter().map(PathBuf::as_path).collect();
            let hits = scan_files(&backend, &refs);
            println!(
                "{{\"backend\":{},\"files_checked\":{},\"passed\":{},\"escape_hatches\":{}}}",
                escape_json(&backend),
                files.len(),
                hits.is_empty(),
                json_str_array(&hits),
            );
            if hits.is_empty() {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        "verify" | "verify-kernel" | "verify-core" => {
            let is_kernel = args[0] == "verify-kernel";
            let is_core = args[0] == "verify-core";
            let mut source_path: Option<PathBuf> = None;
            let mut rust_source_path: Option<PathBuf> = None;
            let mut arxiv_id = "2608.15888".to_string();
            let mut profile: Option<String> = None;
            let mut backends_csv: Option<String> = None;
            let mut output_dir: Option<PathBuf> = None;
            let mut jobs: usize = 4;
            let mut require_all = false;
            let mut with_leangate = false;
            let mut leangate_config: Option<PathBuf> = None;
            let mut leangate_bin: Option<PathBuf> = None;
            let mut leangate_backend = "lean4".to_string();
            let mut leangate_use_wsl = false;
            let mut require_leangate = false;
            let mut leangate_no_cargo_audit = true;

            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--source" if i + 1 < args.len() => {
                        source_path = Some(PathBuf::from(&args[i + 1]));
                        i += 2;
                    }
                    "--rust-source" if i + 1 < args.len() => {
                        rust_source_path = Some(PathBuf::from(&args[i + 1]));
                        i += 2;
                    }
                    "--arxiv-id" if i + 1 < args.len() => {
                        arxiv_id = args[i + 1].clone();
                        i += 2;
                    }
                    "--profile" if i + 1 < args.len() => {
                        profile = Some(args[i + 1].clone());
                        i += 2;
                    }
                    "--backends" if i + 1 < args.len() => {
                        backends_csv = Some(args[i + 1].clone());
                        i += 2;
                    }
                    "--output-dir" if i + 1 < args.len() => {
                        output_dir = Some(PathBuf::from(&args[i + 1]));
                        i += 2;
                    }
                    "--jobs" if i + 1 < args.len() => {
                        jobs = args[i + 1].parse::<usize>().unwrap_or(4).max(1);
                        i += 2;
                    }
                    "--require-all" => {
                        require_all = true;
                        i += 1;
                    }
                    "--with-leangate" if is_kernel => {
                        with_leangate = true;
                        i += 1;
                    }
                    "--leangate-config" if is_kernel && i + 1 < args.len() => {
                        leangate_config = Some(PathBuf::from(&args[i + 1]));
                        i += 2;
                    }
                    "--leangate-bin" if is_kernel && i + 1 < args.len() => {
                        leangate_bin = Some(PathBuf::from(&args[i + 1]));
                        i += 2;
                    }
                    "--leangate-backend" if is_kernel && i + 1 < args.len() => {
                        leangate_backend = args[i + 1].clone();
                        i += 2;
                    }
                    "--use-wsl" if is_kernel => {
                        leangate_use_wsl = true;
                        i += 1;
                    }
                    "--require-leangate" if is_kernel => {
                        require_leangate = true;
                        i += 1;
                    }
                    "--with-cargo-audit" if is_kernel => {
                        leangate_no_cargo_audit = false;
                        i += 1;
                    }
                    other => {
                        eprintln!("Unknown argument: {other}");
                        return ExitCode::from(2);
                    }
                }
            }

            let source_code = if is_kernel || is_core {
                CANONICAL_KERNEL_SOURCE.to_string()
            } else if let Some(ref sp) = source_path {
                match fs::read_to_string(sp) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("Failed to read source {}: {e}", sp.display());
                        return ExitCode::from(2);
                    }
                }
            } else if let Some(ref rp) = rust_source_path {
                match fs::read_to_string(rp) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("Failed to read rust source {}: {e}", rp.display());
                        return ExitCode::from(2);
                    }
                }
            } else {
                eprintln!("verify requires --source <file> or --rust-source <file>");
                return ExitCode::from(2);
            };

            let selected = match resolve_backends(backends_csv.as_deref(), profile.as_deref()) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::from(2);
                }
            };

            let opts = VerificationOptions {
                jobs,
                rust_source_override: if is_core && rust_source_path.is_none() {
                    Some(include_str!("../formal_verifier/verified_core.rs").to_string())
                } else {
                    None
                },
                rust_source_path,
            };

            let mut rep = run_multi_prover_verification_with_options(
                &source_code,
                &arxiv_id,
                &selected,
                output_dir.as_deref(),
                require_all,
                &opts,
            );

            let leangate_report: Option<LeanGateBridgeReport> = if with_leangate {
                let cfg_path =
                    leangate_config.unwrap_or_else(|| PathBuf::from("formal/leangate.json"));
                let skip_extract = cfg_path == Path::new("formal/leangate.json");
                let lg_opts = LeanGateRunOptions {
                    config_path: cfg_path,
                    leangate_bin,
                    backend: leangate_backend,
                    skip_extract,
                    no_cargo_audit: leangate_no_cargo_audit,
                    use_wsl: leangate_use_wsl || cfg!(windows),
                    require_leangate: require_leangate || require_all,
                    ..LeanGateRunOptions::default()
                };
                let lg = run_leangate_verification(&lg_opts);
                if lg.passed && lg.available && lg.status == "VERIFIED" {
                    rep.verified_backends.push("leangate".to_string());
                } else if lg.status == "NOT_PROVISIONED" && !lg.available {
                    rep.skipped_backends.push("leangate".to_string());
                    if lg_opts.require_leangate {
                        rep.passed = false;
                        rep.status = "incomplete_missing_backends".to_string();
                        rep.cegar_counterexamples
                            .push(format!("[leangate] {}", lg.detail));
                    }
                } else {
                    rep.passed = false;
                    rep.status = "failed".to_string();
                    rep.failed_backends.push("leangate".to_string());
                    rep.cegar_counterexamples
                        .push(format!("[leangate] {}", lg.detail));
                }
                Some(lg)
            } else {
                None
            };

            let mut out_json = rep.to_json();
            if let Some(ref lg) = leangate_report {
                if out_json.ends_with('}') {
                    out_json.pop();
                    out_json.push_str(",\"leangate\":");
                    out_json.push_str(&lg.to_json());
                    out_json.push('}');
                }
            }
            println!("{out_json}");
            if rep.passed {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        "verify-leangate" => {
            let mut config_arg: Option<PathBuf> = None;
            let mut leangate_bin: Option<PathBuf> = None;
            let mut backend = "lean4".to_string();
            let mut skip_extract_override: Option<bool> = None;
            let mut no_cargo_audit = true;
            let mut use_wsl = false;
            let mut require_leangate = false;
            let mut timeout_secs: Option<u64> = None;

            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--config" if i + 1 < args.len() => {
                        config_arg = Some(PathBuf::from(&args[i + 1]));
                        i += 2;
                    }
                    "--leangate-bin" if i + 1 < args.len() => {
                        leangate_bin = Some(PathBuf::from(&args[i + 1]));
                        i += 2;
                    }
                    "--backend" if i + 1 < args.len() => {
                        backend = args[i + 1].clone();
                        i += 2;
                    }
                    "--skip-extract" => {
                        skip_extract_override = Some(true);
                        i += 1;
                    }
                    "--no-skip-extract" => {
                        skip_extract_override = Some(false);
                        i += 1;
                    }
                    "--with-cargo-audit" => {
                        no_cargo_audit = false;
                        i += 1;
                    }
                    "--no-cargo-audit" => {
                        no_cargo_audit = true;
                        i += 1;
                    }
                    "--use-wsl" => {
                        use_wsl = true;
                        i += 1;
                    }
                    "--require-leangate" => {
                        require_leangate = true;
                        i += 1;
                    }
                    "--timeout-secs" if i + 1 < args.len() => {
                        timeout_secs = args[i + 1].parse::<u64>().ok().filter(|&v| v > 0);
                        i += 2;
                    }
                    other => {
                        eprintln!("Unknown argument: {other}");
                        return ExitCode::from(2);
                    }
                }
            }

            let config_path = config_arg.unwrap_or_else(|| PathBuf::from("formal/leangate.json"));
            let default_skip_extract = config_path == Path::new("formal/leangate.json");
            let mut opts = LeanGateRunOptions {
                config_path,
                leangate_bin,
                backend,
                skip_extract: skip_extract_override.unwrap_or(default_skip_extract),
                no_cargo_audit,
                use_wsl,
                require_leangate,
                ..LeanGateRunOptions::default()
            };
            if let Some(ts) = timeout_secs {
                opts.timeout_secs = ts;
            }

            let rep = run_leangate_verification(&opts);
            println!("{}", rep.to_json());
            let is_not_provisioned = !rep.available && rep.status == "NOT_PROVISIONED";
            if (rep.passed && rep.available && rep.status == "VERIFIED")
                || (is_not_provisioned && !opts.require_leangate)
            {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        "emit-suites" => {
            let mut output_dir: Option<PathBuf> = None;
            let mut source_path: Option<PathBuf> = None;
            let mut arxiv_id = "2608.15888".to_string();
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--output-dir" if i + 1 < args.len() => {
                        output_dir = Some(PathBuf::from(&args[i + 1]));
                        i += 2;
                    }
                    "--source" if i + 1 < args.len() => {
                        source_path = Some(PathBuf::from(&args[i + 1]));
                        i += 2;
                    }
                    "--arxiv-id" if i + 1 < args.len() => {
                        arxiv_id = args[i + 1].clone();
                        i += 2;
                    }
                    other => {
                        eprintln!("Unknown argument: {other}");
                        return ExitCode::from(2);
                    }
                }
            }
            let Some(root) = output_dir else {
                eprintln!("emit-suites requires --output-dir <dir>");
                return ExitCode::from(2);
            };
            let source_code = match source_path {
                Some(ref sp) => {
                    fs::read_to_string(sp).unwrap_or_else(|_| CANONICAL_KERNEL_SOURCE.to_string())
                }
                None => CANONICAL_KERNEL_SOURCE.to_string(),
            };
            let ob = extract_proof_obligations(&source_code, &arxiv_id);

            let write_f = |rel: &str, body: String| {
                let p = root.join(rel);
                if let Some(parent) = p.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                let _ = fs::write(p, body);
            };
            write_f("lean4_coupled/ArxivSpec.lean", synthesize_lean4_spec(&ob));
            write_f(
                "lean4_coupled/MathlibCSLibSpec.lean",
                synthesize_mathlib_cslib_lean(&ob),
            );
            write_f(
                "lean4_coupled/SciLeanRiskCheck.lean",
                synthesize_scilean_numerical_check(&ob),
            );
            for (name, body) in synthesize_rocq_mathcomp_spec(&ob) {
                write_f(&format!("rocq/{name}"), body);
            }
            for (name, body) in synthesize_isabelle_session(&ob) {
                write_f(&format!("isabelle/{name}"), body);
            }
            write_f("fstar/ArxivSpec.fst", synthesize_fstar_spec(&ob));
            write_f(
                "fstar/ArxivLowStar.fst",
                synthesize_fstar_lowstar_c_module().to_string(),
            );
            write_f("dafny/ArxivSpec.dfy", synthesize_dafny_spec(&ob));
            write_f(
                "dafny/ArxivOracleRs.dfy",
                synthesize_dafny_rust_oracle_spec().to_string(),
            );
            write_f("verus/verus_defense_spec.rs", synthesize_verus_spec(&ob));
            write_f("kani/kani_harness.rs", synthesize_kani_harness(&ob));
            write_f(
                "aeneas/Cargo.toml",
                "[package]\nname = \"arxiv_defense_kernel\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[lib]\npath = \"src/lib.rs\"\n".to_string(),
            );
            write_f("aeneas/src/lib.rs", synthesize_pure_rust_kernel(&ob));
            write_f(
                "aeneas/RustBridgeTheorems.fragment",
                synthesize_aeneas_bridge_fragment().to_string(),
            );
            println!(
                "{{\"emitted\":true,\"arxiv_id\":{},\"output_dir\":{},\"ecosystems\":8}}",
                escape_json(&ob.arxiv_id),
                escape_json(&root.display().to_string()),
            );
            ExitCode::SUCCESS
        }
        other => {
            eprintln!("Unknown subcommand: {other}");
            print_usage();
            ExitCode::from(2)
        }
    }
}
