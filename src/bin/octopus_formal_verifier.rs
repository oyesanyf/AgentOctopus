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
         \tarxiv-verifier-engine verify-kernel [--arxiv-id <id>] [--profile <fast|standard|all>] [--backends <csv>] [--output-dir <dir>] [--jobs <N>] [--rust-source <file>] [--require-all]\n\
         \tarxiv-verifier-engine verify-core [--profile <fast|standard|all>] [--backends <csv>] [--output-dir <dir>] [--jobs <N>] [--require-all]\n\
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

            let rep = run_multi_prover_verification_with_options(
                &source_code,
                &arxiv_id,
                &selected,
                output_dir.as_deref(),
                require_all,
                &opts,
            );
            println!("{}", rep.to_json());
            if rep.passed {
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
