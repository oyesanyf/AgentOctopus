//! Offline R8 `UnifiedSecurityShield` Autoresearch Calibration CLI (`octopus-r8-calibrate`).
//!
//! Strictly offline calibration binary for R8 SBOM & Runtime world-model weights.
//! Never touches runtime containment enforcement or compiled-in embedded weights.

use agent_octopus::security::r8_autoresearch::{
    run_r8_autoresearch, R8AutoresearchBudget,
};
use std::path::PathBuf;

fn print_help() {
    println!(
        "octopus-r8-calibrate — Offline R8 UnifiedSecurityShield calibration ratchet\n\n\
         USAGE:\n\
         \x20 octopus-r8-calibrate [--iters <N>] [--budget-secs <S>] [--out-dir <DIR>] [--seed <U64>] [--config <PATH>] [--use-llm] [--json]\n\n\
         OPTIONS:\n\
         \x20 --iters <N>          Number of mutation iterations after baseline (default: 6)\n\
         \x20 --budget-secs <S>    Wall-clock budget in seconds (default: 60)\n\
         \x20 --out-dir <DIR>      Output directory for TSV/JSONL/weights (default: reports/r8_autoresearch)\n\
         \x20 --seed <U64>         Deterministic PRNG seed (default: 42)\n\
         \x20 --config <PATH>      Initial R8CalibrationParams JSON path (optional)\n\
         \x20 --use-llm            Enable optional local Ollama proposer (127.0.0.1:11434, 400ms timeout)\n\
         \x20 --json               Emit summary as JSON\n\
         \x20 -h, --help           Print help"
    );
}

fn parse_args(args: &[String]) -> Result<Option<(R8AutoresearchBudget, bool)>, String> {
    let mut budget = R8AutoresearchBudget::default();
    let mut json_output = false;

    let mut i = 1usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "-h" || arg == "--help" {
            return Ok(None);
        } else if arg == "--use-llm" {
            budget.use_llm = true;
            i += 1;
        } else if arg == "--json" {
            json_output = true;
            i += 1;
        } else if arg == "--iters" {
            let val = args
                .get(i + 1)
                .ok_or_else(|| "missing value for '--iters'".to_string())?;
            budget.iters = val
                .parse::<usize>()
                .map_err(|_| format!("invalid --iters value '{}'", val))?;
            i += 2;
        } else if let Some(val) = arg.strip_prefix("--iters=") {
            budget.iters = val
                .parse::<usize>()
                .map_err(|_| format!("invalid --iters value '{}'", val))?;
            i += 1;
        } else if arg == "--budget-secs" {
            let val = args
                .get(i + 1)
                .ok_or_else(|| "missing value for '--budget-secs'".to_string())?;
            budget.budget_secs = val
                .parse::<u64>()
                .map_err(|_| format!("invalid --budget-secs value '{}'", val))?;
            i += 2;
        } else if let Some(val) = arg.strip_prefix("--budget-secs=") {
            budget.budget_secs = val
                .parse::<u64>()
                .map_err(|_| format!("invalid --budget-secs value '{}'", val))?;
            i += 1;
        } else if arg == "--seed" {
            let val = args
                .get(i + 1)
                .ok_or_else(|| "missing value for '--seed'".to_string())?;
            budget.seed = val
                .parse::<u64>()
                .map_err(|_| format!("invalid --seed value '{}'", val))?;
            i += 2;
        } else if let Some(val) = arg.strip_prefix("--seed=") {
            budget.seed = val
                .parse::<u64>()
                .map_err(|_| format!("invalid --seed value '{}'", val))?;
            i += 1;
        } else if arg == "--out-dir" {
            let val = args
                .get(i + 1)
                .ok_or_else(|| "missing value for '--out-dir'".to_string())?;
            if val.trim().is_empty() {
                return Err("'--out-dir' cannot be empty".to_string());
            }
            budget.out_dir = PathBuf::from(val);
            i += 2;
        } else if let Some(val) = arg.strip_prefix("--out-dir=") {
            if val.trim().is_empty() {
                return Err("'--out-dir' cannot be empty".to_string());
            }
            budget.out_dir = PathBuf::from(val);
            i += 1;
        } else if arg == "--config" {
            let val = args
                .get(i + 1)
                .ok_or_else(|| "missing value for '--config'".to_string())?;
            if val.trim().is_empty() {
                return Err("'--config' cannot be empty".to_string());
            }
            budget.config_path = Some(PathBuf::from(val));
            i += 2;
        } else if let Some(val) = arg.strip_prefix("--config=") {
            if val.trim().is_empty() {
                return Err("'--config' cannot be empty".to_string());
            }
            budget.config_path = Some(PathBuf::from(val));
            i += 1;
        } else {
            return Err(format!("unknown argument '{}'", arg));
        }
    }

    budget.validate()?;
    Ok(Some((budget, json_output)))
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let parsed = match parse_args(&args) {
        Ok(Some(v)) => v,
        Ok(None) => {
            print_help();
            std::process::exit(0);
        }
        Err(e) => {
            eprintln!("[octopus-r8-calibrate] error: {}", e);
            std::process::exit(2);
        }
    };

    let (budget, json_output) = parsed;
    match run_r8_autoresearch(&budget) {
        Ok(summary) => {
            if json_output {
                match serde_json::to_string_pretty(&summary) {
                    Ok(txt) => println!("{}", txt),
                    Err(e) => {
                        eprintln!("[octopus-r8-calibrate] serialization error: {}", e);
                        std::process::exit(2);
                    }
                }
            } else {
                println!(
                    "[octopus-r8-calibrate] completed={} kept={} discarded={} crashed={} baseline_score={:.6} best_score={:.6} benign_fp={} attack_fn={} weights={}",
                    summary.iterations_completed,
                    summary.kept_count,
                    summary.discarded_count,
                    summary.crashed_count,
                    summary.baseline_score,
                    summary.best_score,
                    summary.best_report.benign_fp,
                    summary.best_report.attack_fn,
                    summary.best_weights_path.display()
                );
                println!(
                    "[octopus-r8-calibrate] tsv={} jsonl={}",
                    summary.results_tsv_path.display(),
                    summary.history_jsonl_path.display()
                );
            }
        }
        Err(e) => {
            eprintln!("[octopus-r8-calibrate] failed: {}", e);
            std::process::exit(2);
        }
    }
}
