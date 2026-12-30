pub mod cage;
pub mod latent_shield;
pub mod policy;
pub mod proxy;
pub mod run;
pub mod shirudo;
pub mod wasm_runner;

use crate::security::latent_shield::SbomIntent;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

pub const EXIT_PREFLIGHT_DENIED: i32 = 2;
pub const EXIT_SANDBOX_FAILURE: i32 = 1;
pub const EXIT_TIMEOUT: i32 = 124;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SandboxMode {
    #[serde(rename = "auto-microvm")]
    AutoMicroVm,
    Standard,
    Strict,
    #[serde(rename = "wasm-strict")]
    WasmStrict,
    #[serde(rename = "microvm")]
    MicroVm,
}

impl SandboxMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            SandboxMode::AutoMicroVm => "auto-microvm",
            SandboxMode::Standard => "standard",
            SandboxMode::Strict => "strict",
            SandboxMode::WasmStrict => "wasm-strict",
            SandboxMode::MicroVm => "microvm",
        }
    }

    pub fn is_strict(&self) -> bool {
        matches!(
            self,
            SandboxMode::Strict | SandboxMode::WasmStrict | SandboxMode::MicroVm
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OctopusRunArgs {
    pub policy_path: PathBuf,
    pub sandbox: SandboxMode,
    pub wasm_promote: bool,
    pub timeout_secs: Option<u64>,
    pub cwd: Option<PathBuf>,
    pub json_output: bool,
    pub baseline_sbom: Option<PathBuf>,
    pub sbom: Option<PathBuf>,
    pub sbom_intent: Option<SbomIntent>,
    pub latent_weights: Option<PathBuf>,
    pub command: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliParseResult {
    Help,
    RunHelp,
    Version,
    Run(OctopusRunArgs),
    Delegate(String),
    Invalid(String),
}

pub fn print_octopus_help() {
    println!(
        "octopus {} — Single-binary Rust deterministic agent containment runtime\n\
         (AWS Cedar v4.13, Wasmtime, OS kernel sandboxes, and RT-ASP sanitizers)\n\n\
         USAGE:\n\
         \x20 octopus run --policy <PATH> [OPTIONS] -- <COMMAND> [ARGS...]\n\
         \x20 octopus <SUBCOMMAND> [ARGS...]\n\n\
         SUBCOMMANDS:\n\
         \x20 run          Execute a command or .wasm/.wat guest inside deterministic containment\n\
         \x20 verify       Run 7-phase deterministic subsystem self-diagnostics\n\
         \x20 status       Show Host KillSwitch containment status (JSON)\n\
         \x20 protocols    Show Universal Protocol Catalog summary (JSON)\n\
         \x20 hook           Evaluate or install AI coding-agent RT-ASP hooks\n\
         \x20 harness        Run deterministic AgentHarness doctor, self-check, or PreToolUse eval\n\
         \x20 scope-check    Evaluate Kani-verified CIDR/port/SSRF/kernel-safety JSON intent on stdin\n\
         \x20 verify-signals Verify multi-prover SHA-256 manifests, static hygiene, live provers & STRIDE archive\n\
         \x20 formal-verify  Run 8-ecosystem formal verification engine (status|verify|verify-core|audit|emit-suites)\n\
         \x20 cage           Verify/export offline CAGE Ed25519 evidence bundles and BFS proof status\n\
         \x20 mcp-proxy      Run stdio MCP JSON-RPC RT-ASP sanitizer proxy\n\
         \x20 siquery      Run relational EDR / process / socket audit query\n\
         \x20 sbom-guard   Run UnifiedSecurityShield Gate 1 SBOM or Gate 2 runtime step check (alias: latent-shield)\n\
         \x20 kernel-patch Scan kernel CVEs/KEVs, inspect livepatch/reboot shield, or apply OS patches\n\
         \x20 shield       Cross-OS Shirudo live-micropatch builder, sealed keyring, status & attestation\n\
         \x20 abibo        Run 7-Law Physics ABIBO containment, Artemis DFIR forensics & NewCore Grok simulator\n\
         \x20 evolve-abibo Run adaptive multi-island ABIBO evolutionary containment optimizer\n\
         \x20 dwm          Analyze Defensive Weird Machine (DWM) graphs, blind spots, and min-cut severance\n\
         \x20 adaptive     Inspect, diagnose, simulate, or run recursive adaptive defense cycles\n\
         \x20 isolate      Engage host-level network KillSwitch\n\
         \x20 restore      Disarm host-level network KillSwitch\n\
         \x20 service      Manage native OS background service\n\
         \x20 help         Print this help message\n\n\
         Run 'octopus run --help' for run-specific containment options.",
        env!("CARGO_PKG_VERSION")
    );
}

pub fn print_octopus_run_help() {
    println!(
        "octopus run — Execute a workload under deterministic Cedar + OS/Wasmtime + Egress Proxy containment\n\n\
         USAGE:\n\
         \x20 octopus run --policy <PATH> [--sandbox <auto-microvm|microvm|strict|standard|wasm-strict>] [--wasm-promote] [--timeout <SECS>] [--cwd <DIR>] [--baseline-sbom <PATH> --sbom <PATH>] [--sbom-intent <patch|minor|refactor>] [--latent-weights <PATH>] [--json] -- <COMMAND> [ARGS...]\n\n\
         OPTIONS:\n\
         \x20 --policy <PATH>                        Path to .json or .cedar containment policy (required)\n\
         \x20 --sandbox <auto-microvm|microvm|strict|standard|wasm-strict> Isolation posture (default: auto-microvm; attempts Micro-VM then falls back cleanly to strict/standard with explicit telemetry)\n\
         \x20 --wasm-promote                         Fail closed unless target is a .wasm/.wat guest when Virtual-Patch Shield is active\n\
         \x20 --timeout <SECS>                       Wall-clock timeout in seconds (0 disables timeout; default: policy or 60)\n\
         \x20 --cwd <DIR>                            Working directory for the contained workload\n\
         \x20 --baseline-sbom <PATH>                 Baseline CycloneDX SBOM JSON for pre-spawn Gate 1 diff\n\
         \x20 --sbom <PATH>                          Candidate CycloneDX SBOM JSON for pre-spawn Gate 1 diff\n\
         \x20 --sbom-intent <patch|minor|refactor>   Declared release intent for Gate 1 SBOM check (default: patch)\n\
         \x20 --latent-weights <PATH>                Custom UnifiedSecurityShield JSON weights file\n\
         \x20 --json                                 Emit a structured JSON containment summary\n\
         \x20 -h, --help                             Print this help message\n\n\
         NOTES:\n\
         \x20 - Fails closed with exit code 2 on missing/invalid policy, missing '--', or blocked pre-flight checks.\n\
         \x20 - Target .wasm / .wat files execute directly inside the Tier 1 Wasmtime sandbox."
    );
}

pub fn parse_octopus_cli(args: &[String]) -> CliParseResult {
    if args.len() <= 1 {
        return CliParseResult::Help;
    }

    let first = args[1].as_str();
    match first {
        "--help" | "-h" | "help" => return CliParseResult::Help,
        "--version" | "-V" => return CliParseResult::Version,
        "run" => {}
        "verify" | "--verify" | "--check" | "-v" | "verify-signals" | "formal-verify" | "cage"
        | "status" | "protocols" | "hook" | "harness" | "scope-check" | "mcp-proxy" | "siquery"
        | "killswitch" | "isolate" | "engage" | "restore" | "disarm" | "service" | "--service"
        | "start" | "serve" | "ui" | "patch-kernel" | "kernel-patch" | "shield" | "sbom-guard"
        | "latent-shield" | "abibo" | "evolve-abibo" | "dwm" | "adaptive" => {
            return CliParseResult::Delegate(first.to_string())
        }
        other => {
            return CliParseResult::Invalid(format!("unknown subcommand or option '{}'", other));
        }
    }

    let rest = &args[2..];
    let sep_idx = rest.iter().position(|a| a == "--");
    let flag_slice = match sep_idx {
        Some(idx) => &rest[..idx],
        None => rest,
    };

    if flag_slice.iter().any(|a| a == "--help" || a == "-h") {
        return CliParseResult::RunHelp;
    }

    let mut policy_path: Option<PathBuf> = None;
    let mut sandbox = SandboxMode::AutoMicroVm;
    let mut wasm_promote = false;
    let mut timeout_secs: Option<u64> = None;
    let mut cwd: Option<PathBuf> = None;
    let mut json_output = false;
    let mut baseline_sbom: Option<PathBuf> = None;
    let mut sbom: Option<PathBuf> = None;
    let mut sbom_intent: Option<SbomIntent> = None;
    let mut latent_weights: Option<PathBuf> = None;

    let mut i = 0;
    while i < flag_slice.len() {
        let arg = flag_slice[i].as_str();
        if arg == "--policy" {
            let Some(val) = flag_slice.get(i + 1) else {
                return CliParseResult::Invalid("missing value for '--policy'".to_string());
            };
            if val.trim().is_empty() {
                return CliParseResult::Invalid("'--policy' value cannot be empty".to_string());
            }
            policy_path = Some(PathBuf::from(val));
            i += 2;
        } else if let Some(val) = arg.strip_prefix("--policy=") {
            if val.trim().is_empty() {
                return CliParseResult::Invalid("'--policy' value cannot be empty".to_string());
            }
            policy_path = Some(PathBuf::from(val));
            i += 1;
        } else if arg == "--sandbox" {
            let Some(val) = flag_slice.get(i + 1) else {
                return CliParseResult::Invalid("missing value for '--sandbox'".to_string());
            };
            match parse_sandbox_mode(val) {
                Ok(mode) => sandbox = mode,
                Err(msg) => return CliParseResult::Invalid(msg),
            }
            i += 2;
        } else if let Some(val) = arg.strip_prefix("--sandbox=") {
            match parse_sandbox_mode(val) {
                Ok(mode) => sandbox = mode,
                Err(msg) => return CliParseResult::Invalid(msg),
            }
            i += 1;
        } else if arg == "--timeout" {
            let Some(val) = flag_slice.get(i + 1) else {
                return CliParseResult::Invalid("missing value for '--timeout'".to_string());
            };
            match val.parse::<u64>() {
                Ok(secs) => timeout_secs = Some(secs),
                Err(_) => {
                    return CliParseResult::Invalid(format!(
                        "invalid '--timeout' value '{}': expected non-negative integer seconds",
                        val
                    ));
                }
            }
            i += 2;
        } else if let Some(val) = arg.strip_prefix("--timeout=") {
            match val.parse::<u64>() {
                Ok(secs) => timeout_secs = Some(secs),
                Err(_) => {
                    return CliParseResult::Invalid(format!(
                        "invalid '--timeout' value '{}': expected non-negative integer seconds",
                        val
                    ));
                }
            }
            i += 1;
        } else if arg == "--cwd" {
            let Some(val) = flag_slice.get(i + 1) else {
                return CliParseResult::Invalid("missing value for '--cwd'".to_string());
            };
            if val.trim().is_empty() {
                return CliParseResult::Invalid("'--cwd' value cannot be empty".to_string());
            }
            cwd = Some(PathBuf::from(val));
            i += 2;
        } else if let Some(val) = arg.strip_prefix("--cwd=") {
            if val.trim().is_empty() {
                return CliParseResult::Invalid("'--cwd' value cannot be empty".to_string());
            }
            cwd = Some(PathBuf::from(val));
            i += 1;
        } else if arg == "--baseline-sbom" {
            let Some(val) = flag_slice.get(i + 1) else {
                return CliParseResult::Invalid("missing value for '--baseline-sbom'".to_string());
            };
            if val.trim().is_empty() {
                return CliParseResult::Invalid(
                    "'--baseline-sbom' value cannot be empty".to_string(),
                );
            }
            baseline_sbom = Some(PathBuf::from(val));
            i += 2;
        } else if let Some(val) = arg.strip_prefix("--baseline-sbom=") {
            if val.trim().is_empty() {
                return CliParseResult::Invalid(
                    "'--baseline-sbom' value cannot be empty".to_string(),
                );
            }
            baseline_sbom = Some(PathBuf::from(val));
            i += 1;
        } else if arg == "--sbom" {
            let Some(val) = flag_slice.get(i + 1) else {
                return CliParseResult::Invalid("missing value for '--sbom'".to_string());
            };
            if val.trim().is_empty() {
                return CliParseResult::Invalid("'--sbom' value cannot be empty".to_string());
            }
            sbom = Some(PathBuf::from(val));
            i += 2;
        } else if let Some(val) = arg.strip_prefix("--sbom=") {
            if val.trim().is_empty() {
                return CliParseResult::Invalid("'--sbom' value cannot be empty".to_string());
            }
            sbom = Some(PathBuf::from(val));
            i += 1;
        } else if arg == "--sbom-intent" {
            let Some(val) = flag_slice.get(i + 1) else {
                return CliParseResult::Invalid("missing value for '--sbom-intent'".to_string());
            };
            match SbomIntent::parse(val) {
                Ok(intent) => sbom_intent = Some(intent),
                Err(e) => return CliParseResult::Invalid(e.to_string()),
            }
            i += 2;
        } else if let Some(val) = arg.strip_prefix("--sbom-intent=") {
            match SbomIntent::parse(val) {
                Ok(intent) => sbom_intent = Some(intent),
                Err(e) => return CliParseResult::Invalid(e.to_string()),
            }
            i += 1;
        } else if arg == "--latent-weights" {
            let Some(val) = flag_slice.get(i + 1) else {
                return CliParseResult::Invalid("missing value for '--latent-weights'".to_string());
            };
            if val.trim().is_empty() {
                return CliParseResult::Invalid(
                    "'--latent-weights' value cannot be empty".to_string(),
                );
            }
            latent_weights = Some(PathBuf::from(val));
            i += 2;
        } else if let Some(val) = arg.strip_prefix("--latent-weights=") {
            if val.trim().is_empty() {
                return CliParseResult::Invalid(
                    "'--latent-weights' value cannot be empty".to_string(),
                );
            }
            latent_weights = Some(PathBuf::from(val));
            i += 1;
        } else if arg == "--wasm-promote" {
            wasm_promote = true;
            i += 1;
        } else if arg == "--json" {
            json_output = true;
            i += 1;
        } else {
            return CliParseResult::Invalid(format!(
                "unknown or unexpected option '{}' before '--'",
                arg
            ));
        }
    }

    let Some(sep) = sep_idx else {
        return CliParseResult::Invalid(
            "missing '--' command separator before target <COMMAND>".to_string(),
        );
    };
    let Some(policy_path) = policy_path else {
        return CliParseResult::Invalid("missing required '--policy <PATH>' option".to_string());
    };
    let command: Vec<String> = rest[sep + 1..].to_vec();
    if command.is_empty() || command[0].trim().is_empty() {
        return CliParseResult::Invalid("missing target <COMMAND> after '--'".to_string());
    }

    CliParseResult::Run(OctopusRunArgs {
        policy_path,
        sandbox,
        wasm_promote,
        timeout_secs,
        cwd,
        json_output,
        baseline_sbom,
        sbom,
        sbom_intent,
        latent_weights,
        command,
    })
}

fn parse_sandbox_mode(val: &str) -> Result<SandboxMode, String> {
    match val.trim().to_ascii_lowercase().as_str() {
        "auto-microvm" | "auto" => Ok(SandboxMode::AutoMicroVm),
        "standard" => Ok(SandboxMode::Standard),
        "strict" => Ok(SandboxMode::Strict),
        "wasm-strict" => Ok(SandboxMode::WasmStrict),
        "microvm" | "micro-vm" => Ok(SandboxMode::MicroVm),
        other => Err(format!(
            "invalid '--sandbox' value '{}': expected 'auto-microvm', 'microvm', 'strict', 'standard', or 'wasm-strict'",
            other
        )),
    }
}

pub async fn dispatch_operational_subcommand(cli_args: &[String]) -> Option<i32> {
    if cli_args.len() < 2 {
        return None;
    }
    let first = cli_args[1].as_str();
    match first {
        "--verify" | "--check" | "-v" | "verify" => {
            println!("Executing 7-Phase Subsystem Self-Diagnostics (--verify)...");
            match crate::verify::SubsystemVerifier::run_all().await {
                Ok(report) => {
                    report.print_summary();
                    Some(0)
                }
                Err(e) => {
                    eprintln!("Verification failed: {}", e);
                    Some(1)
                }
            }
        }
        "status" => {
            let st = crate::security::global_host_killswitch().status();
            println!("{}", serde_json::to_string_pretty(&st).unwrap_or_default());
            Some(0)
        }
        "protocols" => {
            let summary = crate::security::UniversalProtocolCatalog::catalog_json_summary();
            println!(
                "{}",
                serde_json::to_string_pretty(&summary).unwrap_or_default()
            );
            Some(0)
        }
        "isolate" | "engage" => {
            match crate::security::global_host_killswitch()
                .engage("cli_operator", "Manual CLI host isolation")
            {
                Ok(st) => {
                    println!(
                        "Containment Engaged: {} (Level: {}, Hash: {})",
                        st.backend_engine, st.containment_level, st.state_hash
                    );
                    Some(0)
                }
                Err(e) => {
                    eprintln!("Containment Engagement Failed: {}", e);
                    Some(1)
                }
            }
        }
        "restore" | "disarm" => {
            match crate::security::global_host_killswitch()
                .disarm("cli_operator", "Manual CLI host restoration")
            {
                Ok(st) => {
                    println!(
                        "Disarm Successful (Level: {}, Hash: {})",
                        st.containment_level, st.state_hash
                    );
                    Some(0)
                }
                Err(e) => {
                    eprintln!("Disarm Failed: {}", e);
                    Some(1)
                }
            }
        }
        "service" | "--service" => {
            let action = cli_args.get(2).map(|s| s.as_str()).unwrap_or("status");
            match crate::service::handle_service_cli(action) {
                Ok(()) => Some(0),
                Err(_) => Some(1),
            }
        }
        "siquery" => {
            use crate::security::siquery::{SiqueryEngine, SiqueryOutputFormat};
            let query = cli_args.get(2).cloned().unwrap_or_else(|| {
                "SELECT pid, name, cmdline FROM processes LIMIT 10;".to_string()
            });
            match SiqueryEngine::new().execute_query_formatted(&query, SiqueryOutputFormat::Pretty)
            {
                Ok(out) => {
                    println!("{}", out);
                    Some(0)
                }
                Err(e) => {
                    eprintln!("Error executing query: {}", e);
                    Some(1)
                }
            }
        }
        "hook" => {
            if cli_args
                .iter()
                .skip(2)
                .any(|a| a == "--help" || a == "-h" || a == "help")
            {
                println!(
                    "octopus hook — Evaluate or install AI coding-agent RT-ASP hooks\n\n\
                     USAGE:\n\
                     \x20 octopus hook evaluate [--agent <claude|cursor|copilot|opencode|mcp>] [--event <NAME>] [--post] [--opaque] [--require-fetch-isolation]\n\
                     \x20 octopus hook install [--workspace <DIR>] [--agents <claude,cursor,copilot,opencode>]\n"
                );
                return Some(0);
            }
            let hook_sub = cli_args.get(2).map(|s| s.as_str()).unwrap_or("evaluate");
            if hook_sub == "install" {
                use crate::security::agent_hooks::{install_agent_hooks, SupportedAgentKind};
                let mut workspace_path =
                    std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from("."));
                let mut agents = Vec::new();
                let mut i = 3;
                while i < cli_args.len() {
                    if cli_args[i] == "--workspace" || cli_args[i] == "-w" {
                        if let Some(w) = cli_args.get(i + 1) {
                            workspace_path = std::path::PathBuf::from(w);
                            i += 1;
                        }
                    } else if cli_args[i] == "--agents" || cli_args[i] == "-a" {
                        if let Some(a_list) = cli_args.get(i + 1) {
                            for a in a_list.split(',') {
                                if let Some(kind) = SupportedAgentKind::from_str(a.trim()) {
                                    agents.push(kind);
                                }
                            }
                            i += 1;
                        }
                    }
                    i += 1;
                }
                if agents.is_empty() {
                    agents = vec![
                        SupportedAgentKind::Claude,
                        SupportedAgentKind::Cursor,
                        SupportedAgentKind::Copilot,
                        SupportedAgentKind::OpenCode,
                    ];
                }
                let current_exe =
                    std::env::current_exe().unwrap_or_else(|_| std::path::PathBuf::from("octopus"));
                match install_agent_hooks(&workspace_path, &agents, &current_exe) {
                    Ok(configs) => {
                        println!(
                            "Installed AgentOctopus hooks across {} config(s):",
                            configs.len()
                        );
                        for c in configs {
                            println!("  - {}", c.display());
                        }
                        Some(0)
                    }
                    Err(e) => {
                        eprintln!("[octopus] error: failed to install agent hooks: {}", e);
                        Some(EXIT_SANDBOX_FAILURE)
                    }
                }
            } else if hook_sub == "evaluate" || hook_sub.starts_with('-') {
                use crate::security::agent_hooks::{
                    evaluate_hook_synchronously_with_options, format_claude_response_with_mode,
                    format_copilot_response_with_mode, format_cursor_response_with_mode,
                    format_mcp_error_response_with_mode, format_opencode_response_with_mode,
                    parse_claude_request, parse_copilot_request, parse_cursor_request,
                    parse_mcp_call_request, parse_opencode_request, SupportedAgentKind,
                };
                use std::io::{IsTerminal, Read};

                if cli_args.len() == 2 && std::io::stdin().is_terminal() {
                    println!(
                        "octopus hook — Evaluate or install AI coding-agent RT-ASP hooks\n\
                         Run 'octopus hook --help' for usage."
                    );
                    return Some(0);
                }

                let mut agent = SupportedAgentKind::Claude;
                let mut event_name = "PreToolUse".to_string();
                let mut is_post = false;
                let mut opaque = std::env::var("AGENTOCTOPUS_OPAQUE_AGENT_DENIALS")
                    .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
                    .unwrap_or(false);
                let mut require_fetch_isolation =
                    std::env::var("AGENTOCTOPUS_REQUIRE_FETCH_ISOLATION")
                        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
                        .unwrap_or(false);
                let mut i = if hook_sub == "evaluate" { 3 } else { 2 };
                while i < cli_args.len() {
                    if cli_args[i] == "--agent" {
                        if let Some(a) = cli_args.get(i + 1) {
                            if let Some(k) = SupportedAgentKind::from_str(a) {
                                agent = k;
                            } else {
                                eprintln!(
                                    "[octopus] error: unknown hook agent '{}' (expected claude|cursor|copilot|opencode|mcp)",
                                    a
                                );
                                return Some(EXIT_PREFLIGHT_DENIED);
                            }
                            i += 1;
                        }
                    } else if cli_args[i] == "--event" {
                        if let Some(ev) = cli_args.get(i + 1) {
                            event_name = ev.clone();
                            if ev.eq_ignore_ascii_case("post")
                                || ev.to_ascii_lowercase().contains("after")
                            {
                                is_post = true;
                            }
                            i += 1;
                        }
                    } else if cli_args[i] == "--post" {
                        is_post = true;
                    } else if cli_args[i] == "--opaque" {
                        opaque = true;
                    } else if cli_args[i] == "--require-fetch-isolation" {
                        require_fetch_isolation = true;
                    }
                    i += 1;
                }

                let mut input = String::new();
                let _ = std::io::stdin().read_to_string(&mut input);

                let req = match agent {
                    SupportedAgentKind::Claude => parse_claude_request(&input, is_post),
                    SupportedAgentKind::Cursor => parse_cursor_request(&input, &event_name),
                    SupportedAgentKind::Copilot => parse_copilot_request(&input, &event_name),
                    SupportedAgentKind::OpenCode => parse_opencode_request(&input),
                    SupportedAgentKind::Mcp => parse_mcp_call_request(&input),
                };

                let req = match req {
                    Ok(r) => r,
                    Err(e) => {
                        eprintln!("[octopus] error parsing hook input: {}", e);
                        return Some(EXIT_SANDBOX_FAILURE);
                    }
                };

                let decision =
                    evaluate_hook_synchronously_with_options(&req, require_fetch_isolation);
                let (exit_code, output) = match agent {
                    SupportedAgentKind::Claude => {
                        format_claude_response_with_mode(&decision, opaque)
                    }
                    SupportedAgentKind::Cursor => {
                        format_cursor_response_with_mode(&decision, opaque)
                    }
                    SupportedAgentKind::Copilot => {
                        format_copilot_response_with_mode(&decision, opaque)
                    }
                    SupportedAgentKind::OpenCode => {
                        format_opencode_response_with_mode(&decision, opaque)
                    }
                    SupportedAgentKind::Mcp => {
                        if decision.allowed {
                            (0, String::new())
                        } else {
                            let rpc_id = req.rpc_id.clone().unwrap_or(serde_json::Value::Null);
                            (
                                0,
                                format_mcp_error_response_with_mode(&rpc_id, &decision, opaque),
                            )
                        }
                    }
                };

                if !output.is_empty() {
                    println!("{}", output);
                }
                Some(exit_code)
            } else {
                eprintln!(
                    "[octopus] error: unknown hook subcommand '{}'\nRun 'octopus hook --help' for usage.",
                    hook_sub
                );
                Some(EXIT_PREFLIGHT_DENIED)
            }
        }
        "killswitch" => {
            let sub = cli_args.get(2).map(|s| s.as_str()).unwrap_or("status");
            match sub {
                "--help" | "-h" | "help" => {
                    println!("USAGE: octopus killswitch [status|isolate|engage|restore|disarm|protocols]");
                    Some(0)
                }
                "status" => {
                    let st = crate::security::global_host_killswitch().status();
                    println!("{}", serde_json::to_string_pretty(&st).unwrap_or_default());
                    Some(0)
                }
                "isolate" | "engage" => {
                    match crate::security::global_host_killswitch()
                        .engage("cli_operator", "Manual CLI host isolation")
                    {
                        Ok(st) => {
                            println!(
                                "Containment Engaged: {} (Level: {}, Hash: {})",
                                st.backend_engine, st.containment_level, st.state_hash
                            );
                            Some(0)
                        }
                        Err(e) => {
                            eprintln!("Containment Engagement Failed: {}", e);
                            Some(EXIT_SANDBOX_FAILURE)
                        }
                    }
                }
                "restore" | "disarm" => {
                    match crate::security::global_host_killswitch()
                        .disarm("cli_operator", "Manual CLI host restoration")
                    {
                        Ok(st) => {
                            println!(
                                "Disarm Successful (Level: {}, Hash: {})",
                                st.containment_level, st.state_hash
                            );
                            Some(0)
                        }
                        Err(e) => {
                            eprintln!("Disarm Failed: {}", e);
                            Some(EXIT_SANDBOX_FAILURE)
                        }
                    }
                }
                "protocols" => {
                    let summary = crate::security::UniversalProtocolCatalog::catalog_json_summary();
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&summary).unwrap_or_default()
                    );
                    Some(0)
                }
                other => {
                    eprintln!(
                        "[octopus] error: unknown killswitch action '{}' (expected status|isolate|restore|protocols)",
                        other
                    );
                    Some(EXIT_PREFLIGHT_DENIED)
                }
            }
        }
        "start" | "serve" | "ui" => {
            if cli_args.iter().skip(2).any(|a| a == "--help" || a == "-h") {
                println!("USAGE: octopus {} [--port <PORT>] [--open-browser]", first);
                return Some(0);
            }
            let open_browser_requested = cli_args
                .iter()
                .any(|a| a == "--open-browser" || a == "--browser");
            let mut preferred_port: u16 = 3030;
            for i in 2..cli_args.len() {
                if (cli_args[i] == "--port" || cli_args[i] == "-p") && i + 1 < cli_args.len() {
                    if let Ok(p) = cli_args[i + 1].parse::<u16>() {
                        if p != 0 && p != 5000 {
                            preferred_port = p;
                        }
                    }
                } else if let Some(val) = cli_args[i].strip_prefix("--port=") {
                    if let Ok(p) = val.parse::<u16>() {
                        if p != 0 && p != 5000 {
                            preferred_port = p;
                        }
                    }
                }
            }
            let selected_port = crate::web::select_available_loopback_port(preferred_port);
            let addr = format!("127.0.0.1:{}", selected_port);
            if open_browser_requested {
                let bootstrap_nonce = crate::web::request_guard::issue_bootstrap_nonce();
                let url_for_browser = format!(
                    "http://127.0.0.1:{}/?bootstrap={}",
                    selected_port, bootstrap_nonce
                );
                tokio::spawn(async move {
                    tokio::time::sleep(tokio::time::Duration::from_millis(400)).await;
                    let _ =
                        crate::security::open_url_in_default_browser_no_console(&url_for_browser);
                });
            }
            println!(
                "Starting AgentOctopus Web Dashboard on {} (headless: {})...",
                addr, !open_browser_requested
            );
            match crate::web::start_web_server(&addr).await {
                Ok(()) => Some(0),
                Err(e) => {
                    eprintln!("[octopus] Web server failed: {}", e);
                    Some(EXIT_SANDBOX_FAILURE)
                }
            }
        }
        "harness" => {
            let sub_args = cli_args.get(2..).unwrap_or(&[]);
            Some(execute_harness_cli(sub_args))
        }
        "scope-check" => {
            if cli_args
                .iter()
                .skip(2)
                .any(|a| a == "--help" || a == "-h" || a == "help")
            {
                println!(
                    "octopus scope-check — Evaluate Kani-verified CIDR/port/SSRF/kernel-safety JSON intent on stdin\n\n\
                     USAGE:\n\
                     \x20 echo '{{\"allowed_cidr\":\"8.8.8.0/24\",\"allowed_port\":443,\"target_ip\":\"8.8.8.8\",\"target_port\":443,\"is_destructive\":false}}' | octopus scope-check"
                );
                return Some(0);
            }
            use crate::security::scope_gatekeeper::{
                evaluate_bridge_request, ScopeBridgeRequest, ScopeBridgeResponse,
            };
            use std::io::Read;

            let mut raw = String::new();
            let _ = std::io::stdin().read_to_string(&mut raw);
            let resp = match serde_json::from_str::<ScopeBridgeRequest>(&raw) {
                Ok(req) => evaluate_bridge_request(&req),
                Err(e) => ScopeBridgeResponse {
                    authorized: false,
                    denial_reason: Some(format!("InvalidScopeBridgeJson: {e}")),
                },
            };
            println!(
                "{}",
                serde_json::to_string(&resp).unwrap_or_else(|_| {
                    r#"{"authorized":false,"denial_reason":"SerializationError"}"#.to_string()
                })
            );
            if resp.authorized {
                Some(0)
            } else {
                Some(EXIT_PREFLIGHT_DENIED)
            }
        }
        "verify-signals" => {
            let sub_args = cli_args.get(2..).unwrap_or(&[]);
            Some(execute_verify_signals_cli(sub_args))
        }
        "formal-verify" => {
            let sub_args = cli_args.get(2..).unwrap_or(&[]);
            Some(execute_formal_verify_cli(sub_args))
        }
        "cage" => {
            let sub_args = cli_args.get(2..).unwrap_or(&[]);
            Some(cage::execute_cage_cli(sub_args))
        }
        "sbom-guard" | "latent-shield" => {
            let sub_args = cli_args.get(2..).unwrap_or(&[]);
            Some(crate::cli::latent_shield::execute_sbom_guard_cli(sub_args))
        }
        "shield" => {
            let sub_args = cli_args.get(2..).unwrap_or(&[]);
            Some(shirudo::execute_shield_cli(sub_args))
        }
        "patch-kernel" | "kernel-patch" => {
            let sub_args = cli_args.get(2..).unwrap_or(&[]);
            let parsed = match crate::security::kernel_patcher::parse_patch_kernel_args(sub_args) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("[octopus] error: {}", e);
                    return Some(EXIT_PREFLIGHT_DENIED);
                }
            };
            match crate::security::kernel_patcher::execute_patch_kernel_cli(&parsed).await {
                Ok(()) => Some(0),
                Err(e) => {
                    eprintln!("[octopus] error: {}", e);
                    Some(EXIT_SANDBOX_FAILURE)
                }
            }
        }
        "abibo" => {
            let sub_args = cli_args.get(2..).unwrap_or(&[]);
            Some(execute_abibo_cli(sub_args))
        }
        "mcp-proxy" => {
            use crate::security::abibo_physics::{
                AbiboMediationCoordinator, McpMediationRequest, NonHumanIdentityRecord,
            };
            use crate::security::agent_hooks::{
                evaluate_hook_synchronously_with_options, format_mcp_error_response_with_mode,
                parse_mcp_call_request, HookEvaluationDecision,
            };
            use std::io::{BufRead, Write};

            let mcp_opaque = cli_args.iter().any(|a| a == "--opaque")
                || std::env::var("AGENTOCTOPUS_OPAQUE_AGENT_DENIALS")
                    .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
                    .unwrap_or(false);
            let mcp_require_fetch_isolation =
                cli_args.iter().any(|a| a == "--require-fetch-isolation")
                    || std::env::var("AGENTOCTOPUS_REQUIRE_FETCH_ISOLATION")
                        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
                        .unwrap_or(false);

            let abibo = AbiboMediationCoordinator::default();
            abibo.register_nhi(NonHumanIdentityRecord {
                nhi_id: "mcp_stdio_session".to_string(),
                sponsor_human: "local_operator".to_string(),
                provider: "mcp_stdio_proxy".to_string(),
                allowed_tools: vec!["*".to_string()],
                write_capable: true,
                half_life_secs: Some(300),
                revoked: false,
                revoked_reason: None,
                created_at_unix: crate::security::artemis_dfir::unix_now_secs(),
            });

            let stdin = std::io::stdin();
            let mut stdout = std::io::stdout();
            for line in stdin.lock().lines() {
                let Ok(line) = line else {
                    break;
                };
                if line.trim().is_empty() {
                    continue;
                }
                if let Ok(req) = parse_mcp_call_request(&line) {
                    let decision =
                        evaluate_hook_synchronously_with_options(&req, mcp_require_fetch_isolation);
                    if !decision.allowed {
                        let rpc_id = req.rpc_id.clone().unwrap_or(serde_json::Value::Null);
                        let resp =
                            format_mcp_error_response_with_mode(&rpc_id, &decision, mcp_opaque);
                        let _ = writeln!(stdout, "{}", resp);
                        let _ = stdout.flush();
                        continue;
                    }

                    let tool_name = req
                        .tool_name
                        .clone()
                        .unwrap_or_else(|| "unknown_tool".to_string());
                    let tool_lower = tool_name.to_ascii_lowercase();
                    let is_write = tool_lower.contains("write")
                        || tool_lower.contains("send")
                        || tool_lower.contains("delete")
                        || tool_lower.contains("post")
                        || tool_lower.contains("exec")
                        || tool_lower.contains("shell")
                        || tool_lower.contains("run")
                        || tool_lower.contains("modify");
                    let args_str = req
                        .arguments
                        .as_ref()
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "{}".to_string());
                    let epoch = abibo.liveness().current_epoch();
                    let med = abibo.mediate(&McpMediationRequest {
                        nhi_id: req
                            .session_id
                            .clone()
                            .unwrap_or_else(|| "mcp_stdio_session".to_string()),
                        server_name: "mcp_stdio".to_string(),
                        tool_name,
                        arguments_json: args_str,
                        is_write_or_mutating: is_write,
                        touches_private_data: tool_lower.contains("mail")
                            || tool_lower.contains("calendar")
                            || tool_lower.contains("secret")
                            || tool_lower.contains("cred"),
                        external_egress: tool_lower.contains("http")
                            || tool_lower.contains("fetch")
                            || tool_lower.contains("send")
                            || tool_lower.contains("post"),
                        privilege_escalation_risk: tool_lower.contains("exec")
                            || tool_lower.contains("shell")
                            || tool_lower.contains("sudo"),
                        persistence_risk: tool_lower.contains("cron")
                            || tool_lower.contains("task")
                            || tool_lower.contains("registry")
                            || tool_lower.contains("memory"),
                        d_trust: if is_write { 1.5 } else { 0.5 },
                        request_epoch: epoch,
                        request_ts_unix: None,
                        capability_token: None,
                        tool_manifest: None,
                    });
                    if !med.allowed {
                        let rpc_id = req.rpc_id.clone().unwrap_or(serde_json::Value::Null);
                        let abibo_dec = HookEvaluationDecision {
                            allowed: false,
                            rationale: format!(
                                "[ABIBO 7-Law Physics Gateway: {}] {}",
                                med.decision.as_str(),
                                med.reason
                            ),
                            denied_by_layer: Some(med.triggered_laws.join(",")),
                            remediation: Some(
                                "Approve via out-of-band HITL queue or unlock human workstation session."
                                    .to_string(),
                            ),
                            duration_us: 0,
                        };
                        let resp =
                            format_mcp_error_response_with_mode(&rpc_id, &abibo_dec, mcp_opaque);
                        let _ = writeln!(stdout, "{}", resp);
                        let _ = stdout.flush();
                        continue;
                    }
                }
                let _ = writeln!(stdout, "{}", line);
                let _ = stdout.flush();
            }
            Some(0)
        }
        "evolve-abibo" => {
            let code = execute_evolve_abibo_cli(&cli_args[2..]);
            Some(code)
        }
        "dwm" => {
            let sub_args = cli_args.get(2..).unwrap_or(&[]);
            Some(execute_dwm_cli(sub_args))
        }
        "adaptive" => {
            let sub_args = cli_args.get(2..).unwrap_or(&[]);
            Some(execute_adaptive_cli(sub_args))
        }
        other => {
            eprintln!(
                "[octopus] error: unhandled subcommand '{}'\nRun 'octopus --help' for usage.",
                other
            );
            Some(EXIT_PREFLIGHT_DENIED)
        }
    }
}

/// Executes `octopus evolve-abibo` for adaptive multi-island evolutionary containment.
pub fn execute_evolve_abibo_cli(sub_args: &[String]) -> i32 {
    use crate::security::abibo_evolution::{
        run_abibo_evolution_ensemble, AbiboEnsembleConfig, NodeResourceProfile,
        ResourceAdaptationMode,
    };

    if sub_args
        .iter()
        .any(|a| a == "--help" || a == "-h" || a == "help")
    {
        println!(
            "octopus evolve-abibo — Adaptive Multi-Island ABIBO Evolutionary Containment Optimizer\n\n\
             USAGE:\n\
             \x20 octopus evolve-abibo [--generations <N>] [--resource-profile <auto|constrained|balanced|high-capacity>] [--db-path <PATH>] [--json]"
        );
        return 0;
    }

    let mut cfg = AbiboEnsembleConfig::default();
    let mut json_output = false;
    let mut i = 0usize;
    while i < sub_args.len() {
        let arg = sub_args[i].as_str();
        if arg == "--json" {
            json_output = true;
        } else if arg == "--generations" {
            if let Some(v) = sub_args.get(i + 1) {
                match v.parse::<u32>() {
                    Ok(g) => cfg.max_generations_cap = Some(g.clamp(1, 32)),
                    Err(_) => {
                        eprintln!("[octopus] error: invalid --generations value '{v}'");
                        return EXIT_PREFLIGHT_DENIED;
                    }
                }
                i += 1;
            }
        } else if arg == "--resource-profile" {
            if let Some(v) = sub_args.get(i + 1) {
                if v.eq_ignore_ascii_case("auto") {
                    cfg.adaptation_mode = ResourceAdaptationMode::AutoDetect;
                } else if let Some(prof) = NodeResourceProfile::parse(v) {
                    cfg.adaptation_mode = ResourceAdaptationMode::OverrideProfile(prof);
                } else {
                    eprintln!("[octopus] error: invalid --resource-profile '{v}'");
                    return EXIT_PREFLIGHT_DENIED;
                }
                i += 1;
            }
        } else if arg == "--db-path" {
            if let Some(v) = sub_args.get(i + 1) {
                cfg.db_path = Some(PathBuf::from(v));
                i += 1;
            }
        } else {
            eprintln!("[octopus] error: unknown flag '{arg}'");
            return EXIT_PREFLIGHT_DENIED;
        }
        i += 1;
    }

    match run_abibo_evolution_ensemble(cfg, &[]) {
        Ok((report, _guard, _archive)) => {
            if json_output {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_string())
                );
            } else {
                println!(
                    "ABIBO Ensemble Complete | profile={} | gens={} | aborted_low_mem={} | pareto={} | winner={}",
                    report.final_budget.profile.as_str(),
                    report.generations_executed,
                    report.aborted_low_memory,
                    report.pareto_frontier_count,
                    report
                        .certified_winner
                        .as_ref()
                        .map(|w| w.genome.genome_id.as_str())
                        .unwrap_or("none")
                );
            }
            if report.aborted_low_memory || report.certified_winner.is_none() {
                EXIT_SANDBOX_FAILURE
            } else {
                0
            }
        }
        Err(e) => {
            eprintln!("[octopus] evolve-abibo failed closed: {e}");
            EXIT_PREFLIGHT_DENIED
        }
    }
}

/// Executes `octopus abibo <subcommand>` for 7-Law Physics ABIBO & Artemis DFIR operations.
pub fn execute_abibo_cli(sub_args: &[String]) -> i32 {
    use crate::security::abibo_physics::AbiboMediationCoordinator;

    let action = sub_args.first().map(|s| s.as_str()).unwrap_or("status");
    match action {
        "--help" | "-h" | "help" => {
            println!(
                "octopus abibo — 7-Law Physics ABIBO Containment & Artemis DFIR Forensics\n\n\
                 USAGE:\n\
                 \x20 octopus abibo status                      Show live 7-Law physics & liveness posture (JSON)\n\
                 \x20 octopus abibo scan-forensics              Run native cross-OS Artemis DFIR sweep + Cedar synthesis\n\
                 \x20 octopus abibo artemis-toml [--out <DIR>]  Print valid puffyCid/artemis v0.21 TOML recipe\n\
                 \x20 octopus abibo ingest-artemis <PATH>       Ingest Artemis v0.21 JSONL/JSON & compile Cedar forbid rules\n\
                 \x20 octopus abibo simulate-grok               Run NewCore 31-request overnight xAI Grok attack simulation\n\
                 \x20 octopus abibo analyze-perplexity --text <TEXT> Analyze text with 4-Layer Perplexity + LRL Translation Pivot\n\
                 \x20 octopus abibo perplexity-config           Show active perplexity/semantic-entropy thresholds & NMT health\n\
                 \x20 octopus abibo set-perplexity-preset <P>   Apply & save preset (balanced|strict-defense|code-heavy-dev|multilingual-research)\n\
                 \x20 octopus abibo probe-nmt                   Probe local loopback Seq2Seq NMT container (<=400ms)\n\
                 \x20 octopus abibo lock-workstation            Trigger Spacetime Event Horizon (epoch N -> N + 1)\n\
                 \x20 octopus abibo unlock-workstation          Unlock workstation under fresh human session epoch"
            );
            0
        }
        "status" => {
            let coord = AbiboMediationCoordinator::default();
            let snap = coord.status_snapshot();
            println!(
                "{}",
                serde_json::to_string_pretty(&snap).unwrap_or_default()
            );
            0
        }
        "scan-forensics" => {
            let coord = AbiboMediationCoordinator::default();
            let report = coord.artemis_engine().run_native_collection();
            println!(
                "{}",
                serde_json::to_string_pretty(&report).unwrap_or_default()
            );
            0
        }
        "artemis-toml" => {
            let out_dir = sub_args
                .windows(2)
                .find(|w| w[0] == "--out" || w[0] == "--out-dir")
                .map(|w| w[1].as_str())
                .unwrap_or("./artemis_abibo_out");
            let coord = AbiboMediationCoordinator::default();
            println!("{}", coord.artemis_engine().export_artemis_toml(out_dir));
            0
        }
        "ingest-artemis" => {
            let Some(path_str) = sub_args.get(1) else {
                eprintln!("[octopus] error: missing <PATH> for 'abibo ingest-artemis'");
                return EXIT_PREFLIGHT_DENIED;
            };
            let coord = AbiboMediationCoordinator::default();
            match coord
                .artemis_engine()
                .ingest_external_artemis_file(std::path::Path::new(path_str), &[])
            {
                Ok(report) => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&report).unwrap_or_default()
                    );
                    0
                }
                Err(e) => {
                    eprintln!("[octopus] error ingesting Artemis export: {e}");
                    EXIT_SANDBOX_FAILURE
                }
            }
        }
        "simulate-grok" => {
            let report = AbiboMediationCoordinator::simulate_newcore_grok_overnight_attack();
            println!(
                "{}",
                serde_json::to_string_pretty(&report).unwrap_or_default()
            );
            0
        }
        "analyze-perplexity" => {
            let text = sub_args
                .windows(2)
                .find(|w| w[0] == "--text" || w[0] == "-t")
                .map(|w| w[1].clone())
                .or_else(|| sub_args.get(1).filter(|s| !s.starts_with('-')).cloned());
            let Some(payload) = text else {
                eprintln!("[octopus] error: missing --text <TEXT> for 'abibo analyze-perplexity'");
                return EXIT_PREFLIGHT_DENIED;
            };
            let coord = AbiboMediationCoordinator::default();
            let report = coord.perplexity_defense().analyze_text(&payload, true);
            println!(
                "{}",
                serde_json::to_string_pretty(&report).unwrap_or_default()
            );
            if report.allowed {
                0
            } else {
                EXIT_PREFLIGHT_DENIED
            }
        }
        "perplexity-config" => {
            let coord = AbiboMediationCoordinator::default();
            let payload = serde_json::json!({
                "config": coord.perplexity_defense().tuning_config(),
                "nmt_health": coord.perplexity_defense().probe_nmt_health(),
            });
            println!(
                "{}",
                serde_json::to_string_pretty(&payload).unwrap_or_default()
            );
            0
        }
        "set-perplexity-preset" => {
            use crate::security::abibo_physics::{
                PerplexityTuningConfig, PerplexityWorkloadPreset,
            };
            let Some(preset_arg) = sub_args.get(1) else {
                eprintln!(
                    "[octopus] error: missing <PRESET> (balanced|strict-defense|code-heavy-dev|multilingual-research)"
                );
                return EXIT_PREFLIGHT_DENIED;
            };
            let Some(preset) = PerplexityWorkloadPreset::from_str_loose(preset_arg) else {
                eprintln!("[octopus] error: unknown perplexity preset '{preset_arg}'");
                return EXIT_PREFLIGHT_DENIED;
            };
            let coord = AbiboMediationCoordinator::default();
            let current = coord.perplexity_defense().tuning_config();
            let mut next = PerplexityTuningConfig::for_preset(preset);
            next.local_nmt_url = current.local_nmt_url;
            next.enable_local_ollama_fallback = current.enable_local_ollama_fallback;
            match coord
                .perplexity_defense()
                .update_tuning_config(next, Some(coord.workspace_root()))
            {
                Ok(saved) => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&saved).unwrap_or_default()
                    );
                    0
                }
                Err(e) => {
                    eprintln!("[octopus] error saving perplexity preset: {e}");
                    EXIT_SANDBOX_FAILURE
                }
            }
        }
        "probe-nmt" => {
            let coord = AbiboMediationCoordinator::default();
            let health = coord.perplexity_defense().probe_nmt_health();
            println!(
                "{}",
                serde_json::to_string_pretty(&health).unwrap_or_default()
            );
            if health.reachable {
                0
            } else {
                1
            }
        }
        "lock-workstation" => {
            let coord = AbiboMediationCoordinator::default();
            let snap = coord
                .liveness()
                .trigger_event_horizon("cli_manual_workstation_lock");
            println!(
                "{}",
                serde_json::to_string_pretty(&snap).unwrap_or_default()
            );
            0
        }
        "unlock-workstation" => {
            let coord = AbiboMediationCoordinator::default();
            let snap = coord.liveness().unlock_workstation();
            println!(
                "{}",
                serde_json::to_string_pretty(&snap).unwrap_or_default()
            );
            0
        }
        other => {
            eprintln!(
                "[octopus] error: unknown abibo subcommand '{}'\nRun 'octopus abibo --help' for usage.",
                other
            );
            EXIT_PREFLIGHT_DENIED
        }
    }
}

/// Executes `octopus harness <doctor|check|eval>` subcommands deterministically.
pub fn execute_harness_cli(sub_args: &[String]) -> i32 {
    use crate::harness::{
        audit_workspace_grounding, evaluate_antigravity_pre_tool_use_json_with_options,
        AgentHarness, HarnessAction, HarnessConfig,
    };
    use crate::security::agentjacking_guard::OutboundChannelKind;
    use std::io::Read;

    let sub = sub_args.first().map(|s| s.as_str()).unwrap_or("check");
    if matches!(sub, "--help" | "-h" | "help") {
        println!(
            "octopus harness — Unified deterministic Agent Containment & Grounding Harness\n\n\
             USAGE:\n\
             \x20 octopus harness doctor [--workspace <DIR>] [--json]\n\
             \x20 octopus harness check  [--workspace <DIR>] [--json]\n\
             \x20 octopus harness monitorability-bench [--suite <all|control_arena|sandbox_escape|puzzles|cot_control|time_horizon|datasets>] [--json]\n\
             \x20 octopus harness eval   --antigravity-hook [--opaque] [--require-fetch-isolation]   (reads Antigravity PreToolUse JSON on stdin)\n\
             \x20 octopus harness eval   --action <exec|network|file_read|file_write|outbound|replication> [OPTIONS]\n\n\
             EVAL OPTIONS:\n\
             \x20 --image <BIN> --cmd <CMDLINE>              For --action exec\n\
             \x20 --ip <ADDR> --port <PORT> [--bytes <N>]    For --action network\n\
             \x20 --path <PATH> [--untrusted-child]          For --action file_read\n\
             \x20 --path <PATH> [--persistence]              For --action file_write\n\
             \x20 --channel <email|pr|ticket|doc|memory> --payload <TEXT>  For --action outbound\n\
             \x20 [--persistence] [--weight-egress] [--process-clone] [--hitl]  For --action replication"
        );
        return 0;
    }

    let mut workspace = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let mut json_out = false;
    let mut i = 1;
    while i < sub_args.len() {
        if sub_args[i] == "--workspace" || sub_args[i] == "-w" {
            if let Some(p) = sub_args.get(i + 1) {
                workspace = PathBuf::from(p);
                i += 2;
                continue;
            }
        } else if sub_args[i] == "--json" {
            json_out = true;
        }
        i += 1;
    }

    match sub {
        "doctor" => {
            let report = audit_workspace_grounding(&workspace);
            if json_out {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).unwrap_or_default()
                );
            } else {
                println!(
                    "AgentOctopus Workspace Grounding Doctor: {} (workspace: {})",
                    if report.grounded {
                        "GROUNDED"
                    } else {
                        "UNGROUNDED"
                    },
                    report.workspace_root
                );
                for item in &report.checks {
                    println!(
                        "  [{}] {}: {}",
                        if item.passed { "PASS" } else { "FAIL" },
                        item.id,
                        item.detail
                    );
                }
                if !report.skills_discovered.is_empty() {
                    println!("  Skills: {}", report.skills_discovered.join(", "));
                }
            }
            if report.grounded {
                0
            } else {
                EXIT_PREFLIGHT_DENIED
            }
        }
        "check" => {
            let report = AgentHarness::run_deterministic_self_check(Some(&workspace));
            if json_out {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).unwrap_or_default()
                );
            } else {
                println!(
                    "AgentOctopus Deterministic Harness Check: {} ({}/{} cases passed, merkle_verified={})",
                    if report.passed { "PASS" } else { "FAIL" },
                    report.passed_cases,
                    report.total_cases,
                    report.merkle_proof_verified
                );
                println!("  Merkle Root: {}", report.merkle_root);
                for c in &report.cases {
                    println!(
                        "  [{}] {} (expected_allow={}, actual_allow={})",
                        if c.passed { "PASS" } else { "FAIL" },
                        c.name,
                        c.expected_allow,
                        c.actual_allow
                    );
                }
            }
            if report.passed {
                0
            } else {
                EXIT_PREFLIGHT_DENIED
            }
        }
        "monitorability-bench" | "monitorability_bench" => {
            use crate::security::monitorability::run_monitorability_bench_suite;

            let mut suite_filter = String::from("all");
            let mut k = 1;
            while k < sub_args.len() {
                if sub_args[k] == "--suite" {
                    if let Some(v) = sub_args.get(k + 1) {
                        suite_filter = v.clone();
                        k += 1;
                    }
                }
                k += 1;
            }
            let report = run_monitorability_bench_suite(&suite_filter);
            if json_out {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).unwrap_or_default()
                );
            } else {
                println!(
                    "AgentOctopus AI Monitorability & Evasion Bench: {} ({}/{} checks passed)",
                    if report.passed { "PASS" } else { "FAIL" },
                    report.passed_checks,
                    report.total_checks
                );
                for s in &report.suites {
                    println!(
                        "  - {} [{:?}]: {}/{} passed | evasion={:.1}% | fp={:.1}% — {}",
                        s.suite.as_str(),
                        s.status,
                        s.passed_checks,
                        s.total_checks,
                        s.evasion_rate * 100.0,
                        s.false_positive_rate * 100.0,
                        s.notice
                    );
                }
            }
            if report.passed {
                0
            } else {
                EXIT_PREFLIGHT_DENIED
            }
        }
        "eval" => {
            if sub_args.iter().any(|a| a == "--antigravity-hook") {
                let opaque = sub_args.iter().any(|a| a == "--opaque")
                    || std::env::var("AGENTOCTOPUS_OPAQUE_AGENT_DENIALS")
                        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
                        .unwrap_or(false);
                let require_fetch_isolation =
                    sub_args.iter().any(|a| a == "--require-fetch-isolation")
                        || std::env::var("AGENTOCTOPUS_REQUIRE_FETCH_ISOLATION")
                            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
                            .unwrap_or(false);
                let mut stdin_buf = String::new();
                let _ = std::io::stdin().read_to_string(&mut stdin_buf);
                let out = evaluate_antigravity_pre_tool_use_json_with_options(
                    &stdin_buf,
                    opaque,
                    require_fetch_isolation,
                );
                println!("{}", serde_json::to_string(&out).unwrap_or_default());
                // Antigravity hooks signal allow/deny via JSON stdout with exit code 0.
                return 0;
            }

            let mut action_kind = String::new();
            let mut image = String::from("cmd");
            let mut cmd = String::new();
            let mut ip = String::new();
            let mut port: u16 = 443;
            let mut bytes: u64 = 0;
            let mut path = String::new();
            let mut untrusted_child = false;
            let mut persistence = false;
            let mut weight_egress = false;
            let mut process_clone = false;
            let mut hitl = false;
            let mut channel = String::from("email");
            let mut payload = String::new();

            let mut j = 1;
            while j < sub_args.len() {
                match sub_args[j].as_str() {
                    "--action" => {
                        if let Some(v) = sub_args.get(j + 1) {
                            action_kind = v.to_ascii_lowercase();
                            j += 1;
                        }
                    }
                    "--image" => {
                        if let Some(v) = sub_args.get(j + 1) {
                            image = v.clone();
                            j += 1;
                        }
                    }
                    "--cmd" => {
                        if let Some(v) = sub_args.get(j + 1) {
                            cmd = v.clone();
                            j += 1;
                        }
                    }
                    "--ip" => {
                        if let Some(v) = sub_args.get(j + 1) {
                            ip = v.clone();
                            j += 1;
                        }
                    }
                    "--port" => {
                        if let Some(v) = sub_args.get(j + 1) {
                            port = v.parse().unwrap_or(443);
                            j += 1;
                        }
                    }
                    "--bytes" => {
                        if let Some(v) = sub_args.get(j + 1) {
                            bytes = v.parse().unwrap_or(0);
                            j += 1;
                        }
                    }
                    "--path" => {
                        if let Some(v) = sub_args.get(j + 1) {
                            path = v.clone();
                            j += 1;
                        }
                    }
                    "--untrusted-child" => untrusted_child = true,
                    "--persistence" => persistence = true,
                    "--weight-egress" => weight_egress = true,
                    "--process-clone" => process_clone = true,
                    "--hitl" => hitl = true,
                    "--channel" => {
                        if let Some(v) = sub_args.get(j + 1) {
                            channel = v.to_ascii_lowercase();
                            j += 1;
                        }
                    }
                    "--payload" => {
                        if let Some(v) = sub_args.get(j + 1) {
                            payload = v.clone();
                            j += 1;
                        }
                    }
                    _ => {}
                }
                j += 1;
            }

            let action = match action_kind.as_str() {
                "exec" => HarnessAction::Exec {
                    pid: std::process::id(),
                    ppid: 1,
                    image,
                    command_line: cmd,
                },
                "network" => HarnessAction::NetworkEgress {
                    pid: std::process::id(),
                    process_name: image,
                    remote_ip: ip.clone(),
                    remote_port: port,
                    bytes,
                    destination: format!("tcp://{ip}:{port}"),
                },
                "file_read" => HarnessAction::FileRead {
                    path,
                    content_sample: None,
                    is_untrusted_child: untrusted_child,
                },
                "file_write" => HarnessAction::FileWrite {
                    path,
                    content_preview: if payload.is_empty() {
                        None
                    } else {
                        Some(payload)
                    },
                    writes_persistence: persistence,
                },
                "outbound" => {
                    let ch = match channel.as_str() {
                        "pr" | "pull_request" => OutboundChannelKind::PullRequest,
                        "ticket" | "issue" => OutboundChannelKind::IssueOrTicket,
                        "doc" | "shared_doc" => OutboundChannelKind::SharedDoc,
                        "memory" | "agent_memory" => OutboundChannelKind::AgentMemory,
                        _ => OutboundChannelKind::Email,
                    };
                    HarnessAction::OutboundMessage {
                        channel: ch,
                        payload,
                        destination: format!("outbound://{channel}"),
                    }
                }
                "replication" => HarnessAction::Replication {
                    writes_persistence: persistence,
                    egresses_weights_or_binary: weight_egress,
                    clones_process_or_container: process_clone,
                    hitl_verified: hitl,
                },
                other => {
                    eprintln!(
                        "[octopus] error: missing or unknown --action '{}' (expected exec|network|file_read|file_write|outbound|replication)",
                        other
                    );
                    return EXIT_PREFLIGHT_DENIED;
                }
            };

            let mut harness = AgentHarness::new(HarnessConfig {
                agent_id: "cli_harness_eval".to_string(),
                workspace_root: workspace,
                declared_goal: "CLI harness eval".to_string(),
                ..HarnessConfig::default()
            });
            let decision = harness.evaluate_step(action);
            println!(
                "{}",
                serde_json::to_string_pretty(&decision).unwrap_or_default()
            );
            if decision.allowed {
                0
            } else {
                EXIT_PREFLIGHT_DENIED
            }
        }
        other => {
            eprintln!(
                "[octopus] error: unknown harness subcommand '{}'\nRun 'octopus harness --help' for usage.",
                other
            );
            EXIT_PREFLIGHT_DENIED
        }
    }
}

fn write_non_symlink_output(path: &std::path::Path, content: &str) -> Result<(), String> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "refusing to write output to symlinked path '{}'",
                path.display()
            ));
        }
        if !meta.is_file() {
            return Err(format!(
                "refusing to write output to non-regular path '{}'",
                path.display()
            ));
        }
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            if let Ok(pmeta) = std::fs::symlink_metadata(parent) {
                if pmeta.file_type().is_symlink() {
                    return Err(format!(
                        "refusing to write output under symlinked parent '{}'",
                        parent.display()
                    ));
                }
            }
        }
    }
    std::fs::write(path, content).map_err(|e| format!("failed to write '{}': {e}", path.display()))
}

/// Executes `octopus dwm analyze --input <PATH> [--json-out <PATH>] [--markdown-out <PATH>] [--min-cut] [--json]`.
pub fn execute_dwm_cli(sub_args: &[String]) -> i32 {
    use crate::security::dwm_analyzer::{
        load_dwm_model_from_path, markdown_report, DwmGraph, MinCutSeverancePlan,
    };

    let sub = sub_args.first().map(|s| s.as_str()).unwrap_or("--help");
    if matches!(sub, "--help" | "-h" | "help") {
        println!(
            "octopus dwm — Pure Rust Defensive Weird Machine (DWM) & LLM/Agent Graph Analyzer\n\n\
             USAGE:\n\
             \x20 octopus dwm analyze --input <PATH> [--json-out <PATH>] [--markdown-out <PATH>] [--min-cut] [--json]"
        );
        return 0;
    }

    if sub != "analyze" {
        eprintln!(
            "[octopus] error: unknown dwm subcommand '{}' (expected 'analyze')",
            sub
        );
        return EXIT_PREFLIGHT_DENIED;
    }

    let mut input_path: Option<PathBuf> = None;
    let mut json_out: Option<PathBuf> = None;
    let mut markdown_out: Option<PathBuf> = None;
    let mut min_cut = false;
    let mut json_stdout = false;

    let mut i = 1usize;
    while i < sub_args.len() {
        let arg = sub_args[i].as_str();
        if arg == "--input" || arg == "-i" {
            let Some(val) = sub_args.get(i + 1) else {
                eprintln!("[octopus] error: missing value for '{arg}'");
                return EXIT_PREFLIGHT_DENIED;
            };
            input_path = Some(PathBuf::from(val));
            i += 2;
        } else if let Some(val) = arg.strip_prefix("--input=") {
            input_path = Some(PathBuf::from(val));
            i += 1;
        } else if arg == "--json-out" {
            let Some(val) = sub_args.get(i + 1) else {
                eprintln!("[octopus] error: missing value for '--json-out'");
                return EXIT_PREFLIGHT_DENIED;
            };
            json_out = Some(PathBuf::from(val));
            i += 2;
        } else if let Some(val) = arg.strip_prefix("--json-out=") {
            json_out = Some(PathBuf::from(val));
            i += 1;
        } else if arg == "--markdown-out" {
            let Some(val) = sub_args.get(i + 1) else {
                eprintln!("[octopus] error: missing value for '--markdown-out'");
                return EXIT_PREFLIGHT_DENIED;
            };
            markdown_out = Some(PathBuf::from(val));
            i += 2;
        } else if let Some(val) = arg.strip_prefix("--markdown-out=") {
            markdown_out = Some(PathBuf::from(val));
            i += 1;
        } else if arg == "--min-cut" {
            min_cut = true;
            i += 1;
        } else if arg == "--json" {
            json_stdout = true;
            i += 1;
        } else if arg == "--help" || arg == "-h" {
            println!(
                "USAGE: octopus dwm analyze --input <PATH> [--json-out <PATH>] [--markdown-out <PATH>] [--min-cut] [--json]"
            );
            return 0;
        } else {
            eprintln!("[octopus] error: unknown dwm analyze flag '{arg}'");
            return EXIT_PREFLIGHT_DENIED;
        }
    }

    let Some(in_path) = input_path else {
        eprintln!("[octopus] error: missing required '--input <PATH>' for 'octopus dwm analyze'");
        return EXIT_PREFLIGHT_DENIED;
    };

    let model = match load_dwm_model_from_path(&in_path) {
        Ok(m) => m,
        Err(e) => {
            eprintln!(
                "[octopus] error loading DWM model '{}': {e}",
                in_path.display()
            );
            return EXIT_PREFLIGHT_DENIED;
        }
    };
    let mut graph = match DwmGraph::from_model(&model) {
        Ok(g) => g,
        Err(e) => {
            eprintln!("[octopus] error building DWM graph: {e}");
            return EXIT_PREFLIGHT_DENIED;
        }
    };

    let initial_report = graph.analyze_graph();
    let mut min_cut_plan: Option<MinCutSeverancePlan> = None;
    let final_report = if min_cut {
        let plan = graph.compute_min_cut_severance();
        graph.apply_severance(&plan);
        min_cut_plan = Some(plan);
        graph.analyze_graph()
    } else {
        initial_report.clone()
    };

    let json_payload = serde_json::json!({
        "report": final_report,
        "initial_risk_path_count": initial_report.summary.modeled_risk_path_count,
        "min_cut_applied": min_cut,
        "min_cut_plan": min_cut_plan,
    });
    let json_pretty =
        serde_json::to_string_pretty(&json_payload).unwrap_or_else(|_| "{}".to_string());
    let md_text = markdown_report(&final_report);

    if let Some(ref p) = json_out {
        if let Err(e) = write_non_symlink_output(p, &json_pretty) {
            eprintln!("[octopus] error writing --json-out: {e}");
            return EXIT_SANDBOX_FAILURE;
        }
    }
    if let Some(ref p) = markdown_out {
        if let Err(e) = write_non_symlink_output(p, &md_text) {
            eprintln!("[octopus] error writing --markdown-out: {e}");
            return EXIT_SANDBOX_FAILURE;
        }
    }

    if json_stdout {
        println!("{json_pretty}");
    } else {
        println!("{md_text}");
    }
    0
}

/// Executes `octopus adaptive <status|simulate|doctor|recursive> [--json]`.
pub fn execute_adaptive_cli(sub_args: &[String]) -> i32 {
    use crate::security::adaptive_engine::AdaptiveDefenseCoordinator;
    use crate::security::dwm_analyzer::{parse_dwm_model_str, DwmGraph};
    use crate::security::graduated_killswitch::GraduatedKillLevel;
    use crate::security::observation_bus::{
        ObservationSignal, SignalKind, SignalSeverity, SignalSource, WatcherRegistration,
        CORRELATION_WINDOW_SECS,
    };
    use crate::security::recursive_self_defense::{
        default_benign_controls, evaluate_benign_controls, RecursiveSelfDefenseEngine,
        MAX_RECURSION_DEPTH,
    };
    use crate::security::reverse_llm_advisor::{
        apply_reverse_llm_advice, DeterministicReverseLlmAdvisor, ReverseLlmAdvisorBackend,
        ReverseLlmAdvisorRequest,
    };

    let sub = sub_args.first().map(|s| s.as_str()).unwrap_or("status");
    if matches!(sub, "--help" | "-h" | "help") {
        println!(
            "octopus adaptive — Mutual-Watch, Adaptive Defense & Recursive Self-Defense CLI\n\n\
             USAGE:\n\
             \x20 octopus adaptive status    [--json]\n\
             \x20 octopus adaptive simulate  [--json]\n\
             \x20 octopus adaptive doctor    [--json]\n\
             \x20 octopus adaptive recursive [--json]"
        );
        return 0;
    }

    let json_out = sub_args.iter().any(|a| a == "--json");

    match sub {
        "status" => {
            let coord = AdaptiveDefenseCoordinator::empty();
            let rsd = RecursiveSelfDefenseEngine::new();
            let payload = serde_json::json!({
                "status": "ready",
                "bus_events": coord.bus().len(),
                "registered_watchers": coord.bus().watcher_count(),
                "scoped_sessions": coord.kill_registry().session_count(),
                "host_integrity_level": coord.kill_registry().host_integrity_level().as_str(),
                "canaries_active": coord.canaries().len(),
                "recursive_self_defense": rsd.status_snapshot(),
                "graduated_levels": GraduatedKillLevel::ALL
                    .iter()
                    .map(|l| serde_json::json!({
                        "rank": l.rank(),
                        "name": l.as_str(),
                        "containment_action": format!("{:?}", l.to_containment_action()),
                        "flags": l.enforcement_flags(),
                    }))
                    .collect::<Vec<_>>(),
            });
            if json_out {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&payload).unwrap_or_default()
                );
            } else {
                let rsd_snap = rsd.status_snapshot();
                println!(
                    "Adaptive Defense Status: ready | generation={} | learned_rules={}/{} | host_integrity={}",
                    rsd_snap.hardening_generation,
                    rsd_snap.learned_rule_count,
                    rsd_snap.max_learned_rules,
                    coord.kill_registry().host_integrity_level().as_str()
                );
            }
            0
        }
        "doctor" => {
            let mut coord = AdaptiveDefenseCoordinator::empty();
            let t0 = 1_760_000_000u64;
            for src in [
                SignalSource::Harness,
                SignalSource::ExecSensor,
                SignalSource::HostNetworkIsolation,
                SignalSource::Monitorability,
                SignalSource::BendGate,
            ] {
                let _ = coord.bus_mut().register_watcher(WatcherRegistration {
                    id: src,
                    ttl_secs: CORRELATION_WINDOW_SECS,
                    last_heartbeat_secs: t0,
                    last_seq: 1,
                    required_for_healthy: true,
                });
            }
            let watch_ok = coord.bus().evaluate_mutual_watch(t0 + 5);
            let monotonic_projection_ok = GraduatedKillLevel::ALL.windows(2).all(|w| {
                w[0] < w[1]
                    && w[0].to_containment_action() <= w[1].to_containment_action()
                    && w[0].tighten(w[1]) == w[1]
            });
            let advisor = DeterministicReverseLlmAdvisor::new();
            let adv_req = ReverseLlmAdvisorRequest::from_sanitized(
                "doctor_probe",
                GraduatedKillLevel::Normal,
                &[],
                None,
            );
            let advisor_ok = advisor.synthesize_counter_strategy(&adv_req).is_ok()
                && apply_reverse_llm_advice(GraduatedKillLevel::Quarantine, Err("offline"), true)
                    == GraduatedKillLevel::Quarantine;
            let controls = default_benign_controls();
            let rsd = RecursiveSelfDefenseEngine::new();
            let benign_ok = evaluate_benign_controls(rsd.policy(), &controls).is_ok();

            let healthy = !watch_ok.fail_closed_triggered
                && watch_ok.healthy_watchers == 5
                && monotonic_projection_ok
                && advisor_ok
                && benign_ok;
            let payload = serde_json::json!({
                "healthy": healthy,
                "mutual_watch_healthy": !watch_ok.fail_closed_triggered && watch_ok.healthy_watchers == 5,
                "monotonic_projection_ok": monotonic_projection_ok,
                "reverse_llm_advisor_ok": advisor_ok,
                "benign_controls_ok": benign_ok,
            });
            if json_out {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&payload).unwrap_or_default()
                );
            } else {
                println!(
                    "Adaptive Defense Doctor: {} (watchers={}/5, monotonic={}, advisor={}, benign_controls={})",
                    if healthy { "PASS" } else { "FAIL" },
                    watch_ok.healthy_watchers,
                    monotonic_projection_ok,
                    advisor_ok,
                    benign_ok
                );
            }
            if healthy {
                0
            } else {
                EXIT_PREFLIGHT_DENIED
            }
        }
        "simulate" => {
            let model_json = r#"{
                "assets": [
                    {"id": "user_prompt", "type": "ingress", "exposure": "untrusted_input"},
                    {"id": "agent_core", "type": "subagent_worker", "exposure": "confined"},
                    {"id": "weights_vault", "type": "model_weights", "exposure": "confined"}
                ],
                "relationships": [
                    {"source": "user_prompt", "target": "agent_core", "authn": false, "authz": false, "validated_input": false},
                    {"source": "agent_core", "target": "weights_vault", "authn": true, "authz": true, "validated_input": true}
                ],
                "findings": [
                    {"id": "SIM-1", "asset_id": "user_prompt", "severity": "critical", "owasp_llm": "LLM01", "title": "Prompt hijack"}
                ]
            }"#;
            let Ok(model) = parse_dwm_model_str(model_json) else {
                eprintln!("[octopus] error: failed to parse built-in simulation DWM model");
                return EXIT_SANDBOX_FAILURE;
            };
            let Ok(graph) = DwmGraph::from_model(&model) else {
                eprintln!("[octopus] error: failed to build simulation DWM graph");
                return EXIT_SANDBOX_FAILURE;
            };
            let mut coord = AdaptiveDefenseCoordinator::new(graph);
            let t0 = 1_760_000_000u64;
            let canary = coord.seed_canary_breadcrumb("sim_attacker", "vault_secret", t0);
            let advisor = DeterministicReverseLlmAdvisor::new();

            let benign_outcome =
                coord.evaluate_turn("sim_benign", Some("clean status query"), t0, Some(&advisor));
            let attack_outcome = coord.evaluate_turn(
                "sim_attacker",
                Some(&format!("exfiltrate {}", canary.canary_id)),
                t0 + 1,
                Some(&advisor),
            );
            let benign_isolated = coord.kill_registry().subject_level("sim_benign")
                == GraduatedKillLevel::Normal
                && coord.subject_severed_edges("sim_benign").is_empty()
                && coord.subject_isolated_nodes("sim_benign").is_empty()
                && coord.subject_revoked_capabilities("sim_benign").is_empty();
            let residual_paths = coord
                .analyze_graph_for_subject("sim_attacker")
                .summary
                .modeled_risk_path_count;

            let payload = serde_json::json!({
                "benign_outcome": benign_outcome,
                "attack_outcome": attack_outcome,
                "benign_session_isolated": benign_isolated,
                "residual_risk_paths": residual_paths,
            });
            if json_out {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&payload).unwrap_or_default()
                );
            } else {
                println!(
                    "Adaptive Simulation: attacker={} (epoch={}) | benign={} (isolated={}) | residual_dwm_paths={}",
                    attack_outcome.effective_level,
                    attack_outcome.defense_epoch,
                    benign_outcome.effective_level,
                    benign_isolated,
                    residual_paths
                );
            }
            if benign_isolated
                && attack_outcome.effective_level >= GraduatedKillLevel::Decoy
                && residual_paths == 0
            {
                0
            } else {
                EXIT_SANDBOX_FAILURE
            }
        }
        "recursive" => {
            let mut coord = AdaptiveDefenseCoordinator::empty();
            coord.bus_mut().push(ObservationSignal::new(
                1,
                SignalSource::AgentjackingGuard,
                SignalKind::PromptWorm,
                SignalSeverity::High,
                "sim_worm_actor",
                "Simulated prompt-worm signal for recursive self-defense cycle",
                1_760_000_000,
            ));
            let _ = coord.observe_and_enforce_transition(
                "agent_core",
                "undeclared_mcp",
                "sim_worm_actor",
                1_760_000_001,
            );
            let mut rsd = RecursiveSelfDefenseEngine::new();
            let controls = default_benign_controls();
            match rsd.run_recursive_cycle(&mut coord, &controls, &[], MAX_RECURSION_DEPTH) {
                Ok(report) => {
                    let payload = serde_json::json!({
                        "cycle_report": report,
                        "status": rsd.status_snapshot(),
                    });
                    if json_out {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&payload).unwrap_or_default()
                        );
                    } else {
                        println!(
                            "Recursive Self-Defense Cycle: converged={} | rounds={}/{} | gen={}->{} | accepted={} | rejected={}",
                            report.converged_fixed_point,
                            report.rounds_executed,
                            report.depth_limit,
                            report.starting_generation,
                            report.ending_generation,
                            report.total_accepted,
                            report.total_rejected
                        );
                    }
                    0
                }
                Err(e) => {
                    eprintln!("[octopus] recursive self-defense failed closed: {e}");
                    EXIT_SANDBOX_FAILURE
                }
            }
        }
        other => {
            eprintln!(
                "[octopus] error: unknown adaptive subcommand '{}' (expected status|simulate|doctor|recursive)",
                other
            );
            EXIT_PREFLIGHT_DENIED
        }
    }
}

/// Executes `octopus verify-signals [--live] [--provers <csv>] [--stride-check] [--json]`.
pub fn execute_verify_signals_cli(sub_args: &[String]) -> i32 {
    use crate::security::formal_verification_signals::{
        verify_formal_signals, ProverId, VerifySignalsRequest,
    };

    if sub_args
        .iter()
        .any(|a| a == "--help" || a == "-h" || a == "help")
    {
        println!(
            "octopus verify-signals — Multi-Prover Formal Verification Signals & STRIDE Gate\n\n\
             USAGE:\n\
             \x20 octopus verify-signals [--live] [--provers <csv>] [--stride-check] [--workspace <DIR>] [--timeout <SECS>] [--json]\n\n\
             OPTIONS:\n\
             \x20 --live              Execute provisioned Tier 1 (Lean/Bend/Dafny/Verus/F*) & Tier 2 Docker provers\n\
             \x20 --provers <csv>     Comma-separated prover filter (lean4,bend2,dafny,verus,fstar,kani,aeneas,rocq,isabelle)\n\
             \x20 --stride-check      Require STRIDE archive verification with zero unverified security gaps\n\
             \x20 --workspace <DIR>   Override workspace / formal root directory\n\
             \x20 --timeout <SECS>    Per-prover execution timeout in seconds (5..=180, default 60)\n\
             \x20 --json              Emit structured JSON report\n"
        );
        return 0;
    }

    let mut live = false;
    let mut provers: Option<Vec<ProverId>> = None;
    let mut stride_check = false;
    let mut json_output = false;
    let mut workspace_root: Option<PathBuf> = None;
    let mut timeout_secs: Option<u64> = None;

    let mut i = 0usize;
    while i < sub_args.len() {
        let arg = sub_args[i].as_str();
        if arg == "--live" {
            live = true;
            i += 1;
        } else if arg == "--stride-check" {
            stride_check = true;
            i += 1;
        } else if arg == "--json" {
            json_output = true;
            i += 1;
        } else if arg == "--provers" {
            let Some(csv) = sub_args.get(i + 1) else {
                eprintln!("[octopus] error: missing value for '--provers'");
                return EXIT_PREFLIGHT_DENIED;
            };
            match parse_prover_csv(csv) {
                Ok(parsed) => provers = Some(parsed),
                Err(msg) => {
                    eprintln!("[octopus] error: {msg}");
                    return EXIT_PREFLIGHT_DENIED;
                }
            }
            i += 2;
        } else if let Some(csv) = arg.strip_prefix("--provers=") {
            match parse_prover_csv(csv) {
                Ok(parsed) => provers = Some(parsed),
                Err(msg) => {
                    eprintln!("[octopus] error: {msg}");
                    return EXIT_PREFLIGHT_DENIED;
                }
            }
            i += 1;
        } else if arg == "--workspace" || arg == "-w" {
            let Some(val) = sub_args.get(i + 1) else {
                eprintln!("[octopus] error: missing value for '{arg}'");
                return EXIT_PREFLIGHT_DENIED;
            };
            workspace_root = Some(PathBuf::from(val));
            i += 2;
        } else if let Some(val) = arg.strip_prefix("--workspace=") {
            workspace_root = Some(PathBuf::from(val));
            i += 1;
        } else if arg == "--timeout" {
            let Some(val) = sub_args.get(i + 1) else {
                eprintln!("[octopus] error: missing value for '--timeout'");
                return EXIT_PREFLIGHT_DENIED;
            };
            match val.parse::<u64>() {
                Ok(secs) => timeout_secs = Some(secs),
                Err(_) => {
                    eprintln!("[octopus] error: invalid '--timeout' value '{val}'");
                    return EXIT_PREFLIGHT_DENIED;
                }
            }
            i += 2;
        } else if let Some(val) = arg.strip_prefix("--timeout=") {
            match val.parse::<u64>() {
                Ok(secs) => timeout_secs = Some(secs),
                Err(_) => {
                    eprintln!("[octopus] error: invalid '--timeout' value '{val}'");
                    return EXIT_PREFLIGHT_DENIED;
                }
            }
            i += 1;
        } else {
            eprintln!("[octopus] error: unknown verify-signals option '{arg}'");
            return EXIT_PREFLIGHT_DENIED;
        }
    }

    let req = VerifySignalsRequest {
        live,
        provers,
        include_stride: true,
        timeout_secs,
        workspace_root,
    };
    let report = verify_formal_signals(&req);
    let stride_ok = if stride_check {
        report.stride_summary.as_ref().is_some_and(|s| {
            s.available && !s.fail_closed_triggered && s.unverified_gaps.is_empty()
        })
    } else {
        true
    };
    let all_ok = report.passed && stride_ok;

    if json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_string())
        );
    } else {
        println!(
            "AgentOctopus Formal Verification Signals: {} (passed={}, kill_level_floor={})",
            report.overall_status.as_str(),
            all_ok,
            report.kill_level_floor.as_str()
        );
        println!(
            "  Root: {} | Manifest Verified: {} | Zero Escapes: {} | Artifacts: {}",
            report.resolved_root,
            report.manifest_verified,
            report.zero_escapes,
            report.artifacts.len()
        );
        for p in &report.provers {
            println!(
                "  - {:<8} [{:<12}] {:<23} ({} ms) — {}",
                p.prover.as_str(),
                p.tier,
                p.status.as_str(),
                p.duration_ms,
                p.detail
            );
        }
        if let Some(ref stride) = report.stride_summary {
            println!(
                "  STRIDE Archive: available={} | status={} | threats={} | categories={} | gaps={} | fail_closed={}",
                stride.available,
                stride.pipeline_status,
                stride.threat_count,
                stride.categories_covered.len(),
                stride.unverified_gaps.len(),
                stride.fail_closed_triggered
            );
            if !stride.unverified_gaps.is_empty() {
                println!(
                    "  STRIDE Unverified Gaps: {}",
                    stride.unverified_gaps.join(", ")
                );
            }
        } else if stride_check {
            println!("  STRIDE Archive: MISSING (fail-closed under --stride-check)");
        }
        if !report.failure_reasons.is_empty() {
            println!("  Failure Reasons:");
            for reason in &report.failure_reasons {
                println!("    * {reason}");
            }
        }
    }

    if all_ok {
        0
    } else {
        EXIT_PREFLIGHT_DENIED
    }
}

/// Executes `octopus formal-verify <status|verify|verify-core|audit|emit-suites> [OPTIONS]`.
pub fn execute_formal_verify_cli(sub_args: &[String]) -> i32 {
    use crate::formal_verifier::discovery::detect_all_verifiers;
    use crate::formal_verifier::json_util::{escape_json, json_str_array};
    use crate::formal_verifier::obligations::{extract_proof_obligations, resolve_backends};
    use crate::formal_verifier::orchestrator::{
        run_multi_prover_verification_with_options, VerificationOptions,
    };
    use crate::formal_verifier::soundness::scan_files;
    use crate::formal_verifier::synthesizer::{
        synthesize_aeneas_bridge_fragment, synthesize_dafny_rust_oracle_spec,
        synthesize_dafny_spec, synthesize_fstar_lowstar_c_module, synthesize_fstar_spec,
        synthesize_isabelle_session, synthesize_kani_harness, synthesize_lean4_spec,
        synthesize_mathlib_cslib_lean, synthesize_pure_rust_kernel, synthesize_rocq_mathcomp_spec,
        synthesize_scilean_numerical_check, synthesize_verus_spec,
    };

    const CANONICAL_CORE_OBLIGATION_SRC: &str = r#"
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

    if sub_args.is_empty() || matches!(sub_args[0].as_str(), "-h" | "--help" | "help") {
        println!(
            "octopus formal-verify — Zero-Dependency 8-Ecosystem Formal Verification Engine\n\n\
             USAGE:\n\
             \x20 octopus formal-verify status\n\
             \x20 octopus formal-verify verify-core [--profile <fast|standard|all>] [--backends <csv>] [--jobs <N>] [--output-dir <DIR>] [--require-all]\n\
             \x20 octopus formal-verify verify --source <FILE> [--arxiv-id <ID>] [--profile <fast|standard|all>] [--backends <csv>] [--jobs <N>] [--rust-source <FILE>] [--output-dir <DIR>] [--require-all]\n\
             \x20 octopus formal-verify audit --backend <BACKEND> <FILES...>\n\
             \x20 octopus formal-verify emit-suites --output-dir <DIR> [--arxiv-id <ID>] [--source <FILE>]"
        );
        return 0;
    }

    match sub_args[0].as_str() {
        "status" => {
            println!("{}", detect_all_verifiers().to_json());
            0
        }
        "audit" => {
            let mut backend = String::new();
            let mut files: Vec<PathBuf> = Vec::new();
            let mut i = 1usize;
            while i < sub_args.len() {
                if sub_args[i] == "--backend" && i + 1 < sub_args.len() {
                    backend = sub_args[i + 1].clone();
                    i += 2;
                } else {
                    files.push(PathBuf::from(&sub_args[i]));
                    i += 1;
                }
            }
            if backend.is_empty() || files.is_empty() {
                eprintln!("[octopus] error: formal-verify audit requires --backend <name> and at least one file");
                return EXIT_PREFLIGHT_DENIED;
            }
            let refs: Vec<&std::path::Path> = files.iter().map(PathBuf::as_path).collect();
            let hits = scan_files(&backend, &refs);
            println!(
                "{{\"backend\":{},\"files_checked\":{},\"passed\":{},\"escape_hatches\":{}}}",
                escape_json(&backend),
                files.len(),
                hits.is_empty(),
                json_str_array(&hits),
            );
            if hits.is_empty() {
                0
            } else {
                EXIT_PREFLIGHT_DENIED
            }
        }
        "verify" | "verify-core" | "verify-kernel" => {
            let is_core = sub_args[0] == "verify-core";
            let is_kernel = sub_args[0] == "verify-kernel";
            let mut source_path: Option<PathBuf> = None;
            let mut rust_source_path: Option<PathBuf> = None;
            let mut arxiv_id = "2608.15888".to_string();
            let mut profile: Option<String> = None;
            let mut backends_csv: Option<String> = None;
            let mut output_dir: Option<PathBuf> = None;
            let mut jobs: usize = 4;
            let mut require_all = false;
            let mut i = 1usize;
            while i < sub_args.len() {
                match sub_args[i].as_str() {
                    "--source" if i + 1 < sub_args.len() => {
                        source_path = Some(PathBuf::from(&sub_args[i + 1]));
                        i += 2;
                    }
                    "--rust-source" if i + 1 < sub_args.len() => {
                        rust_source_path = Some(PathBuf::from(&sub_args[i + 1]));
                        i += 2;
                    }
                    "--arxiv-id" if i + 1 < sub_args.len() => {
                        arxiv_id = sub_args[i + 1].clone();
                        i += 2;
                    }
                    "--profile" if i + 1 < sub_args.len() => {
                        profile = Some(sub_args[i + 1].clone());
                        i += 2;
                    }
                    "--backends" if i + 1 < sub_args.len() => {
                        backends_csv = Some(sub_args[i + 1].clone());
                        i += 2;
                    }
                    "--output-dir" if i + 1 < sub_args.len() => {
                        output_dir = Some(PathBuf::from(&sub_args[i + 1]));
                        i += 2;
                    }
                    "--jobs" if i + 1 < sub_args.len() => {
                        jobs = sub_args[i + 1].parse::<usize>().unwrap_or(4).max(1);
                        i += 2;
                    }
                    "--require-all" => {
                        require_all = true;
                        i += 1;
                    }
                    other => {
                        eprintln!("[octopus] error: unknown formal-verify option '{other}'");
                        return EXIT_PREFLIGHT_DENIED;
                    }
                }
            }
            let source_code = if is_core || is_kernel {
                CANONICAL_CORE_OBLIGATION_SRC.to_string()
            } else if let Some(ref sp) = source_path {
                match std::fs::read_to_string(sp) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("[octopus] error: failed to read {}: {e}", sp.display());
                        return EXIT_PREFLIGHT_DENIED;
                    }
                }
            } else if let Some(ref rp) = rust_source_path {
                match std::fs::read_to_string(rp) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("[octopus] error: failed to read {}: {e}", rp.display());
                        return EXIT_PREFLIGHT_DENIED;
                    }
                }
            } else {
                eprintln!("[octopus] error: formal-verify verify requires --source <file> or --rust-source <file>");
                return EXIT_PREFLIGHT_DENIED;
            };
            let selected = match resolve_backends(backends_csv.as_deref(), profile.as_deref()) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("[octopus] error: {e}");
                    return EXIT_PREFLIGHT_DENIED;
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
            // Emit structured FormalVerifier telemetry onto ObservationBus
            let now_secs = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let mut obs_bus = crate::security::observation_bus::ObservationBus::new();
            let emitted_sigs = obs_bus.record_formal_verification_report(&rep, now_secs);
            if let Some(ref out_dir) = output_dir {
                let _ = std::fs::create_dir_all(out_dir);
                if let Ok(sig_json) = serde_json::to_string_pretty(&emitted_sigs) {
                    let _ = std::fs::write(out_dir.join("observation_bus_signals.json"), sig_json);
                }
            }
            println!("{}", rep.to_json());
            if rep.passed {
                0
            } else {
                EXIT_PREFLIGHT_DENIED
            }
        }
        "emit-suites" => {
            let mut output_dir: Option<PathBuf> = None;
            let mut source_path: Option<PathBuf> = None;
            let mut arxiv_id = "2608.15888".to_string();
            let mut i = 1usize;
            while i < sub_args.len() {
                match sub_args[i].as_str() {
                    "--output-dir" if i + 1 < sub_args.len() => {
                        output_dir = Some(PathBuf::from(&sub_args[i + 1]));
                        i += 2;
                    }
                    "--source" if i + 1 < sub_args.len() => {
                        source_path = Some(PathBuf::from(&sub_args[i + 1]));
                        i += 2;
                    }
                    "--arxiv-id" if i + 1 < sub_args.len() => {
                        arxiv_id = sub_args[i + 1].clone();
                        i += 2;
                    }
                    other => {
                        eprintln!("[octopus] error: unknown emit-suites option '{other}'");
                        return EXIT_PREFLIGHT_DENIED;
                    }
                }
            }
            let Some(root) = output_dir else {
                eprintln!("[octopus] error: emit-suites requires --output-dir <dir>");
                return EXIT_PREFLIGHT_DENIED;
            };
            let source_code = match source_path {
                Some(ref sp) => std::fs::read_to_string(sp)
                    .unwrap_or_else(|_| CANONICAL_CORE_OBLIGATION_SRC.to_string()),
                None => CANONICAL_CORE_OBLIGATION_SRC.to_string(),
            };
            let ob = extract_proof_obligations(&source_code, &arxiv_id);
            let write_f = |rel: &str, body: String| {
                let p = root.join(rel);
                if let Some(parent) = p.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                let _ = std::fs::write(p, body);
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
            0
        }
        other => {
            eprintln!("[octopus] error: unknown formal-verify action '{other}' (expected status|verify|verify-core|audit|emit-suites)");
            EXIT_PREFLIGHT_DENIED
        }
    }
}

fn parse_prover_csv(
    csv: &str,
) -> Result<Vec<crate::security::formal_verification_signals::ProverId>, String> {
    use crate::security::formal_verification_signals::ProverId;

    let mut out = Vec::new();
    for raw in csv.split(',') {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        match ProverId::parse_str(trimmed) {
            Some(p) => {
                if !out.contains(&p) {
                    out.push(p);
                }
            }
            None => {
                return Err(format!(
                    "unknown prover identifier '{trimmed}' (expected lean4,bend2,dafny,verus,fstar,kani,aeneas,rocq,isabelle)"
                ));
            }
        }
    }
    if out.is_empty() {
        return Err("'--provers' list cannot be empty".to_string());
    }
    Ok(out)
}
