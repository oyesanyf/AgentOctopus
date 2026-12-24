#![forbid(unsafe_code)]
//! Integration & acceptance tests for LeanGate <-> AgentOctopus (`formal/rust_kernel`
//! and `formal/AgentOctopusFormal`) coordination, lock integrity, `leangate_bridge`,
//! `octopus-formal-verifier verify-leangate`, and `leangate mcp` read/verify-only surface.

use agent_octopus::formal_verifier::leangate_bridge::{
    is_valid_json_object, run_leangate_verification, LeanGateRunOptions,
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::env;
use std::ffi::OsString;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn formal_dir() -> PathBuf {
    repo_root().join("formal")
}

fn sha256_bytes_lower_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn normalize_lf(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\r' && i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
            out.push(b'\n');
            i += 2;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    out
}

fn normalize_crlf(lf_bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(lf_bytes.len() + lf_bytes.len() / 16);
    for &b in lf_bytes {
        if b == b'\n' {
            out.extend_from_slice(b"\r\n");
        } else {
            out.push(b);
        }
    }
    out
}

fn assert_sha256_matches_cross_os(path: &Path, expected_hex: &str, label: &str) {
    let expected = expected_hex.trim().to_ascii_lowercase();
    assert_eq!(expected.len(), 64, "invalid SHA-256 length for {label}");
    let raw = fs::read(path)
        .unwrap_or_else(|e| panic!("failed to read {} for SHA-256: {e}", path.display()));
    let raw_sha = sha256_bytes_lower_hex(&raw);
    let lf = normalize_lf(&raw);
    let lf_sha = sha256_bytes_lower_hex(&lf);
    let crlf_sha = sha256_bytes_lower_hex(&normalize_crlf(&lf));
    assert!(
        expected == raw_sha || expected == lf_sha || expected == crlf_sha,
        "SHA-256 mismatch for {label} ({}): expected {expected}, raw={raw_sha}, lf={lf_sha}, crlf={crlf_sha}",
        path.display()
    );
}

fn unix_toolchain_path() -> OsString {
    let mut dirs: Vec<PathBuf> = Vec::new();
    if let Some(home) = env::var_os("HOME") {
        let h = PathBuf::from(home);
        for sub in [".local/bin", ".elan/bin", ".cargo/bin"] {
            let p = h.join(sub);
            if p.is_dir() {
                dirs.push(p);
            }
        }
    }
    if let Some(existing) = env::var_os("PATH") {
        for dir in env::split_paths(&existing) {
            if !dir.as_os_str().is_empty() && !dirs.iter().any(|d| d == &dir) {
                dirs.push(dir);
            }
        }
    }
    env::join_paths(dirs).unwrap_or_else(|_| env::var_os("PATH").unwrap_or_default())
}

fn resolve_unix_leangate_bin() -> Option<PathBuf> {
    if let Some(explicit) = env::var_os("LEANGATE_BIN").filter(|v| !v.is_empty()) {
        let p = PathBuf::from(explicit);
        if p.is_file() {
            return Some(p);
        }
    }
    for dir in env::split_paths(&unix_toolchain_path()) {
        let cand = dir.join("leangate");
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

struct ChildGuard {
    child: Option<Child>,
}

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self { child: Some(child) }
    }

    fn take(&mut self) -> Child {
        self.child.take().expect("child already taken")
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

fn send_and_recv(
    stdin: &mut std::process::ChildStdin,
    reader: &mut BufReader<std::process::ChildStdout>,
    line: &str,
) -> Value {
    writeln!(stdin, "{line}").expect("write jsonrpc line");
    stdin.flush().expect("flush jsonrpc line");
    let mut resp = String::new();
    let n = reader.read_line(&mut resp).expect("read jsonrpc response");
    assert!(n > 0, "unexpected EOF waiting for response to `{line}`");
    serde_json::from_str(&resp).unwrap_or_else(|e| panic!("invalid JSON response `{resp}`: {e}"))
}

#[test]
fn formal_leangate_config_targets_rust_kernel_and_expected_policy() {
    let cfg_path = formal_dir().join("leangate.json");
    let raw = fs::read_to_string(&cfg_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", cfg_path.display()));
    let cfg: Value = serde_json::from_str(&raw).expect("parse formal/leangate.json");

    assert_eq!(cfg["rust_crate_dir"], "./rust_kernel");
    assert_ne!(cfg["rust_crate_dir"], ".");
    assert_ne!(cfg["rust_crate_dir"], "..");
    assert!(formal_dir()
        .join("rust_kernel")
        .join("Cargo.toml")
        .is_file());

    assert_eq!(cfg["lean_project_dir"], ".");
    assert_eq!(
        cfg["spec_file"],
        "./AgentOctopusFormal/AeneasContainment.lean"
    );
    assert_eq!(
        cfg["spec_hash_file"],
        "./AgentOctopusFormal/AeneasContainment.lean.sha256"
    );
    assert_eq!(
        cfg["axiom_audit_file"],
        "./AgentOctopusFormal/AxiomAudit.lean"
    );
    assert_eq!(cfg["exclude_lean_dirs"], serde_json::json!(["mathlib_ext"]));
    assert_eq!(cfg["skip_extract"], true);
    assert_eq!(cfg["use_wsl"], true);
    assert_eq!(cfg["strict_hygiene"], true);
    assert_eq!(cfg["backend"], "lean4");

    assert_eq!(cfg["rattle"]["advisory_research_preview"], true);
    assert_eq!(cfg["rattle"]["rattle_project_dir"], "./rattle_containment");
    assert_eq!(
        cfg["rattle"]["contract_lock_file"],
        "./rattle_containment/contracts.sha256.json"
    );
    assert_eq!(cfg["rattle"]["use_wsl"], true);
}

#[test]
fn formal_lock_files_and_36_entry_proof_manifest_are_intact() {
    // 1. AeneasContainment.lean.sha256 matches AeneasContainment.lean
    let spec_path = formal_dir()
        .join("AgentOctopusFormal")
        .join("AeneasContainment.lean");
    let spec_hash_path = formal_dir()
        .join("AgentOctopusFormal")
        .join("AeneasContainment.lean.sha256");
    let recorded_spec_hash = fs::read_to_string(&spec_hash_path)
        .expect("read AeneasContainment.lean.sha256")
        .trim()
        .to_ascii_lowercase();
    assert_sha256_matches_cross_os(
        &spec_path,
        &recorded_spec_hash,
        "AgentOctopusFormal/AeneasContainment.lean",
    );

    // 2. formal/rattle_containment/contracts.sha256.json is valid and pins 5 #[total] contracts + BUILD.bazel + ContainmentSpec.antt
    let rattle_dir = formal_dir().join("rattle_containment");
    let rattle_lock_path = rattle_dir.join("contracts.sha256.json");
    let rattle_lock: Value = serde_json::from_str(
        &fs::read_to_string(&rattle_lock_path).expect("read contracts.sha256.json"),
    )
    .expect("parse contracts.sha256.json");

    let manifest_sha = rattle_lock["manifest_sha256"]
        .as_str()
        .expect("manifest_sha256 string");
    assert_eq!(manifest_sha.len(), 64);

    let contracts = rattle_lock["contracts"]["src/containment_gate.rt"]
        .as_array()
        .expect("pinned contracts for src/containment_gate.rt");
    assert_eq!(
        contracts.len(),
        5,
        "expected all 5 #[total] Rattle contracts"
    );
    let expected_fns: BTreeSet<&str> = [
        "is_privileged_or_breakout",
        "is_hard_breakout",
        "evaluate_containment_step",
        "combine_monotonic",
        "validate_http_framing_summary",
    ]
    .into_iter()
    .collect();
    let actual_fns: BTreeSet<&str> = contracts
        .iter()
        .map(|c| {
            assert_eq!(c["is_total"], true);
            c["fn_name"].as_str().expect("fn_name")
        })
        .collect();
    assert_eq!(actual_fns, expected_fns);

    let bazel_sha = rattle_lock["build_files"]["BUILD.bazel"]
        .as_str()
        .expect("BUILD.bazel hash");
    assert_sha256_matches_cross_os(
        &rattle_dir.join("BUILD.bazel"),
        bazel_sha,
        "rattle_containment/BUILD.bazel",
    );

    let antt_sha = rattle_lock["antt_files"]["antt/ContainmentSpec.antt"]
        .as_str()
        .expect("ContainmentSpec.antt hash");
    assert_sha256_matches_cross_os(
        &rattle_dir.join("antt").join("ContainmentSpec.antt"),
        antt_sha,
        "rattle_containment/antt/ContainmentSpec.antt",
    );

    // 3. formal/proof_manifest.json retains all 36 pinned entries untouched
    let proof_manifest: Value = serde_json::from_str(
        &fs::read_to_string(formal_dir().join("proof_manifest.json"))
            .expect("read formal/proof_manifest.json"),
    )
    .expect("parse formal/proof_manifest.json");
    let entries = proof_manifest["entries"]
        .as_array()
        .expect("proof_manifest entries array");
    assert_eq!(
        entries.len(),
        36,
        "formal/proof_manifest.json must keep all 36 pinned entries"
    );
    for entry in entries {
        let sha = entry["sha256"].as_str().expect("entry sha256");
        assert_eq!(sha.len(), 64);
        assert!(sha.chars().all(|c| c.is_ascii_hexdigit()));
    }
}

#[test]
fn leangate_bridge_and_cli_verify_agent_octopus_kernel_end_to_end() {
    let cfg_path = formal_dir().join("leangate.json");
    let unix_bin = if cfg!(windows) {
        None
    } else {
        Some(resolve_unix_leangate_bin().expect("expected $HOME/.local/bin/leangate in WSL2/Linux"))
    };

    // 1. Direct leangate_bridge::run_leangate_verification
    let opts = LeanGateRunOptions {
        config_path: cfg_path.clone(),
        leangate_bin: unix_bin.clone(),
        backend: "lean4".to_string(),
        skip_extract: true,
        no_cargo_audit: true,
        use_wsl: cfg!(windows),
        require_leangate: true,
        timeout_secs: 180,
    };
    let rep = run_leangate_verification(&opts);
    assert!(
        rep.available && rep.passed,
        "leangate_bridge failed: {}",
        rep.to_json()
    );
    assert_eq!(rep.status, "VERIFIED");
    let ver_raw = rep
        .verification_json
        .as_deref()
        .expect("verification_json present");
    assert!(is_valid_json_object(ver_raw));
    let ver_json: Value = serde_json::from_str(ver_raw).expect("parse verification_json");
    assert_eq!(ver_json["verified"], true);
    assert_eq!(ver_json["stage_reached"], "complete");

    let allowed = ["propext", "Classical.choice", "Quot.sound"];
    let axioms = ver_json["axioms_used"]
        .as_array()
        .expect("axioms_used array");
    assert!(!axioms.is_empty(), "expected non-empty axioms_used");
    for ax in axioms {
        let s = ax.as_str().expect("axiom string");
        assert!(allowed.contains(&s), "unexpected axiom `{s}`");
    }

    // 2. CLI `octopus-formal-verifier verify-leangate --config formal/leangate.json --require-leangate`
    let verifier_bin = env!("CARGO_BIN_EXE_octopus-formal-verifier");
    let mut cmd = Command::new(verifier_bin);
    cmd.current_dir(repo_root()).args([
        "verify-leangate",
        "--config",
        "formal/leangate.json",
        "--require-leangate",
        "--timeout-secs",
        "180",
    ]);
    if cfg!(windows) {
        cmd.arg("--use-wsl");
    } else {
        cmd.env("PATH", unix_toolchain_path());
    }
    let out = cmd.output().expect("spawn octopus-formal-verifier");
    assert!(
        out.status.success(),
        "verify-leangate failed ({:?}): stdout={} stderr={}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let cli_json: Value =
        serde_json::from_slice(&out.stdout).expect("parse verify-leangate JSON stdout");
    assert_eq!(cli_json["available"], true);
    assert_eq!(cli_json["passed"], true);
    assert_eq!(cli_json["status"], "VERIFIED");
}

#[test]
fn leangate_mcp_on_formal_config_exposes_only_five_read_verify_tools() {
    let mut child = if cfg!(windows) {
        Command::new("wsl")
            .args([
                "-e",
                "sh",
                "-c",
                r#"export PATH="$HOME/.local/bin:$HOME/.elan/bin:$HOME/.cargo/bin:$PATH"; wsl_cfg="$(wslpath -u "$1")"; exec leangate mcp --config "$wsl_cfg""#,
                "_",
                &formal_dir().join("leangate.json").to_string_lossy(),
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn wsl leangate mcp")
    } else {
        let bin = resolve_unix_leangate_bin().expect("expected $HOME/.local/bin/leangate");
        Command::new(bin)
            .args(["mcp", "--config"])
            .arg(formal_dir().join("leangate.json"))
            .env("PATH", unix_toolchain_path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn leangate mcp")
    };

    let mut stdin = child.stdin.take().expect("mcp stdin");
    let stdout = child.stdout.take().expect("mcp stdout");
    let mut guard = ChildGuard::new(child);
    let mut reader = BufReader::new(stdout);

    let init = send_and_recv(
        &mut stdin,
        &mut reader,
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
    );
    assert_eq!(init["result"]["protocolVersion"], "2024-11-05");
    assert_eq!(init["result"]["serverInfo"]["name"], "leangate");

    writeln!(
        stdin,
        r#"{{"jsonrpc":"2.0","method":"notifications/initialized"}}"#
    )
    .unwrap();
    let list = send_and_recv(
        &mut stdin,
        &mut reader,
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
    );
    let tools = list["result"]["tools"].as_array().expect("tools array");
    assert_eq!(tools.len(), 5);
    let names: BTreeSet<&str> = tools
        .iter()
        .map(|t| t["name"].as_str().expect("tool name"))
        .collect();
    let expected: BTreeSet<&str> = [
        "leangate_verify",
        "leangate_security_scan",
        "leangate_check_hygiene",
        "leangate_audit_axioms",
        "leangate_rattle_verify",
    ]
    .into_iter()
    .collect();
    assert_eq!(names, expected);
    for forbidden in [
        "leangate_lock_spec",
        "leangate_rattle_lock",
        "leangate_provision",
    ] {
        assert!(
            !names.contains(forbidden),
            "forbidden MCP tool `{forbidden}`"
        );
    }

    let sec = send_and_recv(
        &mut stdin,
        &mut reader,
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"leangate_security_scan","arguments":{}}}"#,
    );
    assert_eq!(sec["result"]["isError"], false);
    let sec_payload: Value =
        serde_json::from_str(sec["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(sec_payload["passed"], true);

    let hyg = send_and_recv(
        &mut stdin,
        &mut reader,
        r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"leangate_check_hygiene","arguments":{}}}"#,
    );
    assert_eq!(hyg["result"]["isError"], false);
    let hyg_payload: Value =
        serde_json::from_str(hyg["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(hyg_payload["ok"], true);

    drop(stdin);
    assert!(guard.take().wait().unwrap().success());
}

#[test]
fn leangate_backend_both_reports_advisory_rattle_and_preserves_lean4_axioms() {
    let cfg_path = formal_dir().join("leangate.json");
    let unix_bin = if cfg!(windows) {
        None
    } else {
        Some(resolve_unix_leangate_bin().expect("expected $HOME/.local/bin/leangate"))
    };

    let opts = LeanGateRunOptions {
        config_path: cfg_path,
        leangate_bin: unix_bin,
        backend: "both".to_string(),
        skip_extract: true,
        no_cargo_audit: true,
        use_wsl: cfg!(windows),
        require_leangate: false,
        timeout_secs: 180,
    };
    let rep = run_leangate_verification(&opts);
    assert!(
        rep.available,
        "leangate should be available: {}",
        rep.to_json()
    );
    let ver_raw = rep
        .verification_json
        .as_deref()
        .expect("verification_json present even when rattle advisory fails closed");
    let ver_json: Value = serde_json::from_str(ver_raw).expect("parse verification_json");

    assert_eq!(ver_json["backend"], "both");
    assert_eq!(ver_json["rattle_report"]["advisory_research_preview"], true);

    // Lean 4 axioms_used must always be preserved under --backend both
    let allowed = ["propext", "Classical.choice", "Quot.sound"];
    let axioms = ver_json["axioms_used"]
        .as_array()
        .expect("axioms_used array");
    assert!(!axioms.is_empty(), "Lean 4 axioms_used must be preserved");
    for ax in axioms {
        let s = ax.as_str().expect("axiom string");
        assert!(allowed.contains(&s), "unexpected axiom `{s}`");
    }

    if ver_json["verified"] == true {
        assert_eq!(ver_json["stage_reached"], "complete");
    } else {
        assert_eq!(ver_json["stage_reached"], "rattle:toolchain_discovery");
        let rattle_msg = ver_json["rattle_report"]["message"].as_str().unwrap_or("");
        assert!(
            rattle_msg.contains("rattle binary missing")
                || rattle_msg.contains("antt_project_config_missing"),
            "unexpected rattle failure stage message: {rattle_msg}"
        );
    }
}

#[test]
fn verify_leangate_invalid_backend_fails_closed_without_require_flag() {
    let verifier_bin = env!("CARGO_BIN_EXE_octopus-formal-verifier");
    let out = Command::new(verifier_bin)
        .current_dir(repo_root())
        .args([
            "verify-leangate",
            "--config",
            "formal/leangate.json",
            "--backend",
            "bogus",
        ])
        .output()
        .expect("spawn octopus-formal-verifier");

    assert!(
        !out.status.success(),
        "verify-leangate --backend bogus must fail closed without --require-leangate: stdout={}",
        String::from_utf8_lossy(&out.stdout)
    );
    let cli_json: Value =
        serde_json::from_slice(&out.stdout).expect("parse verify-leangate JSON stdout");
    assert_eq!(cli_json["status"], "FAILED");
    assert_eq!(cli_json["passed"], false);
}
