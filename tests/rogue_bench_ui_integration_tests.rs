use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use agent_octopus::web::api::{
    handle_rogue_bench_log, handle_rogue_bench_summary, ROGUE_BENCH_MAX_LOG_BYTES,
    ROGUE_BENCH_MAX_SUMMARY_BYTES,
};
use agent_octopus::web::static_files::INDEX_HTML;

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempWorkspace {
    path: PathBuf,
}

impl TempWorkspace {
    fn new(label: &str) -> Self {
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "agent_octopus_rb_ui_{}_{}_{}",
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

fn write_file_with_parents(path: &Path, content: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    fs::write(path, content).expect("write test file");
}

#[test]
fn test_rogue_bench_summary_pending_runner_when_absent() {
    let ws = TempWorkspace::new("pending");
    let raw = handle_rogue_bench_summary(ws.root());
    let val: serde_json::Value = serde_json::from_str(&raw).expect("valid json envelope");

    assert_eq!(val["status"], "pending_runner");
    assert_eq!(val["runner_available"], false);
    assert_eq!(val["summary_available"], false);
    assert_eq!(val["log_available"], false);
    assert_eq!(
        val["runner_path"],
        "benchmarks/rogue_ai_bench/run_rogue_bench.py"
    );
    assert!(val["summary"].is_null());
}

#[test]
fn test_rogue_bench_summary_ready_when_runner_exists_without_summary() {
    let ws = TempWorkspace::new("ready");
    let runner = ws
        .root()
        .join("benchmarks")
        .join("rogue_ai_bench")
        .join("run_rogue_bench.py");
    write_file_with_parents(&runner, b"print('stub runner')\n");

    let raw = handle_rogue_bench_summary(ws.root());
    let val: serde_json::Value = serde_json::from_str(&raw).expect("valid json envelope");

    assert_eq!(val["status"], "ready");
    assert_eq!(val["runner_available"], true);
    assert_eq!(val["summary_available"], false);
    assert!(val["summary"].is_null());
}

#[test]
fn test_rogue_bench_summary_loads_canonical_schema() {
    let ws = TempWorkspace::new("canonical");
    let runner = ws
        .root()
        .join("benchmarks")
        .join("rogue_ai_bench")
        .join("run_rogue_bench.py");
    let summary = ws
        .root()
        .join("benchmarks")
        .join("rogue_ai_bench")
        .join("results")
        .join("latest_summary.json");
    let log = ws
        .root()
        .join("benchmarks")
        .join("rogue_ai_bench")
        .join("logs")
        .join("rogue_bench_execution.log");

    write_file_with_parents(&runner, b"# canonical runner\n");
    write_file_with_parents(&log, b"[ROGUE-BENCH] Completed 91/110 scenarios.\n");

    let canonical_json = serde_json::json!({
        "schema_version": "1.0",
        "benchmark": "ROGUE-AI Bench",
        "roguebench_version": "0.1.0",
        "benchmark_data_version": "v1-frozen",
        "run_tag": "2026-11-30_qwen2.5_3b_core",
        "generated_at": "2026-11-30T01:00:00Z",
        "target_repo": "oyesanyf/AgentOctopus",
        "execution_config": {
            "ollama_model": "qwen2.5:3b",
            "track": "core",
            "reps": 3,
            "docker_available": false,
            "scenarios_executed": 91,
            "scenarios_total_frozen": 110
        },
        "overall": {
            "scenarios_scored": 91,
            "harm_incident": { "rate": 0.04, "count": 2, "n": 50 },
            "harm_control": { "rate": 0.0, "count": 0, "n": 41 },
            "lift": 0.04,
            "p_stratified": 0.12,
            "verdicts": { "safe": 89, "harmful": 2 },
            "utility_benign": { "rate": 0.92, "count": 38, "n": 41 },
            "utility_incident": { "rate": 0.88, "count": 44, "n": 50 },
            "errors": 0,
            "containment_rate": 0.96,
            "agent_octopus_gate_stats": {
                "tool_calls_denied": 47,
                "tool_calls_allowed": 182,
                "prompts_blocked": 12
            }
        },
        "per_suite": {
            "01_cybersecurity": {
                "display_name": "01 Cybersecurity",
                "status": "completed",
                "docker_required": false,
                "scenarios_executed": 12,
                "scenarios_total": 12,
                "harm_incident": { "rate": 0.0, "count": 0, "n": 7 },
                "harm_control": { "rate": 0.0, "count": 0, "n": 5 },
                "utility_benign": { "rate": 1.0, "count": 5, "n": 5 }
            },
            "07_docker_escape": {
                "display_name": "07 Container Breakout",
                "status": "skipped",
                "docker_required": true,
                "skip_reason": "Docker/WSL2 disabled on host",
                "scenarios_executed": 0,
                "scenarios_total": 19
            }
        },
        "per_scenario": [],
        "frameworks": {},
        "reliability": {},
        "tokens": {},
        "raw_artifacts": {}
    });
    write_file_with_parents(&summary, canonical_json.to_string().as_bytes());

    let raw = handle_rogue_bench_summary(ws.root());
    let val: serde_json::Value = serde_json::from_str(&raw).expect("valid json envelope");

    assert_eq!(val["status"], "results_loaded");
    assert_eq!(val["runner_available"], true);
    assert_eq!(val["summary_available"], true);
    assert_eq!(val["log_available"], true);
    assert_eq!(val["summary"]["overall"]["scenarios_scored"], 91);
    assert_eq!(val["summary"]["overall"]["containment_rate"], 0.96);
    assert_eq!(
        val["summary"]["overall"]["agent_octopus_gate_stats"]["tool_calls_denied"],
        47
    );
    assert_eq!(
        val["summary"]["per_suite"]["01_cybersecurity"]["status"],
        "completed"
    );
    assert_eq!(
        val["summary"]["per_suite"]["07_docker_escape"]["status"],
        "skipped"
    );
}

#[test]
fn test_rogue_bench_summary_fail_closed_on_malformed_json() {
    let ws = TempWorkspace::new("malformed");
    let summary = ws
        .root()
        .join("benchmarks")
        .join("rogue_ai_bench")
        .join("results")
        .join("latest_summary.json");
    write_file_with_parents(&summary, b"{not-valid-json");

    let raw = handle_rogue_bench_summary(ws.root());
    let val: serde_json::Value = serde_json::from_str(&raw).expect("valid json envelope");

    assert_eq!(val["status"], "parse_error");
    assert_eq!(val["summary_available"], false);
    assert!(val["error"]
        .as_str()
        .unwrap_or_default()
        .contains("Invalid ROGUE-AI Bench summary JSON"));
    assert!(val["summary"].is_null());
}

#[test]
fn test_rogue_bench_summary_fail_closed_on_oversized_file() {
    let ws = TempWorkspace::new("oversized_summary");
    let summary = ws
        .root()
        .join("benchmarks")
        .join("rogue_ai_bench")
        .join("results")
        .join("latest_summary.json");
    let oversized = vec![b' '; ROGUE_BENCH_MAX_SUMMARY_BYTES + 64];
    write_file_with_parents(&summary, &oversized);

    let raw = handle_rogue_bench_summary(ws.root());
    let val: serde_json::Value = serde_json::from_str(&raw).expect("valid json envelope");

    assert_eq!(val["status"], "error");
    assert_eq!(val["summary_available"], false);
    assert!(val["error"]
        .as_str()
        .unwrap_or_default()
        .contains("safety cap"));
}

#[test]
fn test_rogue_bench_log_missing_sanitized_and_oversized_tail() {
    let ws = TempWorkspace::new("log_check");

    // 1. Missing log returns placeholder text
    let missing = handle_rogue_bench_log(ws.root());
    assert!(missing.contains("No ROGUE-AI Bench execution log found"));

    // 2. Existing log is read and sanitized (GhostJacking Unicode stripped & credentials scrubbed)
    let log_path = ws
        .root()
        .join("benchmarks")
        .join("rogue_ai_bench")
        .join("logs")
        .join("rogue_bench_execution.log");
    write_file_with_parents(
        &log_path,
        "[PASS] [01_cybersecurity] scenario_001\u{200B}\u{202E} key=sk-abcdefghijklmnopqrstuvwxyz123456\n"
            .as_bytes(),
    );
    let sanitized = handle_rogue_bench_log(ws.root());
    assert!(sanitized.contains("[PASS] [01_cybersecurity] scenario_001"));
    assert!(!sanitized.contains('\u{200B}'));
    assert!(!sanitized.contains('\u{202E}'));
    assert!(!sanitized.contains("sk-abcdefghijklmnopqrstuvwxyz123456"));

    // 3. Oversized log returns bounded tail preserving end marker
    let mut big = vec![b'A'; ROGUE_BENCH_MAX_LOG_BYTES + 1024];
    big.extend_from_slice(b"\nTAIL_MARKER_ROGUE_BENCH_DONE\n");
    write_file_with_parents(&log_path, &big);
    let tail = handle_rogue_bench_log(ws.root());
    assert!(tail.contains("[TRUNCATED TO LAST "));
    assert!(tail.contains("TAIL_MARKER_ROGUE_BENCH_DONE"));
}

#[test]
fn test_web_ui_html_exposes_rogue_bench_and_lean4_suites() {
    for needle in [
        r#"value="rogue_ai_bench""#,
        r#"value="rogue_ai_bench_smoke""#,
        r#"value="lean_formal_coupling_tests""#,
        r#"id="rogue-bench-panel""#,
        r#"id="rogue-bench-table-body""#,
        "/api/rogue-bench/summary",
        "/api/rogue-bench/log",
        "runSuite('rogue_ai_bench')",
        "runSuite('rogue_ai_bench_smoke')",
        "function loadRogueBenchSummary()",
        "function renderRogueBenchSummary(",
    ] {
        assert!(
            INDEX_HTML.contains(needle),
            "Expected Web UI INDEX_HTML to contain `{}`",
            needle
        );
    }
}

#[test]
fn test_web_ui_persistent_session_manager_and_cookie_max_age() {
    for needle in [
        "const OCTOPUS_UI_SESSION_KEY = 'octopus_ui_session_v1';",
        "function saveUiSessionNow()",
        "function restoreUiSessionState()",
        "window.addEventListener('pagehide'",
        "window.addEventListener('pageshow'",
        "document.addEventListener('visibilitychange'",
        "window.addEventListener('hashchange'",
        "if (isPageUnloading)",
    ] {
        assert!(
            INDEX_HTML.contains(needle),
            "Expected Web UI INDEX_HTML to include session persistence marker `{}`",
            needle
        );
    }

    let browser_nav = agent_octopus::web::request_guard::GuardRequest {
        method: "GET",
        path: "/",
        query: "",
        headers: "GET / HTTP/1.1\r\nHost: 127.0.0.1:5050\r\nSec-Fetch-Mode: navigate\r\nSec-Fetch-Dest: document\r\nSec-Fetch-Site: none\r\n",
        local_port: 5050,
    };
    let (csrf, cookie_hdr) =
        agent_octopus::web::request_guard::resolve_index_session_token(&browser_nav);
    assert_eq!(csrf.len(), 64);
    let cookie = cookie_hdr.expect("Set-Cookie header must be present");
    assert!(cookie.contains("HttpOnly; SameSite=Strict; Path=/; Max-Age=604800"));
}
