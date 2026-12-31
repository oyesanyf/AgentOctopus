#![forbid(unsafe_code)]
//! Fail-closed, zero-dependency subprocess bridge from `octopus-formal-verifier`
//! to `LeanGate` (`leangate verify`), with bounded execution timeouts and automatic
//! WSL2 fallback when Windows Smart App Control (`os error 4551` / `0xC0E90002`)
//! blocks unsigned native `.exe` binaries.

use std::env;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use super::discovery::{
    find_on_path, run_command_capture_with_timeout_and_cleanup, user_home_dir,
    DEFAULT_PROVER_TIMEOUT_SEC,
};
use super::json_util::escape_json;

const WIN_ERROR_APPLICATION_CONTROL: i32 = 4551;
const WIN_SMART_APP_CONTROL_EXIT: i32 = -1058471934; // 0xC0E90002
const WSLPATH_TIMEOUT_SECS: u64 = 15;
const NOT_PROVISIONED_MARKER: &str = "__LEANGATE_NOT_PROVISIONED__";

#[derive(Clone, Debug)]
pub struct LeanGateRunOptions {
    pub config_path: PathBuf,
    pub leangate_bin: Option<PathBuf>,
    pub backend: String,
    pub skip_extract: bool,
    pub no_cargo_audit: bool,
    pub use_wsl: bool,
    pub require_leangate: bool,
    pub timeout_secs: u64,
}

impl Default for LeanGateRunOptions {
    fn default() -> Self {
        Self {
            config_path: PathBuf::from("formal/leangate.json"),
            leangate_bin: None,
            backend: "lean4".to_string(),
            skip_extract: true,
            no_cargo_audit: true,
            use_wsl: false,
            require_leangate: false,
            timeout_secs: DEFAULT_PROVER_TIMEOUT_SEC,
        }
    }
}

#[derive(Clone, Debug)]
pub struct LeanGateBridgeReport {
    pub available: bool,
    pub status: String,
    pub venue: String,
    pub passed: bool,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub verification_json: Option<String>,
    pub detail: String,
}

impl LeanGateBridgeReport {
    pub fn to_json(&self) -> String {
        let exit_json = match self.exit_code {
            Some(c) => c.to_string(),
            None => "null".to_string(),
        };
        let ver_json = match &self.verification_json {
            Some(raw) if is_valid_json_object(raw) => raw.trim().to_string(),
            _ => "null".to_string(),
        };
        format!(
            concat!(
                "{{",
                "\"available\":{},",
                "\"status\":{},",
                "\"venue\":{},",
                "\"passed\":{},",
                "\"exit_code\":{},",
                "\"timed_out\":{},",
                "\"verification_json\":{},",
                "\"detail\":{}",
                "}}"
            ),
            self.available,
            escape_json(&self.status),
            escape_json(&self.venue),
            self.passed,
            exit_json,
            self.timed_out,
            ver_json,
            escape_json(&self.detail),
        )
    }
}

pub fn validate_leangate_backend(raw: &str) -> Result<String, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "lean4" | "lean" => Ok("lean4".to_string()),
        "rattle" | "antt" => Ok("rattle".to_string()),
        "both" | "all" => Ok("both".to_string()),
        other => Err(format!(
            "Invalid LeanGate backend '{other}'. Expected one of: lean4, rattle, both"
        )),
    }
}

pub fn strip_verbatim_prefix(path: &Path) -> String {
    let raw = path.to_string_lossy();
    if let Some(unc_rest) = raw.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{}", unc_rest)
    } else if let Some(rest) = raw.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        raw.into_owned()
    }
}

pub fn is_smart_app_control_indicator(
    raw_os_err: Option<i32>,
    err_text: &str,
    exit_code: Option<i32>,
    stdout: &str,
    stderr: &str,
) -> bool {
    if raw_os_err == Some(WIN_ERROR_APPLICATION_CONTROL) {
        return true;
    }
    let lower_err = err_text.to_ascii_lowercase();
    if lower_err.contains("4551") || lower_err.contains("application control") {
        return true;
    }
    if exit_code == Some(WIN_SMART_APP_CONTROL_EXIT)
        && stdout.trim().is_empty()
        && stderr.trim().is_empty()
    {
        return true;
    }
    let combined = format!("{stdout}\n{stderr}").to_ascii_lowercase();
    combined.contains("0xc0e90002") || combined.contains("-1058471934")
}

fn is_smart_app_control_block(
    raw_os_err: Option<i32>,
    err_text: &str,
    exit_code: Option<i32>,
    stdout: &str,
    stderr: &str,
) -> bool {
    cfg!(windows) && is_smart_app_control_indicator(raw_os_err, err_text, exit_code, stdout, stderr)
}

/// Strict zero-dependency RFC 8259 JSON object validator so raw `verification_json`
/// can only be embedded when syntactically valid.
pub fn is_valid_json_object(raw: &str) -> bool {
    let bytes = raw.trim().as_bytes();
    if !bytes.starts_with(b"{") {
        return false;
    }
    let mut pos = 0usize;
    if !parse_json_object(bytes, &mut pos) {
        return false;
    }
    skip_ws(bytes, &mut pos);
    pos == bytes.len()
}

fn skip_ws(b: &[u8], pos: &mut usize) {
    while *pos < b.len() && matches!(b[*pos], b' ' | b'\t' | b'\r' | b'\n') {
        *pos += 1;
    }
}

fn parse_json_string(b: &[u8], pos: &mut usize) -> bool {
    if *pos >= b.len() || b[*pos] != b'"' {
        return false;
    }
    *pos += 1;
    while *pos < b.len() {
        let ch = b[*pos];
        if ch == b'"' {
            *pos += 1;
            return true;
        }
        if ch < 0x20 {
            return false;
        }
        if ch == b'\\' {
            *pos += 1;
            if *pos >= b.len() {
                return false;
            }
            match b[*pos] {
                b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => {
                    *pos += 1;
                }
                b'u' => {
                    *pos += 1;
                    for _ in 0..4 {
                        if *pos >= b.len() || !b[*pos].is_ascii_hexdigit() {
                            return false;
                        }
                        *pos += 1;
                    }
                }
                _ => return false,
            }
        } else {
            *pos += 1;
        }
    }
    false
}

fn parse_json_number(b: &[u8], pos: &mut usize) -> bool {
    if *pos < b.len() && b[*pos] == b'-' {
        *pos += 1;
    }
    if *pos >= b.len() {
        return false;
    }
    if b[*pos] == b'0' {
        *pos += 1;
    } else if b[*pos].is_ascii_digit() {
        while *pos < b.len() && b[*pos].is_ascii_digit() {
            *pos += 1;
        }
    } else {
        return false;
    }
    if *pos < b.len() && b[*pos] == b'.' {
        *pos += 1;
        if *pos >= b.len() || !b[*pos].is_ascii_digit() {
            return false;
        }
        while *pos < b.len() && b[*pos].is_ascii_digit() {
            *pos += 1;
        }
    }
    if *pos < b.len() && (b[*pos] == b'e' || b[*pos] == b'E') {
        *pos += 1;
        if *pos < b.len() && (b[*pos] == b'+' || b[*pos] == b'-') {
            *pos += 1;
        }
        if *pos >= b.len() || !b[*pos].is_ascii_digit() {
            return false;
        }
        while *pos < b.len() && b[*pos].is_ascii_digit() {
            *pos += 1;
        }
    }
    true
}

fn parse_json_value(b: &[u8], pos: &mut usize) -> bool {
    skip_ws(b, pos);
    if *pos >= b.len() {
        return false;
    }
    match b[*pos] {
        b'"' => parse_json_string(b, pos),
        b'{' => parse_json_object(b, pos),
        b'[' => parse_json_array(b, pos),
        b't' => {
            if b[*pos..].starts_with(b"true") {
                *pos += 4;
                true
            } else {
                false
            }
        }
        b'f' => {
            if b[*pos..].starts_with(b"false") {
                *pos += 5;
                true
            } else {
                false
            }
        }
        b'n' => {
            if b[*pos..].starts_with(b"null") {
                *pos += 4;
                true
            } else {
                false
            }
        }
        b'-' | b'0'..=b'9' => parse_json_number(b, pos),
        _ => false,
    }
}

fn parse_json_array(b: &[u8], pos: &mut usize) -> bool {
    if *pos >= b.len() || b[*pos] != b'[' {
        return false;
    }
    *pos += 1;
    skip_ws(b, pos);
    if *pos < b.len() && b[*pos] == b']' {
        *pos += 1;
        return true;
    }
    loop {
        if !parse_json_value(b, pos) {
            return false;
        }
        skip_ws(b, pos);
        if *pos >= b.len() {
            return false;
        }
        if b[*pos] == b',' {
            *pos += 1;
            continue;
        }
        if b[*pos] == b']' {
            *pos += 1;
            return true;
        }
        return false;
    }
}

fn parse_json_object(b: &[u8], pos: &mut usize) -> bool {
    if *pos >= b.len() || b[*pos] != b'{' {
        return false;
    }
    *pos += 1;
    skip_ws(b, pos);
    if *pos < b.len() && b[*pos] == b'}' {
        *pos += 1;
        return true;
    }
    loop {
        skip_ws(b, pos);
        if !parse_json_string(b, pos) {
            return false;
        }
        skip_ws(b, pos);
        if *pos >= b.len() || b[*pos] != b':' {
            return false;
        }
        *pos += 1;
        if !parse_json_value(b, pos) {
            return false;
        }
        skip_ws(b, pos);
        if *pos >= b.len() {
            return false;
        }
        if b[*pos] == b',' {
            *pos += 1;
            continue;
        }
        if b[*pos] == b'}' {
            *pos += 1;
            return true;
        }
        return false;
    }
}

/// Extracts the top-level `"verified"` boolean field from a validated JSON object.
pub fn extract_top_level_verified_bool(raw: &str) -> Option<bool> {
    if !is_valid_json_object(raw) {
        return None;
    }
    let trimmed = raw.trim();
    let bytes = trimmed.as_bytes();
    let mut pos = 1usize; // skip '{'
    skip_ws(bytes, &mut pos);
    if pos < bytes.len() && bytes[pos] == b'}' {
        return None;
    }
    loop {
        skip_ws(bytes, &mut pos);
        let key_start = pos;
        if !parse_json_string(bytes, &mut pos) {
            return None;
        }
        let key = &trimmed[key_start + 1..pos - 1];
        skip_ws(bytes, &mut pos);
        if pos >= bytes.len() || bytes[pos] != b':' {
            return None;
        }
        pos += 1;
        skip_ws(bytes, &mut pos);
        let val_start = pos;
        if !parse_json_value(bytes, &mut pos) {
            return None;
        }
        let val_slice = trimmed[val_start..pos].trim();
        if key == "verified" {
            return match val_slice {
                "true" => Some(true),
                "false" => Some(false),
                _ => None,
            };
        }
        skip_ws(bytes, &mut pos);
        if pos >= bytes.len() {
            return None;
        }
        if bytes[pos] == b',' {
            pos += 1;
            continue;
        }
        return None;
    }
}

fn tail_excerpt(s: &str, max_chars: usize) -> String {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= max_chars {
        s.trim().to_string()
    } else {
        chars[chars.len() - max_chars..].iter().collect()
    }
}

enum NativeExecResult {
    SpawnFailed {
        raw_os_error: Option<i32>,
        message: String,
    },
    Completed {
        exit_code: i32,
        stdout: String,
        stderr: String,
        timed_out: bool,
    },
}

fn run_native_with_timeout(program: &Path, args: &[&str], timeout: Duration) -> NativeExecResult {
    use crate::security::console_defense::CommandConsoleExt;
    let mut cmd = Command::new(program);
    cmd.enforce_no_window();
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            return NativeExecResult::SpawnFailed {
                raw_os_error: e.raw_os_error(),
                message: format!("spawn error: {e}"),
            };
        }
    };

    let (out_tx, out_rx) = mpsc::channel::<Vec<u8>>();
    let stdout_handle = child.stdout.take().map(|mut pipe| {
        thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = pipe.read_to_end(&mut buf);
            let _ = out_tx.send(buf);
        })
    });

    let (err_tx, err_rx) = mpsc::channel::<Vec<u8>>();
    let stderr_handle = child.stderr.take().map(|mut pipe| {
        thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = pipe.read_to_end(&mut buf);
            let _ = err_tx.send(buf);
        })
    });

    let start = Instant::now();
    let (exit_code, timed_out) = loop {
        match child.try_wait() {
            Ok(Some(status)) => break (status.code().unwrap_or(-1), false),
            Ok(None) => {
                if start.elapsed() >= timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    break (-2, true);
                }
                thread::sleep(Duration::from_millis(25));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                break (-1, false);
            }
        }
    };

    let stdout_bytes = if timed_out {
        out_rx
            .recv_timeout(Duration::from_secs(2))
            .unwrap_or_default()
    } else {
        if let Some(h) = stdout_handle {
            let _ = h.join();
        }
        out_rx.try_recv().unwrap_or_default()
    };
    let stderr_bytes = if timed_out {
        err_rx
            .recv_timeout(Duration::from_secs(2))
            .unwrap_or_default()
    } else {
        if let Some(h) = stderr_handle {
            let _ = h.join();
        }
        err_rx.try_recv().unwrap_or_default()
    };

    NativeExecResult::Completed {
        exit_code,
        stdout: String::from_utf8_lossy(&stdout_bytes).into_owned(),
        stderr: String::from_utf8_lossy(&stderr_bytes).into_owned(),
        timed_out,
    }
}

fn exe_suffix() -> &'static str {
    if cfg!(windows) {
        ".exe"
    } else {
        ""
    }
}

fn sibling_leangate_candidates(config_path: &Path) -> Vec<PathBuf> {
    let bin_name = format!("leangate{}", exe_suffix());
    let mut cands = vec![
        PathBuf::from("..")
            .join("LeanGate")
            .join("target")
            .join("release")
            .join(&bin_name),
        PathBuf::from("..")
            .join("LeanGate")
            .join("target")
            .join("debug")
            .join(&bin_name),
    ];

    let abs_cfg = if config_path.is_absolute() {
        config_path.to_path_buf()
    } else if let Ok(c) = fs::canonicalize(config_path) {
        c
    } else {
        env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(config_path)
    };
    for ancestor in abs_cfg.ancestors() {
        for sub in ["release", "debug"] {
            let direct = ancestor
                .join("LeanGate")
                .join("target")
                .join(sub)
                .join(&bin_name);
            if !cands.contains(&direct) {
                cands.push(direct);
            }
            if let Some(parent) = ancestor.parent() {
                let sib = parent
                    .join("LeanGate")
                    .join("target")
                    .join(sub)
                    .join(&bin_name);
                if !cands.contains(&sib) {
                    cands.push(sib);
                }
            }
        }
    }
    cands
}

enum DiscoveredBinary {
    Explicit(PathBuf),
    Discovered { path: PathBuf, venue: String },
    MissingExplicit(String),
    NotFound,
}

fn discover_native_leangate(opts: &LeanGateRunOptions) -> DiscoveredBinary {
    if let Some(ref p) = opts.leangate_bin {
        if p.is_file() {
            return DiscoveredBinary::Explicit(p.clone());
        }
        return DiscoveredBinary::MissingExplicit(format!(
            "Explicit --leangate-bin not found: {}",
            p.display()
        ));
    }

    if let Ok(raw) = env::var("LEANGATE_BIN") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            let p = PathBuf::from(trimmed);
            if p.is_file() {
                return DiscoveredBinary::Explicit(p);
            }
            return DiscoveredBinary::MissingExplicit(format!(
                "LEANGATE_BIN not found: {}",
                p.display()
            ));
        }
    }

    if let Some(p) = find_on_path("leangate") {
        return DiscoveredBinary::Discovered {
            path: p,
            venue: "native_path".to_string(),
        };
    }

    for cand in sibling_leangate_candidates(&opts.config_path) {
        if cand.is_file() {
            return DiscoveredBinary::Discovered {
                path: cand,
                venue: "sibling_leangate".to_string(),
            };
        }
    }

    if !cfg!(windows) {
        let home = user_home_dir();
        for dir in [
            home.join(".local").join("bin"),
            home.join(".cargo").join("bin"),
        ] {
            let cand = dir.join("leangate");
            if cand.is_file() {
                return DiscoveredBinary::Discovered {
                    path: cand,
                    venue: "user_local_bin".to_string(),
                };
            }
        }
    }

    DiscoveredBinary::NotFound
}

fn build_report_from_output(
    venue: String,
    exit_code: i32,
    stdout: &str,
    stderr: &str,
    timed_out: bool,
    timeout_secs: u64,
) -> LeanGateBridgeReport {
    if timed_out {
        return LeanGateBridgeReport {
            available: true,
            status: "TIMED_OUT".to_string(),
            venue,
            passed: false,
            exit_code: Some(exit_code),
            timed_out: true,
            verification_json: None,
            detail: format!("LeanGate timed out after {timeout_secs}s"),
        };
    }

    let trimmed_out = stdout.trim();
    let valid_json = is_valid_json_object(trimmed_out);
    let json_verified = if valid_json {
        extract_top_level_verified_bool(trimmed_out)
    } else {
        None
    };
    let verification_json = if valid_json {
        Some(trimmed_out.to_string())
    } else {
        None
    };
    let passed = exit_code == 0 && json_verified == Some(true);
    let status = if passed {
        "VERIFIED".to_string()
    } else {
        "FAILED".to_string()
    };

    let detail = if passed {
        format!("LeanGate verified via {venue}")
    } else {
        let combined = if !stderr.trim().is_empty() && !trimmed_out.is_empty() {
            format!("{}\n{}", trimmed_out, stderr.trim())
        } else if !stderr.trim().is_empty() {
            stderr.trim().to_string()
        } else {
            trimmed_out.to_string()
        };
        format!(
            "LeanGate verification failed (exit_code={exit_code}): {}",
            tail_excerpt(&combined, 400)
        )
    };

    LeanGateBridgeReport {
        available: true,
        status,
        venue,
        passed,
        exit_code: Some(exit_code),
        timed_out: false,
        verification_json,
        detail,
    }
}

fn convert_win_path_to_wsl(path: &Path) -> Result<String, String> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else if let Ok(c) = fs::canonicalize(path) {
        c
    } else {
        env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(path)
    };
    let clean_win = strip_verbatim_prefix(&abs);
    let (rc, out, err, timed_out) = run_command_capture_with_timeout_and_cleanup(
        Path::new("wsl"),
        &["-e", "wslpath", "-u", &clean_win],
        None,
        &[],
        Duration::from_secs(WSLPATH_TIMEOUT_SECS),
        None::<fn()>,
    );
    if timed_out {
        return Err(format!("wslpath timed out converting '{}'", clean_win));
    }
    if rc != 0 {
        return Err(format!(
            "wslpath failed (exit_code={rc}) for '{}': {}",
            clean_win,
            tail_excerpt(&err, 240)
        ));
    }
    let wsl_path = out.trim().to_string();
    if wsl_path.is_empty() {
        return Err(format!("wslpath returned empty path for '{}'", clean_win));
    }
    Ok(wsl_path)
}

fn is_wsl_unavailable_error(rc: i32, stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    (rc == -1 && lower.contains("spawn error:"))
        || (rc == 127 && stderr.contains(NOT_PROVISIONED_MARKER))
        || lower.contains("has no installed distributions")
        || lower.contains("windows subsystem for linux")
}

fn run_wsl_leangate(
    opts: &LeanGateRunOptions,
    backend: &str,
    timeout_secs: u64,
    fallback_note: Option<&str>,
) -> LeanGateBridgeReport {
    let wsl_cfg = match convert_win_path_to_wsl(&opts.config_path) {
        Ok(p) => p,
        Err(e) => {
            let unavailable = e.to_ascii_lowercase().contains("spawn error:")
                || e.to_ascii_lowercase()
                    .contains("has no installed distributions");
            return LeanGateBridgeReport {
                available: !unavailable,
                status: if unavailable {
                    "NOT_PROVISIONED"
                } else {
                    "FAILED"
                }
                .to_string(),
                venue: if unavailable { "missing" } else { "wsl2" }.to_string(),
                passed: false,
                exit_code: None,
                timed_out: false,
                verification_json: None,
                detail: match fallback_note {
                    Some(note) => format!("{note}; {e}"),
                    None => e,
                },
            };
        }
    };

    let script = concat!(
        r#"export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$HOME/.elan/bin:$PATH"; "#,
        r#"if ! command -v leangate >/dev/null 2>&1; then "#,
        r#"echo "__LEANGATE_NOT_PROVISIONED__" >&2; exit 127; fi; "#,
        r#"exec leangate "$@""#,
    );
    let mut owned_args: Vec<String> = vec![
        "-e".to_string(),
        "sh".to_string(),
        "-c".to_string(),
        script.to_string(),
        "_".to_string(),
        "verify".to_string(),
        "--config".to_string(),
        wsl_cfg,
        "--backend".to_string(),
        backend.to_string(),
    ];
    if opts.skip_extract {
        owned_args.push("--skip-extract".to_string());
    }
    if opts.no_cargo_audit {
        owned_args.push("--no-cargo-audit".to_string());
    }
    let arg_refs: Vec<&str> = owned_args.iter().map(String::as_str).collect();

    let (rc, out, err, timed_out) = run_command_capture_with_timeout_and_cleanup(
        Path::new("wsl"),
        &arg_refs,
        None,
        &[],
        Duration::from_secs(timeout_secs),
        None::<fn()>,
    );

    if !timed_out && is_wsl_unavailable_error(rc, &err) {
        let base_msg = "LeanGate binary not provisioned in WSL2 ($HOME/.local/bin/leangate)";
        return LeanGateBridgeReport {
            available: false,
            status: "NOT_PROVISIONED".to_string(),
            venue: "missing".to_string(),
            passed: false,
            exit_code: Some(rc),
            timed_out: false,
            verification_json: None,
            detail: match fallback_note {
                Some(note) => format!("{note}; {base_msg}"),
                None => base_msg.to_string(),
            },
        };
    }

    let venue = match fallback_note {
        Some(_) => "wsl2_fallback".to_string(),
        None => "wsl2".to_string(),
    };
    let mut report = build_report_from_output(venue, rc, &out, &err, timed_out, timeout_secs);
    if let Some(note) = fallback_note {
        report.detail = format!("{note}; {}", report.detail);
    }
    report
}

/// Runs `leangate verify` using the configured discovery order and fail-closed semantics.
pub fn run_leangate_verification(opts: &LeanGateRunOptions) -> LeanGateBridgeReport {
    let backend = match validate_leangate_backend(&opts.backend) {
        Ok(b) => b,
        Err(e) => {
            return LeanGateBridgeReport {
                available: false,
                status: "FAILED".to_string(),
                venue: "invalid_args".to_string(),
                passed: false,
                exit_code: None,
                timed_out: false,
                verification_json: None,
                detail: e,
            };
        }
    };

    let timeout_secs = if opts.timeout_secs == 0 {
        DEFAULT_PROVER_TIMEOUT_SEC
    } else {
        opts.timeout_secs
    };
    let timeout = Duration::from_secs(timeout_secs);

    let (bin_path, venue) = match discover_native_leangate(opts) {
        DiscoveredBinary::Explicit(p) => (p, "explicit".to_string()),
        DiscoveredBinary::Discovered { .. } if cfg!(windows) && opts.use_wsl => {
            return run_wsl_leangate(opts, &backend, timeout_secs, None);
        }
        DiscoveredBinary::Discovered { path, venue } => (path, venue),
        DiscoveredBinary::MissingExplicit(msg) => {
            return LeanGateBridgeReport {
                available: false,
                status: "NOT_PROVISIONED".to_string(),
                venue: "missing".to_string(),
                passed: false,
                exit_code: None,
                timed_out: false,
                verification_json: None,
                detail: msg,
            };
        }
        DiscoveredBinary::NotFound => {
            if cfg!(windows) && opts.use_wsl {
                return run_wsl_leangate(opts, &backend, timeout_secs, None);
            }
            return LeanGateBridgeReport {
                available: false,
                status: "NOT_PROVISIONED".to_string(),
                venue: "missing".to_string(),
                passed: false,
                exit_code: None,
                timed_out: false,
                verification_json: None,
                detail: "leangate binary not provisioned (checked --leangate-bin, LEANGATE_BIN, PATH, and ../LeanGate/target)".to_string(),
            };
        }
    };

    let cfg_str = opts.config_path.display().to_string();
    let mut native_args: Vec<&str> = vec!["verify", "--config", &cfg_str, "--backend", &backend];
    if opts.skip_extract {
        native_args.push("--skip-extract");
    }
    if opts.no_cargo_audit {
        native_args.push("--no-cargo-audit");
    }

    match run_native_with_timeout(&bin_path, &native_args, timeout) {
        NativeExecResult::SpawnFailed {
            raw_os_error,
            message,
        } => {
            if is_smart_app_control_block(raw_os_error, &message, None, "", "") {
                let note = format!(
                    "Native `{}` blocked by Windows Smart App Control ({message}); falling back to WSL2",
                    bin_path.display()
                );
                return run_wsl_leangate(opts, &backend, timeout_secs, Some(&note));
            }
            LeanGateBridgeReport {
                available: false,
                status: "FAILED".to_string(),
                venue,
                passed: false,
                exit_code: None,
                timed_out: false,
                verification_json: None,
                detail: format!("Failed to spawn `{}`: {message}", bin_path.display()),
            }
        }
        NativeExecResult::Completed {
            exit_code,
            stdout,
            stderr,
            timed_out,
        } => {
            if !timed_out && is_smart_app_control_block(None, "", Some(exit_code), &stdout, &stderr)
            {
                let note = format!(
                    "Native `{}` blocked by Windows Smart App Control (exit_code={exit_code}); falling back to WSL2",
                    bin_path.display()
                );
                return run_wsl_leangate(opts, &backend, timeout_secs, Some(&note));
            }
            build_report_from_output(venue, exit_code, &stdout, &stderr, timed_out, timeout_secs)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_json_objects_and_extracts_top_level_verified_flag() {
        let valid_ok = r#"{
            "verified": true,
            "backend": "lean4",
            "stage_reached": "complete",
            "axioms_used": ["propext", "Classical.choice", "Quot.sound"],
            "rattle_report": {"verified": false, "advisory_research_preview": true},
            "message": "note: \"verified\": false inside string"
        }"#;
        assert!(is_valid_json_object(valid_ok));
        assert_eq!(extract_top_level_verified_bool(valid_ok), Some(true));

        let valid_fail = r#"{"rattle_report":{"verified":true},"verified":false}"#;
        assert!(is_valid_json_object(valid_fail));
        assert_eq!(extract_top_level_verified_bool(valid_fail), Some(false));

        assert!(!is_valid_json_object("not json"));
        assert!(!is_valid_json_object("{\"verified\": true} trailing"));
        assert!(!is_valid_json_object("[1, 2, 3]"));
        assert_eq!(extract_top_level_verified_bool("not json"), None);
    }

    #[test]
    fn detects_smart_app_control_indicators() {
        assert!(is_smart_app_control_indicator(Some(4551), "", None, "", ""));
        assert!(is_smart_app_control_indicator(
            None,
            "An Application Control policy has blocked this file. (os error 4551)",
            None,
            "",
            ""
        ));
        assert!(is_smart_app_control_indicator(
            None,
            "",
            Some(-1058471934),
            "",
            ""
        ));
        assert!(is_smart_app_control_indicator(
            None,
            "",
            Some(1),
            "",
            "Process terminated with 0xC0E90002"
        ));
        assert!(!is_smart_app_control_indicator(
            Some(2),
            "No such file or directory",
            Some(1),
            "{\"verified\":false}",
            "hygiene check failed"
        ));
    }

    #[test]
    fn strips_windows_verbatim_prefixes() {
        assert_eq!(
            strip_verbatim_prefix(Path::new(
                r"\\?\D:\harfile\AgentOctopus\formal\leangate.json"
            )),
            r"D:\harfile\AgentOctopus\formal\leangate.json"
        );
        assert_eq!(
            strip_verbatim_prefix(Path::new(r"\\?\UNC\server\share\leangate.json")),
            r"\\server\share\leangate.json"
        );
        assert_eq!(
            strip_verbatim_prefix(Path::new("formal/leangate.json")),
            "formal/leangate.json"
        );
    }

    #[test]
    fn missing_explicit_binary_fails_closed_as_not_provisioned() {
        let opts = LeanGateRunOptions {
            config_path: PathBuf::from("formal/leangate.json"),
            leangate_bin: Some(PathBuf::from("/nonexistent/path/to/leangate_missing_bin")),
            use_wsl: false,
            require_leangate: true,
            ..LeanGateRunOptions::default()
        };
        let rep = run_leangate_verification(&opts);
        assert!(!rep.available);
        assert!(!rep.passed);
        assert_eq!(rep.status, "NOT_PROVISIONED");
        assert_eq!(rep.venue, "missing");
        assert!(is_valid_json_object(&rep.to_json()));
    }

    #[test]
    fn rejects_invalid_backend_and_requires_verified_json_for_pass() {
        let opts = LeanGateRunOptions {
            backend: "bogus".to_string(),
            ..LeanGateRunOptions::default()
        };
        let rep = run_leangate_verification(&opts);
        assert!(!rep.passed);
        assert_eq!(rep.status, "FAILED");

        // Exit 0 without JSON `"verified": true` must still fail closed.
        let non_json = build_report_from_output("native".into(), 0, "ok", "", false, 30);
        assert!(!non_json.passed);
        assert_eq!(non_json.status, "FAILED");
        assert!(non_json.verification_json.is_none());

        // Exit 0 with `"verified": false` must fail closed.
        let json_false = build_report_from_output(
            "native".into(),
            0,
            r#"{"verified":false,"stage_reached":"axiom_audit"}"#,
            "",
            false,
            30,
        );
        assert!(!json_false.passed);
        assert_eq!(json_false.status, "FAILED");
        assert!(is_valid_json_object(&json_false.to_json()));

        // Exit 0 with `"verified": true` passes.
        let json_true = build_report_from_output(
            "wsl2".into(),
            0,
            r#"{"verified":true,"stage_reached":"complete"}"#,
            "",
            false,
            30,
        );
        assert!(json_true.passed);
        assert_eq!(json_true.status, "VERIFIED");
        assert!(is_valid_json_object(&json_true.to_json()));
    }
}
