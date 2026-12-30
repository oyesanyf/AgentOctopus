#![forbid(unsafe_code)]
//! Zero-Registry, zero-PATH discovery for all 8 formal verification ecosystems and
//! hardened `--network=none --cap-drop=ALL --security-opt=no-new-privileges` container runner.

use std::env;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use super::json_util::{escape_json, json_opt_str, json_str_array};
use super::obligations::Backend;

pub const DOCKER_IMAGE_ROCQ: &str = "arxiv-to-code-verifiers:rocq";
pub const DOCKER_IMAGE_ISABELLE: &str = "arxiv-to-code-verifiers:isabelle";
pub const DOCKER_IMAGE_RUST_LEAN: &str = "arxiv-to-code-verifiers:rust-lean";
pub const DEFAULT_PROVER_TIMEOUT_SEC: u64 = 300;
pub const DEFAULT_PROBE_TIMEOUT_SEC: u64 = 20;
pub const DOCKER_INFO_PROBE_TIMEOUT_SEC: u64 = 35;
pub const WDAC_BLOCKED_EXIT_CODE_SIGNED: i32 = -1058471934; // 0xC0E90002 (3236495362u32)
pub const WDAC_BLOCKED_EXIT_CODE_U32: u32 = 3236495362;
pub const WDAC_BLOCKED_WINERROR: i32 = 4551;

pub fn is_wdac_blocked_returncode(rc: i32) -> bool {
    rc == WDAC_BLOCKED_EXIT_CODE_SIGNED || (rc as u32) == WDAC_BLOCKED_EXIT_CODE_U32
}

pub fn is_wdac_blocked_os_error(err: &std::io::Error) -> bool {
    err.raw_os_error() == Some(WDAC_BLOCKED_WINERROR)
}

pub fn is_wdac_blocked_spawn_or_output(rc: i32, output: &str) -> bool {
    if is_wdac_blocked_returncode(rc) {
        return true;
    }
    let lower = output.to_ascii_lowercase();
    lower.contains("[winerror=4551]")
        || lower.contains("os error 4551")
        || lower.contains("winerror 4551")
        || lower.contains("0xc0e90002")
        || lower.contains("application control policy")
        || lower.contains("device guard")
        || lower.contains("wdac policy block")
}

static CONTAINER_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Debug)]
pub struct BackendAvailability {
    pub backend: Backend,
    pub available: bool,
    pub venue: String,
    pub executable: Option<String>,
    pub z3_executable: Option<String>,
    pub version: String,
}

impl BackendAvailability {
    pub fn to_json(&self) -> String {
        format!(
            concat!(
                "{{",
                "\"backend\":{},",
                "\"available\":{},",
                "\"venue\":{},",
                "\"executable\":{},",
                "\"z3_executable\":{},",
                "\"version\":{}",
                "}}"
            ),
            escape_json(self.backend.as_str()),
            self.available,
            escape_json(&self.venue),
            json_opt_str(&self.executable),
            json_opt_str(&self.z3_executable),
            escape_json(&self.version),
        )
    }
}

#[derive(Clone, Debug)]
pub struct VerifierEnvironment {
    pub cache_dir: PathBuf,
    pub docker_linux_ready: bool,
    pub has_rust_lean_image: bool,
    pub docker_bin: Option<PathBuf>,
    pub backends: Vec<BackendAvailability>,
}

impl VerifierEnvironment {
    pub fn get(&self, backend: Backend) -> Option<&BackendAvailability> {
        self.backends.iter().find(|b| b.backend == backend)
    }

    pub fn ready_backends(&self) -> Vec<String> {
        self.backends
            .iter()
            .filter(|b| b.available)
            .map(|b| b.backend.as_str().to_string())
            .collect()
    }

    pub fn to_json(&self) -> String {
        let ready = self.ready_backends();
        let mut entries = String::from("{");
        for (idx, b) in self.backends.iter().enumerate() {
            if idx > 0 {
                entries.push(',');
            }
            entries.push_str(&escape_json(b.backend.as_str()));
            entries.push(':');
            entries.push_str(&b.to_json());
        }
        entries.push('}');
        format!(
            concat!(
                "{{",
                "\"engine\":\"arxiv-verifier-engine-rust\",",
                "\"cache_dir\":{},",
                "\"docker_linux_ready\":{},",
                "\"has_rust_lean_image\":{},",
                "\"ready_count\":{},",
                "\"total_count\":{},",
                "\"all_ready\":{},",
                "\"ready_backends\":{},",
                "\"backends\":{}",
                "}}"
            ),
            escape_json(&self.cache_dir.display().to_string()),
            self.docker_linux_ready,
            self.has_rust_lean_image,
            ready.len(),
            self.backends.len(),
            ready.len() == self.backends.len(),
            json_str_array(&ready),
            entries,
        )
    }
}

pub fn user_home_dir() -> PathBuf {
    if let Ok(h) = env::var("USERPROFILE") {
        if !h.trim().is_empty() {
            return PathBuf::from(h);
        }
    }
    if let Ok(h) = env::var("HOME") {
        if !h.trim().is_empty() {
            return PathBuf::from(h);
        }
    }
    PathBuf::from(".")
}

pub fn verifier_cache_dir() -> PathBuf {
    if let Ok(custom) = env::var("ARXIV_TO_CODE_VERIFIER_CACHE_DIR") {
        if !custom.trim().is_empty() {
            return PathBuf::from(custom);
        }
    }
    user_home_dir()
        .join(".cache")
        .join("arxiv_to_code")
        .join("verifiers")
}

fn exe_suffix() -> &'static str {
    if cfg!(windows) { ".exe" } else { "" }
}

pub fn find_on_path(bin_name: &str) -> Option<PathBuf> {
    let path_var = env::var_os("PATH")?;
    let mut names = vec![bin_name.to_string()];
    if cfg!(windows) && !bin_name.ends_with(".exe") && !bin_name.ends_with(".cmd") {
        names.push(format!("{bin_name}.exe"));
        names.push(format!("{bin_name}.cmd"));
    }
    for dir in env::split_paths(&path_var) {
        for name in &names {
            let cand = dir.join(name);
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    None
}

fn find_file_recursive(root: &Path, targets: &[&str], max_depth: usize) -> Option<PathBuf> {
    if max_depth == 0 || !root.is_dir() {
        return None;
    }
    let mut subdirs = Vec::new();
    let entries = fs::read_dir(root).ok()?;
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_file() {
            if let Some(name) = p.file_name().and_then(|s| s.to_str()) {
                if targets.iter().any(|t| *t == name) {
                    return Some(p);
                }
            }
        } else if p.is_dir() {
            subdirs.push(p);
        }
    }
    // Prefer `bin/` directories first, then reverse-lexicographical (e.g., `z3-5.3.0` over `z3-4.13.3`)
    subdirs.sort_by(|a, b| {
        let a_bin = a.file_name().and_then(|s| s.to_str()) == Some("bin");
        let b_bin = b.file_name().and_then(|s| s.to_str()) == Some("bin");
        b_bin.cmp(&a_bin).then_with(|| b.file_name().cmp(&a.file_name()))
    });
    for sub in subdirs {
        if let Some(found) = find_file_recursive(&sub, targets, max_depth - 1) {
            return Some(found);
        }
    }
    None
}

fn first_non_empty_line(s: &str) -> String {
    for line in s.lines() {
        let t = line.trim();
        if !t.is_empty() {
            return t.chars().take(180).collect();
        }
    }
    String::new()
}

/// Returns the prover subprocess timeout in seconds, configurable via
/// `ARXIV_TO_CODE_PROVER_TIMEOUT_SEC` (default: `300s`).
pub fn prover_timeout_secs() -> u64 {
    env::var("ARXIV_TO_CODE_PROVER_TIMEOUT_SEC")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|&secs| secs > 0)
        .unwrap_or(DEFAULT_PROVER_TIMEOUT_SEC)
}

/// Generates a unique Docker-safe container name: `a2c-rs-verify-<pid>-<nanos>-<atomic_seq>`.
pub fn generate_container_name() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = CONTAINER_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("a2c-rs-verify-{}-{nanos}-{seq}", std::process::id())
}

/// Spawns a child process with non-blocking stdout/stderr reader threads and enforces a hard
/// wall-clock timeout via `try_wait()`, invoking `child.kill()` and optional `on_timeout`
/// cleanup so subprocesses and containers never leak.
pub fn run_command_capture_with_timeout_and_cleanup<F>(
    program: &Path,
    args: &[&str],
    cwd: Option<&Path>,
    extra_env: &[(&str, String)],
    timeout: Duration,
    on_timeout: Option<F>,
) -> (i32, String, String, bool)
where
    F: FnOnce(),
{
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(d) = cwd {
        cmd.current_dir(d);
    }
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            let msg = if is_wdac_blocked_os_error(&e) {
                format!(
                    "spawn error [winerror=4551] WDAC policy block (0xC0E90002 / WinError 4551): {e}"
                )
            } else {
                format!("spawn error: {e}")
            };
            return (-1, String::new(), msg, false);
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

    let mut cleanup_cb = on_timeout;
    let start = Instant::now();
    let (exit_code, timed_out) = loop {
        match child.try_wait() {
            Ok(Some(status)) => break (status.code().unwrap_or(-1), false),
            Ok(None) => {
                if start.elapsed() >= timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    if let Some(cb) = cleanup_cb.take() {
                        cb();
                    }
                    break (-2, true);
                }
                thread::sleep(Duration::from_millis(25));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                if let Some(cb) = cleanup_cb.take() {
                    cb();
                }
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

    (
        exit_code,
        String::from_utf8_lossy(&stdout_bytes).into_owned(),
        String::from_utf8_lossy(&stderr_bytes).into_owned(),
        timed_out,
    )
}

pub fn run_probe_capture(
    program: &Path,
    args: &[&str],
    extra_env: &[(&str, String)],
    timeout_secs: u64,
) -> (i32, String, String) {
    let timeout = Duration::from_secs(timeout_secs.max(1));
    let (rc, out, mut err, timed_out) = run_command_capture_with_timeout_and_cleanup(
        program,
        args,
        None,
        extra_env,
        timeout,
        None::<fn()>,
    );
    if timed_out {
        if !err.is_empty() {
            err.push('\n');
        }
        err.push_str(&format!("Probe timed out after {}s", timeout.as_secs()));
    }
    (rc, out, err)
}

pub fn run_command_capture(
    program: &Path,
    args: &[&str],
    cwd: Option<&Path>,
    extra_env: &[(&str, String)],
) -> (i32, String, String) {
    let timeout = Duration::from_secs(prover_timeout_secs());
    let (rc, out, mut err, timed_out) =
        run_command_capture_with_timeout_and_cleanup(program, args, cwd, extra_env, timeout, None::<fn()>);
    if timed_out {
        if !err.is_empty() {
            err.push('\n');
        }
        err.push_str(&format!("Command timed out after {}s", timeout.as_secs()));
    }
    (rc, out, err)
}

fn probe_docker_image(docker_bin: &Path, tag: &str) -> bool {
    let (rc, _, _) = run_probe_capture(
        docker_bin,
        &["image", "inspect", "--format", "{{.Id}}", tag],
        &[],
        DEFAULT_PROBE_TIMEOUT_SEC,
    );
    rc == 0
}

pub fn detect_z3(cache_dir: &Path) -> Option<PathBuf> {
    let z3_name = format!("z3{}", exe_suffix());
    let targets = [z3_name.as_str(), "z3"];
    for sub in ["z3", "verus", "fstar"] {
        if let Some(p) = find_file_recursive(&cache_dir.join(sub), &targets, 6) {
            return Some(p);
        }
    }
    find_on_path("z3")
}

/// Probes all 8 formal verification ecosystems without mutating Registry or global PATH.
pub fn detect_all_verifiers() -> VerifierEnvironment {
    let cache = verifier_cache_dir();
    let home = user_home_dir();
    let suffix = exe_suffix();

    let docker_bin = find_on_path("docker");
    let docker_linux_ready = if let Some(ref d) = docker_bin {
        let (rc, out, _) = run_probe_capture(
            d,
            &["info", "--format", "{{.OSType}}"],
            &[],
            DOCKER_INFO_PROBE_TIMEOUT_SEC,
        );
        rc == 0 && first_non_empty_line(&out).eq_ignore_ascii_case("linux")
    } else {
        false
    };
    let has_img = |tag: &str| -> bool {
        docker_linux_ready
            && docker_bin
                .as_ref()
                .map(|d| probe_docker_image(d, tag))
                .unwrap_or(false)
    };

    let has_rocq_img = has_img(DOCKER_IMAGE_ROCQ);
    let has_isabelle_img = has_img(DOCKER_IMAGE_ISABELLE);
    let has_rust_lean_img = has_img(DOCKER_IMAGE_RUST_LEAN);

    // 1. Lean 4
    let lean_cand = {
        let elan_lean = home.join(".elan").join("bin").join(format!("lean{suffix}"));
        if elan_lean.is_file() {
            Some(elan_lean)
        } else {
            find_on_path("lean")
        }
    };
    let lean_avail = if let Some(bin) = lean_cand {
        let (rc, out, err) =
            run_probe_capture(&bin, &["--version"], &[], DEFAULT_PROBE_TIMEOUT_SEC);
        let combined = format!("{out}\n{err}");
        let mut wdac_blocked = is_wdac_blocked_spawn_or_output(rc, &combined);
        if !wdac_blocked && rc == 0 {
            if let Some(parent) = bin.parent() {
                let lake_cand = parent.join(format!("lake{suffix}"));
                if lake_cand.is_file() {
                    let (l_rc, l_out, l_err) = run_probe_capture(
                        &lake_cand,
                        &["--version"],
                        &[],
                        DEFAULT_PROBE_TIMEOUT_SEC,
                    );
                    if is_wdac_blocked_spawn_or_output(l_rc, &format!("{l_out}\n{l_err}")) {
                        wdac_blocked = true;
                    }
                }
            }
        }
        if wdac_blocked {
            BackendAvailability {
                backend: Backend::Lean4,
                available: false,
                venue: "wdac_blocked".to_string(),
                executable: None,
                z3_executable: None,
                version: "WDAC policy block (0xC0E90002 / WinError 4551)".to_string(),
            }
        } else {
            BackendAvailability {
                backend: Backend::Lean4,
                available: rc == 0,
                venue: if rc == 0 { "native" } else { "missing" }.to_string(),
                executable: if rc == 0 {
                    Some(bin.display().to_string())
                } else {
                    None
                },
                z3_executable: None,
                version: first_non_empty_line(&combined),
            }
        }
    } else {
        BackendAvailability {
            backend: Backend::Lean4,
            available: false,
            venue: "missing".to_string(),
            executable: None,
            z3_executable: None,
            version: String::new(),
        }
    };

    // 2. Rocq + MathComp
    let rocq_avail = if let Some(bin) = find_on_path("rocq").or_else(|| find_on_path("coqc")) {
        let (rc, out, _) = run_probe_capture(&bin, &["-v"], &[], DEFAULT_PROBE_TIMEOUT_SEC);
        BackendAvailability {
            backend: Backend::Rocq,
            available: rc == 0,
            venue: "native".to_string(),
            executable: Some(bin.display().to_string()),
            z3_executable: None,
            version: first_non_empty_line(&out),
        }
    } else if has_rocq_img {
        BackendAvailability {
            backend: Backend::Rocq,
            available: true,
            venue: "docker".to_string(),
            executable: Some(DOCKER_IMAGE_ROCQ.to_string()),
            z3_executable: None,
            version: "Rocq 9.3 + MathComp 2.6.0 (container)".to_string(),
        }
    } else {
        BackendAvailability {
            backend: Backend::Rocq,
            available: false,
            venue: "missing".to_string(),
            executable: None,
            z3_executable: None,
            version: String::new(),
        }
    };

    // 3. Isabelle/HOL + AFP
    let isabelle_avail = if let Some(bin) = find_on_path("isabelle") {
        let (rc, out, _) = run_probe_capture(&bin, &["version"], &[], DEFAULT_PROBE_TIMEOUT_SEC);
        BackendAvailability {
            backend: Backend::Isabelle,
            available: rc == 0,
            venue: "native".to_string(),
            executable: Some(bin.display().to_string()),
            z3_executable: None,
            version: first_non_empty_line(&out),
        }
    } else if has_isabelle_img {
        BackendAvailability {
            backend: Backend::Isabelle,
            available: true,
            venue: "docker".to_string(),
            executable: Some(DOCKER_IMAGE_ISABELLE.to_string()),
            z3_executable: None,
            version: "Isabelle2026/HOL + AFP (container)".to_string(),
        }
    } else {
        BackendAvailability {
            backend: Backend::Isabelle,
            available: false,
            venue: "missing".to_string(),
            executable: None,
            z3_executable: None,
            version: String::new(),
        }
    };

    // 4. F*
    let fstar_bin = find_file_recursive(&cache.join("fstar"), &["fstar.exe", "fstar"], 6)
        .or_else(|| find_on_path("fstar"));
    let fstar_avail = if let Some(bin) = fstar_bin {
        let root_guess = bin
            .parent()
            .and_then(|p| p.parent())
            .unwrap_or_else(|| Path::new("."));
        let z3_name = format!("z3{suffix}");
        let fstar_z3 = find_file_recursive(root_guess, &[z3_name.as_str(), "z3"], 6)
            .or_else(|| detect_z3(&cache));
        let (rc, out, err) =
            run_probe_capture(&bin, &["--version"], &[], DEFAULT_PROBE_TIMEOUT_SEC);
        BackendAvailability {
            backend: Backend::FStar,
            available: rc == 0,
            venue: if bin.starts_with(&cache) {
                "user_cache"
            } else {
                "native"
            }
            .to_string(),
            executable: Some(bin.display().to_string()),
            z3_executable: fstar_z3.map(|p| p.display().to_string()),
            version: first_non_empty_line(&format!("{out}\n{err}")),
        }
    } else {
        BackendAvailability {
            backend: Backend::FStar,
            available: false,
            venue: "missing".to_string(),
            executable: None,
            z3_executable: None,
            version: String::new(),
        }
    };

    // 5. Dafny + Z3
    let dafny_z3 = detect_z3(&cache);
    let dafny_bin = {
        let cached = cache
            .join("dotnet-tools")
            .join(format!("dafny{suffix}"));
        let dotnet_global = home
            .join(".dotnet")
            .join("tools")
            .join(format!("dafny{suffix}"));
        if cached.is_file() {
            Some((cached, "user_cache"))
        } else if let Some(p) = find_on_path("dafny") {
            Some((p, "native"))
        } else if dotnet_global.is_file() {
            Some((dotnet_global, "native"))
        } else {
            None
        }
    };
    let dafny_avail = if let Some((bin, venue)) = dafny_bin {
        let (rc, out, _) =
            run_probe_capture(&bin, &["--version"], &[], DEFAULT_PROBE_TIMEOUT_SEC);
        let has_z3 = dafny_z3.as_ref().map(|p| p.is_file()).unwrap_or(false);
        BackendAvailability {
            backend: Backend::Dafny,
            available: rc == 0 && has_z3,
            venue: if has_z3 { venue } else { "missing_z3" }.to_string(),
            executable: Some(bin.display().to_string()),
            z3_executable: dafny_z3.map(|p| p.display().to_string()),
            version: first_non_empty_line(&out),
        }
    } else {
        BackendAvailability {
            backend: Backend::Dafny,
            available: false,
            venue: "missing".to_string(),
            executable: None,
            z3_executable: dafny_z3.map(|p| p.display().to_string()),
            version: String::new(),
        }
    };

    // 6. Verus + Z3
    let verus_name = format!("verus{suffix}");
    let verus_bin = find_file_recursive(&cache.join("verus"), &[verus_name.as_str(), "verus"], 6)
        .or_else(|| find_on_path("verus"));
    let verus_avail = if let Some(bin) = verus_bin {
        let z3_name = format!("z3{suffix}");
        let v_z3 = find_file_recursive(&cache.join("verus"), &[z3_name.as_str(), "z3"], 6)
            .or_else(|| detect_z3(&cache));
        let has_z3 = v_z3.as_ref().map(|p| p.is_file()).unwrap_or(false);
        let mut extra = Vec::new();
        if let Some(ref zp) = v_z3 {
            extra.push(("VERUS_Z3_PATH", zp.display().to_string()));
        }
        let (rc, out, err) =
            run_probe_capture(&bin, &["--version"], &extra, DEFAULT_PROBE_TIMEOUT_SEC);
        BackendAvailability {
            backend: Backend::Verus,
            available: rc == 0 && has_z3,
            venue: if bin.starts_with(&cache) {
                "user_cache"
            } else {
                "native"
            }
            .to_string(),
            executable: Some(bin.display().to_string()),
            z3_executable: v_z3.map(|p| p.display().to_string()),
            version: first_non_empty_line(&format!("{out}\n{err}")),
        }
    } else {
        BackendAvailability {
            backend: Backend::Verus,
            available: false,
            venue: "missing".to_string(),
            executable: None,
            z3_executable: None,
            version: String::new(),
        }
    };

    // 7. Kani (native on Unix, Docker on Windows)
    let kani_avail = if !cfg!(windows) {
        if let Some(bin) = find_on_path("kani") {
            let (rc, out, _) =
                run_probe_capture(&bin, &["--version"], &[], DEFAULT_PROBE_TIMEOUT_SEC);
            BackendAvailability {
                backend: Backend::Kani,
                available: rc == 0,
                venue: "native".to_string(),
                executable: Some(bin.display().to_string()),
                z3_executable: None,
                version: first_non_empty_line(&out),
            }
        } else if has_rust_lean_img {
            BackendAvailability {
                backend: Backend::Kani,
                available: true,
                venue: "docker".to_string(),
                executable: Some(DOCKER_IMAGE_RUST_LEAN.to_string()),
                z3_executable: None,
                version: "Kani CBMC Verifier (container)".to_string(),
            }
        } else {
            BackendAvailability {
                backend: Backend::Kani,
                available: false,
                venue: "missing".to_string(),
                executable: None,
                z3_executable: None,
                version: String::new(),
            }
        }
    } else if has_rust_lean_img {
        BackendAvailability {
            backend: Backend::Kani,
            available: true,
            venue: "docker".to_string(),
            executable: Some(DOCKER_IMAGE_RUST_LEAN.to_string()),
            z3_executable: None,
            version: "Kani CBMC Verifier (container)".to_string(),
        }
    } else {
        BackendAvailability {
            backend: Backend::Kani,
            available: false,
            venue: "missing".to_string(),
            executable: None,
            z3_executable: None,
            version: String::new(),
        }
    };

    // 8. Charon + Aeneas -> Lean 4
    let aeneas_avail = match (find_on_path("charon"), find_on_path("aeneas")) {
        (Some(c), Some(a)) if !cfg!(windows) => {
            let (rc, out, _) =
                run_probe_capture(&c, &["--version"], &[], DEFAULT_PROBE_TIMEOUT_SEC);
            BackendAvailability {
                backend: Backend::Aeneas,
                available: rc == 0,
                venue: "native".to_string(),
                executable: Some(a.display().to_string()),
                z3_executable: None,
                version: first_non_empty_line(&out),
            }
        }
        _ if has_rust_lean_img => BackendAvailability {
            backend: Backend::Aeneas,
            available: true,
            venue: "docker".to_string(),
            executable: Some(DOCKER_IMAGE_RUST_LEAN.to_string()),
            z3_executable: None,
            version: "Charon + Aeneas -> Lean 4.36.0 + Mathlib (container)".to_string(),
        },
        _ => BackendAvailability {
            backend: Backend::Aeneas,
            available: false,
            venue: "missing".to_string(),
            executable: None,
            z3_executable: None,
            version: String::new(),
        },
    };

    VerifierEnvironment {
        cache_dir: cache,
        docker_linux_ready,
        has_rust_lean_image: has_rust_lean_img,
        docker_bin,
        backends: vec![
            lean_avail,
            rocq_avail,
            isabelle_avail,
            fstar_avail,
            dafny_avail,
            verus_avail,
            kani_avail,
            aeneas_avail,
        ],
    }
}

/// Builds the hardened `docker run` argument vector with unique `--name` and resource bounds.
pub fn build_container_run_args(
    container_name: &str,
    image_tag: &str,
    workdir: &Path,
    inner_args: &[&str],
) -> Vec<String> {
    let abs_dir = fs::canonicalize(workdir).unwrap_or_else(|_| workdir.to_path_buf());
    let mut host_str = abs_dir.display().to_string();
    if let Some(stripped) = host_str.strip_prefix(r"\\?\") {
        host_str = stripped.to_string();
    }
    let mount_spec = format!("{host_str}:/work:rw");
    let mut argv: Vec<String> = vec![
        "run".into(),
        "--rm".into(),
        "--name".into(),
        container_name.into(),
        "--network=none".into(),
        "--cap-drop=ALL".into(),
        "--security-opt=no-new-privileges".into(),
        "--memory=4g".into(),
        "--cpus=2.0".into(),
        "--pids-limit=512".into(),
        "-v".into(),
        mount_spec,
        "-w".into(),
        "/work".into(),
        image_tag.into(),
    ];
    for a in inner_args {
        argv.push((*a).to_string());
    }
    argv
}

/// Best-effort forced removal (`docker rm -f <container_name>`) with a 10s timeout to prevent
/// leaked containers after host timeout or cancellation.
pub fn force_remove_docker_container(docker_bin: &Path, container_name: &str) -> bool {
    let (rc, _, _, timed_out) = run_command_capture_with_timeout_and_cleanup(
        docker_bin,
        &["rm", "-f", container_name],
        None,
        &[],
        Duration::from_secs(10),
        None::<fn()>,
    );
    !timed_out && rc == 0
}

/// Runs a prover inside a hardened `--network=none --cap-drop=ALL --security-opt=no-new-privileges`
/// Linux container mounting `workdir` at `/work`, enforcing a bounded timeout with forced
/// `docker rm -f <name>` cleanup on timeout so containers never leak.
pub fn run_in_verifier_container(
    docker_bin: &Path,
    image_tag: &str,
    workdir: &Path,
    inner_args: &[&str],
) -> (i32, String, String) {
    let container_name = generate_container_name();
    let argv = build_container_run_args(&container_name, image_tag, workdir, inner_args);
    let arg_refs: Vec<&str> = argv.iter().map(String::as_str).collect();
    let timeout_secs = prover_timeout_secs();
    let timeout = Duration::from_secs(timeout_secs);
    let cleanup_docker = docker_bin.to_path_buf();
    let cleanup_name = container_name.clone();
    let (rc, out, mut err, timed_out) = run_command_capture_with_timeout_and_cleanup(
        docker_bin,
        &arg_refs,
        None,
        &[],
        timeout,
        Some(move || {
            let _ = force_remove_docker_container(&cleanup_docker, &cleanup_name);
        }),
    );
    if timed_out {
        let notice = format!(
            "Container verification timed out after {timeout_secs}s (cleaned up {container_name})"
        );
        if err.is_empty() {
            err = notice;
        } else {
            err = format!("{err}\n{notice}");
        }
    }
    (rc, out, err)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_wdac_blocked_detection_helpers() {
        assert!(is_wdac_blocked_returncode(-1058471934));
        assert!(is_wdac_blocked_returncode(3236495362u32 as i32));
        assert!(!is_wdac_blocked_returncode(0));
        assert!(!is_wdac_blocked_returncode(1));
        assert!(!is_wdac_blocked_returncode(-1));

        let err_4551 = std::io::Error::from_raw_os_error(4551);
        assert!(is_wdac_blocked_os_error(&err_4551));
        let err_other = std::io::Error::from_raw_os_error(2);
        assert!(!is_wdac_blocked_os_error(&err_other));

        assert!(is_wdac_blocked_spawn_or_output(
            -1,
            "spawn error [winerror=4551] WDAC policy block (0xC0E90002 / WinError 4551)"
        ));
        assert!(is_wdac_blocked_spawn_or_output(
            -1058471934,
            "Application Control policy blocked this file"
        ));
        assert!(!is_wdac_blocked_spawn_or_output(1, "type mismatch"));
    }
}
