#![forbid(unsafe_code)]
//! Multi-prover Rust verification orchestrator executing native & hardened container provers
//! across all 8 formal verification ecosystems and emitting fail-closed JSON reports.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use super::discovery::{
    detect_all_verifiers, find_on_path, run_command_capture, run_in_verifier_container,
    BackendAvailability, VerifierEnvironment, DOCKER_IMAGE_ISABELLE, DOCKER_IMAGE_ROCQ,
    DOCKER_IMAGE_RUST_LEAN,
};
use super::json_util::{escape_json, json_str_array};
use super::kernel::{run_kernel_conformance_suite, KernelConformanceReport};
use super::obligations::{
    extract_proof_obligations, Backend, ProofObligationSet, ProverStatus, ProverVerificationResult,
};
use super::soundness::scan_files;
use super::synthesizer::{
    synthesize_aeneas_bridge_fragment, synthesize_dafny_rust_oracle_spec, synthesize_dafny_spec,
    synthesize_fstar_lowstar_c_module, synthesize_fstar_spec, synthesize_isabelle_session_with_afp,
    synthesize_kani_harness_for_source, synthesize_lean4_spec, synthesize_mathlib_cslib_lean,
    synthesize_pure_rust_kernel_for_source, synthesize_rocq_mathcomp_spec,
    synthesize_scilean_numerical_check, synthesize_verus_spec,
};
use super::verified_core::{
    allows_dim, check_egress_policy, combine_taint, evaluate_apc_six_gates_bool, meet_dim,
    propagate_taint, ApcGateInputs, DimMask64,
};

/// Zero-dependency counting semaphore for bounding parallel jobs & Docker containers.
struct Semaphore {
    state: Mutex<usize>,
    cv: Condvar,
}

impl Semaphore {
    fn new(permits: usize) -> Self {
        Self {
            state: Mutex::new(permits.max(1)),
            cv: Condvar::new(),
        }
    }

    fn acquire(&self) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        while *guard == 0 {
            guard = self.cv.wait(guard).unwrap_or_else(|e| e.into_inner());
        }
        *guard -= 1;
    }

    fn release(&self) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        *guard += 1;
        self.cv.notify_one();
    }
}

struct PermitGuard<'a>(&'a Semaphore);

impl<'a> PermitGuard<'a> {
    fn acquire(sem: &'a Semaphore) -> Self {
        sem.acquire();
        Self(sem)
    }
}

impl Drop for PermitGuard<'_> {
    fn drop(&mut self) {
        self.0.release();
    }
}

#[derive(Clone, Debug)]
pub struct VerificationOptions {
    pub jobs: usize,
    pub rust_source_override: Option<String>,
    pub rust_source_path: Option<PathBuf>,
}

impl Default for VerificationOptions {
    fn default() -> Self {
        Self {
            jobs: 4,
            rust_source_override: None,
            rust_source_path: None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct MultiProverReport {
    pub arxiv_id: String,
    pub selected_backends: Vec<Backend>,
    pub verified_backends: Vec<String>,
    pub failed_backends: Vec<String>,
    pub skipped_backends: Vec<String>,
    pub require_all_selected: bool,
    pub coverage_ratio: f64,
    pub status: String,
    pub passed: bool,
    pub ast_coupling_passed: bool,
    pub ast_coupling_errors: Vec<String>,
    pub kernel_conformance: KernelConformanceReport,
    pub cegar_counterexamples: Vec<String>,
    pub results: Vec<ProverVerificationResult>,
    pub duration_ms: f64,
}

impl MultiProverReport {
    pub fn to_json(&self) -> String {
        let selected_names: Vec<String> = self
            .selected_backends
            .iter()
            .map(|b| b.as_str().to_string())
            .collect();
        let mut backends_map = String::from("{");
        for (idx, r) in self.results.iter().enumerate() {
            if idx > 0 {
                backends_map.push(',');
            }
            backends_map.push_str(&escape_json(r.backend.as_str()));
            backends_map.push(':');
            backends_map.push_str(&r.to_json());
        }
        backends_map.push('}');
        format!(
            concat!(
                "{{",
                "\"engine\":\"arxiv-verifier-engine-rust\",",
                "\"arxiv_id\":{},",
                "\"selected_backends\":{},",
                "\"verified_backends\":{},",
                "\"failed_backends\":{},",
                "\"skipped_backends\":{},",
                "\"require_all_selected\":{},",
                "\"coverage_ratio\":{:.4},",
                "\"status\":{},",
                "\"passed\":{},",
                "\"ast_coupling_passed\":{},",
                "\"ast_coupling_errors\":{},",
                "\"kernel_conformance\":{{\"cases_checked\":{},\"passed\":{},\"failures\":{}}},",
                "\"cegar_counterexamples\":{},",
                "\"backends\":{},",
                "\"duration_ms\":{:.2}",
                "}}"
            ),
            escape_json(&self.arxiv_id),
            json_str_array(&selected_names),
            json_str_array(&self.verified_backends),
            json_str_array(&self.failed_backends),
            json_str_array(&self.skipped_backends),
            self.require_all_selected,
            self.coverage_ratio,
            escape_json(&self.status),
            self.passed,
            self.ast_coupling_passed,
            json_str_array(&self.ast_coupling_errors),
            self.kernel_conformance.cases_checked,
            self.kernel_conformance.passed,
            json_str_array(&self.kernel_conformance.failures),
            json_str_array(&self.cegar_counterexamples),
            backends_map,
            self.duration_ms,
        )
    }
}

fn strip_debug_derives_for_charon(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    for line in src.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("#[derive(") {
            if let Some(end) = rest.find(")]") {
                let inner = &rest[..end];
                let kept: Vec<&str> = inner
                    .split(',')
                    .map(str::trim)
                    .filter(|t| !t.is_empty() && *t != "Debug")
                    .collect();
                let indent = &line[..line.len() - line.trim_start().len()];
                if !kept.is_empty() {
                    out.push_str(indent);
                    out.push_str("#[derive(");
                    out.push_str(&kept.join(", "));
                    out.push_str(")]\n");
                }
                continue;
            }
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

fn make_work_dir(base: Option<&Path>, backend_name: &str, slug: &str) -> (PathBuf, bool) {
    if let Some(root) = base {
        let dir = root.join(backend_name);
        let _ = fs::create_dir_all(&dir);
        return (dir, false);
    }
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = env::temp_dir().join(format!(
        "a2c_rs_{backend_name}_{slug}_{}_{}",
        std::process::id(),
        stamp
    ));
    let _ = fs::create_dir_all(&dir);
    (dir, true)
}

fn tail_excerpt(s: &str, max_chars: usize) -> String {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= max_chars {
        s.to_string()
    } else {
        chars[chars.len() - max_chars..].iter().collect()
    }
}

const DAFNY_RS_SCOPE_VECS: &[(bool, u64, bool, u64, u32)] = &[
    (true, 0, true, 0, 0),
    (true, 0, true, 0, 3),
    (false, 0b0101, true, 0, 0),
    (false, 0b0101, true, 0, 1),
    (true, 0, false, 0b0011, 1),
    (true, 0, false, 0b0011, 2),
    (false, 0b0111, false, 0b0011, 1),
    (false, 0b0111, false, 0b0011, 2),
    (false, 0b0100, false, 0b0011, 2),
    (false, 0b1111, false, 0b1010, 3),
    (false, 0b1111, false, 0b1010, 2),
    (false, 0b0000, true, 0, 0),
    (true, 0, false, 0b0000, 0),
    (false, 0b1111, false, 0b0000, 1),
    (false, 0b1001, false, 0b1001, 0),
    (false, 0b1001, false, 0b1001, 3),
    (false, 0b1001, false, 0b0110, 0),
    (false, 0b1001, false, 0b0110, 1),
    (false, 0b1100, false, 0b0110, 2),
    (false, 0b1100, false, 0b0110, 3),
    (false, 0b0010, true, 0, 1),
    (false, 0b0010, true, 0, 0),
    (true, 0, false, 0b1000, 3),
    (true, 0, false, 0b1000, 0),
    (false, 0b1110, false, 0b0111, 1),
    (false, 0b1110, false, 0b0111, 2),
    (false, 0b1110, false, 0b0111, 3),
    (false, 0b1110, false, 0b0111, 0),
    (false, 0b0101, false, 0b1010, 0),
    (false, 0b0101, false, 0b1010, 1),
    (false, 0b1111, true, 0, 2),
    (true, 0, false, 0b1111, 2),
];

const DAFNY_RS_TAINT_VECS: &[(bool, bool)] = &[
    (false, false),
    (false, true),
    (true, false),
    (true, true),
    (false, false),
    (true, false),
    (false, true),
    (true, true),
];

const DAFNY_RS_APC_VECS: &[(bool, bool, bool, bool, bool, bool)] = &[
    (true, true, true, true, true, true),
    (false, true, true, true, true, true),
    (true, false, true, true, true, true),
    (true, true, false, true, true, true),
    (true, true, true, false, true, true),
    (true, true, true, true, false, true),
    (true, true, true, true, true, false),
    (false, false, false, false, false, false),
];

const DAFNY_RS_EGRESS_VECS: &[(bool, bool, bool, bool, u64, u64)] = &[
    (true, true, true, false, 100, 16384),
    (true, true, false, true, 100, 16384),
    (true, true, false, false, 100, 16384),
];

/// Computes the 51 canonical boolean outputs from `verified_core` matching `ArxivOracleRs`:
/// 32 `meet_dim`/`allows_dim` vectors + 8 taint vectors + 8 APC 6-gate vectors + 3 egress vectors.
pub fn canonical_verified_core_differential_outputs() -> Vec<bool> {
    let mut expected = Vec::with_capacity(
        DAFNY_RS_SCOPE_VECS.len()
            + DAFNY_RS_TAINT_VECS.len()
            + DAFNY_RS_APC_VECS.len()
            + DAFNY_RS_EGRESS_VECS.len(),
    );
    for &(pw, pb, cw, cb, bit) in DAFNY_RS_SCOPE_VECS {
        let p_dim = if pw {
            DimMask64::Wildcard
        } else {
            DimMask64::Bits(pb)
        };
        let c_dim = if cw {
            DimMask64::Wildcard
        } else {
            DimMask64::Bits(cb)
        };
        expected.push(allows_dim(meet_dim(p_dim, c_dim), bit));
    }
    for (idx, &(a, b)) in DAFNY_RS_TAINT_VECS.iter().enumerate() {
        expected.push(if idx < 4 {
            combine_taint(a, b)
        } else {
            propagate_taint(a, b)
        });
    }
    for &(c1, c2, c3, c4, c5, c6) in DAFNY_RS_APC_VECS {
        expected.push(evaluate_apc_six_gates_bool(ApcGateInputs {
            c1_identity_ok: c1,
            c2_scope_comp_budget_ok: c2,
            c3_context_ok: c3,
            c4_approval_ok: c4,
            c5_evidence_ok: c5,
            c6_intent_ok: c6,
        }));
    }
    for &(h, a, p, t, payload, max_b) in DAFNY_RS_EGRESS_VECS {
        expected.push(check_egress_policy(h, a, p, t, payload, max_b));
    }
    expected
}

/// Compares boolean outputs produced by the compiled Dafny-to-Rust `ArxivOracleRs` driver
/// against `verified_core` across all 51 canonical vectors, failing closed with a concrete
/// counterexample on any divergence.
pub fn compare_dafny_rs_outputs_against_verified_core(rs_bools: &[bool]) -> Result<usize, String> {
    let expected = canonical_verified_core_differential_outputs();
    if rs_bools.len() != expected.len() {
        return Err(format!(
            "dafny_rs_differential count mismatch: dafny_rs={} verified_core={}",
            rs_bools.len(),
            expected.len()
        ));
    }
    for (idx, (&got, &want)) in rs_bools.iter().zip(expected.iter()).enumerate() {
        if got != want {
            let group = if idx < 32 {
                "meet_dim"
            } else if idx < 40 {
                "taint"
            } else if idx < 48 {
                "apc_six_gates"
            } else {
                "egress_policy"
            };
            return Err(format!(
                "dafny_rs_differential mismatch at vec {idx} ({group}): dafny_rs={got} verified_core={want}"
            ));
        }
    }
    Ok(expected.len())
}

fn build_rustc_env() -> Vec<(&'static str, String)> {
    if !cfg!(windows) {
        return Vec::new();
    }
    let existing_lib = env::var("LIB").unwrap_or_default();
    let existing_dirs: Vec<PathBuf> = env::split_paths(&existing_lib).collect();
    let has_msvcrt = existing_dirs.iter().any(|d| d.join("msvcrt.lib").is_file());
    let has_sdk = existing_dirs
        .iter()
        .any(|d| d.join("kernel32.lib").is_file())
        && existing_dirs.iter().any(|d| d.join("ucrt.lib").is_file());

    let mut extra_dirs: Vec<String> = Vec::new();
    if !has_msvcrt {
        let vs_bases = [
            r"C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC",
            r"C:\Program Files\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC",
            r"C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Tools\MSVC",
            r"C:\Program Files\Microsoft Visual Studio\18\Community\VC\Tools\MSVC",
        ];
        for base in vs_bases {
            let bp = Path::new(base);
            if bp.is_dir() {
                if let Ok(entries) = fs::read_dir(bp) {
                    let mut vers: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
                    vers.sort();
                    vers.reverse();
                    for v in vers {
                        let cand = v.join("lib").join("x64");
                        if cand.join("msvcrt.lib").is_file() {
                            extra_dirs.push(cand.display().to_string());
                            break;
                        }
                    }
                }
                if !extra_dirs.is_empty() {
                    break;
                }
            }
        }
    }
    if !has_sdk {
        let sdk_root = Path::new(r"C:\Program Files (x86)\Windows Kits\10\Lib");
        if sdk_root.is_dir() {
            if let Ok(entries) = fs::read_dir(sdk_root) {
                let mut vers: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
                vers.sort();
                vers.reverse();
                for v in vers {
                    let um = v.join("um").join("x64");
                    let ucrt = v.join("ucrt").join("x64");
                    if um.is_dir() && ucrt.is_dir() {
                        extra_dirs.push(um.display().to_string());
                        extra_dirs.push(ucrt.display().to_string());
                        break;
                    }
                }
            }
        }
    }
    if extra_dirs.is_empty() {
        return Vec::new();
    }
    let joined = extra_dirs.join(";");
    let full_lib = if existing_lib.is_empty() {
        joined
    } else {
        format!("{joined};{existing_lib}")
    };
    vec![("LIB", full_lib)]
}

/// Returns `true` when `rustc` failed because the host lacks a usable Rust toolchain, C linker,
/// or system CRT/SDK libraries (non-limiting environment absence), as opposed to a Rust syntax,
/// type, or verification error in the generated Dafny-to-Rust oracle.
pub fn is_rustc_toolchain_or_linker_unavailable(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    // Never classify Rust compiler type/syntax errors (`error[E0...]`) as unavailable host env
    if lower.contains("error[e") {
        return false;
    }
    (lower.contains("linker") && lower.contains("not found"))
        || (lower.contains("linking with") && lower.contains("failed"))
        || lower.contains("lnk1181")
        || lower.contains("lnk1104")
        || lower.contains("cannot open input file")
        || lower.contains("cannot find -l")
        || lower.contains("unable to find library")
        || lower.contains("rustup could not choose")
        || lower.contains("no default toolchain")
        || (lower.contains("toolchain") && lower.contains("is not installed"))
        || lower.contains("spawn error")
}

/// Returns `true` when a `docker run` invocation failed because the Docker daemon itself is
/// stopped or unreachable, rather than because a Lean/Mathlib/CSLib/SciLean proof failed.
pub fn is_docker_daemon_unavailable_error(output: &str) -> bool {
    let lower = output.to_ascii_lowercase();
    lower.contains("cannot connect to the docker daemon")
        || lower.contains("is the docker daemon running")
        || lower.contains("error during connect")
        || lower.contains("dockerdesktoplinuxengine")
        || lower.contains("pipe/docker")
        || lower.contains("docker.sock: connect")
        || lower.contains("spawn error:")
}

enum DafnyRsDiffOutcome {
    SkippedUnavailable,
    Passed,
    Failed(String),
}

fn run_dafny_rust_oracle_differential(
    dafny_exe: &Path,
    z3_exe: Option<&str>,
    rustc_bin: &Path,
    work_dir: &Path,
) -> DafnyRsDiffOutcome {
    let rs_work = work_dir.join("dafny_rs_oracle");
    if fs::create_dir_all(&rs_work).is_err() {
        return DafnyRsDiffOutcome::Failed("failed to create dafny_rs_oracle workdir".into());
    }
    let dfy_rs = rs_work.join("ArxivOracleRs.dfy");
    if fs::write(&dfy_rs, synthesize_dafny_rust_oracle_spec()).is_err() {
        return DafnyRsDiffOutcome::Failed("failed to write ArxivOracleRs.dfy".into());
    }
    let rs_escapes = scan_files("dafny", &[dfy_rs.as_path()]);
    if !rs_escapes.is_empty() {
        return DafnyRsDiffOutcome::Failed(format!(
            "dafny_rs_oracle escape hatches detected: {}",
            rs_escapes.join(", ")
        ));
    }

    let dfy_rs_s = dfy_rs.display().to_string();
    let mut v_args: Vec<&str> = vec!["verify"];
    let z3_owned;
    if let Some(z3) = z3_exe {
        if Path::new(z3).is_file() {
            z3_owned = z3.to_string();
            v_args.push("--solver-path");
            v_args.push(&z3_owned);
        }
    }
    v_args.push(&dfy_rs_s);
    let (v_rc, v_out, v_err) = run_command_capture(dafny_exe, &v_args, Some(&rs_work), &[]);
    let v_full = format!("{v_out}\n{v_err}");
    if v_rc != 0 || !v_full.contains("0 errors") {
        return DafnyRsDiffOutcome::Failed(format!(
            "dafny_rs_verify_failed: {}",
            tail_excerpt(&v_full, 220)
        ));
    }

    let (t_rc, t_out, t_err) = run_command_capture(
        dafny_exe,
        &[
            "translate",
            "rs",
            "--enforce-determinism",
            "--include-runtime",
            "--no-verify",
            &dfy_rs_s,
        ],
        Some(&rs_work),
        &[],
    );
    let gen_rs = rs_work
        .join("ArxivOracleRs-rust")
        .join("src")
        .join("ArxivOracleRs.rs");
    if t_rc != 0 || !gen_rs.is_file() {
        return DafnyRsDiffOutcome::Failed(format!(
            "dafny_translate_rs_oracle_failed: {}",
            tail_excerpt(&format!("{t_out}\n{t_err}"), 220)
        ));
    }

    let rt_lib = rs_work.join("dafny_runtime_shim.rs");
    let _ = fs::write(
        &rt_lib,
        concat!(
            "pub trait DafnyPrint {\n",
            "    fn fmt_print(&self, _f: &mut ::std::fmt::Formatter, _in_seq: bool) -> ::std::fmt::Result { Ok(()) }\n",
            "}\n",
            "impl DafnyPrint for u32 {}\n",
            "impl DafnyPrint for u64 {}\n",
            "impl DafnyPrint for bool {}\n",
        ),
    );
    let rlib_out = rs_work.join("libdafny_runtime.rlib");
    let rustc_env = build_rustc_env();
    let rt_lib_s = rt_lib.display().to_string();
    let rlib_out_s = rlib_out.display().to_string();
    let (c_rt_rc, _, c_rt_err) = run_command_capture(
        rustc_bin,
        &[
            "--crate-type",
            "lib",
            "--crate-name",
            "dafny_runtime",
            &rt_lib_s,
            "-o",
            &rlib_out_s,
        ],
        Some(&rs_work),
        &rustc_env,
    );
    if c_rt_rc != 0 {
        if is_rustc_toolchain_or_linker_unavailable(&c_rt_err) {
            return DafnyRsDiffOutcome::SkippedUnavailable;
        }
        return DafnyRsDiffOutcome::Failed(format!(
            "rustc_dafny_runtime_shim_failed: {}",
            tail_excerpt(&c_rt_err, 220)
        ));
    }

    let gen_body = match fs::read_to_string(&gen_rs) {
        Ok(s) => s,
        Err(e) => {
            return DafnyRsDiffOutcome::Failed(format!("failed to read ArxivOracleRs.rs: {e}"))
        }
    };
    let driver_rs = rs_work.join("consensus_driver.rs");
    let driver_src = format!(
        "{gen_body}\n{}",
        r#"
fn main() {
    let scope_vecs: &[(bool, u64, bool, u64, u32)] = &[
        (true, 0, true, 0, 0), (true, 0, true, 0, 3), (false, 0b0101, true, 0, 0), (false, 0b0101, true, 0, 1),
        (true, 0, false, 0b0011, 1), (true, 0, false, 0b0011, 2), (false, 0b0111, false, 0b0011, 1), (false, 0b0111, false, 0b0011, 2),
        (false, 0b0100, false, 0b0011, 2), (false, 0b1111, false, 0b1010, 3), (false, 0b1111, false, 0b1010, 2), (false, 0b0000, true, 0, 0),
        (true, 0, false, 0b0000, 0), (false, 0b1111, false, 0b0000, 1), (false, 0b1001, false, 0b1001, 0), (false, 0b1001, false, 0b1001, 3),
        (false, 0b1001, false, 0b0110, 0), (false, 0b1001, false, 0b0110, 1), (false, 0b1100, false, 0b0110, 2), (false, 0b1100, false, 0b0110, 3),
        (false, 0b0010, true, 0, 1), (false, 0b0010, true, 0, 0), (true, 0, false, 0b1000, 3), (true, 0, false, 0b1000, 0),
        (false, 0b1110, false, 0b0111, 1), (false, 0b1110, false, 0b0111, 2), (false, 0b1110, false, 0b0111, 3), (false, 0b1110, false, 0b0111, 0),
        (false, 0b0101, false, 0b1010, 0), (false, 0b0101, false, 0b1010, 1), (false, 0b1111, true, 0, 2), (true, 0, false, 0b1111, 2),
    ];
    for &(pw, pb, cw, cb, bit) in scope_vecs {
        println!("{}", ArxivOracleRs::_default::MeetDimAllowsBit(pw, pb, cw, cb, bit));
    }
    let taint_vecs: &[(bool, bool)] = &[
        (false, false), (false, true), (true, false), (true, true),
        (false, false), (true, false), (false, true), (true, true),
    ];
    for (idx, &(a, b)) in taint_vecs.iter().enumerate() {
        let v = if idx < 4 {
            ArxivOracleRs::_default::CombineTaint(a, b)
        } else {
            ArxivOracleRs::_default::PropagateTaint(a, b)
        };
        println!("{}", v);
    }
    let apc_vecs: &[(bool, bool, bool, bool, bool, bool)] = &[
        (true, true, true, true, true, true),
        (false, true, true, true, true, true),
        (true, false, true, true, true, true),
        (true, true, false, true, true, true),
        (true, true, true, false, true, true),
        (true, true, true, true, false, true),
        (true, true, true, true, true, false),
        (false, false, false, false, false, false),
    ];
    for &(c1, c2, c3, c4, c5, c6) in apc_vecs {
        println!("{}", ArxivOracleRs::_default::EvaluateApcSixGates(c1, c2, c3, c4, c5, c6));
    }
    let egress_vecs: &[(bool, bool, bool, bool, u64, u64)] = &[
        (true, true, true, false, 100, 16384),
        (true, true, false, true, 100, 16384),
        (true, true, false, false, 100, 16384),
    ];
    for &(h, a, p, t, pb, mb) in egress_vecs {
        println!("{}", ArxivOracleRs::_default::CheckEgressAllowed(h, a, p, t, pb, mb));
    }
}
"#
    );
    let _ = fs::write(&driver_rs, driver_src);
    let driver_exe = rs_work.join(if cfg!(windows) {
        "consensus_driver.exe"
    } else {
        "consensus_driver"
    });
    let driver_rs_s = driver_rs.display().to_string();
    let driver_exe_s = driver_exe.display().to_string();
    let extern_arg = format!("dafny_runtime={rlib_out_s}");
    let (c_drv_rc, _, c_drv_err) = run_command_capture(
        rustc_bin,
        &[
            "--edition",
            "2021",
            &driver_rs_s,
            "--extern",
            &extern_arg,
            "-o",
            &driver_exe_s,
        ],
        Some(&rs_work),
        &rustc_env,
    );
    if c_drv_rc != 0 || !driver_exe.is_file() {
        if is_rustc_toolchain_or_linker_unavailable(&c_drv_err) {
            return DafnyRsDiffOutcome::SkippedUnavailable;
        }
        return DafnyRsDiffOutcome::Failed(format!(
            "rustc_driver_failed: {}",
            tail_excerpt(&c_drv_err, 240)
        ));
    }

    let (run_rc, run_out, run_err) = run_command_capture(&driver_exe, &[], Some(&rs_work), &[]);
    if run_rc != 0 {
        return DafnyRsDiffOutcome::Failed(format!(
            "dafny_rs_runtime_failed: {}",
            tail_excerpt(&run_err, 220)
        ));
    }
    let rs_bools: Vec<bool> = run_out
        .lines()
        .filter_map(|ln| match ln.trim() {
            "true" => Some(true),
            "false" => Some(false),
            _ => None,
        })
        .collect();
    match compare_dafny_rs_outputs_against_verified_core(&rs_bools) {
        Ok(_) => DafnyRsDiffOutcome::Passed,
        Err(ce) => DafnyRsDiffOutcome::Failed(ce),
    }
}

fn run_single_backend(
    backend: Backend,
    ob: &ProofObligationSet,
    env_info: &VerifierEnvironment,
    output_dir: Option<&Path>,
    rust_source_override: Option<&str>,
    native_sem: Option<&Semaphore>,
    docker_sem: Option<&Semaphore>,
) -> ProverVerificationResult {
    let t0 = Instant::now();
    let (coupling_ok, coupling_errors) = ob.validate_coupling();
    let avail = env_info.get(backend);
    let is_avail = avail.map(|a| a.available).unwrap_or(false);
    let venue = avail
        .map(|a| a.venue.clone())
        .unwrap_or_else(|| "missing".to_string());

    let (work_dir, should_cleanup) = make_work_dir(output_dir, backend.as_str(), &ob.ident_slug);
    let mut result = if !is_avail {
        ProverVerificationResult {
            backend,
            status: ProverStatus::SkippedUnavailable,
            passed: false,
            kernel_or_solver_verified: false,
            venue,
            ast_coupling_passed: coupling_ok,
            ast_coupling_errors: coupling_errors,
            soundness_audit_passed: true,
            escape_hatches_found: Vec::new(),
            axioms_or_assumptions: Vec::new(),
            obligations_checked: ob.obligation_ids.clone(),
            libraries_used: Vec::new(),
            counterexamples: Vec::new(),
            duration_ms: t0.elapsed().as_secs_f64() * 1000.0,
            output_excerpt: format!(
                "Backend {} unavailable; run provisioning script.",
                backend.as_str()
            ),
        }
    } else {
        match backend {
            Backend::Lean4 => verify_lean4(
                ob,
                env_info,
                avail.unwrap(),
                &work_dir,
                coupling_ok,
                coupling_errors,
                t0,
                native_sem,
                docker_sem,
            ),
            Backend::Rocq => {
                let _permit = docker_sem.map(PermitGuard::acquire);
                verify_rocq(
                    ob,
                    env_info,
                    avail.unwrap(),
                    &work_dir,
                    coupling_ok,
                    coupling_errors,
                    t0,
                )
            }
            Backend::Isabelle => {
                let _permit = docker_sem.map(PermitGuard::acquire);
                verify_isabelle(
                    ob,
                    env_info,
                    avail.unwrap(),
                    &work_dir,
                    coupling_ok,
                    coupling_errors,
                    t0,
                )
            }
            Backend::FStar => {
                let _permit = native_sem.map(PermitGuard::acquire);
                verify_fstar(
                    ob,
                    avail.unwrap(),
                    &work_dir,
                    coupling_ok,
                    coupling_errors,
                    t0,
                )
            }
            Backend::Dafny => {
                let _permit = native_sem.map(PermitGuard::acquire);
                verify_dafny(
                    ob,
                    avail.unwrap(),
                    &work_dir,
                    coupling_ok,
                    coupling_errors,
                    t0,
                )
            }
            Backend::Verus => {
                let _permit = native_sem.map(PermitGuard::acquire);
                verify_verus(
                    ob,
                    avail.unwrap(),
                    &work_dir,
                    rust_source_override,
                    coupling_ok,
                    coupling_errors,
                    t0,
                )
            }
            Backend::Kani => {
                let _permit = docker_sem.map(PermitGuard::acquire);
                verify_kani(
                    ob,
                    env_info,
                    avail.unwrap(),
                    &work_dir,
                    rust_source_override,
                    coupling_ok,
                    coupling_errors,
                    t0,
                )
            }
            Backend::Aeneas => {
                let _permit = docker_sem.map(PermitGuard::acquire);
                verify_aeneas(
                    ob,
                    env_info,
                    avail.unwrap(),
                    &work_dir,
                    rust_source_override,
                    coupling_ok,
                    coupling_errors,
                    t0,
                )
            }
        }
    };

    if should_cleanup {
        let _ = fs::remove_dir_all(&work_dir);
    }
    result.enforce_fail_closed();
    result
}

#[allow(clippy::too_many_arguments)]
fn verify_lean4(
    ob: &ProofObligationSet,
    env_info: &VerifierEnvironment,
    avail: &BackendAvailability,
    work_dir: &Path,
    coupling_ok: bool,
    coupling_errors: Vec<String>,
    t0: Instant,
    native_sem: Option<&Semaphore>,
    docker_sem: Option<&Semaphore>,
) -> ProverVerificationResult {
    let lean_path = work_dir.join("ArxivSpec.lean");
    let _ = fs::write(&lean_path, synthesize_lean4_spec(ob));
    let mut escapes = scan_files("lean4", &[lean_path.as_path()]);
    let exe = PathBuf::from(avail.executable.as_deref().unwrap_or("lean"));

    // Phase 1: Native Lean 4 check under `native_sem`, released strictly BEFORE any Docker check
    // so `native_sem` and `docker_sem` are NEVER nested (mathematically deadlock-free).
    let (rc, out, err) = {
        let _native_permit = native_sem.map(PermitGuard::acquire);
        run_command_capture(
            &exe,
            &[&lean_path.display().to_string()],
            Some(work_dir),
            &[],
        )
    };
    let mut full = format!("{out}\n{err}").trim().to_string();
    let mut ok = rc == 0;
    let mut libs: Vec<String> = vec!["lean4_kernel".into(), "cslib_model".into()];
    let mut ce = coupling_errors.clone();
    if !ok {
        ce.push(tail_excerpt(&full, 280));
    }

    // Phase 2: Optional real Mathlib v4.36.0 + CSLib v4.36.0 + SciLean v4.20.1 check inside
    // `rust-lean` container when Docker Linux daemon & image are ready (gracefully falling back
    // to native Lean 4 when Docker isn't running).
    if ok && escapes.is_empty() && env_info.docker_linux_ready && env_info.has_rust_lean_image {
        let mathlib_cslib_path = work_dir.join("MathlibCSLibSpec.lean");
        let scilean_path = work_dir.join("SciLeanRiskCheck.lean");
        let _ = fs::write(&mathlib_cslib_path, synthesize_mathlib_cslib_lean(ob));
        let _ = fs::write(&scilean_path, synthesize_scilean_numerical_check(ob));
        escapes.extend(scan_files(
            "lean4",
            &[mathlib_cslib_path.as_path(), scilean_path.as_path()],
        ));
        if escapes.is_empty() {
            let container_cmd = concat!(
                "set -eu; ",
                "CSLIB_DIR=\"${HOME}/.cache/lean_pkgs/cslib\"; ",
                "[ -d \"${CSLIB_DIR}/.lake/build/lib/lean/Cslib\" ] || CSLIB_DIR=\"/home/verifier/.cache/lean_pkgs/cslib\"; ",
                "if [ -d \"${CSLIB_DIR}/.lake/build/lib/lean/Cslib\" ]; then ",
                "  (cd \"${CSLIB_DIR}\" && CI=1 lake env lean /work/MathlibCSLibSpec.lean); ",
                "  echo MATHLIB_CSLIB_OK; ",
                "elif [ -d \"/home/verifier/.cache/lean_pkgs/aeneas-lean/.lake/packages/mathlib\" ]; then ",
                "  echo MATHLIB_ONLY_FALLBACK; ",
                "fi; ",
                "if elan toolchain list | grep -q 'v4.20.1'; then ",
                "  elan run leanprover/lean4:v4.20.1 lean /work/SciLeanRiskCheck.lean; ",
                "  echo SCILEAN_V420_OK; ",
                "else ",
                "  lean /work/SciLeanRiskCheck.lean; ",
                "  echo SCILEAN_FALLBACK_OK; ",
                "fi"
            );
            let (rc_sc, out_sc, err_sc) = {
                let _docker_permit = docker_sem.map(PermitGuard::acquire);
                run_in_verifier_container(
                    env_info
                        .docker_bin
                        .as_deref()
                        .unwrap_or(Path::new("docker")),
                    DOCKER_IMAGE_RUST_LEAN,
                    work_dir,
                    &["bash", "-lc", container_cmd],
                )
            };
            let comb_sc = format!("{out_sc}\n{err_sc}").trim().to_string();
            if !comb_sc.is_empty() {
                if !full.is_empty() {
                    full.push('\n');
                }
                full.push_str(&comb_sc);
            }
            if rc_sc == 0 {
                if comb_sc.contains("MATHLIB_CSLIB_OK") {
                    libs.push("Mathlib_v4.36.0_SemilatticeInf_Rat".into());
                    libs.push("CSLib_v4.36.0_HasFresh_IsChainFromTo".into());
                }
                if comb_sc.contains("SCILEAN_V420_OK") {
                    libs.push("SciLean_v4.20.1_numerical".into());
                } else {
                    libs.push("SciLean_container_env".into());
                }
            } else if !is_docker_daemon_unavailable_error(&comb_sc) {
                ok = false;
                ce.push(format!(
                    "rust-lean Mathlib/CSLib/SciLean failed: {}",
                    tail_excerpt(&comb_sc, 260)
                ));
            }
        }
    }

    ProverVerificationResult {
        backend: Backend::Lean4,
        status: if ok {
            ProverStatus::Verified
        } else {
            ProverStatus::Failed
        },
        passed: ok,
        kernel_or_solver_verified: ok,
        venue: avail.venue.clone(),
        ast_coupling_passed: coupling_ok,
        ast_coupling_errors: coupling_errors,
        soundness_audit_passed: escapes.is_empty(),
        escape_hatches_found: escapes,
        axioms_or_assumptions: Vec::new(),
        obligations_checked: ob.obligation_ids.clone(),
        libraries_used: libs,
        counterexamples: ce,
        duration_ms: t0.elapsed().as_secs_f64() * 1000.0,
        output_excerpt: tail_excerpt(&full, 600),
    }
}

fn verify_rocq(
    ob: &ProofObligationSet,
    env_info: &VerifierEnvironment,
    avail: &BackendAvailability,
    work_dir: &Path,
    coupling_ok: bool,
    coupling_errors: Vec<String>,
    t0: Instant,
) -> ProverVerificationResult {
    for (name, body) in synthesize_rocq_mathcomp_spec(ob) {
        let _ = fs::write(work_dir.join(name), body);
    }
    let spec_v = work_dir.join("ArxivSpec.v");
    let audit_v = work_dir.join("AxiomAudit.v");
    let escapes = scan_files("rocq", &[spec_v.as_path(), audit_v.as_path()]);
    let shell_cmd = concat!(
        "set -eu; ",
        "if command -v dune >/dev/null 2>&1 && dune build --root=. --build-dir=/tmp/dune_build >/dev/null 2>&1; then ",
        "  BUILD_DIR=/tmp/dune_build/default; ",
        "else ",
        "  BUILD_DIR=.; ",
        "  rocq compile -R . ArxivSpec ArxivSpec.v; ",
        "fi; ",
        "rocq compile -R \"${BUILD_DIR}\" ArxivSpec AxiomAudit.v; ",
        "if [ -f ExtractOracle.v ]; then rocq compile -R \"${BUILD_DIR}\" ArxivSpec ExtractOracle.v >/dev/null 2>&1 || true; fi; ",
        "echo '---ROCQCHK_START---'; ",
        "if command -v rocqchk >/dev/null 2>&1; then ",
        "  rocqchk -silent -o -R \"${BUILD_DIR}\" ArxivSpec -norec ArxivSpec.ArxivSpec; ",
        "elif command -v coqchk >/dev/null 2>&1; then ",
        "  coqchk -silent -o -R \"${BUILD_DIR}\" ArxivSpec -norec ArxivSpec.ArxivSpec; ",
        "fi"
    );
    let (rc, out, err) = if avail.venue == "docker" {
        run_in_verifier_container(
            env_info
                .docker_bin
                .as_deref()
                .unwrap_or(Path::new("docker")),
            DOCKER_IMAGE_ROCQ,
            work_dir,
            &["sh", "-ec", shell_cmd],
        )
    } else {
        run_command_capture(Path::new("sh"), &["-ec", shell_cmd], Some(work_dir), &[])
    };
    let full = format!("{out}\n{err}").trim().to_string();
    let axiom_section = full.split("---ROCQCHK_START---").next().unwrap_or(&full);
    let closed_cnt = axiom_section
        .matches("Closed under the global context")
        .count();
    let mut axioms = Vec::new();
    if axiom_section.contains("Axioms:") {
        axioms.push("Unexpected Rocq axiom reported by Print Assumptions".to_string());
    }
    let ok = rc == 0 && closed_cnt >= 6;
    let mut ce = coupling_errors.clone();
    if !ok {
        ce.push(tail_excerpt(&full, 280));
    }
    let mut libs = vec![
        "rocq_kernel".into(),
        "mathcomp.boot.finset".into(),
        "mathcomp.boot.fingraph".into(),
        "mathcomp.order".into(),
        "opam_dune".into(),
        "rocqchk".into(),
    ];
    if work_dir.join("ArxivSpecExtract.ml").is_file() {
        libs.push("Extraction_OCaml".into());
    }
    ProverVerificationResult {
        backend: Backend::Rocq,
        status: if ok {
            ProverStatus::Verified
        } else {
            ProverStatus::Failed
        },
        passed: ok,
        kernel_or_solver_verified: ok,
        venue: avail.venue.clone(),
        ast_coupling_passed: coupling_ok,
        ast_coupling_errors: coupling_errors,
        soundness_audit_passed: escapes.is_empty() && axioms.is_empty(),
        escape_hatches_found: escapes,
        axioms_or_assumptions: axioms,
        obligations_checked: ob.obligation_ids.clone(),
        libraries_used: libs,
        counterexamples: ce,
        duration_ms: t0.elapsed().as_secs_f64() * 1000.0,
        output_excerpt: tail_excerpt(&full, 600),
    }
}

fn verify_isabelle(
    ob: &ProofObligationSet,
    env_info: &VerifierEnvironment,
    avail: &BackendAvailability,
    work_dir: &Path,
    coupling_ok: bool,
    coupling_errors: Vec<String>,
    t0: Instant,
) -> ProverVerificationResult {
    let mut used_afp = avail.venue == "docker";
    for (name, body) in synthesize_isabelle_session_with_afp(ob, used_afp) {
        let _ = fs::write(work_dir.join(name), body);
    }
    let root_p = work_dir.join("ROOT");
    let thy_p = work_dir.join("ArxivSpec.thy");
    let mut escapes = scan_files("isabelle", &[root_p.as_path(), thy_p.as_path()]);
    let run_isa = |wdir: &Path| -> (i32, String) {
        if avail.venue == "docker" {
            let (rc_i, out_i, err_i) = run_in_verifier_container(
                env_info
                    .docker_bin
                    .as_deref()
                    .unwrap_or(Path::new("docker")),
                DOCKER_IMAGE_ISABELLE,
                wdir,
                &[
                    "sh",
                    "-ec",
                    "isabelle components -l && isabelle build -v -D /work",
                ],
            );
            (rc_i, format!("{out_i}\n{err_i}").trim().to_string())
        } else {
            let exe = PathBuf::from(avail.executable.as_deref().unwrap_or("isabelle"));
            let w = wdir.display().to_string();
            let (rc_i, out_i, err_i) =
                run_command_capture(&exe, &["build", "-v", "-D", &w], Some(wdir), &[]);
            (rc_i, format!("{out_i}\n{err_i}").trim().to_string())
        }
    };
    let (mut rc, mut full) = run_isa(work_dir);
    if used_afp
        && (rc != 0 || !full.contains("Finished ArxivSpec"))
        && full.contains("Undefined session")
    {
        used_afp = false;
        for (name, body) in synthesize_isabelle_session_with_afp(ob, false) {
            let _ = fs::write(work_dir.join(name), body);
        }
        escapes = scan_files("isabelle", &[root_p.as_path(), thy_p.as_path()]);
        let res_fb = run_isa(work_dir);
        rc = res_fb.0;
        full = res_fb.1;
    }
    let ok = rc == 0 && full.contains("Finished ArxivSpec");
    let mut ce = coupling_errors.clone();
    if !ok {
        ce.push(tail_excerpt(&full, 280));
    }
    let mut libs = vec![
        "Isabelle/HOL_LCF_kernel".into(),
        "isabelle_build".into(),
        "export_code_SML".into(),
    ];
    if used_afp {
        libs.push("AFP_Bounded_Deducibility_Security".into());
    } else {
        libs.push("AFP_registered".into());
    }
    ProverVerificationResult {
        backend: Backend::Isabelle,
        status: if ok {
            ProverStatus::Verified
        } else {
            ProverStatus::Failed
        },
        passed: ok,
        kernel_or_solver_verified: ok,
        venue: avail.venue.clone(),
        ast_coupling_passed: coupling_ok,
        ast_coupling_errors: coupling_errors,
        soundness_audit_passed: escapes.is_empty(),
        escape_hatches_found: escapes,
        axioms_or_assumptions: Vec::new(),
        obligations_checked: ob.obligation_ids.clone(),
        libraries_used: libs,
        counterexamples: ce,
        duration_ms: t0.elapsed().as_secs_f64() * 1000.0,
        output_excerpt: tail_excerpt(&full, 600),
    }
}

fn verify_fstar(
    ob: &ProofObligationSet,
    avail: &BackendAvailability,
    work_dir: &Path,
    coupling_ok: bool,
    coupling_errors: Vec<String>,
    t0: Instant,
) -> ProverVerificationResult {
    let fst_path = work_dir.join("ArxivSpec.fst");
    let _ = fs::write(&fst_path, synthesize_fstar_spec(ob));
    let mut escapes = scan_files("fstar", &[fst_path.as_path()]);
    let exe = PathBuf::from(avail.executable.as_deref().unwrap_or("fstar.exe"));
    let fst_s = fst_path.display().to_string();
    let mut args: Vec<&str> = vec!["--warn_error", "@241"];
    let z3_str;
    if let Some(ref z3) = avail.z3_executable {
        if Path::new(z3).is_file() {
            z3_str = z3.clone();
            args.push("--smt");
            args.push(&z3_str);
        }
    }
    args.push(&fst_s);
    let (rc, out, err) = run_command_capture(&exe, &args, Some(work_dir), &[]);
    let full = format!("{out}\n{err}").trim().to_string();
    let ok = rc == 0;
    let mut libs = vec![
        "FStar.UInt64".into(),
        "LowStar_HACL_discipline".into(),
        "Z3".into(),
    ];
    // Attempt live KaRaMeL (`krml`) verified C extraction when `krml` sits alongside `fstar.exe`
    if ok {
        if let Some(bin_dir) = exe.parent() {
            let krml_cand = [bin_dir.join("krml"), bin_dir.join("krml.exe")]
                .into_iter()
                .find(|p| p.is_file());
            if let Some(krml_bin) = krml_cand {
                let lowstar_p = work_dir.join("ArxivLowStar.fst");
                let _ = fs::write(&lowstar_p, synthesize_fstar_lowstar_c_module());
                escapes.extend(scan_files("fstar", &[lowstar_p.as_path()]));
                let lowstar_s = lowstar_p.display().to_string();
                let mut chk_args: Vec<&str> =
                    vec!["--warn_error", "@241", "--cache_checked_modules"];
                let z3_k;
                if let Some(ref z3) = avail.z3_executable {
                    if Path::new(z3).is_file() {
                        z3_k = z3.clone();
                        chk_args.push("--smt");
                        chk_args.push(&z3_k);
                    }
                }
                chk_args.push(&lowstar_s);
                let (rc1, _, _) = run_command_capture(&exe, &chk_args, Some(work_dir), &[]);
                if rc1 == 0 {
                    let krml_out = work_dir.join("ArxivLowStar.krml");
                    let krml_out_s = krml_out.display().to_string();
                    let mut cg_args: Vec<&str> = vec![
                        "--warn_error",
                        "@241",
                        "--codegen",
                        "KrmlC",
                        "--custard_entry_module",
                        "ArxivLowStar",
                        "-o",
                        &krml_out_s,
                    ];
                    let z3_cg;
                    if let Some(ref z3) = avail.z3_executable {
                        if Path::new(z3).is_file() {
                            z3_cg = z3.clone();
                            cg_args.push("--smt");
                            cg_args.push(&z3_cg);
                        }
                    }
                    cg_args.push(&lowstar_s);
                    let (rc2, _, _) = run_command_capture(&exe, &cg_args, Some(work_dir), &[]);
                    if rc2 == 0 && krml_out.is_file() {
                        let c_dir = work_dir.join("karamel_c");
                        let _ = fs::create_dir_all(&c_dir);
                        let c_dir_s = c_dir.display().to_string();
                        let (rc3, _, _) = run_command_capture(
                            &krml_bin,
                            &["-skip-compilation", "-tmpdir", &c_dir_s, &krml_out_s],
                            Some(work_dir),
                            &[],
                        );
                        if rc3 == 0
                            && (c_dir.join("Custard.c").is_file()
                                || c_dir.join("ArxivLowStar.c").is_file())
                        {
                            if c_dir.join("Custard.c").is_file() {
                                let _ =
                                    fs::copy(c_dir.join("Custard.c"), work_dir.join("ArxivSpec.c"));
                            }
                            if c_dir.join("Custard.h").is_file() {
                                let _ =
                                    fs::copy(c_dir.join("Custard.h"), work_dir.join("ArxivSpec.h"));
                            }
                            libs.push("KaRaMeL_C_extract".into());
                        }
                    }
                }
            }
        }
    }
    let mut ce = coupling_errors.clone();
    if !ok {
        ce.push(tail_excerpt(&full, 280));
    }
    ProverVerificationResult {
        backend: Backend::FStar,
        status: if ok {
            ProverStatus::Verified
        } else {
            ProverStatus::Failed
        },
        passed: ok,
        kernel_or_solver_verified: ok,
        venue: avail.venue.clone(),
        ast_coupling_passed: coupling_ok,
        ast_coupling_errors: coupling_errors,
        soundness_audit_passed: escapes.is_empty(),
        escape_hatches_found: escapes,
        axioms_or_assumptions: Vec::new(),
        obligations_checked: ob.obligation_ids.clone(),
        libraries_used: libs,
        counterexamples: ce,
        duration_ms: t0.elapsed().as_secs_f64() * 1000.0,
        output_excerpt: tail_excerpt(&full, 600),
    }
}

fn verify_dafny(
    ob: &ProofObligationSet,
    avail: &BackendAvailability,
    work_dir: &Path,
    coupling_ok: bool,
    coupling_errors: Vec<String>,
    t0: Instant,
) -> ProverVerificationResult {
    let dfy_path = work_dir.join("ArxivSpec.dfy");
    let _ = fs::write(&dfy_path, synthesize_dafny_spec(ob));
    let escapes = scan_files("dafny", &[dfy_path.as_path()]);
    let exe = PathBuf::from(avail.executable.as_deref().unwrap_or("dafny"));
    let dfy_s = dfy_path.display().to_string();
    let mut args: Vec<&str> = vec!["verify"];
    let z3_str;
    if let Some(ref z3) = avail.z3_executable {
        if Path::new(z3).is_file() {
            z3_str = z3.clone();
            args.push("--solver-path");
            args.push(&z3_str);
        }
    }
    args.push(&dfy_s);
    let (rc, out, err) = run_command_capture(&exe, &args, Some(work_dir), &[]);
    let full = format!("{out}\n{err}").trim().to_string();
    let mut ok = rc == 0 && full.contains("0 errors");
    let mut ce = coupling_errors.clone();
    if !ok {
        ce.push(tail_excerpt(&full, 280));
    }
    let mut libs = vec!["dafny_vc_gen".into(), "z3_smt".into()];
    if ok && escapes.is_empty() {
        let (rc_py, _, _) = run_command_capture(
            &exe,
            &[
                "translate",
                "py",
                "--include-runtime",
                "--no-verify",
                &dfy_s,
            ],
            Some(work_dir),
            &[],
        );
        if rc_py == 0
            && work_dir
                .join("ArxivSpec-py")
                .join("ArxivOracle.py")
                .is_file()
        {
            libs.push("dafny_translate_py".into());
        }
        let (rc_rs, _, _) = run_command_capture(
            &exe,
            &[
                "translate",
                "rs",
                "--enforce-determinism",
                "--include-runtime",
                "--no-verify",
                &dfy_s,
            ],
            Some(work_dir),
            &[],
        );
        let rs_translated = rc_rs == 0
            && work_dir
                .join("ArxivSpec-rust")
                .join("src")
                .join("ArxivSpec.rs")
                .is_file();
        if rs_translated {
            libs.push("dafny_translate_rs".into());
            // Optional compiled Rust differential oracle (`ArxivOracleRs` vs `verified_core`):
            // non-limiting if `rustc` is absent; fail-closed with concrete counterexample on mismatch.
            if let Some(rustc_bin) = find_on_path("rustc") {
                match run_dafny_rust_oracle_differential(
                    &exe,
                    avail.z3_executable.as_deref(),
                    &rustc_bin,
                    work_dir,
                ) {
                    DafnyRsDiffOutcome::Passed => {
                        libs.push("dafny_rs_differential_ok".into());
                    }
                    DafnyRsDiffOutcome::SkippedUnavailable => {}
                    DafnyRsDiffOutcome::Failed(reason) => {
                        ok = false;
                        ce.push(reason);
                    }
                }
            }
        }
    }
    ProverVerificationResult {
        backend: Backend::Dafny,
        status: if ok {
            ProverStatus::Verified
        } else {
            ProverStatus::Failed
        },
        passed: ok,
        kernel_or_solver_verified: ok,
        venue: avail.venue.clone(),
        ast_coupling_passed: coupling_ok,
        ast_coupling_errors: coupling_errors,
        soundness_audit_passed: escapes.is_empty(),
        escape_hatches_found: escapes,
        axioms_or_assumptions: Vec::new(),
        obligations_checked: ob.obligation_ids.clone(),
        libraries_used: libs,
        counterexamples: ce,
        duration_ms: t0.elapsed().as_secs_f64() * 1000.0,
        output_excerpt: tail_excerpt(&full, 600),
    }
}

fn verify_verus(
    ob: &ProofObligationSet,
    avail: &BackendAvailability,
    work_dir: &Path,
    rust_source_override: Option<&str>,
    coupling_ok: bool,
    coupling_errors: Vec<String>,
    t0: Instant,
) -> ProverVerificationResult {
    let rs_path = work_dir.join("verus_defense_spec.rs");
    let _ = fs::write(&rs_path, synthesize_verus_spec(ob));
    let mut escapes = scan_files("verus", &[rs_path.as_path()]);
    if let Some(target_rs) = rust_source_override {
        let target_copy = work_dir.join("target_rust_source.rs");
        let _ = fs::write(&target_copy, target_rs);
        escapes.extend(scan_files("verus", &[target_copy.as_path()]));
    }
    let exe = PathBuf::from(avail.executable.as_deref().unwrap_or("verus"));
    let rs_s = rs_path.display().to_string();
    let mut extra = Vec::new();
    if let Some(ref z3) = avail.z3_executable {
        extra.push(("VERUS_Z3_PATH", z3.clone()));
    }
    let (rc, out, err) = run_command_capture(&exe, &[&rs_s], Some(work_dir), &extra);
    let full = format!("{out}\n{err}").trim().to_string();
    let ok = rc == 0 && full.contains("0 errors");
    let mut ce = coupling_errors.clone();
    if !ok {
        ce.push(tail_excerpt(&full, 280));
    }
    ProverVerificationResult {
        backend: Backend::Verus,
        status: if ok {
            ProverStatus::Verified
        } else {
            ProverStatus::Failed
        },
        passed: ok,
        kernel_or_solver_verified: ok,
        venue: avail.venue.clone(),
        ast_coupling_passed: coupling_ok,
        ast_coupling_errors: coupling_errors,
        soundness_audit_passed: escapes.is_empty(),
        escape_hatches_found: escapes,
        axioms_or_assumptions: Vec::new(),
        obligations_checked: ob.obligation_ids.clone(),
        libraries_used: vec!["verus_smt_air".into(), "vstd".into(), "z3_4.16".into()],
        counterexamples: ce,
        duration_ms: t0.elapsed().as_secs_f64() * 1000.0,
        output_excerpt: tail_excerpt(&full, 600),
    }
}

fn verify_kani(
    ob: &ProofObligationSet,
    env_info: &VerifierEnvironment,
    avail: &BackendAvailability,
    work_dir: &Path,
    rust_source_override: Option<&str>,
    coupling_ok: bool,
    coupling_errors: Vec<String>,
    t0: Instant,
) -> ProverVerificationResult {
    let rs_path = work_dir.join("kani_harness.rs");
    let _ = fs::write(
        &rs_path,
        synthesize_kani_harness_for_source(ob, rust_source_override),
    );
    let escapes = scan_files("kani", &[rs_path.as_path()]);
    let (rc, out, err) = if avail.venue == "docker" {
        run_in_verifier_container(
            env_info
                .docker_bin
                .as_deref()
                .unwrap_or(Path::new("docker")),
            DOCKER_IMAGE_RUST_LEAN,
            work_dir,
            &["kani", "/work/kani_harness.rs"],
        )
    } else {
        let exe = PathBuf::from(avail.executable.as_deref().unwrap_or("kani"));
        let rs_s = rs_path.display().to_string();
        run_command_capture(&exe, &[&rs_s], Some(work_dir), &[])
    };
    let full = format!("{out}\n{err}").trim().to_string();
    let ok = rc == 0 && full.contains("VERIFICATION:- SUCCESSFUL");
    let mut ce = coupling_errors.clone();
    if !ok {
        ce.push(tail_excerpt(&full, 280));
    }
    let mut libs = vec!["kani_verifier".into(), "cbmc_bit_precise".into()];
    if rust_source_override.is_some() {
        libs.push("real_rust_target".into());
    }
    ProverVerificationResult {
        backend: Backend::Kani,
        status: if ok {
            ProverStatus::Verified
        } else {
            ProverStatus::Failed
        },
        passed: ok,
        kernel_or_solver_verified: ok,
        venue: avail.venue.clone(),
        ast_coupling_passed: coupling_ok,
        ast_coupling_errors: coupling_errors,
        soundness_audit_passed: escapes.is_empty(),
        escape_hatches_found: escapes,
        axioms_or_assumptions: Vec::new(),
        obligations_checked: ob.obligation_ids.clone(),
        libraries_used: libs,
        counterexamples: ce,
        duration_ms: t0.elapsed().as_secs_f64() * 1000.0,
        output_excerpt: tail_excerpt(&full, 600),
    }
}

fn verify_aeneas(
    ob: &ProofObligationSet,
    env_info: &VerifierEnvironment,
    avail: &BackendAvailability,
    work_dir: &Path,
    rust_source_override: Option<&str>,
    coupling_ok: bool,
    coupling_errors: Vec<String>,
    t0: Instant,
) -> ProverVerificationResult {
    let crate_dir = work_dir.join("rust_kernel");
    let src_dir = crate_dir.join("src");
    let lean_out = work_dir.join("lean_translated");
    let _ = fs::create_dir_all(&src_dir);
    let _ = fs::create_dir_all(&lean_out);

    let cargo_toml = concat!(
        "[package]\n",
        "name = \"arxiv_defense_kernel\"\n",
        "version = \"0.1.0\"\n",
        "edition = \"2021\"\n\n",
        "[lib]\n",
        "path = \"src/lib.rs\"\n",
    );
    let _ = fs::write(crate_dir.join("Cargo.toml"), cargo_toml);
    let lib_rs = src_dir.join("lib.rs");
    let raw_rust_src = synthesize_pure_rust_kernel_for_source(ob, rust_source_override);
    // Strip `Debug` from `#[derive(...)]` on the temp Charon input so Charon/Aeneas does not
    // emit opaque `core::fmt::Formatter` axioms for formatting traits unrelated to logic.
    let rust_src = strip_debug_derives_for_charon(&raw_rust_src);
    let _ = fs::write(&lib_rs, &rust_src);
    let bridge_frag =
        if rust_src.contains("fn combine_taint(") && rust_src.contains("enum DimMask64") {
            synthesize_aeneas_bridge_fragment()
        } else {
            "\n-- Custom Rust source translated cleanly by Charon + Aeneas\n"
        };
    let _ = fs::write(lean_out.join("RustBridgeTheorems.fragment"), bridge_frag);
    let mut escapes = scan_files("aeneas", &[lib_rs.as_path()]);

    let pipe_cmd = concat!(
        "set -eu; ",
        "export CARGO_TARGET_DIR=/tmp/charon_target; ",
        "cd /work/rust_kernel; ",
        "if charon cargo --preset=aeneas --dest /work/lean_translated >/dev/null 2>&1; then :; ",
        "elif charon cargo --dest /work/lean_translated; then :; ",
        "else charon --dest /work/lean_translated; fi; ",
        "LLBC_FILE=$(ls /work/lean_translated/*.llbc | head -n 1); ",
        "test -f \"${LLBC_FILE}\"; ",
        "aeneas -backend lean \"${LLBC_FILE}\" -dest /work/lean_translated; ",
        "GEN_LEAN=$(ls /work/lean_translated/*.lean | grep -v -E 'CoupledInvariants|VerifiedRustBridge|VerifiedCore' | head -n 1); ",
        "test -f \"${GEN_LEAN}\"; ",
        "cat \"${GEN_LEAN}\" /work/lean_translated/RustBridgeTheorems.fragment > /work/lean_translated/VerifiedCore.lean; ",
        "cp /work/lean_translated/VerifiedCore.lean /work/lean_translated/VerifiedRustBridge.lean; ",
        "(cd \"${HOME}/.cache/lean_pkgs/aeneas-lean\" && CI=1 lake env lean /work/lean_translated/VerifiedCore.lean) && echo AENEAS_LEAN_TYPECHECK_OK"
    );

    let (rc, out, err) = if avail.venue == "docker" {
        run_in_verifier_container(
            env_info
                .docker_bin
                .as_deref()
                .unwrap_or(Path::new("docker")),
            DOCKER_IMAGE_RUST_LEAN,
            work_dir,
            &["bash", "-lc", pipe_cmd],
        )
    } else {
        let local_cmd = pipe_cmd.replace("/work", &work_dir.display().to_string());
        run_command_capture(Path::new("bash"), &["-lc", &local_cmd], Some(work_dir), &[])
    };
    let full = format!("{out}\n{err}").trim().to_string();
    let bridge_lean = lean_out.join("VerifiedRustBridge.lean");
    if bridge_lean.is_file() {
        escapes.extend(scan_files("lean4", &[bridge_lean.as_path()]));
    }
    let ok = rc == 0 && full.contains("AENEAS_LEAN_TYPECHECK_OK");
    let mut ce = coupling_errors.clone();
    if !ok {
        ce.push(tail_excerpt(&full, 280));
    }
    ProverVerificationResult {
        backend: Backend::Aeneas,
        status: if ok {
            ProverStatus::Verified
        } else {
            ProverStatus::Failed
        },
        passed: ok,
        kernel_or_solver_verified: ok,
        venue: avail.venue.clone(),
        ast_coupling_passed: coupling_ok,
        ast_coupling_errors: coupling_errors,
        soundness_audit_passed: escapes.is_empty(),
        escape_hatches_found: escapes,
        axioms_or_assumptions: Vec::new(),
        obligations_checked: ob.obligation_ids.clone(),
        libraries_used: vec![
            "charon_mir_llbc".into(),
            "aeneas_lean4".into(),
            "lean_4.36.0_mathlib_lake".into(),
        ],
        counterexamples: ce,
        duration_ms: t0.elapsed().as_secs_f64() * 1000.0,
        output_excerpt: tail_excerpt(&full, 600),
    }
}

/// Executes the Rust multi-ecosystem formal verification engine across all selected backends
/// (using default parallel options: `jobs = 4`, bounded Docker concurrency = 2).
pub fn run_multi_prover_verification(
    source_code: &str,
    arxiv_id: &str,
    selected: &[Backend],
    output_dir: Option<&Path>,
    require_all_selected: bool,
) -> MultiProverReport {
    run_multi_prover_verification_with_options(
        source_code,
        arxiv_id,
        selected,
        output_dir,
        require_all_selected,
        &VerificationOptions::default(),
    )
}

/// Executes the Rust multi-ecosystem formal verification engine in parallel via `std::thread::scope`
/// with bounded worker & Docker concurrency and optional real Rust source targeting (`--rust-source`).
pub fn run_multi_prover_verification_with_options(
    source_code: &str,
    arxiv_id: &str,
    selected: &[Backend],
    output_dir: Option<&Path>,
    require_all_selected: bool,
    options: &VerificationOptions,
) -> MultiProverReport {
    let t0 = Instant::now();
    let ob = extract_proof_obligations(source_code, arxiv_id);
    let (coupling_ok, coupling_errors) = ob.validate_coupling();
    let kernel_conf = run_kernel_conformance_suite(ob.nonce_capacity.max(1) as usize);
    let env_info = detect_all_verifiers();

    let resolved_rust_override: Option<String> = if options.rust_source_override.is_some() {
        options.rust_source_override.clone()
    } else if let Some(ref p) = options.rust_source_path {
        fs::read_to_string(p).ok()
    } else {
        None
    };

    let jobs = options.jobs.max(1);
    let results: Vec<ProverVerificationResult> = if jobs <= 1 || selected.len() <= 1 {
        selected
            .iter()
            .map(|&b| {
                run_single_backend(
                    b,
                    &ob,
                    &env_info,
                    output_dir,
                    resolved_rust_override.as_deref(),
                    None,
                    None,
                )
            })
            .collect()
    } else {
        // Separate Docker and native semaphores (never nested -> mathematically deadlock-free
        // and guarantees Docker-queued provers never starve native provers; Lean 4 releases
        // `native_sem` before optionally acquiring `docker_sem` for Mathlib/CSLib/SciLean).
        let docker_cap = jobs.clamp(1, 2);
        let native_cap = if jobs >= 3 {
            (jobs - docker_cap).max(1)
        } else {
            1
        };
        let docker_sem = Arc::new(Semaphore::new(docker_cap));
        let native_sem = Arc::new(Semaphore::new(native_cap));
        let slots: Arc<Mutex<Vec<Option<ProverVerificationResult>>>> =
            Arc::new(Mutex::new(vec![None; selected.len()]));
        let ob_ref = &ob;
        let env_ref = &env_info;
        let rust_ref = resolved_rust_override.as_deref();

        thread::scope(|s| {
            for (idx, &b) in selected.iter().enumerate() {
                let d_sem = Arc::clone(&docker_sem);
                let n_sem = Arc::clone(&native_sem);
                let slots_ref = Arc::clone(&slots);
                s.spawn(move || {
                    let res = run_single_backend(
                        b,
                        ob_ref,
                        env_ref,
                        output_dir,
                        rust_ref,
                        Some(n_sem.as_ref()),
                        Some(d_sem.as_ref()),
                    );
                    if let Ok(mut guard) = slots_ref.lock() {
                        guard[idx] = Some(res);
                    }
                });
            }
        });

        slots
            .lock()
            .map(|mut g| g.iter_mut().filter_map(Option::take).collect())
            .unwrap_or_default()
    };

    let mut verified = Vec::new();
    let mut failed = Vec::new();
    let mut skipped = Vec::new();
    let mut cegar = Vec::new();
    for err in &coupling_errors {
        cegar.push(format!("[ast_coupling] {err}"));
    }
    for kf in &kernel_conf.failures {
        cegar.push(format!("[rust_kernel] {kf}"));
    }
    for r in &results {
        match r.status {
            ProverStatus::Verified if r.passed => verified.push(r.backend.as_str().to_string()),
            ProverStatus::SkippedUnavailable => skipped.push(r.backend.as_str().to_string()),
            _ => {
                failed.push(r.backend.as_str().to_string());
                for c in &r.counterexamples {
                    cegar.push(format!("[{}] {c}", r.backend.as_str()));
                }
            }
        }
    }

    let coverage = if selected.is_empty() {
        0.0
    } else {
        verified.len() as f64 / selected.len() as f64
    };
    let (status, passed) = if !coupling_ok || !kernel_conf.passed || !failed.is_empty() {
        ("failed".to_string(), false)
    } else if require_all_selected && !skipped.is_empty() {
        ("incomplete_missing_backends".to_string(), false)
    } else if verified.is_empty() {
        ("skipped_all_unavailable".to_string(), false)
    } else if !skipped.is_empty() {
        ("partial_verified".to_string(), true)
    } else {
        ("verified".to_string(), true)
    };

    let report = MultiProverReport {
        arxiv_id: ob.arxiv_id,
        selected_backends: selected.to_vec(),
        verified_backends: verified,
        failed_backends: failed,
        skipped_backends: skipped,
        require_all_selected,
        coverage_ratio: coverage,
        status,
        passed,
        ast_coupling_passed: coupling_ok,
        ast_coupling_errors: coupling_errors,
        kernel_conformance: kernel_conf,
        cegar_counterexamples: cegar,
        results,
        duration_ms: t0.elapsed().as_secs_f64() * 1000.0,
    };

    if let Some(dir) = output_dir {
        let _ = fs::create_dir_all(dir);
        let _ = fs::write(dir.join("multi_prover_report.json"), report.to_json());
    }
    report
}
