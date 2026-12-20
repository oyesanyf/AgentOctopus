#![forbid(unsafe_code)]
//! Multi-prover Rust verification orchestrator executing native & hardened container provers
//! across all 8 formal verification ecosystems and emitting fail-closed JSON reports.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use super::discovery::{
    detect_all_verifiers, run_command_capture, run_in_verifier_container, VerifierEnvironment,
    DOCKER_IMAGE_ISABELLE, DOCKER_IMAGE_ROCQ, DOCKER_IMAGE_RUST_LEAN,
};
use super::json_util::{escape_json, json_str_array};
use super::kernel::{run_kernel_conformance_suite, KernelConformanceReport};
use super::obligations::{
    extract_proof_obligations, Backend, ProofObligationSet, ProverStatus, ProverVerificationResult,
};
use super::soundness::scan_files;
use super::synthesizer::{
    synthesize_aeneas_bridge_fragment, synthesize_dafny_spec, synthesize_fstar_spec,
    synthesize_isabelle_session, synthesize_kani_harness, synthesize_lean4_spec,
    synthesize_pure_rust_kernel, synthesize_rocq_mathcomp_spec, synthesize_verus_spec,
};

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

fn run_single_backend(
    backend: Backend,
    ob: &ProofObligationSet,
    env_info: &VerifierEnvironment,
    output_dir: Option<&Path>,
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
                avail.unwrap(),
                &work_dir,
                coupling_ok,
                coupling_errors,
                t0,
            ),
            Backend::Rocq => verify_rocq(
                ob,
                env_info,
                avail.unwrap(),
                &work_dir,
                coupling_ok,
                coupling_errors,
                t0,
            ),
            Backend::Isabelle => verify_isabelle(
                ob,
                env_info,
                avail.unwrap(),
                &work_dir,
                coupling_ok,
                coupling_errors,
                t0,
            ),
            Backend::FStar => verify_fstar(
                ob,
                avail.unwrap(),
                &work_dir,
                coupling_ok,
                coupling_errors,
                t0,
            ),
            Backend::Dafny => verify_dafny(
                ob,
                avail.unwrap(),
                &work_dir,
                coupling_ok,
                coupling_errors,
                t0,
            ),
            Backend::Verus => verify_verus(
                ob,
                avail.unwrap(),
                &work_dir,
                coupling_ok,
                coupling_errors,
                t0,
            ),
            Backend::Kani => verify_kani(
                ob,
                env_info,
                avail.unwrap(),
                &work_dir,
                coupling_ok,
                coupling_errors,
                t0,
            ),
            Backend::Aeneas => verify_aeneas(
                ob,
                env_info,
                avail.unwrap(),
                &work_dir,
                coupling_ok,
                coupling_errors,
                t0,
            ),
        }
    };

    if should_cleanup {
        let _ = fs::remove_dir_all(&work_dir);
    }
    result.enforce_fail_closed();
    result
}

fn verify_lean4(
    ob: &ProofObligationSet,
    avail: &super::discovery::BackendAvailability,
    work_dir: &Path,
    coupling_ok: bool,
    coupling_errors: Vec<String>,
    t0: Instant,
) -> ProverVerificationResult {
    let lean_path = work_dir.join("ArxivSpec.lean");
    let _ = fs::write(&lean_path, synthesize_lean4_spec(ob));
    let escapes = scan_files("lean4", &[lean_path.as_path()]);
    let exe = PathBuf::from(avail.executable.as_deref().unwrap_or("lean"));
    let (rc, out, err) = run_command_capture(
        &exe,
        &[&lean_path.display().to_string()],
        Some(work_dir),
        &[],
    );
    let full = format!("{out}\n{err}").trim().to_string();
    let ok = rc == 0;
    let mut ce = coupling_errors.clone();
    if !ok {
        ce.push(tail_excerpt(&full, 280));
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
        libraries_used: vec!["lean4_kernel".into(), "cslib_model".into()],
        counterexamples: ce,
        duration_ms: t0.elapsed().as_secs_f64() * 1000.0,
        output_excerpt: tail_excerpt(&full, 600),
    }
}

fn verify_rocq(
    ob: &ProofObligationSet,
    env_info: &VerifierEnvironment,
    avail: &super::discovery::BackendAvailability,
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
        libraries_used: vec![
            "rocq_kernel".into(),
            "mathcomp.boot".into(),
            "opam_dune".into(),
            "rocqchk".into(),
        ],
        counterexamples: ce,
        duration_ms: t0.elapsed().as_secs_f64() * 1000.0,
        output_excerpt: tail_excerpt(&full, 600),
    }
}

fn verify_isabelle(
    ob: &ProofObligationSet,
    env_info: &VerifierEnvironment,
    avail: &super::discovery::BackendAvailability,
    work_dir: &Path,
    coupling_ok: bool,
    coupling_errors: Vec<String>,
    t0: Instant,
) -> ProverVerificationResult {
    for (name, body) in synthesize_isabelle_session(ob) {
        let _ = fs::write(work_dir.join(name), body);
    }
    let root_p = work_dir.join("ROOT");
    let thy_p = work_dir.join("ArxivSpec.thy");
    let escapes = scan_files("isabelle", &[root_p.as_path(), thy_p.as_path()]);
    let (rc, out, err) = if avail.venue == "docker" {
        run_in_verifier_container(
            env_info
                .docker_bin
                .as_deref()
                .unwrap_or(Path::new("docker")),
            DOCKER_IMAGE_ISABELLE,
            work_dir,
            &[
                "sh",
                "-ec",
                "isabelle components -l && isabelle build -v -D /work",
            ],
        )
    } else {
        let exe = PathBuf::from(avail.executable.as_deref().unwrap_or("isabelle"));
        let w = work_dir.display().to_string();
        run_command_capture(&exe, &["build", "-v", "-D", &w], Some(work_dir), &[])
    };
    let full = format!("{out}\n{err}").trim().to_string();
    let ok = rc == 0 && full.contains("Finished ArxivSpec");
    let mut ce = coupling_errors.clone();
    if !ok {
        ce.push(tail_excerpt(&full, 280));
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
        libraries_used: vec![
            "Isabelle/HOL_LCF_kernel".into(),
            "AFP_registered".into(),
            "isabelle_build".into(),
        ],
        counterexamples: ce,
        duration_ms: t0.elapsed().as_secs_f64() * 1000.0,
        output_excerpt: tail_excerpt(&full, 600),
    }
}

fn verify_fstar(
    ob: &ProofObligationSet,
    avail: &super::discovery::BackendAvailability,
    work_dir: &Path,
    coupling_ok: bool,
    coupling_errors: Vec<String>,
    t0: Instant,
) -> ProverVerificationResult {
    let fst_path = work_dir.join("ArxivSpec.fst");
    let _ = fs::write(&fst_path, synthesize_fstar_spec(ob));
    let escapes = scan_files("fstar", &[fst_path.as_path()]);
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
        libraries_used: vec![
            "FStar.UInt64".into(),
            "LowStar_HACL_discipline".into(),
            "Z3".into(),
        ],
        counterexamples: ce,
        duration_ms: t0.elapsed().as_secs_f64() * 1000.0,
        output_excerpt: tail_excerpt(&full, 600),
    }
}

fn verify_dafny(
    ob: &ProofObligationSet,
    avail: &super::discovery::BackendAvailability,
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
    let ok = rc == 0 && full.contains("0 errors");
    let mut ce = coupling_errors.clone();
    if !ok {
        ce.push(tail_excerpt(&full, 280));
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
        libraries_used: vec!["dafny_vc_gen".into(), "z3_smt".into()],
        counterexamples: ce,
        duration_ms: t0.elapsed().as_secs_f64() * 1000.0,
        output_excerpt: tail_excerpt(&full, 600),
    }
}

fn verify_verus(
    ob: &ProofObligationSet,
    avail: &super::discovery::BackendAvailability,
    work_dir: &Path,
    coupling_ok: bool,
    coupling_errors: Vec<String>,
    t0: Instant,
) -> ProverVerificationResult {
    let rs_path = work_dir.join("verus_defense_spec.rs");
    let _ = fs::write(&rs_path, synthesize_verus_spec(ob));
    let escapes = scan_files("verus", &[rs_path.as_path()]);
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
    avail: &super::discovery::BackendAvailability,
    work_dir: &Path,
    coupling_ok: bool,
    coupling_errors: Vec<String>,
    t0: Instant,
) -> ProverVerificationResult {
    let rs_path = work_dir.join("kani_harness.rs");
    let _ = fs::write(&rs_path, synthesize_kani_harness(ob));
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
        libraries_used: vec!["kani_verifier".into(), "cbmc_bit_precise".into()],
        counterexamples: ce,
        duration_ms: t0.elapsed().as_secs_f64() * 1000.0,
        output_excerpt: tail_excerpt(&full, 600),
    }
}

fn verify_aeneas(
    ob: &ProofObligationSet,
    env_info: &VerifierEnvironment,
    avail: &super::discovery::BackendAvailability,
    work_dir: &Path,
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
    let _ = fs::write(&lib_rs, synthesize_pure_rust_kernel(ob));
    let _ = fs::write(
        lean_out.join("RustBridgeTheorems.fragment"),
        synthesize_aeneas_bridge_fragment(),
    );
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
        "GEN_LEAN=$(ls /work/lean_translated/*.lean | grep -v VerifiedRustBridge | head -n 1); ",
        "test -f \"${GEN_LEAN}\"; ",
        "cat \"${GEN_LEAN}\" /work/lean_translated/RustBridgeTheorems.fragment > /work/lean_translated/VerifiedRustBridge.lean; ",
        "(cd \"${HOME}/.cache/lean_pkgs/aeneas-lean\" && CI=1 lake env lean /work/lean_translated/VerifiedRustBridge.lean) && echo AENEAS_LEAN_TYPECHECK_OK"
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

/// Executes the Rust multi-ecosystem formal verification engine across all selected backends.
pub fn run_multi_prover_verification(
    source_code: &str,
    arxiv_id: &str,
    selected: &[Backend],
    output_dir: Option<&Path>,
    require_all_selected: bool,
) -> MultiProverReport {
    let t0 = Instant::now();
    let ob = extract_proof_obligations(source_code, arxiv_id);
    let (coupling_ok, coupling_errors) = ob.validate_coupling();
    let kernel_conf = run_kernel_conformance_suite(ob.nonce_capacity.max(1) as usize);
    let env_info = detect_all_verifiers();

    let mut results = Vec::with_capacity(selected.len());
    for &b in selected {
        results.push(run_single_backend(b, &ob, &env_info, output_dir));
    }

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
