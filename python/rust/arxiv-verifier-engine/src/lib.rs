#![forbid(unsafe_code)]
//! # `arxiv-verifier-engine`
//!
//! Zero-dependency, `#![forbid(unsafe_code)]` Rust multi-prover formal verification engine
//! covering all 8 verification ecosystems:
//!   1. Lean 4 + Lake (`Mathlib`, `CSLib`, `SciLean`, `PaperLib`)
//!   2. Rocq 9.3 + `MathComp` 2.6 + `Opam`/`Dune` + `rocqchk`
//!   3. Isabelle/HOL (`Isabelle2026`) + `Archive of Formal Proofs (AFP)` + `isabelle build`
//!   4. F* + `Z3` + `Low*` / `HACL*` machine-word refinements
//!   5. Dafny + `Z3` + standard collections + Python/Rust extraction
//!   6. Verus (`verus!` SMT deductive Rust proofs + `vstd` + `Z3`)
//!   7. Kani (`#[kani::proof]` CBMC bit-precise Rust model checking)
//!   8. Charon + Aeneas (Rust MIR -> `.llbc` -> Lean 4 + `Mathlib` + `Lake`)

pub mod discovery;
pub mod json_util;
pub mod kernel;
pub mod obligations;
pub mod orchestrator;
pub mod soundness;
pub mod synthesizer;
pub mod verified_core;

#[cfg(test)]
mod tests {
    use super::kernel::{
        combine_taint, constant_time_eq, meet_dim, meet_scope, propagate_taint,
        run_kernel_conformance_suite, saturating_risk_add, scope_allows, BoundedNonceStore,
        DimMask64, ScopeMask64,
    };
    use super::obligations::{
        extract_proof_obligations, resolve_backends, Backend, ProverStatus,
        ProverVerificationResult,
    };
    use super::soundness::scan_source_str;
    use super::synthesizer::{
        synthesize_dafny_spec, synthesize_fstar_spec, synthesize_isabelle_session,
        synthesize_kani_harness, synthesize_lean4_spec, synthesize_pure_rust_kernel,
        synthesize_rocq_mathcomp_spec, synthesize_verus_spec,
    };

    const SAMPLE_PY: &str = r#"
ARXIV_RULE_ID = "ARXIV-PY-2608.15888"
DETECTOR_STATUS = "spec_derived"
DEFAULT_ALPHA: float = 0.01
DEFAULT_THRESHOLD_TAU: float = 0.30
MAX_NONCE_CACHE: int = 4096
MULTI_TOKEN_TECHNICAL_INDICATORS: Tuple[str, ...] = (
    'apc_scope_escalation',
    'envelope_seal_tamper',
    'composition_pairwise_exfil',
)

class DelegationScope:
    def meet(self, other):
        return self

def verify_seal(a, b):
    import hmac
    return hmac.compare_digest(a, b)
"#;

    #[test]
    fn test_kernel_conformance_suite_passes() {
        let rep = run_kernel_conformance_suite(32);
        assert!(rep.passed, "failures: {:?}", rep.failures);
        assert!(rep.cases_checked >= 120);
    }

    #[test]
    fn test_kernel_semilattice_and_nonce_and_taint() {
        let p = ScopeMask64 {
            resources: DimMask64::Bits(0b1010),
            actions: DimMask64::Wildcard,
            domains: DimMask64::Bits(0b0011),
            prohibitions: 0b0001,
            sequences: 0b0010,
        };
        let c = ScopeMask64 {
            resources: DimMask64::Bits(0b1100),
            actions: DimMask64::Bits(0b0101),
            domains: DimMask64::Wildcard,
            prohibitions: 0b0100,
            sequences: 0b1000,
        };
        let m = meet_scope(p, c);
        assert_eq!(m.resources, DimMask64::Bits(0b1000));
        assert_eq!(m.actions, DimMask64::Bits(0b0101));
        assert_eq!(m.domains, DimMask64::Bits(0b0011));
        assert_eq!(m.prohibitions, 0b0101);
        assert_eq!(m.sequences, 0b1010);
        assert!(scope_allows(m, 3, 0, 0));
        assert!(!scope_allows(m, 1, 0, 0));
        assert_eq!(meet_dim(DimMask64::Wildcard, DimMask64::Bits(7)), DimMask64::Bits(7));

        let mut ns = BoundedNonceStore::new(2);
        assert!(ns.record(10));
        assert!(!ns.record(10));
        assert!(ns.record(20));
        assert!(!ns.record(30));
        assert_eq!(ns.len(), 2);

        assert_eq!(saturating_risk_add(900_000, 500_000), 1_000_000);
        assert!(combine_taint(true, false));
        assert!(propagate_taint(true, false));
        assert!(!propagate_taint(true, true));
        assert!(constant_time_eq(b"abc123", b"abc123"));
        assert!(!constant_time_eq(b"abc123", b"abc124"));
    }

    #[test]
    fn test_backend_profile_resolution() {
        assert_eq!(
            resolve_backends(None, Some("fast")).unwrap(),
            vec![Backend::Lean4, Backend::Dafny]
        );
        assert_eq!(
            resolve_backends(Some("coq,afp,f*,charon,cslib"), None).unwrap(),
            vec![
                Backend::Rocq,
                Backend::Isabelle,
                Backend::FStar,
                Backend::Aeneas,
                Backend::Lean4
            ]
        );
        assert_eq!(resolve_backends(None, Some("all")).unwrap().len(), 8);
    }

    #[test]
    fn test_epistemic_fail_closed_invariant() {
        let mut r1 = ProverVerificationResult {
            backend: Backend::Lean4,
            status: ProverStatus::SkippedUnavailable,
            passed: true,
            kernel_or_solver_verified: false,
            venue: "missing".into(),
            ast_coupling_passed: true,
            ast_coupling_errors: vec![],
            soundness_audit_passed: true,
            escape_hatches_found: vec![],
            axioms_or_assumptions: vec![],
            obligations_checked: vec![],
            libraries_used: vec![],
            counterexamples: vec![],
            duration_ms: 0.0,
            output_excerpt: String::new(),
        };
        r1.enforce_fail_closed();
        assert!(!r1.passed);

        let mut r2 = ProverVerificationResult {
            backend: Backend::Rocq,
            status: ProverStatus::Verified,
            passed: true,
            kernel_or_solver_verified: true,
            venue: "docker".into(),
            ast_coupling_passed: true,
            ast_coupling_errors: vec![],
            soundness_audit_passed: true,
            escape_hatches_found: vec!["ArxivSpec.v:Admitted".into()],
            axioms_or_assumptions: vec![],
            obligations_checked: vec![],
            libraries_used: vec![],
            counterexamples: vec![],
            duration_ms: 0.0,
            output_excerpt: String::new(),
        };
        r2.enforce_fail_closed();
        assert!(!r2.passed);
        assert_eq!(r2.status, ProverStatus::Failed);
        assert!(!r2.soundness_audit_passed);
    }

    #[test]
    fn test_nested_comment_soundness_scanners_all_8_languages() {
        assert!(scan_source_str("lean4", "a.lean", "/- outer /- inner sorry -/ still comment -/\ntheorem t : True := trivial").is_empty());
        assert!(!scan_source_str("lean4", "a.lean", "theorem t : False := by sorry").is_empty());

        assert!(scan_source_str("rocq", "a.v", "(* outer (* Admitted. *) *)\nTheorem t : True. exact I. Qed.").is_empty());
        assert!(!scan_source_str("rocq", "a.v", "Theorem t : False. Admitted.").is_empty());

        assert!(scan_source_str("isabelle", "a.thy", "(* sorry *) text \\<open> sorry oops \\<close>\noptions [quick_and_dirty = false]").is_empty());
        assert!(!scan_source_str("isabelle", "a.thy", "lemma x: False sorry").is_empty());
        assert!(!scan_source_str("isabelle", "ROOT", "options [quick_and_dirty = true]").is_empty());

        assert!(scan_source_str("fstar", "a.fst", "(* (* admit() *) *)\n// magic()\nlet x = 1").is_empty());
        assert!(!scan_source_str("fstar", "a.fst", "let bad () = admit()").is_empty());

        assert!(scan_source_str("dafny", "a.dfy", "/* assume false; */\nconst s := \"{:axiom}\";").is_empty());
        assert!(!scan_source_str("dafny", "a.dfy", "method m() { assume false; }").is_empty());

        assert!(scan_source_str("verus", "a.rs", "/* /* admit() */ */\nlet s = r#\"verifier::external_body\"#;").is_empty());
        assert!(!scan_source_str("verus", "a.rs", "#[verifier::external_body]\nfn f() {}").is_empty());

        assert!(scan_source_str("kani", "a.rs", "/* unsafe { } */\nfn f() {}").is_empty());
        assert!(!scan_source_str("kani", "a.rs", "fn f() { unsafe { } }").is_empty());
    }

    #[test]
    fn test_all_8_synthesized_specs_are_escape_hatch_free_and_coupled() {
        let ob = extract_proof_obligations(SAMPLE_PY, "2608.15888");
        let (ok, errs) = ob.validate_coupling();
        assert!(ok, "errs={errs:?}");
        assert_eq!(ob.alpha_micro_signed, 10_000);
        assert_eq!(ob.tau_micro_signed, 300_000);
        assert_eq!(ob.indicator_count, 3);
        assert_eq!(ob.nonce_capacity, 4096);

        assert!(scan_source_str("lean4", "ArxivSpec.lean", &synthesize_lean4_spec(&ob)).is_empty());
        for (name, body) in synthesize_rocq_mathcomp_spec(&ob) {
            assert!(scan_source_str("rocq", name, &body).is_empty());
        }
        for (name, body) in synthesize_isabelle_session(&ob) {
            assert!(scan_source_str("isabelle", name, &body).is_empty());
        }
        assert!(scan_source_str("fstar", "ArxivSpec.fst", &synthesize_fstar_spec(&ob)).is_empty());
        assert!(scan_source_str("dafny", "ArxivSpec.dfy", &synthesize_dafny_spec(&ob)).is_empty());
        assert!(scan_source_str("verus", "verus.rs", &synthesize_verus_spec(&ob)).is_empty());
        assert!(scan_source_str("kani", "kani.rs", &synthesize_kani_harness(&ob)).is_empty());
        assert!(scan_source_str("aeneas", "lib.rs", &synthesize_pure_rust_kernel(&ob)).is_empty());

        // Negative coupling check without silent clamping
        let broken = SAMPLE_PY.replace("DEFAULT_ALPHA: float = 0.01", "DEFAULT_ALPHA: float = -0.25");
        let bad_ob = extract_proof_obligations(&broken, "2608.15888");
        assert_eq!(bad_ob.alpha_micro_signed, -250_000);
        let (bad_ok, bad_errs) = bad_ob.validate_coupling();
        assert!(!bad_ok);
        assert!(bad_errs.iter().any(|e| e.contains("alpha out of valid range")));
    }

    #[test]
    fn test_utf8_raw_strings_cartouches_and_non_limiting_external_rust_kani() {
        // Multi-byte UTF-8 inside Rust raw strings & Isabelle cartouches must NEVER panic
        let rust_utf8 = "pub const DOC: &str = r#\"arXiv §5 — ≤ 1.0 → safe\"#;\npub fn ok() -> bool { true }\n";
        assert!(scan_source_str("kani", "utf8.rs", rust_utf8).is_empty());
        assert!(scan_source_str("verus", "utf8.rs", rust_utf8).is_empty());
        let isa_utf8 = "text \\<open>arXiv §5 — ≤ 1.0 sorry\\<close>\nlemma ok: True by simp\n";
        assert!(scan_source_str("isabelle", "utf8.thy", isa_utf8).is_empty());

        // Arbitrary external Rust file gets a valid Kani fallback harness (non-limiting)
        let custom_rs = "#![forbid(unsafe_code)]\npub fn add_sat(a: u32, b: u32) -> u32 { a.saturating_add(b) }\n";
        let ob = extract_proof_obligations(custom_rs, "custom");
        assert!(!ob.require_security_shell);
        assert!(ob.validate_coupling().0);
        let kani_src = super::synthesizer::synthesize_kani_harness_for_source(&ob, Some(custom_rs));
        assert!(kani_src.contains("#[kani::proof]"));
        assert!(kani_src.contains("proof_generic_module_smoke"));

        // Local indented test assignment must not override top-level constant
        let py_with_test = "DEFAULT_ALPHA = 0.05\nMAX_NONCE_CACHE = 4096\ndef test_neg():\n    alpha = -1.0\n    MAX_NONCE_CACHE = 0\n";
        let ob_py = extract_proof_obligations(py_with_test, "custom");
        assert_eq!(ob_py.alpha_micro_signed, 50_000);
        assert_eq!(ob_py.nonce_capacity, 4096);
        assert!(ob_py.validate_coupling().0);
    }

    #[test]
    fn test_container_naming_args_and_bounded_timeout_cleanup() {
        use std::path::Path;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;
        use std::time::Duration;

        use super::discovery::{
            build_container_run_args, generate_container_name,
            run_command_capture_with_timeout_and_cleanup, DOCKER_IMAGE_RUST_LEAN,
        };

        let n1 = generate_container_name();
        let n2 = generate_container_name();
        assert!(n1.starts_with(&format!("a2c-rs-verify-{}-", std::process::id())));
        assert!(n2.starts_with(&format!("a2c-rs-verify-{}-", std::process::id())));
        assert_ne!(n1, n2);
        assert!(n1
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.'));

        let args = build_container_run_args(
            &n1,
            DOCKER_IMAGE_RUST_LEAN,
            Path::new("."),
            &["kani", "/work/kani_harness.rs"],
        );
        let name_pos = args.iter().position(|a| a == "--name").expect("--name missing");
        assert_eq!(args[name_pos + 1], n1);
        assert!(args.iter().any(|a| a == "--rm"));
        assert!(args.iter().any(|a| a == "--network=none"));
        assert!(args.iter().any(|a| a == "--cap-drop=ALL"));
        assert!(args.iter().any(|a| a == "--security-opt=no-new-privileges"));

        // Fast subprocess succeeds cleanly with timed_out == false
        let (ok_rc, ok_out, _, ok_to) = if cfg!(windows) {
            run_command_capture_with_timeout_and_cleanup(
                Path::new("cmd"),
                &["/C", "echo", "a2c_ok"],
                None,
                &[],
                Duration::from_secs(5),
                None::<fn()>,
            )
        } else {
            run_command_capture_with_timeout_and_cleanup(
                Path::new("sh"),
                &["-c", "echo a2c_ok"],
                None,
                &[],
                Duration::from_secs(5),
                None::<fn()>,
            )
        };
        assert_eq!(ok_rc, 0);
        assert!(!ok_to);
        assert!(ok_out.contains("a2c_ok"));

        // Slow subprocess hits bounded timeout, gets killed, and invokes cleanup callback
        let cleanup_ran = Arc::new(AtomicBool::new(false));
        let cleanup_flag = Arc::clone(&cleanup_ran);
        let (to_rc, _, _, timed_out) = if cfg!(windows) {
            run_command_capture_with_timeout_and_cleanup(
                Path::new("powershell"),
                &["-NoProfile", "-Command", "Start-Sleep -Seconds 10"],
                None,
                &[],
                Duration::from_millis(250),
                Some(move || {
                    cleanup_flag.store(true, Ordering::SeqCst);
                }),
            )
        } else {
            run_command_capture_with_timeout_and_cleanup(
                Path::new("sleep"),
                &["10"],
                None,
                &[],
                Duration::from_millis(250),
                Some(move || {
                    cleanup_flag.store(true, Ordering::SeqCst);
                }),
            )
        };
        assert!(timed_out);
        assert_eq!(to_rc, -2);
        assert!(cleanup_ran.load(Ordering::SeqCst));
    }

    #[test]
    fn test_kani_division_free_conformal_and_dafny_rs_differential_and_mathlib_specs() {
        use super::orchestrator::{
            canonical_verified_core_differential_outputs,
            compare_dafny_rs_outputs_against_verified_core,
        };
        use super::synthesizer::{
            synthesize_dafny_rust_oracle_spec, synthesize_mathlib_cslib_lean,
            synthesize_scilean_numerical_check,
        };

        let ob = extract_proof_obligations(SAMPLE_PY, "2608.15888");
        let kani = synthesize_kani_harness(&ob);
        assert!(kani.contains("fn proof_conformal_p_value_bounds()"));
        assert!(kani.contains("kani::assume(n_cal <= 255);"));
        assert!(kani.contains("kani::assume(count_ge <= 512);"));
        assert!(kani.contains("let prod: u64 = (p as u64) * denom;"));
        assert!(kani.contains("assert!(prod <= numer);"));
        assert!(kani.contains("assert!(prod + denom > numer);"));
        assert!(kani.contains("assert!(prod + (denom - 1u64) >= 1_000_000u64);"));
        assert!(kani.contains("assert!(conformal_p_value_micro(0, 0) == 1_000_000);"));
        assert!(kani.contains("assert!(conformal_p_value_micro(0, 99) == 10_000);"));
        assert!(kani.contains("assert!(conformal_p_value_micro(u32::MAX, u32::MAX) == 1_000_000);"));
        assert!(!kani.contains("1_000_000u64 / ((n_cal as u64) + 1u64)"));

        assert!(scan_source_str(
            "lean4",
            "MathlibCSLibSpec.lean",
            &synthesize_mathlib_cslib_lean(&ob)
        )
        .is_empty());
        assert!(scan_source_str(
            "lean4",
            "SciLeanRiskCheck.lean",
            &synthesize_scilean_numerical_check(&ob)
        )
        .is_empty());
        assert!(scan_source_str(
            "dafny",
            "ArxivOracleRs.dfy",
            synthesize_dafny_rust_oracle_spec()
        )
        .is_empty());

        let mut expected = canonical_verified_core_differential_outputs();
        assert_eq!(expected.len(), 51);
        assert_eq!(compare_dafny_rs_outputs_against_verified_core(&expected), Ok(51));

        // Flip one vector -> fail closed with concrete counterexample
        expected[7] = !expected[7];
        let err = compare_dafny_rs_outputs_against_verified_core(&expected).unwrap_err();
        assert!(err.contains("vec 7"));
        assert!(err.contains("meet_dim"));
    }

    #[test]
    fn test_non_limiting_host_env_classifiers_vs_fail_closed_errors() {
        use super::orchestrator::{
            is_docker_daemon_unavailable_error, is_rustc_toolchain_or_linker_unavailable,
        };

        // Missing host MSVC/linker/rustup toolchain -> non-limiting skip
        assert!(is_rustc_toolchain_or_linker_unavailable(
            "error: linking with `link.exe` failed: exit code: 1181\nLINK : fatal error LNK1181: cannot open input file 'msvcrt.lib'"
        ));
        assert!(is_rustc_toolchain_or_linker_unavailable(
            "error: linker `cc` not found"
        ));
        assert!(is_rustc_toolchain_or_linker_unavailable(
            "error: rustup could not choose a version of rustc to run, because one wasn't specified explicitly"
        ));
        // Real Rust syntax/type error in generated oracle -> MUST fail closed
        assert!(!is_rustc_toolchain_or_linker_unavailable(
            "error[E0308]: mismatched types\n  --> consensus_driver.rs:12:5"
        ));

        // Docker daemon unreachable -> graceful fallback to native Lean 4
        assert!(is_docker_daemon_unavailable_error(
            "docker: error during connect: open //./pipe/dockerDesktopLinuxEngine: The system cannot find the file specified."
        ));
        assert!(is_docker_daemon_unavailable_error(
            "Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?"
        ));
        // Real Lean/Mathlib proof error -> MUST fail closed
        assert!(!is_docker_daemon_unavailable_error(
            "/work/MathlibCSLibSpec.lean:42:4: error: type mismatch"
        ));
    }
}
