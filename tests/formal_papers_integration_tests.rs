//! Integration tests verifying full migration of `google-deepmind/formal-papers`
//! (`vendor/formal-papers/`) and `arxiv-to-code` (`python/`) into `AgentOctopus`,
//! while ensuring `formal/AgentOctopusFormal/` remains strictly isolated.

use std::fs;
use std::path::Path;

#[test]
fn formal_papers_submodule_and_toolchain_parity() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));

    let formal_toolchain = fs::read_to_string(manifest_dir.join("formal/lean-toolchain"))
        .expect("formal/lean-toolchain must exist")
        .trim()
        .to_string();

    let fp_root = manifest_dir.join("vendor/formal-papers");
    assert!(
        fp_root.is_dir(),
        "vendor/formal-papers submodule directory must exist"
    );
    assert!(
        fp_root.join("PaperLib").is_dir(),
        "vendor/formal-papers/PaperLib must exist (full repository, no shortcuts)"
    );
    assert!(
        fp_root.join("annotations").is_dir(),
        "vendor/formal-papers/annotations must exist"
    );
    assert!(
        fp_root.join("scripts/doctor.py").is_file(),
        "vendor/formal-papers/scripts/doctor.py must exist"
    );
    assert!(
        fp_root.join("lakefile.toml").is_file(),
        "vendor/formal-papers/lakefile.toml must exist"
    );
    assert!(
        fp_root.join("formalization.yaml").is_file(),
        "vendor/formal-papers/formalization.yaml must exist"
    );

    let fp_toolchain = fs::read_to_string(fp_root.join("lean-toolchain"))
        .expect("vendor/formal-papers/lean-toolchain must exist")
        .trim()
        .to_string();
    assert_eq!(
        formal_toolchain, fp_toolchain,
        "AgentOctopus/formal and vendor/formal-papers must share identical Lean toolchain"
    );
}

#[test]
fn migrated_python_arxiv_to_code_and_formal_isolation() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));

    // 1. Migrated Python arxiv-to-code package files
    let py_root = manifest_dir.join("python");
    assert!(py_root.join("pyproject.toml").is_file());
    assert!(py_root.join("arixv_to_code.py").is_file());
    assert!(py_root.join("cli.py").is_file());
    assert!(py_root.join("mcp_server.py").is_file());
    assert!(py_root
        .join("src/arxiv_to_code/lean_provisioner.py")
        .is_file());
    assert!(py_root
        .join("src/arxiv_to_code/formal_papers_verifier.py")
        .is_file());
    assert!(py_root.join("tests/test_lean_provisioner.py").is_file());
    assert!(py_root
        .join("tests/test_formal_papers_verifier.py")
        .is_file());
    assert!(py_root
        .join("src/arxiv_to_code/spec_extractor.py")
        .is_file());
    assert!(py_root.join("src/arxiv_to_code/controls.py").is_file());
    assert!(py_root
        .join("src/arxiv_to_code/sandbox_runner.py")
        .is_file());
    assert!(py_root.join("src/arxiv_to_code/eval_runner.py").is_file());
    assert!(py_root.join("src/arxiv_to_code/chain_harness.py").is_file());
    assert!(py_root.join("scripts/check_lean_axioms.py").is_file());
    assert!(py_root.join("eval_suites/specs/2608_15888.json").is_file());
    assert!(py_root.join("docker/Dockerfile.sandbox").is_file());

    // 2. AgentOctopusFormal stays isolated (zero external formal-papers imports)
    let root_lean = fs::read_to_string(manifest_dir.join("formal/AgentOctopusFormal.lean"))
        .expect("formal/AgentOctopusFormal.lean must exist");
    assert!(!root_lean.contains("PaperLib"));
    assert!(!root_lean.contains("Mathlib"));

    let root_lean_count = fs::read_dir(manifest_dir.join("formal"))
        .expect("read formal dir")
        .filter_map(Result::ok)
        .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("lean"))
        .count();
    assert_eq!(
        root_lean_count, 1,
        "formal/ must contain only AgentOctopusFormal.lean at root"
    );
}
