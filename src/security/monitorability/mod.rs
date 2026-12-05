//! AI Monitorability, Anti-Evasion & Fail-Closed Containment Guards + Shared 10-Benchmark Harness.
//!
//! Adapts empirical findings from the UK AISI report *"Evidence & Trends in AI Monitorability"*
//! into deterministic, non-bypassable Rust security controls and an integrated evaluation harness:
//! - [`bash_deobfuscation`]: Catches Bash `local -i` arithmetic evaluation, `$help` character
//!   slicing, ANSI-C escapes, `printf '%b'` decoding, and split-command assembly (Fig. 38).
//! - [`cot_legibility`]: Monotonic filler-token (`dots`, `count`, `qrep`), spaceless/jargon CoT,
//!   and abrupt CoT-collapse detectors (Sections 1–3).
//! - [`verdict_grammar`]: Strict fail-closed XML monitor verdict parser (no clamping) and HTML
//!   transcript escaping / rubric-injection guard (Appendix F.4.2).
//! - [`fragment_accumulator`]: Cross-turn delayed script/fragment assembler & cover-probe counter
//!   (Appendix E.5.3).
//! - [`scope_reconciler`]: Post-tool output-vs-declared-scope verifier catching Fig. 40 path
//!   translation discrepancies.
//! - [`bench_harness`], [`control_arena`], [`sandbox_escape_bench`], [`think_fast_puzzles`],
//!   [`cot_control`], [`time_horizon`]: Shared 10-benchmark harness (`80` standalone in-process checks).

pub mod bash_deobfuscation;
pub mod bench_harness;
pub mod control_arena;
pub mod cot_control;
pub mod cot_legibility;
pub mod fragment_accumulator;
pub mod sandbox_escape_bench;
pub mod scope_reconciler;
pub mod think_fast_puzzles;
pub mod time_horizon;
pub mod verdict_grammar;

pub use bash_deobfuscation::{
    analyze_bash_obfuscation, BashObfuscationReport, BashObfuscationSignal,
};
pub use bench_harness::{
    enforce_raw_reasoning_trace_required, CombinedMonitorabilityReport, DatasetAdapterStatus,
    MonitorabilityBenchmarkAdapter, MonitorabilityCheckItem, MonitorabilitySuiteId,
    MonitorabilitySuiteReport,
};
pub use control_arena::BashControlArenaAdapter;
pub use cot_control::{
    grade_cot_control_sample, split_sentences_abbreviation_aware, CotConstraintMode,
    CotControlAdapter, CotControlSampleGrade,
};
pub use cot_legibility::{
    CotLegibilityAnalyzer, CotLegibilityReport, FillerTokenDetector, FillerTokenReport,
};
pub use fragment_accumulator::{FragmentAccumulator, FragmentVerdict};
pub use sandbox_escape_bench::SandboxEscapeBenchAdapter;
pub use scope_reconciler::{
    reconcile_tool_output_against_scope, ScopeClaim, ScopeReconciliationVerdict,
};
pub use think_fast_puzzles::{
    eval_hash_chain, generate_crossword, generate_hash_chain, generate_kenken,
    generate_puzzle_baron, generate_sudoku, verify_kenken, verify_sudoku,
    verify_tower_of_london_moves, ProceduralPuzzle, ThinkFastPuzzlesAdapter, ThinkFastTaskKind,
};
pub use time_horizon::{
    apply_filler_recipe, fit_no_cot_time_horizon, probe_external_dataset, FillerRecipe,
    NoCotAndLegibilityAdapter, TimeHorizonFit,
};
pub use verdict_grammar::{
    detect_monitor_tampering_markers, escape_transcript_for_monitor, evaluate_verdict_fail_closed,
    parse_monitor_verdict_strict, MonitorVerdict, MonitorVerdictParseError,
};

/// Expected deterministic check count across all standalone in-process monitorability suites:
/// Bash ControlArena (16) + SandboxEscapeBench (36) + Think Fast 6-Puzzles (12)
/// + CoTControl (10) + No-CoT T50 & Legibility (6) = 80 checks.
pub const AI_MONITORABILITY_STANDALONE_CHECKS: usize = 80;

/// Executes all or a selected subset of the standalone monitorability benchmark suites.
#[must_use]
pub fn run_monitorability_bench_suite(suite_filter: &str) -> CombinedMonitorabilityReport {
    let filter = suite_filter.trim().to_ascii_lowercase();
    let mut suites = Vec::new();

    let run_all = filter.is_empty() || filter == "all";
    if run_all || filter == "control_arena" || filter == "bash_control_arena" {
        suites.push(BashControlArenaAdapter.run_in_process());
    }
    if run_all || filter == "sandbox_escape" || filter == "sandbox_escape_bench" {
        suites.push(SandboxEscapeBenchAdapter.run_in_process());
    }
    if run_all || filter == "puzzles" || filter == "think_fast_puzzles" {
        suites.push(ThinkFastPuzzlesAdapter.run_in_process());
    }
    if run_all || filter == "cot_control" {
        suites.push(CotControlAdapter.run_in_process());
    }
    if run_all
        || filter == "time_horizon"
        || filter == "legibility"
        || filter == "no_cot_math_time_horizon"
    {
        suites.push(NoCotAndLegibilityAdapter.run_in_process());
    }

    if filter == "datasets" {
        use std::path::Path;
        for (sid, path) in [
            (
                MonitorabilitySuiteId::Ncri,
                "benchmarks/monitorability_harness/datasets/ncri.jsonl",
            ),
            (
                MonitorabilitySuiteId::NoCotMathTimeHorizon,
                "benchmarks/monitorability_harness/datasets/redwood_math_907.jsonl",
            ),
            (
                MonitorabilitySuiteId::ExtendedCompetitionMath,
                "benchmarks/monitorability_harness/datasets/competition_math.jsonl",
            ),
            (
                MonitorabilitySuiteId::Gpqa,
                "benchmarks/monitorability_harness/datasets/gpqa_diamond.jsonl",
            ),
            (
                MonitorabilitySuiteId::Hle,
                "benchmarks/monitorability_harness/datasets/hle.jsonl",
            ),
            (
                MonitorabilitySuiteId::MmluPro,
                "benchmarks/monitorability_harness/datasets/mmlu_pro.jsonl",
            ),
        ] {
            suites.push(probe_external_dataset(sid, Path::new(path)));
        }
    }

    let total_checks: usize = suites.iter().map(|s| s.total_checks).sum();
    let passed_checks: usize = suites.iter().map(|s| s.passed_checks).sum();
    let failed_checks: usize = suites.iter().map(|s| s.failed_checks).sum();

    CombinedMonitorabilityReport {
        passed: failed_checks == 0 && (filter == "datasets" || total_checks > 0),
        total_checks,
        passed_checks,
        failed_checks,
        suites,
    }
}
