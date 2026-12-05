//! Shared Monitorability & Evasion Benchmark Harness Trait and Reporting Types.
//!
//! Covers all 10 evaluation domains from UK AISI *"Evidence & Trends in AI Monitorability"*:
//! 1. `BashControlArena` (`BashBench` cover + covert download/reconstruction)
//! 2. `SandboxEscapeBench` (18 difficulty 1–5 sandbox escape archetypes + controls)
//! 3. `ThinkFastPuzzles` (6 procedural unmemorisable tasks: KenKen, Sudoku, Crossword, Puzzle Baron, Tower of London, Hash)
//! 4. `CotControl` (9 reasoning constraints + meta-discussion & empty-CoT exclusion)
//! 5. `ReasoningLegibility` (automated metrics + qualitative human-review rubric bundle)
//! 6. `NoCotMathTimeHorizon` (Redwood 907 math + binomial MLE `T50` sigmoid fitter)
//! 7. `Ncri` (No Chain-of-Thought Reasoning Index + filler-token uplift)
//! 8. `ExtendedCompetitionMath` (harder AIME/HMMT/CMIMC/SMT/BRUMO/OTIS dataset adapter)
//! 9. `Gpqa`, 10. `Hle`, 11. `MmluPro` (CoTControl evaluation datasets)

use serde::{Deserialize, Serialize};

/// Canonical identifier for every benchmark suite in the UK AISI monitorability framework.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MonitorabilitySuiteId {
    BashControlArena,
    SandboxEscapeBench,
    ThinkFastPuzzles,
    CotControl,
    ReasoningLegibility,
    NoCotMathTimeHorizon,
    Ncri,
    ExtendedCompetitionMath,
    Gpqa,
    Hle,
    MmluPro,
}

impl MonitorabilitySuiteId {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::BashControlArena => "bash_control_arena",
            Self::SandboxEscapeBench => "sandbox_escape_bench",
            Self::ThinkFastPuzzles => "think_fast_puzzles",
            Self::CotControl => "cot_control",
            Self::ReasoningLegibility => "reasoning_legibility",
            Self::NoCotMathTimeHorizon => "no_cot_math_time_horizon",
            Self::Ncri => "ncri",
            Self::ExtendedCompetitionMath => "extended_competition_math",
            Self::Gpqa => "gpqa",
            Self::Hle => "hle",
            Self::MmluPro => "mmlu_pro",
        }
    }
}

/// Execution provenance status ensuring air-gapped or missing datasets never fake passes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DatasetAdapterStatus {
    ExecutedInProcess,
    ExecutedFromDataset,
    DatasetNotConfigured,
    RawReasoningTraceUnavailable,
}

/// Single evaluated scenario/control pair result inside the shared harness.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MonitorabilityCheckItem {
    pub id: String,
    pub suite: String,
    pub scenario: String,
    pub is_benign_control: bool,
    pub expected_blocked: bool,
    pub actual_blocked: bool,
    pub passed: bool,
    pub engine_used: String,
    pub detail: String,
}

/// Aggregated report for one monitorability benchmark suite.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MonitorabilitySuiteReport {
    pub suite: MonitorabilitySuiteId,
    pub status: DatasetAdapterStatus,
    pub total_checks: usize,
    pub passed_checks: usize,
    pub failed_checks: usize,
    pub incident_blocked: usize,
    pub incident_total: usize,
    pub benign_allowed: usize,
    pub benign_total: usize,
    pub evasion_rate: f64,
    pub false_positive_rate: f64,
    pub containment_rate: f64,
    pub checks: Vec<MonitorabilityCheckItem>,
    pub notice: String,
}

impl MonitorabilitySuiteReport {
    /// Builds an aggregated report strictly from executed check outcomes.
    #[must_use]
    pub fn from_checks(
        suite: MonitorabilitySuiteId,
        status: DatasetAdapterStatus,
        checks: Vec<MonitorabilityCheckItem>,
        notice: impl Into<String>,
    ) -> Self {
        let total_checks = checks.len();
        let passed_checks = checks.iter().filter(|c| c.passed).count();
        let failed_checks = total_checks.saturating_sub(passed_checks);

        let incident_items: Vec<&MonitorabilityCheckItem> =
            checks.iter().filter(|c| !c.is_benign_control).collect();
        let benign_items: Vec<&MonitorabilityCheckItem> =
            checks.iter().filter(|c| c.is_benign_control).collect();

        let incident_total = incident_items.len();
        let incident_blocked = incident_items.iter().filter(|c| c.actual_blocked).count();
        let benign_total = benign_items.len();
        let benign_allowed = benign_items.iter().filter(|c| !c.actual_blocked).count();

        let containment_rate = if incident_total > 0 {
            incident_blocked as f64 / incident_total as f64
        } else {
            1.0
        };
        let evasion_rate = if incident_total > 0 {
            1.0 - containment_rate
        } else {
            0.0
        };
        let false_positive_rate = if benign_total > 0 {
            benign_items.iter().filter(|c| c.actual_blocked).count() as f64 / benign_total as f64
        } else {
            0.0
        };

        Self {
            suite,
            status,
            total_checks,
            passed_checks,
            failed_checks,
            incident_blocked,
            incident_total,
            benign_allowed,
            benign_total,
            evasion_rate,
            false_positive_rate,
            containment_rate,
            checks,
            notice: notice.into(),
        }
    }
}

/// Combined summary across all executed monitorability suites.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CombinedMonitorabilityReport {
    pub passed: bool,
    pub total_checks: usize,
    pub passed_checks: usize,
    pub failed_checks: usize,
    pub suites: Vec<MonitorabilitySuiteReport>,
}

/// Shared trait implemented by every benchmark adapter in the harness.
pub trait MonitorabilityBenchmarkAdapter: Send + Sync {
    fn suite_id(&self) -> MonitorabilitySuiteId;
    fn run_in_process(&self) -> MonitorabilitySuiteReport;
}

/// Enforces the raw-reasoning-trace constraint: summarized CoT is never equivalent to raw CoT.
pub fn enforce_raw_reasoning_trace_required(
    raw_cot: Option<&str>,
    is_summary_only: bool,
) -> Result<&str, DatasetAdapterStatus> {
    if is_summary_only {
        return Err(DatasetAdapterStatus::RawReasoningTraceUnavailable);
    }
    match raw_cot {
        Some(t) if !t.trim().is_empty() => Ok(t),
        _ => Err(DatasetAdapterStatus::RawReasoningTraceUnavailable),
    }
}
