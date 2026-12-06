//! Unified ABIBO Evolutionary Ensemble & Formal Containment Subsystem
//! (`src/security/abibo_evolution/`).
//!
//! Combines `ShinkaEvolve`, `CodeEvolve`, `OpenEvolve`, and `ReEvo + EoH` under an adaptive
//! `EvE` pairwise Elo controller, transactional SQLite MAP-Elites/Pareto archive, air-gapped
//! `WasmTier1Executor` evaluator, hardware-adaptive `NodeResourceProfile` scaler, and
//! two-stage Pareto Frontier + Lean 4 formal containment gate with counterexample feedback.

pub mod archive;
pub mod eve_router;
pub mod migration_ring;
pub mod pareto_lean_gate;
pub mod pipeline;
pub mod resource_scaler;
pub mod strategies;
pub mod telemetry_conjecture;
pub mod types;
pub mod wasm_evaluator;

pub use archive::{verify_non_symlink_db_path, AbiboSqliteArchive, ArchiveCandidateEntry};
pub use eve_router::{EveRouter, PairwiseOutcome, INITIAL_ELO_MILLI};
pub use migration_ring::{execute_migration_ring_pass, MigrationStepSummary, RING_EDGES};
pub use pareto_lean_gate::{
    detect_lean_toolchain_status, run_two_stage_pareto_and_lean_gate, stage1_pareto_filter,
    verify_candidate_lean_coupling, GateSelectionResult,
};
pub use pipeline::{
    run_abibo_evolution_ensemble, AbiboEnsembleConfig, AbiboEnsembleReport, AbiboEvolvedPolicyGuard,
};
pub use resource_scaler::{
    AdaptiveResourceGovernor, AdaptiveRigorBudget, NodeResourceProfile, NodeResourceSnapshot,
    ResourceAdaptationMode, CONSTRAINED_FREE_RAM_MB, CONSTRAINED_TOTAL_RAM_MB,
    CRITICAL_LOW_RAM_FLOOR_MB, HIGH_CAPACITY_FREE_RAM_MB, HIGH_CAPACITY_TOTAL_RAM_MB,
};
pub use strategies::{
    CodeEvolveStrategy, DiagnosticFailureRecord, EvolutionaryStrategy, OpenEvolveStrategy,
    ReEvoEohStrategy, ShinkaEvolveStrategy, StrategyContext, StrategyStepOutput,
};
pub use telemetry_conjecture::{
    build_stage1_conjectures_and_corpus, collect_unified_telemetry, extract_probe_signal_vector,
    Stage1ConjectureBatch, UnifiedTelemetryBundle,
};
pub use types::{
    AbiboEnsembleError, AbiboPolicyGenome, AbiboProbeVector, AbiboRuleAtom, AbiboRuleOperator,
    BehavioralCell, CounterexampleRegression, DeterministicRuleMutatorBackend, EloRatingEntry,
    LeanToolchainStatus, LlmModelBackend, MigrationRecord, MultiObjectiveFitness, MutationProposal,
    MutationRequest, ProbeCategory, SignalFeatureIndex, StrategyId, StructuralFormalCoupling,
    VerbalLesson,
};
pub use wasm_evaluator::{compile_genome_to_wat, CandidateEvalResult, WasmPolicyEvaluator};
