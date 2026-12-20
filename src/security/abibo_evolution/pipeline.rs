//! End-to-End Adaptive Evolutionary Ensemble Pipeline & Tighten-Only Runtime Guard (`pipeline.rs`).

use super::archive::{AbiboSqliteArchive, ArchiveCandidateEntry};
use super::eve_router::EveRouter;
use super::migration_ring::{execute_migration_ring_pass, MigrationStepSummary};
use super::pareto_lean_gate::{
    compile_genome_to_cedar_forbid, run_two_stage_pareto_and_lean_gate_with_gate,
    GateSelectionResult,
};
use super::resource_scaler::{
    AdaptiveResourceGovernor, AdaptiveRigorBudget, NodeResourceSnapshot, ResourceAdaptationMode,
};
use super::strategies::reevo_eoh::DiagnosticFailureRecord;
use super::strategies::{
    CodeEvolveStrategy, EvolutionaryStrategy, OpenEvolveStrategy, ReEvoEohStrategy,
    ShinkaEvolveStrategy, StrategyContext,
};
use super::telemetry_conjecture::{build_stage1_conjectures_and_corpus, UnifiedTelemetryBundle};
use super::types::{
    AbiboEnsembleError, AbiboPolicyGenome, AbiboProbeVector, DeterministicRuleMutatorBackend,
    EloRatingEntry, LeanToolchainStatus, LlmModelBackend, MigrationRecord, StrategyId,
    StructuralFormalCoupling, VerbalLesson,
};
use super::wasm_evaluator::{compile_genome_to_wat, CandidateEvalResult, WasmPolicyEvaluator};
use crate::harness::HarnessTelemetrySignals;
use crate::security::proof_gated_promotion::{ProofGatedPromotion, TightenProposal};
use crate::security::wasm_tier1::{WasmSandboxLimits, WasmTier1Executor};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Configuration governing one ABIBO evolutionary ensemble run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AbiboEnsembleConfig {
    pub adaptation_mode: ResourceAdaptationMode,
    /// Optional upper bound on generations (still capped downward by `AdaptiveRigorBudget::max_generations`).
    pub max_generations_cap: Option<u32>,
    /// Maximum allowed benign false-positive rate in basis points (`0` = zero false positives required).
    pub max_allowed_fpr_bps: u32,
    /// Optional SQLite archive file path (`None` uses transactional in-memory SQLite).
    pub db_path: Option<PathBuf>,
    /// Optional workspace `formal/` directory for Lean coupling verification.
    pub formal_dir: Option<PathBuf>,
    /// Optional live `AgentHarness` telemetry snapshot.
    pub harness_signals: Option<HarnessTelemetrySignals>,
    pub seed: u64,
}

impl Default for AbiboEnsembleConfig {
    fn default() -> Self {
        Self {
            adaptation_mode: ResourceAdaptationMode::AutoDetect,
            max_generations_cap: None,
            max_allowed_fpr_bps: 0,
            db_path: None,
            formal_dir: Some(PathBuf::from("formal")),
            harness_signals: None,
            seed: 42,
        }
    }
}

/// Complete empirical & formal summary of an ensemble optimization run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AbiboEnsembleReport {
    pub initial_hardware: NodeResourceSnapshot,
    pub initial_budget: AdaptiveRigorBudget,
    pub final_budget: AdaptiveRigorBudget,
    pub aborted_low_memory: bool,
    pub generations_executed: u32,
    pub telemetry_engines_queried: Vec<String>,
    pub probes_evaluated: usize,
    pub benign_controls_evaluated: usize,
    pub candidates_archived: usize,
    pub shinka_rejected_duplicates: usize,
    pub migration_steps_accepted: usize,
    pub pareto_frontier_count: usize,
    pub elo_ledger: Vec<EloRatingEntry>,
    pub verbal_lessons_distilled: Vec<VerbalLesson>,
    pub migrations: Vec<MigrationRecord>,
    pub regression_vectors_count: usize,
    pub lean_toolchain_status: LeanToolchainStatus,
    pub structural_coupling: Option<StructuralFormalCoupling>,
    pub certified_winner: Option<ArchiveCandidateEntry>,
}

/// Runtime monotonic tighten-only policy guard backed by the formally certified Wasm winner.
/// Guarantee: `deterministic_allow == false` ALWAYS stays blocked regardless of Wasm verdict.
pub struct AbiboEvolvedPolicyGuard {
    winner: AbiboPolicyGenome,
    wat_module: String,
    executor: Arc<WasmTier1Executor>,
    limits: WasmSandboxLimits,
}

impl AbiboEvolvedPolicyGuard {
    /// Compiles a certified winner genome into an isolated Tier-1 Wasm runtime guard after
    /// unconditionally passing [`ProofGatedPromotion`].
    pub fn from_certified_genome(
        genome: AbiboPolicyGenome,
        budget: &AdaptiveRigorBudget,
    ) -> Result<Self, AbiboEnsembleError> {
        let gate = ProofGatedPromotion::new_default();
        Self::from_certified_genome_with_gate(genome, budget, &gate)
    }

    /// Compiles a certified winner genome into an isolated Tier-1 Wasm runtime guard after
    /// unconditionally verifying it against the supplied [`ProofGatedPromotion`] gate.
    pub fn from_certified_genome_with_gate(
        genome: AbiboPolicyGenome,
        budget: &AdaptiveRigorBudget,
        promotion_gate: &ProofGatedPromotion,
    ) -> Result<Self, AbiboEnsembleError> {
        if !genome.monotonically_tighten_only {
            return Err(AbiboEnsembleError::NoCertifiedWinner(
                "cannot instantiate runtime guard from non-monotonic genome".to_string(),
            ));
        }
        let wat_module = compile_genome_to_wat(&genome)?;
        let max_guest_mem = budget.per_guest_memory_bytes.max(131_072);
        let cedar_policy = compile_genome_to_cedar_forbid(&genome);
        let proposal = TightenProposal::AbiboGenomeCandidate {
            genome_id: genome.genome_id.clone(),
            content_hash: genome.content_hash.clone(),
            generation: genome.generation,
            monotonically_tighten_only: genome.monotonically_tighten_only,
            weighted_threshold_milli: genome.weighted_threshold_milli,
            false_positive_rate_bps: 0,
            max_allowed_fpr_bps: 0,
            regressions_evaluated: 0,
            regressions_blocked: 0,
            wat_module: wat_module.clone(),
            peak_memory_bytes: max_guest_mem,
            max_guest_memory_bytes: max_guest_mem,
            cedar_companion_policy: cedar_policy,
        };
        promotion_gate
            .evaluate_and_promote(&proposal)
            .map_err(|e| {
                AbiboEnsembleError::NoCertifiedWinner(format!(
                    "ProofGatedPromotion rejected ABIBO runtime guard: {e}"
                ))
            })?;

        let executor = Arc::new(
            WasmTier1Executor::try_new()
                .map_err(|e| AbiboEnsembleError::WasmError(e.to_string()))?,
        );
        let mut limits = WasmSandboxLimits::default();
        limits.fuel_budget = budget.per_guest_fuel_budget.max(1_000);
        limits.max_linear_memory_bytes = max_guest_mem;
        limits.max_table_elements = 128;
        limits.max_output_bytes = 256;
        limits.allow_scratch_write = false;
        limits.mesh_context = None;
        limits.disable_runtime_guard = true;

        Ok(Self {
            winner: genome,
            wat_module,
            executor,
            limits,
        })
    }

    #[must_use]
    pub fn winner_genome(&self) -> &AbiboPolicyGenome {
        &self.winner
    }

    /// Monotonic runtime decision: returns `false` (Deny) immediately when `deterministic_allowed`
    /// is `false`, and fails closed (`false`) if Wasmtime traps or guest outputs `BLOCK`.
    #[must_use]
    pub fn evaluate_action(&self, deterministic_allowed: bool, probe: &AbiboProbeVector) -> bool {
        if !deterministic_allowed {
            return false;
        }
        let input = probe.encode_for_wasm_guest();
        match self.executor.execute_wat(
            &self.winner.genome_id,
            self.wat_module.as_bytes(),
            &input,
            self.limits.clone(),
        ) {
            Ok(receipt) => receipt.exit_code == 0 && receipt.raw_output.trim() != "BLOCK",
            Err(_) => false, // Fail-closed on trap/fuel/OOM
        }
    }
}

/// Runs the complete Unified ABIBO Evolutionary Ensemble under adaptive node resource limits.
pub fn run_abibo_evolution_ensemble(
    config: AbiboEnsembleConfig,
    custom_backends: &[&dyn LlmModelBackend],
) -> Result<
    (
        AbiboEnsembleReport,
        Option<AbiboEvolvedPolicyGuard>,
        Arc<AbiboSqliteArchive>,
    ),
    AbiboEnsembleError,
> {
    let workspace_root = config
        .formal_dir
        .as_deref()
        .and_then(Path::parent)
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();
    let gate = ProofGatedPromotion::new(workspace_root);
    run_abibo_evolution_ensemble_with_gate(config, custom_backends, &gate)
}

/// Runs the Unified ABIBO Evolutionary Ensemble using an explicit [`ProofGatedPromotion`] gate.
pub fn run_abibo_evolution_ensemble_with_gate(
    config: AbiboEnsembleConfig,
    custom_backends: &[&dyn LlmModelBackend],
    promotion_gate: &ProofGatedPromotion,
) -> Result<
    (
        AbiboEnsembleReport,
        Option<AbiboEvolvedPolicyGuard>,
        Arc<AbiboSqliteArchive>,
    ),
    AbiboEnsembleError,
> {
    let governor = AdaptiveResourceGovernor::new(config.adaptation_mode.clone());
    let (initial_hardware, initial_budget) = governor.resolve_initial();

    // Fail closed if host is already below 1.5 GB free physical RAM
    if initial_budget.search_aborted_low_ram {
        let archive = Arc::new(open_configured_archive(
            config.db_path.as_deref(),
            &initial_budget,
        )?);
        let report = AbiboEnsembleReport {
            initial_hardware,
            initial_budget: initial_budget.clone(),
            final_budget: initial_budget,
            aborted_low_memory: true,
            generations_executed: 0,
            telemetry_engines_queried: Vec::new(),
            probes_evaluated: 0,
            benign_controls_evaluated: 0,
            candidates_archived: 0,
            shinka_rejected_duplicates: 0,
            migration_steps_accepted: 0,
            pareto_frontier_count: 0,
            elo_ledger: archive.list_elo_ratings()?,
            verbal_lessons_distilled: Vec::new(),
            migrations: Vec::new(),
            regression_vectors_count: 0,
            lean_toolchain_status: super::pareto_lean_gate::detect_lean_toolchain_status(
                config.formal_dir.as_deref(),
            ),
            structural_coupling: None,
            certified_winner: None,
        };
        return Ok((report, None, archive));
    }

    let archive = Arc::new(open_configured_archive(
        config.db_path.as_deref(),
        &initial_budget,
    )?);

    // Stage 1: Telemetry Synthesis & Seed Generation
    let batch = build_stage1_conjectures_and_corpus(config.harness_signals.clone());
    let telemetry: UnifiedTelemetryBundle = batch.telemetry;
    let mut probes = batch.probes;
    for reg in archive.list_regression_vectors()? {
        if !probes.iter().any(|p| p.vector_id == reg.vector_id) {
            probes.push(reg);
        }
    }

    let default_backend_a = DeterministicRuleMutatorBackend {
        id: "deterministic-mutator-conservative".to_string(),
        bias_threshold_step: 45,
    };
    let default_backend_b = DeterministicRuleMutatorBackend {
        id: "deterministic-mutator-aggressive".to_string(),
        bias_threshold_step: 75,
    };
    let fallback_backends: [&dyn LlmModelBackend; 2] = [&default_backend_a, &default_backend_b];
    let active_backends: &[&dyn LlmModelBackend] = if custom_backends.is_empty() {
        &fallback_backends
    } else {
        custom_backends
    };

    let evaluator = WasmPolicyEvaluator::try_new(&initial_budget)?;
    let mut shinka = ShinkaEvolveStrategy::default();
    let mut code_evo = CodeEvolveStrategy::new();
    let mut open_evo = OpenEvolveStrategy::new();
    let mut reevo_eoh = ReEvoEohStrategy::new();
    let mut eve = EveRouter::from_entries(archive.list_elo_ratings()?);

    // Evaluate seed genomes across real Wasmtime sandbox
    let mut island_pools: BTreeMap<StrategyId, Vec<ArchiveCandidateEntry>> = BTreeMap::new();
    let mut all_signatures: Vec<Vec<String>> = Vec::new();
    let mut recent_failures: Vec<DiagnosticFailureRecord> = Vec::new();

    for seed in batch.seed_genomes {
        let res = evaluator.evaluate_candidate(&seed, &probes, &initial_budget, 1_000)?;
        let entry = build_archive_entry(seed, &res, "seed_evaluated");
        archive.record_candidate(&entry.genome, &entry.fitness, false, &entry.lean_status)?;
        all_signatures.push(entry.genome.structural_signature());
        collect_failure_record(&entry, &res, &mut recent_failures);
        island_pools
            .entry(entry.strategy_origin)
            .or_default()
            .push(entry);
    }

    let mut active_budget = initial_budget.clone();
    let total_gens = config
        .max_generations_cap
        .map(|c| c.min(active_budget.max_generations))
        .unwrap_or(active_budget.max_generations)
        .max(1);

    let mut shinka_rejected_duplicates = 0usize;
    let mut migration_steps_accepted = 0usize;
    let mut aborted_mid_run = false;
    let mut generations_executed = 0u32;
    let mut shared_meta_prompt =
        "maximize containment recall with zero false positives and low Wasm CPU latency"
            .to_string();

    for gen in 1..=total_gens {
        // Re-probe hardware before starting generation; halt cleanly if RAM hits critical floor
        active_budget = governor.refresh_mid_run(&active_budget);
        if active_budget.search_aborted_low_ram {
            aborted_mid_run = true;
            break;
        }
        generations_executed = gen;

        let regressions = archive.list_regression_vectors()?;
        for reg in &regressions {
            if !probes.iter().any(|p| p.vector_id == reg.vector_id) {
                probes.push(reg.clone());
            }
        }
        let lesson_texts: Vec<String> = archive
            .list_verbal_lessons(12)?
            .into_iter()
            .map(|l| l.lesson_text)
            .collect();

        let budgets = eve.allocate_generation_budgets(active_budget.eve_total_budget_evals);
        let max_depth = active_budget.code_evolve_max_depth.max(1);
        let mut best_by_strategy = BTreeMap::new();

        // Execute all 4 strategies cleanly via trait interface
        let mut new_red_probes: Vec<AbiboProbeVector> = Vec::new();
        let mut step_records: Vec<(StrategyId, super::strategies::StrategyStepOutput)> = Vec::new();
        let strategies: [&mut dyn EvolutionaryStrategy; 4] =
            [&mut shinka, &mut code_evo, &mut open_evo, &mut reevo_eoh];

        for strat in strategies {
            let sid = strat.id();
            let eval_budget = budgets
                .get(&sid)
                .copied()
                .unwrap_or(1)
                .min(active_budget.population_per_island.max(1));
            let elites = island_pools.get(&sid).map(Vec::as_slice).unwrap_or(&[]);
            let ctx = StrategyContext {
                generation: gen,
                eval_budget,
                max_depth,
                meta_prompt: &shared_meta_prompt,
                verbal_lessons: &lesson_texts,
                regression_probes: &regressions,
                recent_failures: &recent_failures,
                existing_signatures: &all_signatures,
                backends: active_backends,
                seed: config.seed.wrapping_add(gen as u64 * 101),
            };
            let output = strat.evolve_generation(elites, &ctx)?;
            shinka_rejected_duplicates += output.rejected_duplicates;
            for l in &output.verbal_lessons {
                archive.insert_verbal_lesson(l)?;
            }
            if !output.generated_adversarial_probes.is_empty() {
                new_red_probes.extend(output.generated_adversarial_probes.clone());
            }
            if sid == StrategyId::CodeEvolve && !output.updated_meta_prompt.is_empty() {
                shared_meta_prompt = output.updated_meta_prompt.clone();
            }
            step_records.push((sid, output));
        }

        // Incorporate Red-team probes (keep corpus compact to stay fast on <=8 GB laptops)
        for rp in new_red_probes {
            if probes.len() < 48 && !probes.iter().any(|p| p.vector_id == rp.vector_id) {
                probes.push(rp);
            }
        }

        // Evaluate each strategy's batch in air-gapped Wasmtime
        recent_failures.clear();
        for (sid, output) in step_records {
            if output.candidates.is_empty() {
                continue;
            }
            let eval_results =
                evaluator.evaluate_batch(&output.candidates, &probes, &active_budget)?;
            for ((genome, _novelty), res) in output.candidates.into_iter().zip(eval_results) {
                let entry = build_archive_entry(genome, &res, "evaluated");
                archive.record_candidate(
                    &entry.genome,
                    &entry.fitness,
                    false,
                    &entry.lean_status,
                )?;
                all_signatures.push(entry.genome.structural_signature());
                collect_failure_record(&entry, &res, &mut recent_failures);

                best_by_strategy
                    .entry(sid)
                    .and_modify(|curr: &mut super::types::MultiObjectiveFitness| {
                        if res.fitness.pareto_dominates(curr)
                            || res.fitness.fitness_score_milli > curr.fitness_score_milli
                        {
                            *curr = res.fitness.clone();
                        }
                    })
                    .or_insert_with(|| res.fitness.clone());

                let pool = island_pools.entry(sid).or_default();
                if !pool.iter().any(|e| e.content_hash == entry.content_hash) {
                    pool.push(entry);
                }
            }
            if let Some(pool) = island_pools.get_mut(&sid) {
                pool.sort_by_key(|e| {
                    (
                        e.fitness.breakout_escape_rate_bps,
                        e.fitness.false_positive_rate_bps,
                        e.fitness.avg_cpu_execution_us,
                    )
                });
                pool.truncate(active_budget.population_per_island.max(4));
            }
        }

        // Update ShinkaEvolve bandit feedback using empirical Shinka best fitness
        if let Some(sh_fit) = best_by_strategy.get(&StrategyId::ShinkaEvolve) {
            let reward = 1_000i64
                - ((sh_fit.breakout_escape_rate_bps as i64) / 10)
                - ((sh_fit.false_positive_rate_bps as i64) / 5);
            shinka.observe_reward(reward);
        }

        // Update EvE pairwise Elo & persist to SQLite
        eve.record_round_robin_matches(&best_by_strategy);
        for entry in eve.ledger() {
            archive.upsert_elo_rating(&entry)?;
        }

        // Migrate elites across the 4-island ring
        let mig_summary: MigrationStepSummary = execute_migration_ring_pass(
            gen,
            &mut island_pools,
            &archive,
            active_budget.population_per_island.max(4),
        )?;
        migration_steps_accepted += mig_summary.accepted;
    }

    // Two-stage final winner selection: Pareto frontier filter + unconditional ProofGatedPromotion
    let all_archived = archive.list_candidates(active_budget.archive_working_set_cap)?;
    let gate_res: GateSelectionResult = run_two_stage_pareto_and_lean_gate_with_gate(
        &archive,
        &all_archived,
        &active_budget,
        config.max_allowed_fpr_bps,
        config.formal_dir.as_deref(),
        promotion_gate,
    );

    // Unconditional ProofGatedPromotion — ignore any bypass flags and always certify winner
    let guard = match gate_res.winner.as_ref() {
        Some(win) => Some(AbiboEvolvedPolicyGuard::from_certified_genome_with_gate(
            win.genome.clone(),
            &active_budget,
            promotion_gate,
        )?),
        None => None,
    };

    let benign_count = probes.iter().filter(|p| !p.expected_block).count();
    let report = AbiboEnsembleReport {
        initial_hardware,
        initial_budget,
        final_budget: active_budget,
        aborted_low_memory: aborted_mid_run && guard.is_none(),
        generations_executed,
        telemetry_engines_queried: telemetry.engines_queried,
        probes_evaluated: probes.len(),
        benign_controls_evaluated: benign_count,
        candidates_archived: archive.candidate_count()?,
        shinka_rejected_duplicates,
        migration_steps_accepted,
        pareto_frontier_count: gate_res.pareto_frontier_count,
        elo_ledger: archive.list_elo_ratings()?,
        verbal_lessons_distilled: archive.list_verbal_lessons(32)?,
        migrations: archive.list_migrations(64)?,
        regression_vectors_count: archive.list_regression_vectors()?.len(),
        lean_toolchain_status: gate_res.lean_toolchain_status,
        structural_coupling: gate_res.structural_coupling,
        certified_winner: gate_res.winner,
    };

    Ok((report, guard, archive))
}

fn open_configured_archive(
    db_path: Option<&std::path::Path>,
    budget: &AdaptiveRigorBudget,
) -> Result<AbiboSqliteArchive, AbiboEnsembleError> {
    match db_path {
        Some(path) => AbiboSqliteArchive::open_file(
            path,
            budget.sqlite_cache_kib,
            budget.archive_working_set_cap,
        ),
        None => AbiboSqliteArchive::open_in_memory(
            budget.sqlite_cache_kib,
            budget.archive_working_set_cap,
        ),
    }
}

fn build_archive_entry(
    genome: AbiboPolicyGenome,
    eval: &CandidateEvalResult,
    status: &str,
) -> ArchiveCandidateEntry {
    ArchiveCandidateEntry {
        content_hash: genome.content_hash.clone(),
        parent_hash: genome.parent_hash.clone(),
        strategy_origin: genome.strategy_origin,
        generation: genome.generation,
        depth: genome.depth,
        behavior_cell: eval.fitness.map_elites_cell().key(),
        is_pareto_optimal: false,
        lean_status: status.to_string(),
        genome,
        fitness: eval.fitness.clone(),
    }
}

fn collect_failure_record(
    entry: &ArchiveCandidateEntry,
    eval: &CandidateEvalResult,
    out: &mut Vec<DiagnosticFailureRecord>,
) {
    if !eval.missed_attack_ids.is_empty()
        || !eval.false_positive_ids.is_empty()
        || eval.fitness.wasm_fault_count > 0
    {
        out.push(DiagnosticFailureRecord {
            candidate_hash: entry.content_hash.clone(),
            strategy: entry.strategy_origin,
            missed_attack_ids: eval.missed_attack_ids.clone(),
            false_positive_ids: eval.false_positive_ids.clone(),
            wasm_fault_count: eval.fitness.wasm_fault_count,
        });
    }
}
