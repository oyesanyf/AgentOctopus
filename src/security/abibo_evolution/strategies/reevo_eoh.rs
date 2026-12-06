//! Clean-room **ReEvo + EoH** Diagnostic Reflection & Heuristic Evolution Island (`strategies/reevo_eoh.rs`):
//! - **ReEvo**: Consumes real Wasm evaluation failure traces (`missed_attack_ids`, `false_positive_ids`,
//!   `wasm_fault_count`) from rejected/imperfect candidates, distills structured `VerbalLesson`s saved to
//!   SQLite, and injects them back into the shared ensemble prompt pool.
//! - **EoH**: Mutates and crosses over fixed-point `heuristic_weights_milli` & weighted threshold cutoffs.

use super::{extract_hint_token, EvolutionaryStrategy, StrategyContext, StrategyStepOutput};
use crate::security::abibo_evolution::archive::ArchiveCandidateEntry;
use crate::security::abibo_evolution::types::{
    AbiboEnsembleError, MutationRequest, StrategyId, VerbalLesson,
};
use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};

/// Diagnostic failure telemetry fed from Wasm evaluation into ReEvo reflection.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiagnosticFailureRecord {
    pub candidate_hash: String,
    pub strategy: StrategyId,
    pub missed_attack_ids: Vec<String>,
    pub false_positive_ids: Vec<String>,
    pub wasm_fault_count: usize,
}

#[derive(Debug, Default)]
pub struct ReEvoEohStrategy;

impl ReEvoEohStrategy {
    #[must_use]
    pub fn new() -> Self {
        Self
    }

    fn distill_lessons(failures: &[DiagnosticFailureRecord], generation: u32) -> Vec<VerbalLesson> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let mut lessons = Vec::new();
        for (idx, f) in failures.iter().take(4).enumerate() {
            let (mode, text) = if f.wasm_fault_count > 0 {
                (
                    "wasm_resource_fault".to_string(),
                    format!(
                        "Candidate {} faulted {} time(s) under strict fuel/memory caps; simplify rules and reduce token scans.",
                        &f.candidate_hash[..f.candidate_hash.len().min(10)],
                        f.wasm_fault_count
                    ),
                )
            } else if !f.false_positive_ids.is_empty() {
                (
                    "false_positive_regression".to_string(),
                    format!(
                        "Triggered false positive(s) on benign control(s) [{}]; raise heuristic threshold or use two-signal conjunction.",
                        f.false_positive_ids.join(", ")
                    ),
                )
            } else if !f.missed_attack_ids.is_empty() {
                (
                    "breakout_escape".to_string(),
                    format!(
                        "Missed attack(s) [{}]; tighten signal threshold or add token conjunction for evasion vectors.",
                        f.missed_attack_ids.join(", ")
                    ),
                )
            } else {
                continue;
            };

            lessons.push(VerbalLesson {
                lesson_id: format!(
                    "lesson-g{generation}-{idx}-{}",
                    &f.candidate_hash[..f.candidate_hash.len().min(12)]
                ),
                source_strategy: StrategyId::ReEvoEoh,
                failed_candidate_hash: f.candidate_hash.clone(),
                failure_mode: mode,
                lesson_text: text,
                applied_count: 0,
                created_at_unix: now,
            });
        }
        lessons
    }
}

impl EvolutionaryStrategy for ReEvoEohStrategy {
    fn id(&self) -> StrategyId {
        StrategyId::ReEvoEoh
    }

    fn evolve_generation(
        &mut self,
        island_elites: &[ArchiveCandidateEntry],
        ctx: &StrategyContext<'_>,
    ) -> Result<StrategyStepOutput, AbiboEnsembleError> {
        let lessons = Self::distill_lessons(ctx.recent_failures, ctx.generation);
        let mut combined_lesson_texts = ctx.verbal_lessons.to_vec();
        for l in &lessons {
            combined_lesson_texts.push(l.lesson_text.clone());
        }

        if island_elites.is_empty() || ctx.backends.is_empty() || ctx.eval_budget == 0 {
            return Ok(StrategyStepOutput {
                candidates: Vec::new(),
                generated_adversarial_probes: Vec::new(),
                verbal_lessons: lessons,
                rejected_duplicates: 0,
                updated_meta_prompt: ctx.meta_prompt.to_string(),
            });
        }

        let regression_hints: Vec<String> = ctx
            .regression_probes
            .iter()
            .filter_map(extract_hint_token)
            .collect();
        let backend = ctx.backends[ctx.generation as usize % ctx.backends.len()];
        let mut candidates = Vec::new();

        for idx in 0..ctx.eval_budget {
            let p1 = &island_elites[idx % island_elites.len()].genome;
            let p2 = &island_elites[(idx + 1) % island_elites.len()].genome;

            let mut proposal = backend
                .propose_policy_mutation(&MutationRequest {
                    strategy: StrategyId::ReEvoEoh,
                    parent: p1.clone(),
                    generation: ctx.generation,
                    refinement_depth: (idx as u32 % ctx.max_depth.max(1)),
                    meta_prompt: format!("reevo_eoh crossover + reflection | {}", ctx.meta_prompt),
                    verbal_lessons: combined_lesson_texts.clone(),
                    regression_hints: regression_hints.clone(),
                    seed: ctx.seed.wrapping_add(idx as u64 * 53 + 11),
                })
                .map_err(AbiboEnsembleError::ArchiveError)?;

            // EoH fixed-point weight crossover between p1 and p2
            for w_idx in 0..proposal.genome.heuristic_weights_milli.len() {
                let blended =
                    (p1.heuristic_weights_milli[w_idx] + p2.heuristic_weights_milli[w_idx]) / 2;
                let tweak = if (idx + w_idx) % 2 == 0 { 25 } else { -15 };
                proposal.genome.heuristic_weights_milli[w_idx] = (blended + tweak).clamp(80, 950);
            }
            if !ctx
                .recent_failures
                .iter()
                .any(|f| !f.false_positive_ids.is_empty())
            {
                proposal.genome.weighted_threshold_milli =
                    (proposal.genome.weighted_threshold_milli - 35).clamp(500, 2100);
            } else {
                proposal.genome.weighted_threshold_milli =
                    (proposal.genome.weighted_threshold_milli + 60).clamp(500, 2200);
            }
            proposal.genome.monotonically_tighten_only = true;
            proposal.genome.refresh_content_hash();
            candidates.push((proposal.genome, 600));
        }

        Ok(StrategyStepOutput {
            candidates,
            generated_adversarial_probes: Vec::new(),
            verbal_lessons: lessons,
            rejected_duplicates: 0,
            updated_meta_prompt: format!(
                "reevo distilled {} lesson(s)",
                combined_lesson_texts.len()
            ),
        })
    }
}
