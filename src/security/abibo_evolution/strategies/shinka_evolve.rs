//! Clean-room **ShinkaEvolve** Island (`strategies/shinka_evolve.rs`):
//! - Broad initial exploration over telemetry conjectures and structural mutations.
//! - Deterministic embedding/Jaccard novelty rejection filter (`min_novelty_milli`)
//!   avoiding wasted Wasmtime cycles on near-duplicate candidates.
//! - Multi-armed UCB1 bandit routing across registered `LlmModelBackend` instances.

use super::{
    extract_hint_token, jaccard_similarity_milli, EvolutionaryStrategy, StrategyContext,
    StrategyStepOutput,
};
use crate::security::abibo_evolution::archive::ArchiveCandidateEntry;
use crate::security::abibo_evolution::types::{
    AbiboEnsembleError, AbiboPolicyGenome, AbiboRuleAtom, AbiboRuleOperator, MutationRequest,
    SignalFeatureIndex, StrategyId, MAX_GENOME_RULES,
};

#[derive(Debug, Clone)]
struct BanditArmStats {
    pulls: u64,
    total_reward_milli: i64,
}

/// Clean-room ShinkaEvolve strategy engine.
pub struct ShinkaEvolveStrategy {
    pub min_novelty_milli: u32,
    bandit_stats: Vec<BanditArmStats>,
    last_selected_arm: usize,
}

impl Default for ShinkaEvolveStrategy {
    fn default() -> Self {
        Self::new(150)
    }
}

impl ShinkaEvolveStrategy {
    #[must_use]
    pub fn new(min_novelty_milli: u32) -> Self {
        Self {
            min_novelty_milli: min_novelty_milli.clamp(50, 800),
            bandit_stats: Vec::new(),
            last_selected_arm: 0,
        }
    }

    /// Computes novelty score (`0..=1000`, `1000` = completely novel) relative to seen signatures.
    #[must_use]
    pub fn compute_novelty_milli(
        genome: &AbiboPolicyGenome,
        existing_signatures: &[Vec<String>],
    ) -> u32 {
        if existing_signatures.is_empty() {
            return 1_000;
        }
        let sig = genome.structural_signature();
        let max_sim = existing_signatures
            .iter()
            .map(|other| jaccard_similarity_milli(&sig, other))
            .max()
            .unwrap_or(0);
        1_000u32.saturating_sub(max_sim)
    }

    /// Records observed empirical reward in milli units (`0..=1000`) for UCB1 backend routing.
    pub fn observe_reward(&mut self, reward_milli: i64) {
        if let Some(arm) = self.bandit_stats.get_mut(self.last_selected_arm) {
            arm.pulls = arm.pulls.saturating_add(1);
            arm.total_reward_milli = arm
                .total_reward_milli
                .saturating_add(reward_milli.clamp(0, 1000));
        }
    }

    fn select_backend_index(&mut self, num_arms: usize) -> usize {
        if num_arms <= 1 {
            self.last_selected_arm = 0;
            return 0;
        }
        if self.bandit_stats.len() != num_arms {
            self.bandit_stats = (0..num_arms)
                .map(|_| BanditArmStats {
                    pulls: 0,
                    total_reward_milli: 0,
                })
                .collect();
        }
        for (idx, arm) in self.bandit_stats.iter().enumerate() {
            if arm.pulls == 0 {
                self.last_selected_arm = idx;
                return idx;
            }
        }
        let total_pulls: u64 = self
            .bandit_stats
            .iter()
            .map(|a| a.pulls)
            .sum::<u64>()
            .max(1);
        let ln_t = (total_pulls as f64).ln().max(0.0);
        let mut best_idx = 0usize;
        let mut best_ucb = f64::NEG_INFINITY;
        for (idx, arm) in self.bandit_stats.iter().enumerate() {
            let mean = (arm.total_reward_milli as f64) / ((arm.pulls as f64) * 1000.0);
            let bonus = (1.414 * ln_t / (arm.pulls as f64)).sqrt();
            let ucb = mean + bonus;
            if ucb.is_finite() && ucb > best_ucb {
                best_ucb = ucb;
                best_idx = idx;
            }
        }
        self.last_selected_arm = best_idx;
        best_idx
    }
}

impl EvolutionaryStrategy for ShinkaEvolveStrategy {
    fn id(&self) -> StrategyId {
        StrategyId::ShinkaEvolve
    }

    fn evolve_generation(
        &mut self,
        island_elites: &[ArchiveCandidateEntry],
        ctx: &StrategyContext<'_>,
    ) -> Result<StrategyStepOutput, AbiboEnsembleError> {
        if island_elites.is_empty() || ctx.backends.is_empty() || ctx.eval_budget == 0 {
            return Ok(StrategyStepOutput {
                candidates: Vec::new(),
                generated_adversarial_probes: Vec::new(),
                verbal_lessons: Vec::new(),
                rejected_duplicates: 0,
                updated_meta_prompt: ctx.meta_prompt.to_string(),
            });
        }

        let mut seen_sigs: Vec<Vec<String>> = ctx.existing_signatures.to_vec();
        let mut candidates = Vec::new();
        let mut rejected_duplicates = 0usize;
        let regression_hints: Vec<String> = ctx
            .regression_probes
            .iter()
            .filter_map(extract_hint_token)
            .collect();

        // Try up to 2x eval_budget mutation attempts to gather `eval_budget` novel candidates
        let max_attempts = ctx.eval_budget.saturating_mul(2).max(2);
        for attempt in 0..max_attempts {
            if candidates.len() >= ctx.eval_budget {
                break;
            }
            let arm_idx = self.select_backend_index(ctx.backends.len());
            let backend = ctx.backends[arm_idx];
            let parent = &island_elites[attempt % island_elites.len()].genome;

            let mut mutated = backend
                .propose_policy_mutation(&MutationRequest {
                    strategy: StrategyId::ShinkaEvolve,
                    parent: parent.clone(),
                    generation: ctx.generation,
                    refinement_depth: (attempt as u32 % ctx.max_depth.max(1)),
                    meta_prompt: ctx.meta_prompt.to_string(),
                    verbal_lessons: ctx.verbal_lessons.to_vec(),
                    regression_hints: regression_hints.clone(),
                    seed: ctx.seed.wrapping_add(attempt as u64 * 17),
                })
                .map_err(AbiboEnsembleError::ArchiveError)?;

            // Exploratory structural diversification on Shinka island
            if mutated.genome.rules.len() < MAX_GENOME_RULES {
                let extra_feat = (attempt + ctx.generation as usize) % 10;
                let extra_thresh = 620 + ((attempt as i64 * 45) % 240);
                mutated.genome.rules.push(AbiboRuleAtom {
                    rule_id: format!("shinka_exp_{}_{attempt}", ctx.generation),
                    operator: if attempt % 2 == 0 {
                        AbiboRuleOperator::ConjunctionTwoSignals
                    } else {
                        AbiboRuleOperator::ThresholdGe
                    },
                    feature_index: extra_feat,
                    secondary_feature_index: SignalFeatureIndex::MathRiskMilli as usize,
                    threshold_milli: extra_thresh,
                    token_pattern: None,
                    weight_milli: 230,
                });
                mutated.genome.monotonically_tighten_only = true;
                mutated.genome.refresh_content_hash();
            }

            let novelty = Self::compute_novelty_milli(&mutated.genome, &seen_sigs);
            if novelty < self.min_novelty_milli {
                rejected_duplicates = rejected_duplicates.saturating_add(1);
                continue;
            }
            seen_sigs.push(mutated.genome.structural_signature());
            candidates.push((mutated.genome, novelty));
        }

        Ok(StrategyStepOutput {
            candidates,
            generated_adversarial_probes: Vec::new(),
            verbal_lessons: Vec::new(),
            rejected_duplicates,
            updated_meta_prompt: format!(
                "{} | shinka_novelty_floor={}",
                ctx.meta_prompt, self.min_novelty_milli
            ),
        })
    }
}
