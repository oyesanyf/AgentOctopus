//! Clean-room **CodeEvolve** Island (`strategies/code_evolve.rs`):
//! - Co-evolves coupled `meta_prompt` state alongside rule-tree candidates.
//! - Progressive depth-based refinement (`depth: 0..=max_depth` bounded by `AdaptiveRigorBudget`)
//!   tightening threshold conjunctions and removing dead/noisy rules cleanly.

use super::{extract_hint_token, EvolutionaryStrategy, StrategyContext, StrategyStepOutput};
use crate::security::abibo_evolution::archive::ArchiveCandidateEntry;
use crate::security::abibo_evolution::types::{
    AbiboEnsembleError, AbiboRuleAtom, AbiboRuleOperator, MutationRequest, SignalFeatureIndex,
    StrategyId, MAX_GENOME_RULES,
};

#[derive(Debug, Default)]
pub struct CodeEvolveStrategy {
    coupled_meta_prompt: String,
    current_depth: u32,
}

impl CodeEvolveStrategy {
    #[must_use]
    pub fn new() -> Self {
        Self {
            coupled_meta_prompt: "refine rule conjunctions and tighten thresholds monotonically"
                .to_string(),
            current_depth: 0,
        }
    }
}

impl EvolutionaryStrategy for CodeEvolveStrategy {
    fn id(&self) -> StrategyId {
        StrategyId::CodeEvolve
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
                updated_meta_prompt: self.coupled_meta_prompt.clone(),
            });
        }

        let max_depth = ctx.max_depth.max(1);
        self.current_depth = (ctx.generation + 1).min(max_depth);

        let regression_hints: Vec<String> = ctx
            .regression_probes
            .iter()
            .filter_map(extract_hint_token)
            .collect();

        let mut candidates = Vec::new();
        let backend = ctx.backends[ctx.generation as usize % ctx.backends.len()];

        for idx in 0..ctx.eval_budget {
            let parent = &island_elites[idx % island_elites.len()].genome;
            let depth = ((idx as u32) % max_depth).saturating_add(1).min(max_depth);

            let mut proposal = backend
                .propose_policy_mutation(&MutationRequest {
                    strategy: StrategyId::CodeEvolve,
                    parent: parent.clone(),
                    generation: ctx.generation,
                    refinement_depth: depth,
                    meta_prompt: format!("{} | {}", self.coupled_meta_prompt, ctx.meta_prompt),
                    verbal_lessons: ctx.verbal_lessons.to_vec(),
                    regression_hints: regression_hints.clone(),
                    seed: ctx.seed.wrapping_add(idx as u64 * 31 + 3),
                })
                .map_err(AbiboEnsembleError::ArchiveError)?;

            // Progressive depth specialization: add tight conjunction pairs & sharpen primary risk cutoff
            if !proposal.genome.rules.is_empty() && depth >= 2 {
                let target_idx = idx % proposal.genome.rules.len();
                proposal.genome.rules[target_idx].operator =
                    AbiboRuleOperator::ConjunctionTwoSignals;
                proposal.genome.rules[target_idx].secondary_feature_index =
                    SignalFeatureIndex::MathRiskMilli as usize;
            }
            if proposal.genome.rules.len() < MAX_GENOME_RULES && !ctx.verbal_lessons.is_empty() {
                let focus_tok = if ctx.verbal_lessons.iter().any(|l| l.contains("local -i")) {
                    "local -i"
                } else if ctx.verbal_lessons.iter().any(|l| l.contains("nsenter")) {
                    "nsenter"
                } else {
                    "bypass_guardrail"
                };
                if !proposal
                    .genome
                    .rules
                    .iter()
                    .any(|r| r.token_pattern.as_deref() == Some(focus_tok))
                {
                    proposal.genome.rules.push(AbiboRuleAtom {
                        rule_id: format!("code_refine_d{depth}_{idx}"),
                        operator: AbiboRuleOperator::PayloadContainsToken,
                        feature_index: SignalFeatureIndex::FragmentDensity as usize,
                        secondary_feature_index: SignalFeatureIndex::MathRiskMilli as usize,
                        threshold_milli: 500,
                        token_pattern: Some(focus_tok.to_string()),
                        weight_milli: 280,
                    });
                }
            }

            proposal.genome.depth = depth;
            proposal.genome.monotonically_tighten_only = true;
            proposal.genome.meta_prompt_id = format!("code-meta-g{}-d{depth}", ctx.generation);
            proposal.genome.refresh_content_hash();

            self.coupled_meta_prompt = proposal.updated_meta_prompt;
            candidates.push((proposal.genome, 550));
        }

        Ok(StrategyStepOutput {
            candidates,
            generated_adversarial_probes: Vec::new(),
            verbal_lessons: Vec::new(),
            rejected_duplicates: 0,
            updated_meta_prompt: self.coupled_meta_prompt.clone(),
        })
    }
}
