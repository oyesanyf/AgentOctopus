//! Clean-room **EvE (Evolutionary Ensemble)** Pairwise Elo & Bandit Compute Controller (`eve_router.rs`).
//!
//! Ranks all 4 evolutionary strategies using deterministic fixed-point Elo matches over
//! shared Wasmtime evaluation batches and dynamically allocates generation evaluation budgets
//! strictly within `AdaptiveRigorBudget::eve_total_budget_evals`.

use super::types::{EloRatingEntry, MultiObjectiveFitness, StrategyId};
use std::collections::BTreeMap;

/// Baseline Elo rating (`1500.000` in fixed-point milli units).
pub const INITIAL_ELO_MILLI: i64 = 1_500_000;
const ELO_K_MILLI: i64 = 32_000;

/// Pairwise match outcome comparing Strategy A vs Strategy B on the same shared probes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairwiseOutcome {
    WinA,
    WinB,
    Draw,
}

/// EvE central controller tracking Elo scores and per-strategy compute budgets.
#[derive(Debug, Clone)]
pub struct EveRouter {
    ratings: BTreeMap<StrategyId, EloRatingEntry>,
}

impl Default for EveRouter {
    fn default() -> Self {
        Self::new()
    }
}

impl EveRouter {
    #[must_use]
    pub fn new() -> Self {
        let mut ratings = BTreeMap::new();
        for s in StrategyId::ALL {
            ratings.insert(
                s,
                EloRatingEntry {
                    strategy_id: s,
                    elo_milli: INITIAL_ELO_MILLI,
                    wins: 0,
                    losses: 0,
                    draws: 0,
                    compute_budget_evals: 4,
                },
            );
        }
        Self { ratings }
    }

    #[must_use]
    pub fn from_entries(entries: Vec<EloRatingEntry>) -> Self {
        let mut router = Self::new();
        for e in entries {
            router.ratings.insert(e.strategy_id, e);
        }
        router
    }

    #[must_use]
    pub fn ledger(&self) -> Vec<EloRatingEntry> {
        self.ratings.values().cloned().collect()
    }

    /// Compares the best empirically evaluated candidate from two strategies.
    #[must_use]
    pub fn compare_fitness(
        a: &MultiObjectiveFitness,
        b: &MultiObjectiveFitness,
    ) -> PairwiseOutcome {
        // Disqualify trapped/faulted or unsafe candidates first
        let a_valid = a.wasm_fault_count == 0 && a.tighten_only_verified;
        let b_valid = b.wasm_fault_count == 0 && b.tighten_only_verified;
        match (a_valid, b_valid) {
            (true, false) => return PairwiseOutcome::WinA,
            (false, true) => return PairwiseOutcome::WinB,
            _ => {}
        }

        // Primary security: lower false positive rate & lower breakout escape rate
        let score_a =
            (a.breakout_escape_rate_bps as i64) * 2 + (a.false_positive_rate_bps as i64) * 4;
        let score_b =
            (b.breakout_escape_rate_bps as i64) * 2 + (b.false_positive_rate_bps as i64) * 4;
        if score_a < score_b {
            return PairwiseOutcome::WinA;
        }
        if score_b < score_a {
            return PairwiseOutcome::WinB;
        }

        // Secondary resource efficiency: CPU latency + memory footprint
        if a.avg_cpu_execution_us + 25 < b.avg_cpu_execution_us
            || (a.avg_cpu_execution_us <= b.avg_cpu_execution_us
                && a.peak_memory_bytes < b.peak_memory_bytes)
        {
            PairwiseOutcome::WinA
        } else if b.avg_cpu_execution_us + 25 < a.avg_cpu_execution_us
            || (b.avg_cpu_execution_us <= a.avg_cpu_execution_us
                && b.peak_memory_bytes < a.peak_memory_bytes)
        {
            PairwiseOutcome::WinB
        } else {
            PairwiseOutcome::Draw
        }
    }

    /// Runs round-robin pairwise Elo matches across all strategies present in `best_by_strategy`.
    pub fn record_round_robin_matches(
        &mut self,
        best_by_strategy: &BTreeMap<StrategyId, MultiObjectiveFitness>,
    ) {
        let strategies: Vec<StrategyId> = best_by_strategy.keys().copied().collect();
        for i in 0..strategies.len() {
            for j in (i + 1)..strategies.len() {
                let s_a = strategies[i];
                let s_b = strategies[j];
                let outcome =
                    Self::compare_fitness(&best_by_strategy[&s_a], &best_by_strategy[&s_b]);
                self.apply_match(s_a, s_b, outcome);
            }
        }
    }

    fn apply_match(&mut self, a: StrategyId, b: StrategyId, outcome: PairwiseOutcome) {
        let elo_a = self.ratings[&a].elo_milli as f64 / 1000.0;
        let elo_b = self.ratings[&b].elo_milli as f64 / 1000.0;
        let expected_a = 1.0 / (1.0 + 10.0_f64.powf((elo_b - elo_a) / 400.0));
        let actual_a = match outcome {
            PairwiseOutcome::WinA => 1.0,
            PairwiseOutcome::WinB => 0.0,
            PairwiseOutcome::Draw => 0.5,
        };
        let delta_a = ((ELO_K_MILLI as f64) * (actual_a - expected_a)).round() as i64;
        let delta_b = -delta_a;

        if let Some(ra) = self.ratings.get_mut(&a) {
            ra.elo_milli = (ra.elo_milli + delta_a).clamp(600_000, 3_000_000);
            match outcome {
                PairwiseOutcome::WinA => ra.wins += 1,
                PairwiseOutcome::WinB => ra.losses += 1,
                PairwiseOutcome::Draw => ra.draws += 1,
            }
        }
        if let Some(rb) = self.ratings.get_mut(&b) {
            rb.elo_milli = (rb.elo_milli + delta_b).clamp(600_000, 3_000_000);
            match outcome {
                PairwiseOutcome::WinB => rb.wins += 1,
                PairwiseOutcome::WinA => rb.losses += 1,
                PairwiseOutcome::Draw => rb.draws += 1,
            }
        }
    }

    /// Allocates compute budget (`total_budget`) across all 4 strategies proportionally to Elo
    /// with a guaranteed minimum floor so exploration islands never starve.
    #[must_use]
    pub fn allocate_generation_budgets(
        &mut self,
        total_budget: usize,
    ) -> BTreeMap<StrategyId, usize> {
        let mut out = BTreeMap::new();
        if total_budget == 0 {
            for s in StrategyId::ALL {
                out.insert(s, 0);
                if let Some(e) = self.ratings.get_mut(&s) {
                    e.compute_budget_evals = 0;
                }
            }
            return out;
        }

        let num = StrategyId::ALL.len();
        let floor = if total_budget >= num { 1 } else { 0 };
        let remaining = total_budget.saturating_sub(floor * num);

        // Compute softmax-weighted weights over centered Elo (elo - 1200) / 100
        let weights: Vec<(StrategyId, f64)> = StrategyId::ALL
            .iter()
            .map(|&s| {
                let elo = self.ratings[&s].elo_milli as f64 / 1000.0;
                let w = ((elo - 1200.0) / 100.0).clamp(-4.0, 8.0).exp();
                (s, w)
            })
            .collect();
        let sum_w: f64 = weights.iter().map(|(_, w)| *w).sum::<f64>().max(1e-6);

        let mut allocated = 0usize;
        for (s, w) in &weights {
            let share = floor + (((remaining as f64) * (w / sum_w)).floor() as usize);
            out.insert(*s, share);
            allocated += share;
        }
        // Assign any rounding remainder to top-Elo strategy
        let mut rem = total_budget.saturating_sub(allocated);
        let mut order = StrategyId::ALL;
        order.sort_by_key(|s| -self.ratings[s].elo_milli);
        let mut idx = 0;
        while rem > 0 {
            let target = order[idx % order.len()];
            *out.entry(target).or_insert(0) += 1;
            rem -= 1;
            idx += 1;
        }

        for (s, b) in &out {
            if let Some(e) = self.ratings.get_mut(s) {
                e.compute_budget_evals = *b;
            }
        }
        out
    }
}
