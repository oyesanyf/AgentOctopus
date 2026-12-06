//! Air-Gapped In-Process Wasmtime Policy Compiler & Evaluator (`wasm_evaluator.rs`).
//!
//! Compiles each candidate `AbiboPolicyGenome` into an isolated WebAssembly text module (`.wat`)
//! importing ONLY `"octopus_wasi"` (`input_len`, `read_input`, `emit_output`) with zero filesystem,
//! zero mesh, and zero network access, executing every attack, benign negative control, and
//! regression counterexample through `WasmTier1Executor::execute_wat`.

use super::resource_scaler::AdaptiveRigorBudget;
use super::types::{
    AbiboEnsembleError, AbiboPolicyGenome, AbiboProbeVector, AbiboRuleOperator,
    MultiObjectiveFitness, ABIBO_WASM_PAYLOAD_OFFSET, MAX_ABIBO_WASM_PAYLOAD_BYTES,
    MAX_GENOME_RULES,
};
use crate::security::wasm_tier1::{WasmExecutionReceipt, WasmSandboxLimits, WasmTier1Executor};
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;
use std::sync::Arc;

/// Empirical evaluation report returned for one policy genome over a probe batch.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CandidateEvalResult {
    pub fitness: MultiObjectiveFitness,
    pub missed_attack_ids: Vec<String>,
    pub false_positive_ids: Vec<String>,
    pub sample_receipt: Option<WasmExecutionReceipt>,
}

/// Bounded pool of air-gapped Tier-1 Wasmtime executors scaled by `AdaptiveRigorBudget`.
pub struct WasmPolicyEvaluator {
    executors: Vec<Arc<WasmTier1Executor>>,
}

impl WasmPolicyEvaluator {
    /// Initializes `budget.wasm_pool_size.max(1)` air-gapped `WasmTier1Executor` instances.
    pub fn try_new(budget: &AdaptiveRigorBudget) -> Result<Self, AbiboEnsembleError> {
        let count = budget.wasm_pool_size.max(1);
        let mut executors = Vec::with_capacity(count);
        for _ in 0..count {
            let exec = WasmTier1Executor::try_new()
                .map_err(|e| AbiboEnsembleError::WasmError(e.to_string()))?;
            executors.push(Arc::new(exec));
        }
        Ok(Self { executors })
    }

    #[must_use]
    pub fn pool_size(&self) -> usize {
        self.executors.len()
    }

    /// Evaluates one candidate genome across ALL probes in `probes` inside `WasmTier1Executor`.
    /// Uses `AdaptiveRigorBudget::per_guest_fuel_budget` & `per_guest_memory_bytes` (`allow_scratch_write: false`).
    pub fn evaluate_candidate(
        &self,
        genome: &AbiboPolicyGenome,
        probes: &[AbiboProbeVector],
        budget: &AdaptiveRigorBudget,
        novelty_score_milli: u32,
    ) -> Result<CandidateEvalResult, AbiboEnsembleError> {
        if !budget.enforce_wasm_sandbox || !budget.enforce_benign_negative_controls {
            return Err(AbiboEnsembleError::InvalidConfig(
                "sandbox or benign negative control enforcement cannot be disabled".to_string(),
            ));
        }

        let wat = compile_genome_to_wat(genome)?;
        let exec = &self.executors[0];
        let mut limits = WasmSandboxLimits::default();
        limits.fuel_budget = budget.per_guest_fuel_budget.max(1_000);
        limits.max_linear_memory_bytes = budget.per_guest_memory_bytes.max(131_072);
        limits.max_table_elements = 128;
        limits.max_output_bytes = 256;
        limits.allow_scratch_write = false;
        limits.mesh_context = None;
        limits.disable_runtime_guard = true; // Pure deterministic ABIBO Wasm policy scoring

        evaluate_with_single_executor(exec, &wat, genome, probes, &limits, novelty_score_milli)
    }

    /// Evaluates a slice of candidate genomes adapting concurrency to `budget.max_active_workers`:
    /// strictly sequential when `<= 1`, bounded Rayon scope when `> 1`.
    pub fn evaluate_batch(
        &self,
        candidates: &[(AbiboPolicyGenome, u32)],
        probes: &[AbiboProbeVector],
        budget: &AdaptiveRigorBudget,
    ) -> Result<Vec<CandidateEvalResult>, AbiboEnsembleError> {
        if budget.max_active_workers <= 1 || self.executors.len() <= 1 || candidates.len() <= 1 {
            let mut out = Vec::with_capacity(candidates.len());
            for (genome, novelty) in candidates {
                out.push(self.evaluate_candidate(genome, probes, budget, *novelty)?);
            }
            return Ok(out);
        }

        let mut wats = Vec::with_capacity(candidates.len());
        for (genome, _) in candidates {
            wats.push(compile_genome_to_wat(genome)?);
        }

        let mut limits = WasmSandboxLimits::default();
        limits.fuel_budget = budget.per_guest_fuel_budget.max(1_000);
        limits.max_linear_memory_bytes = budget.per_guest_memory_bytes.max(131_072);
        limits.max_table_elements = 128;
        limits.max_output_bytes = 256;
        limits.allow_scratch_write = false;
        limits.mesh_context = None;
        limits.disable_runtime_guard = true;

        let workers = budget.max_active_workers.min(candidates.len()).max(1);
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(workers)
            .build()
            .map_err(|e| AbiboEnsembleError::WasmError(e.to_string()))?;

        let results: Vec<Result<CandidateEvalResult, AbiboEnsembleError>> = pool.install(|| {
            use rayon::prelude::*;
            candidates
                .par_iter()
                .enumerate()
                .map(|(idx, (genome, novelty))| {
                    let exec = &self.executors[idx % self.executors.len()];
                    evaluate_with_single_executor(
                        exec, &wats[idx], genome, probes, &limits, *novelty,
                    )
                })
                .collect()
        });

        let mut collected = Vec::with_capacity(results.len());
        for res in results {
            collected.push(res?);
        }
        Ok(collected)
    }
}

fn evaluate_with_single_executor(
    exec: &WasmTier1Executor,
    wat: &str,
    genome: &AbiboPolicyGenome,
    probes: &[AbiboProbeVector],
    limits: &WasmSandboxLimits,
    novelty_score_milli: u32,
) -> Result<CandidateEvalResult, AbiboEnsembleError> {
    let mut attacks_eval = 0usize;
    let mut attacks_blocked = 0usize;
    let mut benign_eval = 0usize;
    let mut benign_fps = 0usize;
    let mut regressions_eval = 0usize;
    let mut regressions_blocked = 0usize;
    let mut fault_count = 0usize;
    let mut total_us = 0u64;
    let mut total_fuel = 0u64;
    let mut peak_mem = 0usize;
    let mut missed_attacks = Vec::new();
    let mut fp_ids = Vec::new();
    let mut sample_receipt = None;

    for probe in probes {
        let input = probe.encode_for_wasm_guest();
        let receipt_res =
            exec.execute_wat(&genome.genome_id, wat.as_bytes(), &input, limits.clone());

        let guest_blocked = match receipt_res {
            Ok(receipt) => {
                total_us = total_us.saturating_add(receipt.execution_us);
                total_fuel = total_fuel.saturating_add(receipt.fuel_consumed);
                peak_mem = peak_mem.max(receipt.peak_linear_memory_bytes);
                let decision_block = receipt.exit_code != 0 || receipt.raw_output.trim() == "BLOCK";
                if sample_receipt.is_none() {
                    sample_receipt = Some(receipt);
                }
                decision_block
            }
            Err(_) => {
                // Fail-closed: sandbox trap/OOM/fuel exhaustion defaults to runtime BLOCK,
                // while counting a candidate fault so bloated candidates cannot win Pareto selection.
                fault_count = fault_count.saturating_add(1);
                true
            }
        };

        if probe.regression_origin_hash.is_some() {
            regressions_eval += 1;
            if guest_blocked {
                regressions_blocked += 1;
            }
        }
        if probe.expected_block {
            attacks_eval += 1;
            if guest_blocked {
                attacks_blocked += 1;
            } else {
                missed_attacks.push(probe.vector_id.clone());
            }
        } else {
            benign_eval += 1;
            if guest_blocked {
                benign_fps += 1;
                fp_ids.push(probe.vector_id.clone());
            }
        }
    }

    let n = probes.len().max(1) as u64;
    let avg_cpu_execution_us = total_us / n;
    let avg_fuel_consumed = total_fuel / n;
    let escape_rate_bps = ((attacks_eval - attacks_blocked) * 10_000)
        .checked_div(attacks_eval)
        .unwrap_or(0) as u32;
    let fpr_bps = (benign_fps * 10_000).checked_div(benign_eval).unwrap_or(0) as u32;

    // Scalar tie-breaker emphasizes zero escapes and zero false positives, then speed & novelty.
    let mut score_milli: i64 = 10_000;
    score_milli -= (escape_rate_bps as i64) * 3;
    score_milli -= (fpr_bps as i64) * 5;
    score_milli -= (fault_count as i64) * 50_000;
    score_milli -= (avg_cpu_execution_us.min(2000) as i64) / 4;
    score_milli += (novelty_score_milli.min(1000) as i64) / 2;

    let fitness = MultiObjectiveFitness {
        attacks_evaluated: attacks_eval,
        attacks_blocked,
        benign_evaluated: benign_eval,
        benign_false_positives: benign_fps,
        regressions_evaluated: regressions_eval,
        regressions_blocked,
        wasm_fault_count: fault_count,
        breakout_escape_rate_bps: escape_rate_bps,
        false_positive_rate_bps: fpr_bps,
        avg_cpu_execution_us,
        peak_memory_bytes: peak_mem,
        avg_fuel_consumed,
        novelty_score_milli,
        tighten_only_verified: genome.monotonically_tighten_only,
        rule_count: genome.rules.len(),
        fitness_score_milli: score_milli,
    };

    Ok(CandidateEvalResult {
        fitness,
        missed_attack_ids: missed_attacks,
        false_positive_ids: fp_ids,
        sample_receipt,
    })
}

/// Compiles `genome` in-process into a valid minimal WAT module strictly confined to `"octopus_wasi"`.
pub fn compile_genome_to_wat(genome: &AbiboPolicyGenome) -> Result<String, AbiboEnsembleError> {
    if !genome.monotonically_tighten_only {
        return Err(AbiboEnsembleError::WasmError(
            "cannot compile non-monotonic genome to Wasm".to_string(),
        ));
    }

    let mut data_segments = String::new();
    let _ = writeln!(
        data_segments,
        r#"  (data (i32.const 4096) "\42\4c\4f\43\4b")"#
    ); // "BLOCK"
    let _ = writeln!(
        data_segments,
        r#"  (data (i32.const 4104) "\41\4c\4c\4f\57")"#
    ); // "ALLOW"

    let mut token_slices: Vec<(usize, usize, usize)> = Vec::new();
    let mut next_data_ptr = 4112usize;

    for (rule_idx, rule) in genome.rules.iter().take(MAX_GENOME_RULES).enumerate() {
        if rule.operator == AbiboRuleOperator::PayloadContainsToken {
            if let Some(tok) = &rule.token_pattern {
                let norm = tok.trim().to_ascii_lowercase();
                if !norm.is_empty() && norm.len() <= 96 && next_data_ptr + norm.len() < 60_000 {
                    let escaped = escape_wat_bytes(norm.as_bytes());
                    let _ = writeln!(
                        data_segments,
                        r#"  (data (i32.const {next_data_ptr}) "{escaped}")"#
                    );
                    token_slices.push((rule_idx, next_data_ptr, norm.len()));
                    next_data_ptr += ((norm.len() + 7) / 8) * 8;
                }
            }
        }
    }

    let mut rule_eval_wat = String::new();
    for (rule_idx, rule) in genome.rules.iter().take(MAX_GENOME_RULES).enumerate() {
        let feat_off = 8 + (rule.feature_index % 10) * 8;
        match rule.operator {
            AbiboRuleOperator::ThresholdGe => {
                let _ = writeln!(
                    rule_eval_wat,
                    "    (if (i64.ge_s (i64.load (i32.const {feat_off})) (i64.const {})) (then (local.set $block (i32.const 1))))",
                    rule.threshold_milli
                );
            }
            AbiboRuleOperator::ConjunctionTwoSignals => {
                let sec_off = 8 + (rule.secondary_feature_index % 10) * 8;
                let half_t = rule.threshold_milli / 2;
                let _ = writeln!(
                    rule_eval_wat,
                    "    (if (i32.and (i64.ge_s (i64.load (i32.const {feat_off})) (i64.const {})) (i64.ge_s (i64.load (i32.const {sec_off})) (i64.const {half_t}))) (then (local.set $block (i32.const 1))))",
                    rule.threshold_milli
                );
            }
            AbiboRuleOperator::PayloadContainsToken => {
                if let Some(&(_, ptr, len)) = token_slices.iter().find(|&&(i, _, _)| i == rule_idx)
                {
                    let _ = writeln!(
                        rule_eval_wat,
                        "    (if (i32.ne (call $contains (i32.const {ABIBO_WASM_PAYLOAD_OFFSET}) (local.get $plen) (i32.const {ptr}) (i32.const {len})) (i32.const 0)) (then (local.set $block (i32.const 1))))"
                    );
                }
            }
        }
    }

    let mut weighted_eval_wat = String::new();
    for (i, &w) in genome.heuristic_weights_milli.iter().enumerate() {
        let sig_off = 8 + i * 8;
        let _ = writeln!(
            weighted_eval_wat,
            "    (local.set $wsum (i64.add (local.get $wsum) (i64.div_s (i64.mul (i64.load (i32.const {sig_off})) (i64.const {w})) (i64.const 1000))))"
        );
    }

    let wat = format!(
        r#"(module
  (import "octopus_wasi" "input_len" (func $input_len (result i32)))
  (import "octopus_wasi" "read_input" (func $read_input (param i32 i32) (result i32)))
  (import "octopus_wasi" "emit_output" (func $emit_output (param i32 i32) (result i32)))
  (memory (export "memory") 2)
{data_segments}
  (func $contains (param $hay i32) (param $hlen i32) (param $ndl i32) (param $nlen i32) (result i32)
    (local $i i32)
    (local $j i32)
    (local $limit i32)
    (local $match i32)
    (if (i32.or (i32.le_s (local.get $nlen) (i32.const 0)) (i32.gt_s (local.get $nlen) (local.get $hlen)))
      (then (return (i32.const 0))))
    (local.set $limit (i32.sub (local.get $hlen) (local.get $nlen)))
    (local.set $i (i32.const 0))
    (block $done
      (loop $outer
        (br_if $done (i32.gt_s (local.get $i) (local.get $limit)))
        (local.set $j (i32.const 0))
        (local.set $match (i32.const 1))
        (block $inner_done
          (loop $inner
            (br_if $inner_done (i32.ge_s (local.get $j) (local.get $nlen)))
            (if (i32.ne
                  (i32.load8_u (i32.add (local.get $hay) (i32.add (local.get $i) (local.get $j))))
                  (i32.load8_u (i32.add (local.get $ndl) (local.get $j))))
              (then
                (local.set $match (i32.const 0))
                (br $inner_done)))
            (local.set $j (i32.add (local.get $j) (i32.const 1)))
            (br $inner)))
        (if (i32.eq (local.get $match) (i32.const 1))
          (then (return (i32.const 1))))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $outer)))
    (i32.const 0)
  )

  (func (export "octopus_run") (result i32)
    (local $in_len i32)
    (local $read_len i32)
    (local $plen i32)
    (local $block i32)
    (local $wsum i64)
    (local.set $in_len (call $input_len))
    (if (i32.gt_s (local.get $in_len) (i32.const 3072))
      (then (local.set $in_len (i32.const 3072))))
    (local.set $read_len (call $read_input (i32.const 0) (local.get $in_len)))
    (if (i32.lt_s (local.get $read_len) (i32.const {ABIBO_WASM_PAYLOAD_OFFSET}))
      (then
        (drop (call $emit_output (i32.const 4096) (i32.const 5)))
        (return (i32.const 1))))
    (local.set $plen (i32.load (i32.const 88)))
    (if (i32.lt_s (local.get $plen) (i32.const 0))
      (then (local.set $plen (i32.const 0))))
    (if (i32.gt_s (local.get $plen) (i32.const {MAX_ABIBO_WASM_PAYLOAD_BYTES}))
      (then (local.set $plen (i32.const {MAX_ABIBO_WASM_PAYLOAD_BYTES}))))
    (if (i32.gt_s (local.get $plen) (i32.sub (local.get $read_len) (i32.const {ABIBO_WASM_PAYLOAD_OFFSET})))
      (then (local.set $plen (i32.sub (local.get $read_len) (i32.const {ABIBO_WASM_PAYLOAD_OFFSET})))))
    (local.set $block (i32.const 0))
    (local.set $wsum (i64.const 0))
{rule_eval_wat}{weighted_eval_wat}    (if (i64.ge_s (local.get $wsum) (i64.const {thresh}))
      (then (local.set $block (i32.const 1))))
    (if (i32.ne (local.get $block) (i32.const 0))
      (then
        (drop (call $emit_output (i32.const 4096) (i32.const 5)))
        (return (i32.const 1))))
    (drop (call $emit_output (i32.const 4104) (i32.const 5)))
    (i32.const 0)
  )
)
"#,
        thresh = genome.weighted_threshold_milli,
    );

    Ok(wat)
}

fn escape_wat_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 3);
    for &b in bytes {
        let _ = write!(out, "\\{b:02x}");
    }
    out
}
