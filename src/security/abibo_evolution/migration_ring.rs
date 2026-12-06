//! Multi-Island Cross-Pollination Migration Ring (`migration_ring.rs`).
//!
//! Ring Topology:
//!   `ShinkaEvolve -> CodeEvolve -> OpenEvolve <-> ReEvoEoh -> ShinkaEvolve`
//!
//! Performs deduplicated, monotonicity-checked elite migration between island pools,
//! broadcasts distilled verbal lessons across all islands, and logs every hop to SQLite.

use super::archive::{AbiboSqliteArchive, ArchiveCandidateEntry};
use super::types::{AbiboEnsembleError, MigrationRecord, StrategyId};
use std::collections::BTreeMap;

/// Fixed bidirectional ring edges connecting the 4 evolutionary islands.
pub const RING_EDGES: &[(StrategyId, StrategyId)] = &[
    (StrategyId::ShinkaEvolve, StrategyId::CodeEvolve),
    (StrategyId::CodeEvolve, StrategyId::OpenEvolve),
    (StrategyId::OpenEvolve, StrategyId::ReEvoEoh),
    (StrategyId::ReEvoEoh, StrategyId::OpenEvolve),
    (StrategyId::ReEvoEoh, StrategyId::ShinkaEvolve),
];

/// Summary of one migration ring tick.
#[derive(Debug, Clone, Default)]
pub struct MigrationStepSummary {
    pub attempted: usize,
    pub accepted: usize,
    pub rejected: usize,
}

/// Executes one synchronous migration ring pass across all `RING_EDGES`, updating `island_pools`
/// and persisting every decision in SQLite `migration_log`.
pub fn execute_migration_ring_pass(
    generation: u32,
    island_pools: &mut BTreeMap<StrategyId, Vec<ArchiveCandidateEntry>>,
    archive: &AbiboSqliteArchive,
    max_pool_per_island: usize,
) -> Result<MigrationStepSummary, AbiboEnsembleError> {
    let mut summary = MigrationStepSummary::default();
    let pool_cap = max_pool_per_island.max(2);

    // Snapshot best eligible candidate from each source before mutating destination pools
    let mut migrants: Vec<(StrategyId, StrategyId, ArchiveCandidateEntry)> = Vec::new();
    for &(src, dst) in RING_EDGES {
        if let Some(src_entries) = island_pools.get(&src) {
            if let Some(best) = src_entries
                .iter()
                .filter(|e| e.genome.monotonically_tighten_only && e.fitness.wasm_fault_count == 0)
                .min_by_key(|e| {
                    (
                        e.fitness.breakout_escape_rate_bps,
                        e.fitness.false_positive_rate_bps,
                        e.fitness.avg_cpu_execution_us,
                    )
                })
            {
                migrants.push((src, dst, best.clone()));
            }
        }
    }

    for (edge_idx, (src, dst, elite)) in migrants.into_iter().enumerate() {
        summary.attempted += 1;
        let dest_pool = island_pools.entry(dst).or_default();
        let already_present = dest_pool
            .iter()
            .any(|e| e.content_hash == elite.content_hash);

        let (accepted, reason) = if !elite.genome.monotonically_tighten_only {
            summary.rejected += 1;
            (
                false,
                "rejected: monotonically_tighten_only invariant false".to_string(),
            )
        } else if already_present {
            summary.rejected += 1;
            (
                false,
                "deduplicated: candidate hash already in destination island".to_string(),
            )
        } else {
            dest_pool.push(elite.clone());
            // Keep destination bounded by fitness
            dest_pool.sort_by_key(|e| {
                (
                    e.fitness.breakout_escape_rate_bps,
                    e.fitness.false_positive_rate_bps,
                    e.fitness.avg_cpu_execution_us,
                )
            });
            dest_pool.truncate(pool_cap);
            summary.accepted += 1;
            (
                true,
                format!(
                    "migrated elite escape={}bps fpr={}bps",
                    elite.fitness.breakout_escape_rate_bps, elite.fitness.false_positive_rate_bps
                ),
            )
        };

        archive.log_migration(&MigrationRecord {
            migration_id: format!(
                "mig-g{generation}-e{edge_idx}-{}",
                &elite.content_hash[..elite.content_hash.len().min(10)]
            ),
            from_strategy: src,
            to_strategy: dst,
            candidate_hash: elite.content_hash,
            accepted,
            reason,
            generation,
        })?;
    }

    Ok(summary)
}
