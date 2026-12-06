//! Transactional SQLite MAP-Elites & Pareto Archive (`archive.rs`).
//!
//! Stores every evaluated policy genome, lineage (`parent_hash`, `content_hash`),
//! behavioral cell (`latency_bucket-memory_bucket-complexity_bucket`), ReEvo verbal lessons,
//! Lean counterexample regressions, EvE pairwise Elo ratings, and migration logs.
//! Enforces strict symlink rejection and adaptive `PRAGMA cache_size` / working-set eviction.

use super::types::{
    AbiboEnsembleError, AbiboPolicyGenome, AbiboProbeVector, EloRatingEntry, MigrationRecord,
    MultiObjectiveFitness, StrategyId, VerbalLesson,
};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

/// Stored candidate archive row returned by queries and API views.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchiveCandidateEntry {
    pub content_hash: String,
    pub parent_hash: Option<String>,
    pub strategy_origin: StrategyId,
    pub generation: u32,
    pub depth: u32,
    pub behavior_cell: String,
    pub is_pareto_optimal: bool,
    pub lean_status: String,
    pub genome: AbiboPolicyGenome,
    pub fitness: MultiObjectiveFitness,
}

/// Thread-safe transactional SQLite archive backing the shared evolutionary bus.
pub struct AbiboSqliteArchive {
    conn: Mutex<Connection>,
    working_set_cap: usize,
}

impl AbiboSqliteArchive {
    /// Opens an in-memory SQLite archive configured for low-RAM or high-RAM cache bounds.
    pub fn open_in_memory(
        sqlite_cache_kib: i32,
        working_set_cap: usize,
    ) -> Result<Self, AbiboEnsembleError> {
        let conn = Connection::open_in_memory()
            .map_err(|e| AbiboEnsembleError::ArchiveError(e.to_string()))?;
        Self::init_conn(conn, sqlite_cache_kib, working_set_cap, false)
    }

    /// Opens a file-backed SQLite archive after verifying NO symlink/junction exists in the path.
    pub fn open_file(
        path: &Path,
        sqlite_cache_kib: i32,
        working_set_cap: usize,
    ) -> Result<Self, AbiboEnsembleError> {
        verify_non_symlink_db_path(path)?;
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() && !parent.exists() {
                fs::create_dir_all(parent)
                    .map_err(|e| AbiboEnsembleError::ArchiveError(e.to_string()))?;
            }
        }
        let conn =
            Connection::open(path).map_err(|e| AbiboEnsembleError::ArchiveError(e.to_string()))?;
        Self::init_conn(conn, sqlite_cache_kib, working_set_cap, true)
    }

    fn init_conn(
        conn: Connection,
        sqlite_cache_kib: i32,
        working_set_cap: usize,
        is_file: bool,
    ) -> Result<Self, AbiboEnsembleError> {
        let bounded_cache = sqlite_cache_kib.clamp(512, 131_072);
        conn.execute_batch(&format!("PRAGMA cache_size = -{bounded_cache};"))
            .map_err(|e| AbiboEnsembleError::ArchiveError(e.to_string()))?;
        if is_file {
            let _ = conn.execute_batch("PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL;");
        }

        const DDL: &str = r#"
        CREATE TABLE IF NOT EXISTS archive_candidates (
            content_hash TEXT PRIMARY KEY,
            parent_hash TEXT,
            strategy_origin TEXT NOT NULL,
            generation INTEGER NOT NULL,
            depth INTEGER NOT NULL,
            genome_json TEXT NOT NULL,
            fitness_json TEXT NOT NULL,
            fitness_score_milli INTEGER NOT NULL,
            escape_bps INTEGER NOT NULL,
            fpr_bps INTEGER NOT NULL,
            behavior_cell TEXT NOT NULL,
            is_pareto_optimal INTEGER NOT NULL DEFAULT 0,
            lean_status TEXT NOT NULL DEFAULT 'pending',
            created_at INTEGER NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_archive_cell
            ON archive_candidates(behavior_cell, is_pareto_optimal, fitness_score_milli);

        CREATE TABLE IF NOT EXISTS verbal_lessons (
            lesson_id TEXT PRIMARY KEY,
            source_strategy TEXT NOT NULL,
            failed_candidate_hash TEXT NOT NULL,
            failure_mode TEXT NOT NULL,
            lesson_text TEXT NOT NULL,
            applied_count INTEGER NOT NULL DEFAULT 0,
            created_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS regression_vectors (
            vector_id TEXT PRIMARY KEY,
            origin TEXT NOT NULL,
            vector_json TEXT NOT NULL,
            created_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS elo_ratings (
            strategy_id TEXT PRIMARY KEY,
            elo_milli INTEGER NOT NULL,
            wins INTEGER NOT NULL,
            losses INTEGER NOT NULL,
            draws INTEGER NOT NULL,
            compute_budget_evals INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS migration_log (
            migration_id TEXT PRIMARY KEY,
            from_strategy TEXT NOT NULL,
            to_strategy TEXT NOT NULL,
            candidate_hash TEXT NOT NULL,
            accepted INTEGER NOT NULL,
            reason TEXT NOT NULL,
            generation INTEGER NOT NULL
        );
        "#;

        conn.execute_batch(DDL)
            .map_err(|e| AbiboEnsembleError::ArchiveError(e.to_string()))?;

        // Initialize baseline EvE Elo ledger for all 4 strategies idempotently
        for strat in StrategyId::ALL {
            conn.execute(
                "INSERT OR IGNORE INTO elo_ratings (strategy_id, elo_milli, wins, losses, draws, compute_budget_evals) VALUES (?, 1500000, 0, 0, 0, 4)",
                params![strat.as_str()],
            )
            .map_err(|e| AbiboEnsembleError::ArchiveError(e.to_string()))?;
        }

        Ok(Self {
            conn: Mutex::new(conn),
            working_set_cap: working_set_cap.max(16),
        })
    }

    /// Inserts or updates a candidate in a single ACID transaction, maintaining MAP-Elites cells
    /// and bounded working-set eviction without touching Pareto elites or regressions.
    pub fn record_candidate(
        &self,
        genome: &AbiboPolicyGenome,
        fitness: &MultiObjectiveFitness,
        is_pareto_optimal: bool,
        lean_status: &str,
    ) -> Result<(), AbiboEnsembleError> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| AbiboEnsembleError::ArchiveError("archive lock poisoned".to_string()))?;
        let tx = conn
            .transaction()
            .map_err(|e| AbiboEnsembleError::ArchiveError(e.to_string()))?;

        let genome_json = serde_json::to_string(genome)
            .map_err(|e| AbiboEnsembleError::ArchiveError(e.to_string()))?;
        let fitness_json = serde_json::to_string(fitness)
            .map_err(|e| AbiboEnsembleError::ArchiveError(e.to_string()))?;
        let cell = fitness.map_elites_cell().key();
        let now = unix_now();

        tx.execute(
            "INSERT INTO archive_candidates \
             (content_hash, parent_hash, strategy_origin, generation, depth, genome_json, \
              fitness_json, fitness_score_milli, escape_bps, fpr_bps, behavior_cell, \
              is_pareto_optimal, lean_status, created_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
             ON CONFLICT(content_hash) DO UPDATE SET \
               fitness_json = excluded.fitness_json, \
               fitness_score_milli = excluded.fitness_score_milli, \
               escape_bps = excluded.escape_bps, \
               fpr_bps = excluded.fpr_bps, \
               is_pareto_optimal = MAX(archive_candidates.is_pareto_optimal, excluded.is_pareto_optimal), \
               lean_status = excluded.lean_status",
            params![
                genome.content_hash,
                genome.parent_hash,
                genome.strategy_origin.as_str(),
                genome.generation as i64,
                genome.depth as i64,
                genome_json,
                fitness_json,
                fitness.fitness_score_milli,
                fitness.breakout_escape_rate_bps as i64,
                fitness.false_positive_rate_bps as i64,
                cell,
                if is_pareto_optimal { 1i64 } else { 0i64 },
                lean_status,
                now as i64,
            ],
        )
        .map_err(|e| AbiboEnsembleError::ArchiveError(e.to_string()))?;

        // Enforce working-set cap on dominated non-Pareto rows only
        let total: i64 = tx
            .query_row("SELECT COUNT(*) FROM archive_candidates", [], |r| r.get(0))
            .map_err(|e| AbiboEnsembleError::ArchiveError(e.to_string()))?;
        if total as usize > self.working_set_cap {
            let excess = total as usize - self.working_set_cap;
            tx.execute(
                "DELETE FROM archive_candidates WHERE content_hash IN (\
                 SELECT content_hash FROM archive_candidates \
                 WHERE is_pareto_optimal = 0 \
                 ORDER BY fitness_score_milli ASC, created_at ASC LIMIT ?)",
                params![excess as i64],
            )
            .map_err(|e| AbiboEnsembleError::ArchiveError(e.to_string()))?;
        }

        tx.commit()
            .map_err(|e| AbiboEnsembleError::ArchiveError(e.to_string()))?;
        Ok(())
    }

    /// Updates Pareto frontier optimality flags and Lean verification status in one transaction.
    pub fn update_candidate_certification(
        &self,
        content_hash: &str,
        is_pareto_optimal: bool,
        lean_status: &str,
    ) -> Result<(), AbiboEnsembleError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| AbiboEnsembleError::ArchiveError("archive lock poisoned".to_string()))?;
        conn.execute(
            "UPDATE archive_candidates SET is_pareto_optimal = ?, lean_status = ? WHERE content_hash = ?",
            params![if is_pareto_optimal { 1i64 } else { 0i64 }, lean_status, content_hash],
        )
        .map_err(|e| AbiboEnsembleError::ArchiveError(e.to_string()))?;
        Ok(())
    }

    pub fn insert_verbal_lesson(&self, lesson: &VerbalLesson) -> Result<(), AbiboEnsembleError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| AbiboEnsembleError::ArchiveError("archive lock poisoned".to_string()))?;
        conn.execute(
            "INSERT OR IGNORE INTO verbal_lessons \
             (lesson_id, source_strategy, failed_candidate_hash, failure_mode, lesson_text, applied_count, created_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?)",
            params![
                lesson.lesson_id,
                lesson.source_strategy.as_str(),
                lesson.failed_candidate_hash,
                lesson.failure_mode,
                lesson.lesson_text,
                lesson.applied_count as i64,
                lesson.created_at_unix as i64,
            ],
        )
        .map_err(|e| AbiboEnsembleError::ArchiveError(e.to_string()))?;
        Ok(())
    }

    pub fn list_verbal_lessons(
        &self,
        limit: usize,
    ) -> Result<Vec<VerbalLesson>, AbiboEnsembleError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| AbiboEnsembleError::ArchiveError("archive lock poisoned".to_string()))?;
        let mut stmt = conn
            .prepare(
                "SELECT lesson_id, source_strategy, failed_candidate_hash, failure_mode, lesson_text, applied_count, created_at \
                 FROM verbal_lessons ORDER BY created_at DESC LIMIT ?",
            )
            .map_err(|e| AbiboEnsembleError::ArchiveError(e.to_string()))?;
        let rows = stmt
            .query_map(params![limit.max(1) as i64], |r| {
                let strat_str: String = r.get(1)?;
                Ok(VerbalLesson {
                    lesson_id: r.get(0)?,
                    source_strategy: StrategyId::parse(&strat_str).unwrap_or(StrategyId::ReEvoEoh),
                    failed_candidate_hash: r.get(2)?,
                    failure_mode: r.get(3)?,
                    lesson_text: r.get(4)?,
                    applied_count: r.get::<_, i64>(5)? as u64,
                    created_at_unix: r.get::<_, i64>(6)? as u64,
                })
            })
            .map_err(|e| AbiboEnsembleError::ArchiveError(e.to_string()))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| AbiboEnsembleError::ArchiveError(e.to_string()))?);
        }
        Ok(out)
    }

    pub fn insert_regression_vector(
        &self,
        origin: &str,
        probe: &AbiboProbeVector,
    ) -> Result<(), AbiboEnsembleError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| AbiboEnsembleError::ArchiveError("archive lock poisoned".to_string()))?;
        let json = serde_json::to_string(probe)
            .map_err(|e| AbiboEnsembleError::ArchiveError(e.to_string()))?;
        conn.execute(
            "INSERT OR REPLACE INTO regression_vectors (vector_id, origin, vector_json, created_at) VALUES (?, ?, ?, ?)",
            params![probe.vector_id, origin, json, unix_now() as i64],
        )
        .map_err(|e| AbiboEnsembleError::ArchiveError(e.to_string()))?;
        Ok(())
    }

    pub fn list_regression_vectors(&self) -> Result<Vec<AbiboProbeVector>, AbiboEnsembleError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| AbiboEnsembleError::ArchiveError("archive lock poisoned".to_string()))?;
        let mut stmt = conn
            .prepare("SELECT vector_json FROM regression_vectors ORDER BY created_at DESC LIMIT 64")
            .map_err(|e| AbiboEnsembleError::ArchiveError(e.to_string()))?;
        let rows = stmt
            .query_map([], |r| r.get::<_, String>(0))
            .map_err(|e| AbiboEnsembleError::ArchiveError(e.to_string()))?;
        let mut out = Vec::new();
        for row in rows {
            let s = row.map_err(|e| AbiboEnsembleError::ArchiveError(e.to_string()))?;
            if let Ok(probe) = serde_json::from_str::<AbiboProbeVector>(&s) {
                out.push(probe);
            }
        }
        Ok(out)
    }

    pub fn upsert_elo_rating(&self, entry: &EloRatingEntry) -> Result<(), AbiboEnsembleError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| AbiboEnsembleError::ArchiveError("archive lock poisoned".to_string()))?;
        conn.execute(
            "INSERT OR REPLACE INTO elo_ratings (strategy_id, elo_milli, wins, losses, draws, compute_budget_evals) VALUES (?, ?, ?, ?, ?, ?)",
            params![
                entry.strategy_id.as_str(),
                entry.elo_milli,
                entry.wins as i64,
                entry.losses as i64,
                entry.draws as i64,
                entry.compute_budget_evals as i64,
            ],
        )
        .map_err(|e| AbiboEnsembleError::ArchiveError(e.to_string()))?;
        Ok(())
    }

    pub fn list_elo_ratings(&self) -> Result<Vec<EloRatingEntry>, AbiboEnsembleError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| AbiboEnsembleError::ArchiveError("archive lock poisoned".to_string()))?;
        let mut stmt = conn
            .prepare("SELECT strategy_id, elo_milli, wins, losses, draws, compute_budget_evals FROM elo_ratings ORDER BY elo_milli DESC")
            .map_err(|e| AbiboEnsembleError::ArchiveError(e.to_string()))?;
        let rows = stmt
            .query_map([], |r| {
                let s: String = r.get(0)?;
                Ok(EloRatingEntry {
                    strategy_id: StrategyId::parse(&s).unwrap_or(StrategyId::ShinkaEvolve),
                    elo_milli: r.get(1)?,
                    wins: r.get::<_, i64>(2)? as u64,
                    losses: r.get::<_, i64>(3)? as u64,
                    draws: r.get::<_, i64>(4)? as u64,
                    compute_budget_evals: r.get::<_, i64>(5)? as usize,
                })
            })
            .map_err(|e| AbiboEnsembleError::ArchiveError(e.to_string()))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| AbiboEnsembleError::ArchiveError(e.to_string()))?);
        }
        Ok(out)
    }

    pub fn log_migration(&self, rec: &MigrationRecord) -> Result<(), AbiboEnsembleError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| AbiboEnsembleError::ArchiveError("archive lock poisoned".to_string()))?;
        conn.execute(
            "INSERT OR IGNORE INTO migration_log (migration_id, from_strategy, to_strategy, candidate_hash, accepted, reason, generation) VALUES (?, ?, ?, ?, ?, ?, ?)",
            params![
                rec.migration_id,
                rec.from_strategy.as_str(),
                rec.to_strategy.as_str(),
                rec.candidate_hash,
                if rec.accepted { 1i64 } else { 0i64 },
                rec.reason,
                rec.generation as i64,
            ],
        )
        .map_err(|e| AbiboEnsembleError::ArchiveError(e.to_string()))?;
        Ok(())
    }

    pub fn list_migrations(
        &self,
        limit: usize,
    ) -> Result<Vec<MigrationRecord>, AbiboEnsembleError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| AbiboEnsembleError::ArchiveError("archive lock poisoned".to_string()))?;
        let mut stmt = conn
            .prepare("SELECT migration_id, from_strategy, to_strategy, candidate_hash, accepted, reason, generation FROM migration_log ORDER BY rowid DESC LIMIT ?")
            .map_err(|e| AbiboEnsembleError::ArchiveError(e.to_string()))?;
        let rows = stmt
            .query_map(params![limit.max(1) as i64], |r| {
                let from_s: String = r.get(1)?;
                let to_s: String = r.get(2)?;
                Ok(MigrationRecord {
                    migration_id: r.get(0)?,
                    from_strategy: StrategyId::parse(&from_s).unwrap_or(StrategyId::ShinkaEvolve),
                    to_strategy: StrategyId::parse(&to_s).unwrap_or(StrategyId::CodeEvolve),
                    candidate_hash: r.get(3)?,
                    accepted: r.get::<_, i64>(4)? != 0,
                    reason: r.get(5)?,
                    generation: r.get::<_, i64>(6)? as u32,
                })
            })
            .map_err(|e| AbiboEnsembleError::ArchiveError(e.to_string()))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| AbiboEnsembleError::ArchiveError(e.to_string()))?);
        }
        Ok(out)
    }

    pub fn list_candidates(
        &self,
        limit: usize,
    ) -> Result<Vec<ArchiveCandidateEntry>, AbiboEnsembleError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| AbiboEnsembleError::ArchiveError("archive lock poisoned".to_string()))?;
        let mut stmt = conn
            .prepare(
                "SELECT content_hash, parent_hash, strategy_origin, generation, depth, \
                 behavior_cell, is_pareto_optimal, lean_status, genome_json, fitness_json \
                 FROM archive_candidates \
                 ORDER BY is_pareto_optimal DESC, escape_bps ASC, fpr_bps ASC, fitness_score_milli DESC \
                 LIMIT ?",
            )
            .map_err(|e| AbiboEnsembleError::ArchiveError(e.to_string()))?;
        let rows = stmt
            .query_map(params![limit.max(1) as i64], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Option<String>>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, i64>(3)? as u32,
                    r.get::<_, i64>(4)? as u32,
                    r.get::<_, String>(5)?,
                    r.get::<_, i64>(6)? != 0,
                    r.get::<_, String>(7)?,
                    r.get::<_, String>(8)?,
                    r.get::<_, String>(9)?,
                ))
            })
            .map_err(|e| AbiboEnsembleError::ArchiveError(e.to_string()))?;

        let mut out = Vec::new();
        for row in rows {
            let (
                content_hash,
                parent_hash,
                strat_str,
                generation,
                depth,
                behavior_cell,
                is_pareto_optimal,
                lean_status,
                genome_json,
                fitness_json,
            ) = row.map_err(|e| AbiboEnsembleError::ArchiveError(e.to_string()))?;
            let Ok(genome) = serde_json::from_str::<AbiboPolicyGenome>(&genome_json) else {
                continue;
            };
            let Ok(fitness) = serde_json::from_str::<MultiObjectiveFitness>(&fitness_json) else {
                continue;
            };
            out.push(ArchiveCandidateEntry {
                content_hash,
                parent_hash,
                strategy_origin: StrategyId::parse(&strat_str).unwrap_or(StrategyId::ShinkaEvolve),
                generation,
                depth,
                behavior_cell,
                is_pareto_optimal,
                lean_status,
                genome,
                fitness,
            });
        }
        Ok(out)
    }

    pub fn has_candidate_hash(&self, content_hash: &str) -> Result<bool, AbiboEnsembleError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| AbiboEnsembleError::ArchiveError("archive lock poisoned".to_string()))?;
        let found: Option<String> = conn
            .query_row(
                "SELECT content_hash FROM archive_candidates WHERE content_hash = ? LIMIT 1",
                params![content_hash],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| AbiboEnsembleError::ArchiveError(e.to_string()))?;
        Ok(found.is_some())
    }

    pub fn candidate_count(&self) -> Result<usize, AbiboEnsembleError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| AbiboEnsembleError::ArchiveError("archive lock poisoned".to_string()))?;
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM archive_candidates", [], |r| r.get(0))
            .map_err(|e| AbiboEnsembleError::ArchiveError(e.to_string()))?;
        Ok(count.max(0) as usize)
    }
}

/// Fail-closed check rejecting any symlink/junction along the SQLite path or its ancestors.
pub fn verify_non_symlink_db_path(path: &Path) -> Result<(), AbiboEnsembleError> {
    if path.as_os_str().is_empty() {
        return Err(AbiboEnsembleError::UnsafePath(
            "empty SQLite path".to_string(),
        ));
    }
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(AbiboEnsembleError::UnsafePath(format!(
                "refusing symlinked archive path: {}",
                path.display()
            )));
        }
    }
    let mut cur = Path::new("");
    for comp in path.components() {
        cur = if cur.as_os_str().is_empty() {
            Path::new(comp.as_os_str())
        } else {
            // Walk parent components safely
            break;
        };
        let _ = cur;
    }
    let mut ancestor = path.parent();
    while let Some(dir) = ancestor {
        if !dir.as_os_str().is_empty() {
            if let Ok(meta) = fs::symlink_metadata(dir) {
                if meta.file_type().is_symlink() {
                    return Err(AbiboEnsembleError::UnsafePath(format!(
                        "refusing archive parent symlink/junction: {}",
                        dir.display()
                    )));
                }
            }
        }
        ancestor = dir.parent();
    }
    Ok(())
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
