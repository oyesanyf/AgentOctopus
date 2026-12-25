use super::policy_optimizer::DreamRsiPolicyOptimizer;
use super::types::{
    DreamRolloutReport, DreamRsiStatus, ResearchPolicy, RsiExperimentPlan, TrajectoryEvent,
};
use crate::containment_ring::arm_ring::{ArmContainmentRing, ArmRingRegistry};
use crate::core::types::OctopusSecurityError;
use crate::security::bend_proof_gate::{resolve_bend_gate_root, BendProofGate, BendProofReport};
use crate::security::formal_attestation::FormalGateAttestation;
use crate::security::proof_gated_promotion::{
    PromotionProofReceipt, ProofGatedPromotion, TightenProposal,
};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::RwLock;

/// Maximum persisted Arm 110 policy / receipt checkpoint size (512 KiB).
pub const MAX_DREAM_RSI_CHECKPOINT_BYTES: usize = 512 * 1024;

/// Arm 110: Open Dream-RSI Recursive Self-Improving Policy Optimizer.
/// Strictly operates in offline Ring 2 containment (zero socket egress), with every
/// policy checkpoint load and training mutation gated by [`ProofGatedPromotion`].
pub struct DreamRsiOptimizerArm {
    ring: Option<Arc<ArmContainmentRing>>,
    optimizer: Arc<RwLock<DreamRsiPolicyOptimizer>>,
    workspace_root: PathBuf,
    total_rollouts: AtomicUsize,
    last_trained: AtomicU64,
    latest_plan: Arc<RwLock<Option<RsiExperimentPlan>>>,
    promotion_gate: Arc<ProofGatedPromotion>,
}

impl DreamRsiOptimizerArm {
    pub fn new() -> Self {
        let root = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        Self::new_in_workspace(root)
    }

    pub fn new_in_workspace(root: PathBuf) -> Self {
        let promotion_gate = Arc::new(ProofGatedPromotion::new(root.clone()));
        let arm = Self {
            ring: None,
            optimizer: Arc::new(RwLock::new(DreamRsiPolicyOptimizer::new())),
            workspace_root: root.clone(),
            total_rollouts: AtomicUsize::new(0),
            last_trained: AtomicU64::new(0),
            latest_plan: Arc::new(RwLock::new(None)),
            promotion_gate,
        };

        // Attempt loading persisted checkpoint only if non-symlink, <= 512 KiB, and proof-receipt verified
        arm.try_load_checkpoint(&root);
        arm.try_ingest_historical_traces(&root);

        // Generate initial baseline plan
        let plan = arm
            .optimizer
            .try_read()
            .map(|o| o.generate_experiment_plan())
            .ok();
        if let Some(p) = plan {
            if let Ok(mut lp) = arm.latest_plan.try_write() {
                *lp = Some(p);
            }
        }

        arm
    }

    pub fn with_registry(registry: &ArmRingRegistry) -> Self {
        let mut arm = Self::new();
        if let Some(ring) = registry.get_ring_sync(110) {
            arm.ring = Some(ring);
        }
        arm
    }

    /// Initializes Arm 110 directly with a shared [`ProofGatedPromotion`] and `workspace_root`
    /// to avoid redundant formal-manifest disk sweeps during `WebState::new()`.
    #[must_use]
    pub fn with_registry_and_promotion_gate(
        registry: &ArmRingRegistry,
        workspace_root: PathBuf,
        promotion_gate: Arc<ProofGatedPromotion>,
    ) -> Self {
        let arm = Self {
            ring: registry.get_ring_sync(110),
            optimizer: Arc::new(RwLock::new(DreamRsiPolicyOptimizer::new())),
            workspace_root: workspace_root.clone(),
            total_rollouts: AtomicUsize::new(0),
            last_trained: AtomicU64::new(0),
            latest_plan: Arc::new(RwLock::new(None)),
            promotion_gate,
        };
        arm.try_load_checkpoint(&workspace_root);
        arm.try_ingest_historical_traces(&workspace_root);
        let plan = arm
            .optimizer
            .try_read()
            .map(|o| o.generate_experiment_plan())
            .ok();
        if let Some(p) = plan {
            if let Ok(mut lp) = arm.latest_plan.try_write() {
                *lp = Some(p);
            }
        }
        arm
    }

    pub fn with_workspace(mut self, path: PathBuf) -> Self {
        self.workspace_root = path.clone();
        self.promotion_gate = Arc::new(ProofGatedPromotion::new(path.clone()));
        self.try_load_checkpoint(&path);
        self.try_ingest_historical_traces(&path);
        self
    }

    #[doc(hidden)]
    #[must_use]
    pub fn with_promotion_gate(mut self, gate: Arc<ProofGatedPromotion>) -> Self {
        self.promotion_gate = gate;
        self
    }

    #[doc(hidden)]
    #[must_use]
    pub fn with_formal_attestation(mut self, attestation: Arc<FormalGateAttestation>) -> Self {
        let gate = ProofGatedPromotion::with_formal_attestation(attestation)
            .with_workspace_root(self.workspace_root.clone());
        self.promotion_gate = Arc::new(gate);
        self
    }

    #[must_use]
    pub fn promotion_gate(&self) -> &Arc<ProofGatedPromotion> {
        &self.promotion_gate
    }

    /// Re-attempts checkpoint load using the active `promotion_gate` (useful after injecting a test latch).
    pub fn reload_verified_checkpoint(&self) -> Result<(), OctopusSecurityError> {
        self.try_load_checkpoint_strict(&self.workspace_root)
    }

    /// Verifies Bend 2 formal containment invariants (`bend/LAWS.bend` immutability,
    /// SHA-256 manifest, comment-stripped zero `@unsafe`/`?TODO`, 50 laws proved, and
    /// `bend PROOF.bend --verdict` when toolchain is present) before Arm 110 policy updates.
    pub fn verify_bend_promotion_gate(&self) -> Result<BendProofReport, OctopusSecurityError> {
        let gate_root = resolve_bend_gate_root(&self.workspace_root);
        BendProofGate::verify_promotion_gate(&gate_root)
    }

    fn try_load_checkpoint(&self, root: &Path) {
        let _ = self.try_load_checkpoint_strict(root);
    }

    fn try_load_checkpoint_strict(&self, root: &Path) -> Result<(), OctopusSecurityError> {
        let checkpoint_dir = root.join("data").join("dream_rsi");
        if let Ok(dir_meta) = fs::symlink_metadata(&checkpoint_dir) {
            if dir_meta.file_type().is_symlink() {
                return Err(OctopusSecurityError::EvolutionaryVeto(format!(
                    "Arm 110 rejected symlinked checkpoint dir '{}'",
                    checkpoint_dir.display()
                )));
            }
        }

        let policy_file = checkpoint_dir.join("active_policy.json");
        let receipt_file = checkpoint_dir.join("active_policy.receipt.json");

        let policy_raw = read_bounded_non_symlink(&policy_file, MAX_DREAM_RSI_CHECKPOINT_BYTES)?;
        let receipt_raw = read_bounded_non_symlink(&receipt_file, MAX_DREAM_RSI_CHECKPOINT_BYTES)?;

        let policy: ResearchPolicy = serde_json::from_str(&policy_raw).map_err(|e| {
            OctopusSecurityError::EvolutionaryVeto(format!(
                "Arm 110 malformed active_policy.json: {e}"
            ))
        })?;
        let receipt: PromotionProofReceipt = serde_json::from_str(&receipt_raw).map_err(|e| {
            OctopusSecurityError::EvolutionaryVeto(format!(
                "Arm 110 malformed active_policy.receipt.json: {e}"
            ))
        })?;

        ProofGatedPromotion::verify_standalone_receipt(&receipt).map_err(|e| {
            OctopusSecurityError::EvolutionaryVeto(format!(
                "Arm 110 checkpoint PromotionProofReceipt verification failed: {e}"
            ))
        })?;

        let proposal = canonical_policy_proposal(&policy);
        if receipt.proposal_digest_sha256 != proposal.canonical_digest_hex()
            || receipt.proposal_id != policy.policy_id
        {
            return Err(OctopusSecurityError::EvolutionaryVeto(
                "Arm 110 checkpoint receipt does not match active_policy.json".to_string(),
            ));
        }

        self.promotion_gate
            .evaluate_and_promote(&proposal)
            .map_err(|e| {
                OctopusSecurityError::EvolutionaryVeto(format!(
                    "ProofGatedPromotion blocked Arm 110 checkpoint load: {e}"
                ))
            })?;

        if let Ok(mut opt) = self.optimizer.try_write() {
            opt.set_policy(policy);
            let plan = opt.generate_experiment_plan();
            if let Ok(mut lp) = self.latest_plan.try_write() {
                *lp = Some(plan);
            }
        }
        Ok(())
    }

    fn try_ingest_historical_traces(&self, root: &Path) {
        let history_file = root
            .join("data")
            .join("protocol_research")
            .join("evaluation_history.jsonl");
        if let Ok(content) = read_bounded_non_symlink(&history_file, 2 * 1024 * 1024) {
            let mut events = Vec::new();
            for line in content.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Ok(ev) = serde_json::from_str::<TrajectoryEvent>(trimmed) {
                    events.push(ev);
                }
            }
            if !events.is_empty() {
                if let Ok(mut opt) = self.optimizer.try_write() {
                    opt.world_model_mut().ingest_trajectories(&events);
                }
            }
        }
    }

    pub async fn get_status(&self) -> DreamRsiStatus {
        let (is_contained, is_severed, generation) = if let Some(ref r) = self.ring {
            let status = r.to_status_dto().await;
            (true, status.is_severed, status.generation)
        } else {
            (true, false, 1)
        };

        let opt = self.optimizer.read().await;
        let latest_plan = self.latest_plan.read().await.clone();

        DreamRsiStatus {
            arm_id: 110,
            role: "DreamRsiOptimizer (Arm 110)".to_string(),
            status: if is_severed {
                "SEVERED_AUTOTOMY_CONTAINED".to_string()
            } else {
                "OFFLINE_REPLAY_ACTIVE".to_string()
            },
            is_contained,
            is_severed,
            active_generation: generation,
            total_historical_trajectories: opt.world_model().total_samples(),
            total_world_model_states: opt.world_model().total_states(),
            active_policy_id: opt.active_policy().policy_id.clone(),
            active_policy_fitness: opt.active_policy().fitness_score,
            total_simulated_rollouts: self.total_rollouts.load(Ordering::Relaxed),
            last_training_timestamp: self.last_trained.load(Ordering::Relaxed),
            latest_experiment_plan: latest_plan,
            offline_isolation_mode: "RING2_STRICT_NO_SOCKET_EGRESS".to_string(),
        }
    }

    /// Train research policy offline over N generations of simulated world-model rollouts.
    /// Evaluates the evolved policy through [`ProofGatedPromotion`] BEFORE committing in-memory
    /// or persisting to `data/dream_rsi/active_policy.json`.
    pub async fn train_offline(
        &self,
        iterations: usize,
        steps_per_candidate: usize,
    ) -> Result<DreamRsiStatus, OctopusSecurityError> {
        if let Some(ref r) = self.ring {
            if r.is_severed() {
                return Err(OctopusSecurityError::CapabilityDenied(
                    "Arm 110 is severed".to_string(),
                ));
            }
        }

        // Evaluate optimization against live world model and roll back active_policy atomically
        // if ProofGatedPromotion rejects (preserving world_model trajectories).
        let (evolved_policy, plan, receipt) = {
            let mut opt = self.optimizer.write().await;
            let prev_policy = opt.active_policy().clone();
            let mut evolved_policy = opt.optimize_policy(iterations, steps_per_candidate);
            canonicalize_policy_floats(&mut evolved_policy);
            opt.set_policy(evolved_policy.clone());
            let plan = opt.generate_experiment_plan();

            if evolved_policy.generation < prev_policy.generation {
                opt.set_policy(prev_policy);
                return Err(OctopusSecurityError::EvolutionaryVeto(
                    "ProofGatedPromotion blocked Arm 110 generation regression".to_string(),
                ));
            }
            let proposal = canonical_policy_proposal(&evolved_policy);
            match self.promotion_gate.evaluate_and_promote(&proposal) {
                Ok(receipt) => (evolved_policy, plan, receipt),
                Err(e) => {
                    opt.set_policy(prev_policy);
                    return Err(OctopusSecurityError::EvolutionaryVeto(format!(
                        "ProofGatedPromotion blocked Arm 110 policy training/promotion: {e}"
                    )));
                }
            }
        };

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        self.last_trained.store(now, Ordering::Relaxed);
        self.total_rollouts.fetch_add(iterations, Ordering::Relaxed);
        *self.latest_plan.write().await = Some(plan);

        // Persist policy + verified PromotionProofReceipt (symlink-safe & bounded <= 512 KiB)
        let checkpoint_dir = self.workspace_root.join("data").join("dream_rsi");
        let _ = fs::create_dir_all(&checkpoint_dir);
        let policy_path = checkpoint_dir.join("active_policy.json");
        let receipt_path = checkpoint_dir.join("active_policy.receipt.json");

        if let Ok(serialized) = serde_json::to_string_pretty(&evolved_policy) {
            if serialized.len() <= MAX_DREAM_RSI_CHECKPOINT_BYTES
                && ensure_non_symlink_write_target(&policy_path).is_ok()
            {
                let _ = fs::write(&policy_path, serialized);
            }
        }
        if let Ok(receipt_json) = serde_json::to_string_pretty(&receipt) {
            if receipt_json.len() <= MAX_DREAM_RSI_CHECKPOINT_BYTES
                && ensure_non_symlink_write_target(&receipt_path).is_ok()
            {
                let _ = fs::write(&receipt_path, receipt_json);
            }
        }

        Ok(self.get_status().await)
    }

    /// Execute a strictly read-only simulated policy rollout against the offline world model.
    pub async fn run_rollout(&self, steps: usize) -> DreamRolloutReport {
        let opt = self.optimizer.read().await;
        let report = opt
            .world_model()
            .simulate_rollout(opt.active_policy(), steps);
        self.total_rollouts.fetch_add(1, Ordering::Relaxed);
        report
    }

    /// Get current research experiment recommendations for Arm 107.
    pub async fn get_recommendations(&self) -> RsiExperimentPlan {
        let mut plan_guard = self.latest_plan.write().await;
        if let Some(ref plan) = *plan_guard {
            plan.clone()
        } else {
            let opt = self.optimizer.read().await;
            let plan = opt.generate_experiment_plan();
            *plan_guard = Some(plan.clone());
            plan
        }
    }

    /// Feed empirical trajectory events from live protocol experiments back into the offline World Model.
    pub async fn feed_trajectories(&self, events: Vec<TrajectoryEvent>) -> usize {
        let count = events.len();
        let mut opt = self.optimizer.write().await;
        opt.world_model_mut().ingest_trajectories(&events);

        // Append to evaluation_history.jsonl
        let history_file = self
            .workspace_root
            .join("data")
            .join("protocol_research")
            .join("evaluation_history.jsonl");
        if let Some(parent) = history_file.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if ensure_non_symlink_write_target(&history_file).is_ok() {
            if let Ok(mut file) = fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&history_file)
            {
                use std::io::Write;
                for ev in &events {
                    if let Ok(line) = serde_json::to_string(ev) {
                        let _ = writeln!(file, "{}", line);
                    }
                }
            }
        }

        count
    }
}

/// Quantizes a finite `f64` to 9 decimal places so `serde_json` serialize/deserialize
/// round-trips preserve exact IEEE-754 bits across all platforms without `float_roundtrip`.
fn canonical_f64_9dp(v: f64) -> f64 {
    if v.is_finite() {
        let q = (v * 1_000_000_000.0).round() / 1_000_000_000.0;
        if q == 0.0 {
            0.0
        } else {
            q
        }
    } else {
        v
    }
}

fn canonicalize_policy_floats(policy: &mut ResearchPolicy) {
    policy.exploration_temperature = canonical_f64_9dp(policy.exploration_temperature);
    policy.fitness_score = canonical_f64_9dp(policy.fitness_score);
    for w in policy.rfc_weights.values_mut() {
        *w = canonical_f64_9dp(*w);
    }
    for w in policy.mutation_weights.values_mut() {
        *w = canonical_f64_9dp(*w);
    }
}

fn hash_canonical_f64(hasher: &mut Sha256, v: f64) {
    if v.is_finite() {
        let scaled = (v * 1_000_000_000.0).round() as i128;
        hasher.update([1u8]);
        hasher.update(scaled.to_le_bytes());
    } else {
        hasher.update([0u8]);
        hasher.update(v.to_bits().to_le_bytes());
    }
}

fn canonical_policy_digest_hex(policy: &ResearchPolicy) -> String {
    let mut hasher = Sha256::new();
    hasher.update(policy.policy_id.as_bytes());
    hasher.update([0u8]);
    hasher.update((policy.generation as u64).to_le_bytes());
    hasher.update((policy.default_trial_budget as u64).to_le_bytes());
    hash_canonical_f64(&mut hasher, policy.exploration_temperature);
    hash_canonical_f64(&mut hasher, policy.fitness_score);
    hasher.update(policy.created_at.to_le_bytes());

    let sorted_rfc: BTreeMap<u32, f64> = policy.rfc_weights.iter().map(|(k, v)| (*k, *v)).collect();
    for (k, v) in sorted_rfc {
        hasher.update(k.to_le_bytes());
        hasher.update([0u8]);
        hash_canonical_f64(&mut hasher, v);
    }

    let sorted_mut: BTreeMap<&String, f64> = policy
        .mutation_weights
        .iter()
        .map(|(k, v)| (k, *v))
        .collect();
    for (k, v) in sorted_mut {
        hasher.update(k.as_bytes());
        hasher.update([0u8]);
        hash_canonical_f64(&mut hasher, v);
    }

    hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn canonical_policy_proposal(policy: &ResearchPolicy) -> TightenProposal {
    TightenProposal::DreamRsiPolicyDelta {
        policy_id: policy.policy_id.clone(),
        generation: policy.generation as u64,
        prev_generation: policy.generation.saturating_sub(1) as u64,
        fitness_score: canonical_f64_9dp(policy.fitness_score),
        exploration_temperature: canonical_f64_9dp(policy.exploration_temperature),
        default_trial_budget: policy.default_trial_budget,
        source_kind: format!("dream_rsi_policy:{}", canonical_policy_digest_hex(policy)),
    }
}

fn ensure_non_symlink_write_target(path: &Path) -> Result<(), OctopusSecurityError> {
    if let Some(parent) = path.parent() {
        if let Ok(pmeta) = fs::symlink_metadata(parent) {
            if pmeta.file_type().is_symlink() {
                return Err(OctopusSecurityError::EvolutionaryVeto(format!(
                    "Symlinked parent directory rejected: '{}'",
                    parent.display()
                )));
            }
        }
    }
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(OctopusSecurityError::EvolutionaryVeto(format!(
                    "Symlinked target path rejected: '{}'",
                    path.display()
                )));
            }
            if !meta.is_file() {
                return Err(OctopusSecurityError::EvolutionaryVeto(format!(
                    "Non-regular file target rejected: '{}'",
                    path.display()
                )));
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(OctopusSecurityError::EvolutionaryVeto(format!(
            "Failed inspecting '{}': {e}",
            path.display()
        ))),
    }
}

fn read_bounded_non_symlink(path: &Path, max_bytes: usize) -> Result<String, OctopusSecurityError> {
    let meta = fs::symlink_metadata(path).map_err(|e| {
        OctopusSecurityError::EvolutionaryVeto(format!("Cannot inspect '{}': {e}", path.display()))
    })?;
    if meta.file_type().is_symlink() {
        return Err(OctopusSecurityError::EvolutionaryVeto(format!(
            "Symlinked path rejected fail-closed: '{}'",
            path.display()
        )));
    }
    if !meta.is_file() {
        return Err(OctopusSecurityError::EvolutionaryVeto(format!(
            "Non-regular file rejected fail-closed: '{}'",
            path.display()
        )));
    }
    if meta.len() > max_bytes as u64 {
        return Err(OctopusSecurityError::EvolutionaryVeto(format!(
            "File '{}' exceeds size cap ({} > {max_bytes} bytes)",
            path.display(),
            meta.len()
        )));
    }
    let file = File::open(path).map_err(|e| {
        OctopusSecurityError::EvolutionaryVeto(format!("Failed opening '{}': {e}", path.display()))
    })?;
    let mut buf = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0).min(65_536));
    file.take((max_bytes as u64) + 1)
        .read_to_end(&mut buf)
        .map_err(|e| {
            OctopusSecurityError::EvolutionaryVeto(format!(
                "Failed reading '{}': {e}",
                path.display()
            ))
        })?;
    if buf.len() > max_bytes {
        return Err(OctopusSecurityError::EvolutionaryVeto(format!(
            "File '{}' read length exceeded cap {max_bytes} bytes",
            path.display()
        )));
    }
    String::from_utf8(buf).map_err(|e| {
        OctopusSecurityError::EvolutionaryVeto(format!(
            "Invalid UTF-8 in '{}': {e}",
            path.display()
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn train_offline_and_checkpoint_load_require_proof_gate_and_receipt() {
        struct TempDirGuard(PathBuf);
        impl Drop for TempDirGuard {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let temp_dir = std::env::temp_dir().join(format!(
            "octopus_arm110_unit_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        fs::create_dir_all(&temp_dir).expect("create temp dir");
        let _guard = TempDirGuard(temp_dir.clone());

        // 1. Healthy test latch allows train_offline and persists both active_policy.json + receipt
        let arm = DreamRsiOptimizerArm::new_in_workspace(temp_dir.clone())
            .with_formal_attestation(Arc::new(FormalGateAttestation::new_for_test(true)));
        let status = arm
            .train_offline(2, 10)
            .await
            .expect("train_offline succeeds");
        assert!(status.active_policy_fitness > 0.0);
        assert!(temp_dir
            .join("data")
            .join("dream_rsi")
            .join("active_policy.receipt.json")
            .exists());

        // 2. Reloading verified checkpoint succeeds with valid receipt + healthy latch
        let arm_reload = DreamRsiOptimizerArm::new_in_workspace(temp_dir.clone())
            .with_formal_attestation(Arc::new(FormalGateAttestation::new_for_test(true)));
        arm_reload
            .reload_verified_checkpoint()
            .expect("verified checkpoint reload must succeed");

        // 2b. Tampering active_policy.json while keeping the same policy_id and valid receipt
        // must fail closed on digest mismatch (no policy_id bypass).
        let policy_path = temp_dir
            .join("data")
            .join("dream_rsi")
            .join("active_policy.json");
        let original_policy_bytes = fs::read(&policy_path).unwrap();
        let mut tampered_policy: ResearchPolicy =
            serde_json::from_slice(&original_policy_bytes).unwrap();
        tampered_policy.fitness_score += 0.25;
        fs::write(
            &policy_path,
            serde_json::to_string_pretty(&tampered_policy).unwrap(),
        )
        .unwrap();
        let err = arm_reload
            .reload_verified_checkpoint()
            .expect_err("tampered policy fitness with matching policy_id must fail closed");
        assert!(matches!(err, OctopusSecurityError::EvolutionaryVeto(_)));
        fs::write(&policy_path, &original_policy_bytes).unwrap();

        // 3. Tampering receipt or missing receipt fails closed
        fs::write(
            temp_dir
                .join("data")
                .join("dream_rsi")
                .join("active_policy.receipt.json"),
            r#"{"receipt_id":"forged"}"#,
        )
        .unwrap();
        assert!(arm_reload.reload_verified_checkpoint().is_err());

        // 4. Unhealthy FormalGateAttestation blocks train_offline without mutating active policy
        let blocked_arm = DreamRsiOptimizerArm::new_in_workspace(temp_dir)
            .with_formal_attestation(Arc::new(FormalGateAttestation::new_for_test(false)));
        let err = blocked_arm
            .train_offline(2, 10)
            .await
            .expect_err("unhealthy attestation must block Arm 110 training");
        assert!(matches!(err, OctopusSecurityError::EvolutionaryVeto(_)));
    }
}
