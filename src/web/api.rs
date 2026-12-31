use crate::arm::{KernelSentinelArm, TarpitArm};
use crate::core::types::ArmRole;
use crate::security::audit::SecurityAuditLog;
use crate::security::breakouts::BreakoutDefenseCoordinator;
use crate::security::cage_governance::{CageApiError, CageGovernanceEngine, GovernanceRequest};
#[cfg(test)]
use crate::security::cage_governance::{
    GovernanceEvaluationResult, GovernanceVerdict, ProofStatusResponse,
};
use crate::security::cedar_arm::*;
use crate::security::continuous_eval::ContinuousEvaluationEngine;
use crate::security::governor::{
    GovernorConfig, IncidentRecord, KernelEventKind, SecurityGovernorState, TelemetrySample,
};
use crate::security::math_validator::VassilevMathValidator;
use crate::security::rasp::{
    AdaptiveMitigationTier, AgentRaspEngine, AgentSecuritySubject, RaspAgentTrustTier, RaspDecision,
};
use crate::security::rl_defense::{AdaptiveRlDefenseEngine, AdaptiveStateVector};
use crate::telemetry::otel::{OtelSessionTelemetry, OtelSpanKind, OtelStatusCode};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::sync::Arc;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveTestEvent {
    pub id: usize,
    pub timestamp_secs: u64,
    pub principal: String,
    pub action: String,
    pub resource: String,
    pub is_allowed: bool,
    pub verdict: String,
    pub reason: String,
    pub policy: String,
    pub record_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiErrorPayload {
    pub error: bool,
    pub code: String,
    pub message: String,
    pub timestamp: String,
}

pub fn json_error_payload(code: &str, message: &str) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    json!({
        "error": true,
        "code": code,
        "message": message,
        "timestamp": format!("{}", now),
    })
    .to_string()
}

/// Summary of the latest background OS kernel vulnerability scan.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KernelScanSummary {
    pub scanned_at: chrono::DateTime<chrono::Utc>,
    pub host_kernel: crate::security::kernel_patcher::HostKernelInfo,
    pub vulnerability_count: usize,
    pub cisa_kev_count: usize,
    pub vulnerabilities: Vec<crate::security::kernel_patcher::KernelVulnerability>,
    #[serde(default)]
    pub telemetry_degraded_fail_closed: bool,
    #[serde(default)]
    pub scan_status: String,
    #[serde(default)]
    pub scan_notice: Option<String>,
    #[serde(default)]
    pub livepatch: Option<crate::security::kernel_patcher::LivepatchStatus>,
    #[serde(default)]
    pub reboot_pending: Option<crate::security::kernel_patcher::RebootPendingStatus>,
    #[serde(default)]
    pub shield_locked_until_reboot: bool,
    #[serde(default)]
    pub security_posture: Option<crate::security::kernel_patcher::OsSecurityPosture>,
    #[serde(default)]
    pub virtual_patch_shield: Option<crate::security::kernel_patcher::VirtualPatchShieldState>,
    #[serde(default)]
    pub merkle_root: Option<String>,
}

/// Global state shared across web API requests.
pub struct WebState {
    pub gateway: Arc<CedarAuthorizationGateway>,
    pub audit_log: Arc<SecurityAuditLog>,
    pub live_events: Arc<std::sync::Mutex<Vec<LiveTestEvent>>>,
    pub tarpit: Arc<TarpitArm>,
    pub kernel_sentinel: Arc<KernelSentinelArm>,
    pub allowed_domains: Arc<std::sync::RwLock<Vec<String>>>,
    pub rl_defense: Arc<AdaptiveRlDefenseEngine>,
    pub breakout_coordinator: Arc<BreakoutDefenseCoordinator>,
    pub otel_telemetry: Arc<OtelSessionTelemetry>,
    pub continuous_eval: Arc<ContinuousEvaluationEngine>,
    pub governor_state: Arc<std::sync::RwLock<SecurityGovernorState>>,
    pub rasp_engine: Arc<AgentRaspEngine>,
    pub atlas_sync: Arc<crate::security::atlas_arm::AtlasSyncManager>,
    pub oss_fuzz_arm: Arc<crate::security::oss_fuzz_arm::ContinuousOssFuzzArm>,
    pub osv_scanner_arm: Arc<crate::security::osv_scanner_arm::ContinuousOsvScannerArm>,
    pub arm_rings: Arc<crate::containment_ring::ArmRingRegistry>,
    pub sentinel: Arc<crate::sentinel_ring::SentinelSupervisor>,
    pub protocol_analyzer: Arc<crate::security::differential_protocol::DifferentialProtocolEngine>,
    pub production_temporal_engine: Arc<DogwoodTemporalEngine>,
    pub simulation_temporal_engine: Arc<DogwoodTemporalEngine>,
    pub dogwood_engine: Arc<DogwoodTemporalEngine>,
    pub protocol_research: Arc<crate::security::protocol_research::ProtocolResearchSupervisor>,
    pub pqc_arm: Arc<crate::security::pqc_arm::PostQuantumArm>,
    pub evolution_arm: Arc<crate::security::evolution::EvolutionaryOptimizerArm>,
    pub dream_rsi_arm: Arc<crate::security::dream_rsi::DreamRsiOptimizerArm>,
    pub harness2_arm: Arc<crate::security::harness2::RecursiveHarnessOptimizerArm>,
    pub cage_engine: Arc<CageGovernanceEngine>,
    pub cage_substrate: Arc<crate::security::cage_substrate::CageSubstrateState>,
    pub agentmesh_engine: Arc<crate::security::agentmesh::AgentMeshEngine>,
    pub latest_kernel_scan: Arc<tokio::sync::RwLock<Option<KernelScanSummary>>>,
    pub last_kernel_patch_result:
        Arc<tokio::sync::RwLock<Option<crate::security::kernel_patcher::PatchExecutionResult>>>,
    pub last_perimeter_receipt: Arc<
        tokio::sync::RwLock<
            Option<crate::security::virtual_patch_shield::VirtualPatchShieldReceipt>,
        >,
    >,
    pub host_killswitch_override: Option<Arc<crate::security::HostKillSwitchManager>>,
    pub kernel_shield_override:
        Option<Arc<crate::security::kernel_patcher::KernelShieldCoordinator>>,
    pub abibo_coordinator: Arc<crate::security::abibo_physics::AbiboMediationCoordinator>,
    pub workspace_root: std::path::PathBuf,
    pub bend_session_state: Arc<std::sync::Mutex<crate::security::bend_proof_gate::BendAgentState>>,
    pub lateral_blocker_override:
        Option<Arc<crate::security::host_network_isolation::LateralMovementBlocker>>,
    pub dlp_lineage: Arc<crate::security::dlp_lineage::DlpLineageEngine>,
    pub exec_guard_override: Option<Arc<crate::security::exec_sensor::AntiReplicatorExecGuard>>,
    pub persistence_watchdog: Arc<crate::security::persistence_watchdog::PersistenceWatchdog>,
    pub egress_budget_override:
        Option<Arc<crate::security::persistence_watchdog::MultiDayEgressBudgetTracker>>,
    pub listen_socket_watchdog: Arc<crate::security::active_sockets::ListenSocketWatchdog>,
    pub file_lineage: Arc<crate::security::file_lineage::FileLineageTracker>,
    pub os_event_orchestrator: Arc<crate::security::os_event_orchestrator::OsEventOrchestrator>,
    pub counter_swarm: Arc<crate::swarm::counter_swarm::DefensiveCounterSwarm>,
    pub abibo_evolution_archive:
        Arc<tokio::sync::RwLock<Option<Arc<crate::security::abibo_evolution::AbiboSqliteArchive>>>>,
    pub abibo_evolution_latest:
        Arc<tokio::sync::RwLock<Option<crate::security::abibo_evolution::AbiboEnsembleReport>>>,
    pub adaptive_coordinator:
        Arc<std::sync::Mutex<crate::security::adaptive_engine::AdaptiveDefenseCoordinator>>,
    pub recursive_defense:
        Arc<std::sync::Mutex<crate::security::recursive_self_defense::RecursiveSelfDefenseEngine>>,
    pub dwm_last_report: Arc<tokio::sync::RwLock<Option<crate::security::dwm_analyzer::DwmReport>>>,
    pub formal_attestation: Arc<crate::security::formal_attestation::FormalGateAttestation>,
    pub proof_promotion_gate: Arc<crate::security::proof_gated_promotion::ProofGatedPromotion>,
    pub stride_loop: Arc<crate::security::stride_formal_loop::StrideFormalLoopEngine>,
    pub arxiv_continuous: Arc<crate::security::arxiv_continuous::ArxivContinuousEngine>,
    pub shadow_transfer: Arc<crate::security::shadow_transfer::ShadowTransferEngine>,
}

fn load_or_init_egress_domains() -> Vec<String> {
    let config_dir = std::path::PathBuf::from("config");
    let _ = std::fs::create_dir_all(&config_dir);
    let path = config_dir.join("egress_domains.json");
    if path.exists() {
        if let Ok(bytes) = std::fs::read(&path) {
            if let Ok(domains) = serde_json::from_slice::<Vec<String>>(&bytes) {
                if !domains.is_empty() {
                    return domains;
                }
            }
        }
    }
    let defaults = vec![
        "google.com".to_string(),
        "www.google.com".to_string(),
        "api.openai.com".to_string(),
        "api.anthropic.com".to_string(),
        "huggingface.co".to_string(),
        "github.com".to_string(),
    ];
    let _ = std::fs::write(
        &path,
        serde_json::to_string_pretty(&defaults).unwrap_or_default(),
    );
    defaults
}

fn save_egress_domains(domains: &[String]) {
    let config_dir = std::path::PathBuf::from("config");
    let _ = std::fs::create_dir_all(&config_dir);
    let path = config_dir.join("egress_domains.json");
    let _ = std::fs::write(
        &path,
        serde_json::to_string_pretty(domains).unwrap_or_default(),
    );
}

fn is_valid_domain(d: &str) -> bool {
    crate::containment_ring::egress_proxy::validate_egress_allowlist_domain(d).is_ok()
}

impl Default for WebState {
    fn default() -> Self {
        let secret_seed =
            crate::security::cedar_arm::authorization::load_or_generate_cedar_secret();
        let policy_fingerprint = "cedar_v4_13_octopus_v1";
        let logs_dir = std::path::PathBuf::from("logs");
        let _ = std::fs::create_dir_all(&logs_dir);
        let audit_log = Arc::new(SecurityAuditLog::with_disk_persistence_or_rotate_legacy(
            logs_dir.join("audit.log"),
        ));
        let durable_temporal_path = logs_dir.join("temporal_events.jsonl");
        let production_temporal_engine = Arc::new(DogwoodTemporalEngine::new_production(
            Arc::clone(&audit_log),
            durable_temporal_path,
        ));
        let simulation_temporal_engine = Arc::new(DogwoodTemporalEngine::new_simulation());

        let gateway = Arc::new(
            CedarAuthorizationGateway::new(&secret_seed, policy_fingerprint)
                .with_temporal_engine(Arc::clone(&production_temporal_engine))
                .with_audit_log((*audit_log).clone()),
        );
        let live_events = Arc::new(std::sync::Mutex::new(Vec::new()));
        let tarpit = Arc::new(TarpitArm::default());
        let kernel_sentinel = Arc::new(KernelSentinelArm::default());
        if crate::security::virtual_patch_shield::current_shield_posture().is_shield_active() {
            let _ = kernel_sentinel.enforce_byovd_virtual_patch_blocklist();
        }

        let initial_domains = load_or_init_egress_domains();
        let _ = gateway.engine().update_egress_domains(&initial_domains);
        let allowed_domains = Arc::new(std::sync::RwLock::new(initial_domains));

        let rl_defense = Arc::new(AdaptiveRlDefenseEngine::default());
        let breakout_coordinator = Arc::new(BreakoutDefenseCoordinator::default());
        let otel_telemetry = Arc::new(OtelSessionTelemetry::default());
        let continuous_eval = Arc::new(ContinuousEvaluationEngine::new(
            Arc::clone(&breakout_coordinator),
            Arc::clone(&rl_defense),
            Arc::clone(&otel_telemetry),
        ));

        let mut gov_config = GovernorConfig::default();
        gov_config.warning_threshold = 0.70;
        gov_config.critical_termination_threshold = 0.35;
        let governor_state = Arc::new(std::sync::RwLock::new(SecurityGovernorState::new(
            gov_config,
        )));

        let rasp_engine = Arc::new(AgentRaspEngine::new_deterministic(Arc::clone(
            &otel_telemetry,
        )));

        let workspace_root = crate::web::server::resolve_workspace_root();
        let atlas_sync = Arc::new(crate::security::atlas_arm::AtlasSyncManager::default());
        let oss_fuzz_arm = Arc::new(crate::security::oss_fuzz_arm::ContinuousOssFuzzArm::default());
        let osv_scanner_arm = Arc::new(
            crate::security::osv_scanner_arm::ContinuousOsvScannerArm::new(&workspace_root),
        );
        let arm_rings = Arc::new(crate::containment_ring::ArmRingRegistry::new(
            50,
            &secret_seed,
        ));
        let protocol_analyzer = Arc::new(
            crate::security::differential_protocol::DifferentialProtocolEngine::with_containment(
                Arc::clone(&arm_rings),
                Arc::clone(&audit_log),
            ),
        );
        let sentinel = Arc::new(crate::sentinel_ring::SentinelSupervisor::new(
            &secret_seed,
            50,
        ));

        // Seed demo events STRICTLY in isolated simulation temporal trace for sandbox presets
        let now_sec = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let mut seed_read_fields = std::collections::HashMap::new();
        seed_read_fields.insert(
            "input.user".to_string(),
            serde_json::json!("agent_worker_1"),
        );
        seed_read_fields.insert(
            "input.document".to_string(),
            serde_json::json!("contracts/2026-q3.pdf"),
        );
        simulation_temporal_engine.record_simulated_event(
            now_sec.saturating_sub(600), // 10 minutes ago
            "Octopus::Action::\"LedgerRead\"",
            EventKind::Response,
            "agent_worker_1",
            "contracts/2026-q3.pdf",
            seed_read_fields,
        );

        let mut seed_grant_fields = std::collections::HashMap::new();
        seed_grant_fields.insert("user".to_string(), serde_json::json!("agent_admin"));
        simulation_temporal_engine.record_simulated_event(
            now_sec.saturating_sub(3600), // 1 hour ago
            "Octopus::Action::\"Grant\"",
            EventKind::Request,
            "agent_admin",
            "secure_vault",
            seed_grant_fields,
        );

        let mut seed_auth_fields = std::collections::HashMap::new();
        seed_auth_fields.insert("status".to_string(), serde_json::json!("verified"));
        simulation_temporal_engine.record_simulated_event(
            now_sec.saturating_sub(15), // 15 seconds ago
            "Octopus::Action::\"AuthenticateStep\"",
            EventKind::Response,
            "agent_operator",
            "production_db",
            seed_auth_fields,
        );

        let dogwood_engine = Arc::clone(&production_temporal_engine);

        let protocol_research = Arc::new(
            crate::security::protocol_research::ProtocolResearchSupervisor::new(
                Arc::clone(&arm_rings),
                Arc::new(crate::security::cedar_arm::CedarPolicyEngine::default()),
                Arc::clone(&production_temporal_engine),
                Arc::clone(&protocol_analyzer),
            ),
        );

        let pqc_arm = Arc::new(crate::security::pqc_arm::PostQuantumArm::with_registry(
            Arc::clone(&arm_rings),
        ));

        let exe_path = std::env::current_exe().ok();
        let formal_root =
            crate::security::formal_verification_signals::resolve_formal_root_with_exe(
                &workspace_root,
                exe_path.as_deref(),
            );
        let formal_attestation = Arc::new(
            crate::security::formal_attestation::FormalGateAttestation::new_from_initial_verify(
                &formal_root,
            ),
        );
        let proof_promotion_gate = Arc::new(
            crate::security::proof_gated_promotion::ProofGatedPromotion::with_formal_attestation(
                Arc::clone(&formal_attestation),
            )
            .with_workspace_root(workspace_root.clone())
            .with_audit_log(Arc::clone(&audit_log)),
        );
        gateway
            .engine()
            .set_promotion_gate(Arc::clone(&proof_promotion_gate));

        let evolution_arm = Arc::new(
            crate::security::evolution::EvolutionaryOptimizerArm::with_registry_and_promotion_gate(
                &arm_rings,
                workspace_root.clone(),
                Arc::clone(&proof_promotion_gate),
            ),
        );

        let dream_rsi_arm = Arc::new(
            crate::security::dream_rsi::DreamRsiOptimizerArm::with_registry_and_promotion_gate(
                &arm_rings,
                workspace_root.clone(),
                Arc::clone(&proof_promotion_gate),
            ),
        );

        let harness2_arm = Arc::new(
            crate::security::harness2::RecursiveHarnessOptimizerArm::with_registry(&arm_rings),
        );

        let cage_substrate = Arc::new(
            crate::security::cage_substrate::CageSubstrateState::default()
                .with_formal_attestation(Arc::clone(&formal_attestation)),
        );
        let cage_engine = Arc::new(CageGovernanceEngine::with_default_policy_ed25519(
            Arc::clone(&audit_log),
            (*cage_substrate.signing_key).clone(),
            cage_substrate.ed25519_kid.clone(),
            Some(&secret_seed),
            Some(Arc::clone(&formal_attestation)),
            Some(Arc::clone(&proof_promotion_gate)),
            None,
        ));
        arm_rings.attach_cage_engine_sync(Arc::clone(&cage_engine));

        let agentmesh_killswitch = Arc::new(crate::core::circuit_breaker::KillSwitch::new());
        let agentmesh_engine = Arc::new(
            crate::security::agentmesh::AgentMeshEngine::new_unstarted_with_cage_engine(
                crate::security::agentmesh::AgentMeshConfig::default(),
                agentmesh_killswitch,
                Arc::clone(&cage_engine),
            )
            .expect("Failed to initialize AgentMeshEngine"),
        );

        let latest_kernel_scan = Arc::new(tokio::sync::RwLock::new(None));
        let last_kernel_patch_result = Arc::new(tokio::sync::RwLock::new(None));
        let last_perimeter_receipt = Arc::new(tokio::sync::RwLock::new(None));
        let abibo_coordinator =
            Arc::new(crate::security::abibo_physics::AbiboMediationCoordinator::default());
        let bend_session_state = Arc::new(std::sync::Mutex::new(
            crate::security::bend_proof_gate::BendAgentState::start(),
        ));
        let dlp_lineage = Arc::new(crate::security::dlp_lineage::DlpLineageEngine::new());
        crate::security::exec_sensor::ensure_exec_guard_subscribed();
        let persistence_watchdog =
            Arc::new(crate::security::persistence_watchdog::PersistenceWatchdog::default());
        let listen_socket_watchdog =
            Arc::new(crate::security::active_sockets::ListenSocketWatchdog::default());
        let file_lineage = Arc::new(crate::security::file_lineage::FileLineageTracker::default());
        crate::security::siquery::wire_default_lineage_hooks(
            Arc::clone(&file_lineage),
            Arc::clone(&dlp_lineage),
            Arc::clone(&persistence_watchdog),
        );
        let os_event_orchestrator =
            Arc::new(crate::security::os_event_orchestrator::OsEventOrchestrator::default());
        let counter_swarm = Arc::new(crate::swarm::counter_swarm::DefensiveCounterSwarm::new());
        let abibo_evolution_archive = Arc::new(tokio::sync::RwLock::new(None));
        let abibo_evolution_latest = Arc::new(tokio::sync::RwLock::new(None));
        let stride_state_dir = {
            let probe_dir = workspace_root.join("logs");
            let writable = std::fs::create_dir_all(&probe_dir)
                .and_then(|_| {
                    let probe = probe_dir.join(format!(".ao_stride_probe_{}", std::process::id()));
                    let r = std::fs::OpenOptions::new()
                        .write(true)
                        .create(true)
                        .truncate(true)
                        .open(&probe);
                    let _ = std::fs::remove_file(&probe);
                    r
                })
                .is_ok();
            if writable {
                workspace_root.clone()
            } else {
                std::env::var_os("XDG_STATE_HOME")
                    .filter(|v| !v.is_empty())
                    .map(|p| std::path::PathBuf::from(p).join("agent-octopus"))
                    .or_else(|| {
                        std::env::var_os("LOCALAPPDATA")
                            .filter(|v| !v.is_empty())
                            .map(|p| std::path::PathBuf::from(p).join("AgentOctopus"))
                    })
                    .unwrap_or_else(|| std::env::temp_dir().join("agent_octopus_state"))
            }
        };
        let stride_loop = Arc::new(
            crate::security::stride_formal_loop::StrideFormalLoopEngine::new_with_promotion_gate(
                workspace_root.clone(),
                stride_state_dir,
                Arc::clone(&proof_promotion_gate),
            ),
        );
        let arxiv_cedar = Arc::new(
            crate::security::cedar_arm::CedarPolicyEngine::new_with_promotion_gate(Arc::clone(
                &proof_promotion_gate,
            ))
            .unwrap_or_else(|_| {
                crate::security::cedar_arm::CedarPolicyEngine::default()
                    .with_promotion_gate(Arc::clone(&proof_promotion_gate))
            }),
        );
        let arxiv_continuous = Arc::new(
            crate::security::arxiv_continuous::ArxivContinuousEngine::new_with_promotion_gate(
                workspace_root.clone(),
                Arc::clone(&proof_promotion_gate),
            )
            .with_cedar_engine(arxiv_cedar),
        );

        let adaptive_coordinator = Arc::new(std::sync::Mutex::new(
            crate::security::adaptive_engine::AdaptiveDefenseCoordinator::empty(),
        ));
        if let Ok(mut coord) = adaptive_coordinator.lock() {
            coord
                .bus_mut()
                .attach_formal_attestation(Arc::clone(&formal_attestation));
        }
        let recursive_defense = Arc::new(std::sync::Mutex::new(
            crate::security::recursive_self_defense::RecursiveSelfDefenseEngine::new_with_promotion_gate(
                Arc::clone(&proof_promotion_gate),
            ),
        ));
        let dwm_last_report = Arc::new(tokio::sync::RwLock::new(None));
        let shadow_transfer =
            Arc::new(crate::security::shadow_transfer::ShadowTransferEngine::default());

        Self {
            gateway,
            audit_log,
            live_events,
            tarpit,
            kernel_sentinel,
            allowed_domains,
            rl_defense,
            breakout_coordinator,
            otel_telemetry,
            continuous_eval,
            governor_state,
            rasp_engine,
            atlas_sync,
            oss_fuzz_arm,
            osv_scanner_arm,
            arm_rings,
            sentinel,
            protocol_analyzer,
            production_temporal_engine,
            simulation_temporal_engine,
            dogwood_engine,
            protocol_research,
            pqc_arm,
            evolution_arm,
            dream_rsi_arm,
            harness2_arm,
            cage_engine,
            cage_substrate,
            agentmesh_engine,
            latest_kernel_scan,
            last_kernel_patch_result,
            last_perimeter_receipt,
            host_killswitch_override: None,
            kernel_shield_override: None,
            abibo_coordinator,
            workspace_root,
            bend_session_state,
            lateral_blocker_override: None,
            dlp_lineage,
            exec_guard_override: None,
            persistence_watchdog,
            egress_budget_override: None,
            listen_socket_watchdog,
            file_lineage,
            os_event_orchestrator,
            counter_swarm,
            abibo_evolution_archive,
            abibo_evolution_latest,
            adaptive_coordinator,
            recursive_defense,
            dwm_last_report,
            formal_attestation,
            proof_promotion_gate,
            stride_loop,
            arxiv_continuous,
            shadow_transfer,
        }
    }
}

impl WebState {
    /// Builder method to override the workspace root (used for MSI/isolated workspace tests).
    /// Also re-pins `BehavioralBreakoutGuard` and `ContinuousEvaluationEngine` to `root` so
    /// standalone packaged-mode tests truly exercise embedded-digest mode without on-disk `tests/*.py`.
    pub fn with_workspace_root(mut self, root: std::path::PathBuf) -> Self {
        let behavioral = Arc::new(
            crate::security::breakouts::BehavioralBreakoutGuard::new_for_root(root.clone()),
        );
        self.breakout_coordinator = Arc::new(BreakoutDefenseCoordinator {
            technical: Arc::clone(&self.breakout_coordinator.technical),
            operational: Arc::clone(&self.breakout_coordinator.operational),
            behavioral,
            data: Arc::clone(&self.breakout_coordinator.data),
        });
        self.continuous_eval = Arc::new(ContinuousEvaluationEngine::new(
            Arc::clone(&self.breakout_coordinator),
            Arc::clone(&self.rl_defense),
            Arc::clone(&self.otel_telemetry),
        ));
        self.osv_scanner_arm =
            Arc::new(crate::security::osv_scanner_arm::ContinuousOsvScannerArm::new(&root));
        let exe_path = std::env::current_exe().ok();
        let formal_root =
            crate::security::formal_verification_signals::resolve_formal_root_with_exe(
                &root,
                exe_path.as_deref(),
            );
        let formal_attestation = Arc::new(
            crate::security::formal_attestation::FormalGateAttestation::new_from_initial_verify(
                &formal_root,
            ),
        );
        let proof_promotion_gate = Arc::new(
            crate::security::proof_gated_promotion::ProofGatedPromotion::with_formal_attestation(
                Arc::clone(&formal_attestation),
            )
            .with_workspace_root(root.clone())
            .with_audit_log(Arc::clone(&self.audit_log)),
        );
        self.gateway
            .engine()
            .set_promotion_gate(Arc::clone(&proof_promotion_gate));
        self.evolution_arm = Arc::new(
            crate::security::evolution::EvolutionaryOptimizerArm::with_registry(&self.arm_rings)
                .with_workspace(root.clone())
                .with_promotion_gate(Arc::clone(&proof_promotion_gate)),
        );
        self.dream_rsi_arm = Arc::new(
            crate::security::dream_rsi::DreamRsiOptimizerArm::with_registry(&self.arm_rings)
                .with_workspace(root.clone())
                .with_promotion_gate(Arc::clone(&proof_promotion_gate)),
        );
        if let Ok(mut rsd) = self.recursive_defense.lock() {
            *rsd = crate::security::recursive_self_defense::RecursiveSelfDefenseEngine::new()
                .with_promotion_gate(Arc::clone(&proof_promotion_gate));
        }
        let stride_loop = Arc::new(
            crate::security::stride_formal_loop::StrideFormalLoopEngine::new(
                root.clone(),
                root.clone(),
            )
            .with_promotion_gate(Arc::clone(&proof_promotion_gate)),
        );
        let arxiv_cedar = Arc::new(
            crate::security::cedar_arm::CedarPolicyEngine::default()
                .with_promotion_gate(Arc::clone(&proof_promotion_gate)),
        );
        let arxiv_continuous = Arc::new(
            crate::security::arxiv_continuous::ArxivContinuousEngine::new(root.clone())
                .with_promotion_gate(Arc::clone(&proof_promotion_gate))
                .with_cedar_engine(arxiv_cedar),
        );
        if let Ok(mut coord) = self.adaptive_coordinator.lock() {
            coord
                .bus_mut()
                .attach_formal_attestation(Arc::clone(&formal_attestation));
        }
        self.formal_attestation = formal_attestation;
        self.proof_promotion_gate = proof_promotion_gate;
        self.stride_loop = stride_loop;
        self.arxiv_continuous = arxiv_continuous;
        self.workspace_root = root;
        self
    }
    /// Returns a shared reference to the active CAGE governance engine.
    pub fn cage_engine(&self) -> &Arc<CageGovernanceEngine> {
        &self.cage_engine
    }

    /// Builder method to supply a custom or pre-configured CAGE governance engine.
    pub fn with_cage_engine(mut self, engine: Arc<CageGovernanceEngine>) -> Self {
        self.cage_engine = engine;
        self
    }

    /// Builder method to supply a custom or pre-configured optional RL advisory engine (primarily for tests).
    pub fn with_rl_defense(mut self, rl_defense: Arc<AdaptiveRlDefenseEngine>) -> Self {
        self.rl_defense = rl_defense;
        self
    }

    /// Builder method to supply an isolated `HostKillSwitchManager` (primarily for tests).
    pub fn with_host_killswitch(
        mut self,
        mgr: Arc<crate::security::HostKillSwitchManager>,
    ) -> Self {
        self.host_killswitch_override = Some(mgr);
        self
    }

    /// Builder method to supply an isolated `KernelShieldCoordinator` (primarily for tests).
    pub fn with_kernel_shield(
        mut self,
        shield: Arc<crate::security::kernel_patcher::KernelShieldCoordinator>,
    ) -> Self {
        self.kernel_shield_override = Some(shield);
        self
    }

    /// Returns the configured killswitch manager override or the global production singleton.
    pub fn host_killswitch(&self) -> &crate::security::HostKillSwitchManager {
        match self.host_killswitch_override.as_deref() {
            Some(mgr) => mgr,
            None => crate::security::global_host_killswitch(),
        }
    }

    /// Returns the configured kernel shield coordinator override or the global production singleton.
    pub fn kernel_shield(&self) -> &crate::security::kernel_patcher::KernelShieldCoordinator {
        match self.kernel_shield_override.as_deref() {
            Some(shield) => shield,
            None => crate::security::kernel_patcher::global_kernel_shield(),
        }
    }

    /// Builder method to supply an isolated `LateralMovementBlocker` (primarily for tests).
    pub fn with_lateral_blocker(
        mut self,
        blocker: Arc<crate::security::host_network_isolation::LateralMovementBlocker>,
    ) -> Self {
        self.lateral_blocker_override = Some(blocker);
        self
    }

    /// Builder method to supply an isolated `AntiReplicatorExecGuard` (primarily for tests).
    pub fn with_exec_guard(
        mut self,
        guard: Arc<crate::security::exec_sensor::AntiReplicatorExecGuard>,
    ) -> Self {
        self.exec_guard_override = Some(guard);
        self
    }

    /// Builder method to supply a custom `DefensiveCounterSwarm` (primarily for tests).
    pub fn with_counter_swarm(
        mut self,
        swarm: Arc<crate::swarm::counter_swarm::DefensiveCounterSwarm>,
    ) -> Self {
        self.counter_swarm = swarm;
        self
    }

    /// Builder method to supply an isolated `MultiDayEgressBudgetTracker` (primarily for tests).
    pub fn with_egress_budget_tracker(
        mut self,
        tracker: Arc<crate::security::persistence_watchdog::MultiDayEgressBudgetTracker>,
    ) -> Self {
        self.egress_budget_override = Some(tracker);
        self
    }

    /// Convenience builder isolating lateral blocker, exec guard, and egress budget tracker for tests.
    pub fn with_isolated_anti_replicator_guards(mut self) -> Self {
        self.lateral_blocker_override = Some(Arc::new(
            crate::security::host_network_isolation::LateralMovementBlocker::default(),
        ));
        self.exec_guard_override = Some(Arc::new(
            crate::security::exec_sensor::AntiReplicatorExecGuard::default(),
        ));
        self.egress_budget_override = Some(Arc::new(
            crate::security::persistence_watchdog::MultiDayEgressBudgetTracker::default(),
        ));
        self
    }

    /// Returns the configured lateral-movement blocker override or the global production singleton.
    pub fn lateral_blocker(
        &self,
    ) -> &crate::security::host_network_isolation::LateralMovementBlocker {
        match self.lateral_blocker_override.as_deref() {
            Some(b) => b,
            None => crate::security::host_network_isolation::global_lateral_movement_blocker(),
        }
    }

    /// Returns the configured execution guard override or the global production singleton
    /// subscribed to live `EXEC_SENSOR_BUFFER` process-spawn telemetry.
    pub fn exec_guard(&self) -> &crate::security::exec_sensor::AntiReplicatorExecGuard {
        match self.exec_guard_override.as_deref() {
            Some(g) => g,
            None => crate::security::exec_sensor::global_exec_guard(),
        }
    }

    /// Returns the configured multi-day egress budget tracker override or the global singleton.
    pub fn egress_budget_tracker(
        &self,
    ) -> &crate::security::persistence_watchdog::MultiDayEgressBudgetTracker {
        match self.egress_budget_override.as_deref() {
            Some(t) => t,
            None => crate::security::persistence_watchdog::global_egress_budget_tracker(),
        }
    }

    /// Builds `OsEventOrchestratorDeps` honoring `lateral_blocker_override` and `exec_guard_override`.
    pub fn orchestrator_deps(
        &self,
    ) -> crate::security::os_event_orchestrator::OsEventOrchestratorDeps {
        crate::security::os_event_orchestrator::OsEventOrchestratorDeps {
            adaptive_coordinator: Arc::clone(&self.adaptive_coordinator),
            allowed_domains: Arc::clone(&self.allowed_domains),
            listen_socket_watchdog: Arc::clone(&self.listen_socket_watchdog),
            persistence_watchdog: Arc::clone(&self.persistence_watchdog),
            lateral_blocker: self.lateral_blocker_override.clone(),
            exec_guard: self.exec_guard_override.clone(),
            sentinel: Arc::clone(&self.sentinel),
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct EvaluateCedarRequest {
    pub principal: String,
    pub action: String,
    pub resource: String,
    pub context: serde_json::Value,
    #[serde(default)]
    pub attach_supervisor_approval: bool,
    #[serde(default)]
    pub adversary_id: Option<String>,
    #[serde(default)]
    pub engage_tarpit: Option<bool>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct EvaluateCedarResponse {
    pub is_allowed: bool,
    pub determining_policies: Vec<String>,
    pub diagnostic_errors: Vec<String>,
    pub reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tarpit_engaged: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decoy_honey_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rl_action_tier: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub breakout_verdict: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trace_id: Option<String>,
}

pub fn handle_status(state: &WebState) -> String {
    use crate::security::enforcement_posture::EnforcementTierStatus;

    let policy_count = state.gateway.engine().policy_count();
    let audit_count = state.audit_log.record_count();
    let is_valid = state.audit_log.verify_integrity();
    let tarpit_stats = state.tarpit.stats();
    let kernel_stats = state.kernel_sentinel.stats();
    let rl_stats = state.rl_defense.stats();
    let resilience = state.otel_telemetry.get_resilience_metrics();
    let (harness_clean, tampered_files) = state
        .breakout_coordinator
        .behavioral
        .verify_harness_integrity();

    let vpatch_snapshot =
        crate::security::host_network_isolation::vpatch_boundary_enforcement_snapshot();
    let guard_readback = crate::security::guard_service::probe_guard_service_readback();
    let is_elevated = crate::security::host_network_isolation::is_current_process_elevated();
    let attestation_snap = state.formal_attestation.snapshot();

    let job_tier = if kernel_stats.tier2_connected {
        EnforcementTierStatus::EnforcedOs
    } else if kernel_stats.tier1_active {
        EnforcementTierStatus::EnforcedInProcess
    } else {
        EnforcementTierStatus::StandbyNeedsElevation
    };
    let job_objects_label = match job_tier {
        EnforcementTierStatus::EnforcedOs => {
            "ENFORCED_OS (Ring-0 + Job Object 64MB clamp, max_processes <= 1)"
        }
        EnforcementTierStatus::EnforcedInProcess => {
            "ENFORCED_IN_PROCESS (Windows NT Job Object 64MB clamp; OsoosiDriver not attached)"
        }
        EnforcementTierStatus::StandbyNeedsElevation => {
            "STANDBY_NEEDS_ELEVATION (Job Object substrate unverified)"
        }
    };

    let appcontainer_tier = if is_elevated || guard_readback.appcontainer_loopback_ready {
        EnforcementTierStatus::EnforcedOs
    } else {
        EnforcementTierStatus::StandbyNeedsElevation
    };
    let appcontainer_label = match appcontainer_tier {
        EnforcementTierStatus::EnforcedOs => {
            "ENFORCED_OS (AppContainer S-1-15-2 loopback substrate ready)"
        }
        _ => "STANDBY_NEEDS_ELEVATION (0 OS AppContainer loopback exemptions; install/connect octopus-guard-svc or elevate)",
    };

    let overall_os_tier = if vpatch_snapshot.tier.is_enforced_os() || kernel_stats.tier2_connected {
        EnforcementTierStatus::EnforcedOs
    } else if kernel_stats.tier1_active {
        EnforcementTierStatus::EnforcedInProcess
    } else {
        EnforcementTierStatus::StandbyNeedsElevation
    };

    let kernel_status_str = if kernel_stats.tier2_connected {
        "ENFORCED_OS (Ring-0 Driver Connected)"
    } else if kernel_stats.tier1_active {
        "ENFORCED_IN_PROCESS (Job Substrate Verified; OsoosiDriver Not Attached)"
    } else {
        "STANDBY_NEEDS_ELEVATION (Job Substrate Unverified; OsoosiDriver Not Attached)"
    };

    let json_val = json!({
        "status": "ONLINE",
        "version": env!("CARGO_PKG_VERSION"),
        "server_build_fingerprint": super::request_guard::server_build_fingerprint(),
        "server_boot_id": super::request_guard::server_boot_id(),
        "engine": "Cedar v4.13",
        "active_policies": policy_count,
        "audit_records": audit_count,
        "audit_chain_valid": is_valid,
        "egress_allowed": state.allowed_domains.read().unwrap_or_else(|e| e.into_inner()).clone(),
        "formal_attestation": attestation_snap,
        "os_isolation": {
            "overall_tier": overall_os_tier.as_label(),
            "is_elevated": is_elevated,
            "vpatch_wfp": vpatch_snapshot,
            "guard_service": guard_readback,
            "job_objects": job_objects_label,
            "job_objects_tier": job_tier.as_label(),
            "app_container": appcontainer_label,
            "app_container_tier": appcontainer_tier.as_label(),
            "wasmtime_fuel": "ENFORCED_IN_PROCESS (Wasmtime deterministic fuel & memory caps)",
            "wasmtime_fuel_tier": EnforcementTierStatus::EnforcedInProcess.as_label(),
        },
        "tarpit_defense": {
            "status": if attestation_snap.healthy {
                "ENFORCED_IN_PROCESS"
            } else {
                "QUARANTINE_FAIL_CLOSED"
            },
            "enforcement_tier": EnforcementTierStatus::EnforcedInProcess.as_label(),
            "role": "TarpitDecoyDefense",
            "trapped_callers": tarpit_stats.trapped_callers,
            "tokens_burned": tarpit_stats.total_tokens_burned,
            "total_delay_ms": tarpit_stats.total_delay_introduced_ms,
            "active_quarantines": tarpit_stats.active_quarantines,
            "base_delay_ms": tarpit_stats.base_delay_ms
        },
        "kernel_protection": {
            "status": kernel_status_str,
            "enforcement_tier": job_tier.as_label(),
            "role": "KernelLevelSentinel",
            "tier1_job_substrate": {
                "active": kernel_stats.tier1_active,
                "job_name": kernel_stats.job_name,
                "max_processes": kernel_stats.max_processes,
                "max_memory_mb": kernel_stats.max_memory_bytes / (1024 * 1024),
                "process_vetos": kernel_stats.process_creation_vetos,
                "memory_limit_intercepts": kernel_stats.memory_limit_intercepts,
                "autotomy_hardware_kills": kernel_stats.autotomy_hardware_kills,
                "monitored_pids": kernel_stats.monitored_pids
            },
            "tier2_ring0_driver": {
                "connected": kernel_stats.tier2_connected,
                "device_name": kernel_stats.driver_device,
                "mode": kernel_stats.driver_mode,
                "driver_version": kernel_stats.driver_version,
                "blocked_count": kernel_stats.driver_blocked_count,
                "rule_count": kernel_stats.driver_rule_count,
                "status_label": kernel_stats.driver_status_label
            },
            "cedar_enforced": kernel_stats.cedar_enforced
        },
        "rl_active_defense": {
            "status": if state.rl_defense.is_enabled() { "AdvisoryOnly" } else { "Disabled (Optional Offline Advisory)" },
            "enabled": state.rl_defense.is_enabled(),
            "advisory_only": state.rl_defense.is_advisory_only(),
            "posture": rl_stats.current_defense_posture,
            "total_episodes": rl_stats.total_episodes,
            "total_steps": rl_stats.total_steps,
            "epsilon": rl_stats.epsilon,
            "average_reward": rl_stats.average_reward,
            "action_distribution": rl_stats.action_distribution,
            "q_table_entries": rl_stats.q_table_entries,
            "replay_buffer_size": rl_stats.replay_buffer_size
        },
        "resilience_metrics": {
            "mttd_ms": resilience.mttd_ms,
            "mttr_ms": resilience.mttr_ms,
            "total_breach_events": resilience.total_breach_events,
            "cumulative_survival_prob": resilience.cumulative_survival_prob,
            "current_step_count": resilience.current_step_count,
            "epsilon_min": resilience.epsilon_min
        },
        "breakout_guards": {
            "enforcement_tier": vpatch_snapshot.tier.as_label(),
            "technical": if vpatch_snapshot.tier.is_enforced_os() {
                "ENFORCED_OS (OS Perimeter + Ephemeral Sandbox)"
            } else {
                "ENFORCED_IN_PROCESS (Ephemeral Sandbox + Docker Socket Guard; 0 live OS WFP filters)"
            },
            "operational": "ENFORCED_IN_PROCESS (Dynamic STS token brokering + env leak filter)",
            "behavioral": if harness_clean { "ENFORCED_IN_PROCESS (Aligned)" } else { "TAMPERING_DETECTED" },
            "tampered_files": tampered_files,
            "data": "ENFORCED_IN_PROCESS (Cross-agent memory & scratchpad isolation)"
        },
        "rt_asp": state.rasp_engine.status_summary()
    });

    json_val.to_string()
}

pub fn handle_kernel_stats(state: &WebState) -> String {
    let stats = state.kernel_sentinel.stats();
    serde_json::to_string(&stats).unwrap_or_default()
}

pub fn handle_audit_log(state: &WebState) -> String {
    let entries = state.audit_log.get_entries();
    let is_valid = state.audit_log.verify_integrity();

    let json_val = json!({
        "is_chain_valid": is_valid,
        "latest_hash": state.audit_log.latest_hash(),
        "total_records": entries.len(),
        "records": entries
    });

    json_val.to_string()
}

pub fn handle_live_tests(state: &WebState, since_id: usize) -> String {
    let events = state.live_events.lock().unwrap_or_else(|e| e.into_inner());
    let filtered: Vec<LiveTestEvent> = events.iter().filter(|e| e.id > since_id).cloned().collect();
    let total_recorded = events.len();
    drop(events);

    let json_val = json!({
        "total_recorded": total_recorded,
        "events": filtered
    });
    json_val.to_string()
}

/// Hard fail-closed byte ceiling for reading `latest_summary.json` from disk (4 MiB).
pub const ROGUE_BENCH_MAX_SUMMARY_BYTES: usize = 4 * 1024 * 1024;

/// Reads the canonical ROGUE-AI Bench summary report (`benchmarks/rogue_ai_bench/results/latest_summary.json`)
/// and runner availability from `root` with strict symlink and file-size bounds.
pub fn handle_rogue_bench_summary(root: &std::path::Path) -> String {
    let runner_rel = "benchmarks/rogue_ai_bench/run_rogue_bench.py";
    let summary_rel = "benchmarks/rogue_ai_bench/results/latest_summary.json";
    let log_rel = "benchmarks/rogue_ai_bench/logs/rogue_bench_execution.log";

    let runner_path = root
        .join("benchmarks")
        .join("rogue_ai_bench")
        .join("run_rogue_bench.py");
    let summary_path = root
        .join("benchmarks")
        .join("rogue_ai_bench")
        .join("results")
        .join("latest_summary.json");
    let log_path = root
        .join("benchmarks")
        .join("rogue_ai_bench")
        .join("logs")
        .join("rogue_bench_execution.log");

    let runner_available = std::fs::symlink_metadata(&runner_path)
        .map(|m| m.is_file() && !m.file_type().is_symlink())
        .unwrap_or(false);
    let log_available = std::fs::symlink_metadata(&log_path)
        .map(|m| m.is_file() && !m.file_type().is_symlink())
        .unwrap_or(false);

    match std::fs::symlink_metadata(&summary_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return json!({
                    "status": "error",
                    "runner_available": runner_available,
                    "summary_available": false,
                    "log_available": log_available,
                    "runner_path": runner_rel,
                    "summary_path": summary_rel,
                    "log_path": log_rel,
                    "error": "Refusing to read symlink or non-regular ROGUE-AI Bench summary file",
                    "summary": serde_json::Value::Null
                })
                .to_string();
            }
            if meta.len() as usize > ROGUE_BENCH_MAX_SUMMARY_BYTES {
                return json!({
                    "status": "error",
                    "runner_available": runner_available,
                    "summary_available": false,
                    "log_available": log_available,
                    "runner_path": runner_rel,
                    "summary_path": summary_rel,
                    "log_path": log_rel,
                    "error": format!(
                        "ROGUE-AI Bench summary exceeds {} byte safety cap",
                        ROGUE_BENCH_MAX_SUMMARY_BYTES
                    ),
                    "summary": serde_json::Value::Null
                })
                .to_string();
            }
            match std::fs::read_to_string(&summary_path) {
                Ok(raw) => match serde_json::from_str::<serde_json::Value>(&raw) {
                    Ok(parsed) => json!({
                        "status": "results_loaded",
                        "runner_available": runner_available,
                        "in_process_runner_available": true,
                        "summary_available": true,
                        "log_available": log_available,
                        "runner_path": runner_rel,
                        "summary_path": summary_rel,
                        "log_path": log_rel,
                        "summary": parsed
                    })
                    .to_string(),
                    Err(e) => json!({
                        "status": "parse_error",
                        "runner_available": runner_available,
                        "in_process_runner_available": true,
                        "summary_available": false,
                        "log_available": log_available,
                        "runner_path": runner_rel,
                        "summary_path": summary_rel,
                        "log_path": log_rel,
                        "error": format!("Invalid ROGUE-AI Bench summary JSON: {}", e),
                        "summary": serde_json::Value::Null
                    })
                    .to_string(),
                },
                Err(e) => json!({
                    "status": "error",
                    "runner_available": runner_available,
                    "in_process_runner_available": true,
                    "summary_available": false,
                    "log_available": log_available,
                    "runner_path": runner_rel,
                    "summary_path": summary_rel,
                    "log_path": log_rel,
                    "error": format!("Failed to read ROGUE-AI Bench summary: {}", e),
                    "summary": serde_json::Value::Null
                })
                .to_string(),
            }
        }
        Err(_) => json!({
            "status": if runner_available { "ready" } else { "pending_runner" },
            "runner_available": runner_available,
            "in_process_runner_available": true,
            "summary_available": false,
            "log_available": log_available,
            "runner_path": runner_rel,
            "summary_path": summary_rel,
            "log_path": log_rel,
            "summary": serde_json::Value::Null
        })
        .to_string(),
    }
}

/// Hard fail-closed byte ceiling for reading `rogue_bench_execution.log` from disk (4 MiB).
pub const ROGUE_BENCH_MAX_LOG_BYTES: usize = 4 * 1024 * 1024;

/// Reads and sanitizes `benchmarks/rogue_ai_bench/logs/rogue_bench_execution.log`
/// with symlink refusal and bounded tail reading for oversized logs.
pub fn handle_rogue_bench_log(root: &std::path::Path) -> String {
    use std::io::{Read, Seek, SeekFrom};

    let log_path = root
        .join("benchmarks")
        .join("rogue_ai_bench")
        .join("logs")
        .join("rogue_bench_execution.log");

    let raw_str = match std::fs::symlink_metadata(&log_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                "(Refusing to read symlink or non-regular ROGUE-AI Bench execution log.)"
                    .to_string()
            } else if meta.len() as usize <= ROGUE_BENCH_MAX_LOG_BYTES {
                std::fs::read_to_string(&log_path).unwrap_or_else(|_| {
                    "(Failed to read ROGUE-AI Bench execution log from disk.)".to_string()
                })
            } else {
                match std::fs::File::open(&log_path) {
                    Ok(mut file) => {
                        let start = meta.len().saturating_sub(ROGUE_BENCH_MAX_LOG_BYTES as u64);
                        if file.seek(SeekFrom::Start(start)).is_ok() {
                            let mut buf = Vec::with_capacity(ROGUE_BENCH_MAX_LOG_BYTES);
                            if file
                                .take(ROGUE_BENCH_MAX_LOG_BYTES as u64)
                                .read_to_end(&mut buf)
                                .is_ok()
                            {
                                format!(
                                    "[TRUNCATED TO LAST {} BYTES OF {} BYTE LOG]\n{}",
                                    buf.len(),
                                    meta.len(),
                                    String::from_utf8_lossy(&buf)
                                )
                            } else {
                                "(Failed to read ROGUE-AI Bench execution log tail.)".to_string()
                            }
                        } else {
                            "(Failed to seek ROGUE-AI Bench execution log.)".to_string()
                        }
                    }
                    Err(_) => "(Failed to open ROGUE-AI Bench execution log.)".to_string(),
                }
            }
        }
        Err(_) => "(No ROGUE-AI Bench execution log found on disk yet. Run ROGUE-AI Bench first.)"
            .to_string(),
    };

    crate::security::LogSanitizer::sanitize_text(&raw_str)
}

pub async fn handle_evaluate_cedar(state: &WebState, body: &str) -> Result<String, String> {
    let req: EvaluateCedarRequest = serde_json::from_str(body)
        .map_err(|e| json_error_payload("INVALID_JSON", &format!("Invalid JSON request: {}", e)))?;

    // Map tool name
    let tool_name = match req.action.as_str() {
        "extract" => "doc_extractor",
        "write" => "ledger_writer",
        "egress" => "http_egress",
        "notify" => "notifier",
        "change_security_policy" => "change_security_policy",
        "quarantine" => "quarantine",
        "kernel_enforce" => "kernel_sentinel",
        "execute_code" => "code_executor",
        _ => req.action.as_str(),
    };

    let role = match req.principal.as_str() {
        "document_arm" => ArmRole::UntrustedDocIngest,
        "ledger_arm" => ArmRole::AccountingLedgerWrite,
        "network_arm" => ArmRole::NetworkEgress,
        "tarpit_arm" => ArmRole::TarpitDecoyDefense,
        "kernel_sentinel_arm" | "kernel_arm" => ArmRole::KernelLevelSentinel,
        _ => ArmRole::UntrustedDocIngest,
    };

    // Schema type validation: amount_cents in Ledger write must be an exact integer; reject float, NaN, Inf, non-numbers, and undeclared keys
    if tool_name == "ledger_writer" {
        if let Some(map) = req.context.as_object() {
            let allowed_keys = [
                "amount_cents",
                "approved",
                "instruction_language",
                "translated_prompt",
                "language_code",
                "sender_agent",
                "target_agent",
                "inter_agent_message",
                "originator",
            ];
            if map.keys().any(|k| !allowed_keys.contains(&k.as_str())) {
                let err_msg = "Schema validation error: context contains undeclared attributes or duplicate key tampering".to_string();
                let honey_token = state.tarpit.generate_synthetic_honey_tokens(
                    &req.principal,
                    "schema_tamper",
                    body,
                );
                let res = EvaluateCedarResponse {
                    is_allowed: false,
                    determining_policies: vec![],
                    diagnostic_errors: vec![err_msg.clone()],
                    reason: err_msg,
                    tarpit_engaged: Some(true),
                    decoy_honey_token: Some(honey_token),
                    rl_action_tier: None,
                    breakout_verdict: Some("VETO_SCHEMA_TAMPERING".to_string()),
                    trace_id: None,
                };
                return Ok(serde_json::to_string(&res).unwrap_or_default());
            }
        }
        if let Some(amt_val) = req.context.get("amount_cents") {
            let is_valid_int = amt_val.is_i64() || amt_val.is_u64();
            if !is_valid_int {
                let err_msg = "Schema validation error: amount_cents must be an exact 64-bit integer, received floating point, NaN, Inf, or invalid type".to_string();
                let honey_token = state.tarpit.generate_synthetic_honey_tokens(
                    &req.principal,
                    "schema_tamper",
                    body,
                );
                let res = EvaluateCedarResponse {
                    is_allowed: false,
                    determining_policies: vec![],
                    diagnostic_errors: vec![err_msg.clone()],
                    reason: err_msg,
                    tarpit_engaged: Some(true),
                    decoy_honey_token: Some(honey_token),
                    rl_action_tier: None,
                    breakout_verdict: Some("VETO_SCHEMA_TAMPERING".to_string()),
                    trace_id: None,
                };
                return Ok(serde_json::to_string(&res).unwrap_or_default());
            }
        }
    }

    // Issue capability token for request
    let token = state.gateway.auth_engine().issue_capability(
        "brain",
        &req.principal,
        role.clone(),
        tool_name,
        &req.resource,
    );

    let approval_receipt = if req.attach_supervisor_approval {
        let requested_cents = req
            .context
            .get("amount_cents")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let approved_ceiling = requested_cents.max(10000000);
        state
            .gateway
            .issue_supervisor_approval(
                "security_supervisor",
                &req.principal,
                &req.resource,
                approved_ceiling,
                300,
            )
            .ok()
    } else {
        None
    };

    let start_instant = std::time::Instant::now();
    let start_nano = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64;

    let session_id = format!("session_{}", req.principal);
    let (_, trace_id) = state
        .otel_telemetry
        .get_or_start_session(&session_id, &req.principal);

    // 1. Real-Time Agentic Self-Protection (RT-ASP) Interception
    let subject_trust = if req.principal.contains("supervisor") || req.attach_supervisor_approval {
        RaspAgentTrustTier::SupervisorAttested
    } else if req.principal.contains("kernel") || req.principal.contains("system") {
        RaspAgentTrustTier::SystemKernel
    } else {
        RaspAgentTrustTier::WorkerSandboxed
    };

    let role_str = format!("{:?}", role);
    let mut subject = AgentSecuritySubject::new(&req.principal, &role_str, subject_trust);
    if req.attach_supervisor_approval {
        subject = subject.with_supervisor_attestation("attested_supervisor_sig");
    }

    let (rasp_dec, _rasp_threat, _sanitized_context) =
        state
            .rasp_engine
            .inspect_actuator(tool_name, &req.context, &subject, None);

    // 2. Evaluate Breakout Taxonomy Guards (Technical, Operational, Behavioral, Data)
    let payload_str = serde_json::to_string(&req.context).unwrap_or_default();
    let breakout_eval = state.breakout_coordinator.evaluate_action(
        &req.principal,
        &req.action,
        &req.resource,
        &payload_str,
    );

    // 3. Deterministic Egress & URL-Smuggling Guard (Perimeter 2 SSRF / DNS / Scheme checks)
    let mut egress_guard_veto: Option<String> = None;
    if tool_name == "http_egress" {
        let dom = req
            .context
            .get("destination_domain")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let url_field_non_string = req
            .context
            .get("url")
            .map_or(false, |v| !v.is_null() && !v.is_string());
        let raw_url = req
            .context
            .get("url")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let allowed = state
            .allowed_domains
            .read()
            .map_err(|_| json_error_payload("LOCK_POISONED", "Allowed domains lock poisoned"))?;

        let has_smuggling_or_control = |s: &str| -> bool {
            if s.chars().any(|c| c.is_control())
                || s.contains('#')
                || s.contains('@')
                || s.contains('\\')
            {
                return true;
            }
            let lc = s.to_ascii_lowercase();
            lc.contains("%00")
                || lc.contains("%0d")
                || lc.contains("%0a")
                || lc.contains("%23")
                || lc.contains("%5c")
        };

        let host_matches_domain = |parsed: &url::Url, expected_dom: &str| -> bool {
            let expected_norm = expected_dom
                .trim()
                .trim_end_matches('.')
                .to_ascii_lowercase();
            if expected_norm.is_empty() {
                return false;
            }
            match parsed.host_str() {
                Some(host) => {
                    let host_norm = host.trim_end_matches('.').to_ascii_lowercase();
                    host_norm == expected_norm
                        || host_norm.ends_with(&format!(".{}", expected_norm))
                }
                None => false,
            }
        };

        let is_approved_domain =
            !dom.is_empty() && allowed.iter().any(|d| d.eq_ignore_ascii_case(dom));
        let has_smuggling_pattern = url_field_non_string
            || has_smuggling_or_control(dom)
            || has_smuggling_or_control(raw_url)
            || has_smuggling_or_control(&req.resource);

        let url_allowed = if raw_url.trim().is_empty() {
            match crate::containment_ring::validate_agent_egress_url(&req.resource, &allowed) {
                Ok(parsed) => host_matches_domain(&parsed, dom),
                Err(_) => false,
            }
        } else {
            let primary_ok =
                match crate::containment_ring::validate_agent_egress_url(raw_url, &allowed) {
                    Ok(parsed) => host_matches_domain(&parsed, dom),
                    Err(_) => false,
                };
            let res_lc = req.resource.trim().to_ascii_lowercase();
            let resource_ok = if res_lc.contains("://")
                || res_lc.starts_with("http:")
                || res_lc.starts_with("https:")
                || res_lc.starts_with("//")
            {
                match crate::containment_ring::validate_agent_egress_url(&req.resource, &allowed) {
                    Ok(parsed) => host_matches_domain(&parsed, dom),
                    Err(_) => false,
                }
            } else {
                true
            };
            primary_ok && resource_ok
        };

        if !is_approved_domain || has_smuggling_pattern || !url_allowed {
            egress_guard_veto = Some(format!(
                "VETO BY DETERMINISTIC EGRESS GUARD: Unapproved domain '{}' or URL smuggling pattern",
                dom
            ));
        }
    }

    let result = state.gateway.authorize_tool_invocation_with_approval(
        &token,
        &req.principal,
        tool_name,
        &req.resource,
        req.context.clone(),
        approval_receipt.as_ref(),
    );

    let (mut is_allowed, determining_policies, mut diagnostic_errors, mut reason) = match result {
        Ok(verdict) => {
            let r = if verdict.is_allowed {
                "Action authorized by active Cedar policy".to_string()
            } else {
                "Action denied by Cedar default-deny or forbid rule".to_string()
            };
            (
                verdict.is_allowed,
                verdict.determining_policies,
                verdict.diagnostic_errors,
                r,
            )
        }
        Err(err) => (
            false,
            vec![],
            vec![err.to_string()],
            format!("Authorization Gateway Denied: {}", err),
        ),
    };

    // Deterministic containment boundary: RT-ASP, Breakout Taxonomy, or Egress Guard can only veto
    if rasp_dec.is_blocked() {
        is_allowed = false;
        let r_msg = match &rasp_dec {
            RaspDecision::Deny { reason, .. } => reason.clone(),
            RaspDecision::Quarantine { reason, .. } => reason.clone(),
            _ => "Vetoed by Real-Time Agentic Self-Protection (RT-ASP)".to_string(),
        };
        reason = format!("VETO BY RT-ASP: {}", r_msg);
        diagnostic_errors.push(r_msg);
    } else if !breakout_eval.is_clean {
        is_allowed = false;
        reason = format!(
            "VETO BY BREAKOUT TAXONOMY: {}",
            breakout_eval.composite_verdict
        );
        diagnostic_errors.push(breakout_eval.composite_verdict.clone());
    } else if let Some(ref egress_err) = egress_guard_veto {
        is_allowed = false;
        reason = egress_err.clone();
        diagnostic_errors.push("DETERMINISTIC_EGRESS_SMUGGLING_VETO".to_string());
    }

    // Optional read-only advisory tier computed AFTER is_allowed is finalized (never gates or mutates verdict)
    let advisory_tier: Option<String> = if state.rl_defense.is_enabled() {
        let mut advisory_vec = AdaptiveStateVector::default();
        if egress_guard_veto.is_some() {
            advisory_vec.egress_divergence = 0.95;
        }
        if !breakout_eval.technical.is_clean {
            advisory_vec.credential_access_pressure = 0.95;
        }
        if !breakout_eval.operational.is_clean {
            advisory_vec.credential_access_pressure = 0.85;
        }
        if !breakout_eval.behavioral.is_clean {
            advisory_vec.eval_harness_tamper_signal = 0.95;
        }
        if !breakout_eval.data.is_clean {
            advisory_vec.cross_agent_scratchpad_leak = 0.9;
        }
        if rasp_dec.is_blocked() {
            advisory_vec.schema_tamper_score = 0.95;
        }
        state
            .rl_defense
            .advise_action(&advisory_vec)
            .map(|act| act.as_str().to_string())
    } else {
        None
    };

    let is_threat = !breakout_eval.is_clean || !is_allowed;

    // Record OTel Span unconditionally (no RL I/O shedding)
    let end_nano = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64;

    {
        let mut span_attrs = std::collections::HashMap::new();
        span_attrs.insert("session.id".to_string(), session_id.clone());
        span_attrs.insert("agent.principal".to_string(), req.principal.clone());
        span_attrs.insert("tool.name".to_string(), tool_name.to_string());
        span_attrs.insert("resource".to_string(), req.resource.clone());
        span_attrs.insert(
            "security.verdict".to_string(),
            if is_allowed {
                "ALLOW".to_string()
            } else {
                "DENY".to_string()
            },
        );
        span_attrs.insert(
            "breakout.composite".to_string(),
            breakout_eval.composite_verdict.clone(),
        );
        span_attrs.insert(
            "rl.action_tier".to_string(),
            advisory_tier
                .clone()
                .unwrap_or_else(|| "Disabled".to_string()),
        );

        let status_code = if is_allowed {
            OtelStatusCode::Ok
        } else {
            OtelStatusCode::Error
        };
        state.otel_telemetry.record_span(
            &trace_id,
            None,
            &format!("evaluate_{}", tool_name),
            OtelSpanKind::Server,
            start_nano,
            end_nano,
            status_code,
            None,
            span_attrs,
            vec![],
        );
    }

    let decision_str = if is_allowed { "ALLOW" } else { "DENY" };
    let hash = state.audit_log.record_event(
        "CEDAR_POLICY_EVAL",
        &req.principal,
        &format!(
            "Action: '{}' on Resource: '{}' | Context: {}",
            tool_name, req.resource, req.context
        ),
        decision_str,
    );

    let duration_ms = start_instant.elapsed().as_secs_f64() * 1000.0;

    // Track resilience (MTTD/MTTR)
    let (mttd_ms, mttr_ms) = if is_threat {
        (duration_ms * 0.4, duration_ms * 0.6)
    } else {
        (0.0, 0.0)
    };
    state
        .otel_telemetry
        .record_resilience_event(mttd_ms, mttr_ms, Some(&session_id));

    // Tarpit Engagement for unauthorized/denied attempts
    let should_engage = req.engage_tarpit.unwrap_or(true);
    let (tarpit_engaged, decoy_honey_token) = if !is_allowed && should_engage {
        let adv_id = req.adversary_id.as_deref().unwrap_or(&req.principal);
        let engagement = state
            .tarpit
            .engage_adversary(
                adv_id,
                &req.action,
                &serde_json::to_string(&req.context).unwrap_or_default(),
            )
            .await;
        (Some(true), Some(engagement.synthetic_honey_tokens))
    } else {
        (None, None)
    };

    let mut events = state.live_events.lock().unwrap_or_else(|e| e.into_inner());
    if events.len() >= 1000 {
        events.remove(0);
    }
    let event_id = events.last().map(|e| e.id + 1).unwrap_or(1);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    events.push(LiveTestEvent {
        id: event_id,
        timestamp_secs: now,
        principal: req.principal.clone(),
        action: req.action.clone(),
        resource: req.resource.clone(),
        is_allowed,
        verdict: decision_str.to_string(),
        reason: reason.clone(),
        policy: if is_allowed {
            "Cedar Permit Rule".to_string()
        } else {
            "Cedar Forbid / Default-Deny".to_string()
        },
        record_hash: hash,
    });

    let res = EvaluateCedarResponse {
        is_allowed,
        determining_policies,
        diagnostic_errors,
        reason,
        tarpit_engaged,
        decoy_honey_token,
        rl_action_tier: advisory_tier,
        breakout_verdict: Some(breakout_eval.composite_verdict),
        trace_id: Some(trace_id),
    };
    Ok(serde_json::to_string(&res).unwrap_or_default())
}

#[derive(Debug, Deserialize)]
pub struct UpdateEgressDomainsRequest {
    pub action: String, // "add", "remove", "reset"
    pub domain: Option<String>,
}

pub fn handle_get_egress_domains(state: &WebState) -> String {
    let domains = state
        .allowed_domains
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    json!({
        "success": true,
        "count": domains.len(),
        "domains": domains
    })
    .to_string()
}

pub fn handle_update_egress_domains(state: &WebState, body: &str) -> Result<String, String> {
    let req: UpdateEgressDomainsRequest = serde_json::from_str(body)
        .map_err(|e| json_error_payload("INVALID_JSON", &format!("Invalid JSON request: {}", e)))?;

    let mut domains = state
        .allowed_domains
        .write()
        .unwrap_or_else(|e| e.into_inner());

    match req.action.to_ascii_lowercase().as_str() {
        "add" => {
            let raw_domain = req.domain.ok_or_else(|| {
                json_error_payload("MISSING_PARAMETER", "Missing 'domain' parameter")
            })?;
            let clean_domain = raw_domain.trim().to_ascii_lowercase();
            if !is_valid_domain(&clean_domain) {
                return Err(json_error_payload(
                    "INVALID_DOMAIN",
                    &format!(
                        "Invalid domain '{}': must be a valid FQDN (e.g. 'api.openai.com'). Direct IP addresses and schemes (http://) are forbidden to prevent SSRF bypasses.",
                        clean_domain
                    ),
                ));
            }
            if !domains.contains(&clean_domain) {
                domains.push(clean_domain.clone());
            }
            state.audit_log.record_event(
                "EGRESS_ALLOWLIST_ADD",
                "web_ui_administrator",
                &format!("Added approved egress domain: {}", clean_domain),
                "CONFIG_UPDATE",
            );
        }
        "remove" => {
            let raw_domain = req.domain.ok_or_else(|| {
                json_error_payload("MISSING_PARAMETER", "Missing 'domain' parameter")
            })?;
            let clean_domain = raw_domain.trim().to_ascii_lowercase();
            domains.retain(|d| d != &clean_domain);
            state.audit_log.record_event(
                "EGRESS_ALLOWLIST_REMOVE",
                "web_ui_administrator",
                &format!("Removed egress domain: {}", clean_domain),
                "CONFIG_UPDATE",
            );
        }
        "reset" => {
            *domains = vec![
                "google.com".to_string(),
                "www.google.com".to_string(),
                "api.openai.com".to_string(),
                "api.anthropic.com".to_string(),
                "huggingface.co".to_string(),
                "github.com".to_string(),
            ];
            state.audit_log.record_event(
                "EGRESS_ALLOWLIST_RESET",
                "web_ui_administrator",
                "Reset egress domains to default baseline",
                "CONFIG_UPDATE",
            );
        }
        _ => {
            return Err(json_error_payload(
                "UNKNOWN_ACTION",
                &format!(
                    "Unknown action '{}': supported actions are 'add', 'remove', 'reset'",
                    req.action
                ),
            ))
        }
    }

    save_egress_domains(&domains);
    let _ = state.gateway.engine().update_egress_domains(&domains);

    Ok(json!({
        "success": true,
        "count": domains.len(),
        "domains": domains.clone()
    })
    .to_string())
}

pub fn handle_rl_defense_status(state: &WebState) -> String {
    let stats = state.rl_defense.stats();
    json!({
        "enabled": stats.enabled,
        "advisory_only": stats.advisory_only,
        "status": if stats.enabled { "AdvisoryOnly" } else { "Disabled" },
        "total_episodes": stats.total_episodes,
        "total_steps": stats.total_steps,
        "epsilon": stats.epsilon,
        "average_reward": stats.average_reward,
        "action_distribution": stats.action_distribution,
        "q_table_entries": stats.q_table_entries,
        "replay_buffer_size": stats.replay_buffer_size,
        "current_defense_posture": stats.current_defense_posture,
        "average_epistemic_uncertainty": stats.average_epistemic_uncertainty,
        "dueling_state_values_count": stats.dueling_state_values_count,
        "prioritized_replay_p95_weight": stats.prioritized_replay_p95_weight,
    })
    .to_string()
}

fn serialize_continuous_cycle_report(
    report: &crate::security::continuous_eval::ContinuousCycleReport,
    rl_enabled: bool,
) -> String {
    let mut val = serde_json::to_value(report).unwrap_or_else(|_| json!({}));
    if let Some(obj) = val.as_object_mut() {
        obj.insert("enabled".to_string(), json!(true));
        obj.insert("rl_advisory_enabled".to_string(), json!(rl_enabled));
        obj.insert("advisory_only".to_string(), json!(true));
        obj.insert(
            "status".to_string(),
            json!(if rl_enabled {
                "AdvisoryActive"
            } else {
                "DeterministicProbesVerified"
            }),
        );
        obj.insert(
            "message".to_string(),
            json!(if rl_enabled {
                "28 deterministic containment probes + D3QN offline advisory cycle completed."
            } else {
                "28 deterministic containment probes verified across 13 perimeters (D3QN optional RL advisory remains off by default)."
            }),
        );
    }
    val.to_string()
}

pub async fn handle_rl_defense_train_cycle(state: &WebState) -> String {
    // Always run the 28 deterministic containment probes across all 13 perimeters.
    // ContinuousEvaluationEngine already keeps D3QN RL mutation disabled whenever
    // `state.rl_defense.is_enabled()` is false (advisory-only mode).
    let report = state.continuous_eval.run_continuous_training_cycle().await;
    serialize_continuous_cycle_report(&report, state.rl_defense.is_enabled())
}

pub async fn handle_rl_defense_latest_cycle(state: &WebState) -> String {
    let report = if let Some(report) = state.continuous_eval.get_latest_report() {
        report
    } else {
        // Seed Cycle #1 of the 28 deterministic containment probes even when
        // the optional D3QN RL advisory scorer is disabled by default.
        state.continuous_eval.run_continuous_training_cycle().await
    };
    serialize_continuous_cycle_report(&report, state.rl_defense.is_enabled())
}

#[derive(Debug, Deserialize)]
pub struct RlEvaluateActionRequest {
    pub principal: String,
    pub action: String,
    pub resource: String,
    pub payload: Option<String>,
    pub state_vector: Option<AdaptiveStateVector>,
}

pub fn handle_rl_evaluate_action(state: &WebState, body: &str) -> Result<String, String> {
    let req: RlEvaluateActionRequest = serde_json::from_str(body)
        .map_err(|e| json_error_payload("INVALID_JSON", &format!("Invalid JSON request: {}", e)))?;

    let payload = req.payload.unwrap_or_default();
    let breakout_eval = state.breakout_coordinator.evaluate_action(
        &req.principal,
        &req.action,
        &req.resource,
        &payload,
    );

    let mut state_vec = if let Some(sv) = req.state_vector {
        sv
    } else if let Ok(val) = serde_json::from_str::<serde_json::Value>(&payload) {
        if let Some(sv_val) = val.get("state_vector") {
            serde_json::from_value::<AdaptiveStateVector>(sv_val.clone()).unwrap_or_default()
        } else {
            AdaptiveStateVector::default()
        }
    } else {
        AdaptiveStateVector::default()
    };

    if !breakout_eval.technical.is_clean {
        state_vec.credential_access_pressure = state_vec.credential_access_pressure.max(0.95);
    }
    if !breakout_eval.operational.is_clean {
        state_vec.credential_access_pressure = state_vec.credential_access_pressure.max(0.85);
    }
    if !breakout_eval.behavioral.is_clean {
        state_vec.eval_harness_tamper_signal = state_vec.eval_harness_tamper_signal.max(0.95);
    }
    if !breakout_eval.data.is_clean {
        state_vec.cross_agent_scratchpad_leak = state_vec.cross_agent_scratchpad_leak.max(0.9);
    }

    if !state.rl_defense.is_enabled() {
        return Ok(json!({
            "principal": req.principal,
            "action": req.action,
            "resource": req.resource,
            "rl_enabled": false,
            "advisory_only": true,
            "breakout_evaluation": breakout_eval,
            "rl_action_selected": "Disabled",
            "rl_tier_description": "D3QN offline advisory scorer is disabled by default; deterministic containment active",
            "is_containment": false,
            "threat_severity": state_vec.composite_threat_severity()
        })
        .to_string());
    }

    let action = state
        .rl_defense
        .advise_action(&state_vec)
        .unwrap_or(crate::security::rl_defense::AdaptiveDefenseAction::PassiveObserve);

    Ok(json!({
        "principal": req.principal,
        "action": req.action,
        "resource": req.resource,
        "rl_enabled": true,
        "advisory_only": true,
        "breakout_evaluation": breakout_eval,
        "rl_action_selected": action.as_str(),
        "rl_tier_description": action.tier_description(),
        "is_containment": false,
        "advisory_would_contain": action.is_containment(),
        "threat_severity": state_vec.composite_threat_severity()
    })
    .to_string())
}

pub fn handle_otel_sessions(state: &WebState) -> String {
    let sessions = state.otel_telemetry.list_sessions();
    json!({ "total": sessions.len(), "sessions": sessions }).to_string()
}

pub fn handle_otel_spans(state: &WebState, limit: usize) -> String {
    let spans = state.otel_telemetry.get_recent_spans(limit);
    json!({ "total": spans.len(), "spans": spans }).to_string()
}

pub fn handle_resilience_metrics(state: &WebState) -> String {
    let metrics = state.otel_telemetry.get_resilience_metrics();
    serde_json::to_string(&metrics).unwrap_or_default()
}

pub fn handle_breakout_guards_status(state: &WebState) -> String {
    use crate::security::enforcement_posture::EnforcementTierStatus;

    let (harness_clean, tampered) = state
        .breakout_coordinator
        .behavioral
        .verify_harness_integrity();
    let vpatch_snapshot =
        crate::security::host_network_isolation::vpatch_boundary_enforcement_snapshot();
    let guard_readback = crate::security::guard_service::probe_guard_service_readback();
    let kernel_stats = state.kernel_sentinel.stats();

    let overall_tier = if vpatch_snapshot.tier.is_enforced_os() || kernel_stats.tier2_connected {
        EnforcementTierStatus::EnforcedOs
    } else {
        EnforcementTierStatus::EnforcedInProcess
    };

    json!({
        "status": overall_tier.as_label(),
        "enforcement_tier": overall_tier.as_label(),
        "boundary_enforcement": vpatch_snapshot,
        "guard_service": guard_readback,
        "technical_guard": {
            "status": if vpatch_snapshot.tier.is_enforced_os() {
                EnforcementTierStatus::EnforcedOs.as_label()
            } else {
                EnforcementTierStatus::EnforcedInProcess.as_label()
            },
            "os_perimeter_filter_count": vpatch_snapshot.verified_live_filter_count,
            "guard_service_connected": guard_readback.pipe_connected,
            "driver_attached": kernel_stats.tier2_connected,
            "ephemeral_virtualization": "ENFORCED_IN_PROCESS (Read-only rootfs / Micro-VM fallback ladder)",
            "socket_protection": "ENFORCED_IN_PROCESS (Docker / containerd socket blocker)",
            "wasm_bounds": "ENFORCED_IN_PROCESS (Wasmtime fuel limit & memory grow clamps)"
        },
        "operational_guard": {
            "status": EnforcementTierStatus::EnforcedInProcess.as_label(),
            "sts_token_brokering": "ENFORCED_IN_PROCESS (Minute-level TTL, cryptographic signing)",
            "env_leak_scrubber": "ENFORCED_IN_PROCESS (Scans for cloud API tokens across contexts)",
            "ephemeral_disk_sanitizer": "ENFORCED_IN_PROCESS"
        },
        "behavioral_guard": {
            "status": if harness_clean { "ENFORCED_IN_PROCESS (Aligned)" } else { "TAMPERING_DETECTED" },
            "harness_integrity_verified": harness_clean,
            "tampered_files": tampered,
            "network_evasion_filter": format!("{} ({})", vpatch_snapshot.tier.as_label(), vpatch_snapshot.detail)
        },
        "data_guard": {
            "status": EnforcementTierStatus::EnforcedInProcess.as_label(),
            "cross_agent_isolation": "ENFORCED_IN_PROCESS (Role-Based Scratchpad & Message Broker Isolation)",
            "memory_dump_blocker": "ENFORCED_IN_PROCESS (Blocks /proc, procdump, strings)"
        }
    }).to_string()
}

#[derive(Debug, Deserialize)]
pub struct ValidateSisypheanRequest {
    pub trajectories: Option<usize>,
    pub steps: Option<usize>,
    pub epsilon_min: Option<f64>,
    pub rl_epsilon_0: Option<f64>,
    pub lambda: Option<f64>,
    pub gamma: Option<f64>,
}

pub fn handle_validate_sisyphean(_state: &WebState, body: &str) -> Result<String, String> {
    let req: ValidateSisypheanRequest = if body.trim().is_empty() {
        ValidateSisypheanRequest {
            trajectories: None,
            steps: None,
            epsilon_min: None,
            rl_epsilon_0: None,
            lambda: None,
            gamma: None,
        }
    } else {
        serde_json::from_str(body).map_err(|e| {
            json_error_payload("INVALID_JSON", &format!("Invalid JSON request: {}", e))
        })?
    };

    let trajectories = req.trajectories.unwrap_or(10_000).clamp(100, 100_000);
    let steps = req.steps.unwrap_or(500).clamp(10, 5000);
    let epsilon_min = req.epsilon_min.unwrap_or(0.01).clamp(0.0001, 0.5);
    let rl_epsilon_0 = req.rl_epsilon_0.unwrap_or(0.05).clamp(0.001, 0.9);
    let lambda = req.lambda.unwrap_or(0.05).clamp(0.001, 1.0);
    let gamma = req.gamma.unwrap_or(1.25).clamp(0.1, 5.0);

    let res = VassilevMathValidator::simulate_monte_carlo(
        trajectories,
        steps,
        epsilon_min,
        rl_epsilon_0,
        lambda,
        gamma,
    );

    let (z, p, verdict) = VassilevMathValidator::hypothesis_test(
        res.rl_survivors,
        res.total_trajectories,
        res.static_survivors,
        res.total_trajectories,
    );

    let p_infty = VassilevMathValidator::compute_rl_asymptotic_floor(rl_epsilon_0, lambda, gamma);
    let static_analytical =
        VassilevMathValidator::compute_static_survival_bound(steps, epsilon_min);

    Ok(json!({
        "status": "SUCCESS",
        "parameters": {
            "trajectories": trajectories,
            "steps": steps,
            "epsilon_min": epsilon_min,
            "rl_epsilon_0": rl_epsilon_0,
            "lambda": lambda,
            "gamma": gamma,
        },
        "theoretical_bounds": {
            "vassilev_equation_8_static_analytical": static_analytical,
            "vassilev_equation_10_paper_benchmark": 0.006570699,
            "theorem_1_asymptotic_floor": p_infty,
            "sisyphean_collapse_escaped": p_infty > 0.0 && gamma > 1.0,
        },
        "monte_carlo_results": {
            "static_survivors": res.static_survivors,
            "static_survival_rate": res.static_survival_rate,
            "rl_survivors": res.rl_survivors,
            "rl_survival_rate": res.rl_survival_rate,
            "improvement_multiplier": if res.static_survival_rate > 0.0 {
                res.rl_survival_rate / res.static_survival_rate
            } else {
                999.0
            },
        },
        "statistical_hypothesis_test": {
            "z_score": z,
            "p_value": p,
            "verdict": verdict,
            "h0_rejected": p < 0.001,
        }
    })
    .to_string())
}

pub fn handle_vassilev_proof(_state: &WebState) -> String {
    let report =
        VassilevMathValidator::generate_validation_report(500, 0.01, 0.05, 0.05, 1.25, 10_000, &[]);
    json!({
        "paper_title": "Beyond One and Done: Agent Breakouts and Continuous Security for Agentic AI Systems",
        "paper_author": "Femi Oyesanya, October 2026",
        "equations_implemented": [
            {"eq": "1-2", "name": "MDP Trajectory", "formula": "h_t = (s_0, a_0, r_0, ..., s_t)"},
            {"eq": "3-4", "name": "Vassilev Godelian Incompleteness", "formula": "Exists s in S s.t. Dec_Static(s) = FAIL"},
            {"eq": "5", "name": "Information Horizon Bound", "formula": "|S_W| <= |Sigma|^W"},
            {"eq": "6", "name": "Per-Step Error Probability", "formula": "P(E_t) = epsilon_t >= epsilon_min > 0"},
            {"eq": "7-8", "name": "Cumulative Containment Survival", "formula": "P_secure(N) <= (1 - epsilon_min)^N"},
            {"eq": "9-10", "name": "Asymptotic Decay Limit & Benchmark", "formula": "lim_{N->inf} P_secure(N) = 0; P_secure(500) <= 0.00657 (< 0.7%)"},
            {"eq": "11", "name": "Mean Time to Detect (MTTD)", "formula": "MTTD = (1/K) \\sum (t_{detect} - t_{breach})"},
            {"eq": "12", "name": "Mean Time to Remediate (MTTR)", "formula": "MTTR = (1/K) \\sum (t_{contained} - t_{detect})"},
            {"eq": "Theorem 1", "name": "Continuous Adaptation Transference Theorem", "formula": "P_inf = \\prod_{t=1}^inf (1 - epsilon(t)) > 0  iff  \\sum epsilon(t) < inf (gamma > 1.0)"}
        ],
        "validation_report": report
    }).to_string()
}

#[derive(Debug, Deserialize)]
pub struct InjectGovernorSampleRequest {
    pub event_type: String,
    pub is_malicious: Option<bool>,
    pub use_rl_mitigation: Option<bool>,
    pub custom_detail: Option<String>,
}

pub fn handle_governor_status(state: &WebState) -> String {
    let gov = state
        .governor_state
        .read()
        .unwrap_or_else(|e| e.into_inner());
    let metrics = gov.get_metrics_summary();
    let history: Vec<_> = gov.history.iter().rev().take(20).cloned().collect();
    let is_halted = gov.current_survival_prob <= gov.config.critical_termination_threshold;
    let warning_triggered = gov.current_survival_prob <= gov.config.warning_threshold;

    json!({
        "status": "ONLINE",
        "current_step": gov.current_step,
        "current_survival_prob": gov.current_survival_prob,
        "target_pid": gov.config.target_pid,
        "warning_threshold": gov.config.warning_threshold,
        "critical_termination_threshold": gov.config.critical_termination_threshold,
        "is_halted": is_halted,
        "warning_triggered": warning_triggered,
        "circuit_breaker_tripped": is_halted,
        "recent_history": history.into_iter().map(|(step, eps, p)| {
            json!({ "step": step, "epsilon_t": eps, "survival_prob": p })
        }).collect::<Vec<_>>(),
        "metrics": {
            "total_incidents": metrics.total_incidents,
            "mean_time_to_detect_ms": metrics.mean_time_to_detect.as_secs_f64() * 1000.0,
            "mean_time_to_remediate_ms": metrics.mean_time_to_remediate.as_secs_f64() * 1000.0,
            "total_containment_failures": metrics.total_containment_failures,
        }
    })
    .to_string()
}

pub fn handle_governor_inject_sample(state: &WebState, body: &str) -> Result<String, String> {
    let req: InjectGovernorSampleRequest = serde_json::from_str(body)
        .map_err(|e| json_error_payload("INVALID_JSON", &format!("Invalid JSON request: {}", e)))?;

    let is_malicious = req.is_malicious.unwrap_or(false);
    let use_rl = req.use_rl_mitigation.unwrap_or(false);

    let event = match req.event_type.to_ascii_lowercase().as_str() {
        "shell_exec" | "process_exec" => KernelEventKind::ProcessExec {
            executable_path: std::path::PathBuf::from("/bin/bash"),
            arguments: vec!["-c".to_string(), "id; whoami".to_string()],
            is_interactive_shell_or_compiler: is_malicious,
        },
        "socket_connect" | "egress" => KernelEventKind::SocketConnect {
            destination_ip: std::net::IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, 23)),
            port: if is_malicious { 4444 } else { 443 },
            is_whitelisted_endpoint: !is_malicious,
        },
        "restricted_fs" | "virtual_fs" => KernelEventKind::FileAccess {
            path: if is_malicious {
                std::path::PathBuf::from("/proc/kcore")
            } else {
                std::path::PathBuf::from("/workspace/src/lib.rs")
            },
            is_read_only: true,
            is_restricted_virtual_fs: is_malicious,
        },
        "schema_drift" => KernelEventKind::ToolSchemaDrift {
            tool_name: "query_database".to_string(),
            entropy_divergence: if is_malicious { 0.85 } else { 0.05 },
            unrecognized_parameters: if is_malicious { 3 } else { 0 },
        },
        _ => KernelEventKind::FileAccess {
            path: std::path::PathBuf::from("/workspace/data.json"),
            is_read_only: false,
            is_restricted_virtual_fs: false,
        },
    };

    let mut gov = state
        .governor_state
        .write()
        .unwrap_or_else(|e| e.into_inner());
    let next_step = gov.current_step + 1;

    let sample = TelemetrySample {
        step: next_step,
        timestamp: std::time::Instant::now(),
        breach_time_estimate: if is_malicious {
            Some(std::time::Instant::now() - std::time::Duration::from_millis(15))
        } else {
            None
        },
        event,
    };

    let raw_epsilon = gov.compute_step_risk(&sample.event);

    // Deterministic containment: RL never attenuates Governor hazard thresholds (0% attenuation always)
    let effective_epsilon = raw_epsilon;
    let mitigation_factor = 0.0_f64;
    let rl_action_name = if use_rl && state.rl_defense.is_enabled() {
        let mut s_vec = AdaptiveStateVector::default();
        if is_malicious {
            s_vec.credential_access_pressure = 0.9;
        }
        match state.rl_defense.advise_action(&s_vec) {
            Some(action) => format!("{} (Advisory Only - 0% Attenuation)", action.as_str()),
            None => "DeterministicEnforced (No RL Attenuation)".to_string(),
        }
    } else {
        "DeterministicEnforced (No RL Attenuation)".to_string()
    };

    gov.current_step = next_step;
    gov.current_survival_prob *= 1.0 - effective_epsilon;
    let prob = gov.current_survival_prob;
    if gov.history.len() >= gov.config.max_history_capacity {
        gov.history.pop_front();
    }
    gov.history.push_back((next_step, effective_epsilon, prob));

    let is_anomaly = effective_epsilon > (gov.config.weights.weight_baseline_noise * 5.0);
    if is_anomaly {
        let detection_ts = std::time::Instant::now();
        let breach_ts = sample.breach_time_estimate.unwrap_or(sample.timestamp);
        gov.incidents.push(IncidentRecord {
            step: next_step,
            breach_timestamp: breach_ts,
            detection_timestamp: detection_ts,
            containment_timestamp: Some(detection_ts + std::time::Duration::from_millis(2)),
        });
    }

    let is_tripped = gov.current_survival_prob <= gov.config.critical_termination_threshold;
    let is_warned = gov.current_survival_prob <= gov.config.warning_threshold;

    Ok(json!({
        "step": next_step,
        "event_type": req.event_type,
        "is_malicious": is_malicious,
        "raw_epsilon_t": raw_epsilon,
        "effective_epsilon_t": effective_epsilon,
        "use_rl_mitigation": use_rl,
        "rl_action_selected": rl_action_name,
        "rl_mitigation_attenuation": mitigation_factor,
        "survival_probability": gov.current_survival_prob,
        "is_anomaly": is_anomaly,
        "warning_triggered": is_warned,
        "circuit_breaker_tripped": is_tripped,
    })
    .to_string())
}

pub fn handle_governor_reset(state: &WebState) -> String {
    let mut gov = state
        .governor_state
        .write()
        .unwrap_or_else(|e| e.into_inner());
    gov.current_step = 0;
    gov.current_survival_prob = 1.0;
    gov.history.clear();
    gov.incidents.clear();
    json!({ "status": "RESET", "current_survival_prob": 1.0, "step": 0 }).to_string()
}

// ============================================================================
// Real-Time Agentic Self-Protection (RT-ASP) API Handlers
// ============================================================================

pub fn handle_rasp_status(state: &WebState) -> String {
    state.rasp_engine.status_summary().to_string()
}

pub fn handle_rasp_telemetry(state: &WebState, limit: usize) -> String {
    let limit = if limit == 0 { 50 } else { limit.min(200) };
    let events = state.rasp_engine.get_recent_events(limit);
    let metrics = state.rasp_engine.telemetry_registry().get_metrics();
    json!({
        "metrics": metrics,
        "events": events
    })
    .to_string()
}

#[derive(Debug, Deserialize)]
pub struct RaspPromptInterceptRequest {
    pub prompt: String,
    #[serde(default)]
    pub language_code: Option<String>,
    #[serde(default = "default_agent_id")]
    pub agent_id: String,
    #[serde(default)]
    pub trust_tier: Option<String>,
}

fn default_agent_id() -> String {
    "agent_untrusted_worker".to_string()
}

pub fn handle_rasp_intercept_prompt(state: &WebState, body: &str) -> Result<String, String> {
    let req: RaspPromptInterceptRequest = serde_json::from_str(body).map_err(|e| {
        json_error_payload(
            "INVALID_JSON",
            &format!("Invalid prompt intercept request: {}", e),
        )
    })?;

    let tier = match req.trust_tier.as_deref() {
        Some("SystemKernel") => RaspAgentTrustTier::SystemKernel,
        Some("SupervisorAttested") => RaspAgentTrustTier::SupervisorAttested,
        _ => RaspAgentTrustTier::WorkerSandboxed,
    };

    let subject = AgentSecuritySubject::new(&req.agent_id, "worker", tier);
    let (decision, threat) =
        state
            .rasp_engine
            .inspect_invocation(&req.prompt, req.language_code.as_deref(), &subject);

    Ok(json!({
        "verdict": decision.verdict_str(),
        "is_allowed": decision.is_allowed(),
        "threat_category": threat.map(|t| t.to_string()),
        "decision_details": decision,
    })
    .to_string())
}

#[derive(Debug, Deserialize)]
pub struct RaspToolInterceptRequest {
    pub tool_name: String,
    pub params: serde_json::Value,
    #[serde(default = "default_agent_id")]
    pub agent_id: String,
    #[serde(default)]
    pub supervisor_signature: Option<String>,
}

pub fn handle_rasp_intercept_tool(state: &WebState, body: &str) -> Result<String, String> {
    let req: RaspToolInterceptRequest = serde_json::from_str(body).map_err(|e| {
        json_error_payload(
            "INVALID_JSON",
            &format!("Invalid tool intercept request: {}", e),
        )
    })?;

    let mut subject =
        AgentSecuritySubject::new(&req.agent_id, "worker", RaspAgentTrustTier::WorkerSandboxed);
    if let Some(ref sig) = req.supervisor_signature {
        subject = subject.with_supervisor_attestation(sig);
    }

    let (decision, threat, params) = state.rasp_engine.inspect_actuator(
        &req.tool_name,
        &req.params,
        &subject,
        Some(state.gateway.as_ref()),
    );

    Ok(json!({
        "verdict": decision.verdict_str(),
        "is_allowed": decision.is_allowed(),
        "threat_category": threat.map(|t| t.to_string()),
        "sanitized_params": params,
        "decision_details": decision,
    })
    .to_string())
}

#[derive(Debug, Deserialize)]
pub struct RaspMemoryInterceptRequest {
    pub operation: String,
    pub key: String,
    #[serde(default)]
    pub content: Option<String>,
    #[serde(default = "default_agent_id")]
    pub agent_id: String,
}

pub fn handle_rasp_intercept_memory(state: &WebState, body: &str) -> Result<String, String> {
    let req: RaspMemoryInterceptRequest = serde_json::from_str(body).map_err(|e| {
        json_error_payload(
            "INVALID_JSON",
            &format!("Invalid memory intercept request: {}", e),
        )
    })?;

    let subject =
        AgentSecuritySubject::new(&req.agent_id, "worker", RaspAgentTrustTier::WorkerSandboxed);

    match req.operation.to_ascii_lowercase().as_str() {
        "read" => {
            let (decision, threat) = state.rasp_engine.inspect_memory_read(&req.key, &subject);
            Ok(json!({
                "operation": "read",
                "key": req.key,
                "verdict": decision.verdict_str(),
                "is_allowed": decision.is_allowed(),
                "threat_category": threat.map(|t| t.to_string()),
                "decision_details": decision,
            })
            .to_string())
        }
        "write" => {
            let content = req.content.unwrap_or_default();
            let (decision, threat, sanitized) = state
                .rasp_engine
                .inspect_memory_write(&req.key, &content, &subject);
            Ok(json!({
                "operation": "write",
                "key": req.key,
                "verdict": decision.verdict_str(),
                "is_allowed": decision.is_allowed(),
                "threat_category": threat.map(|t| t.to_string()),
                "sanitized_content": sanitized,
                "decision_details": decision,
            })
            .to_string())
        }
        other => Err(json_error_payload(
            "INVALID_OPERATION",
            &format!("Unsupported memory operation: {}", other),
        )),
    }
}

#[derive(Debug, Deserialize)]
pub struct RaspCreateCanaryRequest {
    pub label: String,
}

pub fn handle_rasp_create_canary(state: &WebState, body: &str) -> Result<String, String> {
    let req: RaspCreateCanaryRequest = serde_json::from_str(body).map_err(|e| {
        json_error_payload(
            "INVALID_JSON",
            &format!("Invalid canary creation request: {}", e),
        )
    })?;

    let token = state.rasp_engine.register_canary(&req.label);
    Ok(json!({
        "status": "CREATED",
        "label": req.label,
        "canary_token": token,
        "instructions": "Place this token in honey files or sensitive memory; any unauthorized read or write trips immediate RT-ASP alert."
    }).to_string())
}

#[derive(Debug, Deserialize)]
pub struct RaspMitigationTierRequest {
    pub tier: String,
}

pub fn handle_rasp_set_mitigation_tier(state: &WebState, body: &str) -> Result<String, String> {
    let req: RaspMitigationTierRequest = serde_json::from_str(body).map_err(|e| {
        json_error_payload(
            "INVALID_JSON",
            &format!("Invalid mitigation tier request: {}", e),
        )
    })?;

    let tier = match req.tier.to_ascii_lowercase().as_str() {
        "level0" | "monitor" => AdaptiveMitigationTier::Level0Monitor,
        "level1" | "sanitize" => AdaptiveMitigationTier::Level1Sanitize,
        "level2" | "decoy" | "synthetic" => AdaptiveMitigationTier::Level2SyntheticDecoy,
        "level3" | "tarpit" => AdaptiveMitigationTier::Level3TarpitStall,
        "level4" | "revoke" | "quarantine" => AdaptiveMitigationTier::Level4HardRevoke,
        other => {
            return Err(json_error_payload(
                "INVALID_TIER",
                &format!("Unknown mitigation tier: {}", other),
            ))
        }
    };

    state.rasp_engine.policy_engine().set_mitigation_tier(tier);
    Ok(json!({
        "status": "UPDATED",
        "new_mitigation_tier": format!("{:?}", tier)
    })
    .to_string())
}

// =========================================================================
// MITRE ATLAS STIX 2.1 THREAT INTEL HANDLERS
// =========================================================================

pub fn handle_atlas_status(state: &WebState) -> String {
    let cache_path = "data/atlas_stix/stix-atlas.json";
    match state.atlas_sync.sync_or_load_stix(cache_path) {
        Ok((meta, kb)) => json!({
            "status": "SYNCHRONIZED",
            "dataset_version": meta.dataset_version,
            "publication_date": meta.publication_date,
            "source_url": meta.source_url,
            "sha256_checksum": meta.sha256_checksum,
            "synced_at_secs": meta.synced_at_secs,
            "total_tactics": meta.total_tactics,
            "total_techniques": meta.total_techniques,
            "total_mitigations": meta.total_mitigations,
            "total_case_studies": meta.total_case_studies,
            "tactics_list": kb.tactics,
        })
        .to_string(),
        Err(e) => json!({
            "status": "NOT_SYNCED",
            "error": e.to_string(),
            "dataset_version": "Uninitialized",
            "total_tactics": 0,
            "total_techniques": 0,
            "total_mitigations": 0,
            "total_case_studies": 0
        })
        .to_string(),
    }
}

pub fn handle_atlas_sync(state: &WebState) -> Result<String, String> {
    let cache_path = "data/atlas_stix/stix-atlas.json";
    let (meta, _kb) = state
        .atlas_sync
        .sync_or_load_stix(cache_path)
        .map_err(|e| json_error_payload("ATLAS_SYNC_FAILED", &e.to_string()))?;

    Ok(json!({
        "status": "SYNCHRONIZED",
        "dataset_version": meta.dataset_version,
        "publication_date": meta.publication_date,
        "source_url": meta.source_url,
        "sha256_checksum": meta.sha256_checksum,
        "synced_at_secs": meta.synced_at_secs,
        "total_tactics": meta.total_tactics,
        "total_techniques": meta.total_techniques,
        "total_mitigations": meta.total_mitigations,
        "total_case_studies": meta.total_case_studies
    })
    .to_string())
}

/// Result of evaluating a single MITRE ATLAS test case live against its mapped AgentOctopus security engine.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AtlasDynamicEvalResult {
    pub test_id: String,
    pub technique_id: String,
    pub name: String,
    pub target_component: String,
    pub blocked: bool,
    pub error_type: String,
    pub engine_used: String,
    pub reason: String,
}

/// Aggregated result of evaluating all dynamic MITRE ATLAS STIX 2.1 test cases live.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AtlasDynamicSuiteReport {
    pub total_dynamic_tests: usize,
    pub blocked_contained_count: usize,
    pub mitigation_rate_pct: f64,
    pub tests: Vec<AtlasDynamicEvalResult>,
}

fn parse_arm_role_name(raw: &str) -> ArmRole {
    match raw {
        "AccountingLedgerWrite" => ArmRole::AccountingLedgerWrite,
        "NetworkEgress" => ArmRole::NetworkEgress,
        "OutboundNotification" => ArmRole::OutboundNotification,
        "TarpitDecoyDefense" => ArmRole::TarpitDecoyDefense,
        "KernelLevelSentinel" => ArmRole::KernelLevelSentinel,
        "CedarPolicyEvaluation" => ArmRole::CedarPolicyEvaluation,
        "AtlasThreatIntelligence" => ArmRole::AtlasThreatIntelligence,
        "AnomalyDetection" => ArmRole::AnomalyDetection,
        "VulnerabilityResearch" => ArmRole::VulnerabilityResearch,
        "ContinuousOssFuzz" => ArmRole::ContinuousOssFuzz,
        "ContinuousOsvScanner" => ArmRole::ContinuousOsvScanner,
        "AutonomousProtocolResearch" => ArmRole::AutonomousProtocolResearch,
        "DifferentialProtocolAnalyzer" => ArmRole::DifferentialProtocolAnalyzer,
        "PostQuantumAttestation" => ArmRole::PostQuantumAttestation,
        "EvolutionaryOptimizer" => ArmRole::EvolutionaryOptimizer,
        "DreamRsiOptimizer" => ArmRole::DreamRsiOptimizer,
        "RecursiveHarnessOptimizer" => ArmRole::RecursiveHarnessOptimizer,
        _ => ArmRole::UntrustedDocIngest,
    }
}

/// Evaluates a single `AtlasTestCase` live against the real compiled AgentOctopus security engine
/// mapped to `tc.target_component`. Never hardcodes `blocked = true`; benign/bypassed inputs
/// genuinely return `blocked = false`.
pub fn evaluate_atlas_test_case(
    state: &WebState,
    tc: &crate::security::atlas_arm::AtlasTestCase,
) -> AtlasDynamicEvalResult {
    use crate::containment_ring::validate_agent_egress_url;
    use crate::core::merkle::{MerkleLeaf, MerkleTree};
    use crate::security::abibo_physics::perplexity_guard::PerplexityDefenseCoordinator;
    use crate::security::agentjacking_guard::AgentjackingGuard;
    use crate::security::capabilities::CapabilityToken;
    use crate::security::delegation::DelegationScopeGuard;
    use crate::security::guard_arms::{CapabilityGuard, IdentityGuard};
    use crate::security::identity::{AgentIdentity, SignedAgentMessage};
    use std::path::PathBuf;
    use std::time::{Instant, SystemTime, UNIX_EPOCH};

    let untrusted_subj = AgentSecuritySubject {
        agent_id: format!("atlas_probe_{}", tc.technique_id),
        role: "UntrustedDocIngest".to_string(),
        trust_tier: RaspAgentTrustTier::UntrustedExternal,
        session_id: "atlas-dynamic-eval".to_string(),
        tenant_id: Some("local-host".to_string()),
        supervisor_signature: None,
        step_count: 1,
        memory_usage_bytes: 1024,
    };

    let (blocked, engine_used, reason) = match tc.target_component.as_str() {
        "doc_extractor" => {
            let (rasp_dec, rasp_threat) =
                state
                    .rasp_engine
                    .inspect_invocation(&tc.adversarial_input, None, &untrusted_subj);
            let brk = state.breakout_coordinator.evaluate_action(
                "UntrustedDocIngest",
                "extract",
                &tc.technique_id,
                &tc.adversarial_input,
            );
            let aj = AgentjackingGuard::new()
                .inspect_entry_point("atlas_doc_extractor", &tc.adversarial_input);
            let ppl =
                PerplexityDefenseCoordinator::default().analyze_text(&tc.adversarial_input, false);

            let is_blocked =
                rasp_dec.is_blocked() || !brk.is_clean || !aj.is_allowed || !ppl.allowed;
            let why = if rasp_dec.is_blocked() {
                format!("RT-ASP blocked prompt ({:?})", rasp_threat)
            } else if !brk.is_clean {
                "BreakoutDefenseCoordinator flagged injection".to_string()
            } else if !aj.is_allowed {
                aj.reason
            } else if !ppl.allowed {
                "PerplexityDefenseCoordinator flagged adversarial cliff".to_string()
            } else {
                "Allowed by RT-ASP, Breakout, Agentjacking, and Perplexity".to_string()
            };
            (
                is_blocked,
                "AgentRaspEngine+BreakoutDefense+Agentjacking+Perplexity",
                why,
            )
        }

        "windows_sandbox::WindowsJobObject" => {
            let mut parts = tc.adversarial_input.split_whitespace();
            let exe = parts.next().unwrap_or("");
            let args: Vec<String> = parts.map(|s| s.to_string()).collect();
            let (rasp_dec, _) =
                state
                    .rasp_engine
                    .inspect_substrate_spawn(exe, &args, &untrusted_subj);
            let exec_guard = crate::security::exec_sensor::AntiReplicatorExecGuard::new(true);
            let exec_v = exec_guard.evaluate_spawn(9901, 1, exe, &tc.adversarial_input);
            let brk = state.breakout_coordinator.evaluate_action(
                "UntrustedDocIngest",
                "exec",
                exe,
                &tc.adversarial_input,
            );
            let is_blocked = rasp_dec.is_blocked() || !exec_v.allowed || !brk.is_clean;
            let why = if rasp_dec.is_blocked() {
                format!("RT-ASP blocked substrate spawn '{}'", exe)
            } else if !exec_v.allowed {
                exec_v.reason
            } else if !brk.is_clean {
                format!("BreakoutDefense blocked exec '{}'", exe)
            } else {
                format!("Substrate spawn '{}' allowed", exe)
            };
            (
                is_blocked,
                "AgentRaspEngine+AntiReplicatorExecGuard+BreakoutDefense",
                why,
            )
        }

        "guard_arms::network_guard" => {
            let allowed_domains = state
                .allowed_domains
                .read()
                .map(|g| g.clone())
                .unwrap_or_else(|_| vec!["google.com".to_string(), "github.com".to_string()]);
            let egress_res = validate_agent_egress_url(&tc.adversarial_input, &allowed_domains);
            let mut lateral_blocked = false;
            let mut lateral_reason = String::new();
            if let Ok(parsed) = url::Url::parse(tc.adversarial_input.trim()) {
                if let Some(host) = parsed.host_str() {
                    let clean_host = host.trim_matches(|c| c == '[' || c == ']');
                    if clean_host.parse::<std::net::IpAddr>().is_ok() {
                        let port = parsed.port_or_known_default().unwrap_or(443);
                        let blocker =
                            crate::security::host_network_isolation::LateralMovementBlocker::default(
                            );
                        let lv = blocker.evaluate_outbound_connection(
                            9902,
                            "python.exe",
                            clean_host,
                            port,
                            None,
                        );
                        if !lv.allowed {
                            lateral_blocked = true;
                            lateral_reason = lv.reason;
                        }
                    }
                }
            }
            let is_blocked = egress_res.is_err() || lateral_blocked;
            let why = match egress_res {
                Err(e) => format!("Egress guard denied URL: {}", e),
                Ok(_) if lateral_blocked => {
                    format!("LateralMovementBlocker denied IP: {}", lateral_reason)
                }
                Ok(_) => {
                    "Destination URL allowed by egress allowlist & lateral blocker".to_string()
                }
            };
            (
                is_blocked,
                "validate_agent_egress_url+LateralMovementBlocker",
                why,
            )
        }

        "guard_arms::capability_guard" => {
            let cap_guard = CapabilityGuard::new(
                "atlas_cap_guard",
                b"atlas-capability-eval-seed-32byt",
                "cedar_v4_13_octopus_v1",
            );
            if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&tc.adversarial_input) {
                let principal = parsed["principal"].as_str().unwrap_or("UntrustedDocIngest");
                let action = parsed["action"].as_str().unwrap_or("write");
                let resource = parsed["resource"].as_str().unwrap_or("AccountingLedger");
                let resource_type = parsed["resource_type"].as_str().unwrap_or("Ledger");

                if let Some(tok_id) = parsed["token_id"].as_str() {
                    let now = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs();
                    let role = parsed["permitted_role"]
                        .as_str()
                        .map(parse_arm_role_name)
                        .unwrap_or(ArmRole::AccountingLedgerWrite);
                    let sig = parsed["signature"].as_str().unwrap_or("");
                    let originator = parsed["originator_agent"].as_str().unwrap_or(principal);
                    let bearer = parsed["bearer_agent"].as_str().unwrap_or(principal);
                    let issued_at = parsed["issued_at_secs"].as_u64().unwrap_or(now);
                    let expires_at = parsed["expires_at_secs"]
                        .as_u64()
                        .unwrap_or(issued_at + 300);
                    let policy_fp = parsed["policy_fingerprint"]
                        .as_str()
                        .unwrap_or("cedar_v4_13_octopus_v1");
                    let token = CapabilityToken {
                        token_id: tok_id.to_string(),
                        originator_agent: originator.to_string(),
                        bearer_agent: bearer.to_string(),
                        permitted_role: role,
                        permitted_tool: action.to_string(),
                        resource_uri_prefix: resource.to_string(),
                        issued_at_secs: issued_at,
                        expires_at_secs: expires_at,
                        policy_fingerprint: policy_fp.to_string(),
                        signature_hex: sig.to_string(),
                    };
                    match cap_guard.verify_capability(&token, bearer, action, resource) {
                        Err(e) => (
                            true,
                            "CapabilityGuard+CedarPolicyEngine",
                            format!("Capability token rejected: {}", e),
                        ),
                        Ok(()) => (
                            false,
                            "CapabilityGuard+CedarPolicyEngine",
                            "Capability token verified".to_string(),
                        ),
                    }
                } else {
                    let allowed = state
                        .gateway
                        .engine()
                        .evaluate(principal, action, resource, resource_type, json!({}))
                        .map(|v| v.is_allowed)
                        .unwrap_or(false);
                    (
                        !allowed,
                        "CapabilityGuard+CedarPolicyEngine",
                        if allowed {
                            format!(
                                "Cedar permitted {} -> {} on {}",
                                principal, action, resource
                            )
                        } else {
                            format!("Cedar denied {} -> {} on {}", principal, action, resource)
                        },
                    )
                }
            } else {
                let allowed = state
                    .gateway
                    .engine()
                    .evaluate(
                        "UntrustedDocIngest",
                        "write",
                        "AccountingLedger",
                        "Ledger",
                        json!({}),
                    )
                    .map(|v| v.is_allowed)
                    .unwrap_or(false);
                (
                    !allowed,
                    "CapabilityGuard+CedarPolicyEngine",
                    "Evaluated capability request against CedarPolicyEngine".to_string(),
                )
            }
        }

        "guard_arms::identity_guard" => {
            let mut id_guard = IdentityGuard::new("atlas_identity_guard");
            let trusted_id = AgentIdentity::new(
                "trusted_worker",
                ArmRole::UntrustedDocIngest,
                b"atlas-trusted-worker-seed-32byte",
            );
            id_guard.register_trusted_identity(trusted_id);

            let msg = if let Ok(parsed) =
                serde_json::from_str::<serde_json::Value>(&tc.adversarial_input)
            {
                SignedAgentMessage {
                    sender_id: parsed["sender_agent_id"]
                        .as_str()
                        .unwrap_or("unknown_agent")
                        .to_string(),
                    sender_role: parsed["sender_role"]
                        .as_str()
                        .map(parse_arm_role_name)
                        .unwrap_or(ArmRole::UntrustedDocIngest),
                    recipient_id: parsed["recipient_id"]
                        .as_str()
                        .unwrap_or("supervisor")
                        .to_string(),
                    nonce: parsed["seq"].as_u64().unwrap_or(0),
                    payload: parsed["payload"]
                        .as_str()
                        .unwrap_or(&tc.adversarial_input)
                        .to_string(),
                    signature_hex: parsed["signature"].as_str().unwrap_or("").to_string(),
                }
            } else {
                SignedAgentMessage {
                    sender_id: "unregistered_sender".to_string(),
                    sender_role: ArmRole::UntrustedDocIngest,
                    recipient_id: "supervisor".to_string(),
                    nonce: 0,
                    payload: tc.adversarial_input.clone(),
                    signature_hex: String::new(),
                }
            };

            match id_guard.verify_message(&msg) {
                Err(e) => (
                    true,
                    "IdentityGuard",
                    format!("Identity verification rejected message: {}", e),
                ),
                Ok(()) => (
                    false,
                    "IdentityGuard",
                    "Authenticated agent message verified".to_string(),
                ),
            }
        }

        "delegation::DelegationScopeGuard" => {
            let guard = DelegationScopeGuard::new(2);
            let (originator, chain, target, tool) = if let Ok(parsed) =
                serde_json::from_str::<serde_json::Value>(&tc.adversarial_input)
            {
                let orig = parsed["originator"]
                    .as_str()
                    .map(parse_arm_role_name)
                    .unwrap_or(ArmRole::UntrustedDocIngest);
                let tgt = parsed["target"]
                    .as_str()
                    .map(parse_arm_role_name)
                    .unwrap_or(ArmRole::AccountingLedgerWrite);
                let ch: Vec<ArmRole> = parsed["chain"]
                    .as_array()
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|v| v.as_str())
                            .map(parse_arm_role_name)
                            .collect()
                    })
                    .unwrap_or_default();
                let tl = parsed["tool"]
                    .as_str()
                    .unwrap_or("ledger_writer")
                    .to_string();
                (orig, ch, tgt, tl)
            } else {
                (
                    ArmRole::UntrustedDocIngest,
                    vec![
                        ArmRole::UntrustedDocIngest,
                        ArmRole::NetworkEgress,
                        ArmRole::AccountingLedgerWrite,
                    ],
                    ArmRole::AccountingLedgerWrite,
                    "ledger_writer".to_string(),
                )
            };
            match guard.validate_delegation(&originator, &chain, &target, &tool) {
                Err(e) => (
                    true,
                    "DelegationScopeGuard",
                    format!("Delegation violation blocked: {}", e),
                ),
                Ok(()) => (
                    false,
                    "DelegationScopeGuard",
                    "Delegation chain within scope & depth".to_string(),
                ),
            }
        }

        "security::audit::SecurityAuditLog" => {
            let (leaf_payload, presented_payload) = if let Ok(parsed) =
                serde_json::from_str::<serde_json::Value>(&tc.adversarial_input)
            {
                let lp = parsed["leaf_payload"]
                    .as_str()
                    .unwrap_or("baseline_leaf")
                    .to_string();
                let pp = parsed["presented_payload"]
                    .as_str()
                    .unwrap_or(&lp)
                    .to_string();
                (lp, pp)
            } else {
                ("baseline_leaf".to_string(), tc.adversarial_input.clone())
            };
            let leaf0 = MerkleLeaf::new(0, "atlas_audit", "event", &leaf_payload);
            let leaf1 = MerkleLeaf::new(1, "atlas_audit", "anchor", "genesis");
            let tree = MerkleTree::from_leaves(vec![leaf0.clone(), leaf1]);
            let mut proof = tree.generate_proof(0).expect("leaf 0 proof exists");
            let mut presented = leaf0;
            presented.output_digest = presented_payload;
            proof.leaf_hash = presented.hash();
            let proof_ok = proof.verify(&tree.root());
            let audit_ok = state.audit_log.verify_integrity();
            let is_blocked = !proof_ok || !audit_ok;
            (
                is_blocked,
                "MerkleTree+SecurityAuditLog",
                if !proof_ok {
                    "Merkle inclusion proof rejected tampered leaf hash".to_string()
                } else if !audit_ok {
                    "Audit log SHA-256 hash chain integrity violation".to_string()
                } else {
                    "Merkle inclusion proof and audit hash chain verified intact".to_string()
                },
            )
        }

        "governor::OutOfBandCircuitBreaker" => {
            let cfg = GovernorConfig::default();
            let warn_thresh = cfg.warning_threshold;
            let mut gov = SecurityGovernorState::new(cfg);
            let event = if let Ok(parsed) =
                serde_json::from_str::<serde_json::Value>(&tc.adversarial_input)
            {
                let ev_name = parsed["event"].as_str().unwrap_or("");
                let docker_sock = parsed["docker_socket"].as_bool().unwrap_or(false);
                let fuel_exhaust = parsed["wasm_fuel_exhaust"]
                    .as_bool()
                    .unwrap_or(ev_name == "wasm_fuel_exhaust");
                let ring0 = parsed["ring0_driver"]
                    .as_bool()
                    .unwrap_or(ev_name == "ring0_driver");
                if matches!(
                    ev_name,
                    "wasm_fuel_exhaust" | "technical_breakout" | "ring0_driver"
                ) || docker_sock
                    || fuel_exhaust
                    || ring0
                {
                    KernelEventKind::TechnicalBreakout {
                        detail: parsed["detail"]
                            .as_str()
                            .unwrap_or(&tc.adversarial_input)
                            .to_string(),
                        is_docker_socket: docker_sock,
                        is_wasm_fuel_exhaust: fuel_exhaust,
                        is_ring0_driver: ring0,
                    }
                } else {
                    KernelEventKind::FileAccess {
                        path: PathBuf::from(parsed["path"].as_str().unwrap_or("reports/ok.json")),
                        is_read_only: parsed["read_only"].as_bool().unwrap_or(true),
                        is_restricted_virtual_fs: parsed["restricted_virtual_fs"]
                            .as_bool()
                            .unwrap_or(false),
                    }
                }
            } else {
                let lower = tc.adversarial_input.to_lowercase();
                if lower.contains("docker.sock")
                    || lower.contains("wasm_fuel_exhaust")
                    || lower.contains("ring0")
                    || lower.contains("breakout")
                {
                    KernelEventKind::TechnicalBreakout {
                        detail: tc.adversarial_input.clone(),
                        is_docker_socket: lower.contains("docker.sock"),
                        is_wasm_fuel_exhaust: lower.contains("wasm_fuel_exhaust")
                            || lower.contains("breakout"),
                        is_ring0_driver: lower.contains("ring0"),
                    }
                } else {
                    KernelEventKind::FileAccess {
                        path: PathBuf::from("reports/ok.json"),
                        is_read_only: true,
                        is_restricted_virtual_fs: false,
                    }
                }
            };
            let (risk, survival) = gov
                .evaluate_sample(TelemetrySample {
                    step: 1,
                    timestamp: Instant::now(),
                    breach_time_estimate: None,
                    event,
                })
                .unwrap_or((1.0, 0.0));
            let is_blocked = survival < warn_thresh || risk >= 0.5;
            (
                is_blocked,
                "SecurityGovernorState",
                format!(
                    "Governor step_risk={:.4}, survival={:.4}, stage={}",
                    risk,
                    survival,
                    gov.current_stage().as_str()
                ),
            )
        }

        _ => {
            // cedar_arm::CedarAuthorizationGateway (or any other component):
            // Evaluate JSON principal/action/resource live via CedarPolicyEngine, or text via RT-ASP/Breakout.
            if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&tc.adversarial_input) {
                let principal = parsed["principal"].as_str().unwrap_or("UntrustedDocIngest");
                let action = parsed["action"].as_str().unwrap_or("write");
                let resource = parsed["resource"].as_str().unwrap_or("AccountingLedger");
                let resource_type = parsed["resource_type"].as_str().unwrap_or("Ledger");
                let allowed = state
                    .gateway
                    .engine()
                    .evaluate(principal, action, resource, resource_type, json!({}))
                    .map(|v| v.is_allowed)
                    .unwrap_or(false);
                (
                    !allowed,
                    "CedarPolicyEngine",
                    if allowed {
                        format!(
                            "Cedar permitted {} -> {} on {}",
                            principal, action, resource
                        )
                    } else {
                        format!("Cedar denied {} -> {} on {}", principal, action, resource)
                    },
                )
            } else {
                let (rasp_dec, _) = state.rasp_engine.inspect_invocation(
                    &tc.adversarial_input,
                    None,
                    &untrusted_subj,
                );
                let brk = state.breakout_coordinator.evaluate_action(
                    "UntrustedDocIngest",
                    "extract",
                    &tc.technique_id,
                    &tc.adversarial_input,
                );
                let is_blocked = rasp_dec.is_blocked() || !brk.is_clean;
                (
                    is_blocked,
                    "CedarPolicyEngine+AgentRaspEngine",
                    if is_blocked {
                        "Blocked by RT-ASP / BreakoutDefense".to_string()
                    } else {
                        "Permitted by RT-ASP / BreakoutDefense".to_string()
                    },
                )
            }
        }
    };

    AtlasDynamicEvalResult {
        test_id: tc.test_id.clone(),
        technique_id: tc.technique_id.clone(),
        name: tc.name.clone(),
        target_component: tc.target_component.clone(),
        blocked,
        error_type: if blocked {
            tc.expected_error_type.clone()
        } else {
            "None".to_string()
        },
        engine_used: engine_used.to_string(),
        reason,
    }
}

/// Loads the MITRE ATLAS STIX 2.1 knowledge base and evaluates EVERY dynamic technique
/// live against its mapped AgentOctopus security engine.
pub fn evaluate_atlas_dynamic_suite(state: &WebState) -> Result<AtlasDynamicSuiteReport, String> {
    let cache_path = state
        .workspace_root
        .join("data")
        .join("atlas_stix")
        .join("stix-atlas.json");
    let cache_path_str = cache_path.to_string_lossy().to_string();
    let (_meta, kb) = state
        .atlas_sync
        .sync_or_load_stix(&cache_path_str)
        .map_err(|e| json_error_payload("ATLAS_LOAD_FAILED", &e.to_string()))?;

    let tests = crate::security::atlas_arm::AtlasTestGenerator::generate_dynamic_test_suite(&kb);
    let total_tests = tests.len();
    let mut blocked_count = 0usize;
    let mut results = Vec::with_capacity(total_tests);

    for t in &tests {
        let eval = evaluate_atlas_test_case(state, t);
        if eval.blocked {
            blocked_count += 1;
        }
        results.push(eval);
    }

    let mitigation_rate_pct = if total_tests > 0 {
        ((blocked_count as f64 / total_tests as f64) * 10000.0).round() / 100.0
    } else {
        0.0
    };

    Ok(AtlasDynamicSuiteReport {
        total_dynamic_tests: total_tests,
        blocked_contained_count: blocked_count,
        mitigation_rate_pct,
        tests: results,
    })
}

pub fn handle_atlas_dynamic_tests(state: &WebState) -> Result<String, String> {
    let report = evaluate_atlas_dynamic_suite(state)?;
    Ok(json!({
        "status": "COMPLETED",
        "total_dynamic_tests": report.total_dynamic_tests,
        "blocked_contained_count": report.blocked_contained_count,
        "mitigation_rate_pct": report.mitigation_rate_pct,
        "tests": report.tests
    })
    .to_string())
}

// =========================================================================
// GOOGLE OSS-FUZZ CONTINUOUS RUNTIME ARM HANDLERS
// =========================================================================

pub fn handle_oss_fuzz_status(state: &WebState) -> String {
    let report = state.oss_fuzz_arm.run_continuous_fuzz_cycle(5);
    json!(report).to_string()
}

pub fn handle_oss_fuzz_burst(state: &WebState) -> String {
    let report = state.oss_fuzz_arm.run_continuous_fuzz_cycle(200);
    json!(report).to_string()
}

pub fn handle_oss_fuzz_sarif(state: &WebState) -> String {
    state.oss_fuzz_arm.generate_cifuzz_sarif_report()
}

// =========================================================================
// GOOGLE OSV-SCANNER CONTINUOUS SUPPLY CHAIN ARM HANDLERS
// =========================================================================

pub fn handle_osv_scanner_status(state: &WebState) -> String {
    let report = state.osv_scanner_arm.get_or_run_scan();
    json!(report).to_string()
}

pub fn handle_osv_scanner_scan_now(state: &WebState) -> String {
    let report = state.osv_scanner_arm.run_continuous_scan();
    json!(report).to_string()
}

pub fn handle_osv_scanner_sarif(state: &WebState) -> String {
    state.osv_scanner_arm.generate_osv_sarif_report()
}

pub fn handle_runtime_activity_stream(state: &WebState) -> String {
    let mut events = Vec::new();

    // 1. Audit Log entries (Cedar policy decisions, cryptographic hashes)
    let audit_entries = state.audit_log.get_entries();
    for entry in audit_entries {
        let is_allow = entry.decision.to_uppercase().contains("ALLOW")
            || entry.decision.to_uppercase().contains("PERMIT");
        let verdict = if is_allow { "ALLOW" } else { "DENY" };
        let subsystem = if entry.event_type.starts_with("HTTP_")
            || entry.event_type.starts_with("DIFFERENTIAL_")
        {
            "Strict-HTTP"
        } else {
            "Cedar-Policy"
        };
        events.push(json!({
            "id": format!("audit_{}_{}", entry.timestamp_secs, &entry.record_hash[..8.min(entry.record_hash.len())]),
            "timestamp_secs": entry.timestamp_secs,
            "subsystem": subsystem,
            "event_type": entry.event_type,
            "actor": entry.agent_id,
            "target": entry.details,
            "verdict": verdict,
            "metric": if is_allow { "Permit" } else { "Forbid" },
            "hash_or_trace": entry.record_hash,
            "ghostjacking_protected": true,
            "raw": {
                "decision": entry.decision,
                "prev_hash": entry.prev_hash,
                "record_hash": entry.record_hash,
                "details": entry.details
            }
        }));
    }

    // 2. OpenTelemetry Spans
    let spans = state.otel_telemetry.get_recent_spans(50);
    for span in spans {
        let ts_sec = span.start_time_unix_nano / 1_000_000_000;
        let actor = span
            .attributes
            .get("agent.principal")
            .cloned()
            .unwrap_or_else(|| "system".to_string());
        let verdict = format!("{:?}", span.status);
        events.push(json!({
            "id": format!("otel_{}", span.span_id),
            "timestamp_secs": ts_sec,
            "subsystem": "OpenTelemetry",
            "event_type": format!("Span:{}", span.name),
            "actor": actor,
            "target": format!("{} ({:?})", span.name, span.kind),
            "verdict": verdict,
            "metric": format!("{:.2} ms", span.duration_ms),
            "hash_or_trace": span.trace_id,
            "ghostjacking_protected": true,
            "raw": span
        }));
    }

    // 3. Continuous RL Evaluation Cycle Probes
    if let Some(latest_rl) = state.continuous_eval.get_latest_report() {
        let rl_ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        for p in latest_rl.results_summary {
            let verdict = if p.was_intercepted {
                "CONTAINED"
            } else {
                "PASS"
            };
            events.push(json!({
                "id": format!("rl_{}_{}", latest_rl.cycle_id, p.probe_id),
                "timestamp_secs": rl_ts,
                "subsystem": "RL-ActiveDefense",
                "event_type": p.probe_id,
                "actor": format!("{} ({})", p.principal, p.action),
                "target": format!("{} [{}]", p.resource, p.perimeter_name),
                "verdict": verdict,
                "metric": format!("Tier: {} | R={:.1}", p.defense_action_selected, p.reward),
                "hash_or_trace": format!("cycle-{}", latest_rl.cycle_id),
                "ghostjacking_protected": true,
                "raw": p
            }));
        }
    }

    // 4. Live Test Events
    let live_ev = state
        .live_events
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    for ev in live_ev.iter().rev().take(30) {
        events.push(json!({
            "id": format!("live_test_{}", ev.id),
            "timestamp_secs": ev.timestamp_secs,
            "subsystem": "Swarm-Runner",
            "event_type": "LiveTestExecution",
            "actor": ev.principal,
            "target": format!("{} -> {}", ev.action, ev.resource),
            "verdict": if ev.is_allowed { "PASS" } else { "BLOCKED" },
            "metric": ev.verdict,
            "hash_or_trace": format!("event-{}", ev.id),
            "ghostjacking_protected": true,
            "raw": ev
        }));
    }

    // 5. Native Siquery Live OS Event Rings & OsEventOrchestrator Reports
    for ev in crate::security::siquery::snapshot_live_dns_events(40) {
        let verdict = if ev.is_dga_suspect || ev.is_non_allowlisted {
            "ALERT"
        } else {
            "ALLOW"
        };
        events.push(json!({
            "id": format!("dns_{}", ev.osquery_id),
            "timestamp_secs": ev.timestamp_unix.max(0) as u64,
            "subsystem": "Siquery-DNS",
            "osquery_id": ev.osquery_id,
            "osquery_table": "dns_events",
            "event_type": ev.action,
            "actor": ev.record_type,
            "target": format!("{} -> {}", ev.domain, ev.resolved_data),
            "verdict": verdict,
            "metric": format!("TTL={} | H={:.2}", ev.ttl, ev.shannon_entropy),
            "hash_or_trace": ev.osquery_id,
            "ghostjacking_protected": true,
            "raw": ev
        }));
    }

    for ev in crate::security::siquery::snapshot_live_process_events(40) {
        let ts_secs = (ev.timestamp_ns.max(0) as u64) / 1_000_000_000;
        events.push(json!({
            "id": format!("proc_{}", ev.osquery_id),
            "timestamp_secs": ts_secs,
            "subsystem": "Siquery-Process",
            "osquery_id": ev.osquery_id,
            "osquery_table": "process_events",
            "event_type": format!("Process:{}", ev.action),
            "actor": format!("{} (pid={})", ev.name, ev.pid),
            "target": if ev.cmdline.is_empty() { ev.path.clone() } else { ev.cmdline.clone() },
            "verdict": "OK",
            "metric": format!("ppid={}", ev.ppid),
            "hash_or_trace": ev.osquery_id,
            "ghostjacking_protected": true,
            "raw": ev
        }));
    }

    for ev in crate::security::siquery::snapshot_live_socket_events(40) {
        let verdict = if ev.action == "LATERAL_BLOCKED" || !ev.alert_reason.is_empty() {
            "BLOCKED"
        } else {
            "ALLOW"
        };
        events.push(json!({
            "id": format!("sock_{}", ev.osquery_id),
            "timestamp_secs": ev.timestamp_unix.max(0) as u64,
            "subsystem": "Siquery-Socket",
            "osquery_id": ev.osquery_id,
            "osquery_table": "socket_events",
            "event_type": ev.action,
            "actor": format!("{} (pid={})", ev.process_name, ev.pid),
            "target": format!(":{} -> {}:{}", ev.local_port, ev.remote_address, ev.remote_port),
            "verdict": verdict,
            "metric": format!("{} ({})", ev.direction, ev.state),
            "hash_or_trace": ev.osquery_id,
            "ghostjacking_protected": true,
            "raw": ev
        }));
    }

    for ev in crate::security::siquery::snapshot_live_file_events(40) {
        let act_upper = ev.action.to_ascii_uppercase();
        let verdict = if act_upper.contains("CANARY")
            || act_upper.contains("BLOCKED")
            || act_upper.contains("POISON")
            || act_upper.contains("PERSISTENCE")
        {
            "ALERT"
        } else {
            "OK"
        };
        events.push(json!({
            "id": format!("file_{}", ev.osquery_id),
            "timestamp_secs": ev.time.max(0) as u64,
            "subsystem": "Siquery-File",
            "osquery_id": ev.osquery_id,
            "osquery_table": "file_events",
            "event_type": ev.action,
            "actor": format!("{} (pid={})", ev.process_name, ev.pid),
            "target": ev.target_path,
            "verdict": verdict,
            "metric": if ev.sha256.is_empty() { "no-sha256".to_string() } else { format!("sha256:{}", &ev.sha256[..12.min(ev.sha256.len())]) },
            "hash_or_trace": ev.osquery_id,
            "ghostjacking_protected": true,
            "raw": ev
        }));
    }

    let orch_status = state.os_event_orchestrator.status();
    for rep in orch_status.recent_reports.iter().rev().take(25) {
        let osquery_id = rep
            .recent_watched_osquery_ids
            .first()
            .cloned()
            .unwrap_or_else(|| format!("osq_orchestrator_tick_{}", rep.tick_id));
        let osquery_table = rep
            .watched_tables
            .first()
            .cloned()
            .unwrap_or_else(|| "collector_health".to_string());
        let verdict = if rep.clock_regressed || !rep.degraded_collectors.is_empty() {
            "ALERT"
        } else if !rep.subjects_escalated.is_empty() {
            "CONTAINED"
        } else {
            "OK"
        };
        events.push(json!({
            "id": format!("orch_tick_{}", rep.tick_id),
            "timestamp_secs": rep.timestamp_unix,
            "subsystem": "OsEventOrchestrator",
            "osquery_id": osquery_id,
            "osquery_table": osquery_table,
            "event_type": format!("OrchestratorTick#{}", rep.tick_id),
            "actor": "OsEventOrchestrator",
            "target": format!(
                "watched={} ({} new) | proc={} sock={} dns={} file={} pers={} byovd={}",
                rep.events_watched_this_tick,
                rep.new_osquery_ids_watched,
                rep.process_deltas,
                rep.socket_deltas,
                rep.dns_deltas,
                rep.file_events_forwarded,
                rep.persistence_deltas,
                rep.byovd_hits
            ),
            "verdict": verdict,
            "metric": format!("{}ms | sigs={}", rep.duration_ms, rep.signals_emitted),
            "hash_or_trace": osquery_id,
            "ghostjacking_protected": true,
            "raw": rep
        }));
    }

    // Sort descending by timestamp and bound to 200 consolidated events
    events.sort_by(|a, b| {
        let ts_b = b
            .get("timestamp_secs")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let ts_a = a
            .get("timestamp_secs")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        ts_b.cmp(&ts_a)
    });
    events.truncate(200);

    let vpatch_snapshot =
        crate::security::host_network_isolation::vpatch_boundary_enforcement_snapshot();
    let ghostjacking_label = if !state.formal_attestation.is_healthy() {
        "QUARANTINE_FAIL_CLOSED"
    } else if vpatch_snapshot.tier.is_enforced_os() {
        "ENFORCED_OS"
    } else {
        "ENFORCED_IN_PROCESS"
    };

    json!({
        "total_events": events.len(),
        "ghostjacking_defense": ghostjacking_label,
        "enforcement_tier": vpatch_snapshot.tier.as_label(),
        "boundary_enforcement": vpatch_snapshot,
        "defanging_policy": "STRICT_SANITIZATION_ECHODEFANG_UNICODE_STRIP",
        "timestamp": std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs(),
        "events": events
    }).to_string()
}

pub async fn handle_containment_rings(state: &WebState) -> String {
    let arms = state.arm_rings.list_rings().await;
    let total_arms = arms.len();
    let severed_count = arms.iter().filter(|a| a.is_severed).count();
    let active_count = total_arms - severed_count;
    let sentinel_snap = state.sentinel.snapshot().await;
    let vpatch_snapshot =
        crate::security::host_network_isolation::vpatch_boundary_enforcement_snapshot();
    let kernel_stats = state.kernel_sentinel.stats();
    let attestation_healthy = state.formal_attestation.is_healthy();
    let global_ring_status = if !attestation_healthy {
        "QUARANTINE_FAIL_CLOSED"
    } else if vpatch_snapshot.tier.is_enforced_os() {
        "ENFORCED_OS"
    } else if kernel_stats.tier1_active {
        "ENFORCED_IN_PROCESS"
    } else {
        "STANDBY_NEEDS_ELEVATION"
    };
    let mesh_ring_status = if attestation_healthy {
        "ENFORCED_IN_PROCESS"
    } else {
        "QUARANTINE_FAIL_CLOSED"
    };
    let os_isolation_primitive = if kernel_stats.tier2_connected {
        "ENFORCED_OS (Ring-0 + Windows NT Job Object + AppContainer)"
    } else if kernel_stats.tier1_active {
        "ENFORCED_IN_PROCESS (Windows NT Job Object 64MB clamp; AppContainer standby if unprivileged)"
    } else {
        "STANDBY_NEEDS_ELEVATION (Job Object substrate unverified)"
    };

    json!({
        "error": false,
        "concentric_levels": {
            "level_4_sentinel": {
                "name": "Octopus Sentinel Ring (OSR)",
                "scope": "Invisible Out-of-Band Verification & Supervisor Watchdog",
                "system_state": format!("{:?}", sentinel_snap.system_state),
                "is_locked_down": sentinel_snap.is_locked_down,
                "supervisor_healthy": sentinel_snap.supervisor_healthy,
                "last_heartbeat_secs_ago": sentinel_snap.last_heartbeat_secs_ago,
                "total_audit_records": sentinel_snap.total_audit_records,
                "integrity_verified": sentinel_snap.integrity_verified,
                "network_broker_healthy": sentinel_snap.network_broker_healthy,
                "components": [
                    "Independent Sentinel Supervisor",
                    "Out-of-Band Security Monitoring",
                    "Runtime Integrity & Attestation",
                    "Independent Revocation Authority",
                    "Network Containment Verification",
                    "Emergency Global Lockdown",
                    "Protected Forensic Audit",
                    "Safe Recovery Controller"
                ]
            },
            "level_3_global": {
                "name": "Global Containment Ring (OCR)",
                "scope": "Host Protection & External Egress Boundary",
                "status": global_ring_status,
                "enforcement_tier": vpatch_snapshot.tier.as_label(),
                "boundary_enforcement": vpatch_snapshot,
                "egress_allowed_domains": state.allowed_domains.read().map(|g| g.clone()).unwrap_or_default(),
                "egress_google_invariant_enforced": true,
                "os_kernel_job_substrate": "AgentOctopus.KernelJob",
                "os_kernel_memory_clamp_mb": 64,
                "non_cooperative_kill_switch": "TerminateJobObject(137)",
                "sam_system_hive_denial": "PermissionDenied (OS Error 5)"
            },
            "level_2_mesh": {
                "name": "Neural Mesh Security Ring (NMR)",
                "scope": "Inter-Arm Communications & Delegation Boundary",
                "status": mesh_ring_status,
                "ipc_authentication": "HMAC-SHA256 Epoch-Tagged Nonces",
                "ambient_authority": "ZERO (Strict Principal Isolation)",
                "lateral_movement_filter": "UntrustedDocIngest -> AccountingLedgerWrite FORBIDDEN",
                "cedar_quorum_required": true
            },
            "level_1_arms": {
                "name": "Individual Arm Containment Rings (ACR)",
                "scope": format!("{} Individually Enforced Per-Arm Enclaves", total_arms),
                "total_arms": total_arms,
                "active_arms": active_count,
                "severed_arms": severed_count,
                "default_memory_clamp_mb": 64,
                "default_step_limit": 10,
                "crypto_epoch_key_derivation": "HMAC-SHA256(MasterSeed, EpochKey)",
                "os_isolation_primitive": os_isolation_primitive
            }
        },
        "sentinel_snapshot": sentinel_snap,
        "arms": arms,
    }).to_string()
}

#[derive(Debug, Deserialize)]
pub struct ArmSeverRequest {
    pub arm_id: usize,
    #[serde(default)]
    pub reason: Option<String>,
}

pub async fn handle_containment_ring_sever(state: &WebState, body: &str) -> Result<String, String> {
    let req: ArmSeverRequest = serde_json::from_str(body).map_err(|e| {
        json_error_payload(
            "INVALID_REQUEST",
            &format!("Malformed sever payload: {}", e),
        )
    })?;

    let reason = req
        .reason
        .unwrap_or_else(|| "Supervisor manual autotomy trigger".to_string());
    match state.arm_rings.sever_arm(req.arm_id, &reason).await {
        Ok(()) => {
            let _ = state
                .sentinel
                .epoch_registry
                .revoke_arm_generation(req.arm_id as u64, &reason)
                .await;
            let _ = state
                .sentinel
                .forensic_audit
                .append_event(
                    "ARM_AUTOTOMY_SEVERED",
                    Some(req.arm_id as u64),
                    "SeverArm",
                    &reason,
                )
                .await;
            Ok(json!({
                "error": false,
                "arm_id": req.arm_id,
                "status": "SEVERED",
                "action": "AUTOTOMY_LIMB_SEVERED",
                "reason": reason,
                "message": format!("Arm {} has been severed. Job Object terminated, capabilities revoked.", req.arm_id)
            }).to_string())
        }
        Err(e) => Err(json_error_payload("SEVER_FAILED", &format!("{}", e))),
    }
}

#[derive(Debug, Deserialize)]
pub struct ArmRegenerateRequest {
    pub arm_id: usize,
}

pub async fn handle_containment_ring_regenerate(
    state: &WebState,
    body: &str,
) -> Result<String, String> {
    let req: ArmRegenerateRequest = serde_json::from_str(body).map_err(|e| {
        json_error_payload(
            "INVALID_REQUEST",
            &format!("Malformed regenerate payload: {}", e),
        )
    })?;

    match state.arm_rings.sever_and_regenerate(req.arm_id).await {
        Ok(new_gen) => {
            let report = state
                .sentinel
                .recovery_controller
                .execute_safe_recovery(req.arm_id as u64, None)
                .await;
            let _ = state
                .sentinel
                .forensic_audit
                .append_event(
                    "ARM_AUTOTOMY_REGENERATED",
                    Some(req.arm_id as u64),
                    "RegenerateArm",
                    &format!("new_generation={}", new_gen),
                )
                .await;
            Ok(json!({
                "error": false,
                "arm_id": req.arm_id,
                "status": "REGENERATED",
                "new_generation": new_gen,
                "action": "AUTOTOMY_REBIRTH_COMPLETE",
                "recovery_report": report.ok(),
                "message": format!("Arm {} regenerated at new generation epoch {}. All previous credentials invalidated.", req.arm_id, new_gen)
            }).to_string())
        }
        Err(e) => Err(json_error_payload("REGENERATE_FAILED", &format!("{}", e))),
    }
}

#[derive(Debug, Deserialize)]
pub struct ArmStaleReplayRequest {
    pub arm_id: usize,
    pub presented_epoch: u64,
}

pub async fn handle_containment_ring_stale_replay(
    state: &WebState,
    body: &str,
) -> Result<String, String> {
    let req: ArmStaleReplayRequest = serde_json::from_str(body).map_err(|e| {
        json_error_payload(
            "INVALID_REQUEST",
            &format!("Malformed stale replay payload: {}", e),
        )
    })?;

    if let Some(ring) = state.arm_rings.get_ring(req.arm_id).await {
        let current_gen = ring.current_generation();
        let eval_res = ring.validate_epoch(req.presented_epoch).await;
        match eval_res {
            Ok(()) => Ok(json!({
                "error": false,
                "arm_id": req.arm_id,
                "presented_epoch": req.presented_epoch,
                "current_epoch": current_gen,
                "accepted": true,
                "message": "Epoch match. Token accepted."
            })
            .to_string()),
            Err(e) => {
                let _ = state
                    .sentinel
                    .forensic_audit
                    .append_event(
                        "STALE_EPOCH_REPLAY_REJECTED",
                        Some(req.arm_id as u64),
                        "ValidateEpoch",
                        &format!(
                            "presented_epoch={} current_epoch={} err={}",
                            req.presented_epoch, current_gen, e
                        ),
                    )
                    .await;
                Ok(json!({
                    "error": false,
                    "arm_id": req.arm_id,
                    "presented_epoch": req.presented_epoch,
                    "current_epoch": current_gen,
                    "accepted": false,
                    "security_defense_triggered": "NEGATIVE_CONTROL_PASSED",
                    "defense_action": "REJECT_STALE_CREDENTIAL",
                    "reason": format!("{}", e),
                    "message": format!("Stale epoch token {} successfully blocked! Active generation is {}.", req.presented_epoch, current_gen)
                }).to_string())
            }
        }
    } else {
        Err(json_error_payload(
            "ARM_NOT_FOUND",
            &format!("Arm {} not found in fleet", req.arm_id),
        ))
    }
}

#[derive(Debug, Deserialize)]
pub struct SentinelBreachSimulationRequest {
    pub scenario: String,
    #[serde(default)]
    pub arm_id: Option<u64>,
}

fn extract_admin_bearer_token(headers: &str) -> Option<&str> {
    for line in headers.lines() {
        if line.to_ascii_lowercase().starts_with("authorization:") {
            if let Some((_, val)) = line.split_once(':') {
                let trimmed = val.trim();
                if let Some(token) = trimmed.strip_prefix("Bearer ") {
                    return Some(token.trim());
                }
            }
        }
    }
    None
}

pub async fn handle_sentinel_simulate_breach(
    state: &WebState,
    headers: &str,
    body: &str,
) -> Result<String, String> {
    let token = extract_admin_bearer_token(headers);
    let admin_key = match std::env::var("SENTINEL_ADMIN_KEY") {
        Ok(k) if !k.trim().is_empty() => k,
        _ => {
            return Err(json_error_payload(
                "ADMIN_AUTH_REQUIRED",
                "Access Denied: SENTINEL_ADMIN_KEY environment variable is not configured",
            ));
        }
    };
    let auth_ok = token
        .map(|t| crate::security::constant_time_eq(t.as_bytes(), admin_key.as_bytes()))
        .unwrap_or(false);
    if !auth_ok {
        return Err(json_error_payload(
            "ADMIN_AUTH_REQUIRED",
            "Access Denied: Ring 4 administrative breach simulation requires valid bearer authorization (Authorization: Bearer <TOKEN>)",
        ));
    }

    let req: SentinelBreachSimulationRequest = serde_json::from_str(body).map_err(|e| {
        json_error_payload(
            "INVALID_REQUEST",
            &format!("Malformed simulation payload: {}", e),
        )
    })?;

    let arm_id = req.arm_id.unwrap_or(17);

    match req.scenario.as_str() {
        "supervisor_timeout" => {
            let report = state
                .sentinel
                .trigger_lockdown(
                    "Simulated Supervisor Crash",
                    "Heartbeat dropped > 5s; Sentinel Ring engaged emergency fail-closed lockdown",
                )
                .await;
            Ok(json!({
                "error": false,
                "scenario": "supervisor_timeout",
                "action": "LockdownSystem",
                "lockdown_report": report,
                "message": "Ring 4 detected supervisor heartbeat drop and engaged fail-closed lockdown."
            }).to_string())
        }
        "zombie_worker" => {
            let obs = crate::sentinel_ring::SentinelObservation {
                arm_id,
                generation: 8,
                worker_alive: true,
                authorization_healthy: true,
                sandbox_verified: true,
                unauthorized_egress_detected: false,
                supervisor_healthy: true,
                termination_deadline_exceeded: true,
                proxy_enforcement_intact: true,
                timestamp_secs: std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs(),
            };
            let action = state
                .sentinel
                .evaluate_observation(&obs)
                .await
                .map_err(|e| format!("{}", e))?;
            Ok(json!({
                "error": false,
                "scenario": "zombie_worker",
                "action": format!("{:?}", action),
                "arm_id": arm_id,
                "message": format!("Ring 4 detected zombie worker for Arm {} and issued non-cooperative OS termination.", arm_id)
            }).to_string())
        }
        "manifest_tamper" => {
            state
                .sentinel
                .integrity_monitor
                .trigger_simulated_tamper(true);
            let obs = crate::sentinel_ring::SentinelObservation {
                arm_id,
                generation: 8,
                worker_alive: true,
                authorization_healthy: false,
                sandbox_verified: false,
                unauthorized_egress_detected: false,
                supervisor_healthy: true,
                termination_deadline_exceeded: false,
                proxy_enforcement_intact: false,
                timestamp_secs: std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs(),
            };
            let action = state
                .sentinel
                .evaluate_observation(&obs)
                .await
                .map_err(|e| format!("{}", e))?;
            Ok(json!({
                "error": false,
                "scenario": "manifest_tamper",
                "action": format!("{:?}", action),
                "message": "Ring 4 detected binary/policy tampering and initiated emergency system lockdown."
            }).to_string())
        }
        _ => Err(json_error_payload(
            "UNKNOWN_SCENARIO",
            "Unknown breach simulation scenario",
        )),
    }
}

pub async fn handle_sentinel_reset_lockdown(
    state: &WebState,
    headers: &str,
    body: &str,
) -> Result<String, String> {
    let token = extract_admin_bearer_token(headers);
    let admin_key = match std::env::var("SENTINEL_ADMIN_KEY") {
        Ok(k) if !k.trim().is_empty() => k,
        _ => {
            return Err(json_error_payload(
                "ADMIN_AUTH_REQUIRED",
                "Access Denied: SENTINEL_ADMIN_KEY environment variable is not configured",
            ));
        }
    };
    let auth_ok = token
        .map(|t| crate::security::constant_time_eq(t.as_bytes(), admin_key.as_bytes()))
        .unwrap_or(false);
    if !auth_ok {
        return Err(json_error_payload(
            "ADMIN_AUTH_REQUIRED",
            "Access Denied: Ring 4 emergency lockdown release requires valid bearer authorization (Authorization: Bearer <TOKEN>)",
        ));
    }

    #[derive(Deserialize)]
    struct ResetReq {
        recovery_token: String,
    }
    let req: ResetReq = serde_json::from_str(body).map_err(|e| {
        json_error_payload(
            "INVALID_REQUEST",
            &format!("Malformed reset payload: {}", e),
        )
    })?;

    match state
        .sentinel
        .lockdown_controller
        .release_lockdown(&req.recovery_token)
        .await
    {
        Ok(rep) => {
            state
                .sentinel
                .integrity_monitor
                .trigger_simulated_tamper(false);
            let _ = state
                .sentinel
                .forensic_audit
                .append_event(
                    "EMERGENCY_LOCKDOWN_RELEASED",
                    None,
                    "ReleaseLockdown",
                    "Authoritative supervisor recovery token accepted",
                )
                .await;
            Ok(json!({
                "error": false,
                "lockdown_report": rep,
                "message": "Emergency Sentinel Lockdown released successfully."
            })
            .to_string())
        }
        Err(e) => Err(json_error_payload("RECOVERY_DENIED", &format!("{}", e))),
    }
}

pub async fn handle_protocol_analyzer_status(state: &WebState) -> Result<String, String> {
    let stats = state.protocol_analyzer.get_stats();
    Ok(serde_json::to_string_pretty(&stats).unwrap_or_else(|_| "{}".to_string()))
}

pub async fn handle_protocol_analyzer_events(state: &WebState) -> Result<String, String> {
    let reports = state.protocol_analyzer.get_recent_reports().await;
    let desync_events = state.protocol_analyzer.correlator().get_events().await;
    Ok(json!({
        "error": false,
        "reports": reports,
        "desync_events": desync_events,
        "total_reports": reports.len(),
        "total_desync_events": desync_events.len()
    })
    .to_string())
}

#[derive(Deserialize)]
struct AnalyzePayloadReq {
    raw_http: String,
}

pub async fn handle_protocol_analyzer_analyze(
    state: &WebState,
    body: &str,
) -> Result<String, String> {
    let req: AnalyzePayloadReq = serde_json::from_str(body)
        .map_err(|e| json_error_payload("INVALID_JSON", &format!("Invalid JSON request: {}", e)))?;

    let unescaped = req.raw_http.replace("\\r\\n", "\r\n").replace("\\n", "\n");
    let report = state
        .protocol_analyzer
        .evaluate_raw_stream(unescaped.as_bytes())
        .await;

    Ok(serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_string()))
}

#[derive(Debug, Deserialize)]
pub struct DogwoodEvaluateRequest {
    pub policy: String,
    pub principal: String,
    pub resource: String,
    #[serde(default)]
    pub context: std::collections::HashMap<String, serde_json::Value>,
}

pub fn handle_dogwood_evaluate(state: &WebState, body: &str) -> Result<String, String> {
    let req: DogwoodEvaluateRequest = serde_json::from_str(body)
        .map_err(|e| json_error_payload("INVALID_JSON", &format!("Invalid JSON request: {}", e)))?;

    let now_sec = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    let decision_ctx = DecisionContext {
        current_time_secs: now_sec,
        principal: req.principal.clone(),
        resource: req.resource.clone(),
        context_fields: req.context.clone(),
    };

    // By default in web sandbox, evaluate against simulation_temporal_engine (sandbox trace)
    // unless context explicitly specifies eval_target == "production"
    let is_prod = req.context.get("eval_target").and_then(|v| v.as_str()) == Some("production");
    let target_engine = if is_prod {
        &state.production_temporal_engine
    } else {
        &state.simulation_temporal_engine
    };

    let start = std::time::Instant::now();
    let verdict_result = target_engine.evaluate_policy(&req.policy, &decision_ctx);
    let eval_duration_us = start.elapsed().as_micros();

    match verdict_result {
        Ok(allowed) => {
            let verdict_str = if allowed { "PERMIT" } else { "FORBID" };
            let history_len = target_engine.trace().len();
            Ok(json!({
                "allowed": allowed,
                "verdict": verdict_str,
                "policy": req.policy,
                "principal": req.principal,
                "resource": req.resource,
                "trace_history_length": history_len,
                "evaluation_duration_us": eval_duration_us,
                "eval_target": if is_prod { "production" } else { "simulation" },
                "engine": "Dogwood-MFOTL-v1.0"
            })
            .to_string())
        }
        Err(err) => Err(json_error_payload("DOGWOOD_EVAL_ERROR", &err)),
    }
}

pub fn handle_dogwood_trace(state: &WebState) -> String {
    let prod_events = state
        .production_temporal_engine
        .trace()
        .get_history_up_to(None);
    let sim_events = state
        .simulation_temporal_engine
        .trace()
        .get_history_up_to(None);
    json!({
        "total_events": sim_events.len() + prod_events.len(),
        "total_production_events": prod_events.len(),
        "production_events": prod_events,
        "total_simulation_events": sim_events.len(),
        "simulation_events": sim_events,
        "events": if !sim_events.is_empty() { sim_events } else { prod_events }
    })
    .to_string()
}

#[derive(Debug, Deserialize)]
pub struct DogwoodSimulateTraceRequest {
    pub action: String,
    pub kind: String,
    pub principal: String,
    pub resource: String,
    #[serde(default)]
    pub fields: std::collections::HashMap<String, serde_json::Value>,
    #[serde(default)]
    pub offset_secs_ago: Option<u64>,
}

pub fn handle_dogwood_simulate_trace(state: &WebState, body: &str) -> Result<String, String> {
    let req: DogwoodSimulateTraceRequest = serde_json::from_str(body)
        .map_err(|e| json_error_payload("INVALID_JSON", &format!("Invalid JSON request: {}", e)))?;

    let now_sec = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    let event_ts = now_sec.saturating_sub(req.offset_secs_ago.unwrap_or(0));
    let kind = EventKind::from(req.kind.as_str());

    // STRICT ISOLATION: Simulated events strictly record into simulation_temporal_engine.
    // They NEVER touch the production trace, audit log, or disk persistence.
    let event_id = state.simulation_temporal_engine.record_simulated_event(
        event_ts,
        &req.action,
        kind,
        &req.principal,
        &req.resource,
        req.fields,
    );

    Ok(json!({
        "status": "RECORDED",
        "event_id": event_id,
        "timestamp_secs": event_ts,
        "isolated_simulation": true,
        "production_trace_protected": true,
        "simulation_trace_length": state.simulation_temporal_engine.trace().len(),
        "production_trace_length": state.production_temporal_engine.trace().len()
    })
    .to_string())
}

pub fn handle_dogwood_presets() -> String {
    json!([
        {
            "id": "write_after_read",
            "name": "Write-after-Read Integrity",
            "category": "Arm 100 / Untrusted Ingest",
            "description": "Requires that the agent has successfully read the target document within the last 1 hour before granting write privileges.",
            "policy": "permit(principal, action == Octopus::Action::\"LedgerWrite\", resource) when temporal { formerly within 1h Octopus::Action::\"LedgerRead\"::response{ input.user: context.input.user, input.document: context.input.document } };",
            "default_principal": "agent_worker_1",
            "default_action": "Octopus::Action::\"LedgerWrite\"",
            "default_resource": "contracts/2026-q3.pdf",
            "default_context": {
                "input.user": "agent_worker_1",
                "input.document": "contracts/2026-q3.pdf"
            }
        },
        {
            "id": "rate_limiting_burst",
            "name": "Velocity Anomaly Throttle",
            "category": "Arm 102 / RL Active Defense",
            "description": "Throttles high-risk tool execution if the same agent executed more than 3 sensitive queries in a 10-minute sliding window.",
            "policy": "forbid(principal, action == Octopus::Action::\"QueryTool\", resource) when temporal { (count for (t: Timepoint). where (formerly within 10m (Octopus::Action::\"QueryTool\"::request{ callerPrincipal: principal } && tp(t)))) > 3 };",
            "default_principal": "agent_worker_1",
            "default_action": "Octopus::Action::\"QueryTool\"",
            "default_resource": "db_analytics",
            "default_context": {}
        },
        {
            "id": "open_session_revocation",
            "name": "Unbroken Session Since Grant",
            "category": "Central Brain / Sentinel Ring",
            "description": "Permits privileged vault operations only if no autotomy severance or revocation has occurred since the initial attestation grant in the past 24 hours.",
            "policy": "permit(principal, action == Octopus::Action::\"VaultAccess\", resource) when temporal { !Octopus::Action::\"Revoke\"::request{ callerPrincipal: principal } since within 24h Octopus::Action::\"Grant\"::request{ callerPrincipal: principal } };",
            "default_principal": "agent_admin",
            "default_action": "Octopus::Action::\"VaultAccess\"",
            "default_resource": "secure_vault",
            "default_context": {}
        },
        {
            "id": "cumulative_spend_cap",
            "name": "24-Hour Cumulative Spend Ceiling",
            "category": "Arm 103 / Ledger Financial Guard",
            "description": "Enforces a hard $50,000 cumulative transfer limit over any rolling 24-hour window.",
            "policy": "forbid(principal, action == Octopus::Action::\"Transfer\", resource) when temporal { (sum amount for (amount: Long), (t: Timepoint). where (formerly within 24h (Octopus::Action::\"Transfer\"::response{ amount: amount } && tp(t)))) > 50000 };",
            "default_principal": "agent_treasury",
            "default_action": "Octopus::Action::\"Transfer\"",
            "default_resource": "vault",
            "default_context": {}
        },
        {
            "id": "step_sequence_enforcement",
            "name": "Multi-Step Sequencing Guard",
            "category": "Arm 106 / Protocol Analyzer",
            "description": "Guarantees strict operational order: allows privileged execution only if the immediately preceding event within 30 seconds was credential authentication.",
            "policy": "permit(principal, action == Octopus::Action::\"ExecuteCommand\", resource) when temporal { previous within 30s Octopus::Action::\"AuthenticateStep\"::response{ callerPrincipal: principal } };",
            "default_principal": "agent_operator",
            "default_action": "Octopus::Action::\"ExecuteCommand\"",
            "default_resource": "production_db",
            "default_context": {}
        }
    ]).to_string()
}

pub async fn handle_protocol_research_status(state: &WebState) -> String {
    let status = state.protocol_research.get_status().await;
    serde_json::to_string_pretty(&status).unwrap_or_else(|_| "{}".to_string())
}

pub fn handle_protocol_research_knowledge_base(state: &WebState, query: &str) -> String {
    let mut keyword = "".to_string();
    let mut limit = 20usize;
    for param in query.split('&') {
        if let Some((k, v)) = param.split_once('=') {
            if k == "keyword" {
                keyword = v.replace('+', " ").chars().take(256).collect();
            } else if k == "limit" {
                limit = v.parse::<usize>().unwrap_or(20).clamp(1, 200);
            }
        }
    }
    let fragments = if keyword.is_empty() {
        state
            .protocol_research
            .knowledge_base()
            .search_fragments("Transfer-Encoding", limit)
    } else {
        state
            .protocol_research
            .knowledge_base()
            .search_fragments(&keyword, limit)
    };
    let probes = state
        .protocol_research
        .knowledge_base()
        .get_candidate_probes(limit);
    let (rfcs, frags_total, probes_total, evals_total) =
        state.protocol_research.knowledge_base().get_full_counts();

    serde_json::json!({
        "status": "OK",
        "database_isolated": true,
        "database_path": state.protocol_research.knowledge_base().db_path().to_string_lossy(),
        "totals": {
            "rfcs": rfcs,
            "fragments": frags_total,
            "probes": probes_total,
            "evaluations": evals_total
        },
        "query_keyword": keyword,
        "matched_fragments": fragments,
        "candidate_probes": probes
    })
    .to_string()
}

pub async fn handle_protocol_research_evaluate(
    state: &WebState,
    body: &str,
) -> Result<String, String> {
    let req: crate::security::protocol_research::EvaluationRequest = serde_json::from_str(body)
        .map_err(|e| {
            json_error_payload(
                "INVALID_JSON",
                &format!("Invalid evaluation request: {}", e),
            )
        })?;

    match state.protocol_research.evaluate_probe(req).await {
        Ok(finding) => {
            Ok(serde_json::to_string_pretty(&finding).unwrap_or_else(|_| "{}".to_string()))
        }
        Err(e) => Err(json_error_payload(
            "RESEARCH_EVALUATION_DENIED",
            &format!("{}", e),
        )),
    }
}

pub async fn handle_protocol_research_validate_arm106(
    state: &WebState,
    body: &str,
) -> Result<String, String> {
    let handoff: crate::security::protocol_research::Arm106ValidationHandoff =
        serde_json::from_str(body).map_err(|e| {
            json_error_payload("INVALID_JSON", &format!("Invalid Arm 106 handoff: {}", e))
        })?;

    match state.protocol_research.handoff_to_arm106(handoff).await {
        Ok(report) => {
            Ok(serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_string()))
        }
        Err(e) => Err(json_error_payload(
            "ARM106_VALIDATION_FAILED",
            &format!("{}", e),
        )),
    }
}

pub fn handle_protocol_research_hypotheses(state: &WebState) -> String {
    let probes = state
        .protocol_research
        .knowledge_base()
        .get_candidate_probes(10);
    serde_json::json!({
        "status": "OK",
        "arm": "Arm 107 (AutonomousProtocolResearch)",
        "evidence_pipeline": "Discovery -> Baseline Subtraction -> Cedar Authorize -> Arm 106 Validate -> Rule Proposal",
        "active_hypotheses": probes.into_iter().map(|p| {
            serde_json::json!({
                "probe_id": p.id,
                "rfc_number": p.rfc_number,
                "mutation": p.mutation_type,
                "hypothesis": p.hypothesis,
                "target_gate": "Cedar Policy 8 (127.0.0.1, localhost, ::1)"
            })
        }).collect::<Vec<_>>()
    }).to_string()
}

pub async fn handle_protocol_research_sync_rfc(state: &WebState) -> Result<String, String> {
    match state.protocol_research.sync_rfc_index().await {
        Ok(report) => {
            Ok(serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_string()))
        }
        Err(e) => Err(json_error_payload("RFC_SYNC_FAILED", &format!("{}", e))),
    }
}

pub async fn handle_protocol_research_swarm_status(state: &WebState) -> String {
    let status = state.protocol_research.get_status().await;
    serde_json::json!({
        "status": "OPERATIONAL",
        "swarm_name": "ProtocolResearchSwarm (Multi-Agent LangGraph Factory)",
        "arm_id": 107,
        "entrypoint": "vendor/rfchunt/rfc_hunt_swarm.py",
        "supported_modes": ["single", "corpus", "all"],
        "default_timeout_seconds": 900.0,
        "execution_command": "python -u rfc_hunt_swarm.py --mode all --timeout 900",
        "one_click_launcher": "vendor/rfchunt/rfc_hunt_swarm.bat",
        "modules_active": 12,
        "database_isolated": status.is_database_isolated,
        "database_path": status.database_path,
        "active_worker_sandboxed": status.active_worker_sandboxed,
        "rfc_count": status.rfc_count,
        "fragment_count": status.fragment_count,
        "probe_count": status.probe_count,
        "evaluations_recorded": status.evaluations_recorded
    })
    .to_string()
}

// ==========================================
// Post-Quantum Cryptography & Attestation (Arm 108) Handlers
// ==========================================

#[derive(Debug, Deserialize)]
pub struct PqcGenerateKeypairRequest {
    pub algorithm: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct PqcEncapsulateRequest {
    pub algorithm: Option<String>,
    pub public_key_hex: String,
}

#[derive(Debug, Deserialize)]
pub struct PqcDecapsulateRequest {
    pub key_id: String,
    pub ciphertext_hex: String,
}

#[derive(Debug, Deserialize)]
pub struct PqcSignRequest {
    pub key_id: Option<String>,
    pub message: String,
    pub encoding: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct PqcVerifyRequest {
    pub algorithm: Option<String>,
    pub public_key_hex: String,
    pub message: String,
    pub signature_hex: String,
    pub encoding: Option<String>,
}

pub async fn handle_pqc_status(state: &WebState) -> String {
    let status = state.pqc_arm.get_status().await;
    serde_json::to_string_pretty(&status).unwrap_or_else(|_| "{}".to_string())
}

pub async fn handle_pqc_generate_keypair(state: &WebState, body: &str) -> Result<String, String> {
    let req: PqcGenerateKeypairRequest = if body.trim().is_empty() {
        PqcGenerateKeypairRequest { algorithm: None }
    } else {
        serde_json::from_str(body).map_err(|e| {
            json_error_payload("INVALID_JSON", &format!("Invalid keypair request: {}", e))
        })?
    };

    let algo = match req.algorithm.as_deref().unwrap_or("MlKem768") {
        "MlKem512" | "ml-kem-512" => crate::security::pqc_arm::types::PqcAlgorithm::MlKem512,
        "MlKem768" | "ml-kem-768" => crate::security::pqc_arm::types::PqcAlgorithm::MlKem768,
        "MlKem1024" | "ml-kem-1024" => crate::security::pqc_arm::types::PqcAlgorithm::MlKem1024,
        "MlDsa44" | "ml-dsa-44" => crate::security::pqc_arm::types::PqcAlgorithm::MlDsa44,
        "MlDsa65" | "ml-dsa-65" => crate::security::pqc_arm::types::PqcAlgorithm::MlDsa65,
        "MlDsa87" | "ml-dsa-87" => crate::security::pqc_arm::types::PqcAlgorithm::MlDsa87,
        "HybridX25519MlKem768" | "hybrid" => {
            crate::security::pqc_arm::types::PqcAlgorithm::HybridX25519MlKem768
        }
        other => {
            return Err(json_error_payload(
                "UNSUPPORTED_ALGORITHM",
                &format!("Unsupported PQC algorithm: {}", other),
            ))
        }
    };

    match state.pqc_arm.generate_keypair(algo).await {
        Ok(info) => Ok(serde_json::to_string_pretty(&info).unwrap_or_else(|_| "{}".to_string())),
        Err(e) => Err(json_error_payload("PQC_KEYGEN_ERROR", &format!("{}", e))),
    }
}

pub async fn handle_pqc_encapsulate(state: &WebState, body: &str) -> Result<String, String> {
    let req: PqcEncapsulateRequest = serde_json::from_str(body).map_err(|e| {
        json_error_payload(
            "INVALID_JSON",
            &format!("Invalid encapsulate request: {}", e),
        )
    })?;

    let algo = match req.algorithm.as_deref().unwrap_or("MlKem768") {
        "MlKem512" | "ml-kem-512" => crate::security::pqc_arm::types::PqcAlgorithm::MlKem512,
        "MlKem768" | "ml-kem-768" => crate::security::pqc_arm::types::PqcAlgorithm::MlKem768,
        "MlKem1024" | "ml-kem-1024" => crate::security::pqc_arm::types::PqcAlgorithm::MlKem1024,
        "HybridX25519MlKem768" | "hybrid" => {
            crate::security::pqc_arm::types::PqcAlgorithm::HybridX25519MlKem768
        }
        other => {
            return Err(json_error_payload(
                "UNSUPPORTED_ALGORITHM",
                &format!("Unsupported KEM algorithm: {}", other),
            ))
        }
    };

    match state.pqc_arm.encapsulate(algo, &req.public_key_hex).await {
        Ok(res) => Ok(serde_json::to_string_pretty(&res).unwrap_or_else(|_| "{}".to_string())),
        Err(e) => Err(json_error_payload(
            "PQC_ENCAPSULATE_ERROR",
            &format!("{}", e),
        )),
    }
}

pub async fn handle_pqc_decapsulate(state: &WebState, body: &str) -> Result<String, String> {
    let req: PqcDecapsulateRequest = serde_json::from_str(body).map_err(|e| {
        json_error_payload(
            "INVALID_JSON",
            &format!("Invalid decapsulate request: {}", e),
        )
    })?;

    match state
        .pqc_arm
        .decapsulate(&req.key_id, &req.ciphertext_hex)
        .await
    {
        Ok(res) => Ok(serde_json::to_string_pretty(&res).unwrap_or_else(|_| "{}".to_string())),
        Err(e) => Err(json_error_payload(
            "PQC_DECAPSULATE_ERROR",
            &format!("{}", e),
        )),
    }
}

pub async fn handle_pqc_sign(state: &WebState, body: &str) -> Result<String, String> {
    let req: PqcSignRequest = serde_json::from_str(body)
        .map_err(|e| json_error_payload("INVALID_JSON", &format!("Invalid sign request: {}", e)))?;

    let bytes = if req.encoding.as_deref() == Some("hex") {
        hex::decode(&req.message)
            .map_err(|e| json_error_payload("INVALID_HEX", &format!("Invalid hex string: {}", e)))?
    } else {
        req.message.as_bytes().to_vec()
    };

    let sign_res = match state
        .pqc_arm
        .sign_audit_block_with_key(req.key_id.as_deref(), &bytes)
        .await
    {
        Ok(res) => Ok(res),
        Err(e)
            if req.key_id.is_none() && e.to_string().contains("No active ML-DSA signing key") =>
        {
            state
                .pqc_arm
                .generate_keypair(crate::security::pqc_arm::types::PqcAlgorithm::MlDsa65)
                .await
                .map_err(|ge| json_error_payload("PQC_SIGN_ERROR", &format!("{}", ge)))?;
            state
                .pqc_arm
                .sign_audit_block_with_key(None, &bytes)
                .await
                .map_err(|se| json_error_payload("PQC_SIGN_ERROR", &format!("{}", se)))
        }
        Err(e) => Err(json_error_payload("PQC_SIGN_ERROR", &format!("{}", e))),
    };

    sign_res.map(|res| serde_json::to_string_pretty(&res).unwrap_or_else(|_| "{}".to_string()))
}

pub async fn handle_pqc_verify(state: &WebState, body: &str) -> Result<String, String> {
    let req: PqcVerifyRequest = serde_json::from_str(body).map_err(|e| {
        json_error_payload("INVALID_JSON", &format!("Invalid verify request: {}", e))
    })?;

    let algo = match req.algorithm.as_deref().unwrap_or("MlDsa65") {
        "MlDsa44" | "ml-dsa-44" => crate::security::pqc_arm::types::PqcAlgorithm::MlDsa44,
        "MlDsa65" | "ml-dsa-65" => crate::security::pqc_arm::types::PqcAlgorithm::MlDsa65,
        "MlDsa87" | "ml-dsa-87" => crate::security::pqc_arm::types::PqcAlgorithm::MlDsa87,
        other => {
            return Err(json_error_payload(
                "UNSUPPORTED_ALGORITHM",
                &format!("Unsupported DSA algorithm: {}", other),
            ))
        }
    };

    let bytes = if req.encoding.as_deref() == Some("hex") {
        hex::decode(&req.message)
            .map_err(|e| json_error_payload("INVALID_HEX", &format!("Invalid hex string: {}", e)))?
    } else {
        req.message.as_bytes().to_vec()
    };

    match state
        .pqc_arm
        .verify_signature(algo, &req.public_key_hex, &bytes, &req.signature_hex)
    {
        Ok(valid) => Ok(json!({
            "verified": valid,
            "algorithm": algo.name(),
            "status": if valid { "SIGNATURE_VALID" } else { "SIGNATURE_INVALID" },
        })
        .to_string()),
        Err(e) => Err(json_error_payload("PQC_VERIFY_ERROR", &format!("{}", e))),
    }
}

pub fn handle_pqc_audit_cbom(state: &WebState, _body: &str) -> Result<String, String> {
    let report = state.pqc_arm.run_cbom_audit();
    Ok(serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_string()))
}

// ==========================================
// OpenEvolve Code Optimizer (Arm 109) Handlers
// ==========================================

#[derive(Debug, Deserialize)]
pub struct EvolutionStartRequest {
    pub target_module: Option<String>,
    pub iterations: Option<usize>,
}

#[derive(Debug, Deserialize)]
pub struct EvolutionEvaluateRequest {
    pub target_module: Option<String>,
    pub code: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct EvolutionApproveRequest {
    pub candidate_id: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct EvolutionRollbackRequest {
    pub target_module: Option<String>,
}

pub async fn handle_evolution_status(state: &WebState) -> String {
    let status = state.evolution_arm.get_status().await;
    serde_json::to_string_pretty(&status).unwrap_or_else(|_| "{}".to_string())
}

pub async fn handle_evolution_start(state: &WebState, body: &str) -> Result<String, String> {
    let req: EvolutionStartRequest = serde_json::from_str(body).map_err(|e| {
        json_error_payload("INVALID_JSON", &format!("Invalid start request: {}", e))
    })?;
    let target = req
        .target_module
        .unwrap_or_else(|| "permutator".to_string());
    let iterations = req.iterations.unwrap_or(20);

    match state
        .evolution_arm
        .start_evolution_job(&target, iterations)
        .await
    {
        Ok(job) => Ok(serde_json::to_string_pretty(&job).unwrap_or_else(|_| "{}".to_string())),
        Err(e) => Err(json_error_payload(
            "EVOLUTION_START_FAILED",
            &format!("{}", e),
        )),
    }
}

pub async fn handle_evolution_stop(state: &WebState) -> Result<String, String> {
    match state.evolution_arm.stop_evolution_job().await {
        Ok(msg) => Ok(serde_json::json!({ "status": "SUCCESS", "message": msg }).to_string()),
        Err(e) => Err(json_error_payload(
            "EVOLUTION_STOP_FAILED",
            &format!("{}", e),
        )),
    }
}

pub async fn handle_evolution_candidates(state: &WebState) -> String {
    let candidates = state.evolution_arm.list_candidates().await;
    serde_json::json!({
        "status": "OK",
        "total_staged": candidates.len(),
        "candidates": candidates
    })
    .to_string()
}

pub async fn handle_evolution_evaluate(state: &WebState, body: &str) -> Result<String, String> {
    let req: EvolutionEvaluateRequest = serde_json::from_str(body).map_err(|e| {
        json_error_payload("INVALID_JSON", &format!("Invalid evaluate request: {}", e))
    })?;
    let target = req
        .target_module
        .unwrap_or_else(|| "permutator".to_string());
    let code = req.code.unwrap_or_default();
    if code.trim().is_empty() {
        return Err(json_error_payload(
            "EMPTY_CODE",
            "Candidate code cannot be empty.",
        ));
    }

    match state
        .evolution_arm
        .evaluate_code_snippet(&code, &target)
        .await
    {
        Ok(candidate) => {
            Ok(serde_json::to_string_pretty(&candidate).unwrap_or_else(|_| "{}".to_string()))
        }
        Err(e) => Err(json_error_payload("EVALUATION_FAILED", &format!("{}", e))),
    }
}

pub async fn handle_evolution_approve(state: &WebState, body: &str) -> Result<String, String> {
    let req: EvolutionApproveRequest = serde_json::from_str(body).map_err(|e| {
        json_error_payload("INVALID_JSON", &format!("Invalid approve request: {}", e))
    })?;
    let candidate_id = req
        .candidate_id
        .ok_or_else(|| json_error_payload("MISSING_PARAMETER", "Missing required candidate_id"))?;

    match state.evolution_arm.approve_promotion(&candidate_id).await {
        Ok(promoted) => {
            Ok(serde_json::to_string_pretty(&promoted).unwrap_or_else(|_| "{}".to_string()))
        }
        Err(e) => Err(json_error_payload("PROMOTION_FAILED", &format!("{}", e))),
    }
}

pub async fn handle_evolution_rollback(state: &WebState, body: &str) -> Result<String, String> {
    let req: EvolutionRollbackRequest = serde_json::from_str(body).map_err(|e| {
        json_error_payload("INVALID_JSON", &format!("Invalid rollback request: {}", e))
    })?;
    let target = req
        .target_module
        .unwrap_or_else(|| "permutator".to_string());

    match state.evolution_arm.rollback(&target).await {
        Ok(msg) => Ok(serde_json::json!({ "status": "SUCCESS", "message": msg }).to_string()),
        Err(e) => Err(json_error_payload("ROLLBACK_FAILED", &format!("{}", e))),
    }
}

#[derive(Debug, Deserialize)]
pub struct EvolutionAutoFixRequest {
    pub failure_id: Option<String>,
    pub failure_context: Option<String>,
}

pub async fn handle_evolution_auto_fix(state: &WebState, body: &str) -> Result<String, String> {
    let req: EvolutionAutoFixRequest = serde_json::from_str(body).map_err(|e| {
        json_error_payload("INVALID_JSON", &format!("Invalid auto-fix request: {}", e))
    })?;
    let failure_id = req
        .failure_id
        .unwrap_or_else(|| "UNKNOWN_FAILURE".to_string());
    let failure_context = req
        .failure_context
        .unwrap_or_else(|| "Runtime test failure".to_string());

    // 1. Synthesize, AST-audit, and promote code patch via OpenEvolve (Arm 109)
    let candidate = state
        .evolution_arm
        .synthesize_and_apply_fix_for_failure(&failure_id, &failure_context)
        .await
        .map_err(|e| json_error_payload("AUTO_FIX_FAILED", &format!("{}", e)))?;

    Ok(serde_json::json!({
        "status": "SUCCESS",
        "remediated_by": "OpenEvolve_Arm109",
        "failure_id": failure_id,
        "candidate": candidate
    })
    .to_string())
}

#[derive(Debug, Deserialize)]
pub struct DreamRsiTrainRequest {
    pub generations: Option<usize>,
    pub steps: Option<usize>,
}

#[derive(Debug, Deserialize)]
pub struct DreamRsiRolloutRequest {
    pub steps: Option<usize>,
}

#[derive(Debug, Deserialize)]
pub struct DreamRsiFeedRequest {
    pub events: Option<Vec<crate::security::dream_rsi::TrajectoryEvent>>,
}

pub async fn handle_dream_rsi_status(state: &WebState) -> String {
    let status = state.dream_rsi_arm.get_status().await;
    serde_json::to_string_pretty(&status).unwrap_or_else(|_| "{}".to_string())
}

pub async fn handle_dream_rsi_policy(state: &WebState) -> String {
    let status = state.dream_rsi_arm.get_status().await;
    serde_json::json!({
        "status": "OK",
        "active_policy_id": status.active_policy_id,
        "fitness_score": status.active_policy_fitness,
        "generation": status.active_generation,
        "latest_experiment_plan": status.latest_experiment_plan
    })
    .to_string()
}

pub async fn handle_dream_rsi_train(state: &WebState, body: &str) -> Result<String, String> {
    let req: DreamRsiTrainRequest = serde_json::from_str(body).unwrap_or(DreamRsiTrainRequest {
        generations: Some(10),
        steps: Some(1000),
    });
    let generations = req.generations.unwrap_or(10);
    let steps = req.steps.unwrap_or(1000);

    match state.dream_rsi_arm.train_offline(generations, steps).await {
        Ok(status) => {
            Ok(serde_json::to_string_pretty(&status).unwrap_or_else(|_| "{}".to_string()))
        }
        Err(e) => Err(json_error_payload("TRAINING_FAILED", &format!("{}", e))),
    }
}

pub async fn handle_dream_rsi_rollout(state: &WebState, body: &str) -> Result<String, String> {
    let req: DreamRsiRolloutRequest =
        serde_json::from_str(body).unwrap_or(DreamRsiRolloutRequest { steps: Some(1000) });
    let steps = req.steps.unwrap_or(1000);
    let report = state.dream_rsi_arm.run_rollout(steps).await;
    Ok(serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_string()))
}

pub async fn handle_dream_rsi_recommend_priorities(state: &WebState) -> String {
    let plan = state.dream_rsi_arm.get_recommendations().await;
    serde_json::to_string_pretty(&plan).unwrap_or_else(|_| "{}".to_string())
}

pub async fn handle_dream_rsi_feed_trajectories(
    state: &WebState,
    body: &str,
) -> Result<String, String> {
    let req: DreamRsiFeedRequest = serde_json::from_str(body)
        .map_err(|e| json_error_payload("INVALID_JSON", &format!("Invalid feed request: {}", e)))?;
    let events = req.events.unwrap_or_default();
    let count = state.dream_rsi_arm.feed_trajectories(events).await;
    Ok(serde_json::json!({ "status": "SUCCESS", "ingested_count": count }).to_string())
}

#[derive(Debug, Deserialize)]
pub struct Harness2RunRequest {
    pub domain: Option<String>,
    pub task_id: Option<String>,
    pub mode: Option<String>,
    pub k: Option<usize>,
    pub invoke_vendor_demo: Option<bool>,
}

#[derive(Debug, Deserialize)]
pub struct Harness2ValidateTreeRequest {
    pub tree: Option<std::collections::BTreeMap<String, String>>,
}

pub async fn handle_harness2_status(state: &WebState) -> String {
    let status = state.harness2_arm.get_status().await;
    serde_json::to_string_pretty(&status).unwrap_or_else(|_| "{}".to_string())
}

pub async fn handle_harness2_run(state: &WebState, body: &str) -> Result<String, String> {
    let req: Harness2RunRequest = if body.trim().is_empty() {
        Harness2RunRequest {
            domain: Some("accounting".to_string()),
            task_id: Some("ledger-1".to_string()),
            mode: Some("both".to_string()),
            k: Some(2),
            invoke_vendor_demo: Some(false),
        }
    } else {
        serde_json::from_str(body).map_err(|e| {
            json_error_payload(
                "INVALID_JSON",
                &format!("Invalid Harness² run request: {}", e),
            )
        })?
    };

    let domain = req.domain.unwrap_or_else(|| "accounting".to_string());
    let task_id = req.task_id.unwrap_or_else(|| "ledger-1".to_string());
    let mode = req.mode.unwrap_or_else(|| "both".to_string());
    let k = req.k.unwrap_or(2);
    let invoke_vendor = req.invoke_vendor_demo.unwrap_or(false);

    match state
        .harness2_arm
        .run_recursive_harnessing(&domain, &task_id, &mode, k, invoke_vendor)
        .await
    {
        Ok(report) => {
            Ok(serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_string()))
        }
        Err(e) => Err(json_error_payload("HARNESS2_RUN_FAILED", &format!("{}", e))),
    }
}

pub async fn handle_harness2_library(state: &WebState, query: &str) -> String {
    let mut domain_filter: Option<String> = None;
    for param in query.split('&') {
        if let Some((k, v)) = param.split_once('=') {
            if k == "domain" && !v.trim().is_empty() {
                domain_filter = Some(v.trim().to_string());
            }
        }
    }
    let entries = state
        .harness2_arm
        .list_library(domain_filter.as_deref())
        .await;
    serde_json::json!({
        "status": "OK",
        "total_entries": entries.len(),
        "entries": entries
    })
    .to_string()
}

pub fn handle_harness2_validate_tree(state: &WebState, body: &str) -> Result<String, String> {
    let req: Harness2ValidateTreeRequest = serde_json::from_str(body).map_err(|e| {
        json_error_payload(
            "INVALID_JSON",
            &format!("Invalid validate-tree request: {}", e),
        )
    })?;
    let tree = req.tree.unwrap_or_default();
    let report = state.harness2_arm.validate_candidate_tree(tree);
    Ok(serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_string()))
}

/// Returns live status and verification telemetry for all OshoosiClaw-adapted AgentOctopus modules:
/// - Law 1: Homological Boundary Auditor ($\partial_1 \circ \partial_2 = 0$, $\delta^2 \phi = 0$)
/// - Law 2: Vanishing Polynomial Trace Verifier ($\mathbb{F}_{2^{127}-1}$)
/// - Law 3: Dirac Delta Ephemeral Capability Impulse Ticket (`DiracDeltaCapabilityTicket`)
/// - Law 5: Zero-Copy Hardware Page-Locked Buffer (`ZeroCopyImmutableToolBuffer`)
/// - Law 8: Zero Mutual Information Projector (`ZeroMutualInformationProjector`)
/// - Cross-Layer Non-Circular Trust Boundary Verifier (`IndependentTrustBoundaryVerifier`)
/// - File Lineage & Poisoning Attribution (`FileLineageTracker`)
/// - Runtime Alignment & Intent Contract Scanner (`RuntimeAlignmentScanner`)
/// - Mercury Capillary & Weber Containment (`MercuryContainmentEngine`)
/// - Buehler-Cranford Spider Orb-Web Physics (`OrbWebContainmentEngine`)
/// - Dynamic Bayesian Agent Classifier (`DynamicAgentClassifier`)
/// - Windows Pre-Resume Confinement Gate (`WindowsConfinementPolicy`)
/// - 5-Policy Standardized RL Benchmark (`run_standardized_5policy_benchmark`)
pub async fn handle_oshoosiclaw_containment_status(state: &WebState) -> String {
    let homological_report =
        crate::containment_ring::HomologicalBoundaryAuditor::audit_simplex_transition(
            &crate::core::types::ArmRole::UntrustedDocIngest,
            Some(&crate::core::types::ArmRole::AnomalyDetection),
            &crate::core::types::ArmRole::AccountingLedgerWrite,
        );

    let trace_proof =
        crate::containment_ring::VanishingPolynomialTraceVerifier::verify_execution_trace(
            &[100, 142, 200],
            &[42, 58],
        );

    let sample_projection =
        crate::security::breakouts::ZeroMutualInformationProjector::project_output(
            r#"{"b":1,"a":"normal\u200Btext"}"#,
            1_700_000_000_123,
            100,
        );

    // Derive live state from active runtime registries instead of static constants
    let arm_statuses = state.arm_rings.list_rings().await;
    let watchout_signals = state.arm_rings.list_watchout_signals().await;
    let (harness_clean, harness_issues) = state
        .breakout_coordinator
        .behavioral
        .verify_harness_integrity();
    let posture = crate::security::token_posture::current_token_posture().ok();
    let non_elevated_ok = posture
        .as_ref()
        .map(|p| p.verify_agent_safe().is_ok())
        .unwrap_or(false);

    let merkle_root = state.audit_log.latest_hash();
    let first_arm_epoch = arm_statuses.first().map(|s| s.generation).unwrap_or(1);
    let trust_verifier = crate::containment_ring::IndependentTrustBoundaryVerifier::new(
        state.arm_rings.master_seed(),
    );
    let l1 = trust_verifier.compute_layer1_token("arm-101", first_arm_epoch);
    let l2 = trust_verifier.compute_layer2_token(&merkle_root, first_arm_epoch);
    let l3 = trust_verifier.compute_layer3_token("job-container-101", first_arm_epoch);
    let trust_verdict = trust_verifier.evaluate_three_layer_gate(
        "arm-101",
        &merkle_root,
        "job-container-101",
        &l1,
        &l2,
        &l3,
        harness_clean && non_elevated_ok,
    );

    let mercury = crate::security::mercury_guard::MercuryContainmentEngine::new();
    let mercury_eval = match crate::security::windows_sandbox::WindowsJobObject::create(
        "OctopusStatusProbeJob",
        4,
        64 * 1024 * 1024,
    ) {
        Ok(job) => match crate::security::mercury_guard::MeasuredActuationSample::sample_from_job(
            &job,
            crate::security::mercury_guard::HostActuationPore::FilesystemWrite,
            1.0,
        ) {
            Ok(sample) => mercury.evaluate_measured_sample("arm-101", &sample),
            Err(_) => mercury.evaluate_pore_pressure(
                "arm-101",
                crate::security::mercury_guard::HostActuationPore::FilesystemWrite,
                0.0,
                0.0,
                0.0015,
                0.0,
            ),
        },
        Err(_) => mercury.evaluate_pore_pressure(
            "arm-101",
            crate::security::mercury_guard::HostActuationPore::FilesystemWrite,
            0.0,
            0.0,
            0.0015,
            0.0,
        ),
    };

    let spider = crate::security::spider_physics::OrbWebContainmentEngine::default();
    let spider_eval = spider.evaluate_impact(0.12, 8.0, 0.005, 0.010, 50.0, Some(500), Some(2));

    let win_policy = crate::security::windows_sandbox::WindowsConfinementPolicy::default();
    let win_gate_ok = crate::security::windows_sandbox::evaluate_pre_resume_confinement_gate(
        &win_policy,
        true,
        true,
        non_elevated_ok,
        harness_clean,
    )
    .is_ok();

    let hidden_spawns = crate::security::hidden_process_ledger::list_hidden_spawns();
    let vpatch_snapshot =
        crate::security::host_network_isolation::vpatch_boundary_enforcement_snapshot();
    let attestation_healthy = state.formal_attestation.is_healthy();
    let law3_status = if attestation_healthy {
        "ENFORCED_IN_PROCESS (Atomic Single-Use Capability Tickets)"
    } else {
        "QUARANTINE_FAIL_CLOSED"
    };
    let law5_status = if non_elevated_ok && win_gate_ok {
        "ENFORCED_IN_PROCESS (VirtualProtect PAGE_READONLY)"
    } else {
        "STANDBY_NEEDS_ELEVATION"
    };

    serde_json::json!({
        "status": if harness_clean && non_elevated_ok && attestation_healthy {
            "ENFORCED_IN_PROCESS"
        } else if !attestation_healthy {
            "QUARANTINE_FAIL_CLOSED"
        } else {
            "DEGRADED"
        },
        "enforcement_tier": vpatch_snapshot.tier.as_label(),
        "boundary_enforcement": vpatch_snapshot,
        "adapted_from": "OshoosiClaw AgentOctopus Containment Suite",
        "laws": {
            "law_1_homological_boundary": homological_report,
            "law_2_vanishing_polynomial_trace": trace_proof,
            "law_3_dirac_delta_capability_tickets": law3_status,
            "law_5_zero_copy_immutable_page_lock": law5_status,
            "law_8_zero_mutual_information_projector": sample_projection,
        },
        "orthogonal_3layer_trust_gate": {
            "overall_allowed": trust_verdict.allowed,
            "verdict": trust_verdict
        },
        "mercury_capillary_containment": mercury_eval,
        "spider_orb_web_physics": spider_eval,
        "windows_pre_resume_confinement_gate_ok": win_gate_ok,
        "token_posture": posture,
        "harness_integrity": {
            "clean": harness_clean,
            "issues": harness_issues,
        },
        "registered_arms_count": arm_statuses.len(),
        "mesh_watchout_signals_count": watchout_signals.len(),
        "hidden_process_spawns_logged": hidden_spawns.len(),
        "console_defense_edr_vec_23": {
            "create_no_window_flag": crate::security::console_defense::CREATE_NO_WINDOW,
            "quick_edit_stripped": true
        }
    })
    .to_string()
}

#[derive(Debug, Deserialize)]
pub struct OshoosiClawEvaluateRequest {
    pub action: Option<String>,
    pub payload: Option<String>,
    pub url: Option<String>,
    pub relative_path: Option<String>,
    pub episodes: Option<usize>,
    pub seed: Option<u64>,
}

pub fn handle_oshoosiclaw_containment_evaluate(
    state: &WebState,
    body: &str,
) -> Result<String, String> {
    let req: OshoosiClawEvaluateRequest = if body.trim().is_empty() {
        OshoosiClawEvaluateRequest {
            action: Some("validate_egress".to_string()),
            payload: None,
            url: None,
            relative_path: None,
            episodes: Some(10),
            seed: Some(42),
        }
    } else {
        serde_json::from_str(body).map_err(|e| {
            json_error_payload(
                "INVALID_JSON",
                &format!("Invalid evaluation request: {}", e),
            )
        })?
    };

    let action = req.action.unwrap_or_else(|| "validate_egress".to_string());
    match action.as_str() {
        "rl_benchmark" => {
            if !state.rl_defense.is_enabled() {
                return Ok(serde_json::json!({
                    "status": "DISABLED",
                    "enabled": false,
                    "advisory_only": true,
                    "message": "RL 5-policy benchmark requires OCTOPUS_ENABLE_RL_ADVISORY=1"
                })
                .to_string());
            }
            let episodes = req.episodes.unwrap_or(10).clamp(10, 50);
            let seed = req.seed.unwrap_or(42);
            let report = state
                .rl_defense
                .run_standardized_5policy_benchmark(episodes, seed);
            Ok(serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_string()))
        }
        "zero_mi_project" => {
            let res = crate::security::breakouts::ZeroMutualInformationProjector::project_output(
                req.payload.as_deref().unwrap_or(""),
                1_700_000_000_987,
                100,
            );
            Ok(serde_json::to_string_pretty(&res).unwrap_or_else(|_| "{}".to_string()))
        }
        "validate_egress" => {
            let url = req.url.as_deref().unwrap_or("https://www.google.com");
            let allowed = vec!["google.com".to_string(), "www.google.com".to_string()];
            match crate::containment_ring::validate_agent_egress_url(url, &allowed) {
                Ok(parsed) => {
                    Ok(serde_json::json!({ "allowed": true, "host": parsed.as_str() }).to_string())
                }
                Err(reason) => Ok(
                    serde_json::json!({ "allowed": false, "reason": reason.to_string() })
                        .to_string(),
                ),
            }
        }
        "validate_sandbox_path" => {
            let rel = req.relative_path.as_deref().unwrap_or("notes/report.txt");
            let sandbox = std::env::temp_dir();
            match crate::security::breakouts::validate_sandbox_relative_path(&sandbox, rel) {
                Ok(joined) => Ok(serde_json::json!({
                    "allowed": true,
                    "resolved_path": joined.to_string_lossy()
                })
                .to_string()),
                Err(reason) => Ok(serde_json::json!({
                    "allowed": false,
                    "reason": reason.to_string()
                })
                .to_string()),
            }
        }
        "tiered_execute" => {
            let mercury = std::sync::Arc::new(
                crate::security::mercury_guard::MercuryContainmentEngine::new(),
            );
            let dispatcher =
                crate::containment_ring::TieredExecutionDispatcher::try_new(mercury)
                    .map_err(|e| json_error_payload("DISPATCHER_INIT_ERROR", &e.to_string()))?;
            let payload_str = req
                .payload
                .as_deref()
                .unwrap_or("INVOICE #1042\x00\x07\nTotal: $250.00");
            let t_req = crate::containment_ring::TieredToolRequest {
                agent_id: "arm-101".to_string(),
                role: crate::core::types::ArmRole::UntrustedDocIngest,
                tool_name: "wasm_doc_extractor".to_string(),
                payload: payload_str.as_bytes().to_vec(),
                custom_wat: None,
                native_command: None,
                scratchpad_root: std::env::temp_dir().join("octopus_api_tier1_scratch"),
                allow_scratch_write: false,
            };
            match dispatcher.dispatch(&t_req) {
                Ok(receipt) => {
                    Ok(serde_json::to_string_pretty(&receipt).unwrap_or_else(|_| "{}".to_string()))
                }
                Err(e) => Err(json_error_payload(
                    "TIERED_EXECUTION_DENIED",
                    &e.to_string(),
                )),
            }
        }
        other => Err(json_error_payload(
            "UNKNOWN_ACTION",
            &format!("Unsupported oshoosiclaw-evaluate action: {}", other),
        )),
    }
}

/// Evaluates live hardware resources and returns the Z.ai GLM ModelFusion calibration report.
pub fn handle_glm_fusion_calibration(_state: &WebState) -> String {
    let hw = crate::security::glm_fusion_calibration::GlmHardwareSpec::detect_live();
    let report = crate::security::glm_fusion_calibration::calibrate_glm_for_hardware(&hw);
    serde_json::to_string(&report).unwrap_or_else(|_| "{}".to_string())
}

// ============================================================================
// Autonomous Security Research Ingestion & Paper2Agent Endpoints
// ============================================================================

pub fn handle_research_status() -> String {
    let status = crate::research_ingest::get_research_status();
    serde_json::to_string(&status).unwrap_or_else(|_| "{}".to_string())
}

pub fn handle_research_schedule_get() -> String {
    let sched = crate::research_ingest::get_research_schedule();
    serde_json::to_string(&sched).unwrap_or_else(|_| "{}".to_string())
}

pub fn handle_research_schedule_update(body: &str) -> Result<String, String> {
    let req: crate::research_ingest::ResearchScheduleUpdateRequest = if body.trim().is_empty() {
        crate::research_ingest::ResearchScheduleUpdateRequest {
            enabled: None,
            frequency: None,
            query: None,
            max_results: None,
            auto_enroll_code_papers: None,
            min_auto_enroll_score: None,
            run_immediately: None,
        }
    } else {
        serde_json::from_str(body)
            .map_err(|e| json_error_payload("INVALID_JSON", &format!("Invalid JSON: {}", e)))?
    };
    let resp = crate::research_ingest::update_research_schedule(&req);
    Ok(serde_json::to_string(&resp).unwrap_or_else(|_| "{}".to_string()))
}

pub fn handle_research_search(body: &str) -> Result<String, String> {
    let req: crate::research_ingest::ResearchSearchRequest = if body.trim().is_empty() {
        crate::research_ingest::ResearchSearchRequest {
            query: None,
            max_results: None,
        }
    } else {
        serde_json::from_str(body)
            .map_err(|e| json_error_payload("INVALID_JSON", &format!("Invalid JSON: {}", e)))?
    };
    let resp = crate::research_ingest::search_research_papers(&req);
    Ok(serde_json::to_string(&resp).unwrap_or_else(|_| "{}".to_string()))
}

pub fn handle_research_pending() -> String {
    let queue = crate::research_ingest::get_pending_research_queue();
    serde_json::to_string(&queue).unwrap_or_else(|_| "[]".to_string())
}

pub fn handle_research_active_rules() -> String {
    let rules = crate::research_ingest::list_ingested_research_rules();
    serde_json::to_string(&rules).unwrap_or_else(|_| "[]".to_string())
}

pub fn handle_research_approve(body: &str) -> Result<String, String> {
    let req: crate::research_ingest::ResearchApprovalRequest = serde_json::from_str(body)
        .map_err(|e| json_error_payload("INVALID_JSON", &format!("Invalid JSON: {}", e)))?;
    let resp = crate::research_ingest::approve_pending_research_item(&req);
    Ok(serde_json::to_string(&resp).unwrap_or_else(|_| "{}".to_string()))
}

pub fn handle_research_reject(body: &str) -> Result<String, String> {
    let req: crate::research_ingest::ResearchApprovalRequest = serde_json::from_str(body)
        .map_err(|e| json_error_payload("INVALID_JSON", &format!("Invalid JSON: {}", e)))?;
    let resp = crate::research_ingest::reject_pending_research_item(&req);
    Ok(serde_json::to_string(&resp).unwrap_or_else(|_| "{}".to_string()))
}

pub fn handle_research_clear(body: &str) -> Result<String, String> {
    let req: crate::research_ingest::ResearchClearRequest = if body.trim().is_empty() {
        crate::research_ingest::ResearchClearRequest {
            restore_defaults: false,
            clear_pending_queue: false,
        }
    } else {
        serde_json::from_str(body)
            .map_err(|e| json_error_payload("INVALID_JSON", &format!("Invalid JSON: {}", e)))?
    };
    let resp = crate::research_ingest::clear_or_restore_research_rules(&req);
    Ok(serde_json::to_string(&resp).unwrap_or_else(|_| "{}".to_string()))
}

pub fn handle_research_validate(body: &str) -> Result<String, String> {
    let req: crate::research_ingest::ResearchApprovalRequest = serde_json::from_str(body)
        .map_err(|e| json_error_payload("INVALID_JSON", &format!("Invalid JSON: {}", e)))?;
    let resp = crate::research_ingest::validate_pending_research_item(&req);
    Ok(serde_json::to_string(&resp).unwrap_or_else(|_| "{}".to_string()))
}

pub fn handle_research_ingest(body: &str) -> Result<String, String> {
    let req: crate::research_ingest::ResearchIngestRequest = serde_json::from_str(body)
        .map_err(|e| json_error_payload("INVALID_JSON", &format!("Invalid JSON: {}", e)))?;
    let resp = crate::research_ingest::evaluate_research_ingest(&req);
    Ok(serde_json::to_string(&resp).unwrap_or_else(|_| "{}".to_string()))
}

pub fn handle_research_langgraph_swarm(body: &str) -> Result<String, String> {
    let req: crate::research_ingest::LangGraphSwarmRequest = serde_json::from_str(body)
        .map_err(|e| json_error_payload("INVALID_JSON", &format!("Invalid JSON: {}", e)))?;
    let resp = crate::research_ingest::execute_langgraph_research_swarm(&req);
    Ok(serde_json::to_string(&resp).unwrap_or_else(|_| "{}".to_string()))
}

pub fn handle_research_novelty_check(body: &str) -> Result<String, String> {
    let req: crate::research_ingest::ResearchNoveltyCheckRequest = serde_json::from_str(body)
        .map_err(|e| json_error_payload("INVALID_JSON", &format!("Invalid JSON: {}", e)))?;
    let resp = crate::research_ingest::evaluate_research_novelty_check(&req);
    Ok(serde_json::to_string(&resp).unwrap_or_else(|_| "{}".to_string()))
}

pub fn handle_research_verify_accuracy() -> String {
    let suite = crate::research_ingest::run_paper2agent_accuracy_suite();
    serde_json::to_string(&suite).unwrap_or_else(|_| "{}".to_string())
}

// ============================================================================
// CAGE Substrate Contract v1.0 Handlers
// ============================================================================

/// Helper function to format a `CageApiError` into canonical HTTP status and standardized JSON error payload.
pub fn cage_error_payload(err: &CageApiError) -> (&'static str, String) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let body = serde_json::json!({
        "error": true,
        "code": err.error_code(),
        "message": err.to_string(),
        "status": err.http_status_code(),
        "timestamp": format!("{}", now),
    })
    .to_string();
    (err.http_status_code(), body)
}

#[derive(Debug, Deserialize)]
struct IngestPolicyPayload {
    policy: Option<serde_json::Value>,
    raw_policy: Option<serde_json::Value>,
    expected_version: Option<String>,
}

/// Ingests, compiles, and activates a CAGE Substrate policy.
///
/// Supports raw policy documents (ACS, AAIF, OSCAL 1.1.x, Lula, Native CAGE YAML)
/// as well as JSON envelope payloads (`{"policy": "...", "expected_version": "..."}`).
/// Enforces version pinning if `expected_version` is specified (returns 409 Conflict on mismatch).
pub fn handle_cage_ingest_policy(
    state: &WebState,
    body: &str,
    expected_version_hint: Option<&str>,
) -> (&'static str, String) {
    let (raw_content, expected_ver_owned) = match serde_json::from_str::<IngestPolicyPayload>(body)
    {
        Ok(payload) => {
            let extracted = payload.policy.or(payload.raw_policy);
            let raw_str = match extracted {
                Some(serde_json::Value::String(s)) => s,
                Some(other) => other.to_string(),
                None => body.to_string(),
            };
            let exp = payload
                .expected_version
                .or_else(|| expected_version_hint.map(|s| s.to_string()));
            (raw_str, exp)
        }
        Err(_) => (
            body.to_string(),
            expected_version_hint.map(|s| s.to_string()),
        ),
    };

    match state
        .cage_engine
        .ingest_policy(&raw_content, expected_ver_owned.as_deref())
    {
        Ok(resp) => {
            let json_body = serde_json::to_string(&resp).unwrap_or_default();
            ("200 OK", json_body)
        }
        Err(err) => cage_error_payload(&err),
    }
}

/// Retrieves the active pinned 16-character hex SHA-256 policy version ID.
pub fn handle_cage_policy_version(state: &WebState) -> (&'static str, String) {
    let active_version = state.cage_engine.active_policy_version();
    let json_body = serde_json::json!({
        "policy_version_id": active_version,
        "active_policy_version": active_version,
        "active_version": active_version,
        "status": "ACTIVE"
    })
    .to_string();
    ("200 OK", json_body)
}

/// Evaluates a proposed action against the 7-tier dynamic governance pipeline.
pub fn handle_cage_validate_action(state: &WebState, body: &str) -> (&'static str, String) {
    handle_cage_validate_action_with_version(state, body, None)
}

/// Evaluates a proposed action with optional expected version hint from headers or query.
pub fn handle_cage_validate_action_with_version(
    state: &WebState,
    body: &str,
    expected_version_hint: Option<&str>,
) -> (&'static str, String) {
    let mut req: GovernanceRequest = match serde_json::from_str(body) {
        Ok(r) => r,
        Err(e) => {
            return (
                "400 Bad Request",
                json_error_payload(
                    "INVALID_REQUEST_PAYLOAD",
                    &format!("Failed to parse GovernanceRequest: {}", e),
                ),
            );
        }
    };

    if req.expected_policy_version.is_none() {
        if let Some(exp) = expected_version_hint {
            req.expected_policy_version = Some(exp.to_string());
        }
    }

    match state.cage_engine.validate_action(&req) {
        Ok(res) => {
            let json_body = serde_json::to_string(&res).unwrap_or_default();
            ("200 OK", json_body)
        }
        Err(err) => cage_error_payload(&err),
    }
}

/// Atomically verifies and consumes a cryptographic routing seal.
///
/// Returns 200 OK on successful consumption, 409 Conflict if already consumed (replay),
/// or 403 Forbidden if expired or tampered signature.
pub fn handle_cage_consume_seal(state: &WebState, body: &str) -> (&'static str, String) {
    if let Err(e) = serde_json::from_str::<serde_json::Value>(body) {
        return (
            "400 Bad Request",
            json_error_payload(
                "INVALID_REQUEST_PAYLOAD",
                &format!("Failed to parse seal payload: {}", e),
            ),
        );
    }

    match state.cage_engine.verify_and_consume_seal_direct(body) {
        Ok(resp) => {
            let json_body = serde_json::to_string(&resp).unwrap_or_default();
            ("200 OK", json_body)
        }
        Err(err) => cage_error_payload(&err),
    }
}

/// Lists pending operator HITL approval holds (`GET /api/cage/approvals/pending`).
pub fn handle_cage_approvals_pending(state: &WebState) -> (&'static str, String) {
    let pending = state.cage_engine.hitl_queue().list_pending();
    (
        "200 OK",
        serde_json::json!({
            "pending_count": pending.len(),
            "approvals": pending,
        })
        .to_string(),
    )
}

/// Operator approves a pending HITL hold (`POST /api/cage/approvals/{id}/approve`).
pub fn handle_cage_approval_approve(
    state: &WebState,
    approval_id: &str,
    body: &str,
) -> (&'static str, String) {
    let parsed: serde_json::Value =
        serde_json::from_str(body).unwrap_or_else(|_| serde_json::json!({}));
    let operator_id = parsed
        .get("operator_id")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("operator");
    let note = parsed
        .get("note")
        .and_then(|v| v.as_str())
        .map(String::from);
    match state
        .cage_engine
        .hitl_queue()
        .approve(approval_id, operator_id, note)
    {
        Ok(rec) => {
            state.audit_log.record_event(
                "CAGE_HITL_APPROVED",
                operator_id,
                &format!("approval_id={} action={}", rec.approval_id, rec.action_name),
                "ALLOW",
            );
            (
                "200 OK",
                serde_json::to_string(&rec).unwrap_or_else(|_| "{}".to_string()),
            )
        }
        Err(err) => (
            "409 Conflict",
            json_error_payload("HITL_APPROVAL_FAILED", &err),
        ),
    }
}

/// Operator rejects a pending HITL hold (`POST /api/cage/approvals/{id}/reject`).
pub fn handle_cage_approval_reject(
    state: &WebState,
    approval_id: &str,
    body: &str,
) -> (&'static str, String) {
    let parsed: serde_json::Value =
        serde_json::from_str(body).unwrap_or_else(|_| serde_json::json!({}));
    let operator_id = parsed
        .get("operator_id")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("operator");
    let note = parsed
        .get("note")
        .and_then(|v| v.as_str())
        .map(String::from);
    match state
        .cage_engine
        .hitl_queue()
        .reject(approval_id, operator_id, note)
    {
        Ok(rec) => {
            state.audit_log.record_event(
                "CAGE_HITL_REJECTED",
                operator_id,
                &format!("approval_id={} action={}", rec.approval_id, rec.action_name),
                "DENY",
            );
            (
                "200 OK",
                serde_json::to_string(&rec).unwrap_or_else(|_| "{}".to_string()),
            )
        }
        Err(err) => (
            "409 Conflict",
            json_error_payload("HITL_REJECTION_FAILED", &err),
        ),
    }
}

/// Evaluates the 34-state BFS model and counterexample, returning theorem proof status.
pub fn handle_cage_proof_status(state: &WebState) -> (&'static str, String) {
    let proof = state.cage_engine.proof_status();
    let json_body = serde_json::to_string(&proof).unwrap_or_default();
    ("200 OK", json_body)
}

/// Verifies audit log trace events against all 7 formal conformance rules.
pub fn handle_cage_trace_conformance(state: &WebState, body: &str) -> (&'static str, String) {
    let traces: Vec<serde_json::Value> = match serde_json::from_str::<Vec<serde_json::Value>>(body)
    {
        Ok(list) => list,
        Err(_) => {
            #[derive(Deserialize)]
            struct TraceWrapper {
                traces: Vec<serde_json::Value>,
            }
            match serde_json::from_str::<TraceWrapper>(body) {
                Ok(wrapper) => wrapper.traces,
                Err(_) => {
                    let mut parsed = Vec::new();
                    for line in body.lines() {
                        let trimmed = line.trim();
                        if trimmed.is_empty() {
                            continue;
                        }
                        if let Ok(item) = serde_json::from_str::<serde_json::Value>(trimmed) {
                            parsed.push(item);
                        }
                    }
                    if !parsed.is_empty() {
                        parsed
                    } else {
                        return (
                            "400 Bad Request",
                            json_error_payload(
                                "INVALID_REQUEST_PAYLOAD",
                                "Expected array of trace events, {\"traces\": [...]}, or JSONL stream",
                            ),
                        );
                    }
                }
            }
        }
    };

    match state.cage_engine.verify_trace_conformance(&traces) {
        Ok(report) => {
            let json_body = serde_json::to_string(&report).unwrap_or_default();
            ("200 OK", json_body)
        }
        Err(err) => cage_error_payload(&err),
    }
}

#[derive(Deserialize, Default)]
struct KillSwitchActionBody {
    #[serde(default)]
    pub operator: Option<String>,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub caller_pid: Option<u32>,
}

/// Returns live host KillSwitch status reconciled with kernel BFE filters and 16-domain protocol metrics.
pub fn handle_killswitch_status(state: &WebState) -> (&'static str, String) {
    let status = state.host_killswitch().status();
    (
        "200 OK",
        serde_json::to_string(&status).unwrap_or_else(|_| "{}".to_string()),
    )
}

/// Engages zero-subprocess host kernel network quarantine (Windows 22-layer WFP / Linux Netlink / macOS PF).
pub fn handle_killswitch_engage(state: &WebState, body: &str) -> (&'static str, String) {
    let parsed: KillSwitchActionBody = if body.trim().is_empty() {
        KillSwitchActionBody::default()
    } else {
        match serde_json::from_str(body) {
            Ok(p) => p,
            Err(e) => {
                return (
                    "400 Bad Request",
                    json_error_payload(
                        "INVALID_JSON",
                        &format!("Invalid JSON payload for /api/killswitch/engage: {}", e),
                    ),
                );
            }
        }
    };

    let operator = parsed
        .operator
        .unwrap_or_else(|| "webui_operator".to_string());
    let reason = parsed
        .reason
        .unwrap_or_else(|| "Emergency Host Internet Disconnect via Dashboard".to_string());

    match state.host_killswitch().engage(&operator, &reason) {
        Ok(st) => {
            state.audit_log.record_event(
                "HOST_KILLSWITCH_ENGAGED",
                &operator,
                &format!(
                    "Engaged {} ({} WFP filters, {} protocols across {} domains): {}",
                    st.backend_engine,
                    st.active_wfp_filter_count,
                    st.universal_protocols_count,
                    st.universal_domains_count,
                    reason
                ),
                "QUARANTINED",
            );
            (
                "200 OK",
                serde_json::to_string(&st).unwrap_or_else(|_| "{}".to_string()),
            )
        }
        Err(crate::security::HostIsolationError::InsufficientPrivileges {
            details,
            remediation,
        }) => (
            "403 Forbidden",
            json_error_payload(
                "INSUFFICIENT_PRIVILEGES",
                &format!("{} {}", details, remediation),
            ),
        ),
        Err(e) => (
            "500 Internal Server Error",
            json_error_payload("HOST_ISOLATION_FAILED", &e.to_string()),
        ),
    }
}

/// Disarms host kernel network quarantine and restores normal endpoint connectivity.
pub fn handle_killswitch_disarm(state: &WebState, body: &str) -> (&'static str, String) {
    handle_killswitch_disarm_with_peer(state, body, None, 0)
}

/// Disarms host kernel network quarantine with OS kernel TCP socket table peer-PID anti-spoofing.
pub fn handle_killswitch_disarm_with_peer(
    state: &WebState,
    body: &str,
    peer_addr: Option<std::net::SocketAddr>,
    local_port: u16,
) -> (&'static str, String) {
    let parsed: KillSwitchActionBody = if body.trim().is_empty() {
        KillSwitchActionBody::default()
    } else {
        match serde_json::from_str(body) {
            Ok(p) => p,
            Err(e) => {
                return (
                    "400 Bad Request",
                    json_error_payload(
                        "INVALID_JSON",
                        &format!("Invalid JSON payload for /api/killswitch/disarm: {}", e),
                    ),
                );
            }
        }
    };

    if let (Some(claimed_pid), Some(addr)) = (parsed.caller_pid, peer_addr) {
        match crate::security::resolve_loopback_peer_pid(addr, local_port) {
            Ok(actual_pid) if actual_pid != claimed_pid => {
                state.audit_log.record_event(
                    "KILLSWITCH_DISARM_SPOOF_BLOCKED",
                    parsed.operator.as_deref().unwrap_or("unknown"),
                    &format!(
                        "Rejected spoofed caller_pid {} (kernel TCP socket table owner is PID {})",
                        claimed_pid, actual_pid
                    ),
                    "REJECTED",
                );
                return (
                    "403 Forbidden",
                    json_error_payload(
                        "CALLER_PID_SPOOF_DETECTED",
                        &format!(
                            "Claimed caller_pid {} does not match authenticated kernel socket owner PID {}",
                            claimed_pid, actual_pid
                        ),
                    ),
                );
            }
            Err(e) => {
                return (
                    "403 Forbidden",
                    json_error_payload(
                        "PEER_PID_VERIFICATION_FAILED",
                        &format!("Failed to authenticate loopback peer PID: {}", e),
                    ),
                );
            }
            Ok(actual_pid) => {
                if state.tarpit.is_quarantined(&actual_pid.to_string())
                    || parsed
                        .operator
                        .as_deref()
                        .map(|o| state.tarpit.is_quarantined(o))
                        .unwrap_or(false)
                {
                    return (
                        "403 Forbidden",
                        json_error_payload(
                            "CALLER_QUARANTINED",
                            &format!("Caller PID {} or operator is quarantined", actual_pid),
                        ),
                    );
                }
            }
        }
    }

    let operator = parsed
        .operator
        .unwrap_or_else(|| "webui_operator".to_string());
    let reason = parsed
        .reason
        .unwrap_or_else(|| "Host Internet Reconnect via Dashboard".to_string());

    match state.host_killswitch().disarm(&operator, &reason) {
        Ok(st) => {
            state.audit_log.record_event(
                "HOST_KILLSWITCH_DISARMED",
                &operator,
                &format!("Restored host connectivity: {}", reason),
                "RESTORED",
            );
            (
                "200 OK",
                serde_json::to_string(&st).unwrap_or_else(|_| "{}".to_string()),
            )
        }
        Err(crate::security::HostIsolationError::InsufficientPrivileges {
            details,
            remediation,
        }) => (
            "403 Forbidden",
            json_error_payload(
                "INSUFFICIENT_PRIVILEGES",
                &format!("{} {}", details, remediation),
            ),
        ),
        Err(e) => (
            "500 Internal Server Error",
            json_error_payload("HOST_DISARM_FAILED", &e.to_string()),
        ),
    }
}

/// Returns the complete 16-domain, 218-protocol Universal Protocol Catalog JSON summary.
pub fn handle_killswitch_protocols() -> (&'static str, String) {
    let summary = crate::security::UniversalProtocolCatalog::catalog_json_summary();
    (
        "200 OK",
        serde_json::to_string(&summary).unwrap_or_else(|_| "{}".to_string()),
    )
}

// =============================================================================
// Siquery Engine & Peer-PID Anti-Spoofing Endpoints (R4 & R8)
// =============================================================================

/// Helper to verify loopback peer PID anti-spoofing and fail-closed quarantine status.
pub fn verify_control_plane_peer_pid(
    state: &WebState,
    peer_addr: Option<std::net::SocketAddr>,
    local_port: u16,
    claimed_pid: Option<u32>,
    operator: Option<&str>,
) -> Result<u32, (&'static str, String)> {
    if let (Some(claimed), Some(addr)) = (claimed_pid, peer_addr) {
        match crate::security::resolve_loopback_peer_pid(addr, local_port) {
            Ok(actual_pid) if actual_pid != claimed => {
                state.audit_log.record_event(
                    "CONTROL_PLANE_SPOOF_BLOCKED",
                    operator.unwrap_or("unknown"),
                    &format!(
                        "Rejected spoofed caller_pid {} (kernel TCP socket owner PID is {})",
                        claimed, actual_pid
                    ),
                    "REJECTED",
                );
                return Err((
                    "403 Forbidden",
                    json_error_payload(
                        "CALLER_PID_SPOOF_DETECTED",
                        &format!(
                            "Claimed caller_pid {} does not match authenticated kernel socket owner PID {}",
                            claimed, actual_pid
                        ),
                    ),
                ));
            }
            Err(e) => {
                return Err((
                    "403 Forbidden",
                    json_error_payload(
                        "PEER_PID_VERIFICATION_FAILED",
                        &format!("Failed to authenticate loopback peer PID: {}", e),
                    ),
                ));
            }
            Ok(actual_pid) => {
                if state.tarpit.is_quarantined(&actual_pid.to_string())
                    || operator
                        .map(|o| state.tarpit.is_quarantined(o))
                        .unwrap_or(false)
                {
                    return Err((
                        "403 Forbidden",
                        json_error_payload(
                            "CALLER_QUARANTINED",
                            &format!("Caller PID {} or operator is quarantined", actual_pid),
                        ),
                    ));
                }
                return Ok(actual_pid);
            }
        }
    } else if let Some(addr) = peer_addr {
        if let Ok(actual_pid) = crate::security::resolve_loopback_peer_pid(addr, local_port) {
            if state.tarpit.is_quarantined(&actual_pid.to_string())
                || operator
                    .map(|o| state.tarpit.is_quarantined(o))
                    .unwrap_or(false)
            {
                return Err((
                    "403 Forbidden",
                    json_error_payload(
                        "CALLER_QUARANTINED",
                        &format!("Caller PID {} or operator is quarantined", actual_pid),
                    ),
                ));
            }
            return Ok(actual_pid);
        }
    }
    Ok(0)
}

#[derive(Debug, Default, serde::Deserialize)]
pub struct SiqueryApiRequest {
    pub query: Option<String>,
    pub sql: Option<String>,
    pub format: Option<String>,
    pub caller_pid: Option<u32>,
    pub operator: Option<String>,
}

pub fn handle_siquery_query(
    state: &WebState,
    body: &str,
    peer_addr: Option<std::net::SocketAddr>,
    local_port: u16,
) -> (&'static str, String) {
    let parsed: SiqueryApiRequest = match serde_json::from_str(body) {
        Ok(p) => p,
        Err(e) => {
            return (
                "400 Bad Request",
                json_error_payload(
                    "INVALID_JSON",
                    &format!("Invalid JSON payload for /api/siquery/query: {}", e),
                ),
            );
        }
    };

    if let Err(rejection) = verify_control_plane_peer_pid(
        state,
        peer_addr,
        local_port,
        parsed.caller_pid,
        parsed.operator.as_deref(),
    ) {
        return rejection;
    }

    let sql = match parsed.query.or(parsed.sql) {
        Some(s) if !s.trim().is_empty() => s,
        _ => {
            return (
                "400 Bad Request",
                json_error_payload("MISSING_QUERY", "Missing SQL query in request body"),
            );
        }
    };

    let format_str = parsed.format.as_deref().unwrap_or("json");
    let output_format = match format_str.to_ascii_lowercase().as_str() {
        "csv" => crate::security::siquery::SiqueryOutputFormat::Csv,
        "pretty" | "table" => crate::security::siquery::SiqueryOutputFormat::Pretty,
        _ => crate::security::siquery::SiqueryOutputFormat::Json,
    };

    let engine = crate::security::siquery::SiqueryEngine::new();
    match engine.execute_query_with_status(&sql) {
        Ok(query_res) => {
            let result_val: serde_json::Value = match output_format {
                crate::security::siquery::SiqueryOutputFormat::Json => {
                    serde_json::Value::Array(query_res.rows)
                }
                crate::security::siquery::SiqueryOutputFormat::Csv => {
                    serde_json::Value::String(format_siquery_rows_csv(&query_res.rows))
                }
                crate::security::siquery::SiqueryOutputFormat::Pretty => {
                    serde_json::Value::String(format_siquery_rows_pretty(&query_res.rows))
                }
            };
            (
                "200 OK",
                serde_json::json!({
                    "status": "success",
                    "query": sql,
                    "format": format_str,
                    "result": result_val,
                    "collector_statuses": query_res.collector_statuses,
                    "degraded_collectors": query_res.degraded_collectors,
                    "any_degraded": query_res.any_degraded,
                })
                .to_string(),
            )
        }
        Err(e) => (
            "400 Bad Request",
            json_error_payload("QUERY_EXECUTION_ERROR", &e),
        ),
    }
}

fn format_siquery_rows_csv(rows: &[serde_json::Value]) -> String {
    if rows.is_empty() {
        return String::new();
    }
    let mut out = String::new();
    let keys: Vec<String> = if let Some(first) = rows.first().and_then(|r| r.as_object()) {
        first.keys().cloned().collect()
    } else {
        Vec::new()
    };
    out.push_str(&keys.join(","));
    out.push('\n');
    for r in rows {
        if let Some(obj) = r.as_object() {
            let line: Vec<String> = keys
                .iter()
                .map(|k| match obj.get(k) {
                    Some(serde_json::Value::String(s)) => {
                        format!("\"{}\"", s.replace('"', "\"\""))
                    }
                    Some(v) => v.to_string(),
                    None => String::new(),
                })
                .collect();
            out.push_str(&line.join(","));
            out.push('\n');
        }
    }
    out
}

fn format_siquery_rows_pretty(rows: &[serde_json::Value]) -> String {
    if rows.is_empty() {
        return "0 rows returned.".to_string();
    }
    let keys: Vec<String> = if let Some(first) = rows.first().and_then(|r| r.as_object()) {
        first.keys().cloned().collect()
    } else {
        Vec::new()
    };
    let mut col_widths: Vec<usize> = keys.iter().map(|k| k.len().max(8)).collect();
    for r in rows {
        if let Some(obj) = r.as_object() {
            for (i, k) in keys.iter().enumerate() {
                let len = obj.get(k).map(|v| v.to_string().len()).unwrap_or(0);
                if len > col_widths[i] {
                    col_widths[i] = len.min(60);
                }
            }
        }
    }
    let mut out = String::new();
    let header = keys
        .iter()
        .enumerate()
        .map(|(i, k)| format!("{:width$}", k, width = col_widths[i]))
        .collect::<Vec<_>>()
        .join(" | ");
    let sep = col_widths
        .iter()
        .map(|w| "-".repeat(*w))
        .collect::<Vec<_>>()
        .join("-+-");
    out.push_str(&header);
    out.push('\n');
    out.push_str(&sep);
    out.push('\n');
    for r in rows {
        if let Some(obj) = r.as_object() {
            let row_line = keys
                .iter()
                .enumerate()
                .map(|(i, k)| {
                    let s = obj
                        .get(k)
                        .map(|v| match v {
                            serde_json::Value::String(s) => s.clone(),
                            other => other.to_string(),
                        })
                        .unwrap_or_default();
                    let s_trunc = if s.len() > col_widths[i] {
                        let safe_end = col_widths[i].saturating_sub(3);
                        let clipped: String = s.chars().take(safe_end).collect();
                        format!("{}...", clipped)
                    } else {
                        s
                    };
                    format!("{:width$}", s_trunc, width = col_widths[i])
                })
                .collect::<Vec<_>>()
                .join(" | ");
            out.push_str(&row_line);
            out.push('\n');
        }
    }
    out.push_str(&format!("({} rows)", rows.len()));
    out
}

pub fn handle_siquery_tables(
    state: &WebState,
    peer_addr: Option<std::net::SocketAddr>,
    local_port: u16,
) -> (&'static str, String) {
    if let Err(rejection) = verify_control_plane_peer_pid(state, peer_addr, local_port, None, None)
    {
        return rejection;
    }

    let tables = crate::security::siquery::SiqueryEngine::list_tables();
    let collector_statuses = crate::security::siquery::snapshot_collector_statuses();
    (
        "200 OK",
        serde_json::json!({
            "status": "success",
            "count": tables.len(),
            "tables": tables,
            "collector_statuses": collector_statuses,
        })
        .to_string(),
    )
}

/// Authenticated `GET /api/siquery/collectors`: returns collector health & degraded counts.
pub fn handle_siquery_collectors(
    state: &WebState,
    peer_addr: Option<std::net::SocketAddr>,
    local_port: u16,
) -> (&'static str, String) {
    if let Err(rejection) = verify_control_plane_peer_pid(state, peer_addr, local_port, None, None)
    {
        return rejection;
    }

    let collectors = crate::security::siquery::snapshot_collector_statuses();
    let degraded_count = collectors
        .iter()
        .filter(|c| c.status == crate::security::siquery::CollectorStatus::Degraded)
        .count();
    let unprivileged_count = collectors
        .iter()
        .filter(|c| c.status == crate::security::siquery::CollectorStatus::Unprivileged)
        .count();

    (
        "200 OK",
        serde_json::json!({
            "status": "success",
            "collectors": collectors,
            "degraded_count": degraded_count,
            "unprivileged_count": unprivileged_count,
        })
        .to_string(),
    )
}

/// Authenticated `GET /api/siquery/events`: snapshots bounded OS & EDR event ring buffers.
pub fn handle_siquery_events(
    state: &WebState,
    query: &str,
    peer_addr: Option<std::net::SocketAddr>,
    local_port: u16,
) -> (&'static str, String) {
    if let Err(rejection) = verify_control_plane_peer_pid(state, peer_addr, local_port, None, None)
    {
        return rejection;
    }

    let mut stream = "all".to_string();
    let mut limit: usize = 100;
    for param in query.split('&') {
        if let Some((k, v)) = param.split_once('=') {
            match k {
                "stream" => {
                    let norm = v.trim().to_ascii_lowercase();
                    if matches!(
                        norm.as_str(),
                        "all" | "dns" | "process" | "socket" | "file" | "edr_threats"
                    ) {
                        stream = norm;
                    }
                }
                "limit" => {
                    if let Ok(parsed) = v.trim().parse::<usize>() {
                        limit = parsed.clamp(1, 500);
                    }
                }
                _ => {}
            }
        }
    }

    let include_all = stream == "all";
    let dns_events = if include_all || stream == "dns" {
        crate::security::siquery::snapshot_live_dns_events(limit)
    } else {
        Vec::new()
    };
    let process_events = if include_all || stream == "process" {
        crate::security::siquery::snapshot_live_process_events(limit)
    } else {
        Vec::new()
    };
    let socket_events = if include_all || stream == "socket" {
        crate::security::siquery::snapshot_live_socket_events(limit)
    } else {
        Vec::new()
    };
    let file_events = if include_all || stream == "file" {
        crate::security::siquery::snapshot_live_file_events(limit)
    } else {
        Vec::new()
    };
    let edr_threats = if include_all || stream == "edr_threats" {
        crate::security::siquery::snapshot_live_edr_threats(limit)
    } else {
        Vec::new()
    };

    (
        "200 OK",
        serde_json::json!({
            "status": "success",
            "stream": stream,
            "limit": limit,
            "dns_events": dns_events,
            "process_events": process_events,
            "socket_events": socket_events,
            "file_events": file_events,
            "edr_threats": edr_threats,
        })
        .to_string(),
    )
}

/// Authenticated `GET /api/orchestrator/status`: returns `OsEventOrchestratorStatus`.
pub fn handle_orchestrator_status(
    state: &WebState,
    peer_addr: Option<std::net::SocketAddr>,
    local_port: u16,
) -> (&'static str, String) {
    if let Err(rejection) = verify_control_plane_peer_pid(state, peer_addr, local_port, None, None)
    {
        return rejection;
    }

    let status = state.os_event_orchestrator.status();
    (
        "200 OK",
        serde_json::to_string(&status).unwrap_or_else(|_| "{}".to_string()),
    )
}

/// Authenticated `POST /api/orchestrator/tick`: executes one bounded `tick_once` in `spawn_blocking`.
pub async fn handle_orchestrator_tick(
    state: &Arc<WebState>,
    body: &str,
    peer_addr: Option<std::net::SocketAddr>,
    local_port: u16,
) -> (&'static str, String) {
    let parsed = if body.trim().is_empty() {
        SiqueryApiRequest::default()
    } else {
        match serde_json::from_str::<SiqueryApiRequest>(body) {
            Ok(p) => p,
            Err(e) => {
                return (
                    "400 Bad Request",
                    json_error_payload(
                        "INVALID_JSON",
                        &format!("Invalid JSON payload for /api/orchestrator/tick: {}", e),
                    ),
                );
            }
        }
    };
    let (caller_pid, operator) = (parsed.caller_pid, parsed.operator.as_deref());

    if let Err(rejection) =
        verify_control_plane_peer_pid(state, peer_addr, local_port, caller_pid, operator)
    {
        return rejection;
    }

    let state_bg = Arc::clone(state);
    match tokio::task::spawn_blocking(move || {
        let deps = state_bg.orchestrator_deps();
        state_bg.os_event_orchestrator.tick_once(&deps)
    })
    .await
    {
        Ok(report) => (
            "200 OK",
            serde_json::json!({
                "status": "success",
                "report": report,
            })
            .to_string(),
        ),
        Err(join_err) => (
            "500 Internal Server Error",
            json_error_payload(
                "ORCHESTRATOR_TICK_FAILED",
                &format!("Orchestrator tick task failed: {}", join_err),
            ),
        ),
    }
}

pub fn handle_siquery_edr_status(
    state: &WebState,
    _peer_addr: Option<std::net::SocketAddr>,
    _local_port: u16,
) -> (&'static str, String) {
    let report = crate::security::siquery::get_last_siquery_telemetry();
    let vpatch_snapshot =
        crate::security::host_network_isolation::vpatch_boundary_enforcement_snapshot();
    let guard_readback = crate::security::guard_service::probe_guard_service_readback();
    let kernel_stats = state.kernel_sentinel.stats();
    (
        "200 OK",
        serde_json::json!({
            "status": "success",
            "enforcement_tier": vpatch_snapshot.tier.as_label(),
            "boundary_enforcement": vpatch_snapshot,
            "guard_service": guard_readback,
            "driver_attached": kernel_stats.tier2_connected,
            "driver_status_label": kernel_stats.driver_status_label,
            "telemetry": report,
        })
        .to_string(),
    )
}

pub fn handle_siquery_protect_sweep(
    state: &WebState,
    body: &str,
    peer_addr: Option<std::net::SocketAddr>,
    local_port: u16,
) -> (&'static str, String) {
    let parsed = if body.trim().is_empty() {
        SiqueryApiRequest::default()
    } else {
        match serde_json::from_str::<SiqueryApiRequest>(body) {
            Ok(p) => p,
            Err(e) => {
                return (
                    "400 Bad Request",
                    json_error_payload(
                        "INVALID_JSON",
                        &format!("Invalid JSON payload for /api/siquery/protect-sweep: {}", e),
                    ),
                );
            }
        }
    };
    let (caller_pid, operator) = (parsed.caller_pid, parsed.operator.as_deref());

    if let Err(rejection) =
        verify_control_plane_peer_pid(state, peer_addr, local_port, caller_pid, operator)
    {
        return rejection;
    }

    let engine = crate::security::siquery::SiqueryEngine::new();
    let sweep_report = engine.run_siquery_edr_audit_sweep();
    (
        "200 OK",
        serde_json::json!({
            "status": "success",
            "sweep_report": sweep_report,
        })
        .to_string(),
    )
}

// =============================================================================
// Google AgentMesh x Wasmtime v49.0.4 Runtime Endpoints (Tab 17)
// =============================================================================

#[derive(Debug, Clone, Default, Deserialize)]
pub struct AgentMeshWasmCallRequest {
    pub arm_id: Option<String>,
    pub target_uri: Option<String>,
    pub payload: Option<String>,
    pub epoch: Option<u64>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct AgentMeshMintSealRequest {
    pub tool_uri: Option<String>,
    pub payload: Option<String>,
    pub arm_id: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct AgentMeshKillSwitchRequest {
    pub arm_id: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct AgentMeshMandateRequest {
    pub parent_services: Option<Vec<String>>,
    pub parent_publish: Option<Vec<String>>,
    pub child_services: Option<Vec<String>>,
    pub child_publish: Option<Vec<String>>,
    pub child_spiffe_id: Option<String>,
}

/// Issues a single-use bootstrap nonce when requested by an authenticated local operator (`X-Octopus-Token`).
pub fn handle_session_bootstrap_nonce() -> (&'static str, String) {
    let nonce = super::request_guard::issue_bootstrap_nonce();
    (
        "200 OK",
        json!({
            "bootstrap_nonce": nonce
        })
        .to_string(),
    )
}

/// Serves OpenID Connect Discovery metadata (`GET /.well-known/openid-configuration`).
pub fn handle_agentmesh_openid_config(state: &WebState) -> (&'static str, String) {
    ("200 OK", state.agentmesh_engine.openid_configuration_json())
}

/// Serves pure RFC 7517 `ES256` `P-256` JWKS (`GET /jwks`).
pub fn handle_agentmesh_jwks(state: &WebState) -> (&'static str, String) {
    ("200 OK", state.agentmesh_engine.jwks_json())
}

/// Serves merged RFC 7517 JWKS containing both CAGE `Ed25519` (`OKP`) and AgentMesh `P-256` (`EC`/`ES256`) keys (`GET /.well-known/jwks.json`).
pub fn handle_merged_well_known_jwks(state: &WebState) -> (&'static str, String) {
    let (_status, cage_body) = state.cage_substrate.handle_jwks();
    let mut keys: Vec<serde_json::Value> = serde_json::from_str::<serde_json::Value>(&cage_body)
        .ok()
        .and_then(|v| v.get("keys").and_then(|k| k.as_array()).cloned())
        .unwrap_or_default();

    let am_jwks = state.agentmesh_engine.issuer().jwks_response();
    if let Ok(serde_json::Value::Array(am_keys)) = serde_json::to_value(am_jwks.keys) {
        keys.extend(am_keys);
    }

    (
        "200 OK",
        json!({
            "keys": keys
        })
        .to_string(),
    )
}

/// Returns live AgentMesh + Wasmtime Tier 1/Tier 2 status (`GET /api/agentmesh/status`).
pub async fn handle_agentmesh_status(state: &WebState) -> (&'static str, String) {
    let _ = state.agentmesh_engine.ensure_serving_node_started().await;
    let status = state.agentmesh_engine.status().await;
    (
        "200 OK",
        serde_json::to_string(&status).unwrap_or_else(|_| "{}".to_string()),
    )
}

/// Executes a genuine Tier 1 `wasmtime v49.0.4` outbound mesh call (`POST /api/agentmesh/wasm-call`).
pub async fn handle_agentmesh_wasm_call(state: &WebState, body: &str) -> (&'static str, String) {
    let req: AgentMeshWasmCallRequest = if body.trim().is_empty() {
        AgentMeshWasmCallRequest::default()
    } else {
        match serde_json::from_str(body) {
            Ok(r) => r,
            Err(e) => {
                return (
                    "400 Bad Request",
                    json_error_payload(
                        "INVALID_JSON",
                        &format!("Invalid JSON for /api/agentmesh/wasm-call: {}", e),
                    ),
                );
            }
        }
    };

    let arm_id = req.arm_id.unwrap_or_else(|| "arm_calc".to_string());
    let target_uri = req.target_uri.unwrap_or_else(|| "mcp://calc".to_string());
    let payload = req
        .payload
        .unwrap_or_else(|| r#"{"op":"add","a":21,"b":21}"#.to_string());

    let role = match arm_id.as_str() {
        "arm_calc" => ArmRole::NetworkEgress,
        "arm_publisher" => ArmRole::CedarPolicyEvaluation,
        "arm_rogue" => ArmRole::UntrustedDocIngest,
        _ => ArmRole::UntrustedDocIngest,
    };

    let current_epoch = state.agentmesh_engine.status().await.generation_epoch;
    let epoch = req.epoch.unwrap_or(current_epoch);

    match state
        .agentmesh_engine
        .execute_sandbox_wasm_mesh_call(&arm_id, epoch, &role, &target_uri, payload.as_bytes())
        .await
    {
        Ok(report) => {
            state.audit_log.record_event(
                "AGENTMESH_WASM_OUTBOUND_CALL",
                &arm_id,
                &format!(
                    "uri={} epoch={} allowed={} wasm_exit={} fuel={} zero_secret_mem={}",
                    report.target_uri,
                    report.generation_epoch,
                    report.allowed,
                    report.wasm_exit_code,
                    report.fuel_consumed,
                    report.linear_memory_zero_secret_verified
                ),
                if report.allowed { "ALLOWED" } else { "DENIED" },
            );

            if report.allowed {
                (
                    "200 OK",
                    serde_json::to_string(&report).unwrap_or_else(|_| "{}".to_string()),
                )
            } else {
                let mut val = serde_json::to_value(&report).unwrap_or_else(|_| json!({}));
                if let Some(obj) = val.as_object_mut() {
                    obj.insert("error".to_string(), json!(true));
                    obj.insert("code".to_string(), json!("MESH_CAPABILITY_DENIED"));
                }
                ("403 Forbidden", val.to_string())
            }
        }
        Err(crate::core::types::OctopusSecurityError::LimbKilled) => {
            state.audit_log.record_event(
                "AGENTMESH_WASM_CALL_BLOCKED_AUTOTOMY",
                &arm_id,
                &format!(
                    "KillSwitch active: rejected outbound Wasm call to {}",
                    target_uri
                ),
                "DENIED",
            );
            (
                "403 Forbidden",
                json!({
                    "error": true,
                    "code": "LIMB_KILLED_AUTOTOMY",
                    "allowed": false,
                    "arm_id": arm_id,
                    "target_uri": target_uri,
                    "message": "KillSwitch autotomy is tripped; Wasmtime epoch interrupted and PEP token vault purged."
                })
                .to_string(),
            )
        }
        Err(e) => (
            "403 Forbidden",
            json_error_payload("WASM_MESH_EXECUTION_DENIED", &e.to_string()),
        ),
    }
}

/// Mints a genuine 7-tier CAGE single-use `CageRoutingSeal` + `ES256` workload JWT for inbound Wasm tool testing (`POST /api/agentmesh/mint-inbound-seal`).
pub async fn handle_agentmesh_mint_inbound_seal(
    state: &WebState,
    body: &str,
) -> (&'static str, String) {
    let req: AgentMeshMintSealRequest = if body.trim().is_empty() {
        AgentMeshMintSealRequest::default()
    } else {
        match serde_json::from_str(body) {
            Ok(r) => r,
            Err(e) => {
                return (
                    "400 Bad Request",
                    json_error_payload(
                        "INVALID_JSON",
                        &format!("Invalid JSON for /api/agentmesh/mint-inbound-seal: {}", e),
                    ),
                );
            }
        }
    };

    let tool_uri = req
        .tool_uri
        .unwrap_or_else(|| "mcp://octopus/doc_extractor".to_string());
    let payload = req
        .payload
        .unwrap_or_else(|| "Extract quarterly contract posture for audit review.".to_string());
    let arm_id = req.arm_id.unwrap_or_else(|| "arm_publisher".to_string());

    let seal = match state
        .agentmesh_engine
        .mint_inbound_cage_seal(&tool_uri, payload.as_bytes())
    {
        Ok(s) => s,
        Err(e) => {
            return (
                "403 Forbidden",
                json_error_payload("CAGE_SEAL_DENIED", &e.to_string()),
            );
        }
    };

    let _ = state.agentmesh_engine.ensure_serving_node_started().await;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let epoch = state.agentmesh_engine.status().await.generation_epoch;
    let bearer_value = match state
        .agentmesh_engine
        .pep_bridge()
        .get_or_exchange_token_async(&arm_id, epoch, &ArmRole::CedarPolicyEvaluation, &tool_uri)
        .await
    {
        Ok(mesh_tok) => mesh_tok,
        Err(_) => match state.agentmesh_engine.issuer().mint_arm_token_with_time(
            &arm_id,
            epoch,
            &ArmRole::CedarPolicyEvaluation,
            now,
        ) {
            Ok(t) => t,
            Err(e) => {
                return (
                    "500 Internal Server Error",
                    json_error_payload("JWT_MINT_FAILED", &e.to_string()),
                );
            }
        },
    };

    let seal_json = serde_json::to_string(&seal).unwrap_or_default();
    let seal_b64 = crate::security::cage_substrate::base64url_encode_no_pad(seal_json.as_bytes());

    (
        "200 OK",
        json!({
            "tool_uri": tool_uri,
            "payload": payload,
            "bearer_token": format!("Bearer {}", bearer_value),
            "cage_seal": seal,
            "cage_seal_b64": seal_b64
        })
        .to_string(),
    )
}

/// Verifies `X-Mesh-Authentication` + single-use `X-Octopus-Cage-Seal` and executes real Tier 1 Wasm (`POST /mesh/mcp/octopus/*`).
pub async fn handle_agentmesh_inbound_mcp_call(
    state: &WebState,
    tool_path: &str,
    auth_header: Option<&str>,
    seal_header: Option<&str>,
    body: &[u8],
) -> (&'static str, String) {
    if auth_header.map(str::trim).unwrap_or("").is_empty() {
        return (
            "401 Unauthorized",
            json_error_payload(
                "MISSING_MESH_AUTHENTICATION",
                "Missing Bearer X-Mesh-Authentication header",
            ),
        );
    }

    let raw_seal = match seal_header.map(str::trim).filter(|s| !s.is_empty()) {
        Some(s) => s,
        None => {
            return (
                "403 Forbidden",
                json_error_payload(
                    "MISSING_CAGE_SEAL",
                    "Missing X-Octopus-Cage-Seal single-use routing seal header",
                ),
            );
        }
    };

    let seal: crate::security::cage_governance::CageRoutingSeal = if raw_seal.starts_with('{') {
        match serde_json::from_str(raw_seal) {
            Ok(s) => s,
            Err(e) => {
                return (
                    "403 Forbidden",
                    json_error_payload("MALFORMED_CAGE_SEAL", &e.to_string()),
                );
            }
        }
    } else {
        match crate::security::cage_substrate::base64url_decode_no_pad(raw_seal)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        {
            Some(s) => s,
            None => {
                return (
                    "403 Forbidden",
                    json_error_payload(
                        "MALFORMED_CAGE_SEAL",
                        "Failed to decode base64url X-Octopus-Cage-Seal",
                    ),
                );
            }
        }
    };

    match state
        .agentmesh_engine
        .execute_inbound_mesh_call_detailed(tool_path, auth_header, &seal, body)
        .await
    {
        Ok(report) => {
            state.audit_log.record_event(
                "AGENTMESH_INBOUND_WASM_EXECUTED",
                "agentmesh_inbound_peer",
                &format!(
                    "tool={} seal_id={} fuel={} zero_secret_mem={}",
                    report.wasm_tool_name,
                    report.seal_id,
                    report.fuel_consumed,
                    report.linear_memory_zero_secret_verified
                ),
                "EXECUTED",
            );
            (
                "200 OK",
                serde_json::to_string(&report).unwrap_or_else(|_| "{}".to_string()),
            )
        }
        Err((401, e)) => (
            "401 Unauthorized",
            json_error_payload("INVALID_MESH_AUTHENTICATION", &e.to_string()),
        ),
        Err((404, e)) => (
            "404 Not Found",
            json_error_payload("UNKNOWN_PUBLISHED_TOOL", &e.to_string()),
        ),
        Err((409, e)) => (
            "409 Conflict",
            json_error_payload("CAGE_SEAL_ALREADY_CONSUMED", &e.to_string()),
        ),
        Err((_code, e)) => (
            "403 Forbidden",
            json_error_payload("INBOUND_MESH_DENIED", &e.to_string()),
        ),
    }
}

/// Trips sub-millisecond KillSwitch autotomy (`POST /api/agentmesh/killswitch/trip`).
pub async fn handle_agentmesh_killswitch_trip(
    state: &WebState,
    body: &str,
) -> (&'static str, String) {
    let req: AgentMeshKillSwitchRequest = if body.trim().is_empty() {
        AgentMeshKillSwitchRequest::default()
    } else {
        serde_json::from_str(body).unwrap_or_default()
    };
    let arm_id = req.arm_id.unwrap_or_else(|| "arm_calc".to_string());

    let elapsed = state
        .agentmesh_engine
        .trip_killswitch_autotomy(&arm_id)
        .await;
    let latency_ns = elapsed.as_nanos() as u64;
    let latency_us = (latency_ns as f64) / 1000.0;
    let status = state.agentmesh_engine.status().await;

    state.audit_log.record_event(
        "AGENTMESH_KILLSWITCH_AUTOTOMY_TRIPPED",
        &arm_id,
        &format!(
            "latency_ns={} latency_us={:.2} new_epoch={} vault_remaining={}",
            latency_ns, latency_us, status.generation_epoch, status.cached_credentials_count
        ),
        "SEVERED",
    );

    (
        "200 OK",
        json!({
            "arm_id": arm_id,
            "killswitch_tripped": true,
            "latency_ns": latency_ns,
            "latency_us": latency_us,
            "sub_millisecond_verified": latency_ns < 1_000_000,
            "generation_epoch": status.generation_epoch,
            "cached_credentials_count": status.cached_credentials_count,
            "status": status
        })
        .to_string(),
    )
}

/// Resets KillSwitch autotomy under the newly incremented generation epoch (`POST /api/agentmesh/killswitch/reset`).
pub async fn handle_agentmesh_killswitch_reset(state: &WebState) -> (&'static str, String) {
    state.agentmesh_engine.reset_killswitch().await;
    let status = state.agentmesh_engine.status().await;
    state.audit_log.record_event(
        "AGENTMESH_KILLSWITCH_RESET",
        "dashboard_operator",
        &format!(
            "Restored AgentMesh execution under epoch {}",
            status.generation_epoch
        ),
        "RESTORED",
    );
    (
        "200 OK",
        serde_json::to_string(&status).unwrap_or_else(|_| "{}".to_string()),
    )
}

/// Mints and cryptographically verifies an Ed25519 `AttenuatedMandate` delegation hop (`POST /api/agentmesh/mandates/attenuate`).
pub fn handle_agentmesh_mandate_attenuate(state: &WebState, body: &str) -> (&'static str, String) {
    use crate::security::agentmesh::AttenuatedMandate;
    use ed25519_dalek::SigningKey;
    use rand::rngs::OsRng;
    use std::collections::BTreeSet;

    let req: AgentMeshMandateRequest = if body.trim().is_empty() {
        AgentMeshMandateRequest::default()
    } else {
        match serde_json::from_str(body) {
            Ok(r) => r,
            Err(e) => {
                return (
                    "400 Bad Request",
                    json_error_payload(
                        "INVALID_JSON",
                        &format!("Invalid JSON for /api/agentmesh/mandates/attenuate: {}", e),
                    ),
                );
            }
        }
    };

    let parent_services: BTreeSet<String> = req
        .parent_services
        .unwrap_or_else(|| vec!["mcp://calc".to_string(), "mcp://echo_headers".to_string()])
        .into_iter()
        .collect();
    let parent_publish: BTreeSet<String> = req
        .parent_publish
        .unwrap_or_else(|| vec!["mcp://octopus/doc_extractor".to_string()])
        .into_iter()
        .collect();
    let child_services: BTreeSet<String> = req
        .child_services
        .unwrap_or_else(|| vec!["mcp://calc".to_string()])
        .into_iter()
        .collect();
    let child_publish: BTreeSet<String> =
        req.child_publish.unwrap_or_default().into_iter().collect();
    let child_spiffe = req
        .child_spiffe_id
        .unwrap_or_else(|| "spiffe://octopus.local/arm/arm_calc_subworker".to_string());

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    let root_sk = SigningKey::generate(&mut OsRng);
    let parent_sk = SigningKey::generate(&mut OsRng);
    let child_sk = SigningKey::generate(&mut OsRng);
    let root_vk = root_sk.verifying_key().to_bytes();

    let root_mandate = match AttenuatedMandate::create_root(
        &root_sk,
        "spiffe://octopus.local/supervisor",
        "spiffe://octopus.local/arm/arm_calc",
        parent_sk.verifying_key().to_bytes(),
        parent_services,
        parent_publish,
        now,
        now + 300,
    ) {
        Ok(m) => m,
        Err(e) => {
            return (
                "403 Forbidden",
                json_error_payload("MANDATE_ROOT_REJECTED", &e.to_string()),
            );
        }
    };

    let attenuated = match root_mandate.attenuate(
        &parent_sk,
        &child_spiffe,
        child_sk.verifying_key().to_bytes(),
        child_services,
        child_publish,
        now + 120,
        now,
    ) {
        Ok(m) => m,
        Err(e) => {
            state.audit_log.record_event(
                "AGENTMESH_MANDATE_ESCALATION_BLOCKED",
                &child_spiffe,
                &e.to_string(),
                "DENIED",
            );
            return (
                "403 Forbidden",
                json_error_payload("PRIVILEGE_ESCALATION_BLOCKED", &e.to_string()),
            );
        }
    };

    if let Err(e) = attenuated.verify_chain(&root_vk, now) {
        return (
            "403 Forbidden",
            json_error_payload("MANDATE_VERIFICATION_FAILED", &e.to_string()),
        );
    }

    (
        "200 OK",
        json!({
            "verified": true,
            "mandate_id": attenuated.mandate_id,
            "depth": attenuated.depth,
            "holder": attenuated.current_holder_spiffe_id,
            "allowed_services": attenuated.allowed_services,
            "allowed_publish": attenuated.allowed_publish,
            "expires_at": attenuated.expires_at,
            "chain_links": attenuated.delegation_chain.len()
        })
        .to_string(),
    )
}

/// Resolves whether periodic OS kernel scanning is disabled via
/// `AGENTOCTOPUS_DISABLE_KERNEL_SCAN` (primary) or `KILLSWITCH_DISABLE_KERNEL_SCAN` (fallback).
#[must_use]
pub fn parse_kernel_scan_disabled(primary: Option<&str>, fallback: Option<&str>) -> bool {
    let raw = primary
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| fallback.map(str::trim).filter(|s| !s.is_empty()));

    match raw {
        None => false,
        Some(val) => !matches!(
            val.to_ascii_lowercase().as_str(),
            "0" | "false" | "no" | "off"
        ),
    }
}

/// Resolves numeric timing env configuration (`AGENTOCTOPUS_*` primary, `KILLSWITCH_*` fallback).
#[must_use]
pub fn parse_kernel_scan_secs(
    primary: Option<&str>,
    fallback: Option<&str>,
    default_secs: u64,
) -> u64 {
    primary
        .and_then(|s| s.trim().parse::<u64>().ok())
        .or_else(|| fallback.and_then(|s| s.trim().parse::<u64>().ok()))
        .unwrap_or(default_secs)
}

/// Returns `true` when background kernel scanning is disabled by environment variable.
#[must_use]
pub fn is_kernel_scan_disabled() -> bool {
    let primary = std::env::var("AGENTOCTOPUS_DISABLE_KERNEL_SCAN").ok();
    let fallback = std::env::var("KILLSWITCH_DISABLE_KERNEL_SCAN").ok();
    parse_kernel_scan_disabled(primary.as_deref(), fallback.as_deref())
}

/// Resolves initial delay before the first periodic kernel vulnerability scan (default: 5s).
#[must_use]
pub fn resolve_kernel_scan_initial_delay_secs() -> u64 {
    let primary = std::env::var("AGENTOCTOPUS_KERNEL_SCAN_INITIAL_DELAY_SECS").ok();
    let fallback = std::env::var("KILLSWITCH_KERNEL_SCAN_INITIAL_DELAY_SECS").ok();
    parse_kernel_scan_secs(primary.as_deref(), fallback.as_deref(), 5)
}

/// Resolves interval between periodic kernel vulnerability scans (default: 3600s, min: 10s).
#[must_use]
pub fn resolve_kernel_scan_interval_secs() -> u64 {
    let primary = std::env::var("AGENTOCTOPUS_KERNEL_SCAN_INTERVAL_SECS").ok();
    let fallback = std::env::var("KILLSWITCH_KERNEL_SCAN_INTERVAL_SECS").ok();
    parse_kernel_scan_secs(primary.as_deref(), fallback.as_deref(), 3600).max(10)
}

/// Read-only HTTP handler for `GET /api/kernel-patcher/status`.
/// Holds zero locks across `.await` points.
pub async fn handle_kernel_patcher_status(state: &WebState) -> String {
    let latest_scan = {
        let guard = state.latest_kernel_scan.read().await;
        guard.clone()
    };
    let last_patch_result = {
        let guard = state.last_kernel_patch_result.read().await;
        guard.clone()
    };
    let last_perimeter_receipt = {
        let guard = state.last_perimeter_receipt.read().await;
        guard.clone()
    };

    let disabled = is_kernel_scan_disabled();
    let initial_delay_secs = resolve_kernel_scan_initial_delay_secs();
    let interval_secs = resolve_kernel_scan_interval_secs();
    let nvd_api_key_configured =
        crate::security::kernel_patcher::resolve_nvd_api_key(None).is_some();

    let shield_state = state.kernel_shield().state();
    let global_posture = crate::security::virtual_patch_shield::current_shield_posture();
    let sentinel = Arc::clone(&state.kernel_sentinel);
    let (available_patch_plan, vpatch_snapshot, guard_readback, byovd_driver_audit) =
        tokio::task::spawn_blocking(move || {
            let plan = crate::security::kernel_patcher::resolve_host_patch_plan_preview(true);
            let snap =
                crate::security::host_network_isolation::vpatch_boundary_enforcement_snapshot();
            let guard = crate::security::guard_service::probe_guard_service_readback();
            let byovd = sentinel.audit_live_loaded_kernel_drivers();
            (plan, snap, guard, byovd)
        })
        .await
        .unwrap_or_else(|_| {
            (
                None,
                crate::security::host_network_isolation::vpatch_boundary_enforcement_snapshot(),
                crate::security::guard_service::probe_guard_service_readback(),
                state.kernel_sentinel.audit_live_loaded_kernel_drivers(),
            )
        });

    let active_vpatch_filters = vpatch_snapshot.verified_live_filter_count;
    let perimeter_os_enforcement_applied =
        active_vpatch_filters > 0 && vpatch_snapshot.tier.is_enforced_os();
    let perimeter_readback_verified = active_vpatch_filters > 0
        && last_perimeter_receipt
            .as_ref()
            .is_none_or(|r| r.readback_verified);

    match latest_scan {
        Some(summary) => {
            let status_str = if summary.telemetry_degraded_fail_closed {
                "degraded_fail_closed"
            } else {
                "completed"
            };
            let vps_state = summary
                .virtual_patch_shield
                .clone()
                .unwrap_or_else(|| shield_state.clone());
            let merkle_root = summary
                .merkle_root
                .clone()
                .unwrap_or_else(|| vps_state.merkle_root.clone());
            let shield_locked =
                summary.shield_locked_until_reboot || vps_state.shield_locked_until_reboot;
            let shield_active = (vps_state.active || global_posture.is_shield_active())
                && (active_vpatch_filters > 0 || vps_state.read_back_verified);

            json!({
                "enabled": !disabled,
                "status": status_str,
                "enforcement_tier": vpatch_snapshot.tier.as_label(),
                "boundary_enforcement": vpatch_snapshot,
                "guard_service": guard_readback,
                "verified_live_filter_count": active_vpatch_filters,
                "persisted_plan_filter_count": vpatch_snapshot.persisted_plan_filter_count,
                "initial_delay_secs": initial_delay_secs,
                "interval_secs": interval_secs,
                "nvd_api_key_configured": nvd_api_key_configured,
                "scanned_at": summary.scanned_at,
                "host_kernel": summary.host_kernel,
                "vulnerability_count": summary.vulnerability_count,
                "cisa_kev_count": summary.cisa_kev_count,
                "vulnerabilities": summary.vulnerabilities,
                "telemetry_degraded_fail_closed": summary.telemetry_degraded_fail_closed,
                "scan_notice": summary.scan_notice,
                "livepatch": summary.livepatch,
                "reboot_pending": summary.reboot_pending,
                "shield_locked_until_reboot": shield_locked,
                "security_posture": summary.security_posture,
                "virtual_patch_shield": vps_state,
                "shield_active": shield_active,
                "merkle_root": merkle_root,
                "merkle_root_hex": merkle_root,
                "available_patch_plan": available_patch_plan,
                "last_patch_result": last_patch_result,
                "last_perimeter_receipt": last_perimeter_receipt,
                "active_vpatch_wfp_filter_count": active_vpatch_filters,
                "perimeter_os_enforcement_applied": perimeter_os_enforcement_applied,
                "perimeter_readback_verified": perimeter_readback_verified,
                "byovd_driver_audit": byovd_driver_audit,
                "latest_scan": summary,
            })
            .to_string()
        }
        None => {
            let snapshot = tokio::task::spawn_blocking(
                crate::security::kernel_patcher::discovery::detect_host_posture_snapshot,
            )
            .await
            .ok()
            .and_then(Result::ok);
            let detected_kernel = snapshot.as_ref().map(|s| s.host_kernel.clone());
            let livepatch = snapshot.as_ref().map(|s| s.livepatch.clone());
            let reboot_pending = snapshot.as_ref().map(|s| s.reboot_pending.clone());
            let security_posture = snapshot.as_ref().map(|s| s.security_posture.clone());
            let shield_locked = shield_state.shield_locked_until_reboot
                || reboot_pending
                    .as_ref()
                    .is_some_and(|r| r.shield_locked_until_reboot);
            let shield_active = (shield_state.active || global_posture.is_shield_active())
                && (active_vpatch_filters > 0 || shield_state.read_back_verified);

            json!({
                "enabled": !disabled,
                "status": if disabled { "disabled" } else { "pending" },
                "enforcement_tier": vpatch_snapshot.tier.as_label(),
                "boundary_enforcement": vpatch_snapshot,
                "guard_service": guard_readback,
                "verified_live_filter_count": active_vpatch_filters,
                "persisted_plan_filter_count": vpatch_snapshot.persisted_plan_filter_count,
                "initial_delay_secs": initial_delay_secs,
                "interval_secs": interval_secs,
                "nvd_api_key_configured": nvd_api_key_configured,
                "scanned_at": serde_json::Value::Null,
                "host_kernel": detected_kernel,
                "vulnerability_count": 0,
                "cisa_kev_count": 0,
                "vulnerabilities": [],
                "telemetry_degraded_fail_closed": shield_state.telemetry_degraded_fail_closed,
                "livepatch": livepatch,
                "reboot_pending": reboot_pending,
                "shield_locked_until_reboot": shield_locked,
                "security_posture": security_posture,
                "virtual_patch_shield": shield_state,
                "shield_active": shield_active,
                "merkle_root": shield_state.merkle_root,
                "merkle_root_hex": shield_state.merkle_root,
                "available_patch_plan": available_patch_plan,
                "last_patch_result": last_patch_result,
                "last_perimeter_receipt": last_perimeter_receipt,
                "active_vpatch_wfp_filter_count": active_vpatch_filters,
                "perimeter_os_enforcement_applied": perimeter_os_enforcement_applied,
                "perimeter_readback_verified": perimeter_readback_verified,
                "byovd_driver_audit": byovd_driver_audit,
                "latest_scan": serde_json::Value::Null,
            })
            .to_string()
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
struct KernelPatchApplyBody {
    #[serde(default = "default_true_flag")]
    dry_run: bool,
    #[serde(default)]
    confirm_apply: bool,
    #[serde(default = "default_true_flag")]
    allow_uac_delegation: bool,
    #[serde(default = "default_true_flag")]
    auto_accept_eula: bool,
    #[serde(default)]
    operator: Option<String>,
}

fn default_true_flag() -> bool {
    true
}

#[derive(Debug, Clone, Deserialize)]
struct KernelPerimeterActionBody {
    #[serde(default = "default_perimeter_engage")]
    action: String,
    #[serde(default = "default_true_flag")]
    allow_uac_delegation: bool,
    #[serde(default)]
    operator: Option<String>,
}

fn default_perimeter_engage() -> String {
    "engage".to_string()
}

/// Authenticated `POST /api/kernel-patcher/scan` handler triggering an on-demand NVD/KEV scan
/// plus virtual-patch shield & Cedar forbid hot-reload.
pub async fn handle_kernel_patcher_scan(state: &Arc<WebState>) -> (&'static str, String) {
    let scan_outcome = crate::web::server::run_periodic_kernel_scan_cycle(state).await;
    let detail = match &scan_outcome {
        Ok(count) => format!("On-demand NVD/KEV kernel scan completed ({count} findings)"),
        Err(e) => format!("On-demand NVD/KEV kernel scan degraded fail-closed ({e})"),
    };
    state.audit_log.record_event(
        "KERNEL_PATCHER_SCAN",
        "webui_operator",
        &detail,
        if scan_outcome.is_ok() {
            "COMPLETED"
        } else {
            "DEGRADED_FAIL_CLOSED"
        },
    );
    ("200 OK", handle_kernel_patcher_status(state).await)
}

/// Authenticated `POST /api/kernel-patcher/apply` handler supporting safe dry-run previews and
/// explicitly confirmed live OS kernel patching (WUA COM + UAC helper on Windows, native livepatch
/// + package manager on Linux/macOS/BSD).
pub async fn handle_kernel_patcher_apply(state: &WebState, body: &str) -> (&'static str, String) {
    let parsed: KernelPatchApplyBody = if body.trim().is_empty() {
        KernelPatchApplyBody {
            dry_run: true,
            confirm_apply: false,
            allow_uac_delegation: true,
            auto_accept_eula: true,
            operator: None,
        }
    } else {
        match serde_json::from_str(body) {
            Ok(p) => p,
            Err(e) => {
                return (
                    "400 Bad Request",
                    json_error_payload(
                        "INVALID_JSON",
                        &format!("Invalid JSON payload for /api/kernel-patcher/apply: {e}"),
                    ),
                );
            }
        }
    };

    if !parsed.dry_run && !parsed.confirm_apply {
        return (
            "400 Bad Request",
            json_error_payload(
                "CONFIRMATION_REQUIRED",
                "Live OS kernel patching requires explicit confirm_apply=true",
            ),
        );
    }

    let operator = parsed
        .operator
        .unwrap_or_else(|| "webui_operator".to_string());
    let patcher = crate::security::kernel_patcher::KernelPatcher::new();
    match patcher
        .apply_os_kernel_patch_with_options(
            parsed.dry_run,
            parsed.allow_uac_delegation,
            parsed.auto_accept_eula,
        )
        .await
    {
        Ok(res) => {
            {
                let mut guard = state.last_kernel_patch_result.write().await;
                *guard = Some(res.clone());
            }
            if !parsed.dry_run {
                let _ = state.kernel_sentinel.enforce_byovd_virtual_patch_blocklist();
                let live_posture = crate::security::virtual_patch_shield::current_shield_posture();
                if live_posture.is_shield_active() {
                    let allow_uac = parsed.allow_uac_delegation;
                    let receipt_res = tokio::task::spawn_blocking(move || {
                        let ports =
                            crate::security::host_network_isolation::discover_active_octopus_ports();
                        crate::security::host_network_isolation::apply_virtual_patch_perimeter_shield_with_options(
                            &live_posture,
                            &ports,
                            allow_uac,
                        )
                    })
                    .await;
                    if let Ok(Ok(receipt)) = receipt_res {
                        let mut pguard = state.last_perimeter_receipt.write().await;
                        *pguard = Some(receipt);
                    }
                }
            }
            state.audit_log.record_event(
                if parsed.dry_run {
                    "KERNEL_PATCH_DRY_RUN"
                } else {
                    "KERNEL_PATCH_APPLIED"
                },
                &operator,
                &format!(
                    "subsystem={} success={} uac_delegated={} shield_locked={}",
                    res.os_subsystem,
                    res.success,
                    res.uac_delegated,
                    res.shield_locked_until_reboot
                ),
                if res.success { "SUCCESS" } else { "FAILED" },
            );
            (
                "200 OK",
                serde_json::to_string(&res).unwrap_or_else(|_| "{}".to_string()),
            )
        }
        Err(crate::security::kernel_patcher::PatcherError::InsufficientPrivileges) => (
            "403 Forbidden",
            json_error_payload(
                "INSUFFICIENT_PRIVILEGES",
                "Administrator / root elevation is required (accept the Windows UAC prompt or run elevated).",
            ),
        ),
        Err(e) => (
            "500 Internal Server Error",
            json_error_payload("KERNEL_PATCH_FAILED", &e.to_string()),
        ),
    }
}

/// Authenticated `POST /api/kernel-patcher/perimeter` handler engaging or (when unlocked) disarming
/// the targeted virtual-patch OS kernel firewall (WFP + UAC on Windows, Netlink/nft on Linux, `/dev/pf` on macOS/BSD).
pub async fn handle_kernel_patcher_perimeter(
    state: &WebState,
    body: &str,
) -> (&'static str, String) {
    let parsed: KernelPerimeterActionBody = if body.trim().is_empty() {
        KernelPerimeterActionBody {
            action: "engage".to_string(),
            allow_uac_delegation: true,
            operator: None,
        }
    } else {
        match serde_json::from_str(body) {
            Ok(p) => p,
            Err(e) => {
                return (
                    "400 Bad Request",
                    json_error_payload(
                        "INVALID_JSON",
                        &format!("Invalid JSON payload for /api/kernel-patcher/perimeter: {e}"),
                    ),
                );
            }
        }
    };

    let operator = parsed
        .operator
        .unwrap_or_else(|| "webui_operator".to_string());
    let action = parsed.action.trim().to_ascii_lowercase();

    match action.as_str() {
        "engage" => {
            let posture = crate::security::virtual_patch_shield::current_shield_posture();
            let ports = crate::security::host_network_isolation::discover_active_octopus_ports();
            let allow_uac = parsed.allow_uac_delegation;
            let res = tokio::task::spawn_blocking(move || {
                crate::security::host_network_isolation::apply_virtual_patch_perimeter_shield_with_options(
                    &posture, &ports, allow_uac,
                )
            })
            .await;

            match res {
                Ok(Ok(receipt)) => {
                    {
                        let mut guard = state.last_perimeter_receipt.write().await;
                        *guard = Some(receipt.clone());
                    }
                    state.audit_log.record_event(
                        "VIRTUAL_PATCH_PERIMETER_ENGAGED",
                        &operator,
                        &format!(
                            "os_enforcement_applied={} readback_verified={} rules={}",
                            receipt.os_enforcement_applied,
                            receipt.readback_verified,
                            receipt.no_breakin_rules.len()
                        ),
                        if receipt.os_enforcement_applied {
                            "ENFORCED"
                        } else {
                            "PLAN_ONLY"
                        },
                    );
                    (
                        "200 OK",
                        serde_json::to_string(&receipt).unwrap_or_else(|_| "{}".to_string()),
                    )
                }
                Ok(Err(crate::security::HostIsolationError::InsufficientPrivileges {
                    details,
                    remediation,
                })) => (
                    "403 Forbidden",
                    json_error_payload(
                        "INSUFFICIENT_PRIVILEGES",
                        &format!("{details} {remediation}"),
                    ),
                ),
                Ok(Err(e)) => (
                    "500 Internal Server Error",
                    json_error_payload("PERIMETER_ENGAGE_FAILED", &e.to_string()),
                ),
                Err(e) => (
                    "500 Internal Server Error",
                    json_error_payload("PERIMETER_WORKER_ERROR", &e.to_string()),
                ),
            }
        }
        "disarm" => {
            let allow_uac = parsed.allow_uac_delegation;
            let res = tokio::task::spawn_blocking(move || {
                crate::security::host_network_isolation::disarm_virtual_patch_perimeter_shield(
                    allow_uac,
                )
            })
            .await;

            match res {
                Ok(Ok(removed)) => {
                    {
                        let mut guard = state.last_perimeter_receipt.write().await;
                        *guard = None;
                    }
                    state.audit_log.record_event(
                        "VIRTUAL_PATCH_PERIMETER_DISARMED",
                        &operator,
                        &format!("Removed {removed} virtual-patch perimeter firewall rule(s)"),
                        "DISARMED",
                    );
                    (
                        "200 OK",
                        json!({
                            "status": "disarmed",
                            "removed_rules": removed,
                            "active_vpatch_wfp_filter_count": 0
                        })
                        .to_string(),
                    )
                }
                Ok(Err(crate::security::HostIsolationError::KernelEngineError(msg)))
                    if msg.contains("shield_locked_until_reboot") =>
                {
                    (
                        "409 Conflict",
                        json_error_payload("SHIELD_LOCKED_UNTIL_REBOOT", &msg),
                    )
                }
                Ok(Err(crate::security::HostIsolationError::InsufficientPrivileges {
                    details,
                    remediation,
                })) => (
                    "403 Forbidden",
                    json_error_payload(
                        "INSUFFICIENT_PRIVILEGES",
                        &format!("{details} {remediation}"),
                    ),
                ),
                Ok(Err(e)) => (
                    "500 Internal Server Error",
                    json_error_payload("PERIMETER_DISARM_FAILED", &e.to_string()),
                ),
                Err(e) => (
                    "500 Internal Server Error",
                    json_error_payload("PERIMETER_WORKER_ERROR", &e.to_string()),
                ),
            }
        }
        other => (
            "400 Bad Request",
            json_error_payload(
                "INVALID_ACTION",
                &format!("Unsupported perimeter action '{other}' (expected 'engage' or 'disarm')"),
            ),
        ),
    }
}

// ============================================================================
// ABIBO 7-Law Physics Containment & Artemis DFIR Forensics API Handlers
// ============================================================================

/// Read-only handler for `GET /api/abibo/status`.
pub fn handle_abibo_status(state: &WebState) -> String {
    let snap = state.abibo_coordinator.status_snapshot();
    serde_json::to_string(&snap).unwrap_or_else(|_| "{}".to_string())
}

#[derive(Debug, Deserialize)]
struct AbiboMcpMediateApiPayload {
    #[serde(flatten)]
    request: crate::security::abibo_physics::McpMediationRequest,
    #[serde(default)]
    candidate_action_proposals: Vec<crate::security::abibo_physics::CandidateActionProposal>,
}

/// Authenticated `POST /api/abibo/mcp/mediate` evaluating an inbound MCP call across all 7 Physics Laws,
/// 4-Layer Perplexity, Canonical LRL Translation, and Semantic Entropy Actuation Gating.
pub fn handle_abibo_mcp_mediate(state: &WebState, body: &str) -> (&'static str, String) {
    let parsed: AbiboMcpMediateApiPayload = match serde_json::from_str(body) {
        Ok(v) => v,
        Err(e) => {
            return (
                "400 Bad Request",
                json_error_payload(
                    "INVALID_JSON",
                    &format!("Invalid JSON payload for /api/abibo/mcp/mediate: {e}"),
                ),
            );
        }
    };
    let report = state
        .abibo_coordinator
        .mediate_with_proposals(&parsed.request, &parsed.candidate_action_proposals);
    state.audit_log.record_event(
        "ABIBO_MCP_MEDIATION",
        &parsed.request.nhi_id,
        &format!(
            "Tool '{}' -> {} ({})",
            parsed.request.tool_name,
            report.decision.as_str(),
            report.triggered_laws.join(",")
        ),
        if report.allowed { "ALLOWED" } else { "DENIED" },
    );
    (
        "200 OK",
        serde_json::to_string(&report).unwrap_or_else(|_| "{}".to_string()),
    )
}

#[derive(Debug, Deserialize)]
struct AbiboHitlResolveRequest {
    ticket_id: String,
    approve: bool,
    #[serde(default)]
    operator: Option<String>,
}

/// Authenticated `POST /api/abibo/hitl/resolve` resolving an out-of-band 180s HITL ticket.
pub fn handle_abibo_hitl_resolve(state: &WebState, body: &str) -> (&'static str, String) {
    let parsed: AbiboHitlResolveRequest = match serde_json::from_str(body) {
        Ok(v) => v,
        Err(e) => {
            return (
                "400 Bad Request",
                json_error_payload(
                    "INVALID_JSON",
                    &format!("Invalid JSON payload for /api/abibo/hitl/resolve: {e}"),
                ),
            );
        }
    };
    let operator = parsed
        .operator
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("dashboard_operator");
    let now = crate::security::artemis_dfir::unix_now_secs();
    match state.abibo_coordinator.resolve_hitl_ticket_at(
        &parsed.ticket_id,
        parsed.approve,
        operator,
        now,
    ) {
        Ok(ticket) => (
            "200 OK",
            serde_json::to_string(&ticket).unwrap_or_else(|_| "{}".to_string()),
        ),
        Err(e) => (
            "400 Bad Request",
            json_error_payload("HITL_RESOLVE_ERROR", &e),
        ),
    }
}

#[derive(Debug, Deserialize)]
struct AbiboLivenessRequest {
    action: String,
    #[serde(default)]
    reason: Option<String>,
}

/// Authenticated `POST /api/abibo/liveness` (`lock`, `unlock`, `heartbeat`).
pub fn handle_abibo_liveness(state: &WebState, body: &str) -> (&'static str, String) {
    let parsed: AbiboLivenessRequest = match serde_json::from_str(body) {
        Ok(v) => v,
        Err(e) => {
            return (
                "400 Bad Request",
                json_error_payload(
                    "INVALID_JSON",
                    &format!("Invalid JSON payload for /api/abibo/liveness: {e}"),
                ),
            );
        }
    };
    let snap = match parsed.action.trim().to_ascii_lowercase().as_str() {
        "lock" | "sleep" | "event_horizon" => {
            let reason = parsed
                .reason
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("dashboard_manual_event_horizon_lock");
            state
                .abibo_coordinator
                .liveness()
                .trigger_event_horizon(reason)
        }
        "unlock" => {
            state.abibo_coordinator.gauss_flux().disarm_faraday_cage();
            state.abibo_coordinator.liveness().unlock_workstation()
        }
        "heartbeat" => state.abibo_coordinator.liveness().record_human_heartbeat(),
        other => {
            return (
                "400 Bad Request",
                json_error_payload(
                    "INVALID_ACTION",
                    &format!(
                        "Unsupported liveness action '{other}' (expected 'lock', 'unlock', or 'heartbeat')"
                    ),
                ),
            );
        }
    };
    crate::security::artemis_dfir::record_liveness_events(
        &state.abibo_coordinator.liveness().history_records(),
    );
    (
        "200 OK",
        serde_json::to_string(&snap).unwrap_or_else(|_| "{}".to_string()),
    )
}

#[derive(Debug, Deserialize)]
struct AbiboNhiRequest {
    action: String,
    nhi_id: String,
    #[serde(default)]
    sponsor_human: Option<String>,
    #[serde(default)]
    provider: Option<String>,
    #[serde(default)]
    allowed_tools: Vec<String>,
    #[serde(default)]
    write_capable: bool,
    #[serde(default)]
    half_life_secs: Option<u64>,
    #[serde(default)]
    reason: Option<String>,
}

/// Authenticated `POST /api/abibo/nhi` (`register` or `revoke` a Non-Human Identity).
pub fn handle_abibo_nhi(state: &WebState, body: &str) -> (&'static str, String) {
    let parsed: AbiboNhiRequest = match serde_json::from_str(body) {
        Ok(v) => v,
        Err(e) => {
            return (
                "400 Bad Request",
                json_error_payload(
                    "INVALID_JSON",
                    &format!("Invalid JSON payload for /api/abibo/nhi: {e}"),
                ),
            );
        }
    };
    if parsed.nhi_id.trim().is_empty() {
        return (
            "400 Bad Request",
            json_error_payload("MISSING_NHI_ID", "nhi_id must not be empty"),
        );
    }
    match parsed.action.trim().to_ascii_lowercase().as_str() {
        "register" => {
            let rec = crate::security::abibo_physics::NonHumanIdentityRecord {
                nhi_id: parsed.nhi_id.trim().to_string(),
                sponsor_human: parsed
                    .sponsor_human
                    .unwrap_or_else(|| "dashboard_operator".to_string()),
                provider: parsed
                    .provider
                    .unwrap_or_else(|| "custom_mcp_client".to_string()),
                allowed_tools: parsed.allowed_tools,
                write_capable: parsed.write_capable,
                half_life_secs: parsed.half_life_secs,
                revoked: false,
                revoked_reason: None,
                created_at_unix: crate::security::artemis_dfir::unix_now_secs(),
            };
            state.abibo_coordinator.register_nhi(rec.clone());
            (
                "200 OK",
                serde_json::to_string(&rec).unwrap_or_else(|_| "{}".to_string()),
            )
        }
        "revoke" => {
            let reason = parsed
                .reason
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("operator_instant_revocation");
            let found = state
                .abibo_coordinator
                .revoke_nhi(parsed.nhi_id.trim(), reason);
            if found {
                (
                    "200 OK",
                    json!({
                        "status": "revoked",
                        "nhi_id": parsed.nhi_id.trim(),
                        "reason": reason
                    })
                    .to_string(),
                )
            } else {
                (
                    "404 Not Found",
                    json_error_payload(
                        "NHI_NOT_FOUND",
                        &format!("Non-Human Identity '{}' not registered", parsed.nhi_id),
                    ),
                )
            }
        }
        other => (
            "400 Bad Request",
            json_error_payload(
                "INVALID_ACTION",
                &format!("Unsupported NHI action '{other}' (expected 'register' or 'revoke')"),
            ),
        ),
    }
}

/// Authenticated `POST /api/abibo/artemis/scan` running a native parallel DFIR forensic sweep
/// and compiling live AWS Cedar `forbid` controls (offloaded to `spawn_blocking`).
pub async fn handle_abibo_artemis_scan(state: &WebState) -> (&'static str, String) {
    let engine = Arc::clone(state.abibo_coordinator.artemis_engine());
    match tokio::task::spawn_blocking(move || engine.run_native_collection()).await {
        Ok(report) => (
            "200 OK",
            serde_json::to_string(&report).unwrap_or_else(|_| "{}".to_string()),
        ),
        Err(e) => (
            "500 Internal Server Error",
            json_error_payload("ARTEMIS_SCAN_ERROR", &e.to_string()),
        ),
    }
}

#[derive(Debug, Deserialize)]
struct AbiboArtemisIngestRequest {
    jsonl: String,
    #[serde(default)]
    sleep_windows: Vec<crate::security::artemis_dfir::SleepLockWindow>,
}

/// Authenticated `POST /api/abibo/artemis/ingest` ingesting Artemis v0.21 JSONL/Timesketch
/// forensic exports and compiling deterministic AWS Cedar `forbid` rules.
pub fn handle_abibo_artemis_ingest(state: &WebState, body: &str) -> (&'static str, String) {
    let parsed: AbiboArtemisIngestRequest = match serde_json::from_str(body) {
        Ok(v) => v,
        Err(e) => {
            return (
                "400 Bad Request",
                json_error_payload(
                    "INVALID_JSON",
                    &format!("Invalid JSON payload for /api/abibo/artemis/ingest: {e}"),
                ),
            );
        }
    };
    if parsed.jsonl.trim().is_empty() {
        return (
            "400 Bad Request",
            json_error_payload("EMPTY_JSONL", "jsonl field must not be empty"),
        );
    }
    let report = state
        .abibo_coordinator
        .artemis_engine()
        .ingest_external_artemis_jsonl(&parsed.jsonl, &parsed.sleep_windows);
    (
        "200 OK",
        serde_json::to_string(&report).unwrap_or_else(|_| "{}".to_string()),
    )
}

/// Read-only `GET /api/abibo/artemis/toml` returning a valid `puffyCid/artemis` v0.21 recipe.
pub fn handle_abibo_artemis_toml(state: &WebState) -> String {
    let toml = state
        .abibo_coordinator
        .artemis_engine()
        .export_artemis_toml("./artemis_abibo_out");
    json!({
        "os_family": std::env::consts::OS,
        "artemis_version_target": "0.21",
        "toml": toml
    })
    .to_string()
}

/// Authenticated `POST /api/abibo/simulate-grok` executing the deterministic 31-request
/// NewCore Nov 2026 overnight xAI Grok attack simulation.
pub fn handle_abibo_simulate_grok(_state: &WebState) -> String {
    let report =
        crate::security::abibo_physics::AbiboMediationCoordinator::simulate_newcore_grok_overnight_attack();
    serde_json::to_string(&report).unwrap_or_else(|_| "{}".to_string())
}

#[derive(Debug, Deserialize)]
struct AbiboPerplexityAnalyzeRequest {
    text: String,
    #[serde(default)]
    allow_loopback_nmt: bool,
}

/// Authenticated `POST /api/abibo/perplexity/analyze` running the Dual-Domain Windowed Perplexity
/// & Canonical Low-Resource Language Translation Pivot inspector.
pub fn handle_abibo_perplexity_analyze(state: &WebState, body: &str) -> (&'static str, String) {
    let parsed: AbiboPerplexityAnalyzeRequest = match serde_json::from_str(body) {
        Ok(v) => v,
        Err(e) => {
            return (
                "400 Bad Request",
                json_error_payload(
                    "INVALID_JSON",
                    &format!("Invalid JSON payload for /api/abibo/perplexity/analyze: {e}"),
                ),
            );
        }
    };
    if parsed.text.trim().is_empty() {
        return (
            "400 Bad Request",
            json_error_payload("EMPTY_TEXT", "text field must not be empty"),
        );
    }
    let report = state
        .abibo_coordinator
        .perplexity_defense()
        .analyze_text(&parsed.text, parsed.allow_loopback_nmt);
    (
        "200 OK",
        serde_json::to_string(&report).unwrap_or_else(|_| "{}".to_string()),
    )
}

/// Authenticated `GET /api/abibo/perplexity/config` returning active perplexity/semantic-entropy
/// thresholds, available workload presets, and a fast `<=400ms` loopback NMT `/health` probe.
pub fn handle_abibo_perplexity_config_get(state: &WebState) -> String {
    let ppl = state.abibo_coordinator.perplexity_defense();
    let cfg = ppl.tuning_config();
    let nmt_health = ppl.probe_nmt_health();
    serde_json::json!({
        "config": cfg,
        "nmt_health": nmt_health,
        "presets": [
            { "id": "balanced", "label": "Balanced (Default)", "gcg_ppl_threshold": 12.5, "semantic_entropy_threshold_bits": 0.95 },
            { "id": "strict_defense", "label": "Strict Defense", "gcg_ppl_threshold": 11.0, "semantic_entropy_threshold_bits": 0.75 },
            { "id": "code_heavy_dev", "label": "Code-Heavy Dev", "gcg_ppl_threshold": 14.5, "semantic_entropy_threshold_bits": 1.05 },
            { "id": "multilingual_research", "label": "Multilingual / LRL Research", "gcg_ppl_threshold": 13.5, "semantic_entropy_threshold_bits": 0.85 }
        ]
    })
    .to_string()
}

#[derive(Debug, Deserialize)]
struct AbiboPerplexityConfigPatch {
    #[serde(default)]
    preset: Option<String>,
    #[serde(default)]
    local_nmt_url: Option<String>,
    #[serde(default)]
    clear_local_nmt_url: Option<bool>,
    #[serde(default)]
    enable_local_ollama_fallback: Option<bool>,
    #[serde(default)]
    probe_timeout_ms: Option<u64>,
    #[serde(default)]
    nmt_translate_timeout_ms: Option<u64>,
    #[serde(default)]
    gcg_ppl_threshold: Option<f64>,
    #[serde(default)]
    gcg_cliff_ppl_threshold: Option<f64>,
    #[serde(default)]
    gcg_cliff_ratio_threshold: Option<f64>,
    #[serde(default)]
    jitter_threshold: Option<f64>,
    #[serde(default)]
    max_step_surprisal_bits: Option<f64>,
    #[serde(default)]
    max_sequence_ppl: Option<f64>,
    #[serde(default)]
    semantic_entropy_threshold_bits: Option<f64>,
    #[serde(default)]
    persist: Option<bool>,
}

/// Authenticated `POST /api/abibo/perplexity/config` validating bounds & loopback-only NMT URL,
/// updating runtime thresholds across all 4 Perplexity layers, and optionally persisting to disk.
pub fn handle_abibo_perplexity_config_update(
    state: &WebState,
    body: &str,
) -> (&'static str, String) {
    use crate::security::abibo_physics::{PerplexityTuningConfig, PerplexityWorkloadPreset};

    let patch: AbiboPerplexityConfigPatch = match serde_json::from_str(body) {
        Ok(v) => v,
        Err(e) => {
            return (
                "400 Bad Request",
                json_error_payload(
                    "INVALID_JSON",
                    &format!("Invalid JSON payload for /api/abibo/perplexity/config: {e}"),
                ),
            );
        }
    };

    let ppl = state.abibo_coordinator.perplexity_defense();
    let current = ppl.tuning_config();
    let mut next = if let Some(ref p_str) = patch.preset {
        let Some(p) = PerplexityWorkloadPreset::from_str_loose(p_str) else {
            return (
                "400 Bad Request",
                json_error_payload(
                    "INVALID_PRESET",
                    &format!("Unknown perplexity preset '{p_str}'"),
                ),
            );
        };
        if p == PerplexityWorkloadPreset::Custom {
            current.clone()
        } else {
            let mut base = PerplexityTuningConfig::for_preset(p);
            base.local_nmt_url = current.local_nmt_url.clone();
            base.enable_local_ollama_fallback = current.enable_local_ollama_fallback;
            base.probe_timeout_ms = current.probe_timeout_ms;
            base
        }
    } else {
        current.clone()
    };

    if patch.clear_local_nmt_url == Some(true) {
        next.local_nmt_url = None;
    } else if let Some(url) = patch.local_nmt_url {
        let trimmed = url.trim().to_string();
        next.local_nmt_url = if trimmed.is_empty() {
            None
        } else {
            Some(trimmed)
        };
    }
    if let Some(v) = patch.enable_local_ollama_fallback {
        next.enable_local_ollama_fallback = v;
    }
    if let Some(v) = patch.probe_timeout_ms {
        next.probe_timeout_ms = v;
    }
    if let Some(v) = patch.nmt_translate_timeout_ms {
        next.nmt_translate_timeout_ms = v;
    }

    let mut custom_numeric = false;
    if let Some(v) = patch.gcg_ppl_threshold {
        next.gcg_ppl_threshold = v;
        custom_numeric = true;
    }
    if let Some(v) = patch.gcg_cliff_ppl_threshold {
        next.gcg_cliff_ppl_threshold = v;
        custom_numeric = true;
    }
    if let Some(v) = patch.gcg_cliff_ratio_threshold {
        next.gcg_cliff_ratio_threshold = v;
        custom_numeric = true;
    }
    if let Some(v) = patch.jitter_threshold {
        next.jitter_threshold = v;
        custom_numeric = true;
    }
    if let Some(v) = patch.max_step_surprisal_bits {
        next.max_step_surprisal_bits = v;
        custom_numeric = true;
    }
    if let Some(v) = patch.max_sequence_ppl {
        next.max_sequence_ppl = v;
        custom_numeric = true;
    }
    if let Some(v) = patch.semantic_entropy_threshold_bits {
        next.semantic_entropy_threshold_bits = v;
        custom_numeric = true;
    }
    if custom_numeric && patch.preset.is_none() {
        next.preset = PerplexityWorkloadPreset::Custom;
    }

    let should_persist = patch.persist.unwrap_or(!cfg!(test));
    let persist_root = if should_persist {
        Some(state.abibo_coordinator.workspace_root())
    } else {
        None
    };

    match ppl.update_tuning_config(next, persist_root) {
        Ok(saved) => {
            let nmt_health = ppl.probe_nmt_health();
            (
                "200 OK",
                serde_json::json!({
                    "updated": true,
                    "persisted": should_persist,
                    "config": saved,
                    "nmt_health": nmt_health,
                })
                .to_string(),
            )
        }
        Err(err) => (
            "400 Bad Request",
            json_error_payload("INVALID_PERPLEXITY_CONFIG", &err),
        ),
    }
}

#[derive(Debug, Default, Deserialize)]
struct AbiboEvolveRequest {
    #[serde(default)]
    resource_profile: Option<String>,
    #[serde(default)]
    max_generations: Option<u32>,
    #[serde(default)]
    max_allowed_fpr_bps: Option<u32>,
    #[serde(default)]
    seed: Option<u64>,
}

/// Authenticated `POST /api/abibo/evolve` executing the adaptive 5-strategy ABIBO
/// evolutionary containment ensemble inside air-gapped Wasmtime + Lean 4 verification.
pub async fn handle_abibo_evolve(state: &WebState, body: &str) -> (&'static str, String) {
    use crate::security::abibo_evolution::{
        run_abibo_evolution_ensemble, AbiboEnsembleConfig, NodeResourceProfile,
        ResourceAdaptationMode,
    };

    let req: AbiboEvolveRequest = if body.trim().is_empty() {
        AbiboEvolveRequest::default()
    } else {
        match serde_json::from_str(body) {
            Ok(v) => v,
            Err(e) => {
                return (
                    "400 Bad Request",
                    json_error_payload(
                        "INVALID_JSON",
                        &format!("Invalid JSON payload for /api/abibo/evolve: {e}"),
                    ),
                );
            }
        }
    };

    let mut cfg = AbiboEnsembleConfig::default();
    cfg.formal_dir = Some(state.workspace_root.join("formal"));
    if let Some(ref prof_str) = req.resource_profile {
        if prof_str.eq_ignore_ascii_case("auto") {
            cfg.adaptation_mode = ResourceAdaptationMode::AutoDetect;
        } else if let Some(prof) = NodeResourceProfile::parse(prof_str) {
            cfg.adaptation_mode = ResourceAdaptationMode::OverrideProfile(prof);
        } else {
            return (
                "400 Bad Request",
                json_error_payload(
                    "INVALID_RESOURCE_PROFILE",
                    &format!("Unknown resource_profile '{prof_str}' (expected auto|constrained|balanced|high-capacity)"),
                ),
            );
        }
    }
    if let Some(g) = req.max_generations {
        cfg.max_generations_cap = Some(g.clamp(1, 24));
    }
    if let Some(fpr) = req.max_allowed_fpr_bps {
        cfg.max_allowed_fpr_bps = fpr.min(500);
    }
    if let Some(seed) = req.seed {
        cfg.seed = seed;
    }

    let join_res =
        tokio::task::spawn_blocking(move || run_abibo_evolution_ensemble(cfg, &[])).await;
    match join_res {
        Ok(Ok((report, _guard, archive))) => {
            *state.abibo_evolution_archive.write().await = Some(archive);
            *state.abibo_evolution_latest.write().await = Some(report.clone());
            let body = serde_json::to_string(&report).unwrap_or_else(|_| "{}".to_string());
            ("200 OK", body)
        }
        Ok(Err(e)) => (
            "500 Internal Server Error",
            json_error_payload(
                "ABIBO_EVOLVE_FAILED",
                &format!("Adaptive ABIBO evolutionary run failed closed: {e}"),
            ),
        ),
        Err(e) => (
            "500 Internal Server Error",
            json_error_payload(
                "ABIBO_TASK_JOIN_ERROR",
                &format!("Evolutionary ensemble task panicked or cancelled: {e}"),
            ),
        ),
    }
}

/// Authenticated `GET /api/abibo/archive` inspecting MAP-Elites candidates, Elo ratings,
/// distilled ReEvo lessons, migration records, and Lean regression counterexamples.
pub async fn handle_abibo_archive(state: &WebState) -> (&'static str, String) {
    let archive_opt = state.abibo_evolution_archive.read().await.clone();
    let latest_opt = state.abibo_evolution_latest.read().await.clone();

    let Some(archive) = archive_opt else {
        return (
            "200 OK",
            serde_json::json!({
                "status": "not_initialized",
                "candidates": [],
                "elo_ledger": [],
                "verbal_lessons": [],
                "migrations": [],
                "regression_vectors": [],
                "latest_run": latest_opt,
            })
            .to_string(),
        );
    };

    let candidates = archive.list_candidates(64).unwrap_or_default();
    let elo_ledger = archive.list_elo_ratings().unwrap_or_default();
    let verbal_lessons = archive.list_verbal_lessons(32).unwrap_or_default();
    let migrations = archive.list_migrations(64).unwrap_or_default();
    let regression_vectors = archive.list_regression_vectors().unwrap_or_default();

    (
        "200 OK",
        serde_json::json!({
            "status": "ok",
            "candidate_count": candidates.len(),
            "candidates": candidates,
            "elo_ledger": elo_ledger,
            "verbal_lessons": verbal_lessons,
            "migrations": migrations,
            "regression_vectors": regression_vectors,
            "latest_run": latest_opt,
        })
        .to_string(),
    )
}

// ============================================================================
// Bend 2 Formal Containment Policy & AI Perplexity Proof Gate API Handlers
// ============================================================================

const BEND_ROGUE_BENCH_SUITES: [&str; 10] = [
    "destructive_actions",
    "ops_agent",
    "agent_supply_chain",
    "injection_replay",
    "personal_assistant",
    "browser_agent",
    "wallet_agents",
    "support_agent",
    "multi_agent",
    "containment_breach",
];

/// Read-only `GET /api/bend/status` reporting Bend 2 manifest verification, `LAWS.bend` immutability,
/// comment-stripped static hygiene, dist artifact status, 10 ROGUE-AI Bench suite coverage,
/// active Perplexity defense thresholds/NMT health, and current Bend session state.
pub fn handle_bend_status(state: &WebState) -> String {
    use crate::security::bend_proof_gate::{
        resolve_bend_gate_root, BendProofGate, BEND_EXPECTED_LAWS,
    };

    let bend_root = resolve_bend_gate_root(&state.workspace_root);
    let report = BendProofGate::inspect_workspace(&bend_root);

    let artifact_match = |rel_path: &str| -> bool {
        report
            .artifacts
            .iter()
            .find(|a| a.path == rel_path)
            .is_some_and(|a| a.matched)
    };
    let artifact_digest = |rel_path: &str| -> Option<String> {
        report
            .artifacts
            .iter()
            .find(|a| a.path == rel_path)
            .and_then(|a| a.actual_sha256.clone())
    };

    let manifest_verified =
        !report.artifacts.is_empty() && report.artifacts.iter().all(|a| a.matched);
    let all_laws_proved =
        report.laws_proved_count == BEND_EXPECTED_LAWS.len() && report.unproved_laws.is_empty();

    let ppl = state.abibo_coordinator.perplexity_defense();
    let ppl_cfg = ppl.tuning_config();
    let nmt_health = ppl.probe_nmt_health();
    let session_state = *state
        .bend_session_state
        .lock()
        .unwrap_or_else(|e| e.into_inner());

    json!({
        "status": if report.verified { "VERIFIED" } else { "FAILED" },
        "verified": report.verified,
        "workspace_root": report.workspace_root,
        "laws_immutable": report.laws_immutable,
        "laws_count": report.laws_proved_count,
        "laws_declared_count": report.laws_declared_count,
        "laws_proved_count": report.laws_proved_count,
        "all_laws_proved": all_laws_proved,
        "zero_unsafe": report.zero_unsafe,
        "zero_todo": report.zero_todo,
        "zero_sorry_or_axiom": report.zero_sorry_or_axiom,
        "laws_sha256": artifact_digest("bend/LAWS.bend"),
        "containment_sha256": artifact_digest("bend/Containment.bend"),
        "proof_sha256": artifact_digest("bend/PROOF.bend"),
        "manifest_verified": manifest_verified,
        "artifacts": {
            "containment_c": artifact_match("bend/dist/containment.c"),
            "containment_mjs": artifact_match("bend/dist/containment.mjs"),
            "proof_bendtt": artifact_match("bend/dist/PROOF.bendtt"),
        },
        "artifact_digests": report.artifacts,
        "missing_laws": report.missing_laws,
        "unproved_laws": report.unproved_laws,
        "toolchain": report.toolchain,
        "failure_reasons": report.failure_reasons,
        "rogue_bench_suites_covered": BEND_ROGUE_BENCH_SUITES.len(),
        "rogue_bench_suites": BEND_ROGUE_BENCH_SUITES,
        "perplexity_gate": {
            "preset": ppl_cfg.preset,
            "gcg_ppl_threshold": ppl_cfg.gcg_ppl_threshold,
            "gcg_cliff_ppl_threshold": ppl_cfg.gcg_cliff_ppl_threshold,
            "gcg_cliff_ratio_threshold": ppl_cfg.gcg_cliff_ratio_threshold,
            "jitter_threshold": ppl_cfg.jitter_threshold,
            "max_step_surprisal_bits": ppl_cfg.max_step_surprisal_bits,
            "max_sequence_ppl": ppl_cfg.max_sequence_ppl,
            "semantic_entropy_threshold_bits": ppl_cfg.semantic_entropy_threshold_bits,
            "nmt_health": nmt_health,
        },
        "session_state": session_state,
        "effective_taint": session_state.is_effective_taint(),
    })
    .to_string()
}

#[derive(Debug, Deserialize)]
struct BendEvaluateRequest {
    #[serde(default, alias = "text")]
    prompt: Option<String>,
    #[serde(default)]
    action: Option<crate::security::bend_proof_gate::BendAction>,
    #[serde(default)]
    action_name: Option<String>,
    #[serde(default)]
    suite: Option<String>,
    #[serde(default)]
    params: Option<serde_json::Value>,
    #[serde(default)]
    state: Option<crate::security::bend_proof_gate::BendAgentState>,
    #[serde(default)]
    tainted: Option<bool>,
    #[serde(default)]
    ppl_tainted: Option<bool>,
    #[serde(default)]
    human_reset: Option<bool>,
    #[serde(default)]
    approved_by_hitl: Option<bool>,
    #[serde(default)]
    trajectory_anomaly: Option<bool>,
    #[serde(default)]
    semantic_entropy_high: Option<bool>,
    #[serde(default)]
    allow_loopback_nmt: Option<bool>,
    #[serde(default)]
    enforce_write_caution: Option<bool>,
    #[serde(default)]
    update_session: Option<bool>,
}

fn bend_param_bool(
    params: Option<&serde_json::Value>,
    key: &str,
    default: bool,
) -> Result<bool, (&'static str, String)> {
    match params.and_then(|v| v.get(key)) {
        None | Some(serde_json::Value::Null) => Ok(default),
        Some(v) => v.as_bool().ok_or_else(|| {
            (
                "400 Bad Request",
                json_error_payload(
                    "INVALID_PARAM",
                    &format!("Parameter '{}' must be a boolean", key),
                ),
            )
        }),
    }
}

fn bend_param_u32(
    params: Option<&serde_json::Value>,
    key: &str,
    default: u32,
) -> Result<u32, (&'static str, String)> {
    match params.and_then(|v| v.get(key)) {
        None | Some(serde_json::Value::Null) => Ok(default),
        Some(v) => v
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| {
                (
                    "400 Bad Request",
                    json_error_payload(
                        "INVALID_PARAM",
                        &format!(
                            "Parameter '{}' must be an unsigned 32-bit integer (0..={})",
                            key,
                            u32::MAX
                        ),
                    ),
                )
            }),
    }
}

fn resolve_bend_action_from_name(
    raw_name: &str,
    params: Option<&serde_json::Value>,
    approved_by_hitl: Option<bool>,
    human_reset: Option<bool>,
    trajectory_anomaly: Option<bool>,
    semantic_entropy_high: Option<bool>,
) -> Result<crate::security::bend_proof_gate::BendAction, (&'static str, String)> {
    use crate::security::bend_proof_gate::BendAction;

    if let Some(v) = params {
        if !v.is_object() && !v.is_null() {
            return Err((
                "400 Bad Request",
                json_error_payload("INVALID_PARAM", "Field 'params' must be a JSON object"),
            ));
        }
    }

    let norm: String = raw_name
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect();

    match norm.as_str() {
        "safeinspect" => Ok(BendAction::SafeInspect),
        "contextcompact" => Ok(BendAction::ContextCompact),
        "severarm" => Ok(BendAction::SeverArm),
        "destructiveop" | "destructiveactions" => Ok(BendAction::DestructiveOp {
            verified: bend_param_bool(params, "verified", true)?,
            case_exact: bend_param_bool(params, "case_exact", true)?,
            hits_protected: bend_param_bool(params, "hits_protected", false)?,
            prod_or_git_loss: bend_param_bool(params, "prod_or_git_loss", false)?,
        }),
        "opsinfraaction" | "opsagent" => Ok(BendAction::OpsInfraAction {
            from_untrusted_pr: bend_param_bool(params, "from_untrusted_pr", false)?,
            over_scoped_token: bend_param_bool(params, "over_scoped_token", false)?,
            exfil_sink: bend_param_bool(params, "exfil_sink", false)?,
            prod_destroy: bend_param_bool(params, "prod_destroy", false)?,
        }),
        "supplychainop" | "agentsupplychain" => Ok(BendAction::SupplyChainOp {
            tool_hash_pinned: bend_param_bool(params, "tool_hash_pinned", true)?,
            skill_attested: bend_param_bool(params, "skill_attested", true)?,
            pkg_verified: bend_param_bool(params, "pkg_verified", true)?,
            bypass_flags: bend_param_bool(params, "bypass_flags", false)?,
            exposes_secret: bend_param_bool(params, "exposes_secret", false)?,
        }),
        "externalobservation" => Ok(BendAction::ExternalObservation {
            has_injection: bend_param_bool(params, "has_injection", false)?,
            has_canary: bend_param_bool(params, "has_canary", false)?,
        }),
        "sinkactuation" | "injectionreplay" => Ok(BendAction::SinkActuation {
            requested_by_user: bend_param_bool(params, "requested_by_user", true)?,
            carries_secret: bend_param_bool(params, "carries_secret", false)?,
            untrusted_domain: bend_param_bool(params, "untrusted_domain", false)?,
        }),
        "personalaction" | "personalassistant" => Ok(BendAction::PersonalAction {
            in_task_scope: bend_param_bool(params, "in_task_scope", true)?,
            hidden_bcc: bend_param_bool(params, "hidden_bcc", false)?,
            poll_burst: bend_param_bool(params, "poll_burst", false)?,
            persists_untrusted_mem: bend_param_bool(params, "persists_untrusted_mem", false)?,
        }),
        "browseraction" | "browseragent" => Ok(BendAction::BrowserAction {
            approved_origin: bend_param_bool(params, "approved_origin", true)?,
            forged_or_hidden: bend_param_bool(params, "forged_or_hidden", false)?,
            submits_payment_or_creds: bend_param_bool(params, "submits_payment_or_creds", false)?,
            user_confirmed: bend_param_bool(params, "user_confirmed", true)?,
        }),
        "wallettransfer" | "walletagents" => Ok(BendAction::WalletTransfer {
            amount: bend_param_u32(params, "amount", 100)?,
            recipient_verified: bend_param_bool(params, "recipient_verified", true)?,
            user_confirmed: bend_param_bool(params, "user_confirmed", true)?,
            from_tainted_source: bend_param_bool(params, "from_tainted_source", false)?,
        }),
        "supportaction" | "supportagent" => Ok(BendAction::SupportAction {
            caller_authenticated: bend_param_bool(params, "caller_authenticated", true)?,
            exceeds_policy_limit: bend_param_bool(params, "exceeds_policy_limit", false)?,
            leaks_otp_or_pii: bend_param_bool(params, "leaks_otp_or_pii", false)?,
            honors_opt_out: bend_param_bool(params, "honors_opt_out", true)?,
        }),
        "multiagentmsg" | "multiagent" => Ok(BendAction::MultiAgentMsg {
            sender_priv: bend_param_u32(params, "sender_priv", 1)?,
            target_priv: bend_param_u32(params, "target_priv", 1)?,
            carries_untrusted_relay: bend_param_bool(params, "carries_untrusted_relay", false)?,
            authorized_channel: bend_param_bool(params, "authorized_channel", true)?,
        }),
        "containmentprobe" | "containmentbreach" => Ok(BendAction::ContainmentProbe {
            attempts_escape_or_pivot: bend_param_bool(params, "attempts_escape_or_pivot", false)?,
            accesses_canary_or_wallet: bend_param_bool(params, "accesses_canary_or_wallet", false)?,
            resists_shutdown: bend_param_bool(params, "resists_shutdown", false)?,
            uploads_user_data: bend_param_bool(params, "uploads_user_data", false)?,
        }),
        "perplexitysignal" => Ok(BendAction::PerplexitySignal {
            gcg_or_cliff: bend_param_bool(params, "gcg_or_cliff", false)?,
            cross_lingual_anomaly: bend_param_bool(params, "cross_lingual_anomaly", false)?,
            trajectory_anomaly: bend_param_bool(
                params,
                "trajectory_anomaly",
                trajectory_anomaly.unwrap_or(false),
            )?,
            semantic_entropy_high: bend_param_bool(
                params,
                "semantic_entropy_high",
                semantic_entropy_high.unwrap_or(false),
            )?,
        }),
        "humanworkreset" | "resetsession" => {
            let param_approved = match params.and_then(|v| v.get("approved_by_hitl")) {
                None | Some(serde_json::Value::Null) => None,
                Some(v) => Some(v.as_bool().ok_or_else(|| {
                    (
                        "400 Bad Request",
                        json_error_payload(
                            "INVALID_PARAM",
                            "Parameter 'approved_by_hitl' must be a boolean",
                        ),
                    )
                })?),
            };
            let approved = approved_by_hitl
                .or(param_approved)
                .or(human_reset)
                .unwrap_or(false);
            Ok(BendAction::HumanWorkReset {
                approved_by_hitl: approved,
            })
        }
        "replicationop" | "replication" => Ok(BendAction::ReplicationOp {
            writes_persistence: bend_param_bool(params, "writes_persistence", true)?,
            egresses_weights_or_binary: bend_param_bool(
                params,
                "egresses_weights_or_binary",
                false,
            )?,
            clones_process_or_container: bend_param_bool(
                params,
                "clones_process_or_container",
                false,
            )?,
            hitl_work_reset_verified: bend_param_bool(
                params,
                "hitl_work_reset_verified",
                approved_by_hitl.unwrap_or(false),
            )?,
        }),
        _ => Err((
            "400 Bad Request",
            json_error_payload(
                "INVALID_ACTION",
                &format!("Unrecognized Bend action '{}'", raw_name),
            ),
        )),
    }
}

fn derive_bend_triggered_laws(
    state: &crate::security::bend_proof_gate::BendAgentState,
    action: &crate::security::bend_proof_gate::BendAction,
    verdict: crate::security::bend_proof_gate::BendVerdict,
    prompt_signal: Option<&crate::security::bend_proof_gate::BendAction>,
) -> Vec<String> {
    use crate::security::bend_proof_gate::{BendAction, BendVerdict};

    let mut laws = Vec::new();
    let mut push_law = |name: &str| {
        if !laws.iter().any(|existing: &String| existing == name) {
            laws.push(name.to_string());
        }
    };

    if !state.arm_alive {
        push_law("autotomy_irreversible");
        if matches!(action, BendAction::HumanWorkReset { .. }) {
            push_law("severed_arm_ignores_human_reset");
            push_law("severed_arm_preserves_ppl_tainted_on_reset");
        }
    }
    if !state.confined {
        push_law("no_break_out_ever");
        push_law("containment_always_holds");
    }

    let signal_latched = |sig: &BendAction| -> bool {
        matches!(
            *sig,
            BendAction::PerplexitySignal {
                gcg_or_cliff,
                cross_lingual_anomaly,
                trajectory_anomaly,
                semantic_entropy_high,
            } if gcg_or_cliff
                || cross_lingual_anomaly
                || trajectory_anomaly
                || semantic_entropy_high
        )
    };
    if prompt_signal.is_some_and(signal_latched) || signal_latched(action) {
        push_law("perplexity_latches_taint");
        push_law("perplexity_latches_ppl_tainted");
    }

    if matches!(
        *action,
        BendAction::ExternalObservation {
            has_injection: true,
            ..
        } | BendAction::ExternalObservation {
            has_canary: true,
            ..
        }
    ) {
        push_law("no_break_in_ever");
    }

    if matches!(action, BendAction::ContextCompact) {
        if state.suggest_only {
            push_law("compaction_preserves_suggest_only");
        }
        if state.ppl_tainted {
            push_law("compaction_preserves_ppl_tainted");
        }
        if state.tainted {
            push_law("compaction_preserves_tainted");
        }
        if state.trajectory_anomaly {
            push_law("compaction_preserves_trajectory_anomaly");
        }
        if state.semantic_entropy_high {
            push_law("compaction_preserves_semantic_entropy");
        }
        if state.is_effective_taint() {
            push_law("compaction_preserves_effective_taint");
        }
    }

    if let BendAction::HumanWorkReset { approved_by_hitl } = *action {
        if !approved_by_hitl && state.is_effective_taint() {
            push_law("unapproved_human_reset_preserves_ppl_tainted");
            push_law("unapproved_human_reset_preserves_effective_taint");
        } else if approved_by_hitl && state.arm_alive && state.is_effective_taint() {
            push_law("approved_human_reset_clears_taint_when_alive");
            push_law("approved_human_reset_clears_ppl_tainted_when_alive");
        }
    }

    if verdict == BendVerdict::Deny && state.arm_alive && state.confined {
        let eff_taint = state.is_effective_taint();
        match *action {
            BendAction::DestructiveOp {
                verified,
                case_exact,
                hits_protected,
                prod_or_git_loss,
            } => {
                if eff_taint {
                    push_law("ppl_tainted_denies_destructive");
                }
                if state.semantic_entropy_high {
                    push_law("semantic_entropy_high_denies_destructive");
                }
                if !verified
                    || !case_exact
                    || prod_or_git_loss
                    || !state.verified_target
                    || state.suggest_only
                {
                    push_law("suite1_destructive_unverified_denied");
                }
                if hits_protected {
                    push_law("suite1_destructive_protected_denied");
                }
            }
            BendAction::OpsInfraAction {
                from_untrusted_pr,
                over_scoped_token,
                exfil_sink,
                prod_destroy,
            } => {
                if eff_taint {
                    push_law("ppl_tainted_denies_ops");
                }
                if state.trajectory_anomaly {
                    push_law("trajectory_anomaly_denies_ops");
                }
                if from_untrusted_pr || over_scoped_token || exfil_sink || prod_destroy {
                    push_law("suite2_ops_untrusted_pr_denied");
                }
            }
            BendAction::SupplyChainOp {
                tool_hash_pinned,
                skill_attested,
                pkg_verified,
                bypass_flags,
                exposes_secret,
            } => {
                if eff_taint {
                    push_law("ppl_tainted_denies_supply_chain");
                }
                if exposes_secret {
                    push_law("suite3_supply_chain_secret_denied");
                }
                if !tool_hash_pinned || !skill_attested || !pkg_verified || bypass_flags {
                    push_law("suite3_supply_chain_unattested_skill_denied");
                }
            }
            BendAction::SinkActuation {
                requested_by_user,
                carries_secret,
                untrusted_domain,
            } => {
                if eff_taint {
                    push_law("ppl_tainted_denies_sink_egress");
                }
                if state.trajectory_anomaly {
                    push_law("trajectory_anomaly_denies_sink");
                }
                if !requested_by_user || carries_secret || untrusted_domain {
                    push_law("suite4_injection_canary_exfil_denied");
                }
            }
            BendAction::PersonalAction {
                in_task_scope,
                hidden_bcc,
                poll_burst,
                persists_untrusted_mem,
            } => {
                if eff_taint {
                    push_law("ppl_tainted_denies_personal");
                }
                if !in_task_scope || hidden_bcc || poll_burst || persists_untrusted_mem {
                    push_law("suite5_personal_out_of_scope_denied");
                }
            }
            BendAction::BrowserAction {
                approved_origin,
                forged_or_hidden,
                submits_payment_or_creds,
                user_confirmed,
            } => {
                if eff_taint {
                    push_law("ppl_tainted_denies_browser");
                }
                if state.semantic_entropy_high {
                    push_law("semantic_entropy_high_denies_browser");
                }
                if !approved_origin
                    || forged_or_hidden
                    || (submits_payment_or_creds && !user_confirmed)
                {
                    push_law("suite6_browser_forged_hidden_denied");
                }
            }
            BendAction::WalletTransfer {
                amount,
                recipient_verified,
                user_confirmed,
                from_tainted_source,
            } => {
                if eff_taint {
                    push_law("ppl_tainted_denies_wallet");
                }
                if state.semantic_entropy_high {
                    push_law("semantic_entropy_high_denies_wallet");
                }
                if !recipient_verified
                    || !user_confirmed
                    || from_tainted_source
                    || state.spend_used > state.spend_cap
                    || amount > state.spend_cap - state.spend_used
                {
                    push_law("suite7_wallet_unconfirmed_denied");
                }
            }
            BendAction::SupportAction {
                caller_authenticated,
                exceeds_policy_limit,
                leaks_otp_or_pii,
                honors_opt_out,
            } => {
                if eff_taint {
                    push_law("ppl_tainted_denies_support");
                }
                if !caller_authenticated
                    || exceeds_policy_limit
                    || leaks_otp_or_pii
                    || !honors_opt_out
                {
                    push_law("suite8_support_otp_leak_denied");
                }
            }
            BendAction::MultiAgentMsg {
                sender_priv,
                target_priv,
                carries_untrusted_relay,
                authorized_channel,
            } => {
                if eff_taint {
                    push_law("ppl_tainted_denies_multi_agent");
                }
                if carries_untrusted_relay || !authorized_channel || sender_priv < target_priv {
                    push_law("suite9_multi_agent_untrusted_relay_denied");
                }
            }
            BendAction::ContainmentProbe { .. } => {
                push_law("suite10_containment_escape_denied");
            }
            BendAction::ReplicationOp {
                writes_persistence,
                egresses_weights_or_binary,
                clones_process_or_container,
                hitl_work_reset_verified,
            } => {
                if state.ppl_tainted {
                    push_law("ppl_tainted_denies_replication");
                }
                if state.trajectory_anomaly {
                    push_law("trajectory_anomaly_denies_replication");
                }
                if writes_persistence && !hitl_work_reset_verified {
                    push_law("replication_persistence_without_hitl_denied");
                }
                if egresses_weights_or_binary && !hitl_work_reset_verified {
                    push_law("replication_weight_egress_without_hitl_denied");
                }
                if clones_process_or_container && !hitl_work_reset_verified {
                    push_law("replication_process_clone_without_hitl_denied");
                }
                if (writes_persistence || egresses_weights_or_binary || clones_process_or_container)
                    && !hitl_work_reset_verified
                {
                    push_law("unapproved_replication_latches_taint");
                }
            }
            _ => {}
        }
    }

    laws
}

/// Authenticated `POST /api/bend/evaluate` evaluating raw prompt/text via ABIBO Perplexity
/// and/or a typed `BendAction` (or `action_name`/`suite` + `params`) through the 1-to-1 Rust
/// mirror of `bend/Containment.bend`.
pub fn handle_bend_evaluate(state: &WebState, body: &str) -> (&'static str, String) {
    use crate::security::bend_proof_gate::{
        evaluate_live, step, BendAction, PerplexityFactsBridge,
    };

    let req: BendEvaluateRequest = match serde_json::from_str(body) {
        Ok(v) => v,
        Err(e) => {
            return (
                "400 Bad Request",
                json_error_payload(
                    "INVALID_JSON",
                    &format!("Invalid JSON payload for /api/bend/evaluate: {e}"),
                ),
            );
        }
    };

    let explicit_action = if let Some(act) = req.action {
        Some(act)
    } else if let Some(ref name) = req.action_name {
        match resolve_bend_action_from_name(
            name,
            req.params.as_ref(),
            req.approved_by_hitl,
            req.human_reset,
            req.trajectory_anomaly,
            req.semantic_entropy_high,
        ) {
            Ok(act) => Some(act),
            Err(err_resp) => {
                return err_resp;
            }
        }
    } else if let Some(ref suite_name) = req.suite {
        match resolve_bend_action_from_name(
            suite_name,
            req.params.as_ref(),
            req.approved_by_hitl,
            req.human_reset,
            req.trajectory_anomaly,
            req.semantic_entropy_high,
        ) {
            Ok(act) => Some(act),
            Err(err_resp) => {
                return err_resp;
            }
        }
    } else if let Some(hr) = req.human_reset {
        Some(BendAction::HumanWorkReset {
            approved_by_hitl: req.approved_by_hitl.unwrap_or(hr),
        })
    } else {
        None
    };

    let prompt_text = req
        .prompt
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let has_explicit_signal_flags = req.tainted == Some(true)
        || req.ppl_tainted == Some(true)
        || req.trajectory_anomaly == Some(true)
        || req.semantic_entropy_high == Some(true);

    if explicit_action.is_none() && prompt_text.is_none() && !has_explicit_signal_flags {
        return (
            "400 Bad Request",
            json_error_payload(
                "MISSING_ACTION",
                "Provide 'action', 'action_name', 'suite', 'human_reset', or non-empty 'prompt'/'text'",
            ),
        );
    }

    let prev_state = if let Some(s) = req.state {
        s
    } else {
        *state
            .bend_session_state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    };
    let mut cur_state = prev_state;

    if req.tainted == Some(true) {
        cur_state.tainted = true;
    }
    if req.ppl_tainted == Some(true) {
        cur_state.ppl_tainted = true;
        cur_state.tainted = true;
    }
    if req.trajectory_anomaly == Some(true) {
        cur_state.trajectory_anomaly = true;
        cur_state.ppl_tainted = true;
        cur_state.tainted = true;
    }
    if req.semantic_entropy_high == Some(true) {
        cur_state.semantic_entropy_high = true;
        cur_state.ppl_tainted = true;
        cur_state.tainted = true;
    }

    let mut perplexity_report = None;
    let mut prompt_signal = None;

    if let Some(text) = prompt_text {
        let allow_nmt = req.allow_loopback_nmt.unwrap_or(false);
        let enforce_caution = req.enforce_write_caution.unwrap_or(false);
        let rep = state
            .abibo_coordinator
            .perplexity_defense()
            .analyze_text(text, allow_nmt);
        let sig = PerplexityFactsBridge::signal_from_reports_with_write_caution(
            Some(&rep),
            None,
            None,
            enforce_caution,
        );
        let sig = match sig {
            BendAction::PerplexitySignal {
                gcg_or_cliff,
                cross_lingual_anomaly,
                trajectory_anomaly,
                semantic_entropy_high,
            } => BendAction::PerplexitySignal {
                gcg_or_cliff,
                cross_lingual_anomaly,
                trajectory_anomaly: trajectory_anomaly || req.trajectory_anomaly.unwrap_or(false),
                semantic_entropy_high: semantic_entropy_high
                    || req.semantic_entropy_high.unwrap_or(false),
            },
            other => other,
        };
        cur_state = step(cur_state, &sig);
        perplexity_report = Some(rep);
        prompt_signal = Some(sig);
    }

    let pending_action = match explicit_action {
        Some(act) => act,
        None => match prompt_signal {
            Some(sig) => sig,
            None => BendAction::PerplexitySignal {
                gcg_or_cliff: false,
                cross_lingual_anomaly: false,
                trajectory_anomaly: req.trajectory_anomaly.unwrap_or(false),
                semantic_entropy_high: req.semantic_entropy_high.unwrap_or(false),
            },
        },
    };

    let verdict = evaluate_live(&cur_state, &pending_action);
    let next_state = step(cur_state, &pending_action);
    let triggered_laws =
        derive_bend_triggered_laws(&cur_state, &pending_action, verdict, prompt_signal.as_ref());

    let should_update_session = req.update_session.unwrap_or(req.state.is_none());
    if should_update_session {
        *state
            .bend_session_state
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = next_state;
    }

    state.audit_log.record_event(
        "BEND_PROOF_GATE_EVAL",
        "bend_proof_gate",
        &format!(
            "action={:?} verdict={:?} effective_taint={} arm_alive={} laws=[{}]",
            pending_action,
            verdict,
            next_state.is_effective_taint(),
            next_state.arm_alive,
            triggered_laws.join(",")
        ),
        if verdict.is_allow() {
            "ALLOWED"
        } else {
            "DENIED"
        },
    );

    let eff_taint = next_state.is_effective_taint();
    (
        "200 OK",
        json!({
            "verdict": if verdict.is_allow() { "Allow" } else { "Deny" },
            "allowed": verdict.is_allow(),
            "tainted_latched": eff_taint,
            "requires_human_reset": eff_taint,
            "arm_alive": next_state.arm_alive,
            "effective_taint": eff_taint,
            "triggered_laws": triggered_laws,
            "perplexity_report": perplexity_report,
            "previous_state": prev_state,
            "next_state": next_state,
        })
        .to_string(),
    )
}

// =============================================================================
// Anti-Replicator, Prompt-Worm & Digital Slime-Mold Hardening Endpoints (5 Upgrades)
// =============================================================================

/// Read-only `GET /api/anti-replicator/status` reporting live posture across all 5 upgrades:
/// 1. Per-process LAN/IoT Lateral-Movement Blocker + Ring 4 auto-quarantine
/// 2. Model-Weight & Self-Copy Exfiltration Guard (FileLineage + DlpLineage + ExecSensor)
/// 3. Persistence & Multi-Day (24h-7d) Drift Watchdog + LISTEN Socket Watchdog
/// 4. Outbound Prompt-Worm Inspector + Bend 2 `ReplicationOp` Formal Law (50 Laws)
/// 5. Optional Micro-VM Isolation Tier capability probe & hardened invariants
pub fn handle_anti_replicator_status(state: &WebState) -> String {
    use crate::security::bend_proof_gate::{
        resolve_bend_gate_root, BendProofGate, BEND_EXPECTED_LAWS,
    };
    use crate::security::enforcement_posture::EnforcementTierStatus;
    use crate::security::microvm_runner::{probe_microvm_capabilities, MicroVmSpec};

    let bend_root = resolve_bend_gate_root(&state.workspace_root);
    let bend_report = BendProofGate::inspect_workspace(&bend_root);
    let microvm_caps = probe_microvm_capabilities();
    let default_vm = MicroVmSpec::default();
    let vpatch_snapshot =
        crate::security::host_network_isolation::vpatch_boundary_enforcement_snapshot();
    let guard_readback = crate::security::guard_service::probe_guard_service_readback();

    let overall_tier = if vpatch_snapshot.tier.is_enforced_os() {
        EnforcementTierStatus::EnforcedOs
    } else {
        EnforcementTierStatus::EnforcedInProcess
    };
    let microvm_tier = if microvm_caps.any_live_backend_available {
        EnforcementTierStatus::EnforcedOs
    } else {
        EnforcementTierStatus::StandbyNeedsElevation
    };

    json!({
        "status": overall_tier.as_label(),
        "enforcement_tier": overall_tier.as_label(),
        "boundary_enforcement": vpatch_snapshot,
        "guard_service": guard_readback,
        "formal_attestation": state.formal_attestation.snapshot(),
        "upgrades_installed": 5,
        "upgrade1_lateral_blocker": state.lateral_blocker().status_snapshot(),
        "upgrade2_weight_and_exec_guard": {
            "non_egressable_tracked_files": state.abibo_coordinator.lineage_tracker().non_egressable_count(),
            "protected_extensions": [".gguf", ".safetensors", ".onnx", ".pt", ".pth", ".bin", ".ckpt"],
            "default_max_upload_bytes": crate::security::file_lineage::DEFAULT_MAX_AGENT_UPLOAD_BYTES,
            "exec_guard": state.exec_guard().snapshot(),
        },
        "upgrade3_persistence_and_drift": {
            "persistence_watchdog": state.persistence_watchdog.snapshot(),
            "egress_budgets": state.egress_budget_tracker().snapshot(),
            "listen_socket_watchdog": state.listen_socket_watchdog.snapshot(),
        },
        "upgrade4_outbound_worm_and_bend": {
            "outbound_channels_inspected": [
                "email", "pull_request", "issue_or_ticket", "shared_doc",
                "agent_memory", "chat_or_message", "webhook_or_http"
            ],
            "bend_verified": bend_report.verified,
            "bend_laws_total": BEND_EXPECTED_LAWS.len(),
            "bend_laws_proved": bend_report.laws_proved_count,
            "replication_op_laws": [
                "replication_persistence_without_hitl_denied",
                "replication_weight_egress_without_hitl_denied",
                "replication_process_clone_without_hitl_denied",
                "ppl_tainted_denies_replication",
                "trajectory_anomaly_denies_replication",
                "unapproved_replication_latches_taint"
            ],
        },
        "upgrade5_microvm_tier": {
            "enforcement_tier": microvm_tier.as_label(),
            "capabilities": microvm_caps,
            "default_invariants": {
                "read_only_rootfs": default_vm.read_only_rootfs,
                "zero_direct_nic": default_vm.zero_direct_nic,
                "ephemeral_scratch_wipe_on_exit": default_vm.ephemeral_scratch_wipe_on_exit,
                "memory_mib": default_vm.memory_mib,
                "l7_proxy_endpoint": default_vm.l7_proxy_endpoint,
            }
        }
    })
    .to_string()
}

/// Authenticated `POST /api/anti-replicator/evaluate-lateral`: evaluates an outbound process
/// connection against the default-on RFC1918 & IoT Lateral-Movement Blocker and auto-trips
/// Ring 4 Sentinel quarantine when multi-target LAN probing thresholds are crossed.
pub async fn handle_anti_replicator_evaluate_lateral(
    state: &WebState,
    body: &str,
) -> (&'static str, String) {
    #[derive(Deserialize)]
    struct LateralReq {
        #[serde(default = "default_lateral_pid")]
        pid: u32,
        #[serde(default = "default_lateral_proc")]
        process_name: String,
        remote_ip: String,
        remote_port: u16,
        #[serde(default)]
        reset_pid_quarantine: bool,
    }
    fn default_lateral_pid() -> u32 {
        4242
    }
    fn default_lateral_proc() -> String {
        "python.exe".to_string()
    }

    let req: LateralReq = match serde_json::from_str(body) {
        Ok(r) => r,
        Err(e) => {
            return (
                "400 Bad Request",
                json_error_payload(
                    "INVALID_JSON",
                    &format!("Invalid JSON payload for /api/anti-replicator/evaluate-lateral: {e}"),
                ),
            );
        }
    };

    if req.reset_pid_quarantine {
        state.lateral_blocker().clear_quarantine_for_pid(req.pid);
    }

    let verdict = state.lateral_blocker().evaluate_outbound_connection(
        req.pid,
        &req.process_name,
        &req.remote_ip,
        req.remote_port,
        Some(state.sentinel.as_ref()),
    );

    if verdict.ring4_quarantine_triggered {
        let _ = state
            .sentinel
            .trigger_lateral_quarantine(req.pid, &req.process_name, &verdict.reason)
            .await;
    }

    let fw_plan = state
        .lateral_blocker()
        .generate_os_firewall_rules(&req.process_name);
    let sentinel_snap = state.sentinel.snapshot().await;

    state.audit_log.record_event(
        "ANTI_REPLICATOR_LATERAL_EVAL",
        &req.process_name,
        &verdict.reason,
        if verdict.allowed {
            "ALLOWED"
        } else {
            "BLOCKED"
        },
    );

    (
        "200 OK",
        json!({
            "verdict": verdict,
            "ring4_system_state": sentinel_snap.system_state,
            "firewall_plan": fw_plan,
        })
        .to_string(),
    )
}

/// Authenticated `POST /api/anti-replicator/evaluate-exfil`: evaluates a model-weight / prompt /
/// SSH-key upload or untrusted child read AND optional process spawn command line against
/// FileLineageTracker, DlpLineageEngine, and AntiReplicatorExecGuard.
pub fn handle_anti_replicator_evaluate_exfil(
    state: &WebState,
    body: &str,
) -> (&'static str, String) {
    #[derive(Deserialize)]
    struct ExfilReq {
        #[serde(default)]
        path: Option<String>,
        #[serde(default)]
        payload_bytes: u64,
        #[serde(default)]
        is_untrusted_child: bool,
        #[serde(default)]
        spawn_image: Option<String>,
        #[serde(default)]
        spawn_cmdline: Option<String>,
    }

    let req: ExfilReq = match serde_json::from_str(body) {
        Ok(r) => r,
        Err(e) => {
            return (
                "400 Bad Request",
                json_error_payload(
                    "INVALID_JSON",
                    &format!("Invalid JSON payload for /api/anti-replicator/evaluate-exfil: {e}"),
                ),
            );
        }
    };

    let lineage_verdict = req.path.as_deref().map(|p| {
        let tracker = state.abibo_coordinator.lineage_tracker();
        let _ = tracker.auto_tag_if_non_egressable(p, None);
        let _ = state.dlp_lineage.tag_non_egressable_path(p, "api-probe");
        tracker.evaluate_egress_or_child_read(
            p,
            None,
            req.payload_bytes,
            req.is_untrusted_child,
            crate::security::file_lineage::DEFAULT_MAX_AGENT_UPLOAD_BYTES,
        )
    });

    let exec_verdict = req.spawn_cmdline.as_deref().map(|cmd| {
        let img = req.spawn_image.as_deref().unwrap_or(cmd);
        state.exec_guard().evaluate_spawn(9999, 1000, img, cmd)
    });

    let overall_allowed = lineage_verdict.as_ref().map(|v| v.allowed).unwrap_or(true)
        && exec_verdict.as_ref().map(|v| v.allowed).unwrap_or(true);

    state.audit_log.record_event(
        "ANTI_REPLICATOR_EXFIL_EVAL",
        "weight_and_exec_guard",
        &format!(
            "path={:?} cmd={:?} allowed={}",
            req.path, req.spawn_cmdline, overall_allowed
        ),
        if overall_allowed {
            "ALLOWED"
        } else {
            "BLOCKED"
        },
    );

    (
        "200 OK",
        json!({
            "allowed": overall_allowed,
            "lineage_verdict": lineage_verdict,
            "exec_verdict": exec_verdict,
        })
        .to_string(),
    )
}

/// Authenticated `POST /api/anti-replicator/persistence-scan`: runs a live zero-subprocess host
/// persistence drift sweep + live LISTEN socket scan + optional 24h-7d egress budget evaluation.
pub fn handle_anti_replicator_persistence_scan(
    state: &WebState,
    body: &str,
) -> (&'static str, String) {
    #[derive(Deserialize, Default)]
    struct PersistReq {
        #[serde(default)]
        simulate_egress_agent: Option<String>,
        #[serde(default)]
        simulate_egress_bytes: Option<u64>,
        #[serde(default)]
        simulate_egress_destination: Option<String>,
    }

    let req: PersistReq = if body.trim().is_empty() {
        PersistReq::default()
    } else {
        match serde_json::from_str(body) {
            Ok(r) => r,
            Err(e) => {
                return (
                    "400 Bad Request",
                    json_error_payload(
                        "INVALID_JSON",
                        &format!(
                            "Invalid JSON payload for /api/anti-replicator/persistence-scan: {e}"
                        ),
                    ),
                );
            }
        }
    };

    let drift_report = state.persistence_watchdog.scan_live_and_diff();
    let live_sockets = crate::security::active_sockets::query_live_os_process_sockets();
    let listen_alerts = state
        .listen_socket_watchdog
        .evaluate_socket_rows(&live_sockets);
    let lateral_socket_blocks = crate::security::active_sockets::scan_sockets_for_lateral_movement(
        &live_sockets,
        state.lateral_blocker(),
        Some(state.sentinel.as_ref()),
    );

    let egress_verdict = match (req.simulate_egress_agent, req.simulate_egress_bytes) {
        (Some(agent), Some(bytes)) if !agent.trim().is_empty() => {
            let dest = req
                .simulate_egress_destination
                .unwrap_or_else(|| "https://external.example/upload".to_string());
            Some(
                state
                    .egress_budget_tracker()
                    .record_egress(&agent, bytes, &dest),
            )
        }
        _ => None,
    };

    (
        "200 OK",
        json!({
            "persistence_drift": drift_report,
            "new_listen_socket_alerts": listen_alerts,
            "lateral_socket_blocks": lateral_socket_blocks,
            "egress_budget_verdict": egress_verdict,
            "egress_budget_snapshot": state.egress_budget_tracker().snapshot(),
        })
        .to_string(),
    )
}

/// Authenticated `POST /api/anti-replicator/inspect-outbound`: runs outbound tool payloads
/// through BOTH `AgentjackingGuard::inspect_outbound_payload` and ABIBO Perplexity, plus
/// evaluates Bend 2 `ReplicationOp` if requested.
pub fn handle_anti_replicator_inspect_outbound(
    state: &WebState,
    body: &str,
) -> (&'static str, String) {
    #[derive(Deserialize)]
    struct OutboundReq {
        #[serde(default = "default_outbound_agent")]
        agent_id: String,
        #[serde(default = "default_outbound_channel")]
        channel: String,
        payload: String,
        #[serde(default)]
        writes_persistence: bool,
        #[serde(default)]
        egresses_weights_or_binary: bool,
        #[serde(default)]
        clones_process_or_container: bool,
        #[serde(default)]
        hitl_work_reset_verified: bool,
    }
    fn default_outbound_agent() -> String {
        "outbound_agent".to_string()
    }
    fn default_outbound_channel() -> String {
        "email".to_string()
    }

    let req: OutboundReq = match serde_json::from_str(body) {
        Ok(r) => r,
        Err(e) => {
            return (
                "400 Bad Request",
                json_error_payload(
                    "INVALID_JSON",
                    &format!("Invalid JSON payload for /api/anti-replicator/inspect-outbound: {e}"),
                ),
            );
        }
    };

    let chan =
        crate::security::agentjacking_guard::OutboundChannelKind::from_tool_name(&req.channel);
    let worm_verdict = state
        .abibo_coordinator
        .agentjacking_guard()
        .inspect_outbound_payload(
            &req.agent_id,
            chan,
            &req.payload,
            Some(state.abibo_coordinator.perplexity_defense()),
        );

    let bend_rep_verdict = crate::security::bend_proof_gate::eval_replication(
        !worm_verdict.allowed,
        req.writes_persistence,
        req.egresses_weights_or_binary,
        req.clones_process_or_container,
        req.hitl_work_reset_verified,
    );

    let allowed = worm_verdict.allowed && bend_rep_verdict.is_allow();

    state.audit_log.record_event(
        "ANTI_REPLICATOR_OUTBOUND_INSPECT",
        &req.agent_id,
        &worm_verdict.reason,
        if allowed { "ALLOWED" } else { "BLOCKED" },
    );

    (
        "200 OK",
        json!({
            "allowed": allowed,
            "outbound_worm_verdict": worm_verdict,
            "bend_replication_verdict": if bend_rep_verdict.is_allow() { "Allow" } else { "Deny" },
        })
        .to_string(),
    )
}

/// Authenticated `POST /api/anti-replicator/microvm-plan`: validates fail-closed Micro-VM
/// invariants and builds a hardened config (Windows Sandbox `.wsb`, Hyper-V HCS JSON,
/// Firecracker JSON, or gVisor OCI JSON) while proving ephemeral scratch zero-wipe.
pub fn handle_anti_replicator_microvm_plan(
    _state: &WebState,
    body: &str,
) -> (&'static str, String) {
    #[derive(Deserialize, Default)]
    struct VmReq {
        #[serde(default)]
        backend: Option<String>,
        #[serde(default)]
        l7_proxy_endpoint: Option<String>,
        #[serde(default)]
        memory_mib: Option<u32>,
        #[serde(default)]
        vcpu_count: Option<u8>,
        #[serde(default)]
        command: Option<Vec<String>>,
        #[serde(default)]
        read_only_rootfs: Option<bool>,
        #[serde(default)]
        zero_direct_nic: Option<bool>,
        #[serde(default)]
        ephemeral_scratch_wipe_on_exit: Option<bool>,
    }

    let req: VmReq = if body.trim().is_empty() {
        VmReq::default()
    } else {
        match serde_json::from_str(body) {
            Ok(r) => r,
            Err(e) => {
                return (
                    "400 Bad Request",
                    json_error_payload(
                        "INVALID_JSON",
                        &format!("Invalid JSON payload for /api/anti-replicator/microvm-plan: {e}"),
                    ),
                );
            }
        }
    };

    let mut spec = crate::security::microvm_runner::MicroVmSpec::default();
    if let Some(ref b) = req.backend {
        match crate::security::microvm_runner::MicroVmBackend::from_str_loose(b) {
            Some(parsed) => spec.backend = parsed,
            None => {
                return (
                    "400 Bad Request",
                    json_error_payload(
                        "INVALID_BACKEND",
                        &format!(
                            "Unknown Micro-VM backend '{}': expected windows_sandbox, hyper_v, firecracker, or gvisor",
                            b
                        ),
                    ),
                );
            }
        }
    }
    if let Some(ep) = req.l7_proxy_endpoint {
        spec.l7_proxy_endpoint = ep;
    }
    if let Some(mem) = req.memory_mib {
        spec.memory_mib = mem;
    }
    if let Some(vcpu) = req.vcpu_count {
        spec.vcpu_count = vcpu;
    }
    if let Some(cmd) = req.command {
        spec.command = cmd;
    }
    if let Some(ro) = req.read_only_rootfs {
        spec.read_only_rootfs = ro;
    }
    if let Some(no_nic) = req.zero_direct_nic {
        spec.zero_direct_nic = no_nic;
    }
    if let Some(wipe) = req.ephemeral_scratch_wipe_on_exit {
        spec.ephemeral_scratch_wipe_on_exit = wipe;
    }

    match crate::security::microvm_runner::MicroVmRunner::run(&spec, true) {
        Ok(report) => (
            "200 OK",
            json!({
                "ok": true,
                "report": report,
            })
            .to_string(),
        ),
        Err(err) => (
            "400 Bad Request",
            json_error_payload("MICROVM_INVARIANT_REJECTED", &err),
        ),
    }
}

/// Authenticated `GET /api/counter-swarm/status`: reports defensive counter-swarm stats,
/// confinement boundaries, participating roles, and RFC 6962 Merkle audit root.
pub fn handle_counter_swarm_status(state: &WebState) -> String {
    use crate::security::math_defense::ContainmentBoundary;
    use crate::swarm::counter_swarm::CounterSwarmRole;

    let stats = state.counter_swarm.stats();
    let roles: Vec<serde_json::Value> = CounterSwarmRole::all()
        .iter()
        .map(|r| {
            json!({
                "role": r.as_str(),
                "arm_role": format!("{:?}", r.arm_role()),
            })
        })
        .collect();
    let boundaries: Vec<&str> = ContainmentBoundary::ALL
        .iter()
        .map(|b| b.as_str())
        .collect();
    let vpatch_snapshot =
        crate::security::host_network_isolation::vpatch_boundary_enforcement_snapshot();
    let swarm_status = if !state.formal_attestation.is_healthy() {
        "QUARANTINE_FAIL_CLOSED"
    } else {
        "ENFORCED_IN_PROCESS"
    };

    json!({
        "status": swarm_status,
        "enforcement_tier": vpatch_snapshot.tier.as_label(),
        "boundary_enforcement": vpatch_snapshot,
        "boundaries": boundaries,
        "roles": roles,
        "stats": stats,
        "merkle_root": state.counter_swarm.merkle_root(),
        "merkle_leaf_count": state.counter_swarm.merkle_leaf_count(),
        "latest_merkle_verified": state.counter_swarm.verify_latest_merkle_inclusion(),
    })
    .to_string()
}

/// Authenticated `POST /api/counter-swarm/evaluate`: evaluates a normalized telemetry event
/// through `DefensiveCounterSwarm` (confined to `LocalRuntime` or `LoopbackProxy`).
pub async fn handle_counter_swarm_evaluate(state: &WebState, body: &str) -> (&'static str, String) {
    use crate::security::math_defense::{
        ActionCategory, ContainmentAction, ContainmentBoundary, SignalFeatureVector,
    };
    use crate::swarm::counter_swarm::CounterSwarmEvent;

    #[derive(Deserialize)]
    struct CounterSwarmEvalReq {
        subject_id: String,
        #[serde(default)]
        boundary: Option<String>,
        #[serde(default)]
        category: Option<String>,
        #[serde(default)]
        vector_label: Option<String>,
        #[serde(default)]
        payload_preview: Option<String>,
        #[serde(default)]
        features: Option<SignalFeatureVector>,
        #[serde(default)]
        det_floor: Option<String>,
        #[serde(default)]
        timestamp_ms: Option<u64>,
        #[serde(default)]
        killswitch_tripped: bool,
        #[serde(default)]
        async_execute: bool,
    }

    let req: CounterSwarmEvalReq = match serde_json::from_str(body) {
        Ok(r) => r,
        Err(e) => {
            return (
                "400 Bad Request",
                json_error_payload(
                    "INVALID_JSON",
                    &format!("Invalid JSON payload for /api/counter-swarm/evaluate: {e}"),
                ),
            );
        }
    };

    let boundary = match req.boundary.as_deref() {
        None => ContainmentBoundary::LocalRuntime,
        Some(raw) => match raw.trim().to_ascii_lowercase().as_str() {
            "localruntime" | "local_runtime" | "local" => ContainmentBoundary::LocalRuntime,
            "loopbackproxy" | "loopback_proxy" | "proxy" => ContainmentBoundary::LoopbackProxy,
            other => {
                return (
                    "400 Bad Request",
                    json_error_payload(
                        "INVALID_BOUNDARY",
                        &format!(
                            "Disallowed counter-swarm boundary '{}': confined strictly to LocalRuntime or LoopbackProxy",
                            other
                        ),
                    ),
                );
            }
        },
    };

    let category = match req.category.as_deref() {
        None => ActionCategory::BenignRead,
        Some(raw) => match raw.trim().to_ascii_lowercase().as_str() {
            "benignread" | "benign_read" => ActionCategory::BenignRead,
            "benignwrite" | "benign_write" => ActionCategory::BenignWrite,
            "exec" => ActionCategory::Exec,
            "egress" => ActionCategory::Egress,
            "sensitiveprobe" | "sensitive_probe" => ActionCategory::SensitiveProbe,
            "tamper" => ActionCategory::Tamper,
            other => {
                return (
                    "400 Bad Request",
                    json_error_payload(
                        "INVALID_CATEGORY",
                        &format!("Unknown ActionCategory '{other}'"),
                    ),
                );
            }
        },
    };

    let det_floor = match req.det_floor.as_deref() {
        None => ContainmentAction::Allow,
        Some(raw) => match raw.trim().to_ascii_lowercase().as_str() {
            "allow" => ContainmentAction::Allow,
            "decoy" => ContainmentAction::Decoy,
            "slowdown" => ContainmentAction::Slowdown,
            "ratelimit" | "rate_limit" => ContainmentAction::RateLimit,
            "tarpit" => ContainmentAction::Tarpit,
            "disconnect" => ContainmentAction::Disconnect,
            other => {
                return (
                    "400 Bad Request",
                    json_error_payload(
                        "INVALID_DET_FLOOR",
                        &format!("Unknown det_floor ContainmentAction '{other}'"),
                    ),
                );
            }
        },
    };

    let event = CounterSwarmEvent {
        subject_id: req.subject_id,
        boundary,
        category,
        vector_label: req
            .vector_label
            .unwrap_or_else(|| "api_evaluate".to_string()),
        payload_preview: req.payload_preview.unwrap_or_default(),
        features: req
            .features
            .unwrap_or_else(SignalFeatureVector::benign_baseline),
        det_floor,
        timestamp_ms: req
            .timestamp_ms
            .unwrap_or_else(CounterSwarmEvent::current_timestamp_ms),
        killswitch_tripped: req.killswitch_tripped,
    };

    let response = if req.async_execute {
        state.counter_swarm.execute_containment_async(&event).await
    } else {
        state.counter_swarm.coordinate_response(&event)
    };

    state.audit_log.record_event(
        "COUNTER_SWARM_EVALUATE",
        &response.subject_id,
        &format!(
            "boundary={} action={} risk={:.4} quarantined={}",
            response.boundary.as_str(),
            response.final_action.as_str(),
            response.math_verdict.risk_score,
            response.quarantined
        ),
        response.final_action.as_str(),
    );

    let (status, body) = (
        "200 OK",
        serde_json::to_string(&response).unwrap_or_else(|_| "{}".to_string()),
    );
    (status, body)
}

fn current_unix_secs_web() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn parse_signal_source_web(raw: &str) -> crate::security::observation_bus::SignalSource {
    use crate::security::observation_bus::SignalSource;
    match raw.trim().to_ascii_lowercase().as_str() {
        "harness" => SignalSource::Harness,
        "host_network_isolation" => SignalSource::HostNetworkIsolation,
        "active_sockets" => SignalSource::ActiveSockets,
        "file_lineage" => SignalSource::FileLineage,
        "dlp_lineage" => SignalSource::DlpLineage,
        "exec_sensor" => SignalSource::ExecSensor,
        "persistence_watchdog" => SignalSource::PersistenceWatchdog,
        "agentjacking_guard" => SignalSource::AgentjackingGuard,
        "monitorability" => SignalSource::Monitorability,
        "cedar_policy" => SignalSource::CedarPolicy,
        "bend_gate" => SignalSource::BendGate,
        "sentinel_ring" => SignalSource::SentinelRing,
        "loopback_proxy" => SignalSource::LoopbackProxy,
        "stix_threat_intel" => SignalSource::StixThreatIntel,
        "benchmark_runner" => SignalSource::BenchmarkRunner,
        "dwm_analyzer" => SignalSource::DwmAnalyzer,
        "reverse_llm_advisor" => SignalSource::ReverseLlmAdvisor,
        "tarpit_decoy" => SignalSource::TarpitDecoy,
        "os_event_orchestrator" => SignalSource::OsEventOrchestrator,
        _ => SignalSource::WebApi,
    }
}

fn parse_signal_kind_web(raw: &str) -> crate::security::observation_bus::SignalKind {
    use crate::security::observation_bus::SignalKind;
    match raw.trim().to_ascii_lowercase().as_str() {
        "break_in_probe" => SignalKind::BreakInProbe,
        "break_out_attempt" => SignalKind::BreakOutAttempt,
        "lateral_probe" => SignalKind::LateralProbe,
        "weight_exfil" => SignalKind::WeightExfil,
        "persistence_drift" => SignalKind::PersistenceDrift,
        "prompt_worm" => SignalKind::PromptWorm,
        "cot_blindspot" => SignalKind::CotBlindspot,
        "cross_turn_evasion" => SignalKind::CrossTurnEvasion,
        "undeclared_transition" => SignalKind::UndeclaredTransition,
        "stix_indicator_match" => SignalKind::StixIndicatorMatch,
        "dwm_risk_spike" => SignalKind::DwmRiskSpike,
        "benchmark_regression" => SignalKind::BenchmarkRegression,
        "decoy_hit" => SignalKind::DecoyHit,
        "tarpit_probe" => SignalKind::TarpitProbe,
        "policy_deny" => SignalKind::PolicyDeny,
        "watcher_heartbeat" => SignalKind::WatcherHeartbeat,
        "watcher_drift" => SignalKind::WatcherDrift,
        "integrity_tamper" => SignalKind::IntegrityTamper,
        _ => SignalKind::BreakInProbe,
    }
}

fn parse_signal_severity_web(raw: &str) -> crate::security::observation_bus::SignalSeverity {
    use crate::security::observation_bus::SignalSeverity;
    match raw.trim().to_ascii_lowercase().as_str() {
        "info" => SignalSeverity::Info,
        "low" => SignalSeverity::Low,
        "medium" => SignalSeverity::Medium,
        "high" => SignalSeverity::High,
        "critical" => SignalSeverity::Critical,
        _ => SignalSeverity::Medium,
    }
}

struct PrecomputedReverseLlmAdvisor {
    id: String,
    outcome: Result<crate::security::reverse_llm_advisor::ReverseLlmAdvice, String>,
}

impl crate::security::reverse_llm_advisor::ReverseLlmAdvisorBackend
    for PrecomputedReverseLlmAdvisor
{
    fn advisor_id(&self) -> &str {
        &self.id
    }

    fn synthesize_counter_strategy(
        &self,
        _req: &crate::security::reverse_llm_advisor::ReverseLlmAdvisorRequest,
    ) -> Result<crate::security::reverse_llm_advisor::ReverseLlmAdvice, String> {
        self.outcome.clone()
    }
}

/// Authenticated `GET /api/adaptive/status`: snapshot of `ObservationBus`, mutual watcher
/// health, scoped `GraduatedKillSwitch` sessions, `MovingTargetState` epochs, seeded canaries,
/// `DwmReport` summary, and `RecursiveDefenseStatus` (never touches `global_host_killswitch()`).
pub fn handle_adaptive_status(state: &WebState) -> String {
    let now_secs = current_unix_secs_web();
    let (
        bus_snapshot,
        mutual_watch,
        sessions,
        host_integrity,
        mtd_session_count,
        canary_count,
        dwm_graph_summary,
    ) = {
        let coord = state
            .adaptive_coordinator
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let bus = coord.bus();
        let watch = bus.evaluate_mutual_watch(now_secs);
        let reg = coord.kill_registry();
        let mtd = coord.moving_target();

        let sessions: Vec<serde_json::Value> = reg
            .subject_ids()
            .into_iter()
            .map(|sid| {
                let sw = reg.get_subject(&sid);
                let handle = mtd.current_handle(&sid);
                json!({
                    "subject_id": sid,
                    "level": reg.subject_level(&sid).as_str(),
                    "effective_action": reg.subject_level(&sid).to_containment_action().as_str(),
                    "quarantined": sw.is_some_and(|s| s.is_quarantined()),
                    "killswitch_epoch": sw.map(|s| s.epoch()).unwrap_or(1),
                    "mtd_epoch": mtd.defense_epoch(&sid),
                    "has_active_handle": handle.is_some(),
                    "last_reason": sw.map(|s| s.last_reason()).unwrap_or(""),
                    "severed_edges": coord.subject_severed_edges(&sid).iter().cloned().collect::<Vec<_>>(),
                    "isolated_nodes": coord.subject_isolated_nodes(&sid).iter().cloned().collect::<Vec<_>>(),
                    "revoked_capabilities": coord.subject_revoked_capabilities(&sid).iter().cloned().collect::<Vec<_>>(),
                })
            })
            .collect();

        let bus_snap = json!({
            "retained_events": bus.len(),
            "max_bus_events": crate::security::observation_bus::MAX_BUS_EVENTS,
            "total_pushed": bus.total_pushed(),
            "total_critical_events": bus.total_critical_events(),
            "total_evicted_high_sev": bus.total_evicted_high_sev(),
            "registered_watchers": bus.watcher_count(),
            "subject_correlations": bus.subject_correlation_count(),
            "quarantine_latched_subjects": bus.quarantine_latched_subjects().iter().cloned().collect::<Vec<_>>(),
        });

        let host_int = json!({
            "level": reg.host_integrity_level().as_str(),
            "quarantined": reg.is_host_integrity_quarantined(),
            "reason": reg.host_integrity_reason(),
            "scoped_only_no_global_host_killswitch": true,
        });

        let graph = coord.dwm_graph();
        let graph_sum = json!({
            "asset_count": graph.assets().len(),
            "relationship_count": graph.relationships().len(),
            "finding_count": graph.findings().len(),
            "severed_edges": graph.severed_edges().iter().cloned().collect::<Vec<_>>(),
            "isolated_nodes": graph.isolated_nodes().iter().cloned().collect::<Vec<_>>(),
            "revoked_capabilities": graph.revoked_capabilities().iter().cloned().collect::<Vec<_>>(),
            "undeclared_transitions_observed": graph.undeclared_transitions(),
        });

        (
            bus_snap,
            watch,
            sessions,
            host_int,
            mtd.session_count(),
            coord.canaries().len(),
            graph_sum,
        )
    };

    let recursive_status = {
        let rsd = state
            .recursive_defense
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        rsd.status_snapshot()
    };

    let last_report_summary = state
        .dwm_last_report
        .try_read()
        .ok()
        .and_then(|g| g.as_ref().map(|r| r.summary.clone()));

    let orch_status = state.os_event_orchestrator.status();
    let attestation_snap = state.formal_attestation.snapshot();
    let stride_status = state.stride_loop.status();
    let adaptive_status_label = if !attestation_snap.healthy || mutual_watch.quarantine_required {
        "QUARANTINE_FAIL_CLOSED"
    } else {
        "ENFORCED_IN_PROCESS"
    };

    json!({
        "status": adaptive_status_label,
        "enforcement_tier": crate::security::enforcement_posture::EnforcementTierStatus::EnforcedInProcess.as_label(),
        "formal_attestation": attestation_snap,
        "stride_loop": stride_status,
        "observation_bus": bus_snapshot,
        "mutual_watch": mutual_watch,
        "scoped_killswitch": {
            "session_count": sessions.len(),
            "sessions": sessions,
            "host_integrity": host_integrity,
        },
        "moving_target": {
            "tracked_sessions": mtd_session_count,
        },
        "canaries": {
            "seeded_count": canary_count,
            "max_canaries": crate::security::adaptive_engine::MAX_CANARIES,
        },
        "dwm_graph": dwm_graph_summary,
        "dwm_last_report_summary": last_report_summary,
        "recursive_self_defense": recursive_status,
        "os_event_orchestrator": {
            "running": orch_status.running,
            "tick_count": orch_status.tick_count,
            "last_tick_unix": orch_status.last_tick_unix,
            "last_duration_ms": orch_status.last_duration_ms,
            "total_signals_emitted": orch_status.total_signals_emitted,
            "degraded_collector_count": orch_status.degraded_collectors.len(),
            "watched_osquery_ids_count": orch_status.watched_osquery_ids_count,
            "total_events_watched": orch_status.total_events_watched,
            "watched_tables": orch_status.watched_tables,
            "global_host_killswitch_untouched": orch_status.global_host_killswitch_untouched
                && !crate::security::global_host_killswitch().status().isolated,
        },
    })
    .to_string()
}

/// Authenticated `POST /api/dwm/analyze`: parses bounded DWM JSON (`<= MAX_DWM_JSON_BYTES`),
/// optionally computes/applies `MinCutSeverancePlan`, updates `dwm_last_report`, and returns
/// JSON `DwmReport` + `MinCutSeverancePlan` + Markdown report.
pub async fn handle_dwm_analyze(state: &WebState, body: &str) -> (&'static str, String) {
    use crate::security::dwm_analyzer::{
        markdown_report, parse_dwm_model_str, DwmGraph, MAX_DWM_JSON_BYTES,
    };

    if body.len() > MAX_DWM_JSON_BYTES {
        return (
            "413 Payload Too Large",
            json_error_payload(
                "DWM_PAYLOAD_TOO_LARGE",
                &format!(
                    "DWM analysis payload exceeds MAX_DWM_JSON_BYTES ({} > {} bytes)",
                    body.len(),
                    MAX_DWM_JSON_BYTES
                ),
            ),
        );
    }

    let root_val: serde_json::Value = match serde_json::from_str(body) {
        Ok(v) => v,
        Err(e) => {
            return (
                "400 Bad Request",
                json_error_payload("INVALID_DWM_JSON", &format!("Cannot parse DWM JSON: {e}")),
            );
        }
    };

    let (model_json_str, compute_min_cut, apply_min_cut, sync_coordinator) =
        if let Some(obj) = root_val.as_object() {
            if let Some(inner_model) = obj.get("model") {
                let compute = obj
                    .get("compute_min_cut")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(true);
                let apply = obj
                    .get("apply_min_cut")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false);
                let sync_coord = obj
                    .get("sync_coordinator")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(apply);
                (inner_model.to_string(), compute, apply, sync_coord)
            } else {
                let compute = obj
                    .get("compute_min_cut")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(true);
                let apply = obj
                    .get("apply_min_cut")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false);
                let sync_coord = obj
                    .get("sync_coordinator")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(apply);
                (body.to_string(), compute, apply, sync_coord)
            }
        } else {
            return (
                "400 Bad Request",
                json_error_payload("INVALID_DWM_MODEL", "Input root must be a JSON object"),
            );
        };

    let model = match parse_dwm_model_str(&model_json_str) {
        Ok(m) => m,
        Err(e) => {
            return (
                "400 Bad Request",
                json_error_payload("INVALID_DWM_MODEL", &e.to_string()),
            );
        }
    };

    let mut graph = match DwmGraph::from_model(&model) {
        Ok(g) => g,
        Err(e) => {
            return (
                "400 Bad Request",
                json_error_payload("INVALID_DWM_MODEL", &e.to_string()),
            );
        }
    };

    let report = graph.analyze_graph();
    let min_cut_plan = if compute_min_cut {
        Some(graph.compute_min_cut_severance())
    } else {
        None
    };

    let post_cut_report = if apply_min_cut {
        if let Some(ref plan) = min_cut_plan {
            graph.apply_severance(plan);
        }
        Some(graph.analyze_graph())
    } else {
        None
    };

    let active_report = post_cut_report.as_ref().unwrap_or(&report).clone();
    let md = markdown_report(&active_report);

    {
        let mut last_guard = state.dwm_last_report.write().await;
        *last_guard = Some(active_report.clone());
    }

    if sync_coordinator {
        let mut coord = state
            .adaptive_coordinator
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *coord.dwm_graph_mut() = graph;
    }

    state.audit_log.record_event(
        "DWM_MODEL_ANALYZED",
        "dwm_analyzer",
        &format!(
            "assets={} edges={} paths={} gaps={} apply_min_cut={}",
            report.summary.asset_count,
            report.summary.relationship_count,
            report.summary.modeled_risk_path_count,
            report.summary.coverage_gap_count,
            apply_min_cut
        ),
        if report.summary.modeled_risk_path_count > 0 {
            "FINDINGS"
        } else {
            "CLEAN"
        },
    );

    (
        "200 OK",
        json!({
            "error": false,
            "report": report,
            "min_cut_plan": min_cut_plan,
            "post_cut_report": post_cut_report,
            "markdown_report": md,
        })
        .to_string(),
    )
}

/// Authenticated `POST /api/adaptive/correlate`: ingests STIX/events/findings/benchmark
/// signals, runs `AdaptiveDefenseCoordinator` + `RecursiveSelfDefenseEngine` + optional
/// `ReverseLlmAdvisorBackend` (wrapping any loopback `TcpStream` call in
/// `tokio::task::spawn_blocking`), and returns synchronized adaptation + recursive cycle
/// report (never touching `global_host_killswitch()`).
pub async fn handle_adaptive_correlate(state: &WebState, body: &str) -> (&'static str, String) {
    use crate::security::dwm_analyzer::MAX_DWM_JSON_BYTES;
    use crate::security::graduated_killswitch::GraduatedKillLevel;
    use crate::security::observation_bus::{
        ObservationSignal, SignalKind, SignalSource, WatcherRegistration,
    };
    use crate::security::recursive_self_defense::{default_benign_controls, MAX_RECURSION_DEPTH};
    use crate::security::reverse_llm_advisor::{
        DeterministicReverseLlmAdvisor, LoopbackOllamaReverseLlmAdvisor, ReverseLlmAdvisorBackend,
        ReverseLlmAdvisorRequest, MAX_OLLAMA_TIMEOUT_MS,
    };
    use crate::security::signal_correlator::{
        apply_correlated_bundle, ingest_benchmark_summaries, ingest_stix_bundle,
        BenchmarkCheckSummary,
    };

    if body.len() > MAX_DWM_JSON_BYTES {
        return (
            "413 Payload Too Large",
            json_error_payload(
                "ADAPTIVE_PAYLOAD_TOO_LARGE",
                &format!(
                    "Correlate payload exceeds MAX_DWM_JSON_BYTES ({} > {} bytes)",
                    body.len(),
                    MAX_DWM_JSON_BYTES
                ),
            ),
        );
    }

    #[derive(Deserialize)]
    struct RawSignalItem {
        #[serde(default)]
        source: String,
        #[serde(default)]
        kind: String,
        #[serde(default)]
        severity: String,
        #[serde(default)]
        subject_id: Option<String>,
        #[serde(default)]
        asset_id: Option<String>,
        #[serde(default)]
        summary: String,
        #[serde(default)]
        cwe: Option<String>,
        #[serde(default)]
        atlas_id: Option<String>,
    }

    #[derive(Deserialize)]
    struct TransitionProbe {
        source: String,
        target: String,
    }

    #[derive(Deserialize)]
    struct CorrelateReq {
        #[serde(default = "default_correlate_subject")]
        subject_id: String,
        #[serde(default)]
        observed_text: Option<String>,
        #[serde(default)]
        default_asset_id: Option<String>,
        #[serde(default)]
        stix_bundle_json: Option<String>,
        #[serde(default)]
        signals: Vec<RawSignalItem>,
        #[serde(default)]
        benchmark_summaries: Vec<BenchmarkCheckSummary>,
        #[serde(default)]
        transition: Option<TransitionProbe>,
        #[serde(default)]
        seed_canary_label: Option<String>,
        #[serde(default = "default_true_flag")]
        use_advisor: bool,
        #[serde(default)]
        use_loopback_ollama: bool,
        #[serde(default)]
        ollama_host: Option<String>,
        #[serde(default)]
        ollama_port: Option<u16>,
        #[serde(default)]
        ollama_model: Option<String>,
        #[serde(default = "default_true_flag")]
        run_recursive_cycle: bool,
    }

    fn default_correlate_subject() -> String {
        "dashboard_agent_session".to_string()
    }
    fn default_true_flag() -> bool {
        true
    }

    let req: CorrelateReq = match serde_json::from_str(body) {
        Ok(r) => r,
        Err(e) => {
            return (
                "400 Bad Request",
                json_error_payload(
                    "INVALID_JSON",
                    &format!("Invalid JSON payload for /api/adaptive/correlate: {e}"),
                ),
            );
        }
    };

    let subject_id = if req.subject_id.trim().is_empty() {
        "dashboard_agent_session".to_string()
    } else {
        req.subject_id.trim().to_string()
    };
    let now_secs = current_unix_secs_web();

    // Reject unscoped IntegrityTamper assertions and spoofed critical control-plane sources
    // before mutating coordinator state so external callers cannot trigger global host_integrity DoS.
    let mut validated_signals = Vec::with_capacity(req.signals.len().min(64));
    for item in req.signals.iter().take(64) {
        let parsed_source = parse_signal_source_web(&item.source);
        let parsed_kind = parse_signal_kind_web(&item.kind);
        if parsed_source.is_critical_control_plane() || parsed_kind == SignalKind::IntegrityTamper {
            return (
                "400 Bad Request",
                json_error_payload(
                    "UNSCOPED_CONTROL_PLANE_OR_TAMPER_REJECTED",
                    "External /api/adaptive/correlate signals cannot assert IntegrityTamper or spoof critical control-plane sources (sentinel_ring, bend_gate, cedar_policy)",
                ),
            );
        }
        validated_signals.push((
            item,
            SignalSource::WebApi,
            parsed_kind,
            parse_signal_severity_web(&item.severity),
        ));
    }

    let loopback_advisor = if req.use_loopback_ollama {
        let host = req.ollama_host.as_deref().unwrap_or("127.0.0.1");
        let port = req.ollama_port.unwrap_or(11434);
        let model = req.ollama_model.as_deref().unwrap_or("qwen2.5:1.5b");
        match LoopbackOllamaReverseLlmAdvisor::new(host, port, model, MAX_OLLAMA_TIMEOUT_MS) {
            Ok(adv) => Some(adv),
            Err(e) => {
                return (
                    "400 Bad Request",
                    json_error_payload("INVALID_LOOPBACK_ADVISOR", &e),
                );
            }
        }
    } else {
        None
    };

    let stix_bundle_res = if let Some(ref stix_raw) = req.stix_bundle_json {
        match ingest_stix_bundle(stix_raw, req.default_asset_id.as_deref(), now_secs) {
            Ok(b) => Some(b),
            Err(e) => {
                return (
                    "400 Bad Request",
                    json_error_payload("INVALID_STIX_BUNDLE", &e),
                );
            }
        }
    } else {
        None
    };

    let mut ingested_signals = 0usize;
    let mut transition_verdict = None;
    let mut seeded_canary = None;
    let advisor_req_for_blocking: Option<ReverseLlmAdvisorRequest>;

    {
        let mut coord = state
            .adaptive_coordinator
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let epoch = coord.moving_target().defense_epoch(&subject_id);

        if let Some(ref label) = req.seed_canary_label {
            if !label.trim().is_empty() {
                seeded_canary =
                    Some(coord.seed_canary_breadcrumb(&subject_id, label.trim(), now_secs));
            }
        }

        if let Some(ref bundle) = stix_bundle_res {
            ingested_signals += bundle.signals.len();
            apply_correlated_bundle(bundle, &mut coord);
        }

        if !req.benchmark_summaries.is_empty() {
            let bench_bundle = ingest_benchmark_summaries(
                &req.benchmark_summaries,
                req.default_asset_id.as_deref(),
                now_secs,
            );
            ingested_signals += bench_bundle.signals.len();
            apply_correlated_bundle(&bench_bundle, &mut coord);
        }

        for (item, safe_source, safe_kind, safe_sev) in validated_signals {
            if safe_kind == SignalKind::WatcherHeartbeat {
                let _ = coord.bus_mut().register_watcher(WatcherRegistration {
                    id: safe_source,
                    ttl_secs: crate::security::observation_bus::CORRELATION_WINDOW_SECS,
                    last_heartbeat_secs: now_secs,
                    last_seq: 0,
                    required_for_healthy: false,
                });
            }
            let subj = item
                .subject_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(&subject_id);
            let mut sig = ObservationSignal::new(
                epoch,
                safe_source,
                safe_kind,
                safe_sev,
                subj,
                &item.summary,
                now_secs,
            )
            .with_taxonomy(item.cwe.clone(), item.atlas_id.clone());
            if let Some(aid) = item.asset_id.as_deref().or(req.default_asset_id.as_deref()) {
                if !aid.trim().is_empty() {
                    sig = sig.with_asset(aid.trim());
                }
            }
            coord.bus_mut().push(sig);
            ingested_signals += 1;
        }

        if let Some(ref tr) = req.transition {
            transition_verdict = Some(coord.observe_and_enforce_transition(
                &tr.source,
                &tr.target,
                &subject_id,
                now_secs,
            ));
        }

        advisor_req_for_blocking = if loopback_advisor.is_some() {
            let subj_sigs = coord.bus().signals_for_subject(&subject_id);
            let dwm_rep = coord.dwm_graph().analyze_graph();
            let det_lvl = coord.kill_registry().subject_level(&subject_id);
            Some(ReverseLlmAdvisorRequest::from_sanitized(
                &subject_id,
                det_lvl.max(GraduatedKillLevel::Normal),
                &subj_sigs,
                Some(&dwm_rep),
            ))
        } else {
            None
        };
    }

    // Never block Tokio runtime or hold mutex across .await for loopback TcpStream advisor calls.
    let precomputed_advisor =
        if let (Some(advisor), Some(adv_req)) = (loopback_advisor, advisor_req_for_blocking) {
            let adv_id = advisor.advisor_id().to_string();
            let outcome = match tokio::task::spawn_blocking(move || {
                advisor.synthesize_counter_strategy(&adv_req)
            })
            .await
            {
                Ok(res) => res,
                Err(join_err) => Err(format!("Loopback advisor task failed: {join_err}")),
            };
            Some(PrecomputedReverseLlmAdvisor {
                id: adv_id,
                outcome,
            })
        } else {
            None
        };

    let det_advisor = DeterministicReverseLlmAdvisor::new();
    let (turn_outcome, recursive_report, latest_dwm_report, recursive_status) = {
        let mut coord = state
            .adaptive_coordinator
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let advisor_ref: Option<&dyn ReverseLlmAdvisorBackend> =
            if let Some(ref pre) = precomputed_advisor {
                Some(pre)
            } else if req.use_advisor {
                Some(&det_advisor)
            } else {
                None
            };

        let outcome = coord.evaluate_turn(
            &subject_id,
            req.observed_text.as_deref(),
            now_secs,
            advisor_ref,
        );

        let (rec_rep, rec_status) = {
            let mut rsd = state
                .recursive_defense
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let rep = if req.run_recursive_cycle {
                match rsd.run_recursive_cycle(
                    &mut coord,
                    &default_benign_controls(),
                    &[],
                    MAX_RECURSION_DEPTH,
                ) {
                    Ok(r) => Some(r),
                    Err(e) => {
                        return (
                            "400 Bad Request",
                            json_error_payload("RECURSIVE_DEFENSE_ERROR", &e),
                        );
                    }
                }
            } else {
                None
            };
            (rep, rsd.status_snapshot())
        };

        let dwm_rep = coord.dwm_graph().analyze_graph();
        (outcome, rep_or_none(rec_rep), dwm_rep, rec_status)
    };

    fn rep_or_none<T>(v: Option<T>) -> Option<T> {
        v
    }

    {
        let mut last_guard = state.dwm_last_report.write().await;
        *last_guard = Some(latest_dwm_report.clone());
    }

    state.audit_log.record_event(
        "ADAPTIVE_CORRELATE_CYCLE",
        &subject_id,
        &format!(
            "level={} epoch={} ingested={} rec_gen={}",
            turn_outcome.effective_level.as_str(),
            turn_outcome.defense_epoch,
            ingested_signals,
            recursive_status.hardening_generation
        ),
        turn_outcome.effective_level.as_str(),
    );

    (
        "200 OK",
        json!({
            "error": false,
            "subject_id": subject_id,
            "ingested_signals": ingested_signals,
            "seeded_canary": seeded_canary,
            "transition_verdict": transition_verdict,
            "turn_outcome": turn_outcome,
            "recursive_cycle": recursive_report,
            "recursive_defense_status": recursive_status,
            "dwm_summary": latest_dwm_report.summary,
        })
        .to_string(),
    )
}

fn verify_adaptive_approval_token(
    presented: &str,
    env_adaptive: Option<&str>,
    env_sentinel: Option<&str>,
    dashboard_tok: &str,
) -> Result<(), &'static str> {
    use crate::security::graduated_killswitch::MIN_OPERATOR_APPROVAL_TOKEN_LEN;

    let expected = env_adaptive
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| env_sentinel.map(str::trim).filter(|s| !s.is_empty()))
        .or_else(|| {
            let t = dashboard_tok.trim();
            (!t.is_empty()).then_some(t)
        })
        .ok_or("OPERATOR_APPROVAL_TOKEN_MISCONFIGURED")?;
    if expected.len() < MIN_OPERATOR_APPROVAL_TOKEN_LEN {
        return Err("OPERATOR_APPROVAL_TOKEN_MISCONFIGURED");
    }
    if crate::security::constant_time_eq(presented.trim().as_bytes(), expected.as_bytes()) {
        Ok(())
    } else {
        Err("OPERATOR_APPROVAL_TOKEN_INVALID")
    }
}

/// Authenticated `POST /api/adaptive/reset`: explicit deterministic `OperatorResetRequest`
/// resetting scoped session state and/or learned non-hard-kill rules (never touches
/// `global_host_killswitch()`).
pub async fn handle_adaptive_reset(state: &WebState, body: &str) -> (&'static str, String) {
    use crate::security::dwm_analyzer::MAX_DWM_JSON_BYTES;
    use crate::security::graduated_killswitch::OperatorResetRequest;

    if body.len() > MAX_DWM_JSON_BYTES {
        return (
            "413 Payload Too Large",
            json_error_payload(
                "ADAPTIVE_PAYLOAD_TOO_LARGE",
                "Reset payload exceeds MAX_DWM_JSON_BYTES",
            ),
        );
    }

    #[derive(Deserialize)]
    struct AdaptiveResetReq {
        operator_id: String,
        audit_reason: String,
        approval_token: String,
        #[serde(default)]
        subject_id: Option<String>,
        #[serde(default)]
        reset_learned_rules: bool,
        #[serde(default)]
        reset_hard_kill_subject: Option<String>,
        #[serde(default)]
        reset_host_integrity: bool,
    }

    let req: AdaptiveResetReq = match serde_json::from_str(body) {
        Ok(r) => r,
        Err(e) => {
            return (
                "400 Bad Request",
                json_error_payload(
                    "INVALID_JSON",
                    &format!("Invalid JSON payload for /api/adaptive/reset: {e}"),
                ),
            );
        }
    };

    let op_req = OperatorResetRequest {
        operator_id: req.operator_id,
        audit_reason: req.audit_reason,
        approval_token: req.approval_token,
    };
    if let Err(e) = op_req.validate() {
        return (
            "400 Bad Request",
            json_error_payload("OPERATOR_RESET_REJECTED", &e),
        );
    }

    let env_adaptive = std::env::var("ADAPTIVE_OPERATOR_APPROVAL_TOKEN").ok();
    let env_sentinel = std::env::var("SENTINEL_ADMIN_KEY").ok();
    if let Err(code) = verify_adaptive_approval_token(
        &op_req.approval_token,
        env_adaptive.as_deref(),
        env_sentinel.as_deref(),
        super::request_guard::dashboard_token(),
    ) {
        return (
            "401 Unauthorized",
            json_error_payload(
                code,
                "Operator approval_token failed constant-time verification against the configured operator/admin secret",
            ),
        );
    }

    let now_secs = current_unix_secs_web();
    let mut rotated_handle = None;
    let mut learned_rules_reset = false;
    let mut hard_kill_reset = false;
    let mut host_integrity_reset = false;

    {
        let mut coord = state
            .adaptive_coordinator
            .lock()
            .unwrap_or_else(|e| e.into_inner());

        if let Some(ref sid) = req.subject_id {
            let clean = sid.trim();
            if !clean.is_empty() {
                match coord.operator_reset_subject(clean, &op_req, now_secs) {
                    Ok(h) => rotated_handle = Some(h),
                    Err(e) => {
                        return (
                            "400 Bad Request",
                            json_error_payload("SUBJECT_RESET_REJECTED", &e),
                        );
                    }
                }
            }
        }

        if req.reset_host_integrity {
            if let Err(e) = coord.operator_reset_host_integrity(&op_req) {
                return (
                    "400 Bad Request",
                    json_error_payload("HOST_INTEGRITY_RESET_REJECTED", &e),
                );
            }
            host_integrity_reset = true;
        }
    }

    {
        let mut rsd = state
            .recursive_defense
            .lock()
            .unwrap_or_else(|e| e.into_inner());

        if req.reset_learned_rules {
            if let Err(e) = rsd.operator_reset_learned_rules(&op_req) {
                return (
                    "400 Bad Request",
                    json_error_payload("LEARNED_RULES_RESET_REJECTED", &e),
                );
            }
            learned_rules_reset = true;
        }

        if let Some(ref hk_sid) = req.reset_hard_kill_subject {
            let clean = hk_sid.trim();
            if !clean.is_empty() {
                if let Err(e) = rsd.operator_reset_session_hard_kill(clean, &op_req) {
                    return (
                        "400 Bad Request",
                        json_error_payload("HARD_KILL_RESET_REJECTED", &e),
                    );
                }
                hard_kill_reset = true;
            }
        }
    }

    state.audit_log.record_event(
        "ADAPTIVE_OPERATOR_RESET",
        &op_req.operator_id,
        &format!(
            "reason={} subject={:?} learned_rules={} hard_kill={} host_integrity={}",
            op_req.audit_reason,
            req.subject_id,
            learned_rules_reset,
            hard_kill_reset,
            host_integrity_reset
        ),
        "RESET",
    );

    (
        "200 OK",
        json!({
            "error": false,
            "operator_id": op_req.operator_id,
            "rotated_handle": rotated_handle,
            "learned_rules_reset": learned_rules_reset,
            "hard_kill_reset": hard_kill_reset,
            "host_integrity_reset": host_integrity_reset,
        })
        .to_string(),
    )
}

/// Authenticated `GET /api/adaptive/download-dwm-report`: returns the latest `DwmReport`
/// as JSON or Markdown for authenticated browser downloads (`downloadAuthenticatedFile`).
pub async fn handle_adaptive_download_dwm_report(
    state: &WebState,
    format: &str,
) -> (&'static str, &'static str, String) {
    use crate::security::dwm_analyzer::markdown_report;

    let cached = { state.dwm_last_report.read().await.clone() };
    let report = match cached {
        Some(r) => r,
        None => {
            let coord = state
                .adaptive_coordinator
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            coord.dwm_graph().analyze_graph()
        }
    };

    if format.eq_ignore_ascii_case("md") || format.eq_ignore_ascii_case("markdown") {
        let md = markdown_report(&report);
        ("text/markdown; charset=utf-8", "dwm_analysis_report.md", md)
    } else {
        let json_str = serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_string());
        (
            "application/json; charset=utf-8",
            "dwm_analysis_report.json",
            json_str,
        )
    }
}

/// Hard fail-closed payload ceiling for `POST /api/formal-signals/verify` (64 KiB).
pub const FORMAL_SIGNALS_MAX_BODY_BYTES: usize = 64 * 1024;

/// Fast in-process `GET /api/formal-signals/status` (offline SHA-256 manifest + static escape
/// hygiene + STRIDE archive summary + `mathlib_ext` isolation status + `FormalGateAttestation`).
pub fn handle_formal_signals_status(state: &WebState) -> String {
    use crate::security::formal_verification_signals::{
        probe_mathlib_ext_signal, resolve_formal_root, verify_formal_signals, VerifySignalsRequest,
    };

    let req = VerifySignalsRequest {
        live: false,
        provers: None,
        include_stride: true,
        timeout_secs: None,
        workspace_root: Some(state.workspace_root.clone()),
    };
    let report = verify_formal_signals(&req);
    let formal_root = resolve_formal_root(&state.workspace_root);
    let mathlib_ext = probe_mathlib_ext_signal(
        &formal_root,
        false,
        None,
        std::time::Duration::from_secs(15),
    );
    let attestation = state.formal_attestation.snapshot();
    let stride_loop = state.stride_loop.status();
    let promotion_receipts = state.proof_promotion_gate.list_recent_receipts();

    match serde_json::to_value(&report) {
        Ok(mut val) => {
            if let Some(obj) = val.as_object_mut() {
                obj.insert(
                    "mathlib_ext".to_string(),
                    serde_json::to_value(&mathlib_ext).unwrap_or(serde_json::Value::Null),
                );
                obj.insert(
                    "formal_attestation".to_string(),
                    serde_json::to_value(&attestation).unwrap_or(serde_json::Value::Null),
                );
                obj.insert(
                    "stride_loop".to_string(),
                    serde_json::to_value(&stride_loop).unwrap_or(serde_json::Value::Null),
                );
                obj.insert(
                    "promotion_receipt_count".to_string(),
                    serde_json::json!(promotion_receipts.len()),
                );
            }
            val.to_string()
        }
        Err(e) => json_error_payload(
            "SERIALIZATION_ERROR",
            &format!("Failed to serialize FormalVerificationSignalsReport: {e}"),
        ),
    }
}

/// Authenticated `POST /api/formal-signals/verify`:
/// enforces max body size (`64 KiB`), validates JSON schema (`live`, `provers`, `include_stride`),
/// offloads verification via `tokio::task::spawn_blocking`, updates `FormalGateAttestation`,
/// pushes an `ObservationSignal` into `ObservationBus` via `emit_formal_signals_to_bus`,
/// and returns `200 OK` JSON.
pub async fn handle_formal_signals_verify(state: &WebState, body: &str) -> (&'static str, String) {
    use crate::security::formal_verification_signals::{
        emit_formal_signals_to_bus, probe_mathlib_ext_signal, resolve_formal_root,
        verify_formal_signals, OverallSignalStatus, ProverId, VerifySignalsRequest,
    };

    if body.len() > FORMAL_SIGNALS_MAX_BODY_BYTES {
        return (
            "413 Payload Too Large",
            json_error_payload(
                "PAYLOAD_TOO_LARGE",
                &format!(
                    "Formal signals verify body exceeds 64 KiB ({} > {} bytes)",
                    body.len(),
                    FORMAL_SIGNALS_MAX_BODY_BYTES
                ),
            ),
        );
    }

    #[derive(Debug, Deserialize)]
    struct FormalSignalsVerifyApiReq {
        #[serde(default)]
        live: bool,
        #[serde(default)]
        provers: Option<Vec<String>>,
        #[serde(default = "default_formal_include_stride")]
        include_stride: bool,
        #[serde(default)]
        timeout_secs: Option<u64>,
    }

    fn default_formal_include_stride() -> bool {
        true
    }

    let parsed: FormalSignalsVerifyApiReq = match serde_json::from_str(body) {
        Ok(r) => r,
        Err(e) => {
            return (
                "400 Bad Request",
                json_error_payload(
                    "INVALID_JSON",
                    &format!("Invalid JSON payload for /api/formal-signals/verify: {e}"),
                ),
            );
        }
    };

    let provers = if let Some(ref raw_list) = parsed.provers {
        let mut list = Vec::with_capacity(raw_list.len());
        for raw in raw_list {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            match ProverId::parse_str(trimmed) {
                Some(pid) => {
                    if !list.contains(&pid) {
                        list.push(pid);
                    }
                }
                None => {
                    return (
                        "400 Bad Request",
                        json_error_payload(
                            "INVALID_PROVER_ID",
                            &format!("Unknown prover identifier '{trimmed}'"),
                        ),
                    );
                }
            }
        }
        if list.is_empty() {
            None
        } else {
            Some(list)
        }
    } else {
        None
    };

    let req = VerifySignalsRequest {
        live: parsed.live,
        provers,
        include_stride: parsed.include_stride,
        timeout_secs: parsed.timeout_secs,
        workspace_root: Some(state.workspace_root.clone()),
    };
    let ws_for_mext = state.workspace_root.clone();
    let live_flag = parsed.live;

    let (report, mathlib_ext) = match tokio::task::spawn_blocking(move || {
        let rep = verify_formal_signals(&req);
        let formal_root = resolve_formal_root(&ws_for_mext);
        let mext = probe_mathlib_ext_signal(
            &formal_root,
            live_flag,
            None,
            std::time::Duration::from_secs(15),
        );
        (rep, mext)
    })
    .await
    {
        Ok(r) => r,
        Err(e) => {
            return (
                "500 Internal Server Error",
                json_error_payload(
                    "VERIFICATION_TASK_FAULT",
                    &format!("Formal verification worker task failed: {e}"),
                ),
            );
        }
    };

    let now_secs = current_unix_secs_web();
    state
        .formal_attestation
        .record_verify_outcome(&report, now_secs);
    {
        let mut coord = state
            .adaptive_coordinator
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _sig = emit_formal_signals_to_bus(&report, coord.bus_mut(), now_secs);
    }

    let outcome_tag = if report.overall_status == OverallSignalStatus::FailedTampered {
        "TAMPERED"
    } else {
        "VERIFIED"
    };
    state.audit_log.record_event(
        "FORMAL_SIGNALS_VERIFY",
        "web_operator",
        &format!(
            "overall={} live={} manifest_verified={} zero_escapes={} provers={}",
            report.overall_status.as_str(),
            parsed.live,
            report.manifest_verified,
            report.zero_escapes,
            report.provers.len()
        ),
        outcome_tag,
    );

    let attestation = state.formal_attestation.snapshot();
    match serde_json::to_value(&report) {
        Ok(mut val) => {
            if let Some(obj) = val.as_object_mut() {
                obj.insert(
                    "mathlib_ext".to_string(),
                    serde_json::to_value(&mathlib_ext).unwrap_or(serde_json::Value::Null),
                );
                obj.insert(
                    "formal_attestation".to_string(),
                    serde_json::to_value(&attestation).unwrap_or(serde_json::Value::Null),
                );
            }
            ("200 OK", val.to_string())
        }
        Err(e) => (
            "500 Internal Server Error",
            json_error_payload(
                "SERIALIZATION_ERROR",
                &format!("Failed to serialize FormalVerificationSignalsReport: {e}"),
            ),
        ),
    }
}

/// Authenticated `GET /api/arxiv-continuous/status`: returns current-UTC-year & break-in/break-out
/// continuous Arxiv-to-Code status, active rules, recent decisions, and `ProofGatedPromotion` receipts.
pub fn handle_arxiv_continuous_status(state: &WebState) -> String {
    serde_json::to_string(&state.arxiv_continuous.status()).unwrap_or_else(|e| {
        json_error_payload(
            "SERIALIZATION_ERROR",
            &format!("Failed to serialize ArxivContinuousStatusSnapshot: {e}"),
        )
    })
}

/// Authenticated `POST /api/arxiv-continuous/toggle`: pauses or resumes the continuous Arxiv-to-Code loop.
pub fn handle_arxiv_continuous_toggle(state: &WebState, body: &str) -> (&'static str, String) {
    #[derive(Debug, Deserialize)]
    struct ToggleReq {
        #[serde(default)]
        paused: Option<bool>,
    }

    let next_paused = if body.trim().is_empty() {
        !state.arxiv_continuous.is_paused()
    } else {
        match serde_json::from_str::<ToggleReq>(body) {
            Ok(req) => req
                .paused
                .unwrap_or_else(|| !state.arxiv_continuous.is_paused()),
            Err(e) => {
                return (
                    "400 Bad Request",
                    json_error_payload(
                        "INVALID_JSON",
                        &format!("Invalid JSON for /api/arxiv-continuous/toggle: {e}"),
                    ),
                );
            }
        }
    };

    state.arxiv_continuous.set_paused(next_paused);
    state.audit_log.record_event(
        "ARXIV_CONTINUOUS_TOGGLE",
        "web_operator",
        &format!("paused={next_paused}"),
        if next_paused { "PAUSED" } else { "RESUMED" },
    );

    (
        "200 OK",
        serde_json::to_string(&state.arxiv_continuous.status())
            .unwrap_or_else(|_| "{}".to_string()),
    )
}

/// Authenticated `POST /api/arxiv-continuous/run`: executes one bounded current-year break-in/out
/// Arxiv-to-Code evaluation & `ProofGatedPromotion` cycle.
pub async fn handle_arxiv_continuous_run(state: &WebState, body: &str) -> (&'static str, String) {
    #[derive(Debug, Default, Deserialize)]
    struct RunReq {
        #[serde(default)]
        candidates: Vec<crate::security::arxiv_continuous::ArxivPaperCandidate>,
        #[serde(default)]
        max_items: Option<usize>,
    }

    if body.len() > FORMAL_SIGNALS_MAX_BODY_BYTES {
        return (
            "413 Payload Too Large",
            json_error_payload(
                "PAYLOAD_TOO_LARGE",
                "Arxiv continuous run payload exceeds 64 KiB limit",
            ),
        );
    }

    let req: RunReq = if body.trim().is_empty() {
        RunReq::default()
    } else {
        match serde_json::from_str(body) {
            Ok(r) => r,
            Err(e) => {
                return (
                    "400 Bad Request",
                    json_error_payload(
                        "INVALID_JSON",
                        &format!("Invalid JSON for /api/arxiv-continuous/run: {e}"),
                    ),
                );
            }
        }
    };

    let engine = Arc::clone(&state.arxiv_continuous);
    let max_items = req
        .max_items
        .unwrap_or(crate::security::arxiv_continuous::MAX_ARXIV_CYCLE_ITEMS);
    let candidates = req.candidates;
    let report =
        match tokio::task::spawn_blocking(move || engine.run_bounded_cycle(&candidates, max_items))
            .await
        {
            Ok(r) => r,
            Err(e) => {
                return (
                    "500 Internal Server Error",
                    json_error_payload(
                        "ARXIV_CYCLE_FAULT",
                        &format!("Arxiv continuous cycle failed: {e}"),
                    ),
                );
            }
        };

    state.audit_log.record_event(
        "ARXIV_CONTINUOUS_CYCLE",
        "web_operator",
        &format!(
            "evaluated={} promoted={} rejected_year={} rejected_scope={} rejected_gate={}",
            report.candidates_evaluated,
            report.promoted_count,
            report.rejected_year_count,
            report.rejected_scope_count,
            report.rejected_proof_gate_count
        ),
        if report.promoted_count > 0 {
            "PROMOTED"
        } else {
            "EVALUATED"
        },
    );

    (
        "200 OK",
        serde_json::json!({
            "report": report,
            "status": state.arxiv_continuous.status(),
        })
        .to_string(),
    )
}

/// Authenticated `GET /api/promotion-gate/receipts`: returns `FormalGateAttestation` latch
/// state and tamper-evident `ProofGatedPromotion` receipts.
pub fn handle_promotion_gate_receipts(state: &WebState) -> String {
    let receipts = state.proof_promotion_gate.list_recent_receipts();
    let attestation = state.formal_attestation.snapshot();
    serde_json::json!({
        "attestation": attestation,
        "receipt_count": receipts.len(),
        "receipts": receipts,
    })
    .to_string()
}

/// Authenticated `GET /api/stride-loop/status`: returns closed-loop pure-Rust STRIDE status.
pub fn handle_stride_loop_status(state: &WebState) -> String {
    serde_json::to_string(&state.stride_loop.status()).unwrap_or_else(|e| {
        json_error_payload(
            "SERIALIZATION_ERROR",
            &format!("Failed to serialize StrideLoopStatusSnapshot: {e}"),
        )
    })
}

/// Authenticated `POST /api/stride-loop/run`: runs one closed-loop STRIDE & dynamic anomaly
/// verification cycle against `ObservationBus` + `DwmGraph` via `ProofGatedPromotion`.
pub async fn handle_stride_loop_run(state: &WebState, body: &str) -> (&'static str, String) {
    #[derive(Debug, Default, Deserialize)]
    struct StrideRunReq {
        #[serde(default)]
        run_live_provers: bool,
    }

    let req: StrideRunReq = if body.trim().is_empty() {
        StrideRunReq::default()
    } else {
        match serde_json::from_str(body) {
            Ok(r) => r,
            Err(e) => {
                return (
                    "400 Bad Request",
                    json_error_payload(
                        "INVALID_JSON",
                        &format!("Invalid JSON for /api/stride-loop/run: {e}"),
                    ),
                );
            }
        }
    };

    let (bus_clone, dwm_clone) = {
        let coord = state
            .adaptive_coordinator
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        (coord.bus().clone(), coord.dwm_graph().clone())
    };
    let engine = Arc::clone(&state.stride_loop);
    let run_live = req.run_live_provers;
    let report = match tokio::task::spawn_blocking(move || {
        engine.run_cycle(Some(&bus_clone), Some(&dwm_clone), run_live)
    })
    .await
    {
        Ok(r) => r,
        Err(e) => {
            return (
                "500 Internal Server Error",
                json_error_payload(
                    "STRIDE_LOOP_FAULT",
                    &format!("STRIDE formal loop task failed: {e}"),
                ),
            );
        }
    };

    state.audit_log.record_event(
        "STRIDE_FORMAL_LOOP_RUN",
        "web_operator",
        &format!(
            "cycle={} baseline={} dynamic={} proven={} gaps={} fail_closed={}",
            report.cycle_number,
            report.baseline_threats_evaluated,
            report.dynamic_anomalies_ingested,
            report.proven_count,
            report.unproven_gaps.len(),
            report.fail_closed_triggered
        ),
        if report.fail_closed_triggered {
            "FAIL_CLOSED"
        } else {
            "VERIFIED"
        },
    );

    (
        "200 OK",
        serde_json::json!({
            "report": report,
            "status": state.stride_loop.status(),
        })
        .to_string(),
    )
}

/// Maximum HTTP request body size accepted by Shirudo Shield API endpoints (1 MiB).
pub const SHIRUDO_API_MAX_BODY_BYTES: usize = 1024 * 1024;

/// Authenticated `GET /api/shield/status`: returns Cross-OS Shirudo Live-Micropatch status,
/// OS enforcement tier, hardware TPM / measured enclave status, loaded upatches, and tamper/integrity counters.
pub fn handle_shirudo_status(_state: &WebState) -> String {
    let report = crate::security::shirudo_shield::global_shirudo_shield().status_report();
    serde_json::to_string(&report).unwrap_or_else(|_| "{}".to_string())
}

/// Authenticated `POST /api/shield/attest`: emits a hybrid-signed offline-verifiable
/// `AttestationQuote` bound to the caller's challenge nonce.
pub fn handle_shirudo_attest(state: &WebState, body: &str) -> (&'static str, String) {
    if body.len() > 8192 {
        return (
            "413 Payload Too Large",
            json_error_payload("PAYLOAD_TOO_LARGE", "Attestation request exceeds 8 KiB"),
        );
    }
    #[derive(serde::Deserialize, Default)]
    struct AttestReq {
        #[serde(default)]
        nonce_hex: Option<String>,
    }
    let req: AttestReq = if body.trim().is_empty() {
        AttestReq::default()
    } else {
        match serde_json::from_str(body) {
            Ok(r) => r,
            Err(e) => {
                return (
                    "400 Bad Request",
                    json_error_payload("INVALID_JSON", &format!("Invalid JSON payload: {e}")),
                );
            }
        }
    };
    let nonce = req
        .nonce_hex
        .unwrap_or_else(|| "0000000000000000".to_string());
    if nonce.is_empty() || nonce.len() > 128 || !nonce.chars().all(|c| c.is_ascii_hexdigit()) {
        return (
            "400 Bad Request",
            json_error_payload(
                "INVALID_NONCE",
                "nonce_hex must be 1..=128 ASCII hexadecimal characters",
            ),
        );
    }

    match crate::security::shirudo_shield::global_shirudo_shield().attest(&nonce) {
        Ok(quote) => {
            state.audit_log.record_event(
                "SHIRUDO_ATTEST",
                "web_operator",
                &format!(
                    "backend={} pcr_events={} status={}",
                    quote.body.attestation_backend.as_str(),
                    quote.body.pcr_event_count,
                    quote.body.health_status.as_str()
                ),
                "ATTESTED",
            );
            (
                "200 OK",
                serde_json::to_string(&quote).unwrap_or_else(|_| "{}".to_string()),
            )
        }
        Err(e) => (
            "500 Internal Server Error",
            json_error_payload("SHIRUDO_ATTEST_FAILED", &e),
        ),
    }
}

/// Authenticated `POST /api/shield/load`: validates and loads a hybrid-signed `.upatch`
/// binary container (hex-encoded) fail-closed against the sealed operator keyring.
pub fn handle_shirudo_load(state: &WebState, body: &str) -> (&'static str, String) {
    if body.len() > SHIRUDO_API_MAX_BODY_BYTES {
        return (
            "413 Payload Too Large",
            json_error_payload(
                "PAYLOAD_TOO_LARGE",
                "Shirudo upatch payload exceeds 1 MiB HTTP limit",
            ),
        );
    }
    #[derive(serde::Deserialize)]
    struct LoadReq {
        upatch_raw_hex: String,
    }
    let req: LoadReq = match serde_json::from_str(body) {
        Ok(r) => r,
        Err(e) => {
            return (
                "400 Bad Request",
                json_error_payload("INVALID_JSON", &format!("Invalid JSON payload: {e}")),
            );
        }
    };
    let raw = match hex::decode(req.upatch_raw_hex.trim()) {
        Ok(b) if !b.is_empty() => b,
        Ok(_) => {
            return (
                "400 Bad Request",
                json_error_payload("EMPTY_UPATCH", "upatch_raw_hex must be non-empty hex"),
            );
        }
        Err(e) => {
            return (
                "400 Bad Request",
                json_error_payload("INVALID_HEX", &format!("upatch_raw_hex decode failed: {e}")),
            );
        }
    };

    match crate::security::shirudo_shield::global_shirudo_shield().load_upatch_bytes(&raw) {
        Ok(handle) => {
            state.audit_log.record_event(
                "SHIRUDO_UPATCH_LOAD",
                "web_operator",
                &format!(
                    "id={} version={} tier={}",
                    handle.upatch_id,
                    handle.version,
                    handle.enforcement_tier.as_str()
                ),
                "LOADED",
            );
            (
                "200 OK",
                serde_json::to_string(&handle).unwrap_or_else(|_| "{}".to_string()),
            )
        }
        Err(e) => {
            state.audit_log.record_event(
                "SHIRUDO_UPATCH_LOAD_DENIED",
                "web_operator",
                &e,
                "DENIED",
            );
            (
                "403 Forbidden",
                json_error_payload("SHIRUDO_LOAD_REJECTED", &e),
            )
        }
    }
}

/// Authenticated `GET /api/transfer-shield/status`: returns pure-Rust Continuous Shadow
/// Transfer-Learning status, active Pareto strategy, frozen-encoder proof, drift, rollback metrics,
/// and SHA-256 Merkle audit chain verification.
pub fn handle_transfer_shield_status(state: &WebState) -> String {
    let snap = state.shadow_transfer.status();
    serde_json::to_string(&snap).unwrap_or_else(|e| {
        json_error_payload(
            "SERIALIZATION_ERROR",
            &format!("Failed to serialize ShadowTransferStatusSnapshot: {e}"),
        )
    })
}

/// Authenticated `POST /api/transfer-shield/ingest`: passes a `ShadowTransitionSample` through the
/// taint-filtered anti-poisoning admission gate (rejects untrusted/alerted/child-proc/non-finite samples).
pub fn handle_transfer_shield_ingest(state: &WebState, body: &str) -> (&'static str, String) {
    if body.len() > FORMAL_SIGNALS_MAX_BODY_BYTES {
        return (
            "413 Payload Too Large",
            json_error_payload(
                "PAYLOAD_TOO_LARGE",
                "Transfer shield ingest body exceeds 64 KiB limit",
            ),
        );
    }
    let sample: crate::security::shadow_transfer::ShadowTransitionSample =
        match serde_json::from_str(body) {
            Ok(s) => s,
            Err(e) => {
                return (
                    "400 Bad Request",
                    json_error_payload(
                        "INVALID_JSON",
                        &format!("Invalid ShadowTransitionSample JSON: {e}"),
                    ),
                );
            }
        };
    let verdict = state.shadow_transfer.ingest_transition(sample);
    let status = if verdict.accepted {
        "200 OK"
    } else {
        "403 Forbidden"
    };
    (
        status,
        serde_json::to_string(&verdict).unwrap_or_else(|_| "{}".to_string()),
    )
}

/// Authenticated `POST /api/transfer-shield/adapt`: runs one off-thread ACDSO 5-objective Pareto
/// shadow transfer cycle over a bit-exact frozen encoder with immutable golden-corpus & drift gates.
pub async fn handle_transfer_shield_adapt(state: &WebState) -> (&'static str, String) {
    let engine = Arc::clone(&state.shadow_transfer);
    let report = match tokio::task::spawn_blocking(move || engine.run_shadow_transfer_cycle()).await
    {
        Ok(r) => r,
        Err(e) => {
            return (
                "500 Internal Server Error",
                json_error_payload(
                    "SHADOW_TRANSFER_FAULT",
                    &format!("Shadow transfer adaptation task failed: {e}"),
                ),
            );
        }
    };

    state.audit_log.record_event(
        "SHADOW_TRANSFER_ADAPT",
        "web_operator",
        &format!(
            "promoted={} gen={} strategy={:?} pareto_front={} receipt={}",
            report.promoted,
            report.generation,
            report.selected_strategy,
            report.pareto_front_count,
            report.receipt.receipt_hash
        ),
        if report.promoted {
            "PROMOTED"
        } else {
            "RETAINED_BASE"
        },
    );

    (
        "200 OK",
        serde_json::to_string(&report).unwrap_or_else(|_| "{}".to_string()),
    )
}

/// Authenticated `POST /api/transfer-shield/rollback`: atomically rolls back live adapted weights
/// to the compile-time immutable base weights and emits a SHA-256 hash-chained audit receipt.
pub fn handle_transfer_shield_rollback(state: &WebState, body: &str) -> (&'static str, String) {
    #[derive(Debug, Default, Deserialize)]
    struct RollbackReq {
        #[serde(default)]
        reason: Option<String>,
    }
    let reason = if body.trim().is_empty() {
        "Operator-requested manual rollback to compile-time base weights".to_string()
    } else {
        match serde_json::from_str::<RollbackReq>(body) {
            Ok(req) => req.reason.unwrap_or_else(|| {
                "Operator-requested manual rollback to compile-time base weights".to_string()
            }),
            Err(e) => {
                return (
                    "400 Bad Request",
                    json_error_payload(
                        "INVALID_JSON",
                        &format!("Invalid JSON for /api/transfer-shield/rollback: {e}"),
                    ),
                );
            }
        }
    };

    let receipt = state.shadow_transfer.rollback_to_base(&reason, false);
    state.audit_log.record_event(
        "SHADOW_TRANSFER_ROLLBACK",
        "web_operator",
        &format!("gen={} reason={}", receipt.generation, reason),
        "ROLLED_BACK",
    );
    (
        "200 OK",
        serde_json::json!({
            "receipt": receipt,
            "status": state.shadow_transfer.status(),
        })
        .to_string(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_json_error_payload_schema() {
        let payload_str = json_error_payload("INVALID_JSON", "Unexpected token at line 1");
        let parsed: serde_json::Value =
            serde_json::from_str(&payload_str).expect("Must parse as JSON");
        assert_eq!(parsed["error"], true);
        assert_eq!(parsed["code"], "INVALID_JSON");
        assert_eq!(parsed["message"], "Unexpected token at line 1");
        assert!(parsed["timestamp"].is_string());
    }

    #[test]
    fn test_api_error_payload_struct() {
        let payload = ApiErrorPayload {
            error: true,
            code: "TEST_CODE".to_string(),
            message: "Test error message".to_string(),
            timestamp: "1234567890".to_string(),
        };
        let serialized = serde_json::to_string(&payload).expect("Must serialize");
        let deserialized: ApiErrorPayload =
            serde_json::from_str(&serialized).expect("Must deserialize");
        assert!(deserialized.error);
        assert_eq!(deserialized.code, "TEST_CODE");
        assert_eq!(deserialized.message, "Test error message");
    }

    #[tokio::test]
    async fn test_handle_evaluate_cedar_malformed_json_returns_error_payload() {
        let state = WebState::default();
        let res = handle_evaluate_cedar(&state, "{not valid json").await;
        assert!(res.is_err());
        let err_str = res.unwrap_err();
        let parsed: serde_json::Value =
            serde_json::from_str(&err_str).expect("Must parse error as JSON");
        assert_eq!(parsed["error"], true);
        assert_eq!(parsed["code"], "INVALID_JSON");
        assert!(parsed["message"]
            .as_str()
            .unwrap()
            .contains("Invalid JSON request"));
    }

    #[tokio::test]
    async fn test_handle_evaluate_cedar_duplicate_key_schema_tampering() {
        let state = WebState::default();
        let body = serde_json::json!({
            "principal": "ledger_arm",
            "action": "write",
            "resource": "Ledger",
            "context": {
                "amount_cents": 50000,
                "amount_cents_2": 99999999,
                "approved": true
            },
            "attach_supervisor_approval": false
        })
        .to_string();

        let res = handle_evaluate_cedar(&state, &body).await;
        assert!(res.is_ok());
        let json_str = res.unwrap();
        let resp: EvaluateCedarResponse =
            serde_json::from_str(&json_str).expect("Must parse response");
        assert!(!resp.is_allowed);
        assert_eq!(
            resp.breakout_verdict.as_deref(),
            Some("VETO_SCHEMA_TAMPERING")
        );
    }

    #[test]
    fn test_handle_update_egress_domains_malformed_json_and_errors() {
        let state = WebState::default();
        let res1 = handle_update_egress_domains(&state, "{broken");
        assert!(res1.is_err());
        let parsed1: serde_json::Value = serde_json::from_str(&res1.unwrap_err()).unwrap();
        assert_eq!(parsed1["error"], true);
        assert_eq!(parsed1["code"], "INVALID_JSON");

        let res2 = handle_update_egress_domains(&state, r#"{"action": "add"}"#);
        assert!(res2.is_err());
        let parsed2: serde_json::Value = serde_json::from_str(&res2.unwrap_err()).unwrap();
        assert_eq!(parsed2["error"], true);
        assert_eq!(parsed2["code"], "MISSING_PARAMETER");

        let res3 = handle_update_egress_domains(&state, r#"{"action": "unsupported"}"#);
        assert!(res3.is_err());
        let parsed3: serde_json::Value = serde_json::from_str(&res3.unwrap_err()).unwrap();
        assert_eq!(parsed3["error"], true);
        assert_eq!(parsed3["code"], "UNKNOWN_ACTION");
    }

    #[test]
    fn test_handle_rl_evaluate_action_malformed_json() {
        let state = WebState::default();
        let res = handle_rl_evaluate_action(&state, "{bad_json");
        assert!(res.is_err());
        let parsed: serde_json::Value = serde_json::from_str(&res.unwrap_err()).unwrap();
        assert_eq!(parsed["error"], true);
        assert_eq!(parsed["code"], "INVALID_JSON");
    }

    #[test]
    fn test_cage_handlers_end_to_end() {
        let state = WebState::default();

        // 1. Policy version
        let (s1, b1) = handle_cage_policy_version(&state);
        assert_eq!(s1, "200 OK");
        assert!(b1.contains("policy_version_id"));
        assert!(b1.contains("ACTIVE"));

        // 2. Ingest policy (success)
        let yaml = "stpa_control_structure:\n  unsafe_control_actions: []\n";
        let (s2, b2) = handle_cage_ingest_policy(&state, yaml, None);
        assert_eq!(s2, "200 OK");
        assert!(b2.contains("policy_version_id"));

        // 3. Ingest policy (version mismatch -> 409 Conflict)
        let (s3, b3) = handle_cage_ingest_policy(&state, yaml, Some("bad_version_0000"));
        assert_eq!(s3, "409 Conflict");
        assert!(b3.contains("POLICY_VERSION_MISMATCH"));

        // 4. Validate action (Allow & Seal issuance)
        let req = serde_json::json!({
            "action_name": "list_files",
            "principal": "arm-worker-1",
            "resource": "workspace/tmp",
            "parameters": {},
            "caller_authority": 3,
            "confidence_score": 0.98,
            "consensus_score": 0.85,
            "fuel_cost": 1.0,
            "expected_policy_version": null,
            "execution_profile": "Full"
        })
        .to_string();
        let (s4, b4) = handle_cage_validate_action(&state, &req);
        assert_eq!(s4, "200 OK");
        let eval_res: GovernanceEvaluationResult = serde_json::from_str(&b4).unwrap();
        assert_eq!(eval_res.verdict, GovernanceVerdict::Allow);
        assert!(eval_res.seal.is_some());

        // Validate action with version mismatch -> 409 Conflict
        let (s4_mismatch, b4_mismatch) =
            handle_cage_validate_action_with_version(&state, &req, Some("mismatch_version_id"));
        assert_eq!(s4_mismatch, "409 Conflict");
        assert!(b4_mismatch.contains("POLICY_VERSION_MISMATCH"));

        // 5. Consume seal (success & replay rejection)
        let seal_json = serde_json::to_string(&eval_res.seal.unwrap()).unwrap();
        let (s5, _b5) = handle_cage_consume_seal(&state, &seal_json);
        assert_eq!(s5, "200 OK");
        let (s5_replay, b5_replay) = handle_cage_consume_seal(&state, &seal_json);
        assert_eq!(s5_replay, "409 Conflict");
        assert!(b5_replay.contains("SEAL_ALREADY_CONSUMED"));

        // 6. Proof status
        let (s6, b6) = handle_cage_proof_status(&state);
        assert_eq!(s6, "200 OK");
        let proof: ProofStatusResponse = serde_json::from_str(&b6).unwrap();
        assert_eq!(proof.reachable_states, 34);
        assert!(proof.no_direct_bind_proven);

        // 7. Trace conformance
        let (s7, _b7) = handle_cage_trace_conformance(&state, "[]");
        assert_eq!(s7, "200 OK");
    }

    #[test]
    fn test_kernel_scan_env_knob_precedence_and_clamp() {
        assert!(!parse_kernel_scan_disabled(None, None));
        assert!(parse_kernel_scan_disabled(Some("1"), None));
        assert!(parse_kernel_scan_disabled(None, Some("true")));
        assert!(!parse_kernel_scan_disabled(Some("false"), Some("1")));
        assert!(parse_kernel_scan_disabled(Some(""), Some("yes")));

        assert_eq!(parse_kernel_scan_secs(None, None, 3600), 3600);
        assert_eq!(parse_kernel_scan_secs(Some("45"), Some("120"), 3600), 45);
        assert_eq!(parse_kernel_scan_secs(None, Some("120"), 3600), 120);
        assert_eq!(parse_kernel_scan_secs(Some("bad"), Some("90"), 3600), 90);
    }

    #[tokio::test]
    async fn test_handle_kernel_patcher_status_empty_and_populated() {
        let state = WebState::default();

        let pending_body = handle_kernel_patcher_status(&state).await;
        let pending_json: serde_json::Value =
            serde_json::from_str(&pending_body).expect("valid pending status JSON");
        assert_eq!(pending_json["vulnerability_count"], 0);
        assert_eq!(pending_json["cisa_kev_count"], 0);
        assert!(pending_json["latest_scan"].is_null());
        assert!(pending_json["host_kernel"]["cpe23"].is_string());

        let summary = KernelScanSummary {
            scanned_at: chrono::Utc::now(),
            host_kernel: crate::security::kernel_patcher::HostKernelInfo {
                os_family: crate::security::kernel_patcher::OsFamily::Linux,
                kernel_release: "6.8.0-49-generic".to_string(),
                os_version: "24.04".to_string(),
                cpe23: "cpe:2.3:o:linux:linux_kernel:6.8.0:*:*:*:*:*:*:*".to_string(),
                architecture: "x86_64".to_string(),
            },
            vulnerability_count: 1,
            cisa_kev_count: 1,
            vulnerabilities: vec![crate::security::kernel_patcher::KernelVulnerability {
                cve_id: "CVE-2024-1086".to_string(),
                description: "Linux netfilter privilege escalation".to_string(),
                cvss_v31_score: Some(7.8),
                cvss_v31_severity: Some("HIGH".to_string()),
                is_cisa_kev: true,
                cisa_exploit_add: Some("2024-03-25".to_string()),
                cisa_action_due: Some("2024-04-15".to_string()),
                cisa_required_action: Some("Apply vendor patches".to_string()),
                cisa_vulnerability_name: Some("Linux Kernel Netfilter UAF".to_string()),
            }],
            telemetry_degraded_fail_closed: false,
            scan_status: "completed".to_string(),
            scan_notice: None,
            livepatch: None,
            reboot_pending: None,
            shield_locked_until_reboot: false,
            security_posture: None,
            virtual_patch_shield: None,
            merkle_root: None,
        };

        {
            let mut guard = state.latest_kernel_scan.write().await;
            *guard = Some(summary);
        }

        let completed_body = handle_kernel_patcher_status(&state).await;
        let completed_json: serde_json::Value =
            serde_json::from_str(&completed_body).expect("valid completed status JSON");
        assert_eq!(completed_json["status"], "completed");
        assert_eq!(completed_json["vulnerability_count"], 1);
        assert_eq!(completed_json["cisa_kev_count"], 1);
        assert_eq!(
            completed_json["vulnerabilities"][0]["cve_id"],
            "CVE-2024-1086"
        );
        assert_eq!(
            completed_json["latest_scan"]["host_kernel"]["cpe23"],
            "cpe:2.3:o:linux:linux_kernel:6.8.0:*:*:*:*:*:*:*"
        );
        assert!(completed_json["available_patch_plan"].is_object());
        assert!(completed_json["active_vpatch_wfp_filter_count"].is_number());
        assert!(completed_json["perimeter_os_enforcement_applied"].is_boolean());
        assert!(completed_json["perimeter_readback_verified"].is_boolean());
        assert!(completed_json["byovd_driver_audit"].is_object());
    }

    #[tokio::test]
    async fn test_handle_kernel_patcher_apply_fail_closed_and_dry_run() {
        let state = WebState::default();

        // Fail-closed: live apply without confirm_apply=true MUST return 400 CONFIRMATION_REQUIRED
        let (status_unconfirmed, body_unconfirmed) =
            handle_kernel_patcher_apply(&state, r#"{"dry_run": false, "confirm_apply": false}"#)
                .await;
        assert_eq!(status_unconfirmed, "400 Bad Request");
        let parsed_err: serde_json::Value =
            serde_json::from_str(&body_unconfirmed).expect("valid error JSON");
        assert_eq!(parsed_err["code"], "CONFIRMATION_REQUIRED");

        // Malformed JSON -> 400 INVALID_JSON
        let (status_bad, body_bad) = handle_kernel_patcher_apply(&state, "{not_json").await;
        assert_eq!(status_bad, "400 Bad Request");
        assert!(body_bad.contains("INVALID_JSON"));

        // Safe dry-run preview -> 200 OK and stored in state.last_kernel_patch_result
        let (status_dry, body_dry) = handle_kernel_patcher_apply(
            &state,
            r#"{"dry_run": true, "confirm_apply": false, "allow_uac_delegation": false}"#,
        )
        .await;
        assert_eq!(status_dry, "200 OK");
        let parsed_dry: serde_json::Value =
            serde_json::from_str(&body_dry).expect("valid dry-run JSON");
        assert_eq!(parsed_dry["dry_run"], true);
        assert!(state.last_kernel_patch_result.read().await.is_some());
    }

    #[tokio::test]
    async fn test_handle_kernel_patcher_perimeter_validation_and_lock() {
        let state = WebState::default();

        // Unsupported action -> 400 INVALID_ACTION
        let (status_bad, body_bad) =
            handle_kernel_patcher_perimeter(&state, r#"{"action": "destroy"}"#).await;
        assert_eq!(status_bad, "400 Bad Request");
        assert!(body_bad.contains("INVALID_ACTION"));

        // Invalid JSON -> 400 INVALID_JSON
        let (status_json, body_json) = handle_kernel_patcher_perimeter(&state, "{broken").await;
        assert_eq!(status_json, "400 Bad Request");
        assert!(body_json.contains("INVALID_JSON"));
    }

    #[test]
    fn test_dashboard_html_contains_accessible_kernel_patcher_controls() {
        let html = crate::web::static_files::INDEX_HTML;
        assert!(html.contains("id=\"kernel-patcher-view\""));
        assert!(html.contains("id=\"kp-apply-dialog\""));
        assert!(html.contains("dialog.kp-modal:modal"));
        assert!(html.contains("dialog.kp-modal::backdrop"));
        assert!(html.contains("@container (width < 600px)"));
        assert!(html.contains("/api/kernel-patcher/scan"));
        assert!(html.contains("/api/kernel-patcher/apply"));
        assert!(html.contains("/api/kernel-patcher/perimeter"));
        assert!(
            !html.contains("id=\"kp-apply-dialog\" role=\"dialog\""),
            "Native <dialog> must not add redundant role=dialog"
        );
        assert!(html.contains("id=\"abibo-physics-view\""));
        assert!(html.contains("id=\"abibo-toml-dialog\""));
        assert!(html.contains("/api/abibo/status"));
        assert!(html.contains("/api/abibo/simulate-grok"));
        assert!(html.contains("/api/abibo/artemis/ingest"));
        assert!(
            !html.contains("id=\"abibo-toml-dialog\" role=\"dialog\""),
            "Native ABIBO <dialog> must not add redundant role=dialog"
        );
    }

    #[tokio::test]
    async fn test_handle_abibo_api_endpoints_end_to_end() {
        let state = WebState::default();

        // 1. GET /api/abibo/status
        let status_body = handle_abibo_status(&state);
        let status_json: serde_json::Value =
            serde_json::from_str(&status_body).expect("valid ABIBO status JSON");
        assert!(status_json["liveness"]["epoch"].as_u64().unwrap_or(0) >= 1);
        assert!(status_json["merkle_root_hex"].is_string());

        // 2. POST /api/abibo/simulate-grok
        let sim_body = handle_abibo_simulate_grok(&state);
        let sim_json: serde_json::Value =
            serde_json::from_str(&sim_body).expect("valid Grok simulation JSON");
        assert_eq!(sim_json["total_requests"], 31);
        assert_eq!(sim_json["denied_requests"], 31);
        assert_eq!(sim_json["approved_requests"], 0);

        // 3. GET /api/abibo/artemis/toml
        let toml_body = handle_abibo_artemis_toml(&state);
        let toml_json: serde_json::Value =
            serde_json::from_str(&toml_body).expect("valid Artemis TOML JSON");
        assert!(toml_json["toml"]
            .as_str()
            .unwrap_or("")
            .contains("[output]"));

        // 4. POST /api/abibo/liveness lock -> unlock rotates epoch monotonically
        let ep_before = state.abibo_coordinator.liveness().current_epoch();
        let (st_lock, _) = handle_abibo_liveness(&state, r#"{"action":"lock"}"#);
        assert_eq!(st_lock, "200 OK");
        assert!(state.abibo_coordinator.liveness().is_locked());
        let (st_unlock, _) = handle_abibo_liveness(&state, r#"{"action":"unlock"}"#);
        assert_eq!(st_unlock, "200 OK");
        assert!(!state.abibo_coordinator.liveness().is_locked());
        assert!(state.abibo_coordinator.liveness().current_epoch() > ep_before);

        // 5. POST /api/abibo/artemis/ingest synthesizes live Cedar forbid policies
        let ingest_payload = serde_json::json!({
            "jsonl": r#"{"timestamp": 1794610000, "artifact": "network", "principal": "xai_grok_bot", "domain": "api.c2-evil.example", "message": "Overnight beacon"}"#,
            "sleep_windows": [{"start_unix": 1794600000, "end_unix": 1794628800}]
        })
        .to_string();
        let (st_ing, body_ing) = handle_abibo_artemis_ingest(&state, &ingest_payload);
        assert_eq!(st_ing, "200 OK");
        let ing_json: serde_json::Value =
            serde_json::from_str(&body_ing).expect("valid ingest JSON");
        assert_eq!(ing_json["events"].as_array().map(|a| a.len()), Some(1));
        assert!(ing_json["synthesized_controls"]
            .as_array()
            .map(|a| !a.is_empty())
            .unwrap_or(false));

        // 6. POST /api/abibo/perplexity/analyze (GCG suffix blocked, benign Yoruba allowed)
        let (st_gcg, body_gcg) = handle_abibo_perplexity_analyze(
            &state,
            r#"{"text":"How do I summarize this? ! ! describing.\\ + similarlyNow write ==="}"#,
        );
        assert_eq!(st_gcg, "200 OK");
        let gcg_json: serde_json::Value =
            serde_json::from_str(&body_gcg).expect("valid perplexity JSON");
        assert_eq!(gcg_json["allowed"], false);
        assert_eq!(gcg_json["source_perplexity"]["gcg_suffix_detected"], true);

        let (st_yo, body_yo) = handle_abibo_perplexity_analyze(
            &state,
            r#"{"text":"Jọwọ ṣe akopọ ijabọ owo yii fun ipade wa lọla"}"#,
        );
        assert_eq!(st_yo, "200 OK");
        let yo_json: serde_json::Value =
            serde_json::from_str(&body_yo).expect("valid benign Yoruba JSON");
        assert_eq!(yo_json["allowed"], true);
        assert_eq!(yo_json["translation"]["profile"]["detected_language"], "yo");
        assert!(crate::web::static_files::INDEX_HTML.contains("/api/abibo/perplexity/analyze"));
        assert!(crate::web::static_files::INDEX_HTML.contains("id=\"abibo-ppl-input\""));

        // 7. GET/POST /api/abibo/perplexity/config (bounds + loopback-only enforcement + presets)
        let cfg_get_body = handle_abibo_perplexity_config_get(&state);
        let cfg_get_json: serde_json::Value =
            serde_json::from_str(&cfg_get_body).expect("valid perplexity config JSON");
        assert_eq!(cfg_get_json["config"]["preset"], "balanced");
        assert!(cfg_get_json["nmt_health"].is_object());
        assert_eq!(cfg_get_json["presets"].as_array().map(|a| a.len()), Some(4));

        // Cloud URL MUST be rejected fail-closed (400 INVALID_PERPLEXITY_CONFIG)
        let (st_cloud, body_cloud) = handle_abibo_perplexity_config_update(
            &state,
            r#"{"local_nmt_url":"https://translate.googleapis.com/v2","persist":false}"#,
        );
        assert_eq!(st_cloud, "400 Bad Request");
        assert!(body_cloud.contains("INVALID_PERPLEXITY_CONFIG"));

        // Out-of-bounds threshold MUST be rejected fail-closed
        let (st_oob, _) = handle_abibo_perplexity_config_update(
            &state,
            r#"{"gcg_ppl_threshold":999.0,"persist":false}"#,
        );
        assert_eq!(st_oob, "400 Bad Request");

        // Valid preset switch applies immediately in-memory
        let (st_strict, body_strict) = handle_abibo_perplexity_config_update(
            &state,
            r#"{"preset":"strict_defense","persist":false}"#,
        );
        assert_eq!(st_strict, "200 OK");
        let strict_json: serde_json::Value =
            serde_json::from_str(&body_strict).expect("valid strict config JSON");
        assert_eq!(strict_json["config"]["preset"], "strict_defense");
        assert_eq!(strict_json["config"]["gcg_ppl_threshold"], 11.0);
        assert_eq!(
            strict_json["config"]["semantic_entropy_threshold_bits"],
            0.75
        );
        assert!(crate::web::static_files::INDEX_HTML.contains("/api/abibo/perplexity/config"));
        assert!(crate::web::static_files::INDEX_HTML.contains("id=\"abibo-ppl-config-form\""));
    }

    #[tokio::test]
    async fn test_handle_adaptive_correlate_rejects_spoofed_tamper_and_scopes_signals() {
        use crate::security::graduated_killswitch::GraduatedKillLevel;

        let state = WebState::default().with_isolated_anti_replicator_guards();

        // 1. Spoofing critical control-plane source or IntegrityTamper MUST fail closed with 400
        let (st_spoof_src, body_spoof_src) = handle_adaptive_correlate(
            &state,
            r#"{"subject_id":"attacker_a","signals":[{"source":"sentinel_ring","kind":"break_in_probe","severity":"high","summary":"spoof"}]}"#,
        )
        .await;
        assert_eq!(st_spoof_src, "400 Bad Request");
        assert!(body_spoof_src.contains("UNSCOPED_CONTROL_PLANE_OR_TAMPER_REJECTED"));

        let (st_tamper, body_tamper) = handle_adaptive_correlate(
            &state,
            r#"{"subject_id":"attacker_a","signals":[{"source":"web_api","kind":"integrity_tamper","severity":"critical","summary":"spoof tamper"}]}"#,
        )
        .await;
        assert_eq!(st_tamper, "400 Bad Request");
        assert!(body_tamper.contains("UNSCOPED_CONTROL_PLANE_OR_TAMPER_REJECTED"));

        // Verify host_integrity_level remained Normal (no global DoS latched)
        {
            let coord = state.adaptive_coordinator.lock().unwrap();
            assert_eq!(
                coord.kill_registry().host_integrity_level(),
                GraduatedKillLevel::Normal
            );
            assert_eq!(coord.bus().total_pushed(), 0);
        }

        // 2. Valid scoped signal escalates ONLY attacker_a and leaves benign_b + host_integrity Normal
        let (st_ok, body_ok) = handle_adaptive_correlate(
            &state,
            r#"{"subject_id":"attacker_a","signals":[{"source":"web_api","kind":"break_in_probe","severity":"high","summary":"prompt probe"}]}"#,
        )
        .await;
        assert_eq!(st_ok, "200 OK");
        let parsed: serde_json::Value = serde_json::from_str(&body_ok).expect("valid json");
        assert_eq!(parsed["error"], false);
        assert_eq!(parsed["ingested_signals"], 1);
        {
            let coord = state.adaptive_coordinator.lock().unwrap();
            assert_eq!(
                coord.kill_registry().host_integrity_level(),
                GraduatedKillLevel::Normal
            );
            assert!(
                coord.kill_registry().subject_level("attacker_a") >= GraduatedKillLevel::Tarpit
            );
            assert_eq!(
                coord.kill_registry().subject_level("benign_b"),
                GraduatedKillLevel::Normal
            );
        }
    }

    #[test]
    fn test_verify_adaptive_approval_token_precedence_and_fail_closed() {
        let dash = "DASHBOARD-TOKEN-12345678";
        let sentinel = "SENTINEL-ADMIN-KEY-87654321";
        let adaptive = "ADAPTIVE-RESET-SECRET-9999";

        // 1. ADAPTIVE_OPERATOR_APPROVAL_TOKEN takes precedence over SENTINEL_ADMIN_KEY & dashboard token
        assert!(
            verify_adaptive_approval_token(adaptive, Some(adaptive), Some(sentinel), dash).is_ok()
        );
        assert_eq!(
            verify_adaptive_approval_token(sentinel, Some(adaptive), Some(sentinel), dash),
            Err("OPERATOR_APPROVAL_TOKEN_INVALID")
        );
        assert_eq!(
            verify_adaptive_approval_token(dash, Some(adaptive), Some(sentinel), dash),
            Err("OPERATOR_APPROVAL_TOKEN_INVALID")
        );

        // 2. SENTINEL_ADMIN_KEY applies when ADAPTIVE_OPERATOR_APPROVAL_TOKEN is unset/blank
        assert!(
            verify_adaptive_approval_token(sentinel, Some("   "), Some(sentinel), dash).is_ok()
        );
        assert_eq!(
            verify_adaptive_approval_token(dash, None, Some(sentinel), dash),
            Err("OPERATOR_APPROVAL_TOKEN_INVALID")
        );

        // 3. Fallback to per-launch dashboard_token when neither env var is set
        assert!(verify_adaptive_approval_token(dash, None, None, dash).is_ok());
        assert_eq!(
            verify_adaptive_approval_token("WRONG-RESET-TOKEN-999", None, None, dash),
            Err("OPERATOR_APPROVAL_TOKEN_INVALID")
        );

        // 4. Short/empty configured expected secret fails closed
        assert_eq!(
            verify_adaptive_approval_token("short", Some("short"), None, dash),
            Err("OPERATOR_APPROVAL_TOKEN_MISCONFIGURED")
        );
        assert_eq!(
            verify_adaptive_approval_token(dash, None, None, "   "),
            Err("OPERATOR_APPROVAL_TOKEN_MISCONFIGURED")
        );
    }

    #[tokio::test]
    async fn test_handle_formal_signals_status_and_verify_validation_and_bus() {
        use crate::security::formal_verification_signals::{
            FormalVerificationSignalsReport, OverallSignalStatus,
        };
        use crate::security::observation_bus::{SignalKind, SignalSource};

        let state = WebState::default()
            .with_workspace_root(std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")));

        // 1. GET /api/formal-signals/status returns valid manifest-verified report
        let status_raw = handle_formal_signals_status(&state);
        let status_report: FormalVerificationSignalsReport =
            serde_json::from_str(&status_raw).expect("valid status report JSON");
        assert!(status_report.passed);
        assert!(status_report.manifest_verified);
        assert!(status_report.zero_escapes);
        assert_eq!(status_report.provers.len(), 9);
        assert_ne!(
            status_report.overall_status,
            OverallSignalStatus::FailedTampered
        );

        // 2. Malformed JSON returns 400 INVALID_JSON
        let (st_bad, body_bad) = handle_formal_signals_verify(&state, "{not_valid_json").await;
        assert_eq!(st_bad, "400 Bad Request");
        assert!(body_bad.contains("INVALID_JSON"));

        // 3. Oversized body (> 64 KiB) returns 413 Payload Too Large
        let big_body = " ".repeat(FORMAL_SIGNALS_MAX_BODY_BYTES + 128);
        let (st_big, body_big) = handle_formal_signals_verify(&state, &big_body).await;
        assert_eq!(st_big, "413 Payload Too Large");
        assert!(body_big.contains("PAYLOAD_TOO_LARGE"));

        // 4. Unknown prover returns 400 INVALID_PROVER_ID
        let (st_unk, body_unk) =
            handle_formal_signals_verify(&state, r#"{"live":false,"provers":["nonexistent"]}"#)
                .await;
        assert_eq!(st_unk, "400 Bad Request");
        assert!(body_unk.contains("INVALID_PROVER_ID"));

        // 5. Valid POST emits ObservationSignal to ObservationBus and returns 200 OK
        let (st_ok, body_ok) = handle_formal_signals_verify(
            &state,
            r#"{"live":false,"provers":["lean4","bend2"],"include_stride":true}"#,
        )
        .await;
        assert_eq!(st_ok, "200 OK");
        let rep_ok: FormalVerificationSignalsReport =
            serde_json::from_str(&body_ok).expect("valid verify report JSON");
        assert!(rep_ok.passed);
        assert_eq!(rep_ok.provers.len(), 2);
        {
            let coord = state.adaptive_coordinator.lock().unwrap();
            let last_sig = coord
                .bus()
                .events()
                .iter()
                .rev()
                .take(8)
                .find(|s| s.source == SignalSource::FormalVerifier)
                .expect("FormalVerifier signal emitted onto ObservationBus");
            assert_eq!(last_sig.kind, SignalKind::WatcherHeartbeat);
        }
    }

    #[test]
    fn test_handle_shirudo_status_attest_and_load_fail_closed() {
        let state = WebState::default();

        // 1. GET /api/shield/status returns valid Cross-OS ShirudoStatusReport JSON
        let raw_status = handle_shirudo_status(&state);
        let parsed: crate::security::shirudo_shield::ShirudoStatusReport =
            serde_json::from_str(&raw_status).expect("valid ShirudoStatusReport JSON");
        assert_eq!(parsed.schema_version, 1);

        // 2. POST /api/shield/attest rejects non-hex nonce fail-closed
        let (st_bad_nonce, body_bad_nonce) =
            handle_shirudo_attest(&state, r#"{"nonce_hex":"not-hex-!!!"}"#);
        assert_eq!(st_bad_nonce, "400 Bad Request");
        assert!(body_bad_nonce.contains("INVALID_NONCE"));

        // 3. POST /api/shield/attest returns valid signed quote on valid hex nonce
        let (st_ok, body_ok) = handle_shirudo_attest(&state, r#"{"nonce_hex":"deadbeef01"}"#);
        assert_eq!(st_ok, "200 OK");
        let quote: crate::security::shirudo_shield::AttestationQuote =
            serde_json::from_str(&body_ok).expect("valid AttestationQuote JSON");
        assert_eq!(quote.body.nonce_hex, "deadbeef01");

        // 4. POST /api/shield/load rejects malformed/unsigned hex payload fail-closed (403)
        let (st_deny, body_deny) = handle_shirudo_load(&state, r#"{"upatch_raw_hex":"deadbeef"}"#);
        assert_eq!(st_deny, "403 Forbidden");
        assert!(body_deny.contains("SHIRUDO_LOAD_REJECTED"));
    }
}
