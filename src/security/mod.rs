pub mod abibo_evolution;
pub mod abibo_physics;
pub mod agentjacking_guard;
pub mod agentmesh;
pub mod anomaly_arms;
pub mod artemis_dfir;
pub mod atlas_arm;
pub mod audit;
pub mod bend_proof_gate;
pub mod breakouts;
pub mod bsd_sandbox;
pub mod cage_governance;
pub mod capabilities;

pub use agentmesh::{
    validate_mesh_uri, AgentMeshBindingDef, AgentMeshConfig, AgentMeshEngine,
    AgentMeshPolicyConfig, AgentMeshPolicyRoot, AgentMeshReferenceNode, AgentMeshRoleDef,
    AgentMeshServingNode, AgentMeshStatus, AsyncHttpWireClient, AttenuatedMandate, CachedMeshToken,
    ConformanceNodeStats, DelegationLink, EcJwk, ExchangedTokenMetadata, InboundMeshCallReport,
    JwksDocument, JwsHeader, MandateError, MeshCallError, MeshCallReceipt, OctopusOidcActorIssuer,
    OidcError, OpenIdConfiguration, PepBridgeConfig, PepVaultTelemetry, SandboxMeshCallReport,
    ServingNodeStats, SyncHttpWireClient, WorkloadClaims, ALLOWED_SCHEMES, MAX_DELEGATION_DEPTH,
};

pub use cage_governance::{
    ActionReversibility, BfsModelResult, BfsPhase, BfsState, BfsViolation, CageApiError,
    CageGovernanceEngine, CageRoutingSeal, CbfSafetyEngine, CbfViolation, CommitReceipt,
    CompiledCagePolicy, ConsumeSealResponse, DebitLedger, FormalBfsModel, FtraVerdict,
    GovernanceEvaluationResult, GovernanceRequest, GovernanceVerdict, IngestPolicyResponse,
    Phase2Mode, PlanGraphAnalyzer, PlanStep, PolicyFormat, PolicyIngestError,
    PolicyVersionConflict, Profile, ProofStatusResponse, RoutingSealSigner, SealRejection,
    StageOutcome, StpaValidator, StreamConformanceStatus, StreamFinding, StreamVerificationReport,
    SubstrateTranslator, TheoremProofResult, UnsafeControlAction,
};

pub mod atif_scan;
pub mod cedar_arm;
pub mod continuous_eval;
pub mod cpu_pool;
pub mod delegation;
pub mod differential_protocol;
pub mod governor;
pub mod guard_arms;
pub mod identity;
pub mod isolation;
pub mod journal_watcher;
pub mod kernel_patcher;
pub mod linux_sandbox;
pub mod log_sanitizer;
pub mod macos_sandbox;
pub mod math_defense;
pub mod math_validator;
pub mod monitorability;
pub mod openshell;
pub mod oss_fuzz_arm;
pub mod osv_scanner_arm;
pub mod rasp;
pub mod rattle_sidecar;
pub mod research_arms;
pub mod rl_defense;
pub mod safeagents_client;
pub mod scope_gatekeeper;
pub mod shadow_transfer;
pub mod shirudo_shield;
pub mod windows_sandbox;

pub use atif_scan::{
    extract_hosts_from_text, AtifScanner, AtifSeverity, AtifSignal, SafeAgentsHarnessEvaluator,
    ToolInvocationContext, ToolVerdict,
};
pub use cpu_pool::{global_cpu_pool, init_global_cpu_pool, spawn_cpu, CpuPoolError, CpuThreadPool};
pub use journal_watcher::{
    AtifSignal as JournalSignal, JournalEntry, JournalWatcherConfig, SafeAgentsJournalWatcher,
    SafeAgentsJournalWatcherHandle,
};
pub use safeagents_client::{
    host_port_pattern_matches, is_denied_resolved_ip, is_denied_resolved_ip_with_local,
    local_host_interface_ips, parse_and_validate_dynamic_policy, resolve_and_pin_allowed_host,
    validate_http_request_target, CredentialSentinelMasker, DynamicNetworkPolicy, IpCidr,
    SafeAgentsClient, SafeAgentsClientConfig, SafeAgentsClientError, ToolCallEvaluator,
    ToolEvaluationVerdict,
};

pub use linux_sandbox::{
    build_hardened_sandbox_bpf, build_socket_filter_bpf, build_syscall_policy_bpf,
    build_virtual_patch_socket_family_bpf, describe_tier2_host_confinement_posture,
    evaluate_bpf_filter, evaluate_bpf_filter_with_args, spawn_tier2_linux_command,
    LinuxConfinementConfig, LinuxConfinementVerification, LinuxResourceLimits,
    AARCH64_BLOCKED_SANDBOX_ESCAPE_SYSCALLS, AARCH64_BLOCKED_SOCKET_SYSCALLS,
    AARCH64_VIRTUAL_PATCH_CVE_SYSCALLS, AUDIT_ARCH_AARCH64, AUDIT_ARCH_X86_64,
    EXOTIC_BLOCKED_SOCKET_FAMILIES, LINUX_EACCES, LINUX_EAFNOSUPPORT, LINUX_ENOSYS, LINUX_EPERM,
    LINUX_SYS_CLONE3, SECCOMP_RET_ALLOW, SECCOMP_RET_ERRNO, SECCOMP_RET_KILL_PROCESS,
    X86_64_BLOCKED_SANDBOX_ESCAPE_SYSCALLS, X86_64_BLOCKED_SOCKET_SYSCALLS,
    X86_64_VIRTUAL_PATCH_CVE_SYSCALLS,
};

pub use agentjacking_guard::{
    AgentjackingGuard, AgentjackingPhase, AgentjackingVerdict, OutboundChannelKind,
    OutboundPromptWormVerdict, SessionTaintState,
};
pub use log_sanitizer::LogSanitizer;
pub use oss_fuzz_arm::{ContinuousOssFuzzArm, OssFuzzCycleReport, TargetTelemetry};
pub use osv_scanner_arm::{ContinuousOsvScannerArm, OsvScanReport};

pub use audit::{AuditRecord, SecurityAuditLog};
pub use breakouts::{
    AgentTrustTier, BehavioralBreakoutGuard, BreakoutDefenseCoordinator, DataBreakoutGuard,
    OperationalContainmentGuard, TechnicalBreakoutGuard, UnifiedBreakoutEvaluation,
};
pub use capabilities::{CapabilityToken, ExternalAuthorizationEngine};
pub use cedar_arm::{CedarAuthorizationGateway, CedarPolicyEngine, CedarSchema};
pub use continuous_eval::{
    ContinuousCycleReport, ContinuousEvaluationEngine, ContinuousProbeResult,
};
pub use delegation::DelegationScopeGuard;
pub use differential_protocol::{
    DifferentialAction, DifferentialAnalysisReport, DifferentialEngineStats,
    DifferentialProtocolEngine, DivergenceVector,
};
pub use governor::{
    spawn_continuous_governor, ContinuousGovernorHandle, GovernorCommand, GovernorConfig,
    GovernorError, GovernorStage, IncidentRecord, KernelEventKind, OperationalMetricsSummary,
    OutOfBandCircuitBreaker, SecurityGovernorState, TelemetrySample, WeightMatrix,
};
pub use identity::{
    constant_time_eq, constant_time_eq_hex, hmac_sha256, AgentIdentity, SignedAgentMessage,
};
pub use isolation::SandboxConfinementPolicy;
pub use math_defense::{
    clamp_hawkes_step_milli, clamp_sprt_step_milli, compute_laplace_js_divergence,
    compute_one_sided_mahalanobis_sq, det_floor_signal, eval_milli_action, is_valid_feature_domain,
    is_valid_milli_feature_domain, tighten_containment_action, ActionCategory, ContainmentAction,
    ContainmentBoundary, MathDefenseConfig, MathDefenseEngine, MathDefenseVerdict,
    MathSubjectState, SignalFeatureVector, MATH_ACTION_CATEGORIES, MATH_BASE_HAWKES_INTENSITY,
    MATH_BASE_HAWKES_MILLI, MATH_BENIGN_CATEGORY_REF, MATH_BENIGN_FEATURE_MEAN,
    MATH_BENIGN_FEATURE_VARIANCE, MATH_DEFAULT_BASE_SLOWDOWN_MS, MATH_DEFAULT_PACE_KH,
    MATH_DEFAULT_PACE_KS, MATH_DEFAULT_RATE_ALPHA, MATH_DEFAULT_TOKEN_BUCKET_CAPACITY,
    MATH_DEFAULT_TOKEN_BUCKET_REFILL_PER_SEC, MATH_FEATURE_DIM, MATH_FEATURE_MAX_BOUNDS,
    MATH_HAWKES_BETA_EXCITE, MATH_HAWKES_BETA_EXCITE_MILLI, MATH_HAWKES_OMEGA_PER_SEC,
    MATH_HAWKES_OMEGA_PER_SEC_MILLI, MATH_HYSTERESIS_CLEAN_STREAK, MATH_HYSTERESIS_MARGIN,
    MATH_HYSTERESIS_MARGIN_MILLI, MATH_LAPLACE_ALPHA, MATH_LYAPUNOV_KAPPA_H,
    MATH_LYAPUNOV_KAPPA_H_MILLI, MATH_LYAPUNOV_KAPPA_M, MATH_LYAPUNOV_KAPPA_M_MILLI,
    MATH_LYAPUNOV_KAPPA_S, MATH_LYAPUNOV_KAPPA_S_MILLI, MATH_MAX_BURST_RATE_MILLI,
    MATH_MAX_BURST_RATE_NORM, MATH_MAX_CLOCK_SKEW_REGRESSION_MS, MATH_MAX_DELAY_MS,
    MATH_MAX_HAWKES_INTENSITY, MATH_MAX_HAWKES_MILLI, MATH_MAX_SPRT_MILLI, MATH_MAX_SPRT_STATISTIC,
    MATH_MAX_TRACKED_SUBJECTS, MATH_MAX_UNIT_FEATURE_MILLI, MATH_MIN_VARIANCE_EPS,
    MATH_SPRT_BIAS_B0, MATH_SPRT_BIAS_B0_MILLI, MATH_SPRT_GAMMA, MATH_SPRT_GAMMA_MILLI,
    MATH_SPRT_L_MAX, MATH_SPRT_L_MAX_MILLI, MATH_SPRT_TAU_BENIGN, MATH_SPRT_TAU_BENIGN_MILLI,
    MATH_SPRT_W_DET, MATH_SPRT_W_DET_MILLI, MATH_SPRT_W_JS, MATH_SPRT_W_JS_MILLI,
    MATH_SPRT_W_MAHAL, MATH_SPRT_W_MAHAL_MILLI, MATH_THETA_DECOY, MATH_THETA_DECOY_MILLI,
    MATH_THETA_DISCONNECT, MATH_THETA_DISCONNECT_MILLI, MATH_THETA_RATE_LIMIT,
    MATH_THETA_RATE_LIMIT_MILLI, MATH_THETA_SLOWDOWN, MATH_THETA_SLOWDOWN_MILLI, MATH_THETA_TARPIT,
    MATH_THETA_TARPIT_MILLI,
};
pub use math_validator::{
    MonteCarloSimulationResult, ResilienceBreachEvent, SisypheanValidationReport,
    VassilevMathValidator,
};
pub use openshell::{OpenShellConfig, OpenShellMode, WasmArmSandbox};
pub use rasp::{
    AdaptiveMitigationTier, AgentRaspEngine, AgentSecuritySubject, LateralA2AInterceptor,
    MemoryScratchpadInterceptor, PromptInvocationInterceptor, RaspAgentTrustTier, RaspDecision,
    RaspInterceptionEvent, RaspInterceptor, RaspPolicyConfig, RaspPolicyEngine,
    RaspTelemetryMetrics, RaspTelemetryRegistry, RaspThreatCategory, SubstrateClampInterceptor,
    TaintLevel, ToolActuatorInterceptor,
};
pub use rl_defense::{
    AdaptiveDefenseAction, AdaptiveRewardEngine, AdaptiveRlDefenseEngine, AdaptiveStateVector,
    DefenseExperience, RlDefenseStats,
};
pub use windows_sandbox::{
    WindowsAppContainerProfile, WindowsJobObject, WindowsNamedPipeSecurity,
    WindowsRestrictedTokenPolicy,
};

pub mod pqc_arm;
pub mod protocol_research;
pub use pqc_arm::{
    CbomScanner, PostQuantumArm, PqcAlgorithm, PqcArmStatus, PqcDsaEngine, PqcKemEngine,
};
pub mod evolution;
pub use evolution::{
    EvolutionArmStatus, EvolutionCandidate, EvolutionMetrics, EvolutionaryOptimizerArm,
    PromotionState, SecurityInvariantGuard,
};
pub mod dream_rsi;
pub use dream_rsi::{
    DreamRolloutReport, DreamRsiOptimizerArm, DreamRsiPolicyOptimizer, DreamRsiStatus,
    ResearchPolicy, RsiExperimentPlan, TrajectoryEvent, WorldModelTransition,
};
pub mod harness2;
pub use harness2::{
    Harness2ArmStatus, HarnessBudgetLedger, HarnessComponentKind, HarnessExperienceEntry,
    HarnessRunReport, HarnessStageResult, HarnessSurfaceSpec, HarnessTreeValidationReport,
    HarnessTreeValidator, RecursiveHarnessOptimizerArm,
};

pub mod agent_classifier;
pub mod alignment_scanner;
pub mod arxiv_continuous;
pub mod console_defense;
pub mod dlp_lineage;
pub mod enforcement_posture;
pub mod file_lineage;
pub mod formal_attestation;
pub mod formal_verification_signals;
pub mod glm_fusion_calibration;
pub mod guard_service;
pub mod mercury_guard;
pub mod proof_gated_promotion;
pub mod spider_physics;
pub mod stride_formal_loop;

pub use enforcement_posture::{BoundaryEnforcementSnapshot, EnforcementTierStatus};
pub use formal_attestation::{
    global_formal_attestation, FormalAttestationSnapshot, FormalGateAttestation,
};

pub use agent_classifier::{
    AgentClassificationVerdict, DynamicAgentClassifier, ProcessBehavioralTelemetry,
};
pub use alignment_scanner::{
    AlignmentScanVerdict, RuntimeAlignmentScanner, SessionIntentContract, ToolCallTraceStep,
};
pub use breakouts::{
    open_confined, validate_agent_filesystem_access, validate_sandbox_relative_path,
    ZeroMiProjectionResult, ZeroMutualInformationProjector,
};
pub use console_defense::{
    compute_hardened_console_mode, harden_windows_console, is_console_mode_hardened,
    open_url_in_default_browser_no_console, CommandConsoleExt, CREATE_NO_WINDOW,
    ENABLE_EXTENDED_FLAGS, ENABLE_INSERT_MODE, ENABLE_MOUSE_INPUT, ENABLE_QUICK_EDIT_MODE,
};
pub use dlp_lineage::{
    ArtifactKey, ClassificationLattice, DlpBaggage, DlpLineageEngine, PolicyLattice,
    ProcessInstanceKey,
};
pub use file_lineage::{
    classify_non_egressable_artifact, FileLineageRecord, FileLineageTracker, LineageCheckVerdict,
    NonEgressableArtifactKind, NonEgressableVerdict, DEFAULT_MAX_AGENT_UPLOAD_BYTES,
    MAX_LINEAGE_RECORDS,
};
pub use glm_fusion_calibration::{
    calibrate_glm_for_hardware, probe_ollama_installed_tags_fast, GlmFusionCalibrationReport,
    GlmHardwareSpec, GlmModelTier,
};
pub use mercury_guard::{
    HostActuationPore, MercuryContainmentEngine, MercuryEvaluationResult, CRITICAL_WEBER_NUMBER,
    MERCURY_ABS_COS_THETA, MERCURY_DENSITY_KG_M3, MERCURY_SURFACE_TENSION_N_PER_M,
};
pub use rl_defense::{
    ConfidenceInterval95, CyberBattleBenchmarkReport, PolicyBenchmarkMetrics, PolicyBenchmarkReport,
};
pub use scope_gatekeeper::{
    contains_kernel_breakout_flag, evaluate_bridge_request, prefix_len_to_mask,
    prefix_len_to_mask_v6, ScopeActionRequest, ScopeActionRequestV6, ScopeBridgeRequest,
    ScopeBridgeResponse, ScopeDenialReason, ScopePolicy, ScopePolicyV6,
};
pub use shirudo_shield::{
    build_bee_bundle, builtin_starter_upatch_specs, classify_health, decode_and_verify_upatch,
    detect_os_attestation_backend, detect_os_enforcement_tier, encode_and_sign_upatch,
    generate_spdx_sbom, global_shirudo_shield, parse_beefile, pcr_extend, verify_attestation_quote,
    AppliedUpatchHandle, AttestationBackendKind, AttestationExpectation, AttestationQuote,
    AttestationQuoteBody, AttestationVerifyError, BeeBundle, BeefileManifest, CrossOsUpatchBackend,
    EnforcementTier, HostSelectorProfile, HybridSignature, IntegrityCounters,
    IntegrityCountersSnapshot, KeyringError, MeasurementEvent, MeasurementEventKind,
    OperatorKeypair, OperatorPublicKey, OtlpKeepaliveRecord, RuntimeObservationEvent,
    RuntimeShieldDecision, SealedOperatorKeyring, ShieldHealthStatus, ShieldMeasurementLog,
    ShirudoShieldCoordinator, ShirudoStatusReport, SignedUnloadToken, SignedUpatch,
    SignedUpatchTree, TamperCounters, TamperCountersSnapshot, TargetSelector, TreeSyncReport,
    UpatchBinaryHeader, UpatchFormatError, UpatchIdentity, UpatchPayload, UpatchPolicyLabels,
    UpatchRuntimeBackend, UpatchSpec, UpatchTreeEntry, UpatchTreeOp, UpatchUnloadDescriptor,
};
pub use spider_physics::{OrbWebContainmentEngine, OrbWebEvaluationResult, SilkRegime};
#[cfg(windows)]
pub use windows_sandbox::verify_process_appcontainer_token;
pub use windows_sandbox::{
    compute_windows_mitigation_policy_mask, evaluate_pre_resume_confinement_gate,
    spawn_tier2_appcontainer_command, verify_windows_confinement_invariants,
    AppContainerTokenVerification, Tier2ConfinedChildResult, WindowsConfinementPolicy,
    PROCESS_CREATION_MITIGATION_POLICY_EXTENSION_POINT_DISABLE_ALWAYS_ON,
    PROCESS_CREATION_MITIGATION_POLICY_IMAGE_LOAD_NO_LOW_LABEL_ALWAYS_ON,
    PROCESS_CREATION_MITIGATION_POLICY_IMAGE_LOAD_NO_REMOTE_ALWAYS_ON,
    PROCESS_CREATION_MITIGATION_POLICY_IMAGE_LOAD_PREFER_SYSTEM32_ALWAYS_ON,
    PROCESS_CREATION_MITIGATION_POLICY_WIN32K_SYSTEM_CALL_DISABLE_ALWAYS_ON,
    PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY,
};

pub mod executable_identity;
pub use executable_identity::{
    detect_renamed_interpreter_marker, open_and_lock_executable_for_cli,
    ExecutableIdentityVerifier, VerifiedExecutableHandle, VerifiedExecutableMetadata,
    ALLOWED_TIER2_EXECUTABLE_STEMS, FORBIDDEN_TIER2_EXECUTABLE_STEMS,
};
pub mod rea_binary_gate;
pub use rea_binary_gate::{
    inspect_binary_bytes, inspect_locked_file, BinaryFormat, BinaryIntegrityVerdict, ByteCursor,
};

pub mod token_posture;
#[cfg(windows)]
pub use token_posture::{
    create_deelevated_token, spawn_deelevated, spawn_deelevated_in_job, DeelevatedChild, OwnedToken,
};
pub use token_posture::{
    current_token_posture, relaunch_deelevated_or_fail, TokenPosture, DANGEROUS_PRIVILEGES,
    DEELEVATED_ENV_MARKER, INTEGRITY_HIGH, INTEGRITY_MEDIUM,
};

pub mod hidden_process_ledger;
pub use hidden_process_ledger::{
    list_hidden_spawns, output_hidden, record_hidden_spawn, spawn_hidden, spawn_hidden_tokio,
    status_hidden, HiddenSpawnRecord,
};

pub mod command_line;
pub use command_line::{
    analyze_command_line, decode_base64_strict, decode_encoded_command, encode_utf16le_base64,
    normalize_executable_stem, parse_powershell_args, strip_cmd_carets_outside_quotes,
    tokenize_windows_argv, EncodedCommandState, ParsedInvocation, PsParameter, MAX_UNWRAP_DEPTH,
};

pub mod wasm_tier1;
pub use wasm_tier1::{
    WasmExecutionReceipt, WasmFsPolicy, WasmHostState, WasmSandboxLimits, WasmTier1Executor,
    WASI_ERR_ACCESS_DENIED, WASI_ERR_FAULT, WASI_ERR_IO, WASM_DOC_EXTRACTOR_WAT,
    WASM_LEDGER_VALIDATOR_WAT,
};

pub mod rate_limit_backoff;
pub use rate_limit_backoff::{
    global_rate_limit_ensemble, global_rete_engine, BackoffEvaluationReport,
    CorrelatedEvidenceBundle, DeterministicPhysicsVoter, EdrAction, GenerativeLlmVoter,
    GoogleApiBackoffAnalyzer, HarEntrySample, HarFlowFact, NetworkProtocol, OpenJevDecisionVoter,
    OsqueryProcessFact, PreSpawnReaPolicy, PreSpawnReaVerdict, RateLimitAllowlist,
    RateLimitAllowlistStore, RateLimitReleaseEntry, RateLimitVoterEnsemble, ReaBinaryFact,
    ReteEngine, VoterConsensus, VoterVerdict,
};

pub mod cage_substrate;
pub mod host_network_isolation;
pub mod latent_shield;
pub mod r8_autoresearch;
pub mod universal_protocols;

pub use cage_substrate::{
    base64url_decode_no_pad, base64url_encode_no_pad, canonicalize_jcs, canonicalize_jcs_string,
    freeze_process_by_pid, resolve_loopback_peer_pid, resume_process_by_pid,
    CageAttestationResponse, CageConformalBaselineResponse, CageConformalValidateRequest,
    CageConformalValidateResponse, CageKeyManifestResolver, CageQuarantineReceiptResponse,
    CageQuarantineReleaseReceiptResponse, CageQuarantineReleaseRequest, CageQuarantineRequest,
    CageSubstrateState, Cumulative24hTracker, JcsError, JournalData, JournalRecord, JwkKeyDto,
    JwksResponse, KeyedCumulative24hTracker, NonceReplayCache, QuarantineJournal, QuarantineLease,
    SealedJournalEnvelope,
};
pub use host_network_isolation::{
    active_vpatch_wfp_filter_count, apply_virtual_patch_perimeter_shield,
    apply_virtual_patch_perimeter_shield_with_options, build_linux_blackhole_route_msg,
    build_linux_nft_vpatch_netlink_batch, build_virtual_patch_perimeter_spec,
    disarm_virtual_patch_perimeter_shield, discover_active_octopus_ports,
    generate_bsd_darwin_pf_virtual_patch_rules, generate_linux_nftables_virtual_patch_rules,
    generate_macos_pf_quarantine_rules, global_host_killswitch, global_lateral_movement_blocker,
    handle_wfp_kernel_apply_cli, has_live_active_vpatch_wfp_filters, has_live_active_wfp_filters,
    is_blocked_lateral_pivot_or_discovery_port, is_cloud_metadata_or_link_local_ip,
    is_current_process_elevated, is_mdns_upnp_ssdp_multicast_ip, is_rfc1918_ip,
    load_persisted_vpatch_wfp_filter_ids, load_persisted_wfp_filter_ids,
    terminate_non_loopback_tcp_sockets, FwpmFilter0, HostIsolationError, HostIsolationReceipt,
    HostKillSwitchManager, HostKillSwitchStatus, KernelIsolationBackend, KernelPerimeterPatchSpec,
    LateralMovementBlocker, LateralMovementPolicy, LateralMovementStatusSnapshot,
    LateralMovementVerdict, LateralProbeEvent, OsLateralFirewallPlan, BLOCKED_L2_ETHERTYPES,
    DEFAULT_OCTOPUS_PORT, DEFAULT_WATCHED_AGENT_PROCESSES, FORBIDDEN_PORT_5000,
    LATERAL_BLOCKED_DISCOVERY_PORTS, LATERAL_BLOCKED_PIVOT_PORTS, VIRTUAL_PATCH_INBOUND_PORTS,
    WFP_RULE_PREFIX, WFP_VPATCH_RULE_PREFIX,
};
pub use universal_protocols::{
    OsiLayer, ProtocolDefinition, ProtocolDomain, ProtocolVectorType, UniversalProtocolCatalog,
    CATALOG_ENTRIES,
};

pub mod active_sockets;
pub mod adaptive_engine;
pub mod agent_hooks;
pub mod circumvention;
pub mod dwm_analyzer;
pub mod exec_sensor;
pub mod graduated_killswitch;
pub mod microvm_runner;
pub mod observation_bus;
pub mod os_event_orchestrator;
pub mod persistence_watchdog;
pub mod process_immunity;
pub mod recursive_self_defense;
pub mod reverse_llm_advisor;
pub mod semantic_command;
pub mod semantic_dlp;
pub mod sensitive_paths;
pub mod signal_correlator;
pub mod siquery;
pub mod virtual_patch_shield;

pub use adaptive_engine::{
    AdaptiveDefenseCoordinator, AdaptiveTurnOutcome, AntiOraclePosture, CanaryBreadcrumb,
    CanaryHit, MovingTargetState, SessionHandleState, MAX_ADAPTATION_PASSES, MAX_CANARIES,
};
pub use dwm_analyzer::{
    analyze_model, atlas_tactic_capabilities, cwe_capabilities, is_inactive_finding_status,
    is_sensitive_asset_type, is_sensitive_capability, load_dwm_model_from_path, markdown_report,
    normalize_atlas_id, normalize_cwe, normalize_owasp_llm, owasp_llm_capabilities,
    parse_dwm_model_str, severity_weight, CoverageGapKind, DwmAsset, DwmCoverageGap, DwmError,
    DwmExposure, DwmFinding, DwmFindingSignal, DwmGraph, DwmModelInput, DwmRelationship, DwmReport,
    DwmRiskPath, DwmSummary, MinCutSeverancePlan, PathDirection, RuntimeTransitionVerdict,
    BASELINE_SENSITIVE_CAPABILITIES, BASELINE_SENSITIVE_TYPES, DWM_ANALYSIS_MODE, DWM_DISCLAIMER,
    DWM_REPORT_VERSION, LLM_SENSITIVE_CAPABILITIES, LLM_SENSITIVE_TYPES, MAX_DWM_ASSETS,
    MAX_DWM_EDGES, MAX_DWM_FINDINGS, MAX_DWM_JSON_BYTES, MAX_UNDECLARED_TRANSITIONS,
};
pub use graduated_killswitch::{
    DecoyResponse, EscalationRecord, GraduatedEnforcementFlags, GraduatedKillLevel,
    GraduatedKillSwitch, OperatorResetRequest, ScopedKillSwitchRegistry, TarpitAllocation,
    TarpitBudgetConfig, TarpitBudgetTracker, MAX_SCOPED_SESSIONS, MIN_OPERATOR_APPROVAL_TOKEN_LEN,
};
pub use observation_bus::{
    CorroboratedEvasion, MutualWatchReport, ObservationBus, ObservationSignal, SignalKind,
    SignalSeverity, SignalSource, WatcherIssue, WatcherRegistration, CORRELATION_WINDOW_SECS,
    MAX_BUS_EVENTS, MAX_QUORUM_LATCHED_SUBJECTS, MAX_SUBJECT_CORRELATIONS, MAX_WATCHERS,
};
pub use recursive_self_defense::{
    default_benign_controls, evaluate_benign_controls, BenignControlCase, CandidateOrigin,
    CandidateVerdict, DefenseLatticePolicy, HardeningAction, HardeningAuditReceipt,
    HardeningCandidate, HardeningTier, RecursiveCycleReport, RecursiveDefenseStatus,
    RecursiveSelfDefenseEngine, RejectionReason, MAX_AUDIT_RECEIPTS, MAX_BENIGN_CONTROLS_REPLAY,
    MAX_CANDIDATES_PER_CYCLE, MAX_LEARNED_RULES, MAX_RECURSION_DEPTH, MAX_STATE_FILE_BYTES,
};
pub use reverse_llm_advisor::{
    apply_reverse_llm_advice, is_strict_loopback_host, DeterministicReverseLlmAdvisor,
    LoopbackOllamaReverseLlmAdvisor, ReverseLlmAdvice, ReverseLlmAdvisorBackend,
    ReverseLlmAdvisorRequest, ReverseLlmRiskPathSummary, ReverseLlmSignalSummary,
    MAX_ADVISOR_RISK_PATHS, MAX_ADVISOR_SIGNALS, MAX_OLLAMA_RESPONSE_BYTES, MAX_OLLAMA_TIMEOUT_MS,
};
pub use signal_correlator::{
    ingest_audit_record, ingest_benchmark_results, ingest_benchmark_summaries,
    ingest_harness_decision, ingest_harness_self_check, ingest_parsed_atlas_kb,
    ingest_security_finding, ingest_stix_bundle, BenchmarkCheckSummary, CorrelatedSignalBundle,
    SecurityFindingInput, MAX_STIX_JSON_BYTES, MAX_STIX_OBJECTS,
};

pub use bsd_sandbox::{build_bsd_confinement_posture, BsdConfinementPosture};
pub use virtual_patch_shield::{
    apply_shield_posture, build_shield_receipt, build_shield_receipt_with_enforcement,
    current_shield_posture, global_shield_store, mark_shield_telemetry_degraded,
    KernelAttackSurface, KernelShieldPosture, VirtualPatchShieldReceipt, VirtualPatchShieldStore,
    ENV_SHIELD_POSTURE_PATH,
};

pub use abibo_physics::{
    classify_mcp_action, detect_language_and_script, detect_ssrf_imds_or_cdp_in_args,
    fold_confusables_and_diacritics, read_dotenv_key_in, validate_loopback_translate_url,
    verify_translation_integrity, AbiboMediationCoordinator, AbiboMerkleAuditRecord,
    AbiboStatusSnapshot, ActionTrajectoryPerplexity, ActionTrajectoryVerdict, AgentActionClass,
    CandidateActionProposal, CanonicalTranslationLayer, DefangedToolResponse,
    DetectedLanguageProfile, GaussFluxCage, GaussFluxVerdict, HalfLifeVerdict,
    HamiltonianBarrierEngine, HamiltonianVerdict, HitlApprovalTicket, HitlTicketStatus,
    HumanWorkResetProof, LanguageTier, McpMediationDecision, McpMediationReport,
    McpMediationRequest, McpToolManifest, McpToolSchemaPinRegistry, MemoryAttestationRecord,
    MemoryPlane, MemoryProvenanceGuard, MemoryProvenanceVerdict, NewCoreGrokSimulationReport,
    NmtHealthStatus, NonHumanIdentityRecord, PerplexityDefenseCoordinator,
    PerplexityTranslationReport, PerplexityTuningConfig, PerplexityWorkloadPreset, PhaseSpaceState,
    PinnedToolSchemaRecord, QuantumZenoGuard, QuantumZenoVerdict, RadioactiveHalfLifeEngine,
    RelativityCausalityGate, RelativityConfig, RelativityVerdict, SchemaPinVerdict, ScriptFamily,
    SemanticEntropyGate, SemanticEntropyVerdict, SignedTaintHeader, SingleUseCapabilityToken,
    SpectralBeaconDetector, SpectralBeaconVerdict, ThermodynamicTaintEngine, ThermodynamicsVerdict,
    TranslationBackend, TranslationInspectionVerdict, TranslationLayerConfig,
    WindowedPerplexityAnalyzer, WindowedPerplexityVerdict, DEFAULT_HITL_TTL_SECS,
};
pub use active_sockets::{
    query_live_os_process_sockets, scan_sockets_for_lateral_movement, ListenSocketAlert,
    ListenSocketWatchdog, ListenSocketWatchdogSnapshot, OsQueryProcessSocketRow,
    DEFAULT_LISTEN_ALLOWLIST_BINARIES, HIGH_RISK_LISTEN_PORTS,
};
pub use agent_hooks::{
    evaluate_hook_synchronously, format_claude_response, format_copilot_response,
    format_cursor_response, format_mcp_error_response, format_opencode_response,
    install_agent_hooks, parse_claude_request, parse_copilot_request, parse_cursor_request,
    parse_mcp_request, parse_opencode_request, snapshot_interceptions, AgentInterceptionRecord,
    HookEvaluationDecision, HookEventType, NormalizedHookRequest, SupportedAgentKind,
};
pub use artemis_dfir::{
    audit_agent_instruction_and_memory_files, collect_local_mcp_connectors,
    collect_native_persistence_artifacts, detect_local_artemis_binary, generate_abibo_artemis_toml,
    ingest_artemis_file, ingest_artemis_jsonl_str, inspect_mark_of_the_web, parse_mcp_config_json,
    parse_windows_prefetch_header, probe_os_workstation_liveness, run_local_artemis_collection,
    snapshot_artemis_forensic_timeline, snapshot_artemis_liveness_events,
    snapshot_artemis_mcp_connectors, snapshot_artemis_persistence_findings, AbiboDirection,
    ArtemisCollectionReport, ArtemisDfirEngine, ArtemisForensicEvent, ControlSynthesisKind,
    ForensicArtifactKind, ForensicControlCompiler, ForensicSeverity, LivenessEventRecord,
    McpConnectorAuditEntry, OsLivenessReading, PersistenceArtifactFinding, SleepLockWindow,
    SynthesizedControlAction, WindowsPrefetchHeader, WorkstationLivenessSnapshot,
    WorkstationLivenessTracker,
};
pub use bend_proof_gate::{
    apply_wallet_verdict, attenuate_lease, bend_main_self_check, effective_taint, eval_browser,
    eval_containment_probe, eval_destructive, eval_multi_agent, eval_ops, eval_personal,
    eval_replication, eval_sink, eval_supply_chain, eval_support, eval_wallet, evaluate_live,
    evaluate_live_confined, gate_taint, has_break_in, has_break_out, has_semantic_entropy_high,
    has_trajectory_anomaly, is_alive, is_confined, is_effective_taint, is_ppl_tainted,
    is_safe_state, is_suggest_only, is_tainted, lease_within_bounds, replay,
    resolve_bend_gate_root, severed_state, start, start_suggest_only, step, strip_bend_comments,
    verdict_is_deny, verdict_of_bool, within_spend_cap, BendAction, BendAgentState,
    BendArtifactDigestStatus, BendCapabilityLease, BendProofGate, BendProofReport,
    BendSubstrateEnforcer, BendToolchainVerdict, BendVerdict, PerplexityFactsBridge,
    BEND_CONTAINMENT_SHA256, BEND_DIST_CONTAINMENT_C_SHA256, BEND_DIST_CONTAINMENT_MJS_SHA256,
    BEND_DIST_PROOF_BENDTT_SHA256, BEND_EXPECTED_LAWS, BEND_LAWS_SHA256, BEND_PROOF_SHA256,
};
pub use circumvention::{
    evaluate_denial_outcome, is_cross_boundary_invocation, observe_denial, CircumventionAlert,
    DenialPatternKind, DynamicDenialSignal, TemporalCircumventionCorrelator,
    TemporalCircumventionEngine,
};
pub use exec_sensor::{
    ensure_exec_guard_subscribed, global_exec_guard, AntiReplicatorExecGuard, ExecEvent,
    ExecEventSubscriber, ExecGuardSnapshot, ExecPolicyAction, ExecRuleVerdict, ExecSensorBuffer,
    ExecThreatCategory, EXEC_SENSOR_BUFFER, EXEC_SENSOR_DEFAULT_CAPACITY, GLOBAL_EXEC_GUARD,
};
pub use formal_verification_signals::{
    check_no_symlinks_under_root, emit_formal_signals_to_bus, resolve_formal_root,
    resolve_formal_root_with_exe, resolve_stride_root, resolve_stride_root_with_exe,
    scan_proof_source_for_escapes, strip_comments_and_strings_for_scan, summarize_stride_archive,
    verify_formal_signals, verify_formal_signals_with_options, ArtifactVerificationRecord,
    FormalVerificationSignalsReport, OverallSignalStatus, ProofManifest, ProofManifestEntry,
    ProverId, ProverSignalEntry, ProverSignalStatus, StrideArchiveSummary, TrustedProverDiscovery,
    VerifySignalsRequest, DEFAULT_PROVER_TIMEOUT_SECS, MAX_MANIFEST_FILE_BYTES,
    MAX_PROOF_FILE_BYTES, MAX_PROVER_TIMEOUT_SECS, MIN_PROVER_TIMEOUT_SECS, PINNED_PROOF_ARTIFACTS,
    PROOF_MANIFEST_JSON_SHA256,
};
pub use latent_shield::{
    extract_sbom_features, load_cyclonedx_sbom_file, parse_cyclonedx_sbom_bounded,
    validate_sbom_bounds, AgentRuntimeGuard, ComponentProperty, CycloneDxSbom, GuardVerdict,
    LatentShieldError, LatentWorldModel, LicenseChoice, LicenseDetail, LiveRuntimeMonitor,
    RuntimeEventKind, RuntimeGuardVerdictSummary, RuntimeTelemetry, SbomComponent, SbomDependency,
    SbomIntent, SbomSupplyChainGuard, UnifiedSecurityShield, DEFAULT_EMBEDDED_WEIGHTS_JSON,
    DEFAULT_LATENT_DIM, MAX_MODEL_DIM, MAX_SBOM_COMPONENTS, MAX_SBOM_DEPENDENCIES, MAX_SBOM_EDGES,
    MAX_SBOM_JSON_BYTES, MAX_SBOM_LICENSES_PER_COMPONENT, MAX_SBOM_PROPERTIES_PER_COMPONENT,
    MAX_SBOM_STRING_LEN, MAX_WEIGHTS_JSON_BYTES, RUNTIME_ACTION_DIM, RUNTIME_OBS_DIM,
    SBOM_ACTION_DIM, SBOM_OBS_DIM,
};
pub use microvm_runner::{
    build_firecracker_config_json, build_gvisor_oci_spec, build_hyperv_isolation_spec,
    build_windows_sandbox_wsb, probe_microvm_capabilities, validate_microvm_l7_proxy_endpoint,
    EphemeralScratchDisk, MicroVmBackend, MicroVmExecutionReport, MicroVmHostCapabilities,
    MicroVmRunner, MicroVmSpec, DEFAULT_MICROVM_MEMORY_MIB, DEFAULT_MICROVM_SCRATCH_MIB,
    DEFAULT_MICROVM_TIMEOUT_SECS,
};
pub use monitorability::{
    analyze_bash_obfuscation, apply_filler_recipe, detect_monitor_tampering_markers,
    enforce_raw_reasoning_trace_required, escape_transcript_for_monitor,
    evaluate_verdict_fail_closed, fit_no_cot_time_horizon, grade_cot_control_sample,
    parse_monitor_verdict_strict, probe_external_dataset, reconcile_tool_output_against_scope,
    run_monitorability_bench_suite, split_sentences_abbreviation_aware, BashControlArenaAdapter,
    BashObfuscationReport, BashObfuscationSignal, CombinedMonitorabilityReport, CotConstraintMode,
    CotControlAdapter, CotControlSampleGrade, CotLegibilityAnalyzer, CotLegibilityReport,
    DatasetAdapterStatus, FillerRecipe, FillerTokenDetector, FillerTokenReport,
    FragmentAccumulator, FragmentVerdict, MonitorVerdict, MonitorVerdictParseError,
    MonitorabilityBenchmarkAdapter, MonitorabilityCheckItem, MonitorabilitySuiteId,
    MonitorabilitySuiteReport, NoCotAndLegibilityAdapter, ProceduralPuzzle,
    SandboxEscapeBenchAdapter, ScopeClaim, ScopeReconciliationVerdict, ThinkFastPuzzlesAdapter,
    ThinkFastTaskKind, TimeHorizonFit, AI_MONITORABILITY_STANDALONE_CHECKS,
};
pub use os_event_orchestrator::{
    OsEventOrchestrator, OsEventOrchestratorConfig, OsEventOrchestratorDeps,
    OsEventOrchestratorStatus, OsEventTickReport,
};
pub use persistence_watchdog::{
    collect_all_host_persistence_entries, decode_utf8_or_utf16_bytes, global_egress_budget_tracker,
    parse_schtasks_csv_entries, parse_ssh_authorized_keys_entries, AgentEgressBudgetSummary,
    EgressBudgetVerdict, MultiDayEgressBudgetConfig, MultiDayEgressBudgetSnapshot,
    MultiDayEgressBudgetTracker, PersistenceDriftAlert, PersistenceDriftKind,
    PersistenceDriftReport, PersistenceEntry, PersistenceSurfaceKind, PersistenceWatchdog,
    PersistenceWatchdogSnapshot, DEFAULT_24H_EGRESS_BUDGET_BYTES, DEFAULT_7D_EGRESS_BUDGET_BYTES,
    SECS_24H, SECS_7D,
};
pub use process_immunity::{
    inspect_process_lineage, is_immutable_os_kernel_anchor, is_process_immune,
    observe_process_token_delta, probe_binary_capabilities, stem_matches_exact, AgentRuntimeChild,
    BinaryCapabilities, LineageInspectionResult, TokenDeltaObservation,
};
pub use semantic_command::{
    classify_action_class, parse_semantic_command, tokenize_command, unwrap_env_invocation,
    unwrap_shell_and_env_nesting, unwrap_shell_invocation, DynamicBinaryMetadataProbe,
    PrivilegeEquivalenceClass, SemanticCommand,
};
pub use semantic_dlp::{
    is_dlp_deal_delimiter, is_dlp_structural_delimiter, luhn_check, query_recent_semantic_events,
    record_semantic_dlp_event, safe_utf8_slice, snapshot_semantic_dlp_events,
    tokenize_dlp_deal_payload, tokenize_dlp_payload, GlinerSpanMatch, GlinerSpanNerEngine,
    PresidioGlinerPiiZeroGuard, RedactXStructuredValidator, SemanticDlpEngine, SemanticDlpEntity,
    SemanticDlpRecord, SemanticDlpVerdict, SemanticEntityKind, ZeroLeakageProof,
};
pub use sensitive_paths::{
    classify_mandatory_write_deny_path, classify_pinned_parent_for_write_deny,
    classify_sensitive_system_path, is_mandatory_write_deny_path, is_sensitive_credential_store,
    scan_for_sensitive_system_path, scan_json_for_sensitive_path, MandatoryWriteDenyKind,
    SensitiveCredentialStoreKind, SensitiveSystemPathGuard, SensitiveSystemStoreKind,
};
pub use shadow_transfer::{
    has_sufficient_free_ram_for_shadow_transfer, ParetoTransferCandidate, ShadowAdmissionVerdict,
    ShadowTransferConfig, ShadowTransferEngine, ShadowTransferStatusSnapshot,
    ShadowTransitionSample, TightenOnlyVerdict, TransferAdaptReport, TransferAuditReceipt,
    TransferStrategy, TrustedOriginTier, VerifiedShadowCheckpoint, DEFAULT_MAX_AUDIT_RECEIPTS,
    DEFAULT_MAX_RING_SAMPLES, DEFAULT_MIN_FREE_RAM_MB,
};
pub use siquery::{
    compute_stable_osquery_id, record_live_edr_threat, register_lineage_file_events_hook,
    register_lineage_open_files_hook, snapshot_live_edr_threats, wire_default_lineage_hooks,
    CollectorStatus, CollectorStatusRecord, DnsEventRecord, EdrThreatRecord, FileEventRecord,
    ProcessEventRecord, SiqueryEngine, SiqueryRow, SocketEventRecord, LIVE_DNS_EVENTS,
    LIVE_EDR_THREATS, LIVE_FILE_EVENTS, LIVE_PROCESS_EVENTS, LIVE_SOCKET_EVENTS,
    MAX_LIVE_EDR_THREATS, SIQUERY_COLLECTOR_STATUS, SIQUERY_LAST_TELEMETRY,
};
