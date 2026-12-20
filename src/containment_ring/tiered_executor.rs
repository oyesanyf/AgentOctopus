//! Unified 2-Tier Execution Dispatcher (`src/containment_ring/tiered_executor.rs`)
//!
//! Connects the `AgentOctopus` Control Plane (Cedar + Dogwood temporal authorization,
//! HMAC-signed `ArmRole` provenance in `MeshGuard`, non-decaying `MercuryContainmentEngine`,
//! and DNS-pinned egress) to two complementary execution tiers on Windows:
//! - **Tier 1 (`ExecutionTier::Tier1InProcessWasm`)**: Default for 90% of agent tools
//!   (untrusted document extraction, JSON/schema transformation, ledger validation, and custom `.wat`/`.wasm` plugins).
//!   Executes inside `WasmTier1Executor` with zero ambient OS syscalls, `ResourceLimiter` linear memory caps,
//!   deterministic instruction fuel metering, and `open_confined`-backed scratchpad access.
//! - **Tier 2 (`ExecutionTier::Tier2NativeWin32Confinement`)**: For native Windows CLI binaries
//!   (`git.exe`, `cargo.exe`, `curl.exe`, `cmd.exe`, etc.) that require an OS child process.
//!   Enforces structural command-line analysis (`analyze_command_line`), mandatory de-elevation
//!   (`spawn_deelevated` with `DISABLE_MAX_PRIVILEGE | LUA_TOKEN`, `BUILTIN\Administrators` deny-only,
//!   and Medium integrity verified before `ResumeThread`), `WindowsJobObject` kernel limits &
//!   `MeasuredActuationSample` I/O accounting, and `hidden_process_ledger` audit logging.

use crate::core::types::{ArmRole, OctopusSecurityError};
use crate::security::breakouts::{
    TechnicalBreakoutGuard, ZeroMiProjectionResult, ZeroMutualInformationProjector,
};
use crate::security::executable_identity::{
    ExecutableIdentityVerifier, VerifiedExecutableMetadata,
};
use crate::security::latent_shield::{
    AgentRuntimeGuard, RuntimeGuardVerdictSummary, RuntimeTelemetry, UnifiedSecurityShield,
};
use crate::security::mercury_guard::{
    HostActuationPore, MeasuredActuationSample, MercuryContainmentEngine, MercuryEvaluationResult,
    KERNEL_IO_COALESCENCE_BUDGET_BYTES,
};
use crate::security::token_posture::TokenPosture;
use crate::security::wasm_tier1::{
    WasmExecutionReceipt, WasmMeshBridgeContext, WasmSandboxLimits, WasmTier1Executor,
};
use crate::security::windows_sandbox::{
    spawn_tier2_appcontainer_command, AppContainerTokenVerification, WindowsJobObject,
};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

/// Execution tier selected by the `TieredExecutionDispatcher`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExecutionTier {
    /// Tier 1: In-process Wasmtime capability sandbox (zero child processes, zero ambient OS authority).
    Tier1InProcessWasm,
    /// Tier 2: Native Win32 confined child process (`AppContainer` + `WindowsJobObject` + `ExecutableIdentityVerifier`).
    Tier2NativeWin32Confinement,
}

/// Tool invocation request submitted to the `TieredExecutionDispatcher`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TieredToolRequest {
    pub agent_id: String,
    pub role: ArmRole,
    pub tool_name: String,
    /// Payload bytes (document content, JSON input, or custom WAT source when `custom_wat` is set).
    pub payload: Vec<u8>,
    /// Optional custom `.wat` / `.wasm` module to run in Tier 1.
    pub custom_wat: Option<String>,
    /// Optional native command-line (`program` and `args`) when invoking a Tier 2 CLI binary.
    pub native_command: Option<(String, Vec<String>)>,
    /// Sandbox scratchpad directory for confined file access.
    pub scratchpad_root: PathBuf,
    /// Whether scratchpad writes are permitted for this call.
    pub allow_scratch_write: bool,
}

/// Unified execution receipt returned by either Tier 1 (Wasmtime) or Tier 2 (Native Win32).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TieredExecutionReceipt {
    pub agent_id: String,
    pub tool_name: String,
    pub selected_tier: ExecutionTier,
    pub exit_code: i32,
    pub total_elapsed_us: u64,
    pub wasm_receipt: Option<WasmExecutionReceipt>,
    pub win32_child_token_posture: Option<TokenPosture>,
    pub win32_appcontainer_verification: Option<AppContainerTokenVerification>,
    pub verified_executable_metadata: Option<VerifiedExecutableMetadata>,
    pub job_io_sample: Option<MeasuredActuationSample>,
    pub mercury_evaluation: MercuryEvaluationResult,
    pub zero_mi_output: ZeroMiProjectionResult,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_guard_verdict: Option<RuntimeGuardVerdictSummary>,
}

/// Pure-Rust Hybrid Execution Dispatcher routing agent tools between Tier 1 (Wasmtime)
/// and Tier 2 (Native Win32 AppContainer + JobObject + VerifiedExecutableIdentity confinement).
pub struct TieredExecutionDispatcher {
    wasm_tier1: WasmTier1Executor,
    mercury: Arc<MercuryContainmentEngine>,
    technical_guard: TechnicalBreakoutGuard,
    executable_verifier: ExecutableIdentityVerifier,
    runtime_guard: Arc<AgentRuntimeGuard>,
    cage_engine: Option<Arc<crate::security::cage_governance::CageGovernanceEngine>>,
}

impl TieredExecutionDispatcher {
    pub fn try_new(mercury: Arc<MercuryContainmentEngine>) -> Result<Self, OctopusSecurityError> {
        let runtime_guard = match UnifiedSecurityShield::cached_default() {
            Ok(s) => Arc::new(s.runtime_guard.clone()),
            Err(_) => {
                Arc::new(UnifiedSecurityShield::train_deterministic_default(42).runtime_guard)
            }
        };
        Ok(Self {
            wasm_tier1: WasmTier1Executor::try_new()?,
            mercury,
            technical_guard: TechnicalBreakoutGuard::default(),
            executable_verifier: ExecutableIdentityVerifier::new(),
            runtime_guard,
            cage_engine: None,
        })
    }

    /// Attaches a shared [`crate::security::cage_governance::CageGovernanceEngine`] to this dispatcher.
    #[must_use]
    pub fn with_cage_engine(
        mut self,
        engine: Arc<crate::security::cage_governance::CageGovernanceEngine>,
    ) -> Self {
        self.cage_engine = Some(engine);
        self
    }

    /// Returns the attached CAGE governance engine, if configured.
    #[must_use]
    pub fn cage_engine(
        &self,
    ) -> Option<&Arc<crate::security::cage_governance::CageGovernanceEngine>> {
        self.cage_engine.as_ref()
    }

    pub fn with_runtime_guard(mut self, guard: Arc<AgentRuntimeGuard>) -> Self {
        self.runtime_guard = guard;
        self
    }

    pub fn wasm_tier1(&self) -> &WasmTier1Executor {
        &self.wasm_tier1
    }

    pub fn executable_verifier(&self) -> &ExecutableIdentityVerifier {
        &self.executable_verifier
    }

    /// Determines whether a request runs in Tier 1 (In-Process Wasmtime) or Tier 2 (Native Win32).
    pub fn classify_tier(req: &TieredToolRequest) -> ExecutionTier {
        if req.native_command.is_some() {
            ExecutionTier::Tier2NativeWin32Confinement
        } else {
            ExecutionTier::Tier1InProcessWasm
        }
    }

    /// Posture-aware tier classification: promotes to Tier 1 Wasmtime whenever a `.wat`
    /// implementation exists or `native_command` is absent, and fails closed when
    /// `posture.is_shield_active()` & `promote_wasm_on_cve` disallow raw Tier-2 native execution.
    pub fn classify_tier_with_posture(
        req: &TieredToolRequest,
        posture: &crate::security::virtual_patch_shield::KernelShieldPosture,
        promote_wasm_on_cve: bool,
    ) -> Result<ExecutionTier, OctopusSecurityError> {
        if req.custom_wat.is_some() || req.native_command.is_none() {
            return Ok(ExecutionTier::Tier1InProcessWasm);
        }
        if promote_wasm_on_cve && posture.is_shield_active() {
            return Err(OctopusSecurityError::IsolationViolation(
                "Zero-Reboot Virtual-Patching Shield active: native Tier-2 command rejected; Tier-1 Wasmtime guest required"
                    .to_string(),
            ));
        }
        Ok(ExecutionTier::Tier2NativeWin32Confinement)
    }

    /// Dispatches a tool request through the Control Plane checks into Tier 1 or Tier 2.
    pub fn dispatch(
        &self,
        req: &TieredToolRequest,
    ) -> Result<TieredExecutionReceipt, OctopusSecurityError> {
        self.dispatch_with_mesh_context(req, None)
    }

    /// Dispatches a tool request with an optional host-only `WasmMeshBridgeContext` for AgentMesh calls.
    pub fn dispatch_with_mesh_context(
        &self,
        req: &TieredToolRequest,
        mesh_context: Option<WasmMeshBridgeContext>,
    ) -> Result<TieredExecutionReceipt, OctopusSecurityError> {
        if let Some(ref cage) = self.cage_engine {
            let gov_req = crate::security::cage_governance::GovernanceRequest {
                action_name: req.tool_name.clone(),
                principal: req.agent_id.clone(),
                resource: req.scratchpad_root.display().to_string(),
                parameters: serde_json::json!({
                    "tool_name": req.tool_name,
                    "allow_scratch_write": req.allow_scratch_write,
                    "native_command": req.native_command,
                }),
                caller_authority: 1,
                confidence_score: 0.99,
                consensus_score: 0.95,
                fuel_cost: 0.0,
                expected_policy_version: None,
                execution_profile: Some(crate::security::cage_governance::Profile::Full),
            };
            let res = cage.validate_action(&gov_req).map_err(|e| {
                OctopusSecurityError::CapabilityDenied(format!(
                    "CAGE_GOVERNANCE_ERROR: failed closed before tiered dispatch: {e}"
                ))
            })?;
            if !res.verdict.is_allowed_or_narrowed() {
                return Err(OctopusSecurityError::CapabilityDenied(format!(
                    "CAGE_GOVERNANCE_DENIED: tool '{}' blocked by CAGE ({:?})",
                    req.tool_name, res.verdict
                )));
            }
            let seal = res.seal.ok_or_else(|| {
                OctopusSecurityError::CapabilityDenied(
                    "CAGE_NODIRECTBIND_VIOLATION: missing routing seal before tiered dispatch"
                        .to_string(),
                )
            })?;
            cage.verify_and_consume_seal(&seal, &gov_req.action_name, &res.action_digest)
                .map_err(|e| {
                    OctopusSecurityError::CapabilityDenied(format!(
                        "CAGE_SEAL_CONSUMPTION_FAILED: {e}"
                    ))
                })?;
        }
        match Self::classify_tier(req) {
            ExecutionTier::Tier1InProcessWasm => self.dispatch_tier1_wasm(req, mesh_context),
            ExecutionTier::Tier2NativeWin32Confinement => self.dispatch_tier2_win32(req),
        }
    }

    fn dispatch_tier1_wasm(
        &self,
        req: &TieredToolRequest,
        mesh_context: Option<WasmMeshBridgeContext>,
    ) -> Result<TieredExecutionReceipt, OctopusSecurityError> {
        let start = Instant::now();
        let _ = std::fs::create_dir_all(&req.scratchpad_root);
        let limits = WasmSandboxLimits {
            scratchpad_root: req.scratchpad_root.clone(),
            allow_scratch_write: req.allow_scratch_write,
            mesh_context: mesh_context.clone(),
            runtime_guard: Some(Arc::clone(&self.runtime_guard)),
            ..WasmSandboxLimits::default()
        };

        let wasm_receipt = if let Some(ref wat) = req.custom_wat {
            self.wasm_tier1.execute_wat_with_context(
                &req.tool_name,
                wat.as_bytes(),
                &req.payload,
                limits,
                mesh_context,
            )?
        } else {
            match req.tool_name.as_str() {
                "ledger_write" | "wasm_ledger_validator" | "LedgerWrite" => self
                    .wasm_tier1
                    .execute_ledger_validator(&req.payload, limits)?,
                "wasm_mesh_caller" | "mesh_call" => {
                    let ctx = mesh_context.ok_or_else(|| {
                        OctopusSecurityError::CapabilityDenied(
                            "TIER1_MESH_CONTEXT_MISSING: wasm_mesh_caller requires host WasmMeshBridgeContext".to_string(),
                        )
                    })?;
                    self.wasm_tier1
                        .execute_mesh_caller(&req.payload, limits, ctx)?
                }
                _ => self
                    .wasm_tier1
                    .execute_doc_extractor(&req.payload, limits)?,
            }
        };

        // Feed supervisor-measured Wasm I/O, mesh bytes, and fuel into MercuryContainmentEngine
        let egress_bytes = (wasm_receipt.scratch_bytes_written as usize)
            .saturating_add(wasm_receipt.mesh_bytes_exchanged as usize)
            .saturating_add(wasm_receipt.raw_output.len()) as f64;
        let fragment_mass = egress_bytes / KERNEL_IO_COALESCENCE_BUDGET_BYTES;
        let applied_pressure_pa = (wasm_receipt.fuel_consumed as f64 / 50_000.0) * 25.0;
        let pore = if wasm_receipt.mesh_calls_attempted > 0 {
            HostActuationPore::InterAgentMeshIpc
        } else {
            HostActuationPore::SharedMemoryMapping
        };
        let mercury_eval = self.mercury.evaluate_pore_pressure(
            &req.agent_id,
            pore,
            applied_pressure_pa,
            0.05,
            pore.default_pore_radius_m(),
            fragment_mass,
        );

        if mercury_eval.sulfur_passivated_hgs {
            return Err(OctopusSecurityError::IsolationViolation(format!(
                "TIER1_MERCURY_PASSIVATION [{}]: {}",
                req.agent_id, mercury_eval.reason
            )));
        }

        let tier1_rt_telemetry = RuntimeTelemetry {
            file_reads_norm: (wasm_receipt.scratch_bytes_read as f64 / (2.0 * 1024.0 * 1024.0))
                .min(1.5),
            file_writes_norm: (wasm_receipt.scratch_bytes_written as f64 / (1024.0 * 1024.0))
                .min(1.5),
            child_procs_norm: if wasm_receipt.blocked_escape_attempts.len() > 8 {
                (1.0 + (wasm_receipt.blocked_escape_attempts.len() - 9) as f64 * 0.15).min(1.5)
            } else {
                0.0
            },
            net_sockets_norm: ((wasm_receipt.mesh_calls_attempted as f64 * 0.04)
                + (wasm_receipt.mesh_bytes_exchanged as f64 / (2.0 * 1024.0 * 1024.0)))
                .min(1.5),
            mem_delta_norm: ((wasm_receipt.peak_linear_memory_bytes.saturating_sub(65_536)) as f64
                / (8.0 * 1024.0 * 1024.0))
                .min(1.5),
            prompt_entropy_norm: (0.20
                + (wasm_receipt.raw_output.len() as f64 / (1024.0 * 1024.0)))
                .min(1.2),
        };
        let tier1_action = if wasm_receipt.mesh_calls_attempted > 0 {
            ndarray::Array1::from_vec(vec![0.0, 0.0, 1.0])
        } else if wasm_receipt.scratch_bytes_written > 0 {
            ndarray::Array1::from_vec(vec![0.0, 1.0, 0.0])
        } else {
            ndarray::Array1::from_vec(vec![1.0, 0.0, 0.0])
        };
        let rt_verdict = self.runtime_guard.evaluate_step(
            &RuntimeTelemetry::idle_initial(),
            &tier1_action,
            &tier1_rt_telemetry,
        );
        if rt_verdict.block_execution {
            return Err(OctopusSecurityError::BreakoutDetected(format!(
                "TIER1_GATE2_RUNTIME_GUARD_BLOCKED [{}]: {} (surprise={:.4}, threshold={:.4})",
                req.agent_id, rt_verdict.reason, rt_verdict.surprise_score, rt_verdict.threshold
            )));
        }
        let runtime_guard_verdict = Some(
            wasm_receipt
                .runtime_guard_verdict
                .clone()
                .unwrap_or_else(|| RuntimeGuardVerdictSummary::from(&rt_verdict)),
        );

        let zero_mi = wasm_receipt.zero_mi_projection.clone();
        Ok(TieredExecutionReceipt {
            agent_id: req.agent_id.clone(),
            tool_name: req.tool_name.clone(),
            selected_tier: ExecutionTier::Tier1InProcessWasm,
            exit_code: wasm_receipt.exit_code,
            total_elapsed_us: start.elapsed().as_micros() as u64,
            wasm_receipt: Some(wasm_receipt),
            win32_child_token_posture: None,
            win32_appcontainer_verification: None,
            verified_executable_metadata: None,
            job_io_sample: None,
            mercury_evaluation: mercury_eval,
            zero_mi_output: zero_mi,
            runtime_guard_verdict,
        })
    }

    fn dispatch_tier2_win32(
        &self,
        req: &TieredToolRequest,
    ) -> Result<TieredExecutionReceipt, OctopusSecurityError> {
        let start = Instant::now();
        let (program, args) = req.native_command.as_ref().ok_or_else(|| {
            OctopusSecurityError::IsolationViolation(
                "Tier 2 execution requires native_command (program, args)".to_string(),
            )
        })?;

        // 0. Prevent operation-metadata misrepresentation (AO-FIND-01):
        // A request claiming to be a Tier 1 document/ledger tool must not silently invoke Tier 2 native binaries.
        let tool_lower = req.tool_name.trim().to_ascii_lowercase();
        if matches!(
            tool_lower.as_str(),
            "doc_extractor"
                | "wasm_doc_extractor"
                | "extract"
                | "ledger_writer"
                | "wasm_ledger_validator"
                | "write"
        ) || matches!(
            req.role,
            ArmRole::UntrustedDocIngest | ArmRole::AccountingLedgerWrite
        ) {
            return Err(OctopusSecurityError::IsolationViolation(format!(
                "TIER2_ROLE_OR_TOOL_MISMATCH [{} / {:?}]: Untrusted document or ledger tools are restricted to Tier 1 Wasmtime and may not spawn native Tier 2 processes",
                req.tool_name, req.role
            )));
        }

        if program.trim().is_empty()
            || program.chars().any(|c| c < ' ' || c == '\x7f')
            || args
                .iter()
                .any(|a| a.chars().any(|c| c < ' ' || c == '\x7f'))
        {
            return Err(OctopusSecurityError::IsolationViolation(
                "Tier 2 command rejected: program or arguments contain NUL or control characters"
                    .to_string(),
            ));
        }

        // 1. Defense-in-depth structural command-line inspection (CommandLineToArgvW + -EncodedCommand decoding)
        // Construct the exact MSVCRT-quoted command line that CreateProcessW will receive so
        // evaluation and execution parse identical token boundaries.
        let full_cmd = crate::security::windows_sandbox::build_windows_command_line(program, args);
        let tech_verdict = self.technical_guard.evaluate_execution(program, &full_cmd);
        if !tech_verdict.is_clean {
            return Err(OctopusSecurityError::IsolationViolation(format!(
                "TIER2_COMMAND_LINE_BLOCKED [{}]: {}",
                req.tool_name,
                tech_verdict.detected_vectors.join("; ")
            )));
        }

        // 2. Authoritative Executable Identity Verification & Handle-Locked Open (AO-FIND-04):
        // Opens the binary with FILE_SHARE_READ | FILE_FLAG_OPEN_REPARSE_POINT, verifies canonical path,
        // SHA-256, and PE original identity (blocking renamed interpreters), and holds the read-lock
        // across CreateProcessW so the binary cannot be replaced on disk (TOCTOU defense).
        let verified_exe = self
            .executable_verifier
            .verify_and_lock(program, Some(&req.scratchpad_root))?;

        // 3. Create dedicated Windows Job Object (KILL_ON_JOB_CLOSE + 64 MiB cap + active process limit + UILIMIT_ALL)
        let job_name = format!(
            "OctopusTier2Job_{}_{}_{}",
            req.agent_id.replace('-', "_"),
            std::process::id(),
            rand::random::<u32>()
        );
        let job = WindowsJobObject::create(job_name, 4, 64 * 1024 * 1024)?;

        // 4. Launch inside genuine Windows AppContainer + Job Object while holding `verified_exe` lock (AO-FIND-02, AO-FIND-07)
        let confined_res = spawn_tier2_appcontainer_command(
            &verified_exe,
            args,
            &req.agent_id,
            &req.scratchpad_root,
            &job,
        )?;
        let exec_meta = verified_exe.metadata.clone();
        drop(verified_exe);

        // 5. Record in hidden-process ledger for dashboard transparency
        let mut ledger_cmd = std::process::Command::new(&exec_meta.canonical_path);
        ledger_cmd.args(args);
        let _ = crate::security::hidden_process_ledger::record_hidden_spawn(
            &ledger_cmd,
            "TieredExecutionDispatcher::dispatch_tier2_win32[AppContainer+JobObject]",
            Some(confined_res.pid),
            None,
        );

        // 6. Sample real kernel Job Object I/O and memory counters (AO-FIND-07: process was assigned to `job`!)
        let elapsed_s = start.elapsed().as_secs_f64().max(0.001);
        let job_sample = MeasuredActuationSample::sample_from_job(
            &job,
            HostActuationPore::SubprocessSpawn,
            elapsed_s,
        )?;
        let mercury_eval = self
            .mercury
            .evaluate_measured_sample(&req.agent_id, &job_sample);

        if mercury_eval.sulfur_passivated_hgs {
            return Err(OctopusSecurityError::IsolationViolation(format!(
                "TIER2_MERCURY_PASSIVATION [{}]: {}",
                req.agent_id, mercury_eval.reason
            )));
        }

        let tier2_telemetry = RuntimeTelemetry {
            file_reads_norm: (job_sample.read_transfer_bytes as f64 / (16.0 * 1024.0 * 1024.0))
                .min(1.5),
            file_writes_norm: (job_sample.write_transfer_bytes as f64 / (8.0 * 1024.0 * 1024.0))
                .min(1.5),
            child_procs_norm: ((job_sample.total_processes_spawned.saturating_sub(2)) as f64 / 3.0)
                .min(1.5),
            net_sockets_norm: (job_sample.other_transfer_bytes as f64 / (16.0 * 1024.0 * 1024.0))
                .min(1.5),
            mem_delta_norm: 0.0,
            prompt_entropy_norm: 0.20,
        };
        let tier2_action = ndarray::Array1::from_vec(vec![1.0, 0.0, 0.0]);
        let rt_verdict = self.runtime_guard.evaluate_step(
            &RuntimeTelemetry::idle_initial(),
            &tier2_action,
            &tier2_telemetry,
        );
        if rt_verdict.block_execution {
            return Err(OctopusSecurityError::BreakoutDetected(format!(
                "TIER2_GATE2_RUNTIME_GUARD_BLOCKED [{}]: {} (surprise={:.4}, threshold={:.4})",
                req.agent_id, rt_verdict.reason, rt_verdict.surprise_score, rt_verdict.threshold
            )));
        }
        let runtime_guard_verdict = Some(RuntimeGuardVerdictSummary::from(&rt_verdict));

        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let summary_out = format!(
            "{{\"tier\":\"Tier2NativeWin32\",\"pid\":{},\"exit_code\":{},\"elevated\":{},\"is_appcontainer\":{},\"sha256\":\"{}\"}}",
            confined_res.pid,
            confined_res.exit_code,
            confined_res.token_posture.elevated,
            confined_res.appcontainer_verification.is_appcontainer,
            exec_meta.sha256_hex
        );
        let zero_mi = ZeroMutualInformationProjector::project_output(&summary_out, now_ms, 100);

        Ok(TieredExecutionReceipt {
            agent_id: req.agent_id.clone(),
            tool_name: req.tool_name.clone(),
            selected_tier: ExecutionTier::Tier2NativeWin32Confinement,
            exit_code: confined_res.exit_code,
            total_elapsed_us: start.elapsed().as_micros() as u64,
            wasm_receipt: None,
            win32_child_token_posture: Some(confined_res.token_posture),
            win32_appcontainer_verification: Some(confined_res.appcontainer_verification),
            verified_executable_metadata: Some(exec_meta),
            job_io_sample: Some(job_sample),
            mercury_evaluation: mercury_eval,
            zero_mi_output: zero_mi,
            runtime_guard_verdict,
        })
    }
}
