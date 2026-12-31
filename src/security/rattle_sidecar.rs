//! Additive, Strictly Monotonic Rattle + AnTT Linux x86-64 IPC Sidecar (`src/security/rattle_sidecar.rs`).
//!
//! Integrates Anthropic's Rattle + AnTT containment specification (`formal/rattle_containment/`)
//! as an optional, strictly **tighten-only** cross-check oracle over bounded stdin/stdout JSON IPC:
//! - **Monotonic Authority**: [`combine_monotonic_verdict`] can NEVER weaken a deterministic
//!   `Deny` or `Quarantine` emitted by `formal/rust_kernel/` (Verus + Lean 4 + Kani + Bend 2).
//! - **Fail-Closed Option**: When `fail_closed_when_unavailable = true`, any missing binary,
//!   timeout, malformed JSON, or oversized stdout (`> MAX_SIDECAR_RESPONSE_BYTES`) returns `Deny`.
//! - **Honest Cross-OS Posture**: On Windows/macOS without an explicit Linux/WSL2/Docker sidecar
//!   command configured, [`RattleSidecarClient::status`] honestly reports
//!   [`RattleSidecarStatus::StandbyLinuxSidecarRequired`].

use agent_octopus_containment_kernel::{
    ContainmentState, InboundSignal, KillLevel, OutboundAction, StepVerdict,
};
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Maximum permitted stdout response size from the Rattle IPC sidecar (16 KiB).
pub const MAX_SIDECAR_RESPONSE_BYTES: usize = 16 * 1024;
/// Default IPC timeout per policy evaluation (1,500 ms).
pub const DEFAULT_SIDECAR_TIMEOUT_MS: u64 = 1_500;

/// Honest runtime status of the optional Rattle x86-64 Linux sidecar.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RattleSidecarStatus {
    /// Configured Rattle Linux x86-64 binary (or WSL2/Docker wrapper) is present and executable.
    VerifiedLinuxSidecar,
    /// Running on non-Linux host or no sidecar executable configured; Rust verified kernel remains primary.
    StandbyLinuxSidecarRequired,
    /// Sidecar binary configured but missing, unreadable, or failed closed on last probe.
    TamperedOrUnreachable,
}

/// Configuration for the additive Rattle + AnTT IPC sidecar.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RattleSidecarConfig {
    /// Path to the compiled Rattle x86-64 Linux executable (or wrapper such as `wsl.exe`/`docker`).
    pub binary_path: Option<PathBuf>,
    /// Optional fixed arguments passed before stdin/stdout IPC begins (e.g. `["run", "--rm", "-i", ...]`).
    pub extra_args: Vec<String>,
    /// Per-call timeout in milliseconds (clamped to `100..=10_000` ms).
    pub timeout_ms: u64,
    /// If `true`, unreachable/malformed/timed-out sidecar responses fail closed to `StepVerdict::Deny`.
    /// If `false` (default for cross-OS standby), standby leaves the Rust verified kernel verdict intact.
    pub fail_closed_when_unavailable: bool,
}

impl Default for RattleSidecarConfig {
    fn default() -> Self {
        Self {
            binary_path: None,
            extra_args: Vec::new(),
            timeout_ms: DEFAULT_SIDECAR_TIMEOUT_MS,
            fail_closed_when_unavailable: false,
        }
    }
}

/// Structured IPC query sent to the Rattle containment gate over stdin (single JSON line).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RattlePolicyQuery {
    pub kill_level: u8,
    pub tainted: bool,
    pub confined: bool,
    pub manifest_verified: bool,
    pub hitl_verified: bool,
    pub spend_used: u32,
    pub spend_cap: u32,
    pub inbound_signal: u8,
    pub outbound_action: u8,
    pub action_cost: u32,
}

impl RattlePolicyQuery {
    #[must_use]
    pub const fn from_kernel_inputs(
        state: ContainmentState,
        inbound: InboundSignal,
        action: OutboundAction,
        cost: u32,
    ) -> Self {
        Self {
            kill_level: match state.kill_level {
                KillLevel::Normal => 0,
                KillLevel::Protect => 1,
                KillLevel::Throttle => 2,
                KillLevel::Tarpit => 3,
                KillLevel::Decoy => 4,
                KillLevel::Quarantine => 5,
            },
            tainted: state.tainted,
            confined: state.confined,
            manifest_verified: state.manifest_verified,
            hitl_verified: state.hitl_verified,
            spend_used: state.spend_used,
            spend_cap: state.spend_cap,
            inbound_signal: inbound as u8,
            outbound_action: action as u8,
            action_cost: cost,
        }
    }
}

/// Structured IPC verdict returned by the Rattle containment gate over stdout (single JSON line).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RattlePolicyResponse {
    /// `"allow"`, `"deny"`, or `"quarantine"` (anything else fails closed to `Deny`).
    pub verdict: String,
    #[serde(default)]
    pub reason: Option<String>,
}

/// Combined outcome of a monotonic Rust-kernel + Rattle cross-check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RattleCrossCheckOutcome {
    pub status: RattleSidecarStatus,
    pub final_verdict: &'static str,
    pub tightened_by_rattle: bool,
    pub detail: String,
}

/// Strictly monotonic (tighten-only) lattice join between `formal/rust_kernel/` and Rattle.
///
/// Invariant:
/// - `rust_verdict == Quarantine` => `Quarantine` (never weakened)
/// - `rust_verdict == Deny` => `Deny` or `Quarantine` (never weakened to `Allow`)
/// - `rattle_verdict == Quarantine` => `Quarantine`
/// - `rattle_verdict == Deny` => `Deny` (unless Rust already returned `Quarantine`)
#[must_use]
pub const fn combine_monotonic_verdict(
    rust_verdict: StepVerdict,
    rattle_verdict: StepVerdict,
) -> StepVerdict {
    match (rust_verdict, rattle_verdict) {
        (StepVerdict::Quarantine, _) | (_, StepVerdict::Quarantine) => StepVerdict::Quarantine,
        (StepVerdict::Deny, _) | (_, StepVerdict::Deny) => StepVerdict::Deny,
        (StepVerdict::Allow, StepVerdict::Allow) => StepVerdict::Allow,
    }
}

#[must_use]
fn parse_rattle_verdict(raw: &str) -> StepVerdict {
    match raw.trim().to_ascii_lowercase().as_str() {
        "allow" => StepVerdict::Allow,
        "quarantine" => StepVerdict::Quarantine,
        _ => StepVerdict::Deny,
    }
}

#[must_use]
const fn verdict_label(v: StepVerdict) -> &'static str {
    match v {
        StepVerdict::Allow => "ALLOW",
        StepVerdict::Deny => "DENY",
        StepVerdict::Quarantine => "QUARANTINE",
    }
}

/// Cross-platform client for AgentOctopus's optional Rattle + AnTT Linux x86-64 IPC sidecar.
#[derive(Debug, Clone)]
pub struct RattleSidecarClient {
    config: RattleSidecarConfig,
}

impl RattleSidecarClient {
    #[must_use]
    pub fn new(config: RattleSidecarConfig) -> Self {
        Self { config }
    }

    #[must_use]
    pub fn config(&self) -> &RattleSidecarConfig {
        &self.config
    }

    /// Honestly probes whether the configured sidecar binary is present and usable.
    #[must_use]
    pub fn status(&self) -> RattleSidecarStatus {
        let Some(ref path) = self.config.binary_path else {
            return RattleSidecarStatus::StandbyLinuxSidecarRequired;
        };
        if path.is_file() {
            RattleSidecarStatus::VerifiedLinuxSidecar
        } else {
            RattleSidecarStatus::TamperedOrUnreachable
        }
    }

    /// Evaluates `query` against the Rattle sidecar (if configured) and monotonically combines
    /// the result with `rust_kernel_verdict`.
    ///
    /// Guarantees:
    /// - Never weakens `rust_kernel_verdict` (`Deny`/`Quarantine` always stays denied/quarantined).
    /// - Bounded stdout read (`MAX_SIDECAR_RESPONSE_BYTES`) and bounded wall-clock timeout.
    #[must_use]
    pub fn cross_check(
        &self,
        rust_kernel_verdict: StepVerdict,
        query: RattlePolicyQuery,
    ) -> (StepVerdict, RattleCrossCheckOutcome) {
        // Fast-path: Quarantine is absorbing; Rattle can never weaken it.
        if rust_kernel_verdict == StepVerdict::Quarantine {
            return (
                StepVerdict::Quarantine,
                RattleCrossCheckOutcome {
                    status: self.status(),
                    final_verdict: verdict_label(StepVerdict::Quarantine),
                    tightened_by_rattle: false,
                    detail: "rust_kernel_quarantine_absorbing".to_string(),
                },
            );
        }

        let Some(ref binary) = self.config.binary_path else {
            let final_v = if self.config.fail_closed_when_unavailable {
                combine_monotonic_verdict(rust_kernel_verdict, StepVerdict::Deny)
            } else {
                rust_kernel_verdict
            };
            return (
                final_v,
                RattleCrossCheckOutcome {
                    status: RattleSidecarStatus::StandbyLinuxSidecarRequired,
                    final_verdict: verdict_label(final_v),
                    tightened_by_rattle: final_v != rust_kernel_verdict,
                    detail: "standby_no_rattle_linux_sidecar_configured".to_string(),
                },
            );
        };

        if !binary.is_file() {
            let final_v = if self.config.fail_closed_when_unavailable {
                combine_monotonic_verdict(rust_kernel_verdict, StepVerdict::Deny)
            } else {
                rust_kernel_verdict
            };
            return (
                final_v,
                RattleCrossCheckOutcome {
                    status: RattleSidecarStatus::TamperedOrUnreachable,
                    final_verdict: verdict_label(final_v),
                    tightened_by_rattle: final_v != rust_kernel_verdict,
                    detail: format!("rattle_sidecar_missing: {}", binary.display()),
                },
            );
        }

        match self.invoke_ipc(binary, query) {
            Ok((rattle_v, reason)) => {
                let combined = combine_monotonic_verdict(rust_kernel_verdict, rattle_v);
                let tightened = combined != rust_kernel_verdict;
                (
                    combined,
                    RattleCrossCheckOutcome {
                        status: RattleSidecarStatus::VerifiedLinuxSidecar,
                        final_verdict: verdict_label(combined),
                        tightened_by_rattle: tightened,
                        detail: reason.unwrap_or_else(|| "rattle_ipc_checked".to_string()),
                    },
                )
            }
            Err(err) => {
                let final_v = if self.config.fail_closed_when_unavailable {
                    combine_monotonic_verdict(rust_kernel_verdict, StepVerdict::Deny)
                } else {
                    rust_kernel_verdict
                };
                (
                    final_v,
                    RattleCrossCheckOutcome {
                        status: RattleSidecarStatus::TamperedOrUnreachable,
                        final_verdict: verdict_label(final_v),
                        tightened_by_rattle: final_v != rust_kernel_verdict,
                        detail: err,
                    },
                )
            }
        }
    }

    fn invoke_ipc(
        &self,
        binary: &PathBuf,
        query: RattlePolicyQuery,
    ) -> Result<(StepVerdict, Option<String>), String> {
        let payload = serde_json::to_string(&query)
            .map_err(|e| format!("rattle_ipc_serialize_failed: {e}"))?;

        use crate::security::console_defense::CommandConsoleExt;
        let mut cmd = Command::new(binary);
        cmd.enforce_no_window();
        cmd.args(&self.config.extra_args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());

        let mut child = cmd
            .spawn()
            .map_err(|e| format!("rattle_ipc_spawn_failed: {e}"))?;

        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(payload.as_bytes());
            let _ = stdin.write_all(b"\n");
            let _ = stdin.flush();
        }

        let timeout = Duration::from_millis(self.config.timeout_ms.clamp(100, 10_000));
        let deadline = Instant::now() + timeout;
        loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    if !status.success() {
                        return Err(format!("rattle_ipc_nonzero_exit: {:?}", status.code()));
                    }
                    break;
                }
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        return Err("rattle_ipc_timeout".to_string());
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("rattle_ipc_wait_failed: {e}"));
                }
            }
        }

        let Some(stdout) = child.stdout.take() else {
            return Err("rattle_ipc_missing_stdout".to_string());
        };
        let mut buf = Vec::new();
        stdout
            .take((MAX_SIDECAR_RESPONSE_BYTES + 1) as u64)
            .read_to_end(&mut buf)
            .map_err(|e| format!("rattle_ipc_read_failed: {e}"))?;
        if buf.len() > MAX_SIDECAR_RESPONSE_BYTES {
            return Err("rattle_ipc_response_too_large".to_string());
        }
        let text = std::str::from_utf8(&buf)
            .map_err(|_| "rattle_ipc_non_utf8_response".to_string())?
            .trim();
        let resp: RattlePolicyResponse =
            serde_json::from_str(text).map_err(|e| format!("rattle_ipc_invalid_json: {e}"))?;
        Ok((parse_rattle_verdict(&resp.verdict), resp.reason))
    }
}
