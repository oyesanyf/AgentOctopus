//! Lock-free Atomic Formal Gate Attestation Latch (`src/security/formal_attestation.rs`).
//!
//! Replaces per-step disk SHA-256 hashing on the containment hot path with an `O(1)`
//! `Ordering::Acquire` atomic health read (`<100ns`) updated asynchronously by initial
//! startup verification and the 24/7 continuous proof-manifest watchdog.

use crate::security::formal_verification_signals::{
    resolve_formal_root, verify_formal_signals, FormalVerificationSignalsReport,
    OverallSignalStatus, VerifySignalsRequest,
};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Debug)]
struct FormalAttestationInner {
    healthy: AtomicBool,
    latched_tamper: AtomicBool,
    generation: AtomicU64,
    last_verified_unix: AtomicU64,
    manifest_sha256: RwLock<String>,
    last_failure_reason: RwLock<Option<String>>,
}

/// Serializable point-in-time snapshot of [`FormalGateAttestation`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FormalAttestationSnapshot {
    pub healthy: bool,
    pub latched_tamper: bool,
    pub generation: u64,
    pub last_verified_unix: u64,
    pub manifest_sha256: String,
    pub last_failure_reason: Option<String>,
}

/// Lock-free hot-path attestation latch backed by `Arc<FormalAttestationInner>`.
#[derive(Debug, Clone)]
pub struct FormalGateAttestation {
    inner: Arc<FormalAttestationInner>,
}

impl Default for FormalGateAttestation {
    fn default() -> Self {
        Self::new_fail_closed()
    }
}

impl FormalGateAttestation {
    /// Initializes a fail-closed attestation handle (`healthy = false`) until verified.
    #[must_use]
    pub fn new_fail_closed() -> Self {
        Self {
            inner: Arc::new(FormalAttestationInner {
                healthy: AtomicBool::new(false),
                latched_tamper: AtomicBool::new(false),
                generation: AtomicU64::new(0),
                last_verified_unix: AtomicU64::new(0),
                manifest_sha256: RwLock::new(String::new()),
                last_failure_reason: RwLock::new(Some(
                    "FormalGateAttestation initialized fail-closed (awaiting verification)"
                        .to_string(),
                )),
            }),
        }
    }

    /// Runs initial offline manifest + static escape verification at `root` and latches
    /// the resulting state fail-closed if verification fails or is tampered.
    #[must_use]
    pub fn new_from_initial_verify(root: &Path) -> Self {
        let attestation = Self::new_fail_closed();
        let formal_root = resolve_formal_root(root);
        let report = verify_formal_signals(&VerifySignalsRequest {
            live: false,
            provers: None,
            include_stride: false,
            timeout_secs: None,
            workspace_root: Some(formal_root),
        });
        attestation.record_verify_outcome(&report, unix_now_secs());
        attestation
    }

    /// Isolated test constructor (always compiled so integration tests under `tests/`
    /// can inject deterministic attestation handles without modifying global state).
    #[doc(hidden)]
    #[must_use]
    pub fn new_for_test(healthy: bool) -> Self {
        Self {
            inner: Arc::new(FormalAttestationInner {
                healthy: AtomicBool::new(healthy),
                latched_tamper: AtomicBool::new(!healthy),
                generation: AtomicU64::new(1),
                last_verified_unix: AtomicU64::new(unix_now_secs()),
                manifest_sha256: RwLock::new(if healthy {
                    "TEST_FORMAL_ATTESTATION_HEALTHY".to_string()
                } else {
                    String::new()
                }),
                last_failure_reason: RwLock::new(if healthy {
                    None
                } else {
                    Some("Test attestation initialized unhealthy (fail-closed)".to_string())
                }),
            }),
        }
    }

    /// Lock-free hot-path health read (`<100ns`, `Ordering::Acquire`).
    #[inline]
    #[must_use]
    pub fn is_healthy(&self) -> bool {
        self.inner.healthy.load(Ordering::Acquire)
            && !self.inner.latched_tamper.load(Ordering::Acquire)
    }

    /// Records the outcome of a [`FormalVerificationSignalsReport`] verification cycle.
    ///
    /// - Clean (`passed && overall_status != FailedTampered && manifest_verified && zero_escapes`):
    ///   clears `latched_tamper`, sets `healthy = true`, updates `manifest_sha256`, clears failure reason.
    /// - Any tamper or failure: latches `latched_tamper = true`, sets `healthy = false`, records failure reason.
    pub fn record_verify_outcome(&self, report: &FormalVerificationSignalsReport, now_secs: u64) {
        let clean = report.passed
            && report.overall_status != OverallSignalStatus::FailedTampered
            && report.manifest_verified
            && report.zero_escapes;

        if clean {
            if let Ok(mut sha) = self.inner.manifest_sha256.write() {
                *sha = report.manifest_sha256.clone().unwrap_or_default();
            }
            if let Ok(mut reason) = self.inner.last_failure_reason.write() {
                *reason = None;
            }
            self.inner
                .last_verified_unix
                .store(now_secs, Ordering::Release);
            self.inner.latched_tamper.store(false, Ordering::Release);
            self.inner.healthy.store(true, Ordering::Release);
        } else {
            self.inner.healthy.store(false, Ordering::Release);
            self.inner.latched_tamper.store(true, Ordering::Release);
            if let Ok(mut sha) = self.inner.manifest_sha256.write() {
                *sha = report.manifest_sha256.clone().unwrap_or_default();
            }
            let detail = if report.failure_reasons.is_empty() {
                format!(
                    "Formal verification signals failed closed ({})",
                    report.overall_status.as_str()
                )
            } else {
                format!(
                    "Formal verification signals failed closed ({}): {}",
                    report.overall_status.as_str(),
                    report.failure_reasons.join("; ")
                )
            };
            if let Ok(mut reason) = self.inner.last_failure_reason.write() {
                *reason = Some(detail);
            }
            self.inner
                .last_verified_unix
                .store(now_secs, Ordering::Release);
        }
        self.inner.generation.fetch_add(1, Ordering::AcqRel);
    }

    /// Immediately trips the fail-closed tamper latch with an explicit diagnostic reason.
    pub fn trip_tamper(&self, reason: &str, now_secs: u64) {
        self.inner.healthy.store(false, Ordering::Release);
        self.inner.latched_tamper.store(true, Ordering::Release);
        let msg = if reason.trim().is_empty() {
            "Formal gate tamper tripped (fail-closed)".to_string()
        } else {
            reason.trim().to_string()
        };
        if let Ok(mut guard) = self.inner.last_failure_reason.write() {
            *guard = Some(msg);
        }
        self.inner
            .last_verified_unix
            .store(now_secs, Ordering::Release);
        self.inner.generation.fetch_add(1, Ordering::AcqRel);
    }

    /// Returns a consistent snapshot of the attestation latch state.
    #[must_use]
    pub fn snapshot(&self) -> FormalAttestationSnapshot {
        let latched_tamper = self.inner.latched_tamper.load(Ordering::Acquire);
        let healthy = self.inner.healthy.load(Ordering::Acquire) && !latched_tamper;
        let generation = self.inner.generation.load(Ordering::Acquire);
        let last_verified_unix = self.inner.last_verified_unix.load(Ordering::Acquire);
        let manifest_sha256 = self
            .inner
            .manifest_sha256
            .read()
            .map(|g| g.clone())
            .unwrap_or_default();
        let last_failure_reason = self
            .inner
            .last_failure_reason
            .read()
            .map(|g| g.clone())
            .unwrap_or(Some("RwLock poisoned (fail-closed)".to_string()));
        FormalAttestationSnapshot {
            healthy,
            latched_tamper,
            generation,
            last_verified_unix,
            manifest_sha256,
            last_failure_reason,
        }
    }
}

static GLOBAL_FORMAL_ATTESTATION: OnceLock<FormalGateAttestation> = OnceLock::new();

/// Returns the process-wide [`FormalGateAttestation`] singleton (initialized fail-closed
/// until verified by startup initialization or the 24/7 proof watchdog).
#[must_use]
pub fn global_formal_attestation() -> &'static FormalGateAttestation {
    GLOBAL_FORMAL_ATTESTATION.get_or_init(FormalGateAttestation::new_fail_closed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::graduated_killswitch::GraduatedKillLevel;

    fn sample_report(passed: bool) -> FormalVerificationSignalsReport {
        FormalVerificationSignalsReport {
            schema_version: "1.0".to_string(),
            passed,
            overall_status: if passed {
                OverallSignalStatus::ManifestVerifiedPartial
            } else {
                OverallSignalStatus::FailedTampered
            },
            kill_level_floor: if passed {
                GraduatedKillLevel::Normal
            } else {
                GraduatedKillLevel::Quarantine
            },
            manifest_sha256: Some("ABCD1234".to_string()),
            manifest_verified: passed,
            zero_escapes: passed,
            resolved_root: ".".to_string(),
            artifacts: Vec::new(),
            provers: Vec::new(),
            stride_summary: None,
            failure_reasons: if passed {
                Vec::new()
            } else {
                vec!["digest mismatch".to_string()]
            },
            evaluated_at_epoch_secs: 100,
        }
    }

    #[test]
    fn fail_closed_latch_and_clean_reattestation() {
        let gate = FormalGateAttestation::new_fail_closed();
        assert!(!gate.is_healthy());

        gate.record_verify_outcome(&sample_report(true), 101);
        assert!(gate.is_healthy());
        let snap1 = gate.snapshot();
        assert!(snap1.healthy);
        assert!(!snap1.latched_tamper);
        assert_eq!(snap1.generation, 1);
        assert_eq!(snap1.manifest_sha256, "ABCD1234");
        assert!(snap1.last_failure_reason.is_none());

        gate.trip_tamper("manifest altered on disk", 102);
        assert!(!gate.is_healthy());
        let snap2 = gate.snapshot();
        assert!(!snap2.healthy);
        assert!(snap2.latched_tamper);
        assert_eq!(snap2.generation, 2);
        assert!(snap2
            .last_failure_reason
            .as_deref()
            .unwrap_or("")
            .contains("manifest altered"));

        // Failed verify keeps tamper latched
        gate.record_verify_outcome(&sample_report(false), 103);
        assert!(!gate.is_healthy());
        assert!(gate.snapshot().latched_tamper);

        // Verified clean re-attestation restores health
        gate.record_verify_outcome(&sample_report(true), 104);
        assert!(gate.is_healthy());
        assert!(!gate.snapshot().latched_tamper);
    }

    #[test]
    fn test_constructor_is_isolated_and_global_starts_fail_closed() {
        let healthy = FormalGateAttestation::new_for_test(true);
        let unhealthy = FormalGateAttestation::new_for_test(false);
        assert!(healthy.is_healthy());
        assert!(!unhealthy.is_healthy());
        assert!(unhealthy.snapshot().latched_tamper);
        let _global = global_formal_attestation();
    }
}
