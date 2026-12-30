//! Monotonic Tamper & Integrity Counters and Shirudo-Compatible Health Status.
//!
//! Tracks unauthorized load/unload/attach/keyring-tamper attempts and OS-clamp
//! integrity violations atomically. Any non-zero tamper counter latches host
//! health to [`ShieldHealthStatus::Tampered`] for the remainder of the boot session.

use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU64, Ordering};

/// High-level node health status matching Shirudo `status --json` (`ok`/`degraded`/`tampered`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ShieldHealthStatus {
    Ok,
    Degraded,
    Tampered,
}

impl ShieldHealthStatus {
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Degraded => "degraded",
            Self::Tampered => "tampered",
        }
    }
}

/// Serializable point-in-time snapshot of [`TamperCounters`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TamperCountersSnapshot {
    pub unsigned_upatch_load_blocked: u64,
    pub revoked_upatch_or_key_blocked: u64,
    pub unauthorized_unload_attempt: u64,
    pub foreign_attach_or_override_blocked: u64,
    pub sealed_state_tamper_detected: u64,
    pub keyring_mutation_blocked: u64,
}

impl TamperCountersSnapshot {
    #[must_use]
    pub const fn total(&self) -> u64 {
        self.unsigned_upatch_load_blocked
            .saturating_add(self.revoked_upatch_or_key_blocked)
            .saturating_add(self.unauthorized_unload_attempt)
            .saturating_add(self.foreign_attach_or_override_blocked)
            .saturating_add(self.sealed_state_tamper_detected)
            .saturating_add(self.keyring_mutation_blocked)
    }

    #[must_use]
    pub const fn has_tamper(&self) -> bool {
        self.total() > 0
    }
}

/// Atomic monotonic tamper counters (never reset within a boot session).
#[derive(Debug, Default)]
pub struct TamperCounters {
    unsigned_upatch_load_blocked: AtomicU64,
    revoked_upatch_or_key_blocked: AtomicU64,
    unauthorized_unload_attempt: AtomicU64,
    foreign_attach_or_override_blocked: AtomicU64,
    sealed_state_tamper_detected: AtomicU64,
    keyring_mutation_blocked: AtomicU64,
}

impl TamperCounters {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn inc_unsigned_load(&self) -> u64 {
        self.unsigned_upatch_load_blocked
            .fetch_add(1, Ordering::SeqCst)
            .saturating_add(1)
    }

    pub fn inc_revoked_blocked(&self) -> u64 {
        self.revoked_upatch_or_key_blocked
            .fetch_add(1, Ordering::SeqCst)
            .saturating_add(1)
    }

    pub fn inc_unauthorized_unload(&self) -> u64 {
        self.unauthorized_unload_attempt
            .fetch_add(1, Ordering::SeqCst)
            .saturating_add(1)
    }

    pub fn inc_foreign_attach(&self) -> u64 {
        self.foreign_attach_or_override_blocked
            .fetch_add(1, Ordering::SeqCst)
            .saturating_add(1)
    }

    pub fn inc_sealed_state_tamper(&self) -> u64 {
        self.sealed_state_tamper_detected
            .fetch_add(1, Ordering::SeqCst)
            .saturating_add(1)
    }

    pub fn inc_keyring_mutation(&self) -> u64 {
        self.keyring_mutation_blocked
            .fetch_add(1, Ordering::SeqCst)
            .saturating_add(1)
    }

    #[must_use]
    pub fn snapshot(&self) -> TamperCountersSnapshot {
        TamperCountersSnapshot {
            unsigned_upatch_load_blocked: self.unsigned_upatch_load_blocked.load(Ordering::SeqCst),
            revoked_upatch_or_key_blocked: self
                .revoked_upatch_or_key_blocked
                .load(Ordering::SeqCst),
            unauthorized_unload_attempt: self.unauthorized_unload_attempt.load(Ordering::SeqCst),
            foreign_attach_or_override_blocked: self
                .foreign_attach_or_override_blocked
                .load(Ordering::SeqCst),
            sealed_state_tamper_detected: self.sealed_state_tamper_detected.load(Ordering::SeqCst),
            keyring_mutation_blocked: self.keyring_mutation_blocked.load(Ordering::SeqCst),
        }
    }
}

/// Serializable point-in-time snapshot of [`IntegrityCounters`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntegrityCountersSnapshot {
    pub unsigned_kernel_module_or_byovd_blocked: u64,
    pub os_clamp_readback_drift_detected: u64,
    pub tpm_measurement_error: u64,
    pub runtime_policy_violation_blocked: u64,
}

impl IntegrityCountersSnapshot {
    #[must_use]
    pub const fn total(&self) -> u64 {
        self.unsigned_kernel_module_or_byovd_blocked
            .saturating_add(self.os_clamp_readback_drift_detected)
            .saturating_add(self.tpm_measurement_error)
            .saturating_add(self.runtime_policy_violation_blocked)
    }
}

/// Atomic monotonic host integrity counters.
#[derive(Debug, Default)]
pub struct IntegrityCounters {
    unsigned_kernel_module_or_byovd_blocked: AtomicU64,
    os_clamp_readback_drift_detected: AtomicU64,
    tpm_measurement_error: AtomicU64,
    runtime_policy_violation_blocked: AtomicU64,
}

impl IntegrityCounters {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn inc_unsigned_driver_blocked(&self) -> u64 {
        self.unsigned_kernel_module_or_byovd_blocked
            .fetch_add(1, Ordering::SeqCst)
            .saturating_add(1)
    }

    pub fn inc_readback_drift(&self) -> u64 {
        self.os_clamp_readback_drift_detected
            .fetch_add(1, Ordering::SeqCst)
            .saturating_add(1)
    }

    pub fn inc_tpm_error(&self) -> u64 {
        self.tpm_measurement_error
            .fetch_add(1, Ordering::SeqCst)
            .saturating_add(1)
    }

    pub fn inc_policy_violation(&self) -> u64 {
        self.runtime_policy_violation_blocked
            .fetch_add(1, Ordering::SeqCst)
            .saturating_add(1)
    }

    #[must_use]
    pub fn snapshot(&self) -> IntegrityCountersSnapshot {
        IntegrityCountersSnapshot {
            unsigned_kernel_module_or_byovd_blocked: self
                .unsigned_kernel_module_or_byovd_blocked
                .load(Ordering::SeqCst),
            os_clamp_readback_drift_detected: self
                .os_clamp_readback_drift_detected
                .load(Ordering::SeqCst),
            tpm_measurement_error: self.tpm_measurement_error.load(Ordering::SeqCst),
            runtime_policy_violation_blocked: self
                .runtime_policy_violation_blocked
                .load(Ordering::SeqCst),
        }
    }
}

/// Classifies aggregate host shield health strictly fail-closed:
/// - Any tamper event or read-back drift latches [`ShieldHealthStatus::Tampered`].
/// - Unsealed keyring or TPM measurement error marks [`ShieldHealthStatus::Degraded`].
#[must_use]
pub const fn classify_health(
    keyring_sealed: bool,
    tamper: &TamperCountersSnapshot,
    integrity: &IntegrityCountersSnapshot,
) -> ShieldHealthStatus {
    if tamper.has_tamper() || integrity.os_clamp_readback_drift_detected > 0 {
        ShieldHealthStatus::Tampered
    } else if !keyring_sealed || integrity.tpm_measurement_error > 0 {
        ShieldHealthStatus::Degraded
    } else {
        ShieldHealthStatus::Ok
    }
}
