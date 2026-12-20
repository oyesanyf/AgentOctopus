//! Honest 3-State OS Boundary Enforcement Posture (`src/security/enforcement_posture.rs`).
//!
//! Eliminates misleading `"ACTIVE"` / `"RING-0 KERNEL CLAMPED"` claims by requiring
//! every OS boundary card, collector, and status API to report one of:
//! - [`EnforcementTierStatus::EnforcedOs`] (verified via live OS kernel/hypervisor read-back)
//! - [`EnforcementTierStatus::EnforcedInProcess`] (deterministic process/proxy/Wasmtime boundary active)
//! - [`EnforcementTierStatus::StandbyNeedsElevation`] (requires elevation or guard service; 0 OS filters)

use serde::{Deserialize, Serialize};
use std::fmt;

/// Canonical 3-state OS boundary enforcement status serialized as `SCREAMING_SNAKE_CASE`.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EnforcementTierStatus {
    /// Verified via live OS kernel, WFP/Netlink/PF, ETW, or hypervisor read-back.
    EnforcedOs,
    /// Deterministic in-process, loopback proxy, or Wasmtime sandbox boundary active; OS kernel filters absent.
    EnforcedInProcess,
    /// Requires elevation (`octopus-guard-svc` / Admin / root) or hypervisor provisioning; 0 live OS filters.
    #[default]
    StandbyNeedsElevation,
}

impl EnforcementTierStatus {
    /// Canonical `SCREAMING_SNAKE_CASE` wire label.
    #[must_use]
    pub const fn as_label(&self) -> &'static str {
        match self {
            Self::EnforcedOs => "ENFORCED_OS",
            Self::EnforcedInProcess => "ENFORCED_IN_PROCESS",
            Self::StandbyNeedsElevation => "STANDBY_NEEDS_ELEVATION",
        }
    }

    /// Returns `true` iff live OS kernel/hypervisor enforcement is verified.
    #[must_use]
    pub const fn is_enforced_os(&self) -> bool {
        matches!(self, Self::EnforcedOs)
    }

    /// Returns `true` if either OS-level or deterministic in-process enforcement is active.
    #[must_use]
    pub const fn is_active_any(&self) -> bool {
        matches!(self, Self::EnforcedOs | Self::EnforcedInProcess)
    }
}

impl fmt::Display for EnforcementTierStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_label())
    }
}

/// Structured live read-back posture DTO surfaced by `/api/status`, `/api/kernel-patcher/status`,
/// `/api/anti-replicator/status`, `/api/siquery/edr-status`, and defense UI cards.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoundaryEnforcementSnapshot {
    pub tier: EnforcementTierStatus,
    pub verified_live_filter_count: usize,
    pub persisted_plan_filter_count: usize,
    pub is_elevated: bool,
    pub guard_service_connected: bool,
    pub driver_attached: bool,
    pub readback_source: String,
    pub detail: String,
}

impl Default for BoundaryEnforcementSnapshot {
    fn default() -> Self {
        Self {
            tier: EnforcementTierStatus::StandbyNeedsElevation,
            verified_live_filter_count: 0,
            persisted_plan_filter_count: 0,
            is_elevated: false,
            guard_service_connected: false,
            driver_attached: false,
            readback_source: "none".to_string(),
            detail: "Standby: awaiting live OS read-back verification".to_string(),
        }
    }
}

impl BoundaryEnforcementSnapshot {
    /// Constructs an `ENFORCED_OS` posture backed by verified live OS filter read-back.
    #[must_use]
    pub fn enforced_os(
        verified_live_filter_count: usize,
        persisted_plan_filter_count: usize,
        is_elevated: bool,
        guard_service_connected: bool,
        driver_attached: bool,
        readback_source: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            tier: EnforcementTierStatus::EnforcedOs,
            verified_live_filter_count,
            persisted_plan_filter_count,
            is_elevated,
            guard_service_connected,
            driver_attached,
            readback_source: readback_source.into(),
            detail: detail.into(),
        }
    }

    /// Constructs an `ENFORCED_IN_PROCESS` posture when deterministic process/proxy/Wasm
    /// boundaries enforce containment while OS kernel filter counts remain `0`.
    #[must_use]
    pub fn enforced_in_process(
        persisted_plan_filter_count: usize,
        is_elevated: bool,
        readback_source: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            tier: EnforcementTierStatus::EnforcedInProcess,
            verified_live_filter_count: 0,
            persisted_plan_filter_count,
            is_elevated,
            guard_service_connected: false,
            driver_attached: false,
            readback_source: readback_source.into(),
            detail: detail.into(),
        }
    }

    /// Constructs a `STANDBY_NEEDS_ELEVATION` posture when privilege or hypervisor
    /// provisioning is absent (`verified_live_filter_count == 0`).
    #[must_use]
    pub fn standby_needs_elevation(
        persisted_plan_filter_count: usize,
        readback_source: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            tier: EnforcementTierStatus::StandbyNeedsElevation,
            verified_live_filter_count: 0,
            persisted_plan_filter_count,
            is_elevated: false,
            guard_service_connected: false,
            driver_attached: false,
            readback_source: readback_source.into(),
            detail: detail.into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serializes_screaming_snake_case_and_labels() {
        assert_eq!(EnforcementTierStatus::EnforcedOs.as_label(), "ENFORCED_OS");
        assert_eq!(
            EnforcementTierStatus::EnforcedInProcess.as_label(),
            "ENFORCED_IN_PROCESS"
        );
        assert_eq!(
            EnforcementTierStatus::StandbyNeedsElevation.as_label(),
            "STANDBY_NEEDS_ELEVATION"
        );

        let snap = BoundaryEnforcementSnapshot::standby_needs_elevation(
            12,
            "wfp_readback_unprivileged",
            "0 live WFP filters; run octopus service install-guard",
        );
        let json = serde_json::to_string(&snap).expect("serialize");
        assert!(json.contains("\"tier\":\"STANDBY_NEEDS_ELEVATION\""));
        assert!(json.contains("\"verified_live_filter_count\":0"));
        assert!(json.contains("\"persisted_plan_filter_count\":12"));
    }
}
