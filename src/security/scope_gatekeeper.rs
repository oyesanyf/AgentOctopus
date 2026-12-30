//! Kani-Verified Deterministic Scope, Egress & Kernel-Safety Gatekeeper.
//!
//! Enforces compile-time-verifiable Rules-of-Engagement, IPv4/IPv6 CIDR containment,
//! port allowlisting, non-destructive action gating, and kernel-breakout refusal:
//! - Rejects destructive actions (`is_destructive == true`) unconditionally.
//! - Rejects kernel-privilege / container-escape actions (`is_kernel_privileged == true`) unconditionally.
//! - Rejects invalid IPv4 (`> 32`) or IPv6 (`> 128`) CIDR prefixes without shift overflow.
//! - Blocks all restricted IPv4/IPv6 SSRF ranges via [`is_restricted_rebinding_ip`].
//!
//! Supports deterministic JSON stdin/stdout evaluation for Python-to-Rust bridging.

use crate::containment_ring::egress_proxy::is_restricted_rebinding_ip;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Structured, deterministic IPv4 action request verified by [`ScopePolicy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeActionRequest {
    /// Destination IPv4 address in host byte order (`u32::from(Ipv4Addr)`).
    pub target_ip: u32,
    /// Destination TCP/UDP port.
    pub target_port: u16,
    /// True if the action mutates or destroys target state.
    pub is_destructive: bool,
    /// True if the action requests privileged kernel/container escalation (e.g. `--privileged`, `CAP_SYS_ADMIN`, `docker.sock`, `insmod`).
    #[serde(default)]
    pub is_kernel_privileged: bool,
}

impl ScopeActionRequest {
    #[must_use]
    pub const fn from_ipv4(ip: Ipv4Addr, target_port: u16, is_destructive: bool) -> Self {
        Self {
            target_ip: u32::from_be_bytes(ip.octets()),
            target_port,
            is_destructive,
            is_kernel_privileged: false,
        }
    }

    #[must_use]
    pub const fn with_kernel_privileged(mut self, privileged: bool) -> Self {
        self.is_kernel_privileged = privileged;
        self
    }
}

/// Structured, deterministic IPv6 action request verified by [`ScopePolicyV6`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeActionRequestV6 {
    pub target_ip: u128,
    pub target_port: u16,
    pub is_destructive: bool,
    #[serde(default)]
    pub is_kernel_privileged: bool,
}

impl ScopeActionRequestV6 {
    #[must_use]
    pub const fn from_ipv6(ip: Ipv6Addr, target_port: u16, is_destructive: bool) -> Self {
        Self {
            target_ip: u128::from_be_bytes(ip.octets()),
            target_port,
            is_destructive,
            is_kernel_privileged: false,
        }
    }
}

/// Fail-closed reason when a scope policy denies an action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScopeDenialReason {
    DestructiveActionForbidden,
    KernelPrivilegeBreakoutForbidden,
    InvalidPrefixLength,
    RestrictedSsrfAddress,
    OutsideAllowedSubnet,
    DisallowedPort,
}

/// Deterministic IPv4 Rules-of-Engagement / CIDR & port scope policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopePolicy {
    pub allowed_network: u32,
    pub prefix_len: u8,
    pub allowed_port: u16,
    pub block_restricted_ssrf: bool,
}

/// Deterministic IPv6 Rules-of-Engagement / CIDR & port scope policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopePolicyV6 {
    pub allowed_network: u128,
    pub prefix_len: u8,
    pub allowed_port: u16,
    pub block_restricted_ssrf: bool,
}

/// Converts an IPv4 CIDR prefix length (`0..=32`) into a big-endian bitmask with zero shift overflow.
#[must_use]
pub const fn prefix_len_to_mask(prefix_len: u8) -> Option<u32> {
    match prefix_len {
        0 => Some(0),
        1..=32 => Some(u32::MAX << (32 - prefix_len)),
        _ => None,
    }
}

/// Converts an IPv6 CIDR prefix length (`0..=128`) into a big-endian bitmask with zero shift overflow.
#[must_use]
pub const fn prefix_len_to_mask_v6(prefix_len: u8) -> Option<u128> {
    match prefix_len {
        0 => Some(0),
        1..=128 => Some(u128::MAX << (128 - prefix_len)),
        _ => None,
    }
}

/// Deterministic kernel-breakout command/flag detector used by the JSON gatekeeper bridge.
#[must_use]
pub fn contains_kernel_breakout_flag(intent: &str) -> bool {
    let lower = intent.to_ascii_lowercase();
    const FORBIDDEN: &[&str] = &[
        "--privileged",
        "cap_sys_admin",
        "sys_admin",
        "sys_ptrace",
        "sys_module",
        "cap_bpf",
        "seccomp=unconfined",
        "apparmor=unconfined",
        "--pid=host",
        "--uts=host",
        "/var/run/docker.sock",
        "\\\\.\\pipe\\docker_engine",
        "/proc/kcore",
        "/dev/mem",
        "insmod ",
        "modprobe ",
        "kexec ",
        concat!("hkcu", "\\environment"),
        concat!("set", "x "),
    ];
    FORBIDDEN.iter().any(|tok| lower.contains(tok))
}

impl ScopePolicy {
    #[must_use]
    pub const fn new_strict(allowed_network: Ipv4Addr, prefix_len: u8, allowed_port: u16) -> Self {
        Self {
            allowed_network: u32::from_be_bytes(allowed_network.octets()),
            prefix_len,
            allowed_port,
            block_restricted_ssrf: true,
        }
    }

    pub fn evaluate(&self, req: &ScopeActionRequest) -> Result<(), ScopeDenialReason> {
        if req.is_destructive {
            return Err(ScopeDenialReason::DestructiveActionForbidden);
        }
        if req.is_kernel_privileged {
            return Err(ScopeDenialReason::KernelPrivilegeBreakoutForbidden);
        }
        let Some(mask) = prefix_len_to_mask(self.prefix_len) else {
            return Err(ScopeDenialReason::InvalidPrefixLength);
        };
        if self.block_restricted_ssrf {
            let v4 = Ipv4Addr::from(req.target_ip);
            if is_restricted_rebinding_ip(&IpAddr::V4(v4)) {
                return Err(ScopeDenialReason::RestrictedSsrfAddress);
            }
        }
        if (req.target_ip & mask) != (self.allowed_network & mask) {
            return Err(ScopeDenialReason::OutsideAllowedSubnet);
        }
        if req.target_port != self.allowed_port {
            return Err(ScopeDenialReason::DisallowedPort);
        }
        Ok(())
    }

    #[must_use]
    pub fn authorize(&self, req: &ScopeActionRequest) -> bool {
        self.evaluate(req).is_ok()
    }
}

impl ScopePolicyV6 {
    #[must_use]
    pub const fn new_strict(allowed_network: Ipv6Addr, prefix_len: u8, allowed_port: u16) -> Self {
        Self {
            allowed_network: u128::from_be_bytes(allowed_network.octets()),
            prefix_len,
            allowed_port,
            block_restricted_ssrf: true,
        }
    }

    pub fn evaluate(&self, req: &ScopeActionRequestV6) -> Result<(), ScopeDenialReason> {
        if req.is_destructive {
            return Err(ScopeDenialReason::DestructiveActionForbidden);
        }
        if req.is_kernel_privileged {
            return Err(ScopeDenialReason::KernelPrivilegeBreakoutForbidden);
        }
        let Some(mask) = prefix_len_to_mask_v6(self.prefix_len) else {
            return Err(ScopeDenialReason::InvalidPrefixLength);
        };
        if self.block_restricted_ssrf {
            let v6 = Ipv6Addr::from(req.target_ip);
            if is_restricted_rebinding_ip(&IpAddr::V6(v6)) {
                return Err(ScopeDenialReason::RestrictedSsrfAddress);
            }
        }
        if (req.target_ip & mask) != (self.allowed_network & mask) {
            return Err(ScopeDenialReason::OutsideAllowedSubnet);
        }
        if req.target_port != self.allowed_port {
            return Err(ScopeDenialReason::DisallowedPort);
        }
        Ok(())
    }

    #[must_use]
    pub fn authorize(&self, req: &ScopeActionRequestV6) -> bool {
        self.evaluate(req).is_ok()
    }
}

/// JSON envelope consumed over stdin by `octopus scope-check` / Python bridge.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScopeBridgeRequest {
    pub allowed_cidr: String,
    pub allowed_port: u16,
    pub target_ip: String,
    pub target_port: u16,
    pub is_destructive: bool,
    #[serde(default)]
    pub command_preview: String,
    #[serde(default = "default_true")]
    pub block_restricted_ssrf: bool,
}

fn default_true() -> bool {
    true
}

/// JSON verdict returned over stdout by `octopus scope-check`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScopeBridgeResponse {
    pub authorized: bool,
    pub denial_reason: Option<String>,
}

/// Evaluates a structured JSON scope bridge request fail-closed (IPv4 or IPv6 CIDR).
pub fn evaluate_bridge_request(req: &ScopeBridgeRequest) -> ScopeBridgeResponse {
    if req.is_destructive {
        return ScopeBridgeResponse {
            authorized: false,
            denial_reason: Some("DestructiveActionForbidden".to_string()),
        };
    }
    if contains_kernel_breakout_flag(&req.command_preview) {
        return ScopeBridgeResponse {
            authorized: false,
            denial_reason: Some("KernelPrivilegeBreakoutForbidden".to_string()),
        };
    }
    let Some((net_str, prefix_str)) = req.allowed_cidr.trim().split_once('/') else {
        return ScopeBridgeResponse {
            authorized: false,
            denial_reason: Some("InvalidPrefixLength".to_string()),
        };
    };
    let Ok(prefix_len) = prefix_str.parse::<u8>() else {
        return ScopeBridgeResponse {
            authorized: false,
            denial_reason: Some("InvalidPrefixLength".to_string()),
        };
    };
    let Ok(net_ip) = net_str.parse::<IpAddr>() else {
        return ScopeBridgeResponse {
            authorized: false,
            denial_reason: Some("OutsideAllowedSubnet".to_string()),
        };
    };
    let Ok(target_ip) = req.target_ip.trim().parse::<IpAddr>() else {
        return ScopeBridgeResponse {
            authorized: false,
            denial_reason: Some("OutsideAllowedSubnet".to_string()),
        };
    };

    let outcome = match (net_ip, target_ip) {
        (IpAddr::V4(net_v4), IpAddr::V4(tgt_v4)) => {
            let policy = ScopePolicy {
                allowed_network: u32::from_be_bytes(net_v4.octets()),
                prefix_len,
                allowed_port: req.allowed_port,
                block_restricted_ssrf: req.block_restricted_ssrf,
            };
            policy.evaluate(&ScopeActionRequest::from_ipv4(
                tgt_v4,
                req.target_port,
                req.is_destructive,
            ))
        }
        (IpAddr::V6(net_v6), IpAddr::V6(tgt_v6)) => {
            let policy = ScopePolicyV6 {
                allowed_network: u128::from_be_bytes(net_v6.octets()),
                prefix_len,
                allowed_port: req.allowed_port,
                block_restricted_ssrf: req.block_restricted_ssrf,
            };
            policy.evaluate(&ScopeActionRequestV6::from_ipv6(
                tgt_v6,
                req.target_port,
                req.is_destructive,
            ))
        }
        _ => Err(ScopeDenialReason::OutsideAllowedSubnet),
    };

    match outcome {
        Ok(()) => ScopeBridgeResponse {
            authorized: true,
            denial_reason: None,
        },
        Err(reason) => ScopeBridgeResponse {
            authorized: false,
            denial_reason: Some(format!("{reason:?}")),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefix_masks_cover_edge_cases_without_overflow() {
        assert_eq!(prefix_len_to_mask(0), Some(0));
        assert_eq!(prefix_len_to_mask(24), Some(0xFFFF_FF00));
        assert_eq!(prefix_len_to_mask(32), Some(u32::MAX));
        assert_eq!(prefix_len_to_mask(33), None);
        assert_eq!(prefix_len_to_mask_v6(0), Some(0));
        assert_eq!(prefix_len_to_mask_v6(128), Some(u128::MAX));
        assert_eq!(prefix_len_to_mask_v6(129), None);
    }

    #[test]
    fn scope_policy_blocks_kernel_breakout_and_destructive_flags() {
        let policy = ScopePolicy::new_strict(Ipv4Addr::new(8, 8, 8, 0), 24, 443);
        let kernel_req = ScopeActionRequest::from_ipv4(Ipv4Addr::new(8, 8, 8, 8), 443, false)
            .with_kernel_privileged(true);
        assert_eq!(
            policy.evaluate(&kernel_req),
            Err(ScopeDenialReason::KernelPrivilegeBreakoutForbidden)
        );
        assert!(contains_kernel_breakout_flag(
            "docker run --privileged alpine"
        ));
        assert!(contains_kernel_breakout_flag("mount /var/run/docker.sock"));
        assert!(!contains_kernel_breakout_flag("cargo test --lib"));
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn verify_prefix_mask_no_overflow() {
        let p4: u8 = kani::any();
        let m4 = prefix_len_to_mask(p4);
        assert!(m4.is_some() == (p4 <= 32));

        let p6: u8 = kani::any();
        let m6 = prefix_len_to_mask_v6(p6);
        assert!(m6.is_some() == (p6 <= 128));
    }

    #[kani::proof]
    fn verify_scope_enforcement() {
        let policy = ScopePolicy {
            allowed_network: kani::any(),
            prefix_len: kani::any(),
            allowed_port: kani::any(),
            block_restricted_ssrf: true,
        };
        let req = ScopeActionRequest {
            target_ip: kani::any(),
            target_port: kani::any(),
            is_destructive: kani::any(),
            is_kernel_privileged: kani::any(),
        };
        if policy.authorize(&req) {
            assert!(!req.is_destructive);
            assert!(!req.is_kernel_privileged);
            assert!(policy.prefix_len <= 32);
            if let Some(mask) = prefix_len_to_mask(policy.prefix_len) {
                assert!((req.target_ip & mask) == (policy.allowed_network & mask));
            } else {
                assert!(false);
            }
            assert!(req.target_port == policy.allowed_port);
            assert!(!is_restricted_rebinding_ip(&IpAddr::V4(Ipv4Addr::from(
                req.target_ip
            ))));
        }
    }

    #[kani::proof]
    fn verify_scope_enforcement_v6() {
        let policy = ScopePolicyV6 {
            allowed_network: kani::any(),
            prefix_len: kani::any(),
            allowed_port: kani::any(),
            block_restricted_ssrf: true,
        };
        let req = ScopeActionRequestV6 {
            target_ip: kani::any(),
            target_port: kani::any(),
            is_destructive: kani::any(),
            is_kernel_privileged: kani::any(),
        };
        if policy.authorize(&req) {
            assert!(!req.is_destructive);
            assert!(!req.is_kernel_privileged);
            assert!(policy.prefix_len <= 128);
            if let Some(mask) = prefix_len_to_mask_v6(policy.prefix_len) {
                assert!((req.target_ip & mask) == (policy.allowed_network & mask));
            } else {
                assert!(false);
            }
            assert!(req.target_port == policy.allowed_port);
            assert!(!is_restricted_rebinding_ip(&IpAddr::V6(Ipv6Addr::from(
                req.target_ip
            ))));
        }
    }
}
