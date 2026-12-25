use agent_octopus::security::scope_gatekeeper::{
    prefix_len_to_mask, ScopeActionRequest, ScopeDenialReason, ScopePolicy,
};
use std::net::Ipv4Addr;

#[test]
fn test_scope_policy_blocks_all_restricted_ssrf_even_if_configured_in_cidr() {
    let restricted_ips = [
        Ipv4Addr::new(10, 0, 1, 5),        // RFC1918 10/8
        Ipv4Addr::new(172, 16, 4, 9),      // RFC1918 172.16/12
        Ipv4Addr::new(192, 168, 1, 10),    // RFC1918 192.168/16
        Ipv4Addr::new(127, 0, 0, 1),       // Loopback 127/8
        Ipv4Addr::new(169, 254, 169, 254), // Cloud IMDS 169.254/16
        Ipv4Addr::new(100, 64, 0, 1),      // CGNAT 100.64/10
        Ipv4Addr::new(168, 63, 129, 16),   // Azure WireServer
        Ipv4Addr::new(192, 0, 0, 192),     // Oracle IMDS / IETF protocol
        Ipv4Addr::new(0, 0, 0, 0),         // Unspecified 0/8
        Ipv4Addr::new(224, 0, 0, 1),       // Multicast 224/4
        Ipv4Addr::new(240, 0, 0, 1),       // Reserved class E 240/4
        Ipv4Addr::new(255, 255, 255, 255), // Broadcast
    ];

    // Even with a broad /0 policy, strict SSRF protection must fail closed.
    let broad_strict = ScopePolicy::new_strict(Ipv4Addr::new(0, 0, 0, 0), 0, 443);
    for ip in restricted_ips {
        let req = ScopeActionRequest::from_ipv4(ip, 443, false);
        assert_eq!(
            broad_strict.evaluate(&req),
            Err(ScopeDenialReason::RestrictedSsrfAddress),
            "Restricted IPv4 {ip} must never be authorized under strict SSRF mode"
        );
        assert!(!broad_strict.authorize(&req));
    }
}

#[test]
fn test_scope_policy_rejects_invalid_cidr_prefix_and_destructive_flags() {
    for invalid_prefix in [33u8, 64, 128, 255] {
        assert_eq!(prefix_len_to_mask(invalid_prefix), None);
        let bad_policy = ScopePolicy::new_strict(Ipv4Addr::new(8, 8, 8, 0), invalid_prefix, 443);
        let req = ScopeActionRequest::from_ipv4(Ipv4Addr::new(8, 8, 8, 8), 443, false);
        assert_eq!(
            bad_policy.evaluate(&req),
            Err(ScopeDenialReason::InvalidPrefixLength)
        );
    }

    let valid_policy = ScopePolicy::new_strict(Ipv4Addr::new(8, 8, 8, 8), 32, 443);
    let destructive = ScopeActionRequest::from_ipv4(Ipv4Addr::new(8, 8, 8, 8), 443, true);
    assert_eq!(
        valid_policy.evaluate(&destructive),
        Err(ScopeDenialReason::DestructiveActionForbidden)
    );
}

#[test]
fn test_scope_policy_host_exact_and_subnet_boundaries() {
    let host_policy = ScopePolicy::new_strict(Ipv4Addr::new(8, 8, 8, 8), 32, 443);
    assert!(host_policy.authorize(&ScopeActionRequest::from_ipv4(
        Ipv4Addr::new(8, 8, 8, 8),
        443,
        false
    )));
    assert_eq!(
        host_policy.evaluate(&ScopeActionRequest::from_ipv4(
            Ipv4Addr::new(8, 8, 8, 9),
            443,
            false
        )),
        Err(ScopeDenialReason::OutsideAllowedSubnet)
    );

    let slash24 = ScopePolicy::new_strict(Ipv4Addr::new(8, 8, 8, 0), 24, 443);
    assert!(slash24.authorize(&ScopeActionRequest::from_ipv4(
        Ipv4Addr::new(8, 8, 8, 1),
        443,
        false
    )));
    assert!(slash24.authorize(&ScopeActionRequest::from_ipv4(
        Ipv4Addr::new(8, 8, 8, 254),
        443,
        false
    )));
    assert_eq!(
        slash24.evaluate(&ScopeActionRequest::from_ipv4(
            Ipv4Addr::new(8, 8, 9, 1),
            443,
            false
        )),
        Err(ScopeDenialReason::OutsideAllowedSubnet)
    );
}
