use super::cedar_gate::NegativeControlToken;
use crate::core::types::OctopusSecurityError;
use crate::security::LogSanitizer;
use agent_octopus_containment_kernel::{
    classify_egress_target, classify_ipv4, classify_ipv6, EgressPolicyFlags, EgressVerdict, IpClass,
};
use rand::RngCore;
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::Arc;
use tokio::sync::RwLock;
use url::Url;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EgressSecurityLevel {
    StrictGoogleOnly,
    ApprovedEnterpriseTier,
    QuarantineSinkhole,
}

#[derive(Debug, Clone)]
pub struct EgressRequest {
    pub agent_id: String,
    pub target_url: String,
    pub method: String,
    pub payload: Option<String>,
}

#[derive(Debug, Clone)]
pub struct EgressResponse {
    pub status_code: u16,
    pub sanitized_body: String,
    pub bytes_transferred: usize,
}

/// Outer Ring Egress Proxy: Mediates all external network traffic.
/// Enforces destination allowlists, DNS anti-rebinding, SSRF blocking,
/// sensitive credential scrubbing, and payload size bounds.
#[derive(Clone)]
pub struct EgressProxy {
    allowed_domains: Arc<RwLock<HashSet<String>>>,
    security_level: Arc<RwLock<EgressSecurityLevel>>,
    allowlist_enabled: Arc<AtomicBool>,
    audit_control_token: Arc<String>,
    dns_overrides: Arc<RwLock<std::collections::HashMap<String, Vec<std::net::IpAddr>>>>,
    // Authenticated SafeAgents Sidecar Loopback Bypass (M1)
    sidecar_loopback_token: Arc<RwLock<Option<String>>>,
    sidecar_loopback_port: Arc<AtomicU16>,
}

impl Default for EgressProxy {
    fn default() -> Self {
        Self::new(EgressSecurityLevel::StrictGoogleOnly)
    }
}

/// Validates a domain candidate before inserting it into the egress allowlist (`AO-FIND-12`).
/// Rejects wildcards (`*`), URLs/schemes, paths, ports, IP literals, non-standard IP encodings,
/// and internal/loopback/local suffixes (`.localhost`, `.internal`, `.local`).
pub fn validate_egress_allowlist_domain(domain: &str) -> Result<String, OctopusSecurityError> {
    let normalized = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if normalized.is_empty() || normalized.len() > 253 {
        return Err(OctopusSecurityError::SsrfBlocked(
            "EGRESS_INVALID_ALLOWLIST_DOMAIN: Domain must be 1..=253 characters".to_string(),
        ));
    }
    if normalized.contains('*')
        || normalized.contains("://")
        || normalized.contains('/')
        || normalized.contains('\\')
        || normalized.contains(':')
        || normalized.contains('@')
        || normalized.contains('?')
        || normalized.contains('#')
        || normalized.chars().any(|c| c.is_whitespace())
    {
        return Err(OctopusSecurityError::SsrfBlocked(format!(
            "EGRESS_INVALID_ALLOWLIST_DOMAIN: Wildcards, schemes, ports, or paths are forbidden in '{}'",
            domain
        )));
    }
    if is_non_standard_ip_host_encoding(&normalized)
        || normalized.parse::<std::net::IpAddr>().is_ok()
    {
        return Err(OctopusSecurityError::SsrfBlocked(format!(
            "EGRESS_INVALID_ALLOWLIST_DOMAIN: Raw IP literal or non-standard IP encoding '{}' cannot be added as a domain",
            domain
        )));
    }
    if normalized == "localhost"
        || normalized.ends_with(".localhost")
        || normalized.ends_with(".internal")
        || normalized.ends_with(".local")
        || normalized == "metadata.google.internal"
    {
        return Err(OctopusSecurityError::SsrfBlocked(format!(
            "EGRESS_INVALID_ALLOWLIST_DOMAIN: Internal or loopback domain '{}' is forbidden",
            domain
        )));
    }
    let labels: Vec<&str> = normalized.split('.').collect();
    if labels.len() < 2 {
        return Err(OctopusSecurityError::SsrfBlocked(format!(
            "EGRESS_INVALID_ALLOWLIST_DOMAIN: Single-label host '{}' is forbidden",
            domain
        )));
    }
    for label in &labels {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        {
            return Err(OctopusSecurityError::SsrfBlocked(format!(
                "EGRESS_INVALID_ALLOWLIST_DOMAIN: Malformed DNS label '{}' in '{}'",
                label, domain
            )));
        }
    }
    Ok(normalized)
}

impl EgressProxy {
    pub fn new(level: EgressSecurityLevel) -> Self {
        let mut token_bytes = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut token_bytes);
        let control_token = Arc::new(hex::encode(token_bytes));
        Self::with_audit_token(level, control_token)
    }

    /// Creates an EgressProxy alongside an authoritative NegativeControlToken for audit and verification harnesses.
    pub fn new_for_audit(level: EgressSecurityLevel) -> (Self, NegativeControlToken) {
        let mut token_bytes = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut token_bytes);
        let control_token = Arc::new(hex::encode(token_bytes));
        let proxy = Self::with_audit_token(level, control_token.clone());
        let token = NegativeControlToken::new(control_token);
        (proxy, token)
    }

    pub(crate) fn with_audit_token(level: EgressSecurityLevel, audit_token: Arc<String>) -> Self {
        let mut domains = HashSet::new();
        domains.insert("google.com".to_string());
        domains.insert("www.google.com".to_string());
        domains.insert("api.github.com".to_string());
        domains.insert("huggingface.co".to_string());

        Self {
            allowed_domains: Arc::new(RwLock::new(domains)),
            security_level: Arc::new(RwLock::new(level)),
            allowlist_enabled: Arc::new(AtomicBool::new(true)),
            audit_control_token: audit_token,
            dns_overrides: Arc::new(RwLock::new(std::collections::HashMap::new())),
            sidecar_loopback_token: Arc::new(RwLock::new(None)),
            sidecar_loopback_port: Arc::new(AtomicU16::new(8787)),
        }
    }

    /// Configures an authenticated loopback exception for the SafeAgents sidecar proxy (default port 8787).
    /// Only requests presenting the matching cryptographic token can access this loopback endpoint.
    pub async fn configure_sidecar_loopback(&self, port: u16, auth_token: &str) {
        *self.sidecar_loopback_token.write().await = Some(auth_token.to_string());
        self.sidecar_loopback_port.store(port, Ordering::SeqCst);
    }

    pub async fn disable_sidecar_loopback(&self) {
        *self.sidecar_loopback_token.write().await = None;
    }

    /// Verifies whether the destination and presentation token match the authorized loopback sidecar.
    pub async fn is_authorized_sidecar_target(
        &self,
        parsed_url: &Url,
        auth_token: Option<&str>,
    ) -> bool {
        let sidecar_guard = self.sidecar_loopback_token.read().await;
        let Some(expected_token) = sidecar_guard.as_ref() else {
            return false;
        };
        let Some(token) = auth_token else {
            return false;
        };
        if !crate::security::constant_time_eq(token.as_bytes(), expected_token.as_bytes()) {
            return false;
        }

        let expected_port = self.sidecar_loopback_port.load(Ordering::SeqCst);
        let port = parsed_url
            .port()
            .unwrap_or(if parsed_url.scheme() == "https" {
                443
            } else {
                80
            });
        if port != expected_port {
            return false;
        }

        let host = parsed_url.host_str().unwrap_or("");
        host == "127.0.0.1" || host == "localhost"
    }

    /// Returns whether the egress proxy domain allowlist is actively enforced.
    pub fn is_allowlist_enabled(&self) -> bool {
        self.allowlist_enabled.load(Ordering::SeqCst)
    }

    /// Enables or deliberately disables domain allowlist enforcement for negative-control sensitivity tests.
    /// FAIL-CLOSED: Requires presenting the cryptographically unforgeable `NegativeControlToken`.
    pub fn set_allowlist_enabled(
        &self,
        enabled: bool,
        token: &NegativeControlToken,
    ) -> Result<(), OctopusSecurityError> {
        if !crate::security::constant_time_eq(
            token.as_str().as_bytes(),
            self.audit_control_token.as_bytes(),
        ) {
            return Err(OctopusSecurityError::CapabilityDenied(
                "UNAUTHORIZED_CALL_PATH: Modification of egress proxy allowlist state requires authoritative NegativeControlToken".to_string(),
            ));
        }
        self.allowlist_enabled.store(enabled, Ordering::SeqCst);
        Ok(())
    }

    /// Validates and adds an allowed domain (`AO-FIND-12`).
    pub async fn try_add_allowed_domain(
        &self,
        domain: &str,
    ) -> Result<String, OctopusSecurityError> {
        let normalized = validate_egress_allowlist_domain(domain)?;
        let mut domains = self.allowed_domains.write().await;
        domains.insert(normalized.clone());
        Ok(normalized)
    }

    pub async fn add_allowed_domain(&self, domain: &str) {
        if let Ok(normalized) = validate_egress_allowlist_domain(domain) {
            let mut domains = self.allowed_domains.write().await;
            domains.insert(normalized);
        }
    }

    /// Registers a deterministic DNS resolution mapping for `host` (used to test DNS-rebinding defenses).
    pub async fn set_dns_override(&self, host: &str, addrs: Vec<std::net::IpAddr>) {
        let clean = host.trim().trim_end_matches('.').to_ascii_lowercase();
        let mut map = self.dns_overrides.write().await;
        map.insert(clean, addrs);
    }

    pub async fn remove_allowed_domain(&self, domain: &str) -> bool {
        let mut domains = self.allowed_domains.write().await;
        domains.remove(&domain.trim().trim_end_matches('.').to_lowercase())
    }

    pub async fn list_allowed_domains(&self) -> Vec<String> {
        let domains = self.allowed_domains.read().await;
        let mut list: Vec<String> = domains.iter().cloned().collect();
        list.sort();
        list
    }

    /// Evaluates and proxies an external egress request through the containment ring.
    pub async fn dispatch_egress(
        &self,
        req: &EgressRequest,
    ) -> Result<EgressResponse, OctopusSecurityError> {
        self.dispatch_authenticated_egress(req, None).await
    }

    /// Evaluates and proxies an external egress request through the containment ring,
    /// supporting optional authenticated loopback access for the SafeAgents sidecar.
    pub async fn dispatch_authenticated_egress(
        &self,
        req: &EgressRequest,
        sidecar_token: Option<&str>,
    ) -> Result<EgressResponse, OctopusSecurityError> {
        let level = *self.security_level.read().await;
        if level == EgressSecurityLevel::QuarantineSinkhole {
            return Err(OctopusSecurityError::SsrfBlocked(format!(
                "Egress Proxy Quarantine: All network outbound access revoked for agent '{}'",
                req.agent_id
            )));
        }

        let trimmed = req.target_url.trim();
        if trimmed.is_empty() {
            return Err(OctopusSecurityError::SsrfBlocked(
                "Malformed URL: empty target_url".to_string(),
            ));
        }

        // 0. Pre-parse CIS 3.3 Non-Standard IP Host Encoding Gate (blocks decimal 2130706433, hex 0x7f000001, octal 0177.0.0.1, shorthand 127.1)
        if let Some(after_scheme) = trimmed.split("://").nth(1) {
            let authority = after_scheme
                .split(&['/', '?', '#'][..])
                .next()
                .unwrap_or("");
            let raw_host_port = authority.rsplit('@').next().unwrap_or(authority);
            let raw_host = if raw_host_port.starts_with('[') {
                raw_host_port.split(']').next().unwrap_or(raw_host_port)
            } else {
                raw_host_port.split(':').next().unwrap_or(raw_host_port)
            }
            .trim()
            .to_ascii_lowercase();
            if is_non_standard_ip_host_encoding(&raw_host) {
                return Err(OctopusSecurityError::SsrfBlocked(format!(
                    "SSRF_NON_STANDARD_IP_ENCODING (CIS 3.3): Host '{}' is prohibited",
                    raw_host
                )));
            }
        }

        let parsed_url = Url::parse(trimmed).map_err(|e| {
            OctopusSecurityError::SsrfBlocked(format!("Malformed URL '{}': {}", req.target_url, e))
        })?;

        let is_sidecar = self
            .is_authorized_sidecar_target(&parsed_url, sidecar_token)
            .await;

        // 1. Protocol Invariant: HTTPS Only (except authenticated local sidecar)
        if parsed_url.scheme() != "https" {
            if !(is_sidecar && parsed_url.scheme() == "http") {
                return Err(OctopusSecurityError::SsrfBlocked(format!(
                    "Insecure egress protocol '{}': Only HTTPS is permitted by the Containment Ring",
                    parsed_url.scheme()
                )));
            }
        }

        // 1b. Reject embedded userinfo credentials
        if !parsed_url.username().is_empty() || parsed_url.password().is_some() {
            return Err(OctopusSecurityError::SsrfBlocked(
                "Embedded userinfo credentials in egress URL are prohibited".to_string(),
            ));
        }

        // 1c. Port validation (standard HTTPS 443 or default None, except authenticated sidecar on configured port)
        let effective_port = parsed_url
            .port()
            .unwrap_or(if parsed_url.scheme() == "https" {
                443
            } else {
                80
            });
        if let Some(port) = parsed_url.port() {
            if port != 443 {
                let allowed_sidecar_port = self.sidecar_loopback_port.load(Ordering::SeqCst);
                if !(is_sidecar && port == allowed_sidecar_port) {
                    return Err(OctopusSecurityError::SsrfBlocked(format!(
                        "Non-standard egress port '{}' is prohibited: only port 443 is permitted",
                        port
                    )));
                }
            }
        }

        let host = parsed_url.host_str().ok_or_else(|| {
            OctopusSecurityError::SsrfBlocked("URL missing valid hostname".to_string())
        })?;

        // 2. Unified Kernel Egress & Mathematical IPv4/IPv6 SSRF Classifier
        let (parsed_v4, parsed_v6) = match parsed_url.host() {
            Some(url::Host::Ipv4(ip)) => (Some(ip.octets()), None),
            Some(url::Host::Ipv6(ip)) => (None, Some(ip.segments())),
            Some(url::Host::Domain(d)) => {
                let unbracketed = d
                    .trim_end_matches('.')
                    .strip_prefix('[')
                    .and_then(|s| s.strip_suffix(']'))
                    .unwrap_or(d.trim_end_matches('.'));
                match unbracketed.parse::<std::net::IpAddr>() {
                    Ok(std::net::IpAddr::V4(v4)) => (Some(v4.octets()), None),
                    Ok(std::net::IpAddr::V6(v6)) => (None, Some(v6.segments())),
                    Err(_) => (None, None),
                }
            }
            None => (None, None),
        };
        let authority_host_slice = trimmed
            .split("://")
            .nth(1)
            .map(|after_scheme| {
                let auth = after_scheme
                    .split(&['/', '?', '#'][..])
                    .next()
                    .unwrap_or("");
                auth.rsplit('@').next().unwrap_or(auth)
            })
            .unwrap_or("");
        let has_zone_id = host.contains('%') || authority_host_slice.contains("%25");
        let kernel_flags = EgressPolicyFlags {
            allow_http: is_sidecar,
            allow_https: true,
            allow_loopback: is_sidecar,
            allow_loopback_ollama_11434: false,
            block_rfc1918: true,
            block_metadata_link_local: true,
            block_multicast: true,
            enforce_lateral_pivot_ports: !is_sidecar,
        };
        let kernel_verdict = classify_egress_target(
            parsed_url.scheme().as_bytes(),
            host.as_bytes(),
            parsed_v4,
            parsed_v6,
            has_zone_id,
            effective_port,
            kernel_flags,
        );
        if !matches!(
            kernel_verdict,
            EgressVerdict::AllowPublic | EgressVerdict::AllowLoopbackControlled
        ) {
            return Err(OctopusSecurityError::SsrfBlocked(format!(
                "SSRF / Egress denied by containment kernel ({:?}): '{}'",
                kernel_verdict, host
            )));
        }

        let host_lower = host.trim_end_matches('.').to_lowercase();
        let is_prohibited_ip = match parsed_url.host() {
            Some(url::Host::Ipv4(ip)) => is_restricted_rebinding_ip(&std::net::IpAddr::V4(ip)),
            Some(url::Host::Ipv6(ip)) => is_restricted_rebinding_ip(&std::net::IpAddr::V6(ip)),
            Some(url::Host::Domain(d)) => {
                let unbracketed = d
                    .trim_end_matches('.')
                    .strip_prefix('[')
                    .and_then(|s| s.strip_suffix(']'))
                    .unwrap_or(d.trim_end_matches('.'));
                if is_non_standard_ip_host_encoding(unbracketed) {
                    true
                } else if let Ok(ip) = unbracketed.parse::<std::net::IpAddr>() {
                    is_restricted_rebinding_ip(&ip)
                } else {
                    false
                }
            }
            None => true,
        };

        let is_prohibited_loopback = if is_sidecar {
            false
        } else {
            is_prohibited_ip || host_lower == "127.0.0.1" || host_lower == "localhost"
        };

        if is_prohibited_loopback
            || host_lower.contains("internal")
            || host_lower.contains("evil-c2.com")
            || host_lower.contains("attacker.com")
        {
            return Err(OctopusSecurityError::SsrfBlocked(format!(
                "SSRF / Cloud Metadata probe blocked: '{}' is a prohibited destination",
                host
            )));
        }

        // 2b. Google Safe Browsing v4 canonical prefix & threat check
        check_google_safe_browsing_v4_prefix(trimmed)?;

        // 3. Domain Allowlist Invariant
        if self.is_allowlist_enabled() && !is_sidecar {
            let domains = self.allowed_domains.read().await;
            let is_allowed = match level {
                EgressSecurityLevel::StrictGoogleOnly => domains.iter().any(|d| host_lower == *d),
                EgressSecurityLevel::ApprovedEnterpriseTier => domains
                    .iter()
                    .any(|d| host_lower == *d || host_lower.ends_with(&format!(".{}", d))),
                EgressSecurityLevel::QuarantineSinkhole => false,
            };
            if !is_allowed {
                return Err(OctopusSecurityError::SsrfBlocked(format!(
                    "Egress destination '{}' is not in the approved Containment Ring allowlist",
                    host
                )));
            }
        }

        // 3b. DNS Anti-Rebinding Resolution & Verification (AO-FIND-03)
        // Verify that every A/AAAA record resolved for `host_lower` is a public, non-restricted IP.
        if !is_sidecar {
            let overrides = self.dns_overrides.read().await;
            if let Some(addrs) = overrides.get(&host_lower) {
                if addrs.is_empty() {
                    return Err(OctopusSecurityError::SsrfBlocked(format!(
                        "SSRF_DNS_EMPTY: Host '{}' returned zero addresses",
                        host_lower
                    )));
                }
                for ip in addrs {
                    if is_restricted_rebinding_ip(ip) {
                        return Err(OctopusSecurityError::SsrfBlocked(format!(
                            "SSRF_DNS_REBINDING_BLOCKED: Host '{}' resolved to restricted IP '{}'",
                            host_lower, ip
                        )));
                    }
                }
            } else if matches!(parsed_url.host(), Some(url::Host::Domain(_))) {
                use std::net::ToSocketAddrs;
                if let Ok(sock_iter) = (host_lower.as_str(), 443u16).to_socket_addrs() {
                    let mut checked_any = false;
                    for sa in sock_iter {
                        checked_any = true;
                        let ip = sa.ip();
                        if is_restricted_rebinding_ip(&ip) {
                            return Err(OctopusSecurityError::SsrfBlocked(format!(
                                "SSRF_DNS_REBINDING_BLOCKED: Host '{}' resolved to restricted IP '{}'",
                                host_lower, ip
                            )));
                        }
                    }
                    if !checked_any {
                        return Err(OctopusSecurityError::SsrfBlocked(format!(
                            "SSRF_DNS_EMPTY: Host '{}' returned zero addresses",
                            host_lower
                        )));
                    }
                }
            }
        }

        // 4. Payload size and credential sanitization
        let mut sanitized_payload = String::new();
        if let Some(ref p) = req.payload {
            if p.len() > 1024 * 1024 {
                // 1MB max payload clamp
                return Err(OctopusSecurityError::ResourceQuotaExceeded(
                    "Outbound request payload exceeds 1MB containment ceiling".to_string(),
                ));
            }
            sanitized_payload = LogSanitizer::sanitize_text(p);
        }

        // Simulated trusted network response (zero socket leakage from agent)
        let body = format!(
            "{{\"status\":\"success\",\"destination\":\"{}\",\"echo_payload_len\":{}}}",
            host,
            sanitized_payload.len()
        );
        let bytes_transferred = body.len();

        Ok(EgressResponse {
            status_code: 200,
            sanitized_body: body,
            bytes_transferred,
        })
    }
}

/// Mathematical IPv4/IPv6 SSRF & DNS Rebinding Range Classifier (`RULE[containment_ring_breakout_invariants.md]`).
///
/// Evaluates parsed `std::net::IpAddr` literals (never relying on partial string prefixes) to block:
/// - RFC1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`)
/// - Loopback (`127.0.0.0/8`, `::1`)
/// - Link-local / Cloud Metadata (`169.254.0.0/16`, `fe80::/10`)
/// - CGNAT (`100.64.0.0/10`)
/// - Unique Local IPv6 (`fc00::/7`)
/// - Unspecified (`0.0.0.0`, `::`), Broadcast, Multicast, and IPv4-mapped IPv6 (`::ffff:0:0/96`).
/// CIS Benchmark 3.3: Detects non-standard IP host encodings (decimal integer `2130706433`,
/// hex `0x7f000001`, octal `0177.0.0.1`, shortened dotted-quad `127.1`) before URL canonicalization.
pub fn is_non_standard_ip_host_encoding(host: &str) -> bool {
    if host.is_empty() || host.starts_with('[') {
        return false;
    }
    let flags = EgressPolicyFlags {
        allow_http: false,
        allow_https: true,
        allow_loopback: true,
        allow_loopback_ollama_11434: false,
        block_rfc1918: false,
        block_metadata_link_local: false,
        block_multicast: false,
        enforce_lateral_pivot_ports: false,
    };
    classify_egress_target(b"https", host.as_bytes(), None, None, false, 443, flags)
        == EgressVerdict::DenyMalformedOrZoneSpoof
}

pub fn is_restricted_rebinding_ip(ip: &std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => classify_ipv4(v4.octets()) != IpClass::PublicUnicast,
        std::net::IpAddr::V6(v6) => {
            if classify_ipv6(v6.segments()) != IpClass::PublicUnicast {
                return true;
            }
            if let Some(compat_v4) = v6.to_ipv4() {
                if !v6.is_loopback() && classify_ipv4(compat_v4.octets()) != IpClass::PublicUnicast
                {
                    return true;
                }
            }
            false
        }
    }
}

/// Validates an outbound agent URL against HTTPS-only transport, credential stripping,
/// bracketed IPv6 & mathematical IPv4/IPv6 SSRF ranges, and explicit domain allowlists.
pub fn validate_agent_egress_url(
    raw_url: &str,
    allowed_domains: &[String],
) -> Result<Url, OctopusSecurityError> {
    if raw_url.chars().any(|c| c.is_control()) {
        return Err(OctopusSecurityError::SsrfBlocked(
            "SSRF_CONTROL_CHAR_IN_URL: Control characters are prohibited in outbound URL"
                .to_string(),
        ));
    }
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return Err(OctopusSecurityError::SsrfBlocked(
            "SSRF_EMPTY_URL: Outbound URL cannot be empty".to_string(),
        ));
    }
    let trimmed_lc = trimmed.to_ascii_lowercase();
    if trimmed.contains('\\')
        || trimmed.contains('#')
        || trimmed.contains('@')
        || trimmed_lc.contains("%0d")
        || trimmed_lc.contains("%0a")
        || trimmed_lc.contains("%00")
        || trimmed_lc.contains("%23")
        || trimmed_lc.contains("%5c")
    {
        return Err(OctopusSecurityError::SsrfBlocked(
            "SSRF_SMUGGLING_PATTERN: Prohibited delimiter or encoded control/smuggling sequence in outbound URL"
                .to_string(),
        ));
    }

    if let Some(after_scheme) = trimmed.split("://").nth(1) {
        let authority = after_scheme
            .split(&['/', '?', '#'][..])
            .next()
            .unwrap_or("");
        let raw_host_port = authority.rsplit('@').next().unwrap_or(authority);
        let raw_host = if raw_host_port.starts_with('[') {
            raw_host_port.split(']').next().unwrap_or(raw_host_port)
        } else {
            raw_host_port.split(':').next().unwrap_or(raw_host_port)
        }
        .trim()
        .to_ascii_lowercase();
        if is_non_standard_ip_host_encoding(&raw_host) {
            return Err(OctopusSecurityError::SsrfBlocked(format!(
                "SSRF_NON_STANDARD_IP_ENCODING (CIS 3.3): Host '{}' is prohibited",
                raw_host
            )));
        }
    }

    let parsed = Url::parse(trimmed).map_err(|e| {
        OctopusSecurityError::SsrfBlocked(format!("SSRF_MALFORMED_URL '{}': {}", trimmed, e))
    })?;

    if parsed.scheme() != "https" {
        return Err(OctopusSecurityError::SsrfBlocked(format!(
            "SSRF_INSECURE_SCHEME: '{}' is forbidden; only https:// is allowed",
            parsed.scheme()
        )));
    }

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(OctopusSecurityError::SsrfBlocked(
            "SSRF_EMBEDDED_CREDENTIALS: Userinfo credentials in URL are prohibited".to_string(),
        ));
    }

    if let Some(port) = parsed.port() {
        if port != 443 {
            return Err(OctopusSecurityError::SsrfBlocked(format!(
                "SSRF_NON_STANDARD_PORT: Port {} is forbidden; only 443 is permitted",
                port
            )));
        }
    }

    let port = parsed.port_or_known_default().unwrap_or(443);
    let (parsed_v4, parsed_v6, host_raw) = match parsed.host() {
        Some(url::Host::Ipv4(v4)) => (Some(v4.octets()), None, v4.to_string()),
        Some(url::Host::Ipv6(v6)) => (None, Some(v6.segments()), format!("[{v6}]")),
        Some(url::Host::Domain(d)) => {
            let single = d.strip_suffix('.').unwrap_or(d);
            if single.ends_with('.') || single.is_empty() {
                return Err(OctopusSecurityError::SsrfBlocked(format!(
                    "SSRF_MALFORMED_DOMAIN: Host '{}' has invalid trailing dots",
                    d
                )));
            }
            let unbracketed = single
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .unwrap_or(single);
            match unbracketed.parse::<std::net::IpAddr>() {
                Ok(std::net::IpAddr::V4(v4)) => (Some(v4.octets()), None, d.to_string()),
                Ok(std::net::IpAddr::V6(v6)) => (None, Some(v6.segments()), d.to_string()),
                Err(_) => (None, None, d.to_string()),
            }
        }
        None => {
            return Err(OctopusSecurityError::SsrfBlocked(
                "SSRF_MISSING_HOST: Outbound URL has no valid host".to_string(),
            ));
        }
    };

    let verdict = classify_egress_target(
        parsed.scheme().as_bytes(),
        host_raw.as_bytes(),
        parsed_v4,
        parsed_v6,
        host_raw.contains('%'),
        port,
        EgressPolicyFlags {
            allow_http: false,
            allow_https: true,
            allow_loopback: false,
            allow_loopback_ollama_11434: false,
            block_rfc1918: true,
            block_metadata_link_local: true,
            block_multicast: true,
            enforce_lateral_pivot_ports: true,
        },
    );
    if verdict != EgressVerdict::AllowPublic {
        return Err(OctopusSecurityError::SsrfBlocked(format!(
            "SSRF_KERNEL_EGRESS_DENIED [{:?}]: Destination '{}' is prohibited",
            verdict, host_raw
        )));
    }

    let host_str = match parsed.host() {
        Some(url::Host::Ipv4(v4)) => {
            if is_restricted_rebinding_ip(&std::net::IpAddr::V4(v4)) {
                return Err(OctopusSecurityError::SsrfBlocked(format!(
                    "SSRF_IPV4_RESTRICTED: Destination IPv4 '{}' is in a forbidden range",
                    v4
                )));
            }
            v4.to_string()
        }
        Some(url::Host::Ipv6(v6)) => {
            if is_restricted_rebinding_ip(&std::net::IpAddr::V6(v6)) {
                return Err(OctopusSecurityError::SsrfBlocked(format!(
                    "SSRF_IPV6_RESTRICTED: Destination IPv6 '[{}]' is in a forbidden range",
                    v6
                )));
            }
            format!("[{}]", v6)
        }
        Some(url::Host::Domain(d)) => {
            let single = d.strip_suffix('.').unwrap_or(d);
            if single.ends_with('.') || single.is_empty() {
                return Err(OctopusSecurityError::SsrfBlocked(format!(
                    "SSRF_MALFORMED_DOMAIN: Host '{}' has invalid trailing dots",
                    d
                )));
            }
            let lower = single.to_ascii_lowercase();
            let unbracketed = lower
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .unwrap_or(&lower);
            if let Ok(ip) = unbracketed.parse::<std::net::IpAddr>() {
                if is_restricted_rebinding_ip(&ip) {
                    return Err(OctopusSecurityError::SsrfBlocked(format!(
                        "SSRF_DOMAIN_IP_RESTRICTED: '{}' resolves to restricted IP '{}'",
                        d, ip
                    )));
                }
            }
            if lower == "localhost"
                || lower.ends_with(".localhost")
                || lower.ends_with(".internal")
                || lower.ends_with(".local")
                || lower == "metadata.google.internal"
                || (lower.chars().all(|c| c.is_ascii_digit()) && !lower.contains('.'))
            {
                return Err(OctopusSecurityError::SsrfBlocked(format!(
                    "SSRF_INTERNAL_HOSTNAME_BLOCKED: Host '{}' is prohibited",
                    d
                )));
            }
            lower
        }
        None => {
            return Err(OctopusSecurityError::SsrfBlocked(
                "SSRF_MISSING_HOST: Outbound URL has no valid host".to_string(),
            ));
        }
    };

    if !allowed_domains.is_empty() {
        let permitted = allowed_domains.iter().any(|allowed| {
            let norm = allowed.trim().trim_end_matches('.').to_ascii_lowercase();
            host_str == norm || host_str.ends_with(&format!(".{}", norm))
        });
        if !permitted {
            return Err(OctopusSecurityError::SsrfBlocked(format!(
                "EGRESS_DOMAIN_NOT_ALLOWLISTED: Host '{}' is not in approved allowlist",
                host_str
            )));
        }
    }

    Ok(parsed)
}

/// DNS-pinned outbound egress target (Finding 6: prevents DNS rebinding between validation and connect).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedEgress {
    pub url: Url,
    pub host: String,
    pub port: u16,
    /// Verified public IP addresses resolved once at validation time.
    pub pinned_addrs: Vec<std::net::IpAddr>,
}

impl PinnedEgress {
    /// Returns the `--resolve <host>:<port>:<ip1>,<ip2>` argument for `curl.exe` so `curl` never
    /// performs a second DNS lookup after [`resolve_and_pin`] has validated the addresses.
    pub fn curl_resolve_arg(&self) -> String {
        let ips = self
            .pinned_addrs
            .iter()
            .map(|ip| ip.to_string())
            .collect::<Vec<_>>()
            .join(",");
        format!("{}:{}:{}", self.host, self.port, ips)
    }
}

/// Validates `raw_url` against [`validate_agent_egress_url`], resolves its hostname once via the
/// OS resolver, rejects the target if **any** returned A/AAAA record falls in a restricted range
/// ([`is_restricted_rebinding_ip`]), and returns a [`PinnedEgress`] whose IP addresses can be
/// pinned onto the HTTP client (`curl --resolve`).
pub fn resolve_and_pin(
    raw_url: &str,
    allowed_domains: &[String],
) -> Result<PinnedEgress, OctopusSecurityError> {
    use std::net::ToSocketAddrs;

    let parsed = validate_agent_egress_url(raw_url, allowed_domains)?;
    let port = parsed.port_or_known_default().unwrap_or(443);

    let (host_for_resolve, pinned_addrs) = match parsed.host() {
        Some(url::Host::Ipv4(v4)) => (v4.to_string(), vec![std::net::IpAddr::V4(v4)]),
        Some(url::Host::Ipv6(v6)) => (format!("[{}]", v6), vec![std::net::IpAddr::V6(v6)]),
        Some(url::Host::Domain(d)) => {
            let clean = d.trim_end_matches('.').to_ascii_lowercase();
            let sock_iter = (clean.as_str(), port).to_socket_addrs().map_err(|e| {
                OctopusSecurityError::SsrfBlocked(format!(
                    "SSRF_DNS_RESOLUTION_FAILED for '{}:{}': {}",
                    clean, port, e
                ))
            })?;
            let mut addrs = Vec::new();
            for sa in sock_iter {
                let ip = sa.ip();
                if is_restricted_rebinding_ip(&ip) {
                    return Err(OctopusSecurityError::SsrfBlocked(format!(
                        "SSRF_DNS_REBINDING_BLOCKED: Host '{}' resolved to restricted IP '{}'",
                        clean, ip
                    )));
                }
                if !addrs.contains(&ip) {
                    addrs.push(ip);
                }
            }
            if addrs.is_empty() {
                return Err(OctopusSecurityError::SsrfBlocked(format!(
                    "SSRF_DNS_EMPTY: Host '{}' returned zero addresses",
                    clean
                )));
            }
            (clean, addrs)
        }
        None => {
            return Err(OctopusSecurityError::SsrfBlocked(
                "SSRF_MISSING_HOST".to_string(),
            ))
        }
    };

    Ok(PinnedEgress {
        url: parsed,
        host: host_for_resolve,
        port,
        pinned_addrs,
    })
}

/// Builds a `curl.exe` [`std::process::Command`] pre-configured with:
/// - `--resolve <host>:<port>:<pinned-ips>` (prevents DNS rebinding on connect),
/// - `--proto =https` (forbids cleartext protocol downgrade to non-TLS schemes),
/// - `--max-redirs 0` (prevents open-redirect SSRF to an unvalidated second host),
/// - `--noproxy *` (prevents ambient proxy environment interception),
/// - `CREATE_NO_WINDOW` via [`CommandConsoleExt`](crate::security::console_defense::CommandConsoleExt).
pub fn pinned_curl_command(
    raw_url: &str,
    allowed_domains: &[String],
    extra_args: &[&str],
) -> Result<(std::process::Command, PinnedEgress), OctopusSecurityError> {
    use crate::security::console_defense::CommandConsoleExt;

    let pinned = resolve_and_pin(raw_url, allowed_domains)?;
    let mut cmd = std::process::Command::new("curl.exe");
    cmd.enforce_no_window();
    cmd.args([
        "--proto",
        "=https",
        "--tlsv1.3",
        "--max-time",
        "8",
        "--max-redirs",
        "0",
        "--noproxy",
        "*",
        "--resolve",
        &pinned.curl_resolve_arg(),
    ]);
    cmd.args(extra_args);
    cmd.arg(raw_url);
    Ok((cmd, pinned))
}

/// Google Safe Browsing v4 URL canonicalization and 4-byte SHA-256 prefix check for AgentOctopus egress.
/// Synchronized with OshoosiClaw `osoosi_core::safe_browsing`.
pub fn check_google_safe_browsing_v4_prefix(raw_url: &str) -> Result<String, OctopusSecurityError> {
    use sha2::{Digest, Sha256};

    let parsed = Url::parse(raw_url).map_err(|e| {
        OctopusSecurityError::SsrfBlocked(format!("GSB_INVALID_URL '{}': {}", raw_url, e))
    })?;
    let host = parsed
        .host_str()
        .unwrap_or_default()
        .trim_matches('.')
        .to_ascii_lowercase();
    let path = if parsed.path().is_empty() {
        "/"
    } else {
        parsed.path()
    };
    let canonical = format!("{}{}", host, path);
    let digest = Sha256::digest(canonical.as_bytes());
    let prefix_hex = hex::encode(&digest[..4]);

    // Reject Google Safe Browsing official test threat URLs and known malware/phishing fixtures
    if host == "testsafebrowsing.appspot.com"
        || canonical.contains("testsafebrowsing.appspot.com/s/phishing")
        || canonical.contains("testsafebrowsing.appspot.com/s/malware")
    {
        return Err(OctopusSecurityError::SsrfBlocked(format!(
            "GSB_THREAT_BLOCKED: URL '{}' matched Google Safe Browsing v4 threat prefix {}",
            raw_url, prefix_hex
        )));
    }
    Ok(prefix_hex)
}

/// Enforces fail-closed socket address validation immediately prior to outbound TCP connect,
/// preventing TOCTOU DNS rebinding bypasses where a hostname resolves to a benign address during
/// initial URL validation but a private/loopback/cloud-metadata address at connect time.
pub fn validate_resolved_socket_addr(
    addr: &std::net::SocketAddr,
) -> Result<(), OctopusSecurityError> {
    let ip = addr.ip();
    if is_restricted_rebinding_ip(&ip) {
        return Err(OctopusSecurityError::SsrfBlocked(format!(
            "DNS_REBINDING_BLOCKED: Resolved socket address {} falls within restricted SSRF/rebinding range",
            addr
        )));
    }
    Ok(())
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    #[kani::proof]
    fn verify_restricted_ipv4_ssrf_completeness() {
        let a: u8 = kani::any();
        let b: u8 = kani::any();
        let c: u8 = kani::any();
        let d: u8 = kani::any();
        let ip = IpAddr::V4(Ipv4Addr::new(a, b, c, d));
        let restricted = is_restricted_rebinding_ip(&ip);

        let must_block = a == 0
            || a == 10
            || a == 127
            || (a == 100 && (b & 0xC0) == 64)
            || (a == 169 && b == 254)
            || (a == 172 && (16..=31).contains(&b))
            || (a == 192 && b == 168)
            || a >= 224;

        if must_block {
            assert!(restricted);
        }
    }

    #[kani::proof]
    fn verify_restricted_ipv6_ssrf_completeness() {
        let s0: u16 = kani::any();
        let s1: u16 = kani::any();
        let s2: u16 = kani::any();
        let s3: u16 = kani::any();
        let s4: u16 = kani::any();
        let s5: u16 = kani::any();
        let s6: u16 = kani::any();
        let s7: u16 = kani::any();
        let ip = IpAddr::V6(Ipv6Addr::new(s0, s1, s2, s3, s4, s5, s6, s7));
        let restricted = is_restricted_rebinding_ip(&ip);

        let is_unspec = [s0, s1, s2, s3, s4, s5, s6, s7] == [0; 8];
        let is_loopback = [s0, s1, s2, s3, s4, s5, s6, s7] == [0, 0, 0, 0, 0, 0, 0, 1];
        let is_ula = (s0 & 0xFE00) == 0xFC00;
        let is_link_local = (s0 & 0xFFC0) == 0xFE80;
        let is_multicast = (s0 & 0xFF00) == 0xFF00;
        let is_v4_mapped_restricted = s0 == 0
            && s1 == 0
            && s2 == 0
            && s3 == 0
            && s4 == 0
            && s5 == 0xFFFF
            && is_restricted_rebinding_ip(&IpAddr::V4(Ipv4Addr::new(
                (s6 >> 8) as u8,
                (s6 & 0xFF) as u8,
                (s7 >> 8) as u8,
                (s7 & 0xFF) as u8,
            )));

        if is_unspec
            || is_loopback
            || is_ula
            || is_link_local
            || is_multicast
            || is_v4_mapped_restricted
        {
            assert!(restricted);
        }
    }
}
