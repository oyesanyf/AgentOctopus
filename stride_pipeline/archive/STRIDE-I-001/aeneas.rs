// Threat: STRIDE-I-001 | Category: InformationDisclosure | Component: loopback_egress_proxy
// Pure extraction target for Charon + Aeneas -> Lean 4
#![forbid(unsafe_code)]

pub fn allow_egress(is_https: bool, host_allowlisted: bool, is_restricted_ip: bool, tainted: bool, has_secret_or_weights: bool) -> bool {
    is_https && host_allowlisted && !is_restricted_ip && !tainted && !has_secret_or_weights
}
