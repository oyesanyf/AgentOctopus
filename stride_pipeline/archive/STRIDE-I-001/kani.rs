// Threat: STRIDE-I-001 | Category: InformationDisclosure | Component: loopback_egress_proxy
#![forbid(unsafe_code)]

pub const fn allow_egress(is_https: bool, host_allowlisted: bool, is_restricted_ip: bool, tainted: bool, has_secret_or_weights: bool) -> bool {
    is_https && host_allowlisted && !is_restricted_ip && !tainted && !has_secret_or_weights
}

#[cfg(kani)]
#[kani::proof]
fn verify_STRIDE_I_001() {
    let h: bool = kani::any();
    let a: bool = kani::any();
    let r: bool = kani::any();
    let t: bool = kani::any();
    let s: bool = kani::any();
    if !h || !a || r || t || s { assert!(!allow_egress(h, a, r, t, s)); }
}

pub fn main() {}
