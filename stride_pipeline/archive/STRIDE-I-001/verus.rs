// Threat: STRIDE-I-001 | Category: InformationDisclosure | Component: loopback_egress_proxy
use vstd::prelude::*;

verus! {

pub open spec fn allow_egress(is_https: bool, host_allowlisted: bool, is_restricted_ip: bool, tainted: bool, has_secret_or_weights: bool) -> bool {
    is_https && host_allowlisted && !is_restricted_ip && !tainted && !has_secret_or_weights
}

proof fn blocks_unsafe_egress(h: bool, a: bool, r: bool, t: bool, s: bool)
    requires !h || !a || r || t || s,
    ensures !allow_egress(h, a, r, t, s),
{}

} // verus!

fn main() {}
