// Threat: STRIDE-S-001 | Category: Spoofing | Component: cedar_temporal_gate
use vstd::prelude::*;

verus! {

pub open spec fn authorize_cedar(principal_verified: bool, epoch_active: bool, explicit_permit: bool, explicit_forbid: bool) -> bool {
    principal_verified && epoch_active && explicit_permit && !explicit_forbid
}

proof fn forbid_dominates_permit(p: bool, e: bool, a: bool)
    ensures !authorize_cedar(p, e, a, true),
{}

proof fn spoofed_or_revoked_denied(p: bool, e: bool, a: bool, f: bool)
    requires !p || !e,
    ensures !authorize_cedar(p, e, a, f),
{}

} // verus!

fn main() {}
