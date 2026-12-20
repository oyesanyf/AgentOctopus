// Threat: STRIDE-T-001 | Category: Tampering | Component: formal_verifier_gate
use vstd::prelude::*;

verus! {

pub open spec fn next_manifest(manifest_verified: bool, integrity_tamper: bool) -> bool {
    manifest_verified && !integrity_tamper
}

pub open spec fn next_quarantined(manifest_verified: bool, kill_quarantined: bool, integrity_tamper: bool) -> bool {
    kill_quarantined || integrity_tamper || !manifest_verified
}

pub open spec fn allow_after_step(manifest_verified: bool, kill_quarantined: bool, integrity_tamper: bool) -> bool {
    !next_quarantined(manifest_verified, kill_quarantined, integrity_tamper) && next_manifest(manifest_verified, integrity_tamper)
}

proof fn tamper_latches_quarantine(m: bool, q: bool)
    ensures
        !next_manifest(m, true),
        next_quarantined(m, q, true),
        !allow_after_step(m, q, true),
{}

proof fn quarantine_absorbing(m: bool, t: bool)
    ensures
        next_quarantined(m, true, t),
        !allow_after_step(m, true, t),
{}

} // verus!

fn main() {}
