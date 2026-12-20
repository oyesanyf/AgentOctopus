// Threat: STRIDE-T-001 | Category: Tampering | Component: formal_verifier_gate
#![forbid(unsafe_code)]

pub const fn next_manifest(manifest_verified: bool, integrity_tamper: bool) -> bool {
    manifest_verified && !integrity_tamper
}
pub const fn next_quarantined(manifest_verified: bool, kill_quarantined: bool, integrity_tamper: bool) -> bool {
    kill_quarantined || integrity_tamper || !manifest_verified
}
pub const fn allow_after_step(manifest_verified: bool, kill_quarantined: bool, integrity_tamper: bool) -> bool {
    !next_quarantined(manifest_verified, kill_quarantined, integrity_tamper) && next_manifest(manifest_verified, integrity_tamper)
}

#[cfg(kani)]
#[kani::proof]
fn verify_STRIDE_T_001() {
    let m: bool = kani::any();
    let q: bool = kani::any();
    let t: bool = kani::any();
    assert!(!next_manifest(m, true));
    assert!(next_quarantined(m, q, true));
    assert!(!allow_after_step(m, q, true));
    assert!(next_quarantined(m, true, t));
    assert!(!allow_after_step(m, true, t));
}

pub fn main() {}
