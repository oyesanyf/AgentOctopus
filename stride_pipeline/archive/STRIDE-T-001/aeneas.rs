// Threat: STRIDE-T-001 | Category: Tampering | Component: formal_verifier_gate
// Pure extraction target for Charon + Aeneas -> Lean 4
#![forbid(unsafe_code)]

pub fn allow_after_tamper_step(manifest_verified: bool, kill_quarantined: bool, integrity_tamper: bool) -> bool {
    manifest_verified && !kill_quarantined && !integrity_tamper
}
