// Threat: STRIDE-S-001 | Category: Spoofing | Component: cedar_temporal_gate
// Pure extraction target for Charon + Aeneas -> Lean 4
#![forbid(unsafe_code)]

pub fn authorize_cedar(principal_verified: bool, epoch_active: bool, explicit_permit: bool, explicit_forbid: bool) -> bool {
    principal_verified && epoch_active && explicit_permit && !explicit_forbid
}
