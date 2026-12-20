// Threat: STRIDE-R-001 | Category: Repudiation | Component: merkle_audit_log
// Pure extraction target for Charon + Aeneas -> Lean 4
#![forbid(unsafe_code)]

pub fn rfc6962_tags_distinct() -> bool { 0u8 != 1u8 }
pub fn append_audit_event(prev_size: u64) -> u64 {
    if prev_size < u64::MAX { prev_size + 1 } else { u64::MAX }
}
