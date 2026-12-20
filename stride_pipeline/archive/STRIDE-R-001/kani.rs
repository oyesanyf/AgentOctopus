// Threat: STRIDE-R-001 | Category: Repudiation | Component: merkle_audit_log
#![forbid(unsafe_code)]

pub const LEAF_TAG: u8 = 0;
pub const NODE_TAG: u8 = 1;
pub const fn append_audit_event(prev_size: u64) -> Option<u64> {
    prev_size.checked_add(1)
}

#[cfg(kani)]
#[kani::proof]
fn verify_STRIDE_R_001() {
    assert!(LEAF_TAG != NODE_TAG);
    let prev_size: u64 = kani::any();
    if let Some(next_size) = append_audit_event(prev_size) {
        assert!(next_size > prev_size);
    }
}

pub fn main() {}
