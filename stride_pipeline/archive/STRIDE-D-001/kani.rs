// Threat: STRIDE-D-001 | Category: DenialOfService | Component: wasmtime_tier1_sandbox
#![forbid(unsafe_code)]

pub const fn clamp_memory(requested: u64, max_bytes: u64) -> u64 {
    if requested <= max_bytes { requested } else { max_bytes }
}
pub const fn allow_step(spend_used: u64, cost: u64, spend_cap: u64, kill_switch: bool) -> bool {
    if kill_switch { return false; }
    match spend_used.checked_add(cost) {
        Some(total) => total <= spend_cap,
        None => false,
    }
}

#[cfg(kani)]
#[kani::proof]
fn verify_STRIDE_D_001() {
    let req: u64 = kani::any();
    let cap: u64 = kani::any();
    assert!(clamp_memory(req, cap) <= cap);
    let used: u64 = kani::any();
    let cost: u64 = kani::any();
    let spend_cap: u64 = kani::any();
    let ks: bool = kani::any();
    if ks || used.saturating_add(cost) > spend_cap {
        assert!(!allow_step(used, cost, spend_cap, ks));
    }
}

pub fn main() {}
