// Threat: STRIDE-D-001 | Category: DenialOfService | Component: wasmtime_tier1_sandbox
// Pure extraction target for Charon + Aeneas -> Lean 4
#![forbid(unsafe_code)]

pub fn clamp_memory(requested: u64, max_bytes: u64) -> u64 {
    if requested <= max_bytes { requested } else { max_bytes }
}
pub fn allow_step(spend_used: u64, cost: u64, spend_cap: u64, kill_switch: bool) -> bool {
    if kill_switch { return false; }
    if spend_used <= spend_cap && cost <= spend_cap - spend_used { true } else { false }
}
