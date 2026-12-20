// Threat: STRIDE-D-001 | Category: DenialOfService | Component: wasmtime_tier1_sandbox
use vstd::prelude::*;

verus! {

pub open spec fn clamp_memory(requested: nat, max_bytes: nat) -> nat {
    if requested <= max_bytes { requested } else { max_bytes }
}

pub open spec fn allow_step(spend_used: nat, cost: nat, spend_cap: nat, kill_switch: bool) -> bool {
    !kill_switch && spend_used + cost <= spend_cap
}

proof fn clamped_within_cap(requested: nat, max_bytes: nat)
    ensures clamp_memory(requested, max_bytes) <= max_bytes,
{}

proof fn spend_or_killswitch_denied(spend_used: nat, cost: nat, spend_cap: nat, kill_switch: bool)
    requires kill_switch || spend_used + cost > spend_cap,
    ensures !allow_step(spend_used, cost, spend_cap, kill_switch),
{}

} // verus!

fn main() {}
