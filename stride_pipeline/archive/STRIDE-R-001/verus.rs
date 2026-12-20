// Threat: STRIDE-R-001 | Category: Repudiation | Component: merkle_audit_log
use vstd::prelude::*;

verus! {

pub open spec fn leaf_tag() -> u8 { 0u8 }
pub open spec fn node_tag() -> u8 { 1u8 }

pub open spec fn append_audit_event(prev_size: nat) -> nat {
    prev_size + 1
}

proof fn domain_separation()
    ensures leaf_tag() != node_tag(),
{}

proof fn monotonic_tree_size(prev_size: nat)
    ensures append_audit_event(prev_size) > prev_size,
{}

} // verus!

fn main() {}
