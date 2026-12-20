use vstd::prelude::*;

verus! {

pub open spec fn coupled_alpha_micro() -> int { 10000 }
pub open spec fn coupled_tau_micro() -> int { 300000 }
pub open spec fn coupled_indicator_count() -> int { 6 }
pub open spec fn coupled_nonce_cap() -> int { 4096 }

pub proof fn proof_coupled_parameters_valid()
    ensures
        0 < coupled_alpha_micro() <= 1_000_000,
        0 <= coupled_tau_micro() <= 1_000_000,
        0 < coupled_nonce_cap() <= 1_000_000,
        coupled_indicator_count() >= 0,
{
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum DimMask {
    Wildcard,
    Bits(u64),
}

pub open spec fn spec_allows_dim(d: DimMask, bit: u64) -> bool {
    match d {
        DimMask::Wildcard => true,
        DimMask::Bits(m) => (m & bit) == bit,
    }
}

pub fn meet_dim_exec(a: DimMask, b: DimMask) -> (m: DimMask)
    ensures
        forall|bit: u64|
            (#[trigger] spec_allows_dim(m, bit)) ==> (spec_allows_dim(a, bit) && spec_allows_dim(b, bit)),
{
    let m = match a {
        DimMask::Wildcard => b,
        DimMask::Bits(x) => match b {
            DimMask::Wildcard => DimMask::Bits(x),
            DimMask::Bits(y) => DimMask::Bits(x & y),
        },
    };
    assert forall|bit: u64| (#[trigger] spec_allows_dim(m, bit)) implies
        (spec_allows_dim(a, bit) && spec_allows_dim(b, bit)) by {
        if let DimMask::Bits(x) = a {
            if let DimMask::Bits(y) = b {
                assert(((x & y) & bit) == bit ==> (x & bit) == bit && (y & bit) == bit) by (bit_vector);
            }
        }
    }
    m
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ScopeMask {
    pub resources: DimMask,
    pub actions: DimMask,
    pub domains: DimMask,
    pub prohibitions: u64,
}

pub open spec fn spec_scope_allows(s: ScopeMask, r: u64, a: u64, d: u64) -> bool {
    spec_allows_dim(s.resources, r) && spec_allows_dim(s.actions, a) && spec_allows_dim(s.domains, d)
}

pub fn meet_scope_exec(p: ScopeMask, c: ScopeMask) -> (m: ScopeMask)
    ensures
        forall|r: u64, a: u64, d: u64|
            spec_scope_allows(m, r, a, d) ==> (spec_scope_allows(p, r, a, d) && spec_scope_allows(c, r, a, d)),
        (m.prohibitions & p.prohibitions) == p.prohibitions,
        (m.prohibitions & c.prohibitions) == c.prohibitions,
{
    let res = meet_dim_exec(p.resources, c.resources);
    let act = meet_dim_exec(p.actions, c.actions);
    let dom = meet_dim_exec(p.domains, c.domains);
    let pp: u64 = p.prohibitions;
    let cp: u64 = c.prohibitions;
    let prohib: u64 = pp | cp;
    assert(((pp | cp) & pp) == pp) by (bit_vector);
    assert(((pp | cp) & cp) == cp) by (bit_vector);
    ScopeMask { resources: res, actions: act, domains: dom, prohibitions: prohib }
}

pub fn saturating_risk_add(cur: u32, delta: u32) -> (next: u32)
    requires cur <= 1_000_000, delta <= 1_000_000,
    ensures cur <= next <= 1_000_000,
{
    let sum: u32 = cur + delta;
    if sum > 1_000_000 { 1_000_000 } else { sum }
}

pub fn combine_taint(a: bool, b: bool) -> (r: bool)
    ensures (a || b) ==> r,
{
    a || b
}

pub fn propagate_taint(tainted: bool, authorized: bool) -> (r: bool)
    ensures (tainted && !authorized) ==> r,
{
    tainted && !authorized
}

pub fn evaluate_apc_six_gates_exec(
    c1: bool, c2: bool, c3: bool, c4: bool, c5: bool, c6: bool
) -> (ok: bool)
    ensures
        ok <==> (c1 && c2 && c3 && c4 && c5 && c6),
        (!c1 || !c2 || !c3 || !c4 || !c5 || !c6) ==> !ok,
{
    c1 && c2 && c3 && c4 && c5 && c6
}

pub fn check_egress_policy_exec(
    is_https: bool,
    is_allowed_host: bool,
    is_private_ip: bool,
    is_tainted: bool,
    payload_bytes: u64,
    max_bytes: u64,
) -> (ok: bool)
    ensures
        (is_tainted || is_private_ip || !is_https || payload_bytes > max_bytes) ==> !ok,
{
    is_https && is_allowed_host && !is_private_ip && !is_tainted && payload_bytes <= max_bytes
}

fn main() {}

} // verus!
