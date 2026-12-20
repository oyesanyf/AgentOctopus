#![forbid(unsafe_code)]
//! Auto-generated 1-to-1 AST-coupled Rust defense kernel for arXiv:2608.15888

pub const COUPLED_ALPHA_MICRO: i64 = 10000;
pub const COUPLED_TAU_MICRO: i64 = 300000;
pub const COUPLED_INDICATOR_COUNT: i64 = 6;
pub const COUPLED_NONCE_CAP: usize = 4096;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DimMask64 {
    Wildcard,
    Bits(u64),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ScopeMask64 {
    pub resources: DimMask64,
    pub actions: DimMask64,
    pub domains: DimMask64,
    pub prohibitions: u64,
    pub sequences: u64,
}

pub fn allows_dim(mask: DimMask64, bit: u32) -> bool {
    if bit >= 64 {
        return false;
    }
    match mask {
        DimMask64::Wildcard => true,
        DimMask64::Bits(b) => ((b >> bit) & 1u64) == 1u64,
    }
}

pub fn meet_dim(a: DimMask64, b: DimMask64) -> DimMask64 {
    match (a, b) {
        (DimMask64::Wildcard, y) => y,
        (DimMask64::Bits(x), DimMask64::Wildcard) => DimMask64::Bits(x),
        (DimMask64::Bits(x), DimMask64::Bits(y)) => DimMask64::Bits(x & y),
    }
}

pub fn scope_allows(s: ScopeMask64, r_bit: u32, a_bit: u32, d_bit: u32) -> bool {
    allows_dim(s.resources, r_bit) && allows_dim(s.actions, a_bit) && allows_dim(s.domains, d_bit)
}

pub fn meet_scope(parent: ScopeMask64, child: ScopeMask64) -> ScopeMask64 {
    ScopeMask64 {
        resources: meet_dim(parent.resources, child.resources),
        actions: meet_dim(parent.actions, child.actions),
        domains: meet_dim(parent.domains, child.domains),
        prohibitions: parent.prohibitions | child.prohibitions,
        sequences: parent.sequences | child.sequences,
    }
}

pub fn saturating_risk_add(cur_micro: u32, delta_micro: u32) -> u32 {
    let cur_clamped = if cur_micro > 1_000_000 { 1_000_000 } else { cur_micro };
    let delta_clamped = if delta_micro > 1_000_000 { 1_000_000 } else { delta_micro };
    let sum = cur_clamped + delta_clamped;
    if sum > 1_000_000 { 1_000_000 } else { sum }
}

pub fn combine_taint(a: bool, b: bool) -> bool {
    a || b
}

pub fn propagate_taint(tainted: bool, authorized_declassify: bool) -> bool {
    tainted && !authorized_declassify
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ApcGateInputs {
    pub c1_identity_ok: bool,
    pub c2_scope_comp_budget_ok: bool,
    pub c3_context_ok: bool,
    pub c4_approval_ok: bool,
    pub c5_evidence_ok: bool,
    pub c6_intent_ok: bool,
}

pub fn evaluate_apc_six_gates_bool(inputs: ApcGateInputs) -> bool {
    inputs.c1_identity_ok
        && inputs.c2_scope_comp_budget_ok
        && inputs.c3_context_ok
        && inputs.c4_approval_ok
        && inputs.c5_evidence_ok
        && inputs.c6_intent_ok
}

pub fn conformal_p_value_micro(count_ge: u32, n_cal: u32) -> u32 {
    let capped: u64 = if count_ge <= n_cal {
        count_ge as u64
    } else {
        n_cal as u64
    };
    let numer: u64 = (1u64 + capped) * 1_000_000u64;
    let denom: u64 = (n_cal as u64) + 1u64;
    (numer / denom) as u32
}

pub fn check_egress_policy(
    is_https: bool,
    is_allowed_host: bool,
    is_private_ip: bool,
    is_tainted: bool,
    payload_bytes: u64,
    max_payload_bytes: u64,
) -> bool {
    is_https
        && is_allowed_host
        && !is_private_ip
        && !is_tainted
        && payload_bytes <= max_payload_bytes
}

pub fn coupled_parameters_valid() -> bool {
    let ind_ok = COUPLED_INDICATOR_COUNT >= 0;
    COUPLED_ALPHA_MICRO > 0
        && COUPLED_ALPHA_MICRO <= 1_000_000
        && COUPLED_TAU_MICRO >= 0
        && COUPLED_TAU_MICRO <= 1_000_000
        && COUPLED_NONCE_CAP > 0
        && COUPLED_NONCE_CAP <= 1_000_000
        && ind_ok
}
