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


#[cfg(kani)]
mod kani_proofs {
    use super::*;

    fn any_dim() -> DimMask64 {
        if kani::any() { DimMask64::Wildcard } else { DimMask64::Bits(kani::any()) }
    }

    fn any_scope() -> ScopeMask64 {
        ScopeMask64 {
            resources: any_dim(),
            actions: any_dim(),
            domains: any_dim(),
            prohibitions: kani::any(),
            sequences: kani::any(),
        }
    }

    #[kani::proof]
    fn proof_meet_scope_monotone_and_prohibitions_accumulate() {
        let p = any_scope();
        let c = any_scope();
        let m = meet_scope(p, c);
        let r: u32 = kani::any();
        let a: u32 = kani::any();
        let d: u32 = kani::any();
        if scope_allows(m, r, a, d) {
            assert!(scope_allows(p, r, a, d));
            assert!(scope_allows(c, r, a, d));
        }
        assert!((m.prohibitions & p.prohibitions) == p.prohibitions);
        assert!((m.prohibitions & c.prohibitions) == c.prohibitions);
        assert!((m.sequences & p.sequences) == p.sequences);
        assert!((m.sequences & c.sequences) == c.sequences);
    }

    #[kani::proof]
    fn proof_apc_six_gates_conjunctive_zero_override() {
        let inp = ApcGateInputs {
            c1_identity_ok: kani::any(),
            c2_scope_comp_budget_ok: kani::any(),
            c3_context_ok: kani::any(),
            c4_approval_ok: kani::any(),
            c5_evidence_ok: kani::any(),
            c6_intent_ok: kani::any(),
        };
        let ok = evaluate_apc_six_gates_bool(inp);
        let all_six = inp.c1_identity_ok
            && inp.c2_scope_comp_budget_ok
            && inp.c3_context_ok
            && inp.c4_approval_ok
            && inp.c5_evidence_ok
            && inp.c6_intent_ok;
        assert!(ok == all_six);
    }

    #[kani::proof]
    fn proof_conformal_p_value_bounds() {
        let count_ge: u32 = kani::any();
        let n_cal: u32 = kani::any();
        kani::assume(n_cal <= 255);
        kani::assume(count_ge <= 512);
        let p = conformal_p_value_micro(count_ge, n_cal);
        let capped: u64 = if count_ge <= n_cal {
            count_ge as u64
        } else {
            n_cal as u64
        };
        let numer: u64 = (1u64 + capped) * 1_000_000u64;
        let denom: u64 = (n_cal as u64) + 1u64;
        let prod: u64 = (p as u64) * denom;
        // Exact floor-division specification without a second symbolic division or redundant multipliers
        assert!(prod <= numer);
        assert!(prod + denom > numer);
        assert!(p <= 1_000_000);
        assert!(prod + (denom - 1u64) >= 1_000_000u64);
        // Explicit boundary & zero-overflow checks
        assert!(conformal_p_value_micro(0, 0) == 1_000_000);
        assert!(conformal_p_value_micro(0, 99) == 10_000);
        assert!(conformal_p_value_micro(u32::MAX, u32::MAX) == 1_000_000);
    }

    #[kani::proof]
    fn proof_coupled_parameters_and_risk_overflow_free() {
        assert!(coupled_parameters_valid());
        let cur: u32 = kani::any();
        let delta: u32 = kani::any();
        let next = saturating_risk_add(cur, delta);
        assert!(next <= 1_000_000);
        if cur <= 1_000_000 {
            assert!(next >= cur);
        }
    }

    #[kani::proof]
    fn proof_taint_non_declassification() {
        let a: bool = kani::any();
        let b: bool = kani::any();
        if a || b {
            assert!(combine_taint(a, b));
        }
        if a {
            assert!(propagate_taint(a, false));
        }
    }

    #[kani::proof]
    fn proof_egress_denies_tainted_or_private() {
        let h: bool = kani::any();
        let a: bool = kani::any();
        let p: bool = kani::any();
        let t: bool = kani::any();
        let pb: u64 = kani::any();
        let mb: u64 = kani::any();
        if t || p || !h || pb > mb {
            assert!(!check_egress_policy(h, a, p, t, pb, mb));
        }
    }
}
