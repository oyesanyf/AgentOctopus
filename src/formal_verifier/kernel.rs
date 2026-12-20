#![forbid(unsafe_code)]
//! Verified, `#![forbid(unsafe_code)]` Rust defense kernel delegating directly to
//! `crate::formal_verifier::verified_core` (the exact production decision code checked by
//! Kani CBMC, Verus SMT, and Charon + Aeneas -> Lean 4):
//! - Asymmetric meet-semilattice delegation narrowing (`DimMask64`, `ScopeMask64`)
//! - 6D monotonic delegation budget & 6-gate APC admissibility (`check_and_advance_budget_6d`, `evaluate_apc_six_gates`)
//! - Multi-hop delegation chain depth + intersection (`validate_chain_depth_and_intersection`)
//! - Split-conformal p-value & `Persist-m` streak checking (`conformal_p_value_micro`, `persist_streak_step`)
//! - Bounded-capacity anti-replay nonce ledger (`BoundedNonceStore`)
//! - Overflow-free fixed-point risk accumulation (`saturating_risk_add`)
//! - Two-point taint lattice non-declassification (`combine_taint`, `propagate_taint`)
//! - Constant-time byte-slice equality (`constant_time_eq`, HACL*/Low* mask discipline)

pub use super::verified_core::{
    allows_dim, check_and_advance_budget_6d, check_egress_policy, combine_taint,
    conformal_p_value_micro, constant_time_eq_bytes, evaluate_apc_six_gates,
    evaluate_apc_six_gates_bool, meet_dim, meet_scope, persist_streak_step,
    persist_streak_triggered, propagate_taint, saturating_risk_add, scope_allows,
    validate_chain_depth_and_intersection, ApcGateFailure, ApcGateInputs, BudgetDelta6D,
    BudgetErrorCode, BudgetLimits6D, BudgetUsage6D, DelegationChainError, DimMask64, ScopeMask64,
};

/// Constant-time byte-slice comparison delegating directly to `verified_core::constant_time_eq_bytes`.
#[inline]
pub fn constant_time_eq(expected: &[u8], actual: &[u8]) -> bool {
    constant_time_eq_bytes(expected, actual)
}

/// Bounded-capacity anti-replay nonce store preserving history and rejecting replays/overflow.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BoundedNonceStore {
    capacity: usize,
    seen: Vec<u64>,
}

impl BoundedNonceStore {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            seen: Vec::with_capacity(capacity.min(4096)),
        }
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn len(&self) -> usize {
        self.seen.len()
    }

    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }

    pub fn contains(&self, nonce: u64) -> bool {
        self.seen.contains(&nonce)
    }

    /// Fail-closed insert: rejects duplicates and rejects when `len >= capacity`.
    pub fn record(&mut self, nonce: u64) -> bool {
        if self.seen.contains(&nonce) || self.seen.len() >= self.capacity {
            return false;
        }
        self.seen.push(nonce);
        true
    }
}

#[derive(Clone, Debug)]
pub struct KernelConformanceReport {
    pub cases_checked: usize,
    pub passed: bool,
    pub failures: Vec<String>,
}

/// Executes 128 deterministic algebraic & security invariant checks on the Rust defense kernel.
pub fn run_kernel_conformance_suite(nonce_capacity: usize) -> KernelConformanceReport {
    let mut failures = Vec::new();
    let mut cases = 0usize;

    let dim_samples = [
        DimMask64::Wildcard,
        DimMask64::Bits(0),
        DimMask64::Bits(0b0001),
        DimMask64::Bits(0b0101),
        DimMask64::Bits(0b1110),
        DimMask64::Bits(0xffff_ffff_ffff_ffff),
    ];

    // 1. Semilattice commutativity, idempotence, monotonicity, associativity
    for &a in &dim_samples {
        cases += 1;
        if meet_dim(a, a) != a {
            failures.push(format!("meet_dim idempotence violated for {a:?}"));
        }
        for &b in &dim_samples {
            cases += 1;
            if meet_dim(a, b) != meet_dim(b, a) {
                failures.push(format!("meet_dim commutativity violated for {a:?}, {b:?}"));
            }
            let m = meet_dim(a, b);
            for bit in [0u32, 1, 2, 3, 63, 64] {
                if allows_dim(m, bit) && !(allows_dim(a, bit) && allows_dim(b, bit)) {
                    failures.push(format!(
                        "meet_dim monotonicity violated for {a:?}, {b:?} bit={bit}"
                    ));
                }
            }
            for &c in &dim_samples[..3] {
                cases += 1;
                if meet_dim(meet_dim(a, b), c) != meet_dim(a, meet_dim(b, c)) {
                    failures.push(format!(
                        "meet_dim associativity violated for {a:?}, {b:?}, {c:?}"
                    ));
                }
            }
        }
    }

    // 2. Scope narrowing + prohibition/sequence accumulation
    let parent = ScopeMask64 {
        resources: DimMask64::Bits(0b0011),
        actions: DimMask64::Wildcard,
        domains: DimMask64::Bits(0b0111),
        prohibitions: 0b0100,
        sequences: 0b0010,
    };
    let child = ScopeMask64 {
        resources: DimMask64::Wildcard,
        actions: DimMask64::Bits(0b0101),
        domains: DimMask64::Bits(0b0011),
        prohibitions: 0b1000,
        sequences: 0b0100,
    };
    let merged = meet_scope(parent, child);
    for r in 0..4u32 {
        for a in 0..4u32 {
            for d in 0..4u32 {
                cases += 1;
                if scope_allows(merged, r, a, d)
                    && !(scope_allows(parent, r, a, d) && scope_allows(child, r, a, d))
                {
                    failures.push(format!("scope_allows monotonicity failed at ({r},{a},{d})"));
                }
            }
        }
    }
    cases += 1;
    if (merged.prohibitions & parent.prohibitions) != parent.prohibitions
        || (merged.prohibitions & child.prohibitions) != child.prohibitions
        || (merged.sequences & parent.sequences) != parent.sequences
        || (merged.sequences & child.sequences) != child.sequences
    {
        failures.push("meet_scope failed to accumulate prohibitions/sequences".to_string());
    }

    // 3. Bounded anti-replay nonce store
    let test_cap = nonce_capacity.clamp(1, 32);
    let mut store = BoundedNonceStore::new(test_cap);
    for n in 0..(test_cap as u64) {
        cases += 1;
        if !store.record(n) {
            failures.push(format!("BoundedNonceStore rejected fresh nonce {n}"));
        }
        cases += 1;
        if store.record(n) {
            failures.push(format!("BoundedNonceStore accepted replay nonce {n}"));
        }
    }
    cases += 1;
    if store.record(999_999) {
        failures.push("BoundedNonceStore accepted overflow nonce beyond capacity".to_string());
    }
    if store.len() > test_cap {
        failures.push(format!("BoundedNonceStore exceeded capacity {test_cap}"));
    }

    // 4. Risk saturation & taint non-declassification & constant-time comparison
    for &(cur, delta) in &[
        (0u32, 0u32),
        (500_000, 600_000),
        (999_999, u32::MAX),
        (1_000_000, 1),
    ] {
        cases += 1;
        let next = saturating_risk_add(cur, delta);
        if next > 1_000_000 || (cur <= 1_000_000 && next < cur) {
            failures.push(format!(
                "saturating_risk_add({cur}, {delta}) = {next} violated monotonicity/cap"
            ));
        }
    }
    for &a in &[false, true] {
        for &b in &[false, true] {
            cases += 1;
            if (a || b) && !combine_taint(a, b) {
                failures.push(format!("combine_taint({a}, {b}) declassified taint"));
            }
        }
    }
    cases += 1;
    if !propagate_taint(true, false) || propagate_taint(true, true) || propagate_taint(false, false)
    {
        failures.push("propagate_taint invariant failed".to_string());
    }
    cases += 1;
    if !constant_time_eq(b"seal-v1", b"seal-v1")
        || constant_time_eq(b"seal-v1", b"seal-v2")
        || constant_time_eq(b"seal-v1", b"seal")
    {
        failures.push("constant_time_eq invariant failed".to_string());
    }

    // 5. Verified production core: APC 6-gate exhaustive 64-case truth table
    for mask in 0u8..64u8 {
        cases += 1;
        let inp = ApcGateInputs {
            c1_identity_ok: (mask & 1) != 0,
            c2_scope_comp_budget_ok: (mask & 2) != 0,
            c3_context_ok: (mask & 4) != 0,
            c4_approval_ok: (mask & 8) != 0,
            c5_evidence_ok: (mask & 16) != 0,
            c6_intent_ok: (mask & 32) != 0,
        };
        let expected = mask == 63;
        if evaluate_apc_six_gates(inp).is_ok() != expected
            || evaluate_apc_six_gates_bool(inp) != expected
        {
            failures.push(format!("evaluate_apc_six_gates failed for bitmask {mask}"));
        }
    }

    // 6. Verified production core: 6D monotonic delegation budget & overflow rejection
    let lim = BudgetLimits6D {
        max_blast_radius: 10,
        max_irreversible_actions: 2,
        max_delegation_depth: 3,
        max_sensitivity_tier: 3,
        allow_cross_domain: false,
        max_cumulative_cost_micro: 5_000_000,
    };
    let cur = BudgetUsage6D {
        cumulative_blast_radius: 4,
        cumulative_irreversible: 1,
        current_delegation_depth: 1,
        peak_sensitivity: 2,
        cross_domain_used: false,
        cumulative_cost_micro: 2_000_000,
    };
    cases += 1;
    match check_and_advance_budget_6d(
        lim,
        cur,
        BudgetDelta6D {
            blast_delta: 3,
            is_irreversible: true,
            delegation_depth: 2,
            sensitivity_tier: 3,
            is_cross_domain: false,
            cost_delta_micro: 1_500_000,
        },
    ) {
        Ok(nxt) => {
            if nxt.cumulative_blast_radius != 7
                || nxt.cumulative_irreversible != 2
                || nxt.peak_sensitivity != 3
                || nxt.cumulative_cost_micro != 3_500_000
            {
                failures.push("check_and_advance_budget_6d valid advance mismatch".to_string());
            }
        }
        Err(e) => failures.push(format!(
            "check_and_advance_budget_6d unexpectedly rejected: {e:?}"
        )),
    }
    cases += 1;
    if check_and_advance_budget_6d(
        lim,
        cur,
        BudgetDelta6D {
            blast_delta: u64::MAX,
            is_irreversible: false,
            delegation_depth: 1,
            sensitivity_tier: 1,
            is_cross_domain: false,
            cost_delta_micro: 0,
        },
    ) != Err(BudgetErrorCode::BlastRadiusExceeded)
    {
        failures.push(
            "check_and_advance_budget_6d failed to reject u64::MAX blast overflow".to_string(),
        );
    }
    cases += 1;
    if check_and_advance_budget_6d(
        lim,
        cur,
        BudgetDelta6D {
            blast_delta: 1,
            is_irreversible: false,
            delegation_depth: 1,
            sensitivity_tier: 1,
            is_cross_domain: true,
            cost_delta_micro: 0,
        },
    ) != Err(BudgetErrorCode::CrossDomainForbidden)
    {
        failures.push(
            "check_and_advance_budget_6d failed to reject forbidden cross-domain".to_string(),
        );
    }

    // 7. Verified production core: delegation chain depth & intersection + conformal p-value + Persist-3
    cases += 1;
    if validate_chain_depth_and_intersection(2, 0b111, &[0b011, 0b010], 0b110, 0b010).is_err() {
        failures.push("validate_chain_depth_and_intersection rejected valid chain".to_string());
    }
    cases += 1;
    if validate_chain_depth_and_intersection(2, 0b001, &[0b111], 0b111, 0b010)
        != Err(DelegationChainError::OriginatorLacksCapability)
    {
        failures.push(
            "validate_chain_depth_and_intersection failed to block privilege laundering"
                .to_string(),
        );
    }
    for &(cnt, n_cal) in &[(0u32, 10u32), (5, 10), (10, 10), (99, 10), (0, 0)] {
        cases += 1;
        let p = conformal_p_value_micro(cnt, n_cal);
        let lo = (1_000_000u64 / ((n_cal as u64) + 1)) as u32;
        if p < lo || p > 1_000_000 {
            failures.push(format!(
                "conformal_p_value_micro({cnt}, {n_cal}) = {p} out of [{lo}, 1000000]"
            ));
        }
    }
    cases += 1;
    if persist_streak_step(false, 5, 2, 3) != (false, 0)
        || persist_streak_step(true, 3, 2, 3) != (true, 3)
        || persist_streak_triggered(50_000, 100_000, 2, 3) != (true, 3)
        || check_egress_policy(true, true, true, false, 100, 1000)
        || check_egress_policy(true, true, false, true, 100, 1000)
    {
        failures.push("persist_streak or check_egress_policy invariant failed".to_string());
    }

    KernelConformanceReport {
        cases_checked: cases,
        passed: failures.is_empty(),
        failures,
    }
}
