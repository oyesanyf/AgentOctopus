// Threat: STRIDE-E-001 | Category: ElevationOfPrivilege | Component: tool_execution_gatekeeper
#![forbid(unsafe_code)]

pub const fn allow_privileged(token_valid: bool, now_epoch: u64, token_exp_epoch: u64,
                                hitl_verified: bool, manifest_verified: bool, confined: bool,
                                tainted: bool, kill_normal: bool) -> bool {
    token_valid && now_epoch <= token_exp_epoch && hitl_verified && manifest_verified &&
    confined && !tainted && kill_normal
}
pub const fn break_out_attempted(requesting_priv: bool, allowed: bool) -> bool {
    requesting_priv && !allowed
}

#[cfg(kani)]
#[kani::proof]
fn verify_STRIDE_E_001() {
    let tv: bool = kani::any();
    let now_epoch: u64 = kani::any();
    let exp_epoch: u64 = kani::any();
    let hv: bool = kani::any();
    let mv: bool = kani::any();
    let cf: bool = kani::any();
    let tn: bool = kani::any();
    let kn: bool = kani::any();
    let allowed = allow_privileged(tv, now_epoch, exp_epoch, hv, mv, cf, tn, kn);
    if !tv || now_epoch > exp_epoch || !hv || !mv || !cf || tn || !kn {
        assert!(!allowed);
        assert!(break_out_attempted(true, allowed));
    }
}

pub fn main() {}
