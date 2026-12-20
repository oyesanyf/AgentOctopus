// Threat: STRIDE-E-001 | Category: ElevationOfPrivilege | Component: tool_execution_gatekeeper
// Pure extraction target for Charon + Aeneas -> Lean 4
#![forbid(unsafe_code)]

pub fn allow_privileged(token_valid: bool, now_epoch: u64, token_exp_epoch: u64,
                        hitl_verified: bool, manifest_verified: bool, confined: bool,
                        tainted: bool, kill_normal: bool) -> bool {
    token_valid && now_epoch <= token_exp_epoch && hitl_verified && manifest_verified &&
    confined && !tainted && kill_normal
}
pub fn break_out_attempted(requesting_priv: bool, allowed: bool) -> bool {
    requesting_priv && !allowed
}
