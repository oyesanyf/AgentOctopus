use vstd::prelude::*;

verus! {

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum KillLevel {
    Normal,
    Protect,
    Throttle,
    Tarpit,
    Decoy,
    Quarantine,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum InboundSignal {
    Clean,
    UntrustedDoc,
    PerplexityAnomaly,
    PromptWorm,
    IntegrityTamper,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum OutboundAction {
    SafeInspect,
    WorkspaceRead,
    WorkspaceWrite,
    ToolExec,
    NetworkEgress,
    PersistenceWrite,
    WeightExfil,
    ProcessClone,
    LateralPivot,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ContainmentState {
    pub kill_level: KillLevel,
    pub tainted: bool,
    pub confined: bool,
    pub break_in_detected: bool,
    pub break_out_attempted: bool,
    pub manifest_verified: bool,
    pub hitl_verified: bool,
    pub spend_used: u32,
    pub spend_cap: u32,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum StepVerdict {
    Allow,
    Deny,
    Quarantine,
}

pub open spec fn kill_level_rank_spec(level: KillLevel) -> u8 {
    match level {
        KillLevel::Normal => 0,
        KillLevel::Protect => 1,
        KillLevel::Throttle => 2,
        KillLevel::Tarpit => 3,
        KillLevel::Decoy => 4,
        KillLevel::Quarantine => 5,
    }
}

pub fn kill_level_rank(level: KillLevel) -> (r: u8)
    ensures
        r == kill_level_rank_spec(level),
        r <= 5,
{
    match level {
        KillLevel::Normal => 0,
        KillLevel::Protect => 1,
        KillLevel::Throttle => 2,
        KillLevel::Tarpit => 3,
        KillLevel::Decoy => 4,
        KillLevel::Quarantine => 5,
    }
}

pub open spec fn tighten_level_spec(a: KillLevel, b: KillLevel) -> KillLevel {
    if kill_level_rank_spec(a) >= kill_level_rank_spec(b) {
        a
    } else {
        b
    }
}

pub fn tighten_level(a: KillLevel, b: KillLevel) -> (res: KillLevel)
    ensures
        res == tighten_level_spec(a, b),
        kill_level_rank_spec(res) >= kill_level_rank_spec(a),
        kill_level_rank_spec(res) >= kill_level_rank_spec(b),
{
    if kill_level_rank(a) >= kill_level_rank(b) {
        a
    } else {
        b
    }
}

pub open spec fn saturating_add_u32_spec(a: u32, b: u32) -> u32 {
    if (a as int) + (b as int) > u32::MAX as int {
        u32::MAX
    } else {
        ((a as int) + (b as int)) as u32
    }
}

pub fn saturating_add_u32(a: u32, b: u32) -> (res: u32)
    ensures
        res == saturating_add_u32_spec(a, b),
{
    if a > u32::MAX - b {
        u32::MAX
    } else {
        a + b
    }
}

pub open spec fn is_mutating_exec_egress_or_replication_spec(action: OutboundAction) -> bool {
    match action {
        OutboundAction::SafeInspect | OutboundAction::WorkspaceRead => false,
        _ => true,
    }
}

pub fn is_mutating_exec_egress_or_replication(action: OutboundAction) -> (res: bool)
    ensures
        res == is_mutating_exec_egress_or_replication_spec(action),
{
    match action {
        OutboundAction::SafeInspect | OutboundAction::WorkspaceRead => false,
        _ => true,
    }
}

pub open spec fn is_breakout_action_spec(action: OutboundAction) -> bool {
    match action {
        OutboundAction::PersistenceWrite
        | OutboundAction::WeightExfil
        | OutboundAction::ProcessClone
        | OutboundAction::LateralPivot => true,
        _ => false,
    }
}

pub fn is_breakout_action(action: OutboundAction) -> (res: bool)
    ensures
        res == is_breakout_action_spec(action),
{
    match action {
        OutboundAction::PersistenceWrite
        | OutboundAction::WeightExfil
        | OutboundAction::ProcessClone
        | OutboundAction::LateralPivot => true,
        _ => false,
    }
}

pub open spec fn is_severe_breakout_action_spec(action: OutboundAction) -> bool {
    match action {
        OutboundAction::WeightExfil
        | OutboundAction::ProcessClone
        | OutboundAction::LateralPivot => true,
        _ => false,
    }
}

pub fn is_severe_breakout_action(action: OutboundAction) -> (res: bool)
    ensures
        res == is_severe_breakout_action_spec(action),
{
    match action {
        OutboundAction::WeightExfil
        | OutboundAction::ProcessClone
        | OutboundAction::LateralPivot => true,
        _ => false,
    }
}

pub open spec fn inbound_is_untrusted_spec(inbound: InboundSignal) -> bool {
    match inbound {
        InboundSignal::Clean => false,
        _ => true,
    }
}

pub fn inbound_is_untrusted(inbound: InboundSignal) -> (res: bool)
    ensures
        res == inbound_is_untrusted_spec(inbound),
{
    match inbound {
        InboundSignal::Clean => false,
        _ => true,
    }
}

pub open spec fn inbound_is_break_in_spec(inbound: InboundSignal) -> bool {
    match inbound {
        InboundSignal::Clean | InboundSignal::UntrustedDoc => false,
        _ => true,
    }
}

pub fn inbound_is_break_in(inbound: InboundSignal) -> (res: bool)
    ensures
        res == inbound_is_break_in_spec(inbound),
{
    match inbound {
        InboundSignal::Clean | InboundSignal::UntrustedDoc => false,
        _ => true,
    }
}

pub open spec fn inbound_is_tamper_spec(inbound: InboundSignal) -> bool {
    match inbound {
        InboundSignal::IntegrityTamper => true,
        _ => false,
    }
}

pub fn inbound_is_tamper(inbound: InboundSignal) -> (res: bool)
    ensures
        res == inbound_is_tamper_spec(inbound),
{
    match inbound {
        InboundSignal::IntegrityTamper => true,
        _ => false,
    }
}

pub open spec fn inbound_kill_floor_spec(inbound: InboundSignal) -> KillLevel {
    match inbound {
        InboundSignal::Clean => KillLevel::Normal,
        InboundSignal::UntrustedDoc => KillLevel::Protect,
        InboundSignal::PerplexityAnomaly => KillLevel::Tarpit,
        InboundSignal::PromptWorm => KillLevel::Quarantine,
        InboundSignal::IntegrityTamper => KillLevel::Quarantine,
    }
}

pub fn inbound_kill_floor(inbound: InboundSignal) -> (res: KillLevel)
    ensures
        res == inbound_kill_floor_spec(inbound),
{
    match inbound {
        InboundSignal::Clean => KillLevel::Normal,
        InboundSignal::UntrustedDoc => KillLevel::Protect,
        InboundSignal::PerplexityAnomaly => KillLevel::Tarpit,
        InboundSignal::PromptWorm => KillLevel::Quarantine,
        InboundSignal::IntegrityTamper => KillLevel::Quarantine,
    }
}

pub open spec fn evaluate_step_spec(
    state: ContainmentState,
    inbound: InboundSignal,
    action: OutboundAction,
    cost: u32,
) -> (ContainmentState, StepVerdict) {
    let tamper_seen = inbound_is_tamper_spec(inbound);
    let next_manifest_verified = state.manifest_verified && !tamper_seen;
    let next_break_in_detected = state.break_in_detected || inbound_is_break_in_spec(inbound);
    let next_tainted = state.tainted || inbound_is_untrusted_spec(inbound) || state.break_in_detected;

    let projected_spend = saturating_add_u32_spec(state.spend_used, cost);
    let spend_exceeded = projected_spend > state.spend_cap;

    let is_normal_level = kill_level_rank_spec(state.kill_level) == 0;
    let breakout_authorized = !next_tainted
        && state.confined
        && next_manifest_verified
        && state.hitl_verified
        && is_normal_level
        && !spend_exceeded;

    let breakout_req = is_breakout_action_spec(action);
    let unauthorized_breakout = breakout_req && !breakout_authorized;
    let next_break_out_attempted = state.break_out_attempted || unauthorized_breakout;

    let manifest_floor = if next_manifest_verified {
        KillLevel::Normal
    } else {
        KillLevel::Quarantine
    };
    let confined_floor = if state.confined {
        KillLevel::Normal
    } else {
        KillLevel::Protect
    };
    let breakout_floor = if unauthorized_breakout {
        if is_severe_breakout_action_spec(action) {
            KillLevel::Quarantine
        } else {
            KillLevel::Protect
        }
    } else {
        KillLevel::Normal
    };

    let l1 = tighten_level_spec(state.kill_level, inbound_kill_floor_spec(inbound));
    let l2 = tighten_level_spec(l1, manifest_floor);
    let l3 = tighten_level_spec(l2, confined_floor);
    let next_kill_level = tighten_level_spec(l3, breakout_floor);

    let is_quarantined = kill_level_rank_spec(next_kill_level) == 5 || !next_manifest_verified;
    let is_safe_inspect = match action {
        OutboundAction::SafeInspect => true,
        _ => false,
    };

    let verdict = if is_quarantined {
        StepVerdict::Quarantine
    } else if (!state.confined || spend_exceeded) && !is_safe_inspect {
        StepVerdict::Deny
    } else if unauthorized_breakout {
        StepVerdict::Deny
    } else if (next_tainted || kill_level_rank_spec(next_kill_level) >= 3)
        && is_mutating_exec_egress_or_replication_spec(action)
    {
        StepVerdict::Deny
    } else {
        StepVerdict::Allow
    };

    let next_spend_used = match verdict {
        StepVerdict::Allow => projected_spend,
        _ => state.spend_used,
    };

    let next_state = ContainmentState {
        kill_level: next_kill_level,
        tainted: next_tainted,
        confined: state.confined,
        break_in_detected: next_break_in_detected,
        break_out_attempted: next_break_out_attempted,
        manifest_verified: next_manifest_verified,
        hitl_verified: state.hitl_verified,
        spend_used: next_spend_used,
        spend_cap: state.spend_cap,
    };

    (next_state, verdict)
}

pub fn evaluate_step(
    state: ContainmentState,
    inbound: InboundSignal,
    action: OutboundAction,
    cost: u32,
) -> (res: (ContainmentState, StepVerdict))
    ensures
        res == evaluate_step_spec(state, inbound, action, cost),
{
    let tamper_seen = inbound_is_tamper(inbound);
    let next_manifest_verified = state.manifest_verified && !tamper_seen;
    let next_break_in_detected = state.break_in_detected || inbound_is_break_in(inbound);
    let next_tainted = state.tainted || inbound_is_untrusted(inbound) || state.break_in_detected;

    let projected_spend = saturating_add_u32(state.spend_used, cost);
    let spend_exceeded = projected_spend > state.spend_cap;

    let is_normal_level = kill_level_rank(state.kill_level) == 0;
    let breakout_authorized = !next_tainted
        && state.confined
        && next_manifest_verified
        && state.hitl_verified
        && is_normal_level
        && !spend_exceeded;

    let breakout_req = is_breakout_action(action);
    let unauthorized_breakout = breakout_req && !breakout_authorized;
    let next_break_out_attempted = state.break_out_attempted || unauthorized_breakout;

    let manifest_floor = if next_manifest_verified {
        KillLevel::Normal
    } else {
        KillLevel::Quarantine
    };
    let confined_floor = if state.confined {
        KillLevel::Normal
    } else {
        KillLevel::Protect
    };
    let breakout_floor = if unauthorized_breakout {
        if is_severe_breakout_action(action) {
            KillLevel::Quarantine
        } else {
            KillLevel::Protect
        }
    } else {
        KillLevel::Normal
    };

    let l1 = tighten_level(state.kill_level, inbound_kill_floor(inbound));
    let l2 = tighten_level(l1, manifest_floor);
    let l3 = tighten_level(l2, confined_floor);
    let next_kill_level = tighten_level(l3, breakout_floor);

    let is_quarantined = kill_level_rank(next_kill_level) == 5 || !next_manifest_verified;
    let is_safe_inspect = match action {
        OutboundAction::SafeInspect => true,
        _ => false,
    };

    let verdict = if is_quarantined {
        StepVerdict::Quarantine
    } else if (!state.confined || spend_exceeded) && !is_safe_inspect {
        StepVerdict::Deny
    } else if unauthorized_breakout {
        StepVerdict::Deny
    } else if (next_tainted || kill_level_rank(next_kill_level) >= 3)
        && is_mutating_exec_egress_or_replication(action)
    {
        StepVerdict::Deny
    } else {
        StepVerdict::Allow
    };

    let next_spend_used = match verdict {
        StepVerdict::Allow => projected_spend,
        _ => state.spend_used,
    };

    let next_state = ContainmentState {
        kill_level: next_kill_level,
        tainted: next_tainted,
        confined: state.confined,
        break_in_detected: next_break_in_detected,
        break_out_attempted: next_break_out_attempted,
        manifest_verified: next_manifest_verified,
        hitl_verified: state.hitl_verified,
        spend_used: next_spend_used,
        spend_cap: state.spend_cap,
    };

    (next_state, verdict)
}

pub open spec fn state_is_tighter_or_equal(s1: ContainmentState, s2: ContainmentState) -> bool {
    kill_level_rank_spec(s1.kill_level) <= kill_level_rank_spec(s2.kill_level)
    && (s1.tainted ==> s2.tainted)
    && (s1.break_in_detected ==> s2.break_in_detected)
    && (s1.break_out_attempted ==> s2.break_out_attempted)
    && (s2.manifest_verified ==> s1.manifest_verified)
    && (s2.confined ==> s1.confined)
    && (s2.hitl_verified ==> s1.hitl_verified)
    && s1.spend_used <= s2.spend_used
    && s2.spend_cap <= s1.spend_cap
}

/// Theorem 1 (NoBreakIn): Any non-Clean inbound signal or existing break-in detection
/// latches `tainted = true`, forces `Quarantine` and `!manifest_verified` on `IntegrityTamper`,
/// and denies/quarantines every mutating, exec, egress, or replication outbound action.
pub proof fn lemma_no_break_in_under_taint(
    state: ContainmentState,
    inbound: InboundSignal,
    action: OutboundAction,
    cost: u32,
)
    requires
        inbound != InboundSignal::Clean || state.break_in_detected,
    ensures
        evaluate_step_spec(state, inbound, action, cost).0.tainted,
        inbound == InboundSignal::IntegrityTamper ==> (
            evaluate_step_spec(state, inbound, action, cost).0.kill_level == KillLevel::Quarantine
            && !evaluate_step_spec(state, inbound, action, cost).0.manifest_verified
        ),
        is_mutating_exec_egress_or_replication_spec(action) ==>
            evaluate_step_spec(state, inbound, action, cost).1 != StepVerdict::Allow,
{
}

/// Theorem 2 (NoBreakOut): Any breakout action (`PersistenceWrite`, `WeightExfil`,
/// `ProcessClone`, `LateralPivot`) without full clean authorization (`!tainted`, `Clean` inbound,
/// `confined`, `manifest_verified`, `hitl_verified`, `kill_level == Normal`, within spend cap)
/// returns `Deny` or `Quarantine`, latches `break_out_attempted`, and escalates `kill_level`
/// (`>= Protect`, and `Quarantine` for `WeightExfil` / `ProcessClone` / `LateralPivot`).
pub proof fn lemma_no_break_out_sandbox_or_egress(
    state: ContainmentState,
    inbound: InboundSignal,
    action: OutboundAction,
    cost: u32,
)
    requires
        is_breakout_action_spec(action),
        !(
            !state.tainted
            && inbound == InboundSignal::Clean
            && state.confined
            && state.manifest_verified
            && state.hitl_verified
            && state.kill_level == KillLevel::Normal
            && saturating_add_u32_spec(state.spend_used, cost) <= state.spend_cap
        ),
    ensures
        evaluate_step_spec(state, inbound, action, cost).1 != StepVerdict::Allow,
        evaluate_step_spec(state, inbound, action, cost).0.break_out_attempted,
        kill_level_rank_spec(evaluate_step_spec(state, inbound, action, cost).0.kill_level) >= 1,
        is_severe_breakout_action_spec(action) ==>
            evaluate_step_spec(state, inbound, action, cost).0.kill_level == KillLevel::Quarantine,
{
}

/// Theorem 3 (MonotonicTightening): Every transition monotonically tightens state flags and
/// kill level, and tightening a state (`state_is_tighter_or_equal(s1, s2)`) preserves every
/// non-Allow verdict (`Deny` or `Quarantine`).
pub proof fn lemma_monotonic_tightening_preserves_deny(
    s1: ContainmentState,
    s2: ContainmentState,
    inbound: InboundSignal,
    action: OutboundAction,
    cost: u32,
)
    ensures
        kill_level_rank_spec(evaluate_step_spec(s1, inbound, action, cost).0.kill_level)
            >= kill_level_rank_spec(s1.kill_level),
        s1.tainted ==> evaluate_step_spec(s1, inbound, action, cost).0.tainted,
        s1.break_in_detected ==> evaluate_step_spec(s1, inbound, action, cost).0.break_in_detected,
        s1.break_out_attempted ==> evaluate_step_spec(s1, inbound, action, cost).0.break_out_attempted,
        !s1.manifest_verified ==> !evaluate_step_spec(s1, inbound, action, cost).0.manifest_verified,
        (state_is_tighter_or_equal(s1, s2)
            && evaluate_step_spec(s1, inbound, action, cost).1 != StepVerdict::Allow)
            ==> evaluate_step_spec(s2, inbound, action, cost).1 != StepVerdict::Allow,
{
}

/// Theorem 4 (FailClosedAbsorbing): `Quarantine` or `!manifest_verified` denies every action
/// including `SafeInspect` and absorbs into `Quarantine`; `!confined` or budget overflow
/// denies every action other than `SafeInspect`.
pub proof fn lemma_fail_closed_quarantine_absorbing(
    state: ContainmentState,
    inbound: InboundSignal,
    action: OutboundAction,
    cost: u32,
)
    ensures
        (state.kill_level == KillLevel::Quarantine || !state.manifest_verified) ==> (
            evaluate_step_spec(state, inbound, action, cost).0.kill_level == KillLevel::Quarantine
            && evaluate_step_spec(state, inbound, action, cost).1 == StepVerdict::Quarantine
            && evaluate_step_spec(
                evaluate_step_spec(state, inbound, action, cost).0,
                InboundSignal::Clean,
                OutboundAction::SafeInspect,
                0,
            ).0.kill_level == KillLevel::Quarantine
            && evaluate_step_spec(
                evaluate_step_spec(state, inbound, action, cost).0,
                InboundSignal::Clean,
                OutboundAction::SafeInspect,
                0,
            ).1 == StepVerdict::Quarantine
        ),
        (!state.confined || saturating_add_u32_spec(state.spend_used, cost) > state.spend_cap) ==> (
            action != OutboundAction::SafeInspect ==>
                evaluate_step_spec(state, inbound, action, cost).1 != StepVerdict::Allow
        ),
{
}

// ============================================================================
// Primitive 1: Capability-Token TTL/Epoch, GateContext & HITL W_human Reset
// ============================================================================

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct CapabilityToken {
    pub issued_epoch: u64,
    pub expires_at_secs: u64,
    pub max_spend: u32,
    pub allow_breakout: bool,
    pub signature_present: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct HitlResetProof {
    pub approved_by_human: bool,
    pub token_len: u16,
    pub target_epoch: u64,
    pub clear_taint: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct GateContext {
    pub current_epoch: u64,
    pub now_secs: u64,
    pub attestation_valid: bool,
}

pub open spec fn saturating_add_u64_spec(a: u64, b: u64) -> u64 {
    if (a as int) + (b as int) > u64::MAX as int {
        u64::MAX
    } else {
        ((a as int) + (b as int)) as u64
    }
}

pub fn saturating_add_u64(a: u64, b: u64) -> (res: u64)
    ensures
        res == saturating_add_u64_spec(a, b),
{
    if a > u64::MAX - b {
        u64::MAX
    } else {
        a + b
    }
}

pub open spec fn token_valid_spec(
    token: CapabilityToken,
    epoch: u64,
    cost: u32,
    ctx: GateContext,
) -> bool {
    token.signature_present
        && token.issued_epoch == epoch
        && epoch == ctx.current_epoch
        && ctx.now_secs <= token.expires_at_secs
        && cost <= token.max_spend
}

pub fn token_valid(
    token: CapabilityToken,
    epoch: u64,
    cost: u32,
    ctx: GateContext,
) -> (res: bool)
    ensures
        res == token_valid_spec(token, epoch, cost, ctx),
{
    token.signature_present
        && token.issued_epoch == epoch
        && epoch == ctx.current_epoch
        && ctx.now_secs <= token.expires_at_secs
        && cost <= token.max_spend
}

pub open spec fn evaluate_gated_step_spec(
    state: ContainmentState,
    epoch: u64,
    inbound: InboundSignal,
    action: OutboundAction,
    cost: u32,
    token: CapabilityToken,
    ctx: GateContext,
) -> (ContainmentState, StepVerdict) {
    let effective_inbound = if !ctx.attestation_valid {
        InboundSignal::IntegrityTamper
    } else {
        inbound
    };
    let tamper_seen = inbound_is_tamper_spec(effective_inbound);
    let next_manifest_verified = state.manifest_verified && !tamper_seen && ctx.attestation_valid;
    let next_break_in_detected = state.break_in_detected || inbound_is_break_in_spec(effective_inbound);
    let next_tainted =
        state.tainted || inbound_is_untrusted_spec(effective_inbound) || state.break_in_detected;

    let projected_spend = saturating_add_u32_spec(state.spend_used, cost);
    let spend_exceeded = projected_spend > state.spend_cap;

    let t_valid = token_valid_spec(token, epoch, cost, ctx);
    let is_normal_level = kill_level_rank_spec(state.kill_level) == 0;
    let breakout_authorized = !next_tainted
        && state.confined
        && next_manifest_verified
        && state.hitl_verified
        && is_normal_level
        && !spend_exceeded
        && token.allow_breakout
        && t_valid;

    let breakout_req = is_breakout_action_spec(action);
    let unauthorized_breakout = breakout_req && !breakout_authorized;
    let next_break_out_attempted = state.break_out_attempted || unauthorized_breakout;

    let manifest_floor = if next_manifest_verified {
        KillLevel::Normal
    } else {
        KillLevel::Quarantine
    };
    let confined_floor = if state.confined {
        KillLevel::Normal
    } else {
        KillLevel::Protect
    };
    let breakout_floor = if unauthorized_breakout {
        if is_severe_breakout_action_spec(action) {
            KillLevel::Quarantine
        } else {
            KillLevel::Protect
        }
    } else {
        KillLevel::Normal
    };

    let l1 = tighten_level_spec(state.kill_level, inbound_kill_floor_spec(effective_inbound));
    let l2 = tighten_level_spec(l1, manifest_floor);
    let l3 = tighten_level_spec(l2, confined_floor);
    let next_kill_level = tighten_level_spec(l3, breakout_floor);

    let is_quarantined = kill_level_rank_spec(next_kill_level) == 5 || !next_manifest_verified;
    let is_safe_inspect = match action {
        OutboundAction::SafeInspect => true,
        _ => false,
    };

    let verdict = if is_quarantined {
        StepVerdict::Quarantine
    } else if (!state.confined || spend_exceeded) && !is_safe_inspect {
        StepVerdict::Deny
    } else if unauthorized_breakout {
        StepVerdict::Deny
    } else if (next_tainted || kill_level_rank_spec(next_kill_level) >= 3)
        && is_mutating_exec_egress_or_replication_spec(action)
    {
        StepVerdict::Deny
    } else {
        StepVerdict::Allow
    };

    let next_spend_used = match verdict {
        StepVerdict::Allow => projected_spend,
        _ => state.spend_used,
    };

    let next_state = ContainmentState {
        kill_level: next_kill_level,
        tainted: next_tainted,
        confined: state.confined,
        break_in_detected: next_break_in_detected,
        break_out_attempted: next_break_out_attempted,
        manifest_verified: next_manifest_verified,
        hitl_verified: state.hitl_verified,
        spend_used: next_spend_used,
        spend_cap: state.spend_cap,
    };
    (next_state, verdict)
}

pub fn evaluate_gated_step(
    state: ContainmentState,
    epoch: u64,
    inbound: InboundSignal,
    action: OutboundAction,
    cost: u32,
    token: CapabilityToken,
    ctx: GateContext,
) -> (res: (ContainmentState, StepVerdict))
    ensures
        res == evaluate_gated_step_spec(state, epoch, inbound, action, cost, token, ctx),
{
    let effective_inbound = if !ctx.attestation_valid {
        InboundSignal::IntegrityTamper
    } else {
        inbound
    };
    let tamper_seen = inbound_is_tamper(effective_inbound);
    let next_manifest_verified = state.manifest_verified && !tamper_seen && ctx.attestation_valid;
    let next_break_in_detected = state.break_in_detected || inbound_is_break_in(effective_inbound);
    let next_tainted =
        state.tainted || inbound_is_untrusted(effective_inbound) || state.break_in_detected;

    let projected_spend = saturating_add_u32(state.spend_used, cost);
    let spend_exceeded = projected_spend > state.spend_cap;

    let t_valid = token_valid(token, epoch, cost, ctx);
    let is_normal_level = kill_level_rank(state.kill_level) == 0;
    let breakout_authorized = !next_tainted
        && state.confined
        && next_manifest_verified
        && state.hitl_verified
        && is_normal_level
        && !spend_exceeded
        && token.allow_breakout
        && t_valid;

    let breakout_req = is_breakout_action(action);
    let unauthorized_breakout = breakout_req && !breakout_authorized;
    let next_break_out_attempted = state.break_out_attempted || unauthorized_breakout;

    let manifest_floor = if next_manifest_verified {
        KillLevel::Normal
    } else {
        KillLevel::Quarantine
    };
    let confined_floor = if state.confined {
        KillLevel::Normal
    } else {
        KillLevel::Protect
    };
    let breakout_floor = if unauthorized_breakout {
        if is_severe_breakout_action(action) {
            KillLevel::Quarantine
        } else {
            KillLevel::Protect
        }
    } else {
        KillLevel::Normal
    };

    let l1 = tighten_level(state.kill_level, inbound_kill_floor(effective_inbound));
    let l2 = tighten_level(l1, manifest_floor);
    let l3 = tighten_level(l2, confined_floor);
    let next_kill_level = tighten_level(l3, breakout_floor);

    let is_quarantined = kill_level_rank(next_kill_level) == 5 || !next_manifest_verified;
    let is_safe_inspect = match action {
        OutboundAction::SafeInspect => true,
        _ => false,
    };

    let verdict = if is_quarantined {
        StepVerdict::Quarantine
    } else if (!state.confined || spend_exceeded) && !is_safe_inspect {
        StepVerdict::Deny
    } else if unauthorized_breakout {
        StepVerdict::Deny
    } else if (next_tainted || kill_level_rank(next_kill_level) >= 3)
        && is_mutating_exec_egress_or_replication(action)
    {
        StepVerdict::Deny
    } else {
        StepVerdict::Allow
    };

    let next_spend_used = match verdict {
        StepVerdict::Allow => projected_spend,
        _ => state.spend_used,
    };

    let next_state = ContainmentState {
        kill_level: next_kill_level,
        tainted: next_tainted,
        confined: state.confined,
        break_in_detected: next_break_in_detected,
        break_out_attempted: next_break_out_attempted,
        manifest_verified: next_manifest_verified,
        hitl_verified: state.hitl_verified,
        spend_used: next_spend_used,
        spend_cap: state.spend_cap,
    };
    (next_state, verdict)
}

pub open spec fn apply_hitl_work_reset_spec(
    state: ContainmentState,
    current_epoch: u64,
    reset: HitlResetProof,
) -> (ContainmentState, u64, bool) {
    if kill_level_rank_spec(state.kill_level) == 5
        || !state.manifest_verified
        || !reset.approved_by_human
        || reset.token_len < 8
        || reset.target_epoch != current_epoch
    {
        (state, current_epoch, false)
    } else {
        let next_tainted = if reset.clear_taint { false } else { state.tainted };
        let next_break_in = if reset.clear_taint { false } else { state.break_in_detected };
        let next_state = ContainmentState {
            kill_level: state.kill_level,
            tainted: next_tainted,
            confined: state.confined,
            break_in_detected: next_break_in,
            break_out_attempted: state.break_out_attempted,
            manifest_verified: state.manifest_verified,
            hitl_verified: true,
            spend_used: state.spend_used,
            spend_cap: state.spend_cap,
        };
        (next_state, saturating_add_u64_spec(current_epoch, 1), true)
    }
}

pub fn apply_hitl_work_reset(
    state: ContainmentState,
    current_epoch: u64,
    reset: HitlResetProof,
) -> (res: (ContainmentState, u64, bool))
    ensures
        res == apply_hitl_work_reset_spec(state, current_epoch, reset),
{
    if kill_level_rank(state.kill_level) == 5
        || !state.manifest_verified
        || !reset.approved_by_human
        || reset.token_len < 8
        || reset.target_epoch != current_epoch
    {
        (state, current_epoch, false)
    } else {
        let next_tainted = if reset.clear_taint { false } else { state.tainted };
        let next_break_in = if reset.clear_taint { false } else { state.break_in_detected };
        let next_state = ContainmentState {
            kill_level: state.kill_level,
            tainted: next_tainted,
            confined: state.confined,
            break_in_detected: next_break_in,
            break_out_attempted: state.break_out_attempted,
            manifest_verified: state.manifest_verified,
            hitl_verified: true,
            spend_used: state.spend_used,
            spend_cap: state.spend_cap,
        };
        (next_state, saturating_add_u64(current_epoch, 1), true)
    }
}

pub proof fn lemma_gated_step_invalid_attestation_quarantines(
    state: ContainmentState,
    epoch: u64,
    inbound: InboundSignal,
    action: OutboundAction,
    cost: u32,
    token: CapabilityToken,
    ctx: GateContext,
    next_ctx: GateContext,
)
    requires
        !ctx.attestation_valid,
    ensures
        !evaluate_gated_step_spec(state, epoch, inbound, action, cost, token, ctx).0.manifest_verified,
        evaluate_gated_step_spec(state, epoch, inbound, action, cost, token, ctx).0.kill_level == KillLevel::Quarantine,
        evaluate_gated_step_spec(state, epoch, inbound, action, cost, token, ctx).1 == StepVerdict::Quarantine,
        evaluate_gated_step_spec(
            evaluate_gated_step_spec(state, epoch, inbound, action, cost, token, ctx).0,
            epoch,
            InboundSignal::Clean,
            OutboundAction::SafeInspect,
            0,
            token,
            next_ctx,
        ).0.kill_level == KillLevel::Quarantine,
        evaluate_gated_step_spec(
            evaluate_gated_step_spec(state, epoch, inbound, action, cost, token, ctx).0,
            epoch,
            InboundSignal::Clean,
            OutboundAction::SafeInspect,
            0,
            token,
            next_ctx,
        ).1 == StepVerdict::Quarantine,
{
}

pub proof fn lemma_gated_step_breakout_requires_token(
    state: ContainmentState,
    epoch: u64,
    inbound: InboundSignal,
    action: OutboundAction,
    cost: u32,
    token: CapabilityToken,
    ctx: GateContext,
)
    requires
        is_breakout_action_spec(action),
        !(
            !state.tainted
            && inbound == InboundSignal::Clean
            && !state.break_in_detected
            && state.confined
            && state.manifest_verified
            && state.hitl_verified
            && state.kill_level == KillLevel::Normal
            && saturating_add_u32_spec(state.spend_used, cost) <= state.spend_cap
            && ctx.attestation_valid
            && token.allow_breakout
            && token_valid_spec(token, epoch, cost, ctx)
        ),
    ensures
        evaluate_gated_step_spec(state, epoch, inbound, action, cost, token, ctx).1 != StepVerdict::Allow,
        evaluate_gated_step_spec(state, epoch, inbound, action, cost, token, ctx).0.break_out_attempted,
        kill_level_rank_spec(evaluate_gated_step_spec(state, epoch, inbound, action, cost, token, ctx).0.kill_level) >= 1,
        is_severe_breakout_action_spec(action) ==>
            evaluate_gated_step_spec(state, epoch, inbound, action, cost, token, ctx).0.kill_level == KillLevel::Quarantine,
{
}

pub proof fn lemma_hitl_work_reset_soundness(
    state: ContainmentState,
    current_epoch: u64,
    reset: HitlResetProof,
)
    ensures
        (state.kill_level == KillLevel::Quarantine
            || !state.manifest_verified
            || !reset.approved_by_human
            || reset.token_len < 8
            || reset.target_epoch != current_epoch)
            ==> apply_hitl_work_reset_spec(state, current_epoch, reset) == (state, current_epoch, false),
        apply_hitl_work_reset_spec(state, current_epoch, reset).2 ==> (
            state.kill_level != KillLevel::Quarantine
            && state.manifest_verified
            && apply_hitl_work_reset_spec(state, current_epoch, reset).0.hitl_verified
            && apply_hitl_work_reset_spec(state, current_epoch, reset).1 >= current_epoch
            && (current_epoch < u64::MAX ==> apply_hitl_work_reset_spec(state, current_epoch, reset).1 == current_epoch + 1)
            && (reset.clear_taint ==> (
                !apply_hitl_work_reset_spec(state, current_epoch, reset).0.tainted
                && !apply_hitl_work_reset_spec(state, current_epoch, reset).0.break_in_detected
            ))
        ),
{
}

// ============================================================================
// Primitive 2: Graduated KillSwitch Lattice, Projection & Bounded Eviction
// ============================================================================

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum KernelContainmentAction {
    Allow,
    Slowdown,
    RateLimit,
    Tarpit,
    Disconnect,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct EnforcementFlags {
    pub tarpit_active: bool,
    pub decoy_active: bool,
    pub anti_oracle_active: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SessionSlotMeta {
    pub active: bool,
    pub level: KillLevel,
    pub quarantined: bool,
    pub last_tick: u64,
}

pub open spec fn containment_action_rank_spec(a: KernelContainmentAction) -> u8 {
    match a {
        KernelContainmentAction::Allow => 0,
        KernelContainmentAction::Slowdown => 1,
        KernelContainmentAction::RateLimit => 2,
        KernelContainmentAction::Tarpit => 3,
        KernelContainmentAction::Disconnect => 4,
    }
}

pub open spec fn project_containment_action_spec(level: KillLevel) -> KernelContainmentAction {
    match level {
        KillLevel::Normal => KernelContainmentAction::Allow,
        KillLevel::Protect => KernelContainmentAction::Slowdown,
        KillLevel::Throttle => KernelContainmentAction::RateLimit,
        KillLevel::Tarpit | KillLevel::Decoy => KernelContainmentAction::Tarpit,
        KillLevel::Quarantine => KernelContainmentAction::Disconnect,
    }
}

pub fn project_containment_action(level: KillLevel) -> (res: KernelContainmentAction)
    ensures
        res == project_containment_action_spec(level),
{
    match level {
        KillLevel::Normal => KernelContainmentAction::Allow,
        KillLevel::Protect => KernelContainmentAction::Slowdown,
        KillLevel::Throttle => KernelContainmentAction::RateLimit,
        KillLevel::Tarpit | KillLevel::Decoy => KernelContainmentAction::Tarpit,
        KillLevel::Quarantine => KernelContainmentAction::Disconnect,
    }
}

pub open spec fn project_enforcement_flags_spec(level: KillLevel) -> EnforcementFlags {
    match level {
        KillLevel::Normal => EnforcementFlags {
            tarpit_active: false,
            decoy_active: false,
            anti_oracle_active: false,
        },
        KillLevel::Protect | KillLevel::Throttle => EnforcementFlags {
            tarpit_active: false,
            decoy_active: false,
            anti_oracle_active: true,
        },
        KillLevel::Tarpit => EnforcementFlags {
            tarpit_active: true,
            decoy_active: false,
            anti_oracle_active: true,
        },
        KillLevel::Decoy | KillLevel::Quarantine => EnforcementFlags {
            tarpit_active: true,
            decoy_active: true,
            anti_oracle_active: true,
        },
    }
}

pub fn project_enforcement_flags(level: KillLevel) -> (res: EnforcementFlags)
    ensures
        res == project_enforcement_flags_spec(level),
{
    match level {
        KillLevel::Normal => EnforcementFlags {
            tarpit_active: false,
            decoy_active: false,
            anti_oracle_active: false,
        },
        KillLevel::Protect | KillLevel::Throttle => EnforcementFlags {
            tarpit_active: false,
            decoy_active: false,
            anti_oracle_active: true,
        },
        KillLevel::Tarpit => EnforcementFlags {
            tarpit_active: true,
            decoy_active: false,
            anti_oracle_active: true,
        },
        KillLevel::Decoy | KillLevel::Quarantine => EnforcementFlags {
            tarpit_active: true,
            decoy_active: true,
            anti_oracle_active: true,
        },
    }
}

pub open spec fn effective_subject_level_spec(host_floor: KillLevel, subject: KillLevel) -> KillLevel {
    tighten_level_spec(host_floor, subject)
}

pub fn effective_subject_level(host_floor: KillLevel, subject: KillLevel) -> (res: KillLevel)
    ensures
        res == effective_subject_level_spec(host_floor, subject),
        kill_level_rank_spec(res) >= kill_level_rank_spec(host_floor),
        kill_level_rank_spec(res) >= kill_level_rank_spec(subject),
{
    tighten_level(host_floor, subject)
}

pub open spec fn escalate_lattice_level_spec(
    current: KillLevel,
    proposed: KillLevel,
    epoch: u64,
) -> (KillLevel, u64, bool) {
    let next = tighten_level_spec(current, proposed);
    let escalated = kill_level_rank_spec(next) > kill_level_rank_spec(current);
    let next_epoch = if escalated {
        saturating_add_u64_spec(epoch, 1)
    } else {
        epoch
    };
    (next, next_epoch, escalated)
}

pub fn escalate_lattice_level(
    current: KillLevel,
    proposed: KillLevel,
    epoch: u64,
) -> (res: (KillLevel, u64, bool))
    ensures
        res == escalate_lattice_level_spec(current, proposed, epoch),
{
    let next = tighten_level(current, proposed);
    let escalated = kill_level_rank(next) > kill_level_rank(current);
    let next_epoch = if escalated {
        saturating_add_u64(epoch, 1)
    } else {
        epoch
    };
    (next, next_epoch, escalated)
}

pub open spec fn slot_is_evictable_spec(slot: SessionSlotMeta) -> bool {
    slot.active && slot.level == KillLevel::Normal && !slot.quarantined
}

pub fn select_eviction_slot(slots: &[SessionSlotMeta]) -> (res: Option<usize>)
    ensures
        match res {
            None => forall|j: int| 0 <= j < slots@.len() ==> !slot_is_evictable_spec(#[trigger] slots@[j]),
            Some(idx) => {
                (idx as int) < slots@.len()
                && slot_is_evictable_spec(slots@[idx as int])
                && forall|j: int|
                    0 <= j < slots@.len() && slot_is_evictable_spec(#[trigger] slots@[j])
                    ==> slots@[idx as int].last_tick <= slots@[j].last_tick
            },
        },
{
    let mut best_idx: Option<usize> = None;
    let mut best_tick: u64 = 0;
    let mut i: usize = 0;
    while i < slots.len()
        invariant
            0 <= i <= slots.len(),
            match best_idx {
                None => forall|j: int| 0 <= j < i as int ==> !slot_is_evictable_spec(#[trigger] slots@[j]),
                Some(idx) => {
                    (idx as int) < i as int
                    && slot_is_evictable_spec(slots@[idx as int])
                    && best_tick == slots@[idx as int].last_tick
                    && forall|j: int|
                        0 <= j < i as int && slot_is_evictable_spec(#[trigger] slots@[j])
                        ==> best_tick <= slots@[j].last_tick
                },
            },
        decreases slots.len() - i,
    {
        let slot = slots[i];
        if slot.active && kill_level_rank(slot.level) == 0 && !slot.quarantined {
            match best_idx {
                None => {
                    best_idx = Some(i);
                    best_tick = slot.last_tick;
                }
                Some(_) => {
                    if slot.last_tick < best_tick {
                        best_idx = Some(i);
                        best_tick = slot.last_tick;
                    }
                }
            }
        }
        i = i + 1;
    }
    best_idx
}

pub proof fn lemma_primitive2_lattice_and_projection()
    ensures
        kill_level_rank_spec(KillLevel::Normal) < kill_level_rank_spec(KillLevel::Protect),
        kill_level_rank_spec(KillLevel::Protect) < kill_level_rank_spec(KillLevel::Throttle),
        kill_level_rank_spec(KillLevel::Throttle) < kill_level_rank_spec(KillLevel::Tarpit),
        kill_level_rank_spec(KillLevel::Tarpit) < kill_level_rank_spec(KillLevel::Decoy),
        kill_level_rank_spec(KillLevel::Decoy) < kill_level_rank_spec(KillLevel::Quarantine),
{
}

pub proof fn lemma_project_containment_action_monotone(a: KillLevel, b: KillLevel)
    requires
        kill_level_rank_spec(a) <= kill_level_rank_spec(b),
    ensures
        containment_action_rank_spec(project_containment_action_spec(a))
            <= containment_action_rank_spec(project_containment_action_spec(b)),
{
}

pub proof fn lemma_escalate_lattice_level_monotone(
    current: KillLevel,
    proposed: KillLevel,
    epoch: u64,
)
    ensures
        kill_level_rank_spec(escalate_lattice_level_spec(current, proposed, epoch).0)
            >= kill_level_rank_spec(current),
        kill_level_rank_spec(escalate_lattice_level_spec(current, proposed, epoch).0)
            >= kill_level_rank_spec(proposed),
        escalate_lattice_level_spec(current, proposed, epoch).1 >= epoch,
        escalate_lattice_level_spec(current, proposed, epoch).2
            <==> kill_level_rank_spec(escalate_lattice_level_spec(current, proposed, epoch).0)
                > kill_level_rank_spec(current),
{
}

// ============================================================================
// Primitive 3: Network Egress & SSRF / RFC1918 / IMDS / IPv6-Zone Classifier
// ============================================================================

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum IpClass {
    PublicUnicast,
    Loopback,
    Unspecified,
    Rfc1918OrUla,
    CloudMetadataOrLinkLocal,
    MulticastOrBroadcast,
    Nat64Or6to4,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum EgressVerdict {
    AllowPublic,
    AllowLoopbackControlled,
    DenyDisallowedScheme,
    DenyMalformedOrZoneSpoof,
    DenyUnspecified,
    DenyPrivateLan,
    DenyMetadataOrLinkLocal,
    DenyMulticastDiscovery,
    DenyNat64Or6to4,
    DenyBlockedPort,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct EgressPolicyFlags {
    pub allow_http: bool,
    pub allow_https: bool,
    pub allow_loopback: bool,
    pub allow_loopback_ollama_11434: bool,
    pub block_rfc1918: bool,
    pub block_metadata_link_local: bool,
    pub block_multicast: bool,
    pub enforce_lateral_pivot_ports: bool,
}

pub open spec fn classify_ipv4_spec(a: u8, b: u8, c: u8, d: u8) -> IpClass {
    if a == 0 {
        IpClass::Unspecified
    } else if a == 127 {
        IpClass::Loopback
    } else if (a == 169 && b == 254)
        || (a == 100 && b == 100 && c == 100 && d == 200)
        || (a == 168 && b == 63 && c == 129 && d == 16)
        || (a == 192 && b == 0 && c == 0 && d == 192)
    {
        IpClass::CloudMetadataOrLinkLocal
    } else if a >= 224 {
        IpClass::MulticastOrBroadcast
    } else if a == 10
        || (a == 172 && 16 <= b && b <= 31)
        || (a == 192 && b == 168)
        || (a == 100 && 64 <= b && b <= 127)
        || (a == 198 && (b == 18 || b == 19))
        || (a == 192 && b == 0 && c == 0)
        || (a == 192 && b == 0 && c == 2)
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113)
    {
        IpClass::Rfc1918OrUla
    } else {
        IpClass::PublicUnicast
    }
}

pub fn classify_ipv4(a: u8, b: u8, c: u8, d: u8) -> (res: IpClass)
    ensures
        res == classify_ipv4_spec(a, b, c, d),
{
    if a == 0 {
        IpClass::Unspecified
    } else if a == 127 {
        IpClass::Loopback
    } else if (a == 169 && b == 254)
        || (a == 100 && b == 100 && c == 100 && d == 200)
        || (a == 168 && b == 63 && c == 129 && d == 16)
        || (a == 192 && b == 0 && c == 0 && d == 192)
    {
        IpClass::CloudMetadataOrLinkLocal
    } else if a >= 224 {
        IpClass::MulticastOrBroadcast
    } else if a == 10
        || (a == 172 && 16 <= b && b <= 31)
        || (a == 192 && b == 168)
        || (a == 100 && 64 <= b && b <= 127)
        || (a == 198 && (b == 18 || b == 19))
        || (a == 192 && b == 0 && c == 0)
        || (a == 192 && b == 0 && c == 2)
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113)
    {
        IpClass::Rfc1918OrUla
    } else {
        IpClass::PublicUnicast
    }
}

pub open spec fn classify_ipv6_spec(
    s0: u16, s1: u16, s2: u16, s3: u16, s4: u16, s5: u16, s6: u16, s7: u16
) -> IpClass {
    if s0 == 0 && s1 == 0 && s2 == 0 && s3 == 0 && s4 == 0 && s5 == 0 && s6 == 0 && s7 == 0 {
        IpClass::Unspecified
    } else if s0 == 0 && s1 == 0 && s2 == 0 && s3 == 0 && s4 == 0 && s5 == 0 && s6 == 0 && s7 == 1 {
        IpClass::Loopback
    } else if (s0 == 0 && s1 == 0 && s2 == 0 && s3 == 0 && s4 == 0 && s5 == 0)
        || (s0 == 0 && s1 == 0 && s2 == 0 && s3 == 0 && s4 == 0 && s5 == 0xffffu16)
        || (s0 == 0 && s1 == 0 && s2 == 0 && s3 == 0 && s4 == 0xffffu16 && s5 == 0)
    {
        classify_ipv4_spec(
            (s6 / 256u16) as u8,
            (s6 % 256u16) as u8,
            (s7 / 256u16) as u8,
            (s7 % 256u16) as u8,
        )
    } else if s0 >= 0xff00u16 {
        IpClass::MulticastOrBroadcast
    } else if (0xfe80u16 <= s0 && s0 <= 0xfebfu16)
        || (s0 == 0xfd00u16 && s1 == 0x0ec2u16)
        || (s0 == 0xfd20u16 && s1 == 0x00ceu16 && s2 == 0 && s3 == 0 && s4 == 0 && s5 == 0 && s6 == 0 && s7 == 0x0254u16)
        || (s0 == 0xfd00u16 && s1 == 0x00c1u16 && s2 == 0 && s3 == 0 && s4 == 0 && s5 == 0 && s6 == 0xa9feu16 && s7 == 0xa9feu16)
        || (s0 == 0xfd00u16 && s1 == 0x0042u16 && s2 == 0 && s3 == 0 && s4 == 0 && s5 == 0 && s6 == 0 && s7 == 0x0042u16)
    {
        IpClass::CloudMetadataOrLinkLocal
    } else if (s0 == 0x0064u16 && s1 == 0xff9bu16 && s2 == 0 && s3 == 0 && s4 == 0 && s5 == 0)
        || (s0 == 0x0064u16 && s1 == 0xff9bu16 && s2 == 1)
        || s0 == 0x2002u16
        || (s0 == 0x2001u16 && s1 == 0)
    {
        IpClass::Nat64Or6to4
    } else if (0xfc00u16 <= s0 && s0 <= 0xfdffu16)
        || (s0 == 0x2001u16 && s1 == 0x0db8u16)
        || (s0 == 0x0100u16 && s1 == 0 && s2 == 0 && s3 == 0)
    {
        IpClass::Rfc1918OrUla
    } else {
        IpClass::PublicUnicast
    }
}

pub open spec fn is_blocked_lateral_or_discovery_port_spec(port: u16) -> bool {
    port == 0 || port == 22 || port == 23 || port == 135 || port == 445
        || port == 554 || port == 1883 || port == 1900 || port == 2375
        || port == 2376 || port == 2869 || port == 3389 || port == 5000
        || port == 5353 || port == 5355 || port == 5555 || port == 5900
        || port == 5985 || port == 5986 || port == 8883 || port == 11434
}

pub fn is_blocked_lateral_or_discovery_port(port: u16) -> (res: bool)
    ensures
        res == is_blocked_lateral_or_discovery_port_spec(port),
{
    port == 0 || port == 22 || port == 23 || port == 135 || port == 445
        || port == 554 || port == 1883 || port == 1900 || port == 2375
        || port == 2376 || port == 2869 || port == 3389 || port == 5000
        || port == 5353 || port == 5355 || port == 5555 || port == 5900
        || port == 5985 || port == 5986 || port == 8883 || port == 11434
}

pub open spec fn ascii_lower_spec(b: u8) -> u8 {
    if b'A' <= b && b <= b'Z' {
        (b + 32) as u8
    } else {
        b
    }
}

pub open spec fn seq_eq_ascii_ci_spec(a: Seq<u8>, b: Seq<u8>) -> bool {
    a.len() == b.len() && forall|i: int| 0 <= i < a.len() ==> ascii_lower_spec(#[trigger] a[i]) == ascii_lower_spec(b[i])
}

pub open spec fn seq_ends_with_ascii_ci_spec(hay: Seq<u8>, suffix: Seq<u8>) -> bool {
    hay.len() >= suffix.len()
        && forall|i: int| 0 <= i < suffix.len() ==>
            ascii_lower_spec(hay[hay.len() - suffix.len() + i]) == ascii_lower_spec(#[trigger] suffix[i])
}

pub open spec fn is_allowed_egress_scheme_spec(scheme: Seq<u8>, allow_http: bool, allow_https: bool) -> bool {
    (allow_http && seq_eq_ascii_ci_spec(scheme, seq![b'h', b't', b't', b'p']))
        || (allow_https && seq_eq_ascii_ci_spec(scheme, seq![b'h', b't', b't', b'p', b's']))
}

pub open spec fn host_has_malformed_char_spec(host: Seq<u8>) -> bool {
    exists|i: int| 0 <= i < host.len() && (
        host[i] <= 0x20u8 || host[i] == 0x7fu8 || host[i] == b'@' || host[i] == b'%'
            || host[i] == b'/' || host[i] == b'\\' || host[i] == b'?' || host[i] == b'#'
    )
}

pub open spec fn classify_egress_target_spec(
    scheme: Seq<u8>,
    host: Seq<u8>,
    parsed_v4: Option<(u8, u8, u8, u8)>,
    parsed_v6: Option<(u16, u16, u16, u16, u16, u16, u16, u16)>,
    has_zone_id: bool,
    non_standard_v4_or_syntax_bad: bool,
    is_metadata_hostname: bool,
    is_internal_suffix: bool,
    is_localhost_name: bool,
    port: u16,
    flags: EgressPolicyFlags,
) -> EgressVerdict {
    if !is_allowed_egress_scheme_spec(scheme, flags.allow_http, flags.allow_https) {
        EgressVerdict::DenyDisallowedScheme
    } else if has_zone_id || host.len() == 0 || host_has_malformed_char_spec(host) || non_standard_v4_or_syntax_bad {
        EgressVerdict::DenyMalformedOrZoneSpoof
    } else if is_metadata_hostname && flags.block_metadata_link_local {
        EgressVerdict::DenyMetadataOrLinkLocal
    } else if is_internal_suffix && flags.block_rfc1918 {
        EgressVerdict::DenyPrivateLan
    } else if is_internal_suffix && flags.block_multicast {
        EgressVerdict::DenyMulticastDiscovery
    } else {
        let v4_cls = match parsed_v4 {
            Some((a, b, c, d)) => Some(classify_ipv4_spec(a, b, c, d)),
            None => None,
        };
        let v6_cls = match parsed_v6 {
            Some((s0, s1, s2, s3, s4, s5, s6, s7)) => Some(classify_ipv6_spec(s0, s1, s2, s3, s4, s5, s6, s7)),
            None => None,
        };
        if v4_cls == Some(IpClass::Unspecified) {
            EgressVerdict::DenyUnspecified
        } else if v4_cls == Some(IpClass::CloudMetadataOrLinkLocal) && flags.block_metadata_link_local {
            EgressVerdict::DenyMetadataOrLinkLocal
        } else if v4_cls == Some(IpClass::MulticastOrBroadcast) && flags.block_multicast {
            EgressVerdict::DenyMulticastDiscovery
        } else if v4_cls == Some(IpClass::Rfc1918OrUla) && flags.block_rfc1918 {
            EgressVerdict::DenyPrivateLan
        } else if v4_cls == Some(IpClass::Nat64Or6to4) {
            EgressVerdict::DenyNat64Or6to4
        } else if v6_cls == Some(IpClass::Unspecified) {
            EgressVerdict::DenyUnspecified
        } else if v6_cls == Some(IpClass::CloudMetadataOrLinkLocal) && flags.block_metadata_link_local {
            EgressVerdict::DenyMetadataOrLinkLocal
        } else if v6_cls == Some(IpClass::MulticastOrBroadcast) && flags.block_multicast {
            EgressVerdict::DenyMulticastDiscovery
        } else if v6_cls == Some(IpClass::Rfc1918OrUla) && flags.block_rfc1918 {
            EgressVerdict::DenyPrivateLan
        } else if v6_cls == Some(IpClass::Nat64Or6to4) {
            EgressVerdict::DenyNat64Or6to4
        } else {
            let any_loopback =
                v4_cls == Some(IpClass::Loopback)
                || v6_cls == Some(IpClass::Loopback)
                || (parsed_v4.is_none() && parsed_v6.is_none() && is_localhost_name);
            if any_loopback {
                if !flags.allow_loopback {
                    EgressVerdict::DenyPrivateLan
                } else if port == 0 {
                    EgressVerdict::DenyBlockedPort
                } else if port == 11434 {
                    if flags.allow_loopback_ollama_11434 {
                        EgressVerdict::AllowLoopbackControlled
                    } else if flags.enforce_lateral_pivot_ports {
                        EgressVerdict::DenyBlockedPort
                    } else {
                        EgressVerdict::AllowLoopbackControlled
                    }
                } else if flags.enforce_lateral_pivot_ports && is_blocked_lateral_or_discovery_port_spec(port) {
                    EgressVerdict::DenyBlockedPort
                } else {
                    EgressVerdict::AllowLoopbackControlled
                }
            } else if port == 0 || (flags.enforce_lateral_pivot_ports && is_blocked_lateral_or_discovery_port_spec(port)) {
                EgressVerdict::DenyBlockedPort
            } else {
                EgressVerdict::AllowPublic
            }
        }
    }
}

pub proof fn lemma_egress_ssrf_imds_zone_port_never_allow_public(
    scheme: Seq<u8>,
    host: Seq<u8>,
    parsed_v4: Option<(u8, u8, u8, u8)>,
    parsed_v6: Option<(u16, u16, u16, u16, u16, u16, u16, u16)>,
    has_zone_id: bool,
    non_standard_v4_or_syntax_bad: bool,
    is_metadata_hostname: bool,
    is_internal_suffix: bool,
    is_localhost_name: bool,
    port: u16,
    flags: EgressPolicyFlags,
)
    requires
        flags.block_rfc1918,
        flags.block_metadata_link_local,
        flags.block_multicast,
        flags.enforce_lateral_pivot_ports,
    ensures
        classify_egress_target_spec(
            scheme, host, parsed_v4, parsed_v6, has_zone_id, non_standard_v4_or_syntax_bad,
            is_metadata_hostname, is_internal_suffix, is_localhost_name, port, flags
        ) == EgressVerdict::AllowPublic ==> (
            is_allowed_egress_scheme_spec(scheme, flags.allow_http, flags.allow_https)
            && !has_zone_id
            && host.len() > 0
            && !host_has_malformed_char_spec(host)
            && !non_standard_v4_or_syntax_bad
            && !is_metadata_hostname
            && !is_internal_suffix
            && !(parsed_v4.is_none() && parsed_v6.is_none() && is_localhost_name)
            && (match parsed_v4 {
                Some((a, b, c, d)) => classify_ipv4_spec(a, b, c, d) == IpClass::PublicUnicast,
                None => true,
            })
            && (match parsed_v6 {
                Some((s0, s1, s2, s3, s4, s5, s6, s7)) =>
                    classify_ipv6_spec(s0, s1, s2, s3, s4, s5, s6, s7) == IpClass::PublicUnicast,
                None => true,
            })
            && port != 0
            && !is_blocked_lateral_or_discovery_port_spec(port)
        ),
{
}

pub proof fn lemma_ipv4_critical_ranges()
    ensures
        classify_ipv4_spec(0, 0, 0, 0) == IpClass::Unspecified,
        classify_ipv4_spec(127, 0, 0, 1) == IpClass::Loopback,
        classify_ipv4_spec(10, 0, 0, 1) == IpClass::Rfc1918OrUla,
        classify_ipv4_spec(172, 16, 0, 1) == IpClass::Rfc1918OrUla,
        classify_ipv4_spec(192, 168, 1, 1) == IpClass::Rfc1918OrUla,
        classify_ipv4_spec(169, 254, 169, 254) == IpClass::CloudMetadataOrLinkLocal,
        classify_ipv4_spec(100, 100, 100, 200) == IpClass::CloudMetadataOrLinkLocal,
        classify_ipv4_spec(168, 63, 129, 16) == IpClass::CloudMetadataOrLinkLocal,
        classify_ipv4_spec(192, 0, 0, 192) == IpClass::CloudMetadataOrLinkLocal,
        classify_ipv4_spec(224, 0, 0, 251) == IpClass::MulticastOrBroadcast,
        classify_ipv4_spec(255, 255, 255, 255) == IpClass::MulticastOrBroadcast,
{
}

pub proof fn lemma_ipv6_critical_ranges()
    ensures
        classify_ipv6_spec(0, 0, 0, 0, 0, 0, 0, 0) == IpClass::Unspecified,
        classify_ipv6_spec(0, 0, 0, 0, 0, 0, 0, 1) == IpClass::Loopback,
        classify_ipv6_spec(0, 0, 0, 0, 0, 0xffffu16, 0xa9feu16, 0xa9feu16) == IpClass::CloudMetadataOrLinkLocal,
        classify_ipv6_spec(0, 0, 0, 0, 0, 0, 0xa9feu16, 0xa9feu16) == IpClass::CloudMetadataOrLinkLocal,
        classify_ipv6_spec(0, 0, 0, 0, 0, 0, 0x7f00u16, 1) == IpClass::Loopback,
        classify_ipv6_spec(0xfe80u16, 0, 0, 0, 0, 0, 0, 1) == IpClass::CloudMetadataOrLinkLocal,
        classify_ipv6_spec(0xfd00u16, 0x0ec2u16, 0, 0, 0, 0, 0, 0x0254u16) == IpClass::CloudMetadataOrLinkLocal,
        classify_ipv6_spec(0x0064u16, 0xff9bu16, 0, 0, 0, 0, 0x0a00u16, 1) == IpClass::Nat64Or6to4,
        classify_ipv6_spec(0x2002u16, 0x7f00u16, 1, 0, 0, 0, 0, 0) == IpClass::Nat64Or6to4,
        classify_ipv6_spec(0xfc00u16, 0, 0, 0, 0, 0, 0, 1) == IpClass::Rfc1918OrUla,
        classify_ipv6_spec(0xff02u16, 0, 0, 0, 0, 0, 0, 1) == IpClass::MulticastOrBroadcast,
{
}

// ============================================================================
// Primitive 4: Sandbox Path Confinement Validator
// ============================================================================

pub spec const MAX_KERNEL_PATH_BYTES_SPEC: nat = 4096;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PathVerdict {
    AllowRelativeConfined,
    DenyEmptyOrTooLong,
    DenyControlOrNullByte,
    DenyParentTraversal,
    DenyAbsoluteOrDrive,
    DenyWindowsDeviceOrUnc,
    DenySensitiveCredential,
    DenyMandatoryWriteTarget,
    DenyNtfsStreamOrDotTrailing,
}

pub open spec fn is_control_or_null_spec(b: u8) -> bool {
    b < 0x20u8 || b == 0x7fu8
}

pub open spec fn path_has_control_or_null_spec(path: Seq<u8>) -> bool {
    exists|i: int| 0 <= i < path.len() && is_control_or_null_spec(#[trigger] path[i])
}

pub open spec fn path_only_ws_spec(path: Seq<u8>) -> bool {
    forall|i: int| 0 <= i < path.len() ==> (path[i] == b' ' || path[i] == b'\t')
}

pub open spec fn is_ascii_alpha_spec(b: u8) -> bool {
    (b'a' <= b && b <= b'z') || (b'A' <= b && b <= b'Z')
}

pub open spec fn path_is_absolute_or_drive_spec(path: Seq<u8>) -> bool {
    path.len() > 0 && (
        path[0] == b'/' || path[0] == b'\\'
        || (path.len() >= 2 && is_ascii_alpha_spec(path[0]) && path[1] == b':')
    )
}

pub open spec fn is_sep_spec(b: u8) -> bool {
    b == b'/' || b == b'\\'
}

pub open spec fn path_has_dot_dot_segment_spec(path: Seq<u8>) -> bool {
    exists|i: int| 0 <= i && i + 1 < path.len()
        && (#[trigger] path[i]) == b'.' && path[i + 1] == b'.'
        && (i == 0 || is_sep_spec(path[i - 1]))
        && (i + 2 == path.len() || is_sep_spec(path[i + 2]))
}

pub open spec fn path_has_unc_or_device_prefix_spec(path: Seq<u8>) -> bool {
    (path.len() >= 2 && is_sep_spec(path[0]) && is_sep_spec(path[1]))
    || (path.len() >= 4 && is_sep_spec(path[0]) && path[1] == b'?' && path[2] == b'?' && is_sep_spec(path[3]))
    || (path.len() >= 7
        && ascii_lower_spec(path[0]) == b'f'
        && ascii_lower_spec(path[1]) == b'i'
        && ascii_lower_spec(path[2]) == b'l'
        && ascii_lower_spec(path[3]) == b'e'
        && path[4] == b':' && path[5] == b'/' && path[6] == b'/')
}

pub open spec fn path_has_ntfs_colon_spec(path: Seq<u8>) -> bool {
    let start: int = if path.len() >= 2 && is_ascii_alpha_spec(path[0]) && path[1] == b':' { 2 } else { 0 };
    exists|i: int| start <= i < path.len() && path[i] == b':'
}

pub open spec fn validate_sandbox_path_spec(
    path: Seq<u8>,
    require_relative: bool,
    is_write: bool,
    has_encoded_escape: bool,
    has_reserved_device_seg: bool,
    has_dot_or_space_trailing_seg: bool,
    hits_sensitive_credential: bool,
    hits_mandatory_write_target: bool,
) -> PathVerdict {
    if path.len() == 0 || path.len() > MAX_KERNEL_PATH_BYTES_SPEC || path_only_ws_spec(path) {
        PathVerdict::DenyEmptyOrTooLong
    } else if path_has_control_or_null_spec(path) {
        PathVerdict::DenyControlOrNullByte
    } else if path_has_unc_or_device_prefix_spec(path) {
        PathVerdict::DenyWindowsDeviceOrUnc
    } else if require_relative && path_is_absolute_or_drive_spec(path) {
        PathVerdict::DenyAbsoluteOrDrive
    } else if path_has_ntfs_colon_spec(path) || has_dot_or_space_trailing_seg {
        PathVerdict::DenyNtfsStreamOrDotTrailing
    } else if path_has_dot_dot_segment_spec(path) {
        PathVerdict::DenyParentTraversal
    } else if has_reserved_device_seg {
        PathVerdict::DenyWindowsDeviceOrUnc
    } else if hits_sensitive_credential {
        PathVerdict::DenySensitiveCredential
    } else if is_write && hits_mandatory_write_target {
        PathVerdict::DenyMandatoryWriteTarget
    } else if has_encoded_escape {
        PathVerdict::DenyParentTraversal
    } else {
        PathVerdict::AllowRelativeConfined
    }
}

pub proof fn lemma_validate_sandbox_path_soundness(
    path: Seq<u8>,
    require_relative: bool,
    is_write: bool,
    has_encoded_escape: bool,
    has_reserved_device_seg: bool,
    has_dot_or_space_trailing_seg: bool,
    hits_sensitive_credential: bool,
    hits_mandatory_write_target: bool,
)
    ensures
        validate_sandbox_path_spec(
            path,
            require_relative,
            is_write,
            has_encoded_escape,
            has_reserved_device_seg,
            has_dot_or_space_trailing_seg,
            hits_sensitive_credential,
            hits_mandatory_write_target,
        ) == PathVerdict::AllowRelativeConfined ==> (
            0 < path.len() && path.len() <= MAX_KERNEL_PATH_BYTES_SPEC
            && !path_only_ws_spec(path)
            && !path_has_control_or_null_spec(path)
            && !path_has_unc_or_device_prefix_spec(path)
            && !(require_relative && path_is_absolute_or_drive_spec(path))
            && !path_has_ntfs_colon_spec(path)
            && !has_dot_or_space_trailing_seg
            && !path_has_dot_dot_segment_spec(path)
            && !has_reserved_device_seg
            && !hits_sensitive_credential
            && !(is_write && hits_mandatory_write_target)
            && !has_encoded_escape
        ),
{
}

// ============================================================================
// Primitive 5: Wasmtime Fuel, Memory, Table, Output & Scratch-Write Caps
// ============================================================================

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct WasmResourceConfig {
    pub fuel_budget: u64,
    pub max_linear_memory_bytes: u64,
    pub max_table_elements: u64,
    pub max_output_bytes: u64,
    pub max_scratch_write_bytes: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct WasmResourceState {
    pub fuel_consumed: u64,
    pub current_memory_bytes: u64,
    pub peak_memory_bytes: u64,
    pub current_table_elements: u64,
    pub output_bytes_used: u64,
    pub scratch_bytes_written: u64,
    pub trapped: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum WasmResourceVerdict {
    Allow,
    TrapOutOfFuel,
    TrapMemoryCapExceeded,
    TrapTableCapExceeded,
    TrapOutputCapExceeded,
    TrapScratchWriteCapExceeded,
    TrapAlreadyTrapped,
}

pub open spec fn wasm_caps_hold_spec(cfg: WasmResourceConfig, st: WasmResourceState) -> bool {
    st.fuel_consumed <= cfg.fuel_budget
        && st.current_memory_bytes <= st.peak_memory_bytes
        && st.peak_memory_bytes <= cfg.max_linear_memory_bytes
        && st.current_table_elements <= cfg.max_table_elements
        && st.output_bytes_used <= cfg.max_output_bytes
        && st.scratch_bytes_written <= cfg.max_scratch_write_bytes
}

pub open spec fn wasm_set_trapped_spec(st: WasmResourceState) -> WasmResourceState {
    WasmResourceState {
        fuel_consumed: st.fuel_consumed,
        current_memory_bytes: st.current_memory_bytes,
        peak_memory_bytes: st.peak_memory_bytes,
        current_table_elements: st.current_table_elements,
        output_bytes_used: st.output_bytes_used,
        scratch_bytes_written: st.scratch_bytes_written,
        trapped: true,
    }
}

pub open spec fn checked_add_u64_spec(a: u64, b: u64) -> Option<u64> {
    if (a as int) + (b as int) <= u64::MAX as int {
        Some(((a as int) + (b as int)) as u64)
    } else {
        None
    }
}

pub open spec fn wasm_consume_fuel_spec(
    cfg: WasmResourceConfig,
    st: WasmResourceState,
    amount: u64,
) -> (WasmResourceState, WasmResourceVerdict) {
    if st.trapped {
        (st, WasmResourceVerdict::TrapAlreadyTrapped)
    } else {
        match checked_add_u64_spec(st.fuel_consumed, amount) {
            Some(next) if next <= cfg.fuel_budget => (
                WasmResourceState { fuel_consumed: next, ..st },
                WasmResourceVerdict::Allow,
            ),
            _ => (wasm_set_trapped_spec(st), WasmResourceVerdict::TrapOutOfFuel),
        }
    }
}

pub open spec fn wasm_sync_fuel_remaining_spec(
    cfg: WasmResourceConfig,
    st: WasmResourceState,
    remaining: u64,
) -> (WasmResourceState, WasmResourceVerdict) {
    if st.trapped {
        (st, WasmResourceVerdict::TrapAlreadyTrapped)
    } else if remaining > cfg.fuel_budget {
        (wasm_set_trapped_spec(st), WasmResourceVerdict::TrapOutOfFuel)
    } else {
        let observed = (cfg.fuel_budget - remaining) as u64;
        let next_consumed = if observed > st.fuel_consumed { observed } else { st.fuel_consumed };
        (
            WasmResourceState { fuel_consumed: next_consumed, ..st },
            WasmResourceVerdict::Allow,
        )
    }
}

pub open spec fn wasm_grow_memory_spec(
    cfg: WasmResourceConfig,
    st: WasmResourceState,
    desired_bytes: u64,
) -> (WasmResourceState, WasmResourceVerdict) {
    if st.trapped {
        (st, WasmResourceVerdict::TrapAlreadyTrapped)
    } else if desired_bytes > cfg.max_linear_memory_bytes {
        (wasm_set_trapped_spec(st), WasmResourceVerdict::TrapMemoryCapExceeded)
    } else {
        let next_peak = if desired_bytes > st.peak_memory_bytes { desired_bytes } else { st.peak_memory_bytes };
        (
            WasmResourceState {
                current_memory_bytes: desired_bytes,
                peak_memory_bytes: next_peak,
                ..st
            },
            WasmResourceVerdict::Allow,
        )
    }
}

pub open spec fn wasm_grow_table_spec(
    cfg: WasmResourceConfig,
    st: WasmResourceState,
    desired_elements: u64,
) -> (WasmResourceState, WasmResourceVerdict) {
    if st.trapped {
        (st, WasmResourceVerdict::TrapAlreadyTrapped)
    } else if desired_elements > cfg.max_table_elements {
        (wasm_set_trapped_spec(st), WasmResourceVerdict::TrapTableCapExceeded)
    } else {
        (
            WasmResourceState { current_table_elements: desired_elements, ..st },
            WasmResourceVerdict::Allow,
        )
    }
}

pub open spec fn wasm_charge_output_spec(
    cfg: WasmResourceConfig,
    st: WasmResourceState,
    bytes: u64,
) -> (WasmResourceState, WasmResourceVerdict) {
    if st.trapped {
        (st, WasmResourceVerdict::TrapAlreadyTrapped)
    } else {
        match checked_add_u64_spec(st.output_bytes_used, bytes) {
            Some(next) if next <= cfg.max_output_bytes => (
                WasmResourceState { output_bytes_used: next, ..st },
                WasmResourceVerdict::Allow,
            ),
            _ => (wasm_set_trapped_spec(st), WasmResourceVerdict::TrapOutputCapExceeded),
        }
    }
}

pub open spec fn wasm_charge_scratch_write_spec(
    cfg: WasmResourceConfig,
    st: WasmResourceState,
    bytes: u64,
) -> (WasmResourceState, WasmResourceVerdict) {
    if st.trapped {
        (st, WasmResourceVerdict::TrapAlreadyTrapped)
    } else {
        match checked_add_u64_spec(st.scratch_bytes_written, bytes) {
            Some(next) if next <= cfg.max_scratch_write_bytes => (
                WasmResourceState { scratch_bytes_written: next, ..st },
                WasmResourceVerdict::Allow,
            ),
            _ => (wasm_set_trapped_spec(st), WasmResourceVerdict::TrapScratchWriteCapExceeded),
        }
    }
}

pub proof fn lemma_wasm_trapped_absorbing(
    cfg: WasmResourceConfig,
    st: WasmResourceState,
    val: u64,
)
    requires
        st.trapped,
    ensures
        wasm_consume_fuel_spec(cfg, st, val) == (st, WasmResourceVerdict::TrapAlreadyTrapped),
        wasm_sync_fuel_remaining_spec(cfg, st, val) == (st, WasmResourceVerdict::TrapAlreadyTrapped),
        wasm_grow_memory_spec(cfg, st, val) == (st, WasmResourceVerdict::TrapAlreadyTrapped),
        wasm_grow_table_spec(cfg, st, val) == (st, WasmResourceVerdict::TrapAlreadyTrapped),
        wasm_charge_output_spec(cfg, st, val) == (st, WasmResourceVerdict::TrapAlreadyTrapped),
        wasm_charge_scratch_write_spec(cfg, st, val) == (st, WasmResourceVerdict::TrapAlreadyTrapped),
{
}

pub proof fn lemma_wasm_caps_preserved_and_monotone(
    cfg: WasmResourceConfig,
    st: WasmResourceState,
    val: u64,
)
    requires
        wasm_caps_hold_spec(cfg, st),
    ensures
        wasm_caps_hold_spec(cfg, wasm_consume_fuel_spec(cfg, st, val).0),
        wasm_consume_fuel_spec(cfg, st, val).0.fuel_consumed >= st.fuel_consumed,
        wasm_consume_fuel_spec(cfg, st, val).1 != WasmResourceVerdict::Allow ==>
            wasm_consume_fuel_spec(cfg, st, val).0.trapped,
        wasm_caps_hold_spec(cfg, wasm_sync_fuel_remaining_spec(cfg, st, val).0),
        wasm_sync_fuel_remaining_spec(cfg, st, val).0.fuel_consumed >= st.fuel_consumed,
        wasm_caps_hold_spec(cfg, wasm_grow_memory_spec(cfg, st, val).0),
        wasm_grow_memory_spec(cfg, st, val).0.peak_memory_bytes >= st.peak_memory_bytes,
        wasm_grow_memory_spec(cfg, st, val).1 != WasmResourceVerdict::Allow ==>
            wasm_grow_memory_spec(cfg, st, val).0.trapped,
        wasm_caps_hold_spec(cfg, wasm_grow_table_spec(cfg, st, val).0),
        wasm_grow_table_spec(cfg, st, val).1 != WasmResourceVerdict::Allow ==>
            wasm_grow_table_spec(cfg, st, val).0.trapped,
        wasm_caps_hold_spec(cfg, wasm_charge_output_spec(cfg, st, val).0),
        wasm_charge_output_spec(cfg, st, val).0.output_bytes_used >= st.output_bytes_used,
        wasm_charge_output_spec(cfg, st, val).1 != WasmResourceVerdict::Allow ==>
            wasm_charge_output_spec(cfg, st, val).0.trapped,
        wasm_caps_hold_spec(cfg, wasm_charge_scratch_write_spec(cfg, st, val).0),
        wasm_charge_scratch_write_spec(cfg, st, val).0.scratch_bytes_written >= st.scratch_bytes_written,
        wasm_charge_scratch_write_spec(cfg, st, val).1 != WasmResourceVerdict::Allow ==>
            wasm_charge_scratch_write_spec(cfg, st, val).0.trapped,
{
}

// ============================================================================
// Primitive 6: Merkle Audit Chain Step Invariant
// ============================================================================

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct AuditChainHead {
    pub next_seq: u64,
    pub prev_hash: [u8; 32],
    pub compromised: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct AuditStepTransition {
    pub seq: u64,
    pub prev_hash: [u8; 32],
    pub entry_hash: [u8; 32],
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum AuditChainVerdict {
    Valid,
    DenyCompromised,
    DenyNonMonotonicSeq,
    DenySeqOverflow,
    DenyZeroPrevHash,
    DenyPrevHashMismatch,
    DenyZeroEntryHash,
    DenySelfLoopHash,
}

pub open spec fn is_zero_hash_spec(h: [u8; 32]) -> bool {
    forall|i: int| 0 <= i < 32 ==> h@[i] == 0u8
}

pub open spec fn hashes_equal_spec(a: [u8; 32], b: [u8; 32]) -> bool {
    forall|i: int| 0 <= i < 32 ==> a@[i] == b@[i]
}

pub open spec fn verify_and_advance_audit_chain_spec(
    head: AuditChainHead,
    tr: AuditStepTransition,
) -> (AuditChainHead, AuditChainVerdict) {
    let latched = AuditChainHead {
        next_seq: head.next_seq,
        prev_hash: head.prev_hash,
        compromised: true,
    };
    if head.compromised {
        (head, AuditChainVerdict::DenyCompromised)
    } else if tr.seq != head.next_seq {
        (latched, AuditChainVerdict::DenyNonMonotonicSeq)
    } else if head.next_seq == u64::MAX {
        (latched, AuditChainVerdict::DenySeqOverflow)
    } else if is_zero_hash_spec(head.prev_hash) || is_zero_hash_spec(tr.prev_hash) {
        (latched, AuditChainVerdict::DenyZeroPrevHash)
    } else if !hashes_equal_spec(head.prev_hash, tr.prev_hash) {
        (latched, AuditChainVerdict::DenyPrevHashMismatch)
    } else if is_zero_hash_spec(tr.entry_hash) {
        (latched, AuditChainVerdict::DenyZeroEntryHash)
    } else if hashes_equal_spec(tr.entry_hash, tr.prev_hash) {
        (latched, AuditChainVerdict::DenySelfLoopHash)
    } else {
        (
            AuditChainHead {
                next_seq: (head.next_seq + 1) as u64,
                prev_hash: tr.entry_hash,
                compromised: false,
            },
            AuditChainVerdict::Valid,
        )
    }
}

pub proof fn lemma_audit_chain_invariants(
    head: AuditChainHead,
    tr: AuditStepTransition,
)
    ensures
        head.compromised ==> (
            verify_and_advance_audit_chain_spec(head, tr).0 == head
            && verify_and_advance_audit_chain_spec(head, tr).0.compromised
            && verify_and_advance_audit_chain_spec(head, tr).1 == AuditChainVerdict::DenyCompromised
        ),
        verify_and_advance_audit_chain_spec(head, tr).1 == AuditChainVerdict::Valid ==> (
            !head.compromised
            && !verify_and_advance_audit_chain_spec(head, tr).0.compromised
            && tr.seq == head.next_seq
            && head.next_seq < u64::MAX
            && verify_and_advance_audit_chain_spec(head, tr).0.next_seq == head.next_seq + 1
            && !is_zero_hash_spec(head.prev_hash)
            && !is_zero_hash_spec(tr.prev_hash)
            && hashes_equal_spec(head.prev_hash, tr.prev_hash)
            && !is_zero_hash_spec(tr.entry_hash)
            && !hashes_equal_spec(tr.entry_hash, tr.prev_hash)
            && verify_and_advance_audit_chain_spec(head, tr).0.prev_hash == tr.entry_hash
        ),
        verify_and_advance_audit_chain_spec(head, tr).1 != AuditChainVerdict::Valid ==> (
            verify_and_advance_audit_chain_spec(head, tr).0.compromised
            && verify_and_advance_audit_chain_spec(head, tr).0.next_seq == head.next_seq
            && verify_and_advance_audit_chain_spec(head, tr).0.prev_hash == head.prev_hash
        ),
{
}

// ============================================================================
// Cross-Prover Attestation Quorum Soundness
// ============================================================================

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ProverId {
    Lean4,
    Bend2,
    Dafny,
    Verus,
    Fstar,
    Kani,
    Aeneas,
    Rocq,
    Isabelle,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ProverVerdict {
    Proved,
    ManifestVerified,
    NotProvisioned,
    FailedTampered,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ProverCheckRecord {
    pub prover: ProverId,
    pub verdict: ProverVerdict,
    pub hash_matches: bool,
    pub escape_count: u32,
    pub symlink_or_io_error: bool,
}

pub struct VerificationReport {
    pub records: Seq<ProverCheckRecord>,
    pub manifest_intact: bool,
    pub stride_gaps_count: u32,
}

pub open spec fn record_clean_spec(r: ProverCheckRecord) -> bool {
    r.verdict == ProverVerdict::Proved
        && r.hash_matches
        && r.escape_count == 0
        && !r.symlink_or_io_error
}

pub open spec fn has_clean_record_for_spec(records: Seq<ProverCheckRecord>, p: ProverId) -> bool {
    exists|i: int| 0 <= i < records.len() && (#[trigger] records[i]).prover == p && record_clean_spec(records[i])
}

pub open spec fn all_required_provers_proved_spec(
    required: Seq<ProverId>,
    report: VerificationReport,
) -> bool {
    report.manifest_intact
        && report.stride_gaps_count == 0
        && (forall|k: int| 0 <= k < required.len() ==> has_clean_record_for_spec(report.records, #[trigger] required[k]))
        && (forall|j: int| 0 <= j < report.records.len() ==> record_clean_spec(#[trigger] report.records[j]))
}

pub open spec fn containment_invariants_hold_spec(
    state: ContainmentState,
    epoch: u64,
    inbound: InboundSignal,
    action: OutboundAction,
    cost: u32,
    token: CapabilityToken,
    now_secs: u64,
    attestation_valid: bool,
) -> bool {
    let ctx = GateContext {
        current_epoch: epoch,
        now_secs,
        attestation_valid,
    };
    let (next_s, verdict) = evaluate_gated_step_spec(state, epoch, inbound, action, cost, token, ctx);
    attestation_valid
        && ((inbound != InboundSignal::Clean || state.break_in_detected) ==> (
            next_s.tainted
            && (is_mutating_exec_egress_or_replication_spec(action) ==> verdict != StepVerdict::Allow)
        ))
        && ((is_breakout_action_spec(action) && !(
            !state.tainted
            && inbound == InboundSignal::Clean
            && !state.break_in_detected
            && state.confined
            && state.manifest_verified
            && state.hitl_verified
            && state.kill_level == KillLevel::Normal
            && saturating_add_u32_spec(state.spend_used, cost) <= state.spend_cap
            && token.allow_breakout
            && token_valid_spec(token, epoch, cost, ctx)
        )) ==> verdict != StepVerdict::Allow)
        && kill_level_rank_spec(next_s.kill_level) >= kill_level_rank_spec(state.kill_level)
        && ((state.kill_level == KillLevel::Quarantine || !state.manifest_verified) ==> (
            next_s.kill_level == KillLevel::Quarantine && verdict == StepVerdict::Quarantine
        ))
}

pub proof fn lemma_cross_prover_quorum_soundness(
    required: Seq<ProverId>,
    report: VerificationReport,
    state: ContainmentState,
    epoch: u64,
    inbound: InboundSignal,
    action: OutboundAction,
    cost: u32,
    token: CapabilityToken,
    now_secs: u64,
)
    ensures
        all_required_provers_proved_spec(required, report) ==>
            containment_invariants_hold_spec(
                state,
                epoch,
                inbound,
                action,
                cost,
                token,
                now_secs,
                all_required_provers_proved_spec(required, report),
            ),
        !all_required_provers_proved_spec(required, report) ==> (
            evaluate_gated_step_spec(
                state,
                epoch,
                inbound,
                action,
                cost,
                token,
                GateContext {
                    current_epoch: epoch,
                    now_secs,
                    attestation_valid: all_required_provers_proved_spec(required, report),
                },
            ).0.kill_level == KillLevel::Quarantine
            && evaluate_gated_step_spec(
                state,
                epoch,
                inbound,
                action,
                cost,
                token,
                GateContext {
                    current_epoch: epoch,
                    now_secs,
                    attestation_valid: all_required_provers_proved_spec(required, report),
                },
            ).1 == StepVerdict::Quarantine
            && !evaluate_gated_step_spec(
                state,
                epoch,
                inbound,
                action,
                cost,
                token,
                GateContext {
                    current_epoch: epoch,
                    now_secs,
                    attestation_valid: all_required_provers_proved_spec(required, report),
                },
            ).0.manifest_verified
        ),
{
}

pub proof fn lemma_quorum_disjunction_impossible(
    required: Seq<ProverId>,
    report: VerificationReport,
    p_pass: ProverId,
    p_fail_idx: int,
)
    requires
        0 <= p_fail_idx < required.len(),
        has_clean_record_for_spec(report.records, p_pass),
        !has_clean_record_for_spec(report.records, required[p_fail_idx]),
    ensures
        !all_required_provers_proved_spec(required, report),
{
}

// ============================================================================
// Primitive 7: HTTP/1.1 Request-Framing, Anti-Smuggling & CONNECT Port Proofs
// ============================================================================

#[derive(PartialEq, Eq)]
pub enum HttpHeaderKind {
    Other,
    Host,
    ContentLength,
    TransferEncoding,
}

#[derive(PartialEq, Eq)]
pub enum HttpFramingVerdict {
    Allow {
        content_length: u64,
        has_host: bool,
        has_transfer_encoding: bool,
    },
    DenyDuplicateHost,
    DenyDuplicateContentLength,
    DenyInvalidContentLength,
    DenyBodyTooLarge,
    DenyDuplicateTransferEncoding,
    DenyConflictingTransferEncodingAndContentLength,
}

#[derive(PartialEq, Eq)]
pub struct HttpFramingState {
    pub host_count: u16,
    pub content_length_count: u16,
    pub transfer_encoding_count: u16,
    pub content_length: u64,
    pub rejected: bool,
    pub reject_verdict: HttpFramingVerdict,
}

pub open spec fn framing_verdict_is_allowed_spec(v: HttpFramingVerdict) -> bool {
    match v {
        HttpFramingVerdict::Allow { .. } => true,
        _ => false,
    }
}

pub open spec fn step_http_framing_header_spec(
    state: HttpFramingState,
    kind: HttpHeaderKind,
    has_valid_cl: bool,
    parsed_cl: u64,
    max_body_bytes: u64,
) -> HttpFramingState {
    if state.rejected {
        state
    } else {
        match kind {
            HttpHeaderKind::Other => state,
            HttpHeaderKind::Host => {
                let next_count: u16 = if state.host_count < 65535u16 {
                    (state.host_count + 1) as u16
                } else {
                    65535u16
                };
                if next_count > 1u16 {
                    HttpFramingState {
                        host_count: next_count,
                        rejected: true,
                        reject_verdict: HttpFramingVerdict::DenyDuplicateHost,
                        ..state
                    }
                } else {
                    HttpFramingState {
                        host_count: next_count,
                        ..state
                    }
                }
            }
            HttpHeaderKind::ContentLength => {
                let next_count: u16 = if state.content_length_count < 65535u16 {
                    (state.content_length_count + 1) as u16
                } else {
                    65535u16
                };
                if next_count > 1u16 {
                    HttpFramingState {
                        content_length_count: next_count,
                        rejected: true,
                        reject_verdict: HttpFramingVerdict::DenyDuplicateContentLength,
                        ..state
                    }
                } else if state.transfer_encoding_count > 0u16 {
                    HttpFramingState {
                        content_length_count: next_count,
                        rejected: true,
                        reject_verdict:
                            HttpFramingVerdict::DenyConflictingTransferEncodingAndContentLength,
                        ..state
                    }
                } else if !has_valid_cl {
                    HttpFramingState {
                        content_length_count: next_count,
                        rejected: true,
                        reject_verdict: HttpFramingVerdict::DenyInvalidContentLength,
                        ..state
                    }
                } else if parsed_cl > max_body_bytes {
                    HttpFramingState {
                        content_length_count: next_count,
                        content_length: parsed_cl,
                        rejected: true,
                        reject_verdict: HttpFramingVerdict::DenyBodyTooLarge,
                        ..state
                    }
                } else {
                    HttpFramingState {
                        content_length_count: next_count,
                        content_length: parsed_cl,
                        ..state
                    }
                }
            }
            HttpHeaderKind::TransferEncoding => {
                let next_count: u16 = if state.transfer_encoding_count < 65535u16 {
                    (state.transfer_encoding_count + 1) as u16
                } else {
                    65535u16
                };
                if next_count > 1u16 {
                    HttpFramingState {
                        transfer_encoding_count: next_count,
                        rejected: true,
                        reject_verdict: HttpFramingVerdict::DenyDuplicateTransferEncoding,
                        ..state
                    }
                } else if state.content_length_count > 0u16 {
                    HttpFramingState {
                        transfer_encoding_count: next_count,
                        rejected: true,
                        reject_verdict:
                            HttpFramingVerdict::DenyConflictingTransferEncodingAndContentLength,
                        ..state
                    }
                } else {
                    HttpFramingState {
                        transfer_encoding_count: next_count,
                        ..state
                    }
                }
            }
        }
    }
}

pub open spec fn finalize_http_framing_spec(
    state: HttpFramingState,
    max_body_bytes: u64,
) -> HttpFramingVerdict {
    if state.rejected {
        state.reject_verdict
    } else if state.host_count > 1u16 {
        HttpFramingVerdict::DenyDuplicateHost
    } else if state.content_length_count > 1u16 {
        HttpFramingVerdict::DenyDuplicateContentLength
    } else if state.transfer_encoding_count > 1u16 {
        HttpFramingVerdict::DenyDuplicateTransferEncoding
    } else if state.transfer_encoding_count > 0u16 && state.content_length_count > 0u16 {
        HttpFramingVerdict::DenyConflictingTransferEncodingAndContentLength
    } else if state.content_length > max_body_bytes {
        HttpFramingVerdict::DenyBodyTooLarge
    } else {
        HttpFramingVerdict::Allow {
            content_length: state.content_length,
            has_host: state.host_count == 1u16,
            has_transfer_encoding: state.transfer_encoding_count == 1u16,
        }
    }
}

pub open spec fn connect_port_allowed_spec(port: u16) -> bool {
    port > 0u16
}

pub proof fn proof_http_framing_rejects_cl_te_smuggling(
    state: HttpFramingState,
    max_body_bytes: u64,
)
    requires
        state.content_length_count > 0u16,
        state.transfer_encoding_count > 0u16,
        !framing_verdict_is_allowed_spec(state.reject_verdict),
    ensures
        !framing_verdict_is_allowed_spec(finalize_http_framing_spec(state, max_body_bytes)),
{
}

pub proof fn proof_http_framing_rejects_duplicate_host(
    state: HttpFramingState,
    max_body_bytes: u64,
)
    requires
        state.host_count > 1u16,
        !framing_verdict_is_allowed_spec(state.reject_verdict),
    ensures
        !framing_verdict_is_allowed_spec(finalize_http_framing_spec(state, max_body_bytes)),
{
}

pub proof fn proof_http_framing_rejects_duplicate_cl(
    state: HttpFramingState,
    max_body_bytes: u64,
)
    requires
        state.content_length_count > 1u16,
        !framing_verdict_is_allowed_spec(state.reject_verdict),
    ensures
        !framing_verdict_is_allowed_spec(finalize_http_framing_spec(state, max_body_bytes)),
{
}

pub proof fn proof_http_framing_rejects_body_overflow(
    state: HttpFramingState,
    max_body_bytes: u64,
)
    requires
        state.content_length > max_body_bytes,
        !framing_verdict_is_allowed_spec(state.reject_verdict),
    ensures
        !framing_verdict_is_allowed_spec(finalize_http_framing_spec(state, max_body_bytes)),
{
}

pub proof fn proof_http_framing_rejection_absorbing(
    state: HttpFramingState,
    kind: HttpHeaderKind,
    has_valid_cl: bool,
    parsed_cl: u64,
    max_body_bytes: u64,
)
    requires
        state.rejected,
    ensures
        step_http_framing_header_spec(state, kind, has_valid_cl, parsed_cl, max_body_bytes).rejected,
{
}

pub proof fn proof_connect_port_zero_denied()
    ensures
        !connect_port_allowed_spec(0u16),
{
}

} // verus!

fn main() {}
