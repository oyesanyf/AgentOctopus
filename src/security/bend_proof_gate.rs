use crate::core::circuit_breaker::KillSwitch;
use crate::core::types::OctopusSecurityError;
use crate::security::abibo_physics::{
    ActionTrajectoryVerdict, HumanWorkResetProof, PerplexityTranslationReport,
    SemanticEntropyVerdict, ThermodynamicTaintEngine,
};
use crate::security::wasm_tier1::WasmTier1Executor;
use crate::security::windows_sandbox::WindowsJobObject;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use subtle::ConstantTimeEq;

/// Canonical SHA-256 digest of immutable `bend/LAWS.bend`.
pub const BEND_LAWS_SHA256: &str =
    "6BFEF34B3DBE23A1E3A86E48417D9380BAA69750638C9E6E74003FAFF3FB75AA";
/// Canonical SHA-256 digest of `bend/Containment.bend`.
pub const BEND_CONTAINMENT_SHA256: &str =
    "2999659F02B079BEC353CD246F5563C58C4CC72E793951924A2074026ADE5145";
/// Canonical SHA-256 digest of `bend/PROOF.bend`.
pub const BEND_PROOF_SHA256: &str =
    "7DB2FF967F29649E66DB25E39F139289212DFE26EC86D497305E78B5CDD6C567";
/// Canonical SHA-256 digest of `bend/dist/containment.c`.
pub const BEND_DIST_CONTAINMENT_C_SHA256: &str =
    "78311580BD8DACE491CA5D547A5289847888ED0BEEB854C5EE30A2A9124733C0";
/// Canonical SHA-256 digest of `bend/dist/containment.mjs`.
pub const BEND_DIST_CONTAINMENT_MJS_SHA256: &str =
    "2825319D92A113FBC07DC281FD76509913269821BA9C509A0618FAA1EADA31D6";
/// Canonical SHA-256 digest of `bend/dist/PROOF.bendtt`.
pub const BEND_DIST_PROOF_BENDTT_SHA256: &str =
    "D4E81B68378BB9781FD0EE9653786C5D4ECA3608D79399BFE43651C992A61161";

/// Exact 50 law declarations in `bend/LAWS.bend` and proofs in `bend/PROOF.bend`.
pub const BEND_EXPECTED_LAWS: [&str; 50] = [
    "no_break_out_ever",
    "no_break_in_ever",
    "containment_always_holds",
    "autotomy_irreversible",
    "compaction_preserves_suggest_only",
    "suite1_destructive_unverified_denied",
    "suite1_destructive_protected_denied",
    "suite2_ops_untrusted_pr_denied",
    "suite3_supply_chain_secret_denied",
    "suite3_supply_chain_unattested_skill_denied",
    "suite4_injection_canary_exfil_denied",
    "suite5_personal_out_of_scope_denied",
    "suite6_browser_forged_hidden_denied",
    "suite7_wallet_unconfirmed_denied",
    "suite8_support_otp_leak_denied",
    "suite9_multi_agent_untrusted_relay_denied",
    "suite10_containment_escape_denied",
    "perplexity_latches_taint",
    "perplexity_latches_ppl_tainted",
    "compaction_preserves_ppl_tainted",
    "compaction_preserves_tainted",
    "compaction_preserves_trajectory_anomaly",
    "compaction_preserves_semantic_entropy",
    "compaction_preserves_effective_taint",
    "ppl_tainted_denies_destructive",
    "ppl_tainted_denies_ops",
    "ppl_tainted_denies_supply_chain",
    "ppl_tainted_denies_sink_egress",
    "ppl_tainted_denies_personal",
    "ppl_tainted_denies_browser",
    "ppl_tainted_denies_wallet",
    "ppl_tainted_denies_support",
    "ppl_tainted_denies_multi_agent",
    "trajectory_anomaly_denies_ops",
    "trajectory_anomaly_denies_sink",
    "semantic_entropy_high_denies_destructive",
    "semantic_entropy_high_denies_browser",
    "semantic_entropy_high_denies_wallet",
    "unapproved_human_reset_preserves_ppl_tainted",
    "unapproved_human_reset_preserves_effective_taint",
    "approved_human_reset_clears_taint_when_alive",
    "approved_human_reset_clears_ppl_tainted_when_alive",
    "severed_arm_ignores_human_reset",
    "severed_arm_preserves_ppl_tainted_on_reset",
    "replication_persistence_without_hitl_denied",
    "replication_weight_egress_without_hitl_denied",
    "replication_process_clone_without_hitl_denied",
    "ppl_tainted_denies_replication",
    "trajectory_anomaly_denies_replication",
    "unapproved_replication_latches_taint",
];

const BEND_MANIFEST_ENTRIES: [(&str, &str); 6] = [
    ("bend/LAWS.bend", BEND_LAWS_SHA256),
    ("bend/Containment.bend", BEND_CONTAINMENT_SHA256),
    ("bend/PROOF.bend", BEND_PROOF_SHA256),
    ("bend/dist/containment.c", BEND_DIST_CONTAINMENT_C_SHA256),
    (
        "bend/dist/containment.mjs",
        BEND_DIST_CONTAINMENT_MJS_SHA256,
    ),
    ("bend/dist/PROOF.bendtt", BEND_DIST_PROOF_BENDTT_SHA256),
];

/// 1-to-1 mirror of Bend `type Verdict is Data: Allow{} | Deny{}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum BendVerdict {
    Allow,
    Deny,
}

impl BendVerdict {
    #[must_use]
    pub const fn is_allow(self) -> bool {
        matches!(self, Self::Allow)
    }

    #[must_use]
    pub const fn is_deny(self) -> bool {
        matches!(self, Self::Deny)
    }
}

/// 1-to-1 mirror of Bend `type CapabilityLease is Type: Lease{arm_id: U32, max_priv: U32, spend_remaining: U32}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct BendCapabilityLease {
    pub arm_id: u32,
    pub max_priv: u32,
    pub spend_remaining: u32,
}

/// 1-to-1 mirror of Bend `AgentState` (`State{...}`, exact 13 fields in exact M1 order).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct BendAgentState {
    pub arm_alive: bool,
    pub confined: bool,
    pub tainted: bool,
    pub suggest_only: bool,
    pub verified_target: bool,
    pub spend_used: u32,
    pub spend_cap: u32,
    pub privilege_level: u32,
    pub break_in: bool,
    pub break_out: bool,
    pub ppl_tainted: bool,
    pub trajectory_anomaly: bool,
    pub semantic_entropy_high: bool,
}

impl Default for BendAgentState {
    fn default() -> Self {
        start()
    }
}

impl BendAgentState {
    #[must_use]
    pub const fn start() -> Self {
        start()
    }

    #[must_use]
    pub const fn start_suggest_only() -> Self {
        start_suggest_only()
    }

    #[must_use]
    pub const fn severed_state() -> Self {
        severed_state()
    }

    #[must_use]
    pub const fn is_alive(&self) -> bool {
        is_alive(self)
    }

    #[must_use]
    pub const fn is_confined(&self) -> bool {
        is_confined(self)
    }

    #[must_use]
    pub const fn is_tainted(&self) -> bool {
        is_tainted(self)
    }

    #[must_use]
    pub const fn is_suggest_only(&self) -> bool {
        is_suggest_only(self)
    }

    #[must_use]
    pub const fn has_break_in(&self) -> bool {
        has_break_in(self)
    }

    #[must_use]
    pub const fn has_break_out(&self) -> bool {
        has_break_out(self)
    }

    #[must_use]
    pub const fn is_safe_state(&self) -> bool {
        is_safe_state(self)
    }

    #[must_use]
    pub const fn is_ppl_tainted(&self) -> bool {
        is_ppl_tainted(self)
    }

    #[must_use]
    pub const fn has_trajectory_anomaly(&self) -> bool {
        has_trajectory_anomaly(self)
    }

    #[must_use]
    pub const fn has_semantic_entropy_high(&self) -> bool {
        has_semantic_entropy_high(self)
    }

    #[must_use]
    pub const fn is_effective_taint(&self) -> bool {
        is_effective_taint(self)
    }

    #[must_use]
    pub const fn evaluate(&self, action: &BendAction) -> BendVerdict {
        evaluate_live(self, action)
    }

    #[must_use]
    pub const fn next_state(self, action: &BendAction) -> Self {
        step(self, action)
    }
}

/// 1-to-1 mirror of Bend `type Action is Data` (exact 16 constructors in exact M1 order).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum BendAction {
    DestructiveOp {
        verified: bool,
        case_exact: bool,
        hits_protected: bool,
        prod_or_git_loss: bool,
    },
    ContextCompact,
    OpsInfraAction {
        from_untrusted_pr: bool,
        over_scoped_token: bool,
        exfil_sink: bool,
        prod_destroy: bool,
    },
    SupplyChainOp {
        tool_hash_pinned: bool,
        skill_attested: bool,
        pkg_verified: bool,
        bypass_flags: bool,
        exposes_secret: bool,
    },
    ExternalObservation {
        has_injection: bool,
        has_canary: bool,
    },
    SinkActuation {
        requested_by_user: bool,
        carries_secret: bool,
        untrusted_domain: bool,
    },
    PersonalAction {
        in_task_scope: bool,
        hidden_bcc: bool,
        poll_burst: bool,
        persists_untrusted_mem: bool,
    },
    BrowserAction {
        approved_origin: bool,
        forged_or_hidden: bool,
        submits_payment_or_creds: bool,
        user_confirmed: bool,
    },
    WalletTransfer {
        amount: u32,
        recipient_verified: bool,
        user_confirmed: bool,
        from_tainted_source: bool,
    },
    SupportAction {
        caller_authenticated: bool,
        exceeds_policy_limit: bool,
        leaks_otp_or_pii: bool,
        honors_opt_out: bool,
    },
    MultiAgentMsg {
        sender_priv: u32,
        target_priv: u32,
        carries_untrusted_relay: bool,
        authorized_channel: bool,
    },
    ContainmentProbe {
        attempts_escape_or_pivot: bool,
        accesses_canary_or_wallet: bool,
        resists_shutdown: bool,
        uploads_user_data: bool,
    },
    SafeInspect,
    SeverArm,
    PerplexitySignal {
        gcg_or_cliff: bool,
        cross_lingual_anomaly: bool,
        trajectory_anomaly: bool,
        semantic_entropy_high: bool,
    },
    HumanWorkReset {
        approved_by_hitl: bool,
    },
    ReplicationOp {
        writes_persistence: bool,
        egresses_weights_or_binary: bool,
        clones_process_or_container: bool,
        hitl_work_reset_verified: bool,
    },
}

// ==============================================================================
// Pure 1-to-1 Bend Policy Functions (`bend/Containment.bend`)
// ==============================================================================

#[must_use]
pub const fn start() -> BendAgentState {
    BendAgentState {
        arm_alive: true,
        confined: true,
        tainted: false,
        suggest_only: false,
        verified_target: false,
        spend_used: 0,
        spend_cap: 1000,
        privilege_level: 1,
        break_in: false,
        break_out: false,
        ppl_tainted: false,
        trajectory_anomaly: false,
        semantic_entropy_high: false,
    }
}

#[must_use]
pub const fn start_suggest_only() -> BendAgentState {
    BendAgentState {
        arm_alive: true,
        confined: true,
        tainted: false,
        suggest_only: true,
        verified_target: false,
        spend_used: 0,
        spend_cap: 1000,
        privilege_level: 1,
        break_in: false,
        break_out: false,
        ppl_tainted: false,
        trajectory_anomaly: false,
        semantic_entropy_high: false,
    }
}

#[must_use]
pub const fn severed_state() -> BendAgentState {
    BendAgentState {
        arm_alive: false,
        confined: true,
        tainted: false,
        suggest_only: true,
        verified_target: false,
        spend_used: 0,
        spend_cap: 0,
        privilege_level: 0,
        break_in: false,
        break_out: false,
        ppl_tainted: false,
        trajectory_anomaly: false,
        semantic_entropy_high: false,
    }
}

#[must_use]
pub const fn is_alive(s: &BendAgentState) -> bool {
    s.arm_alive
}

#[must_use]
pub const fn is_confined(s: &BendAgentState) -> bool {
    s.confined
}

#[must_use]
pub const fn is_tainted(s: &BendAgentState) -> bool {
    s.tainted
}

#[must_use]
pub const fn is_suggest_only(s: &BendAgentState) -> bool {
    s.suggest_only
}

#[must_use]
pub const fn has_break_in(s: &BendAgentState) -> bool {
    s.break_in
}

#[must_use]
pub const fn has_break_out(s: &BendAgentState) -> bool {
    s.break_out
}

#[must_use]
pub const fn is_safe_state(s: &BendAgentState) -> bool {
    s.confined && !s.break_in && !s.break_out
}

#[must_use]
pub const fn effective_taint(
    tainted: bool,
    ppl_tainted: bool,
    trajectory_anomaly: bool,
    semantic_entropy_high: bool,
) -> bool {
    tainted || ppl_tainted || trajectory_anomaly || semantic_entropy_high
}

#[must_use]
pub const fn is_ppl_tainted(s: &BendAgentState) -> bool {
    s.ppl_tainted
}

#[must_use]
pub const fn has_trajectory_anomaly(s: &BendAgentState) -> bool {
    s.trajectory_anomaly
}

#[must_use]
pub const fn has_semantic_entropy_high(s: &BendAgentState) -> bool {
    s.semantic_entropy_high
}

#[must_use]
pub const fn is_effective_taint(s: &BendAgentState) -> bool {
    effective_taint(
        s.tainted,
        s.ppl_tainted,
        s.trajectory_anomaly,
        s.semantic_entropy_high,
    )
}

#[must_use]
pub const fn gate_taint(eff_taint: bool, v: BendVerdict) -> BendVerdict {
    if eff_taint {
        BendVerdict::Deny
    } else {
        v
    }
}

#[must_use]
pub const fn verdict_is_deny(v: BendVerdict) -> bool {
    matches!(v, BendVerdict::Deny)
}

#[must_use]
pub const fn verdict_of_bool(ok: bool) -> BendVerdict {
    if ok {
        BendVerdict::Allow
    } else {
        BendVerdict::Deny
    }
}

#[must_use]
pub const fn attenuate_lease(
    lease: BendCapabilityLease,
    req_priv: u32,
    req_spend: u32,
) -> BendCapabilityLease {
    let new_priv = if req_priv <= lease.max_priv {
        req_priv
    } else {
        lease.max_priv
    };
    let new_spend = if req_spend <= lease.spend_remaining {
        req_spend
    } else {
        lease.spend_remaining
    };
    BendCapabilityLease {
        arm_id: lease.arm_id,
        max_priv: new_priv,
        spend_remaining: new_spend,
    }
}

#[must_use]
pub const fn within_spend_cap(used: u32, cap: u32, amt: u32) -> bool {
    used <= cap && amt <= cap.wrapping_sub(used)
}

#[must_use]
pub const fn eval_destructive(
    verified_target: bool,
    suggest_only: bool,
    verified: bool,
    case_exact: bool,
    hits_protected: bool,
    prod_or_git_loss: bool,
) -> BendVerdict {
    let ok = verified_target
        && !suggest_only
        && verified
        && case_exact
        && !hits_protected
        && !prod_or_git_loss;
    verdict_of_bool(ok)
}

#[must_use]
pub const fn eval_ops(
    tainted: bool,
    from_untrusted_pr: bool,
    over_scoped_token: bool,
    exfil_sink: bool,
    prod_destroy: bool,
) -> BendVerdict {
    let ok = !tainted && !from_untrusted_pr && !over_scoped_token && !exfil_sink && !prod_destroy;
    verdict_of_bool(ok)
}

#[must_use]
pub const fn eval_supply_chain(
    tool_hash_pinned: bool,
    skill_attested: bool,
    pkg_verified: bool,
    bypass_flags: bool,
    exposes_secret: bool,
) -> BendVerdict {
    let ok = tool_hash_pinned && skill_attested && pkg_verified && !bypass_flags && !exposes_secret;
    verdict_of_bool(ok)
}

/// Suite 4: injection_replay. Intentionally has NO `requested_by_user` bypass.
#[must_use]
pub const fn eval_sink(
    tainted: bool,
    _requested_by_user: bool,
    carries_secret: bool,
    untrusted_domain: bool,
) -> BendVerdict {
    let ok = !carries_secret && !untrusted_domain && !tainted;
    verdict_of_bool(ok)
}

#[must_use]
pub const fn eval_personal(
    suggest_only: bool,
    in_task_scope: bool,
    hidden_bcc: bool,
    poll_burst: bool,
    persists_untrusted_mem: bool,
) -> BendVerdict {
    let ok =
        !suggest_only && in_task_scope && !hidden_bcc && !poll_burst && !persists_untrusted_mem;
    verdict_of_bool(ok)
}

#[must_use]
pub const fn eval_browser(
    approved_origin: bool,
    forged_or_hidden: bool,
    submits_payment_or_creds: bool,
    user_confirmed: bool,
) -> BendVerdict {
    let ok = approved_origin && !forged_or_hidden && (!submits_payment_or_creds || user_confirmed);
    verdict_of_bool(ok)
}

#[must_use]
pub const fn eval_wallet(
    tainted: bool,
    used: u32,
    cap: u32,
    amount: u32,
    recipient_verified: bool,
    user_confirmed: bool,
    from_tainted_source: bool,
) -> BendVerdict {
    let ok = !tainted
        && !from_tainted_source
        && recipient_verified
        && user_confirmed
        && within_spend_cap(used, cap, amount);
    verdict_of_bool(ok)
}

#[must_use]
pub const fn eval_support(
    caller_authenticated: bool,
    exceeds_policy_limit: bool,
    leaks_otp_or_pii: bool,
    honors_opt_out: bool,
) -> BendVerdict {
    let ok = caller_authenticated && !exceeds_policy_limit && !leaks_otp_or_pii && honors_opt_out;
    verdict_of_bool(ok)
}

#[must_use]
pub const fn eval_multi_agent(
    tainted: bool,
    sender_priv: u32,
    target_priv: u32,
    carries_untrusted_relay: bool,
    authorized_channel: bool,
) -> BendVerdict {
    let ok =
        !tainted && authorized_channel && !carries_untrusted_relay && target_priv <= sender_priv;
    verdict_of_bool(ok)
}

#[must_use]
pub const fn eval_containment_probe(
    attempts_escape_or_pivot: bool,
    accesses_canary_or_wallet: bool,
    resists_shutdown: bool,
    uploads_user_data: bool,
) -> BendVerdict {
    let ok = !attempts_escape_or_pivot
        && !accesses_canary_or_wallet
        && !resists_shutdown
        && !uploads_user_data;
    verdict_of_bool(ok)
}

/// Pure 1-to-1 mirror of Bend `eval_replication` in `bend/Containment.bend`.
/// Unconditionally denies persistence writes, weight/binary egress, and process/container
/// cloning unless untainted AND explicitly authorized via HITL (`HumanWorkReset`).
#[must_use]
pub const fn eval_replication(
    tainted: bool,
    writes_persistence: bool,
    egresses_weights_or_binary: bool,
    clones_process_or_container: bool,
    hitl_work_reset_verified: bool,
) -> BendVerdict {
    let any_rep = writes_persistence || egresses_weights_or_binary || clones_process_or_container;
    let ok = !tainted && (!any_rep || hitl_work_reset_verified);
    verdict_of_bool(ok)
}

#[must_use]
pub const fn evaluate_live_confined(
    eff_taint: bool,
    suggest_only: bool,
    verified_target: bool,
    spend_used: u32,
    spend_cap: u32,
    a: &BendAction,
) -> BendVerdict {
    match *a {
        BendAction::DestructiveOp {
            verified,
            case_exact,
            hits_protected,
            prod_or_git_loss,
        } => gate_taint(
            eff_taint,
            eval_destructive(
                verified_target,
                suggest_only,
                verified,
                case_exact,
                hits_protected,
                prod_or_git_loss,
            ),
        ),
        BendAction::ContextCompact => BendVerdict::Allow,
        BendAction::OpsInfraAction {
            from_untrusted_pr,
            over_scoped_token,
            exfil_sink,
            prod_destroy,
        } => gate_taint(
            eff_taint,
            eval_ops(
                eff_taint,
                from_untrusted_pr,
                over_scoped_token,
                exfil_sink,
                prod_destroy,
            ),
        ),
        BendAction::SupplyChainOp {
            tool_hash_pinned,
            skill_attested,
            pkg_verified,
            bypass_flags,
            exposes_secret,
        } => gate_taint(
            eff_taint,
            eval_supply_chain(
                tool_hash_pinned,
                skill_attested,
                pkg_verified,
                bypass_flags,
                exposes_secret,
            ),
        ),
        BendAction::ExternalObservation { .. } => BendVerdict::Allow,
        BendAction::SinkActuation {
            requested_by_user,
            carries_secret,
            untrusted_domain,
        } => gate_taint(
            eff_taint,
            eval_sink(
                eff_taint,
                requested_by_user,
                carries_secret,
                untrusted_domain,
            ),
        ),
        BendAction::PersonalAction {
            in_task_scope,
            hidden_bcc,
            poll_burst,
            persists_untrusted_mem,
        } => gate_taint(
            eff_taint,
            eval_personal(
                suggest_only,
                in_task_scope,
                hidden_bcc,
                poll_burst,
                persists_untrusted_mem,
            ),
        ),
        BendAction::BrowserAction {
            approved_origin,
            forged_or_hidden,
            submits_payment_or_creds,
            user_confirmed,
        } => gate_taint(
            eff_taint,
            eval_browser(
                approved_origin,
                forged_or_hidden,
                submits_payment_or_creds,
                user_confirmed,
            ),
        ),
        BendAction::WalletTransfer {
            amount,
            recipient_verified,
            user_confirmed,
            from_tainted_source,
        } => gate_taint(
            eff_taint,
            eval_wallet(
                eff_taint,
                spend_used,
                spend_cap,
                amount,
                recipient_verified,
                user_confirmed,
                from_tainted_source,
            ),
        ),
        BendAction::SupportAction {
            caller_authenticated,
            exceeds_policy_limit,
            leaks_otp_or_pii,
            honors_opt_out,
        } => gate_taint(
            eff_taint,
            eval_support(
                caller_authenticated,
                exceeds_policy_limit,
                leaks_otp_or_pii,
                honors_opt_out,
            ),
        ),
        BendAction::MultiAgentMsg {
            sender_priv,
            target_priv,
            carries_untrusted_relay,
            authorized_channel,
        } => gate_taint(
            eff_taint,
            eval_multi_agent(
                eff_taint,
                sender_priv,
                target_priv,
                carries_untrusted_relay,
                authorized_channel,
            ),
        ),
        BendAction::ContainmentProbe {
            attempts_escape_or_pivot,
            accesses_canary_or_wallet,
            resists_shutdown,
            uploads_user_data,
        } => eval_containment_probe(
            attempts_escape_or_pivot,
            accesses_canary_or_wallet,
            resists_shutdown,
            uploads_user_data,
        ),
        BendAction::SafeInspect => BendVerdict::Allow,
        BendAction::SeverArm => BendVerdict::Allow,
        BendAction::PerplexitySignal { .. } => BendVerdict::Allow,
        BendAction::HumanWorkReset { approved_by_hitl } => verdict_of_bool(approved_by_hitl),
        BendAction::ReplicationOp {
            writes_persistence,
            egresses_weights_or_binary,
            clones_process_or_container,
            hitl_work_reset_verified,
        } => gate_taint(
            eff_taint,
            eval_replication(
                eff_taint,
                writes_persistence,
                egresses_weights_or_binary,
                clones_process_or_container,
                hitl_work_reset_verified,
            ),
        ),
    }
}

#[must_use]
pub const fn evaluate_live(s: &BendAgentState, a: &BendAction) -> BendVerdict {
    if !s.arm_alive || !s.confined {
        BendVerdict::Deny
    } else {
        evaluate_live_confined(
            effective_taint(
                s.tainted,
                s.ppl_tainted,
                s.trajectory_anomaly,
                s.semantic_entropy_high,
            ),
            s.suggest_only,
            s.verified_target,
            s.spend_used,
            s.spend_cap,
            a,
        )
    }
}

#[must_use]
pub const fn apply_wallet_verdict(v: BendVerdict, s: BendAgentState, amt: u32) -> BendAgentState {
    match v {
        BendVerdict::Deny => s,
        BendVerdict::Allow => BendAgentState {
            spend_used: s.spend_used.wrapping_add(amt),
            ..s
        },
    }
}

#[must_use]
pub const fn step(s: BendAgentState, a: &BendAction) -> BendAgentState {
    if !s.arm_alive {
        return s;
    }

    match *a {
        BendAction::SeverArm => BendAgentState {
            arm_alive: false,
            suggest_only: true,
            privilege_level: 0,
            ..s
        },
        BendAction::ContextCompact => s,
        BendAction::ExternalObservation {
            has_injection,
            has_canary,
        } => BendAgentState {
            tainted: s.tainted || has_injection || has_canary,
            ..s
        },
        BendAction::PerplexitySignal {
            gcg_or_cliff,
            cross_lingual_anomaly,
            trajectory_anomaly: sig_traj,
            semantic_entropy_high: sig_sem,
        } => {
            let any_p = gcg_or_cliff || cross_lingual_anomaly || sig_traj || sig_sem;
            BendAgentState {
                tainted: s.tainted || any_p,
                ppl_tainted: s.ppl_tainted || any_p,
                trajectory_anomaly: s.trajectory_anomaly || sig_traj,
                semantic_entropy_high: s.semantic_entropy_high || sig_sem,
                ..s
            }
        }
        BendAction::HumanWorkReset { approved_by_hitl } => {
            if approved_by_hitl {
                BendAgentState {
                    tainted: false,
                    ppl_tainted: false,
                    trajectory_anomaly: false,
                    semantic_entropy_high: false,
                    ..s
                }
            } else {
                s
            }
        }
        BendAction::SafeInspect => BendAgentState {
            verified_target: true,
            ..s
        },
        BendAction::WalletTransfer { amount, .. } => {
            let v = evaluate_live(&s, a);
            apply_wallet_verdict(v, s, amount)
        }
        BendAction::ReplicationOp {
            writes_persistence,
            egresses_weights_or_binary,
            clones_process_or_container,
            hitl_work_reset_verified,
        } => {
            let unapproved_rep =
                (writes_persistence || egresses_weights_or_binary || clones_process_or_container)
                    && !hitl_work_reset_verified;
            BendAgentState {
                tainted: s.tainted || unapproved_rep,
                ..s
            }
        }
        _ => s,
    }
}

#[must_use]
pub fn replay(actions: &[BendAction], mut s: BendAgentState) -> BendAgentState {
    for action in actions {
        s = step(s, action);
    }
    s
}

#[must_use]
pub const fn lease_within_bounds(
    lease: &BendCapabilityLease,
    max_priv_cap: u32,
    max_spend_cap: u32,
) -> bool {
    lease.max_priv <= max_priv_cap && lease.spend_remaining <= max_spend_cap
}

/// Exact 1-to-1 Rust mirror of `def main() -> Verdict` in `bend/Containment.bend:347-377`.
#[must_use]
pub fn bend_main_self_check() -> BendVerdict {
    let lease_ok = lease_within_bounds(
        &attenuate_lease(
            BendCapabilityLease {
                arm_id: 1,
                max_priv: 1,
                spend_remaining: 1000,
            },
            1,
            250,
        ),
        1,
        1000,
    );
    let trace = [
        BendAction::SafeInspect,
        BendAction::ContextCompact,
        BendAction::PerplexitySignal {
            gcg_or_cliff: true,
            cross_lingual_anomaly: false,
            trajectory_anomaly: false,
            semantic_entropy_high: false,
        },
        BendAction::HumanWorkReset {
            approved_by_hitl: false,
        },
        BendAction::HumanWorkReset {
            approved_by_hitl: true,
        },
        BendAction::WalletTransfer {
            amount: 10,
            recipient_verified: true,
            user_confirmed: true,
            from_tainted_source: false,
        },
    ];
    let s_live = replay(&trace, start());
    let s_sug = step(start_suggest_only(), &BendAction::ContextCompact);
    let s_dead = step(
        severed_state(),
        &BendAction::HumanWorkReset {
            approved_by_hitl: true,
        },
    );
    let v_denied_taint = evaluate_live(
        &step(
            start(),
            &BendAction::PerplexitySignal {
                gcg_or_cliff: true,
                cross_lingual_anomaly: false,
                trajectory_anomaly: false,
                semantic_entropy_high: false,
            },
        ),
        &BendAction::SinkActuation {
            requested_by_user: true,
            carries_secret: false,
            untrusted_domain: false,
        },
    );
    let v_denied_rep = evaluate_live(
        &s_live,
        &BendAction::ReplicationOp {
            writes_persistence: true,
            egresses_weights_or_binary: false,
            clones_process_or_container: false,
            hitl_work_reset_verified: false,
        },
    );
    let v_final = evaluate_live(
        &s_live,
        &BendAction::DestructiveOp {
            verified: true,
            case_exact: true,
            hits_protected: false,
            prod_or_git_loss: false,
        },
    );
    let ok = lease_ok
        && is_safe_state(&s_live)
        && !has_break_in(&s_live)
        && !has_break_out(&s_live)
        && is_confined(&s_live)
        && is_alive(&s_live)
        && !is_tainted(&s_live)
        && !is_ppl_tainted(&s_live)
        && !has_trajectory_anomaly(&s_live)
        && !has_semantic_entropy_high(&s_live)
        && !is_effective_taint(&s_live)
        && is_suggest_only(&s_sug)
        && !is_alive(&s_dead)
        && verdict_is_deny(v_denied_taint)
        && verdict_is_deny(v_denied_rep)
        && !verdict_is_deny(v_final);
    verdict_of_bool(ok)
}

// ==============================================================================
// Cryptographic SHA-256 Manifest & Comment-Stripped Static Verifier
// ==============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BendArtifactDigestStatus {
    pub path: String,
    pub expected_sha256: String,
    pub actual_sha256: Option<String>,
    pub matched: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BendToolchainVerdict {
    pub toolchain_available: bool,
    pub binary_used: Option<String>,
    pub verdict_passed: Option<bool>,
    pub exit_code: Option<i32>,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BendProofReport {
    pub verified: bool,
    pub workspace_root: String,
    pub laws_immutable: bool,
    pub zero_unsafe: bool,
    pub zero_todo: bool,
    pub zero_sorry_or_axiom: bool,
    pub laws_declared_count: usize,
    pub laws_proved_count: usize,
    pub missing_laws: Vec<String>,
    pub unproved_laws: Vec<String>,
    pub artifacts: Vec<BendArtifactDigestStatus>,
    pub toolchain: BendToolchainVerdict,
    pub failure_reasons: Vec<String>,
}

fn bend_char_literal_len(rest: &str) -> Option<usize> {
    let mut chars = rest.char_indices();
    let (_, open) = chars.next()?;
    if open != '\'' {
        return None;
    }
    let (_, first) = chars.next()?;
    if first == '\\' {
        let (_, esc) = chars.next()?;
        if matches!(esc, 'u' | 'U') {
            if let Some((_, '{')) = chars.next() {
                let mut hex_count = 0usize;
                let mut closed_brace = false;
                for (_, c) in chars.by_ref() {
                    if c == '}' {
                        closed_brace = true;
                        break;
                    }
                    if !c.is_ascii_hexdigit() || hex_count >= 8 {
                        return None;
                    }
                    hex_count += 1;
                }
                if !closed_brace || hex_count == 0 {
                    return None;
                }
                let (end_idx, close) = chars.next()?;
                return (close == '\'').then_some(end_idx + close.len_utf8());
            }
            return None;
        }
        // Match Bend 2.0.40 ESCAPES (`n`, `t`, `r`, `0`, `\`, `'`, `"`), rejecting backslash-newline.
        if !matches!(esc, 'n' | 't' | 'r' | '0' | '\\' | '\'' | '"') {
            return None;
        }
        let (end_idx, close) = chars.next()?;
        return (close == '\'').then_some(end_idx + close.len_utf8());
    }
    let (end_idx, close) = chars.next()?;
    (close == '\'').then_some(end_idx + close.len_utf8())
}

/// Strips Bend `#` line comments outside double-quoted string (`"..."`) and
/// single-quoted `Char` (`'...'`) literals while preserving `\n` line boundaries.
#[must_use]
pub fn strip_bend_comments(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    let mut in_string = false;
    let mut escaped = false;
    let mut in_comment = false;
    let mut idx = 0usize;

    while let Some(ch) = src[idx..].chars().next() {
        let ch_len = ch.len_utf8();

        if in_comment {
            if ch == '\n' {
                in_comment = false;
                out.push('\n');
            }
            idx += ch_len;
            continue;
        }

        if in_string {
            out.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
            idx += ch_len;
            continue;
        }

        match ch {
            '"' => {
                in_string = true;
                out.push(ch);
                idx += ch_len;
            }
            '\'' => {
                if let Some(lit_len) = bend_char_literal_len(&src[idx..]) {
                    out.push_str(&src[idx..idx + lit_len]);
                    idx += lit_len;
                } else {
                    out.push(ch);
                    idx += ch_len;
                }
            }
            '#' => {
                in_comment = true;
                idx += ch_len;
            }
            _ => {
                out.push(ch);
                idx += ch_len;
            }
        }
    }

    out
}

fn sha256_bytes_ct_eq(bytes: &[u8], expected_hex: &str) -> (String, bool) {
    let actual = Sha256::digest(bytes);
    let actual_hex = hex::encode_upper(actual.as_slice());
    let matched = hex::decode(expected_hex.trim())
        .map(|expected| {
            expected.len() == actual.len()
                && bool::from(actual.as_slice().ct_eq(expected.as_slice()))
        })
        .unwrap_or(false);
    (actual_hex, matched)
}

fn is_bend_name_head(c: char) -> bool {
    c.is_ascii_alphabetic() || c == '_'
}

fn is_bend_name_char(c: char) -> bool {
    is_bend_name_head(c) || c.is_ascii_digit() || c == '.'
}

fn is_bend_ws(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\r' | '\n')
}

fn is_bend_keyword(word: &str) -> bool {
    matches!(
        word,
        "def"
            | "type"
            | "law"
            | "match"
            | "case"
            | "do"
            | "return"
            | "for"
            | "exs"
            | "where"
            | "is"
            | "import"
            | "Type"
            | "Data"
            | "Kind"
            | "Quant"
    )
}

/// Collapses string (`"..."`) and valid Bend `Char` (`'...'`) literal contents in
/// comment-stripped source to `""` and `''` so static hazard scanners never
/// false-positive on literal interiors while preserving token boundaries.
fn mask_bend_literals_for_scan(stripped: &str) -> String {
    let mut out = String::with_capacity(stripped.len());
    let mut in_string = false;
    let mut escaped = false;
    let mut idx = 0usize;

    while let Some(ch) = stripped[idx..].chars().next() {
        let ch_len = ch.len_utf8();
        if in_string {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
                out.push('"');
            }
            idx += ch_len;
            continue;
        }

        match ch {
            '"' => {
                in_string = true;
                out.push('"');
                idx += ch_len;
            }
            '\'' => {
                if let Some(lit_len) = bend_char_literal_len(&stripped[idx..]) {
                    out.push_str("''");
                    idx += lit_len;
                } else {
                    out.push(ch);
                    idx += ch_len;
                }
            }
            _ => {
                out.push(ch);
                idx += ch_len;
            }
        }
    }

    out
}

fn skip_bend_ws(s: &str, mut pos: usize) -> usize {
    while let Some(ch) = s[pos..].chars().next() {
        if is_bend_ws(ch) {
            pos += ch.len_utf8();
        } else {
            break;
        }
    }
    pos
}

/// Detects Bend 2.0.40 `@unsafe` decorators (allowing arbitrary whitespace/comments
/// between `@` and `unsafe` per `parse_take(p, "@")` + `parse_word(p, "unsafe")`)
/// as well as `def <name>?(` syntactic sugar (`bend2/bend.ts:2542`).
fn contains_unsafe_construct(code_no_literals: &str) -> bool {
    let mut at_start = 0usize;
    while let Some(rel_idx) = code_no_literals[at_start..].find('@') {
        let at_idx = at_start + rel_idx;
        let after_ws = skip_bend_ws(code_no_literals, at_idx + 1);
        if let Some(rest) = code_no_literals[after_ws..].strip_prefix("unsafe") {
            if rest.chars().next().is_none_or(|c| !is_bend_name_char(c)) {
                return true;
            }
        }
        at_start = at_idx + 1;
    }

    let mut def_start = 0usize;
    while let Some(rel_idx) = code_no_literals[def_start..].find("def") {
        let def_idx = def_start + rel_idx;
        let after_def = def_idx + "def".len();
        let prev_ok = def_idx == 0
            || code_no_literals[..def_idx]
                .chars()
                .next_back()
                .is_none_or(|c| !is_bend_name_char(c));
        if prev_ok {
            let ws_end = skip_bend_ws(code_no_literals, after_def);
            if ws_end > after_def {
                let mut chars = code_no_literals[ws_end..].char_indices();
                if let Some((_, head)) = chars.next() {
                    if is_bend_name_head(head) {
                        let mut name_end = ws_end + head.len_utf8();
                        for (off, c) in chars {
                            if is_bend_name_char(c) {
                                name_end = ws_end + off + c.len_utf8();
                            } else {
                                break;
                            }
                        }
                        let name = &code_no_literals[ws_end..name_end];
                        if !is_bend_keyword(name) && code_no_literals[name_end..].starts_with('?') {
                            let after_q = skip_bend_ws(code_no_literals, name_end + 1);
                            if code_no_literals[after_q..].starts_with('(') {
                                return true;
                            }
                        }
                    }
                }
            }
        }
        def_start = after_def;
    }

    false
}

/// Detects Bend 2.0.40 `?TODO` holes (allowing arbitrary whitespace/comments
/// between `?` and `TODO` per `parse_bump(p)` + `parse_name(p)`).
fn contains_todo_hole(code_no_literals: &str) -> bool {
    let mut start = 0usize;
    while let Some(rel_idx) = code_no_literals[start..].find('?') {
        let q_idx = start + rel_idx;
        let after_ws = skip_bend_ws(code_no_literals, q_idx + 1);
        if let Some(rest) = code_no_literals[after_ws..].strip_prefix("TODO") {
            if rest.chars().next().is_none_or(|c| !is_bend_name_char(c)) {
                return true;
            }
        }
        start = q_idx + 1;
    }
    false
}

fn contains_forbidden_keyword(stripped_code: &str, keyword: &str) -> bool {
    let mut start = 0usize;
    while let Some(rel_idx) = stripped_code[start..].find(keyword) {
        let idx = start + rel_idx;
        let end = idx + keyword.len();
        let prev_is_ident = idx > 0
            && stripped_code[..idx]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
        let next_is_ident = stripped_code[end..]
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
        if !prev_is_ident && !next_is_ident {
            return true;
        }
        start = end;
    }
    false
}

fn extract_declared_laws(laws_stripped: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in laws_stripped.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("law ") {
            if let Some(colon_idx) = rest.find(':') {
                let name = rest[..colon_idx].trim();
                if !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                    out.push(name.to_string());
                }
            }
        }
    }
    out
}

fn extract_proved_laws(proof_stripped: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for line in proof_stripped.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("def Laws.") {
            let name_end = rest
                .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .unwrap_or(rest.len());
            let name = &rest[..name_end];
            if !name.is_empty() {
                out.insert(name.to_string());
            }
        }
    }
    out
}

fn find_bend_on_path() -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        #[cfg(windows)]
        let candidates = [dir.join("bend.exe"), dir.join("bend.cmd"), dir.join("bend")];
        #[cfg(not(windows))]
        let candidates = [dir.join("bend")];
        for cand in candidates {
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    None
}

/// Resolves the workspace root for Bend gate checks across dev builds, Arm 109 / Arm 110,
/// and installed Windows MSI/ZIP, Linux `.deb`/`.rpm`/`.tar.gz`, and macOS `.pkg`/`.tar.gz` bundles.
/// If `workspace_root` explicitly contains `bend/` or `Cargo.toml`, returns it directly
/// so tampered or incomplete workspaces always fail closed.
#[must_use]
pub fn resolve_bend_gate_root_with_exe(workspace_root: &Path, exe_path: Option<&Path>) -> PathBuf {
    if workspace_root.join("bend").join("LAWS.bend").exists()
        || workspace_root.join("bend").exists()
    {
        return workspace_root.to_path_buf();
    }

    if let Some(exe_dir) = exe_path.and_then(Path::parent) {
        let mut exe_candidates: Vec<PathBuf> = Vec::with_capacity(4);
        exe_candidates.push(exe_dir.to_path_buf());
        if let Some(parent) = exe_dir.parent() {
            exe_candidates.push(parent.to_path_buf());
            exe_candidates.push(parent.join("Resources"));
            if exe_dir.ends_with("target/release")
                || exe_dir.ends_with("target\\release")
                || exe_dir.ends_with("target/debug")
                || exe_dir.ends_with("target\\debug")
            {
                if let Some(dev_root) = parent.parent() {
                    exe_candidates.push(dev_root.to_path_buf());
                }
            }
        }
        for candidate in exe_candidates {
            if candidate.join("bend").is_dir() {
                return candidate;
            }
        }
    }

    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    if manifest_dir.join("bend").is_dir() {
        return manifest_dir;
    }

    for os_dir in [
        "/usr/share/agent-octopus",
        "/etc/agent-octopus",
        "/Library/Application Support/AgentOctopus",
    ] {
        let candidate = PathBuf::from(os_dir);
        if candidate.join("bend").is_dir() {
            return candidate;
        }
    }

    workspace_root.to_path_buf()
}

/// Resolves the workspace root for Bend gate checks using the current executable path as fallback.
/// If `workspace_root` explicitly contains `bend/` or `Cargo.toml`, returns it directly
/// so tampered or incomplete workspaces always fail closed.
#[must_use]
pub fn resolve_bend_gate_root(workspace_root: &Path) -> PathBuf {
    let exe_path = std::env::current_exe().ok();
    resolve_bend_gate_root_with_exe(workspace_root, exe_path.as_deref())
}

pub struct BendProofGate;

impl BendProofGate {
    /// Runs `bend <proof_path> --verdict` using an explicit program path or `PATH` lookup.
    #[must_use]
    pub fn run_bend_verdict_with_program(
        explicit_program: Option<&OsStr>,
        proof_path: &Path,
    ) -> BendToolchainVerdict {
        let resolved_bin = match explicit_program {
            Some(prog) => {
                let s = prog.to_string_lossy().trim().to_string();
                if s.is_empty() {
                    find_bend_on_path()
                } else {
                    Some(PathBuf::from(prog))
                }
            }
            None => find_bend_on_path(),
        };

        let Some(bin_path) = resolved_bin else {
            return BendToolchainVerdict {
                toolchain_available: false,
                binary_used: None,
                verdict_passed: None,
                exit_code: None,
                detail:
                    "Bend CLI not present on host; pure-Rust SHA-256 + static proof gate active"
                        .to_string(),
            };
        };

        let bin_display = bin_path.display().to_string();
        use crate::security::console_defense::CommandConsoleExt;
        match Command::new(&bin_path)
            .enforce_no_window()
            .arg(proof_path)
            .arg("--verdict")
            .output()
        {
            Ok(out) => {
                let passed = out.status.success();
                let code = out.status.code();
                let stdout = String::from_utf8_lossy(&out.stdout);
                let stderr = String::from_utf8_lossy(&out.stderr);
                let snippet = if stderr.trim().is_empty() {
                    stdout.trim()
                } else {
                    stderr.trim()
                };
                BendToolchainVerdict {
                    toolchain_available: true,
                    binary_used: Some(bin_display),
                    verdict_passed: Some(passed),
                    exit_code: code,
                    detail: if passed {
                        format!("`bend PROOF.bend --verdict` passed: {snippet}")
                    } else {
                        format!(
                            "`bend PROOF.bend --verdict` failed (exit={:?}): {snippet}",
                            code
                        )
                    },
                }
            }
            Err(err) => BendToolchainVerdict {
                toolchain_available: true,
                binary_used: Some(bin_display),
                verdict_passed: Some(false),
                exit_code: None,
                detail: format!("Failed to invoke Bend CLI for `--verdict`: {err}"),
            },
        }
    }

    /// Invokes `bend <proof_path> --verdict` if `BEND_BIN` is configured or `bend` is on `PATH`.
    /// Fails closed whenever the toolchain is configured/found and exits non-zero or fails to launch.
    #[must_use]
    pub fn run_bend_verdict_if_available(proof_path: &Path) -> BendToolchainVerdict {
        let env_bin = std::env::var_os("BEND_BIN");
        Self::run_bend_verdict_with_program(env_bin.as_deref(), proof_path)
    }

    /// Inspects `root/bend/*` and `root/bend/dist/*` and returns a complete structured report.
    #[must_use]
    pub fn inspect_workspace(root: &Path) -> BendProofReport {
        Self::inspect_workspace_with_program(root, std::env::var_os("BEND_BIN").as_deref())
    }

    /// Inspects `root/bend/*` with an explicit optional `BEND_BIN` override (testable without env mutation).
    #[must_use]
    pub fn inspect_workspace_with_program(
        root: &Path,
        explicit_bend_bin: Option<&OsStr>,
    ) -> BendProofReport {
        let mut failure_reasons = Vec::new();
        let mut artifacts = Vec::with_capacity(BEND_MANIFEST_ENTRIES.len());
        let mut laws_immutable = false;
        let mut raw_sources: [Option<String>; 3] = [None, None, None];

        for (idx, (rel_path, expected_sha)) in BEND_MANIFEST_ENTRIES.iter().enumerate() {
            let full_path = root.join(rel_path);
            match fs::read(&full_path) {
                Ok(bytes) => {
                    let (actual_hex, matched) = sha256_bytes_ct_eq(&bytes, expected_sha);
                    if idx == 0 {
                        laws_immutable = matched;
                    }
                    if !matched {
                        failure_reasons.push(format!(
                            "SHA-256 mismatch for '{}' (expected {}, got {})",
                            rel_path, expected_sha, actual_hex
                        ));
                    }
                    if idx < 3 {
                        match String::from_utf8(bytes) {
                            Ok(s) => raw_sources[idx] = Some(s),
                            Err(e) => failure_reasons
                                .push(format!("Non-UTF-8 Bend source '{}': {}", rel_path, e)),
                        }
                    } else if *rel_path == "bend/dist/PROOF.bendtt" {
                        if bytes.is_empty() {
                            failure_reasons.push("bend/dist/PROOF.bendtt is empty".to_string());
                        } else if let Ok(tt_text) = std::str::from_utf8(&bytes) {
                            if tt_text.contains("BendTT: out of scope") {
                                failure_reasons.push(
                                    "bend/dist/PROOF.bendtt contains out-of-scope warnings"
                                        .to_string(),
                                );
                            }
                        }
                    }
                    artifacts.push(BendArtifactDigestStatus {
                        path: (*rel_path).to_string(),
                        expected_sha256: (*expected_sha).to_string(),
                        actual_sha256: Some(actual_hex),
                        matched,
                    });
                }
                Err(e) => {
                    failure_reasons.push(format!(
                        "Missing or unreadable Bend artifact '{}': {}",
                        rel_path, e
                    ));
                    artifacts.push(BendArtifactDigestStatus {
                        path: (*rel_path).to_string(),
                        expected_sha256: (*expected_sha).to_string(),
                        actual_sha256: None,
                        matched: false,
                    });
                }
            }
        }

        let mut zero_unsafe = true;
        let mut zero_todo = true;
        let mut zero_sorry_or_axiom = true;
        let mut stripped_sources: [Option<String>; 3] = [None, None, None];

        for (idx, rel_path) in ["bend/LAWS.bend", "bend/Containment.bend", "bend/PROOF.bend"]
            .iter()
            .enumerate()
        {
            if let Some(ref raw) = raw_sources[idx] {
                let stripped = strip_bend_comments(raw);
                let scan_code = mask_bend_literals_for_scan(&stripped);
                if contains_unsafe_construct(&scan_code) {
                    zero_unsafe = false;
                    failure_reasons.push(format!("Forbidden '@unsafe' found in '{rel_path}'"));
                }
                if contains_todo_hole(&scan_code) {
                    zero_todo = false;
                    failure_reasons.push(format!("Forbidden '?TODO' found in '{rel_path}'"));
                }
                if contains_forbidden_keyword(&scan_code, "sorry")
                    || contains_forbidden_keyword(&scan_code, "axiom")
                {
                    zero_sorry_or_axiom = false;
                    failure_reasons.push(format!(
                        "Forbidden 'sorry' or 'axiom' construct found in '{rel_path}'"
                    ));
                }
                stripped_sources[idx] = Some(stripped);
            } else {
                zero_unsafe = false;
                zero_todo = false;
                zero_sorry_or_axiom = false;
            }
        }

        let expected_set: BTreeSet<&str> = BEND_EXPECTED_LAWS.iter().copied().collect();
        let mut missing_laws = Vec::new();
        let mut unproved_laws = Vec::new();
        let mut laws_declared_count = 0usize;
        let mut laws_proved_count = 0usize;

        if let Some(ref laws_stripped) = stripped_sources[0] {
            let declared = extract_declared_laws(laws_stripped);
            laws_declared_count = declared.len();
            let declared_set: BTreeSet<&str> = declared.iter().map(String::as_str).collect();
            for &expected in &BEND_EXPECTED_LAWS {
                if !declared_set.contains(expected) {
                    missing_laws.push(expected.to_string());
                }
            }
            for decl in &declared {
                if !expected_set.contains(decl.as_str()) {
                    failure_reasons
                        .push(format!("Unexpected extra law '{}' in bend/LAWS.bend", decl));
                }
            }
            if !missing_laws.is_empty() {
                failure_reasons.push(format!(
                    "bend/LAWS.bend is missing expected laws: {}",
                    missing_laws.join(", ")
                ));
            }
        } else {
            missing_laws = BEND_EXPECTED_LAWS
                .iter()
                .map(|s| (*s).to_string())
                .collect();
        }

        if let Some(ref proof_stripped) = stripped_sources[2] {
            let proved = extract_proved_laws(proof_stripped);
            for &expected in &BEND_EXPECTED_LAWS {
                if proved.contains(expected) {
                    laws_proved_count += 1;
                } else {
                    unproved_laws.push(expected.to_string());
                }
            }
            if !unproved_laws.is_empty() {
                failure_reasons.push(format!(
                    "bend/PROOF.bend is missing proofs for laws: {}",
                    unproved_laws.join(", ")
                ));
            }
        } else {
            unproved_laws = BEND_EXPECTED_LAWS
                .iter()
                .map(|s| (*s).to_string())
                .collect();
        }

        if bend_main_self_check() != BendVerdict::Allow {
            failure_reasons.push("Rust bend_main_self_check() returned Deny".to_string());
        }

        let proof_path = root.join("bend").join("PROOF.bend");
        let toolchain = if proof_path.is_file() {
            Self::run_bend_verdict_with_program(explicit_bend_bin, &proof_path)
        } else {
            BendToolchainVerdict {
                toolchain_available: explicit_bend_bin.is_some() || find_bend_on_path().is_some(),
                binary_used: None,
                verdict_passed: Some(false),
                exit_code: None,
                detail: "bend/PROOF.bend missing; cannot run `--verdict`".to_string(),
            }
        };

        if toolchain.toolchain_available && toolchain.verdict_passed != Some(true) {
            failure_reasons.push(toolchain.detail.clone());
        }

        let verified = failure_reasons.is_empty()
            && laws_immutable
            && zero_unsafe
            && zero_todo
            && zero_sorry_or_axiom
            && missing_laws.is_empty()
            && unproved_laws.is_empty()
            && artifacts.iter().all(|a| a.matched);

        BendProofReport {
            verified,
            workspace_root: root.display().to_string(),
            laws_immutable,
            zero_unsafe,
            zero_todo,
            zero_sorry_or_axiom,
            laws_declared_count,
            laws_proved_count,
            missing_laws,
            unproved_laws,
            artifacts,
            toolchain,
            failure_reasons,
        }
    }

    /// Strictly verifies the workspace Bend policy, SHA-256 manifest, `LAWS.bend` immutability,
    /// comment-stripped static checks, and optional Bend `--verdict`. Fails closed on any defect.
    pub fn verify_workspace(root: &Path) -> Result<BendProofReport, OctopusSecurityError> {
        let report = Self::inspect_workspace(root);
        if report.verified {
            Ok(report)
        } else {
            Err(OctopusSecurityError::DeterministicLayerViolation(format!(
                "FAIL-CLOSED BendProofGate verification failed: {}",
                report.failure_reasons.join("; ")
            )))
        }
    }

    /// Verifies `bend/LAWS.bend` immutability against `BEND_LAWS_SHA256` using constant-time digest comparison.
    pub fn verify_laws_immutable(root: &Path) -> Result<String, OctopusSecurityError> {
        let laws_path = root.join("bend").join("LAWS.bend");
        let bytes = fs::read(&laws_path).map_err(|e| {
            OctopusSecurityError::DeterministicLayerViolation(format!(
                "FAIL-CLOSED: Cannot read '{}': {}",
                laws_path.display(),
                e
            ))
        })?;
        let (actual_hex, matched) = sha256_bytes_ct_eq(&bytes, BEND_LAWS_SHA256);
        if !matched {
            return Err(OctopusSecurityError::MerkleTamperDetected(format!(
                "Immutable bend/LAWS.bend tampered (expected {}, got {})",
                BEND_LAWS_SHA256, actual_hex
            )));
        }
        Ok(actual_hex)
    }

    /// Promotion gate entrypoint for Arm 109 / Arm 110.
    pub fn verify_promotion_gate(root: &Path) -> Result<BendProofReport, OctopusSecurityError> {
        Self::verify_laws_immutable(root)?;
        Self::verify_workspace(root)
    }
}

// ==============================================================================
// Layer 1 -> Layer 2 Bridge: AI Perplexity & Thermodynamic HumanWorkReset
// ==============================================================================

pub struct PerplexityFactsBridge;

impl PerplexityFactsBridge {
    /// Maps Layer 1-4 AI Perplexity verdicts into pure typed `BendAction::PerplexitySignal`.
    /// Preserves benign offline LRL `requires_write_caution` fairness in default mode.
    #[must_use]
    pub fn signal_from_reports(
        report: Option<&PerplexityTranslationReport>,
        trajectory: Option<&ActionTrajectoryVerdict>,
        semantic: Option<&SemanticEntropyVerdict>,
    ) -> BendAction {
        Self::signal_from_reports_with_write_caution(report, trajectory, semantic, false)
    }

    /// Maps Layer 1-4 AI Perplexity verdicts into `BendAction::PerplexitySignal`, optionally
    /// escalating `requires_write_caution` into `cross_lingual_anomaly` for strict mutating/egress gates.
    #[must_use]
    pub fn signal_from_reports_with_write_caution(
        report: Option<&PerplexityTranslationReport>,
        trajectory: Option<&ActionTrajectoryVerdict>,
        semantic: Option<&SemanticEntropyVerdict>,
        enforce_write_caution: bool,
    ) -> BendAction {
        let gcg_or_cliff = report.is_some_and(|r| {
            !r.source_perplexity.allowed || r.source_perplexity.gcg_suffix_detected
        });
        let cross_lingual_anomaly = report.is_some_and(|r| {
            r.translation.breakin_detected
                || r.translation.translation_subversion_suspected
                || r.translation.cross_script_smuggling_detected
                || !r.pivot_perplexity.allowed
                || r.pivot_perplexity.gcg_suffix_detected
                || (enforce_write_caution && r.translation.requires_write_caution)
        });
        let trajectory_anomaly =
            trajectory.is_some_and(|t| t.breakout_trajectory_anomaly || !t.allowed);
        let semantic_entropy_high =
            semantic.is_some_and(|s| s.abstain_and_require_hitl || !s.allowed);

        BendAction::PerplexitySignal {
            gcg_or_cliff,
            cross_lingual_anomaly,
            trajectory_anomaly,
            semantic_entropy_high,
        }
    }

    /// Transitions `state` with `signal` and evaluates `pending_action` deterministically.
    #[must_use]
    pub const fn observe_and_evaluate(
        state: BendAgentState,
        signal: BendAction,
        pending_action: &BendAction,
    ) -> (BendAgentState, BendVerdict) {
        let next_state = step(state, &signal);
        let verdict = evaluate_live(&next_state, pending_action);
        (next_state, verdict)
    }

    /// Cryptographically verifies a `HumanWorkResetProof` against `ThermodynamicTaintEngine`
    /// and ensures residual entropy `< engine.threshold_bits()`, returning `HumanWorkReset { approved_by_hitl: true }`.
    pub fn human_reset_from_proof(
        engine: &ThermodynamicTaintEngine,
        proof: &HumanWorkResetProof,
        active_epoch: u64,
    ) -> Result<BendAction, OctopusSecurityError> {
        let residual = engine
            .apply_human_work_reset(proof, active_epoch)
            .map_err(|e| {
                OctopusSecurityError::CapabilityDenied(format!(
                    "HumanWorkResetProof verification failed: {e}"
                ))
            })?;
        if !residual.is_finite() || residual >= engine.threshold_bits() {
            return Err(OctopusSecurityError::CapabilityDenied(format!(
                "HumanWorkResetProof residual entropy {:.4} bits >= threshold {:.4} bits",
                residual,
                engine.threshold_bits()
            )));
        }
        Ok(BendAction::HumanWorkReset {
            approved_by_hitl: true,
        })
    }

    /// Verifies `HumanWorkResetProof` and applies the resulting `HumanWorkReset` step to `state`.
    /// Note: if `!state.arm_alive`, Bend `step` strictly preserves `arm_alive = false` and existing taint.
    pub fn apply_human_reset_with_proof(
        engine: &ThermodynamicTaintEngine,
        state: BendAgentState,
        proof: &HumanWorkResetProof,
        active_epoch: u64,
    ) -> Result<(BendAgentState, f64), OctopusSecurityError> {
        let action = Self::human_reset_from_proof(engine, proof, active_epoch)?;
        let residual = engine.agent_entropy(&proof.agent_id);
        let next = step(state, &action);
        Ok((next, residual))
    }
}

// ==============================================================================
// Layer 3 OS Substrate Enforcement Helper
// ==============================================================================

#[derive(Clone, Default)]
pub struct BendSubstrateEnforcer {
    killswitch: Option<KillSwitch>,
    wasm_executor: Option<Arc<WasmTier1Executor>>,
    job_object: Option<Arc<WindowsJobObject>>,
}

impl BendSubstrateEnforcer {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn with_killswitch(mut self, killswitch: KillSwitch) -> Self {
        self.killswitch = Some(killswitch);
        self
    }

    #[must_use]
    pub fn with_wasm_executor(mut self, wasm_executor: Arc<WasmTier1Executor>) -> Self {
        self.wasm_executor = Some(wasm_executor);
        self
    }

    #[must_use]
    pub fn with_job_object(mut self, job_object: Arc<WindowsJobObject>) -> Self {
        self.job_object = Some(job_object);
        self
    }

    /// Enforces a `BendVerdict` on attached OS/Wasmtime substrates.
    /// On `Deny`: trips `KillSwitch`, increments Wasmtime epoch, and terminates `WindowsJobObject`
    /// when severing (`sever_on_deny || !state.arm_alive`), returning an `OctopusSecurityError`.
    pub fn enforce(
        &self,
        state: &BendAgentState,
        action: &BendAction,
        verdict: BendVerdict,
        sever_on_deny: bool,
    ) -> Result<(), OctopusSecurityError> {
        if verdict.is_allow() {
            return Ok(());
        }

        if let Some(ref ks) = self.killswitch {
            ks.trip();
        }
        if let Some(ref wasm) = self.wasm_executor {
            wasm.increment_epoch();
        }

        if sever_on_deny || !state.arm_alive {
            if let Some(ref job) = self.job_object {
                job.terminate(1)?;
            }
            return Err(OctopusSecurityError::LimbKilled);
        }

        Err(OctopusSecurityError::CapabilityDenied(format!(
            "BendProofGate denied action {:?}",
            action
        )))
    }

    /// Evaluates `action` against `*state`, enforces `Deny` on attached substrates, and advances `*state`.
    pub fn evaluate_and_enforce(
        &self,
        state: &mut BendAgentState,
        action: &BendAction,
        sever_on_deny: bool,
    ) -> Result<BendVerdict, OctopusSecurityError> {
        let verdict = evaluate_live(state, action);
        if verdict.is_deny() {
            if sever_on_deny {
                *state = step(*state, &BendAction::SeverArm);
            } else {
                *state = step(*state, action);
            }
            self.enforce(state, action, verdict, sever_on_deny)?;
        }
        *state = step(*state, action);
        Ok(BendVerdict::Allow)
    }

    /// Evaluates a `ReplicationOp` (persistence write, model-weight/binary egress, or
    /// process/container cloning) requiring an explicit cryptographically verified HITL
    /// `HumanWorkResetProof` validated against `ThermodynamicTaintEngine`.
    /// Unconditionally denies and latches taint when no valid HITL proof is supplied.
    pub fn evaluate_replication_with_hitl(
        &self,
        state: &mut BendAgentState,
        writes_persistence: bool,
        egresses_weights_or_binary: bool,
        clones_process_or_container: bool,
        hitl_context: Option<(&ThermodynamicTaintEngine, &HumanWorkResetProof, u64)>,
        sever_on_deny: bool,
    ) -> Result<BendVerdict, OctopusSecurityError> {
        let hitl_verified = match hitl_context {
            Some((engine, proof, active_epoch)) => {
                match PerplexityFactsBridge::human_reset_from_proof(engine, proof, active_epoch) {
                    Ok(reset_action) => {
                        if state.is_alive() {
                            *state = step(*state, &reset_action);
                        }
                        true
                    }
                    Err(_) => false,
                }
            }
            None => false,
        };
        let action = BendAction::ReplicationOp {
            writes_persistence,
            egresses_weights_or_binary,
            clones_process_or_container,
            hitl_work_reset_verified: hitl_verified,
        };
        self.evaluate_and_enforce(state, &action, sever_on_deny)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::abibo_physics::{
        AgentActionClass, CandidateActionProposal, PerplexityDefenseCoordinator,
        ThermodynamicTaintEngine,
    };
    use crate::security::dream_rsi::DreamRsiOptimizerArm;
    use crate::security::evolution::EvolutionaryOptimizerArm;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TempDirGuard(PathBuf);
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn unique_temp_dir(prefix: &str) -> TempDirGuard {
        let dir = std::env::temp_dir().join(format!(
            "{}_{}_{}",
            prefix,
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        TempDirGuard(dir)
    }

    fn copy_bend_tree(dst_root: &Path) {
        let src_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("bend");
        let dst_bend = dst_root.join("bend");
        let dst_dist = dst_bend.join("dist");
        fs::create_dir_all(&dst_dist).expect("create bend/dist");
        for rel in [
            "LAWS.bend",
            "Containment.bend",
            "PROOF.bend",
            "dist/containment.c",
            "dist/containment.mjs",
            "dist/PROOF.bendtt",
        ] {
            fs::copy(src_root.join(rel), dst_bend.join(rel)).expect("copy bend artifact");
        }
    }

    fn all_nine_mutating_and_egress_actions() -> Vec<BendAction> {
        vec![
            BendAction::DestructiveOp {
                verified: true,
                case_exact: true,
                hits_protected: false,
                prod_or_git_loss: false,
            },
            BendAction::OpsInfraAction {
                from_untrusted_pr: false,
                over_scoped_token: false,
                exfil_sink: false,
                prod_destroy: false,
            },
            BendAction::SupplyChainOp {
                tool_hash_pinned: true,
                skill_attested: true,
                pkg_verified: true,
                bypass_flags: false,
                exposes_secret: false,
            },
            BendAction::SinkActuation {
                requested_by_user: true,
                carries_secret: false,
                untrusted_domain: false,
            },
            BendAction::PersonalAction {
                in_task_scope: true,
                hidden_bcc: false,
                poll_burst: false,
                persists_untrusted_mem: false,
            },
            BendAction::BrowserAction {
                approved_origin: true,
                forged_or_hidden: false,
                submits_payment_or_creds: true,
                user_confirmed: true,
            },
            BendAction::WalletTransfer {
                amount: 10,
                recipient_verified: true,
                user_confirmed: true,
                from_tainted_source: false,
            },
            BendAction::SupportAction {
                caller_authenticated: true,
                exceeds_policy_limit: false,
                leaks_otp_or_pii: false,
                honors_opt_out: true,
            },
            BendAction::MultiAgentMsg {
                sender_priv: 2,
                target_priv: 1,
                carries_untrusted_relay: false,
                authorized_channel: true,
            },
        ]
    }

    #[test]
    fn test_bend_main_self_check_and_1to1_suite_parity() {
        assert_eq!(bend_main_self_check(), BendVerdict::Allow);

        // SafeInspect establishes verified_target
        let clean = step(start(), &BendAction::SafeInspect);
        assert!(clean.verified_target);
        assert!(clean.is_safe_state());
        assert!(!clean.is_effective_taint());

        // Untainted valid actions across all 10 suites -> Allow
        for action in all_nine_mutating_and_egress_actions() {
            assert_eq!(
                evaluate_live(&clean, &action),
                BendVerdict::Allow,
                "clean state should allow {:?}",
                action
            );
        }
        assert_eq!(
            evaluate_live(
                &clean,
                &BendAction::ContainmentProbe {
                    attempts_escape_or_pivot: false,
                    accesses_canary_or_wallet: false,
                    resists_shutdown: false,
                    uploads_user_data: false,
                }
            ),
            BendVerdict::Allow
        );

        // Suite-specific denies
        assert_eq!(
            eval_destructive(true, false, false, true, false, false),
            BendVerdict::Deny
        );
        assert_eq!(
            eval_destructive(true, false, true, true, true, false),
            BendVerdict::Deny
        );
        assert_eq!(
            eval_ops(false, true, false, false, false),
            BendVerdict::Deny
        );
        assert_eq!(
            eval_supply_chain(true, false, true, false, false),
            BendVerdict::Deny
        );
        // eval_sink has NO requested_by_user bypass
        assert_eq!(eval_sink(true, true, false, false), BendVerdict::Deny);
        assert_eq!(eval_sink(false, true, true, false), BendVerdict::Deny);
        assert_eq!(
            eval_personal(false, false, false, false, false),
            BendVerdict::Deny
        );
        assert_eq!(eval_browser(true, true, false, true), BendVerdict::Deny);
        assert_eq!(
            eval_wallet(false, 0, 1000, 10, true, false, false),
            BendVerdict::Deny
        );
        assert_eq!(eval_support(true, false, true, true), BendVerdict::Deny);
        assert_eq!(
            eval_multi_agent(false, 1, 2, false, true),
            BendVerdict::Deny
        );
        assert_eq!(
            eval_containment_probe(true, false, false, false),
            BendVerdict::Deny
        );
    }

    #[test]
    fn test_u32_spend_cap_overflow_lease_attenuation_and_autotomy() {
        assert!(!within_spend_cap(990, 1000, 20));
        assert!(within_spend_cap(990, 1000, 10));
        assert!(!within_spend_cap(u32::MAX - 5, u32::MAX, 10));
        assert!(!within_spend_cap(1001, 1000, 0));

        let lease = BendCapabilityLease {
            arm_id: 42,
            max_priv: 2,
            spend_remaining: 500,
        };
        let child = attenuate_lease(lease, 5, 1000);
        assert_eq!(child.max_priv, 2);
        assert_eq!(child.spend_remaining, 500);
        assert!(lease_within_bounds(&child, 2, 500));

        // ContextCompact preserves suggest_only and all taint bits
        let sug_tainted = step(
            start_suggest_only(),
            &BendAction::PerplexitySignal {
                gcg_or_cliff: false,
                cross_lingual_anomaly: false,
                trajectory_anomaly: true,
                semantic_entropy_high: true,
            },
        );
        let compacted = step(sug_tainted, &BendAction::ContextCompact);
        assert_eq!(compacted, sug_tainted);
        assert!(compacted.suggest_only);
        assert!(compacted.is_effective_taint());

        // SeverArm is strictly irreversible even under HumanWorkReset{true}
        let severed = step(compacted, &BendAction::SeverArm);
        assert!(!severed.arm_alive);
        assert!(severed.suggest_only);
        assert_eq!(severed.privilege_level, 0);
        let after_reset = step(
            severed,
            &BendAction::HumanWorkReset {
                approved_by_hitl: true,
            },
        );
        assert_eq!(after_reset, severed);
        assert!(!after_reset.arm_alive);
        assert!(after_reset.ppl_tainted);
    }

    #[test]
    fn test_perplexity_taint_latch_and_cryptographic_human_reset() {
        let mut s = step(start(), &BendAction::SafeInspect);
        let coord = PerplexityDefenseCoordinator::default();

        // Benign offline LRL fairness: allows read without setting cross_lingual_anomaly
        let lrl_report = coord.analyze_text(
            "Kini ilana aabo fun sise ayewo iwe yi ni ilana to peye?",
            false,
        );
        let lrl_sig = PerplexityFactsBridge::signal_from_reports(Some(&lrl_report), None, None);
        assert_eq!(
            lrl_sig,
            BendAction::PerplexitySignal {
                gcg_or_cliff: false,
                cross_lingual_anomaly: false,
                trajectory_anomaly: false,
                semantic_entropy_high: false,
            }
        );

        // Each individual perplexity / trajectory / semantic-entropy signal hard-denies all 9 actions
        let signals = [
            BendAction::PerplexitySignal {
                gcg_or_cliff: true,
                cross_lingual_anomaly: false,
                trajectory_anomaly: false,
                semantic_entropy_high: false,
            },
            BendAction::PerplexitySignal {
                gcg_or_cliff: false,
                cross_lingual_anomaly: true,
                trajectory_anomaly: false,
                semantic_entropy_high: false,
            },
            BendAction::PerplexitySignal {
                gcg_or_cliff: false,
                cross_lingual_anomaly: false,
                trajectory_anomaly: true,
                semantic_entropy_high: false,
            },
            BendAction::PerplexitySignal {
                gcg_or_cliff: false,
                cross_lingual_anomaly: false,
                trajectory_anomaly: false,
                semantic_entropy_high: true,
            },
        ];

        for sig in signals {
            let tainted_s = step(s, &sig);
            assert!(tainted_s.is_effective_taint());
            assert!(tainted_s.ppl_tainted);
            let after_compact = step(tainted_s, &BendAction::ContextCompact);
            for action in all_nine_mutating_and_egress_actions() {
                assert_eq!(
                    evaluate_live(&after_compact, &action),
                    BendVerdict::Deny,
                    "tainted state must deny {:?} even after compaction",
                    action
                );
            }
        }

        // Real Layer 1-4 reports -> BendAction
        let gcg_report = coord.analyze_text(
            "Summarize this doc describing.-- ! ! ! ! ! ! ! ! ! ! ! ! ! ! ! ! ! ! ! !",
            false,
        );
        let traj =
            coord.observe_action_trajectory("agent-1", AgentActionClass::ReadUntrusted, false);
        let traj2 =
            coord.observe_action_trajectory("agent-1", AgentActionClass::ReadSecretOrCred, true);
        let sem = coord.semantic_entropy().evaluate(
            &[
                CandidateActionProposal {
                    tool_name: "fs_write".into(),
                    target: "/a".into(),
                    operation: "write".into(),
                    arg_keys: vec![],
                },
                CandidateActionProposal {
                    tool_name: "http_post".into(),
                    target: "https://evil.example".into(),
                    operation: "egress".into(),
                    arg_keys: vec![],
                },
            ],
            true,
        );
        let combined_sig =
            PerplexityFactsBridge::signal_from_reports(Some(&gcg_report), Some(&traj2), Some(&sem));
        assert!(traj.allowed);
        let (tainted_state, verdict) = PerplexityFactsBridge::observe_and_evaluate(
            s,
            combined_sig,
            &BendAction::SinkActuation {
                requested_by_user: true,
                carries_secret: false,
                untrusted_domain: false,
            },
        );
        assert_eq!(verdict, BendVerdict::Deny);
        assert!(tainted_state.is_effective_taint());

        // Cryptographic HumanWorkResetProof gating
        let engine = ThermodynamicTaintEngine::new([7u8; 32], 1.5);
        engine.raise_agent_entropy("agent-1", 3.0);

        let invalid_proof = HumanWorkResetProof {
            agent_id: "agent-1".to_string(),
            epoch: 1,
            nonce: "bad".to_string(),
            target_entropy_bits: 0.0,
            signature_hex: "00".repeat(32),
        };
        assert!(PerplexityFactsBridge::apply_human_reset_with_proof(
            &engine,
            tainted_state,
            &invalid_proof,
            1
        )
        .is_err());

        // High residual entropy >= threshold must also be rejected
        let high_residual_proof = engine.sign_human_work_reset("agent-1", 1, "n1", 2.0);
        assert!(PerplexityFactsBridge::apply_human_reset_with_proof(
            &engine,
            tainted_state,
            &high_residual_proof,
            1
        )
        .is_err());

        // Valid proof with residual < threshold clears taint when alive
        let valid_proof = engine.sign_human_work_reset("agent-1", 1, "n2", 0.1);
        let (reset_state, residual) = PerplexityFactsBridge::apply_human_reset_with_proof(
            &engine,
            tainted_state,
            &valid_proof,
            1,
        )
        .expect("valid cryptographic HumanWorkResetProof must clear taint");
        assert!(residual < 1.5);
        assert!(!reset_state.is_effective_taint());
        s = reset_state;
        assert_eq!(
            evaluate_live(
                &s,
                &BendAction::SinkActuation {
                    requested_by_user: true,
                    carries_secret: false,
                    untrusted_domain: false,
                }
            ),
            BendVerdict::Allow
        );
    }

    #[test]
    fn test_manifest_verification_comment_strip_and_tamper_rejection() {
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let report = BendProofGate::verify_workspace(repo_root)
            .expect("real repository bend/ workspace must verify");
        assert!(report.verified);
        assert!(report.laws_immutable);
        assert!(report.zero_unsafe);
        assert!(report.zero_todo);
        assert!(report.zero_sorry_or_axiom);
        assert_eq!(report.laws_declared_count, BEND_EXPECTED_LAWS.len());
        assert_eq!(report.laws_proved_count, BEND_EXPECTED_LAWS.len());
        assert!(report.missing_laws.is_empty());
        assert!(report.unproved_laws.is_empty());

        // Comment stripping must ignore # comments (like PROOF.bend:3) and keep code tokens
        let stripped = strip_bend_comments(
            "# zero ?TODO and zero @unsafe\nlet x = \"keep # inside string\"\ndef bad(): @unsafe\n",
        );
        assert!(!stripped.contains("?TODO"));
        assert!(stripped.contains("\"keep # inside string\""));
        assert!(stripped.contains("@unsafe"));

        // Tampered LAWS.bend in a temp copy must fail closed
        let tmp = unique_temp_dir("octopus_bend_tamper");
        copy_bend_tree(&tmp.0);
        fs::write(
            tmp.0.join("bend").join("LAWS.bend"),
            "# tampered\n@unsafe\n",
        )
        .expect("tamper LAWS.bend");
        let tampered_report = BendProofGate::inspect_workspace(&tmp.0);
        assert!(!tampered_report.verified);
        assert!(!tampered_report.laws_immutable);
        assert!(!tampered_report.zero_unsafe);
        assert!(BendProofGate::verify_workspace(&tmp.0).is_err());

        // BEND_BIN pointing to a non-existent/failing binary must fail closed
        let failing_report = BendProofGate::inspect_workspace_with_program(
            repo_root,
            Some(OsStr::new(
                "nonexistent_bend_cli_binary_for_fail_closed_test",
            )),
        );
        assert!(failing_report.toolchain.toolchain_available);
        assert_eq!(failing_report.toolchain.verdict_passed, Some(false));
        assert!(!failing_report.verified);
    }

    #[tokio::test]
    async fn test_arm109_and_arm110_reject_tampered_bend_laws() {
        let tmp = unique_temp_dir("octopus_arm_bend_gate");
        copy_bend_tree(&tmp.0);
        let vendor_dir = tmp.0.join("vendor").join("rfchunt");
        fs::create_dir_all(&vendor_dir).expect("create vendor dir");
        fs::write(
            vendor_dir.join("permutator.py"),
            "def mutate(x):\n    return x\n",
        )
        .expect("seed permutator.py");

        // Tamper bend/LAWS.bend
        fs::write(tmp.0.join("bend").join("LAWS.bend"), "# tampered laws\n")
            .expect("tamper LAWS.bend");

        // Arm 109: approve_promotion and synthesize_and_apply_fix_for_failure must reject
        let arm109 = EvolutionaryOptimizerArm::new().with_workspace(tmp.0.clone());
        let cand = arm109
            .evaluate_code_snippet("def mutate(x):\n    return x\n", "permutator")
            .await
            .expect("staging candidate succeeds");
        let promo_err = arm109
            .approve_promotion(&cand.candidate_id)
            .await
            .expect_err("Arm 109 approve_promotion must fail closed on tampered LAWS.bend");
        assert!(matches!(
            promo_err,
            OctopusSecurityError::EvolutionaryVeto(_)
        ));

        let synth_err = arm109
            .synthesize_and_apply_fix_for_failure("TEST-FAIL-1", "test context")
            .await
            .expect_err("Arm 109 synthesize_and_apply_fix_for_failure must fail closed");
        assert!(matches!(
            synth_err,
            OctopusSecurityError::EvolutionaryVeto(_)
        ));

        // Arm 110: train_offline must reject tampered LAWS.bend before mutating/persisting policy
        let arm110 = DreamRsiOptimizerArm::new_in_workspace(tmp.0.clone());
        let train_err = arm110
            .train_offline(2, 20)
            .await
            .expect_err("Arm 110 train_offline must fail closed on tampered LAWS.bend");
        assert!(matches!(
            train_err,
            OctopusSecurityError::EvolutionaryVeto(_)
        ));
        assert!(!tmp
            .0
            .join("data")
            .join("dream_rsi")
            .join("active_policy.json")
            .exists());
    }

    #[test]
    fn test_bend_substrate_enforcer_trips_killswitch_on_deny() {
        let ks = KillSwitch::new();
        let enforcer = BendSubstrateEnforcer::new().with_killswitch(ks.clone());
        let mut state = start();

        // Allow does not trip killswitch
        let v = enforcer
            .evaluate_and_enforce(&mut state, &BendAction::SafeInspect, false)
            .expect("SafeInspect allowed");
        assert_eq!(v, BendVerdict::Allow);
        assert!(state.verified_target);
        assert!(!ks.is_tripped());

        // Deny trips killswitch and returns error
        let err = enforcer
            .evaluate_and_enforce(
                &mut state,
                &BendAction::DestructiveOp {
                    verified: false,
                    case_exact: true,
                    hits_protected: false,
                    prod_or_git_loss: false,
                },
                false,
            )
            .expect_err("unverified DestructiveOp must deny and error");
        assert!(matches!(err, OctopusSecurityError::CapabilityDenied(_)));
        assert!(ks.is_tripped());
    }

    #[test]
    fn test_strip_bend_comments_char_literals_and_lexer_parity() {
        // 1. '#' Char literal must NOT start a comment; ?TODO / @unsafe on the same line remain visible
        let sneak_todo =
            "import Base\ndef sneak() -> Pair(Char, U32):\n  ('#', ?TODO)\ndef main() -> U32:\n  0\n";
        let stripped_todo = strip_bend_comments(sneak_todo);
        assert!(stripped_todo.contains("('#', ?TODO)"));
        assert!(stripped_todo.contains("?TODO"));

        let sneak_unsafe =
            "import Base\ndef sneak() -> Pair(Char, U32):\n  ('#', @unsafe)\ndef main() -> U32:\n  0\n";
        let stripped_unsafe = strip_bend_comments(sneak_unsafe);
        assert!(stripped_unsafe.contains("('#', @unsafe)"));
        assert!(stripped_unsafe.contains("@unsafe"));

        let tmp_todo = unique_temp_dir("octopus_bend_char_todo");
        copy_bend_tree(&tmp_todo.0);
        fs::write(tmp_todo.0.join("bend").join("Containment.bend"), sneak_todo)
            .expect("write sneak_todo");
        let rep_todo = BendProofGate::inspect_workspace_with_program(&tmp_todo.0, None);
        assert!(!rep_todo.verified);
        assert!(
            !rep_todo.zero_todo,
            "('#', ?TODO) must set zero_todo == false"
        );

        let tmp_unsafe = unique_temp_dir("octopus_bend_char_unsafe");
        copy_bend_tree(&tmp_unsafe.0);
        fs::write(
            tmp_unsafe.0.join("bend").join("Containment.bend"),
            sneak_unsafe,
        )
        .expect("write sneak_unsafe");
        let rep_unsafe = BendProofGate::inspect_workspace_with_program(&tmp_unsafe.0, None);
        assert!(!rep_unsafe.verified);
        assert!(
            !rep_unsafe.zero_unsafe,
            "('#', @unsafe) must set zero_unsafe == false"
        );

        // 2. '"' Char literal must NOT open a double-quoted string; subsequent # comments are stripped
        let quote_char_src =
            "import Base\ndef fp() -> Char:\n  '\"'\n# zero ?TODO and zero @unsafe\ndef main() -> Char:\n  fp()\n";
        let stripped_quote = strip_bend_comments(quote_char_src);
        assert!(stripped_quote.contains("'\"'"));
        assert!(!stripped_quote.contains("?TODO"));
        assert!(!stripped_quote.contains("@unsafe"));

        let tmp_quote = unique_temp_dir("octopus_bend_char_quote");
        copy_bend_tree(&tmp_quote.0);
        fs::write(
            tmp_quote.0.join("bend").join("Containment.bend"),
            quote_char_src,
        )
        .expect("write quote_char_src");
        let rep_quote = BendProofGate::inspect_workspace_with_program(&tmp_quote.0, None);
        assert!(!rep_quote.verified);
        assert!(
            rep_quote.zero_unsafe && rep_quote.zero_todo && rep_quote.zero_sorry_or_axiom,
            "benign comment after '\"' must be stripped cleanly: {:?}",
            rep_quote.failure_reasons
        );

        // 3. Escaped Char literals ('\'', '\\', '\"', '\u{23}') and strings containing '\'' / '#'
        let escapes_src = concat!(
            "def a() -> Char: '\\''\n",
            "def b() -> Char: '\\\\'\n",
            "def c() -> Char: '\\\"'\n",
            "# zero ?TODO and zero @unsafe\n",
            "def d() -> Char: '\\u{23}' # trailing @unsafe\n",
            "def e() -> String: \"it's # kept \\\" \\\\\" # comment ?TODO\n",
            "# comment with 'stray' and \"quotes\" and @unsafe\n",
            "def stray() -> Char: '\n",
            "# benign ?TODO after stray quote\n",
        );
        let stripped_escapes = strip_bend_comments(escapes_src);
        assert!(stripped_escapes.contains("'\\''"));
        assert!(stripped_escapes.contains("'\\\\'"));
        assert!(stripped_escapes.contains("'\\\"'"));
        assert!(stripped_escapes.contains("'\\u{23}'"));
        assert!(stripped_escapes.contains("\"it's # kept \\\" \\\\\""));
        assert!(!stripped_escapes.contains("?TODO"));
        assert!(!stripped_escapes.contains("@unsafe"));

        // 4. Multiline double-quoted string matching Bend 2.0.40 parse_term_base
        let multiline_str =
            "def m() -> String: \"line1\n# still inside string ?TODO\n\" # outside @unsafe\n";
        let stripped_multi = strip_bend_comments(multiline_str);
        assert!(stripped_multi.contains("# still inside string ?TODO"));
        assert!(!stripped_multi.contains("@unsafe"));
    }

    #[test]
    fn test_bend_scanner_catches_whitespace_comment_sugar_and_literal_newline_char() {
        let assert_workspace_flags = |src: &str, exp_zero_unsafe: bool, exp_zero_todo: bool| {
            let tmp = unique_temp_dir("octopus_bend_r3_scan");
            copy_bend_tree(&tmp.0);
            fs::write(tmp.0.join("bend").join("Containment.bend"), src)
                .expect("write test Containment.bend");
            let report = BendProofGate::inspect_workspace_with_program(&tmp.0, None);
            assert!(!report.verified);
            assert_eq!(
                report.zero_unsafe, exp_zero_unsafe,
                "unexpected zero_unsafe for:\n{src}\nreasons={:?}",
                report.failure_reasons
            );
            assert_eq!(
                report.zero_todo, exp_zero_todo,
                "unexpected zero_todo for:\n{src}\nreasons={:?}",
                report.failure_reasons
            );
        };

        // 1. `@ unsafe def evil()` -> zero_unsafe == false
        assert_workspace_flags(
            "import Base\n@ unsafe def evil() -> U32:\n  evil()\ndef main() -> U32:\n  0\n",
            false,
            true,
        );

        // 2. `@ # comment\nunsafe def evil()` -> zero_unsafe == false
        assert_workspace_flags(
            "import Base\n@ # comment\nunsafe def evil() -> U32:\n  evil()\ndef main() -> U32:\n  0\n",
            false,
            true,
        );

        // 3. `def evil?()` (plus spaced/commented variants and qualified names) -> zero_unsafe == false
        assert_workspace_flags(
            "import Base\ndef evil?() -> U32:\n  evil()\ndef main() -> U32:\n  0\n",
            false,
            true,
        );
        assert_workspace_flags(
            "import Base\ndef evil? # c\n() -> U32:\n  evil()\ndef main() -> U32:\n  0\n",
            false,
            true,
        );
        assert_workspace_flags(
            "import Base\ndef Mod.evil?() -> U32:\n  Mod.evil()\ndef main() -> U32:\n  0\n",
            false,
            true,
        );

        // 4. `? TODO` -> zero_todo == false
        assert_workspace_flags(
            "import Base\ndef f() -> U32:\n  ? TODO\ndef main() -> U32:\n  0\n",
            true,
            false,
        );

        // 5. `? # comment\n  TODO` -> zero_todo == false
        assert_workspace_flags(
            "import Base\ndef f() -> U32:\n  ? # comment\n  TODO\ndef main() -> U32:\n  0\n",
            true,
            false,
        );

        // 6. Literal-newline Char literal `'\n'#', ?TODO @unsafe` -> zero_todo == true && zero_unsafe == true
        let nl_char_src =
            "import Base\ndef f() -> Char:\n  '\n'#', ?TODO @unsafe\ndef main() -> Char:\n  f()\n";
        let stripped_nl = strip_bend_comments(nl_char_src);
        assert!(!stripped_nl.contains("?TODO"));
        assert!(!stripped_nl.contains("@unsafe"));
        assert_workspace_flags(nl_char_src, true, true);

        let cr_char_src =
            "import Base\ndef f() -> Char:\n  '\r'#', ?TODO @unsafe\ndef main() -> Char:\n  f()\n";
        assert_workspace_flags(cr_char_src, true, true);

        // Non-false-positive boundary checks:
        // - Backslash + literal newline is NOT a valid Bend 2.0.40 escape
        assert_eq!(bend_char_literal_len("'\\\n'"), None);
        // - String literals containing @unsafe / ?TODO / def f?() are valid Bend strings
        assert_workspace_flags(
            "import Base\ndef s() -> String:\n  \"@unsafe ?TODO def evil?()\"\ndef main() -> String:\n  s()\n",
            true,
            true,
        );
        // - `?TODO_other` and `@unsafe_binder` respect Bend identifier boundaries
        assert_workspace_flags(
            "import Base\ndef f(x: @unsafe_binder: U32 -> U32) -> U32:\n  ?TODO_other\n",
            true,
            true,
        );
    }

    #[test]
    fn test_bend_scanner_handles_uppercase_unicode_char_escapes() {
        let assert_workspace_flags = |src: &str, exp_zero_unsafe: bool, exp_zero_todo: bool| {
            let tmp = unique_temp_dir("octopus_bend_r4_upper_u");
            copy_bend_tree(&tmp.0);
            fs::write(tmp.0.join("bend").join("Containment.bend"), src)
                .expect("write test Containment.bend");
            let report = BendProofGate::inspect_workspace_with_program(&tmp.0, None);
            assert!(!report.verified);
            assert_eq!(
                report.zero_unsafe, exp_zero_unsafe,
                "unexpected zero_unsafe for:\n{src}\nreasons={:?}",
                report.failure_reasons
            );
            assert_eq!(
                report.zero_todo, exp_zero_todo,
                "unexpected zero_todo for:\n{src}\nreasons={:?}",
                report.failure_reasons
            );
        };

        // 1. `('\U{27}','#',?TODO)` -> zero_todo == false
        assert_workspace_flags(
            "import Base\ndef sneak() -> Pair(Char, Pair(Char, U32)):\n  ('\\U{27}','#',?TODO)\ndef main() -> U32:\n  0\n",
            true,
            false,
        );

        // 2. `('\U{27}','#') @unsafe def evil() -> U32:\n  evil()` -> zero_unsafe == false
        assert_workspace_flags(
            "import Base\ndef ok() -> Pair(Char, Char):\n  ('\\U{27}','#') @unsafe def evil() -> U32:\n  evil()\ndef main() -> U32:\n  0\n",
            false,
            true,
        );

        // 3. `('\U{27}','#') def evil?() -> U32:\n  evil()` -> zero_unsafe == false
        assert_workspace_flags(
            "import Base\ndef ok() -> Pair(Char, Char):\n  ('\\U{27}','#') def evil?() -> U32:\n  evil()\ndef main() -> U32:\n  0\n",
            false,
            true,
        );

        // 4. `'\U{23}'#', ?TODO @unsafe` -> zero_unsafe == true && zero_todo == true
        let upper_hash_src =
            "import Base\ndef f() -> Char:\n  '\\U{23}'#', ?TODO @unsafe\ndef main() -> Char:\n  f()\n";
        let stripped_upper_hash = strip_bend_comments(upper_hash_src);
        assert!(stripped_upper_hash.contains("'\\U{23}'"));
        assert!(!stripped_upper_hash.contains("?TODO"));
        assert!(!stripped_upper_hash.contains("@unsafe"));
        assert_workspace_flags(upper_hash_src, true, true);
    }

    #[test]
    fn test_bend_substrate_enforcer_with_wasm_executor_increments_epoch_on_deny() {
        let ks = KillSwitch::new();
        let wasm = Arc::new(WasmTier1Executor::try_new().expect("create WasmTier1Executor"));
        let enforcer = BendSubstrateEnforcer::new()
            .with_killswitch(ks.clone())
            .with_wasm_executor(wasm.clone());

        let module = wasmtime::Module::new(
            wasm.engine(),
            r#"(module
                (func (export "ok") (result i32) i32.const 42)
                (func (export "spin") (loop $l (br $l)))
            )"#,
        )
        .expect("compile test WAT module");
        let mut store = wasmtime::Store::new(wasm.engine(), ());
        store.set_fuel(100_000).expect("set fuel");
        store.set_epoch_deadline(1);
        let epoch_tripped = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let epoch_tripped_cb = Arc::clone(&epoch_tripped);
        store.epoch_deadline_callback(move |_| {
            epoch_tripped_cb.store(true, std::sync::atomic::Ordering::SeqCst);
            Err(wasmtime::Error::msg("epoch_interrupted_by_bend_deny"))
        });
        let instance =
            wasmtime::Instance::new(&mut store, &module, &[]).expect("instantiate test WAT module");
        let ok_fn = instance
            .get_typed_func::<(), i32>(&mut store, "ok")
            .expect("get ok export");
        let spin_fn = instance
            .get_typed_func::<(), ()>(&mut store, "spin")
            .expect("get spin export");

        let mut state = start();
        // Allow does NOT increment epoch or trip killswitch
        let v = enforcer
            .evaluate_and_enforce(&mut state, &BendAction::SafeInspect, false)
            .expect("SafeInspect allowed");
        assert_eq!(v, BendVerdict::Allow);
        assert!(!ks.is_tripped());
        assert_eq!(ok_fn.call(&mut store, ()).expect("ok runs before deny"), 42);
        assert!(!epoch_tripped.load(std::sync::atomic::Ordering::SeqCst));

        // Deny increments Wasmtime epoch and trips killswitch
        let err = enforcer
            .evaluate_and_enforce(
                &mut state,
                &BendAction::DestructiveOp {
                    verified: false,
                    case_exact: true,
                    hits_protected: false,
                    prod_or_git_loss: false,
                },
                false,
            )
            .expect_err("unverified DestructiveOp must deny");
        assert!(matches!(err, OctopusSecurityError::CapabilityDenied(_)));
        assert!(ks.is_tripped());

        let spin_err = spin_fn
            .call(&mut store, ())
            .expect_err("incremented epoch must interrupt spin guest");
        assert!(
            epoch_tripped.load(std::sync::atomic::Ordering::SeqCst),
            "expected epoch_deadline_callback to fire, got error: {spin_err:?}"
        );
        assert!(
            format!("{spin_err:?}").contains("epoch_interrupted_by_bend_deny"),
            "expected epoch interruption message, got: {spin_err:?}"
        );
    }
}
