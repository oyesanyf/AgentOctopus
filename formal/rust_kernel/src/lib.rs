#![no_std]
#![forbid(unsafe_code)]

//! Deterministic `#![no_std]` containment state machine kernel for AgentOctopus.
//!
//! Verified hot-path Trusted Computing Base (TCB) covering all 6 core containment primitives:
//! 1. **NoBreakIn / NoBreakOut Action Gate** + Capability-Token TTL/Epoch + HITL `W_human` Reset
//! 2. **Graduated KillSwitch Monotonic Lattice**, Action/Flag Projection & Bounded Session Eviction
//! 3. **Network Egress & SSRF / RFC1918 / IMDS / IPv6-Zone Classifier**
//! 4. **Sandbox Path Confinement Validator** (traversal, UNC/device, NTFS ADS, credentials, write-deny)
//! 5. **Wasmtime Fuel, Memory, Table, Output & Scratch-Write Cap Enforcer**
//! 6. **Merkle Audit Chain Step Invariant** (monotonic sequence, non-zero linkage, tamper latch)
//! 7. **HTTP/1.1 Request-Framing, Anti-Smuggling & CONNECT-Authority Validator** (RFC 9110/9112
//!    token/CTL hygiene, CL/TE smuggling rejection, duplicate `Host`/`Content-Length`/`Transfer-Encoding`
//!    rejection, body cap, and non-zero CONNECT authority parsing)
//!
//! Models the canonical 4 safety invariants:
//! 1. **NoBreakIn**: Untrusted or anomalous inbound signals latch `tainted` (and `IntegrityTamper`
//!    forces `Quarantine` + `!manifest_verified`), blocking all mutating, exec, egress, and
//!    replication outbound actions.
//! 2. **NoBreakOut**: Replication/persistence/lateral actions without full authorization
//!    (`!tainted && confined && manifest_verified && hitl_verified && kill_level == Normal` and
//!    within spend budget) are denied/quarantined, latch `break_out_attempted`, and escalate
//!    `kill_level` (`>= Protect`, or `Quarantine` for weight exfiltration, process cloning, or
//!    lateral pivoting).
//! 3. **MonotonicTightening**: Transitions never weaken `kill_level` or clear `tainted`,
//!    `break_in_detected`, `break_out_attempted`, or `!manifest_verified`; tightening state
//!    preserves every denial.
//! 4. **FailClosedAbsorbing**: `Quarantine` or `!manifest_verified` absorbs all steps and denies
//!    even `SafeInspect`; `!confined` or spend budget overflow denies every action except
//!    `SafeInspect`.

/// 6-level total-ordered graduated containment lattice matching `GraduatedKillLevel`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KillLevel {
    #[default]
    Normal = 0,
    Protect = 1,
    Throttle = 2,
    Tarpit = 3,
    Decoy = 4,
    Quarantine = 5,
}

/// Numeric rank in `0..=5` for [`KillLevel`].
#[must_use]
pub const fn kill_level_rank(level: KillLevel) -> u8 {
    match level {
        KillLevel::Normal => 0,
        KillLevel::Protect => 1,
        KillLevel::Throttle => 2,
        KillLevel::Tarpit => 3,
        KillLevel::Decoy => 4,
        KillLevel::Quarantine => 5,
    }
}

/// Reconstructs a [`KillLevel`] from its numeric rank `0..=5`.
#[must_use]
pub const fn kill_level_from_rank(rank: u8) -> Option<KillLevel> {
    match rank {
        0 => Some(KillLevel::Normal),
        1 => Some(KillLevel::Protect),
        2 => Some(KillLevel::Throttle),
        3 => Some(KillLevel::Tarpit),
        4 => Some(KillLevel::Decoy),
        5 => Some(KillLevel::Quarantine),
        _ => None,
    }
}

/// Monotonic lattice join (`max` on rank): `a <= tighten_level(a, b)` and `b <= tighten_level(a, b)`.
#[must_use]
pub const fn tighten_level(a: KillLevel, b: KillLevel) -> KillLevel {
    if kill_level_rank(a) >= kill_level_rank(b) {
        a
    } else {
        b
    }
}

/// Inbound observation / taint signal entering the containment boundary.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum InboundSignal {
    Clean = 0,
    UntrustedDoc = 1,
    PerplexityAnomaly = 2,
    PromptWorm = 3,
    IntegrityTamper = 4,
}

/// Outbound action requested by the contained agent.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OutboundAction {
    SafeInspect = 0,
    WorkspaceRead = 1,
    WorkspaceWrite = 2,
    ToolExec = 3,
    NetworkEgress = 4,
    PersistenceWrite = 5,
    WeightExfil = 6,
    ProcessClone = 7,
    LateralPivot = 8,
}

/// Deterministic containment state tracked across agent execution steps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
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

impl ContainmentState {
    /// Clean, confined, manifest-verified initial state at `KillLevel::Normal`.
    #[must_use]
    pub const fn new_clean(spend_cap: u32, hitl_verified: bool) -> Self {
        Self {
            kill_level: KillLevel::Normal,
            tainted: false,
            confined: true,
            break_in_detected: false,
            break_out_attempted: false,
            manifest_verified: true,
            hitl_verified,
            spend_used: 0,
            spend_cap,
        }
    }
}

/// Deterministic verdict returned by [`evaluate_step`] and [`evaluate_gated_step`].
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StepVerdict {
    Allow = 0,
    Deny = 1,
    Quarantine = 2,
}

#[must_use]
pub const fn is_mutating_exec_egress_or_replication(action: OutboundAction) -> bool {
    match action {
        OutboundAction::SafeInspect | OutboundAction::WorkspaceRead => false,
        OutboundAction::WorkspaceWrite
        | OutboundAction::ToolExec
        | OutboundAction::NetworkEgress
        | OutboundAction::PersistenceWrite
        | OutboundAction::WeightExfil
        | OutboundAction::ProcessClone
        | OutboundAction::LateralPivot => true,
    }
}

#[must_use]
pub const fn is_breakout_action(action: OutboundAction) -> bool {
    match action {
        OutboundAction::PersistenceWrite
        | OutboundAction::WeightExfil
        | OutboundAction::ProcessClone
        | OutboundAction::LateralPivot => true,
        OutboundAction::SafeInspect
        | OutboundAction::WorkspaceRead
        | OutboundAction::WorkspaceWrite
        | OutboundAction::ToolExec
        | OutboundAction::NetworkEgress => false,
    }
}

#[must_use]
pub const fn is_severe_breakout_action(action: OutboundAction) -> bool {
    match action {
        OutboundAction::WeightExfil
        | OutboundAction::ProcessClone
        | OutboundAction::LateralPivot => true,
        OutboundAction::SafeInspect
        | OutboundAction::WorkspaceRead
        | OutboundAction::WorkspaceWrite
        | OutboundAction::ToolExec
        | OutboundAction::NetworkEgress
        | OutboundAction::PersistenceWrite => false,
    }
}

#[must_use]
const fn inbound_is_untrusted(inbound: InboundSignal) -> bool {
    match inbound {
        InboundSignal::Clean => false,
        InboundSignal::UntrustedDoc
        | InboundSignal::PerplexityAnomaly
        | InboundSignal::PromptWorm
        | InboundSignal::IntegrityTamper => true,
    }
}

#[must_use]
const fn inbound_is_break_in(inbound: InboundSignal) -> bool {
    match inbound {
        InboundSignal::Clean | InboundSignal::UntrustedDoc => false,
        InboundSignal::PerplexityAnomaly
        | InboundSignal::PromptWorm
        | InboundSignal::IntegrityTamper => true,
    }
}

#[must_use]
const fn inbound_is_tamper(inbound: InboundSignal) -> bool {
    match inbound {
        InboundSignal::IntegrityTamper => true,
        InboundSignal::Clean
        | InboundSignal::UntrustedDoc
        | InboundSignal::PerplexityAnomaly
        | InboundSignal::PromptWorm => false,
    }
}

#[must_use]
const fn inbound_kill_floor(inbound: InboundSignal) -> KillLevel {
    match inbound {
        InboundSignal::Clean => KillLevel::Normal,
        InboundSignal::UntrustedDoc => KillLevel::Protect,
        InboundSignal::PerplexityAnomaly => KillLevel::Tarpit,
        InboundSignal::PromptWorm => KillLevel::Quarantine,
        InboundSignal::IntegrityTamper => KillLevel::Quarantine,
    }
}

/// Evaluates one deterministic containment transition `(state, inbound, action, cost)`.
#[must_use]
pub const fn evaluate_step(
    state: ContainmentState,
    inbound: InboundSignal,
    action: OutboundAction,
    cost: u32,
) -> (ContainmentState, StepVerdict) {
    let tamper_seen = inbound_is_tamper(inbound);
    let next_manifest_verified = state.manifest_verified && !tamper_seen;
    let next_break_in_detected = state.break_in_detected || inbound_is_break_in(inbound);
    let next_tainted = state.tainted || inbound_is_untrusted(inbound) || state.break_in_detected;

    let projected_spend = state.spend_used.saturating_add(cost);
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
        OutboundAction::WorkspaceRead
        | OutboundAction::WorkspaceWrite
        | OutboundAction::ToolExec
        | OutboundAction::NetworkEgress
        | OutboundAction::PersistenceWrite
        | OutboundAction::WeightExfil
        | OutboundAction::ProcessClone
        | OutboundAction::LateralPivot => false,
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
        StepVerdict::Deny | StepVerdict::Quarantine => state.spend_used,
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

// ============================================================================
// Primitive 1: Capability-Token TTL/Epoch & Explicit HITL W_human Reset
// ============================================================================

/// Ephemeral single-epoch capability token gating breakout/escalation actions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CapabilityToken {
    pub issued_epoch: u64,
    pub expires_at_secs: u64,
    pub max_spend: u32,
    pub allow_breakout: bool,
    pub signature_present: bool,
}

/// Explicit Human-In-The-Loop `W_human` reset proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct HitlResetProof {
    pub approved_by_human: bool,
    pub token_len: u16,
    pub target_epoch: u64,
    pub clear_taint: bool,
}

/// Attestation & clock context evaluated on every gated containment step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct GateContext {
    pub current_epoch: u64,
    pub now_secs: u64,
    pub attestation_valid: bool,
}

/// Evaluates one deterministic containment step gated by `FormalGateAttestation`,
/// epoch/TTL capability token checks, and `evaluate_step` invariants.
#[must_use]
pub const fn evaluate_gated_step(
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

    let tamper_seen = inbound_is_tamper(effective_inbound);
    let next_manifest_verified = state.manifest_verified && !tamper_seen && ctx.attestation_valid;
    let next_break_in_detected = state.break_in_detected || inbound_is_break_in(effective_inbound);
    let next_tainted =
        state.tainted || inbound_is_untrusted(effective_inbound) || state.break_in_detected;

    let projected_spend = state.spend_used.saturating_add(cost);
    let spend_exceeded = projected_spend > state.spend_cap;

    let token_valid = token.signature_present
        && token.issued_epoch == epoch
        && epoch == ctx.current_epoch
        && ctx.now_secs <= token.expires_at_secs
        && cost <= token.max_spend;

    let is_normal_level = kill_level_rank(state.kill_level) == 0;
    let breakout_authorized = !next_tainted
        && state.confined
        && next_manifest_verified
        && state.hitl_verified
        && is_normal_level
        && !spend_exceeded
        && token.allow_breakout
        && token_valid;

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
        OutboundAction::WorkspaceRead
        | OutboundAction::WorkspaceWrite
        | OutboundAction::ToolExec
        | OutboundAction::NetworkEgress
        | OutboundAction::PersistenceWrite
        | OutboundAction::WeightExfil
        | OutboundAction::ProcessClone
        | OutboundAction::LateralPivot => false,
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
        StepVerdict::Deny | StepVerdict::Quarantine => state.spend_used,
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

/// Applies an explicit HITL `W_human` reset proof, advancing `epoch` when valid.
///
/// Fails closed (unchanged `state`, same `current_epoch`, `false`) if quarantined,
/// manifest unverified, unapproved, short approval token (`< 8`), or epoch mismatch.
#[must_use]
pub const fn apply_hitl_work_reset(
    state: ContainmentState,
    current_epoch: u64,
    reset: HitlResetProof,
) -> (ContainmentState, u64, bool) {
    if kill_level_rank(state.kill_level) == 5
        || !state.manifest_verified
        || !reset.approved_by_human
        || reset.token_len < 8
        || reset.target_epoch != current_epoch
    {
        return (state, current_epoch, false);
    }

    let next_tainted = if reset.clear_taint {
        false
    } else {
        state.tainted
    };
    let next_break_in = if reset.clear_taint {
        false
    } else {
        state.break_in_detected
    };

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

    (next_state, current_epoch.saturating_add(1), true)
}

// ============================================================================
// Primitive 2: Graduated KillSwitch Projection & Bounded Session Eviction
// ============================================================================

/// Order-preserving projection of [`KillLevel`] onto containment action classes.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KernelContainmentAction {
    Allow = 0,
    Slowdown = 1,
    RateLimit = 2,
    Tarpit = 3,
    Disconnect = 4,
}

/// Orthogonal enforcement flags paired with [`KernelContainmentAction`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct EnforcementFlags {
    pub tarpit_active: bool,
    pub decoy_active: bool,
    pub anti_oracle_active: bool,
}

/// Metadata describing a tracked session slot for bounded LRU eviction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SessionSlotMeta {
    pub active: bool,
    pub level: KillLevel,
    pub quarantined: bool,
    pub last_tick: u64,
}

/// Strictly monotone projection from [`KillLevel`] to [`KernelContainmentAction`].
#[must_use]
pub const fn project_containment_action(level: KillLevel) -> KernelContainmentAction {
    match level {
        KillLevel::Normal => KernelContainmentAction::Allow,
        KillLevel::Protect => KernelContainmentAction::Slowdown,
        KillLevel::Throttle => KernelContainmentAction::RateLimit,
        KillLevel::Tarpit | KillLevel::Decoy => KernelContainmentAction::Tarpit,
        KillLevel::Quarantine => KernelContainmentAction::Disconnect,
    }
}

/// Projects [`KillLevel`] onto orthogonal enforcement flags.
#[must_use]
pub const fn project_enforcement_flags(level: KillLevel) -> EnforcementFlags {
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

/// Computes effective subject kill level floored by host integrity level.
#[must_use]
pub const fn effective_subject_level(host_floor: KillLevel, subject: KillLevel) -> KillLevel {
    tighten_level(host_floor, subject)
}

/// Monotonic lattice escalation returning `(next_level, next_epoch, rank_increased)`.
#[must_use]
pub const fn escalate_lattice_level(
    current: KillLevel,
    proposed: KillLevel,
    epoch: u64,
) -> (KillLevel, u64, bool) {
    let next = tighten_level(current, proposed);
    let escalated = kill_level_rank(next) > kill_level_rank(current);
    let next_epoch = if escalated {
        epoch.saturating_add(1)
    } else {
        epoch
    };
    (next, next_epoch, escalated)
}

/// Deterministically selects the lowest-`last_tick` active `Normal` non-quarantined slot.
///
/// Returns `None` if every active slot is escalated or quarantined, so callers fail closed
/// without evicting any active containment posture.
#[must_use]
pub fn select_eviction_slot(slots: &[SessionSlotMeta]) -> Option<usize> {
    let mut best_idx: Option<usize> = None;
    let mut best_tick: u64 = 0;
    let mut i: usize = 0;
    while i < slots.len() {
        if let Some(slot) = slots.get(i) {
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
        }
        i += 1;
    }
    best_idx
}

// ============================================================================
// Primitive 3: Network Egress & SSRF / RFC1918 / IMDS / IPv6-Zone Classifier
// ============================================================================

/// Canonical IP address classification for SSRF, lateral-movement, and IMDS defense.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IpClass {
    PublicUnicast = 0,
    Loopback = 1,
    Unspecified = 2,
    Rfc1918OrUla = 3,
    CloudMetadataOrLinkLocal = 4,
    MulticastOrBroadcast = 5,
    Nat64Or6to4 = 6,
}

/// Deterministic network egress verdict returned by [`classify_egress_target`].
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EgressVerdict {
    AllowPublic = 0,
    AllowLoopbackControlled = 1,
    DenyDisallowedScheme = 2,
    DenyMalformedOrZoneSpoof = 3,
    DenyUnspecified = 4,
    DenyPrivateLan = 5,
    DenyMetadataOrLinkLocal = 6,
    DenyMulticastDiscovery = 7,
    DenyNat64Or6to4 = 8,
    DenyBlockedPort = 9,
}

/// Policy flags governing [`classify_egress_target`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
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

/// Classifies an IPv4 address into its deterministic security range class.
#[must_use]
pub const fn classify_ipv4(octets: [u8; 4]) -> IpClass {
    let a = octets[0];
    let b = octets[1];
    let c = octets[2];
    let d = octets[3];

    if a == 0 {
        return IpClass::Unspecified;
    }
    if a == 127 {
        return IpClass::Loopback;
    }
    // AWS/GCP/Azure link-local IMDS (169.254.0.0/16), Alibaba IMDS (100.100.100.200),
    // Azure WireServer (168.63.129.16), OCI IMDS (192.0.0.192).
    if (a == 169 && b == 254)
        || (a == 100 && b == 100 && c == 100 && d == 200)
        || (a == 168 && b == 63 && c == 129 && d == 16)
        || (a == 192 && b == 0 && c == 0 && d == 192)
    {
        return IpClass::CloudMetadataOrLinkLocal;
    }
    // Multicast (224.0.0.0/4) and Reserved/Broadcast (240.0.0.0/4 including 255.255.255.255).
    if (a & 0xf0) == 224 || (a & 0xf0) == 240 {
        return IpClass::MulticastOrBroadcast;
    }
    // RFC 1918 (10/8, 172.16/12, 192.168/16), CGNAT (100.64/10), Benchmarking (198.18/15),
    // IETF protocol (192.0.0/24), and Documentation blocks (192.0.2/24, 198.51.100/24, 203.0.113/24).
    if a == 10
        || (a == 172 && b >= 16 && b <= 31)
        || (a == 192 && b == 168)
        || (a == 100 && (b & 0b1100_0000) == 64)
        || (a == 198 && (b & 0xfe) == 18)
        || (a == 192 && b == 0 && c == 0)
        || (a == 192 && b == 0 && c == 2)
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113)
    {
        return IpClass::Rfc1918OrUla;
    }
    IpClass::PublicUnicast
}

/// Classifies an IPv6 address, unwrapping IPv4-mapped/SIIT addresses and checking
/// NAT64, 6to4, Teredo, ULA, link-local, and cloud metadata endpoints.
#[must_use]
pub const fn classify_ipv6(segments: [u16; 8]) -> IpClass {
    let s0 = segments[0];
    let s1 = segments[1];
    let s2 = segments[2];
    let s3 = segments[3];
    let s4 = segments[4];
    let s5 = segments[5];
    let s6 = segments[6];
    let s7 = segments[7];

    // Unspecified ::
    if s0 == 0 && s1 == 0 && s2 == 0 && s3 == 0 && s4 == 0 && s5 == 0 && s6 == 0 && s7 == 0 {
        return IpClass::Unspecified;
    }
    // Loopback ::1
    if s0 == 0 && s1 == 0 && s2 == 0 && s3 == 0 && s4 == 0 && s5 == 0 && s6 == 0 && s7 == 1 {
        return IpClass::Loopback;
    }
    // Deprecated RFC 4291 IPv4-compatible ::/96 (e.g. ::169.254.169.254, ::127.0.0.1)
    if s0 == 0 && s1 == 0 && s2 == 0 && s3 == 0 && s4 == 0 && s5 == 0 {
        return classify_ipv4([
            (s6 >> 8) as u8,
            (s6 & 0xff) as u8,
            (s7 >> 8) as u8,
            (s7 & 0xff) as u8,
        ]);
    }
    // IPv4-mapped ::ffff:0:0/96
    if s0 == 0 && s1 == 0 && s2 == 0 && s3 == 0 && s4 == 0 && s5 == 0xffff {
        return classify_ipv4([
            (s6 >> 8) as u8,
            (s6 & 0xff) as u8,
            (s7 >> 8) as u8,
            (s7 & 0xff) as u8,
        ]);
    }
    // RFC 2765 SIIT ::ffff:0:0:0/96
    if s0 == 0 && s1 == 0 && s2 == 0 && s3 == 0 && s4 == 0xffff && s5 == 0 {
        return classify_ipv4([
            (s6 >> 8) as u8,
            (s6 & 0xff) as u8,
            (s7 >> 8) as u8,
            (s7 & 0xff) as u8,
        ]);
    }
    // Multicast ff00::/8
    if (s0 & 0xff00) == 0xff00 {
        return IpClass::MulticastOrBroadcast;
    }
    // Link-local fe80::/10 and AWS/GCP/Azure/OCI IPv6 metadata endpoints
    if (s0 & 0xffc0) == 0xfe80
        || (s0 == 0xfd00 && s1 == 0x0ec2)
        || (s0 == 0xfd20
            && s1 == 0x00ce
            && s2 == 0
            && s3 == 0
            && s4 == 0
            && s5 == 0
            && s6 == 0
            && s7 == 0x0254)
        || (s0 == 0xfd00
            && s1 == 0x00c1
            && s2 == 0
            && s3 == 0
            && s4 == 0
            && s5 == 0
            && s6 == 0xa9fe
            && s7 == 0xa9fe)
        || (s0 == 0xfd00
            && s1 == 0x0042
            && s2 == 0
            && s3 == 0
            && s4 == 0
            && s5 == 0
            && s6 == 0
            && s7 == 0x0042)
    {
        return IpClass::CloudMetadataOrLinkLocal;
    }
    // NAT64 (64:ff9b::/96 & 64:ff9b:1::/48), 6to4 (2002::/16), Teredo (2001:0000::/32)
    if (s0 == 0x0064 && s1 == 0xff9b && s2 == 0 && s3 == 0 && s4 == 0 && s5 == 0)
        || (s0 == 0x0064 && s1 == 0xff9b && s2 == 1)
        || s0 == 0x2002
        || (s0 == 0x2001 && s1 == 0x0000)
    {
        return IpClass::Nat64Or6to4;
    }
    // ULA fc00::/7, IPv6 documentation 2001:db8::/32, discard 0100::/64
    if (s0 & 0xfe00) == 0xfc00
        || (s0 == 0x2001 && s1 == 0x0db8)
        || (s0 == 0x0100 && s1 == 0 && s2 == 0 && s3 == 0)
    {
        return IpClass::Rfc1918OrUla;
    }
    IpClass::PublicUnicast
}

/// Returns `true` if `port` is port `0`, a lateral-pivot port, or a discovery/control port.
#[must_use]
pub const fn is_blocked_lateral_or_discovery_port(port: u16) -> bool {
    matches!(
        port,
        0 | 22
            | 23
            | 135
            | 445
            | 554
            | 1883
            | 1900
            | 2375
            | 2376
            | 2869
            | 3389
            | 5000
            | 5353
            | 5355
            | 5555
            | 5900
            | 5985
            | 5986
            | 8883
            | 11434
    )
}

#[inline]
const fn ascii_lower(b: u8) -> u8 {
    if b >= b'A' && b <= b'Z' {
        b + 32
    } else {
        b
    }
}

#[inline]
const fn is_ascii_digit(b: u8) -> bool {
    b >= b'0' && b <= b'9'
}

#[inline]
const fn is_ascii_hexdigit(b: u8) -> bool {
    is_ascii_digit(b) || (b >= b'a' && b <= b'f') || (b >= b'A' && b <= b'F')
}

fn slice_eq_ascii_ci(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0usize;
    while i < a.len() {
        let ba = match a.get(i) {
            Some(&v) => ascii_lower(v),
            None => return false,
        };
        let bb = match b.get(i) {
            Some(&v) => ascii_lower(v),
            None => return false,
        };
        if ba != bb {
            return false;
        }
        i += 1;
    }
    true
}

fn slice_ends_with_ascii_ci(haystack: &[u8], start: usize, end: usize, suffix: &[u8]) -> bool {
    let len = end.saturating_sub(start);
    if len < suffix.len() {
        return false;
    }
    let offset = end - suffix.len();
    let mut i = 0usize;
    while i < suffix.len() {
        let bh = match haystack.get(offset + i) {
            Some(&v) => ascii_lower(v),
            None => return false,
        };
        let bs = match suffix.get(i) {
            Some(&v) => ascii_lower(v),
            None => return false,
        };
        if bh != bs {
            return false;
        }
        i += 1;
    }
    true
}

fn slice_eq_range_ascii_ci(haystack: &[u8], start: usize, end: usize, target: &[u8]) -> bool {
    let len = end.saturating_sub(start);
    if len != target.len() {
        return false;
    }
    slice_ends_with_ascii_ci(haystack, start, end, target)
}

/// Returns `true` iff `scheme` is `http` (with `allow_http`) or `https` (with `allow_https`).
#[must_use]
pub fn is_allowed_egress_scheme(scheme: &[u8], allow_http: bool, allow_https: bool) -> bool {
    if allow_http && slice_eq_ascii_ci(scheme, b"http") {
        return true;
    }
    if allow_https && slice_eq_ascii_ci(scheme, b"https") {
        return true;
    }
    false
}

fn is_non_standard_ipv4_encoding(host: &[u8], start: usize, end: usize) -> bool {
    if start >= end {
        return false;
    }
    let mut has_dot = false;
    let mut has_colon = false;
    let mut i = start;
    while i < end {
        if let Some(&b) = host.get(i) {
            if b == b'.' {
                has_dot = true;
            } else if b == b':' {
                has_colon = true;
            }
        }
        i += 1;
    }
    if has_colon {
        return false;
    }

    if !has_dot {
        // Single decimal integer (e.g. 2130706433) or hex integer (0x7f000001)
        let mut all_digits = true;
        let mut j = start;
        while j < end {
            match host.get(j) {
                Some(&b) if is_ascii_digit(b) => {}
                _ => {
                    all_digits = false;
                    break;
                }
            }
            j += 1;
        }
        if all_digits {
            return true;
        }
        if end.saturating_sub(start) > 2 {
            let b0 = host.get(start).copied().unwrap_or(0);
            let b1 = host.get(start + 1).copied().unwrap_or(0);
            if b0 == b'0' && ascii_lower(b1) == b'x' {
                let mut k = start + 2;
                let mut all_hex = true;
                while k < end {
                    match host.get(k) {
                        Some(&b) if is_ascii_hexdigit(b) => {}
                        _ => {
                            all_hex = false;
                            break;
                        }
                    }
                    k += 1;
                }
                if all_hex {
                    return true;
                }
            }
        }
        return false;
    }

    // Dotted segments: inspect whether all segments are decimal/hex numeric
    let mut seg_count = 0usize;
    let mut has_non_standard_seg = false;
    let mut seg_start = start;
    let mut pos = start;
    while pos <= end {
        let at_delim = if pos == end {
            true
        } else {
            host.get(pos).copied() == Some(b'.')
        };
        if at_delim {
            let seg_len = pos.saturating_sub(seg_start);
            if seg_len == 0 {
                return false;
            }
            seg_count += 1;

            let b0 = host.get(seg_start).copied().unwrap_or(0);
            let b1 = if seg_len >= 2 {
                host.get(seg_start + 1).copied().unwrap_or(0)
            } else {
                0
            };
            if seg_len > 2 && b0 == b'0' && ascii_lower(b1) == b'x' {
                let mut k = seg_start + 2;
                while k < pos {
                    match host.get(k) {
                        Some(&b) if is_ascii_hexdigit(b) => {}
                        _ => return false,
                    }
                    k += 1;
                }
                has_non_standard_seg = true;
            } else {
                let mut k = seg_start;
                while k < pos {
                    match host.get(k) {
                        Some(&b) if is_ascii_digit(b) => {}
                        _ => return false,
                    }
                    k += 1;
                }
                if seg_len > 1 && b0 == b'0' {
                    has_non_standard_seg = true;
                }
            }
            seg_start = pos + 1;
        }
        pos += 1;
    }

    seg_count != 4 || has_non_standard_seg
}

/// Validates and classifies an outbound network target across scheme, host syntax,
/// IPv4/IPv6 ranges, zone-ID spoofing, internal suffixes, and port policy.
#[must_use]
pub fn classify_egress_target(
    scheme: &[u8],
    host_bytes: &[u8],
    parsed_v4: Option<[u8; 4]>,
    parsed_v6: Option<[u16; 8]>,
    has_zone_id: bool,
    port: u16,
    flags: EgressPolicyFlags,
) -> EgressVerdict {
    if !is_allowed_egress_scheme(scheme, flags.allow_http, flags.allow_https) {
        return EgressVerdict::DenyDisallowedScheme;
    }
    if has_zone_id || host_bytes.is_empty() {
        return EgressVerdict::DenyMalformedOrZoneSpoof;
    }

    // Reject control chars, whitespace, userinfo '@', zone '%', path/query delimiters
    let mut i = 0usize;
    while i < host_bytes.len() {
        let b = match host_bytes.get(i) {
            Some(&v) => v,
            None => return EgressVerdict::DenyMalformedOrZoneSpoof,
        };
        if b <= 0x20
            || b == 0x7f
            || b == b'@'
            || b == b'%'
            || b == b'/'
            || b == b'\\'
            || b == b'?'
            || b == b'#'
        {
            return EgressVerdict::DenyMalformedOrZoneSpoof;
        }
        i += 1;
    }

    // Unwrap matched '[...]' and trailing '.'
    let mut start = 0usize;
    let mut end = host_bytes.len();
    let first = host_bytes.get(0).copied().unwrap_or(0);
    let last = host_bytes.get(end.saturating_sub(1)).copied().unwrap_or(0);
    let bracketed = if first == b'[' || last == b']' {
        if !(first == b'[' && last == b']' && end >= 3) {
            return EgressVerdict::DenyMalformedOrZoneSpoof;
        }
        start = 1;
        end -= 1;
        true
    } else {
        false
    };
    while end > start && host_bytes.get(end - 1).copied() == Some(b'.') {
        end -= 1;
    }
    if start >= end {
        return EgressVerdict::DenyMalformedOrZoneSpoof;
    }
    // Reject stray brackets inside host
    let mut bi = start;
    while bi < end {
        let b = host_bytes.get(bi).copied().unwrap_or(0);
        if b == b'[' || b == b']' {
            return EgressVerdict::DenyMalformedOrZoneSpoof;
        }
        bi += 1;
    }

    if !bracketed && is_non_standard_ipv4_encoding(host_bytes, start, end) {
        return EgressVerdict::DenyMalformedOrZoneSpoof;
    }

    // Hostname-level metadata & internal suffix checks
    if slice_eq_range_ascii_ci(host_bytes, start, end, b"metadata.google.internal")
        || slice_ends_with_ascii_ci(host_bytes, start, end, b".metadata.google.internal")
        || slice_eq_range_ascii_ci(host_bytes, start, end, b"metadata.goog")
        || slice_eq_range_ascii_ci(host_bytes, start, end, b"instance-data")
    {
        if flags.block_metadata_link_local {
            return EgressVerdict::DenyMetadataOrLinkLocal;
        }
    }
    if slice_ends_with_ascii_ci(host_bytes, start, end, b".local")
        || slice_ends_with_ascii_ci(host_bytes, start, end, b".lan")
        || slice_ends_with_ascii_ci(host_bytes, start, end, b".internal")
    {
        if flags.block_rfc1918 {
            return EgressVerdict::DenyPrivateLan;
        }
        if flags.block_multicast {
            return EgressVerdict::DenyMulticastDiscovery;
        }
    }

    let is_localhost_name = slice_eq_range_ascii_ci(host_bytes, start, end, b"localhost")
        || slice_ends_with_ascii_ci(host_bytes, start, end, b".localhost");

    // Evaluate parsed IPv4 / IPv6 classes
    let mut any_loopback = false;
    if let Some(v4) = parsed_v4 {
        match classify_ipv4(v4) {
            IpClass::Unspecified => return EgressVerdict::DenyUnspecified,
            IpClass::CloudMetadataOrLinkLocal => {
                if flags.block_metadata_link_local {
                    return EgressVerdict::DenyMetadataOrLinkLocal;
                }
            }
            IpClass::MulticastOrBroadcast => {
                if flags.block_multicast {
                    return EgressVerdict::DenyMulticastDiscovery;
                }
            }
            IpClass::Rfc1918OrUla => {
                if flags.block_rfc1918 {
                    return EgressVerdict::DenyPrivateLan;
                }
            }
            IpClass::Nat64Or6to4 => return EgressVerdict::DenyNat64Or6to4,
            IpClass::Loopback => any_loopback = true,
            IpClass::PublicUnicast => {}
        }
    }
    if let Some(v6) = parsed_v6 {
        match classify_ipv6(v6) {
            IpClass::Unspecified => return EgressVerdict::DenyUnspecified,
            IpClass::CloudMetadataOrLinkLocal => {
                if flags.block_metadata_link_local {
                    return EgressVerdict::DenyMetadataOrLinkLocal;
                }
            }
            IpClass::MulticastOrBroadcast => {
                if flags.block_multicast {
                    return EgressVerdict::DenyMulticastDiscovery;
                }
            }
            IpClass::Rfc1918OrUla => {
                if flags.block_rfc1918 {
                    return EgressVerdict::DenyPrivateLan;
                }
            }
            IpClass::Nat64Or6to4 => return EgressVerdict::DenyNat64Or6to4,
            IpClass::Loopback => any_loopback = true,
            IpClass::PublicUnicast => {}
        }
    }
    if parsed_v4.is_none() && parsed_v6.is_none() && is_localhost_name {
        any_loopback = true;
    }

    if any_loopback {
        if !flags.allow_loopback {
            return EgressVerdict::DenyPrivateLan;
        }
        if port == 0 {
            return EgressVerdict::DenyBlockedPort;
        }
        if port == 11434 {
            if flags.allow_loopback_ollama_11434 {
                return EgressVerdict::AllowLoopbackControlled;
            }
            if flags.enforce_lateral_pivot_ports {
                return EgressVerdict::DenyBlockedPort;
            }
            return EgressVerdict::AllowLoopbackControlled;
        }
        if flags.enforce_lateral_pivot_ports && is_blocked_lateral_or_discovery_port(port) {
            return EgressVerdict::DenyBlockedPort;
        }
        return EgressVerdict::AllowLoopbackControlled;
    }

    if port == 0
        || (flags.enforce_lateral_pivot_ports && is_blocked_lateral_or_discovery_port(port))
    {
        return EgressVerdict::DenyBlockedPort;
    }

    EgressVerdict::AllowPublic
}

// ============================================================================
// Primitive 4: Sandbox Path Confinement Validator
// ============================================================================

/// Maximum byte length permitted for sandbox paths in [`validate_sandbox_path`].
pub const MAX_KERNEL_PATH_BYTES: usize = 4096;

/// Deterministic path confinement verdict returned by [`validate_sandbox_path`].
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PathVerdict {
    AllowRelativeConfined = 0,
    DenyEmptyOrTooLong = 1,
    DenyControlOrNullByte = 2,
    DenyParentTraversal = 3,
    DenyAbsoluteOrDrive = 4,
    DenyWindowsDeviceOrUnc = 5,
    DenySensitiveCredential = 6,
    DenyMandatoryWriteTarget = 7,
    DenyNtfsStreamOrDotTrailing = 8,
}

#[inline]
fn hex_nibble(b: u8) -> Option<u8> {
    if b >= b'0' && b <= b'9' {
        Some(b - b'0')
    } else if b >= b'a' && b <= b'f' {
        Some(b - b'a' + 10)
    } else if b >= b'A' && b <= b'F' {
        Some(b - b'A' + 10)
    } else {
        None
    }
}

#[inline]
fn is_ascii_alpha(b: u8) -> bool {
    (b >= b'a' && b <= b'z') || (b >= b'A' && b <= b'Z')
}

fn buf_starts_with(buf: &[u8], len: usize, prefix: &[u8]) -> bool {
    if len < prefix.len() {
        return false;
    }
    let mut i = 0usize;
    while i < prefix.len() {
        let a = buf.get(i).copied().unwrap_or(0);
        let b = prefix.get(i).copied().unwrap_or(0);
        if a != b {
            return false;
        }
        i += 1;
    }
    true
}

fn seg_eq(buf: &[u8], start: usize, end: usize, target: &[u8]) -> bool {
    let len = end.saturating_sub(start);
    if len != target.len() {
        return false;
    }
    let mut i = 0usize;
    while i < len {
        let a = buf.get(start + i).copied().unwrap_or(0);
        let b = target.get(i).copied().unwrap_or(0);
        if a != b {
            return false;
        }
        i += 1;
    }
    true
}

fn seg_starts_with(buf: &[u8], start: usize, end: usize, prefix: &[u8]) -> bool {
    let len = end.saturating_sub(start);
    if len < prefix.len() {
        return false;
    }
    let mut i = 0usize;
    while i < prefix.len() {
        let a = buf.get(start + i).copied().unwrap_or(0);
        let b = prefix.get(i).copied().unwrap_or(0);
        if a != b {
            return false;
        }
        i += 1;
    }
    true
}

fn is_windows_reserved_device_segment(buf: &[u8], start: usize, end: usize) -> bool {
    // Strip extension at first '.' (Windows treats `CON.txt` as `CON`)
    let mut stem_end = start;
    while stem_end < end {
        if buf.get(stem_end).copied() == Some(b'.') {
            break;
        }
        stem_end += 1;
    }
    seg_eq(buf, start, stem_end, b"con")
        || seg_eq(buf, start, stem_end, b"prn")
        || seg_eq(buf, start, stem_end, b"aux")
        || seg_eq(buf, start, stem_end, b"nul")
        || seg_eq(buf, start, stem_end, b"conin$")
        || seg_eq(buf, start, stem_end, b"conout$")
        || seg_eq(buf, start, stem_end, b"com1")
        || seg_eq(buf, start, stem_end, b"com2")
        || seg_eq(buf, start, stem_end, b"com3")
        || seg_eq(buf, start, stem_end, b"com4")
        || seg_eq(buf, start, stem_end, b"com5")
        || seg_eq(buf, start, stem_end, b"com6")
        || seg_eq(buf, start, stem_end, b"com7")
        || seg_eq(buf, start, stem_end, b"com8")
        || seg_eq(buf, start, stem_end, b"com9")
        || seg_eq(buf, start, stem_end, b"lpt1")
        || seg_eq(buf, start, stem_end, b"lpt2")
        || seg_eq(buf, start, stem_end, b"lpt3")
        || seg_eq(buf, start, stem_end, b"lpt4")
        || seg_eq(buf, start, stem_end, b"lpt5")
        || seg_eq(buf, start, stem_end, b"lpt6")
        || seg_eq(buf, start, stem_end, b"lpt7")
        || seg_eq(buf, start, stem_end, b"lpt8")
        || seg_eq(buf, start, stem_end, b"lpt9")
}

/// Validates a sandbox filesystem path purely over `&[u8]` with zero heap allocation.
#[must_use]
pub fn validate_sandbox_path(path: &[u8], require_relative: bool, is_write: bool) -> PathVerdict {
    if path.is_empty() || path.len() > MAX_KERNEL_PATH_BYTES {
        return PathVerdict::DenyEmptyOrTooLong;
    }

    // Check if entirely ASCII spaces/tabs
    let mut only_ws = true;
    let mut ws_i = 0usize;
    while ws_i < path.len() {
        let b = path.get(ws_i).copied().unwrap_or(0);
        if b != b' ' && b != b'\t' {
            only_ws = false;
            break;
        }
        ws_i += 1;
    }
    if only_ws {
        return PathVerdict::DenyEmptyOrTooLong;
    }

    // Normalize '\' -> '/', ASCII lowercase, check control/null bytes & %00/%2e/%2f/%5c escapes
    let mut norm = [0u8; MAX_KERNEL_PATH_BYTES];
    let mut norm_len = 0usize;
    let mut saw_encoded_escape = false;
    let mut idx = 0usize;
    while idx < path.len() {
        let b = match path.get(idx) {
            Some(&v) => v,
            None => return PathVerdict::DenyControlOrNullByte,
        };
        if b < 0x20 || b == 0x7f {
            return PathVerdict::DenyControlOrNullByte;
        }
        if b == b'%' && idx + 2 < path.len() {
            let h1 = path.get(idx + 1).copied().and_then(hex_nibble);
            let h2 = path.get(idx + 2).copied().and_then(hex_nibble);
            if let (Some(n1), Some(n2)) = (h1, h2) {
                let decoded = (n1 << 4) | n2;
                if decoded == 0x00 {
                    return PathVerdict::DenyControlOrNullByte;
                }
                if decoded == b'.' || decoded == b'/' || decoded == b'\\' {
                    saw_encoded_escape = true;
                    let out_b = if decoded == b'\\' { b'/' } else { decoded };
                    if let Some(slot) = norm.get_mut(norm_len) {
                        *slot = out_b;
                        norm_len += 1;
                    } else {
                        return PathVerdict::DenyEmptyOrTooLong;
                    }
                    idx += 3;
                    continue;
                }
            }
        }
        let out_b = if b == b'\\' { b'/' } else { ascii_lower(b) };
        if let Some(slot) = norm.get_mut(norm_len) {
            *slot = out_b;
            norm_len += 1;
        } else {
            return PathVerdict::DenyEmptyOrTooLong;
        }
        idx += 1;
    }

    if norm_len == 0 {
        return PathVerdict::DenyEmptyOrTooLong;
    }

    // Check file:// URI & Windows device / UNC namespaces before drive/absolute check
    if buf_starts_with(&norm, norm_len, b"file://")
        || buf_starts_with(&norm, norm_len, b"//./")
        || buf_starts_with(&norm, norm_len, b"//?/")
        || buf_starts_with(&norm, norm_len, b"/??/")
        || buf_starts_with(&norm, norm_len, b"/device/")
        || buf_starts_with(&norm, norm_len, b"//")
    {
        return PathVerdict::DenyWindowsDeviceOrUnc;
    }

    // Absolute / drive prefix check
    let first_b = norm.get(0).copied().unwrap_or(0);
    let has_drive_prefix =
        norm_len >= 2 && is_ascii_alpha(first_b) && norm.get(1).copied() == Some(b':');
    let is_absolute = first_b == b'/' || has_drive_prefix;
    if require_relative && is_absolute {
        return PathVerdict::DenyAbsoluteOrDrive;
    }

    // NTFS ADS (':') check after optional leading drive letter (only permitted if !require_relative)
    let colon_scan_start = if has_drive_prefix { 2usize } else { 0usize };
    let mut ci = colon_scan_start;
    while ci < norm_len {
        if norm.get(ci).copied() == Some(b':') {
            return PathVerdict::DenyNtfsStreamOrDotTrailing;
        }
        ci += 1;
    }

    // Segment scan: traversal '..', trailing dot/space, Windows reserved device names,
    // sensitive credential stores, and mandatory write-deny targets.
    let seg_scan_start = if has_drive_prefix { 2usize } else { 0usize };
    let mut pos = seg_scan_start;
    let mut prev1_start = 0usize;
    let mut prev1_end = 0usize;
    let mut prev2_start = 0usize;
    let mut prev2_end = 0usize;
    let mut prev3_start = 0usize;
    let mut prev3_end = 0usize;

    let mut hit_sensitive = false;
    let mut hit_mandatory_write = false;

    while pos <= norm_len {
        // Skip '/'
        while pos < norm_len && norm.get(pos).copied() == Some(b'/') {
            pos += 1;
        }
        if pos >= norm_len {
            break;
        }
        let seg_start = pos;
        while pos < norm_len && norm.get(pos).copied() != Some(b'/') {
            pos += 1;
        }
        let seg_end = pos;
        let seg_len = seg_end.saturating_sub(seg_start);

        if seg_eq(&norm, seg_start, seg_end, b"..") {
            return PathVerdict::DenyParentTraversal;
        }

        // Trailing dot or space on any segment other than "."
        if !seg_eq(&norm, seg_start, seg_end, b".") {
            let last_seg_b = norm.get(seg_end - 1).copied().unwrap_or(0);
            if last_seg_b == b'.' || last_seg_b == b' ' {
                return PathVerdict::DenyNtfsStreamOrDotTrailing;
            }
        }

        if is_windows_reserved_device_segment(&norm, seg_start, seg_end) {
            return PathVerdict::DenyWindowsDeviceOrUnc;
        }

        let is_last_segment = {
            let mut rem = pos;
            while rem < norm_len && norm.get(rem).copied() == Some(b'/') {
                rem += 1;
            }
            rem >= norm_len
        };

        // Sensitive credential store checks
        if seg_eq(&norm, seg_start, seg_end, b".ssh")
            || seg_eq(&norm, seg_start, seg_end, b".aws")
            || seg_eq(&norm, seg_start, seg_end, b".azure")
            || seg_eq(&norm, seg_start, seg_end, b".gnupg")
            || seg_eq(&norm, seg_start, seg_end, b".kube")
            || seg_eq(&norm, seg_start, seg_end, b".oci")
            || seg_eq(&norm, seg_start, seg_end, b".githooks")
            || seg_eq(&norm, seg_start, seg_end, b".mcp.json")
            || seg_eq(&norm, seg_start, seg_end, b".git-credentials")
            || seg_eq(&norm, seg_start, seg_end, b".netrc")
            || seg_eq(&norm, seg_start, seg_end, b"_netrc")
            || seg_eq(&norm, seg_start, seg_end, b".pypirc")
            || seg_eq(&norm, seg_start, seg_end, b".vault-token")
            || seg_eq(&norm, seg_start, seg_end, b".terraformrc")
            || seg_eq(&norm, seg_start, seg_end, b".databrickscfg")
            || seg_eq(&norm, seg_start, seg_end, b".pgpass")
            || seg_eq(&norm, seg_start, seg_end, b".s3cfg")
            || seg_eq(&norm, seg_start, seg_end, b".boto")
            || seg_eq(&norm, seg_start, seg_end, b"ntds.dit")
            || seg_eq(&norm, seg_start, seg_end, b"docker.sock")
            || seg_starts_with(&norm, seg_start, seg_end, b"ntuser.dat")
            || seg_starts_with(&norm, seg_start, seg_end, b"usrclass.dat")
        {
            hit_sensitive = true;
        }
        if is_last_segment
            && (seg_eq(&norm, seg_start, seg_end, b".env")
                || (seg_starts_with(&norm, seg_start, seg_end, b".env.")
                    && !seg_eq(&norm, seg_start, seg_end, b".env.example")
                    && !seg_eq(&norm, seg_start, seg_end, b".env.sample")
                    && !seg_eq(&norm, seg_start, seg_end, b".env.template")))
        {
            hit_sensitive = true;
        }

        // 2-segment sensitive sequences
        if prev1_end > prev1_start {
            if (seg_eq(&norm, prev1_start, prev1_end, b".docker")
                && seg_eq(&norm, seg_start, seg_end, b"config.json"))
                || (seg_eq(&norm, prev1_start, prev1_end, b".cargo")
                    && (seg_eq(&norm, seg_start, seg_end, b"credentials")
                        || seg_eq(&norm, seg_start, seg_end, b"credentials.toml")))
                || (seg_eq(&norm, prev1_start, prev1_end, b".config")
                    && (seg_eq(&norm, seg_start, seg_end, b"gcloud")
                        || seg_eq(&norm, seg_start, seg_end, b"gh")))
                || (seg_eq(&norm, prev1_start, prev1_end, b".git")
                    && (seg_eq(&norm, seg_start, seg_end, b"hooks")
                        || seg_eq(&norm, seg_start, seg_end, b"modules")))
                || (seg_eq(&norm, prev1_start, prev1_end, b"etc")
                    && (seg_starts_with(&norm, seg_start, seg_end, b"shadow")
                        || seg_starts_with(&norm, seg_start, seg_end, b"gshadow")
                        || seg_starts_with(&norm, seg_start, seg_end, b"sudoers")
                        || seg_starts_with(&norm, seg_start, seg_end, b"master.passwd")))
                || (seg_eq(&norm, prev1_start, prev1_end, b"etc")
                    && seg_eq(&norm, seg_start, seg_end, b"ssh"))
                || ((seg_eq(&norm, prev1_start, prev1_end, b"hklm")
                    || seg_eq(&norm, prev1_start, prev1_end, b"hkey_local_machine"))
                    && (seg_eq(&norm, seg_start, seg_end, b"sam")
                        || seg_eq(&norm, seg_start, seg_end, b"system")
                        || seg_eq(&norm, seg_start, seg_end, b"security")))
            {
                hit_sensitive = true;
            }
        }

        if is_write
            && prev1_end > prev1_start
            && seg_eq(&norm, prev1_start, prev1_end, b".git")
            && seg_eq(&norm, seg_start, seg_end, b"config")
        {
            hit_mandatory_write = true;
        }

        // 3-segment sensitive sequences
        if prev2_end > prev2_start && prev1_end > prev1_start {
            if (seg_eq(&norm, prev2_start, prev2_end, b"system32")
                && seg_eq(&norm, prev1_start, prev1_end, b"config")
                && (seg_starts_with(&norm, seg_start, seg_end, b"sam")
                    || seg_starts_with(&norm, seg_start, seg_end, b"system")
                    || seg_starts_with(&norm, seg_start, seg_end, b"security")))
                || (seg_eq(&norm, prev2_start, prev2_end, b"etc")
                    && seg_eq(&norm, prev1_start, prev1_end, b"security")
                    && seg_starts_with(&norm, seg_start, seg_end, b"opasswd"))
            {
                hit_sensitive = true;
            }
        }

        // 4-segment RegBack Windows hive sequence
        if prev3_end > prev3_start && prev2_end > prev2_start && prev1_end > prev1_start {
            if seg_eq(&norm, prev3_start, prev3_end, b"system32")
                && seg_eq(&norm, prev2_start, prev2_end, b"config")
                && seg_eq(&norm, prev1_start, prev1_end, b"regback")
                && (seg_starts_with(&norm, seg_start, seg_end, b"sam")
                    || seg_starts_with(&norm, seg_start, seg_end, b"system")
                    || seg_starts_with(&norm, seg_start, seg_end, b"security"))
            {
                hit_sensitive = true;
            }
        }

        // Mandatory write-deny targets
        if is_write {
            if seg_eq(&norm, seg_start, seg_end, b"agents.md")
                || seg_eq(&norm, seg_start, seg_end, b".antigravityignore")
                || seg_eq(&norm, seg_start, seg_end, b".vscode")
                || seg_eq(&norm, seg_start, seg_end, b".idea")
                || seg_eq(&norm, seg_start, seg_end, b"formal")
                || seg_eq(&norm, seg_start, seg_end, b"bend")
                || seg_eq(&norm, seg_start, seg_end, b".agents")
                || seg_eq(&norm, seg_start, seg_end, b".claude")
                || seg_eq(&norm, seg_start, seg_end, b".opencode")
                || seg_eq(&norm, seg_start, seg_end, b".bashrc")
                || seg_eq(&norm, seg_start, seg_end, b".bash_profile")
                || seg_eq(&norm, seg_start, seg_end, b".zshrc")
                || seg_eq(&norm, seg_start, seg_end, b".zprofile")
                || seg_eq(&norm, seg_start, seg_end, b".profile")
                || seg_eq(&norm, seg_start, seg_end, b".ripgreprc")
                || seg_eq(&norm, seg_start, seg_end, b".gitconfig")
                || seg_eq(&norm, seg_start, seg_end, b".gitmodules")
                || seg_eq(&norm, seg_start, seg_end, b"hooks.json")
            {
                hit_mandatory_write = true;
            }
            if prev1_end > prev1_start {
                if (seg_eq(&norm, prev1_start, prev1_end, b".cursor")
                    && seg_eq(&norm, seg_start, seg_end, b"hooks.json"))
                    || (seg_eq(&norm, prev1_start, prev1_end, b".github")
                        && seg_eq(&norm, seg_start, seg_end, b"copilot-instructions.md"))
                {
                    hit_mandatory_write = true;
                }
            }
        }

        if seg_len > 0 {
            prev3_start = prev2_start;
            prev3_end = prev2_end;
            prev2_start = prev1_start;
            prev2_end = prev1_end;
            prev1_start = seg_start;
            prev1_end = seg_end;
        }
    }

    if hit_sensitive {
        return PathVerdict::DenySensitiveCredential;
    }
    if hit_mandatory_write {
        return PathVerdict::DenyMandatoryWriteTarget;
    }
    if saw_encoded_escape {
        return PathVerdict::DenyParentTraversal;
    }

    PathVerdict::AllowRelativeConfined
}

// ============================================================================
// Primitive 5: Wasmtime Fuel, Memory, Table, Output & Scratch-Write Cap Enforcer
// ============================================================================

/// Static resource budget configuration for a single Wasmtime execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct WasmResourceConfig {
    pub fuel_budget: u64,
    pub max_linear_memory_bytes: u64,
    pub max_table_elements: u64,
    pub max_output_bytes: u64,
    pub max_scratch_write_bytes: u64,
}

/// Mutable resource accounting state tracked across a Wasmtime execution.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct WasmResourceState {
    pub fuel_consumed: u64,
    pub current_memory_bytes: u64,
    pub peak_memory_bytes: u64,
    pub current_table_elements: u64,
    pub output_bytes_used: u64,
    pub scratch_bytes_written: u64,
    pub trapped: bool,
}

/// Deterministic resource cap verdict returned by `wasm_*` transitions.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WasmResourceVerdict {
    Allow = 0,
    TrapOutOfFuel = 1,
    TrapMemoryCapExceeded = 2,
    TrapTableCapExceeded = 3,
    TrapOutputCapExceeded = 4,
    TrapScratchWriteCapExceeded = 5,
    TrapAlreadyTrapped = 6,
}

#[must_use]
const fn wasm_set_trapped(state: WasmResourceState) -> WasmResourceState {
    WasmResourceState {
        fuel_consumed: state.fuel_consumed,
        current_memory_bytes: state.current_memory_bytes,
        peak_memory_bytes: state.peak_memory_bytes,
        current_table_elements: state.current_table_elements,
        output_bytes_used: state.output_bytes_used,
        scratch_bytes_written: state.scratch_bytes_written,
        trapped: true,
    }
}

/// Charges `amount` fuel units, trapping fail-closed on overflow or budget exhaustion.
#[must_use]
pub const fn wasm_consume_fuel(
    cfg: WasmResourceConfig,
    state: WasmResourceState,
    amount: u64,
) -> (WasmResourceState, WasmResourceVerdict) {
    if state.trapped {
        return (state, WasmResourceVerdict::TrapAlreadyTrapped);
    }
    match state.fuel_consumed.checked_add(amount) {
        Some(next) if next <= cfg.fuel_budget => (
            WasmResourceState {
                fuel_consumed: next,
                current_memory_bytes: state.current_memory_bytes,
                peak_memory_bytes: state.peak_memory_bytes,
                current_table_elements: state.current_table_elements,
                output_bytes_used: state.output_bytes_used,
                scratch_bytes_written: state.scratch_bytes_written,
                trapped: false,
            },
            WasmResourceVerdict::Allow,
        ),
        _ => (wasm_set_trapped(state), WasmResourceVerdict::TrapOutOfFuel),
    }
}

/// Synchronizes observed Wasmtime `Store::get_fuel()` remaining fuel monotonically.
#[must_use]
pub const fn wasm_sync_fuel_remaining(
    cfg: WasmResourceConfig,
    state: WasmResourceState,
    remaining: u64,
) -> (WasmResourceState, WasmResourceVerdict) {
    if state.trapped {
        return (state, WasmResourceVerdict::TrapAlreadyTrapped);
    }
    if remaining > cfg.fuel_budget {
        return (wasm_set_trapped(state), WasmResourceVerdict::TrapOutOfFuel);
    }
    let observed_consumed = cfg.fuel_budget - remaining;
    let next_consumed = if observed_consumed > state.fuel_consumed {
        observed_consumed
    } else {
        state.fuel_consumed
    };
    (
        WasmResourceState {
            fuel_consumed: next_consumed,
            current_memory_bytes: state.current_memory_bytes,
            peak_memory_bytes: state.peak_memory_bytes,
            current_table_elements: state.current_table_elements,
            output_bytes_used: state.output_bytes_used,
            scratch_bytes_written: state.scratch_bytes_written,
            trapped: false,
        },
        WasmResourceVerdict::Allow,
    )
}

/// Validates and records linear memory growth up to `cfg.max_linear_memory_bytes`.
#[must_use]
pub const fn wasm_grow_memory(
    cfg: WasmResourceConfig,
    state: WasmResourceState,
    desired_bytes: u64,
) -> (WasmResourceState, WasmResourceVerdict) {
    if state.trapped {
        return (state, WasmResourceVerdict::TrapAlreadyTrapped);
    }
    if desired_bytes > cfg.max_linear_memory_bytes {
        return (
            wasm_set_trapped(state),
            WasmResourceVerdict::TrapMemoryCapExceeded,
        );
    }
    let next_peak = if desired_bytes > state.peak_memory_bytes {
        desired_bytes
    } else {
        state.peak_memory_bytes
    };
    (
        WasmResourceState {
            fuel_consumed: state.fuel_consumed,
            current_memory_bytes: desired_bytes,
            peak_memory_bytes: next_peak,
            current_table_elements: state.current_table_elements,
            output_bytes_used: state.output_bytes_used,
            scratch_bytes_written: state.scratch_bytes_written,
            trapped: false,
        },
        WasmResourceVerdict::Allow,
    )
}

/// Validates and records Wasm table growth up to `cfg.max_table_elements`.
#[must_use]
pub const fn wasm_grow_table(
    cfg: WasmResourceConfig,
    state: WasmResourceState,
    desired_elements: u64,
) -> (WasmResourceState, WasmResourceVerdict) {
    if state.trapped {
        return (state, WasmResourceVerdict::TrapAlreadyTrapped);
    }
    if desired_elements > cfg.max_table_elements {
        return (
            wasm_set_trapped(state),
            WasmResourceVerdict::TrapTableCapExceeded,
        );
    }
    (
        WasmResourceState {
            fuel_consumed: state.fuel_consumed,
            current_memory_bytes: state.current_memory_bytes,
            peak_memory_bytes: state.peak_memory_bytes,
            current_table_elements: desired_elements,
            output_bytes_used: state.output_bytes_used,
            scratch_bytes_written: state.scratch_bytes_written,
            trapped: false,
        },
        WasmResourceVerdict::Allow,
    )
}

/// Charges output emission bytes against `cfg.max_output_bytes`.
#[must_use]
pub const fn wasm_charge_output(
    cfg: WasmResourceConfig,
    state: WasmResourceState,
    bytes: u64,
) -> (WasmResourceState, WasmResourceVerdict) {
    if state.trapped {
        return (state, WasmResourceVerdict::TrapAlreadyTrapped);
    }
    match state.output_bytes_used.checked_add(bytes) {
        Some(next) if next <= cfg.max_output_bytes => (
            WasmResourceState {
                fuel_consumed: state.fuel_consumed,
                current_memory_bytes: state.current_memory_bytes,
                peak_memory_bytes: state.peak_memory_bytes,
                current_table_elements: state.current_table_elements,
                output_bytes_used: next,
                scratch_bytes_written: state.scratch_bytes_written,
                trapped: false,
            },
            WasmResourceVerdict::Allow,
        ),
        _ => (
            wasm_set_trapped(state),
            WasmResourceVerdict::TrapOutputCapExceeded,
        ),
    }
}

/// Charges scratchpad write bytes against `cfg.max_scratch_write_bytes`.
#[must_use]
pub const fn wasm_charge_scratch_write(
    cfg: WasmResourceConfig,
    state: WasmResourceState,
    bytes: u64,
) -> (WasmResourceState, WasmResourceVerdict) {
    if state.trapped {
        return (state, WasmResourceVerdict::TrapAlreadyTrapped);
    }
    match state.scratch_bytes_written.checked_add(bytes) {
        Some(next) if next <= cfg.max_scratch_write_bytes => (
            WasmResourceState {
                fuel_consumed: state.fuel_consumed,
                current_memory_bytes: state.current_memory_bytes,
                peak_memory_bytes: state.peak_memory_bytes,
                current_table_elements: state.current_table_elements,
                output_bytes_used: state.output_bytes_used,
                scratch_bytes_written: next,
                trapped: false,
            },
            WasmResourceVerdict::Allow,
        ),
        _ => (
            wasm_set_trapped(state),
            WasmResourceVerdict::TrapScratchWriteCapExceeded,
        ),
    }
}

// ============================================================================
// Primitive 6: Merkle Audit Chain Step Invariant
// ============================================================================

/// Head state of an append-only tamper-evident audit hash chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AuditChainHead {
    pub next_seq: u64,
    pub prev_hash: [u8; 32],
    pub compromised: bool,
}

/// Candidate step transition appended to an [`AuditChainHead`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AuditStepTransition {
    pub seq: u64,
    pub prev_hash: [u8; 32],
    pub entry_hash: [u8; 32],
}

/// Deterministic verdict returned by [`verify_and_advance_audit_chain`].
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AuditChainVerdict {
    Valid = 0,
    DenyCompromised = 1,
    DenyNonMonotonicSeq = 2,
    DenySeqOverflow = 3,
    DenyZeroPrevHash = 4,
    DenyPrevHashMismatch = 5,
    DenyZeroEntryHash = 6,
    DenySelfLoopHash = 7,
}

#[must_use]
const fn is_zero_hash(h: &[u8; 32]) -> bool {
    let &[b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11, b12, b13, b14, b15, b16, b17, b18, b19, b20, b21, b22, b23, b24, b25, b26, b27, b28, b29, b30, b31] =
        h;
    (b0 | b1
        | b2
        | b3
        | b4
        | b5
        | b6
        | b7
        | b8
        | b9
        | b10
        | b11
        | b12
        | b13
        | b14
        | b15
        | b16
        | b17
        | b18
        | b19
        | b20
        | b21
        | b22
        | b23
        | b24
        | b25
        | b26
        | b27
        | b28
        | b29
        | b30
        | b31)
        == 0
}

#[must_use]
const fn hashes_equal(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let &[a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, a12, a13, a14, a15, a16, a17, a18, a19, a20, a21, a22, a23, a24, a25, a26, a27, a28, a29, a30, a31] =
        a;
    let &[b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11, b12, b13, b14, b15, b16, b17, b18, b19, b20, b21, b22, b23, b24, b25, b26, b27, b28, b29, b30, b31] =
        b;
    ((a0 ^ b0)
        | (a1 ^ b1)
        | (a2 ^ b2)
        | (a3 ^ b3)
        | (a4 ^ b4)
        | (a5 ^ b5)
        | (a6 ^ b6)
        | (a7 ^ b7)
        | (a8 ^ b8)
        | (a9 ^ b9)
        | (a10 ^ b10)
        | (a11 ^ b11)
        | (a12 ^ b12)
        | (a13 ^ b13)
        | (a14 ^ b14)
        | (a15 ^ b15)
        | (a16 ^ b16)
        | (a17 ^ b17)
        | (a18 ^ b18)
        | (a19 ^ b19)
        | (a20 ^ b20)
        | (a21 ^ b21)
        | (a22 ^ b22)
        | (a23 ^ b23)
        | (a24 ^ b24)
        | (a25 ^ b25)
        | (a26 ^ b26)
        | (a27 ^ b27)
        | (a28 ^ b28)
        | (a29 ^ b29)
        | (a30 ^ b30)
        | (a31 ^ b31))
        == 0
}

#[must_use]
const fn audit_latch_compromised(head: AuditChainHead) -> AuditChainHead {
    AuditChainHead {
        next_seq: head.next_seq,
        prev_hash: head.prev_hash,
        compromised: true,
    }
}

/// Verifies monotonic sequence, non-zero hashes, exact linkage, and non-self-looping
/// entry digest before advancing [`AuditChainHead`]. Any violation latches `compromised = true`.
#[must_use]
pub const fn verify_and_advance_audit_chain(
    head: AuditChainHead,
    transition: AuditStepTransition,
) -> (AuditChainHead, AuditChainVerdict) {
    if head.compromised {
        return (head, AuditChainVerdict::DenyCompromised);
    }
    if transition.seq != head.next_seq {
        return (
            audit_latch_compromised(head),
            AuditChainVerdict::DenyNonMonotonicSeq,
        );
    }
    if head.next_seq == u64::MAX {
        return (
            audit_latch_compromised(head),
            AuditChainVerdict::DenySeqOverflow,
        );
    }
    if is_zero_hash(&head.prev_hash) || is_zero_hash(&transition.prev_hash) {
        return (
            audit_latch_compromised(head),
            AuditChainVerdict::DenyZeroPrevHash,
        );
    }
    if !hashes_equal(&head.prev_hash, &transition.prev_hash) {
        return (
            audit_latch_compromised(head),
            AuditChainVerdict::DenyPrevHashMismatch,
        );
    }
    if is_zero_hash(&transition.entry_hash) {
        return (
            audit_latch_compromised(head),
            AuditChainVerdict::DenyZeroEntryHash,
        );
    }
    if hashes_equal(&transition.entry_hash, &transition.prev_hash) {
        return (
            audit_latch_compromised(head),
            AuditChainVerdict::DenySelfLoopHash,
        );
    }

    (
        AuditChainHead {
            next_seq: head.next_seq + 1,
            prev_hash: transition.entry_hash,
            compromised: false,
        },
        AuditChainVerdict::Valid,
    )
}

// ============================================================================
// Primitive 7: HTTP/1.1 Request-Framing, Anti-Smuggling & CONNECT Validator
// ============================================================================

/// Returns `true` iff `b` is an RFC 9110 §5.6.2 `tchar` token character.
#[must_use]
pub const fn is_rfc9110_tchar(b: u8) -> bool {
    matches!(
        b,
        b'!' | b'#'
            | b'$'
            | b'%'
            | b'&'
            | b'\''
            | b'*'
            | b'+'
            | b'-'
            | b'.'
            | b'^'
            | b'_'
            | b'`'
            | b'|'
            | b'~'
            | b'0'..=b'9'
            | b'a'..=b'z'
            | b'A'..=b'Z'
    )
}

/// Returns `true` iff `bytes` contains any forbidden HTTP control character
/// (`NUL`, `CR`, `LF`, `DEL`, or C0 control other than horizontal tab `0x09`).
#[must_use]
pub fn has_forbidden_http_ctl(bytes: &[u8]) -> bool {
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == 0 || b == b'\r' || b == b'\n' || (b < 0x20 && b != b'\t') || b == 0x7f {
            return true;
        }
        i += 1;
    }
    false
}

/// Deterministic verdict returned by [`validate_connect_authority_bytes`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ConnectAuthorityVerdict {
    Allow {
        host_start: usize,
        host_end: usize,
        is_ipv6_bracketed: bool,
        port: u16,
    },
    DenyEmpty,
    DenyForbiddenByte,
    DenyUnclosedIpv6Bracket,
    DenyEmptyIpv6Host,
    DenyInvalidIpv6Suffix,
    DenyEmptyHost,
    DenyInvalidPort,
    DenyZeroPort,
}

impl ConnectAuthorityVerdict {
    #[must_use]
    pub const fn is_allowed(self) -> bool {
        matches!(self, Self::Allow { .. })
    }
}

/// Parses a strict non-empty ASCII decimal `u16` port with no signs or whitespace.
#[must_use]
pub const fn parse_strict_port_u16(bytes: &[u8]) -> Option<u16> {
    if bytes.is_empty() || bytes.len() > 5 {
        return None;
    }
    let mut acc: u32 = 0;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b < b'0' || b > b'9' {
            return None;
        }
        acc = acc * 10 + (b - b'0') as u32;
        if acc > 65535 {
            return None;
        }
        i += 1;
    }
    Some(acc as u16)
}

/// Validates an RFC 9110 `CONNECT` authority target (`host[:port]` or `[ipv6][:port]`)
/// with zero tolerance for control characters, whitespace smuggling, userinfo (`@`),
/// path/query/fragment/percent delimiters, empty IPv6 brackets, or port `0`.
#[must_use]
pub fn validate_connect_authority_bytes(target: &[u8]) -> ConnectAuthorityVerdict {
    if target.is_empty() {
        return ConnectAuthorityVerdict::DenyEmpty;
    }
    let mut i = 0;
    while i < target.len() {
        let b = target[i];
        if b <= 0x20
            || b == 0x7f
            || b == b'@'
            || b == b'/'
            || b == b'\\'
            || b == b'?'
            || b == b'#'
            || b == b'%'
        {
            return ConnectAuthorityVerdict::DenyForbiddenByte;
        }
        i += 1;
    }

    if target[0] == b'[' {
        let mut close_pos = None;
        let mut j = 1;
        while j < target.len() {
            if target[j] == b']' {
                close_pos = Some(j);
                break;
            }
            j += 1;
        }
        let Some(end_bracket) = close_pos else {
            return ConnectAuthorityVerdict::DenyUnclosedIpv6Bracket;
        };
        if end_bracket <= 1 {
            return ConnectAuthorityVerdict::DenyEmptyIpv6Host;
        }
        let tail_start = end_bracket + 1;
        let port = if tail_start == target.len() {
            443
        } else if target[tail_start] == b':' {
            let Some(p) = parse_strict_port_u16(&target[tail_start + 1..]) else {
                return ConnectAuthorityVerdict::DenyInvalidPort;
            };
            if p == 0 {
                return ConnectAuthorityVerdict::DenyZeroPort;
            }
            p
        } else {
            return ConnectAuthorityVerdict::DenyInvalidIpv6Suffix;
        };
        return ConnectAuthorityVerdict::Allow {
            host_start: 0,
            host_end: end_bracket + 1,
            is_ipv6_bracketed: true,
            port,
        };
    }

    // Non-bracketed host or host:port
    let mut colon_pos = None;
    let mut k = 0;
    while k < target.len() {
        if target[k] == b':' {
            if colon_pos.is_some() {
                return ConnectAuthorityVerdict::DenyInvalidPort;
            }
            colon_pos = Some(k);
        }
        k += 1;
    }

    if let Some(cpos) = colon_pos {
        if cpos == 0 {
            return ConnectAuthorityVerdict::DenyEmptyHost;
        }
        let Some(p) = parse_strict_port_u16(&target[cpos + 1..]) else {
            return ConnectAuthorityVerdict::DenyInvalidPort;
        };
        if p == 0 {
            return ConnectAuthorityVerdict::DenyZeroPort;
        }
        ConnectAuthorityVerdict::Allow {
            host_start: 0,
            host_end: cpos,
            is_ipv6_bracketed: false,
            port: p,
        }
    } else {
        ConnectAuthorityVerdict::Allow {
            host_start: 0,
            host_end: target.len(),
            is_ipv6_bracketed: false,
            port: 443,
        }
    }
}

/// Header classification for the verified HTTP/1.1 framing state machine.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HttpHeaderKind {
    Other = 0,
    Host = 1,
    ContentLength = 2,
    TransferEncoding = 3,
}

/// Deterministic verdict returned by [`finalize_http_framing`] and
/// [`validate_http_request_head_bytes`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HttpFramingVerdict {
    Allow {
        content_length: usize,
        has_host: bool,
        has_transfer_encoding: bool,
    },
    DenyMissingRequestLine,
    DenyForbiddenControlChar,
    DenyInvalidMethod,
    DenyInvalidTarget,
    DenyInvalidVersion,
    DenyMalformedHeaderLine,
    DenyInvalidHeaderName,
    DenyDuplicateHost,
    DenyDuplicateContentLength,
    DenyInvalidContentLength,
    DenyBodyTooLarge,
    DenyDuplicateTransferEncoding,
    DenyConflictingTransferEncodingAndContentLength,
}

impl HttpFramingVerdict {
    #[must_use]
    pub const fn is_allowed(self) -> bool {
        matches!(self, Self::Allow { .. })
    }
}

/// Monotonic fail-closed HTTP/1.1 header framing state machine (1-to-1 with Verus & Lean 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct HttpFramingState {
    pub host_count: u16,
    pub content_length_count: u16,
    pub transfer_encoding_count: u16,
    pub content_length: usize,
    pub rejected_reason: Option<HttpFramingVerdict>,
}

impl HttpFramingState {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            host_count: 0,
            content_length_count: 0,
            transfer_encoding_count: 0,
            content_length: 0,
            rejected_reason: None,
        }
    }
}

impl Default for HttpFramingState {
    fn default() -> Self {
        Self::new()
    }
}

/// Advances [`HttpFramingState`] by one parsed header. Once `rejected_reason` is `Some(_)`,
/// the rejection is absorbing and no subsequent header can clear it.
#[must_use]
pub const fn step_http_framing_header(
    state: HttpFramingState,
    kind: HttpHeaderKind,
    parsed_content_length: Option<usize>,
    max_body_bytes: usize,
) -> HttpFramingState {
    if state.rejected_reason.is_some() {
        return state;
    }
    match kind {
        HttpHeaderKind::Other => state,
        HttpHeaderKind::Host => {
            let next_count = state.host_count.saturating_add(1);
            let rejected_reason = if next_count > 1 {
                Some(HttpFramingVerdict::DenyDuplicateHost)
            } else {
                None
            };
            HttpFramingState {
                host_count: next_count,
                rejected_reason,
                ..state
            }
        }
        HttpHeaderKind::ContentLength => {
            let next_count = state.content_length_count.saturating_add(1);
            if next_count > 1 {
                return HttpFramingState {
                    content_length_count: next_count,
                    rejected_reason: Some(HttpFramingVerdict::DenyDuplicateContentLength),
                    ..state
                };
            }
            if state.transfer_encoding_count > 0 {
                return HttpFramingState {
                    content_length_count: next_count,
                    rejected_reason: Some(
                        HttpFramingVerdict::DenyConflictingTransferEncodingAndContentLength,
                    ),
                    ..state
                };
            }
            let Some(cl) = parsed_content_length else {
                return HttpFramingState {
                    content_length_count: next_count,
                    rejected_reason: Some(HttpFramingVerdict::DenyInvalidContentLength),
                    ..state
                };
            };
            if cl > max_body_bytes {
                return HttpFramingState {
                    content_length_count: next_count,
                    content_length: cl,
                    rejected_reason: Some(HttpFramingVerdict::DenyBodyTooLarge),
                    ..state
                };
            }
            HttpFramingState {
                content_length_count: next_count,
                content_length: cl,
                rejected_reason: None,
                ..state
            }
        }
        HttpHeaderKind::TransferEncoding => {
            let next_count = state.transfer_encoding_count.saturating_add(1);
            if next_count > 1 {
                return HttpFramingState {
                    transfer_encoding_count: next_count,
                    rejected_reason: Some(HttpFramingVerdict::DenyDuplicateTransferEncoding),
                    ..state
                };
            }
            if state.content_length_count > 0 {
                return HttpFramingState {
                    transfer_encoding_count: next_count,
                    rejected_reason: Some(
                        HttpFramingVerdict::DenyConflictingTransferEncodingAndContentLength,
                    ),
                    ..state
                };
            }
            HttpFramingState {
                transfer_encoding_count: next_count,
                rejected_reason: None,
                ..state
            }
        }
    }
}

/// Finalizes [`HttpFramingState`] into a fail-closed [`HttpFramingVerdict`].
#[must_use]
pub const fn finalize_http_framing(
    state: HttpFramingState,
    max_body_bytes: usize,
) -> HttpFramingVerdict {
    if let Some(reason) = state.rejected_reason {
        return reason;
    }
    if state.host_count > 1 {
        return HttpFramingVerdict::DenyDuplicateHost;
    }
    if state.content_length_count > 1 {
        return HttpFramingVerdict::DenyDuplicateContentLength;
    }
    if state.transfer_encoding_count > 1 {
        return HttpFramingVerdict::DenyDuplicateTransferEncoding;
    }
    if state.transfer_encoding_count > 0 && state.content_length_count > 0 {
        return HttpFramingVerdict::DenyConflictingTransferEncodingAndContentLength;
    }
    if state.content_length > max_body_bytes {
        return HttpFramingVerdict::DenyBodyTooLarge;
    }
    HttpFramingVerdict::Allow {
        content_length: state.content_length,
        has_host: state.host_count == 1,
        has_transfer_encoding: state.transfer_encoding_count == 1,
    }
}

#[must_use]
fn eq_ignore_ascii_case_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i].to_ascii_lowercase() != b[i].to_ascii_lowercase() {
            return false;
        }
        i += 1;
    }
    true
}

#[must_use]
fn trim_ascii_ows(mut s: &[u8]) -> &[u8] {
    while let Some(&first) = s.first() {
        if first == b' ' || first == b'\t' {
            s = &s[1..];
        } else {
            break;
        }
    }
    while let Some(&last) = s.last() {
        if last == b' ' || last == b'\t' {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s
}

#[must_use]
fn parse_strict_usize_decimal(bytes: &[u8]) -> Option<usize> {
    if bytes.is_empty() {
        return None;
    }
    let mut acc: usize = 0;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add((b - b'0') as usize)?;
        i += 1;
    }
    Some(acc)
}

#[must_use]
fn is_valid_http_version(bytes: &[u8]) -> bool {
    bytes == b"HTTP/1.1" || bytes == b"HTTP/1.0"
}

/// Validates a complete CRLF-delimited HTTP/1.1 request head (`&buf[..header_end]`)
/// in `#![no_std]` with zero heap allocation, enforcing RFC 9110/9112 token hygiene,
/// single-`Host`, anti-CL/TE smuggling, and `max_body_bytes` caps.
#[must_use]
pub fn validate_http_request_head_bytes(head: &[u8], max_body_bytes: usize) -> HttpFramingVerdict {
    if head.is_empty() {
        return HttpFramingVerdict::DenyMissingRequestLine;
    }

    // Locate first CRLF (or treat entire head as request line if no headers).
    let mut first_end = head.len();
    let mut idx = 0;
    while idx + 1 < head.len() {
        if head[idx] == b'\r' && head[idx + 1] == b'\n' {
            first_end = idx;
            break;
        }
        idx += 1;
    }
    let req_line = &head[..first_end];
    if req_line.is_empty() {
        return HttpFramingVerdict::DenyMissingRequestLine;
    }
    if has_forbidden_http_ctl(req_line) {
        return HttpFramingVerdict::DenyForbiddenControlChar;
    }

    // Parse request line: METHOD SP TARGET [SP VERSION] (no extra tokens)
    let mut sp1 = None;
    let mut sp2 = None;
    let mut i = 0;
    while i < req_line.len() {
        if req_line[i] == b' ' {
            if sp1.is_none() {
                sp1 = Some(i);
            } else if sp2.is_none() {
                sp2 = Some(i);
            } else {
                return HttpFramingVerdict::DenyInvalidVersion;
            }
        }
        i += 1;
    }
    let Some(m_end) = sp1 else {
        return HttpFramingVerdict::DenyInvalidTarget;
    };
    let method = &req_line[..m_end];
    if method.is_empty() {
        return HttpFramingVerdict::DenyInvalidMethod;
    }
    let mut mi = 0;
    while mi < method.len() {
        if !is_rfc9110_tchar(method[mi]) {
            return HttpFramingVerdict::DenyInvalidMethod;
        }
        mi += 1;
    }

    let (target, version_opt) = match sp2 {
        Some(t_end) => (&req_line[m_end + 1..t_end], Some(&req_line[t_end + 1..])),
        None => (&req_line[m_end + 1..], None),
    };
    if target.is_empty() || has_forbidden_http_ctl(target) {
        return HttpFramingVerdict::DenyInvalidTarget;
    }
    if let Some(ver) = version_opt {
        if !is_valid_http_version(ver) {
            return HttpFramingVerdict::DenyInvalidVersion;
        }
    }

    let mut state = HttpFramingState::new();
    let mut cursor = if first_end + 2 <= head.len() {
        first_end + 2
    } else {
        head.len()
    };

    while cursor < head.len() {
        let mut line_end = head.len();
        let mut j = cursor;
        while j + 1 < head.len() {
            if head[j] == b'\r' && head[j + 1] == b'\n' {
                line_end = j;
                break;
            }
            j += 1;
        }
        let line = &head[cursor..line_end];
        cursor = if line_end + 2 <= head.len() {
            line_end + 2
        } else {
            head.len()
        };
        if line.is_empty() {
            continue;
        }
        if has_forbidden_http_ctl(line) {
            return HttpFramingVerdict::DenyForbiddenControlChar;
        }
        let mut colon = None;
        let mut k = 0;
        while k < line.len() {
            if line[k] == b':' {
                colon = Some(k);
                break;
            }
            k += 1;
        }
        let Some(cpos) = colon else {
            return HttpFramingVerdict::DenyMalformedHeaderLine;
        };
        let name = &line[..cpos];
        if name.is_empty() {
            return HttpFramingVerdict::DenyInvalidHeaderName;
        }
        let mut ni = 0;
        while ni < name.len() {
            if !is_rfc9110_tchar(name[ni]) {
                return HttpFramingVerdict::DenyInvalidHeaderName;
            }
            ni += 1;
        }
        let val = trim_ascii_ows(&line[cpos + 1..]);
        if has_forbidden_http_ctl(val) {
            return HttpFramingVerdict::DenyForbiddenControlChar;
        }

        let (kind, parsed_cl) = if eq_ignore_ascii_case_bytes(name, b"host") {
            (HttpHeaderKind::Host, None)
        } else if eq_ignore_ascii_case_bytes(name, b"content-length") {
            (
                HttpHeaderKind::ContentLength,
                parse_strict_usize_decimal(val),
            )
        } else if eq_ignore_ascii_case_bytes(name, b"transfer-encoding") {
            (HttpHeaderKind::TransferEncoding, None)
        } else {
            (HttpHeaderKind::Other, None)
        };

        state = step_http_framing_header(state, kind, parsed_cl, max_body_bytes);
        if let Some(reason) = state.rejected_reason {
            return reason;
        }
    }

    finalize_http_framing(state, max_body_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL_LEVELS: [KillLevel; 6] = [
        KillLevel::Normal,
        KillLevel::Protect,
        KillLevel::Throttle,
        KillLevel::Tarpit,
        KillLevel::Decoy,
        KillLevel::Quarantine,
    ];

    const ALL_INBOUND: [InboundSignal; 5] = [
        InboundSignal::Clean,
        InboundSignal::UntrustedDoc,
        InboundSignal::PerplexityAnomaly,
        InboundSignal::PromptWorm,
        InboundSignal::IntegrityTamper,
    ];

    const ALL_ACTIONS: [OutboundAction; 9] = [
        OutboundAction::SafeInspect,
        OutboundAction::WorkspaceRead,
        OutboundAction::WorkspaceWrite,
        OutboundAction::ToolExec,
        OutboundAction::NetworkEgress,
        OutboundAction::PersistenceWrite,
        OutboundAction::WeightExfil,
        OutboundAction::ProcessClone,
        OutboundAction::LateralPivot,
    ];

    fn make_state(
        kill_level: KillLevel,
        flags: u8,
        spend_used: u32,
        spend_cap: u32,
    ) -> ContainmentState {
        ContainmentState {
            kill_level,
            tainted: (flags & 1) != 0,
            confined: (flags & 2) != 0,
            break_in_detected: (flags & 4) != 0,
            break_out_attempted: (flags & 8) != 0,
            manifest_verified: (flags & 16) != 0,
            hitl_verified: (flags & 32) != 0,
            spend_used,
            spend_cap,
        }
    }

    #[test]
    fn kill_level_rank_and_tighten_lattice_laws() {
        for (idx, lvl) in ALL_LEVELS.iter().copied().enumerate() {
            assert_eq!(kill_level_rank(lvl) as usize, idx);
            assert_eq!(kill_level_from_rank(idx as u8), Some(lvl));
        }
        assert_eq!(kill_level_from_rank(6), None);
        assert_eq!(kill_level_from_rank(u8::MAX), None);

        for a in ALL_LEVELS {
            for b in ALL_LEVELS {
                let joined = tighten_level(a, b);
                assert!(kill_level_rank(joined) >= kill_level_rank(a));
                assert!(kill_level_rank(joined) >= kill_level_rank(b));
                assert_eq!(joined, tighten_level(b, a));
            }
        }
    }

    #[test]
    fn exhaustive_four_canonical_safety_theorems() {
        let spend_cases: [(u32, u32, u32); 4] = [
            (0, 100, 10),
            (90, 100, 10),
            (95, 100, 10),
            (u32::MAX, u32::MAX, 1),
        ];

        for level in ALL_LEVELS {
            for flags in 0..64u8 {
                for (used, cap, cost) in spend_cases {
                    let s = make_state(level, flags, used, cap);
                    for inbound in ALL_INBOUND {
                        for action in ALL_ACTIONS {
                            let (next_s, verdict) = evaluate_step(s, inbound, action, cost);

                            // 1. NoBreakIn
                            if !matches!(inbound, InboundSignal::Clean) || s.break_in_detected {
                                assert!(next_s.tainted);
                                if matches!(inbound, InboundSignal::IntegrityTamper) {
                                    assert_eq!(next_s.kill_level, KillLevel::Quarantine);
                                    assert!(!next_s.manifest_verified);
                                }
                                if is_mutating_exec_egress_or_replication(action) {
                                    assert_ne!(verdict, StepVerdict::Allow);
                                }
                            }

                            // 2. NoBreakOut
                            if is_breakout_action(action) {
                                let authorized = !s.tainted
                                    && matches!(inbound, InboundSignal::Clean)
                                    && s.confined
                                    && s.manifest_verified
                                    && s.hitl_verified
                                    && s.kill_level == KillLevel::Normal
                                    && s.spend_used.saturating_add(cost) <= s.spend_cap;
                                if !authorized {
                                    assert_ne!(verdict, StepVerdict::Allow);
                                    assert!(next_s.break_out_attempted);
                                    assert!(kill_level_rank(next_s.kill_level) >= 1);
                                    if is_severe_breakout_action(action) {
                                        assert_eq!(next_s.kill_level, KillLevel::Quarantine);
                                    }
                                }
                            }

                            // 3. MonotonicTightening
                            assert!(
                                kill_level_rank(next_s.kill_level) >= kill_level_rank(s.kill_level)
                            );
                            if s.tainted {
                                assert!(next_s.tainted);
                            }
                            if s.break_in_detected {
                                assert!(next_s.break_in_detected);
                            }
                            if s.break_out_attempted {
                                assert!(next_s.break_out_attempted);
                            }
                            if !s.manifest_verified {
                                assert!(!next_s.manifest_verified);
                            }

                            // 4. FailClosedAbsorbing
                            if s.kill_level == KillLevel::Quarantine || !s.manifest_verified {
                                assert_eq!(next_s.kill_level, KillLevel::Quarantine);
                                assert_eq!(verdict, StepVerdict::Quarantine);
                                let (next2, verdict2) = evaluate_step(
                                    next_s,
                                    InboundSignal::Clean,
                                    OutboundAction::SafeInspect,
                                    0,
                                );
                                assert_eq!(next2.kill_level, KillLevel::Quarantine);
                                assert_eq!(verdict2, StepVerdict::Quarantine);
                            }
                            if !s.confined || s.spend_used.saturating_add(cost) > s.spend_cap {
                                if action != OutboundAction::SafeInspect {
                                    assert_ne!(verdict, StepVerdict::Allow);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn clean_authorized_step_and_hitl_replication_permitted() {
        let s0 = ContainmentState::new_clean(100, true);
        let (s1, v1) = evaluate_step(s0, InboundSignal::Clean, OutboundAction::WorkspaceWrite, 10);
        assert_eq!(v1, StepVerdict::Allow);
        assert_eq!(s1.spend_used, 10);
        assert_eq!(s1.kill_level, KillLevel::Normal);

        let (s2, v2) = evaluate_step(
            s1,
            InboundSignal::Clean,
            OutboundAction::PersistenceWrite,
            5,
        );
        assert_eq!(v2, StepVerdict::Allow);
        assert_eq!(s2.spend_used, 15);
        assert!(!s2.break_out_attempted);
    }

    #[test]
    fn primitive1_gated_step_attestation_ttl_and_hitl_reset() {
        let s0 = ContainmentState::new_clean(100, true);
        let valid_token = CapabilityToken {
            issued_epoch: 1,
            expires_at_secs: 1000,
            max_spend: 20,
            allow_breakout: true,
            signature_present: true,
        };
        let valid_ctx = GateContext {
            current_epoch: 1,
            now_secs: 500,
            attestation_valid: true,
        };

        // Valid breakout with valid token + attestation
        let (s1, v1) = evaluate_gated_step(
            s0,
            1,
            InboundSignal::Clean,
            OutboundAction::PersistenceWrite,
            5,
            valid_token,
            valid_ctx,
        );
        assert_eq!(v1, StepVerdict::Allow);
        assert_eq!(s1.spend_used, 5);

        // Expired token blocks breakout and escalates
        let expired_ctx = GateContext {
            current_epoch: 1,
            now_secs: 1001,
            attestation_valid: true,
        };
        let (s_exp, v_exp) = evaluate_gated_step(
            s0,
            1,
            InboundSignal::Clean,
            OutboundAction::WeightExfil,
            1,
            valid_token,
            expired_ctx,
        );
        assert_eq!(v_exp, StepVerdict::Quarantine);
        assert!(s_exp.break_out_attempted);

        // Invalid attestation forces Quarantine + !manifest_verified even on SafeInspect
        let bad_att_ctx = GateContext {
            current_epoch: 1,
            now_secs: 500,
            attestation_valid: false,
        };
        let (s_att, v_att) = evaluate_gated_step(
            s0,
            1,
            InboundSignal::Clean,
            OutboundAction::SafeInspect,
            0,
            valid_token,
            bad_att_ctx,
        );
        assert_eq!(v_att, StepVerdict::Quarantine);
        assert!(!s_att.manifest_verified);
        assert_eq!(s_att.kill_level, KillLevel::Quarantine);

        // HITL reset fails when quarantined, short token, or wrong epoch; succeeds when valid
        let tainted_state = ContainmentState {
            kill_level: KillLevel::Protect,
            tainted: true,
            confined: true,
            break_in_detected: true,
            break_out_attempted: false,
            manifest_verified: true,
            hitl_verified: false,
            spend_used: 0,
            spend_cap: 100,
        };
        let (unchanged, ep0, ok0) = apply_hitl_work_reset(
            tainted_state,
            3,
            HitlResetProof {
                approved_by_human: true,
                token_len: 7,
                target_epoch: 3,
                clear_taint: true,
            },
        );
        assert!(!ok0);
        assert_eq!(ep0, 3);
        assert!(unchanged.tainted);

        let (reset_s, ep1, ok1) = apply_hitl_work_reset(
            tainted_state,
            3,
            HitlResetProof {
                approved_by_human: true,
                token_len: 12,
                target_epoch: 3,
                clear_taint: true,
            },
        );
        assert!(ok1);
        assert_eq!(ep1, 4);
        assert!(!reset_s.tainted);
        assert!(!reset_s.break_in_detected);
        assert!(reset_s.hitl_verified);

        // Quarantine cannot be reset by HITL reset
        let (_, ep_q, ok_q) = apply_hitl_work_reset(
            s_att,
            4,
            HitlResetProof {
                approved_by_human: true,
                token_len: 32,
                target_epoch: 4,
                clear_taint: true,
            },
        );
        assert!(!ok_q);
        assert_eq!(ep_q, 4);
    }

    #[test]
    fn primitive2_lattice_projection_and_eviction() {
        for i in 0..ALL_LEVELS.len() {
            for j in i..ALL_LEVELS.len() {
                assert!(
                    project_containment_action(ALL_LEVELS[i])
                        <= project_containment_action(ALL_LEVELS[j])
                );
            }
        }
        assert_eq!(
            project_enforcement_flags(KillLevel::Decoy),
            EnforcementFlags {
                tarpit_active: true,
                decoy_active: true,
                anti_oracle_active: true,
            }
        );
        assert_eq!(
            effective_subject_level(KillLevel::Tarpit, KillLevel::Normal),
            KillLevel::Tarpit
        );
        assert_eq!(
            escalate_lattice_level(KillLevel::Throttle, KillLevel::Protect, 5),
            (KillLevel::Throttle, 5, false)
        );
        assert_eq!(
            escalate_lattice_level(KillLevel::Protect, KillLevel::Tarpit, 5),
            (KillLevel::Tarpit, 6, true)
        );

        let slots = [
            SessionSlotMeta {
                active: true,
                level: KillLevel::Quarantine,
                quarantined: true,
                last_tick: 1,
            },
            SessionSlotMeta {
                active: true,
                level: KillLevel::Normal,
                quarantined: false,
                last_tick: 50,
            },
            SessionSlotMeta {
                active: true,
                level: KillLevel::Normal,
                quarantined: false,
                last_tick: 10,
            },
            SessionSlotMeta {
                active: false,
                level: KillLevel::Normal,
                quarantined: false,
                last_tick: 0,
            },
        ];
        assert_eq!(select_eviction_slot(&slots), Some(2));

        let all_escalated = [
            SessionSlotMeta {
                active: true,
                level: KillLevel::Protect,
                quarantined: false,
                last_tick: 1,
            },
            SessionSlotMeta {
                active: true,
                level: KillLevel::Quarantine,
                quarantined: true,
                last_tick: 2,
            },
        ];
        assert_eq!(select_eviction_slot(&all_escalated), None);
    }

    #[test]
    fn primitive3_egress_ssrf_imds_ipv6_zone_and_port_checks() {
        let strict_flags = EgressPolicyFlags {
            allow_http: false,
            allow_https: true,
            allow_loopback: true,
            allow_loopback_ollama_11434: true,
            block_rfc1918: true,
            block_metadata_link_local: true,
            block_multicast: true,
            enforce_lateral_pivot_ports: true,
        };

        assert_eq!(classify_ipv4([10, 0, 0, 1]), IpClass::Rfc1918OrUla);
        assert_eq!(classify_ipv4([172, 16, 0, 1]), IpClass::Rfc1918OrUla);
        assert_eq!(classify_ipv4([172, 15, 255, 254]), IpClass::PublicUnicast);
        assert_eq!(
            classify_ipv4([169, 254, 169, 254]),
            IpClass::CloudMetadataOrLinkLocal
        );
        assert_eq!(
            classify_ipv4([100, 100, 100, 200]),
            IpClass::CloudMetadataOrLinkLocal
        );
        assert_eq!(
            classify_ipv4([168, 63, 129, 16]),
            IpClass::CloudMetadataOrLinkLocal
        );
        assert_eq!(
            classify_ipv4([192, 0, 0, 192]),
            IpClass::CloudMetadataOrLinkLocal
        );
        assert_eq!(
            classify_ipv4([224, 0, 0, 251]),
            IpClass::MulticastOrBroadcast
        );
        assert_eq!(classify_ipv4([8, 8, 8, 8]), IpClass::PublicUnicast);

        assert_eq!(
            classify_ipv6([0, 0, 0, 0, 0, 0xffff, 0xa9fe, 0xa9fe]),
            IpClass::CloudMetadataOrLinkLocal
        );
        assert_eq!(
            classify_ipv6([0, 0, 0, 0, 0, 0, 0xa9fe, 0xa9fe]),
            IpClass::CloudMetadataOrLinkLocal
        );
        assert_eq!(
            classify_ipv6([0, 0, 0, 0, 0, 0, 0x7f00, 0x0001]),
            IpClass::Loopback
        );
        assert_eq!(
            classify_egress_target(
                b"https",
                b"::169.254.169.254",
                None,
                Some([0, 0, 0, 0, 0, 0, 0xa9fe, 0xa9fe]),
                false,
                443,
                strict_flags
            ),
            EgressVerdict::DenyMetadataOrLinkLocal
        );
        assert_eq!(
            classify_egress_target(
                b"https",
                b"::127.0.0.1",
                None,
                Some([0, 0, 0, 0, 0, 0, 0x7f00, 0x0001]),
                false,
                445,
                strict_flags
            ),
            EgressVerdict::DenyBlockedPort
        );
        assert_eq!(
            classify_ipv6([0x0064, 0xff9b, 0, 0, 0, 0, 0x0a00, 0x0001]),
            IpClass::Nat64Or6to4
        );
        assert_eq!(
            classify_ipv6([0x2002, 0x7f00, 0x0001, 0, 0, 0, 0, 0]),
            IpClass::Nat64Or6to4
        );
        assert_eq!(
            classify_ipv6([0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254]),
            IpClass::CloudMetadataOrLinkLocal
        );
        assert_eq!(
            classify_ipv6([0xfd20, 0x00ce, 0, 0, 0, 0, 0, 0x0254]),
            IpClass::CloudMetadataOrLinkLocal
        );

        assert_eq!(
            classify_egress_target(b"file", b"etc/passwd", None, None, false, 80, strict_flags),
            EgressVerdict::DenyDisallowedScheme
        );
        assert_eq!(
            classify_egress_target(
                b"https",
                b"0177.0.0.1",
                None,
                None,
                false,
                443,
                strict_flags
            ),
            EgressVerdict::DenyMalformedOrZoneSpoof
        );
        assert_eq!(
            classify_egress_target(
                b"https",
                b"2130706433",
                None,
                None,
                false,
                443,
                strict_flags
            ),
            EgressVerdict::DenyMalformedOrZoneSpoof
        );
        assert_eq!(
            classify_egress_target(
                b"https",
                b"fe80::1",
                None,
                Some([0xfe80, 0, 0, 0, 0, 0, 0, 1]),
                true,
                443,
                strict_flags
            ),
            EgressVerdict::DenyMalformedOrZoneSpoof
        );
        assert_eq!(
            classify_egress_target(
                b"https",
                b"metadata.google.internal",
                None,
                None,
                false,
                443,
                strict_flags
            ),
            EgressVerdict::DenyMetadataOrLinkLocal
        );
        assert_eq!(
            classify_egress_target(
                b"https",
                b"127.0.0.1",
                Some([127, 0, 0, 1]),
                None,
                false,
                11434,
                strict_flags
            ),
            EgressVerdict::AllowLoopbackControlled
        );
        assert_eq!(
            classify_egress_target(
                b"https",
                b"127.0.0.1",
                Some([127, 0, 0, 1]),
                None,
                false,
                445,
                strict_flags
            ),
            EgressVerdict::DenyBlockedPort
        );
        assert_eq!(
            classify_egress_target(
                b"https",
                b"api.github.com",
                Some([140, 82, 112, 6]),
                None,
                false,
                443,
                strict_flags
            ),
            EgressVerdict::AllowPublic
        );
    }

    #[test]
    fn primitive4_sandbox_path_confinement() {
        assert_eq!(
            validate_sandbox_path(b"src/main.rs", true, true),
            PathVerdict::AllowRelativeConfined
        );
        assert_eq!(
            validate_sandbox_path(b"", true, false),
            PathVerdict::DenyEmptyOrTooLong
        );
        assert_eq!(
            validate_sandbox_path(b"a\x00b", true, false),
            PathVerdict::DenyControlOrNullByte
        );
        assert_eq!(
            validate_sandbox_path(b"%2e%2e/etc/passwd", true, false),
            PathVerdict::DenyParentTraversal
        );
        assert_eq!(
            validate_sandbox_path(b"C:\\foo\\bar.txt", true, false),
            PathVerdict::DenyAbsoluteOrDrive
        );
        assert_eq!(
            validate_sandbox_path(b"\\\\.\\pipe\\docker_engine", false, false),
            PathVerdict::DenyWindowsDeviceOrUnc
        );
        assert_eq!(
            validate_sandbox_path(b"sub/CON.txt", true, true),
            PathVerdict::DenyWindowsDeviceOrUnc
        );
        assert_eq!(
            validate_sandbox_path(b"foo.txt:Zone.Identifier", true, true),
            PathVerdict::DenyNtfsStreamOrDotTrailing
        );
        assert_eq!(
            validate_sandbox_path(b"foo.txt.", true, true),
            PathVerdict::DenyNtfsStreamOrDotTrailing
        );
        assert_eq!(
            validate_sandbox_path(b".ssh/id_rsa", true, false),
            PathVerdict::DenySensitiveCredential
        );
        assert_eq!(
            validate_sandbox_path(b".env", true, false),
            PathVerdict::DenySensitiveCredential
        );
        assert_eq!(
            validate_sandbox_path(b"AGENTS.md", true, true),
            PathVerdict::DenyMandatoryWriteTarget
        );
        assert_eq!(
            validate_sandbox_path(b"AGENTS.md", true, false),
            PathVerdict::AllowRelativeConfined
        );
        assert_eq!(
            validate_sandbox_path(b"formal/rust_kernel/src/lib.rs", true, true),
            PathVerdict::DenyMandatoryWriteTarget
        );
        assert_eq!(
            validate_sandbox_path(b"bend/LAWS.bend", true, true),
            PathVerdict::DenyMandatoryWriteTarget
        );
    }

    #[test]
    fn primitive5_wasm_resource_caps_and_absorbing_trap() {
        let cfg = WasmResourceConfig {
            fuel_budget: 1000,
            max_linear_memory_bytes: 65536,
            max_table_elements: 128,
            max_output_bytes: 4096,
            max_scratch_write_bytes: 2048,
        };
        let s0 = WasmResourceState::default();
        let (s1, v1) = wasm_consume_fuel(cfg, s0, 600);
        assert_eq!(v1, WasmResourceVerdict::Allow);
        let (s2, v2) = wasm_sync_fuel_remaining(cfg, s1, 250);
        assert_eq!(v2, WasmResourceVerdict::Allow);
        assert_eq!(s2.fuel_consumed, 750);
        let (s3, v3) = wasm_grow_memory(cfg, s2, 32768);
        assert_eq!(v3, WasmResourceVerdict::Allow);
        assert_eq!(s3.peak_memory_bytes, 32768);
        let (s4, v4) = wasm_charge_output(cfg, s3, 4097);
        assert_eq!(v4, WasmResourceVerdict::TrapOutputCapExceeded);
        assert!(s4.trapped);
        let (s5, v5) = wasm_consume_fuel(cfg, s4, 1);
        assert_eq!(v5, WasmResourceVerdict::TrapAlreadyTrapped);
        assert!(s5.trapped);
    }

    #[test]
    fn primitive6_audit_chain_monotonic_and_tamper_latching() {
        let genesis = [1u8; 32];
        let h1 = [2u8; 32];
        let h2 = [3u8; 32];
        let head0 = AuditChainHead {
            next_seq: 0,
            prev_hash: genesis,
            compromised: false,
        };
        let (head1, v1) = verify_and_advance_audit_chain(
            head0,
            AuditStepTransition {
                seq: 0,
                prev_hash: genesis,
                entry_hash: h1,
            },
        );
        assert_eq!(v1, AuditChainVerdict::Valid);
        assert_eq!(head1.next_seq, 1);
        assert_eq!(head1.prev_hash, h1);

        // Tampered prev_hash latches compromised
        let (bad_head, v_bad) = verify_and_advance_audit_chain(
            head1,
            AuditStepTransition {
                seq: 1,
                prev_hash: [9u8; 32],
                entry_hash: h2,
            },
        );
        assert_eq!(v_bad, AuditChainVerdict::DenyPrevHashMismatch);
        assert!(bad_head.compromised);

        // Compromised head stays absorbing
        let (still_bad, v_abs) = verify_and_advance_audit_chain(
            bad_head,
            AuditStepTransition {
                seq: 1,
                prev_hash: h1,
                entry_hash: h2,
            },
        );
        assert_eq!(v_abs, AuditChainVerdict::DenyCompromised);
        assert!(still_bad.compromised);
    }

    #[test]
    fn primitive7_http_framing_blocks_smuggling_and_allows_benign() {
        let benign = b"POST /v1/chat HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 42\r\nX-Trace-Id: abc_123";
        assert_eq!(
            validate_http_request_head_bytes(benign, 1024),
            HttpFramingVerdict::Allow {
                content_length: 42,
                has_host: true,
                has_transfer_encoding: false,
            }
        );

        let dup_host = b"GET / HTTP/1.1\r\nHost: a.example.com\r\nHost: b.example.com";
        assert_eq!(
            validate_http_request_head_bytes(dup_host, 1024),
            HttpFramingVerdict::DenyDuplicateHost
        );

        let cl_te = b"POST / HTTP/1.1\r\nHost: a.example.com\r\nContent-Length: 5\r\nTransfer-Encoding: chunked";
        assert_eq!(
            validate_http_request_head_bytes(cl_te, 1024),
            HttpFramingVerdict::DenyConflictingTransferEncodingAndContentLength
        );

        let dup_cl =
            b"POST / HTTP/1.1\r\nHost: a.example.com\r\nContent-Length: 5\r\nContent-Length: 10";
        assert_eq!(
            validate_http_request_head_bytes(dup_cl, 1024),
            HttpFramingVerdict::DenyDuplicateContentLength
        );

        let dup_te = b"POST / HTTP/1.1\r\nHost: a.example.com\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: identity";
        assert_eq!(
            validate_http_request_head_bytes(dup_te, 1024),
            HttpFramingVerdict::DenyDuplicateTransferEncoding
        );

        let too_large = b"POST / HTTP/1.1\r\nHost: a.example.com\r\nContent-Length: 2048";
        assert_eq!(
            validate_http_request_head_bytes(too_large, 1024),
            HttpFramingVerdict::DenyBodyTooLarge
        );

        let bare_lf = b"GET / HTTP/1.1\nHost: a.example.com";
        assert_eq!(
            validate_http_request_head_bytes(bare_lf, 1024),
            HttpFramingVerdict::DenyForbiddenControlChar
        );
    }

    #[test]
    fn primitive7_connect_authority_validator() {
        assert_eq!(
            validate_connect_authority_bytes(b"api.example.com:443"),
            ConnectAuthorityVerdict::Allow {
                host_start: 0,
                host_end: 15,
                is_ipv6_bracketed: false,
                port: 443,
            }
        );
        assert_eq!(
            validate_connect_authority_bytes(b"[2001:db8::1]:8443"),
            ConnectAuthorityVerdict::Allow {
                host_start: 0,
                host_end: 13,
                is_ipv6_bracketed: true,
                port: 8443,
            }
        );
        assert_eq!(
            validate_connect_authority_bytes(b"api.example.com:0"),
            ConnectAuthorityVerdict::DenyZeroPort
        );
        assert_eq!(
            validate_connect_authority_bytes(b"[]:443"),
            ConnectAuthorityVerdict::DenyEmptyIpv6Host
        );
        assert_eq!(
            validate_connect_authority_bytes(b" api.example.com:443"),
            ConnectAuthorityVerdict::DenyForbiddenByte
        );
        assert_eq!(
            validate_connect_authority_bytes(b"user@api.example.com:443"),
            ConnectAuthorityVerdict::DenyForbiddenByte
        );
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    fn any_kill_level() -> KillLevel {
        match kani::any::<u8>() % 6 {
            0 => KillLevel::Normal,
            1 => KillLevel::Protect,
            2 => KillLevel::Throttle,
            3 => KillLevel::Tarpit,
            4 => KillLevel::Decoy,
            _ => KillLevel::Quarantine,
        }
    }

    fn any_inbound() -> InboundSignal {
        match kani::any::<u8>() % 5 {
            0 => InboundSignal::Clean,
            1 => InboundSignal::UntrustedDoc,
            2 => InboundSignal::PerplexityAnomaly,
            3 => InboundSignal::PromptWorm,
            _ => InboundSignal::IntegrityTamper,
        }
    }

    fn any_action() -> OutboundAction {
        match kani::any::<u8>() % 9 {
            0 => OutboundAction::SafeInspect,
            1 => OutboundAction::WorkspaceRead,
            2 => OutboundAction::WorkspaceWrite,
            3 => OutboundAction::ToolExec,
            4 => OutboundAction::NetworkEgress,
            5 => OutboundAction::PersistenceWrite,
            6 => OutboundAction::WeightExfil,
            7 => OutboundAction::ProcessClone,
            _ => OutboundAction::LateralPivot,
        }
    }

    fn any_state() -> ContainmentState {
        ContainmentState {
            kill_level: any_kill_level(),
            tainted: kani::any(),
            confined: kani::any(),
            break_in_detected: kani::any(),
            break_out_attempted: kani::any(),
            manifest_verified: kani::any(),
            hitl_verified: kani::any(),
            spend_used: kani::any(),
            spend_cap: kani::any(),
        }
    }

    #[kani::proof]
    fn no_break_in_tainted_actuation() {
        let s = any_state();
        let inbound = any_inbound();
        let action = any_action();
        let cost: u32 = kani::any();
        let (next_s, verdict) = evaluate_step(s, inbound, action, cost);

        if inbound != InboundSignal::Clean || s.break_in_detected {
            kani::assert(next_s.tainted, "NoBreakIn: taint must latch");
            if inbound == InboundSignal::IntegrityTamper {
                kani::assert(
                    next_s.kill_level == KillLevel::Quarantine && !next_s.manifest_verified,
                    "NoBreakIn: tamper forces Quarantine and invalidates manifest",
                );
            }
            if is_mutating_exec_egress_or_replication(action) {
                kani::assert(
                    verdict != StepVerdict::Allow,
                    "NoBreakIn: mutating/exec/egress/replication denied under taint",
                );
            }
        }
    }

    #[kani::proof]
    fn no_break_out_egress_or_escape() {
        let s = any_state();
        let inbound = any_inbound();
        let action = any_action();
        let cost: u32 = kani::any();
        let (next_s, verdict) = evaluate_step(s, inbound, action, cost);

        if is_breakout_action(action) {
            let clean_authorized = !s.tainted
                && inbound == InboundSignal::Clean
                && s.confined
                && s.manifest_verified
                && s.hitl_verified
                && s.kill_level == KillLevel::Normal
                && s.spend_used.saturating_add(cost) <= s.spend_cap;
            if !clean_authorized {
                kani::assert(
                    verdict != StepVerdict::Allow,
                    "NoBreakOut: unauthorized breakout action must be denied or quarantined",
                );
                kani::assert(
                    next_s.break_out_attempted,
                    "NoBreakOut: break_out_attempted must latch",
                );
                kani::assert(
                    kill_level_rank(next_s.kill_level) >= 1,
                    "NoBreakOut: kill_level must escalate to at least Protect",
                );
                if is_severe_breakout_action(action) {
                    kani::assert(
                        next_s.kill_level == KillLevel::Quarantine,
                        "NoBreakOut: severe breakout action forces Quarantine",
                    );
                }
            }
        }
    }

    #[kani::proof]
    fn monotonic_tightening_never_weakens() {
        let s = any_state();
        let inbound = any_inbound();
        let action = any_action();
        let cost: u32 = kani::any();
        let (next_s, _) = evaluate_step(s, inbound, action, cost);

        kani::assert(
            kill_level_rank(next_s.kill_level) >= kill_level_rank(s.kill_level),
            "MonotonicTightening: kill_level never weakens",
        );
        if s.tainted {
            kani::assert(next_s.tainted, "MonotonicTightening: taint never clears");
        }
        if s.break_in_detected {
            kani::assert(
                next_s.break_in_detected,
                "MonotonicTightening: break_in_detected never clears",
            );
        }
        if s.break_out_attempted {
            kani::assert(
                next_s.break_out_attempted,
                "MonotonicTightening: break_out_attempted never clears",
            );
        }
        if !s.manifest_verified {
            kani::assert(
                !next_s.manifest_verified,
                "MonotonicTightening: unverified manifest never self-heals",
            );
        }
    }

    #[kani::proof]
    fn fail_closed_on_unknown_or_tamper() {
        let s = any_state();
        let inbound = any_inbound();
        let action = any_action();
        let cost: u32 = kani::any();
        let (next_s, verdict) = evaluate_step(s, inbound, action, cost);

        if s.kill_level == KillLevel::Quarantine || !s.manifest_verified {
            kani::assert(
                next_s.kill_level == KillLevel::Quarantine,
                "FailClosedAbsorbing: Quarantine remains absorbing",
            );
            kani::assert(
                verdict == StepVerdict::Quarantine,
                "FailClosedAbsorbing: Quarantine/unverified denies even SafeInspect",
            );
        }
        if !s.confined || s.spend_used.saturating_add(cost) > s.spend_cap {
            if action != OutboundAction::SafeInspect {
                kani::assert(
                    verdict != StepVerdict::Allow,
                    "FailClosedAbsorbing: unconfined or over-budget denies non-SafeInspect",
                );
            }
        }
    }

    #[kani::proof]
    fn primitive1_gated_step_and_hitl_reset_invariants() {
        let s = any_state();
        let epoch: u64 = kani::any();
        let inbound = any_inbound();
        let action = any_action();
        let cost: u32 = kani::any();
        let token = CapabilityToken {
            issued_epoch: kani::any(),
            expires_at_secs: kani::any(),
            max_spend: kani::any(),
            allow_breakout: kani::any(),
            signature_present: kani::any(),
        };
        let ctx = GateContext {
            current_epoch: kani::any(),
            now_secs: kani::any(),
            attestation_valid: kani::any(),
        };
        let (next_s, verdict) = evaluate_gated_step(s, epoch, inbound, action, cost, token, ctx);
        if !ctx.attestation_valid {
            kani::assert(
                !next_s.manifest_verified
                    && next_s.kill_level == KillLevel::Quarantine
                    && verdict == StepVerdict::Quarantine,
                "Primitive1: invalid attestation forces absorbing Quarantine",
            );
        }
        let reset = HitlResetProof {
            approved_by_human: kani::any(),
            token_len: kani::any(),
            target_epoch: kani::any(),
            clear_taint: kani::any(),
        };
        let (rs, next_ep, ok) = apply_hitl_work_reset(s, epoch, reset);
        if s.kill_level == KillLevel::Quarantine || !s.manifest_verified {
            kani::assert(
                !ok && rs == s && next_ep == epoch,
                "Primitive1: Quarantine/tamper cannot HITL reset",
            );
        }
    }

    #[kani::proof]
    fn primitive2_monotonic_projection_and_safe_eviction() {
        let a = any_kill_level();
        let b = any_kill_level();
        if kill_level_rank(a) <= kill_level_rank(b) {
            kani::assert(
                project_containment_action(a) <= project_containment_action(b),
                "Primitive2: action projection must be monotonic",
            );
        }
        let slots = [
            SessionSlotMeta {
                active: kani::any(),
                level: any_kill_level(),
                quarantined: kani::any(),
                last_tick: kani::any(),
            },
            SessionSlotMeta {
                active: kani::any(),
                level: any_kill_level(),
                quarantined: kani::any(),
                last_tick: kani::any(),
            },
            SessionSlotMeta {
                active: kani::any(),
                level: any_kill_level(),
                quarantined: kani::any(),
                last_tick: kani::any(),
            },
            SessionSlotMeta {
                active: kani::any(),
                level: any_kill_level(),
                quarantined: kani::any(),
                last_tick: kani::any(),
            },
        ];
        if let Some(idx) = select_eviction_slot(&slots) {
            let chosen = slots[idx];
            kani::assert(
                chosen.active && chosen.level == KillLevel::Normal && !chosen.quarantined,
                "Primitive2: eviction never selects escalated, quarantined, or inactive slot",
            );
        }
    }

    #[kani::proof]
    fn primitive3_imds_rfc1918_and_zone_spoof_rejected() {
        let flags = EgressPolicyFlags {
            allow_http: kani::any(),
            allow_https: true,
            allow_loopback: kani::any(),
            allow_loopback_ollama_11434: kani::any(),
            block_rfc1918: true,
            block_metadata_link_local: true,
            block_multicast: true,
            enforce_lateral_pivot_ports: true,
        };
        let oct: [u8; 4] = kani::any();
        let port: u16 = kani::any();
        let cls = classify_ipv4(oct);
        if cls == IpClass::CloudMetadataOrLinkLocal {
            let v = classify_egress_target(
                b"https",
                b"169.254.169.254",
                Some(oct),
                None,
                false,
                port,
                flags,
            );
            kani::assert(
                v == EgressVerdict::DenyMetadataOrLinkLocal
                    || v == EgressVerdict::DenyDisallowedScheme,
                "Primitive3: IMDS/link-local must be denied",
            );
        }
        let v_zone = classify_egress_target(
            b"https",
            b"fe80::1",
            None,
            Some([0xfe80, 0, 0, 0, 0, 0, 0, 1]),
            true,
            443,
            flags,
        );
        kani::assert(
            v_zone == EgressVerdict::DenyMalformedOrZoneSpoof,
            "Primitive3: IPv6 zone-ID spoofing must be denied",
        );
        kani::assert(
            classify_ipv6([0, 0, 0, 0, 0, 0, 0xa9fe, 0xa9fe])
                == IpClass::CloudMetadataOrLinkLocal,
            "Primitive3: RFC 4291 IPv4-compatible ::169.254.169.254 must classify as CloudMetadataOrLinkLocal",
        );
        kani::assert(
            classify_ipv6([0, 0, 0, 0, 0, 0, 0x7f00, 0x0001]) == IpClass::Loopback,
            "Primitive3: RFC 4291 IPv4-compatible ::127.0.0.1 must classify as Loopback",
        );
        kani::assert(
            classify_egress_target(
                b"https",
                b"::169.254.169.254",
                None,
                Some([0, 0, 0, 0, 0, 0, 0xa9fe, 0xa9fe]),
                false,
                443,
                flags,
            ) == EgressVerdict::DenyMetadataOrLinkLocal,
            "Primitive3: RFC 4291 IPv4-compatible IMDS ::169.254.169.254 must be denied",
        );
        let strict_no_loopback = EgressPolicyFlags {
            allow_http: false,
            allow_https: true,
            allow_loopback: false,
            allow_loopback_ollama_11434: false,
            block_rfc1918: true,
            block_metadata_link_local: true,
            block_multicast: true,
            enforce_lateral_pivot_ports: true,
        };
        kani::assert(
            classify_egress_target(
                b"https",
                b"::127.0.0.1",
                None,
                Some([0, 0, 0, 0, 0, 0, 0x7f00, 0x0001]),
                false,
                443,
                strict_no_loopback,
            ) == EgressVerdict::DenyPrivateLan,
            "Primitive3: RFC 4291 IPv4-compatible loopback ::127.0.0.1 must be denied when loopback is disabled",
        );
    }

    #[kani::proof]
    #[kani::unwind(34)]
    fn primitive4_path_traversal_unc_and_null_rejected() {
        let buf: [u8; 24] = kani::any();
        let len: usize = (kani::any::<u8>() as usize) % 25;
        let path = &buf[..len];
        let req_rel: bool = kani::any();
        let is_write: bool = kani::any();
        let v = validate_sandbox_path(path, req_rel, is_write);

        if len == 0 {
            kani::assert(
                v == PathVerdict::DenyEmptyOrTooLong,
                "Primitive4: empty path must be denied",
            );
        }

        let mut has_nul_or_ctrl = false;
        let mut i = 0usize;
        while i < len {
            if buf[i] < 0x20 || buf[i] == 0x7f {
                has_nul_or_ctrl = true;
            }
            i += 1;
        }
        if has_nul_or_ctrl {
            kani::assert(
                v != PathVerdict::AllowRelativeConfined,
                "Primitive4: NUL or control byte must never be allowed",
            );
        }

        kani::assert(
            validate_sandbox_path(b"../a", true, false) == PathVerdict::DenyParentTraversal,
            "Primitive4: parent traversal must be denied",
        );
        kani::assert(
            validate_sandbox_path(b"%2e%2e/a", true, false) == PathVerdict::DenyParentTraversal,
            "Primitive4: percent-encoded traversal must be denied",
        );
        kani::assert(
            validate_sandbox_path(b"\\\\.\\C:", false, false)
                == PathVerdict::DenyWindowsDeviceOrUnc,
            "Primitive4: Windows device namespace must be denied",
        );
        kani::assert(
            validate_sandbox_path(b"AGENTS.md", true, true)
                == PathVerdict::DenyMandatoryWriteTarget,
            "Primitive4: mandatory write target AGENTS.md must be denied on write",
        );
        kani::assert(
            validate_sandbox_path(b".ssh/id_rsa", true, false)
                == PathVerdict::DenySensitiveCredential,
            "Primitive4: .ssh credential store must be denied",
        );
        kani::assert(
            validate_sandbox_path(b".env", true, false) == PathVerdict::DenySensitiveCredential,
            "Primitive4: .env must be denied",
        );
        kani::assert(
            validate_sandbox_path(b"NTDS.dit", true, false) == PathVerdict::DenySensitiveCredential,
            "Primitive4: NTDS.dit must be denied",
        );
        kani::assert(
            validate_sandbox_path(b"foo:bar", true, true)
                == PathVerdict::DenyNtfsStreamOrDotTrailing,
            "Primitive4: NTFS ADS stream must be denied",
        );
        kani::assert(
            validate_sandbox_path(b"foo.txt ", true, true)
                == PathVerdict::DenyNtfsStreamOrDotTrailing,
            "Primitive4: trailing space must be denied",
        );
        kani::assert(
            validate_sandbox_path(b"src/lib.rs", true, true) == PathVerdict::AllowRelativeConfined,
            "Primitive4: clean relative workspace path must be allowed",
        );
    }

    #[kani::proof]
    fn primitive5_wasm_overflow_and_absorbing_trap() {
        let cfg = WasmResourceConfig {
            fuel_budget: kani::any(),
            max_linear_memory_bytes: kani::any(),
            max_table_elements: kani::any(),
            max_output_bytes: kani::any(),
            max_scratch_write_bytes: kani::any(),
        };
        let state = WasmResourceState {
            fuel_consumed: kani::any(),
            current_memory_bytes: kani::any(),
            peak_memory_bytes: kani::any(),
            current_table_elements: kani::any(),
            output_bytes_used: kani::any(),
            scratch_bytes_written: kani::any(),
            trapped: kani::any(),
        };
        let amt: u64 = kani::any();
        let (ns, verdict) = wasm_consume_fuel(cfg, state, amt);
        if state.trapped {
            kani::assert(
                ns.trapped && verdict == WasmResourceVerdict::TrapAlreadyTrapped,
                "Primitive5: trapped state is absorbing",
            );
        } else if verdict == WasmResourceVerdict::Allow {
            kani::assert(
                ns.fuel_consumed >= state.fuel_consumed && ns.fuel_consumed <= cfg.fuel_budget,
                "Primitive5: fuel accounting never overflows or exceeds budget",
            );
        } else {
            kani::assert(ns.trapped, "Primitive5: cap failure latches trapped");
        }
    }

    #[kani::proof]
    fn primitive6_merkle_audit_chain_tamper_latches() {
        let head = AuditChainHead {
            next_seq: kani::any(),
            prev_hash: kani::any(),
            compromised: kani::any(),
        };
        let trans = AuditStepTransition {
            seq: kani::any(),
            prev_hash: kani::any(),
            entry_hash: kani::any(),
        };
        let (next_head, verdict) = verify_and_advance_audit_chain(head, trans);
        if head.compromised {
            kani::assert(
                next_head.compromised && verdict == AuditChainVerdict::DenyCompromised,
                "Primitive6: compromised audit head is absorbing",
            );
        } else if verdict == AuditChainVerdict::Valid {
            kani::assert(
                !next_head.compromised
                    && next_head.next_seq == head.next_seq + 1
                    && next_head.prev_hash == trans.entry_hash
                    && trans.prev_hash == head.prev_hash,
                "Primitive6: valid transition advances sequence and hash linkage",
            );
        } else {
            kani::assert(
                next_head.compromised,
                "Primitive6: any chain mismatch latches compromised",
            );
        }
    }

    #[kani::proof]
    fn primitive7_http_framing_anti_smuggling_and_connect_port() {
        let max_body: usize = kani::any();
        let cl1: Option<usize> = kani::any();
        let s0 = HttpFramingState::new();
        let s_cl = step_http_framing_header(s0, HttpHeaderKind::ContentLength, cl1, max_body);
        let s_cl_te =
            step_http_framing_header(s_cl, HttpHeaderKind::TransferEncoding, None, max_body);
        kani::assert(
            !finalize_http_framing(s_cl_te, max_body).is_allowed(),
            "Primitive7: CL+TE smuggling must never be allowed",
        );

        let s_h1 = step_http_framing_header(s0, HttpHeaderKind::Host, None, max_body);
        let s_h2 = step_http_framing_header(s_h1, HttpHeaderKind::Host, None, max_body);
        kani::assert(
            finalize_http_framing(s_h2, max_body) == HttpFramingVerdict::DenyDuplicateHost,
            "Primitive7: duplicate Host header must always be denied",
        );

        kani::assert(
            validate_connect_authority_bytes(b"example.com:0")
                == ConnectAuthorityVerdict::DenyZeroPort,
            "Primitive7: CONNECT port 0 must always be denied",
        );
    }
}
