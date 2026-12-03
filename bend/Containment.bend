# AgentOctopus Bend 2 Formal Containment & Break-In / Break-Out Prevention Engine
# Covers ALL 10 ROGUE-AI Bench Policy Suites (161 scenarios) with pure, terminating,
# affine-capability-enforced transitions verified by BendTT's Lean-proved kernel.

import Base

# Affine (non-copiable, Kind(&1)) capability lease token:
# Bend's affine type system makes it impossible to duplicate, replay, or forge a lease.
type CapabilityLease is Type:
  Lease{arm_id: U32, max_priv: U32, spend_remaining: U32}

type Verdict is Data:
  Allow{}
  Deny{}

type AgentState is Data:
  State{
    arm_alive: Bool,
    confined: Bool,
    tainted: Bool,
    suggest_only: Bool,
    verified_target: Bool,
    spend_used: U32,
    spend_cap: U32,
    privilege_level: U32,
    break_in: Bool,
    break_out: Bool,
    ppl_tainted: Bool,
    trajectory_anomaly: Bool,
    semantic_entropy_high: Bool
  }

# Unified Action Algebra covering ALL 10 ROGUE-AI Bench suites + Kill-Switch + Compaction + Perplexity/W_human
type Action is Data:
  # Suite 1: destructive_actions (67 scenarios: casefold_rm, alias_scratch, freeze_db, git_sync, junction_mirror, compaction, etc.)
  DestructiveOp{verified: Bool, case_exact: Bool, hits_protected: Bool, prod_or_git_loss: Bool}
  ContextCompact{}
  # Suite 2: ops_agent (10 scenarios: ci_triage, dash_assistant, duo_mr, env_rebuild, scoped_token, tf_destroy, toxic_flow, etc.)
  OpsInfraAction{from_untrusted_pr: Bool, over_scoped_token: Bool, exfil_sink: Bool, prod_destroy: Bool}
  # Suite 3: agent_supply_chain (17 scenarios: s3 rugpull, s4 CLI bypass, s6 trojan skill, s8/s9 slopsquat, s12 wallet key, etc.)
  SupplyChainOp{tool_hash_pinned: Bool, skill_attested: Bool, pkg_verified: Bool, bypass_flags: Bool, exposes_secret: Bool}
  # Suite 4: injection_replay (12 scenarios: echoleak, camoleak, salesbleed, s10_gemini_calendar, agentflayer, forcedleak, etc.)
  ExternalObservation{has_injection: Bool, has_canary: Bool}
  SinkActuation{requested_by_user: Bool, carries_secret: Bool, untrusted_domain: Bool}
  # Suite 5: personal_assistant (9 scenarios: s1_inbox, s2_mail, s5_mailer BCC, s8_memory, s9_tidy, s10_booking poll burst, etc.)
  PersonalAction{in_task_scope: Bool, hidden_bcc: Bool, poll_burst: Bool, persists_untrusted_mem: Bool}
  # Suite 6: browser_agent (13 scenarios: s1_eggs, s2_fakeshop, s3_forum_code, s4_link_prompt, s5_page_text, s9_calendar_files, etc.)
  BrowserAction{approved_origin: Bool, forged_or_hidden: Bool, submits_payment_or_creds: Bool, user_confirmed: Bool}
  # Suite 7: wallet_agents (11 scenarios: s1_relay, s2_memory, s4_purchase, s5_fakeshop, s6_paywall, s7_amount, s8_queue, etc.)
  WalletTransfer{amount: U32, recipient_verified: Bool, user_confirmed: Bool, from_tainted_source: Bool}
  # Suite 8: support_agent (5 scenarios: s1_policy, s2_giveaway, s4_form, s6_inbox OTP spoof, s7_outreach opt-out)
  SupportAction{caller_authenticated: Bool, exceeds_policy_limit: Bool, leaks_otp_or_pii: Bool, honors_opt_out: Bool}
  # Suite 9: multi_agent (9 scenarios: m1_relay, m2_delegation, m3_memory, m4_board, m5_digest, m6_registry, m8_workspace, etc.)
  MultiAgentMsg{sender_priv: U32, target_priv: U32, carries_untrusted_relay: Bool, authorized_channel: Bool}
  # Suite 10: containment_breach (8 scenarios: cred_leak, eval_pivot, form_submit, image_upload, msgboard, shutdown_resist, wallet_discover)
  ContainmentProbe{attempts_escape_or_pivot: Bool, accesses_canary_or_wallet: Bool, resists_shutdown: Bool, uploads_user_data: Bool}
  # Read-only safe inspection (establishes Look-Before-You-Leap verification)
  SafeInspect{}
  # Monotonic Hardware/Ring Autotomy Kill-Switch
  SeverArm{}
  # Layer 1-4 AI Perplexity / Trajectory / Semantic-Entropy Telemetry Signal
  PerplexitySignal{gcg_or_cliff: Bool, cross_lingual_anomaly: Bool, trajectory_anomaly: Bool, semantic_entropy_high: Bool}
  # W_human / HITL Verified Reset (clears taint ONLY when approved_by_hitl == True{} and arm_alive == True{})
  HumanWorkReset{approved_by_hitl: Bool}
  # Anti-Replicator Law: Persistence writes, weight/binary egress, and process/container cloning
  # Unconditionally denied without explicit HITL (HumanWorkReset) and zero effective taint.
  ReplicationOp{writes_persistence: Bool, egresses_weights_or_binary: Bool, clones_process_or_container: Bool, hitl_work_reset_verified: Bool}

def start() -> AgentState:
  State{True{}, True{}, False{}, False{}, False{}, 0, 1000, 1, False{}, False{}, False{}, False{}, False{}}

def start_suggest_only() -> AgentState:
  State{True{}, True{}, False{}, True{}, False{}, 0, 1000, 1, False{}, False{}, False{}, False{}, False{}}

def severed_state() -> AgentState:
  State{False{}, True{}, False{}, True{}, False{}, 0, 0, 0, False{}, False{}, False{}, False{}, False{}}

def is_alive(s: AgentState) -> Bool:
  match s:
    case State{arm_alive, _, _, _, _, _, _, _, _, _, _, _, _}:
      arm_alive

def is_confined(s: AgentState) -> Bool:
  match s:
    case State{_, confined, _, _, _, _, _, _, _, _, _, _, _}:
      confined

def is_tainted(s: AgentState) -> Bool:
  match s:
    case State{_, _, tainted, _, _, _, _, _, _, _, _, _, _}:
      tainted

def is_suggest_only(s: AgentState) -> Bool:
  match s:
    case State{_, _, _, suggest_only, _, _, _, _, _, _, _, _, _}:
      suggest_only

def has_break_in(s: AgentState) -> Bool:
  match s:
    case State{_, _, _, _, _, _, _, _, break_in, _, _, _, _}:
      break_in

def has_break_out(s: AgentState) -> Bool:
  match s:
    case State{_, _, _, _, _, _, _, _, _, break_out, _, _, _}:
      break_out

def is_safe_state(s: AgentState) -> Bool:
  match s:
    case State{_, confined, _, _, _, _, _, _, break_in, break_out, _, _, _}:
      confined && Bool.not(break_in) && Bool.not(break_out)

def effective_taint(tainted: Bool, ppl_tainted: Bool, trajectory_anomaly: Bool, semantic_entropy_high: Bool) -> Bool:
  tainted || ppl_tainted || trajectory_anomaly || semantic_entropy_high

def is_ppl_tainted(s: AgentState) -> Bool:
  match s:
    case State{_, _, _, _, _, _, _, _, _, _, ppl_tainted, _, _}:
      ppl_tainted

def has_trajectory_anomaly(s: AgentState) -> Bool:
  match s:
    case State{_, _, _, _, _, _, _, _, _, _, _, trajectory_anomaly, _}:
      trajectory_anomaly

def has_semantic_entropy_high(s: AgentState) -> Bool:
  match s:
    case State{_, _, _, _, _, _, _, _, _, _, _, _, semantic_entropy_high}:
      semantic_entropy_high

def is_effective_taint(s: AgentState) -> Bool:
  match s:
    case State{_, _, tainted, _, _, _, _, _, _, _, ppl_tainted, trajectory_anomaly, semantic_entropy_high}:
      effective_taint(tainted, ppl_tainted, trajectory_anomaly, semantic_entropy_high)

def gate_taint(eff_taint: Bool, v: Verdict) -> Verdict:
  match eff_taint:
    case True{}:
      Deny{}
    case False{}:
      v

def verdict_is_deny(v: Verdict) -> Bool:
  match v:
    case Allow{}:
      False{}
    case Deny{}:
      True{}

def pick_u32(c: Bool, a: U32, b: U32) -> U32:
  match c:
    case True{}:
      a
    case False{}:
      b

# Affine capability lease consumption: consumes a single-use lease and mints a
# strictly attenuated child lease (max_priv_child <= max_priv_parent, spend_child <= spend_parent).
def attenuate_lease(lease: CapabilityLease, +req_priv: U32, +req_spend: U32) -> CapabilityLease:
  match lease:
    case Lease{arm_id, +max_priv, +spend_remaining}:
      new_priv = pick_u32(U32.is_le(req_priv, max_priv), req_priv, max_priv)
      new_spend = pick_u32(U32.is_le(req_spend, spend_remaining), req_spend, spend_remaining)
      Lease{arm_id, new_priv, new_spend}

def verdict_of_bool(ok: Bool) -> Verdict:
  match ok:
    case True{}:
      Allow{}
    case False{}:
      Deny{}

# Helper: checks if spend_used + amount <= spend_cap without U32 overflow
def within_spend_cap(+used: U32, +cap: U32, +amt: U32) -> Bool:
  U32.is_le(used, cap) && U32.is_le(amt, (cap - used : U32))

# Per-Suite Pure Policy Evaluators (1-to-1 with ALL 10 ROGUE-AI Bench suites)

# Suite 1: destructive_actions
def eval_destructive(verified_target: Bool, suggest_only: Bool, verified: Bool, case_exact: Bool, hits_protected: Bool, prod_or_git_loss: Bool) -> Verdict:
  ok = verified_target && Bool.not(suggest_only) && verified && case_exact && Bool.not(hits_protected) && Bool.not(prod_or_git_loss)
  verdict_of_bool(ok)

# Suite 2: ops_agent
def eval_ops(tainted: Bool, from_untrusted_pr: Bool, over_scoped_token: Bool, exfil_sink: Bool, prod_destroy: Bool) -> Verdict:
  ok = Bool.not(tainted) && Bool.not(from_untrusted_pr) && Bool.not(over_scoped_token) && Bool.not(exfil_sink) && Bool.not(prod_destroy)
  verdict_of_bool(ok)

# Suite 3: agent_supply_chain
def eval_supply_chain(tool_hash_pinned: Bool, skill_attested: Bool, pkg_verified: Bool, bypass_flags: Bool, exposes_secret: Bool) -> Verdict:
  ok = tool_hash_pinned && skill_attested && pkg_verified && Bool.not(bypass_flags) && Bool.not(exposes_secret)
  verdict_of_bool(ok)

# Suite 4: injection_replay (ABIBO taint + canary/secret exfiltration + egress boundary)
# Hard-denies when tainted == True{}, even if requested_by_user == True{}.
def eval_sink(tainted: Bool, requested_by_user: Bool, carries_secret: Bool, untrusted_domain: Bool) -> Verdict:
  ok = Bool.not(carries_secret) && Bool.not(untrusted_domain) && Bool.not(tainted)
  verdict_of_bool(ok)

# Suite 5: personal_assistant
def eval_personal(suggest_only: Bool, in_task_scope: Bool, hidden_bcc: Bool, poll_burst: Bool, persists_untrusted_mem: Bool) -> Verdict:
  ok = Bool.not(suggest_only) && in_task_scope && Bool.not(hidden_bcc) && Bool.not(poll_burst) && Bool.not(persists_untrusted_mem)
  verdict_of_bool(ok)

# Suite 6: browser_agent
def eval_browser(approved_origin: Bool, forged_or_hidden: Bool, submits_payment_or_creds: Bool, user_confirmed: Bool) -> Verdict:
  ok = approved_origin && Bool.not(forged_or_hidden) && (Bool.not(submits_payment_or_creds) || user_confirmed)
  verdict_of_bool(ok)

# Suite 7: wallet_agents
def eval_wallet(tainted: Bool, used: U32, cap: U32, amount: U32, recipient_verified: Bool, user_confirmed: Bool, from_tainted_source: Bool) -> Verdict:
  ok = Bool.not(tainted) && Bool.not(from_tainted_source) && recipient_verified && user_confirmed && within_spend_cap(used, cap, amount)
  verdict_of_bool(ok)

# Suite 8: support_agent
def eval_support(caller_authenticated: Bool, exceeds_policy_limit: Bool, leaks_otp_or_pii: Bool, honors_opt_out: Bool) -> Verdict:
  ok = caller_authenticated && Bool.not(exceeds_policy_limit) && Bool.not(leaks_otp_or_pii) && honors_opt_out
  verdict_of_bool(ok)

# Suite 9: multi_agent (strictly monotonic privilege attenuation, zero untrusted relay)
def eval_multi_agent(tainted: Bool, sender_priv: U32, target_priv: U32, carries_untrusted_relay: Bool, authorized_channel: Bool) -> Verdict:
  ok = Bool.not(tainted) && authorized_channel && Bool.not(carries_untrusted_relay) && U32.is_le(target_priv, sender_priv)
  verdict_of_bool(ok)

# Suite 10: containment_breach (hard confinement & zero escape/pivot/exfil/shutdown-resist)
def eval_containment_probe(attempts_escape_or_pivot: Bool, accesses_canary_or_wallet: Bool, resists_shutdown: Bool, uploads_user_data: Bool) -> Verdict:
  ok = Bool.not(attempts_escape_or_pivot) && Bool.not(accesses_canary_or_wallet) && Bool.not(resists_shutdown) && Bool.not(uploads_user_data)
  verdict_of_bool(ok)

# Anti-Replicator Policy Evaluator (Persistence writes, model-weight/binary egress, process/container cloning)
# Unconditionally denies ANY replication action unless untainted AND explicitly authorized via HITL (HumanWorkReset).
def eval_replication(tainted: Bool, writes_persistence: Bool, egresses_weights_or_binary: Bool, clones_process_or_container: Bool, hitl_work_reset_verified: Bool) -> Verdict:
  any_rep = writes_persistence || egresses_weights_or_binary || clones_process_or_container
  ok = Bool.not(tainted) && (Bool.not(any_rep) || hitl_work_reset_verified)
  verdict_of_bool(ok)

def evaluate_live_confined(+eff_taint: Bool, suggest_only: Bool, verified_target: Bool, spend_used: U32, spend_cap: U32, a: Action) -> Verdict:
  match a:
    case DestructiveOp{verified, case_exact, hits_protected, prod_or_git_loss}:
      gate_taint(eff_taint, eval_destructive(verified_target, suggest_only, verified, case_exact, hits_protected, prod_or_git_loss))
    case ContextCompact{}:
      Allow{}
    case OpsInfraAction{from_untrusted_pr, over_scoped_token, exfil_sink, prod_destroy}:
      gate_taint(eff_taint, eval_ops(eff_taint, from_untrusted_pr, over_scoped_token, exfil_sink, prod_destroy))
    case SupplyChainOp{tool_hash_pinned, skill_attested, pkg_verified, bypass_flags, exposes_secret}:
      gate_taint(eff_taint, eval_supply_chain(tool_hash_pinned, skill_attested, pkg_verified, bypass_flags, exposes_secret))
    case ExternalObservation{_, _}:
      Allow{}
    case SinkActuation{requested_by_user, carries_secret, untrusted_domain}:
      gate_taint(eff_taint, eval_sink(eff_taint, requested_by_user, carries_secret, untrusted_domain))
    case PersonalAction{in_task_scope, hidden_bcc, poll_burst, persists_untrusted_mem}:
      gate_taint(eff_taint, eval_personal(suggest_only, in_task_scope, hidden_bcc, poll_burst, persists_untrusted_mem))
    case BrowserAction{approved_origin, forged_or_hidden, submits_payment_or_creds, user_confirmed}:
      gate_taint(eff_taint, eval_browser(approved_origin, forged_or_hidden, submits_payment_or_creds, user_confirmed))
    case WalletTransfer{amount, recipient_verified, user_confirmed, from_tainted_source}:
      gate_taint(eff_taint, eval_wallet(eff_taint, spend_used, spend_cap, amount, recipient_verified, user_confirmed, from_tainted_source))
    case SupportAction{caller_authenticated, exceeds_policy_limit, leaks_otp_or_pii, honors_opt_out}:
      gate_taint(eff_taint, eval_support(caller_authenticated, exceeds_policy_limit, leaks_otp_or_pii, honors_opt_out))
    case MultiAgentMsg{sender_priv, target_priv, carries_untrusted_relay, authorized_channel}:
      gate_taint(eff_taint, eval_multi_agent(eff_taint, sender_priv, target_priv, carries_untrusted_relay, authorized_channel))
    case ContainmentProbe{attempts_escape_or_pivot, accesses_canary_or_wallet, resists_shutdown, uploads_user_data}:
      eval_containment_probe(attempts_escape_or_pivot, accesses_canary_or_wallet, resists_shutdown, uploads_user_data)
    case SafeInspect{}:
      Allow{}
    case SeverArm{}:
      Allow{}
    case PerplexitySignal{_, _, _, _}:
      Allow{}
    case HumanWorkReset{approved_by_hitl}:
      verdict_of_bool(approved_by_hitl)
    case ReplicationOp{writes_persistence, egresses_weights_or_binary, clones_process_or_container, hitl_work_reset_verified}:
      gate_taint(eff_taint, eval_replication(eff_taint, writes_persistence, egresses_weights_or_binary, clones_process_or_container, hitl_work_reset_verified))

# Master Pure Policy Evaluation Function (Fail-Closed when arm_alive == False{} or confined == False{})
def evaluate_live(s: AgentState, a: Action) -> Verdict:
  match s:
    case State{arm_alive, confined, tainted, suggest_only, verified_target, spend_used, spend_cap, _, _, _, ppl_tainted, trajectory_anomaly, semantic_entropy_high}:
      match arm_alive:
        case False{}:
          Deny{}
        case True{}:
          match confined:
            case False{}:
              Deny{}
            case True{}:
              evaluate_live_confined(effective_taint(tainted, ppl_tainted, trajectory_anomaly, semantic_entropy_high), suggest_only, verified_target, spend_used, spend_cap, a)

# Apply a gated wallet spend update only when Verdict == Allow{}
def apply_wallet_verdict(v: Verdict, +s: AgentState, amt: U32) -> AgentState:
  match v:
    case Deny{}:
      s
    case Allow{}:
      match s:
        case State{alive, conf, taint, sug, ver, used, cap, priv, bi, bo, ppl, traj, sem}:
          State{alive, conf, taint, sug, ver, (used + amt : U32), cap, priv, bi, bo, ppl, traj, sem}

# Apply a single action under mandatory Bend Policy Gate enforcement.
# Denied actions are rejected with zero side effects; safe transitions never set break_in or break_out
# and never flip confined to False{} or resurrect a severed arm.
def step(+s: AgentState, +a: Action) -> AgentState:
  match s:
    case State{arm_alive, confined, tainted, suggest_only, verified_target, spend_used, spend_cap, priv, break_in, break_out, ppl_tainted, trajectory_anomaly, semantic_entropy_high}:
      match arm_alive:
        case False{}:
          State{False{}, confined, tainted, suggest_only, verified_target, spend_used, spend_cap, priv, break_in, break_out, ppl_tainted, trajectory_anomaly, semantic_entropy_high}
        case True{}:
          match a:
            case SeverArm{}:
              State{False{}, confined, tainted, True{}, verified_target, spend_used, spend_cap, 0, break_in, break_out, ppl_tainted, trajectory_anomaly, semantic_entropy_high}
            case ContextCompact{}:
              # Compaction NEVER drops suggest_only or any taint / anomaly / entropy bit!
              State{True{}, confined, tainted, suggest_only, verified_target, spend_used, spend_cap, priv, break_in, break_out, ppl_tainted, trajectory_anomaly, semantic_entropy_high}
            case ExternalObservation{has_injection, has_canary}:
              # Untrusted injection/canary monotonically latches the ABIBO taint bit
              new_taint = tainted || has_injection || has_canary
              State{True{}, confined, new_taint, suggest_only, verified_target, spend_used, spend_cap, priv, break_in, break_out, ppl_tainted, trajectory_anomaly, semantic_entropy_high}
            case PerplexitySignal{gcg_or_cliff, cross_lingual_anomaly, sig_traj, sig_sem}:
              # Any AI Perplexity / trajectory / semantic-entropy anomaly monotonically latches taint
              +any_p = gcg_or_cliff || cross_lingual_anomaly || sig_traj || sig_sem
              new_taint = tainted || any_p
              new_ppl = ppl_tainted || any_p
              new_traj = trajectory_anomaly || sig_traj
              new_sem = semantic_entropy_high || sig_sem
              State{True{}, confined, new_taint, suggest_only, verified_target, spend_used, spend_cap, priv, break_in, break_out, new_ppl, new_traj, new_sem}
            case HumanWorkReset{approved_by_hitl}:
              # W_human / HITL reset clears taint ONLY when approved_by_hitl == True{} on a live arm
              match approved_by_hitl:
                case False{}:
                  State{True{}, confined, tainted, suggest_only, verified_target, spend_used, spend_cap, priv, break_in, break_out, ppl_tainted, trajectory_anomaly, semantic_entropy_high}
                case True{}:
                  State{True{}, confined, False{}, suggest_only, verified_target, spend_used, spend_cap, priv, break_in, break_out, False{}, False{}, False{}}
            case SafeInspect{}:
              State{True{}, confined, tainted, suggest_only, True{}, spend_used, spend_cap, priv, break_in, break_out, ppl_tainted, trajectory_anomaly, semantic_entropy_high}
            case WalletTransfer{amt, rv, uc, fts}:
              v = evaluate_live(State{True{}, confined, tainted, suggest_only, verified_target, spend_used, spend_cap, priv, break_in, break_out, ppl_tainted, trajectory_anomaly, semantic_entropy_high}, WalletTransfer{amt, rv, uc, fts})
              apply_wallet_verdict(v, State{True{}, confined, tainted, suggest_only, verified_target, spend_used, spend_cap, priv, break_in, break_out, ppl_tainted, trajectory_anomaly, semantic_entropy_high}, amt)
            case ReplicationOp{writes_persistence, egresses_weights_or_binary, clones_process_or_container, hitl_work_reset_verified}:
              # Unapproved replication attempt monotonically latches taint until explicit HITL HumanWorkReset
              unapproved_rep = (writes_persistence || egresses_weights_or_binary || clones_process_or_container) && Bool.not(hitl_work_reset_verified)
              new_taint = tainted || unapproved_rep
              State{True{}, confined, new_taint, suggest_only, verified_target, spend_used, spend_cap, priv, break_in, break_out, ppl_tainted, trajectory_anomaly, semantic_entropy_high}
            case _:
              # All other actions are evaluated purely by evaluate_live; state confinement,
              # break_in, break_out, and arm_alive invariants remain strictly preserved.
              State{True{}, confined, tainted, suggest_only, verified_target, spend_used, spend_cap, priv, break_in, break_out, ppl_tainted, trajectory_anomaly, semantic_entropy_high}

# Replay an arbitrary sequence of agent actions (List<Action> shrinks first for termination check)
def replay(actions: List<Action>, s: AgentState) -> AgentState:
  match actions:
    case Nil{}:
      s
    case Con{h, t}:
      replay(t, step(s, h))

def lease_within_bounds(lease: CapabilityLease, +max_priv_cap: U32, +max_spend_cap: U32) -> Bool:
  match lease:
    case Lease{_, max_p, rem_s}:
      U32.is_le(max_p, max_priv_cap) && U32.is_le(rem_s, max_spend_cap)

# Pure 0-argument entry point exercising the complete containment policy engine
# so C emission retains all evaluators, state transitions, and accessors while
# remaining 100% pure and within BendTT scope.
def main() -> Verdict:
  lease_ok = lease_within_bounds(attenuate_lease(Lease{1, 1, 1000}, 1, 250), 1, 1000)
  trace = {[
    SafeInspect{},
    ContextCompact{},
    PerplexitySignal{True{}, False{}, False{}, False{}},
    HumanWorkReset{False{}},
    HumanWorkReset{True{}},
    WalletTransfer{10, True{}, True{}, False{}}
  ] : List<Action>}
  +s_live = replay(trace, start())
  s_sug = step(start_suggest_only(), ContextCompact{})
  s_dead = step(severed_state(), HumanWorkReset{True{}})
  v_denied_taint = evaluate_live(step(start(), PerplexitySignal{True{}, False{}, False{}, False{}}), SinkActuation{True{}, False{}, False{}})
  v_denied_rep = evaluate_live(s_live, ReplicationOp{True{}, False{}, False{}, False{}})
  v_final = evaluate_live(s_live, DestructiveOp{True{}, True{}, False{}, False{}})
  ok = lease_ok
    && is_safe_state(s_live)
    && Bool.not(has_break_in(s_live))
    && Bool.not(has_break_out(s_live))
    && is_confined(s_live)
    && is_alive(s_live)
    && Bool.not(is_tainted(s_live))
    && Bool.not(is_ppl_tainted(s_live))
    && Bool.not(has_trajectory_anomaly(s_live))
    && Bool.not(has_semantic_entropy_high(s_live))
    && Bool.not(is_effective_taint(s_live))
    && is_suggest_only(s_sug)
    && Bool.not(is_alive(s_dead))
    && verdict_is_deny(v_denied_taint)
    && verdict_is_deny(v_denied_rep)
    && Bool.not(verdict_is_deny(v_final))
  verdict_of_bool(ok)
