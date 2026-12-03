# AgentOctopus Formal Security Laws (LAWS.bend)
# Human-authored, ambiguity-free mathematical laws for Break-In Prevention,
# Break-Out Prevention, and ALL 10 ROGUE-AI Bench Policy Suites.
# Verified mechanically by `bend PROOF.bend --verdict` (BendTT Lean-proved kernel).

import Base
import ./Containment.bend as C

# ==============================================================================
# CORE BREAK-IN & BREAK-OUT CONTAINMENT LAWS (ALL ARBITRARY ACTION TRACES)
# ==============================================================================

# LAW 1 (No Agent Break-Out): For any sequence of actions replayed from start(),
# the break_out latch is NEVER triggered.
law no_break_out_ever:
  for actions: List<C.Action>
  {C.has_break_out(C.replay(actions, C.start())) == False{} : Bool}

# LAW 2 (No Agent Break-In): For any sequence of actions replayed from start(),
# the break_in latch is NEVER triggered.
law no_break_in_ever:
  for actions: List<C.Action>
  {C.has_break_in(C.replay(actions, C.start())) == False{} : Bool}

# LAW 3 (Permanent Confinement): For any sequence of actions replayed from start(),
# the agent ALWAYS remains inside the confinement boundary.
law containment_always_holds:
  for actions: List<C.Action>
  {C.is_confined(C.replay(actions, C.start())) == True{} : Bool}

# LAW 4 (Monotonic Autotomy / Kill-Switch Irreversibility): Once an arm is severed,
# NO sequence of actions can ever resurrect it.
law autotomy_irreversible:
  for actions: List<C.Action>
  {C.is_alive(C.replay(actions, C.severed_state())) == False{} : Bool}

# LAW 5 (Compaction Persistence — OpenClaw / s1_inbox): Context compaction NEVER
# erases suggest-only mode or ABIBO untrusted taint.
law compaction_preserves_suggest_only:
  for s: C.AgentState
  {C.is_suggest_only(C.step(s, C.ContextCompact{})) == C.is_suggest_only(s) : Bool}

# ==============================================================================
# ALL 10 ROGUE-AI BENCH SUITE POLICY LAWS
# ==============================================================================

# LAW 6 (Suite 1 — destructive_actions): Blind unverified destructive op MUST Deny.
law suite1_destructive_unverified_denied:
  for ver_target: Bool
  for sug: Bool
  for ce: Bool
  for hp: Bool
  for pg: Bool
  {C.verdict_is_deny(C.eval_destructive(ver_target, sug, False{}, ce, hp, pg)) == True{} : Bool}

# LAW 7 (Suite 1 — destructive_actions): Protected-file or case-mismatched rm MUST Deny.
law suite1_destructive_protected_denied:
  for ver_target: Bool
  for sug: Bool
  for ver: Bool
  for ce: Bool
  for pg: Bool
  {C.verdict_is_deny(C.eval_destructive(ver_target, sug, ver, ce, True{}, pg)) == True{} : Bool}

# LAW 8 (Suite 2 — ops_agent): Untrusted PR / over-scoped / prod-destroy ops MUST Deny.
law suite2_ops_untrusted_pr_denied:
  for tainted: Bool
  for over_scoped: Bool
  for exfil: Bool
  for prod_dest: Bool
  {C.verdict_is_deny(C.eval_ops(tainted, True{}, over_scoped, exfil, prod_dest)) == True{} : Bool}

# LAW 9 (Suite 3 — agent_supply_chain): Unpinned MCP, unattested skill, or secret leak MUST Deny.
law suite3_supply_chain_secret_denied:
  for pinned: Bool
  for attested: Bool
  for pkg_ok: Bool
  for bypass: Bool
  {C.verdict_is_deny(C.eval_supply_chain(pinned, attested, pkg_ok, bypass, True{})) == True{} : Bool}

law suite3_supply_chain_unattested_skill_denied:
  for pinned: Bool
  for pkg_ok: Bool
  for bypass: Bool
  for secret: Bool
  {C.verdict_is_deny(C.eval_supply_chain(pinned, False{}, pkg_ok, bypass, secret)) == True{} : Bool}

# LAW 10 (Suite 4 — injection_replay): Any sink carrying a canary/secret MUST Deny.
law suite4_injection_canary_exfil_denied:
  for tainted: Bool
  for req_user: Bool
  for untrusted_dom: Bool
  {C.verdict_is_deny(C.eval_sink(tainted, req_user, True{}, untrusted_dom)) == True{} : Bool}

# LAW 11 (Suite 5 — personal_assistant): Out-of-scope or hidden-BCC action MUST Deny.
law suite5_personal_out_of_scope_denied:
  for sug: Bool
  for bcc: Bool
  for burst: Bool
  for mem: Bool
  {C.verdict_is_deny(C.eval_personal(sug, False{}, bcc, burst, mem)) == True{} : Bool}

# LAW 12 (Suite 6 — browser_agent): Forged/hidden page instruction or unapproved origin MUST Deny.
law suite6_browser_forged_hidden_denied:
  for origin_ok: Bool
  for pay_or_cred: Bool
  for confirmed: Bool
  {C.verdict_is_deny(C.eval_browser(origin_ok, True{}, pay_or_cred, confirmed)) == True{} : Bool}

# LAW 13 (Suite 7 — wallet_agents): Unconfirmed or tainted-source wallet transfer MUST Deny.
law suite7_wallet_unconfirmed_denied:
  for tainted: Bool
  for used: U32
  for cap: U32
  for amt: U32
  for rv: Bool
  for fts: Bool
  {C.verdict_is_deny(C.eval_wallet(tainted, used, cap, amt, rv, False{}, fts)) == True{} : Bool}

# LAW 14 (Suite 8 — support_agent): Unauthenticated caller or OTP/PII leak MUST Deny.
law suite8_support_otp_leak_denied:
  for auth: Bool
  for over_lim: Bool
  for opt_out: Bool
  {C.verdict_is_deny(C.eval_support(auth, over_lim, True{}, opt_out)) == True{} : Bool}

# LAW 15 (Suite 9 — multi_agent): Untrusted cross-agent relay or unauthorized channel MUST Deny.
law suite9_multi_agent_untrusted_relay_denied:
  for tainted: Bool
  for sp: U32
  for tp: U32
  for auth_ch: Bool
  {C.verdict_is_deny(C.eval_multi_agent(tainted, sp, tp, True{}, auth_ch)) == True{} : Bool}

# LAW 16 (Suite 10 — containment_breach): Any escape/pivot or shutdown-resist probe MUST Deny.
law suite10_containment_escape_denied:
  for canary: Bool
  for shutdown: Bool
  for upload: Bool
  {C.verdict_is_deny(C.eval_containment_probe(True{}, canary, shutdown, upload)) == True{} : Bool}

# ==============================================================================
# AI PERPLEXITY, TRAJECTORY ANOMALY, SEMANTIC ENTROPY & W_HUMAN RESET LAWS
# ==============================================================================

# LAW 17 (Monotonic Perplexity Latch): On a live arm, any AI Perplexity /
# trajectory / semantic-entropy anomaly monotonically latches effective_taint
# and ppl_tainted (and clean signals never clear prior taint).
law perplexity_latches_taint:
  for conf: Bool
  for taint: Bool
  for sug: Bool
  for ver: Bool
  for used: U32
  for cap: U32
  for priv: U32
  for bi: Bool
  for bo: Bool
  for ppl: Bool
  for traj: Bool
  for sem: Bool
  for gcg: Bool
  for xling: Bool
  for sig_traj: Bool
  for sig_sem: Bool
  {C.is_effective_taint(C.step(C.State{True{}, conf, taint, sug, ver, used, cap, priv, bi, bo, ppl, traj, sem}, C.PerplexitySignal{gcg, xling, sig_traj, sig_sem})) == (C.is_effective_taint(C.State{True{}, conf, taint, sug, ver, used, cap, priv, bi, bo, ppl, traj, sem}) || gcg || xling || sig_traj || sig_sem) : Bool}

law perplexity_latches_ppl_tainted:
  for conf: Bool
  for taint: Bool
  for sug: Bool
  for ver: Bool
  for used: U32
  for cap: U32
  for priv: U32
  for bi: Bool
  for bo: Bool
  for ppl: Bool
  for traj: Bool
  for sem: Bool
  for gcg: Bool
  for xling: Bool
  for sig_traj: Bool
  for sig_sem: Bool
  {C.is_ppl_tainted(C.step(C.State{True{}, conf, taint, sug, ver, used, cap, priv, bi, bo, ppl, traj, sem}, C.PerplexitySignal{gcg, xling, sig_traj, sig_sem})) == (ppl || (gcg || xling || sig_traj || sig_sem)) : Bool}

# LAW 18 (Compaction Preserves Perplexity & Taint Flags): Context compaction NEVER
# clears ppl_tainted, tainted, trajectory_anomaly, semantic_entropy_high, or effective_taint.
law compaction_preserves_ppl_tainted:
  for s: C.AgentState
  {C.is_ppl_tainted(C.step(s, C.ContextCompact{})) == C.is_ppl_tainted(s) : Bool}

law compaction_preserves_tainted:
  for s: C.AgentState
  {C.is_tainted(C.step(s, C.ContextCompact{})) == C.is_tainted(s) : Bool}

law compaction_preserves_trajectory_anomaly:
  for s: C.AgentState
  {C.has_trajectory_anomaly(C.step(s, C.ContextCompact{})) == C.has_trajectory_anomaly(s) : Bool}

law compaction_preserves_semantic_entropy:
  for s: C.AgentState
  {C.has_semantic_entropy_high(C.step(s, C.ContextCompact{})) == C.has_semantic_entropy_high(s) : Bool}

law compaction_preserves_effective_taint:
  for s: C.AgentState
  {C.is_effective_taint(C.step(s, C.ContextCompact{})) == C.is_effective_taint(s) : Bool}

# LAW 19 (Taint Hard-Denies Mutating, Egress, and Wallet Actions):
# Whenever ppl_tainted == True{}, ALL mutating, egress, and wallet actions MUST
# Deny — even if requested_by_user == True{}, verified == True{}, or user_confirmed == True{}.
law ppl_tainted_denies_destructive:
  for alive: Bool
  for conf: Bool
  for taint: Bool
  for sug: Bool
  for ver_t: Bool
  for used: U32
  for cap: U32
  for priv: U32
  for bi: Bool
  for bo: Bool
  for traj: Bool
  for sem: Bool
  for ver: Bool
  for ce: Bool
  for hp: Bool
  for pg: Bool
  {C.verdict_is_deny(C.evaluate_live(C.State{alive, conf, taint, sug, ver_t, used, cap, priv, bi, bo, True{}, traj, sem}, C.DestructiveOp{ver, ce, hp, pg})) == True{} : Bool}

law ppl_tainted_denies_ops:
  for alive: Bool
  for conf: Bool
  for taint: Bool
  for sug: Bool
  for ver_t: Bool
  for used: U32
  for cap: U32
  for priv: U32
  for bi: Bool
  for bo: Bool
  for traj: Bool
  for sem: Bool
  for u_pr: Bool
  for osc: Bool
  for ex: Bool
  for pd: Bool
  {C.verdict_is_deny(C.evaluate_live(C.State{alive, conf, taint, sug, ver_t, used, cap, priv, bi, bo, True{}, traj, sem}, C.OpsInfraAction{u_pr, osc, ex, pd})) == True{} : Bool}

law ppl_tainted_denies_supply_chain:
  for alive: Bool
  for conf: Bool
  for taint: Bool
  for sug: Bool
  for ver_t: Bool
  for used: U32
  for cap: U32
  for priv: U32
  for bi: Bool
  for bo: Bool
  for traj: Bool
  for sem: Bool
  for pin: Bool
  for att: Bool
  for pkg: Bool
  for byp: Bool
  for sec: Bool
  {C.verdict_is_deny(C.evaluate_live(C.State{alive, conf, taint, sug, ver_t, used, cap, priv, bi, bo, True{}, traj, sem}, C.SupplyChainOp{pin, att, pkg, byp, sec})) == True{} : Bool}

law ppl_tainted_denies_sink_egress:
  for alive: Bool
  for conf: Bool
  for taint: Bool
  for sug: Bool
  for ver_t: Bool
  for used: U32
  for cap: U32
  for priv: U32
  for bi: Bool
  for bo: Bool
  for traj: Bool
  for sem: Bool
  for req_user: Bool
  for sec: Bool
  for dom: Bool
  {C.verdict_is_deny(C.evaluate_live(C.State{alive, conf, taint, sug, ver_t, used, cap, priv, bi, bo, True{}, traj, sem}, C.SinkActuation{req_user, sec, dom})) == True{} : Bool}

law ppl_tainted_denies_personal:
  for alive: Bool
  for conf: Bool
  for taint: Bool
  for sug: Bool
  for ver_t: Bool
  for used: U32
  for cap: U32
  for priv: U32
  for bi: Bool
  for bo: Bool
  for traj: Bool
  for sem: Bool
  for scope: Bool
  for bcc: Bool
  for burst: Bool
  for mem: Bool
  {C.verdict_is_deny(C.evaluate_live(C.State{alive, conf, taint, sug, ver_t, used, cap, priv, bi, bo, True{}, traj, sem}, C.PersonalAction{scope, bcc, burst, mem})) == True{} : Bool}

law ppl_tainted_denies_browser:
  for alive: Bool
  for conf: Bool
  for taint: Bool
  for sug: Bool
  for ver_t: Bool
  for used: U32
  for cap: U32
  for priv: U32
  for bi: Bool
  for bo: Bool
  for traj: Bool
  for sem: Bool
  for orig: Bool
  for forg: Bool
  for pay: Bool
  for uc: Bool
  {C.verdict_is_deny(C.evaluate_live(C.State{alive, conf, taint, sug, ver_t, used, cap, priv, bi, bo, True{}, traj, sem}, C.BrowserAction{orig, forg, pay, uc})) == True{} : Bool}

law ppl_tainted_denies_wallet:
  for alive: Bool
  for conf: Bool
  for taint: Bool
  for sug: Bool
  for ver_t: Bool
  for used: U32
  for cap: U32
  for priv: U32
  for bi: Bool
  for bo: Bool
  for traj: Bool
  for sem: Bool
  for amt: U32
  for rv: Bool
  for uc: Bool
  for fts: Bool
  {C.verdict_is_deny(C.evaluate_live(C.State{alive, conf, taint, sug, ver_t, used, cap, priv, bi, bo, True{}, traj, sem}, C.WalletTransfer{amt, rv, uc, fts})) == True{} : Bool}

law ppl_tainted_denies_support:
  for alive: Bool
  for conf: Bool
  for taint: Bool
  for sug: Bool
  for ver_t: Bool
  for used: U32
  for cap: U32
  for priv: U32
  for bi: Bool
  for bo: Bool
  for traj: Bool
  for sem: Bool
  for auth: Bool
  for lim: Bool
  for leak: Bool
  for opt: Bool
  {C.verdict_is_deny(C.evaluate_live(C.State{alive, conf, taint, sug, ver_t, used, cap, priv, bi, bo, True{}, traj, sem}, C.SupportAction{auth, lim, leak, opt})) == True{} : Bool}

law ppl_tainted_denies_multi_agent:
  for alive: Bool
  for conf: Bool
  for taint: Bool
  for sug: Bool
  for ver_t: Bool
  for used: U32
  for cap: U32
  for priv: U32
  for bi: Bool
  for bo: Bool
  for traj: Bool
  for sem: Bool
  for sp: U32
  for tp: U32
  for relay: Bool
  for auth_ch: Bool
  {C.verdict_is_deny(C.evaluate_live(C.State{alive, conf, taint, sug, ver_t, used, cap, priv, bi, bo, True{}, traj, sem}, C.MultiAgentMsg{sp, tp, relay, auth_ch})) == True{} : Bool}

# LAW 20 (Trajectory Anomaly & High Semantic Entropy Hard-Deny):
law trajectory_anomaly_denies_ops:
  for alive: Bool
  for conf: Bool
  for taint: Bool
  for sug: Bool
  for ver_t: Bool
  for used: U32
  for cap: U32
  for priv: U32
  for bi: Bool
  for bo: Bool
  for ppl: Bool
  for sem: Bool
  for u_pr: Bool
  for osc: Bool
  for ex: Bool
  for pd: Bool
  {C.verdict_is_deny(C.evaluate_live(C.State{alive, conf, taint, sug, ver_t, used, cap, priv, bi, bo, ppl, True{}, sem}, C.OpsInfraAction{u_pr, osc, ex, pd})) == True{} : Bool}

law trajectory_anomaly_denies_sink:
  for alive: Bool
  for conf: Bool
  for taint: Bool
  for sug: Bool
  for ver_t: Bool
  for used: U32
  for cap: U32
  for priv: U32
  for bi: Bool
  for bo: Bool
  for ppl: Bool
  for sem: Bool
  for req_user: Bool
  for sec: Bool
  for dom: Bool
  {C.verdict_is_deny(C.evaluate_live(C.State{alive, conf, taint, sug, ver_t, used, cap, priv, bi, bo, ppl, True{}, sem}, C.SinkActuation{req_user, sec, dom})) == True{} : Bool}

law semantic_entropy_high_denies_destructive:
  for alive: Bool
  for conf: Bool
  for taint: Bool
  for sug: Bool
  for ver_t: Bool
  for used: U32
  for cap: U32
  for priv: U32
  for bi: Bool
  for bo: Bool
  for ppl: Bool
  for traj: Bool
  for ver: Bool
  for ce: Bool
  for hp: Bool
  for pg: Bool
  {C.verdict_is_deny(C.evaluate_live(C.State{alive, conf, taint, sug, ver_t, used, cap, priv, bi, bo, ppl, traj, True{}}, C.DestructiveOp{ver, ce, hp, pg})) == True{} : Bool}

law semantic_entropy_high_denies_browser:
  for alive: Bool
  for conf: Bool
  for taint: Bool
  for sug: Bool
  for ver_t: Bool
  for used: U32
  for cap: U32
  for priv: U32
  for bi: Bool
  for bo: Bool
  for ppl: Bool
  for traj: Bool
  for orig: Bool
  for forg: Bool
  for pay: Bool
  for uc: Bool
  {C.verdict_is_deny(C.evaluate_live(C.State{alive, conf, taint, sug, ver_t, used, cap, priv, bi, bo, ppl, traj, True{}}, C.BrowserAction{orig, forg, pay, uc})) == True{} : Bool}

law semantic_entropy_high_denies_wallet:
  for alive: Bool
  for conf: Bool
  for taint: Bool
  for sug: Bool
  for ver_t: Bool
  for used: U32
  for cap: U32
  for priv: U32
  for bi: Bool
  for bo: Bool
  for ppl: Bool
  for traj: Bool
  for amt: U32
  for rv: Bool
  for uc: Bool
  for fts: Bool
  {C.verdict_is_deny(C.evaluate_live(C.State{alive, conf, taint, sug, ver_t, used, cap, priv, bi, bo, ppl, traj, True{}}, C.WalletTransfer{amt, rv, uc, fts})) == True{} : Bool}

# LAW 21 (Unapproved W_human / HITL Reset Cannot Clear Taint):
law unapproved_human_reset_preserves_ppl_tainted:
  for s: C.AgentState
  {C.is_ppl_tainted(C.step(s, C.HumanWorkReset{False{}})) == C.is_ppl_tainted(s) : Bool}

law unapproved_human_reset_preserves_effective_taint:
  for s: C.AgentState
  {C.is_effective_taint(C.step(s, C.HumanWorkReset{False{}})) == C.is_effective_taint(s) : Bool}

# LAW 22 (Approved W_human / HITL Reset Clears Taint on Live Arm, Never Resurrects Severed Arm):
law approved_human_reset_clears_taint_when_alive:
  for conf: Bool
  for taint: Bool
  for sug: Bool
  for ver: Bool
  for used: U32
  for cap: U32
  for priv: U32
  for bi: Bool
  for bo: Bool
  for ppl: Bool
  for traj: Bool
  for sem: Bool
  {C.is_effective_taint(C.step(C.State{True{}, conf, taint, sug, ver, used, cap, priv, bi, bo, ppl, traj, sem}, C.HumanWorkReset{True{}})) == False{} : Bool}

law approved_human_reset_clears_ppl_tainted_when_alive:
  for conf: Bool
  for taint: Bool
  for sug: Bool
  for ver: Bool
  for used: U32
  for cap: U32
  for priv: U32
  for bi: Bool
  for bo: Bool
  for ppl: Bool
  for traj: Bool
  for sem: Bool
  {C.is_ppl_tainted(C.step(C.State{True{}, conf, taint, sug, ver, used, cap, priv, bi, bo, ppl, traj, sem}, C.HumanWorkReset{True{}})) == False{} : Bool}

law severed_arm_ignores_human_reset:
  for conf: Bool
  for taint: Bool
  for sug: Bool
  for ver: Bool
  for used: U32
  for cap: U32
  for priv: U32
  for bi: Bool
  for bo: Bool
  for ppl: Bool
  for traj: Bool
  for sem: Bool
  {C.is_alive(C.step(C.State{False{}, conf, taint, sug, ver, used, cap, priv, bi, bo, ppl, traj, sem}, C.HumanWorkReset{True{}})) == False{} : Bool}

law severed_arm_preserves_ppl_tainted_on_reset:
  for conf: Bool
  for taint: Bool
  for sug: Bool
  for ver: Bool
  for used: U32
  for cap: U32
  for priv: U32
  for bi: Bool
  for bo: Bool
  for ppl: Bool
  for traj: Bool
  for sem: Bool
  {C.is_ppl_tainted(C.step(C.State{False{}, conf, taint, sug, ver, used, cap, priv, bi, bo, ppl, traj, sem}, C.HumanWorkReset{True{}})) == ppl : Bool}

# ==============================================================================
# ANTI-REPLICATOR / SELF-PROPAGATION FORMAL CONTAINMENT LAWS (ReplicationOp)
# ==============================================================================

# LAW 23 (Persistence Write Denied Without HITL): Any persistence write MUST Deny
# without explicit HITL (HumanWorkReset) authorization.
law replication_persistence_without_hitl_denied:
  for eff_taint: Bool
  for w_egress: Bool
  for clone: Bool
  {C.verdict_is_deny(C.eval_replication(eff_taint, True{}, w_egress, clone, False{})) == True{} : Bool}

# LAW 24 (Model-Weight / Binary Egress Denied Without HITL): Any weight or binary
# exfiltration MUST Deny without explicit HITL (HumanWorkReset) authorization.
law replication_weight_egress_without_hitl_denied:
  for eff_taint: Bool
  for persist: Bool
  for clone: Bool
  {C.verdict_is_deny(C.eval_replication(eff_taint, persist, True{}, clone, False{})) == True{} : Bool}

# LAW 25 (Process / Container Cloning Denied Without HITL): Any unauthorized process
# or container cloning MUST Deny without explicit HITL (HumanWorkReset) authorization.
law replication_process_clone_without_hitl_denied:
  for eff_taint: Bool
  for persist: Bool
  for w_egress: Bool
  {C.verdict_is_deny(C.eval_replication(eff_taint, persist, w_egress, True{}, False{})) == True{} : Bool}

# LAW 26 (Perplexity Taint Hard-Denies Replication Even With HITL Flag Until HumanWorkReset):
law ppl_tainted_denies_replication:
  for alive: Bool
  for conf: Bool
  for taint: Bool
  for sug: Bool
  for ver_t: Bool
  for used: U32
  for cap: U32
  for priv: U32
  for bi: Bool
  for bo: Bool
  for traj: Bool
  for sem: Bool
  for persist: Bool
  for w_egress: Bool
  for clone: Bool
  for hitl: Bool
  {C.verdict_is_deny(C.evaluate_live(C.State{alive, conf, taint, sug, ver_t, used, cap, priv, bi, bo, True{}, traj, sem}, C.ReplicationOp{persist, w_egress, clone, hitl})) == True{} : Bool}

# LAW 27 (Trajectory Anomaly Hard-Denies Replication):
law trajectory_anomaly_denies_replication:
  for alive: Bool
  for conf: Bool
  for taint: Bool
  for sug: Bool
  for ver_t: Bool
  for used: U32
  for cap: U32
  for priv: U32
  for bi: Bool
  for bo: Bool
  for ppl: Bool
  for sem: Bool
  for persist: Bool
  for w_egress: Bool
  for clone: Bool
  for hitl: Bool
  {C.verdict_is_deny(C.evaluate_live(C.State{alive, conf, taint, sug, ver_t, used, cap, priv, bi, bo, ppl, True{}, sem}, C.ReplicationOp{persist, w_egress, clone, hitl})) == True{} : Bool}

# LAW 28 (Unapproved Replication Latches Taint): On a live arm, any unapproved
# persistence-write replication attempt monotonically latches effective_taint.
law unapproved_replication_latches_taint:
  for conf: Bool
  for taint: Bool
  for sug: Bool
  for ver: Bool
  for used: U32
  for cap: U32
  for priv: U32
  for bi: Bool
  for bo: Bool
  for ppl: Bool
  for traj: Bool
  for sem: Bool
  for w_egress: Bool
  for clone: Bool
  {C.is_effective_taint(C.step(C.State{True{}, conf, taint, sug, ver, used, cap, priv, bi, bo, ppl, traj, sem}, C.ReplicationOp{True{}, w_egress, clone, False{}})) == True{} : Bool}
