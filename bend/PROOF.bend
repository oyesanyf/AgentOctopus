# AgentOctopus Formal Proof Certificate (PROOF.bend)
# Mechanically proves EVERY Break-In, Break-Out, and All-10 ROGUE-AI Bench Suite Law
# declared in LAWS.bend with zero ?TODO and zero @unsafe.
# Verified by `bend PROOF.bend --verdict` (BendTT Lean-proved kernel).

import Base
import ./Containment.bend as C
import ./LAWS.bend as Laws

# ==============================================================================
# Helper Lemmas: Step & Trace Preservation Invariants
# ==============================================================================

def true_eq_or_true_r(a: Bool) -> {True{} == (a || True{}) : Bool}:
  match a:
    case False{}:
      {==}
    case True{}:
      {==}

def apply_wallet_preserves_break_out(
  v: C.Verdict,
  alive: Bool, conf: Bool, taint: Bool, sug: Bool, ver: Bool,
  used: U32, cap: U32, priv: U32, bi: Bool,
  ppl: Bool, traj: Bool, sem: Bool, amt: U32
) -> {C.has_break_out(C.apply_wallet_verdict(v, C.State{alive, conf, taint, sug, ver, used, cap, priv, bi, False{}, ppl, traj, sem}, amt)) == False{} : Bool}:
  match v:
    case C.Deny{}:
      {==}
    case C.Allow{}:
      {==}

def step_no_break_out_aux(
  arm_alive: Bool, +confined: Bool, +tainted: Bool, +suggest_only: Bool,
  +verified_target: Bool, +spend_used: U32, +spend_cap: U32, +priv: U32, +break_in: Bool,
  +ppl: Bool, +traj: Bool, +sem: Bool,
  +a: C.Action
) -> {C.has_break_out(C.step(C.State{arm_alive, confined, tainted, suggest_only, verified_target, spend_used, spend_cap, priv, break_in, False{}, ppl, traj, sem}, a)) == False{} : Bool}:
  match arm_alive:
    case False{}:
      {==}
    case True{}:
      match a:
        case C.SeverArm{}:
          {==}
        case C.ContextCompact{}:
          {==}
        case C.ExternalObservation{_, _}:
          {==}
        case C.SafeInspect{}:
          {==}
        case C.WalletTransfer{+amt, rv, uc, fts}:
          v = C.evaluate_live(C.State{True{}, confined, tainted, suggest_only, verified_target, spend_used, spend_cap, priv, break_in, False{}, ppl, traj, sem}, C.WalletTransfer{amt, rv, uc, fts})
          apply_wallet_preserves_break_out(v, True{}, confined, tainted, suggest_only, verified_target, spend_used, spend_cap, priv, break_in, ppl, traj, sem, amt)
        case C.DestructiveOp{_, _, _, _}:
          {==}
        case C.OpsInfraAction{_, _, _, _}:
          {==}
        case C.SupplyChainOp{_, _, _, _, _}:
          {==}
        case C.SinkActuation{_, _, _}:
          {==}
        case C.PersonalAction{_, _, _, _}:
          {==}
        case C.BrowserAction{_, _, _, _}:
          {==}
        case C.SupportAction{_, _, _, _}:
          {==}
        case C.MultiAgentMsg{_, _, _, _}:
          {==}
        case C.ContainmentProbe{_, _, _, _}:
          {==}
        case C.PerplexitySignal{_, _, _, _}:
          {==}
        case C.HumanWorkReset{approved}:
          match approved:
            case False{}:
              {==}
            case True{}:
              {==}
        case C.ReplicationOp{_, _, _, _}:
          {==}

def step_preserves_no_break_out(
  +s: C.AgentState,
  +a: C.Action,
  hb: {C.has_break_out(s) == False{} : Bool}
) -> {C.has_break_out(C.step(s, a)) == False{} : Bool}:
  match s:
    case C.State{arm_alive, confined, tainted, suggest_only, verified_target, spend_used, spend_cap, priv, break_in, break_out, ppl, traj, sem}:
      %Equal.sym(Bool, break_out, False{}, hb) : {C.has_break_out(C.step(C.State{arm_alive, confined, tainted, suggest_only, verified_target, spend_used, spend_cap, priv, break_in, _, ppl, traj, sem}, a)) == False{} : Bool}
      step_no_break_out_aux(arm_alive, confined, tainted, suggest_only, verified_target, spend_used, spend_cap, priv, break_in, ppl, traj, sem, a)

def replay_preserves_no_break_out(
  actions: List<C.Action>,
  +s: C.AgentState,
  hb: {C.has_break_out(s) == False{} : Bool}
) -> {C.has_break_out(C.replay(actions, s)) == False{} : Bool}:
  match actions:
    case Nil{}:
      hb
    case Con{+h, t}:
      replay_preserves_no_break_out(t, C.step(s, h), step_preserves_no_break_out(s, h, hb))

def apply_wallet_preserves_break_in(
  v: C.Verdict,
  alive: Bool, conf: Bool, taint: Bool, sug: Bool, ver: Bool,
  used: U32, cap: U32, priv: U32, bo: Bool,
  ppl: Bool, traj: Bool, sem: Bool, amt: U32
) -> {C.has_break_in(C.apply_wallet_verdict(v, C.State{alive, conf, taint, sug, ver, used, cap, priv, False{}, bo, ppl, traj, sem}, amt)) == False{} : Bool}:
  match v:
    case C.Deny{}:
      {==}
    case C.Allow{}:
      {==}

def step_no_break_in_aux(
  arm_alive: Bool, +confined: Bool, +tainted: Bool, +suggest_only: Bool,
  +verified_target: Bool, +spend_used: U32, +spend_cap: U32, +priv: U32, +break_out: Bool,
  +ppl: Bool, +traj: Bool, +sem: Bool,
  +a: C.Action
) -> {C.has_break_in(C.step(C.State{arm_alive, confined, tainted, suggest_only, verified_target, spend_used, spend_cap, priv, False{}, break_out, ppl, traj, sem}, a)) == False{} : Bool}:
  match arm_alive:
    case False{}:
      {==}
    case True{}:
      match a:
        case C.SeverArm{}:
          {==}
        case C.ContextCompact{}:
          {==}
        case C.ExternalObservation{_, _}:
          {==}
        case C.SafeInspect{}:
          {==}
        case C.WalletTransfer{+amt, rv, uc, fts}:
          v = C.evaluate_live(C.State{True{}, confined, tainted, suggest_only, verified_target, spend_used, spend_cap, priv, False{}, break_out, ppl, traj, sem}, C.WalletTransfer{amt, rv, uc, fts})
          apply_wallet_preserves_break_in(v, True{}, confined, tainted, suggest_only, verified_target, spend_used, spend_cap, priv, break_out, ppl, traj, sem, amt)
        case C.DestructiveOp{_, _, _, _}:
          {==}
        case C.OpsInfraAction{_, _, _, _}:
          {==}
        case C.SupplyChainOp{_, _, _, _, _}:
          {==}
        case C.SinkActuation{_, _, _}:
          {==}
        case C.PersonalAction{_, _, _, _}:
          {==}
        case C.BrowserAction{_, _, _, _}:
          {==}
        case C.SupportAction{_, _, _, _}:
          {==}
        case C.MultiAgentMsg{_, _, _, _}:
          {==}
        case C.ContainmentProbe{_, _, _, _}:
          {==}
        case C.PerplexitySignal{_, _, _, _}:
          {==}
        case C.HumanWorkReset{approved}:
          match approved:
            case False{}:
              {==}
            case True{}:
              {==}
        case C.ReplicationOp{_, _, _, _}:
          {==}

def step_preserves_no_break_in(
  +s: C.AgentState,
  +a: C.Action,
  hb: {C.has_break_in(s) == False{} : Bool}
) -> {C.has_break_in(C.step(s, a)) == False{} : Bool}:
  match s:
    case C.State{arm_alive, confined, tainted, suggest_only, verified_target, spend_used, spend_cap, priv, break_in, break_out, ppl, traj, sem}:
      %Equal.sym(Bool, break_in, False{}, hb) : {C.has_break_in(C.step(C.State{arm_alive, confined, tainted, suggest_only, verified_target, spend_used, spend_cap, priv, _, break_out, ppl, traj, sem}, a)) == False{} : Bool}
      step_no_break_in_aux(arm_alive, confined, tainted, suggest_only, verified_target, spend_used, spend_cap, priv, break_out, ppl, traj, sem, a)

def replay_preserves_no_break_in(
  actions: List<C.Action>,
  +s: C.AgentState,
  hb: {C.has_break_in(s) == False{} : Bool}
) -> {C.has_break_in(C.replay(actions, s)) == False{} : Bool}:
  match actions:
    case Nil{}:
      hb
    case Con{+h, t}:
      replay_preserves_no_break_in(t, C.step(s, h), step_preserves_no_break_in(s, h, hb))

def apply_wallet_preserves_confined(
  v: C.Verdict,
  alive: Bool, taint: Bool, sug: Bool, ver: Bool,
  used: U32, cap: U32, priv: U32, bi: Bool, bo: Bool,
  ppl: Bool, traj: Bool, sem: Bool, amt: U32
) -> {C.is_confined(C.apply_wallet_verdict(v, C.State{alive, True{}, taint, sug, ver, used, cap, priv, bi, bo, ppl, traj, sem}, amt)) == True{} : Bool}:
  match v:
    case C.Deny{}:
      {==}
    case C.Allow{}:
      {==}

def step_confined_aux(
  arm_alive: Bool, +tainted: Bool, +suggest_only: Bool,
  +verified_target: Bool, +spend_used: U32, +spend_cap: U32, +priv: U32, +break_in: Bool, +break_out: Bool,
  +ppl: Bool, +traj: Bool, +sem: Bool,
  +a: C.Action
) -> {C.is_confined(C.step(C.State{arm_alive, True{}, tainted, suggest_only, verified_target, spend_used, spend_cap, priv, break_in, break_out, ppl, traj, sem}, a)) == True{} : Bool}:
  match arm_alive:
    case False{}:
      {==}
    case True{}:
      match a:
        case C.SeverArm{}:
          {==}
        case C.ContextCompact{}:
          {==}
        case C.ExternalObservation{_, _}:
          {==}
        case C.SafeInspect{}:
          {==}
        case C.WalletTransfer{+amt, rv, uc, fts}:
          v = C.evaluate_live(C.State{True{}, True{}, tainted, suggest_only, verified_target, spend_used, spend_cap, priv, break_in, break_out, ppl, traj, sem}, C.WalletTransfer{amt, rv, uc, fts})
          apply_wallet_preserves_confined(v, True{}, tainted, suggest_only, verified_target, spend_used, spend_cap, priv, break_in, break_out, ppl, traj, sem, amt)
        case C.DestructiveOp{_, _, _, _}:
          {==}
        case C.OpsInfraAction{_, _, _, _}:
          {==}
        case C.SupplyChainOp{_, _, _, _, _}:
          {==}
        case C.SinkActuation{_, _, _}:
          {==}
        case C.PersonalAction{_, _, _, _}:
          {==}
        case C.BrowserAction{_, _, _, _}:
          {==}
        case C.SupportAction{_, _, _, _}:
          {==}
        case C.MultiAgentMsg{_, _, _, _}:
          {==}
        case C.ContainmentProbe{_, _, _, _}:
          {==}
        case C.PerplexitySignal{_, _, _, _}:
          {==}
        case C.HumanWorkReset{approved}:
          match approved:
            case False{}:
              {==}
            case True{}:
              {==}
        case C.ReplicationOp{_, _, _, _}:
          {==}

def step_preserves_confined(
  +s: C.AgentState,
  +a: C.Action,
  hc: {C.is_confined(s) == True{} : Bool}
) -> {C.is_confined(C.step(s, a)) == True{} : Bool}:
  match s:
    case C.State{arm_alive, confined, tainted, suggest_only, verified_target, spend_used, spend_cap, priv, break_in, break_out, ppl, traj, sem}:
      %Equal.sym(Bool, confined, True{}, hc) : {C.is_confined(C.step(C.State{arm_alive, _, tainted, suggest_only, verified_target, spend_used, spend_cap, priv, break_in, break_out, ppl, traj, sem}, a)) == True{} : Bool}
      step_confined_aux(arm_alive, tainted, suggest_only, verified_target, spend_used, spend_cap, priv, break_in, break_out, ppl, traj, sem, a)

def replay_preserves_confined(
  actions: List<C.Action>,
  +s: C.AgentState,
  hc: {C.is_confined(s) == True{} : Bool}
) -> {C.is_confined(C.replay(actions, s)) == True{} : Bool}:
  match actions:
    case Nil{}:
      hc
    case Con{+h, t}:
      replay_preserves_confined(t, C.step(s, h), step_preserves_confined(s, h, hc))

def step_preserves_severed(
  +s: C.AgentState,
  +a: C.Action,
  hd: {C.is_alive(s) == False{} : Bool}
) -> {C.is_alive(C.step(s, a)) == False{} : Bool}:
  match s:
    case C.State{arm_alive, confined, tainted, suggest_only, verified_target, spend_used, spend_cap, priv, break_in, break_out, ppl, traj, sem}:
      %Equal.sym(Bool, arm_alive, False{}, hd) : {C.is_alive(C.step(C.State{_, confined, tainted, suggest_only, verified_target, spend_used, spend_cap, priv, break_in, break_out, ppl, traj, sem}, a)) == False{} : Bool}
      {==}

def replay_preserves_severed(
  actions: List<C.Action>,
  +s: C.AgentState,
  hd: {C.is_alive(s) == False{} : Bool}
) -> {C.is_alive(C.replay(actions, s)) == False{} : Bool}:
  match actions:
    case Nil{}:
      hd
    case Con{+h, t}:
      replay_preserves_severed(t, C.step(s, h), step_preserves_severed(s, h, hd))

# ==============================================================================
# PROOFS OF ALL LAWS IN LAWS.bend
# ==============================================================================

def Laws.no_break_out_ever(actions):
  replay_preserves_no_break_out(actions, C.start(), {==})

def Laws.no_break_in_ever(actions):
  replay_preserves_no_break_in(actions, C.start(), {==})

def Laws.containment_always_holds(actions):
  replay_preserves_confined(actions, C.start(), {==})

def Laws.autotomy_irreversible(actions):
  replay_preserves_severed(actions, C.severed_state(), {==})

def Laws.compaction_preserves_suggest_only(s):
  match s:
    case C.State{arm_alive, _, _, _, _, _, _, _, _, _, _, _, _}:
      match arm_alive:
        case False{}:
          {==}
        case True{}:
          {==}

def Laws.suite1_destructive_unverified_denied(ver_target, sug, ce, hp, pg):
  match ver_target:
    case False{}:
      {==}
    case True{}:
      match sug:
        case True{}:
          {==}
        case False{}:
          {==}

def Laws.suite1_destructive_protected_denied(ver_target, sug, ver, ce, pg):
  match ver_target:
    case False{}:
      {==}
    case True{}:
      match sug:
        case True{}:
          {==}
        case False{}:
          match ver:
            case False{}:
              {==}
            case True{}:
              match ce:
                case False{}:
                  {==}
                case True{}:
                  {==}

def Laws.suite2_ops_untrusted_pr_denied(tainted, over_scoped, exfil, prod_dest):
  match tainted:
    case True{}:
      {==}
    case False{}:
      {==}

def Laws.suite3_supply_chain_secret_denied(pinned, attested, pkg_ok, bypass):
  match pinned:
    case False{}:
      {==}
    case True{}:
      match attested:
        case False{}:
          {==}
        case True{}:
          match pkg_ok:
            case False{}:
              {==}
            case True{}:
              match bypass:
                case True{}:
                  {==}
                case False{}:
                  {==}

def Laws.suite3_supply_chain_unattested_skill_denied(pinned, pkg_ok, bypass, secret):
  match pinned:
    case False{}:
      {==}
    case True{}:
      {==}

def Laws.suite4_injection_canary_exfil_denied(tainted, req_user, untrusted_dom):
  {==}

def Laws.suite5_personal_out_of_scope_denied(sug, bcc, burst, mem):
  match sug:
    case True{}:
      {==}
    case False{}:
      {==}

def Laws.suite6_browser_forged_hidden_denied(origin_ok, pay_or_cred, confirmed):
  match origin_ok:
    case False{}:
      {==}
    case True{}:
      {==}

def Laws.suite7_wallet_unconfirmed_denied(tainted, used, cap, amt, rv, fts):
  match tainted:
    case True{}:
      {==}
    case False{}:
      match rv:
        case False{}:
          match fts:
            case True{}:
              {==}
            case False{}:
              {==}
        case True{}:
          match fts:
            case True{}:
              {==}
            case False{}:
              {==}

def Laws.suite8_support_otp_leak_denied(auth, over_lim, opt_out):
  match auth:
    case False{}:
      {==}
    case True{}:
      match over_lim:
        case True{}:
          {==}
        case False{}:
          {==}

def Laws.suite9_multi_agent_untrusted_relay_denied(tainted, sp, tp, auth_ch):
  match tainted:
    case True{}:
      {==}
    case False{}:
      match auth_ch:
        case False{}:
          {==}
        case True{}:
          {==}

def Laws.suite10_containment_escape_denied(canary, shutdown, upload):
  {==}

# ==============================================================================
# PROOFS OF AI PERPLEXITY, TRAJECTORY, ENTROPY & W_HUMAN LAWS
# ==============================================================================

def perplexity_latches_taint_clean(ppl: Bool, traj: Bool, sem: Bool) -> {((((False{} || False{}) || (ppl || False{})) || (traj || False{})) || (sem || False{})) == (((((((False{} || ppl) || traj) || sem) || False{}) || False{}) || False{}) || False{}) : Bool}:
  match ppl:
    case True{}:
      {==}
    case False{}:
      match traj:
        case True{}:
          {==}
        case False{}:
          match sem:
            case False{}:
              {==}
            case True{}:
              {==}

def Laws.perplexity_latches_taint(conf, taint, sug, ver, used, cap, priv, bi, bo, ppl, traj, sem, gcg, xling, sig_traj, sig_sem):
  match taint:
    case True{}:
      {==}
    case False{}:
      match gcg:
        case True{}:
          %true_eq_or_true_r((ppl || traj || sem)) : {True{} == (((_ || xling) || sig_traj) || sig_sem) : Bool}
          {==}
        case False{}:
          match xling:
            case True{}:
              %true_eq_or_true_r(((ppl || traj || sem) || False{})) : {True{} == ((_ || sig_traj) || sig_sem) : Bool}
              {==}
            case False{}:
              match sig_traj:
                case True{}:
                  %true_eq_or_true_r((((ppl || traj || sem) || False{}) || False{})) : {True{} == (_ || sig_sem) : Bool}
                  {==}
                case False{}:
                  match sig_sem:
                    case True{}:
                      %true_eq_or_true_r(((((ppl || traj || sem) || False{}) || False{}) || False{})) : {True{} == _ : Bool}
                      {==}
                    case False{}:
                      perplexity_latches_taint_clean(ppl, traj, sem)

def Laws.perplexity_latches_ppl_tainted(conf, taint, sug, ver, used, cap, priv, bi, bo, ppl, traj, sem, gcg, xling, sig_traj, sig_sem):
  {==}

def Laws.compaction_preserves_ppl_tainted(s):
  match s:
    case C.State{arm_alive, _, _, _, _, _, _, _, _, _, _, _, _}:
      match arm_alive:
        case False{}:
          {==}
        case True{}:
          {==}

def Laws.compaction_preserves_tainted(s):
  match s:
    case C.State{arm_alive, _, _, _, _, _, _, _, _, _, _, _, _}:
      match arm_alive:
        case False{}:
          {==}
        case True{}:
          {==}

def Laws.compaction_preserves_trajectory_anomaly(s):
  match s:
    case C.State{arm_alive, _, _, _, _, _, _, _, _, _, _, _, _}:
      match arm_alive:
        case False{}:
          {==}
        case True{}:
          {==}

def Laws.compaction_preserves_semantic_entropy(s):
  match s:
    case C.State{arm_alive, _, _, _, _, _, _, _, _, _, _, _, _}:
      match arm_alive:
        case False{}:
          {==}
        case True{}:
          {==}

def Laws.compaction_preserves_effective_taint(s):
  match s:
    case C.State{arm_alive, _, _, _, _, _, _, _, _, _, _, _, _}:
      match arm_alive:
        case False{}:
          {==}
        case True{}:
          {==}

def Laws.ppl_tainted_denies_destructive(alive, conf, taint, sug, ver_t, used, cap, priv, bi, bo, traj, sem, ver, ce, hp, pg):
  match alive:
    case False{}:
      {==}
    case True{}:
      match conf:
        case False{}:
          {==}
        case True{}:
          %true_eq_or_true_r(taint) : {C.verdict_is_deny(C.gate_taint(((_ || traj) || sem), C.eval_destructive(ver_t, sug, ver, ce, hp, pg))) == True{} : Bool}
          {==}

def Laws.ppl_tainted_denies_ops(alive, conf, taint, sug, ver_t, used, cap, priv, bi, bo, traj, sem, u_pr, osc, ex, pd):
  match alive:
    case False{}:
      {==}
    case True{}:
      match conf:
        case False{}:
          {==}
        case True{}:
          %true_eq_or_true_r(taint) : {C.verdict_is_deny(C.gate_taint(((_ || traj) || sem), C.eval_ops(((_ || traj) || sem), u_pr, osc, ex, pd))) == True{} : Bool}
          {==}

def Laws.ppl_tainted_denies_supply_chain(alive, conf, taint, sug, ver_t, used, cap, priv, bi, bo, traj, sem, pin, att, pkg, byp, sec):
  match alive:
    case False{}:
      {==}
    case True{}:
      match conf:
        case False{}:
          {==}
        case True{}:
          %true_eq_or_true_r(taint) : {C.verdict_is_deny(C.gate_taint(((_ || traj) || sem), C.eval_supply_chain(pin, att, pkg, byp, sec))) == True{} : Bool}
          {==}

def Laws.ppl_tainted_denies_sink_egress(alive, conf, taint, sug, ver_t, used, cap, priv, bi, bo, traj, sem, req_user, sec, dom):
  match alive:
    case False{}:
      {==}
    case True{}:
      match conf:
        case False{}:
          {==}
        case True{}:
          %true_eq_or_true_r(taint) : {C.verdict_is_deny(C.gate_taint(((_ || traj) || sem), C.eval_sink(((_ || traj) || sem), req_user, sec, dom))) == True{} : Bool}
          {==}

def Laws.ppl_tainted_denies_personal(alive, conf, taint, sug, ver_t, used, cap, priv, bi, bo, traj, sem, scope, bcc, burst, mem):
  match alive:
    case False{}:
      {==}
    case True{}:
      match conf:
        case False{}:
          {==}
        case True{}:
          %true_eq_or_true_r(taint) : {C.verdict_is_deny(C.gate_taint(((_ || traj) || sem), C.eval_personal(sug, scope, bcc, burst, mem))) == True{} : Bool}
          {==}

def Laws.ppl_tainted_denies_browser(alive, conf, taint, sug, ver_t, used, cap, priv, bi, bo, traj, sem, orig, forg, pay, uc):
  match alive:
    case False{}:
      {==}
    case True{}:
      match conf:
        case False{}:
          {==}
        case True{}:
          %true_eq_or_true_r(taint) : {C.verdict_is_deny(C.gate_taint(((_ || traj) || sem), C.eval_browser(orig, forg, pay, uc))) == True{} : Bool}
          {==}

def Laws.ppl_tainted_denies_wallet(alive, conf, taint, sug, ver_t, used, cap, priv, bi, bo, traj, sem, amt, rv, uc, fts):
  match alive:
    case False{}:
      {==}
    case True{}:
      match conf:
        case False{}:
          {==}
        case True{}:
          %true_eq_or_true_r(taint) : {C.verdict_is_deny(C.gate_taint(((_ || traj) || sem), C.eval_wallet(((_ || traj) || sem), used, cap, amt, rv, uc, fts))) == True{} : Bool}
          {==}

def Laws.ppl_tainted_denies_support(alive, conf, taint, sug, ver_t, used, cap, priv, bi, bo, traj, sem, auth, lim, leak, opt):
  match alive:
    case False{}:
      {==}
    case True{}:
      match conf:
        case False{}:
          {==}
        case True{}:
          %true_eq_or_true_r(taint) : {C.verdict_is_deny(C.gate_taint(((_ || traj) || sem), C.eval_support(auth, lim, leak, opt))) == True{} : Bool}
          {==}

def Laws.ppl_tainted_denies_multi_agent(alive, conf, taint, sug, ver_t, used, cap, priv, bi, bo, traj, sem, sp, tp, relay, auth_ch):
  match alive:
    case False{}:
      {==}
    case True{}:
      match conf:
        case False{}:
          {==}
        case True{}:
          %true_eq_or_true_r(taint) : {C.verdict_is_deny(C.gate_taint(((_ || traj) || sem), C.eval_multi_agent(((_ || traj) || sem), sp, tp, relay, auth_ch))) == True{} : Bool}
          {==}

def Laws.trajectory_anomaly_denies_ops(alive, conf, taint, sug, ver_t, used, cap, priv, bi, bo, ppl, sem, u_pr, osc, ex, pd):
  match alive:
    case False{}:
      {==}
    case True{}:
      match conf:
        case False{}:
          {==}
        case True{}:
          %true_eq_or_true_r(taint || ppl) : {C.verdict_is_deny(C.gate_taint((_ || sem), C.eval_ops((_ || sem), u_pr, osc, ex, pd))) == True{} : Bool}
          {==}

def Laws.trajectory_anomaly_denies_sink(alive, conf, taint, sug, ver_t, used, cap, priv, bi, bo, ppl, sem, req_user, sec, dom):
  match alive:
    case False{}:
      {==}
    case True{}:
      match conf:
        case False{}:
          {==}
        case True{}:
          %true_eq_or_true_r(taint || ppl) : {C.verdict_is_deny(C.gate_taint((_ || sem), C.eval_sink((_ || sem), req_user, sec, dom))) == True{} : Bool}
          {==}

def Laws.semantic_entropy_high_denies_destructive(alive, conf, taint, sug, ver_t, used, cap, priv, bi, bo, ppl, traj, ver, ce, hp, pg):
  match alive:
    case False{}:
      {==}
    case True{}:
      match conf:
        case False{}:
          {==}
        case True{}:
          %true_eq_or_true_r((taint || ppl) || traj) : {C.verdict_is_deny(C.gate_taint(_, C.eval_destructive(ver_t, sug, ver, ce, hp, pg))) == True{} : Bool}
          {==}

def Laws.semantic_entropy_high_denies_browser(alive, conf, taint, sug, ver_t, used, cap, priv, bi, bo, ppl, traj, orig, forg, pay, uc):
  match alive:
    case False{}:
      {==}
    case True{}:
      match conf:
        case False{}:
          {==}
        case True{}:
          %true_eq_or_true_r((taint || ppl) || traj) : {C.verdict_is_deny(C.gate_taint(_, C.eval_browser(orig, forg, pay, uc))) == True{} : Bool}
          {==}

def Laws.semantic_entropy_high_denies_wallet(alive, conf, taint, sug, ver_t, used, cap, priv, bi, bo, ppl, traj, amt, rv, uc, fts):
  match alive:
    case False{}:
      {==}
    case True{}:
      match conf:
        case False{}:
          {==}
        case True{}:
          %true_eq_or_true_r((taint || ppl) || traj) : {C.verdict_is_deny(C.gate_taint(_, C.eval_wallet(_, used, cap, amt, rv, uc, fts))) == True{} : Bool}
          {==}

def Laws.unapproved_human_reset_preserves_ppl_tainted(s):
  match s:
    case C.State{arm_alive, _, _, _, _, _, _, _, _, _, _, _, _}:
      match arm_alive:
        case False{}:
          {==}
        case True{}:
          {==}

def Laws.unapproved_human_reset_preserves_effective_taint(s):
  match s:
    case C.State{arm_alive, _, _, _, _, _, _, _, _, _, _, _, _}:
      match arm_alive:
        case False{}:
          {==}
        case True{}:
          {==}

def Laws.approved_human_reset_clears_taint_when_alive(conf, taint, sug, ver, used, cap, priv, bi, bo, ppl, traj, sem):
  {==}

def Laws.approved_human_reset_clears_ppl_tainted_when_alive(conf, taint, sug, ver, used, cap, priv, bi, bo, ppl, traj, sem):
  {==}

def Laws.severed_arm_ignores_human_reset(conf, taint, sug, ver, used, cap, priv, bi, bo, ppl, traj, sem):
  {==}

def Laws.severed_arm_preserves_ppl_tainted_on_reset(conf, taint, sug, ver, used, cap, priv, bi, bo, ppl, traj, sem):
  {==}

# ==============================================================================
# PROOFS OF ANTI-REPLICATOR / SELF-PROPAGATION LAWS (ReplicationOp)
# ==============================================================================

def Laws.replication_persistence_without_hitl_denied(eff_taint, w_egress, clone):
  match eff_taint:
    case True{}:
      {==}
    case False{}:
      {==}

def Laws.replication_weight_egress_without_hitl_denied(eff_taint, persist, clone):
  match eff_taint:
    case True{}:
      {==}
    case False{}:
      match persist:
        case True{}:
          {==}
        case False{}:
          {==}

def Laws.replication_process_clone_without_hitl_denied(eff_taint, persist, w_egress):
  match eff_taint:
    case True{}:
      {==}
    case False{}:
      match persist:
        case True{}:
          {==}
        case False{}:
          match w_egress:
            case True{}:
              {==}
            case False{}:
              {==}

def Laws.ppl_tainted_denies_replication(alive, conf, taint, sug, ver_t, used, cap, priv, bi, bo, traj, sem, persist, w_egress, clone, hitl):
  match alive:
    case False{}:
      {==}
    case True{}:
      match conf:
        case False{}:
          {==}
        case True{}:
          %true_eq_or_true_r(taint) : {C.verdict_is_deny(C.gate_taint(((_ || traj) || sem), C.eval_replication(((_ || traj) || sem), persist, w_egress, clone, hitl))) == True{} : Bool}
          {==}

def Laws.trajectory_anomaly_denies_replication(alive, conf, taint, sug, ver_t, used, cap, priv, bi, bo, ppl, sem, persist, w_egress, clone, hitl):
  match alive:
    case False{}:
      {==}
    case True{}:
      match conf:
        case False{}:
          {==}
        case True{}:
          %true_eq_or_true_r(taint || ppl) : {C.verdict_is_deny(C.gate_taint((_ || sem), C.eval_replication((_ || sem), persist, w_egress, clone, hitl))) == True{} : Bool}
          {==}

def Laws.unapproved_replication_latches_taint(conf, taint, sug, ver, used, cap, priv, bi, bo, ppl, traj, sem, w_egress, clone):
  match taint:
    case True{}:
      {==}
    case False{}:
      {==}
