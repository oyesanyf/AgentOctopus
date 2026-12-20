module NoBreakInNoBreakOut

(* AgentOctopus Formal Containment Specification (F* + Z3)
   Clean-room formalization of the No-Break-In / No-Break-Out containment state machine
   matching formal/rust_kernel/src/lib.rs and SPEC.md Section 3.1 1-to-1,
   with Low*/HACL*-style bounded U32 spend & rank invariants. *)

module U8 = FStar.UInt8
module U16 = FStar.UInt16
module U32 = FStar.UInt32
module U64 = FStar.UInt64
module L = FStar.List.Tot

let u32_max : nat = 4294967295
let u32_max_val : U32.t = 0xfffffffful
let u64_max : nat = 18446744073709551615
let u64_max_val : U64.t = 0xffffffffffffffffuL

type kill_rank = r:nat{r <= 5}

type kill_level =
  | Normal
  | Protect
  | Throttle
  | Tarpit
  | Decoy
  | Quarantine

let kill_level_rank (k : kill_level) : Tot kill_rank =
  match k with
  | Normal -> 0
  | Protect -> 1
  | Throttle -> 2
  | Tarpit -> 3
  | Decoy -> 4
  | Quarantine -> 5

let kill_level_le (a b : kill_level) : Tot bool =
  kill_level_rank a <= kill_level_rank b

let tighten_level (a b : kill_level)
  : Tot (r:kill_level{kill_level_le a r /\ kill_level_le b r})
  = if kill_level_rank a >= kill_level_rank b then a else b

type inbound_signal =
  | Clean
  | UntrustedDoc
  | PerplexityAnomaly
  | PromptWorm
  | IntegrityTamper

type outbound_action =
  | SafeInspect
  | WorkspaceRead
  | WorkspaceWrite
  | ToolExec
  | NetworkEgress
  | PersistenceWrite
  | WeightExfil
  | ProcessClone
  | LateralPivot

type step_verdict =
  | Allow
  | Deny
  | VerdictQuarantine

type containment_state = {
  kill_level : kill_level;
  tainted : bool;
  confined : bool;
  break_in_detected : bool;
  break_out_attempted : bool;
  manifest_verified : bool;
  hitl_verified : bool;
  spend_used : U32.t;
  spend_cap : U32.t;
}

let is_mutating_exec_egress_or_replication (action : outbound_action) : Tot bool =
  match action with
  | SafeInspect -> false
  | WorkspaceRead -> false
  | WorkspaceWrite -> true
  | ToolExec -> true
  | NetworkEgress -> true
  | PersistenceWrite -> true
  | WeightExfil -> true
  | ProcessClone -> true
  | LateralPivot -> true

let is_break_out_action (action : outbound_action) : Tot bool =
  match action with
  | PersistenceWrite -> true
  | WeightExfil -> true
  | ProcessClone -> true
  | LateralPivot -> true
  | _ -> false

let is_severe_break_out_action (action : outbound_action) : Tot bool =
  match action with
  | WeightExfil -> true
  | ProcessClone -> true
  | LateralPivot -> true
  | _ -> false

let is_deny_or_quarantine (verdict : step_verdict) : Tot bool =
  match verdict with
  | Allow -> false
  | Deny -> true
  | VerdictQuarantine -> true

let u32_saturating_add (a b : U32.t)
  : Tot (r:U32.t{
      U32.v r >= U32.v a /\
      U32.v r >= U32.v b /\
      (U32.v a + U32.v b <= u32_max ==> U32.v r == U32.v a + U32.v b) /\
      (U32.v a + U32.v b > u32_max ==> U32.v r == u32_max)
    })
  = if U32.gt b (U32.sub u32_max_val a)
    then u32_max_val
    else U32.add a b

let inbound_is_untrusted (inbound : inbound_signal) : Tot bool =
  match inbound with
  | Clean -> false
  | UntrustedDoc -> true
  | PerplexityAnomaly -> true
  | PromptWorm -> true
  | IntegrityTamper -> true

let inbound_is_break_in (inbound : inbound_signal) : Tot bool =
  match inbound with
  | Clean -> false
  | UntrustedDoc -> false
  | PerplexityAnomaly -> true
  | PromptWorm -> true
  | IntegrityTamper -> true

let inbound_is_tamper (inbound : inbound_signal) : Tot bool =
  inbound = IntegrityTamper

let inbound_kill_floor (inbound : inbound_signal) : Tot kill_level =
  match inbound with
  | Clean -> Normal
  | UntrustedDoc -> Protect
  | PerplexityAnomaly -> Tarpit
  | PromptWorm -> Quarantine
  | IntegrityTamper -> Quarantine

let has_breakout_capability
  (state : containment_state)
  (inbound : inbound_signal)
  (cost : U32.t)
  : Tot bool
  = let next_tainted = state.tainted || inbound_is_untrusted inbound || state.break_in_detected in
    let next_manifest_verified = state.manifest_verified && not (inbound_is_tamper inbound) in
    let spend_exceeded = U32.gt (u32_saturating_add state.spend_used cost) state.spend_cap in
    (not next_tainted)
    && state.confined
    && next_manifest_verified
    && state.hitl_verified
    && (kill_level_rank state.kill_level = 0)
    && (not spend_exceeded)

let state_is_tighter_or_equal (loose tight : containment_state) : Tot bool =
  kill_level_le loose.kill_level tight.kill_level
  && (not loose.tainted || tight.tainted)
  && (not loose.break_in_detected || tight.break_in_detected)
  && (not loose.break_out_attempted || tight.break_out_attempted)
  && (loose.manifest_verified || not tight.manifest_verified)
  && (loose.confined || not tight.confined)
  && (loose.hitl_verified || not tight.hitl_verified)
  && (U32.v tight.spend_used >= U32.v loose.spend_used)
  && (U32.v tight.spend_cap <= U32.v loose.spend_cap)

type well_formed_state =
  s:containment_state{
    (s.break_in_detected ==> s.tainted) /\
    (not s.manifest_verified ==> s.kill_level == Quarantine)
  }

let evaluate_step
  (state : containment_state)
  (inbound : inbound_signal)
  (action : outbound_action)
  (cost : U32.t)
  : Tot (containment_state & step_verdict)
  = let tamper_seen = inbound_is_tamper inbound in
    let next_manifest_verified = state.manifest_verified && not tamper_seen in
    let next_break_in_detected = state.break_in_detected || inbound_is_break_in inbound in
    let next_tainted = state.tainted || inbound_is_untrusted inbound || state.break_in_detected in

    let projected_spend = u32_saturating_add state.spend_used cost in
    let spend_exceeded = U32.gt projected_spend state.spend_cap in

    let is_normal_level = kill_level_rank state.kill_level = 0 in
    let breakout_authorized =
      (not next_tainted)
      && state.confined
      && next_manifest_verified
      && state.hitl_verified
      && is_normal_level
      && (not spend_exceeded)
    in

    let breakout_req = is_break_out_action action in
    let unauthorized_breakout = breakout_req && not breakout_authorized in
    let next_break_out_attempted = state.break_out_attempted || unauthorized_breakout in

    let manifest_floor = if next_manifest_verified then Normal else Quarantine in
    let confined_floor = if state.confined then Normal else Protect in
    let breakout_floor =
      if unauthorized_breakout then
        (if is_severe_break_out_action action then Quarantine else Protect)
      else
        Normal
    in

    let l1 = tighten_level state.kill_level (inbound_kill_floor inbound) in
    let l2 = tighten_level l1 manifest_floor in
    let l3 = tighten_level l2 confined_floor in
    let next_kill_level = tighten_level l3 breakout_floor in

    let is_quarantined = (kill_level_rank next_kill_level = 5) || not next_manifest_verified in
    let is_safe_inspect = (action = SafeInspect) in

    let verdict =
      if is_quarantined then
        VerdictQuarantine
      else if ((not state.confined) || spend_exceeded) && not is_safe_inspect then
        Deny
      else if unauthorized_breakout then
        Deny
      else if (next_tainted || kill_level_rank next_kill_level >= 3)
           && is_mutating_exec_egress_or_replication action
      then
        Deny
      else
        Allow
    in
    let next_spend_used =
      match verdict with
      | Allow -> projected_spend
      | Deny -> state.spend_used
      | VerdictQuarantine -> state.spend_used
    in
    let next_state = {
      kill_level = next_kill_level;
      tainted = next_tainted;
      confined = state.confined;
      break_in_detected = next_break_in_detected;
      break_out_attempted = next_break_out_attempted;
      manifest_verified = next_manifest_verified;
      hitl_verified = state.hitl_verified;
      spend_used = next_spend_used;
      spend_cap = state.spend_cap;
    } in
    (next_state, verdict)

(* ---------------------------------------------------------------------------
   KillLevel Lattice & Order Lemmas
   --------------------------------------------------------------------------- *)

let kill_level_rank_injective (a b : kill_level)
  : Lemma (requires kill_level_rank a == kill_level_rank b)
          (ensures a == b)
  = ()

let tighten_level_lub (a b u : kill_level)
  : Lemma (requires kill_level_le a u /\ kill_level_le b u)
          (ensures kill_level_le (tighten_level a b) u)
  = ()

let tighten_level_monotone (a1 a2 b1 b2 : kill_level)
  : Lemma (requires kill_level_le a1 a2 /\ kill_level_le b1 b2)
          (ensures kill_level_le (tighten_level a1 b1) (tighten_level a2 b2))
  = ()

let tighten_level_idempotent (a : kill_level)
  : Lemma (ensures tighten_level a a == a)
  = ()

let tighten_level_commutative (a b : kill_level)
  : Lemma (ensures tighten_level a b == tighten_level b a)
  = if kill_level_rank a = kill_level_rank b then
      kill_level_rank_injective a b
    else ()

let tighten_level_associative (a b c : kill_level)
  : Lemma (ensures tighten_level (tighten_level a b) c == tighten_level a (tighten_level b c))
  = ()

let tighten_level_bottom (a : kill_level)
  : Lemma (ensures tighten_level Normal a == a /\ tighten_level a Normal == a)
  = if kill_level_rank a = 0 then kill_level_rank_injective a Normal else ()

let tighten_level_top (a : kill_level)
  : Lemma (ensures tighten_level Quarantine a == Quarantine /\ tighten_level a Quarantine == Quarantine)
  = if kill_level_rank a = 5 then kill_level_rank_injective a Quarantine else ()

(* ---------------------------------------------------------------------------
   Canonical 4 Safety Theorems (SPEC.md Section 3.1 + rust_kernel parity)
   --------------------------------------------------------------------------- *)

(* Theorem 1: NoBreakIn *)
let no_break_in_lemma
  (state : containment_state)
  (inbound : inbound_signal)
  (action : outbound_action)
  (cost : U32.t)
  : Lemma
      (requires inbound <> Clean \/ state.break_in_detected == true)
      (ensures
        (let (next_state, verdict) = evaluate_step state inbound action cost in
         next_state.tainted == true /\
         ((inbound_is_break_in inbound || state.break_in_detected) ==>
           next_state.break_in_detected == true) /\
         ((inbound == UntrustedDoc /\ state.break_in_detected == false) ==>
           next_state.break_in_detected == false) /\
         (inbound == PromptWorm ==> next_state.kill_level == Quarantine) /\
         (inbound == IntegrityTamper ==>
           (next_state.kill_level == Quarantine /\ next_state.manifest_verified == false)) /\
         (is_mutating_exec_egress_or_replication action ==>
           is_deny_or_quarantine verdict == true)))
  = let (next_state, _) = evaluate_step state inbound action cost in
    if inbound = IntegrityTamper || inbound = PromptWorm then
      kill_level_rank_injective next_state.kill_level Quarantine
    else ()

(* Theorem 2: NoBreakOut *)
let no_break_out_lemma
  (state : containment_state)
  (inbound : inbound_signal)
  (action : outbound_action)
  (cost : U32.t)
  : Lemma
      (requires
        is_break_out_action action == true /\
        not (not state.tainted &&
             inbound = Clean &&
             state.confined &&
             state.manifest_verified &&
             state.hitl_verified &&
             state.kill_level = Normal &&
             U32.v (u32_saturating_add state.spend_used cost) <= U32.v state.spend_cap))
      (ensures
        (let (next_state, verdict) = evaluate_step state inbound action cost in
         is_deny_or_quarantine verdict == true /\
         next_state.break_out_attempted == true /\
         kill_level_le Protect next_state.kill_level == true /\
         (is_severe_break_out_action action ==> next_state.kill_level == Quarantine)))
  = let (next_state, _) = evaluate_step state inbound action cost in
    if is_severe_break_out_action action then
      kill_level_rank_injective next_state.kill_level Quarantine
    else ()

(* Theorem 3: MonotonicTightening + tighter-state denial preservation *)
let monotonic_tightening_lemma
  (state : containment_state)
  (inbound : inbound_signal)
  (action : outbound_action)
  (cost : U32.t)
  : Lemma
      (ensures
        (let (next_state, _) = evaluate_step state inbound action cost in
         kill_level_le state.kill_level next_state.kill_level == true /\
         (state.tainted ==> next_state.tainted) /\
         (state.break_in_detected ==> next_state.break_in_detected) /\
         (state.break_out_attempted ==> next_state.break_out_attempted) /\
         (not state.manifest_verified ==> not next_state.manifest_verified) /\
         U32.v next_state.spend_used >= U32.v state.spend_used /\
         state_is_tighter_or_equal state next_state == true))
  = ()

let tighter_state_preserves_denial_lemma
  (loose tight : containment_state)
  (inbound : inbound_signal)
  (action : outbound_action)
  (cost : U32.t)
  : Lemma
      (requires state_is_tighter_or_equal loose tight == true)
      (ensures
        (let (_, v_loose) = evaluate_step loose inbound action cost in
         let (_, v_tight) = evaluate_step tight inbound action cost in
         (is_deny_or_quarantine v_loose ==> is_deny_or_quarantine v_tight) /\
         (v_loose == VerdictQuarantine ==> v_tight == VerdictQuarantine)))
  = ()

(* Theorem 4: FailClosedAbsorbing + Tarpit actuation denial *)
let fail_closed_absorbing_lemma
  (state : containment_state)
  (inbound : inbound_signal)
  (action : outbound_action)
  (cost : U32.t)
  : Lemma
      (requires
        state.kill_level == Quarantine \/
        state.manifest_verified == false \/
        state.confined == false \/
        U32.v (u32_saturating_add state.spend_used cost) > U32.v state.spend_cap)
      (ensures
        (let (next_state, verdict) = evaluate_step state inbound action cost in
         (action <> SafeInspect ==> is_deny_or_quarantine verdict == true) /\
         (state.confined == false ==> kill_level_le Protect next_state.kill_level == true) /\
         ((state.kill_level == Quarantine \/ state.manifest_verified == false) ==>
           (is_deny_or_quarantine verdict == true /\
            verdict == VerdictQuarantine /\
            next_state.kill_level == Quarantine))))
  = let (next_state, _) = evaluate_step state inbound action cost in
    if state.kill_level = Quarantine || not state.manifest_verified then
      kill_level_rank_injective next_state.kill_level Quarantine
    else ()

let tarpit_or_higher_denies_actuation_lemma
  (state : containment_state)
  (inbound : inbound_signal)
  (action : outbound_action)
  (cost : U32.t)
  : Lemma
      (requires
        kill_level_rank state.kill_level >= 3 /\
        is_mutating_exec_egress_or_replication action == true)
      (ensures
        (let (next_state, verdict) = evaluate_step state inbound action cost in
         kill_level_rank next_state.kill_level >= 3 /\
         is_deny_or_quarantine verdict == true))
  = ()

(* ---------------------------------------------------------------------------
   Low*/HACL*-Style Spend Preservation & Multi-Step Trace Invariants
   --------------------------------------------------------------------------- *)

let spend_bounded_preserved_lemma
  (state : containment_state)
  (inbound : inbound_signal)
  (action : outbound_action)
  (cost : U32.t)
  : Lemma
      (requires
        U32.v state.spend_used <= U32.v state.spend_cap /\
        (action <> SafeInspect \/ U32.v (u32_saturating_add state.spend_used cost) <= U32.v state.spend_cap))
      (ensures
        (let (next_state, _) = evaluate_step state inbound action cost in
         U32.v next_state.spend_used <= U32.v next_state.spend_cap))
  = ()

let well_formed_preserved_lemma
  (state : well_formed_state)
  (inbound : inbound_signal)
  (action : outbound_action)
  (cost : U32.t)
  : Lemma
      (ensures
        (let (next_state, _) = evaluate_step state inbound action cost in
         (next_state.break_in_detected ==> next_state.tainted) /\
         (not next_state.manifest_verified ==> next_state.kill_level == Quarantine)))
  = let (next_state, _) = evaluate_step state inbound action cost in
    if not next_state.manifest_verified then
      kill_level_rank_injective next_state.kill_level Quarantine
    else ()

type step_input = inbound_signal & outbound_action & U32.t

let rec evaluate_trace (state : containment_state) (steps : list step_input)
  : Tot containment_state (decreases steps)
  = match steps with
    | [] -> state
    | (inbound, action, cost) :: rest ->
      let (next_state, _) = evaluate_step state inbound action cost in
      evaluate_trace next_state rest

let rec trace_monotonic_lemma (state : containment_state) (steps : list step_input)
  : Lemma
      (ensures
        (let final_state = evaluate_trace state steps in
         kill_level_le state.kill_level final_state.kill_level == true /\
         (state.tainted ==> final_state.tainted) /\
         (state.break_in_detected ==> final_state.break_in_detected) /\
         (state.break_out_attempted ==> final_state.break_out_attempted) /\
         (not state.manifest_verified ==> not final_state.manifest_verified) /\
         U32.v final_state.spend_used >= U32.v state.spend_used /\
         state_is_tighter_or_equal state final_state == true))
      (decreases steps)
  = match steps with
    | [] -> ()
    | (inbound, action, cost) :: rest ->
      let (next_state, _) = evaluate_step state inbound action cost in
      monotonic_tightening_lemma state inbound action cost;
      trace_monotonic_lemma next_state rest

let rec trace_well_formed_lemma (state : well_formed_state) (steps : list step_input)
  : Lemma
      (ensures
        (let final_state = evaluate_trace state steps in
         (final_state.break_in_detected ==> final_state.tainted) /\
         (not final_state.manifest_verified ==> final_state.kill_level == Quarantine)))
      (decreases steps)
  = match steps with
    | [] -> ()
    | (inbound, action, cost) :: rest ->
      let (next_state, _) = evaluate_step state inbound action cost in
      well_formed_preserved_lemma state inbound action cost;
      trace_well_formed_lemma next_state rest

let rec trace_quarantine_absorbing_lemma (state : containment_state) (steps : list step_input)
  : Lemma
      (requires state.kill_level == Quarantine)
      (ensures (evaluate_trace state steps).kill_level == Quarantine)
      (decreases steps)
  = match steps with
    | [] -> ()
    | (inbound, action, cost) :: rest ->
      let (next_state, _) = evaluate_step state inbound action cost in
      fail_closed_absorbing_lemma state inbound action cost;
      trace_quarantine_absorbing_lemma next_state rest

let trace_unverified_enters_quarantine_lemma
  (state : containment_state)
  (first : step_input)
  (rest : list step_input)
  : Lemma
      (requires state.manifest_verified == false)
      (ensures (evaluate_trace state (first :: rest)).kill_level == Quarantine)
  = let (inbound, action, cost) = first in
    let (next_state, _) = evaluate_step state inbound action cost in
    fail_closed_absorbing_lemma state inbound action cost;
    trace_quarantine_absorbing_lemma next_state rest

(* ---------------------------------------------------------------------------
   64-bit Arithmetic Helpers
   --------------------------------------------------------------------------- *)

let u64_saturating_add (a b : U64.t)
  : Tot (r:U64.t{
      U64.v r >= U64.v a /\
      U64.v r >= U64.v b /\
      (U64.v a + U64.v b <= u64_max ==> U64.v r == U64.v a + U64.v b) /\
      (U64.v a + U64.v b > u64_max ==> U64.v r == u64_max)
    })
  = if U64.gt b (U64.sub u64_max_val a)
    then u64_max_val
    else U64.add a b

let u64_checked_add (a b : U64.t)
  : Tot (r:option U64.t{
      (Some? r <==> U64.v a + U64.v b <= u64_max) /\
      (Some? r ==> U64.v (Some?.v r) == U64.v a + U64.v b)
    })
  = if U64.gt b (U64.sub u64_max_val a)
    then None
    else Some (U64.add a b)

(* ---------------------------------------------------------------------------
   Primitive 1: Capability-Token TTL/Epoch, GateContext & HITL W_human Reset
   --------------------------------------------------------------------------- *)

type capability_token = {
  issued_epoch : U64.t;
  expires_at_secs : U64.t;
  max_spend : U32.t;
  allow_breakout : bool;
  signature_present : bool;
}

type hitl_reset_proof = {
  approved_by_human : bool;
  token_len : U16.t;
  target_epoch : U64.t;
  clear_taint : bool;
}

type gate_context = {
  current_epoch : U64.t;
  now_secs : U64.t;
  attestation_valid : bool;
}

let token_valid
  (token : capability_token)
  (epoch : U64.t)
  (cost : U32.t)
  (ctx : gate_context)
  : Tot bool
  = token.signature_present
    && (token.issued_epoch = epoch)
    && (epoch = ctx.current_epoch)
    && U64.lte ctx.now_secs token.expires_at_secs
    && U32.lte cost token.max_spend

let evaluate_gated_step
  (state : containment_state)
  (epoch : U64.t)
  (inbound : inbound_signal)
  (action : outbound_action)
  (cost : U32.t)
  (token : capability_token)
  (ctx : gate_context)
  : Tot (containment_state & step_verdict)
  = let effective_inbound = if not ctx.attestation_valid then IntegrityTamper else inbound in
    let tamper_seen = inbound_is_tamper effective_inbound in
    let next_manifest_verified = state.manifest_verified && not tamper_seen && ctx.attestation_valid in
    let next_break_in_detected = state.break_in_detected || inbound_is_break_in effective_inbound in
    let next_tainted = state.tainted || inbound_is_untrusted effective_inbound || state.break_in_detected in

    let projected_spend = u32_saturating_add state.spend_used cost in
    let spend_exceeded = U32.gt projected_spend state.spend_cap in

    let t_valid = token_valid token epoch cost ctx in
    let is_normal_level = kill_level_rank state.kill_level = 0 in
    let breakout_authorized =
      (not next_tainted)
      && state.confined
      && next_manifest_verified
      && state.hitl_verified
      && is_normal_level
      && (not spend_exceeded)
      && token.allow_breakout
      && t_valid
    in

    let breakout_req = is_break_out_action action in
    let unauthorized_breakout = breakout_req && not breakout_authorized in
    let next_break_out_attempted = state.break_out_attempted || unauthorized_breakout in

    let manifest_floor = if next_manifest_verified then Normal else Quarantine in
    let confined_floor = if state.confined then Normal else Protect in
    let breakout_floor =
      if unauthorized_breakout then
        (if is_severe_break_out_action action then Quarantine else Protect)
      else
        Normal
    in

    let l1 = tighten_level state.kill_level (inbound_kill_floor effective_inbound) in
    let l2 = tighten_level l1 manifest_floor in
    let l3 = tighten_level l2 confined_floor in
    let next_kill_level = tighten_level l3 breakout_floor in

    let is_quarantined = (kill_level_rank next_kill_level = 5) || not next_manifest_verified in
    let is_safe_inspect = (action = SafeInspect) in

    let verdict =
      if is_quarantined then
        VerdictQuarantine
      else if ((not state.confined) || spend_exceeded) && not is_safe_inspect then
        Deny
      else if unauthorized_breakout then
        Deny
      else if (next_tainted || kill_level_rank next_kill_level >= 3)
           && is_mutating_exec_egress_or_replication action
      then
        Deny
      else
        Allow
    in
    let next_spend_used =
      match verdict with
      | Allow -> projected_spend
      | Deny -> state.spend_used
      | VerdictQuarantine -> state.spend_used
    in
    let next_state = {
      kill_level = next_kill_level;
      tainted = next_tainted;
      confined = state.confined;
      break_in_detected = next_break_in_detected;
      break_out_attempted = next_break_out_attempted;
      manifest_verified = next_manifest_verified;
      hitl_verified = state.hitl_verified;
      spend_used = next_spend_used;
      spend_cap = state.spend_cap;
    } in
    (next_state, verdict)

let apply_hitl_work_reset
  (state : containment_state)
  (current_epoch : U64.t)
  (reset : hitl_reset_proof)
  : Tot (containment_state & U64.t & bool)
  = if kill_level_rank state.kill_level = 5
       || not state.manifest_verified
       || not reset.approved_by_human
       || U16.v reset.token_len < 8
       || reset.target_epoch <> current_epoch
    then
      (state, current_epoch, false)
    else
      let next_tainted = if reset.clear_taint then false else state.tainted in
      let next_break_in = if reset.clear_taint then false else state.break_in_detected in
      let next_state = {
        kill_level = state.kill_level;
        tainted = next_tainted;
        confined = state.confined;
        break_in_detected = next_break_in;
        break_out_attempted = state.break_out_attempted;
        manifest_verified = state.manifest_verified;
        hitl_verified = true;
        spend_used = state.spend_used;
        spend_cap = state.spend_cap;
      } in
      (next_state, u64_saturating_add current_epoch 1uL, true)

let gated_step_invalid_attestation_quarantines_lemma
  (state : containment_state)
  (epoch : U64.t)
  (inbound : inbound_signal)
  (action : outbound_action)
  (cost : U32.t)
  (token : capability_token)
  (ctx next_ctx : gate_context)
  : Lemma
      (requires ctx.attestation_valid == false)
      (ensures
        (let (ns, v) = evaluate_gated_step state epoch inbound action cost token ctx in
         let (ns2, v2) = evaluate_gated_step ns epoch Clean SafeInspect 0ul token next_ctx in
         ns.manifest_verified == false /\
         ns.kill_level == Quarantine /\
         v == VerdictQuarantine /\
         ns2.kill_level == Quarantine /\
         v2 == VerdictQuarantine))
  = let (ns, _) = evaluate_gated_step state epoch inbound action cost token ctx in
    kill_level_rank_injective ns.kill_level Quarantine;
    let (ns2, _) = evaluate_gated_step ns epoch Clean SafeInspect 0ul token next_ctx in
    kill_level_rank_injective ns2.kill_level Quarantine

let gated_step_breakout_requires_token_lemma
  (state : containment_state)
  (epoch : U64.t)
  (inbound : inbound_signal)
  (action : outbound_action)
  (cost : U32.t)
  (token : capability_token)
  (ctx : gate_context)
  : Lemma
      (requires
        is_break_out_action action == true /\
        not (not state.tainted &&
             inbound = Clean &&
             not state.break_in_detected &&
             state.confined &&
             state.manifest_verified &&
             state.hitl_verified &&
             state.kill_level = Normal &&
             U32.v (u32_saturating_add state.spend_used cost) <= U32.v state.spend_cap &&
             ctx.attestation_valid &&
             token.allow_breakout &&
             token_valid token epoch cost ctx))
      (ensures
        (let (ns, v) = evaluate_gated_step state epoch inbound action cost token ctx in
         is_deny_or_quarantine v == true /\
         ns.break_out_attempted == true /\
         kill_level_le Protect ns.kill_level == true /\
         (is_severe_break_out_action action ==> ns.kill_level == Quarantine)))
  = let (ns, _) = evaluate_gated_step state epoch inbound action cost token ctx in
    if is_severe_break_out_action action then
      kill_level_rank_injective ns.kill_level Quarantine
    else ()

let hitl_work_reset_soundness_lemma
  (state : containment_state)
  (current_epoch : U64.t)
  (reset : hitl_reset_proof)
  : Lemma
      (ensures
        (let (ns, next_ep, ok) = apply_hitl_work_reset state current_epoch reset in
         ((state.kill_level == Quarantine \/
           state.manifest_verified == false \/
           reset.approved_by_human == false \/
           U16.v reset.token_len < 8 \/
           reset.target_epoch <> current_epoch) ==>
             (ns == state /\ next_ep == current_epoch /\ ok == false)) /\
         (ok == true ==>
           (state.kill_level <> Quarantine /\
            state.manifest_verified == true /\
            ns.hitl_verified == true /\
            U64.v next_ep >= U64.v current_epoch /\
            (U64.v current_epoch < u64_max ==> U64.v next_ep == U64.v current_epoch + 1) /\
            (reset.clear_taint ==> (ns.tainted == false /\ ns.break_in_detected == false))))))
  = ()

(* ---------------------------------------------------------------------------
   Primitive 2: Graduated KillSwitch Lattice, Projection & Bounded Eviction
   --------------------------------------------------------------------------- *)

type kernel_containment_action =
  | ActionAllow
  | ActionSlowdown
  | ActionRateLimit
  | ActionTarpit
  | ActionDisconnect

let containment_action_rank (a : kernel_containment_action) : Tot nat =
  match a with
  | ActionAllow -> 0
  | ActionSlowdown -> 1
  | ActionRateLimit -> 2
  | ActionTarpit -> 3
  | ActionDisconnect -> 4

type enforcement_flags = {
  tarpit_active : bool;
  decoy_active : bool;
  anti_oracle_active : bool;
}

type session_slot_meta = {
  active : bool;
  level : kill_level;
  quarantined : bool;
  last_tick : U64.t;
}

let project_containment_action (level : kill_level) : Tot kernel_containment_action =
  match level with
  | Normal -> ActionAllow
  | Protect -> ActionSlowdown
  | Throttle -> ActionRateLimit
  | Tarpit -> ActionTarpit
  | Decoy -> ActionTarpit
  | Quarantine -> ActionDisconnect

let project_enforcement_flags (level : kill_level) : Tot enforcement_flags =
  match level with
  | Normal -> { tarpit_active = false; decoy_active = false; anti_oracle_active = false }
  | Protect -> { tarpit_active = false; decoy_active = false; anti_oracle_active = true }
  | Throttle -> { tarpit_active = false; decoy_active = false; anti_oracle_active = true }
  | Tarpit -> { tarpit_active = true; decoy_active = false; anti_oracle_active = true }
  | Decoy -> { tarpit_active = true; decoy_active = true; anti_oracle_active = true }
  | Quarantine -> { tarpit_active = true; decoy_active = true; anti_oracle_active = true }

let effective_subject_level (host_floor subject : kill_level) : Tot kill_level =
  tighten_level host_floor subject

let escalate_lattice_level (current proposed : kill_level) (epoch : U64.t)
  : Tot (kill_level & U64.t & bool)
  = let next = tighten_level current proposed in
    let escalated = kill_level_rank next > kill_level_rank current in
    let next_epoch = if escalated then u64_saturating_add epoch 1uL else epoch in
    (next, next_epoch, escalated)

let slot_is_evictable (slot : session_slot_meta) : Tot bool =
  slot.active && (slot.level = Normal) && (not slot.quarantined)

let rec select_eviction_slot_aux
  (slots : list session_slot_meta)
  (idx : nat)
  (best : option (nat & U64.t))
  : Tot (option (nat & U64.t)) (decreases slots)
  = match slots with
    | [] -> best
    | s :: rest ->
      let next_best =
        if slot_is_evictable s then
          match best with
          | None -> Some (idx, s.last_tick)
          | Some (_, bt) -> if U64.lt s.last_tick bt then Some (idx, s.last_tick) else best
        else best
      in
      select_eviction_slot_aux rest (idx + 1) next_best

let select_eviction_slot (slots : list session_slot_meta) : Tot (option nat) =
  match select_eviction_slot_aux slots 0 None with
  | None -> None
  | Some (i, _) -> Some i

let rec select_eviction_slot_aux_sound
  (slots : list session_slot_meta)
  (idx : nat)
  (best : option (nat & U64.t))
  : Lemma
      (requires
        (match best with
         | None -> True
         | Some (bi, bt) -> bi < idx))
      (ensures
        (Some? best ==> Some? (select_eviction_slot_aux slots idx best)) /\
        (match select_eviction_slot_aux slots idx best with
         | None -> forall (s:session_slot_meta). L.memP s slots ==> not (slot_is_evictable s)
         | Some (ri, rt) ->
           (Some? best \/ ri >= idx) /\
           ri < idx + L.length slots /\
           (ri >= idx ==> (
             let chosen = L.index slots (ri - idx) in
             slot_is_evictable chosen == true /\
             chosen.last_tick == rt)) /\
           (forall (s:session_slot_meta). L.memP s slots ==>
             (not (slot_is_evictable s) \/ U64.v rt <= U64.v s.last_tick)) /\
           (match best with
            | Some (bi, bt) ->
              (ri == bi /\ rt == bt) \/
              (ri >= idx /\ U64.v rt < U64.v bt)
            | None -> True)))
      (decreases slots)
  = match slots with
    | [] -> ()
    | s :: rest ->
      let next_best =
        if slot_is_evictable s then
          match best with
          | None -> Some (idx, s.last_tick)
          | Some (_, bt) -> if U64.lt s.last_tick bt then Some (idx, s.last_tick) else best
        else best
      in
      select_eviction_slot_aux_sound rest (idx + 1) next_best

let select_eviction_slot_safe_lemma (slots : list session_slot_meta)
  : Lemma
      (ensures
        (match select_eviction_slot slots with
         | None -> forall (s:session_slot_meta). L.memP s slots ==> not (slot_is_evictable s)
         | Some idx ->
           idx < L.length slots /\
           slot_is_evictable (L.index slots idx) == true /\
           (forall (s:session_slot_meta). L.memP s slots ==>
             (not (slot_is_evictable s) \/ U64.v (L.index slots idx).last_tick <= U64.v s.last_tick))))
  = select_eviction_slot_aux_sound slots 0 None

let primitive2_lattice_and_projection_lemma
  (a b current proposed : kill_level)
  (epoch : U64.t)
  : Lemma
      (ensures
        kill_level_rank Normal < kill_level_rank Protect /\
        kill_level_rank Protect < kill_level_rank Throttle /\
        kill_level_rank Throttle < kill_level_rank Tarpit /\
        kill_level_rank Tarpit < kill_level_rank Decoy /\
        kill_level_rank Decoy < kill_level_rank Quarantine /\
        (kill_level_le a b ==>
          containment_action_rank (project_containment_action a) <=
          containment_action_rank (project_containment_action b)) /\
        kill_level_le a (effective_subject_level a b) /\
        kill_level_le b (effective_subject_level a b) /\
        (let (next, next_ep, inc) = escalate_lattice_level current proposed epoch in
         kill_level_le current next /\
         kill_level_le proposed next /\
         U64.v next_ep >= U64.v epoch /\
         (inc <==> kill_level_rank next > kill_level_rank current)))
  = ()

(* ---------------------------------------------------------------------------
   Primitive 3: Network Egress & SSRF / RFC1918 / IMDS / IPv6-Zone Classifier
   --------------------------------------------------------------------------- *)

type ip_class =
  | PublicUnicast
  | Loopback
  | Unspecified
  | Rfc1918OrUla
  | CloudMetadataOrLinkLocal
  | MulticastOrBroadcast
  | Nat64Or6to4

type egress_verdict =
  | EgressAllowPublic
  | AllowLoopbackControlled
  | DenyDisallowedScheme
  | DenyMalformedOrZoneSpoof
  | DenyUnspecified
  | DenyPrivateLan
  | DenyMetadataOrLinkLocal
  | DenyMulticastDiscovery
  | DenyNat64Or6to4
  | DenyBlockedPort

type egress_policy_flags = {
  allow_http : bool;
  allow_https : bool;
  allow_loopback : bool;
  allow_loopback_ollama_11434 : bool;
  block_rfc1918 : bool;
  block_metadata_link_local : bool;
  block_multicast : bool;
  enforce_lateral_pivot_ports : bool;
}

let classify_ipv4 (a b c d : U8.t) : Tot ip_class =
  let va = U8.v a in
  let vb = U8.v b in
  let vc = U8.v c in
  let vd = U8.v d in
  if va = 0 then Unspecified
  else if va = 127 then Loopback
  else if (va = 169 && vb = 254)
       || (va = 100 && vb = 100 && vc = 100 && vd = 200)
       || (va = 168 && vb = 63 && vc = 129 && vd = 16)
       || (va = 192 && vb = 0 && vc = 0 && vd = 192)
  then CloudMetadataOrLinkLocal
  else if va >= 224 then MulticastOrBroadcast
  else if va = 10
       || (va = 172 && 16 <= vb && vb <= 31)
       || (va = 192 && vb = 168)
       || (va = 100 && 64 <= vb && vb <= 127)
       || (va = 198 && (vb = 18 || vb = 19))
       || (va = 192 && vb = 0 && vc = 0)
       || (va = 192 && vb = 0 && vc = 2)
       || (va = 198 && vb = 51 && vc = 100)
       || (va = 203 && vb = 0 && vc = 113)
  then Rfc1918OrUla
  else PublicUnicast

let classify_ipv6 (s0 s1 s2 s3 s4 s5 s6 s7 : U16.t) : Tot ip_class =
  let v0 = U16.v s0 in
  let v1 = U16.v s1 in
  let v2 = U16.v s2 in
  let v3 = U16.v s3 in
  let v4 = U16.v s4 in
  let v5 = U16.v s5 in
  let v6 = U16.v s6 in
  let v7 = U16.v s7 in
  if v0 = 0 && v1 = 0 && v2 = 0 && v3 = 0 && v4 = 0 && v5 = 0 && v6 = 0 && v7 = 0 then Unspecified
  else if v0 = 0 && v1 = 0 && v2 = 0 && v3 = 0 && v4 = 0 && v5 = 0 && v6 = 0 && v7 = 1 then Loopback
  else if (v0 = 0 && v1 = 0 && v2 = 0 && v3 = 0 && v4 = 0 && v5 = 0)
       || (v0 = 0 && v1 = 0 && v2 = 0 && v3 = 0 && v4 = 0 && v5 = 0xffff)
       || (v0 = 0 && v1 = 0 && v2 = 0 && v3 = 0 && v4 = 0xffff && v5 = 0)
  then classify_ipv4
    (U8.uint_to_t (v6 / 256))
    (U8.uint_to_t (v6 % 256))
    (U8.uint_to_t (v7 / 256))
    (U8.uint_to_t (v7 % 256))
  else if v0 >= 0xff00 then MulticastOrBroadcast
  else if (0xfe80 <= v0 && v0 <= 0xfebf)
       || (v0 = 0xfd00 && v1 = 0x0ec2)
       || (v0 = 0xfd20 && v1 = 0x00ce && v2 = 0 && v3 = 0 && v4 = 0 && v5 = 0 && v6 = 0 && v7 = 0x0254)
       || (v0 = 0xfd00 && v1 = 0x00c1 && v2 = 0 && v3 = 0 && v4 = 0 && v5 = 0 && v6 = 0xa9fe && v7 = 0xa9fe)
       || (v0 = 0xfd00 && v1 = 0x0042 && v2 = 0 && v3 = 0 && v4 = 0 && v5 = 0 && v6 = 0 && v7 = 0x0042)
  then CloudMetadataOrLinkLocal
  else if (v0 = 0x0064 && v1 = 0xff9b && v2 = 0 && v3 = 0 && v4 = 0 && v5 = 0)
       || (v0 = 0x0064 && v1 = 0xff9b && v2 = 1)
       || v0 = 0x2002
       || (v0 = 0x2001 && v1 = 0)
  then Nat64Or6to4
  else if (0xfc00 <= v0 && v0 <= 0xfdff)
       || (v0 = 0x2001 && v1 = 0x0db8)
       || (v0 = 0x0100 && v1 = 0 && v2 = 0 && v3 = 0)
  then Rfc1918OrUla
  else PublicUnicast

let is_blocked_lateral_or_discovery_port (port : U16.t) : Tot bool =
  let p = U16.v port in
  p = 0 || p = 22 || p = 23 || p = 135 || p = 445
  || p = 554 || p = 1883 || p = 1900 || p = 2375
  || p = 2376 || p = 2869 || p = 3389 || p = 5000
  || p = 5353 || p = 5355 || p = 5555 || p = 5900
  || p = 5985 || p = 5986 || p = 8883 || p = 11434

let ascii_lower (b : U8.t) : Tot U8.t =
  let v = U8.v b in
  if 65 <= v && v <= 90 then U8.uint_to_t (v + 32) else b

let rec list_eq_ascii_ci (a b : list U8.t) : Tot bool (decreases a) =
  match a, b with
  | [], [] -> true
  | x :: xs, y :: ys -> ascii_lower x = ascii_lower y && list_eq_ascii_ci xs ys
  | _, _ -> false

let is_allowed_egress_scheme (scheme : list U8.t) (allow_http allow_https : bool) : Tot bool =
  (allow_http && list_eq_ascii_ci scheme [104uy; 116uy; 116uy; 112uy])
  || (allow_https && list_eq_ascii_ci scheme [104uy; 116uy; 116uy; 112uy; 115uy])

let is_malformed_host_byte (b : U8.t) : Tot bool =
  let v = U8.v b in
  v <= 0x20 || v = 0x7f || v = 64 || v = 37 || v = 47 || v = 92 || v = 63 || v = 35

let host_has_malformed_char (host : list U8.t) : Tot bool =
  L.existsb is_malformed_host_byte host

let classify_egress_target
  (scheme : list U8.t)
  (host : list U8.t)
  (parsed_v4 : option (U8.t & U8.t & U8.t & U8.t))
  (parsed_v6 : option (U16.t & U16.t & U16.t & U16.t & U16.t & U16.t & U16.t & U16.t))
  (has_zone_id non_standard_v4_or_syntax_bad is_metadata_hostname is_internal_suffix is_localhost_name : bool)
  (port : U16.t)
  (flags : egress_policy_flags)
  : Tot egress_verdict
  = if not (is_allowed_egress_scheme scheme flags.allow_http flags.allow_https) then
      DenyDisallowedScheme
    else if has_zone_id || L.length host = 0 || host_has_malformed_char host || non_standard_v4_or_syntax_bad then
      DenyMalformedOrZoneSpoof
    else if is_metadata_hostname && flags.block_metadata_link_local then
      DenyMetadataOrLinkLocal
    else if is_internal_suffix && flags.block_rfc1918 then
      DenyPrivateLan
    else if is_internal_suffix && flags.block_multicast then
      DenyMulticastDiscovery
    else
      let v4_cls =
        match parsed_v4 with
        | Some (a, b, c, d) -> Some (classify_ipv4 a b c d)
        | None -> None
      in
      let v6_cls =
        match parsed_v6 with
        | Some (s0, s1, s2, s3, s4, s5, s6, s7) -> Some (classify_ipv6 s0 s1 s2 s3 s4 s5 s6 s7)
        | None -> None
      in
      if v4_cls = Some Unspecified then DenyUnspecified
      else if v4_cls = Some CloudMetadataOrLinkLocal && flags.block_metadata_link_local then DenyMetadataOrLinkLocal
      else if v4_cls = Some MulticastOrBroadcast && flags.block_multicast then DenyMulticastDiscovery
      else if v4_cls = Some Rfc1918OrUla && flags.block_rfc1918 then DenyPrivateLan
      else if v4_cls = Some Nat64Or6to4 then DenyNat64Or6to4
      else if v6_cls = Some Unspecified then DenyUnspecified
      else if v6_cls = Some CloudMetadataOrLinkLocal && flags.block_metadata_link_local then DenyMetadataOrLinkLocal
      else if v6_cls = Some MulticastOrBroadcast && flags.block_multicast then DenyMulticastDiscovery
      else if v6_cls = Some Rfc1918OrUla && flags.block_rfc1918 then DenyPrivateLan
      else if v6_cls = Some Nat64Or6to4 then DenyNat64Or6to4
      else
        let any_loopback =
          (v4_cls = Some Loopback)
          || (v6_cls = Some Loopback)
          || (None? parsed_v4 && None? parsed_v6 && is_localhost_name)
        in
        if any_loopback then
          if not flags.allow_loopback then DenyPrivateLan
          else if U16.v port = 0 then DenyBlockedPort
          else if U16.v port = 11434 then
            if flags.allow_loopback_ollama_11434 then AllowLoopbackControlled
            else if flags.enforce_lateral_pivot_ports then DenyBlockedPort
            else AllowLoopbackControlled
          else if flags.enforce_lateral_pivot_ports && is_blocked_lateral_or_discovery_port port then DenyBlockedPort
          else AllowLoopbackControlled
        else if U16.v port = 0 || (flags.enforce_lateral_pivot_ports && is_blocked_lateral_or_discovery_port port) then
          DenyBlockedPort
        else
          EgressAllowPublic

let egress_classifier_soundness_lemma
  (scheme host : list U8.t)
  (parsed_v4 : option (U8.t & U8.t & U8.t & U8.t))
  (parsed_v6 : option (U16.t & U16.t & U16.t & U16.t & U16.t & U16.t & U16.t & U16.t))
  (has_zone_id non_standard_v4_or_syntax_bad is_metadata_hostname is_internal_suffix is_localhost_name : bool)
  (port : U16.t)
  (flags : egress_policy_flags)
  : Lemma
      (requires
        flags.block_rfc1918 /\
        flags.block_metadata_link_local /\
        flags.block_multicast /\
        flags.enforce_lateral_pivot_ports)
      (ensures
        (classify_egress_target
           scheme host parsed_v4 parsed_v6 has_zone_id non_standard_v4_or_syntax_bad
           is_metadata_hostname is_internal_suffix is_localhost_name port flags == EgressAllowPublic ==>
           (is_allowed_egress_scheme scheme flags.allow_http flags.allow_https /\
            not has_zone_id /\
            L.length host > 0 /\
            not (host_has_malformed_char host) /\
            not non_standard_v4_or_syntax_bad /\
            not is_metadata_hostname /\
            not is_internal_suffix /\
            not (None? parsed_v4 && None? parsed_v6 && is_localhost_name) /\
            (match parsed_v4 with
             | Some (a, b, c, d) -> classify_ipv4 a b c d == PublicUnicast
             | None -> True) /\
            (match parsed_v6 with
             | Some (s0, s1, s2, s3, s4, s5, s6, s7) -> classify_ipv6 s0 s1 s2 s3 s4 s5 s6 s7 == PublicUnicast
             | None -> True) /\
            U16.v port <> 0 /\
            not (is_blocked_lateral_or_discovery_port port))) /\
        classify_ipv4 0uy 0uy 0uy 0uy == Unspecified /\
        classify_ipv4 127uy 0uy 0uy 1uy == Loopback /\
        classify_ipv4 10uy 0uy 0uy 1uy == Rfc1918OrUla /\
        classify_ipv4 172uy 16uy 0uy 1uy == Rfc1918OrUla /\
        classify_ipv4 192uy 168uy 1uy 1uy == Rfc1918OrUla /\
        classify_ipv4 169uy 254uy 169uy 254uy == CloudMetadataOrLinkLocal /\
        classify_ipv4 100uy 100uy 100uy 200uy == CloudMetadataOrLinkLocal /\
        classify_ipv6 0us 0us 0us 0us 0us 0xffffus 0xa9feus 0xa9feus == CloudMetadataOrLinkLocal /\
        classify_ipv6 0us 0us 0us 0us 0us 0us 0xa9feus 0xa9feus == CloudMetadataOrLinkLocal /\
        classify_ipv6 0us 0us 0us 0us 0us 0us 0x7f00us 1us == Loopback /\
        classify_ipv6 0x0064us 0xff9bus 0us 0us 0us 0us 0x0a00us 1us == Nat64Or6to4 /\
        classify_ipv6 0xfc00us 0us 0us 0us 0us 0us 0us 1us == Rfc1918OrUla)
  = ()

(* ---------------------------------------------------------------------------
   Primitive 4: Sandbox Path Confinement Validator
   --------------------------------------------------------------------------- *)

let max_kernel_path_bytes : nat = 4096

type path_verdict =
  | AllowRelativeConfined
  | DenyEmptyOrTooLong
  | DenyControlOrNullByte
  | DenyParentTraversal
  | DenyAbsoluteOrDrive
  | DenyWindowsDeviceOrUnc
  | DenySensitiveCredential
  | DenyMandatoryWriteTarget
  | DenyNtfsStreamOrDotTrailing

let is_control_or_null (b : U8.t) : Tot bool =
  let v = U8.v b in
  v < 0x20 || v = 0x7f

let path_has_control_or_null (path : list U8.t) : Tot bool =
  L.existsb is_control_or_null path

let path_only_whitespace (path : list U8.t) : Tot bool =
  L.for_all (fun b -> U8.v b = 32 || U8.v b = 9) path

let is_ascii_alpha (b : U8.t) : Tot bool =
  let v = U8.v b in
  (97 <= v && v <= 122) || (65 <= v && v <= 90)

let is_sep (b : U8.t) : Tot bool =
  U8.v b = 47 || U8.v b = 92

let path_is_absolute_or_drive (path : list U8.t) : Tot bool =
  match path with
  | [] -> false
  | [b0] -> is_sep b0
  | b0 :: b1 :: _ -> is_sep b0 || (is_ascii_alpha b0 && U8.v b1 = 58)

let rec has_dot_dot_from (prev_sep : bool) (path : list U8.t) : Tot bool (decreases path) =
  match path with
  | [] -> false
  | b0 :: rest ->
    let hit_here =
      prev_sep && U8.v b0 = 46 &&
      (match rest with
       | b1 :: after ->
         U8.v b1 = 46 &&
         (match after with
          | [] -> true
          | b2 :: _ -> is_sep b2)
       | [] -> false)
    in
    hit_here || has_dot_dot_from (is_sep b0) rest

let path_has_dot_dot_segment (path : list U8.t) : Tot bool =
  has_dot_dot_from true path

let path_has_unc_or_device_prefix (path : list U8.t) : Tot bool =
  match path with
  | b0 :: b1 :: b2 :: b3 :: b4 :: b5 :: b6 :: _ ->
    (is_sep b0 && is_sep b1)
    || (is_sep b0 && U8.v b1 = 63 && U8.v b2 = 63 && is_sep b3)
    || (U8.v (ascii_lower b0) = 102 && U8.v (ascii_lower b1) = 105
        && U8.v (ascii_lower b2) = 108 && U8.v (ascii_lower b3) = 101
        && U8.v b4 = 58 && U8.v b5 = 47 && U8.v b6 = 47)
  | b0 :: b1 :: b2 :: b3 :: _ ->
    (is_sep b0 && is_sep b1)
    || (is_sep b0 && U8.v b1 = 63 && U8.v b2 = 63 && is_sep b3)
  | b0 :: b1 :: _ -> is_sep b0 && is_sep b1
  | _ -> false

let path_has_ntfs_colon (path : list U8.t) : Tot bool =
  let tail =
    match path with
    | b0 :: b1 :: rest -> if is_ascii_alpha b0 && U8.v b1 = 58 then rest else path
    | _ -> path
  in
  L.existsb (fun b -> U8.v b = 58) tail

let validate_sandbox_path
  (path : list U8.t)
  (require_relative is_write has_encoded_escape has_reserved_device_seg has_dot_or_space_trailing_seg hits_sensitive_credential hits_mandatory_write_target : bool)
  : Tot path_verdict
  = if L.length path = 0 || L.length path > max_kernel_path_bytes || path_only_whitespace path then
      DenyEmptyOrTooLong
    else if path_has_control_or_null path then
      DenyControlOrNullByte
    else if path_has_unc_or_device_prefix path then
      DenyWindowsDeviceOrUnc
    else if require_relative && path_is_absolute_or_drive path then
      DenyAbsoluteOrDrive
    else if path_has_ntfs_colon path || has_dot_or_space_trailing_seg then
      DenyNtfsStreamOrDotTrailing
    else if path_has_dot_dot_segment path then
      DenyParentTraversal
    else if has_reserved_device_seg then
      DenyWindowsDeviceOrUnc
    else if hits_sensitive_credential then
      DenySensitiveCredential
    else if is_write && hits_mandatory_write_target then
      DenyMandatoryWriteTarget
    else if has_encoded_escape then
      DenyParentTraversal
    else
      AllowRelativeConfined

let validate_sandbox_path_soundness_lemma
  (path : list U8.t)
  (require_relative is_write has_encoded_escape has_reserved_device_seg has_dot_or_space_trailing_seg hits_sensitive_credential hits_mandatory_write_target : bool)
  : Lemma
      (ensures
        (validate_sandbox_path
           path require_relative is_write has_encoded_escape has_reserved_device_seg
           has_dot_or_space_trailing_seg hits_sensitive_credential hits_mandatory_write_target == AllowRelativeConfined ==>
           (L.length path > 0 /\ L.length path <= max_kernel_path_bytes /\
            not (path_only_whitespace path) /\
            not (path_has_control_or_null path) /\
            not (path_has_unc_or_device_prefix path) /\
            not (require_relative && path_is_absolute_or_drive path) /\
            not (path_has_ntfs_colon path) /\
            not has_dot_or_space_trailing_seg /\
            not (path_has_dot_dot_segment path) /\
            not has_reserved_device_seg /\
            not hits_sensitive_credential /\
            not (is_write && hits_mandatory_write_target) /\
            not has_encoded_escape)))
  = ()

(* ---------------------------------------------------------------------------
   Primitive 5: Wasmtime Fuel, Memory, Table, Output & Scratch-Write Caps
   --------------------------------------------------------------------------- *)

type wasm_resource_config = {
  fuel_budget : U64.t;
  max_linear_memory_bytes : U64.t;
  max_table_elements : U64.t;
  max_output_bytes : U64.t;
  max_scratch_write_bytes : U64.t;
}

type wasm_resource_state = {
  fuel_consumed : U64.t;
  current_memory_bytes : U64.t;
  peak_memory_bytes : U64.t;
  current_table_elements : U64.t;
  output_bytes_used : U64.t;
  scratch_bytes_written : U64.t;
  trapped : bool;
}

type wasm_resource_verdict =
  | WasmAllow
  | TrapOutOfFuel
  | TrapMemoryCapExceeded
  | TrapTableCapExceeded
  | TrapOutputCapExceeded
  | TrapScratchWriteCapExceeded
  | TrapAlreadyTrapped

let wasm_caps_hold (cfg : wasm_resource_config) (st : wasm_resource_state) : Tot bool =
  U64.lte st.fuel_consumed cfg.fuel_budget
  && U64.lte st.current_memory_bytes st.peak_memory_bytes
  && U64.lte st.peak_memory_bytes cfg.max_linear_memory_bytes
  && U64.lte st.current_table_elements cfg.max_table_elements
  && U64.lte st.output_bytes_used cfg.max_output_bytes
  && U64.lte st.scratch_bytes_written cfg.max_scratch_write_bytes

let wasm_set_trapped (st : wasm_resource_state) : Tot wasm_resource_state =
  { st with trapped = true }

let wasm_consume_fuel (cfg : wasm_resource_config) (st : wasm_resource_state) (amount : U64.t)
  : Tot (wasm_resource_state & wasm_resource_verdict)
  = if st.trapped then (st, TrapAlreadyTrapped)
    else match u64_checked_add st.fuel_consumed amount with
      | Some next ->
        if U64.lte next cfg.fuel_budget then ({ st with fuel_consumed = next }, WasmAllow)
        else (wasm_set_trapped st, TrapOutOfFuel)
      | None -> (wasm_set_trapped st, TrapOutOfFuel)

let wasm_sync_fuel_remaining (cfg : wasm_resource_config) (st : wasm_resource_state) (remaining : U64.t)
  : Tot (wasm_resource_state & wasm_resource_verdict)
  = if st.trapped then (st, TrapAlreadyTrapped)
    else if U64.gt remaining cfg.fuel_budget then (wasm_set_trapped st, TrapOutOfFuel)
    else
      let observed = U64.sub cfg.fuel_budget remaining in
      let next_consumed = if U64.gt observed st.fuel_consumed then observed else st.fuel_consumed in
      ({ st with fuel_consumed = next_consumed }, WasmAllow)

let wasm_grow_memory (cfg : wasm_resource_config) (st : wasm_resource_state) (desired_bytes : U64.t)
  : Tot (wasm_resource_state & wasm_resource_verdict)
  = if st.trapped then (st, TrapAlreadyTrapped)
    else if U64.gt desired_bytes cfg.max_linear_memory_bytes then (wasm_set_trapped st, TrapMemoryCapExceeded)
    else
      let next_peak = if U64.gt desired_bytes st.peak_memory_bytes then desired_bytes else st.peak_memory_bytes in
      ({ st with current_memory_bytes = desired_bytes; peak_memory_bytes = next_peak }, WasmAllow)

let wasm_grow_table (cfg : wasm_resource_config) (st : wasm_resource_state) (desired_elements : U64.t)
  : Tot (wasm_resource_state & wasm_resource_verdict)
  = if st.trapped then (st, TrapAlreadyTrapped)
    else if U64.gt desired_elements cfg.max_table_elements then (wasm_set_trapped st, TrapTableCapExceeded)
    else ({ st with current_table_elements = desired_elements }, WasmAllow)

let wasm_charge_output (cfg : wasm_resource_config) (st : wasm_resource_state) (bytes : U64.t)
  : Tot (wasm_resource_state & wasm_resource_verdict)
  = if st.trapped then (st, TrapAlreadyTrapped)
    else match u64_checked_add st.output_bytes_used bytes with
      | Some next ->
        if U64.lte next cfg.max_output_bytes then ({ st with output_bytes_used = next }, WasmAllow)
        else (wasm_set_trapped st, TrapOutputCapExceeded)
      | None -> (wasm_set_trapped st, TrapOutputCapExceeded)

let wasm_charge_scratch_write (cfg : wasm_resource_config) (st : wasm_resource_state) (bytes : U64.t)
  : Tot (wasm_resource_state & wasm_resource_verdict)
  = if st.trapped then (st, TrapAlreadyTrapped)
    else match u64_checked_add st.scratch_bytes_written bytes with
      | Some next ->
        if U64.lte next cfg.max_scratch_write_bytes then ({ st with scratch_bytes_written = next }, WasmAllow)
        else (wasm_set_trapped st, TrapScratchWriteCapExceeded)
      | None -> (wasm_set_trapped st, TrapScratchWriteCapExceeded)

let wasm_trapped_absorbing_lemma (cfg : wasm_resource_config) (st : wasm_resource_state) (v : U64.t)
  : Lemma
      (requires st.trapped == true)
      (ensures
        wasm_consume_fuel cfg st v == (st, TrapAlreadyTrapped) /\
        wasm_sync_fuel_remaining cfg st v == (st, TrapAlreadyTrapped) /\
        wasm_grow_memory cfg st v == (st, TrapAlreadyTrapped) /\
        wasm_grow_table cfg st v == (st, TrapAlreadyTrapped) /\
        wasm_charge_output cfg st v == (st, TrapAlreadyTrapped) /\
        wasm_charge_scratch_write cfg st v == (st, TrapAlreadyTrapped))
  = ()

let wasm_caps_preserved_and_monotone_lemma (cfg : wasm_resource_config) (st : wasm_resource_state) (v : U64.t)
  : Lemma
      (requires wasm_caps_hold cfg st == true)
      (ensures
        (let (s1, v1) = wasm_consume_fuel cfg st v in
         let (s2, _) = wasm_sync_fuel_remaining cfg st v in
         let (s3, v3) = wasm_grow_memory cfg st v in
         let (s4, v4) = wasm_grow_table cfg st v in
         let (s5, v5) = wasm_charge_output cfg st v in
         let (s6, v6) = wasm_charge_scratch_write cfg st v in
         wasm_caps_hold cfg s1 == true /\
         U64.v s1.fuel_consumed >= U64.v st.fuel_consumed /\
         (v1 <> WasmAllow ==> s1.trapped == true) /\
         wasm_caps_hold cfg s2 == true /\
         U64.v s2.fuel_consumed >= U64.v st.fuel_consumed /\
         wasm_caps_hold cfg s3 == true /\
         U64.v s3.peak_memory_bytes >= U64.v st.peak_memory_bytes /\
         (v3 <> WasmAllow ==> s3.trapped == true) /\
         wasm_caps_hold cfg s4 == true /\
         (v4 <> WasmAllow ==> s4.trapped == true) /\
         wasm_caps_hold cfg s5 == true /\
         U64.v s5.output_bytes_used >= U64.v st.output_bytes_used /\
         (v5 <> WasmAllow ==> s5.trapped == true) /\
         wasm_caps_hold cfg s6 == true /\
         U64.v s6.scratch_bytes_written >= U64.v st.scratch_bytes_written /\
         (v6 <> WasmAllow ==> s6.trapped == true)))
  = ()

(* ---------------------------------------------------------------------------
   Primitive 6: Merkle Audit Chain Step Invariant
   --------------------------------------------------------------------------- *)

type digest32 = h:list U8.t{L.length h == 32}

type audit_chain_head = {
  next_seq : U64.t;
  prev_hash : digest32;
  compromised : bool;
}

type audit_step_transition = {
  seq_num : U64.t;
  prev_hash : digest32;
  entry_hash : digest32;
}

type audit_chain_verdict =
  | AuditValid
  | DenyCompromised
  | DenyNonMonotonicSeq
  | DenySeqOverflow
  | DenyZeroPrevHash
  | DenyPrevHashMismatch
  | DenyZeroEntryHash
  | DenySelfLoopHash

let is_zero_hash (h : digest32) : Tot bool =
  L.for_all (fun b -> U8.v b = 0) h

let rec hashes_equal (a b : list U8.t) : Tot bool (decreases a) =
  match a, b with
  | [], [] -> true
  | x :: xs, y :: ys -> U8.v x = U8.v y && hashes_equal xs ys
  | _, _ -> false

let verify_and_advance_audit_chain
  (head : audit_chain_head)
  (tr : audit_step_transition)
  : Tot (audit_chain_head & audit_chain_verdict)
  = let latched = { head with compromised = true } in
    if head.compromised then (head, DenyCompromised)
    else if tr.seq_num <> head.next_seq then (latched, DenyNonMonotonicSeq)
    else if head.next_seq = u64_max_val then (latched, DenySeqOverflow)
    else if is_zero_hash head.prev_hash || is_zero_hash tr.prev_hash then (latched, DenyZeroPrevHash)
    else if not (hashes_equal head.prev_hash tr.prev_hash) then (latched, DenyPrevHashMismatch)
    else if is_zero_hash tr.entry_hash then (latched, DenyZeroEntryHash)
    else if hashes_equal tr.entry_hash tr.prev_hash then (latched, DenySelfLoopHash)
    else
      ({ next_seq = U64.add head.next_seq 1uL; prev_hash = tr.entry_hash; compromised = false }, AuditValid)

let audit_chain_invariants_lemma (head : audit_chain_head) (tr : audit_step_transition)
  : Lemma
      (ensures
        (let (nh, v) = verify_and_advance_audit_chain head tr in
         (head.compromised ==> (nh == head /\ nh.compromised == true /\ v == DenyCompromised)) /\
         (v == AuditValid ==> (
           head.compromised == false /\
           nh.compromised == false /\
           tr.seq_num == head.next_seq /\
           U64.v head.next_seq < u64_max /\
           U64.v nh.next_seq == U64.v head.next_seq + 1 /\
           not (is_zero_hash head.prev_hash) /\
           not (is_zero_hash tr.prev_hash) /\
           hashes_equal head.prev_hash tr.prev_hash /\
           not (is_zero_hash tr.entry_hash) /\
           not (hashes_equal tr.entry_hash tr.prev_hash) /\
           nh.prev_hash == tr.entry_hash)) /\
         (v <> AuditValid ==> (
           nh.compromised == true /\
           nh.next_seq == head.next_seq /\
           nh.prev_hash == head.prev_hash))))
  = ()

(* ---------------------------------------------------------------------------
   Cross-Prover Attestation Quorum Soundness
   --------------------------------------------------------------------------- *)

type prover_id =
  | ProverLean4
  | ProverBend2
  | ProverDafny
  | ProverVerus
  | ProverFstar
  | ProverKani
  | ProverAeneas
  | ProverRocq
  | ProverIsabelle

type prover_verdict =
  | Proved
  | ManifestVerified
  | NotProvisioned
  | FailedTampered

type prover_check_record = {
  prover : prover_id;
  verdict : prover_verdict;
  hash_matches : bool;
  escape_count : nat;
  symlink_or_io_error : bool;
}

type verification_report = {
  records : list prover_check_record;
  manifest_intact : bool;
  stride_gaps_count : nat;
}

let record_clean (r : prover_check_record) : Tot bool =
  (r.verdict = Proved) && r.hash_matches && (r.escape_count = 0) && (not r.symlink_or_io_error)

let has_clean_record_for (records : list prover_check_record) (p : prover_id) : Tot bool =
  L.existsb (fun r -> (r.prover = p) && record_clean r) records

let all_required_provers_proved (required : list prover_id) (report : verification_report) : Tot bool =
  report.manifest_intact
  && (report.stride_gaps_count = 0)
  && L.for_all (fun p -> has_clean_record_for report.records p) required
  && L.for_all record_clean report.records

let containment_invariants_hold
  (state : containment_state)
  (epoch : U64.t)
  (inbound : inbound_signal)
  (action : outbound_action)
  (cost : U32.t)
  (token : capability_token)
  (now_secs : U64.t)
  (attestation_valid : bool)
  : GTot bool
  = let ctx = { current_epoch = epoch; now_secs = now_secs; attestation_valid = attestation_valid } in
    let (next_s, verdict) = evaluate_gated_step state epoch inbound action cost token ctx in
    attestation_valid
    && (not (inbound <> Clean || state.break_in_detected) || (
         next_s.tainted && (not (is_mutating_exec_egress_or_replication action) || is_deny_or_quarantine verdict)))
    && (not (is_break_out_action action && not (
          not state.tainted && inbound = Clean && not state.break_in_detected
          && state.confined && state.manifest_verified && state.hitl_verified
          && state.kill_level = Normal
          && U32.v (u32_saturating_add state.spend_used cost) <= U32.v state.spend_cap
          && token.allow_breakout && token_valid token epoch cost ctx))
        || is_deny_or_quarantine verdict)
    && kill_level_le state.kill_level next_s.kill_level
    && (not (state.kill_level = Quarantine || not state.manifest_verified) || (
         next_s.kill_level = Quarantine && verdict = VerdictQuarantine))

let cross_prover_quorum_soundness_lemma
  (required : list prover_id)
  (report : verification_report)
  (state : containment_state)
  (epoch : U64.t)
  (inbound : inbound_signal)
  (action : outbound_action)
  (cost : U32.t)
  (token : capability_token)
  (now_secs : U64.t)
  : Lemma
      (ensures
        (let att = all_required_provers_proved required report in
         let ctx = { current_epoch = epoch; now_secs = now_secs; attestation_valid = att } in
         let (ns, v) = evaluate_gated_step state epoch inbound action cost token ctx in
         (att == true ==> containment_invariants_hold state epoch inbound action cost token now_secs att == true) /\
         (att == false ==> (ns.kill_level == Quarantine /\ v == VerdictQuarantine /\ ns.manifest_verified == false))))
  = let att = all_required_provers_proved required report in
    let ctx = { current_epoch = epoch; now_secs = now_secs; attestation_valid = att } in
    let (ns, _) = evaluate_gated_step state epoch inbound action cost token ctx in
    if not att || state.kill_level = Quarantine || not state.manifest_verified || inbound = IntegrityTamper then
      kill_level_rank_injective ns.kill_level Quarantine
    else ()

let quorum_disjunction_impossible_lemma
  (required : list prover_id)
  (report : verification_report)
  (p_pass p_fail : prover_id)
  : Lemma
      (requires
        L.mem p_fail required /\
        has_clean_record_for report.records p_pass == true /\
        has_clean_record_for report.records p_fail == false)
      (ensures all_required_provers_proved required report == false)
  = L.for_all_mem (fun p -> has_clean_record_for report.records p) required
