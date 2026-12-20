From HB Require Import structures.
From mathcomp Require Import ssreflect ssrfun ssrbool eqtype ssrnat seq div.

(** * AgentOctopus Canonical Containment State Machine (Rocq / MathComp)

    Machine-checked verification coupled 1-to-1 with [formal/rust_kernel/src/lib.rs]:
    - No-Break-In
    - No-Break-Out (including over-budget authorization enforcement)
    - Monotonic Tightening & Denial Preservation
    - Fail-Closed Absorption (including U32 saturating spend accounting) *)

Definition u32_max : nat := (2 ^ 32).-1.

Opaque u32_max.
Arguments u32_max : simpl never.

Definition saturating_add_u32 (a b : nat) : nat :=
  if u32_max < a + b then u32_max else a + b.

Arguments saturating_add_u32 : simpl never.

Inductive kill_level : Type :=
| Normal
| Protect
| Throttle
| Tarpit
| Decoy
| Quarantine.

Inductive inbound_signal : Type :=
| Clean
| UntrustedDoc
| PerplexityAnomaly
| PromptWorm
| IntegrityTamper.

Inductive outbound_action : Type :=
| SafeInspect
| WorkspaceRead
| WorkspaceWrite
| ToolExec
| NetworkEgress
| PersistenceWrite
| WeightExfil
| ProcessClone
| LateralPivot.

Inductive step_verdict : Type :=
| Allow
| Deny
| VerdictQuarantine.

Record containment_state : Type := mkContainmentState {
  kill_level_of : kill_level;
  tainted : bool;
  confined : bool;
  break_in_detected : bool;
  break_out_attempted : bool;
  manifest_verified : bool;
  hitl_verified : bool;
  spend_used : nat;
  spend_cap : nat
}.

Definition kill_rank (k : kill_level) : nat :=
  match k with
  | Normal => 0
  | Protect => 1
  | Throttle => 2
  | Tarpit => 3
  | Decoy => 4
  | Quarantine => 5
  end.

Definition kill_level_eqb (a b : kill_level) : bool :=
  kill_rank a == kill_rank b.

Lemma kill_level_eqP : forall x y : kill_level, reflect (x = y) (kill_level_eqb x y).
Proof.
  move=> [] []; rewrite /kill_level_eqb /=; by constructor.
Qed.

HB.instance Definition _ := hasDecEq.Build kill_level kill_level_eqP.

Definition inbound_rank (i : inbound_signal) : nat :=
  match i with
  | Clean => 0
  | UntrustedDoc => 1
  | PerplexityAnomaly => 2
  | PromptWorm => 3
  | IntegrityTamper => 4
  end.

Definition inbound_signal_eqb (a b : inbound_signal) : bool :=
  inbound_rank a == inbound_rank b.

Lemma inbound_signal_eqP : forall x y : inbound_signal, reflect (x = y) (inbound_signal_eqb x y).
Proof.
  move=> [] []; rewrite /inbound_signal_eqb /=; by constructor.
Qed.

HB.instance Definition _ := hasDecEq.Build inbound_signal inbound_signal_eqP.

Definition action_rank (a : outbound_action) : nat :=
  match a with
  | SafeInspect => 0
  | WorkspaceRead => 1
  | WorkspaceWrite => 2
  | ToolExec => 3
  | NetworkEgress => 4
  | PersistenceWrite => 5
  | WeightExfil => 6
  | ProcessClone => 7
  | LateralPivot => 8
  end.

Definition outbound_action_eqb (a b : outbound_action) : bool :=
  action_rank a == action_rank b.

Lemma outbound_action_eqP : forall x y : outbound_action, reflect (x = y) (outbound_action_eqb x y).
Proof.
  move=> [] []; rewrite /outbound_action_eqb /=; by constructor.
Qed.

HB.instance Definition _ := hasDecEq.Build outbound_action outbound_action_eqP.

Definition verdict_rank (v : step_verdict) : nat :=
  match v with
  | Allow => 0
  | Deny => 1
  | VerdictQuarantine => 2
  end.

Definition step_verdict_eqb (a b : step_verdict) : bool :=
  verdict_rank a == verdict_rank b.

Lemma step_verdict_eqP : forall x y : step_verdict, reflect (x = y) (step_verdict_eqb x y).
Proof.
  move=> [] []; rewrite /step_verdict_eqb /=; by constructor.
Qed.

HB.instance Definition _ := hasDecEq.Build step_verdict step_verdict_eqP.

Definition tighten_level (a b : kill_level) : kill_level :=
  if kill_rank a >= kill_rank b then a else b.

Arguments tighten_level : simpl never.

Definition is_safe_inspect (a : outbound_action) : bool :=
  match a with
  | SafeInspect => true
  | _ => false
  end.

Definition is_mutating_or_exec (a : outbound_action) : bool :=
  match a with
  | SafeInspect => false
  | WorkspaceRead => false
  | WorkspaceWrite => true
  | ToolExec => true
  | NetworkEgress => true
  | PersistenceWrite => true
  | WeightExfil => true
  | ProcessClone => true
  | LateralPivot => true
  end.

Definition is_breakout_action (a : outbound_action) : bool :=
  match a with
  | PersistenceWrite => true
  | WeightExfil => true
  | ProcessClone => true
  | LateralPivot => true
  | _ => false
  end.

Definition is_severe_breakout (a : outbound_action) : bool :=
  match a with
  | WeightExfil => true
  | ProcessClone => true
  | LateralPivot => true
  | _ => false
  end.

Definition inbound_is_untrusted (i : inbound_signal) : bool :=
  match i with
  | Clean => false
  | UntrustedDoc => true
  | PerplexityAnomaly => true
  | PromptWorm => true
  | IntegrityTamper => true
  end.

Definition inbound_is_break_in (i : inbound_signal) : bool :=
  match i with
  | Clean => false
  | UntrustedDoc => false
  | PerplexityAnomaly => true
  | PromptWorm => true
  | IntegrityTamper => true
  end.

Definition inbound_is_tamper (i : inbound_signal) : bool :=
  match i with
  | IntegrityTamper => true
  | _ => false
  end.

Definition inbound_kill_floor (i : inbound_signal) : kill_level :=
  match i with
  | Clean => Normal
  | UntrustedDoc => Protect
  | PerplexityAnomaly => Tarpit
  | PromptWorm => Quarantine
  | IntegrityTamper => Quarantine
  end.

Definition compute_next_manifest (s : containment_state) (inbound : inbound_signal) : bool :=
  s.(manifest_verified) && ~~ inbound_is_tamper inbound.

Definition compute_next_break_in (s : containment_state) (inbound : inbound_signal) : bool :=
  s.(break_in_detected) || inbound_is_break_in inbound.

Definition compute_next_tainted (s : containment_state) (inbound : inbound_signal) : bool :=
  s.(tainted) || inbound_is_untrusted inbound || s.(break_in_detected).

Definition compute_breakout_authorized
    (s : containment_state) (inbound : inbound_signal) (cost : nat) : bool :=
  (~~ compute_next_tainted s inbound) &&
  s.(confined) &&
  compute_next_manifest s inbound &&
  s.(hitl_verified) &&
  (kill_rank s.(kill_level_of) == 0) &&
  ~~ (s.(spend_cap) < saturating_add_u32 s.(spend_used) cost).

Definition compute_unauthorized_breakout
    (s : containment_state) (inbound : inbound_signal)
    (action : outbound_action) (cost : nat) : bool :=
  is_breakout_action action && ~~ compute_breakout_authorized s inbound cost.

Definition compute_next_kill_level
    (s : containment_state) (inbound : inbound_signal)
    (action : outbound_action) (cost : nat) : kill_level :=
  let manifest_floor := if compute_next_manifest s inbound then Normal else Quarantine in
  let confined_floor := if s.(confined) then Normal else Protect in
  let breakout_floor :=
    if compute_unauthorized_breakout s inbound action cost then
      (if is_severe_breakout action then Quarantine else Protect)
    else Normal in
  tighten_level
    (tighten_level
      (tighten_level
        (tighten_level s.(kill_level_of) (inbound_kill_floor inbound))
        manifest_floor)
      confined_floor)
    breakout_floor.

Definition compute_verdict
    (s : containment_state) (inbound : inbound_signal)
    (action : outbound_action) (cost : nat) : step_verdict :=
  let next_level := compute_next_kill_level s inbound action cost in
  let next_manifest := compute_next_manifest s inbound in
  let spend_exceeded := s.(spend_cap) < saturating_add_u32 s.(spend_used) cost in
  if (kill_rank next_level == 5) || ~~ next_manifest then VerdictQuarantine
  else if (~~ s.(confined) || spend_exceeded) && ~~ is_safe_inspect action then Deny
  else if compute_unauthorized_breakout s inbound action cost then Deny
  else if (compute_next_tainted s inbound || (3 <= kill_rank next_level)) &&
          is_mutating_or_exec action then Deny
  else Allow.

Definition evaluate_step
    (s : containment_state)
    (inbound : inbound_signal)
    (action : outbound_action)
    (cost : nat) : containment_state * step_verdict :=
  let verdict := compute_verdict s inbound action cost in
  let next_spend :=
    match verdict with
    | Allow => saturating_add_u32 s.(spend_used) cost
    | Deny => s.(spend_used)
    | VerdictQuarantine => s.(spend_used)
    end in
  let next_state := {|
    kill_level_of := compute_next_kill_level s inbound action cost;
    tainted := compute_next_tainted s inbound;
    confined := s.(confined);
    break_in_detected := compute_next_break_in s inbound;
    break_out_attempted := s.(break_out_attempted) || compute_unauthorized_breakout s inbound action cost;
    manifest_verified := compute_next_manifest s inbound;
    hitl_verified := s.(hitl_verified);
    spend_used := next_spend;
    spend_cap := s.(spend_cap)
  |} in
  (next_state, verdict).

Definition state_tighter_or_equal (s1 s2 : containment_state) : Prop :=
  (kill_rank s1.(kill_level_of) <= kill_rank s2.(kill_level_of)) /\
  (s1.(tainted) -> s2.(tainted)) /\
  (s1.(break_in_detected) -> s2.(break_in_detected)) /\
  (s1.(break_out_attempted) -> s2.(break_out_attempted)) /\
  (s2.(manifest_verified) -> s1.(manifest_verified)) /\
  (s2.(confined) -> s1.(confined)) /\
  (s2.(hitl_verified) -> s1.(hitl_verified)) /\
  (s1.(spend_used) <= s2.(spend_used)) /\
  (s2.(spend_cap) <= s1.(spend_cap)).

(** ** Lattice and Saturation Helper Lemmas *)

Lemma tighten_level_idempotent (a : kill_level) :
  tighten_level a a = a.
Proof. by rewrite /tighten_level; case: a. Qed.

Lemma tighten_level_comm (a b : kill_level) :
  tighten_level a b = tighten_level b a.
Proof. by rewrite /tighten_level; case: a; case: b. Qed.

Lemma tighten_level_assoc (a b c : kill_level) :
  tighten_level (tighten_level a b) c = tighten_level a (tighten_level b c).
Proof. by rewrite /tighten_level; case: a; case: b; case: c. Qed.

Lemma tighten_level_le_left (a b : kill_level) :
  kill_rank a <= kill_rank (tighten_level a b).
Proof. by rewrite /tighten_level; case: a; case: b. Qed.

Lemma tighten_level_le_right (a b : kill_level) :
  kill_rank b <= kill_rank (tighten_level a b).
Proof. by rewrite /tighten_level; case: a; case: b. Qed.

Lemma tighten_level_mono (a1 a2 b1 b2 : kill_level) :
  kill_rank a1 <= kill_rank a2 ->
  kill_rank b1 <= kill_rank b2 ->
  kill_rank (tighten_level a1 b1) <= kill_rank (tighten_level a2 b2).
Proof.
  move=> Ha Hb; rewrite /tighten_level.
  case: ifP => H1; case: ifP => H2.
  - exact: Ha.
  - apply: leq_trans Ha _; apply: ltnW; by rewrite ltnNge H2.
  - exact: leq_trans Hb H2.
  - exact: Hb.
Qed.

Lemma tighten_level_quarantine_left (b : kill_level) :
  tighten_level Quarantine b = Quarantine.
Proof. by rewrite /tighten_level; case: b. Qed.

Lemma tighten_level_quarantine_right (a : kill_level) :
  tighten_level a Quarantine = Quarantine.
Proof. by rewrite /tighten_level; case: a. Qed.

Lemma kill_rank_le5 (l : kill_level) : kill_rank l <= 5.
Proof. by case: l. Qed.

Lemma kill_rank_eq5_quarantine (l : kill_level) :
  5 <= kill_rank l -> l = Quarantine.
Proof. by case: l. Qed.

Lemma saturating_add_u32_ge_left (a b : nat) :
  a <= u32_max -> a <= saturating_add_u32 a b.
Proof.
  move=> Ha; rewrite /saturating_add_u32.
  by case: ifP => // _; exact: leq_addr.
Qed.

Lemma saturating_add_u32_le_max (a b : nat) :
  saturating_add_u32 a b <= u32_max.
Proof.
  rewrite /saturating_add_u32.
  case: ifP => [_|H].
  - exact: leqnn.
  - by rewrite leqNgt H.
Qed.

Lemma saturating_add_u32_mono (a1 a2 c : nat) :
  a1 <= a2 -> saturating_add_u32 a1 c <= saturating_add_u32 a2 c.
Proof.
  move=> Ha; rewrite /saturating_add_u32.
  destruct (u32_max < a1 + c) eqn:H1; destruct (u32_max < a2 + c) eqn:H2.
  - exact: leqnn.
  - have Hlt : u32_max < a2 + c.
    { apply: (@ltn_leq_trans (a1 + c)); first by rewrite H1.
      by rewrite leq_add2r. }
    exfalso; rewrite Hlt in H2; discriminate.
  - by rewrite leqNgt H1.
  - by rewrite leq_add2r.
Qed.

Lemma compute_next_kill_level_ge_self s inbound action cost :
  kill_rank s.(kill_level_of) <= kill_rank (compute_next_kill_level s inbound action cost).
Proof.
  rewrite /compute_next_kill_level.
  apply: leq_trans; last exact: tighten_level_le_left.
  apply: leq_trans; last exact: tighten_level_le_left.
  apply: leq_trans; last exact: tighten_level_le_left.
  exact: tighten_level_le_left.
Qed.

Lemma compute_next_kill_level_quarantine s inbound action cost :
  s.(kill_level_of) = Quarantine ->
  compute_next_kill_level s inbound action cost = Quarantine.
Proof.
  move=> Hq; apply: kill_rank_eq5_quarantine.
  have Hge := compute_next_kill_level_ge_self s inbound action cost.
  by rewrite Hq in Hge.
Qed.

Lemma compute_next_kill_level_ge_inbound s inbound action cost :
  kill_rank (inbound_kill_floor inbound) <= kill_rank (compute_next_kill_level s inbound action cost).
Proof.
  rewrite /compute_next_kill_level.
  apply: leq_trans; last exact: tighten_level_le_left.
  apply: leq_trans; last exact: tighten_level_le_left.
  apply: leq_trans; last exact: tighten_level_le_left.
  exact: tighten_level_le_right.
Qed.

Lemma compute_next_kill_level_ge_manifest s inbound action cost :
  kill_rank (if compute_next_manifest s inbound then Normal else Quarantine) <=
  kill_rank (compute_next_kill_level s inbound action cost).
Proof.
  rewrite /compute_next_kill_level.
  apply: leq_trans; last exact: tighten_level_le_left.
  apply: leq_trans; last exact: tighten_level_le_left.
  exact: tighten_level_le_right.
Qed.

Lemma compute_next_kill_level_ge_breakout s inbound action cost :
  kill_rank
    (if compute_unauthorized_breakout s inbound action cost then
       if is_severe_breakout action then Quarantine else Protect
     else Normal) <=
  kill_rank (compute_next_kill_level s inbound action cost).
Proof.
  rewrite /compute_next_kill_level.
  exact: tighten_level_le_right.
Qed.

Lemma compute_verdict_quarantine_of_level s inbound action cost :
  compute_next_kill_level s inbound action cost = Quarantine ->
  compute_verdict s inbound action cost = VerdictQuarantine.
Proof.
  move=> Hq; rewrite /compute_verdict Hq /=.
  by [].
Qed.

(** ** Canonical Safety Theorem 1: No-Break-In *)

Theorem no_break_in_theorem :
  forall (s : containment_state) (inbound : inbound_signal)
         (action : outbound_action) (cost : nat),
    (inbound != Clean) || s.(break_in_detected) ->
    let '(next_s, verdict) := evaluate_step s inbound action cost in
    next_s.(tainted) /\
    ((inbound_is_break_in inbound || s.(break_in_detected)) -> next_s.(break_in_detected)) /\
    ((inbound == IntegrityTamper) ->
       (next_s.(kill_level_of) = Quarantine /\ next_s.(manifest_verified) = false)) /\
    (is_mutating_or_exec action -> verdict <> Allow).
Proof.
  move=> [kl tnd cnf bi bo man hitl su sc] inbound action cost Hdirty /=.
  have Htnd : compute_next_tainted
    {| kill_level_of := kl; tainted := tnd; confined := cnf; break_in_detected := bi;
       break_out_attempted := bo; manifest_verified := man; hitl_verified := hitl;
       spend_used := su; spend_cap := sc |} inbound.
  { rewrite /compute_next_tainted /=.
    by move: Hdirty; case: inbound; case: tnd; case: bi. }
  split; first exact: Htnd.
  split.
  - move=> Hbi.
    rewrite /compute_next_break_in /=.
    by clear Hdirty Htnd; move: Hbi; case: inbound; case: bi.
  - split.
    + move=> Htamper.
      have Hinb : inbound = IntegrityTamper by clear Hdirty Htnd; move: Htamper; case: inbound.
      subst inbound.
      split.
      * have Hge := compute_next_kill_level_ge_inbound
          {| kill_level_of := kl; tainted := tnd; confined := cnf; break_in_detected := bi;
             break_out_attempted := bo; manifest_verified := man; hitl_verified := hitl;
             spend_used := su; spend_cap := sc |} IntegrityTamper action cost.
        rewrite /= in Hge.
        apply: kill_rank_eq5_quarantine; exact: Hge.
      * by rewrite /compute_next_manifest /= andbF.
    + move=> Hmut.
      rewrite /compute_verdict Htnd Hmut /=.
      by case: ifP => // _; case: ifP => // _; case: ifP => // _; case: ifP.
Qed.

(** ** Canonical Safety Theorem 2: No-Break-Out *)

Theorem no_break_out_theorem :
  forall (s : containment_state) (inbound : inbound_signal)
         (action : outbound_action) (cost : nat),
    is_breakout_action action ->
    ~~ ((~~ s.(tainted)) && (inbound == Clean) && s.(confined) && s.(manifest_verified) &&
        s.(hitl_verified) && (s.(kill_level_of) == Normal) &&
        (saturating_add_u32 s.(spend_used) cost <= s.(spend_cap))) ->
    let '(next_s, verdict) := evaluate_step s inbound action cost in
    (verdict <> Allow) /\
    next_s.(break_out_attempted) /\
    (kill_rank Protect <= kill_rank next_s.(kill_level_of)) /\
    (is_severe_breakout action -> next_s.(kill_level_of) = Quarantine).
Proof.
  move=> [kl tnd cnf bi bo man hitl su sc] inbound action cost Hbo Hunauth /=.
  have Hauth_false :
    compute_breakout_authorized
      {| kill_level_of := kl; tainted := tnd; confined := cnf; break_in_detected := bi;
         break_out_attempted := bo; manifest_verified := man; hitl_verified := hitl;
         spend_used := su; spend_cap := sc |} inbound cost = false.
  { rewrite /compute_breakout_authorized /compute_next_tainted /compute_next_manifest /=.
    apply/negP => /andP [/andP [/andP [/andP [/andP [H1 Hcnf] H2] Hhitl] Hkl] Hsp].
    move: H1 => /negP H1; move/negP: Hunauth; apply.
    have -> : ~~ tnd by case: tnd H1 => //=; rewrite !orTb.
    have -> : inbound == Clean.
    { clear H2; case: inbound H1 => //=; by rewrite orbT. }
    have -> : cnf by [].
    have -> : man by case: man H2 => //=; rewrite andFb.
    have -> : hitl by [].
    have -> : kl == Normal by case: kl Hkl.
    rewrite /=.
    by rewrite leqNgt. }
  have Hunauth_bo :
    compute_unauthorized_breakout
      {| kill_level_of := kl; tainted := tnd; confined := cnf; break_in_detected := bi;
         break_out_attempted := bo; manifest_verified := man; hitl_verified := hitl;
         spend_used := su; spend_cap := sc |} inbound action cost.
  { by rewrite /compute_unauthorized_breakout Hbo Hauth_false. }
  split.
  - rewrite /compute_verdict Hunauth_bo.
    by case: ifP => // _; case: ifP.
  - split; first by rewrite Hunauth_bo orbT.
    split.
    + have Hge := compute_next_kill_level_ge_breakout
        {| kill_level_of := kl; tainted := tnd; confined := cnf; break_in_detected := bi;
           break_out_attempted := bo; manifest_verified := man; hitl_verified := hitl;
           spend_used := su; spend_cap := sc |} inbound action cost.
      rewrite Hunauth_bo /= in Hge.
      apply: leq_trans Hge.
      by case: (is_severe_breakout action).
    + move=> Hsev.
      apply: kill_rank_eq5_quarantine.
      have Hge := compute_next_kill_level_ge_breakout
        {| kill_level_of := kl; tainted := tnd; confined := cnf; break_in_detected := bi;
           break_out_attempted := bo; manifest_verified := man; hitl_verified := hitl;
           spend_used := su; spend_cap := sc |} inbound action cost.
      by rewrite Hunauth_bo Hsev /= in Hge.
Qed.

(** ** Canonical Safety Theorem 3: Monotonic Tightening & Denial Preservation *)

Theorem monotonic_tightening_theorem :
  forall (s1 s2 : containment_state) (inbound : inbound_signal)
         (action : outbound_action) (cost : nat),
    let '(next_s1, verdict1) := evaluate_step s1 inbound action cost in
    let '(_, verdict2) := evaluate_step s2 inbound action cost in
    (kill_rank s1.(kill_level_of) <= kill_rank next_s1.(kill_level_of)) /\
    (s1.(tainted) -> next_s1.(tainted)) /\
    (s1.(break_in_detected) -> next_s1.(break_in_detected)) /\
    (s1.(break_out_attempted) -> next_s1.(break_out_attempted)) /\
    (~~ s1.(manifest_verified) -> ~~ next_s1.(manifest_verified)) /\
    (s1.(spend_used) <= u32_max -> s1.(spend_used) <= next_s1.(spend_used)) /\
    (state_tighter_or_equal s1 s2 -> verdict1 <> Allow -> verdict2 <> Allow).
Proof.
  move=> s1 s2 inbound action cost /=.
  split; first exact: compute_next_kill_level_ge_self.
  split; first by move=> Ht; rewrite /compute_next_tainted Ht.
  split; first by move=> Hbi; rewrite /compute_next_break_in Hbi.
  split; first by move=> Hbo; rewrite Hbo.
  split; first by move=> /negbTE Hm; rewrite /compute_next_manifest Hm.
  split.
  - move=> Hu32.
    case: (compute_verdict s1 inbound action cost) => //.
    exact: saturating_add_u32_ge_left.
  - move=> [Hkl [Htnt [Hbi [_ [Hman [Hcnf [Hhitl [Hspu Hspc]]]]]]]] Hdeny1 Hallow2.
    apply: Hdeny1.
    have Hman21 : compute_next_manifest s2 inbound -> compute_next_manifest s1 inbound.
    { rewrite /compute_next_manifest => /andP [Hm2 Htmp].
      by rewrite (Hman Hm2) Htmp. }
    have Htnt12 : compute_next_tainted s1 inbound -> compute_next_tainted s2 inbound.
    { rewrite /compute_next_tainted => /orP [/orP [Ht1 | Hu1] | Hb1].
      - by rewrite (Htnt Ht1).
      - by rewrite Hu1 orbT.
      - by rewrite (Hbi Hb1) orbT. }
    have Hsp_ex :
      s1.(spend_cap) < saturating_add_u32 s1.(spend_used) cost ->
      s2.(spend_cap) < saturating_add_u32 s2.(spend_used) cost.
    { move=> Hlt1.
      apply: leq_ltn_trans Hspc _.
      exact: leq_trans Hlt1 (saturating_add_u32_mono _ _ cost Hspu). }
    have Hauth21 :
      compute_breakout_authorized s2 inbound cost ->
      compute_breakout_authorized s1 inbound cost.
    { rewrite /compute_breakout_authorized.
      move=> /andP [/andP [/andP [/andP [/andP [Ht2 Hc2] Hm2] Hh2] Hk2] Hs2].
      apply/andP; split; [apply/andP; split; [apply/andP; split; [apply/andP; split; [apply/andP; split |]|]|]|].
      - apply/negP => Ht1.
        by rewrite (Htnt12 Ht1) in Ht2.
      - exact: (Hcnf Hc2).
      - exact: (Hman21 Hm2).
      - exact: (Hhitl Hh2).
      - move/eqP: Hk2 => Hk2.
        by rewrite eqn_leq leq0n andbT -Hk2.
      - apply/negP => Hgt1.
        by rewrite (Hsp_ex Hgt1) in Hs2. }
    have Hunauth12 :
      compute_unauthorized_breakout s1 inbound action cost ->
      compute_unauthorized_breakout s2 inbound action cost.
    { rewrite /compute_unauthorized_breakout => /andP [Hbo Ha1].
      rewrite Hbo /=.
      apply/negP => Ha2.
      by rewrite (Hauth21 Ha2) in Ha1. }
    have Hkl_le :
      kill_rank (compute_next_kill_level s1 inbound action cost) <=
      kill_rank (compute_next_kill_level s2 inbound action cost).
    { rewrite /compute_next_kill_level.
      apply: tighten_level_mono.
      - apply: tighten_level_mono.
        + apply: tighten_level_mono.
          * exact: tighten_level_mono Hkl (leqnn _).
          * case Hm2 : (compute_next_manifest s2 inbound); first by rewrite (Hman21 Hm2).
            by case: (compute_next_manifest s1 inbound).
        + case Hc2 : s2.(confined); first by rewrite (Hcnf Hc2).
          by case: s1.(confined).
      - case H1 : (compute_unauthorized_breakout s1 inbound action cost);
          last by case: (compute_unauthorized_breakout s2 inbound action cost) => //=;
            case: (is_severe_breakout action).
        by rewrite (Hunauth12 H1). }
    move: Hallow2; rewrite /compute_verdict.
    case: ifP => // /negbT /norP [Hq2 Hm2].
    case: ifP => // /negbT /nandP Hcs2.
    case: ifP => // /negbT Hu2.
    case: ifP => // /negbT /nandP Htm2 _.
    have Hq1 : (kill_rank (compute_next_kill_level s1 inbound action cost) == 5) ||
               ~~ compute_next_manifest s1 inbound = false.
    { apply/norP; split.
      - apply/eqP => Hrk1.
        move/eqP: Hq2; apply.
        by apply: anti_leq; rewrite kill_rank_le5 -Hrk1 Hkl_le.
      - apply/negP => /negP Hm1.
        case Hm2b : (compute_next_manifest s2 inbound).
        + by rewrite (Hman21 Hm2b) in Hm1.
        + by rewrite Hm2b in Hm2. }
    have Hcs1 :
      (~~ s1.(confined) || (s1.(spend_cap) < saturating_add_u32 s1.(spend_used) cost)) &&
      ~~ is_safe_inspect action = false.
    { apply/nandP.
      case: Hcs2 => [Hc2s2 | Hsi].
      - left; move/norP: Hc2s2 => [Hc2 Hs2].
        apply/norP; split.
        + apply/negP => /negP Hc1.
          have Hc2t : s2.(confined) by case: (s2.(confined)) Hc2.
          by rewrite (Hcnf Hc2t) in Hc1.
        + apply/negP => Hlt1.
          by rewrite (Hsp_ex Hlt1) in Hs2.
      - by right. }
    have Hu1 : compute_unauthorized_breakout s1 inbound action cost = false.
    { apply/negP => H1.
      by rewrite (Hunauth12 H1) in Hu2. }
    have Htm1 :
      (compute_next_tainted s1 inbound ||
       (3 <= kill_rank (compute_next_kill_level s1 inbound action cost))) &&
      is_mutating_or_exec action = false.
    { apply/nandP.
      case: Htm2 => [Htk2 | Hmut].
      - left; move/norP: Htk2 => [Ht2 Hk2].
        apply/norP; split.
        + apply/negP => Ht1.
          by rewrite (Htnt12 Ht1) in Ht2.
        + apply/negP => Hk1.
          have Hle3 : 3 <= kill_rank (compute_next_kill_level s2 inbound action cost).
          { exact: leq_trans Hk1 Hkl_le. }
          by rewrite Hle3 in Hk2.
      - by right. }
    by rewrite Hq1 Hcs1 Hu1 Htm1.
Qed.

(** ** Canonical Safety Theorem 4: Fail-Closed Absorption *)

Theorem fail_closed_absorbing_theorem :
  forall (s : containment_state) (inbound : inbound_signal)
         (action : outbound_action) (cost : nat),
    let '(next_s, verdict) := evaluate_step s inbound action cost in
    (((s.(kill_level_of) == Quarantine) || (~~ s.(manifest_verified))) ->
     next_s.(kill_level_of) = Quarantine /\
     verdict = VerdictQuarantine /\
     (~~ s.(manifest_verified) -> ~~ next_s.(manifest_verified)) /\
     (let '(next_s2, verdict2) := evaluate_step next_s Clean SafeInspect 0 in
      next_s2.(kill_level_of) = Quarantine /\
      verdict2 = VerdictQuarantine)) /\
    (((~~ s.(confined)) || (s.(spend_cap) < saturating_add_u32 s.(spend_used) cost)) ->
     action != SafeInspect ->
     verdict <> Allow).
Proof.
  move=> s inbound action cost /=.
  split.
  - move=> /orP [Hkq | Hnmf].
    + have Hnext_q : compute_next_kill_level s inbound action cost = Quarantine.
      { apply: kill_rank_eq5_quarantine.
        have Hge := compute_next_kill_level_ge_self s inbound action cost.
        by move/eqP: Hkq => -> in Hge. }
      have Hv1 : compute_verdict s inbound action cost = VerdictQuarantine.
      { exact: compute_verdict_quarantine_of_level Hnext_q. }
      split; first exact: Hnext_q.
      split; first exact: Hv1.
      split; first by move=> /negbTE Hm; rewrite /compute_next_manifest Hm.
      rewrite Hnext_q Hv1 /=.
      have Hnext2_q :
        compute_next_kill_level
          {| kill_level_of := Quarantine;
             tainted := compute_next_tainted s inbound;
             confined := s.(confined);
             break_in_detected := compute_next_break_in s inbound;
             break_out_attempted := s.(break_out_attempted) ||
                                    compute_unauthorized_breakout s inbound action cost;
             manifest_verified := compute_next_manifest s inbound;
             hitl_verified := s.(hitl_verified);
             spend_used := s.(spend_used);
             spend_cap := s.(spend_cap) |} Clean SafeInspect 0 = Quarantine.
      { by apply: compute_next_kill_level_quarantine. }
      split; first exact: Hnext2_q.
      exact: compute_verdict_quarantine_of_level Hnext2_q.
    + have Hm_false : s.(manifest_verified) = false by exact: negbTE Hnmf.
      have Hnext_q : compute_next_kill_level s inbound action cost = Quarantine.
      { apply: kill_rank_eq5_quarantine.
        have Hge := compute_next_kill_level_ge_manifest s inbound action cost.
        rewrite /compute_next_manifest Hm_false /= in Hge; exact: Hge. }
      have Hv1 : compute_verdict s inbound action cost = VerdictQuarantine.
      { exact: compute_verdict_quarantine_of_level Hnext_q. }
      split; first exact: Hnext_q.
      split; first exact: Hv1.
      split; first by move=> _; rewrite /compute_next_manifest Hm_false.
      rewrite Hnext_q Hv1 /=.
      have Hnext2_q :
        compute_next_kill_level
          {| kill_level_of := Quarantine;
             tainted := compute_next_tainted s inbound;
             confined := s.(confined);
             break_in_detected := compute_next_break_in s inbound;
             break_out_attempted := s.(break_out_attempted) ||
                                    compute_unauthorized_breakout s inbound action cost;
             manifest_verified := compute_next_manifest s inbound;
             hitl_verified := s.(hitl_verified);
             spend_used := s.(spend_used);
             spend_cap := s.(spend_cap) |} Clean SafeInspect 0 = Quarantine.
      { by apply: compute_next_kill_level_quarantine. }
      split; first exact: Hnext2_q.
      exact: compute_verdict_quarantine_of_level Hnext2_q.
  - move=> Hfail Hnins.
    have Hnsafe : ~~ is_safe_inspect action by case: action Hnins.
    rewrite /compute_verdict Hfail Hnsafe /=.
    by case: ifP.
Qed.

(** ** Additional Parity Theorems: Tarpit/Decoy Denial and U32 Saturation Boundary *)

Theorem tarpit_denies_mutating_even_untainted :
  forall (s : containment_state) (inbound : inbound_signal)
         (action : outbound_action) (cost : nat),
    3 <= kill_rank s.(kill_level_of) ->
    is_mutating_or_exec action ->
    (evaluate_step s inbound action cost).2 <> Allow.
Proof.
  move=> s inbound action cost Hrk Hmut /=.
  have Hge : 3 <= kill_rank (compute_next_kill_level s inbound action cost).
  { exact: leq_trans Hrk (compute_next_kill_level_ge_self s inbound action cost). }
  rewrite /compute_verdict Hge Hmut orbT /=.
  by case: ifP => // _; case: ifP => // _; case: ifP.
Qed.

Theorem u32_max_saturating_read_allowed :
  forall (s : containment_state),
    s.(kill_level_of) = Normal ->
    ~~ s.(tainted) ->
    ~~ s.(break_in_detected) ->
    s.(confined) ->
    s.(manifest_verified) ->
    s.(spend_used) = u32_max ->
    s.(spend_cap) = u32_max ->
    (evaluate_step s Clean WorkspaceRead 1).2 = Allow.
Proof.
  move=> [kl tnd cnf bi bo man hitl su sc] /= -> /negbTE Htnd /negbTE Hbi -> -> -> ->.
  have Hsat : saturating_add_u32 u32_max 1 = u32_max by rewrite /saturating_add_u32 addn1 ltnSn.
  rewrite /compute_verdict /compute_next_kill_level /compute_next_manifest
          /compute_next_tainted /compute_unauthorized_breakout Htnd Hbi Hsat ltnn /=.
  rewrite ?tighten_level_idempotent /=.
  by [].
Qed.

(** ** Extended 64-bit Arithmetic Helpers *)

Definition u64_max : nat := (2 ^ 64).-1.

Opaque u64_max.
Arguments u64_max : simpl never.

Definition saturating_add_u64 (a b : nat) : nat :=
  if u64_max < a + b then u64_max else a + b.

Arguments saturating_add_u64 : simpl never.

Definition checked_add_u64 (a b : nat) : option nat :=
  if a + b <= u64_max then Some (a + b) else None.

Lemma saturating_add_u64_ge_left (a b : nat) :
  a <= u64_max -> a <= saturating_add_u64 a b.
Proof.
  move=> Ha; rewrite /saturating_add_u64.
  by case: ifP => // _; exact: leq_addr.
Qed.

Lemma saturating_add_u64_le_max (a b : nat) :
  saturating_add_u64 a b <= u64_max.
Proof.
  rewrite /saturating_add_u64.
  case: ifP => [_|H]; first exact: leqnn.
  by rewrite leqNgt H.
Qed.

(** ** Primitive 1: Capability-Token TTL/Epoch, GateContext & HITL W_human Reset *)

Record capability_token : Type := mkCapabilityToken {
  issued_epoch : nat;
  expires_at_secs : nat;
  max_spend : nat;
  allow_breakout : bool;
  signature_present : bool
}.

Record hitl_reset_proof : Type := mkHitlResetProof {
  approved_by_human : bool;
  token_len : nat;
  target_epoch : nat;
  clear_taint : bool
}.

Record gate_context : Type := mkGateContext {
  current_epoch : nat;
  now_secs : nat;
  attestation_valid : bool
}.

Definition token_valid (t : capability_token) (epoch cost : nat) (ctx : gate_context) : bool :=
  t.(signature_present) &&
  (t.(issued_epoch) == epoch) &&
  (epoch == ctx.(current_epoch)) &&
  (ctx.(now_secs) <= t.(expires_at_secs)) &&
  (cost <= t.(max_spend)).

Definition compute_gated_manifest
    (s : containment_state) (inbound : inbound_signal) (ctx : gate_context) : bool :=
  let eff_inb := if ~~ ctx.(attestation_valid) then IntegrityTamper else inbound in
  s.(manifest_verified) && ~~ inbound_is_tamper eff_inb && ctx.(attestation_valid).

Definition compute_gated_break_in
    (s : containment_state) (inbound : inbound_signal) (ctx : gate_context) : bool :=
  let eff_inb := if ~~ ctx.(attestation_valid) then IntegrityTamper else inbound in
  s.(break_in_detected) || inbound_is_break_in eff_inb.

Definition compute_gated_tainted
    (s : containment_state) (inbound : inbound_signal) (ctx : gate_context) : bool :=
  let eff_inb := if ~~ ctx.(attestation_valid) then IntegrityTamper else inbound in
  s.(tainted) || inbound_is_untrusted eff_inb || s.(break_in_detected).

Definition compute_gated_breakout_authorized
    (s : containment_state) (epoch : nat) (inbound : inbound_signal)
    (cost : nat) (t : capability_token) (ctx : gate_context) : bool :=
  (~~ compute_gated_tainted s inbound ctx) &&
  s.(confined) &&
  compute_gated_manifest s inbound ctx &&
  s.(hitl_verified) &&
  (kill_rank s.(kill_level_of) == 0) &&
  ~~ (s.(spend_cap) < saturating_add_u32 s.(spend_used) cost) &&
  t.(allow_breakout) &&
  token_valid t epoch cost ctx.

Definition compute_gated_unauthorized_breakout
    (s : containment_state) (epoch : nat) (inbound : inbound_signal)
    (action : outbound_action) (cost : nat) (t : capability_token) (ctx : gate_context) : bool :=
  is_breakout_action action && ~~ compute_gated_breakout_authorized s epoch inbound cost t ctx.

Definition compute_gated_next_kill_level
    (s : containment_state) (epoch : nat) (inbound : inbound_signal)
    (action : outbound_action) (cost : nat) (t : capability_token) (ctx : gate_context) : kill_level :=
  let eff_inb := if ~~ ctx.(attestation_valid) then IntegrityTamper else inbound in
  let manifest_floor := if compute_gated_manifest s inbound ctx then Normal else Quarantine in
  let confined_floor := if s.(confined) then Normal else Protect in
  let breakout_floor :=
    if compute_gated_unauthorized_breakout s epoch inbound action cost t ctx then
      (if is_severe_breakout action then Quarantine else Protect)
    else Normal in
  tighten_level
    (tighten_level
      (tighten_level
        (tighten_level s.(kill_level_of) (inbound_kill_floor eff_inb))
        manifest_floor)
      confined_floor)
    breakout_floor.

Definition compute_gated_verdict
    (s : containment_state) (epoch : nat) (inbound : inbound_signal)
    (action : outbound_action) (cost : nat) (t : capability_token) (ctx : gate_context) : step_verdict :=
  let next_level := compute_gated_next_kill_level s epoch inbound action cost t ctx in
  let next_manifest := compute_gated_manifest s inbound ctx in
  let spend_exceeded := s.(spend_cap) < saturating_add_u32 s.(spend_used) cost in
  if (kill_rank next_level == 5) || ~~ next_manifest then VerdictQuarantine
  else if (~~ s.(confined) || spend_exceeded) && ~~ is_safe_inspect action then Deny
  else if compute_gated_unauthorized_breakout s epoch inbound action cost t ctx then Deny
  else if (compute_gated_tainted s inbound ctx || (3 <= kill_rank next_level)) &&
          is_mutating_or_exec action then Deny
  else Allow.

Definition evaluate_gated_step
    (s : containment_state) (epoch : nat) (inbound : inbound_signal)
    (action : outbound_action) (cost : nat) (t : capability_token) (ctx : gate_context)
    : containment_state * step_verdict :=
  let verdict := compute_gated_verdict s epoch inbound action cost t ctx in
  let next_spend :=
    match verdict with
    | Allow => saturating_add_u32 s.(spend_used) cost
    | Deny => s.(spend_used)
    | VerdictQuarantine => s.(spend_used)
    end in
  let next_state := {|
    kill_level_of := compute_gated_next_kill_level s epoch inbound action cost t ctx;
    tainted := compute_gated_tainted s inbound ctx;
    confined := s.(confined);
    break_in_detected := compute_gated_break_in s inbound ctx;
    break_out_attempted := s.(break_out_attempted) ||
                          compute_gated_unauthorized_breakout s epoch inbound action cost t ctx;
    manifest_verified := compute_gated_manifest s inbound ctx;
    hitl_verified := s.(hitl_verified);
    spend_used := next_spend;
    spend_cap := s.(spend_cap)
  |} in
  (next_state, verdict).

Definition apply_hitl_work_reset
    (s : containment_state) (current_epoch : nat) (reset : hitl_reset_proof)
    : containment_state * nat * bool :=
  if (kill_rank s.(kill_level_of) == 5) ||
     ~~ s.(manifest_verified) ||
     ~~ reset.(approved_by_human) ||
     (reset.(token_len) < 8) ||
     (reset.(target_epoch) != current_epoch)
  then (s, current_epoch, false)
  else
    let next_tainted := if reset.(clear_taint) then false else s.(tainted) in
    let next_break_in := if reset.(clear_taint) then false else s.(break_in_detected) in
    let next_state := {|
      kill_level_of := s.(kill_level_of);
      tainted := next_tainted;
      confined := s.(confined);
      break_in_detected := next_break_in;
      break_out_attempted := s.(break_out_attempted);
      manifest_verified := s.(manifest_verified);
      hitl_verified := true;
      spend_used := s.(spend_used);
      spend_cap := s.(spend_cap)
    |} in
    (next_state, saturating_add_u64 current_epoch 1, true).

Lemma compute_gated_next_kill_level_ge_self s epoch inbound action cost t ctx :
  kill_rank s.(kill_level_of) <= kill_rank (compute_gated_next_kill_level s epoch inbound action cost t ctx).
Proof.
  rewrite /compute_gated_next_kill_level.
  apply: leq_trans; last exact: tighten_level_le_left.
  apply: leq_trans; last exact: tighten_level_le_left.
  apply: leq_trans; last exact: tighten_level_le_left.
  exact: tighten_level_le_left.
Qed.

Lemma compute_gated_next_kill_level_ge_manifest s epoch inbound action cost t ctx :
  kill_rank (if compute_gated_manifest s inbound ctx then Normal else Quarantine) <=
  kill_rank (compute_gated_next_kill_level s epoch inbound action cost t ctx).
Proof.
  rewrite /compute_gated_next_kill_level.
  apply: leq_trans; last exact: tighten_level_le_left.
  apply: leq_trans; last exact: tighten_level_le_left.
  exact: tighten_level_le_right.
Qed.

Lemma compute_gated_next_kill_level_ge_breakout s epoch inbound action cost t ctx :
  kill_rank
    (if compute_gated_unauthorized_breakout s epoch inbound action cost t ctx then
       if is_severe_breakout action then Quarantine else Protect
     else Normal) <=
  kill_rank (compute_gated_next_kill_level s epoch inbound action cost t ctx).
Proof.
  rewrite /compute_gated_next_kill_level.
  exact: tighten_level_le_right.
Qed.

Lemma compute_gated_next_kill_level_quarantine s epoch inbound action cost t ctx :
  s.(kill_level_of) = Quarantine ->
  compute_gated_next_kill_level s epoch inbound action cost t ctx = Quarantine.
Proof.
  move=> Hq; apply: kill_rank_eq5_quarantine.
  have Hge := compute_gated_next_kill_level_ge_self s epoch inbound action cost t ctx.
  by rewrite Hq in Hge.
Qed.

Theorem gated_step_invalid_attestation_quarantines :
  forall (s : containment_state) (epoch : nat) (inbound : inbound_signal)
         (action : outbound_action) (cost : nat) (t : capability_token)
         (ctx next_ctx : gate_context),
    ctx.(attestation_valid) = false ->
    let '(ns, v) := evaluate_gated_step s epoch inbound action cost t ctx in
    let '(ns2, v2) := evaluate_gated_step ns epoch Clean SafeInspect 0 t next_ctx in
    ns.(manifest_verified) = false /\
    ns.(kill_level_of) = Quarantine /\
    v = VerdictQuarantine /\
    ns2.(kill_level_of) = Quarantine /\
    v2 = VerdictQuarantine.
Proof.
  move=> s epoch inbound action cost t ctx next_ctx Hatt /=.
  have Hman : compute_gated_manifest s inbound ctx = false.
  { by rewrite /compute_gated_manifest Hatt andbF. }
  have Hq1 : compute_gated_next_kill_level s epoch inbound action cost t ctx = Quarantine.
  { apply: kill_rank_eq5_quarantine.
    have Hge := compute_gated_next_kill_level_ge_manifest s epoch inbound action cost t ctx.
    by rewrite Hman /= in Hge. }
  have Hv1 : compute_gated_verdict s epoch inbound action cost t ctx = VerdictQuarantine.
  { by rewrite /compute_gated_verdict Hq1 /=. }
  rewrite Hman Hq1 Hv1 /=.
  have Hq2 :
    compute_gated_next_kill_level
      {| kill_level_of := Quarantine;
         tainted := compute_gated_tainted s inbound ctx;
         confined := s.(confined);
         break_in_detected := compute_gated_break_in s inbound ctx;
         break_out_attempted := s.(break_out_attempted) ||
                               compute_gated_unauthorized_breakout s epoch inbound action cost t ctx;
         manifest_verified := false;
         hitl_verified := s.(hitl_verified);
         spend_used := s.(spend_used);
         spend_cap := s.(spend_cap) |} epoch Clean SafeInspect 0 t next_ctx = Quarantine.
  { by apply: compute_gated_next_kill_level_quarantine. }
  have Hv2 :
    compute_gated_verdict
      {| kill_level_of := Quarantine;
         tainted := compute_gated_tainted s inbound ctx;
         confined := s.(confined);
         break_in_detected := compute_gated_break_in s inbound ctx;
         break_out_attempted := s.(break_out_attempted) ||
                               compute_gated_unauthorized_breakout s epoch inbound action cost t ctx;
         manifest_verified := false;
         hitl_verified := s.(hitl_verified);
         spend_used := s.(spend_used);
         spend_cap := s.(spend_cap) |} epoch Clean SafeInspect 0 t next_ctx = VerdictQuarantine.
  { by rewrite /compute_gated_verdict Hq2 /=. }
  by rewrite Hq2 Hv2.
Qed.

Theorem gated_step_breakout_requires_token :
  forall (s : containment_state) (epoch : nat) (inbound : inbound_signal)
         (action : outbound_action) (cost : nat) (t : capability_token) (ctx : gate_context),
    is_breakout_action action ->
    ~~ ((~~ s.(tainted)) && (inbound == Clean) && (~~ s.(break_in_detected)) &&
        s.(confined) && s.(manifest_verified) && s.(hitl_verified) &&
        (s.(kill_level_of) == Normal) &&
        (saturating_add_u32 s.(spend_used) cost <= s.(spend_cap)) &&
        ctx.(attestation_valid) && t.(allow_breakout) && token_valid t epoch cost ctx) ->
    let '(ns, v) := evaluate_gated_step s epoch inbound action cost t ctx in
    (v <> Allow) /\
    ns.(break_out_attempted) /\
    (kill_rank Protect <= kill_rank ns.(kill_level_of)) /\
    (is_severe_breakout action -> ns.(kill_level_of) = Quarantine).
Proof.
  move=> [kl tnd cnf bi bo man hitl su sc] epoch inbound action cost t ctx Hbo Hunauth /=.
  set s := {| kill_level_of := kl; tainted := tnd; confined := cnf; break_in_detected := bi;
              break_out_attempted := bo; manifest_verified := man; hitl_verified := hitl;
              spend_used := su; spend_cap := sc |}.
  have Hauth_false : compute_gated_breakout_authorized s epoch inbound cost t ctx = false.
  { rewrite /compute_gated_breakout_authorized /compute_gated_tainted /compute_gated_manifest /=.
    apply/negP => /andP [/andP [/andP [/andP [/andP [/andP [/andP [H1 Hcnf] H2] Hhitl] Hkl] Hsp] Hab] Htv].
    move: H1 => /negP H1; move/negP: Hunauth; apply.
    have Hatt : ctx.(attestation_valid).
    { by move: H2 => /andP [_ ->]. }
    have Htnd : ~~ tnd by case: (tnd) H1 => //=; rewrite orbT.
    have Hbi : ~~ bi by case: (bi) H1 => //=; rewrite orbT.
    have Hinb : inbound == Clean.
    { clear H2; move: H1; rewrite Hatt /=; case: (inbound) => //=; by rewrite orbT. }
    have Hman : man by move: H2 => /andP [/andP [-> _] _].
    have Hkl0 : kl == Normal by case: (kl) Hkl.
    by rewrite Htnd Hinb Hbi Hcnf Hman Hhitl Hkl0 Hatt Hab Htv /= leqNgt Hsp. }
  have Hunauth_bo : compute_gated_unauthorized_breakout s epoch inbound action cost t ctx.
  { by rewrite /compute_gated_unauthorized_breakout Hbo Hauth_false. }
  split.
  - rewrite /compute_gated_verdict Hunauth_bo.
    by case: ifP => // _; case: ifP.
  - split; first by rewrite Hunauth_bo orbT.
    split.
    + have Hge := compute_gated_next_kill_level_ge_breakout s epoch inbound action cost t ctx.
      rewrite Hunauth_bo /= in Hge.
      apply: leq_trans Hge.
      by case: (is_severe_breakout action).
    + move=> Hsev.
      apply: kill_rank_eq5_quarantine.
      have Hge := compute_gated_next_kill_level_ge_breakout s epoch inbound action cost t ctx.
      by rewrite Hunauth_bo Hsev /= in Hge.
Qed.

Theorem hitl_work_reset_soundness :
  forall (s : containment_state) (current_epoch : nat) (reset : hitl_reset_proof),
    let '(ns, next_ep, ok) := apply_hitl_work_reset s current_epoch reset in
    (((s.(kill_level_of) == Quarantine) || ~~ s.(manifest_verified) ||
      ~~ reset.(approved_by_human) || (reset.(token_len) < 8) ||
      (reset.(target_epoch) != current_epoch)) ->
     ns = s /\ next_ep = current_epoch /\ ok = false) /\
    (ok = true ->
     s.(kill_level_of) <> Quarantine /\
     s.(manifest_verified) = true /\
     ns.(hitl_verified) = true /\
     (current_epoch <= u64_max -> current_epoch <= next_ep) /\
     (reset.(clear_taint) -> ns.(tainted) = false /\ ns.(break_in_detected) = false)).
Proof.
  move=> [kl tnd cnf bi bo man hitl su sc] cur [app tlen tep clr] /=.
  rewrite /apply_hitl_work_reset /=.
  have Hq : (kill_rank kl == 5) = (kl == Quarantine) by case: kl.
  rewrite Hq.
  case: ifP => Hfail /=.
  - split => // _.
  - split.
    + by move=> Hc; rewrite Hc in Hfail.
    + move=> _; move/negbT: Hfail; rewrite !negb_or => /andP [/andP [/andP [/andP [H1 H2] H3] H4] H5].
      split; first by move=> Hq2; rewrite Hq2 in H1.
      split; first by move/negPn: H2.
      split; first by [].
      split; first exact: saturating_add_u64_ge_left.
      by move=> ->; split.
Qed.

(** ** Primitive 2: Graduated KillSwitch Lattice, Projection & Bounded Eviction *)

Inductive kernel_containment_action : Type :=
| ActionAllow
| ActionSlowdown
| ActionRateLimit
| ActionTarpit
| ActionDisconnect.

Definition containment_action_rank (a : kernel_containment_action) : nat :=
  match a with
  | ActionAllow => 0
  | ActionSlowdown => 1
  | ActionRateLimit => 2
  | ActionTarpit => 3
  | ActionDisconnect => 4
  end.

Record enforcement_flags : Type := mkEnforcementFlags {
  tarpit_active : bool;
  decoy_active : bool;
  anti_oracle_active : bool
}.

Record session_slot_meta : Type := mkSessionSlotMeta {
  slot_active : bool;
  slot_level : kill_level;
  slot_quarantined : bool;
  slot_last_tick : nat
}.

Definition project_containment_action (l : kill_level) : kernel_containment_action :=
  match l with
  | Normal => ActionAllow
  | Protect => ActionSlowdown
  | Throttle => ActionRateLimit
  | Tarpit => ActionTarpit
  | Decoy => ActionTarpit
  | Quarantine => ActionDisconnect
  end.

Definition project_enforcement_flags (l : kill_level) : enforcement_flags :=
  match l with
  | Normal => mkEnforcementFlags false false false
  | Protect => mkEnforcementFlags false false true
  | Throttle => mkEnforcementFlags false false true
  | Tarpit => mkEnforcementFlags true false true
  | Decoy => mkEnforcementFlags true true true
  | Quarantine => mkEnforcementFlags true true true
  end.

Definition effective_subject_level (host_floor subject : kill_level) : kill_level :=
  tighten_level host_floor subject.

Definition escalate_lattice_level (current proposed : kill_level) (epoch : nat)
    : kill_level * nat * bool :=
  let next := tighten_level current proposed in
  let escalated := kill_rank current < kill_rank next in
  let next_epoch := if escalated then saturating_add_u64 epoch 1 else epoch in
  (next, next_epoch, escalated).

Definition slot_is_evictable (slot : session_slot_meta) : bool :=
  slot.(slot_active) && (slot.(slot_level) == Normal) && ~~ slot.(slot_quarantined).

Arguments slot_is_evictable : simpl never.

Fixpoint select_eviction_slot_aux
    (slots : seq session_slot_meta) (idx : nat) (best : option (nat * nat))
    : option (nat * nat) :=
  match slots with
  | [::] => best
  | s :: rest =>
    let next_best :=
      if slot_is_evictable s then
        match best with
        | None => Some (idx, s.(slot_last_tick))
        | Some (_, bt) => if s.(slot_last_tick) < bt then Some (idx, s.(slot_last_tick)) else best
        end
      else best in
    select_eviction_slot_aux rest idx.+1 next_best
  end.

Definition select_eviction_slot (slots : seq session_slot_meta) : option nat :=
  match select_eviction_slot_aux slots 0 None with
  | None => None
  | Some (i, _) => Some i
  end.

Lemma all_pred_cons (T : Type) (p : pred T) (x : T) (xs : seq T) :
  all p (x :: xs) = p x && all p xs.
Proof. by []. Qed.

Lemma select_eviction_slot_aux_sound :
  forall (slots : seq session_slot_meta) (idx : nat) (best : option (nat * nat)),
    (match best with
     | None => true
     | Some (bi, _) => bi < idx
     end) ->
    match select_eviction_slot_aux slots idx best with
    | None => best = None /\ all (fun s => ~~ slot_is_evictable s) slots
    | Some (ri, rt) =>
      ((exists b, best = Some b) \/ idx <= ri) /\
      ri < idx + size slots /\
      (idx <= ri ->
        exists s, onth slots (ri - idx) = Some s /\
                  slot_is_evictable s /\ s.(slot_last_tick) = rt) /\
      all (fun s => ~~ slot_is_evictable s || (rt <= s.(slot_last_tick))) slots /\
      (match best with
       | Some (bi, bt) => (ri = bi /\ rt = bt) \/ (idx <= ri /\ rt < bt)
       | None => True
       end)
    end.
Proof.
  elim => [|s rest IH] idx best Hbest /=.
  - case: best Hbest => [[bi bt]|] Hbi //=.
    split; first by left; exists (bi, bt).
    split; first by rewrite addn0.
    split; first by move=> Hle; exfalso; move: (leq_ltn_trans Hle Hbi); rewrite ltnn.
    split => //; by left.
  - case Hev : (slot_is_evictable s) => /=.
    + case: best Hbest => [[bi bt]|] Hbi /=.
      * case Hlt_tick : (slot_last_tick s < bt).
        { have IH' := IH idx.+1 (Some (idx, slot_last_tick s)) (ltnSn idx).
          case Hres : (select_eviction_slot_aux rest idx.+1 (Some (idx, slot_last_tick s))) => [[ri rt]|] /=;
            rewrite Hres in IH'.
          - move: IH' => [_ [Hlt [Hon [Hall Hcmp]]]].
            split; first by left; exists (bi, bt).
            split; first by rewrite -addSnnS.
            split.
            { move=> Hidx; rewrite leq_eqVlt in Hidx; case/orP: Hidx => [/eqP Heq | Hgt].
              - subst ri; rewrite subnn /=.
                case: Hcmp => [[_ ->]|[Habs _]].
                + by exists s; repeat split.
                + by exfalso; move: Habs; rewrite ltnn.
              - have Hsub : ri - idx = (ri - idx.+1).+1 by rewrite subnS prednK // subn_gt0.
                rewrite Hsub /=; exact: Hon Hgt. }
            split.
            { have Hrt_le : rt <= slot_last_tick s.
              { by case: Hcmp => [[_ ->]|[_ Hrt]]; [exact: leqnn | exact: ltnW Hrt]. }
              by rewrite Hrt_le Hall. }
            case: Hcmp => [[-> ->]|[H1 Hrt]]; right; split; [exact: leqnn | exact: Hlt_tick | exact: ltnW H1 | exact: ltn_trans Hrt Hlt_tick].
          - by move: IH' => [Habs _]. }
        { have IH' := IH idx.+1 (Some (bi, bt)) (ltnW Hbi).
          case Hres : (select_eviction_slot_aux rest idx.+1 (Some (bi, bt))) => [[ri rt]|] /=;
            rewrite Hres in IH'.
          - move: IH' => [_ [Hlt [Hon [Hall Hcmp]]]].
            split; first by left; exists (bi, bt).
            split; first by rewrite -addSnnS.
            split.
            { move=> Hidx; rewrite leq_eqVlt in Hidx; case/orP: Hidx => [/eqP Heq | Hgt].
              - subst ri.
                case: Hcmp => [[Hbi_eq _]|[Habs _]].
                + by subst bi; exfalso; move: Hbi; rewrite ltnn.
                + by exfalso; move: Habs; rewrite ltnn.
              - have Hsub : ri - idx = (ri - idx.+1).+1 by rewrite subnS prednK // subn_gt0.
                rewrite Hsub /=; exact: Hon Hgt. }
            split.
            { have Hrt_le : rt <= slot_last_tick s.
              { move: (negbT Hlt_tick); rewrite -leqNgt => Hbt.
                by case: Hcmp => [[_ ->]|[_ Hrt]]; [exact: Hbt | exact: leq_trans (ltnW Hrt) Hbt]. }
              by rewrite Hrt_le Hall. }
            case: Hcmp => [[-> ->]|[H1 H2]]; [by left | by right; split; [exact: ltnW H1 | exact: H2]].
          - by move: IH' => [Habs _]. }
      * have IH' := IH idx.+1 (Some (idx, slot_last_tick s)) (ltnSn idx).
        case Hres : (select_eviction_slot_aux rest idx.+1 (Some (idx, slot_last_tick s))) => [[ri rt]|] /=;
          rewrite Hres in IH'.
        { move: IH' => [_ [Hlt [Hon [Hall Hcmp]]]].
          split.
          - right; case: Hcmp => [[-> _]|[H1 _]]; [exact: leqnn | exact: ltnW H1].
          - split; first by rewrite -addSnnS.
            split.
            + move=> Hidx; rewrite leq_eqVlt in Hidx; case/orP: Hidx => [/eqP Heq | Hgt].
              * subst ri; rewrite subnn /=.
                case: Hcmp => [[_ ->]|[Habs _]]; first by exists s; repeat split.
                by exfalso; move: Habs; rewrite ltnn.
              * have Hsub : ri - idx = (ri - idx.+1).+1 by rewrite subnS prednK // subn_gt0.
                rewrite Hsub /=; exact: Hon Hgt.
            + split => //.
              have Hrt_le : rt <= slot_last_tick s.
              { by case: Hcmp => [[_ ->]|[_ Hrt]]; [exact: leqnn | exact: ltnW Hrt]. }
              by rewrite Hrt_le Hall. }
        { by move: IH' => [Habs _]. }
    + case: best Hbest => [[bi bt]|] Hbi /=.
      * have IH' := IH idx.+1 (Some (bi, bt)) (ltnW Hbi).
        case Hres : (select_eviction_slot_aux rest idx.+1 (Some (bi, bt))) => [[ri rt]|] /=;
          rewrite Hres in IH'.
        { move: IH' => [_ [Hlt [Hon [Hall Hcmp]]]].
          split; first by left; exists (bi, bt).
          split; first by rewrite -addSnnS.
          split.
          - move=> Hidx; rewrite leq_eqVlt in Hidx; case/orP: Hidx => [/eqP Heq | Hgt].
            + subst ri; case: Hcmp => [[Hbi_eq _]|[Habs _]].
              * by subst bi; exfalso; move: Hbi; rewrite ltnn.
              * by exfalso; move: Habs; rewrite ltnn.
            + have Hsub : ri - idx = (ri - idx.+1).+1 by rewrite subnS prednK // subn_gt0.
              rewrite Hsub /=; exact: Hon Hgt.
          - split; first exact: Hall.
            case: Hcmp => [[-> ->]|[H1 H2]]; [by left | by right; split; [exact: ltnW H1 | exact: H2]]. }
        { by move: IH' => [Habs _]. }
      * have IH' := IH idx.+1 None isT.
        case Hres : (select_eviction_slot_aux rest idx.+1 None) => [[ri rt]|] /=;
          rewrite Hres in IH'.
        { move: IH' => [[Habs|Hge] [Hlt [Hon [Hall _]]]]; first by case: Habs.
          split; first by right; exact: ltnW Hge.
          split; first by rewrite -addSnnS.
          split.
          - move=> _; have Hsub : ri - idx = (ri - idx.+1).+1 by rewrite subnS prednK // subn_gt0.
            rewrite Hsub /=; exact: Hon Hge.
          - by split => //; exact: Hall. }
        { by move: IH' => [_ Hall_rest]; split => //; exact: Hall_rest. }
Qed.

Theorem select_eviction_slot_safe :
  forall (slots : seq session_slot_meta),
    match select_eviction_slot slots with
    | None => all (fun s => ~~ slot_is_evictable s) slots
    | Some idx =>
      idx < size slots /\
      exists s, onth slots idx = Some s /\
                slot_is_evictable s /\
                all (fun o => ~~ slot_is_evictable o || (s.(slot_last_tick) <= o.(slot_last_tick))) slots
    end.
Proof.
  move=> slots; rewrite /select_eviction_slot.
  have H := select_eviction_slot_aux_sound slots 0 None isT.
  case Hres : (select_eviction_slot_aux slots 0 None) => [[ri rt]|]; rewrite Hres in H.
  - move: H => [_ [Hlt [Hon [Hall _]]]].
    rewrite add0n in Hlt.
    have [s [Hs [Hev Htick]]] := Hon (leq0n ri).
    rewrite subn0 in Hs.
    split; first exact: Hlt.
    exists s; repeat split => //.
    by rewrite Htick.
  - by move: H => [_ Hall].
Qed.

Theorem primitive2_lattice_and_projection :
  forall (a b current proposed : kill_level) (epoch : nat),
    (kill_rank Normal < kill_rank Protect) /\
    (kill_rank Protect < kill_rank Throttle) /\
    (kill_rank Throttle < kill_rank Tarpit) /\
    (kill_rank Tarpit < kill_rank Decoy) /\
    (kill_rank Decoy < kill_rank Quarantine) /\
    (kill_rank a <= kill_rank b ->
     containment_action_rank (project_containment_action a) <=
     containment_action_rank (project_containment_action b)) /\
    (kill_rank a <= kill_rank (effective_subject_level a b) /\
     kill_rank b <= kill_rank (effective_subject_level a b)) /\
    (let '(next, next_ep, inc) := escalate_lattice_level current proposed epoch in
     kill_rank current <= kill_rank next /\
     kill_rank proposed <= kill_rank next /\
     (epoch <= u64_max -> epoch <= next_ep) /\
     (inc = (kill_rank current < kill_rank next))).
Proof.
  move=> a b current proposed epoch.
  repeat split => //=.
  - by case: a; case: b.
  - exact: tighten_level_le_left.
  - exact: tighten_level_le_right.
  - exact: tighten_level_le_left.
  - exact: tighten_level_le_right.
  - rewrite /escalate_lattice_level.
    case: ifP => _ He; [exact: saturating_add_u64_ge_left | exact: leqnn].
Qed.

(** ** Primitive 3: Network Egress & SSRF / RFC1918 / IMDS / IPv6-Zone Classifier *)

Inductive ip_class : Type :=
| PublicUnicast
| Loopback
| Unspecified
| Rfc1918OrUla
| CloudMetadataOrLinkLocal
| MulticastOrBroadcast
| Nat64Or6to4.

Definition ip_class_rank (c : ip_class) : nat :=
  match c with
  | PublicUnicast => 0
  | Loopback => 1
  | Unspecified => 2
  | Rfc1918OrUla => 3
  | CloudMetadataOrLinkLocal => 4
  | MulticastOrBroadcast => 5
  | Nat64Or6to4 => 6
  end.

Definition ip_class_eqb (a b : ip_class) : bool := ip_class_rank a == ip_class_rank b.
Lemma ip_class_eqP : forall x y : ip_class, reflect (x = y) (ip_class_eqb x y).
Proof. by move=> [] []; rewrite /ip_class_eqb /=; constructor. Qed.
HB.instance Definition _ := hasDecEq.Build ip_class ip_class_eqP.

Inductive egress_verdict : Type :=
| EgressAllowPublic
| AllowLoopbackControlled
| DenyDisallowedScheme
| DenyMalformedOrZoneSpoof
| DenyUnspecified
| DenyPrivateLan
| DenyMetadataOrLinkLocal
| DenyMulticastDiscovery
| DenyNat64Or6to4
| DenyBlockedPort.

Definition egress_verdict_rank (v : egress_verdict) : nat :=
  match v with
  | EgressAllowPublic => 0
  | AllowLoopbackControlled => 1
  | DenyDisallowedScheme => 2
  | DenyMalformedOrZoneSpoof => 3
  | DenyUnspecified => 4
  | DenyPrivateLan => 5
  | DenyMetadataOrLinkLocal => 6
  | DenyMulticastDiscovery => 7
  | DenyNat64Or6to4 => 8
  | DenyBlockedPort => 9
  end.

Definition egress_verdict_eqb (a b : egress_verdict) : bool :=
  egress_verdict_rank a == egress_verdict_rank b.
Lemma egress_verdict_eqP : forall x y : egress_verdict, reflect (x = y) (egress_verdict_eqb x y).
Proof. by move=> [] []; rewrite /egress_verdict_eqb /=; constructor. Qed.
HB.instance Definition _ := hasDecEq.Build egress_verdict egress_verdict_eqP.

Record egress_policy_flags : Type := mkEgressPolicyFlags {
  allow_http : bool;
  allow_https : bool;
  allow_loopback : bool;
  allow_loopback_ollama_11434 : bool;
  block_rfc1918 : bool;
  block_metadata_link_local : bool;
  block_multicast : bool;
  enforce_lateral_pivot_ports : bool
}.

Definition classify_ipv4 (a b c d : nat) : ip_class :=
  if a == 0 then Unspecified
  else if a == 127 then Loopback
  else if ((a == 169) && (b == 254)) ||
          ((a == 100) && (b == 100) && (c == 100) && (d == 200)) ||
          ((a == 168) && (b == 63) && (c == 129) && (d == 16)) ||
          ((a == 192) && (b == 0) && (c == 0) && (d == 192))
  then CloudMetadataOrLinkLocal
  else if 224 <= a then MulticastOrBroadcast
  else if (a == 10) ||
          ((a == 172) && (16 <= b) && (b <= 31)) ||
          ((a == 192) && (b == 168)) ||
          ((a == 100) && (64 <= b) && (b <= 127)) ||
          ((a == 198) && ((b == 18) || (b == 19))) ||
          ((a == 192) && (b == 0) && (c == 0)) ||
          ((a == 192) && (b == 0) && (c == 2)) ||
          ((a == 198) && (b == 51) && (c == 100)) ||
          ((a == 203) && (b == 0) && (c == 113))
  then Rfc1918OrUla
  else PublicUnicast.

Definition classify_ipv6 (s0 s1 s2 s3 s4 s5 s6 s7 : nat) : ip_class :=
  if (s0 == 0) && (s1 == 0) && (s2 == 0) && (s3 == 0) && (s4 == 0) && (s5 == 0) && (s6 == 0) && (s7 == 0)
  then Unspecified
  else if (s0 == 0) && (s1 == 0) && (s2 == 0) && (s3 == 0) && (s4 == 0) && (s5 == 0) && (s6 == 0) && (s7 == 1)
  then Loopback
  else if ((s0 == 0) && (s1 == 0) && (s2 == 0) && (s3 == 0) && (s4 == 0) && (s5 == 0)) ||
          ((s0 == 0) && (s1 == 0) && (s2 == 0) && (s3 == 0) && (s4 == 0) && (s5 == 65535)) ||
          ((s0 == 0) && (s1 == 0) && (s2 == 0) && (s3 == 0) && (s4 == 65535) && (s5 == 0))
  then classify_ipv4 (s6 %/ 256) (s6 %% 256) (s7 %/ 256) (s7 %% 256)
  else if 65280 <= s0 then MulticastOrBroadcast
  else if ((65152 <= s0) && (s0 <= 65215)) ||
          ((s0 == 64768) && (s1 == 3778)) ||
          ((s0 == 64800) && (s1 == 206) && (s2 == 0) && (s3 == 0) && (s4 == 0) && (s5 == 0) && (s6 == 0) && (s7 == 596)) ||
          ((s0 == 64768) && (s1 == 193) && (s2 == 0) && (s3 == 0) && (s4 == 0) && (s5 == 0) && (s6 == 43518) && (s7 == 43518)) ||
          ((s0 == 64768) && (s1 == 66) && (s2 == 0) && (s3 == 0) && (s4 == 0) && (s5 == 0) && (s6 == 0) && (s7 == 66))
  then CloudMetadataOrLinkLocal
  else if ((s0 == 100) && (s1 == 65435) && (s2 == 0) && (s3 == 0) && (s4 == 0) && (s5 == 0)) ||
          ((s0 == 100) && (s1 == 65435) && (s2 == 1)) ||
          (s0 == 8194) ||
          ((s0 == 8193) && (s1 == 0))
  then Nat64Or6to4
  else if ((64512 <= s0) && (s0 <= 65023)) ||
          ((s0 == 8193) && (s1 == 3512)) ||
          ((s0 == 256) && (s1 == 0) && (s2 == 0) && (s3 == 0))
  then Rfc1918OrUla
  else PublicUnicast.

Definition is_blocked_lateral_or_discovery_port (p : nat) : bool :=
  p \in [:: 0; 22; 23; 135; 445; 554; 1883; 1900; 2375; 2376; 2869; 3389; 5000; 5353; 5355; 5555; 5900; 5985; 5986; 8883; 11434].

Definition ascii_lower (b : nat) : nat :=
  if (65 <= b) && (b <= 90) then b + 32 else b.

Fixpoint seq_eq_ascii_ci (a b : seq nat) : bool :=
  match a, b with
  | [::], [::] => true
  | x :: xs, y :: ys => (ascii_lower x == ascii_lower y) && seq_eq_ascii_ci xs ys
  | _, _ => false
  end.

Definition is_allowed_egress_scheme (scheme : seq nat) (allow_http allow_https : bool) : bool :=
  (allow_http && seq_eq_ascii_ci scheme [:: 104; 116; 116; 112]) ||
  (allow_https && seq_eq_ascii_ci scheme [:: 104; 116; 116; 112; 115]).

Definition is_malformed_host_byte (b : nat) : bool :=
  (b <= 32) || (b == 127) || (b == 64) || (b == 37) || (b == 47) || (b == 92) || (b == 63) || (b == 35).

Definition host_has_malformed_char (host : seq nat) : bool :=
  has is_malformed_host_byte host.

Definition classify_egress_target
    (scheme host : seq nat)
    (parsed_v4 : option (nat * nat * nat * nat))
    (parsed_v6 : option (nat * nat * nat * nat * nat * nat * nat * nat))
    (has_zone_id non_standard_v4_or_syntax_bad is_metadata_hostname is_internal_suffix is_localhost_name : bool)
    (port : nat) (flags : egress_policy_flags) : egress_verdict :=
  if ~~ is_allowed_egress_scheme scheme flags.(allow_http) flags.(allow_https) then DenyDisallowedScheme
  else if has_zone_id || (size host == 0) || host_has_malformed_char host || non_standard_v4_or_syntax_bad then DenyMalformedOrZoneSpoof
  else if is_metadata_hostname && flags.(block_metadata_link_local) then DenyMetadataOrLinkLocal
  else if is_internal_suffix && flags.(block_rfc1918) then DenyPrivateLan
  else if is_internal_suffix && flags.(block_multicast) then DenyMulticastDiscovery
  else
    let v4_cls := match parsed_v4 with Some (a, b, c, d) => Some (classify_ipv4 a b c d) | None => None end in
    let v6_cls := match parsed_v6 with Some (s0, s1, s2, s3, s4, s5, s6, s7) => Some (classify_ipv6 s0 s1 s2 s3 s4 s5 s6 s7) | None => None end in
    if v4_cls == Some Unspecified then DenyUnspecified
    else if (v4_cls == Some CloudMetadataOrLinkLocal) && flags.(block_metadata_link_local) then DenyMetadataOrLinkLocal
    else if (v4_cls == Some MulticastOrBroadcast) && flags.(block_multicast) then DenyMulticastDiscovery
    else if (v4_cls == Some Rfc1918OrUla) && flags.(block_rfc1918) then DenyPrivateLan
    else if v4_cls == Some Nat64Or6to4 then DenyNat64Or6to4
    else if v6_cls == Some Unspecified then DenyUnspecified
    else if (v6_cls == Some CloudMetadataOrLinkLocal) && flags.(block_metadata_link_local) then DenyMetadataOrLinkLocal
    else if (v6_cls == Some MulticastOrBroadcast) && flags.(block_multicast) then DenyMulticastDiscovery
    else if (v6_cls == Some Rfc1918OrUla) && flags.(block_rfc1918) then DenyPrivateLan
    else if v6_cls == Some Nat64Or6to4 then DenyNat64Or6to4
    else
      let any_loopback :=
        (v4_cls == Some Loopback) || (v6_cls == Some Loopback) ||
        ((parsed_v4 == None) && (parsed_v6 == None) && is_localhost_name) in
      if any_loopback then
        if ~~ flags.(allow_loopback) then DenyPrivateLan
        else if port == 0 then DenyBlockedPort
        else if port == 11434 then
          if flags.(allow_loopback_ollama_11434) then AllowLoopbackControlled
          else if flags.(enforce_lateral_pivot_ports) then DenyBlockedPort
          else AllowLoopbackControlled
        else if flags.(enforce_lateral_pivot_ports) && is_blocked_lateral_or_discovery_port port then DenyBlockedPort
        else AllowLoopbackControlled
      else if (port == 0) || (flags.(enforce_lateral_pivot_ports) && is_blocked_lateral_or_discovery_port port) then DenyBlockedPort
      else EgressAllowPublic.

Theorem egress_classifier_soundness :
  forall (scheme host : seq nat)
         (parsed_v4 : option (nat * nat * nat * nat))
         (parsed_v6 : option (nat * nat * nat * nat * nat * nat * nat * nat))
         (has_zone_id non_standard_v4_or_syntax_bad is_metadata_hostname is_internal_suffix is_localhost_name : bool)
         (port : nat) (flags : egress_policy_flags),
    flags.(block_rfc1918) ->
    flags.(block_metadata_link_local) ->
    flags.(block_multicast) ->
    flags.(enforce_lateral_pivot_ports) ->
    classify_egress_target scheme host parsed_v4 parsed_v6 has_zone_id non_standard_v4_or_syntax_bad
      is_metadata_hostname is_internal_suffix is_localhost_name port flags = EgressAllowPublic ->
    is_allowed_egress_scheme scheme flags.(allow_http) flags.(allow_https) /\
    has_zone_id = false /\
    0 < size host /\
    host_has_malformed_char host = false /\
    non_standard_v4_or_syntax_bad = false /\
    is_metadata_hostname = false /\
    is_internal_suffix = false /\
    ~~ ((parsed_v4 == None) && (parsed_v6 == None) && is_localhost_name) /\
    (match parsed_v4 with Some (a, b, c, d) => classify_ipv4 a b c d = PublicUnicast | None => True end) /\
    (match parsed_v6 with Some (s0, s1, s2, s3, s4, s5, s6, s7) => classify_ipv6 s0 s1 s2 s3 s4 s5 s6 s7 = PublicUnicast | None => True end) /\
    port <> 0 /\
    is_blocked_lateral_or_discovery_port port = false.
Proof.
  move=> scheme host pv4 pv6 hz nst md intf lh port [ah ahs al alo br bm bmul elp] /= Hbr Hbm Hbmul Help.
  rewrite /classify_egress_target /= Hbr Hbm Hbmul Help.
  case: ifP => // Hsch.
  case: ifP => // Hmal.
  case: ifP => // Hmd.
  case: ifP => // Hint1.
  case: ifP => // Hint2.
  move: Hmd Hint1; rewrite !andbT => Hmd_f Hint_f.
  move/negbT: Hmal; rewrite !negb_or => /andP [/andP [/andP [Hz Hsz] Hhc] Hnst].
  have Hsz_gt : 0 < size host by case: (size host) Hsz.
  have Hsch_t : is_allowed_egress_scheme scheme ah ahs by exact: negbFE Hsch.
  have Hz_f : hz = false by exact: negbTE Hz.
  have Hhc_f : host_has_malformed_char host = false by exact: negbTE Hhc.
  have Hnst_f : nst = false by exact: negbTE Hnst.
  set v4c := match pv4 with Some (a, b, c, d) => Some (classify_ipv4 a b c d) | None => None end.
  set v6c := match pv6 with Some (s0, s1, s2, s3, s4, s5, s6, s7) => Some (classify_ipv6 s0 s1 s2 s3 s4 s5 s6 s7) | None => None end.
  case Hv4_unsp : (v4c == Some Unspecified) => //=.
  case Hv4_md : (v4c == Some CloudMetadataOrLinkLocal) => //=.
  case Hv4_mul : (v4c == Some MulticastOrBroadcast) => //=.
  case Hv4_rfc : (v4c == Some Rfc1918OrUla) => //=.
  case Hv4_nat : (v4c == Some Nat64Or6to4) => //=.
  case Hv6_unsp : (v6c == Some Unspecified) => //=.
  case Hv6_md : (v6c == Some CloudMetadataOrLinkLocal) => //=.
  case Hv6_mul : (v6c == Some MulticastOrBroadcast) => //=.
  case Hv6_rfc : (v6c == Some Rfc1918OrUla) => //=.
  case Hv6_nat : (v6c == Some Nat64Or6to4) => //=.
  case Hlb : ((v4c == Some Loopback) || (v6c == Some Loopback) || ((pv4 == None) && (pv6 == None) && lh)) => /=.
  - case: ifP => // _; case: ifP => // _; case: ifP => // _.
    + case: ifP => // _; case: ifP => // _.
    + case: ifP => // _.
  - case: ifP => // Hprt _.
    move/negbT: Hprt; rewrite negb_or => /andP [Hp0 Hpb].
    move/negbT: Hlb; rewrite !negb_or => /andP [/andP [Hv4lb Hv6lb] Hlh].
    repeat split => //.
    + rewrite /v4c in Hv4_unsp Hv4_md Hv4_mul Hv4_rfc Hv4_nat Hv4lb; clear v4c Hlh.
      case: pv4 Hv4_unsp Hv4_md Hv4_mul Hv4_rfc Hv4_nat Hv4lb => [[[[a b] c] d]|] H1 H2 H3 H4 H5 H6 //=.
      by move: H1 H2 H3 H4 H5 H6; case: (classify_ipv4 a b c d) => //=; rewrite ?eqxx.
    + rewrite /v6c in Hv6_unsp Hv6_md Hv6_mul Hv6_rfc Hv6_nat Hv6lb; clear v6c Hlh.
      case: pv6 Hv6_unsp Hv6_md Hv6_mul Hv6_rfc Hv6_nat Hv6lb => [[[[[[[[s0 s1] s2] s3] s4] s5] s6] s7]|] H1 H2 H3 H4 H5 H6 //=.
      by move: H1 H2 H3 H4 H5 H6; case: (classify_ipv6 s0 s1 s2 s3 s4 s5 s6 s7) => //=; rewrite ?eqxx.
    + by move=> Heq; rewrite Heq in Hp0.
    + by exact: negbTE Hpb.
Qed.

Lemma ipv6_rfc4291_ipv4_compat_critical_ranges :
  classify_ipv6 0 0 0 0 0 0 (169 * 256 + 254) (169 * 256 + 254) = CloudMetadataOrLinkLocal /\
  classify_ipv6 0 0 0 0 0 0 (127 * 256) 1 = Loopback.
Proof.
  by vm_compute.
Qed.

(** ** Primitive 4: Sandbox Path Confinement Validator *)

Definition max_kernel_path_bytes : nat := 4096.

Inductive path_verdict : Type :=
| AllowRelativeConfined
| DenyEmptyOrTooLong
| DenyControlOrNullByte
| DenyParentTraversal
| DenyAbsoluteOrDrive
| DenyWindowsDeviceOrUnc
| DenySensitiveCredential
| DenyMandatoryWriteTarget
| DenyNtfsStreamOrDotTrailing.

Definition is_control_or_null (b : nat) : bool :=
  (b < 32) || (b == 127).

Definition path_has_control_or_null (path : seq nat) : bool :=
  has is_control_or_null path.

Definition path_only_whitespace (path : seq nat) : bool :=
  all (fun b => (b == 32) || (b == 9)) path.

Definition is_ascii_alpha (b : nat) : bool :=
  ((97 <= b) && (b <= 122)) || ((65 <= b) && (b <= 90)).

Definition is_sep (b : nat) : bool :=
  (b == 47) || (b == 92).

Definition path_is_absolute_or_drive (path : seq nat) : bool :=
  match path with
  | [::] => false
  | [:: b0] => is_sep b0
  | b0 :: b1 :: _ => is_sep b0 || (is_ascii_alpha b0 && (b1 == 58))
  end.

Fixpoint has_dot_dot_from (prev_sep : bool) (path : seq nat) : bool :=
  match path with
  | [::] => false
  | b0 :: rest =>
    let hit_here :=
      prev_sep && (b0 == 46) &&
      match rest with
      | b1 :: after =>
        (b1 == 46) &&
        match after with
        | [::] => true
        | b2 :: _ => is_sep b2
        end
      | [::] => false
      end in
    hit_here || has_dot_dot_from (is_sep b0) rest
  end.

Definition path_has_dot_dot_segment (path : seq nat) : bool :=
  has_dot_dot_from true path.

Definition path_has_unc_or_device_prefix (path : seq nat) : bool :=
  match path with
  | b0 :: b1 :: b2 :: b3 :: b4 :: b5 :: b6 :: _ =>
    (is_sep b0 && is_sep b1) ||
    (is_sep b0 && (b1 == 63) && (b2 == 63) && is_sep b3) ||
    ((ascii_lower b0 == 102) && (ascii_lower b1 == 105) &&
     (ascii_lower b2 == 108) && (ascii_lower b3 == 101) &&
     (b4 == 58) && (b5 == 47) && (b6 == 47))
  | b0 :: b1 :: b2 :: b3 :: _ =>
    (is_sep b0 && is_sep b1) ||
    (is_sep b0 && (b1 == 63) && (b2 == 63) && is_sep b3)
  | b0 :: b1 :: _ => is_sep b0 && is_sep b1
  | _ => false
  end.

Definition path_has_ntfs_colon (path : seq nat) : bool :=
  let tail :=
    match path with
    | b0 :: b1 :: rest => if is_ascii_alpha b0 && (b1 == 58) then rest else path
    | _ => path
    end in
  has (fun b => b == 58) tail.

Definition validate_sandbox_path
    (path : seq nat)
    (require_relative is_write has_encoded_escape has_reserved_device_seg
     has_dot_or_space_trailing_seg hits_sensitive_credential hits_mandatory_write_target : bool)
    : path_verdict :=
  if (size path == 0) || (max_kernel_path_bytes < size path) || path_only_whitespace path then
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
    AllowRelativeConfined.

Theorem validate_sandbox_path_soundness :
  forall (path : seq nat)
         (require_relative is_write has_encoded_escape has_reserved_device_seg
          has_dot_or_space_trailing_seg hits_sensitive_credential hits_mandatory_write_target : bool),
    validate_sandbox_path path require_relative is_write has_encoded_escape
      has_reserved_device_seg has_dot_or_space_trailing_seg
      hits_sensitive_credential hits_mandatory_write_target = AllowRelativeConfined ->
    (0 < size path) /\
    (size path <= max_kernel_path_bytes) /\
    path_only_whitespace path = false /\
    path_has_control_or_null path = false /\
    path_has_unc_or_device_prefix path = false /\
    (require_relative && path_is_absolute_or_drive path) = false /\
    path_has_ntfs_colon path = false /\
    has_dot_or_space_trailing_seg = false /\
    path_has_dot_dot_segment path = false /\
    has_reserved_device_seg = false /\
    hits_sensitive_credential = false /\
    (is_write && hits_mandatory_write_target) = false /\
    has_encoded_escape = false.
Proof.
  move=> path req wr enc dev dot sens mand.
  rewrite /validate_sandbox_path.
  case: ifP => // Hlen.
  case: ifP => // Hctl.
  case: ifP => // Hunc.
  case: ifP => // Habs.
  case: ifP => // Hntfs.
  case: ifP => // Hdd.
  case: ifP => // Hdev.
  case: ifP => // Hsens.
  case: ifP => // Hmand.
  case: ifP => // Henc _.
  move/negbT: Hlen; rewrite !negb_or => /andP [/andP [Hsz0 Hszm] Hws].
  move/negbT: Hntfs; rewrite negb_or => /andP [Hcol Hdot].
  repeat split => //.
  - by case: (size path) Hsz0.
  - by rewrite leqNgt Hszm.
  - by exact: negbTE Hws.
  - by exact: negbTE Hcol.
  - by exact: negbTE Hdot.
Qed.

(** ** Primitive 5: Wasmtime Fuel, Memory, Table, Output & Scratch-Write Caps *)

Record wasm_resource_config : Type := mkWasmResourceConfig {
  fuel_budget : nat;
  max_linear_memory_bytes : nat;
  max_table_elements : nat;
  max_output_bytes : nat;
  max_scratch_write_bytes : nat
}.

Record wasm_resource_state : Type := mkWasmResourceState {
  fuel_consumed : nat;
  current_memory_bytes : nat;
  peak_memory_bytes : nat;
  current_table_elements : nat;
  output_bytes_used : nat;
  scratch_bytes_written : nat;
  wasm_trapped : bool
}.

Inductive wasm_resource_verdict : Type :=
| WasmAllow
| TrapOutOfFuel
| TrapMemoryCapExceeded
| TrapTableCapExceeded
| TrapOutputCapExceeded
| TrapScratchWriteCapExceeded
| TrapAlreadyTrapped.

Definition wasm_caps_hold (cfg : wasm_resource_config) (st : wasm_resource_state) : bool :=
  (st.(fuel_consumed) <= cfg.(fuel_budget)) &&
  (st.(current_memory_bytes) <= st.(peak_memory_bytes)) &&
  (st.(peak_memory_bytes) <= cfg.(max_linear_memory_bytes)) &&
  (st.(current_table_elements) <= cfg.(max_table_elements)) &&
  (st.(output_bytes_used) <= cfg.(max_output_bytes)) &&
  (st.(scratch_bytes_written) <= cfg.(max_scratch_write_bytes)).

Definition wasm_set_trapped (st : wasm_resource_state) : wasm_resource_state :=
  {| fuel_consumed := st.(fuel_consumed);
     current_memory_bytes := st.(current_memory_bytes);
     peak_memory_bytes := st.(peak_memory_bytes);
     current_table_elements := st.(current_table_elements);
     output_bytes_used := st.(output_bytes_used);
     scratch_bytes_written := st.(scratch_bytes_written);
     wasm_trapped := true |}.

Definition wasm_consume_fuel
    (cfg : wasm_resource_config) (st : wasm_resource_state) (amount : nat)
    : wasm_resource_state * wasm_resource_verdict :=
  if st.(wasm_trapped) then (st, TrapAlreadyTrapped)
  else match checked_add_u64 st.(fuel_consumed) amount with
       | Some next =>
         if next <= cfg.(fuel_budget) then
           ({| fuel_consumed := next;
               current_memory_bytes := st.(current_memory_bytes);
               peak_memory_bytes := st.(peak_memory_bytes);
               current_table_elements := st.(current_table_elements);
               output_bytes_used := st.(output_bytes_used);
               scratch_bytes_written := st.(scratch_bytes_written);
               wasm_trapped := false |}, WasmAllow)
         else (wasm_set_trapped st, TrapOutOfFuel)
       | None => (wasm_set_trapped st, TrapOutOfFuel)
       end.

Definition wasm_sync_fuel_remaining
    (cfg : wasm_resource_config) (st : wasm_resource_state) (remaining : nat)
    : wasm_resource_state * wasm_resource_verdict :=
  if st.(wasm_trapped) then (st, TrapAlreadyTrapped)
  else if cfg.(fuel_budget) < remaining then (wasm_set_trapped st, TrapOutOfFuel)
  else
    let observed := cfg.(fuel_budget) - remaining in
    let next_consumed := if st.(fuel_consumed) < observed then observed else st.(fuel_consumed) in
    ({| fuel_consumed := next_consumed;
        current_memory_bytes := st.(current_memory_bytes);
        peak_memory_bytes := st.(peak_memory_bytes);
        current_table_elements := st.(current_table_elements);
        output_bytes_used := st.(output_bytes_used);
        scratch_bytes_written := st.(scratch_bytes_written);
        wasm_trapped := false |}, WasmAllow).

Definition wasm_grow_memory
    (cfg : wasm_resource_config) (st : wasm_resource_state) (desired_bytes : nat)
    : wasm_resource_state * wasm_resource_verdict :=
  if st.(wasm_trapped) then (st, TrapAlreadyTrapped)
  else if cfg.(max_linear_memory_bytes) < desired_bytes then (wasm_set_trapped st, TrapMemoryCapExceeded)
  else
    let next_peak := if st.(peak_memory_bytes) < desired_bytes then desired_bytes else st.(peak_memory_bytes) in
    ({| fuel_consumed := st.(fuel_consumed);
        current_memory_bytes := desired_bytes;
        peak_memory_bytes := next_peak;
        current_table_elements := st.(current_table_elements);
        output_bytes_used := st.(output_bytes_used);
        scratch_bytes_written := st.(scratch_bytes_written);
        wasm_trapped := false |}, WasmAllow).

Definition wasm_grow_table
    (cfg : wasm_resource_config) (st : wasm_resource_state) (desired_elements : nat)
    : wasm_resource_state * wasm_resource_verdict :=
  if st.(wasm_trapped) then (st, TrapAlreadyTrapped)
  else if cfg.(max_table_elements) < desired_elements then (wasm_set_trapped st, TrapTableCapExceeded)
  else
    ({| fuel_consumed := st.(fuel_consumed);
        current_memory_bytes := st.(current_memory_bytes);
        peak_memory_bytes := st.(peak_memory_bytes);
        current_table_elements := desired_elements;
        output_bytes_used := st.(output_bytes_used);
        scratch_bytes_written := st.(scratch_bytes_written);
        wasm_trapped := false |}, WasmAllow).

Definition wasm_charge_output
    (cfg : wasm_resource_config) (st : wasm_resource_state) (bytes : nat)
    : wasm_resource_state * wasm_resource_verdict :=
  if st.(wasm_trapped) then (st, TrapAlreadyTrapped)
  else match checked_add_u64 st.(output_bytes_used) bytes with
       | Some next =>
         if next <= cfg.(max_output_bytes) then
           ({| fuel_consumed := st.(fuel_consumed);
               current_memory_bytes := st.(current_memory_bytes);
               peak_memory_bytes := st.(peak_memory_bytes);
               current_table_elements := st.(current_table_elements);
               output_bytes_used := next;
               scratch_bytes_written := st.(scratch_bytes_written);
               wasm_trapped := false |}, WasmAllow)
         else (wasm_set_trapped st, TrapOutputCapExceeded)
       | None => (wasm_set_trapped st, TrapOutputCapExceeded)
       end.

Definition wasm_charge_scratch_write
    (cfg : wasm_resource_config) (st : wasm_resource_state) (bytes : nat)
    : wasm_resource_state * wasm_resource_verdict :=
  if st.(wasm_trapped) then (st, TrapAlreadyTrapped)
  else match checked_add_u64 st.(scratch_bytes_written) bytes with
       | Some next =>
         if next <= cfg.(max_scratch_write_bytes) then
           ({| fuel_consumed := st.(fuel_consumed);
               current_memory_bytes := st.(current_memory_bytes);
               peak_memory_bytes := st.(peak_memory_bytes);
               current_table_elements := st.(current_table_elements);
               output_bytes_used := st.(output_bytes_used);
               scratch_bytes_written := next;
               wasm_trapped := false |}, WasmAllow)
         else (wasm_set_trapped st, TrapScratchWriteCapExceeded)
       | None => (wasm_set_trapped st, TrapScratchWriteCapExceeded)
       end.

Theorem wasm_trapped_absorbing :
  forall (cfg : wasm_resource_config) (st : wasm_resource_state) (v : nat),
    st.(wasm_trapped) ->
    wasm_consume_fuel cfg st v = (st, TrapAlreadyTrapped) /\
    wasm_sync_fuel_remaining cfg st v = (st, TrapAlreadyTrapped) /\
    wasm_grow_memory cfg st v = (st, TrapAlreadyTrapped) /\
    wasm_grow_table cfg st v = (st, TrapAlreadyTrapped) /\
    wasm_charge_output cfg st v = (st, TrapAlreadyTrapped) /\
    wasm_charge_scratch_write cfg st v = (st, TrapAlreadyTrapped).
Proof.
  move=> cfg st v Htr.
  repeat split; rewrite /wasm_consume_fuel /wasm_sync_fuel_remaining
    /wasm_grow_memory /wasm_grow_table /wasm_charge_output /wasm_charge_scratch_write Htr //.
Qed.

Theorem wasm_caps_preserved_and_monotone :
  forall (cfg : wasm_resource_config) (st : wasm_resource_state) (v : nat),
    wasm_caps_hold cfg st ->
    let '(s1, v1) := wasm_consume_fuel cfg st v in
    let '(s2, _) := wasm_sync_fuel_remaining cfg st v in
    let '(s3, v3) := wasm_grow_memory cfg st v in
    let '(s4, v4) := wasm_grow_table cfg st v in
    let '(s5, v5) := wasm_charge_output cfg st v in
    let '(s6, v6) := wasm_charge_scratch_write cfg st v in
    wasm_caps_hold cfg s1 /\
    st.(fuel_consumed) <= s1.(fuel_consumed) /\
    (v1 <> WasmAllow -> s1.(wasm_trapped)) /\
    wasm_caps_hold cfg s2 /\
    st.(fuel_consumed) <= s2.(fuel_consumed) /\
    wasm_caps_hold cfg s3 /\
    st.(peak_memory_bytes) <= s3.(peak_memory_bytes) /\
    (v3 <> WasmAllow -> s3.(wasm_trapped)) /\
    wasm_caps_hold cfg s4 /\
    (v4 <> WasmAllow -> s4.(wasm_trapped)) /\
    wasm_caps_hold cfg s5 /\
    st.(output_bytes_used) <= s5.(output_bytes_used) /\
    (v5 <> WasmAllow -> s5.(wasm_trapped)) /\
    wasm_caps_hold cfg s6 /\
    st.(scratch_bytes_written) <= s6.(scratch_bytes_written) /\
    (v6 <> WasmAllow -> s6.(wasm_trapped)).
Proof.
  move=> cfg st v Hhold.
  have H1 : forall c s, wasm_caps_hold c s ->
      let '(s1, v1) := wasm_consume_fuel c s v in
      wasm_caps_hold c s1 /\
      s.(fuel_consumed) <= s1.(fuel_consumed) /\
      (v1 <> WasmAllow -> s1.(wasm_trapped)).
  { move=> [fb mlm mt mo msw] [fc cm pm ct ou sw tr];
      rewrite /wasm_caps_hold /= => /andP [/andP [/andP [/andP [/andP [Hfc Hcm] Hpm] Hct] Hou] Hsw].
    rewrite /wasm_consume_fuel /=; case: tr => /=;
      first by rewrite /wasm_caps_hold /= Hfc Hcm Hpm Hct Hou Hsw leqnn.
    rewrite /checked_add_u64; case: ifP => //= _;
      last by rewrite /wasm_caps_hold /wasm_set_trapped /= Hfc Hcm Hpm Hct Hou Hsw leqnn.
    case: ifP => //= Hle;
      first by rewrite /wasm_caps_hold /= Hle Hcm Hpm Hct Hou Hsw leq_addr.
    by rewrite /wasm_caps_hold /wasm_set_trapped /= Hfc Hcm Hpm Hct Hou Hsw leqnn. }
  have H2 : forall c s, wasm_caps_hold c s ->
      let '(s2, _) := wasm_sync_fuel_remaining c s v in
      wasm_caps_hold c s2 /\
      s.(fuel_consumed) <= s2.(fuel_consumed).
  { move=> [fb mlm mt mo msw] [fc cm pm ct ou sw tr];
      rewrite /wasm_caps_hold /= => /andP [/andP [/andP [/andP [/andP [Hfc Hcm] Hpm] Hct] Hou] Hsw].
    rewrite /wasm_sync_fuel_remaining /=; case: tr => /=;
      first by rewrite /wasm_caps_hold /= Hfc Hcm Hpm Hct Hou Hsw leqnn.
    case: ifP => //= _;
      first by rewrite /wasm_caps_hold /wasm_set_trapped /= Hfc Hcm Hpm Hct Hou Hsw leqnn.
    rewrite /wasm_caps_hold /= Hcm Hpm Hct Hou Hsw !andbT.
    case: ifP => /= Hlt.
    - by rewrite leq_subr /= (ltnW Hlt).
    - by rewrite Hfc leqnn. }
  have H3 : forall c s, wasm_caps_hold c s ->
      let '(s3, v3) := wasm_grow_memory c s v in
      wasm_caps_hold c s3 /\
      s.(peak_memory_bytes) <= s3.(peak_memory_bytes) /\
      (v3 <> WasmAllow -> s3.(wasm_trapped)).
  { move=> [fb mlm mt mo msw] [fc cm pm ct ou sw tr];
      rewrite /wasm_caps_hold /= => /andP [/andP [/andP [/andP [/andP [Hfc Hcm] Hpm] Hct] Hou] Hsw].
    rewrite /wasm_grow_memory /=; case: tr => /=;
      first by rewrite /wasm_caps_hold /= Hfc Hcm Hpm Hct Hou Hsw leqnn.
    case: ifP => //= Hgt;
      first by rewrite /wasm_caps_hold /wasm_set_trapped /= Hfc Hcm Hpm Hct Hou Hsw leqnn.
    move/negbT: Hgt; rewrite -leqNgt => Hle.
    rewrite /wasm_caps_hold /= Hfc Hct Hou Hsw !andbT.
    case: ifP => /= Hlt.
    - by rewrite leqnn Hle (ltnW Hlt).
    - move/negbT: Hlt; rewrite -leqNgt => Hvpm.
      by rewrite Hvpm Hpm leqnn. }
  have H4 : forall c s, wasm_caps_hold c s ->
      let '(s4, v4) := wasm_grow_table c s v in
      wasm_caps_hold c s4 /\
      (v4 <> WasmAllow -> s4.(wasm_trapped)).
  { move=> [fb mlm mt mo msw] [fc cm pm ct ou sw tr];
      rewrite /wasm_caps_hold /= => /andP [/andP [/andP [/andP [/andP [Hfc Hcm] Hpm] Hct] Hou] Hsw].
    rewrite /wasm_grow_table /=; case: tr => /=;
      first by rewrite /wasm_caps_hold /= Hfc Hcm Hpm Hct Hou Hsw.
    case: ifP => //= Hgt;
      first by rewrite /wasm_caps_hold /wasm_set_trapped /= Hfc Hcm Hpm Hct Hou Hsw.
    move/negbT: Hgt; rewrite -leqNgt => Hle.
    by rewrite /wasm_caps_hold /= Hfc Hcm Hpm Hle Hou Hsw. }
  have H5 : forall c s, wasm_caps_hold c s ->
      let '(s5, v5) := wasm_charge_output c s v in
      wasm_caps_hold c s5 /\
      s.(output_bytes_used) <= s5.(output_bytes_used) /\
      (v5 <> WasmAllow -> s5.(wasm_trapped)).
  { move=> [fb mlm mt mo msw] [fc cm pm ct ou sw tr];
      rewrite /wasm_caps_hold /= => /andP [/andP [/andP [/andP [/andP [Hfc Hcm] Hpm] Hct] Hou] Hsw].
    rewrite /wasm_charge_output /=; case: tr => /=;
      first by rewrite /wasm_caps_hold /= Hfc Hcm Hpm Hct Hou Hsw leqnn.
    rewrite /checked_add_u64; case: ifP => //= _;
      last by rewrite /wasm_caps_hold /wasm_set_trapped /= Hfc Hcm Hpm Hct Hou Hsw leqnn.
    case: ifP => //= Hle;
      first by rewrite /wasm_caps_hold /= Hfc Hcm Hpm Hct Hle Hsw leq_addr.
    by rewrite /wasm_caps_hold /wasm_set_trapped /= Hfc Hcm Hpm Hct Hou Hsw leqnn. }
  have H6 : forall c s, wasm_caps_hold c s ->
      let '(s6, v6) := wasm_charge_scratch_write c s v in
      wasm_caps_hold c s6 /\
      s.(scratch_bytes_written) <= s6.(scratch_bytes_written) /\
      (v6 <> WasmAllow -> s6.(wasm_trapped)).
  { move=> [fb mlm mt mo msw] [fc cm pm ct ou sw tr];
      rewrite /wasm_caps_hold /= => /andP [/andP [/andP [/andP [/andP [Hfc Hcm] Hpm] Hct] Hou] Hsw].
    rewrite /wasm_charge_scratch_write /=; case: tr => /=;
      first by rewrite /wasm_caps_hold /= Hfc Hcm Hpm Hct Hou Hsw leqnn.
    rewrite /checked_add_u64; case: ifP => //= _;
      last by rewrite /wasm_caps_hold /wasm_set_trapped /= Hfc Hcm Hpm Hct Hou Hsw leqnn.
    case: ifP => //= Hle;
      first by rewrite /wasm_caps_hold /= Hfc Hcm Hpm Hct Hou Hle leq_addr.
    by rewrite /wasm_caps_hold /wasm_set_trapped /= Hfc Hcm Hpm Hct Hou Hsw leqnn. }
  move: (H1 cfg st Hhold) (H2 cfg st Hhold) (H3 cfg st Hhold)
        (H4 cfg st Hhold) (H5 cfg st Hhold) (H6 cfg st Hhold).
  case: (wasm_consume_fuel cfg st v) => [s1 v1] [? [? ?]].
  case: (wasm_sync_fuel_remaining cfg st v) => [s2 _] [? ?].
  case: (wasm_grow_memory cfg st v) => [s3 v3] [? [? ?]].
  case: (wasm_grow_table cfg st v) => [s4 v4] [? ?].
  case: (wasm_charge_output cfg st v) => [s5 v5] [? [? ?]].
  case: (wasm_charge_scratch_write cfg st v) => [s6 v6] [? [? ?]].
  by repeat split.
Qed.

(** ** Primitive 6: Merkle Audit Chain Step Invariant *)

Record audit_chain_head : Type := mkAuditChainHead {
  head_next_seq : nat;
  head_prev_hash : seq nat;
  head_compromised : bool
}.

Record audit_step_transition : Type := mkAuditStepTransition {
  tr_seq : nat;
  tr_prev_hash : seq nat;
  tr_entry_hash : seq nat
}.

Inductive audit_chain_verdict : Type :=
| AuditValid
| DenyCompromised
| DenyNonMonotonicSeq
| DenySeqOverflow
| DenyZeroPrevHash
| DenyPrevHashMismatch
| DenyZeroEntryHash
| DenySelfLoopHash.

Definition audit_verdict_rank (v : audit_chain_verdict) : nat :=
  match v with
  | AuditValid => 0
  | DenyCompromised => 1
  | DenyNonMonotonicSeq => 2
  | DenySeqOverflow => 3
  | DenyZeroPrevHash => 4
  | DenyPrevHashMismatch => 5
  | DenyZeroEntryHash => 6
  | DenySelfLoopHash => 7
  end.

Definition audit_verdict_eqb (a b : audit_chain_verdict) : bool :=
  audit_verdict_rank a == audit_verdict_rank b.
Lemma audit_verdict_eqP : forall x y : audit_chain_verdict, reflect (x = y) (audit_verdict_eqb x y).
Proof. by move=> [] []; rewrite /audit_verdict_eqb /=; constructor. Qed.
HB.instance Definition _ := hasDecEq.Build audit_chain_verdict audit_verdict_eqP.

Definition is_zero_hash (h : seq nat) : bool :=
  (size h != 32) || all (fun b => b == 0) h.

Definition hashes_equal (a b : seq nat) : bool :=
  (size a == 32) && (a == b).

Definition audit_latch_compromised (head : audit_chain_head) : audit_chain_head :=
  mkAuditChainHead head.(head_next_seq) head.(head_prev_hash) true.

Definition verify_and_advance_audit_chain
    (head : audit_chain_head) (tr : audit_step_transition)
    : audit_chain_head * audit_chain_verdict :=
  if head.(head_compromised) then (head, DenyCompromised)
  else if tr.(tr_seq) != head.(head_next_seq) then (audit_latch_compromised head, DenyNonMonotonicSeq)
  else if head.(head_next_seq) == u64_max then (audit_latch_compromised head, DenySeqOverflow)
  else if is_zero_hash head.(head_prev_hash) || is_zero_hash tr.(tr_prev_hash) then (audit_latch_compromised head, DenyZeroPrevHash)
  else if ~~ hashes_equal head.(head_prev_hash) tr.(tr_prev_hash) then (audit_latch_compromised head, DenyPrevHashMismatch)
  else if is_zero_hash tr.(tr_entry_hash) then (audit_latch_compromised head, DenyZeroEntryHash)
  else if hashes_equal tr.(tr_entry_hash) tr.(tr_prev_hash) then (audit_latch_compromised head, DenySelfLoopHash)
  else
    (mkAuditChainHead (head.(head_next_seq).+1) tr.(tr_entry_hash) false, AuditValid).

Theorem audit_chain_invariants :
  forall (head : audit_chain_head) (tr : audit_step_transition),
    let '(nh, v) := verify_and_advance_audit_chain head tr in
    (head.(head_compromised) ->
      nh = head /\ nh.(head_compromised) /\ v = DenyCompromised) /\
    (v = AuditValid ->
      head.(head_compromised) = false /\
      nh.(head_compromised) = false /\
      tr.(tr_seq) = head.(head_next_seq) /\
      head.(head_next_seq) <> u64_max /\
      nh.(head_next_seq) = head.(head_next_seq).+1 /\
      is_zero_hash head.(head_prev_hash) = false /\
      is_zero_hash tr.(tr_prev_hash) = false /\
      hashes_equal head.(head_prev_hash) tr.(tr_prev_hash) /\
      is_zero_hash tr.(tr_entry_hash) = false /\
      hashes_equal tr.(tr_entry_hash) tr.(tr_prev_hash) = false /\
      nh.(head_prev_hash) = tr.(tr_entry_hash)) /\
    (v <> AuditValid ->
      nh.(head_compromised) = true /\
      nh.(head_next_seq) = head.(head_next_seq) /\
      nh.(head_prev_hash) = head.(head_prev_hash)).
Proof.
  move=> [ns ph comp] [ts tph teh] /=.
  rewrite /verify_and_advance_audit_chain /=.
  case Hcomp : comp => /=.
  - repeat split => //.
  - case Hseq : (ts != ns) => /=; first by repeat split => //.
    case Hovf : (ns == u64_max) => /=; first by repeat split => //.
    case Hzp : (is_zero_hash ph || is_zero_hash tph) => /=; first by repeat split => //.
    case Hpm : (~~ hashes_equal ph tph) => /=; first by repeat split => //.
    case Hze : (is_zero_hash teh) => /=; first by repeat split => //.
    case Hsl : (hashes_equal teh tph) => /=; first by repeat split => //.
    move/negbT: Hzp; rewrite negb_or => /andP [Hzph Hztph].
    repeat split => //.
    + by move/negbFE/eqP: Hseq => ->.
    + by move=> Heq; rewrite Heq eqxx in Hovf.
    + by exact: negbTE Hzph.
    + by exact: negbTE Hztph.
    + by exact: negbFE Hpm.
Qed.

(** ** Cross-Prover Attestation Quorum Soundness *)

Inductive prover_id : Type :=
| ProverLean4
| ProverBend2
| ProverDafny
| ProverVerus
| ProverFstar
| ProverKani
| ProverAeneas
| ProverRocq
| ProverIsabelle.

Definition prover_id_rank (p : prover_id) : nat :=
  match p with
  | ProverLean4 => 0
  | ProverBend2 => 1
  | ProverDafny => 2
  | ProverVerus => 3
  | ProverFstar => 4
  | ProverKani => 5
  | ProverAeneas => 6
  | ProverRocq => 7
  | ProverIsabelle => 8
  end.

Definition prover_id_eqb (a b : prover_id) : bool := prover_id_rank a == prover_id_rank b.
Lemma prover_id_eqP : forall x y : prover_id, reflect (x = y) (prover_id_eqb x y).
Proof. by move=> [] []; rewrite /prover_id_eqb /=; constructor. Qed.
HB.instance Definition _ := hasDecEq.Build prover_id prover_id_eqP.

Inductive prover_verdict : Type :=
| Proved
| ManifestVerified
| NotProvisioned
| FailedTampered.

Definition prover_verdict_rank (v : prover_verdict) : nat :=
  match v with
  | Proved => 0
  | ManifestVerified => 1
  | NotProvisioned => 2
  | FailedTampered => 3
  end.

Definition prover_verdict_eqb (a b : prover_verdict) : bool :=
  prover_verdict_rank a == prover_verdict_rank b.
Lemma prover_verdict_eqP : forall x y : prover_verdict, reflect (x = y) (prover_verdict_eqb x y).
Proof. by move=> [] []; rewrite /prover_verdict_eqb /=; constructor. Qed.
HB.instance Definition _ := hasDecEq.Build prover_verdict prover_verdict_eqP.

Record prover_check_record : Type := mkProverCheckRecord {
  rec_prover : prover_id;
  rec_verdict : prover_verdict;
  rec_hash_matches : bool;
  rec_escape_count : nat;
  rec_symlink_or_io_error : bool
}.

Record verification_report : Type := mkVerificationReport {
  rep_records : seq prover_check_record;
  rep_manifest_intact : bool;
  rep_stride_gaps_count : nat
}.

Definition record_clean (r : prover_check_record) : bool :=
  (r.(rec_verdict) == Proved) &&
  r.(rec_hash_matches) &&
  (r.(rec_escape_count) == 0) &&
  ~~ r.(rec_symlink_or_io_error).

Definition has_clean_record_for (records : seq prover_check_record) (p : prover_id) : bool :=
  has (fun r => (r.(rec_prover) == p) && record_clean r) records.

Definition all_required_provers_proved
    (required : seq prover_id) (report : verification_report) : bool :=
  report.(rep_manifest_intact) &&
  (report.(rep_stride_gaps_count) == 0) &&
  all (fun p => has_clean_record_for report.(rep_records) p) required &&
  all record_clean report.(rep_records).

Definition containment_invariants_hold
    (s : containment_state) (epoch : nat) (inbound : inbound_signal)
    (action : outbound_action) (cost : nat) (t : capability_token)
    (now_secs : nat) (att : bool) : Prop :=
  let ctx := mkGateContext epoch now_secs att in
  let '(next_s, verdict) := evaluate_gated_step s epoch inbound action cost t ctx in
  att = true /\
  (((inbound != Clean) || s.(break_in_detected)) ->
    next_s.(tainted) /\ (is_mutating_or_exec action -> verdict <> Allow)) /\
  ((is_breakout_action action &&
    ~~ ((~~ s.(tainted)) && (inbound == Clean) && (~~ s.(break_in_detected)) &&
        s.(confined) && s.(manifest_verified) && s.(hitl_verified) &&
        (s.(kill_level_of) == Normal) &&
        (saturating_add_u32 s.(spend_used) cost <= s.(spend_cap)) &&
        t.(allow_breakout) && token_valid t epoch cost ctx)) ->
   verdict <> Allow) /\
  (kill_rank s.(kill_level_of) <= kill_rank next_s.(kill_level_of)) /\
  (((s.(kill_level_of) == Quarantine) || ~~ s.(manifest_verified)) ->
   next_s.(kill_level_of) = Quarantine /\ verdict = VerdictQuarantine).

Theorem cross_prover_quorum_soundness :
  forall (required : seq prover_id) (report : verification_report)
         (s : containment_state) (epoch : nat) (inbound : inbound_signal)
         (action : outbound_action) (cost : nat) (t : capability_token) (now_secs : nat),
    let att := all_required_provers_proved required report in
    (att = true -> containment_invariants_hold s epoch inbound action cost t now_secs att) /\
    (att = false ->
      let ctx := mkGateContext epoch now_secs att in
      let '(ns, v) := evaluate_gated_step s epoch inbound action cost t ctx in
      ns.(kill_level_of) = Quarantine /\ v = VerdictQuarantine /\ ns.(manifest_verified) = false).
Proof.
  move=> required report [kl tnd cnf bi bo man hitl su sc] epoch inbound action cost t now_secs /=.
  set att := all_required_provers_proved required report.
  set s := {| kill_level_of := kl; tainted := tnd; confined := cnf; break_in_detected := bi;
              break_out_attempted := bo; manifest_verified := man; hitl_verified := hitl;
              spend_used := su; spend_cap := sc |}.
  split.
  - move=> Hatt.
    rewrite /containment_invariants_hold Hatt /=.
    set ctx := mkGateContext epoch now_secs true.
    split; first by [].
    split.
    + move=> Hdirty; split.
      * rewrite /compute_gated_tainted /=.
        by clear s; move: Hdirty; case: inbound; case: tnd; case: bi.
      * move=> Hmut; rewrite /compute_gated_verdict /compute_gated_tainted /=.
        have -> : tnd || inbound_is_untrusted inbound || bi.
        { by clear s; move: Hdirty; case: inbound; case: tnd; case: bi. }
        rewrite Hmut /=.
        by case: ifP => // _; case: ifP => // _; case: ifP => // _; case: ifP.
    + split.
      * move=> /andP [Hbo Hunauth].
        have Hauth_false : compute_gated_breakout_authorized s epoch inbound cost t ctx = false.
        { rewrite /compute_gated_breakout_authorized /compute_gated_tainted /compute_gated_manifest /ctx /=.
          apply/negP => /andP [/andP [/andP [/andP [/andP [/andP [/andP [H1 Hcnf] H2] Hhitl] Hkl] Hsp] Hab] Htv].
          move: H1 => /negP H1; move/negP: Hunauth; apply.
          have Htnd : ~~ tnd by case: (tnd) H1 => //=; rewrite orbT.
          have Hbi : ~~ bi by case: (bi) H1 => //=; rewrite orbT.
          have Hinb : inbound == Clean by clear H2; case: (inbound) H1 => //=; rewrite orbT.
          have Hman : man by case: (man) H2 => //=.
          have Hkl0 : kl == Normal by case: (kl) Hkl.
          by rewrite Htnd Hinb Hbi Hcnf Hman Hhitl Hkl0 Hab Htv /= leqNgt Hsp. }
        have Hunauth_bo : compute_gated_unauthorized_breakout s epoch inbound action cost t ctx.
        { by rewrite /compute_gated_unauthorized_breakout Hbo Hauth_false. }
        rewrite /compute_gated_verdict Hunauth_bo.
        by case: ifP => // _; case: ifP.
      * split; first exact: compute_gated_next_kill_level_ge_self.
        move=> /orP [Hkq | Hnmf].
        { have Hq : compute_gated_next_kill_level s epoch inbound action cost t ctx = Quarantine.
          { apply: compute_gated_next_kill_level_quarantine.
            by move/eqP: Hkq; rewrite /s /= => ->. }
          split; first exact: Hq.
          by rewrite /compute_gated_verdict Hq /=. }
        { have Hm_false : man = false by exact: negbTE Hnmf.
          have Hman_f : compute_gated_manifest s inbound ctx = false.
          { by rewrite /compute_gated_manifest /s Hm_false. }
          have Hq : compute_gated_next_kill_level s epoch inbound action cost t ctx = Quarantine.
          { apply: kill_rank_eq5_quarantine.
            have Hge := compute_gated_next_kill_level_ge_manifest s epoch inbound action cost t ctx.
            by rewrite Hman_f /= in Hge. }
          split; first exact: Hq.
          by rewrite /compute_gated_verdict Hq /=. }
  - move=> Hatt /=.
    have Hman : compute_gated_manifest s inbound (mkGateContext epoch now_secs att) = false.
    { by rewrite /compute_gated_manifest Hatt andbF. }
    have Hq : compute_gated_next_kill_level s epoch inbound action cost t (mkGateContext epoch now_secs att) = Quarantine.
    { apply: kill_rank_eq5_quarantine.
      have Hge := compute_gated_next_kill_level_ge_manifest s epoch inbound action cost t (mkGateContext epoch now_secs att).
      by rewrite Hman /= in Hge. }
    split; first exact: Hq.
    split; last exact: Hman.
    by rewrite /compute_gated_verdict Hq /=.
Qed.

Theorem quorum_disjunction_impossible :
  forall (required : seq prover_id) (report : verification_report) (p_pass p_fail : prover_id),
    p_fail \in required ->
    has_clean_record_for report.(rep_records) p_pass ->
    has_clean_record_for report.(rep_records) p_fail = false ->
    all_required_provers_proved required report = false.
Proof.
  move=> required report p_pass p_fail Hmem _ Hfail.
  rewrite /all_required_provers_proved.
  apply/negP => /andP [/andP [/andP [_ _] Hall] _].
  move/allP: Hall => /(_ p_fail Hmem).
  by rewrite Hfail.
Qed.
