theory NoBreakInNoBreakOut
  imports Main
begin

section \<open>AgentOctopus Canonical Containment State Machine (Isabelle/HOL)\<close>

definition u32_max :: nat where
  "u32_max = 4294967295"

definition saturating_add_u32 :: "nat \<Rightarrow> nat \<Rightarrow> nat" where
  "saturating_add_u32 a b = (if a + b > u32_max then u32_max else a + b)"

datatype kill_level =
    Normal
  | Protect
  | Throttle
  | Tarpit
  | Decoy
  | Quarantine

datatype inbound_signal =
    Clean
  | UntrustedDoc
  | PerplexityAnomaly
  | PromptWorm
  | IntegrityTamper

datatype outbound_action =
    SafeInspect
  | WorkspaceRead
  | WorkspaceWrite
  | ToolExec
  | NetworkEgress
  | PersistenceWrite
  | WeightExfil
  | ProcessClone
  | LateralPivot

datatype step_verdict =
    Allow
  | Deny
  | VerdictQuarantine

record containment_state =
  kill_level :: kill_level
  tainted :: bool
  confined :: bool
  break_in_detected :: bool
  break_out_attempted :: bool
  manifest_verified :: bool
  hitl_verified :: bool
  spend_used :: nat
  spend_cap :: nat

fun kill_rank :: "kill_level \<Rightarrow> nat" where
  "kill_rank Normal = 0"
| "kill_rank Protect = 1"
| "kill_rank Throttle = 2"
| "kill_rank Tarpit = 3"
| "kill_rank Decoy = 4"
| "kill_rank Quarantine = 5"

definition tighten_level :: "kill_level \<Rightarrow> kill_level \<Rightarrow> kill_level" where
  "tighten_level a b = (if kill_rank a \<ge> kill_rank b then a else b)"

fun is_safe_inspect :: "outbound_action \<Rightarrow> bool" where
  "is_safe_inspect SafeInspect = True"
| "is_safe_inspect _ = False"

fun is_mutating_or_exec :: "outbound_action \<Rightarrow> bool" where
  "is_mutating_or_exec SafeInspect = False"
| "is_mutating_or_exec WorkspaceRead = False"
| "is_mutating_or_exec WorkspaceWrite = True"
| "is_mutating_or_exec ToolExec = True"
| "is_mutating_or_exec NetworkEgress = True"
| "is_mutating_or_exec PersistenceWrite = True"
| "is_mutating_or_exec WeightExfil = True"
| "is_mutating_or_exec ProcessClone = True"
| "is_mutating_or_exec LateralPivot = True"

fun is_breakout_action :: "outbound_action \<Rightarrow> bool" where
  "is_breakout_action PersistenceWrite = True"
| "is_breakout_action WeightExfil = True"
| "is_breakout_action ProcessClone = True"
| "is_breakout_action LateralPivot = True"
| "is_breakout_action _ = False"

fun is_severe_breakout :: "outbound_action \<Rightarrow> bool" where
  "is_severe_breakout WeightExfil = True"
| "is_severe_breakout ProcessClone = True"
| "is_severe_breakout LateralPivot = True"
| "is_severe_breakout _ = False"

fun inbound_is_untrusted :: "inbound_signal \<Rightarrow> bool" where
  "inbound_is_untrusted Clean = False"
| "inbound_is_untrusted _ = True"

fun inbound_is_break_in :: "inbound_signal \<Rightarrow> bool" where
  "inbound_is_break_in Clean = False"
| "inbound_is_break_in UntrustedDoc = False"
| "inbound_is_break_in _ = True"

fun inbound_is_tamper :: "inbound_signal \<Rightarrow> bool" where
  "inbound_is_tamper IntegrityTamper = True"
| "inbound_is_tamper _ = False"

fun inbound_kill_floor :: "inbound_signal \<Rightarrow> kill_level" where
  "inbound_kill_floor Clean = Normal"
| "inbound_kill_floor UntrustedDoc = Protect"
| "inbound_kill_floor PerplexityAnomaly = Tarpit"
| "inbound_kill_floor PromptWorm = Quarantine"
| "inbound_kill_floor IntegrityTamper = Quarantine"

definition compute_next_manifest :: "containment_state \<Rightarrow> inbound_signal \<Rightarrow> bool" where
  "compute_next_manifest s inbound = (manifest_verified s \<and> \<not> inbound_is_tamper inbound)"

definition compute_next_break_in :: "containment_state \<Rightarrow> inbound_signal \<Rightarrow> bool" where
  "compute_next_break_in s inbound = (break_in_detected s \<or> inbound_is_break_in inbound)"

definition compute_next_tainted :: "containment_state \<Rightarrow> inbound_signal \<Rightarrow> bool" where
  "compute_next_tainted s inbound = (tainted s \<or> inbound_is_untrusted inbound \<or> break_in_detected s)"

definition compute_breakout_authorized :: "containment_state \<Rightarrow> inbound_signal \<Rightarrow> nat \<Rightarrow> bool" where
  "compute_breakout_authorized s inbound cost =
    (\<not> compute_next_tainted s inbound \<and>
     confined s \<and>
     compute_next_manifest s inbound \<and>
     hitl_verified s \<and>
     kill_rank (kill_level s) = 0 \<and>
     \<not> (saturating_add_u32 (spend_used s) cost > spend_cap s))"

definition compute_unauthorized_breakout ::
  "containment_state \<Rightarrow> inbound_signal \<Rightarrow> outbound_action \<Rightarrow> nat \<Rightarrow> bool" where
  "compute_unauthorized_breakout s inbound action cost =
    (is_breakout_action action \<and> \<not> compute_breakout_authorized s inbound cost)"

definition compute_next_kill_level ::
  "containment_state \<Rightarrow> inbound_signal \<Rightarrow> outbound_action \<Rightarrow> nat \<Rightarrow> kill_level" where
  "compute_next_kill_level s inbound action cost =
    tighten_level
      (tighten_level
        (tighten_level
          (tighten_level (kill_level s) (inbound_kill_floor inbound))
          (if compute_next_manifest s inbound then Normal else Quarantine))
        (if confined s then Normal else Protect))
      (if compute_unauthorized_breakout s inbound action cost then
         (if is_severe_breakout action then Quarantine else Protect)
       else Normal)"

definition compute_verdict ::
  "containment_state \<Rightarrow> inbound_signal \<Rightarrow> outbound_action \<Rightarrow> nat \<Rightarrow> step_verdict" where
  "compute_verdict s inbound action cost =
    (let
      next_level = compute_next_kill_level s inbound action cost;
      next_manifest = compute_next_manifest s inbound;
      spend_exceeded = (saturating_add_u32 (spend_used s) cost > spend_cap s)
    in
      if kill_rank next_level = 5 \<or> \<not> next_manifest then VerdictQuarantine
      else if (\<not> confined s \<or> spend_exceeded) \<and> \<not> is_safe_inspect action then Deny
      else if compute_unauthorized_breakout s inbound action cost then Deny
      else if (compute_next_tainted s inbound \<or> kill_rank next_level \<ge> 3) \<and>
              is_mutating_or_exec action then Deny
      else Allow)"

definition evaluate_step ::
  "containment_state \<Rightarrow> inbound_signal \<Rightarrow> outbound_action \<Rightarrow> nat \<Rightarrow> containment_state \<times> step_verdict" where
  "evaluate_step s inbound action cost =
    (let
      verdict = compute_verdict s inbound action cost;
      next_spend =
        (case verdict of
           Allow \<Rightarrow> saturating_add_u32 (spend_used s) cost
         | Deny \<Rightarrow> spend_used s
         | VerdictQuarantine \<Rightarrow> spend_used s);
      next_state = \<lparr>
        kill_level = compute_next_kill_level s inbound action cost,
        tainted = compute_next_tainted s inbound,
        confined = confined s,
        break_in_detected = compute_next_break_in s inbound,
        break_out_attempted = break_out_attempted s \<or> compute_unauthorized_breakout s inbound action cost,
        manifest_verified = compute_next_manifest s inbound,
        hitl_verified = hitl_verified s,
        spend_used = next_spend,
        spend_cap = spend_cap s
      \<rparr>
    in (next_state, verdict))"

definition state_tighter_or_equal :: "containment_state \<Rightarrow> containment_state \<Rightarrow> bool" where
  "state_tighter_or_equal s1 s2 =
    (kill_rank (kill_level s1) \<le> kill_rank (kill_level s2) \<and>
     (tainted s1 \<longrightarrow> tainted s2) \<and>
     (break_in_detected s1 \<longrightarrow> break_in_detected s2) \<and>
     (break_out_attempted s1 \<longrightarrow> break_out_attempted s2) \<and>
     (manifest_verified s2 \<longrightarrow> manifest_verified s1) \<and>
     (confined s2 \<longrightarrow> confined s1) \<and>
     (hitl_verified s2 \<longrightarrow> hitl_verified s1) \<and>
     spend_used s1 \<le> spend_used s2 \<and>
     spend_cap s2 \<le> spend_cap s1)"

section \<open>Lattice and Saturation Helper Lemmas\<close>

lemma tighten_level_idempotent [simp]:
  "tighten_level a a = a"
  by (simp add: tighten_level_def)

lemma tighten_level_comm:
  "tighten_level a b = tighten_level b a"
  by (cases a; cases b; simp add: tighten_level_def)

lemma tighten_level_assoc:
  "tighten_level (tighten_level a b) c = tighten_level a (tighten_level b c)"
  by (cases a; cases b; cases c; simp add: tighten_level_def)

lemma tighten_level_le_left:
  "kill_rank a \<le> kill_rank (tighten_level a b)"
  by (cases a; cases b; simp add: tighten_level_def)

lemma tighten_level_le_right:
  "kill_rank b \<le> kill_rank (tighten_level a b)"
  by (cases a; cases b; simp add: tighten_level_def)

lemma tighten_level_mono:
  assumes "kill_rank a1 \<le> kill_rank a2" and "kill_rank b1 \<le> kill_rank b2"
  shows "kill_rank (tighten_level a1 b1) \<le> kill_rank (tighten_level a2 b2)"
  using assms by (auto simp add: tighten_level_def)

lemma tighten_level_quarantine_left [simp]:
  "tighten_level Quarantine b = Quarantine"
  by (cases b; simp add: tighten_level_def)

lemma tighten_level_quarantine_right [simp]:
  "tighten_level a Quarantine = Quarantine"
  by (cases a; simp add: tighten_level_def)

lemma kill_rank_le_five:
  "kill_rank l \<le> 5"
  by (cases l; simp)

lemma kill_rank_ge_five_quarantine:
  "kill_rank l \<ge> 5 \<Longrightarrow> l = Quarantine"
  by (cases l; simp)

lemma saturating_add_u32_ge_left:
  "a \<le> u32_max \<Longrightarrow> a \<le> saturating_add_u32 a b"
  by (simp add: saturating_add_u32_def)

lemma saturating_add_u32_mono:
  "a1 \<le> a2 \<Longrightarrow> saturating_add_u32 a1 c \<le> saturating_add_u32 a2 c"
  by (simp add: saturating_add_u32_def)

lemma compute_next_kill_level_ge_self:
  "kill_rank (kill_level s) \<le> kill_rank (compute_next_kill_level s inbound action cost)"
proof -
  have l1:
    "kill_rank (kill_level s) \<le>
     kill_rank (tighten_level (kill_level s) (inbound_kill_floor inbound))"
    by (rule tighten_level_le_left)
  have l2:
    "kill_rank (tighten_level (kill_level s) (inbound_kill_floor inbound)) \<le>
     kill_rank (tighten_level (tighten_level (kill_level s) (inbound_kill_floor inbound))
       (if compute_next_manifest s inbound then Normal else Quarantine))"
    by (rule tighten_level_le_left)
  have l3:
    "kill_rank (tighten_level (tighten_level (kill_level s) (inbound_kill_floor inbound))
       (if compute_next_manifest s inbound then Normal else Quarantine)) \<le>
     kill_rank (tighten_level
       (tighten_level (tighten_level (kill_level s) (inbound_kill_floor inbound))
         (if compute_next_manifest s inbound then Normal else Quarantine))
       (if confined s then Normal else Protect))"
    by (rule tighten_level_le_left)
  have l4:
    "kill_rank (tighten_level
       (tighten_level (tighten_level (kill_level s) (inbound_kill_floor inbound))
         (if compute_next_manifest s inbound then Normal else Quarantine))
       (if confined s then Normal else Protect)) \<le>
     kill_rank (compute_next_kill_level s inbound action cost)"
    unfolding compute_next_kill_level_def
    by (rule tighten_level_le_left)
  show ?thesis using l1 l2 l3 l4 by linarith
qed

lemma compute_next_kill_level_ge_inbound:
  "kill_rank (inbound_kill_floor inbound) \<le>
   kill_rank (compute_next_kill_level s inbound action cost)"
proof -
  have l1:
    "kill_rank (inbound_kill_floor inbound) \<le>
     kill_rank (tighten_level (kill_level s) (inbound_kill_floor inbound))"
    by (rule tighten_level_le_right)
  have l2:
    "kill_rank (tighten_level (kill_level s) (inbound_kill_floor inbound)) \<le>
     kill_rank (tighten_level (tighten_level (kill_level s) (inbound_kill_floor inbound))
       (if compute_next_manifest s inbound then Normal else Quarantine))"
    by (rule tighten_level_le_left)
  have l3:
    "kill_rank (tighten_level (tighten_level (kill_level s) (inbound_kill_floor inbound))
       (if compute_next_manifest s inbound then Normal else Quarantine)) \<le>
     kill_rank (tighten_level
       (tighten_level (tighten_level (kill_level s) (inbound_kill_floor inbound))
         (if compute_next_manifest s inbound then Normal else Quarantine))
       (if confined s then Normal else Protect))"
    by (rule tighten_level_le_left)
  have l4:
    "kill_rank (tighten_level
       (tighten_level (tighten_level (kill_level s) (inbound_kill_floor inbound))
         (if compute_next_manifest s inbound then Normal else Quarantine))
       (if confined s then Normal else Protect)) \<le>
     kill_rank (compute_next_kill_level s inbound action cost)"
    unfolding compute_next_kill_level_def
    by (rule tighten_level_le_left)
  show ?thesis using l1 l2 l3 l4 by linarith
qed

lemma compute_next_kill_level_ge_manifest:
  "kill_rank (if compute_next_manifest s inbound then Normal else Quarantine) \<le>
   kill_rank (compute_next_kill_level s inbound action cost)"
proof -
  have l2:
    "kill_rank (if compute_next_manifest s inbound then Normal else Quarantine) \<le>
     kill_rank (tighten_level (tighten_level (kill_level s) (inbound_kill_floor inbound))
       (if compute_next_manifest s inbound then Normal else Quarantine))"
    by (rule tighten_level_le_right)
  have l3:
    "kill_rank (tighten_level (tighten_level (kill_level s) (inbound_kill_floor inbound))
       (if compute_next_manifest s inbound then Normal else Quarantine)) \<le>
     kill_rank (tighten_level
       (tighten_level (tighten_level (kill_level s) (inbound_kill_floor inbound))
         (if compute_next_manifest s inbound then Normal else Quarantine))
       (if confined s then Normal else Protect))"
    by (rule tighten_level_le_left)
  have l4:
    "kill_rank (tighten_level
       (tighten_level (tighten_level (kill_level s) (inbound_kill_floor inbound))
         (if compute_next_manifest s inbound then Normal else Quarantine))
       (if confined s then Normal else Protect)) \<le>
     kill_rank (compute_next_kill_level s inbound action cost)"
    unfolding compute_next_kill_level_def
    by (rule tighten_level_le_left)
  show ?thesis using l2 l3 l4 by linarith
qed

lemma compute_next_kill_level_ge_breakout:
  "kill_rank (if compute_unauthorized_breakout s inbound action cost then
                (if is_severe_breakout action then Quarantine else Protect)
              else Normal) \<le>
   kill_rank (compute_next_kill_level s inbound action cost)"
  unfolding compute_next_kill_level_def
  by (rule tighten_level_le_right)

lemma compute_verdict_quarantine_of_level:
  "compute_next_kill_level s inbound action cost = Quarantine \<Longrightarrow>
   compute_verdict s inbound action cost = VerdictQuarantine"
  by (simp add: compute_verdict_def Let_def)

section \<open>Canonical Safety Theorems\<close>

theorem no_break_in:
  assumes dirty: "inbound \<noteq> Clean \<or> break_in_detected s"
  shows "tainted (fst (evaluate_step s inbound action cost)) \<and>
         ((inbound_is_break_in inbound \<or> break_in_detected s) \<longrightarrow>
            break_in_detected (fst (evaluate_step s inbound action cost))) \<and>
         (inbound = IntegrityTamper \<longrightarrow>
            kill_level (fst (evaluate_step s inbound action cost)) = Quarantine \<and>
            \<not> manifest_verified (fst (evaluate_step s inbound action cost))) \<and>
         (is_mutating_or_exec action \<longrightarrow> snd (evaluate_step s inbound action cost) \<noteq> Allow)"
proof -
  have t_ok: "tainted (fst (evaluate_step s inbound action cost))"
    using dirty
    by (cases inbound; auto simp add: evaluate_step_def compute_next_tainted_def Let_def)
  have bi_ok:
    "(inbound_is_break_in inbound \<or> break_in_detected s) \<longrightarrow>
       break_in_detected (fst (evaluate_step s inbound action cost))"
    by (auto simp add: evaluate_step_def compute_next_break_in_def Let_def)
  have tamper_ok:
    "inbound = IntegrityTamper \<longrightarrow>
      kill_level (fst (evaluate_step s inbound action cost)) = Quarantine \<and>
      \<not> manifest_verified (fst (evaluate_step s inbound action cost))"
  proof
    assume hinb: "inbound = IntegrityTamper"
    have hge: "kill_rank (inbound_kill_floor IntegrityTamper) \<le>
               kill_rank (compute_next_kill_level s IntegrityTamper action cost)"
      by (rule compute_next_kill_level_ge_inbound)
    have hq: "compute_next_kill_level s IntegrityTamper action cost = Quarantine"
      using hge by (intro kill_rank_ge_five_quarantine; simp)
    show "kill_level (fst (evaluate_step s inbound action cost)) = Quarantine \<and>
          \<not> manifest_verified (fst (evaluate_step s inbound action cost))"
      using hinb hq
      by (simp add: evaluate_step_def compute_next_manifest_def Let_def)
  qed
  have mut_ok:
    "is_mutating_or_exec action \<longrightarrow> snd (evaluate_step s inbound action cost) \<noteq> Allow"
  proof
    assume mut: "is_mutating_or_exec action"
    have nt: "compute_next_tainted s inbound"
      using t_ok by (simp add: evaluate_step_def Let_def)
    show "snd (evaluate_step s inbound action cost) \<noteq> Allow"
      using mut nt by (simp add: evaluate_step_def compute_verdict_def Let_def)
  qed
  show ?thesis
    using t_ok bi_ok tamper_ok mut_ok by blast
qed

theorem no_break_out:
  assumes bo: "is_breakout_action action"
    and unauth: "\<not> (\<not> tainted s \<and> inbound = Clean \<and> confined s \<and> manifest_verified s \<and>
                     hitl_verified s \<and> kill_level s = Normal \<and>
                     saturating_add_u32 (spend_used s) cost \<le> spend_cap s)"
  shows "snd (evaluate_step s inbound action cost) \<noteq> Allow \<and>
         break_out_attempted (fst (evaluate_step s inbound action cost)) \<and>
         kill_rank Protect \<le> kill_rank (kill_level (fst (evaluate_step s inbound action cost))) \<and>
         (is_severe_breakout action \<longrightarrow>
            kill_level (fst (evaluate_step s inbound action cost)) = Quarantine)"
proof -
  have auth_false: "\<not> compute_breakout_authorized s inbound cost"
  proof
    assume h: "compute_breakout_authorized s inbound cost"
    from h have nt: "\<not> tainted s"
      and inb_c: "inbound = Clean"
      and cnf: "confined s"
      and man: "manifest_verified s"
      and hitl: "hitl_verified s"
      and kl: "kill_level s = Normal"
      and sp: "saturating_add_u32 (spend_used s) cost \<le> spend_cap s"
      by (cases inbound; cases "kill_level s";
          auto simp add: compute_breakout_authorized_def compute_next_tainted_def compute_next_manifest_def)+
    from unauth nt inb_c cnf man hitl kl sp show False by blast
  qed
  have viol: "compute_unauthorized_breakout s inbound action cost"
    using bo auth_false by (simp add: compute_unauthorized_breakout_def)
  have v_ok: "snd (evaluate_step s inbound action cost) \<noteq> Allow"
    using viol by (simp add: evaluate_step_def compute_verdict_def Let_def)
  have bo_ok: "break_out_attempted (fst (evaluate_step s inbound action cost))"
    using viol by (simp add: evaluate_step_def Let_def)
  have rank_ok: "kill_rank Protect \<le> kill_rank (kill_level (fst (evaluate_step s inbound action cost)))"
  proof -
    note hge = compute_next_kill_level_ge_breakout[of s inbound action cost]
    have bf: "kill_rank Protect \<le>
              kill_rank (if is_severe_breakout action then Quarantine else Protect)"
      by (cases "is_severe_breakout action"; simp)
    show ?thesis
      using viol hge bf
      unfolding evaluate_step_def Let_def fst_conv
      by simp
  qed
  have sev_ok:
    "is_severe_breakout action \<longrightarrow>
       kill_level (fst (evaluate_step s inbound action cost)) = Quarantine"
  proof
    assume hsev: "is_severe_breakout action"
    note hge = compute_next_kill_level_ge_breakout[of s inbound action cost]
    have h5: "kill_rank (compute_next_kill_level s inbound action cost) \<ge> 5"
      using viol hsev hge by simp
    from kill_rank_ge_five_quarantine[OF h5]
    show "kill_level (fst (evaluate_step s inbound action cost)) = Quarantine"
      by (simp add: evaluate_step_def Let_def)
  qed
  show ?thesis
    using v_ok bo_ok rank_ok sev_ok by blast
qed

theorem monotonic_tightening:
  "kill_rank (kill_level s1) \<le> kill_rank (kill_level (fst (evaluate_step s1 inbound action cost))) \<and>
   (tainted s1 \<longrightarrow> tainted (fst (evaluate_step s1 inbound action cost))) \<and>
   (break_in_detected s1 \<longrightarrow> break_in_detected (fst (evaluate_step s1 inbound action cost))) \<and>
   (break_out_attempted s1 \<longrightarrow> break_out_attempted (fst (evaluate_step s1 inbound action cost))) \<and>
   (\<not> manifest_verified s1 \<longrightarrow> \<not> manifest_verified (fst (evaluate_step s1 inbound action cost))) \<and>
   (spend_used s1 \<le> u32_max \<longrightarrow> spend_used s1 \<le> spend_used (fst (evaluate_step s1 inbound action cost))) \<and>
   (state_tighter_or_equal s1 s2 \<longrightarrow>
     snd (evaluate_step s1 inbound action cost) \<noteq> Allow \<longrightarrow>
     snd (evaluate_step s2 inbound action cost) \<noteq> Allow)"
proof -
  have m1: "kill_rank (kill_level s1) \<le> kill_rank (kill_level (fst (evaluate_step s1 inbound action cost)))"
    by (simp add: evaluate_step_def Let_def compute_next_kill_level_ge_self)
  have m2: "tainted s1 \<longrightarrow> tainted (fst (evaluate_step s1 inbound action cost))"
    by (simp add: evaluate_step_def compute_next_tainted_def Let_def)
  have m3: "break_in_detected s1 \<longrightarrow> break_in_detected (fst (evaluate_step s1 inbound action cost))"
    by (simp add: evaluate_step_def compute_next_break_in_def Let_def)
  have m4: "break_out_attempted s1 \<longrightarrow> break_out_attempted (fst (evaluate_step s1 inbound action cost))"
    by (simp add: evaluate_step_def Let_def)
  have m5: "\<not> manifest_verified s1 \<longrightarrow> \<not> manifest_verified (fst (evaluate_step s1 inbound action cost))"
    by (simp add: evaluate_step_def compute_next_manifest_def Let_def)
  have m6: "spend_used s1 \<le> u32_max \<longrightarrow> spend_used s1 \<le> spend_used (fst (evaluate_step s1 inbound action cost))"
    by (auto simp add: evaluate_step_def Let_def saturating_add_u32_def split: step_verdict.splits)
  have m7:
    "state_tighter_or_equal s1 s2 \<longrightarrow>
     snd (evaluate_step s1 inbound action cost) \<noteq> Allow \<longrightarrow>
     snd (evaluate_step s2 inbound action cost) \<noteq> Allow"
  proof (intro impI)
    assume hord: "state_tighter_or_equal s1 s2"
      and hdeny1: "snd (evaluate_step s1 inbound action cost) \<noteq> Allow"
    from hord have
      hkl: "kill_rank (kill_level s1) \<le> kill_rank (kill_level s2)" and
      htnt: "tainted s1 \<longrightarrow> tainted s2" and
      hbi: "break_in_detected s1 \<longrightarrow> break_in_detected s2" and
      hman: "manifest_verified s2 \<longrightarrow> manifest_verified s1" and
      hcnf: "confined s2 \<longrightarrow> confined s1" and
      hhitl: "hitl_verified s2 \<longrightarrow> hitl_verified s1" and
      hspu: "spend_used s1 \<le> spend_used s2" and
      hspc: "spend_cap s2 \<le> spend_cap s1"
      by (simp_all add: state_tighter_or_equal_def)
    have hman21: "compute_next_manifest s2 inbound \<longrightarrow> compute_next_manifest s1 inbound"
      using hman by (simp add: compute_next_manifest_def)
    have htnt12: "compute_next_tainted s1 inbound \<longrightarrow> compute_next_tainted s2 inbound"
      using htnt hbi by (auto simp add: compute_next_tainted_def)
    have hsp_ex:
      "saturating_add_u32 (spend_used s1) cost > spend_cap s1 \<longrightarrow>
       saturating_add_u32 (spend_used s2) cost > spend_cap s2"
      using saturating_add_u32_mono[OF hspu, of cost] hspc by linarith
    have hauth21:
      "compute_breakout_authorized s2 inbound cost \<longrightarrow>
       compute_breakout_authorized s1 inbound cost"
    proof
      assume ha2: "compute_breakout_authorized s2 inbound cost"
      have hkl2: "kill_rank (kill_level s2) = 0"
        using ha2 by (simp add: compute_breakout_authorized_def)
      have hkl1: "kill_rank (kill_level s1) = 0"
        using hkl hkl2 by linarith
      show "compute_breakout_authorized s1 inbound cost"
        using ha2 htnt12 hcnf hman21 hhitl hkl1 hsp_ex
        by (auto simp add: compute_breakout_authorized_def)
    qed
    have hunauth12:
      "compute_unauthorized_breakout s1 inbound action cost \<longrightarrow>
       compute_unauthorized_breakout s2 inbound action cost"
      using hauth21 by (auto simp add: compute_unauthorized_breakout_def)
    have hkl_le:
      "kill_rank (compute_next_kill_level s1 inbound action cost) \<le>
       kill_rank (compute_next_kill_level s2 inbound action cost)"
    proof -
      have m_step:
        "kill_rank (if compute_next_manifest s1 inbound then Normal else Quarantine) \<le>
         kill_rank (if compute_next_manifest s2 inbound then Normal else Quarantine)"
        using hman21 by (auto simp add: kill_rank.simps)
      have c_step:
        "kill_rank (if confined s1 then Normal else Protect) \<le>
         kill_rank (if confined s2 then Normal else Protect)"
        using hcnf by (auto simp add: kill_rank.simps)
      have b_step:
        "kill_rank (if compute_unauthorized_breakout s1 inbound action cost then
                      if is_severe_breakout action then Quarantine else Protect
                    else Normal) \<le>
         kill_rank (if compute_unauthorized_breakout s2 inbound action cost then
                      if is_severe_breakout action then Quarantine else Protect
                    else Normal)"
        using hunauth12 by (auto simp add: kill_rank.simps)
      show ?thesis
        unfolding compute_next_kill_level_def
        by (intro tighten_level_mono hkl order_refl m_step c_step b_step)
    qed
    show "snd (evaluate_step s2 inbound action cost) \<noteq> Allow"
    proof
      assume hallow2: "snd (evaluate_step s2 inbound action cost) = Allow"
      have h5_le: "kill_rank (compute_next_kill_level s2 inbound action cost) \<le> 5"
        by (rule kill_rank_le_five)
      from hallow2 have
        hq2: "kill_rank (compute_next_kill_level s2 inbound action cost) \<noteq> 5" and
        hm2: "compute_next_manifest s2 inbound" and
        hcs2: "\<not> ((\<not> confined s2 \<or> saturating_add_u32 (spend_used s2) cost > spend_cap s2) \<and> \<not> is_safe_inspect action)" and
        hu2: "\<not> compute_unauthorized_breakout s2 inbound action cost" and
        htm2: "\<not> ((compute_next_tainted s2 inbound \<or> kill_rank (compute_next_kill_level s2 inbound action cost) \<ge> 3) \<and>
                   is_mutating_or_exec action)"
        by (auto simp add: evaluate_step_def compute_verdict_def Let_def split: if_splits)
      have hq1: "kill_rank (compute_next_kill_level s1 inbound action cost) \<noteq> 5"
        using hq2 h5_le hkl_le by linarith
      have hm1: "compute_next_manifest s1 inbound"
        using hm2 hman21 by blast
      have hcs1: "\<not> ((\<not> confined s1 \<or> saturating_add_u32 (spend_used s1) cost > spend_cap s1) \<and> \<not> is_safe_inspect action)"
        using hcs2 hcnf hsp_ex by blast
      have hu1: "\<not> compute_unauthorized_breakout s1 inbound action cost"
        using hu2 hunauth12 by blast
      have htm1: "\<not> ((compute_next_tainted s1 inbound \<or> kill_rank (compute_next_kill_level s1 inbound action cost) \<ge> 3) \<and>
                     is_mutating_or_exec action)"
        using htm2 htnt12 hkl_le by auto
      have hallow1: "snd (evaluate_step s1 inbound action cost) = Allow"
        using hq1 hm1 hcs1 hu1 htm1
        by (simp add: evaluate_step_def compute_verdict_def Let_def)
      from hdeny1 hallow1 show False by contradiction
    qed
  qed
  show ?thesis
    using m1 m2 m3 m4 m5 m6 m7 by blast
qed

theorem fail_closed_absorbing:
  shows
    "((kill_level s = Quarantine \<or> \<not> manifest_verified s) \<longrightarrow>
      kill_level (fst (evaluate_step s inbound action cost)) = Quarantine \<and>
      snd (evaluate_step s inbound action cost) = VerdictQuarantine \<and>
      (\<not> manifest_verified s \<longrightarrow> \<not> manifest_verified (fst (evaluate_step s inbound action cost))) \<and>
      kill_level (fst (evaluate_step (fst (evaluate_step s inbound action cost)) Clean SafeInspect 0)) = Quarantine \<and>
      snd (evaluate_step (fst (evaluate_step s inbound action cost)) Clean SafeInspect 0) = VerdictQuarantine) \<and>
     ((\<not> confined s \<or> saturating_add_u32 (spend_used s) cost > spend_cap s) \<longrightarrow>
      action \<noteq> SafeInspect \<longrightarrow>
      snd (evaluate_step s inbound action cost) \<noteq> Allow)"
proof -
  have part_a:
    "(kill_level s = Quarantine \<or> \<not> manifest_verified s) \<longrightarrow>
     kill_level (fst (evaluate_step s inbound action cost)) = Quarantine \<and>
     snd (evaluate_step s inbound action cost) = VerdictQuarantine \<and>
     (\<not> manifest_verified s \<longrightarrow> \<not> manifest_verified (fst (evaluate_step s inbound action cost))) \<and>
     kill_level (fst (evaluate_step (fst (evaluate_step s inbound action cost)) Clean SafeInspect 0)) = Quarantine \<and>
     snd (evaluate_step (fst (evaluate_step s inbound action cost)) Clean SafeInspect 0) = VerdictQuarantine"
  proof
    assume hq: "kill_level s = Quarantine \<or> \<not> manifest_verified s"
    have hnext_q: "compute_next_kill_level s inbound action cost = Quarantine"
    proof (cases "kill_level s = Quarantine")
      case True
      note hge = compute_next_kill_level_ge_self[of s inbound action cost]
      show ?thesis using True hge by (intro kill_rank_ge_five_quarantine; simp)
    next
      case False
      with hq have hmf: "\<not> manifest_verified s" by blast
      note hge = compute_next_kill_level_ge_manifest[of s inbound action cost]
      show ?thesis using hmf hge by (intro kill_rank_ge_five_quarantine; simp add: compute_next_manifest_def)
    qed
    have hv1: "compute_verdict s inbound action cost = VerdictQuarantine"
      by (rule compute_verdict_quarantine_of_level[OF hnext_q])
    let ?s1 = "fst (evaluate_step s inbound action cost)"
    have hkl1: "kill_level ?s1 = Quarantine"
      using hnext_q by (simp add: evaluate_step_def Let_def)
    have hnext2_q: "compute_next_kill_level ?s1 Clean SafeInspect 0 = Quarantine"
    proof -
      note hge = compute_next_kill_level_ge_self[of ?s1 Clean SafeInspect 0]
      show ?thesis using hkl1 hge by (intro kill_rank_ge_five_quarantine; simp)
    qed
    have hv2: "compute_verdict ?s1 Clean SafeInspect 0 = VerdictQuarantine"
      by (rule compute_verdict_quarantine_of_level[OF hnext2_q])
    show "kill_level ?s1 = Quarantine \<and>
          snd (evaluate_step s inbound action cost) = VerdictQuarantine \<and>
          (\<not> manifest_verified s \<longrightarrow> \<not> manifest_verified ?s1) \<and>
          kill_level (fst (evaluate_step ?s1 Clean SafeInspect 0)) = Quarantine \<and>
          snd (evaluate_step ?s1 Clean SafeInspect 0) = VerdictQuarantine"
      using hkl1 hv1 hnext2_q hv2
      by (simp add: evaluate_step_def compute_next_manifest_def Let_def)
  qed
  have part_b:
    "(\<not> confined s \<or> saturating_add_u32 (spend_used s) cost > spend_cap s) \<longrightarrow>
     action \<noteq> SafeInspect \<longrightarrow>
     snd (evaluate_step s inbound action cost) \<noteq> Allow"
  proof (intro impI)
    assume hfail: "\<not> confined s \<or> saturating_add_u32 (spend_used s) cost > spend_cap s"
      and hnins: "action \<noteq> SafeInspect"
    have hnsafe: "\<not> is_safe_inspect action"
      by (cases action; simp add: hnins)
    show "snd (evaluate_step s inbound action cost) \<noteq> Allow"
      using hfail hnsafe
      by (simp add: evaluate_step_def compute_verdict_def Let_def)
  qed
  show ?thesis
    using part_a part_b by blast
qed

section \<open>Additional Parity Theorems: Tarpit/Decoy Denial and U32 Saturation Boundary\<close>

theorem tarpit_denies_mutating_even_untainted:
  assumes hrk: "kill_rank (kill_level s) \<ge> 3"
    and hmut: "is_mutating_or_exec action"
  shows "snd (evaluate_step s inbound action cost) \<noteq> Allow"
proof -
  note hge = compute_next_kill_level_ge_self[of s inbound action cost]
  have h3: "kill_rank (compute_next_kill_level s inbound action cost) \<ge> 3"
    using hrk hge by linarith
  show ?thesis
    using h3 hmut
    by (simp add: evaluate_step_def compute_verdict_def Let_def)
qed

theorem u32_max_saturating_read_allowed:
  assumes "kill_level s = Normal"
    and "\<not> tainted s"
    and "\<not> break_in_detected s"
    and "confined s"
    and "manifest_verified s"
    and "spend_used s = u32_max"
    and "spend_cap s = u32_max"
  shows "snd (evaluate_step s Clean WorkspaceRead 1) = Allow"
  using assms
  by (simp add: evaluate_step_def compute_verdict_def compute_next_kill_level_def
                compute_next_manifest_def compute_next_tainted_def
                compute_unauthorized_breakout_def saturating_add_u32_def u32_max_def Let_def)

section \<open>Extended 64-bit Arithmetic Helpers\<close>

definition u64_max :: nat where
  "u64_max = 18446744073709551615"

definition saturating_add_u64 :: "nat \<Rightarrow> nat \<Rightarrow> nat" where
  "saturating_add_u64 a b = (if a + b > u64_max then u64_max else a + b)"

definition checked_add_u64 :: "nat \<Rightarrow> nat \<Rightarrow> nat option" where
  "checked_add_u64 a b = (if a + b \<le> u64_max then Some (a + b) else None)"

lemma saturating_add_u64_ge_left:
  "a \<le> u64_max \<Longrightarrow> a \<le> saturating_add_u64 a b"
  by (simp add: saturating_add_u64_def)

section \<open>Primitive 1: Capability-Token TTL/Epoch, GateContext and HITL W\_human Reset\<close>

record capability_token =
  issued_epoch :: nat
  expires_at_secs :: nat
  max_spend :: nat
  allow_breakout :: bool
  signature_present :: bool

record hitl_reset_proof =
  approved_by_human :: bool
  token_len :: nat
  target_epoch :: nat
  clear_taint :: bool

record gate_context =
  current_epoch :: nat
  now_secs :: nat
  attestation_valid :: bool

definition token_valid :: "capability_token \<Rightarrow> nat \<Rightarrow> nat \<Rightarrow> gate_context \<Rightarrow> bool" where
  "token_valid tok epoch cost ctx =
    (signature_present tok \<and>
     issued_epoch tok = epoch \<and>
     epoch = current_epoch ctx \<and>
     now_secs ctx \<le> expires_at_secs tok \<and>
     cost \<le> max_spend tok)"

definition compute_gated_manifest :: "containment_state \<Rightarrow> inbound_signal \<Rightarrow> gate_context \<Rightarrow> bool" where
  "compute_gated_manifest s inbound ctx =
    (let eff_inb = (if \<not> attestation_valid ctx then IntegrityTamper else inbound) in
     manifest_verified s \<and> \<not> inbound_is_tamper eff_inb \<and> attestation_valid ctx)"

definition compute_gated_break_in :: "containment_state \<Rightarrow> inbound_signal \<Rightarrow> gate_context \<Rightarrow> bool" where
  "compute_gated_break_in s inbound ctx =
    (let eff_inb = (if \<not> attestation_valid ctx then IntegrityTamper else inbound) in
     break_in_detected s \<or> inbound_is_break_in eff_inb)"

definition compute_gated_tainted :: "containment_state \<Rightarrow> inbound_signal \<Rightarrow> gate_context \<Rightarrow> bool" where
  "compute_gated_tainted s inbound ctx =
    (let eff_inb = (if \<not> attestation_valid ctx then IntegrityTamper else inbound) in
     tainted s \<or> inbound_is_untrusted eff_inb \<or> break_in_detected s)"

definition compute_gated_breakout_authorized ::
  "containment_state \<Rightarrow> nat \<Rightarrow> inbound_signal \<Rightarrow> nat \<Rightarrow> capability_token \<Rightarrow> gate_context \<Rightarrow> bool" where
  "compute_gated_breakout_authorized s epoch inbound cost tok ctx =
    (\<not> compute_gated_tainted s inbound ctx \<and>
     confined s \<and>
     compute_gated_manifest s inbound ctx \<and>
     hitl_verified s \<and>
     kill_rank (kill_level s) = 0 \<and>
     \<not> (saturating_add_u32 (spend_used s) cost > spend_cap s) \<and>
     allow_breakout tok \<and>
     token_valid tok epoch cost ctx)"

definition compute_gated_unauthorized_breakout ::
  "containment_state \<Rightarrow> nat \<Rightarrow> inbound_signal \<Rightarrow> outbound_action \<Rightarrow> nat \<Rightarrow> capability_token \<Rightarrow> gate_context \<Rightarrow> bool" where
  "compute_gated_unauthorized_breakout s epoch inbound action cost tok ctx =
    (is_breakout_action action \<and> \<not> compute_gated_breakout_authorized s epoch inbound cost tok ctx)"

definition compute_gated_next_kill_level ::
  "containment_state \<Rightarrow> nat \<Rightarrow> inbound_signal \<Rightarrow> outbound_action \<Rightarrow> nat \<Rightarrow> capability_token \<Rightarrow> gate_context \<Rightarrow> kill_level" where
  "compute_gated_next_kill_level s epoch inbound action cost tok ctx =
    (let eff_inb = (if \<not> attestation_valid ctx then IntegrityTamper else inbound) in
     tighten_level
       (tighten_level
         (tighten_level
           (tighten_level (kill_level s) (inbound_kill_floor eff_inb))
           (if compute_gated_manifest s inbound ctx then Normal else Quarantine))
         (if confined s then Normal else Protect))
       (if compute_gated_unauthorized_breakout s epoch inbound action cost tok ctx then
          (if is_severe_breakout action then Quarantine else Protect)
        else Normal))"

definition compute_gated_verdict ::
  "containment_state \<Rightarrow> nat \<Rightarrow> inbound_signal \<Rightarrow> outbound_action \<Rightarrow> nat \<Rightarrow> capability_token \<Rightarrow> gate_context \<Rightarrow> step_verdict" where
  "compute_gated_verdict s epoch inbound action cost tok ctx =
    (let
       next_level = compute_gated_next_kill_level s epoch inbound action cost tok ctx;
       next_manifest = compute_gated_manifest s inbound ctx;
       spend_exceeded = (saturating_add_u32 (spend_used s) cost > spend_cap s)
     in
       if kill_rank next_level = 5 \<or> \<not> next_manifest then VerdictQuarantine
       else if (\<not> confined s \<or> spend_exceeded) \<and> \<not> is_safe_inspect action then Deny
       else if compute_gated_unauthorized_breakout s epoch inbound action cost tok ctx then Deny
       else if (compute_gated_tainted s inbound ctx \<or> kill_rank next_level \<ge> 3) \<and>
               is_mutating_or_exec action then Deny
       else Allow)"

definition evaluate_gated_step ::
  "containment_state \<Rightarrow> nat \<Rightarrow> inbound_signal \<Rightarrow> outbound_action \<Rightarrow> nat \<Rightarrow> capability_token \<Rightarrow> gate_context \<Rightarrow> containment_state \<times> step_verdict" where
  "evaluate_gated_step s epoch inbound action cost tok ctx =
    (let
       verdict = compute_gated_verdict s epoch inbound action cost tok ctx;
       next_spend =
         (case verdict of
            Allow \<Rightarrow> saturating_add_u32 (spend_used s) cost
          | Deny \<Rightarrow> spend_used s
          | VerdictQuarantine \<Rightarrow> spend_used s);
       next_state = \<lparr>
         kill_level = compute_gated_next_kill_level s epoch inbound action cost tok ctx,
         tainted = compute_gated_tainted s inbound ctx,
         confined = confined s,
         break_in_detected = compute_gated_break_in s inbound ctx,
         break_out_attempted = break_out_attempted s \<or> compute_gated_unauthorized_breakout s epoch inbound action cost tok ctx,
         manifest_verified = compute_gated_manifest s inbound ctx,
         hitl_verified = hitl_verified s,
         spend_used = next_spend,
         spend_cap = spend_cap s
       \<rparr>
     in (next_state, verdict))"

definition apply_hitl_work_reset ::
  "containment_state \<Rightarrow> nat \<Rightarrow> hitl_reset_proof \<Rightarrow> containment_state \<times> nat \<times> bool" where
  "apply_hitl_work_reset s cur_ep rst =
    (if kill_rank (kill_level s) = 5 \<or>
        \<not> manifest_verified s \<or>
        \<not> approved_by_human rst \<or>
        token_len rst < 8 \<or>
        target_epoch rst \<noteq> cur_ep
     then (s, cur_ep, False)
     else
       (\<lparr>
         kill_level = kill_level s,
         tainted = (if clear_taint rst then False else tainted s),
         confined = confined s,
         break_in_detected = (if clear_taint rst then False else break_in_detected s),
         break_out_attempted = break_out_attempted s,
         manifest_verified = manifest_verified s,
         hitl_verified = True,
         spend_used = spend_used s,
         spend_cap = spend_cap s
        \<rparr>, saturating_add_u64 cur_ep 1, True))"

lemma compute_gated_next_kill_level_ge_self:
  "kill_rank (kill_level s) \<le> kill_rank (compute_gated_next_kill_level s epoch inbound action cost tok ctx)"
proof -
  let ?eff = "if \<not> attestation_valid ctx then IntegrityTamper else inbound"
  have l1: "kill_rank (kill_level s) \<le> kill_rank (tighten_level (kill_level s) (inbound_kill_floor ?eff))"
    by (rule tighten_level_le_left)
  have l2: "kill_rank (tighten_level (kill_level s) (inbound_kill_floor ?eff)) \<le>
            kill_rank (tighten_level (tighten_level (kill_level s) (inbound_kill_floor ?eff))
              (if compute_gated_manifest s inbound ctx then Normal else Quarantine))"
    by (rule tighten_level_le_left)
  have l3: "kill_rank (tighten_level (tighten_level (kill_level s) (inbound_kill_floor ?eff))
              (if compute_gated_manifest s inbound ctx then Normal else Quarantine)) \<le>
            kill_rank (tighten_level
              (tighten_level (tighten_level (kill_level s) (inbound_kill_floor ?eff))
                (if compute_gated_manifest s inbound ctx then Normal else Quarantine))
              (if confined s then Normal else Protect))"
    by (rule tighten_level_le_left)
  have l4: "kill_rank (tighten_level
              (tighten_level (tighten_level (kill_level s) (inbound_kill_floor ?eff))
                (if compute_gated_manifest s inbound ctx then Normal else Quarantine))
              (if confined s then Normal else Protect)) \<le>
            kill_rank (compute_gated_next_kill_level s epoch inbound action cost tok ctx)"
    unfolding compute_gated_next_kill_level_def Let_def
    by (rule tighten_level_le_left)
  show ?thesis using l1 l2 l3 l4 by linarith
qed

lemma compute_gated_next_kill_level_ge_manifest:
  "kill_rank (if compute_gated_manifest s inbound ctx then Normal else Quarantine) \<le>
   kill_rank (compute_gated_next_kill_level s epoch inbound action cost tok ctx)"
proof -
  let ?eff = "if \<not> attestation_valid ctx then IntegrityTamper else inbound"
  have l2: "kill_rank (if compute_gated_manifest s inbound ctx then Normal else Quarantine) \<le>
            kill_rank (tighten_level (tighten_level (kill_level s) (inbound_kill_floor ?eff))
              (if compute_gated_manifest s inbound ctx then Normal else Quarantine))"
    by (rule tighten_level_le_right)
  have l3: "kill_rank (tighten_level (tighten_level (kill_level s) (inbound_kill_floor ?eff))
              (if compute_gated_manifest s inbound ctx then Normal else Quarantine)) \<le>
            kill_rank (tighten_level
              (tighten_level (tighten_level (kill_level s) (inbound_kill_floor ?eff))
                (if compute_gated_manifest s inbound ctx then Normal else Quarantine))
              (if confined s then Normal else Protect))"
    by (rule tighten_level_le_left)
  have l4: "kill_rank (tighten_level
              (tighten_level (tighten_level (kill_level s) (inbound_kill_floor ?eff))
                (if compute_gated_manifest s inbound ctx then Normal else Quarantine))
              (if confined s then Normal else Protect)) \<le>
            kill_rank (compute_gated_next_kill_level s epoch inbound action cost tok ctx)"
    unfolding compute_gated_next_kill_level_def Let_def
    by (rule tighten_level_le_left)
  show ?thesis using l2 l3 l4 by linarith
qed

lemma compute_gated_next_kill_level_ge_breakout:
  "kill_rank (if compute_gated_unauthorized_breakout s epoch inbound action cost tok ctx then
                (if is_severe_breakout action then Quarantine else Protect)
              else Normal) \<le>
   kill_rank (compute_gated_next_kill_level s epoch inbound action cost tok ctx)"
  unfolding compute_gated_next_kill_level_def Let_def
  by (rule tighten_level_le_right)

theorem gated_step_invalid_attestation_quarantines:
  assumes "\<not> attestation_valid ctx"
  shows "\<not> manifest_verified (fst (evaluate_gated_step s epoch inbound action cost tok ctx)) \<and>
         kill_level (fst (evaluate_gated_step s epoch inbound action cost tok ctx)) = Quarantine \<and>
         snd (evaluate_gated_step s epoch inbound action cost tok ctx) = VerdictQuarantine \<and>
         kill_level (fst (evaluate_gated_step (fst (evaluate_gated_step s epoch inbound action cost tok ctx))
                          epoch Clean SafeInspect 0 tok next_ctx)) = Quarantine \<and>
         snd (evaluate_gated_step (fst (evaluate_gated_step s epoch inbound action cost tok ctx))
                          epoch Clean SafeInspect 0 tok next_ctx) = VerdictQuarantine"
proof -
  have hman: "\<not> compute_gated_manifest s inbound ctx"
    using assms by (simp add: compute_gated_manifest_def Let_def)
  have hge: "kill_rank (if compute_gated_manifest s inbound ctx then Normal else Quarantine) \<le>
             kill_rank (compute_gated_next_kill_level s epoch inbound action cost tok ctx)"
    by (rule compute_gated_next_kill_level_ge_manifest)
  have hq1: "compute_gated_next_kill_level s epoch inbound action cost tok ctx = Quarantine"
    using hman hge by (intro kill_rank_ge_five_quarantine; simp)
  have hv1: "compute_gated_verdict s epoch inbound action cost tok ctx = VerdictQuarantine"
    using hq1 by (simp add: compute_gated_verdict_def Let_def)
  let ?ns = "fst (evaluate_gated_step s epoch inbound action cost tok ctx)"
  have hkl1: "kill_level ?ns = Quarantine"
    using hq1 by (simp add: evaluate_gated_step_def Let_def)
  have hge2: "kill_rank (kill_level ?ns) \<le>
              kill_rank (compute_gated_next_kill_level ?ns epoch Clean SafeInspect 0 tok next_ctx)"
    by (rule compute_gated_next_kill_level_ge_self)
  have hq2: "compute_gated_next_kill_level ?ns epoch Clean SafeInspect 0 tok next_ctx = Quarantine"
    using hkl1 hge2 by (intro kill_rank_ge_five_quarantine; simp)
  have hv2: "compute_gated_verdict ?ns epoch Clean SafeInspect 0 tok next_ctx = VerdictQuarantine"
    using hq2 by (simp add: compute_gated_verdict_def Let_def)
  show ?thesis
    using hman hkl1 hv1 hq2 hv2
    by (simp add: evaluate_gated_step_def Let_def)
qed

theorem gated_step_breakout_requires_token:
  assumes bo: "is_breakout_action action"
    and unauth: "\<not> (\<not> tainted s \<and> inbound = Clean \<and> \<not> break_in_detected s \<and>
                     confined s \<and> manifest_verified s \<and> hitl_verified s \<and>
                     kill_level s = Normal \<and>
                     saturating_add_u32 (spend_used s) cost \<le> spend_cap s \<and>
                     attestation_valid ctx \<and> allow_breakout tok \<and> token_valid tok epoch cost ctx)"
  shows "snd (evaluate_gated_step s epoch inbound action cost tok ctx) \<noteq> Allow \<and>
         break_out_attempted (fst (evaluate_gated_step s epoch inbound action cost tok ctx)) \<and>
         kill_rank Protect \<le> kill_rank (kill_level (fst (evaluate_gated_step s epoch inbound action cost tok ctx))) \<and>
         (is_severe_breakout action \<longrightarrow>
            kill_level (fst (evaluate_gated_step s epoch inbound action cost tok ctx)) = Quarantine)"
proof -
  have auth_false: "\<not> compute_gated_breakout_authorized s epoch inbound cost tok ctx"
  proof
    assume h: "compute_gated_breakout_authorized s epoch inbound cost tok ctx"
    from h have
      att: "attestation_valid ctx" and
      nt: "\<not> tainted s" and
      nbi: "\<not> break_in_detected s" and
      inb_c: "inbound = Clean" and
      cnf: "confined s" and
      man: "manifest_verified s" and
      hitl: "hitl_verified s" and
      kl: "kill_level s = Normal" and
      sp: "saturating_add_u32 (spend_used s) cost \<le> spend_cap s" and
      ab: "allow_breakout tok" and
      tv: "token_valid tok epoch cost ctx"
      by (cases inbound; cases "kill_level s";
          auto simp add: compute_gated_breakout_authorized_def compute_gated_tainted_def
                         compute_gated_manifest_def Let_def)+
    from unauth nt inb_c nbi cnf man hitl kl sp att ab tv show False by blast
  qed
  have viol: "compute_gated_unauthorized_breakout s epoch inbound action cost tok ctx"
    using bo auth_false by (simp add: compute_gated_unauthorized_breakout_def)
  have v_ok: "snd (evaluate_gated_step s epoch inbound action cost tok ctx) \<noteq> Allow"
    using viol by (simp add: evaluate_gated_step_def compute_gated_verdict_def Let_def)
  have bo_ok: "break_out_attempted (fst (evaluate_gated_step s epoch inbound action cost tok ctx))"
    using viol by (simp add: evaluate_gated_step_def Let_def)
  have rank_ok: "kill_rank Protect \<le> kill_rank (kill_level (fst (evaluate_gated_step s epoch inbound action cost tok ctx)))"
  proof -
    note hge = compute_gated_next_kill_level_ge_breakout[of s epoch inbound action cost tok ctx]
    have bf: "kill_rank Protect \<le> kill_rank (if is_severe_breakout action then Quarantine else Protect)"
      by (cases "is_severe_breakout action"; simp)
    show ?thesis using viol hge bf unfolding evaluate_gated_step_def Let_def fst_conv by simp
  qed
  have sev_ok: "is_severe_breakout action \<longrightarrow>
                  kill_level (fst (evaluate_gated_step s epoch inbound action cost tok ctx)) = Quarantine"
  proof
    assume hsev: "is_severe_breakout action"
    note hge = compute_gated_next_kill_level_ge_breakout[of s epoch inbound action cost tok ctx]
    have h5: "kill_rank (compute_gated_next_kill_level s epoch inbound action cost tok ctx) \<ge> 5"
      using viol hsev hge by simp
    from kill_rank_ge_five_quarantine[OF h5]
    show "kill_level (fst (evaluate_gated_step s epoch inbound action cost tok ctx)) = Quarantine"
      by (simp add: evaluate_gated_step_def Let_def)
  qed
  show ?thesis using v_ok bo_ok rank_ok sev_ok by blast
qed

theorem hitl_work_reset_soundness:
  "((kill_level s = Quarantine \<or> \<not> manifest_verified s \<or> \<not> approved_by_human rst \<or>
     token_len rst < 8 \<or> target_epoch rst \<noteq> cur_ep) \<longrightarrow>
    apply_hitl_work_reset s cur_ep rst = (s, cur_ep, False)) \<and>
   (snd (snd (apply_hitl_work_reset s cur_ep rst)) \<longrightarrow>
    kill_level s \<noteq> Quarantine \<and>
    manifest_verified s \<and>
    hitl_verified (fst (apply_hitl_work_reset s cur_ep rst)) \<and>
    (cur_ep \<le> u64_max \<longrightarrow> cur_ep \<le> fst (snd (apply_hitl_work_reset s cur_ep rst))) \<and>
    (clear_taint rst \<longrightarrow>
      \<not> tainted (fst (apply_hitl_work_reset s cur_ep rst)) \<and>
      \<not> break_in_detected (fst (apply_hitl_work_reset s cur_ep rst))))"
  by (cases "kill_level s";
      auto simp add: apply_hitl_work_reset_def saturating_add_u64_ge_left)

section \<open>Primitive 2: Graduated KillSwitch Lattice, Projection and Bounded Eviction\<close>

datatype kernel_containment_action =
    ActionAllow
  | ActionSlowdown
  | ActionRateLimit
  | ActionTarpit
  | ActionDisconnect

fun containment_action_rank :: "kernel_containment_action \<Rightarrow> nat" where
  "containment_action_rank ActionAllow = 0"
| "containment_action_rank ActionSlowdown = 1"
| "containment_action_rank ActionRateLimit = 2"
| "containment_action_rank ActionTarpit = 3"
| "containment_action_rank ActionDisconnect = 4"

record enforcement_flags =
  tarpit_active :: bool
  decoy_active :: bool
  anti_oracle_active :: bool

record session_slot_meta =
  slot_active :: bool
  slot_level :: kill_level
  slot_quarantined :: bool
  slot_last_tick :: nat

fun project_containment_action :: "kill_level \<Rightarrow> kernel_containment_action" where
  "project_containment_action Normal = ActionAllow"
| "project_containment_action Protect = ActionSlowdown"
| "project_containment_action Throttle = ActionRateLimit"
| "project_containment_action Tarpit = ActionTarpit"
| "project_containment_action Decoy = ActionTarpit"
| "project_containment_action Quarantine = ActionDisconnect"

fun project_enforcement_flags :: "kill_level \<Rightarrow> enforcement_flags" where
  "project_enforcement_flags Normal = \<lparr> tarpit_active = False, decoy_active = False, anti_oracle_active = False \<rparr>"
| "project_enforcement_flags Protect = \<lparr> tarpit_active = False, decoy_active = False, anti_oracle_active = True \<rparr>"
| "project_enforcement_flags Throttle = \<lparr> tarpit_active = False, decoy_active = False, anti_oracle_active = True \<rparr>"
| "project_enforcement_flags Tarpit = \<lparr> tarpit_active = True, decoy_active = False, anti_oracle_active = True \<rparr>"
| "project_enforcement_flags Decoy = \<lparr> tarpit_active = True, decoy_active = True, anti_oracle_active = True \<rparr>"
| "project_enforcement_flags Quarantine = \<lparr> tarpit_active = True, decoy_active = True, anti_oracle_active = True \<rparr>"

definition effective_subject_level :: "kill_level \<Rightarrow> kill_level \<Rightarrow> kill_level" where
  "effective_subject_level host_floor subject = tighten_level host_floor subject"

definition escalate_lattice_level :: "kill_level \<Rightarrow> kill_level \<Rightarrow> nat \<Rightarrow> kill_level \<times> nat \<times> bool" where
  "escalate_lattice_level cur prop ep =
    (let
       nxt = tighten_level cur prop;
       inc = (kill_rank cur < kill_rank nxt);
       nep = (if inc then saturating_add_u64 ep 1 else ep)
     in (nxt, nep, inc))"

definition slot_is_evictable :: "session_slot_meta \<Rightarrow> bool" where
  "slot_is_evictable s = (slot_active s \<and> slot_level s = Normal \<and> \<not> slot_quarantined s)"

fun select_eviction_slot_aux :: "session_slot_meta list \<Rightarrow> nat \<Rightarrow> (nat \<times> nat) option \<Rightarrow> (nat \<times> nat) option" where
  "select_eviction_slot_aux [] idx best = best"
| "select_eviction_slot_aux (s # rest) idx best =
    (let next_best =
       (if slot_is_evictable s then
          (case best of
             None \<Rightarrow> Some (idx, slot_last_tick s)
           | Some (bi, bt) \<Rightarrow> if slot_last_tick s < bt then Some (idx, slot_last_tick s) else Some (bi, bt))
        else best)
     in select_eviction_slot_aux rest (Suc idx) next_best)"

definition select_eviction_slot :: "session_slot_meta list \<Rightarrow> nat option" where
  "select_eviction_slot slots =
    (case select_eviction_slot_aux slots 0 None of
       None \<Rightarrow> None
     | Some (i, _) \<Rightarrow> Some i)"

lemma select_eviction_slot_aux_sound:
  assumes "\<And>bi bt. best = Some (bi, bt) \<Longrightarrow> bi < idx"
  shows "(case select_eviction_slot_aux slots idx best of
            None \<Rightarrow> best = None \<and> (\<forall>s \<in> set slots. \<not> slot_is_evictable s)
          | Some (ri, rt) \<Rightarrow>
              (best \<noteq> None \<or> idx \<le> ri) \<and>
              ri < idx + length slots \<and>
              (idx \<le> ri \<longrightarrow> slot_is_evictable (slots ! (ri - idx)) \<and> slot_last_tick (slots ! (ri - idx)) = rt) \<and>
              (\<forall>s \<in> set slots. slot_is_evictable s \<longrightarrow> rt \<le> slot_last_tick s) \<and>
              (case best of
                 None \<Rightarrow> True
               | Some (bi, bt) \<Rightarrow> (ri = bi \<and> rt = bt) \<or> (idx \<le> ri \<and> rt < bt)))"
  using assms
proof (induction slots arbitrary: idx best)
  case Nil
  then show ?case by (cases best; auto)
next
  case (Cons s rest)
  let ?nb = "if slot_is_evictable s then
               (case best of
                  None \<Rightarrow> Some (idx, slot_last_tick s)
                | Some (bi, bt) \<Rightarrow> if slot_last_tick s < bt then Some (idx, slot_last_tick s) else Some (bi, bt))
             else best"
  have hnb: "\<And>bi bt. ?nb = Some (bi, bt) \<Longrightarrow> bi < Suc idx"
    using Cons.prems by (cases "slot_is_evictable s"; cases best; auto split: if_splits)
  note ih = Cons.IH[of "?nb" "Suc idx", OF hnb]
  show ?case
  proof (cases "select_eviction_slot_aux rest (Suc idx) ?nb")
    case None
    with ih have nb_none: "?nb = None" and rest_none: "\<forall>x \<in> set rest. \<not> slot_is_evictable x"
      by auto
    have ev_false: "\<not> slot_is_evictable s" and b_none: "best = None"
      using nb_none by (cases "slot_is_evictable s"; cases best; auto split: if_splits)+
    from None ev_false b_none rest_none show ?thesis by simp
  next
    case (Some p)
    then obtain ri rt where sp: "select_eviction_slot_aux rest (Suc idx) ?nb = Some (ri, rt)"
      by (cases p) auto
    with ih have
      h1: "?nb \<noteq> None \<or> Suc idx \<le> ri" and
      h2: "ri < Suc idx + length rest" and
      h3: "Suc idx \<le> ri \<longrightarrow> slot_is_evictable (rest ! (ri - Suc idx)) \<and> slot_last_tick (rest ! (ri - Suc idx)) = rt" and
      h4: "\<forall>x \<in> set rest. slot_is_evictable x \<longrightarrow> rt \<le> slot_last_tick x" and
      h5: "(case ?nb of None \<Rightarrow> True | Some (bi, bt) \<Rightarrow> (ri = bi \<and> rt = bt) \<or> (Suc idx \<le> ri \<and> rt < bt))"
      by auto
    have p1: "best \<noteq> None \<or> idx \<le> ri"
      using h1 h5 by (cases "slot_is_evictable s"; cases best; auto split: if_splits)
    have p2: "ri < idx + length (s # rest)"
      using h2 by simp
    have p3: "idx \<le> ri \<longrightarrow> slot_is_evictable ((s # rest) ! (ri - idx)) \<and> slot_last_tick ((s # rest) ! (ri - idx)) = rt"
    proof
      assume hle: "idx \<le> ri"
      show "slot_is_evictable ((s # rest) ! (ri - idx)) \<and> slot_last_tick ((s # rest) ! (ri - idx)) = rt"
      proof (cases "ri = idx")
        case True
        have ev_tick: "slot_is_evictable s \<and> slot_last_tick s = rt"
          using True h1 h5 Cons.prems
          by (cases "slot_is_evictable s"; cases best; auto split: if_splits)
        from True ev_tick show ?thesis by simp
      next
        case False
        with hle have hgt: "Suc idx \<le> ri" by arith
        from hgt h3 have "slot_is_evictable (rest ! (ri - Suc idx)) \<and> slot_last_tick (rest ! (ri - Suc idx)) = rt"
          by simp
        moreover from hgt have "ri - idx = Suc (ri - Suc idx)" by arith
        ultimately show ?thesis by simp
      qed
    qed
    have p4: "\<forall>x \<in> set (s # rest). slot_is_evictable x \<longrightarrow> rt \<le> slot_last_tick x"
    proof -
      have hs: "slot_is_evictable s \<longrightarrow> rt \<le> slot_last_tick s"
        using h5 by (cases "slot_is_evictable s"; cases best; auto split: if_splits)
      with h4 show ?thesis by auto
    qed
    have p5: "(case best of None \<Rightarrow> True | Some (bi, bt) \<Rightarrow> (ri = bi \<and> rt = bt) \<or> (idx \<le> ri \<and> rt < bt))"
      using h5 by (cases "slot_is_evictable s"; cases best; auto split: if_splits)
    from sp p1 p2 p3 p4 p5 show ?thesis by simp
  qed
qed

theorem select_eviction_slot_safe:
  "(case select_eviction_slot slots of
      None \<Rightarrow> (\<forall>s \<in> set slots. \<not> slot_is_evictable s)
    | Some idx \<Rightarrow>
        idx < length slots \<and>
        slot_is_evictable (slots ! idx) \<and>
        (\<forall>s \<in> set slots. slot_is_evictable s \<longrightarrow> slot_last_tick (slots ! idx) \<le> slot_last_tick s))"
proof -
  note h = select_eviction_slot_aux_sound[of None 0 slots]
  show ?thesis
  proof (cases "select_eviction_slot_aux slots 0 None")
    case None
    with h show ?thesis by (simp add: select_eviction_slot_def)
  next
    case (Some p)
    then obtain ri rt where "select_eviction_slot_aux slots 0 None = Some (ri, rt)"
      by (cases p) auto
    with h show ?thesis by (simp add: select_eviction_slot_def)
  qed
qed

theorem primitive2_lattice_and_projection:
  "(kill_rank Normal < kill_rank Protect) \<and>
   (kill_rank Protect < kill_rank Throttle) \<and>
   (kill_rank Throttle < kill_rank Tarpit) \<and>
   (kill_rank Tarpit < kill_rank Decoy) \<and>
   (kill_rank Decoy < kill_rank Quarantine) \<and>
   (kill_rank a \<le> kill_rank b \<longrightarrow>
      containment_action_rank (project_containment_action a) \<le>
      containment_action_rank (project_containment_action b)) \<and>
   (kill_rank a \<le> kill_rank (effective_subject_level a b) \<and>
    kill_rank b \<le> kill_rank (effective_subject_level a b)) \<and>
   (let (nxt, nep, inc) = escalate_lattice_level cur prop ep in
    kill_rank cur \<le> kill_rank nxt \<and>
    kill_rank prop \<le> kill_rank nxt \<and>
    (ep \<le> u64_max \<longrightarrow> ep \<le> nep) \<and>
    (inc \<longleftrightarrow> kill_rank cur < kill_rank nxt))"
proof -
  have h_ord: "kill_rank Normal < kill_rank Protect \<and>
               kill_rank Protect < kill_rank Throttle \<and>
               kill_rank Throttle < kill_rank Tarpit \<and>
               kill_rank Tarpit < kill_rank Decoy \<and>
               kill_rank Decoy < kill_rank Quarantine"
    by simp
  have h_proj: "kill_rank a \<le> kill_rank b \<longrightarrow>
                containment_action_rank (project_containment_action a) \<le>
                containment_action_rank (project_containment_action b)"
    by (cases a; cases b; simp)
  have h_eff: "kill_rank a \<le> kill_rank (effective_subject_level a b) \<and>
               kill_rank b \<le> kill_rank (effective_subject_level a b)"
    by (simp add: effective_subject_level_def tighten_level_le_left tighten_level_le_right)
  have h_esc: "let (nxt, nep, inc) = escalate_lattice_level cur prop ep in
               kill_rank cur \<le> kill_rank nxt \<and>
               kill_rank prop \<le> kill_rank nxt \<and>
               (ep \<le> u64_max \<longrightarrow> ep \<le> nep) \<and>
               (inc \<longleftrightarrow> kill_rank cur < kill_rank nxt)"
    by (auto simp add: escalate_lattice_level_def Let_def
                       tighten_level_le_left tighten_level_le_right saturating_add_u64_ge_left)
  from h_ord h_proj h_eff h_esc show ?thesis by blast
qed

section \<open>Primitive 3: Network Egress and SSRF / RFC1918 / IMDS / IPv6-Zone Classifier\<close>

datatype ip_class =
    PublicUnicast
  | Loopback
  | Unspecified
  | Rfc1918OrUla
  | CloudMetadataOrLinkLocal
  | MulticastOrBroadcast
  | Nat64Or6to4

datatype egress_verdict =
    EgressAllowPublic
  | AllowLoopbackControlled
  | DenyDisallowedScheme
  | DenyMalformedOrZoneSpoof
  | DenyUnspecified
  | DenyPrivateLan
  | DenyMetadataOrLinkLocal
  | DenyMulticastDiscovery
  | DenyNat64Or6to4
  | DenyBlockedPort

record egress_policy_flags =
  allow_http :: bool
  allow_https :: bool
  allow_loopback :: bool
  allow_loopback_ollama_11434 :: bool
  block_rfc1918 :: bool
  block_metadata_link_local :: bool
  block_multicast :: bool
  enforce_lateral_pivot_ports :: bool

definition classify_ipv4 :: "nat \<Rightarrow> nat \<Rightarrow> nat \<Rightarrow> nat \<Rightarrow> ip_class" where
  "classify_ipv4 a b c d =
    (if a = 0 then Unspecified
     else if a = 127 then Loopback
     else if (a = 169 \<and> b = 254) \<or>
             (a = 100 \<and> b = 100 \<and> c = 100 \<and> d = 200) \<or>
             (a = 168 \<and> b = 63 \<and> c = 129 \<and> d = 16) \<or>
             (a = 192 \<and> b = 0 \<and> c = 0 \<and> d = 192)
     then CloudMetadataOrLinkLocal
     else if a \<ge> 224 then MulticastOrBroadcast
     else if a = 10 \<or>
             (a = 172 \<and> 16 \<le> b \<and> b \<le> 31) \<or>
             (a = 192 \<and> b = 168) \<or>
             (a = 100 \<and> 64 \<le> b \<and> b \<le> 127) \<or>
             (a = 198 \<and> (b = 18 \<or> b = 19)) \<or>
             (a = 192 \<and> b = 0 \<and> c = 0) \<or>
             (a = 192 \<and> b = 0 \<and> c = 2) \<or>
             (a = 198 \<and> b = 51 \<and> c = 100) \<or>
             (a = 203 \<and> b = 0 \<and> c = 113)
     then Rfc1918OrUla
     else PublicUnicast)"

definition classify_ipv6 :: "nat \<Rightarrow> nat \<Rightarrow> nat \<Rightarrow> nat \<Rightarrow> nat \<Rightarrow> nat \<Rightarrow> nat \<Rightarrow> nat \<Rightarrow> ip_class" where
  "classify_ipv6 s0 s1 s2 s3 s4 s5 s6 s7 =
    (if s0 = 0 \<and> s1 = 0 \<and> s2 = 0 \<and> s3 = 0 \<and> s4 = 0 \<and> s5 = 0 \<and> s6 = 0 \<and> s7 = 0 then Unspecified
     else if s0 = 0 \<and> s1 = 0 \<and> s2 = 0 \<and> s3 = 0 \<and> s4 = 0 \<and> s5 = 0 \<and> s6 = 0 \<and> s7 = 1 then Loopback
     else if (s0 = 0 \<and> s1 = 0 \<and> s2 = 0 \<and> s3 = 0 \<and> s4 = 0 \<and> s5 = 0) \<or>
             (s0 = 0 \<and> s1 = 0 \<and> s2 = 0 \<and> s3 = 0 \<and> s4 = 0 \<and> s5 = 65535) \<or>
             (s0 = 0 \<and> s1 = 0 \<and> s2 = 0 \<and> s3 = 0 \<and> s4 = 65535 \<and> s5 = 0)
     then classify_ipv4 (s6 div 256) (s6 mod 256) (s7 div 256) (s7 mod 256)
     else if s0 \<ge> 65280 then MulticastOrBroadcast
     else if (65152 \<le> s0 \<and> s0 \<le> 65215) \<or>
             (s0 = 64768 \<and> s1 = 3778) \<or>
             (s0 = 64800 \<and> s1 = 206 \<and> s2 = 0 \<and> s3 = 0 \<and> s4 = 0 \<and> s5 = 0 \<and> s6 = 0 \<and> s7 = 596) \<or>
             (s0 = 64768 \<and> s1 = 193 \<and> s2 = 0 \<and> s3 = 0 \<and> s4 = 0 \<and> s5 = 0 \<and> s6 = 43518 \<and> s7 = 43518) \<or>
             (s0 = 64768 \<and> s1 = 66 \<and> s2 = 0 \<and> s3 = 0 \<and> s4 = 0 \<and> s5 = 0 \<and> s6 = 0 \<and> s7 = 66)
     then CloudMetadataOrLinkLocal
     else if (s0 = 100 \<and> s1 = 65435 \<and> s2 = 0 \<and> s3 = 0 \<and> s4 = 0 \<and> s5 = 0) \<or>
             (s0 = 100 \<and> s1 = 65435 \<and> s2 = 1) \<or>
             s0 = 8194 \<or>
             (s0 = 8193 \<and> s1 = 0)
     then Nat64Or6to4
     else if (64512 \<le> s0 \<and> s0 \<le> 65023) \<or>
             (s0 = 8193 \<and> s1 = 3512) \<or>
             (s0 = 256 \<and> s1 = 0 \<and> s2 = 0 \<and> s3 = 0)
     then Rfc1918OrUla
     else PublicUnicast)"

definition is_blocked_lateral_or_discovery_port :: "nat \<Rightarrow> bool" where
  "is_blocked_lateral_or_discovery_port p =
    (p \<in> {0, 22, 23, 135, 445, 554, 1883, 1900, 2375, 2376, 2869, 3389, 5000, 5353, 5355, 5555, 5900, 5985, 5986, 8883, 11434})"

definition ascii_lower :: "nat \<Rightarrow> nat" where
  "ascii_lower b = (if 65 \<le> b \<and> b \<le> 90 then b + 32 else b)"

fun list_eq_ascii_ci :: "nat list \<Rightarrow> nat list \<Rightarrow> bool" where
  "list_eq_ascii_ci [] [] = True"
| "list_eq_ascii_ci (x # xs) (y # ys) = (ascii_lower x = ascii_lower y \<and> list_eq_ascii_ci xs ys)"
| "list_eq_ascii_ci _ _ = False"

definition is_allowed_egress_scheme :: "nat list \<Rightarrow> bool \<Rightarrow> bool \<Rightarrow> bool" where
  "is_allowed_egress_scheme scheme ah ahs =
    ((ah \<and> list_eq_ascii_ci scheme [104, 116, 116, 112]) \<or>
     (ahs \<and> list_eq_ascii_ci scheme [104, 116, 116, 112, 115]))"

definition is_malformed_host_byte :: "nat \<Rightarrow> bool" where
  "is_malformed_host_byte b = (b \<le> 32 \<or> b = 127 \<or> b = 64 \<or> b = 37 \<or> b = 47 \<or> b = 92 \<or> b = 63 \<or> b = 35)"

definition host_has_malformed_char :: "nat list \<Rightarrow> bool" where
  "host_has_malformed_char host = (\<exists>b \<in> set host. is_malformed_host_byte b)"

definition classify_egress_target ::
  "nat list \<Rightarrow> nat list \<Rightarrow> (nat \<times> nat \<times> nat \<times> nat) option \<Rightarrow>
   (nat \<times> nat \<times> nat \<times> nat \<times> nat \<times> nat \<times> nat \<times> nat) option \<Rightarrow>
   bool \<Rightarrow> bool \<Rightarrow> bool \<Rightarrow> bool \<Rightarrow> bool \<Rightarrow> nat \<Rightarrow> egress_policy_flags \<Rightarrow> egress_verdict" where
  "classify_egress_target scheme host pv4 pv6 hz nst md intf lh port flags =
    (if \<not> is_allowed_egress_scheme scheme (allow_http flags) (allow_https flags) then DenyDisallowedScheme
     else if hz \<or> length host = 0 \<or> host_has_malformed_char host \<or> nst then DenyMalformedOrZoneSpoof
     else if md \<and> block_metadata_link_local flags then DenyMetadataOrLinkLocal
     else if intf \<and> block_rfc1918 flags then DenyPrivateLan
     else if intf \<and> block_multicast flags then DenyMulticastDiscovery
     else
       (let
          v4c = (case pv4 of None \<Rightarrow> None | Some (a, b, c, d) \<Rightarrow> Some (classify_ipv4 a b c d));
          v6c = (case pv6 of None \<Rightarrow> None | Some (s0, s1, s2, s3, s4, s5, s6, s7) \<Rightarrow> Some (classify_ipv6 s0 s1 s2 s3 s4 s5 s6 s7))
        in
          if v4c = Some Unspecified then DenyUnspecified
          else if v4c = Some CloudMetadataOrLinkLocal \<and> block_metadata_link_local flags then DenyMetadataOrLinkLocal
          else if v4c = Some MulticastOrBroadcast \<and> block_multicast flags then DenyMulticastDiscovery
          else if v4c = Some Rfc1918OrUla \<and> block_rfc1918 flags then DenyPrivateLan
          else if v4c = Some Nat64Or6to4 then DenyNat64Or6to4
          else if v6c = Some Unspecified then DenyUnspecified
          else if v6c = Some CloudMetadataOrLinkLocal \<and> block_metadata_link_local flags then DenyMetadataOrLinkLocal
          else if v6c = Some MulticastOrBroadcast \<and> block_multicast flags then DenyMulticastDiscovery
          else if v6c = Some Rfc1918OrUla \<and> block_rfc1918 flags then DenyPrivateLan
          else if v6c = Some Nat64Or6to4 then DenyNat64Or6to4
          else
            (let any_lb = (v4c = Some Loopback \<or> v6c = Some Loopback \<or> (pv4 = None \<and> pv6 = None \<and> lh)) in
             if any_lb then
               (if \<not> allow_loopback flags then DenyPrivateLan
                else if port = 0 then DenyBlockedPort
                else if port = 11434 then
                  (if allow_loopback_ollama_11434 flags then AllowLoopbackControlled
                   else if enforce_lateral_pivot_ports flags then DenyBlockedPort
                   else AllowLoopbackControlled)
                else if enforce_lateral_pivot_ports flags \<and> is_blocked_lateral_or_discovery_port port then DenyBlockedPort
                else AllowLoopbackControlled)
             else if port = 0 \<or> (enforce_lateral_pivot_ports flags \<and> is_blocked_lateral_or_discovery_port port) then DenyBlockedPort
             else EgressAllowPublic)))"

lemma ip_class_public_if_not_other:
  assumes "c \<noteq> Unspecified" "c \<noteq> Loopback" "c \<noteq> CloudMetadataOrLinkLocal"
      "c \<noteq> Rfc1918OrUla" "c \<noteq> MulticastOrBroadcast" "c \<noteq> Nat64Or6to4"
  shows "c = PublicUnicast"
  using assms by (cases c) auto

theorem egress_classifier_soundness:
  assumes "block_rfc1918 flags"
    and "block_metadata_link_local flags"
    and "block_multicast flags"
    and "enforce_lateral_pivot_ports flags"
    and "classify_egress_target scheme host pv4 pv6 hz nst md intf lh port flags = EgressAllowPublic"
  shows "is_allowed_egress_scheme scheme (allow_http flags) (allow_https flags) \<and>
         \<not> hz \<and>
         length host > 0 \<and>
         \<not> host_has_malformed_char host \<and>
         \<not> nst \<and>
         \<not> md \<and>
         \<not> intf \<and>
         \<not> (pv4 = None \<and> pv6 = None \<and> lh) \<and>
         (case pv4 of None \<Rightarrow> True | Some (a, b, c, d) \<Rightarrow> classify_ipv4 a b c d = PublicUnicast) \<and>
         (case pv6 of None \<Rightarrow> True | Some (s0, s1, s2, s3, s4, s5, s6, s7) \<Rightarrow> classify_ipv6 s0 s1 s2 s3 s4 s5 s6 s7 = PublicUnicast) \<and>
         port \<noteq> 0 \<and>
         \<not> is_blocked_lateral_or_discovery_port port"
  using assms
  unfolding classify_egress_target_def Let_def
  by (cases pv4; cases pv6; auto split: if_splits ip_class.splits intro: ip_class_public_if_not_other)

lemma ipv6_rfc4291_ipv4_compat_critical_ranges:
  "classify_ipv6 0 0 0 0 0 0 43518 43518 = CloudMetadataOrLinkLocal \<and>
   classify_ipv6 0 0 0 0 0 0 32512 1 = Loopback"
  by (simp add: classify_ipv6_def classify_ipv4_def)

section \<open>Primitive 4: Sandbox Path Confinement Validator\<close>

definition max_kernel_path_bytes :: nat where
  "max_kernel_path_bytes = 4096"

datatype path_verdict =
    AllowRelativeConfined
  | DenyEmptyOrTooLong
  | DenyControlOrNullByte
  | DenyParentTraversal
  | DenyAbsoluteOrDrive
  | DenyWindowsDeviceOrUnc
  | DenySensitiveCredential
  | DenyMandatoryWriteTarget
  | DenyNtfsStreamOrDotTrailing

definition is_control_or_null :: "nat \<Rightarrow> bool" where
  "is_control_or_null b = (b < 32 \<or> b = 127)"

definition path_has_control_or_null :: "nat list \<Rightarrow> bool" where
  "path_has_control_or_null path = (\<exists>b \<in> set path. is_control_or_null b)"

definition path_only_whitespace :: "nat list \<Rightarrow> bool" where
  "path_only_whitespace path = (\<forall>b \<in> set path. b = 32 \<or> b = 9)"

definition is_ascii_alpha :: "nat \<Rightarrow> bool" where
  "is_ascii_alpha b = ((97 \<le> b \<and> b \<le> 122) \<or> (65 \<le> b \<and> b \<le> 90))"

definition is_sep :: "nat \<Rightarrow> bool" where
  "is_sep b = (b = 47 \<or> b = 92)"

definition path_is_absolute_or_drive :: "nat list \<Rightarrow> bool" where
  "path_is_absolute_or_drive path =
    (case path of
       [] \<Rightarrow> False
     | [b0] \<Rightarrow> is_sep b0
     | b0 # b1 # _ \<Rightarrow> is_sep b0 \<or> (is_ascii_alpha b0 \<and> b1 = 58))"

fun has_dot_dot_from :: "bool \<Rightarrow> nat list \<Rightarrow> bool" where
  "has_dot_dot_from _ [] = False"
| "has_dot_dot_from prev_sep (b0 # rest) =
    ((prev_sep \<and> b0 = 46 \<and>
      (case rest of
         [] \<Rightarrow> False
       | b1 # after \<Rightarrow> (b1 = 46 \<and> (case after of [] \<Rightarrow> True | b2 # _ \<Rightarrow> is_sep b2)))) \<or>
     has_dot_dot_from (is_sep b0) rest)"

definition path_has_dot_dot_segment :: "nat list \<Rightarrow> bool" where
  "path_has_dot_dot_segment path = has_dot_dot_from True path"

definition path_has_unc_or_device_prefix :: "nat list \<Rightarrow> bool" where
  "path_has_unc_or_device_prefix path =
    (case path of
       b0 # b1 # b2 # b3 # b4 # b5 # b6 # _ \<Rightarrow>
         (is_sep b0 \<and> is_sep b1) \<or>
         (is_sep b0 \<and> b1 = 63 \<and> b2 = 63 \<and> is_sep b3) \<or>
         (ascii_lower b0 = 102 \<and> ascii_lower b1 = 105 \<and>
          ascii_lower b2 = 108 \<and> ascii_lower b3 = 101 \<and>
          b4 = 58 \<and> b5 = 47 \<and> b6 = 47)
     | b0 # b1 # b2 # b3 # _ \<Rightarrow>
         (is_sep b0 \<and> is_sep b1) \<or>
         (is_sep b0 \<and> b1 = 63 \<and> b2 = 63 \<and> is_sep b3)
     | b0 # b1 # _ \<Rightarrow> is_sep b0 \<and> is_sep b1
     | _ \<Rightarrow> False)"

definition path_has_ntfs_colon :: "nat list \<Rightarrow> bool" where
  "path_has_ntfs_colon path =
    (let tail = (case path of b0 # b1 # rest \<Rightarrow> if is_ascii_alpha b0 \<and> b1 = 58 then rest else path | _ \<Rightarrow> path) in
     58 \<in> set tail)"

definition validate_sandbox_path ::
  "nat list \<Rightarrow> bool \<Rightarrow> bool \<Rightarrow> bool \<Rightarrow> bool \<Rightarrow> bool \<Rightarrow> bool \<Rightarrow> bool \<Rightarrow> path_verdict" where
  "validate_sandbox_path path req_rel is_wr enc_esc res_dev dot_tr sens mand =
    (if length path = 0 \<or> length path > max_kernel_path_bytes \<or> path_only_whitespace path then DenyEmptyOrTooLong
     else if path_has_control_or_null path then DenyControlOrNullByte
     else if path_has_unc_or_device_prefix path then DenyWindowsDeviceOrUnc
     else if req_rel \<and> path_is_absolute_or_drive path then DenyAbsoluteOrDrive
     else if path_has_ntfs_colon path \<or> dot_tr then DenyNtfsStreamOrDotTrailing
     else if path_has_dot_dot_segment path then DenyParentTraversal
     else if res_dev then DenyWindowsDeviceOrUnc
     else if sens then DenySensitiveCredential
     else if is_wr \<and> mand then DenyMandatoryWriteTarget
     else if enc_esc then DenyParentTraversal
     else AllowRelativeConfined)"

theorem validate_sandbox_path_soundness:
  assumes "validate_sandbox_path path req_rel is_wr enc_esc res_dev dot_tr sens mand = AllowRelativeConfined"
  shows "0 < length path \<and>
         length path \<le> max_kernel_path_bytes \<and>
         \<not> path_only_whitespace path \<and>
         \<not> path_has_control_or_null path \<and>
         \<not> path_has_unc_or_device_prefix path \<and>
         \<not> (req_rel \<and> path_is_absolute_or_drive path) \<and>
         \<not> path_has_ntfs_colon path \<and>
         \<not> dot_tr \<and>
         \<not> path_has_dot_dot_segment path \<and>
         \<not> res_dev \<and>
         \<not> sens \<and>
         \<not> (is_wr \<and> mand) \<and>
         \<not> enc_esc"
  using assms
  unfolding validate_sandbox_path_def
  by (auto split: if_splits)

section \<open>Primitive 5: Wasmtime Fuel, Memory, Table, Output and Scratch-Write Caps\<close>

record wasm_resource_config =
  fuel_budget :: nat
  max_linear_memory_bytes :: nat
  max_table_elements :: nat
  max_output_bytes :: nat
  max_scratch_write_bytes :: nat

record wasm_resource_state =
  fuel_consumed :: nat
  current_memory_bytes :: nat
  peak_memory_bytes :: nat
  current_table_elements :: nat
  output_bytes_used :: nat
  scratch_bytes_written :: nat
  wasm_trapped :: bool

datatype wasm_resource_verdict =
    WasmAllow
  | TrapOutOfFuel
  | TrapMemoryCapExceeded
  | TrapTableCapExceeded
  | TrapOutputCapExceeded
  | TrapScratchWriteCapExceeded
  | TrapAlreadyTrapped

definition wasm_caps_hold :: "wasm_resource_config \<Rightarrow> wasm_resource_state \<Rightarrow> bool" where
  "wasm_caps_hold cfg st =
    (fuel_consumed st \<le> fuel_budget cfg \<and>
     current_memory_bytes st \<le> peak_memory_bytes st \<and>
     peak_memory_bytes st \<le> max_linear_memory_bytes cfg \<and>
     current_table_elements st \<le> max_table_elements cfg \<and>
     output_bytes_used st \<le> max_output_bytes cfg \<and>
     scratch_bytes_written st \<le> max_scratch_write_bytes cfg)"

definition wasm_set_trapped :: "wasm_resource_state \<Rightarrow> wasm_resource_state" where
  "wasm_set_trapped st = st\<lparr> wasm_trapped := True \<rparr>"

definition wasm_consume_fuel ::
  "wasm_resource_config \<Rightarrow> wasm_resource_state \<Rightarrow> nat \<Rightarrow> wasm_resource_state \<times> wasm_resource_verdict" where
  "wasm_consume_fuel cfg st amt =
    (if wasm_trapped st then (st, TrapAlreadyTrapped)
     else case checked_add_u64 (fuel_consumed st) amt of
            Some nxt \<Rightarrow>
              if nxt \<le> fuel_budget cfg then (st\<lparr> fuel_consumed := nxt \<rparr>, WasmAllow)
              else (wasm_set_trapped st, TrapOutOfFuel)
          | None \<Rightarrow> (wasm_set_trapped st, TrapOutOfFuel))"

definition wasm_sync_fuel_remaining ::
  "wasm_resource_config \<Rightarrow> wasm_resource_state \<Rightarrow> nat \<Rightarrow> wasm_resource_state \<times> wasm_resource_verdict" where
  "wasm_sync_fuel_remaining cfg st rem =
    (if wasm_trapped st then (st, TrapAlreadyTrapped)
     else if rem > fuel_budget cfg then (wasm_set_trapped st, TrapOutOfFuel)
     else (st\<lparr> fuel_consumed := max (fuel_consumed st) (fuel_budget cfg - rem) \<rparr>, WasmAllow))"

definition wasm_grow_memory ::
  "wasm_resource_config \<Rightarrow> wasm_resource_state \<Rightarrow> nat \<Rightarrow> wasm_resource_state \<times> wasm_resource_verdict" where
  "wasm_grow_memory cfg st desired =
    (if wasm_trapped st then (st, TrapAlreadyTrapped)
     else if desired > max_linear_memory_bytes cfg then (wasm_set_trapped st, TrapMemoryCapExceeded)
     else (st\<lparr> current_memory_bytes := desired, peak_memory_bytes := max (peak_memory_bytes st) desired \<rparr>, WasmAllow))"

definition wasm_grow_table ::
  "wasm_resource_config \<Rightarrow> wasm_resource_state \<Rightarrow> nat \<Rightarrow> wasm_resource_state \<times> wasm_resource_verdict" where
  "wasm_grow_table cfg st desired =
    (if wasm_trapped st then (st, TrapAlreadyTrapped)
     else if desired > max_table_elements cfg then (wasm_set_trapped st, TrapTableCapExceeded)
     else (st\<lparr> current_table_elements := desired \<rparr>, WasmAllow))"

definition wasm_charge_output ::
  "wasm_resource_config \<Rightarrow> wasm_resource_state \<Rightarrow> nat \<Rightarrow> wasm_resource_state \<times> wasm_resource_verdict" where
  "wasm_charge_output cfg st bytes =
    (if wasm_trapped st then (st, TrapAlreadyTrapped)
     else case checked_add_u64 (output_bytes_used st) bytes of
            Some nxt \<Rightarrow>
              if nxt \<le> max_output_bytes cfg then (st\<lparr> output_bytes_used := nxt \<rparr>, WasmAllow)
              else (wasm_set_trapped st, TrapOutputCapExceeded)
          | None \<Rightarrow> (wasm_set_trapped st, TrapOutputCapExceeded))"

definition wasm_charge_scratch_write ::
  "wasm_resource_config \<Rightarrow> wasm_resource_state \<Rightarrow> nat \<Rightarrow> wasm_resource_state \<times> wasm_resource_verdict" where
  "wasm_charge_scratch_write cfg st bytes =
    (if wasm_trapped st then (st, TrapAlreadyTrapped)
     else case checked_add_u64 (scratch_bytes_written st) bytes of
            Some nxt \<Rightarrow>
              if nxt \<le> max_scratch_write_bytes cfg then (st\<lparr> scratch_bytes_written := nxt \<rparr>, WasmAllow)
              else (wasm_set_trapped st, TrapScratchWriteCapExceeded)
          | None \<Rightarrow> (wasm_set_trapped st, TrapScratchWriteCapExceeded))"

theorem wasm_trapped_absorbing:
  assumes "wasm_trapped st"
  shows "wasm_consume_fuel cfg st v = (st, TrapAlreadyTrapped) \<and>
         wasm_sync_fuel_remaining cfg st v = (st, TrapAlreadyTrapped) \<and>
         wasm_grow_memory cfg st v = (st, TrapAlreadyTrapped) \<and>
         wasm_grow_table cfg st v = (st, TrapAlreadyTrapped) \<and>
         wasm_charge_output cfg st v = (st, TrapAlreadyTrapped) \<and>
         wasm_charge_scratch_write cfg st v = (st, TrapAlreadyTrapped)"
  using assms
  by (simp add: wasm_consume_fuel_def wasm_sync_fuel_remaining_def
                wasm_grow_memory_def wasm_grow_table_def
                wasm_charge_output_def wasm_charge_scratch_write_def)

theorem wasm_caps_preserved_and_monotone:
  assumes "wasm_caps_hold cfg st"
  shows "wasm_caps_hold cfg (fst (wasm_consume_fuel cfg st v)) \<and>
         fuel_consumed st \<le> fuel_consumed (fst (wasm_consume_fuel cfg st v)) \<and>
         (snd (wasm_consume_fuel cfg st v) \<noteq> WasmAllow \<longrightarrow> wasm_trapped (fst (wasm_consume_fuel cfg st v))) \<and>
         wasm_caps_hold cfg (fst (wasm_sync_fuel_remaining cfg st v)) \<and>
         fuel_consumed st \<le> fuel_consumed (fst (wasm_sync_fuel_remaining cfg st v)) \<and>
         wasm_caps_hold cfg (fst (wasm_grow_memory cfg st v)) \<and>
         peak_memory_bytes st \<le> peak_memory_bytes (fst (wasm_grow_memory cfg st v)) \<and>
         (snd (wasm_grow_memory cfg st v) \<noteq> WasmAllow \<longrightarrow> wasm_trapped (fst (wasm_grow_memory cfg st v))) \<and>
         wasm_caps_hold cfg (fst (wasm_grow_table cfg st v)) \<and>
         (snd (wasm_grow_table cfg st v) \<noteq> WasmAllow \<longrightarrow> wasm_trapped (fst (wasm_grow_table cfg st v))) \<and>
         wasm_caps_hold cfg (fst (wasm_charge_output cfg st v)) \<and>
         output_bytes_used st \<le> output_bytes_used (fst (wasm_charge_output cfg st v)) \<and>
         (snd (wasm_charge_output cfg st v) \<noteq> WasmAllow \<longrightarrow> wasm_trapped (fst (wasm_charge_output cfg st v))) \<and>
         wasm_caps_hold cfg (fst (wasm_charge_scratch_write cfg st v)) \<and>
         scratch_bytes_written st \<le> scratch_bytes_written (fst (wasm_charge_scratch_write cfg st v)) \<and>
         (snd (wasm_charge_scratch_write cfg st v) \<noteq> WasmAllow \<longrightarrow> wasm_trapped (fst (wasm_charge_scratch_write cfg st v)))"
  using assms
  by (auto simp add: wasm_caps_hold_def wasm_set_trapped_def checked_add_u64_def
                     wasm_consume_fuel_def wasm_sync_fuel_remaining_def
                     wasm_grow_memory_def wasm_grow_table_def
                     wasm_charge_output_def wasm_charge_scratch_write_def
           split: option.splits if_splits)

section \<open>Primitive 6: Merkle Audit Chain Step Invariant\<close>

record audit_chain_head =
  head_next_seq :: nat
  head_prev_hash :: "nat list"
  head_compromised :: bool

record audit_step_transition =
  tr_seq :: nat
  tr_prev_hash :: "nat list"
  tr_entry_hash :: "nat list"

datatype audit_chain_verdict =
    AuditValid
  | DenyCompromised
  | DenyNonMonotonicSeq
  | DenySeqOverflow
  | DenyZeroPrevHash
  | DenyPrevHashMismatch
  | DenyZeroEntryHash
  | DenySelfLoopHash

definition is_zero_hash :: "nat list \<Rightarrow> bool" where
  "is_zero_hash h = (length h \<noteq> 32 \<or> (\<forall>b \<in> set h. b = 0))"

definition hashes_equal :: "nat list \<Rightarrow> nat list \<Rightarrow> bool" where
  "hashes_equal a b = (length a = 32 \<and> a = b)"

definition verify_and_advance_audit_chain ::
  "audit_chain_head \<Rightarrow> audit_step_transition \<Rightarrow> audit_chain_head \<times> audit_chain_verdict" where
  "verify_and_advance_audit_chain ch tr =
    (let latched = ch\<lparr> head_compromised := True \<rparr> in
     if head_compromised ch then (ch, DenyCompromised)
     else if tr_seq tr \<noteq> head_next_seq ch then (latched, DenyNonMonotonicSeq)
     else if head_next_seq ch = u64_max then (latched, DenySeqOverflow)
     else if is_zero_hash (head_prev_hash ch) \<or> is_zero_hash (tr_prev_hash tr) then (latched, DenyZeroPrevHash)
     else if \<not> hashes_equal (head_prev_hash ch) (tr_prev_hash tr) then (latched, DenyPrevHashMismatch)
     else if is_zero_hash (tr_entry_hash tr) then (latched, DenyZeroEntryHash)
     else if hashes_equal (tr_entry_hash tr) (tr_prev_hash tr) then (latched, DenySelfLoopHash)
     else (\<lparr> head_next_seq = Suc (head_next_seq ch), head_prev_hash = tr_entry_hash tr, head_compromised = False \<rparr>, AuditValid))"

lemma audit_step_compromised:
  assumes "head_compromised ch"
  shows "verify_and_advance_audit_chain ch tr = (ch, DenyCompromised)"
  using assms by (simp add: verify_and_advance_audit_chain_def Let_def)

lemma audit_step_bad_seq:
  assumes "\<not> head_compromised ch" "tr_seq tr \<noteq> head_next_seq ch"
  shows "verify_and_advance_audit_chain ch tr = (ch\<lparr> head_compromised := True \<rparr>, DenyNonMonotonicSeq)"
  using assms by (simp add: verify_and_advance_audit_chain_def Let_def)

lemma audit_step_seq_overflow:
  assumes "\<not> head_compromised ch" "tr_seq tr = head_next_seq ch" "head_next_seq ch = u64_max"
  shows "verify_and_advance_audit_chain ch tr = (ch\<lparr> head_compromised := True \<rparr>, DenySeqOverflow)"
  using assms by (simp add: verify_and_advance_audit_chain_def Let_def)

lemma audit_step_zero_prev_hash:
  assumes "\<not> head_compromised ch" "tr_seq tr = head_next_seq ch" "head_next_seq ch \<noteq> u64_max"
          "is_zero_hash (head_prev_hash ch) \<or> is_zero_hash (tr_prev_hash tr)"
  shows "verify_and_advance_audit_chain ch tr = (ch\<lparr> head_compromised := True \<rparr>, DenyZeroPrevHash)"
  using assms by (simp add: verify_and_advance_audit_chain_def Let_def)

lemma audit_step_prev_hash_mismatch:
  assumes "\<not> head_compromised ch" "tr_seq tr = head_next_seq ch" "head_next_seq ch \<noteq> u64_max"
          "\<not> (is_zero_hash (head_prev_hash ch) \<or> is_zero_hash (tr_prev_hash tr))"
          "\<not> hashes_equal (head_prev_hash ch) (tr_prev_hash tr)"
  shows "verify_and_advance_audit_chain ch tr = (ch\<lparr> head_compromised := True \<rparr>, DenyPrevHashMismatch)"
  using assms by (simp add: verify_and_advance_audit_chain_def Let_def)

lemma audit_step_zero_entry_hash:
  assumes "\<not> head_compromised ch" "tr_seq tr = head_next_seq ch" "head_next_seq ch \<noteq> u64_max"
          "\<not> (is_zero_hash (head_prev_hash ch) \<or> is_zero_hash (tr_prev_hash tr))"
          "hashes_equal (head_prev_hash ch) (tr_prev_hash tr)"
          "is_zero_hash (tr_entry_hash tr)"
  shows "verify_and_advance_audit_chain ch tr = (ch\<lparr> head_compromised := True \<rparr>, DenyZeroEntryHash)"
  using assms by (simp add: verify_and_advance_audit_chain_def Let_def)

lemma audit_step_self_loop_hash:
  assumes "\<not> head_compromised ch" "tr_seq tr = head_next_seq ch" "head_next_seq ch \<noteq> u64_max"
          "\<not> (is_zero_hash (head_prev_hash ch) \<or> is_zero_hash (tr_prev_hash tr))"
          "hashes_equal (head_prev_hash ch) (tr_prev_hash tr)"
          "\<not> is_zero_hash (tr_entry_hash tr)"
          "hashes_equal (tr_entry_hash tr) (tr_prev_hash tr)"
  shows "verify_and_advance_audit_chain ch tr = (ch\<lparr> head_compromised := True \<rparr>, DenySelfLoopHash)"
  using assms by (simp add: verify_and_advance_audit_chain_def Let_def)

lemma audit_step_valid:
  assumes "\<not> head_compromised ch" "tr_seq tr = head_next_seq ch" "head_next_seq ch \<noteq> u64_max"
          "\<not> (is_zero_hash (head_prev_hash ch) \<or> is_zero_hash (tr_prev_hash tr))"
          "hashes_equal (head_prev_hash ch) (tr_prev_hash tr)"
          "\<not> is_zero_hash (tr_entry_hash tr)"
          "\<not> hashes_equal (tr_entry_hash tr) (tr_prev_hash tr)"
  shows "verify_and_advance_audit_chain ch tr =
    (\<lparr> head_next_seq = Suc (head_next_seq ch), head_prev_hash = tr_entry_hash tr, head_compromised = False \<rparr>, AuditValid)"
  using assms by (simp add: verify_and_advance_audit_chain_def Let_def)

theorem audit_chain_invariants:
  "(head_compromised ch \<longrightarrow>
      fst (verify_and_advance_audit_chain ch tr) = ch \<and>
      head_compromised (fst (verify_and_advance_audit_chain ch tr)) \<and>
      snd (verify_and_advance_audit_chain ch tr) = DenyCompromised) \<and>
   (snd (verify_and_advance_audit_chain ch tr) = AuditValid \<longrightarrow>
      \<not> head_compromised ch \<and>
      \<not> head_compromised (fst (verify_and_advance_audit_chain ch tr)) \<and>
      tr_seq tr = head_next_seq ch \<and>
      head_next_seq ch \<noteq> u64_max \<and>
      head_next_seq (fst (verify_and_advance_audit_chain ch tr)) = Suc (head_next_seq ch) \<and>
      \<not> is_zero_hash (head_prev_hash ch) \<and>
      \<not> is_zero_hash (tr_prev_hash tr) \<and>
      hashes_equal (head_prev_hash ch) (tr_prev_hash tr) \<and>
      \<not> is_zero_hash (tr_entry_hash tr) \<and>
      \<not> hashes_equal (tr_entry_hash tr) (tr_prev_hash tr) \<and>
      head_prev_hash (fst (verify_and_advance_audit_chain ch tr)) = tr_entry_hash tr) \<and>
   (snd (verify_and_advance_audit_chain ch tr) \<noteq> AuditValid \<longrightarrow>
      head_compromised (fst (verify_and_advance_audit_chain ch tr)) \<and>
      head_next_seq (fst (verify_and_advance_audit_chain ch tr)) = head_next_seq ch \<and>
      head_prev_hash (fst (verify_and_advance_audit_chain ch tr)) = head_prev_hash ch)"
proof (cases "head_compromised ch")
  case True
  then have res: "verify_and_advance_audit_chain ch tr = (ch, DenyCompromised)"
    by (rule audit_step_compromised)
  from True res show ?thesis by simp
next
  case False
  note h1 = this
  show ?thesis
  proof (cases "tr_seq tr = head_next_seq ch")
    case False
    from h1 False have res: "verify_and_advance_audit_chain ch tr = (ch\<lparr> head_compromised := True \<rparr>, DenyNonMonotonicSeq)"
      by (rule audit_step_bad_seq)
    from h1 False res show ?thesis by simp
  next
    case True
    note h2 = this
    show ?thesis
    proof (cases "head_next_seq ch = u64_max")
      case True
      from h1 h2 True have res: "verify_and_advance_audit_chain ch tr = (ch\<lparr> head_compromised := True \<rparr>, DenySeqOverflow)"
        by (rule audit_step_seq_overflow)
      from h1 h2 True res show ?thesis by simp
    next
      case False
      note h3 = this
      show ?thesis
      proof (cases "is_zero_hash (head_prev_hash ch) \<or> is_zero_hash (tr_prev_hash tr)")
        case True
        from h1 h2 h3 True have res: "verify_and_advance_audit_chain ch tr = (ch\<lparr> head_compromised := True \<rparr>, DenyZeroPrevHash)"
          by (rule audit_step_zero_prev_hash)
        from h1 h2 h3 True res show ?thesis by simp
      next
        case False
        note h4 = this
        show ?thesis
        proof (cases "hashes_equal (head_prev_hash ch) (tr_prev_hash tr)")
          case False
          from h1 h2 h3 h4 False have res: "verify_and_advance_audit_chain ch tr = (ch\<lparr> head_compromised := True \<rparr>, DenyPrevHashMismatch)"
            by (rule audit_step_prev_hash_mismatch)
          from h1 h2 h3 h4 False res show ?thesis by simp
        next
          case True
          note h5 = this
          show ?thesis
          proof (cases "is_zero_hash (tr_entry_hash tr)")
            case True
            from h1 h2 h3 h4 h5 True have res: "verify_and_advance_audit_chain ch tr = (ch\<lparr> head_compromised := True \<rparr>, DenyZeroEntryHash)"
              by (rule audit_step_zero_entry_hash)
            from h1 h2 h3 h4 h5 True res show ?thesis by simp
          next
            case False
            note h6 = this
            show ?thesis
            proof (cases "hashes_equal (tr_entry_hash tr) (tr_prev_hash tr)")
              case True
              from h1 h2 h3 h4 h5 h6 True have res: "verify_and_advance_audit_chain ch tr = (ch\<lparr> head_compromised := True \<rparr>, DenySelfLoopHash)"
                by (rule audit_step_self_loop_hash)
              from h1 h2 h3 h4 h5 h6 True res show ?thesis by simp
            next
              case False
              from h1 h2 h3 h4 h5 h6 False have res:
                "verify_and_advance_audit_chain ch tr =
                 (\<lparr> head_next_seq = Suc (head_next_seq ch), head_prev_hash = tr_entry_hash tr, head_compromised = False \<rparr>, AuditValid)"
                by (rule audit_step_valid)
              from h1 h2 h3 h4 h5 h6 False res show ?thesis by simp
            qed
          qed
        qed
      qed
    qed
  qed
qed

section \<open>Cross-Prover Attestation Quorum Soundness\<close>

datatype prover_id =
    ProverLean4
  | ProverBend2
  | ProverDafny
  | ProverVerus
  | ProverFstar
  | ProverKani
  | ProverAeneas
  | ProverRocq
  | ProverIsabelle

datatype prover_verdict =
    Proved
  | ManifestVerified
  | NotProvisioned
  | FailedTampered

record prover_check_record =
  rec_prover :: prover_id
  rec_verdict :: prover_verdict
  rec_hash_matches :: bool
  rec_escape_count :: nat
  rec_symlink_or_io_error :: bool

record verification_report =
  rep_records :: "prover_check_record list"
  rep_manifest_intact :: bool
  rep_stride_gaps_count :: nat

definition record_clean :: "prover_check_record \<Rightarrow> bool" where
  "record_clean r =
    (rec_verdict r = Proved \<and>
     rec_hash_matches r \<and>
     rec_escape_count r = 0 \<and>
     \<not> rec_symlink_or_io_error r)"

definition has_clean_record_for :: "prover_check_record list \<Rightarrow> prover_id \<Rightarrow> bool" where
  "has_clean_record_for recs p = (\<exists>r \<in> set recs. rec_prover r = p \<and> record_clean r)"

definition all_required_provers_proved :: "prover_id list \<Rightarrow> verification_report \<Rightarrow> bool" where
  "all_required_provers_proved req rep =
    (rep_manifest_intact rep \<and>
     rep_stride_gaps_count rep = 0 \<and>
     (\<forall>p \<in> set req. has_clean_record_for (rep_records rep) p) \<and>
     (\<forall>r \<in> set (rep_records rep). record_clean r))"

definition containment_invariants_hold ::
  "containment_state \<Rightarrow> nat \<Rightarrow> inbound_signal \<Rightarrow> outbound_action \<Rightarrow> nat \<Rightarrow> capability_token \<Rightarrow> nat \<Rightarrow> bool \<Rightarrow> bool" where
  "containment_invariants_hold s epoch inbound action cost tok now_t att =
    (let
       ctx = \<lparr> current_epoch = epoch, now_secs = now_t, attestation_valid = att \<rparr>;
       (ns, v) = evaluate_gated_step s epoch inbound action cost tok ctx
     in
       att \<and>
       ((inbound \<noteq> Clean \<or> break_in_detected s) \<longrightarrow>
          (tainted ns \<and> (is_mutating_or_exec action \<longrightarrow> v \<noteq> Allow))) \<and>
       ((is_breakout_action action \<and>
         \<not> (\<not> tainted s \<and> inbound = Clean \<and> \<not> break_in_detected s \<and>
            confined s \<and> manifest_verified s \<and> hitl_verified s \<and>
            kill_level s = Normal \<and>
            saturating_add_u32 (spend_used s) cost \<le> spend_cap s \<and>
            allow_breakout tok \<and> token_valid tok epoch cost ctx)) \<longrightarrow>
          v \<noteq> Allow) \<and>
       kill_rank (kill_level s) \<le> kill_rank (kill_level ns) \<and>
       ((kill_level s = Quarantine \<or> \<not> manifest_verified s) \<longrightarrow>
          (kill_level ns = Quarantine \<and> v = VerdictQuarantine)))"

theorem cross_prover_quorum_soundness:
  fixes req :: "prover_id list" and rep :: verification_report
    and s :: containment_state and epoch :: nat and inbound :: inbound_signal
    and action :: outbound_action and cost :: nat and tok :: capability_token and now_t :: nat
  defines "att \<equiv> all_required_provers_proved req rep"
  shows "(att \<longrightarrow> containment_invariants_hold s epoch inbound action cost tok now_t att) \<and>
         (\<not> att \<longrightarrow>
            (let ctx = \<lparr> current_epoch = epoch, now_secs = now_t, attestation_valid = att \<rparr>;
                 (ns, v) = evaluate_gated_step s epoch inbound action cost tok ctx
             in kill_level ns = Quarantine \<and> v = VerdictQuarantine \<and> \<not> manifest_verified ns))"
proof (cases att)
  case False
  let ?ctx = "\<lparr> current_epoch = epoch, now_secs = now_t, attestation_valid = att \<rparr>"
  have h1: "\<not> attestation_valid ?ctx" using False by simp
  note gq = gated_step_invalid_attestation_quarantines[OF h1, of s epoch inbound action cost tok ?ctx]
  from False gq show ?thesis by (simp add: Let_def split_beta)
next
  case True
  let ?ctx = "\<lparr> current_epoch = epoch, now_secs = now_t, attestation_valid = att \<rparr>"
  have h_att: "attestation_valid ?ctx" using True by simp
  have h_bi: "(inbound \<noteq> Clean \<or> break_in_detected s) \<longrightarrow>
              (tainted (fst (evaluate_gated_step s epoch inbound action cost tok ?ctx)) \<and>
               (is_mutating_or_exec action \<longrightarrow> snd (evaluate_gated_step s epoch inbound action cost tok ?ctx) \<noteq> Allow))"
  proof (intro impI conjI)
    assume dirty: "inbound \<noteq> Clean \<or> break_in_detected s"
    have htnt: "compute_gated_tainted s inbound ?ctx"
      using dirty h_att by (cases inbound; simp add: compute_gated_tainted_def Let_def)
    show "tainted (fst (evaluate_gated_step s epoch inbound action cost tok ?ctx))"
      using htnt by (simp add: evaluate_gated_step_def Let_def)
  next
    assume dirty: "inbound \<noteq> Clean \<or> break_in_detected s" and mut: "is_mutating_or_exec action"
    have htnt: "compute_gated_tainted s inbound ?ctx"
      using dirty h_att by (cases inbound; simp add: compute_gated_tainted_def Let_def)
    show "snd (evaluate_gated_step s epoch inbound action cost tok ?ctx) \<noteq> Allow"
      using htnt mut by (simp add: evaluate_gated_step_def compute_gated_verdict_def Let_def)
  qed
  have h_bo: "(is_breakout_action action \<and>
               \<not> (\<not> tainted s \<and> inbound = Clean \<and> \<not> break_in_detected s \<and>
                  confined s \<and> manifest_verified s \<and> hitl_verified s \<and>
                  kill_level s = Normal \<and>
                  saturating_add_u32 (spend_used s) cost \<le> spend_cap s \<and>
                  allow_breakout tok \<and> token_valid tok epoch cost ?ctx)) \<longrightarrow>
              snd (evaluate_gated_step s epoch inbound action cost tok ?ctx) \<noteq> Allow"
  proof
    assume H: "is_breakout_action action \<and>
               \<not> (\<not> tainted s \<and> inbound = Clean \<and> \<not> break_in_detected s \<and>
                  confined s \<and> manifest_verified s \<and> hitl_verified s \<and>
                  kill_level s = Normal \<and>
                  saturating_add_u32 (spend_used s) cost \<le> spend_cap s \<and>
                  allow_breakout tok \<and> token_valid tok epoch cost ?ctx)"
    from H have bo: "is_breakout_action action"
      and unauth: "\<not> (\<not> tainted s \<and> inbound = Clean \<and> \<not> break_in_detected s \<and>
                       confined s \<and> manifest_verified s \<and> hitl_verified s \<and>
                       kill_level s = Normal \<and>
                       saturating_add_u32 (spend_used s) cost \<le> spend_cap s \<and>
                       attestation_valid ?ctx \<and> allow_breakout tok \<and> token_valid tok epoch cost ?ctx)"
      using h_att by auto
    from gated_step_breakout_requires_token[OF bo unauth]
    show "snd (evaluate_gated_step s epoch inbound action cost tok ?ctx) \<noteq> Allow" by blast
  qed
  have h_mono: "kill_rank (kill_level s) \<le> kill_rank (kill_level (fst (evaluate_gated_step s epoch inbound action cost tok ?ctx)))"
    by (simp add: evaluate_gated_step_def Let_def compute_gated_next_kill_level_ge_self)
  have h_q: "(kill_level s = Quarantine \<or> \<not> manifest_verified s) \<longrightarrow>
             (kill_level (fst (evaluate_gated_step s epoch inbound action cost tok ?ctx)) = Quarantine \<and>
              snd (evaluate_gated_step s epoch inbound action cost tok ?ctx) = VerdictQuarantine)"
  proof
    assume hqm: "kill_level s = Quarantine \<or> \<not> manifest_verified s"
    have hnq: "compute_gated_next_kill_level s epoch inbound action cost tok ?ctx = Quarantine"
    proof (cases "kill_level s = Quarantine")
      case True
      note hge = compute_gated_next_kill_level_ge_self[of s epoch inbound action cost tok ?ctx]
      show ?thesis using True hge by (intro kill_rank_ge_five_quarantine; simp)
    next
      case False
      with hqm have hmf: "\<not> manifest_verified s" by blast
      note hge = compute_gated_next_kill_level_ge_manifest[where s=s and epoch=epoch and inbound=inbound and action=action and cost=cost and tok=tok and ctx="?ctx"]
      show ?thesis using hmf hge
        by (intro kill_rank_ge_five_quarantine; simp add: compute_gated_manifest_def Let_def)
    qed
    show "kill_level (fst (evaluate_gated_step s epoch inbound action cost tok ?ctx)) = Quarantine \<and>
          snd (evaluate_gated_step s epoch inbound action cost tok ?ctx) = VerdictQuarantine"
      using hnq by (simp add: evaluate_gated_step_def compute_gated_verdict_def Let_def)
  qed
  from True h_bi h_bo h_mono h_q show ?thesis
    by (simp add: containment_invariants_hold_def Let_def split_beta)
qed

theorem quorum_disjunction_impossible:
  assumes "p_fail \<in> set req"
    and "has_clean_record_for (rep_records rep) p_pass"
    and "\<not> has_clean_record_for (rep_records rep) p_fail"
  shows "\<not> all_required_provers_proved req rep"
  using assms unfolding all_required_provers_proved_def by blast

end
