(* Auto-generated 1-to-1 AST-coupled Isabelle/HOL specification for arXiv:2608.15888 *)
theory ArxivSpec
  imports Main
begin

definition coupled_alpha_micro :: int where
  "coupled_alpha_micro = 10000"

definition coupled_tau_micro :: int where
  "coupled_tau_micro = 300000"

definition coupled_indicator_count :: int where
  "coupled_indicator_count = 6"

definition coupled_nonce_cap :: nat where
  "coupled_nonce_cap = 4096"

theorem coupled_alpha_valid:
  "0 < coupled_alpha_micro \<and> coupled_alpha_micro \<le> 1000000"
  unfolding coupled_alpha_micro_def by simp

theorem coupled_tau_valid:
  "0 \<le> coupled_tau_micro \<and> coupled_tau_micro \<le> 1000000"
  unfolding coupled_tau_micro_def by simp

theorem coupled_nonce_cap_valid:
  "0 < coupled_nonce_cap \<and> coupled_nonce_cap \<le> 1000000"
  unfolding coupled_nonce_cap_def by simp

theorem coupled_indicators_valid:
  "(0 :: int) <= coupled_indicator_count"
  unfolding coupled_indicator_count_def by simp

theorem conformal_barrier_at_least_one:
  "1000000 div coupled_alpha_micro \<ge> 1"
  unfolding coupled_alpha_micro_def by simp

datatype 'a dim_mask = Wildcard | Allowed "'a set"

fun allows_dim :: "'a dim_mask \<Rightarrow> 'a \<Rightarrow> bool" where
  "allows_dim Wildcard _ = True" |
  "allows_dim (Allowed S) x = (x \<in> S)"

fun meet_dim :: "'a dim_mask \<Rightarrow> 'a dim_mask \<Rightarrow> 'a dim_mask" where
  "meet_dim Wildcard b = b" |
  "meet_dim (Allowed A) Wildcard = Allowed A" |
  "meet_dim (Allowed A) (Allowed B) = Allowed (A \<inter> B)"

lemma meet_dim_iff [simp]:
  "allows_dim (meet_dim a b) x \<longleftrightarrow> (allows_dim a x \<and> allows_dim b x)"
  by (cases a; cases b; auto)

lemma meet_dim_comm:
  "meet_dim a b = meet_dim b a"
  by (cases a; cases b; auto)

lemma meet_dim_assoc:
  "meet_dim (meet_dim a b) c = meet_dim a (meet_dim b c)"
  by (cases a; cases b; cases c; auto)

lemma meet_dim_idem:
  "meet_dim a a = a"
  by (cases a; auto)

record 'a scope_mask =
  res_dim :: "'a dim_mask"
  act_dim :: "'a dim_mask"
  dom_dim :: "'a dim_mask"
  prohibs :: "'a set"
  seqs    :: "'a set"

definition scope_allows :: "'a scope_mask \<Rightarrow> 'a \<Rightarrow> 'a \<Rightarrow> 'a \<Rightarrow> bool" where
  "scope_allows s r a d \<longleftrightarrow>
     allows_dim (res_dim s) r \<and> allows_dim (act_dim s) a \<and> allows_dim (dom_dim s) d"

definition meet_scope :: "'a scope_mask \<Rightarrow> 'a scope_mask \<Rightarrow> 'a scope_mask" where
  "meet_scope p c = \<lparr>
     res_dim = meet_dim (res_dim p) (res_dim c),
     act_dim = meet_dim (act_dim p) (act_dim c),
     dom_dim = meet_dim (dom_dim p) (dom_dim c),
     prohibs = prohibs p \<union> prohibs c,
     seqs    = seqs p \<union> seqs c
   \<rparr>"

theorem meet_scope_monotone:
  "scope_allows (meet_scope p c) r a d \<Longrightarrow> scope_allows p r a d \<and> scope_allows c r a d"
  unfolding scope_allows_def meet_scope_def by simp

theorem prohibitions_accumulate:
  "k \<in> prohibs p \<or> k \<in> prohibs c \<Longrightarrow> k \<in> prohibs (meet_scope p c)"
  unfolding meet_scope_def by auto

definition record_nonce :: "nat \<Rightarrow> 'a list \<Rightarrow> 'a \<Rightarrow> ('a list) option" where
  "record_nonce cap seen n =
     (if n \<in> set seen \<or> cap \<le> length seen then None else Some (n # seen))"

theorem record_nonce_rejects_replay:
  "n \<in> set seen \<Longrightarrow> record_nonce cap seen n = None"
  unfolding record_nonce_def by simp

theorem record_nonce_rejects_overflow:
  "cap \<le> length seen \<Longrightarrow> record_nonce cap seen n = None"
  unfolding record_nonce_def by simp

theorem record_nonce_bounds_length:
  "record_nonce cap seen n = Some seen' \<Longrightarrow> length seen' \<le> cap"
  unfolding record_nonce_def by (auto split: if_splits)

definition combine_taint :: "bool \<Rightarrow> bool \<Rightarrow> bool" where
  "combine_taint a b \<longleftrightarrow> (a \<or> b)"

definition propagate_taint :: "bool \<Rightarrow> bool \<Rightarrow> bool" where
  "propagate_taint tainted auth \<longleftrightarrow> (tainted \<and> \<not> auth)"

theorem taint_non_declassification:
  "a \<or> b \<Longrightarrow> combine_taint a b"
  unfolding combine_taint_def by simp

theorem taint_requires_authorization:
  "t \<Longrightarrow> propagate_taint t False"
  unfolding propagate_taint_def by simp

definition evaluate_apc_six_gates :: "bool \<Rightarrow> bool \<Rightarrow> bool \<Rightarrow> bool \<Rightarrow> bool \<Rightarrow> bool \<Rightarrow> bool" where
  "evaluate_apc_six_gates c1 c2 c3 c4 c5 c6 \<longleftrightarrow> (c1 \<and> c2 \<and> c3 \<and> c4 \<and> c5 \<and> c6)"

theorem apc_six_gates_zero_override:
  "\<not> c1 \<or> \<not> c2 \<or> \<not> c3 \<or> \<not> c4 \<or> \<not> c5 \<or> \<not> c6 \<Longrightarrow> \<not> evaluate_apc_six_gates c1 c2 c3 c4 c5 c6"
  unfolding evaluate_apc_six_gates_def by auto

definition conformal_p_micro :: "nat \<Rightarrow> nat \<Rightarrow> nat" where
  "conformal_p_micro count_ge n_cal = ((1 + min count_ge n_cal) * 1000000) div (n_cal + 1)"

theorem conformal_p_micro_bounds:
  "1000000 div (n_cal + 1) \<le> conformal_p_micro count_ge n_cal \<and>
   conformal_p_micro count_ge n_cal \<le> 1000000"
proof
  have h0: "1000000 \<le> (1 + min count_ge n_cal) * 1000000" by auto
  show "1000000 div (n_cal + 1) \<le> conformal_p_micro count_ge n_cal"
    unfolding conformal_p_micro_def using h0 by (rule div_le_mono)
next
  have h1: "(1 + min count_ge n_cal) * 1000000 \<le> (n_cal + 1) * 1000000" by auto
  have h2: "((1 + min count_ge n_cal) * 1000000) div (n_cal + 1) \<le> ((n_cal + 1) * 1000000) div (n_cal + 1)"
    using h1 by (rule div_le_mono)
  have h3: "((n_cal + 1) * 1000000) div (n_cal + 1) = 1000000"
    by (rule nonzero_mult_div_cancel_left) simp
  show "conformal_p_micro count_ge n_cal \<le> 1000000"
    unfolding conformal_p_micro_def using h2 h3 by simp
qed

export_code meet_dim record_nonce combine_taint propagate_taint in SML

end
