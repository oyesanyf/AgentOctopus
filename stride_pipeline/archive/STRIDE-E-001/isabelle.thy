(* Threat: STRIDE-E-001 | Category: ElevationOfPrivilege | Component: tool_execution_gatekeeper *)
theory isabelle
  imports Main
begin

definition allow_privileged :: "bool \<Rightarrow> nat \<Rightarrow> nat \<Rightarrow> bool \<Rightarrow> bool \<Rightarrow> bool \<Rightarrow> bool \<Rightarrow> bool \<Rightarrow> bool" where
  "allow_privileged tv now_e exp_e hv mv cf tn kn \<equiv>
     tv \<and> now_e \<le> exp_e \<and> hv \<and> mv \<and> cf \<and> \<not> tn \<and> kn"
definition break_out_attempted :: "bool \<Rightarrow> bool \<Rightarrow> bool" where
  "break_out_attempted req allowed \<equiv> req \<and> \<not> allowed"

lemma expired_or_unverified_denied:
  "(\<not> tv \<or> now_e > exp_e \<or> \<not> hv \<or> \<not> mv \<or> \<not> cf \<or> tn \<or> \<not> kn) \<Longrightarrow>
   allow_privileged tv now_e exp_e hv mv cf tn kn = False"
  by (auto simp: allow_privileged_def)

lemma violation_latches_breakout:
  "\<not> allowed \<Longrightarrow> break_out_attempted True allowed = True"
  by (simp add: break_out_attempted_def)

end
