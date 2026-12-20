(* Threat: STRIDE-S-001 | Category: Spoofing | Component: cedar_temporal_gate *)
theory isabelle
  imports Main
begin

definition authorize_cedar :: "bool \<Rightarrow> bool \<Rightarrow> bool \<Rightarrow> bool \<Rightarrow> bool" where
  "authorize_cedar p e a f \<equiv> p \<and> e \<and> a \<and> \<not> f"

lemma forbid_dominates_permit:
  "authorize_cedar p e a True = False"
  by (simp add: authorize_cedar_def)

lemma spoofed_or_revoked_denied:
  "(\<not> p \<or> \<not> e) \<Longrightarrow> authorize_cedar p e a f = False"
  by (auto simp: authorize_cedar_def)

end
