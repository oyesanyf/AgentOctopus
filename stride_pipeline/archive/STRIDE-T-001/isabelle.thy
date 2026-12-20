(* Threat: STRIDE-T-001 | Category: Tampering | Component: formal_verifier_gate *)
theory isabelle
  imports Main
begin

definition next_manifest :: "bool \<Rightarrow> bool \<Rightarrow> bool" where
  "next_manifest m t \<equiv> m \<and> \<not> t"
definition next_quarantined :: "bool \<Rightarrow> bool \<Rightarrow> bool \<Rightarrow> bool" where
  "next_quarantined m q t \<equiv> q \<or> t \<or> \<not> m"
definition allow_after_step :: "bool \<Rightarrow> bool \<Rightarrow> bool \<Rightarrow> bool" where
  "allow_after_step m q t \<equiv> \<not> next_quarantined m q t \<and> next_manifest m t"

lemma tamper_latches_quarantine:
  "next_manifest m True = False \<and> next_quarantined m q True = True \<and> allow_after_step m q True = False"
  by (simp add: next_manifest_def next_quarantined_def allow_after_step_def)

lemma quarantine_absorbing:
  "next_quarantined m True t = True \<and> allow_after_step m True t = False"
  by (simp add: next_quarantined_def allow_after_step_def)

end
