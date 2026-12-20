(* Threat: STRIDE-I-001 | Category: InformationDisclosure | Component: loopback_egress_proxy *)
theory isabelle
  imports Main
begin

definition allow_egress :: "bool \<Rightarrow> bool \<Rightarrow> bool \<Rightarrow> bool \<Rightarrow> bool \<Rightarrow> bool" where
  "allow_egress h a r t s \<equiv> h \<and> a \<and> \<not> r \<and> \<not> t \<and> \<not> s"

lemma blocks_unsafe_egress:
  "(\<not> h \<or> \<not> a \<or> r \<or> t \<or> s) \<Longrightarrow> allow_egress h a r t s = False"
  by (auto simp: allow_egress_def)

end
