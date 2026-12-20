(* Threat: STRIDE-R-001 | Category: Repudiation | Component: merkle_audit_log *)
theory isabelle
  imports Main
begin

definition leaf_tag :: "nat" where "leaf_tag \<equiv> 0"
definition node_tag :: "nat" where "node_tag \<equiv> 1"
definition append_audit_event :: "nat \<Rightarrow> nat" where
  "append_audit_event prev_size \<equiv> prev_size + 1"

lemma domain_separation: "leaf_tag \<noteq> node_tag"
  by (simp add: leaf_tag_def node_tag_def)

lemma monotonic_tree_size: "append_audit_event prev_size > prev_size"
  by (simp add: append_audit_event_def)

end
