(* Threat: STRIDE-D-001 | Category: DenialOfService | Component: wasmtime_tier1_sandbox *)
theory isabelle
  imports Main
begin

definition clamp_memory :: "nat \<Rightarrow> nat \<Rightarrow> nat" where
  "clamp_memory requested max_bytes \<equiv> (if requested \<le> max_bytes then requested else max_bytes)"
definition allow_step :: "nat \<Rightarrow> nat \<Rightarrow> nat \<Rightarrow> bool \<Rightarrow> bool" where
  "allow_step used cost cap ks \<equiv> \<not> ks \<and> used + cost \<le> cap"

lemma clamped_within_cap: "clamp_memory requested max_bytes \<le> max_bytes"
  by (simp add: clamp_memory_def)

lemma spend_or_killswitch_denied:
  "(ks \<or> used + cost > cap) \<Longrightarrow> allow_step used cost cap ks = False"
  by (auto simp: allow_step_def)

end
