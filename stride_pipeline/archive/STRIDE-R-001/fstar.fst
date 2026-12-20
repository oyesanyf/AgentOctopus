// Threat: STRIDE-R-001 | Category: Repudiation | Component: merkle_audit_log
module Fstar

let leaf_tag : nat = 0
let node_tag : nat = 1
let append_audit_event (prev_size : nat) : nat = prev_size + 1

let domain_separation () : Lemma (ensures (leaf_tag <> node_tag)) = ()

let monotonic_tree_size (prev_size : nat)
  : Lemma (ensures (append_audit_event prev_size > prev_size)) = ()
