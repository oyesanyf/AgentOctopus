From Stdlib Require Import Extraction.
From ArxivSpec Require Import ArxivSpec.
Extraction Language OCaml.
Extraction "ArxivSpecExtract.ml" meet_dim meet_scope record_nonce combine_taint propagate_taint evaluate_apc_six_gates egress_allowed.
