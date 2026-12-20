// Threat: STRIDE-I-001 | Category: InformationDisclosure | Component: loopback_egress_proxy
module Fstar

let allow_egress (is_https host_allowlisted is_restricted_ip tainted has_secret_or_weights : bool) : bool =
  is_https && host_allowlisted && not is_restricted_ip && not tainted && not has_secret_or_weights

let blocks_unsafe_egress (h a r t s : bool)
  : Lemma (requires (not h || not a || r || t || s))
          (ensures (allow_egress h a r t s == false)) = ()
