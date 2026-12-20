module ArxivLowStar

module U64 = FStar.UInt64

let evaluate_apc_six_gates_c (c1 c2 c3 c4 c5 c6 : bool) : Tot bool =
  c1 && c2 && c3 && c4 && c5 && c6

let meet_dim_bits_c (p_wild : bool) (p_bits : U64.t) (c_wild : bool) (c_bits : U64.t) : Tot U64.t =
  if p_wild then c_bits else if c_wild then p_bits else U64.logand p_bits c_bits

let combine_taint_c (a b : bool) : Tot bool = a || b

let propagate_taint_c (tainted auth : bool) : Tot bool = tainted && not auth

let egress_allowed_c (is_https is_allowed_host is_private_ip is_tainted : bool) (payload max_b : U64.t) : Tot bool =
  is_https && is_allowed_host && not is_private_ip && not is_tainted && U64.lte payload max_b
