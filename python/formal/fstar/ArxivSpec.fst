(* Auto-generated 1-to-1 AST-coupled F* + Low*/HACL*-style specification for arXiv:2608.15888 *)
module ArxivSpec

open FStar.List.Tot
module U64 = FStar.UInt64

let coupled_alpha_micro : int = 10000
let coupled_tau_micro : int = 300000
let coupled_indicator_count : int = 6
let coupled_nonce_cap : int = 4096

let coupled_alpha_valid : squash (coupled_alpha_micro > 0 /\ coupled_alpha_micro <= 1000000) = ()
let coupled_tau_valid : squash (coupled_tau_micro >= 0 /\ coupled_tau_micro <= 1000000) = ()
let coupled_nonce_cap_valid : squash (coupled_nonce_cap > 0 /\ coupled_nonce_cap <= 1000000) = ()
let coupled_indicators_valid : squash (coupled_indicator_count >= 0) = ()
let conformal_barrier_ge_one : squash (1000000 / coupled_alpha_micro >= 1) = ()

let constant_time_tag_eq (expected actual : U64.t) : Tot (b:bool{b <==> expected == actual}) =
  let mask = U64.eq_mask expected actual in
  U64.v mask = U64.v 0xffffffffffffffffuL

type micro_prob = x:U64.t{U64.v x <= 1000000}

let saturating_risk_add (cur delta : micro_prob) : Tot (next:micro_prob{U64.v next >= U64.v cur}) =
  let sum = U64.add cur delta in
  if U64.gt sum 1000000uL then 1000000uL else sum

type dim_mask =
  | Wildcard
  | Allowed : list nat -> dim_mask

let allows_dim (d : dim_mask) (x : nat) : Tot bool =
  match d with
  | Wildcard -> true
  | Allowed xs -> mem x xs

let rec filter_in (xs ys : list nat) : Tot (zs:list nat{forall z. mem z zs <==> (mem z xs /\ mem z ys)}) =
  match xs with
  | [] -> []
  | hd :: tl ->
    let rest = filter_in tl ys in
    if mem hd ys then hd :: rest else rest

let meet_dim (a b : dim_mask) : Tot (m:dim_mask{forall x. allows_dim m x <==> (allows_dim a x /\ allows_dim b x)}) =
  match a, b with
  | Wildcard, y -> y
  | Allowed xs, Wildcard -> Allowed xs
  | Allowed xs, Allowed ys -> Allowed (filter_in xs ys)

noeq type scope_mask = {
  res_dim : dim_mask;
  act_dim : dim_mask;
  dom_dim : dim_mask;
  prohibs : list nat;
  seqs    : list nat;
}

let scope_allows (s : scope_mask) (r a d : nat) : Tot bool =
  allows_dim s.res_dim r && allows_dim s.act_dim a && allows_dim s.dom_dim d

let rec append_mem (xs ys : list nat) (k : nat)
  : Lemma (ensures (mem k (xs @ ys) <==> (mem k xs \/ mem k ys)))
          (decreases xs) =
  match xs with
  | [] -> ()
  | _ :: tl -> append_mem tl ys k

let meet_scope (p c : scope_mask)
  : Pure scope_mask
    (requires True)
    (ensures fun m ->
      (forall r a d. scope_allows m r a d ==> (scope_allows p r a d /\ scope_allows c r a d)) /\
      (forall k. (mem k p.prohibs \/ mem k c.prohibs) ==> mem k m.prohibs)) =
  let m = {
    res_dim = meet_dim p.res_dim c.res_dim;
    act_dim = meet_dim p.act_dim c.act_dim;
    dom_dim = meet_dim p.dom_dim c.dom_dim;
    prohibs = p.prohibs @ c.prohibs;
    seqs    = p.seqs @ c.seqs;
  } in
  let aux (k : nat) : Lemma (mem k (p.prohibs @ c.prohibs) <==> (mem k p.prohibs \/ mem k c.prohibs)) =
    append_mem p.prohibs c.prohibs k
  in
  Classical.forall_intro aux;
  m

let record_nonce_bounded (cap : pos) (seen : list nat{length seen <= cap}) (n : nat)
  : Pure (option (s:list nat{length s <= cap /\ mem n s}))
    (requires True)
    (ensures fun res ->
      (mem n seen ==> None? res) /\
      (length seen >= cap ==> None? res)) =
  if mem n seen || length seen >= cap then None
  else Some (n :: seen)

let combine_taint (a b : bool) : Pure bool (requires True) (ensures fun r -> (a || b) ==> r) =
  a || b

let propagate_taint (tainted auth : bool) : Pure bool (requires True) (ensures fun r -> (tainted && not auth) ==> r) =
  tainted && not auth

let evaluate_apc_six_gates (c1 c2 c3 c4 c5 c6 : bool)
  : Pure bool (requires True)
    (ensures fun ok ->
      (ok <==> (c1 && c2 && c3 && c4 && c5 && c6)) /\
      ((not c1 || not c2 || not c3 || not c4 || not c5 || not c6) ==> not ok)) =
  c1 && c2 && c3 && c4 && c5 && c6

let check_budget_6d_u64
  (max_blast cur_blast delta_blast max_cost cur_cost delta_cost : U64.t)
  : Pure bool (requires True)
    (ensures fun ok -> ok ==> (U64.v cur_blast + U64.v delta_blast <= U64.v max_blast /\ U64.v cur_cost + U64.v delta_cost <= U64.v max_cost)) =
  let blast_ok = U64.lte delta_blast (U64.sub max_blast (if U64.lte cur_blast max_blast then cur_blast else max_blast)) && U64.lte cur_blast max_blast in
  let cost_ok = U64.lte delta_cost (U64.sub max_cost (if U64.lte cur_cost max_cost then cur_cost else max_cost)) && U64.lte cur_cost max_cost in
  blast_ok && cost_ok

let egress_allowed (is_https is_allowed_host is_private_ip is_tainted : bool) (payload max_b : U64.t)
  : Pure bool (requires True)
    (ensures fun ok -> (is_tainted || is_private_ip || not is_https || U64.v payload > U64.v max_b) ==> not ok) =
  is_https && is_allowed_host && not is_private_ip && not is_tainted && U64.lte payload max_b
