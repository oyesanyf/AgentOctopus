// Auto-generated 1-to-1 AST-coupled Dafny 4 specification for arXiv:2608.15888
module ArxivOracle {
  const COUPLED_ALPHA_MICRO: int := 10000
  const COUPLED_TAU_MICRO: int := 300000
  const COUPLED_INDICATOR_COUNT: int := 6
  const COUPLED_NONCE_CAP: int := 4096

  lemma CoupledParametersValid()
    ensures 0 < COUPLED_ALPHA_MICRO <= 1_000_000
    ensures 0 <= COUPLED_TAU_MICRO <= 1_000_000
    ensures 0 < COUPLED_NONCE_CAP <= 1_000_000
    ensures COUPLED_INDICATOR_COUNT > 0
    ensures 1_000_000 / COUPLED_ALPHA_MICRO >= 1
  {}

  datatype DimMask = Wildcard | Allowed(items: set<string>)

  predicate AllowsDim(d: DimMask, item: string) {
    match d
    case Wildcard => true
    case Allowed(s) => item in s
  }

  function MeetDim(a: DimMask, b: DimMask): DimMask
    ensures forall x :: AllowsDim(MeetDim(a, b), x) <==> (AllowsDim(a, x) && AllowsDim(b, x))
  {
    match a
    case Wildcard => b
    case Allowed(sa) =>
      match b
      case Wildcard => Allowed(sa)
      case Allowed(sb) => Allowed(sa * sb)
  }

  lemma MeetDimAlgebraicLaws(a: DimMask, b: DimMask, c: DimMask)
    ensures MeetDim(a, b) == MeetDim(b, a)
    ensures MeetDim(MeetDim(a, b), c) == MeetDim(a, MeetDim(b, c))
    ensures MeetDim(a, a) == a
  {}

  datatype ScopeMask = ScopeMask(
    resources: DimMask,
    actions: DimMask,
    domains: DimMask,
    prohibitions: set<string>,
    sequences: set<string>
  )

  predicate ScopeAllows(s: ScopeMask, r: string, a: string, d: string) {
    AllowsDim(s.resources, r) && AllowsDim(s.actions, a) && AllowsDim(s.domains, d)
  }

  function MeetScope(parent: ScopeMask, child: ScopeMask): ScopeMask
    ensures forall r, a, d ::
      ScopeAllows(MeetScope(parent, child), r, a, d) <==>
      (ScopeAllows(parent, r, a, d) && ScopeAllows(child, r, a, d))
    ensures parent.prohibitions <= MeetScope(parent, child).prohibitions
    ensures child.prohibitions <= MeetScope(parent, child).prohibitions
    ensures parent.sequences <= MeetScope(parent, child).sequences
    ensures child.sequences <= MeetScope(parent, child).sequences
  {
    ScopeMask(
      MeetDim(parent.resources, child.resources),
      MeetDim(parent.actions, child.actions),
      MeetDim(parent.domains, child.domains),
      parent.prohibitions + child.prohibitions,
      parent.sequences + child.sequences
    )
  }

  function RecordNonce(seen: set<string>, nonce: string, cap: int): (bool, set<string>)
    requires cap > 0
    requires |seen| <= cap
    ensures var (ok, next) := RecordNonce(seen, nonce, cap);
      |next| <= cap &&
      (nonce in seen ==> !ok && next == seen) &&
      (|seen| >= cap ==> !ok && next == seen) &&
      (ok ==> nonce in next && seen <= next)
  {
    if nonce in seen || |seen| >= cap then (false, seen)
    else (true, seen + {nonce})
  }

  function CombineTaint(a: bool, b: bool): bool
    ensures (a || b) ==> CombineTaint(a, b)
  {
    a || b
  }

  function PropagateTaint(tainted: bool, authorizedDeclassify: bool): bool
    ensures (tainted && !authorizedDeclassify) ==> PropagateTaint(tainted, authorizedDeclassify)
  {
    tainted && !authorizedDeclassify
  }
}
