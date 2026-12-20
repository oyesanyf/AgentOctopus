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
    ensures COUPLED_INDICATOR_COUNT >= 0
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

  function EvaluateApcSixGates(c1: bool, c2: bool, c3: bool, c4: bool, c5: bool, c6: bool): (ok: bool)
    ensures ok <==> (c1 && c2 && c3 && c4 && c5 && c6)
    ensures (!c1 || !c2 || !c3 || !c4 || !c5 || !c6) ==> !ok
  {
    c1 && c2 && c3 && c4 && c5 && c6
  }

  function ConformalPValueMicro(countGe: nat, nCal: nat): nat
  {
    var capped := if countGe <= nCal then countGe else nCal;
    ((1 + capped) * 1000000) / (nCal + 1)
  }

  lemma ConformalPValueMicroBounds(countGe: nat, nCal: nat)
    ensures 1000000 / (nCal + 1) <= ConformalPValueMicro(countGe, nCal) <= 1000000
  {
    var capped := if countGe <= nCal then countGe else nCal;
    var num := (1 + capped) * 1000000;
    var d := nCal + 1;
    var q := num / d;
    var r := num % d;
    assert num == q * d + r && 0 <= r < d;
    assert 1000000 <= num && num <= 1000000 * d;
    if q > 1000000 {
      assert q >= 1000001;
      assert q * d >= 1000001 * d;
      assert 1000001 * d == 1000000 * d + d;
      assert false;
    }
    var q0 := 1000000 / d;
    var r0 := 1000000 % d;
    assert 1000000 == q0 * d + r0 && 0 <= r0 < d;
    if q < q0 {
      assert q + 1 <= q0;
      assert (q + 1) * d <= q0 * d;
      assert num < (q + 1) * d;
      assert false;
    }
  }

  function CheckEgressAllowed(
    isHttps: bool,
    isAllowedHost: bool,
    isPrivateIp: bool,
    isTainted: bool,
    payloadBytes: int,
    maxBytes: int
  ): (ok: bool)
    ensures (isTainted || isPrivateIp || !isHttps || payloadBytes < 0 || payloadBytes > maxBytes) ==> !ok
  {
    isHttps && isAllowedHost && !isPrivateIp && !isTainted && 0 <= payloadBytes && payloadBytes <= maxBytes
  }
}
