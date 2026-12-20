// Bit-exact Dafny -> Rust N-Version Differential Consensus Oracle
module ArxivOracleRs {
  newtype u32 = x: int | 0 <= x < 4294967296
  newtype u64 = x: int | 0 <= x < 18446744073709551616

  function EvaluateApcSixGates(c1: bool, c2: bool, c3: bool, c4: bool, c5: bool, c6: bool): (ok: bool)
    ensures ok <==> (c1 && c2 && c3 && c4 && c5 && c6)
  {
    c1 && c2 && c3 && c4 && c5 && c6
  }

  function MeetDimAllowsBit(pWild: bool, pBits: bv64, cWild: bool, cBits: bv64, bit: u32): bool
  {
    if bit >= 64 then false
    else
      var pOk := pWild || (((pBits >> bit) & 1) == 1);
      var cOk := cWild || (((cBits >> bit) & 1) == 1);
      pOk && cOk
  }

  function CombineTaint(a: bool, b: bool): (r: bool)
    ensures (a || b) ==> r
  {
    a || b
  }

  function PropagateTaint(t: bool, auth: bool): (r: bool)
    ensures (t && !auth) ==> r
  {
    t && !auth
  }

  function CheckEgressAllowed(
    isHttps: bool,
    isAllowedHost: bool,
    isPrivateIp: bool,
    isTainted: bool,
    payloadBytes: u64,
    maxBytes: u64
  ): (ok: bool)
    ensures (isTainted || isPrivateIp || !isHttps || payloadBytes > maxBytes) ==> !ok
  {
    isHttps && isAllowedHost && !isPrivateIp && !isTainted && payloadBytes <= maxBytes
  }
}
