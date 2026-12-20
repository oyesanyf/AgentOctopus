// Threat: STRIDE-R-001 | Category: Repudiation | Component: merkle_audit_log
module Stride_STRIDE_R_001 {
  const LEAF_TAG: int := 0
  const NODE_TAG: int := 1

  function AppendAuditEvent(prevSize: nat): nat {
    prevSize + 1
  }

  lemma DomainSeparation()
    ensures LEAF_TAG != NODE_TAG
  {}

  lemma MonotonicTreeSize(prevSize: nat)
    ensures AppendAuditEvent(prevSize) > prevSize
  {}
}
