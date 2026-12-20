-- Threat: STRIDE-R-001 | Category: Repudiation | Component: merkle_audit_log
namespace Stride_STRIDE_R_001

def leafTag : Nat := 0
def nodeTag : Nat := 1
def appendAuditEvent (prevSize : Nat) : Nat := prevSize + 1

theorem domain_separation : leafTag ≠ nodeTag := by
  decide

theorem monotonic_tree_size (prevSize : Nat) :
    appendAuditEvent prevSize > prevSize := by
  exact Nat.lt_succ_self prevSize

end Stride_STRIDE_R_001
