/- Auto-generated Mathlib v4.36.0 + CSLib v4.36.0 proofs for arXiv:2608.15888 -/
import Mathlib.Order.Lattice
import Mathlib.Data.Finset.Basic
import Mathlib.Data.Rat.Defs
import Mathlib.Tactic.Linarith
import Mathlib.Tactic.Positivity
import Cslib.Foundations.Data.HasFresh
import Cslib.Foundations.Data.List.IsChainFromTo

namespace ArxivMathlibCSLib

inductive DelegationDim where
  | wildcard
  | allowed (items : Finset Nat)
  deriving DecidableEq

def DelegationDim.le (a b : DelegationDim) : Prop :=
  match a, b with
  | _, .wildcard => True
  | .wildcard, .allowed _ => False
  | .allowed sa, .allowed sb => sa ⊆ sb

def DelegationDim.meet (a b : DelegationDim) : DelegationDim :=
  match a, b with
  | .wildcard, y => y
  | .allowed sa, .wildcard => .allowed sa
  | .allowed sa, .allowed sb => .allowed (sa ∩ sb)

instance : SemilatticeInf DelegationDim where
  le := DelegationDim.le
  le_refl a := by
    cases a with
    | wildcard => trivial
    | allowed s => exact Finset.Subset.refl s
  le_trans a b c hab hbc := by
    cases a <;> cases b <;> cases c <;> simp only [DelegationDim.le] at hab hbc ⊢
    exact Finset.Subset.trans hab hbc
  le_antisymm a b hab hba := by
    cases a <;> cases b <;> simp only [DelegationDim.le] at hab hba
    · rfl
    · congr 1
      exact Finset.Subset.antisymm hab hba
  inf := DelegationDim.meet
  inf_le_left a b := by
    cases a <;> cases b <;> simp [DelegationDim.meet, DelegationDim.le]
  inf_le_right a b := by
    cases a <;> cases b <;> simp [DelegationDim.meet, DelegationDim.le]
  le_inf a b c hab hac := by
    cases a <;> cases b <;> cases c <;> simp only [DelegationDim.meet, DelegationDim.le] at hab hac ⊢
    · exact hac
    · exact hab
    · exact Finset.subset_inter hab hac

theorem conformal_p_value_bounds_rat (c n : Nat) (h : c ≤ n) :
    (1 : Rat) / ((n : Rat) + 1) ≤ (1 + (c : Rat)) / ((n : Rat) + 1) ∧
    (1 + (c : Rat)) / ((n : Rat) + 1) ≤ 1 := by
  have hpos : (0 : Rat) < (n : Rat) + 1 := by positivity
  have hcn : (c : Rat) ≤ (n : Rat) := Nat.cast_le.mpr h
  constructor
  · exact div_le_div_of_nonneg_right (by linarith [Nat.cast_nonneg (α := Rat) c]) (le_of_lt hpos)
  · rw [div_le_one hpos]
    linarith

theorem ville_martingale_barrier_rat (alpha : Rat) (h0 : 0 < alpha) (h1 : alpha ≤ 1) :
    (1 : Rat) ≤ 1 / alpha := by
  rwa [one_le_div h0]

theorem coupled_alpha_rat_barrier :
    (1 : Rat) ≤ 1 / ((10000 : Rat) / 1000000) := by
  have h0 : (0 : Rat) < (10000 : Rat) / 1000000 := by norm_num
  have h1 : (10000 : Rat) / 1000000 ≤ 1 := by norm_num
  exact ville_martingale_barrier_rat _ h0 h1

theorem cslib_fresh_nonce_guaranteed (seen : Finset Nat) :
    ∃ freshNonce : Nat, freshNonce ∉ seen :=
  Cslib.HasFresh.fresh_exists seen

theorem cslib_chain_implies_reachable {α : Type} {r : α → α → Prop}
    {chain : List α} {startNode endNode : α}
    (h : List.IsChainFromTo r chain startNode endNode) :
    Relation.ReflTransGen r startNode endNode :=
  h.reflTransGen

end ArxivMathlibCSLib
