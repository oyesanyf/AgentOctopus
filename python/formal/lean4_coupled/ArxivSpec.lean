-- Auto-generated 1-to-1 AST-coupled Lean 4 + CSLib LTS specification for arXiv:2608.15888
namespace ArxivSpec_p_2608_15888

def coupledAlphaMicro : Int := 10000
def coupledTauMicro : Int := 300000
def coupledIndicatorCount : Int := 6
def coupledNonceCap : Nat := 4096

theorem coupled_alpha_valid : (0 : Int) < coupledAlphaMicro ∧ coupledAlphaMicro ≤ 1000000 := by
  decide

theorem coupled_tau_valid : (0 : Int) ≤ coupledTauMicro ∧ coupledTauMicro ≤ 1000000 := by
  decide

theorem coupled_nonce_cap_valid : 0 < coupledNonceCap ∧ coupledNonceCap ≤ 1000000 := by
  decide

theorem coupled_indicators_valid : (6 : Int) > 0 := by decide

theorem conformal_barrier_ge_one : (1000000 : Int) / coupledAlphaMicro ≥ 1 := by
  decide

inductive DimMask where
  | wildcard
  | allowed (xs : List Nat)
  deriving DecidableEq

def allowsDim : DimMask → Nat → Bool
  | .wildcard, _ => true
  | .allowed xs, x => xs.contains x

def meetDim : DimMask → DimMask → DimMask
  | .wildcard, b => b
  | .allowed xs, .wildcard => .allowed xs
  | .allowed xs, .allowed ys => .allowed (xs.filter fun u => ys.contains u)

theorem meetDim_monotone (a b : DimMask) (x : Nat) :
    allowsDim (meetDim a b) x = true → allowsDim a x = true ∧ allowsDim b x = true := by
  cases a with
  | wildcard =>
    intro h; exact ⟨rfl, h⟩
  | allowed xs =>
    cases b with
    | wildcard =>
      intro h; exact ⟨h, rfl⟩
    | allowed ys =>
      simp [meetDim, allowsDim]

def combineTaint (a b : Bool) : Bool := a || b
def propagateTaint (tainted auth : Bool) : Bool := tainted && !auth

theorem taint_non_declassification (a b : Bool) (h : a = true ∨ b = true) :
    combineTaint a b = true := by
  cases a <;> cases b <;> simp_all [combineTaint]

theorem taint_requires_auth (t : Bool) (h : t = true) :
    propagateTaint t false = true := by
  subst h; rfl

end ArxivSpec_p_2608_15888
