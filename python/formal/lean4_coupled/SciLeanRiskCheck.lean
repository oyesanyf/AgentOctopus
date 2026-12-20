/- Auto-generated SciLean (v4.20.1) numerical risk & conformal calibration bounds for arXiv:2608.15888 -/
namespace ArxivSciLeanCheck

def saturatingRiskMicro (cur delta : Nat) : Nat :=
  let c := if cur > 1000000 then 1000000 else cur
  let d := if delta > 1000000 then 1000000 else delta
  let s := c + d
  if s > 1000000 then 1000000 else s

theorem scilean_risk_monotone (cur delta : Nat) (hcur : cur ≤ 1000000) :
    cur ≤ saturatingRiskMicro cur delta ∧ saturatingRiskMicro cur delta ≤ 1000000 := by
  unfold saturatingRiskMicro
  dsimp only
  by_cases h1 : cur > 1000000
  · omega
  · by_cases h2 : delta > 1000000
    · simp only [h1, h2, ↓reduceIte]
      split <;> omega
    · simp only [h1, h2, ↓reduceIte]
      split <;> omega

def conformalCalibScoreMicro (countGe nCal : Nat) : Nat :=
  let capped := if countGe ≤ nCal then countGe else nCal
  ((1 + capped) * 1000000) / (nCal + 1)

theorem scilean_conformal_score_bounds (countGe nCal : Nat) :
    1000000 / (nCal + 1) ≤ conformalCalibScoreMicro countGe nCal ∧
    conformalCalibScoreMicro countGe nCal ≤ 1000000 := by
  unfold conformalCalibScoreMicro
  dsimp only
  constructor
  · apply Nat.div_le_div_right
    have hpos : 0 < 1 + (if countGe ≤ nCal then countGe else nCal) := by split <;> omega
    exact Nat.le_mul_of_pos_left 1000000 hpos
  · have hnum : (1 + (if countGe ≤ nCal then countGe else nCal)) * 1000000 ≤ (nCal + 1) * 1000000 := by
      apply Nat.mul_le_mul_right
      split <;> omega
    have hdiv := Nat.div_le_div_right (c := nCal + 1) hnum
    have hcancel : ((nCal + 1) * 1000000) / (nCal + 1) = 1000000 :=
      Nat.mul_div_cancel_left 1000000 (Nat.succ_pos nCal)
    exact Nat.le_trans hdiv (Nat.le_of_eq hcancel)

theorem scilean_coupled_alpha_valid :
    (0 : Int) < 10000 ∧ (10000 : Int) ≤ 1000000 := by
  decide

theorem scilean_martingale_barrier_ge_one :
    1000000 / 10000 ≥ 1 := by
  decide

end ArxivSciLeanCheck
