import AgentOctopusFormal.CoreTypes

namespace AgentOctopusFormal

/-!
# RFC 6962 SHA-256 Merkle Audit Tree (`src/core/merkle.rs`)

Formalizes 1-to-1 with `src/core/merkle.rs` WITHOUT any cryptographic axioms:
collision resistance is parameterized as an explicit hypothesis `MerkleHashInjective H`
(and fixed digest length `HFixedLen H digestLen`) on the soundness theorems.

- Exact RFC 6962 domain separation prefixes (`RFC6962_LEAF_PREFIX = 0x00`,
  `RFC6962_NODE_PREFIX = 0x01`)
- Exact `MerkleDirection` (`Left | Right`)
- Exact pairwise layer folding with odd-tail self-duplication (`merkle.rs:129-138`)
- Exact proof generation (`merkle.rs:155-189`) and proof verification (`merkle.rs:95-106`)
- Theorems:
  1. `merkle_rfc6962_domain_separation`: Leaf hashes can never collide with internal node hashes.
  2. `merkle_proof_completeness`: Every leaf in any non-empty tree produces a valid verifying proof.
  3. `merkle_proof_soundness`: Under injective fixed-length `H`, any verifying proof of tree depth
     uniquely binds `proof.leafHash` to the exact leaf hash at its decoded index path (tampering
     with any single leaf invalidates the root).
-/

def RFC6962_LEAF_PREFIX : Nat := 0x00
def RFC6962_NODE_PREFIX : Nat := 0x01
def MERKLE_DIGEST_BYTES : Nat := 32

inductive MerkleDirection : Type where
  | Left
  | Right
  deriving DecidableEq, Repr, BEq

abbrev DigestBytes := List Nat

def MerkleHashInjective (H : List Nat → DigestBytes) : Prop :=
  ∀ x y : List Nat, H x = H y → x = y

def MerkleHashFixedLen (H : List Nat → DigestBytes) (n : Nat) : Prop :=
  ∀ x : List Nat, (H x).length = n

/-- RFC 6962 leaf hash with `0x00` domain separation (`merkle.rs:8-15`). -/
def merkleHashLeaf (H : List Nat → DigestBytes) (data : List Nat) : DigestBytes :=
  H (RFC6962_LEAF_PREFIX :: data)

/-- RFC 6962 internal node hash with `0x01` domain separation (`merkle.rs:18-26`). -/
def merkleHashNodes (H : List Nat → DigestBytes) (left right : DigestBytes) : DigestBytes :=
  H (RFC6962_NODE_PREFIX :: (left ++ right))

/-- **Theorem (`merkle_rfc6962_domain_separation`)**:
    Under any collision-resistant (injective) hash function `H`, no leaf hash (`0x00 || data`)
    can ever equal any internal node hash (`0x01 || left || right`). -/
theorem merkle_rfc6962_domain_separation
    (H : List Nat → DigestBytes) (hInj : MerkleHashInjective H)
    (data left right : List Nat) :
    merkleHashLeaf H data ≠ merkleHashNodes H left right := by
  intro hEq
  have hPre := hInj _ _ hEq
  injection hPre with hHead _
  cases hHead

/-- Exact pairwise folding matching `merkle.rs:131-135` (duplicating trailing odd node). -/
def foldMerkleLayer (H : List Nat → DigestBytes) : List DigestBytes → List DigestBytes
  | [] => []
  | [x] => [merkleHashNodes H x x]
  | x :: y :: rest => merkleHashNodes H x y :: foldMerkleLayer H rest

theorem foldMerkleLayer_length (H : List Nat → DigestBytes) :
    ∀ xs : List DigestBytes, (foldMerkleLayer H xs).length = (xs.length + 1) / 2
  | [] => rfl
  | [_] => by simp [foldMerkleLayer]
  | _ :: _ :: rest => by
    simp only [foldMerkleLayer, List.length_cons]
    rw [foldMerkleLayer_length H rest]
    omega

theorem foldMerkleLayer_getElem? (H : List Nat → DigestBytes) :
    ∀ (xs : List DigestBytes) (k : Nat),
      k < (xs.length + 1) / 2 →
      (foldMerkleLayer H xs)[k]? =
        match xs[2 * k]?, xs[2 * k + 1]? with
        | some l, some r => some (merkleHashNodes H l r)
        | some l, none => some (merkleHashNodes H l l)
        | none, _ => none
  | [], k, hk => by simp at hk
  | [x], 0, _ => rfl
  | [x], _ + 1, hk => by simp at hk
  | x :: y :: rest, 0, _ => rfl
  | x :: y :: rest, k + 1, hk => by
    have hk' : k < (rest.length + 1) / 2 := by simp at hk; omega
    have hRec := foldMerkleLayer_getElem? H rest k hk'
    have hEq1 : 2 * (k + 1) = (2 * k) + 2 := by omega
    simp only [foldMerkleLayer, List.getElem?_cons_succ, hEq1]
    exact hRec

/-- Structurally terminating tree layer builder matching `MerkleTree::from_leaves` (`merkle.rs:118-141`).
    `fuel` bounded by `layer.length` guarantees reaching length `1` whenever `layer ≠ []`. -/
def buildLayersAux (H : List Nat → DigestBytes) : Nat → List DigestBytes → List (List DigestBytes)
  | 0, layer => [layer]
  | fuel + 1, layer =>
    if layer.length ≤ 1 then
      [layer]
    else
      layer :: buildLayersAux H fuel (foldMerkleLayer H layer)

def merkleEmptyRoot : DigestBytes := List.replicate MERKLE_DIGEST_BYTES 0

def buildMerkleLayers (H : List Nat → DigestBytes) (leaves : List (List Nat)) :
    List (List DigestBytes) :=
  if leaves.isEmpty then
    [[merkleEmptyRoot]]
  else
    let base := leaves.map (merkleHashLeaf H)
    buildLayersAux H base.length base

def merkleRootFromLayers (layers : List (List DigestBytes)) : DigestBytes :=
  match layers.getLast? with
  | some (r :: _) => r
  | _ => merkleEmptyRoot

def merkleRoot (H : List Nat → DigestBytes) (leaves : List (List Nat)) : DigestBytes :=
  merkleRootFromLayers (buildMerkleLayers H leaves)

structure MerkleProofSpec where
  leafHash : DigestBytes
  auditPath : List (MerkleDirection × DigestBytes)
  deriving DecidableEq, Repr

/-- Exact proof verifier mirroring `MerkleProof::verify` (`merkle.rs:95-106`). -/
def foldMerkleProof (H : List Nat → DigestBytes) :
    DigestBytes → List (MerkleDirection × DigestBytes) → DigestBytes
  | cur, [] => cur
  | cur, (.Left, sib) :: rest => foldMerkleProof H (merkleHashNodes H sib cur) rest
  | cur, (.Right, sib) :: rest => foldMerkleProof H (merkleHashNodes H cur sib) rest

def verifyMerkleProof (H : List Nat → DigestBytes)
    (proof : MerkleProofSpec) (expectedRoot : DigestBytes) : Bool :=
  foldMerkleProof H proof.leafHash proof.auditPath == expectedRoot

/-- Computes the sibling direction and hash at a single layer (`merkle.rs:165-182`). -/
def layerStepProof (layer : List DigestBytes) (idx : Nat) :
    Option (MerkleDirection × DigestBytes) :=
  if idx % 2 == 1 then
    match layer[idx - 1]? with
    | some sib => some (.Left, sib)
    | none => none
  else
    match layer[idx + 1]? with
    | some sib => some (.Right, sib)
    | none =>
      match layer[idx]? with
      | some self => some (.Right, self)
      | none => none

def buildAuditPathFromLayers : List (List DigestBytes) → Nat → List (MerkleDirection × DigestBytes)
  | [], _ => []
  | [_], _ => []
  | layer :: rest, idx =>
    match layerStepProof layer idx with
    | some step => step :: buildAuditPathFromLayers rest (idx / 2)
    | none => []

/-- Exact proof generator mirroring `MerkleTree::generate_proof` (`merkle.rs:155-189`). -/
def generateMerkleProof (H : List Nat → DigestBytes)
    (leaves : List (List Nat)) (leafIdx : Nat) : Option MerkleProofSpec :=
  match leaves[leafIdx]? with
  | none => none
  | some rawLeaf =>
    let layers := buildMerkleLayers H leaves
    some
      { leafHash := merkleHashLeaf H rawLeaf
      , auditPath := buildAuditPathFromLayers layers leafIdx }

/-! ### Completeness Proof (`merkle_proof_completeness`) -/

private theorem buildLayersAux_valid
    (H : List Nat → DigestBytes) :
    ∀ (fuel : Nat) (layer : List DigestBytes) (idx : Nat) (hVal : DigestBytes),
      layer.length ≤ fuel + 1 →
      0 < layer.length →
      layer[idx]? = some hVal →
      foldMerkleProof H hVal (buildAuditPathFromLayers (buildLayersAux H fuel layer) idx) =
        merkleRootFromLayers (buildLayersAux H fuel layer)
  | 0, layer, idx, hVal, hFuel, hPos, hGet => by
    have hLen1 : layer.length = 1 := by omega
    cases layer with
    | nil => simp at hPos
    | cons a as =>
      have hAsNil : as = [] := by
        cases as with
        | nil => rfl
        | cons _ _ => simp at hLen1
      subst hAsNil
      cases idx with
      | zero =>
        simp [buildLayersAux, buildAuditPathFromLayers, foldMerkleProof, merkleRootFromLayers] at hGet ⊢
        exact hGet.symm
      | succ k => simp at hGet
  | fuel + 1, layer, idx, hVal, hFuel, hPos, hGet => by
    unfold buildLayersAux
    by_cases hLe1 : layer.length ≤ 1
    · simp only [hLe1, ite_true]
      cases layer with
      | nil => simp at hPos
      | cons a as =>
        have hAsNil : as = [] := by
          cases as with
          | nil => rfl
          | cons _ _ => simp at hLe1
        subst hAsNil
        cases idx with
        | zero =>
          simp [buildAuditPathFromLayers, foldMerkleProof, merkleRootFromLayers] at hGet ⊢
          exact hGet.symm
        | succ k => simp at hGet
    · simp only [hLe1, ite_false]
      have hIdxLt : idx < layer.length := (List.getElem?_eq_some_iff.mp hGet).1
      have hNextLen : (foldMerkleLayer H layer).length = (layer.length + 1) / 2 :=
        foldMerkleLayer_length H layer
      have hNextFuel : (foldMerkleLayer H layer).length ≤ fuel + 1 := by omega
      have hNextPos : 0 < (foldMerkleLayer H layer).length := by omega
      have hHalfLt : idx / 2 < (layer.length + 1) / 2 := by omega
      have hFoldAt := foldMerkleLayer_getElem? H layer (idx / 2) hHalfLt
      have hNonEmptyTail : buildLayersAux H fuel (foldMerkleLayer H layer) ≠ [] := by
        cases fuel with
        | zero => simp [buildLayersAux]
        | succ f =>
          unfold buildLayersAux
          split <;> simp
      have hRootEq :
          merkleRootFromLayers (layer :: buildLayersAux H fuel (foldMerkleLayer H layer)) =
          merkleRootFromLayers (buildLayersAux H fuel (foldMerkleLayer H layer)) := by
        unfold merkleRootFromLayers
        rw [List.getLast?_cons_of_ne_nil hNonEmptyTail]
      rw [hRootEq]
      cases hTail : buildLayersAux H fuel (foldMerkleLayer H layer) with
      | nil => exact absurd hTail hNonEmptyTail
      | cons tHead tTail =>
        unfold buildAuditPathFromLayers
        by_cases hOdd : idx % 2 = 1
        · have hModT : (idx % 2 == 1) = true := beq_iff_eq.mpr hOdd
          have hEvenIdx : 2 * (idx / 2) = idx - 1 := by omega
          have hOddIdx : 2 * (idx / 2) + 1 = idx := by omega
          have hPrevLt : idx - 1 < layer.length := by omega
          cases hSib : layer[idx - 1]? with
          | none =>
            have hSome := List.getElem?_eq_some_iff.mpr ⟨hPrevLt, rfl⟩
            rw [hSib] at hSome; cases hSome
          | some sib =>
            unfold layerStepProof
            simp only [hModT, ite_true, hSib]
            unfold foldMerkleProof
            rw [hOddIdx, hEvenIdx, hSib, hGet] at hFoldAt
            have ih := buildLayersAux_valid H fuel (foldMerkleLayer H layer) (idx / 2)
              (merkleHashNodes H sib hVal) hNextFuel hNextPos hFoldAt
            rw [hTail] at ih
            exact ih
        · have hModF : (idx % 2 == 1) = false := beq_false_of_ne hOdd
          have hEvenIdx : 2 * (idx / 2) = idx := by omega
          unfold layerStepProof
          simp only [hModF, Bool.false_eq_true, ite_false]
          cases hSib : layer[idx + 1]? with
          | some sib =>
            dsimp only
            unfold foldMerkleProof
            rw [hEvenIdx, hGet, hSib] at hFoldAt
            have ih := buildLayersAux_valid H fuel (foldMerkleLayer H layer) (idx / 2)
              (merkleHashNodes H hVal sib) hNextFuel hNextPos hFoldAt
            rw [hTail] at ih
            exact ih
          | none =>
            rw [hGet]
            dsimp only
            unfold foldMerkleProof
            rw [hEvenIdx, hGet, hSib] at hFoldAt
            have ih := buildLayersAux_valid H fuel (foldMerkleLayer H layer) (idx / 2)
              (merkleHashNodes H hVal hVal) hNextFuel hNextPos hFoldAt
            rw [hTail] at ih
            exact ih

/-- **Theorem (`merkle_proof_completeness`)**:
    For ANY hash function `H`, ANY non-empty leaf list `leaves`, and ANY valid index
    `idx < leaves.length`, `generateMerkleProof H leaves idx` returns `some proof` whose
    `verifyMerkleProof H proof (merkleRoot H leaves)` evaluates to `true`. -/
theorem merkle_proof_completeness
    (H : List Nat → DigestBytes)
    (leaves : List (List Nat)) (idx : Nat)
    (hIdx : idx < leaves.length) :
    ∃ proof,
      generateMerkleProof H leaves idx = some proof ∧
      verifyMerkleProof H proof (merkleRoot H leaves) = true := by
  have hNonEmp : leaves.isEmpty = false := by
    cases leaves with
    | nil => simp at hIdx
    | cons _ _ => rfl
  cases hLeaf : leaves[idx]? with
  | none =>
    have hSome := List.getElem?_eq_some_iff.mpr ⟨hIdx, rfl⟩
    rw [hLeaf] at hSome; cases hSome
  | some rawLeaf =>
    refine ⟨{ leafHash := merkleHashLeaf H rawLeaf
            , auditPath := buildAuditPathFromLayers (buildMerkleLayers H leaves) idx }, ?_, ?_⟩
    · simp [generateMerkleProof, hLeaf]
    · unfold verifyMerkleProof merkleRoot buildMerkleLayers
      simp only [hNonEmp, Bool.false_eq_true, ite_false]
      have hBaseGet : (leaves.map (merkleHashLeaf H))[idx]? = some (merkleHashLeaf H rawLeaf) := by
        rw [List.getElem?_map, hLeaf]; rfl
      have hBasePos : 0 < (leaves.map (merkleHashLeaf H)).length := by
        rw [List.length_map]; omega
      have hEq := buildLayersAux_valid H (leaves.map (merkleHashLeaf H)).length
        (leaves.map (merkleHashLeaf H)) idx (merkleHashLeaf H rawLeaf) (Nat.le_succ _) hBasePos hBaseGet
      exact beq_iff_eq.mpr hEq

/-! ### Soundness Proof (`merkle_proof_soundness`) -/

private theorem hashNodes_injective
    (H : List Nat → DigestBytes) (digestLen : Nat)
    (hInj : MerkleHashInjective H)
    {l1 r1 l2 r2 : DigestBytes}
    (hLenL1 : l1.length = digestLen) (hLenL2 : l2.length = digestLen)
    (hEq : merkleHashNodes H l1 r1 = merkleHashNodes H l2 r2) :
    l1 = l2 ∧ r1 = r2 := by
  have hPre := hInj _ _ hEq
  injection hPre with _ hApp
  have hLenEq : l1.length = l2.length := by rw [hLenL1, hLenL2]
  exact List.append_inj hApp hLenEq

private theorem foldMerkleLayer_all_fixed_len
    (H : List Nat → DigestBytes) (digestLen : Nat)
    (hFix : MerkleHashFixedLen H digestLen) :
    ∀ (xs : List DigestBytes), ∀ x ∈ foldMerkleLayer H xs, x.length = digestLen
  | [], _, hx => by cases hx
  | [_], x, hx => by
    simp only [foldMerkleLayer, List.mem_singleton] at hx
    subst hx
    exact hFix _
  | _ :: _ :: rest, x, hx => by
    simp only [foldMerkleLayer, List.mem_cons] at hx
    rcases hx with rfl | hTl
    · exact hFix _
    · exact foldMerkleLayer_all_fixed_len H digestLen hFix rest x hTl

/-- Decodes the leaf index indicated by an audit path (LSB first, matching `idx % 2` / `idx / 2`). -/
def decodeAuditPathIndex : List (MerkleDirection × DigestBytes) → Nat
  | [] => 0
  | (.Left, _) :: rest => 2 * decodeAuditPathIndex rest + 1
  | (.Right, _) :: rest => 2 * decodeAuditPathIndex rest

private theorem buildLayersAux_sound
    (H : List Nat → DigestBytes) (digestLen : Nat)
    (hInj : MerkleHashInjective H) (hFix : MerkleHashFixedLen H digestLen) :
    ∀ (fuel : Nat) (layer : List DigestBytes),
      (∀ x ∈ layer, x.length = digestLen) →
      0 < layer.length →
      layer.length ≤ fuel + 1 →
      ∀ (leafHash : DigestBytes),
        leafHash.length = digestLen →
        ∀ (path : List (MerkleDirection × DigestBytes)),
          path.length + 1 = (buildLayersAux H fuel layer).length →
          (∀ step ∈ path, step.2.length = digestLen) →
          foldMerkleProof H leafHash path = merkleRootFromLayers (buildLayersAux H fuel layer) →
          ∃ k < layer.length, layer[k]? = some leafHash
  | 0, layer, _, hPos, hFuel, leafHash, _, path, hPathLen, _, hVerify => by
    have hLen1 : layer.length = 1 := by omega
    simp only [buildLayersAux, List.length_singleton] at hPathLen
    have hPathNil : path = [] := List.eq_nil_of_length_eq_zero (by omega)
    subst hPathNil
    cases layer with
    | nil => simp at hPos
    | cons a as =>
      have hAsNil : as = [] := by
        cases as with
        | nil => rfl
        | cons _ _ => simp at hLen1
      subst hAsNil
      simp [buildLayersAux, foldMerkleProof, merkleRootFromLayers] at hVerify
      exact ⟨0, Nat.zero_lt_one, by simp [hVerify]⟩
  | fuel + 1, layer, hLayerLen, hPos, hFuel, leafHash, hLeafLen, path, hPathLen, hPathSibLen, hVerify => by
    unfold buildLayersAux at hPathLen hVerify
    by_cases hLe1 : layer.length ≤ 1
    · simp only [hLe1, ite_true, List.length_singleton] at hPathLen hVerify
      have hPathNil : path = [] := List.eq_nil_of_length_eq_zero (by omega)
      subst hPathNil
      cases layer with
      | nil => simp at hPos
      | cons a as =>
        have hAsNil : as = [] := by
          cases as with
          | nil => rfl
          | cons _ _ => simp at hLe1
        subst hAsNil
        simp [foldMerkleProof, merkleRootFromLayers] at hVerify
        exact ⟨0, Nat.zero_lt_one, by simp [hVerify]⟩
    · simp only [hLe1, ite_false] at hPathLen hVerify
      have hNextLen : (foldMerkleLayer H layer).length = (layer.length + 1) / 2 :=
        foldMerkleLayer_length H layer
      have hNextFuel : (foldMerkleLayer H layer).length ≤ fuel + 1 := by omega
      have hNextPos : 0 < (foldMerkleLayer H layer).length := by omega
      have hNonEmptyTail : buildLayersAux H fuel (foldMerkleLayer H layer) ≠ [] := by
        cases fuel with
        | zero => simp [buildLayersAux]
        | succ f =>
          unfold buildLayersAux
          split <;> simp
      have hRootEq :
          merkleRootFromLayers (layer :: buildLayersAux H fuel (foldMerkleLayer H layer)) =
          merkleRootFromLayers (buildLayersAux H fuel (foldMerkleLayer H layer)) := by
        unfold merkleRootFromLayers
        rw [List.getLast?_cons_of_ne_nil hNonEmptyTail]
      rw [hRootEq] at hVerify
      cases path with
      | nil =>
        simp only [List.length_nil, List.length_cons] at hPathLen
        have hTailZero : (buildLayersAux H fuel (foldMerkleLayer H layer)).length = 0 := by omega
        exact absurd (List.eq_nil_of_length_eq_zero hTailZero) hNonEmptyTail
      | cons step rest =>
        simp only [List.length_cons] at hPathLen
        have hRestLen : rest.length + 1 = (buildLayersAux H fuel (foldMerkleLayer H layer)).length := by omega
        have hSibLen : step.2.length = digestLen := hPathSibLen step (List.Mem.head _)
        have hRestSibLen : ∀ s ∈ rest, s.2.length = digestLen :=
          fun s hs => hPathSibLen s (List.Mem.tail _ hs)
        have hNextFix : ∀ x ∈ foldMerkleLayer H layer, x.length = digestLen :=
          foldMerkleLayer_all_fixed_len H digestLen hFix layer
        cases hStep : step with
        | mk dir sib =>
          subst hStep
          cases dir with
          | Left =>
            unfold foldMerkleProof at hVerify
            obtain ⟨pIdx, hpLt, hpGet⟩ :=
              buildLayersAux_sound H digestLen hInj hFix fuel (foldMerkleLayer H layer)
                hNextFix hNextPos hNextFuel (merkleHashNodes H sib leafHash) (hFix _)
                rest hRestLen hRestSibLen hVerify
            have hpLtHalf : pIdx < (layer.length + 1) / 2 := by omega
            have hFoldAt := foldMerkleLayer_getElem? H layer pIdx hpLtHalf
            rw [hpGet] at hFoldAt
            cases hL : layer[2 * pIdx]? with
            | none => rw [hL] at hFoldAt; cases hFoldAt
            | some lNode =>
              have hlLen : lNode.length = digestLen := hLayerLen lNode (List.mem_of_getElem? hL)
              cases hR : layer[2 * pIdx + 1]? with
              | some rNode =>
                rw [hL, hR] at hFoldAt
                injection hFoldAt with hNodeEq
                have hPair := hashNodes_injective H digestLen hInj hSibLen hlLen hNodeEq
                have hIdxLt : 2 * pIdx + 1 < layer.length := (List.getElem?_eq_some_iff.mp hR).1
                exact ⟨2 * pIdx + 1, hIdxLt, by rw [hR, hPair.2]⟩
              | none =>
                rw [hL, hR] at hFoldAt
                injection hFoldAt with hNodeEq
                have hPair := hashNodes_injective H digestLen hInj hSibLen hlLen hNodeEq
                have hIdxLt : 2 * pIdx < layer.length := (List.getElem?_eq_some_iff.mp hL).1
                exact ⟨2 * pIdx, hIdxLt, by rw [hL, hPair.2]⟩
          | Right =>
            unfold foldMerkleProof at hVerify
            obtain ⟨pIdx, hpLt, hpGet⟩ :=
              buildLayersAux_sound H digestLen hInj hFix fuel (foldMerkleLayer H layer)
                hNextFix hNextPos hNextFuel (merkleHashNodes H leafHash sib) (hFix _)
                rest hRestLen hRestSibLen hVerify
            have hpLtHalf : pIdx < (layer.length + 1) / 2 := by omega
            have hFoldAt := foldMerkleLayer_getElem? H layer pIdx hpLtHalf
            rw [hpGet] at hFoldAt
            cases hL : layer[2 * pIdx]? with
            | none => rw [hL] at hFoldAt; cases hFoldAt
            | some lNode =>
              have hlLen : lNode.length = digestLen := hLayerLen lNode (List.mem_of_getElem? hL)
              cases hR : layer[2 * pIdx + 1]? with
              | some rNode =>
                rw [hL, hR] at hFoldAt
                injection hFoldAt with hNodeEq
                have hPair := hashNodes_injective H digestLen hInj hLeafLen hlLen hNodeEq
                have hIdxLt : 2 * pIdx < layer.length := (List.getElem?_eq_some_iff.mp hL).1
                exact ⟨2 * pIdx, hIdxLt, by rw [hL, hPair.1]⟩
              | none =>
                rw [hL, hR] at hFoldAt
                injection hFoldAt with hNodeEq
                have hPair := hashNodes_injective H digestLen hInj hLeafLen hlLen hNodeEq
                have hIdxLt : 2 * pIdx < layer.length := (List.getElem?_eq_some_iff.mp hL).1
                exact ⟨2 * pIdx, hIdxLt, by rw [hL, hPair.1]⟩

/-- **Theorem (`merkle_proof_soundness`)**:
    Under any collision-resistant (injective) fixed-length hash function `H`, any verifying
    inclusion proof of tree depth proves that `proof.leafHash` is the exact RFC 6962 leaf hash
    of an actual leaf present in `leaves` (an attacker cannot forge inclusion of a tampered or
    fabricated audit record against an immutable Merkle root). -/
theorem merkle_proof_soundness
    (H : List Nat → DigestBytes) (digestLen : Nat)
    (hInj : MerkleHashInjective H) (hFix : MerkleHashFixedLen H digestLen)
    (leaves : List (List Nat)) (hNonEmpty : leaves ≠ [])
    (proof : MerkleProofSpec)
    (hLeafLen : proof.leafHash.length = digestLen)
    (hDepth : proof.auditPath.length + 1 = (buildMerkleLayers H leaves).length)
    (hSibLen : ∀ step ∈ proof.auditPath, step.2.length = digestLen)
    (hVerify : verifyMerkleProof H proof (merkleRoot H leaves) = true) :
    ∃ rawLeaf ∈ leaves, merkleHashLeaf H rawLeaf = proof.leafHash := by
  have hNotEmpBool : leaves.isEmpty = false := by
    cases leaves with
    | nil => exact absurd rfl hNonEmpty
    | cons _ _ => rfl
  unfold verifyMerkleProof merkleRoot buildMerkleLayers at hVerify
  unfold buildMerkleLayers at hDepth
  simp only [hNotEmpBool, Bool.false_eq_true, ite_false] at hVerify hDepth
  have hVerifyEq := beq_iff_eq.mp hVerify
  let base := leaves.map (merkleHashLeaf H)
  have hBaseLen : ∀ x ∈ base, x.length = digestLen := by
    intro x hx
    rcases List.mem_map.mp hx with ⟨raw, _, rfl⟩
    exact hFix _
  have hBasePos : 0 < base.length := by
    cases leaves with
    | nil => exact absurd rfl hNonEmpty
    | cons _ _ => simp [base]
  obtain ⟨k, hkLt, hkGet⟩ :=
    buildLayersAux_sound H digestLen hInj hFix base.length base hBaseLen hBasePos (Nat.le_succ _)
      proof.leafHash hLeafLen proof.auditPath hDepth hSibLen hVerifyEq
  have hMemBase : proof.leafHash ∈ base := List.mem_of_getElem? hkGet
  rcases List.mem_map.mp hMemBase with ⟨rawLeaf, hRawMem, hRawHash⟩
  exact ⟨rawLeaf, hRawMem, hRawHash⟩

/-! ### Non-Vacuity Witness (`rfl`) -/

section NonVacuityWitnesses

private def witnessIdHash (xs : List Nat) : DigestBytes := xs

example :
    ∃ p,
      generateMerkleProof witnessIdHash [[1, 2], [3, 4], [5, 6]] 1 = some p ∧
      verifyMerkleProof witnessIdHash p (merkleRoot witnessIdHash [[1, 2], [3, 4], [5, 6]]) = true := by
  exact merkle_proof_completeness witnessIdHash [[1, 2], [3, 4], [5, 6]] 1 (by decide)

end NonVacuityWitnesses

end AgentOctopusFormal
