//! Signed Append-Only RFC 6962 Merkle Upatch Tree & Selector-Filtered Sync.
//!
//! Models Shirudo's `upatch tree` (`Add`, `Delete`, `Revoke`) with:
//! - RFC 6962 `MerkleTree` commitment over every tree operation (`src/core/merkle.rs`).
//! - Hybrid Ed25519 + ML-DSA-65 operator signature over the tree root and monotonic sequence.
//! - Anti-rollback sequence enforcement (`snapshot.sequence >= last_synced_sequence`).

use super::upatch_format::{
    HybridSignature, OperatorKeypair, OperatorPublicKey, SignedUnloadToken, TargetSelector,
    UpatchFormatError,
};
use crate::core::merkle::{MerkleLeaf, MerkleTree};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Single append-only operation in a [`SignedUpatchTree`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum UpatchTreeOp {
    Add {
        upatch_id: String,
        upatch_sha256_hex: String,
        selector: TargetSelector,
        upatch_raw_hex: String,
    },
    Delete {
        upatch_id: String,
        unload_token: SignedUnloadToken,
    },
    Revoke {
        revoked_upatch_sha256_hex: Option<String>,
        revoked_key_id: Option<String>,
    },
}

/// Ordered entry inside the append-only tree log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpatchTreeEntry {
    pub sequence: u64,
    pub op: UpatchTreeOp,
}

/// Signed publication document of an append-only Upatch Tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedUpatchTree {
    pub tree_id: String,
    pub sequence: u64,
    pub entries: Vec<UpatchTreeEntry>,
    pub merkle_root_hex: String,
    pub signature: HybridSignature,
}

const TREE_SIG_DOMAIN: &[u8] = b"AGENT_OCTOPUS_SHIRUDO_UPATCH_TREE_V1";

fn compute_tree_merkle_root(entries: &[UpatchTreeEntry]) -> String {
    let leaves: Vec<MerkleLeaf> = entries
        .iter()
        .enumerate()
        .map(|(idx, entry)| {
            let serialized = serde_json::to_vec(entry).unwrap_or_default();
            let digest = hex::encode(Sha256::digest(&serialized));
            MerkleLeaf {
                step_index: idx,
                tool_name: "upatch_tree_op".to_string(),
                input_digest: entry.sequence.to_string(),
                output_digest: digest,
                timestamp_epoch_ms: entry.sequence,
            }
        })
        .collect();
    MerkleTree::from_leaves(leaves).root_hex()
}

impl SignedUpatchTree {
    /// Builds and hybrid-signs an append-only Upatch Tree snapshot.
    pub fn build_and_sign(
        tree_id: impl Into<String>,
        entries: Vec<UpatchTreeEntry>,
        keypair: &OperatorKeypair,
    ) -> Result<Self, UpatchFormatError> {
        let tree_id = tree_id.into();
        for (i, e) in entries.iter().enumerate() {
            if e.sequence != (i as u64) + 1 {
                return Err(UpatchFormatError::MalformedJson(
                    "TREE",
                    format!("non-monotonic entry sequence {} at index {i}", e.sequence),
                ));
            }
        }
        let sequence = entries.len() as u64;
        let merkle_root_hex = compute_tree_merkle_root(&entries);
        let canonical = format!("{tree_id}|{sequence}|{merkle_root_hex}");
        let signature = keypair.sign_bytes(TREE_SIG_DOMAIN, canonical.as_bytes())?;
        Ok(Self {
            tree_id,
            sequence,
            entries,
            merkle_root_hex,
            signature,
        })
    }

    /// Verifies monotonic sequences, RFC 6962 Merkle root, and hybrid operator signature.
    pub fn verify(
        &self,
        pubkey: &OperatorPublicKey,
        min_sequence: u64,
    ) -> Result<(), UpatchFormatError> {
        if self.sequence < min_sequence {
            return Err(UpatchFormatError::SignatureInvalid(format!(
                "upatch tree rollback rejected: {} < {}",
                self.sequence, min_sequence
            )));
        }
        if self.sequence != self.entries.len() as u64 {
            return Err(UpatchFormatError::SignatureInvalid(
                "upatch tree sequence != entries.len()".to_string(),
            ));
        }
        for (i, e) in self.entries.iter().enumerate() {
            if e.sequence != (i as u64) + 1 {
                return Err(UpatchFormatError::SignatureInvalid(format!(
                    "broken entry sequence {} at index {i}",
                    e.sequence
                )));
            }
        }
        let expected_root = compute_tree_merkle_root(&self.entries);
        if expected_root != self.merkle_root_hex {
            return Err(UpatchFormatError::SignatureInvalid(
                "upatch tree RFC 6962 Merkle root mismatch".to_string(),
            ));
        }
        let canonical = format!(
            "{}|{}|{}",
            self.tree_id, self.sequence, self.merkle_root_hex
        );
        self.signature
            .verify(pubkey, TREE_SIG_DOMAIN, canonical.as_bytes())
    }
}
