//! Sealed Operator Keyring with Monotonic Revocation & Symlink-Safe Persistence.
//!
//! Enforces Shirudo's core trust boundary across Windows, Linux, macOS, and BSD:
//! - Once [`SealedOperatorKeyring::seal`] is called (during `octopus shield init`),
//!   untrusted operator keys can NEVER be injected into the keyring.
//! - Any unsigned, corrupted, or revoked `.upatch` load is rejected fail-closed and
//!   increments [`super::counters::TamperCounters`].
//! - Any foreign detach/unload lacking a valid operator-signed [`SignedUnloadToken`]
//!   for the exact upatch ID and nonce is rejected fail-closed and increments tamper counters.

use super::counters::TamperCounters;
use super::upatch_format::{
    decode_and_verify_upatch, peek_upatch_key_id, OperatorPublicKey, SignedUnloadToken,
    SignedUpatch,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// Errors returned by [`SealedOperatorKeyring`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyringError {
    KeyringAlreadySealed,
    KeyringNotSealed,
    UnknownOperatorKey(String),
    RevokedKey(String),
    RevokedUpatch(String),
    InvalidSignature(String),
    UnauthorizedUnload(String),
    StateTamper(String),
}

impl std::fmt::Display for KeyringError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::KeyringAlreadySealed => write!(f, "operator keyring is sealed and immutable"),
            Self::KeyringNotSealed => {
                write!(f, "operator keyring must be sealed before loading upatches")
            }
            Self::UnknownOperatorKey(k) => write!(f, "unknown operator key_id '{k}'"),
            Self::RevokedKey(k) => write!(f, "operator key_id '{k}' has been revoked"),
            Self::RevokedUpatch(h) => write!(f, "upatch digest '{h}' has been revoked"),
            Self::InvalidSignature(m) => write!(f, "invalid hybrid signature: {m}"),
            Self::UnauthorizedUnload(m) => write!(f, "unauthorized unload rejected: {m}"),
            Self::StateTamper(m) => write!(f, "sealed keyring state tamper detected: {m}"),
        }
    }
}

impl std::error::Error for KeyringError {}

/// Immutable once-sealed operator keyring with monotonic revocation lists.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SealedOperatorKeyring {
    keys: BTreeMap<String, OperatorPublicKey>,
    revoked_key_ids: BTreeSet<String>,
    revoked_upatch_sha256s: BTreeSet<String>,
    sealed: bool,
    state_sha256_hex: String,
}

impl Default for SealedOperatorKeyring {
    fn default() -> Self {
        Self::new()
    }
}

impl SealedOperatorKeyring {
    #[must_use]
    pub fn new() -> Self {
        let mut kr = Self {
            keys: BTreeMap::new(),
            revoked_key_ids: BTreeSet::new(),
            revoked_upatch_sha256s: BTreeSet::new(),
            sealed: false,
            state_sha256_hex: String::new(),
        };
        kr.state_sha256_hex = kr.compute_digest();
        kr
    }

    #[must_use]
    pub fn is_sealed(&self) -> bool {
        self.sealed
    }

    #[must_use]
    pub fn key_count(&self) -> usize {
        self.keys.len()
    }

    #[must_use]
    pub fn state_sha256_hex(&self) -> &str {
        &self.state_sha256_hex
    }

    /// Computes a deterministic SHA-256 commitment over all pinned keys, revocations, and seal state.
    #[must_use]
    pub fn compute_digest(&self) -> String {
        let mut h = Sha256::new();
        h.update(b"SHIRUDO_SEALED_KEYRING_V1|");
        h.update([u8::from(self.sealed)]);
        for (id, pk) in &self.keys {
            h.update(b"|K:");
            h.update(id.as_bytes());
            h.update(b":");
            h.update(pk.ed25519_verifying_key_hex.as_bytes());
            h.update(b":");
            h.update(pk.ml_dsa_65_verifying_key_hex.as_bytes());
        }
        for rk in &self.revoked_key_ids {
            h.update(b"|RK:");
            h.update(rk.as_bytes());
        }
        for ru in &self.revoked_upatch_sha256s {
            h.update(b"|RU:");
            h.update(ru.as_bytes());
        }
        hex::encode(h.finalize())
    }

    /// Pins an operator public key BEFORE sealing. Rejected fail-closed after [`Self::seal`].
    pub fn add_operator_key(
        &mut self,
        pubkey: OperatorPublicKey,
        tamper: &TamperCounters,
    ) -> Result<(), KeyringError> {
        if self.sealed {
            tamper.inc_keyring_mutation();
            return Err(KeyringError::KeyringAlreadySealed);
        }
        self.keys.insert(pubkey.key_id.clone(), pubkey);
        self.state_sha256_hex = self.compute_digest();
        Ok(())
    }

    /// One-way seal: freezes the pinned operator key set for the boot session.
    pub fn seal(&mut self) -> Result<String, KeyringError> {
        if self.keys.is_empty() {
            return Err(KeyringError::UnknownOperatorKey(
                "cannot seal empty operator keyring".to_string(),
            ));
        }
        self.sealed = true;
        self.state_sha256_hex = self.compute_digest();
        Ok(self.state_sha256_hex.clone())
    }

    /// Monotonically revokes an operator key ID (can never be un-revoked in-session).
    pub fn revoke_key(&mut self, key_id: &str) {
        self.revoked_key_ids.insert(key_id.to_string());
        self.state_sha256_hex = self.compute_digest();
    }

    /// Monotonically revokes a specific `.upatch` SHA-256 digest.
    pub fn revoke_upatch_digest(&mut self, upatch_sha256_hex: &str) {
        self.revoked_upatch_sha256s
            .insert(upatch_sha256_hex.to_ascii_lowercase());
        self.state_sha256_hex = self.compute_digest();
    }

    /// Verifies a raw `.upatch` binary container fail-closed against the sealed keyring.
    pub fn verify_upatch_bytes(
        &self,
        raw: &[u8],
        tamper: &TamperCounters,
    ) -> Result<SignedUpatch, KeyringError> {
        if !self.sealed {
            tamper.inc_unsigned_load();
            return Err(KeyringError::KeyringNotSealed);
        }
        let digest_hex = hex::encode(Sha256::digest(raw));
        if self.revoked_upatch_sha256s.contains(&digest_hex) {
            tamper.inc_revoked_blocked();
            return Err(KeyringError::RevokedUpatch(digest_hex));
        }
        let key_id = match peek_upatch_key_id(raw) {
            Ok(id) => id,
            Err(e) => {
                tamper.inc_unsigned_load();
                return Err(KeyringError::InvalidSignature(e.to_string()));
            }
        };
        if self.revoked_key_ids.contains(&key_id) {
            tamper.inc_revoked_blocked();
            return Err(KeyringError::RevokedKey(key_id));
        }
        let Some(pubkey) = self.keys.get(&key_id) else {
            tamper.inc_unsigned_load();
            return Err(KeyringError::UnknownOperatorKey(key_id));
        };
        match decode_and_verify_upatch(raw, pubkey) {
            Ok(signed) => Ok(signed),
            Err(e) => {
                tamper.inc_unsigned_load();
                Err(KeyringError::InvalidSignature(e.to_string()))
            }
        }
    }

    /// Verifies an operator-signed unload token fail-closed (prevents local root foreign detach).
    pub fn verify_unload_token(
        &self,
        expected_upatch_id: &str,
        expected_nonce_hex: &str,
        token: &SignedUnloadToken,
        tamper: &TamperCounters,
    ) -> Result<(), KeyringError> {
        if !self.sealed {
            tamper.inc_unauthorized_unload();
            return Err(KeyringError::KeyringNotSealed);
        }
        if token.upatch_id != expected_upatch_id || token.unload_nonce_hex != expected_nonce_hex {
            tamper.inc_unauthorized_unload();
            return Err(KeyringError::UnauthorizedUnload(
                "unload token upatch_id or nonce mismatch".to_string(),
            ));
        }
        if self.revoked_key_ids.contains(&token.signature.key_id) {
            tamper.inc_revoked_blocked();
            return Err(KeyringError::RevokedKey(token.signature.key_id.clone()));
        }
        let Some(pubkey) = self.keys.get(&token.signature.key_id) else {
            tamper.inc_unauthorized_unload();
            return Err(KeyringError::UnknownOperatorKey(
                token.signature.key_id.clone(),
            ));
        };
        if let Err(e) = token.verify(pubkey) {
            tamper.inc_unauthorized_unload();
            return Err(KeyringError::UnauthorizedUnload(e.to_string()));
        }
        Ok(())
    }

    /// Symlink/reparse-point-safe persistence check & load.
    pub fn load_sealed_from_disk(
        path: &Path,
        tamper: &TamperCounters,
    ) -> Result<Self, KeyringError> {
        let meta = std::fs::symlink_metadata(path).map_err(|e| {
            tamper.inc_sealed_state_tamper();
            KeyringError::StateTamper(format!("cannot stat keyring '{}': {e}", path.display()))
        })?;
        if is_symlink_or_reparse(&meta) || !meta.is_file() {
            tamper.inc_sealed_state_tamper();
            return Err(KeyringError::StateTamper(format!(
                "refusing symlink/reparse keyring '{}'",
                path.display()
            )));
        }
        let raw = std::fs::read_to_string(path).map_err(|e| {
            tamper.inc_sealed_state_tamper();
            KeyringError::StateTamper(format!("failed reading keyring: {e}"))
        })?;
        let parsed: Self = serde_json::from_str(&raw).map_err(|e| {
            tamper.inc_sealed_state_tamper();
            KeyringError::StateTamper(format!("corrupt keyring JSON: {e}"))
        })?;
        if parsed.compute_digest() != parsed.state_sha256_hex {
            tamper.inc_sealed_state_tamper();
            return Err(KeyringError::StateTamper(
                "sealed keyring SHA-256 integrity mismatch".to_string(),
            ));
        }
        Ok(parsed)
    }

    pub fn save_to_disk(&self, path: &Path, tamper: &TamperCounters) -> Result<(), KeyringError> {
        if let Ok(meta) = std::fs::symlink_metadata(path) {
            if is_symlink_or_reparse(&meta) {
                tamper.inc_sealed_state_tamper();
                return Err(KeyringError::StateTamper(
                    "refusing to write keyring to symlink/reparse point".to_string(),
                ));
            }
        }
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| KeyringError::StateTamper(format!("mkdir failed: {e}")))?;
            }
        }
        let body = serde_json::to_string_pretty(self)
            .map_err(|e| KeyringError::StateTamper(format!("serialize failed: {e}")))?;
        std::fs::write(path, body)
            .map_err(|e| KeyringError::StateTamper(format!("write failed: {e}")))
    }
}

fn is_symlink_or_reparse(meta: &std::fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return true;
        }
    }
    false
}
