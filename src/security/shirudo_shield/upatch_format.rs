//! Architecture-Neutral Signed `.upatch` Binary Container & Hybrid PQC Cryptography.
//!
//! Adapts Shirudo's little-endian signed micropatch container format cleanly in memory-safe Rust
//! for Windows, Linux, macOS, and BSD:
//! - Hard size cap: [`UPATCH_FILE_MAX`] (16 MiB, matching upstream Shirudo).
//! - Deterministic little-endian header (`MAGIC = b"OCTUPAT1"`, version `1`) + bounded TLV sections:
//!   `NAME`, `OSEN`, `LOAD`, `UNLD`, `SHPL`, `SBOM`.
//! - Hybrid post-quantum signatures covering canonical payload bytes with **Ed25519**
//!   (`ed25519-dalek`) **AND** **NIST FIPS 204 ML-DSA-65** (`PqcDsaEngine`).

use crate::security::pqc_arm::dsa::PqcDsaEngine;
use crate::security::pqc_arm::types::PqcAlgorithm;
use ed25519_dalek::{Signature as EdSignature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// Magic bytes identifying a Shirudo-compatible AgentOctopus `.upatch` v1 container.
pub const UPATCH_MAGIC: &[u8; 8] = b"OCTUPAT1";
/// Binary container schema version.
pub const UPATCH_FORMAT_VERSION: u16 = 1;
/// Hard 16 MiB container ceiling matching Shirudo's `UPATCH_FILE_MAX`.
pub const UPATCH_FILE_MAX: usize = 16 * 1024 * 1024;
/// Fixed little-endian binary header length (bytes).
pub const UPATCH_HEADER_LEN: usize = 32;
/// Maximum TLV sections allowed in a single `.upatch` container.
pub const UPATCH_MAX_SECTIONS: u16 = 16;

/// Canonical 4-byte TLV section tags.
pub const TAG_NAME: [u8; 4] = *b"NAME";
pub const TAG_OSEN: [u8; 4] = *b"OSEN";
pub const TAG_LOAD: [u8; 4] = *b"LOAD";
pub const TAG_UNLD: [u8; 4] = *b"UNLD";
pub const TAG_SHPL: [u8; 4] = *b"SHPL";
pub const TAG_SBOM: [u8; 4] = *b"SBOM";

/// Errors returned during `.upatch` parsing, signing, or verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpatchFormatError {
    OversizedContainer {
        len: usize,
        max: usize,
    },
    TruncatedHeader {
        len: usize,
    },
    InvalidMagic,
    UnsupportedVersion(u16),
    TooManySections(u16),
    SectionOutOfBounds {
        tag: [u8; 4],
        end: usize,
        total: usize,
    },
    MissingRequiredSection(&'static str),
    MalformedJson(&'static str, String),
    CryptoError(String),
    SignatureInvalid(String),
}

impl std::fmt::Display for UpatchFormatError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::OversizedContainer { len, max } => {
                write!(f, ".upatch container too large: {len} > {max} bytes")
            }
            Self::TruncatedHeader { len } => write!(f, ".upatch header truncated ({len} bytes)"),
            Self::InvalidMagic => write!(f, "invalid .upatch magic header (expected OCTUPAT1)"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported .upatch format version {v}"),
            Self::TooManySections(n) => write!(f, ".upatch exceeds max sections ({n})"),
            Self::SectionOutOfBounds { tag, end, total } => write!(
                f,
                ".upatch section {:?} out of bounds (end={end} > total={total})",
                String::from_utf8_lossy(tag)
            ),
            Self::MissingRequiredSection(s) => write!(f, ".upatch missing required section {s}"),
            Self::MalformedJson(sec, msg) => write!(f, "malformed JSON in section {sec}: {msg}"),
            Self::CryptoError(msg) => write!(f, "cryptographic error: {msg}"),
            Self::SignatureInvalid(msg) => write!(f, "signature verification failed: {msg}"),
        }
    }
}

impl std::error::Error for UpatchFormatError {}

/// Parsed fixed 32-byte `.upatch` binary header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UpatchBinaryHeader {
    pub version: u16,
    pub flags: u16,
    pub section_count: u16,
    pub reserved: u16,
    pub body_len: u32,
    pub sig_len: u32,
    pub created_at_unix: u64,
}

impl UpatchBinaryHeader {
    /// Parses a fixed 32-byte little-endian header with checked bounds.
    pub fn parse(bytes: &[u8]) -> Result<Self, UpatchFormatError> {
        if bytes.len() > UPATCH_FILE_MAX {
            return Err(UpatchFormatError::OversizedContainer {
                len: bytes.len(),
                max: UPATCH_FILE_MAX,
            });
        }
        if bytes.len() < UPATCH_HEADER_LEN {
            return Err(UpatchFormatError::TruncatedHeader { len: bytes.len() });
        }
        if &bytes[0..8] != UPATCH_MAGIC {
            return Err(UpatchFormatError::InvalidMagic);
        }
        let version = u16::from_le_bytes([bytes[8], bytes[9]]);
        if version != UPATCH_FORMAT_VERSION {
            return Err(UpatchFormatError::UnsupportedVersion(version));
        }
        let flags = u16::from_le_bytes([bytes[10], bytes[11]]);
        let section_count = u16::from_le_bytes([bytes[12], bytes[13]]);
        if section_count > UPATCH_MAX_SECTIONS {
            return Err(UpatchFormatError::TooManySections(section_count));
        }
        let reserved = u16::from_le_bytes([bytes[14], bytes[15]]);
        let body_len = u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let sig_len = u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let created_at_unix = u64::from_le_bytes([
            bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30], bytes[31],
        ]);

        let total_needed = UPATCH_HEADER_LEN
            .checked_add(body_len as usize)
            .and_then(|n| n.checked_add(sig_len as usize))
            .ok_or(UpatchFormatError::OversizedContainer {
                len: usize::MAX,
                max: UPATCH_FILE_MAX,
            })?;
        if total_needed > UPATCH_FILE_MAX {
            return Err(UpatchFormatError::OversizedContainer {
                len: total_needed,
                max: UPATCH_FILE_MAX,
            });
        }
        if total_needed != bytes.len() {
            return Err(UpatchFormatError::SectionOutOfBounds {
                tag: *b"HDR!",
                end: total_needed,
                total: bytes.len(),
            });
        }

        Ok(Self {
            version,
            flags,
            section_count,
            reserved,
            body_len,
            sig_len,
            created_at_unix,
        })
    }

    /// Pure zero-allocation header validation (shared with Kani bounded model checking).
    #[must_use]
    pub fn parse_pure(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > UPATCH_FILE_MAX || bytes.len() < UPATCH_HEADER_LEN {
            return None;
        }
        if &bytes[0..8] != UPATCH_MAGIC {
            return None;
        }
        let version = u16::from_le_bytes([bytes[8], bytes[9]]);
        if version != UPATCH_FORMAT_VERSION {
            return None;
        }
        let flags = u16::from_le_bytes([bytes[10], bytes[11]]);
        let section_count = u16::from_le_bytes([bytes[12], bytes[13]]);
        if section_count > UPATCH_MAX_SECTIONS {
            return None;
        }
        let reserved = u16::from_le_bytes([bytes[14], bytes[15]]);
        let body_len = u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let sig_len = u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let created_at_unix = u64::from_le_bytes([
            bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30], bytes[31],
        ]);
        let total_needed = UPATCH_HEADER_LEN
            .checked_add(body_len as usize)?
            .checked_add(sig_len as usize)?;
        if total_needed > UPATCH_FILE_MAX || total_needed != bytes.len() {
            return None;
        }
        Some(Self {
            version,
            flags,
            section_count,
            reserved,
            body_len,
            sig_len,
            created_at_unix,
        })
    }

    #[must_use]
    pub fn to_bytes(&self) -> [u8; UPATCH_HEADER_LEN] {
        let mut out = [0u8; UPATCH_HEADER_LEN];
        out[0..8].copy_from_slice(UPATCH_MAGIC);
        out[8..10].copy_from_slice(&self.version.to_le_bytes());
        out[10..12].copy_from_slice(&self.flags.to_le_bytes());
        out[12..14].copy_from_slice(&self.section_count.to_le_bytes());
        out[14..16].copy_from_slice(&self.reserved.to_le_bytes());
        out[16..20].copy_from_slice(&self.body_len.to_le_bytes());
        out[20..24].copy_from_slice(&self.sig_len.to_le_bytes());
        out[24..32].copy_from_slice(&self.created_at_unix.to_le_bytes());
        out
    }
}

/// Zero-allocation TLV section boundary validator (used by Kani harnesses and parser parity).
#[must_use]
pub fn validate_tlv_sections_pure(body: &[u8], expected_count: u16) -> Option<usize> {
    if expected_count > UPATCH_MAX_SECTIONS {
        return None;
    }
    let mut cursor: usize = 0;
    let mut i: u16 = 0;
    while i < expected_count {
        let header_end = cursor.checked_add(8)?;
        if header_end > body.len() {
            return None;
        }
        let val_len = u32::from_le_bytes([
            body[cursor + 4],
            body[cursor + 5],
            body[cursor + 6],
            body[cursor + 7],
        ]) as usize;
        let val_end = header_end.checked_add(val_len)?;
        if val_end > body.len() {
            return None;
        }
        cursor = val_end;
        i += 1;
    }
    if cursor != body.len() {
        return None;
    }
    Some(cursor)
}

/// Pure fail-closed bitmask selector check: empty OS/arch mask (0) never matches.
#[must_use]
pub const fn selector_bitmask_matches(
    os_mask: u8,
    arch_mask: u8,
    host_os_bit: u8,
    host_arch_bit: u8,
) -> bool {
    if os_mask == 0 || arch_mask == 0 || host_os_bit == 0 || host_arch_bit == 0 {
        return false;
    }
    (os_mask & host_os_bit) != 0 && (arch_mask & host_arch_bit) != 0
}

/// Validates TLV section boundaries inside `body` without integer overflow or OOB slices.
pub fn parse_tlv_sections(
    body: &[u8],
    expected_count: u16,
) -> Result<Vec<([u8; 4], &[u8])>, UpatchFormatError> {
    if expected_count > UPATCH_MAX_SECTIONS {
        return Err(UpatchFormatError::TooManySections(expected_count));
    }
    let mut cursor: usize = 0;
    let mut out = Vec::with_capacity(expected_count as usize);
    for _ in 0..expected_count {
        let header_end = cursor
            .checked_add(8)
            .ok_or(UpatchFormatError::SectionOutOfBounds {
                tag: *b"TLV!",
                end: usize::MAX,
                total: body.len(),
            })?;
        if header_end > body.len() {
            return Err(UpatchFormatError::SectionOutOfBounds {
                tag: *b"TLV!",
                end: header_end,
                total: body.len(),
            });
        }
        let tag = [
            body[cursor],
            body[cursor + 1],
            body[cursor + 2],
            body[cursor + 3],
        ];
        let val_len = u32::from_le_bytes([
            body[cursor + 4],
            body[cursor + 5],
            body[cursor + 6],
            body[cursor + 7],
        ]) as usize;
        let val_end =
            header_end
                .checked_add(val_len)
                .ok_or(UpatchFormatError::SectionOutOfBounds {
                    tag,
                    end: usize::MAX,
                    total: body.len(),
                })?;
        if val_end > body.len() {
            return Err(UpatchFormatError::SectionOutOfBounds {
                tag,
                end: val_end,
                total: body.len(),
            });
        }
        out.push((tag, &body[header_end..val_end]));
        cursor = val_end;
    }
    if cursor != body.len() {
        return Err(UpatchFormatError::SectionOutOfBounds {
            tag: *b"TAIL",
            end: cursor,
            total: body.len(),
        });
    }
    Ok(out)
}

/// Cross-OS host selector profile used to evaluate whether a `.upatch` applies to this host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostSelectorProfile {
    pub os_family: String,
    pub arch: String,
    pub kernel_release: String,
    pub labels: BTreeMap<String, String>,
}

impl HostSelectorProfile {
    /// Captures the live host's OS family and architecture deterministically.
    #[must_use]
    pub fn detect_current(kernel_release: impl Into<String>) -> Self {
        Self {
            os_family: std::env::consts::OS.to_ascii_lowercase(),
            arch: std::env::consts::ARCH.to_ascii_lowercase(),
            kernel_release: kernel_release.into(),
            labels: BTreeMap::new(),
        }
    }
}

/// Target environment selector embedded in the `OSEN` section of a `.upatch`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetSelector {
    /// Allowed OS families (`"windows"`, `"linux"`, `"macos"`, `"freebsd"`, or `"any"`).
    /// Empty list fails closed (matches nothing) unless `"any"` is explicitly listed.
    pub os_families: Vec<String>,
    /// Allowed CPU architectures (`"x86_64"`, `"aarch64"`, or `"any"`).
    pub arches: Vec<String>,
    /// Optional kernel release prefixes (if non-empty, host kernel must start with one).
    #[serde(default)]
    pub kernel_prefixes: Vec<String>,
    /// Optional required node labels (all must match host labels).
    #[serde(default)]
    pub required_labels: BTreeMap<String, String>,
}

impl TargetSelector {
    /// Universal cross-OS selector matching Windows, Linux, macOS, and BSD on x86_64/aarch64.
    #[must_use]
    pub fn all_operating_systems() -> Self {
        Self {
            os_families: vec!["any".to_string()],
            arches: vec!["any".to_string()],
            kernel_prefixes: Vec::new(),
            required_labels: BTreeMap::new(),
        }
    }

    /// Evaluates selector match fail-closed: empty `os_families` or `arches` never matches.
    #[must_use]
    pub fn matches(&self, host: &HostSelectorProfile) -> bool {
        if self.os_families.is_empty() || self.arches.is_empty() {
            return false;
        }
        let os_ok = self
            .os_families
            .iter()
            .any(|o| o.eq_ignore_ascii_case("any") || o.eq_ignore_ascii_case(&host.os_family));
        if !os_ok {
            return false;
        }
        let arch_ok = self
            .arches
            .iter()
            .any(|a| a.eq_ignore_ascii_case("any") || a.eq_ignore_ascii_case(&host.arch));
        if !arch_ok {
            return false;
        }
        if !self.kernel_prefixes.is_empty()
            && !self
                .kernel_prefixes
                .iter()
                .any(|pfx| host.kernel_release.starts_with(pfx))
        {
            return false;
        }
        for (k, v) in &self.required_labels {
            if host.labels.get(k) != Some(v) {
                return false;
            }
        }
        true
    }
}

/// Mitigation payload carried in the `LOAD` section of a `.upatch`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum UpatchPayload {
    /// Universal Tier-0 AWS Cedar v4.13 tightening-only `forbid(...)` rule.
    CedarForbidPolicy {
        policy_id: String,
        cedar_source: String,
    },
    /// Universal Tier-0 Wasmtime deterministic filter module (WAT or compiled Wasm hex).
    WasmShieldModule {
        module_name: String,
        wat_or_wasm_hex: String,
        fuel_limit: u64,
    },
    /// Universal Tier-0 RT-ASP / RASP runtime interceptor (generalizes Java SQLi/Base64 guards).
    RaspRuleSet {
        rule_id: String,
        blocked_patterns: Vec<String>,
        target_channels: Vec<String>,
    },
    /// Cross-OS network perimeter / port / CIDR clamp (WFP on Windows, Netlink on Linux, PF on macOS/BSD).
    NetworkPerimeterRules {
        blocked_ports: Vec<u16>,
        blocked_cidrs: Vec<String>,
        preserve_loopback: bool,
    },
    /// Linux Seccomp-BPF syscall/socket-family CVE clamp (e.g. AF_ALG/splice, io_uring, userfaultfd).
    LinuxSeccompCveFilter {
        blocked_syscalls: Vec<String>,
        blocked_socket_families: Vec<u16>,
    },
    /// Windows Win32k / BYOVD / WFP clamp.
    WindowsWfpByovdClamp {
        blocked_driver_sha256s: Vec<String>,
        block_win32k_subsystems: bool,
        blocked_inbound_ports: Vec<u16>,
    },
    /// macOS Seatbelt SBPL & IOKit clamp.
    MacOsSeatbeltProfile {
        denied_iokit_classes: Vec<String>,
        denied_mach_services: Vec<String>,
    },
    /// BSD Capsicum / pledge / unveil clamp.
    BsdCapsicumClamp {
        allowed_promises: Vec<String>,
        denied_paths: Vec<String>,
    },
    /// Cross-OS runtime observability watcher (`kernel-obs` parity).
    RuntimeObservabilityRule {
        event_kinds: Vec<String>,
        watched_paths: Vec<String>,
        alert_on_match: bool,
    },
}

/// Metadata stored in the `NAME` section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpatchIdentity {
    pub id: String,
    pub version: String,
    pub description: String,
}

/// Policy labels & advisory bindings stored in the `SHPL` section.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpatchPolicyLabels {
    pub severity: String,
    pub cve_ids: Vec<String>,
    pub cisa_kev: bool,
    pub labels: BTreeMap<String, String>,
}

/// Unload authorization descriptor stored in the `UNLD` section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpatchUnloadDescriptor {
    pub require_signed_unload_token: bool,
    pub unload_nonce_hex: String,
}

/// Complete structured `.upatch` specification prior to signing or after parsing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpatchSpec {
    pub identity: UpatchIdentity,
    pub selector: TargetSelector,
    pub payload: UpatchPayload,
    pub unload: UpatchUnloadDescriptor,
    pub policy: UpatchPolicyLabels,
    pub sbom_spdx_json: String,
}

/// Operator public key pinned in [`super::sealed_keyring::SealedOperatorKeyring`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperatorPublicKey {
    pub key_id: String,
    pub ed25519_verifying_key_hex: String,
    pub ml_dsa_65_verifying_key_hex: String,
}

/// Operator signing keypair (Hybrid Ed25519 + NIST FIPS 204 ML-DSA-65).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OperatorKeypair {
    pub key_id: String,
    pub ed25519_signing_key_hex: String,
    pub ed25519_verifying_key_hex: String,
    pub ml_dsa_65_secret_seed_hex: String,
    pub ml_dsa_65_verifying_key_hex: String,
}

impl OperatorKeypair {
    /// Generates a fresh hybrid Ed25519 + ML-DSA-65 operator keypair.
    pub fn generate(key_id: impl Into<String>) -> Result<Self, UpatchFormatError> {
        let mut ed_seed = [0u8; 32];
        for b in &mut ed_seed {
            *b = rand::random::<u8>();
        }
        let ed_sk = SigningKey::from_bytes(&ed_seed);
        let ed_vk = ed_sk.verifying_key();

        let (pqc_seed_hex, pqc_vk_hex) = PqcDsaEngine::generate_keypair(PqcAlgorithm::MlDsa65)
            .map_err(UpatchFormatError::CryptoError)?;

        Ok(Self {
            key_id: key_id.into(),
            ed25519_signing_key_hex: hex::encode(ed_sk.to_bytes()),
            ed25519_verifying_key_hex: hex::encode(ed_vk.to_bytes()),
            ml_dsa_65_secret_seed_hex: pqc_seed_hex,
            ml_dsa_65_verifying_key_hex: pqc_vk_hex,
        })
    }

    #[must_use]
    pub fn public_key(&self) -> OperatorPublicKey {
        OperatorPublicKey {
            key_id: self.key_id.clone(),
            ed25519_verifying_key_hex: self.ed25519_verifying_key_hex.clone(),
            ml_dsa_65_verifying_key_hex: self.ml_dsa_65_verifying_key_hex.clone(),
        }
    }

    /// Hybrid-signs arbitrary canonical bytes with both Ed25519 and ML-DSA-65.
    pub fn sign_bytes(
        &self,
        domain: &[u8],
        payload: &[u8],
    ) -> Result<HybridSignature, UpatchFormatError> {
        let digest = domain_digest(domain, payload);
        let sk_bytes = hex::decode(&self.ed25519_signing_key_hex)
            .map_err(|e| UpatchFormatError::CryptoError(format!("ed25519 seed hex: {e}")))?;
        let sk_arr: [u8; 32] = sk_bytes
            .try_into()
            .map_err(|_| UpatchFormatError::CryptoError("ed25519 seed must be 32 bytes".into()))?;
        let ed_sk = SigningKey::from_bytes(&sk_arr);
        let ed_sig = ed_sk.sign(&digest);

        let (pqc_sig_hex, _) = PqcDsaEngine::sign(
            PqcAlgorithm::MlDsa65,
            &self.ml_dsa_65_secret_seed_hex,
            &digest,
        )
        .map_err(UpatchFormatError::CryptoError)?;

        Ok(HybridSignature {
            key_id: self.key_id.clone(),
            payload_sha256_hex: hex::encode(digest),
            ed25519_signature_hex: hex::encode(ed_sig.to_bytes()),
            ml_dsa_65_signature_hex: pqc_sig_hex,
        })
    }
}

/// Detached hybrid Ed25519 + ML-DSA-65 signature envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridSignature {
    pub key_id: String,
    pub payload_sha256_hex: String,
    pub ed25519_signature_hex: String,
    pub ml_dsa_65_signature_hex: String,
}

impl HybridSignature {
    /// Verifies BOTH Ed25519 and ML-DSA-65 signatures against `pubkey` (fail-closed if either fails).
    pub fn verify(
        &self,
        pubkey: &OperatorPublicKey,
        domain: &[u8],
        payload: &[u8],
    ) -> Result<(), UpatchFormatError> {
        if self.key_id != pubkey.key_id {
            return Err(UpatchFormatError::SignatureInvalid(format!(
                "key_id mismatch: sig '{}' != key '{}'",
                self.key_id, pubkey.key_id
            )));
        }
        let digest = domain_digest(domain, payload);
        let digest_hex = hex::encode(digest);
        if self.payload_sha256_hex != digest_hex {
            return Err(UpatchFormatError::SignatureInvalid(
                "payload SHA-256 digest mismatch".to_string(),
            ));
        }

        let vk_bytes = hex::decode(&pubkey.ed25519_verifying_key_hex)
            .map_err(|e| UpatchFormatError::SignatureInvalid(format!("ed25519 vk hex: {e}")))?;
        let vk_arr: [u8; 32] = vk_bytes
            .try_into()
            .map_err(|_| UpatchFormatError::SignatureInvalid("ed25519 vk len != 32".into()))?;
        let ed_vk = VerifyingKey::from_bytes(&vk_arr)
            .map_err(|e| UpatchFormatError::SignatureInvalid(format!("ed25519 vk invalid: {e}")))?;

        let sig_bytes = hex::decode(&self.ed25519_signature_hex)
            .map_err(|e| UpatchFormatError::SignatureInvalid(format!("ed25519 sig hex: {e}")))?;
        let sig_arr: [u8; 64] = sig_bytes
            .try_into()
            .map_err(|_| UpatchFormatError::SignatureInvalid("ed25519 sig len != 64".into()))?;
        let ed_sig = EdSignature::from_bytes(&sig_arr);
        ed_vk
            .verify(&digest, &ed_sig)
            .map_err(|e| UpatchFormatError::SignatureInvalid(format!("ed25519 verify: {e}")))?;

        let (pqc_ok, _) = PqcDsaEngine::verify(
            PqcAlgorithm::MlDsa65,
            &pubkey.ml_dsa_65_verifying_key_hex,
            &digest,
            &self.ml_dsa_65_signature_hex,
        )
        .map_err(UpatchFormatError::SignatureInvalid)?;
        if !pqc_ok {
            return Err(UpatchFormatError::SignatureInvalid(
                "ML-DSA-65 post-quantum signature rejected".to_string(),
            ));
        }
        Ok(())
    }
}

/// Signed `.upatch` container with its canonical binary representation and SHA-256 digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedUpatch {
    pub spec: UpatchSpec,
    pub created_at_unix: u64,
    pub signature: HybridSignature,
    pub container_sha256_hex: String,
    pub raw_container_bytes: Vec<u8>,
}

/// Signed unload authorization token required to detach an active upatch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedUnloadToken {
    pub upatch_id: String,
    pub unload_nonce_hex: String,
    pub issued_at_unix: u64,
    pub signature: HybridSignature,
}

impl SignedUnloadToken {
    const DOMAIN: &'static [u8] = b"AGENT_OCTOPUS_SHIRUDO_UNLOAD_V1";

    pub fn issue(
        upatch_id: impl Into<String>,
        unload_nonce_hex: impl Into<String>,
        issued_at_unix: u64,
        keypair: &OperatorKeypair,
    ) -> Result<Self, UpatchFormatError> {
        let upatch_id = upatch_id.into();
        let unload_nonce_hex = unload_nonce_hex.into();
        let canonical = format!("{upatch_id}|{unload_nonce_hex}|{issued_at_unix}");
        let signature = keypair.sign_bytes(Self::DOMAIN, canonical.as_bytes())?;
        Ok(Self {
            upatch_id,
            unload_nonce_hex,
            issued_at_unix,
            signature,
        })
    }

    pub fn verify(&self, pubkey: &OperatorPublicKey) -> Result<(), UpatchFormatError> {
        let canonical = format!(
            "{}|{}|{}",
            self.upatch_id, self.unload_nonce_hex, self.issued_at_unix
        );
        self.signature
            .verify(pubkey, Self::DOMAIN, canonical.as_bytes())
    }
}

const UPATCH_SIG_DOMAIN: &[u8] = b"AGENT_OCTOPUS_SHIRUDO_UPATCH_V1";

fn domain_digest(domain: &[u8], payload: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(domain);
    h.update(b":");
    h.update((payload.len() as u64).to_le_bytes());
    h.update(payload);
    h.finalize().into()
}

fn push_tlv(buf: &mut Vec<u8>, tag: [u8; 4], value: &[u8]) {
    buf.extend_from_slice(&tag);
    buf.extend_from_slice(&(value.len() as u32).to_le_bytes());
    buf.extend_from_slice(value);
}

/// Encodes and hybrid-signs a [`UpatchSpec`] into the deterministic `.upatch` binary container.
pub fn encode_and_sign_upatch(
    spec: &UpatchSpec,
    keypair: &OperatorKeypair,
    created_at_unix: u64,
) -> Result<SignedUpatch, UpatchFormatError> {
    let name_bytes = serde_json::to_vec(&spec.identity)
        .map_err(|e| UpatchFormatError::MalformedJson("NAME", e.to_string()))?;
    let osen_bytes = serde_json::to_vec(&spec.selector)
        .map_err(|e| UpatchFormatError::MalformedJson("OSEN", e.to_string()))?;
    let load_bytes = serde_json::to_vec(&spec.payload)
        .map_err(|e| UpatchFormatError::MalformedJson("LOAD", e.to_string()))?;
    let unld_bytes = serde_json::to_vec(&spec.unload)
        .map_err(|e| UpatchFormatError::MalformedJson("UNLD", e.to_string()))?;
    let shpl_bytes = serde_json::to_vec(&spec.policy)
        .map_err(|e| UpatchFormatError::MalformedJson("SHPL", e.to_string()))?;
    let sbom_bytes = spec.sbom_spdx_json.as_bytes();

    let mut body = Vec::with_capacity(
        48 + name_bytes.len()
            + osen_bytes.len()
            + load_bytes.len()
            + unld_bytes.len()
            + shpl_bytes.len()
            + sbom_bytes.len(),
    );
    push_tlv(&mut body, TAG_NAME, &name_bytes);
    push_tlv(&mut body, TAG_OSEN, &osen_bytes);
    push_tlv(&mut body, TAG_LOAD, &load_bytes);
    push_tlv(&mut body, TAG_UNLD, &unld_bytes);
    push_tlv(&mut body, TAG_SHPL, &shpl_bytes);
    push_tlv(&mut body, TAG_SBOM, sbom_bytes);

    let signature = keypair.sign_bytes(UPATCH_SIG_DOMAIN, &body)?;
    let sig_bytes = serde_json::to_vec(&signature)
        .map_err(|e| UpatchFormatError::MalformedJson("SIG", e.to_string()))?;

    let total_len = UPATCH_HEADER_LEN + body.len() + sig_bytes.len();
    if total_len > UPATCH_FILE_MAX {
        return Err(UpatchFormatError::OversizedContainer {
            len: total_len,
            max: UPATCH_FILE_MAX,
        });
    }

    let hdr = UpatchBinaryHeader {
        version: UPATCH_FORMAT_VERSION,
        flags: 0,
        section_count: 6,
        reserved: 0,
        body_len: body.len() as u32,
        sig_len: sig_bytes.len() as u32,
        created_at_unix,
    };

    let mut raw = Vec::with_capacity(total_len);
    raw.extend_from_slice(&hdr.to_bytes());
    raw.extend_from_slice(&body);
    raw.extend_from_slice(&sig_bytes);

    let container_sha256_hex = hex::encode(Sha256::digest(&raw));
    Ok(SignedUpatch {
        spec: spec.clone(),
        created_at_unix,
        signature,
        container_sha256_hex,
        raw_container_bytes: raw,
    })
}

/// Decodes a raw `.upatch` binary container and cryptographically verifies its hybrid signature.
pub fn decode_and_verify_upatch(
    raw: &[u8],
    pubkey: &OperatorPublicKey,
) -> Result<SignedUpatch, UpatchFormatError> {
    let hdr = UpatchBinaryHeader::parse(raw)?;
    let body_start = UPATCH_HEADER_LEN;
    let body_end = body_start + hdr.body_len as usize;
    let body = &raw[body_start..body_end];
    let sig_bytes = &raw[body_end..];

    let signature: HybridSignature = serde_json::from_slice(sig_bytes)
        .map_err(|e| UpatchFormatError::MalformedJson("SIG", e.to_string()))?;
    signature.verify(pubkey, UPATCH_SIG_DOMAIN, body)?;

    let sections = parse_tlv_sections(body, hdr.section_count)?;
    let find = |tag: [u8; 4], name: &'static str| -> Result<&[u8], UpatchFormatError> {
        sections
            .iter()
            .find(|(t, _)| *t == tag)
            .map(|(_, v)| *v)
            .ok_or(UpatchFormatError::MissingRequiredSection(name))
    };

    let identity: UpatchIdentity = serde_json::from_slice(find(TAG_NAME, "NAME")?)
        .map_err(|e| UpatchFormatError::MalformedJson("NAME", e.to_string()))?;
    let selector: TargetSelector = serde_json::from_slice(find(TAG_OSEN, "OSEN")?)
        .map_err(|e| UpatchFormatError::MalformedJson("OSEN", e.to_string()))?;
    let payload: UpatchPayload = serde_json::from_slice(find(TAG_LOAD, "LOAD")?)
        .map_err(|e| UpatchFormatError::MalformedJson("LOAD", e.to_string()))?;
    let unload: UpatchUnloadDescriptor = serde_json::from_slice(find(TAG_UNLD, "UNLD")?)
        .map_err(|e| UpatchFormatError::MalformedJson("UNLD", e.to_string()))?;
    let policy: UpatchPolicyLabels = serde_json::from_slice(find(TAG_SHPL, "SHPL")?)
        .map_err(|e| UpatchFormatError::MalformedJson("SHPL", e.to_string()))?;
    let sbom_spdx_json = std::str::from_utf8(find(TAG_SBOM, "SBOM")?)
        .map_err(|e| UpatchFormatError::MalformedJson("SBOM", e.to_string()))?
        .to_string();

    Ok(SignedUpatch {
        spec: UpatchSpec {
            identity,
            selector,
            payload,
            unload,
            policy,
            sbom_spdx_json,
        },
        created_at_unix: hdr.created_at_unix,
        signature,
        container_sha256_hex: hex::encode(Sha256::digest(raw)),
        raw_container_bytes: raw.to_vec(),
    })
}

/// Extracts only the `key_id` from an unverified `.upatch` container so the keyring can look up the operator key.
pub fn peek_upatch_key_id(raw: &[u8]) -> Result<String, UpatchFormatError> {
    let hdr = UpatchBinaryHeader::parse(raw)?;
    let body_end = UPATCH_HEADER_LEN + hdr.body_len as usize;
    let sig: HybridSignature = serde_json::from_slice(&raw[body_end..])
        .map_err(|e| UpatchFormatError::MalformedJson("SIG", e.to_string()))?;
    Ok(sig.key_id)
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn verify_upatch_header_parse_no_overflow() {
        let raw: [u8; 32] = kani::any();
        if let Some(hdr) = UpatchBinaryHeader::parse_pure(&raw) {
            assert!(hdr.version == UPATCH_FORMAT_VERSION);
            assert!(hdr.section_count <= UPATCH_MAX_SECTIONS);
            assert!(hdr.body_len == 0);
            assert!(hdr.sig_len == 0);
        }
    }

    #[kani::proof]
    #[kani::unwind(6)]
    fn verify_upatch_section_bounds_fail_closed() {
        let body: [u8; 24] = kani::any();
        let count: u16 = kani::any();
        kani::assume(count <= 4);
        if let Some(consumed) = validate_tlv_sections_pure(&body, count) {
            assert!(consumed == body.len());
            assert!(count <= UPATCH_MAX_SECTIONS);
        }
    }

    #[kani::proof]
    fn verify_selector_fail_closed() {
        let os_mask: u8 = kani::any();
        let arch_mask: u8 = kani::any();
        let host_os_bit: u8 = kani::any();
        let host_arch_bit: u8 = kani::any();
        let matched = selector_bitmask_matches(os_mask, arch_mask, host_os_bit, host_arch_bit);
        if os_mask == 0 || arch_mask == 0 || host_os_bit == 0 || host_arch_bit == 0 {
            assert!(!matched);
        }
        if matched {
            assert!((os_mask & host_os_bit) != 0);
            assert!((arch_mask & host_arch_bit) != 0);
        }
    }
}
