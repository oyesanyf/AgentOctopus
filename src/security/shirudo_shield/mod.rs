//! Cross-OS Shirudo Live-Micropatch Shield (`shirudo_shield`).
//!
//! Clean-room Rust adaptation of [shirudo-dev/shirudo](https://github.com/shirudo-dev/shirudo)
//! spanning Windows, Linux, macOS, and BSD with hybrid Ed25519 + NIST FIPS 204 ML-DSA-65 signing,
//! sealed operator keyrings, cross-OS runtime backends, RFC 6962 Upatch Trees, TCG SHA-256 PCR
//! measurement & offline attestation, tamper/integrity counters, and OTLP keepalives.

pub mod beefile;
pub mod coordinator;
pub mod counters;
pub mod os_backends;
pub mod sealed_keyring;
pub mod tpm_attestation;
pub mod upatch_format;
pub mod upatch_tree;

pub use beefile::{
    build_bee_bundle, generate_spdx_sbom, parse_beefile, BeeBundle, BeefileManifest,
};
pub use coordinator::{
    builtin_starter_upatch_specs, global_shirudo_shield, OtlpKeepaliveRecord,
    ShirudoShieldCoordinator, ShirudoStatusReport, TreeSyncReport,
};
pub use counters::{
    classify_health, IntegrityCounters, IntegrityCountersSnapshot, ShieldHealthStatus,
    TamperCounters, TamperCountersSnapshot,
};
pub use os_backends::{
    detect_os_enforcement_tier, AppliedUpatchHandle, CrossOsUpatchBackend, EnforcementTier,
    RuntimeObservationEvent, RuntimeShieldDecision, UpatchRuntimeBackend,
};
pub use sealed_keyring::{KeyringError, SealedOperatorKeyring};
pub use tpm_attestation::{
    detect_os_attestation_backend, pcr_extend, verify_attestation_quote, AttestationBackendKind,
    AttestationExpectation, AttestationQuote, AttestationQuoteBody, AttestationVerifyError,
    MeasurementEvent, MeasurementEventKind, ShieldMeasurementLog,
};
pub use upatch_format::{
    decode_and_verify_upatch, encode_and_sign_upatch, parse_tlv_sections, peek_upatch_key_id,
    HostSelectorProfile, HybridSignature, OperatorKeypair, OperatorPublicKey, SignedUnloadToken,
    SignedUpatch, TargetSelector, UpatchBinaryHeader, UpatchFormatError, UpatchIdentity,
    UpatchPayload, UpatchPolicyLabels, UpatchSpec, UpatchUnloadDescriptor, UPATCH_FILE_MAX,
    UPATCH_FORMAT_VERSION, UPATCH_HEADER_LEN, UPATCH_MAGIC,
};
pub use upatch_tree::{SignedUpatchTree, UpatchTreeEntry, UpatchTreeOp};
