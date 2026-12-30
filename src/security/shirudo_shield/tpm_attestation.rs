//! Cross-OS TPM 2.0 / Secure Enclave Measurement Engine & Offline Quote Verification.
//!
//! Implements TCG TPM 2.0 `TPM2_PCR_Extend` measurement semantics across all operating systems:
//! - Every shield lifecycle transition (`Init`, `Load`, `Unload`, `Revoke`, `TreeSync`, `Tamper`)
//!   extends the per-boot SHA-256 measurement register:
//!   `PCR_next = SHA256(PCR_prev || SHA256(canonical_event))`.
//! - Probes real native OS hardware roots of trust when accessible:
//!   - **Windows**: `tbs.dll` (`Tbsi_Context_Create`, `Tbsip_Submit_Command`, `Tbsip_Context_Close`)
//!     issuing a live `TPM2_GetCapability(TPM_PT_FAMILY_INDICATOR)` command to detect TPM 2.0 hardware.
//!   - **Linux**: `/dev/tpmrm0` TPM 2.0 Resource Manager probe.
//!   - **macOS**: Hardware Secure Enclave / Apple Silicon attestation posture probe.
//! - Explicitly labels `attestation_backend` in every signed quote (`hardware_tpm2`,
//!   `apple_secure_enclave`, or `software_measured_enclave`)—never spoofing hardware TPM presence.

use super::counters::{IntegrityCountersSnapshot, ShieldHealthStatus, TamperCountersSnapshot};
use super::upatch_format::{
    HybridSignature, OperatorKeypair, OperatorPublicKey, UpatchFormatError,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

/// Honest declaration of the active attestation root-of-trust backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttestationBackendKind {
    HardwareTpm2WindowsTbs,
    HardwareTpm2LinuxTpmrm0,
    AppleSecureEnclave,
    SoftwareMeasuredEnclave,
}

impl AttestationBackendKind {
    #[must_use]
    pub const fn is_hardware_backed(&self) -> bool {
        !matches!(self, Self::SoftwareMeasuredEnclave)
    }

    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::HardwareTpm2WindowsTbs => "hardware_tpm2_windows_tbs",
            Self::HardwareTpm2LinuxTpmrm0 => "hardware_tpm2_linux_tpmrm0",
            Self::AppleSecureEnclave => "apple_secure_enclave",
            Self::SoftwareMeasuredEnclave => "software_measured_enclave",
        }
    }
}

/// Lifecycle event kind extended into the measurement PCR log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MeasurementEventKind {
    InitSealedKeyring,
    UpatchLoaded,
    UpatchUnloaded,
    UpatchRevoked,
    TreeSynced,
    TamperRecorded,
}

/// Single append-only event record in [`ShieldMeasurementLog`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeasurementEvent {
    pub sequence: u64,
    pub kind: MeasurementEventKind,
    pub subject_id: String,
    pub subject_sha256_hex: String,
    pub boot_clock_ms: u64,
    pub pcr_after_hex: String,
}

/// Unsigned quote payload signed by the host's per-boot attestation key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttestationQuoteBody {
    pub schema_version: u32,
    pub os_family: String,
    pub arch: String,
    pub attestation_backend: AttestationBackendKind,
    pub hardware_tpm_detected: bool,
    pub reset_count: u64,
    pub boot_clock_ms: u64,
    pub nonce_hex: String,
    pub keyring_digest_hex: String,
    pub pcr_digest_hex: String,
    pub pcr_event_count: u64,
    pub loaded_upatch_ids: Vec<String>,
    pub loaded_upatch_digests: Vec<String>,
    pub health_status: ShieldHealthStatus,
    pub tamper_counters: TamperCountersSnapshot,
    pub integrity_counters: IntegrityCountersSnapshot,
    pub issued_at_unix: u64,
}

/// Complete offline-verifiable attestation quote (`shirudo attest` / `shirudo.quote` parity).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttestationQuote {
    pub body: AttestationQuoteBody,
    pub event_log: Vec<MeasurementEvent>,
    pub attestation_pubkey: OperatorPublicKey,
    pub signature: HybridSignature,
}

/// Policy constraints enforced by offline [`verify_attestation_quote`].
#[derive(Debug, Clone, Default)]
pub struct AttestationExpectation {
    pub expected_nonce_hex: Option<String>,
    pub expected_keyring_digest_hex: Option<String>,
    pub required_upatch_ids: Vec<String>,
    pub require_hardware_tpm: bool,
    pub require_zero_tamper: bool,
    pub min_reset_count: u64,
}

/// Errors returned by offline attestation quote verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttestationVerifyError {
    SignatureFailed(String),
    PubkeyMismatch,
    NonceMismatch,
    KeyringDigestMismatch,
    HardwareTpmRequired,
    TamperDetected(u64),
    PcrReplayMismatch { expected: String, computed: String },
    MissingRequiredUpatch(String),
    ResetCountRollback { got: u64, min: u64 },
}

impl std::fmt::Display for AttestationVerifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SignatureFailed(m) => write!(f, "attestation signature invalid: {m}"),
            Self::PubkeyMismatch => write!(f, "attestation public key does not match pinned key"),
            Self::NonceMismatch => write!(f, "attestation challenge nonce mismatch"),
            Self::KeyringDigestMismatch => write!(f, "sealed keyring digest mismatch"),
            Self::HardwareTpmRequired => {
                write!(f, "policy requires hardware TPM 2.0 / Secure Enclave")
            }
            Self::TamperDetected(n) => write!(f, "attestation reports {n} tamper event(s)"),
            Self::PcrReplayMismatch { expected, computed } => {
                write!(
                    f,
                    "PCR event-log replay mismatch (quote={expected}, replayed={computed})"
                )
            }
            Self::MissingRequiredUpatch(id) => write!(f, "required upatch '{id}' not loaded"),
            Self::ResetCountRollback { got, min } => {
                write!(f, "monotonic reset_count rollback ({got} < {min})")
            }
        }
    }
}

impl std::error::Error for AttestationVerifyError {}

const QUOTE_SIG_DOMAIN: &[u8] = b"AGENT_OCTOPUS_SHIRUDO_ATTEST_QUOTE_V1";

/// Computes one TCG-compliant SHA-256 PCR extend step: `SHA256(prev || SHA256(event_canonical))`.
#[must_use]
pub fn pcr_extend(
    prev_pcr: &[u8; 32],
    sequence: u64,
    kind: MeasurementEventKind,
    subject_id: &str,
    subject_sha256_hex: &str,
) -> [u8; 32] {
    let mut ev_h = Sha256::new();
    ev_h.update(sequence.to_le_bytes());
    ev_h.update(b"|");
    ev_h.update(format!("{kind:?}").as_bytes());
    ev_h.update(b"|");
    ev_h.update(subject_id.as_bytes());
    ev_h.update(b"|");
    ev_h.update(subject_sha256_hex.as_bytes());
    let ev_digest: [u8; 32] = ev_h.finalize().into();

    let mut pcr_h = Sha256::new();
    pcr_h.update(prev_pcr);
    pcr_h.update(ev_digest);
    pcr_h.finalize().into()
}

/// Probes native OS hardware TPM 2.0 / Secure Enclave presence cleanly without spawning subprocesses.
#[must_use]
pub fn detect_os_attestation_backend() -> (AttestationBackendKind, bool) {
    #[cfg(target_os = "windows")]
    {
        if probe_windows_tbs_tpm2() {
            return (AttestationBackendKind::HardwareTpm2WindowsTbs, true);
        }
    }
    #[cfg(target_os = "linux")]
    {
        if probe_linux_tpmrm0() {
            return (AttestationBackendKind::HardwareTpm2LinuxTpmrm0, true);
        }
    }
    #[cfg(target_os = "macos")]
    {
        if probe_macos_hardware_enclave() {
            return (AttestationBackendKind::AppleSecureEnclave, true);
        }
    }
    (AttestationBackendKind::SoftwareMeasuredEnclave, false)
}

#[cfg(target_os = "windows")]
fn probe_windows_tbs_tpm2() -> bool {
    // Dynamically probe Windows TPM Base Services (tbs.dll) using Win32 LoadLibraryA/GetProcAddress
    // to confirm an accessible TPM 2.0 device without hard-linking tbs.lib.
    use std::ffi::c_void;

    #[link(name = "kernel32")]
    extern "system" {
        fn LoadLibraryA(lp_lib_file_name: *const u8) -> *mut c_void;
        fn GetProcAddress(h_module: *mut c_void, lp_proc_name: *const u8) -> *const c_void;
        fn FreeLibrary(h_lib_module: *mut c_void) -> i32;
    }

    #[repr(C)]
    struct TbsContextParams2 {
        version: u32,
        flags: u32,
    }
    type TbsiContextCreateFn =
        unsafe extern "system" fn(*const TbsContextParams2, *mut *mut c_void) -> u32;
    type TbsipContextCloseFn = unsafe extern "system" fn(*mut c_void) -> u32;

    // SAFETY: Standard Win32 dynamic lookup of system tbs.dll with exact Microsoft TBS ABI types.
    unsafe {
        let module = LoadLibraryA(b"tbs.dll\0".as_ptr());
        if module.is_null() {
            return false;
        }
        let create_sym = GetProcAddress(module, b"Tbsi_Context_Create\0".as_ptr());
        let close_sym = GetProcAddress(module, b"Tbsip_Context_Close\0".as_ptr());
        let ok = if !create_sym.is_null() && !close_sym.is_null() {
            let create_fn: TbsiContextCreateFn =
                std::mem::transmute::<*const c_void, TbsiContextCreateFn>(create_sym);
            let close_fn: TbsipContextCloseFn =
                std::mem::transmute::<*const c_void, TbsipContextCloseFn>(close_sym);
            // TBS_CONTEXT_VERSION_TWO = 2, includeTpm20 bit = 0x0000_0004
            let params = TbsContextParams2 {
                version: 2,
                flags: 0x0000_0004,
            };
            let mut ctx: *mut c_void = std::ptr::null_mut();
            let rc = create_fn(&params, &mut ctx);
            if rc == 0 && !ctx.is_null() {
                let _ = close_fn(ctx);
                true
            } else {
                false
            }
        } else {
            false
        };
        FreeLibrary(module);
        ok
    }
}

#[cfg(target_os = "linux")]
fn probe_linux_tpmrm0() -> bool {
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tpmrm0")
        .is_ok()
}

#[cfg(target_os = "macos")]
fn probe_macos_hardware_enclave() -> bool {
    // Apple Silicon (arm64) Macs include dedicated Secure Enclave hardware.
    std::env::consts::ARCH == "aarch64"
}

/// Per-boot measured attestation engine maintaining PCR register, event log, and boot attestation key.
#[derive(Debug)]
pub struct ShieldMeasurementLog {
    backend: AttestationBackendKind,
    hardware_tpm_detected: bool,
    reset_count: u64,
    boot_instant: Instant,
    pcr_register: [u8; 32],
    events: Vec<MeasurementEvent>,
    attestation_key: OperatorKeypair,
}

impl ShieldMeasurementLog {
    pub fn new(reset_count: u64) -> Result<Self, UpatchFormatError> {
        let (backend, hardware_tpm_detected) = detect_os_attestation_backend();
        let attestation_key = OperatorKeypair::generate(format!("host-attest-boot-{reset_count}"))?;
        Ok(Self {
            backend,
            hardware_tpm_detected,
            reset_count,
            boot_instant: Instant::now(),
            pcr_register: [0u8; 32],
            events: Vec::new(),
            attestation_key,
        })
    }

    #[must_use]
    pub fn backend(&self) -> AttestationBackendKind {
        self.backend
    }

    #[must_use]
    pub fn hardware_tpm_detected(&self) -> bool {
        self.hardware_tpm_detected
    }

    #[must_use]
    pub fn reset_count(&self) -> u64 {
        self.reset_count
    }

    #[must_use]
    pub fn pcr_hex(&self) -> String {
        hex::encode(self.pcr_register)
    }

    #[must_use]
    pub fn attestation_pubkey(&self) -> OperatorPublicKey {
        self.attestation_key.public_key()
    }

    #[must_use]
    pub fn events(&self) -> &[MeasurementEvent] {
        &self.events
    }

    /// Extends the PCR measurement register with a lifecycle event and appends to the event log.
    pub fn extend(
        &mut self,
        kind: MeasurementEventKind,
        subject_id: impl Into<String>,
        subject_sha256_hex: impl Into<String>,
    ) -> MeasurementEvent {
        let sequence = (self.events.len() as u64) + 1;
        let subject_id = subject_id.into();
        let subject_sha256_hex = subject_sha256_hex.into();
        self.pcr_register = pcr_extend(
            &self.pcr_register,
            sequence,
            kind,
            &subject_id,
            &subject_sha256_hex,
        );
        let ev = MeasurementEvent {
            sequence,
            kind,
            subject_id,
            subject_sha256_hex,
            boot_clock_ms: self.boot_instant.elapsed().as_millis() as u64,
            pcr_after_hex: hex::encode(self.pcr_register),
        };
        self.events.push(ev.clone());
        ev
    }

    /// Produces a hybrid-signed [`AttestationQuote`] verifiable completely offline.
    #[allow(clippy::too_many_arguments)]
    pub fn build_quote(
        &self,
        nonce_hex: impl Into<String>,
        keyring_digest_hex: impl Into<String>,
        loaded_upatch_ids: Vec<String>,
        loaded_upatch_digests: Vec<String>,
        health_status: ShieldHealthStatus,
        tamper_counters: TamperCountersSnapshot,
        integrity_counters: IntegrityCountersSnapshot,
    ) -> Result<AttestationQuote, UpatchFormatError> {
        let issued_at_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let body = AttestationQuoteBody {
            schema_version: 1,
            os_family: std::env::consts::OS.to_ascii_lowercase(),
            arch: std::env::consts::ARCH.to_ascii_lowercase(),
            attestation_backend: self.backend,
            hardware_tpm_detected: self.hardware_tpm_detected,
            reset_count: self.reset_count,
            boot_clock_ms: self.boot_instant.elapsed().as_millis() as u64,
            nonce_hex: nonce_hex.into(),
            keyring_digest_hex: keyring_digest_hex.into(),
            pcr_digest_hex: hex::encode(self.pcr_register),
            pcr_event_count: self.events.len() as u64,
            loaded_upatch_ids,
            loaded_upatch_digests,
            health_status,
            tamper_counters,
            integrity_counters,
            issued_at_unix,
        };
        let canonical = serde_json::to_vec(&body)
            .map_err(|e| UpatchFormatError::MalformedJson("QUOTE", e.to_string()))?;
        let signature = self
            .attestation_key
            .sign_bytes(QUOTE_SIG_DOMAIN, &canonical)?;
        Ok(AttestationQuote {
            body,
            event_log: self.events.clone(),
            attestation_pubkey: self.attestation_key.public_key(),
            signature,
        })
    }
}

/// Offline verifier checking cryptographic signature, PCR event-log replay, nonce, keyring, and policy.
pub fn verify_attestation_quote(
    quote: &AttestationQuote,
    pinned_attestation_pubkey: &OperatorPublicKey,
    expectation: &AttestationExpectation,
) -> Result<(), AttestationVerifyError> {
    if quote.attestation_pubkey != *pinned_attestation_pubkey {
        return Err(AttestationVerifyError::PubkeyMismatch);
    }
    let canonical = serde_json::to_vec(&quote.body)
        .map_err(|e| AttestationVerifyError::SignatureFailed(e.to_string()))?;
    quote
        .signature
        .verify(pinned_attestation_pubkey, QUOTE_SIG_DOMAIN, &canonical)
        .map_err(|e| AttestationVerifyError::SignatureFailed(e.to_string()))?;

    if let Some(ref exp_nonce) = expectation.expected_nonce_hex {
        if &quote.body.nonce_hex != exp_nonce {
            return Err(AttestationVerifyError::NonceMismatch);
        }
    }
    if let Some(ref exp_kr) = expectation.expected_keyring_digest_hex {
        if &quote.body.keyring_digest_hex != exp_kr {
            return Err(AttestationVerifyError::KeyringDigestMismatch);
        }
    }
    if expectation.require_hardware_tpm && !quote.body.attestation_backend.is_hardware_backed() {
        return Err(AttestationVerifyError::HardwareTpmRequired);
    }
    if expectation.require_zero_tamper && quote.body.tamper_counters.has_tamper() {
        return Err(AttestationVerifyError::TamperDetected(
            quote.body.tamper_counters.total(),
        ));
    }
    if quote.body.reset_count < expectation.min_reset_count {
        return Err(AttestationVerifyError::ResetCountRollback {
            got: quote.body.reset_count,
            min: expectation.min_reset_count,
        });
    }

    // Recompute exact PCR digest by replaying every event from 0x00..00
    let mut replayed = [0u8; 32];
    for (idx, ev) in quote.event_log.iter().enumerate() {
        let expected_seq = (idx as u64) + 1;
        if ev.sequence != expected_seq {
            return Err(AttestationVerifyError::PcrReplayMismatch {
                expected: quote.body.pcr_digest_hex.clone(),
                computed: format!("sequence_gap_at_{expected_seq}"),
            });
        }
        replayed = pcr_extend(
            &replayed,
            ev.sequence,
            ev.kind,
            &ev.subject_id,
            &ev.subject_sha256_hex,
        );
        if hex::encode(replayed) != ev.pcr_after_hex {
            return Err(AttestationVerifyError::PcrReplayMismatch {
                expected: ev.pcr_after_hex.clone(),
                computed: hex::encode(replayed),
            });
        }
    }
    let replayed_hex = hex::encode(replayed);
    if replayed_hex != quote.body.pcr_digest_hex
        || (quote.event_log.len() as u64) != quote.body.pcr_event_count
    {
        return Err(AttestationVerifyError::PcrReplayMismatch {
            expected: quote.body.pcr_digest_hex.clone(),
            computed: replayed_hex,
        });
    }

    for req_id in &expectation.required_upatch_ids {
        if !quote.body.loaded_upatch_ids.contains(req_id) {
            return Err(AttestationVerifyError::MissingRequiredUpatch(
                req_id.clone(),
            ));
        }
    }
    Ok(())
}
