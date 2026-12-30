//! Unified Cross-OS Shirudo Shield Coordinator, OTLP Keepalive & Starter CVE Shields.

use super::counters::{
    classify_health, IntegrityCounters, IntegrityCountersSnapshot, ShieldHealthStatus,
    TamperCounters, TamperCountersSnapshot,
};
use super::os_backends::{
    AppliedUpatchHandle, CrossOsUpatchBackend, EnforcementTier, RuntimeObservationEvent,
    RuntimeShieldDecision, UpatchRuntimeBackend,
};
use super::sealed_keyring::{KeyringError, SealedOperatorKeyring};
use super::tpm_attestation::{
    AttestationBackendKind, AttestationQuote, MeasurementEventKind, ShieldMeasurementLog,
};
use super::upatch_format::{
    HostSelectorProfile, OperatorPublicKey, SignedUnloadToken, SignedUpatch, TargetSelector,
    UpatchIdentity, UpatchPayload, UpatchPolicyLabels, UpatchSpec, UpatchUnloadDescriptor,
};
use super::upatch_tree::{SignedUpatchTree, UpatchTreeOp};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

/// Shirudo-compatible `status --json` output structure.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShirudoStatusReport {
    pub schema_version: u32,
    pub status: ShieldHealthStatus,
    pub os_family: String,
    pub arch: String,
    pub enforcement_tier: EnforcementTier,
    pub attestation_backend: AttestationBackendKind,
    pub hardware_tpm_detected: bool,
    pub keyring_sealed: bool,
    pub keyring_digest_hex: String,
    pub reset_count: u64,
    pub pcr_digest_hex: String,
    pub pcr_event_count: u64,
    pub tree_synced_sequence: u64,
    pub loaded_upatches: Vec<AppliedUpatchHandle>,
    pub tamper_counters: TamperCountersSnapshot,
    pub integrity_counters: IntegrityCountersSnapshot,
}

/// Shirudo-compatible OTLP Keepalive log payload anchored by cryptographic `shirudo.quote`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OtlpKeepaliveRecord {
    pub schema: String,
    pub body_json: String,
    pub shirudo_quote: AttestationQuote,
    pub reset_count: u64,
    pub boot_clock_ms: u64,
    pub emitted_at_unix: u64,
}

/// Summary of an append-only Upatch Tree synchronization pass.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeSyncReport {
    pub tree_id: String,
    pub synced_sequence: u64,
    pub loaded_ids: Vec<String>,
    pub unloaded_ids: Vec<String>,
    pub skipped_selector_ids: Vec<String>,
    pub revocations_applied: usize,
}

/// Coordinator managing the sealed keyring, cross-OS enforcement backend, PCR log, and counters.
pub struct ShirudoShieldCoordinator {
    host_profile: RwLock<HostSelectorProfile>,
    keyring: RwLock<SealedOperatorKeyring>,
    backend: Arc<dyn UpatchRuntimeBackend>,
    loaded: RwLock<BTreeMap<String, AppliedUpatchHandle>>,
    measurement: Mutex<ShieldMeasurementLog>,
    tamper: TamperCounters,
    integrity: IntegrityCounters,
    tree_sequence: Mutex<u64>,
}

impl ShirudoShieldCoordinator {
    /// Creates a new coordinator for the current host (fail-closed unsealed until [`Self::init_and_seal`]).
    pub fn new_for_host(
        host_profile: HostSelectorProfile,
        reset_count: u64,
    ) -> Result<Self, String> {
        let measurement =
            ShieldMeasurementLog::new(reset_count).map_err(|e| format!("attestation init: {e}"))?;
        Ok(Self {
            host_profile: RwLock::new(host_profile),
            keyring: RwLock::new(SealedOperatorKeyring::new()),
            backend: Arc::new(CrossOsUpatchBackend::new()),
            loaded: RwLock::new(BTreeMap::new()),
            measurement: Mutex::new(measurement),
            tamper: TamperCounters::new(),
            integrity: IntegrityCounters::new(),
            tree_sequence: Mutex::new(0),
        })
    }

    /// Initializes with pinned operator key(s), seals the keyring, and records the boot PCR event.
    pub fn init_and_seal(
        &self,
        operator_keys: Vec<OperatorPublicKey>,
    ) -> Result<String, KeyringError> {
        let digest = {
            let mut kr = self.keyring.write().unwrap_or_else(|e| e.into_inner());
            for k in operator_keys {
                kr.add_operator_key(k, &self.tamper)?;
            }
            kr.seal()?
        };
        let mut meas = self.measurement.lock().unwrap_or_else(|e| e.into_inner());
        meas.extend(
            MeasurementEventKind::InitSealedKeyring,
            "sealed_keyring",
            &digest,
        );
        Ok(digest)
    }

    /// Attempts to inject an operator key after sealing (must fail closed & increment tamper counter).
    pub fn try_add_operator_key(&self, key: OperatorPublicKey) -> Result<(), KeyringError> {
        let mut kr = self.keyring.write().unwrap_or_else(|e| e.into_inner());
        let res = kr.add_operator_key(key, &self.tamper);
        if res.is_err() {
            let mut meas = self.measurement.lock().unwrap_or_else(|e| e.into_inner());
            meas.extend(
                MeasurementEventKind::TamperRecorded,
                "keyring_mutation_blocked",
                kr.state_sha256_hex(),
            );
        }
        res
    }

    /// Revokes an operator key ID monotonically and extends the PCR log.
    pub fn revoke_operator_key(&self, key_id: &str) {
        let digest = {
            let mut kr = self.keyring.write().unwrap_or_else(|e| e.into_inner());
            kr.revoke_key(key_id);
            kr.state_sha256_hex().to_string()
        };
        let mut meas = self.measurement.lock().unwrap_or_else(|e| e.into_inner());
        meas.extend(MeasurementEventKind::UpatchRevoked, key_id, digest);
    }

    /// Verifies and loads a raw `.upatch` container fail-closed.
    pub fn load_upatch_bytes(&self, raw: &[u8]) -> Result<AppliedUpatchHandle, String> {
        let signed = {
            let kr = self.keyring.read().unwrap_or_else(|e| e.into_inner());
            match kr.verify_upatch_bytes(raw, &self.tamper) {
                Ok(u) => u,
                Err(e) => {
                    let mut meas = self.measurement.lock().unwrap_or_else(|e| e.into_inner());
                    meas.extend(
                        MeasurementEventKind::TamperRecorded,
                        "unsigned_or_revoked_load_blocked",
                        e.to_string(),
                    );
                    return Err(e.to_string());
                }
            }
        };
        self.apply_verified_upatch(&signed)
    }

    fn apply_verified_upatch(&self, signed: &SignedUpatch) -> Result<AppliedUpatchHandle, String> {
        let host = self
            .host_profile
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if !signed.spec.selector.matches(&host) {
            return Err(format!(
                "upatch '{}' selector does not match host ({}/{}/{})",
                signed.spec.identity.id, host.os_family, host.arch, host.kernel_release
            ));
        }

        let handle = self.backend.apply_upatch(signed)?;
        let readback_ok = self.backend.verify_readback(&handle)?;
        if !readback_ok {
            self.integrity.inc_readback_drift();
            return Err(format!(
                "post-apply read-back verification failed for upatch '{}'",
                handle.upatch_id
            ));
        }

        {
            let mut loaded = self.loaded.write().unwrap_or_else(|e| e.into_inner());
            loaded.insert(handle.upatch_id.clone(), handle.clone());
        }
        {
            let mut meas = self.measurement.lock().unwrap_or_else(|e| e.into_inner());
            meas.extend(
                MeasurementEventKind::UpatchLoaded,
                &handle.upatch_id,
                &handle.container_sha256_hex,
            );
        }
        Ok(handle)
    }

    /// Unloads an active upatch ONLY when presented with a valid operator-signed [`SignedUnloadToken`].
    pub fn unload_upatch(
        &self,
        upatch_id: &str,
        token: Option<&SignedUnloadToken>,
    ) -> Result<(), String> {
        let handle = {
            let loaded = self.loaded.read().unwrap_or_else(|e| e.into_inner());
            loaded
                .get(upatch_id)
                .cloned()
                .ok_or_else(|| format!("upatch '{upatch_id}' is not loaded"))?
        };
        let Some(tok) = token else {
            self.tamper.inc_unauthorized_unload();
            let mut meas = self.measurement.lock().unwrap_or_else(|e| e.into_inner());
            meas.extend(
                MeasurementEventKind::TamperRecorded,
                format!("foreign_unload:{upatch_id}"),
                &handle.container_sha256_hex,
            );
            return Err(format!(
                "unauthorized unload blocked: missing signed UNLD token for '{upatch_id}'"
            ));
        };
        {
            let kr = self.keyring.read().unwrap_or_else(|e| e.into_inner());
            if let Err(e) = kr.verify_unload_token(
                &handle.upatch_id,
                &handle.unload_nonce_hex,
                tok,
                &self.tamper,
            ) {
                let mut meas = self.measurement.lock().unwrap_or_else(|e| e.into_inner());
                meas.extend(
                    MeasurementEventKind::TamperRecorded,
                    format!("invalid_unload_token:{upatch_id}"),
                    e.to_string(),
                );
                return Err(e.to_string());
            }
        }

        self.backend.detach_upatch(&handle)?;
        {
            let mut loaded = self.loaded.write().unwrap_or_else(|e| e.into_inner());
            loaded.remove(upatch_id);
        }
        {
            let mut meas = self.measurement.lock().unwrap_or_else(|e| e.into_inner());
            meas.extend(
                MeasurementEventKind::UpatchUnloaded,
                upatch_id,
                &handle.container_sha256_hex,
            );
        }
        Ok(())
    }

    /// Synchronizes against a signed append-only [`SignedUpatchTree`] (anti-rollback + selector filtering).
    pub fn sync_upatch_tree(
        &self,
        tree: &SignedUpatchTree,
        tree_operator_pubkey: &OperatorPublicKey,
    ) -> Result<TreeSyncReport, String> {
        let last_seq = *self.tree_sequence.lock().unwrap_or_else(|e| e.into_inner());
        if let Err(e) = tree.verify(tree_operator_pubkey, last_seq) {
            self.tamper.inc_foreign_attach();
            let mut meas = self.measurement.lock().unwrap_or_else(|e| e.into_inner());
            meas.extend(
                MeasurementEventKind::TamperRecorded,
                format!("tree_sync_rejected:{}", tree.tree_id),
                e.to_string(),
            );
            return Err(e.to_string());
        }

        let host = self
            .host_profile
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let mut loaded_ids = Vec::new();
        let mut unloaded_ids = Vec::new();
        let mut skipped_selector_ids = Vec::new();
        let mut revocations_applied = 0usize;

        for entry in &tree.entries {
            if entry.sequence <= last_seq {
                continue;
            }
            match &entry.op {
                UpatchTreeOp::Add {
                    upatch_id,
                    selector,
                    upatch_raw_hex,
                    ..
                } => {
                    if !selector.matches(&host) {
                        skipped_selector_ids.push(upatch_id.clone());
                        continue;
                    }
                    let raw = hex::decode(upatch_raw_hex)
                        .map_err(|e| format!("invalid upatch_raw_hex for '{upatch_id}': {e}"))?;
                    let handle = self.load_upatch_bytes(&raw)?;
                    loaded_ids.push(handle.upatch_id);
                }
                UpatchTreeOp::Delete {
                    upatch_id,
                    unload_token,
                } => {
                    let is_loaded = self
                        .loaded
                        .read()
                        .unwrap_or_else(|e| e.into_inner())
                        .contains_key(upatch_id);
                    if is_loaded {
                        self.unload_upatch(upatch_id, Some(unload_token))?;
                        unloaded_ids.push(upatch_id.clone());
                    }
                }
                UpatchTreeOp::Revoke {
                    revoked_upatch_sha256_hex,
                    revoked_key_id,
                } => {
                    let mut kr = self.keyring.write().unwrap_or_else(|e| e.into_inner());
                    if let Some(ref h) = revoked_upatch_sha256_hex {
                        kr.revoke_upatch_digest(h);
                        revocations_applied += 1;
                    }
                    if let Some(ref k) = revoked_key_id {
                        kr.revoke_key(k);
                        revocations_applied += 1;
                    }
                }
            }
        }

        {
            let mut seq_guard = self.tree_sequence.lock().unwrap_or_else(|e| e.into_inner());
            *seq_guard = tree.sequence;
        }
        {
            let mut meas = self.measurement.lock().unwrap_or_else(|e| e.into_inner());
            meas.extend(
                MeasurementEventKind::TreeSynced,
                &tree.tree_id,
                &tree.merkle_root_hex,
            );
        }

        Ok(TreeSyncReport {
            tree_id: tree.tree_id.clone(),
            synced_sequence: tree.sequence,
            loaded_ids,
            unloaded_ids,
            skipped_selector_ids,
            revocations_applied,
        })
    }

    /// Evaluates a live runtime observation event against all loaded upatches.
    #[must_use]
    pub fn evaluate_runtime_event(&self, event: &RuntimeObservationEvent) -> RuntimeShieldDecision {
        let dec = self.backend.evaluate_event(event);
        if !dec.allowed {
            self.integrity.inc_policy_violation();
        }
        dec
    }

    /// Generates a Shirudo-compatible `status --json` report.
    #[must_use]
    pub fn status_report(&self) -> ShirudoStatusReport {
        let host = self
            .host_profile
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let (keyring_sealed, keyring_digest_hex) = {
            let kr = self.keyring.read().unwrap_or_else(|e| e.into_inner());
            (kr.is_sealed(), kr.state_sha256_hex().to_string())
        };
        let loaded_upatches: Vec<AppliedUpatchHandle> = self
            .loaded
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .cloned()
            .collect();
        let tamper_counters = self.tamper.snapshot();
        let integrity_counters = self.integrity.snapshot();
        let status = classify_health(keyring_sealed, &tamper_counters, &integrity_counters);
        let (
            attestation_backend,
            hardware_tpm_detected,
            reset_count,
            pcr_digest_hex,
            pcr_event_count,
        ) = {
            let meas = self.measurement.lock().unwrap_or_else(|e| e.into_inner());
            (
                meas.backend(),
                meas.hardware_tpm_detected(),
                meas.reset_count(),
                meas.pcr_hex(),
                meas.events().len() as u64,
            )
        };
        let tree_synced_sequence = *self.tree_sequence.lock().unwrap_or_else(|e| e.into_inner());

        ShirudoStatusReport {
            schema_version: 1,
            status,
            os_family: host.os_family,
            arch: host.arch,
            enforcement_tier: self.backend.enforcement_tier(),
            attestation_backend,
            hardware_tpm_detected,
            keyring_sealed,
            keyring_digest_hex,
            reset_count,
            pcr_digest_hex,
            pcr_event_count,
            tree_synced_sequence,
            loaded_upatches,
            tamper_counters,
            integrity_counters,
        }
    }

    /// Returns the host's per-boot attestation public key (to pin in offline verifiers).
    #[must_use]
    pub fn attestation_pubkey(&self) -> OperatorPublicKey {
        self.measurement
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .attestation_pubkey()
    }

    /// Generates an offline-verifiable hybrid-signed [`AttestationQuote`].
    pub fn attest(&self, nonce_hex: impl Into<String>) -> Result<AttestationQuote, String> {
        let status = self.status_report();
        let loaded_ids: Vec<String> = status
            .loaded_upatches
            .iter()
            .map(|h| h.upatch_id.clone())
            .collect();
        let loaded_digests: Vec<String> = status
            .loaded_upatches
            .iter()
            .map(|h| h.container_sha256_hex.clone())
            .collect();
        let meas = self.measurement.lock().unwrap_or_else(|e| e.into_inner());
        meas.build_quote(
            nonce_hex,
            status.keyring_digest_hex,
            loaded_ids,
            loaded_digests,
            status.status,
            status.tamper_counters,
            status.integrity_counters,
        )
        .map_err(|e| format!("attest quote generation failed: {e}"))
    }

    /// Emits a Shirudo-compatible OTLP Keepalive envelope anchored by `shirudo.quote`.
    pub fn emit_otlp_keepalive(
        &self,
        nonce_hex: impl Into<String>,
    ) -> Result<OtlpKeepaliveRecord, String> {
        let status = self.status_report();
        let body_json = serde_json::to_string(&status)
            .map_err(|e| format!("keepalive body serialization failed: {e}"))?;
        let quote = self.attest(nonce_hex)?;
        let emitted_at_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        Ok(OtlpKeepaliveRecord {
            schema: "shirudo.keepalive.v1".to_string(),
            body_json,
            reset_count: quote.body.reset_count,
            boot_clock_ms: quote.body.boot_clock_ms,
            shirudo_quote: quote,
            emitted_at_unix,
        })
    }
}

/// Built-in cross-OS starter upatch specifications (Windows, Linux, macOS, and Universal Tier-0).
#[must_use]
pub fn builtin_starter_upatch_specs() -> Vec<UpatchSpec> {
    let spdx = |name: &str| {
        format!(r#"{{"spdxVersion":"SPDX-2.3","name":"{name}","dataLicense":"CC0-1.0"}}"#)
    };
    vec![
        UpatchSpec {
            identity: UpatchIdentity {
                id: "universal-rasp-sqli-base64-guard".to_string(),
                version: "1.0.0".to_string(),
                description: "Cross-OS RT-ASP guard blocking SQL injection and encoded command-injection bypasses across all agent runtimes".to_string(),
            },
            selector: TargetSelector::all_operating_systems(),
            payload: UpatchPayload::RaspRuleSet {
                rule_id: "universal-rasp-sqli-base64".to_string(),
                blocked_patterns: vec![
                    "union select".into(),
                    "'; drop table".into(),
                    "or 1=1".into(),
                    "base64 -d | sh".into(),
                    "frombase64string".into(),
                ],
                target_channels: vec!["sql".into(), "tool_call".into(), "shell".into()],
            },
            unload: UpatchUnloadDescriptor {
                require_signed_unload_token: true,
                unload_nonce_hex: "11112222333344445555666677778888".to_string(),
            },
            policy: UpatchPolicyLabels {
                severity: "critical".to_string(),
                cve_ids: vec!["CWE-89".into(), "CWE-78".into()],
                cisa_kev: false,
                labels: BTreeMap::new(),
            },
            sbom_spdx_json: spdx("universal-rasp-sqli-base64-guard"),
        },
        UpatchSpec {
            identity: UpatchIdentity {
                id: "cve-2026-31431-af-alg-splice-guard".to_string(),
                version: "1.0.0".to_string(),
                description: "Linux Seccomp-BPF virtual patch blocking vulnerable AF_ALG / splice / io_uring paths".to_string(),
            },
            selector: TargetSelector {
                os_families: vec!["linux".into()],
                arches: vec!["x86_64".into(), "aarch64".into()],
                kernel_prefixes: Vec::new(),
                required_labels: BTreeMap::new(),
            },
            payload: UpatchPayload::LinuxSeccompCveFilter {
                blocked_syscalls: vec!["splice".into(), "io_uring_setup".into(), "userfaultfd".into()],
                blocked_socket_families: vec![38], // AF_ALG = 38
            },
            unload: UpatchUnloadDescriptor {
                require_signed_unload_token: true,
                unload_nonce_hex: "aaaa222233334444555566667777bbbb".to_string(),
            },
            policy: UpatchPolicyLabels {
                severity: "critical".to_string(),
                cve_ids: vec!["CVE-2026-31431".into()],
                cisa_kev: true,
                labels: BTreeMap::new(),
            },
            sbom_spdx_json: spdx("cve-2026-31431-af-alg-splice-guard"),
        },
        UpatchSpec {
            identity: UpatchIdentity {
                id: "windows-win32k-byovd-smb-guard".to_string(),
                version: "1.0.0".to_string(),
                description: "Windows WFP SMBv3/445 perimeter clamp & Win32k/BYOVD kernel shield".to_string(),
            },
            selector: TargetSelector {
                os_families: vec!["windows".into()],
                arches: vec!["x86_64".into(), "aarch64".into()],
                kernel_prefixes: Vec::new(),
                required_labels: BTreeMap::new(),
            },
            payload: UpatchPayload::WindowsWfpByovdClamp {
                blocked_driver_sha256s: vec![
                    "00000000000000000000000000000000000000000000000000000000deadb007".into(),
                ],
                block_win32k_subsystems: true,
                blocked_inbound_ports: vec![445, 135, 5985],
            },
            unload: UpatchUnloadDescriptor {
                require_signed_unload_token: true,
                unload_nonce_hex: "cccc222233334444555566667777dddd".to_string(),
            },
            policy: UpatchPolicyLabels {
                severity: "high".to_string(),
                cve_ids: vec!["CVE-2025-24983".into()],
                cisa_kev: true,
                labels: BTreeMap::new(),
            },
            sbom_spdx_json: spdx("windows-win32k-byovd-smb-guard"),
        },
        UpatchSpec {
            identity: UpatchIdentity {
                id: "macos-iokit-seatbelt-guard".to_string(),
                version: "1.0.0".to_string(),
                description: "macOS Seatbelt IOKit user-client clamp & /dev/pf perimeter guard".to_string(),
            },
            selector: TargetSelector {
                os_families: vec!["macos".into()],
                arches: vec!["aarch64".into(), "x86_64".into()],
                kernel_prefixes: Vec::new(),
                required_labels: BTreeMap::new(),
            },
            payload: UpatchPayload::MacOsSeatbeltProfile {
                denied_iokit_classes: vec!["IOSurfaceRootUserClient".into(), "AGXDeviceUserClient".into()],
                denied_mach_services: vec!["com.apple.system.opendirectoryd.membership".into()],
            },
            unload: UpatchUnloadDescriptor {
                require_signed_unload_token: true,
                unload_nonce_hex: "eeee222233334444555566667777ffff".to_string(),
            },
            policy: UpatchPolicyLabels {
                severity: "high".to_string(),
                cve_ids: vec!["CVE-2025-24200".into()],
                cisa_kev: true,
                labels: BTreeMap::new(),
            },
            sbom_spdx_json: spdx("macos-iokit-seatbelt-guard"),
        },
    ]
}

static GLOBAL_SHIRUDO_SHIELD: OnceLock<ShirudoShieldCoordinator> = OnceLock::new();

/// Returns the process-wide cross-OS [`ShirudoShieldCoordinator`].
pub fn global_shirudo_shield() -> &'static ShirudoShieldCoordinator {
    GLOBAL_SHIRUDO_SHIELD.get_or_init(|| {
        let profile = HostSelectorProfile::detect_current(format!(
            "{}-{}",
            std::env::consts::OS,
            std::env::consts::ARCH
        ));
        ShirudoShieldCoordinator::new_for_host(profile, 1)
            .expect("ShirudoShieldCoordinator initialization must succeed")
    })
}
