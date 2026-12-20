//! Offline CAGE Governance Evidence Verifier & CLI (`octopus cage ...`).
//!
//! Subcommands:
//! - `octopus cage verify-bundle --bundle <FILE> [--jwks <FILE>] [--json]`
//! - `octopus cage export-bundle --out <FILE> [--audit-log <FILE>] [--json]`
//! - `octopus cage proof-status [--json]`

use crate::security::audit::{AuditRecord, SecurityAuditLog};
use crate::security::cage_governance::{
    CageGovernanceEngine, CageRoutingSeal, FormalBfsModel, RoutingSealSigner,
};
use crate::security::cage_substrate::{base64url_decode_no_pad, CageSubstrateState};
use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;

/// Portable offline-verifiable CAGE evidence bundle.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CageEvidenceBundle {
    pub schema_version: String,
    pub exported_at_secs: u64,
    pub policy_version_id: String,
    pub jwks: serde_json::Value,
    pub audit_records: Vec<AuditRecord>,
    pub seals: Vec<CageRoutingSeal>,
    pub proof_status: crate::security::cage_governance::ProofStatusResponse,
}

/// Verification verdict emitted by `verify_cage_bundle`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CageBundleVerificationReport {
    pub verified: bool,
    pub audit_chain_valid: bool,
    pub audit_records_checked: usize,
    pub seals_checked: usize,
    pub seals_valid: usize,
    pub proof_no_direct_bind_proven: bool,
    pub failures: Vec<String>,
}

/// Extracts an Ed25519 `VerifyingKey` from a JWKS JSON object matching optional `kid`.
pub fn extract_ed25519_key_from_jwks(
    jwks: &serde_json::Value,
    kid: Option<&str>,
) -> Result<VerifyingKey, String> {
    let keys = jwks
        .get("keys")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "JWKS missing 'keys' array".to_string())?;
    for key in keys {
        let kty = key.get("kty").and_then(|v| v.as_str()).unwrap_or("");
        let crv = key.get("crv").and_then(|v| v.as_str()).unwrap_or("");
        if kty != "OKP" || crv != "Ed25519" {
            continue;
        }
        if let Some(expected_kid) = kid {
            let key_kid = key.get("kid").and_then(|v| v.as_str()).unwrap_or("");
            if key_kid != expected_kid {
                continue;
            }
        }
        let x_b64 = key
            .get("x")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "Ed25519 JWK missing 'x' public key coordinate".to_string())?;
        let raw = base64url_decode_no_pad(x_b64)?;
        let arr: [u8; 32] = raw
            .try_into()
            .map_err(|_| "Ed25519 JWK 'x' coordinate is not 32 bytes".to_string())?;
        return VerifyingKey::from_bytes(&arr)
            .map_err(|e| format!("Invalid Ed25519 public key in JWKS: {e}"));
    }
    Err("No matching Ed25519 OKP key found in JWKS".to_string())
}

/// Verifies a [`CageEvidenceBundle`] completely offline using only the public JWKS:
/// 1. Recomputes the full SHA-256 hash chain over `audit_records` from genesis.
/// 2. Verifies every `EdDSA` routing seal's Ed25519 signature against the public JWKS,
///    TTL invariant, and membership of `seal.record_hash` in the verified audit chain.
/// 3. Re-runs the 34-state `FormalBfsModel` to verify `no_direct_bind_proven == true`.
#[must_use]
pub fn verify_cage_bundle(
    bundle: &CageEvidenceBundle,
    override_jwks: Option<&serde_json::Value>,
) -> CageBundleVerificationReport {
    let mut failures = Vec::new();
    let jwks = override_jwks.unwrap_or(&bundle.jwks);

    // 1. Verify full SHA-256 hash chain over audit records
    let mut expected_prev =
        "GENESIS_AUDIT_ROOT_000000000000000000000000000000000000000000000000".to_string();
    let mut verified_hashes: HashSet<String> = HashSet::new();
    let mut audit_chain_valid = true;

    for (idx, rec) in bundle.audit_records.iter().enumerate() {
        if rec.prev_hash != expected_prev {
            audit_chain_valid = false;
            failures.push(format!(
                "Audit chain prev_hash mismatch at record {idx}: expected '{expected_prev}', got '{}'",
                rec.prev_hash
            ));
            break;
        }
        let mut hasher = Sha256::new();
        hasher.update(rec.prev_hash.as_bytes());
        hasher.update(rec.event_type.as_bytes());
        hasher.update(rec.agent_id.as_bytes());
        hasher.update(rec.details.as_bytes());
        hasher.update(rec.decision.as_bytes());
        hasher.update(rec.timestamp_secs.to_le_bytes());
        let computed = hex::encode(hasher.finalize());
        if computed != rec.record_hash {
            audit_chain_valid = false;
            failures.push(format!(
                "Audit record {idx} SHA-256 digest mismatch: computed '{computed}', stored '{}'",
                rec.record_hash
            ));
            break;
        }
        verified_hashes.insert(rec.record_hash.clone());
        expected_prev = rec.record_hash.clone();
    }

    // 2. Verify every routing seal offline against public JWKS + verified audit hashes
    let mut seals_valid = 0usize;
    for seal in &bundle.seals {
        if !seal.validate_format() {
            failures.push(format!(
                "Seal '{}' failed format/TTL invariant",
                seal.seal_id
            ));
            continue;
        }
        if !verified_hashes.contains(&seal.record_hash) {
            failures.push(format!(
                "Seal '{}' references unanchored audit record_hash '{}'",
                seal.seal_id, seal.record_hash
            ));
            continue;
        }
        if seal.alg != "EdDSA" {
            failures.push(format!(
                "Seal '{}' uses non-asymmetric algorithm '{}' (offline verification requires EdDSA)",
                seal.seal_id, seal.alg
            ));
            continue;
        }
        match extract_ed25519_key_from_jwks(jwks, seal.kid.as_deref()) {
            Ok(vk) => {
                if RoutingSealSigner::verify_ed25519_with_public_key(seal, &vk) {
                    seals_valid += 1;
                } else {
                    failures.push(format!(
                        "Seal '{}' failed Ed25519 cryptographic signature verification",
                        seal.seal_id
                    ));
                }
            }
            Err(e) => {
                failures.push(format!(
                    "Seal '{}' JWKS key resolution failed: {e}",
                    seal.seal_id
                ));
            }
        }
    }

    // 3. Verify 34-state BFS NoDirectBind formal model independently
    let bfs = FormalBfsModel::explore_gated_model();
    let proof_ok = bfs.is_proven() && bundle.proof_status.no_direct_bind_proven;
    if !proof_ok {
        failures.push("34-state NoDirectBind BFS formal model check failed".to_string());
    }

    let verified =
        audit_chain_valid && seals_valid == bundle.seals.len() && proof_ok && failures.is_empty();

    CageBundleVerificationReport {
        verified,
        audit_chain_valid,
        audit_records_checked: bundle.audit_records.len(),
        seals_checked: bundle.seals.len(),
        seals_valid,
        proof_no_direct_bind_proven: proof_ok,
        failures,
    }
}

/// Executes `octopus cage <verify-bundle|export-bundle|proof-status> [OPTIONS]`.
pub fn execute_cage_cli(sub_args: &[String]) -> i32 {
    if sub_args.is_empty() || matches!(sub_args[0].as_str(), "-h" | "--help" | "help") {
        println!(
            "octopus cage — Offline CAGE Governance Verifier & Evidence Bundle CLI\n\n\
             USAGE:\n\
             \x20 octopus cage verify-bundle --bundle <FILE> [--jwks <FILE>] [--json]\n\
             \x20 octopus cage export-bundle --out <FILE> [--audit-log <FILE>] [--json]\n\
             \x20 octopus cage proof-status [--json]"
        );
        return 0;
    }

    let json_mode = sub_args.iter().any(|a| a == "--json");
    match sub_args[0].as_str() {
        "proof-status" => {
            let engine = CageGovernanceEngine::default();
            let status = engine.proof_status();
            if json_mode {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&status).unwrap_or_else(|_| "{}".to_string())
                );
            } else {
                println!(
                    "CAGE Formal Model: {} | reachable_states={} | no_direct_bind_proven={} | counterexample={} | proof_hash={}",
                    status.model,
                    status.reachable_states,
                    status.no_direct_bind_proven,
                    status.counterexample_detected,
                    status.proof_hash
                );
            }
            if status.no_direct_bind_proven {
                0
            } else {
                1
            }
        }
        "export-bundle" => {
            let mut out_path: Option<PathBuf> = None;
            let mut audit_path: Option<PathBuf> = None;
            let mut i = 1;
            while i < sub_args.len() {
                match sub_args[i].as_str() {
                    "--out" => {
                        if let Some(v) = sub_args.get(i + 1) {
                            out_path = Some(PathBuf::from(v));
                            i += 2;
                            continue;
                        }
                    }
                    "--audit-log" => {
                        if let Some(v) = sub_args.get(i + 1) {
                            audit_path = Some(PathBuf::from(v));
                            i += 2;
                            continue;
                        }
                    }
                    "--json" => {}
                    other => {
                        eprintln!("[octopus cage] unknown option '{other}'");
                        return 2;
                    }
                }
                i += 1;
            }
            let Some(out_file) = out_path else {
                eprintln!("[octopus cage] export-bundle requires --out <FILE>");
                return 2;
            };
            let audit_log = match audit_path {
                Some(p) => std::sync::Arc::new(SecurityAuditLog::with_disk_persistence(p)),
                None => std::sync::Arc::new(SecurityAuditLog::new()),
            };
            let substrate = CageSubstrateState::default();
            let engine = CageGovernanceEngine::with_default_policy_ed25519(
                std::sync::Arc::clone(&audit_log),
                (*substrate.signing_key).clone(),
                substrate.ed25519_kid.clone(),
                None,
                None,
                None,
                None,
            );
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let bundle = CageEvidenceBundle {
                schema_version: "1.0".to_string(),
                exported_at_secs: now,
                policy_version_id: engine.active_policy_version(),
                jwks: substrate.jwks_cache.clone(),
                audit_records: audit_log.get_entries(),
                seals: Vec::new(),
                proof_status: engine.proof_status(),
            };
            let serialized = match serde_json::to_string_pretty(&bundle) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("[octopus cage] serialization failed: {e}");
                    return 1;
                }
            };
            if let Err(e) = fs::write(&out_file, serialized) {
                eprintln!(
                    "[octopus cage] failed writing '{}': {e}",
                    out_file.display()
                );
                return 1;
            }
            if json_mode {
                println!(
                    "{}",
                    serde_json::json!({
                        "status": "EXPORTED",
                        "out": out_file.display().to_string(),
                        "audit_records": bundle.audit_records.len(),
                        "policy_version_id": bundle.policy_version_id,
                    })
                );
            } else {
                println!(
                    "Exported CAGE evidence bundle to {} ({} audit records)",
                    out_file.display(),
                    bundle.audit_records.len()
                );
            }
            0
        }
        "verify-bundle" => {
            let mut bundle_path: Option<PathBuf> = None;
            let mut jwks_path: Option<PathBuf> = None;
            let mut i = 1;
            while i < sub_args.len() {
                match sub_args[i].as_str() {
                    "--bundle" => {
                        if let Some(v) = sub_args.get(i + 1) {
                            bundle_path = Some(PathBuf::from(v));
                            i += 2;
                            continue;
                        }
                    }
                    "--jwks" => {
                        if let Some(v) = sub_args.get(i + 1) {
                            jwks_path = Some(PathBuf::from(v));
                            i += 2;
                            continue;
                        }
                    }
                    "--json" => {}
                    other => {
                        eprintln!("[octopus cage] unknown option '{other}'");
                        return 2;
                    }
                }
                i += 1;
            }
            let Some(b_path) = bundle_path else {
                eprintln!("[octopus cage] verify-bundle requires --bundle <FILE>");
                return 2;
            };
            let raw = match fs::read_to_string(&b_path) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("[octopus cage] failed reading '{}': {e}", b_path.display());
                    return 1;
                }
            };
            let bundle: CageEvidenceBundle = match serde_json::from_str(&raw) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("[octopus cage] invalid bundle JSON: {e}");
                    return 1;
                }
            };
            let override_jwks: Option<serde_json::Value> = match jwks_path {
                Some(jp) => match fs::read_to_string(&jp)
                    .ok()
                    .and_then(|s| serde_json::from_str(&s).ok())
                {
                    Some(v) => Some(v),
                    None => {
                        eprintln!("[octopus cage] failed loading JWKS from '{}'", jp.display());
                        return 1;
                    }
                },
                None => None,
            };
            let report = verify_cage_bundle(&bundle, override_jwks.as_ref());
            if json_mode {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_string())
                );
            } else {
                println!(
                    "CAGE Bundle Verification: verified={} | audit_chain_valid={} ({} records) | seals={}/{} | proof_ok={}",
                    report.verified,
                    report.audit_chain_valid,
                    report.audit_records_checked,
                    report.seals_valid,
                    report.seals_checked,
                    report.proof_no_direct_bind_proven
                );
                for f in &report.failures {
                    eprintln!("  FAIL: {f}");
                }
            }
            if report.verified {
                0
            } else {
                1
            }
        }
        other => {
            eprintln!(
                "[octopus cage] unknown action '{other}' (expected verify-bundle|export-bundle|proof-status)"
            );
            2
        }
    }
}
