//! Cross-OS Integration & Negative-Control Tests for AgentOctopus Shirudo Shield.

use agent_octopus::security::shirudo_shield::{
    build_bee_bundle, builtin_starter_upatch_specs, decode_and_verify_upatch,
    encode_and_sign_upatch, verify_attestation_quote, AttestationExpectation,
    AttestationVerifyError, HostSelectorProfile, OperatorKeypair, RuntimeObservationEvent,
    ShieldHealthStatus, ShirudoShieldCoordinator, SignedUnloadToken, SignedUpatchTree,
    UpatchBinaryHeader, UpatchTreeEntry, UpatchTreeOp, UPATCH_FILE_MAX,
};
use std::collections::BTreeMap;

const SAMPLE_BEEFILE: &str = r#"
[package]
name = "universal-sqli-shield"
version = "1.2.0"
description = "Cross-OS RT-ASP SQLi & Base64 Shell Shield"
license = "MIT OR Apache-2.0"

[[upatches]]
id = "universal-sqli-shield"
kind = "rasp_rule_set"
blocked_patterns = ["union select", "base64 -d | sh"]

[upatches.tree]
os_families = ["windows", "linux", "macos", "freebsd"]
arches = ["x86_64", "aarch64"]

[[upatches.policy]]
severity = "critical"
cve_ids = ["CWE-89", "CWE-78"]
cisa_kev = true
"#;

#[test]
fn hybrid_ed25519_mldsa65_upatch_roundtrip_and_tamper_rejection() {
    let kp = OperatorKeypair::generate("op-test-1").expect("keygen");
    let spec = builtin_starter_upatch_specs()[0].clone();

    let signed = encode_and_sign_upatch(&spec, &kp, 1_770_000_000).expect("sign");
    let decoded = decode_and_verify_upatch(&signed.raw_container_bytes, &kp.public_key())
        .expect("verify valid signed upatch");
    assert_eq!(decoded.spec.identity.id, spec.identity.id);

    // 1-bit payload tamper MUST fail closed
    let mut tampered = signed.raw_container_bytes.clone();
    tampered[40] ^= 0x01;
    assert!(decode_and_verify_upatch(&tampered, &kp.public_key()).is_err());

    // Wrong operator key MUST fail closed
    let rogue = OperatorKeypair::generate("op-test-1").expect("rogue keygen");
    assert!(decode_and_verify_upatch(&signed.raw_container_bytes, &rogue.public_key()).is_err());

    // Oversized container (> 16 MiB) MUST fail closed cleanly
    let oversized = vec![0u8; UPATCH_FILE_MAX + 1];
    assert!(UpatchBinaryHeader::parse(&oversized).is_err());
}

#[test]
fn sealed_keyring_enforces_tamper_counters_foreign_unload_refusal_and_signed_unload() {
    let kp = OperatorKeypair::generate("op-sealed").expect("keygen");
    let host = HostSelectorProfile::detect_current("test-kernel-6.12");
    let coord = ShirudoShieldCoordinator::new_for_host(host, 1).expect("coordinator");

    let (bundle, signed) = build_bee_bundle(SAMPLE_BEEFILE, &kp, 1_770_000_100).expect("build bee");
    assert!(bundle.spdx_sbom_json.contains("SPDX-2.3"));

    // Unsealed keyring MUST reject load fail-closed
    assert!(coord
        .load_upatch_bytes(&signed.raw_container_bytes)
        .is_err());
    assert_eq!(coord.status_report().status, ShieldHealthStatus::Tampered);

    // Fresh sealed coordinator starts clean (`ok`)
    let coord2 = ShirudoShieldCoordinator::new_for_host(
        HostSelectorProfile::detect_current("test-kernel-6.12"),
        2,
    )
    .expect("coord2");
    let kr_digest = coord2.init_and_seal(vec![kp.public_key()]).expect("seal");
    assert_eq!(coord2.status_report().status, ShieldHealthStatus::Ok);

    // Load verified upatch -> active + runtime enforcement blocks SQLi
    let handle = coord2
        .load_upatch_bytes(&signed.raw_container_bytes)
        .expect("load verified upatch");
    assert_eq!(handle.upatch_id, "universal-sqli-shield");

    let sqli_ev = RuntimeObservationEvent {
        channel: "sql".into(),
        subject: "query".into(),
        detail: "SELECT * FROM users UNION SELECT password FROM admins".into(),
        port: None,
        syscall: None,
        driver_sha256: None,
    };
    let dec = coord2.evaluate_runtime_event(&sqli_ev);
    assert!(!dec.allowed);
    assert_eq!(
        dec.matched_upatch_id.as_deref(),
        Some("universal-sqli-shield")
    );

    // Valid quote before any tamper verifies offline with require_zero_tamper = true
    let quote = coord2.attest("deadbeefcafebabe").expect("attest");
    let exp = AttestationExpectation {
        expected_nonce_hex: Some("deadbeefcafebabe".into()),
        expected_keyring_digest_hex: Some(kr_digest),
        required_upatch_ids: vec!["universal-sqli-shield".into()],
        require_hardware_tpm: false,
        require_zero_tamper: true,
        min_reset_count: 2,
    };
    verify_attestation_quote(&quote, &coord2.attestation_pubkey(), &exp)
        .expect("offline quote verification must pass");

    // Tampered PCR event log MUST fail offline verification
    let mut forged_quote = quote.clone();
    forged_quote.event_log[0].subject_id = "forged".into();
    assert!(matches!(
        verify_attestation_quote(&forged_quote, &coord2.attestation_pubkey(), &exp),
        Err(AttestationVerifyError::PcrReplayMismatch { .. })
    ));

    // Foreign unload without signed UNLD token MUST fail closed and latch status Tampered
    assert!(coord2.unload_upatch("universal-sqli-shield", None).is_err());
    let st_after_foreign = coord2.status_report();
    assert_eq!(st_after_foreign.status, ShieldHealthStatus::Tampered);
    assert_eq!(
        st_after_foreign.tamper_counters.unauthorized_unload_attempt,
        1
    );
    assert_eq!(st_after_foreign.loaded_upatches.len(), 1);

    // Keyring mutation after seal MUST fail closed & increment keyring_mutation_blocked
    let rogue_kp = OperatorKeypair::generate("rogue-op").expect("rogue");
    assert!(coord2.try_add_operator_key(rogue_kp.public_key()).is_err());
    assert_eq!(
        coord2
            .status_report()
            .tamper_counters
            .keyring_mutation_blocked,
        1
    );

    // Valid operator-signed UNLD token detaches cleanly
    let unload_tok = SignedUnloadToken::issue(
        &handle.upatch_id,
        &handle.unload_nonce_hex,
        1_770_000_200,
        &kp,
    )
    .expect("issue unload token");
    coord2
        .unload_upatch("universal-sqli-shield", Some(&unload_tok))
        .expect("signed unload must succeed");
    assert!(coord2.status_report().loaded_upatches.is_empty());
}

#[test]
fn cross_os_upatch_tree_sync_filters_by_os_and_rejects_rollback() {
    let kp = OperatorKeypair::generate("op-tree").expect("keygen");
    let specs = builtin_starter_upatch_specs();
    let mut entries = Vec::new();
    for (idx, spec) in specs.iter().enumerate() {
        let signed = encode_and_sign_upatch(spec, &kp, 1_770_001_000 + idx as u64).expect("sign");
        entries.push(UpatchTreeEntry {
            sequence: (idx as u64) + 1,
            op: UpatchTreeOp::Add {
                upatch_id: spec.identity.id.clone(),
                upatch_sha256_hex: signed.container_sha256_hex.clone(),
                selector: spec.selector.clone(),
                upatch_raw_hex: hex::encode(&signed.raw_container_bytes),
            },
        });
    }
    let tree = SignedUpatchTree::build_and_sign("fleet-main", entries, &kp).expect("sign tree");

    // Test every OS target profile deterministically (Windows, Linux, macOS)
    for (os, expected_specific) in [
        ("windows", "windows-win32k-byovd-smb-guard"),
        ("linux", "cve-2026-31431-af-alg-splice-guard"),
        ("macos", "macos-iokit-seatbelt-guard"),
    ] {
        let host = HostSelectorProfile {
            os_family: os.into(),
            arch: "x86_64".into(),
            kernel_release: "6.12.0".into(),
            labels: BTreeMap::new(),
        };
        let coord = ShirudoShieldCoordinator::new_for_host(host, 1).expect("coord");
        coord.init_and_seal(vec![kp.public_key()]).expect("seal");
        let sync = coord
            .sync_upatch_tree(&tree, &kp.public_key())
            .expect("sync");
        assert!(sync
            .loaded_ids
            .contains(&"universal-rasp-sqli-base64-guard".to_string()));
        assert!(sync.loaded_ids.contains(&expected_specific.to_string()));
        assert_eq!(
            sync.loaded_ids.len(),
            2,
            "OS {os} should load universal + OS-specific upatch"
        );

        // Rollback to an older tree snapshot (sequence 1 < 4) MUST fail closed
        let stale_tree =
            SignedUpatchTree::build_and_sign("fleet-main", vec![tree.entries[0].clone()], &kp)
                .expect("stale tree");
        assert!(coord
            .sync_upatch_tree(&stale_tree, &kp.public_key())
            .is_err());
        assert_eq!(coord.status_report().status, ShieldHealthStatus::Tampered);

        // OTLP Keepalive envelope carries valid cryptographic shirudo.quote
        let ka = coord
            .emit_otlp_keepalive("keepalive-nonce-1")
            .expect("keepalive");
        assert_eq!(ka.schema, "shirudo.keepalive.v1");
        assert_eq!(ka.shirudo_quote.body.nonce_hex, "keepalive-nonce-1");
    }
}
