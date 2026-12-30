//! CLI subcommand handler for `octopus shield` (Cross-OS Shirudo Live-Micropatch Platform).

use crate::cli::{EXIT_PREFLIGHT_DENIED, EXIT_SANDBOX_FAILURE};
use crate::security::shirudo_shield::{
    build_bee_bundle, builtin_starter_upatch_specs, global_shirudo_shield,
    verify_attestation_quote, AttestationExpectation, AttestationQuote, BeeBundle, OperatorKeypair,
    OperatorPublicKey,
};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

pub fn print_shield_help() {
    println!(
        "octopus shield — Cross-OS Shirudo Live-Micropatch & Attestation Platform\n\
         (Windows, Linux, macOS, BSD | Hybrid Ed25519 + NIST FIPS 204 ML-DSA-65)\n\n\
         USAGE:\n\
         \x20 octopus shield keygen --out-dir <DIR> [--key-id <ID>]\n\
         \x20 octopus shield build --beefile <PATH> --key <PRIVKEY_JSON> --out <OUT.bee>\n\
         \x20 octopus shield status [--json] [--otel]\n\
         \x20 octopus shield attest [--nonce <HEX>] [--out <QUOTE.json>]\n\
         \x20 octopus shield attest-verify --quote <QUOTE.json> --pubkey <PUBKEY.json> [--nonce <HEX>] [--require-hardware-tpm]\n\
         \x20 octopus shield starters [--json]\n"
    );
}

pub fn execute_shield_cli(args: &[String]) -> i32 {
    if args.is_empty() || matches!(args[0].as_str(), "--help" | "-h" | "help") {
        print_shield_help();
        return 0;
    }

    match args[0].as_str() {
        "keygen" => {
            let mut out_dir = PathBuf::from(".");
            let mut key_id = "operator-primary-v1".to_string();
            let mut i = 1;
            while i < args.len() {
                if args[i] == "--out-dir" && i + 1 < args.len() {
                    out_dir = PathBuf::from(&args[i + 1]);
                    i += 2;
                } else if args[i] == "--key-id" && i + 1 < args.len() {
                    key_id = args[i + 1].clone();
                    i += 2;
                } else {
                    i += 1;
                }
            }
            let kp = match OperatorKeypair::generate(&key_id) {
                Ok(k) => k,
                Err(e) => {
                    eprintln!("[octopus shield] keygen failed: {e}");
                    return EXIT_SANDBOX_FAILURE;
                }
            };
            if let Err(e) = std::fs::create_dir_all(&out_dir) {
                eprintln!("[octopus shield] mkdir failed: {e}");
                return EXIT_SANDBOX_FAILURE;
            }
            let priv_path = out_dir.join(format!("{key_id}.private.json"));
            let pub_path = out_dir.join(format!("{key_id}.public.json"));
            let priv_json = serde_json::to_string_pretty(&kp).unwrap_or_default();
            let pub_json = serde_json::to_string_pretty(&kp.public_key()).unwrap_or_default();
            if let Err(e) = std::fs::write(&priv_path, priv_json) {
                eprintln!("[octopus shield] failed writing private key: {e}");
                return EXIT_SANDBOX_FAILURE;
            }
            if let Err(e) = std::fs::write(&pub_path, pub_json) {
                eprintln!("[octopus shield] failed writing public key: {e}");
                return EXIT_SANDBOX_FAILURE;
            }
            println!(
                "Generated Hybrid Ed25519 + ML-DSA-65 operator keypair:\n  Private: {}\n  Public : {}",
                priv_path.display(),
                pub_path.display()
            );
            0
        }
        "build" => {
            let mut beefile_path: Option<PathBuf> = None;
            let mut key_path: Option<PathBuf> = None;
            let mut out_path: Option<PathBuf> = None;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--beefile" if i + 1 < args.len() => {
                        beefile_path = Some(PathBuf::from(&args[i + 1]));
                        i += 2;
                    }
                    "--key" if i + 1 < args.len() => {
                        key_path = Some(PathBuf::from(&args[i + 1]));
                        i += 2;
                    }
                    "--out" if i + 1 < args.len() => {
                        out_path = Some(PathBuf::from(&args[i + 1]));
                        i += 2;
                    }
                    _ => i += 1,
                }
            }
            let (Some(bf), Some(kp_p), Some(out_p)) = (beefile_path, key_path, out_path) else {
                eprintln!("[octopus shield] build requires --beefile <PATH> --key <PRIVKEY_JSON> --out <OUT.bee>");
                return EXIT_PREFLIGHT_DENIED;
            };
            let bf_src = match std::fs::read_to_string(&bf) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("[octopus shield] cannot read Beefile: {e}");
                    return EXIT_SANDBOX_FAILURE;
                }
            };
            let kp_raw = match std::fs::read_to_string(&kp_p) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("[octopus shield] cannot read operator private key: {e}");
                    return EXIT_SANDBOX_FAILURE;
                }
            };
            let kp: OperatorKeypair = match serde_json::from_str(&kp_raw) {
                Ok(k) => k,
                Err(e) => {
                    eprintln!("[octopus shield] invalid private key JSON: {e}");
                    return EXIT_PREFLIGHT_DENIED;
                }
            };
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let (bundle, _signed): (BeeBundle, _) = match build_bee_bundle(&bf_src, &kp, now) {
                Ok(res) => res,
                Err(e) => {
                    eprintln!("[octopus shield] build failed: {e}");
                    return EXIT_SANDBOX_FAILURE;
                }
            };
            let json = serde_json::to_string_pretty(&bundle).unwrap_or_default();
            if let Err(e) = std::fs::write(&out_p, json) {
                eprintln!("[octopus shield] cannot write bundle: {e}");
                return EXIT_SANDBOX_FAILURE;
            }
            println!(
                "Built signed .bee bundle: {} (upatch_sha256={})",
                out_p.display(),
                bundle.upatch_sha256_hex
            );
            0
        }
        "status" => {
            let want_otel = args.iter().any(|a| a == "--otel");
            let shield = global_shirudo_shield();
            if want_otel {
                match shield.emit_otlp_keepalive("status-keepalive") {
                    Ok(rec) => {
                        println!("{}", serde_json::to_string_pretty(&rec).unwrap_or_default());
                        0
                    }
                    Err(e) => {
                        eprintln!("[octopus shield] keepalive failed: {e}");
                        EXIT_SANDBOX_FAILURE
                    }
                }
            } else {
                let st = shield.status_report();
                println!("{}", serde_json::to_string_pretty(&st).unwrap_or_default());
                0
            }
        }
        "attest" => {
            let mut nonce = "0000000000000000".to_string();
            let mut out_path: Option<PathBuf> = None;
            let mut i = 1;
            while i < args.len() {
                if args[i] == "--nonce" && i + 1 < args.len() {
                    nonce = args[i + 1].clone();
                    i += 2;
                } else if args[i] == "--out" && i + 1 < args.len() {
                    out_path = Some(PathBuf::from(&args[i + 1]));
                    i += 2;
                } else {
                    i += 1;
                }
            }
            match global_shirudo_shield().attest(&nonce) {
                Ok(quote) => {
                    let json = serde_json::to_string_pretty(&quote).unwrap_or_default();
                    if let Some(p) = out_path {
                        if let Err(e) = std::fs::write(&p, &json) {
                            eprintln!("[octopus shield] failed writing quote: {e}");
                            return EXIT_SANDBOX_FAILURE;
                        }
                        println!("Wrote attestation quote to {}", p.display());
                    } else {
                        println!("{json}");
                    }
                    0
                }
                Err(e) => {
                    eprintln!("[octopus shield] attest failed: {e}");
                    EXIT_SANDBOX_FAILURE
                }
            }
        }
        "attest-verify" => {
            let mut quote_path: Option<PathBuf> = None;
            let mut pubkey_path: Option<PathBuf> = None;
            let mut expected_nonce: Option<String> = None;
            let mut require_hw = false;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--quote" if i + 1 < args.len() => {
                        quote_path = Some(PathBuf::from(&args[i + 1]));
                        i += 2;
                    }
                    "--pubkey" if i + 1 < args.len() => {
                        pubkey_path = Some(PathBuf::from(&args[i + 1]));
                        i += 2;
                    }
                    "--nonce" if i + 1 < args.len() => {
                        expected_nonce = Some(args[i + 1].clone());
                        i += 2;
                    }
                    "--require-hardware-tpm" => {
                        require_hw = true;
                        i += 1;
                    }
                    _ => i += 1,
                }
            }
            let (Some(qp), Some(pkp)) = (quote_path, pubkey_path) else {
                eprintln!("[octopus shield] attest-verify requires --quote <FILE> --pubkey <FILE>");
                return EXIT_PREFLIGHT_DENIED;
            };
            let quote: AttestationQuote = match std::fs::read_to_string(&qp)
                .ok()
                .and_then(|s| serde_json::from_str(&s).ok())
            {
                Some(q) => q,
                None => {
                    eprintln!("[octopus shield] invalid quote file");
                    return EXIT_PREFLIGHT_DENIED;
                }
            };
            let pubkey: OperatorPublicKey = match std::fs::read_to_string(&pkp)
                .ok()
                .and_then(|s| serde_json::from_str(&s).ok())
            {
                Some(k) => k,
                None => {
                    eprintln!("[octopus shield] invalid pubkey file");
                    return EXIT_PREFLIGHT_DENIED;
                }
            };
            let exp = AttestationExpectation {
                expected_nonce_hex: expected_nonce,
                require_hardware_tpm: require_hw,
                require_zero_tamper: true,
                ..Default::default()
            };
            match verify_attestation_quote(&quote, &pubkey, &exp) {
                Ok(()) => {
                    println!(
                        "ATTESTATION VERIFIED OK (backend={}, pcr={}, events={})",
                        quote.body.attestation_backend.as_str(),
                        quote.body.pcr_digest_hex,
                        quote.body.pcr_event_count
                    );
                    0
                }
                Err(e) => {
                    eprintln!("ATTESTATION VERIFICATION FAILED: {e}");
                    EXIT_PREFLIGHT_DENIED
                }
            }
        }
        "starters" => {
            let specs = builtin_starter_upatch_specs();
            println!(
                "{}",
                serde_json::to_string_pretty(&specs).unwrap_or_default()
            );
            0
        }
        other => {
            eprintln!("[octopus shield] unknown action '{other}'. Run 'octopus shield --help'.");
            EXIT_PREFLIGHT_DENIED
        }
    }
}
