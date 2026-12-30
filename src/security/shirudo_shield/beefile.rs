//! Declarative Shirudo `Beefile` Parser, `.bee` Bundle Builder & SPDX 2.3 SBOM Generator.
//!
//! Parses a deterministic TOML-subset `Beefile` (zero third-party TOML crates required) describing
//! package metadata, target OS/arch/kernel selectors, mitigation payloads, and advisories, then
//! compiles and hybrid-signs `.upatch` entries into a `.bee` JSON bundle with an embedded SPDX SBOM.

use super::upatch_format::{
    encode_and_sign_upatch, OperatorKeypair, SignedUpatch, TargetSelector, UpatchFormatError,
    UpatchIdentity, UpatchPayload, UpatchPolicyLabels, UpatchSpec, UpatchUnloadDescriptor,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// Parsed `Beefile` package manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeefileManifest {
    pub package_name: String,
    pub package_version: String,
    pub description: String,
    pub license: String,
    pub upatch_id: String,
    pub payload_kind: String,
    pub os_families: Vec<String>,
    pub arches: Vec<String>,
    pub kernel_prefixes: Vec<String>,
    pub cve_ids: Vec<String>,
    pub severity: String,
    pub cisa_kev: bool,
    pub blocked_patterns: Vec<String>,
    pub blocked_ports: Vec<u16>,
    pub blocked_syscalls: Vec<String>,
    pub cedar_source: Option<String>,
}

/// Signed `.bee` package bundle containing the unmodified `Beefile`, signed `.upatch`, and SPDX SBOM.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeeBundle {
    pub format_version: u32,
    pub package_name: String,
    pub package_version: String,
    pub beefile_source: String,
    pub spdx_sbom_json: String,
    pub upatch_raw_hex: String,
    pub upatch_sha256_hex: String,
    pub bundle_sha256_hex: String,
}

fn unquote(raw: &str) -> String {
    let t = raw.trim();
    if (t.starts_with('"') && t.ends_with('"') && t.len() >= 2)
        || (t.starts_with('\'') && t.ends_with('\'') && t.len() >= 2)
    {
        t[1..t.len() - 1].to_string()
    } else {
        t.to_string()
    }
}

fn parse_string_list(raw: &str) -> Vec<String> {
    let inner = raw.trim().trim_start_matches('[').trim_end_matches(']');
    inner
        .split(',')
        .map(unquote)
        .filter(|s| !s.is_empty())
        .collect()
}

/// Parses a Shirudo-style `Beefile` (deterministic line-oriented TOML subset).
pub fn parse_beefile(source: &str) -> Result<BeefileManifest, String> {
    let mut section = String::new();
    let mut kv: BTreeMap<String, String> = BTreeMap::new();

    for (idx, line) in source.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            section = trimmed
                .trim_matches(|c| c == '[' || c == ']')
                .trim()
                .to_ascii_lowercase();
            continue;
        }
        let Some((k, v)) = trimmed.split_once('=') else {
            return Err(format!(
                "Beefile syntax error at line {}: '{}'",
                idx + 1,
                trimmed
            ));
        };
        let key = format!("{}.{}", section, k.trim().to_ascii_lowercase());
        kv.insert(key, v.trim().to_string());
    }

    let get_str = |k: &str, default: &str| -> String {
        kv.get(k)
            .map(|v| unquote(v))
            .unwrap_or_else(|| default.to_string())
    };
    let get_list =
        |k: &str| -> Vec<String> { kv.get(k).map(|v| parse_string_list(v)).unwrap_or_default() };

    let package_name = get_str("package.name", "");
    if package_name.is_empty() {
        return Err("Beefile missing required [package] name".to_string());
    }
    let package_version = get_str("package.version", "0.1.0");
    let description = get_str("package.description", "AgentOctopus Shirudo Shield Upatch");
    let license = get_str("package.license", "MIT OR Apache-2.0");
    let upatch_id = get_str("upatches.id", &package_name);
    let payload_kind = get_str("upatches.kind", "rasp_rule_set");
    let os_families = {
        let list = get_list("upatches.tree.os_families");
        if list.is_empty() {
            get_list("upatches.os_families")
        } else {
            list
        }
    };
    let arches = {
        let list = get_list("upatches.tree.arches");
        if list.is_empty() {
            let alt = get_list("upatches.arches");
            if alt.is_empty() {
                vec!["any".to_string()]
            } else {
                alt
            }
        } else {
            list
        }
    };
    let kernel_prefixes = get_list("upatches.tree.kernel_prefixes");
    let cve_ids = get_list("upatches.policy.cve_ids");
    let severity = get_str("upatches.policy.severity", "high");
    let cisa_kev = kv
        .get("upatches.policy.cisa_kev")
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"));
    let blocked_patterns = get_list("upatches.blocked_patterns");
    let blocked_ports: Vec<u16> = get_list("upatches.blocked_ports")
        .iter()
        .filter_map(|s| s.parse::<u16>().ok())
        .collect();
    let blocked_syscalls = get_list("upatches.blocked_syscalls");
    let cedar_source = kv.get("upatches.cedar_source").map(|v| unquote(v));

    Ok(BeefileManifest {
        package_name,
        package_version,
        description,
        license,
        upatch_id,
        payload_kind,
        os_families,
        arches,
        kernel_prefixes,
        cve_ids,
        severity,
        cisa_kev,
        blocked_patterns,
        blocked_ports,
        blocked_syscalls,
        cedar_source,
    })
}

/// Generates a minimal deterministic SPDX 2.3 JSON SBOM for a `.bee` package.
#[must_use]
pub fn generate_spdx_sbom(manifest: &BeefileManifest, created_at_unix: u64) -> String {
    let doc = serde_json::json!({
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": format!("{}-{}", manifest.package_name, manifest.package_version),
        "documentNamespace": format!(
            "https://agentoctopus.dev/spdx/shirudo/{}/{}",
            manifest.package_name, manifest.package_version
        ),
        "creationInfo": {
            "created_unix": created_at_unix,
            "creators": ["Tool: AgentOctopus-Shirudo-BPM-0.2.0"]
        },
        "packages": [
            {
                "SPDXID": "SPDXRef-UpatchPackage",
                "name": manifest.package_name,
                "versionInfo": manifest.package_version,
                "licenseDeclared": manifest.license,
                "downloadLocation": "NOASSERTION",
                "filesAnalyzed": false,
                "externalRefs": manifest.cve_ids.iter().map(|c| serde_json::json!({
                    "referenceCategory": "SECURITY",
                    "referenceType": "cve",
                    "referenceLocator": c
                })).collect::<Vec<_>>()
            }
        ]
    });
    serde_json::to_string_pretty(&doc).unwrap_or_else(|_| "{}".to_string())
}

/// Compiles and hybrid-signs a `Beefile` into a `.bee` bundle + [`SignedUpatch`].
pub fn build_bee_bundle(
    beefile_source: &str,
    keypair: &OperatorKeypair,
    created_at_unix: u64,
) -> Result<(BeeBundle, SignedUpatch), UpatchFormatError> {
    let manifest = parse_beefile(beefile_source)
        .map_err(|e| UpatchFormatError::MalformedJson("Beefile", e))?;
    let sbom = generate_spdx_sbom(&manifest, created_at_unix);

    let payload = match manifest.payload_kind.as_str() {
        "cedar_forbid_policy" => UpatchPayload::CedarForbidPolicy {
            policy_id: manifest.upatch_id.clone(),
            cedar_source: manifest.cedar_source.clone().unwrap_or_else(|| {
                "forbid(principal, action == Action::\"DangerousExec\", resource);".to_string()
            }),
        },
        "network_perimeter_rules" => UpatchPayload::NetworkPerimeterRules {
            blocked_ports: manifest.blocked_ports.clone(),
            blocked_cidrs: manifest.blocked_patterns.clone(),
            preserve_loopback: true,
        },
        "linux_seccomp_cve_filter" => UpatchPayload::LinuxSeccompCveFilter {
            blocked_syscalls: manifest.blocked_syscalls.clone(),
            blocked_socket_families: manifest.blocked_ports.clone(),
        },
        "windows_wfp_byovd_clamp" => UpatchPayload::WindowsWfpByovdClamp {
            blocked_driver_sha256s: manifest.blocked_patterns.clone(),
            block_win32k_subsystems: true,
            blocked_inbound_ports: manifest.blocked_ports.clone(),
        },
        "macos_seatbelt_profile" => UpatchPayload::MacOsSeatbeltProfile {
            denied_iokit_classes: manifest.blocked_patterns.clone(),
            denied_mach_services: manifest.blocked_syscalls.clone(),
        },
        _ => UpatchPayload::RaspRuleSet {
            rule_id: manifest.upatch_id.clone(),
            blocked_patterns: manifest.blocked_patterns.clone(),
            target_channels: vec!["tool_call".into(), "sql".into(), "shell".into()],
        },
    };

    let mut nonce = [0u8; 16];
    for b in &mut nonce {
        *b = rand::random::<u8>();
    }

    let spec = UpatchSpec {
        identity: UpatchIdentity {
            id: manifest.upatch_id.clone(),
            version: manifest.package_version.clone(),
            description: manifest.description.clone(),
        },
        selector: TargetSelector {
            os_families: manifest.os_families.clone(),
            arches: manifest.arches.clone(),
            kernel_prefixes: manifest.kernel_prefixes.clone(),
            required_labels: BTreeMap::new(),
        },
        payload,
        unload: UpatchUnloadDescriptor {
            require_signed_unload_token: true,
            unload_nonce_hex: hex::encode(nonce),
        },
        policy: UpatchPolicyLabels {
            severity: manifest.severity.clone(),
            cve_ids: manifest.cve_ids.clone(),
            cisa_kev: manifest.cisa_kev,
            labels: BTreeMap::new(),
        },
        sbom_spdx_json: sbom.clone(),
    };

    let signed = encode_and_sign_upatch(&spec, keypair, created_at_unix)?;
    let upatch_raw_hex = hex::encode(&signed.raw_container_bytes);

    let mut bundle_h = Sha256::new();
    bundle_h.update(beefile_source.as_bytes());
    bundle_h.update(b"|");
    bundle_h.update(signed.container_sha256_hex.as_bytes());
    let bundle_sha256_hex = hex::encode(bundle_h.finalize());

    let bundle = BeeBundle {
        format_version: 1,
        package_name: manifest.package_name,
        package_version: manifest.package_version,
        beefile_source: beefile_source.to_string(),
        spdx_sbom_json: sbom,
        upatch_raw_hex,
        upatch_sha256_hex: signed.container_sha256_hex.clone(),
        bundle_sha256_hex,
    };

    Ok((bundle, signed))
}
