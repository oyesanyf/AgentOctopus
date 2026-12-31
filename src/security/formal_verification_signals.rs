//! Pure-Rust Multi-Prover Verification Signal Engine (`src/security/formal_verification_signals.rs`).
//!
//! Enforces AgentOctopus's standalone deterministic formal verification gate across all 9
//! formal ecosystems (`lean4`, `bend2`, `dafny`, `verus`, `fstar`, `kani`, `aeneas`, `rocq`,
//! `isabelle`) and STRIDE archive summaries:
//! - Standalone Windows MSI & multi-OS bundle compatible (zero Python or repo-source requirement
//!   for SHA-256 manifest + static escape-hatch verification).
//! - Dual verification: constant-time SHA-256 check of `formal/proof_manifest.json` + exact
//!   1-to-1 entry parity against compiled-in pinned SHA-256 digests.
//! - Fail-closed symlink rejection across every path segment, `<= 2 MiB` file size cap
//!   (`<= 512 KiB` manifest cap), and strict UTF-8 validation.
//! - Comment-, string-, raw-string-, and Isabelle-cartouche-stripped static escape-hatch scanner.
//! - Trusted fixed-root live prover discovery (never trusting writable `logs/verifier_toolchain_status.json`),
//!   strict per-prover timeouts with process-tree kill, hardened `--network=none --cap-drop=ALL`
//!   Tier 2 Docker execution, and honest `PROVER_NOT_PROVISIONED` reporting when absent.

use crate::security::bend_proof_gate::{BendProofGate, BEND_EXPECTED_LAWS};
use crate::security::graduated_killswitch::GraduatedKillLevel;
use crate::security::observation_bus::{
    ObservationBus, ObservationSignal, SignalKind, SignalSeverity, SignalSource,
};
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;

/// Canonical pinned uppercase 64-hex SHA-256 digest of `formal/proof_manifest.json`.
pub const PROOF_MANIFEST_JSON_SHA256: &str =
    "BDEC627EC7207C4B14693FBC4C1FAFBE4C4428FD547FE12F969F95C0ED45BE71";

/// Maximum allowed byte size for any individual proof or STRIDE artifact (2 MiB).
pub const MAX_PROOF_FILE_BYTES: u64 = 2 * 1024 * 1024;
/// Maximum allowed byte size for `formal/proof_manifest.json` or status JSON (512 KiB).
pub const MAX_MANIFEST_FILE_BYTES: u64 = 512 * 1024;

/// Default per-prover live execution timeout in seconds.
pub const DEFAULT_PROVER_TIMEOUT_SECS: u64 = 60;
/// Minimum allowed per-prover timeout in seconds.
pub const MIN_PROVER_TIMEOUT_SECS: u64 = 5;
/// Maximum allowed per-prover timeout in seconds.
pub const MAX_PROVER_TIMEOUT_SECS: u64 = 180;

/// Exact compiled-in pinned `(relative_path, kind, sha256_uppercase_64hex)` table
/// for all 37 finalized proof, mathlib_ext, STRIDE, & Rattle/AnTT baseline artifacts.
pub const PINNED_PROOF_ARTIFACTS: [(&str, &str, &str); 37] = [
    (
        "formal/rust_kernel/src/lib.rs",
        "rust_kernel",
        "8A19A46CDF2EE471F218D0D276AD91E71F72923A1D8674CD62283650228D86A8",
    ),
    (
        "formal/verus/no_breakin_breakout_verus.rs",
        "verus",
        "BEC7944BE6E4EE19DB5F956502DEDF646DE11B537B257B27DF9100AB8962A641",
    ),
    (
        "formal/AgentOctopusFormal.lean",
        "lean4",
        "424D980F149DF775DDAD37A27E8C976EAA49C35ADC34809E95DE9C761A908A72",
    ),
    (
        "formal/AgentOctopusFormal/AbiboPhysicsGateway.lean",
        "lean4",
        "C32F7B746BF07941F77B3E555137740A6457AD3CA4F1D38F8A1ED25F22975DA2",
    ),
    (
        "formal/AgentOctopusFormal/AdaptiveWatchDefense.lean",
        "lean4",
        "18BEF6C256BF489F8FB9E5FB00D0B57378FBFACD93A0C9EF4425F5599A8FC084",
    ),
    (
        "formal/AgentOctopusFormal/AeneasContainment.lean",
        "lean4",
        "10C3C5755541F5251B8EDEA697299710D8CCB5A8CBAECCE8FF442E25F149106A",
    ),
    (
        "formal/AgentOctopusFormal/AxiomAudit.lean",
        "lean4",
        "DED12D3E04374D110F81A3393E46DEDEEC24AF1083B3C56245C56A851560A813",
    ),
    (
        "formal/AgentOctopusFormal/CageNoDirectBind.lean",
        "lean4",
        "DC7B517249EFFE2BF10A6243D11415ED564481B8184F3483C893DD97688305D9",
    ),
    (
        "formal/AgentOctopusFormal/CedarAndTemporal.lean",
        "lean4",
        "9C8A92B32443FB23F6FEA572DB336100E520D9CD5B5C32157A106618530C84CA",
    ),
    (
        "formal/AgentOctopusFormal/CoreTypes.lean",
        "lean4",
        "48BB67872B97E97B8F83AEE3736E37113468E66015E92EEE7AA0B38E81086344",
    ),
    (
        "formal/AgentOctopusFormal/CounterSwarmMathDefense.lean",
        "lean4",
        "D12397356DA86683758126EBE3AFC86EF19DA207B8617A4FC5FA0D4674EB26B9",
    ),
    (
        "formal/AgentOctopusFormal/CrossOsSandboxes.lean",
        "lean4",
        "BE65E184378EC197E6E9180472210152A9E78820E5BE6D1161C3F7DF45D92F3C",
    ),
    (
        "formal/AgentOctopusFormal/EpochAutotomy.lean",
        "lean4",
        "62C6C4F027EB78530C84C30C22D70314C746BC8F39D1970704DB17D917E3E1BA",
    ),
    (
        "formal/AgentOctopusFormal/FsmContainment.lean",
        "lean4",
        "2B0A21933705AA817700168381E072E69022E61F22FFF721F7B5A18B6265E3E1",
    ),
    (
        "formal/AgentOctopusFormal/HomologicalMesh.lean",
        "lean4",
        "77CAAFC8B841BC51AEA4ED9A9911B6AF92780684EFA0696CCD0B7F2C492E003D",
    ),
    (
        "formal/AgentOctopusFormal/IsolationAndPerimeter.lean",
        "lean4",
        "13ED35CA35A17F26AC96B84E8AB9A6021CBCE350EC13B8510FCED23C0C256506",
    ),
    (
        "formal/AgentOctopusFormal/MandateAndQuorum.lean",
        "lean4",
        "556D2B74B2FF63432952BBCDF8D33A4B261842EB9BD5DC322437E3B6E91EBDC8",
    ),
    (
        "formal/AgentOctopusFormal/MerkleAuditLog.lean",
        "lean4",
        "AF592B8BE97C6F13893D4D6CC9121DE90FACC674837D419307813A2F5E0B92A8",
    ),
    (
        "formal/AgentOctopusFormal/NoBreachNoBreakout.lean",
        "lean4",
        "5ACE09EF41B244FC31470999C67D8D71A06667302606EA14EE827880AA4359D2",
    ),
    (
        "formal/AgentOctopusFormal/NoBreakInNoBreakOutSignals.lean",
        "lean4",
        "C0F65ACBC9F17B82548F0CDC2F0C63FA8619755C95F72FF19E1F9C6FC6C6C43B",
    ),
    (
        "formal/AgentOctopusFormal/PreExecReaAndLatentShield.lean",
        "lean4",
        "AF88BD2FEC137B7D52C0877A14DF9CE14CEE7524F9069D725B1424AB4795B7FE",
    ),
    (
        "formal/AgentOctopusFormal/RecursiveSelfDefense.lean",
        "lean4",
        "C884D225AADC65CC84611126183E08DDEAA9805D5CD46311DB6986DD6E38E6B6",
    ),
    (
        "formal/AgentOctopusFormal/RtAspAndCredentialMasking.lean",
        "lean4",
        "6F9B2E16E2DDE0326E5EBE57F5AB4193E0930CE1D87D489C39F36AFA94EC642A",
    ),
    (
        "formal/AgentOctopusFormal/ShirudoUpatch.lean",
        "lean4",
        "3F00070A9D35A2D35C997635CCDF5AF2D493F403DC8CB2B4394D0457D245054E",
    ),
    (
        "formal/AgentOctopusFormal/WasmTier1Sandbox.lean",
        "lean4",
        "A290ECF010CB52677667DAC531749525574E30905FF6507AA2F1D9E7232D43DA",
    ),
    (
        "formal/mathlib_ext/AgentOctopusMathlibExt.lean",
        "lean4",
        "38633762B1D56AB57FBD90AC1B15375287F4C6E4A2E39D6DA760C6F880F9728A",
    ),
    (
        "formal/mathlib_ext/lakefile.toml",
        "lean4_meta",
        "7799590891251F011F6665111F30CCD1FAE7E3DF793FF5FEE533EEB41BD9E352",
    ),
    (
        "formal/mathlib_ext/lean-toolchain",
        "lean4_meta",
        "582A63F8F9C5128067B688778C1051CF1464C3CA9D57B9325025C051C29B774A",
    ),
    (
        "formal/dafny/NoBreakInNoBreakOut.dfy",
        "dafny",
        "2BE6FC72FFD04AE9CF9BFAAA16965CF9A4888AC6131AC8602771C34CB01660CD",
    ),
    (
        "formal/fstar/NoBreakInNoBreakOut.fst",
        "fstar",
        "714D9661DA486574A220F030985E5CF037198F79C9D73B198791EAD4D99CD64D",
    ),
    (
        "formal/rocq/NoBreakInNoBreakOut.v",
        "rocq",
        "6E0FF9353E2801DCC16C45D43B16414B0767184526C8D1EBFAF25046D27D0C1B",
    ),
    (
        "formal/isabelle/NoBreakInNoBreakOut.thy",
        "isabelle",
        "11649A8CFE947243DFFCFD2FA2F689CACD9CD591288019B3D58515974FF4D47D",
    ),
    (
        "formal/isabelle/ROOT",
        "isabelle_root",
        "DBA92E8F5F4556DA9B9ED7EAF151BEDBF2160A3A8964FE19D7064452BE7A4885",
    ),
    (
        "stride_pipeline/architecture_graph.json",
        "stride_graph",
        "978E77E043B94751A7329D58BF4EC560D49AEC80D19DFF5B9E7D782F7BEF41F3",
    ),
    (
        "stride_pipeline/stride_threats.json",
        "stride_threats",
        "9C8A00A80CB5111DF671FA152E71D217A104BBA858D0D5C178E21425C4F4AC42",
    ),
    (
        "formal/rattle_containment/antt/ContainmentSpec.antt",
        "rattle_antt",
        "45D05A87658227CAF47A8251C084DCB4234BD15F89DEFD62DC96882BFE57E5DB",
    ),
    (
        "formal/rattle_containment/src/containment_gate.rt",
        "rattle",
        "4FF8D1756A27EAA2BAC8C7C23DE9CFDE4EE437179EF1A71485F7288CCB123BEF",
    ),
];

/// Canonical multi-prover ecosystem identifiers (8 formal provers + Bend 2 gate).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProverId {
    Lean4,
    Bend2,
    Dafny,
    Verus,
    Fstar,
    Kani,
    Aeneas,
    Rocq,
    Isabelle,
}

impl ProverId {
    /// Full canonical list of all 9 ecosystems.
    pub const ALL: [ProverId; 9] = [
        Self::Lean4,
        Self::Bend2,
        Self::Dafny,
        Self::Verus,
        Self::Fstar,
        Self::Kani,
        Self::Aeneas,
        Self::Rocq,
        Self::Isabelle,
    ];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Lean4 => "lean4",
            Self::Bend2 => "bend2",
            Self::Dafny => "dafny",
            Self::Verus => "verus",
            Self::Fstar => "fstar",
            Self::Kani => "kani",
            Self::Aeneas => "aeneas",
            Self::Rocq => "rocq",
            Self::Isabelle => "isabelle",
        }
    }

    #[must_use]
    pub const fn is_tier1_native(self) -> bool {
        matches!(
            self,
            Self::Lean4 | Self::Bend2 | Self::Dafny | Self::Verus | Self::Fstar
        )
    }

    #[must_use]
    pub const fn is_tier2_docker(self) -> bool {
        !self.is_tier1_native()
    }

    #[must_use]
    pub const fn tier_str(self) -> &'static str {
        if self.is_tier1_native() {
            "tier1_native"
        } else {
            "tier2_docker"
        }
    }

    #[must_use]
    pub fn parse_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "lean4" | "lean" => Some(Self::Lean4),
            "bend2" | "bend" => Some(Self::Bend2),
            "dafny" => Some(Self::Dafny),
            "verus" => Some(Self::Verus),
            "fstar" | "f*" => Some(Self::Fstar),
            "kani" => Some(Self::Kani),
            "aeneas" | "charon" => Some(Self::Aeneas),
            "rocq" | "coq" => Some(Self::Rocq),
            "isabelle" | "isabelle_hol" => Some(Self::Isabelle),
            _ => None,
        }
    }
}

/// Per-prover verification status emitted by the signal engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ProverSignalStatus {
    ProvedLive,
    ManifestVerified,
    ProverNotProvisioned,
    FailedTampered,
}

impl ProverSignalStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ProvedLive => "PROVED_LIVE",
            Self::ManifestVerified => "MANIFEST_VERIFIED",
            Self::ProverNotProvisioned => "PROVER_NOT_PROVISIONED",
            Self::FailedTampered => "FAILED_TAMPERED",
        }
    }
}

/// Overall bundle verdict emitted in [`FormalVerificationSignalsReport`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum OverallSignalStatus {
    VerifiedLive,
    ManifestVerifiedPartial,
    FailedTampered,
}

impl OverallSignalStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::VerifiedLive => "VERIFIED_LIVE",
            Self::ManifestVerifiedPartial => "MANIFEST_VERIFIED_PARTIAL",
            Self::FailedTampered => "FAILED_TAMPERED",
        }
    }
}

/// Schema entry inside `formal/proof_manifest.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProofManifestEntry {
    pub path: String,
    pub provers: Vec<ProverId>,
    pub kind: String,
    pub max_bytes: u64,
    pub sha256: String,
}

/// Root manifest parsed from `formal/proof_manifest.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProofManifest {
    pub schema_version: String,
    pub entries: Vec<ProofManifestEntry>,
}

/// Per-artifact SHA-256, symlink, size, UTF-8, and escape-hatch status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactVerificationRecord {
    pub path: String,
    pub kind: String,
    pub expected_sha256: String,
    pub actual_sha256: Option<String>,
    pub bytes: Option<u64>,
    pub sha256_matched: bool,
    pub symlink_rejected: bool,
    pub utf8_valid: bool,
    pub size_valid: bool,
    pub escape_findings: Vec<String>,
}

/// Per-prover verification signal entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProverSignalEntry {
    pub prover: ProverId,
    pub tier: String,
    pub status: ProverSignalStatus,
    pub provisioned: bool,
    pub binary_or_image: Option<String>,
    pub duration_ms: u64,
    pub escape_count: usize,
    pub detail: String,
}

/// Summary of the archived STRIDE threat model (`stride_pipeline/`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StrideArchiveSummary {
    pub available: bool,
    pub pipeline_status: String,
    pub threat_count: usize,
    pub categories_covered: Vec<String>,
    pub unverified_gaps: Vec<String>,
    pub fail_closed_triggered: bool,
    pub detail: String,
}

/// Request options for [`verify_formal_signals`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifySignalsRequest {
    #[serde(default)]
    pub live: bool,
    #[serde(default)]
    pub provers: Option<Vec<ProverId>>,
    #[serde(default = "default_true")]
    pub include_stride: bool,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
    #[serde(default)]
    pub workspace_root: Option<PathBuf>,
}

const fn default_true() -> bool {
    true
}

impl Default for VerifySignalsRequest {
    fn default() -> Self {
        Self {
            live: false,
            provers: None,
            include_stride: true,
            timeout_secs: None,
            workspace_root: None,
        }
    }
}

/// Complete verification report produced by the pure-Rust signal engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FormalVerificationSignalsReport {
    pub schema_version: String,
    pub passed: bool,
    pub overall_status: OverallSignalStatus,
    pub kill_level_floor: GraduatedKillLevel,
    pub manifest_sha256: Option<String>,
    pub manifest_verified: bool,
    pub zero_escapes: bool,
    pub resolved_root: String,
    pub artifacts: Vec<ArtifactVerificationRecord>,
    pub provers: Vec<ProverSignalEntry>,
    pub stride_summary: Option<StrideArchiveSummary>,
    pub failure_reasons: Vec<String>,
    pub evaluated_at_epoch_secs: u64,
}

/// Explicit trusted prover override configuration (primarily for deterministic negative-control testing).
#[derive(Debug, Clone, Default)]
pub struct TrustedProverDiscovery {
    /// Explicit per-prover binary overrides (`Some(None)` forces `PROVER_NOT_PROVISIONED`).
    pub binary_overrides: BTreeMap<ProverId, Option<PathBuf>>,
    /// Explicit per-prover command argument prefixes (used when overriding a binary with a test probe).
    pub arg_overrides: BTreeMap<ProverId, Vec<String>>,
    /// Optional Docker executable override (`Some(None)` forces Docker unavailable).
    pub docker_override: Option<Option<PathBuf>>,
    /// Optional override for Z3 path used by Dafny / F*.
    pub z3_override: Option<Option<PathBuf>>,
    /// Optional override for Verus bundled Z3 path (`VERUS_Z3_PATH`).
    pub verus_z3_override: Option<Option<PathBuf>>,
    /// Optional override for Bend CLI path.
    pub bend_override: Option<Option<PathBuf>>,
}

#[derive(Debug, Deserialize)]
struct StrideThreatsCatalogPartial {
    #[serde(default)]
    threats: Vec<StrideThreatItemPartial>,
}

#[derive(Debug, Deserialize)]
struct StrideThreatItemPartial {
    #[serde(default)]
    category: String,
}

#[derive(Debug, Deserialize)]
struct StrideThreatModelStatusPartial {
    #[serde(default)]
    pipeline_status: String,
    #[serde(default)]
    fail_closed_triggered: bool,
    #[serde(default)]
    threat_count: usize,
    #[serde(default, alias = "stride_categories_covered")]
    categories_covered: Vec<String>,
    #[serde(default)]
    unverified_gaps: Vec<String>,
}

fn sha256_bytes_ct_eq(bytes: &[u8], expected_hex: &str) -> (String, bool) {
    // Normalize CRLF -> LF before hashing so git autocrlf checkouts across Windows, macOS,
    // and Linux produce identical SHA-256 digests without weakening tamper detection.
    let mut hasher = Sha256::new();
    let mut i = 0usize;
    let mut chunk_start = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\r' && i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
            if chunk_start < i {
                hasher.update(&bytes[chunk_start..i]);
            }
            hasher.update(b"\n");
            i += 2;
            chunk_start = i;
        } else {
            i += 1;
        }
    }
    if chunk_start < bytes.len() {
        hasher.update(&bytes[chunk_start..]);
    }
    let actual = hasher.finalize();
    let actual_hex = hex::encode_upper(actual.as_slice());
    let matched = hex::decode(expected_hex.trim())
        .map(|expected| {
            expected.len() == actual.len()
                && bool::from(actual.as_slice().ct_eq(expected.as_slice()))
        })
        .unwrap_or(false);
    (actual_hex, matched)
}

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn is_symlink_path(path: &Path) -> Result<bool, String> {
    match fs::symlink_metadata(path) {
        Ok(meta) => Ok(meta.file_type().is_symlink()),
        Err(e) => Err(format!("Cannot stat '{}': {e}", path.display())),
    }
}

/// Checks that `root` and every relative segment of `rel_path` up to the final file are NOT symlinks.
pub fn check_no_symlinks_under_root(root: &Path, rel_path: &Path) -> Result<fs::Metadata, String> {
    if is_symlink_path(root)? {
        return Err(format!(
            "Symlinked root directory rejected fail-closed: '{}'",
            root.display()
        ));
    }
    let mut cur = root.to_path_buf();
    for comp in rel_path.components() {
        match comp {
            Component::Normal(seg) => {
                cur.push(seg);
                let meta = fs::symlink_metadata(&cur)
                    .map_err(|e| format!("Missing or unreadable '{}': {e}", cur.display()))?;
                if meta.file_type().is_symlink() {
                    return Err(format!(
                        "Symlinked path segment rejected fail-closed: '{}'",
                        cur.display()
                    ));
                }
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(format!(
                    "Disallowed non-relative path component in '{}'",
                    rel_path.display()
                ));
            }
        }
    }
    fs::symlink_metadata(&cur)
        .map_err(|e| format!("Missing or unreadable '{}': {e}", cur.display()))
}

fn read_bounded_utf8_no_symlink(
    root: &Path,
    rel_path: &Path,
    max_bytes: u64,
) -> Result<(Vec<u8>, String, u64), (Option<u64>, bool, bool, bool, String)> {
    let meta = match check_no_symlinks_under_root(root, rel_path) {
        Ok(m) => m,
        Err(err) => {
            let sym = err.contains("Symlinked");
            return Err((None, sym, false, true, err));
        }
    };
    if !meta.is_file() {
        return Err((
            Some(meta.len()),
            false,
            false,
            true,
            format!("Path is not a regular file: '{}'", rel_path.display()),
        ));
    }
    let len = meta.len();
    if len == 0 || len > max_bytes {
        return Err((
            Some(len),
            false,
            false,
            true,
            format!(
                "File '{}' size {} B outside allowed bounds (1..={max_bytes} B)",
                rel_path.display(),
                len
            ),
        ));
    }
    let full = root.join(rel_path);
    let bytes = fs::read(&full).map_err(|e| {
        (
            Some(len),
            false,
            true,
            true,
            format!("Failed reading '{}': {e}", full.display()),
        )
    })?;
    if bytes.len() as u64 > max_bytes {
        return Err((
            Some(bytes.len() as u64),
            false,
            false,
            true,
            format!(
                "File '{}' read length {} B exceeded cap {max_bytes} B",
                rel_path.display(),
                bytes.len()
            ),
        ));
    }
    let text = String::from_utf8(bytes.clone()).map_err(|e| {
        (
            Some(bytes.len() as u64),
            false,
            true,
            false,
            format!("Non-UTF-8 content in '{}': {e}", rel_path.display()),
        )
    })?;
    Ok((bytes, text, len))
}

fn has_formal_manifest(dir: &Path) -> bool {
    dir.join("formal").join("proof_manifest.json").exists()
}

fn has_stride_files(dir: &Path) -> bool {
    dir.join("stride_pipeline")
        .join("stride_threats.json")
        .exists()
        || dir.join("stride_pipeline").is_dir()
}

/// Resolves the formal verification root across explicit env/workspace, installed binaries
/// (Windows MSI/ZIP, macOS `.app`/`.pkg`, Linux `.deb`/`.rpm`), CWD, and `CARGO_MANIFEST_DIR`.
///
/// If `AGENT_OCTOPUS_FORMAL_ROOT` is set, returns it directly; if `workspace_root` explicitly
/// contains `formal/proof_manifest.json`, `formal/`, or `Cargo.toml`, returns `workspace_root`
/// directly so tampered or incomplete workspaces always fail closed.
#[must_use]
pub fn resolve_formal_root_with_exe(workspace_root: &Path, exe_path: Option<&Path>) -> PathBuf {
    if let Ok(env_root) = std::env::var("AGENT_OCTOPUS_FORMAL_ROOT") {
        let trimmed = env_root.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }

    if workspace_root
        .join("formal")
        .join("proof_manifest.json")
        .exists()
        || workspace_root.join("formal").exists()
    {
        return workspace_root.to_path_buf();
    }

    if let Some(exe_dir) = exe_path.and_then(Path::parent) {
        let mut exe_candidates: Vec<PathBuf> = Vec::with_capacity(5);
        exe_candidates.push(exe_dir.to_path_buf());
        if let Some(parent) = exe_dir.parent() {
            exe_candidates.push(parent.to_path_buf());
            exe_candidates.push(parent.join("Resources"));
            if exe_dir.ends_with("target/release")
                || exe_dir.ends_with("target\\release")
                || exe_dir.ends_with("target/debug")
                || exe_dir.ends_with("target\\debug")
                || exe_dir.ends_with("target/release/deps")
                || exe_dir.ends_with("target\\release\\deps")
                || exe_dir.ends_with("target/debug/deps")
                || exe_dir.ends_with("target\\debug\\deps")
            {
                let mut ancestor = parent;
                for _ in 0..3 {
                    exe_candidates.push(ancestor.to_path_buf());
                    if let Some(up) = ancestor.parent() {
                        ancestor = up;
                    } else {
                        break;
                    }
                }
            }
        }
        for candidate in exe_candidates {
            if has_formal_manifest(&candidate) {
                return candidate;
            }
        }
    }

    for os_dir in [
        "/usr/share/agent-octopus",
        "/etc/agent-octopus",
        "/Library/Application Support/AgentOctopus",
    ] {
        let candidate = PathBuf::from(os_dir);
        if has_formal_manifest(&candidate) {
            return candidate;
        }
    }

    if let Ok(cwd) = std::env::current_dir() {
        if has_formal_manifest(&cwd) {
            return cwd;
        }
    }

    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    if has_formal_manifest(&manifest_dir) {
        return manifest_dir;
    }

    workspace_root.to_path_buf()
}

/// Resolves the formal verification root using `std::env::current_exe()` as fallback.
#[must_use]
pub fn resolve_formal_root(workspace_root: &Path) -> PathBuf {
    let exe_path = std::env::current_exe().ok();
    resolve_formal_root_with_exe(workspace_root, exe_path.as_deref())
}

/// Resolves the STRIDE pipeline root directory with cross-OS fallback parity.
#[must_use]
pub fn resolve_stride_root_with_exe(workspace_root: &Path, exe_path: Option<&Path>) -> PathBuf {
    if let Ok(env_root) = std::env::var("AGENT_OCTOPUS_FORMAL_ROOT") {
        let trimmed = env_root.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }

    if workspace_root
        .join("stride_pipeline")
        .join("architecture_graph.json")
        .exists()
        || workspace_root.join("stride_pipeline").exists()
    {
        return workspace_root.to_path_buf();
    }

    if let Some(exe_dir) = exe_path.and_then(Path::parent) {
        let mut exe_candidates: Vec<PathBuf> = Vec::with_capacity(5);
        exe_candidates.push(exe_dir.to_path_buf());
        if let Some(parent) = exe_dir.parent() {
            exe_candidates.push(parent.to_path_buf());
            exe_candidates.push(parent.join("Resources"));
            if exe_dir.ends_with("target/release")
                || exe_dir.ends_with("target\\release")
                || exe_dir.ends_with("target/debug")
                || exe_dir.ends_with("target\\debug")
            {
                if let Some(dev_root) = parent.parent() {
                    exe_candidates.push(dev_root.to_path_buf());
                }
            }
        }
        for candidate in exe_candidates {
            if has_stride_files(&candidate) {
                return candidate;
            }
        }
    }

    for os_dir in [
        "/usr/share/agent-octopus",
        "/etc/agent-octopus",
        "/Library/Application Support/AgentOctopus",
    ] {
        let candidate = PathBuf::from(os_dir);
        if has_stride_files(&candidate) {
            return candidate;
        }
    }

    if let Ok(cwd) = std::env::current_dir() {
        if has_stride_files(&cwd) {
            return cwd;
        }
    }

    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    if has_stride_files(&manifest_dir) {
        return manifest_dir;
    }

    workspace_root.to_path_buf()
}

/// Resolves the STRIDE pipeline root using `std::env::current_exe()` as fallback.
#[must_use]
pub fn resolve_stride_root(workspace_root: &Path) -> PathBuf {
    let exe_path = std::env::current_exe().ok();
    resolve_stride_root_with_exe(workspace_root, exe_path.as_deref())
}

// ==============================================================================
// Comment-, String-, Raw-String-, and Cartouche-Stripped Escape-Hatch Scanner
// ==============================================================================

fn starts_with_rust_raw_string(bytes: &[u8]) -> Option<(usize, usize)> {
    if bytes.is_empty() || bytes[0] != b'r' {
        return None;
    }
    let mut i = 1usize;
    let mut hashes = 0usize;
    while i < bytes.len() && bytes[i] == b'#' {
        hashes += 1;
        i += 1;
    }
    if i < bytes.len() && bytes[i] == b'"' {
        Some((i + 1, hashes))
    } else {
        None
    }
}

fn try_skip_char_literal(source: &str, idx: usize) -> Option<usize> {
    let bytes = source.as_bytes();
    let n = bytes.len();
    if idx >= n || bytes[idx] != b'\'' || idx + 1 >= n {
        return None;
    }
    if bytes[idx + 1] == b'\\' {
        let mut k = idx + 2;
        let limit = n.min(idx + 14);
        if k < n && matches!(bytes[k], b'\\' | b'\'' | b'"') {
            return (k + 1 < n && bytes[k + 1] == b'\'').then_some(k + 2);
        }
        while k < limit {
            if matches!(bytes[k], b'\n' | b'\r') {
                return None;
            }
            if bytes[k] == b'\'' {
                return Some(k + 1);
            }
            k += 1;
        }
        return None;
    }
    if matches!(bytes[idx + 1], b'\n' | b'\r' | b'\'') {
        return None;
    }
    let ch = source[idx + 1..].chars().next()?;
    let after = idx + 1 + ch.len_utf8();
    (after < n && bytes[after] == b'\'').then_some(after + 1)
}

/// Strips nested block comments (`/- ... -/`, `(* ... *)`, `/* ... */`),
/// Isabelle cartouches (`\<open>...\<close>`), line comments (`--`, `//`, and `#` for Bend),
/// double-quoted string literals, Rust/Dafny char literals (`'"'`), Dafny verbatim strings
/// (`@"..."`), and Rust raw strings (`r"..."`, `r#"..."#`) while preserving newlines and
/// whitespace separation so token boundaries remain accurate.
#[must_use]
pub fn strip_comments_and_strings_for_scan(source: &str, kind: &str) -> String {
    let is_lean = matches!(kind, "lean4" | "lean");
    let is_rust = matches!(kind, "rust_kernel" | "verus" | "kani" | "aeneas" | "rust");
    let is_dafny = kind == "dafny";
    let is_isabelle = matches!(kind, "isabelle" | "isabelle_root");
    let is_ml_comment = matches!(kind, "rocq" | "isabelle" | "fstar");
    let is_c_comment = is_rust || is_dafny;
    let is_bend = matches!(kind, "bend" | "bend2");

    let bytes = source.as_bytes();
    let n = bytes.len();
    let mut out = String::with_capacity(n);
    let mut i = 0usize;

    let mut lean_block_depth = 0usize;
    let mut ml_block_depth = 0usize;
    let mut c_block_depth = 0usize;
    let mut cartouche_depth = 0usize;
    let mut in_line_comment = false;

    while i < n {
        if in_line_comment {
            if bytes[i] == b'\n' {
                in_line_comment = false;
                out.push('\n');
            }
            i += 1;
            continue;
        }

        if lean_block_depth > 0 {
            if i + 1 < n && bytes[i] == b'/' && bytes[i + 1] == b'-' {
                lean_block_depth += 1;
                i += 2;
                continue;
            }
            if i + 1 < n && bytes[i] == b'-' && bytes[i + 1] == b'/' {
                lean_block_depth -= 1;
                i += 2;
                out.push(' ');
                continue;
            }
            if bytes[i] == b'\n' {
                out.push('\n');
            }
            i += 1;
            continue;
        }

        if ml_block_depth > 0 {
            if i + 1 < n && bytes[i] == b'(' && bytes[i + 1] == b'*' {
                ml_block_depth += 1;
                i += 2;
                continue;
            }
            if i + 1 < n && bytes[i] == b'*' && bytes[i + 1] == b')' {
                ml_block_depth -= 1;
                i += 2;
                out.push(' ');
                continue;
            }
            if bytes[i] == b'\n' {
                out.push('\n');
            }
            i += 1;
            continue;
        }

        if c_block_depth > 0 {
            if is_rust && i + 1 < n && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                c_block_depth += 1;
                i += 2;
                continue;
            }
            if i + 1 < n && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                c_block_depth -= 1;
                i += 2;
                out.push(' ');
                continue;
            }
            if bytes[i] == b'\n' {
                out.push('\n');
            }
            i += 1;
            continue;
        }

        if cartouche_depth > 0 {
            if bytes[i..].starts_with(b"\\<open>") {
                cartouche_depth += 1;
                i += 7;
                continue;
            }
            if bytes[i..].starts_with(b"\\<close>") {
                cartouche_depth -= 1;
                i += 8;
                out.push(' ');
                continue;
            }
            if bytes[i] == b'\n' {
                out.push('\n');
            }
            i += 1;
            continue;
        }

        // Open nested block comments
        if is_lean && i + 1 < n && bytes[i] == b'/' && bytes[i + 1] == b'-' {
            lean_block_depth = 1;
            i += 2;
            continue;
        }
        if is_ml_comment && i + 1 < n && bytes[i] == b'(' && bytes[i + 1] == b'*' {
            ml_block_depth = 1;
            i += 2;
            continue;
        }
        if is_c_comment && i + 1 < n && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            c_block_depth = 1;
            i += 2;
            continue;
        }
        if is_isabelle && bytes[i..].starts_with(b"\\<open>") {
            cartouche_depth = 1;
            i += 7;
            continue;
        }

        // Line comments
        if (is_lean || is_ml_comment) && i + 1 < n && bytes[i] == b'-' && bytes[i + 1] == b'-' {
            in_line_comment = true;
            i += 2;
            continue;
        }
        if (is_c_comment || matches!(kind, "fstar" | "lean4" | "lean"))
            && i + 1 < n
            && bytes[i] == b'/'
            && bytes[i + 1] == b'/'
        {
            in_line_comment = true;
            i += 2;
            continue;
        }
        if is_bend && bytes[i] == b'#' {
            in_line_comment = true;
            i += 1;
            continue;
        }

        // Dafny verbatim strings: @"..." (no backslash escaping; "" escapes ")
        if is_dafny && i + 1 < n && bytes[i] == b'@' && bytes[i + 1] == b'"' {
            out.push_str("\"\"");
            i += 2;
            while i < n {
                if bytes[i] == b'"' {
                    if i + 1 < n && bytes[i + 1] == b'"' {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            continue;
        }

        // Rust / Dafny char literals: '"', '\'', '\\', 'a'
        if (is_rust || is_dafny) && bytes[i] == b'\'' {
            if let Some(next_i) = try_skip_char_literal(source, i) {
                out.push_str("''");
                i = next_i;
                continue;
            }
        }

        // Rust raw string literals: r"..." / r#"..."# / r##"..."## (and br"..." / br#"..."#)
        if is_rust
            && (bytes[i] == b'r'
                || (matches!(bytes[i], b'b' | b'c') && i + 1 < n && bytes[i + 1] == b'r'))
        {
            let r_offset = usize::from(bytes[i] != b'r');
            let prev_is_ident =
                i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
            if !prev_is_ident {
                if let Some((start_after_quote, hashes)) =
                    starts_with_rust_raw_string(&bytes[i + r_offset..])
                {
                    out.push_str("\"\"");
                    let mut j = i + r_offset + start_after_quote;
                    while j < n {
                        if bytes[j] == b'"' {
                            let mut matched = 0usize;
                            while matched < hashes
                                && j + 1 + matched < n
                                && bytes[j + 1 + matched] == b'#'
                            {
                                matched += 1;
                            }
                            if matched == hashes {
                                j += 1 + hashes;
                                break;
                            }
                        }
                        if bytes[j] == b'\n' {
                            out.push('\n');
                        }
                        j += 1;
                    }
                    i = j;
                    continue;
                }
            }
        }

        // Double-quoted string literal
        if bytes[i] == b'"' {
            out.push_str("\"\"");
            i += 1;
            let mut escaped = false;
            while i < n {
                if escaped {
                    escaped = false;
                } else if bytes[i] == b'\\' {
                    escaped = true;
                } else if bytes[i] == b'"' {
                    i += 1;
                    break;
                }
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            continue;
        }

        // Regular UTF-8 character
        let rest = &source[i..];
        if let Some(ch) = rest.chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }

    out
}

struct EscapeRules {
    lean_rules: Vec<(&'static str, Regex)>,
    rocq_rules: Vec<(&'static str, Regex)>,
    isabelle_rules: Vec<(&'static str, Regex)>,
    isabelle_quick_and_dirty: Regex,
    isabelle_quick_and_dirty_false: Regex,
    fstar_rules: Vec<(&'static str, Regex)>,
    dafny_rules: Vec<(&'static str, Regex)>,
    rust_rules: Vec<(&'static str, Regex)>,
    bend_rules: Vec<(&'static str, Regex)>,
}

fn compile_rule(label: &'static str, pattern: &str) -> (&'static str, Regex) {
    let rx = Regex::new(pattern).unwrap_or_else(|e| {
        panic!("Invalid internal static escape regex '{label}' ({pattern}): {e}")
    });
    (label, rx)
}

fn escape_rules() -> &'static EscapeRules {
    static RULES: OnceLock<EscapeRules> = OnceLock::new();
    RULES.get_or_init(|| EscapeRules {
        lean_rules: vec![
            compile_rule("sorry", r"\bsorry\b"),
            compile_rule("sorryAx", r"\bsorryAx\b"),
            compile_rule("admit", r"\badmit\b"),
            compile_rule("axiom", r"\baxiom\b"),
            compile_rule("opaque", r"\bopaque\b"),
            compile_rule("partial", r"\bpartial\b"),
            compile_rule("unsafe", r"\bunsafe\b"),
            compile_rule("native_decide", r"\bnative_decide\b"),
            compile_rule("ofReduceBool", r"\bofReduceBool\b"),
            compile_rule("trustCompiler", r"\btrustCompiler\b"),
            compile_rule("implemented_by", r"\bimplemented_by\b"),
            compile_rule("extern", r"\bextern\b"),
            compile_rule("#eval", r"#eval\b"),
            compile_rule("#reduce", r"#reduce\b"),
            compile_rule("?TODO", r"\?TODO\b"),
        ],
        rocq_rules: vec![
            compile_rule("Admitted.", r"\bAdmitted\s*\."),
            compile_rule("Admitted", r"\bAdmitted\b"),
            compile_rule("Abort.", r"\bAbort\s*\."),
            compile_rule("admit", r"\badmit\b"),
            compile_rule("give_up", r"\bgive_up\b"),
            compile_rule(
                "Axiom/Parameter/Conjecture/Hypothesis",
                r"\b(?:Axiom|Axioms|Parameter|Parameters|Conjecture|Conjectures|Hypothesis|Hypotheses)\b",
            ),
            compile_rule(
                "Unset Guard/Positivity/Universe Checking",
                r"\bUnset\s+(?:Guard|Positivity|Universe)\s+Checking\b",
            ),
            compile_rule("?TODO", r"\?TODO\b"),
        ],
        isabelle_rules: vec![
            compile_rule("sorry", r"\bsorry\b"),
            compile_rule("\\<sorry>", r"\\<sorry>"),
            compile_rule("oops", r"\boops\b"),
            compile_rule("axiomatization", r"\baxiomatization\b"),
            compile_rule("oracle", r"\boracle\b"),
            compile_rule("skip_proofs", r"\bskip_proofs\b"),
            compile_rule("?TODO", r"\?TODO\b"),
        ],
        isabelle_quick_and_dirty: Regex::new(r"\bquick_and_dirty\b")
            .expect("valid quick_and_dirty regex"),
        isabelle_quick_and_dirty_false: Regex::new(r"\bquick_and_dirty\s*=\s*false\b")
            .expect("valid quick_and_dirty_false regex"),
        fstar_rules: vec![
            compile_rule("admit()", r"\badmit\s*\("),
            compile_rule("admit", r"\badmit\b"),
            compile_rule("magic()", r"\bmagic\s*\("),
            compile_rule("assume val/type", r"\bassume\s+(?:val|type)\b"),
            compile_rule("assume()", r"\bassume\s*\("),
            compile_rule("assume", r"\bassume\b"),
            compile_rule("unsafe_coerce", r"\bunsafe_coerce\b"),
            compile_rule("?TODO", r"\?TODO\b"),
        ],
        dafny_rules: vec![
            compile_rule("assume", r"\bassume\b"),
            compile_rule("{:axiom}", r"\{:\s*axiom\b"),
            compile_rule("{:verify false}", r"\{:\s*verify\s+false\b"),
            compile_rule("{:only}", r"\{:\s*only\b"),
            compile_rule("?TODO", r"\?TODO\b"),
        ],
        rust_rules: vec![
            compile_rule("admit()", r"\badmit\s*\("),
            compile_rule("assume()", r"\bassume\s*\("),
            compile_rule("verifier::external", r"verifier::external(?:_body)?\b"),
            compile_rule("kani::stub", r"kani::stub\b"),
            compile_rule("kani::assume(false)", r"kani::assume\s*\(\s*false\s*\)"),
            compile_rule("unsafe", r"\bunsafe\b"),
            compile_rule("todo!", r"\btodo\s*!"),
            compile_rule("unimplemented!", r"\bunimplemented\s*!"),
            compile_rule("@unsafe", r"@unsafe\b"),
            compile_rule("?TODO", r"\?TODO\b"),
        ],
        bend_rules: vec![
            compile_rule("@unsafe", r"@unsafe\b"),
            compile_rule("?TODO", r"\?TODO\b"),
            compile_rule("sorry", r"\bsorry\b"),
            compile_rule("axiom", r"\baxiom\b"),
        ],
    })
}

/// Scans comment-, string-, raw-string-, and cartouche-stripped proof source for
/// forbidden soundness escape hatches matching the artifact `kind`.
#[must_use]
pub fn scan_proof_source_for_escapes(source: &str, kind: &str) -> Vec<String> {
    if matches!(kind, "stride_graph" | "stride_threats" | "lean4_meta") {
        return Vec::new();
    }

    let stripped = strip_comments_and_strings_for_scan(source, kind);
    let rules = escape_rules();
    let mut findings = Vec::new();

    let active_rules: &[(&'static str, Regex)] = match kind {
        "lean4" | "lean" | "rattle_antt" => &rules.lean_rules,
        "rocq" => &rules.rocq_rules,
        "isabelle" | "isabelle_root" => &rules.isabelle_rules,
        "fstar" => &rules.fstar_rules,
        "dafny" => &rules.dafny_rules,
        "rust_kernel" | "verus" | "kani" | "aeneas" | "rust" | "rattle" => &rules.rust_rules,
        "bend" | "bend2" => &rules.bend_rules,
        _ => &rules.rust_rules,
    };

    for (label, rx) in active_rules {
        if rx.is_match(&stripped) {
            findings.push((*label).to_string());
        }
    }

    if matches!(kind, "isabelle" | "isabelle_root") {
        for m in rules.isabelle_quick_and_dirty.find_iter(&stripped) {
            let tail = &stripped[m.start()..];
            if !rules
                .isabelle_quick_and_dirty_false
                .find(tail)
                .is_some_and(|fm| fm.start() == 0)
            {
                findings.push("quick_and_dirty".to_string());
                break;
            }
        }
    }

    findings
}

// ==============================================================================
// STRIDE Archive Summary
// ==============================================================================

/// Summarizes `stride_pipeline/threat_model_status.json` and `stride_pipeline/stride_threats.json`
/// with strict symlink, size, and UTF-8 checks.
#[must_use]
pub fn summarize_stride_archive(stride_root: &Path) -> StrideArchiveSummary {
    let status_rel = Path::new("stride_pipeline/threat_model_status.json");
    let threats_rel = Path::new("stride_pipeline/stride_threats.json");

    let threats_cat =
        match read_bounded_utf8_no_symlink(stride_root, threats_rel, MAX_PROOF_FILE_BYTES) {
            Ok((_bytes, text, _len)) => {
                match serde_json::from_str::<StrideThreatsCatalogPartial>(&text) {
                    Ok(cat) => Some(cat),
                    Err(e) => {
                        return StrideArchiveSummary {
                            available: false,
                            pipeline_status: "FAILED_TAMPERED".to_string(),
                            threat_count: 0,
                            categories_covered: Vec::new(),
                            unverified_gaps: vec!["stride_threats.json parse error".to_string()],
                            fail_closed_triggered: true,
                            detail: format!(
                                "Failed parsing stride_pipeline/stride_threats.json: {e}"
                            ),
                        };
                    }
                }
            }
            Err((_sz, _sym, _r, _u, err)) => {
                return StrideArchiveSummary {
                    available: false,
                    pipeline_status: "MISSING_OR_INVALID".to_string(),
                    threat_count: 0,
                    categories_covered: Vec::new(),
                    unverified_gaps: vec![err.clone()],
                    fail_closed_triggered: true,
                    detail: err,
                };
            }
        };

    if stride_root.join(status_rel).exists() {
        match read_bounded_utf8_no_symlink(stride_root, status_rel, MAX_MANIFEST_FILE_BYTES) {
            Ok((_bytes, text, _len)) => {
                match serde_json::from_str::<StrideThreatModelStatusPartial>(&text) {
                    Ok(st) => {
                        let fail_closed =
                            st.fail_closed_triggered || !st.unverified_gaps.is_empty();
                        return StrideArchiveSummary {
                            available: true,
                            pipeline_status: if st.pipeline_status.is_empty() {
                                "UNKNOWN".to_string()
                            } else {
                                st.pipeline_status
                            },
                            threat_count: st
                                .threat_count
                                .max(threats_cat.as_ref().map_or(0, |c| c.threats.len())),
                            categories_covered: st.categories_covered,
                            unverified_gaps: st.unverified_gaps,
                            fail_closed_triggered: fail_closed,
                            detail: "Loaded stride_pipeline/threat_model_status.json".to_string(),
                        };
                    }
                    Err(e) => {
                        return StrideArchiveSummary {
                            available: false,
                            pipeline_status: "FAILED_TAMPERED".to_string(),
                            threat_count: threats_cat.as_ref().map_or(0, |c| c.threats.len()),
                            categories_covered: Vec::new(),
                            unverified_gaps: vec![
                                "threat_model_status.json parse error".to_string()
                            ],
                            fail_closed_triggered: true,
                            detail: format!(
                                "Failed parsing stride_pipeline/threat_model_status.json: {e}"
                            ),
                        };
                    }
                }
            }
            Err((_sz, _sym, _r, _u, err)) => {
                return StrideArchiveSummary {
                    available: false,
                    pipeline_status: "FAILED_TAMPERED".to_string(),
                    threat_count: threats_cat.as_ref().map_or(0, |c| c.threats.len()),
                    categories_covered: Vec::new(),
                    unverified_gaps: vec![err.clone()],
                    fail_closed_triggered: true,
                    detail: err,
                };
            }
        }
    }

    let mut cats = BTreeSet::new();
    let count = threats_cat.as_ref().map_or(0, |c| {
        for t in &c.threats {
            if !t.category.is_empty() {
                cats.insert(t.category.clone());
            }
        }
        c.threats.len()
    });
    StrideArchiveSummary {
        available: count > 0,
        pipeline_status: "CATALOG_PRESENT_NO_STATUS_RECEIPT".to_string(),
        threat_count: count,
        categories_covered: cats.into_iter().collect(),
        unverified_gaps: Vec::new(),
        fail_closed_triggered: count == 0,
        detail: "stride_threats.json verified; threat_model_status.json not yet generated"
            .to_string(),
    }
}

// ==============================================================================
// Trusted Fixed-Root Binary Discovery & Bounded Process Execution
// ==============================================================================

fn first_regular_non_symlink(candidates: &[PathBuf]) -> Option<PathBuf> {
    for cand in candidates {
        if let Ok(meta) = fs::symlink_metadata(cand) {
            if !meta.file_type().is_symlink() && meta.is_file() {
                return Some(cand.clone());
            }
        }
    }
    None
}

#[cfg(not(windows))]
fn xdg_verifiers_root() -> Option<PathBuf> {
    let xdg_data = std::env::var_os("XDG_DATA_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME")
                .filter(|v| !v.is_empty())
                .map(|h| PathBuf::from(h).join(".local").join("share"))
        })?;
    Some(xdg_data.join("agent-octopus").join("verifiers"))
}

#[cfg(not(windows))]
fn find_bounded_non_symlink(
    dir: &Path,
    target_names: &[&str],
    max_depth: usize,
) -> Option<PathBuf> {
    let dir_meta = fs::symlink_metadata(dir).ok()?;
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        return None;
    }
    let mut entries: Vec<_> = fs::read_dir(dir).ok()?.flatten().collect();
    entries.sort_by(|a, b| b.file_name().cmp(&a.file_name()));

    for entry in &entries {
        let path = entry.path();
        if let Ok(meta) = fs::symlink_metadata(&path) {
            if !meta.file_type().is_symlink() && meta.is_file() {
                if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                    if target_names.contains(&name) {
                        return Some(path);
                    }
                }
            }
        }
    }
    if max_depth == 0 {
        return None;
    }
    for entry in entries {
        let path = entry.path();
        if let Ok(meta) = fs::symlink_metadata(&path) {
            if !meta.file_type().is_symlink() && meta.is_dir() {
                if let Some(found) = find_bounded_non_symlink(&path, target_names, max_depth - 1) {
                    return Some(found);
                }
            }
        }
    }
    None
}

fn exe_verifier_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            roots.push(dir.join("verifiers"));
            if let Some(parent) = dir.parent() {
                roots.push(parent.join("verifiers"));
            }
        }
    }
    roots
}

fn trusted_tier1_candidates(prover: ProverId) -> Vec<PathBuf> {
    let mut cands = Vec::new();

    #[cfg(windows)]
    {
        let user_profile = std::env::var_os("USERPROFILE").map(PathBuf::from);
        let local_app = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .or_else(|| {
                user_profile
                    .as_ref()
                    .map(|p| p.join("AppData").join("Local"))
            });

        for vr in exe_verifier_roots() {
            match prover {
                ProverId::Lean4 => cands.push(vr.join("lean").join("bin").join("lake.exe")),
                ProverId::Bend2 => cands.push(vr.join("bend").join("bend.exe")),
                ProverId::Dafny => cands.push(vr.join("dafny").join("dafny.exe")),
                ProverId::Verus => {
                    cands.push(vr.join("verus").join("verus-x86-win").join("verus.exe"))
                }
                ProverId::Fstar => {
                    cands.push(vr.join("fstar").join("fstar").join("bin").join("fstar.exe"));
                }
                _ => {}
            }
        }

        match prover {
            ProverId::Lean4 => {
                if let Some(ref home) = user_profile {
                    cands.push(home.join(".elan").join("bin").join("lake.exe"));
                }
                if let Some(ref la) = local_app {
                    cands.push(
                        la.join("AgentOctopus")
                            .join("verifiers")
                            .join("lean")
                            .join("bin")
                            .join("lake.exe"),
                    );
                }
            }
            ProverId::Dafny => {
                if let Some(ref home) = user_profile {
                    cands.push(home.join(".dotnet").join("tools").join("dafny.exe"));
                }
                if let Some(ref la) = local_app {
                    cands.push(
                        la.join("AgentOctopus")
                            .join("verifiers")
                            .join("dafny")
                            .join("dafny.exe"),
                    );
                }
            }
            ProverId::Verus => {
                if let Some(ref la) = local_app {
                    cands.push(
                        la.join("AgentOctopus")
                            .join("verifiers")
                            .join("verus")
                            .join("verus-x86-win")
                            .join("verus.exe"),
                    );
                }
            }
            ProverId::Fstar => {
                if let Some(ref la) = local_app {
                    cands.push(
                        la.join("AgentOctopus")
                            .join("verifiers")
                            .join("fstar")
                            .join("fstar")
                            .join("bin")
                            .join("fstar.exe"),
                    );
                }
            }
            ProverId::Bend2 => {
                if let Some(ref home) = user_profile {
                    cands.push(home.join(".cargo").join("bin").join("bend.exe"));
                }
                if let Some(ref la) = local_app {
                    cands.push(
                        la.join("AgentOctopus")
                            .join("verifiers")
                            .join("bend")
                            .join("bend.exe"),
                    );
                }
            }
            _ => {}
        }
    }

    #[cfg(not(windows))]
    {
        let home = std::env::var_os("HOME").map(PathBuf::from);
        let xdg_verifiers = xdg_verifiers_root();
        let bin_name = match prover {
            ProverId::Lean4 => "lake",
            ProverId::Bend2 => "bend",
            ProverId::Dafny => "dafny",
            ProverId::Verus => "verus",
            ProverId::Fstar => "fstar",
            _ => "",
        };
        if !bin_name.is_empty() {
            for vr in exe_verifier_roots() {
                cands.push(vr.join(bin_name));
            }
            if let Some(ref xv) = xdg_verifiers {
                match prover {
                    ProverId::Lean4 => {
                        cands.push(xv.join("lean").join("bin").join("lake"));
                    }
                    ProverId::Bend2 => {
                        cands.push(xv.join("bend").join("bend"));
                    }
                    ProverId::Dafny => {
                        cands.push(xv.join("dafny").join("dafny"));
                    }
                    ProverId::Verus => {
                        if let Some(found) =
                            find_bounded_non_symlink(&xv.join("verus"), &["verus"], 3)
                        {
                            cands.push(found);
                        }
                    }
                    ProverId::Fstar => {
                        if let Some(found) =
                            find_bounded_non_symlink(&xv.join("fstar"), &["fstar.exe", "fstar"], 3)
                        {
                            cands.push(found);
                        }
                    }
                    _ => {}
                }
            }
            if let Some(ref h) = home {
                match prover {
                    ProverId::Lean4 => cands.push(h.join(".elan").join("bin").join("lake")),
                    ProverId::Dafny => cands.push(h.join(".dotnet").join("tools").join("dafny")),
                    ProverId::Bend2 => cands.push(h.join(".cargo").join("bin").join("bend")),
                    _ => {}
                }
            }
            cands.push(PathBuf::from("/usr/local/bin").join(bin_name));
            cands.push(PathBuf::from("/usr/bin").join(bin_name));
        }
    }

    cands
}

fn discover_tier1_binary(
    prover: ProverId,
    overrides: Option<&TrustedProverDiscovery>,
) -> Option<PathBuf> {
    if let Some(ov) = overrides {
        if let Some(explicit) = ov.binary_overrides.get(&prover) {
            return explicit
                .as_ref()
                .and_then(|p| first_regular_non_symlink(std::slice::from_ref(p)));
        }
        if prover == ProverId::Bend2 {
            if let Some(ref bend_ov) = ov.bend_override {
                return bend_ov
                    .as_ref()
                    .and_then(|p| first_regular_non_symlink(std::slice::from_ref(p)));
            }
        }
    }
    first_regular_non_symlink(&trusted_tier1_candidates(prover))
}

fn discover_verus_z3_binary(
    verus_bin: Option<&Path>,
    overrides: Option<&TrustedProverDiscovery>,
) -> Option<PathBuf> {
    if let Some(ov) = overrides {
        if let Some(ref vz) = ov.verus_z3_override {
            return vz
                .as_ref()
                .and_then(|p| first_regular_non_symlink(std::slice::from_ref(p)));
        }
    }
    let mut cands = Vec::new();
    if let Some(vb) = verus_bin {
        if let Some(dir) = vb.parent() {
            #[cfg(windows)]
            cands.push(dir.join("z3.exe"));
            #[cfg(not(windows))]
            cands.push(dir.join("z3"));
        }
    }
    #[cfg(windows)]
    {
        let user_profile = std::env::var_os("USERPROFILE").map(PathBuf::from);
        let local_app = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .or_else(|| {
                user_profile
                    .as_ref()
                    .map(|p| p.join("AppData").join("Local"))
            });
        if let Some(ref la) = local_app {
            cands.push(
                la.join("AgentOctopus")
                    .join("verifiers")
                    .join("verus")
                    .join("verus-x86-win")
                    .join("z3.exe"),
            );
        }
    }
    #[cfg(not(windows))]
    {
        if let Some(xv) = xdg_verifiers_root() {
            if let Some(found) = find_bounded_non_symlink(&xv.join("verus"), &["z3"], 3) {
                cands.push(found);
            }
        }
    }
    first_regular_non_symlink(&cands)
}

fn discover_standalone_z3_dir(
    prover: ProverId,
    overrides: Option<&TrustedProverDiscovery>,
) -> Option<PathBuf> {
    if let Some(ov) = overrides {
        if let Some(ref z3) = ov.z3_override {
            return z3
                .as_ref()
                .and_then(|p| first_regular_non_symlink(std::slice::from_ref(p)))
                .and_then(|p| p.parent().map(Path::to_path_buf));
        }
    }
    let mut cands = Vec::new();
    #[cfg(windows)]
    {
        let user_profile = std::env::var_os("USERPROFILE").map(PathBuf::from);
        let local_app = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .or_else(|| {
                user_profile
                    .as_ref()
                    .map(|p| p.join("AppData").join("Local"))
            });
        for vr in exe_verifier_roots() {
            if prover == ProverId::Fstar {
                cands.push(
                    vr.join("fstar")
                        .join("fstar")
                        .join("lib")
                        .join("fstar")
                        .join("z3-4.13.3")
                        .join("bin")
                        .join("z3.exe"),
                );
            }
            cands.push(
                vr.join("z3")
                    .join("z3-5.5.0-x64-win")
                    .join("bin")
                    .join("z3.exe"),
            );
        }
        if let Some(ref la) = local_app {
            if prover == ProverId::Fstar {
                cands.push(
                    la.join("AgentOctopus")
                        .join("verifiers")
                        .join("fstar")
                        .join("fstar")
                        .join("lib")
                        .join("fstar")
                        .join("z3-4.13.3")
                        .join("bin")
                        .join("z3.exe"),
                );
            }
            cands.push(
                la.join("AgentOctopus")
                    .join("verifiers")
                    .join("z3")
                    .join("z3-5.5.0-x64-win")
                    .join("bin")
                    .join("z3.exe"),
            );
        }
    }
    #[cfg(not(windows))]
    {
        if let Some(xv) = xdg_verifiers_root() {
            if prover == ProverId::Fstar {
                if let Some(found) =
                    find_bounded_non_symlink(&xv.join("fstar"), &["z3", "z3.exe"], 4)
                {
                    cands.push(found);
                }
            }
            if let Some(found) = find_bounded_non_symlink(&xv.join("z3"), &["z3"], 3) {
                cands.push(found);
            }
        }
        cands.push(PathBuf::from("/usr/local/bin/z3"));
        cands.push(PathBuf::from("/usr/bin/z3"));
    }

    #[cfg(not(windows))]
    {
        if let Some(xv) = xdg_verifiers_root() {
            if let Some(found) = find_bounded_non_symlink(&xv.join("verus"), &["z3"], 3) {
                cands.push(found);
            }
        }
    }
    first_regular_non_symlink(&cands).and_then(|p| p.parent().map(Path::to_path_buf))
}

fn discover_docker_binary(overrides: Option<&TrustedProverDiscovery>) -> Option<PathBuf> {
    if let Some(ov) = overrides {
        if let Some(ref dov) = ov.docker_override {
            return dov
                .as_ref()
                .and_then(|p| first_regular_non_symlink(std::slice::from_ref(p)));
        }
    }
    #[cfg(windows)]
    let cands = [
        PathBuf::from(r"C:\Program Files\Docker\Docker\resources\bin\docker.exe"),
        PathBuf::from(r"C:\ProgramData\DockerDesktop\version-bin\docker.exe"),
    ];
    #[cfg(not(windows))]
    let mut cands = vec![
        PathBuf::from("/usr/local/bin/docker"),
        PathBuf::from("/usr/bin/docker"),
    ];
    #[cfg(not(windows))]
    {
        if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
            cands.push(home.join(".docker").join("bin").join("docker"));
        }
    }
    first_regular_non_symlink(&cands)
}

/// Evaluates the isolated `formal/mathlib_ext/` package independently from `formal/AgentOctopusFormal/`.
///
/// Always checks SHA-256 + static escape hygiene on `AgentOctopusMathlibExt.lean`, and checks
/// whether `formal/mathlib_ext/.lake/packages/{mathlib,cslib}` are provisioned locally. When absent
/// offline, reports [`ProverSignalStatus::ProverNotProvisioned`] honestly without failing `Lean4` (`formal/`).
#[must_use]
pub fn probe_mathlib_ext_signal(
    root: &Path,
    live: bool,
    lake_bin: Option<&Path>,
    timeout: Duration,
) -> ProverSignalEntry {
    let started = Instant::now();
    let rel_lean = Path::new("formal/mathlib_ext/AgentOctopusMathlibExt.lean");
    let expected_sha = PINNED_PROOF_ARTIFACTS
        .iter()
        .find(|&&(p, _, _)| p == "formal/mathlib_ext/AgentOctopusMathlibExt.lean")
        .map(|&(_, _, sha)| sha)
        .unwrap_or("");

    let (sha_ok, escape_findings, hygiene_err) =
        match read_bounded_utf8_no_symlink(root, rel_lean, MAX_PROOF_FILE_BYTES) {
            Ok((bytes, text, _)) => {
                let (_actual, matched) = sha256_bytes_ct_eq(&bytes, expected_sha);
                let escapes = scan_proof_source_for_escapes(&text, "lean4");
                (matched, escapes, None)
            }
            Err((_sz, _sym, _r, _u, err)) => (false, Vec::new(), Some(err)),
        };

    if !sha_ok || !escape_findings.is_empty() || hygiene_err.is_some() {
        let detail = hygiene_err.unwrap_or_else(|| {
            format!(
                "mathlib_ext hygiene failed: sha_ok={sha_ok}, escapes={:?}",
                escape_findings
            )
        });
        return ProverSignalEntry {
            prover: ProverId::Lean4,
            tier: "mathlib_ext_isolated".to_string(),
            status: ProverSignalStatus::FailedTampered,
            provisioned: false,
            binary_or_image: lake_bin.map(|p| p.display().to_string()),
            duration_ms: started.elapsed().as_millis() as u64,
            escape_count: escape_findings.len(),
            detail,
        };
    }

    let pkgs_dir = root
        .join("formal")
        .join("mathlib_ext")
        .join(".lake")
        .join("packages");
    let mathlib_dir = pkgs_dir.join("mathlib");
    let cslib_dir = pkgs_dir.join("cslib");
    let packages_provisioned = fs::symlink_metadata(&mathlib_dir)
        .is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
        && fs::symlink_metadata(&cslib_dir)
            .is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir());

    if !packages_provisioned {
        return ProverSignalEntry {
            prover: ProverId::Lean4,
            tier: "mathlib_ext_isolated".to_string(),
            status: ProverSignalStatus::ProverNotProvisioned,
            provisioned: false,
            binary_or_image: lake_bin.map(|p| p.display().to_string()),
            duration_ms: started.elapsed().as_millis() as u64,
            escape_count: 0,
            detail: "PROVER_NOT_PROVISIONED: formal/mathlib_ext/.lake/packages/{mathlib,cslib} absent locally offline (SHA-256 + escape hygiene verified)"
                .to_string(),
        };
    }

    if !live {
        return ProverSignalEntry {
            prover: ProverId::Lean4,
            tier: "mathlib_ext_isolated".to_string(),
            status: ProverSignalStatus::ManifestVerified,
            provisioned: true,
            binary_or_image: lake_bin.map(|p| p.display().to_string()),
            duration_ms: started.elapsed().as_millis() as u64,
            escape_count: 0,
            detail: "mathlib_ext packages present; SHA-256 + static escape hygiene verified (offline mode)".to_string(),
        };
    }

    let Some(lake_exe) = lake_bin else {
        return ProverSignalEntry {
            prover: ProverId::Lean4,
            tier: "mathlib_ext_isolated".to_string(),
            status: ProverSignalStatus::ProverNotProvisioned,
            provisioned: false,
            binary_or_image: None,
            duration_ms: started.elapsed().as_millis() as u64,
            escape_count: 0,
            detail: "Lean4 lake binary not found for mathlib_ext build".to_string(),
        };
    };

    let mathlib_dir = root.join("formal").join("mathlib_ext");
    let mut cmd = Command::new(lake_exe);
    crate::security::console_defense::CommandConsoleExt::enforce_no_window(&mut cmd);
    cmd.arg("build").current_dir(&mathlib_dir);
    let out = run_command_with_timeout(&mut cmd, timeout);
    ProverSignalEntry {
        prover: ProverId::Lean4,
        tier: "mathlib_ext_isolated".to_string(),
        status: if out.success {
            ProverSignalStatus::ProvedLive
        } else {
            ProverSignalStatus::FailedTampered
        },
        provisioned: true,
        binary_or_image: Some(lake_exe.display().to_string()),
        duration_ms: started.elapsed().as_millis() as u64,
        escape_count: 0,
        detail: out.detail,
    }
}

#[derive(Debug)]
struct BoundedExecOutput {
    success: bool,
    timed_out: bool,
    detail: String,
}

fn kill_child_process_tree(child: &mut Child) {
    let pid = child.id();
    #[cfg(windows)]
    {
        use crate::security::console_defense::CommandConsoleExt;
        let _ = Command::new("taskkill.exe")
            .enforce_no_window()
            .args(["/PID", &pid.to_string(), "/T", "/F"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    let _ = pid;
    let _ = child.kill();
    let _ = child.wait();
}

/// Captured output from [`run_command_with_timeout_captured`].
#[derive(Debug, Clone)]
pub(crate) struct BoundedCapturedOutput {
    pub success: bool,
    pub timed_out: bool,
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub spawn_or_wait_error: Option<String>,
}

const MAX_CAPTURED_PIPE_BYTES: usize = 64 * 1024;

fn spawn_bounded_pipe_reader<R: std::io::Read + Send + 'static>(
    mut reader: R,
) -> std::thread::JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let mut captured = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if captured.len() < MAX_CAPTURED_PIPE_BYTES {
                        let remaining = MAX_CAPTURED_PIPE_BYTES - captured.len();
                        let take = n.min(remaining);
                        captured.extend_from_slice(&buf[..take]);
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        captured
    })
}

/// Runs an already-spawned [`Child`] with concurrent bounded stdout/stderr draining and a
/// strict wall-clock timeout, killing the entire process tree on timeout or wait failure.
pub(crate) fn wait_child_with_timeout_captured(
    mut child: Child,
    timeout: Duration,
) -> BoundedCapturedOutput {
    let stdout_handle = child.stdout.take().map(spawn_bounded_pipe_reader);
    let stderr_handle = child.stderr.take().map(spawn_bounded_pipe_reader);

    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let stdout_bytes = stdout_handle
                    .and_then(|h| h.join().ok())
                    .unwrap_or_default();
                let stderr_bytes = stderr_handle
                    .and_then(|h| h.join().ok())
                    .unwrap_or_default();
                return BoundedCapturedOutput {
                    success: status.success(),
                    timed_out: false,
                    exit_code: status.code(),
                    stdout: String::from_utf8_lossy(&stdout_bytes).to_string(),
                    stderr: String::from_utf8_lossy(&stderr_bytes).to_string(),
                    spawn_or_wait_error: None,
                };
            }
            Ok(None) => {
                if start.elapsed() >= timeout {
                    kill_child_process_tree(&mut child);
                    let stdout_bytes = stdout_handle
                        .and_then(|h| h.join().ok())
                        .unwrap_or_default();
                    let stderr_bytes = stderr_handle
                        .and_then(|h| h.join().ok())
                        .unwrap_or_default();
                    return BoundedCapturedOutput {
                        success: false,
                        timed_out: true,
                        exit_code: None,
                        stdout: String::from_utf8_lossy(&stdout_bytes).to_string(),
                        stderr: String::from_utf8_lossy(&stderr_bytes).to_string(),
                        spawn_or_wait_error: Some(format!(
                            "Timed out after {}s (process killed)",
                            timeout.as_secs()
                        )),
                    };
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(e) => {
                kill_child_process_tree(&mut child);
                let _ = stdout_handle.map(|h| h.join());
                let _ = stderr_handle.map(|h| h.join());
                return BoundedCapturedOutput {
                    success: false,
                    timed_out: false,
                    exit_code: None,
                    stdout: String::new(),
                    stderr: String::new(),
                    spawn_or_wait_error: Some(format!("Wait error: {e}")),
                };
            }
        }
    }
}

/// Spawns `cmd` with piped stdout/stderr drained concurrently on bounded reader threads
/// so verbose provers or OS tools never deadlock on OS pipe buffers.
pub(crate) fn run_command_with_timeout_captured(
    cmd: &mut Command,
    timeout: Duration,
) -> BoundedCapturedOutput {
    use crate::security::console_defense::CommandConsoleExt;
    cmd.enforce_no_window();
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            return BoundedCapturedOutput {
                success: false,
                timed_out: false,
                exit_code: None,
                stdout: String::new(),
                stderr: String::new(),
                spawn_or_wait_error: Some(format!("Failed to spawn command: {e}")),
            };
        }
    };

    wait_child_with_timeout_captured(child, timeout)
}

fn run_command_with_timeout(cmd: &mut Command, timeout: Duration) -> BoundedExecOutput {
    let out = run_command_with_timeout_captured(cmd, timeout);
    if out.timed_out {
        return BoundedExecOutput {
            success: false,
            timed_out: true,
            detail: out.spawn_or_wait_error.unwrap_or_else(|| {
                format!("Timed out after {}s (process killed)", timeout.as_secs())
            }),
        };
    }
    if let Some(err) = out.spawn_or_wait_error {
        return BoundedExecOutput {
            success: false,
            timed_out: false,
            detail: err,
        };
    }
    let stderr = out.stderr.trim();
    let stdout = out.stdout.trim();
    let snippet = if !stderr.is_empty() {
        stderr.chars().take(400).collect::<String>()
    } else {
        stdout.chars().take(400).collect::<String>()
    };
    BoundedExecOutput {
        success: out.success,
        timed_out: false,
        detail: if out.success {
            if snippet.is_empty() {
                "exit 0".to_string()
            } else {
                snippet
            }
        } else {
            format!("exit {:?}: {}", out.exit_code, snippet)
        },
    }
}

fn is_dir_writable(dir: &Path) -> bool {
    let probe = dir.join(format!(
        ".ao_write_probe_{}_{}",
        std::process::id(),
        now_epoch_secs()
    ));
    match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)
    {
        Ok(_) => {
            let _ = fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

fn docker_candidate_images(prover: ProverId) -> &'static [&'static str] {
    match prover {
        ProverId::Kani => &["agentoctopus/verifier-kani:latest", "rfchunt-kani:latest"],
        ProverId::Aeneas => &[
            "agentoctopus/verifier-aeneas:latest",
            "rfchunt-aeneas-charon:latest",
        ],
        ProverId::Rocq => &[
            "agentoctopus/verifier-rocq:latest",
            "mathcomp/mathcomp:2.6.0-rocq-prover-9.0",
        ],
        ProverId::Isabelle => &[
            "agentoctopus/verifier-isabelle:latest",
            "arxiv-to-code-verifiers:isabelle",
        ],
        _ => &[],
    }
}

fn list_docker_images(docker_exe: &Path, timeout: Duration) -> Option<BTreeSet<String>> {
    use crate::security::console_defense::CommandConsoleExt;
    let mut cmd = Command::new(docker_exe);
    cmd.enforce_no_window();
    cmd.args(["images", "--format", "{{.Repository}}:{{.Tag}}"]);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().ok()?;
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if !status.success() {
                    return None;
                }
                let out = child.wait_with_output().ok()?;
                let text = String::from_utf8_lossy(&out.stdout);
                return Some(
                    text.lines()
                        .map(str::trim)
                        .filter(|l| !l.is_empty())
                        .map(ToString::to_string)
                        .collect(),
                );
            }
            Ok(None) => {
                if start.elapsed() >= timeout {
                    kill_child_process_tree(&mut child);
                    return None;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(_) => {
                kill_child_process_tree(&mut child);
                return None;
            }
        }
    }
}

fn prepend_path_env(dir: &Path) -> String {
    let current = std::env::var_os("PATH").unwrap_or_default();
    let mut paths = vec![dir.to_path_buf()];
    paths.extend(std::env::split_paths(&current));
    std::env::join_paths(paths)
        .unwrap_or_else(|_| dir.as_os_str().to_os_string())
        .to_string_lossy()
        .into_owned()
}

fn run_live_prover(
    prover: ProverId,
    root: &Path,
    timeout: Duration,
    overrides: Option<&TrustedProverDiscovery>,
    available_docker_images: Option<&BTreeSet<String>>,
    docker_exe: Option<&Path>,
) -> ProverSignalEntry {
    let started = Instant::now();

    if let Some(ov) = overrides {
        if let Some(custom_args) = ov.arg_overrides.get(&prover) {
            if let Some(bin) = discover_tier1_binary(prover, overrides) {
                use crate::security::console_defense::CommandConsoleExt;
                let mut cmd = Command::new(&bin);
                cmd.enforce_no_window();
                cmd.args(custom_args).current_dir(root);
                let out = run_command_with_timeout(&mut cmd, timeout);
                return ProverSignalEntry {
                    prover,
                    tier: prover.tier_str().to_string(),
                    status: if out.success {
                        ProverSignalStatus::ProvedLive
                    } else {
                        ProverSignalStatus::FailedTampered
                    },
                    provisioned: true,
                    binary_or_image: Some(bin.display().to_string()),
                    duration_ms: started.elapsed().as_millis() as u64,
                    escape_count: 0,
                    detail: out.detail,
                };
            }
        }
    }

    if prover == ProverId::Bend2 {
        let bend_bin = discover_tier1_binary(ProverId::Bend2, overrides);
        let report = BendProofGate::inspect_workspace_with_program(
            root,
            bend_bin.as_deref().map(Path::as_os_str),
        );
        let duration_ms = started.elapsed().as_millis() as u64;
        if !report.verified {
            return ProverSignalEntry {
                prover,
                tier: prover.tier_str().to_string(),
                status: ProverSignalStatus::FailedTampered,
                provisioned: report.toolchain.toolchain_available,
                binary_or_image: report.toolchain.binary_used,
                duration_ms,
                escape_count: usize::from(!report.zero_unsafe)
                    + usize::from(!report.zero_todo)
                    + usize::from(!report.zero_sorry_or_axiom),
                detail: report.failure_reasons.join("; "),
            };
        }
        if report.toolchain.toolchain_available && report.toolchain.verdict_passed == Some(true) {
            return ProverSignalEntry {
                prover,
                tier: prover.tier_str().to_string(),
                status: ProverSignalStatus::ProvedLive,
                provisioned: true,
                binary_or_image: report.toolchain.binary_used,
                duration_ms,
                escape_count: 0,
                detail: format!(
                    "Bend 2 live verdict passed ({}/{} laws)",
                    report.laws_proved_count,
                    BEND_EXPECTED_LAWS.len()
                ),
            };
        }
        return ProverSignalEntry {
            prover,
            tier: prover.tier_str().to_string(),
            status: ProverSignalStatus::ProverNotProvisioned,
            provisioned: false,
            binary_or_image: None,
            duration_ms,
            escape_count: 0,
            detail: "Bend CLI not provisioned in trusted roots; SHA-256 + static gate verified"
                .to_string(),
        };
    }

    if prover.is_tier1_native() {
        let Some(bin) = discover_tier1_binary(prover, overrides) else {
            return ProverSignalEntry {
                prover,
                tier: prover.tier_str().to_string(),
                status: ProverSignalStatus::ProverNotProvisioned,
                provisioned: false,
                binary_or_image: None,
                duration_ms: started.elapsed().as_millis() as u64,
                escape_count: 0,
                detail: format!(
                    "Tier 1 binary for '{}' not found in trusted fixed roots",
                    prover.as_str()
                ),
            };
        };

        if prover == ProverId::Lean4 {
            let formal_dir = root.join("formal");
            let has_lake_cache = formal_dir.join(".lake").is_dir();
            if !has_lake_cache || !is_dir_writable(&formal_dir) {
                return ProverSignalEntry {
                    prover,
                    tier: prover.tier_str().to_string(),
                    status: ProverSignalStatus::ManifestVerified,
                    provisioned: true,
                    binary_or_image: Some(bin.display().to_string()),
                    duration_ms: started.elapsed().as_millis() as u64,
                    escape_count: 0,
                    detail: "Packaged/read-only formal root without .lake cache; SHA-256 manifest + static escape hygiene verified".to_string(),
                };
            }
        }

        let out = match prover {
            ProverId::Lean4 => {
                use crate::security::console_defense::CommandConsoleExt;
                let formal_dir = root.join("formal");
                let mut cmd1 = Command::new(&bin);
                cmd1.enforce_no_window();
                cmd1.arg("build").current_dir(&formal_dir);
                let r1 = run_command_with_timeout(&mut cmd1, timeout);
                if !r1.success {
                    r1
                } else {
                    let mut cmd2 = Command::new(&bin);
                    cmd2.enforce_no_window();
                    cmd2.args(["env", "lean", "AgentOctopusFormal/AxiomAudit.lean"])
                        .current_dir(&formal_dir);
                    let mut r2 = run_command_with_timeout(&mut cmd2, timeout);
                    if r2.success {
                        let mext = probe_mathlib_ext_signal(root, true, Some(&bin), timeout);
                        if mext.status == ProverSignalStatus::FailedTampered {
                            r2.success = false;
                            r2.detail =
                                format!("{} | mathlib_ext FAILED: {}", r2.detail, mext.detail);
                        } else {
                            r2.detail =
                                format!("{} | mathlib_ext: {}", r2.detail, mext.status.as_str());
                        }
                    }
                    r2
                }
            }
            ProverId::Dafny => {
                use crate::security::console_defense::CommandConsoleExt;
                let target = root
                    .join("formal")
                    .join("dafny")
                    .join("NoBreakInNoBreakOut.dfy");
                let mut cmd = Command::new(&bin);
                cmd.enforce_no_window();
                cmd.arg("verify").arg(&target).current_dir(root);
                if let Some(z3_dir) = discover_standalone_z3_dir(ProverId::Dafny, overrides) {
                    cmd.env("PATH", prepend_path_env(&z3_dir));
                }
                run_command_with_timeout(&mut cmd, timeout)
            }
            ProverId::Verus => {
                use crate::security::console_defense::CommandConsoleExt;
                let target = root
                    .join("formal")
                    .join("verus")
                    .join("no_breakin_breakout_verus.rs");
                let mut cmd = Command::new(&bin);
                cmd.enforce_no_window();
                cmd.arg(&target).current_dir(root);
                if let Some(verus_z3) = discover_verus_z3_binary(Some(&bin), overrides) {
                    cmd.env("VERUS_Z3_PATH", verus_z3);
                }
                run_command_with_timeout(&mut cmd, timeout)
            }
            ProverId::Fstar => {
                use crate::security::console_defense::CommandConsoleExt;
                let target = root
                    .join("formal")
                    .join("fstar")
                    .join("NoBreakInNoBreakOut.fst");
                let odir = std::env::temp_dir().join(format!(
                    "ao_fstar_check_{}_{}",
                    std::process::id(),
                    now_epoch_secs()
                ));
                let _ = fs::create_dir_all(&odir);
                let mut cmd = Command::new(&bin);
                cmd.enforce_no_window();
                cmd.arg("--cache_off")
                    .arg("--odir")
                    .arg(&odir)
                    .arg(&target)
                    .current_dir(root);
                if let Some(z3_dir) = discover_standalone_z3_dir(ProverId::Fstar, overrides) {
                    cmd.env("PATH", prepend_path_env(&z3_dir));
                }
                let res = run_command_with_timeout(&mut cmd, timeout);
                let _ = fs::remove_dir_all(&odir);
                res
            }
            _ => BoundedExecOutput {
                success: false,
                timed_out: false,
                detail: "Unsupported Tier 1 prover".to_string(),
            },
        };

        return ProverSignalEntry {
            prover,
            tier: prover.tier_str().to_string(),
            status: if out.success {
                ProverSignalStatus::ProvedLive
            } else {
                ProverSignalStatus::FailedTampered
            },
            provisioned: true,
            binary_or_image: Some(bin.display().to_string()),
            duration_ms: started.elapsed().as_millis() as u64,
            escape_count: 0,
            detail: if out.timed_out {
                format!("Live prover timed out: {}", out.detail)
            } else {
                out.detail
            },
        };
    }

    // Tier 2 Docker provers (`kani`, `aeneas`, `rocq`, `isabelle`)
    let Some(docker) = docker_exe else {
        return ProverSignalEntry {
            prover,
            tier: prover.tier_str().to_string(),
            status: ProverSignalStatus::ProverNotProvisioned,
            provisioned: false,
            binary_or_image: None,
            duration_ms: started.elapsed().as_millis() as u64,
            escape_count: 0,
            detail: "Docker CLI not found in trusted paths".to_string(),
        };
    };

    let matched_image = available_docker_images.and_then(|imgs| {
        docker_candidate_images(prover)
            .iter()
            .find(|cand| imgs.contains(**cand))
            .copied()
    });
    let Some(image) = matched_image else {
        return ProverSignalEntry {
            prover,
            tier: prover.tier_str().to_string(),
            status: ProverSignalStatus::ProverNotProvisioned,
            provisioned: false,
            binary_or_image: docker_candidate_images(prover)
                .first()
                .map(|s| (*s).to_string()),
            duration_ms: started.elapsed().as_millis() as u64,
            escape_count: 0,
            detail: "Tier 2 Docker image or daemon unavailable".to_string(),
        };
    };

    let host_mount_dir = match prover {
        ProverId::Kani | ProverId::Aeneas => root.join("formal").join("rust_kernel"),
        ProverId::Rocq => root.join("formal").join("rocq"),
        ProverId::Isabelle => root.join("formal").join("isabelle"),
        _ => root.to_path_buf(),
    };
    let mount_arg = format!("{}:/work:ro", host_mount_dir.display());
    let inner_cmd = match prover {
        ProverId::Kani => {
            "mkdir -p /tmp/k /tmp/cargo_home && cp -r /work/. /tmp/k/ && export PATH=\"/usr/local/rustup/toolchains/nightly-2026-08-21-x86_64-unknown-linux-gnu/bin:/root/.kani/kani-0.68.0/bin:/usr/local/cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\" && export CARGO_HOME=/tmp/cargo_home && export CARGO_NET_OFFLINE=true && cargo kani --manifest-path /tmp/k/Cargo.toml --target-dir /tmp/k_target"
        }
        ProverId::Aeneas => {
            "mkdir -p /tmp/ae /tmp/ae_lean /tmp/cargo_home && cp -r /work/. /tmp/ae/ && cd /tmp/ae && CARGO_HOME=/tmp/cargo_home charon cargo --preset=aeneas --dest-file /tmp/ae.llbc -- --offline && aeneas -sequential -no-progress-bar -backend lean -dest /tmp/ae_lean -use-lean-modules false /tmp/ae.llbc"
        }
        ProverId::Rocq => {
            "mkdir -p /tmp/rocq && cp /work/NoBreakInNoBreakOut.v /work/_CoqProject /tmp/rocq/ && cd /tmp/rocq && (rocq makefile -f _CoqProject -o Makefile && make || rocq compile -Q . AgentOctopusRocq NoBreakInNoBreakOut.v)"
        }
        ProverId::Isabelle => {
            "mkdir -p /tmp/isa /tmp/isa_home && cp /work/NoBreakInNoBreakOut.thy /work/ROOT /tmp/isa/ && HOME=/tmp/isa_home isabelle build -D /tmp/isa"
        }
        _ => "false",
    };

    let (shell_bin, shell_flag) = if prover == ProverId::Kani {
        ("bash", "-c")
    } else {
        ("sh", "-lc")
    };

    let docker_timeout = timeout.max(Duration::from_secs(MAX_PROVER_TIMEOUT_SECS));

    let mut cmd = Command::new(docker);
    crate::security::console_defense::CommandConsoleExt::enforce_no_window(&mut cmd);
    cmd.args([
        "run",
        "--rm",
        "--network=none",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--read-only",
        "--memory=6g",
        "--tmpfs",
        "/tmp:rw,exec,nosuid",
        "-v",
        &mount_arg,
        image,
        shell_bin,
        shell_flag,
        inner_cmd,
    ]);

    let out = run_command_with_timeout(&mut cmd, docker_timeout);
    ProverSignalEntry {
        prover,
        tier: prover.tier_str().to_string(),
        status: if out.success {
            ProverSignalStatus::ProvedLive
        } else {
            ProverSignalStatus::FailedTampered
        },
        provisioned: true,
        binary_or_image: Some(image.to_string()),
        duration_ms: started.elapsed().as_millis() as u64,
        escape_count: 0,
        detail: if out.timed_out {
            format!("Live prover timed out: {}", out.detail)
        } else {
            out.detail
        },
    }
}

// ==============================================================================
// Primary Signal Engine Entrypoints & ObservationBus Emission
// ==============================================================================

/// Verifies `formal/proof_manifest.json`, all 12 pinned formal/STRIDE artifacts,
/// comment/string/cartouche-stripped escape-hatch hygiene, Bend 2 50-law gate,
/// optional STRIDE archive summary, and optional bounded live prover execution.
#[must_use]
pub fn verify_formal_signals(req: &VerifySignalsRequest) -> FormalVerificationSignalsReport {
    verify_formal_signals_with_options(req, None)
}

/// Executes formal signal verification with an optional [`TrustedProverDiscovery`] override
/// (used by deterministic negative-control tests for missing/failing/timeout provers).
#[must_use]
pub fn verify_formal_signals_with_options(
    req: &VerifySignalsRequest,
    discovery_override: Option<&TrustedProverDiscovery>,
) -> FormalVerificationSignalsReport {
    let base_root = req
        .workspace_root
        .as_deref()
        .unwrap_or_else(|| Path::new("."));
    let root = resolve_formal_root(base_root);
    let evaluated_at_epoch_secs = now_epoch_secs();
    let timeout_secs = req
        .timeout_secs
        .unwrap_or(DEFAULT_PROVER_TIMEOUT_SECS)
        .clamp(MIN_PROVER_TIMEOUT_SECS, MAX_PROVER_TIMEOUT_SECS);
    let timeout = Duration::from_secs(timeout_secs);

    let mut failure_reasons = Vec::new();
    let manifest_rel = Path::new("formal/proof_manifest.json");
    let mut manifest_sha256: Option<String> = None;
    let mut manifest_verified = false;
    let mut parsed_manifest: Option<ProofManifest> = None;

    match read_bounded_utf8_no_symlink(&root, manifest_rel, MAX_MANIFEST_FILE_BYTES) {
        Ok((bytes, text, _len)) => {
            let (actual_hex, ct_ok) = sha256_bytes_ct_eq(&bytes, PROOF_MANIFEST_JSON_SHA256);
            manifest_sha256 = Some(actual_hex.clone());
            if !ct_ok {
                failure_reasons.push(format!(
                    "formal/proof_manifest.json SHA-256 mismatch (expected {}, got {})",
                    PROOF_MANIFEST_JSON_SHA256, actual_hex
                ));
            }
            match serde_json::from_str::<ProofManifest>(&text) {
                Ok(m) => {
                    if m.schema_version != "1.0" {
                        failure_reasons.push(format!(
                            "Unsupported proof_manifest.json schema_version '{}'",
                            m.schema_version
                        ));
                    } else if ct_ok {
                        manifest_verified = true;
                    }
                    parsed_manifest = Some(m);
                }
                Err(e) => {
                    failure_reasons.push(format!("Invalid formal/proof_manifest.json JSON: {e}"));
                }
            }
        }
        Err((_sz, _sym, _r, _u, err)) => {
            failure_reasons.push(err);
        }
    }

    // Exact 1-to-1 entry parity check between parsed manifest and compiled-in pinned table
    let mut manifest_entry_map: BTreeMap<String, ProofManifestEntry> = BTreeMap::new();
    let mut pinned_map: BTreeMap<&str, (&str, &str)> = BTreeMap::new();
    for &(path, kind, sha) in &PINNED_PROOF_ARTIFACTS {
        pinned_map.insert(path, (kind, sha));
    }

    if let Some(ref m) = parsed_manifest {
        if m.entries.len() != PINNED_PROOF_ARTIFACTS.len() {
            manifest_verified = false;
            failure_reasons.push(format!(
                "proof_manifest.json entry count {} != expected {}",
                m.entries.len(),
                PINNED_PROOF_ARTIFACTS.len()
            ));
        }
        for entry in &m.entries {
            if manifest_entry_map.contains_key(&entry.path) {
                manifest_verified = false;
                failure_reasons.push(format!(
                    "Duplicate entry '{}' in proof_manifest.json",
                    entry.path
                ));
                continue;
            }
            match pinned_map.get(entry.path.as_str()) {
                Some(&(exp_kind, exp_sha)) => {
                    if entry.kind != exp_kind {
                        manifest_verified = false;
                        failure_reasons.push(format!(
                            "Manifest entry '{}' kind '{}' != pinned '{}'",
                            entry.path, entry.kind, exp_kind
                        ));
                    }
                    if !entry.sha256.eq_ignore_ascii_case(exp_sha) {
                        manifest_verified = false;
                        failure_reasons.push(format!(
                            "Manifest entry '{}' SHA-256 '{}' != pinned '{}'",
                            entry.path, entry.sha256, exp_sha
                        ));
                    }
                    if entry.max_bytes == 0 || entry.max_bytes > MAX_PROOF_FILE_BYTES {
                        manifest_verified = false;
                        failure_reasons.push(format!(
                            "Manifest entry '{}' max_bytes {} out of bounds",
                            entry.path, entry.max_bytes
                        ));
                    }
                }
                None => {
                    manifest_verified = false;
                    failure_reasons.push(format!(
                        "Unexpected extra entry '{}' in proof_manifest.json",
                        entry.path
                    ));
                }
            }
            manifest_entry_map.insert(entry.path.clone(), entry.clone());
        }
        for &(path, _, _) in &PINNED_PROOF_ARTIFACTS {
            if !manifest_entry_map.contains_key(path) {
                manifest_verified = false;
                failure_reasons.push(format!(
                    "Missing required entry '{}' in proof_manifest.json",
                    path
                ));
            }
        }
    }

    // Verify every pinned artifact on disk (symlink-free, bounded size, valid UTF-8, SHA-256, zero escapes)
    let mut artifacts = Vec::with_capacity(PINNED_PROOF_ARTIFACTS.len());
    let mut artifact_escapes_by_prover: BTreeMap<ProverId, usize> = BTreeMap::new();
    let mut artifact_failed_by_prover: BTreeMap<ProverId, Vec<String>> = BTreeMap::new();
    let mut zero_escapes = true;

    for &(rel_str, kind, pinned_sha) in &PINNED_PROOF_ARTIFACTS {
        let rel_path = Path::new(rel_str);
        let max_bytes = manifest_entry_map
            .get(rel_str)
            .map(|e| e.max_bytes.min(MAX_PROOF_FILE_BYTES))
            .unwrap_or(MAX_PROOF_FILE_BYTES);

        let associated_provers: Vec<ProverId> = manifest_entry_map
            .get(rel_str)
            .map(|e| e.provers.clone())
            .unwrap_or_else(|| default_provers_for_kind(kind));

        match read_bounded_utf8_no_symlink(&root, rel_path, max_bytes) {
            Ok((bytes, text, len)) => {
                let (actual_hex, sha_ok) = sha256_bytes_ct_eq(&bytes, pinned_sha);
                if !sha_ok {
                    let msg = format!(
                        "SHA-256 mismatch for '{}' (expected {}, got {})",
                        rel_str, pinned_sha, actual_hex
                    );
                    failure_reasons.push(msg.clone());
                    for p in &associated_provers {
                        artifact_failed_by_prover
                            .entry(*p)
                            .or_default()
                            .push(msg.clone());
                    }
                }
                let escapes = scan_proof_source_for_escapes(&text, kind);
                if !escapes.is_empty() {
                    zero_escapes = false;
                    let msg = format!(
                        "Forbidden escape hatch(es) in '{}': {}",
                        rel_str,
                        escapes.join(", ")
                    );
                    failure_reasons.push(msg.clone());
                    for p in &associated_provers {
                        *artifact_escapes_by_prover.entry(*p).or_insert(0) += escapes.len();
                        artifact_failed_by_prover
                            .entry(*p)
                            .or_default()
                            .push(msg.clone());
                    }
                }
                artifacts.push(ArtifactVerificationRecord {
                    path: rel_str.to_string(),
                    kind: kind.to_string(),
                    expected_sha256: pinned_sha.to_string(),
                    actual_sha256: Some(actual_hex),
                    bytes: Some(len),
                    sha256_matched: sha_ok,
                    symlink_rejected: false,
                    utf8_valid: true,
                    size_valid: true,
                    escape_findings: escapes,
                });
            }
            Err((bytes_opt, symlink_rejected, _readable, utf8_valid, err)) => {
                failure_reasons.push(err.clone());
                for p in &associated_provers {
                    artifact_failed_by_prover
                        .entry(*p)
                        .or_default()
                        .push(err.clone());
                }
                artifacts.push(ArtifactVerificationRecord {
                    path: rel_str.to_string(),
                    kind: kind.to_string(),
                    expected_sha256: pinned_sha.to_string(),
                    actual_sha256: None,
                    bytes: bytes_opt,
                    sha256_matched: false,
                    symlink_rejected,
                    utf8_valid,
                    size_valid: bytes_opt.is_some_and(|b| b > 0 && b <= max_bytes),
                    escape_findings: Vec::new(),
                });
            }
        }
    }

    // Always verify Bend 2 50-law pure-Rust gate in-process (standalone MSI compatible)
    let bend_offline_report = BendProofGate::inspect_workspace_with_program(&root, None);
    if !bend_offline_report.verified {
        if !bend_offline_report.zero_unsafe
            || !bend_offline_report.zero_todo
            || !bend_offline_report.zero_sorry_or_axiom
        {
            zero_escapes = false;
        }
        let bend_err = if bend_offline_report.failure_reasons.is_empty() {
            "Bend 2 50-law proof gate failed".to_string()
        } else {
            bend_offline_report.failure_reasons.join("; ")
        };
        failure_reasons.push(bend_err.clone());
        artifact_failed_by_prover
            .entry(ProverId::Bend2)
            .or_default()
            .push(bend_err);
    }

    let stride_summary = if req.include_stride {
        let stride_root = resolve_stride_root(base_root);
        let summary = summarize_stride_archive(&stride_root);
        if summary.fail_closed_triggered || !summary.unverified_gaps.is_empty() {
            failure_reasons.push(format!(
                "STRIDE archive reported fail-closed or unverified gaps: {}",
                summary.detail
            ));
        }
        Some(summary)
    } else {
        None
    };

    let selected_provers: Vec<ProverId> = match req.provers {
        Some(ref list) if !list.is_empty() => {
            let mut dedup = BTreeSet::new();
            list.iter().copied().filter(|p| dedup.insert(*p)).collect()
        }
        _ => ProverId::ALL.to_vec(),
    };

    let any_tier2_selected = selected_provers.iter().any(|p| p.is_tier2_docker());
    let docker_exe = if req.live && any_tier2_selected {
        discover_docker_binary(discovery_override)
    } else {
        None
    };
    let docker_images = docker_exe
        .as_deref()
        .and_then(|d| list_docker_images(d, Duration::from_secs(10)));

    let mut prover_entries = Vec::with_capacity(selected_provers.len());
    for prover in selected_provers {
        let escape_count = artifact_escapes_by_prover
            .get(&prover)
            .copied()
            .unwrap_or(0);
        if let Some(errs) = artifact_failed_by_prover.get(&prover) {
            prover_entries.push(ProverSignalEntry {
                prover,
                tier: prover.tier_str().to_string(),
                status: ProverSignalStatus::FailedTampered,
                provisioned: false,
                binary_or_image: None,
                duration_ms: 0,
                escape_count,
                detail: errs.join("; "),
            });
            continue;
        }
        if !manifest_verified {
            prover_entries.push(ProverSignalEntry {
                prover,
                tier: prover.tier_str().to_string(),
                status: ProverSignalStatus::FailedTampered,
                provisioned: false,
                binary_or_image: None,
                duration_ms: 0,
                escape_count,
                detail: "Proof manifest verification failed".to_string(),
            });
            continue;
        }

        if !req.live {
            prover_entries.push(ProverSignalEntry {
                prover,
                tier: prover.tier_str().to_string(),
                status: ProverSignalStatus::ManifestVerified,
                provisioned: false,
                binary_or_image: None,
                duration_ms: 0,
                escape_count: 0,
                detail: "Pinned SHA-256 manifest and static escape scan verified (offline mode)"
                    .to_string(),
            });
        } else {
            let entry = run_live_prover(
                prover,
                &root,
                timeout,
                discovery_override,
                docker_images.as_ref(),
                docker_exe.as_deref(),
            );
            if entry.status == ProverSignalStatus::FailedTampered {
                failure_reasons.push(format!("{}: {}", prover.as_str(), entry.detail));
            }
            prover_entries.push(entry);
        }
    }

    let any_tampered = !manifest_verified
        || !zero_escapes
        || !failure_reasons.is_empty()
        || artifacts
            .iter()
            .any(|a| !a.sha256_matched || a.symlink_rejected || !a.utf8_valid || !a.size_valid)
        || prover_entries
            .iter()
            .any(|p| p.status == ProverSignalStatus::FailedTampered);

    let all_proved_live = !any_tampered
        && prover_entries.len() == ProverId::ALL.len()
        && prover_entries
            .iter()
            .all(|p| p.status == ProverSignalStatus::ProvedLive);

    let overall_status = if any_tampered {
        OverallSignalStatus::FailedTampered
    } else if all_proved_live {
        OverallSignalStatus::VerifiedLive
    } else {
        OverallSignalStatus::ManifestVerifiedPartial
    };

    let passed = overall_status != OverallSignalStatus::FailedTampered;
    let kill_level_floor = if passed {
        GraduatedKillLevel::Normal
    } else {
        GraduatedKillLevel::Quarantine
    };

    FormalVerificationSignalsReport {
        schema_version: "1.0".to_string(),
        passed,
        overall_status,
        kill_level_floor,
        manifest_sha256,
        manifest_verified,
        zero_escapes,
        resolved_root: root.display().to_string(),
        artifacts,
        provers: prover_entries,
        stride_summary,
        failure_reasons,
        evaluated_at_epoch_secs,
    }
}

fn default_provers_for_kind(kind: &str) -> Vec<ProverId> {
    match kind {
        "rust_kernel" => vec![ProverId::Verus, ProverId::Kani, ProverId::Aeneas],
        "verus" | "rattle" => vec![ProverId::Verus],
        "lean4" | "lean4_meta" | "lean4_root" | "mathlib_ext" | "rattle_antt" => {
            vec![ProverId::Lean4]
        }
        "dafny" => vec![ProverId::Dafny],
        "fstar" => vec![ProverId::Fstar],
        "rocq" => vec![ProverId::Rocq],
        "isabelle" | "isabelle_root" => vec![ProverId::Isabelle],
        _ => vec![
            ProverId::Lean4,
            ProverId::Dafny,
            ProverId::Verus,
            ProverId::Fstar,
            ProverId::Kani,
            ProverId::Aeneas,
            ProverId::Rocq,
            ProverId::Isabelle,
        ],
    }
}

/// Emits an [`ObservationSignal`] onto `bus` summarizing a [`FormalVerificationSignalsReport`].
///
/// - Clean (`VERIFIED_LIVE` / `MANIFEST_VERIFIED_PARTIAL`): `SignalKind::WatcherHeartbeat`, `SignalSeverity::Info`.
/// - Tampered (`FAILED_TAMPERED`): `SignalKind::IntegrityTamper`, `SignalSeverity::Critical`,
///   latching `SignalSource::FormalVerifier` as tampered on the bus (forcing `Quarantine`).
pub fn emit_formal_signals_to_bus(
    report: &FormalVerificationSignalsReport,
    bus: &mut ObservationBus,
    now_epoch_secs: u64,
) -> ObservationSignal {
    let (kind, severity, summary) = if report.overall_status == OverallSignalStatus::FailedTampered
    {
        (
            SignalKind::IntegrityTamper,
            SignalSeverity::Critical,
            format!(
                "Formal verification signals FAILED_TAMPERED: {}",
                if report.failure_reasons.is_empty() {
                    "integrity/hygiene check failed".to_string()
                } else {
                    report.failure_reasons.join("; ")
                }
            ),
        )
    } else {
        (
            SignalKind::WatcherHeartbeat,
            SignalSeverity::Info,
            format!(
                "Formal verification signals {}: manifest_verified={}, zero_escapes={}, provers={}",
                report.overall_status.as_str(),
                report.manifest_verified,
                report.zero_escapes,
                report.provers.len()
            ),
        )
    };

    let signal = ObservationSignal::new(
        1,
        SignalSource::FormalVerifier,
        kind,
        severity,
        "formal_verification_signals",
        summary,
        now_epoch_secs,
    );
    bus.push(signal)
}
