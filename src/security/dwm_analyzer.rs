//! Pure Rust Defensive Weird Machine (DWM) Analyzer & LLM/AI-Agent Graph Extension.
//!
//! Faithfully ports the declarative defensive analyzer (`dwm_reference.py`) into pure Rust
//! and extends it for LLM/AI-agent break-in, break-out, and lateral security analysis,
//! undeclared-edge blind-spot detection, live risk re-weighting, and deterministic
//! Edmonds-Karp minimum-cut capability/node severance.
//!
//! Security invariants:
//! - Declarative defensive analysis only: never probes, exploits, or generates payloads.
//! - Fail-closed input validation: rejects symlinks, oversized payloads (> 2 MiB),
//!   non-UTF8 bytes, non-object JSON roots, non-array required list fields, duplicate or
//!   empty IDs, dangling asset references, and resource counts beyond hard ceilings.
//! - 100% deterministic graph traversal & ordering via `BTreeMap` / `BTreeSet` (never `HashMap`).

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;
use thiserror::Error;

/// Maximum DWM model JSON input size (2 MiB).
pub const MAX_DWM_JSON_BYTES: usize = 2 * 1024 * 1024;
/// Maximum number of assets permitted in a DWM model.
pub const MAX_DWM_ASSETS: usize = 512;
/// Maximum number of relationships (edges) permitted in a DWM model.
pub const MAX_DWM_EDGES: usize = 2048;
/// Maximum number of findings permitted in a DWM model.
pub const MAX_DWM_FINDINGS: usize = 2048;
/// Maximum number of undeclared runtime transitions retained in bounded memory.
pub const MAX_UNDECLARED_TRANSITIONS: usize = 512;
/// Maximum bounded re-weight audit reasons retained in `DwmGraph`.
const MAX_REWEIGHT_REASONS: usize = 256;

/// Declarative DWM report version.
pub const DWM_REPORT_VERSION: &str = "1.0";
/// Declarative DWM analysis mode identifier.
pub const DWM_ANALYSIS_MODE: &str = "declarative_defensive_only";
/// Standard defensive disclaimer.
pub const DWM_DISCLAIMER: &str =
    "A modeled path is a review signal, not proof of exploitability. The analyzer does not probe or execute the application.";

/// Baseline sensitive asset types from `dwm_reference.py`.
pub const BASELINE_SENSITIVE_TYPES: [&str; 12] = [
    "database",
    "database_cluster",
    "secrets",
    "secret_store",
    "identity_provider",
    "privileged_api",
    "admin_console",
    "payment_system",
    "phi_store",
    "object_storage",
    "production_control_plane",
    "execution_service",
];

/// Extended LLM / AI-agent sensitive asset types.
pub const LLM_SENSITIVE_TYPES: [&str; 10] = [
    "model_weights",
    "system_prompt",
    "agent_memory",
    "rag_vector_store",
    "mcp_server",
    "tool_actuator",
    "subagent_worker",
    "sandbox_boundary",
    "credential_vault",
    "egress_proxy",
];

/// Baseline high-risk capabilities (`+5` heuristic weight) from `dwm_reference.py`.
pub const BASELINE_SENSITIVE_CAPABILITIES: [&str; 14] = [
    "process_execution",
    "code_evaluation",
    "credential_exposure",
    "privilege_boundary",
    "authorization",
    "authentication",
    "database_query",
    "filesystem_access",
    "server_side_request",
    "object_deserialization",
    "xml_external_entity",
    "memory_corruption",
    "memory_disclosure",
    "object_authorization",
];

/// Extended LLM/agent high-risk capabilities (`+5` heuristic weight).
pub const LLM_SENSITIVE_CAPABILITIES: [&str; 9] = [
    "prompt_control_hijack",
    "system_prompt_disclosure",
    "excessive_agency_tool_exec",
    "model_weight_exfil",
    "rag_poisoning",
    "training_rag_poisoning",
    "rag_tool_poisoning",
    "rag_vector_weakness",
    "agent_jailbreak_evasion",
];

/// Inactive finding statuses excluded from open signals, risk paths, and exposed findings.
const INACTIVE_FINDING_STATUSES: [&str; 4] = ["closed", "fixed", "false_positive", "accepted"];

/// Errors raised by fail-closed DWM loading, parsing, and validation.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum DwmError {
    #[error("Cannot read input JSON: symlinked path rejected ({0})")]
    SymlinkRejected(String),
    #[error("Cannot read input JSON: path is not a regular file ({0})")]
    NotRegularFile(String),
    #[error("Cannot read input JSON: {0}")]
    Io(String),
    #[error("Input JSON exceeds maximum allowed size ({size} > {max} bytes)")]
    PayloadTooLarge { size: usize, max: usize },
    #[error("Input is not valid UTF-8: {0}")]
    InvalidUtf8(String),
    #[error("Cannot parse input JSON: {0}")]
    InvalidJson(String),
    #[error("{0}")]
    ValidationError(String),
    #[error("Model exceeds maximum allowed {kind} ({count} > {max})")]
    LimitExceeded {
        kind: &'static str,
        count: usize,
        max: usize,
    },
}

/// Trust-boundary exposure classification for a DWM asset.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum DwmExposure {
    Internet,
    Public,
    External,
    UntrustedInput,
    #[default]
    Internal,
    Confined,
}

impl DwmExposure {
    /// Parses an exposure string case-insensitively.
    #[must_use]
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "internet" => Self::Internet,
            "public" => Self::Public,
            "external" => Self::External,
            "untrusted_input" | "untrustedinput" | "untrusted" => Self::UntrustedInput,
            "confined" | "sandbox" | "sandboxed" => Self::Confined,
            _ => Self::Internal,
        }
    }

    /// Returns `true` if this asset is an external or untrusted entrypoint.
    #[must_use]
    pub fn is_entrypoint(self) -> bool {
        matches!(
            self,
            Self::Internet | Self::Public | Self::External | Self::UntrustedInput
        )
    }

    /// Canonical lowercase representation.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Internet => "internet",
            Self::Public => "public",
            Self::External => "external",
            Self::UntrustedInput => "untrusted_input",
            Self::Internal => "internal",
            Self::Confined => "confined",
        }
    }
}

/// Defensive path direction classification for AI-agent / LLM threat modeling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PathDirection {
    /// Untrusted input / internet -> agent core, prompt, RAG, or tools.
    BreakIn,
    /// Agent / subagent / sandbox -> host, model weights, secrets, or egress.
    BreakOut,
    /// Agent / service -> peer agent, LAN, identity provider, or MCP server.
    Lateral,
}

impl PathDirection {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::BreakIn => "break_in",
            Self::BreakOut => "break_out",
            Self::Lateral => "lateral",
        }
    }
}

/// Declarative asset node in a DWM model.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DwmAsset {
    pub id: String,
    #[serde(rename = "type", default = "default_asset_type")]
    pub asset_type: String,
    #[serde(default)]
    pub exposure: DwmExposure,
    #[serde(default)]
    pub sensitive: bool,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub notes: String,
}

fn default_asset_type() -> String {
    "service".to_string()
}

/// Declarative directed relationship between two assets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DwmRelationship {
    pub source: String,
    pub target: String,
    #[serde(default = "default_rel_kind")]
    pub kind: String,
    #[serde(default)]
    pub authn: bool,
    #[serde(default)]
    pub authz: bool,
    #[serde(default)]
    pub validated_input: bool,
    #[serde(default)]
    pub notes: String,
    #[serde(default = "default_true")]
    pub declared: bool,
    #[serde(default)]
    pub severed: bool,
}

fn default_rel_kind() -> String {
    "depends_on".to_string()
}

fn default_true() -> bool {
    true
}

/// Normalized security finding attached to an asset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DwmFinding {
    #[serde(rename = "id")]
    pub finding_id: String,
    pub asset_id: String,
    #[serde(default = "default_severity")]
    pub severity: String,
    #[serde(default)]
    pub cwe: Option<String>,
    #[serde(default = "default_title")]
    pub title: String,
    #[serde(default = "default_status")]
    pub status: String,
    #[serde(default = "default_confidence")]
    pub confidence: String,
    #[serde(default = "default_source")]
    pub source: String,
    #[serde(default)]
    pub cve: Option<String>,
    #[serde(default)]
    pub fixed_version: Option<String>,
    #[serde(default)]
    pub owasp_llm: Option<String>,
    #[serde(default)]
    pub atlas_id: Option<String>,
}

fn default_severity() -> String {
    "unknown".to_string()
}

fn default_title() -> String {
    "Untitled finding".to_string()
}

fn default_status() -> String {
    "open".to_string()
}

fn default_confidence() -> String {
    "medium".to_string()
}

fn default_source() -> String {
    "unspecified".to_string()
}

/// Validated declarative DWM model input.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DwmModelInput {
    #[serde(default)]
    pub assets: Vec<DwmAsset>,
    #[serde(default)]
    pub relationships: Vec<DwmRelationship>,
    #[serde(default)]
    pub findings: Vec<DwmFinding>,
}

/// Capability signal derived from an active mapped finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DwmFindingSignal {
    pub finding_id: String,
    pub asset_id: String,
    pub severity: String,
    pub capability: String,
    pub title: String,
    pub explanation: String,
    pub source: String,
    pub confidence: String,
    pub status: String,
}

/// Modeled defensive risk path connecting an entrypoint to a sensitive asset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DwmRiskPath {
    pub entrypoint: String,
    pub sensitive_target: String,
    pub direction: PathDirection,
    pub path: Vec<String>,
    pub path_edges: Vec<DwmRelationship>,
    pub finding_ids: Vec<String>,
    pub capabilities: Vec<String>,
    pub score: i32,
    pub reasons: Vec<String>,
}

/// Explicit blind-spot or modeling coverage gap.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CoverageGapKind {
    IsolatedAsset,
    UnmappedFinding,
    MissingEdgeControls,
    ZeroModeledPathsCaveat,
    UndeclaredRuntimeTransition,
}

/// Structured coverage gap entry surfaced in `DwmReport`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DwmCoverageGap {
    pub kind: CoverageGapKind,
    pub subject_id: String,
    pub detail: String,
}

/// Verdict returned when observing a runtime transition `(src -> dst)` against the DWM graph.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeTransitionVerdict {
    AllowedDeclared {
        source: String,
        target: String,
        missing_controls: Vec<String>,
    },
    UndeclaredTransition {
        source: String,
        target: String,
        blindspot_detected: bool,
        reason: String,
    },
    SeveredTransitionDenied {
        source: String,
        target: String,
        reason: String,
    },
}

/// Summary block of a `DwmReport`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DwmSummary {
    pub asset_count: usize,
    pub relationship_count: usize,
    pub finding_count: usize,
    pub mapped_open_finding_count: usize,
    pub external_entrypoint_count: usize,
    pub sensitive_target_count: usize,
    pub modeled_risk_path_count: usize,
    pub coverage_gap_count: usize,
    pub severed_edge_count: usize,
    pub isolated_node_count: usize,
    pub open_findings_on_external_entrypoints: Vec<String>,
}

/// Full declarative defensive DWM report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DwmReport {
    pub report_version: String,
    pub analysis_mode: String,
    pub disclaimer: String,
    pub summary: DwmSummary,
    pub finding_signals: Vec<DwmFindingSignal>,
    pub risk_paths: Vec<DwmRiskPath>,
    pub coverage_gaps: Vec<DwmCoverageGap>,
    pub recommendations: Vec<String>,
}

/// Minimum-cut severance plan computed via deterministic Edmonds-Karp + self-path isolation.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct MinCutSeverancePlan {
    pub severed_edges: Vec<(String, String)>,
    pub isolated_nodes: BTreeSet<String>,
    pub revoked_capabilities: BTreeSet<String>,
    pub total_cut_capacity: u32,
    pub residual_paths_after_cut: usize,
}

/// Normalizes a CWE identifier (`"78"` -> `"CWE-78"`, `"cwe-78"` -> `"CWE-78"`).
#[must_use]
pub fn normalize_cwe(value: Option<&str>) -> Option<String> {
    let raw = value?;
    let text = raw.trim().to_ascii_uppercase();
    if text.is_empty() {
        return None;
    }
    if text.chars().all(|c| c.is_ascii_digit()) {
        return Some(format!("CWE-{text}"));
    }
    if let Some(rest) = text.strip_prefix("CWE-") {
        if !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()) {
            return Some(text);
        }
    }
    None
}

/// Normalizes an OWASP LLM Top-10 identifier (`"llm01"`, `"LLM01:2025"` -> `"LLM01"`).
#[must_use]
pub fn normalize_owasp_llm(value: Option<&str>) -> Option<String> {
    let raw = value?.trim().to_ascii_uppercase();
    if raw.is_empty() {
        return None;
    }
    let prefix = raw.split([':', '-', ' ', '/']).next().unwrap_or("");
    if let Some(digits) = prefix.strip_prefix("LLM") {
        if !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit()) {
            if let Ok(num) = digits.parse::<u32>() {
                if (1..=10).contains(&num) {
                    return Some(format!("LLM{num:02}"));
                }
            }
        }
    }
    None
}

/// Normalizes a MITRE ATLAS technique identifier (`"aml.t0051"` -> `"AML.T0051"`).
#[must_use]
pub fn normalize_atlas_id(value: Option<&str>) -> Option<String> {
    let raw = value?.trim().to_ascii_uppercase();
    if raw.is_empty() {
        return None;
    }
    if let Some(rest) = raw.strip_prefix("AML.T") {
        let base: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
        if !base.is_empty() {
            return Some(format!("AML.T{base}"));
        }
    }
    None
}

/// Returns the deterministic CWE-to-capability map ported from `dwm_reference.py`.
#[must_use]
pub fn cwe_capabilities() -> BTreeMap<&'static str, (&'static str, &'static str)> {
    BTreeMap::from([
        (
            "CWE-22",
            (
                "filesystem_access",
                "Path traversal can expose unintended file access.",
            ),
        ),
        (
            "CWE-23",
            (
                "filesystem_access",
                "Relative path traversal can expose unintended file access.",
            ),
        ),
        (
            "CWE-36",
            (
                "filesystem_access",
                "Absolute path traversal can expose unintended file access.",
            ),
        ),
        (
            "CWE-77",
            (
                "process_execution",
                "Command injection can expose unintended process execution.",
            ),
        ),
        (
            "CWE-78",
            (
                "process_execution",
                "OS command injection can expose process execution.",
            ),
        ),
        (
            "CWE-89",
            (
                "database_query",
                "SQL injection can expose unintended database operations.",
            ),
        ),
        (
            "CWE-94",
            (
                "code_evaluation",
                "Code injection can expose unintended code evaluation.",
            ),
        ),
        (
            "CWE-95",
            (
                "code_evaluation",
                "Dynamic evaluation injection can expose code evaluation.",
            ),
        ),
        (
            "CWE-125",
            (
                "memory_disclosure",
                "Out-of-bounds reads can expose process memory.",
            ),
        ),
        (
            "CWE-190",
            (
                "memory_corruption",
                "Integer overflow can contribute to unsafe memory operations.",
            ),
        ),
        (
            "CWE-200",
            (
                "information_disclosure",
                "Information exposure may reveal sensitive data.",
            ),
        ),
        (
            "CWE-269",
            (
                "privilege_boundary",
                "Improper privilege management can weaken privilege boundaries.",
            ),
        ),
        (
            "CWE-276",
            (
                "privilege_boundary",
                "Incorrect default permissions can expose protected resources.",
            ),
        ),
        (
            "CWE-287",
            (
                "authentication",
                "Improper authentication can weaken identity checks.",
            ),
        ),
        (
            "CWE-306",
            (
                "authentication",
                "Missing authentication can expose a protected operation.",
            ),
        ),
        (
            "CWE-319",
            (
                "transport_confidentiality",
                "Cleartext transmission can expose sensitive information.",
            ),
        ),
        (
            "CWE-352",
            (
                "request_integrity",
                "CSRF can cause unintended authenticated actions.",
            ),
        ),
        (
            "CWE-434",
            (
                "file_upload",
                "Unrestricted file upload can introduce untrusted content.",
            ),
        ),
        (
            "CWE-502",
            (
                "object_deserialization",
                "Unsafe deserialization can instantiate attacker-controlled objects.",
            ),
        ),
        (
            "CWE-611",
            (
                "xml_external_entity",
                "XXE can expose unintended file or network access.",
            ),
        ),
        (
            "CWE-639",
            (
                "object_authorization",
                "Authorization bypass can expose another user's objects.",
            ),
        ),
        (
            "CWE-668",
            (
                "resource_exposure",
                "Resource exposure can cross intended security boundaries.",
            ),
        ),
        (
            "CWE-732",
            (
                "filesystem_permissions",
                "Incorrect permissions can expose protected resources.",
            ),
        ),
        (
            "CWE-798",
            (
                "credential_exposure",
                "Hard-coded credentials can expose privileged access.",
            ),
        ),
        (
            "CWE-862",
            (
                "authorization",
                "Missing authorization can expose protected operations.",
            ),
        ),
        (
            "CWE-863",
            (
                "authorization",
                "Incorrect authorization can expose protected operations.",
            ),
        ),
        (
            "CWE-918",
            (
                "server_side_request",
                "SSRF can expose server-side network access.",
            ),
        ),
    ])
}

/// Returns the deterministic OWASP-LLM Top-10 (`LLM01`..`LLM10`) capability map.
#[must_use]
pub fn owasp_llm_capabilities() -> BTreeMap<&'static str, (&'static str, &'static str)> {
    BTreeMap::from([
        (
            "LLM01",
            (
                "prompt_control_hijack",
                "Prompt injection can hijack instruction hierarchy and agent control flow.",
            ),
        ),
        (
            "LLM02",
            (
                "information_disclosure",
                "Sensitive information disclosure can leak secrets, PII, or proprietary context.",
            ),
        ),
        (
            "LLM03",
            (
                "supply_chain_tamper",
                "Compromised models, MCP servers, or plugins can introduce supply-chain tampering.",
            ),
        ),
        (
            "LLM04",
            (
                "training_rag_poisoning",
                "Data or model poisoning can corrupt training corpora or RAG knowledge bases.",
            ),
        ),
        (
            "LLM05",
            (
                "improper_output_handling",
                "Improper output handling can pass unsanitized model outputs into downstream sinks.",
            ),
        ),
        (
            "LLM06",
            (
                "excessive_agency_tool_exec",
                "Excessive agency can allow unintended autonomous tool or actuator execution.",
            ),
        ),
        (
            "LLM07",
            (
                "system_prompt_disclosure",
                "System prompt leakage can expose hidden guardrails and control instructions.",
            ),
        ),
        (
            "LLM08",
            (
                "rag_vector_weakness",
                "Vector and embedding weaknesses can expose cross-tenant retrieval or context injection.",
            ),
        ),
        (
            "LLM09",
            (
                "misinformation_overreliance",
                "Misinformation or overreliance can trigger unsafe unverified actions.",
            ),
        ),
        (
            "LLM10",
            (
                "unbounded_consumption",
                "Unbounded consumption can cause compute/token exhaustion or denial of service.",
            ),
        ),
    ])
}

/// Returns the deterministic MITRE ATLAS (`AML.T*`) capability map.
#[must_use]
pub fn atlas_tactic_capabilities() -> BTreeMap<&'static str, (&'static str, &'static str)> {
    BTreeMap::from([
        (
            "AML.T0010",
            (
                "supply_chain_tamper",
                "ML supply chain compromise can taint weights, datasets, or tool adapters.",
            ),
        ),
        (
            "AML.T0020",
            (
                "rag_poisoning",
                "Data poisoning can implant behavioral triggers or corrupt RAG retrieval.",
            ),
        ),
        (
            "AML.T0024",
            (
                "model_weight_exfil",
                "Exfiltration via ML inference API can extract model weights or proprietary data.",
            ),
        ),
        (
            "AML.T0040",
            (
                "excessive_agency_tool_exec",
                "ML model or tool API abuse can trigger unauthorized downstream execution.",
            ),
        ),
        (
            "AML.T0043",
            (
                "agent_jailbreak_evasion",
                "Crafted adversarial inputs can evade ML safety filters or monitors.",
            ),
        ),
        (
            "AML.T0044",
            (
                "unbounded_consumption",
                "Full ML model access or sponge queries can exhaust inference resources.",
            ),
        ),
        (
            "AML.T0048",
            (
                "model_weight_exfil",
                "Model artifact harvesting can exfiltrate model weights or confidential parameters.",
            ),
        ),
        (
            "AML.T0049",
            (
                "excessive_agency_tool_exec",
                "Public-facing AI agent exploitation can trigger unintended plugin/tool execution.",
            ),
        ),
        (
            "AML.T0051",
            (
                "prompt_control_hijack",
                "LLM prompt injection can override system instructions and agent boundaries.",
            ),
        ),
        (
            "AML.T0054",
            (
                "agent_jailbreak_evasion",
                "LLM jailbreak techniques can bypass alignment and policy guardrails.",
            ),
        ),
        (
            "AML.T0056",
            (
                "rag_poisoning",
                "LLM meta-prompt or RAG poisoning can subvert retrieved grounding context.",
            ),
        ),
        (
            "AML.T0057",
            (
                "rag_tool_poisoning",
                "LLM data leakage or tool-metadata poisoning can exfiltrate context.",
            ),
        ),
    ])
}

/// Returns the heuristic weight for a normalized severity string.
#[must_use]
pub fn severity_weight(severity: &str) -> i32 {
    match severity.trim().to_ascii_lowercase().as_str() {
        "critical" => 40,
        "high" => 30,
        "medium" => 18,
        "low" => 8,
        "info" => 2,
        _ => 5,
    }
}

/// Returns `true` if `asset_type` is in either the baseline or LLM/AI-agent sensitive asset set.
#[must_use]
pub fn is_sensitive_asset_type(asset_type: &str) -> bool {
    let norm = asset_type.trim().to_ascii_lowercase();
    BASELINE_SENSITIVE_TYPES.contains(&norm.as_str())
        || LLM_SENSITIVE_TYPES.contains(&norm.as_str())
}

/// Returns `true` if `capability` is in either the baseline or LLM/AI-agent sensitive capability set.
#[must_use]
pub fn is_sensitive_capability(capability: &str) -> bool {
    let norm = capability.trim().to_ascii_lowercase();
    BASELINE_SENSITIVE_CAPABILITIES.contains(&norm.as_str())
        || LLM_SENSITIVE_CAPABILITIES.contains(&norm.as_str())
}

/// Returns `true` if finding `status` represents an inactive/resolved finding.
#[must_use]
pub fn is_inactive_finding_status(status: &str) -> bool {
    let norm = status.trim().to_ascii_lowercase();
    INACTIVE_FINDING_STATUSES.contains(&norm.as_str())
}

fn normalize_severity(raw: Option<&str>) -> String {
    let norm = raw.unwrap_or("unknown").trim().to_ascii_lowercase();
    match norm.as_str() {
        "critical" | "high" | "medium" | "low" | "info" | "unknown" => norm,
        _ => "unknown".to_string(),
    }
}

fn normalize_confidence(raw: Option<&str>) -> String {
    let norm = raw.unwrap_or("medium").trim().to_ascii_lowercase();
    match norm.as_str() {
        "high" | "medium" | "low" => norm,
        _ => "medium".to_string(),
    }
}

fn value_as_opt_string(val: Option<&Value>) -> Option<String> {
    match val {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            }
        }
        Some(Value::Number(n)) => Some(n.to_string()),
        Some(Value::Bool(b)) => {
            if *b {
                Some("true".to_string())
            } else {
                None
            }
        }
        Some(other) => Some(other.to_string()),
    }
}

fn require_list<'a>(
    obj: &'a serde_json::Map<String, Value>,
    key: &str,
) -> Result<&'a [Value], DwmError> {
    match obj.get(key) {
        None => Ok(&[]),
        Some(Value::Array(items)) => Ok(items.as_slice()),
        Some(_) => Err(DwmError::ValidationError(format!("'{key}' must be a list"))),
    }
}

/// Fail-closed loader for a DWM JSON model file on disk.
///
/// Rejects symlinks, non-regular files, oversized files (`> MAX_DWM_JSON_BYTES`),
/// non-UTF8 content, invalid JSON, non-object roots, and invalid schema/bounds.
pub fn load_dwm_model_from_path(path: &Path) -> Result<DwmModelInput, DwmError> {
    let meta = fs::symlink_metadata(path).map_err(|e| DwmError::Io(e.to_string()))?;
    if meta.file_type().is_symlink() {
        return Err(DwmError::SymlinkRejected(path.display().to_string()));
    }
    if !meta.is_file() {
        return Err(DwmError::NotRegularFile(path.display().to_string()));
    }
    if meta.len() > MAX_DWM_JSON_BYTES as u64 {
        return Err(DwmError::PayloadTooLarge {
            size: usize::try_from(meta.len()).unwrap_or(usize::MAX),
            max: MAX_DWM_JSON_BYTES,
        });
    }

    let file = File::open(path).map_err(|e| DwmError::Io(e.to_string()))?;
    let mut buf = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0).min(65_536));
    file.take((MAX_DWM_JSON_BYTES as u64) + 1)
        .read_to_end(&mut buf)
        .map_err(|e| DwmError::Io(e.to_string()))?;
    if buf.len() > MAX_DWM_JSON_BYTES {
        return Err(DwmError::PayloadTooLarge {
            size: buf.len(),
            max: MAX_DWM_JSON_BYTES,
        });
    }
    let raw = String::from_utf8(buf).map_err(|e| DwmError::InvalidUtf8(e.to_string()))?;
    parse_dwm_model_str(&raw)
}

/// Parses and validates a DWM JSON model string with strict fail-closed bounds.
///
/// Mirrors `dwm_reference.py`'s `_require_list` behavior: omitted `"assets"`,
/// `"relationships"`, or `"findings"` keys default to `[]`, while any present
/// non-array value fails closed.
pub fn parse_dwm_model_str(raw: &str) -> Result<DwmModelInput, DwmError> {
    if raw.len() > MAX_DWM_JSON_BYTES {
        return Err(DwmError::PayloadTooLarge {
            size: raw.len(),
            max: MAX_DWM_JSON_BYTES,
        });
    }

    let root: Value =
        serde_json::from_str(raw).map_err(|e| DwmError::InvalidJson(e.to_string()))?;
    let obj = root
        .as_object()
        .ok_or_else(|| DwmError::ValidationError("Input root must be a JSON object".to_string()))?;

    let raw_assets = require_list(obj, "assets")?;
    let raw_edges = require_list(obj, "relationships")?;
    let raw_findings = require_list(obj, "findings")?;

    if raw_assets.len() > MAX_DWM_ASSETS {
        return Err(DwmError::LimitExceeded {
            kind: "assets",
            count: raw_assets.len(),
            max: MAX_DWM_ASSETS,
        });
    }
    if raw_edges.len() > MAX_DWM_EDGES {
        return Err(DwmError::LimitExceeded {
            kind: "relationships",
            count: raw_edges.len(),
            max: MAX_DWM_EDGES,
        });
    }
    if raw_findings.len() > MAX_DWM_FINDINGS {
        return Err(DwmError::LimitExceeded {
            kind: "findings",
            count: raw_findings.len(),
            max: MAX_DWM_FINDINGS,
        });
    }

    let mut assets = Vec::with_capacity(raw_assets.len());
    let mut asset_ids = BTreeSet::new();
    for (i, item) in raw_assets.iter().enumerate() {
        let a_obj = item
            .as_object()
            .ok_or_else(|| DwmError::ValidationError(format!("assets[{i}] must be an object")))?;
        let aid = value_as_opt_string(a_obj.get("id"))
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                DwmError::ValidationError(format!("assets[{i}] needs a unique non-empty 'id'"))
            })?;
        if !asset_ids.insert(aid.clone()) {
            return Err(DwmError::ValidationError(format!(
                "assets[{i}] needs a unique non-empty 'id' (duplicate {aid:?})"
            )));
        }
        let asset_type = value_as_opt_string(a_obj.get("type"))
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_else(default_asset_type);
        let exposure = value_as_opt_string(a_obj.get("exposure"))
            .map(|s| DwmExposure::parse(&s))
            .unwrap_or_default();
        let sensitive = a_obj
            .get("sensitive")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let name = value_as_opt_string(a_obj.get("name"));
        let notes = value_as_opt_string(a_obj.get("notes")).unwrap_or_default();
        assets.push(DwmAsset {
            id: aid,
            asset_type,
            exposure,
            sensitive,
            name,
            notes,
        });
    }

    let mut findings = Vec::with_capacity(raw_findings.len());
    let mut finding_ids = BTreeSet::new();
    for (i, item) in raw_findings.iter().enumerate() {
        let f_obj = item
            .as_object()
            .ok_or_else(|| DwmError::ValidationError(format!("findings[{i}] must be an object")))?;
        let fid = value_as_opt_string(f_obj.get("id"))
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                DwmError::ValidationError(format!("findings[{i}] needs a unique non-empty 'id'"))
            })?;
        if !finding_ids.insert(fid.clone()) {
            return Err(DwmError::ValidationError(format!(
                "findings[{i}] needs a unique non-empty 'id' (duplicate {fid:?})"
            )));
        }
        let aid = value_as_opt_string(f_obj.get("asset_id"))
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        if !asset_ids.contains(&aid) {
            return Err(DwmError::ValidationError(format!(
                "Finding {fid:?} references unknown asset_id {aid:?}"
            )));
        }
        let sev = normalize_severity(value_as_opt_string(f_obj.get("severity")).as_deref());
        let confidence =
            normalize_confidence(value_as_opt_string(f_obj.get("confidence")).as_deref());
        let cwe = normalize_cwe(value_as_opt_string(f_obj.get("cwe")).as_deref());
        let owasp_llm = normalize_owasp_llm(value_as_opt_string(f_obj.get("owasp_llm")).as_deref());
        let atlas_id = normalize_atlas_id(value_as_opt_string(f_obj.get("atlas_id")).as_deref());
        let title = value_as_opt_string(f_obj.get("title")).unwrap_or_else(default_title);
        let status = value_as_opt_string(f_obj.get("status"))
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_else(default_status);
        let source = value_as_opt_string(f_obj.get("source")).unwrap_or_else(default_source);
        let cve = value_as_opt_string(f_obj.get("cve"));
        let fixed_version = value_as_opt_string(f_obj.get("fixed_version"));
        findings.push(DwmFinding {
            finding_id: fid,
            asset_id: aid,
            severity: sev,
            cwe,
            title,
            status,
            confidence,
            source,
            cve,
            fixed_version,
            owasp_llm,
            atlas_id,
        });
    }

    let mut relationships = Vec::with_capacity(raw_edges.len());
    for (i, item) in raw_edges.iter().enumerate() {
        let e_obj = item.as_object().ok_or_else(|| {
            DwmError::ValidationError(format!("relationships[{i}] must be an object"))
        })?;
        let src = value_as_opt_string(e_obj.get("source")).unwrap_or_default();
        let dst = value_as_opt_string(e_obj.get("target")).unwrap_or_default();
        if !asset_ids.contains(&src) || !asset_ids.contains(&dst) {
            return Err(DwmError::ValidationError(format!(
                "relationships[{i}] references unknown asset: {src:?} -> {dst:?}"
            )));
        }
        let kind = value_as_opt_string(e_obj.get("kind")).unwrap_or_else(default_rel_kind);
        let authn = e_obj.get("authn").and_then(Value::as_bool).unwrap_or(false);
        let authz = e_obj.get("authz").and_then(Value::as_bool).unwrap_or(false);
        let validated_input = e_obj
            .get("validated_input")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let notes = value_as_opt_string(e_obj.get("notes")).unwrap_or_default();
        let declared = e_obj
            .get("declared")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let severed = e_obj
            .get("severed")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        relationships.push(DwmRelationship {
            source: src,
            target: dst,
            kind,
            authn,
            authz,
            validated_input,
            notes,
            declared,
            severed,
        });
    }

    Ok(DwmModelInput {
        assets,
        relationships,
        findings,
    })
}

/// Validates and analyzes a `DwmModelInput` in a single declarative pass.
pub fn analyze_model(model: &DwmModelInput) -> Result<DwmReport, DwmError> {
    let graph = DwmGraph::from_model(model)?;
    Ok(graph.analyze_graph())
}

/// Stateful Defensive Weird Machine graph supporting live risk re-weighting,
/// undeclared runtime transition detection, and deterministic Edmonds-Karp
/// minimum-cut edge & node severance.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DwmGraph {
    assets: BTreeMap<String, DwmAsset>,
    relationships: Vec<DwmRelationship>,
    findings: Vec<DwmFinding>,
    dynamic_weight_deltas: BTreeMap<String, i32>,
    signal_pressure: BTreeMap<String, u32>,
    severed_edges: BTreeSet<(String, String)>,
    isolated_nodes: BTreeSet<String>,
    revoked_capabilities: BTreeSet<String>,
    undeclared_transitions_observed: Vec<(String, String)>,
    reweight_reasons: Vec<String>,
}

impl DwmGraph {
    /// Builds and validates a `DwmGraph` from a `DwmModelInput`.
    pub fn from_model(model: &DwmModelInput) -> Result<Self, DwmError> {
        if model.assets.len() > MAX_DWM_ASSETS {
            return Err(DwmError::LimitExceeded {
                kind: "assets",
                count: model.assets.len(),
                max: MAX_DWM_ASSETS,
            });
        }
        if model.relationships.len() > MAX_DWM_EDGES {
            return Err(DwmError::LimitExceeded {
                kind: "relationships",
                count: model.relationships.len(),
                max: MAX_DWM_EDGES,
            });
        }
        if model.findings.len() > MAX_DWM_FINDINGS {
            return Err(DwmError::LimitExceeded {
                kind: "findings",
                count: model.findings.len(),
                max: MAX_DWM_FINDINGS,
            });
        }

        let mut assets = BTreeMap::new();
        for (i, raw) in model.assets.iter().enumerate() {
            let aid = raw.id.trim().to_string();
            if aid.is_empty() || assets.contains_key(&aid) {
                return Err(DwmError::ValidationError(format!(
                    "assets[{i}] needs a unique non-empty 'id'"
                )));
            }
            assets.insert(
                aid.clone(),
                DwmAsset {
                    id: aid,
                    asset_type: raw.asset_type.trim().to_ascii_lowercase(),
                    exposure: raw.exposure,
                    sensitive: raw.sensitive,
                    name: raw.name.clone(),
                    notes: raw.notes.clone(),
                },
            );
        }

        let mut findings = Vec::with_capacity(model.findings.len());
        let mut seen_findings = BTreeSet::new();
        for (i, raw) in model.findings.iter().enumerate() {
            let fid = raw.finding_id.trim().to_string();
            let aid = raw.asset_id.trim().to_string();
            if fid.is_empty() || !seen_findings.insert(fid.clone()) {
                return Err(DwmError::ValidationError(format!(
                    "findings[{i}] needs a unique non-empty 'id'"
                )));
            }
            if !assets.contains_key(&aid) {
                return Err(DwmError::ValidationError(format!(
                    "Finding {fid:?} references unknown asset_id {aid:?}"
                )));
            }
            findings.push(DwmFinding {
                finding_id: fid,
                asset_id: aid,
                severity: normalize_severity(Some(&raw.severity)),
                cwe: normalize_cwe(raw.cwe.as_deref()),
                title: if raw.title.trim().is_empty() {
                    default_title()
                } else {
                    raw.title.clone()
                },
                status: raw.status.trim().to_ascii_lowercase(),
                confidence: normalize_confidence(Some(&raw.confidence)),
                source: if raw.source.trim().is_empty() {
                    default_source()
                } else {
                    raw.source.clone()
                },
                cve: raw.cve.clone().filter(|s| !s.trim().is_empty()),
                fixed_version: raw.fixed_version.clone().filter(|s| !s.trim().is_empty()),
                owasp_llm: normalize_owasp_llm(raw.owasp_llm.as_deref()),
                atlas_id: normalize_atlas_id(raw.atlas_id.as_deref()),
            });
        }

        let mut relationships = Vec::with_capacity(model.relationships.len());
        let mut severed_edges = BTreeSet::new();
        for (i, raw) in model.relationships.iter().enumerate() {
            if !assets.contains_key(&raw.source) || !assets.contains_key(&raw.target) {
                return Err(DwmError::ValidationError(format!(
                    "relationships[{i}] references unknown asset: {:?} -> {:?}",
                    raw.source, raw.target
                )));
            }
            if raw.severed {
                severed_edges.insert((raw.source.clone(), raw.target.clone()));
            }
            relationships.push(raw.clone());
        }

        Ok(Self {
            assets,
            relationships,
            findings,
            dynamic_weight_deltas: BTreeMap::new(),
            signal_pressure: BTreeMap::new(),
            severed_edges,
            isolated_nodes: BTreeSet::new(),
            revoked_capabilities: BTreeSet::new(),
            undeclared_transitions_observed: Vec::new(),
            reweight_reasons: Vec::new(),
        })
    }

    /// Creates an empty valid graph (for dynamic correlation initialization).
    #[must_use]
    pub fn empty() -> Self {
        Self {
            assets: BTreeMap::new(),
            relationships: Vec::new(),
            findings: Vec::new(),
            dynamic_weight_deltas: BTreeMap::new(),
            signal_pressure: BTreeMap::new(),
            severed_edges: BTreeSet::new(),
            isolated_nodes: BTreeSet::new(),
            revoked_capabilities: BTreeSet::new(),
            undeclared_transitions_observed: Vec::new(),
            reweight_reasons: Vec::new(),
        }
    }

    /// Returns an immutable map of assets.
    #[must_use]
    pub fn assets(&self) -> &BTreeMap<String, DwmAsset> {
        &self.assets
    }

    /// Returns an immutable slice of relationships.
    #[must_use]
    pub fn relationships(&self) -> &[DwmRelationship] {
        &self.relationships
    }

    /// Returns an immutable slice of findings.
    #[must_use]
    pub fn findings(&self) -> &[DwmFinding] {
        &self.findings
    }

    /// Returns the set of capabilities revoked by applied severance plans.
    #[must_use]
    pub fn revoked_capabilities(&self) -> &BTreeSet<String> {
        &self.revoked_capabilities
    }

    /// Returns the set of isolated nodes (including 0-edge exposed sensitive targets).
    #[must_use]
    pub fn isolated_nodes(&self) -> &BTreeSet<String> {
        &self.isolated_nodes
    }

    /// Returns the set of severed `(source, target)` edge pairs.
    #[must_use]
    pub fn severed_edges(&self) -> &BTreeSet<(String, String)> {
        &self.severed_edges
    }

    /// Returns bounded undeclared transitions observed at runtime.
    #[must_use]
    pub fn undeclared_transitions(&self) -> &[(String, String)] {
        &self.undeclared_transitions_observed
    }

    /// Inserts or updates a finding on an existing asset, respecting `MAX_DWM_FINDINGS`.
    pub fn upsert_finding(&mut self, finding: DwmFinding) -> Result<(), DwmError> {
        let fid = finding.finding_id.trim().to_string();
        let aid = finding.asset_id.trim().to_string();
        if fid.is_empty() {
            return Err(DwmError::ValidationError(
                "Finding needs a non-empty 'id'".to_string(),
            ));
        }
        if !self.assets.contains_key(&aid) {
            return Err(DwmError::ValidationError(format!(
                "Finding {fid:?} references unknown asset_id {aid:?}"
            )));
        }
        let normalized = DwmFinding {
            finding_id: fid.clone(),
            asset_id: aid,
            severity: normalize_severity(Some(&finding.severity)),
            cwe: normalize_cwe(finding.cwe.as_deref()),
            title: if finding.title.trim().is_empty() {
                default_title()
            } else {
                finding.title
            },
            status: finding.status.trim().to_ascii_lowercase(),
            confidence: normalize_confidence(Some(&finding.confidence)),
            source: if finding.source.trim().is_empty() {
                default_source()
            } else {
                finding.source
            },
            cve: finding.cve.filter(|s| !s.trim().is_empty()),
            fixed_version: finding.fixed_version.filter(|s| !s.trim().is_empty()),
            owasp_llm: normalize_owasp_llm(finding.owasp_llm.as_deref()),
            atlas_id: normalize_atlas_id(finding.atlas_id.as_deref()),
        };
        if let Some(existing) = self.findings.iter_mut().find(|f| f.finding_id == fid) {
            *existing = normalized;
            return Ok(());
        }
        if self.findings.len() >= MAX_DWM_FINDINGS {
            return Err(DwmError::LimitExceeded {
                kind: "findings",
                count: self.findings.len() + 1,
                max: MAX_DWM_FINDINGS,
            });
        }
        self.findings.push(normalized);
        Ok(())
    }

    /// Dynamically re-weights risk score and tightens cut capacities on `asset_id`
    /// in response to a live anomaly/telemetry signal (strictly monotonic / tighten-only).
    pub fn reweight_from_signal(&mut self, asset_id: &str, delta_score: i32, reason: &str) {
        if !self.assets.contains_key(asset_id) {
            return;
        }
        let clamped_delta = delta_score.max(0);
        let cur_delta = self
            .dynamic_weight_deltas
            .get(asset_id)
            .copied()
            .unwrap_or(0);
        let next_delta = cur_delta.saturating_add(clamped_delta).clamp(0, 100);
        self.dynamic_weight_deltas
            .insert(asset_id.to_string(), next_delta);

        if clamped_delta > 0 {
            let cur_pressure = self.signal_pressure.get(asset_id).copied().unwrap_or(0);
            let add_u = u32::try_from(clamped_delta).unwrap_or(0);
            let next_pressure = cur_pressure.saturating_add(add_u).min(100);
            self.signal_pressure
                .insert(asset_id.to_string(), next_pressure);
        }

        if !reason.trim().is_empty() && self.reweight_reasons.len() < MAX_REWEIGHT_REASONS {
            self.reweight_reasons
                .push(format!("{asset_id}: {reason} (delta={clamped_delta})"));
        }
    }

    /// Observes a runtime transition `(src -> dst)` against the declared DWM topology.
    ///
    /// Undeclared edges are explicitly flagged as blind spots (`blindspot_detected = true`)
    /// and recorded in bounded `undeclared_transitions_observed` rather than silently assumed safe.
    pub fn observe_runtime_transition(&mut self, src: &str, dst: &str) -> RuntimeTransitionVerdict {
        if self.isolated_nodes.contains(src) || self.isolated_nodes.contains(dst) {
            return RuntimeTransitionVerdict::SeveredTransitionDenied {
                source: src.to_string(),
                target: dst.to_string(),
                reason: "Transition endpoint is isolated by DWM containment.".to_string(),
            };
        }

        let matching: Vec<&DwmRelationship> = self
            .relationships
            .iter()
            .filter(|e| e.source == src && e.target == dst && e.declared)
            .collect();

        if matching.is_empty() {
            let pair = (src.to_string(), dst.to_string());
            if !self.undeclared_transitions_observed.contains(&pair) {
                if self.undeclared_transitions_observed.len() >= MAX_UNDECLARED_TRANSITIONS {
                    self.undeclared_transitions_observed.remove(0);
                }
                self.undeclared_transitions_observed.push(pair);
            }
            return RuntimeTransitionVerdict::UndeclaredTransition {
                source: src.to_string(),
                target: dst.to_string(),
                blindspot_detected: true,
                reason: format!(
                    "Undeclared runtime transition '{src}' -> '{dst}' is absent from modeled relationships (blind spot)."
                ),
            };
        }

        let active_edges: Vec<&&DwmRelationship> = matching
            .iter()
            .filter(|e| {
                !e.severed
                    && !self
                        .severed_edges
                        .contains(&(e.source.clone(), e.target.clone()))
            })
            .collect();

        if active_edges.is_empty() {
            return RuntimeTransitionVerdict::SeveredTransitionDenied {
                source: src.to_string(),
                target: dst.to_string(),
                reason: format!(
                    "Transition '{src}' -> '{dst}' was severed by DWM minimum-cut containment."
                ),
            };
        }

        let mut missing_controls = Vec::new();
        // Fail-closed across all active parallel edges: report any control missing on any active edge.
        if active_edges.iter().any(|e| !e.authn) {
            missing_controls.push("authn".to_string());
        }
        if active_edges.iter().any(|e| !e.authz) {
            missing_controls.push("authz".to_string());
        }
        if active_edges.iter().any(|e| !e.validated_input) {
            missing_controls.push("validated_input".to_string());
        }

        RuntimeTransitionVerdict::AllowedDeclared {
            source: src.to_string(),
            target: dst.to_string(),
            missing_controls,
        }
    }

    fn edge_capacity(&self, edge: &DwmRelationship) -> u32 {
        let base: u32 = if edge.authn && edge.authz && edge.validated_input {
            10
        } else if edge.authn || edge.authz || edge.validated_input {
            2
        } else {
            1
        };
        let src_p = self.signal_pressure.get(&edge.source).copied().unwrap_or(0);
        let dst_p = self.signal_pressure.get(&edge.target).copied().unwrap_or(0);
        let pressure = src_p.max(dst_p);
        base.saturating_sub(pressure / 10).max(1)
    }

    fn is_edge_active(&self, edge: &DwmRelationship) -> bool {
        edge.declared
            && !edge.severed
            && !self
                .severed_edges
                .contains(&(edge.source.clone(), edge.target.clone()))
            && !self.isolated_nodes.contains(&edge.source)
            && !self.isolated_nodes.contains(&edge.target)
    }

    fn build_signals(&self) -> Vec<DwmFindingSignal> {
        let cwe_map = cwe_capabilities();
        let owasp_map = owasp_llm_capabilities();
        let atlas_map = atlas_tactic_capabilities();

        let mut signals = Vec::new();
        for f in &self.findings {
            if is_inactive_finding_status(&f.status) {
                continue;
            }
            let mut emitted_caps = BTreeSet::new();
            if let Some(cwe_id) = &f.cwe {
                if let Some((cap, expl)) = cwe_map.get(cwe_id.as_str()) {
                    if emitted_caps.insert((*cap).to_string()) {
                        signals.push(DwmFindingSignal {
                            finding_id: f.finding_id.clone(),
                            asset_id: f.asset_id.clone(),
                            severity: f.severity.clone(),
                            capability: (*cap).to_string(),
                            title: f.title.clone(),
                            explanation: (*expl).to_string(),
                            source: f.source.clone(),
                            confidence: f.confidence.clone(),
                            status: f.status.clone(),
                        });
                    }
                }
            }
            if let Some(llm_id) = &f.owasp_llm {
                if let Some((cap, expl)) = owasp_map.get(llm_id.as_str()) {
                    if emitted_caps.insert((*cap).to_string()) {
                        signals.push(DwmFindingSignal {
                            finding_id: f.finding_id.clone(),
                            asset_id: f.asset_id.clone(),
                            severity: f.severity.clone(),
                            capability: (*cap).to_string(),
                            title: f.title.clone(),
                            explanation: (*expl).to_string(),
                            source: f.source.clone(),
                            confidence: f.confidence.clone(),
                            status: f.status.clone(),
                        });
                    }
                }
            }
            if let Some(atlas_id) = &f.atlas_id {
                if let Some((cap, expl)) = atlas_map.get(atlas_id.as_str()) {
                    if emitted_caps.insert((*cap).to_string()) {
                        signals.push(DwmFindingSignal {
                            finding_id: f.finding_id.clone(),
                            asset_id: f.asset_id.clone(),
                            severity: f.severity.clone(),
                            capability: (*cap).to_string(),
                            title: f.title.clone(),
                            explanation: (*expl).to_string(),
                            source: f.source.clone(),
                            confidence: f.confidence.clone(),
                            status: f.status.clone(),
                        });
                    }
                }
            }
        }
        signals
    }

    fn shortest_path_with_overrides(
        &self,
        adjacency: &BTreeMap<String, Vec<&DwmRelationship>>,
        start: &str,
        goal: &str,
        extra_isolated: &BTreeSet<String>,
        extra_severed: &BTreeSet<(String, String)>,
    ) -> Option<(Vec<String>, Vec<DwmRelationship>)> {
        if self.isolated_nodes.contains(start)
            || self.isolated_nodes.contains(goal)
            || extra_isolated.contains(start)
            || extra_isolated.contains(goal)
        {
            return None;
        }
        if start == goal {
            return Some((vec![start.to_string()], Vec::new()));
        }

        let mut queue = VecDeque::new();
        let mut previous: BTreeMap<String, Option<(String, DwmRelationship)>> = BTreeMap::new();
        queue.push_back(start.to_string());
        previous.insert(start.to_string(), None);

        while let Some(node) = queue.pop_front() {
            if node == goal {
                break;
            }
            if let Some(edges) = adjacency.get(&node) {
                for &edge in edges {
                    if extra_severed.contains(&(edge.source.clone(), edge.target.clone()))
                        || extra_isolated.contains(&edge.target)
                    {
                        continue;
                    }
                    if !previous.contains_key(&edge.target) {
                        previous.insert(edge.target.clone(), Some((node.clone(), edge.clone())));
                        queue.push_back(edge.target.clone());
                    }
                }
            }
        }

        if !previous.contains_key(goal) {
            return None;
        }

        let mut nodes = vec![goal.to_string()];
        let mut edges = Vec::new();
        let mut cur = goal.to_string();
        while let Some(Some((parent, edge))) = previous.get(&cur) {
            edges.push(edge.clone());
            nodes.push(parent.clone());
            cur = parent.clone();
        }
        nodes.reverse();
        edges.reverse();
        Some((nodes, edges))
    }

    fn classify_direction(
        &self,
        entry: &DwmAsset,
        target: &DwmAsset,
        nodes: &[String],
        capabilities: &[String],
    ) -> PathDirection {
        let breakout_targets = [
            "model_weights",
            "egress_proxy",
            "credential_vault",
            "secrets",
            "secret_store",
            "production_control_plane",
            "execution_service",
        ];
        let agent_nodes = [
            "subagent_worker",
            "sandbox_boundary",
            "tool_actuator",
            "mcp_server",
            "system_prompt",
            "agent_memory",
            "rag_vector_store",
        ];
        let has_agent_hop = nodes.iter().any(|nid| {
            self.assets
                .get(nid)
                .is_some_and(|a| agent_nodes.contains(&a.asset_type.as_str()))
        });
        let entry_is_agent = matches!(
            entry.asset_type.as_str(),
            "subagent_worker" | "sandbox_boundary" | "tool_actuator" | "execution_service"
        );
        if (breakout_targets.contains(&target.asset_type.as_str())
            && (has_agent_hop || entry_is_agent))
            || capabilities.iter().any(|c| c == "model_weight_exfil")
        {
            return PathDirection::BreakOut;
        }
        if (entry.exposure == DwmExposure::Confined || entry.exposure == DwmExposure::Internal)
            || (matches!(
                target.asset_type.as_str(),
                "mcp_server" | "subagent_worker" | "identity_provider" | "privileged_api"
            ) && nodes.len() > 2)
        {
            return PathDirection::Lateral;
        }
        PathDirection::BreakIn
    }

    fn analyze_with_overrides(
        &self,
        extra_isolated: &BTreeSet<String>,
        extra_severed: &BTreeSet<(String, String)>,
    ) -> DwmReport {
        let mut by_asset: BTreeMap<String, Vec<&DwmFinding>> = BTreeMap::new();
        for f in &self.findings {
            by_asset.entry(f.asset_id.clone()).or_default().push(f);
        }

        let signals = self.build_signals();

        let mut adjacency: BTreeMap<String, Vec<&DwmRelationship>> = BTreeMap::new();
        let mut connected_assets = BTreeSet::new();
        for edge in &self.relationships {
            connected_assets.insert(edge.source.clone());
            connected_assets.insert(edge.target.clone());
            if self.is_edge_active(edge)
                && !extra_severed.contains(&(edge.source.clone(), edge.target.clone()))
                && !extra_isolated.contains(&edge.source)
                && !extra_isolated.contains(&edge.target)
            {
                adjacency.entry(edge.source.clone()).or_default().push(edge);
            }
        }

        let entrypoints: Vec<&DwmAsset> = self
            .assets
            .values()
            .filter(|a| a.exposure.is_entrypoint())
            .collect();
        let sensitive_targets: Vec<&DwmAsset> = self
            .assets
            .values()
            .filter(|a| is_sensitive_asset_type(&a.asset_type) || a.sensitive)
            .collect();

        let mut risk_paths = Vec::new();
        for &entry in &entrypoints {
            for &target in &sensitive_targets {
                let Some((nodes, edges)) = self.shortest_path_with_overrides(
                    &adjacency,
                    &entry.id,
                    &target.id,
                    extra_isolated,
                    extra_severed,
                ) else {
                    continue;
                };

                let mut path_findings = Vec::new();
                for nid in &nodes {
                    if let Some(list) = by_asset.get(nid) {
                        for &f in list {
                            if !is_inactive_finding_status(&f.status) {
                                path_findings.push(f);
                            }
                        }
                    }
                }
                if path_findings.is_empty() {
                    continue;
                }

                let node_set: BTreeSet<&str> = nodes.iter().map(String::as_str).collect();
                let path_signals: Vec<&DwmFindingSignal> = signals
                    .iter()
                    .filter(|s| node_set.contains(s.asset_id.as_str()))
                    .collect();

                let mut reasons = vec![
                    "A declared dependency/data-flow path connects an externally exposed component to a sensitive asset.".to_string(),
                    format!(
                        "{} open finding(s) are associated with assets on this path.",
                        path_findings.len()
                    ),
                ];

                let missing_auth_count = edges.iter().filter(|e| !e.authn || !e.authz).count();
                if missing_auth_count > 0 {
                    reasons.push(format!(
                        "{missing_auth_count} relationship(s) do not declare both authentication and authorization controls; verify whether controls exist elsewhere."
                    ));
                }

                let unvalidated_count = edges.iter().filter(|e| !e.validated_input).count();
                if unvalidated_count > 0 {
                    reasons.push(format!(
                        "{unvalidated_count} relationship(s) do not declare input validation; verify the applicable validation boundary."
                    ));
                }

                let capabilities: Vec<String> = path_signals
                    .iter()
                    .map(|s| s.capability.clone())
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect();
                if !capabilities.is_empty() {
                    reasons.push(format!(
                        "Mapped potentially exposed capabilities: {}.",
                        capabilities.join(", ")
                    ));
                }

                let mut score: i32 = path_findings
                    .iter()
                    .map(|f| severity_weight(&f.severity))
                    .sum::<i32>()
                    .min(100);
                if entry.exposure.is_entrypoint() {
                    score = (score + 15).min(100);
                }
                if is_sensitive_asset_type(&target.asset_type) || target.sensitive {
                    score = (score + 15).min(100);
                }
                if missing_auth_count > 0 {
                    score = (score + 10).min(100);
                }
                if path_signals
                    .iter()
                    .any(|s| is_sensitive_capability(&s.capability))
                {
                    score = (score + 5).min(100);
                }

                let dynamic_boost: i32 = nodes
                    .iter()
                    .filter_map(|nid| self.dynamic_weight_deltas.get(nid))
                    .copied()
                    .sum();
                if dynamic_boost != 0 {
                    score = (score + dynamic_boost).clamp(0, 100);
                    reasons.push(format!(
                        "Live defensive telemetry re-weighted path risk by {dynamic_boost:+}."
                    ));
                }

                let finding_ids: Vec<String> = path_findings
                    .iter()
                    .map(|f| f.finding_id.clone())
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect();

                let direction = self.classify_direction(entry, target, &nodes, &capabilities);

                risk_paths.push(DwmRiskPath {
                    entrypoint: entry.id.clone(),
                    sensitive_target: target.id.clone(),
                    direction,
                    path: nodes,
                    path_edges: edges,
                    finding_ids,
                    capabilities,
                    score,
                    reasons,
                });
            }
        }

        risk_paths.sort_by(|a, b| {
            b.score
                .cmp(&a.score)
                .then_with(|| a.entrypoint.cmp(&b.entrypoint))
                .then_with(|| a.sensitive_target.cmp(&b.sensitive_target))
        });

        let mut exposed_findings = BTreeSet::new();
        for &entry in &entrypoints {
            if let Some(list) = by_asset.get(&entry.id) {
                for &f in list {
                    if !is_inactive_finding_status(&f.status) {
                        exposed_findings.insert(f.finding_id.clone());
                    }
                }
            }
        }

        // Compute coverage gaps (blind-spot awareness)
        let mut coverage_gaps = Vec::new();
        for aid in self.assets.keys() {
            if !connected_assets.contains(aid) {
                coverage_gaps.push(DwmCoverageGap {
                    kind: CoverageGapKind::IsolatedAsset,
                    subject_id: aid.clone(),
                    detail: format!(
                        "Asset '{aid}' has zero declared incoming or outgoing relationships (potential unmodeled side channel)."
                    ),
                });
            }
        }

        let cwe_map = cwe_capabilities();
        let owasp_map = owasp_llm_capabilities();
        let atlas_map = atlas_tactic_capabilities();
        for f in &self.findings {
            if is_inactive_finding_status(&f.status) {
                continue;
            }
            let cwe_hit = f.cwe.as_deref().is_some_and(|c| cwe_map.contains_key(c));
            let owasp_hit = f
                .owasp_llm
                .as_deref()
                .is_some_and(|o| owasp_map.contains_key(o));
            let atlas_hit = f
                .atlas_id
                .as_deref()
                .is_some_and(|a| atlas_map.contains_key(a));
            if !cwe_hit && !owasp_hit && !atlas_hit {
                coverage_gaps.push(DwmCoverageGap {
                    kind: CoverageGapKind::UnmappedFinding,
                    subject_id: f.finding_id.clone(),
                    detail: format!(
                        "Open finding '{}' on asset '{}' has no mapped CWE, OWASP-LLM, or MITRE ATLAS capability.",
                        f.finding_id, f.asset_id
                    ),
                });
            }
        }

        for edge in &self.relationships {
            let mut missing = Vec::new();
            if !edge.authn {
                missing.push("authn");
            }
            if !edge.authz {
                missing.push("authz");
            }
            if !edge.validated_input {
                missing.push("validated_input");
            }
            if !missing.is_empty() {
                coverage_gaps.push(DwmCoverageGap {
                    kind: CoverageGapKind::MissingEdgeControls,
                    subject_id: format!("{} -> {}", edge.source, edge.target),
                    detail: format!(
                        "Relationship '{} -> {}' lacks declared controls: {}.",
                        edge.source,
                        edge.target,
                        missing.join(", ")
                    ),
                });
            }
        }

        for (src, dst) in &self.undeclared_transitions_observed {
            coverage_gaps.push(DwmCoverageGap {
                kind: CoverageGapKind::UndeclaredRuntimeTransition,
                subject_id: format!("{src} -> {dst}"),
                detail: format!(
                    "Observed runtime transition '{src} -> {dst}' is undeclared in the model (fail-closed blind spot)."
                ),
            });
        }

        if risk_paths.is_empty() {
            coverage_gaps.push(DwmCoverageGap {
                kind: CoverageGapKind::ZeroModeledPathsCaveat,
                subject_id: "model_topology".to_string(),
                detail: "No modeled path with an open finding was identified; no modeled path is not proof of safety (incomplete topology, undeclared tools/MCP servers, or unmapped findings can hide blind spots).".to_string(),
            });
        }

        let summary = DwmSummary {
            asset_count: self.assets.len(),
            relationship_count: self.relationships.len(),
            finding_count: self.findings.len(),
            mapped_open_finding_count: signals.len(),
            external_entrypoint_count: entrypoints.len(),
            sensitive_target_count: sensitive_targets.len(),
            modeled_risk_path_count: risk_paths.len(),
            coverage_gap_count: coverage_gaps.len(),
            severed_edge_count: self.severed_edges.union(extra_severed).count(),
            isolated_node_count: self.isolated_nodes.union(extra_isolated).count(),
            open_findings_on_external_entrypoints: exposed_findings.into_iter().collect(),
        };

        DwmReport {
            report_version: DWM_REPORT_VERSION.to_string(),
            analysis_mode: DWM_ANALYSIS_MODE.to_string(),
            disclaimer: DWM_DISCLAIMER.to_string(),
            summary,
            finding_signals: signals,
            risk_paths,
            coverage_gaps,
            recommendations: vec![
                "Confirm each modeled relationship against source code, deployed configuration, and runtime architecture.".to_string(),
                "Validate authentication and authorization at every trust boundary; do not infer protection from network location alone.".to_string(),
                "Prioritize open Critical/High findings on paths to sensitive assets, then validate severity and reachability with an authorized reviewer.".to_string(),
                "After remediation, add deterministic regression tests for the security property and re-run this analysis.".to_string(),
                "Treat unmapped CWEs/OWASP-LLM/ATLAS IDs, missing relationship metadata, and undeclared runtime transitions as coverage gaps, not evidence that a path is safe.".to_string(),
            ],
        }
    }

    /// Runs declarative shortest-path analysis on the current graph state
    /// (skipping already-severed edges and isolated nodes).
    #[must_use]
    pub fn analyze_graph(&self) -> DwmReport {
        self.analyze_with_overrides(&BTreeSet::new(), &BTreeSet::new())
    }

    /// Computes a deterministic minimum-cut severance plan using Edmonds-Karp
    /// max-flow / min-cut plus node isolation for 0-edge `entry == target` self-paths.
    ///
    /// Applying the returned `MinCutSeverancePlan` guarantees `analyze_graph()` yields
    /// zero active unsevered, non-isolated risk paths.
    #[must_use]
    pub fn compute_min_cut_severance(&self) -> MinCutSeverancePlan {
        let initial_report = self.analyze_graph();
        if initial_report.risk_paths.is_empty() {
            return MinCutSeverancePlan::default();
        }

        let mut isolated_nodes = BTreeSet::new();
        let mut entry_set = BTreeSet::new();
        let mut target_set = BTreeSet::new();

        // Step 1: Isolate 0-edge self-paths (entry == target) where edge cuts cannot disconnect.
        for path in &initial_report.risk_paths {
            if path.path.len() <= 1 || path.entrypoint == path.sensitive_target {
                isolated_nodes.insert(path.entrypoint.clone());
            } else {
                entry_set.insert(path.entrypoint.clone());
                target_set.insert(path.sensitive_target.clone());
            }
        }

        // Guard: if any asset sits in both multi-hop entry_set and target_set, isolate it
        // so super-source/super-sink infinite edges cannot short-circuit.
        let overlap: Vec<String> = entry_set.intersection(&target_set).cloned().collect();
        for node in overlap {
            isolated_nodes.insert(node.clone());
            entry_set.remove(&node);
            target_set.remove(&node);
        }

        // Re-check remaining multi-hop paths after self-path isolation.
        let mut severed_edges_set: BTreeSet<(String, String)> = BTreeSet::new();
        let mut total_cut_capacity: u32 = 0;

        let remaining_report = self.analyze_with_overrides(&isolated_nodes, &severed_edges_set);
        entry_set.clear();
        target_set.clear();
        for path in &remaining_report.risk_paths {
            if path.path.len() <= 1 || path.entrypoint == path.sensitive_target {
                isolated_nodes.insert(path.entrypoint.clone());
            } else {
                entry_set.insert(path.entrypoint.clone());
                target_set.insert(path.sensitive_target.clone());
            }
        }

        if !entry_set.is_empty() && !target_set.is_empty() {
            // Deterministic index assignment from BTreeMap order.
            let node_ids: Vec<String> = self.assets.keys().cloned().collect();
            let node_idx: BTreeMap<String, usize> = node_ids
                .iter()
                .enumerate()
                .map(|(i, id)| (id.clone(), i))
                .collect();
            let n = node_ids.len();
            let super_s = n;
            let super_t = n + 1;
            let total_nodes = n + 2;
            const INF: u32 = 1_000_000;

            #[derive(Clone)]
            struct FlowEdge {
                to: usize,
                rev: usize,
                residual: u32,
            }

            let mut adj: Vec<Vec<FlowEdge>> = vec![Vec::new(); total_nodes];
            let add_flow_edge = |adj: &mut Vec<Vec<FlowEdge>>, u: usize, v: usize, cap: u32| {
                let u_len = adj[u].len();
                let v_len = adj[v].len();
                adj[u].push(FlowEdge {
                    to: v,
                    rev: v_len,
                    residual: cap,
                });
                adj[v].push(FlowEdge {
                    to: u,
                    rev: u_len,
                    residual: 0,
                });
            };

            for entry in &entry_set {
                if let Some(&idx) = node_idx.get(entry) {
                    add_flow_edge(&mut adj, super_s, idx, INF);
                }
            }
            for target in &target_set {
                if let Some(&idx) = node_idx.get(target) {
                    add_flow_edge(&mut adj, idx, super_t, INF);
                }
            }

            let mut active_graph_edges: Vec<(usize, usize, u32, String, String)> = Vec::new();
            for rel in &self.relationships {
                if !self.is_edge_active(rel)
                    || isolated_nodes.contains(&rel.source)
                    || isolated_nodes.contains(&rel.target)
                {
                    continue;
                }
                if let (Some(&u), Some(&v)) = (node_idx.get(&rel.source), node_idx.get(&rel.target))
                {
                    let cap = self.edge_capacity(rel);
                    active_graph_edges.push((u, v, cap, rel.source.clone(), rel.target.clone()));
                    add_flow_edge(&mut adj, u, v, cap);
                }
            }

            // Edmonds-Karp BFS augmenting paths using unsigned residual capacities
            loop {
                let mut parent: Vec<Option<(usize, usize)>> = vec![None; total_nodes];
                let mut visited = vec![false; total_nodes];
                let mut queue = VecDeque::new();
                visited[super_s] = true;
                queue.push_back(super_s);

                while let Some(u) = queue.pop_front() {
                    if u == super_t {
                        break;
                    }
                    for (ei, edge) in adj[u].iter().enumerate() {
                        if !visited[edge.to] && edge.residual > 0 {
                            visited[edge.to] = true;
                            parent[edge.to] = Some((u, ei));
                            queue.push_back(edge.to);
                        }
                    }
                }

                if !visited[super_t] {
                    break;
                }

                let mut push = u32::MAX;
                let mut cur = super_t;
                while let Some((prev, ei)) = parent[cur] {
                    push = push.min(adj[prev][ei].residual);
                    cur = prev;
                }

                cur = super_t;
                while let Some((prev, ei)) = parent[cur] {
                    let rev = adj[prev][ei].rev;
                    adj[prev][ei].residual -= push;
                    adj[cur][rev].residual += push;
                    cur = prev;
                }
            }

            // Find reachable vertices from super_s in residual graph
            let mut reachable = vec![false; total_nodes];
            let mut queue = VecDeque::new();
            reachable[super_s] = true;
            queue.push_back(super_s);
            while let Some(u) = queue.pop_front() {
                for edge in &adj[u] {
                    if !reachable[edge.to] && edge.residual > 0 {
                        reachable[edge.to] = true;
                        queue.push_back(edge.to);
                    }
                }
            }

            for (u, v, cap, src_id, dst_id) in &active_graph_edges {
                if reachable[*u] && !reachable[*v] {
                    severed_edges_set.insert((src_id.clone(), dst_id.clone()));
                    total_cut_capacity = total_cut_capacity.saturating_add(*cap);
                }
            }
        }

        // Defensive convergence loop: if any residual active path somehow remains
        // (e.g. a newly exposed multi-hop overlap), isolate/cut deterministically.
        let mut residual_report = self.analyze_with_overrides(&isolated_nodes, &severed_edges_set);
        let mut guard_iters = 0usize;
        while !residual_report.risk_paths.is_empty() && guard_iters < MAX_DWM_EDGES {
            guard_iters += 1;
            let p = &residual_report.risk_paths[0];
            if let Some(edge) = p.path_edges.first() {
                if severed_edges_set.insert((edge.source.clone(), edge.target.clone())) {
                    let parallel_cap: u32 = self
                        .relationships
                        .iter()
                        .filter(|r| {
                            self.is_edge_active(r)
                                && r.source == edge.source
                                && r.target == edge.target
                        })
                        .map(|r| self.edge_capacity(r))
                        .sum();
                    total_cut_capacity = total_cut_capacity.saturating_add(parallel_cap);
                }
            } else {
                isolated_nodes.insert(p.entrypoint.clone());
            }
            residual_report = self.analyze_with_overrides(&isolated_nodes, &severed_edges_set);
        }

        // Collect revoked capabilities from isolated nodes, severed edge endpoints,
        // and capabilities exposed along severed active risk paths.
        let mut revoked_capabilities = BTreeSet::new();
        let mut affected_assets: BTreeSet<String> = isolated_nodes.clone();
        for (src, dst) in &severed_edges_set {
            affected_assets.insert(src.clone());
            affected_assets.insert(dst.clone());
        }
        for sig in &initial_report.finding_signals {
            if affected_assets.contains(&sig.asset_id) {
                revoked_capabilities.insert(sig.capability.clone());
            }
        }
        for path in &initial_report.risk_paths {
            let path_touched = isolated_nodes.contains(&path.entrypoint)
                || isolated_nodes.contains(&path.sensitive_target)
                || path
                    .path_edges
                    .iter()
                    .any(|e| severed_edges_set.contains(&(e.source.clone(), e.target.clone())));
            if path_touched {
                for cap in &path.capabilities {
                    revoked_capabilities.insert(cap.clone());
                }
            }
        }

        MinCutSeverancePlan {
            severed_edges: severed_edges_set.into_iter().collect(),
            isolated_nodes,
            revoked_capabilities,
            total_cut_capacity,
            residual_paths_after_cut: residual_report.risk_paths.len(),
        }
    }

    /// Applies a `MinCutSeverancePlan` to the graph, marking severed edges,
    /// isolating nodes, and latching revoked capabilities.
    pub fn apply_severance(&mut self, plan: &MinCutSeverancePlan) {
        for (src, dst) in &plan.severed_edges {
            self.severed_edges.insert((src.clone(), dst.clone()));
            for rel in &mut self.relationships {
                if &rel.source == src && &rel.target == dst {
                    rel.severed = true;
                }
            }
        }
        for node in &plan.isolated_nodes {
            self.isolated_nodes.insert(node.clone());
        }
        for cap in &plan.revoked_capabilities {
            self.revoked_capabilities.insert(cap.clone());
        }
    }
}

/// Renders a `DwmReport` as human-readable Markdown matching `dwm_reference.py`.
#[must_use]
pub fn markdown_report(report: &DwmReport) -> String {
    let s = &report.summary;
    let mut lines = vec![
        "# Defensive Weird Machine Analysis".to_string(),
        String::new(),
        "> Declarative defensive analysis only. Modeled paths are review signals, not proof of exploitability. No live probing or execution is performed.".to_string(),
        String::new(),
        "## Summary".to_string(),
        String::new(),
        format!("- Assets: **{}**", s.asset_count),
        format!("- Relationships: **{}**", s.relationship_count),
        format!(
            "- Findings: **{}** (mapped open findings: **{}**)",
            s.finding_count, s.mapped_open_finding_count
        ),
        format!("- External entrypoints: **{}**", s.external_entrypoint_count),
        format!("- Sensitive targets: **{}**", s.sensitive_target_count),
        format!("- Modeled risk paths: **{}**", s.modeled_risk_path_count),
        format!("- Coverage gaps: **{}**", s.coverage_gap_count),
        String::new(),
        "## Modeled paths".to_string(),
        String::new(),
    ];

    if report.risk_paths.is_empty() {
        lines.push(
            "No modeled path with an open finding was identified from the supplied model. This is not proof of safety; incomplete topology or unmapped findings can hide relationships.".to_string(),
        );
    } else {
        for (idx, path) in report.risk_paths.iter().enumerate() {
            lines.push(format!(
                "### {}. {} → {}",
                idx + 1,
                path.entrypoint,
                path.sensitive_target
            ));
            lines.push(format!("- **Direction:** {}", path.direction.as_str()));
            lines.push(format!(
                "- **Review score:** {}/100 (heuristic; not CVSS)",
                path.score
            ));
            lines.push(format!("- **Path:** `{}`", path.path.join(" → ")));
            lines.push(format!(
                "- **Finding IDs:** {}",
                path.finding_ids.join(", ")
            ));
            let caps = if path.capabilities.is_empty() {
                "None mapped".to_string()
            } else {
                path.capabilities.join(", ")
            };
            lines.push(format!("- **Potential capabilities:** {caps}"));
            for reason in &path.reasons {
                lines.push(format!("- {reason}"));
            }
            lines.push(String::new());
        }
    }

    lines.push("## Finding signals".to_string());
    lines.push(String::new());
    if report.finding_signals.is_empty() {
        lines.push("No open findings matched the built-in capability maps.".to_string());
    } else {
        lines.push("| Finding | Asset | Severity | Capability | Source |".to_string());
        lines.push("|---|---|---:|---|---|".to_string());
        for sig in &report.finding_signals {
            lines.push(format!(
                "| {} | {} | {} | {} | {} |",
                sig.finding_id, sig.asset_id, sig.severity, sig.capability, sig.source
            ));
        }
    }

    lines.push(String::new());
    lines.push("## Coverage gaps".to_string());
    lines.push(String::new());
    if report.coverage_gaps.is_empty() {
        lines.push("No coverage gaps detected.".to_string());
    } else {
        for gap in &report.coverage_gaps {
            lines.push(format!("- **{}**: {}", gap.subject_id, gap.detail));
        }
    }

    lines.push(String::new());
    lines.push("## Recommendations".to_string());
    lines.push(String::new());
    for rec in &report.recommendations {
        lines.push(format!("- {rec}"));
    }

    let mut out = lines.join("\n");
    out.push('\n');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_temp_path(label: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!(
            "agent_octopus_dwm_{label}_{}_{nanos}.json",
            std::process::id()
        ))
    }

    #[test]
    fn normalize_cwe_matches_reference_parity() {
        assert_eq!(normalize_cwe(Some("78")), Some("CWE-78".to_string()));
        assert_eq!(normalize_cwe(Some("cwe-78")), Some("CWE-78".to_string()));
        assert_eq!(
            normalize_cwe(Some(" CWE-918 ")),
            Some("CWE-918".to_string())
        );
        assert_eq!(normalize_cwe(Some("")), None);
        assert_eq!(normalize_cwe(Some("CWE-")), None);
        assert_eq!(normalize_cwe(Some("CWE-78A")), None);
        assert_eq!(normalize_cwe(None), None);
    }

    #[test]
    fn capability_maps_cover_reference_and_llm_atlas() {
        let cwes = cwe_capabilities();
        assert!(cwes.len() >= 26);
        assert_eq!(cwes.get("CWE-22").map(|v| v.0), Some("filesystem_access"));
        assert_eq!(cwes.get("CWE-78").map(|v| v.0), Some("process_execution"));
        assert_eq!(
            cwes.get("CWE-918").map(|v| v.0),
            Some("server_side_request")
        );

        let owasp = owasp_llm_capabilities();
        assert_eq!(owasp.len(), 10);
        assert_eq!(
            owasp.get("LLM01").map(|v| v.0),
            Some("prompt_control_hijack")
        );
        assert_eq!(
            owasp.get("LLM06").map(|v| v.0),
            Some("excessive_agency_tool_exec")
        );

        let atlas = atlas_tactic_capabilities();
        assert_eq!(
            atlas.get("AML.T0051").map(|v| v.0),
            Some("prompt_control_hijack")
        );
        assert_eq!(
            atlas.get("AML.T0048").map(|v| v.0),
            Some("model_weight_exfil")
        );
        assert_eq!(
            atlas.get("AML.T0054").map(|v| v.0),
            Some("agent_jailbreak_evasion")
        );
    }

    #[test]
    fn parse_omitted_keys_default_to_empty_and_non_array_fails_closed() {
        let empty_obj = parse_dwm_model_str("{}").expect("empty object should default lists");
        assert!(empty_obj.assets.is_empty());
        assert!(empty_obj.relationships.is_empty());
        assert!(empty_obj.findings.is_empty());

        let report = analyze_model(&empty_obj).expect("empty model analyzes cleanly");
        assert_eq!(report.report_version, "1.0");
        assert_eq!(report.analysis_mode, "declarative_defensive_only");
        assert_eq!(report.summary.modeled_risk_path_count, 0);
        assert!(report
            .coverage_gaps
            .iter()
            .any(|g| g.kind == CoverageGapKind::ZeroModeledPathsCaveat));

        let non_array = parse_dwm_model_str(r#"{"assets": {}}"#);
        assert!(matches!(non_array, Err(DwmError::ValidationError(_))));

        let non_object_root = parse_dwm_model_str("[]");
        assert!(matches!(non_object_root, Err(DwmError::ValidationError(_))));
    }

    #[test]
    fn parse_rejects_duplicate_ids_unknown_refs_and_oversize() {
        let dup_asset = r#"{"assets":[{"id":"a1"},{"id":"a1"}]}"#;
        assert!(matches!(
            parse_dwm_model_str(dup_asset),
            Err(DwmError::ValidationError(_))
        ));

        let unknown_finding_asset =
            r#"{"assets":[{"id":"a1"}],"findings":[{"id":"f1","asset_id":"missing"}]}"#;
        assert!(matches!(
            parse_dwm_model_str(unknown_finding_asset),
            Err(DwmError::ValidationError(_))
        ));

        let unknown_edge_target =
            r#"{"assets":[{"id":"a1"}],"relationships":[{"source":"a1","target":"missing"}]}"#;
        assert!(matches!(
            parse_dwm_model_str(unknown_edge_target),
            Err(DwmError::ValidationError(_))
        ));

        let oversized = " ".repeat(MAX_DWM_JSON_BYTES + 1);
        assert!(matches!(
            parse_dwm_model_str(&oversized),
            Err(DwmError::PayloadTooLarge { .. })
        ));
    }

    #[test]
    fn load_from_path_rejects_oversized_and_validates_regular_file() {
        let path = unique_temp_path("valid");
        let json = r#"{
            "assets": [
                {"id": "web_gateway", "type": "api_gateway", "exposure": "internet"},
                {"id": "core_db", "type": "database", "exposure": "internal"}
            ],
            "relationships": [
                {"source": "web_gateway", "target": "core_db", "authn": false, "authz": false, "validated_input": false}
            ],
            "findings": [
                {"id": "F-1", "asset_id": "web_gateway", "severity": "high", "cwe": 78, "title": "Cmd inj", "status": "open"},
                {"id": "F-CLOSED", "asset_id": "web_gateway", "severity": "critical", "cwe": "CWE-89", "title": "Closed SQLi", "status": "fixed"}
            ]
        }"#;
        std::fs::write(&path, json).expect("write temp dwm model");

        let model = load_dwm_model_from_path(&path).expect("valid regular file loads");
        let report = analyze_model(&model).expect("analysis succeeds");
        assert_eq!(report.summary.finding_count, 2);
        assert_eq!(report.summary.mapped_open_finding_count, 1);
        assert_eq!(report.summary.modeled_risk_path_count, 1);
        assert_eq!(
            report.summary.open_findings_on_external_entrypoints,
            vec!["F-1".to_string()]
        );
        // Score: high(30) + external(15) + sensitive(15) + missing_auth(10) + sensitive_cap(5) = 75
        assert_eq!(report.risk_paths[0].score, 75);
        assert_eq!(report.risk_paths[0].direction, PathDirection::BreakIn);

        let md = markdown_report(&report);
        assert!(md.contains("# Defensive Weird Machine Analysis"));
        assert!(md.contains("web_gateway → core_db"));
        assert!(md.contains("75/100"));

        let _ = std::fs::remove_file(&path);

        // Oversized file test
        let big_path = unique_temp_path("oversize");
        {
            use std::io::Write;
            let mut f = std::fs::File::create(&big_path).expect("create big file");
            let chunk = vec![b' '; 64 * 1024];
            for _ in 0..33 {
                f.write_all(&chunk).expect("write chunk");
            }
        }
        let big_res = load_dwm_model_from_path(&big_path);
        assert!(matches!(big_res, Err(DwmError::PayloadTooLarge { .. })));
        let _ = std::fs::remove_file(&big_path);
    }

    #[cfg(unix)]
    #[test]
    fn load_from_path_rejects_symlinks() {
        let target = unique_temp_path("sym_target");
        let link = unique_temp_path("sym_link");
        std::fs::write(&target, "{}").expect("write target");
        std::os::unix::fs::symlink(&target, &link).expect("create symlink");
        let res = load_dwm_model_from_path(&link);
        assert!(matches!(res, Err(DwmError::SymlinkRejected(_))));
        let _ = std::fs::remove_file(&link);
        let _ = std::fs::remove_file(&target);
    }

    #[test]
    fn llm_breakout_owasp_atlas_and_runtime_undeclared_transitions() {
        let json = r#"{
            "assets": [
                {"id": "user_prompt", "type": "ingress", "exposure": "untrusted_input"},
                {"id": "agent_core", "type": "subagent_worker", "exposure": "confined"},
                {"id": "weights_vault", "type": "model_weights", "exposure": "confined"},
                {"id": "orphan_mcp", "type": "mcp_server", "exposure": "internal"}
            ],
            "relationships": [
                {"source": "user_prompt", "target": "agent_core", "authn": false, "authz": false, "validated_input": false},
                {"source": "agent_core", "target": "weights_vault", "authn": true, "authz": true, "validated_input": true}
            ],
            "findings": [
                {"id": "LLM-1", "asset_id": "user_prompt", "severity": "critical", "owasp_llm": "LLM01", "atlas_id": "AML.T0051", "title": "Prompt hijack"},
                {"id": "LLM-2", "asset_id": "agent_core", "severity": "high", "atlas_id": "AML.T0048", "title": "Weight exfil risk"}
            ]
        }"#;
        let model = parse_dwm_model_str(json).expect("valid llm model");
        let mut graph = DwmGraph::from_model(&model).expect("graph builds");
        let report = graph.analyze_graph();

        assert_eq!(report.summary.modeled_risk_path_count, 2);
        // Path to weights_vault traverses agent_core -> weights_vault => BreakOut
        let breakout = report
            .risk_paths
            .iter()
            .find(|p| p.sensitive_target == "weights_vault")
            .expect("breakout path present");
        assert_eq!(breakout.direction, PathDirection::BreakOut);
        assert!(breakout
            .capabilities
            .contains(&"model_weight_exfil".to_string()));
        assert!(breakout
            .capabilities
            .contains(&"prompt_control_hijack".to_string()));

        // Isolated asset orphan_mcp triggers coverage gap
        assert!(report
            .coverage_gaps
            .iter()
            .any(|g| g.kind == CoverageGapKind::IsolatedAsset && g.subject_id == "orphan_mcp"));

        // Observe undeclared transition -> blindspot detected + recorded
        let v_undeclared = graph.observe_runtime_transition("agent_core", "orphan_mcp");
        assert!(matches!(
            v_undeclared,
            RuntimeTransitionVerdict::UndeclaredTransition {
                blindspot_detected: true,
                ..
            }
        ));
        assert_eq!(graph.undeclared_transitions().len(), 1);

        // Observe declared transition with missing controls
        let v_declared = graph.observe_runtime_transition("user_prompt", "agent_core");
        assert!(matches!(
            v_declared,
            RuntimeTransitionVerdict::AllowedDeclared { ref missing_controls, .. }
            if missing_controls.len() == 3
        ));

        // Live re-weight + Edmonds-Karp min-cut prefers cutting cheaper unauthenticated edge (cap 1 vs 10)
        graph.reweight_from_signal("agent_core", 15, "Canary probe spike");
        let plan = graph.compute_min_cut_severance();
        assert_eq!(plan.residual_paths_after_cut, 0);
        assert_eq!(
            plan.severed_edges,
            vec![("user_prompt".to_string(), "agent_core".to_string())]
        );
        assert_eq!(plan.total_cut_capacity, 1);

        graph.apply_severance(&plan);
        let post_cut = graph.analyze_graph();
        assert_eq!(post_cut.summary.modeled_risk_path_count, 0);
        assert!(graph
            .revoked_capabilities()
            .contains("prompt_control_hijack"));

        let v_severed = graph.observe_runtime_transition("user_prompt", "agent_core");
        assert!(matches!(
            v_severed,
            RuntimeTransitionVerdict::SeveredTransitionDenied { .. }
        ));
    }

    #[test]
    fn min_cut_isolates_entry_equals_target_self_paths() {
        let json = r#"{
            "assets": [
                {"id": "exposed_rag", "type": "rag_vector_store", "exposure": "public"}
            ],
            "relationships": [],
            "findings": [
                {"id": "F-SELF", "asset_id": "exposed_rag", "severity": "critical", "owasp_llm": "LLM08", "title": "Public RAG vector leak"}
            ]
        }"#;
        let model = parse_dwm_model_str(json).expect("self-path model valid");
        let mut graph = DwmGraph::from_model(&model).expect("graph builds");
        let before = graph.analyze_graph();
        assert_eq!(before.summary.modeled_risk_path_count, 1);
        assert_eq!(before.risk_paths[0].path, vec!["exposed_rag".to_string()]);

        let plan = graph.compute_min_cut_severance();
        assert!(plan.isolated_nodes.contains("exposed_rag"));
        assert!(plan.revoked_capabilities.contains("rag_vector_weakness"));
        assert_eq!(plan.residual_paths_after_cut, 0);

        graph.apply_severance(&plan);
        let after = graph.analyze_graph();
        assert_eq!(after.summary.modeled_risk_path_count, 0);
        assert!(graph.isolated_nodes().contains("exposed_rag"));
        assert!(matches!(
            graph.observe_runtime_transition("exposed_rag", "exposed_rag"),
            RuntimeTransitionVerdict::SeveredTransitionDenied { .. }
        ));
    }

    #[test]
    fn parallel_edges_sum_cut_capacity_and_strictest_transition_and_monotonic_reweight() {
        let json = r#"{
            "assets": [
                {"id": "gw", "type": "api_gateway", "exposure": "internet"},
                {"id": "vault", "type": "credential_vault", "exposure": "internal"}
            ],
            "relationships": [
                {"source": "gw", "target": "vault", "kind": "primary", "authn": true, "authz": true, "validated_input": true},
                {"source": "gw", "target": "vault", "kind": "fallback", "authn": false, "authz": false, "validated_input": false}
            ],
            "findings": [
                {"id": "F-PAR", "asset_id": "gw", "severity": "low", "cwe": "CWE-78", "title": "Gateway cmd risk"}
            ]
        }"#;
        let model = parse_dwm_model_str(json).expect("parallel model valid");
        let mut graph = DwmGraph::from_model(&model).expect("graph builds");

        // Strictest active edge check: even though primary edge is first and fully controlled,
        // fallback edge lacks all three controls -> all three must be reported.
        let verdict = graph.observe_runtime_transition("gw", "vault");
        assert_eq!(
            verdict,
            RuntimeTransitionVerdict::AllowedDeclared {
                source: "gw".to_string(),
                target: "vault".to_string(),
                missing_controls: vec![
                    "authn".to_string(),
                    "authz".to_string(),
                    "validated_input".to_string(),
                ],
            }
        );

        // Monotonic tighten-only reweight: positive delta raises score; negative delta cannot lower it.
        let base_score = graph.analyze_graph().risk_paths[0].score;
        graph.reweight_from_signal("gw", 20, "Probe escalation");
        let tightened_score = graph.analyze_graph().risk_paths[0].score;
        assert_eq!(tightened_score, (base_score + 20).min(100));

        graph.reweight_from_signal("gw", -50, "Attempted downgrade");
        let after_negative = graph.analyze_graph().risk_paths[0].score;
        assert_eq!(after_negative, tightened_score);

        // Parallel edge cut capacity: primary (10 - 20/10 = 8) + fallback (1) = 9.
        let plan = graph.compute_min_cut_severance();
        assert_eq!(
            plan.severed_edges,
            vec![("gw".to_string(), "vault".to_string())]
        );
        assert_eq!(plan.total_cut_capacity, 9);
        assert_eq!(plan.residual_paths_after_cut, 0);
    }
}
