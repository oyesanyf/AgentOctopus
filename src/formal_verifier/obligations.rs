#![forbid(unsafe_code)]
//! Proof obligation extraction (1-to-1 coupled to Python or Rust source constants)
//! and fail-closed `ProverVerificationResult` epistemic data types.

use super::json_util::{escape_json, json_str_array};

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Backend {
    Lean4,
    Rocq,
    Isabelle,
    FStar,
    Dafny,
    Verus,
    Kani,
    Aeneas,
}

impl Backend {
    pub const ALL: [Backend; 8] = [
        Backend::Lean4,
        Backend::Rocq,
        Backend::Isabelle,
        Backend::FStar,
        Backend::Dafny,
        Backend::Verus,
        Backend::Kani,
        Backend::Aeneas,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Backend::Lean4 => "lean4",
            Backend::Rocq => "rocq",
            Backend::Isabelle => "isabelle",
            Backend::FStar => "fstar",
            Backend::Dafny => "dafny",
            Backend::Verus => "verus",
            Backend::Kani => "kani",
            Backend::Aeneas => "aeneas",
        }
    }

    pub fn parse(raw: &str) -> Result<Backend, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "lean" | "lean4" | "lake" | "mathlib" | "cslib" | "scilean" | "paperlib" => {
                Ok(Backend::Lean4)
            }
            "rocq" | "coq" | "mathcomp" => Ok(Backend::Rocq),
            "isabelle" | "isabelle_hol" | "isabelle/hol" | "afp" => Ok(Backend::Isabelle),
            "fstar" | "f*" | "lowstar" | "hacl" => Ok(Backend::FStar),
            "dafny" => Ok(Backend::Dafny),
            "verus" => Ok(Backend::Verus),
            "kani" | "cargo-kani" => Ok(Backend::Kani),
            "aeneas" | "charon" => Ok(Backend::Aeneas),
            other => Err(format!(
                "Unknown formal verifier backend '{other}'. Supported: lean4, rocq, isabelle, fstar, dafny, verus, kani, aeneas"
            )),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum VerificationProfile {
    Fast,
    Standard,
    All,
}

impl VerificationProfile {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "fast" => Ok(Self::Fast),
            "standard" => Ok(Self::Standard),
            "all" | "exhaustive" => Ok(Self::All),
            other => Err(format!(
                "Unknown profile '{other}'. Supported: fast, standard, all"
            )),
        }
    }

    pub fn backends(self) -> Vec<Backend> {
        match self {
            Self::Fast => vec![Backend::Lean4, Backend::Dafny],
            Self::Standard => vec![
                Backend::Lean4,
                Backend::Dafny,
                Backend::FStar,
                Backend::Verus,
                Backend::Kani,
            ],
            Self::All => Backend::ALL.to_vec(),
        }
    }
}

pub fn resolve_backends(
    explicit: Option<&str>,
    profile: Option<&str>,
) -> Result<Vec<Backend>, String> {
    if let Some(raw) = explicit {
        let mut out = Vec::new();
        for tok in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            let list = match tok.to_ascii_lowercase().as_str() {
                "all" | "exhaustive" => VerificationProfile::All.backends(),
                "fast" => VerificationProfile::Fast.backends(),
                "standard" => VerificationProfile::Standard.backends(),
                _ => vec![Backend::parse(tok)?],
            };
            for b in list {
                if !out.contains(&b) {
                    out.push(b);
                }
            }
        }
        if !out.is_empty() {
            return Ok(out);
        }
    }
    let prof = VerificationProfile::parse(profile.unwrap_or("fast"))?;
    Ok(prof.backends())
}

#[derive(Clone, Debug)]
pub struct ProofObligationSet {
    pub arxiv_id: String,
    pub ident_slug: String,
    pub rule_id: String,
    pub detector_status: String,
    pub require_security_shell: bool,
    pub active_profiles: Vec<String>,
    pub has_delegation_scope: bool,
    pub has_meet_method: bool,
    pub has_constant_time_check: bool,
    pub has_taint_tracking: bool,
    pub indicator_count: i64,
    pub allows_zero_indicators: bool,
    pub alpha_micro_signed: i64,
    pub tau_micro_signed: i64,
    pub nonce_capacity: i64,
    pub obligation_ids: Vec<String>,
}

impl ProofObligationSet {
    pub fn has_profile(&self, name: &str) -> bool {
        self.active_profiles.iter().any(|p| p == name)
    }

    pub fn validate_coupling(&self) -> (bool, Vec<String>) {
        let mut errors = Vec::new();
        if self.require_security_shell {
            if !self.has_delegation_scope || !self.has_meet_method {
                errors.push(
                    "Missing DelegationScope/ScopeMask meet semilattice in module".to_string(),
                );
            }
            if !self.has_constant_time_check {
                errors.push(
                    "Missing constant-time comparison (hmac.compare_digest / constant_time_eq)"
                        .to_string(),
                );
            }
            if self.indicator_count <= 0 && !self.allows_zero_indicators {
                errors.push(
                    "MULTI_TOKEN_TECHNICAL_INDICATORS empty without behavioral/LLM-spec status"
                        .to_string(),
                );
            }
        }
        if self.alpha_micro_signed <= 0 || self.alpha_micro_signed > 1_000_000 {
            errors.push(format!(
                "alpha out of valid range (0, 1]: {} micro",
                self.alpha_micro_signed
            ));
        }
        if self.tau_micro_signed < 0 || self.tau_micro_signed > 1_000_000 {
            errors.push(format!(
                "threshold_tau out of valid range [0, 1]: {} micro",
                self.tau_micro_signed
            ));
        }
        if self.nonce_capacity <= 0 || self.nonce_capacity > 1_000_000 {
            errors.push(format!(
                "nonce_capacity out of bounded range (0, 1_000_000]: {}",
                self.nonce_capacity
            ));
        }
        (errors.is_empty(), errors)
    }
}

pub fn clean_ident_slug(arxiv_id: &str) -> String {
    let stripped = arxiv_id
        .trim()
        .strip_prefix("arXiv:")
        .or_else(|| arxiv_id.trim().strip_prefix("arxiv:"))
        .unwrap_or(arxiv_id.trim());
    let mut slug = String::new();
    for ch in stripped.chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch);
        } else if !slug.ends_with('_') {
            slug.push('_');
        }
    }
    let trimmed = slug.trim_matches('_');
    if trimmed.is_empty() {
        return "custom".to_string();
    }
    if trimmed.as_bytes()[0].is_ascii_digit() {
        format!("p_{trimmed}")
    } else {
        trimmed.to_string()
    }
}

fn parse_float_assignment(source: &str, names: &[&str]) -> Option<f64> {
    let mut fallback: Option<f64> = None;
    for line in source.lines() {
        let is_top_level = !line.starts_with(' ') && !line.starts_with('\t');
        let trimmed = line.trim();
        if trimmed.starts_with('#') || trimmed.starts_with("//") {
            continue;
        }
        for &name in names {
            if let Some(pos) = trimmed.find(name) {
                let left_ok = pos == 0
                    || !trimmed.as_bytes()[pos - 1].is_ascii_alphanumeric()
                        && trimmed.as_bytes()[pos - 1] != b'_';
                if !left_ok {
                    continue;
                }
                let after = &trimmed[pos + name.len()..];
                if let Some(eq_idx) = after.find('=') {
                    let before_eq = after[..eq_idx].trim();
                    if !before_eq.is_empty() && !before_eq.starts_with(':') {
                        continue;
                    }
                    let rhs_raw = after[eq_idx + 1..].trim();
                    let rhs_tok = rhs_raw
                        .split(|c: char| {
                            c == ',' || c == ';' || c == ')' || c == '#' || c.is_whitespace()
                        })
                        .next()
                        .unwrap_or("")
                        .replace('_', "");
                    if let Ok(val) = rhs_tok.parse::<f64>() {
                        if val.is_finite() {
                            if is_top_level {
                                return Some(val);
                            }
                            if fallback.is_none() {
                                fallback = Some(val);
                            }
                        }
                    }
                }
            }
        }
    }
    fallback
}

fn parse_int_assignment(source: &str, names: &[&str]) -> Option<i64> {
    let mut fallback: Option<i64> = None;
    for line in source.lines() {
        let is_top_level = !line.starts_with(' ') && !line.starts_with('\t');
        let trimmed = line.trim();
        if trimmed.starts_with('#') || trimmed.starts_with("//") {
            continue;
        }
        for &name in names {
            if let Some(pos) = trimmed.find(name) {
                let left_ok = pos == 0
                    || !trimmed.as_bytes()[pos - 1].is_ascii_alphanumeric()
                        && trimmed.as_bytes()[pos - 1] != b'_';
                if !left_ok {
                    continue;
                }
                let after = &trimmed[pos + name.len()..];
                if let Some(eq_idx) = after.find('=') {
                    let before_eq = after[..eq_idx].trim();
                    if !before_eq.is_empty() && !before_eq.starts_with(':') {
                        continue;
                    }
                    let rhs_raw = after[eq_idx + 1..].trim();
                    let rhs_tok = rhs_raw
                        .split(|c: char| {
                            c == ',' || c == ';' || c == ')' || c == '#' || c.is_whitespace()
                        })
                        .next()
                        .unwrap_or("")
                        .replace('_', "");
                    if let Ok(val) = rhs_tok.parse::<i64>() {
                        if is_top_level {
                            return Some(val);
                        }
                        if fallback.is_none() {
                            fallback = Some(val);
                        }
                    }
                }
            }
        }
    }
    fallback
}

fn count_multi_token_indicators(source: &str) -> i64 {
    let marker = "MULTI_TOKEN_TECHNICAL_INDICATORS";
    let Some(start) = source.find(marker) else {
        return 0;
    };
    let rest_after_name = &source[start + marker.len()..];
    let Some(eq_idx) = rest_after_name.find('=') else {
        return 0;
    };
    let rest = &rest_after_name[eq_idx + 1..];
    let open = rest.find('(').into_iter().chain(rest.find('[')).min();
    let Some(open_idx) = open else {
        return 0;
    };
    let close_ch = if rest.as_bytes()[open_idx] == b'(' {
        ')'
    } else {
        ']'
    };
    let body_start = &rest[open_idx + 1..];
    let Some(close_idx) = body_start.find(close_ch) else {
        return 0;
    };
    let block = &body_start[..close_idx];
    let mut count = 0i64;
    let mut in_quote = false;
    let mut quote_ch = b'"';
    let bytes = block.as_bytes();
    let mut i = 0usize;
    let mut cur_len = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if in_quote {
            if b == b'\\' && i + 1 < bytes.len() {
                cur_len += 1;
                i += 2;
                continue;
            }
            if b == quote_ch {
                in_quote = false;
                if cur_len > 0 {
                    count += 1;
                }
                cur_len = 0;
            } else {
                cur_len += 1;
            }
        } else if b == b'"' || b == b'\'' {
            in_quote = true;
            quote_ch = b;
            cur_len = 0;
        }
        i += 1;
    }
    count
}

fn extract_str_constant(source: &str, name: &str) -> Option<String> {
    for line in source.lines() {
        let trimmed = line.trim();
        if let Some(pos) = trimmed.find(name) {
            let after = &trimmed[pos + name.len()..];
            if let Some(eq_idx) = after.find('=') {
                let rhs = after[eq_idx + 1..].trim();
                for q in ['"', '\''] {
                    if let Some(first) = rhs.find(q) {
                        let tail = &rhs[first + 1..];
                        if let Some(second) = tail.find(q) {
                            return Some(tail[..second].to_string());
                        }
                    }
                }
            }
        }
    }
    None
}

/// Extracts 1-to-1 AST/source-coupled `ProofObligationSet` from either a Python or Rust defense module.
pub fn extract_proof_obligations(source: &str, arxiv_id: &str) -> ProofObligationSet {
    let clean_id = arxiv_id
        .trim()
        .strip_prefix("arXiv:")
        .or_else(|| arxiv_id.trim().strip_prefix("arxiv:"))
        .unwrap_or(arxiv_id.trim())
        .to_string();
    let ident_slug = clean_ident_slug(&clean_id);

    let rule_id = extract_str_constant(source, "ARXIV_RULE_ID")
        .unwrap_or_else(|| format!("ARXIV-PY-{clean_id}"));
    let detector_status = extract_str_constant(source, "DETECTOR_STATUS")
        .unwrap_or_else(|| "spec_derived".to_string());

    // Prefer exact signed micro integers if present (Rust kernel), else scale Python float constants
    let alpha_micro_signed = if let Some(m) = parse_int_assignment(source, &["COUPLED_ALPHA_MICRO"])
    {
        m
    } else if let Some(a) = parse_float_assignment(source, &["DEFAULT_ALPHA", "alpha"]) {
        (a * 1_000_000.0).round() as i64
    } else {
        10_000
    };

    let tau_micro_signed = if let Some(m) = parse_int_assignment(source, &["COUPLED_TAU_MICRO"]) {
        m
    } else if let Some(t) =
        parse_float_assignment(source, &["DEFAULT_THRESHOLD_TAU", "threshold_tau"])
    {
        (t * 1_000_000.0).round() as i64
    } else {
        300_000
    };

    let nonce_capacity = parse_int_assignment(
        source,
        &[
            "COUPLED_NONCE_CAP",
            "MAX_NONCE_CACHE",
            "_MAX_NONCE_CACHE",
            "NONCE_CAPACITY",
            "max_nonce_cache_size",
        ],
    )
    .unwrap_or(4096);

    let indicator_count =
        if let Some(c) = parse_int_assignment(source, &["COUPLED_INDICATOR_COUNT"]) {
            c
        } else {
            count_multi_token_indicators(source)
        };

    let has_delegation_scope = source.contains("class DelegationScope")
        || source.contains("struct ScopeMask64")
        || source.contains("struct ApcScope");
    let has_meet_method = source.contains("def meet(")
        || source.contains("fn meet_scope(")
        || source.contains("pub fn meet(");
    let has_constant_time_check = source.contains("compare_digest")
        || source.contains("constant_time_eq")
        || source.contains("ct_eq");
    let has_taint_tracking = source.contains("taint") || source.contains("Taint");

    let require_security_shell = source.contains("ARXIV_RULE_ID")
        || source.contains("DETECTOR_STATUS")
        || source.contains("MULTI_TOKEN_TECHNICAL_INDICATORS")
        || source.contains("struct ScopeMask64")
        || source.contains("ArxivAlgorithmEngine_")
        || (source.contains("class DelegationScope")
            && (source.contains("data_domains") || source.contains("prohibited_compositions")));

    let mut active_profiles: Vec<String> = Vec::new();
    let lower = source.to_ascii_lowercase();
    if clean_id == "2608.15888"
        || lower.contains("evaluate_apc_six")
        || lower.contains("budgetlimits6d")
        || lower.contains("apc_scope")
        || lower.contains("delegationscope")
    {
        active_profiles.push("apc_delegation_budget".to_string());
    }
    if clean_id == "2610.09167"
        || lower.contains("conformal_p_value")
        || lower.contains("persist_streak")
        || lower.contains("persistdetector")
    {
        active_profiles.push("conformal_persist_risk".to_string());
    }
    if clean_id == "2503.00061"
        || lower.contains("check_destination_egress")
        || lower.contains("check_egress_policy")
        || lower.contains("taintprovenancetag")
    {
        active_profiles.push("taint_egress_control".to_string());
    }
    if clean_id == "2511.10720" || lower.contains("no_detector_implemented") {
        active_profiles.push("fail_closed_unimplemented".to_string());
    }

    let allows_zero_indicators = matches!(
        detector_status.as_str(),
        "behavioral_controls_only"
            | "no_detector_implemented"
            | "llm_synthesized_from_spec"
            | "author_reference_adapted"
    ) || !source.contains("MULTI_TOKEN_TECHNICAL_INDICATORS");

    let mut obligation_ids = vec![
        "delegation_meet_monotone".to_string(),
        "delegation_meet_comm_assoc_idem".to_string(),
        "delegation_prohibitions_accumulate".to_string(),
        "bounded_nonce_rejects_replay".to_string(),
        "bounded_nonce_rejects_overflow".to_string(),
        "bounded_nonce_preserves_history".to_string(),
        "taint_non_declassification".to_string(),
        "taint_requires_explicit_authorization".to_string(),
        "coupled_alpha_unit_interval".to_string(),
        "coupled_tau_unit_interval".to_string(),
        "conformal_martingale_barrier_ge_one".to_string(),
        "indicator_or_control_non_vacuous".to_string(),
    ];
    if active_profiles.iter().any(|p| p == "apc_delegation_budget") {
        obligation_ids.push("apc_six_gate_conjunctive_zero_override".to_string());
        obligation_ids.push("budget_6d_monotone_overflow_free".to_string());
        obligation_ids.push("ktuple_composition_monotone".to_string());
    }
    if active_profiles
        .iter()
        .any(|p| p == "conformal_persist_risk")
    {
        obligation_ids.push("conformal_p_value_unit_bounds".to_string());
        obligation_ids.push("persist_m_streak_reset_and_trigger".to_string());
    }
    if active_profiles.iter().any(|p| p == "taint_egress_control") {
        obligation_ids.push("egress_denies_tainted_or_private_ip".to_string());
    }
    if active_profiles
        .iter()
        .any(|p| p == "fail_closed_unimplemented")
    {
        obligation_ids.push("unimplemented_fails_closed".to_string());
    }

    ProofObligationSet {
        arxiv_id: clean_id,
        ident_slug,
        rule_id,
        detector_status,
        require_security_shell,
        active_profiles,
        has_delegation_scope,
        has_meet_method,
        has_constant_time_check,
        has_taint_tracking,
        indicator_count,
        allows_zero_indicators,
        alpha_micro_signed,
        tau_micro_signed,
        nonce_capacity,
        obligation_ids,
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ProverStatus {
    Verified,
    Failed,
    SkippedUnavailable,
    Error,
}

impl ProverStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::Failed => "failed",
            Self::SkippedUnavailable => "skipped_unavailable",
            Self::Error => "error",
        }
    }
}

#[derive(Clone, Debug)]
pub struct ProverVerificationResult {
    pub backend: Backend,
    pub status: ProverStatus,
    pub passed: bool,
    pub kernel_or_solver_verified: bool,
    pub venue: String,
    pub ast_coupling_passed: bool,
    pub ast_coupling_errors: Vec<String>,
    pub soundness_audit_passed: bool,
    pub escape_hatches_found: Vec<String>,
    pub axioms_or_assumptions: Vec<String>,
    pub obligations_checked: Vec<String>,
    pub libraries_used: Vec<String>,
    pub counterexamples: Vec<String>,
    pub duration_ms: f64,
    pub output_excerpt: String,
}

impl ProverVerificationResult {
    /// Enforces the fail-closed epistemic invariant: `passed == true` is impossible unless
    /// `status == Verified`, `kernel_or_solver_verified`, `ast_coupling_passed`,
    /// `soundness_audit_passed`, zero escape hatches, and zero unauthorized axioms.
    pub fn enforce_fail_closed(&mut self) {
        if !self.escape_hatches_found.is_empty() || !self.axioms_or_assumptions.is_empty() {
            self.soundness_audit_passed = false;
        }
        let truly_verified = self.status == ProverStatus::Verified
            && self.kernel_or_solver_verified
            && self.ast_coupling_passed
            && self.soundness_audit_passed
            && self.escape_hatches_found.is_empty()
            && self.axioms_or_assumptions.is_empty();
        if !truly_verified {
            self.passed = false;
            if self.status == ProverStatus::Verified {
                self.status = ProverStatus::Failed;
            }
        } else {
            self.passed = true;
        }
    }

    pub fn to_json(&self) -> String {
        format!(
            concat!(
                "{{",
                "\"backend\":{},",
                "\"status\":{},",
                "\"passed\":{},",
                "\"kernel_or_solver_verified\":{},",
                "\"venue\":{},",
                "\"ast_coupling_passed\":{},",
                "\"ast_coupling_errors\":{},",
                "\"soundness_audit_passed\":{},",
                "\"escape_hatches_found\":{},",
                "\"axioms_or_assumptions\":{},",
                "\"obligations_checked\":{},",
                "\"libraries_used\":{},",
                "\"counterexamples\":{},",
                "\"duration_ms\":{:.2},",
                "\"output_excerpt\":{}",
                "}}"
            ),
            escape_json(self.backend.as_str()),
            escape_json(self.status.as_str()),
            self.passed,
            self.kernel_or_solver_verified,
            escape_json(&self.venue),
            self.ast_coupling_passed,
            json_str_array(&self.ast_coupling_errors),
            self.soundness_audit_passed,
            json_str_array(&self.escape_hatches_found),
            json_str_array(&self.axioms_or_assumptions),
            json_str_array(&self.obligations_checked),
            json_str_array(&self.libraries_used),
            json_str_array(&self.counterexamples),
            self.duration_ms,
            escape_json(&self.output_excerpt),
        )
    }
}
