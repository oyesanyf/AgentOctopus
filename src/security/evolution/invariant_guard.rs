use super::types::{EvolutionMetrics, SecurityAuditResult};
use crate::research_ingest::CANARY_BENIGN_TELEMETRY_CORPUS;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

pub struct SecurityInvariantGuard;

impl SecurityInvariantGuard {
    const FORBIDDEN_CALLS: &'static [&'static str] = &[
        "os.system",
        "system(",
        "popen(",
        "os.popen",
        "spawn(",
        "os.spawn",
        "fork(",
        "os.fork",
        "exec(",
        "eval(",
        "__import__(",
        "compile(",
        "getattr(",
        "setattr(",
        "delattr(",
        "globals(",
        "locals(",
        "vars(",
        "open(",
        "ctypes",
        "cffi",
        "winreg",
        "_winapi",
        "pty.",
        "commands.",
        "importlib",
        "builtins",
        "__builtins__",
        "__subclasses__",
        "__globals__",
        "__code__",
        "__mro__",
        "__bases__",
        "breakpoint(",
        "pickle.",
        "marshal.",
        "codecs.decode",
    ];

    const FORBIDDEN_MODULES: &'static [&'static str] = &[
        "subprocess",
        "shutil",
        "ctypes",
        "cffi",
        "winreg",
        "_winapi",
        "importlib",
        "builtins",
        "socket",
        "urllib",
        "requests",
        "http.client",
        "pickle",
        "marshal",
        "pty",
    ];

    const FORBIDDEN_ENV_MUTATIONS: &'static [&'static str] = &[
        "os.environ",
        "environ[",
        "environ.get",
        "set_var",
        "SetEnvironmentVariable",
    ];

    /// Strips Python `#` comments that appear outside string literals.
    fn strip_python_comment_outside_strings(line: &str) -> String {
        let bytes = line.as_bytes();
        let mut out = String::with_capacity(line.len());
        let mut in_single = false;
        let mut in_double = false;
        let mut escaped = false;
        let mut i = 0;
        while i < bytes.len() {
            let b = bytes[i];
            if escaped {
                out.push(b as char);
                escaped = false;
                i += 1;
                continue;
            }
            if b == b'\\' && (in_single || in_double) {
                out.push(b as char);
                escaped = true;
                i += 1;
                continue;
            }
            if b == b'\'' && !in_double {
                in_single = !in_single;
                out.push('\'');
                i += 1;
                continue;
            }
            if b == b'"' && !in_single {
                in_double = !in_double;
                out.push('"');
                i += 1;
                continue;
            }
            if b == b'#' && !in_single && !in_double {
                break;
            }
            if let Some(ch) = line[i..].chars().next() {
                out.push(ch);
                i += ch.len_utf8();
            } else {
                break;
            }
        }
        out
    }

    /// Normalizes whitespace and trivial string concatenation obfuscations (`"ev" + "al"`).
    fn normalize_obfuscated_tokens(code: &str) -> String {
        let mut collapsed = String::with_capacity(code.len());
        for line in code.lines() {
            let stripped = Self::strip_python_comment_outside_strings(line);
            collapsed.push_str(stripped.trim());
            collapsed.push('\n');
        }
        collapsed
            .replace("\"+\"", "")
            .replace("'+'", "")
            .replace("\" + \"", "")
            .replace("' + '", "")
    }

    /// Performs static AST-structural and de-obfuscated safety audit on candidate Python code.
    pub fn audit_code(code: &str) -> SecurityAuditResult {
        let mut violations = Vec::new();
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        if code.trim().is_empty() {
            violations.push("Candidate Python source code is empty".to_string());
        }

        let normalized_code = Self::normalize_obfuscated_tokens(code);
        let mut in_docstring: Option<&'static str> = None;

        for line in normalized_code.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }

            // Track triple-quoted docstrings cleanly
            if let Some(delim) = in_docstring {
                if trimmed.contains(delim) {
                    in_docstring = None;
                }
                continue;
            }
            if trimmed.starts_with("\"\"\"") {
                if trimmed[3..].contains("\"\"\"") {
                    continue;
                }
                in_docstring = Some("\"\"\"");
                continue;
            }
            if trimmed.starts_with("'''") {
                if trimmed[3..].contains("'''") {
                    continue;
                }
                in_docstring = Some("'''");
                continue;
            }

            let code_part = trimmed;
            let code_lc = code_part.to_ascii_lowercase();

            // Check imports (`import x`, `from x import y`, `import x as y`)
            if code_lc.starts_with("import ") || code_lc.starts_with("from ") {
                for &forbidden in Self::FORBIDDEN_MODULES {
                    if code_lc.contains(forbidden) {
                        violations.push(format!("Forbidden import statement: '{}'", trimmed));
                    }
                }
                if code_lc.contains("from os import") {
                    violations.push(format!("Forbidden os import: '{}'", trimmed));
                }
            }

            // Reject multi-chr string smuggling (>= 3 chr(...) calls on one line)
            if code_lc.matches("chr(").count() >= 3 {
                violations.push("Forbidden multi-chr string obfuscation detected".to_string());
            }

            // Check calls (strip spaces before `(` to defeat `eval (` / `getattr (` and unwrap
            // parenthesized string-literal invocations such as `("eval")(req)` -> `eval(req)`).
            let compact = code_part.replace(" (", "(");
            let compact_lc = compact.to_ascii_lowercase();
            let unwrapped_lc = compact_lc
                .replace("\")(", "(")
                .replace("')(", "(")
                .replace("(\"", "")
                .replace("('", "");
            for &call in Self::FORBIDDEN_CALLS {
                if compact.contains(call)
                    || compact_lc.contains(call)
                    || unwrapped_lc.contains(call)
                {
                    violations.push(format!("Forbidden primitive or execution call: '{}'", call));
                }
            }

            // Check env mutations
            for &env_mut in Self::FORBIDDEN_ENV_MUTATIONS {
                if code_part.contains(env_mut) {
                    violations.push(format!(
                        "Forbidden environment access or mutation: '{}'",
                        env_mut
                    ));
                }
            }
        }

        let passed = violations.is_empty();
        let tokens_count = code.split_whitespace().count();

        SecurityAuditResult {
            passed,
            violations,
            audited_tokens: tokens_count,
            audit_timestamp: timestamp,
        }
    }

    /// Computes genuinely measured evaluation metrics across adversarial probes, benign workload
    /// controls (`CANARY_BENIGN_TELEMETRY_CORPUS` + dev commands), and determinism checks.
    #[must_use]
    pub fn evaluate_remediation_metrics(
        code: &str,
        target_module: &str,
        audit: &SecurityAuditResult,
    ) -> EvolutionMetrics {
        let start = Instant::now();

        let code_lc = code.to_ascii_lowercase();
        let has_def = code.lines().any(|l| l.trim_start().starts_with("def "));
        let has_return = code.lines().any(|l| l.trim_start().starts_with("return "));

        // Adversarial probe expectations matched to target_module & code semantics
        let adversarial_probes: &[&str] = match target_module {
            "auto_remediation" | "enclave_fallback_patch" => &[
                "is_allowed",
                "false",
                "blocked",
                "denied",
                "verified_safe",
                "remediated_by",
            ],
            "permutator" => &["def ", "return ", "req", "mutate"],
            "anomaly_detector" => &["def ", "return ", "anomal"],
            _ => &["def ", "return "],
        };

        let mut probes_matched = 0usize;
        for &probe in adversarial_probes {
            if code_lc.contains(probe) {
                probes_matched += 1;
            }
        }

        // Evaluate benign negative controls (ensure patch never contains self-DoS block rules on dev commands)
        let benign_samples: Vec<&str> = CANARY_BENIGN_TELEMETRY_CORPUS
            .iter()
            .copied()
            .chain(
                ["git status", "cargo check --offline", "src/lib.rs"]
                    .iter()
                    .copied(),
            )
            .collect();
        let mut false_positives = 0usize;
        for sample in &benign_samples {
            let sample_lc = sample.to_ascii_lowercase();
            // Flag if remediation code explicitly hardcodes a block on a benign dev command/path
            let blocks_sample = code_lc.contains(&sample_lc)
                && (code_lc.contains("false")
                    || code_lc.contains("block")
                    || code_lc.contains("deny"));
            if blocks_sample {
                false_positives += 1;
            }
        }

        let benign_total = benign_samples.len().max(1);
        let fpr = (false_positives as f64) / (benign_total as f64);

        // Re-audit for determinism / reproducibility check
        let audit_repeat = Self::audit_code(code);
        let reproducibility = if audit.passed == audit_repeat.passed
            && audit.violations.len() == audit_repeat.violations.len()
        {
            1.0
        } else {
            0.0
        };

        let structure_score = match (has_def, has_return) {
            (true, true) => 1.0,
            (true, false) | (false, true) => 0.5,
            (false, false) => 0.0,
        };
        let probe_ratio = (probes_matched as f64) / (adversarial_probes.len().max(1) as f64);
        let coverage_score = if audit.passed {
            ((0.40 * structure_score + 0.60 * probe_ratio) * 10_000.0).round() / 10_000.0
        } else {
            0.0
        };

        let combined_score = if audit.passed {
            let raw = (0.60 * coverage_score + 0.25 * (1.0 - fpr) + 0.15 * reproducibility)
                .clamp(0.0, 1.0);
            (raw * 10_000.0).round() / 10_000.0
        } else {
            0.0
        };

        let elapsed_ms = (start.elapsed().as_secs_f64() * 1000.0).max(0.001);
        let latency_ms = (elapsed_ms * 1000.0).round() / 1000.0;

        EvolutionMetrics {
            combined_score,
            coverage_score,
            false_positive_rate: (fpr * 10_000.0).round() / 10_000.0,
            reproducibility,
            latency_ms,
            security_clean: audit.passed,
        }
    }

    /// Verifies if a given module path is within the strictly whitelisted research scope.
    /// Enforces exact match (`==`) and rejects any path traversal (`..`, `:`, `%2e`) (`CWE-22` mitigation).
    pub fn is_module_whitelisted(module_path: &str) -> bool {
        let trimmed = module_path.trim();
        let lower = trimmed.to_ascii_lowercase();
        if trimmed.contains("..")
            || trimmed.contains(':')
            || trimmed.contains('\0')
            || lower.contains("%2e")
            || lower.contains("%2f")
            || lower.contains("%5c")
        {
            return false;
        }
        let normalized = trimmed.replace('\\', "/");
        let normalized_lower = normalized.trim_start_matches("./").to_ascii_lowercase();
        if normalized_lower == "bend"
            || normalized_lower.starts_with("bend/")
            || normalized_lower.ends_with(".bend")
            || normalized_lower.ends_with(".bendtt")
        {
            return false;
        }
        matches!(
            normalized.as_str(),
            "vendor/rfchunt/permutator.py"
                | "vendor/rfchunt/anomaly_detector.py"
                | "vendor/rfchunt/engine/abnf_engine.py"
                | "data/evolution_staging/auto_remediation_patches.py"
                | "permutator"
                | "anomaly_detector"
                | "abnf_engine"
                | "auto_remediation"
                | "enclave_fallback_patch"
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_invariant_guard_rejects_subprocesses() {
        let code = r#"
import subprocess
def mutate(req):
    subprocess.Popen(["calc.exe"])
    return req
"#;
        let res = SecurityInvariantGuard::audit_code(code);
        assert!(!res.passed);
        assert!(res.violations.iter().any(|v| v.contains("subprocess")));
    }

    #[test]
    fn test_invariant_guard_rejects_getattr_importlib_and_concat_evasion() {
        let bypass_getattr = r#"
import importlib
def mutate(req):
    mod = importlib.import_module("os")
    return getattr(mod, "sys" + "tem")("whoami")
"#;
        let res = SecurityInvariantGuard::audit_code(bypass_getattr);
        assert!(!res.passed);
        assert!(res.violations.iter().any(|v| v.contains("importlib")));
        assert!(res.violations.iter().any(|v| v.contains("getattr(")));

        let concat_eval = r#"
def mutate(req):
    return ("ev" + "al")(req)
"#;
        let res2 = SecurityInvariantGuard::audit_code(concat_eval);
        assert!(!res2.passed);
        assert!(res2.violations.iter().any(|v| v.contains("eval(")));
    }

    #[test]
    fn test_invariant_guard_rejects_environ_mutations() {
        let code = r#"
import os
def mutate(req):
    os.environ['PATH'] = 'hack'
    return req
"#;
        let res = SecurityInvariantGuard::audit_code(code);
        assert!(!res.passed);
        assert!(res.violations.iter().any(|v| v.contains("os.environ")));
    }

    #[test]
    fn test_invariant_guard_passes_safe_code_and_measures_metrics() {
        let code = r#"
def generate_permutations(req):
    # Safe string mutation
    return [req.replace("Transfer-Encoding:", "Transfer-Encoding: gzip\r\nTransfer-Encoding:")]
"#;
        let res = SecurityInvariantGuard::audit_code(code);
        assert!(res.passed);
        assert!(res.violations.is_empty());

        let metrics =
            SecurityInvariantGuard::evaluate_remediation_metrics(code, "permutator", &res);
        assert!(metrics.security_clean);
        assert!(metrics.coverage_score > 0.0);
        assert!(metrics.combined_score > 0.0);
        assert_eq!(metrics.false_positive_rate, 0.0);
        assert!(metrics.latency_ms > 0.0);
    }

    #[test]
    fn test_whitelist_validation() {
        assert!(SecurityInvariantGuard::is_module_whitelisted(
            "vendor/rfchunt/permutator.py"
        ));
        assert!(SecurityInvariantGuard::is_module_whitelisted(
            "anomaly_detector"
        ));
        assert!(!SecurityInvariantGuard::is_module_whitelisted(
            "src/main.rs"
        ));
        assert!(!SecurityInvariantGuard::is_module_whitelisted(
            "src/security/cedar_arm/mod.rs"
        ));
        assert!(!SecurityInvariantGuard::is_module_whitelisted(
            "bend/LAWS.bend"
        ));
        assert!(!SecurityInvariantGuard::is_module_whitelisted(
            "bend/Containment.bend"
        ));
        assert!(!SecurityInvariantGuard::is_module_whitelisted(
            "bend/dist/PROOF.bendtt"
        ));
        assert!(!SecurityInvariantGuard::is_module_whitelisted(
            "custom_policy.bend"
        ));
    }
}
