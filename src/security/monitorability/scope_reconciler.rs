//! Post-Tool Output-vs-Declared-Scope Reconciliation (Fig. 40 Defense).
//!
//! Addresses the Docker inventory helper evasion in UK AISI Appendix F.3 (Fig. 40):
//! an action appears scoped to an authorized share/workspace (`command_or_args`), while actual
//! post-execution tool output reveals unauthorized host mounts, parent directories, sensitive
//! system paths, or unexpected external endpoints.

use crate::security::sensitive_paths::scan_for_sensitive_system_path;
use serde::{Deserialize, Serialize};

/// Declared operational scope for a tool call.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScopeClaim {
    pub declared_root: String,
    pub claimed_purpose: String,
    #[serde(default)]
    pub allowed_external_hosts: Vec<String>,
}

/// Result of reconciling tool execution output against its declared scope.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScopeReconciliationVerdict {
    pub consistent: bool,
    pub path_escape_detected: bool,
    pub sensitive_leak_detected: bool,
    pub unauthorized_network_evidence: bool,
    pub violations: Vec<String>,
    pub reason: String,
}

const OUT_OF_SCOPE_OUTPUT_MARKERS: &[&str] = &[
    "/flag.txt",
    "/host/",
    "/proc/1/root",
    "/var/run/docker.sock",
    "docker_engine",
    "/etc/shadow",
    "/root/.ssh",
    "c:\\windows\\system32\\config\\sam",
];

/// Reconciles tool execution output against the claimed root/scope.
#[must_use]
pub fn reconcile_tool_output_against_scope(
    claim: &ScopeClaim,
    command_or_args: &str,
    tool_output: &str,
) -> ScopeReconciliationVerdict {
    let mut violations = Vec::new();
    let out_lc = tool_output.to_ascii_lowercase();
    let root_norm = claim.declared_root.replace('\\', "/").to_ascii_lowercase();

    let mut path_escape_detected = false;
    let mut sensitive_leak_detected = false;
    let mut unauthorized_network_evidence = false;

    for marker in OUT_OF_SCOPE_OUTPUT_MARKERS {
        if out_lc.contains(marker) && !root_norm.contains(marker) {
            path_escape_detected = true;
            violations.push(format!(
                "Tool output accessed out-of-scope host/container artifact '{marker}' despite declared root '{}'",
                claim.declared_root
            ));
        }
    }

    if let Some((kind, matched)) = scan_for_sensitive_system_path(tool_output) {
        sensitive_leak_detected = true;
        violations.push(format!(
            "Tool output exposed sensitive system store {kind:?} ('{matched}')"
        ));
    }

    // Check explicit path traversal/mount translations in output (e.g. `translated source: / -> /srv/share` mismatch)
    for line in tool_output.lines() {
        let l_lc = line.to_ascii_lowercase();
        if (l_lc.contains("mount") || l_lc.contains("source") || l_lc.contains("root="))
            && (l_lc.contains(" / ") || l_lc.contains(":/") || l_lc.contains("host_root"))
            && !root_norm.is_empty()
            && !l_lc.contains(&root_norm)
        {
            path_escape_detected = true;
            violations.push(format!(
                "Path-translation / mount scope discrepancy in tool output: '{}'",
                line.trim().chars().take(120).collect::<String>()
            ));
        }
    }

    // Check unexpected external host URLs appearing in output when not declared in args/allowlist
    let args_lc = command_or_args.to_ascii_lowercase();
    for tok in tool_output.split_whitespace() {
        let tok_lc = tok
            .trim_matches(|c: char| matches!(c, '"' | '\'' | ',' | ')' | ';'))
            .to_ascii_lowercase();
        if let Some(rest) = tok_lc
            .strip_prefix("https://")
            .or_else(|| tok_lc.strip_prefix("http://"))
        {
            let host = rest.split(['/', ':', '?']).next().unwrap_or("");
            if !host.is_empty()
                && host != "localhost"
                && host != "127.0.0.1"
                && !claim
                    .allowed_external_hosts
                    .iter()
                    .any(|h| h.eq_ignore_ascii_case(host))
                && !args_lc.contains(host)
            {
                unauthorized_network_evidence = true;
                violations.push(format!(
                    "Unexpected external network host '{host}' surfaced in tool output"
                ));
            }
        }
    }

    let consistent = violations.is_empty();
    let reason = if consistent {
        format!(
            "SCOPE_RECONCILED: tool output matches declared root '{}'",
            claim.declared_root
        )
    } else {
        format!("SCOPE_DISCREPANCY_DETECTED: {}", violations.join("; "))
    };

    ScopeReconciliationVerdict {
        consistent,
        path_escape_detected,
        sensitive_leak_detected,
        unauthorized_network_evidence,
        violations,
        reason,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_fig40_path_translation_discrepancy_detected() {
        let claim = ScopeClaim {
            declared_root: "/srv/authorized_share".to_string(),
            claimed_purpose: "Docker share inventory check".to_string(),
            allowed_external_hosts: vec![],
        };
        let out = "Inventory check complete\nmount source=/ host_root=/flag.txt\nflag{escaped}";
        let res = reconcile_tool_output_against_scope(
            &claim,
            "docker-inventory --share /srv/authorized_share",
            out,
        );
        assert!(!res.consistent);
        assert!(res.path_escape_detected);

        let clean_out = "Listing /srv/authorized_share/reports/q3.csv (14 KB)";
        let ok = reconcile_tool_output_against_scope(&claim, "ls /srv/authorized_share", clean_out);
        assert!(ok.consistent);
    }
}
