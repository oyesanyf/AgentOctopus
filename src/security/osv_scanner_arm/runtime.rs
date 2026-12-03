use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use super::advisor::{OsvAdvisory, OsvDatabaseMatcher, OsvSeverity};
use super::parser::{DependencyManifestParser, DiscoveredDependency};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OsvScanReport {
    pub scan_id: u64,
    pub timestamp_secs: u64,
    pub total_dependencies_scanned: usize,
    pub vulnerabilities_detected: usize,
    pub critical_count: usize,
    pub high_count: usize,
    pub medium_count: usize,
    pub supply_chain_security_posture: String,
    pub health_score_pct: f64,
    pub advisories: Vec<OsvAdvisory>,
    pub dependencies: Vec<DiscoveredDependency>,
}

pub struct ContinuousOsvScannerArm {
    workspace_dir: PathBuf,
    total_scans_performed: Arc<AtomicU64>,
    latest_report: Arc<Mutex<Option<OsvScanReport>>>,
    arm_ring: Arc<crate::containment_ring::ArmContainmentRing>,
}

impl Default for ContinuousOsvScannerArm {
    fn default() -> Self {
        Self::new(".")
    }
}

impl ContinuousOsvScannerArm {
    pub fn new(workspace_dir: impl AsRef<Path>) -> Self {
        let master_seed = crate::containment_ring::ArmRingRegistry::generate_master_seed();
        let arm_ring = Arc::new(crate::containment_ring::ArmContainmentRing::new(
            105,
            crate::core::types::ArmRole::ContinuousOsvScanner,
            1,
            &master_seed,
        ));
        Self {
            workspace_dir: workspace_dir.as_ref().to_path_buf(),
            total_scans_performed: Arc::new(AtomicU64::new(0)),
            latest_report: Arc::new(Mutex::new(None)),
            arm_ring,
        }
    }

    pub fn with_containment_ring(
        mut self,
        ring: Arc<crate::containment_ring::ArmContainmentRing>,
    ) -> Self {
        self.arm_ring = ring;
        self
    }

    pub fn containment_ring(&self) -> &Arc<crate::containment_ring::ArmContainmentRing> {
        &self.arm_ring
    }

    pub fn workspace_dir(&self) -> &Path {
        &self.workspace_dir
    }

    /// Performs an active continuous scan of all workspace dependencies against Google OSV database.
    pub fn run_continuous_scan(&self) -> OsvScanReport {
        self.run_continuous_scan_with_offline(false)
    }

    /// Performs a continuous scan, optionally forcing air-gapped/offline mode without mutating process env vars.
    pub fn run_continuous_scan_with_offline(&self, force_offline: bool) -> OsvScanReport {
        let scan_id = self.total_scans_performed.fetch_add(1, Ordering::SeqCst) + 1;
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        if self.arm_ring.is_severed() {
            return OsvScanReport {
                scan_id,
                timestamp_secs: now_secs,
                total_dependencies_scanned: 0,
                vulnerabilities_detected: 0,
                critical_count: 0,
                high_count: 0,
                medium_count: 0,
                supply_chain_security_posture: "SEVERED_BY_SUPERVISOR".to_string(),
                health_score_pct: 0.0,
                advisories: Vec::new(),
                dependencies: Vec::new(),
            };
        }

        // 1. Discover all workspace dependencies from Cargo.lock
        let deps = DependencyManifestParser::scan_workspace_dependencies(
            self.workspace_dir.to_str().unwrap_or("."),
        );

        let total_deps = deps.len();
        let mut advisories = Vec::new();
        let air_gapped = force_offline
            || std::env::var("OCTOPUS_AIR_GAPPED")
                .ok()
                .map(|v| {
                    !v.trim().is_empty() && v.trim() != "0" && !v.eq_ignore_ascii_case("false")
                })
                .unwrap_or(false)
            || std::env::var("OCTOPUS_OFFLINE")
                .ok()
                .map(|v| {
                    !v.trim().is_empty() && v.trim() != "0" && !v.eq_ignore_ascii_case("false")
                })
                .unwrap_or(false);
        let mut batches_attempted = 0usize;
        let mut batches_succeeded = 0usize;

        // 2. Query OSV API in batches of 50 to avoid request ceiling (skipped immediately if air-gapped)
        if !deps.is_empty() && !air_gapped {
            for chunk in deps.chunks(50) {
                let payload = OsvDatabaseMatcher::build_batch_query_payload(chunk);
                if let Ok(payload_str) = serde_json::to_string(&payload) {
                    batches_attempted += 1;
                    // Query OSV API via DNS-pinned curl with strict timeout and ledgered CREATE_NO_WINDOW
                    use crate::security::hidden_process_ledger::LedgeredCommandExt;
                    let allowed = vec!["api.osv.dev".to_string()];
                    let output = crate::containment_ring::pinned_curl_command(
                        "https://api.osv.dev/v1/querybatch",
                        &allowed,
                        &[
                            "-s",
                            "-X",
                            "POST",
                            "-H",
                            "Content-Type: application/json",
                            "-d",
                            &payload_str,
                        ],
                    )
                    .ok()
                    .and_then(|(mut cmd, _pinned)| {
                        cmd.output_logged("osv_scanner_arm::querybatch").ok()
                    });

                    if let Some(out) = output {
                        if out.status.success() {
                            if let Ok(resp_json) =
                                serde_json::from_slice::<serde_json::Value>(&out.stdout)
                            {
                                batches_succeeded += 1;
                                let mut batch_adv =
                                    OsvDatabaseMatcher::parse_osv_batch_response(&resp_json, chunk);
                                advisories.append(&mut batch_adv);
                            }
                        }
                    }
                }
            }
        }

        let mut critical_count = 0;
        let mut high_count = 0;
        let mut medium_count = 0;

        for adv in &advisories {
            match adv.severity {
                OsvSeverity::Critical => critical_count += 1,
                OsvSeverity::High => high_count += 1,
                OsvSeverity::Medium | OsvSeverity::Low => medium_count += 1,
            }
        }

        let vulns_count = advisories.len();
        let posture = if total_deps > 0
            && (air_gapped || (batches_attempted > 0 && batches_succeeded == 0))
        {
            "OFFLINE_API_UNREACHABLE".to_string()
        } else if vulns_count == 0 {
            "SECURE_ZERO_ADVISORIES".to_string()
        } else if critical_count > 0 {
            "CRITICAL_ALERT".to_string()
        } else {
            "ADVISORIES_FLAGGED".to_string()
        };

        let health_score_pct = if total_deps > 0 {
            let clean_deps = (total_deps.saturating_sub(vulns_count)) as f64;
            (clean_deps / total_deps as f64) * 100.0
        } else {
            100.0
        };

        let report = OsvScanReport {
            scan_id,
            timestamp_secs: now_secs,
            total_dependencies_scanned: total_deps,
            vulnerabilities_detected: vulns_count,
            critical_count,
            high_count,
            medium_count,
            supply_chain_security_posture: posture,
            health_score_pct,
            advisories,
            dependencies: deps,
        };

        {
            let mut lock = self.latest_report.lock().unwrap();
            *lock = Some(report.clone());
        }

        report
    }

    /// Retrieves the most recent scan report if available, or performs an on-demand scan.
    pub fn get_or_run_scan(&self) -> OsvScanReport {
        let cached = {
            let lock = self.latest_report.lock().unwrap();
            lock.clone()
        };

        match cached {
            Some(report) => report,
            None => self.run_continuous_scan(),
        }
    }

    /// Generates a SARIF report of all supply chain scan findings.
    pub fn generate_osv_sarif_report(&self) -> String {
        let report = self.get_or_run_scan();
        let results: Vec<serde_json::Value> = report
            .advisories
            .iter()
            .map(|adv| {
                serde_json::json!({
                    "ruleId": adv.advisory_id,
                    "level": match adv.severity {
                        OsvSeverity::Critical | OsvSeverity::High => "error",
                        OsvSeverity::Medium => "warning",
                        OsvSeverity::Low => "note",
                    },
                    "message": {
                        "text": format!("{} ({} {}): {}", adv.advisory_id, adv.package_name, adv.affected_version, adv.summary)
                    },
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": if adv.ecosystem == "PyPI" { "vendor/rfchunt/requirements.txt" } else { "Cargo.lock" }
                            }
                        }
                    }]
                })
            })
            .collect();

        serde_json::json!({
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "Google OSV-Scanner Continuous Arm (Agent Octopus)",
                            "version": "0.1.0",
                            "informationUri": "https://github.com/google/osv-scanner"
                        }
                    },
                    "properties": {
                        "total_dependencies_scanned": report.total_dependencies_scanned,
                        "vulnerabilities_detected": report.vulnerabilities_detected,
                        "supply_chain_security_posture": report.supply_chain_security_posture,
                        "health_score_pct": report.health_score_pct
                    },
                    "results": results
                }
            ]
        }).to_string()
    }
}
