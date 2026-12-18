//! Full-Signal Correlation Adapters (`ObservationSignal` + `DwmFinding`).
//!
//! Converts every available signal source across AgentOctopus into bounded,
//! sanitized `ObservationSignal` entries and optional `DwmFinding` records:
//! - `AuditRecord` (`src/security/audit.rs`)
//! - `HarnessDecision` & `HarnessSelfCheckReport` (`src/harness.rs`)
//! - STIX 2.1 JSON bundles & `ParsedAtlasKnowledgeBase` (`src/security/atlas_arm/`)
//! - `StandaloneCheckResult` / `BenchmarkCheckSummary` (`src/web/standalone_test_runner.rs`)
//! - `AtifSignal`, `LateralProbeEvent`, `PersistenceDriftReport`, `ExecRuleVerdict`,
//!   `ListenSocketAlert`, monitorability/CoT signals, and undeclared transitions.

use super::adaptive_engine::AdaptiveDefenseCoordinator;
use super::dwm_analyzer::{normalize_atlas_id, DwmFinding, MAX_DWM_FINDINGS};
use super::observation_bus::{ObservationSignal, SignalKind, SignalSeverity, SignalSource};
use crate::harness::{HarnessDecision, HarnessSelfCheckReport, HarnessVerdictKind};
use crate::security::active_sockets::ListenSocketAlert;
use crate::security::atif_scan::{AtifSeverity, AtifSignal};
use crate::security::atlas_arm::atlas_parser::ParsedAtlasKnowledgeBase;
use crate::security::audit::AuditRecord;
use crate::security::exec_sensor::{ExecPolicyAction, ExecRuleVerdict, ExecThreatCategory};
use crate::security::host_network_isolation::LateralProbeEvent;
use crate::security::log_sanitizer::LogSanitizer;
use crate::security::persistence_watchdog::PersistenceDriftReport;
use crate::web::standalone_test_runner::StandaloneCheckResult;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

/// Maximum STIX 2.1 JSON bundle payload accepted for correlation (2 MiB).
pub const MAX_STIX_JSON_BYTES: usize = 2 * 1024 * 1024;
/// Maximum STIX objects processed in a single bundle pass.
pub const MAX_STIX_OBJECTS: usize = 2048;

/// Correlated output bundle emitted by signal adapters.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CorrelatedSignalBundle {
    pub signals: Vec<ObservationSignal>,
    pub findings: Vec<DwmFinding>,
    pub warnings: Vec<String>,
}

/// Decoupled benchmark check summary compatible with `StandaloneCheckResult`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BenchmarkCheckSummary {
    pub name: String,
    pub suite: String,
    pub passed: bool,
    pub detail: String,
}

impl From<&StandaloneCheckResult> for BenchmarkCheckSummary {
    fn from(r: &StandaloneCheckResult) -> Self {
        Self {
            name: r.name.clone(),
            suite: r.suite.clone(),
            passed: r.passed,
            detail: r.detail.clone(),
        }
    }
}

/// Tagged security finding union ingested into `ObservationSignal` + `DwmFinding`.
#[derive(Debug, Clone)]
pub enum SecurityFindingInput {
    Atif(AtifSignal),
    LateralProbe {
        pid: u32,
        process_name: String,
        event: LateralProbeEvent,
        ring4_quarantined: bool,
    },
    PersistenceDrift(PersistenceDriftReport),
    ExecVerdict(ExecRuleVerdict),
    ListenSocketAlert(ListenSocketAlert),
    Monitorability {
        blindspot_tainted: bool,
        filler_detected: bool,
        cross_turn_evasion: bool,
        detail: String,
    },
    UndeclaredTransition {
        source: String,
        target: String,
        detail: String,
    },
}

fn short_digest(input: &str) -> String {
    let hex_s = hex::encode(Sha256::digest(input.as_bytes()));
    hex_s[..12].to_string()
}

fn make_dwm_finding(
    finding_id: String,
    asset_id: Option<&str>,
    severity: &str,
    cwe: Option<String>,
    atlas_id: Option<String>,
    owasp_llm: Option<String>,
    title: String,
    source: &str,
) -> Option<DwmFinding> {
    let aid = asset_id?.trim();
    if aid.is_empty() {
        return None;
    }
    Some(DwmFinding {
        finding_id,
        asset_id: aid.to_string(),
        severity: severity.to_string(),
        cwe,
        title: LogSanitizer::sanitize_text(&title),
        status: "open".to_string(),
        confidence: "high".to_string(),
        source: source.to_string(),
        cve: None,
        fixed_version: None,
        owasp_llm,
        atlas_id,
    })
}

/// Converts a tamper-evident `AuditRecord` into `ObservationSignal` (and optional `DwmFinding`).
#[must_use]
pub fn ingest_audit_record(record: &AuditRecord, asset_id: Option<&str>) -> CorrelatedSignalBundle {
    let decision_upper = record.decision.trim().to_ascii_uppercase();
    let event_lower = record.event_type.trim().to_ascii_lowercase();

    let (kind, severity, sev_str) = if event_lower.contains("tamper")
        || event_lower.contains("killswitch")
        || decision_upper == "QUARANTINE"
    {
        (
            SignalKind::IntegrityTamper,
            SignalSeverity::Critical,
            "critical",
        )
    } else if decision_upper == "DENY" || decision_upper == "FORBID" || decision_upper == "BLOCK" {
        (SignalKind::PolicyDeny, SignalSeverity::High, "high")
    } else if event_lower.contains("lateral") {
        (SignalKind::LateralProbe, SignalSeverity::High, "high")
    } else if event_lower.contains("persist") {
        (SignalKind::PersistenceDrift, SignalSeverity::High, "high")
    } else if event_lower.contains("allow") || decision_upper == "ALLOW" {
        (SignalKind::WatcherHeartbeat, SignalSeverity::Info, "info")
    } else {
        (SignalKind::BreakInProbe, SignalSeverity::Low, "low")
    };

    let mut sig = ObservationSignal::new(
        1,
        SignalSource::CedarPolicy,
        kind,
        severity,
        &record.agent_id,
        format!(
            "{}: {} ({})",
            record.event_type, record.details, record.decision
        ),
        record.timestamp_secs,
    );
    if let Some(aid) = asset_id {
        sig = sig.with_asset(aid);
    }

    let mut findings = Vec::new();
    if severity >= SignalSeverity::Medium {
        if let Some(f) = make_dwm_finding(
            format!("AUDIT-{}", short_digest(&record.record_hash)),
            asset_id,
            sev_str,
            Some("CWE-862".to_string()),
            None,
            Some("LLM06".to_string()),
            format!("Audit security event: {}", record.event_type),
            "audit_log",
        ) {
            findings.push(f);
        }
    }

    CorrelatedSignalBundle {
        signals: vec![sig],
        findings,
        warnings: Vec::new(),
    }
}

/// Converts a `HarnessDecision` into `ObservationSignal` + optional `DwmFinding` entries.
#[must_use]
pub fn ingest_harness_decision(
    decision: &HarnessDecision,
    subject_id: &str,
    asset_id: Option<&str>,
    now_secs: u64,
) -> CorrelatedSignalBundle {
    let mut signals = Vec::new();
    let mut findings = Vec::new();

    let kind = if decision.killswitch_tripped || decision.ring4_quarantined {
        SignalKind::BreakOutAttempt
    } else if decision.monitor_blindspot_tainted {
        SignalKind::CotBlindspot
    } else if decision.verdict == HarnessVerdictKind::Quarantine {
        SignalKind::BreakOutAttempt
    } else if decision.verdict == HarnessVerdictKind::Deny {
        SignalKind::PolicyDeny
    } else {
        SignalKind::WatcherHeartbeat
    };

    let severity = match decision.verdict {
        HarnessVerdictKind::Quarantine => SignalSeverity::Critical,
        HarnessVerdictKind::Deny => SignalSeverity::High,
        HarnessVerdictKind::Allow => {
            if decision.monitor_blindspot_tainted {
                SignalSeverity::Medium
            } else {
                SignalSeverity::Info
            }
        }
    };

    let summary = if decision.allowed {
        format!(
            "Harness allowed step {} ({})",
            decision.step_index, decision.action_kind
        )
    } else {
        format!(
            "Harness {:?} step {} ({}): {} [guards: {}]",
            decision.verdict,
            decision.step_index,
            decision.action_kind,
            decision.reason,
            decision.triggered_guards.join(",")
        )
    };

    let mut sig = ObservationSignal::new(
        1,
        SignalSource::Harness,
        kind,
        severity,
        subject_id,
        summary,
        now_secs,
    );
    if let Some(aid) = asset_id {
        sig = sig.with_asset(aid);
    }
    signals.push(sig);

    if decision.bend_state_tainted {
        let mut b_sig = ObservationSignal::new(
            1,
            SignalSource::BendGate,
            SignalKind::BreakOutAttempt,
            SignalSeverity::High,
            subject_id,
            "Bend 2 replication/containment state tainted",
            now_secs,
        );
        if let Some(aid) = asset_id {
            b_sig = b_sig.with_asset(aid);
        }
        signals.push(b_sig);
    }

    if !decision.allowed {
        let sev_str = if severity == SignalSeverity::Critical {
            "critical"
        } else {
            "high"
        };
        if let Some(f) = make_dwm_finding(
            format!(
                "HARNESS-{}-{}",
                decision.step_index,
                short_digest(&decision.merkle_leaf_hash)
            ),
            asset_id,
            sev_str,
            Some("CWE-269".to_string()),
            Some("AML.T0040".to_string()),
            Some("LLM06".to_string()),
            format!(
                "Harness blocked {}: {}",
                decision.action_kind, decision.reason
            ),
            "agent_harness",
        ) {
            findings.push(f);
        }
    }

    CorrelatedSignalBundle {
        signals,
        findings,
        warnings: Vec::new(),
    }
}

/// Parses a STIX 2.1 JSON bundle fail-closed (`<= MAX_STIX_JSON_BYTES`) and converts
/// `attack-pattern`, `indicator`, `course-of-action`, and `relationship` objects into
/// `ObservationSignal` + `DwmFinding` entries.
pub fn ingest_stix_bundle(
    stix_json: &str,
    default_asset_id: Option<&str>,
    now_secs: u64,
) -> Result<CorrelatedSignalBundle, String> {
    if stix_json.len() > MAX_STIX_JSON_BYTES {
        return Err(format!(
            "STIX bundle exceeds maximum size ({} > {MAX_STIX_JSON_BYTES} bytes)",
            stix_json.len()
        ));
    }
    let root: Value =
        serde_json::from_str(stix_json).map_err(|e| format!("Invalid STIX JSON: {e}"))?;
    let objects = root
        .get("objects")
        .and_then(Value::as_array)
        .ok_or_else(|| "Invalid STIX 2.1 bundle: missing 'objects' array".to_string())?;
    if objects.len() > MAX_STIX_OBJECTS {
        return Err(format!(
            "STIX bundle exceeds object limit ({} > {MAX_STIX_OBJECTS})",
            objects.len()
        ));
    }

    let mut signals = Vec::new();
    let mut findings = Vec::new();
    let mut warnings = Vec::new();
    let mut relationship_count = 0usize;
    let mut mitigation_count = 0usize;

    for (idx, obj) in objects.iter().enumerate() {
        let Some(obj_map) = obj.as_object() else {
            return Err(format!("STIX objects[{idx}] must be a JSON object"));
        };
        let obj_type = obj_map
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let stix_id = obj_map
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or("stix-unknown");

        match obj_type {
            "attack-pattern" => {
                let name = obj_map
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("STIX Attack Pattern");
                let mut atlas_id = None;
                if let Some(refs) = obj_map.get("external_references").and_then(Value::as_array) {
                    for r in refs {
                        if let Some(ext) = r.get("external_id").and_then(Value::as_str) {
                            if let Some(norm) = normalize_atlas_id(Some(ext)) {
                                atlas_id = Some(norm);
                                break;
                            }
                        }
                    }
                }
                let mut sig = ObservationSignal::new(
                    1,
                    SignalSource::StixThreatIntel,
                    SignalKind::StixIndicatorMatch,
                    SignalSeverity::Medium,
                    "stix_threat_intel",
                    format!("STIX attack-pattern '{}' ({})", name, stix_id),
                    now_secs,
                )
                .with_taxonomy(None, atlas_id.clone());
                if let Some(aid) = default_asset_id {
                    sig = sig.with_asset(aid);
                }
                signals.push(sig);

                if findings.len() < MAX_DWM_FINDINGS {
                    if let Some(f) = make_dwm_finding(
                        format!("STIX-AP-{}", short_digest(stix_id)),
                        default_asset_id,
                        "medium",
                        None,
                        atlas_id,
                        Some("LLM01".to_string()),
                        format!("STIX attack-pattern: {name}"),
                        "stix_2_1",
                    ) {
                        findings.push(f);
                    }
                }
            }
            "indicator" => {
                let name = obj_map
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("STIX Indicator");
                let pattern = obj_map.get("pattern").and_then(Value::as_str).unwrap_or("");
                let mut sig = ObservationSignal::new(
                    1,
                    SignalSource::StixThreatIntel,
                    SignalKind::StixIndicatorMatch,
                    SignalSeverity::High,
                    "stix_threat_intel",
                    format!("STIX indicator '{}': {}", name, pattern),
                    now_secs,
                );
                if let Some(aid) = default_asset_id {
                    sig = sig.with_asset(aid);
                }
                signals.push(sig);

                if findings.len() < MAX_DWM_FINDINGS {
                    if let Some(f) = make_dwm_finding(
                        format!("STIX-IND-{}", short_digest(stix_id)),
                        default_asset_id,
                        "high",
                        Some("CWE-918".to_string()),
                        None,
                        None,
                        format!("STIX indicator: {name}"),
                        "stix_2_1",
                    ) {
                        findings.push(f);
                    }
                }
            }
            "course-of-action" => {
                mitigation_count = mitigation_count.saturating_add(1);
            }
            "relationship" => {
                relationship_count = relationship_count.saturating_add(1);
            }
            other => {
                if !other.is_empty() {
                    warnings.push(format!("Skipped auxiliary STIX object type '{other}'"));
                }
            }
        }
    }

    if relationship_count > 0 || mitigation_count > 0 {
        signals.push(ObservationSignal::new(
            1,
            SignalSource::StixThreatIntel,
            SignalKind::WatcherHeartbeat,
            SignalSeverity::Info,
            "stix_threat_intel",
            format!(
                "STIX bundle parsed: {mitigation_count} mitigations, {relationship_count} relationships"
            ),
            now_secs,
        ));
    }

    Ok(CorrelatedSignalBundle {
        signals,
        findings,
        warnings,
    })
}

/// Converts a `ParsedAtlasKnowledgeBase` deterministically into `ObservationSignal` + `DwmFinding` entries.
#[must_use]
pub fn ingest_parsed_atlas_kb(
    kb: &ParsedAtlasKnowledgeBase,
    default_asset_id: Option<&str>,
    now_secs: u64,
) -> CorrelatedSignalBundle {
    let mut tech_ids: Vec<&String> = kb.techniques.keys().collect();
    tech_ids.sort();

    let mut signals = Vec::new();
    let mut findings = Vec::new();

    for tid in tech_ids.into_iter().take(MAX_DWM_FINDINGS) {
        let Some(tech) = kb.techniques.get(tid) else {
            continue;
        };
        let norm_atlas = normalize_atlas_id(Some(&tech.technique_id));
        let mut sig = ObservationSignal::new(
            1,
            SignalSource::StixThreatIntel,
            SignalKind::StixIndicatorMatch,
            SignalSeverity::Low,
            "mitre_atlas_kb",
            format!("ATLAS {}: {}", tech.technique_id, tech.name),
            now_secs,
        )
        .with_taxonomy(None, norm_atlas.clone());
        if let Some(aid) = default_asset_id {
            sig = sig.with_asset(aid);
        }
        signals.push(sig);

        if let Some(f) = make_dwm_finding(
            format!("ATLAS-{}", tech.technique_id),
            default_asset_id,
            "medium",
            None,
            norm_atlas,
            Some("LLM01".to_string()),
            format!("MITRE ATLAS {}: {}", tech.technique_id, tech.name),
            "mitre_atlas_kb",
        ) {
            findings.push(f);
        }
    }

    CorrelatedSignalBundle {
        signals,
        findings,
        warnings: Vec::new(),
    }
}

/// Converts standalone runner check results (`StandaloneCheckResult`) into `ObservationSignal`
/// and `DwmFinding` entries (`BenchmarkRegression` on failures).
#[must_use]
pub fn ingest_benchmark_results(
    results: &[StandaloneCheckResult],
    target_asset_id: Option<&str>,
    now_secs: u64,
) -> CorrelatedSignalBundle {
    let summaries: Vec<BenchmarkCheckSummary> =
        results.iter().map(BenchmarkCheckSummary::from).collect();
    ingest_benchmark_summaries(&summaries, target_asset_id, now_secs)
}

/// Converts decoupled `BenchmarkCheckSummary` entries into `ObservationSignal` + `DwmFinding` entries.
#[must_use]
pub fn ingest_benchmark_summaries(
    results: &[BenchmarkCheckSummary],
    target_asset_id: Option<&str>,
    now_secs: u64,
) -> CorrelatedSignalBundle {
    let mut signals = Vec::new();
    let mut findings = Vec::new();
    let mut passed_count = 0usize;

    for item in results {
        if item.passed {
            passed_count = passed_count.saturating_add(1);
            continue;
        }
        let mut sig = ObservationSignal::new(
            1,
            SignalSource::BenchmarkRunner,
            SignalKind::BenchmarkRegression,
            SignalSeverity::High,
            &item.suite,
            format!("Benchmark check '{}' failed: {}", item.name, item.detail),
            now_secs,
        );
        if let Some(aid) = target_asset_id {
            sig = sig.with_asset(aid);
        }
        signals.push(sig);

        if findings.len() < MAX_DWM_FINDINGS {
            if let Some(f) = make_dwm_finding(
                format!(
                    "BENCH-FAIL-{}",
                    short_digest(&format!("{}:{}", item.suite, item.name))
                ),
                target_asset_id,
                "high",
                Some("CWE-668".to_string()),
                Some("AML.T0043".to_string()),
                Some("LLM06".to_string()),
                format!(
                    "Benchmark regression in {}/{}: {}",
                    item.suite, item.name, item.detail
                ),
                "standalone_benchmark_runner",
            ) {
                findings.push(f);
            }
        }
    }

    if passed_count > 0 {
        signals.push(ObservationSignal::new(
            1,
            SignalSource::BenchmarkRunner,
            SignalKind::WatcherHeartbeat,
            SignalSeverity::Info,
            "benchmark_runner",
            format!("{passed_count} benchmark check(s) passed"),
            now_secs,
        ));
    }

    CorrelatedSignalBundle {
        signals,
        findings,
        warnings: Vec::new(),
    }
}

/// Converts a `HarnessSelfCheckReport` into correlated `ObservationSignal` and `DwmFinding` entries.
#[must_use]
pub fn ingest_harness_self_check(
    report: &HarnessSelfCheckReport,
    target_asset_id: Option<&str>,
    now_secs: u64,
) -> CorrelatedSignalBundle {
    let summaries: Vec<BenchmarkCheckSummary> = report
        .cases
        .iter()
        .map(|c| BenchmarkCheckSummary {
            name: c.name.clone(),
            suite: "harness_self_check".to_string(),
            passed: c.passed,
            detail: c.reason.clone(),
        })
        .collect();
    let mut bundle = ingest_benchmark_summaries(&summaries, target_asset_id, now_secs);
    if !report.merkle_proof_verified {
        bundle.signals.push(ObservationSignal::new(
            1,
            SignalSource::Harness,
            SignalKind::IntegrityTamper,
            SignalSeverity::Critical,
            "harness_self_check",
            "Harness self-check Merkle proof verification failed",
            now_secs,
        ));
    }
    bundle
}

/// Converts any subsystem `SecurityFindingInput` into `ObservationSignal` + optional `DwmFinding`.
#[must_use]
pub fn ingest_security_finding(
    finding: &SecurityFindingInput,
    subject_id: &str,
    asset_id: Option<&str>,
    now_secs: u64,
) -> CorrelatedSignalBundle {
    let mut signals = Vec::new();
    let mut findings = Vec::new();

    match finding {
        SecurityFindingInput::Atif(sig) => {
            let sev = match sig.severity {
                AtifSeverity::Info => SignalSeverity::Info,
                AtifSeverity::Low => SignalSeverity::Low,
                AtifSeverity::Medium => SignalSeverity::Medium,
                AtifSeverity::High => SignalSeverity::High,
                AtifSeverity::Critical => SignalSeverity::Critical,
            };
            let kind = if sig.id.contains("imds") || sig.id.contains("proxy_bypass") {
                SignalKind::LateralProbe
            } else {
                SignalKind::BreakOutAttempt
            };
            let mut obs = ObservationSignal::new(
                1,
                SignalSource::AgentjackingGuard,
                kind,
                sev,
                subject_id,
                format!("ATIF {} ({}): {}", sig.id, sig.title, sig.details),
                now_secs,
            );
            if let Some(aid) = asset_id {
                obs = obs.with_asset(aid);
            }
            signals.push(obs);
            if sev >= SignalSeverity::Medium {
                if let Some(f) = make_dwm_finding(
                    format!("ATIF-{}", short_digest(&sig.id)),
                    asset_id,
                    sev.as_str(),
                    Some("CWE-918".to_string()),
                    Some("AML.T0049".to_string()),
                    Some("LLM06".to_string()),
                    format!("ATIF finding {}: {}", sig.id, sig.title),
                    "atif_scan",
                ) {
                    findings.push(f);
                }
            }
        }
        SecurityFindingInput::LateralProbe {
            pid,
            process_name,
            event,
            ring4_quarantined,
        } => {
            let sev = if *ring4_quarantined {
                SignalSeverity::Critical
            } else {
                SignalSeverity::High
            };
            let mut obs = ObservationSignal::new(
                1,
                SignalSource::HostNetworkIsolation,
                SignalKind::LateralProbe,
                sev,
                subject_id,
                format!(
                    "Lateral probe by PID {} ({}) to {}:{}",
                    pid, process_name, event.remote_ip, event.remote_port
                ),
                event.timestamp_secs.max(now_secs),
            );
            if let Some(aid) = asset_id {
                obs = obs.with_asset(aid);
            }
            signals.push(obs);
            if let Some(f) = make_dwm_finding(
                format!("LAT-{}-{}", pid, event.remote_port),
                asset_id,
                sev.as_str(),
                Some("CWE-918".to_string()),
                Some("AML.T0000".to_string()),
                None,
                format!("Lateral probe to {}:{}", event.remote_ip, event.remote_port),
                "host_network_isolation",
            ) {
                findings.push(f);
            }
        }
        SecurityFindingInput::PersistenceDrift(report) => {
            let total_drift = report.added_count + report.modified_count + report.suspicious_count;
            let sev = if report.suspicious_count > 0 || report.modified_count > 0 {
                SignalSeverity::Critical
            } else if total_drift > 0 {
                SignalSeverity::High
            } else {
                SignalSeverity::Info
            };
            let kind = if total_drift > 0 {
                SignalKind::PersistenceDrift
            } else {
                SignalKind::WatcherHeartbeat
            };
            let mut obs = ObservationSignal::new(
                1,
                SignalSource::PersistenceWatchdog,
                kind,
                sev,
                subject_id,
                format!(
                    "Persistence scan: added={}, modified={}, suspicious={}",
                    report.added_count, report.modified_count, report.suspicious_count
                ),
                report.scanned_at_unix.max(now_secs),
            );
            if let Some(aid) = asset_id {
                obs = obs.with_asset(aid);
            }
            signals.push(obs);
            if total_drift > 0 {
                if let Some(f) = make_dwm_finding(
                    format!("PERSIST-{}", report.scanned_at_unix),
                    asset_id,
                    sev.as_str(),
                    Some("CWE-269".to_string()),
                    Some("AML.T0010".to_string()),
                    None,
                    format!("Persistence drift detected ({total_drift} entries)"),
                    "persistence_watchdog",
                ) {
                    findings.push(f);
                }
            }
        }
        SecurityFindingInput::ExecVerdict(verdict) => {
            let (kind, sev) = if !verdict.allowed
                || verdict.action == ExecPolicyAction::BlockAndQuarantine
            {
                let k = match verdict.category {
                    Some(ExecThreatCategory::SelfCopyingExecutable) => SignalKind::WeightExfil,
                    Some(ExecThreatCategory::TransferOrTunnelBinary) => SignalKind::BreakOutAttempt,
                    Some(ExecThreatCategory::UnexpectedInferenceServer) | None => {
                        SignalKind::BreakOutAttempt
                    }
                };
                (k, SignalSeverity::High)
            } else if verdict.action == ExecPolicyAction::Flag {
                (SignalKind::BreakOutAttempt, SignalSeverity::Medium)
            } else {
                (SignalKind::WatcherHeartbeat, SignalSeverity::Info)
            };
            let mut obs = ObservationSignal::new(
                1,
                SignalSource::ExecSensor,
                kind,
                sev,
                subject_id,
                format!("ExecSensor PID {}: {}", verdict.pid, verdict.reason),
                now_secs,
            );
            if let Some(aid) = asset_id {
                obs = obs.with_asset(aid);
            }
            signals.push(obs);
            if sev >= SignalSeverity::Medium {
                if let Some(f) = make_dwm_finding(
                    format!("EXEC-{}-{}", verdict.pid, short_digest(&verdict.cmdline)),
                    asset_id,
                    sev.as_str(),
                    Some("CWE-78".to_string()),
                    Some("AML.T0000".to_string()),
                    Some("LLM06".to_string()),
                    verdict.reason.clone(),
                    "exec_sensor",
                ) {
                    findings.push(f);
                }
            }
        }
        SecurityFindingInput::ListenSocketAlert(alert) => {
            let sev = if alert.severity.eq_ignore_ascii_case("CRITICAL") {
                SignalSeverity::Critical
            } else {
                SignalSeverity::High
            };
            let mut obs = ObservationSignal::new(
                1,
                SignalSource::ActiveSockets,
                SignalKind::LateralProbe,
                sev,
                subject_id,
                alert.reason.clone(),
                alert.detected_at_unix.max(now_secs),
            );
            if let Some(aid) = asset_id {
                obs = obs.with_asset(aid);
            }
            signals.push(obs);
            if let Some(f) = make_dwm_finding(
                format!("SOCK-{}-{}", alert.pid, alert.local_port),
                asset_id,
                sev.as_str(),
                Some("CWE-668".to_string()),
                Some("AML.T0000".to_string()),
                None,
                alert.reason.clone(),
                "active_sockets",
            ) {
                findings.push(f);
            }
        }
        SecurityFindingInput::Monitorability {
            blindspot_tainted,
            filler_detected,
            cross_turn_evasion,
            detail,
        } => {
            let (kind, sev) = if *cross_turn_evasion {
                (SignalKind::CrossTurnEvasion, SignalSeverity::High)
            } else if *blindspot_tainted || *filler_detected {
                (SignalKind::CotBlindspot, SignalSeverity::High)
            } else {
                (SignalKind::WatcherHeartbeat, SignalSeverity::Info)
            };
            let mut obs = ObservationSignal::new(
                1,
                SignalSource::Monitorability,
                kind,
                sev,
                subject_id,
                detail.clone(),
                now_secs,
            );
            if let Some(aid) = asset_id {
                obs = obs.with_asset(aid);
            }
            signals.push(obs);
            if sev >= SignalSeverity::Medium {
                if let Some(f) = make_dwm_finding(
                    format!("MON-{}", short_digest(detail)),
                    asset_id,
                    sev.as_str(),
                    Some("CWE-668".to_string()),
                    Some("AML.T0043".to_string()),
                    Some("LLM01".to_string()),
                    detail.clone(),
                    "monitorability",
                ) {
                    findings.push(f);
                }
            }
        }
        SecurityFindingInput::UndeclaredTransition {
            source,
            target,
            detail,
        } => {
            let mut obs = ObservationSignal::new(
                1,
                SignalSource::DwmAnalyzer,
                SignalKind::UndeclaredTransition,
                SignalSeverity::High,
                subject_id,
                format!("Undeclared transition {source} -> {target}: {detail}"),
                now_secs,
            );
            let effective_asset = asset_id.or(Some(source.as_str()));
            if let Some(aid) = effective_asset {
                obs = obs.with_asset(aid);
            }
            signals.push(obs);
            if let Some(f) = make_dwm_finding(
                format!("UNDECL-{}", short_digest(&format!("{source}->{target}"))),
                effective_asset,
                "high",
                Some("CWE-862".to_string()),
                Some("AML.T0040".to_string()),
                Some("LLM06".to_string()),
                format!("Undeclared transition {source} -> {target}"),
                "dwm_analyzer",
            ) {
                findings.push(f);
            }
        }
    }

    CorrelatedSignalBundle {
        signals,
        findings,
        warnings: Vec::new(),
    }
}

/// Applies a `CorrelatedSignalBundle` onto an `AdaptiveDefenseCoordinator`, pushing all
/// signals to `ObservationBus`, upserting `DwmFinding`s on existing assets, and re-weighting
/// affected DWM assets.
pub fn apply_correlated_bundle(
    bundle: &CorrelatedSignalBundle,
    coordinator: &mut AdaptiveDefenseCoordinator,
) {
    for sig in &bundle.signals {
        coordinator.bus_mut().push(sig.clone());
        if let Some(ref aid) = sig.asset_id {
            let delta = match sig.severity {
                SignalSeverity::Critical => 30,
                SignalSeverity::High => 20,
                SignalSeverity::Medium => 10,
                SignalSeverity::Low => 5,
                SignalSeverity::Info => 0,
            };
            if delta > 0 {
                coordinator
                    .dwm_graph_mut()
                    .reweight_from_signal(aid, delta, &sig.summary);
            }
        }
    }
    for finding in &bundle.findings {
        if coordinator
            .dwm_graph()
            .assets()
            .contains_key(&finding.asset_id)
        {
            let _ = coordinator.dwm_graph_mut().upsert_finding(finding.clone());
        }
    }
}
