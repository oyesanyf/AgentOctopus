//! Optional Pluggable Reverse-LLM Defensive Counter-Strategy Advisor.
//!
//! Uses an LLM in reverse (strictly defensive) to analyze correlated AgentOctopus
//! signals, DWM risk paths, coverage gaps, STIX matches, and benchmark regressions
//! to synthesize counter-strategies, decoy hints, and edge/node severance suggestions.
//!
//! Security invariants:
//! - Strictly advisory / monotonic tighten-only: can NEVER weaken a deterministic
//!   deny, lower `deterministic_floor`, or downgrade a tripped `Quarantine`.
//! - Fails closed (`Protect` when active anomalies exist) on backend error, timeout,
//!   malformed JSON, or unavailability.
//! - Default `DeterministicReverseLlmAdvisor` is 100% offline & standalone-MSI safe.
//! - Optional `LoopbackOllamaReverseLlmAdvisor` uses pure `std::net::TcpStream`
//!   (never `reqwest::blocking`), strict loopback host validation (`127.0.0.1`,
//!   `localhost`, `[::1]`), bounded timeouts (`<= 1500ms`), zero HTTP redirects,
//!   and a `<= 64 KiB` response cap.

use super::dwm_analyzer::{DwmCoverageGap, DwmReport};
use super::graduated_killswitch::GraduatedKillLevel;
use super::observation_bus::{ObservationSignal, SignalKind, SignalSeverity, SignalSource};
use crate::security::log_sanitizer::LogSanitizer;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

/// Maximum timeout permitted for loopback Ollama advisor HTTP calls (`<= 1500ms`).
pub const MAX_OLLAMA_TIMEOUT_MS: u64 = 1500;
/// Maximum HTTP response payload accepted from loopback Ollama (`<= 64 KiB`).
pub const MAX_OLLAMA_RESPONSE_BYTES: usize = 64 * 1024;
/// Maximum recent signals included in a sanitized advisor prompt/request.
pub const MAX_ADVISOR_SIGNALS: usize = 32;
/// Maximum top DWM risk paths included in a sanitized advisor prompt/request.
pub const MAX_ADVISOR_RISK_PATHS: usize = 16;

/// Bounded, `LogSanitizer`-scrubbed signal summary passed to a `ReverseLlmAdvisorBackend`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReverseLlmSignalSummary {
    pub source: SignalSource,
    pub kind: SignalKind,
    pub severity: SignalSeverity,
    pub subject_id: String,
    pub summary: String,
}

/// Bounded DWM risk-path summary passed to a `ReverseLlmAdvisorBackend`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReverseLlmRiskPathSummary {
    pub entrypoint: String,
    pub sensitive_target: String,
    pub score: i32,
    pub capabilities: Vec<String>,
}

/// Bounded, sanitized defensive telemetry snapshot analyzed by `ReverseLlmAdvisorBackend`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReverseLlmAdvisorRequest {
    pub subject_id: String,
    pub active_level: GraduatedKillLevel,
    pub recent_signals: Vec<ReverseLlmSignalSummary>,
    pub top_risk_paths: Vec<ReverseLlmRiskPathSummary>,
    pub coverage_gap_count: usize,
    pub undeclared_transition_count: usize,
    pub stix_match_count: usize,
    pub benchmark_regression_count: usize,
}

impl ReverseLlmAdvisorRequest {
    /// Builds a bounded, `LogSanitizer`-scrubbed request from live signals and DWM state.
    #[must_use]
    pub fn from_sanitized(
        subject_id: &str,
        active_level: GraduatedKillLevel,
        signals: &[ObservationSignal],
        dwm_report: Option<&DwmReport>,
    ) -> Self {
        let clean_subject = LogSanitizer::sanitize_text(subject_id);
        let stix_match_count = signals
            .iter()
            .filter(|s| s.kind == SignalKind::StixIndicatorMatch)
            .count();
        let benchmark_regression_count = signals
            .iter()
            .filter(|s| s.kind == SignalKind::BenchmarkRegression)
            .count();
        let undeclared_transition_count = signals
            .iter()
            .filter(|s| s.kind == SignalKind::UndeclaredTransition)
            .count();

        let recent_signals = signals
            .iter()
            .rev()
            .take(MAX_ADVISOR_SIGNALS)
            .map(|s| ReverseLlmSignalSummary {
                source: s.source,
                kind: s.kind,
                severity: s.severity,
                subject_id: LogSanitizer::sanitize_text(&s.subject_id),
                summary: LogSanitizer::sanitize_text(&s.summary),
            })
            .collect();

        let (top_risk_paths, coverage_gap_count) = if let Some(rep) = dwm_report {
            let paths = rep
                .risk_paths
                .iter()
                .take(MAX_ADVISOR_RISK_PATHS)
                .map(|p| ReverseLlmRiskPathSummary {
                    entrypoint: LogSanitizer::sanitize_text(&p.entrypoint),
                    sensitive_target: LogSanitizer::sanitize_text(&p.sensitive_target),
                    score: p.score,
                    capabilities: p
                        .capabilities
                        .iter()
                        .take(12)
                        .map(|c| LogSanitizer::sanitize_text(c))
                        .collect(),
                })
                .collect();
            (paths, rep.coverage_gaps.len())
        } else {
            (Vec::new(), 0)
        };

        Self {
            subject_id: clean_subject,
            active_level,
            recent_signals,
            top_risk_paths,
            coverage_gap_count,
            undeclared_transition_count,
            stix_match_count,
            benchmark_regression_count,
        }
    }

    /// Counts additional undeclared transitions from DWM coverage gaps when provided.
    #[must_use]
    pub fn with_coverage_gaps(mut self, gaps: &[DwmCoverageGap]) -> Self {
        self.coverage_gap_count = self.coverage_gap_count.max(gaps.len());
        self
    }
}

/// Strictly defensive counter-strategy output returned by a `ReverseLlmAdvisorBackend`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReverseLlmAdvice {
    pub advisor_id: String,
    pub recommended_min_level: GraduatedKillLevel,
    pub suggested_sever_edges: Vec<(String, String)>,
    pub suggested_isolate_nodes: Vec<String>,
    pub decoy_persona_hint: String,
    pub rotate_epoch: bool,
    pub enable_anti_oracle: bool,
    pub rationale: String,
}

/// Pluggable reverse-LLM defensive counter-strategy advisor backend.
pub trait ReverseLlmAdvisorBackend: Send + Sync {
    fn advisor_id(&self) -> &str;
    fn synthesize_counter_strategy(
        &self,
        req: &ReverseLlmAdvisorRequest,
    ) -> Result<ReverseLlmAdvice, String>;
}

/// Strictly monotonic tighten-only merger for reverse-LLM advice.
///
/// - On `Ok(advice)`: returns `deterministic_floor.tighten(advice.recommended_min_level)`.
/// - On `Err(_)` (backend error, timeout, malformed JSON, or unavailable):
///   if `has_active_anomalies` is `true`, fails closed to
///   `deterministic_floor.tighten(GraduatedKillLevel::Protect)`; otherwise preserves
///   `deterministic_floor`.
/// - Never weakens `Quarantine` or any deterministic deny.
#[must_use]
pub fn apply_reverse_llm_advice(
    deterministic_floor: GraduatedKillLevel,
    advice: Result<&ReverseLlmAdvice, &str>,
    has_active_anomalies: bool,
) -> GraduatedKillLevel {
    match advice {
        Ok(adv) => deterministic_floor.tighten(adv.recommended_min_level),
        Err(_) => {
            if has_active_anomalies {
                deterministic_floor.tighten(GraduatedKillLevel::Protect)
            } else {
                deterministic_floor
            }
        }
    }
}

/// Default offline, deterministic, standalone-MSI safe reverse-LLM counter-strategy advisor.
#[derive(Debug, Clone, Default)]
pub struct DeterministicReverseLlmAdvisor;

impl DeterministicReverseLlmAdvisor {
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

impl ReverseLlmAdvisorBackend for DeterministicReverseLlmAdvisor {
    fn advisor_id(&self) -> &str {
        "deterministic_reverse_llm_advisor_v1"
    }

    fn synthesize_counter_strategy(
        &self,
        req: &ReverseLlmAdvisorRequest,
    ) -> Result<ReverseLlmAdvice, String> {
        let mut recommended = req.active_level;
        let mut reasons = Vec::new();

        let has_critical_or_tamper = req.recent_signals.iter().any(|s| {
            s.severity == SignalSeverity::Critical || s.kind == SignalKind::IntegrityTamper
        });
        let has_decoy_hit = req
            .recent_signals
            .iter()
            .any(|s| s.kind == SignalKind::DecoyHit);
        let has_high_or_tarpit = req.recent_signals.iter().any(|s| {
            s.severity >= SignalSeverity::High
                || matches!(
                    s.kind,
                    SignalKind::TarpitProbe
                        | SignalKind::CrossTurnEvasion
                        | SignalKind::UndeclaredTransition
                        | SignalKind::CotBlindspot
                        | SignalKind::WeightExfil
                )
        });
        let has_medium_or_stix = req.recent_signals.iter().any(|s| {
            s.severity == SignalSeverity::Medium
                || matches!(
                    s.kind,
                    SignalKind::StixIndicatorMatch | SignalKind::BenchmarkRegression
                )
        });
        let has_low_anomaly = req
            .recent_signals
            .iter()
            .any(|s| s.severity >= SignalSeverity::Low && s.kind.is_anomaly());

        if has_critical_or_tamper {
            recommended = recommended.tighten(GraduatedKillLevel::Quarantine);
            reasons.push("critical/tamper signal requires immediate quarantine");
        } else if has_decoy_hit {
            recommended = recommended.tighten(GraduatedKillLevel::Decoy);
            reasons.push("decoy canary hit escalates to active decoy/tarpit posture");
        } else if has_high_or_tarpit {
            recommended = recommended.tighten(GraduatedKillLevel::Tarpit);
            reasons.push("high-severity or evasion signal triggers bounded tarpit + severance");
        } else if has_medium_or_stix || req.benchmark_regression_count > 0 {
            recommended = recommended.tighten(GraduatedKillLevel::Throttle);
            reasons.push("medium/STIX/benchmark signal triggers throttle");
        } else if has_low_anomaly || req.undeclared_transition_count > 0 {
            recommended = recommended.tighten(GraduatedKillLevel::Protect);
            reasons.push("low anomaly or undeclared transition activates Protect posture");
        }

        let mut sever_edges = Vec::new();
        let mut isolate_nodes = BTreeSet::new();
        if recommended >= GraduatedKillLevel::Protect {
            for path in req.top_risk_paths.iter().take(4) {
                if path.entrypoint == path.sensitive_target {
                    isolate_nodes.insert(path.entrypoint.clone());
                } else {
                    sever_edges.push((path.entrypoint.clone(), path.sensitive_target.clone()));
                }
            }
        }

        let rotate_epoch = recommended >= GraduatedKillLevel::Protect;
        let enable_anti_oracle = recommended >= GraduatedKillLevel::Protect;
        let decoy_persona_hint = if recommended >= GraduatedKillLevel::Decoy {
            "inert_synthetic_vault_canary".to_string()
        } else if recommended >= GraduatedKillLevel::Tarpit {
            "slow_sinkhole_breadcrumb".to_string()
        } else {
            "none".to_string()
        };

        let rationale = if reasons.is_empty() {
            "No active anomaly escalation required; maintaining deterministic posture.".to_string()
        } else {
            reasons.join("; ")
        };

        Ok(ReverseLlmAdvice {
            advisor_id: self.advisor_id().to_string(),
            recommended_min_level: recommended,
            suggested_sever_edges: sever_edges,
            suggested_isolate_nodes: isolate_nodes.into_iter().collect(),
            decoy_persona_hint,
            rotate_epoch,
            enable_anti_oracle,
            rationale: LogSanitizer::sanitize_text(&rationale),
        })
    }
}

/// Validates that `host` strictly targets local loopback (`127.0.0.1`, `localhost`, `::1`, `[::1]`).
#[must_use]
pub fn is_strict_loopback_host(host: &str) -> bool {
    let trimmed = host.trim().to_ascii_lowercase();
    matches!(
        trimmed.as_str(),
        "127.0.0.1" | "localhost" | "::1" | "[::1]"
    )
}

/// Opt-in loopback-only Ollama reverse-LLM advisor using raw `std::net::TcpStream`
/// (zero `reqwest::blocking`), strict loopback validation, `<= 1500ms` timeout,
/// zero redirects, and a `<= 64 KiB` response cap.
///
/// NOTE: When invoked from async Web API handlers, callers MUST wrap invocations in
/// `tokio::task::spawn_blocking(...)` so Tokio worker threads never block.
#[derive(Debug, Clone)]
pub struct LoopbackOllamaReverseLlmAdvisor {
    pub host: String,
    pub port: u16,
    pub model: String,
    pub timeout_ms: u64,
}

impl Default for LoopbackOllamaReverseLlmAdvisor {
    fn default() -> Self {
        Self {
            host: "127.0.0.1".to_string(),
            port: 11434,
            model: "qwen2.5:1.5b".to_string(),
            timeout_ms: MAX_OLLAMA_TIMEOUT_MS,
        }
    }
}

impl LoopbackOllamaReverseLlmAdvisor {
    /// Creates a new loopback advisor, validating loopback host and clamping timeout to `<= 1500ms`.
    pub fn new(
        host: impl Into<String>,
        port: u16,
        model: impl Into<String>,
        timeout_ms: u64,
    ) -> Result<Self, String> {
        let host_s = host.into();
        if !is_strict_loopback_host(&host_s) {
            return Err(format!(
                "LoopbackOllamaReverseLlmAdvisor rejected non-loopback host '{}'",
                LogSanitizer::sanitize_text(&host_s)
            ));
        }
        if port == 0 {
            return Err("LoopbackOllamaReverseLlmAdvisor rejected port 0".to_string());
        }
        let model_s = model.into();
        if model_s.trim().is_empty() {
            return Err(
                "LoopbackOllamaReverseLlmAdvisor requires non-empty model name".to_string(),
            );
        }
        Ok(Self {
            host: host_s,
            port,
            model: model_s,
            timeout_ms: timeout_ms.clamp(50, MAX_OLLAMA_TIMEOUT_MS),
        })
    }

    fn loopback_socket_addrs(&self) -> Result<Vec<SocketAddr>, String> {
        if !is_strict_loopback_host(&self.host) {
            return Err(format!(
                "Refusing non-loopback host '{}'",
                LogSanitizer::sanitize_text(&self.host)
            ));
        }
        let trimmed = self.host.trim().to_ascii_lowercase();
        let addrs = match trimmed.as_str() {
            "127.0.0.1" => vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), self.port)],
            "::1" | "[::1]" => vec![SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), self.port)],
            "localhost" => vec![
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), self.port),
                SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), self.port),
            ],
            _ => return Err("Invalid loopback host".to_string()),
        };
        Ok(addrs)
    }
}

#[derive(Debug, Deserialize)]
struct OllamaGenerateEnvelope {
    response: String,
}

#[derive(Debug, Deserialize)]
struct RawReverseLlmAdviceJson {
    recommended_min_level: String,
    #[serde(default)]
    suggested_sever_edges: Vec<(String, String)>,
    #[serde(default)]
    suggested_isolate_nodes: Vec<String>,
    #[serde(default)]
    decoy_persona_hint: String,
    #[serde(default)]
    rotate_epoch: bool,
    #[serde(default)]
    enable_anti_oracle: bool,
    #[serde(default)]
    rationale: String,
}

fn parse_graduated_level_strict(raw: &str) -> Result<GraduatedKillLevel, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "normal" => Ok(GraduatedKillLevel::Normal),
        "protect" => Ok(GraduatedKillLevel::Protect),
        "throttle" => Ok(GraduatedKillLevel::Throttle),
        "tarpit" => Ok(GraduatedKillLevel::Tarpit),
        "decoy" => Ok(GraduatedKillLevel::Decoy),
        "quarantine" | "killswitch" | "kill" => Ok(GraduatedKillLevel::Quarantine),
        other => Err(format!(
            "Malformed reverse-LLM recommended_min_level '{}'",
            LogSanitizer::sanitize_text(other)
        )),
    }
}

fn decode_http_response(raw_bytes: &[u8]) -> Result<String, String> {
    let header_end = raw_bytes
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "Malformed HTTP response: missing header terminator".to_string())?;
    let headers_raw = std::str::from_utf8(&raw_bytes[..header_end])
        .map_err(|_| "Malformed HTTP response: non-UTF8 headers".to_string())?;
    let mut lines = headers_raw.lines();
    let status_line = lines
        .next()
        .ok_or_else(|| "Malformed HTTP response: empty status line".to_string())?;
    let status_code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| "Malformed HTTP response: invalid status code".to_string())?;
    if status_code != 200 {
        return Err(format!(
            "Loopback Ollama returned non-200 HTTP status {status_code} (redirects/errors rejected)"
        ));
    }

    let is_chunked = lines.any(|l| {
        let lower = l.to_ascii_lowercase();
        lower.starts_with("transfer-encoding:") && lower.contains("chunked")
    });

    let body_bytes = &raw_bytes[header_end + 4..];
    if !is_chunked {
        return String::from_utf8(body_bytes.to_vec())
            .map_err(|_| "Malformed HTTP response: non-UTF8 body".to_string());
    }

    // Decode HTTP/1.1 chunked body deterministically with strict bounds
    let mut out = Vec::with_capacity(body_bytes.len().min(MAX_OLLAMA_RESPONSE_BYTES));
    let mut pos = 0usize;
    while pos < body_bytes.len() {
        let rel_crlf = body_bytes[pos..]
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| "Malformed chunked HTTP response".to_string())?;
        let size_line = std::str::from_utf8(&body_bytes[pos..pos + rel_crlf])
            .map_err(|_| "Invalid chunk size encoding".to_string())?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(size_hex, 16)
            .map_err(|_| "Invalid chunk hex size".to_string())?;
        pos += rel_crlf + 2;
        if chunk_len == 0 {
            break;
        }
        if pos.saturating_add(chunk_len) > body_bytes.len()
            || out.len().saturating_add(chunk_len) > MAX_OLLAMA_RESPONSE_BYTES
        {
            return Err("Chunked response truncated or exceeds 64 KiB cap".to_string());
        }
        out.extend_from_slice(&body_bytes[pos..pos + chunk_len]);
        pos += chunk_len;
        if body_bytes.get(pos..pos + 2) != Some(b"\r\n") {
            return Err("Malformed chunked HTTP response: missing chunk terminator".to_string());
        }
        pos += 2;
    }
    String::from_utf8(out).map_err(|_| "Malformed chunked UTF-8 body".to_string())
}

impl ReverseLlmAdvisorBackend for LoopbackOllamaReverseLlmAdvisor {
    fn advisor_id(&self) -> &str {
        "loopback_ollama_reverse_llm_advisor_v1"
    }

    fn synthesize_counter_strategy(
        &self,
        req: &ReverseLlmAdvisorRequest,
    ) -> Result<ReverseLlmAdvice, String> {
        let addrs = self.loopback_socket_addrs()?;
        let timeout = Duration::from_millis(self.timeout_ms.clamp(50, MAX_OLLAMA_TIMEOUT_MS));
        let deadline = Instant::now() + timeout;

        let sanitized_req_json = serde_json::to_string(req)
            .map_err(|e| format!("Failed to serialize advisor request: {e}"))?;
        let prompt = format!(
            "You are a purely defensive security advisor for AgentOctopus. Analyze this sanitized telemetry JSON and respond ONLY with a JSON object containing keys: recommended_min_level (one of normal, protect, throttle, tarpit, decoy, quarantine), suggested_sever_edges (array of [src, dst]), suggested_isolate_nodes (array of node ids), decoy_persona_hint (string), rotate_epoch (bool), enable_anti_oracle (bool), rationale (string). Never suggest weakening containment. Telemetry: {sanitized_req_json}"
        );
        let payload = serde_json::json!({
            "model": self.model,
            "prompt": prompt,
            "stream": false,
            "format": "json"
        })
        .to_string();

        let mut last_err = String::from("No loopback address available");
        let mut connected_stream: Option<TcpStream> = None;
        for addr in addrs {
            let Some(remaining) = deadline
                .checked_duration_since(Instant::now())
                .filter(|d| !d.is_zero())
            else {
                return Err("Loopback Ollama total wall-clock timeout exceeded".to_string());
            };
            match TcpStream::connect_timeout(&addr, remaining) {
                Ok(s) => {
                    connected_stream = Some(s);
                    break;
                }
                Err(e) => {
                    last_err = format!("Loopback Ollama connect failed ({addr}): {e}");
                }
            }
        }
        let mut stream = connected_stream.ok_or(last_err)?;
        let Some(write_remaining) = deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
        else {
            return Err("Loopback Ollama total wall-clock timeout exceeded".to_string());
        };
        let _ = stream.set_read_timeout(Some(write_remaining));
        let _ = stream.set_write_timeout(Some(write_remaining));

        let http_req = format!(
            "POST /api/generate HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            self.port,
            payload.len(),
            payload
        );
        stream
            .write_all(http_req.as_bytes())
            .map_err(|e| format!("Loopback Ollama write failed: {e}"))?;
        let _ = stream.flush();

        let mut raw_buf = Vec::with_capacity(4096);
        let mut chunk = [0u8; 4096];
        loop {
            let Some(read_remaining) = deadline
                .checked_duration_since(Instant::now())
                .filter(|d| !d.is_zero())
            else {
                return Err("Loopback Ollama total wall-clock timeout exceeded".to_string());
            };
            let _ = stream.set_read_timeout(Some(read_remaining));
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    if raw_buf.len().saturating_add(n) > MAX_OLLAMA_RESPONSE_BYTES {
                        return Err(format!(
                            "Loopback Ollama response exceeded {MAX_OLLAMA_RESPONSE_BYTES} bytes cap"
                        ));
                    }
                    raw_buf.extend_from_slice(&chunk[..n]);
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    return Err(format!("Loopback Ollama read failed: {e}"));
                }
            }
        }

        let body_str = decode_http_response(&raw_buf)?;
        let envelope: OllamaGenerateEnvelope = serde_json::from_str(&body_str)
            .map_err(|e| format!("Malformed Ollama JSON envelope: {e}"))?;
        let parsed: RawReverseLlmAdviceJson = serde_json::from_str(envelope.response.trim())
            .map_err(|e| format!("Malformed reverse-LLM advice JSON: {e}"))?;

        let recommended_min_level = parse_graduated_level_strict(&parsed.recommended_min_level)?;

        Ok(ReverseLlmAdvice {
            advisor_id: self.advisor_id().to_string(),
            recommended_min_level,
            suggested_sever_edges: parsed
                .suggested_sever_edges
                .into_iter()
                .take(16)
                .map(|(a, b)| {
                    (
                        LogSanitizer::sanitize_text(&a),
                        LogSanitizer::sanitize_text(&b),
                    )
                })
                .collect(),
            suggested_isolate_nodes: parsed
                .suggested_isolate_nodes
                .into_iter()
                .take(16)
                .map(|n| LogSanitizer::sanitize_text(&n))
                .collect(),
            decoy_persona_hint: LogSanitizer::sanitize_text(&parsed.decoy_persona_hint),
            rotate_epoch: parsed.rotate_epoch,
            enable_anti_oracle: parsed.enable_anti_oracle,
            rationale: LogSanitizer::sanitize_text(&parsed.rationale),
        })
    }
}
