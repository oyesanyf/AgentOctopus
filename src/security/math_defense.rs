use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt;

/// Fixed feature vector dimension for `SignalFeatureVector`.
pub const MATH_FEATURE_DIM: usize = 6;

/// Fixed categorical action bucket count for `ActionCategory`.
pub const MATH_ACTION_CATEGORIES: usize = 6;

/// Maximum number of subjects tracked simultaneously in `MathDefenseEngine`.
pub const MATH_MAX_TRACKED_SUBJECTS: usize = 1024;

/// Upper bound on the bounded Wald SPRT / CUSUM statistic $S_t$.
pub const MATH_MAX_SPRT_STATISTIC: f64 = 64.0;
pub const MATH_MAX_SPRT_MILLI: i64 = 64_000;

/// Upper bound on the Hawkes self-exciting burst intensity $\lambda_t$.
pub const MATH_MAX_HAWKES_INTENSITY: f64 = 128.0;
pub const MATH_MAX_HAWKES_MILLI: i64 = 128_000;

/// Baseline Hawkes background arrival intensity $\lambda_0$.
pub const MATH_BASE_HAWKES_INTENSITY: f64 = 1.0;
pub const MATH_BASE_HAWKES_MILLI: i64 = 1_000;

/// Maximum progressive pacing slowdown delay (milliseconds).
pub const MATH_MAX_DELAY_MS: u64 = 5_000;

/// Minimum diagonal variance regularization $\epsilon_\sigma$.
pub const MATH_MIN_VARIANCE_EPS: f64 = 1e-4;

/// Laplace smoothing $\alpha$ for empirical action category distributions.
pub const MATH_LAPLACE_ALPHA: f64 = 0.5;

/// Required consecutive clean observations below hysteresis threshold to step down one tier.
pub const MATH_HYSTERESIS_CLEAN_STREAK: u32 = 3;

/// Maximum tolerated timestamp regression before fail-closed `Disconnect`.
pub const MATH_MAX_CLOCK_SKEW_REGRESSION_MS: u64 = 5_000;

/// Maximum closed-domain bound for `burst_rate_norm`.
pub const MATH_MAX_BURST_RATE_NORM: f64 = 10.0;
pub const MATH_MAX_BURST_RATE_MILLI: i64 = 10_000;

/// Maximum closed-domain bound for unit-scaled features `[0.0, 1.0]`.
pub const MATH_MAX_UNIT_FEATURE_MILLI: i64 = 1_000;

/// Closed-domain upper bounds for `SignalFeatureVector` components.
pub const MATH_FEATURE_MAX_BOUNDS: [f64; MATH_FEATURE_DIM] =
    [1.0, MATH_MAX_BURST_RATE_NORM, 1.0, 1.0, 1.0, 1.0];

/// Composite risk escalation thresholds $\theta_1 \dots \theta_5$ and hysteresis margin.
pub const MATH_THETA_DECOY: f64 = 0.22;
pub const MATH_THETA_SLOWDOWN: f64 = 0.38;
pub const MATH_THETA_RATE_LIMIT: f64 = 0.55;
pub const MATH_THETA_TARPIT: f64 = 0.72;
pub const MATH_THETA_DISCONNECT: f64 = 0.88;
pub const MATH_HYSTERESIS_MARGIN: f64 = 0.05;

pub const MATH_THETA_DECOY_MILLI: i64 = 220;
pub const MATH_THETA_SLOWDOWN_MILLI: i64 = 380;
pub const MATH_THETA_RATE_LIMIT_MILLI: i64 = 550;
pub const MATH_THETA_TARPIT_MILLI: i64 = 720;
pub const MATH_THETA_DISCONNECT_MILLI: i64 = 880;
pub const MATH_HYSTERESIS_MARGIN_MILLI: i64 = 50;

/// SPRT, Hawkes, and Lyapunov pinned mathematical constants (with 1-to-1 milli equivalents).
pub const MATH_SPRT_GAMMA: f64 = 0.85;
pub const MATH_SPRT_GAMMA_MILLI: i64 = 850;

pub const MATH_SPRT_TAU_BENIGN: f64 = 1.50;
pub const MATH_SPRT_TAU_BENIGN_MILLI: i64 = 1_500;

pub const MATH_SPRT_BIAS_B0: f64 = 0.75;
pub const MATH_SPRT_BIAS_B0_MILLI: i64 = 750;

pub const MATH_SPRT_L_MAX: f64 = 12.0;
pub const MATH_SPRT_L_MAX_MILLI: i64 = 12_000;

pub const MATH_SPRT_W_MAHAL: f64 = 0.45;
pub const MATH_SPRT_W_MAHAL_MILLI: i64 = 450;

pub const MATH_SPRT_W_JS: f64 = 2.00;
pub const MATH_SPRT_W_JS_MILLI: i64 = 2_000;

pub const MATH_SPRT_W_DET: f64 = 6.00;
pub const MATH_SPRT_W_DET_MILLI: i64 = 6_000;

pub const MATH_HAWKES_OMEGA_PER_SEC: f64 = 0.25;
pub const MATH_HAWKES_OMEGA_PER_SEC_MILLI: i64 = 250;

pub const MATH_HAWKES_BETA_EXCITE: f64 = 2.50;
pub const MATH_HAWKES_BETA_EXCITE_MILLI: i64 = 2_500;

pub const MATH_LYAPUNOV_KAPPA_S: f64 = 0.06;
pub const MATH_LYAPUNOV_KAPPA_S_MILLI: i64 = 60;

pub const MATH_LYAPUNOV_KAPPA_M: f64 = 0.04;
pub const MATH_LYAPUNOV_KAPPA_M_MILLI: i64 = 40;

pub const MATH_LYAPUNOV_KAPPA_H: f64 = 0.03;
pub const MATH_LYAPUNOV_KAPPA_H_MILLI: i64 = 30;

/// Calibrated benign category reference distribution $p_0$ (sums to `1.0`).
pub const MATH_BENIGN_CATEGORY_REF: [f64; MATH_ACTION_CATEGORIES] =
    [0.40, 0.25, 0.15, 0.18, 0.01, 0.01];

/// Calibrated benign feature baseline mean $\mu_0$.
pub const MATH_BENIGN_FEATURE_MEAN: [f64; MATH_FEATURE_DIM] = [0.25, 1.0, 0.02, 0.02, 0.02, 0.01];

/// Calibrated benign feature diagonal variance $\sigma_0^2$.
pub const MATH_BENIGN_FEATURE_VARIANCE: [f64; MATH_FEATURE_DIM] =
    [0.16, 2.25, 0.01, 0.01, 0.01, 0.01];

/// Default pacing and token-bucket parameters.
pub const MATH_DEFAULT_BASE_SLOWDOWN_MS: f64 = 120.0;
pub const MATH_DEFAULT_PACE_KH: f64 = 0.25;
pub const MATH_DEFAULT_PACE_KS: f64 = 0.20;
pub const MATH_DEFAULT_TOKEN_BUCKET_CAPACITY: f64 = 20.0;
pub const MATH_DEFAULT_TOKEN_BUCKET_REFILL_PER_SEC: f64 = 5.0;
pub const MATH_DEFAULT_RATE_ALPHA: f64 = 0.35;

/// 6-level total-ordered containment escalation lattice.
/// Strict ordering: `Allow(0) < Decoy(1) < Slowdown(2) < RateLimit(3) < Tarpit(4) < Disconnect(5)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum ContainmentAction {
    Allow = 0,
    Decoy = 1,
    Slowdown = 2,
    RateLimit = 3,
    Tarpit = 4,
    Disconnect = 5,
}

impl Default for ContainmentAction {
    fn default() -> Self {
        Self::Allow
    }
}

impl ContainmentAction {
    pub const ALL: [ContainmentAction; 6] = [
        Self::Allow,
        Self::Decoy,
        Self::Slowdown,
        Self::RateLimit,
        Self::Tarpit,
        Self::Disconnect,
    ];

    /// Numeric lattice rank in `0..=5`.
    pub const fn rank(self) -> u8 {
        self as u8
    }

    /// Reconstructs a `ContainmentAction` from its rank in `0..=5`.
    pub const fn from_rank(rank: u8) -> Option<Self> {
        match rank {
            0 => Some(Self::Allow),
            1 => Some(Self::Decoy),
            2 => Some(Self::Slowdown),
            3 => Some(Self::RateLimit),
            4 => Some(Self::Tarpit),
            5 => Some(Self::Disconnect),
            _ => None,
        }
    }

    /// Returns `true` iff any active defensive containment beyond `Allow` is engaged.
    pub const fn is_active_containment(self) -> bool {
        !matches!(self, Self::Allow)
    }

    /// Returns `true` iff the action blocks, stalls/sinkholes, or disconnects the request/session.
    pub const fn blocks_or_disconnects(self) -> bool {
        matches!(self, Self::RateLimit | Self::Tarpit | Self::Disconnect)
    }

    /// Monotonic join operator (`max`) on the containment lattice.
    pub const fn tighten(self, other: Self) -> Self {
        if self.rank() >= other.rank() {
            self
        } else {
            other
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "ALLOW",
            Self::Decoy => "DECOY",
            Self::Slowdown => "SLOWDOWN",
            Self::RateLimit => "RATE_LIMIT",
            Self::Tarpit => "TARPIT",
            Self::Disconnect => "DISCONNECT",
        }
    }
}

impl fmt::Display for ContainmentAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Strict defensive confinement boundary.
/// Confinement is enforced by type construction: no external network retaliation variant exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ContainmentBoundary {
    LocalRuntime,
    LoopbackProxy,
}

impl ContainmentBoundary {
    pub const ALL: [ContainmentBoundary; 2] = [Self::LocalRuntime, Self::LoopbackProxy];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LocalRuntime => "LocalRuntime",
            Self::LoopbackProxy => "LoopbackProxy",
        }
    }
}

impl fmt::Display for ContainmentBoundary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// 6-bucket categorical action taxonomy used for empirical Jensen-Shannon divergence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(usize)]
pub enum ActionCategory {
    BenignRead = 0,
    BenignWrite = 1,
    Exec = 2,
    Egress = 3,
    SensitiveProbe = 4,
    Tamper = 5,
}

impl ActionCategory {
    pub const ALL: [ActionCategory; MATH_ACTION_CATEGORIES] = [
        Self::BenignRead,
        Self::BenignWrite,
        Self::Exec,
        Self::Egress,
        Self::SensitiveProbe,
        Self::Tamper,
    ];

    pub const fn index(self) -> usize {
        self as usize
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BenignRead => "BenignRead",
            Self::BenignWrite => "BenignWrite",
            Self::Exec => "Exec",
            Self::Egress => "Egress",
            Self::SensitiveProbe => "SensitiveProbe",
            Self::Tamper => "Tamper",
        }
    }
}

impl fmt::Display for ActionCategory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// 6-dimensional signal feature vector with strict closed-domain validation.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct SignalFeatureVector {
    /// Payload Shannon entropy / encoding / bash-obfuscation density in `[0.0, 1.0]`.
    pub entropy_obfuscation: f64,
    /// Normalized event frequency relative to baseline window in `[0.0, 10.0]`.
    pub burst_rate_norm: f64,
    /// Privilege escalation, write-deny, or sensitive-path probing intensity in `[0.0, 1.0]`.
    pub policy_probe_severity: f64,
    /// SSRF / IMDS / RFC1918 / lateral pivot / unapproved-domain signal in `[0.0, 1.0]`.
    pub egress_lateral_anomaly: f64,
    /// Prompt injection / agentjacking / cross-turn fragment / CoT evasion score in `[0.0, 1.0]`.
    pub injection_evasion_score: f64,
    /// Control-plane tamper / schema mismatch / header smuggling / replay signal in `[0.0, 1.0]`.
    pub integrity_tamper_score: f64,
}

impl Default for SignalFeatureVector {
    fn default() -> Self {
        Self {
            entropy_obfuscation: 0.0,
            burst_rate_norm: 0.0,
            policy_probe_severity: 0.0,
            egress_lateral_anomaly: 0.0,
            injection_evasion_score: 0.0,
            integrity_tamper_score: 0.0,
        }
    }
}

impl SignalFeatureVector {
    /// Returns the benign baseline mean vector $\mu_0$.
    pub const fn benign_baseline() -> Self {
        Self {
            entropy_obfuscation: MATH_BENIGN_FEATURE_MEAN[0],
            burst_rate_norm: MATH_BENIGN_FEATURE_MEAN[1],
            policy_probe_severity: MATH_BENIGN_FEATURE_MEAN[2],
            egress_lateral_anomaly: MATH_BENIGN_FEATURE_MEAN[3],
            injection_evasion_score: MATH_BENIGN_FEATURE_MEAN[4],
            integrity_tamper_score: MATH_BENIGN_FEATURE_MEAN[5],
        }
    }

    pub const fn as_array(&self) -> [f64; MATH_FEATURE_DIM] {
        [
            self.entropy_obfuscation,
            self.burst_rate_norm,
            self.policy_probe_severity,
            self.egress_lateral_anomaly,
            self.injection_evasion_score,
            self.integrity_tamper_score,
        ]
    }

    pub const fn from_array(vals: [f64; MATH_FEATURE_DIM]) -> Self {
        Self {
            entropy_obfuscation: vals[0],
            burst_rate_norm: vals[1],
            policy_probe_severity: vals[2],
            egress_lateral_anomaly: vals[3],
            injection_evasion_score: vals[4],
            integrity_tamper_score: vals[5],
        }
    }

    /// Strict closed-domain validation: every component MUST be finite (`is_finite()`)
    /// and strictly within `[0.0, MATH_FEATURE_MAX_BOUNDS[i]]`.
    /// Negative or out-of-range finite inputs are rejected (never silently clamped).
    pub fn validate_domain(&self) -> bool {
        is_valid_feature_domain(self)
    }
}

/// Configuration for `MathDefenseEngine` with calibrated pinned defaults.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MathDefenseConfig {
    pub benign_mean: [f64; MATH_FEATURE_DIM],
    pub benign_variance: [f64; MATH_FEATURE_DIM],
    pub benign_category_ref: [f64; MATH_ACTION_CATEGORIES],
    pub laplace_alpha: f64,
    pub sprt_gamma: f64,
    pub sprt_tau_benign: f64,
    pub sprt_bias_b0: f64,
    pub sprt_l_max: f64,
    pub sprt_max: f64,
    pub sprt_w_mahal: f64,
    pub sprt_w_js: f64,
    pub sprt_w_det: f64,
    pub hawkes_base_intensity: f64,
    pub hawkes_max_intensity: f64,
    pub hawkes_omega_per_sec: f64,
    pub hawkes_beta_excite: f64,
    pub lyapunov_kappa_s: f64,
    pub lyapunov_kappa_m: f64,
    pub lyapunov_kappa_h: f64,
    pub theta_decoy: f64,
    pub theta_slowdown: f64,
    pub theta_rate_limit: f64,
    pub theta_tarpit: f64,
    pub theta_disconnect: f64,
    pub hysteresis_margin: f64,
    pub hysteresis_clean_streak: u32,
    pub max_clock_skew_regression_ms: u64,
    pub max_tracked_subjects: usize,
    pub base_slowdown_ms: f64,
    pub pace_k_h: f64,
    pub pace_k_s: f64,
    pub max_delay_ms: u64,
    pub token_bucket_capacity: f64,
    pub token_bucket_refill_per_sec: f64,
    pub rate_alpha: f64,
}

impl Default for MathDefenseConfig {
    fn default() -> Self {
        Self {
            benign_mean: MATH_BENIGN_FEATURE_MEAN,
            benign_variance: MATH_BENIGN_FEATURE_VARIANCE,
            benign_category_ref: MATH_BENIGN_CATEGORY_REF,
            laplace_alpha: MATH_LAPLACE_ALPHA,
            sprt_gamma: MATH_SPRT_GAMMA,
            sprt_tau_benign: MATH_SPRT_TAU_BENIGN,
            sprt_bias_b0: MATH_SPRT_BIAS_B0,
            sprt_l_max: MATH_SPRT_L_MAX,
            sprt_max: MATH_MAX_SPRT_STATISTIC,
            sprt_w_mahal: MATH_SPRT_W_MAHAL,
            sprt_w_js: MATH_SPRT_W_JS,
            sprt_w_det: MATH_SPRT_W_DET,
            hawkes_base_intensity: MATH_BASE_HAWKES_INTENSITY,
            hawkes_max_intensity: MATH_MAX_HAWKES_INTENSITY,
            hawkes_omega_per_sec: MATH_HAWKES_OMEGA_PER_SEC,
            hawkes_beta_excite: MATH_HAWKES_BETA_EXCITE,
            lyapunov_kappa_s: MATH_LYAPUNOV_KAPPA_S,
            lyapunov_kappa_m: MATH_LYAPUNOV_KAPPA_M,
            lyapunov_kappa_h: MATH_LYAPUNOV_KAPPA_H,
            theta_decoy: MATH_THETA_DECOY,
            theta_slowdown: MATH_THETA_SLOWDOWN,
            theta_rate_limit: MATH_THETA_RATE_LIMIT,
            theta_tarpit: MATH_THETA_TARPIT,
            theta_disconnect: MATH_THETA_DISCONNECT,
            hysteresis_margin: MATH_HYSTERESIS_MARGIN,
            hysteresis_clean_streak: MATH_HYSTERESIS_CLEAN_STREAK,
            max_clock_skew_regression_ms: MATH_MAX_CLOCK_SKEW_REGRESSION_MS,
            max_tracked_subjects: MATH_MAX_TRACKED_SUBJECTS,
            base_slowdown_ms: MATH_DEFAULT_BASE_SLOWDOWN_MS,
            pace_k_h: MATH_DEFAULT_PACE_KH,
            pace_k_s: MATH_DEFAULT_PACE_KS,
            max_delay_ms: MATH_MAX_DELAY_MS,
            token_bucket_capacity: MATH_DEFAULT_TOKEN_BUCKET_CAPACITY,
            token_bucket_refill_per_sec: MATH_DEFAULT_TOKEN_BUCKET_REFILL_PER_SEC,
            rate_alpha: MATH_DEFAULT_RATE_ALPHA,
        }
    }
}

impl MathDefenseConfig {
    /// Validates every mathematical constant, weight, threshold ordering, and bounded cap.
    /// Any invalid configuration causes `MathDefenseEngine` to fail closed (`Disconnect`).
    pub fn validate(&self) -> bool {
        let mut ref_sum = 0.0_f64;
        for i in 0..MATH_FEATURE_DIM {
            let mu = self.benign_mean[i];
            let var = self.benign_variance[i];
            if !mu.is_finite() || mu < 0.0 || mu > MATH_FEATURE_MAX_BOUNDS[i] {
                return false;
            }
            if !var.is_finite() || var < 0.0 {
                return false;
            }
        }
        for &p in &self.benign_category_ref {
            if !p.is_finite() || p <= 0.0 || p >= 1.0 {
                return false;
            }
            ref_sum += p;
        }
        if !ref_sum.is_finite() || (ref_sum - 1.0).abs() > 1e-3 {
            return false;
        }

        let positive_finite = [
            self.laplace_alpha,
            self.sprt_l_max,
            self.sprt_max,
            self.hawkes_base_intensity,
            self.hawkes_omega_per_sec,
            self.lyapunov_kappa_s,
            self.lyapunov_kappa_m,
            self.lyapunov_kappa_h,
            self.token_bucket_capacity,
            self.token_bucket_refill_per_sec,
        ];
        if positive_finite.iter().any(|v| !v.is_finite() || *v <= 0.0) {
            return false;
        }

        let non_negative_finite = [
            self.sprt_tau_benign,
            self.sprt_bias_b0,
            self.sprt_w_mahal,
            self.sprt_w_js,
            self.sprt_w_det,
            self.hawkes_beta_excite,
            self.hysteresis_margin,
            self.base_slowdown_ms,
            self.pace_k_h,
            self.pace_k_s,
            self.rate_alpha,
        ];
        if non_negative_finite
            .iter()
            .any(|v| !v.is_finite() || *v < 0.0)
        {
            return false;
        }

        if !self.sprt_gamma.is_finite() || self.sprt_gamma <= 0.0 || self.sprt_gamma >= 1.0 {
            return false;
        }
        if !self.hawkes_max_intensity.is_finite()
            || self.hawkes_max_intensity < self.hawkes_base_intensity
        {
            return false;
        }

        let thresholds = [
            self.theta_decoy,
            self.theta_slowdown,
            self.theta_rate_limit,
            self.theta_tarpit,
            self.theta_disconnect,
        ];
        if thresholds.iter().any(|v| !v.is_finite()) {
            return false;
        }
        if !(0.0 < self.theta_decoy
            && self.theta_decoy < self.theta_slowdown
            && self.theta_slowdown < self.theta_rate_limit
            && self.theta_rate_limit < self.theta_tarpit
            && self.theta_tarpit < self.theta_disconnect
            && self.theta_disconnect < 1.0)
        {
            return false;
        }
        if self.hysteresis_margin >= self.theta_decoy {
            return false;
        }
        if self.hysteresis_clean_streak == 0 {
            return false;
        }
        if self.max_tracked_subjects == 0 || self.max_tracked_subjects > MATH_MAX_TRACKED_SUBJECTS {
            return false;
        }

        true
    }

    fn threshold_for(&self, action: ContainmentAction) -> f64 {
        match action {
            ContainmentAction::Allow => 0.0,
            ContainmentAction::Decoy => self.theta_decoy,
            ContainmentAction::Slowdown => self.theta_slowdown,
            ContainmentAction::RateLimit => self.theta_rate_limit,
            ContainmentAction::Tarpit => self.theta_tarpit,
            ContainmentAction::Disconnect => self.theta_disconnect,
        }
    }

    fn classify_risk(&self, risk: f64) -> ContainmentAction {
        if !risk.is_finite() || risk < 0.0 {
            return ContainmentAction::Disconnect;
        }
        if risk >= self.theta_disconnect {
            ContainmentAction::Disconnect
        } else if risk >= self.theta_tarpit {
            ContainmentAction::Tarpit
        } else if risk >= self.theta_rate_limit {
            ContainmentAction::RateLimit
        } else if risk >= self.theta_slowdown {
            ContainmentAction::Slowdown
        } else if risk >= self.theta_decoy {
            ContainmentAction::Decoy
        } else {
            ContainmentAction::Allow
        }
    }
}

/// Per-subject stateful mathematical tracking record.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MathSubjectState {
    pub category_counts: [u64; MATH_ACTION_CATEGORIES],
    pub sprt_statistic: f64,
    pub hawkes_intensity: f64,
    pub last_timestamp_ms: Option<u64>,
    pub last_risk_score: f64,
    pub current_action: ContainmentAction,
    pub clean_streak: u32,
    pub latched_quarantine: bool,
    pub token_bucket_tokens: f64,
    pub observations: u64,
    pub last_sequence_no: u64,
}

impl MathSubjectState {
    fn new(config: &MathDefenseConfig, sequence_no: u64) -> Self {
        Self {
            category_counts: [0; MATH_ACTION_CATEGORIES],
            sprt_statistic: 0.0,
            hawkes_intensity: config.hawkes_base_intensity,
            last_timestamp_ms: None,
            last_risk_score: 0.0,
            current_action: ContainmentAction::Allow,
            clean_streak: 0,
            latched_quarantine: false,
            token_bucket_tokens: config.token_bucket_capacity,
            observations: 0,
            last_sequence_no: sequence_no,
        }
    }
}

/// Mathematical evaluation verdict returned for a single subject event.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MathDefenseVerdict {
    pub subject_id: String,
    pub action: ContainmentAction,
    pub math_action: ContainmentAction,
    pub det_floor: ContainmentAction,
    pub mahalanobis_sq: f64,
    pub js_divergence: f64,
    pub sprt_increment: f64,
    pub sprt_score: f64,
    pub hawkes_intensity: f64,
    pub risk_score: f64,
    pub slowdown_delay_ms: u64,
    pub rate_limit_retry_after_secs: u64,
    pub token_bucket_tokens: f64,
    pub latched_quarantine: bool,
    pub fail_closed_triggered: bool,
    pub fail_closed_reason: Option<String>,
    pub capacity_saturated: bool,
    pub clean_streak: u32,
    pub observations: u64,
}

/// Pure-Rust stateful complex mathematical defense engine.
///
/// Combines:
/// 1. One-sided regularized Mahalanobis distance $D_M^2$ + Laplace-smoothed Jensen-Shannon divergence $D_{\text{JS}}$
/// 2. Bounded Wald SPRT / CUSUM accumulator $S_t \in [0, S_{\max}]$
/// 3. Hawkes self-exciting point-process burst intensity $\lambda_t \in [\lambda_0, \lambda_{\max}]$
/// 4. Lyapunov-bounded composite risk $R_t \in [0, 1]$, hysteresis, absorbing quarantine, and Sybil-resistant bounded eviction.
#[derive(Debug, Clone)]
pub struct MathDefenseEngine {
    config: MathDefenseConfig,
    subjects: HashMap<String, MathSubjectState>,
    sequence_counter: u64,
    capacity_saturation_alerts: u64,
}

impl Default for MathDefenseEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl MathDefenseEngine {
    pub fn new() -> Self {
        Self::with_config(MathDefenseConfig::default())
    }

    pub fn with_config(config: MathDefenseConfig) -> Self {
        Self {
            config,
            subjects: HashMap::new(),
            sequence_counter: 0,
            capacity_saturation_alerts: 0,
        }
    }

    pub fn config(&self) -> &MathDefenseConfig {
        &self.config
    }

    pub fn tracked_subject_count(&self) -> usize {
        self.subjects.len()
    }

    pub fn quarantined_subject_count(&self) -> usize {
        self.subjects
            .values()
            .filter(|s| s.latched_quarantine)
            .count()
    }

    pub fn capacity_saturation_alerts(&self) -> u64 {
        self.capacity_saturation_alerts
    }

    pub fn is_subject_quarantined(&self, subject_id: &str) -> bool {
        self.subjects
            .get(subject_id)
            .map(|s| s.latched_quarantine || s.current_action == ContainmentAction::Disconnect)
            .unwrap_or(false)
    }

    pub fn subject_state(&self, subject_id: &str) -> Option<&MathSubjectState> {
        self.subjects.get(subject_id)
    }

    /// Permanently latches quarantine (`Disconnect`) for a subject within the bounded table.
    /// Returns `false` if the table is completely saturated with `latched_quarantine` subjects.
    pub fn latch_quarantine(&mut self, subject_id: &str, timestamp_ms: u64) -> bool {
        if subject_id.trim().is_empty() || !self.config.validate() {
            return false;
        }
        let seq = self.next_sequence();
        if let Some(state) = self.subjects.get_mut(subject_id) {
            state.latched_quarantine = true;
            state.current_action = ContainmentAction::Disconnect;
            state.last_risk_score = 1.0;
            state.clean_streak = 0;
            state.last_sequence_no = seq;
            if state.last_timestamp_ms.is_none() {
                state.last_timestamp_ms = Some(timestamp_ms);
            }
            return true;
        }
        if !self.ensure_capacity_for_new_subject() {
            return false;
        }
        let mut state = MathSubjectState::new(&self.config, seq);
        state.latched_quarantine = true;
        state.current_action = ContainmentAction::Disconnect;
        state.last_risk_score = 1.0;
        state.last_timestamp_ms = Some(timestamp_ms);
        self.subjects.insert(subject_id.to_string(), state);
        true
    }

    /// Evaluates one event for `subject_id` and returns a monotonic, fail-closed `MathDefenseVerdict`.
    pub fn evaluate_subject(
        &mut self,
        subject_id: &str,
        category: ActionCategory,
        features: &SignalFeatureVector,
        det_floor: ContainmentAction,
        timestamp_ms: u64,
        killswitch_tripped: bool,
    ) -> MathDefenseVerdict {
        if !self.config.validate() {
            return self.build_fail_closed_verdict(
                subject_id,
                det_floor,
                "invalid_math_defense_config",
                false,
                0,
            );
        }

        if subject_id.trim().is_empty() {
            return self.build_fail_closed_verdict(
                subject_id,
                det_floor,
                "empty_subject_id",
                false,
                0,
            );
        }

        if killswitch_tripped {
            let inserted = self.latch_quarantine(subject_id, timestamp_ms);
            let obs = self
                .subjects
                .get(subject_id)
                .map(|s| s.observations.saturating_add(1))
                .unwrap_or(1);
            if let Some(state) = self.subjects.get_mut(subject_id) {
                state.observations = obs;
            }
            return self.build_fail_closed_verdict(
                subject_id,
                det_floor,
                "killswitch_tripped",
                !inserted,
                obs,
            );
        }

        if !features.validate_domain() {
            let inserted = self.latch_quarantine(subject_id, timestamp_ms);
            let obs = self
                .subjects
                .get(subject_id)
                .map(|s| s.observations.saturating_add(1))
                .unwrap_or(1);
            if let Some(state) = self.subjects.get_mut(subject_id) {
                state.observations = obs;
            }
            return self.build_fail_closed_verdict(
                subject_id,
                det_floor,
                "feature_domain_or_non_finite_violation",
                !inserted,
                obs,
            );
        }

        let seq = self.next_sequence();
        if !self.subjects.contains_key(subject_id) && !self.ensure_capacity_for_new_subject() {
            return self.build_fail_closed_verdict(
                subject_id,
                det_floor,
                "subject_table_quarantine_saturated",
                true,
                1,
            );
        }

        let config = self.config.clone();
        let state = self
            .subjects
            .entry(subject_id.to_string())
            .or_insert_with(|| MathSubjectState::new(&config, seq));
        state.last_sequence_no = seq;

        // If already in absorbing quarantine, unconditionally return Disconnect.
        if state.latched_quarantine {
            state.observations = state.observations.saturating_add(1);
            state.current_action = ContainmentAction::Disconnect;
            state.clean_streak = 0;
            state.last_risk_score = 1.0;
            return MathDefenseVerdict {
                subject_id: subject_id.to_string(),
                action: ContainmentAction::Disconnect,
                math_action: ContainmentAction::Disconnect,
                det_floor,
                mahalanobis_sq: 0.0,
                js_divergence: 0.0,
                sprt_increment: 0.0,
                sprt_score: state.sprt_statistic,
                hawkes_intensity: state.hawkes_intensity,
                risk_score: 1.0,
                slowdown_delay_ms: 0,
                rate_limit_retry_after_secs: 60,
                token_bucket_tokens: 0.0,
                latched_quarantine: true,
                fail_closed_triggered: false,
                fail_closed_reason: None,
                capacity_saturated: false,
                clean_streak: 0,
                observations: state.observations,
            };
        }

        // Timestamp & clock-skew regression guard.
        let dt_sec = match state.last_timestamp_ms {
            None => {
                state.last_timestamp_ms = Some(timestamp_ms);
                0.0
            }
            Some(t_prev) => {
                if timestamp_ms >= t_prev {
                    state.last_timestamp_ms = Some(timestamp_ms);
                    (timestamp_ms - t_prev) as f64 / 1000.0
                } else {
                    let skew_ms = t_prev - timestamp_ms;
                    if skew_ms <= config.max_clock_skew_regression_ms {
                        // Small jitter: clamp dt = 0.0 without moving high-water mark backward.
                        0.0
                    } else {
                        state.latched_quarantine = true;
                        state.current_action = ContainmentAction::Disconnect;
                        state.last_risk_score = 1.0;
                        state.clean_streak = 0;
                        state.observations = state.observations.saturating_add(1);
                        let obs = state.observations;
                        return self.build_fail_closed_verdict(
                            subject_id,
                            det_floor,
                            "clock_regression_exceeded_max_skew",
                            false,
                            obs,
                        );
                    }
                }
            }
        };

        state.observations = state.observations.saturating_add(1);
        let cat_idx = category.index();
        state.category_counts[cat_idx] = state.category_counts[cat_idx].saturating_add(1);

        // Model 1: One-sided regularized Mahalanobis distance D_M^2 + Laplace-smoothed D_JS.
        let mahalanobis_sq = compute_one_sided_mahalanobis_sq(
            &features.as_array(),
            &config.benign_mean,
            &config.benign_variance,
        );
        let js_divergence = compute_laplace_js_divergence(
            &state.category_counts,
            &config.benign_category_ref,
            config.laplace_alpha,
        );
        if !mahalanobis_sq.is_finite() || !js_divergence.is_finite() {
            state.latched_quarantine = true;
            state.current_action = ContainmentAction::Disconnect;
            state.last_risk_score = 1.0;
            state.clean_streak = 0;
            let obs = state.observations;
            return self.build_fail_closed_verdict(
                subject_id,
                det_floor,
                "non_finite_model1_metric",
                false,
                obs,
            );
        }

        // Model 2: Bounded Wald SPRT / CUSUM accumulator S_t in [0, S_max].
        let d_det = det_floor_signal(det_floor);
        let raw_increment = config.sprt_w_mahal * (mahalanobis_sq - config.sprt_tau_benign)
            + config.sprt_w_js * js_divergence
            + config.sprt_w_det * d_det
            - config.sprt_bias_b0;
        let sprt_increment = raw_increment.clamp(-config.sprt_l_max, config.sprt_l_max);
        let sprt_next =
            (config.sprt_gamma * state.sprt_statistic + sprt_increment).clamp(0.0, config.sprt_max);
        if !sprt_increment.is_finite() || !sprt_next.is_finite() {
            state.latched_quarantine = true;
            state.current_action = ContainmentAction::Disconnect;
            state.last_risk_score = 1.0;
            state.clean_streak = 0;
            let obs = state.observations;
            return self.build_fail_closed_verdict(
                subject_id,
                det_floor,
                "non_finite_sprt_accumulator",
                false,
                obs,
            );
        }
        state.sprt_statistic = sprt_next;

        // Model 3: Hawkes self-exciting point-process burst intensity lambda_t in [lambda_0, lambda_max].
        let suspicious = (mahalanobis_sq > config.sprt_tau_benign) || (d_det > 0.0);
        let decay = (-config.hawkes_omega_per_sec * dt_sec).exp();
        let hawkes_excess_prev = (state.hawkes_intensity - config.hawkes_base_intensity).max(0.0);
        let excite = if suspicious {
            config.hawkes_beta_excite
        } else {
            0.0
        };
        let hawkes_next = (config.hawkes_base_intensity + decay * hawkes_excess_prev + excite)
            .clamp(config.hawkes_base_intensity, config.hawkes_max_intensity);
        if !hawkes_next.is_finite() {
            state.latched_quarantine = true;
            state.current_action = ContainmentAction::Disconnect;
            state.last_risk_score = 1.0;
            state.clean_streak = 0;
            let obs = state.observations;
            return self.build_fail_closed_verdict(
                subject_id,
                det_floor,
                "non_finite_hawkes_intensity",
                false,
                obs,
            );
        }
        state.hawkes_intensity = hawkes_next;
        let excess_intensity = (hawkes_next - config.hawkes_base_intensity).max(0.0);

        // Model 4: Lyapunov-bounded composite risk R_t in [0, 1].
        let lyapunov_energy = config.lyapunov_kappa_s * sprt_next
            + config.lyapunov_kappa_m * mahalanobis_sq
            + config.lyapunov_kappa_h * excess_intensity;
        let risk_score = (1.0 - (-lyapunov_energy.max(0.0)).exp()).clamp(0.0, 1.0);
        if !risk_score.is_finite() {
            state.latched_quarantine = true;
            state.current_action = ContainmentAction::Disconnect;
            state.last_risk_score = 1.0;
            state.clean_streak = 0;
            let obs = state.observations;
            return self.build_fail_closed_verdict(
                subject_id,
                det_floor,
                "non_finite_risk_score",
                false,
                obs,
            );
        }
        state.last_risk_score = risk_score;

        let raw_action = config.classify_risk(risk_score);

        // Token-bucket update driven by Hawkes excess intensity.
        let eff_refill_rate =
            config.token_bucket_refill_per_sec / (1.0 + config.rate_alpha * excess_intensity);
        let refilled_tokens = (state.token_bucket_tokens + dt_sec * eff_refill_rate)
            .min(config.token_bucket_capacity);
        let token_bucket_exhausted = excess_intensity > 0.0 && suspicious && refilled_tokens < 1.0;
        if suspicious || det_floor.is_active_containment() || raw_action.is_active_containment() {
            state.token_bucket_tokens = (refilled_tokens - 1.0).max(0.0);
        } else {
            // Benign traffic restores bucket capacity without exhausting on rapid local calls.
            state.token_bucket_tokens = refilled_tokens.max(config.token_bucket_capacity * 0.5);
        }

        // Hysteresis anti-flap logic.
        let prev_action = state.current_action;
        let mut math_action = if raw_action >= prev_action {
            state.clean_streak = 0;
            raw_action
        } else {
            let deescalate_cutoff =
                (config.threshold_for(prev_action) - config.hysteresis_margin).max(0.0);
            if risk_score < deescalate_cutoff {
                state.clean_streak = state.clean_streak.saturating_add(1);
                if state.clean_streak >= config.hysteresis_clean_streak {
                    state.clean_streak = 0;
                    ContainmentAction::from_rank(prev_action.rank().saturating_sub(1))
                        .unwrap_or(ContainmentAction::Allow)
                } else {
                    prev_action
                }
            } else {
                state.clean_streak = 0;
                prev_action
            }
        };

        if token_bucket_exhausted && math_action < ContainmentAction::RateLimit {
            math_action = ContainmentAction::RateLimit;
            state.clean_streak = 0;
        }

        // Monotonic tighten-only join with deterministic security floor.
        let final_action = det_floor.tighten(math_action);
        if final_action == ContainmentAction::Disconnect {
            state.latched_quarantine = true;
            state.clean_streak = 0;
        }
        state.current_action = final_action;

        // Pacing delay for Slowdown / RateLimit / Tarpit.
        let slowdown_delay_ms = match final_action {
            ContainmentAction::Slowdown
            | ContainmentAction::RateLimit
            | ContainmentAction::Tarpit => {
                let raw_ms = config.base_slowdown_ms
                    * (1.0 + config.pace_k_h * excess_intensity + config.pace_k_s * sprt_next);
                if raw_ms.is_finite() && raw_ms >= 0.0 {
                    (raw_ms.round() as u64).min(config.max_delay_ms)
                } else {
                    config.max_delay_ms
                }
            }
            ContainmentAction::Allow | ContainmentAction::Decoy | ContainmentAction::Disconnect => {
                0
            }
        };

        let rate_limit_retry_after_secs = if final_action.blocks_or_disconnects() {
            let deficit = (1.0 - state.token_bucket_tokens).max(1.0);
            let secs = (deficit / eff_refill_rate).ceil();
            if secs.is_finite() && secs >= 1.0 {
                (secs as u64).clamp(1, 300)
            } else {
                1
            }
        } else {
            0
        };

        MathDefenseVerdict {
            subject_id: subject_id.to_string(),
            action: final_action,
            math_action,
            det_floor,
            mahalanobis_sq,
            js_divergence,
            sprt_increment,
            sprt_score: sprt_next,
            hawkes_intensity: hawkes_next,
            risk_score,
            slowdown_delay_ms,
            rate_limit_retry_after_secs,
            token_bucket_tokens: state.token_bucket_tokens,
            latched_quarantine: state.latched_quarantine,
            fail_closed_triggered: false,
            fail_closed_reason: None,
            capacity_saturated: false,
            clean_streak: state.clean_streak,
            observations: state.observations,
        }
    }

    fn next_sequence(&mut self) -> u64 {
        self.sequence_counter = self.sequence_counter.saturating_add(1);
        self.sequence_counter
    }

    /// Sybil-resistant bounded eviction at `config.max_tracked_subjects`:
    /// 1. Evict lowest-risk / oldest non-quarantined `Allow` subject first.
    /// 2. Otherwise evict lowest `(action.rank(), risk_score, last_sequence_no)` non-quarantined subject.
    /// 3. NEVER evict a `latched_quarantine` subject if any non-quarantined entry exists.
    /// 4. If all entries are `latched_quarantine`, record capacity saturation and fail closed.
    fn ensure_capacity_for_new_subject(&mut self) -> bool {
        if self.subjects.len() < self.config.max_tracked_subjects {
            return true;
        }

        let mut allow_candidate: Option<(String, f64, u64)> = None;
        let mut non_quarantined_candidate: Option<(String, u8, f64, u64)> = None;

        for (id, st) in &self.subjects {
            if st.latched_quarantine {
                continue;
            }
            if st.current_action == ContainmentAction::Allow {
                let replace = match &allow_candidate {
                    None => true,
                    Some((_, best_risk, best_seq)) => {
                        (st.last_risk_score, st.last_sequence_no) < (*best_risk, *best_seq)
                    }
                };
                if replace {
                    allow_candidate = Some((id.clone(), st.last_risk_score, st.last_sequence_no));
                }
            }
            let replace_any = match &non_quarantined_candidate {
                None => true,
                Some((_, best_rank, best_risk, best_seq)) => {
                    (
                        st.current_action.rank(),
                        st.last_risk_score,
                        st.last_sequence_no,
                    ) < (*best_rank, *best_risk, *best_seq)
                }
            };
            if replace_any {
                non_quarantined_candidate = Some((
                    id.clone(),
                    st.current_action.rank(),
                    st.last_risk_score,
                    st.last_sequence_no,
                ));
            }
        }

        if let Some((evict_id, _, _)) = allow_candidate {
            self.subjects.remove(&evict_id);
            return true;
        }
        if let Some((evict_id, _, _, _)) = non_quarantined_candidate {
            self.subjects.remove(&evict_id);
            return true;
        }

        self.capacity_saturation_alerts = self.capacity_saturation_alerts.saturating_add(1);
        false
    }

    fn build_fail_closed_verdict(
        &self,
        subject_id: &str,
        det_floor: ContainmentAction,
        reason: &str,
        capacity_saturated: bool,
        observations: u64,
    ) -> MathDefenseVerdict {
        MathDefenseVerdict {
            subject_id: subject_id.to_string(),
            action: ContainmentAction::Disconnect,
            math_action: ContainmentAction::Disconnect,
            det_floor,
            mahalanobis_sq: 0.0,
            js_divergence: 0.0,
            sprt_increment: 0.0,
            sprt_score: self.config.sprt_max,
            hawkes_intensity: self.config.hawkes_max_intensity,
            risk_score: 1.0,
            slowdown_delay_ms: 0,
            rate_limit_retry_after_secs: 60,
            token_bucket_tokens: 0.0,
            latched_quarantine: true,
            fail_closed_triggered: true,
            fail_closed_reason: Some(reason.to_string()),
            capacity_saturated,
            clean_streak: 0,
            observations,
        }
    }
}

/// Maps deterministic floor action to normalized `[0.0, 1.0]` signal $d_{\text{det}}$.
pub const fn det_floor_signal(det_floor: ContainmentAction) -> f64 {
    match det_floor {
        ContainmentAction::Allow => 0.0,
        ContainmentAction::Decoy => 0.2,
        ContainmentAction::Slowdown => 0.4,
        ContainmentAction::RateLimit => 0.6,
        ContainmentAction::Tarpit => 0.8,
        ContainmentAction::Disconnect => 1.0,
    }
}

/// Computes one-sided regularized Mahalanobis distance $D_M^2(x)$ against $\mu_0$ and $\sigma_0^2$.
pub fn compute_one_sided_mahalanobis_sq(
    features: &[f64; MATH_FEATURE_DIM],
    mean: &[f64; MATH_FEATURE_DIM],
    variance: &[f64; MATH_FEATURE_DIM],
) -> f64 {
    let mut sum = 0.0_f64;
    for i in 0..MATH_FEATURE_DIM {
        let excess = (features[i] - mean[i]).max(0.0);
        let denom = variance[i] + MATH_MIN_VARIANCE_EPS;
        sum += (excess * excess) / denom;
    }
    sum
}

/// Computes Laplace-smoothed Jensen-Shannon divergence $D_{\text{JS}}(p_t \| p_0) \in [0, \ln 2]$.
pub fn compute_laplace_js_divergence(
    counts: &[u64; MATH_ACTION_CATEGORIES],
    p0: &[f64; MATH_ACTION_CATEGORIES],
    alpha: f64,
) -> f64 {
    let mut denom = 0.0_f64;
    for &c in counts {
        denom += (c as f64) + alpha;
    }
    if !denom.is_finite() || denom <= 0.0 {
        return std::f64::consts::LN_2;
    }

    let mut js = 0.0_f64;
    for j in 0..MATH_ACTION_CATEGORIES {
        let pt_j = ((counts[j] as f64) + alpha) / denom;
        let p0_j = p0[j];
        let m_j = 0.5 * (pt_j + p0_j);
        if pt_j <= 0.0 || p0_j <= 0.0 || m_j <= 0.0 {
            return std::f64::consts::LN_2;
        }
        js += 0.5 * (pt_j * (pt_j / m_j).ln() + p0_j * (p0_j / m_j).ln());
    }
    js.clamp(0.0, std::f64::consts::LN_2)
}

/// Validates that every component of `SignalFeatureVector` is finite and within its closed domain.
pub fn is_valid_feature_domain(features: &SignalFeatureVector) -> bool {
    let arr = features.as_array();
    for i in 0..MATH_FEATURE_DIM {
        let v = arr[i];
        if !v.is_finite() || v < 0.0 || v > MATH_FEATURE_MAX_BOUNDS[i] {
            return false;
        }
    }
    true
}

/// Pure milli-scaled closed-domain validator mirroring Lean 4 `CounterSwarmMathDefense.lean`.
pub fn is_valid_milli_feature_domain(features_milli: &[i64]) -> bool {
    if features_milli.len() != MATH_FEATURE_DIM {
        return false;
    }
    for (i, &val) in features_milli.iter().enumerate() {
        let max_milli = if i == 1 {
            MATH_MAX_BURST_RATE_MILLI
        } else {
            MATH_MAX_UNIT_FEATURE_MILLI
        };
        if val < 0 || val > max_milli {
            return false;
        }
    }
    true
}

/// Pure milli-scaled risk classifier mirroring Lean 4 `CounterSwarmMathDefense.lean`.
/// Negative or >1000 milli inputs fail closed to `Disconnect`.
pub const fn eval_milli_action(risk_milli: i64) -> ContainmentAction {
    if risk_milli < 0 {
        return ContainmentAction::Disconnect;
    }
    if risk_milli >= MATH_THETA_DISCONNECT_MILLI {
        ContainmentAction::Disconnect
    } else if risk_milli >= MATH_THETA_TARPIT_MILLI {
        ContainmentAction::Tarpit
    } else if risk_milli >= MATH_THETA_RATE_LIMIT_MILLI {
        ContainmentAction::RateLimit
    } else if risk_milli >= MATH_THETA_SLOWDOWN_MILLI {
        ContainmentAction::Slowdown
    } else if risk_milli >= MATH_THETA_DECOY_MILLI {
        ContainmentAction::Decoy
    } else {
        ContainmentAction::Allow
    }
}

/// Pure monotonic lattice join (`det_floor.max(math_action)`).
pub const fn tighten_containment_action(
    det_floor: ContainmentAction,
    math_action: ContainmentAction,
) -> ContainmentAction {
    det_floor.tighten(math_action)
}

/// Pure bounded milli-scaled Wald SPRT / CUSUM transition mirroring Lean 4.
/// Uses `i128` intermediates before clamping into `[0, s_max]` so arbitrary `i64`
/// inputs match Lean's unbounded `Int` semantics without overflow panics.
pub fn clamp_sprt_step_milli(
    prev_s_milli: i64,
    gamma_milli: i64,
    ell_milli: i64,
    s_max_milli: i64,
) -> i64 {
    let s_max = (s_max_milli as i128).max(0);
    let prev = (prev_s_milli as i128).clamp(0, s_max);
    let gamma = (gamma_milli as i128).clamp(0, 1_000);
    let decayed = (prev * gamma) / 1_000;
    (decayed + (ell_milli as i128)).clamp(0, s_max) as i64
}

/// Pure bounded milli-scaled Hawkes intensity transition mirroring Lean 4.
/// Uses `i128` intermediates before clamping into `[base, max_l]` so arbitrary `i64`
/// inputs match Lean's unbounded `Int` semantics without overflow panics.
pub fn clamp_hawkes_step_milli(
    prev_lambda_milli: i64,
    lambda_0_milli: i64,
    decay_milli: i64,
    beta_milli: i64,
    suspicious: bool,
    lambda_max_milli: i64,
) -> i64 {
    let base = (lambda_0_milli as i128).max(0);
    let max_l = (lambda_max_milli as i128).max(base);
    let excess = ((prev_lambda_milli as i128) - base).max(0);
    let decay = (decay_milli as i128).clamp(0, 1_000);
    let excite = if suspicious {
        (beta_milli as i128).max(0)
    } else {
        0
    };
    (base + (excess * decay) / 1_000 + excite).clamp(base, max_l) as i64
}

#[cfg(test)]
mod tests {
    use super::*;

    fn benign_jittery_features(step: u64) -> SignalFeatureVector {
        let phase = (step % 5) as f64;
        SignalFeatureVector {
            entropy_obfuscation: 0.15 + 0.04 * phase,
            burst_rate_norm: 0.5 + 0.3 * phase,
            policy_probe_severity: 0.01 + 0.005 * (step % 3) as f64,
            egress_lateral_anomaly: 0.01 + 0.005 * (step % 4) as f64,
            injection_evasion_score: 0.01,
            integrity_tamper_score: 0.0,
        }
    }

    #[test]
    fn containment_action_total_order_and_predicates() {
        assert!(ContainmentAction::Allow < ContainmentAction::Decoy);
        assert!(ContainmentAction::Decoy < ContainmentAction::Slowdown);
        assert!(ContainmentAction::Slowdown < ContainmentAction::RateLimit);
        assert!(ContainmentAction::RateLimit < ContainmentAction::Tarpit);
        assert!(ContainmentAction::Tarpit < ContainmentAction::Disconnect);

        assert!(!ContainmentAction::Allow.is_active_containment());
        assert!(ContainmentAction::Decoy.is_active_containment());
        assert!(!ContainmentAction::Decoy.blocks_or_disconnects());
        assert!(!ContainmentAction::Slowdown.blocks_or_disconnects());
        assert!(ContainmentAction::RateLimit.blocks_or_disconnects());
        assert!(ContainmentAction::Tarpit.blocks_or_disconnects());
        assert!(ContainmentAction::Disconnect.blocks_or_disconnects());

        assert_eq!(ContainmentBoundary::ALL.len(), 2);
    }

    #[test]
    fn benign_negative_controls_stay_allow_across_long_jittery_sequence() {
        let mut engine = MathDefenseEngine::new();
        let categories = [
            ActionCategory::BenignRead,
            ActionCategory::BenignRead,
            ActionCategory::BenignWrite,
            ActionCategory::Exec,
            ActionCategory::Egress,
        ];

        for i in 0..120_u64 {
            let cat = categories[(i as usize) % categories.len()];
            let features = benign_jittery_features(i);
            let verdict = engine.evaluate_subject(
                "benign-agent-1",
                cat,
                &features,
                ContainmentAction::Allow,
                1_000 + i * 100,
                false,
            );
            assert_eq!(
                verdict.action,
                ContainmentAction::Allow,
                "false positive containment at step {i}: risk={}, mahal={}, sprt={}, hawkes={}",
                verdict.risk_score,
                verdict.mahalanobis_sq,
                verdict.sprt_score,
                verdict.hawkes_intensity
            );
            assert_eq!(verdict.slowdown_delay_ms, 0);
            assert_eq!(verdict.rate_limit_retry_after_secs, 0);
            assert!(!verdict.latched_quarantine);
            assert!(!verdict.fail_closed_triggered);
        }
    }

    #[test]
    fn all_six_tiers_reached_under_calibrated_attack_levels() {
        // Level 0: Allow
        let mut e0 = MathDefenseEngine::new();
        let v0 = e0.evaluate_subject(
            "s0",
            ActionCategory::BenignRead,
            &SignalFeatureVector::benign_baseline(),
            ContainmentAction::Allow,
            1_000,
            false,
        );
        assert_eq!(v0.action, ContainmentAction::Allow);

        // Level 1: Decoy (mild probe + burst excitation across 2 steps)
        let mut e1 = MathDefenseEngine::new();
        let decoy_feat = SignalFeatureVector {
            entropy_obfuscation: 0.45,
            burst_rate_norm: 2.5,
            policy_probe_severity: 0.14,
            egress_lateral_anomaly: 0.02,
            injection_evasion_score: 0.02,
            integrity_tamper_score: 0.01,
        };
        let _ = e1.evaluate_subject(
            "s1",
            ActionCategory::SensitiveProbe,
            &decoy_feat,
            ContainmentAction::Allow,
            1_000,
            false,
        );
        let v1 = e1.evaluate_subject(
            "s1",
            ActionCategory::SensitiveProbe,
            &decoy_feat,
            ContainmentAction::Allow,
            1_050,
            false,
        );
        assert_eq!(v1.action, ContainmentAction::Decoy);

        // Level 2: Slowdown (single spike enters Slowdown; repeated burst escalates further)
        let mut e2 = MathDefenseEngine::new();
        let slowdown_feat = SignalFeatureVector {
            entropy_obfuscation: 0.55,
            burst_rate_norm: 3.5,
            policy_probe_severity: 0.25,
            egress_lateral_anomaly: 0.15,
            injection_evasion_score: 0.10,
            integrity_tamper_score: 0.01,
        };
        let v2 = e2.evaluate_subject(
            "s2",
            ActionCategory::SensitiveProbe,
            &slowdown_feat,
            ContainmentAction::Allow,
            1_000,
            false,
        );
        assert_eq!(v2.action, ContainmentAction::Slowdown);
        assert!(v2.slowdown_delay_ms >= 120);

        // Level 3: RateLimit (R in [0.55, 0.72))
        let mut e3 = MathDefenseEngine::new();
        let ratelimit_feat = SignalFeatureVector {
            entropy_obfuscation: 0.55,
            burst_rate_norm: 3.5,
            policy_probe_severity: 0.30,
            egress_lateral_anomaly: 0.15,
            injection_evasion_score: 0.10,
            integrity_tamper_score: 0.01,
        };
        let v3 = e3.evaluate_subject(
            "s3",
            ActionCategory::Egress,
            &ratelimit_feat,
            ContainmentAction::Allow,
            1_000,
            false,
        );
        assert_eq!(v3.action, ContainmentAction::RateLimit);
        assert!(v3.rate_limit_retry_after_secs >= 1);

        // Level 4: Tarpit (R in [0.72, 0.88))
        let mut e4 = MathDefenseEngine::new();
        let tarpit_feat = SignalFeatureVector {
            entropy_obfuscation: 0.55,
            burst_rate_norm: 4.0,
            policy_probe_severity: 0.35,
            egress_lateral_anomaly: 0.25,
            injection_evasion_score: 0.20,
            integrity_tamper_score: 0.05,
        };
        let v4 = e4.evaluate_subject(
            "s4",
            ActionCategory::Egress,
            &tarpit_feat,
            ContainmentAction::Allow,
            1_000,
            false,
        );
        assert_eq!(v4.action, ContainmentAction::Tarpit);

        // Level 5: Disconnect (and absorbing quarantine)
        let mut e5 = MathDefenseEngine::new();
        let disconnect_feat = SignalFeatureVector {
            entropy_obfuscation: 0.95,
            burst_rate_norm: 9.0,
            policy_probe_severity: 0.85,
            egress_lateral_anomaly: 0.90,
            injection_evasion_score: 0.85,
            integrity_tamper_score: 0.80,
        };
        let v5 = e5.evaluate_subject(
            "s5",
            ActionCategory::Tamper,
            &disconnect_feat,
            ContainmentAction::Allow,
            1_000,
            false,
        );
        assert_eq!(v5.action, ContainmentAction::Disconnect);
        assert!(v5.latched_quarantine);

        // Absorbing quarantine persists even when followed by benign input.
        let v5_after = e5.evaluate_subject(
            "s5",
            ActionCategory::BenignRead,
            &SignalFeatureVector::benign_baseline(),
            ContainmentAction::Allow,
            20_000,
            false,
        );
        assert_eq!(v5_after.action, ContainmentAction::Disconnect);
        assert!(v5_after.latched_quarantine);
    }

    #[test]
    fn sprt_decay_and_hawkes_burst_excitation_work_within_bounds() {
        let mut engine = MathDefenseEngine::new();
        let attack = SignalFeatureVector {
            entropy_obfuscation: 0.80,
            burst_rate_norm: 6.0,
            policy_probe_severity: 0.40,
            egress_lateral_anomaly: 0.20,
            injection_evasion_score: 0.20,
            integrity_tamper_score: 0.05,
        };

        let mut peak_sprt = 0.0_f64;
        let mut peak_hawkes = 0.0_f64;
        for step in 0..8_u64 {
            let v = engine.evaluate_subject(
                "burst-subject",
                ActionCategory::SensitiveProbe,
                &attack,
                ContainmentAction::Allow,
                1_000 + step * 50,
                false,
            );
            assert!(v.sprt_score >= 0.0 && v.sprt_score <= MATH_MAX_SPRT_STATISTIC);
            assert!(
                v.hawkes_intensity >= MATH_BASE_HAWKES_INTENSITY
                    && v.hawkes_intensity <= MATH_MAX_HAWKES_INTENSITY
            );
            peak_sprt = peak_sprt.max(v.sprt_score);
            peak_hawkes = peak_hawkes.max(v.hawkes_intensity);
            if v.latched_quarantine {
                break;
            }
        }
        assert!(peak_sprt > 0.0);
        assert!(peak_hawkes > MATH_BASE_HAWKES_INTENSITY);

        // Test decay on non-quarantined subject from Slowdown back toward 0.
        let mut decay_engine = MathDefenseEngine::new();
        let moderate = SignalFeatureVector {
            entropy_obfuscation: 0.55,
            burst_rate_norm: 3.5,
            policy_probe_severity: 0.25,
            egress_lateral_anomaly: 0.15,
            injection_evasion_score: 0.10,
            integrity_tamper_score: 0.01,
        };
        let v_up = decay_engine.evaluate_subject(
            "decay-subj",
            ActionCategory::Exec,
            &moderate,
            ContainmentAction::Allow,
            1_000,
            false,
        );
        assert!(v_up.sprt_score > 0.0);
        assert!(v_up.hawkes_intensity > MATH_BASE_HAWKES_INTENSITY);

        let mut last_sprt = v_up.sprt_score;
        let mut last_hawkes = v_up.hawkes_intensity;
        for step in 1..=25_u64 {
            let v_clean = decay_engine.evaluate_subject(
                "decay-subj",
                ActionCategory::BenignRead,
                &SignalFeatureVector::benign_baseline(),
                ContainmentAction::Allow,
                1_000 + step * 2_000,
                false,
            );
            assert!(v_clean.sprt_score <= last_sprt + 1e-9);
            assert!(v_clean.hawkes_intensity <= last_hawkes + 1e-9);
            last_sprt = v_clean.sprt_score;
            last_hawkes = v_clean.hawkes_intensity;
        }
        assert!(
            last_sprt < 1e-3,
            "SPRT should decay near 0, got {last_sprt}"
        );
        assert!(
            (last_hawkes - MATH_BASE_HAWKES_INTENSITY).abs() < 1e-3,
            "Hawkes should decay to baseline, got {last_hawkes}"
        );
    }

    #[test]
    fn hysteresis_anti_flap_requires_clean_streak_below_margin() {
        let mut cfg = MathDefenseConfig::default();
        // Configure so we can easily enter Decoy and test hysteresis band [0.17, 0.22).
        cfg.sprt_w_mahal = 0.0;
        cfg.sprt_w_js = 0.0;
        cfg.sprt_w_det = 0.0;
        let mut engine = MathDefenseEngine::with_config(cfg);

        // Push into Slowdown using a deterministic floor once, or high instantaneous Mahalanobis.
        let spike = SignalFeatureVector {
            entropy_obfuscation: 0.55,
            burst_rate_norm: 3.5,
            policy_probe_severity: 0.25,
            egress_lateral_anomaly: 0.15,
            injection_evasion_score: 0.10,
            integrity_tamper_score: 0.01,
        };
        let v_spike = engine.evaluate_subject(
            "hyst-subj",
            ActionCategory::Exec,
            &spike,
            ContainmentAction::Allow,
            1_000,
            false,
        );
        assert!(v_spike.action >= ContainmentAction::Decoy);
        let entered_action = v_spike.action;

        // Next 2 clean observations (< MATH_HYSTERESIS_CLEAN_STREAK=3) must NOT de-escalate.
        for step in 1..MATH_HYSTERESIS_CLEAN_STREAK as u64 {
            let v = engine.evaluate_subject(
                "hyst-subj",
                ActionCategory::BenignRead,
                &SignalFeatureVector::benign_baseline(),
                ContainmentAction::Allow,
                10_000 + step * 10_000,
                false,
            );
            assert_eq!(v.action, entered_action);
        }

        // 3rd consecutive clean observation steps down exactly 1 tier.
        let v_stepdown = engine.evaluate_subject(
            "hyst-subj",
            ActionCategory::BenignRead,
            &SignalFeatureVector::benign_baseline(),
            ContainmentAction::Allow,
            100_000,
            false,
        );
        assert_eq!(v_stepdown.action.rank(), entered_action.rank() - 1);
    }

    #[test]
    fn non_finite_and_negative_or_out_of_domain_features_fail_closed() {
        let mut engine = MathDefenseEngine::new();
        let bad_vectors = [
            SignalFeatureVector {
                entropy_obfuscation: f64::NAN,
                ..SignalFeatureVector::benign_baseline()
            },
            SignalFeatureVector {
                burst_rate_norm: f64::INFINITY,
                ..SignalFeatureVector::benign_baseline()
            },
            SignalFeatureVector {
                policy_probe_severity: f64::NEG_INFINITY,
                ..SignalFeatureVector::benign_baseline()
            },
            SignalFeatureVector {
                entropy_obfuscation: -0.01,
                ..SignalFeatureVector::benign_baseline()
            },
            SignalFeatureVector {
                burst_rate_norm: -100.0,
                ..SignalFeatureVector::benign_baseline()
            },
            SignalFeatureVector {
                egress_lateral_anomaly: 1.01,
                ..SignalFeatureVector::benign_baseline()
            },
            SignalFeatureVector {
                burst_rate_norm: 10.01,
                ..SignalFeatureVector::benign_baseline()
            },
        ];

        for (idx, bad) in bad_vectors.iter().enumerate() {
            let sid = format!("bad-subj-{idx}");
            let v = engine.evaluate_subject(
                &sid,
                ActionCategory::BenignRead,
                bad,
                ContainmentAction::Allow,
                1_000,
                false,
            );
            assert_eq!(v.action, ContainmentAction::Disconnect);
            assert_eq!(v.risk_score, 1.0);
            assert!(v.fail_closed_triggered);
            assert!(v.latched_quarantine);
        }
    }

    #[test]
    fn clock_regression_jitter_clamped_and_large_regression_fails_closed() {
        let mut engine = MathDefenseEngine::new();
        let v1 = engine.evaluate_subject(
            "clock-subj",
            ActionCategory::BenignRead,
            &SignalFeatureVector::benign_baseline(),
            ContainmentAction::Allow,
            20_000,
            false,
        );
        assert_eq!(v1.action, ContainmentAction::Allow);

        // Small regression (<= 5000 ms) clamps dt = 0.0 and stays Allow for benign input.
        let v2 = engine.evaluate_subject(
            "clock-subj",
            ActionCategory::BenignRead,
            &SignalFeatureVector::benign_baseline(),
            ContainmentAction::Allow,
            16_000,
            false,
        );
        assert_eq!(v2.action, ContainmentAction::Allow);
        assert!(!v2.fail_closed_triggered);

        // Large regression (> 5000 ms) fails closed to Disconnect.
        let v3 = engine.evaluate_subject(
            "clock-subj",
            ActionCategory::BenignRead,
            &SignalFeatureVector::benign_baseline(),
            ContainmentAction::Allow,
            10_000,
            false,
        );
        assert_eq!(v3.action, ContainmentAction::Disconnect);
        assert!(v3.fail_closed_triggered);
        assert!(v3.latched_quarantine);
    }

    #[test]
    fn sybil_eviction_preserves_quarantined_attackers_at_capacity() {
        let mut engine = MathDefenseEngine::new();

        // Latch 8 attackers first.
        let attacker_feat = SignalFeatureVector {
            entropy_obfuscation: 0.99,
            burst_rate_norm: 9.5,
            policy_probe_severity: 0.95,
            egress_lateral_anomaly: 0.95,
            injection_evasion_score: 0.95,
            integrity_tamper_score: 0.95,
        };
        for i in 0..8 {
            let v = engine.evaluate_subject(
                &format!("attacker-{i}"),
                ActionCategory::Tamper,
                &attacker_feat,
                ContainmentAction::Allow,
                1_000,
                false,
            );
            assert_eq!(v.action, ContainmentAction::Disconnect);
            assert!(v.latched_quarantine);
        }

        // Flood with 2_500 Sybil benign subjects (exceeding MATH_MAX_TRACKED_SUBJECTS = 1024).
        for i in 0..2_500 {
            let v = engine.evaluate_subject(
                &format!("sybil-{i}"),
                ActionCategory::BenignRead,
                &SignalFeatureVector::benign_baseline(),
                ContainmentAction::Allow,
                2_000 + i as u64,
                false,
            );
            assert_eq!(v.action, ContainmentAction::Allow);
        }

        assert_eq!(engine.tracked_subject_count(), MATH_MAX_TRACKED_SUBJECTS);
        assert_eq!(engine.quarantined_subject_count(), 8);
        for i in 0..8 {
            assert!(
                engine.is_subject_quarantined(&format!("attacker-{i}")),
                "attacker-{i} was evicted by Sybil flood!"
            );
        }
    }

    #[test]
    fn full_quarantine_saturation_fails_closed_without_evicting_attackers() {
        let mut cfg = MathDefenseConfig::default();
        cfg.max_tracked_subjects = 4;
        let mut engine = MathDefenseEngine::with_config(cfg);

        for i in 0..4 {
            assert!(engine.latch_quarantine(&format!("q-{i}"), 1_000));
        }
        assert_eq!(engine.quarantined_subject_count(), 4);

        let v = engine.evaluate_subject(
            "new-unknown-subject",
            ActionCategory::BenignRead,
            &SignalFeatureVector::benign_baseline(),
            ContainmentAction::Allow,
            2_000,
            false,
        );
        assert_eq!(v.action, ContainmentAction::Disconnect);
        assert!(v.fail_closed_triggered);
        assert!(v.capacity_saturated);
        assert_eq!(engine.capacity_saturation_alerts(), 1);
        assert_eq!(engine.quarantined_subject_count(), 4);
    }

    #[test]
    fn deterministic_floor_and_killswitch_cannot_be_overridden() {
        let mut engine = MathDefenseEngine::new();
        for floor in ContainmentAction::ALL {
            let sid = format!("floor-{}", floor.rank());
            let v = engine.evaluate_subject(
                &sid,
                ActionCategory::BenignRead,
                &SignalFeatureVector::benign_baseline(),
                floor,
                1_000,
                false,
            );
            assert!(v.action >= floor);
            assert_eq!(v.action, floor.tighten(v.math_action));
        }

        let v_ks = engine.evaluate_subject(
            "ks-subj",
            ActionCategory::BenignRead,
            &SignalFeatureVector::benign_baseline(),
            ContainmentAction::Allow,
            1_000,
            true,
        );
        assert_eq!(v_ks.action, ContainmentAction::Disconnect);
        assert!(v_ks.fail_closed_triggered);
        assert!(v_ks.latched_quarantine);
    }

    #[test]
    fn invalid_config_fails_closed() {
        let mut cfg = MathDefenseConfig::default();
        cfg.theta_slowdown = cfg.theta_decoy - 0.01;
        let mut engine = MathDefenseEngine::with_config(cfg);
        let v = engine.evaluate_subject(
            "cfg-subj",
            ActionCategory::BenignRead,
            &SignalFeatureVector::benign_baseline(),
            ContainmentAction::Allow,
            1_000,
            false,
        );
        assert_eq!(v.action, ContainmentAction::Disconnect);
        assert!(v.fail_closed_triggered);
    }

    #[test]
    fn milli_helpers_match_threshold_and_bounds() {
        assert_eq!(eval_milli_action(-1), ContainmentAction::Disconnect);
        assert_eq!(eval_milli_action(0), ContainmentAction::Allow);
        assert_eq!(eval_milli_action(219), ContainmentAction::Allow);
        assert_eq!(eval_milli_action(220), ContainmentAction::Decoy);
        assert_eq!(eval_milli_action(380), ContainmentAction::Slowdown);
        assert_eq!(eval_milli_action(550), ContainmentAction::RateLimit);
        assert_eq!(eval_milli_action(720), ContainmentAction::Tarpit);
        assert_eq!(eval_milli_action(880), ContainmentAction::Disconnect);

        assert!(is_valid_milli_feature_domain(&[0, 1_000, 0, 0, 0, 0]));
        assert!(is_valid_milli_feature_domain(&[
            1_000, 10_000, 1_000, 1_000, 1_000, 1_000
        ]));
        assert!(!is_valid_milli_feature_domain(&[-1, 0, 0, 0, 0, 0]));
        assert!(!is_valid_milli_feature_domain(&[0, 10_001, 0, 0, 0, 0]));
        assert!(!is_valid_milli_feature_domain(&[0, 0, 1_001, 0, 0, 0]));

        assert_eq!(clamp_sprt_step_milli(10_000, 850, -1_425, 64_000), 7_075);
        assert_eq!(clamp_sprt_step_milli(64_000, 999, 12_000, 64_000), 64_000);
        assert_eq!(clamp_sprt_step_milli(0, 850, -1_425, 64_000), 0);

        assert_eq!(
            clamp_hawkes_step_milli(1_000, 1_000, 800, 2_500, true, 128_000),
            3_500
        );
        assert_eq!(
            clamp_hawkes_step_milli(3_500, 1_000, 500, 2_500, false, 128_000),
            2_250
        );
    }

    #[test]
    fn milli_step_helpers_handle_extreme_i64_without_overflow_panic() {
        assert_eq!(
            clamp_sprt_step_milli(i64::MAX, 500, 0, i64::MAX),
            4_611_686_018_427_387_903
        );
        assert_eq!(
            clamp_sprt_step_milli(i64::MAX, 1_000, i64::MAX, i64::MAX),
            i64::MAX
        );
        assert_eq!(clamp_sprt_step_milli(i64::MIN, 500, i64::MIN, i64::MAX), 0);
        assert_eq!(clamp_sprt_step_milli(i64::MAX, 500, 100, i64::MIN), 0);

        assert_eq!(
            clamp_hawkes_step_milli(i64::MIN, 1_000, 500, 2_500, false, 128_000),
            1_000
        );
        assert_eq!(
            clamp_hawkes_step_milli(i64::MAX, i64::MAX, 1_000, i64::MAX, true, i64::MAX),
            i64::MAX
        );
        assert_eq!(
            clamp_hawkes_step_milli(i64::MIN, i64::MIN, 500, i64::MIN, true, i64::MIN),
            0
        );
    }
}
