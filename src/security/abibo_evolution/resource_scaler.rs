//! Adaptive Node Resource Scaling & Fail-Closed OOM Protection (`resource_scaler.rs`).
//!
//! Dynamically scales search concurrency, Wasmtime pool width, population size,
//! refinement depth, SQLite cache working set, EvE compute budgets, and Lean tactic
//! search timeouts across heterogeneous hosts (`<= 8 GB` laptops to `>= 64 GB` servers)
//! **without ever relaxing deterministic containment, Wasm isolation, benign controls,
//! or Lean 4 formal proof gates**.

use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};
use sysinfo::{MemoryRefreshKind, Pid, ProcessRefreshKind, RefreshKind, System};

/// Mandatory physical free RAM floor (`1536 MB = 1.5 GB`).
pub const CRITICAL_LOW_RAM_FLOOR_MB: u64 = 1_536;
/// Threshold below which hosts stay strictly sequential (`<= 16 GB` total or `< 6 GB` free RAM).
pub const CONSTRAINED_TOTAL_RAM_MB: u64 = 16_384;
pub const CONSTRAINED_FREE_RAM_MB: u64 = 6_144;
pub const HIGH_CAPACITY_TOTAL_RAM_MB: u64 = 32_768;
pub const HIGH_CAPACITY_FREE_RAM_MB: u64 = 20_480;

/// Live or deterministically constructed hardware telemetry snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeResourceSnapshot {
    pub total_ram_mb: u64,
    pub free_ram_mb: u64,
    pub logical_cores: usize,
    pub process_rss_mb: u64,
    pub sampled_at_ms: u64,
}

impl NodeResourceSnapshot {
    /// Fast in-process hardware memory/CPU probe using `sysinfo` (zero subprocess spawns).
    #[must_use]
    pub fn detect_live() -> Self {
        let mut sys = System::new_with_specifics(
            RefreshKind::new().with_memory(MemoryRefreshKind::everything()),
        );
        sys.refresh_memory();
        let pid = Pid::from_u32(std::process::id());
        sys.refresh_process_specifics(pid, ProcessRefreshKind::new().with_memory());

        // sysinfo 0.30 reports bytes for memory methods
        let total_ram_mb = sys.total_memory() / (1024 * 1024);
        let avail_mb = sys.available_memory() / (1024 * 1024);
        let free_raw_mb = sys.free_memory() / (1024 * 1024);
        let free_ram_mb = avail_mb.max(free_raw_mb);
        let process_rss_mb = sys
            .process(pid)
            .map(|p| p.memory() / (1024 * 1024))
            .unwrap_or(0);
        let logical_cores = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
            .max(1);
        let sampled_at_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);

        Self {
            total_ram_mb,
            free_ram_mb,
            logical_cores,
            process_rss_mb,
            sampled_at_ms,
        }
    }

    /// Deterministic constructor for reproducible tests and explicit resource simulation.
    #[must_use]
    pub const fn from_metrics(
        total_ram_mb: u64,
        free_ram_mb: u64,
        logical_cores: usize,
        process_rss_mb: u64,
    ) -> Self {
        Self {
            total_ram_mb,
            free_ram_mb,
            logical_cores: if logical_cores == 0 { 1 } else { logical_cores },
            process_rss_mb,
            sampled_at_ms: 0,
        }
    }

    /// Classifies node telemetry into a resource rigor profile.
    #[must_use]
    pub fn classify(&self) -> NodeResourceProfile {
        if self.free_ram_mb < CRITICAL_LOW_RAM_FLOOR_MB {
            NodeResourceProfile::CriticalLowRam
        } else if self.total_ram_mb <= CONSTRAINED_TOTAL_RAM_MB
            || self.free_ram_mb < CONSTRAINED_FREE_RAM_MB
            || self.logical_cores <= 4
        {
            NodeResourceProfile::Constrained
        } else if self.free_ram_mb >= HIGH_CAPACITY_FREE_RAM_MB
            && self.total_ram_mb >= HIGH_CAPACITY_TOTAL_RAM_MB
            && self.logical_cores >= 8
        {
            NodeResourceProfile::HighCapacity
        } else {
            NodeResourceProfile::Balanced
        }
    }
}

/// Hardware resource tier governing evolutionary rigor (strictly never relaxes security).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeResourceProfile {
    /// `< 1536 MB` free RAM: fail-closed search halt/abort; zero background workers.
    CriticalLowRam,
    /// `<= 16 GB` total RAM, `< 6 GB` free RAM, or `<= 4` cores: strictly sequential `1` worker.
    Constrained,
    /// Moderate workstation (`6-20 GB` free RAM, `>= 5` cores): bounded concurrency.
    Balanced,
    /// Many-core high-RAM node (`>= 32 GB` total, `>= 20 GB` free, `>= 8` cores).
    HighCapacity,
}

impl NodeResourceProfile {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::CriticalLowRam => "critical_low_ram",
            Self::Constrained => "constrained",
            Self::Balanced => "balanced",
            Self::HighCapacity => "high_capacity",
        }
    }

    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "critical" | "critical_low_ram" => Some(Self::CriticalLowRam),
            "constrained" | "low_ram" | "8gb" => Some(Self::Constrained),
            "balanced" | "16gb" => Some(Self::Balanced),
            "high" | "high_capacity" | "64gb" => Some(Self::HighCapacity),
            _ => None,
        }
    }
}

/// Explicit budget computed from `NodeResourceProfile` and live hardware capacity.
/// Notice every security invariant field is permanently pinned `true` and non-configurable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdaptiveRigorBudget {
    pub profile: NodeResourceProfile,
    pub max_active_workers: usize,
    pub wasm_pool_size: usize,
    pub population_per_island: usize,
    pub max_generations: u32,
    pub code_evolve_max_depth: u32,
    pub archive_working_set_cap: usize,
    pub sqlite_cache_kib: i32,
    pub eve_total_budget_evals: usize,
    pub lean_timeout_ms: u64,
    pub lean_tactic_budget: usize,
    pub per_guest_memory_bytes: usize,
    pub per_guest_fuel_budget: u64,
    pub search_aborted_low_ram: bool,
    pub host_safety_capped: bool,
    // Security parity invariants: always enforced across ALL profiles
    pub enforce_wasm_sandbox: bool,
    pub enforce_benign_negative_controls: bool,
    pub enforce_tighten_only: bool,
    pub enforce_pareto_lean_gate: bool,
}

impl AdaptiveRigorBudget {
    /// Builds an `AdaptiveRigorBudget` for a classified profile and snapshot.
    #[must_use]
    pub fn for_profile(
        profile: NodeResourceProfile,
        snapshot: NodeResourceSnapshot,
        host_safety_capped: bool,
    ) -> Self {
        let cores = snapshot.logical_cores.max(1);
        match profile {
            NodeResourceProfile::CriticalLowRam => Self {
                profile,
                max_active_workers: 0,
                wasm_pool_size: 1,
                population_per_island: 0,
                max_generations: 0,
                code_evolve_max_depth: 0,
                archive_working_set_cap: 64,
                sqlite_cache_kib: 1_024,
                eve_total_budget_evals: 0,
                lean_timeout_ms: 3_000,
                lean_tactic_budget: 8,
                per_guest_memory_bytes: 524_288,
                per_guest_fuel_budget: 150_000,
                search_aborted_low_ram: true,
                host_safety_capped,
                enforce_wasm_sandbox: true,
                enforce_benign_negative_controls: true,
                enforce_tighten_only: true,
                enforce_pareto_lean_gate: true,
            },
            NodeResourceProfile::Constrained => Self {
                profile,
                max_active_workers: 1,
                wasm_pool_size: 1,
                population_per_island: 4,
                max_generations: 3,
                code_evolve_max_depth: 2,
                archive_working_set_cap: 128,
                sqlite_cache_kib: 2_048,
                eve_total_budget_evals: 24,
                lean_timeout_ms: 5_000,
                lean_tactic_budget: 16,
                per_guest_memory_bytes: 524_288,
                per_guest_fuel_budget: 150_000,
                search_aborted_low_ram: false,
                host_safety_capped,
                enforce_wasm_sandbox: true,
                enforce_benign_negative_controls: true,
                enforce_tighten_only: true,
                enforce_pareto_lean_gate: true,
            },
            NodeResourceProfile::Balanced => {
                let workers = (cores / 2).clamp(2, 4);
                Self {
                    profile,
                    max_active_workers: workers,
                    wasm_pool_size: 2,
                    population_per_island: 8,
                    max_generations: 6,
                    code_evolve_max_depth: 4,
                    archive_working_set_cap: 512,
                    sqlite_cache_kib: 8_192,
                    eve_total_budget_evals: 64,
                    lean_timeout_ms: 12_000,
                    lean_tactic_budget: 64,
                    per_guest_memory_bytes: 1_048_576,
                    per_guest_fuel_budget: 250_000,
                    search_aborted_low_ram: false,
                    host_safety_capped,
                    enforce_wasm_sandbox: true,
                    enforce_benign_negative_controls: true,
                    enforce_tighten_only: true,
                    enforce_pareto_lean_gate: true,
                }
            }
            NodeResourceProfile::HighCapacity => {
                let workers = cores.saturating_sub(2).clamp(4, 12);
                Self {
                    profile,
                    max_active_workers: workers,
                    wasm_pool_size: workers.min(8),
                    population_per_island: 16,
                    max_generations: 12,
                    code_evolve_max_depth: 6,
                    archive_working_set_cap: 2_048,
                    sqlite_cache_kib: 32_768,
                    eve_total_budget_evals: 160,
                    lean_timeout_ms: 30_000,
                    lean_tactic_budget: 256,
                    per_guest_memory_bytes: 2_097_152,
                    per_guest_fuel_budget: 400_000,
                    search_aborted_low_ram: false,
                    host_safety_capped,
                    enforce_wasm_sandbox: true,
                    enforce_benign_negative_controls: true,
                    enforce_tighten_only: true,
                    enforce_pareto_lean_gate: true,
                }
            }
        }
    }
}

/// Adaptation mode selecting live hardware probing, operator override, or deterministic test simulation.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceAdaptationMode {
    /// Detect live host RAM and cores at initialization and re-check before each generation.
    AutoDetect,
    /// Pin a profile, automatically clamped downward if the actual host hits `CriticalLowRam`.
    OverrideProfile(NodeResourceProfile),
    /// Deterministic snapshot simulation, also clamped downward if actual host hits `CriticalLowRam`.
    SimulatedMetrics(NodeResourceSnapshot),
}

impl Default for ResourceAdaptationMode {
    fn default() -> Self {
        Self::AutoDetect
    }
}

/// Runtime resource governor enforcing downward safety caps and mid-run degradation checks.
#[derive(Debug, Clone)]
pub struct AdaptiveResourceGovernor {
    mode: ResourceAdaptationMode,
}

impl Default for AdaptiveResourceGovernor {
    fn default() -> Self {
        Self {
            mode: ResourceAdaptationMode::AutoDetect,
        }
    }
}

impl AdaptiveResourceGovernor {
    #[must_use]
    pub fn new(mode: ResourceAdaptationMode) -> Self {
        Self { mode }
    }

    /// Resolves initial budget against current live host telemetry.
    #[must_use]
    pub fn resolve_initial(&self) -> (NodeResourceSnapshot, AdaptiveRigorBudget) {
        let actual_host = NodeResourceSnapshot::detect_live();
        self.resolve_with_actual_host(actual_host)
    }

    /// Resolves budget against an observed physical host snapshot (pure deterministic helper for tests).
    #[must_use]
    pub fn resolve_with_actual_host(
        &self,
        actual_host: NodeResourceSnapshot,
    ) -> (NodeResourceSnapshot, AdaptiveRigorBudget) {
        let host_critical = actual_host.free_ram_mb < CRITICAL_LOW_RAM_FLOOR_MB;
        match &self.mode {
            ResourceAdaptationMode::AutoDetect => {
                let profile = actual_host.classify();
                (
                    actual_host,
                    AdaptiveRigorBudget::for_profile(profile, actual_host, false),
                )
            }
            ResourceAdaptationMode::OverrideProfile(requested) => {
                if host_critical && *requested > NodeResourceProfile::CriticalLowRam {
                    return (
                        actual_host,
                        AdaptiveRigorBudget::for_profile(
                            NodeResourceProfile::CriticalLowRam,
                            actual_host,
                            true,
                        ),
                    );
                }
                let actual_profile = actual_host.classify();
                // Downward-safe cap: never exceed live host capacity when free RAM is below Balanced
                let effective = if actual_profile == NodeResourceProfile::Constrained
                    && *requested > NodeResourceProfile::Constrained
                    && actual_host.free_ram_mb < CONSTRAINED_FREE_RAM_MB
                {
                    NodeResourceProfile::Constrained
                } else {
                    *requested
                };
                let capped = effective < *requested;
                (
                    actual_host,
                    AdaptiveRigorBudget::for_profile(effective, actual_host, capped),
                )
            }
            ResourceAdaptationMode::SimulatedMetrics(sim) => {
                let requested = sim.classify();
                if host_critical && requested > NodeResourceProfile::CriticalLowRam {
                    return (
                        actual_host,
                        AdaptiveRigorBudget::for_profile(
                            NodeResourceProfile::CriticalLowRam,
                            actual_host,
                            true,
                        ),
                    );
                }
                (
                    *sim,
                    AdaptiveRigorBudget::for_profile(requested, *sim, false),
                )
            }
        }
    }

    /// Re-evaluates headroom mid-run before starting the next generation (monotonically downscales only).
    #[must_use]
    pub fn refresh_mid_run(&self, current: &AdaptiveRigorBudget) -> AdaptiveRigorBudget {
        if !matches!(self.mode, ResourceAdaptationMode::AutoDetect) {
            return current.clone();
        }
        let live = NodeResourceSnapshot::detect_live();
        Self::downscale_if_pressured(current, live)
    }

    /// Monotonic downward pressure scaling given an updated live snapshot.
    #[must_use]
    pub fn downscale_if_pressured(
        current: &AdaptiveRigorBudget,
        observed_live: NodeResourceSnapshot,
    ) -> AdaptiveRigorBudget {
        let observed_profile = observed_live.classify();
        if observed_profile < current.profile {
            let mut next = AdaptiveRigorBudget::for_profile(observed_profile, observed_live, true);
            next.max_active_workers = next.max_active_workers.min(current.max_active_workers);
            next.wasm_pool_size = next.wasm_pool_size.min(current.wasm_pool_size);
            next
        } else {
            current.clone()
        }
    }
}
