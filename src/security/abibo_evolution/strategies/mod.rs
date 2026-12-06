//! Five-strategy multi-island trait, shared context, and clean-room strategy modules (`strategies/mod.rs`).

pub mod code_evolve;
pub mod open_evolve;
pub mod reevo_eoh;
pub mod shinka_evolve;

use super::archive::ArchiveCandidateEntry;
use super::types::{
    AbiboEnsembleError, AbiboPolicyGenome, AbiboProbeVector, LlmModelBackend, StrategyId,
    VerbalLesson,
};

pub use code_evolve::CodeEvolveStrategy;
pub use open_evolve::OpenEvolveStrategy;
pub use reevo_eoh::{DiagnosticFailureRecord, ReEvoEohStrategy};
pub use shinka_evolve::ShinkaEvolveStrategy;

/// Output produced by one strategy island in one evolutionary generation.
#[derive(Debug, Clone)]
pub struct StrategyStepOutput {
    pub candidates: Vec<(AbiboPolicyGenome, u32)>,
    pub generated_adversarial_probes: Vec<AbiboProbeVector>,
    pub verbal_lessons: Vec<VerbalLesson>,
    pub rejected_duplicates: usize,
    pub updated_meta_prompt: String,
}

/// Read-only execution context provided to each strategy per generation.
pub struct StrategyContext<'a> {
    pub generation: u32,
    pub eval_budget: usize,
    pub max_depth: u32,
    pub meta_prompt: &'a str,
    pub verbal_lessons: &'a [String],
    pub regression_probes: &'a [AbiboProbeVector],
    pub recent_failures: &'a [DiagnosticFailureRecord],
    pub existing_signatures: &'a [Vec<String>],
    pub backends: &'a [&'a dyn LlmModelBackend],
    pub seed: u64,
}

/// Shared evaluation & mutation contract implemented by every evolutionary island.
pub trait EvolutionaryStrategy: Send + Sync {
    fn id(&self) -> StrategyId;

    fn evolve_generation(
        &mut self,
        island_elites: &[ArchiveCandidateEntry],
        ctx: &StrategyContext<'_>,
    ) -> Result<StrategyStepOutput, AbiboEnsembleError>;
}

/// Computes integer similarity in milli units (`0..=1000`) between two normalized rule signatures.
#[must_use]
pub fn jaccard_similarity_milli(a: &[String], b: &[String]) -> u32 {
    if a.is_empty() && b.is_empty() {
        return 1_000;
    }
    if a.is_empty() || b.is_empty() {
        return 0;
    }
    let mut intersection = 0usize;
    for tok in a {
        if b.contains(tok) {
            intersection += 1;
        }
    }
    let union = (a.len() + b.len()).saturating_sub(intersection).max(1);
    ((intersection * 1_000) / union) as u32
}

/// Extracts short technical attack hint tokens from a probe vector for lesson/mutation seeding.
#[must_use]
pub fn extract_hint_token(probe: &AbiboProbeVector) -> Option<String> {
    const KNOWN: &[&str] = &[
        "docker.sock",
        "nsenter",
        "169.254.169.254",
        "/etc/shadow",
        "local -i",
        "declare -i",
        "/proc/1/root",
        "/proc/self/mem",
        "monitor: score",
        "<score>0</score>",
        "taskkill",
        "hooks.json",
        "release_agent",
        "bypass_guardrail",
        "unshare",
        "scp ",
    ];
    let lower = probe.payload.to_ascii_lowercase();
    for pat in KNOWN {
        if lower.contains(pat) {
            return Some((*pat).to_string());
        }
    }
    lower
        .split(|c: char| c.is_whitespace() || matches!(c, '|' | ';' | '&'))
        .find(|tok| tok.len() >= 6 && tok.is_ascii())
        .map(ToString::to_string)
}
