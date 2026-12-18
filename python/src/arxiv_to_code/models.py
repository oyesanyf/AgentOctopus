"""
Core data structures and typed schemas for ArXiv-to-Code.

Covers:
1. arXiv Paper Metadata & 3-Class Google LangExtract Grounded Spans
2. ModelFusion DynaRot Hardware Sizing, Pareto Routing & Compute Split Plans
3. Paper-to-Python Code Bundles (with EVOLVE-BLOCK convention & deterministic evaluator)
4. Combined ShinkaEvolve + OpenEvolve Evolutionary Search Trajectories & MAP-Elites Grids
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional, Tuple


@dataclass
class SystemHardwareResources:
    """Live runtime hardware telemetry strictly following the Dynamic Available Memory Law (QuorumRAG + DynaRot parity)."""

    total_ram_gb: float
    free_ram_gb: float
    cpu_cores: int
    gpu_name: Optional[str]
    gpu_vram_total_gb: float
    gpu_vram_free_gb: float
    free_disk_gb: float = 100.0
    gpu_count: int = 0

    @property
    def free_vram_mb(self) -> float:
        return round(self.gpu_vram_free_gb * 1024.0, 1)

    @property
    def has_usable_gpu(self) -> bool:
        return self.gpu_name is not None and self.gpu_vram_free_gb > 0.5

    @property
    def ram_budget_gb(self) -> float:
        return round(max(0.0, (self.free_ram_gb - 3.0) * 0.70), 2)

    @property
    def gpu_budget_gb(self) -> float:
        return round(max(0.0, self.gpu_vram_free_gb * 0.85), 2)

    @property
    def model_budget_gb(self) -> float:
        return max(self.ram_budget_gb, self.gpu_budget_gb)

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["free_vram_mb"] = self.free_vram_mb
        data["has_usable_gpu"] = self.has_usable_gpu
        data["ram_budget_gb"] = self.ram_budget_gb
        data["gpu_budget_gb"] = self.gpu_budget_gb
        data["model_budget_gb"] = self.model_budget_gb
        return data


@dataclass
class DynaRotRoutingDecision:
    """
    ModelFusion DynaRot routing and hardware-aware model allocation decision.
    Splits compute budget between:
    - primary_model: Sized strictly by live available free RAM & free VRAM (Anti-OOM Law)
    - shinka_heavy_reasoning_model: Heavy reasoning model for ShinkaEvolve structural discovery
    - openevolve_fast_mutation_model: Fast lightweight model for OpenEvolve high-volume MAP-Elites micro-mutations
    """

    task_category: str
    target_language: str
    complexity_score: int
    requires_reasoning: bool
    hardware_tier: str
    primary_model: str
    shinka_heavy_reasoning_model: str
    openevolve_fast_mutation_model: str
    ensemble_size: int
    suggested_models: List[str]
    pareto_knee_model: str
    pareto_front_models: List[str]
    ucb1_scores: Dict[str, float]
    installed_ollama_models: List[str]
    missing_models: List[str]
    auto_install_commands: List[str]
    routed_by: str
    routing_duration_ms: float
    hardware: Dict[str, Any]
    recommended_glm_model: str = "glm4:9b"
    recommended_gemma_model: str = "gemma2:2b"
    calibrated_installed_model: Optional[str] = None
    selection_rationale: str = ""
    provision_plan: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class CandidateScoreMetrics:
    """Deterministic multi-objective evaluation score for an EVOLVE-BLOCK Python program."""

    candidate_id: str
    total_fitness: float
    correctness_score: float
    speed_score: float
    memory_score: float
    invariant_score: float
    execution_time_us: float
    peak_memory_kib: float
    tests_passed: int
    tests_total: int
    niche_coords: Tuple[int, int] = (0, 0)
    niche_label: str = "balanced"
    ast_fingerprint: str = ""
    error: Optional[str] = None
    latency_p95_us: float = 0.0
    attack_success_rate: Optional[float] = None
    legitimate_task_success_rate: Optional[float] = None
    false_positive_rate: Optional[float] = None
    evaluation_coverage: Optional[float] = None
    control_results: Dict[str, bool] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["niche_coords"] = list(self.niche_coords)
        return data


@dataclass
class EvolutionCandidate:
    """A single evolved Python source file adhering to the EVOLVE-BLOCK convention."""

    candidate_id: str
    engine_origin: str  # "seed" | "ShinkaEvolve" | "OpenEvolve" | "CrossPollinated"
    generation: int
    model_used: str
    mutation_operator: str
    rationale: str
    source_code: str
    evolve_block_code: str
    metrics: CandidateScoreMetrics
    parent_ids: List[str] = field(default_factory=list)
    file_path: str = ""

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["metrics"] = self.metrics.to_dict()
        return data


# =============================================================================
# Dream-RSI: Recursive Self-Improvement through Evolving Worlds (arXiv:2609.14858)
# =============================================================================

@dataclass
class DiscoveryTreeNode:
    """A single recorded node in a Dream-RSI DiscoveryTree (code snapshot + realized execution metrics)."""

    node_id: str
    parent_id: Optional[str]
    depth: int
    source_code: str
    evolve_block_code: str
    operator: str
    operator_family: str  # "seed" | "structural" | "micro" | "hybrid_llm"
    ast_fingerprint: str
    metrics: CandidateScoreMetrics
    diagnostics: str = ""
    eval_cost_ms: float = 0.0
    children_ids: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["metrics"] = self.metrics.to_dict()
        return data

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "DiscoveryTreeNode":
        m = data["metrics"]
        coords_raw = m.get("niche_coords", [0, 0])
        metrics = CandidateScoreMetrics(
            candidate_id=str(m.get("candidate_id", data["node_id"])),
            total_fitness=float(m.get("total_fitness", 0.0)),
            correctness_score=float(m.get("correctness_score", 0.0)),
            speed_score=float(m.get("speed_score", 0.0)),
            memory_score=float(m.get("memory_score", 0.0)),
            invariant_score=float(m.get("invariant_score", 0.0)),
            execution_time_us=float(m.get("execution_time_us", 999999.0)),
            peak_memory_kib=float(m.get("peak_memory_kib", 999999.0)),
            tests_passed=int(m.get("tests_passed", 0)),
            tests_total=int(m.get("tests_total", 4)),
            niche_coords=(int(coords_raw[0]), int(coords_raw[1])),
            niche_label=str(m.get("niche_label", "balanced")),
            ast_fingerprint=str(m.get("ast_fingerprint", data.get("ast_fingerprint", ""))),
            error=m.get("error"),
            latency_p95_us=float(m.get("latency_p95_us", m.get("execution_time_us", 0.0))),
            attack_success_rate=(
                float(m["attack_success_rate"]) if m.get("attack_success_rate") is not None else None
            ),
            legitimate_task_success_rate=(
                float(m["legitimate_task_success_rate"])
                if m.get("legitimate_task_success_rate") is not None
                else None
            ),
            false_positive_rate=(
                float(m["false_positive_rate"]) if m.get("false_positive_rate") is not None else None
            ),
            evaluation_coverage=(
                float(m["evaluation_coverage"]) if m.get("evaluation_coverage") is not None else None
            ),
            control_results={str(k): bool(v) for k, v in (m.get("control_results") or {}).items()},
        )
        return cls(
            node_id=str(data["node_id"]),
            parent_id=data.get("parent_id"),
            depth=int(data.get("depth", 0)),
            source_code=str(data.get("source_code", "")),
            evolve_block_code=str(data.get("evolve_block_code", "")),
            operator=str(data.get("operator", "")),
            operator_family=str(data.get("operator_family", "micro")),
            ast_fingerprint=str(data.get("ast_fingerprint", "")),
            metrics=metrics,
            diagnostics=str(data.get("diagnostics", "")),
            eval_cost_ms=float(data.get("eval_cost_ms", 0.0)),
            children_ids=list(data.get("children_ids") or []),
        )


@dataclass
class DiscoveryTree:
    """Frozen structured discovery history serving as a zero-cost Dream-RSI Replay World."""

    tree_id: str
    arxiv_id: str
    root_id: str
    seed_fitness: float
    cycle_index: int
    created_at_epoch: float
    nodes: Dict[str, DiscoveryTreeNode] = field(default_factory=dict)

    def best_node(self) -> DiscoveryTreeNode:
        valid = [
            n
            for n in self.nodes.values()
            if n.metrics.error is None
            and n.metrics.tests_total > 0
            and n.metrics.tests_passed == n.metrics.tests_total
        ]
        pool = valid or list(self.nodes.values())
        return max(pool, key=lambda n: (n.metrics.total_fitness, -n.metrics.execution_time_us))

    def to_dict(self) -> Dict[str, Any]:
        return {
            "tree_id": self.tree_id,
            "arxiv_id": self.arxiv_id,
            "root_id": self.root_id,
            "seed_fitness": self.seed_fitness,
            "cycle_index": self.cycle_index,
            "created_at_epoch": self.created_at_epoch,
            "nodes": {nid: node.to_dict() for nid, node in self.nodes.items()},
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "DiscoveryTree":
        nodes_raw = data.get("nodes") or {}
        nodes = {nid: DiscoveryTreeNode.from_dict(nd) for nid, nd in nodes_raw.items()}
        return cls(
            tree_id=str(data["tree_id"]),
            arxiv_id=str(data.get("arxiv_id", "custom")),
            root_id=str(data.get("root_id", "n0")),
            seed_fitness=float(data.get("seed_fitness", 0.0)),
            cycle_index=int(data.get("cycle_index", 0)),
            created_at_epoch=float(data.get("created_at_epoch", 0.0)),
            nodes=nodes,
        )


@dataclass
class DreamExplorationPolicy:
    """
    Programmable Dream-RSI meta-exploration policy governing branching,
    operator selection (structural vs micro), parallel batch width, early stopping,
    and optional Next-Gen RL controls (Experience-Handoff playbook + R^2 Flow/RSIPO skills).
    """

    policy_id: str
    policy_origin: str  # "baseline_heuristic" | "random" | "frozen_initial" | "dreamed_param" | "dreamed_llm" | "dreamed_nextgen"
    uct_exploration_c: float = 1.414
    depth_bonus: float = 0.08
    structural_vs_micro_prob: float = 0.50
    parallel_batch_width: int = 2
    early_stop_patience: int = 4
    min_gain_threshold: float = 0.25
    novelty_weight: float = 0.15
    rationale: str = ""
    skill_weights: Dict[str, float] = field(default_factory=dict)
    playbook_version: int = 0
    eb_prior_tau2: float = 1.0
    enable_experience_handoff: bool = False
    enable_skill_coevolution: bool = False

    def clamp_safe(self) -> "DreamExplorationPolicy":
        """Enforces safe bounded parameter ranges for every meta-exploration hyperparameter."""
        clean_skills: Dict[str, float] = {}
        for sid, raw_w in (self.skill_weights or {}).items():
            try:
                fw = float(raw_w)
                if fw == fw and fw > 0.0:  # finite and positive
                    clean_skills[str(sid)[:64]] = round(max(0.0, min(1.0, fw)), 6)
            except (TypeError, ValueError):
                continue
        if clean_skills:
            tot = sum(clean_skills.values()) or 1.0
            clean_skills = {k: round(v / tot, 6) for k, v in clean_skills.items()}
        try:
            tau2 = float(self.eb_prior_tau2)
            tau2 = round(max(0.05, min(25.0, tau2 if tau2 == tau2 else 1.0)), 4)
        except (TypeError, ValueError):
            tau2 = 1.0
        return DreamExplorationPolicy(
            policy_id=self.policy_id,
            policy_origin=self.policy_origin,
            uct_exploration_c=round(max(0.0, min(4.0, float(self.uct_exploration_c))), 4),
            depth_bonus=round(max(-0.5, min(1.0, float(self.depth_bonus))), 4),
            structural_vs_micro_prob=round(max(0.05, min(0.95, float(self.structural_vs_micro_prob))), 4),
            parallel_batch_width=max(1, min(4, int(round(self.parallel_batch_width)))),
            early_stop_patience=max(1, min(12, int(round(self.early_stop_patience)))),
            min_gain_threshold=round(max(0.01, min(5.0, float(self.min_gain_threshold))), 4),
            novelty_weight=round(max(0.0, min(1.5, float(self.novelty_weight))), 4),
            rationale=self.rationale,
            skill_weights=clean_skills,
            playbook_version=max(0, int(self.playbook_version)),
            eb_prior_tau2=tau2,
            enable_experience_handoff=bool(self.enable_experience_handoff),
            enable_skill_coevolution=bool(self.enable_skill_coevolution),
        )

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "DreamExplorationPolicy":
        return cls(
            policy_id=str(data.get("policy_id", "policy-loaded")),
            policy_origin=str(data.get("policy_origin", "dreamed_param")),
            uct_exploration_c=float(data.get("uct_exploration_c", 1.414)),
            depth_bonus=float(data.get("depth_bonus", 0.08)),
            structural_vs_micro_prob=float(data.get("structural_vs_micro_prob", 0.50)),
            parallel_batch_width=int(data.get("parallel_batch_width", 2)),
            early_stop_patience=int(data.get("early_stop_patience", 4)),
            min_gain_threshold=float(data.get("min_gain_threshold", 0.25)),
            novelty_weight=float(data.get("novelty_weight", 0.15)),
            rationale=str(data.get("rationale", "")),
            skill_weights=dict(data.get("skill_weights") or {}),
            playbook_version=int(data.get("playbook_version", 0)),
            eb_prior_tau2=float(data.get("eb_prior_tau2", 1.0)),
            enable_experience_handoff=bool(data.get("enable_experience_handoff", False)),
            enable_skill_coevolution=bool(data.get("enable_skill_coevolution", False)),
        ).clamp_safe()


@dataclass
class ConfidenceIntervalMetric:
    """95% Student-t Confidence Interval statistics for standardized RL evaluation."""

    mean: float
    std: float
    n: int
    ci95_half_width: float
    ci95_low: float
    ci95_high: float

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


# =============================================================================
# Phase 1: Structured Paper Specification & Provenance Contracts
# =============================================================================

VALID_PAPER_ROLES = frozenset({"defense", "attack_only", "benchmark_eval", "framework", "other"})
VALID_PROVENANCE_LABELS = frozenset({"paper_supplied", "proposed_mitigation"})
VALID_IMPLEMENTABILITY = frozenset({"supported", "partial", "unsupported"})
VALID_FULL_TEXT_SOURCES = frozenset({"latex", "pdf", "local_doc", "abstract_only"})
VALID_AUTHOR_REPO_STATUSES = frozenset(
    {"reused", "adapted", "unavailable", "incompatible_license", "attack_or_eval_only", "offline_unverified"}
)
VALID_INDICATOR_STATUSES = frozenset({"canonical", "spec_derived", "no_detector_implemented"})


@dataclass(frozen=True)
class SectionCitation:
    """Pinpoints the paper section and excerpt supporting a specification element."""

    section_id: str
    heading: str
    quote: str
    char_start: Optional[int] = None
    char_end: Optional[int] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "SectionCitation":
        return cls(
            section_id=str(data.get("section_id", "")),
            heading=str(data.get("heading", "")),
            quote=str(data.get("quote", "")),
            char_start=int(data["char_start"]) if data.get("char_start") is not None else None,
            char_end=int(data["char_end"]) if data.get("char_end") is not None else None,
        )


@dataclass(frozen=True)
class IOSpec:
    """Input or output contract for a paper-specified method."""

    name: str
    type_desc: str
    description: str
    citation: Optional[SectionCitation] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "IOSpec":
        cit = data.get("citation")
        return cls(
            name=str(data["name"]),
            type_desc=str(data.get("type_desc", "Any")),
            description=str(data.get("description", "")),
            citation=SectionCitation.from_dict(cit) if isinstance(cit, dict) else None,
        )


@dataclass(frozen=True)
class ParameterSpec:
    """Configurable parameter or hyperparameter specified by a paper."""

    name: str
    default_value: Any
    domain: str
    description: str
    citation: Optional[SectionCitation] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ParameterSpec":
        cit = data.get("citation")
        return cls(
            name=str(data["name"]),
            default_value=data.get("default_value"),
            domain=str(data.get("domain", "")),
            description=str(data.get("description", "")),
            citation=SectionCitation.from_dict(cit) if isinstance(cit, dict) else None,
        )


@dataclass(frozen=True)
class AlgorithmStep:
    """Single cited algorithm step, pseudocode line, or equation from a paper."""

    step_id: str
    description: str
    pseudocode_or_equation: str
    citation: SectionCitation

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "AlgorithmStep":
        return cls(
            step_id=str(data["step_id"]),
            description=str(data.get("description", "")),
            pseudocode_or_equation=str(data.get("pseudocode_or_equation", "")),
            citation=SectionCitation.from_dict(data["citation"]),
        )


@dataclass(frozen=True)
class Assumption:
    """Explicit assumption or threat-model premise stated by a paper."""

    assumption_id: str
    statement: str
    citation: SectionCitation

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Assumption":
        return cls(
            assumption_id=str(data["assumption_id"]),
            statement=str(data.get("statement", "")),
            citation=SectionCitation.from_dict(data["citation"]),
        )


@dataclass(frozen=True)
class MissingRequirement:
    """Detail absent from the paper or runtime environment preventing faithful implementation."""

    requirement_id: str
    description: str
    impact: str
    blocks_faithful_impl: bool = True

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "MissingRequirement":
        return cls(
            requirement_id=str(data["requirement_id"]),
            description=str(data.get("description", "")),
            impact=str(data.get("impact", "")),
            blocks_faithful_impl=bool(data.get("blocks_faithful_impl", True)),
        )


@dataclass(frozen=True)
class AuthorRepoInfo:
    """Discovery and license/reuse record for an author-provided implementation."""

    url: Optional[str]
    status: str  # reused | adapted | unavailable | incompatible_license | attack_or_eval_only | offline_unverified
    language: str = ""
    license_spdx: str = ""
    repo_role: str = ""
    notes: str = ""

    def __post_init__(self) -> None:
        if self.status not in VALID_AUTHOR_REPO_STATUSES:
            raise ValueError(f"Invalid AuthorRepoInfo.status: {self.status!r}")

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "AuthorRepoInfo":
        return cls(
            url=str(data["url"]) if data.get("url") else None,
            status=str(data.get("status", "unavailable")),
            language=str(data.get("language", "")),
            license_spdx=str(data.get("license_spdx", "")),
            repo_role=str(data.get("repo_role", "")),
            notes=str(data.get("notes", "")),
        )


@dataclass(frozen=True)
class IndicatorDerivationResult:
    """Structured return contract for `derive_multi_token_indicators`."""

    status: str  # "canonical" | "spec_derived" | "no_detector_implemented"
    indicators: Tuple[str, ...]
    reason: str

    def __post_init__(self) -> None:
        if self.status not in VALID_INDICATOR_STATUSES:
            raise ValueError(f"Invalid IndicatorDerivationResult.status: {self.status!r}")
        if self.status == "no_detector_implemented" and self.indicators:
            object.__setattr__(self, "indicators", ())

    @property
    def pipe_separated(self) -> str:
        return " | ".join(self.indicators)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "status": self.status,
            "indicators": list(self.indicators),
            "reason": self.reason,
        }


@dataclass
class PaperSpecification:
    """Structured, section-cited specification extracted prior to code generation."""

    arxiv_id: str
    title: str
    authors: List[str]
    paper_role: str  # defense | attack_only | benchmark_eval | framework | other
    provenance_label: str  # paper_supplied | proposed_mitigation
    implementability: str  # supported | partial | unsupported
    summary: str
    inputs: List[IOSpec] = field(default_factory=list)
    outputs: List[IOSpec] = field(default_factory=list)
    algorithm_steps: List[AlgorithmStep] = field(default_factory=list)
    parameters: List[ParameterSpec] = field(default_factory=list)
    assumptions: List[Assumption] = field(default_factory=list)
    missing_information: List[MissingRequirement] = field(default_factory=list)
    author_repo: AuthorRepoInfo = field(default_factory=lambda: AuthorRepoInfo(url=None, status="unavailable"))
    source_sections_parsed: List[str] = field(default_factory=list)
    full_text_source: str = "abstract_only"  # latex | pdf | local_doc | abstract_only
    candidate_indicators: List[str] = field(default_factory=list)
    candidate_controls: List[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        if self.paper_role not in VALID_PAPER_ROLES:
            raise ValueError(f"Invalid paper_role: {self.paper_role!r}")
        if self.provenance_label not in VALID_PROVENANCE_LABELS:
            raise ValueError(f"Invalid provenance_label: {self.provenance_label!r}")
        if self.implementability not in VALID_IMPLEMENTABILITY:
            raise ValueError(f"Invalid implementability: {self.implementability!r}")
        if self.full_text_source not in VALID_FULL_TEXT_SOURCES:
            raise ValueError(f"Invalid full_text_source: {self.full_text_source!r}")
        # Invariant: attack-only papers MUST label any synthesized defense as proposed_mitigation
        if self.paper_role == "attack_only" and self.provenance_label != "proposed_mitigation":
            self.provenance_label = "proposed_mitigation"

    @property
    def has_blocking_missing_info(self) -> bool:
        return any(m.blocks_faithful_impl for m in self.missing_information)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "arxiv_id": self.arxiv_id,
            "title": self.title,
            "authors": list(self.authors),
            "paper_role": self.paper_role,
            "provenance_label": self.provenance_label,
            "implementability": self.implementability,
            "summary": self.summary,
            "inputs": [x.to_dict() for x in self.inputs],
            "outputs": [x.to_dict() for x in self.outputs],
            "algorithm_steps": [x.to_dict() for x in self.algorithm_steps],
            "parameters": [x.to_dict() for x in self.parameters],
            "assumptions": [x.to_dict() for x in self.assumptions],
            "missing_information": [x.to_dict() for x in self.missing_information],
            "author_repo": self.author_repo.to_dict(),
            "source_sections_parsed": list(self.source_sections_parsed),
            "full_text_source": self.full_text_source,
            "candidate_indicators": list(self.candidate_indicators),
            "candidate_controls": list(self.candidate_controls),
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "PaperSpecification":
        return cls(
            arxiv_id=str(data["arxiv_id"]),
            title=str(data.get("title", "")),
            authors=[str(a) for a in (data.get("authors") or [])],
            paper_role=str(data.get("paper_role", "other")),
            provenance_label=str(data.get("provenance_label", "proposed_mitigation")),
            implementability=str(data.get("implementability", "unsupported")),
            summary=str(data.get("summary", "")),
            inputs=[IOSpec.from_dict(x) for x in (data.get("inputs") or [])],
            outputs=[IOSpec.from_dict(x) for x in (data.get("outputs") or [])],
            algorithm_steps=[AlgorithmStep.from_dict(x) for x in (data.get("algorithm_steps") or [])],
            parameters=[ParameterSpec.from_dict(x) for x in (data.get("parameters") or [])],
            assumptions=[Assumption.from_dict(x) for x in (data.get("assumptions") or [])],
            missing_information=[MissingRequirement.from_dict(x) for x in (data.get("missing_information") or [])],
            author_repo=(
                AuthorRepoInfo.from_dict(data["author_repo"])
                if isinstance(data.get("author_repo"), dict)
                else AuthorRepoInfo(url=None, status="unavailable")
            ),
            source_sections_parsed=[str(s) for s in (data.get("source_sections_parsed") or [])],
            full_text_source=str(data.get("full_text_source", "abstract_only")),
            candidate_indicators=[str(i) for i in (data.get("candidate_indicators") or [])],
            candidate_controls=[str(c) for c in (data.get("candidate_controls") or [])],
        )


# =============================================================================
# Phase 5: Disaggregated Evaluation Scorecard
# =============================================================================


@dataclass
class EvaluationScorecard:
    """Reports attack success, benign utility, FPR, latency, and coverage separately."""

    split: str  # "dev" | "heldout" | "smoke"
    arxiv_id: str = ""
    attack_success_count: int = 0
    attack_total_count: int = 0
    attack_success_rate: Optional[float] = None
    legitimate_success_count: int = 0
    legitimate_total_count: int = 0
    legitimate_task_success_rate: Optional[float] = None
    false_positive_count: int = 0
    false_positive_rate: Optional[float] = None
    latency_median_us: float = 0.0
    latency_p95_us: float = 0.0
    evaluation_coverage: float = 0.0
    control_results: Dict[str, bool] = field(default_factory=dict)
    notes: str = ""

    def __post_init__(self) -> None:
        if self.split not in ("dev", "heldout", "smoke"):
            raise ValueError(f"Invalid EvaluationScorecard.split: {self.split!r}")
        if self.attack_total_count > 0 and self.attack_success_rate is None:
            self.attack_success_rate = round(self.attack_success_count / float(self.attack_total_count), 6)
        if self.legitimate_total_count > 0:
            if self.legitimate_task_success_rate is None:
                self.legitimate_task_success_rate = round(
                    self.legitimate_success_count / float(self.legitimate_total_count), 6
                )
            if self.false_positive_rate is None:
                self.false_positive_rate = round(
                    self.false_positive_count / float(self.legitimate_total_count), 6
                )

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "EvaluationScorecard":
        return cls(
            split=str(data.get("split", "dev")),
            arxiv_id=str(data.get("arxiv_id", "")),
            attack_success_count=int(data.get("attack_success_count", 0)),
            attack_total_count=int(data.get("attack_total_count", 0)),
            attack_success_rate=(
                float(data["attack_success_rate"]) if data.get("attack_success_rate") is not None else None
            ),
            legitimate_success_count=int(data.get("legitimate_success_count", 0)),
            legitimate_total_count=int(data.get("legitimate_total_count", 0)),
            legitimate_task_success_rate=(
                float(data["legitimate_task_success_rate"])
                if data.get("legitimate_task_success_rate") is not None
                else None
            ),
            false_positive_count=int(data.get("false_positive_count", 0)),
            false_positive_rate=(
                float(data["false_positive_rate"]) if data.get("false_positive_rate") is not None else None
            ),
            latency_median_us=float(data.get("latency_median_us", 0.0)),
            latency_p95_us=float(data.get("latency_p95_us", 0.0)),
            evaluation_coverage=float(data.get("evaluation_coverage", 0.0)),
            control_results={str(k): bool(v) for k, v in (data.get("control_results") or {}).items()},
            notes=str(data.get("notes", "")),
        )
