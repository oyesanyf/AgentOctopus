# ArXiv-to-Code Master Documentation Index & Sitemap

Welcome to the **ArXiv-to-Code** (`arxiv-to-code`) technical documentation index. Every Python module, Rust verifier crate, formal proof workspace, CLI flag, MCP tool, RL algorithm, and evolutionary search stage is indexed below for fast lookup by engineers, RAG pipelines, and AI coding assistants.

---

## 1. Documentation Sitemap

| Document | Path | Primary Topics Covered |
|:---|:---|:---|
| **Root Overview & Quickstart** | [`README.md`](../README.md) | System architecture, Mermaid pipeline graph, quickstart commands, Rust/Lean build instructions, and 16-tool MCP summary. |
| **CLI Reference Manual** | [`docs/CLI_REFERENCE.md`](CLI_REFERENCE.md) | Exhaustive reference for all CLI flags (Discovery, LangExtract, Spec-First Synthesis, Docker Sandbox, DynaRot, ShinkaEvolve/OpenEvolve, Dream-RSI/Next-Gen RL/DAPO, Autoresearch, 8-Ecosystem Multi-Prover Formal Verification, MCP & Test Suites). |
| **Universal MCP Server Guide** | [`docs/MCP_SERVER_GUIDE.md`](MCP_SERVER_GUIDE.md) | Full JSON-RPC 2.0 specification for all **16 registered MCP tools** and copy-paste configurations for Antigravity, Cursor, VS Code, Windsurf, Claude Desktop, and Zed. |
| **ModelFusion DynaRot Routing & Provisioning** | [`docs/DYNAROT_MODEL_ROUTING.md`](DYNAROT_MODEL_ROUTING.md) | Dynamic Available Memory Law (Anti-OOM), 4-objective Pareto front & geometric knee-point selection, UCB1 bandit exploration, and evolutionary compute budget splitting. |
| **ShinkaEvolve + OpenEvolve Architecture** | [`docs/SHINKA_OPENEVOLVE_ARCHITECTURE.md`](SHINKA_OPENEVOLVE_ARCHITECTURE.md) | Shared `# EVOLVE-BLOCK-START` / `# EVOLVE-BLOCK-END` convention, deterministic scoring harness, Sequential Two-Stage Pipeline, and Parallel Cross-Pollinating Ensemble. |
| **Autoresearch Paper Ratchet Program** | [`AUTORESEARCH_PROGRAM.md`](../AUTORESEARCH_PROGRAM.md) | Immutable corpus constraints, keep/discard ratchet rules, and TSV/JSONL logging protocol for `--autoresearch`. |

---

## 2. Source Code Package Index (`src/arxiv_to_code/` — 31 Files)

| Module File | Core Classes & Functions | Responsibility |
|:---|:---|:---|
| [`__init__.py`](../src/arxiv_to_code/__init__.py) | Public API exports (`__version__ = "1.0.0"`) | Top-level package interface and Docker sandbox preset helper (`build_docker_container_runner`). |
| [`__main__.py`](../src/arxiv_to_code/__main__.py) | `main()` entrypoint | Enables `python -m arxiv_to_code`. |
| [`models.py`](../src/arxiv_to_code/models.py) | `SystemHardwareResources`, `DynaRotRoutingDecision`, `CandidateScoreMetrics`, `EvolutionCandidate` | Strictly typed dataclasses for hardware telemetry, routing plans, candidate fitness scores, and evolved programs. |
| [`langextract_engine.py`](../src/arxiv_to_code/langextract_engine.py) | `search_breakout_papers`, `fetch_paper_by_id`, `extract_grounded_breakouts`, `compute_article_rank`, `search_and_rank_articles`, `generate_interactive_html`, `extract_text_from_document_path`, `audit_defense_coverage_multi_target` | arXiv search, strict novelty filtering (`CODEBASE_IMPLEMENTED_PAPERS`), 3-class Google LangExtract character-interval grounding, 0–100 multi-factor ranking, and HTML visualization. |
| [`spec_extractor.py`](../src/arxiv_to_code/spec_extractor.py) | `PaperSpecification`, `extract_paper_specification`, `validate_spec_citations`, `render_traceability_markdown` | Full-text arXiv LaTeX/PDF acquisition and chunked structured-JSON `PaperSpecification` extraction with verbatim citation checks and `proposed_mitigation` provenance enforcement. |
| [`python_code_generator.py`](../src/arxiv_to_code/python_code_generator.py) | `synthesize_production_python_code`, `synthesize_deterministic_scoring_script`, `derive_multi_token_indicators` | Spec-first synthesis of standalone, zero-mock, self-tested Python modules with `# EVOLVE-BLOCK` markers, `# REQ:` traceability tags, meet-semilattice delegation scopes, `destination_url`-bound HMAC-SHA256 seals, and opt-in verified LLM algorithm synthesis (`--synth-llm`). |
| [`controls.py`](../src/arxiv_to_code/controls.py) | Canonical security control implementations | Reference defensive controls backing verified paper implementations (APC, PISanitizer, Adaptive Attacks). |
| [`dynarot.py`](../src/arxiv_to_code/dynarot.py) | `DynaRotModelRouter`, `detect_live_hardware`, `size_models_by_available_memory`, `size_glm_by_hardware`, `calculate_provision_plan`, `compute_pareto_front`, `select_knee_point`, `probe_ollama_models`, `sanitize_model_tag` | ModelFusion DynaRot + QuorumRAG AutoFusion hardware sizing by live available RAM/VRAM/disk, Pareto knee-point routing, UCB1 exploration, and pre-pull downsizing. |
| [`ollama_provisioner.py`](../src/arxiv_to_code/ollama_provisioner.py) | `detect_ollama_executable`, `ensure_ollama_installed`, `ensure_ollama_daemon`, `select_dynamic_provision_targets`, `pull_ollama_model_streaming`, `dynamically_provision_ollama_and_models`, `ensure_models_for_pipeline` | Zero-touch-PATH Ollama auto-installer, detached `ollama serve` launcher, dynamic resource-aware panel target selection, and streaming `/api/pull` with live `tqdm` byte progress bars. |
| [`evolve_engine.py`](../src/arxiv_to_code/evolve_engine.py) | `ShinkaEvolveEngine`, `ShinkaUCBRouter`, `ShinkaMetaScratchpad`, `ShinkaNoveltyArchive`, `OpenEvolveEngine`, `MapElitesGrid`, `evaluate_python_candidate`, `run_combined_shinka_openevolve` | Combined evolutionary engine pairing ShinkaEvolve (structural discovery) and OpenEvolve (multi-island MAP-Elites behavioral fine-tuning) across `sequential`, `parallel`, and `hybrid` modes. |
| [`dream_rsi_engine.py`](../src/arxiv_to_code/dream_rsi_engine.py) | `TraceEnv`, `ReplayWorldPool`, `DreamPolicyOptimizer`, `detect_dream_rsi_backend`, `compute_student_t_ci95`, `run_dream_rsi_empirical_benchmark`, `run_dream_rsi_rl_optimization`, `run_nextgen_rl_rsi_optimization` | Dream-RSI RL (`arXiv:2609.14858`) + Next-Gen RL/RSI orchestration: online `DiscoveryTree` rollouts, frozen zero-cost Replay Worlds (`trace_pool.jsonl`), offline dreaming, and 5/6-baseline 95% Student-$t$ CI superiority benchmarks. |
| [`rl_nextgen.py`](../src/arxiv_to_code/rl_nextgen.py) | `ExperiencePlaybook`, `TraceReflector`, `HandoffCurator`, `VerifiedSkill`, `SkillLibrary`, `empirical_bayes_shrinkage` | Experience-Handoff RL (ACE-RL, `arXiv:2611.16409`) held-out non-degrading curation gate + R²-Flow/RSIPO (`arXiv:2609.33867` / `2610.15772`) verifier-gated skill library, Flow-Share canonical AST dedup, and Empirical Bayes shrinkage. |
| [`rlvr_dapo_grpo.py`](../src/arxiv_to_code/rlvr_dapo_grpo.py) | `DAPOConfig`, `compute_dr_grpo_group_advantages`, `filter_zero_variance_groups`, `compute_dapo_surrogate_loss`, `export_rlvr_dapo_dataset` | DAPO (`Clip-Higher [0.80, 1.28]`, Dynamic Sampling, token-level loss) & Dr. GRPO zero-sum centered advantage RLVR engine with anti-reward-hacking AST evasion quarantine (`-1.0`). |
| [`autoresearch_engine.py`](../src/arxiv_to_code/autoresearch_engine.py) + [`autoresearch_strategy.json`](../src/arxiv_to_code/autoresearch_strategy.json) | `PaperPipelineStrategy`, `run_autoresearch_paper_pipeline` | Local autonomous paper pipeline ratchet with bounded thread parallelism, run-scoped SHA-256 verification caching, and TSV/JSONL keep/discard audit logging. |
| [`llm_verifier.py`](../src/arxiv_to_code/llm_verifier.py) | `CodeVerificationReport`, `run_static_code_linters`, `run_mypy_type_checker`, `run_property_based_fuzzing`, `run_generated_code_pytest`, `run_deterministic_code_verification`, `verify_generated_python_code` | Fail-closed Layer-1 Gate (AST + Security + Ruff/AST Lint + `mypy --strict` + Hypothesis/property fuzzing + subprocess `pytest` + 7 runtime invariants) paired with Layer-2 Open-Weight LLM-as-a-Judge. |
| [`code_repair.py`](../src/arxiv_to_code/code_repair.py) | `AutoRepairResult`, `RepairAttemptRecord`, `auto_repair_generated_code`, `apply_deterministic_code_repairs`, `request_ollama_code_patch` | Iterative Auto-Repair retry loop (`--auto-repair`): feeds Ruff/mypy/fuzz/pytest/LLM failures back to local Ollama + deterministic AST structural patcher with monotonic hill-climbing. |
| [`panel_verifier.py`](../src/arxiv_to_code/panel_verifier.py) | `run_model_panel_verification`, `assemble_verification_panel`, `derive_fusion_model_count`, `calculate_panel_batch_size`, `JudgeAnalysis` | ModelFusion Panel-of-Models verification engine (VRAM-safe batches + minority-preserving Judge Analysis). |
| [`sandbox_runner.py`](../src/arxiv_to_code/sandbox_runner.py) | `build_docker_container_runner`, `ensure_exec_allowed`, `run_python_script_isolated`, `run_candidate_benchmark_isolated` | Hardened OCI container (`docker`/`podman`/`nerdctl`) & scrubbed-env isolated subprocess runner with read-only mounts, `--network=none`, and timeout container reaping. |
| [`eval_runner.py`](../src/arxiv_to_code/eval_runner.py) & [`chain_harness.py`](../src/arxiv_to_code/chain_harness.py) | `CANONICAL_CONTROLS`, `run_dev_evaluation`, `run_heldout_evaluation` | Evidence-gated dev evaluation and aggregate-only external held-out evaluation (`ARXIV_TO_CODE_HELDOUT_DIR`) + multi-step attack-chain scenario harness. |
| [`lean_provisioner.py`](../src/arxiv_to_code/lean_provisioner.py) | `DEFAULT_LEAN_TOOLCHAIN`, `build_lean_process_env`, `get_lean_versions`, `ensure_lean_installed` | Non-interactive Lean 4 v4.36.0 (`elan`) provisioning strictly in `~/.elan` (zero Registry or persistent `PATH` mutation). |
| [`formal_papers_verifier.py`](../src/arxiv_to_code/formal_papers_verifier.py) | `FormalPapersHubIndex`, `verify_generated_code_with_formal_papers`, `hydrate_formal_papers_cache`, `_audit_spec_axioms_with_lean` | `google-deepmind/formal-papers` 42-period-repo routing, companion Lean 4 spec synthesis with 1-to-1 AST coupling, `lake build`, `leanchecker`, and exact standard axiom allowlist auditing. |
| [`proof_obligations.py`](../src/arxiv_to_code/proof_obligations.py) | Proof obligation AST/spec models & synthesis helpers | Extracts structured proof obligations and invariant specifications for cross-prover discharge and CEGAR refinement. |
| [`verifier_provisioner.py`](../src/arxiv_to_code/verifier_provisioner.py) | `detect_all_verifiers`, `provision_verifiers` | Detects and non-interactively provisions all 8 formal verification ecosystems (local user caches + hardened Docker images, zero persistent `PATH` mutation). |
| [`multi_prover_orchestrator.py`](../src/arxiv_to_code/multi_prover_orchestrator.py) | `run_multi_ecosystem_verification` | Bounded-concurrency multi-prover orchestrator across Lean 4, Rocq+MathComp, Isabelle/HOL+AFP, F*+Low*, Dafny (+ differential oracle), Verus, Kani, and Charon+Aeneas, with pure-Rust engine delegation (`--use-rust-verifier`). |
| [`workspace_layout.py`](../src/arxiv_to_code/workspace_layout.py) | `prepare_paper_workspace`, `write_organized_paper_artifacts` | Organizes `generated/` into per-paper folders (`src/`, `eval/`, `evolved/`, `rl/`, `verification_report.json`, LangExtract HTML/JSONL) plus root `INDEX.md` and `MANIFEST.json`. |
| [`progress.py`](../src/arxiv_to_code/progress.py) | `ConsoleSpinner`, `spinner`, `create_progress_bar` | Animated console spinners and `tqdm` percentage progress bars. |
| [`swarm.py`](../src/arxiv_to_code/swarm.py) | `run_langgraph_research_swarm`, `derive_arm_epoch_key`, `sign_and_verify_edge_transition` | 4-Arm HMAC-SHA256 signed Research & Evolution Swarm with constant-time edge verification. |
| [`mcp_server.py`](../src/arxiv_to_code/mcp_server.py) | 16 registered `@server.tool()` handlers + `build_mcp_arg_parser` | Universal stdio JSON-RPC 2.0 MCP server exposing all 16 tools. |
| [`cli.py`](../src/arxiv_to_code/cli.py) | `build_arg_parser`, `normalize_cli_argv`, `run_self_test`, `main` | Unified all-in-one CLI dispatcher invoked by [`arixv_to_code.py`](../arixv_to_code.py) + 10-step automated end-to-end self-test suite. |

---

## 3. Formal Proofs, Pure-Rust Engine, Docker, Scripts & Test Suites

- **Formal Verification Workspaces (`formal/`)**:
  - `formal/lean4/` (`leanprover/lean4:v4.36.0`, `ArxivToCode.lean`, `NextGenRLInvariants.lean` — 7 zero-`sorry`, zero-custom-axiom theorems), `formal/lean4_coupled/` (`ArxivSpec.lean`, `MathlibCSLibSpec.lean`, `SciLeanRiskCheck.lean`), plus `formal/rocq/`, `formal/isabelle/`, `formal/fstar/`, `formal/dafny/`, `formal/verus/`, `formal/kani/`, and `formal/aeneas/`.
- **Pure-Rust Multi-Prover Verification Engine (`rust/arxiv-verifier-engine/`)**:
  - Zero-dependency Rust crate (`discovery.rs`, `json_util.rs`, `kernel.rs`, `obligations.rs`, `orchestrator.rs`, `soundness.rs`, `synthesizer.rs`, `verified_core.rs`) invoked via `--use-rust-verifier`.
- **Scripts (`scripts/`)**:
  - `check_lean_axioms.py`, `provision_verifiers.ps1`, `provision_verifiers.sh`, `run_milestone_3papers.py`, `solo_pr_ship.ps1`.
- **Docker & Eval Suites (`docker/`, `eval_suites/`)**:
  - `docker/Dockerfile.sandbox` (non-root `python:3.12-slim` + `pytest` + `hypothesis`), `eval_suites/dev/` (3 canonical paper suites + shared regressions), `eval_suites/specs/`, and `eval_suites/heldout_schema_smoke/`.
- **Pytest Suites (`tests/` — 24 Files)**:
  - Full unit, integration, security hardening, container sandbox, LLM spec/algo synthesis, autoresearch ratchet, Dream-RSI/Next-Gen RL/DAPO, Lean 4 conformance, and 8-ecosystem multi-prover test suites.

---

## 4. Searchable Keyword & Concept Glossary

- **`3-Class Google LangExtract Grounding`**: Character-exact `CharInterval(start_pos, end_pos)` extraction across `breakout_vector`, `mathematical_formulation`, and `defense_countermeasure`.
- **`Asymmetric Meet-Semilattice (DelegationScope.meet)`**: Algebraic authority attenuation $S_1 \sqcap S_2 = (R_1 \cap R_2, A_1 \cap A_2, D_1 \cap D_2, X_1 \cup X_2)$ synthesized into generated Python modules.
- **`Dynamic Available Memory Law (DynaRot)`**: Invariant that local LLMs are sized strictly against runtime free RAM (`free_ram_gb`) and free GPU VRAM (`free_vram_mb`), never total physical RAM.
- **`EVOLVE-BLOCK Convention`**: Source code markers (`# EVOLVE-BLOCK-START` and `# EVOLVE-BLOCK-END`) shared by `ShinkaEvolve`, `OpenEvolve`, and Dream-RSI/Next-Gen RL.
- **`Experience-Handoff RL (ACE-RL) & R²-Flow/RSIPO`**: Structured trace reflection with held-out non-degrading playbook promotion (`val_candidate > val_incumbent + min_gain`) paired with verifier-gated skill extraction, Flow-Share canonical AST deduplication, and Empirical Bayes shrinkage.
- **`DAPO / Dr. GRPO RLVR`**: Clip-Higher asymmetric bounds (`[0.80, 1.28]`), Dynamic Group Sampling dropping zero-variance groups, zero-sum centered Dr. GRPO advantages, and fail-closed AST evasion quarantine (`-1.0`).
- **`8-Ecosystem Multi-Prover Verification & Pure-Rust Engine`**: Coordinated formal proof discharge and differential oracle verification across Lean 4, Rocq, Isabelle/HOL, F*, Dafny, Verus, Kani, and Charon+Aeneas via Python or `rust/arxiv-verifier-engine`.
