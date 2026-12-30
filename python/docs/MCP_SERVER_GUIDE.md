# ArXiv-to-Code Universal MCP Server Guide

The **ArXiv-to-Code MCP Server** (`mcp_server.py` or `python arixv_to_code.py --mcp`) exposes **16 specialized tools** over the Model Context Protocol (stdio JSON-RPC 2.0), enabling any AI IDE or desktop agent (Google Antigravity, Cursor, VS Code, Windsurf, Claude Desktop, Zed) to search arXiv, run 3-class Google LangExtract grounding, synthesize spec-first Python code, route/install local models via ModelFusion DynaRot, evolve code with `ShinkaEvolve` + `OpenEvolve`, run Dream-RSI / Next-Gen ACE-RL / RSIPO / DAPO RLVR, execute the local autoresearch paper ratchet, verify code via Deterministic + LLM/Panel Judges, and discharge formal proofs across all 8 prover ecosystems.

---

## 1. IDE & Agent Configuration Snippets

### Google Antigravity / Claude Desktop / Cursor / Windsurf (`mcp.json`)
```json
{
  "mcpServers": {
    "arxiv-to-code": {
      "command": "python",
      "args": ["d:\\harfile\\arixiv-to-code\\mcp_server.py"],
      "env": {
        "LOCAL_OLLAMA_ENDPOINT": "http://127.0.0.1:11434"
      }
    }
  }
}
```

---

## 2. Complete 16-Tool Reference Catalog

### Tool 1: `arxiv_to_code_status`
Returns server health, Python/LangExtract/arXiv package versions, active ModelFusion DynaRot hardware tier and model split, ranking factor weights, and novelty blacklist.
- **Arguments**: None

### Tool 2: `dynarot_hardware_route_and_install`
Probes live runtime free RAM (`free_ram_gb`), free GPU VRAM (`free_vram_mb`), and free disk headroom (`free_disk_gb`), computes the 4-objective Pareto front and geometric knee-point model, splits compute between `shinka_heavy_reasoning_model` and `openevolve_fast_mutation_model`, and optionally installs Ollama (`auto_install_ollama=True`), starts `ollama serve` detached, and dynamically streams missing resource-fitted models via `/api/pull`.
- **Arguments**:
  - `prompt` (`str`, default: `"Synthesize production Python code from arXiv paper and evolve with ShinkaEvolve + OpenEvolve"`)
  - `model_family` (`str`, default: `"auto"` — `"auto"`, `"glm"`, `"qwen"`, `"gemma"`)
  - `auto_install_models` (`bool`, default: `False`)
  - `auto_install_ollama` (`bool`, default: `False`)
  - `explicit_models` (`str`, default: `""` — optional comma-separated tags, e.g. `"glm4:9b,deepseek-r1:7b"`)
  - `prefer_vram_resident` (`bool`, default: `True`)
  - `override_free_ram_gb` (`float | None`, default: `None`)
  - `override_free_vram_mb` (`float | None`, default: `None`)
  - `override_free_disk_gb` (`float | None`, default: `None`)

### Tool 3: `search_and_rank_arxiv_papers`
Searches arXiv, applies strict novelty filtering (`only_novel_enhancements=True`), extracts 3-class character-grounded spans, ranks papers `0–100`, synthesizes production Python code for each paper, and optionally evolves each module when `evolve=True`.
- **Arguments**:
  - `query` (`str`, default: `"LLM agent sandbox escape breakout"`)
  - `max_results` (`int`, default: `5`)
  - `min_score` (`float`, default: `0.0`)
  - `only_novel_enhancements` (`bool`, default: `True`)
  - `evolve` (`bool`, default: `False`)
  - `evolve_mode` (`str`, default: `"hybrid"`)

### Tool 4: `extract_document_langextract`
Extracts 3-class source-grounded spans (`breakout_vector`, `mathematical_formulation`, `defense_countermeasure`) with exact `CharInterval(start_pos, end_pos)` character offsets from an arXiv ID or local file path (`.pdf`, `.txt`, `.md`, `.tex`) and optionally writes an interactive HTML visualization report (respecting `ARXIV_TO_CODE_ALLOWED_DOC_ROOT` / `ARXIV_TO_CODE_ALLOWED_OUTPUT_ROOT`).
- **Arguments**:
  - `arxiv_id_or_path` (`str`, default: `"2603.02277"`)
  - `output_html_path` (`str`, default: `""`)
  - `use_google_langextract_llm` (`bool`, default: `False`)

### Tool 5: `generate_python_code_from_paper`
Synthesizes a complete, runnable, zero-mock Python module (with `# EVOLVE-BLOCK-START` / `# EVOLVE-BLOCK-END` markers, deterministic benchmark harness, and `unittest` test suite) from an arXiv ID, optionally writing files to `output_dir`, evolving with `ShinkaEvolve` + `OpenEvolve`, optimizing with Dream-RSI RL, verifying with LLM/Lean 4, and auto-repairing failures.
- **Arguments**:
  - `arxiv_id` (`str`, default: `"2608.15888"`)
  - `output_dir` (`str`, default: `""`)
  - `evolve` (`bool`, default: `False`)
  - `evolve_mode` (`str`, default: `"hybrid"`)
  - `generations` (`int`, default: `4`)
  - `use_rl` (`bool`, default: `False`)
  - `rl_cycles` (`int`, default: `3`)
  - `verify_llm` (`bool`, default: `False`)
  - `verify_model` (`str`, default: `""`)
  - `auto_repair` (`bool`, default: `False`)
  - `max_repair_attempts` (`int`, default: `3`)
  - `verify_lean` (`bool`, default: `False`)
  - `allow_unsandboxed` (`bool`, default: `False`)

### Tool 6: `evolve_python_code`
Runs `evolve_count` cycles of the combined **ShinkaEvolve + OpenEvolve** evolutionary search pipeline on a standalone Python program (or synthesizes one from `arxiv_id` if `python_source_code` is empty).
- **Arguments**:
  - `arxiv_id` (`str`, default: `"2603.02277"`)
  - `python_source_code` (`str`, default: `""`)
  - `evolve_mode` (`str`, default: `"hybrid"` — `"sequential"`, `"parallel"`, or `"hybrid"`)
  - `generations` (`int`, default: `4`)
  - `num_islands` (`int`, default: `3`)
  - `evolve_count` (`int`, default: `1`)
  - `elites_dir` (`str`, default: `""`)

### Tool 7: `audit_defense_coverage`
Evaluates grounded extractions from an arXiv paper across Python and multi-ring containment boundaries (`python_runtime`, `oshoosiclaw`, `killswitch`, `octopus`) and returns coverage metrics + synthesized Python code.
- **Arguments**:
  - `arxiv_id` (`str`, default: `"2603.02277"`)
  - `targets` (`list[str] | None`, default: `None`)

### Tool 8: `run_langgraph_arxiv_to_code_swarm`
Executes the 4-Arm HMAC-SHA256 signed ArXiv-to-Code Swarm (`arm_1_arxiv_scout` $\to$ `arm_2_langextract_grounder` $\to$ `arm_3_python_code_synthesizer` $\to$ `arm_4_shinka_openevolve_optimizer` $\to$ post-evolution verification).
- **Arguments**:
  - `query` (`str`, default: `"LLM agent sandbox escape breakout"`)
  - `arxiv_id` (`str`, default: `"2603.02277"`)
  - `max_results` (`int`, default: `3`)
  - `min_score` (`float`, default: `0.0`)
  - `only_novel_enhancements` (`bool`, default: `True`)
  - `evolve_mode` (`str`, default: `"hybrid"`)

### Tool 9: `verify_generated_python_code`
Verifies generated or evolved Python code against the arXiv paper's grounded spans, mathematical formulations, and security invariants using a fail-closed Layer-1 Gate (AST + Security + Ruff + `mypy --strict` + Property-Based Fuzzing + `pytest`) combined with a single Open-Weight LLM Judge or **ModelFusion Panel-of-Models** (`use_panel=True`), optional Lean 4 `formal-papers` verification (`verify_lean=True`), and optional iterative `auto_repair=True`.
- **Arguments**:
  - `arxiv_id` (`str`, default: `"2603.02277"`)
  - `python_source_code` (`str`, default: `""`)
  - `verify_model` (`str`, default: `""`)
  - `enable_llm` (`bool`, default: `True`)
  - `use_panel` (`bool`, default: `False`)
  - `panel_size` (`int | None`, default: `None`)
  - `panel_models` (`str`, default: `""`)
  - `panel_mode` (`str`, default: `"multi-model"` — `"multi-model"` or `"multi-sample"`)
  - `auto_provision` (`bool`, default: `False`)
  - `auto_repair` (`bool`, default: `False`)
  - `max_repair_attempts` (`int`, default: `3`)
  - `verify_lean` (`bool`, default: `False`)
  - `formal_papers_dir` (`str`, default: `""`)
  - `allow_unsandboxed` (`bool`, default: `False`)

### Tool 10: `optimize_code_with_dream_rsi_rl`
Runs **Dream-RSI Reinforcement Learning** (`arXiv:2609.14858`) over generated Python code: builds real online `DiscoveryTree` rollouts, converts them into frozen zero-cost Replay Worlds, optimizes meta-exploration policies offline via dreaming, explicitly labels the active backend, and returns a 5-baseline matched-seed 95% Student-$t$ CI empirical superiority benchmark.
- **Arguments**:
  - `arxiv_id` (`str`, default: `"2608.15888"`)
  - `python_source_code` (`str`, default: `""`)
  - `rl_cycles` (`int`, default: `3`)
  - `rl_budget` (`int`, default: `12`)
  - `dream_candidates` (`int`, default: `24`)
  - `use_llm_dreaming` (`bool`, default: `False`)
  - `benchmark_seeds` (`int`, default: `7`)
  - `trace_pool_dir` (`str`, default: `""`)

### Tool 11: `provision_lean_and_formal_papers`
Non-interactively provisions Lean 4 (`elan`, `lean`, `lake`) without modifying Windows Registry or persistent PATH, checks/initializes `google-deepmind/formal-papers`, and optionally hydrates prebuilt `.olean` caches sequentially under low-RAM bounds.
- **Arguments**:
  - `toolchain` (`str`, default: `"leanprover/lean4:v4.36.0"`)
  - `auto_install_lean` (`bool`, default: `True`)
  - `formal_papers_dir` (`str`, default: `""`)
  - `auto_clone_formal_papers` (`bool`, default: `False`)
  - `hydrate_cache` (`bool`, default: `False`)
  - `repo_slug` (`str`, default: `"google-deepmind/formal-papers"`)

### Tool 12: `autoresearch_paper_pipeline`
Runs the local autonomous research loop (`--autoresearch`) ratcheting `autoresearch_strategy.json` against the immutable paper corpus while enforcing exact `CharInterval` grounding, strict novelty gating, and Layer-1 deterministic code verification, emitting TSV/JSONL keep/discard audit logs.
- **Arguments**:
  - `max_iterations` (`int`, default: `6`)
  - `budget_seconds` (`float`, default: `60.0`)
  - `use_llm` (`bool`, default: `False`)
  - `output_dir` (`str`, default: `"generated/autoresearch"`)
  - `seed` (`int`, default: `42`)
  - `model_id` (`str`, default: `""`)

### Tool 13: `run_nextgen_rl_rsi_optimization`
Runs Dream-RSI upgraded with **Experience-Handoff RL (ACE-RL, `arXiv:2611.16409`)**, **R²-Flow + RSIPO** verifier-gated Skill-Policy Co-Evolution with Empirical Bayes shrinkage (`arXiv:2609.33867` / `2610.15772`), a 6-policy matched-seed 95% Student-$t$ CI benchmark (`DreamRSI_NextGen`), and optional DAPO / Dr. GRPO RLVR trajectory export.
- **Arguments**:
  - `arxiv_id` (`str`, default: `"2608.15888"`)
  - `python_source_code` (`str`, default: `""`)
  - `rl_cycles` (`int`, default: `3`)
  - `rl_budget` (`int`, default: `10`)
  - `dream_candidates` (`int`, default: `18`)
  - `use_llm_dreaming` (`bool`, default: `False`)
  - `benchmark_seeds` (`int`, default: `5`)
  - `trace_pool_dir` (`str`, default: `""`)
  - `export_dapo_jsonl_path` (`str`, default: `""`)

### Tool 14: `export_rlvr_dapo_trajectories`
Exports frozen Dream-RSI `trace_pool.jsonl` replay worlds into a verifier-scored DAPO / Dr. GRPO RLVR `.jsonl` dataset with Dynamic Group Sampling, Dr. GRPO zero-sum centered advantages, Clip-Higher asymmetric bounds (`[0.80, 1.28]`), and anti-reward-hacking AST evasion quarantine (`-1.0`). Enforces `ARXIV_TO_CODE_ALLOWED_DOC_ROOT` / `ARXIV_TO_CODE_ALLOWED_OUTPUT_ROOT`.
- **Arguments**:
  - `trace_pool_jsonl` (`str`, required)
  - `output_jsonl` (`str`, required)
  - `algorithm` (`str`, default: `"dapo"` — `"dapo"`, `"dr_grpo"`, or `"grpo"`)
  - `eps_low` (`float`, default: `0.20`)
  - `eps_high` (`float`, default: `0.28`)
  - `dynamic_sampling` (`bool`, default: `True`)

### Tool 15: `provision_formal_verifiers`
Detects or non-interactively provisions all 8 formal verification ecosystems (Lean 4 + Lake + Mathlib/CSLib/SciLean/PaperLib, Rocq 9 + MathComp + Opam/Dune, Isabelle/HOL + AFP, F* + Low*/HACL* + Z3, Dafny + Z3, Verus + Z3, Kani + CBMC, and Charon + Aeneas -> Lean 4) strictly in user cache / local Docker images without modifying Windows Registry or persistent PATH.
- **Arguments**:
  - `backends` (`str`, default: `"all"`)
  - `build_docker` (`bool`, default: `True`)
  - `install_afp` (`bool`, default: `True`)
  - `install_scilean` (`bool`, default: `True`)
  - `status_only` (`bool`, default: `False`)

### Tool 16: `verify_code_multi_prover`
Verifies generated Python (and optional Rust) code across Lean 4 (Mathlib/CSLib/SciLean/PaperLib), Rocq + MathComp + Dune + `coqchk`, Isabelle/HOL + AFP, F* + Low*, Dafny (+ `translate py/rs` 100-case differential equivalence oracle), Verus, Kani, and Charon + Aeneas -> Lean 4, optionally delegating orchestration to the compiled pure-Rust `arxiv-verifier-engine` (`use_rust_engine=True`).
- **Arguments**:
  - `arxiv_id` (`str`, default: `"2608.15888"`)
  - `python_source_code` (`str`, default: `""`)
  - `rust_source_code` (`str`, default: `""`)
  - `profile` (`str`, default: `"fast"` — `"fast"`, `"standard"`, `"all"`, or `"exhaustive"`)
  - `backends` (`str`, default: `""`)
  - `require_all_selected` (`bool`, default: `False`)
  - `allow_unsandboxed` (`bool`, default: `False`)
  - `use_rust_engine` (`bool`, default: `False`)
  - `formal_papers_dir` (`str`, default: `""`)
