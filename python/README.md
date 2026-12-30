# ArXiv-to-Code (`arxiv-to-code`)

<p align="center">
  <strong>Autonomous arXiv Research Discovery • Google LangExtract 3-Class Source Grounding • Spec-First Paper-to-Python Synthesis • ModelFusion DynaRot Routing • Combined ShinkaEvolve + OpenEvolve • Dream-RSI &amp; Next-Gen RL/DAPO • Autoresearch Paper Ratchet • 8-Ecosystem Multi-Prover Formal Verification &amp; Pure-Rust Engine (CLI &amp; 16-Tool MCP Server)</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.10%2B%20%7C%203.12-blue?style=for-the-badge&logo=python&logoColor=white" alt="Python 3.12" />
  <img src="https://img.shields.io/badge/Rust-arxiv--verifier--engine-ea580c?style=for-the-badge&logo=rust&logoColor=white" alt="Pure-Rust Verifier Engine" />
  <img src="https://img.shields.io/badge/Formal-8--Ecosystem%20Multi--Prover%20%2B%20Lean%204.36-0d9488?style=for-the-badge" alt="8-Ecosystem Multi-Prover Formal Verification" />
  <img src="https://img.shields.io/badge/LangExtract-3--Class%20CharInterval%20Grounding-10b981?style=for-the-badge" alt="Google LangExtract" />
  <img src="https://img.shields.io/badge/ModelFusion-DynaRot%20Pareto%20%2B%20UCB1-8b5cf6?style=for-the-badge" alt="ModelFusion DynaRot" />
  <img src="https://img.shields.io/badge/Evolution-ShinkaEvolve%20%2B%20OpenEvolve-f59e0b?style=for-the-badge" alt="ShinkaEvolve + OpenEvolve" />
  <img src="https://img.shields.io/badge/RL-Dream--RSI%20%2B%20ACE--RL%20%2B%20RSIPO%20%2B%20DAPO-ec4899?style=for-the-badge" alt="Next-Gen RL/RSI & DAPO" />
  <img src="https://img.shields.io/badge/MCP%20Server-16%20Tools%20%7C%20JSON--RPC%202.0-06b6d4?style=for-the-badge" alt="MCP Server 16 Tools" />
</p>

---

## 📚 Indexable Documentation Sitemap

- **[`docs/INDEX.md`](docs/INDEX.md)** — Master Documentation Sitemap, Complete 31-File Package Index, Formal/Rust Layout & Concept Glossary
- **[`docs/CLI_REFERENCE.md`](docs/CLI_REFERENCE.md)** — Complete CLI Flag Reference (Search, LangExtract, Spec-First Synthesis, Docker Sandbox, DynaRot, ShinkaEvolve/OpenEvolve, Dream-RSI/Next-Gen RL/DAPO, Autoresearch, 8-Ecosystem Multi-Prover Formal Verification, MCP & Test Suites)
- **[`docs/MCP_SERVER_GUIDE.md`](docs/MCP_SERVER_GUIDE.md)** — Universal MCP Server Guide (All 16 JSON-RPC 2.0 Tools & IDE Setup for Antigravity, Cursor, VS Code, Windsurf, Claude Desktop)
- **[`docs/DYNAROT_MODEL_ROUTING.md`](docs/DYNAROT_MODEL_ROUTING.md)** — ModelFusion DynaRot Dynamic Available Memory Law, 4-Objective Pareto Knee-Point Selection & Compute Budget Splitting
- **[`docs/SHINKA_OPENEVOLVE_ARCHITECTURE.md`](docs/SHINKA_OPENEVOLVE_ARCHITECTURE.md)** — Combining `ShinkaEvolve` + `OpenEvolve` via `# EVOLVE-BLOCK`, Sequential Two-Stage Pipeline & Parallel Cross-Pollinating Ensemble
- **[`AUTORESEARCH_PROGRAM.md`](AUTORESEARCH_PROGRAM.md)** — Autonomous Paper Grounding, Multi-Factor Ranking & Synthesis Policy Ratchet Specification

---

## 🏛️ System Architecture

```mermaid
flowchart LR
    A["arXiv Search / Paper ID\nor Local PDF/LaTeX Document"] --> B["Google LangExtract + Spec Extractor\n3-Class CharInterval Grounding\n& Chunked PaperSpecification"]
    B --> C["Spec-First Python Synthesizer\nRunnable Production Module\n(# EVOLVE-BLOCK + # REQ Tags)"]
    C --> D{"ModelFusion DynaRot\nLive Free RAM / Free VRAM"}
    D -->|"Evolutionary Search"| E["ShinkaEvolve + OpenEvolve\nUCB1 + Meta-Scratchpad\n+ Multi-Island MAP-Elites"]
    D -->|"RL / RSI & Autoresearch"| F["Dream-RSI + Next-Gen RL\nACE-RL Playbooks + RSIPO Skills\n+ DAPO/Dr.GRPO + Autoresearch"]
    E --> V["Fail-Closed Verification & Auto-Repair\nDocker Sandbox + Ruff + Mypy --strict\n+ Hypothesis Fuzz + Panel LLM"]
    F --> V
    V --> P["8-Ecosystem Multi-Prover Suite\n& Pure-Rust arxiv-verifier-engine\nLean 4 • Rocq • Isabelle • F*\nDafny • Verus • Kani • Aeneas"]
    P --> G["Organized generated/ Workspace\nINDEX.md + MANIFEST.json + Champion\n+ verification_report.json + Proofs"]
```

### Core Capabilities

1. **arXiv Research Discovery & 0–100 Multi-Factor Ranking (`langextract_engine.py`)**:
   - Searches arXiv, enforces strict novelty gating against already-implemented papers (`CODEBASE_IMPLEMENTED_PAPERS`), detects verified GitHub/GitLab repositories (`+20 pt` bonus), and ranks papers across Grounded Vector Density (`35 pts`), Severity Tier (`30 pts`), Empirical & Mathematical Rigor (`20 pts`), and Temporal Recency (`15 pts`).
2. **3-Class Google LangExtract Grounding & Chunked Spec Extraction (`langextract_engine.py`, `spec_extractor.py`)**:
   - Anchors every extraction (`breakout_vector`, `mathematical_formulation`, `defense_countermeasure`) to exact character offsets (`CharInterval(start_pos, end_pos)`), renders interactive HTML via `langextract.visualize()`, and optionally downloads full LaTeX/PDF source (`--fetch-full-text`) for chunked structured-JSON `PaperSpecification` extraction (`--extract-spec-llm`) with verbatim citation validation.
3. **Zero-Mock Spec-First Paper-to-Python Synthesis (`python_code_generator.py`)**:
   - Synthesizes standalone, runnable, self-tested Python modules with `# EVOLVE-BLOCK-START` / `# EVOLVE-BLOCK-END` kernels and `# REQ:` traceability tags—implementing asymmetric meet-semilattice delegation scopes ($S_1 \sqcap S_2$), constant-time HMAC-SHA256 envelope seals (with `destination_url` binding), pairwise session composition guards, and conformal Doob submartingale kernels, plus opt-in verification-gated LLM algorithm synthesis (`--synth-llm`) for arbitrary implementable papers.
4. **ModelFusion DynaRot Dynamic Hardware Sizing & Auto-Provisioning (`dynarot.py`, `ollama_provisioner.py`)**:
   - Sizes local models strictly by **live available free RAM** and **free GPU VRAM** (never total RAM) and splits compute between heavy reasoning models for `ShinkaEvolve` and fast lightweight mutation models for `OpenEvolve`:
     - **Free RAM $\ge 48\text{ GB}$ OR Free VRAM $\ge 24\text{ GB}$**: Primary `qwen2.5:32b` | Shinka Heavy: `qwen2.5:32b` | OpenEvolve Fast: `qwen2.5:7b`
     - **Free RAM $\ge 24\text{ GB}$ OR Free VRAM $\ge 14\text{ GB}$**: Primary `qwen2.5:14b` | Shinka Heavy: `qwen2.5:14b` | OpenEvolve Fast: `qwen2.5:3b`
     - **Free RAM $\ge 12\text{ GB}$ OR Free VRAM $\ge 4.5\text{ GB}$**: Primary `qwen2.5:7b` | Shinka Heavy: `qwen2.5:7b` | OpenEvolve Fast: `qwen2.5:1.5b`
     - **Free RAM $\ge 6\text{ GB}$ OR Free VRAM $\ge 2\text{ GB}$**: Primary `qwen2.5:3b` | Shinka Heavy: `qwen2.5:3b` | OpenEvolve Fast: `qwen2.5:1.5b`
     - **Free RAM $< 6\text{ GB}$**: Primary `qwen2.5:1.5b` | Shinka Heavy: `qwen2.5:1.5b` | OpenEvolve Fast: `qwen2.5:0.5b`
5. **Combined `--evolves` Pairing `ShinkaEvolve` + `OpenEvolve` (`evolve_engine.py`)**:
   - Supports `sequential`, `parallel`, and `hybrid` modes across `--evolve-count <N>` rounds with UCB1 bandit routing, Meta-Scratchpad, canonical AST novelty rejection, and multi-island 2D MAP-Elites grids (Execution Speed vs. Peak Memory).
6. **Dream-RSI & Next-Gen RL/RSI + DAPO/Dr.GRPO RLVR (`dream_rsi_engine.py`, `rl_nextgen.py`, `rlvr_dapo_grpo.py`)**:
   - Combines **Dream-RSI** (`arXiv:2609.14858`) evolving zero-cost Replay Worlds with **Experience-Handoff RL (ACE-RL, `arXiv:2611.16409`)** held-out non-degrading playbooks, **R²-Flow + RSIPO (`arXiv:2609.33867` / `2610.15772`)** verifier-gated skill co-evolution with Empirical Bayes shrinkage, **DAPO / Dr. GRPO RLVR** (`Clip-Higher [0.80, 1.28]`, Dynamic Sampling, zero-sum centered advantages, anti-reward-hacking quarantine `-1.0`), and a **6-policy matched-seed 95% Student-$t$ CI benchmark**.
7. **Autonomous Paper Pipeline Ratchet (`autoresearch_engine.py`, `AUTORESEARCH_PROGRAM.md`)**:
   - Local `--autoresearch` loop ratcheting `autoresearch_strategy.json` over the immutable corpus with exact `CharInterval` grounding, novelty gating, Layer-1 deterministic verification, run-scoped content-addressed caching, and TSV/JSONL keep/discard audit logs.
8. **Fail-Closed Verification, Iterative Auto-Repair, Hardened Docker Sandbox & Eval Harnesses (`llm_verifier.py`, `panel_verifier.py`, `code_repair.py`, `sandbox_runner.py`, `eval_runner.py`, `chain_harness.py`)**:
   - Layer-1 deterministic gate (AST security, Ruff, `mypy --strict`, Hypothesis/property-based fuzzing, isolated `pytest` + 7 runtime invariants) paired with single-model Ollama or ModelFusion Panel-of-Models (`--verify-panel`), monotonic hill-climbing `--auto-repair`, optional hardened OCI container isolation (`docker/Dockerfile.sandbox` + `ARXIV_TO_CODE_CONTAINER_RUNNER`), and aggregate-only external held-out evaluation (`--eval-heldout`).
9. **8-Ecosystem Multi-Prover Formal Verification Suite & Pure-Rust Engine (`multi_prover_orchestrator.py`, `formal_papers_verifier.py`, `proof_obligations.py`, `verifier_provisioner.py`, `formal/`, `rust/arxiv-verifier-engine/`)**:
   - Kernel-checked **Lean 4 v4.36.0** proofs in `formal/lean4/` (`NextGenRLInvariants.lean`: 7 zero-`sorry`, zero-custom-axiom theorems verified via `lake build`, `lake env leanchecker`, and `scripts/check_lean_axioms.py`) plus coupled `formal/lean4_coupled/`, `formal/rocq/`, `formal/isabelle/`, `formal/fstar/`, `formal/dafny/`, `formal/verus/`, `formal/kani/`, and `formal/aeneas/`.
   - Zero-dependency pure-Rust multi-prover verification engine (`rust/arxiv-verifier-engine/`, `--use-rust-verifier`) with CEGAR refinement, `verified_core.rs`, proof obligation synthesis, and bounded-concurrency orchestration.

---

## 🚀 Quickstart

### Installation & Local Builds
```powershell
git clone https://github.com/oyesanyf/arxiv-to-code.git
cd arxiv-to-code
pip install -e ".[full]"

# Build & test the pure-Rust multi-prover verification engine
cargo test --manifest-path rust/arxiv-verifier-engine/Cargo.toml
cargo build --release --manifest-path rust/arxiv-verifier-engine/Cargo.toml

# Build & kernel-check Lean 4 v4.36.0 theorems via Lake
cd formal/lean4 && lake build && lake env leanchecker NextGenRLInvariants && cd ../..
python scripts/check_lean_axioms.py --project-dir formal/lean4 --lib NextGenRLInvariants --modules NextGenRLInvariants
```

### Run the 10-Step Automated Self-Test Suite, `--help`, & Pytest via `arixv_to_code.py`
```powershell
# Inspect full categorized CLI help documentation
python arixv_to_code.py --help

# Inspect MCP server JSON catalog of all 16 MCP tools
python arixv_to_code.py --list-tools

# Run the 10-step end-to-end self-test suite
python arixv_to_code.py --test

# Run the full Pytest suite (24 test modules)
python arixv_to_code.py --pytest
```

### Organized Default `generated/` Workspace Layout
Every run writes into `generated/` (or your custom `--output-dir`) with automatic self-indexing:
```text
generated/
├── INDEX.md                              # Master table of all papers, scores, speedups, verdicts & paths
├── MANIFEST.json                         # Machine-readable catalog of every run
└── arxiv_2603_02277_quantifying_frontier_llm/
    ├── README.md                         # Paper overview, grounded spans, verification & run commands
    ├── metadata.json                     # Full arXiv metadata, rank breakdown & extractions
    ├── extraction_results.jsonl          # Google LangExtract JSONL output
    ├── langextract_report.html           # Interactive Google LangExtract HTML visualization
    ├── verification_report.json          # Deterministic + LLM/Panel + Formal verification summary
    ├── src/
    │   └── arxiv_2603_02277_module.py    # Baseline synthesized Python module (# EVOLVE-BLOCK + # REQ)
    ├── eval/
    │   └── evaluate_arxiv_2603_02277.py  # Standalone deterministic evaluator
    ├── evolved/                          # Created when --evolves is active
    │   ├── champion_arxiv_2603_02277.py  # Best evolved champion across all --evolve-count rounds
    │   ├── evolution_report.json         # Full ShinkaEvolve + OpenEvolve MAP-Elites metrics & round history
    │   └── elites/                       # Individual ShinkaEvolve & OpenEvolve island elite files
    └── rl/                               # Created when --rl / --rl-nextgen is active
        ├── rl_champion_arxiv_2603_02277.py # Dream-RSI / Next-Gen RL optimized champion module
        ├── rl_report.json                # RSI cycles, promoted policy & 5/6-baseline 95% CI benchmark
        ├── promoted_policy.json          # Serialized winning meta-exploration policy
        ├── experience_playbook.json      # ACE-RL curated playbook (when --rl-nextgen / --rl-handoff)
        ├── skills_library.json           # RSIPO/R2-Flow verified skill library (when --rl-nextgen / --rl-skills)
        └── trace_pool.jsonl              # Frozen DiscoveryTree Replay Worlds (reusable across runs)
```

### Complete Flag Combination Matrix (`arixv_to_code.py`)

| Goal | Command |
|:---|:---|
| **Show all flags, DynaRot tiers, pairing modes & examples** | `python arixv_to_code.py --help` |
| **Search arXiv + Hybrid Evolution (3 rounds) + ModelFusion Panel Verification** | `python arixv_to_code.py --search "LLM container sandbox escape" --max-results 2 --evolves --evolve-mode hybrid --evolve-count 3 --verify-panel --panel-size 3` |
| **Spec-First Full-Text LLM Spec Extraction + Verified Algorithm Synthesis** | `python arixv_to_code.py --arxiv-id 2608.15888 --fetch-full-text --extract-spec-llm --synth-llm --verify-llm` |
| **Specific arXiv ID + Sequential Two-Stage (`ShinkaEvolve` $\to$ `OpenEvolve`)** | `python arixv_to_code.py --arxiv-id 2608.15888 --evolves --evolve-mode sequential --generations 4 --islands 3 --output-dir .\out_seq` |
| **Specific arXiv ID + Parallel Cross-Pollinating Ensemble** | `python arixv_to_code.py --arxiv-id 2603.02277 --evolves --evolve-mode parallel --elites-dir .\shared_elites --output-dir .\out_par` |
| **Next-Gen RL/RSI (ACE-RL + RSIPO + 6-Policy 95% CI) + DAPO RLVR Export** | `python arixv_to_code.py --arxiv-id 2608.15888 --rl --rl-nextgen --rl-cycles 3 --rl-budget 12 --rl-benchmark --export-rlvr-dapo .\generated\dapo.jsonl` |
| **Autonomous Paper Grounding, Ranking & Synthesis Ratchet (`--autoresearch`)** | `python arixv_to_code.py --autoresearch --autoresearch-iters 6 --autoresearch-budget-secs 60 --autoresearch-out .\generated\autoresearch` |
| **8-Ecosystem Multi-Prover Formal Verification (Pure-Rust Engine)** | `python arixv_to_code.py --arxiv-id 2608.15888 --verify-formal --formal-profile all --use-rust-verifier` |
| **Probe / Provision All 8 Formal Verification Ecosystems** | `python arixv_to_code.py --verifier-status` / `python arixv_to_code.py --provision-verifiers` |
| **Lean 4 + `google-deepmind/formal-papers` Companion Verification** | `python arixv_to_code.py --arxiv-id 2608.15888 --formal-papers` |
| **Extract local PDF / Markdown / Text + Interactive LangExtract HTML + Evolve** | `python arixv_to_code.py --extract-doc .\paper.pdf --html-report .\langextract_audit.html --evolves --output-dir .\out_doc` |
| **ModelFusion DynaRot Hardware Sizing & Auto-Install Ollama Models** | `python arixv_to_code.py --dynarot` / `python arixv_to_code.py --install-models` |
| **Verify + Auto-Repair Retry Loop (Ruff + `mypy --strict` + Fuzzing + `pytest` + Panel)** | `python arixv_to_code.py --arxiv-id 2608.15888 --evolves --rl --verify-panel --auto-repair --max-repairs 3` |
| **Multi-Target Defense Coverage Audit & 4-Arm Signed Swarm** | `python arixv_to_code.py --arxiv-id 2603.02277 --audit` / `python arixv_to_code.py --arxiv-id 2603.02277 --langgraph` |
| **Full JSON Status / List All 16 MCP Tools / Start Stdio MCP Server** | `python arixv_to_code.py --status` / `--list-tools` / `--mcp` |
| **Run 10-Step End-to-End Self-Test / Full Pytest Suite** | `python arixv_to_code.py --test` / `python arixv_to_code.py --pytest` |

---

## 🔌 Universal MCP Server (16 Tools)

Start the stdio JSON-RPC 2.0 MCP server:
```powershell
python arixv_to_code.py --mcp
# or
python mcp_server.py
```

Add to your IDE `mcp.json`:
```json
{
  "mcpServers": {
    "arxiv-to-code": {
      "command": "python",
      "args": ["d:\\harfile\\arixiv-to-code\\mcp_server.py"]
    }
  }
}
```

| # | MCP Tool Name | Description |
|:---:|:---|:---|
| 1 | `arxiv_to_code_status` | System health, package versions, active ModelFusion DynaRot tier, and ranking weights. |
| 2 | `dynarot_hardware_route_and_install` | Live free RAM/VRAM/disk probe, Pareto knee-point selection, compute split, and `ollama pull` provisioning. |
| 3 | `search_and_rank_arxiv_papers` | Search arXiv, filter to novel papers, extract 3-class grounded spans, synthesize Python code, and optionally evolve. |
| 4 | `extract_document_langextract` | Extract 3-class `CharInterval` spans from an arXiv ID or local `.pdf`/`.txt`/`.md`/`.tex` file + interactive HTML report. |
| 5 | `generate_python_code_from_paper` | Synthesize complete, self-tested `EVOLVE-BLOCK` Python code from an arXiv paper (+ optional `evolve`, `use_rl`, `verify_llm`, `auto_repair`, `verify_lean`). |
| 6 | `evolve_python_code` | Run `evolve_count` rounds of combined `ShinkaEvolve` + `OpenEvolve` (`sequential`, `parallel`, or `hybrid`) on Python code. |
| 7 | `audit_defense_coverage` | Audit paper vectors and synthesized Python code across multi-ring containment boundaries. |
| 8 | `run_langgraph_arxiv_to_code_swarm` | Execute the 4-Arm HMAC-SHA256 signed Research & Evolution Swarm. |
| 9 | `verify_generated_python_code` | Fail-closed Layer-1 Gate (AST + Ruff + `mypy --strict` + Property-Based Fuzzing + `pytest`) + Open-Weight LLM / ModelFusion Panel + Lean 4 + iterative `auto_repair`. |
| 10 | `optimize_code_with_dream_rsi_rl` | Dream-RSI Reinforcement Learning (`arXiv:2609.14858`): evolving Replay Worlds, zero-cost offline dreaming & 5-baseline 95% CI benchmark. |
| 11 | `provision_lean_and_formal_papers` | Non-interactive Lean 4 (`elan`, `lean`, `lake`) provisioning (zero Registry/PATH mutation) and `google-deepmind/formal-papers` cache setup. |
| 12 | `autoresearch_paper_pipeline` | Local autonomous ratchet optimizing `autoresearch_strategy.json` for grounding, ranking, and synthesis with TSV/JSONL audit logs. |
| 13 | `run_nextgen_rl_rsi_optimization` | Dream-RSI + Experience-Handoff RL (ACE-RL) + R²-Flow/RSIPO Empirical Bayes skill co-evolution + 6-policy 95% CI benchmark + optional DAPO export. |
| 14 | `export_rlvr_dapo_trajectories` | Export frozen `trace_pool.jsonl` replay worlds into verifier-scored DAPO / Dr. GRPO RLVR `.jsonl` trajectory groups with Dynamic Sampling & quarantine. |
| 15 | `provision_formal_verifiers` | Detect or non-interactively provision all 8 formal verification ecosystems (Lean 4, Rocq, Isabelle, F*, Dafny, Verus, Kani, Charon+Aeneas). |
| 16 | `verify_code_multi_prover` | Multi-ecosystem formal proof verification + Dafny/Lean differential equivalence oracle gate (Python or pure-Rust `arxiv-verifier-engine`). |
