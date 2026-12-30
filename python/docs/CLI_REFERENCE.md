# ArXiv-to-Code CLI Reference Manual (`arixv_to_code.py`)

The **ArXiv-to-Code All-in-One CLI** (`python arixv_to_code.py`) provides single-script flag access to every capability in the repository: arXiv search (`--search` / `--searct` / `--seach` / `--query`), Google LangExtract 3-class character-span grounding (`--extract-doc`, `--html-report`), full-text chunked spec extraction & verified LLM algorithm synthesis (`--fetch-full-text`, `--extract-spec-llm`, `--synth-llm`), ModelFusion DynaRot hardware sizing & provisioning (`--dynarot` / `--sys-info`, `--install-models`), combined `ShinkaEvolve` + `OpenEvolve` optimization (`--evolves` / `---evolves` / `--evolve` / `--evoves`), Dream-RSI & Next-Gen RL/DAPO (`--rl`, `--rl-nextgen`, `--export-rlvr-dapo`), local autonomous paper ratchet (`--autoresearch`), 8-ecosystem multi-prover formal verification & pure-Rust engine (`--verify-formal`, `--use-rust-verifier`, `--formal-papers`), 4-Arm HMAC-SHA256 signed swarm (`--langgraph` / `--swarm`), status reporting (`--status`), Universal 16-Tool MCP Server (`--mcp`, `--list-tools`), and test suites (`--test`, `--pytest`).

---

## 1. Master Flag Reference Table

| Flag / Alias | Type | Default | Description |
|:---|:---:|:---:|:---|
| `--search`, `--searct`, `--seach`, `--query` | `str` | `"LLM agent sandbox escape breakout"` | Search query for discovering and ranking arXiv papers. |
| `--arxiv-id`, `--id` | `str` | `None` | Specific arXiv paper ID to fetch, ground, and synthesize into Python (e.g., `2608.15888`, `2603.02277`, `2503.00061`). |
| `--max-results` | `int` | `3` | Maximum number of ranked novel arXiv papers to return. |
| `--min-score` | `float` | `0.0` | Minimum composite rank score (`0.0–100.0`) threshold. |
| `--include-implemented` | `flag` | `False` | Disable strict novelty filtering and include papers listed in `CODEBASE_IMPLEMENTED_PAPERS`. |
| `--extract-doc`, `--extract` | `str` | `None` | Path to a local document (`.pdf`, `.txt`, `.md`, `.tex`) to extract with Google LangExtract and synthesize into Python code. |
| `--html-report` | `str` | `None` | Output path for self-contained Google LangExtract interactive HTML visualization (`langextract.visualize()`). |
| `--langextract-llm` | `flag` | `False` | Invoke Google's `langextract.extract()` LLM-backed 3-class grounding (via local Ollama or `GEMINI_API_KEY`) merged with deterministic character-interval grounding. |
| `--langextract-model` | `str` | `None` | Optional model ID for `langextract.extract()` (e.g., `qwen2.5:7b` for local Ollama or `gemini-2.5-flash` for Gemini). |
| `--fetch-full-text` | `flag` | `False` | Download and cache full arXiv LaTeX/PDF source prior to `PaperSpecification` extraction (also via `ARXIV_TO_CODE_FETCH_FULL_TEXT=1`). |
| `--extract-spec-llm` | `flag` | `False` | Opt-in chunked structured-JSON `PaperSpecification` extraction via local Ollama (falls back deterministically when offline/unavailable). |
| `--spec-llm-model` | `str` | `None` | Optional explicit Ollama model tag for `--extract-spec-llm` (defaults to `DynaRotModelRouter` selection). |
| `--generate` | `flag` | `False` | Synthesize runnable production Python module with `# EVOLVE-BLOCK` markers (enabled automatically on `--search`/`--arxiv-id`/`--extract-doc`). |
| `--synth-llm` | `flag` | `False` | Opt-in verified spec-driven LLM algorithm synthesis via local Ollama for arbitrary implementable papers (also via `ARXIV_TO_CODE_SYNTH_LLM=1`). Requires `ARXIV_TO_CODE_CONTAINER_RUNNER` or `--allow-unsandboxed-exec`. |
| `--synth-llm-model` | `str` | `None` | Optional explicit Ollama model tag for `--synth-llm` (defaults to `DynaRotModelRouter` selection). |
| `--output-dir` | `str` | `"generated"` | Organized root output directory (`INDEX.md`, `MANIFEST.json`, and per-paper folders with `src/`, `eval/`, `evolved/`, `rl/`, `langextract_report.html`, `extraction_results.jsonl`, `metadata.json`, `README.md`). |
| `--audit`, `--audit-defense` | `flag` | `False` | Run multi-target defense & invariant coverage audit across Python runtime, OshoosiClaw, KillSwitch, and AgentOctopus. |
| `--verify-llm`, `--llm-verify`, `--verify`, `--verify-code` | `flag` | `False` | Verify generated (and evolved) Python code via Layer 1 Deterministic AST/Security/Unit-Test Gate + Layer 2 Local Open-Weight LLM-as-a-Judge (Ollama via DynaRot) and save `verification_report.json`. |
| `--verify-model` | `str` | `None` | Optional model tag for `--verify-llm` (e.g., `glm-4.7-flash`, `glm4:9b`, `qwen2.5:7b`, `deepseek-r1:7b`). |
| `--verify-panel`, `--panel`, `--fusion-verify` | `flag` | `False` | Run **ModelFusion Panel-of-Models** verification (GLM + Qwen + DeepSeek + Gemma in memory-safe VRAM batches) followed by minority-preserving Judge Analysis + Layer-1 deterministic gate. |
| `--panel-size` | `int` | `auto` | Number of panelists for `--verify-panel` (auto-derived via `derive_fusion_model_count()` from live free RAM/VRAM). |
| `--panel-models` | `str` | `None` | Explicit comma-separated Ollama panelist list (e.g., `glm-4.7-flash,qwen2.5:7b,deepseek-r1:7b`). |
| `--panel-mode` | `str` | `"multi-model"` | ModelFusion panel mode: `multi-model` or `multi-sample`. |
| `--auto-repair`, `--repair`, `--fix-code`, `--auto-fix` | `flag` | `False` | Enable iterative Auto-Repair retry loop (verify -> feed Ruff/mypy/fuzz/pytest/panel failures to local Ollama + deterministic AST patcher -> patch -> re-verify). |
| `--max-repairs` | `int` | `3` | Maximum auto-repair retry attempts when `--auto-repair` is enabled. |
| `--formal-papers` | `flag` | `False` | Run `google-deepmind/formal-papers` grounding, 42-period-repo routing, companion Lean 4 spec synthesis with 1-to-1 AST coupling, and kernel verification sequentially. |
| `--formal-papers-dir` | `str` | `None` | Optional path to local `google-deepmind/formal-papers` checkout/submodule. |
| `--formal-papers-period-dir` | `str` | `None` | Optional path to local `formal-papers-<period>` checkout for existing paper checks. |
| `--verify-formal` | `flag` | `False` | Run 8-ecosystem multi-prover formal verification & differential oracles (Lean 4, Rocq+MathComp, Isabelle/HOL+AFP, F*+Low*, Dafny, Verus, Kani, Charon+Aeneas->Lean 4). |
| `--formal-profile` | `str` | `"fast"` | Formal verification profile for `--verify-formal` (`fast` = `lean4 + dafny`, `standard`, `all`, `exhaustive`). |
| `--formal-backends` | `str` | `None` | Explicit comma-separated formal backends (`lean4,rocq,isabelle,fstar,dafny,verus,kani,aeneas`). |
| `--require-all-verifiers` | `flag` | `False` | Fail closed if any selected formal verifier backend is unavailable/skipped. |
| `--use-rust-verifier`, `--rust-verifier` | `flag` | `False` | Delegate `--verify-formal` execution to the compiled pure-Rust `arxiv-verifier-engine` binary. |
| `--formal-jobs` | `int` | `4` | Parallel worker count for `--verify-formal` across formal ecosystems (Docker concurrency bounded to 2). |
| `--rust-source` | `str` | `None` | Optional path to a real Rust source file (e.g., `verified_core.rs`) to verify directly with Verus, Kani, and Charon+Aeneas. |
| `--dynarot`, `--sys-info` | `flag` | `False` | Probe live free RAM, free GPU VRAM, and free disk headroom, compute 4-objective Pareto front & QuorumRAG-calibrated GLM/Qwen/Gemma provision plan. |
| `--install-models`, `--provision`, `--install-ollama` | `flag` | `False` | Auto-install Ollama (if missing, zero registry PATH mutation), start `ollama serve` detached, and stream resource-fitted panel models via `/api/pull`. |
| `--install-lean`, `--provision-lean` | `flag` | `False` | Non-interactively provision Lean 4 via `elan` into `~/.elan` without modifying Windows Registry or persistent user/system PATH. |
| `--lean-toolchain` | `str` | `leanprover/lean4:v4.36.0` | Lean toolchain version for `--install-lean`. |
| `--verifier-status` | `flag` | `False` | Probe and print availability, versions, libraries, and venues across all 8 formal verifiers. |
| `--provision-verifiers` | `flag` | `False` | Non-interactively provision all 8 formal verification ecosystems (local caches + hardened Docker images, zero persistent PATH mutation). |
| `--auto-provision` / `--no-auto-provision` | `flag` | `Auto` | Force or disable automatic Ollama installation & on-demand model pulling during LLM verification/extraction. |
| `--model-family` | `str` | `"auto"` | Preferred open-weight Ollama model family (`auto`, `glm`, `qwen`, `gemma`). |
| `--evolves`, `--evolve`, `--evoves` *(also `---evolves`)* | `flag` | `False` | Activate combined **ShinkaEvolve + OpenEvolve** evolutionary optimization on synthesized Python code. |
| `--evolve-mode` | `str` | `"hybrid"` | Pairing mode for `ShinkaEvolve` + `OpenEvolve`: `sequential`, `parallel`, or `hybrid`. |
| `--evolve-count` | `int` | `1` | Number of full evolutionary cycles/rounds carrying forward champions & MAP-Elites grid. |
| `--generations` | `int` | `4` | Evolutionary generations per stage inside each round. |
| `--islands` | `int` | `3` | Number of `OpenEvolve` MAP-Elites islands. |
| `--elites-dir` | `str` | `None` | Shared filesystem directory for cross-pollinated elites. |
| `--evolve-llm` | `flag` | `False` | Enable live local Ollama LLM structural synthesis calls during `ShinkaEvolve` discovery. |
| `--no-progress` | `flag` | `False` | Disable `tqdm` percentage progress bars and animated console spinners. |
| `--allow-unsandboxed-exec` | `flag` | `False` | Explicit opt-in acknowledging subprocess-only execution (without OS container isolation) for untrusted LLM-generated code flags (`--evolve-llm`, `--rl-llm`, `--auto-repair`, `--synth-llm`). |
| `--allow-unverified-baseline` | `flag` | `False` | Allow `--evolves`/`--rl` to proceed even if baseline deterministic verification fails (never promotes to verified). |
| `--eval-heldout` | `flag` | `False` | Run aggregate-only evaluation against `ARXIV_TO_CODE_HELDOUT_DIR` after optimization (never fed back into search). |
| `--rl`, `--dream-rsi`, `--use-rl`, `--rl-evolve` | `flag` | `False` | Activate **Dream-RSI Reinforcement Learning** (`arXiv:2609.14858`): online `DiscoveryTree` rollouts, frozen Replay Worlds (`trace_pool.jsonl`), offline dreaming, and 5-baseline 95% Student-$t$ CI benchmark. |
| `--rl-cycles` / `--rl-budget` / `--rl-dream-candidates` | `int` | `3` / `12` / `24` | Outer Dream-RSI cycles, online evaluation budget per cycle, and offline dreamed candidate policies. |
| `--rl-llm` / `--rl-benchmark` / `--rl-seeds` / `--rl-trace-pool` | various | `False` / `False` / `7` / `None` | Enable Ollama meta-policy rewriting, print matched-seed 95% CI table, set seed count, or persist `trace_pool.jsonl`. |
| `--rl-nextgen` / `--rl-handoff` / `--rl-skills` | `flag` | `False` | Enable full Next-Gen RL/RSI layer: Experience-Handoff RL (ACE-RL) playbooks + R²-Flow/RSIPO Empirical Bayes skill library + 6-policy 95% CI benchmark. |
| `--export-rlvr-dapo` | `str` | `None` | Export DAPO / Dr. GRPO RLVR dynamic-sampled trajectory groups to this UTF-8 `.jsonl` path. |
| `--dapo-algorithm` / `--dapo-eps-low` / `--dapo-eps-high` | `str` / `float` | `dapo` / `0.20` / `0.28` | RLVR algorithm (`dapo`, `dr_grpo`, `grpo`) and Clip-Higher asymmetric epsilon bounds. |
| `--autoresearch`, `--auto-research` | `flag` | `False` | Run the local autonomous paper grounding, multi-factor ranking & synthesis policy ratchet (`autoresearch_strategy.json`). |
| `--autoresearch-iters` / `--autoresearch-budget-secs` / `--autoresearch-llm` / `--autoresearch-out` / `--autoresearch-seed` | various | `6` / `60.0` / `False` / `None` / `42` | Configure autoresearch iteration cap, wall-clock budget, optional Ollama proposer, output directory, and deterministic PRNG seed. |
| `--langgraph`, `--swarm` | `flag` | `False` | Execute the 4-Arm HMAC-SHA256 signed Research & Evolution Swarm. |
| `--status` | `flag` | `False` | Print full JSON status report. |
| `--list-tools`, `--mcp-tools` | `flag` | `False` | Print JSON catalog of all 16 registered Universal MCP Server tools and exit. |
| `--mcp` | `flag` | `False` | Start the ArXiv-to-Code stdio JSON-RPC 2.0 Universal MCP Server (16 Tools). |
| `--test` | `flag` | `False` | Run the 10-step automated end-to-end functional self-test suite. |
| `--pytest` | `flag` | `False` | Run the full Pytest unit and integration suite (`tests/`). |
| `-V`, `--version` | `flag` | `—` | Show program version (`arixv_to_code.py 1.0.0`) and exit. |

---

## 2. Complete Flag Combination Matrix (`arixv_to_code.py`)

| Goal | Command |
|:---|:---|
| **Show all flags, DynaRot tiers, pairing modes & examples** | `python arixv_to_code.py --help` |
| **Search arXiv + Hybrid Evolution (3 rounds) + Local LLM Code Verification** | `python arixv_to_code.py --search "LLM container sandbox escape" --max-results 2 --evolves --evolve-mode hybrid --evolve-count 3 --generations 4 --islands 3 --verify-llm` |
| **Full-Text Chunked Spec Extraction + Verified LLM Algorithm Synthesis** | `python arixv_to_code.py --arxiv-id 2608.15888 --fetch-full-text --extract-spec-llm --synth-llm --verify-llm` |
| **Specific arXiv ID + Sequential Two-Stage (`ShinkaEvolve` $\to$ `OpenEvolve`)** | `python arixv_to_code.py --arxiv-id 2608.15888 --evolves --evolve-mode sequential --generations 4 --islands 3 --output-dir .\out_seq` |
| **Specific arXiv ID + Parallel Cross-Pollinating Ensemble** | `python arixv_to_code.py --arxiv-id 2603.02277 --evolves --evolve-mode parallel --elites-dir .\shared_elites --output-dir .\out_par` |
| **Next-Gen RL/RSI (ACE-RL + RSIPO + 6-Policy 95% CI) + DAPO Export** | `python arixv_to_code.py --arxiv-id 2608.15888 --rl --rl-nextgen --rl-cycles 3 --rl-budget 12 --rl-benchmark --export-rlvr-dapo .\generated\dapo.jsonl` |
| **Autonomous Paper Pipeline Ratchet (`--autoresearch`)** | `python arixv_to_code.py --autoresearch --autoresearch-iters 6 --autoresearch-budget-secs 60 --autoresearch-out .\generated\autoresearch` |
| **8-Ecosystem Multi-Prover Verification (Python or Pure-Rust Engine)** | `python arixv_to_code.py --arxiv-id 2608.15888 --verify-formal --formal-profile all --use-rust-verifier` |
| **Probe / Provision All 8 Formal Verification Ecosystems** | `python arixv_to_code.py --verifier-status` / `python arixv_to_code.py --provision-verifiers` |
| **Lean 4 + `google-deepmind/formal-papers` Companion Verification** | `python arixv_to_code.py --arxiv-id 2608.15888 --formal-papers` |
| **Extract local PDF / Markdown / Text + Interactive LangExtract HTML + Evolve** | `python arixv_to_code.py --extract-doc .\paper.pdf --html-report .\langextract_audit.html --evolves --output-dir .\out_doc` |
| **ModelFusion DynaRot Hardware Sizing & Auto-Provision Models** | `python arixv_to_code.py --dynarot` / `python arixv_to_code.py --install-models` |
| **Multi-Target Defense Coverage Audit & 4-Arm Signed Swarm** | `python arixv_to_code.py --arxiv-id 2603.02277 --audit` / `python arixv_to_code.py --arxiv-id 2603.02277 --langgraph` |
| **Verify + Auto-Repair Retry Loop (Ruff + `mypy --strict` + Fuzzing + `pytest` + Ollama)** | `python arixv_to_code.py --arxiv-id 2608.15888 --evolves --rl --verify-panel --auto-repair --max-repairs 3` |
| **Full JSON Status / List All 16 MCP Tools / Start MCP Server** | `python arixv_to_code.py --status` / `--list-tools` / `--mcp` |
| **Run Built-In 10-Step End-to-End Self-Test / Full Pytest Suite** | `python arixv_to_code.py --test` / `python arixv_to_code.py --pytest` |

---

## 3. Testing Every Flag & Executing Generated Champion Code

### A. Run the Exhaustive CLI Flag Combination, Multi-Prover & RL Test Suites
```powershell
$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD = "1"
python -m pytest -v tests/test_all_cli_flags.py tests/test_llm_code_verifier.py tests/test_rl_nextgen_and_dapo.py tests/test_multi_prover_verifiers.py
```

### B. Run the Full Pytest Suite, Built-In 10-Step Self-Test, Rust Engine & Lean 4 Checks
```powershell
python arixv_to_code.py --test
python arixv_to_code.py --pytest
cargo test --manifest-path rust/arxiv-verifier-engine/Cargo.toml
python scripts/check_lean_axioms.py --project-dir formal/lean4 --lib NextGenRLInvariants --modules NextGenRLInvariants
```

### C. Execute Synthesized & Evolved Python Modules Directly
```powershell
# 1. Generate, evolve (2 rounds), and verify Python code for arXiv:2603.02277
python arixv_to_code.py --arxiv-id 2603.02277 --evolves --evolve-mode hybrid --evolve-count 2 --verify-llm

# 2. Execute the baseline synthesized module and the evolved champion directly
python .\generated\arxiv_2603_02277_quantifying_frontier_llm\src\arxiv_2603_02277_module.py
python .\generated\arxiv_2603_02277_quantifying_frontier_llm\evolved\champion_arxiv_2603_02277.py
```

---

## 4. Verbatim `--help` Summary (`python mcp_server.py --help`)

```text
usage: arxiv-to-code-mcp [-h] [--list-tools] [-V]

ArXiv-to-Code Universal MCP Server (stdio JSON-RPC 2.0)
Exposes 16 specialized tools for arXiv search, 3-class Google LangExtract character-span
grounding, Paper-to-Python code synthesis, ModelFusion DynaRot hardware-aware routing,
combined ShinkaEvolve + OpenEvolve evolutionary search, Dream-RSI + Next-Gen RL/RSI
(Experience-Handoff + R^2 Flow/RSIPO + DAPO/Dr.GRPO RLVR), LLM/Panel code verification,
Lean 4 / google-deepmind/formal-papers validation, and autonomous paper pipeline ratchet.

options:
  -h, --help     show this help message and exit
  --list-tools   Print JSON catalog of all 16 registered MCP tools and exit
  -V, --version  Show MCP server version and exit

Registered MCP Tools (16 Tools):
  1. arxiv_to_code_status              : Health, versions, active DynaRot tier & ranking weights
  2. dynarot_hardware_route_and_install: Live free RAM/VRAM probe, Pareto knee-point & ollama pull
  3. search_and_rank_arxiv_papers      : Search arXiv, 3-class LangExtract grounding & Python codegen
  4. extract_document_langextract      : Extract CharInterval spans from arXiv ID or local PDF/text + HTML
  5. generate_python_code_from_paper   : Synthesize EVOLVE-BLOCK Python module from arXiv ID (+ evolve/RL)
  6. evolve_python_code                : Run ShinkaEvolve + OpenEvolve (sequential | parallel | hybrid)
  7. audit_defense_coverage            : Audit paper vectors across Python & multi-ring boundaries
  8. run_langgraph_arxiv_to_code_swarm : Execute 4-Arm HMAC-SHA256 signed StateGraph Research Swarm
  9. verify_generated_python_code      : Verify generated Python code via Deterministic Gate + LLM/Panel
 10. optimize_code_with_dream_rsi_rl   : Dream-RSI RL (Evolving Replay Worlds + Offline Dreaming + 95% CI)
 11. provision_lean_and_formal_papers  : Non-interactive Lean 4 (`elan`) & `formal-papers` setup/cache
 12. autoresearch_paper_pipeline       : Local autonomous ratchet for grounding, ranking & synthesis policy
 13. run_nextgen_rl_rsi_optimization   : Dream-RSI + Experience-Handoff + R^2 Flow/RSIPO + 6-policy 95% CI
 14. export_rlvr_dapo_trajectories     : Export DAPO / Dr. GRPO RLVR dynamic-sampled trajectory dataset
 15. provision_formal_verifiers        : Detect/provision all 8 formal verification & solver ecosystems
 16. verify_code_multi_prover          : Multi-ecosystem formal proof + Dafny/Lean differential oracle gate
```

---

## 5. Container Sandboxing, LLM Spec Extraction & External Held-Out Env Vars

### Docker Sandbox Preset (`ARXIV_TO_CODE_CONTAINER_RUNNER`)
To run untrusted candidate execution (`--evolve-llm`, `--rl-llm`, `--auto-repair`, `--synth-llm`, `run_candidate_benchmark_isolated`, and chain harness scenarios) inside a hardened Docker container **without** passing `--allow-unsandboxed-exec`, set `ARXIV_TO_CODE_CONTAINER_RUNNER` (or generate the string via `arxiv_to_code.build_docker_container_runner()`):

```powershell
$env:ARXIV_TO_CODE_CONTAINER_RUNNER = 'docker run --rm --network=none --read-only --tmpfs /tmp:rw,noexec,nosuid,size=64m --cap-drop=ALL --security-opt=no-new-privileges --memory=256m --pids-limit=64 --cpus=1.0 -e PYTHONDONTWRITEBYTECODE=1 -e PYTHONIOENCODING=utf-8 -v "{workdir}:/work:rw" -w /work python:3.12-slim'
```

Notes:
- `{workdir}` is expanded automatically to each run's isolated temporary directory (using forward slashes on Windows for Docker/Podman/nerdctl).
- For OCI runners (`docker`, `podman`, `nerdctl`), `sandbox_runner.py` replaces the host Python executable with `python3`, rewrites `{workdir}`-local paths to relative POSIX paths, supports validated `container_env` (`-e KEY=VAL`, separate from host `extra_env`) and `extra_ro_mounts` (`-v host:container:ro`, rejecting `:`, `..`, and leading `-`), and force-removes the named container on timeout.
- Candidate code execution in `run_python_script_isolated`, `run_candidate_benchmark_isolated`, `run_property_based_fuzzing_and_benchmark`, `run_generated_code_pytest` (uses `pytest` inside the image if installed, otherwise a fail-closed stdlib `unittest`/`test_*` runner), LLM-synthesized spec test suites, and chain harness scenarios all execute strictly inside the container when `ARXIV_TO_CODE_CONTAINER_RUNNER` is set.
- Static analyzers (`ruff`, `mypy`) execute on the host. External `pytest`/`hypothesis` suites (`run_dev_evaluation(run_pytest=True)`, `run_heldout_evaluation`) run on the host by default so stock `python:3.12-slim` works, or **inside the container** when `ARXIV_TO_CODE_CONTAINER_HAS_PYTEST=1` is set (mounting suite directories read-only and forwarding `ARXIV_TO_CODE_CANDIDATE_PATH` via `container_env`). Pass `require_container_pytest=True` to fail closed if containerized pytest is unavailable.

### Pytest-Equipped Sandbox Image (`docker/Dockerfile.sandbox`)
Build the bundled non-root sandbox image (includes `pytest` and `hypothesis` on `python:3.12-slim`):

```powershell
docker build -f docker/Dockerfile.sandbox -t arxiv-to-code-sandbox:py312 .
$env:ARXIV_TO_CODE_CONTAINER_RUNNER = 'docker run --rm --network=none --read-only --tmpfs /tmp:rw,noexec,nosuid,size=64m --cap-drop=ALL --security-opt=no-new-privileges --memory=512m --pids-limit=64 --cpus=1.0 -e PYTHONDONTWRITEBYTECODE=1 -e PYTHONIOENCODING=utf-8 -v "{workdir}:/work:rw" -w /work arxiv-to-code-sandbox:py312'
$env:ARXIV_TO_CODE_CONTAINER_HAS_PYTEST = '1'
```

*(On Linux hosts where the bind-mounted temp directory is owned by a different UID than `sandbox` `10001`, add `--user "$(id -u):$(id -g)"` or pass `user=f"{os.getuid()}:{os.getgid()}"` to `build_docker_container_runner()`.)*

### Opt-In Chunked LLM Spec Extraction & Verified Algorithm Synthesis
- `--fetch-full-text` (or `ARXIV_TO_CODE_FETCH_FULL_TEXT=1`): downloads and caches full arXiv LaTeX/PDF source before spec extraction.
- `--extract-spec-llm` (or `ARXIV_TO_CODE_EXTRACT_SPEC_LLM=1`): runs chunked structured-JSON `PaperSpecification` extraction against local Ollama (routed via `DynaRotModelRouter`, or overridden with `--spec-llm-model <tag>`). Strictly validates schema fields, section IDs, and verbatim quotes (with LaTeX-markup normalization fallback in `validate_spec_citations` against raw `.tex`), enforces `provenance_label="proposed_mitigation"` for `attack_only` papers, and falls back deterministically to `MISS-SPEC-DETAILS` / `no_detector_implemented` when `ARXIV_TO_CODE_OFFLINE=1` or Ollama is unavailable.
- `--synth-llm` (or `ARXIV_TO_CODE_SYNTH_LLM=1`, optional `--synth-llm-model <tag>`): opt-in, verification-gated spec-driven LLM algorithm synthesis via local Ollama for **unregistered** papers with a `PaperSpecification` having `>= 1` `algorithm_steps`, no blocking `missing_information`, and `implementability != "unsupported"`. Requires either `ARXIV_TO_CODE_CONTAINER_RUNNER` or `--allow-unsandboxed-exec` / `ARXIV_TO_CODE_ALLOW_UNSANDBOXED_EXEC=1`. Every candidate must pass AST security (`ALLOWED_GENERATED_IMPORTS` only, no dangerous calls/imports on either module or tests), `# REQ:` traceability tag grounding, lint/`ruff`, `mypy --strict` + AST strict type check, invariants/fuzzing, external shell probes, and its separate spec-grounded test suite (`tests_total > 0` and `tests_passed == tests_total`, `unittest`/zero-arg `test_*` compatible for stdlib-only containers). Verified code is placed **outside** `# EVOLVE-BLOCK` with symbols registered in `LLM_SYNTHESIZED_SYMBOLS` (preserved by `code_repair.py`), sets `DETECTOR_STATUS = "llm_spec_synthesized"` (still stamping `PROVENANCE_LABEL = "proposed_mitigation"` for `attack_only` papers), and persists `eval/test_llm_spec_<slug>.py`. Any failed gate (or offline/unreachable/404) falls back cleanly to explicit `NotImplementedError` stubs and `DETECTOR_STATUS = "no_detector_implemented"`.

### MCP Path Containment Guards
- `ARXIV_TO_CODE_ALLOWED_DOC_ROOT`: restricts local file reads in MCP `extract_document_langextract` and `export_rlvr_dapo_trajectories` (defaults to current working directory when unset).
- `ARXIV_TO_CODE_ALLOWED_OUTPUT_ROOT`: optional guard restricting file writes in MCP `extract_document_langextract` and `export_rlvr_dapo_trajectories` using lexical + resolved containment (including symlink traversal rejection).

### External Held-Out Evaluation (`ARXIV_TO_CODE_HELDOUT_DIR`)
Point `ARXIV_TO_CODE_HELDOUT_DIR` to a directory **outside** this git repository containing `chains.json` (and optional `test_*.py` / `metadata.json`). `run_heldout_evaluation()` and `--eval-heldout` return **aggregate-only** metrics and are never called by optimizer or repair loops.
