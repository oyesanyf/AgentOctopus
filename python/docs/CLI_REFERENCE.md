# ArXiv-to-Code CLI Reference Manual (`arixv_to_code.py`)

The **ArXiv-to-Code All-in-One CLI** (`python arixv_to_code.py`) provides single-script flag access to every capability in the repository: arXiv search (`--search` / `--searct` / `--seach` / `--query`), Google LangExtract 3-class character-span grounding (`--extract-doc`, `--html-report`), Paper-to-Python code synthesis (`--generate`, `--output-dir`), ModelFusion DynaRot hardware sizing & provisioning (`--dynarot` / `--sys-info`, `--install-models`), combined `ShinkaEvolve` + `OpenEvolve` optimization (`--evolves` / `---evolves` / `--evolve` / `--evoves`, `--evolve-mode`), multi-target defense auditing (`--audit`), 4-Arm HMAC-SHA256 signed LangGraph swarm (`--langgraph` / `--swarm`), status reporting (`--status`), Universal MCP Server (`--mcp`, `--list-tools`), and test suites (`--test`, `--pytest`).

---

## 1. Master Flag Reference Table

| Flag / Alias | Type | Default | Description |
|:---|:---:|:---:|:---|
| `--search`, `--searct`, `--seach`, `--query` | `str` | `"LLM agent sandbox escape breakout"` | Search query for discovering and ranking arXiv papers. |
| `--arxiv-id`, `--id` | `str` | `None` | Specific arXiv paper ID to fetch, ground, and synthesize into Python (e.g., `2608.15888`, `2603.02277`, `2609.00005`). |
| `--max-results` | `int` | `3` | Maximum number of ranked novel arXiv papers to return. |
| `--min-score` | `float` | `0.0` | Minimum composite rank score (`0.0–100.0`) threshold. |
| `--include-implemented` | `flag` | `False` | Disable strict novelty filtering and include papers listed in `CODEBASE_IMPLEMENTED_PAPERS`. |
| `--extract-doc`, `--extract` | `str` | `None` | Path to a local document (`.pdf`, `.txt`, `.md`, `.tex`) to extract with Google LangExtract and synthesize into Python code. |
| `--html-report` | `str` | `None` | Output path for self-contained Google LangExtract interactive HTML visualization (`langextract.visualize()`). |
| `--langextract-llm` | `flag` | `False` | Invoke Google's real `langextract.extract()` LLM-backed 3-class grounding (via local Ollama or `GEMINI_API_KEY`) merged with deterministic character-interval grounding. |
| `--langextract-model` | `str` | `None` | Optional model ID for `langextract.extract()` (e.g., `qwen2.5:7b` for local Ollama or `gemini-2.5-flash` for Gemini). |
| `--evolve-llm` | `flag` | `False` | Enable live local Ollama LLM structural synthesis calls during `ShinkaEvolve` discovery. |
| `--no-progress` | `flag` | `False` | Disable `tqdm` percentage progress bars and animated console spinners for quiet scripted piping. |
| `--generate` | `flag` | `False` | Synthesize runnable production Python module with `# EVOLVE-BLOCK` markers (enabled automatically on `--search`/`--arxiv-id`/`--extract-doc`). |
| `--synth-llm` | `flag` | `False` | Opt-in verified spec-driven LLM algorithm synthesis via local Ollama for arbitrary implementable papers (also via `ARXIV_TO_CODE_SYNTH_LLM=1`). Requires `ARXIV_TO_CODE_CONTAINER_RUNNER` or `--allow-unsandboxed-exec`. |
| `--synth-llm-model` | `str` | `None` | Optional explicit Ollama model tag for `--synth-llm` (defaults to `DynaRotModelRouter` selection). |
| `--output-dir` | `str` | `"generated"` | Organized root output directory (`INDEX.md`, `MANIFEST.json`, and per-paper folders with `src/`, `eval/`, `evolved/`, `langextract_report.html`, `extraction_results.jsonl`, `metadata.json`, `README.md`). |
| `--audit`, `--audit-defense` | `flag` | `False` | Run multi-target defense & invariant coverage audit across Python runtime, OshoosiClaw, KillSwitch, and AgentOctopus. |
| `--verify-llm`, `--llm-verify`, `--verify`, `--verify-code` | `flag` | `False` | Verify generated (and evolved) Python code via Layer 1 Deterministic AST/Security/Unit-Test Gate + Layer 2 Local Open-Weight LLM-as-a-Judge (Ollama via DynaRot) and save `verification_report.json`. |
| `--verify-model` | `str` | `None` | Optional model tag for `--verify-llm` (e.g., `glm-4.7-flash`, `glm4:9b`, `qwen2.5:7b`, `deepseek-r1:7b`, or `gemini-2.5-flash`). |
| `--verify-panel`, `--panel`, `--fusion-verify` | `flag` | `False` | Run **ModelFusion Panel-of-Models** verification (GLM + Qwen + DeepSeek + Gemma in memory-safe VRAM batches) followed by minority-preserving Judge Analysis + Layer-1 deterministic gate. |
| `--panel-size` | `int` | `auto` | Number of panelists for `--verify-panel` (auto-derived via `derive_fusion_model_count()` from live free RAM/VRAM: `2–7`). |
| `--panel-models` | `str` | `None` | Explicit comma-separated Ollama panelist list (e.g., `glm-4.7-flash,qwen2.5:7b,deepseek-r1:7b`). |
| `--panel-mode` | `str` | `"multi-model"` | ModelFusion panel mode: `multi-model` (distinct families + persona variations) or `multi-sample` (diverse temperatures/personas of top model). |
| `--dynarot`, `--sys-info` | `flag` | `False` | Probe live free RAM, free GPU VRAM, and free disk headroom, compute 4-objective Pareto front & QuorumRAG-calibrated GLM/Qwen/Gemma provision plan. |
| `--model-family` | `str` | `"auto"` | Preferred open-weight Ollama model family calibrated to available RAM/VRAM/disk (`auto`, `glm` [`glm-4.7-flash`/`glm4:9b`], `qwen`, `gemma`). |
| `--install-models`, `--provision`, `--install-ollama` | `flag` | `False` | Auto-install Ollama (if missing, zero registry PATH mutation), start `ollama serve` detached, dynamically select resource-fitted complementary panel models (e.g., `glm4:9b` + `deepseek-r1:7b` on 8 GB VRAM / 12+ GB RAM hosts), and stream `/api/pull` with live `tqdm` byte progress bars. |
| `--auto-provision` | `flag` | `Auto` | Automatically installs Ollama (if missing), starts `ollama serve` detached, and pulls properly resource-sized models whenever `--verify-panel`, `--verify-llm`, `--langextract-llm`, or `--evolve-llm` is invoked interactively (skipped automatically inside `pytest`/CI). |
| `--no-auto-provision` | `flag` | `False` | Opt out of automatic Ollama installation & on-demand model pulling during LLM verification/extraction. |
| `--evolves`, `--evolve`, `--evoves` *(also `---evolves`)* | `flag` | `False` | Activate the combined **ShinkaEvolve + OpenEvolve** evolutionary optimization pipeline on the synthesized Python code. |
| `--evolve-mode` | `str` | `"hybrid"` | Pairing mode for `ShinkaEvolve` + `OpenEvolve`: `sequential`, `parallel`, or `hybrid`. |
| `--evolve-count` | `int` | `1` | Number of full evolutionary cycles/rounds to execute `OpenEvolve` + `ShinkaEvolve` (carrying forward champions & MAP-Elites grid across every round). |
| `--generations` | `int` | `4` | Number of evolutionary generations per stage inside each round. |
| `--islands` | `int` | `3` | Number of `OpenEvolve` MAP-Elites islands for behavioral niche exploration. |
| `--elites-dir` | `str` | `None` | Shared filesystem directory for cross-pollinated elites between `ShinkaEvolve` and `OpenEvolve`. |
| `--rl`, `--dream-rsi`, `--use-rl`, `--rl-evolve` | `flag` | `False` | Activate **Dream-RSI Reinforcement Learning** (`arXiv:2609.14858`): builds online `DiscoveryTree` rollouts over real code evaluations, converts them into frozen zero-cost Replay Worlds (`trace_pool.jsonl`), dreams candidate meta-exploration policies offline, promotes the winner, and verifies empirical superiority with 5-baseline 95% Student-$t$ CIs. |
| `--rl-cycles` | `int` | `3` | Number of outer Dream-RSI recursive self-improvement cycles (`explore -> pool -> dream -> promote`). |
| `--rl-budget` | `int` | `12` | Online candidate code evaluation budget per Dream-RSI cycle. |
| `--rl-dream-candidates` | `int` | `24` | Number of candidate meta-exploration policies evaluated offline per dreaming phase (zero live code executions). |
| `--rl-llm` | `flag` | `False` | Enable local Ollama LLM meta-policy rewriting (`glm4:9b` / `deepseek-r1:7b`) during Dream-RSI offline dreaming. |
| `--rl-benchmark` | `flag` | `False` | Print the full 5-baseline matched-seed 95% Student-$t$ CI table (`Disabled`, `Random`, `Heuristic`, `NoLearning`, `DreamRSI_Learned`). |
| `--rl-seeds` | `int` | `7` | Number of matched episode seeds for the 95% Student-$t$ CI empirical benchmark. |
| `--rl-trace-pool` | `str` | `None` | Optional persistent directory for `trace_pool.jsonl` so Replay Worlds accumulate across papers and sessions. |
| `--langgraph`, `--swarm` | `flag` | `False` | Execute the 4-Arm HMAC-SHA256 signed StateGraph Research & Evolution Swarm. |
| `--status` | `flag` | `False` | Print full JSON status report of ArXiv-to-Code, LangExtract, DynaRot, and ShinkaEvolve/OpenEvolve. |
| `--list-tools`, `--mcp-tools` | `flag` | `False` | Print JSON catalog of all 9 registered Universal MCP Server tools and exit. |
| `--mcp` | `flag` | `False` | Start the ArXiv-to-Code stdio JSON-RPC 2.0 Universal MCP Server. |
| `--test` | `flag` | `False` | Run the 9-step automated end-to-end functional self-test suite. |
| `--pytest` | `flag` | `False` | Run the full Pytest unit and integration suite (`tests/`). |
| `-V`, `--version` | `flag` | `—` | Show program version (`arixv_to_code.py 1.0.0`) and exit. |

---

## 2. Complete Flag Combination Matrix (`arixv_to_code.py`)

| Goal | Command |
|:---|:---|
| **Show all flags, DynaRot tiers, pairing modes & examples** | `python arixv_to_code.py --help` |
| **Search arXiv + Hybrid Evolution (3 rounds) + Local LLM Code Verification** | `python arixv_to_code.py --search "LLM container sandbox escape" --max-results 2 --evolves --evolve-mode hybrid --evolve-count 3 --generations 4 --islands 3 --verify-llm` |
| **Search arXiv + Local Open-Weight Ollama Google LangExtract + LLM Verify** | `python arixv_to_code.py --search "multi-agent delegation security" --langextract-llm --langextract-model gemma2:2b --evolves --evolve-count 2 --verify-llm --verify-model qwen2.5:7b` |
| **Specific arXiv ID + Sequential Two-Stage (`ShinkaEvolve` $\to$ `OpenEvolve`)** | `python arixv_to_code.py --arxiv-id 2608.15888 --evolves --evolve-mode sequential --generations 4 --islands 3 --output-dir .\out_seq` |
| **Specific arXiv ID + Parallel Cross-Pollinating Ensemble** | `python arixv_to_code.py --arxiv-id 2603.02277 --evolves --evolve-mode parallel --elites-dir .\shared_elites --output-dir .\out_par` |
| **Specific arXiv ID + LLM-as-a-Judge Verification** | `python arixv_to_code.py --arxiv-id 2608.15888 --verify-llm` |
| **Search arXiv with score threshold & include implemented papers** | `python arixv_to_code.py --search "conformal jailbreak detection" --min-score 60 --max-results 3 --include-implemented` |
| **Extract local PDF / Markdown / Text + Interactive LangExtract HTML + Evolve** | `python arixv_to_code.py --extract-doc .\paper.pdf --html-report .\langextract_audit.html --evolves --output-dir .\out_doc` |
| **Specific arXiv ID + Interactive LangExtract HTML Report** | `python arixv_to_code.py --arxiv-id 2603.02277 --html-report .\audit_2603_02277.html --generate --output-dir .\out_html` |
| **ModelFusion DynaRot Hardware Sizing & Compute Split** | `python arixv_to_code.py --dynarot` |
| **Auto-Install Ollama & Dynamically Pull Resource-Fitted Models (`glm4:9b` + `deepseek-r1:7b`)** | `python arixv_to_code.py --install-models` |
| **Auto-Provision Missing Models On-Demand + Hybrid Evolve + ModelFusion Panel Verify** | `python arixv_to_code.py --arxiv-id 2608.15888 --auto-provision --langextract-llm --evolves --evolve-count 2 --verify-panel` |
| **Multi-Target Defense Coverage Audit** | `python arixv_to_code.py --arxiv-id 2603.02277 --audit` |
| **4-Arm HMAC-Signed LangGraph Research & Evolution Swarm** | `python arixv_to_code.py --arxiv-id 2603.02277 --langgraph --evolve-mode hybrid` |
| **Full JSON Status Report** | `python arixv_to_code.py --status` |
| **List All 9 Universal MCP Tools** | `python arixv_to_code.py --list-tools` |
| **Verify + Auto-Repair Retry Loop (Ruff + `mypy --strict` + Property Fuzzing + `pytest` + Ollama)** | `python arixv_to_code.py --arxiv-id 2608.15888 --evolves --rl --verify-panel --auto-repair --max-repairs 3` |
| **Start Universal MCP Server (stdio JSON-RPC)** | `python arixv_to_code.py --mcp` |
| **Run Built-In 10-Step End-to-End Self-Test** | `python arixv_to_code.py --test` |
| **Run Full Pytest Suite (All Flags + LLM Verifier + MCP + DynaRot + Evolution)** | `python arixv_to_code.py --pytest` |

---

## 3. Testing Every Flag & Executing Generated Champion Code

### A. Run the Exhaustive CLI Flag Combination & LLM Verifier Test Suites
Tests every single flag and alias (`--help`, `--version`, `--search` / `--searct`, `--arxiv-id`, `--max-results`, `--min-score`, `--include-implemented`, `--extract-doc`, `--html-report`, `--langextract-llm`, `--generate`, `--output-dir`, `--audit`, `--verify-llm` / `--verify-model`, `--dynarot` / `--sys-info`, `--evolves` / `---evolves`, all three `--evolve-mode` values, `--evolve-count`, `--generations`, `--islands`, `--elites-dir`, `--no-progress`, `--langgraph`, `--status`, `--list-tools`, and `--test`):

```powershell
$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD = "1"
python -m pytest -v tests/test_all_cli_flags.py tests/test_llm_code_verifier.py
```

### B. Run the Full Pytest Suite & Built-In 9-Step Self-Test
```powershell
python arixv_to_code.py --pytest
python arixv_to_code.py --test
```

### C. Execute Synthesized & Evolved Python Modules Directly
Every generated and evolved Python module is stored inside the organized `generated/` workspace (`INDEX.md` + `MANIFEST.json`) and includes its own deterministic benchmark (`run_deterministic_benchmark()`) and `unittest` test suite:
```powershell
# 1. Generate, evolve (2 rounds), and verify Python code for arXiv:2603.02277
python arixv_to_code.py --arxiv-id 2603.02277 --evolves --evolve-mode hybrid --evolve-count 2 --verify-llm

# 2. Execute the baseline synthesized module and the evolved champion directly
python .\generated\arxiv_2603_02277_quantifying_frontier_llm\src\arxiv_2603_02277_module.py
python .\generated\arxiv_2603_02277_quantifying_frontier_llm\evolved\champion_arxiv_2603_02277.py
```

---

## 4. Verbatim `--help` Output (`python arixv_to_code.py --help` & `python mcp_server.py --help`)

### `python arixv_to_code.py --help`
```text
usage: arixv_to_code.py [-h] [-V] [--search QUERY] [--arxiv-id ARXIV_ID]
                        [--max-results MAX_RESULTS] [--min-score MIN_SCORE]
                        [--include-implemented] [--extract-doc EXTRACT_DOC]
                        [--html-report HTML_REPORT] [--langextract-llm]
                        [--langextract-model LANGEXTRACT_MODEL] [--generate]
                        [--output-dir OUTPUT_DIR] [--audit] [--verify-llm]
                        [--verify-model VERIFY_MODEL] [--dynarot]
                        [--install-models] [--evolves]
                        [--evolve-mode {sequential,parallel,hybrid}]
                        [--evolve-count EVOLVE_COUNT]
                        [--generations GENERATIONS] [--islands ISLANDS]
                        [--elites-dir ELITES_DIR] [--evolve-llm]
                        [--no-progress] [--langgraph] [--status]
                        [--list-tools] [--mcp] [--test] [--pytest]

ArXiv-to-Code All-in-One CLI & Universal MCP Server (arixv_to_code.py v1.0.0)
--------------------------------------------------------------------------------
Autonomous arXiv Research Discovery, Google LangExtract 3-Class Source Grounding,
Zero-Mock Paper-to-Python Code Synthesis (# EVOLVE-BLOCK Convention), ModelFusion
DynaRot Hardware-Aware Model Routing, Combined ShinkaEvolve + OpenEvolve
Evolutionary Optimization, and Fail-Closed LLM Code Verification.

options:
  -h, --help            show this help message and exit
  -V, --version         Show program's version number and exit

1. arXiv Discovery & Multi-Factor Ranking (0-100 Score):
  --search QUERY, --searct QUERY, --seach QUERY, --query QUERY
                        Search query for discovering and ranking arXiv papers
                        (default: 'LLM agent sandbox escape breakout')
  --arxiv-id ARXIV_ID, --id ARXIV_ID
                        Specific arXiv paper ID to fetch, ground, and
                        synthesize into Python (e.g., 2603.02277, 2608.15888,
                        2609.00005)
  --max-results MAX_RESULTS
                        Maximum number of ranked novel arXiv papers to
                        retrieve (default: 3)
  --min-score MIN_SCORE
                        Minimum composite rank score (0.0-100.0) filter
                        threshold (default: 0.0)
  --include-implemented
                        Disable strict novelty filtering and include papers
                        already in CODEBASE_IMPLEMENTED_PAPERS

2. Google LangExtract 3-Class Source Grounding & HTML Reports:
  --extract-doc EXTRACT_DOC, --extract EXTRACT_DOC
                        Path to a local document (.pdf, .txt, .md, .tex) to
                        extract with Google LangExtract and generate Python
                        code
  --html-report HTML_REPORT
                        Write self-contained interactive Google LangExtract
                        HTML visualization (langextract.visualize) to this
                        path
  --langextract-llm     Invoke Google langextract.extract() LLM-backed 3-class
                        grounding (via local Ollama or GEMINI_API_KEY)
  --langextract-model LANGEXTRACT_MODEL
                        Optional model ID for Google langextract.extract()
                        (e.g., 'gemma2:2b', 'qwen2.5:7b', or 'gemini-2.5-flash')

3. Paper-to-Python Production Code Synthesis, Verification & Defense Audit:
  --generate            Synthesize runnable production Python module with #
                        EVOLVE-BLOCK markers (enabled automatically on
                        search/id/extract)
  --output-dir OUTPUT_DIR
                        Root output directory organized into per-paper folders
                        with INDEX.md, MANIFEST.json, src/, eval/, evolved/,
                        verification_report.json, and LangExtract HTML/JSONL
                        (default: 'generated')
  --audit, --audit-defense
                        Run multi-target defense & invariant coverage audit
                        across Python runtime, OshoosiClaw, KillSwitch, and
                        AgentOctopus
  --verify-llm, --llm-verify, --verify
                        Verify generated (and evolved) Python code using a
                        local open-weight LLM judge (Ollama via DynaRot)
                        combined with fail-closed AST, security invariant, and
                        runtime unit-test checks; saves verification_report.json
  --verify-model VERIFY_MODEL
                        Optional LLM model tag for --verify-llm (e.g.,
                        'qwen2.5:7b', 'gemma2:2b', 'deepseek-r1:7b')

4. ModelFusion DynaRot Hardware Sizing & Auto-Provisioning:
  --dynarot, --sys-info
                        Probe live free RAM & free VRAM, compute 4-objective
                        Pareto front & knee-point, and show Shinka/OpenEvolve
                        compute split
  --install-models      Automatically install/pull optimal local Ollama models
                        (ollama pull <model>) based on live available RAM and
                        VRAM

5. Combined ShinkaEvolve + OpenEvolve Evolutionary Search:
  --evolves, --evolve, --evoves
                        Evolve synthesized Python code by combining
                        ShinkaEvolve (UCB1 routing, Meta-Scratchpad, AST
                        Novelty Rejection) and OpenEvolve (Multi-Island 2D
                        MAP-Elites grid)
  --evolve-mode {sequential,parallel,hybrid}
                        Pairing mode for ShinkaEvolve + OpenEvolve:
                        'sequential', 'parallel', or 'hybrid' (default:
                        hybrid)
  --evolve-count EVOLVE_COUNT
                        Number of full evolutionary rounds/cycles to run
                        OpenEvolve + ShinkaEvolve (default: 1)
  --generations GENERATIONS
                        Number of evolutionary generations per stage inside
                        each round (default: 4)
  --islands ISLANDS     Number of OpenEvolve MAP-Elites islands for behavioral
                        niche exploration (default: 3)
  --elites-dir ELITES_DIR
                        Shared filesystem directory for ShinkaEvolve &
                        OpenEvolve cross-pollinated elites
  --evolve-llm          Enable live local Ollama LLM structural synthesis
                        calls during ShinkaEvolve discovery
  --no-progress         Disable tqdm progress bars and console spinners

6. Agentic Swarm, Universal MCP Server & Test Suites:
  --langgraph, --swarm  Execute the 4-Arm HMAC-SHA256 signed ArXiv-to-Code
                        StateGraph Research & Evolutionary Swarm
  --status              Print full JSON status report of ArXiv-to-Code,
                        LangExtract, DynaRot, and ShinkaEvolve/OpenEvolve
  --list-tools, --mcp-tools
                        Print JSON catalog of all 9 registered Universal MCP
                        Server tools and exit
  --mcp                 Start the ArXiv-to-Code Universal MCP Server over
                        stdio JSON-RPC 2.0 (9 Tools)
  --test                Run the 9-step automated end-to-end functional self-
                        test suite
  --pytest              Run the full Pytest unit and integration test suite
                        (tests/)
```

### `python mcp_server.py --help`
```text
usage: arxiv-to-code-mcp [-h] [--list-tools] [-V]

ArXiv-to-Code Universal MCP Server (stdio JSON-RPC 2.0)
Exposes 9 specialized tools for arXiv search, 3-class Google LangExtract character-span
grounding, Paper-to-Python code synthesis, ModelFusion DynaRot hardware-aware routing,
combined ShinkaEvolve + OpenEvolve evolutionary search, and LLM-based code verification.

options:
  -h, --help     show this help message and exit
  --list-tools   Print JSON catalog of all 9 registered MCP tools and exit
  -V, --version  Show MCP server version and exit
```

## Container Sandboxing, LLM Spec Extraction & External Held-Out Env Vars

### Docker Sandbox Preset (`ARXIV_TO_CODE_CONTAINER_RUNNER`)
To run untrusted candidate execution (`--evolve-llm`, `--rl-llm`, `--auto-repair`, `run_candidate_benchmark_isolated`, and chain harness scenarios) inside a hardened Docker container **without** passing `--allow-unsandboxed-exec`, set `ARXIV_TO_CODE_CONTAINER_RUNNER` (or generate the string via `arxiv_to_code.build_docker_container_runner()`):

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
- `ARXIV_TO_CODE_ALLOWED_DOC_ROOT`: restricts local file reads in MCP `extract_document_langextract` (defaults to current working directory when unset).
- `ARXIV_TO_CODE_ALLOWED_OUTPUT_ROOT`: optional guard restricting `output_html_path` writes in MCP `extract_document_langextract` using lexical + resolved containment (including symlink traversal rejection). When unset, existing behavior is preserved.

### External Held-Out Evaluation (`ARXIV_TO_CODE_HELDOUT_DIR`)
Point `ARXIV_TO_CODE_HELDOUT_DIR` to a directory **outside** this git repository containing `chains.json` (and optional `test_*.py` / `metadata.json`). `run_heldout_evaluation()` and `--eval-heldout` return **aggregate-only** metrics and are never called by optimizer or repair loops.

