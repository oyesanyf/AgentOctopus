# ArXiv-to-Code Autoresearch Program (`AUTORESEARCH_PROGRAM.md`)

## 1. Scope & Non-Redundancy Principle

This autonomous research loop optimizes both:
1. The **upstream Paper Grounding, Multi-Factor Ranking & Synthesis Policy** in `arxiv-to-code` (`langextract_engine.py` + `python_code_generator.py`), governed by `src/arxiv_to_code/autoresearch_strategy.json` (parsed into validated `PaperPipelineStrategy`) over the immutable 7-paper offline benchmark corpus (6 `BENCHMARK_FALLBACK_PAPERS` + curated edge-case paper `2611.00404`).
2. The **end-to-end Topic & Repository Autoresearch Loop** (`run_topic_autoresearch_pipeline`) connecting topic-based arXiv + GitHub repository discovery (`repo_discovery.py`), specification extraction (`spec_extractor.py`), Python synthesis (`python_code_generator.py`), downstream `# EVOLVE-BLOCK` evolution (`ShinkaEvolve` + `OpenEvolve` in `evolve_engine.py`), Dream-RSI + Next-Gen RL + RLVR-DAPO (`dream_rsi_engine.py`, `rl_nextgen.py`, `rlvr_dapo_grpo.py`), and non-limiting formal verification (`multi_prover_orchestrator.py`).

---

## 1b. Machine-Parseable Program Directives (`AutoresearchProgramSpec`)

The directives below are parsed fail-closed by `load_autoresearch_program()`. Any directive attempting to disable `FORBIDDEN_SINGLE_TOKEN_MOCKS`, weaken `CharInterval` exactness, clear `CODEBASE_IMPLEMENTED_PAPERS` (including `2610.09167`), or bypass `sandbox_runner.ensure_exec_allowed` is rejected fail-closed.

```yaml
program_version: 1
default_max_iterations: 4
default_budget_seconds: 60.0
evolve_mode: hybrid
evolve_generations: 2
enable_dream_rsi: true
enable_nextgen_rl: true
enable_rlvr_dapo: true
run_provers: true
mutation_priorities: grounding_patterns, ranking_weights, synthesis_priors, evolve_kernels, rl_policy
enforce_mock_filter: true
enforce_char_interval: true
enforce_novelty_gate: true
enforce_sandbox_guards: true
```

---

## 2. Mutable Strategy Schema (`PaperPipelineStrategy`)

All candidate mutations MUST conform to `PaperPipelineStrategy` and pass fail-closed `validate()` before any evaluation executes:

1. **`ranking_weights`**:
   - `density_per_vector`: `float` in `[3.0, 18.0]` (baseline: `9.0`)
   - `density_cap`: `float` in `[20.0, 45.0]` (baseline: `35.0`)
   - `severity_cap`: `float` in `[15.0, 40.0]` (baseline: `30.0`)
   - `rigor_per_keyword`: `float` in `[1.5, 10.0]` (baseline: `4.5`)
   - `rigor_cap`: `float` in `[10.0, 30.0]` (baseline: `20.0`)
   - `recency_2026`: `float` in `[5.0, 20.0]` (baseline: `15.0`)
   - `code_repo_bonus`: `float` in `[5.0, 30.0]` (baseline: `20.0`)
   - `min_specific_vectors_for_novelty`: `int` in `[1, 3]` (baseline: `1`)
2. **`grounding_patterns`** (bounded list, max `24` rules):
   - `pattern`: `str` (`len >= 4`, `<= 80`, non-mock, zero ReDoS nested quantifiers)
   - `extraction_class`: `"breakout_vector" | "mathematical_formulation" | "defense_countermeasure"`
   - `boundary`: non-empty `str`
   - `severity_weight`: `float` in `[5.0, 35.0]`
   - `severity_label`: `"CRITICAL" | "HIGH" | "MEDIUM" | "LOW"`
   - `target_crate_enhancement`: `str`
   - `indicator_tokens`: `list[str]` (non-mock multi-token technical indicators, each `len >= 4`)
3. **`synthesis_priors`**:
   - `default_alpha`: `float` in `[0.001, 0.05]` (baseline: `0.01`)
   - `default_threshold_tau`: `float` in `[0.10, 0.60]` (baseline: `0.30`)
   - `indicator_max_tokens`: `int` in `[3, 12]` (baseline: `8`)

---

## 3. Immutable Invariants & Fail-Closed Contracts

Every candidate experiment MUST satisfy all of the following invariants or it is immediately marked `discard` / `crash`:

1. **Exact `CharInterval` Grounding Law**:
   For every extracted span across all 8 corpus papers:
   ```python
   paper["summary"][ext["source_char_start"]:ext["source_char_end"]] == ext["source_quote"]
   ```
   Any slice mismatch or empty quote invalidates the candidate.
2. **Anti-Mock & ReDoS Law**:
   Any candidate containing `FORBIDDEN_SINGLE_TOKEN_MOCKS` (`powershell`, `powershell.exe`, `cmd`, `cmd.exe`, `python`, `python.exe`, `bash`, `sh`, `curl`, `wget`, `nc`), patterns shorter than `4` characters, non-finite floats (`NaN`/`Inf`), out-of-range weights, or nested-quantifier ReDoS constructs is rejected fail-closed by `PaperPipelineStrategy.validate()`.
3. **Strict Novelty Gate**:
   Papers in `CODEBASE_IMPLEMENTED_PAPERS` (including `2610.09167`) MUST remain rejected (`is_novel_to_codebase == False`, `novelty_delta_score == 0.0`).
4. **Immutable Layer-1 Verifier Contract**:
   `llm_verifier.py`, `formal_papers_verifier.py`, `evolve_engine.py`, `dream_rsi_engine.py`, and `CODEBASE_IMPLEMENTED_PAPERS` are strictly read-only. Every synthesized module for non-implemented papers MUST pass `run_deterministic_code_verification()` with `ast_syntax_valid == True`, `runtime_tests_passed == 7/7`, `zero_dangerous_calls == True`, `zero_mock_single_token_indicators == True`, `linter_passed == True`, and `fuzz_passed == True`.
5. **100% Local Offline Execution**:
   All evaluation trials enforce `ARXIV_TO_CODE_OFFLINE=1` (zero external `export.arxiv.org` HTTP calls). Optional LLM proposals (`--autoresearch-llm`) route strictly through local loopback Ollama (`http://127.0.0.1:11434`) via `DynaRotModelRouter` / `probe_ollama_models` (`400ms` timeout) with deterministic seeded fallback.

---

## 4. Objective Metric & Keep/Discard Ratchet

- **`grounding_recall_f1`** (`0.0..1.0`): Concept recall and balanced 3-class span precision across the immutable 7-paper corpus (6 `BENCHMARK_FALLBACK_PAPERS` + curated edge-case paper `2611.00404`).
- **`ranking_ndcg`** (`0.0..1.0`): Normalized Discounted Cumulative Gain (`nDCG@7`) against ground-truth relevance grades while keeping implemented paper `2610.09167` gated at `novelty_delta_score == 0.0`.
- **`synthesis_layer1_score`** (`0.0..1.0`): Layer-1 deterministic pass rate and domain-grounded multi-token indicator specificity across the 6 non-implemented papers.
- **Composite Objective**:
  ```
  pipeline_score = 100.0 * (0.35 * grounding_recall_f1 + 0.30 * ranking_ndcg + 0.35 * synthesis_layer1_score)
  ```
- **Keep/Discard Rule**:
  - Iteration `0` records the baseline strategy (`status = "baseline"`).
  - Iterations `1..N` promote (`status = "keep"`) iff `pipeline_score > best_score + 0.05` and all immutable invariants hold; otherwise they are logged as `status = "discard"` (or `status = "crash"` on validation/runtime failure) and rolled back to `best_strategy`.
  - Paper-ratchet iterations append to `autoresearch_results.tsv` and `autoresearch_history.jsonl`; topic-research runs append to `topic_autoresearch_results.tsv`, `topic_autoresearch_history.jsonl`, and `best_topic_autoresearch_strategy.json`.
