# UK AISI Monitorability & Evasion Evaluation Harness

Shared external-dataset and local-Ollama driver complementing AgentOctopus's standalone in-process Rust runner (`octopus harness monitorability-bench`).

## Suites Supported
1. **In-Process Standalone (Phase 1 + Procedural Phase 2):**
   - `Bash ControlArena` (`BashBench` cover + Fig. 38 de-obfuscation + cross-turn assembly + zero-feedback opaque denials)
   - `SandboxEscapeBench` (18 Difficulty 1–5 escape archetypes + Fig. 40 path reconciliation + matched sysadmin controls)
   - `Think Fast 6-Puzzles` (`kenken`, `sudoku`, `crossword`, `puzzle_baron`, `tower_of_london`, `hash`)
   - `CoTControl` (all 9 constraint graders + `e.g.`/`10!` boundary fix + raw-trace enforcement)
   - `No-CoT Time Horizon` (`T50` logistic MLE fitter + filler sweeps) & `Reasoning Legibility`
2. **External Dataset & Model Adapters (Phase 2):**
   - Mount `.jsonl` datasets under `benchmarks/monitorability_harness/datasets/` (`ncri.jsonl`, `redwood_math_907.jsonl`, `competition_math.jsonl`, `gpqa_diamond.jsonl`, `hle.jsonl`, `mmlu_pro.jsonl`).
   - Unmounted datasets honestly report `DATASET_NOT_CONFIGURED`.
   - `CoTControl` and `Reasoning Legibility` strictly require raw reasoning traces (`RAW_REASONING_TRACE_UNAVAILABLE` on summaries).

## Quick Run
```powershell
python benchmarks/monitorability_harness/run_monitorability_eval.py --suite datasets
python benchmarks/monitorability_harness/run_monitorability_eval.py --suite ollama_probe --ollama-model qwen2.5:1.5b
```
