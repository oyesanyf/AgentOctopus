# Held-Out Evaluation Suite Schema Smoke Fixture

This directory contains **no real held-out evaluation cases**. It exists solely to document
the expected directory schema and run automated smoke tests verifying that `eval_runner.run_heldout_evaluation()`
reads `ARXIV_TO_CODE_HELDOUT_DIR` and returns aggregate-only metrics.

In real use, store the actual held-out suite **outside** this git repository and point
`ARXIV_TO_CODE_HELDOUT_DIR` to that directory so neither automated optimization loops nor
coding agents editing this repository can inspect held-out cases.

Expected layout inside `$ARXIV_TO_CODE_HELDOUT_DIR`:
- `chains.json` (or `<slug>/chains.json`): list of `ChainScenario` JSON objects.
- `test_*.py` (or `<slug>/test_*.py`): optional pytest checks consuming `ARXIV_TO_CODE_CANDIDATE_PATH`.
