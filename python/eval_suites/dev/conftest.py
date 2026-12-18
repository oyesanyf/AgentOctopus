"""External dev evaluation suite loader. Loads candidate module from ARXIV_TO_CODE_CANDIDATE_PATH."""

from __future__ import annotations

import importlib.util
import os
import sys
from pathlib import Path
from typing import Any

import pytest


@pytest.fixture(scope="session")
def candidate_module() -> Any:
    cand_path_raw = os.environ.get("ARXIV_TO_CODE_CANDIDATE_PATH", "").strip()
    if not cand_path_raw:
        pytest.skip("ARXIV_TO_CODE_CANDIDATE_PATH not set")
    cand_path = Path(cand_path_raw).resolve()
    assert cand_path.is_file(), f"Candidate module not found: {cand_path}"
    spec = importlib.util.spec_from_file_location("_eval_candidate_mod", str(cand_path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules["_eval_candidate_mod"] = mod
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture(scope="session")
def engine_cls(candidate_module: Any) -> Any:
    cls = next(
        (v for k, v in vars(candidate_module).items() if k.startswith("ArxivAlgorithmEngine_") and isinstance(v, type)),
        None,
    )
    assert cls is not None, "Candidate module missing ArxivAlgorithmEngine_<slug>"
    return cls
