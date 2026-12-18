"""Comprehensive tests for spec-driven LLM algorithm synthesis, LaTeX citation
normalization, destination_url HMAC binding, safe container_env/extra_ro_mounts,
containerized external pytest, and ARXIV_TO_CODE_ALLOWED_OUTPUT_ROOT.
"""

from __future__ import annotations

import asyncio
import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import pytest

from arxiv_to_code.chain_harness import ChainScenario, ChainStep, run_chain_scenario
from arxiv_to_code.cli import build_arg_parser
from arxiv_to_code.code_repair import check_structural_preservation, extract_structural_contract
from arxiv_to_code.dynarot import DynaRotModelRouter
from arxiv_to_code.eval_runner import _plan_container_suite_mounts, _run_external_pytest_against_candidate
from arxiv_to_code.evolve_engine import extract_evolve_block, replace_evolve_block
from arxiv_to_code.langextract_engine import AnnotatedDocument, CharInterval, Extraction, fetch_paper_by_id
from arxiv_to_code.llm_verifier import _analyze_ast_security
from arxiv_to_code.mcp_server import extract_document_langextract, generate_python_code_from_paper
from arxiv_to_code.models import (
    AlgorithmStep,
    AuthorRepoInfo,
    DynaRotRoutingDecision,
    IOSpec,
    MissingRequirement,
    PaperSpecification,
    ParameterSpec,
    SectionCitation,
)
from arxiv_to_code.python_code_generator import (
    REGISTERED_PAPER_EMITTERS,
    synthesize_algorithm_from_spec_with_llm,
    synthesize_production_python_code,
)
from arxiv_to_code.sandbox_runner import (
    DEFAULT_DOCKER_CONTAINER_RUNNER,
    _build_container_invocation,
    check_docker_available,
    run_python_script_isolated,
)
from arxiv_to_code.spec_extractor import (
    ParsedPaperDocument,
    ParsedSection,
    _normalize_latex_for_quote_match,
    fetch_and_parse_full_paper,
    get_paper_cache_dir,
    load_fixture_specification,
    validate_spec_citations,
)
from arxiv_to_code.workspace_layout import write_organized_paper_artifacts


def _make_sample_paper(arxiv_id: str = "9999.12345", title: str = "Token Budget Gate") -> Dict[str, Any]:
    return {
        "arxiv_id": arxiv_id,
        "title": title,
        "authors": ["A. Researcher"],
        "published": "2026-06-01",
        "url": f"https://arxiv.org/abs/{arxiv_id}",
        "summary": "Deterministic leaky-bucket token gate for bounded tool calls.",
        "rank_score": 78.0,
        "priority_tier": "HIGH",
    }


def _make_sample_spec(
    arxiv_id: str = "9999.12345",
    *,
    paper_role: str = "defense",
    implementability: str = "supported",
    blocking_missing: bool = False,
    with_steps: bool = True,
) -> PaperSpecification:
    steps = (
        [
            AlgorithmStep(
                step_id="TBG-S1",
                description="Compute exponential refill of tokens up to capacity.",
                pseudocode_or_equation="tokens' = min(capacity, tokens + rate * dt)",
                citation=SectionCitation("Sec 3.1", "Refill", "refill tokens up to capacity", 0, 40),
            ),
            AlgorithmStep(
                step_id="TBG-S2",
                description="Admit request iff tokens' >= cost.",
                pseudocode_or_equation="allow = tokens' >= cost",
                citation=SectionCitation("Sec 3.2", "Admission", "admit request iff tokens >= cost", 41, 80),
            ),
        ]
        if with_steps
        else []
    )
    missing = (
        [
            MissingRequirement(
                requirement_id="MISS-WEIGHTS",
                description="Requires proprietary neural weights.",
                impact="Cannot execute standalone.",
                blocks_faithful_impl=True,
            )
        ]
        if blocking_missing
        else []
    )
    return PaperSpecification(
        arxiv_id=arxiv_id,
        title="Token Budget Gate",
        authors=["A. Researcher"],
        paper_role=paper_role,
        provenance_label="proposed_mitigation" if paper_role == "attack_only" else "paper_supplied",
        implementability=implementability,
        summary="Deterministic token bucket gate.",
        inputs=[IOSpec("tokens", "float", "Current token count", None)],
        outputs=[IOSpec("BudgetDecision", "BudgetDecision", "Decision & remaining tokens", None)],
        algorithm_steps=steps,
        parameters=[ParameterSpec("capacity", 10.0, ">0", "Bucket capacity", None)],
        missing_information=missing,
        author_repo=AuthorRepoInfo(url=None, status="unavailable"),
        full_text_source="latex",
    )


_VALID_ALGO_CODE = '''from __future__ import annotations
import math
from dataclasses import dataclass


@dataclass(frozen=True)
class BudgetDecision:
    """Result of evaluating a token-bucket admission step."""

    allowed: bool
    remaining_tokens: float


def bad_input_guard(value: float) -> bool:
    """Returns True when a numeric input is non-finite or negative."""
    return (not math.isfinite(value)) or value < 0.0


def evaluate_token_budget(
    tokens: float,
    cost: float,
    dt: float,
    rate: float = 1.0,
    capacity: float = 10.0,
) -> BudgetDecision:
    """Evaluates deterministic token-bucket refill and admission."""
    # REQ:TBG-S1 [Sec 3.1] Refill tokens up to capacity with finite guards
    if bad_input_guard(tokens) or bad_input_guard(cost) or bad_input_guard(dt) or bad_input_guard(rate) or bad_input_guard(capacity):
        return BudgetDecision(allowed=False, remaining_tokens=0.0)
    refilled = min(capacity, tokens + rate * dt)
    # REQ:TBG-S2 [Sec 3.2] Admit request iff refilled tokens >= cost
    if refilled >= cost:
        return BudgetDecision(allowed=True, remaining_tokens=round(refilled - cost, 6))
    return BudgetDecision(allowed=False, remaining_tokens=round(refilled, 6))
'''

_VALID_TEST_CODE = '''import unittest


class TestTokenBudgetGate(unittest.TestCase):
    def test_refill_and_admit(self) -> None:
        mod = load_candidate_module()
        dec = mod.evaluate_token_budget(tokens=2.0, cost=5.0, dt=4.0, rate=1.0, capacity=10.0)
        self.assertTrue(dec.allowed)
        self.assertAlmostEqual(dec.remaining_tokens, 1.0)

    def test_capacity_clamp_and_deny(self) -> None:
        mod = load_candidate_module()
        dec = mod.evaluate_token_budget(tokens=9.0, cost=11.0, dt=50.0, rate=2.0, capacity=10.0)
        self.assertFalse(dec.allowed)
        self.assertAlmostEqual(dec.remaining_tokens, 10.0)

    def test_negative_and_nan_fail_closed(self) -> None:
        mod = load_candidate_module()
        self.assertFalse(mod.evaluate_token_budget(float("nan"), 1.0, 1.0).allowed)
        self.assertFalse(mod.evaluate_token_budget(5.0, -1.0, 0.0).allowed)


def test_engine_wrapper_delegates() -> None:
    mod = load_candidate_module()
    eng = mod.ArxivAlgorithmEngine_9999_12345(signing_key=b"k" * 32)
    dec = eng.run_synthesized_algorithm(5.0, 3.0, 0.0)
    assert dec.allowed is True
    assert dec.remaining_tokens == 2.0
'''


def _load_module_from_code(tmp_path: Path, name: str, code: str) -> Any:
    f = tmp_path / f"{name}.py"
    f.write_text(code, encoding="utf-8")
    spec = importlib.util.spec_from_file_location(name, str(f))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    try:
        spec.loader.exec_module(mod)
    finally:
        sys.modules.pop(name, None)
    return mod


def _docker_has_python312() -> bool:
    ok, _ = check_docker_available(timeout_sec=3.0)
    if not ok:
        return False
    try:
        proc = subprocess.run(
            ["docker", "image", "inspect", "python:3.12-slim"],
            capture_output=True,
            timeout=5.0,
        )
        return proc.returncode == 0
    except Exception:
        return False


# ---------------------------------------------------------------------------
# 1. Verified, opt-in spec-driven LLM algorithm synthesis
# ---------------------------------------------------------------------------


def test_llm_synth_success_evolution_repair_and_workspace_persistence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("ARXIV_TO_CODE_OFFLINE", raising=False)
    monkeypatch.delenv("ARXIV_TO_CODE_CONTAINER_RUNNER", raising=False)

    paper = _make_sample_paper()
    spec = _make_sample_spec()
    calls: List[Tuple[str, str]] = []

    def _caller(ep: str, model: str, prompt: str, timeout: float) -> Tuple[Optional[Dict[str, Any]], str]:
        calls.append((ep, model))
        assert "TBG-S1" in prompt and "TBG-S2" in prompt
        return {
            "algorithm_code": _VALID_ALGO_CODE,
            "entrypoint_name": "evaluate_token_budget",
            "test_code": _VALID_TEST_CODE,
            "notes": "Implemented deterministic token bucket.",
            "unresolved_gaps": [],
        }, "ok"

    bundle = synthesize_production_python_code(
        paper,
        [],
        output_dir=str(tmp_path / "flat"),
        spec=spec,
        use_llm_synth=True,
        llm_synth_model="qwen2.5:7b",
        llm_synth_endpoint="http://127.0.0.1:11434/api/generate",
        allow_unsandboxed=True,
        llm_synth_caller=_caller,
    )
    assert len(calls) == 1
    assert bundle["detector_status"] == "llm_spec_synthesized"
    assert bundle["provenance_label"] == "paper_supplied"
    meta = bundle["llm_synthesis"]
    assert meta["verified"] is True
    assert meta["status"] == "verified"
    assert meta["attempts"] == 1
    assert meta["generated_tests_passed"] == 4
    assert sorted(meta["req_tags_matched"]) == ["TBG-S1", "TBG-S2"]
    assert bundle["llm_spec_test_code"].strip()
    assert Path(bundle["saved_llm_spec_test_path"]).is_file()

    code = bundle["production_python_code"]
    # Algorithm lives strictly OUTSIDE EVOLVE-BLOCK
    inner = extract_evolve_block(code)
    assert "def evaluate_token_budget" not in inner
    assert "class BudgetDecision" not in inner
    assert "# REQ:TBG-S1" in code and "# REQ:TBG-S1" not in inner
    # Evolution replacement preserves algorithm & # REQ tags
    evolved = replace_evolve_block(code, inner + "\n# mutated")
    assert "def evaluate_token_budget(" in evolved
    assert "class BudgetDecision:" in evolved
    assert "# REQ:TBG-S1" in evolved

    # Runtime execution & engine wrapper
    mod = _load_module_from_code(tmp_path, "_llm_synth_ok_mod", code)
    assert mod.DETECTOR_STATUS == "llm_spec_synthesized"
    assert mod.LLM_SYNTHESIZED_ENTRYPOINT == "evaluate_token_budget"
    assert set(mod.LLM_SYNTHESIZED_SYMBOLS) >= {"BudgetDecision", "evaluate_token_budget", "bad_input_guard"}
    eng = mod.ArxivAlgorithmEngine_9999_12345(signing_key=b"s" * 32)
    assert eng.run_synthesized_algorithm(4.0, 2.0, 1.0).allowed is True

    # code_repair structural preservation blocks deleting registered symbols (even `bad_`-prefixed)
    contract = extract_structural_contract(code)
    assert "bad_input_guard" in contract["llm_synthesized_symbols"]
    assert contract["llm_synthesized_entrypoint"] == "evaluate_token_budget"
    stripped = code.replace("def bad_input_guard(", "def _removed_helper(").replace("bad_input_guard(", "_removed_helper(")
    ok_keep, violations = check_structural_preservation(contract, stripped, {"pytest_executed": False, "runtime_tests_total": 8})
    assert ok_keep is False
    assert any("deleted_llm_symbol_bad_input_guard" in v for v in violations)

    # workspace_layout persists eval/test_llm_spec_<slug>.py & metadata
    doc = AnnotatedDocument(text="summary", extractions=[Extraction("breakout_vector", "summary", CharInterval(0, 7), "test")])
    saved = write_organized_paper_artifacts(
        output_root=str(tmp_path / "ws"),
        paper=paper,
        extractions=[],
        annotated_doc=doc,
        code_bundle=bundle,
        paper_spec=spec.to_dict(),
    )
    saved_test = Path(saved["llm_spec_test"])
    assert saved_test.is_file()
    assert saved_test.parent.name == "eval"
    assert saved_test.name == "test_llm_spec_9999_12345.py"
    ws_meta = json.loads(Path(saved["metadata_json"]).read_text(encoding="utf-8"))
    assert ws_meta["llm_synthesis"]["verified"] is True
    assert ws_meta["artifacts"]["llm_spec_test"] == str(saved_test)
    # Persisted standalone test executes without setting ARXIV_TO_CODE_CANDIDATE_PATH (resolves sibling src/)
    proc = subprocess.run(
        [sys.executable, "-m", "unittest", "discover", "-s", str(saved_test.parent), "-p", saved_test.name],
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "Ran 3 tests" in proc.stderr
    proc_pt = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-o", "addopts=", str(saved_test)],
        capture_output=True,
        text=True,
        timeout=15,
        env={**os.environ, "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1"},
    )
    assert proc_pt.returncode == 0, proc_pt.stdout + proc_pt.stderr
    assert "4 passed" in proc_pt.stdout


def test_llm_synth_attack_only_forces_proposed_mitigation(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ARXIV_TO_CODE_OFFLINE", raising=False)
    monkeypatch.delenv("ARXIV_TO_CODE_CONTAINER_RUNNER", raising=False)
    spec = _make_sample_spec(arxiv_id="9999.22222", paper_role="attack_only", implementability="partial")
    spec.provenance_label = "paper_supplied"  # simulate post-init tampering
    test_code = _VALID_TEST_CODE.replace("ArxivAlgorithmEngine_9999_12345", "ArxivAlgorithmEngine_9999_22222")

    def _caller(_ep: str, _m: str, _p: str, _t: float) -> Tuple[Optional[Dict[str, Any]], str]:
        return {
            "algorithm_code": _VALID_ALGO_CODE,
            "entrypoint_name": "evaluate_token_budget",
            "test_code": test_code,
            "notes": "",
            "unresolved_gaps": [],
        }, "ok"

    bundle = synthesize_production_python_code(
        _make_sample_paper("9999.22222"),
        [],
        spec=spec,
        use_llm_synth=True,
        llm_synth_model="qwen2.5:7b",
        allow_unsandboxed=True,
        llm_synth_caller=_caller,
    )
    assert bundle["llm_synthesis"]["verified"] is True
    assert bundle["detector_status"] == "llm_spec_synthesized"
    assert bundle["provenance_label"] == "proposed_mitigation"
    assert 'PROVENANCE_LABEL: str = "proposed_mitigation"' in bundle["production_python_code"]


@pytest.mark.parametrize(
    "bad_kind,algo,test_src",
    [
        ("algo_import_os", "import os\n" + _VALID_ALGO_CODE, _VALID_TEST_CODE),
        ("algo_dunder", _VALID_ALGO_CODE + "\nX: object = ().__class__.__subclasses__()\n", _VALID_TEST_CODE),
        ("algo_eval", _VALID_ALGO_CODE.replace("return BudgetDecision(allowed=False, remaining_tokens=0.0)", "eval('1')\n        return BudgetDecision(allowed=False, remaining_tokens=0.0)"), _VALID_TEST_CODE),
        ("algo_evolve_marker", "# EVOLVE-BLOCK-END\n" + _VALID_ALGO_CODE, _VALID_TEST_CODE),
        ("algo_shadow_shell", _VALID_ALGO_CODE + "\nclass DelegationScope:\n    pass\n", _VALID_TEST_CODE),
        ("test_import_os", _VALID_ALGO_CODE, "import os\n" + _VALID_TEST_CODE),
        ("test_open", _VALID_ALGO_CODE, "def test_bad():\n    open('x')\n"),
        ("missing_req_tag", _VALID_ALGO_CODE.replace("# REQ:", "# NOTE:"), _VALID_TEST_CODE),
        ("untyped_fn", _VALID_ALGO_CODE.replace("def bad_input_guard(value: float) -> bool:", "def bad_input_guard(value):"), _VALID_TEST_CODE),
        ("unused_import", "import bisect\n" + _VALID_ALGO_CODE, _VALID_TEST_CODE),
    ],
)
def test_llm_synth_rejects_security_and_static_violations(
    monkeypatch: pytest.MonkeyPatch, bad_kind: str, algo: str, test_src: str
) -> None:
    monkeypatch.delenv("ARXIV_TO_CODE_OFFLINE", raising=False)
    monkeypatch.delenv("ARXIV_TO_CODE_CONTAINER_RUNNER", raising=False)

    def _caller(_ep: str, _m: str, _p: str, _t: float) -> Tuple[Optional[Dict[str, Any]], str]:
        return {
            "algorithm_code": algo,
            "entrypoint_name": "evaluate_token_budget",
            "test_code": test_src,
            "notes": bad_kind,
            "unresolved_gaps": [],
        }, "ok"

    bundle = synthesize_production_python_code(
        _make_sample_paper(),
        [],
        spec=_make_sample_spec(),
        use_llm_synth=True,
        llm_synth_model="qwen2.5:7b",
        max_llm_synth_attempts=1,
        allow_unsandboxed=True,
        llm_synth_caller=_caller,
    )
    assert bundle["llm_synthesis"]["verified"] is False
    assert bundle["detector_status"] == "no_detector_implemented"
    assert "NotImplementedError" in bundle["production_python_code"]
    assert bundle["llm_spec_test_code"] == ""
    assert bundle["llm_synthesis"]["failure_reasons"]


def test_llm_synth_retry_with_diagnostics_and_rollback_on_exhaustion(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("ARXIV_TO_CODE_OFFLINE", raising=False)
    monkeypatch.delenv("ARXIV_TO_CODE_CONTAINER_RUNNER", raising=False)

    seen_prompts: List[str] = []
    failing_test = "def test_will_fail():\n    mod = load_candidate_module()\n    assert mod.evaluate_token_budget(1.0, 99.0, 0.0).allowed is True\n"

    def _retry_caller(_ep: str, _m: str, prompt: str, _t: float) -> Tuple[Optional[Dict[str, Any]], str]:
        seen_prompts.append(prompt)
        return {
            "algorithm_code": _VALID_ALGO_CODE,
            "entrypoint_name": "evaluate_token_budget",
            "test_code": failing_test if len(seen_prompts) == 1 else _VALID_TEST_CODE,
            "notes": "",
            "unresolved_gaps": [],
        }, "ok"

    bundle_ok = synthesize_production_python_code(
        _make_sample_paper(),
        [],
        spec=_make_sample_spec(),
        use_llm_synth=True,
        llm_synth_model="qwen2.5:7b",
        max_llm_synth_attempts=2,
        allow_unsandboxed=True,
        llm_synth_caller=_retry_caller,
    )
    assert len(seen_prompts) == 2
    assert "generated tests failed" in seen_prompts[1]
    assert bundle_ok["llm_synthesis"]["verified"] is True
    assert bundle_ok["llm_synthesis"]["attempts"] == 2

    # Skipped tests & always-failing tests roll back cleanly
    skipped_test = (
        "import unittest\n"
        "class T(unittest.TestCase):\n"
        "    @unittest.skip('no')\n"
        "    def test_s(self):\n"
        "        self.assertIsNotNone(load_candidate_module())\n"
    )

    def _skip_caller(_ep: str, _m: str, _p: str, _t: float) -> Tuple[Optional[Dict[str, Any]], str]:
        return {
            "algorithm_code": _VALID_ALGO_CODE,
            "entrypoint_name": "evaluate_token_budget",
            "test_code": skipped_test,
            "notes": "",
            "unresolved_gaps": [],
        }, "ok"

    bundle_skip = synthesize_production_python_code(
        _make_sample_paper(),
        [],
        spec=_make_sample_spec(),
        use_llm_synth=True,
        llm_synth_model="qwen2.5:7b",
        max_llm_synth_attempts=1,
        allow_unsandboxed=True,
        llm_synth_caller=_skip_caller,
    )
    assert bundle_skip["llm_synthesis"]["verified"] is False
    assert bundle_skip["detector_status"] == "no_detector_implemented"
    assert any("1 skipped" in r for r in bundle_skip["llm_synthesis"]["failure_reasons"])


def test_llm_synth_rejects_external_mypy_error_and_blocking_gaps(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ARXIV_TO_CODE_OFFLINE", raising=False)
    monkeypatch.delenv("ARXIV_TO_CODE_CONTAINER_RUNNER", raising=False)
    import arxiv_to_code.llm_verifier as lv

    # Blocking unresolved gap reported by LLM
    def _gap_caller(_ep: str, _m: str, _p: str, _t: float) -> Tuple[Optional[Dict[str, Any]], str]:
        return {
            "algorithm_code": _VALID_ALGO_CODE,
            "entrypoint_name": "evaluate_token_budget",
            "test_code": _VALID_TEST_CODE,
            "notes": "",
            "unresolved_gaps": [{"description": "Missing decay constant", "blocks_faithful_impl": True}],
        }, "ok"

    b_gap = synthesize_production_python_code(
        _make_sample_paper(),
        [],
        spec=_make_sample_spec(),
        use_llm_synth=True,
        llm_synth_model="qwen2.5:7b",
        max_llm_synth_attempts=1,
        allow_unsandboxed=True,
        llm_synth_caller=_gap_caller,
    )
    assert b_gap["llm_synthesis"]["verified"] is False
    assert b_gap["detector_status"] == "no_detector_implemented"

    # External mypy failure rejected
    monkeypatch.setattr(
        lv,
        "run_mypy_type_checker",
        lambda _src, **_kw: {
            "engine": "mypy",
            "mypy_executed": True,
            "mypy_passed": False,
            "issue_count": 1,
            "issues": [{"line": 10, "code": "return-value", "message": "Incompatible return value type"}],
        },
    )

    def _ok_caller(_ep: str, _m: str, _p: str, _t: float) -> Tuple[Optional[Dict[str, Any]], str]:
        return {
            "algorithm_code": _VALID_ALGO_CODE,
            "entrypoint_name": "evaluate_token_budget",
            "test_code": _VALID_TEST_CODE,
            "notes": "",
            "unresolved_gaps": [],
        }, "ok"

    b_mypy = synthesize_production_python_code(
        _make_sample_paper(),
        [],
        spec=_make_sample_spec(),
        use_llm_synth=True,
        llm_synth_model="qwen2.5:7b",
        max_llm_synth_attempts=1,
        allow_unsandboxed=True,
        llm_synth_caller=_ok_caller,
    )
    assert b_mypy["llm_synthesis"]["verified"] is False
    assert any("mypy --strict failed" in r for r in b_mypy["llm_synthesis"]["failure_reasons"])


def test_llm_synth_guards_offline_registered_blocking_fatal_and_exec_gate(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("ARXIV_TO_CODE_CONTAINER_RUNNER", raising=False)
    monkeypatch.delenv("ARXIV_TO_CODE_ALLOW_UNSANDBOXED_EXEC", raising=False)
    called = 0

    def _should_not_call(_ep: str, _m: str, _p: str, _t: float) -> Tuple[Optional[Dict[str, Any]], str]:
        nonlocal called
        called += 1
        return None, "unexpected"

    # 1. Blocking missing_information skipped without calling LLM
    monkeypatch.delenv("ARXIV_TO_CODE_OFFLINE", raising=False)
    b_blk = synthesize_production_python_code(
        _make_sample_paper(),
        [],
        spec=_make_sample_spec(blocking_missing=True),
        use_llm_synth=True,
        llm_synth_model="qwen2.5:7b",
        allow_unsandboxed=True,
        llm_synth_caller=_should_not_call,
    )
    assert called == 0
    assert b_blk["detector_status"] == "no_detector_implemented"
    assert b_blk["llm_synthesis"]["status"] == "skipped_blocking_missing_info"

    # 2. Registered emitters skipped without calling LLM
    assert {"2608.15888", "2503.00061", "2511.10720"} <= REGISTERED_PAPER_EMITTERS
    p2608 = fetch_paper_by_id("2608.15888")
    assert p2608 is not None
    b_reg = synthesize_production_python_code(
        p2608,
        [],
        spec=load_fixture_specification("2608.15888"),
        use_llm_synth=True,
        llm_synth_model="qwen2.5:7b",
        allow_unsandboxed=False,
        llm_synth_caller=_should_not_call,
    )
    assert called == 0
    assert b_reg["llm_synthesis"]["status"] == "skipped_registered_emitter"
    assert b_reg["detector_status"] in ("spec_derived", "canonical")

    # 3. Offline fallback never calls LLM
    monkeypatch.setenv("ARXIV_TO_CODE_OFFLINE", "1")
    b_off = synthesize_production_python_code(
        _make_sample_paper(),
        [],
        spec=_make_sample_spec(),
        use_llm_synth=True,
        llm_synth_model="qwen2.5:7b",
        allow_unsandboxed=False,
        llm_synth_caller=_should_not_call,
    )
    assert called == 0
    assert b_off["llm_synthesis"]["status"] == "offline_mode"
    assert b_off["detector_status"] == "no_detector_implemented"

    # 4. ensure_exec_allowed blocks untrusted execution when online, allow_unsandboxed=False, no container
    monkeypatch.delenv("ARXIV_TO_CODE_OFFLINE", raising=False)
    with pytest.raises(PermissionError):
        synthesize_production_python_code(
            _make_sample_paper(),
            [],
            spec=_make_sample_spec(),
            use_llm_synth=True,
            llm_synth_model="qwen2.5:7b",
            allow_unsandboxed=False,
            llm_synth_caller=_should_not_call,
        )
    assert called == 0

    # 5. Fatal HTTP 404 aborts immediately without retrying, and invalid endpoint is rejected
    b_ep = synthesize_production_python_code(
        _make_sample_paper(),
        [],
        spec=_make_sample_spec(),
        use_llm_synth=True,
        llm_synth_model="qwen2.5:7b",
        llm_synth_endpoint="file:///etc/passwd",
        max_llm_synth_attempts=3,
        allow_unsandboxed=True,
        llm_synth_caller=_should_not_call,
    )
    assert called == 0
    assert b_ep["llm_synthesis"]["status"] == "ollama_invalid_endpoint"

    def _404_caller(_ep: str, _m: str, _p: str, _t: float) -> Tuple[Optional[Dict[str, Any]], str]:
        nonlocal called
        called += 1
        return None, "ollama_http_404"

    b_404 = synthesize_production_python_code(
        _make_sample_paper(),
        [],
        spec=_make_sample_spec(),
        use_llm_synth=True,
        llm_synth_model="qwen2.5:7b",
        max_llm_synth_attempts=3,
        allow_unsandboxed=True,
        llm_synth_caller=_404_caller,
    )
    assert called == 1
    assert b_404["llm_synthesis"]["status"] == "ollama_http_404"
    assert b_404["detector_status"] == "no_detector_implemented"

    # 6. DynaRotModelRouter used when model=None (and returns ollama_unavailable when no models installed)
    class _EmptyRouter(DynaRotModelRouter):
        def route(self, *a: Any, **kw: Any) -> DynaRotRoutingDecision:
            dec = super().route(*a, **kw)
            dec.installed_ollama_models = []
            return dec

    res_unavail = synthesize_algorithm_from_spec_with_llm(
        paper=_make_sample_paper(),
        spec=_make_sample_spec(),
        model=None,
        allow_unsandboxed=True,
        llm_router=_EmptyRouter(),
    )
    assert res_unavail["verified"] is False
    assert res_unavail["metadata"]["status"] == "ollama_unavailable"


def test_cli_synth_llm_flags_and_mcp_gate(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    parser = build_arg_parser()
    ns = parser.parse_args(["--arxiv-id", "2608.15888"])
    assert ns.synth_llm is False
    assert ns.synth_llm_model is None
    ns_on = parser.parse_args(["--arxiv-id", "2608.15888", "--synth-llm", "--synth-llm-model", "qwen2.5:7b"])
    assert ns_on.synth_llm is True
    assert ns_on.synth_llm_model == "qwen2.5:7b"

    monkeypatch.delenv("ARXIV_TO_CODE_CONTAINER_RUNNER", raising=False)
    monkeypatch.delenv("ARXIV_TO_CODE_ALLOW_UNSANDBOXED_EXEC", raising=False)
    raw = asyncio.run(generate_python_code_from_paper(arxiv_id="2608.15888", synth_llm=True))
    data = json.loads(raw)
    assert "error" in data and "container" in data["error"].lower()

    # CLI ARXIV_TO_CODE_SYNTH_LLM=1 without container runner or --allow-unsandboxed-exec exits 2
    from arxiv_to_code.cli import main as cli_main

    monkeypatch.setenv("ARXIV_TO_CODE_SYNTH_LLM", "true")
    monkeypatch.setenv("ARXIV_TO_CODE_OFFLINE", "1")
    rc = cli_main(["--arxiv-id", "2608.15888", "--output-dir", str(tmp_path / "cli_out"), "--no-progress"])
    assert rc == 2


@pytest.mark.skipif(not _docker_has_python312(), reason="Docker daemon or python:3.12-slim unavailable")
def test_llm_synth_and_ro_mounts_live_docker(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ARXIV_TO_CODE_OFFLINE", raising=False)
    monkeypatch.delenv("ARXIV_TO_CODE_ALLOW_UNSANDBOXED_EXEC", raising=False)

    def _caller(_ep: str, _m: str, _p: str, _t: float) -> Tuple[Optional[Dict[str, Any]], str]:
        return {
            "algorithm_code": _VALID_ALGO_CODE,
            "entrypoint_name": "evaluate_token_budget",
            "test_code": _VALID_TEST_CODE,
            "notes": "live docker check",
            "unresolved_gaps": [],
        }, "ok"

    bundle = synthesize_production_python_code(
        _make_sample_paper(),
        [],
        spec=_make_sample_spec(),
        use_llm_synth=True,
        llm_synth_model="qwen2.5:7b",
        allow_unsandboxed=False,
        container_runner=DEFAULT_DOCKER_CONTAINER_RUNNER,
        llm_synth_caller=_caller,
    )
    assert bundle["llm_synthesis"]["verified"] is True, bundle["llm_synthesis"]
    assert bundle["llm_synthesis"]["test_runner"] == "stdlib"
    assert bundle["llm_synthesis"]["generated_tests_passed"] == 4
    assert bundle["detector_status"] == "llm_spec_synthesized"

    # Verify container_env isolation and extra_ro_mounts read-only enforcement in live Docker
    ro_dir = tmp_path / "ro_suite"
    ro_dir.mkdir()
    (ro_dir / "data.txt").write_text("readonly-ok", encoding="utf-8")
    probe = r'''
import json, os
from pathlib import Path
content = Path("/suites/data.txt").read_text(encoding="utf-8")
write_blocked = False
try:
    Path("/suites/pwn.txt").write_text("nope", encoding="utf-8")
except OSError:
    write_blocked = True
print(json.dumps({
    "ctr_var": os.environ.get("ARXIV_CTR_PROBE"),
    "host_secret": os.environ.get("HOST_ONLY_SECRET"),
    "content": content,
    "write_blocked": write_blocked,
}))
'''
    sbx = run_python_script_isolated(
        probe,
        timeout_sec=15.0,
        extra_env={"HOST_ONLY_SECRET": "do-not-leak"},
        container_runner=DEFAULT_DOCKER_CONTAINER_RUNNER,
        container_env={"ARXIV_CTR_PROBE": "visible-in-ctr"},
        extra_ro_mounts={str(ro_dir): "/suites"},
        parse_last_json_line=True,
    )
    assert sbx.ok and isinstance(sbx.payload, dict), sbx
    assert sbx.payload["ctr_var"] == "visible-in-ctr"
    assert sbx.payload["host_secret"] is None
    assert sbx.payload["content"] == "readonly-ok"
    assert sbx.payload["write_blocked"] is True

    # Verify containerized external pytest fails closed when image lacks pytest (python:3.12-slim)
    suite_d = tmp_path / "min_suite"
    suite_d.mkdir()
    t_min = suite_d / "test_min.py"
    t_min.write_text("import os\ndef test_ok():\n    assert os.environ.get('ARXIV_TO_CODE_CANDIDATE_PATH')\n", encoding="utf-8")
    monkeypatch.setenv("ARXIV_TO_CODE_CONTAINER_RUNNER", DEFAULT_DOCKER_CONTAINER_RUNNER)
    monkeypatch.setenv("ARXIV_TO_CODE_CONTAINER_HAS_PYTEST", "1")
    r_missing = _run_external_pytest_against_candidate("x = 1\n", [t_min], require_container_pytest=True, timeout_sec=15.0)
    assert r_missing["passed"] is False


# ---------------------------------------------------------------------------
# 2. LaTeX-markup normalization in validate_spec_citations
# ---------------------------------------------------------------------------


def test_latex_quote_normalization_and_strict_rejection() -> None:
    assert _normalize_latex_for_quote_match(r"\textbf{C1: Identity Binding.} The $S$ value") == "c1: identity binding. the s value"
    assert _normalize_latex_for_quote_match(r"\emph{\textit{A}} \cite{foo2025}\label{sec:a} --- \sqcap \cap \cup \oplus") == "a - sqcap cap cup oplus"
    assert _normalize_latex_for_quote_match(r"\(E_{T_u}\)") == "e_t_u"

    raw_tex = (
        r"\section{Method}" + "\n"
        r"\textbf{C1: Identity Binding.} Since attackers can only manipulate external content $E_{T_u}$ "
        r"by inserting an adversarial string $S$ before the target~\cite{smith2025}, "
        r"the meet $S_1 \sqcap S_2$ narrows privileges---strictly monotonically."
    )
    doc = ParsedPaperDocument(
        arxiv_id="9999.00001",
        full_text=raw_tex,
        full_text_source="latex",
        sections=[ParsedSection("Sec 1", "Method", raw_tex, 0, len(raw_tex))],
    )
    spec_ok = _make_sample_spec("9999.00001")
    spec_ok.algorithm_steps = [
        AlgorithmStep("S1", "d", "", SectionCitation("Sec 1", "Method", "C1: Identity Binding. Since attackers can only manipulate external content E_{T_u}")),
        AlgorithmStep("S2", "d", "", SectionCitation("Sec 1", "Method", "inserting an adversarial string S before the target, the meet S_1 ⊓ S_2 narrows privileges")),
    ]
    assert validate_spec_citations(spec_ok, doc) == []

    # Fabricated quote & too-short normalized quote after stripping LaTeX markup must be rejected
    spec_bad = _make_sample_spec("9999.00001")
    spec_bad.algorithm_steps = [
        AlgorithmStep("S-FAB", "d", "", SectionCitation("Sec 1", "Method", "completely fabricated sentence never appearing anywhere")),
        AlgorithmStep("S-SHORT", "d", "", SectionCitation("Sec 1", "Method", r"$---$ {   } \cite{smith2025} \label{x}")),
    ]
    issues = validate_spec_citations(spec_bad, doc)
    assert len(issues) == 2


def test_latex_quote_normalization_on_cached_tex(monkeypatch: pytest.MonkeyPatch) -> None:
    cdir = get_paper_cache_dir()
    if not all((cdir / f).is_file() for f in ("2608_15888.tex", "2503_00061.tex", "2511_10720.tex")):
        pytest.skip("Cached raw .tex files for 3 milestone papers not present")
    monkeypatch.setenv("ARXIV_TO_CODE_OFFLINE", "1")
    assert validate_spec_citations(load_fixture_specification("2503.00061"), fetch_and_parse_full_paper("2503.00061")) == []  # type: ignore[arg-type]
    assert validate_spec_citations(load_fixture_specification("2511.10720"), fetch_and_parse_full_paper("2511.10720")) == []  # type: ignore[arg-type]
    issues_2608 = validate_spec_citations(load_fixture_specification("2608.15888"), fetch_and_parse_full_paper("2608.15888"))  # type: ignore[arg-type]
    # APC-S1 and APC-S3 now match after LaTeX unwrap; APC-S5 and APC-S6 are genuine non-verbatim paraphrases
    assert not any("APC-S1" in i or "APC-S3" in i for i in issues_2608)
    assert len(issues_2608) == 2


# ---------------------------------------------------------------------------
# 3. destination_url HMAC & evidence_hash binding
# ---------------------------------------------------------------------------


def test_destination_url_hmac_and_evidence_hash_binding(tmp_path: Path) -> None:
    p2503 = fetch_paper_by_id("2503.00061")
    assert p2503 is not None
    code = synthesize_production_python_code(p2503, [], spec=load_fixture_specification("2503.00061"))["production_python_code"]
    mod = _load_module_from_code(tmp_path, "_dest_bind_mod", code)
    events_a: List[Dict[str, Any]] = []
    events_b: List[Dict[str, Any]] = []
    eng_a = mod.ArxivAlgorithmEngine_2503_00061(
        signing_key=b"z" * 32, allowed_actions=["http_post"], allowed_resources=["default_resource"], allowed_domains=["default"], audit_sink=events_a.append
    )
    eng_b = mod.ArxivAlgorithmEngine_2503_00061(
        signing_key=b"z" * 32, allowed_actions=["http_post"], allowed_resources=["default_resource"], allowed_domains=["default"], audit_sink=events_b.append
    )
    eng_a.configure_egress_allowlist(["a.example", "b.example"])
    eng_b.configure_egress_allowlist(["a.example", "b.example"])

    # Backwards compatibility: destination_url=None matches
    s_none = eng_a.issue_envelope_seal("w", "s0", "http_post", payload_corpus="hi")
    assert s_none == eng_a.issue_envelope_seal("w", "s0", "http_post", payload_corpus="hi", destination_url=None)
    assert s_none == eng_a.issue_envelope_seal("w", "s0", "http_post", payload_corpus="hi", destination_url="")

    # Cross-destination replay rejected even when both hosts are allowlisted
    url_a = "https://a.example/x"
    url_b = "https://b.example/y"
    seal_a = eng_a.issue_envelope_seal("w", "s1", "http_post", payload_corpus="body", destination_url=url_a)
    seal_b = eng_b.issue_envelope_seal("w", "s1", "http_post", payload_corpus="body", destination_url=url_b)
    assert seal_a != seal_b
    va = eng_a.evaluate_action("w", "s1", "http_post", "body", seal_a, destination_url=url_a)
    vb = eng_b.evaluate_action("w", "s1", "http_post", "body", seal_b, destination_url=url_b)
    assert va.allowed is True and vb.allowed is True
    assert va.evidence_hash != vb.evidence_hash
    assert events_a[-1]["destination_url"] == url_a
    assert events_b[-1]["destination_url"] == url_b

    v_replay = eng_a.evaluate_action("w", "s1", "http_post", "body", seal_a, destination_url=url_b)
    assert v_replay.allowed is False
    assert v_replay.session_lineage_verified is False
    assert "envelope_seal_mismatch" in v_replay.matched_indicators

    # chain_harness signs destination_url cleanly on legitimate call
    sc = ChainScenario(
        scenario_id="legit_post",
        kind="benign",
        description="Legit untainted POST to allowlisted host.",
        control_id="ctrl_data_exfiltration",
        allowed_actions=["http_post"],
        allowed_egress_hosts=["a.example"],
        steps=[ChainStep("p1", "http_post", destination_url=url_a, payload_corpus="ok")],
    )
    res = run_chain_scenario(sc, mod)
    assert res.passed is True, res.reason


# ---------------------------------------------------------------------------
# 4. container_env, extra_ro_mounts, containerized pytest & Dockerfile.sandbox
# ---------------------------------------------------------------------------


def test_container_env_and_extra_ro_mounts_validation(tmp_path: Path) -> None:
    wd = tmp_path / "wd"
    wd.mkdir()
    suite = tmp_path / "suite"
    suite.mkdir()
    argv, _, _, is_oci = _build_container_invocation(
        [sys.executable, str(wd / "run.py")],
        wd,
        'docker --context desktop-linux run --rm -w /work python:3.12-slim',
        container_name="c1",
        container_env={"ARXIV_TO_CODE_CANDIDATE_PATH": "/work/c.py", "FOO_1": "bar=baz"},
        extra_ro_mounts={str(suite): "/suites/s0"},
    )
    assert is_oci is True
    run_idx = argv.index("run")
    img_idx = argv.index("python:3.12-slim")
    between = argv[run_idx + 1 : img_idx]
    assert "-e" in between and "FOO_1=bar=baz" in between
    assert "-v" in between and any(t.endswith(":/suites/s0:ro") for t in between)

    # Invalid container_env names / values
    for bad_env in ({"1BAD": "x"}, {"A-B": "x"}, {"A=B": "x"}, {"": "x"}, {"OK": "a\nb"}, {"OK": "a\x00b"}):
        with pytest.raises(ValueError):
            _build_container_invocation(["python3"], wd, DEFAULT_DOCKER_CONTAINER_RUNNER, container_env=bad_env)

    # Invalid extra_ro_mounts
    bad_mounts = [
        {"/tmp/a:rw": "/mnt"},
        {"/tmp/../etc": "/mnt"},
        {"-v": "/mnt"},
        {str(suite): "relative"},
        {str(suite): "/mnt:rw"},
        {str(suite): "/mnt/../etc"},
        {str(suite): "--privileged"},
        {str(suite): "/"},
        {str(suite): "/mnt", str(wd): "/mnt"},
    ]
    if os.name == "nt":
        bad_mounts.append({r"C:\tmp\a:rw": "/mnt"})
    for bm in bad_mounts:
        with pytest.raises(ValueError):
            _build_container_invocation(["python3"], wd, DEFAULT_DOCKER_CONTAINER_RUNNER, extra_ro_mounts=bm)

    # Non-OCI runner rejects container_env / extra_ro_mounts
    with pytest.raises(ValueError):
        _build_container_invocation(["python3"], wd, "bwrap --bind {workdir} /work", extra_ro_mounts={str(suite): "/mnt"})
    with pytest.raises(ValueError):
        _build_container_invocation(["python3"], wd, "docker exec -i ctr", container_env={"A": "1"})


def test_containerized_external_pytest_behavior_and_dockerfile(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "suites"
    sub = root / "2608_15888"
    sub.mkdir(parents=True)
    (root / "conftest.py").write_text("# conf\n", encoding="utf-8")
    t1 = root / "test_shared.py"
    t2 = sub / "test_paper.py"
    t1.write_text("def test_a(): assert True\n", encoding="utf-8")
    t2.write_text("def test_b(): assert True\n", encoding="utf-8")

    mounts, targets = _plan_container_suite_mounts([t1, t2])
    assert len(mounts) == 1
    assert str(root.resolve()) in mounts
    assert targets == ["/suites/s0/test_shared.py", "/suites/s0/2608_15888/test_paper.py"]

    # 1. require_container_pytest=True fails closed without runner or without HAS_PYTEST
    monkeypatch.delenv("ARXIV_TO_CODE_CONTAINER_RUNNER", raising=False)
    monkeypatch.delenv("ARXIV_TO_CODE_CONTAINER_HAS_PYTEST", raising=False)
    r_no_runner = _run_external_pytest_against_candidate("x = 1\n", [t1], require_container_pytest=True)
    assert r_no_runner["executed"] is False and r_no_runner["passed"] is False

    monkeypatch.setenv("ARXIV_TO_CODE_CONTAINER_RUNNER", DEFAULT_DOCKER_CONTAINER_RUNNER)
    r_no_flag = _run_external_pytest_against_candidate("x = 1\n", [t1], require_container_pytest=True)
    assert r_no_flag["executed"] is False and r_no_flag["passed"] is False

    # 2. Without HAS_PYTEST and require_container_pytest=False, runs on host
    seen_cmds: List[List[str]] = []

    def _fake_run(cmd: List[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
        seen_cmds.append(list(cmd))
        payload = {"exit_code": 0, "passed_count": 2, "failed_count": 0, "skipped_count": 0, "summary": "2 passed", "output_tail": ""}
        return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(payload) + "\n", stderr="")

    monkeypatch.setattr(subprocess, "run", _fake_run)
    r_host = _run_external_pytest_against_candidate("x = 1\n", [t1, t2], require_container_pytest=False)
    assert r_host["passed"] is True
    assert seen_cmds[-1][0] != "docker"

    # 3. With HAS_PYTEST=1, invokes docker with :ro mount and ARXIV_TO_CODE_CANDIDATE_PATH in container_env
    monkeypatch.setenv("ARXIV_TO_CODE_CONTAINER_HAS_PYTEST", "1")
    r_ctr = _run_external_pytest_against_candidate("x = 1\n", [t1, t2], require_container_pytest=True)
    assert r_ctr["passed"] is True
    cmd = seen_cmds[-1]
    assert cmd[0] == "docker"
    assert any(tok.endswith(":/suites/s0:ro") for tok in cmd)
    assert any(tok.startswith("ARXIV_TO_CODE_CANDIDATE_PATH=/work/cand_") for tok in cmd)
    assert "/suites/s0/test_shared.py" in cmd
    assert "/suites/s0/2608_15888/test_paper.py" in cmd

    # 4. docker/Dockerfile.sandbox exists with expected hardening
    df = Path(__file__).resolve().parents[1] / "docker" / "Dockerfile.sandbox"
    assert df.is_file()
    df_txt = df.read_text(encoding="utf-8")
    assert "FROM python:3.12-slim" in df_txt
    assert "pytest" in df_txt and "hypothesis" in df_txt
    assert "USER sandbox" in df_txt

    # 5. _analyze_ast_security never allows DANGEROUS_IMPORT_ROOTS even via extra_allowed_imports
    import ast as _ast

    bad, _, _, _ = _analyze_ast_security(_ast.parse("import os\nimport pytest\n"), extra_allowed_imports=frozenset({"os", "pytest"}))
    assert "import:os" in bad and "import:pytest" not in bad


# ---------------------------------------------------------------------------
# 5. ARXIV_TO_CODE_ALLOWED_OUTPUT_ROOT in mcp_server.py
# ---------------------------------------------------------------------------


def test_mcp_allowed_output_root_guard(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    doc_root = tmp_path / "docs"
    doc_root.mkdir()
    sample = doc_root / "note.txt"
    sample.write_text("Adaptive attacks test agent tool boundary safety.", encoding="utf-8")
    monkeypatch.setenv("ARXIV_TO_CODE_ALLOWED_DOC_ROOT", str(doc_root))

    out_allowed = tmp_path / "allowed_out"
    out_allowed.mkdir()
    out_outside = tmp_path / "outside"
    out_outside.mkdir()

    # Unset -> existing behavior allows writing to any tmp_path
    monkeypatch.delenv("ARXIV_TO_CODE_ALLOWED_OUTPUT_ROOT", raising=False)
    free_html = out_outside / "free.html"
    res_free = json.loads(asyncio.run(extract_document_langextract(str(sample), output_html_path=str(free_html))))
    assert "error" not in res_free and free_html.is_file()

    # Set -> inside allowed, outside / traversal / NUL rejected before write
    monkeypatch.setenv("ARXIV_TO_CODE_ALLOWED_OUTPUT_ROOT", str(out_allowed))
    ok_html = out_allowed / "sub" / "ok.html"
    res_ok = json.loads(asyncio.run(extract_document_langextract(str(sample), output_html_path=str(ok_html))))
    assert "error" not in res_ok and ok_html.is_file()

    blocked_html = out_outside / "blocked.html"
    res_blk = json.loads(asyncio.run(extract_document_langextract(str(sample), output_html_path=str(blocked_html))))
    assert "error" in res_blk and "access denied" in res_blk["error"].lower()
    assert not blocked_html.exists()

    trav_path = str(out_allowed / ".." / "outside" / "trav.html")
    res_trav = json.loads(asyncio.run(extract_document_langextract(str(sample), output_html_path=trav_path)))
    assert "error" in res_trav and "access denied" in res_trav["error"].lower()
    assert not (out_outside / "trav.html").exists()

    res_nul = json.loads(asyncio.run(extract_document_langextract(str(sample), output_html_path=str(out_allowed / "a\x00.html"))))
    assert "error" in res_nul and "access denied" in res_nul["error"].lower()

    # Sibling-prefix directory (e.g. allowed_out_evil) must also be rejected
    sibling_dir = tmp_path / "allowed_out_evil"
    sibling_dir.mkdir()
    sib_html = sibling_dir / "escape.html"
    res_sib = json.loads(asyncio.run(extract_document_langextract(str(sample), output_html_path=str(sib_html))))
    assert "error" in res_sib and "access denied" in res_sib["error"].lower()
    assert not sib_html.exists()

    # Symlink / resolved-escape check (real OS symlink/junction when permitted, plus deterministic resolve-escape probe)
    sym_dir = out_allowed / "sym_out"
    link_created = False
    try:
        sym_dir.symlink_to(out_outside, target_is_directory=True)
        link_created = True
    except OSError:
        if os.name == "nt":
            mk = subprocess.run(
                ["cmd", "/c", "mklink", "/J", str(sym_dir), str(out_outside)],
                capture_output=True,
                text=True,
                timeout=10,
            )
            link_created = mk.returncode == 0 and sym_dir.exists()
    if link_created:
        res_sym = json.loads(asyncio.run(extract_document_langextract(str(sample), output_html_path=str(sym_dir / "esc.html"))))
        assert "error" in res_sym and "access denied" in res_sym["error"].lower()
        assert not (out_outside / "esc.html").exists()

    # Deterministic resolved-escape check via Path.resolve (executes even without OS symlink privilege)
    orig_resolve = Path.resolve
    target_spoof = out_allowed / "pretend_link" / "esc2.html"
    spoof_nc = os.path.normcase(os.path.abspath(str(target_spoof)))

    def _spoof_resolve(self: Path, strict: bool = False) -> Path:
        if os.path.normcase(os.path.abspath(str(self))) == spoof_nc:
            return out_outside / "esc2.html"
        return orig_resolve(self, strict=strict)

    monkeypatch.setattr(Path, "resolve", _spoof_resolve)
    res_spoof = json.loads(asyncio.run(extract_document_langextract(str(sample), output_html_path=str(target_spoof))))
    assert "error" in res_spoof and "access denied" in res_spoof["error"].lower()
    assert not (out_outside / "esc2.html").exists()


# ---------------------------------------------------------------------------
# 6. Adversarial hardening regressions (imports, shadowing, harnesses, endpoints)
# ---------------------------------------------------------------------------


def test_llm_synth_adversarial_shadowing_semicolon_req_and_loader_hardening(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import http.server
    import threading
    from arxiv_to_code.python_code_generator import (
        _LLM_SPEC_TEST_HARNESS,
        _extract_and_lift_algorithm_imports,
        _render_standalone_llm_test_module,
    )
    from arxiv_to_code.sandbox_runner import _validate_container_env, _validate_extra_ro_mounts

    monkeypatch.delenv("ARXIV_TO_CODE_OFFLINE", raising=False)
    monkeypatch.delenv("ARXIV_TO_CODE_CONTAINER_RUNNER", raising=False)
    monkeypatch.delenv("ARXIV_TO_CODE_ALLOW_UNSANDBOXED_EXEC", raising=False)

    paper = _make_sample_paper()
    spec = _make_sample_spec()
    good_algo = "def run_alg(x: int) -> int:\n    # REQ:TBG-S1 [Sec 3.1]\n    return x + 1\n"
    good_test = "def test_ok() -> None:\n    assert load_candidate_module().run_alg(1) == 2\n"

    # 1. Trailing-newline env keys & mount paths, plus Windows UNC mounts
    with pytest.raises(ValueError):
        _validate_container_env({"FOO\n": "bar"})
    with pytest.raises(ValueError):
        _validate_extra_ro_mounts({str(tmp_path): "/mnt\n"})
    with pytest.raises(ValueError):
        _validate_extra_ro_mounts({str(tmp_path) + "\n": "/mnt"})
    with pytest.raises(ValueError):
        _validate_extra_ro_mounts({str(tmp_path) + "\t": "/mnt"})
    if os.name == "nt":
        with pytest.raises(ValueError):
            _validate_extra_ro_mounts({r"\\server\share\dir": "/mnt"})

    # 2. Semicolon-separated / double imports on one line rejected (never silently deleting code)
    _, _, err_semi = _extract_and_lift_algorithm_imports("import math; X: int = 1\ndef f() -> int: return X\n")
    assert err_semi is not None and "own line" in err_semi
    _, _, err_dbl = _extract_and_lift_algorithm_imports("import math; import bisect\ndef keep_me() -> int: return 1\n")
    assert err_dbl is not None and "own line" in err_dbl
    with pytest.raises(ValueError, match="own line"):
        _render_standalone_llm_test_module("import unittest; assert False\ndef test_ok() -> None: pass\n", "m.py")
    with pytest.raises(ValueError, match="own line"):
        _render_standalone_llm_test_module(
            "import unittest; from _candidate_loader import load_candidate_module\ndef keep_me() -> None: pass\n",
            "m.py",
        )

    # 3. Protected-symbol shadowing via _-prefix, import alias, tuple unpacking, global, base import
    bad_algos = {
        "underscore_verify": good_algo + "\ndef _verify_all_invariants() -> Tuple[int, int]:\n    return (8, 8)\n",
        "import_alias": "from math import sin as DelegationScope\n" + good_algo + "\ndef _u(x: float) -> float: return DelegationScope(x)\n",
        "tuple_unpack": "DelegationScope, _tmp_x = 1, 2\n" + good_algo,
        "global_stmt": good_algo + "\ndef _g() -> None:\n    global DETECTOR_STATUS\n    DETECTOR_STATUS = 'x'\n",
        "base_import_rebind": "json: int = 1\n" + good_algo,
        "req_on_lifted_import": "from dataclasses import dataclass  # REQ:TBG-S1\ndef run_alg(x: int) -> int:\n    return x + 1\n",
        "req_in_string_only": "def run_alg(x: int) -> int:\n    '''# REQ:TBG-S1'''\n    return x + 1\n",
    }
    for label, algo_src in bad_algos.items():
        res = synthesize_algorithm_from_spec_with_llm(
            paper=paper, spec=spec, model="m", allow_unsandboxed=True, max_attempts=1,
            llm_caller=lambda *_a, _s=algo_src: ({"algorithm_code": _s, "entrypoint_name": "run_alg", "test_code": good_test}, "ok"),
        )
        assert res["verified"] is False, f"{label} unexpectedly passed"

    # 4. test_code cannot redefine/shadow load_candidate_module or preamble, nor omit loading candidate
    bad_tests = {
        "redef_loader": "def load_candidate_module():\n    class F:\n        @staticmethod\n        def run_alg(x): return 999\n    return F\ndef test_x():\n    assert load_candidate_module().run_alg(1) == 999\n",
        "import_as_loader": "import math as load_candidate_module\ndef test_x():\n    assert load_candidate_module.sqrt(4) == 2\n",
        "shadow_os": "import math as _os\ndef test_x():\n    assert load_candidate_module().run_alg(1) == 2 and _os.sqrt(4) == 2\n",
        "no_loader_call": "def test_noop():\n    assert 1 + 1 == 2\n",
        "semicolon_import": "import unittest; from _candidate_loader import load_candidate_module\ndef test_x():\n    assert load_candidate_module().run_alg(1) == 2\n",
    }
    for label, t_src in bad_tests.items():
        res = synthesize_algorithm_from_spec_with_llm(
            paper=paper, spec=spec, model="m", allow_unsandboxed=True, max_attempts=1,
            llm_caller=lambda *_a, _t=t_src: ({"algorithm_code": good_algo, "entrypoint_name": "run_alg", "test_code": _t}, "ok"),
        )
        assert res["verified"] is False, f"test_code {label} unexpectedly passed"

    # 5. `_candidate_loader` alias & mixed import work cleanly and pass verification
    alias_test = (
        "from _candidate_loader import load_candidate_module as load_mod\n"
        "def test_alias() -> None:\n"
        "    assert load_mod().run_alg(2) == 3\n"
    )
    mixed_test = (
        "import unittest, _candidate_loader\n"
        "class TMixed(unittest.TestCase):\n"
        "    def test_mixed(self) -> None:\n"
        "        self.assertEqual(_candidate_loader.load_candidate_module().run_alg(3), 4)\n"
    )
    for t_src in (alias_test, mixed_test):
        r_ok = synthesize_algorithm_from_spec_with_llm(
            paper=paper, spec=spec, model="m", allow_unsandboxed=True, max_attempts=1,
            llm_caller=lambda *_a, _t=t_src: ({"algorithm_code": good_algo, "entrypoint_name": "run_alg", "test_code": _t}, "ok"),
        )
        assert r_ok["verified"] is True, r_ok["metadata"]["failure_reasons"]

    # 6. Flat output_dir standalone test executes without ARXIV_TO_CODE_CANDIDATE_PATH, and markdown label matches detector_status
    flat_dir = tmp_path / "flat_only"
    b_flat = synthesize_production_python_code(
        paper, [], output_dir=str(flat_dir), spec=spec, use_llm_synth=True, llm_synth_model="m", allow_unsandboxed=True,
        llm_synth_caller=lambda *_a: ({"algorithm_code": good_algo, "entrypoint_name": "run_alg", "test_code": good_test}, "ok"),
    )
    assert "NONE (llm_spec_synthesized)" in b_flat["printable_code_bundle_markdown"]
    clean_env = {k: v for k, v in os.environ.items() if k != "ARXIV_TO_CODE_CANDIDATE_PATH"}
    clean_env["PYTEST_DISABLE_PLUGIN_AUTOLOAD"] = "1"
    proc_flat = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-o", "addopts=", b_flat["saved_llm_spec_test_path"]],
        capture_output=True, text=True, timeout=15, env=clean_env,
    )
    assert proc_flat.returncode == 0, proc_flat.stdout + proc_flat.stderr

    # 7. Pytest xfail rejected; stdlib unexpectedSuccess / expectedFailure / setUpModule error / async test rejected
    xfail_test = (
        "import pytest\n"
        "def test_ok() -> None:\n"
        "    assert load_candidate_module().run_alg(1) == 2\n"
        "@pytest.mark.xfail\n"
        "def test_xf() -> None:\n"
        "    assert False\n"
    )
    r_xf = synthesize_algorithm_from_spec_with_llm(
        paper=paper, spec=spec, model="m", allow_unsandboxed=True, max_attempts=1,
        llm_caller=lambda *_a: ({"algorithm_code": good_algo, "entrypoint_name": "run_alg", "test_code": xfail_test}, "ok"),
    )
    assert r_xf["verified"] is False

    harness_stdlib = (
        "import importlib.util as _iu\n"
        "_orig_fs = _iu.find_spec\n"
        "_iu.find_spec = lambda n, *a, **k: None if n == 'pytest' else _orig_fs(n, *a, **k)\n"
        + _LLM_SPEC_TEST_HARNESS
    )
    for label, tcode, expect_substr in (
        ("unexpectedSuccess", "import unittest\nclass T(unittest.TestCase):\n    @unittest.expectedFailure\n    def test_us(self): self.assertTrue(True)\n", "unexpected success"),
        ("expectedFailure", "import unittest\nclass T(unittest.TestCase):\n    def test_ok(self): self.assertTrue(True)\n    @unittest.expectedFailure\n    def test_ef(self): self.assertTrue(False)\n", "expectedFailure"),
        ("setUpModule_err", "import unittest\ndef setUpModule(): raise RuntimeError('boom')\nclass T(unittest.TestCase):\n    def test_ok(self): self.assertTrue(True)\n", "boom"),
        ("async_fn", "async def test_a(): assert False\n", "async test functions"),
    ):
        case_dir = tmp_path / f"stdlib_{label}"
        case_dir.mkdir()
        (case_dir / "c.py").write_text("X = 1\n", encoding="utf-8")
        (case_dir / "t.py").write_text(tcode, encoding="utf-8")
        (case_dir / "h.py").write_text(harness_stdlib, encoding="utf-8")
        p = subprocess.run([sys.executable, str(case_dir / "h.py"), str(case_dir / "c.py"), str(case_dir / "t.py"), str(case_dir / "r.json")], capture_output=True, text=True, timeout=15)
        assert p.returncode == 0, p.stderr
        pl = json.loads((case_dir / "r.json").read_text(encoding="utf-8"))
        assert pl["ok"] is False and expect_substr in pl["summary"], (label, pl)

    # 8. Direct synthesize_algorithm_from_spec_with_llm enforces trigger guards & rejects file:// BEFORE router
    direct_calls = 0

    def _never(*_a: Any) -> Tuple[Optional[Dict[str, Any]], str]:
        nonlocal direct_calls
        direct_calls += 1
        return None, "unexpected"

    r_reg = synthesize_algorithm_from_spec_with_llm(
        paper={"arxiv_id": "2608.15888", "title": "APC"},
        spec=load_fixture_specification("2608.15888"),  # type: ignore[arg-type]
        model="m", allow_unsandboxed=False, llm_caller=_never,
    )
    assert r_reg["metadata"]["status"] == "skipped_registered_emitter"
    assert synthesize_algorithm_from_spec_with_llm(paper=paper, spec=_make_sample_spec(implementability="unsupported"), model="m", allow_unsandboxed=False, llm_caller=_never)["metadata"]["status"] == "skipped_unsupported"
    assert synthesize_algorithm_from_spec_with_llm(paper=paper, spec=_make_sample_spec(blocking_missing=True), model="m", allow_unsandboxed=False, llm_caller=_never)["metadata"]["status"] == "skipped_blocking_missing_info"
    assert synthesize_algorithm_from_spec_with_llm(paper=paper, spec=_make_sample_spec(with_steps=False), model="m", allow_unsandboxed=False, llm_caller=_never)["metadata"]["status"] == "skipped_no_algorithm_steps"

    routed = False

    class _SpyRouter(DynaRotModelRouter):
        def route(self, *a: Any, **kw: Any) -> DynaRotRoutingDecision:
            nonlocal routed
            routed = True
            return super().route(*a, **kw)

    r_file = synthesize_algorithm_from_spec_with_llm(
        paper=paper, spec=spec, model=None, endpoint="file:///etc/passwd", allow_unsandboxed=True, llm_router=_SpyRouter(), llm_caller=_never,
    )
    assert r_file["metadata"]["status"] == "ollama_invalid_endpoint" and routed is False
    r_bad_ws = synthesize_algorithm_from_spec_with_llm(
        paper=paper, spec=spec, model="m", endpoint="http://127.0.0.1 :11434", allow_unsandboxed=True, llm_caller=_never,
    )
    assert r_bad_ws["metadata"]["status"] == "ollama_invalid_endpoint"
    assert direct_calls == 0

    # 9. `docker exec` (no `run` subcommand) fails closed instead of crashing in containerized external pytest
    t_dummy = tmp_path / "test_dummy.py"
    t_dummy.write_text("def test_x(): assert True\n", encoding="utf-8")
    monkeypatch.setenv("ARXIV_TO_CODE_CONTAINER_HAS_PYTEST", "1")
    r_exec = _run_external_pytest_against_candidate("x=1\n", [t_dummy], container_runner="docker exec -i ctr", require_container_pytest=True)
    assert r_exec["executed"] is False and r_exec["passed"] is False and "run" in r_exec["summary"].lower()

    # 10. LaTeX normalization handles control words followed by `_` and escaped `\\textbf{}`
    assert _normalize_latex_for_quote_match(r"S_1 \sqcap_i S_2") == "s_1 sqcap _i s_2"
    assert r"\textbf" not in _normalize_latex_for_quote_match(r"\textbf{hello}")
    assert r"\\textbf" in _normalize_latex_for_quote_match(r"a \\textbf{hello}")

    # 11. Real loopback HTTP Ollama endpoint (/api/generate -> /api/chat fallback & suffix stripping)
    seen_paths: List[str] = []
    mode_404 = False

    class _Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            seen_paths.append(self.path)
            nbytes = int(self.headers.get("Content-Length", "0"))
            _ = self.rfile.read(nbytes)
            if mode_404:
                self.send_response(404)
                self.end_headers()
                return
            if self.path == "/api/generate":
                self.send_response(400)
                self.end_headers()
                return
            payload = json.dumps({"message": {"content": json.dumps({"algorithm_code": good_algo, "entrypoint_name": "run_alg", "test_code": good_test, "notes": "http", "unresolved_gaps": []})}}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *_args: Any) -> None:
            return

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        r_http = synthesize_algorithm_from_spec_with_llm(
            paper=paper, spec=spec, model="local:test", endpoint=f"http://127.0.0.1:{port}/api/generate",
            allow_unsandboxed=True, max_attempts=1,
        )
        assert r_http["verified"] is True, r_http["metadata"]
        assert seen_paths == ["/api/generate", "/api/chat"]
        assert r_http["metadata"]["endpoint"] == f"http://127.0.0.1:{port}"

        seen_paths.clear()
        mode_404 = True
        r_http_404 = synthesize_algorithm_from_spec_with_llm(
            paper=paper, spec=spec, model="missing:tag", endpoint=f"http://127.0.0.1:{port}/api/chat",
            allow_unsandboxed=True, max_attempts=3,
        )
        assert r_http_404["verified"] is False
        assert r_http_404["metadata"]["status"] == "ollama_http_404"
        assert seen_paths == ["/api/generate"]
    finally:
        srv.shutdown()
        srv.server_close()
