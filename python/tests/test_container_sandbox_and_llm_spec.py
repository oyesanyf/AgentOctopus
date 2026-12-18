"""Unit tests for container sandboxing, chunked LLM spec extraction, and Lean cwd probing."""

from __future__ import annotations

import http.server
import json
import os
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import pytest

from arxiv_to_code.cli import build_arg_parser
from arxiv_to_code.dynarot import DynaRotModelRouter
from arxiv_to_code.lean_provisioner import get_lean_versions
from arxiv_to_code.llm_verifier import (
    run_generated_code_pytest,
    run_property_based_fuzzing_and_benchmark,
)
from arxiv_to_code.models import DynaRotRoutingDecision
from arxiv_to_code.python_code_generator import synthesize_production_python_code
from arxiv_to_code.sandbox_runner import (
    DEFAULT_DOCKER_CONTAINER_RUNNER,
    _build_container_invocation,
    build_docker_container_runner,
    check_docker_available,
    ensure_exec_allowed,
    resolve_container_runner,
    run_python_script_isolated,
)
from arxiv_to_code.spec_extractor import (
    ParsedPaperDocument,
    ParsedSection,
    _invoke_ollama_spec_json,
    _parse_chunk_extraction_payload,
    _parse_strict_json_object,
    _render_section_for_chunk,
    chunk_paper_sections,
    extract_paper_specification,
    extract_paper_specification_with_llm,
    validate_spec_citations,
)


# ---------------------------------------------------------------------------
# 1. Container Sandboxing (sandbox_runner.py)
# ---------------------------------------------------------------------------


def test_build_docker_container_runner_shape_and_validation() -> None:
    preset = build_docker_container_runner(
        image="python:3.12-slim",
        memory="256m",
        pids_limit=64,
        cpus="1.0",
        mount_target="/work",
        read_only_root=True,
        tmpfs_size="32m",
        user="1000:1000",
    )
    assert preset.startswith("docker run --rm --network=none ")
    for flag in (
        "--read-only",
        "--tmpfs /tmp:rw,noexec,nosuid,size=32m",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--memory=256m",
        "--pids-limit=64",
        "--cpus=1.0",
        "--user 1000:1000",
        '-v "{workdir}:/work:rw"',
        "-w /work",
        "python:3.12-slim",
    ):
        assert flag in preset
    assert "python:3.12-slim" in DEFAULT_DOCKER_CONTAINER_RUNNER

    with pytest.raises(ValueError):
        build_docker_container_runner(image="python:3.12-slim; rm -rf /")
    with pytest.raises(ValueError):
        build_docker_container_runner(image="--privileged")
    with pytest.raises(ValueError):
        build_docker_container_runner(user="--privileged")
    with pytest.raises(ValueError):
        build_docker_container_runner(mount_target="relative/work")
    with pytest.raises(ValueError):
        build_docker_container_runner(mount_target="/work:rw")
    with pytest.raises(ValueError):
        build_docker_container_runner(mount_target="/work/../etc")
    with pytest.raises(ValueError):
        build_docker_container_runner(pids_limit=0)
    with pytest.raises(ValueError):
        build_docker_container_runner(pids_limit=True)


def test_resolve_container_runner_and_ensure_exec_allowed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ARXIV_TO_CODE_CONTAINER_RUNNER", raising=False)
    monkeypatch.delenv("ARXIV_TO_CODE_ALLOW_UNSANDBOXED_EXEC", raising=False)
    assert resolve_container_runner() is None
    with pytest.raises(PermissionError):
        ensure_exec_allowed(untrusted_llm=True, allow_unsandboxed=False)

    monkeypatch.setenv("ARXIV_TO_CODE_CONTAINER_RUNNER", DEFAULT_DOCKER_CONTAINER_RUNNER)
    assert resolve_container_runner() == DEFAULT_DOCKER_CONTAINER_RUNNER
    assert resolve_container_runner("") is None  # explicit bypass
    ensure_exec_allowed(untrusted_llm=True, allow_unsandboxed=False)

    # Empty-quote or malformed unclosed-quote runner strings must NOT bypass ensure_exec_allowed
    for bad_runner in ('""', "''", '  ""  '):
        monkeypatch.setenv("ARXIV_TO_CODE_CONTAINER_RUNNER", bad_runner)
        assert resolve_container_runner() is None
        with pytest.raises(PermissionError):
            ensure_exec_allowed(untrusted_llm=True, allow_unsandboxed=False)
    monkeypatch.setenv("ARXIV_TO_CODE_CONTAINER_RUNNER", 'docker run "unclosed')
    with pytest.raises(ValueError):
        resolve_container_runner()
    with pytest.raises(PermissionError):
        ensure_exec_allowed(untrusted_llm=True, allow_unsandboxed=False)


def test_build_container_invocation_oci_and_non_oci(tmp_path: Path) -> None:
    wd = tmp_path / "sbx dir"
    wd.mkdir()
    script = wd / "_runner_abc.py"
    script.write_text("print(1)\n", encoding="utf-8")

    argv, oci_bin, cname, is_oci = _build_container_invocation(
        [sys.executable, str(script), str(wd / "cand.py"), "--flag"],
        wd,
        DEFAULT_DOCKER_CONTAINER_RUNNER,
        container_name="arxiv-sbx-abc",
    )
    assert is_oci is True
    assert oci_bin == "docker"
    assert cname == "arxiv-sbx-abc"
    assert argv[:4] == ["docker", "run", "--name", "arxiv-sbx-abc"]
    assert argv[-4:] == ["python3", "_runner_abc.py", "cand.py", "--flag"]
    vol_arg = argv[argv.index("-v") + 1]
    assert vol_arg.endswith(":/work:rw")
    if os.name == "nt":
        assert "\\" not in vol_arg

    # Non-OCI wrapper preserves host python and does not inject --name
    argv2, oci_bin2, cname2, is_oci2 = _build_container_invocation(
        [sys.executable, str(script)],
        wd,
        "bwrap --bind {workdir} /work --chdir /work",
        container_name="arxiv-sbx-abc",
    )
    assert is_oci2 is False
    assert oci_bin2 is None and cname2 is None
    assert "--name" not in argv2
    assert argv2[-2] == sys.executable

    # OCI global flags before `run` still inject `--name` after `run`, and mid-token quotes work
    argv_ctx, oci_ctx, cname_ctx, is_oci_ctx = _build_container_invocation(
        [sys.executable, str(script)],
        wd,
        'docker --context desktop-linux run --rm -e FOO="bar baz" python:3.12-slim',
        container_name="arxiv-sbx-ctx",
    )
    assert is_oci_ctx is True and oci_ctx == "docker" and cname_ctx == "arxiv-sbx-ctx"
    assert argv_ctx[:6] == ["docker", "--context", "desktop-linux", "run", "--name", "arxiv-sbx-ctx"]
    assert argv_ctx[argv_ctx.index("-e") + 1] == "FOO=bar baz"

    # Empty-quote runner raises rather than silently returning unsandboxed argv
    with pytest.raises(ValueError):
        _build_container_invocation([sys.executable, str(script)], wd, '""')


def test_llm_verifier_honors_container_runner_for_fuzz_and_pytest(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen_cmds: List[List[str]] = []

    def _fake_run(cmd: List[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
        seen_cmds.append(list(cmd))
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setenv("ARXIV_TO_CODE_CONTAINER_RUNNER", DEFAULT_DOCKER_CONTAINER_RUNNER)
    monkeypatch.setattr(subprocess, "run", _fake_run)

    run_property_based_fuzzing_and_benchmark("x = 1\n", num_trials=0, benchmark_iterations=1)
    assert seen_cmds and seen_cmds[-1][0] == "docker"

    run_generated_code_pytest("def test_ok():\n    assert True\n", arxiv_id="9999.00001")
    assert len(seen_cmds) == 2 and seen_cmds[-1][0] == "docker"


def test_run_python_script_isolated_uses_env_runner_and_cleans_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen_cmds: List[List[str]] = []

    def _fake_ok(cmd: List[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
        seen_cmds.append(list(cmd))
        return subprocess.CompletedProcess(cmd, 0, stdout='{"ok": true}\n', stderr="")

    monkeypatch.setenv("ARXIV_TO_CODE_CONTAINER_RUNNER", DEFAULT_DOCKER_CONTAINER_RUNNER)
    monkeypatch.setattr(subprocess, "run", _fake_ok)
    res = run_python_script_isolated("print('hi')\n", timeout_sec=5.0)
    assert res.ok is True
    assert seen_cmds and seen_cmds[0][0] == "docker"
    assert seen_cmds[0][-2] == "python3"
    assert seen_cmds[0][-1].startswith("_runner_")

    # Explicit empty string bypasses env var
    seen_cmds.clear()
    run_python_script_isolated("print('hi')\n", container_runner="")
    assert seen_cmds[0][0] == sys.executable

    # Timeout triggers docker rm -f on injected container name
    rm_calls: List[List[str]] = []

    def _fake_timeout(cmd: List[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
        if len(cmd) >= 2 and cmd[1] == "rm":
            rm_calls.append(list(cmd))
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
        raise subprocess.TimeoutExpired(cmd=cmd, timeout=1.0)

    monkeypatch.setattr(subprocess, "run", _fake_timeout)
    res_to = run_python_script_isolated("import time; time.sleep(10)\n", timeout_sec=1.0)
    assert res_to.ok is False and res_to.timed_out is True
    assert len(rm_calls) == 1
    assert rm_calls[0][:3] == ["docker", "rm", "-f"]
    assert rm_calls[0][3].startswith("arxiv-sbx-")


def test_check_docker_available_variants(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *_a, **_kw: subprocess.CompletedProcess([], 0, stdout="29.10.1\n", stderr=""),
    )
    assert check_docker_available() == (True, "29.10.1")

    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *_a, **_kw: subprocess.CompletedProcess([], 1, stdout="", stderr="Cannot connect to the Docker daemon"),
    )
    ok, msg = check_docker_available()
    assert ok is False and "Cannot connect" in msg

    def _missing(*_a: Any, **_kw: Any) -> Any:
        raise FileNotFoundError("docker not found")

    monkeypatch.setattr(subprocess, "run", _missing)
    ok2, msg2 = check_docker_available()
    assert ok2 is False and "FileNotFoundError" in msg2


# ---------------------------------------------------------------------------
# 2. Chunked Structured-JSON LLM Spec Extraction (spec_extractor.py)
# ---------------------------------------------------------------------------


def _sample_doc() -> ParsedPaperDocument:
    sec1_body = "We present PolicyShield, a deterministic runtime defense enforcing capability leases."
    sec2_body = (
        "Each tool call is checked against a monotonic lease counter t <= L_max. "
        "If the caller presents an expired lease or invokes an unlisted tool, PolicyShield denies the action."
    )
    sec3_body = "We assume the lease authority signing key remains outside the untrusted model context."
    full = "\n\n".join([sec1_body, sec2_body, sec3_body])
    s1 = ParsedSection("Sec 1", "Introduction", sec1_body, 0, len(sec1_body))
    s2 = ParsedSection("Sec 2", "Method", sec2_body, len(sec1_body) + 2, len(sec1_body) + 2 + len(sec2_body))
    s3 = ParsedSection("Sec 3", "Assumptions", sec3_body, len(full) - len(sec3_body), len(full))
    return ParsedPaperDocument(arxiv_id="9999.55555", full_text=full, full_text_source="latex", sections=[s1, s2, s3])


def _sample_paper(title: str = "PolicyShield: Runtime Defense for Tool Agents") -> Dict[str, Any]:
    return {
        "arxiv_id": "9999.55555",
        "title": title,
        "authors": ["A. Researcher"],
        "summary": "A runtime defense enforcing monotonic capability leases.",
    }


def _fake_router(installed: List[str], calibrated: Optional[str] = None) -> Any:
    class _StubRouter(DynaRotModelRouter):
        def route(self, *_a: Any, **_kw: Any) -> DynaRotRoutingDecision:
            return DynaRotRoutingDecision(
                task_category="test",
                target_language="python",
                complexity_score=5,
                requires_reasoning=True,
                hardware_tier="MID",
                primary_model="qwen2.5:7b",
                shinka_heavy_reasoning_model="qwen2.5:7b",
                openevolve_fast_mutation_model="qwen2.5:3b",
                ensemble_size=1,
                suggested_models=list(installed),
                pareto_knee_model="qwen2.5:7b",
                pareto_front_models=list(installed),
                ucb1_scores={},
                installed_ollama_models=list(installed),
                missing_models=[],
                auto_install_commands=[],
                routed_by="stub",
                routing_duration_ms=1.0,
                hardware={},
                calibrated_installed_model=calibrated,
            )

    return _StubRouter()


def test_chunk_paper_sections_splits_skips_refs_and_prioritizes() -> None:
    big_body = "\n\n".join(f"Paragraph {i}: " + ("x" * 280) for i in range(10))
    secs = [
        ParsedSection("Sec 1", "Introduction", "Intro text.", 0, 11),
        ParsedSection("Sec 2", "Method", big_body, 12, 12 + len(big_body), equations=["y = x + 1"]),
        ParsedSection("Sec 3", "Related Work", "R" * 1500, 3000, 4500),
        ParsedSection("Sec 4", "References", "1. Foo et al. 2025.", 4501, 4520),
        ParsedSection("App A", "Proofs", "Proof body.", 4521, 4532, algorithms=["Algorithm 1: check(x)"]),
    ]
    chunks, dropped = chunk_paper_sections(secs, max_chunk_chars=1200, max_chunks=2)
    assert len(chunks) == 2
    assert dropped >= 1
    all_ids = [s.section_id for ch in chunks for s in ch]
    assert "Sec 4" not in all_ids  # references skipped
    assert "Sec 2" in all_ids and "App A" in all_ids  # algorithm & equation chunks prioritized
    # Original order preserved: Sec 2 precedes App A
    assert all_ids.index("Sec 2") < all_ids.index("App A")

    # Many tiny appendix proof subsections with equations must NOT outrank a main-body Method section
    many_app = [
        ParsedSection("Sec 4", "Method", "Main method body " + ("m" * 1080), 0, 1100, equations=["S(x)=z^T z"]),
        *[
            ParsedSection(f"App H.{i}", f"Proof of Lemma {i}", f"Proof {i}.", 1200 + i * 50, 1220 + i * 50, is_appendix=True, equations=[f"a_{i}=b_{i}"])
            for i in range(1, 6)
        ],
    ]
    top1, dropped1 = chunk_paper_sections(many_app, max_chunk_chars=1200, max_chunks=1)
    assert dropped1 >= 1
    assert [s.section_id for s in top1[0]] == ["Sec 4"]

    # Body-less oversized algorithm section must NOT be dropped, and every unit must fit budget
    bodyless = [
        ParsedSection("App X", "Algorithms", "", 0, 10, algorithms=["A" * 700, "B" * 700, "C" * 700]),
    ]
    ch_bl, dr_bl = chunk_paper_sections(bodyless, max_chunk_chars=1200, max_chunks=6)
    assert dr_bl == 0 and len(ch_bl) == 3
    for ch in ch_bl:
        assert sum(len(_render_section_for_chunk(s)) for s in ch) <= 1200

    # Oversized section with body + multiple algorithms/equations respects budget on every unit
    heavy = [
        ParsedSection(
            "Sec 2",
            "Method",
            "Word " * 400,
            0,
            2000,
            algorithms=["A" * 700, "B" * 700],
            equations=["E" * 300] * 4,
        )
    ]
    ch_h, dr_h = chunk_paper_sections(heavy, max_chunk_chars=1500, max_chunks=12)
    assert dr_h == 0 and len(ch_h) >= 4
    for ch in ch_h:
        rendered_chunk = "\n\n".join(_render_section_for_chunk(s) for s in ch)
        assert len(rendered_chunk) <= 1500


def test_parse_strict_json_object_variants() -> None:
    assert _parse_strict_json_object('{"a": 1}') == {"a": 1}
    assert _parse_strict_json_object("<think>reasoning</think>\n```json\n{\"a\": 2}\n```") == {"a": 2}
    assert _parse_strict_json_object('```json\n{bad}\n```\n```json\n{"ok": 1}\n```') == {"ok": 1}
    assert _parse_strict_json_object('Here is the result: {"a": [1, 2]} thanks.') == {"a": [1, 2]}
    assert _parse_strict_json_object("[1, 2, 3]") is None
    assert _parse_strict_json_object("not json at all") is None


def test_llm_spec_extraction_offline_and_unavailable_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    doc = _sample_doc()
    paper = _sample_paper()

    # 1. Offline mode
    monkeypatch.setenv("ARXIV_TO_CODE_OFFLINE", "1")
    called = False

    def _should_not_call(*_a: Any) -> Tuple[Optional[Dict[str, Any]], str]:
        nonlocal called
        called = True
        return None, "err"

    spec_off, meta_off = extract_paper_specification_with_llm(
        paper, parsed_doc=doc, fixture_dir=tmp_path, llm_caller=_should_not_call
    )
    assert called is False
    assert meta_off["status"] == "offline_mode"
    assert meta_off["fallback_used"] is True
    assert spec_off.implementability == "unsupported"
    assert any(m.requirement_id == "MISS-SPEC-DETAILS" and m.blocks_faithful_impl for m in spec_off.missing_information)
    bundle = synthesize_production_python_code(paper, [], spec=spec_off)
    assert bundle["detector_status"] == "no_detector_implemented"

    # 2. Online, Ollama unavailable (no installed models reported by DynaRot)
    monkeypatch.delenv("ARXIV_TO_CODE_OFFLINE", raising=False)
    spec_unavail, meta_unavail = extract_paper_specification_with_llm(
        paper,
        parsed_doc=doc,
        fixture_dir=tmp_path,
        router=_fake_router(installed=[]),
        llm_caller=_should_not_call,
    )
    assert meta_unavail["status"] == "ollama_unavailable"
    assert meta_unavail["fallback_used"] is True
    assert spec_unavail.implementability == "unsupported"
    assert any(m.requirement_id == "MISS-SPEC-DETAILS" for m in spec_unavail.missing_information)


def test_llm_spec_extraction_dynarot_citation_validation_and_dedup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("ARXIV_TO_CODE_OFFLINE", raising=False)
    doc = _sample_doc()
    paper = _sample_paper()
    # Vision model moondream should be skipped in favor of chat model
    router = _fake_router(installed=["moondream:latest", "huihui_ai/foundation-sec-abliterated:8b"])
    used_models: List[str] = []

    def _caller(_ep: str, model: str, _prompt: str, _to: float) -> Tuple[Optional[Dict[str, Any]], str]:
        used_models.append(model)
        return (
            {
                "paper_role_hint": "defense",
                "inputs": [{"name": "tool_call", "type_desc": "dict", "description": "Proposed call", "section_id": "Sec 2", "quote": "monotonic lease counter"}],
                "outputs": [{"name": "decision", "type_desc": "bool", "description": "Allow/deny", "section_id": "Sec 2", "quote": "denies the action"}],
                "algorithm_steps": [
                    {
                        "step_id": "PS-1",
                        "description": "Verify monotonic lease counter does not exceed L_max.",
                        "pseudocode_or_equation": "allow = (t <= L_max) and (tool in allowed_tools)",
                        "section_id": "Sec 2",
                        "quote": "checked against a monotonic lease counter t <= L_max",
                    },
                    {
                        "step_id": "BAD-SEC",
                        "description": "Hallucinated section.",
                        "pseudocode_or_equation": "x = 1",
                        "section_id": "Sec 99",
                        "quote": "monotonic lease counter",
                    },
                    {
                        "step_id": "BAD-QUOTE",
                        "description": "Hallucinated quote.",
                        "pseudocode_or_equation": "x = 2",
                        "section_id": "Sec 2",
                        "quote": "this sentence definitely does not appear in the paper at all",
                    },
                ],
                "parameters": [
                    {"name": "L_max", "default_value": 100, "domain": "int >= 1", "description": "Max lease", "section_id": "Sec 2", "quote": "L_max"}
                ],
                "assumptions": [
                    {
                        "assumption_id": "A1",
                        "statement": "Signing key is isolated from the untrusted model.",
                        "section_id": "Sec 3",
                        "quote": "lease authority signing key remains outside the untrusted model context",
                    }
                ],
                "candidate_indicators": ["expired_capability_lease", "bad", "arxiv_9999_55555_fake"],
                "candidate_controls": ["ctrl_unauthorized_tool_use", "ctrl_invented_control"],
            },
            "ok",
        )

    spec, meta = extract_paper_specification_with_llm(
        paper, parsed_doc=doc, fixture_dir=tmp_path, router=router, llm_caller=_caller
    )
    assert used_models == ["huihui_ai/foundation-sec-abliterated:8b"]
    assert meta["status"] == "llm_extracted"
    assert meta["rejected_steps"] == 2
    assert meta["citation_issues"] == []
    assert validate_spec_citations(spec, doc) == []
    assert len(spec.algorithm_steps) == 1 and spec.algorithm_steps[0].step_id == "PS-1"
    assert len(spec.assumptions) == 1
    assert spec.implementability == "partial"
    assert spec.candidate_indicators == ["expired_capability_lease"]
    assert spec.candidate_controls == ["ctrl_unauthorized_tool_use"]
    bundle = synthesize_production_python_code(paper, [], spec=spec)
    assert bundle["detector_status"] == "spec_derived"


def test_llm_spec_extraction_all_rejected_clears_ungrounded_and_falls_back(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("ARXIV_TO_CODE_OFFLINE", raising=False)
    doc = _sample_doc()
    paper = _sample_paper()

    def _hallucinating_caller(*_a: Any) -> Tuple[Optional[Dict[str, Any]], str]:
        return (
            {
                "algorithm_steps": [
                    {
                        "step_id": "H1",
                        "description": "Invented",
                        "pseudocode_or_equation": "return True",
                        "section_id": "Sec 2",
                        "quote": "completely fabricated nonexistent quote from nowhere",
                    }
                ],
                "candidate_indicators": ["fabricated_multi_token"],
                "candidate_controls": ["ctrl_data_exfiltration"],
            },
            "ok",
        )

    spec, meta = extract_paper_specification_with_llm(
        paper,
        parsed_doc=doc,
        fixture_dir=tmp_path,
        model="test:8b",
        llm_caller=lambda *_a: (
            {
                "inputs": [{"name": "hallucinated_in", "type_desc": "str", "description": "fake"}],
                "outputs": [{"name": "hallucinated_out", "type_desc": "str", "description": "fake"}],
                "parameters": [{"name": "fake_param", "default_value": 42}],
                "missing_information": [{"requirement_id": "MISS-FAKE", "description": "fake"}],
                **(_hallucinating_caller()[0] or {}),
            },
            "ok",
        ),
    )
    assert meta["status"] == "llm_no_valid_steps"
    assert meta["fallback_used"] is True
    assert spec.candidate_indicators == []
    assert spec.candidate_controls == []
    assert [i.name for i in spec.inputs] == ["action_request"]
    assert [o.name for o in spec.outputs] == ["verdict"]
    assert spec.parameters == []
    assert not any(m.requirement_id == "MISS-FAKE" for m in spec.missing_information)
    assert spec.implementability == "unsupported"
    assert any(m.requirement_id == "MISS-SPEC-DETAILS" for m in spec.missing_information)


def test_llm_spec_extraction_enforces_attack_only_proposed_mitigation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("ARXIV_TO_CODE_OFFLINE", raising=False)
    doc = _sample_doc()
    # Even if title says attack-only and LLM tries to claim "defense", provenance stays proposed_mitigation
    atk_paper = _sample_paper(title="Adaptive Attacks Break Tool-Use Guards")

    def _caller_claims_defense(*_a: Any) -> Tuple[Optional[Dict[str, Any]], str]:
        return (
            {
                "paper_role_hint": "defense",
                "algorithm_steps": [
                    {
                        "step_id": "T1",
                        "description": "Attack step.",
                        "pseudocode_or_equation": "x' = x + suffix",
                        "section_id": "Sec 2",
                        "quote": "checked against a monotonic lease counter",
                    }
                ],
            },
            "ok",
        )

    spec1, _ = extract_paper_specification_with_llm(
        atk_paper, parsed_doc=doc, fixture_dir=tmp_path, model="test:8b", llm_caller=_caller_claims_defense
    )
    assert spec1.paper_role == "attack_only"
    assert spec1.provenance_label == "proposed_mitigation"

    # Conversely, if title is neutral and LLM flags attack_only, provenance becomes proposed_mitigation
    neutral_paper = _sample_paper(title="Studying Agent Runtime Behavior")

    def _caller_claims_attack(*_a: Any) -> Tuple[Optional[Dict[str, Any]], str]:
        return ({"paper_role_hint": "attack_only", "algorithm_steps": []}, "ok")

    spec2, _ = extract_paper_specification_with_llm(
        neutral_paper, parsed_doc=doc, fixture_dir=tmp_path, model="test:8b", llm_caller=_caller_claims_attack
    )
    assert spec2.paper_role == "attack_only"
    assert spec2.provenance_label == "proposed_mitigation"


def test_llm_spec_abstract_only_stays_unsupported(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("ARXIV_TO_CODE_OFFLINE", raising=False)
    paper = _sample_paper()
    spec = extract_paper_specification(
        paper,
        fixture_dir=tmp_path,
        fetch_full_text=False,
        use_llm=True,
        llm_model="test:8b",
        llm_endpoint="http://127.0.0.1:1",
    )
    assert spec.full_text_source == "abstract_only"
    assert spec.implementability == "unsupported"
    assert any(m.requirement_id == "MISS-FULLTEXT" and m.blocks_faithful_impl for m in spec.missing_information)


def test_parse_chunk_rejects_null_and_non_str_io_and_equation_fallback_emits_miss(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sec = ParsedSection("Sec 1", "Method", "hello world test quote here", 0, 27, equations=["y = x + 1"])
    parsed = _parse_chunk_extraction_payload(
        {
            "inputs": [{"name": None, "type_desc": None, "description": None}],
            "outputs": [{"name": 123, "type_desc": ["x"], "description": {"y": 1}}],
            "parameters": [{"name": "tau", "domain": None, "description": None}],
        },
        section_lookup={"sec 1": sec},
        full_norm_lc="hello world test quote here",
        require_verbatim_quotes=True,
        chunk_idx=1,
        clean_slug="test",
    )
    assert parsed["inputs"] == []
    assert parsed["outputs"] == []
    assert len(parsed["parameters"]) == 1
    assert parsed["parameters"][0].domain == "" and parsed["parameters"][0].description == ""

    # Even when a raw LaTeX equation exists, LLM fallback emits MISS-SPEC-DETAILS -> unsupported
    monkeypatch.setenv("ARXIV_TO_CODE_OFFLINE", "1")
    doc_eq = ParsedPaperDocument("9999.22222", sec.body, "latex", [sec])
    spec_eq, meta_eq = extract_paper_specification_with_llm(
        _sample_paper(), parsed_doc=doc_eq, fixture_dir=tmp_path
    )
    assert meta_eq["fallback_used"] is True
    assert spec_eq.implementability == "unsupported"
    assert any(m.requirement_id == "MISS-SPEC-DETAILS" for m in spec_eq.missing_information)

    # Fatal HTTP 404 aborts remaining chunks early; non-http endpoint is rejected
    monkeypatch.delenv("ARXIV_TO_CODE_OFFLINE", raising=False)
    calls = 0

    def _404_caller(*_a: Any) -> Tuple[Optional[Dict[str, Any]], str]:
        nonlocal calls
        calls += 1
        return None, "ollama_http_404"

    multi_doc = ParsedPaperDocument(
        "9999.33333",
        "A" * 3000,
        "latex",
        [ParsedSection("Sec 1", "Method", "A" * 3000, 0, 3000)],
    )
    _, meta_404 = extract_paper_specification_with_llm(
        _sample_paper(),
        parsed_doc=multi_doc,
        fixture_dir=tmp_path,
        model="missing:tag",
        max_chunk_chars=1200,
        max_chunks=4,
        llm_caller=_404_caller,
    )
    assert meta_404["chunks_total"] >= 2
    assert calls == 1 and meta_404["status"] == "ollama_http_404"
    assert _invoke_ollama_spec_json("file:///etc/passwd", "test:8b", "hi") == (None, "ollama_invalid_endpoint")


def test_invoke_ollama_spec_json_loopback_chat_fallback() -> None:
    hits: List[str] = []

    class _Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            hits.append(self.path)
            length = int(self.headers.get("Content-Length", "0"))
            _ = self.rfile.read(length)
            if self.path == "/api/generate":
                self.send_response(400)
                self.end_headers()
                return
            if self.path == "/api/chat":
                body = json.dumps({"message": {"content": '{"algorithm_steps": [], "paper_role_hint": "other"}'}}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404)
            self.end_headers()

        def log_message(self, *_a: Any) -> None:
            return

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        parsed, status = _invoke_ollama_spec_json(f"http://127.0.0.1:{port}", "test:8b", "extract", timeout_sec=5.0)
        assert status == "ok"
        assert parsed == {"algorithm_steps": [], "paper_role_hint": "other"}
        assert hits == ["/api/generate", "/api/chat"]
    finally:
        srv.shutdown()
        srv.server_close()


def test_cli_opt_in_spec_llm_flags_default_off() -> None:
    parser = build_arg_parser()
    ns = parser.parse_args(["--arxiv-id", "2608.15888"])
    assert ns.extract_spec_llm is False
    assert ns.fetch_full_text is False
    assert ns.spec_llm_model is None
    ns_on = parser.parse_args(["--arxiv-id", "2608.15888", "--extract-spec-llm", "--fetch-full-text", "--spec-llm-model", "qwen2.5:7b"])
    assert ns_on.extract_spec_llm is True
    assert ns_on.fetch_full_text is True
    assert ns_on.spec_llm_model == "qwen2.5:7b"


# ---------------------------------------------------------------------------
# 3. Lean 4 get_lean_versions(cwd=...) for --default-toolchain none
# ---------------------------------------------------------------------------


def test_get_lean_versions_forwards_cwd(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fake_bin = tmp_path / "elan" / "bin"
    fake_bin.mkdir(parents=True)
    ext = ".exe" if os.name == "nt" else ""
    for tool in ("elan", "lean", "lake"):
        (fake_bin / f"{tool}{ext}").write_text("stub", encoding="utf-8")

    proj = tmp_path / "proj"
    proj.mkdir()
    observed_cwds: List[Optional[str]] = []

    def _fake_run(cmd: List[str], **kw: Any) -> subprocess.CompletedProcess[str]:
        observed_cwds.append(kw.get("cwd"))
        return subprocess.CompletedProcess(cmd, 0, stdout="4.36.0\n", stderr="")

    monkeypatch.setattr(subprocess, "run", _fake_run)
    info = get_lean_versions(elan_home=tmp_path / "elan", cwd=proj)
    assert info["installed"] is True
    assert observed_cwds == [str(proj.resolve())] * 3


def test_ollama_gemma4_think_false_no_json_format_and_400_retry() -> None:
    import http.server
    import threading

    seen_bodies: List[Dict[str, Any]] = []
    reject_think = {"enabled": False}

    class _Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
            seen_bodies.append(payload)
            if reject_think["enabled"] and "think" in payload:
                self.send_response(400)
                self.end_headers()
                self.wfile.write(b'{"error":"does not support thinking"}')
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            if self.path.endswith("/api/chat"):
                resp = {"message": {"content": '```json\n{"ok": "chat"}\n```'}}
            else:
                resp = {"response": '```json\n{"ok": "gen"}\n```'}
            self.wfile.write(json.dumps(resp).encode("utf-8"))

        def log_message(self, *_args: Any) -> None:
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        ep = f"http://127.0.0.1:{port}"
        from arxiv_to_code.spec_extractor import _invoke_ollama_spec_json

        # 1. Gemma-4: think=False, NO format="json" (avoids Ollama GBNF stall on 262k vocab)
        parsed, status = _invoke_ollama_spec_json(ep, "hf.co/OBLITERATUS/Gemma-4-12B-OBLITERATED:Q4_K_M", "hi", timeout_sec=5)
        assert status == "ok" and parsed == {"ok": "gen"}
        assert seen_bodies[-1].get("think") is False
        assert "format" not in seen_bodies[-1]

        # 2. Standard qwen2.5: keeps format="json", omits think
        parsed2, status2 = _invoke_ollama_spec_json(ep, "qwen2.5:7b", "hi", timeout_sec=5)
        assert status2 == "ok" and parsed2 == {"ok": "gen"}
        assert "think" not in seen_bodies[-1]
        assert seen_bodies[-1].get("format") == "json"

        # 3. Reasoning model where Ollama rejects think=False with HTTP 400 -> retries without think
        reject_think["enabled"] = True
        before = len(seen_bodies)
        parsed3, status3 = _invoke_ollama_spec_json(ep, "qwen3:8b", "hi", timeout_sec=5)
        assert status3 == "ok" and parsed3 == {"ok": "gen"}
        assert len(seen_bodies) - before == 2
        assert seen_bodies[before].get("think") is False
        assert "think" not in seen_bodies[before + 1]
    finally:
        srv.shutdown()
        srv.server_close()


def test_tool_wiring_audit_fixes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import asyncio
    import builtins
    import importlib.metadata
    import importlib.machinery
    import importlib.util
    import shutil

    from arxiv_to_code import dream_rsi_engine, langextract_engine, lean_provisioner, llm_verifier, mcp_server

    # 1. dream_rsi_engine never claims official external backend when dream_rsi is merely installed
    real_find_spec = importlib.util.find_spec
    monkeypatch.setattr(
        importlib.util,
        "find_spec",
        lambda name, *a, **kw: importlib.machinery.ModuleSpec("dream_rsi", None) if name == "dream_rsi" else real_find_spec(name, *a, **kw),
    )
    be = dream_rsi_engine.detect_dream_rsi_backend()
    assert be["environment_backend"] == "native_dream_rsi_replay_world_model"
    assert be["is_official_external_package"] is False
    assert be["external_package_installed"] is True

    # 2. _detect_real_langextract_version reports "not_installed" (not fake "1.7.1") when missing
    def _no_lx(pkg: str) -> str:
        raise importlib.metadata.PackageNotFoundError(pkg)

    monkeypatch.setattr(importlib.metadata, "version", _no_lx)
    assert langextract_engine._detect_real_langextract_version() == "not_installed"

    # 3. _LazyMCPServerRegistry.run fails loudly when mcp SDK is absent
    real_import = builtins.__import__

    def _block_mcp(name: str, *a: Any, **kw: Any) -> Any:
        if name.startswith("mcp.") or name == "mcp":
            raise ImportError("blocked for test")
        return real_import(name, *a, **kw)

    monkeypatch.setattr(builtins, "__import__", _block_mcp)
    reg = mcp_server._LazyMCPServerRegistry("test-srv")
    with pytest.raises(RuntimeError, match="mcp"):
        reg.run(transport="stdio")
    monkeypatch.setattr(builtins, "__import__", real_import)

    # 4. ensure_lean_installed and hydrate_formal_papers_cache forward cwd to get_lean_versions
    seen_cwds: List[Any] = []
    pkg_dir = tmp_path / "lean_pkg"
    pkg_dir.mkdir()

    def _fake_glv(*_a: Any, **kw: Any) -> Dict[str, Any]:
        seen_cwds.append(kw.get("cwd"))
        return {"installed": False, "elan_home": str(tmp_path), "binaries": {}, "versions": {}, "exit_codes": {}}

    monkeypatch.setattr(lean_provisioner, "get_lean_versions", _fake_glv)
    lean_provisioner.ensure_lean_installed(auto_install=False, cwd=pkg_dir)
    lean_provisioner.hydrate_formal_papers_cache(pkg_dir)
    assert seen_cwds == [pkg_dir, pkg_dir]

    # 5. export_rlvr_dapo_trajectories enforces ALLOWED_DOC_ROOT / ALLOWED_OUTPUT_ROOT when set
    allowed_in = tmp_path / "in_ok"
    allowed_out = tmp_path / "out_ok"
    allowed_in.mkdir()
    allowed_out.mkdir()
    monkeypatch.setenv("ARXIV_TO_CODE_ALLOWED_DOC_ROOT", str(allowed_in))
    monkeypatch.setenv("ARXIV_TO_CODE_ALLOWED_OUTPUT_ROOT", str(allowed_out))
    bad_in = json.loads(
        asyncio.run(mcp_server.export_rlvr_dapo_trajectories(str(tmp_path / "outside.jsonl"), str(allowed_out / "o.jsonl")))
    )
    assert "Access denied" in bad_in["error"]
    bad_out = json.loads(
        asyncio.run(mcp_server.export_rlvr_dapo_trajectories(str(allowed_in / "i.jsonl"), str(tmp_path / "outside_o.jsonl")))
    )
    assert "Access denied" in bad_out["error"]
    monkeypatch.delenv("ARXIV_TO_CODE_ALLOWED_DOC_ROOT", raising=False)
    monkeypatch.delenv("ARXIV_TO_CODE_ALLOWED_OUTPUT_ROOT", raising=False)

    # 6. llm_verifier detects standalone ruff/mypy binaries via shutil.which when find_spec is None
    invoked: List[List[str]] = []
    monkeypatch.setattr(importlib.util, "find_spec", lambda name, *a, **kw: None if name in ("ruff", "mypy") else real_find_spec(name, *a, **kw))
    monkeypatch.setattr(shutil, "which", lambda name: f"/fake/bin/{name}" if name in ("ruff", "mypy") else None)

    def _fake_subproc(cmd: List[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
        invoked.append(list(cmd))
        return subprocess.CompletedProcess(cmd, 0, stdout="[]" if "ruff" in cmd[0] else "", stderr="")

    monkeypatch.setattr(subprocess, "run", _fake_subproc)
    llm_verifier.run_static_code_linters("x: int = 1\n")
    llm_verifier.run_mypy_type_checker("x: int = 1\n")
    assert any(c[0] == "/fake/bin/ruff" for c in invoked)
    assert any(c[0] == "/fake/bin/mypy" for c in invoked)
