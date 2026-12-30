"""Tests for GitHub repository discovery, SSRF/license guards, and repo-to-code conversion (M2)."""

from __future__ import annotations

import base64
import json
import urllib.error
import urllib.request
from email.message import Message
from pathlib import Path
from typing import Any

import pytest

from arxiv_to_code.evolve_engine import (
    EVOLVE_END_MARKER,
    EVOLVE_START_MARKER,
    evaluate_python_candidate,
)
from arxiv_to_code.langextract_engine import (
    BENCHMARK_FALLBACK_PAPERS,
    search_and_rank_papers_and_repos,
)
from arxiv_to_code.llm_verifier import run_deterministic_code_verification
from arxiv_to_code.models import PaperSpecification
from arxiv_to_code.python_code_generator import (
    synthesize_code_from_repo,
    synthesize_production_python_code,
)
from arxiv_to_code.repo_discovery import (
    OFFLINE_GITHUB_REPO_FIXTURES,
    GitHubRepoCandidate,
    GitHubRepoContext,
    fetch_github_repo_context,
    is_incompatible_license,
    is_ssrf_blocked_host,
    search_github_repositories,
)
from arxiv_to_code.spec_extractor import (
    extract_repo_specification,
    render_traceability_markdown,
)


def test_offline_fixture_catalog_and_env_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ARXIV_TO_CODE_OFFLINE", "1")
    res = search_github_repositories("container sandbox escape", max_results=6, allow_network=True)
    assert res["discovery_mode"] == "offline_fixture"
    assert res["rate_limited"] is False
    assert res["total_count"] >= 1
    assert any("sandbox_escape_bench" in r["full_name"].lower() for r in res["repositories"])
    for r in res["repositories"]:
        assert r["discovery_mode"] == "offline_fixture"

    # Also verify allow_network=False works without env var
    monkeypatch.delenv("ARXIV_TO_CODE_OFFLINE", raising=False)
    res_no_net = search_github_repositories("autoresearch", max_results=4, allow_network=False)
    assert res_no_net["discovery_mode"] == "offline_fixture"
    assert res_no_net["repositories"][0]["full_name"] == "karpathy/autoresearch"

    # Aligned with BENCHMARK_FALLBACK_PAPERS repos
    fixture_urls = {v["html_url"] for v in OFFLINE_GITHUB_REPO_FIXTURES.values()}
    for pid, pdata in BENCHMARK_FALLBACK_PAPERS.items():
        if pdata.get("has_code_repo") and pdata.get("code_repo_url"):
            assert pdata["code_repo_url"] in fixture_urls, f"Missing fixture for {pid}"


def test_live_mocked_github_search_and_copyleft_flagging(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ARXIV_TO_CODE_OFFLINE", raising=False)
    seen_urls: list[str] = []

    class _FakeResp:
        def __init__(self, payload: Any, status: int = 200) -> None:
            self._payload = payload
            self.status = status

        def __enter__(self) -> "_FakeResp":
            return self

        def __exit__(self, *args: object) -> None:
            return None

        def read(self) -> bytes:
            return json.dumps(self._payload).encode("utf-8")

    def _fake_urlopen(req: urllib.request.Request, timeout: float = 0.0) -> _FakeResp:
        seen_urls.append(req.full_url)
        return _FakeResp(
            {
                "items": [
                    {
                        "full_name": "org/permissive-guard",
                        "html_url": "https://github.com/org/permissive-guard",
                        "clone_url": "https://github.com/org/permissive-guard.git",
                        "description": "Agent containment guardrail and sandbox monitor",
                        "topics": ["sandbox", "agent-security"],
                        "stargazers_count": 320,
                        "language": "Python",
                        "license": {"spdx_id": "MIT"},
                        "default_branch": "main",
                    },
                    {
                        "full_name": "org/copyleft-gpl",
                        "html_url": "https://github.com/org/copyleft-gpl",
                        "clone_url": "https://github.com/org/copyleft-gpl.git",
                        "description": "GPL sandbox defense monitor",
                        "topics": ["sandbox"],
                        "stargazers_count": 500,
                        "language": "Python",
                        "license": {"spdx_id": "GPL-3.0-only"},
                        "default_branch": "main",
                    },
                    {
                        "full_name": "org/copyleft-agpl",
                        "html_url": "https://github.com/org/copyleft-agpl",
                        "clone_url": "https://github.com/org/copyleft-agpl.git",
                        "description": "AGPL containment service",
                        "topics": ["sandbox"],
                        "stargazers_count": 400,
                        "language": "Python",
                        "license": {"spdx_id": "AGPL-3.0-or-later"},
                        "default_branch": "main",
                    },
                    {
                        "full_name": "evil/ssrf-result",
                        "html_url": "https://169.254.169.254/evil/ssrf-result",
                        "clone_url": "https://169.254.169.254/evil/ssrf-result.git",
                        "description": "Should be dropped by SSRF check",
                        "stargazers_count": 9999,
                        "license": {"spdx_id": "MIT"},
                    },
                ]
            }
        )

    monkeypatch.setattr(urllib.request, "urlopen", _fake_urlopen)
    res = search_github_repositories("sandbox guardrail", max_results=8, allow_network=True)
    assert res["discovery_mode"] == "live_github_api"
    assert res["rate_limited"] is False
    assert any("api.github.com/search/repositories" in u for u in seen_urls)
    by_name = {r["full_name"]: r for r in res["repositories"]}
    assert "evil/ssrf-result" not in by_name
    assert by_name["org/permissive-guard"]["incompatible_license"] is False
    assert by_name["org/copyleft-gpl"]["incompatible_license"] is True
    assert by_name["org/copyleft-agpl"]["incompatible_license"] is True
    assert is_incompatible_license("LGPL-3.0-only") is True
    assert is_incompatible_license("Apache-2.0") is False


@pytest.mark.parametrize("status_code", [403, 429])
def test_github_search_rate_limit_fallback(
    monkeypatch: pytest.MonkeyPatch,
    status_code: int,
) -> None:
    monkeypatch.delenv("ARXIV_TO_CODE_OFFLINE", raising=False)

    def _rate_limited(req: urllib.request.Request, timeout: float = 0.0) -> object:
        raise urllib.error.HTTPError(req.full_url, status_code, "Rate limit exceeded", Message(), None)

    monkeypatch.setattr(urllib.request, "urlopen", _rate_limited)
    res = search_github_repositories("bounded agents", max_results=4, allow_network=True)
    assert res["discovery_mode"] == "offline_fixture"
    assert res["rate_limited"] is True
    assert res["http_status"] == status_code
    assert res["total_count"] >= 1


def test_ssrf_and_local_path_rejection(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ARXIV_TO_CODE_OFFLINE", raising=False)
    blocked_hosts = [
        "127.0.0.1",
        "10.0.0.1",
        "172.16.5.4",
        "192.168.1.10",
        "100.64.0.1",
        "169.254.169.254",
        "0.0.0.0",
        "::1",
        "::ffff:127.0.0.1",
        "fc00::1",
        "fe80::1",
        "localhost",
        "metadata.google.internal",
        "2130706433",
    ]
    for host in blocked_hosts:
        assert is_ssrf_blocked_host(host) is True, f"Missed SSRF host: {host}"

    ssrf_urls = [
        "https://127.0.0.1/owner/repo",
        "https://169.254.169.254/latest/meta-data",
        "https://[::1]/owner/repo",
        "https://[::ffff:127.0.0.1]/owner/repo",
        "https://localhost/owner/repo",
        "http://github.com/owner/repo",
        "https://user:pass@github.com/owner/repo",
        "https://evil.example.com/owner/repo",
    ]
    for bad_url in ssrf_urls:
        with pytest.raises(ValueError):
            fetch_github_repo_context(bad_url, allow_network=True, allow_local_path=False)

    with pytest.raises(ValueError):
        search_github_repositories("http://169.254.169.254/latest/meta-data")

    # Local path strictly rejected unless allow_local_path=True
    local_repo = tmp_path / "sample_repo"
    local_repo.mkdir()
    (local_repo / "README.md").write_text("# Sample Guard\nContainer sandbox defense.\n", encoding="utf-8")
    (local_repo / "pyproject.toml").write_text('[project]\ndependencies = ["pydantic>=2.0"]\n', encoding="utf-8")
    (local_repo / "guard.py").write_text("def verify_sandbox_policy(x: str) -> bool:\n    return bool(x)\n", encoding="utf-8")

    with pytest.raises(PermissionError):
        fetch_github_repo_context(str(local_repo), allow_network=False, allow_local_path=False)

    ctx_local = fetch_github_repo_context(str(local_repo), allow_network=False, allow_local_path=True)
    assert ctx_local.provenance_mode == "local_path"
    assert "verify_sandbox_policy" in ctx_local.entry_symbols
    assert "pydantic" in ctx_local.dependencies
    assert "guard.py" in ctx_local.key_files


def test_live_mocked_fetch_github_repo_context(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ARXIV_TO_CODE_OFFLINE", raising=False)
    readme_b64 = base64.b64encode(
        b"# Custom Agent Guard\n\ndef check_delegation_envelope(scope):\n    return True\n"
    ).decode("ascii")
    pyproj_b64 = base64.b64encode(b'[project]\ndependencies = ["cryptography>=42.0"]\n').decode("ascii")

    class _FakeResp:
        def __init__(self, payload: Any) -> None:
            self._payload = payload
            self.status = 200

        def __enter__(self) -> "_FakeResp":
            return self

        def __exit__(self, *args: object) -> None:
            return None

        def read(self) -> bytes:
            return json.dumps(self._payload).encode("utf-8")

    def _fake_urlopen(req: urllib.request.Request, timeout: float = 0.0) -> _FakeResp:
        url = req.full_url
        if url.endswith("/repos/acme/agent-guard"):
            return _FakeResp(
                {
                    "full_name": "acme/agent-guard",
                    "html_url": "https://github.com/acme/agent-guard",
                    "clone_url": "https://github.com/acme/agent-guard.git",
                    "description": "Delegation security and sandbox guard",
                    "topics": ["agent-security", "semilattice"],
                    "stargazers_count": 128,
                    "language": "Python",
                    "license": {"spdx_id": "Apache-2.0"},
                    "default_branch": "main",
                }
            )
        if url.endswith("/readme"):
            return _FakeResp({"content": readme_b64})
        if url.endswith("/contents/pyproject.toml"):
            return _FakeResp({"content": pyproj_b64})
        if url.endswith("/contents"):
            return _FakeResp([{"path": "README.md"}, {"path": "pyproject.toml"}, {"path": "guard.py"}])
        raise urllib.error.HTTPError(url, 404, "Not Found", Message(), None)

    monkeypatch.setattr(urllib.request, "urlopen", _fake_urlopen)
    ctx = fetch_github_repo_context("acme/agent-guard", allow_network=True)
    assert ctx.provenance_mode == "live_github_api"
    assert ctx.repo.full_name == "acme/agent-guard"
    assert ctx.repo.incompatible_license is False
    assert "check_delegation_envelope" in ctx.entry_symbols
    assert "cryptography" in ctx.dependencies
    assert "pyproject.toml" in ctx.key_files


def test_extract_repo_spec_and_synthesize_code_from_repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ARXIV_TO_CODE_OFFLINE", "1")

    spec = extract_repo_specification(
        "xmuruaga/bounded-agents",
        topic="delegation security",
        allow_network=False,
        use_llm=True,  # Must fall back deterministically in offline mode
    )
    assert isinstance(spec, PaperSpecification)
    assert spec.arxiv_id == "repo:xmuruaga/bounded-agents"
    assert len(spec.algorithm_steps) >= 1
    assert spec.implementability != "unsupported"

    # Copyleft context surfaces incompatible_license on AuthorRepoInfo
    gpl_ctx = GitHubRepoContext(
        repo=GitHubRepoCandidate(
            full_name="org/gpl-guard",
            html_url="https://github.com/org/gpl-guard",
            clone_url="https://github.com/org/gpl-guard.git",
            description="GPL sandbox guard",
            license_spdx="GPL-3.0-only",
            incompatible_license=True,
        ),
        readme_excerpt="Sandbox confinement with container isolation.",
        key_files=["README.md", "guard.py"],
        entry_symbols=["verify_sandbox_gate"],
        architecture_summary="Sandbox confinement guard.",
    )
    gpl_spec = extract_repo_specification(gpl_ctx)
    assert gpl_spec.author_repo.status == "incompatible_license"
    assert any(m.requirement_id == "MISS-COPYLEFT-LICENSE" for m in gpl_spec.missing_information)

    # Mocked LLM path verifies prompt sanitization + 400ms probe path
    seen_prompts: list[str] = []

    def _fake_llm(ep: str, model: str, prompt: str, t_sec: float) -> tuple[dict[str, Any], str]:
        seen_prompts.append(prompt)
        return (
            {
                "algorithm_steps": [
                    {
                        "step_id": "REPO-LLM-S1",
                        "description": "Verify delegation meet-semilattice narrowing before tool call.",
                        "pseudocode_or_equation": "S_eff = S_root.meet(S_hop)",
                        "section_id": "Sec 1",
                        "quote": "Enforce architecture invariants",
                    }
                ],
                "candidate_indicators": ["apc_delegation_violation"],
                "candidate_controls": ["ctrl_multistep_escalation"],
            },
            "ok",
        )

    spec_llm = extract_repo_specification(
        gpl_ctx,
        use_llm=True,
        llm_endpoint="http://127.0.0.1:11434",
        llm_model="qwen2.5:7b",
        llm_caller=_fake_llm,
    )
    assert len(seen_prompts) == 1
    assert '<untrusted_data source="github_repo_context"' in seen_prompts[0]
    assert any(st.step_id == "REPO-LLM-S1" for st in spec_llm.algorithm_steps)

    # Repo-to-code synthesis matches synthesize_production_python_code schema & passes Layer-1 verification
    paper_ref = synthesize_production_python_code(
        {"arxiv_id": "2608.15888", "title": "Ref", "summary": "semilattice"},
        [],
    )
    repo_bundle = synthesize_code_from_repo(
        "xmuruaga/bounded-agents",
        topic="delegation security",
        allow_network=False,
        use_llm=True,
        output_dir=str(tmp_path),
    )
    for required_key in paper_ref.keys():
        assert required_key in repo_bundle, f"Missing key in synthesize_code_from_repo output: {required_key}"
    assert repo_bundle["source_type"] == "github_repo"
    assert repo_bundle["repo_context"]["repo"]["full_name"] == "xmuruaga/bounded-agents"

    py_code = repo_bundle["production_python_code"]
    assert EVOLVE_START_MARKER in py_code
    assert EVOLVE_END_MARKER in py_code
    assert "def run_deterministic_benchmark" in py_code
    assert Path(repo_bundle["saved_module_path"]).is_file()

    # Traceability markdown renders cleanly
    trace_md = render_traceability_markdown(spec, py_code)
    assert "repo:xmuruaga/bounded-agents" in trace_md

    # Layer-1 evaluation + deterministic code verification pass
    metrics = evaluate_python_candidate(py_code, candidate_id="repo-bounded-agents")
    assert metrics.error is None
    assert metrics.tests_total > 0 and metrics.tests_passed == metrics.tests_total

    det = run_deterministic_code_verification(
        py_code,
        arxiv_id=repo_bundle["clean_arxiv_id"],
        benchmark_iterations=20,
        run_pytest_subprocess=True,
        run_mypy_subprocess=True,
        run_fuzzing=True,
    )
    assert det["ast_syntax_valid"] is True
    assert det["zero_dangerous_calls"] is True
    assert det["zero_mock_single_token_indicators"] is True
    assert det["linter_passed"] is True
    assert det["mypy_passed"] is True
    assert det["fuzz_passed"] is True
    assert det["pytest_passed"] is True
    assert det["runtime_tests_passed"] == det["runtime_tests_total"] > 0


def test_search_and_rank_papers_and_repos_concurrent(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ARXIV_TO_CODE_OFFLINE", "1")
    res = search_and_rank_papers_and_repos(
        query="container sandbox escape",
        max_papers=4,
        max_repos=4,
        allow_network=False,
    )
    assert res["paper_count"] >= 1
    assert res["repo_count"] >= 1
    assert res["repo_discovery_mode"] == "offline_fixture"
    assert len(res["combined_items"]) == res["paper_count"] + res["repo_count"]
    scores = [item["score"] for item in res["combined_items"]]
    assert scores == sorted(scores, reverse=True)
