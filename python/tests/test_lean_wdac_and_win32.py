"""Unit & regression tests for Lean 4 / Lake `sys.platform` Win32 safety and WDAC (`0xC0E90002` / `WinError 4551`) fallback."""

from __future__ import annotations

import ast
import json
import subprocess
import sys
from pathlib import Path
from typing import Any, List

import pytest

from arxiv_to_code import formal_papers_verifier, lean_provisioner, multi_prover_orchestrator, verifier_provisioner
from arxiv_to_code.formal_papers_verifier import (
    FormalPapersPeriodRegistry,
    _audit_spec_axioms_with_lean,
    verify_generated_code_with_formal_papers,
)
from arxiv_to_code.langextract_engine import extract_grounded_breakouts, fetch_paper_by_id
from arxiv_to_code.lean_provisioner import (
    WDAC_BLOCKED_EXIT_CODES,
    WDAC_BLOCKED_WINERRORS,
    ensure_lean_installed,
    get_lean_versions,
    hydrate_formal_papers_cache,
    is_wdac_blocked_exception,
    is_wdac_blocked_returncode,
)
from arxiv_to_code.models import SystemHardwareResources
from arxiv_to_code.multi_prover_orchestrator import run_fast_formal_gate
from arxiv_to_code.proof_obligations import ProverVerificationResult
from arxiv_to_code.python_code_generator import synthesize_production_python_code
from arxiv_to_code.verifier_provisioner import detect_lean_ecosystem
from arxiv_to_code.verifiers.lean_ecosystem_verifier import verify_with_lean_ecosystem

REPO_ROOT = Path(__file__).resolve().parents[1]


def _make_winerror_oserror(winerror: int, msg: str = "Application Control policy blocked this file") -> OSError:
    err = OSError(13, msg)
    err.winerror = winerror  # type: ignore[attr-defined]
    return err


def _sample_paper_code() -> str:
    paper = fetch_paper_by_id("2608.15888")
    assert paper is not None
    exts, _ = extract_grounded_breakouts(paper)
    return synthesize_production_python_code(paper, exts)["production_python_code"]


def test_zero_platform_system_calls_in_lean_and_verifier_modules() -> None:
    targets = [
        REPO_ROOT / "src" / "arxiv_to_code" / "lean_provisioner.py",
        REPO_ROOT / "src" / "arxiv_to_code" / "verifiers" / "lean_ecosystem_verifier.py",
        REPO_ROOT / "src" / "arxiv_to_code" / "verifier_provisioner.py",
    ]
    for path in targets:
        src = path.read_text(encoding="utf-8")
        tree = ast.parse(src, filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name != "platform", f"{path.name} must not import platform"
            elif isinstance(node, ast.ImportFrom):
                assert node.module != "platform", f"{path.name} must not import from platform"
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                if (
                    isinstance(node.func.value, ast.Name)
                    and node.func.value.id == "platform"
                    and node.func.attr == "system"
                ):
                    raise AssertionError(f"{path.name} still calls platform.system()")
        assert "sys.platform" in src, f"{path.name} should use sys.platform"


def test_wdac_detection_helpers() -> None:
    assert WDAC_BLOCKED_EXIT_CODES == (3236495362, -1058471934)
    assert WDAC_BLOCKED_WINERRORS == (4551,)

    assert is_wdac_blocked_returncode(3236495362) is True
    assert is_wdac_blocked_returncode(-1058471934) is True
    assert is_wdac_blocked_returncode(0) is False
    assert is_wdac_blocked_returncode(1) is False
    assert is_wdac_blocked_returncode(-1) is False
    assert is_wdac_blocked_returncode(None) is False

    assert is_wdac_blocked_exception(_make_winerror_oserror(4551)) is True
    assert is_wdac_blocked_exception(RuntimeError("blocked"), "error 0xC0E90002") is True
    assert is_wdac_blocked_exception(RuntimeError("Application Control policy blocked")) is True
    assert is_wdac_blocked_exception(subprocess.CalledProcessError(-1058471934, ["lean"])) is True
    assert is_wdac_blocked_exception(RuntimeError("ordinary failure"), "type mismatch") is False


@pytest.mark.parametrize("mode", ["unsigned_rc", "signed_rc", "winerror_4551"])
def test_lean_provisioner_handles_wdac_without_reinstall(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    mode: str,
) -> None:
    elan_home = tmp_path / "elan_wdac"
    bin_dir = elan_home / "bin"
    bin_dir.mkdir(parents=True)
    ext = ".exe" if sys.platform == "win32" else ""
    for tool in ("elan", "lean", "lake"):
        (bin_dir / f"{tool}{ext}").write_text("stub", encoding="utf-8")

    def _fake_run(cmd: List[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        if mode == "winerror_4551":
            raise _make_winerror_oserror(4551)
        rc = 3236495362 if mode == "unsigned_rc" else -1058471934
        return subprocess.CompletedProcess(
            cmd,
            rc,
            stdout="",
            stderr="Your organization used Application Control to block this file (0xC0E90002)",
        )

    monkeypatch.setattr(lean_provisioner.subprocess, "run", _fake_run)
    versions = get_lean_versions(elan_home=elan_home)
    assert versions["installed"] is False
    assert versions["wdac_blocked"] is True
    assert set(versions["wdac_blocked_tools"]) == {"elan", "lean", "lake"}

    def _fail_download(*args: Any, **kwargs: Any) -> bytes:
        raise AssertionError("ensure_lean_installed must NOT download/reinstall when WDAC blocked")

    monkeypatch.setattr(lean_provisioner, "_download_bytes", _fail_download)
    ensured = ensure_lean_installed(auto_install=True, elan_home=elan_home)
    assert ensured["installed"] is False
    assert ensured["wdac_blocked"] is True
    assert ensured["action"] == "wdac_blocked_on_host"
    assert ensured["registry_modified"] is False

    ok_hw = SystemHardwareResources(
        total_ram_gb=16.0,
        free_ram_gb=8.0,
        cpu_cores=8,
        gpu_name=None,
        gpu_vram_total_gb=0.0,
        gpu_vram_free_gb=0.0,
    )
    monkeypatch.setattr(lean_provisioner, "detect_live_hardware", lambda: ok_hw)
    pkg_dir = tmp_path / "pkg"
    pkg_dir.mkdir()
    (pkg_dir / "lakefile.toml").write_text('name = "TestPkg"\n', encoding="utf-8")

    hyd = hydrate_formal_papers_cache(pkg_dir, elan_home=elan_home)
    assert hyd["hydrated"] is False
    assert hyd["wdac_blocked"] is True


def test_hydrate_cache_aborts_cleanly_if_lake_hits_wdac_mid_run(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ok_hw = SystemHardwareResources(
        total_ram_gb=16.0,
        free_ram_gb=8.0,
        cpu_cores=8,
        gpu_name=None,
        gpu_vram_total_gb=0.0,
        gpu_vram_free_gb=0.0,
    )
    monkeypatch.setattr(lean_provisioner, "detect_live_hardware", lambda: ok_hw)
    monkeypatch.setattr(
        lean_provisioner,
        "get_lean_versions",
        lambda elan_home=None, cwd=None: {
            "installed": True,
            "wdac_blocked": False,
            "wdac_blocked_tools": [],
            "binaries": {"elan": "elan", "lean": "lean", "lake": "lake"},
            "versions": {"elan": "4.5.0", "lean": "4.36.0", "lake": "5.0.0"},
            "exit_codes": {"elan": 0, "lean": 0, "lake": 0},
        },
    )
    monkeypatch.setattr(
        lean_provisioner,
        "_run_subprocess_checked",
        lambda *a, **kw: (_ for _ in ()).throw(_make_winerror_oserror(4551)),
    )
    pkg_dir = tmp_path / "pkg_mid"
    pkg_dir.mkdir()
    (pkg_dir / "lakefile.toml").write_text('name = "TestPkg"\n', encoding="utf-8")
    res = hydrate_formal_papers_cache(pkg_dir)
    assert res["hydrated"] is False
    assert res["wdac_blocked"] is True


def test_verifier_provisioner_detect_lean_ecosystem_propagates_wdac(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setattr(
        verifier_provisioner,
        "get_lean_versions",
        lambda cwd=None: {
            "installed": False,
            "wdac_blocked": True,
            "wdac_blocked_tools": ["lean", "lake"],
            "binaries": {"elan": "elan.exe", "lean": "lean.exe", "lake": "lake.exe"},
            "versions": {"lean": ""},
            "exit_codes": {"elan": 0, "lean": -1058471934, "lake": -1058471934},
        },
    )
    monkeypatch.setattr(
        verifier_provisioner,
        "probe_docker_verifier_images",
        lambda use_cache=True: {"available": False, "images": {"rust_lean": False}},
    )
    eco = detect_lean_ecosystem(cache_dir=tmp_path)
    assert eco["available"] is False
    assert eco["wdac_blocked"] is True
    assert eco["wdac_blocked_tools"] == ["lean", "lake"]
    assert eco["venue"] == "wdac_blocked"


@pytest.mark.parametrize("failure_kind", ["precheck_wdac", "lake_build_rc", "lake_build_winerror"])
def test_formal_papers_verifier_and_lean_ecosystem_graceful_wdac_skip(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    failure_kind: str,
) -> None:
    src = _sample_paper_code()
    ok_hw = SystemHardwareResources(
        total_ram_gb=16.0,
        free_ram_gb=8.0,
        cpu_cores=8,
        gpu_name=None,
        gpu_vram_total_gb=0.0,
        gpu_vram_free_gb=0.0,
    )
    monkeypatch.setattr(formal_papers_verifier, "detect_live_hardware", lambda: ok_hw)

    if failure_kind == "precheck_wdac":
        monkeypatch.setattr(
            formal_papers_verifier,
            "get_lean_versions",
            lambda elan_home=None, cwd=None: {
                "installed": False,
                "wdac_blocked": True,
                "wdac_blocked_tools": ["lean", "lake"],
                "binaries": {"elan": "elan", "lean": "lean", "lake": "lake"},
                "versions": {},
                "exit_codes": {"elan": 0, "lean": 3236495362, "lake": -1058471934},
            },
        )
    else:
        monkeypatch.setattr(
            formal_papers_verifier,
            "get_lean_versions",
            lambda elan_home=None, cwd=None: {
                "installed": True,
                "wdac_blocked": False,
                "wdac_blocked_tools": [],
                "binaries": {"elan": "elan", "lean": "lean", "lake": "lake"},
                "versions": {"elan": "4.5.0", "lean": "4.36.0", "lake": "5.0.0"},
                "exit_codes": {"elan": 0, "lean": 0, "lake": 0},
            },
        )

        def _fake_fp_subproc(cmd: List[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            if any("lake" in str(c) for c in cmd[:1]):
                if failure_kind == "lake_build_winerror":
                    raise _make_winerror_oserror(4551)
                return subprocess.CompletedProcess(cmd, 3236495362, stdout="", stderr="WDAC blocked")
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        monkeypatch.setattr(formal_papers_verifier.subprocess, "run", _fake_fp_subproc)

    fp_res = verify_generated_code_with_formal_papers(
        source_code=src,
        arxiv_id="2608.15888",
        lean_spec_dir=tmp_path / "fp_spec",
        formal_papers_dir=tmp_path / "no_fp",
        run_lean_build=True,
    )
    assert fp_res["status"] == "skipped_unverified"
    assert fp_res["passed"] is False
    assert fp_res["wdac_blocked"] is True

    # Also verify lean_ecosystem_verifier degrades to skipped_unavailable
    monkeypatch.setattr(
        "arxiv_to_code.verifiers.lean_ecosystem_verifier.detect_lean_ecosystem",
        lambda cache_dir=None: {
            "available": False,
            "wdac_blocked": True,
            "wdac_blocked_tools": ["lean", "lake"],
            "venue": "wdac_blocked",
            "executable": None,
            "lake_executable": None,
            "libraries": {"scilean_docker": False},
        },
    )
    eco_res = verify_with_lean_ecosystem(
        source_code=src,
        arxiv_id="2608.15888",
        output_dir=tmp_path / "eco_out",
        formal_papers_dir=tmp_path / "no_fp",
        enable_scilean_docker=False,
    )
    assert eco_res.backend == "lean4"
    assert eco_res.status == "skipped_unavailable"
    assert eco_res.passed is False
    assert eco_res.kernel_or_solver_verified is False


def test_audit_spec_axioms_and_period_repo_handle_wdac(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    spec_root = tmp_path / "spec"
    (spec_root / "TestLib").mkdir(parents=True)
    (spec_root / "TestLib" / "Spec.lean").write_text("def x : Nat := 1\n", encoding="utf-8")

    monkeypatch.setattr(
        formal_papers_verifier.subprocess,
        "run",
        lambda cmd, **kw: subprocess.CompletedProcess(cmd, -1058471934, stdout="", stderr="WDAC 0xC0E90002"),
    )
    ax_res = _audit_spec_axioms_with_lean(
        spec_root=spec_root,
        lib_name="TestLib",
        lean_bin="lean",
        lake_bin="lake",
        env={},
    )
    assert ax_res["status"] == "skipped_unverified"
    assert ax_res["wdac_blocked"] is True
    assert ax_res["passed"] is False
    assert ax_res["forbidden_axioms_detected"] is False

    # Period repo check with WDAC hydration
    period_root = tmp_path / "period_2026"
    pkg_dir = period_root / "arxiv" / "2601.00032"
    pkg_dir.mkdir(parents=True)
    (pkg_dir / "lakefile.toml").write_text('name = "arxiv-2601-00032"\n', encoding="utf-8")
    ok_hw = SystemHardwareResources(16.0, 8.0, 8, None, 0.0, 0.0)
    monkeypatch.setattr(formal_papers_verifier, "detect_live_hardware", lambda: ok_hw)
    monkeypatch.setattr(
        formal_papers_verifier,
        "hydrate_formal_papers_cache",
        lambda **kw: {"hydrated": False, "wdac_blocked": True, "detail": "WDAC blocked"},
    )
    reg = FormalPapersPeriodRegistry(formal_papers_root=tmp_path / "no_fp")
    p_res = reg.inspect_or_verify_period_paper("2601.00032", period_dir=period_root, verify_lean_build=True)
    assert p_res["lean_verified"] is False
    assert p_res["wdac_blocked"] is True
    assert p_res["status"] == "skipped_unverified"


def test_multi_prover_orchestrator_fast_gate_wdac_and_default_backends(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    src = _sample_paper_code()

    # 1. Both lean4 (WDAC-blocked) and dafny unavailable: require_provers=False passes; require_provers=True fails
    monkeypatch.setattr(
        multi_prover_orchestrator,
        "_get_cached_verifier_status",
        lambda ttl_sec=120.0: {
            "backends": {
                "lean4": {"available": False, "wdac_blocked": True, "venue": "wdac_blocked"},
                "dafny": {"available": False, "venue": "missing"},
            }
        },
    )
    fg_opt = run_fast_formal_gate(src, "2608.15888", run_provers=True, require_provers=False)
    assert fg_opt["passed"] is True
    assert fg_opt["wdac_blocked"] is True
    assert fg_opt["provers_passed"] is False
    assert fg_opt["skipped_backends"] == ["lean4", "dafny"]
    assert fg_opt["failed_backends"] == []

    fg_req = run_fast_formal_gate(src, "2608.15888", run_provers=True, require_provers=True)
    assert fg_req["passed"] is False
    assert fg_req["wdac_blocked"] is True
    assert fg_req["provers_passed"] is False
    assert fg_req["skipped_backends"] == ["lean4", "dafny"]

    # 2. Lean4 hits WDAC at runtime while Dafny passes -> skipped_backends=["lean4"], gate passes even with require_provers=True
    monkeypatch.setattr(
        multi_prover_orchestrator,
        "_get_cached_verifier_status",
        lambda ttl_sec=120.0: {
            "backends": {
                "lean4": {"available": True, "wdac_blocked": False, "venue": "native"},
                "dafny": {"available": True, "venue": "native"},
            }
        },
    )

    def _fake_lean(source_code: str, arxiv_id: str, **kw: Any) -> ProverVerificationResult:
        return ProverVerificationResult(
            backend="lean4",
            status="skipped_unavailable",
            passed=False,
            kernel_or_solver_verified=False,
            venue="wdac_blocked",
            ast_coupling_passed=True,
            soundness_audit_passed=True,
            output_excerpt="WDAC policy block (0xC0E90002 / WinError 4551)",
        )

    def _fake_dafny(source_code: str, arxiv_id: str, **kw: Any) -> ProverVerificationResult:
        return ProverVerificationResult(
            backend="dafny",
            status="verified",
            passed=True,
            kernel_or_solver_verified=True,
            venue="native",
            ast_coupling_passed=True,
            soundness_audit_passed=True,
        )

    monkeypatch.setattr(multi_prover_orchestrator, "verify_with_lean_ecosystem", _fake_lean)
    monkeypatch.setattr(multi_prover_orchestrator, "verify_with_dafny", _fake_dafny)

    fg_mixed = run_fast_formal_gate(src, "2608.15888", run_provers=True, require_provers=True)
    assert fg_mixed["passed"] is True
    assert fg_mixed["provers_passed"] is True
    assert fg_mixed["formal_verified"] is True
    assert fg_mixed["wdac_blocked"] is True
    assert fg_mixed["verified_backends"] == ["dafny"]
    assert fg_mixed["skipped_backends"] == ["lean4"]
    assert fg_mixed["failed_backends"] == []


def test_check_lean_axioms_script_wdac_skip_flag(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    scripts_dir = REPO_ROOT / "scripts"
    if str(scripts_dir) not in sys.path:
        sys.path.insert(0, str(scripts_dir))
    import check_lean_axioms  # type: ignore[import-not-found]

    proj = tmp_path / "lean_proj"
    proj.mkdir()

    monkeypatch.setattr(
        check_lean_axioms,
        "get_lean_versions",
        lambda cwd=None: {
            "installed": False,
            "wdac_blocked": True,
            "wdac_blocked_tools": ["lean", "lake"],
            "elan_home": str(tmp_path),
            "binaries": {"elan": "elan.exe", "lean": "lean.exe", "lake": "lake.exe"},
            "exit_codes": {"elan": 0, "lean": 3236495362, "lake": -1058471934},
            "versions": {"elan": "4.5.0", "lean": "", "lake": ""},
        },
    )

    monkeypatch.setattr(sys, "argv", ["check_lean_axioms.py", "--project-dir", str(proj)])
    rc_strict = check_lean_axioms.main()
    out_strict = json.loads(capsys.readouterr().out)
    assert rc_strict == 2
    assert out_strict["status"] == "skipped_unverified"
    assert out_strict["wdac_blocked"] is True

    monkeypatch.setattr(
        sys,
        "argv",
        ["check_lean_axioms.py", "--project-dir", str(proj), "--allow-wdac-skip"],
    )
    rc_allow = check_lean_axioms.main()
    out_allow = json.loads(capsys.readouterr().out)
    assert rc_allow == 0
    assert out_allow["status"] == "skipped_unverified"
    assert out_allow["wdac_blocked"] is True
