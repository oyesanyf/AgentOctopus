"""Tests for Non-Interactive Lean 4 (`elan`) Provisioner & Windows-Safe Cache Hydration."""

from __future__ import annotations

import os
import platform
import subprocess
from pathlib import Path
from typing import Any, List

from arxiv_to_code.lean_provisioner import (
    DEFAULT_LEAN_TOOLCHAIN,
    build_lean_process_env,
    detect_lean_executables,
    ensure_lean_installed,
    get_elan_home,
    get_lean_versions,
    hydrate_formal_papers_cache,
    is_lean_autoprovision_disabled,
    safe_rmtree,
    win_long_path,
)
from arxiv_to_code.models import SystemHardwareResources


def test_lean_process_env_and_long_path_helpers(tmp_path: Path, monkeypatch) -> None:
    fake_elan = tmp_path / "custom_elan"
    (fake_elan / "bin").mkdir(parents=True, exist_ok=True)

    monkeypatch.setenv("GIT_CONFIG_COUNT", "1")
    monkeypatch.setenv("GIT_CONFIG_KEY_0", "user.name")
    monkeypatch.setenv("GIT_CONFIG_VALUE_0", "Tester")

    env = build_lean_process_env(elan_home=fake_elan)
    assert env["ELAN_HOME"] == str(fake_elan.resolve())
    assert env["PATH"].split(os.pathsep)[0] == str((fake_elan / "bin").resolve())
    assert env["GIT_CONFIG_COUNT"] == "2"
    assert env["GIT_CONFIG_KEY_0"] == "user.name"
    assert env["GIT_CONFIG_KEY_1"] == "core.longpaths"
    assert env["GIT_CONFIG_VALUE_1"] == "true"

    # Global process environment remains unmodified
    assert os.environ.get("ELAN_HOME") != str(fake_elan.resolve())

    # Long path prefix on Windows & read-only safe_rmtree
    long_rel = Path(*(["nested_subdir_segment"] * 16))
    long_p = tmp_path / long_rel
    prefixed = win_long_path(long_p)
    if platform.system() == "Windows":
        assert prefixed.startswith("\\\\?\\")

    ro_dir = tmp_path / "ro_tree"
    ro_dir.mkdir(parents=True)
    ro_file = ro_dir / "pack.idx"
    ro_file.write_text("pack", encoding="utf-8")
    ro_file.chmod(0o444)
    safe_rmtree(ro_dir)
    assert not ro_dir.exists()


def test_ensure_lean_installed_opt_out_and_ps1_non_modify_path(tmp_path: Path, monkeypatch) -> None:
    empty_home = tmp_path / "empty_elan"
    assert get_elan_home(empty_home) == empty_home.resolve()
    bins = detect_lean_executables(elan_home=empty_home)
    assert bins == {"elan": None, "lean": None, "lake": None}

    manual = ensure_lean_installed(auto_install=False, elan_home=empty_home)
    assert manual["installed"] is False
    assert manual["action"] == "manual_install_required"
    assert manual["registry_modified"] is False

    monkeypatch.setenv("ARXIV_TO_CODE_DISABLE_LEAN_AUTOPROVISION", "1")
    assert is_lean_autoprovision_disabled() is True
    disabled_res = ensure_lean_installed(auto_install=True, elan_home=empty_home)
    assert disabled_res["action"] == "manual_install_required"
    monkeypatch.delenv("ARXIV_TO_CODE_DISABLE_LEAN_AUTOPROVISION", raising=False)
    monkeypatch.delenv("ARXIV_TO_CODE_DISABLE_AUTOPROVISION", raising=False)

    captured_cmds: List[List[str]] = []

    def _fake_download(url: str, timeout_sec: int = 120) -> bytes:
        assert "elan-init" in url
        return b"param([bool]$NoPrompt=0, [bool]$NoModifyPath=0, [string]$DefaultToolchain='')\n"

    def _fake_run(cmd: List[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        captured_cmds.append(list(cmd))
        ext = ".exe" if platform.system() == "Windows" else ""
        bin_dir = empty_home / "bin"
        bin_dir.mkdir(parents=True, exist_ok=True)
        for tool in ("elan", "lean", "lake"):
            (bin_dir / f"{tool}{ext}").write_text("stub", encoding="utf-8")
        if "--version" in cmd:
            return subprocess.CompletedProcess(cmd, 0, stdout=f"{Path(cmd[0]).stem} 4.36.0\n", stderr="")
        return subprocess.CompletedProcess(cmd, 0, stdout="ok", stderr="")

    monkeypatch.setattr("arxiv_to_code.lean_provisioner._download_bytes", _fake_download)
    monkeypatch.setattr("arxiv_to_code.lean_provisioner.subprocess.run", _fake_run)
    if platform.system() == "Windows":
        monkeypatch.setattr("arxiv_to_code.lean_provisioner.shutil.which", lambda name: "powershell.exe" if "powershell" in name else None)

    res = ensure_lean_installed(
        toolchain=DEFAULT_LEAN_TOOLCHAIN,
        auto_install=True,
        elan_home=empty_home,
    )
    assert res["installed"] is True
    assert res["registry_modified"] is False
    assert captured_cmds, "Expected installer invocation"
    installer_cmd_joined = " ".join(captured_cmds[0])
    if platform.system() == "Windows":
        assert "-ExecutionPolicy Bypass" in installer_cmd_joined
        assert "-NoPrompt:$true" in installer_cmd_joined
        assert "-NoModifyPath:$true" in installer_cmd_joined
    else:
        assert "--no-modify-path" in installer_cmd_joined


def test_live_host_lean_toolchain_if_present() -> None:
    info = get_lean_versions()
    if info["installed"]:
        assert info["exit_codes"]["elan"] == 0
        assert info["exit_codes"]["lean"] == 0
        assert info["exit_codes"]["lake"] == 0
        assert "4.36.0" in info["versions"]["lean"]


def test_hydrate_formal_papers_cache_low_ram_guard_and_bounds(tmp_path: Path, monkeypatch) -> None:
    pkg = tmp_path / "pkg"
    (pkg / "scripts").mkdir(parents=True)
    (pkg / "lakefile.toml").write_text('name = "FormalPapers"\n', encoding="utf-8")
    (pkg / "lake-manifest.json").write_text('{"packages": []}', encoding="utf-8")
    (pkg / "scripts" / "lake_cache_fast_get.py").write_text("# stub\n", encoding="utf-8")

    # 1. Below 1.5 GB floor -> skips safely without running lake/cache
    low_hw = SystemHardwareResources(
        total_ram_gb=7.89,
        free_ram_gb=1.1,
        cpu_cores=8,
        gpu_name=None,
        gpu_vram_total_gb=0.0,
        gpu_vram_free_gb=0.0,
    )
    monkeypatch.setattr("arxiv_to_code.lean_provisioner.detect_live_hardware", lambda: low_hw)
    skipped = hydrate_formal_papers_cache(pkg, formal_papers_root=pkg, min_free_ram_gb=1.5)
    assert skipped["hydrated"] is False
    assert skipped["skipped_low_ram"] is True

    # 2. 3.5 GB free / 7.89 GB total -> runs sequentially with bounded 4/1/1 flags
    ok_hw = SystemHardwareResources(
        total_ram_gb=7.89,
        free_ram_gb=3.5,
        cpu_cores=8,
        gpu_name=None,
        gpu_vram_total_gb=0.0,
        gpu_vram_free_gb=0.0,
    )
    monkeypatch.setattr("arxiv_to_code.lean_provisioner.detect_live_hardware", lambda: ok_hw)
    monkeypatch.setattr(
        "arxiv_to_code.lean_provisioner.get_lean_versions",
        lambda elan_home=None, cwd=None: {
            "installed": True,
            "binaries": {"elan": "elan", "lean": "lean", "lake": "lake"},
            "versions": {"elan": "4.5.0", "lean": "4.36.0", "lake": "5.0.0"},
            "exit_codes": {"elan": 0, "lean": 0, "lake": 0},
        },
    )
    recorded: List[List[str]] = []

    def _fake_checked(cmd: List[str], cwd: Path, env: dict, timeout_sec: int) -> tuple[int, str]:
        recorded.append(list(cmd))
        return 0, "{}"

    monkeypatch.setattr("arxiv_to_code.lean_provisioner._run_subprocess_checked", _fake_checked)
    res = hydrate_formal_papers_cache(pkg, formal_papers_root=pkg, repo_slug="google-deepmind/formal-papers")
    assert res["hydrated"] is True
    assert res["bounds"] == {"parallel_downloads": 4, "add_shards": 1, "unpack_jobs": 1}
    assert any("lake_cache_fast_get.py" in " ".join(c) and "--parallel-downloads 4" in " ".join(c) for c in recorded)
    assert not any("fetch_lake_cache.sh" in " ".join(c) or "bash" in c for c in recorded)
