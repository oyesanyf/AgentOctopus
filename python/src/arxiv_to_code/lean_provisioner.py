"""
Non-Interactive Lean 4 (`elan`) Auto-Provisioner, Windows Long-Path Helpers, and
Low-RAM Bounded Lake Cache Hydration (`lean_provisioner.py`).

Mirrors `ollama_provisioner.py` zero-Registry/PATH safety invariants:
  1. Never mutates Windows Registry (`HKCU` / `HKLM`) or persistent User/System `PATH`.
  2. Uses `powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass` with explicit
     `[bool]` flags `-NoPrompt:$true -NoModifyPath:$true` when executing `elan-init.ps1`,
     or direct `elan-init.exe -y --no-modify-path` / `elan-init.sh -y --no-modify-path`,
     cleaning all temporary installer files afterward.
  3. Injects process-scoped `GIT_CONFIG_*` `core.longpaths=true` so Windows `MAX_PATH`
     (260-char) does not break `cslib-frontier` checkouts, paired with `win_long_path()`
     and `safe_rmtree()` (`\\\\?\\` extended-length path prefixing).
  4. Bypasses POSIX `scripts/Cache.lean` / `fetch_lake_cache.sh` (`bash` + 500 `curl`s +
     16 shards) on Windows/low-RAM hosts in favor of bounded sequential `lake_cache_fast_get.py`.
"""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
import sys
import tempfile
import urllib.request
import zipfile
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from .dynarot import detect_live_hardware
from .ollama_provisioner import is_autoprovision_disabled

DEFAULT_LEAN_TOOLCHAIN: str = "leanprover/lean4:v4.36.0"
ELAN_INIT_PS1_URL: str = "https://raw.githubusercontent.com/leanprover/elan/master/elan-init.ps1"
ELAN_INIT_SH_URL: str = "https://raw.githubusercontent.com/leanprover/elan/master/elan-init.sh"
ELAN_WIN_ZIP_URL: str = "https://github.com/leanprover/elan/releases/latest/download/elan-x86_64-pc-windows-msvc.zip"
FORMAL_PAPERS_REPO_URL: str = "https://github.com/google-deepmind/formal-papers.git"
FORMAL_PAPERS_GCS_BASE: str = "https://storage.googleapis.com/formal-papers-cache"
TAUCETI_CACHE_BASE: str = "https://cache.taucetiproject.org"

_CREATE_NO_WINDOW: int = 0x08000000 if sys.platform == "win32" else 0

WDAC_BLOCKED_EXIT_CODES: Tuple[int, ...] = (3236495362, -1058471934)
WDAC_BLOCKED_WINERRORS: Tuple[int, ...] = (4551,)


def is_wdac_blocked_returncode(rc: Optional[int]) -> bool:
    """True when a process exit code represents Windows WDAC policy block (0xC0E90002 / -1058471934)."""
    if rc is None:
        return False
    return (rc & 0xFFFFFFFF) == 0xC0E90002 or rc in WDAC_BLOCKED_EXIT_CODES


def is_wdac_blocked_exception(exc: BaseException, stderr_text: str = "") -> bool:
    """True when an OS exception or stderr output indicates Windows Application Control (WDAC) blocking."""
    if getattr(exc, "winerror", None) in WDAC_BLOCKED_WINERRORS:
        return True
    rc = getattr(exc, "returncode", None)
    if isinstance(rc, int) and is_wdac_blocked_returncode(rc):
        return True
    combined = f"{exc} {stderr_text}".lower()
    return any(
        tok in combined
        for tok in (
            "application control policy",
            "0xc0e90002",
            "winerror 4551",
            "device guard",
            "wdac",
        )
    )


def is_lean_autoprovision_disabled() -> bool:
    """True when either global auto-provision or Lean-specific auto-provision is disabled."""
    if is_autoprovision_disabled():
        return True
    val = os.environ.get("ARXIV_TO_CODE_DISABLE_LEAN_AUTOPROVISION", "").strip().lower()
    return val in ("1", "true", "yes")


def win_long_path(path: Path) -> str:
    """
    Returns an extended-length (`\\\\?\\`) path string on Windows when paths approach
    or exceed MAX_PATH (needed for `.lake/packages/cslib-frontier/...`).
    """
    raw = str(path.resolve(strict=False))
    if sys.platform != "win32":
        return raw
    if raw.startswith("\\\\?\\"):
        return raw
    if len(raw) < 240:
        return raw
    if raw.startswith("\\\\"):
        return "\\\\?\\UNC\\" + raw.lstrip("\\")
    return "\\\\?\\" + raw


def safe_rmtree(path: Path) -> None:
    """Removes a directory tree safely on Windows, handling read-only git packfiles and long paths."""
    if not path.exists():
        return

    def _clear_readonly(target: str) -> None:
        try:
            os.chmod(target, stat.S_IWRITE)
        except OSError:
            pass

    target_str = win_long_path(path)
    if sys.version_info >= (3, 12):
        def _onexc(func: Callable[..., Any], p: str, _exc: BaseException) -> None:
            _clear_readonly(p)
            func(p)

        shutil.rmtree(target_str, onexc=_onexc)
    else:
        def _onerror(func: Callable[..., Any], p: str, _exc_info: Any) -> None:
            _clear_readonly(p)
            func(p)

        shutil.rmtree(target_str, onerror=_onerror)  # type: ignore[call-overload]


def get_elan_home(elan_home: Optional[Path] = None) -> Path:
    """Resolves ELAN_HOME without mutating global environment state."""
    if elan_home is not None:
        return Path(elan_home).expanduser().resolve(strict=False)
    env_home = os.environ.get("ELAN_HOME", "").strip()
    if env_home:
        return Path(env_home).expanduser().resolve(strict=False)
    return (Path.home() / ".elan").resolve(strict=False)


def detect_lean_executables(elan_home: Optional[Path] = None) -> Dict[str, Optional[str]]:
    """
    Locates `elan`, `lean`, and `lake` in `ELAN_HOME/bin` and process `PATH`
    without reading or modifying Windows Registry keys.
    """
    resolved_home = get_elan_home(elan_home)
    bin_dir = resolved_home / "bin"
    ext = ".exe" if sys.platform == "win32" else ""

    found: Dict[str, Optional[str]] = {}
    for tool in ("elan", "lean", "lake"):
        candidate = bin_dir / f"{tool}{ext}"
        if candidate.is_file():
            found[tool] = str(candidate)
            continue
        if elan_home is None:
            from_path = shutil.which(tool)
            if from_path:
                found[tool] = from_path
                continue
        found[tool] = None
    return found


def build_lean_process_env(
    elan_home: Optional[Path] = None,
    extra_env: Optional[Dict[str, str]] = None,
) -> Dict[str, str]:
    """
    Constructs a process-scoped environment dict with `ELAN_HOME/bin` prepended to `PATH`
    and `GIT_CONFIG_*` `core.longpaths=true` enabled for child subprocesses only.
    """
    env = dict(os.environ)
    resolved_home = get_elan_home(elan_home)
    env["ELAN_HOME"] = str(resolved_home)
    bin_dir_str = str(resolved_home / "bin")
    existing_path = env.get("PATH", "")
    path_parts = [p for p in existing_path.split(os.pathsep) if p]
    norm_bin = os.path.normcase(os.path.normpath(bin_dir_str))
    filtered_parts = [p for p in path_parts if os.path.normcase(os.path.normpath(p)) != norm_bin]
    env["PATH"] = os.pathsep.join([bin_dir_str, *filtered_parts])

    # Inject process-scoped git core.longpaths=true without touching ~/.gitconfig
    try:
        count = max(0, int(env.get("GIT_CONFIG_COUNT", "0")))
    except ValueError:
        count = 0
    has_longpaths = any(
        env.get(f"GIT_CONFIG_KEY_{idx}", "").strip().lower() == "core.longpaths"
        for idx in range(count)
    )
    if not has_longpaths:
        env[f"GIT_CONFIG_KEY_{count}"] = "core.longpaths"
        env[f"GIT_CONFIG_VALUE_{count}"] = "true"
        env["GIT_CONFIG_COUNT"] = str(count + 1)

    if extra_env:
        env.update(extra_env)
    return env


def get_lean_versions(
    elan_home: Optional[Path] = None,
    timeout_sec: int = 15,
    cwd: Optional[Path | str] = None,
) -> Dict[str, Any]:
    """Queries `elan --version`, `lean --version`, and `lake --version` using process-scoped PATH.

    Pass `cwd` pointing at a Lean project directory (containing `lean-toolchain`) when `elan`
    is installed with `--default-toolchain none` so the directory override is honored.
    """
    binaries = detect_lean_executables(elan_home=elan_home)
    env = build_lean_process_env(elan_home=elan_home)
    resolved_cwd = str(Path(cwd).expanduser().resolve()) if cwd is not None else None
    versions: Dict[str, str] = {}
    exit_codes: Dict[str, int] = {}
    wdac_blocked_tools: List[str] = []

    for tool in ("elan", "lean", "lake"):
        exe = binaries.get(tool)
        if not exe:
            versions[tool] = ""
            exit_codes[tool] = -1
            continue
        try:
            proc = subprocess.run(
                [exe, "--version"],
                cwd=resolved_cwd,
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout_sec,
                creationflags=_CREATE_NO_WINDOW,
            )
            rc = int(proc.returncode)
            exit_codes[tool] = rc
            stdout_s = proc.stdout or ""
            stderr_s = proc.stderr or ""
            out_line = (stdout_s or stderr_s).strip().splitlines()
            versions[tool] = out_line[0].strip() if out_line else ""
            combined_low = f"{stdout_s} {stderr_s}".lower()
            if is_wdac_blocked_returncode(rc) or any(
                tok in combined_low
                for tok in (
                    "application control policy",
                    "0xc0e90002",
                    "winerror 4551",
                    "device guard",
                    "wdac",
                )
            ):
                wdac_blocked_tools.append(tool)
        except Exception as exc:
            exit_codes[tool] = -2
            versions[tool] = f"{type(exc).__name__}: {str(exc)[:120]}"
            if is_wdac_blocked_exception(exc):
                wdac_blocked_tools.append(tool)

    wdac_blocked = bool(wdac_blocked_tools)
    all_ok = (not wdac_blocked) and all(
        binaries.get(t) is not None and exit_codes.get(t) == 0 for t in ("elan", "lean", "lake")
    )
    return {
        "installed": all_ok,
        "wdac_blocked": wdac_blocked,
        "wdac_blocked_tools": wdac_blocked_tools,
        "elan_home": str(get_elan_home(elan_home)),
        "binaries": binaries,
        "versions": versions,
        "exit_codes": exit_codes,
    }


def _download_bytes(url: str, timeout_sec: int = 120) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "ArxivToCode-LeanProvisioner/1.0"})
    with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
        data: bytes = resp.read()
        return data


def _extract_elan_init_exe(zip_bytes: bytes, dest_dir: Path) -> Path:
    zip_path = dest_dir / "elan-windows.zip"
    zip_path.write_bytes(zip_bytes)
    with zipfile.ZipFile(zip_path, "r") as zf:
        for member in zf.infolist():
            member_name = Path(member.filename).name.lower()
            if member_name == "elan-init.exe":
                out_path = dest_dir / "elan-init.exe"
                with zf.open(member, "r") as src, out_path.open("wb") as dst:
                    shutil.copyfileobj(src, dst)
                return out_path
    raise FileNotFoundError("elan-init.exe not found inside elan-x86_64-pc-windows-msvc.zip")


def ensure_lean_installed(
    toolchain: str = DEFAULT_LEAN_TOOLCHAIN,
    auto_install: bool = True,
    elan_home: Optional[Path] = None,
    install_timeout_sec: int = 300,
    force_install: bool = False,
    cwd: Optional[Path | str] = None,
) -> Dict[str, Any]:
    """
    Ensures Lean 4 (`elan`, `lean`, `lake`) is provisioned non-interactively without
    modifying the Windows Registry or persistent User/System `PATH`.
    """
    existing = get_lean_versions(elan_home=elan_home, cwd=cwd)
    if existing.get("wdac_blocked"):
        blocked_tools = list(existing.get("wdac_blocked_tools", []))
        return {
            **existing,
            "installed": False,
            "wdac_blocked": True,
            "wdac_blocked_tools": blocked_tools,
            "action": "wdac_blocked_on_host",
            "toolchain_requested": toolchain,
            "registry_modified": False,
            "detail": (
                "Lean 4 binaries are present on host but blocked by Windows Application Control "
                f"(WDAC) policy (0xC0E90002 / WinError 4551) for: {', '.join(blocked_tools) or 'lean/lake/elan'}."
            ),
        }
    if existing["installed"] and not force_install:
        return {
            **existing,
            "action": "already_installed",
            "toolchain_requested": toolchain,
            "registry_modified": False,
            "detail": f"Lean toolchain ready at {existing['elan_home']}: {existing['versions'].get('lean', '')}",
        }

    is_windows = sys.platform == "win32"
    manual_cmd = (
        'Invoke-WebRequest -Uri "https://raw.githubusercontent.com/leanprover/elan/master/elan-init.ps1" '
        '-OutFile "elan-init.ps1"; powershell -NoProfile -ExecutionPolicy Bypass -Command '
        f'"& .\\elan-init.ps1 -NoPrompt:$true -NoModifyPath:$true -DefaultToolchain {toolchain}"; '
        'Remove-Item elan-init.ps1'
        if is_windows
        else f"curl -sSfL {ELAN_INIT_SH_URL} | sh -s -- -y --no-modify-path --default-toolchain {toolchain}"
    )

    if not auto_install or is_lean_autoprovision_disabled():
        return {
            **existing,
            "action": "manual_install_required",
            "toolchain_requested": toolchain,
            "install_command": manual_cmd,
            "registry_modified": False,
            "detail": f"Lean 4 / elan not found or auto-provision disabled. Run: {manual_cmd}",
        }

    resolved_home = get_elan_home(elan_home)
    resolved_home.mkdir(parents=True, exist_ok=True)
    env = build_lean_process_env(elan_home=resolved_home)
    action_taken = "install_failed"
    installer_rc = -1
    installer_tail = ""

    with tempfile.TemporaryDirectory(prefix="arxiv_elan_") as tmpdir:
        tmp_path = Path(tmpdir)
        try:
            if is_windows:
                ps_exe = shutil.which("powershell.exe") or shutil.which("powershell") or shutil.which("pwsh")
                ps1_succeeded = False
                if ps_exe:
                    try:
                        ps1_bytes = _download_bytes(ELAN_INIT_PS1_URL, timeout_sec=90)
                        ps1_path = tmp_path / "elan-init.ps1"
                        ps1_path.write_bytes(ps1_bytes)
                        ps1_escaped = str(ps1_path).replace("'", "''")
                        tc_escaped = toolchain.replace("'", "''")
                        ps_cmd = (
                            f"& '{ps1_escaped}' -NoPrompt:$true -NoModifyPath:$true "
                            f"-DefaultToolchain '{tc_escaped}'"
                        )
                        proc = subprocess.run(
                            [
                                ps_exe,
                                "-NoProfile",
                                "-NonInteractive",
                                "-ExecutionPolicy",
                                "Bypass",
                                "-Command",
                                ps_cmd,
                            ],
                            cwd=str(tmp_path),
                            env=env,
                            capture_output=True,
                            text=True,
                            encoding="utf-8",
                            errors="replace",
                            timeout=install_timeout_sec,
                            creationflags=_CREATE_NO_WINDOW,
                        )
                        installer_rc = int(proc.returncode)
                        installer_tail = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()[-500:]
                        ps1_succeeded = installer_rc == 0
                        if ps1_succeeded:
                            action_taken = "installed_via_elan_init_ps1_no_modify_path"
                    except Exception as ps_exc:
                        installer_tail = f"ps1 fallback triggered: {type(ps_exc).__name__}: {str(ps_exc)[:180]}"

                if not ps1_succeeded:
                    zip_bytes = _download_bytes(ELAN_WIN_ZIP_URL, timeout_sec=120)
                    exe_path = _extract_elan_init_exe(zip_bytes, tmp_path)
                    proc = subprocess.run(
                        [
                            str(exe_path),
                            "-y",
                            "--no-modify-path",
                            "--default-toolchain",
                            toolchain,
                        ],
                        cwd=str(tmp_path),
                        env=env,
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        timeout=install_timeout_sec,
                        creationflags=_CREATE_NO_WINDOW,
                    )
                    installer_rc = int(proc.returncode)
                    installer_tail = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()[-500:]
                    if installer_rc == 0:
                        action_taken = "installed_via_elan_init_exe_no_modify_path"
            else:
                sh_bytes = _download_bytes(ELAN_INIT_SH_URL, timeout_sec=90)
                sh_path = tmp_path / "elan-init.sh"
                sh_path.write_bytes(sh_bytes)
                proc = subprocess.run(
                    ["sh", str(sh_path), "-y", "--no-modify-path", "--default-toolchain", toolchain],
                    cwd=str(tmp_path),
                    env=env,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=install_timeout_sec,
                )
                installer_rc = int(proc.returncode)
                installer_tail = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()[-500:]
                if installer_rc == 0:
                    action_taken = "installed_via_elan_init_sh_no_modify_path"
        except Exception as exc:
            installer_tail = f"{type(exc).__name__}: {str(exc)[:220]}"

    verified = get_lean_versions(elan_home=resolved_home, cwd=cwd)
    if verified.get("wdac_blocked"):
        action = "wdac_blocked_on_host"
    elif verified["installed"]:
        action = action_taken
    else:
        action = "install_failed"
    return {
        **verified,
        "action": action,
        "toolchain_requested": toolchain,
        "installer_exit_code": installer_rc,
        "installer_output_tail": installer_tail,
        "registry_modified": False,
        "detail": (
            f"Lean 4 provisioned cleanly without Registry/PATH modification: {verified['versions'].get('lean', '')}"
            if verified["installed"]
            else (
                "Lean 4 binaries installed but blocked by WDAC policy (0xC0E90002 / WinError 4551)"
                if verified.get("wdac_blocked")
                else f"Lean 4 provisioning failed (rc={installer_rc}): {installer_tail}"
            )
        ),
    }


def _run_subprocess_checked(
    cmd: List[str],
    cwd: Path,
    env: Dict[str, str],
    timeout_sec: int,
) -> Tuple[int, str]:
    proc = subprocess.run(
        cmd,
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout_sec,
        creationflags=_CREATE_NO_WINDOW,
    )
    combined = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
    return int(proc.returncode), combined[-1200:]


def ensure_formal_papers_repo(
    target_dir: Optional[Path] = None,
    auto_clone: bool = False,
    repo_url: str = FORMAL_PAPERS_REPO_URL,
    rev: Optional[str] = None,
    elan_home: Optional[Path] = None,
    timeout_sec: int = 600,
) -> Dict[str, Any]:
    """
    Validates or initializes a full `google-deepmind/formal-papers` checkout (including
    submodule initialization if located inside `AgentOctopus/vendor/formal-papers`).
    """
    dest = Path(target_dir) if target_dir is not None else (Path.home() / ".cache" / "arxiv_to_code" / "formal-papers")
    dest = dest.expanduser().resolve(strict=False)
    env = build_lean_process_env(elan_home=elan_home)

    if (dest / "lakefile.toml").is_file() and (dest / "scripts" / "doctor.py").is_file():
        return {
            "available": True,
            "path": str(dest),
            "action": "already_present",
            "detail": f"formal-papers hub found at {dest}",
        }

    # Check if dest is an uninitialized git submodule inside a superproject
    if dest.parent.is_dir():
        rc_top, super_root = _run_subprocess_checked(
            ["git", "-C", str(dest.parent), "rev-parse", "--show-toplevel"],
            cwd=dest.parent,
            env=env,
            timeout_sec=15,
        )
        if rc_top == 0 and super_root.strip():
            super_path = Path(super_root.strip())
            if (super_path / ".gitmodules").is_file():
                try:
                    rel_sub = dest.relative_to(super_path).as_posix()
                    gitmodules_txt = (super_path / ".gitmodules").read_text(encoding="utf-8", errors="replace")
                    if rel_sub in gitmodules_txt and auto_clone:
                        rc_sub, out_sub = _run_subprocess_checked(
                            ["git", "-C", str(super_path), "submodule", "update", "--init", "--depth", "1", rel_sub],
                            cwd=super_path,
                            env=env,
                            timeout_sec=timeout_sec,
                        )
                        if rc_sub == 0 and (dest / "lakefile.toml").is_file():
                            return {
                                "available": True,
                                "path": str(dest),
                                "action": "initialized_submodule",
                                "detail": f"Initialized submodule {rel_sub} at {dest}",
                            }
                        return {
                            "available": False,
                            "path": str(dest),
                            "action": "submodule_init_failed",
                            "detail": out_sub,
                        }
                except ValueError:
                    pass

    if not auto_clone:
        return {
            "available": False,
            "path": str(dest),
            "action": "clone_required",
            "detail": f"formal-papers not present at {dest}; pass auto_clone=True or --formal-papers-dir",
        }

    dest.parent.mkdir(parents=True, exist_ok=True)
    cmd = ["git", "clone", "--depth", "1"]
    if rev:
        cmd.extend(["--branch", rev])
    cmd.extend([repo_url, str(dest)])
    rc, out = _run_subprocess_checked(cmd, cwd=dest.parent, env=env, timeout_sec=timeout_sec)
    ok = rc == 0 and (dest / "lakefile.toml").is_file()
    return {
        "available": ok,
        "path": str(dest),
        "action": "cloned_shallow_full" if ok else "clone_failed",
        "detail": f"Cloned {repo_url} to {dest}" if ok else out,
    }


def preseed_paperlib_dependency(
    package_root: Path,
    formal_papers_root: Optional[Path],
    elan_home: Optional[Path] = None,
) -> Dict[str, Any]:
    """
    Pre-seeds `.lake/packages/PaperLib` from the local `formal-papers` checkout so
    `lake resolve-deps` inside period-sharded packages never stalls on `--filter=tree:0`.
    """
    if formal_papers_root is None or not (formal_papers_root / "PaperLib").is_dir():
        return {"preseeded": False, "reason": "local_formal_papers_unavailable"}
    if package_root.resolve() == formal_papers_root.resolve():
        return {"preseeded": False, "reason": "same_root"}

    manifest_path = package_root / "lake-manifest.json"
    lakefile_path = package_root / "lakefile.toml"
    needs_paperlib = False
    for cfg in (manifest_path, lakefile_path):
        if cfg.is_file() and "PaperLib" in cfg.read_text(encoding="utf-8", errors="replace"):
            needs_paperlib = True
            break
    if not needs_paperlib:
        return {"preseeded": False, "reason": "paperlib_not_required"}

    target_pkg = package_root / ".lake" / "packages" / "PaperLib"
    if (target_pkg / "lakefile.toml").is_file():
        return {"preseeded": True, "action": "already_present", "path": str(target_pkg)}

    target_pkg.parent.mkdir(parents=True, exist_ok=True)
    env = build_lean_process_env(elan_home=elan_home)
    rc, out = _run_subprocess_checked(
        ["git", "clone", "--no-hardlinks", "--depth", "1", formal_papers_root.resolve().as_uri(), str(target_pkg)],
        cwd=target_pkg.parent,
        env=env,
        timeout_sec=240,
    )
    return {
        "preseeded": rc == 0 and (target_pkg / "lakefile.toml").is_file(),
        "action": "cloned_local_paperlib" if rc == 0 else "preseed_failed",
        "path": str(target_pkg),
        "detail": out,
    }


def hydrate_formal_papers_cache(
    package_root: Path,
    formal_papers_root: Optional[Path] = None,
    repo_slug: str = "google-deepmind/formal-papers",
    elan_home: Optional[Path] = None,
    min_free_ram_gb: float = 1.5,
    unpack_deps: bool = False,
    timeout_sec: int = 600,
) -> Dict[str, Any]:
    """
    Hydrates prebuilt `.olean` caches strictly sequentially for low-RAM Windows/POSIX hosts.

    Bypasses `scripts/Cache.lean` (`bash` -> `scripts/fetch_lake_cache.sh`, which breaks on
    Windows Store `python3` stubs and defaults to 500 parallel curls + 16 Lake shards).
    """
    pkg_root = Path(package_root).resolve()
    hw = detect_live_hardware()
    if hw.free_ram_gb < min_free_ram_gb:
        return {
            "hydrated": False,
            "skipped_low_ram": True,
            "free_ram_gb": hw.free_ram_gb,
            "total_ram_gb": hw.total_ram_gb,
            "detail": (
                f"Skipped cache hydration because free RAM ({hw.free_ram_gb} GB) "
                f"< {min_free_ram_gb} GB safety threshold."
            ),
        }

    lean_info = get_lean_versions(elan_home=elan_home, cwd=pkg_root if pkg_root.is_dir() else None)
    if lean_info.get("wdac_blocked"):
        return {
            "hydrated": False,
            "wdac_blocked": True,
            "wdac_blocked_tools": list(lean_info.get("wdac_blocked_tools", [])),
            "skipped_missing_lean": False,
            "detail": "Skipped cache hydration: Lean/lake execution blocked by WDAC policy (0xC0E90002 / WinError 4551).",
            "lean_info": lean_info,
        }
    if not lean_info["installed"]:
        return {
            "hydrated": False,
            "wdac_blocked": False,
            "skipped_missing_lean": True,
            "detail": "Lean/lake executables unavailable for cache hydration.",
            "lean_info": lean_info,
        }

    lake_bin = lean_info["binaries"]["lake"] or "lake"
    env = build_lean_process_env(elan_home=elan_home)

    low_ram = (hw.total_ram_gb <= 16.0) or (hw.free_ram_gb < 6.0)
    parallel_downloads = 4 if low_ram else 16
    add_shards = 1 if low_ram else 4
    unpack_jobs = 1 if low_ram else 2

    steps: List[Dict[str, Any]] = []

    preseed = preseed_paperlib_dependency(pkg_root, formal_papers_root, elan_home=elan_home)
    if preseed.get("preseeded"):
        steps.append({"step": "preseed_paperlib", **preseed})

    def _wdac_abort_result(detail_msg: str) -> Dict[str, Any]:
        return {
            "hydrated": False,
            "wdac_blocked": True,
            "skipped_low_ram": False,
            "free_ram_gb": hw.free_ram_gb,
            "total_ram_gb": hw.total_ram_gb,
            "steps": steps,
            "detail": detail_msg,
        }

    try:
        rc_deps, out_deps = _run_subprocess_checked(
            [lake_bin, "resolve-deps"],
            cwd=pkg_root,
            env=env,
            timeout_sec=timeout_sec,
        )
    except OSError as exc:
        if is_wdac_blocked_exception(exc):
            steps.append({"step": "lake_resolve_deps", "exit_code": -2, "tail": str(exc)[:400]})
            return _wdac_abort_result(f"Cache hydration blocked by WDAC policy: {exc}")
        raise

    steps.append({"step": "lake_resolve_deps", "exit_code": rc_deps, "tail": out_deps[-400:]})
    if is_wdac_blocked_returncode(rc_deps):
        return _wdac_abort_result(
            f"Cache hydration blocked by WDAC policy (exit_code={rc_deps}) during lake resolve-deps."
        )

    manifest_file = pkg_root / "lake-manifest.json"
    manifest_text = manifest_file.read_text(encoding="utf-8", errors="replace") if manifest_file.is_file() else ""
    packages_dir = pkg_root / ".lake" / "packages"

    if '"mathlib"' in manifest_text or (packages_dir / "mathlib").is_dir():
        math_env = dict(env)
        math_env.setdefault("MATHLIB_CACHE_GET_URL", "https://cache.mathlib.org/mathlib4")
        try:
            rc_math, out_math = _run_subprocess_checked(
                [lake_bin, "exe", "mathlib/cache", "get"],
                cwd=pkg_root,
                env=math_env,
                timeout_sec=timeout_sec,
            )
        except OSError as exc:
            if is_wdac_blocked_exception(exc):
                steps.append({"step": "mathlib_cache_get", "exit_code": -2, "tail": str(exc)[:400]})
                return _wdac_abort_result(f"Cache hydration blocked by WDAC policy: {exc}")
            raise
        steps.append({"step": "mathlib_cache_get", "exit_code": rc_math, "tail": out_math[-400:]})
        if is_wdac_blocked_returncode(rc_math):
            return _wdac_abort_result(
                f"Cache hydration blocked by WDAC policy (exit_code={rc_math}) during mathlib cache get."
            )

    scripts_owner = formal_papers_root if formal_papers_root and (formal_papers_root / "scripts" / "lake_cache_fast_get.py").is_file() else pkg_root
    fast_get_script = scripts_owner / "scripts" / "lake_cache_fast_get.py"

    if fast_get_script.is_file():
        def _run_fast_layer(target_dir: Path, slug: str, base_url: str, no_unpack: bool) -> Optional[Dict[str, Any]]:
            cmd = [
                sys.executable,
                str(fast_get_script),
                str(target_dir),
                "--root",
                str(pkg_root),
                "--repo",
                slug,
                "--artifact-endpoint",
                f"{base_url}/artifacts",
                "--revision-endpoint",
                f"{base_url}/revisions",
                "--modules-endpoint",
                f"{base_url}/modules",
                "--parallel-downloads",
                str(parallel_downloads),
                "--add-shards",
                str(add_shards),
                "--unpack-jobs",
                str(unpack_jobs),
                "--lake-bin",
                lake_bin,
                "--json",
            ]
            if packages_dir.is_dir():
                cmd.extend(["--packages-root", str(packages_dir)])
            if no_unpack:
                cmd.append("--no-unpack")
            try:
                rc_fg, out_fg = _run_subprocess_checked(cmd, cwd=pkg_root, env=env, timeout_sec=timeout_sec)
            except OSError as exc:
                if is_wdac_blocked_exception(exc):
                    steps.append({"step": f"fast_get:{slug}", "target": str(target_dir), "exit_code": -2, "tail": str(exc)[:400]})
                    return _wdac_abort_result(f"Cache hydration blocked by WDAC policy: {exc}")
                raise
            steps.append(
                {
                    "step": f"fast_get:{slug}",
                    "target": str(target_dir),
                    "exit_code": rc_fg,
                    "tail": out_fg[-400:],
                }
            )
            if is_wdac_blocked_returncode(rc_fg):
                return _wdac_abort_result(
                    f"Cache hydration blocked by WDAC policy (exit_code={rc_fg}) during fast_get:{slug}."
                )
            return None

        tau_dir = packages_dir / "TauCeti"
        if tau_dir.is_dir():
            aborted = _run_fast_layer(tau_dir, "TauCetiProject/TauCeti", TAUCETI_CACHE_BASE, no_unpack=False)
            if aborted is not None:
                return aborted

        paperlib_dir = packages_dir / "PaperLib"
        if paperlib_dir.is_dir() and formal_papers_root != pkg_root:
            aborted = _run_fast_layer(
                paperlib_dir,
                "google-deepmind/formal-papers",
                FORMAL_PAPERS_GCS_BASE,
                no_unpack=not unpack_deps,
            )
            if aborted is not None:
                return aborted

        if repo_slug:
            aborted = _run_fast_layer(pkg_root, repo_slug, FORMAL_PAPERS_GCS_BASE, no_unpack=False)
            if aborted is not None:
                return aborted

    all_ok = rc_deps == 0 and all(int(s.get("exit_code", 0)) == 0 for s in steps if "exit_code" in s)
    return {
        "hydrated": all_ok,
        "wdac_blocked": False,
        "skipped_low_ram": False,
        "free_ram_gb": hw.free_ram_gb,
        "total_ram_gb": hw.total_ram_gb,
        "bounds": {
            "parallel_downloads": parallel_downloads,
            "add_shards": add_shards,
            "unpack_jobs": unpack_jobs,
        },
        "steps": steps,
    }
