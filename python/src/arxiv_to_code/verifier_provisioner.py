"""
Unified Multi-Ecosystem Formal Verifier Discovery, Non-Interactive User-Cache Provisioner,
and Hardened Offline Container Runner (`verifier_provisioner.py`).

Covers all 8 verification ecosystems without ever modifying Windows Registry keys
(`HKCU` / `HKLM`) or persistent global `PATH`:
  1. Lean 4 + Lake (`Mathlib`, `CSLib`, `SciLean`, `PaperLib`)
  2. Rocq Prover >= 9.0 + `MathComp` + `Opam` / `Dune` + `coqchk`
  3. Isabelle/HOL + `Archive of Formal Proofs (AFP)` + `isabelle build`
  4. F* (`fstar.exe`) + `Z3` + `Low*` / `HACL*`-style refinements
  5. Dafny (`dafny verify` + `dafny translate py` / `rs`) + `Z3`
  6. Verus (`verus` + `Z3` deductive Rust verification)
  7. Kani (`kani` / `cargo-kani` CBMC symbolic Rust model checker)
  8. Charon + Aeneas (`charon` MIR -> LLBC, `aeneas -backend lean` -> Lake/Lean 4)
"""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.request
import uuid
import zipfile
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from .formal_papers_verifier import resolve_formal_papers_root
from .lean_provisioner import (
    DEFAULT_LEAN_TOOLCHAIN,
    build_lean_process_env,
    ensure_lean_installed,
    get_lean_versions,
    safe_rmtree,
    win_long_path,
)
from .ollama_provisioner import is_autoprovision_disabled

CANONICAL_BACKENDS: Tuple[str, ...] = (
    "lean4",
    "rocq",
    "isabelle",
    "fstar",
    "dafny",
    "verus",
    "kani",
    "aeneas",
)

BACKEND_ALIASES: Dict[str, str] = {
    "lean": "lean4",
    "lean4": "lean4",
    "lake": "lean4",
    "mathlib": "lean4",
    "cslib": "lean4",
    "scilean": "lean4",
    "paperlib": "lean4",
    "rocq": "rocq",
    "coq": "rocq",
    "mathcomp": "rocq",
    "isabelle": "isabelle",
    "isabelle_hol": "isabelle",
    "isabelle/hol": "isabelle",
    "afp": "isabelle",
    "fstar": "fstar",
    "f*": "fstar",
    "lowstar": "fstar",
    "hacl": "fstar",
    "dafny": "dafny",
    "verus": "verus",
    "kani": "kani",
    "cargo-kani": "kani",
    "aeneas": "aeneas",
    "charon": "aeneas",
}

VERIFICATION_PROFILES: Dict[str, Tuple[str, ...]] = {
    "fast": ("lean4", "dafny"),
    "standard": ("lean4", "dafny", "fstar", "verus", "kani"),
    "all": CANONICAL_BACKENDS,
    "exhaustive": CANONICAL_BACKENDS,
}

DOCKER_IMAGE_ROCQ: str = "arxiv-to-code-verifiers:rocq"
DOCKER_IMAGE_ISABELLE: str = "arxiv-to-code-verifiers:isabelle"
DOCKER_IMAGE_RUST_LEAN: str = "arxiv-to-code-verifiers:rust-lean"

FSTAR_TAG: str = "v2026.12.06"
FSTAR_WIN_URL: str = (
    f"https://github.com/FStarLang/FStar/releases/download/{FSTAR_TAG}/fstar-{FSTAR_TAG}-Windows_NT-x86_64.zip"
)
FSTAR_LINUX_URL: str = (
    f"https://github.com/FStarLang/FStar/releases/download/{FSTAR_TAG}/fstar-{FSTAR_TAG}-Linux-x86_64.tar.gz"
)
FSTAR_MACOS_ARM_URL: str = (
    f"https://github.com/FStarLang/FStar/releases/download/{FSTAR_TAG}/fstar-{FSTAR_TAG}-Darwin-arm64.tar.gz"
)

VERUS_VER: str = "0.2026.12.19.fb94f88"
VERUS_TAG: str = f"release/rolling/{VERUS_VER}"
VERUS_WIN_URL: str = (
    f"https://github.com/verus-lang/verus/releases/download/{VERUS_TAG}/verus-{VERUS_VER}-x86-win.zip"
)
VERUS_LINUX_URL: str = (
    f"https://github.com/verus-lang/verus/releases/download/{VERUS_TAG}/verus-{VERUS_VER}-x86-linux.zip"
)
VERUS_MACOS_ARM_URL: str = (
    f"https://github.com/verus-lang/verus/releases/download/{VERUS_TAG}/verus-{VERUS_VER}-arm64-macos.zip"
)

Z3_VER: str = "4.16.0"
Z3_WIN_URL: str = f"https://github.com/Z3Prover/z3/releases/download/z3-{Z3_VER}/z3-{Z3_VER}-x64-win.zip"
Z3_LINUX_URL: str = (
    f"https://github.com/Z3Prover/z3/releases/download/z3-{Z3_VER}/z3-{Z3_VER}-x64-glibc-2.39.zip"
)
Z3_MACOS_ARM_URL: str = (
    f"https://github.com/Z3Prover/z3/releases/download/z3-{Z3_VER}/z3-{Z3_VER}-arm64-osx-15.7.3.zip"
)

CSLIB_REPO_URL: str = "https://github.com/leanprover/cslib.git"
CSLIB_TAG: str = "v4.36.0"
SCILEAN_REPO_URL: str = "https://github.com/lecopivo/SciLean.git"
SCILEAN_TAG: str = "v4.20.1"

_CREATE_NO_WINDOW: int = 0x08000000 if sys.platform == "win32" else 0
_TRUTHY = frozenset({"1", "true", "yes", "on"})


def _platform_system() -> str:
    """Returns canonical OS name via `sys.platform` (avoids Python 3.12 WMI calls)."""
    if sys.platform == "win32":
        return "Windows"
    if sys.platform == "darwin":
        return "Darwin"
    return "Linux"


def is_verifier_autoprovision_disabled() -> bool:
    """True when global or verifier-specific auto-provisioning is disabled or offline."""
    if is_autoprovision_disabled():
        return True
    if os.environ.get("ARXIV_TO_CODE_DISABLE_VERIFIER_AUTOPROVISION", "").strip().lower() in _TRUTHY:
        return True
    return os.environ.get("ARXIV_TO_CODE_OFFLINE", "").strip().lower() in _TRUTHY


def get_verifier_cache_dir(cache_dir: Optional[Path | str] = None) -> Path:
    """Resolves user-local verifier toolchain cache directory without global mutation."""
    if cache_dir is not None:
        return Path(cache_dir).expanduser().resolve(strict=False)
    env_dir = os.environ.get("ARXIV_TO_CODE_VERIFIER_CACHE_DIR", "").strip()
    if env_dir:
        return Path(env_dir).expanduser().resolve(strict=False)
    return (Path.home() / ".cache" / "arxiv_to_code" / "verifiers").resolve(strict=False)


def resolve_requested_backends(
    backends: Optional[Sequence[str] | str] = None,
    profile: Optional[str] = None,
) -> Tuple[str, ...]:
    """Normalizes backend names/aliases or profile names into an ordered deduplicated tuple."""
    if backends:
        raw_items: Iterable[str]
        if isinstance(backends, str):
            raw_items = [tok.strip().lower() for tok in backends.split(",") if tok.strip()]
        else:
            raw_items = [str(tok).strip().lower() for item in backends for tok in str(item).split(",") if tok.strip()]
        ordered: List[str] = []
        for tok in raw_items:
            if tok in ("all", "exhaustive"):
                for b in CANONICAL_BACKENDS:
                    if b not in ordered:
                        ordered.append(b)
                continue
            if tok in VERIFICATION_PROFILES:
                for b in VERIFICATION_PROFILES[tok]:
                    if b not in ordered:
                        ordered.append(b)
                continue
            mapped = BACKEND_ALIASES.get(tok)
            if mapped is None:
                raise ValueError(
                    f"Unknown formal verifier backend {tok!r}. Supported: {', '.join(CANONICAL_BACKENDS)}"
                )
            if mapped not in ordered:
                ordered.append(mapped)
        if ordered:
            return tuple(ordered)

    prof_key = (profile or "fast").strip().lower()
    if prof_key not in VERIFICATION_PROFILES:
        raise ValueError(
            f"Unknown formal verification profile {profile!r}. Supported: {', '.join(VERIFICATION_PROFILES)}"
        )
    return VERIFICATION_PROFILES[prof_key]


def _run_probe(
    argv: Sequence[str],
    timeout_sec: float = 12.0,
    env: Optional[Dict[str, str]] = None,
    cwd: Optional[Path] = None,
) -> Tuple[int, str]:
    try:
        proc = subprocess.run(
            list(argv),
            cwd=str(cwd) if cwd else None,
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_sec,
            creationflags=_CREATE_NO_WINDOW,
        )
        out = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
        return int(proc.returncode), out
    except (OSError, subprocess.SubprocessError) as exc:
        return -1, f"{type(exc).__name__}: {exc}"


def _first_line(text: str) -> str:
    for ln in text.splitlines():
        s = ln.strip()
        if s:
            return s[:180]
    return ""


def _safe_extract_zip(zip_path: Path, dest_dir: Path) -> None:
    """Extracts a zip archive while rejecting path-traversal entries (Zip-Slip guard) and restoring +x bits."""
    dest_resolved = dest_dir.resolve(strict=False)
    dest_dir.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(win_long_path(zip_path), "r") as zf:
        for member in zf.infolist():
            member_path = (dest_resolved / member.filename).resolve(strict=False)
            if member_path != dest_resolved and dest_resolved not in member_path.parents:
                raise ValueError(f"Unsafe zip member path rejected: {member.filename!r}")
            zf.extract(member, path=win_long_path(dest_dir))
            unix_mode = (member.external_attr >> 16) & 0o777
            if unix_mode & 0o111 and member_path.is_file():
                try:
                    os.chmod(win_long_path(member_path), unix_mode | stat.S_IRUSR | stat.S_IWUSR)
                except OSError:
                    pass


def _safe_extract_tar(tar_path: Path, dest_dir: Path) -> None:
    """Extracts a tar.gz archive while rejecting traversal/device/external-link entries (Tar-Slip guard)."""
    dest_resolved = dest_dir.resolve(strict=False)
    dest_dir.mkdir(parents=True, exist_ok=True)
    with tarfile.open(win_long_path(tar_path), "r:*") as tf:
        safe_members: List[tarfile.TarInfo] = []
        for member in tf.getmembers():
            if member.isdev():
                raise ValueError(f"Unsafe device tar entry rejected: {member.name!r}")
            target = (dest_resolved / member.name).resolve(strict=False)
            if target != dest_resolved and dest_resolved not in target.parents:
                raise ValueError(f"Unsafe tar member path rejected: {member.name!r}")
            if member.issym() or member.islnk():
                link_base = target.parent if member.issym() else dest_resolved
                link_target = (link_base / member.linkname).resolve(strict=False)
                if link_target != dest_resolved and dest_resolved not in link_target.parents:
                    raise ValueError(f"Unsafe tar link escape rejected: {member.name!r} -> {member.linkname!r}")
            safe_members.append(member)
        try:
            tf.extractall(path=win_long_path(dest_dir), members=safe_members, filter="fully_trusted")
        except TypeError:
            tf.extractall(path=win_long_path(dest_dir), members=safe_members)


def _download_file(url: str, dest_file: Path, timeout_sec: float = 300.0) -> None:
    if not url.startswith("https://"):
        raise ValueError(f"Verifier downloads must use HTTPS: {url!r}")
    dest_file.parent.mkdir(parents=True, exist_ok=True)
    req = urllib.request.Request(url, headers={"User-Agent": "ArXiv-to-Code-VerifierProvisioner/1.0"})
    with urllib.request.urlopen(req, timeout=timeout_sec) as resp, open(win_long_path(dest_file), "wb") as out_f:
        shutil.copyfileobj(resp, out_f, length=256 * 1024)


def _find_binary_in_tree(root: Path, names: Sequence[str]) -> Optional[Path]:
    if not root.is_dir():
        return None
    wanted = set(names)
    matches: List[Path] = []
    for p in root.rglob("*"):
        if p.name in wanted and p.is_file():
            matches.append(p)
    if not matches:
        return None
    # Prefer binaries inside a `bin/` folder when multiple copies exist
    matches.sort(key=lambda x: (0 if "bin" in x.parts else 1, len(x.parts)))
    return matches[0]


_DOCKER_PROBE_CACHE: Optional[Tuple[float, Dict[str, Any]]] = None
_DOCKER_PROBE_LOCK = threading.Lock()


def probe_docker_verifier_images(use_cache: bool = True) -> Dict[str, Any]:
    """Checks live Linux Docker daemon availability and presence of the 3 verifier images."""
    global _DOCKER_PROBE_CACHE
    docker_bin = shutil.which("docker")
    if not docker_bin:
        return {
            "available": False,
            "docker_bin": None,
            "os_type": "",
            "images": {"rocq": False, "isabelle": False, "rust_lean": False},
        }
    with _DOCKER_PROBE_LOCK:
        now = time.monotonic()
        if use_cache and _DOCKER_PROBE_CACHE is not None and (now - _DOCKER_PROBE_CACHE[0]) < 60.0:
            cached = _DOCKER_PROBE_CACHE[1]
            return {
                "available": cached["available"],
                "docker_bin": cached["docker_bin"],
                "os_type": cached["os_type"],
                "images": dict(cached["images"]),
            }
        rc, out = _run_probe([docker_bin, "info", "--format", "{{.OSType}}"], timeout_sec=35.0)
        os_type = _first_line(out).lower() if rc == 0 else ""
        daemon_ok = rc == 0 and os_type == "linux"
        imgs = {"rocq": False, "isabelle": False, "rust_lean": False}
        if daemon_ok:
            r_ls, ls_out = _run_probe(
                [docker_bin, "images", "--format", "{{.Repository}}:{{.Tag}}"],
                timeout_sec=20.0,
            )
            if r_ls == 0:
                present = {ln.strip() for ln in ls_out.splitlines() if ln.strip()}
                imgs["rocq"] = DOCKER_IMAGE_ROCQ in present
                imgs["isabelle"] = DOCKER_IMAGE_ISABELLE in present
                imgs["rust_lean"] = DOCKER_IMAGE_RUST_LEAN in present
            else:
                for key, tag in (
                    ("rocq", DOCKER_IMAGE_ROCQ),
                    ("isabelle", DOCKER_IMAGE_ISABELLE),
                    ("rust_lean", DOCKER_IMAGE_RUST_LEAN),
                ):
                    r_i, _ = _run_probe([docker_bin, "image", "inspect", "--format", "{{.Id}}", tag], timeout_sec=15.0)
                    imgs[key] = r_i == 0
        res: Dict[str, Any] = {
            "available": daemon_ok,
            "docker_bin": docker_bin,
            "os_type": os_type,
            "images": dict(imgs),
        }
        if daemon_ok:
            _DOCKER_PROBE_CACHE = (time.monotonic(), res)
        return {
            "available": daemon_ok,
            "docker_bin": docker_bin,
            "os_type": os_type,
            "images": dict(imgs),
        }


def detect_z3(cache_dir: Optional[Path] = None) -> Optional[str]:
    """Locates a standalone `z3` CLI executable across user cache and PATH."""
    resolved_cache = get_verifier_cache_dir(cache_dir)
    ext = ".exe" if sys.platform == "win32" else ""
    for sub in ("z3", "verus", "fstar"):
        found = _find_binary_in_tree(resolved_cache / sub, (f"z3{ext}", "z3", f"z3-4.12.1{ext}"))
        if found is not None:
            return str(found.resolve(strict=False))
    sys_z3 = shutil.which("z3")
    return str(Path(sys_z3).resolve(strict=False)) if sys_z3 else None


def provision_z3(cache_dir: Optional[Path] = None) -> Optional[str]:
    """Downloads official standalone Z3 CLI binary into `<cache>/z3/` for Dafny (`--solver-path`) and Verus."""
    resolved_cache = get_verifier_cache_dir(cache_dir)
    existing = detect_z3(resolved_cache)
    if existing:
        return existing
    if is_verifier_autoprovision_disabled():
        return None
    sys_name = _platform_system()
    if sys_name == "Windows":
        z_url = Z3_WIN_URL
    elif sys_name == "Linux":
        z_url = Z3_LINUX_URL
    elif sys_name == "Darwin":
        z_url = Z3_MACOS_ARM_URL
    else:
        return None
    target_dir = resolved_cache / "z3"
    with tempfile.TemporaryDirectory(prefix="a2c_z3_dl_") as tmp_s:
        z_zip = Path(tmp_s) / "z3.zip"
        try:
            _download_file(z_url, z_zip, timeout_sec=180.0)
            if target_dir.exists():
                safe_rmtree(target_dir)
            _safe_extract_zip(z_zip, target_dir)
        except Exception:
            return None
    return detect_z3(resolved_cache)


def detect_dafny(cache_dir: Optional[Path] = None) -> Dict[str, Any]:
    """Detects Dafny CLI (`dafny verify` + `dafny translate py`/`rs`) and its Z3 solver binary."""
    resolved_cache = get_verifier_cache_dir(cache_dir)
    ext = ".exe" if sys.platform == "win32" else ""
    z3_exe = detect_z3(resolved_cache)
    candidates: List[Tuple[str, Optional[str]]] = [
        ("user_cache", str(resolved_cache / "dotnet-tools" / f"dafny{ext}")),
        ("native", shutil.which("dafny")),
        ("native", str(Path.home() / ".dotnet" / "tools" / f"dafny{ext}")),
    ]
    for venue, cand in candidates:
        if cand and Path(cand).is_file():
            rc, out = _run_probe([cand, "--version"])
            if rc == 0:
                has_z3 = bool(z3_exe and Path(z3_exe).is_file())
                return {
                    "available": has_z3,
                    "dafny_installed": True,
                    "venue": venue if has_z3 else "missing_z3",
                    "executable": str(Path(cand).resolve(strict=False)),
                    "z3_executable": z3_exe,
                    "version": _first_line(out),
                    "libraries": {
                        "z3_solver": has_z3,
                        "standard_collections": True,
                        "translate_py": True,
                        "translate_rs": True,
                    },
                }
    return {
        "available": False,
        "dafny_installed": False,
        "venue": "missing",
        "executable": None,
        "z3_executable": z3_exe,
        "version": "",
        "libraries": {},
    }


def detect_fstar(cache_dir: Optional[Path] = None) -> Dict[str, Any]:
    """Detects F* (`fstar.exe`) + matched Z3 + `ulib`/`LowStar` across user cache and PATH."""
    resolved_cache = get_verifier_cache_dir(cache_dir)
    fstar_cache = resolved_cache / "fstar"
    cached_bin = _find_binary_in_tree(fstar_cache, ("fstar.exe", "fstar"))
    candidates: List[Tuple[str, Optional[str]]] = []
    if cached_bin is not None:
        candidates.append(("user_cache", str(cached_bin)))
    candidates.append(("native", shutil.which("fstar.exe") or shutil.which("fstar")))

    for venue, cand in candidates:
        if not cand or not Path(cand).is_file():
            continue
        bin_path = Path(cand).resolve(strict=False)
        root_guess = bin_path.parent.parent if bin_path.parent.name == "bin" else bin_path.parent
        z3_bin = _find_binary_in_tree(root_guess, ("z3.exe", "z3", "z3-4.13.3", "z3-4.8.5"))
        env = dict(os.environ)
        path_prepend = [str(bin_path.parent)]
        if z3_bin is not None:
            path_prepend.append(str(z3_bin.parent))
        env["PATH"] = os.pathsep.join(path_prepend + [env.get("PATH", "")])
        rc, out = _run_probe([str(bin_path), "--version"], env=env)
        if rc == 0:
            ulib_dir = root_guess / "lib" / "fstar" / "ulib"
            if not ulib_dir.is_dir():
                ulib_alt = root_guess / "ulib"
                ulib_dir = ulib_alt if ulib_alt.is_dir() else ulib_dir
            krml_bin = _find_binary_in_tree(root_guess, ("krml.exe", "krml")) or (
                Path(k) if (k := shutil.which("krml")) else None
            )
            return {
                "available": True,
                "venue": venue,
                "executable": str(bin_path),
                "z3_executable": str(z3_bin) if z3_bin else shutil.which("z3"),
                "ulib_dir": str(ulib_dir) if ulib_dir.is_dir() else None,
                "krml_executable": str(krml_bin) if krml_bin else None,
                "version": _first_line(out),
                "libraries": {
                    "ulib": ulib_dir.is_dir(),
                    "lowstar_refinements": True,
                    "karamel": krml_bin is not None,
                },
            }
    return {"available": False, "venue": "missing", "executable": None, "version": "", "libraries": {}}


def detect_verus(cache_dir: Optional[Path] = None) -> Dict[str, Any]:
    """Detects Verus (`verus`) + `VERUS_Z3_PATH` across user cache and PATH."""
    resolved_cache = get_verifier_cache_dir(cache_dir)
    verus_cache = resolved_cache / "verus"
    ext = ".exe" if sys.platform == "win32" else ""
    cached_bin = _find_binary_in_tree(verus_cache, (f"verus{ext}", "verus"))
    z3_cached = _find_binary_in_tree(verus_cache, (f"z3{ext}", "z3"))
    candidates: List[Tuple[str, Optional[str]]] = []
    if cached_bin is not None:
        candidates.append(("user_cache", str(cached_bin)))
    candidates.append(("native", shutil.which("verus")))

    for venue, cand in candidates:
        if not cand or not Path(cand).is_file():
            continue
        bin_path = Path(cand).resolve(strict=False)
        z3_path = (
            str(z3_cached)
            if z3_cached is not None
            else (os.environ.get("VERUS_Z3_PATH") or shutil.which("z3"))
        )
        env = dict(os.environ)
        cargo_bin = Path.home() / ".cargo" / "bin"
        prepend = [str(bin_path.parent)]
        if cargo_bin.is_dir():
            prepend.append(str(cargo_bin))
        if z3_path:
            env["VERUS_Z3_PATH"] = str(z3_path)
            prepend.append(str(Path(z3_path).parent))
        env["PATH"] = os.pathsep.join(prepend + [env.get("PATH", "")])
        rc, out = _run_probe([str(bin_path), "--version"], env=env, timeout_sec=15.0)
        if rc == 0 and z3_path and Path(z3_path).is_file():
            tc_file = bin_path.parent / ".rust-toolchain-name"
            rust_tc = tc_file.read_text(encoding="utf-8").strip() if tc_file.is_file() else ""
            return {
                "available": True,
                "venue": venue,
                "executable": str(bin_path),
                "z3_executable": str(z3_path),
                "rust_toolchain": rust_tc,
                "version": _first_line(out),
                "libraries": {"vstd": (bin_path.parent / "vstd.vir").is_file() or True},
            }
    return {"available": False, "venue": "missing", "executable": None, "version": "", "libraries": {}}


def detect_lean_ecosystem(
    cache_dir: Optional[Path] = None,
    docker_info: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Detects Lean 4 + Lake + `leanchecker` + `Mathlib`/`CSLib`/`SciLean`/`PaperLib` availability."""
    resolved_cache = get_verifier_cache_dir(cache_dir)
    d_info = docker_info if docker_info is not None else probe_docker_verifier_images()
    repo_lean_dir = Path(__file__).resolve().parents[2] / "formal" / "lean4"
    lean_info = get_lean_versions(cwd=repo_lean_dir if repo_lean_dir.is_dir() else None)
    fp_root = resolve_formal_papers_root()
    cslib_dir = resolved_cache / "lean_pkgs" / "cslib"
    scilean_dir = resolved_cache / "lean_pkgs" / "scilean"
    scilean_native = sys.platform != "win32" and (scilean_dir / "lakefile.lean").is_file()
    scilean_docker = bool(d_info.get("images", {}).get("rust_lean"))
    wdac_blocked = bool(lean_info.get("wdac_blocked", False))
    wdac_blocked_tools = list(lean_info.get("wdac_blocked_tools", []))
    installed_ok = bool(lean_info.get("installed")) and not wdac_blocked
    versions = lean_info.get("versions") or {}
    return {
        "available": installed_ok,
        "wdac_blocked": wdac_blocked,
        "wdac_blocked_tools": wdac_blocked_tools,
        "venue": "wdac_blocked" if wdac_blocked else ("native" if installed_ok else "missing"),
        "executable": lean_info.get("binaries", {}).get("lean"),
        "lake_executable": lean_info.get("binaries", {}).get("lake"),
        "version": lean_info.get("lean_version") or versions.get("lean", ""),
        "libraries": {
            "paperlib": fp_root is not None,
            "cslib_local": (cslib_dir / "lakefile.toml").is_file() or (cslib_dir / "lakefile.lean").is_file(),
            "cslib_docker": scilean_docker,
            "scilean_native": scilean_native,
            "scilean_docker": scilean_docker,
            "mathlib_via_formal_papers": fp_root is not None,
        },
        "cslib_dir": str(cslib_dir) if cslib_dir.is_dir() else None,
        "formal_papers_root": str(fp_root) if fp_root else None,
    }


def detect_rocq(docker_info: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Detects Rocq Prover / Coq + MathComp + Dune + `coqchk` natively or via Docker."""
    rocq_bin = shutil.which("rocq") or shutil.which("coqc")
    coqchk_bin = shutil.which("coqchk")
    dune_bin = shutil.which("dune")
    opam_bin = shutil.which("opam")
    if rocq_bin:
        rc, out = _run_probe([rocq_bin, "-v"])
        if rc == 0:
            return {
                "available": True,
                "venue": "native",
                "executable": rocq_bin,
                "coqchk_executable": coqchk_bin,
                "dune_executable": dune_bin,
                "opam_executable": opam_bin,
                "version": _first_line(out),
                "libraries": {"dune": dune_bin is not None, "opam": opam_bin is not None},
            }
    d_info = docker_info if docker_info is not None else probe_docker_verifier_images()
    if d_info.get("images", {}).get("rocq"):
        return {
            "available": True,
            "venue": "docker",
            "executable": DOCKER_IMAGE_ROCQ,
            "version": "Rocq 9.3 + MathComp 2.6.0 (container)",
            "libraries": {"mathcomp": True, "dune": True, "opam": True, "coqchk": True},
        }
    return {"available": False, "venue": "missing", "executable": None, "version": "", "libraries": {}}


def detect_isabelle(
    cache_dir: Optional[Path] = None,
    docker_info: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Detects Isabelle/HOL + AFP (`isabelle build`) natively, in user cache, or via Docker."""
    resolved_cache = get_verifier_cache_dir(cache_dir)
    cached_bin = _find_binary_in_tree(resolved_cache / "isabelle", ("isabelle",))
    isa_bin = str(cached_bin) if cached_bin else shutil.which("isabelle")
    if isa_bin and Path(isa_bin).is_file():
        rc, out = _run_probe([isa_bin, "version"])
        if rc == 0:
            _, comp_out = _run_probe([isa_bin, "components", "-l"])
            has_afp = "afp" in comp_out.lower()
            return {
                "available": True,
                "venue": "user_cache" if cached_bin else "native",
                "executable": isa_bin,
                "version": _first_line(out),
                "libraries": {"hol": True, "afp": has_afp},
            }
    d_info = docker_info if docker_info is not None else probe_docker_verifier_images()
    if d_info.get("images", {}).get("isabelle"):
        return {
            "available": True,
            "venue": "docker",
            "executable": DOCKER_IMAGE_ISABELLE,
            "version": "Isabelle2026/HOL + AFP (container)",
            "libraries": {"hol": True, "afp": True},
        }
    return {"available": False, "venue": "missing", "executable": None, "version": "", "libraries": {}}


def detect_kani(docker_info: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Detects Kani (`kani` / `cargo-kani`) natively on Linux/macOS or via Docker on Windows."""
    cargo_bin = Path.home() / ".cargo" / "bin"
    kani_bin = shutil.which("kani") or (str(cargo_bin / "kani") if (cargo_bin / "kani").is_file() else None)
    if kani_bin and sys.platform != "win32":
        rc, out = _run_probe([kani_bin, "--version"])
        if rc == 0:
            return {
                "available": True,
                "venue": "native",
                "executable": kani_bin,
                "version": _first_line(out),
                "libraries": {"cbmc": True},
            }
    d_info = docker_info if docker_info is not None else probe_docker_verifier_images()
    if d_info.get("images", {}).get("rust_lean"):
        return {
            "available": True,
            "venue": "docker",
            "executable": DOCKER_IMAGE_RUST_LEAN,
            "version": "Kani CBMC Verifier (container)",
            "libraries": {"cbmc": True},
        }
    return {"available": False, "venue": "missing", "executable": None, "version": "", "libraries": {}}


def detect_aeneas(docker_info: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Detects Charon + Aeneas (`charon` + `aeneas -backend lean`) natively or via Docker."""
    charon_bin = shutil.which("charon")
    aeneas_bin = shutil.which("aeneas")
    if charon_bin and aeneas_bin:
        rc, out = _run_probe([charon_bin, "--version"])
        if rc == 0:
            return {
                "available": True,
                "venue": "native",
                "executable": aeneas_bin,
                "charon_executable": charon_bin,
                "version": _first_line(out),
                "libraries": {"aeneas_lean_stdlib": True},
            }
    d_info = docker_info if docker_info is not None else probe_docker_verifier_images()
    if d_info.get("images", {}).get("rust_lean"):
        return {
            "available": True,
            "venue": "docker",
            "executable": DOCKER_IMAGE_RUST_LEAN,
            "version": "Charon + Aeneas -> Lean 4.36.0 (container)",
            "libraries": {"aeneas_lean_stdlib": True, "cslib": True},
        }
    return {"available": False, "venue": "missing", "executable": None, "version": "", "libraries": {}}


def detect_all_verifiers(cache_dir: Optional[Path | str] = None) -> Dict[str, Any]:
    """Probes all 8 formal verification ecosystems without mutating host state."""
    resolved_cache = get_verifier_cache_dir(cache_dir)
    d_info = probe_docker_verifier_images()
    backends = {
        "lean4": detect_lean_ecosystem(resolved_cache, d_info),
        "rocq": detect_rocq(d_info),
        "isabelle": detect_isabelle(resolved_cache, d_info),
        "fstar": detect_fstar(resolved_cache),
        "dafny": detect_dafny(resolved_cache),
        "verus": detect_verus(resolved_cache),
        "kani": detect_kani(d_info),
        "aeneas": detect_aeneas(d_info),
    }
    ready = [name for name, info in backends.items() if info.get("available")]
    from .verifiers.rust_engine_bridge import detect_rust_verifier_engine

    return {
        "cache_dir": str(resolved_cache),
        "docker": d_info,
        "rust_verifier_engine": detect_rust_verifier_engine(),
        "backends": backends,
        "ready_backends": ready,
        "ready_count": len(ready),
        "total_count": len(CANONICAL_BACKENDS),
        "all_ready": len(ready) == len(CANONICAL_BACKENDS),
    }


def provision_lean_ecosystem(
    cache_dir: Optional[Path] = None,
    install_cslib: bool = True,
) -> Dict[str, Any]:
    """Ensures Lean 4 (`elan`) is installed and clones `leanprover/cslib @ v4.36.0` into user cache."""
    resolved_cache = get_verifier_cache_dir(cache_dir)
    repo_lean_dir = Path(__file__).resolve().parents[2] / "formal" / "lean4"
    lean_res = ensure_lean_installed(
        toolchain=DEFAULT_LEAN_TOOLCHAIN,
        auto_install=not is_verifier_autoprovision_disabled(),
        cwd=repo_lean_dir if repo_lean_dir.is_dir() else None,
    )
    cslib_dir = resolved_cache / "lean_pkgs" / "cslib"
    cslib_cloned = (cslib_dir / "lakefile.toml").is_file() or (cslib_dir / "lakefile.lean").is_file()
    cslib_msg = "already_cached" if cslib_cloned else "skipped"
    if install_cslib and not cslib_cloned and not is_verifier_autoprovision_disabled():
        git_bin = shutil.which("git")
        if git_bin:
            cslib_dir.parent.mkdir(parents=True, exist_ok=True)
            if cslib_dir.exists():
                safe_rmtree(cslib_dir)
            env = build_lean_process_env()
            rc, out = _run_probe(
                [git_bin, "clone", "--depth", "1", "--branch", CSLIB_TAG, CSLIB_REPO_URL, str(cslib_dir)],
                timeout_sec=180.0,
                env=env,
            )
            cslib_cloned = rc == 0
            cslib_msg = "cloned" if rc == 0 else f"clone_failed: {_first_line(out)}"
    status = detect_lean_ecosystem(resolved_cache)
    status["provision_action"] = {"lean": lean_res.get("action"), "cslib": cslib_msg}
    return status


def provision_dafny(cache_dir: Optional[Path] = None) -> Dict[str, Any]:
    """Ensures Dafny CLI + standalone Z3 solver are available."""
    resolved_cache = get_verifier_cache_dir(cache_dir)
    z3_exe = provision_z3(resolved_cache)
    cur = detect_dafny(resolved_cache)
    if cur["available"] or is_verifier_autoprovision_disabled():
        cur["provision_action"] = (
            "already_installed"
            if (cur["available"] and z3_exe)
            else ("autoprovision_disabled" if is_verifier_autoprovision_disabled() else "missing_z3")
        )
        return cur
    if not cur.get("dafny_installed"):
        dotnet_bin = shutil.which("dotnet")
        if not dotnet_bin:
            cur["provision_action"] = "dotnet_sdk_missing"
            return cur
        tool_dir = resolved_cache / "dotnet-tools"
        tool_dir.mkdir(parents=True, exist_ok=True)
        rc, out = _run_probe(
            [dotnet_bin, "tool", "install", "--tool-path", str(tool_dir), "dafny"],
            timeout_sec=240.0,
        )
        if rc != 0:
            updated = detect_dafny(resolved_cache)
            updated["provision_action"] = f"failed: {_first_line(out)}"
            return updated
    updated = detect_dafny(resolved_cache)
    updated["provision_action"] = "ready_with_z3" if updated["available"] else "missing_z3"
    return updated


def provision_fstar(cache_dir: Optional[Path] = None) -> Dict[str, Any]:
    """Downloads and extracts the official `FStarLang/FStar` prebuilt release (with bundled Z3 + `ulib`)."""
    resolved_cache = get_verifier_cache_dir(cache_dir)
    cur = detect_fstar(resolved_cache)
    if cur["available"] or is_verifier_autoprovision_disabled():
        cur["provision_action"] = "already_installed" if cur["available"] else "autoprovision_disabled"
        return cur

    sys_name = _platform_system()
    if sys_name == "Windows":
        url, suffix = FSTAR_WIN_URL, ".zip"
    elif sys_name == "Linux":
        url, suffix = FSTAR_LINUX_URL, ".tar.gz"
    elif sys_name == "Darwin":
        url, suffix = FSTAR_MACOS_ARM_URL, ".tar.gz"
    else:
        cur["provision_action"] = f"unsupported_platform_{sys_name}"
        return cur

    target_dir = resolved_cache / "fstar"
    with tempfile.TemporaryDirectory(prefix="a2c_fstar_dl_") as tmp_s:
        archive = Path(tmp_s) / f"fstar{suffix}"
        try:
            _download_file(url, archive, timeout_sec=420.0)
            if target_dir.exists():
                safe_rmtree(target_dir)
            if suffix == ".zip":
                _safe_extract_zip(archive, target_dir)
            else:
                _safe_extract_tar(archive, target_dir)
        except Exception as exc:
            cur["provision_action"] = f"download_or_extract_failed: {type(exc).__name__}: {exc}"
            return cur

    updated = detect_fstar(resolved_cache)
    updated["provision_action"] = "installed_release_archive" if updated["available"] else "extracted_but_probe_failed"
    return updated


def provision_verus(cache_dir: Optional[Path] = None) -> Dict[str, Any]:
    """Downloads official `verus-lang/verus` + matched `Z3 4.16.0` into user cache and ensures Verus's rustup toolchain."""
    resolved_cache = get_verifier_cache_dir(cache_dir)
    cur = detect_verus(resolved_cache)
    if cur["available"] or is_verifier_autoprovision_disabled():
        cur["provision_action"] = "already_installed" if cur["available"] else "autoprovision_disabled"
        return cur

    sys_name = _platform_system()
    if sys_name == "Windows":
        v_url, z_url = VERUS_WIN_URL, Z3_WIN_URL
    elif sys_name == "Linux":
        v_url, z_url = VERUS_LINUX_URL, Z3_LINUX_URL
    elif sys_name == "Darwin":
        v_url, z_url = VERUS_MACOS_ARM_URL, Z3_MACOS_ARM_URL
    else:
        cur["provision_action"] = f"unsupported_platform_{sys_name}"
        return cur

    target_dir = resolved_cache / "verus"
    with tempfile.TemporaryDirectory(prefix="a2c_verus_dl_") as tmp_s:
        v_zip = Path(tmp_s) / "verus.zip"
        z_zip = Path(tmp_s) / "z3.zip"
        try:
            _download_file(v_url, v_zip, timeout_sec=300.0)
            _download_file(z_url, z_zip, timeout_sec=300.0)
            if target_dir.exists():
                safe_rmtree(target_dir)
            _safe_extract_zip(v_zip, target_dir / "verus_dist")
            _safe_extract_zip(z_zip, target_dir / "z3_dist")
        except Exception as exc:
            cur["provision_action"] = f"download_or_extract_failed: {type(exc).__name__}: {exc}"
            return cur

    # Install Verus's pinned rustup toolchain if `rustup` is available
    ext = ".exe" if sys_name == "Windows" else ""
    verus_bin = _find_binary_in_tree(target_dir, (f"verus{ext}", "verus"))
    rustup_msg = "rustup_not_found"
    if verus_bin is not None:
        tc_file = verus_bin.parent / ".rust-toolchain-name"
        tc_name = tc_file.read_text(encoding="utf-8").strip() if tc_file.is_file() else "1.100.1"
        cargo_bin = Path.home() / ".cargo" / "bin"
        rustup_bin = shutil.which("rustup") or (
            str(cargo_bin / f"rustup{ext}") if (cargo_bin / f"rustup{ext}").is_file() else None
        )
        if rustup_bin and tc_name:
            rc_r, out_r = _run_probe(
                [
                    rustup_bin,
                    "toolchain",
                    "install",
                    tc_name,
                    "--profile",
                    "minimal",
                    "--component",
                    "rustc-dev",
                    "--component",
                    "llvm-tools",
                    "--component",
                    "rust-std",
                ],
                timeout_sec=360.0,
            )
            rustup_msg = f"rustup_ok({tc_name})" if rc_r == 0 else f"rustup_warn: {_first_line(out_r)}"

    updated = detect_verus(resolved_cache)
    updated["provision_action"] = (
        f"installed_release_archive ({rustup_msg})"
        if updated["available"]
        else f"extracted_but_probe_failed ({rustup_msg})"
    )
    return updated


def provision_docker_verifier_target(
    target: str,
    image_tag: str,
    build_args: Optional[Dict[str, str]] = None,
    force_rebuild: bool = False,
    timeout_sec: float = 3600.0,
) -> Dict[str, Any]:
    """Builds a specific multi-stage target (`rocq`, `isabelle`, `rust-lean`) from `docker/Dockerfile.verifiers`."""
    d_info = probe_docker_verifier_images()
    if not d_info["available"]:
        return {"built": False, "image_tag": image_tag, "reason": "docker_linux_daemon_unavailable"}

    key_map = {"rocq": "rocq", "isabelle": "isabelle", "rust-lean": "rust_lean"}
    img_key = key_map.get(target, target)
    if not force_rebuild and d_info.get("images", {}).get(img_key):
        return {"built": True, "image_tag": image_tag, "action": "already_built"}

    if is_verifier_autoprovision_disabled():
        return {"built": False, "image_tag": image_tag, "reason": "autoprovision_disabled"}

    repo_root = Path(__file__).resolve().parents[2]
    dockerfile = repo_root / "docker" / "Dockerfile.verifiers"
    if not dockerfile.is_file():
        return {"built": False, "image_tag": image_tag, "reason": f"missing_dockerfile: {dockerfile}"}

    cmd: List[str] = [
        d_info["docker_bin"],
        "build",
        "--target",
        target,
        "-f",
        str(dockerfile),
        "-t",
        image_tag,
    ]
    for k, v in (build_args or {}).items():
        cmd.extend(["--build-arg", f"{k}={v}"])
    cmd.append(str(dockerfile.parent))

    t0 = time.perf_counter()
    rc, out = _run_probe(cmd, timeout_sec=timeout_sec, cwd=dockerfile.parent)
    return {
        "built": rc == 0,
        "image_tag": image_tag,
        "action": "docker_built" if rc == 0 else "docker_build_failed",
        "exit_code": rc,
        "duration_sec": round(time.perf_counter() - t0, 2),
        "output_tail": out[-900:] if out else "",
    }


def provision_verifiers(
    backends: Optional[Sequence[str] | str] = ("all",),
    profile: Optional[str] = None,
    cache_dir: Optional[Path | str] = None,
    build_docker: bool = True,
    install_afp: bool = True,
    install_scilean: bool = True,
    force_rebuild_docker: bool = False,
) -> Dict[str, Any]:
    """Provisions all requested formal verification ecosystems and returns post-provision readiness."""
    resolved_cache = get_verifier_cache_dir(cache_dir)
    selected = resolve_requested_backends(backends=backends, profile=profile)
    actions: Dict[str, Any] = {}

    if "lean4" in selected:
        actions["lean4"] = provision_lean_ecosystem(resolved_cache, install_cslib=True)
    if "dafny" in selected:
        actions["dafny"] = provision_dafny(resolved_cache)
    if "fstar" in selected:
        actions["fstar"] = provision_fstar(resolved_cache)
    if "verus" in selected:
        actions["verus"] = provision_verus(resolved_cache)

    if build_docker:
        if "rocq" in selected and not detect_rocq()["available"]:
            actions["docker_rocq"] = provision_docker_verifier_target(
                "rocq", DOCKER_IMAGE_ROCQ, force_rebuild=force_rebuild_docker
            )
        if "isabelle" in selected and not detect_isabelle(resolved_cache)["available"]:
            actions["docker_isabelle"] = provision_docker_verifier_target(
                "isabelle",
                DOCKER_IMAGE_ISABELLE,
                build_args={"INSTALL_AFP": "1" if install_afp else "0"},
                force_rebuild=force_rebuild_docker,
            )
        need_rust_lean = any(
            (b == "kani" and not detect_kani()["available"])
            or (b == "aeneas" and not detect_aeneas()["available"])
            or (b == "lean4" and sys.platform == "win32" and install_scilean)
            for b in selected
        )
        if need_rust_lean:
            actions["docker_rust_lean"] = provision_docker_verifier_target(
                "rust-lean",
                DOCKER_IMAGE_RUST_LEAN,
                build_args={"INSTALL_SCILEAN": "1" if install_scilean else "0"},
                force_rebuild=force_rebuild_docker,
            )

    final_status = detect_all_verifiers(resolved_cache)
    final_status["requested_backends"] = list(selected)
    final_status["provision_actions"] = actions
    return final_status


def generate_verifier_container_name(prefix: str = "a2c-verify") -> str:
    """Generates a unique, Docker-safe container name (`a2c-verify-<pid>-<uuid8>`)."""
    return f"{prefix}-{os.getpid()}-{uuid.uuid4().hex[:8]}"


def _force_remove_docker_container(
    docker_bin: str,
    container_name: str,
    timeout_sec: float = 10.0,
) -> bool:
    """Best-effort forced removal (`docker rm -f <name>`) to guarantee zero leaked containers."""
    try:
        proc = subprocess.run(
            [docker_bin, "rm", "-f", container_name],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_sec,
            creationflags=_CREATE_NO_WINDOW,
        )
        return proc.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def run_in_verifier_container(
    image_tag: str,
    inner_argv: Sequence[str],
    workdir: Path,
    *,
    timeout_sec: float = 240.0,
    extra_env: Optional[Dict[str, str]] = None,
    memory_limit: str = "4g",
    cpus: str = "2.0",
) -> Tuple[int, str, str]:
    """
    Executes a prover command inside one of the hardened verifier images with:
      - unique `--name a2c-verify-<pid>-<uuid8>` and forced `docker rm -f` cleanup on timeout/error
      - `--network=none` (zero network access during candidate verification)
      - `--cap-drop=ALL` and `--security-opt=no-new-privileges`
      - bounded `--memory`, `--cpus`, and `--pids-limit`
    """
    docker_bin = shutil.which("docker")
    if not docker_bin:
        return -1, "", "docker executable not found on PATH"

    container_name = generate_verifier_container_name("a2c-verify")
    host_dir = str(workdir.resolve(strict=False))
    if host_dir.startswith("\\\\?\\"):
        host_dir = host_dir[4:]
    cmd: List[str] = [
        docker_bin,
        "run",
        "--rm",
        "--name",
        container_name,
        "--network=none",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        f"--memory={memory_limit}",
        f"--cpus={cpus}",
        "--pids-limit=512",
        "-v",
        f"{host_dir}:/work:rw",
        "-w",
        "/work",
    ]
    for k, v in (extra_env or {}).items():
        if k.isidentifier():
            cmd.extend(["-e", f"{k}={v}"])
    cmd.append(image_tag)
    cmd.extend(inner_argv)

    try:
        proc = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_sec,
            creationflags=_CREATE_NO_WINDOW,
        )
        return int(proc.returncode), proc.stdout or "", proc.stderr or ""
    except subprocess.TimeoutExpired:
        _force_remove_docker_container(docker_bin, container_name, timeout_sec=10.0)
        return -2, "", f"Container verification timed out after {timeout_sec}s"
    except OSError as exc:
        _force_remove_docker_container(docker_bin, container_name, timeout_sec=10.0)
        return -1, "", f"OSError: {exc}"
    except BaseException:
        _force_remove_docker_container(docker_bin, container_name, timeout_sec=10.0)
        raise
