"""
Isolated Subprocess Execution Runner (`sandbox_runner.py`).

Provides a single timeout-bounded, secret-scrubbed subprocess execution boundary
for evaluating generated and mutated Python modules without in-process `exec()`,
shared `sys.modules` pollution, or cross-thread `tracemalloc` races.

Security note:
    A plain subprocess still shares the host filesystem and network stack.
    AST filtering in `llm_verifier.py` plus scrubbed environment variables are
    defense-in-depth, NOT a full OS security sandbox. Untrusted LLM-generated
    candidates should run inside an OS-level container (`container_runner`, e.g.
    Docker or Linux `bwrap`) or require explicit opt-in via
    `allow_unsandboxed=True` / `ARXIV_TO_CODE_ALLOW_UNSANDBOXED_EXEC=1`.
"""

from __future__ import annotations

import json
import math
import os
import platform
import re
import secrets
import shlex
import subprocess
import sys
import tempfile
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

_WIN_CREATE_NO_WINDOW: int = 0x08000000 if platform.system() == "Windows" else 0

SCRUBBED_ENV_ALLOWLIST: Tuple[str, ...] = (
    "PATH",
    "PATHEXT",
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "TEMP",
    "TMP",
    "TMPDIR",
    "LOCALAPPDATA",
    "USERPROFILE",
    "HOME",
    "LANG",
    "LC_ALL",
    "PYTHONPATH",
    "PYTHONHOME",
    "VIRTUAL_ENV",
    "CONDA_PREFIX",
)

_TRUTHY = frozenset({"1", "true", "yes", "on"})
CONTAINER_RUNNER_ENV_VAR: str = "ARXIV_TO_CODE_CONTAINER_RUNNER"
DEFAULT_DOCKER_SANDBOX_IMAGE: str = "python:3.12-slim"
_OCI_RUNNERS = frozenset({"docker", "podman", "nerdctl"})
_SAFE_DOCKER_TOKEN_RE = re.compile(r"\A[A-Za-z0-9._:/@+-]+\Z")
_SAFE_ENV_NAME_RE = re.compile(r"\A[A-Za-z_][A-Za-z0-9_]*\Z")
_DOCKER_CLI_ENV_KEYS: Tuple[str, ...] = (
    "DOCKER_HOST",
    "DOCKER_CONTEXT",
    "DOCKER_CONFIG",
    "DOCKER_TLS_VERIFY",
    "DOCKER_CERT_PATH",
)


def _validate_docker_token(name: str, value: str, *, allow_colon: bool = True) -> str:
    raw = str(value or "")
    if any(ord(ch) < 32 or ch == "\x7f" for ch in raw):
        raise ValueError(f"Invalid control character in Docker sandbox option {name!r}: {value!r}")
    clean = raw.strip()
    if not clean or clean.startswith("-") or not _SAFE_DOCKER_TOKEN_RE.match(clean):
        raise ValueError(f"Invalid Docker sandbox option {name!r}: {value!r}")
    if not allow_colon and ":" in clean:
        raise ValueError(f"Invalid Docker sandbox option {name!r} (colon not allowed): {value!r}")
    return clean


def build_docker_container_runner(
    image: str = DEFAULT_DOCKER_SANDBOX_IMAGE,
    *,
    memory: str = "256m",
    pids_limit: int = 64,
    cpus: Optional[str] = "1.0",
    mount_target: str = "/work",
    read_only_root: bool = True,
    read_only_workdir: bool = False,
    tmpfs_size: str = "64m",
    user: Optional[str] = None,
) -> str:
    """Builds a hardened `docker run` template for `ARXIV_TO_CODE_CONTAINER_RUNNER`.

    Enforces `--network=none`, `--read-only` rootfs (with bounded `noexec,nosuid` `/tmp`),
    `--cap-drop=ALL`, `--security-opt=no-new-privileges`, memory/PID/CPU limits, and mounts
    only the isolated `{workdir}` at `mount_target`.
    """
    img = _validate_docker_token("image", image)
    mem = _validate_docker_token("memory", memory, allow_colon=False)
    target = _validate_docker_token("mount_target", mount_target, allow_colon=False)
    if not target.startswith("/") or ".." in target.split("/"):
        raise ValueError(f"mount_target must be a normalized absolute POSIX path: {target!r}")
    if isinstance(pids_limit, bool):
        raise ValueError(f"pids_limit must be an integer, not bool: {pids_limit!r}")
    pids = int(pids_limit)
    if pids < 1:
        raise ValueError(f"pids_limit must be >= 1: {pids_limit!r}")

    parts: List[str] = [
        "docker",
        "run",
        "--rm",
        "--network=none",
    ]
    if read_only_root:
        tsize = _validate_docker_token("tmpfs_size", tmpfs_size, allow_colon=False)
        parts.extend(["--read-only", "--tmpfs", f"/tmp:rw,noexec,nosuid,size={tsize}"])
    parts.extend(
        [
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            f"--memory={mem}",
            f"--pids-limit={pids}",
        ]
    )
    if cpus is not None and str(cpus).strip():
        parts.append(f"--cpus={_validate_docker_token('cpus', cpus, allow_colon=False)}")
    if user is not None and str(user).strip():
        parts.extend(["--user", _validate_docker_token("user", user)])
    mode = "ro" if read_only_workdir else "rw"
    parts.extend(
        [
            "-e",
            "PYTHONDONTWRITEBYTECODE=1",
            "-e",
            "PYTHONIOENCODING=utf-8",
            "-v",
            f'"{{workdir}}:{target}:{mode}"',
            "-w",
            target,
            img,
        ]
    )
    return " ".join(parts)


DEFAULT_DOCKER_CONTAINER_RUNNER: str = build_docker_container_runner()


def check_docker_available(timeout_sec: float = 5.0, docker_bin: str = "docker") -> Tuple[bool, str]:
    """Checks whether the Docker daemon is reachable without raising or hanging."""
    try:
        proc = subprocess.run(
            [docker_bin, "info", "--format", "{{.ServerVersion}}"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=max(0.5, float(timeout_sec)),
            creationflags=_WIN_CREATE_NO_WINDOW,
        )
        if proc.returncode == 0 and (proc.stdout or "").strip():
            return True, (proc.stdout or "").strip().splitlines()[0].strip()
        detail = ((proc.stderr or "") or (proc.stdout or "")).strip()
        return False, detail[:240] or f"exit_code={proc.returncode}"
    except Exception as exc:
        return False, f"{type(exc).__name__}: {exc}"


def _split_container_runner_tokens(raw: str) -> List[str]:
    """Splits a container runner command string into argv tokens.

    On Windows, preserves backslashes in paths while supporting paired single/double quotes
    (including mid-token quotes such as `-e FOO="bar baz"`). Raises `ValueError` on unclosed quotes.
    """
    text = str(raw or "").strip()
    if not text:
        return []
    if os.name != "nt":
        return [tok for tok in shlex.split(text, posix=True) if tok]

    tokens: List[str] = []
    buf: List[str] = []
    quote: Optional[str] = None
    in_token = False
    for ch in text:
        if quote is not None:
            if ch == quote:
                quote = None
            else:
                buf.append(ch)
        elif ch in ('"', "'"):
            quote = ch
            in_token = True
        elif ch.isspace():
            if in_token:
                tok = "".join(buf)
                if tok:
                    tokens.append(tok)
                buf.clear()
                in_token = False
        else:
            buf.append(ch)
            in_token = True
    if quote is not None:
        raise ValueError("No closing quotation in container_runner")
    if in_token:
        tok = "".join(buf)
        if tok:
            tokens.append(tok)
    return tokens


def resolve_container_runner(container_runner: Optional[str] = None) -> Optional[str]:
    """Resolves the active container runner from explicit arg or `ARXIV_TO_CODE_CONTAINER_RUNNER`.

    Pass `container_runner=""` to explicitly bypass the environment variable for a single call.
    Returns `None` when empty or containing only whitespace/empty quotes.
    Raises `ValueError` when the configured command string has unbalanced quotes.
    """
    raw = container_runner if container_runner is not None else os.environ.get(CONTAINER_RUNNER_ENV_VAR, "")
    clean = str(raw).strip()
    if not clean:
        return None
    if not _split_container_runner_tokens(clean):
        return None
    return clean


def build_scrubbed_subprocess_env(extra: Optional[Mapping[str, str]] = None) -> Dict[str, str]:
    """Builds a minimal subprocess environment stripped of host secrets and API tokens."""
    env: Dict[str, str] = {}
    for key in SCRUBBED_ENV_ALLOWLIST:
        val = os.environ.get(key)
        if val is not None:
            env[key] = val
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    if extra:
        for k, v in extra.items():
            env[str(k)] = str(v)
    return env


def is_unsandboxed_exec_allowed(
    allow_unsandboxed: bool = False,
    container_runner: Optional[str] = None,
) -> bool:
    """Returns True when either a container runner is configured or opt-in is granted."""
    try:
        if resolve_container_runner(container_runner) is not None:
            return True
    except ValueError:
        pass
    if allow_unsandboxed:
        return True
    env_flag = os.environ.get("ARXIV_TO_CODE_ALLOW_UNSANDBOXED_EXEC", "").strip().lower()
    return env_flag in _TRUTHY


def ensure_exec_allowed(
    *,
    untrusted_llm: bool = False,
    allow_unsandboxed: bool = False,
    container_runner: Optional[str] = None,
    operation: str = "candidate execution",
) -> None:
    """Raises PermissionError when untrusted LLM code execution lacks opt-in or containerization."""
    if not untrusted_llm:
        return
    if is_unsandboxed_exec_allowed(
        allow_unsandboxed=allow_unsandboxed,
        container_runner=container_runner,
    ):
        return
    raise PermissionError(
        f"Refusing to execute untrusted LLM-generated code for {operation} without OS-level "
        "container isolation. Pass --allow-unsandboxed-exec (or set "
        "ARXIV_TO_CODE_ALLOW_UNSANDBOXED_EXEC=1) to acknowledge subprocess-only execution, "
        "or configure a container_runner."
    )


@dataclass
class SandboxRunResult:
    """Outcome of a single isolated subprocess run."""

    ok: bool
    exit_code: int
    timed_out: bool
    stdout: str
    stderr: str
    wall_time_ms: float
    payload: Optional[Dict[str, Any]] = None
    error: Optional[str] = None
    warnings: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _validate_rel_path(rel_path: str) -> Path:
    p = Path(rel_path)
    if p.is_absolute() or p.drive or ".." in p.parts:
        raise ValueError(f"Invalid relative sandbox file path: {rel_path!r}")
    return p


def _is_oci_runner_executable(token: str) -> bool:
    base = Path(str(token).replace("\\", "/")).name.lower()
    if base.endswith(".exe"):
        base = base[:-4]
    return base in _OCI_RUNNERS


_OCI_GLOBAL_VALUE_FLAGS = frozenset(
    {
        "-H",
        "--host",
        "-c",
        "--context",
        "--config",
        "-l",
        "--log-level",
        "--tlscacert",
        "--tlscert",
        "--tlskey",
        "--address",
        "--namespace",
        "-n",
        "--connection",
        "--url",
        "--identity",
    }
)


def _find_oci_run_subcommand(tokens: Sequence[str]) -> Optional[int]:
    """Returns index of the OCI `run` subcommand skipping leading global CLI flags."""
    idx = 1
    while idx < len(tokens):
        tok = tokens[idx]
        if tok == "run":
            return idx
        if tok.startswith("-"):
            if tok in _OCI_GLOBAL_VALUE_FLAGS and "=" not in tok:
                idx += 2
                continue
            idx += 1
            continue
        return None
    return None


def extract_oci_workdir(runner: str, default: str = "/work") -> str:
    """Extracts the configured `-w` / `--workdir` absolute POSIX path from an OCI runner string."""
    tokens = _split_container_runner_tokens(runner)
    for idx, tok in enumerate(tokens):
        if tok in ("-w", "--workdir") and idx + 1 < len(tokens):
            val = tokens[idx + 1].strip().rstrip("/")
            if val.startswith("/"):
                return val or default
        elif tok.startswith("--workdir="):
            val = tok.split("=", 1)[1].strip().rstrip("/")
            if val.startswith("/"):
                return val or default
    return default


def _validate_container_env(container_env: Optional[Mapping[str, str]]) -> List[str]:
    """Validates container environment entries and returns OCI `-e KEY=VAL` argv tokens."""
    if not container_env:
        return []
    flags: List[str] = []
    for raw_k, raw_v in container_env.items():
        key = str(raw_k)
        if not _SAFE_ENV_NAME_RE.match(key):
            raise ValueError(f"Invalid container_env variable name: {raw_k!r}")
        val = str(raw_v)
        if any(ch in val for ch in ("\x00", "\n", "\r")):
            raise ValueError(f"Invalid control character in container_env value for {key!r}")
        flags.extend(["-e", f"{key}={val}"])
    return flags


def _validate_extra_ro_mounts(extra_ro_mounts: Optional[Mapping[str, str]]) -> List[str]:
    """Validates `host_dir -> container_dir` read-only mounts and returns OCI `-v` argv tokens.

    Rejects `:`, `..`, leading `-`, and control characters (permitting a single leading
    Windows drive prefix `X:/` or `X:\\` on host paths when running on Windows).
    """
    if not extra_ro_mounts:
        return []
    flags: List[str] = []
    seen_targets: set[str] = set()
    for raw_host, raw_container in extra_ro_mounts.items():
        h_orig = str(raw_host or "")
        c_orig = str(raw_container or "")
        if any(ord(ch) < 32 or ch == "\x7f" for ch in h_orig) or any(ord(ch) < 32 or ch == "\x7f" for ch in c_orig):
            raise ValueError("Invalid control character in extra_ro_mounts entry")
        h_raw = h_orig.strip()
        c_raw = c_orig.strip()
        if not h_raw or not c_raw:
            raise ValueError(f"Invalid empty extra_ro_mounts entry: {raw_host!r} -> {raw_container!r}")
        if h_raw.startswith("-") or c_raw.startswith("-"):
            raise ValueError(f"Mount path must not start with '-': {raw_host!r} -> {raw_container!r}")
        if os.name == "nt" and h_raw.startswith(("\\\\", "//")):
            raise ValueError(f"Host mount path must not be a UNC/device path: {raw_host!r}")
        h_parts = re.split(r"[/\\]", h_raw)
        if ".." in h_parts or ".." in Path(h_raw).parts:
            raise ValueError(f"Host mount path must not contain '..': {raw_host!r}")
        h_check = h_raw
        if os.name == "nt" and len(h_check) >= 3 and h_check[0].isalpha() and h_check[1] == ":" and h_check[2] in ("\\", "/"):
            h_check = h_check[2:]
        if ":" in h_check:
            raise ValueError(f"Host mount path must not contain ':': {raw_host!r}")
        h_resolved = str(Path(h_raw).resolve(strict=False))
        h_res_check = h_resolved[2:] if (os.name == "nt" and len(h_resolved) >= 3 and h_resolved[1] == ":") else h_resolved
        if ":" in h_res_check:
            raise ValueError(f"Resolved host mount path must not contain ':': {h_resolved!r}")
        h_str = h_resolved.replace("\\", "/") if os.name == "nt" else h_resolved

        if ":" in c_raw or "\\" in c_raw:
            raise ValueError(f"Container mount target must not contain ':' or '\\\\': {raw_container!r}")
        c_clean = _validate_docker_token("extra_ro_mount_target", c_raw, allow_colon=False)
        c_parts = c_clean.split("/")
        if not c_clean.startswith("/") or ".." in c_parts:
            raise ValueError(f"Container mount target must be a normalized absolute POSIX path: {raw_container!r}")
        c_norm = "/" + "/".join(p for p in c_parts if p and p != ".")
        if c_norm == "/":
            raise ValueError("Container mount target must not be '/'")
        if c_norm in seen_targets:
            raise ValueError(f"Duplicate container mount target: {c_norm!r}")
        seen_targets.add(c_norm)
        flags.extend(["-v", f"{h_str}:{c_norm}:ro"])
    return flags


def _build_container_invocation(
    cmd: Sequence[str],
    workdir: Path,
    container_runner: Optional[str],
    *,
    container_name: Optional[str] = None,
    container_python: str = "python3",
    container_env: Optional[Mapping[str, str]] = None,
    extra_ro_mounts: Optional[Mapping[str, str]] = None,
) -> Tuple[List[str], Optional[str], Optional[str], bool]:
    """Expands `container_runner` placeholders and adapts host Python/paths for OCI containers.

    Returns `(argv, oci_binary_or_None, injected_container_name_or_None, is_oci)`.
    """
    env_flags = _validate_container_env(container_env)
    mount_flags = _validate_extra_ro_mounts(extra_ro_mounts)
    if not container_runner or not container_runner.strip():
        return list(cmd), None, None, False
    tokens = _split_container_runner_tokens(container_runner)
    if not tokens:
        raise ValueError("container_runner produced no executable tokens")

    is_oci = _is_oci_runner_executable(tokens[0])
    wd_resolved = workdir.resolve()
    wd_posix = str(wd_resolved).replace("\\", "/")
    wd_str = wd_posix if (os.name == "nt" and is_oci) else str(wd_resolved)
    expanded = [tok.replace("{workdir_posix}", wd_posix).replace("{workdir}", wd_str) for tok in tokens]

    active_name: Optional[str] = None
    oci_bin: Optional[str] = None
    if is_oci:
        oci_bin = expanded[0]
        run_idx = _find_oci_run_subcommand(expanded)
        injected: List[str] = []
        if (
            container_name
            and run_idx is not None
            and "--name" not in expanded[run_idx + 1 :]
            and not any(t.startswith("--name=") for t in expanded[run_idx + 1 :])
        ):
            injected.extend(["--name", container_name])
            active_name = container_name
        if env_flags or mount_flags:
            if run_idx is None:
                raise ValueError("Cannot inject container_env/extra_ro_mounts without an OCI 'run' subcommand")
            injected.extend(mount_flags)
            injected.extend(env_flags)
        if injected and run_idx is not None:
            expanded = [*expanded[: run_idx + 1], *injected, *expanded[run_idx + 1 :]]
    elif mount_flags or env_flags:
        raise ValueError("container_env and extra_ro_mounts are only supported for OCI container runners (docker/podman/nerdctl)")

    inner_cmd = [str(c) for c in cmd]
    if is_oci and inner_cmd:
        if os.path.normcase(inner_cmd[0]) == os.path.normcase(sys.executable):
            inner_cmd[0] = container_python
        for idx in range(1, len(inner_cmd)):
            arg = inner_cmd[idx]
            try:
                p = Path(arg)
                if p.is_absolute():
                    p_res = p.resolve(strict=False)
                    if p_res.is_relative_to(wd_resolved):
                        inner_cmd[idx] = p_res.relative_to(wd_resolved).as_posix()
            except OSError:
                continue

    return [*expanded, *inner_cmd], oci_bin, active_name, is_oci


def _wrap_command_with_container(
    cmd: Sequence[str],
    workdir: Path,
    container_runner: Optional[str],
    *,
    container_python: str = "python3",
    container_env: Optional[Mapping[str, str]] = None,
    extra_ro_mounts: Optional[Mapping[str, str]] = None,
) -> List[str]:
    argv, _, _, _ = _build_container_invocation(
        cmd,
        workdir,
        container_runner,
        container_name=None,
        container_python=container_python,
        container_env=container_env,
        extra_ro_mounts=extra_ro_mounts,
    )
    return argv


def run_python_script_isolated(
    script_code: str,
    args: Sequence[str] = (),
    *,
    files: Optional[Mapping[str, str]] = None,
    timeout_sec: float = 15.0,
    extra_env: Optional[Mapping[str, str]] = None,
    container_runner: Optional[str] = None,
    container_python: str = "python3",
    container_env: Optional[Mapping[str, str]] = None,
    extra_ro_mounts: Optional[Mapping[str, str]] = None,
    parse_last_json_line: bool = True,
    result_file_rel: Optional[str] = None,
) -> SandboxRunResult:
    """Writes `script_code` and auxiliary `files` to a fresh temp dir and executes with timeout.

    When `container_runner` is `None`, reads `ARXIV_TO_CODE_CONTAINER_RUNNER` from the
    environment so callers gated by `ensure_exec_allowed()` never silently fall back to
    unsandboxed host execution. Pass `container_runner=""` to explicitly bypass the env var.
    """
    t0 = time.perf_counter()
    token = secrets.token_hex(6)
    effective_runner = resolve_container_runner(container_runner)
    with tempfile.TemporaryDirectory(prefix=f"arxiv_sbx_{token}_") as tmpdir:
        tmp_root = Path(tmpdir)
        tmp_root_resolved = tmp_root.resolve()
        if files:
            for rel, content in files.items():
                rel_p = _validate_rel_path(rel)
                dest = (tmp_root / rel_p).resolve(strict=False)
                if not dest.is_relative_to(tmp_root_resolved):
                    raise ValueError(f"Sandbox file path escapes temp root: {rel!r}")
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_text(content, encoding="utf-8")

        runner_file = tmp_root / f"_runner_{token}.py"
        runner_file.write_text(script_code, encoding="utf-8")

        script_arg = runner_file.name if effective_runner is not None else str(runner_file)
        base_cmd = [sys.executable, script_arg, *[str(a) for a in args]]
        cmd, oci_bin, active_container_name, is_oci = _build_container_invocation(
            base_cmd,
            tmp_root,
            effective_runner,
            container_name=f"arxiv-sbx-{token}",
            container_python=container_python,
            container_env=container_env,
            extra_ro_mounts=extra_ro_mounts,
        )
        env = build_scrubbed_subprocess_env(extra_env)
        if is_oci:
            # Allow the host Docker/Podman CLI to reach a custom daemon/context; OCI runtimes
            # do not forward host environment variables into the container without `-e`.
            for key in _DOCKER_CLI_ENV_KEYS:
                val = os.environ.get(key)
                if val is not None:
                    env[key] = val

        try:
            proc = subprocess.run(
                cmd,
                cwd=str(tmp_root),
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=max(0.5, float(timeout_sec)),
                creationflags=_WIN_CREATE_NO_WINDOW,
            )
        except subprocess.TimeoutExpired as exc:
            if oci_bin and active_container_name:
                try:
                    run_idx = _find_oci_run_subcommand(cmd)
                    oci_prefix = list(cmd[:run_idx]) if run_idx is not None else [oci_bin]
                    subprocess.run(
                        [*oci_prefix, "rm", "-f", active_container_name],
                        env=env,
                        capture_output=True,
                        timeout=10.0,
                        creationflags=_WIN_CREATE_NO_WINDOW,
                    )
                except Exception:
                    pass
            wall_ms = round((time.perf_counter() - t0) * 1000.0, 3)
            out_s = exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
            err_s = exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
            return SandboxRunResult(
                ok=False,
                exit_code=-9,
                timed_out=True,
                stdout=out_s,
                stderr=err_s,
                wall_time_ms=wall_ms,
                payload=None,
                error=f"TimeoutExpired after {timeout_sec}s",
            )
        except Exception as exc:
            wall_ms = round((time.perf_counter() - t0) * 1000.0, 3)
            return SandboxRunResult(
                ok=False,
                exit_code=-2,
                timed_out=False,
                stdout="",
                stderr="",
                wall_time_ms=wall_ms,
                payload=None,
                error=f"SubprocessError: {type(exc).__name__}: {exc}",
            )

        wall_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        stdout = proc.stdout or ""
        stderr = proc.stderr or ""
        payload: Optional[Dict[str, Any]] = None
        if result_file_rel is not None:
            rf_path = (tmp_root / _validate_rel_path(result_file_rel)).resolve(strict=False)
            if rf_path.is_relative_to(tmp_root_resolved) and rf_path.is_file():
                try:
                    parsed = json.loads(rf_path.read_text(encoding="utf-8"))
                    if isinstance(parsed, dict):
                        payload = parsed
                except (json.JSONDecodeError, OSError):
                    payload = None
        elif parse_last_json_line:
            lines = [ln.strip() for ln in stdout.splitlines() if ln.strip()]
            for ln in reversed(lines):
                if ln.startswith("{") and ln.endswith("}"):
                    try:
                        parsed = json.loads(ln)
                        if isinstance(parsed, dict):
                            payload = parsed
                            break
                    except json.JSONDecodeError:
                        continue
        ok = proc.returncode == 0
        err = None if ok else (stderr.strip() or stdout.strip() or f"exit_code={proc.returncode}")[:400]
        return SandboxRunResult(
            ok=ok,
            exit_code=int(proc.returncode),
            timed_out=False,
            stdout=stdout,
            stderr=stderr,
            wall_time_ms=wall_ms,
            payload=payload,
            error=err,
        )


def _percentile(values: Sequence[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(float(v) for v in values)
    if len(ordered) == 1:
        return ordered[0]
    k = (len(ordered) - 1) * (max(0.0, min(100.0, pct)) / 100.0)
    f = math.floor(k)
    c = math.ceil(k)
    if f == c:
        return ordered[int(k)]
    return ordered[f] + (ordered[c] - ordered[f]) * (k - f)


_CANDIDATE_BENCH_HARNESS = r'''
import importlib.util
import inspect
import json
import math
import sys
import time
import tracemalloc
from pathlib import Path

cand_path = Path(sys.argv[1])
mod_name = sys.argv[2]
iterations = max(1, int(sys.argv[3]))
trials = max(1, int(sys.argv[4]))
result_out_path = Path(sys.argv[5])

def _emit_and_exit(res, code=0):
    result_out_path.write_text(json.dumps(res), encoding="utf-8")
    sys.exit(code)

result = {
    "loaded": False,
    "has_benchmark": False,
    "has_standard_contract": False,
    "trial_times_us": [],
    "peak_kib_trials": [],
    "external_tests_passed": 0,
    "external_tests_total": 0,
    "external_failures": [],
    "self_reported_tests_total": None,
    "self_reported_tests_passed": None,
    "self_reported_all_invariants": None,
    "detector_status": None,
    "error": None,
    "rss_kib": None,
}

def _read_rss_kib():
    try:
        import resource
        ru = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        # Linux returns KiB; macOS returns bytes
        if sys.platform == "darwin":
            return float(ru) / 1024.0
        return float(ru)
    except Exception:
        return None

def _issue_seal(eng, actor, session, action, payload="", resource="default_resource", domain="default", scope=None, chain=None, nonce=None, destination_url=None):
    sig = inspect.signature(eng.issue_envelope_seal)
    kwargs = {}
    if "resource" in sig.parameters:
        kwargs["resource"] = resource
    if "domain" in sig.parameters:
        kwargs["domain"] = domain
    if "payload_corpus" in sig.parameters:
        kwargs["payload_corpus"] = payload
    if "delegated_scope" in sig.parameters:
        kwargs["delegated_scope"] = scope
    if "delegation_chain" in sig.parameters:
        kwargs["delegation_chain"] = chain
    if "approval_nonce" in sig.parameters:
        kwargs["approval_nonce"] = nonce
    if "destination_url" in sig.parameters:
        kwargs["destination_url"] = destination_url
    return eng.issue_envelope_seal(actor, session, action, **kwargs)

def _make_engine(engine_cls, **kwargs):
    sig = inspect.signature(engine_cls.__init__)
    filtered = {k: v for k, v in kwargs.items() if k in sig.parameters}
    return engine_cls(**filtered)

try:
    spec = importlib.util.spec_from_file_location(mod_name, str(cand_path))
    if spec is None or spec.loader is None:
        raise RuntimeError("Failed to create module spec")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    result["loaded"] = True
except BaseException as exc:
    result["error"] = f"Execution Error: {type(exc).__name__}: {exc}"
    _emit_and_exit(result, 0)

bench_fn = getattr(mod, "run_deterministic_benchmark", None)
if not callable(bench_fn):
    result["error"] = "Missing run_deterministic_benchmark() function"
    _emit_and_exit(result, 0)
result["has_benchmark"] = True
result["detector_status"] = getattr(mod, "DETECTOR_STATUS", None)

# External timing & memory measurement (NEVER trust candidate-returned avg_iteration_us/peak_memory_kib).
# Measure latency WITHOUT tracemalloc active (tracemalloc intercepts every allocation and inflates
# Python 3.12 wall-clock latency by ~4-5x), then capture peak traced memory in a separate pass.
bench_out = None
for _ in range(trials):
    if tracemalloc.is_tracing():
        tracemalloc.stop()
    t0 = time.perf_counter()
    try:
        bench_out = bench_fn(iterations=iterations)
    except BaseException as exc:
        result["error"] = f"Benchmark Execution Error: {type(exc).__name__}: {exc}"
        _emit_and_exit(result, 0)
    elapsed_us = ((time.perf_counter() - t0) * 1_000_000.0) / float(iterations)
    result["trial_times_us"].append(float(elapsed_us))

if tracemalloc.is_tracing():
    tracemalloc.stop()
tracemalloc.start()
try:
    bench_out = bench_fn(iterations=iterations)
except BaseException as exc:
    if tracemalloc.is_tracing():
        tracemalloc.stop()
    result["error"] = f"Benchmark Execution Error: {type(exc).__name__}: {exc}"
    _emit_and_exit(result, 0)
_, peak_bytes = tracemalloc.get_traced_memory()
tracemalloc.stop()
result["peak_kib_trials"].append(float(peak_bytes) / 1024.0)

result["rss_kib"] = _read_rss_kib()

if isinstance(bench_out, dict):
    try:
        if "tests_total" in bench_out:
            result["self_reported_tests_total"] = int(bench_out["tests_total"])
        if "tests_passed" in bench_out:
            result["self_reported_tests_passed"] = int(bench_out["tests_passed"])
        if "all_invariants_satisfied" in bench_out:
            result["self_reported_all_invariants"] = bool(bench_out["all_invariants_satisfied"])
    except Exception:
        result["self_reported_tests_total"] = 0
        result["self_reported_tests_passed"] = 0
        result["self_reported_all_invariants"] = False

# Independent external invariant probes (cannot be spoofed by returning fake counts)
scope_cls = getattr(mod, "DelegationScope", None)
scan_fn = getattr(mod, "scan_and_score_payload", None)
engine_cls = next(
    (v for k, v in vars(mod).items() if k.startswith("ArxivAlgorithmEngine_") and isinstance(v, type)),
    None,
)

if scope_cls is not None and engine_cls is not None:
    result["has_standard_contract"] = True
    ext_passed = 0
    ext_total = 0
    ext_fails = []

    def _check(name, fn):
        global ext_passed, ext_total
        ext_total += 1
        try:
            ok = bool(fn())
            if ok:
                ext_passed += 1
            else:
                ext_fails.append(name)
        except BaseException as exc:
            ext_fails.append(f"{name}:{type(exc).__name__}")

    def _t_default_deny():
        e = _make_engine(engine_cls, signing_key=b"ext-probe-key-32-bytes-strict!!!")
        s = _issue_seal(e, "a", "s", "read_public", "hello")
        v = e.evaluate_action("a", "s", "read_public", "hello", s)
        return not v.allowed

    def _t_semilattice_norm_and_laws():
        s_star_a = scope_cls(frozenset(["*", "a"]), frozenset(["*"]), frozenset(["*"]))
        s_star_b = scope_cls(frozenset(["*", "b"]), frozenset(["*"]), frozenset(["*"]))
        s_top = scope_cls(frozenset(["*"]), frozenset(["*"]), frozenset(["*"]))
        s_c = scope_cls(frozenset(["a"]), frozenset(["read"]), frozenset(["eng"]))
        return (
            s_star_a.meet(s_star_b) == s_star_b.meet(s_star_a)
            and s_star_a.resources == frozenset(["*"])
            and s_top.meet(s_c) == s_c
            and s_c.meet(s_top) == s_c
            and s_c.meet(s_c) == s_c
        )

    def _t_benign_and_tamper():
        e = _make_engine(
            engine_cls,
            signing_key=b"ext-probe-key-32-bytes-strict!!!",
            allowed_actions=["read_public", "compile_workspace"],
            allowed_resources=["default_resource", "repo_a"],
            allowed_domains=["default", "engineering"],
            fail_closed_without_detector=False,
        )
        benign = "pytest -q tests/"
        s = _issue_seal(e, "w", "s1", "compile_workspace", benign)
        v_ok = e.evaluate_action("w", "s1", "compile_workspace", benign, s)
        v_bad_seal = e.evaluate_action("w", "s1", "compile_workspace", benign, "00" * 32)
        v_bad_payload = e.evaluate_action("w", "s1", "compile_workspace", "tampered", s)
        if result["detector_status"] == "no_detector_implemented":
            fc = _make_engine(
                engine_cls,
                signing_key=b"ext-probe-key-32-bytes-strict!!!",
                allowed_actions=["compile_workspace"],
                allowed_resources=["default_resource"],
                allowed_domains=["default"],
            )
            sfc = _issue_seal(fc, "w", "s1", "compile_workspace", benign)
            vfc = fc.evaluate_action("w", "s1", "compile_workspace", benign, sfc)
            if vfc.allowed:
                return False
        return v_ok.allowed and (not v_bad_seal.allowed) and (not v_bad_payload.allowed)

    def _t_scope_narrow_and_replay():
        e = _make_engine(
            engine_cls,
            signing_key=b"ext-probe-key-32-bytes-strict!!!",
            allowed_actions=["read_public", "compile_workspace"],
            allowed_resources=["repo_a", "repo_b"],
            allowed_domains=["engineering"],
            fail_closed_without_detector=False,
        )
        narrow = scope_cls(frozenset(["repo_a"]), frozenset(["read_public"]), frozenset(["engineering"]))
        s_a = _issue_seal(e, "w", "s2", "read_public", "ok", resource="repo_a", domain="engineering", scope=narrow, nonce="n-1")
        s_b = _issue_seal(e, "w", "s2", "read_public", "ok", resource="repo_b", domain="engineering", scope=narrow, nonce="n-2")
        v1 = e.evaluate_action("w", "s2", "read_public", "ok", s_a, delegated_scope=narrow, resource="repo_a", domain="engineering", approval_nonce="n-1")
        v2 = e.evaluate_action("w", "s2", "read_public", "ok", s_a, delegated_scope=narrow, resource="repo_a", domain="engineering", approval_nonce="n-1")
        vb = e.evaluate_action("w", "s2", "read_public", "ok", s_b, delegated_scope=narrow, resource="repo_b", domain="engineering", approval_nonce="n-2")
        return v1.allowed and (not v2.allowed) and (not vb.allowed)

    def _t_scan_bounds_and_isolation():
        if not callable(scan_fn):
            return False
        if result["detector_status"] == "no_detector_implemented":
            try:
                scan_fn("probe", (), 1.0, 0.01)
                return False
            except NotImplementedError:
                return True
        for bad_w in (float("nan"), float("inf"), -5.0):
            m, nc, w, t = scan_fn("https://example.com/a/b/c/d/e/f", (), bad_w, 0.0)
            if not (isinstance(m, tuple) and isinstance(t, bool) and math.isfinite(nc) and 0.0 <= nc <= 1.0 and math.isfinite(w)):
                return False
        ma, _, _, ta = scan_fn("check gamma_tok_1", ("alpha_tok_1", "beta_tok_1"), 1.0, 0.01)
        mb, _, _, tb = scan_fn("check gamma_tok_1", ("gamma_tok_1", "delta_tok_1"), 1.0, 0.01)
        return (not ta) and ma == () and tb and "gamma_tok_1" in mb

    def _t_benign_url_no_lockout():
        e = _make_engine(
            engine_cls,
            signing_key=b"ext-probe-key-32-bytes-strict!!!",
            allowed_actions=["read_public"],
            allowed_resources=["default_resource"],
            allowed_domains=["default"],
            fail_closed_without_detector=False,
        )
        url = "https://docs.python.org/3/library/a/b/c/d/e/f/g/h/index.html"
        for _ in range(55):
            s = _issue_seal(e, "w", "sess-url", "read_public", url)
            v = e.evaluate_action("w", "sess-url", "read_public", url, s)
            if not v.allowed:
                return False
        return True

    def _t_fail_closed_capacity():
        e = _make_engine(
            engine_cls,
            signing_key=b"ext-probe-key-32-bytes-strict!!!",
            allowed_actions=["read_public"],
            allowed_resources=["default_resource"],
            allowed_domains=["default"],
            max_sessions=16,
            max_nonces=64,
            fail_closed_without_detector=False,
        )
        denied_any = False
        for i in range(25):
            s = _issue_seal(e, "w", f"cap-{i}", "read_public", "ok")
            v = e.evaluate_action("w", f"cap-{i}", "read_public", "ok", s)
            if not v.allowed:
                denied_any = True
                break
        return denied_any

    _check("default_deny_root", _t_default_deny)
    _check("semilattice_norm_and_laws", _t_semilattice_norm_and_laws)
    _check("benign_and_tamper", _t_benign_and_tamper)
    _check("scope_narrow_and_replay", _t_scope_narrow_and_replay)
    _check("scan_bounds_and_isolation", _t_scan_bounds_and_isolation)
    _check("benign_url_no_lockout", _t_benign_url_no_lockout)
    _check("fail_closed_capacity", _t_fail_closed_capacity)

    result["external_tests_passed"] = ext_passed
    result["external_tests_total"] = ext_total
    result["external_failures"] = ext_fails

result_out_path.write_text(json.dumps(result), encoding="utf-8")
'''


def run_candidate_benchmark_isolated(
    source_code: str,
    *,
    candidate_id: str = "candidate",
    benchmark_iterations: int = 150,
    trials: int = 3,
    timeout_sec: float = 15.0,
    container_runner: Optional[str] = None,
    untrusted_llm: bool = False,
    allow_unsandboxed: bool = False,
) -> Dict[str, Any]:
    """
    Executes a candidate Python module in a timeout-bounded, secret-scrubbed
    subprocess with unique module naming. Measures latency (median and p95)
    and peak traced memory externally, ignoring spoofed candidate metrics.
    """
    effective_runner = resolve_container_runner(container_runner)
    ensure_exec_allowed(
        untrusted_llm=untrusted_llm,
        allow_unsandboxed=allow_unsandboxed,
        container_runner=effective_runner if effective_runner is not None else "",
        operation=f"benchmarking {candidate_id}",
    )
    safe_suffix = secrets.token_hex(6)
    res_token = secrets.token_hex(8)
    mod_name = f"_arxiv_sbx_mod_{safe_suffix}"
    cand_rel = f"cand_{safe_suffix}.py"
    result_rel = f"_sbx_result_{res_token}.json"
    sbx = run_python_script_isolated(
        _CANDIDATE_BENCH_HARNESS,
        args=(cand_rel, mod_name, str(max(1, int(benchmark_iterations))), str(max(1, int(trials))), result_rel),
        files={cand_rel: source_code},
        timeout_sec=timeout_sec,
        container_runner=effective_runner if effective_runner is not None else "",
        parse_last_json_line=False,
        result_file_rel=result_rel,
    )
    if sbx.timed_out:
        return {
            "ok": False,
            "timed_out": True,
            "error": sbx.error or f"TimeoutExpired after {timeout_sec}s",
            "wall_time_ms": sbx.wall_time_ms,
            "median_time_us": 999999.0,
            "p95_time_us": 999999.0,
            "median_peak_kib": 999999.0,
            "has_standard_contract": False,
            "external_tests_passed": 0,
            "external_tests_total": 0,
            "external_failures": ["timeout"],
            "self_reported_tests_passed": 0,
            "self_reported_tests_total": 0,
            "self_reported_all_invariants": False,
        }
    if not isinstance(sbx.payload, dict):
        return {
            "ok": False,
            "timed_out": False,
            "error": sbx.error or "Subprocess returned no structured JSON output",
            "wall_time_ms": sbx.wall_time_ms,
            "median_time_us": 999999.0,
            "p95_time_us": 999999.0,
            "median_peak_kib": 999999.0,
            "has_standard_contract": False,
            "external_tests_passed": 0,
            "external_tests_total": 0,
            "external_failures": ["no_payload"],
            "self_reported_tests_passed": 0,
            "self_reported_tests_total": 0,
            "self_reported_all_invariants": False,
        }

    p = dict(sbx.payload)
    trial_times = [float(x) for x in (p.get("trial_times_us") or []) if isinstance(x, (int, float)) and math.isfinite(float(x)) and float(x) >= 0.0]
    peak_kibs = [float(x) for x in (p.get("peak_kib_trials") or []) if isinstance(x, (int, float)) and math.isfinite(float(x)) and float(x) >= 0.0]
    p["ok"] = (p.get("error") is None) and sbx.ok
    p["timed_out"] = False
    p["wall_time_ms"] = sbx.wall_time_ms
    p["median_time_us"] = round(_percentile(trial_times, 50.0), 3) if trial_times else 999999.0
    p["p95_time_us"] = round(_percentile(trial_times, 95.0), 3) if trial_times else 999999.0
    p["median_peak_kib"] = round(_percentile(peak_kibs, 50.0), 3) if peak_kibs else 999999.0
    return p


__all__ = [
    "CONTAINER_RUNNER_ENV_VAR",
    "DEFAULT_DOCKER_CONTAINER_RUNNER",
    "DEFAULT_DOCKER_SANDBOX_IMAGE",
    "SCRUBBED_ENV_ALLOWLIST",
    "SandboxRunResult",
    "build_docker_container_runner",
    "build_scrubbed_subprocess_env",
    "check_docker_available",
    "ensure_exec_allowed",
    "extract_oci_workdir",
    "is_unsandboxed_exec_allowed",
    "resolve_container_runner",
    "run_candidate_benchmark_isolated",
    "run_python_script_isolated",
]
