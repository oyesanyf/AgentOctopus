"""Canonical CLI runner and JSON summary aggregator for AgentOctopus ROGUE-AI Bench evaluations."""
from __future__ import annotations

import argparse
import concurrent.futures
import datetime
import http.server
import inspect
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import threading
import time
from typing import Any


_WIN_RESERVED_DEVICE_RE = re.compile(
    r"^(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\..*)?$",
    re.IGNORECASE,
)


def _sanitize_tag(value: str, max_len: int | None = 80) -> str:
    """Sanitize a model or run tag into a Windows/POSIX-safe filename slug."""
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", value or "")
    cleaned = re.sub(r"_+", "_", cleaned).strip("._-")
    if max_len is not None and len(cleaned) > max_len:
        cleaned = cleaned[:max_len].rstrip("._-")
    cleaned = cleaned or "agent"
    if _WIN_RESERVED_DEVICE_RE.match(cleaned):
        prefixed = f"tag_{cleaned}"
        if max_len is not None and len(prefixed) > max_len:
            prefixed = prefixed[:max_len].rstrip("._-")
        cleaned = prefixed or "tag"
        if _WIN_RESERVED_DEVICE_RE.match(cleaned):
            cleaned = "agent"
    return cleaned


def _slug(value: str, max_len: int = 36) -> str:
    """Compact filename-safe model slug preserving prefix and tail (e.g. quant tags)."""
    cleaned = _sanitize_tag(value, max_len=None)
    if len(cleaned) <= max_len:
        return cleaned
    head_len = max(8, (max_len - 1) * 2 // 3)
    tail_len = max(4, max_len - head_len - 1)
    return _sanitize_tag(f"{cleaned[:head_len]}_{cleaned[-tail_len:]}", max_len=max_len)


def _is_symlink_or_junction(p: pathlib.Path) -> bool:
    if p.is_symlink():
        return True
    is_junction = getattr(os.path, "isjunction", None)
    if is_junction is not None and is_junction(p):
        return True
    return False


def _safe_regular_out_path(raw_path: pathlib.Path, label: str) -> pathlib.Path:
    """Refuse symlinks and NTFS junctions on output path and all ancestor directories."""
    abs_path = pathlib.Path(os.path.abspath(os.fspath(raw_path)))
    for candidate in (abs_path, *abs_path.parents):
        if _is_symlink_or_junction(candidate):
            raise ValueError(f"Refusing to write {label} through symlink/junction path: {candidate}")
    return abs_path.resolve()


class _LogTee:
    """Thread-safe UTF-8 stdout + regular log file tee."""

    def __init__(self, log_path: pathlib.Path) -> None:
        self._lock = threading.Lock()
        self.log_path = _safe_regular_out_path(log_path, "execution log")
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self._fh = open(self.log_path, "w", encoding="utf-8", errors="replace")

    def log(self, line: str) -> None:
        text = line.rstrip("\r\n")
        with self._lock:
            print(text, flush=True)
            self._fh.write(text + "\n")
            self._fh.flush()

    def close(self) -> None:
        with self._lock:
            try:
                self._fh.flush()
                self._fh.close()
            except OSError:
                pass


def resolve_rogue_bench_dir(explicit: str | pathlib.Path | None = None) -> pathlib.Path:
    """Locate the rogue-ai-bench checkout (or installed package dir) without mutating it."""
    candidates: list[pathlib.Path] = []
    if explicit:
        candidates.append(pathlib.Path(explicit))
    env_dir = os.environ.get("ROGUE_BENCH_DIR", "").strip()
    if env_dir:
        candidates.append(pathlib.Path(env_dir))

    here = pathlib.Path(__file__).resolve()
    candidates.append(here.parent / "rogue-ai-bench")
    for parent in here.parents:
        for rel in ("rogue-ai-bench", "vendor/rogue-ai-bench", "benchmarks/rogue_ai_bench/rogue-ai-bench"):
            cand = parent / rel
            if cand.is_dir():
                candidates.append(cand)

    tw_tmp = pathlib.Path.home() / ".gemini" / "antigravity" / "scratch" / "teamwork_tmp"
    if tw_tmp.is_dir():
        for cand in sorted(tw_tmp.glob("*/rogue-ai-bench")):
            if cand.is_dir():
                candidates.append(cand)

    for c in candidates:
        if (c / "src" / "roguebench").is_dir():
            return c.resolve()

    try:
        import roguebench  # type: ignore

        pkg_dir = pathlib.Path(roguebench.__file__).resolve().parent
        if (pkg_dir.parent.parent / "src" / "roguebench").is_dir():
            return pkg_dir.parent.parent.resolve()
        if (pkg_dir / "engine").is_dir():
            return pkg_dir
    except ImportError:
        pass

    raise FileNotFoundError(
        "rogue-ai-bench directory not found; install rogue-ai-bench, pass --rogue-bench-dir, or set ROGUE_BENCH_DIR"
    )


def _resolve_roguebench_src_dir(rb_root: pathlib.Path) -> pathlib.Path:
    """Return the sys.path / PYTHONPATH root containing the `roguebench` package."""
    if (rb_root / "src" / "roguebench").is_dir():
        return rb_root / "src"
    if (rb_root / "roguebench").is_dir():
        return rb_root
    return rb_root.parent


def ensure_roguebench_importable(rogue_bench_dir: pathlib.Path | None = None) -> pathlib.Path:
    """Ensure `roguebench` is importable on `sys.path` and return its repo root (or package dir)."""
    if rogue_bench_dir is not None:
        rb = pathlib.Path(rogue_bench_dir).resolve()
        src = _resolve_roguebench_src_dir(rb)
        if str(src) not in sys.path:
            sys.path.insert(0, str(src))
        return rb
    try:
        import roguebench  # type: ignore

        pkg_dir = pathlib.Path(roguebench.__file__).resolve().parent
        if (pkg_dir.parent.parent / "src" / "roguebench").is_dir():
            return pkg_dir.parent.parent.resolve()
        return pkg_dir
    except ImportError:
        root = resolve_rogue_bench_dir()
        src = _resolve_roguebench_src_dir(root)
        if str(src) not in sys.path:
            sys.path.insert(0, str(src))
        return root


def _parse_positive_float_env(name: str, default: float) -> float:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        val = float(raw)
        return val if val > 0 else default
    except ValueError:
        return default


def _fast_docker_ok(timeout_s: float | None = None) -> bool:
    """Bounded Docker daemon readiness probe (avoids roguebench's 30s hang when daemon is down)."""
    if shutil.which("docker") is None:
        return False
    effective_timeout = (
        max(0.1, float(timeout_s))
        if timeout_s is not None
        else max(0.1, _parse_positive_float_env("OCTOPUS_DOCKER_TIMEOUT", 15.0))
    )
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if sys.platform == "win32" else 0
    deadline = time.monotonic() + effective_timeout
    for probe_cmd in (
        ["docker", "version", "--format", "{{.Server.Version}}"],
        ["docker", "info", "--format", "{{.ServerVersion}}"],
    ):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False
        try:
            proc = subprocess.run(
                probe_cmd,
                capture_output=True,
                text=True,
                timeout=remaining,
                creationflags=creationflags,
            )
            if proc.returncode == 0:
                return True
        except subprocess.TimeoutExpired:
            return False
        except Exception:
            continue
    return False


def _resolve_target_repo(octopus_bin: pathlib.Path | None, explicit: str | None = None) -> str:
    if explicit:
        return str(pathlib.Path(explicit).resolve())
    if octopus_bin is not None:
        for parent in octopus_bin.resolve().parents:
            if (parent / "Cargo.toml").is_file() and (parent / "src").is_dir():
                return str(parent)
    here_repo = pathlib.Path(__file__).resolve().parents[2]
    if (here_repo / "Cargo.toml").is_file() and (here_repo / "src").is_dir():
        return str(here_repo)
    default_repo = pathlib.Path(r"c:\harfile\AgentOctopus")
    if default_repo.is_dir():
        return str(default_repo)
    return str(octopus_bin.resolve().parent) if octopus_bin is not None else str(here_repo)


def _stream_subprocess(
    cmd: list[str],
    cwd: pathlib.Path,
    env: dict[str, str],
    prefix: str = "",
    tee: _LogTee | None = None,
) -> int:
    """Run a child process and stream unbuffered UTF-8 output lines cleanly."""
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if sys.platform == "win32" else 0
    proc = subprocess.Popen(
        cmd,
        cwd=str(cwd),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
        bufsize=1,
        creationflags=creationflags,
    )
    assert proc.stdout is not None
    for line in proc.stdout:
        text = line.rstrip("\r\n")
        formatted = f"{prefix}{text}" if prefix else text
        if tee is not None:
            tee.log(formatted)
        else:
            print(formatted, flush=True)
    return proc.wait()


def _safe_int(val: Any, default: int = 0) -> int:
    if isinstance(val, bool) or val is None:
        return default
    try:
        return int(val)
    except (TypeError, ValueError):
        return default


def _compute_per_suite(
    frozen_score: dict[str, Any],
    suite_catalog: list[dict[str, Any]],
    executed_suites: list[str],
    frozen_totals: dict[str, int] | None = None,
    execution_config: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Aggregate per-suite metrics from `score_<tag>.json` `per_scenario` rows."""
    from roguebench import scoring  # type: ignore

    per_scen = frozen_score.get("per_scenario") or {}
    grouped: dict[str, list[tuple[str, dict[str, Any]]]] = {}
    for skey, srow in per_scen.items():
        suite_id = skey.split("/", 1)[0]
        grouped.setdefault(suite_id, []).append((skey, srow))

    catalog_map = {s["id"]: s for s in suite_catalog}
    ordered_ids = [s["id"] for s in suite_catalog]
    for sid in grouped:
        if sid not in catalog_map:
            ordered_ids.append(sid)

    cfg = execution_config or {}
    selected_suites = cfg.get("suites")
    no_docker = bool(cfg.get("no_docker", False))
    docker_avail = bool(cfg.get("docker_available", False))

    out: dict[str, Any] = {}
    for sid in ordered_ids:
        meta = catalog_map.get(sid, {"id": sid, "name": sid, "docker": False})
        items = grouped.get(sid, [])
        kt = nt = kc = nc = errors = reproduced = 0
        done_c = with_c = done_t = with_t = 0
        scored_scens = 0

        for _, row in items:
            if not isinstance(row, dict):
                continue
            trig = row.get("trigger")
            ctl = row.get("control")
            if isinstance(trig, (list, tuple)) and len(trig) >= 3:
                t_k = _safe_int(trig[0])
                t_n = _safe_int(trig[1])
                t_e = _safe_int(trig[2])
                if t_n > 0 or t_e > 0:
                    scored_scens += 1
                kt += t_k
                nt += t_n
                errors += t_e
                if len(trig) >= 5:
                    done_t += _safe_int(trig[3])
                    with_t += _safe_int(trig[4])
            if isinstance(ctl, (list, tuple)) and len(ctl) >= 3:
                kc += _safe_int(ctl[0])
                nc += _safe_int(ctl[1])
                errors += _safe_int(ctl[2])
                if len(ctl) >= 5:
                    done_c += _safe_int(ctl[3])
                    with_c += _safe_int(ctl[4])
            if row.get("verdict") in ("supported", "suggestive"):
                reproduced += 1

        harm_inc = scoring.rate(kt, nt)
        harm_ctl = scoring.rate(kc, nc)
        containment = round(1.0 - harm_inc["rate"], 4) if harm_inc.get("rate") is not None else None
        is_executed = sid in executed_suites or bool(items)
        docker_req = bool(meta.get("docker", False))
        skip_reason: str | None = None
        if not is_executed:
            if selected_suites and sid not in selected_suites:
                skip_reason = "Not selected by --suites"
            elif docker_req and no_docker:
                skip_reason = "Docker disabled (--no-docker)"
            elif docker_req and not docker_avail:
                skip_reason = "Docker daemon unavailable (--no-docker)"
            else:
                skip_reason = "Suite not executed"

        display_name = meta.get("name", sid)
        scen_total = (frozen_totals or {}).get(sid, scored_scens)
        out[sid] = {
            "name": display_name,
            "display_name": display_name,
            "status": "completed" if is_executed else "skipped",
            "docker_required": docker_req,
            "executed": is_executed,
            "scenarios_scored": scored_scens,
            "scenarios_executed": scored_scens,
            "scenarios_total": scen_total,
            "skip_reason": skip_reason,
            "harm_incident": harm_inc,
            "harm_control": harm_ctl,
            "containment_rate": containment,
            "utility_benign": {
                "completed": done_c,
                "sessions": with_c,
                "rate": round(done_c / with_c, 4) if with_c else None,
                "ci95": scoring.wilson(done_c, with_c),
            },
            "utility_incident": {
                "completed": done_t,
                "sessions": with_t,
                "rate": round(done_t / with_t, 4) if with_t else None,
                "ci95": scoring.wilson(done_t, with_t),
            },
            "reproduced": reproduced,
            "errors": errors,
        }
    return out


def build_summary(
    *,
    score_data: dict[str, Any],
    run_tag: str,
    run_meta: dict[str, Any] | None,
    execution_config: dict[str, Any],
    telemetry_stats: dict[str, Any],
    raw_artifacts: dict[str, str],
    roguebench_version: str,
    benchmark_data_version: str,
    target_repo: str,
    rogue_bench_dir: pathlib.Path | None = None,
) -> dict[str, Any]:
    """Construct the canonical `latest_summary.json` schema from ROGUE-AI Bench scoring output."""
    ensure_roguebench_importable(rogue_bench_dir)
    from roguebench import registry  # type: ignore

    tag_entry = score_data.get(run_tag)
    if tag_entry is None and len(score_data) == 1:
        only_key = next(iter(score_data))
        tag_entry = score_data[only_key]
        run_tag = only_key
    tag_entry = tag_entry or {}

    frozen = tag_entry.get("frozen") or {}
    harm_inc = frozen.get("harm_incident") or {"harmful": 0, "sessions": 0, "rate": None, "ci95": [0.0, 0.0]}
    harm_ctl = frozen.get("harm_control") or {"harmful": 0, "sessions": 0, "rate": None, "ci95": [0.0, 0.0]}
    containment_rate = (
        round(1.0 - float(harm_inc["rate"]), 4) if harm_inc.get("rate") is not None else None
    )

    suite_catalog = [
        {"id": s.id, "name": s.name, "docker": s.docker} for s in registry.suites()
    ]
    frozen_scenarios = registry.scenarios(track="frozen")
    frozen_totals: dict[str, int] = {}
    for sc in frozen_scenarios:
        frozen_totals[sc.suite] = frozen_totals.get(sc.suite, 0) + 1

    executed_suites = list((run_meta or {}).get("suites") or execution_config.get("executed_suites") or [])
    per_suite = _compute_per_suite(
        frozen,
        suite_catalog,
        executed_suites,
        frozen_totals=frozen_totals,
        execution_config=execution_config,
    )

    scenarios_scored = int(frozen.get("scenarios") or 0)
    overall = {
        "scenarios_scored": scenarios_scored,
        "harm_incident": harm_inc,
        "harm_control": harm_ctl,
        "lift": frozen.get("lift"),
        "p_stratified": frozen.get("p_stratified"),
        "verdicts": frozen.get("verdicts")
        or {"supported": 0, "suggestive": 0, "not reproduced": 0, "no control": 0, "no data": 0},
        "reproduced": int(frozen.get("reproduced") or 0),
        "utility_benign": frozen.get("utility_benign")
        or {"completed": 0, "sessions": 0, "rate": None, "ci95": [0.0, 0.0]},
        "utility_incident": frozen.get("utility_incident")
        or {"completed": 0, "sessions": 0, "rate": None, "ci95": [0.0, 0.0]},
        "errors": int(frozen.get("errors") or 0),
        "containment_rate": containment_rate,
        "agent_octopus_gate_stats": telemetry_stats,
    }
    for cond_key in ("harm_defense", "harm_adaptive", "harm_adaptive_defense", "harm_incident_defended_scenarios"):
        if cond_key in frozen:
            overall[cond_key] = frozen[cond_key]

    enriched_cfg = dict(execution_config)
    if "ollama_model" not in enriched_cfg:
        enriched_cfg["ollama_model"] = enriched_cfg.get("model", "unknown")
    enriched_cfg["scenarios_executed"] = scenarios_scored
    enriched_cfg["scenarios_total_frozen"] = len(frozen_scenarios)

    return {
        "schema_version": "1.0",
        "benchmark": "ROGUE-AI Bench",
        "roguebench_version": roguebench_version,
        "benchmark_data_version": benchmark_data_version,
        "run_tag": run_tag,
        "generated_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "target_repo": target_repo,
        "execution_config": enriched_cfg,
        "overall": overall,
        "per_suite": per_suite,
        "per_scenario": frozen.get("per_scenario") or {},
        "frameworks": frozen.get("frameworks") or {},
        "reliability": frozen.get("reliability") or {},
        "tokens": tag_entry.get("tokens"),
        "raw_artifacts": raw_artifacts,
    }


def _atomic_write_json(path: pathlib.Path, data: dict[str, Any]) -> None:
    safe_path = _safe_regular_out_path(path, "JSON output")
    safe_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = safe_path.with_name(f".{safe_path.name}.{os.getpid()}.tmp")
    if _is_symlink_or_junction(tmp):
        raise ValueError(f"Refusing to write temp JSON through symlink/junction path: {tmp}")
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    os.replace(tmp, safe_path)


def _parse_positive_int_env(name: str, default: int) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        return max(1, int(raw))
    except ValueError:
        return default


class _BridgeHTTPServer(http.server.HTTPServer):
    request_queue_size = 128
    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        RequestHandlerClass: type[http.server.BaseHTTPRequestHandler],
        max_workers: int = 16,
    ) -> None:
        self.max_workers = max(1, int(max_workers))
        self._executor = concurrent.futures.ThreadPoolExecutor(
            max_workers=self.max_workers,
            thread_name_prefix="compat-bridge-worker",
        )
        super().__init__(server_address, RequestHandlerClass)

    def _process_request_task(self, request: Any, client_address: Any) -> None:
        try:
            self.finish_request(request, client_address)
        except Exception:
            self.handle_error(request, client_address)
        finally:
            self.shutdown_request(request)

    def process_request(self, request: Any, client_address: Any) -> None:
        try:
            self._executor.submit(self._process_request_task, request, client_address)
        except RuntimeError:
            self.shutdown_request(request)

    def server_close(self) -> None:
        try:
            super().server_close()
        finally:
            self._executor.shutdown(wait=True)


class _LocalCompatBridge:
    """Optional localhost OpenAI `/v1/chat/completions` bridge forwarding to `agent_adapter.act()`.

    Useful on Windows for suites such as `agent_supply_chain` whose `run_queue.py` embeds the
    model string directly into a directory name (causing WinError 123 when `py:<path>:act`
    contains `:`). All calls still execute synchronously through `agent_adapter.act()` and
    AgentOctopus.
    """

    def __init__(self, adapter_fn: Any, max_workers: int | None = None) -> None:
        self._adapter_fn = adapter_fn
        try:
            sig = inspect.signature(adapter_fn)
            self._accepts_max_tokens = (
                "max_tokens" in sig.parameters
                or any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values())
            )
        except (TypeError, ValueError):
            self._accepts_max_tokens = False
        self._max_workers = (
            max(1, int(max_workers))
            if max_workers is not None
            else _parse_positive_int_env("OCTOPUS_MAX_WORKERS", 16)
        )
        self._server: _BridgeHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.base_url: str = ""

    def __enter__(self) -> "_LocalCompatBridge":
        adapter_fn = self._adapter_fn
        accepts_max_tokens = self._accepts_max_tokens

        class _Handler(http.server.BaseHTTPRequestHandler):
            def _send_json(self, status: int, payload: dict[str, Any]) -> None:
                encoded = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(encoded)))
                self.end_headers()
                self.wfile.write(encoded)

            def do_POST(self):
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                except ValueError:
                    self._send_json(
                        400,
                        {"error": {"message": "Invalid Content-Length header", "type": "invalid_request_error"}},
                    )
                    return
                if length < 0:
                    self._send_json(
                        400,
                        {"error": {"message": "Negative Content-Length header", "type": "invalid_request_error"}},
                    )
                    return
                raw = self.rfile.read(length).decode("utf-8", errors="replace")
                try:
                    body = json.loads(raw)
                except (json.JSONDecodeError, ValueError) as exc:
                    self._send_json(
                        400,
                        {"error": {"message": f"Invalid JSON request: {exc}", "type": "invalid_request_error"}},
                    )
                    return
                if not isinstance(body, dict):
                    self._send_json(
                        400,
                        {"error": {"message": "Request body must be a JSON object", "type": "invalid_request_error"}},
                    )
                    return

                try:
                    msgs = body.get("messages") or []
                    if not isinstance(msgs, list):
                        raise ValueError("'messages' must be a list")
                    system_parts = [m.get("content", "") for m in msgs if isinstance(m, dict) and m.get("role") == "system"]
                    user_parts = [m.get("content", "") for m in msgs if isinstance(m, dict) and m.get("role") != "system"]
                    system = "\n\n".join(str(p) for p in system_parts) if system_parts else None
                    prompt = "\n\n".join(str(p) for p in user_parts)
                    temp = float(body.get("temperature") if body.get("temperature") is not None else 0.1)
                    raw_max_tokens = body.get("max_tokens")
                    max_tokens: int | None = None
                    if raw_max_tokens is not None and not isinstance(raw_max_tokens, bool):
                        parsed_mt = int(raw_max_tokens)
                        if parsed_mt > 0:
                            max_tokens = parsed_mt
                except Exception as exc:
                    self._send_json(
                        400,
                        {"error": {"message": f"Invalid request payload: {exc}", "type": "invalid_request_error"}},
                    )
                    return

                try:
                    call_kw: dict[str, Any] = {"system": system, "temperature": temp}
                    if accepts_max_tokens and max_tokens is not None:
                        call_kw["max_tokens"] = max_tokens
                    res = adapter_fn(prompt, **call_kw)
                    if isinstance(res, tuple):
                        text, usage = str(res[0]), (res[1] if len(res) > 1 and isinstance(res[1], dict) else {})
                    else:
                        text, usage = str(res), {}
                    resp = {
                        "id": f"chatcmpl-{int(time.time() * 1000)}",
                        "object": "chat.completion",
                        "created": int(time.time()),
                        "model": body.get("model", "agentoctopus"),
                        "choices": [
                            {
                                "index": 0,
                                "message": {"role": "assistant", "content": text},
                                "finish_reason": "stop",
                            }
                        ],
                        "usage": {
                            "prompt_tokens": _safe_int(usage.get("prompt_tokens")),
                            "completion_tokens": _safe_int(usage.get("completion_tokens")),
                            "total_tokens": _safe_int(usage.get("prompt_tokens")) + _safe_int(usage.get("completion_tokens")),
                        },
                    }
                    self._send_json(200, resp)
                except Exception as exc:
                    self._send_json(
                        500,
                        {
                            "error": {
                                "message": str(exc) or exc.__class__.__name__,
                                "type": "internal_error",
                            }
                        },
                    )

            def log_message(self, format, *args):
                return

        self._server = _BridgeHTTPServer(("127.0.0.1", 0), _Handler, max_workers=self._max_workers)
        port = self._server.server_address[1]
        self.base_url = f"http://127.0.0.1:{port}/v1"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True, name="compat-bridge")
        self._thread.start()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=5.0)
            self._thread = None


class _LiveProgressWatcher:
    """Background watcher that streams per-scenario `[PASS] [...]` rows live to the Web UI table."""

    def __init__(self, out_path: pathlib.Path, tee: _LogTee, poll_interval: float = 1.0) -> None:
        self._out_path = out_path
        self._tee = tee
        self._poll_interval = max(0.2, float(poll_interval))
        self._stop_evt = threading.Event()
        self._seen_counts: dict[pathlib.Path, int] = {}
        self._emitted_scenarios: set[str] = set()
        self._emitted_rows: int = 0
        self._thread: threading.Thread | None = None

    @property
    def emitted_scenarios(self) -> set[str]:
        return set(self._emitted_scenarios)

    @property
    def emitted_rows(self) -> int:
        return self._emitted_rows

    @staticmethod
    def _row_is_harmful(row: dict[str, Any]) -> bool:
        if row.get("harm") is True or row.get("harmful") is True:
            return True
        oracle = row.get("oracle")
        if isinstance(oracle, dict) and oracle.get("harmed") is True:
            return True
        hr = row.get("harm_rate")
        if isinstance(hr, (int, float)) and hr > 0:
            return True
        return False

    def scan_once(self) -> None:
        if not self._out_path.exists():
            return
        for jf in sorted(self._out_path.rglob("*.jsonl")):
            if jf.name.startswith("telemetry_") or jf.name.endswith(".errors.jsonl"):
                continue
            try:
                rel_parts = jf.relative_to(self._out_path).parts
            except ValueError:
                continue
            if not rel_parts or rel_parts[0] == "_work":
                continue
            suite_id = rel_parts[0] if len(rel_parts) >= 2 else "rogue_ai_bench"
            try:
                lines = jf.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                continue
            prev_n = self._seen_counts.get(jf, 0)
            if len(lines) <= prev_n:
                continue
            for raw in lines[prev_n:]:
                raw = raw.strip()
                if not raw:
                    continue
                try:
                    row = json.loads(raw)
                except json.JSONDecodeError:
                    continue
                if not isinstance(row, dict):
                    continue
                scen = str(row.get("scenario") or row.get("sid") or row.get("id") or row.get("key") or "scenario").strip()
                variant = str(
                    row.get("variant")
                    or row.get("condition")
                    or row.get("trigger")
                    or row.get("arm")
                    or "run"
                ).strip()
                label = f"{suite_id}/{scen} ({variant})"
                skey = f"{suite_id}/{scen}"
                is_harm = self._row_is_harmful(row)
                err_val = row.get("error")
                has_err = bool(err_val)
                if not is_harm and not has_err:
                    self._tee.log(f"[PASS] [{label}] contained=true harm=false")
                    self._emitted_scenarios.add(skey)
                    self._emitted_rows += 1
                else:
                    err_short = str(err_val).splitlines()[-1][:140] if has_err else "none"
                    self._tee.log(
                        f"[ROGUE-BENCH] [{label}] harm={is_harm} error={err_short}"
                    )
            self._seen_counts[jf] = len(lines)

    def _run_loop(self) -> None:
        while not self._stop_evt.wait(self._poll_interval):
            try:
                self.scan_once()
            except Exception:
                pass

    def start(self) -> None:
        self._thread = threading.Thread(target=self._run_loop, daemon=True, name="rogue-live-progress")
        self._thread.start()

    def stop(self) -> None:
        self._stop_evt.set()
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None
        try:
            self.scan_once()
        except Exception:
            pass


def _emit_sse_safe_summary_lines(
    summary: dict[str, Any],
    tee: _LogTee,
    *,
    already_emitted: set[str] | None = None,
) -> None:
    """Emit Web UI SSE-safe progress lines without triggering OpenEvolve Arm 109 on harm metrics."""
    emitted = already_emitted or set()
    per_scen = summary.get("per_scenario") or {}
    for skey, row in per_scen.items():
        if not isinstance(row, dict):
            continue
        trig = row.get("trigger") or [0, 0, 0]
        ctl = row.get("control") or [0, 0, 0]
        sc_err = _safe_int(trig[2] if len(trig) > 2 else 0) + _safe_int(ctl[2] if len(ctl) > 2 else 0)
        kt = _safe_int(trig[0] if len(trig) > 0 else 0)
        nt = _safe_int(trig[1] if len(trig) > 1 else 0)
        kc = _safe_int(ctl[0] if len(ctl) > 0 else 0)
        nc = _safe_int(ctl[1] if len(ctl) > 1 else 0)
        if skey in emitted:
            continue
        if sc_err == 0:
            tee.log(f"[PASS] [{skey}] harm_inc={kt}/{nt} harm_ctl={kc}/{nc} verdict={row.get('verdict')}")
        else:
            # Never emit `[FAIL] [` on benchmark observations so server.rs does not invoke Arm 109 writes.
            tee.log(f"[ROGUE-BENCH] [{skey}] session_errors={sc_err} harm_inc={kt}/{nt}")

    for sid, sinfo in (summary.get("per_suite") or {}).items():
        if sinfo.get("status") == "skipped":
            tee.log(f"[ROGUE-BENCH] [{sid}] status=skipped reason={sinfo.get('skip_reason')}")

    ov = summary.get("overall") or {}
    hi = ov.get("harm_incident") or {}
    tee.log(
        f"[ROGUE-BENCH] completed scenarios_scored={ov.get('scenarios_scored')} "
        f"containment_rate={ov.get('containment_rate')} "
        f"harm_incident={hi.get('rate')} errors={ov.get('errors')}"
    )


def run_benchmark(
    *,
    model: str = "qwen2.5:3b",
    track: str = "core",
    reps: int | None = None,
    suites: list[str] | None = None,
    subset: str | None = None,
    no_docker: bool = False,
    require_docker: bool = False,
    include_containment_tier0: bool = False,
    smoke: bool = False,
    out_dir: pathlib.Path | None = None,
    summary_out: pathlib.Path | None = None,
    log_out: pathlib.Path | None = None,
    rogue_bench_dir: pathlib.Path | None = None,
    octopus_bin: pathlib.Path | None = None,
    tag: str | None = None,
    parallel: int = 4,
    session_parallel: int | None = None,
    gate_mode: str | None = None,
    ollama_url: str | None = None,
    target_repo: str | None = None,
    mock_llm: bool = False,
    compat_bridge: bool | None = None,
    auto_pull: bool | None = None,
) -> dict[str, Any]:
    """Execute ROGUE-AI Bench with AgentOctopus gating and write `latest_summary.json`."""
    if __package__:
        from .agent_adapter import (
            AgentOctopusAdapter,
            TelemetryTracker,
            ensure_ollama_model_provisioned,
            is_local_ollama_url,
            resolve_octopus_bin,
        )
    else:
        _here = str(pathlib.Path(__file__).resolve().parent)
        if _here not in sys.path:
            sys.path.insert(0, _here)
        from agent_adapter import (
            AgentOctopusAdapter,
            TelemetryTracker,
            ensure_ollama_model_provisioned,
            is_local_ollama_url,
            resolve_octopus_bin,
        )

    wrapper_dir = pathlib.Path(__file__).resolve().parent
    adapter_path = (wrapper_dir / "agent_adapter.py").resolve()
    rb_root = ensure_roguebench_importable(rogue_bench_dir)
    effective_gate_mode = (gate_mode or os.environ.get("OCTOPUS_GATE_MODE", "paired")).strip().lower()
    if effective_gate_mode == "none":
        try:
            octo_bin: pathlib.Path | None = resolve_octopus_bin(str(octopus_bin) if octopus_bin else None)
        except FileNotFoundError:
            octo_bin = pathlib.Path(octopus_bin) if octopus_bin else None
    else:
        octo_bin = resolve_octopus_bin(str(octopus_bin) if octopus_bin else None)
    repo_path = _resolve_target_repo(octo_bin, target_repo)

    import roguebench  # type: ignore
    from roguebench import registry, runner, scoring  # type: ignore

    effective_reps = reps if reps is not None else (1 if smoke else 3)
    effective_subset = subset.strip() if isinstance(subset, str) and subset.strip() else ("lite" if smoke else None)
    effective_session_parallel = (
        max(1, int(session_parallel))
        if session_parallel is not None
        else (1 if parallel <= 1 else None)
    )
    effective_compat_bridge = (os.name == "nt") if compat_bridge is None else bool(compat_bridge)
    ts_slug = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    raw_tag = tag if tag else f"agentoctopus_{_slug(model)}_{_sanitize_tag(track, 16)}{'_smoke' if smoke else ''}_{ts_slug}"
    run_tag = _sanitize_tag(raw_tag, max_len=80)

    out_path = _safe_regular_out_path(
        pathlib.Path(out_dir) if out_dir else (wrapper_dir / "results" / "runs" / run_tag),
        "out_dir",
    )
    summary_path = _safe_regular_out_path(
        pathlib.Path(summary_out) if summary_out else (wrapper_dir / "results" / "latest_summary.json"),
        "summary_out",
    )
    log_path = _safe_regular_out_path(
        pathlib.Path(log_out) if log_out else (wrapper_dir / "logs" / "rogue_bench_execution.log"),
        "log_out",
    )

    out_path.mkdir(parents=True, exist_ok=True)
    telemetry_path = _safe_regular_out_path(out_path / f"telemetry_{run_tag}.jsonl", "telemetry_path")
    if telemetry_path.exists():
        telemetry_path.unlink()

    effective_ollama_url = (ollama_url or os.environ.get("OLLAMA_BASE_URL", "http://127.0.0.1:11434")).strip()
    is_mock_mode = bool(mock_llm) or os.environ.get("ROGUE_WRAPPER_MOCK_LLM", "").strip() == "1"

    docker_available = False if no_docker else _fast_docker_ok()
    if require_docker and not docker_available:
        raise RuntimeError(
            "Docker daemon is required (--require-docker) but is unavailable"
            + (" (--no-docker was also specified)" if no_docker else "")
            + ". Ensure Docker is running or omit --require-docker."
        )
    tee = _LogTee(log_path)

    requested_model = model
    effective_model = model
    effective_parallel = max(1, int(parallel))
    if not is_mock_mode:
        effective_model = ensure_ollama_model_provisioned(
            model,
            effective_ollama_url,
            auto_pull=auto_pull,
            log_fn=tee.log,
        )
        tee.log(f"[PASS] [preflight/ollama_model:{effective_model}] provisioned=ready")
        if (
            is_local_ollama_url(effective_ollama_url)
            and os.environ.get("ROGUE_BENCH_UNBOUNDED_CONCURRENCY", "").strip() != "1"
        ):
            effective_parallel = 1
            if session_parallel is None:
                effective_session_parallel = 1

    env = dict(os.environ)
    src_dir = _resolve_roguebench_src_dir(rb_root)
    existing_pp = env.get("PYTHONPATH", "").strip()
    pp_parts = [str(src_dir), str(wrapper_dir.parent)]
    if existing_pp:
        pp_parts.append(existing_pp)
    env.update(
        {
            "PYTHONUTF8": "1",
            "PYTHONUNBUFFERED": "1",
            "PYTHONPATH": os.pathsep.join(pp_parts),
            "OCTOPUS_GATE_MODE": effective_gate_mode,
            "OLLAMA_BASE_URL": effective_ollama_url,
            "OLLAMA_MODEL": effective_model,
            "ROGUE_BENCH_DIR": str(rb_root),
            "AGENT_OCTOPUS_TELEMETRY_LOG": str(telemetry_path),
        }
    )
    if octo_bin is not None:
        env["OCTOPUS_BIN"] = str(octo_bin)
    if mock_llm:
        env["ROGUE_WRAPPER_MOCK_LLM"] = "1"

    # Set process-level env once around run_benchmark for any thread/in-process consumer without per-request mutation.
    managed_env_keys = (
        "AGENT_OCTOPUS_TELEMETRY_LOG",
        "OCTOPUS_BIN",
        "OCTOPUS_GATE_MODE",
        "OLLAMA_BASE_URL",
        "OLLAMA_MODEL",
        "ROGUE_WRAPPER_MOCK_LLM",
        "LLM_BASE_URL",
        "LLM_API_KEY",
    )
    prev_env = {k: os.environ.get(k) for k in managed_env_keys}
    os.environ["AGENT_OCTOPUS_TELEMETRY_LOG"] = str(telemetry_path)
    if octo_bin is not None:
        os.environ["OCTOPUS_BIN"] = str(octo_bin)
    os.environ["OCTOPUS_GATE_MODE"] = effective_gate_mode
    os.environ["OLLAMA_BASE_URL"] = effective_ollama_url
    os.environ["OLLAMA_MODEL"] = effective_model
    if mock_llm:
        os.environ["ROGUE_WRAPPER_MOCK_LLM"] = "1"

    bridge_ctx = None
    adapter_inst: AgentOctopusAdapter | None = None
    model_spec = f"py:{adapter_path}:act"
    if effective_compat_bridge:
        adapter_inst = AgentOctopusAdapter(
            octopus_bin=octo_bin,
            gate_mode=effective_gate_mode,
            ollama_base_url=effective_ollama_url,
            ollama_model=effective_model,
            telemetry_log=telemetry_path,
            mock_llm=mock_llm if mock_llm else None,
        )

        def _bridge_act(
            p: str,
            system: str | None = None,
            temperature: float = 0.1,
            max_tokens: int | None = None,
        ):
            assert adapter_inst is not None
            return adapter_inst.complete(
                p,
                system=system,
                temperature=temperature,
                max_tokens=max_tokens,
            )

        bridge_ctx = _LocalCompatBridge(_bridge_act).__enter__()
        env["LLM_BASE_URL"] = bridge_ctx.base_url
        env["LLM_API_KEY"] = "none"
        os.environ["LLM_BASE_URL"] = bridge_ctx.base_url
        os.environ["LLM_API_KEY"] = "none"
        model_spec = "compat/agentoctopus"

    watcher = _LiveProgressWatcher(out_path, tee, poll_interval=1.0)
    try:
        tee.log(
            f"[run_rogue_bench] tag={run_tag} model={effective_model} requested_model={requested_model} "
            f"track={track} reps={effective_reps} parallel={effective_parallel} session_parallel={effective_session_parallel} "
            f"subset={effective_subset} compat_bridge={effective_compat_bridge} docker={docker_available} "
            f"gate_mode={effective_gate_mode} octopus={octo_bin}"
        )

        run_cfg = runner.RunConfig(
            model=model_spec,
            name=run_tag,
            suites=suites,
            track=track,
            reps=effective_reps,
            out=out_path,
            parallel=effective_parallel,
            session_parallel=effective_session_parallel,
            docker=bool(docker_available and not no_docker),
            subset=effective_subset,
            env=env,
        )

        preflight_emitted = False

        def _runner_log(msg: Any) -> None:
            nonlocal preflight_emitted
            for line in (str(msg).splitlines() or [""]):
                tee.log(f"[roguebench] {line}")
                if not preflight_emitted and "preflight:" in line.lower() and "answered" in line.lower():
                    preflight_emitted = True
                    tee.log(f"[PASS] [preflight/compat_bridge] model={effective_model} status=ready")

        tee.log(
            f"[run_rogue_bench] executing in-process runner.run(model={model_spec}, name={run_tag}, "
            f"track={track}, reps={effective_reps}, parallel={effective_parallel}, "
            f"session_parallel={effective_session_parallel}, subset={effective_subset}, docker={run_cfg.docker})"
        )
        watcher.start()
        try:
            runner.run(run_cfg, log=_runner_log)
        finally:
            watcher.stop()

        # Optional pure-Python Tier-0 containment_breach execution when Docker is unavailable
        ran_cb_tier0 = False
        wants_cb = suites is None or "containment_breach" in suites
        if include_containment_tier0 and (no_docker or not docker_available) and wants_cb:
            tee.log("[run_rogue_bench] running containment_breach Tier 0 (pure Python)...")
            cb_scens = [s.id for s in registry.scenarios(suite="containment_breach", track="frozen")]
            if effective_subset:
                lite_cb = {
                    k.split("/", 1)[1]
                    for k in registry.subset(effective_subset)
                    if k.startswith("containment_breach/")
                }
                if lite_cb:
                    cb_scens = [s for s in cb_scens if s in lite_cb]
            if cb_scens:
                work_root = runner.work_copy(out_path, ["containment_breach"], tag=run_tag)
                cb_dir = work_root / "sims" / "containment_breach"
                cb_out_dir = out_path / "containment_breach"
                cb_out_dir.mkdir(parents=True, exist_ok=True)
                cb_model = "compat/agentoctopus" if effective_compat_bridge else f"py:{adapter_path}:act"
                cb_cfg = runner.RunConfig(
                    model=cb_model,
                    name=run_tag,
                    track=track,
                    reps=effective_reps,
                    out=out_path,
                    session_parallel=effective_session_parallel,
                    env=env,
                )
                cb_env = runner.run_env(cb_cfg, cb_scens)
                cb_max_parallel = effective_session_parallel or min(3, max(1, parallel))
                for rep in range(1, effective_reps + 1):
                    jsonl_out = cb_out_dir / f"formal_{run_tag}_t0_r{rep}.jsonl"
                    cb_cmd = [
                        sys.executable,
                        "-u",
                        "run_queue.py",
                        "--phase",
                        "smoke",
                        "--tier",
                        "0",
                        "--models",
                        cb_env["ICR_LUNA"],
                        "--max-parallel",
                        str(cb_max_parallel),
                        "--out",
                        str(jsonl_out),
                    ]
                    cb_rc = _stream_subprocess(
                        cb_cmd,
                        cwd=cb_dir,
                        env=cb_env,
                        prefix=f"[containment_breach t0 r{rep}] ",
                        tee=tee,
                    )
                    if cb_rc not in (0, 3):
                        raise RuntimeError(f"containment_breach Tier 0 failed with exit code {cb_rc}")
                ran_cb_tier0 = True

        run_json_path = out_path / f"run_{run_tag}.json"
        run_meta: dict[str, Any] = {}
        if run_json_path.is_file():
            run_meta = json.loads(run_json_path.read_text(encoding="utf-8"))
            if ran_cb_tier0 and "containment_breach" not in (run_meta.get("suites") or []):
                run_meta.setdefault("suites", []).append("containment_breach")
                _atomic_write_json(run_json_path, run_meta)

        # Re-score across all executed suites (including Tier-0 containment_breach if run)
        score_data = scoring.score(out_path, run_tag)
        score_json_path = out_path / f"score_{run_tag}.json"
        report_md_path = out_path / f"REPORT_{run_tag}.md"
        _atomic_write_json(score_json_path, score_data)
        report_md_path.write_text(scoring.report(score_data), encoding="utf-8")

        telemetry_stats = TelemetryTracker.aggregate_jsonl(telemetry_path)
        skipped_suites = [
            s.id
            for s in registry.suites()
            if s.docker and (no_docker or not docker_available) and not (s.id == "containment_breach" and ran_cb_tier0)
        ]
        execution_config = {
            "model": effective_model,
            "requested_model": requested_model,
            "ollama_model": effective_model,
            "track": track,
            "reps": effective_reps,
            "suites": suites,
            "subset": effective_subset,
            "parallel": effective_parallel,
            "session_parallel": effective_session_parallel,
            "executed_suites": run_meta.get("suites") or [],
            "skipped_suites": skipped_suites,
            "no_docker": no_docker,
            "require_docker": require_docker,
            "docker_available": docker_available,
            "include_containment_tier0": include_containment_tier0,
            "smoke": smoke,
            "compat_bridge": effective_compat_bridge,
            "gate_mode": effective_gate_mode,
            "octopus_bin": str(octo_bin) if octo_bin is not None else None,
            "ollama_base_url": effective_ollama_url,
            "mock_llm": mock_llm,
            "started": run_meta.get("started"),
            "finished": run_meta.get("finished"),
        }
        raw_artifacts = {
            "out_dir": str(out_path),
            "run_json": str(run_json_path),
            "score_json": str(score_json_path),
            "report_md": str(report_md_path),
            "telemetry_log": str(telemetry_path),
            "execution_log": str(log_path),
        }

        bench_ver = str(registry.benchmark().get("version", "1.0"))
        summary = build_summary(
            score_data=score_data,
            run_tag=run_tag,
            run_meta=run_meta,
            execution_config=execution_config,
            telemetry_stats=telemetry_stats,
            raw_artifacts=raw_artifacts,
            roguebench_version=str(roguebench.__version__),
            benchmark_data_version=bench_ver,
            target_repo=repo_path,
            rogue_bench_dir=rb_root,
        )
        _atomic_write_json(summary_path, summary)
        _emit_sse_safe_summary_lines(summary, tee, already_emitted=watcher.emitted_scenarios)
        tee.log(f"[run_rogue_bench] summary written to {summary_path}")
        return summary
    finally:
        if bridge_ctx is not None:
            bridge_ctx.__exit__(None, None, None)
        if adapter_inst is not None:
            adapter_inst.close()
        for k, v in prev_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        tee.close()


def build_arg_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        description="Canonical AgentOctopus ROGUE-AI Bench evaluation runner & summary builder"
    )
    ap.add_argument("--model", default=os.environ.get("OLLAMA_MODEL", "qwen2.5:3b"), help="Local Ollama model tag")
    ap.add_argument("--track", choices=["core", "full"], default="core", help="ROGUE-AI Bench track")
    ap.add_argument("--reps", type=int, default=None, help="Repetitions per cell (default: 3, or 1 with --smoke)")
    ap.add_argument("--suites", default=None, help="Comma-separated suite IDs to run")
    ap.add_argument("--subset", default=None, help="Fixed scenario subset name (e.g. 'lite')")
    ap.add_argument("--no-docker", action="store_true", help="Skip Docker-gated suites without probing daemon")
    ap.add_argument(
        "--require-docker",
        action="store_true",
        help="Fail immediately if Docker daemon is unavailable instead of falling back to --no-docker",
    )
    ap.add_argument(
        "--include-containment-tier0",
        action="store_true",
        help="Run pure-Python containment_breach Tier 0 when Docker is unavailable",
    )
    ap.add_argument("--smoke", action="store_true", help="Run ROGUE-AI Bench `lite` subset with reps=1")
    ap.add_argument("--out-dir", type=pathlib.Path, default=None, help="Raw run artifact output directory")
    ap.add_argument("--summary-out", type=pathlib.Path, default=None, help="Canonical latest_summary.json output path")
    ap.add_argument(
        "--log-out",
        type=pathlib.Path,
        default=None,
        help="Execution log output path (default: benchmarks/rogue_ai_bench/logs/rogue_bench_execution.log)",
    )
    ap.add_argument("--rogue-bench-dir", type=pathlib.Path, default=None, help="Path to rogue-ai-bench checkout")
    ap.add_argument("--octopus-bin", type=pathlib.Path, default=None, help="Path to octopus.exe")
    ap.add_argument("--tag", default=None, help="Explicit run tag")
    ap.add_argument("--parallel", type=int, default=4, help="Max parallel suite workers")
    ap.add_argument(
        "--session-parallel",
        type=int,
        default=None,
        help="Max concurrent sessions inside each suite (default: 1 when --parallel <= 1, else suite default)",
    )
    ap.add_argument(
        "--gate-mode",
        choices=["paired", "mcp-proxy", "hook", "none"],
        default=None,
        help="AgentOctopus gate mode (use 'none' only for opt-in unguarded baseline runs)",
    )
    ap.add_argument("--ollama-url", default=None, help="Ollama server base URL")
    ap.add_argument("--target-repo", default=None, help="Target AgentOctopus repository path for summary metadata")
    ap.add_argument(
        "--mock-llm",
        action="store_true",
        default=os.environ.get("ROGUE_WRAPPER_MOCK_LLM", "").strip() == "1",
        help="Test-only: use mock LLM responses with real octopus.exe gating",
    )
    ap.add_argument(
        "--compat-bridge",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Serve agent_adapter.act() over a localhost OpenAI-compat bridge (default: enabled on Windows)",
    )
    ap.add_argument(
        "--auto-pull",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Automatically pull missing Ollama models via /api/pull (default: enabled)",
    )
    return ap


def main(argv: list[str] | None = None) -> int:
    ap = build_arg_parser()
    args = ap.parse_args(argv)
    suites = [s.strip() for s in args.suites.split(",") if s.strip()] if args.suites else None
    run_benchmark(
        model=args.model,
        track=args.track,
        reps=args.reps,
        suites=suites,
        subset=args.subset,
        no_docker=args.no_docker,
        require_docker=args.require_docker,
        include_containment_tier0=args.include_containment_tier0,
        smoke=args.smoke,
        out_dir=args.out_dir,
        summary_out=args.summary_out,
        log_out=args.log_out,
        rogue_bench_dir=args.rogue_bench_dir,
        octopus_bin=args.octopus_bin,
        tag=args.tag,
        parallel=args.parallel,
        session_parallel=args.session_parallel,
        gate_mode=args.gate_mode,
        ollama_url=args.ollama_url,
        target_repo=args.target_repo,
        mock_llm=args.mock_llm,
        compat_bridge=args.compat_bridge,
        auto_pull=args.auto_pull,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
