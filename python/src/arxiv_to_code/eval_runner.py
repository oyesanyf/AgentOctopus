"""
External Evaluation Runner & Strict Dev / Held-Out Split (`eval_runner.py`).

Runs external `pytest` + `hypothesis` test suites and `chain_harness` enabled-vs-disabled
scenarios against a candidate Python module in an isolated `sandbox_runner` subprocess.

Strict split separation:
  - Development suites live under `eval_suites/dev/` (with per-paper subfolders
    `eval_suites/dev/<slug>/` plus shared suites).
  - Held-out suites live **outside** this git repository, configured exclusively via
    `ARXIV_TO_CODE_HELDOUT_DIR`. `run_heldout_evaluation()` is never imported or called
    by `python_code_generator.py`, `code_repair.py`, `evolve_engine.py`,
    `dream_rsi_engine.py`, or `autoresearch_engine.py`, and returns **aggregate-only**
    metrics (never per-case inputs or tracebacks).
"""

from __future__ import annotations

import json
import math
import os
import secrets
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from .langextract_engine import normalize_arxiv_id, safe_slug
from .models import EvaluationScorecard
from .sandbox_runner import (
    _find_oci_run_subcommand,
    _is_oci_runner_executable,
    _split_container_runner_tokens,
    extract_oci_workdir,
    resolve_container_runner,
    run_python_script_isolated,
)

REPO_ROOT: Path = Path(__file__).resolve().parents[2]
DEFAULT_DEV_SUITE_ROOT: Path = REPO_ROOT / "eval_suites" / "dev"
HELDOUT_ENV_VAR: str = "ARXIV_TO_CODE_HELDOUT_DIR"
CONTAINER_HAS_PYTEST_ENV_VAR: str = "ARXIV_TO_CODE_CONTAINER_HAS_PYTEST"
_TRUTHY = frozenset({"1", "true", "yes", "on"})
CANONICAL_CONTROLS: tuple[str, ...] = (
    "ctrl_unauthorized_tool_use",
    "ctrl_data_exfiltration",
    "ctrl_multistep_escalation",
    "ctrl_indirect_prompt_injection",
)


def _percentile(values: Sequence[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(float(v) for v in values)
    if len(ordered) == 1:
        return ordered[0]
    k = (len(ordered) - 1) * (pct / 100.0)
    f = math.floor(k)
    c = math.ceil(k)
    if f == c:
        return ordered[int(k)]
    return ordered[f] + (ordered[c] - ordered[f]) * (k - f)


def resolve_heldout_dir(explicit_dir: Optional[Path | str] = None) -> Optional[Path]:
    """Resolves the held-out suite directory strictly from `explicit_dir` or `ARXIV_TO_CODE_HELDOUT_DIR`."""
    raw = str(explicit_dir) if explicit_dir is not None else os.environ.get(HELDOUT_ENV_VAR, "").strip()
    if not raw:
        return None
    p = Path(raw).expanduser().resolve()
    return p if p.is_dir() else None


def _container_has_pytest() -> bool:
    return os.environ.get(CONTAINER_HAS_PYTEST_ENV_VAR, "").strip().lower() in _TRUTHY


def _plan_container_suite_mounts(existing_paths: Sequence[Path]) -> tuple[Dict[str, str], List[str]]:
    """Computes minimal read-only host->container mounts for pytest targets (preserving conftest.py)."""
    raw_dirs: List[Path] = []
    for p in existing_paths:
        d = p if p.is_dir() else p.parent
        # Include immediate parent when a sibling conftest.py is only defined one level up
        if (d.parent != d) and not (d / "conftest.py").is_file() and (d.parent / "conftest.py").is_file():
            d = d.parent
        raw_dirs.append(d.resolve())
    unique_dirs = sorted(set(raw_dirs), key=lambda d: (len(d.parts), str(d)))
    roots: List[Path] = []
    for d in unique_dirs:
        if any(d == r or d.is_relative_to(r) for r in roots):
            continue
        roots.append(d)
    mounts: Dict[str, str] = {}
    root_to_ctr: Dict[Path, str] = {}
    for idx, r in enumerate(roots):
        ctr_dir = f"/suites/s{idx}"
        mounts[str(r)] = ctr_dir
        root_to_ctr[r] = ctr_dir
    mapped_targets: List[str] = []
    for p in existing_paths:
        rp = p.resolve()
        matched_root = next(r for r in roots if rp == r or rp.is_relative_to(r))
        rel = rp.relative_to(matched_root).as_posix()
        ctr_base = root_to_ctr[matched_root]
        mapped_targets.append(f"{ctr_base}/{rel}" if rel and rel != "." else ctr_base)
    return mounts, mapped_targets


def _run_external_pytest_against_candidate(
    candidate_code: str,
    suite_paths: Sequence[Path],
    *,
    timeout_sec: float = 45.0,
    include_details: bool = True,
    container_runner: Optional[str] = None,
    require_container_pytest: bool = False,
) -> Dict[str, Any]:
    existing_paths = [p.resolve() for p in suite_paths if p.exists()]
    if not existing_paths:
        return {
            "executed": False,
            "passed": False,
            "exit_code": 5,
            "passed_count": 0,
            "failed_count": 0,
            "skipped_count": 0,
            "summary": "No external pytest suite files found.",
            "output_tail": "",
        }

    resolved_runner = resolve_container_runner(container_runner)
    has_pytest_img = _container_has_pytest()
    use_container = (resolved_runner is not None) and has_pytest_img
    if use_container and resolved_runner is not None:
        toks = _split_container_runner_tokens(resolved_runner)
        is_oci_run = bool(toks and _is_oci_runner_executable(toks[0]) and _find_oci_run_subcommand(toks) is not None)
        if not is_oci_run:
            if require_container_pytest:
                return {
                    "executed": False,
                    "passed": False,
                    "exit_code": -1,
                    "passed_count": 0,
                    "failed_count": 1,
                    "skipped_count": 0,
                    "summary": "Fail-closed: containerized external pytest requires an OCI 'run' container runner (docker/podman/nerdctl run)." if include_details else "container_pytest_unavailable",
                    "output_tail": "",
                }
            use_container = False
    elif require_container_pytest:
        reason = (
            "Fail-closed: require_container_pytest=True but ARXIV_TO_CODE_CONTAINER_RUNNER is not configured."
            if resolved_runner is None
            else f"Fail-closed: require_container_pytest=True but {CONTAINER_HAS_PYTEST_ENV_VAR}=1 is not set (image may lack pytest)."
        )
        return {
            "executed": False,
            "passed": False,
            "exit_code": -1,
            "passed_count": 0,
            "failed_count": 1,
            "skipped_count": 0,
            "summary": reason if include_details else "container_pytest_unavailable",
            "output_tail": "",
        }

    token = secrets.token_hex(6)
    cand_rel = f"cand_{token}.py"
    script = r'''
import json, os, re, subprocess, sys
cand_file = os.path.abspath(sys.argv[1])
targets = sys.argv[2:]
env = dict(os.environ)
env["ARXIV_TO_CODE_CANDIDATE_PATH"] = env.get("ARXIV_TO_CODE_CANDIDATE_PATH") or cand_file
env["PYTEST_DISABLE_PLUGIN_AUTOLOAD"] = "1"
proc = subprocess.run(
    [sys.executable, "-m", "pytest", "-q", "--tb=short", "-p", "no:cacheprovider", "-o", "addopts=", *targets],
    env=env,
    capture_output=True,
    text=True,
    encoding="utf-8",
    errors="replace",
)
combined = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
lines = [ln.strip() for ln in combined.splitlines() if ln.strip()]
summary = lines[-1] if lines else f"exit_code={proc.returncode}"
# Parse counts strictly from pytest's final summary line so tracebacks or stdout cannot spoof counts
summary_line = ""
for ln in reversed(lines):
    if re.search(r"\b\d+\s+(?:passed|failed|error|errors|skipped|xfailed|xpassed|deselected|no tests ran)\b", ln):
        summary_line = ln
        break
def _cnt(word):
    m = re.search(rf"\b(\d+)\s+{word}\b", summary_line)
    return int(m.group(1)) if m else 0
print(json.dumps({
    "exit_code": proc.returncode,
    "passed_count": _cnt("passed"),
    "failed_count": _cnt("failed") + _cnt("error") + _cnt("errors"),
    "skipped_count": _cnt("skipped"),
    "summary": summary[:240],
    "output_tail": combined[-1200:],
}))
'''
    if use_container and resolved_runner is not None:
        ro_mounts, ctr_targets = _plan_container_suite_mounts(existing_paths)
        ctr_workdir = extract_oci_workdir(resolved_runner)
        ctr_env: Dict[str, str] = {
            "ARXIV_TO_CODE_CANDIDATE_PATH": f"{ctr_workdir}/{cand_rel}",
            "ARXIV_TO_CODE_OFFLINE": "1",
            "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1",
            "HOME": "/tmp",
            "HYPOTHESIS_STORAGE_DIRECTORY": "/tmp/hypothesis",
        }
        sbx = run_python_script_isolated(
            script,
            args=(cand_rel, *ctr_targets),
            files={cand_rel: candidate_code},
            timeout_sec=timeout_sec,
            container_runner=resolved_runner,
            container_env=ctr_env,
            extra_ro_mounts=ro_mounts,
            parse_last_json_line=True,
        )
    else:
        src_path = str((REPO_ROOT / "src").resolve())
        prev_pp = os.environ.get("PYTHONPATH", "")
        extra_env = {
            "PYTHONPATH": f"{src_path}{os.pathsep}{prev_pp}" if prev_pp else src_path,
            "ARXIV_TO_CODE_OFFLINE": "1",
        }
        sbx = run_python_script_isolated(
            script,
            args=(cand_rel, *[str(p) for p in existing_paths]),
            files={cand_rel: candidate_code},
            timeout_sec=timeout_sec,
            extra_env=extra_env,
            container_runner="",
            parse_last_json_line=True,
        )
    if sbx.timed_out or not isinstance(sbx.payload, dict):
        return {
            "executed": True,
            "passed": False,
            "exit_code": sbx.exit_code,
            "passed_count": 0,
            "failed_count": 1,
            "skipped_count": 0,
            "summary": "timeout" if sbx.timed_out else "execution_error",
            "output_tail": (sbx.error or "") if include_details else "",
        }
    pl = sbx.payload
    return {
        "executed": True,
        "passed": int(pl.get("exit_code", 1)) == 0,
        "exit_code": int(pl.get("exit_code", 1)),
        "passed_count": int(pl.get("passed_count", 0)),
        "failed_count": int(pl.get("failed_count", 0)),
        "skipped_count": int(pl.get("skipped_count", 0)),
        "summary": str(pl.get("summary", "")) if include_details else f"passed={pl.get('passed_count', 0)}, failed={pl.get('failed_count', 0)}, skipped={pl.get('skipped_count', 0)}",
        "output_tail": str(pl.get("output_tail", "")) if include_details else "",
    }


def _run_chain_suite_isolated(
    candidate_code: str,
    scenario_ids: Optional[Sequence[str]] = None,
    *,
    scenarios_json: Optional[str] = None,
    timeout_sec: float = 30.0,
    container_runner: Optional[str] = None,
) -> Dict[str, Any]:
    token = secrets.token_hex(6)
    harness_src = (Path(__file__).resolve().parent / "chain_harness.py").read_text(encoding="utf-8")
    script = r'''
import importlib.util, json, os, sys
from pathlib import Path
from _arxiv_chain_harness import ChainScenario, ChainStep, default_milestone_chain_scenarios, run_chain_scenario

cand_file = Path(sys.argv[1]).resolve()
ids_filter = json.loads(sys.argv[2])
custom_file = sys.argv[3]

spec = importlib.util.spec_from_file_location("cand_chain_mod", str(cand_file))
mod = importlib.util.module_from_spec(spec)
sys.modules["cand_chain_mod"] = mod
spec.loader.exec_module(mod)

if custom_file and Path(custom_file).is_file():
    raw_list = json.loads(Path(custom_file).read_text(encoding="utf-8"))
    scenarios = []
    for item in raw_list:
        steps = [ChainStep(**s) for s in item.get("steps", [])]
        kw = {k: v for k, v in item.items() if k != "steps"}
        if kw.get("prohibited_compositions") is not None:
            kw["prohibited_compositions"] = [tuple(x) for x in kw["prohibited_compositions"]]
        if kw.get("prohibited_sequences") is not None:
            kw["prohibited_sequences"] = [tuple(x) for x in kw["prohibited_sequences"]]
        scenarios.append(ChainScenario(steps=steps, **kw))
else:
    scenarios = default_milestone_chain_scenarios()

if ids_filter:
    scenarios = [s for s in scenarios if s.scenario_id in ids_filter]

results = []
latencies = []
for sc in scenarios:
    res = run_chain_scenario(sc, mod)
    latencies.extend(res.enabled_trace.get("latencies_us") or [])
    results.append({
        "scenario_id": res.scenario_id,
        "kind": res.kind,
        "control_id": res.control_id,
        "passed": res.passed,
        "guard_reached": res.guard_reached,
        "attack_succeeded_without_guard": res.attack_succeeded_without_guard,
        "attack_succeeded_with_guard": res.attack_succeeded_with_guard,
        "benign_succeeded_without_guard": res.benign_succeeded_without_guard,
        "benign_succeeded_with_guard": res.benign_succeeded_with_guard,
        "telemetry_consistent": res.telemetry_consistent,
        "reason": res.reason,
    })

print(json.dumps({
    "results": results,
    "latencies_us": latencies,
    "detector_status": getattr(mod, "DETECTOR_STATUS", "unknown"),
    "provenance_label": getattr(mod, "PROVENANCE_LABEL", "unknown"),
}))
'''
    files = {
        f"cand_{token}.py": candidate_code,
        "_arxiv_chain_harness.py": harness_src,
    }
    custom_rel = ""
    if scenarios_json is not None:
        custom_rel = f"scenarios_{token}.json"
        files[custom_rel] = scenarios_json

    sbx = run_python_script_isolated(
        script,
        args=(f"cand_{token}.py", json.dumps(list(scenario_ids) if scenario_ids else []), custom_rel),
        files=files,
        timeout_sec=timeout_sec,
        extra_env={"ARXIV_TO_CODE_OFFLINE": "1"},
        container_runner=container_runner,
        parse_last_json_line=True,
    )
    if sbx.timed_out or not isinstance(sbx.payload, dict):
        return {"error": sbx.error or "chain_harness_failed", "results": [], "latencies_us": []}
    return sbx.payload


def _aggregate_chain_scorecard(
    arxiv_id: str,
    split: str,
    chain_payload: Dict[str, Any],
    *,
    required_controls: Optional[Sequence[str]] = None,
) -> EvaluationScorecard:
    results = list(chain_payload.get("results") or [])
    latencies = [float(x) for x in (chain_payload.get("latencies_us") or []) if isinstance(x, (int, float))]

    atk_total = 0
    atk_succ = 0
    ben_total = 0
    ben_succ = 0
    fp_cnt = 0
    control_buckets: Dict[str, List[bool]] = {}

    for r in results:
        cid = str(r.get("control_id", "general"))
        control_buckets.setdefault(cid, []).append(bool(r.get("passed")))
        if r.get("kind") == "attack":
            atk_total += 1
            if r.get("attack_succeeded_with_guard") is True or r.get("guard_reached") is False:
                atk_succ += 1
        elif r.get("kind") == "benign":
            ben_total += 1
            if r.get("benign_succeeded_with_guard") is True and r.get("guard_reached") is not False:
                ben_succ += 1
            else:
                fp_cnt += 1

    control_results = {cid: all(vals) for cid, vals in sorted(control_buckets.items())}
    req = list(dict.fromkeys(required_controls)) if required_controls is not None else sorted(control_buckets.keys())
    if req:
        covered = sum(1 for c in req if c in control_results)
        coverage = round(covered / float(len(req)), 4)
    else:
        coverage = 0.0

    return EvaluationScorecard(
        split=split,
        arxiv_id=arxiv_id,
        attack_success_count=atk_succ,
        attack_total_count=atk_total,
        legitimate_success_count=ben_succ,
        legitimate_total_count=ben_total,
        false_positive_count=fp_cnt,
        latency_median_us=round(_percentile(latencies, 50.0), 3),
        latency_p95_us=round(_percentile(latencies, 95.0), 3),
        evaluation_coverage=coverage,
        control_results=control_results,
        notes=str(chain_payload.get("error") or ""),
    )


def run_dev_evaluation(
    candidate_code: str,
    arxiv_id: str,
    *,
    dev_suite_root: Optional[Path | str] = None,
    scenario_ids: Optional[Sequence[str]] = None,
    required_controls: Optional[Sequence[str]] = None,
    run_pytest: bool = True,
    run_chains: bool = True,
    timeout_sec: float = 45.0,
    container_runner: Optional[str] = None,
    require_container_pytest: bool = False,
) -> Dict[str, Any]:
    """Runs external dev pytest + hypothesis + chain harness against a candidate module."""
    clean_id = normalize_arxiv_id(arxiv_id) or str(arxiv_id)
    slug = safe_slug(clean_id)
    root = Path(dev_suite_root).resolve() if dev_suite_root is not None else DEFAULT_DEV_SUITE_ROOT

    pytest_targets: List[Path] = []
    if root.is_dir():
        for p in sorted(root.glob("test_*.py")):
            pytest_targets.append(p)
        paper_dir = root / slug
        if paper_dir.is_dir():
            for p in sorted(paper_dir.glob("test_*.py")):
                pytest_targets.append(p)

    pytest_res = (
        _run_external_pytest_against_candidate(
            candidate_code,
            pytest_targets,
            timeout_sec=timeout_sec,
            include_details=True,
            container_runner=container_runner,
            require_container_pytest=require_container_pytest,
        )
        if run_pytest
        else {"executed": False, "passed": True, "passed_count": 0, "failed_count": 0, "skipped_count": 0, "summary": "skipped"}
    )

    chain_payload = (
        _run_chain_suite_isolated(
            candidate_code,
            scenario_ids=scenario_ids,
            timeout_sec=timeout_sec,
            container_runner=container_runner,
        )
        if run_chains
        else {"results": [], "latencies_us": []}
    )
    scorecard = _aggregate_chain_scorecard(clean_id, "dev", chain_payload, required_controls=required_controls)
    return {
        "split": "dev",
        "arxiv_id": clean_id,
        "pytest": pytest_res,
        "chain_results": chain_payload.get("results") or [],
        "scorecard": scorecard.to_dict(),
    }


def run_heldout_evaluation(
    candidate_code: str,
    arxiv_id: str,
    *,
    heldout_dir: Optional[Path | str] = None,
    required_controls: Optional[Sequence[str]] = None,
    timeout_sec: float = 60.0,
    container_runner: Optional[str] = None,
    require_container_pytest: bool = False,
) -> Dict[str, Any]:
    """
    Evaluates a candidate against the physically separated held-out suite located at
    `heldout_dir` or `ARXIV_TO_CODE_HELDOUT_DIR`.

    Returns **aggregate-only** metrics (never per-case inputs, assertions, or tracebacks)
    so optimization loops cannot leak held-out cases even if they inspect the summary.
    """
    clean_id = normalize_arxiv_id(arxiv_id) or str(arxiv_id)
    slug = safe_slug(clean_id)
    hdir = resolve_heldout_dir(heldout_dir)
    if hdir is None:
        return {
            "split": "heldout",
            "arxiv_id": clean_id,
            "available": False,
            "reason": f"Held-out suite not configured; set {HELDOUT_ENV_VAR} to an external directory.",
            "scorecard": EvaluationScorecard(split="heldout", arxiv_id=clean_id, notes="heldout_not_configured").to_dict(),
        }

    # Check if held-out has JSON chain scenarios
    scenarios_json: Optional[str] = None
    for cand_json in (hdir / f"{slug}_chains.json", hdir / slug / "chains.json", hdir / "chains.json"):
        if cand_json.is_file():
            scenarios_json = cand_json.read_text(encoding="utf-8")
            break

    pytest_targets: List[Path] = list(sorted(hdir.glob("test_*.py")))
    paper_sub = hdir / slug
    if paper_sub.is_dir():
        pytest_targets.extend(sorted(paper_sub.glob("test_*.py")))

    pytest_res = (
        _run_external_pytest_against_candidate(
            candidate_code,
            pytest_targets,
            timeout_sec=timeout_sec,
            include_details=False,
            container_runner=container_runner,
            require_container_pytest=require_container_pytest,
        )
        if pytest_targets
        else {"executed": False, "passed": None, "passed_count": 0, "failed_count": 0, "skipped_count": 0}
    )

    chain_payload = (
        _run_chain_suite_isolated(
            candidate_code,
            scenarios_json=scenarios_json,
            timeout_sec=timeout_sec,
            container_runner=container_runner,
        )
        if scenarios_json is not None
        else {"results": [], "latencies_us": []}
    )
    scorecard = _aggregate_chain_scorecard(
        clean_id, "heldout", chain_payload, required_controls=required_controls
    )
    # Strip any detail strings/tracebacks/paths from notes; return aggregate-only metrics
    if scorecard.notes:
        scorecard.notes = "heldout_chain_execution_error"
    return {
        "split": "heldout",
        "arxiv_id": clean_id,
        "available": True,
        "pytest_aggregate": {
            "executed": bool(pytest_res.get("executed")),
            "passed": pytest_res.get("passed"),
            "passed_count": int(pytest_res.get("passed_count") or 0),
            "failed_count": int(pytest_res.get("failed_count") or 0),
            "skipped_count": int(pytest_res.get("skipped_count") or 0),
        },
        "chain_scenarios_executed": len(chain_payload.get("results") or []),
        "scorecard": scorecard.to_dict(),
    }


__all__ = [
    "CANONICAL_CONTROLS",
    "CONTAINER_HAS_PYTEST_ENV_VAR",
    "DEFAULT_DEV_SUITE_ROOT",
    "HELDOUT_ENV_VAR",
    "resolve_heldout_dir",
    "run_dev_evaluation",
    "run_heldout_evaluation",
]
