"""
Multi-Ecosystem Formal Verification Orchestrator (`multi_prover_orchestrator.py`).

Coordinates all 8 formal verification & SMT code-verification ecosystems:
  1. `lean4`    : Lean 4.36.0 + Lake + PaperLib/Mathlib + CSLib + SciLean + Lean `--run` diff
  2. `rocq`     : Rocq Prover >= 9.0 + MathComp (`ssreflect`) + Opam/Dune + `coqchk`
  3. `isabelle` : Isabelle/HOL LCF kernel + Archive of Formal Proofs (AFP) + `isabelle build`
  4. `fstar`    : F* (`fstar.exe --warn_error @241`) + Z3 + Low*/HACL* machine-word refinements
  5. `dafny`    : Dafny 4 + Z3 VCs + `dafny translate py`/`rs` 100-case differential oracle
  6. `verus`    : Verus (`verus! { ... }`) + Z3 4.16 deductive Rust verification
  7. `kani`     : Kani (`#[kani::proof]`) + CBMC symbolic bit-precise Rust model checker
  8. `aeneas`   : Charon (Rust MIR -> LLBC) + Aeneas (`-backend lean`) -> Lean 4 / Lake
"""

from __future__ import annotations

import concurrent.futures
import json
import os
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .models import PaperSpecification
from .proof_obligations import (
    ProverVerificationResult,
    extract_proof_obligations,
)
from .verifier_provisioner import (
    detect_all_verifiers,
    get_verifier_cache_dir,
    resolve_requested_backends,
)
from .verifiers import (
    detect_rust_verifier_engine,
    run_rust_verifier_engine_verify,
    verify_with_aeneas,
    verify_with_dafny,
    verify_with_fstar,
    verify_with_isabelle,
    verify_with_kani,
    verify_with_lean_ecosystem,
    verify_with_rocq,
    verify_with_verus,
)

# Backends that routinely spin up Docker Desktop containers on Windows/macOS.
_DOCKER_HEAVY_BACKENDS = frozenset({"rocq", "isabelle", "kani", "aeneas"})
_VERIFIER_STATUS_CACHE: Optional[Tuple[float, Dict[str, Any]]] = None
_VERIFIER_STATUS_CACHE_LOCK = threading.Lock()


def _get_cached_verifier_status(ttl_sec: float = 120.0) -> Dict[str, Any]:
    global _VERIFIER_STATUS_CACHE
    now = time.monotonic()
    with _VERIFIER_STATUS_CACHE_LOCK:
        if _VERIFIER_STATUS_CACHE is not None and (now - _VERIFIER_STATUS_CACHE[0]) < ttl_sec:
            return _VERIFIER_STATUS_CACHE[1]
    status = detect_all_verifiers()
    with _VERIFIER_STATUS_CACHE_LOCK:
        _VERIFIER_STATUS_CACHE = (now, status)
    return status


def _compute_n_version_consensus(
    results: Dict[str, ProverVerificationResult],
) -> Dict[str, Any]:
    """
    Cross-checks canonical 48-vector boolean outputs across all independent executable
    oracles produced during a verification run:
      - `python_candidate` (from Dafny or Lean differential harness)
      - `dafny_py` (`dafny translate py` Z3-proven oracle)
      - `dafny_rs` (`dafny translate rs` + `rustc` native oracle)
      - `lean4_run` (`lean --run` kernel-typechecked oracle)
    """
    oracle_vectors: Dict[str, List[bool]] = {}

    dafny_res = results.get("dafny")
    if dafny_res is not None and isinstance(dafny_res.differential_conformance, dict):
        d_diff = dafny_res.differential_conformance
        py_vec = d_diff.get("python_canonical_outputs")
        if isinstance(py_vec, list) and py_vec:
            oracle_vectors["python_candidate"] = [bool(x) for x in py_vec]
        dfy_py_vec = d_diff.get("dafny_py_canonical_outputs")
        if isinstance(dfy_py_vec, list) and dfy_py_vec:
            oracle_vectors["dafny_py"] = [bool(x) for x in dfy_py_vec]
        rs_diff = d_diff.get("dafny_rs_oracle")
        if isinstance(rs_diff, dict):
            rs_vec = rs_diff.get("rust_outputs")
            if isinstance(rs_vec, list) and rs_vec:
                oracle_vectors["dafny_rs"] = [bool(x) for x in rs_vec]

    lean_res = results.get("lean4")
    if lean_res is not None and isinstance(lean_res.differential_conformance, dict):
        l_diff = lean_res.differential_conformance
        lean_vec = l_diff.get("lean_canonical_outputs")
        if isinstance(lean_vec, list) and lean_vec:
            oracle_vectors["lean4_run"] = [bool(x) for x in lean_vec]
        if "python_candidate" not in oracle_vectors:
            l_py_vec = l_diff.get("python_canonical_outputs")
            if isinstance(l_py_vec, list) and l_py_vec:
                oracle_vectors["python_candidate"] = [bool(x) for x in l_py_vec]

    names = list(oracle_vectors.keys())
    if len(names) < 2:
        return {
            "oracles_compared": names,
            "vector_count": len(oracle_vectors[names[0]]) if names else 0,
            "all_agreed": True,
            "mismatches": [],
        }

    ref_name = names[0]
    ref_vec = oracle_vectors[ref_name]
    mismatches: List[str] = []
    for other_name in names[1:]:
        other_vec = oracle_vectors[other_name]
        if len(other_vec) != len(ref_vec):
            mismatches.append(
                f"length_mismatch:{ref_name}({len(ref_vec)})!={other_name}({len(other_vec)})"
            )
            continue
        for idx, (a_val, b_val) in enumerate(zip(ref_vec, other_vec, strict=True)):
            if a_val != b_val:
                mismatches.append(
                    f"vec[{idx}]:{ref_name}={a_val}!={other_name}={b_val}"
                )
                if len(mismatches) >= 12:
                    break

    return {
        "oracles_compared": names,
        "vector_count": len(ref_vec),
        "all_agreed": len(mismatches) == 0,
        "mismatches": mismatches,
    }


def _collect_verified_oracles(results: Dict[str, ProverVerificationResult]) -> Dict[str, str]:
    """Collects formally verified extracted code artifacts across all backends."""
    oracle_keys = {
        "karamel_extracted_c",
        "karamel_extracted_h",
        "extracted_ocaml",
        "ocaml_extracted_oracle",
        "translated_python",
        "translated_python_oracle",
        "translated_rust",
        "translated_rust_oracle",
        "aeneas_lean_file",
        "verified_core_lean",
    }
    oracles: Dict[str, str] = {}
    for backend, res in results.items():
        for k, v in (res.artifact_paths or {}).items():
            if k in oracle_keys and v:
                oracles[f"{backend}:{k}"] = str(v)
    return oracles


def run_multi_ecosystem_verification(
    source_code: str,
    arxiv_id: str,
    *,
    spec: Optional[PaperSpecification] = None,
    extractions: Optional[List[Dict[str, Any]]] = None,
    backends: Optional[Sequence[str] | str] = None,
    profile: str = "fast",
    output_dir: Optional[Path | str] = None,
    formal_papers_dir: Optional[Path | str] = None,
    cache_dir: Optional[Path | str] = None,
    rust_source_override: Optional[str] = None,
    rust_source_path: Optional[Path | str] = None,
    allow_unsandboxed: bool = True,
    container_runner: Optional[str] = None,
    require_all_selected: bool = False,
    use_rust_engine: bool = False,
    max_workers: int = 4,
    timeout_per_backend_sec: float = 240.0,
) -> Dict[str, Any]:
    """
    Runs the requested formal verification ecosystems in parallel (bounded Docker concurrency=2),
    enforces fail-closed verdicts (zero failures + >= 1 kernel/solver verified backend; or 100%
    verified when `require_all_selected=True`), checks N-Version Differential Consensus across
    Python/Dafny-Py/Dafny-Rs/Lean, and aggregates CEGAR counterexamples for auto-repair.
    When `use_rust_engine=True`, delegates directly to the compiled pure-Rust
    `arxiv-verifier-engine` binary.
    """
    t0 = time.perf_counter()
    selected = resolve_requested_backends(backends=backends, profile=profile)
    base_out: Optional[Path] = Path(output_dir) if output_dir is not None else None
    if base_out is not None:
        base_out.mkdir(parents=True, exist_ok=True)

    resolved_rust_path = Path(rust_source_path) if rust_source_path is not None else None

    if use_rust_engine:
        rs_report = run_rust_verifier_engine_verify(
            source_code=source_code,
            arxiv_id=arxiv_id,
            profile=profile,
            backends=list(selected),
            output_dir=base_out,
            require_all=require_all_selected,
            jobs=max(1, int(max_workers)),
            rust_source_path=resolved_rust_path,
            timeout_sec=max(timeout_per_backend_sec * max(1, len(selected)), 120.0),
        )
        rs_report.setdefault("profile", profile)
        rs_report.setdefault("selected_backends", list(selected))
        rs_report["rust_verifier_engine"] = detect_rust_verifier_engine()
        if base_out is not None and (base_out / "multi_prover_report.json").is_file():
            rs_report["report_path"] = str(base_out / "multi_prover_report.json")
        return rs_report

    resolved_cache = get_verifier_cache_dir(cache_dir)
    obligations = extract_proof_obligations(source_code, arxiv_id, spec=spec)
    coupling_ok, coupling_errors = obligations.validate_coupling()

    def _sub_out(name: str) -> Optional[Path]:
        return (base_out / name) if base_out is not None else None

    worker_count = max(1, min(int(max_workers), max(1, len(selected))))
    docker_cap = min(2, worker_count)
    native_cap = max(1, worker_count - docker_cap) if worker_count >= 3 else 1
    docker_sem = threading.Semaphore(docker_cap)
    native_sem = threading.Semaphore(native_cap)
    want_dafny_rust = (
        "verus" in selected
        or "kani" in selected
        or "aeneas" in selected
        or "lean4" in selected
        or profile in ("standard", "all")
    )

    def _run_one(backend: str) -> Tuple[str, ProverVerificationResult]:
        if backend == "lean4":
            with native_sem:
                return (
                    "lean4",
                    verify_with_lean_ecosystem(
                        source_code,
                        arxiv_id,
                        spec=spec,
                        extractions=extractions,
                        output_dir=_sub_out("lean4"),
                        formal_papers_dir=formal_papers_dir,
                        cache_dir=resolved_cache,
                        allow_unsandboxed=allow_unsandboxed,
                        container_runner=container_runner,
                        docker_sem=docker_sem,
                        timeout_sec=timeout_per_backend_sec,
                    ),
                )
        if backend == "rocq":
            with docker_sem:
                return (
                    "rocq",
                    verify_with_rocq(
                        source_code,
                        arxiv_id,
                        spec=spec,
                        output_dir=_sub_out("rocq"),
                        timeout_sec=timeout_per_backend_sec,
                    ),
                )
        if backend == "isabelle":
            with docker_sem:
                return (
                    "isabelle",
                    verify_with_isabelle(
                        source_code,
                        arxiv_id,
                        spec=spec,
                        output_dir=_sub_out("isabelle"),
                        cache_dir=resolved_cache,
                        timeout_sec=max(timeout_per_backend_sec, 300.0),
                    ),
                )
        if backend == "fstar":
            with native_sem:
                return (
                    "fstar",
                    verify_with_fstar(
                        source_code,
                        arxiv_id,
                        spec=spec,
                        output_dir=_sub_out("fstar"),
                        cache_dir=resolved_cache,
                        timeout_sec=timeout_per_backend_sec,
                    ),
                )
        if backend == "dafny":
            with native_sem:
                return (
                    "dafny",
                    verify_with_dafny(
                        source_code,
                        arxiv_id,
                        spec=spec,
                        output_dir=_sub_out("dafny"),
                        cache_dir=resolved_cache,
                        translate_rust=want_dafny_rust,
                        allow_unsandboxed=allow_unsandboxed,
                        container_runner=container_runner,
                        timeout_sec=timeout_per_backend_sec,
                    ),
                )
        if backend == "verus":
            with native_sem:
                return (
                    "verus",
                    verify_with_verus(
                        source_code,
                        arxiv_id,
                        spec=spec,
                        rust_source_override=rust_source_override,
                        rust_source_path=resolved_rust_path,
                        output_dir=_sub_out("verus"),
                        cache_dir=resolved_cache,
                        timeout_sec=timeout_per_backend_sec,
                    ),
                )
        if backend == "kani":
            with docker_sem:
                return (
                    "kani",
                    verify_with_kani(
                        source_code,
                        arxiv_id,
                        spec=spec,
                        rust_source_override=rust_source_override,
                        rust_source_path=resolved_rust_path,
                        output_dir=_sub_out("kani"),
                        timeout_sec=timeout_per_backend_sec,
                    ),
                )
        if backend == "aeneas":
            with docker_sem:
                return (
                    "aeneas",
                    verify_with_aeneas(
                        source_code,
                        arxiv_id,
                        spec=spec,
                        rust_source_override=rust_source_override,
                        rust_source_path=resolved_rust_path,
                        output_dir=_sub_out("aeneas"),
                        timeout_sec=timeout_per_backend_sec,
                    ),
                )
        raise ValueError(f"Unsupported backend: {backend}")

    results_unordered: Dict[str, ProverVerificationResult] = {}
    if worker_count <= 1 or len(selected) <= 1:
        for backend in selected:
            b_name, b_res = _run_one(backend)
            results_unordered[b_name] = b_res
    else:
        # Spawn one pool thread per backend; separate `docker_sem` & `native_sem` prevent
        # Docker-queued backends from starving native provers while keeping total active
        # workers bounded by `worker_count` and guaranteeing DAG-ordered deadlock freedom.
        with concurrent.futures.ThreadPoolExecutor(max_workers=len(selected)) as pool:
            futures = [pool.submit(_run_one, b) for b in selected]
            for fut in concurrent.futures.as_completed(futures):
                b_name, b_res = fut.result()
                results_unordered[b_name] = b_res

    # Preserve deterministic `selected` ordering in report
    results: Dict[str, ProverVerificationResult] = {
        b: results_unordered[b] for b in selected if b in results_unordered
    }

    verified_backends = [b for b, r in results.items() if r.passed]
    failed_backends = [b for b, r in results.items() if r.status == "failed"]
    skipped_backends = [b for b, r in results.items() if r.status.startswith("skipped_")]

    consensus = _compute_n_version_consensus(results)
    consensus_ok = bool(consensus.get("all_agreed", True))
    verified_oracles = _collect_verified_oracles(results)

    if not coupling_ok or failed_backends or not consensus_ok:
        overall_passed = False
        overall_status = "failed"
    elif require_all_selected and len(verified_backends) < len(selected):
        overall_passed = False
        overall_status = "incomplete_required_backends"
    elif len(verified_backends) == 0:
        overall_passed = False
        overall_status = "skipped_unverified"
    else:
        overall_passed = True
        overall_status = "verified" if len(verified_backends) == len(selected) else "verified_partial"

    cegar_counterexamples: List[str] = [f"[ast_coupling] {e}" for e in coupling_errors]
    if not consensus_ok:
        for mm in consensus.get("mismatches") or []:
            cegar_counterexamples.append(f"[n_version_consensus] {mm}")
    differential_summary: Dict[str, Any] = {}
    for b, res in results.items():
        if res.differential_conformance is not None:
            # Strip bulk canonical vectors from compact summary while keeping full metadata
            differential_summary[b] = {
                k: v
                for k, v in res.differential_conformance.items()
                if k not in ("python_canonical_outputs", "dafny_py_canonical_outputs", "lean_canonical_outputs")
            }
        if not res.passed and res.status == "failed":
            for ce in res.counterexamples:
                entry = f"[{b}] {ce}"
                if entry not in cegar_counterexamples:
                    cegar_counterexamples.append(entry)

    report: Dict[str, Any] = {
        "arxiv_id": obligations.arxiv_id,
        "profile": profile,
        "selected_backends": list(selected),
        "verified_backends": verified_backends,
        "failed_backends": failed_backends,
        "skipped_backends": skipped_backends,
        "require_all_selected": require_all_selected,
        "parallel_workers": worker_count,
        "coverage_ratio": round(len(verified_backends) / max(1, len(selected)), 4),
        "status": overall_status,
        "passed": overall_passed,
        "ast_coupling_passed": coupling_ok,
        "ast_coupling_errors": coupling_errors,
        "obligations": obligations.to_dict(),
        "differential_oracles": differential_summary,
        "n_version_differential_consensus": consensus,
        "verified_oracles": verified_oracles,
        "cegar_counterexamples": cegar_counterexamples[:20],
        "rust_verifier_engine": detect_rust_verifier_engine(),
        "backends": {b: r.to_dict() for b, r in results.items()},
        "duration_ms": round((time.perf_counter() - t0) * 1000.0, 2),
    }
    if base_out is not None:
        report_file = base_out / "multi_prover_report.json"
        report_file.write_text(json.dumps(report, indent=2), encoding="utf-8")
        report["report_path"] = str(report_file)
    return report


def run_fast_formal_gate(
    source_code: str,
    arxiv_id: str = "custom",
    *,
    spec: Optional[PaperSpecification] = None,
    enabled: bool = True,
    run_provers: bool = False,
    backends: Optional[Sequence[str]] = None,
    require_provers: bool = False,
    allow_unsandboxed: bool = True,
    container_runner: Optional[str] = None,
    timeout_sec: float = 45.0,
) -> Dict[str, Any]:
    """
    Non-limiting formal gate suitable for active promotion checks across Evolution, RLVR,
    Dream-RSI, Swarm, Skill admission, and LLM algorithm synthesis.

    Guarantees:
      1. Never blocks when `ARXIV_TO_CODE_DISABLE_FORMAL_GATE=1` or `enabled=False`.
      2. Never rejects arbitrary standalone Python/Rust modules that do not use the
         Paper2Code security shell (`require_security_shell` is auto-detected).
      3. Always enforces fast in-process AST obligation coupling (<2ms) so real invariant
         violations (bad alpha/tau/nonce_capacity, broken DelegationScope.meet, violated
         dynamic PaperSpecification parameter bounds) are caught immediately even offline.
      4. When `run_provers=True`, invokes available fast provers (`dafny` / `lean4`) and
         ONLY rejects on genuine prover refutation, soundness escape-hatch, or differential
         mismatch — NEVER blocking an offline/unprovisioned host unless `require_provers=True`.
    """
    t0 = time.perf_counter()
    env_disabled = os.environ.get("ARXIV_TO_CODE_DISABLE_FORMAL_GATE", "").strip().lower() in (
        "1",
        "true",
        "yes",
    )
    if (not enabled) or env_disabled:
        return {
            "passed": True,
            "skipped": True,
            "formal_verified": False,
            "provers_passed": False,
            "status": "disabled_by_config",
            "coverage_ratio": 0.0,
            "verified_backends": [],
            "failed_backends": [],
            "skipped_backends": [],
            "wdac_blocked": False,
            "counterexamples": [],
            "duration_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }

    obligations = extract_proof_obligations(source_code, arxiv_id, spec=spec)
    coupling_ok, coupling_errors = obligations.validate_coupling()
    if not coupling_ok:
        return {
            "passed": False,
            "skipped": False,
            "formal_verified": False,
            "provers_passed": False,
            "status": "failed_ast_coupling",
            "coverage_ratio": 0.0,
            "verified_backends": [],
            "failed_backends": ["ast_coupling"],
            "skipped_backends": [],
            "wdac_blocked": False,
            "counterexamples": [f"[ast_coupling] {e}" for e in coupling_errors],
            "obligations": obligations.to_dict(),
            "duration_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }

    if not run_provers:
        return {
            "passed": True,
            "skipped": False,
            "formal_verified": False,
            "provers_passed": False,
            "ast_coupling_passed": True,
            "status": "ast_coupling_verified",
            "coverage_ratio": 0.0,
            "verified_backends": [],
            "failed_backends": [],
            "skipped_backends": [],
            "wdac_blocked": False,
            "counterexamples": [],
            "obligations": obligations.to_dict(),
            "duration_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }

    requested = list(backends) if backends else ["lean4", "dafny"]
    status_info = _get_cached_verifier_status()
    backend_map = status_info.get("backends") or {}
    avail_backends: List[str] = []
    pre_skipped: List[str] = []
    wdac_blocked = False
    for b in requested:
        b_info = backend_map.get(b) or {}
        if bool(b_info.get("wdac_blocked", False)):
            wdac_blocked = True
        if bool(b_info.get("available")) and not bool(b_info.get("wdac_blocked", False)):
            avail_backends.append(b)
        else:
            pre_skipped.append(b)

    if not avail_backends:
        return {
            "passed": not require_provers,
            "skipped": True,
            "formal_verified": False,
            "provers_passed": False,
            "ast_coupling_passed": True,
            "status": "provers_required_unavailable" if require_provers else "ast_coupling_verified_provers_unavailable",
            "coverage_ratio": 0.0,
            "verified_backends": [],
            "failed_backends": [],
            "skipped_backends": pre_skipped,
            "wdac_blocked": wdac_blocked,
            "counterexamples": (
                [f"[formal_gate] Required formal prover(s) unavailable: {', '.join(requested)}"]
                if require_provers
                else []
            ),
            "obligations": obligations.to_dict(),
            "duration_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }

    rep = run_multi_ecosystem_verification(
        source_code=source_code,
        arxiv_id=arxiv_id,
        spec=spec,
        backends=avail_backends,
        profile="fast",
        allow_unsandboxed=allow_unsandboxed,
        container_runner=container_runner,
        require_all_selected=False,
        max_workers=min(2, len(avail_backends)),
        timeout_per_backend_sec=timeout_sec,
    )
    failed = list(rep.get("failed_backends") or [])
    verified = list(rep.get("verified_backends") or [])
    rep_skipped = list(rep.get("skipped_backends") or [])
    all_skipped: List[str] = []
    for b in pre_skipped + rep_skipped:
        if b not in all_skipped:
            all_skipped.append(b)

    lean_rep = (rep.get("backends") or {}).get("lean4") or {}
    if (
        lean_rep.get("venue") == "wdac_blocked"
        or "wdac" in str(lean_rep.get("output_excerpt", "")).lower()
        or "0xc0e90002" in str(lean_rep.get("output_excerpt", "")).lower()
    ):
        wdac_blocked = True

    consensus_ok = bool((rep.get("n_version_differential_consensus") or {}).get("all_agreed", True))
    provers_passed = len(verified) > 0 and len(failed) == 0 and consensus_ok
    gate_passed = (
        bool(rep.get("ast_coupling_passed", True))
        and len(failed) == 0
        and consensus_ok
        and ((not require_provers) or len(verified) > 0)
    )
    rep_status = str(rep.get("status", "verified" if gate_passed else "failed"))
    if gate_passed and rep_status == "skipped_unverified":
        rep_status = "ast_coupling_verified_provers_unavailable"
    elif require_provers and not gate_passed and len(verified) == 0 and len(failed) == 0:
        rep_status = "provers_required_unavailable"

    return {
        "passed": gate_passed,
        "skipped": len(verified) == 0,
        "formal_verified": bool(verified) and gate_passed,
        "provers_passed": provers_passed,
        "ast_coupling_passed": bool(rep.get("ast_coupling_passed", True)),
        "status": rep_status,
        "coverage_ratio": round(len(verified) / max(1, len(requested)), 4),
        "verified_backends": verified,
        "failed_backends": failed,
        "skipped_backends": all_skipped,
        "wdac_blocked": wdac_blocked,
        "differential_passed": all(
            bool((d or {}).get("passed", True))
            for d in (rep.get("differential_oracles") or {}).values()
            if isinstance(d, dict)
        )
        and consensus_ok,
        "counterexamples": list(rep.get("cegar_counterexamples") or []),
        "multi_prover_report": rep,
        "duration_ms": round((time.perf_counter() - t0) * 1000.0, 2),
    }
