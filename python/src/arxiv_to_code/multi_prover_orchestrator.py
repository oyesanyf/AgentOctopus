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

import json
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from .models import PaperSpecification
from .proof_obligations import (
    ProverVerificationResult,
    extract_proof_obligations,
)
from .verifier_provisioner import (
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
    allow_unsandboxed: bool = True,
    container_runner: Optional[str] = None,
    require_all_selected: bool = False,
    use_rust_engine: bool = False,
    timeout_per_backend_sec: float = 240.0,
) -> Dict[str, Any]:
    """
    Runs the requested formal verification ecosystems sequentially, enforces fail-closed
    verdicts (zero failures + >= 1 kernel/solver verified backend; or 100% verified when
    `require_all_selected=True`), and aggregates CEGAR counterexamples for auto-repair.
    When `use_rust_engine=True`, delegates directly to the compiled pure-Rust
    `arxiv-verifier-engine` binary.
    """
    t0 = time.perf_counter()
    selected = resolve_requested_backends(backends=backends, profile=profile)
    base_out: Optional[Path] = Path(output_dir) if output_dir is not None else None
    if base_out is not None:
        base_out.mkdir(parents=True, exist_ok=True)

    if use_rust_engine:
        rs_report = run_rust_verifier_engine_verify(
            source_code=source_code,
            arxiv_id=arxiv_id,
            profile=profile,
            backends=list(selected),
            output_dir=base_out,
            require_all=require_all_selected,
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

    results: Dict[str, ProverVerificationResult] = {}
    for backend in selected:
        if backend == "lean4":
            results["lean4"] = verify_with_lean_ecosystem(
                source_code,
                arxiv_id,
                spec=spec,
                extractions=extractions,
                output_dir=_sub_out("lean4"),
                formal_papers_dir=formal_papers_dir,
                cache_dir=resolved_cache,
                allow_unsandboxed=allow_unsandboxed,
                container_runner=container_runner,
                timeout_sec=timeout_per_backend_sec,
            )
        elif backend == "rocq":
            results["rocq"] = verify_with_rocq(
                source_code,
                arxiv_id,
                spec=spec,
                output_dir=_sub_out("rocq"),
                timeout_sec=timeout_per_backend_sec,
            )
        elif backend == "isabelle":
            results["isabelle"] = verify_with_isabelle(
                source_code,
                arxiv_id,
                spec=spec,
                output_dir=_sub_out("isabelle"),
                cache_dir=resolved_cache,
                timeout_sec=max(timeout_per_backend_sec, 300.0),
            )
        elif backend == "fstar":
            results["fstar"] = verify_with_fstar(
                source_code,
                arxiv_id,
                spec=spec,
                output_dir=_sub_out("fstar"),
                cache_dir=resolved_cache,
                timeout_sec=timeout_per_backend_sec,
            )
        elif backend == "dafny":
            results["dafny"] = verify_with_dafny(
                source_code,
                arxiv_id,
                spec=spec,
                output_dir=_sub_out("dafny"),
                cache_dir=resolved_cache,
                translate_rust=("verus" in selected or "kani" in selected or "aeneas" in selected),
                allow_unsandboxed=allow_unsandboxed,
                container_runner=container_runner,
                timeout_sec=timeout_per_backend_sec,
            )
        elif backend == "verus":
            results["verus"] = verify_with_verus(
                source_code,
                arxiv_id,
                spec=spec,
                output_dir=_sub_out("verus"),
                cache_dir=resolved_cache,
                timeout_sec=timeout_per_backend_sec,
            )
        elif backend == "kani":
            results["kani"] = verify_with_kani(
                source_code,
                arxiv_id,
                spec=spec,
                output_dir=_sub_out("kani"),
                timeout_sec=timeout_per_backend_sec,
            )
        elif backend == "aeneas":
            results["aeneas"] = verify_with_aeneas(
                source_code,
                arxiv_id,
                spec=spec,
                rust_source_override=rust_source_override,
                output_dir=_sub_out("aeneas"),
                timeout_sec=timeout_per_backend_sec,
            )

    verified_backends = [b for b, r in results.items() if r.passed]
    failed_backends = [b for b, r in results.items() if r.status == "failed"]
    skipped_backends = [b for b, r in results.items() if r.status.startswith("skipped_")]

    if not coupling_ok or failed_backends:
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
    differential_summary: Dict[str, Any] = {}
    for b, res in results.items():
        if res.differential_conformance is not None:
            differential_summary[b] = res.differential_conformance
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
        "coverage_ratio": round(len(verified_backends) / max(1, len(selected)), 4),
        "status": overall_status,
        "passed": overall_passed,
        "ast_coupling_passed": coupling_ok,
        "ast_coupling_errors": coupling_errors,
        "obligations": obligations.to_dict(),
        "differential_oracles": differential_summary,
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
