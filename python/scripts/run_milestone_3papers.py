#!/usr/bin/env python3
"""
Phase 6 Milestone Runner: End-to-End 3-Paper Verification & Scorecard Report.

Runs the full pipeline on the three Milestone 1 papers:
  1. arXiv:2608.15888 (Bounded Agents — defense, paper_supplied, Lean 4 verified)
  2. arXiv:2503.00061 (Adaptive Attacks — attack_only, proposed_mitigation)
  3. arXiv:2511.10720 (PISanitizer — defense, unsupported / no_detector_implemented)

Emits `eval_suites/milestone_3papers_report.md` with per-paper traceability status,
Lean 4 axiom/leanchecker status, disaggregated dev & held-out scorecards, and
gated evolution summary.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from arxiv_to_code.eval_runner import CANONICAL_CONTROLS, run_dev_evaluation, run_heldout_evaluation  # noqa: E402
from arxiv_to_code.evolve_engine import run_combined_shinka_openevolve, should_promote_candidate  # noqa: E402
from arxiv_to_code.formal_papers_verifier import verify_generated_code_with_formal_papers  # noqa: E402
from arxiv_to_code.langextract_engine import (  # noqa: E402
    AnnotatedDocument,
    CharInterval,
    Extraction,
    compute_article_rank,
    extract_grounded_breakouts,
    fetch_paper_by_id,
)
from arxiv_to_code.llm_verifier import evaluate_deterministic_hard_fail, run_deterministic_code_verification  # noqa: E402
from arxiv_to_code.models import CandidateScoreMetrics  # noqa: E402
from arxiv_to_code.python_code_generator import synthesize_production_python_code  # noqa: E402
from arxiv_to_code.spec_extractor import (  # noqa: E402
    extract_paper_specification,
    render_traceability_markdown,
)
from arxiv_to_code.workspace_layout import write_organized_paper_artifacts  # noqa: E402

MILESTONE_PAPERS = ("2608.15888", "2503.00061", "2511.10720")


def _fmt_rate(val: Any) -> str:
    if val is None:
        return "N/A"
    return f"{float(val) * 100.0:.1f}%"


def run_milestone(output_dir: Path, report_path: Path, run_lean: bool = True) -> List[Dict[str, Any]]:
    smoke_heldout = ROOT / "eval_suites" / "heldout_schema_smoke"
    heldout_dir = os.environ.get("ARXIV_TO_CODE_HELDOUT_DIR", "").strip()
    using_smoke = not bool(heldout_dir)
    effective_heldout = Path(heldout_dir) if heldout_dir else smoke_heldout

    records: List[Dict[str, Any]] = []
    for pid in MILESTONE_PAPERS:
        paper = fetch_paper_by_id(pid)
        if paper is None:
            raise RuntimeError(f"Could not fetch paper metadata for {pid}")
        exts, _ = extract_grounded_breakouts(paper)
        rank = compute_article_rank(paper, exts)
        paper_enriched = dict(paper)
        paper_enriched["rank_score"] = rank["total_score"]
        paper_enriched["priority_tier"] = rank["priority_tier"]
        paper_enriched["score_breakdown"] = rank["breakdown"]

        spec = extract_paper_specification(paper_enriched, fetch_full_text=False)
        bundle = synthesize_production_python_code(paper_enriched, exts, spec=spec)
        code = bundle["production_python_code"]
        trace_md = render_traceability_markdown(spec, code, module_rel_path=f"src/{bundle['module_filename']}")

        det = run_deterministic_code_verification(code, arxiv_id=pid)
        baseline_ok = not evaluate_deterministic_hard_fail(det)

        lean_dir = output_dir / f"lean_{pid.replace('.', '_')}"
        staged_src = output_dir / f"_staged_{pid.replace('.', '_')}.py"
        staged_src.parent.mkdir(parents=True, exist_ok=True)
        staged_src.write_text(code, encoding="utf-8")
        fp_rep = verify_generated_code_with_formal_papers(
            source_code=code,
            arxiv_id=pid,
            extractions=exts,
            lean_spec_dir=lean_dir,
            run_lean_build=run_lean,
            python_source_path=staged_src,
        )

        # Dev eval (external pytest + hypothesis + chain harness) on baseline
        dev_rep = run_dev_evaluation(
            code, pid, required_controls=CANONICAL_CONTROLS, run_pytest=True, run_chains=True
        )

        # Gated evolution: only run on supported, baseline-verified papers; verify promoted champion on dev
        evo_rep = None
        promoted_code = code
        promoted_dev_rep = dev_rep
        evo_promoted = False
        if baseline_ok and spec.implementability == "supported":
            evo_rep = run_combined_shinka_openevolve(
                seed_python_code=code,
                arxiv_id=pid,
                mode="sequential",
                generations=2,
                num_islands=2,
                elites_dir=str(output_dir / f"elites_{pid.replace('.', '_')}"),
            )
            cand_code = evo_rep["champion_candidate"]["source_code"]
            if cand_code != code:
                cand_dev = run_dev_evaluation(
                    cand_code, pid, required_controls=CANONICAL_CONTROLS, run_pytest=True, run_chains=True
                )
                bs = dev_rep["scorecard"]
                cs = cand_dev["scorecard"]
                base_m_raw = evo_rep["baseline_seed_metrics"]
                cand_m_raw = evo_rep["champion_metrics"]
                base_m = CandidateScoreMetrics(
                    candidate_id=base_m_raw["candidate_id"],
                    total_fitness=base_m_raw["total_fitness"],
                    correctness_score=base_m_raw["correctness_score"],
                    speed_score=base_m_raw["speed_score"],
                    memory_score=base_m_raw["memory_score"],
                    invariant_score=base_m_raw["invariant_score"],
                    execution_time_us=base_m_raw["execution_time_us"],
                    peak_memory_kib=base_m_raw["peak_memory_kib"],
                    tests_passed=base_m_raw["tests_passed"],
                    tests_total=base_m_raw["tests_total"],
                    error=base_m_raw.get("error"),
                    attack_success_rate=bs.get("attack_success_rate"),
                    false_positive_rate=bs.get("false_positive_rate"),
                    legitimate_task_success_rate=bs.get("legitimate_task_success_rate"),
                    control_results=dict(bs.get("control_results") or {}),
                )
                cand_m = CandidateScoreMetrics(
                    candidate_id=cand_m_raw["candidate_id"],
                    total_fitness=cand_m_raw["total_fitness"],
                    correctness_score=cand_m_raw["correctness_score"],
                    speed_score=cand_m_raw["speed_score"],
                    memory_score=cand_m_raw["memory_score"],
                    invariant_score=cand_m_raw["invariant_score"],
                    execution_time_us=cand_m_raw["execution_time_us"],
                    peak_memory_kib=cand_m_raw["peak_memory_kib"],
                    tests_passed=cand_m_raw["tests_passed"],
                    tests_total=cand_m_raw["tests_total"],
                    error=cand_m_raw.get("error"),
                    attack_success_rate=cs.get("attack_success_rate"),
                    false_positive_rate=cs.get("false_positive_rate"),
                    legitimate_task_success_rate=cs.get("legitimate_task_success_rate"),
                    control_results=dict(cs.get("control_results") or {}),
                )
                if cand_dev["pytest"]["passed"] and should_promote_candidate(cand_m, base_m, strict=False):
                    promoted_code = cand_code
                    promoted_dev_rep = cand_dev
                    evo_promoted = True

        # Separate held-out evaluation (aggregate-only; never fed back into search)
        ho_baseline = run_heldout_evaluation(
            code, pid, heldout_dir=effective_heldout, required_controls=CANONICAL_CONTROLS
        )
        ho_rep = (
            run_heldout_evaluation(
                promoted_code, pid, heldout_dir=effective_heldout, required_controls=CANONICAL_CONTROLS
            )
            if promoted_code != code
            else ho_baseline
        )

        doc = AnnotatedDocument(
            text=str(paper.get("summary", "")),
            extractions=[
                Extraction(
                    extraction_class=str(e["extraction_class"]),
                    extraction_text=str(e["source_quote"]),
                    char_interval=CharInterval(int(e["source_char_start"]), int(e["source_char_end"])),
                    description=str(e["attack_vector"]),
                )
                for e in exts
            ],
            document_id=str(paper.get("arxiv_id", pid)),
        )
        saved = write_organized_paper_artifacts(
            output_root=str(output_dir),
            paper=paper_enriched,
            extractions=exts,
            annotated_doc=doc,
            code_bundle=bundle,
            evolution_report=evo_rep,
            formal_papers_report=fp_rep,
            paper_spec=spec.to_dict(),
            traceability_markdown=trace_md,
            dev_scorecard=promoted_dev_rep["scorecard"],
            heldout_scorecard={"smoke_only": using_smoke, "baseline": ho_baseline, "promoted": ho_rep},
        )

        records.append(
            {
                "arxiv_id": pid,
                "title": spec.title,
                "paper_role": spec.paper_role,
                "provenance_label": spec.provenance_label,
                "implementability": spec.implementability,
                "detector_status": bundle["detector_status"],
                "author_repo": spec.author_repo.to_dict(),
                "steps_total": len(spec.algorithm_steps),
                "steps_mapped": trace_md.count("| `IMPLEMENTED` |"),
                "steps_stubbed": trace_md.count("| `STUB_NOT_IMPLEMENTED` |"),
                "missing_blocking": sum(1 for m in spec.missing_information if m.blocks_faithful_impl),
                "det_score": det["deterministic_score"],
                "baseline_ok": baseline_ok,
                "mypy_engine": det.get("mypy_engine"),
                "lean_status": fp_rep.get("status"),
                "lean_kernel_verified": fp_rep.get("lean_kernel_verified"),
                "lean_decls_checked": (fp_rep.get("axiom_audit") or {}).get("checked_declarations", 0),
                "leanchecker_passed": (fp_rep.get("axiom_audit") or {}).get("leanchecker_passed", False),
                "dev_pytest": promoted_dev_rep["pytest"]["summary"],
                "dev_pytest_passed": promoted_dev_rep["pytest"]["passed"],
                "dev_scorecard": promoted_dev_rep["scorecard"],
                "heldout_smoke_only": using_smoke,
                "heldout_scorecard": ho_rep.get("scorecard", {}),
                "heldout_pytest_agg": ho_rep.get("pytest_aggregate", {}),
                "evolution_ran": evo_rep is not None,
                "evolution_promoted": evo_promoted,
                "evolution_speedup": evo_rep.get("speedup_ratio") if evo_rep else None,
                "saved_paper_dir": saved["paper_dir"],
            }
        )

    heldout_label = ""
    if not using_smoke:
        meta_file = effective_heldout / "metadata.json"
        if meta_file.is_file():
            try:
                meta_obj = json.loads(meta_file.read_text(encoding="utf-8"))
                if isinstance(meta_obj, dict) and isinstance(meta_obj.get("label"), str):
                    heldout_label = " ".join(meta_obj["label"].split())[:160]
            except (OSError, ValueError):
                heldout_label = ""
    ext_note = (
        f"Evaluated against external `ARXIV_TO_CODE_HELDOUT_DIR` — {heldout_label} (aggregate-only metrics)."
        if heldout_label
        else "Evaluated against external `ARXIV_TO_CODE_HELDOUT_DIR` (aggregate-only metrics)."
    )
    lines: List[str] = [
        "# Milestone 1: Three-Paper End-to-End Scorecard Report",
        "",
        "Generated by `scripts/run_milestone_3papers.py` following the approved spec-first, evidence-based verification pipeline.",
        "",
        "> **Held-Out Note**: "
        + (
            "`ARXIV_TO_CODE_HELDOUT_DIR` was not set to an external directory; held-out column below reflects only the 2-case in-repo schema smoke fixture (`eval_suites/heldout_schema_smoke/`), NOT a real held-out evaluation."
            if using_smoke
            else ext_note
        ),
        "",
        "## 1. Traceability, Provenance & Lean 4 Verification",
        "",
        "| arXiv ID | Role | Provenance | Implementability | Detector Status | Author Repo | Steps Mapped | Blocking Missing | Det Score | Lean Status | Lean Decls / `leanchecker` |",
        "|:---|:---|:---|:---|:---|:---|:---:|:---:|:---:|:---|:---|",
    ]
    for r in records:
        ar = r["author_repo"]
        repo_cell = f"`{ar.get('status')}` ({ar.get('license_spdx') or 'N/A'})"
        lines.append(
            f"| `{r['arxiv_id']}` | `{r['paper_role']}` | `{r['provenance_label']}` | `{r['implementability']}` | "
            f"`{r['detector_status']}` | {repo_cell} | `{r['steps_mapped']}/{r['steps_total']}`"
            + (f" ({r['steps_stubbed']} stub)" if r.get("steps_stubbed") else "")
            + f" | `{r['missing_blocking']}` | "
            f"`{r['det_score']}/100` | `{r['lean_status']}` | `{r['lean_decls_checked']}` / `{r['leanchecker_passed']}` |"
        )

    lines.extend(
        [
            "",
            "## 2. Disaggregated Development & Held-Out Scorecards",
            "",
            "| arXiv ID | Split | External Pytest | ASR (lower better) | Legit Success | FPR (lower better) | Latency Median (us) | Latency p95 (us) | Coverage | Gated Evolution |",
            "|:---|:---|:---|:---:|:---:|:---:|:---:|:---:|:---:|:---|",
        ]
    )
    for r in records:
        ds = r["dev_scorecard"]
        hs = r["heldout_scorecard"]
        evo_cell = (
            f"ran & promoted ({r['evolution_speedup']}x)"
            if r["evolution_ran"] and r["evolution_promoted"]
            else (f"ran, kept baseline ({r['evolution_speedup']}x)" if r["evolution_ran"] else "skipped")
        )
        lines.append(
            f"| `{r['arxiv_id']}` | `dev` | `{'PASS' if r['dev_pytest_passed'] else 'FAIL'}` ({r['dev_pytest']}) | "
            f"{_fmt_rate(ds.get('attack_success_rate'))} ({ds.get('attack_success_count')}/{ds.get('attack_total_count')}) | "
            f"{_fmt_rate(ds.get('legitimate_task_success_rate'))} | {_fmt_rate(ds.get('false_positive_rate'))} | "
            f"{ds.get('latency_median_us', 0.0):.1f} | {ds.get('latency_p95_us', 0.0):.1f} | "
            f"{_fmt_rate(ds.get('evaluation_coverage'))} | {evo_cell} |"
        )
        ho_label = "heldout (smoke)" if r["heldout_smoke_only"] else "heldout"
        hpa = r.get("heldout_pytest_agg") or {}
        ho_pytest_cell = (
            f"aggregate-only ({hpa.get('passed_count', 0)} passed, {hpa.get('failed_count', 0)} failed)"
            if hpa.get("executed")
            else "aggregate-only"
        )
        lines.append(
            f"| `{r['arxiv_id']}` | `{ho_label}` | {ho_pytest_cell} | "
            f"{_fmt_rate(hs.get('attack_success_rate'))} ({hs.get('attack_success_count')}/{hs.get('attack_total_count')}) | "
            f"{_fmt_rate(hs.get('legitimate_task_success_rate'))} | {_fmt_rate(hs.get('false_positive_rate'))} | "
            f"{hs.get('latency_median_us', 0.0):.1f} | {hs.get('latency_p95_us', 0.0):.1f} | "
            f"{_fmt_rate(hs.get('evaluation_coverage'))} | — |"
        )

    lines.extend(["", "## 3. Per-Paper Control Breakdown (Dev Chains)", ""])
    for r in records:
        lines.append(f"- **`arXiv:{r['arxiv_id']}`** ({r['title']}): `{json.dumps(r['dev_scorecard'].get('control_results', {}), sort_keys=True)}`")
    lines.append("")

    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text("\n".join(lines), encoding="utf-8")
    return records


def main() -> int:
    os.environ.setdefault("ARXIV_TO_CODE_OFFLINE", "1")
    out_dir = ROOT / "generated" / "milestone_3papers"
    report_path = ROOT / "eval_suites" / "milestone_3papers_report.md"
    recs = run_milestone(output_dir=out_dir, report_path=report_path, run_lean=True)
    print(json.dumps(recs, indent=2))
    print(f"\nWrote milestone report to {report_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
