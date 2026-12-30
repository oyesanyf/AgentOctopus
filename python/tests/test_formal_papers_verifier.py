"""Tests for Full `google-deepmind/formal-papers` Grounding, 42-Period Routing & Companion Lean 4 Spec."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

from arxiv_to_code.cli import main as cli_main, normalize_cli_argv
from arxiv_to_code.dynarot import detect_live_hardware
from arxiv_to_code.formal_papers_verifier import (
    FormalPapersHubIndex,
    FormalPapersPeriodRegistry,
    _verify_spec_coupling,
    extract_python_spec_parameters,
    generate_companion_lean_spec,
    verify_generated_code_with_formal_papers,
)
from arxiv_to_code.langextract_engine import extract_grounded_breakouts, fetch_paper_by_id
from arxiv_to_code.lean_provisioner import get_lean_versions
from arxiv_to_code.mcp_server import (
    provision_lean_and_formal_papers,
    verify_generated_python_code as mcp_verify_tool,
)
from arxiv_to_code.python_code_generator import synthesize_production_python_code


def test_ast_parameter_extraction_and_fail_closed_coupling(tmp_path: Path) -> None:
    paper = fetch_paper_by_id("2608.15888")
    assert paper is not None
    extractions, _ = extract_grounded_breakouts(paper)
    bundle = synthesize_production_python_code(paper, extractions)
    src = bundle["production_python_code"]

    params = extract_python_spec_parameters(src, fallback_arxiv_id="2608.15888")
    assert params.ast_valid is True
    assert params.arxiv_paper_id.startswith("2608.15888")
    assert params.arxiv_rule_id == "ARXIV-PY-2608.15888"
    assert params.has_delegation_scope is True
    assert params.has_meet_method is True
    assert params.has_hmac_compare_digest is True
    assert params.alpha == 0.01
    assert params.threshold_tau == 0.30
    assert len(params.indicators) >= 4

    spec_dir = tmp_path / "lean_spec"
    spec_info = generate_companion_lean_spec(src, "2608.15888", spec_dir)
    assert spec_info["ast_coupling_passed"] is True
    assert (spec_dir / "lean-toolchain").read_text(encoding="utf-8").strip() == "leanprover/lean4:v4.36.0"
    spec_text = Path(spec_info["spec_lean_path"]).read_text(encoding="utf-8")
    assert "sorry" not in spec_text
    assert all(len(ln) <= 100 for ln in spec_text.splitlines())

    # Tampering alpha in Spec.lean must fail AST coupling closed
    tampered = spec_text.replace("def coupledAlphaMicro : Nat := 10000", "def coupledAlphaMicro : Nat := 99999")
    ok, errs = _verify_spec_coupling(params, tampered)
    assert ok is False
    assert any("coupledAlphaMicro" in e for e in errs)


def test_period_registry_routing_across_eras(tmp_path: Path) -> None:
    registry = FormalPapersPeriodRegistry(formal_papers_root=tmp_path / "nonexistent")
    r_2026 = registry.route_paper("2608.15888")
    assert r_2026["target_repo"] == "google-deepmind/formal-papers-2026"
    assert r_2026["subdir"] == "arxiv/2608.15888"

    r_2024 = registry.route_paper("2407.14091")
    assert r_2024["target_repo"] == "google-deepmind/formal-papers-2024"

    r_1998 = registry.route_paper("math/9801001")
    assert r_1998["target_repo"] == "google-deepmind/formal-papers-1990s"

    # Simulated local period checkout with Formalization Notes
    period_root = tmp_path / "period_2026"
    pkg_dir = period_root / "arxiv" / "2601.00032"
    pkg_dir.mkdir(parents=True)
    (pkg_dir / "lakefile.toml").write_text('name = "arxiv-2601-00032"\n', encoding="utf-8")
    (pkg_dir / "README.md").write_text(
        "# Paper\n\n## Formalization Notes\n- Counterexample found in Lemma 2.1 boundary.\n\n## License\nApache-2.0\n",
        encoding="utf-8",
    )
    inspected = registry.inspect_or_verify_period_paper("2601.00032", period_dir=period_root)
    assert inspected["exists_in_period_repo"] is True
    assert any("Counterexample" in n for n in inspected["formalization_notes"])


def test_synthetic_formal_papers_hub_integration(tmp_path: Path) -> None:
    hub_root = tmp_path / "formal-papers"
    (hub_root / "PaperLib" / "Order").mkdir(parents=True)
    (hub_root / "annotations" / "PaperLib" / "Order").mkdir(parents=True)
    (hub_root / "scripts").mkdir(parents=True)
    (hub_root / "lean-toolchain").write_text("leanprover/lean4:v4.36.0\n", encoding="utf-8")
    (hub_root / "lakefile.toml").write_text('name = "FormalPapers"\n', encoding="utf-8")
    (hub_root / "scripts" / "doctor.py").write_text(
        "import json, sys\nprint(json.dumps({'arxiv_id': '2608.15888', 'target_repo': 'google-deepmind/formal-papers-2026', 'target_repo_url': 'https://github.com/google-deepmind/formal-papers-2026', 'subdir': 'arxiv/2608.15888', 'mod_id': 'arxiv_2608_15888'}))\n",
        encoding="utf-8",
    )
    (hub_root / "scripts" / "search_paper_lib.py").write_text(
        "import json\nprint(json.dumps({'results': [{'module': 'PaperLib.Order.Semilattice', 'name': 'SemilatticeInf'}]}))\n",
        encoding="utf-8",
    )
    (hub_root / "scripts" / "check_source_options.py").write_text("import sys\nsys.exit(0)\n", encoding="utf-8")
    (hub_root / "scripts" / "fix_lean_lint.py").write_text("import sys\nsys.exit(0)\n", encoding="utf-8")

    hub = FormalPapersHubIndex(hub_root)
    inv = hub.inventory_summary()
    assert inv["available"] is True
    assert inv["toolchain"] == "leanprover/lean4:v4.36.0"
    assert "Order" in inv["areas"]

    paper = fetch_paper_by_id("2608.15888")
    assert paper is not None
    extractions, _ = extract_grounded_breakouts(paper)
    bundle = synthesize_production_python_code(paper, extractions)

    res = verify_generated_code_with_formal_papers(
        source_code=bundle["production_python_code"],
        arxiv_id="2608.15888",
        extractions=extractions,
        lean_spec_dir=tmp_path / "lean_spec_out",
        formal_papers_dir=hub_root,
        run_lean_build=False,
    )
    assert res["status"] == "skipped_unverified"
    assert res["passed"] is False
    assert res["companion_spec"]["ast_coupling_passed"] is True
    assert res["script_checks"]["source_options_checked"] is True
    assert res["script_checks"]["lean_lint_checked"] is True
    assert res["hub_grounding"]["hub_available"] is True


def test_live_lean_companion_build_cli_and_mcp(tmp_path: Path) -> None:
    assert normalize_cli_argv(["--provision-lean", "--formal-paper"]) == ["--install-lean", "--formal-papers"]

    out_dir = tmp_path / "fp_cli_out"
    rc = cli_main(
        [
            "--arxiv-id",
            "2608.15888",
            "--formal-papers",
            "--output-dir",
            str(out_dir),
            "--no-progress",
        ]
    )
    assert rc == 0

    reports = list(out_dir.glob("arxiv_2608_15888_*/formal_papers_report.json"))
    assert len(reports) == 1
    rep = json.loads(reports[0].read_text(encoding="utf-8"))
    assert rep["companion_spec"]["ast_coupling_passed"] is True

    spec_dir = reports[0].parent / "lean_spec"
    lean_info = get_lean_versions(cwd=spec_dir if spec_dir.is_dir() else None)
    hw = detect_live_hardware()
    lean_ready = bool(lean_info["installed"] and hw.free_ram_gb >= 1.5)
    if lean_ready and not rep.get("wdac_blocked"):
        assert rep["status"] == "verified"
        assert rep["passed"] is True
        assert rep["lean_build"]["executed"] is True
        assert rep["lean_build"]["passed"] is True
        assert rep["axiom_audit"]["executed"] is True
        assert rep["axiom_audit"]["passed"] is True
        assert rep["lean_kernel_verified"] is True
    else:
        assert rep["status"] == "skipped_unverified"
        assert rep["passed"] is False
        assert rep["lean_kernel_verified"] is False

    mcp_raw = asyncio.run(
        mcp_verify_tool(
            arxiv_id="2608.15888",
            enable_llm=False,
            verify_lean=True,
        )
    )
    mcp_data = json.loads(mcp_raw)
    fp_ver = mcp_data["deterministic_checks"]["formal_papers_verification"]
    if lean_ready and not rep.get("wdac_blocked"):
        assert mcp_data["verdict"] == "PASS"
        assert mcp_data["deterministic_checks"]["formal_papers_passed"] is True
    else:
        assert mcp_data["verdict"] == "FAIL"
        assert mcp_data["deterministic_checks"]["formal_papers_passed"] is False
        assert fp_ver["status"] == "skipped_unverified"
        if rep.get("wdac_blocked"):
            assert fp_ver["wdac_blocked"] is True

    prov_raw = asyncio.run(provision_lean_and_formal_papers(auto_install_lean=False))
    prov_data = json.loads(prov_raw)
    assert "lean_provisioning" in prov_data
    assert "formal_papers_hub" in prov_data
