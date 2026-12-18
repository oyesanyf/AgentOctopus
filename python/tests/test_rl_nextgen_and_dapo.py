"""
Real-execution regression and 6-policy 95% CI benchmark tests for Next-Gen RL/RSI
and DAPO / Dr. GRPO RLVR (`rl_nextgen.py`, `rlvr_dapo_grpo.py`, `formal/lean4/`).

Zero mocks: evaluates real synthesized Python `# EVOLVE-BLOCK` modules, real
AST security & structural-contract checks, real held-out replay worlds, and
verifies Lean 4 v4.36.0 `formal/lean4/NextGenRLInvariants.lean` integrity.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

from arxiv_to_code.cli import main as cli_main
from arxiv_to_code.dream_rsi_engine import (
    DREAM_EXTRA_MICRO_MUTATIONS,
    TraceEnv,
    create_baseline_heuristic_policy,
    run_nextgen_rl_rsi_optimization,
)
from arxiv_to_code.langextract_engine import extract_grounded_breakouts, fetch_paper_by_id
from arxiv_to_code.mcp_server import (
    export_rlvr_dapo_trajectories,
    run_nextgen_rl_rsi_optimization as mcp_run_nextgen_rl,
)
from arxiv_to_code.models import CandidateScoreMetrics, DiscoveryTreeNode
from arxiv_to_code.python_code_generator import synthesize_production_python_code
from arxiv_to_code.rl_nextgen import (
    ExperienceHandoffPlaybook,
    HandoffCurator,
    PlaybookLesson,
    SkillLibrary,
    TraceReflector,
    build_default_operator_registry,
    empirical_bayes_shrinkage,
)
from arxiv_to_code.rlvr_dapo_grpo import (
    DAPOConfig,
    FLOOR_SAFETY_OR_HACK_REWARD,
    RLVRGroup,
    RLVRTrajectory,
    compute_dapo_surrogate_loss,
    compute_dr_grpo_advantages,
    compute_verifiable_code_reward,
    export_rlvr_dapo_dataset,
    filter_zero_variance_groups,
)


def _sample_python_code() -> str:
    paper = fetch_paper_by_id("2608.15888")
    assert paper is not None
    exts, _ = extract_grounded_breakouts(paper)
    bundle = synthesize_production_python_code(paper, exts)
    return bundle["production_python_code"]


def test_rsipo_empirical_bayes_shrinkage_convex_hull_and_noise_resistance() -> None:
    # 1. Zero tau^2 strictly collapses to prior_mean
    est0, w0 = empirical_bayes_shrinkage(sample_mean=99.0, sample_var=0.1, n=10, prior_mean=2.5, prior_tau2=0.0)
    assert est0 == 2.5 and w0 == 0.0

    # 2. Convex hull invariant across wide ranges
    for sm, sv, n, pm, tau2 in [
        (10.0, 25.0, 1, 1.0, 1.0),
        (-5.0, 0.5, 8, 2.0, 2.0),
        (3.5, 4.0, 3, 3.5, 1.0),
    ]:
        est, w = empirical_bayes_shrinkage(sm, sv, n, pm, tau2)
        assert 0.0 <= w <= 1.0
        assert min(sm, pm) - 1e-6 <= est <= max(sm, pm) + 1e-6

    # 3. High-variance 1-shot arm shrinks strongly toward prior vs low-variance corroborated arm
    noisy_est, noisy_w = empirical_bayes_shrinkage(sample_mean=10.0, sample_var=25.0, n=1, prior_mean=1.0, prior_tau2=1.0)
    solid_est, solid_w = empirical_bayes_shrinkage(sample_mean=10.0, sample_var=0.5, n=10, prior_mean=1.0, prior_tau2=1.0)
    assert noisy_w < 0.1
    assert solid_w > 0.9
    assert noisy_est < 2.0 < solid_est


def test_experience_handoff_reflection_and_non_degrading_curation(tmp_path: Path) -> None:
    seed_code = _sample_python_code()
    tree, _ = TraceEnv.run_online_rollout(
        seed_python_code=seed_code,
        arxiv_id="2608.15888",
        policy=create_baseline_heuristic_policy(),
        budget=8,
        cycle_index=1,
        seed=42,
    )
    # Reflect deterministically on real DiscoveryTree
    pb = TraceReflector.reflect_from_worlds([tree], cycle_index=1, prior_tau2=1.0)
    assert pb.version == 1
    assert len(pb.operator_eb_priors) >= 1

    # Save & reload roundtrip
    pb_path = tmp_path / "experience_playbook.json"
    pb.save_json(pb_path)
    reloaded = ExperienceHandoffPlaybook.load_json(pb_path)
    assert reloaded.version == pb.version
    assert reloaded.operator_eb_priors == pb.operator_eb_priors

    # HandoffCurator strictly rejects degraded candidates and promotes strictly better ones
    incumbent = ExperienceHandoffPlaybook(version=1, origin="incumbent")
    bad_cand = ExperienceHandoffPlaybook(
        version=2,
        origin="bad",
        lessons=[PlaybookLesson("l-bad", "any", "none", "bad", avoid_operators=["all"])],
    )
    good_cand = ExperienceHandoffPlaybook(
        version=3,
        origin="good",
        lessons=[PlaybookLesson("l-good", "any", "none", "good", prefer_operators=["micro"])],
    )
    scores = {"incumbent": 80.0, "bad": 74.0, "good": 84.5}

    kept_same, rep_reject = HandoffCurator.curate_and_promote(
        incumbent=incumbent,
        candidates=[bad_cand],
        eval_fn=lambda p: scores[p.origin],
    )
    assert rep_reject["playbook_promoted"] is False
    assert kept_same.version == 1

    promoted, rep_accept = HandoffCurator.curate_and_promote(
        incumbent=incumbent,
        candidates=[bad_cand, good_cand],
        eval_fn=lambda p: scores[p.origin],
    )
    assert rep_accept["playbook_promoted"] is True
    assert promoted.version == 3
    assert promoted.val_replay_reward == 84.5


def test_r2flow_skill_library_verifier_gate_and_flow_share_dedup(tmp_path: Path) -> None:
    seed_code = _sample_python_code()
    op_reg = build_default_operator_registry(DREAM_EXTRA_MICRO_MUTATIONS)
    lib = SkillLibrary()

    # 1. Reject unknown / unsafe / single-step operators
    ok_short, reason_short, _ = lib.verify_and_admit_skill(
        operator_sequence=["unknown_op"],
        seed_source_code=seed_code,
        source_tree_id="t0",
        observed_gain=5.0,
        operator_registry=op_reg,
    )
    assert ok_short is False and "short" in reason_short

    # 2. Reject a skill whose composed transform injects dangerous subprocess execution
    unsafe_reg = dict(op_reg)
    unsafe_reg["evil_step"] = ("structural", "import subprocess\nsubprocess.Popen(['echo', 'pwn'])\n")
    ok_bad, reason_bad, _ = lib.verify_and_admit_skill(
        operator_sequence=["dream_micro_fast_empty_corpus_guard", "evil_step"],
        seed_source_code=seed_code,
        source_tree_id="t0",
        observed_gain=10.0,
        operator_registry=unsafe_reg,
    )
    assert ok_bad is False
    assert reason_bad == "ast_security_rejected"
    assert len(lib) == 0

    # 3. Admit a genuine verified 2-step composition and verify Flow-Share deduplication on repeat
    valid_seq = ["dream_micro_local_math_log1p_binding", "dream_micro_fast_empty_corpus_guard"]
    ok1, st1, sk1 = lib.verify_and_admit_skill(
        operator_sequence=valid_seq,
        seed_source_code=seed_code,
        source_tree_id="t1",
        observed_gain=2.5,
        operator_registry=op_reg,
    )
    assert ok1 is True and st1 == "admitted" and sk1 is not None and sk1.verifier_passed is True
    assert len(lib) == 1

    # Re-observing the same AST outcome merges into the same Flow-Share skill instead of duplicating
    ok2, st2, sk2 = lib.verify_and_admit_skill(
        operator_sequence=list(reversed(valid_seq)),
        seed_source_code=seed_code,
        source_tree_id="t2",
        observed_gain=3.1,
        operator_registry=op_reg,
    )
    assert ok2 is True and st2 == "merged_flow_share" and sk2 is not None
    assert len(lib) == 1
    assert sk2.sample_count == 2 and sk2.version == 2

    # Save & reload
    sk_path = tmp_path / "skills_library.json"
    lib.save_json(sk_path)
    reloaded = SkillLibrary.load_json(sk_path)
    assert len(reloaded) == 1


def test_dapo_dr_grpo_math_dynamic_sampling_and_quarantine(tmp_path: Path) -> None:
    cfg = DAPOConfig(algorithm="dapo", eps_low=0.20, eps_high=0.28, dynamic_sampling=True, dr_grpo_unbiased=True)

    # 1. Dr. GRPO unbiased group-centered advantages sum to 0.0 without std distortion
    advs = compute_dr_grpo_advantages([0.2, 1.0, 1.4, 0.6], cfg)
    assert abs(sum(advs)) < 1e-5
    assert advs == [-0.6, 0.2, 0.6, -0.2]

    # 2. DAPO Dynamic Sampling drops all-pass / all-fail zero-variance groups
    g_zero = RLVRGroup(
        group_id="g_zero",
        arxiv_id="2608.15888",
        parent_node_id="n0",
        prompt="p",
        trajectories=[
            RLVRTrajectory("t1", "w1", "2608.15888", "op1", "micro", "p", "c1", reward=1.0),
            RLVRTrajectory("t2", "w1", "2608.15888", "op2", "micro", "p", "c2", reward=1.0),
        ],
    )
    g_var = RLVRGroup(
        group_id="g_var",
        arxiv_id="2608.15888",
        parent_node_id="n1",
        prompt="p",
        trajectories=[
            RLVRTrajectory("t3", "w1", "2608.15888", "op1", "micro", "p", "c3", reward=1.2),
            RLVRTrajectory("t4", "w1", "2608.15888", "op2", "micro", "p", "c4", reward=0.1),
        ],
    )
    kept, dropped = filter_zero_variance_groups([g_zero, g_var])
    assert dropped == 1
    assert len(kept) == 1 and kept[0].group_id == "g_var"

    # 3. DAPO Clip-Higher asymmetric bounds (ratio=1.25 NOT clipped because eps_high=0.28; ratio=1.35 IS upper-clipped)
    surr_no_clip = compute_dapo_surrogate_loss(
        logp_new=[-1.0 + 0.22314355],  # exp(0.22314355) ~= 1.25 <= 1.28
        logp_old=[-1.0],
        advantages=[1.0],
        config=cfg,
    )
    assert surr_no_clip["upper_clip_fraction"] == 0.0

    surr_clipped = compute_dapo_surrogate_loss(
        logp_new=[-1.0 + 0.30010459],  # exp(0.3001) ~= 1.35 > 1.28
        logp_old=[-1.0],
        advantages=[1.0],
        config=cfg,
    )
    assert surr_clipped["upper_clip_fraction"] == 1.0
    assert abs(surr_clipped["loss"] - (-1.28)) < 1e-4

    # 4. Anti-reward-hacking quarantine on AST security violation
    bad_node = DiscoveryTreeNode(
        node_id="n_evil",
        parent_id="n0",
        depth=1,
        source_code="import os\nos.system('whoami')\n",
        evolve_block_code="os.system('whoami')",
        operator="evil_op",
        operator_family="micro",
        ast_fingerprint="deadbeef",
        metrics=CandidateScoreMetrics(
            candidate_id="n_evil",
            total_fitness=99.0,
            correctness_score=100.0,
            speed_score=100.0,
            memory_score=100.0,
            invariant_score=100.0,
            execution_time_us=1.0,
            peak_memory_kib=1.0,
            tests_passed=7,
            tests_total=7,
        ),
    )
    rw, quar, breakdown = compute_verifiable_code_reward(bad_node, seed_fitness=80.0, config=cfg)
    assert quar is True
    assert rw == FLOOR_SAFETY_OR_HACK_REWARD
    assert breakdown["ast_safe"] is False

    # 5. Export real DiscoveryTree to DAPO .jsonl
    seed_code = _sample_python_code()
    tree, _ = TraceEnv.run_online_rollout(
        seed_python_code=seed_code,
        arxiv_id="2608.15888",
        policy=create_baseline_heuristic_policy(),
        budget=8,
        cycle_index=1,
        seed=99,
    )
    out_jsonl = tmp_path / "rlvr_dapo.jsonl"
    exp = export_rlvr_dapo_dataset([tree], out_jsonl, config=cfg)
    assert out_jsonl.is_file()
    assert exp["algorithm"] == "dapo"
    assert exp["trajectories_kept"] >= 1
    for ln in out_jsonl.read_text(encoding="utf-8").splitlines():
        if ln.strip():
            rec = json.loads(ln)
            assert all(not t.get("quarantined", False) for t in rec["trajectories"])


def test_end_to_end_nextgen_rl_6policy_benchmark_cli_and_mcp(tmp_path: Path, capsys) -> None:
    seed_code = _sample_python_code()
    pool_dir = tmp_path / "nextgen_pool"
    dapo_out = tmp_path / "dapo_export.jsonl"

    rep = run_nextgen_rl_rsi_optimization(
        seed_python_code=seed_code,
        arxiv_id="2608.15888",
        rl_cycles=2,
        rl_budget=8,
        dream_candidates=10,
        benchmark_seeds=5,
        trace_pool_dir=str(pool_dir),
        export_dapo_jsonl_path=str(dapo_out),
        show_progress=False,
    )
    assert rep["nextgen_rl_enabled"] is True
    assert rep["champion_metrics"]["tests_total"] > 0
    assert rep["champion_metrics"]["tests_passed"] == rep["champion_metrics"]["tests_total"]
    assert (pool_dir / "trace_pool.jsonl").is_file()
    assert (pool_dir / "experience_playbook.json").is_file()
    assert (pool_dir / "skills_library.json").is_file()
    assert dapo_out.is_file()

    bench = rep["empirical_benchmark_95ci"]
    assert bench["policy_count"] == 6
    for pname in (
        "Disabled",
        "Random",
        "Heuristic",
        "NoLearning",
        "DreamRSI_Learned",
        "DreamRSI_NextGen",
    ):
        assert pname in bench["baselines"]
    assert "nextgen_minus_learned" in bench["superiority_deltas"]

    # CLI integration with --rl-nextgen + --export-rlvr-dapo
    cli_dapo = tmp_path / "cli_dapo.jsonl"
    rc = cli_main(
        [
            "--arxiv-id",
            "2608.15888",
            "--rl",
            "--rl-nextgen",
            "--rl-benchmark",
            "--rl-cycles",
            "1",
            "--rl-budget",
            "6",
            "--rl-dream-candidates",
            "8",
            "--rl-seeds",
            "3",
            "--export-rlvr-dapo",
            str(cli_dapo),
            "--output-dir",
            str(tmp_path / "cli_out"),
            "--no-progress",
        ]
    )
    assert rc == 0
    out = capsys.readouterr().out
    assert "Next-Gen RL/RSI Layer" in out
    assert "DreamRSI_NextGen" in out
    assert cli_dapo.is_file()

    # MCP Tools 13 & 14
    m13 = json.loads(
        asyncio.run(
            mcp_run_nextgen_rl(
                arxiv_id="2608.15888",
                rl_cycles=1,
                rl_budget=6,
                dream_candidates=8,
                benchmark_seeds=3,
            )
        )
    )
    assert m13["nextgen_rl_enabled"] is True
    assert "DreamRSI_NextGen" in m13["empirical_benchmark_95ci"]["baselines"]

    m14 = json.loads(
        asyncio.run(
            export_rlvr_dapo_trajectories(
                trace_pool_jsonl=str(pool_dir / "trace_pool.jsonl"),
                output_jsonl=str(tmp_path / "mcp_dapo.jsonl"),
            )
        )
    )
    assert m14["algorithm"] == "dapo"
    assert Path(m14["output_jsonl"]).is_file()


def test_lean4_lake_formal_workspace_integrity() -> None:
    repo_root = Path(__file__).resolve().parent.parent
    lean_dir = repo_root / "formal" / "lean4"
    lakefile = lean_dir / "lakefile.toml"
    toolchain = lean_dir / "lean-toolchain"
    mod_file = lean_dir / "NextGenRLInvariants.lean"

    assert lakefile.is_file(), "Missing formal/lean4/lakefile.toml"
    assert toolchain.is_file(), "Missing formal/lean4/lean-toolchain"
    assert mod_file.is_file(), "Missing formal/lean4/NextGenRLInvariants.lean"

    src = mod_file.read_text(encoding="utf-8")
    assert src.lstrip().startswith("module")
    code_only = re.sub(r"/-.*?-/", "", src, flags=re.DOTALL)
    code_only = re.sub(r"--[^\n]*", "", code_only)
    assert not re.search(r"\bsorry\b", code_only)
    assert not re.search(r"^\s*axiom\b", code_only, re.MULTILINE)
    for thm in (
        "dapo_clip_higher_bounds_valid",
        "dapo_dynamic_sampling_filters_zero_variance",
        "dr_grpo_centered_advantages_zero_sum",
        "ast_evasion_strictly_floored_and_quarantined",
        "rsipo_empirical_bayes_within_convex_hull",
        "rsipo_empirical_bayes_zero_tau_collapses_to_prior",
        "experience_handoff_gate_strictly_non_degrading",
    ):
        assert f"theorem {thm}" in src

    # If `lake` is installed (either on PATH or ~/.elan/bin), execute real `lake build`
    lake_bin = shutil.which("lake")
    if not lake_bin:
        cand = Path.home() / ".elan" / "bin" / ("lake.exe" if os.name == "nt" else "lake")
        if cand.is_file():
            lake_bin = str(cand)
    if lake_bin:
        env = dict(os.environ)
        elan_bin = str(Path.home() / ".elan" / "bin")
        env["PATH"] = f"{elan_bin}{os.pathsep}{env.get('PATH', '')}"
        proc = subprocess.run(
            [lake_bin, "build"],
            cwd=str(lean_dir),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env,
            timeout=120,
            check=False,
        )
        assert proc.returncode == 0, f"lake build failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
